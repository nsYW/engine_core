#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>
#include <immintrin.h>

#include "threadpool_tamer.h"
#include "async_log.h"
#include "hook_util.h"
#include "x64_len_dec.h"

#include <algorithm>
#include <atomic>
#include <cstring>

namespace eng::tamer {

namespace {

using FnSetThreadAffinityMask = DWORD_PTR(WINAPI*)(HANDLE, DWORD_PTR);

std::atomic<int>                     g_shield_init_state{0}; // 0=uninit, 1=initing, 2=hooked
std::atomic<FnSetThreadAffinityMask> g_orig_set_thread_affinity{nullptr};
std::atomic<uint32_t>                g_main_tid{0u};
std::atomic<bool>                    g_shield_active{false};
std::atomic<uint64_t>                g_pins_neutralized{0u};
std::atomic<uint64_t>                g_passthroughs{0u};

bool IsSingleBitMask(DWORD_PTR mask) noexcept {
    return (mask != 0u) && ((mask & (mask - 1u)) == 0u);
}

DWORD_PTR WINAPI DetourSetThreadAffinityMask(HANDLE hThread, DWORD_PTR dwThreadAffinityMask) {
    if (g_shield_active.load(std::memory_order_acquire) && IsSingleBitMask(dwThreadAffinityMask)) {
        const uint32_t target_tid = (hThread == GetCurrentThread())
                                        ? GetCurrentThreadId()
                                        : GetThreadId(hThread);
        const uint32_t main_tid = g_main_tid.load(std::memory_order_relaxed);
        if (main_tid == 0u || target_tid == main_tid) {
            g_pins_neutralized.fetch_add(1u, std::memory_order_relaxed);
            SteerThreadSoftToPerfCores(hThread);
            DWORD_PTR proc_mask = 0, sys_mask = 0;
            if (GetProcessAffinityMask(GetCurrentProcess(), &proc_mask, &sys_mask) && proc_mask != 0u) {
                return proc_mask;
            }
            return dwThreadAffinityMask;
        }
    }
    g_passthroughs.fetch_add(1u, std::memory_order_relaxed);
    const FnSetThreadAffinityMask orig_fn = g_orig_set_thread_affinity.load(std::memory_order_acquire);
    return orig_fn ? orig_fn(hThread, dwThreadAffinityMask) : 0u;
}

} // namespace

PoolSizingPlan ComputeRecommendedPoolSplit(const eng::os::CpuTopologyInfo& topo) noexcept {
    PoolSizingPlan plan{};
    if (topo.is_steam_deck) {
        // Steam Deck (4C/8T Zen 2 APU, 15W TDP): cap Normal = 4 and BelowNormal = 2
        // to eliminate thermal/power throttling while keeping the deadlock-free floor.
        plan.normal_workers       = 4u;
        plan.below_normal_workers = 2u;
        return plan;
    }

    // Delegate Normal worker count to the unified USL topology model while preserving
    // the verified deadlock-free floor (normal >= 4, below_normal >= 2).
    const eng::os::WorkerCapRecommendation rec = eng::os::RecommendOptimalWorkers(topo, 64u, 32u);
    plan.normal_workers = std::max<uint32_t>(4u, rec.normal_workers);

    const uint32_t bg_phys = (topo.bg_phys_cores > 0u) ? topo.bg_phys_cores : (topo.bg_cpu_set_count / 2u);
    if (bg_phys > 0u) {
        plan.below_normal_workers = std::clamp<uint32_t>(bg_phys / 4u, 2u, 4u);
    } else {
        const uint32_t lcpus = (topo.logical_cpus > 0u) ? topo.logical_cpus : 4u;
        plan.below_normal_workers = (lcpus >= 12u) ? 4u : 2u;
    }
    return plan;
}

bool SteerThreadSoftToPerfCores(void* thread_handle) noexcept {
    return eng::os::SteerThreadHandleToPerfCores(thread_handle, false);
}

bool SteerThreadSoftToBackgroundCores(void* thread_handle) noexcept {
    return eng::os::SteerThreadHandleToEfficiencyCores(thread_handle);
}

bool InstallMainThreadAffinityShield(uintptr_t host_base,
                                     uint32_t main_tid,
                                     const char* log_path,
                                     bool pinned_permanent) {
    if (!host_base) {
        host_base = reinterpret_cast<uintptr_t>(GetModuleHandleA(nullptr));
    }
    if (!host_base) return false;

    for (;;) {
        int st = g_shield_init_state.load(std::memory_order_acquire);
        if (st == 2) {
            if (main_tid != 0u) {
                g_main_tid.store(main_tid, std::memory_order_release);
            }
            g_shield_active.store(true, std::memory_order_release);
            return true;
        }
        if (st == 1) {
            YieldProcessor();
            continue;
        }
        if (g_shield_init_state.compare_exchange_strong(st, 1, std::memory_order_acq_rel)) {
            break;
        }
    }

    struct ResetGuard {
        bool committed = false;
        ~ResetGuard() {
            if (!committed) g_shield_init_state.store(0, std::memory_order_release);
        }
    } guard;

    g_main_tid.store(main_tid ? main_tid : GetCurrentThreadId(), std::memory_order_release);

    static constexpr const char* kProcThreadDlls[] = {
        "kernel32.dll",
        "api-ms-win-core-processthreads-l1-1-0.dll",
        "api-ms-win-core-processthreads-l1-1-1.dll",
        "kernelbase.dll"
    };

    uintptr_t iat_slot = 0u;
    for (const char* dll : kProcThreadDlls) {
        iat_slot = perf_hook::ResolveIatSlotSafe(host_base, dll, "SetThreadAffinityMask");
        if (iat_slot != 0u) break;
    }
    if (!iat_slot) {
        return false;
    }

    void* cur_fn = nullptr;
    if (!perf_hook::SafeReadBytes(iat_slot, &cur_fn, sizeof(cur_fn)) || !cur_fn) {
        return false;
    }
    if (cur_fn != reinterpret_cast<void*>(&DetourSetThreadAffinityMask)) {
        g_orig_set_thread_affinity.store(reinterpret_cast<FnSetThreadAffinityMask>(cur_fn),
                                         std::memory_order_release);
    }

    void* prev_fn = nullptr;
    if (!perf_hook::InstallPtrSlotPatch("IAT!SetThreadAffinityMask",
                                        iat_slot, 0u,
                                        reinterpret_cast<void*>(&DetourSetThreadAffinityMask),
                                        &prev_fn,
                                        pinned_permanent)) {
        g_orig_set_thread_affinity.store(nullptr, std::memory_order_release);
        return false;
    }
    if (prev_fn && prev_fn != reinterpret_cast<void*>(&DetourSetThreadAffinityMask)) {
        g_orig_set_thread_affinity.store(reinterpret_cast<FnSetThreadAffinityMask>(prev_fn),
                                         std::memory_order_release);
    }

    guard.committed = true;
    g_shield_active.store(true, std::memory_order_release);
    g_shield_init_state.store(2, std::memory_order_release);

    if (log_path && log_path[0]) {
        eng::log::AppendLinePath(log_path, "[tamer] Main-thread single-core affinity shield active");
    }
    return true;
}

TamerStats GetTamerStats() noexcept {
    TamerStats st{};
    st.affinity_pins_neutralized = g_pins_neutralized.load(std::memory_order_relaxed);
    st.affinity_passthroughs     = g_passthroughs.load(std::memory_order_relaxed);
    st.affinity_shield_active    = g_shield_active.load(std::memory_order_relaxed);
    return st;
}

void SafeTaskSpinWait(const volatile uint8_t* state_ptr,
                      uint8_t done_threshold,
                      uint32_t pause_iters,
                      uint32_t yield_iters) noexcept {
    if (!state_ptr) return;
    if (*state_ptr >= done_threshold) return;

    eng::os::InitOsTune();
    const auto& topo = eng::os::GetTopologyInfo();

    if (pause_iters > 0u) {
        if (topo.has_waitpkg) {
            const uint32_t quick_pauses = (pause_iters < 8u) ? pause_iters : 8u;
            for (uint32_t i = 0u; i < quick_pauses; ++i) {
                if (*state_ptr >= done_threshold) return;
                _mm_pause();
            }

            uint64_t wait_ticks = (topo.tsc_khz > 0ULL) ? ((topo.tsc_khz * 15ULL) / 1000ULL) : 45000ULL;
            if (wait_ticks < 10000ULL)  wait_ticks = 10000ULL;
            if (wait_ticks > 150000ULL) wait_ticks = 150000ULL;

            for (uint32_t round = 0u; round < 4u; ++round) {
                if (*state_ptr >= done_threshold) return;
                _umonitor(const_cast<uint8_t*>(state_ptr));
                if (*state_ptr >= done_threshold) return;
                const uint64_t deadline = __rdtsc() + wait_ticks;
                // ctrl bit 0: 1 = C0.1 fast wake, 0 = C0.2 deeper sleep.
                const unsigned int ctrl = (round < 2u) ? 1u : 0u;
                (void)_umwait(ctrl, deadline);
            }
        } else {
            for (uint32_t i = 0u; i < pause_iters; ++i) {
                if (*state_ptr >= done_threshold) return;
                _mm_pause();
            }
        }
    }

    for (uint32_t i = 0u; i < yield_iters; ++i) {
        if (*state_ptr >= done_threshold) return;
        SwitchToThread();
    }

    // Cooperative bounded sleep (never infinite wait: workers do not signal a CV).
    uint32_t sleep_rounds = 0u;
    while (*state_ptr < done_threshold) {
        if (sleep_rounds < 4u) {
            Sleep(0);
        } else {
            Sleep(1);
        }
        ++sleep_rounds;
    }
}

namespace {

bool ValidateYieldSiteBytes(uintptr_t site_addr, const uint8_t* orig_bytes, size_t patch_len) noexcept {
    if (!site_addr || !orig_bytes || patch_len < 5u || patch_len > 24u) return false;
    if (sig_x64::ResolveCetSafePatchOffset(orig_bytes, patch_len) != 0u) return false;

    size_t pos = 0u;
    while (pos < patch_len) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(orig_bytes + pos, patch_len - pos);
        if (ins.len == 0u || pos + ins.len > patch_len) return false;

        if (ins.has_rip_rel) {
            if (ins.disp_size != 4u) return false;
            if (ins.is_branch_or_call && (pos + ins.len) < patch_len) return false;
            const int64_t orig_tgt = static_cast<int64_t>(site_addr + pos + ins.len) +
                                     static_cast<int64_t>(ins.disp32);
            if (orig_tgt >= static_cast<int64_t>(site_addr) &&
                orig_tgt < static_cast<int64_t>(site_addr + patch_len)) {
                return false;
            }
        } else if (ins.is_direct_call_rel32 || ins.is_direct_jmp_rel32) {
            if (ins.is_direct_call_rel32 && (pos + ins.len) < patch_len) return false;
            const int64_t orig_tgt = static_cast<int64_t>(site_addr + pos + ins.len) +
                                     static_cast<int64_t>(ins.rel32);
            if (orig_tgt >= static_cast<int64_t>(site_addr) &&
                orig_tgt < static_cast<int64_t>(site_addr + patch_len)) {
                return false;
            }
        } else if (ins.is_branch_or_call) {
            return false;
        }
        pos += ins.len;
    }
    return pos == patch_len;
}

bool EmitRelocatedSiteBytes(uintptr_t site_addr,
                            const uint8_t* orig_bytes,
                            size_t patch_len,
                            uint8_t*& p,
                            const uint8_t* end) noexcept {
    size_t pos = 0u;
    while (pos < patch_len) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(orig_bytes + pos, patch_len - pos);
        if (ins.len == 0u || pos + ins.len > patch_len) return false;
        if (static_cast<size_t>(end - p) < ins.len) return false;

        const uintptr_t dst_addr = reinterpret_cast<uintptr_t>(p);
        if (ins.has_rip_rel) {
            const int64_t orig_tgt = static_cast<int64_t>(site_addr + pos + ins.len) +
                                     static_cast<int64_t>(ins.disp32);
            const int64_t new_disp = orig_tgt - static_cast<int64_t>(dst_addr + ins.len);
            if (new_disp < -0x7FFF0000LL || new_disp > 0x7FFF0000LL) return false;
            std::memcpy(p, orig_bytes + pos, ins.len);
            const int32_t d32 = static_cast<int32_t>(new_disp);
            std::memcpy(p + ins.disp_off, &d32, 4u);
            p += ins.len;
        } else if (ins.is_direct_call_rel32 || ins.is_direct_jmp_rel32) {
            const int64_t orig_tgt = static_cast<int64_t>(site_addr + pos + ins.len) +
                                     static_cast<int64_t>(ins.rel32);
            const int64_t new_rel = orig_tgt - static_cast<int64_t>(dst_addr + ins.len);
            if (new_rel < -0x7FFF0000LL || new_rel > 0x7FFF0000LL) return false;
            std::memcpy(p, orig_bytes + pos, ins.len);
            const int32_t r32 = static_cast<int32_t>(new_rel);
            std::memcpy(p + ins.imm_off, &r32, 4u);
            p += ins.len;
        } else {
            std::memcpy(p, orig_bytes + pos, ins.len);
            p += ins.len;
        }
        pos += ins.len;
    }
    return true;
}

bool EmitRel32Jmp(uint8_t*& p, const uint8_t* end, uintptr_t target_addr) noexcept {
    if (static_cast<size_t>(end - p) < 5u) return false;
    const int64_t rel = static_cast<int64_t>(target_addr) -
                        static_cast<int64_t>(reinterpret_cast<uintptr_t>(p) + 5u);
    if (rel < -0x7FFF0000LL || rel > 0x7FFF0000LL) return false;
    p[0] = 0xE9u;
    const int32_t rel32 = static_cast<int32_t>(rel);
    std::memcpy(p + 1, &rel32, 4u);
    p += 5u;
    return true;
}

} // namespace

bool InstallSpinPauseYieldStub(const SpinPauseYieldStubSpec& spec) noexcept {
    if (!spec.site_addr || spec.patch_len < 5u || spec.patch_len > 24u || spec.pause_count == 0u) {
        return false;
    }
    if (spec.poll_task_state) {
        // Reject RSP (requires SIB) and out-of-range register encodings.
        if (spec.base_reg_idx == 4u || spec.base_reg_idx > 7u) return false;
        if (spec.off_state > 0x7FFFFFFFu) return false;
    }

    uint8_t orig_bytes[24]{};
    if (!eng::patch::SafeReadBytes(spec.site_addr, orig_bytes, spec.patch_len)) {
        return false;
    }
    if (!ValidateYieldSiteBytes(spec.site_addr, orig_bytes, spec.patch_len)) {
        return false;
    }

    static constexpr size_t kStubCap = 128u;
    bool is_near = false;
    auto* stub = static_cast<uint8_t*>(
        eng::patch::AllocNearStubForAnchor(spec.site_addr, kStubCap, &is_near));
    if (!stub || !is_near) {
        eng::patch::SealNearPool();
        return false;
    }

    const uintptr_t back_addr = spec.site_addr + spec.patch_len;
    const uint32_t loops = (spec.pause_count > 4u) ? ((spec.pause_count - 1u) / 4u + 1u) : 1u;
    static constexpr uint8_t kPause4[8] = {
        0xF3u, 0x90u, 0xF3u, 0x90u, 0xF3u, 0x90u, 0xF3u, 0x90u
    };

    uint8_t* p = stub;
    const uint8_t* const end = stub + kStubCap;
    uint8_t* je_patch  = nullptr;
    uint8_t* jbe_patch = nullptr;

    if (spec.poll_task_state) {
        // Load task/impl pointer into RDX before touching RCX (preserves RCX even if base_reg_idx == 1).
        if (spec.off_impl >= 0) {
            if (spec.off_impl <= 0x7F) {
                p[0] = 0x48u;
                p[1] = 0x8Bu;
                p[2] = static_cast<uint8_t>(0x50u | spec.base_reg_idx);
                p[3] = static_cast<uint8_t>(spec.off_impl);
                p += 4u;
            } else {
                p[0] = 0x48u;
                p[1] = 0x8Bu;
                p[2] = static_cast<uint8_t>(0x90u | spec.base_reg_idx);
                const int32_t disp = spec.off_impl;
                std::memcpy(p + 3, &disp, 4u);
                p += 7u;
            }
        } else if (spec.base_reg_idx != 2u) {
            p[0] = 0x48u;
            p[1] = 0x89u;
            p[2] = static_cast<uint8_t>(0xC0u | (spec.base_reg_idx << 3) | 2u);
            p += 3u;
        }

        p[0] = 0x48u; p[1] = 0x85u; p[2] = 0xD2u; p += 3u;
        p[0] = 0x74u; p[1] = 0x00u;
        je_patch = p + 1;
        p += 2u;
    }

    // Preserve RCX (keeps Sleep(ecx) arg & Win64 16B stack alignment intact before relocated call).
    p[0] = 0x51u; p += 1u;
    p[0] = 0xB9u;
    std::memcpy(p + 1, &loops, 4u);
    p += 5u;

    uint8_t* const loop_top = p;
    std::memcpy(p, kPause4, sizeof(kPause4));
    p += sizeof(kPause4);

    if (spec.poll_task_state) {
        // movzx eax, byte ptr [rdx + off_state]
        if (spec.off_state <= 0x7Fu) {
            p[0] = 0x0Fu; p[1] = 0xB6u; p[2] = 0x42u;
            p[3] = static_cast<uint8_t>(spec.off_state);
            p += 4u;
        } else {
            p[0] = 0x0Fu; p[1] = 0xB6u; p[2] = 0x82u;
            const uint32_t disp = spec.off_state;
            std::memcpy(p + 3, &disp, 4u);
            p += 7u;
        }
        // sub al, done_state_min; cmp al, done_state_span; jbe done_pop
        p[0] = 0x2Cu; p[1] = spec.done_state_min;
        p[2] = 0x3Cu; p[3] = spec.done_state_span;
        p[4] = 0x76u; p[5] = 0x00u;
        jbe_patch = p + 5;
        p += 6u;
    }

    // dec ecx; jne loop_top
    p[0] = 0xFFu; p[1] = 0xC9u;
    p[2] = 0x75u;
    const intptr_t rel_lp = loop_top - (p + 4);
    if (rel_lp < -128 || rel_lp > 127) {
        eng::patch::SealNearPool();
        return false;
    }
    p[3] = static_cast<uint8_t>(static_cast<int8_t>(rel_lp));
    p += 4u;

    // pop rcx (restores RCX and 16-byte RSP alignment before original yield instruction(s))
    p[0] = 0x59u; p += 1u;

    if (!EmitRelocatedSiteBytes(spec.site_addr, orig_bytes, spec.patch_len, p, end)) {
        eng::patch::SealNearPool();
        return false;
    }
    if (!EmitRel32Jmp(p, end, back_addr)) {
        eng::patch::SealNearPool();
        return false;
    }

    if (spec.poll_task_state) {
        uint8_t* const done_pop_lbl = p;
        if (static_cast<size_t>(end - p) < 6u) {
            eng::patch::SealNearPool();
            return false;
        }
        p[0] = 0x59u; p += 1u;
        uint8_t* const back_lbl = p;

        const intptr_t rel_je  = back_lbl - (je_patch + 1);
        const intptr_t rel_jbe = done_pop_lbl - (jbe_patch + 1);
        if (rel_je < -128 || rel_je > 127 || rel_jbe < -128 || rel_jbe > 127) {
            eng::patch::SealNearPool();
            return false;
        }
        *je_patch  = static_cast<uint8_t>(static_cast<int8_t>(rel_je));
        *jbe_patch = static_cast<uint8_t>(static_cast<int8_t>(rel_jbe));

        if (!EmitRel32Jmp(p, end, back_addr)) {
            eng::patch::SealNearPool();
            return false;
        }
    }

    const char* patch_name = (spec.name && spec.name[0]) ? spec.name : "Engine_SpinPauseYieldStub";
    const bool ok = eng::patch::InstallRawNear5Jump(
        patch_name, spec.site_addr, orig_bytes, spec.patch_len, stub);
    if (!ok) {
        eng::patch::SealNearPool();
    }
    return ok;
}

bool EmitHourlySpinWaitStub(uintptr_t site_addr,
                            size_t patch_len,
                            uint32_t pause_count) noexcept {
    SpinPauseYieldStubSpec spec{};
    spec.name        = "Engine_HourlySpinWaitStub";
    spec.site_addr   = site_addr;
    spec.patch_len   = patch_len;
    spec.pause_count = pause_count;
    return InstallSpinPauseYieldStub(spec);
}

} // namespace eng::tamer
