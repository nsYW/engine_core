#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include "hook_util.h"
#include "compat_shield.h"
#include "x64_len_dec.h"
#include <atomic>
#include <cstring>

namespace perf_hook {

namespace {

constexpr size_t kChunkSize     = 64 * 1024;
constexpr size_t kMaxPoolChunks = 32;
constexpr size_t kMaxHooks      = 1024;

using FnVirtualAlloc2 = PVOID(WINAPI*)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, MEM_EXTENDED_PARAMETER*, ULONG);

// Pre-resolved outside SuspendedThreads so allocating a new chunk while threads are suspended
// NEVER touches the OS Loader Lock or PEB module list!
std::atomic<int> g_va2_state{0};
FnVirtualAlloc2  g_pVirtualAlloc2 = nullptr;

void EnsureVirtualAlloc2Resolved() noexcept {
    if (g_va2_state.load(std::memory_order_acquire) == 2) return;
    int exp = 0;
    if (g_va2_state.compare_exchange_strong(exp, 1, std::memory_order_acq_rel)) {
        HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
        if (kb) {
            g_pVirtualAlloc2 = reinterpret_cast<FnVirtualAlloc2>(GetProcAddress(kb, "VirtualAlloc2"));
        }
        g_va2_state.store(2, std::memory_order_release);
    } else {
        while (g_va2_state.load(std::memory_order_acquire) != 2) {
            YieldProcessor();
        }
    }
}

SRWLOCK               g_reg_lock = SRWLOCK_INIT;
std::atomic<uint32_t> g_reg_owner_tid{0};
uint32_t              g_reg_recursion = 0;

struct RegistryLockGuard {
    bool acquired = false;
    RegistryLockGuard() noexcept {
        const uint32_t tid = GetCurrentThreadId();
        if (g_reg_owner_tid.load(std::memory_order_relaxed) == tid) {
            ++g_reg_recursion;
            return;
        }
        AcquireSRWLockExclusive(&g_reg_lock);
        g_reg_owner_tid.store(tid, std::memory_order_relaxed);
        g_reg_recursion = 1;
        acquired = true;
    }
    ~RegistryLockGuard() noexcept {
        if (--g_reg_recursion == 0) {
            g_reg_owner_tid.store(0, std::memory_order_relaxed);
            ReleaseSRWLockExclusive(&g_reg_lock);
        }
    }
    RegistryLockGuard(const RegistryLockGuard&) = delete;
    RegistryLockGuard& operator=(const RegistryLockGuard&) = delete;
};

struct PoolChunk {
    unsigned char* base    = nullptr;
    size_t         size    = 0;
    size_t         used    = 0;
    uintptr_t      anchor  = 0;
    bool           is_near = false;
    bool           is_rx   = false;
};

PoolChunk  g_chunks[kMaxPoolChunks]{};
size_t     g_chunk_count = 0;
HookRecord g_hooks[kMaxHooks]{};
uint32_t   g_hook_owner_tid[kMaxHooks]{};
size_t     g_hook_count = 0;

inline HookRecord& AllocHookRecordLocked() noexcept {
    g_hook_owner_tid[g_hook_count] = GetCurrentThreadId();
    return g_hooks[g_hook_count++];
}

struct SuspendedThreads {
    static constexpr size_t kMaxSuspended = 256;
    HANDLE handles[kMaxSuspended]{};
    size_t count = 0;

    void SuspendOthers(uintptr_t patch_start, size_t patch_len) {
        DWORD self_tid = GetCurrentThreadId();
        DWORD self_pid = GetCurrentProcessId();
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == INVALID_HANDLE_VALUE) return;

        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        if (Thread32First(snap, &te)) {
            do {
                if (te.th32OwnerProcessID == self_pid && te.th32ThreadID != self_tid) {
                    if (count >= kMaxSuspended) break;
                    HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, FALSE, te.th32ThreadID);
                    if (h) {
                        if (SuspendThread(h) != static_cast<DWORD>(-1)) {
                            if (patch_start != 0 && patch_len > 0) {
                                for (int retry = 0; retry < 8; ++retry) {
                                    CONTEXT ctx{};
                                    ctx.ContextFlags = CONTEXT_CONTROL;
                                    if (!GetThreadContext(h, &ctx)) break;
                                    if (ctx.Rip >= patch_start && ctx.Rip < patch_start + patch_len) {
                                        ResumeThread(h);
                                        Sleep(0);
                                        if (SuspendThread(h) == static_cast<DWORD>(-1)) {
                                            CloseHandle(h);
                                            h = nullptr;
                                            break;
                                        }
                                    } else {
                                        break;
                                    }
                                }
                            }
                            if (h) handles[count++] = h;
                        } else {
                            CloseHandle(h);
                        }
                    }
                }
            } while (Thread32Next(snap, &te));
        }
        CloseHandle(snap);
    }

    bool EnsureRipNotInRange(uintptr_t patch_start, size_t patch_len) {
        if (patch_start == 0 || patch_len == 0) return true;
        for (size_t i = 0; i < count; ++i) {
            HANDLE h = handles[i];
            if (!h) continue;
            bool clear = false;
            for (int retry = 0; retry < 16; ++retry) {
                CONTEXT ctx{};
                ctx.ContextFlags = CONTEXT_CONTROL;
                if (!GetThreadContext(h, &ctx)) {
                    clear = true;
                    break;
                }
                if (ctx.Rip >= patch_start && ctx.Rip < patch_start + patch_len) {
                    ResumeThread(h);
                    Sleep(0);
                    if (SuspendThread(h) == static_cast<DWORD>(-1)) {
                        CloseHandle(h);
                        handles[i] = nullptr;
                        clear = true;
                        break;
                    }
                } else {
                    clear = true;
                    break;
                }
            }
            if (!clear) return false;
        }
        return true;
    }

    void ResumeAll() {
        for (size_t i = 0; i < count; ++i) {
            HANDLE h = handles[i];
            if (h) {
                ResumeThread(h);
                CloseHandle(h);
                handles[i] = nullptr;
            }
        }
        count = 0;
    }

    ~SuspendedThreads() {
        ResumeAll();
    }
};

bool             g_in_batch = false;
SuspendedThreads g_batch_guard;

bool FitsRel32(uintptr_t src_after_jmp, uintptr_t dst) {
    int64_t diff = static_cast<int64_t>(dst) - static_cast<int64_t>(src_after_jmp);
    return diff >= INT32_MIN && diff <= INT32_MAX;
}

unsigned char* TryVirtualAlloc2Near(uintptr_t min_addr, uintptr_t max_addr, size_t size) {
    FnVirtualAlloc2 fn = g_pVirtualAlloc2;
    if (!fn) return nullptr;

    MEM_ADDRESS_REQUIREMENTS req{};
    req.LowestStartingAddress = reinterpret_cast<PVOID>(min_addr);
    req.HighestEndingAddress  = reinterpret_cast<PVOID>(max_addr);
    req.Alignment             = 0;

    MEM_EXTENDED_PARAMETER param{};
    param.Type    = MemExtendedParameterAddressRequirements;
    param.Pointer = &req;

    // Allocate strictly PAGE_READWRITE (W^X: never allocate permanent RWX!)
    void* p = fn(GetCurrentProcess(), nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, &param, 1);
    return reinterpret_cast<unsigned char*>(p);
}

unsigned char* AllocNearRwRegion(uintptr_t anchor_addr, size_t region_size) {
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    const uintptr_t gran = si.dwAllocationGranularity ? si.dwAllocationGranularity : 0x10000;
    const uintptr_t max_dist = 0x70000000ULL;

    uintptr_t min_addr = (anchor_addr > max_dist) ? (anchor_addr - max_dist) : gran;
    if (min_addr < reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress))
        min_addr = reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress);
    uintptr_t max_addr = anchor_addr + max_dist;
    if (max_addr > reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress))
        max_addr = reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress);

    min_addr = (min_addr + gran - 1) & ~(gran - 1);
    max_addr = (max_addr & ~(gran - 1)) - 1;

    if (min_addr + region_size <= max_addr) {
        if (unsigned char* p2 = TryVirtualAlloc2Near(min_addr, max_addr, region_size)) {
            memset(p2, 0xCC, region_size);
            return p2;
        }
    }

    // Fallback for Win7/older OS builds: VirtualQuery scan
    for (int dir = 0; dir < 2; ++dir) {
        uintptr_t cur = (dir == 0) ? ((anchor_addr + 0x04000000ULL) & ~(gran - 1))
                                   : ((anchor_addr > 0x04000000ULL) ? ((anchor_addr - 0x04000000ULL) & ~(gran - 1)) : min_addr);
        for (int tries = 0; tries < 4096; ++tries) {
            if (cur < min_addr || cur > max_addr) break;
            MEMORY_BASIC_INFORMATION mbi{};
            if (!VirtualQuery(reinterpret_cast<void*>(cur), &mbi, sizeof(mbi))) break;
            if (mbi.State == MEM_FREE && mbi.RegionSize >= region_size) {
                const uintptr_t reg_beg = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
                const uintptr_t reg_end = reg_beg + mbi.RegionSize;
                const uintptr_t low     = (reg_beg > min_addr) ? reg_beg : min_addr;
                const uintptr_t high    = (reg_end < max_addr + 1) ? reg_end : (max_addr + 1);
                if (high > low && (high - low) >= region_size) {
                    uintptr_t cand = (dir == 0)
                        ? ((low + gran - 1) & ~(gran - 1))
                        : ((high - region_size) & ~(gran - 1));
                    if (cand >= low && cand + region_size <= high) {
                        void* p = VirtualAlloc(reinterpret_cast<void*>(cand), region_size,
                                               MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                        if (p) {
                            memset(p, 0xCC, region_size);
                            return reinterpret_cast<unsigned char*>(p);
                        }
                    }
                }
            }
            if (dir == 0) {
                uintptr_t next = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
                if (next <= cur) break;
                cur = (next + gran - 1) & ~(gran - 1);
            } else {
                uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
                if (base <= min_addr + gran) break;
                cur = (base - gran) & ~(gran - 1);
            }
        }
    }
    return nullptr;
}

bool EnsureChunkWritable(PoolChunk& c, bool threads_suspended) {
    if (!c.base) return false;
    if (!c.is_rx) return true;
    // Never strip EXECUTE from a live chunk while other threads may be executing trampolines!
    DWORD prot = (threads_suspended || g_hook_count == 0) ? PAGE_READWRITE : PAGE_EXECUTE_READWRITE;
    DWORD old_prot = 0;
    if (!VirtualProtect(c.base, c.size, prot, &old_prot)) return false;
    c.is_rx = false;
    return true;
}

PoolChunk* AddPoolChunk(uintptr_t anchor_addr, bool allow_far_fallback) {
    if (g_chunk_count >= kMaxPoolChunks) return nullptr;
    unsigned char* p = nullptr;
    bool is_near = false;
    if (anchor_addr != 0) {
        p = AllocNearRwRegion(anchor_addr, kChunkSize);
        if (p) is_near = true;
    }
    if (!p && allow_far_fallback) {
        p = reinterpret_cast<unsigned char*>(
            VirtualAlloc(nullptr, kChunkSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (p) memset(p, 0xCC, kChunkSize);
    }
    if (!p) return nullptr;

    PoolChunk& c = g_chunks[g_chunk_count++];
    c.base    = p;
    c.size    = kChunkSize;
    c.used    = 0;
    c.anchor  = anchor_addr;
    c.is_near = is_near;
    c.is_rx   = false;
    eu4_compat::RegisterSelfCodeRange(reinterpret_cast<uintptr_t>(c.base), c.size);
    return &c;
}

void* AllocCodeInternal(uintptr_t anchor_addr, size_t bytes, bool threads_suspended, bool* out_is_near) {
    if (out_is_near) *out_is_near = false;
    if (bytes == 0 || bytes > kChunkSize) return nullptr;

    for (size_t i = 0; i < g_chunk_count; ++i) {
        PoolChunk& c = g_chunks[i];
        size_t aligned = (c.used + 15) & ~size_t(15);
        if (aligned + bytes > c.size) continue;
        uintptr_t cand = reinterpret_cast<uintptr_t>(c.base + aligned);
        bool near_ok = (anchor_addr == 0) ? c.is_near : FitsRel32(anchor_addr + 5, cand);
        if (anchor_addr != 0 && !near_ok) continue;
        if (!EnsureChunkWritable(c, threads_suspended)) return nullptr;
        c.used = aligned + bytes;
        if (out_is_near) *out_is_near = near_ok;
        return reinterpret_cast<void*>(cand);
    }

    PoolChunk* created = AddPoolChunk(anchor_addr, true);
    if (!created) return nullptr;
    size_t aligned = (created->used + 15) & ~size_t(15);
    if (aligned + bytes > created->size) return nullptr;
    uintptr_t cand = reinterpret_cast<uintptr_t>(created->base + aligned);
    created->used = aligned + bytes;
    if (out_is_near) {
        *out_is_near = (anchor_addr == 0) ? created->is_near : FitsRel32(anchor_addr + 5, cand);
    }
    return reinterpret_cast<void*>(cand);
}

void WriteRel32Jmp(unsigned char* dst_buf, uintptr_t src_addr, uintptr_t target) {
    int64_t diff = static_cast<int64_t>(target) - static_cast<int64_t>(src_addr + 5);
    dst_buf[0] = 0xE9;
    *reinterpret_cast<int32_t*>(dst_buf + 1) = static_cast<int32_t>(diff);
}

void WriteAbsJmp64(unsigned char* dst, uint64_t target) {
    dst[0] = 0xFF;
    dst[1] = 0x25;
    *reinterpret_cast<uint32_t*>(dst + 2) = 0;
    *reinterpret_cast<uint64_t*>(dst + 6) = target;
}

bool RelocatePrologueToTrampoline(uintptr_t target_addr,
                                  const unsigned char* orig_bytes,
                                  size_t patch_len,
                                  unsigned char* tramp,
                                  size_t tramp_cap) {
    const uintptr_t tramp_addr = reinterpret_cast<uintptr_t>(tramp);
    size_t src_pos = 0;
    size_t dst_pos = 0;

    while (src_pos < patch_len) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(orig_bytes + src_pos, patch_len - src_pos);
        if (ins.len == 0 || src_pos + ins.len > patch_len) {
            return false;
        }

        if (ins.has_rip_rel) {
            if (ins.disp_size != 4 || dst_pos + ins.len + 14 > tramp_cap) return false;
            const int64_t orig_tgt = static_cast<int64_t>(target_addr + src_pos + ins.len) +
                                     static_cast<int64_t>(ins.disp32);
            if (orig_tgt >= static_cast<int64_t>(target_addr) &&
                orig_tgt < static_cast<int64_t>(target_addr + patch_len)) {
                return false;
            }
            const int64_t new_disp = orig_tgt - static_cast<int64_t>(tramp_addr + dst_pos + ins.len);
            if (new_disp < INT32_MIN || new_disp > INT32_MAX) return false;
            memcpy(tramp + dst_pos, orig_bytes + src_pos, ins.len);
            const int32_t d32 = static_cast<int32_t>(new_disp);
            memcpy(tramp + dst_pos + ins.disp_off, &d32, 4);
            dst_pos += ins.len;
        } else if (ins.is_direct_call_rel32 || ins.is_direct_jmp_rel32) {
            const int64_t orig_tgt = static_cast<int64_t>(target_addr + src_pos + ins.len) +
                                     static_cast<int64_t>(ins.rel32);
            if (orig_tgt >= static_cast<int64_t>(target_addr) &&
                orig_tgt < static_cast<int64_t>(target_addr + patch_len)) {
                return false;
            }
            const int64_t new_rel = orig_tgt - static_cast<int64_t>(tramp_addr + dst_pos + ins.len);
            if (new_rel >= INT32_MIN && new_rel <= INT32_MAX) {
                if (dst_pos + ins.len + 14 > tramp_cap) return false;
                memcpy(tramp + dst_pos, orig_bytes + src_pos, ins.len);
                const int32_t r32 = static_cast<int32_t>(new_rel);
                memcpy(tramp + dst_pos + ins.imm_off, &r32, 4);
                dst_pos += ins.len;
            } else if (ins.is_direct_jmp_rel32) {
                if (dst_pos + 14 + 14 > tramp_cap) return false;
                WriteAbsJmp64(tramp + dst_pos, static_cast<uint64_t>(orig_tgt));
                dst_pos += 14;
            } else {
                return false;
            }
        } else if (ins.is_branch_or_call) {
            return false;
        } else {
            if (dst_pos + ins.len + 14 > tramp_cap) return false;
            memcpy(tramp + dst_pos, orig_bytes + src_pos, ins.len);
            dst_pos += ins.len;
        }
        src_pos += ins.len;
    }

    if (dst_pos + 14 > tramp_cap) return false;
    WriteAbsJmp64(tramp + dst_pos, static_cast<uint64_t>(target_addr + patch_len));
    return true;
}

void WritePatchedBytes(unsigned char* target, const unsigned char* patch, size_t len) {
    uintptr_t addr = reinterpret_cast<uintptr_t>(target);
    if (len <= 8 && ((addr & 0x3Fu) + 8u) <= 64u) {
        uint64_t val = *reinterpret_cast<const uint64_t*>(target);
        memcpy(&val, patch, len);
        InterlockedExchange64(reinterpret_cast<volatile LONG64*>(target), static_cast<LONG64>(val));
    } else {
        memcpy(target, patch, len);
    }
}

void RestoreRecord(HookRecord& rec) {
    if (!rec.active) return;
    if (rec.kind == HookKind::VTableAtomic || rec.kind == HookKind::PtrSlot) {
        DWORD old_prot = 0;
        if (VirtualProtect(reinterpret_cast<void*>(rec.target_addr), sizeof(void*), PAGE_READWRITE, &old_prot)) {
            InterlockedExchangePointer(reinterpret_cast<void* volatile*>(rec.target_addr), rec.trampoline);
            DWORD tmp = 0;
            VirtualProtect(reinterpret_cast<void*>(rec.target_addr), sizeof(void*), old_prot, &tmp);
        }
    } else {
        auto* target = reinterpret_cast<unsigned char*>(rec.target_addr);
        SuspendedThreads local_guard;
        bool rip_safe = true;
        if (!g_in_batch) {
            local_guard.SuspendOthers(rec.target_addr, rec.patch_len);
            rip_safe = local_guard.EnsureRipNotInRange(rec.target_addr, rec.patch_len);
        } else {
            rip_safe = g_batch_guard.EnsureRipNotInRange(rec.target_addr, rec.patch_len);
        }
        if (!rip_safe) {
            return;
        }
        DWORD old_prot = 0;
        if (VirtualProtect(target, rec.patch_len, PAGE_EXECUTE_READWRITE, &old_prot)) {
            WritePatchedBytes(target, rec.orig_bytes, rec.patch_len);
            DWORD tmp = 0;
            VirtualProtect(target, rec.patch_len, old_prot, &tmp);
            FlushInstructionCache(GetCurrentProcess(), target, rec.patch_len);
        }
    }
    rec.active = false;
}

bool SealNearPoolLocked() {
    bool all_ok = true;
    for (size_t i = 0; i < g_chunk_count; ++i) {
        PoolChunk& c = g_chunks[i];
        if (!c.base || c.is_rx) continue;
        DWORD old_prot = 0;
        if (!VirtualProtect(c.base, c.size, PAGE_EXECUTE_READ, &old_prot)) {
            all_ok = false;
            continue;
        }
        FlushInstructionCache(GetCurrentProcess(), c.base, c.used ? c.used : c.size);
        c.is_rx = true;
    }
    return all_ok;
}

}

bool SafeReadBytes(uintptr_t addr, void* out, size_t len) {
    if (!addr || !out || len == 0) return false;
    __try {
        memcpy(out, reinterpret_cast<const void*>(addr), len);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool InitNearPool(uintptr_t anchor_addr) {
    EnsureVirtualAlloc2Resolved();
    RegistryLockGuard lock;
    for (size_t i = 0; i < g_chunk_count; ++i) {
        if (g_chunks[i].is_near && FitsRel32(anchor_addr + 5, reinterpret_cast<uintptr_t>(g_chunks[i].base))) {
            return true;
        }
    }
    return AddPoolChunk(anchor_addr, false) != nullptr;
}

void* AllocNearStub(size_t bytes) {
    EnsureVirtualAlloc2Resolved();
    RegistryLockGuard lock;
    uintptr_t anchor = (g_chunk_count > 0) ? g_chunks[0].anchor : 0;
    return AllocCodeInternal(anchor, bytes, g_in_batch, nullptr);
}

void* AllocNearStubForAnchor(uintptr_t anchor_addr, size_t bytes, bool* out_is_near) {
    EnsureVirtualAlloc2Resolved();
    RegistryLockGuard lock;
    return AllocCodeInternal(anchor_addr, bytes, g_in_batch, out_is_near);
}

bool SealNearPool() {
    RegistryLockGuard lock;
    return SealNearPoolLocked();
}

void BeginHookBatch() {
    EnsureVirtualAlloc2Resolved();
    RegistryLockGuard lock;
    if (g_in_batch) return;
    g_batch_guard.SuspendOthers(0, 0);
    g_in_batch = true;
}

void EndHookBatch() {
    RegistryLockGuard lock;
    if (!g_in_batch) return;
    SealNearPoolLocked();
    g_batch_guard.ResumeAll();
    g_in_batch = false;
}

bool InstallRawNear5Jump(const char* name,
                         uintptr_t target_addr,
                         const unsigned char* expected,
                         size_t len,
                         void* stub_target) {
    if (!target_addr || !expected || len < 5 || len > 24 || !stub_target) return false;
    EnsureVirtualAlloc2Resolved();
    RegistryLockGuard lock;
    if (g_hook_count >= kMaxHooks) return false;

    unsigned char cur_bytes[32]{};
    if (!SafeReadBytes(target_addr, cur_bytes, len) || memcmp(cur_bytes, expected, len) != 0) return false;
    auto* target = reinterpret_cast<unsigned char*>(target_addr);
    if (!FitsRel32(target_addr + 5, reinterpret_cast<uintptr_t>(stub_target))) return false;

    if (!SealNearPoolLocked()) return false;

    SuspendedThreads local_guard;
    if (g_in_batch) {
        if (!g_batch_guard.EnsureRipNotInRange(target_addr, len)) return false;
    } else {
        local_guard.SuspendOthers(target_addr, len);
        if (!local_guard.EnsureRipNotInRange(target_addr, len)) return false;
    }

    DWORD old_prot = 0;
    if (!VirtualProtect(target, len, PAGE_EXECUTE_READWRITE, &old_prot)) return false;

    unsigned char patch[32]{};
    WriteRel32Jmp(patch, target_addr, reinterpret_cast<uintptr_t>(stub_target));
    for (size_t i = 5; i < len; ++i) patch[i] = 0x90;
    WritePatchedBytes(target, patch, len);

    DWORD tmp = 0;
    VirtualProtect(target, len, old_prot, &tmp);
    FlushInstructionCache(GetCurrentProcess(), target, len);

    HookRecord& rec = AllocHookRecordLocked();
    rec.name             = name;
    rec.kind             = HookKind::InlineNear5;
    rec.target_addr      = target_addr;
    rec.trampoline       = stub_target;
    rec.patch_len        = len;
    memcpy(rec.orig_bytes, expected, len);
    rec.active           = true;
    rec.pinned_permanent = false;
    return true;
}

bool CheckPrologue(uintptr_t target_addr, const unsigned char* expected, size_t len) {
    if (!target_addr || !expected || len == 0 || len > 64) return false;
    unsigned char buf[64]{};
    return SafeReadBytes(target_addr, buf, len) && memcmp(buf, expected, len) == 0;
}

bool CheckVTableSlot(uintptr_t slot_addr, uintptr_t expected_fn) {
    if (!slot_addr || !expected_fn) return false;
    uintptr_t cur = 0;
    return SafeReadBytes(slot_addr, &cur, sizeof(cur)) && cur == expected_fn;
}

bool InstallPtrSlotPatch(const char* name,
                         uintptr_t slot_addr,
                         uintptr_t expected_ptr,
                         void* new_ptr,
                         void** out_orig,
                         bool pinned_permanent) {
    if (!slot_addr || !new_ptr) return false;
    RegistryLockGuard lock;
    if (g_hook_count >= kMaxHooks) return false;

    void* cur = nullptr;
    if (!SafeReadBytes(slot_addr, &cur, sizeof(cur))) return false;
    if (expected_ptr != 0) {
        if (reinterpret_cast<uintptr_t>(cur) != expected_ptr) return false;
    } else if (!cur) {
        return false;
    }

    if (out_orig) *out_orig = cur;
    MemoryBarrier();

    DWORD old_prot = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(slot_addr), sizeof(void*), PAGE_READWRITE, &old_prot)) {
        if (out_orig) *out_orig = nullptr;
        return false;
    }

    auto* slot = reinterpret_cast<void* volatile*>(slot_addr);
    void* prev = InterlockedExchangePointer(slot, new_ptr);
    if (out_orig && prev != cur) *out_orig = prev;

    DWORD tmp = 0;
    VirtualProtect(reinterpret_cast<void*>(slot_addr), sizeof(void*), old_prot, &tmp);

    HookRecord& rec = AllocHookRecordLocked();
    rec.name             = name;
    rec.kind             = HookKind::PtrSlot;
    rec.target_addr      = slot_addr;
    rec.trampoline       = prev;
    rec.patch_len        = 0;
    rec.active           = true;
    rec.pinned_permanent = pinned_permanent;
    return true;
}

bool InstallVTableHook(const char* name,
                       uintptr_t slot_addr,
                       uintptr_t expected_fn,
                       void* detour_fn,
                       void** out_orig) {
    if (!slot_addr || !detour_fn || !out_orig) return false;
    RegistryLockGuard lock;
    if (!InstallPtrSlotPatch(name, slot_addr, expected_fn, detour_fn, out_orig, false)) {
        return false;
    }
    g_hooks[g_hook_count - 1].kind = HookKind::VTableAtomic;
    return true;
}

bool InstallVTableHookMulti(const char* name,
                            const uintptr_t* slot_addrs,
                            size_t slot_count,
                            uintptr_t expected_fn,
                            void* detour_fn,
                            void** out_orig) {
    if (!slot_addrs || slot_count == 0 || !detour_fn || !out_orig) return false;
    RegistryLockGuard lock;
    for (size_t i = 0; i < slot_count; ++i) {
        if (!CheckVTableSlot(slot_addrs[i], expected_fn)) return false;
    }
    *out_orig = reinterpret_cast<void*>(expected_fn);
    MemoryBarrier();

    bool all_ok = true;
    {
        PatchTransaction txn(false);
        for (size_t i = 0; i < slot_count; ++i) {
            void* tmp_orig = nullptr;
            if (!InstallVTableHook(name, slot_addrs[i], expected_fn, detour_fn, &tmp_orig)) {
                all_ok = false;
                break;
            }
        }
        if (all_ok) {
            txn.Commit();
        }
    }
    if (!all_ok) {
        MemoryBarrier();
        *out_orig = nullptr;
        return false;
    }
    return true;
}

bool InstallHookNear5(const char* name,
                      uintptr_t target_addr,
                      const unsigned char* expected_full,
                      size_t verify_len,
                      size_t near_len,
                      void* detour_fn,
                      void** out_orig) {
    if (!target_addr || !expected_full || !detour_fn || !out_orig) return false;
    if (near_len < 5 || near_len > 28 || verify_len < near_len || verify_len > 32) return false;
    EnsureVirtualAlloc2Resolved();
    RegistryLockGuard lock;
    if (g_hook_count >= kMaxHooks) return false;

    unsigned char cur_bytes[32]{};
    if (!SafeReadBytes(target_addr, cur_bytes, verify_len) || memcmp(cur_bytes, expected_full, verify_len) != 0) return false;
    auto* target = reinterpret_cast<unsigned char*>(target_addr);

    if (!SealNearPoolLocked()) return false;

    SuspendedThreads local_guard;
    if (g_in_batch) {
        if (!g_batch_guard.EnsureRipNotInRange(target_addr, near_len)) return false;
    } else {
        local_guard.SuspendOthers(target_addr, near_len);
        if (!local_guard.EnsureRipNotInRange(target_addr, near_len)) return false;
    }

    const size_t tramp_cap = near_len + 32;
    bool is_near = false;
    auto* relay = reinterpret_cast<unsigned char*>(AllocCodeInternal(target_addr, 16 + tramp_cap, true, &is_near));
    if (!relay || !is_near || !FitsRel32(target_addr + 5, reinterpret_cast<uintptr_t>(relay))) {
        SealNearPoolLocked();
        return false;
    }

    auto* tramp = relay + 16;
    WriteAbsJmp64(relay, reinterpret_cast<uint64_t>(detour_fn));
    if (!RelocatePrologueToTrampoline(target_addr, cur_bytes, near_len, tramp, tramp_cap)) {
        SealNearPoolLocked();
        return false;
    }

    if (!SealNearPoolLocked()) return false;

    *out_orig = tramp;
    MemoryBarrier();

    DWORD old_prot = 0;
    if (!VirtualProtect(target, near_len, PAGE_EXECUTE_READWRITE, &old_prot)) {
        *out_orig = nullptr;
        return false;
    }

    unsigned char patch[32]{};
    WriteRel32Jmp(patch, target_addr, reinterpret_cast<uintptr_t>(relay));
    for (size_t i = 5; i < near_len; ++i) patch[i] = 0x90;
    WritePatchedBytes(target, patch, near_len);

    DWORD tmp = 0;
    VirtualProtect(target, near_len, old_prot, &tmp);
    FlushInstructionCache(GetCurrentProcess(), target, near_len);

    HookRecord& rec = AllocHookRecordLocked();
    rec.name             = name;
    rec.kind             = HookKind::InlineNear5;
    rec.target_addr      = target_addr;
    rec.trampoline       = tramp;
    rec.patch_len        = near_len;
    memcpy(rec.orig_bytes, expected_full, near_len);
    rec.active           = true;
    rec.pinned_permanent = false;
    return true;
}

bool InstallHook(const char* name,
                 uintptr_t target_addr,
                 const unsigned char* expected,
                 size_t patch_len,
                 void* detour_fn,
                 void** out_orig) {
    return InstallHookNear5(name, target_addr, expected, patch_len, patch_len, detour_fn, out_orig);
}

bool InstallCodeBytesPatch(const char* name,
                           uintptr_t target_addr,
                           const unsigned char* expected,
                           const unsigned char* patch_bytes,
                           size_t len) {
    if (!target_addr || !patch_bytes || len == 0 || len > 32) return false;
    RegistryLockGuard lock;
    if (g_hook_count >= kMaxHooks) return false;

    unsigned char cur_bytes[32]{};
    if (!SafeReadBytes(target_addr, cur_bytes, len)) return false;
    if (expected && memcmp(cur_bytes, expected, len) != 0) return false;

    SuspendedThreads local_guard;
    if (g_in_batch) {
        if (!g_batch_guard.EnsureRipNotInRange(target_addr, len)) return false;
    } else {
        local_guard.SuspendOthers(target_addr, len);
        if (!local_guard.EnsureRipNotInRange(target_addr, len)) return false;
    }

    auto* target = reinterpret_cast<unsigned char*>(target_addr);
    DWORD old_prot = 0;
    if (!VirtualProtect(target, len, PAGE_EXECUTE_READWRITE, &old_prot)) return false;

    WritePatchedBytes(target, patch_bytes, len);

    DWORD tmp = 0;
    VirtualProtect(target, len, old_prot, &tmp);
    FlushInstructionCache(GetCurrentProcess(), target, len);

    HookRecord& rec = AllocHookRecordLocked();
    rec.name             = name;
    rec.kind             = HookKind::CodeBytes;
    rec.target_addr      = target_addr;
    rec.trampoline       = nullptr;
    rec.patch_len        = len;
    memcpy(rec.orig_bytes, cur_bytes, len);
    rec.active           = true;
    rec.pinned_permanent = false;
    return true;
}

bool InstallInlineAuto(const char* name,
                       uintptr_t target_addr,
                       size_t near_len,
                       size_t abs_len,
                       void* detour_fn,
                       void** out_orig,
                       bool* out_used_near5,
                       bool pinned_permanent) {
    if (out_used_near5) *out_used_near5 = false;
    if (!target_addr || !detour_fn || !out_orig) return false;
    EnsureVirtualAlloc2Resolved();
    RegistryLockGuard lock;
    if (g_hook_count >= kMaxHooks) return false;

    if (!SealNearPoolLocked()) return false;

    const size_t probe_len = (near_len >= 5 && near_len <= 28) ? near_len : abs_len;
    if (probe_len < 5 || probe_len > 32) return false;

    SuspendedThreads local_guard;
    const size_t max_possible_len = (abs_len > near_len) ? abs_len : near_len;
    if (g_in_batch) {
        if (!g_batch_guard.EnsureRipNotInRange(target_addr, max_possible_len)) return false;
    } else {
        local_guard.SuspendOthers(target_addr, max_possible_len);
        if (!local_guard.EnsureRipNotInRange(target_addr, max_possible_len)) return false;
    }

    const size_t tramp_cap = max_possible_len + 32;
    bool is_near = false;
    auto* stub = reinterpret_cast<unsigned char*>(
        AllocCodeInternal(target_addr, 16 + tramp_cap, true, &is_near));
    if (!stub) {
        SealNearPoolLocked();
        return false;
    }

    const bool use_near5 = is_near && (near_len >= 5 && near_len <= 28) &&
                           FitsRel32(target_addr + 5, reinterpret_cast<uintptr_t>(stub));
    const size_t actual_len = use_near5 ? near_len : abs_len;
    if (use_near5) {
        if (actual_len < 5 || actual_len > 28) { SealNearPoolLocked(); return false; }
    } else {
        if (actual_len < 14 || actual_len > 32) { SealNearPoolLocked(); return false; }
    }

    unsigned char orig_bytes[32]{};
    if (!SafeReadBytes(target_addr, orig_bytes, actual_len)) {
        SealNearPoolLocked();
        return false;
    }

    unsigned char* tramp = nullptr;
    if (use_near5) {
        WriteAbsJmp64(stub, reinterpret_cast<uint64_t>(detour_fn));
        tramp = stub + 16;
    } else {
        tramp = stub;
    }
    if (!RelocatePrologueToTrampoline(target_addr, orig_bytes, actual_len, tramp, tramp_cap)) {
        SealNearPoolLocked();
        return false;
    }

    if (!SealNearPoolLocked()) return false;

    *out_orig = tramp;
    MemoryBarrier();

    auto* target = reinterpret_cast<unsigned char*>(target_addr);
    DWORD old_prot = 0;
    if (!VirtualProtect(target, actual_len, PAGE_EXECUTE_READWRITE, &old_prot)) {
        *out_orig = nullptr;
        return false;
    }

    unsigned char patch[32]{};
    if (use_near5) {
        WriteRel32Jmp(patch, target_addr, reinterpret_cast<uintptr_t>(stub));
        for (size_t i = 5; i < actual_len; ++i) patch[i] = 0x90;
    } else {
        WriteAbsJmp64(patch, reinterpret_cast<uint64_t>(detour_fn));
        for (size_t i = 14; i < actual_len; ++i) patch[i] = 0x90;
    }
    WritePatchedBytes(target, patch, actual_len);

    DWORD tmp = 0;
    VirtualProtect(target, actual_len, old_prot, &tmp);
    FlushInstructionCache(GetCurrentProcess(), target, actual_len);

    HookRecord& rec = AllocHookRecordLocked();
    rec.name             = name;
    rec.kind             = use_near5 ? HookKind::InlineNear5 : HookKind::InlineAbs14;
    rec.target_addr      = target_addr;
    rec.trampoline       = tramp;
    rec.patch_len        = actual_len;
    memcpy(rec.orig_bytes, orig_bytes, actual_len);
    rec.active           = true;
    rec.pinned_permanent = pinned_permanent;
    if (out_used_near5) *out_used_near5 = use_near5;
    return true;
}

bool UninstallPatchByTarget(uintptr_t target_addr) {
    if (!target_addr) return false;
    RegistryLockGuard lock;
    for (size_t i = g_hook_count; i > 0; --i) {
        HookRecord& rec = g_hooks[i - 1];
        if (rec.active && rec.target_addr == target_addr) {
            RestoreRecord(rec);
            return true;
        }
    }
    return false;
}

void UninstallAllHooks() {
    RegistryLockGuard lock;
    for (size_t i = g_hook_count; i > 0; --i) {
        HookRecord& rec = g_hooks[i - 1];
        if (!rec.active || rec.pinned_permanent) continue;
        RestoreRecord(rec);
    }
}

PatchTransaction::PatchTransaction(bool use_batch)
    : start_index_(0), owner_tid_(GetCurrentThreadId()), use_batch_(use_batch), committed_(false) {
    EnsureVirtualAlloc2Resolved();
    RegistryLockGuard lock;
    start_index_ = g_hook_count;
    use_batch_ = (use_batch && !g_in_batch);
    if (use_batch_) {
        g_batch_guard.SuspendOthers(0, 0);
        g_in_batch = true;
    }
}

PatchTransaction::~PatchTransaction() {
    if (!committed_) {
        Rollback();
    }
    if (use_batch_) {
        EndHookBatch();
    }
}

void PatchTransaction::Rollback() {
    if (committed_) return;
    RegistryLockGuard lock;
    for (size_t i = g_hook_count; i > start_index_; --i) {
        if (g_hook_owner_tid[i - 1] != owner_tid_) continue;
        HookRecord& rec = g_hooks[i - 1];
        if (rec.active) {
            RestoreRecord(rec);
        }
    }
    while (g_hook_count > start_index_ &&
           !g_hooks[g_hook_count - 1].active &&
           g_hook_owner_tid[g_hook_count - 1] == owner_tid_) {
        --g_hook_count;
    }
    committed_ = true;
}

HookStats GetHookStats() {
    RegistryLockGuard lock;
    HookStats st{};
    for (size_t i = 0; i < g_hook_count; ++i) {
        if (!g_hooks[i].active) continue;
        switch (g_hooks[i].kind) {
            case HookKind::VTableAtomic:
                st.vtable_hooks++;
                break;
            case HookKind::InlineNear5:
                st.inline_near5_hooks++;
                st.total_text_bytes_patched += g_hooks[i].patch_len;
                break;
            case HookKind::InlineAbs14:
                st.inline_abs14_hooks++;
                st.total_text_bytes_patched += g_hooks[i].patch_len;
                break;
            case HookKind::CodeBytes:
                st.code_bytes_patches++;
                st.total_text_bytes_patched += g_hooks[i].patch_len;
                break;
            case HookKind::PtrSlot:
                st.ptr_slot_patches++;
                break;
        }
    }
    st.near_pool_chunks = g_chunk_count;
    bool all_rx = (g_chunk_count > 0);
    for (size_t i = 0; i < g_chunk_count; ++i) {
        if (!g_chunks[i].is_rx) { all_rx = false; break; }
    }
    st.pool_is_wx_sealed = all_rx;
    return st;
}

uint32_t GetNearPoolProtectionForTest() {
    RegistryLockGuard lock;
    if (g_chunk_count == 0 || !g_chunks[0].base) return 0;
    uint32_t first_prot = 0;
    for (size_t i = 0; i < g_chunk_count; ++i) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQuery(g_chunks[i].base, &mbi, sizeof(mbi))) return 0;
        if (i == 0) {
            first_prot = static_cast<uint32_t>(mbi.Protect);
        } else if (static_cast<uint32_t>(mbi.Protect) != first_prot) {
            return static_cast<uint32_t>(mbi.Protect);
        }
    }
    return first_prot;
}

bool ProbeNearPoolWxForAnchor(uintptr_t anchor_addr, bool* out_is_near) {
    EnsureVirtualAlloc2Resolved();
    if (out_is_near) *out_is_near = false;
    unsigned char* p = AllocNearRwRegion(anchor_addr, 4096);
    bool is_near = (p != nullptr);
    if (!p) {
        p = reinterpret_cast<unsigned char*>(
            VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (!p) return false;
    }
    DWORD old_p = 0;
    bool wx_ok = VirtualProtect(p, 4096, PAGE_EXECUTE_READ, &old_p) != FALSE;
    VirtualFree(p, 0, MEM_RELEASE);
    if (out_is_near) *out_is_near = is_near;
    return wx_ok;
}

}
