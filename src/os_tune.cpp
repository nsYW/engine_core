#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>
#include <immintrin.h>
#include "os_tune.h"
#include "cpu_features.h"
#include "hook_util.h"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <vector>

namespace eng::os {

namespace {

CpuTopologyInfo  g_topo{};
std::atomic<int> g_init_state{0}; // 0=uninit, 1=initializing, 2=done
std::vector<ULONG> g_perf_sets;
std::vector<ULONG> g_bg_sets;
uint64_t        g_perf_affinity_mask = 0;
bool            g_perf_spans_multi_group = false;

uintptr_t       g_apprun_patch_addr = 0;
bool            g_apprun_patched = false;

uint32_t PopCount64Portable(uint64_t v) {
    uint32_t c = 0;
    while (v != 0) {
        v &= (v - 1ULL);
        ++c;
    }
    return c;
}

using FnGetSystemCpuSetInformation = BOOL(WINAPI*)(PSYSTEM_CPU_SET_INFORMATION, ULONG, PULONG, HANDLE, ULONG);
using FnSetThreadSelectedCpuSets   = BOOL(WINAPI*)(HANDLE, const ULONG*, ULONG);

FnGetSystemCpuSetInformation g_pGetCpuSets = nullptr;
FnSetThreadSelectedCpuSets   g_pSetThreadCpuSets = nullptr;

bool DisableEcoQos(bool* out_timer_throttle_disabled = nullptr) noexcept {
    if (out_timer_throttle_disabled) *out_timer_throttle_disabled = false;
    struct PowerThrottlingStateLocal {
        ULONG Version;
        ULONG ControlMask;
        ULONG StateMask;
    };
    using FnSetProcessInformation = BOOL(WINAPI*)(HANDLE, PROCESS_INFORMATION_CLASS, LPVOID, DWORD);
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32) return false;
    auto fn = reinterpret_cast<FnSetProcessInformation>(GetProcAddress(k32, "SetProcessInformation"));
    if (!fn) return false;

    PowerThrottlingStateLocal pts{};
    pts.Version     = 1;
    pts.ControlMask = 0x1; // PROCESS_POWER_THROTTLING_EXECUTION_SPEED
    pts.StateMask   = 0x0;
    const bool ok_exec = fn(GetCurrentProcess(), static_cast<PROCESS_INFORMATION_CLASS>(4), &pts, sizeof(pts)) != FALSE;

    // Win11 22H2+: also opt out of background/occluded timer-resolution throttling (gracefully ignored on older OS)
    PowerThrottlingStateLocal pts_tmr{};
    pts_tmr.Version     = 1;
    pts_tmr.ControlMask = 0x4; // PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION
    pts_tmr.StateMask   = 0x0;
    const bool ok_tmr = fn(GetCurrentProcess(), static_cast<PROCESS_INFORMATION_CLASS>(4), &pts_tmr, sizeof(pts_tmr)) != FALSE;
    if (out_timer_throttle_disabled) *out_timer_throttle_disabled = ok_tmr;

    return ok_exec;
}

struct L3GroupMask {
    WORD      group = 0;
    KAFFINITY mask  = 0;
    uint32_t  size_kb = 0;
};

void DetectL3Caches(std::vector<L3GroupMask>& out_l3) {
    DWORD len = 0;
    GetLogicalProcessorInformationEx(RelationCache, nullptr, &len);
    if (len == 0) return;
    std::vector<uint8_t> buf(len);
    if (!GetLogicalProcessorInformationEx(RelationCache,
            reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data()), &len)) {
        return;
    }
    DWORD off = 0;
    while (off + sizeof(DWORD) * 2 <= len) {
        auto* info = reinterpret_cast<const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX*>(buf.data() + off);
        if (info->Size == 0 || info->Size > len - off) break;
        if (info->Relationship == RelationCache && info->Cache.Level == 3) {
            uint32_t sz_kb = static_cast<uint32_t>(info->Cache.CacheSize / 1024u);
            WORD gcnt = info->Cache.GroupCount;
            if (gcnt > 1) {
                size_t hdr_sz = offsetof(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Cache) + offsetof(CACHE_RELATIONSHIP, GroupMasks);
                for (WORD gi = 0; gi < gcnt && hdr_sz + static_cast<size_t>(gi + 1) * sizeof(GROUP_AFFINITY) <= info->Size; ++gi) {
                    L3GroupMask m{};
                    m.group   = info->Cache.GroupMasks[gi].Group;
                    m.mask    = info->Cache.GroupMasks[gi].Mask;
                    m.size_kb = sz_kb;
                    out_l3.push_back(m);
                }
            } else {
                L3GroupMask m{};
                m.group   = info->Cache.GroupMask.Group;
                m.mask    = info->Cache.GroupMask.Mask;
                m.size_kb = sz_kb;
                out_l3.push_back(m);
            }
        }
        off += info->Size;
    }
}

uint32_t LookupL3Kb(const std::vector<L3GroupMask>& l3s, WORD group, BYTE lp_idx) {
    KAFFINITY bit = (lp_idx < 64) ? (static_cast<KAFFINITY>(1ULL) << lp_idx) : 0;
    for (const auto& m : l3s) {
        if (m.group == group && (m.mask & bit) != 0) {
            return m.size_kb;
        }
    }
    return 0;
}

bool TryEnableLargePagePrivilege(size_t& out_min_bytes) {
    out_min_bytes = GetLargePageMinimum();
    if (out_min_bytes == 0) return false;

    HANDLE hTok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hTok)) {
        return false;
    }
    TOKEN_PRIVILEGES tp{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, L"SeLockMemoryPrivilege", &tp.Privileges[0].Luid)) {
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        SetLastError(ERROR_SUCCESS);
        if (AdjustTokenPrivileges(hTok, FALSE, &tp, sizeof(tp), nullptr, nullptr) &&
            GetLastError() == ERROR_SUCCESS) {
            ok = true;
        }
    }
    CloseHandle(hTok);
    return ok;
}

__declspec(noinline) bool ProbeWaitpkgRuntimeSafe() noexcept {
    alignas(64) volatile uint32_t dummy = 0u;
    __try {
        _umonitor(const_cast<uint32_t*>(&dummy));
        const uint64_t deadline = __rdtsc() + 64ULL;
        (void)_umwait(1u, deadline);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

uint64_t EstimateTscKhz(int max_leaf) noexcept {
    int regs[4]{};
    // 1. CPUID 0x15: Time Stamp Counter and Nominal Core Crystal Clock Information
    if (max_leaf >= 0x15) {
        __cpuidex(regs, 0x15, 0);
        const uint64_t denom = static_cast<uint32_t>(regs[0]);
        const uint64_t numer = static_cast<uint32_t>(regs[1]);
        const uint64_t cryst = static_cast<uint32_t>(regs[2]);
        if (denom != 0ULL && numer != 0ULL && cryst != 0ULL) {
            const uint64_t hz = (cryst / denom) * numer + ((cryst % denom) * numer) / denom;
            if (hz >= 100000000ULL) {
                return hz / 1000ULL;
            }
        }
    }
    // 2. CPUID 0x16: Processor Base Frequency (MHz)
    if (max_leaf >= 0x16) {
        __cpuidex(regs, 0x16, 0);
        const uint64_t base_mhz = static_cast<uint32_t>(regs[0]) & 0xFFFFu;
        if (base_mhz >= 100ULL && base_mhz <= 20000ULL) {
            return base_mhz * 1000ULL;
        }
    }
    // 3. Fallback: short loader-lock-safe ~200us QPC vs __rdtsc() calibration (no Sleep).
    LARGE_INTEGER freq{}, q0{}, q1{};
    if (!QueryPerformanceFrequency(&freq) || freq.QuadPart <= 0) return 0ULL;
    const int64_t target_ticks = (freq.QuadPart >= 5000LL) ? (freq.QuadPart / 5000LL) : 1LL;
    QueryPerformanceCounter(&q0);
    const uint64_t t0 = __rdtsc();
    for (uint32_t iter = 0u; iter < 500000u; ++iter) {
        QueryPerformanceCounter(&q1);
        if ((q1.QuadPart - q0.QuadPart) >= target_ticks) break;
        _mm_pause();
    }
    const uint64_t t1 = __rdtsc();
    const int64_t dq = q1.QuadPart - q0.QuadPart;
    if (dq <= 0 || t1 <= t0) return 0ULL;
    const uint64_t dt = t1 - t0;
    const double khz = (static_cast<double>(dt) * static_cast<double>(freq.QuadPart)) /
                       (static_cast<double>(dq) * 1000.0);
    if (khz < 100000.0 || khz > 20000000.0) return 0ULL;
    return static_cast<uint64_t>(khz);
}

void DetectCpuPlatformQuirks(CpuTopologyInfo& topo) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll && GetProcAddress(ntdll, "wine_get_version") != nullptr) {
        topo.is_wine_proton = true;
    }
    char deck_env[16] = {};
    if (GetEnvironmentVariableA("SteamDeck", deck_env, sizeof(deck_env)) > 0 && deck_env[0] == '1') {
        topo.is_steam_deck = true;
    }

    int regs[4]{};
    __cpuidex(regs, 0, 0);
    int max_leaf = regs[0];
    char vendor[13]{};
    std::memcpy(vendor + 0, &regs[1], 4);
    std::memcpy(vendor + 4, &regs[3], 4);
    std::memcpy(vendor + 8, &regs[2], 4);
    bool is_amd = (std::strcmp(vendor, "AuthenticAMD") == 0);

    uint32_t family = 0;
    if (max_leaf >= 1) {
        __cpuidex(regs, 1, 0);
        uint32_t base_fam = (static_cast<uint32_t>(regs[0]) >> 8) & 0xFu;
        uint32_t ext_fam  = (static_cast<uint32_t>(regs[0]) >> 20) & 0xFFu;
        family = (base_fam == 0xFu) ? (base_fam + ext_fam) : base_fam;
    }
    bool has_bmi2 = false;
    bool cpuid_waitpkg = false;
    if (max_leaf >= 7) {
        __cpuidex(regs, 7, 0);
        has_bmi2      = (static_cast<uint32_t>(regs[1]) & (1u << 8)) != 0u;
        cpuid_waitpkg = (static_cast<uint32_t>(regs[2]) & (1u << 5)) != 0u;
    }
    topo.has_fast_pdep = has_bmi2 && !(is_amd && family < 0x19u);
    topo.tsc_khz       = EstimateTscKhz(max_leaf);
    if (cpuid_waitpkg && !topo.is_wine_proton) {
        topo.has_waitpkg = ProbeWaitpkgRuntimeSafe();
    }
}

}

void InitOsTune() {
    if (g_init_state.load(std::memory_order_acquire) == 2) return;
    int expected = 0;
    if (!g_init_state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
        while (g_init_state.load(std::memory_order_acquire) != 2) {
            YieldProcessor();
        }
        return;
    }

    // Baseline Win7/Win8.1/Wine safe CPU count before Win10+ CpuSets probe.
    g_topo.logical_cpus = eng::cpu::GetCpuFeatures().logical_cpus;

    g_topo.eco_qos_disabled = DisableEcoQos();
    DetectCpuPlatformQuirks(g_topo);
    // Defer SeLockMemoryPrivilege lookup out of DllMain to avoid Loader-Lock sechost/RPC stalls.
    const size_t init_lp_min = GetLargePageMinimum();
    g_topo.large_page_min = init_lp_min;

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (k32) {
        g_pGetCpuSets       = reinterpret_cast<FnGetSystemCpuSetInformation>(GetProcAddress(k32, "GetSystemCpuSetInformation"));
        g_pSetThreadCpuSets = reinterpret_cast<FnSetThreadSelectedCpuSets>(GetProcAddress(k32, "SetThreadSelectedCpuSets"));
    }

    std::vector<L3GroupMask> l3_groups;
    DetectL3Caches(l3_groups);
    uint32_t max_l3 = 0, min_l3 = 0xFFFFFFFFu;
    for (const auto& m : l3_groups) {
        if (m.size_kb > max_l3) max_l3 = m.size_kb;
        if (m.size_kb > 0 && m.size_kb < min_l3) min_l3 = m.size_kb;
    }
    if (min_l3 == 0xFFFFFFFFu) min_l3 = max_l3;
    g_topo.max_l3_kb = max_l3;
    g_topo.min_l3_kb = min_l3;
    g_topo.is_asymmetric_l3 = (max_l3 > 0 && min_l3 > 0 && max_l3 >= min_l3 + (min_l3 / 2u));

    if (g_pGetCpuSets) {
        ULONG req = 0;
        g_pGetCpuSets(nullptr, 0, &req, GetCurrentProcess(), 0);
        if (req > 0) {
            std::vector<uint8_t> buf(req);
            if (g_pGetCpuSets(reinterpret_cast<PSYSTEM_CPU_SET_INFORMATION>(buf.data()), req, &req, GetCurrentProcess(), 0)) {
                struct CpuRow { ULONG id; WORD group; BYTE lp; BYTE core; BYTE eff; uint32_t l3_kb; };
                std::vector<CpuRow> rows;
                BYTE max_eff = 0, min_eff = 255;

                ULONG off = 0;
                while (off + sizeof(DWORD) * 2 <= req) {
                    auto* cs = reinterpret_cast<const SYSTEM_CPU_SET_INFORMATION*>(buf.data() + off);
                    if (cs->Size == 0 || cs->Size > req - off) break;
                    if (cs->Type == CpuSetInformation) {
                        CpuRow r{};
                        r.id    = cs->CpuSet.Id;
                        r.group = cs->CpuSet.Group;
                        r.lp    = cs->CpuSet.LogicalProcessorIndex;
                        r.core  = cs->CpuSet.CoreIndex;
                        r.eff   = cs->CpuSet.EfficiencyClass;
                        r.l3_kb = LookupL3Kb(l3_groups, r.group, r.lp);
                        if (r.eff > max_eff) max_eff = r.eff;
                        if (r.eff < min_eff) min_eff = r.eff;
                        rows.push_back(r);
                    }
                    off += cs->Size;
                }

                if (!rows.empty()) {
                    g_topo.logical_cpus = static_cast<uint32_t>(rows.size());
                }
                g_topo.is_hybrid_p_e = (max_eff > min_eff);
                for (const auto& r : rows) {
                    if (max_l3 > 0 && r.l3_kb == 0) {
                        g_topo.has_soc_lpe = true;
                        break;
                    }
                }

                std::vector<uint32_t> perf_core_keys;
                std::vector<uint32_t> bg_core_keys;
                uint32_t lpe_count = 0;

                if (IsAsymmetricTopology()) {
                    uint64_t perf_mask = 0;
                    for (const auto& r : rows) {
                        const uint32_t core_key = (static_cast<uint32_t>(r.group) << 8) | static_cast<uint32_t>(r.core);
                        if (g_topo.has_soc_lpe && r.l3_kb == 0) {
                            // Exclude zero-L3 SoC LP-E cores completely from g_bg_sets to prevent starvation.
                            ++lpe_count;
                            continue;
                        }
                        bool is_perf = true;
                        if (g_topo.is_asymmetric_l3 && r.l3_kb != max_l3) is_perf = false;
                        if (g_topo.is_hybrid_p_e && r.eff != max_eff)     is_perf = false;
                        if (is_perf) {
                            g_perf_sets.push_back(r.id);
                            perf_core_keys.push_back(core_key);
                            if (r.group == 0 && r.lp < 64) {
                                perf_mask |= (1ULL << r.lp);
                            } else {
                                g_perf_spans_multi_group = true;
                            }
                        } else {
                            g_bg_sets.push_back(r.id);
                            bg_core_keys.push_back(core_key);
                        }
                    }
                    if (!g_perf_spans_multi_group) {
                        DWORD_PTR proc_mask = 0, sys_mask = 0;
                        if (GetProcessAffinityMask(GetCurrentProcess(), &proc_mask, &sys_mask) && proc_mask != 0) {
                            perf_mask &= static_cast<uint64_t>(proc_mask);
                        }
                        g_perf_affinity_mask = perf_mask;
                    } else {
                        g_perf_affinity_mask = 0;
                    }
                } else {
                    for (const auto& r : rows) {
                        const uint32_t core_key = (static_cast<uint32_t>(r.group) << 8) | static_cast<uint32_t>(r.core);
                        perf_core_keys.push_back(core_key);
                    }
                }

                auto count_unique_cores = [](std::vector<uint32_t>& keys) -> uint32_t {
                    std::sort(keys.begin(), keys.end());
                    keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
                    return static_cast<uint32_t>(keys.size());
                };

                g_topo.perf_cpu_set_count = static_cast<uint32_t>(g_perf_sets.size());
                g_topo.bg_cpu_set_count   = static_cast<uint32_t>(g_bg_sets.size());
                g_topo.perf_phys_cores    = count_unique_cores(perf_core_keys);
                g_topo.bg_phys_cores      = count_unique_cores(bg_core_keys);
                g_topo.lpe_cpu_set_count  = lpe_count;
            }
        }
    }

    _snprintf_s(g_topo.summary, sizeof(g_topo.summary), _TRUNCATE,
                "CPUs=%u, L3=%u/%u KB, X3D=%d, HybridPE=%d, LPE=%d, Perf=%u(%uP), Bg=%u(%uP), LPESets=%u, PerfMask=0x%llX, FastPDEP=%d, WAITPKG=%d, LP2M=%d, Proton=%d, Deck=%d, EcoQoS_Off=%d",
                g_topo.logical_cpus, g_topo.min_l3_kb, g_topo.max_l3_kb,
                g_topo.is_asymmetric_l3 ? 1 : 0, g_topo.is_hybrid_p_e ? 1 : 0,
                g_topo.has_soc_lpe ? 1 : 0,
                g_topo.perf_cpu_set_count, g_topo.perf_phys_cores,
                g_topo.bg_cpu_set_count, g_topo.bg_phys_cores,
                g_topo.lpe_cpu_set_count,
                static_cast<unsigned long long>(g_perf_affinity_mask),
                g_topo.has_fast_pdep ? 1 : 0,
                g_topo.has_waitpkg ? 1 : 0,
                g_topo.large_pages_ready ? 1 : 0,
                g_topo.is_wine_proton ? 1 : 0,
                g_topo.is_steam_deck ? 1 : 0,
                g_topo.eco_qos_disabled ? 1 : 0);

    g_init_state.store(2, std::memory_order_release);
}

static std::atomic<int>    g_lp_probe_state{0};
static std::atomic<bool>   g_lp_ready_atomic{false};
static std::atomic<size_t> g_lp_min_atomic{0};

bool EnsureLargePagesPrivilege() {
    InitOsTune();
    int st = g_lp_probe_state.load(std::memory_order_acquire);
    if (st == 2) {
        return g_lp_ready_atomic.load(std::memory_order_acquire) &&
               g_lp_min_atomic.load(std::memory_order_acquire) > 0u;
    }
    int expected = 0;
    if (g_lp_probe_state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
        bool ready = false;
        size_t lp_min = g_topo.large_page_min;
        if (!g_topo.is_wine_proton) {
            ready = TryEnableLargePagePrivilege(lp_min);
        }
        g_topo.large_pages_ready = ready;
        g_topo.large_page_min    = lp_min;
        g_lp_ready_atomic.store(ready, std::memory_order_release);
        g_lp_min_atomic.store(lp_min, std::memory_order_release);
        g_lp_probe_state.store(2, std::memory_order_release);
    } else {
        while (g_lp_probe_state.load(std::memory_order_acquire) != 2) {
            YieldProcessor();
        }
    }
    return g_lp_ready_atomic.load(std::memory_order_acquire) &&
           g_lp_min_atomic.load(std::memory_order_acquire) > 0u;
}

bool CanUseLargePages() {
    return EnsureLargePagesPrivilege();
}

size_t GetLargePageMinBytes() {
    InitOsTune();
    const size_t atomic_min = g_lp_min_atomic.load(std::memory_order_acquire);
    return (atomic_min != 0u) ? atomic_min : g_topo.large_page_min;
}

bool PatchAppRunAffinityCall(uintptr_t host_base, uintptr_t call_site_rva) {
    if (g_apprun_patched) return true;
    if (host_base == 0 || call_site_rva == 0) return false;

    const uintptr_t target_addr = host_base + call_site_rva;
    unsigned char cur[6]{};
    if (!perf_hook::SafeReadBytes(target_addr, cur, 6) || cur[0] != 0xFF || cur[1] != 0x15) {
        return false;
    }

    static constexpr unsigned char kNop6[6] = { 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };
    if (!perf_hook::InstallCodeBytesPatch("AppRun_SetThreadAffinityMask_NOP", target_addr, cur, kNop6, 6)) {
        return false;
    }

    g_apprun_patch_addr = target_addr;
    g_apprun_patched = true;
    return true;
}

void RestoreAppRunAffinityCall() {
    if (!g_apprun_patched || g_apprun_patch_addr == 0) return;

    perf_hook::UninstallPatchByTarget(g_apprun_patch_addr);
    g_apprun_patched = false;
    g_apprun_patch_addr = 0;
}

bool IsAppRunAffinityPatched() {
    return g_apprun_patched;
}

void SteerSimThreadToPerfCores(bool hard_pin_perf) {
    InitOsTune();
    if (g_topo.is_wine_proton) {
        hard_pin_perf = false;
    }
    HANDLE cur_thr = GetCurrentThread();
    DWORD_PTR proc_mask = 0, sys_mask = 0;
    if (GetProcessAffinityMask(GetCurrentProcess(), &proc_mask, &sys_mask) && proc_mask != 0) {
        SetThreadAffinityMask(cur_thr, proc_mask);

        if (!g_perf_spans_multi_group && hard_pin_perf && g_perf_affinity_mask != 0 && IsAsymmetricTopology()) {
            DWORD_PTR target_mask = static_cast<DWORD_PTR>(g_perf_affinity_mask) & proc_mask;
            if (target_mask != 0) {
                SetThreadAffinityMask(cur_thr, target_mask);
            }
        }
    } else {
        GROUP_AFFINITY ga{};
        if (GetThreadGroupAffinity(cur_thr, &ga)) {
            DWORD grp_cpus = GetActiveProcessorCount(ga.Group);
            if (grp_cpus > 0) {
                KAFFINITY full_mask = (grp_cpus >= 64u)
                    ? ~static_cast<KAFFINITY>(0)
                    : ((static_cast<KAFFINITY>(1) << grp_cpus) - 1u);
                if (full_mask != 0 && ga.Mask != full_mask) {
                    ga.Mask = full_mask;
                    SetThreadGroupAffinity(cur_thr, &ga, nullptr);
                }
            }
        }
    }

    if (g_pSetThreadCpuSets && !g_perf_sets.empty()) {
        g_pSetThreadCpuSets(cur_thr, g_perf_sets.data(), static_cast<ULONG>(g_perf_sets.size()));
    }
}

void SteerBackgroundThreadToEfficiencyCores() {
    InitOsTune();
    if (!g_pSetThreadCpuSets || g_bg_sets.empty()) return;
    g_pSetThreadCpuSets(GetCurrentThread(), g_bg_sets.data(), static_cast<ULONG>(g_bg_sets.size()));
}

bool SteerThreadHandleToPerfCores(void* hThread, bool hard_pin_perf) {
    InitOsTune();
    if (g_topo.is_wine_proton) {
        hard_pin_perf = false;
    }
    HANDLE h = hThread ? static_cast<HANDLE>(hThread) : GetCurrentThread();
    bool ok = false;

    if (hard_pin_perf && !g_perf_spans_multi_group && g_perf_affinity_mask != 0 && IsAsymmetricTopology()) {
        DWORD_PTR proc_mask = 0, sys_mask = 0;
        if (GetProcessAffinityMask(GetCurrentProcess(), &proc_mask, &sys_mask) && proc_mask != 0) {
            DWORD_PTR target_mask = static_cast<DWORD_PTR>(g_perf_affinity_mask) & proc_mask;
            if (target_mask != 0 && SetThreadAffinityMask(h, target_mask) != 0) {
                ok = true;
            }
        }
    }

    if (g_pSetThreadCpuSets && !g_perf_sets.empty()) {
        if (g_pSetThreadCpuSets(h, g_perf_sets.data(), static_cast<ULONG>(g_perf_sets.size())) != FALSE) {
            ok = true;
        }
    }
    return ok;
}

bool SteerThreadHandleToEfficiencyCores(void* hThread) {
    InitOsTune();
    HANDLE h = hThread ? static_cast<HANDLE>(hThread) : GetCurrentThread();
    if (!g_pSetThreadCpuSets || g_bg_sets.empty()) return false;
    return g_pSetThreadCpuSets(h, g_bg_sets.data(), static_cast<ULONG>(g_bg_sets.size())) != FALSE;
}

uint64_t GetPerfAffinityMask() {
    return g_perf_affinity_mask;
}

uint32_t GetRecommendedParForWorkers() {
    InitOsTune();
    uint32_t active_cpus = 0;
    if (IsAsymmetricTopology() && g_topo.perf_cpu_set_count > 0) {
        active_cpus = g_topo.perf_cpu_set_count;
        if (!g_perf_spans_multi_group && g_perf_affinity_mask != 0) {
            uint32_t mask_bits = PopCount64Portable(g_perf_affinity_mask);
            if (mask_bits > 0 && mask_bits < active_cpus) {
                active_cpus = mask_bits;
            }
        }
    } else {
        active_cpus = (g_topo.logical_cpus > 0) ? g_topo.logical_cpus : eng::cpu::GetCpuFeatures().logical_cpus;
        DWORD_PTR proc_mask = 0, sys_mask = 0;
        if (active_cpus <= 64u &&
            GetProcessAffinityMask(GetCurrentProcess(), &proc_mask, &sys_mask) && proc_mask != 0) {
            uint32_t mask_bits = PopCount64Portable(static_cast<uint64_t>(proc_mask));
            if (mask_bits > 0 && mask_bits < active_cpus) {
                active_cpus = mask_bits;
            }
        }
    }

    uint32_t total_threads = std::clamp(active_cpus, 1u, 12u);
    uint32_t workers = (total_threads > 1u) ? (total_threads - 1u) : 0u;
    if (g_topo.is_steam_deck && workers > 3u) {
        workers = 3u;
    }
    return workers;
}

bool DisableBackgroundTimerThrottleAndBoostPriority() noexcept {
    bool timer_disabled = false;
    const bool eco_disabled = DisableEcoQos(&timer_disabled);
    const bool prio_boosted = (SetPriorityClass(GetCurrentProcess(), ABOVE_NORMAL_PRIORITY_CLASS) != FALSE);
    return prio_boosted || timer_disabled || eco_disabled;
}

int32_t ComputeSafeNormalWorkerCap(const CpuTopologyInfo& topo) {
    const bool asym = topo.is_hybrid_p_e || topo.is_asymmetric_l3 || topo.has_soc_lpe;
    if (asym && topo.perf_cpu_set_count >= 2u) {
        // Reserve 1 P-Core for Main Thread when >= 5 perf threads exist (e.g., 8P -> 7 workers + 1 Main)
        const int32_t target = (topo.perf_cpu_set_count >= 5u)
            ? static_cast<int32_t>(topo.perf_cpu_set_count - 1u)
            : static_cast<int32_t>(topo.perf_cpu_set_count);
        return std::clamp<int32_t>(target, 4, 16);
    }
    const uint32_t logical = topo.logical_cpus > 0u ? topo.logical_cpus : 8u;
    if (topo.is_steam_deck) {
        return std::clamp<int32_t>(static_cast<int32_t>(logical / 2u), 2, 4);
    }
    return std::clamp<int32_t>(static_cast<int32_t>(logical), 4, 12);
}

WorkerCapRecommendation RecommendOptimalWorkers(const CpuTopologyInfo& topo,
                                                uint32_t requested_normal,
                                                uint32_t requested_low) noexcept {
    const uint32_t logical = (topo.logical_cpus > 0u) ? topo.logical_cpus : 1u;
    uint32_t normal_cap = 1u;

    if (topo.is_asymmetric_l3) {
        // Asymmetric dual-CCD X3D (e.g. 7950X3D / 9950X3D): pin Main + workers inside 96MB V-Cache CCD0.
        const uint32_t perf_logical = (topo.perf_cpu_set_count > 0u)
            ? topo.perf_cpu_set_count
            : ((logical > 1u) ? (logical / 2u) : 1u);
        normal_cap = (perf_logical > 1u) ? (perf_logical - 1u) : 1u;
    } else if (topo.is_hybrid_p_e) {
        // Intel Hybrid P+E with unified L3 (e.g. Arrow Lake 8P+16E -> 7P + 9E = 16, -10.42s vs 12).
        const uint32_t non_lpe_from_sets = topo.perf_cpu_set_count + topo.bg_cpu_set_count;
        const uint32_t total_non_lpe = (non_lpe_from_sets > 0u)
            ? non_lpe_from_sets
            : ((logical > topo.lpe_cpu_set_count) ? (logical - topo.lpe_cpu_set_count) : logical);
        const uint32_t avail = (total_non_lpe > 1u) ? (total_non_lpe - 1u) : 1u;
        normal_cap = std::min<uint32_t>(16u, avail);
    } else if (topo.max_l3_kb >= 65536u && logical <= 16u) {
        // AMD Single-CCD 96MB X3D (e.g. 5800X3D / 7800X3D / 9800X3D): unified V-Cache, leave 2 threads headroom.
        const uint32_t avail = (logical > 2u) ? (logical - 2u) : 1u;
        normal_cap = std::min<uint32_t>(14u, avail);
    } else if (logical > 16u) {
        // AMD Dual-CCD symmetric non-X3D (e.g. 7950X / 9950X): cap at 12 to avoid Infinity Fabric thrash.
        normal_cap = 12u;
    } else {
        // General fallback
        const uint32_t avail = (logical > 1u) ? (logical - 1u) : 1u;
        normal_cap = std::min<uint32_t>(12u, avail);
    }

    WorkerCapRecommendation rec{};
    rec.normal_workers = std::min<uint32_t>(requested_normal, normal_cap);
    rec.low_workers    = std::min<uint32_t>(2u, requested_low);
    return rec;
}

bool ShouldDisableWorkerSpinHold(const CpuTopologyInfo& topo) {
    return topo.is_hybrid_p_e || topo.is_asymmetric_l3 || topo.has_soc_lpe || topo.is_steam_deck;
}

const CpuTopologyInfo& GetTopologyInfo() {
    return g_topo;
}

}
