#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>
#include <immintrin.h>
#include "os_tune.h"
#include "cpu_features.h"
#include "hook_util.h"
#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <vector>

namespace eng::os {

namespace {

CpuTopologyInfo         g_topo{};
std::atomic<int>        g_init_state{0}; // 0=uninit, 1=initializing, 2=done
std::atomic<int>        g_lp_probe_state{0};
std::atomic<bool>       g_lp_ready_atomic{false};
std::atomic<size_t>     g_lp_min_atomic{0};
std::vector<ULONG>      g_perf_sets;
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

std::atomic<uintptr_t> g_rtl_dll_shutdown_fn{0u};
std::atomic<uintptr_t> g_wine_get_version_fn{0u};

uintptr_t ResolveWineGetVersionAddr() noexcept {
    uintptr_t p = g_wine_get_version_fn.load(std::memory_order_acquire);
    if (p == 0u) {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        void* sym = ntdll ? reinterpret_cast<void*>(GetProcAddress(ntdll, "wine_get_version")) : nullptr;
        p = sym ? reinterpret_cast<uintptr_t>(sym) : 1u;
        g_wine_get_version_fn.store(p, std::memory_order_release);
    }
    return p;
}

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
    static alignas(64) volatile uint32_t s_waitpkg_dummy = 0u;
    __try {
        _umonitor(const_cast<uint32_t*>(&s_waitpkg_dummy));
        const uint64_t deadline = __rdtsc() + 64ULL;
        (void)_umwait(1u, deadline);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

uint64_t EstimateTscKhz(int max_leaf) noexcept {
    int regs[4]{};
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
    if (max_leaf >= 0x16) {
        __cpuidex(regs, 0x16, 0);
        const uint64_t base_mhz = static_cast<uint32_t>(regs[0]) & 0xFFFFu;
        if (base_mhz >= 100ULL && base_mhz <= 20000ULL) {
            return base_mhz * 1000ULL;
        }
    }
    // Fallback: loader-lock-safe ~200us QPC vs __rdtsc() calibration (no Sleep).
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
    if (IsWineEnvironment()) {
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

bool IsDllShutdownInProgress() noexcept {
    using FnRtlDllShutdownInProgress = BOOLEAN(NTAPI*)(void);
    uintptr_t p = g_rtl_dll_shutdown_fn.load(std::memory_order_acquire);
    if (p == 0u) {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        void* sym = ntdll ? reinterpret_cast<void*>(GetProcAddress(ntdll, "RtlDllShutdownInProgress")) : nullptr;
        p = sym ? reinterpret_cast<uintptr_t>(sym) : 1u;
        g_rtl_dll_shutdown_fn.store(p, std::memory_order_release);
    }
    if (p == 1u) return false;
    return reinterpret_cast<FnRtlDllShutdownInProgress>(p)() != 0;
}

bool IsWineEnvironment() noexcept {
    return ResolveWineGetVersionAddr() != 1u;
}

const char* GetWineVersion() noexcept {
    using FnWineGetVersion = const char*(__cdecl*)(void);
    const uintptr_t p = ResolveWineGetVersionAddr();
    if (p == 1u) return nullptr;
    return reinterpret_cast<FnWineGetVersion>(p)();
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
    g_lp_min_atomic.store(init_lp_min, std::memory_order_release);

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (k32) {
        g_pGetCpuSets       = reinterpret_cast<FnGetSystemCpuSetInformation>(GetProcAddress(k32, "GetSystemCpuSetInformation"));
        g_pSetThreadCpuSets = reinterpret_cast<FnSetThreadSelectedCpuSets>(GetProcAddress(k32, "SetThreadSelectedCpuSets"));
    }

    std::vector<L3GroupMask> l3_groups;
    DetectL3Caches(l3_groups);
    uint32_t max_l3 = 0, min_l3 = 0xFFFFFFFFu;
    uint32_t valid_l3_domains = 0u;
    uint32_t primary_ccd_logical = 0u;
    for (const auto& m : l3_groups) {
        if (m.size_kb > 0u) {
            ++valid_l3_domains;
            if (m.size_kb > max_l3) {
                max_l3 = m.size_kb;
                primary_ccd_logical = PopCount64Portable(static_cast<uint64_t>(m.mask));
            } else if (m.size_kb == max_l3) {
                const uint32_t lp_cnt = PopCount64Portable(static_cast<uint64_t>(m.mask));
                if (lp_cnt > primary_ccd_logical) primary_ccd_logical = lp_cnt;
            }
            if (m.size_kb < min_l3) min_l3 = m.size_kb;
        }
    }
    if (min_l3 == 0xFFFFFFFFu) min_l3 = max_l3;
    g_topo.max_l3_kb         = max_l3;
    g_topo.min_l3_kb         = min_l3;
    g_topo.is_asymmetric_l3  = (max_l3 > 0 && min_l3 > 0 && max_l3 >= min_l3 + (min_l3 / 2u));
    g_topo.ccd_count         = (valid_l3_domains > 0u) ? valid_l3_domains : 1u;
    g_topo.ccd_logical_count = (primary_ccd_logical > 0u) ? primary_ccd_logical : g_topo.logical_cpus;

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

    if (g_topo.ccd_logical_count == 0u) {
        g_topo.ccd_logical_count = (g_topo.ccd_count > 1u && g_topo.logical_cpus >= g_topo.ccd_count)
            ? (g_topo.logical_cpus / g_topo.ccd_count)
            : g_topo.logical_cpus;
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

bool EnsureLargePagesPrivilege() {
    InitOsTune();
    const int st = g_lp_probe_state.load(std::memory_order_acquire);
    if (st == 2) {
        return g_lp_ready_atomic.load(std::memory_order_acquire) &&
               g_lp_min_atomic.load(std::memory_order_acquire) > 0u;
    }
    int expected = 0;
    if (g_lp_probe_state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
        bool ready = false;
        size_t lp_min = g_lp_min_atomic.load(std::memory_order_acquire);
        if (!g_topo.is_wine_proton) {
            ready = TryEnableLargePagePrivilege(lp_min);
        }
        // Never mutate g_topo after InitOsTune() publication; store exclusively into atomic backing flags.
        g_lp_min_atomic.store(lp_min, std::memory_order_release);
        g_lp_ready_atomic.store(ready, std::memory_order_release);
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
    return g_lp_min_atomic.load(std::memory_order_acquire);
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

namespace {

struct UslTopologyModel {
    double   alpha          = 0.06;
    double   beta           = 0.0065;
    double   delta_beta     = 0.0;
    double   e_rho          = 0.62;
    uint32_t max_n          = 1u;
    uint32_t perf_avail     = 1u;
    uint32_t ccd_nc         = 0u;
    bool     hybrid_weighted = false;
    bool     has_ccd_cliff   = false;
};

UslTopologyModel BuildUslTopologyModel(const CpuTopologyInfo& topo,
                                       double serial_alpha,
                                       double coherence_beta_override) noexcept {
    UslTopologyModel m{};
    constexpr double kHybridECoreRho = 0.62;
    const uint32_t logical = (topo.logical_cpus > 0u) ? topo.logical_cpus : 1u;

    double alpha = std::isfinite(serial_alpha) ? serial_alpha : 0.06;
    if (alpha < 0.0)  alpha = 0.0;
    if (alpha > 0.99) alpha = 0.99;
    m.alpha = alpha;
    m.e_rho = kHybridECoreRho;

    const bool dual_ccd_non_hybrid = (!topo.is_hybrid_p_e) &&
                                     (topo.ccd_count >= 2u || topo.is_asymmetric_l3);

    if (topo.is_steam_deck) {
        // Steam Deck (4C/8T Zen 2 APU, 15W TDP): thermal/power-throttling penalty peaks at N=4.
        m.beta  = 0.065;
        m.max_n = std::min<uint32_t>(logical, 8u);
    } else if (topo.is_asymmetric_l3) {
        // Asymmetric dual-CCD X3D (e.g. 7950X3D / 9950X3D): unified 96MB V-Cache CCD0 domain.
        m.beta       = 0.0042;
        m.delta_beta = 0.018;
        const uint32_t perf_logical = (topo.perf_cpu_set_count > 0u)
            ? topo.perf_cpu_set_count
            : ((topo.ccd_logical_count > 0u)
                   ? topo.ccd_logical_count
                   : ((logical > 1u) ? (logical / 2u) : 1u));
        m.ccd_nc        = (perf_logical > 1u) ? (perf_logical - 1u) : 1u;
        m.max_n         = (logical > 1u) ? (logical - 1u) : 1u;
        m.has_ccd_cliff = true;
    } else if (topo.is_hybrid_p_e) {
        // Unified-L3 Hybrid P+E (Intel 12-14th gen HT, Arrow Lake non-HT, AMD Zen4c/5c):
        // Count physical P-cores when E-cores exist so HT P-core systems (e.g. 14700K 8P/16T+12E)
        // allocate 7 uncontested P-cores + 9 E-cores = 16 physical cores instead of cramming 15
        // workers onto 8 HT P-cores while leaving all 12 E-cores idle.
        m.beta = 0.00175;
        const uint32_t perf_units = (topo.bg_phys_cores > 0u && topo.perf_phys_cores > 0u)
            ? topo.perf_phys_cores
            : topo.perf_cpu_set_count;
        const uint32_t bg_units = (topo.bg_phys_cores > 0u)
            ? topo.bg_phys_cores
            : topo.bg_cpu_set_count;
        const uint32_t non_lpe_from_sets = perf_units + bg_units;
        const uint32_t total_non_lpe = (non_lpe_from_sets > 0u)
            ? non_lpe_from_sets
            : ((logical > topo.lpe_cpu_set_count) ? (logical - topo.lpe_cpu_set_count) : logical);
        m.max_n = (total_non_lpe > 1u) ? (total_non_lpe - 1u) : 1u;
        if (perf_units > 0u) {
            m.perf_avail      = (perf_units > 1u) ? (perf_units - 1u) : 1u;
            m.hybrid_weighted = (bg_units > 0u);
        } else if (total_non_lpe > 2u) {
            m.perf_avail      = std::max<uint32_t>(1u, total_non_lpe / 3u);
            m.hybrid_weighted = (m.max_n > m.perf_avail);
        }
        if (m.perf_avail > m.max_n) m.perf_avail = m.max_n;
    } else if (topo.max_l3_kb >= 65536u && logical <= 16u && topo.ccd_count <= 1u) {
        // AMD Single-CCD 96MB X3D (e.g. 5800X3D / 7800X3D / 9800X3D): unified V-Cache, 2T headroom.
        m.beta  = 0.0048;
        m.max_n = (logical > 2u) ? (logical - 2u) : 1u;
    } else if (dual_ccd_non_hybrid || logical > 16u) {
        // AMD Dual-CCD symmetric non-X3D (e.g. 7950X / 9950X): cross-CCD Infinity Fabric cliff.
        m.beta  = 0.0065;
        m.max_n = (logical > 1u) ? (logical - 1u) : 1u;
        if (dual_ccd_non_hybrid) {
            const uint32_t eff_ccds = (topo.ccd_count >= 2u) ? topo.ccd_count : 2u;
            const uint32_t ccd_lp = (topo.ccd_logical_count > 0u)
                ? topo.ccd_logical_count
                : std::max<uint32_t>(1u, logical / eff_ccds);
            m.ccd_nc        = (ccd_lp > 1u) ? (ccd_lp - 1u) : 1u;
            m.delta_beta    = 0.015;
            m.has_ccd_cliff = (m.ccd_nc < m.max_n);
        }
    } else {
        // General uniform desktop/laptop topology.
        m.beta  = 0.0065;
        m.max_n = (logical > 1u) ? (logical - 1u) : 1u;
    }

    if (std::isfinite(coherence_beta_override) && coherence_beta_override > 0.0) {
        m.beta = coherence_beta_override;
    }

    if (m.max_n < 1u)  m.max_n = 1u;
    if (m.max_n > 64u) m.max_n = 64u;
    return m;
}

double EvalUslThroughput(const UslTopologyModel& m, uint32_t n) noexcept {
    const double nd = static_cast<double>(n);
    const double w_eff = m.hybrid_weighted
        ? ((n <= m.perf_avail)
               ? nd
               : (static_cast<double>(m.perf_avail) + m.e_rho * static_cast<double>(n - m.perf_avail)))
        : nd;
    const double cliff = (m.has_ccd_cliff && n > m.ccd_nc)
        ? (2.0 * m.delta_beta * static_cast<double>(m.ccd_nc) * static_cast<double>(n - m.ccd_nc))
        : 0.0;
    const double denom = 1.0 + m.alpha * (nd - 1.0) + m.beta * nd * (nd - 1.0) + cliff;
    return (denom > 0.0) ? (w_eff / denom) : 0.0;
}

} // namespace

uint32_t ComputeUslOptimalWorkers(const CpuTopologyInfo& topo,
                                  double serial_alpha,
                                  double coherence_beta_override) noexcept {
    const UslTopologyModel m = BuildUslTopologyModel(topo, serial_alpha, coherence_beta_override);

    auto pick_best_from_candidates = [&](double n_cont, uint32_t lo_bound, uint32_t hi_bound) noexcept -> uint32_t {
        if (lo_bound > hi_bound) lo_bound = hi_bound;
        uint32_t best_n = lo_bound;
        double   best_c = EvalUslThroughput(m, lo_bound);

        auto try_cand = [&](uint32_t c_n) noexcept {
            if (c_n < lo_bound) c_n = lo_bound;
            if (c_n > hi_bound) c_n = hi_bound;
            const double c_val = EvalUslThroughput(m, c_n);
            if (c_val > best_c) {
                best_c = c_val;
                best_n = c_n;
            }
        };

        try_cand(hi_bound);
        if (std::isfinite(n_cont) && n_cont >= 1.0) {
            const uint32_t fl = (n_cont >= static_cast<double>(hi_bound))
                ? hi_bound
                : static_cast<uint32_t>(std::floor(n_cont));
            const uint32_t cl = (n_cont >= static_cast<double>(hi_bound))
                ? hi_bound
                : static_cast<uint32_t>(std::ceil(n_cont));
            try_cand(fl);
            try_cand(cl);
            if (fl > lo_bound) try_cand(fl - 1u);
            if (cl < hi_bound) try_cand(cl + 1u);
        }
        return best_n;
    };

    if (m.hybrid_weighted && m.perf_avail < m.max_n) {
        const double p = static_cast<double>(m.perf_avail);
        const double p_denom = 1.0 + m.alpha * (p - 1.0) + m.beta * p * (p - 1.0);
        const double rho_min = (p_denom > 0.0)
            ? ((p * (m.alpha + 2.0 * m.beta * p)) / p_denom)
            : 1.0;

        const double n_hom = (m.beta > 0.0) ? std::sqrt((1.0 - m.alpha) / m.beta) : static_cast<double>(m.perf_avail);
        uint32_t best_n = pick_best_from_candidates(n_hom, 1u, m.perf_avail);
        double   best_c = EvalUslThroughput(m, best_n);

        if (m.e_rho > rho_min && m.e_rho > 0.0 && m.beta > 0.0) {
            const double kappa = p * (1.0 - m.e_rho) / m.e_rho;
            const double rad   = kappa * kappa + (1.0 - m.alpha) / m.beta - kappa * (m.alpha - m.beta) / m.beta;
            if (rad > 0.0) {
                const double n_het = -kappa + std::sqrt(rad);
                const uint32_t cand_n = pick_best_from_candidates(n_het, m.perf_avail, m.max_n);
                const double   cand_c = EvalUslThroughput(m, cand_n);
                if (cand_c > best_c) {
                    best_n = cand_n;
                }
            }
        }
        return best_n;
    }

    if (m.has_ccd_cliff && m.ccd_nc < m.max_n) {
        const double n_ccd0 = (m.beta > 0.0) ? std::sqrt((1.0 - m.alpha) / m.beta) : static_cast<double>(m.ccd_nc);
        uint32_t best_n = pick_best_from_candidates(n_ccd0, 1u, m.ccd_nc);
        double   best_c = EvalUslThroughput(m, best_n);

        const double nc = static_cast<double>(m.ccd_nc);
        const double num_cross = (1.0 - m.alpha) - 2.0 * m.delta_beta * nc * nc;
        if (num_cross > 0.0 && m.beta > 0.0) {
            const double n_cross  = std::sqrt(num_cross / m.beta);
            const uint32_t cand_n = pick_best_from_candidates(n_cross, m.ccd_nc, m.max_n);
            const double   cand_c = EvalUslThroughput(m, cand_n);
            if (cand_c > best_c) {
                best_n = cand_n;
            }
        }
        return best_n;
    }

    const double n_opt = (m.beta > 0.0) ? std::sqrt((1.0 - m.alpha) / m.beta) : static_cast<double>(m.max_n);
    return pick_best_from_candidates(n_opt, 1u, m.max_n);
}

OnlineUslIdentifier::OnlineUslIdentifier(const CpuTopologyInfo& topo,
                                         double serial_alpha,
                                         double coherence_beta_override) noexcept {
    Init(topo, serial_alpha, coherence_beta_override);
}

void OnlineUslIdentifier::Init(const CpuTopologyInfo& topo,
                               double serial_alpha,
                               double coherence_beta_override) noexcept {
    topo_ = topo;
    const UslTopologyModel m = BuildUslTopologyModel(topo, serial_alpha, coherence_beta_override);
    prior_alpha_      = m.alpha;
    prior_beta_       = m.beta;
    prior_delta_beta_ = m.delta_beta;
    rho_              = m.e_rho;
    perf_avail_       = m.perf_avail;
    ccd_nc_           = m.ccd_nc;
    max_n_            = m.max_n;
    hybrid_weighted_  = m.hybrid_weighted;
    dual_ccd_         = m.has_ccd_cliff && (m.ccd_nc < m.max_n);
    dim_              = dual_ccd_ ? 4u : 3u;
    center_n_         = ComputeUslOptimalWorkers(topo, serial_alpha, coherence_beta_override);
    if (center_n_ < 1u) center_n_ = 1u;
    if (center_n_ > max_n_) center_n_ = max_n_;
    Reset();
}

void OnlineUslIdentifier::Reset() noexcept {
    safe_upper_n_      = max_n_;
    recommended_n_     = std::min<uint32_t>(center_n_, safe_upper_n_);
    if (recommended_n_ < 1u) recommended_n_ = 1u;
    scale_initialized_ = false;
    converged_         = false;
    baseline_time_     = 0.0;
    norm_innov_sq_sum_ = 0.0;
    n_star_est_        = static_cast<double>(recommended_n_);
    n_star_sd_         = 99.0;
    seen_arms_mask_    = 0ULL;
    sample_count_      = 0u;
    epoch_counter_     = 0u;
    probe_phase_       = 0u;
    probe_anchor_n_    = recommended_n_;
    drift_streak_      = 0u;

    for (uint32_t i = 0u; i < kMaxDim; ++i) {
        theta_[i] = 0.0;
        for (uint32_t j = 0u; j < kMaxDim; ++j) {
            cov_[i][j] = 0.0;
        }
    }
}

void OnlineUslIdentifier::SetECoreSpeedRatio(double rho) noexcept {
    if (std::isfinite(rho) && rho >= 0.15 && rho <= 1.25) {
        rho_ = rho;
        if (scale_initialized_) {
            RecomputeOptimalAndSd();
        }
    }
}

double OnlineUslIdentifier::EffectiveWork(uint32_t n) const noexcept {
    const double nd = static_cast<double>(n);
    if (!hybrid_weighted_ || n <= perf_avail_) {
        return nd;
    }
    return static_cast<double>(perf_avail_) + rho_ * static_cast<double>(n - perf_avail_);
}

void OnlineUslIdentifier::BuildCenteredFeatures(uint32_t n, double out_phi[kMaxDim]) const noexcept {
    const double u = static_cast<double>(n) - static_cast<double>(center_n_);
    out_phi[0] = 1.0;
    out_phi[1] = u;
    out_phi[2] = u * u;
    out_phi[3] = (dual_ccd_ && n > ccd_nc_) ? static_cast<double>(n - ccd_nc_) : 0.0;
}

void OnlineUslIdentifier::InitializePriorState(uint32_t first_n, double first_time) noexcept {
    const double nf = static_cast<double>(first_n);
    const double wf = EffectiveWork(first_n);
    const double cliff_f = (dual_ccd_ && first_n > ccd_nc_)
        ? (2.0 * prior_delta_beta_ * static_cast<double>(ccd_nc_) * static_cast<double>(first_n - ccd_nc_))
        : 0.0;
    const double unit_denom = 1.0 + prior_alpha_ * (nf - 1.0) + prior_beta_ * nf * (nf - 1.0) + cliff_f;
    const double t1_est = (unit_denom > 1e-9) ? ((wf * first_time) / unit_denom) : (wf * first_time);

    const double psi0 = t1_est * (1.0 - prior_alpha_);
    const double psi1 = t1_est * (prior_alpha_ - prior_beta_);
    const double psi2 = t1_est * prior_beta_;
    const double psi3 = dual_ccd_ ? (t1_est * 2.0 * prior_delta_beta_ * static_cast<double>(ccd_nc_)) : 0.0;

    const double n0 = static_cast<double>(center_n_);
    theta_[0] = psi0 + psi1 * n0 + psi2 * n0 * n0;
    theta_[1] = psi1 + 2.0 * psi2 * n0;
    theta_[2] = psi2;
    theta_[3] = psi3;

    // Dimensionless weakly-informative prior covariance (matches R_k = W_eff(N_k)^2):
    // keeps initial estimates regular while allowing real data to dominate within 1-2 probe triplets.
    for (uint32_t i = 0u; i < kMaxDim; ++i) {
        for (uint32_t j = 0u; j < kMaxDim; ++j) {
            cov_[i][j] = 0.0;
        }
    }
    cov_[0][0] = 1.0e5;
    cov_[1][1] = 1.0e4;
    cov_[2][2] = 1.0e3;
    cov_[3][3] = dual_ccd_ ? 1.0e4 : 0.0;

    scale_initialized_ = true;
}

void OnlineUslIdentifier::GetPsi(double out_psi[4]) const noexcept {
    if (!out_psi) return;
    const double n0 = static_cast<double>(center_n_);
    out_psi[2] = theta_[2];
    out_psi[1] = theta_[1] - 2.0 * theta_[2] * n0;
    out_psi[0] = theta_[0] - theta_[1] * n0 + theta_[2] * n0 * n0;
    out_psi[3] = dual_ccd_ ? theta_[3] : 0.0;
}

void OnlineUslIdentifier::RecomputeOptimalAndSd() noexcept {
    double psi[4]{};
    GetPsi(psi);

    const uint32_t upper = (safe_upper_n_ >= 1u) ? safe_upper_n_ : 1u;

    // Discrete optimization over fitted USL throughput C_hat(n) = W_eff(n) / z_hat(n).
    uint32_t best_n = std::min<uint32_t>(recommended_n_, upper);
    if (best_n < 1u) best_n = 1u;
    double best_c = -1.0;

    const bool physical_quad = (psi[0] > 0.0 && psi[2] > 0.0);
    if (physical_quad) {
        for (uint32_t n = 1u; n <= upper; ++n) {
            const double nd    = static_cast<double>(n);
            const double cliff = (dual_ccd_ && n > ccd_nc_) ? (psi[3] * static_cast<double>(n - ccd_nc_)) : 0.0;
            const double z_hat = psi[0] + psi[1] * nd + psi[2] * nd * nd + cliff;
            if (z_hat <= 0.0) continue;
            const double c_hat = EffectiveWork(n) / z_hat;
            if (c_hat > best_c) {
                best_c = c_hat;
                best_n = n;
            }
        }
        if (best_c > 0.0) {
            recommended_n_ = best_n;
        }
    }

    // Continuous scale-invariant estimate N* and Delta-method posterior SD(N*).
    if (physical_quad) {
        double n_cont = std::sqrt(psi[0] / psi[2]);
        double grad[kMaxDim]{};
        const double n0 = static_cast<double>(center_n_);

        if (hybrid_weighted_ && best_n > perf_avail_ && rho_ > 0.0) {
            const double kappa = static_cast<double>(perf_avail_) * (1.0 - rho_) / rho_;
            const double rad   = kappa * kappa + (psi[0] - kappa * psi[1]) / psi[2];
            if (rad > 1e-12) {
                const double s = std::sqrt(rad);
                n_cont = -kappa + s;
                // d(psi0 - kappa*psi1)/d(theta) = [1, -(n0 + kappa), n0^2 + 2*kappa*n0]
                const double inv_2s_psi2 = 1.0 / (2.0 * s * psi[2]);
                grad[0] = inv_2s_psi2;
                grad[1] = -(n0 + kappa) * inv_2s_psi2;
                grad[2] = ((n0 * n0 + 2.0 * kappa * n0) - (psi[0] - kappa * psi[1]) / psi[2]) * inv_2s_psi2;
            } else {
                const double denom = 2.0 * psi[2] * n_cont;
                grad[0] = 1.0 / denom;
                grad[1] = -n0 / denom;
                grad[2] = (n0 * n0 - n_cont * n_cont) / denom;
            }
        } else {
            const double denom = 2.0 * psi[2] * n_cont;
            if (denom > 1e-18) {
                grad[0] = 1.0 / denom;
                grad[1] = -n0 / denom;
                grad[2] = (n0 * n0 - n_cont * n_cont) / denom;
            }
        }

        if (n_cont < 1.0) n_cont = 1.0;
        if (n_cont > static_cast<double>(upper)) n_cont = static_cast<double>(upper);
        n_star_est_ = n_cont;

        const uint32_t distinct_arms = PopCount64Portable(seen_arms_mask_);
        if (sample_count_ >= 9u && distinct_arms >= 3u) {
            // Unbiased Kalman innovation noise variance estimate sigma_T^2 = mean(e_k^2 / s_k).
            const double df = static_cast<double>(sample_count_ > dim_ ? (sample_count_ - dim_) : 1u);
            const double sigma2 = norm_innov_sq_sum_ / df;
            double quad_form = 0.0;
            for (uint32_t i = 0u; i < 3u; ++i) {
                for (uint32_t j = 0u; j < 3u; ++j) {
                    quad_form += grad[i] * cov_[i][j] * grad[j];
                }
            }
            if (quad_form < 0.0) quad_form = 0.0;
            n_star_sd_ = std::sqrt(sigma2 * quad_form);
            if (n_star_sd_ < kConvergenceSdThr) {
                converged_ = true;
            }
        } else {
            n_star_sd_ = 99.0;
        }
    } else {
        n_star_sd_ = 99.0;
    }
}

uint32_t OnlineUslIdentifier::SuggestNextConcurrency() noexcept {
    if (safe_upper_n_ < 1u) safe_upper_n_ = 1u;
    uint32_t cur_rec = std::min<uint32_t>(recommended_n_, safe_upper_n_);
    if (cur_rec < 1u) cur_rec = 1u;

    if (converged_ || safe_upper_n_ <= 2u) {
        ++epoch_counter_;
        probe_phase_ = 0u;
        return cur_rec;
    }

    if (probe_phase_ == 1u) {
        probe_phase_ = 2u;
        ++epoch_counter_;
        if (probe_anchor_n_ > kProbeDelta) {
            return probe_anchor_n_ - kProbeDelta;
        }
        if (probe_anchor_n_ > 1u) {
            return probe_anchor_n_ - 1u;
        }
        return std::min<uint32_t>(safe_upper_n_, probe_anchor_n_ + kProbeDelta);
    }
    if (probe_phase_ == 2u) {
        probe_phase_ = 0u;
        ++epoch_counter_;
        if (probe_anchor_n_ + kProbeDelta <= safe_upper_n_) {
            return probe_anchor_n_ + kProbeDelta;
        }
        if (probe_anchor_n_ + 1u <= safe_upper_n_) {
            return probe_anchor_n_ + 1u;
        }
        if (probe_anchor_n_ > 2u * kProbeDelta) {
            return probe_anchor_n_ - 2u * kProbeDelta;
        }
        return cur_rec;
    }

    const uint32_t slot = epoch_counter_ % kProbePeriod;
    ++epoch_counter_;
    if (slot == 0u) {
        probe_anchor_n_ = cur_rec;
        probe_phase_    = 1u;
        return probe_anchor_n_;
    }
    return cur_rec;
}

void OnlineUslIdentifier::RecordEpochTiming(uint32_t workers, double epoch_time) noexcept {
    if (workers == 0u || !std::isfinite(epoch_time) || epoch_time <= 0.0) return;
    if (workers > 64u) workers = 64u;

    if (!scale_initialized_) {
        InitializePriorState(workers, epoch_time);
    }

    // Track baseline epoch timing at current recommended concurrency for 8% cliff safety abort.
    if (workers == recommended_n_ || workers == probe_anchor_n_) {
        baseline_time_ = (baseline_time_ <= 0.0)
            ? epoch_time
            : (0.875 * baseline_time_ + 0.125 * epoch_time);
    } else if (workers > probe_anchor_n_ && baseline_time_ > 0.0 &&
               epoch_time > baseline_time_ * kCliffAbortRatio) {
        // Hard cliff safety abort: cap concurrency strictly below the offending worker count.
        const uint32_t new_cap = (workers > 1u) ? (workers - 1u) : 1u;
        if (new_cap < safe_upper_n_) {
            safe_upper_n_ = new_cap;
        }
        if (recommended_n_ > safe_upper_n_) {
            recommended_n_ = safe_upper_n_;
        }
        probe_phase_ = 0u;
    }

    if (workers <= 64u) {
        seen_arms_mask_ |= (1ULL << (workers - 1u));
    }

    // Centered Joseph-form Weighted RLS update (z_k = W_eff * T_k, R_k = W_eff^2).
    double phi[kMaxDim]{};
    BuildCenteredFeatures(workers, phi);
    const double w_eff = EffectiveWork(workers);
    const double z_k   = w_eff * epoch_time;
    const double r_k   = w_eff * w_eff;

    double z_pred = 0.0;
    for (uint32_t i = 0u; i < dim_; ++i) {
        z_pred += phi[i] * theta_[i];
    }
    const double innov = z_k - z_pred;

    double p_phi[kMaxDim]{};
    double phi_p_phi = 0.0;
    for (uint32_t i = 0u; i < dim_; ++i) {
        double sum = 0.0;
        for (uint32_t j = 0u; j < dim_; ++j) {
            sum += cov_[i][j] * phi[j];
        }
        p_phi[i]   = sum;
        phi_p_phi += phi[i] * sum;
    }
    const double s_k = phi_p_phi + r_k;
    if (!(s_k > 0.0) || !std::isfinite(s_k)) return;

    // Drift detection once converged: > 3 sigma residual streak re-opens identification.
    if (converged_ && sample_count_ > dim_) {
        const double df     = static_cast<double>(sample_count_ - dim_);
        const double sigma2 = norm_innov_sq_sum_ / df;
        if (sigma2 > 0.0 && (innov * innov) > (9.0 * sigma2 * s_k)) {
            if (++drift_streak_ >= 3u) {
                converged_    = false;
                drift_streak_ = 0u;
                for (uint32_t i = 0u; i < dim_; ++i) {
                    cov_[i][i] += (i == 0u) ? 1.0e4 : 1.0e3;
                }
            }
        } else {
            drift_streak_ = 0u;
        }
    }

    double gain[kMaxDim]{};
    for (uint32_t i = 0u; i < dim_; ++i) {
        gain[i]   = p_phi[i] / s_k;
        theta_[i] += gain[i] * innov;
    }

    // Joseph-form covariance update: P_new = (I - K*phi^T) * P * (I - K*phi^T)^T + R_k * K * K^T.
    // Guarantees numerical symmetry and positive semi-definiteness across arbitrary updates.
    double a_mat[kMaxDim][kMaxDim]{};
    for (uint32_t i = 0u; i < dim_; ++i) {
        for (uint32_t j = 0u; j < dim_; ++j) {
            a_mat[i][j] = ((i == j) ? 1.0 : 0.0) - gain[i] * phi[j];
        }
    }
    double ap[kMaxDim][kMaxDim]{};
    for (uint32_t i = 0u; i < dim_; ++i) {
        for (uint32_t j = 0u; j < dim_; ++j) {
            double sum = 0.0;
            for (uint32_t k = 0u; k < dim_; ++k) {
                sum += a_mat[i][k] * cov_[k][j];
            }
            ap[i][j] = sum;
        }
    }
    double p_new[kMaxDim][kMaxDim]{};
    for (uint32_t i = 0u; i < dim_; ++i) {
        for (uint32_t j = 0u; j < dim_; ++j) {
            double sum = r_k * gain[i] * gain[j];
            for (uint32_t k = 0u; k < dim_; ++k) {
                sum += ap[i][k] * a_mat[j][k];
            }
            p_new[i][j] = sum;
        }
    }
    for (uint32_t i = 0u; i < dim_; ++i) {
        for (uint32_t j = i; j < dim_; ++j) {
            const double sym = 0.5 * (p_new[i][j] + p_new[j][i]);
            cov_[i][j] = sym;
            cov_[j][i] = sym;
        }
    }

    ++sample_count_;
    // Skip the very first sample's innovation from noise-variance sum (it anchored T1).
    if (sample_count_ > 1u) {
        norm_innov_sq_sum_ += (innov * innov) / s_k;
    }

    RecomputeOptimalAndSd();
}

int32_t ComputeSafeNormalWorkerCap(const CpuTopologyInfo& topo) {
    const uint32_t usl_opt = ComputeUslOptimalWorkers(topo);
    const bool asym = topo.is_hybrid_p_e || topo.is_asymmetric_l3 || topo.has_soc_lpe;
    if (asym && topo.perf_cpu_set_count >= 2u) {
        // On hybrid P+E CPUs with real E-cores (e.g. 14700K 8P/16T+12E), cap P-core slots to
        // physical P-cores - 1 (7) so Main Thread gets an uncontested physical P-core and excess
        // normal workers spill cleanly onto E-cores instead of thrashing P-core SMT.
        const uint32_t perf_units = (topo.is_hybrid_p_e && topo.bg_phys_cores > 0u && topo.perf_phys_cores >= 2u)
            ? topo.perf_phys_cores
            : topo.perf_cpu_set_count;
        const uint32_t perf_budget = (perf_units >= 5u)
            ? (perf_units - 1u)
            : perf_units;
        const uint32_t capped = std::min<uint32_t>(usl_opt, perf_budget);
        return std::clamp<int32_t>(static_cast<int32_t>(capped), 4, 16);
    }
    if (topo.is_steam_deck) {
        return std::clamp<int32_t>(static_cast<int32_t>(usl_opt), 2, 4);
    }
    const uint32_t eff = (topo.logical_cpus > 0u) ? usl_opt : 8u;
    return std::clamp<int32_t>(static_cast<int32_t>(eff), 4, 12);
}

WorkerCapRecommendation RecommendOptimalWorkers(const CpuTopologyInfo& topo,
                                                uint32_t requested_normal,
                                                uint32_t requested_low) noexcept {
    const uint32_t logical = (topo.logical_cpus > 0u) ? topo.logical_cpus : 1u;
    uint32_t normal_cap = ComputeUslOptimalWorkers(topo);

    if (topo.is_steam_deck) {
        normal_cap = std::min<uint32_t>(normal_cap, 4u);
    } else if (topo.is_asymmetric_l3) {
        const uint32_t perf_logical = (topo.perf_cpu_set_count > 0u)
            ? topo.perf_cpu_set_count
            : ((logical > 1u) ? (logical / 2u) : 1u);
        const uint32_t ccd_cap = (perf_logical > 1u) ? (perf_logical - 1u) : 1u;
        normal_cap = std::min<uint32_t>(normal_cap, ccd_cap);
    } else if (topo.is_hybrid_p_e) {
        // Intel Hybrid P+E unified L3 empirical cap (e.g. Arrow Lake 8P+16E -> 7P + 9E = 16).
        normal_cap = std::min<uint32_t>(normal_cap, 16u);
    } else if (topo.max_l3_kb >= 65536u && logical <= 16u) {
        normal_cap = std::min<uint32_t>(normal_cap, 14u);
    } else {
        normal_cap = std::min<uint32_t>(normal_cap, 12u);
    }
    if (normal_cap < 1u) normal_cap = 1u;

    WorkerCapRecommendation rec{};
    rec.normal_workers = std::min<uint32_t>(requested_normal, normal_cap);
    rec.low_workers    = std::min<uint32_t>(2u, requested_low);
    return rec;
}

uint32_t ComputeHybridSimWorkerBudget(const OsTopologyInfo& topo,
                                      uint32_t requested_workers) noexcept {
    const uint32_t upper = (requested_workers > 0u && requested_workers < 12u)
        ? requested_workers
        : 12u;

    uint32_t budget = 1u;
    if (topo.is_hybrid_p_e) {
        const uint32_t perf_phys = (topo.perf_phys_cores > 0u)
            ? topo.perf_phys_cores
            : ((topo.perf_cpu_set_count > 0u)
                   ? topo.perf_cpu_set_count
                   : ((topo.logical_cpus > 1u) ? (topo.logical_cpus / 2u) : 1u));
        const uint32_t bg_phys = (topo.bg_phys_cores > 0u)
            ? topo.bg_phys_cores
            : topo.bg_cpu_set_count;

        budget = (perf_phys > 1u) ? (perf_phys - 1u) : 1u;
        if (bg_phys >= 4u) {
            budget += std::min<uint32_t>(4u, bg_phys / 4u);
        }
    } else if (topo.is_asymmetric_l3) {
        const uint32_t perf_phys = (topo.perf_phys_cores > 0u)
            ? topo.perf_phys_cores
            : ((topo.perf_cpu_set_count >= 2u)
                   ? (topo.perf_cpu_set_count / 2u)
                   : ((topo.perf_cpu_set_count > 0u) ? topo.perf_cpu_set_count : 1u));
        budget = (perf_phys > 1u) ? (perf_phys - 1u) : 1u;
    } else {
        uint32_t phys_cores = topo.perf_phys_cores;
        if (phys_cores == 0u) {
            if (topo.logical_cpus >= 8u) {
                phys_cores = topo.logical_cpus / 2u;
            } else {
                phys_cores = (topo.logical_cpus > 0u) ? topo.logical_cpus : 1u;
            }
        }
        budget = (phys_cores > 1u) ? (phys_cores - 1u) : 1u;
    }

    return std::clamp<uint32_t>(budget, 1u, upper);
}

bool ShouldDisableWorkerSpinHold(const CpuTopologyInfo& topo) {
    return topo.is_hybrid_p_e || topo.is_asymmetric_l3 || topo.has_soc_lpe || topo.is_steam_deck;
}

const CpuTopologyInfo& GetTopologyInfo() {
    return g_topo;
}

namespace {
using FnGetDoubleClickTime = UINT(WINAPI*)();
std::atomic<FnGetDoubleClickTime> g_orig_get_dblclick{nullptr};
std::atomic<uint64_t>             g_dblclick_next_tick{0ULL};
std::atomic<uint32_t>             g_dblclick_cached_ms{500u};
std::atomic<uint64_t>             g_dblclick_ttl_ms{5000ULL};

UINT WINAPI DetourGetDoubleClickTimeCached() noexcept {
    const uint64_t now = GetTickCount64();
    if (now < g_dblclick_next_tick.load(std::memory_order_relaxed)) {
        return static_cast<UINT>(g_dblclick_cached_ms.load(std::memory_order_relaxed));
    }
    const FnGetDoubleClickTime orig = g_orig_get_dblclick.load(std::memory_order_acquire);
    const UINT v = orig ? orig() : 500u;
    g_dblclick_cached_ms.store(static_cast<uint32_t>(v), std::memory_order_relaxed);
    g_dblclick_next_tick.store(now + g_dblclick_ttl_ms.load(std::memory_order_relaxed),
                               std::memory_order_release);
    return v;
}
} // namespace

bool InstallGetDoubleClickTimeIatCache(uintptr_t host_base,
                                       uint32_t iat_rva,
                                       uint64_t ttl_ms) noexcept {
    if (!host_base || !iat_rva) return false;
    const uintptr_t slot_addr = host_base + static_cast<uintptr_t>(iat_rva);
    void* prev = nullptr;
    if (!perf_hook::SafeReadBytes(slot_addr, &prev, sizeof(prev)) || !prev) {
        return false;
    }
    if (prev == reinterpret_cast<void*>(&DetourGetDoubleClickTimeCached)) {
        return true;
    }

    const uint64_t effective_ttl = ttl_ms ? ttl_ms : 5000ULL;
    const auto orig_fn = reinterpret_cast<FnGetDoubleClickTime>(prev);
    const UINT init_v  = orig_fn();
    g_dblclick_ttl_ms.store(effective_ttl, std::memory_order_relaxed);
    g_orig_get_dblclick.store(orig_fn, std::memory_order_release);
    g_dblclick_cached_ms.store(static_cast<uint32_t>(init_v), std::memory_order_relaxed);
    g_dblclick_next_tick.store(GetTickCount64() + effective_ttl, std::memory_order_release);

    void* patched_prev = nullptr;
    if (!perf_hook::InstallPtrSlotPatch("IAT!GetDoubleClickTime",
                                        slot_addr,
                                        reinterpret_cast<uintptr_t>(prev),
                                        reinterpret_cast<void*>(&DetourGetDoubleClickTimeCached),
                                        &patched_prev,
                                        false)) {
        void* cur = nullptr;
        return perf_hook::SafeReadBytes(slot_addr, &cur, sizeof(cur)) &&
               cur == reinterpret_cast<void*>(&DetourGetDoubleClickTimeCached);
    }
    if (patched_prev && patched_prev != reinterpret_cast<void*>(&DetourGetDoubleClickTimeCached)) {
        g_orig_get_dblclick.store(reinterpret_cast<FnGetDoubleClickTime>(patched_prev),
                                  std::memory_order_release);
    }
    return true;
}

}
