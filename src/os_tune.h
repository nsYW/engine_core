#pragma once
#include <cstdint>

namespace eng::os {

struct CpuTopologyInfo {
    uint32_t logical_cpus       = 0;
    uint32_t perf_cpu_set_count = 0;
    uint32_t bg_cpu_set_count   = 0;
    uint32_t max_l3_kb          = 0;
    uint32_t min_l3_kb          = 0;
    bool     is_asymmetric_l3   = false;
    bool     is_hybrid_p_e      = false;
    bool     has_soc_lpe        = false;
    bool     is_wine_proton     = false;
    bool     is_steam_deck      = false;
    bool     has_fast_pdep      = false;
    bool     large_pages_ready  = false;
    size_t   large_page_min     = 0;
    bool     eco_qos_disabled   = false;
    char     summary[256]       = {};
    uint32_t perf_phys_cores    = 0;
    uint32_t bg_phys_cores      = 0;
    uint32_t lpe_cpu_set_count  = 0;
    bool     has_waitpkg        = false;
    uint64_t tsc_khz            = 0;
};

using CpuTopology = CpuTopologyInfo;

struct WorkerCapRecommendation {
    uint32_t normal_workers = 0;
    uint32_t low_workers    = 0;
};

// Detects L3 cache / hybrid P+E / LP-E / Proton / BMI2 / LargePages and disables Win11 EcoQoS.
// Safe to call during startup (no threads spawned, no loader-lock unsafe calls).
void InitOsTune();

// Dynamically resolves SetProcessInformation (Win7-safe IAT) to disable Win11 ProcessPowerThrottling
// (EcoQoS + IGNORE_TIMER_RESOLUTION) and boosts process priority to ABOVE_NORMAL_PRIORITY_CLASS
// so background/minimized Speed-5 runs do not suffer timer/EcoQoS/foreground-boost starvation.
bool DisableBackgroundTimerThrottleAndBoostPriority() noexcept;

// Lazily requests SeLockMemoryPrivilege outside DllMain (safe from Loader-Lock RPC/sechost issues).
bool   EnsureLargePagesPrivilege();
bool   CanUseLargePages();
size_t GetLargePageMinBytes();

bool PatchAppRunAffinityCall(uintptr_t host_base, uintptr_t call_site_rva);
void RestoreAppRunAffinityCall();
bool IsAppRunAffinityPatched();

void SteerSimThreadToPerfCores(bool hard_pin_perf = true);

void SteerBackgroundThreadToEfficiencyCores();

// Cross-thread-handle soft CPU-Set steering across any Processor Group (never modifies thread priority).
bool SteerThreadHandleToPerfCores(void* hThread, bool hard_pin_perf = false);
bool SteerThreadHandleToEfficiencyCores(void* hThread);

uint64_t GetPerfAffinityMask();

uint32_t GetRecommendedParForWorkers();

// Reserves 1 P-Core for Main Thread on hybrid/asymmetric CPUs (perf_cpu_set_count >= 5)
// to prevent P-Core worker preemption of the simulation main loop.
int32_t ComputeSafeNormalWorkerCap(const CpuTopologyInfo& topo);

// Multi-architecture topology-aware worker cap recommendation:
// - Asymmetric dual-CCD X3D (is_asymmetric_l3): max(1, perf_logical - 1) inside 96MB V-Cache CCD0
// - Intel Hybrid P+E unified L3 (is_hybrid_p_e): min(16, total_non_lpe - 1) (e.g. 7P + 9E = 16)
// - AMD Single-CCD 96MB X3D (!is_asymmetric_l3 && !is_hybrid_p_e && max_l3_kb >= 65536 && logical <= 16): min(14, logical - 2)
// - AMD Dual-CCD symmetric non-X3D (logical > 16 && !is_hybrid_p_e && !is_asymmetric_l3): 12
// - General fallback: min(12, max(1, logical - 1))
// - Low-priority workers: min(2, requested_low)
WorkerCapRecommendation RecommendOptimalWorkers(const CpuTopologyInfo& topo,
                                                uint32_t requested_normal,
                                                uint32_t requested_low) noexcept;

// Returns true on hybrid P+E, asymmetric-L3 X3D, or Steam Deck where active worker
// spin-hold steals P-Core / power budget from the serial main thread.
bool ShouldDisableWorkerSpinHold(const CpuTopologyInfo& topo);

const CpuTopologyInfo& GetTopologyInfo();

inline bool IsAsymmetricTopology() {
    const auto& t = GetTopologyInfo();
    return t.is_hybrid_p_e || t.is_asymmetric_l3 || t.has_soc_lpe;
}

}


