#pragma once
#include <cstdint>

namespace eu4_ostune {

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
};

// Detects L3 cache / hybrid P+E / LP-E / Proton / BMI2 / LargePages and disables Win11 EcoQoS.
// Safe to call during startup (no threads spawned, no loader-lock unsafe calls).
void InitOsTune();

// Lazily requests SeLockMemoryPrivilege outside DllMain (safe from Loader-Lock RPC/sechost issues).
bool   EnsureLargePagesPrivilege();
bool   CanUseLargePages();
size_t GetLargePageMinBytes();

bool PatchAppRunAffinityCall(uintptr_t host_base, uintptr_t call_site_rva);
void RestoreAppRunAffinityCall();
bool IsAppRunAffinityPatched();

void SteerSimThreadToPerfCores(bool hard_pin_perf = true);

void SteerBackgroundThreadToEfficiencyCores();

uint64_t GetPerfAffinityMask();

uint32_t GetRecommendedParForWorkers();

const CpuTopologyInfo& GetTopologyInfo();

inline bool IsAsymmetricTopology() {
    const auto& t = GetTopologyInfo();
    return t.is_hybrid_p_e || t.is_asymmetric_l3 || t.has_soc_lpe;
}

}

namespace eng {
namespace os = ::eu4_ostune;
}
