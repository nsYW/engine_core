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
    uint32_t ccd_count          = 1u;
    uint32_t ccd_logical_count  = 0u;
};

using CpuTopology    = CpuTopologyInfo;
using OsTopologyInfo = CpuTopologyInfo;

struct WorkerCapRecommendation {
    uint32_t normal_workers = 0;
    uint32_t low_workers    = 0;
};

// Loader-Lock safe: detects topology/LargePages and disables Win11 EcoQoS without spawning threads.
void InitOsTune();

bool        IsDllShutdownInProgress() noexcept;
bool        IsWineEnvironment() noexcept;
const char* GetWineVersion() noexcept;

// Dynamically resolves SetProcessInformation (Win7-safe) to disable EcoQoS/timer throttling and boost priority.
bool DisableBackgroundTimerThrottleAndBoostPriority() noexcept;

// Lazily requests SeLockMemoryPrivilege outside DllMain (avoids Loader-Lock RPC/sechost stalls).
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

// Topology-calibrated USL optimal worker solver; coherence_beta_override > 0 overrides calibrated beta.
uint32_t ComputeUslOptimalWorkers(const CpuTopologyInfo& topo,
                                  double serial_alpha = 0.06,
                                  double coherence_beta_override = 0.0) noexcept;

// Online Joseph-form Weighted RLS USL identifier with 1-in-16 paired delta=2 probing and 8% cliff abort.
class OnlineUslIdentifier {
public:
    static constexpr uint32_t kMaxDim           = 4u;
    static constexpr uint32_t kProbePeriod      = 16u;
    static constexpr uint32_t kProbeDelta       = 2u;
    static constexpr double   kCliffAbortRatio  = 1.08;
    static constexpr double   kConvergenceSdThr = 0.5;

    OnlineUslIdentifier() noexcept = default;
    explicit OnlineUslIdentifier(const CpuTopologyInfo& topo,
                                 double serial_alpha = 0.06,
                                 double coherence_beta_override = 0.0) noexcept;

    void Init(const CpuTopologyInfo& topo,
              double serial_alpha = 0.06,
              double coherence_beta_override = 0.0) noexcept;
    void Reset() noexcept;

    void SetECoreSpeedRatio(double rho) noexcept;

    [[nodiscard]] uint32_t SuggestNextConcurrency() noexcept;

    void RecordEpochTiming(uint32_t workers, double epoch_time) noexcept;

    [[nodiscard]] uint32_t RecommendedWorkers() const noexcept { return recommended_n_; }
    [[nodiscard]] double   EstimatedOptimalN() const noexcept { return n_star_est_; }
    [[nodiscard]] double   OptimalNStdDev() const noexcept { return n_star_sd_; }
    [[nodiscard]] bool     IsConverged() const noexcept { return converged_; }
    [[nodiscard]] uint32_t SafeUpperBound() const noexcept { return safe_upper_n_; }
    [[nodiscard]] uint32_t SampleCount() const noexcept { return sample_count_; }
    [[nodiscard]] uint32_t ParameterDim() const noexcept { return dim_; }
    void GetPsi(double out_psi[4]) const noexcept;

private:
    [[nodiscard]] double EffectiveWork(uint32_t n) const noexcept;
    void BuildCenteredFeatures(uint32_t n, double out_phi[kMaxDim]) const noexcept;
    void InitializePriorState(uint32_t first_n, double first_time) noexcept;
    void RecomputeOptimalAndSd() noexcept;

    CpuTopologyInfo topo_{};
    double   prior_alpha_       = 0.06;
    double   prior_beta_        = 0.0065;
    double   prior_delta_beta_  = 0.0;
    double   rho_               = 0.62;
    uint32_t dim_               = 3u;
    uint32_t perf_avail_        = 1u;
    uint32_t ccd_nc_            = 0u;
    uint32_t max_n_             = 1u;
    uint32_t safe_upper_n_      = 1u;
    uint32_t center_n_          = 1u;
    uint32_t recommended_n_     = 1u;
    bool     hybrid_weighted_   = false;
    bool     dual_ccd_          = false;
    bool     scale_initialized_ = false;
    bool     converged_         = false;

    double   theta_[kMaxDim]{};
    double   cov_[kMaxDim][kMaxDim]{};
    double   baseline_time_     = 0.0;
    double   norm_innov_sq_sum_ = 0.0;
    double   n_star_est_        = 1.0;
    double   n_star_sd_         = 99.0;
    uint64_t seen_arms_mask_    = 0ULL;
    uint32_t sample_count_      = 0u;
    uint32_t epoch_counter_     = 0u;
    uint32_t probe_phase_       = 0u; // 0=idle, 1=probe_low, 2=probe_high
    uint32_t probe_anchor_n_    = 1u;
    uint32_t drift_streak_      = 0u;
};

// Reserves 1 P-Core for the main thread when perf_cpu_set_count >= 5.
int32_t ComputeSafeNormalWorkerCap(const CpuTopologyInfo& topo);

WorkerCapRecommendation RecommendOptimalWorkers(const CpuTopologyInfo& topo,
                                                uint32_t requested_normal,
                                                uint32_t requested_low) noexcept;

// Hybrid-CPU simulation worker budget: reserves 1 physical P-core for Main (perf_phys - 1),
// safely overflows onto E-cores by +min(4, bg_phys / 4) when hybrid P+E with bg_phys >= 4,
// degrades gracefully to (phys_cores - 1) on homogeneous CPUs, and clamps to [1, min(12, requested or 12)].
uint32_t ComputeHybridSimWorkerBudget(const OsTopologyInfo& topo,
                                      uint32_t requested_workers = 0u) noexcept;

// True on hybrid/asymmetric-L3/Steam Deck topologies where worker spin-hold starves the main thread.
bool ShouldDisableWorkerSpinHold(const CpuTopologyInfo& topo);

const CpuTopologyInfo& GetTopologyInfo();

inline bool IsAsymmetricTopology() {
    const auto& t = GetTopologyInfo();
    return t.is_hybrid_p_e || t.is_asymmetric_l3 || t.has_soc_lpe;
}

bool InstallGetDoubleClickTimeIatCache(uintptr_t host_base,
                                       uint32_t iat_rva,
                                       uint64_t ttl_ms = 5000ULL) noexcept;

}


