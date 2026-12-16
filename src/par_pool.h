#pragma once
#include <atomic>
#include <cstdint>

namespace eng::par {

struct PoolConfig {
    int32_t  max_threads         = 0;
    bool     hard_pin_perf_cores = false;
    bool     single_thread_mode  = false;
    uint32_t spin_window_us      = 150u;
    uint32_t inline_threshold    = 16u;
};

using IndexedTaskFn = void(*)(void* ctx, int32_t index, std::atomic<int32_t>* cancel_flag);
using MsvcDoCallFn  = void(__fastcall*)(void* impl, const int32_t* idx_ptr, int32_t** cancel_ptr_ptr);

enum class DispatchResult : uint8_t {
    Parallel  = 0,
    Inline    = 1,
    Busy      = 2
};

class DeterministicPool {
public:
    static constexpr uint32_t kMaxWorkers = 31u;

    DeterministicPool() = default;
    ~DeterministicPool();

    DeterministicPool(const DeterministicPool&) = delete;
    DeterministicPool& operator=(const DeterministicPool&) = delete;

    void Configure(const PoolConfig& cfg);
    uint32_t ComputeTargetWorkerCount() const;

    // Lazily spawns worker threads on first parallel dispatch (never call inside DllMain).
    void EnsureStarted();

    DispatchResult Dispatch(int32_t start, int32_t count, void* ctx, IndexedTaskFn fn);

    DispatchResult DispatchWithThreshold(int32_t start, int32_t count, uint32_t inline_threshold, void* ctx, IndexedTaskFn fn);

    DispatchResult DispatchOrInline(int32_t start, int32_t count, void* ctx, IndexedTaskFn fn);

    DispatchResult DispatchMsvcDoCall(int32_t start, int32_t count, void* impl, MsvcDoCallFn do_call);

    // Set join_workers=true ONLY outside DllMain (e.g. stack/heap-owned pools or unit tests) to avoid UAF.
    // Inside DllMain(DLL_PROCESS_DETACH), pass join_workers=false to avoid OS Loader Lock deadlock.
    void Shutdown(bool process_terminating, bool join_workers = false);

    uint32_t ActiveWorkers() const noexcept { return worker_count_; }
    uint32_t MaxShardCount() const noexcept { return worker_count_ + 1u; }
    bool     UsingWaitOnAddress() const noexcept { return use_wait_on_addr_; }
    bool     UsingWaitpkg() const noexcept { return use_waitpkg_; }

    static uint32_t CurrentWorkerIndex() noexcept;

private:
    struct WorkerStartParam {
        DeterministicPool* pool       = nullptr;
        uint32_t           worker_idx = 0u;
    };

    // 64B-spaced heap-allocated per-worker 64-bit range-split deque: {end:32, start:32}
    struct WorkerRangeSlot {
        std::atomic<uint64_t> range{0ULL};
        uint8_t               pad[56]{};
    };

    // 64B-spaced heap-allocated per-worker Waiter node for Dekker 2PC NonblockingEventCount
    struct WorkerWaiter {
        std::atomic<uint32_t> state{0u};          // 0=idle, 1=waiting, 2=signaled
        uint32_t              next_idx{0xFFFFFFFFu};
        uint8_t               pad[56]{};
    };

    enum class JobMode : uint8_t {
        IndexedCallback = 0,
        MsvcDoCall      = 1
    };

    struct Job {
        JobMode       mode      = JobMode::IndexedCallback;
        void*         ctx       = nullptr;
        IndexedTaskFn indexed   = nullptr;
        MsvcDoCallFn  do_call   = nullptr;
        int32_t       start     = 0;
        int32_t       end       = 0;
        int32_t       count     = 0;
        int32_t       num_total = 1;
    };

    struct alignas(128) SharedState {
        alignas(128) Job job{};
        alignas(128) std::atomic<int32_t>  next_idx{0};
        alignas(128) std::atomic<uint32_t> job_gen{0};
        alignas(128) std::atomic<uint32_t> done_cnt{0};
        alignas(128) std::atomic<int32_t>  cancel_flag{0};
        alignas(128) std::atomic<uint32_t> shutdown_flag{0};
        // Dekker 2PC NonblockingEventCount: bits[0..15]=prewaiter, [16..31]=waiter, [32..63]=epoch
        alignas(128) std::atomic<uint64_t> ec_state{0ULL};
        // Tagged Treiber stack of parked WorkerWaiter indices: bits[0..31]=head_idx, [32..63]=aba_tag
        alignas(128) std::atomic<uint64_t> waiter_stack{0x00000000FFFFFFFFULL};
        alignas(128) std::atomic<uint32_t> active_owner{0};
    };

    static unsigned long __stdcall WorkerThreadEntry(void* param);
    void WorkerLoop(uint32_t worker_idx);
    void RunDynamicSlice(uint32_t shard_idx);
    void ExecuteRange(const Job& j, int32_t rel_lo, int32_t rel_hi);
    uint32_t EcPrepareWait() noexcept;
    void EcCancelWait() noexcept;
    void EcCommitWait(uint32_t waiter_slot, uint32_t expected_epoch) noexcept;
    void EcNotify(uint32_t max_wake) noexcept;
    void WakeAllWorkers();
    void ParkWorkerUntilGenChanges(uint32_t worker_idx, uint32_t last_gen);
    void FreeAuxBuffers() noexcept;
    DispatchResult DispatchImpl(const Job& job, uint32_t inline_threshold);

    PoolConfig            cfg_{};
    SharedState           state_{};
    void*                 worker_handles_[kMaxWorkers]{};
    WorkerStartParam      worker_params_[kMaxWorkers]{};
    WorkerRangeSlot*      range_deques_ = nullptr;
    WorkerWaiter*         waiters_      = nullptr;
    uint32_t              worker_count_ = 0u;
    std::atomic<uint32_t> init_state_{0u};
    int64_t               qpc_spin_ticks_ = 1;
    uint64_t              tsc_per_us_     = 3500ULL;
    bool                  use_wait_on_addr_ = false;
    bool                  use_waitpkg_      = false;
    bool                  aux_safe_to_free_ = true;
    void*                 srw_storage_ = nullptr;
    void*                 cv_storage_  = nullptr;
};

}
