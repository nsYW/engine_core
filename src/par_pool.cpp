#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <immintrin.h>

#include "par_pool.h"
#include "os_tune.h"
#include "fpu_guard.h"

#include <algorithm>

namespace eng::par {

namespace {

using FnWaitOnAddress    = BOOL(WINAPI*)(volatile VOID* Address, PVOID CompareAddress, SIZE_T AddressSize, DWORD dwMilliseconds);
using FnWakeByAddressAll = VOID(WINAPI*)(PVOID Address);

FnWaitOnAddress    g_pWaitOnAddress    = nullptr;
FnWakeByAddressAll g_pWakeByAddressAll = nullptr;
std::atomic<int>   g_synch_probe_state{0};

bool ResolveWaitOnAddressOnce() {
    int st = g_synch_probe_state.load(std::memory_order_acquire);
    if (st == 2) return (g_pWaitOnAddress != nullptr && g_pWakeByAddressAll != nullptr);
    int exp = 0;
    if (g_synch_probe_state.compare_exchange_strong(exp, 1, std::memory_order_acq_rel)) {
        HMODULE synch = GetModuleHandleW(L"API-MS-Win-Core-Synch-l1-2-0.dll");
        if (!synch) synch = GetModuleHandleW(L"kernelbase.dll");
        if (!synch) synch = LoadLibraryW(L"API-MS-Win-Core-Synch-l1-2-0.dll");
        if (synch) {
            g_pWaitOnAddress    = reinterpret_cast<FnWaitOnAddress>(GetProcAddress(synch, "WaitOnAddress"));
            g_pWakeByAddressAll = reinterpret_cast<FnWakeByAddressAll>(GetProcAddress(synch, "WakeByAddressAll"));
        }
        g_synch_probe_state.store(2, std::memory_order_release);
    } else {
        while (g_synch_probe_state.load(std::memory_order_acquire) != 2) {
            _mm_pause();
        }
    }
    return (g_pWaitOnAddress != nullptr && g_pWakeByAddressAll != nullptr);
}

struct ScopedAtomicOwnerGuard {
    std::atomic<uint32_t>& owner;
    explicit ScopedAtomicOwnerGuard(std::atomic<uint32_t>& o) : owner(o) {}
    ~ScopedAtomicOwnerGuard() { owner.store(0u, std::memory_order_release); }
    ScopedAtomicOwnerGuard(const ScopedAtomicOwnerGuard&) = delete;
    ScopedAtomicOwnerGuard& operator=(const ScopedAtomicOwnerGuard&) = delete;
};

thread_local uint32_t t_worker_idx = 0u;

struct ScopedWorkerIdxGuard {
    uint32_t prev;
    explicit ScopedWorkerIdxGuard(uint32_t idx) noexcept : prev(t_worker_idx) { t_worker_idx = idx; }
    ~ScopedWorkerIdxGuard() noexcept { t_worker_idx = prev; }
    ScopedWorkerIdxGuard(const ScopedWorkerIdxGuard&) = delete;
    ScopedWorkerIdxGuard& operator=(const ScopedWorkerIdxGuard&) = delete;
};

struct ScopedParallelBarrierGuard {
    std::atomic<int32_t>&  cancel_flag;
    std::atomic<uint32_t>& done_cnt;
    uint32_t               expected_workers;
    bool                   completed_normally = false;

    ScopedParallelBarrierGuard(std::atomic<int32_t>& cf, std::atomic<uint32_t>& dc, uint32_t w) noexcept
        : cancel_flag(cf), done_cnt(dc), expected_workers(w) {}

    ~ScopedParallelBarrierGuard() noexcept {
        if (!completed_normally) {
            cancel_flag.store(1, std::memory_order_relaxed);
        }
        while (done_cnt.load(std::memory_order_acquire) < expected_workers) {
            _mm_pause();
        }
    }
    ScopedParallelBarrierGuard(const ScopedParallelBarrierGuard&) = delete;
    ScopedParallelBarrierGuard& operator=(const ScopedParallelBarrierGuard&) = delete;
};

static_assert(sizeof(SRWLOCK) == sizeof(void*), "SRWLOCK must be pointer-sized");
static_assert(sizeof(CONDITION_VARIABLE) == sizeof(void*), "CONDITION_VARIABLE must be pointer-sized");
static_assert(sizeof(std::atomic<int32_t>) == sizeof(int32_t), "atomic<int32_t> must be 4 bytes");
static_assert(sizeof(std::atomic<uint32_t>) == sizeof(uint32_t), "atomic<uint32_t> must be 4 bytes for WaitOnAddress");

}

DeterministicPool::~DeterministicPool() {
    if (init_state_.load(std::memory_order_acquire) == 2u) {
        Shutdown(false, true);
    }
}

void DeterministicPool::Configure(const PoolConfig& cfg) {
    cfg_ = cfg;
}

uint32_t DeterministicPool::ComputeTargetWorkerCount() const {
    if (cfg_.single_thread_mode) return 0u;
    if (cfg_.max_threads > 0) {
        uint32_t total = static_cast<uint32_t>(std::clamp(cfg_.max_threads, 1, static_cast<int32_t>(kMaxWorkers + 1u)));
        return (total > 1u) ? (total - 1u) : 0u;
    }
    uint32_t rec = eng::os::GetRecommendedParForWorkers();
    return (rec > kMaxWorkers) ? kMaxWorkers : rec;
}

void DeterministicPool::WakeAllWorkers() {
    if (use_wait_on_addr_) {
        g_pWakeByAddressAll(reinterpret_cast<void*>(&state_.job_gen));
    } else {
        auto* srw = reinterpret_cast<SRWLOCK*>(&srw_storage_);
        auto* cv  = reinterpret_cast<CONDITION_VARIABLE*>(&cv_storage_);
        AcquireSRWLockExclusive(srw);
        ReleaseSRWLockExclusive(srw);
        WakeAllConditionVariable(cv);
    }
}

void DeterministicPool::ParkWorkerUntilGenChanges(uint32_t last_gen) {
    state_.sleeping_cnt.fetch_add(1u, std::memory_order_seq_cst);
    if (use_wait_on_addr_) {
        uint32_t cur = state_.job_gen.load(std::memory_order_seq_cst);
        if (cur == last_gen && state_.shutdown_flag.load(std::memory_order_acquire) == 0u) {
            uint32_t expected = last_gen;
            g_pWaitOnAddress(reinterpret_cast<volatile void*>(&state_.job_gen),
                             &expected, sizeof(uint32_t), INFINITE);
        }
    } else {
        auto* srw = reinterpret_cast<SRWLOCK*>(&srw_storage_);
        auto* cv  = reinterpret_cast<CONDITION_VARIABLE*>(&cv_storage_);
        AcquireSRWLockExclusive(srw);
        while (state_.job_gen.load(std::memory_order_seq_cst) == last_gen &&
               state_.shutdown_flag.load(std::memory_order_acquire) == 0u) {
            SleepConditionVariableSRW(cv, srw, INFINITE, 0);
        }
        ReleaseSRWLockExclusive(srw);
    }
    state_.sleeping_cnt.fetch_sub(1u, std::memory_order_relaxed);
}

void DeterministicPool::RunDynamicSlice() {
    const Job j = state_.job;
    const int32_t start = j.start;
    const int32_t end   = j.end;
    const int32_t count = j.count;
    const int32_t T     = j.num_total;

    const int32_t lpt_head = 2 * T;
    const int32_t denom    = 4 * T;
    int32_t* cancel_ptr    = reinterpret_cast<int32_t*>(&state_.cancel_flag);

    int32_t cur = state_.next_idx.load(std::memory_order_relaxed);
    for (;;) {
        if (cur >= end) return;
        if (state_.cancel_flag.load(std::memory_order_relaxed) != 0) return;

        const int32_t rem = end - cur;
        int32_t chunk = 1;
        if (count < 1024) {
            if ((cur - start) < lpt_head) {
                chunk = 1;
            } else {
                chunk = rem / denom;
                if (chunk < 1) chunk = 1;
                else if (chunk > 8) chunk = 8;
            }
        } else {
            chunk = rem / denom;
            if (chunk < 16) chunk = 16;
            else if (chunk > 64) chunk = 64;
        }
        if (chunk > rem) chunk = rem;

        const int32_t next = cur + chunk;
        if (state_.next_idx.compare_exchange_weak(
                cur, next, std::memory_order_relaxed, std::memory_order_relaxed)) {
            if (j.mode == JobMode::MsvcDoCall) {
                for (int32_t i = cur; i < next; ++i) {
                    if (state_.cancel_flag.load(std::memory_order_relaxed) != 0) return;
                    int32_t idx_val = i;
                    j.do_call(j.ctx, &idx_val, &cancel_ptr);
                }
            } else {
                for (int32_t i = cur; i < next; ++i) {
                    if (state_.cancel_flag.load(std::memory_order_relaxed) != 0) return;
                    j.indexed(j.ctx, i, &state_.cancel_flag);
                }
            }
            cur = state_.next_idx.load(std::memory_order_relaxed);
        } else {
            _mm_pause();
        }
    }
}

uint32_t DeterministicPool::CurrentWorkerIndex() noexcept {
    return t_worker_idx;
}

unsigned long __stdcall DeterministicPool::WorkerThreadEntry(void* param) {
    auto* wp = reinterpret_cast<WorkerStartParam*>(param);
    if (wp && wp->pool) {
        wp->pool->WorkerLoop(wp->worker_idx);
    }
    return 0;
}

void DeterministicPool::WorkerLoop(uint32_t worker_idx) {
    t_worker_idx = worker_idx;
    eng::os::SteerSimThreadToPerfCores(cfg_.hard_pin_perf_cores);
    eng::fpu::EnsureDeterministicMxcsr();

    uint32_t last_gen = 0u;
    for (;;) {
        uint32_t cur_gen = state_.job_gen.load(std::memory_order_acquire);
        if (cur_gen == last_gen) {
            if (state_.shutdown_flag.load(std::memory_order_acquire) != 0u) {
                break;
            }
            constexpr uint32_t kFastPauseIters = 768u;
            for (uint32_t iter = 0u; iter < kFastPauseIters; ++iter) {
                cur_gen = state_.job_gen.load(std::memory_order_acquire);
                if (cur_gen != last_gen || state_.shutdown_flag.load(std::memory_order_acquire) != 0u) {
                    break;
                }
                _mm_pause();
            }
            if (cur_gen == last_gen) {
                if (state_.shutdown_flag.load(std::memory_order_acquire) != 0u) {
                    break;
                }
                ParkWorkerUntilGenChanges(last_gen);
                continue;
            }
        }

        if (state_.shutdown_flag.load(std::memory_order_acquire) != 0u) {
            break;
        }

        last_gen = cur_gen;
        eng::fpu::EnsureDeterministicMxcsr();
        try {
            RunDynamicSlice();
        } catch (...) {
            state_.cancel_flag.store(1, std::memory_order_relaxed);
        }
        state_.done_cnt.fetch_add(1u, std::memory_order_release);
    }
    t_worker_idx = 0u;
}

void DeterministicPool::EnsureStarted() {
    uint32_t st = init_state_.load(std::memory_order_acquire);
    if (st == 2u || st == 3u) {
        return;
    }
    uint32_t exp = 0u;
    if (!init_state_.compare_exchange_strong(exp, 1u, std::memory_order_acq_rel)) {
        while (init_state_.load(std::memory_order_acquire) == 1u) {
            _mm_pause();
        }
        return;
    }

    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);
    int64_t ticks = (freq.QuadPart * static_cast<int64_t>(cfg_.spin_window_us)) / 1000000LL;
    qpc_spin_ticks_ = (ticks > 0) ? ticks : 1;

    InitializeSRWLock(reinterpret_cast<SRWLOCK*>(&srw_storage_));
    InitializeConditionVariable(reinterpret_cast<CONDITION_VARIABLE*>(&cv_storage_));
    use_wait_on_addr_ = ResolveWaitOnAddressOnce();

    state_.job_gen.store(0u, std::memory_order_relaxed);
    state_.done_cnt.store(0u, std::memory_order_relaxed);
    state_.cancel_flag.store(0, std::memory_order_relaxed);
    state_.shutdown_flag.store(0u, std::memory_order_relaxed);
    state_.sleeping_cnt.store(0u, std::memory_order_relaxed);

    const uint32_t target_workers = ComputeTargetWorkerCount();
    if (target_workers > 0u) {
        HMODULE hPin = nullptr;
        GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                           reinterpret_cast<LPCSTR>(&WorkerThreadEntry), &hPin);
    }
    uint32_t created = 0u;
    for (uint32_t i = 0u; i < target_workers; ++i) {
        worker_params_[created].pool       = this;
        worker_params_[created].worker_idx = created + 1u;
        HANDLE h = CreateThread(nullptr, 0, &WorkerThreadEntry, &worker_params_[created], 0, nullptr);
        if (!h) break;
        worker_handles_[created++] = h;
    }
    worker_count_ = created;
    init_state_.store(2u, std::memory_order_release);
}

DispatchResult DeterministicPool::DispatchImpl(const Job& j_in, uint32_t inline_threshold) {
    ScopedWorkerIdxGuard caller_shard(0u);
    auto run_serial = [&]() -> DispatchResult {
        std::atomic<int32_t> local_cancel{0};
        int32_t* cancel_ptr = reinterpret_cast<int32_t*>(&local_cancel);
        if (j_in.mode == JobMode::MsvcDoCall) {
            for (int32_t i = j_in.start; i < j_in.end; ++i) {
                if (local_cancel.load(std::memory_order_relaxed) != 0) break;
                int32_t idx_val = i;
                j_in.do_call(j_in.ctx, &idx_val, &cancel_ptr);
            }
        } else {
            for (int32_t i = j_in.start; i < j_in.end; ++i) {
                if (local_cancel.load(std::memory_order_relaxed) != 0) break;
                j_in.indexed(j_in.ctx, i, &local_cancel);
            }
        }
        return DispatchResult::Inline;
    };

    const bool run_inline = cfg_.single_thread_mode ||
                            j_in.count <= static_cast<int32_t>(inline_threshold);
    if (!run_inline) {
        EnsureStarted();
    }
    if (run_inline || init_state_.load(std::memory_order_acquire) != 2u || worker_count_ == 0u) {
        return run_serial();
    }

    if (state_.active_owner.exchange(1u, std::memory_order_acquire) != 0u) {
        return DispatchResult::Busy;
    }

    {
        ScopedAtomicOwnerGuard owner_guard(state_.active_owner);
        if (init_state_.load(std::memory_order_acquire) != 2u ||
            state_.shutdown_flag.load(std::memory_order_acquire) != 0u ||
            worker_count_ == 0u) {
            return run_serial();
        }
        const uint32_t W = worker_count_;

        state_.job           = j_in;
        state_.job.num_total = static_cast<int32_t>(W + 1u);

        state_.next_idx.store(j_in.start, std::memory_order_relaxed);
        state_.cancel_flag.store(0, std::memory_order_relaxed);
        state_.done_cnt.store(0u, std::memory_order_relaxed);

        const uint32_t next_gen = state_.job_gen.load(std::memory_order_relaxed) + 1u;
        state_.job_gen.store(next_gen, std::memory_order_seq_cst);
        if (state_.sleeping_cnt.load(std::memory_order_seq_cst) != 0u) {
            WakeAllWorkers();
        }

        eng::fpu::EnsureDeterministicMxcsr();
        ScopedParallelBarrierGuard barrier_guard(state_.cancel_flag, state_.done_cnt, W);
        RunDynamicSlice();
        barrier_guard.completed_normally = true;
    }
    return DispatchResult::Parallel;
}

DispatchResult DeterministicPool::Dispatch(int32_t start, int32_t count, void* ctx, IndexedTaskFn fn) {
    return DispatchWithThreshold(start, count, cfg_.inline_threshold, ctx, fn);
}

DispatchResult DeterministicPool::DispatchWithThreshold(
    int32_t start, int32_t count, uint32_t inline_threshold, void* ctx, IndexedTaskFn fn) {
    if (!fn || count <= 0) return DispatchResult::Inline;
    Job j{};
    j.mode    = JobMode::IndexedCallback;
    j.ctx     = ctx;
    j.indexed = fn;
    j.start   = start;
    j.end     = start + count;
    j.count   = count;
    return DispatchImpl(j, inline_threshold);
}

DispatchResult DeterministicPool::DispatchOrInline(int32_t start, int32_t count, void* ctx, IndexedTaskFn fn) {
    if (!fn || count <= 0) return DispatchResult::Inline;
    DispatchResult r = Dispatch(start, count, ctx, fn);
    if (r == DispatchResult::Busy) {
        ScopedWorkerIdxGuard caller_shard(0u);
        std::atomic<int32_t> local_cancel{0};
        const int32_t end = start + count;
        for (int32_t i = start; i < end; ++i) {
            if (local_cancel.load(std::memory_order_relaxed) != 0) break;
            fn(ctx, i, &local_cancel);
        }
        return DispatchResult::Inline;
    }
    return r;
}

DispatchResult DeterministicPool::DispatchMsvcDoCall(int32_t start, int32_t count, void* impl, MsvcDoCallFn do_call) {
    if (!impl || !do_call || count <= 0) return DispatchResult::Inline;
    Job j{};
    j.mode    = JobMode::MsvcDoCall;
    j.ctx     = impl;
    j.do_call = do_call;
    j.start   = start;
    j.end     = start + count;
    j.count   = count;
    return DispatchImpl(j, cfg_.inline_threshold);
}

void DeterministicPool::Shutdown(bool process_terminating, bool join_workers) {
    if (process_terminating) {
        state_.shutdown_flag.store(1u, std::memory_order_relaxed);
        init_state_.store(3u, std::memory_order_relaxed);
        return;
    }
    for (;;) {
        uint32_t st = init_state_.load(std::memory_order_acquire);
        if (st == 0u || st == 3u) return;
        if (st == 1u) {
            _mm_pause();
            continue;
        }
        if (init_state_.compare_exchange_strong(st, 3u, std::memory_order_acq_rel)) {
            break;
        }
    }

    while (state_.active_owner.exchange(1u, std::memory_order_acquire) != 0u) {
        _mm_pause();
    }
    ScopedAtomicOwnerGuard owner_guard(state_.active_owner);

    state_.shutdown_flag.store(1u, std::memory_order_seq_cst);
    state_.job_gen.fetch_add(1u, std::memory_order_seq_cst);
    WakeAllWorkers();

    bool all_joined = false;
    if (join_workers) {
        if (worker_count_ == 0u) {
            all_joined = true;
        } else {
            HANDLE hs[kMaxWorkers]{};
            DWORD cnt = 0;
            for (uint32_t i = 0u; i < worker_count_; ++i) {
                if (worker_handles_[i]) hs[cnt++] = reinterpret_cast<HANDLE>(worker_handles_[i]);
            }
            if (cnt == 0 || WaitForMultipleObjects(cnt, hs, TRUE, INFINITE) == WAIT_OBJECT_0) {
                all_joined = true;
            }
        }
    }

    for (uint32_t i = 0u; i < worker_count_; ++i) {
        if (worker_handles_[i]) {
            CloseHandle(reinterpret_cast<HANDLE>(worker_handles_[i]));
            worker_handles_[i] = nullptr;
        }
    }
    worker_count_ = 0u;
    if (all_joined) {
        init_state_.store(0u, std::memory_order_release);
    }
}

}
