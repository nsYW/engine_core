#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <immintrin.h>
#include <intrin.h>
#include <malloc.h>

#include "par_pool.h"
#include "os_tune.h"
#include "fpu_guard.h"
#include "waitpkg_wait.h"

#include <algorithm>
#include <new>

namespace eng::par {

namespace {

using FnWaitOnAddress       = BOOL(WINAPI*)(volatile VOID* Address, PVOID CompareAddress, SIZE_T AddressSize, DWORD dwMilliseconds);
using FnWakeByAddressSingle = VOID(WINAPI*)(PVOID Address);
using FnWakeByAddressAll    = VOID(WINAPI*)(PVOID Address);

FnWaitOnAddress       g_pWaitOnAddress       = nullptr;
FnWakeByAddressSingle g_pWakeByAddressSingle = nullptr;
FnWakeByAddressAll    g_pWakeByAddressAll    = nullptr;
std::atomic<int>      g_synch_probe_state{0};

constexpr uint64_t kPrewaiterInc   = 1ULL;
constexpr uint64_t kWaiterInc      = 1ULL << 16;
constexpr uint64_t kEpochShift     = 32ULL;
constexpr uint64_t kCountMask      = 0xFFFFFFFFULL;
constexpr uint32_t kNoWaiter       = 0xFFFFFFFFu;
constexpr uint64_t kEmptyStack     = 0x00000000FFFFFFFFULL;

bool ResolveWaitOnAddressOnce() {
    const int st = g_synch_probe_state.load(std::memory_order_acquire);
    if (st == 2) {
        return (g_pWaitOnAddress != nullptr && g_pWakeByAddressSingle != nullptr);
    }
    int exp = 0;
    if (g_synch_probe_state.compare_exchange_strong(exp, 1, std::memory_order_acq_rel)) {
        HMODULE synch = GetModuleHandleW(L"API-MS-Win-Core-Synch-l1-2-0.dll");
        if (!synch) synch = GetModuleHandleW(L"kernelbase.dll");
        if (!synch) synch = LoadLibraryW(L"API-MS-Win-Core-Synch-l1-2-0.dll");
        if (synch) {
            g_pWaitOnAddress       = reinterpret_cast<FnWaitOnAddress>(GetProcAddress(synch, "WaitOnAddress"));
            g_pWakeByAddressSingle = reinterpret_cast<FnWakeByAddressSingle>(GetProcAddress(synch, "WakeByAddressSingle"));
            g_pWakeByAddressAll    = reinterpret_cast<FnWakeByAddressAll>(GetProcAddress(synch, "WakeByAddressAll"));
        }
        g_synch_probe_state.store(2, std::memory_order_release);
    } else {
        while (g_synch_probe_state.load(std::memory_order_acquire) != 2) {
            _mm_pause();
        }
    }
    return (g_pWaitOnAddress != nullptr && g_pWakeByAddressSingle != nullptr);
}

inline uint64_t PackRange(uint32_t lo, uint32_t hi) noexcept {
    return (static_cast<uint64_t>(hi) << 32) | static_cast<uint64_t>(lo);
}

inline uint32_t ComputeLocalChunk(uint32_t rem, int32_t total_count) noexcept {
    if (rem <= 1u) return rem;
    uint32_t chunk = 1u;
    if (total_count < 1024) {
        if (rem <= 8u) {
            chunk = 1u;
        } else {
            chunk = rem >> 2;
            if (chunk < 1u) chunk = 1u;
            else if (chunk > 8u) chunk = 8u;
        }
    } else {
        chunk = rem >> 2;
        if (chunk < 16u) chunk = 16u;
        else if (chunk > 64u) chunk = 64u;
    }
    return (chunk > rem) ? rem : chunk;
}

struct ScopedAtomicOwnerGuard {
    std::atomic<uint32_t>& owner;
    explicit ScopedAtomicOwnerGuard(std::atomic<uint32_t>& o) : owner(o) {}
    ~ScopedAtomicOwnerGuard() { owner.store(0u, std::memory_order_release); }
    ScopedAtomicOwnerGuard(const ScopedAtomicOwnerGuard&) = delete;
    ScopedAtomicOwnerGuard& operator=(const ScopedAtomicOwnerGuard&) = delete;
};

// Dynamic Win32 TLS slot (zero static PE .tls directory, zero __dyn_tls_init / _Init_thread_header).
std::atomic<int> g_worker_idx_tls_state{0};
DWORD            g_worker_idx_tls = TLS_OUT_OF_INDEXES;

inline DWORD EnsureWorkerIdxTlsSlot() noexcept {
    const int st = g_worker_idx_tls_state.load(std::memory_order_acquire);
    if (st == 2) return g_worker_idx_tls;
    int exp = 0;
    if (g_worker_idx_tls_state.compare_exchange_strong(exp, 1, std::memory_order_acq_rel)) {
        g_worker_idx_tls = TlsAlloc();
        g_worker_idx_tls_state.store(2, std::memory_order_release);
    } else {
        while (g_worker_idx_tls_state.load(std::memory_order_acquire) != 2) {
            YieldProcessor();
        }
    }
    return g_worker_idx_tls;
}

inline uint32_t GetWorkerIdxTls() noexcept {
    if (g_worker_idx_tls_state.load(std::memory_order_acquire) != 2 ||
        g_worker_idx_tls == TLS_OUT_OF_INDEXES) {
        return 0u;
    }
    return static_cast<uint32_t>(reinterpret_cast<uintptr_t>(TlsGetValue(g_worker_idx_tls)));
}

inline void SetWorkerIdxTls(uint32_t idx) noexcept {
    const DWORD slot = EnsureWorkerIdxTlsSlot();
    if (slot != TLS_OUT_OF_INDEXES) {
        TlsSetValue(slot, reinterpret_cast<LPVOID>(static_cast<uintptr_t>(idx)));
    }
}

struct ScopedWorkerIdxGuard {
    uint32_t prev;
    explicit ScopedWorkerIdxGuard(uint32_t idx) noexcept : prev(GetWorkerIdxTls()) { SetWorkerIdxTls(idx); }
    ~ScopedWorkerIdxGuard() noexcept { SetWorkerIdxTls(prev); }
    ScopedWorkerIdxGuard(const ScopedWorkerIdxGuard&) = delete;
    ScopedWorkerIdxGuard& operator=(const ScopedWorkerIdxGuard&) = delete;
};

struct ScopedParallelBarrierGuard {
    std::atomic<int32_t>&  cancel_flag;
    std::atomic<uint32_t>& done_cnt;
    uint32_t               expected_workers;
    uint64_t               tsc_per_us;
    bool                   use_waitpkg;
    bool                   completed_normally = false;

    ScopedParallelBarrierGuard(std::atomic<int32_t>& cf,
                               std::atomic<uint32_t>& dc,
                               uint32_t w,
                               uint64_t tpu,
                               bool waitpkg) noexcept
        : cancel_flag(cf),
          done_cnt(dc),
          expected_workers(w),
          tsc_per_us(tpu),
          use_waitpkg(waitpkg) {}

    ~ScopedParallelBarrierGuard() noexcept {
        if (!completed_normally) {
            cancel_flag.store(1, std::memory_order_relaxed);
        }
        const uint64_t chunk_tsc = (tsc_per_us >= 500ULL) ? (10ULL * tsc_per_us) : 35000ULL;
        uint32_t spin_iters = 0u;
        while (done_cnt.load(std::memory_order_acquire) < expected_workers) {
            if (spin_iters < 64u) {
                ++spin_iters;
                if (use_waitpkg) {
                    _umonitor(reinterpret_cast<void*>(&done_cnt));
                    if (done_cnt.load(std::memory_order_acquire) >= expected_workers) {
                        break;
                    }
                    (void)_umwait(1u /* C0.1 low-latency */, __rdtsc() + chunk_tsc);
                } else {
                    _mm_pause();
                    _mm_pause();
                    _mm_pause();
                    _mm_pause();
                }
            } else if (spin_iters < 128u) {
                ++spin_iters;
                SwitchToThread();
            } else if (spin_iters < 192u) {
                ++spin_iters;
                Sleep(0);
            } else {
                Sleep(1);
            }
        }
    }
    ScopedParallelBarrierGuard(const ScopedParallelBarrierGuard&) = delete;
    ScopedParallelBarrierGuard& operator=(const ScopedParallelBarrierGuard&) = delete;
};

static_assert(sizeof(SRWLOCK) == sizeof(void*), "SRWLOCK must be pointer-sized");
static_assert(sizeof(CONDITION_VARIABLE) == sizeof(void*), "CONDITION_VARIABLE must be pointer-sized");
static_assert(sizeof(std::atomic<int32_t>) == sizeof(int32_t), "atomic<int32_t> must be 4 bytes");
static_assert(sizeof(std::atomic<uint32_t>) == sizeof(uint32_t), "atomic<uint32_t> must be 4 bytes for WaitOnAddress");
static_assert(sizeof(std::atomic<uint64_t>) == sizeof(uint64_t), "atomic<uint64_t> must be 8 bytes");

bool IsDllShutdownInProgress() noexcept {
    using FnRtlDllShutdownInProgress = BOOLEAN(NTAPI*)(void);
    const HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) return false;
    const auto fn = reinterpret_cast<FnRtlDllShutdownInProgress>(
        GetProcAddress(hNtdll, "RtlDllShutdownInProgress"));
    return fn != nullptr && fn() != 0;
}

} // namespace

DeterministicPool::~DeterministicPool() {
    if (IsDllShutdownInProgress()) {
        Shutdown(true, false);
        if (aux_safe_to_free_) {
            FreeAuxBuffers();
        }
        return;
    }
    if (init_state_.load(std::memory_order_acquire) == 2u) {
        Shutdown(false, true);
    }
    if (aux_safe_to_free_) {
        FreeAuxBuffers();
    }
}

void DeterministicPool::FreeAuxBuffers() noexcept {
    if (range_deques_) {
        _aligned_free(range_deques_);
        range_deques_ = nullptr;
    }
    if (waiters_) {
        _aligned_free(waiters_);
        waiters_ = nullptr;
    }
}

void DeterministicPool::Configure(const PoolConfig& cfg) {
    cfg_ = cfg;
}

uint32_t DeterministicPool::ComputeTargetWorkerCount() const {
    if (cfg_.single_thread_mode) return 0u;
    if (cfg_.max_threads > 0) {
        const uint32_t total = static_cast<uint32_t>(
            std::clamp(cfg_.max_threads, 1, static_cast<int32_t>(kMaxWorkers + 1u)));
        return (total > 1u) ? (total - 1u) : 0u;
    }
    const uint32_t rec = eng::os::GetRecommendedParForWorkers();
    return (rec > kMaxWorkers) ? kMaxWorkers : rec;
}

uint32_t DeterministicPool::EcPrepareWait() noexcept {
    const uint64_t prev = state_.ec_state.fetch_add(kPrewaiterInc, std::memory_order_seq_cst);
    return static_cast<uint32_t>(prev >> kEpochShift);
}

void DeterministicPool::EcCancelWait() noexcept {
    state_.ec_state.fetch_sub(kPrewaiterInc, std::memory_order_acq_rel);
}

void DeterministicPool::EcCommitWait(uint32_t waiter_slot, uint32_t expected_epoch) noexcept {
    WorkerWaiter& w = waiters_[waiter_slot];
    w.state.store(1u /* waiting */, std::memory_order_relaxed);

    // Dekker 2PC commit: transition (prewaiter - 1, waiter + 1) iff epoch unchanged.
    uint64_t cur = state_.ec_state.load(std::memory_order_seq_cst);
    for (;;) {
        if (static_cast<uint32_t>(cur >> kEpochShift) != expected_epoch) {
            state_.ec_state.fetch_sub(kPrewaiterInc, std::memory_order_acq_rel);
            w.state.store(0u, std::memory_order_relaxed);
            return;
        }
        const uint64_t next = (cur - kPrewaiterInc) + kWaiterInc;
        if (state_.ec_state.compare_exchange_weak(cur, next,
                                                  std::memory_order_seq_cst,
                                                  std::memory_order_seq_cst)) {
            break;
        }
    }

    // Push waiter_slot onto tagged lock-free Treiber stack (zero ABA via 32-bit monotonic tag).
    uint64_t head = state_.waiter_stack.load(std::memory_order_relaxed);
    for (;;) {
        const uint32_t head_idx = static_cast<uint32_t>(head);
        const uint64_t next_tag = ((head >> 32) + 1ULL) << 32;
        w.next_idx = head_idx;
        const uint64_t next_head = next_tag | static_cast<uint64_t>(waiter_slot);
        if (state_.waiter_stack.compare_exchange_weak(head, next_head,
                                                      std::memory_order_release,
                                                      std::memory_order_relaxed)) {
            break;
        }
    }

    // Park until EcNotify pops us from waiter_stack and sets state = 2 (signaled).
    if (use_wait_on_addr_) {
        while (w.state.load(std::memory_order_acquire) == 1u) {
            uint32_t expected = 1u;
            g_pWaitOnAddress(reinterpret_cast<volatile void*>(&w.state),
                             &expected, sizeof(uint32_t), INFINITE);
        }
    } else {
        auto* srw = reinterpret_cast<SRWLOCK*>(&srw_storage_);
        auto* cv  = reinterpret_cast<CONDITION_VARIABLE*>(&cv_storage_);
        AcquireSRWLockExclusive(srw);
        while (w.state.load(std::memory_order_acquire) == 1u) {
            SleepConditionVariableSRW(cv, srw, INFINITE, 0);
        }
        ReleaseSRWLockExclusive(srw);
    }

    w.state.store(0u, std::memory_order_relaxed);
}

void DeterministicPool::EcNotify(uint32_t max_wake) noexcept {
    // Fast path: zero atomics / syscalls when no prewaiters and no parked waiters exist.
    uint64_t cur = state_.ec_state.load(std::memory_order_seq_cst);
    if ((cur & kCountMask) == 0ULL) {
        return;
    }

    uint32_t to_wake = 0u;
    for (;;) {
        const uint32_t pre  = static_cast<uint32_t>(cur & 0xFFFFu);
        const uint32_t wcnt = static_cast<uint32_t>((cur >> 16) & 0xFFFFu);
        if (pre == 0u && wcnt == 0u) {
            return;
        }
        to_wake = (max_wake >= wcnt) ? wcnt : max_wake;
        const uint32_t next_epoch = static_cast<uint32_t>(cur >> kEpochShift) + 1u;
        const uint64_t next = (static_cast<uint64_t>(next_epoch) << kEpochShift) |
                              (static_cast<uint64_t>(wcnt - to_wake) << 16) |
                              static_cast<uint64_t>(pre);
        if (state_.ec_state.compare_exchange_weak(cur, next,
                                                  std::memory_order_seq_cst,
                                                  std::memory_order_seq_cst)) {
            break;
        }
    }

    if (to_wake == 0u) {
        return;
    }

    uint32_t popped[kMaxWorkers]{};
    uint32_t popped_cnt = 0u;
    uint32_t empty_spins = 0u;
    while (popped_cnt < to_wake) {
        uint64_t head = state_.waiter_stack.load(std::memory_order_acquire);
        const uint32_t head_idx = static_cast<uint32_t>(head);
        if (head_idx == kNoWaiter || head_idx >= kMaxWorkers) {
            if (empty_spins < 64u) {
                ++empty_spins;
                _mm_pause();
            } else {
                SwitchToThread();
            }
            continue;
        }
        empty_spins = 0u;
        const uint32_t next_idx = waiters_[head_idx].next_idx;
        const uint64_t next_head = (((head >> 32) + 1ULL) << 32) | static_cast<uint64_t>(next_idx);
        if (state_.waiter_stack.compare_exchange_weak(head, next_head,
                                                      std::memory_order_acq_rel,
                                                      std::memory_order_acquire)) {
            popped[popped_cnt++] = head_idx;
        }
    }

    if (use_wait_on_addr_) {
        for (uint32_t i = 0u; i < popped_cnt; ++i) {
            WorkerWaiter& w = waiters_[popped[i]];
            w.state.store(2u /* signaled */, std::memory_order_release);
            g_pWakeByAddressSingle(reinterpret_cast<void*>(&w.state));
        }
    } else {
        auto* srw = reinterpret_cast<SRWLOCK*>(&srw_storage_);
        auto* cv  = reinterpret_cast<CONDITION_VARIABLE*>(&cv_storage_);
        AcquireSRWLockExclusive(srw);
        for (uint32_t i = 0u; i < popped_cnt; ++i) {
            waiters_[popped[i]].state.store(2u /* signaled */, std::memory_order_release);
        }
        ReleaseSRWLockExclusive(srw);
        WakeAllConditionVariable(cv);
    }
}

void DeterministicPool::WakeAllWorkers() {
    EcNotify(kMaxWorkers);
}

void DeterministicPool::ParkWorkerUntilGenChanges(uint32_t worker_idx, uint32_t last_gen) {
    const uint32_t waiter_slot = (worker_idx > 0u && worker_idx <= kMaxWorkers) ? (worker_idx - 1u) : 0u;
    const uint32_t epoch = EcPrepareWait();
    if (state_.job_gen.load(std::memory_order_seq_cst) != last_gen ||
        state_.shutdown_flag.load(std::memory_order_acquire) != 0u) {
        EcCancelWait();
        return;
    }
    EcCommitWait(waiter_slot, epoch);
}

void DeterministicPool::ExecuteRange(const Job& j, int32_t rel_lo, int32_t rel_hi) {
    int32_t* cancel_ptr = reinterpret_cast<int32_t*>(&state_.cancel_flag);
    const int32_t abs_lo = j.start + rel_lo;
    const int32_t abs_hi = j.start + rel_hi;
    if (j.mode == JobMode::MsvcDoCall) {
        for (int32_t i = abs_lo; i < abs_hi; ++i) {
            if (state_.cancel_flag.load(std::memory_order_relaxed) != 0) return;
            int32_t idx_val = i;
            j.do_call(j.ctx, &idx_val, &cancel_ptr);
        }
    } else {
        for (int32_t i = abs_lo; i < abs_hi; ++i) {
            if (state_.cancel_flag.load(std::memory_order_relaxed) != 0) return;
            j.indexed(j.ctx, i, &state_.cancel_flag);
        }
    }
}

void DeterministicPool::RunDynamicSlice(uint32_t shard_idx) {
    const Job j = state_.job;
    const uint32_t T = static_cast<uint32_t>(j.num_total);
    if (T == 0u || !range_deques_) return;
    const uint32_t my_shard = (shard_idx < T) ? shard_idx : 0u;

    for (;;) {
        if (state_.cancel_flag.load(std::memory_order_relaxed) != 0) return;

        uint64_t cur = range_deques_[my_shard].range.load(std::memory_order_relaxed);
        for (;;) {
            if (state_.cancel_flag.load(std::memory_order_relaxed) != 0) return;
            const uint32_t lo = static_cast<uint32_t>(cur);
            const uint32_t hi = static_cast<uint32_t>(cur >> 32);
            if (lo >= hi) break;

            const uint32_t chunk = ComputeLocalChunk(hi - lo, j.count);
            const uint64_t next  = PackRange(lo + chunk, hi);
            if (range_deques_[my_shard].range.compare_exchange_weak(
                    cur, next, std::memory_order_relaxed, std::memory_order_relaxed)) {
                ExecuteRange(j, static_cast<int32_t>(lo), static_cast<int32_t>(lo + chunk));
                cur = range_deques_[my_shard].range.load(std::memory_order_relaxed);
            } else {
                _mm_pause();
            }
        }

        if (T <= 1u) return;

        // StealHalf CAS from peer range deques (upper half [hi - half, hi)).
        bool stole_any    = false;
        bool saw_contend  = false;
        for (uint32_t step = 1u; step < T; ++step) {
            if (state_.cancel_flag.load(std::memory_order_relaxed) != 0) return;
            const uint32_t victim = (my_shard + step) % T;
            uint64_t vcur = range_deques_[victim].range.load(std::memory_order_acquire);
            const uint32_t lo = static_cast<uint32_t>(vcur);
            const uint32_t hi = static_cast<uint32_t>(vcur >> 32);
            if (lo >= hi) continue;

            const uint32_t rem       = hi - lo;
            const uint32_t steal_cnt = (rem == 1u) ? 1u : (rem >> 1);
            const uint32_t steal_lo  = hi - steal_cnt;
            const uint64_t vnext     = PackRange(lo, steal_lo);

            if (range_deques_[victim].range.compare_exchange_strong(
                    vcur, vnext, std::memory_order_acq_rel, std::memory_order_relaxed)) {
                const uint32_t first_chunk = ComputeLocalChunk(steal_cnt, j.count);
                const uint32_t exec_hi     = steal_lo + first_chunk;
                if (exec_hi < hi) {
                    // Own deque is empty here; publish stolen remainder so idle peers can also steal.
                    range_deques_[my_shard].range.store(PackRange(exec_hi, hi), std::memory_order_release);
                }
                ExecuteRange(j, static_cast<int32_t>(steal_lo), static_cast<int32_t>(exec_hi));
                stole_any = true;
                break;
            } else {
                saw_contend = true;
                _mm_pause();
            }
        }

        if (!stole_any && !saw_contend) {
            return;
        }
    }
}

uint32_t DeterministicPool::CurrentWorkerIndex() noexcept {
    return GetWorkerIdxTls();
}

unsigned long __stdcall DeterministicPool::WorkerThreadEntry(void* param) {
    auto* wp = reinterpret_cast<WorkerStartParam*>(param);
    if (wp && wp->pool) {
        wp->pool->WorkerLoop(wp->worker_idx);
    }
    return 0;
}

void DeterministicPool::WorkerLoop(uint32_t worker_idx) {
    SetWorkerIdxTls(worker_idx);
    eng::os::SteerSimThreadToPerfCores(cfg_.hard_pin_perf_cores);
    eng::fpu::EnsureDeterministicMxcsr();

    const uint64_t spin_tsc_budget = static_cast<uint64_t>(cfg_.spin_window_us) * tsc_per_us_;
    const uint64_t waitpkg_chunk   = (tsc_per_us_ >= 500ULL) ? (25ULL * tsc_per_us_) : 87500ULL;

    uint32_t last_gen = 0u;
    for (;;) {
        uint32_t cur_gen = state_.job_gen.load(std::memory_order_acquire);
        if (cur_gen == last_gen) {
            if (state_.shutdown_flag.load(std::memory_order_acquire) != 0u) {
                break;
            }

            // Adaptive spin window governed by cfg_.spin_window_us (qpc_spin_ticks_ / WAITPKG).
            if (cfg_.spin_window_us > 0u) {
                if (use_waitpkg_ && spin_tsc_budget > 0ULL) {
                    const uint64_t dl = __rdtsc() + spin_tsc_budget;
                    (void)eng::waitpkg::SpinHoldWithWaitpkg(
                        &state_.job_gen, dl, waitpkg_chunk, true, 1u /* C0.1 */,
                        [&]() noexcept {
                            cur_gen = state_.job_gen.load(std::memory_order_acquire);
                            return (cur_gen != last_gen) ||
                                   (state_.shutdown_flag.load(std::memory_order_acquire) != 0u);
                        });
                } else {
                    LARGE_INTEGER q0{}, q1{};
                    QueryPerformanceCounter(&q0);
                    for (;;) {
                        for (uint32_t k = 0u; k < 32u; ++k) {
                            cur_gen = state_.job_gen.load(std::memory_order_acquire);
                            if (cur_gen != last_gen ||
                                state_.shutdown_flag.load(std::memory_order_acquire) != 0u) {
                                break;
                            }
                            _mm_pause();
                        }
                        if (cur_gen != last_gen ||
                            state_.shutdown_flag.load(std::memory_order_acquire) != 0u) {
                            break;
                        }
                        QueryPerformanceCounter(&q1);
                        if ((q1.QuadPart - q0.QuadPart) >= qpc_spin_ticks_) {
                            break;
                        }
                    }
                }
            }

            if (cur_gen == last_gen) {
                if (state_.shutdown_flag.load(std::memory_order_acquire) != 0u) {
                    break;
                }
                ParkWorkerUntilGenChanges(worker_idx, last_gen);
                continue;
            }
        }

        if (state_.shutdown_flag.load(std::memory_order_acquire) != 0u) {
            break;
        }

        last_gen = cur_gen;
        eng::fpu::EnsureDeterministicMxcsr();
        try {
            RunDynamicSlice(worker_idx);
        } catch (...) {
            state_.cancel_flag.store(1, std::memory_order_relaxed);
        }
        state_.done_cnt.fetch_add(1u, std::memory_order_release);
    }
    SetWorkerIdxTls(0u);
}

void DeterministicPool::EnsureStarted() {
    const uint32_t st = init_state_.load(std::memory_order_acquire);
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

    eng::os::InitOsTune();
    const auto& topo = eng::os::GetTopologyInfo();
    use_waitpkg_ = topo.has_waitpkg;
    tsc_per_us_  = (topo.tsc_khz >= 500000ULL && topo.tsc_khz <= 20000000ULL)
        ? (topo.tsc_khz / 1000ULL)
        : 3500ULL;

    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);
    const int64_t ticks = (freq.QuadPart * static_cast<int64_t>(cfg_.spin_window_us)) / 1000000LL;
    qpc_spin_ticks_ = (ticks > 0) ? ticks : 1;

    InitializeSRWLock(reinterpret_cast<SRWLOCK*>(&srw_storage_));
    InitializeConditionVariable(reinterpret_cast<CONDITION_VARIABLE*>(&cv_storage_));
    use_wait_on_addr_ = ResolveWaitOnAddressOnce();

    static_assert(sizeof(WorkerRangeSlot) == 64u, "WorkerRangeSlot must be 64B-spaced");
    static_assert(sizeof(WorkerWaiter) == 64u, "WorkerWaiter must be 64B-spaced");

    if (!range_deques_) {
        void* mem = _aligned_malloc(sizeof(WorkerRangeSlot) * (kMaxWorkers + 1u), 64u);
        if (mem) {
            range_deques_ = reinterpret_cast<WorkerRangeSlot*>(mem);
            for (uint32_t i = 0u; i <= kMaxWorkers; ++i) {
                new (&range_deques_[i]) WorkerRangeSlot{};
            }
        }
    }
    if (!waiters_) {
        void* mem = _aligned_malloc(sizeof(WorkerWaiter) * kMaxWorkers, 64u);
        if (mem) {
            waiters_ = reinterpret_cast<WorkerWaiter*>(mem);
            for (uint32_t i = 0u; i < kMaxWorkers; ++i) {
                new (&waiters_[i]) WorkerWaiter{};
            }
        }
    }

    state_.job_gen.store(0u, std::memory_order_relaxed);
    state_.done_cnt.store(0u, std::memory_order_relaxed);
    state_.cancel_flag.store(0, std::memory_order_relaxed);
    state_.shutdown_flag.store(0u, std::memory_order_relaxed);
    state_.ec_state.store(0ULL, std::memory_order_relaxed);
    state_.waiter_stack.store(kEmptyStack, std::memory_order_relaxed);

    const uint32_t target_workers = (range_deques_ && waiters_) ? ComputeTargetWorkerCount() : 0u;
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
        if (created == 0u) {
            aux_safe_to_free_ = false;
        }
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
    if (run_inline || init_state_.load(std::memory_order_acquire) != 2u ||
        worker_count_ == 0u || !range_deques_) {
        return run_serial();
    }

    if (state_.active_owner.exchange(1u, std::memory_order_acquire) != 0u) {
        return DispatchResult::Busy;
    }

    {
        ScopedAtomicOwnerGuard owner_guard(state_.active_owner);
        if (init_state_.load(std::memory_order_acquire) != 2u ||
            state_.shutdown_flag.load(std::memory_order_acquire) != 0u ||
            worker_count_ == 0u || !range_deques_) {
            return run_serial();
        }
        const uint32_t W = worker_count_;
        const uint32_t T = W + 1u;

        state_.job           = j_in;
        state_.job.num_total = static_cast<int32_t>(T);

        // Pre-partition [0, count) evenly across the T 64B-spaced per-worker range deques.
        const uint32_t total_u = static_cast<uint32_t>(j_in.count);
        const uint32_t base    = total_u / T;
        const uint32_t rem     = total_u % T;
        uint32_t cursor = 0u;
        for (uint32_t s = 0u; s < T; ++s) {
            const uint32_t len = base + ((s < rem) ? 1u : 0u);
            range_deques_[s].range.store(PackRange(cursor, cursor + len), std::memory_order_relaxed);
            cursor += len;
        }

        state_.next_idx.store(j_in.start, std::memory_order_relaxed);
        state_.cancel_flag.store(0, std::memory_order_relaxed);
        state_.done_cnt.store(0u, std::memory_order_relaxed);

        const uint32_t next_gen = state_.job_gen.load(std::memory_order_relaxed) + 1u;
        state_.job_gen.store(next_gen, std::memory_order_seq_cst);
        // Dekker 2PC notify: fast-path zero-syscall if all workers are spinning,
        // else targeted WakeByAddressSingle for parked workers.
        EcNotify(W);

        eng::fpu::EnsureDeterministicMxcsr();
        ScopedParallelBarrierGuard barrier_guard(
            state_.cancel_flag, state_.done_cnt, W, tsc_per_us_, use_waitpkg_);
        RunDynamicSlice(0u);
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
    const DispatchResult r = Dispatch(start, count, ctx, fn);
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
        aux_safe_to_free_ = true;
        FreeAuxBuffers();
        init_state_.store(0u, std::memory_order_release);
    }
}

} // namespace eng::par
