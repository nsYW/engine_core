#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "parallel_save_arena.h"
#include "fpu_guard.h"
#include "os_tune.h"

#include <algorithm>
#include <thread>
#include <vector>

namespace eng::save::detail {

namespace {

std::atomic<int> g_qpc_freq_state{0}; // 0=uninit, 1=initing, 2=ready
int64_t          g_qpc_freq = 10000000LL;

int64_t GetQpcFrequency() noexcept {
    if (g_qpc_freq_state.load(std::memory_order_acquire) != 2) {
        int expected = 0;
        if (g_qpc_freq_state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
            LARGE_INTEGER f{};
            QueryPerformanceFrequency(&f);
            g_qpc_freq = (f.QuadPart > 0) ? f.QuadPart : 10000000LL;
            g_qpc_freq_state.store(2, std::memory_order_release);
        } else {
            uint32_t spins = 0u;
            while (g_qpc_freq_state.load(std::memory_order_acquire) != 2) {
                if (spins < 64u) {
                    YieldProcessor();
                    ++spins;
                } else {
                    SwitchToThread();
                }
            }
        }
    }
    return g_qpc_freq;
}

} // namespace

uint64_t QueryMonotonicMicros() noexcept {
    LARGE_INTEGER now{};
    QueryPerformanceCounter(&now);
    const uint64_t ticks = static_cast<uint64_t>(now.QuadPart);
    const uint64_t freq  = static_cast<uint64_t>(GetQpcFrequency());
    const uint64_t whole = ticks / freq;
    const uint64_t rem   = ticks % freq;
    return whole * 1000000ULL + (rem * 1000000ULL) / freq;
}

uint32_t ResolveThreadCount(uint32_t max_threads, const eng::par::DeterministicPool* pool) noexcept {
    if (max_threads == 1u) {
        return 1u;
    }
    if (max_threads > 1u) {
        const uint32_t kHardCap = eng::par::DeterministicPool::kMaxWorkers + 1u;
        return (max_threads > kHardCap) ? kHardCap : max_threads;
    }
    if (pool != nullptr) {
        const uint32_t target = pool->ComputeTargetWorkerCount() + 1u;
        return (target < 1u) ? 1u : target;
    }
    uint32_t rec = eng::os::GetRecommendedParForWorkers() + 1u;
    if (rec <= 1u) {
        const uint32_t hw = std::thread::hardware_concurrency();
        rec = (hw > 1u) ? hw : 1u;
    }
    const uint32_t kHardCap = eng::par::DeterministicPool::kMaxWorkers + 1u;
    return (rec > kHardCap) ? kHardCap : rec;
}

void EnsureWorkerDeterministicFpu() noexcept {
    eng::fpu::EnsureDeterministicMxcsr();
}

void DispatchBlocks(
    uint32_t                     num_blocks,
    uint32_t                     max_threads,
    eng::par::DeterministicPool* pool,
    void*                        ctx,
    BlockTaskCallback            run_block,
    std::atomic<int32_t>*        cancel_flag)
{
    if (num_blocks == 0u || !run_block) return;

    if (pool != nullptr) {
        struct PoolAdapter {
            void*                 user_ctx;
            BlockTaskCallback     run_block;
            std::atomic<int32_t>* user_cancel;
        };
        PoolAdapter adapter{ctx, run_block, cancel_flag};

        auto pool_cb = [](void* raw, int32_t idx, std::atomic<int32_t>* pool_cancel) {
            auto* a = static_cast<PoolAdapter*>(raw);
            if (a->user_cancel && a->user_cancel->load(std::memory_order_relaxed) != 0) {
                if (pool_cancel) pool_cancel->store(1, std::memory_order_relaxed);
                return;
            }
            a->run_block(a->user_ctx, static_cast<uint32_t>(idx));
            if (a->user_cancel && a->user_cancel->load(std::memory_order_relaxed) != 0) {
                if (pool_cancel) pool_cancel->store(1, std::memory_order_relaxed);
            }
        };

        const eng::par::DispatchResult res = pool->DispatchWithThreshold(
            0, static_cast<int32_t>(num_blocks), 0u, &adapter, pool_cb);
        if (res != eng::par::DispatchResult::Busy) {
            return;
        }
        // Pool is currently busy (e.g. nested dispatch): execute deterministically inline.
        for (uint32_t b = 0u; b < num_blocks; ++b) {
            if (cancel_flag && cancel_flag->load(std::memory_order_relaxed) != 0) break;
            run_block(ctx, b);
        }
        return;
    }

    const uint32_t worker_total = (max_threads < num_blocks) ? max_threads : num_blocks;
    if (worker_total <= 1u) {
        for (uint32_t b = 0u; b < num_blocks; ++b) {
            if (cancel_flag && cancel_flag->load(std::memory_order_relaxed) != 0) break;
            run_block(ctx, b);
        }
        return;
    }

    std::atomic<uint32_t> next_block{0u};
    auto worker_loop = [&]() {
        eng::fpu::EnsureDeterministicMxcsr();
        for (;;) {
            if (cancel_flag && cancel_flag->load(std::memory_order_relaxed) != 0) return;
            const uint32_t b = next_block.fetch_add(1u, std::memory_order_relaxed);
            if (b >= num_blocks) return;
            run_block(ctx, b);
        }
    };

    const uint32_t spawn_count = worker_total - 1u;
    std::vector<std::thread> workers;
    struct ScopedThreadJoiner {
        std::vector<std::thread>& threads;
        ~ScopedThreadJoiner() noexcept {
            for (auto& t : threads) {
                if (t.joinable()) {
                    t.join();
                }
            }
        }
    } joiner{workers};

    workers.reserve(spawn_count);
    for (uint32_t w = 0u; w < spawn_count; ++w) {
        try {
            workers.emplace_back(worker_loop);
        } catch (...) {
            break;
        }
    }

    worker_loop();
}

} // namespace eng::save::detail
