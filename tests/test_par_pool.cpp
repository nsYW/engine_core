#include "par_pool.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <thread>

namespace {

constexpr uint32_t kStallMs = 10000u;

std::atomic<uint64_t> g_jobs{0};
std::atomic<uint64_t> g_suspends{0};
std::atomic<bool>     g_interrupt_failed{false};
std::atomic<bool>     g_stop{false};

void PauseUs(uint32_t us) {
    LARGE_INTEGER freq{}, now{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&now);
    const int64_t resume = now.QuadPart + static_cast<int64_t>(us) * freq.QuadPart / 1000000;
    do { YieldProcessor(); QueryPerformanceCounter(&now); } while (now.QuadPart < resume);
}

// A lost wake-up leaves the caller in its completion barrier forever, so the verdict has to come from another thread.
void Watchdog() {
    uint64_t last  = 0u;
    uint32_t still = 0u;
    while (!g_stop.load(std::memory_order_acquire)) {
        Sleep(100);
        const uint64_t now = g_jobs.load(std::memory_order_acquire);
        still = (now == last) ? still + 100u : 0u;
        last  = now;
        if (still >= kStallMs) {
            std::printf("[FAIL] DeterministicPool: dispatch %llu never completed\n",
                        static_cast<unsigned long long>(now + 1u));
            std::fflush(stdout);
            ExitProcess(1);
        }
    }
}

// Stops the caller for 50-300 us at arbitrary points, as the scheduler does on a loaded machine; the workers go on. That
// includes the few instructions between publishing a job and waking the workers.
void InterruptCaller(HANDLE caller) {
    uint32_t rng = 0x2545F491u;
    while (!g_stop.load(std::memory_order_acquire)) {
        rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
        PauseUs(rng % 200u);
        if (SuspendThread(caller) == static_cast<DWORD>(-1)) {
            g_interrupt_failed.store(true, std::memory_order_release);
            break;
        }
        g_suspends.fetch_add(1u, std::memory_order_relaxed);
        PauseUs(50u + (rng >> 8) % 250u);
        if (ResumeThread(caller) == static_cast<DWORD>(-1)) {
            g_interrupt_failed.store(true, std::memory_order_release);
            break;
        }
    }
    CloseHandle(caller);
}

// Short jobs with pauses around the spin window: at each dispatch some workers are parked, some still spin.
bool CheckEveryDispatchCompletes(uint32_t run_ms) {
    eng::par::DeterministicPool pool;
    eng::par::PoolConfig cfg{};
    cfg.max_threads      = 12;
    cfg.spin_window_us   = 5u;
    cfg.inline_threshold = 1u;
    pool.Configure(cfg);
    pool.EnsureStarted();
    if (pool.ActiveWorkers() == 0u) {
        std::printf("[FAIL] DeterministicPool: no worker threads started\n");
        pool.Shutdown(false, true);
        return false;
    }

    uint32_t  rng          = 0x9E3779B9u;
    uint64_t  wrong        = 0u;
    uint64_t  non_parallel = 0u;
    const ULONGLONG end = GetTickCount64() + run_ms;
    while (GetTickCount64() < end) {
        rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5;
        const int32_t count = 2 + static_cast<int32_t>(rng % 62u);
        std::atomic<int64_t> sum{0};
        const eng::par::DispatchResult res = pool.Dispatch(0, count, &sum, [](void* ctx, int32_t idx, std::atomic<int32_t>*) {
            reinterpret_cast<std::atomic<int64_t>*>(ctx)->fetch_add(idx + 1, std::memory_order_relaxed);
        });
        if (res != eng::par::DispatchResult::Parallel) ++non_parallel;
        if (sum.load() != static_cast<int64_t>(count) * (count + 1) / 2) ++wrong;
        g_jobs.fetch_add(1u, std::memory_order_release);

        PauseUs((rng >> 8) % 16u);
    }
    pool.Shutdown(false, true);
    if (non_parallel != 0u || wrong != 0u) {
        std::printf("[FAIL] DeterministicPool: wrong=%llu non_parallel=%llu\n",
                    static_cast<unsigned long long>(wrong),
                    static_cast<unsigned long long>(non_parallel));
        return false;
    }
    return g_jobs.load(std::memory_order_acquire) > 0u;
}

}

int main(int argc, char** argv) {
    const uint32_t run_ms = (argc > 1) ? static_cast<uint32_t>(std::atoi(argv[1])) * 1000u : 20000u;

    HANDLE caller = OpenThread(THREAD_SUSPEND_RESUME, FALSE, GetCurrentThreadId());
    if (!caller) {
        std::printf("[FAIL] DeterministicPool: OpenThread failed (%lu)\n", GetLastError());
        return 1;
    }

    std::thread interrupter(InterruptCaller, caller);
    std::thread watchdog(Watchdog);
    const bool dispatch_ok = CheckEveryDispatchCompletes(run_ms);
    g_stop.store(true, std::memory_order_release);
    watchdog.join();
    interrupter.join();

    const uint64_t suspends = g_suspends.load(std::memory_order_acquire);
    const bool interrupt_ok = !g_interrupt_failed.load(std::memory_order_acquire) && suspends > 0u;
    const bool ok = dispatch_ok && interrupt_ok;

    std::printf("%s DeterministicPool: %llu dispatches completed (%llu suspends)\n",
                ok ? "[PASS]" : "[FAIL]",
                static_cast<unsigned long long>(g_jobs.load()),
                static_cast<unsigned long long>(suspends));
    return ok ? 0 : 1;
}
