#pragma once
// WAITPKG (UMONITOR/UMWAIT) adaptive waits gated by CPUID.(7,0):ECX[5] + SEH probe.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <immintrin.h>
#include <intrin.h>

#include <atomic>
#include <cstdint>

namespace eng::waitpkg {

namespace detail {

__declspec(noinline) inline bool TryWaitpkgInstructionProbe() noexcept {
    volatile uint32_t dummy = 0u;
    __try {
        _umonitor(const_cast<uint32_t*>(&dummy));
        const uint64_t dl_c01 = __rdtsc() + 128ull;
        (void)_umwait(1u /* C0.1 */, dl_c01);
        _umonitor(const_cast<uint32_t*>(&dummy));
        const uint64_t dl_c02 = __rdtsc() + 128ull;
        (void)_umwait(0u /* C0.2 */, dl_c02);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

inline bool TscReached(uint64_t now, uint64_t deadline) noexcept {
    return static_cast<int64_t>(now - deadline) >= 0;
}

} // namespace detail

inline bool HasWaitpkg() noexcept {
    static std::atomic<int32_t> s_state{-1}; // -1=unprobed, 0=no, 1=yes
    int32_t cur = s_state.load(std::memory_order_acquire);
    if (cur >= 0) return cur != 0;

    int regs[4]{};
    __cpuid(regs, 0);
    bool ok = false;
    if (regs[0] >= 7) {
        int r7[4]{};
        __cpuidex(r7, 7, 0);
        if ((r7[2] & (1 << 5)) != 0) {
            ok = detail::TryWaitpkgInstructionProbe();
        }
    }
    s_state.store(ok ? 1 : 0, std::memory_order_release);
    return ok;
}

// Deadlock-free adaptive byte-range wait; completes when (uint8_t)(*state_ptr - done_min) <= done_span.
inline void WaitByteRangeV2(const volatile uint8_t* state_ptr,
                            uint8_t done_min,
                            uint8_t done_span,
                            uint64_t tsc_per_us,
                            bool active_phase,
                            bool use_waitpkg,
                            std::atomic<uint64_t>* fast_hits = nullptr,
                            std::atomic<uint64_t>* spin_hits = nullptr,
                            std::atomic<uint64_t>* yield_loops = nullptr) noexcept {
    if (!state_ptr) return;
    if (static_cast<uint8_t>(*state_ptr - done_min) <= done_span) {
        if (fast_hits) fast_hits->fetch_add(1u, std::memory_order_relaxed);
        return;
    }

    const uint64_t tpu = (tsc_per_us >= 500ull && tsc_per_us <= 20000ull) ? tsc_per_us : 3500ull;
    const uint64_t t0  = __rdtsc();
    const uint64_t p1_end = t0 + (active_phase ? (120ull * tpu) : (32ull * tpu));
    const uint64_t p2_end = t0 + (active_phase ? (400ull * tpu) : (96ull * tpu));
    const uint64_t chunk25 = 25ull * tpu;
    const uint64_t chunk100 = 100ull * tpu;

    for (;;) {
        if (use_waitpkg) {
            _umonitor(const_cast<uint8_t*>(state_ptr));
            if (static_cast<uint8_t>(*state_ptr - done_min) <= done_span) {
                if (spin_hits) spin_hits->fetch_add(1u, std::memory_order_relaxed);
                return;
            }
            const uint64_t now = __rdtsc();
            if (detail::TscReached(now, p1_end)) break;
            const uint64_t next_chunk = now + chunk25;
            const uint64_t dl = detail::TscReached(next_chunk, p1_end) ? p1_end : next_chunk;
            (void)_umwait(1u /* C0.1 */, dl);
        } else {
            _mm_pause();
            _mm_pause();
            _mm_pause();
            _mm_pause();
        }
        if (static_cast<uint8_t>(*state_ptr - done_min) <= done_span) {
            if (spin_hits) spin_hits->fetch_add(1u, std::memory_order_relaxed);
            return;
        }
        if (detail::TscReached(__rdtsc(), p1_end)) break;
    }

    uint64_t local_yields = 0ull;
    while (static_cast<uint8_t>(*state_ptr - done_min) > done_span) {
        ++local_yields;
        SwitchToThread();
        if (static_cast<uint8_t>(*state_ptr - done_min) <= done_span) break;
        const uint64_t now = __rdtsc();
        if (detail::TscReached(now, p2_end)) break;
        if (use_waitpkg) {
            _umonitor(const_cast<uint8_t*>(state_ptr));
            if (static_cast<uint8_t>(*state_ptr - done_min) <= done_span) break;
            const uint64_t next_chunk = now + chunk25;
            const uint64_t dl = detail::TscReached(next_chunk, p2_end) ? p2_end : next_chunk;
            (void)_umwait(1u, dl);
        } else {
            for (int i = 0; i < 16; ++i) {
                _mm_pause();
                if (static_cast<uint8_t>(*state_ptr - done_min) <= done_span) break;
            }
        }
    }

    // Long straggler wait: bounded C0.2 UMWAIT / SwitchToThread, then escalate to Sleep(0) -> Sleep(1)
    // so preempted workers never cause unbounded spin-thrashing or P-core turbo downclocking.
    uint32_t rounds = 0u;
    while (static_cast<uint8_t>(*state_ptr - done_min) > done_span) {
        if (use_waitpkg && rounds < 16u) {
            _umonitor(const_cast<uint8_t*>(state_ptr));
            if (static_cast<uint8_t>(*state_ptr - done_min) <= done_span) break;
            (void)_umwait(0u /* C0.2 */, __rdtsc() + chunk100);
            if (static_cast<uint8_t>(*state_ptr - done_min) <= done_span) break;
            if ((++rounds & 3u) == 0u) {
                ++local_yields;
                SwitchToThread();
            }
        } else if (rounds < 16u) {
            ++rounds;
            ++local_yields;
            SwitchToThread();
        } else if (rounds < 32u) {
            ++rounds;
            ++local_yields;
            Sleep(0);
        } else {
            ++local_yields;
            Sleep(1);
        }
    }
    if (yield_loops && local_yields != 0ull) {
        yield_loops->fetch_add(local_yields, std::memory_order_relaxed);
    }
}

template <typename ReadyPred>
inline bool SpinHoldWithWaitpkg(const volatile void* watch_ptr,
                                uint64_t deadline_tsc,
                                uint64_t chunk_tsc,
                                bool use_waitpkg,
                                uint32_t c_state_ctrl,
                                ReadyPred&& is_ready) noexcept {
    if (is_ready()) return true;
    const uint64_t step = (chunk_tsc >= 1000ull) ? chunk_tsc : 20000ull;
    for (;;) {
        if (use_waitpkg && watch_ptr) {
            _umonitor(const_cast<void*>(watch_ptr));
            if (is_ready()) return true;
            const uint64_t now = __rdtsc();
            if (detail::TscReached(now, deadline_tsc)) return is_ready();
            const uint64_t next_step = now + step;
            const uint64_t dl = detail::TscReached(next_step, deadline_tsc) ? deadline_tsc : next_step;
            (void)_umwait(c_state_ctrl, dl);
        } else {
            _mm_pause();
            _mm_pause();
            _mm_pause();
            _mm_pause();
        }
        if (is_ready()) return true;
        if (detail::TscReached(__rdtsc(), deadline_tsc)) return is_ready();
    }
}

} // namespace eng::waitpkg
