#pragma once
// -----------------------------------------------------------------------------
// engine_core: P-WCH v2.0 WAITPKG (UMONITOR/UMWAIT) adaptive task-wait primitives
// Baseline x86-64 safe: WAITPKG is strictly gated by CPUID.(EAX=7,ECX=0):ECX[5]
// plus a one-shot SEH probe at init, with bounded TSC deadlines (zero deadlocks).
// -----------------------------------------------------------------------------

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

// Detects hardware + OS/hypervisor support for WAITPKG (UMONITOR/UMWAIT) once.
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

// 3-phase adaptive deadlock-free byte-range wait (used for signal-free task state bytes).
// Completes when `static_cast<uint8_t>(*state_ptr - done_min) <= done_span`.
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

    // Phase 1: low-latency wake (~50ns with UMONITOR/UMWAIT C0.1, or tight 4x PAUSE).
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
            (void)_umwait(1u /* C0.1 light */, dl);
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

    // Phase 2: interleaved yield + brief power-efficient monitor.
    while (static_cast<uint8_t>(*state_ptr - done_min) > done_span) {
        if (yield_loops) yield_loops->fetch_add(1u, std::memory_order_relaxed);
        SwitchToThread();
        if (static_cast<uint8_t>(*state_ptr - done_min) <= done_span) return;
        const uint64_t now = __rdtsc();
        if (detail::TscReached(now, p2_end)) break;
        if (use_waitpkg) {
            _umonitor(const_cast<uint8_t*>(state_ptr));
            if (static_cast<uint8_t>(*state_ptr - done_min) <= done_span) return;
            const uint64_t next_chunk = now + chunk25;
            const uint64_t dl = detail::TscReached(next_chunk, p2_end) ? p2_end : next_chunk;
            (void)_umwait(1u, dl);
        } else {
            for (int i = 0; i < 16; ++i) {
                _mm_pause();
                if (static_cast<uint8_t>(*state_ptr - done_min) <= done_span) return;
            }
        }
    }

    // Phase 3: long straggler wait — C0.2 deep UMWAIT frees P-core turbo headroom while avoiding kernel storm.
    uint32_t rounds = 0u;
    while (static_cast<uint8_t>(*state_ptr - done_min) > done_span) {
        if (use_waitpkg) {
            _umonitor(const_cast<uint8_t*>(state_ptr));
            if (static_cast<uint8_t>(*state_ptr - done_min) <= done_span) return;
            (void)_umwait(0u /* C0.2 deep */, __rdtsc() + chunk100);
            if (static_cast<uint8_t>(*state_ptr - done_min) <= done_span) return;
            if ((++rounds & 3u) == 0u) {
                if (yield_loops) yield_loops->fetch_add(1u, std::memory_order_relaxed);
                SwitchToThread();
            }
        } else {
            if (yield_loops) yield_loops->fetch_add(1u, std::memory_order_relaxed);
            SwitchToThread();
        }
    }
}

// Monitors `watch_ptr` in bounded chunks until either `is_ready()` returns true or `deadline_tsc` expires.
// Returns true if `is_ready()` became true before deadline.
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
