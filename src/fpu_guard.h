#pragma once
#include <cstdint>
#include <immintrin.h>

namespace eng::fpu {

constexpr uint32_t kMxcsrControlMask     = 0xFFC0u;
constexpr uint32_t kMxcsrCanonicalCtrl   = 0x1F80u;

__forceinline uint32_t ReadMxcsr() noexcept {
    return _mm_getcsr();
}

__forceinline bool IsDeterministicMxcsr(uint32_t mxcsr) noexcept {
    return (mxcsr & kMxcsrControlMask) == kMxcsrCanonicalCtrl;
}

// Single-branch hot-path check: returns true if MXCSR was drifted and had to be repaired.
__forceinline bool EnsureDeterministicMxcsr() noexcept {
    const uint32_t cur = _mm_getcsr();
    if ((cur & kMxcsrControlMask) == kMxcsrCanonicalCtrl) {
        return false;
    }
    _mm_setcsr((cur & ~kMxcsrControlMask) | kMxcsrCanonicalCtrl);
    return true;
}

struct ScopedDeterministicMxcsr {
    uint32_t saved_mxcsr = 0;
    bool     repaired    = false;

    ScopedDeterministicMxcsr() noexcept {
        saved_mxcsr = _mm_getcsr();
        if ((saved_mxcsr & kMxcsrControlMask) != kMxcsrCanonicalCtrl) {
            repaired = true;
            _mm_setcsr((saved_mxcsr & ~kMxcsrControlMask) | kMxcsrCanonicalCtrl);
        }
    }

    ~ScopedDeterministicMxcsr() noexcept {
        if (repaired) {
            _mm_setcsr(saved_mxcsr);
        }
    }

    ScopedDeterministicMxcsr(const ScopedDeterministicMxcsr&) = delete;
    ScopedDeterministicMxcsr& operator=(const ScopedDeterministicMxcsr&) = delete;
};

}
