#if defined(__AVX__) || defined(__AVX2__)
#error "cpu_features.cpp MUST be compiled as baseline x86-64 (NO /arch:AVX or /arch:AVX2)"
#endif

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>
#include <atomic>
#include "cpu_features.h"

namespace eng::cpu {

namespace {

std::atomic<int> g_features_state{0}; // 0=uninit, 1=initing, 2=ready
CpuFeatures      g_features{};

CpuFeatures DetectCpuFeaturesOnce() {
    CpuFeatures f{};

    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    f.logical_cpus = (si.dwNumberOfProcessors > 0) ? si.dwNumberOfProcessors : 1u;

    MEMORYSTATUSEX ms{};
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        f.total_phys_mb = ms.ullTotalPhys / (1024ULL * 1024ULL);
    }

    int regs[4]{};
    __cpuidex(regs, 0, 0);
    int max_leaf = regs[0];
    if (max_leaf < 1) return f;

    __cpuidex(regs, 1, 0);
    f.has_ssse3      = (regs[2] & (1 << 9))  != 0;
    bool has_fma     = (regs[2] & (1 << 12)) != 0;
    f.has_popcnt     = (regs[2] & (1 << 23)) != 0;
    bool has_osxsave = (regs[2] & (1 << 27)) != 0;
    bool has_avx     = (regs[2] & (1 << 28)) != 0;

    if (max_leaf >= 7 && has_osxsave && has_avx && has_fma && f.has_popcnt) {
        uint64_t xcr0 = _xgetbv(0);
        if ((xcr0 & 0x6ULL) == 0x6ULL) {
            __cpuidex(regs, 7, 0);
            bool has_bmi1 = (regs[1] & (1 << 3)) != 0;
            bool has_avx2 = (regs[1] & (1 << 5)) != 0;
            bool has_bmi2 = (regs[1] & (1 << 8)) != 0;
            if (has_avx2 && has_bmi1 && has_bmi2) {
                f.has_avx2_full = true;
            }
        }
    }
    return f;
}

}

const CpuFeatures& GetCpuFeatures() {
    if (g_features_state.load(std::memory_order_acquire) != 2) {
        int expected = 0;
        if (g_features_state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
            g_features = DetectCpuFeaturesOnce();
            g_features_state.store(2, std::memory_order_release);
        } else {
            uint32_t spins = 0u;
            while (g_features_state.load(std::memory_order_acquire) != 2) {
                if (spins < 64u) {
                    YieldProcessor();
                    ++spins;
                } else {
                    SwitchToThread();
                }
            }
        }
    }
    return g_features;
}

}
