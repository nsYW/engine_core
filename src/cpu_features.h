#pragma once
#include <cstdint>

namespace eu4_cpu {

struct CpuFeatures {
    bool has_ssse3  = false;
    bool has_popcnt = false;
    bool has_avx2_full = false;
    uint64_t total_phys_mb = 0;
    uint32_t logical_cpus  = 1;
};

const CpuFeatures& GetCpuFeatures();

inline bool HasFullAvx2() { return GetCpuFeatures().has_avx2_full; }
inline bool IsLowRamMachine() {
    uint64_t mb = GetCpuFeatures().total_phys_mb;
    return mb > 0 && mb <= 8192;
}

}

namespace eng {
namespace cpu = ::eu4_cpu;
}
