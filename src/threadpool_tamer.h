#pragma once

#include "os_tune.h"
#include <cstddef>
#include <cstdint>

namespace eng::tamer {

inline constexpr uint32_t kDefaultScoutPauseCount      = 16u;
inline constexpr uint32_t kDefaultTaskWaitSpinUs       = 32u;
inline constexpr uint32_t kDefaultHourlyStubPauseCount = 256u;

struct PoolSizingPlan {
    uint32_t normal_workers       = 4;
    uint32_t below_normal_workers = 2;
};

struct TamerStats {
    uint64_t affinity_pins_neutralized = 0;
    uint64_t affinity_passthroughs     = 0;
    bool     affinity_shield_active    = false;
};

// Guarantees deadlock-free floor: >= 4 normal & >= 2 below_normal workers.
PoolSizingPlan ComputeRecommendedPoolSplit(const eng::os::CpuTopologyInfo& topo) noexcept;

// Soft CPU-Set hint (nullptr => current thread); never hard-pins.
bool SteerThreadSoftToPerfCores(void* thread_handle = nullptr) noexcept;
bool SteerThreadSoftToBackgroundCores(void* thread_handle = nullptr) noexcept;

// Replaces single-core main-thread SetThreadAffinityMask pinning with soft P-core steering.
bool InstallMainThreadAffinityShield(uintptr_t host_base,
                                     uint32_t main_tid = 0u,
                                     const char* log_path = nullptr,
                                     bool pinned_permanent = true);

TamerStats GetTamerStats() noexcept;

// Deadlock-free bounded wait for signal-free task state bytes (state >= done_threshold).
void SafeTaskSpinWait(const volatile uint8_t* state_ptr,
                      uint8_t done_threshold = 2u,
                      uint32_t pause_iters = 64u,
                      uint32_t yield_iters = 8u) noexcept;

// W^X spin-before-yield micro-stub; preserves RCX & 16-byte RSP alignment and seals near pool RX.
struct SpinPauseYieldStubSpec {
    const char* name            = "Engine_SpinPauseYieldStub";
    uintptr_t   site_addr       = 0;
    size_t      patch_len       = 5;
    uint32_t    pause_count     = kDefaultHourlyStubPauseCount;
    // If poll_task_state: skips relocated yield when (uint8_t)(state - done_state_min) <= done_state_span.
    bool        poll_task_state = false;
    uint8_t     base_reg_idx    = 3u;  // 0=RAX, 1=RCX, 2=RDX, 3=RBX, 5=RBP, 6=RSI, 7=RDI (RSP=4 invalid)
    int32_t     off_impl        = -1;  // >= 0: deref [base_reg + off_impl]; < 0: use base_reg directly
    uint32_t    off_state       = 0u;
    uint8_t     done_state_min  = 2u;
    uint8_t     done_state_span = 1u;
};

bool InstallSpinPauseYieldStub(const SpinPauseYieldStubSpec& spec) noexcept;

bool EmitHourlySpinWaitStub(uintptr_t site_addr,
                            size_t patch_len,
                            uint32_t pause_count = kDefaultHourlyStubPauseCount) noexcept;

} // namespace eng::tamer
