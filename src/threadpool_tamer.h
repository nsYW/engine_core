#pragma once
// -----------------------------------------------------------------------------
// engine_core: Threadpool Tamer for multi-core Clausewitz engines (HOI4 / Stellaris).
// - Hybrid P/E topology-aware worker sizing (eliminates 2*N oversubscription thrash)
// - Main-thread single-core affinity pin shield (neutralizes host main-thread single-core pinning)
// - Soft CPU-Set steering (zero priority-inversion / starvation risk)
// - Deadlock-free bounded CTask::Wait() backoff primitive (no infinite CV wait!)
// -----------------------------------------------------------------------------

#include "os_tune.h"
#include <cstddef>
#include <cstdint>

namespace eng::tamer {

// Clausewitz threadpool spin/backoff tuning defaults:
// - kDefaultScoutPauseCount (16u): MESI-Shared scout backoff in TryPopOrSleep.
// - kDefaultTaskWaitSpinUs (32u): TSC-bounded responsive spin window in CTask::Wait().
// - kDefaultHourlyStubPauseCount (256u): 64 x 4 PAUSEs (~8us) for W^X barrier micro-stubs.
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

// Pure-logic worker-tier sizing for 3-tier Clausewitz CTaskThreadPool.
// Guarantees >= 4 normal & >= 2 below_normal (100% deadlock-free floor verified in HOI4/Stellaris).
PoolSizingPlan ComputeRecommendedPoolSplit(const eng::os::CpuTopologyInfo& topo) noexcept;

// Softly steers the given Win32 thread handle (nullptr => current thread) to P-cores or E-cores
// using SetThreadSelectedCpuSets (soft scheduling hint; never hard-pins or starves).
bool SteerThreadSoftToPerfCores(void* thread_handle = nullptr) noexcept;
bool SteerThreadSoftToBackgroundCores(void* thread_handle = nullptr) noexcept;

// Installs an IAT hook on host_base's KERNEL32!SetThreadAffinityMask that neutralizes
// single-core hard-pinning of the main thread (such as host startup pinning to a single logical bit),
// replacing it with soft P-core steering while passing multi-core masks through untouched.
bool InstallMainThreadAffinityShield(uintptr_t host_base,
                                     uint32_t main_tid = 0u,
                                     const char* log_path = nullptr,
                                     bool pinned_permanent = true);

TamerStats GetTamerStats() noexcept;

// 100% deadlock-free bounded backoff wait for Clausewitz CTask::Wait() state bytes
// (workers only write state >= done_threshold without signaling any CV/event!).
// Phase 1: short _mm_pause spin -> Phase 2: bounded SwitchToThread -> Phase 3: Sleep(0) / Sleep(1).
void SafeTaskSpinWait(const volatile uint8_t* state_ptr,
                      uint8_t done_threshold = 2u,
                      uint32_t pause_iters = 64u,
                      uint32_t yield_iters = 8u) noexcept;

// Specification for a W^X PAGE_EXECUTE_READ spin-before-yield micro-stub.
// Uses eng::patch::AllocNearStubForAnchor + eng::patch::InstallRawNear5Jump, relocates original
// instructions in [site_addr, site_addr + patch_len) (including E8 rel32 and RIP-relative FF 15
// IAT calls), preserves RCX and 16-byte RSP alignment, and seals the near pool to PAGE_EXECUTE_READ.
struct SpinPauseYieldStubSpec {
    const char* name            = "Engine_SpinPauseYieldStub";
    uintptr_t   site_addr       = 0;
    size_t      patch_len       = 5;
    uint32_t    pause_count     = kDefaultHourlyStubPauseCount; // 256 (64 x 4 PAUSEs ~8us)
    // Optional responsive state-polling early-exit:
    // Reads ptr = [base_reg + off_impl] (or base_reg if off_impl < 0), then state = [ptr + off_state].
    // Skips the relocated yield call when (uint8_t)(state - done_state_min) <= done_state_span.
    bool        poll_task_state = false;
    uint8_t     base_reg_idx    = 3u;  // x64 GPR index: 0=RAX, 1=RCX, 2=RDX, 3=RBX, 5=RBP, 6=RSI, 7=RDI
    int32_t     off_impl        = -1;  // >= 0: deref [base_reg + off_impl]; < 0: use base_reg directly
    uint32_t    off_state       = 0u;  // byte offset of task state inside impl/object
    uint8_t     done_state_min  = 2u;  // Clausewitz CTask done states: 2 or 3
    uint8_t     done_state_span = 1u;  // (uint8_t)(state - done_state_min) <= done_state_span
};

// Installs a W^X PAGE_EXECUTE_READ spin-before-yield stub per spec.
bool InstallSpinPauseYieldStub(const SpinPauseYieldStubSpec& spec) noexcept;

// Convenience helper for hourly barrier yield sites (default: 256 PAUSEs = 64 x 4 PAUSEs ~8us).
bool EmitHourlySpinWaitStub(uintptr_t site_addr,
                            size_t patch_len,
                            uint32_t pause_count = kDefaultHourlyStubPauseCount) noexcept;

} // namespace eng::tamer
