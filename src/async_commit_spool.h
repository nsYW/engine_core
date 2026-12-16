#pragma once
#include "parallel_save_arena.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <string>
#include <vector>

namespace eng::save {

enum class SaveCommitMode : uint8_t {
    AsyncBackground = 0,
    SyncDirect      = 1
};

struct SaveCommitTelemetry {
    uint64_t jobs_submitted      = 0u;
    uint64_t jobs_completed      = 0u;
    uint64_t jobs_failed         = 0u;
    uint64_t last_handoff_us     = 0u;
    uint64_t last_compress_us    = 0u;
    uint64_t last_disk_commit_us = 0u;
    uint64_t last_raw_bytes      = 0u;
    uint64_t last_written_bytes  = 0u;
    uint32_t pending_jobs        = 0u;
};

struct SaveCommitRequest {
    std::wstring target_path;
    ShardedSavePayload payload;
    std::function<bool(const ShardedSavePayload&, std::vector<uint8_t>& out_bytes)> transform_fn;
    SaveCommitMode mode = SaveCommitMode::AsyncBackground;
    std::function<void(bool ok, uint64_t bytes_written)> on_complete;
};

// Construction is DllMain-safe; the single FIFO worker spawns lazily on first AsyncBackground submit().
class AsyncCommitSpool {
public:
    explicit AsyncCommitSpool(size_t max_queue_depth = 8u) noexcept;
    ~AsyncCommitSpool();

    AsyncCommitSpool(const AsyncCommitSpool&) = delete;
    AsyncCommitSpool& operator=(const AsyncCommitSpool&) = delete;

    // SyncDirect executes inline; AsyncBackground enqueues (blocks only at max_queue_depth).
    bool submit(SaveCommitRequest req);

    void barrier_flush();
    bool barrier_flush_timeout(uint32_t timeout_ms) noexcept;

    // Opt-in idempotent registration for synchronous drain before process ExitProcess().
    // Automatically unregistered in ~AsyncCommitSpool().
    bool RegisterForProcessExitFlush() noexcept;
    void UnregisterFromProcessExitFlush() noexcept;

    // Pass process_terminating=true ONLY in DllMain(DLL_PROCESS_DETACH, lpvReserved != nullptr) to avoid Loader Lock deadlocks.
    void shutdown(bool process_terminating = false);

    SaveCommitTelemetry telemetry() const noexcept;
    bool is_worker_running() const noexcept;

private:
    struct CommitOutcome {
        bool     ok             = false;
        uint64_t raw_bytes      = 0u;
        uint64_t written_bytes  = 0u;
        uint64_t compress_us    = 0u;
        uint64_t disk_commit_us = 0u;
    };

    static unsigned long __stdcall WorkerThreadEntry(void* param);
    void WorkerLoop();
    bool EnsureWorkerStartedLocked();
    CommitOutcome ExecuteCommit(const SaveCommitRequest& req);

    size_t                        max_queue_depth_ = 8u;
    mutable void*                 srw_storage_     = nullptr;
    void*                         cv_work_storage_ = nullptr;
    void*                         cv_space_storage_= nullptr;
    void*                         cv_idle_storage_ = nullptr;
    void*                         worker_handle_   = nullptr;

    std::deque<SaveCommitRequest> queue_;
    SaveCommitTelemetry           stats_{};
    uint32_t                      pending_jobs_        = 0u;
    uint32_t                      active_sync_commits_ = 0u;
    bool                          worker_started_  = false;
    bool                          worker_exited_   = true;
    bool                          accepting_       = true;
    bool                          stop_worker_     = false;
    std::atomic<bool>             terminating_{false};
    std::atomic<uint32_t>         worker_tid_{0u};
};

// Idempotently patches host_module_base's KERNEL32.dll!ExitProcess IAT slot so all registered
// AsyncCommitSpool instances drain synchronously before process termination.
bool InstallProcessExitFlushBarrier(uintptr_t host_module_base) noexcept;

// Drains every spool currently registered via RegisterForProcessExitFlush() up to timeout_ms total.
// Returns true if all registered spools completed pending commits within timeout_ms.
bool FlushAllRegisteredSpools(uint32_t timeout_ms = 15000u) noexcept;

} // namespace eng::save
