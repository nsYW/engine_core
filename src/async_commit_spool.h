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

// Zero-double-write-amplification background save-commit pipeline for SP + MP local saves,
// plus synchronous direct bypass for MP Hotjoin transfer streams or critical commits.
//
// Thread-safety & DLL lifecycle:
// - Construction never spawns threads (100% DllMain / static-init safe).
// - Worker thread spawns lazily on the first AsyncBackground submit().
// - Single ordered FIFO worker guarantees sequential overwrites to the same path never race.
// - Atomic temp-file write + FlushFileBuffers + MoveFileExW(REPLACE_EXISTING | WRITE_THROUGH).
class AsyncCommitSpool {
public:
    explicit AsyncCommitSpool(size_t max_queue_depth = 8u) noexcept;
    ~AsyncCommitSpool();

    AsyncCommitSpool(const AsyncCommitSpool&) = delete;
    AsyncCommitSpool& operator=(const AsyncCommitSpool&) = delete;

    // Submits a save commit request.
    // - SyncDirect: executes transform_fn + atomic disk commit (if target_path non-empty) synchronously
    //   on the caller thread and returns final success status.
    // - AsyncBackground: moves request into the bounded FIFO queue, lazily starts the single worker
    //   thread, and returns true immediately (blocks only if queue is at max_queue_depth).
    bool submit(SaveCommitRequest req);

    // Blocks until all queued and in-flight asynchronous commits have finished (including on_complete).
    void barrier_flush();

    // Flushes all pending work and cleanly joins the worker thread.
    // Pass process_terminating=true ONLY inside DllMain(DLL_PROCESS_DETACH, lpvReserved != nullptr)
    // to avoid OS Loader Lock deadlocks.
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
    uint32_t                      pending_jobs_    = 0u;
    bool                          worker_started_  = false;
    bool                          worker_exited_   = true;
    bool                          accepting_       = true;
    bool                          stop_worker_     = false;
    std::atomic<bool>             terminating_{false};
    std::atomic<uint32_t>         worker_tid_{0u};
};

} // namespace eng::save
