#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace eng::par {
class DeterministicPool;
}

namespace eng::io {

namespace detail {
struct PrefetchRunState;
}

struct ManifestHeader {
    uint32_t magic          = 0u;
    uint32_t version        = 0u;
    uint64_t playset_hash   = 0u;
    uint32_t entry_count    = 0u;
    uint64_t fnv1a_checksum = 0u;
};

struct PrefetchStats {
    uint64_t files_scheduled  = 0u;
    uint64_t files_prefetched = 0u;
    uint64_t files_missing    = 0u;
    uint64_t bytes_prefetched = 0u;
    uint64_t elapsed_us       = 0u;
};

// Playset-keyed startup access recorder and parallel OS page-cache / RAM prefetcher.
//
// Thread-safety & DLL lifecycle:
// - Construction never spawns threads (safe inside DllMain / static initialization).
// - Recording uses a lock-free stop gate so post-startup runtime I/O incurs zero lock overhead.
// - Manifest persistence uses atomic sibling temp-file write + MoveFileExW with bounded backoff.
// - Destructor checks RtlDllShutdownInProgress() to avoid OS Loader Lock deadlocks on process exit.
class StartupPrefetchEngine {
public:
    static constexpr uint32_t kManifestMagic          = 0x50465345u; // "ESFP"
    static constexpr uint32_t kManifestVersion        = 1u;
    static constexpr size_t   kDefaultMaxEntries      = 16384u;
    static constexpr size_t   kMaxManifestFileBytes   = 32u * 1024u * 1024u;
    static constexpr uint32_t kDefaultMaxThreads      = 4u;
    static constexpr uint64_t kDefaultMaxTotalBytes   = 512ULL * 1024ULL * 1024ULL;
    static constexpr uint32_t kHardMaxPrefetchThreads = 16u;

    explicit StartupPrefetchEngine(size_t max_entries = kDefaultMaxEntries) noexcept;
    ~StartupPrefetchEngine();

    StartupPrefetchEngine(const StartupPrefetchEngine&) = delete;
    StartupPrefetchEngine& operator=(const StartupPrefetchEngine&) = delete;

    // Normalizes a Windows path ('\\' -> '/', ASCII lowercase, strip "./").
    // Returns empty string for empty or malformed paths.
    static std::wstring normalize_path(std::wstring_view raw_path);

    // Returns true if the path belongs to a volatile/dynamic directory or extension
    // (e.g. save games, logs, cache, shadercache, crashes, dumps, .tmp, .log, .dmp).
    static bool is_dynamic_path(std::wstring_view path) noexcept;

    // Records a file accessed during startup. Deduplicates normalized paths, ignores dynamic
    // paths, and enforces the configured max_entries cap.
    bool record_access(std::wstring_view path, uint64_t file_size = 0u);

    // Freezes recording once startup finishes so runtime saves/logs are never captured.
    void stop_recording() noexcept;

    // Clears recorded paths and sets the recording state.
    void reset_recording(bool active = true);

    bool   is_recording() const noexcept;
    size_t recorded_count() const noexcept;
    std::vector<std::wstring> snapshot_recorded_paths() const;

    // Atomically persists recorded paths for playset_hash via sibling temp + MoveFileExW.
    bool save_manifest(const std::wstring& manifest_path, uint64_t playset_hash) const;

    // Validates magic, version, playset_hash, size bounds (<= 32 MiB), and FNV-1a checksum
    // before reserving or allocating out_paths.
    static bool load_manifest(
        const std::wstring&        manifest_path,
        uint64_t                   expected_playset_hash,
        std::vector<std::wstring>& out_paths);

    // Launches parallel background prefetching of paths into OS page cache / RAM.
    // Honors max_total_bytes budget and optional DeterministicPool (caller must wait/cancel
    // before destroying pool). Returns false if a prefetch run is already active or cannot start.
    bool launch_prefetch(
        std::vector<std::wstring>    paths,
        uint32_t                     max_threads     = kDefaultMaxThreads,
        uint64_t                     max_total_bytes = kDefaultMaxTotalBytes,
        eng::par::DeterministicPool* pool            = nullptr);

    // Cancels any active prefetch run and joins all worker threads.
    void cancel_and_join();

    // Waits for any active prefetch run to complete and joins all worker threads.
    void wait_complete();

    // Pass process_terminating=true only during DllMain(DLL_PROCESS_DETACH, lpvReserved != nullptr).
    void shutdown(bool process_terminating = false);

    bool          is_running() const noexcept;
    PrefetchStats stats() const noexcept;

private:
    struct RecordedEntry {
        std::wstring path;
        uint64_t     file_size = 0u;
    };

    void JoinWorkersInternal(bool request_cancel);

    size_t                           max_entries_ = kDefaultMaxEntries;
    mutable void*                    rec_srw_     = nullptr;
    mutable void*                    run_srw_     = nullptr;
    void*                            run_cv_      = nullptr;

    std::atomic<bool>                recording_active_{true};
    std::atomic<bool>                terminating_{false};

    std::vector<RecordedEntry>       recorded_;
    std::unordered_set<std::wstring> seen_paths_;

    std::shared_ptr<detail::PrefetchRunState> current_run_;
    std::vector<void*>                        worker_handles_;
    bool                                      joining_   = false;
    bool                                      launching_ = false;
};

} // namespace eng::io
