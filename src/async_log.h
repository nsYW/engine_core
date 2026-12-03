#pragma once
#include <cstdint>
#include <cstddef>

namespace eu4_log {

constexpr uint32_t kInvalidChannel = 0xFFFFFFFFu;
constexpr uint32_t kMaxChannels    = 16u;

// Initialize logger state (loader-lock safe: does NOT spawn threads in DllMain).
void InitAsyncLogger();

void StartBackgroundDrainThread();

uint32_t RegisterChannel(const char* path);

// Lock-free on the hot path; never calls CreateFileA/CloseHandle on caller thread.
void AppendLine(uint32_t channel_id, const char* line);

void AppendLinePath(const char* path, const char* line);

void FlushAll();

// Mark process terminating immediately on DLL_PROCESS_DETACH(lpvReserved != nullptr) so
// sync fallbacks never block on drain_lock held by an OS-terminated background thread.
void NotifyProcessTerminating();

void ShutdownAsyncLogger(bool process_terminating);

struct LoggerStats {
    uint64_t enqueued_lines = 0;
    uint64_t flushed_lines  = 0;
    uint64_t dropped_lines  = 0;
    uint64_t sync_fallbacks = 0;
    uint32_t active_threads = 0;
    uint32_t active_channels = 0;
};

LoggerStats GetLoggerStats();

}

namespace eng {
namespace log = ::eu4_log;
}
