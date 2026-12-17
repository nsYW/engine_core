#pragma once
#include <cstdint>
#include <cstddef>

namespace eng::log {

constexpr uint32_t kInvalidChannel = 0xFFFFFFFFu;
constexpr uint32_t kMaxChannels    = 16u;

void InitAsyncLogger();

void StartBackgroundDrainThread();

uint32_t RegisterChannel(const char* path);

void AppendLine(uint32_t channel_id, const char* line);

void AppendLinePath(const char* path, const char* line);

void FlushAll();

// Call in DLL_PROCESS_DETACH(lpvReserved != nullptr) so fallbacks never block on an OS-terminated worker's drain_lock.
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

