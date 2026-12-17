#pragma once

#include <cstdint>

namespace eng::diag {

struct CrashDumpConfig {
    const wchar_t* dump_dir       = nullptr;
    const wchar_t* file_prefix    = L"crash";
    const char*    log_path       = nullptr;
    uint32_t       minidump_type  = 0u;
    bool           chain_previous = true;
};

// Do NOT call inside DllMain (spawns a standby helper thread via CreateThread).
bool InstallCrashDumpHandler(const CrashDumpConfig& cfg) noexcept;

void UninstallCrashDumpHandler(bool process_terminating = false) noexcept;

bool IsCrashDumpHandlerInstalled() noexcept;

}
