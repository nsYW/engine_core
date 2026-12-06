#pragma once
// -----------------------------------------------------------------------------
// engine_core: Stack-overflow-safe UnhandledExceptionFilter MiniDump handler.
// Uses a pre-created standby helper thread woken by an auto-reset event so
// STATUS_STACK_OVERFLOW on the crashing thread still flushes async logs and
// writes a clean <dir>\<prefix>_<pid>_<ts>.dmp via dbghelp.dll!MiniDumpWriteDump.
// -----------------------------------------------------------------------------

#include <cstdint>

namespace eng::diag {

struct CrashDumpConfig {
    const wchar_t* dump_dir       = nullptr; // Directory for .dmp files (fallback: %LOCALAPPDATA%\PdxPerfAccel\dumps)
    const wchar_t* file_prefix    = L"crash";
    const char*    log_path       = nullptr; // Optional log channel to append crash dump summary
    uint32_t       minidump_type  = 0u;      // 0 => MiniDumpNormal | MiniDumpWithDataSegs | MiniDumpWithIndirectlyReferencedMemory | MiniDumpWithThreadInfo
    bool           chain_previous = true;    // Invoke previous UnhandledExceptionFilter after writing dump
};

// Installs the top-level unhandled exception filter and spawns the standby helper thread.
// WARNING: Do NOT call inside DllMain (spawns a standby thread via CreateThread).
bool InstallCrashDumpHandler(const CrashDumpConfig& cfg) noexcept;

// Restores the previous exception filter and cleanly stops the standby helper thread
// (when process_terminating == false).
void UninstallCrashDumpHandler(bool process_terminating = false) noexcept;

bool IsCrashDumpHandlerInstalled() noexcept;

} // namespace eng::diag
