#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#pragma warning(push)
#pragma warning(disable: 4091)
#include <dbghelp.h>
#pragma warning(pop)

#include "crash_dump.h"
#include "async_log.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <cwchar>

namespace eng::diag {

namespace {

constexpr size_t kDirCap    = 1024u;
constexpr size_t kPrefixCap = 128u;
constexpr size_t kLogCap    = 1024u;
constexpr size_t kPathCap   = kDirCap + kPrefixCap + 128u;

using FnMiniDumpWriteDump = BOOL(WINAPI*)(
    HANDLE hProcess,
    DWORD ProcessId,
    HANDLE hFile,
    MINIDUMP_TYPE DumpType,
    PMINIDUMP_EXCEPTION_INFORMATION ExceptionParam,
    PMINIDUMP_USER_STREAM_INFORMATION UserStreamParam,
    PMINIDUMP_CALLBACK_INFORMATION CallbackParam);

SRWLOCK          g_install_lock = SRWLOCK_INIT;
std::atomic<bool> g_installed{false};
std::atomic_flag  g_dump_triggered = ATOMIC_FLAG_INIT;

HANDLE                       g_crash_event   = nullptr; // Auto-reset: wakes standby thread
HANDLE                       g_stop_event    = nullptr; // Manual-reset: stops standby thread cleanly
HANDLE                       g_done_event    = nullptr; // Manual-reset: signals dump completion to crashing thread
HANDLE                            g_worker_thread = nullptr;
LPTOP_LEVEL_EXCEPTION_FILTER      g_prev_filter   = nullptr;
HMODULE                           g_dbghelp_mod   = nullptr;
std::atomic<FnMiniDumpWriteDump>  g_pMiniDumpWriteDump{nullptr};

wchar_t  g_dump_dir[kDirCap]{};
wchar_t  g_file_prefix[kPrefixCap]{};
char     g_log_path[kLogCap]{};
uint32_t g_minidump_type  = 0u;
bool     g_chain_previous = true;

// Written once by the crashing thread under g_dump_triggered single-shot guard before SetEvent(g_crash_event).
struct CrashContext {
    DWORD               crash_tid = 0u;
    DWORD               exc_code  = 0u;
    EXCEPTION_POINTERS* exc_ptrs  = nullptr;
};

CrashContext g_crash_ctx{};

void CopyPrefixSafe(const wchar_t* src, wchar_t* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    dst[0] = L'\0';
    if (!src || !src[0]) {
        wcsncpy_s(dst, cap, L"crash", _TRUNCATE);
        return;
    }
    size_t out_i = 0u;
    for (size_t i = 0u; src[i] != L'\0' && out_i + 1u < cap; ++i) {
        const wchar_t ch = src[i];
        // Sanitize filename characters.
        if (ch == L'\\' || ch == L'/' || ch == L':' || ch == L'*' ||
            ch == L'?'  || ch == L'"' || ch == L'<' || ch == L'>' || ch == L'|') {
            dst[out_i++] = L'_';
        } else {
            dst[out_i++] = ch;
        }
    }
    dst[out_i] = L'\0';
    if (out_i == 0u) {
        wcsncpy_s(dst, cap, L"crash", _TRUNCATE);
    }
}

bool EnsureDirectoryTreeW(const wchar_t* raw_dir) noexcept {
    if (!raw_dir || !raw_dir[0]) return false;
    wchar_t buf[kDirCap]{};
    const size_t len = wcsnlen(raw_dir, kDirCap);
    if (len == 0u || len >= kDirCap) return false;
    for (size_t i = 0u; i < len; ++i) {
        buf[i] = (raw_dir[i] == L'/') ? L'\\' : raw_dir[i];
    }
    buf[len] = L'\0';

    size_t cur_len = len;
    while (cur_len > 1u && buf[cur_len - 1u] == L'\\') {
        if (cur_len == 3u && buf[1] == L':') break;
        if (cur_len == 7u && std::wcsncmp(buf, L"\\\\?\\", 4u) == 0 && buf[5] == L':') break;
        buf[--cur_len] = L'\0';
    }

    const DWORD attr = GetFileAttributesW(buf);
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) return true;

    size_t start_idx = 0u;
    if (std::wcsncmp(buf, L"\\\\?\\UNC\\", 8u) == 0) {
        size_t pos = 8u;
        int slashes = 0;
        while (buf[pos] != L'\0' && slashes < 2) {
            if (buf[pos] == L'\\') ++slashes;
            ++pos;
        }
        start_idx = pos;
    } else if (std::wcsncmp(buf, L"\\\\?\\", 4u) == 0 && buf[4] != L'\0' && buf[5] == L':') {
        start_idx = (buf[6] == L'\\') ? 7u : 6u;
    } else if (buf[0] == L'\\' && buf[1] == L'\\') {
        size_t pos = 2u;
        int slashes = 0;
        while (buf[pos] != L'\0' && slashes < 2) {
            if (buf[pos] == L'\\') ++slashes;
            ++pos;
        }
        start_idx = pos;
    } else if (buf[0] != L'\0' && buf[1] == L':') {
        start_idx = (buf[2] == L'\\') ? 3u : 2u;
    }

    for (size_t i = start_idx; buf[i] != L'\0'; ++i) {
        if (buf[i] == L'\\' && i > 0u) {
            buf[i] = L'\0';
            CreateDirectoryW(buf, nullptr);
            buf[i] = L'\\';
        }
    }
    if (CreateDirectoryW(buf, nullptr)) return true;
    const DWORD a2 = GetFileAttributesW(buf);
    return (a2 != INVALID_FILE_ATTRIBUTES && (a2 & FILE_ATTRIBUTE_DIRECTORY));
}

bool ResolveDumpDirW(const wchar_t* requested, wchar_t* out, size_t cap) noexcept {
    if (!out || cap < 4u) return false;
    out[0] = L'\0';
    if (requested && requested[0]) {
        const size_t n = wcsnlen(requested, cap);
        if (n > 0u && n < cap) {
            for (size_t i = 0u; i < n; ++i) {
                out[i] = (requested[i] == L'/') ? L'\\' : requested[i];
            }
            out[n] = L'\0';
            size_t len = n;
            while (len > 1u && out[len - 1u] == L'\\') {
                if (len == 3u && out[1] == L':') break;
                out[--len] = L'\0';
            }
            return true;
        }
    }

    wchar_t local_app[kDirCap]{};
    const DWORD env_len = GetEnvironmentVariableW(L"LOCALAPPDATA", local_app, static_cast<DWORD>(kDirCap));
    if (env_len > 0u && env_len < kDirCap) {
        size_t blen = static_cast<size_t>(env_len);
        while (blen > 0u && (local_app[blen - 1u] == L'\\' || local_app[blen - 1u] == L'/')) {
            local_app[--blen] = L'\0';
        }
        const int n = _snwprintf_s(out, cap, _TRUNCATE, L"%s\\PdxPerfAccel\\dumps", local_app);
        if (n > 0 && static_cast<size_t>(n) < cap) return true;
    }

    const DWORD tmp_len = GetTempPathW(static_cast<DWORD>(cap), out);
    if (tmp_len > 0u && tmp_len < cap) {
        size_t len = static_cast<size_t>(tmp_len);
        while (len > 1u && out[len - 1u] == L'\\' && !(len == 3u && out[1] == L':')) {
            out[--len] = L'\0';
        }
        return true;
    }
    return false;
}

void WriteCrashDumpOnHelperThread() noexcept {
    eng::log::NotifyProcessTerminating();
    eng::log::FlushAll();

    EnsureDirectoryTreeW(g_dump_dir);

    SYSTEMTIME st{};
    GetLocalTime(&st);
    const DWORD pid = GetCurrentProcessId();
    const size_t dir_len = std::wcslen(g_dump_dir);
    const wchar_t* sep = (dir_len > 0u && g_dump_dir[dir_len - 1u] == L'\\') ? L"" : L"\\";

    wchar_t dmp_path[kPathCap]{};
    const int n = _snwprintf_s(
        dmp_path, _countof(dmp_path), _TRUNCATE,
        L"%s%s%s_%lu_%04u%02u%02u_%02u%02u%02u.dmp",
        g_dump_dir, sep, g_file_prefix,
        static_cast<unsigned long>(pid),
        static_cast<unsigned>(st.wYear), static_cast<unsigned>(st.wMonth), static_cast<unsigned>(st.wDay),
        static_cast<unsigned>(st.wHour), static_cast<unsigned>(st.wMinute), static_cast<unsigned>(st.wSecond));
    if (n <= 0 || static_cast<size_t>(n) >= _countof(dmp_path)) {
        return;
    }

    const FnMiniDumpWriteDump pMiniDumpWriteDump =
        g_pMiniDumpWriteDump.load(std::memory_order_acquire);
    if (!pMiniDumpWriteDump) {
        return;
    }

    HANDLE hFile = CreateFileW(dmp_path, GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        return;
    }

    MINIDUMP_EXCEPTION_INFORMATION mei{};
    mei.ThreadId          = g_crash_ctx.crash_tid;
    mei.ExceptionPointers = g_crash_ctx.exc_ptrs;
    mei.ClientPointers    = FALSE;

    const DWORD default_type =
        static_cast<DWORD>(MiniDumpNormal) |
        static_cast<DWORD>(MiniDumpWithDataSegs) |
        static_cast<DWORD>(MiniDumpWithIndirectlyReferencedMemory) |
        static_cast<DWORD>(MiniDumpWithThreadInfo);
    const MINIDUMP_TYPE dump_type = static_cast<MINIDUMP_TYPE>(
        g_minidump_type != 0u ? g_minidump_type : default_type);

    const BOOL ok = pMiniDumpWriteDump(
        GetCurrentProcess(),
        pid,
        hFile,
        dump_type,
        g_crash_ctx.exc_ptrs ? &mei : nullptr,
        nullptr,
        nullptr);
    FlushFileBuffers(hFile);
    CloseHandle(hFile);

    if (g_log_path[0] != '\0') {
        char dmp_utf8[kPathCap * 3u]{};
        WideCharToMultiByte(CP_UTF8, 0, dmp_path, -1, dmp_utf8, static_cast<int>(sizeof(dmp_utf8)), nullptr, nullptr);
        dmp_utf8[sizeof(dmp_utf8) - 1u] = '\0';
        char line[sizeof(dmp_utf8) + 128u]{};
        _snprintf_s(line, sizeof(line), _TRUNCATE,
                    "[crash_dump] exception=0x%08lX tid=%lu minidump=%s (%s)",
                    static_cast<unsigned long>(g_crash_ctx.exc_code),
                    static_cast<unsigned long>(g_crash_ctx.crash_tid),
                    dmp_utf8,
                    ok ? "OK" : "FAILED");
        eng::log::AppendLinePath(g_log_path, line);
        eng::log::FlushAll();
    }
}

DWORD WINAPI CrashDumpWorkerProc(LPVOID) {
    HANDLE wait_handles[2] = { g_stop_event, g_crash_event };
    for (;;) {
        const DWORD res = WaitForMultipleObjects(2u, wait_handles, FALSE, INFINITE);
        if (res == WAIT_OBJECT_0 + 1u) {
            WriteCrashDumpOnHelperThread();
            if (g_done_event) {
                SetEvent(g_done_event);
            }
            break;
        }
        break;
    }
    return 0;
}

LONG WINAPI TopLevelCrashFilter(EXCEPTION_POINTERS* exc_ptrs) {
    // Single-shot atomic_flag guard: only the first crashing thread triggers dump generation.
    if (!g_dump_triggered.test_and_set(std::memory_order_acq_rel)) {
        g_crash_ctx.crash_tid = GetCurrentThreadId();
        g_crash_ctx.exc_ptrs  = exc_ptrs;
        g_crash_ctx.exc_code  = (exc_ptrs && exc_ptrs->ExceptionRecord)
                                    ? exc_ptrs->ExceptionRecord->ExceptionCode
                                    : 0u;
        if (g_crash_event && g_done_event) {
            SetEvent(g_crash_event);
            WaitForSingleObject(g_done_event, 15000u);
        }
    }

    if (g_chain_previous && g_prev_filter) {
        return g_prev_filter(exc_ptrs);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

} // namespace

bool InstallCrashDumpHandler(const CrashDumpConfig& cfg) noexcept {
    AcquireSRWLockExclusive(&g_install_lock);
    if (g_installed.load(std::memory_order_acquire)) {
        ReleaseSRWLockExclusive(&g_install_lock);
        return true;
    }

    if (!ResolveDumpDirW(cfg.dump_dir, g_dump_dir, _countof(g_dump_dir))) {
        ReleaseSRWLockExclusive(&g_install_lock);
        return false;
    }
    CopyPrefixSafe(cfg.file_prefix, g_file_prefix, _countof(g_file_prefix));
    if (cfg.log_path && cfg.log_path[0]) {
        strncpy_s(g_log_path, cfg.log_path, _TRUNCATE);
    } else {
        g_log_path[0] = '\0';
    }
    g_minidump_type  = cfg.minidump_type;
    g_chain_previous = cfg.chain_previous;
    g_dump_triggered.clear(std::memory_order_release);

    EnsureDirectoryTreeW(g_dump_dir);

    if (!g_pMiniDumpWriteDump.load(std::memory_order_acquire)) {
        HMODULE hDbgHelp = g_dbghelp_mod ? g_dbghelp_mod : LoadLibraryW(L"dbghelp.dll");
        if (hDbgHelp) {
            g_dbghelp_mod = hDbgHelp;
            auto fn = reinterpret_cast<FnMiniDumpWriteDump>(
                GetProcAddress(hDbgHelp, "MiniDumpWriteDump"));
            if (fn) {
                g_pMiniDumpWriteDump.store(fn, std::memory_order_release);
            }
        }
    }

    g_crash_event = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    g_stop_event  = CreateEventW(nullptr, TRUE,  FALSE, nullptr);
    g_done_event  = CreateEventW(nullptr, TRUE,  FALSE, nullptr);
    if (!g_crash_event || !g_stop_event || !g_done_event) {
        if (g_crash_event) { CloseHandle(g_crash_event); g_crash_event = nullptr; }
        if (g_stop_event)  { CloseHandle(g_stop_event);  g_stop_event  = nullptr; }
        if (g_done_event)  { CloseHandle(g_done_event);  g_done_event  = nullptr; }
        ReleaseSRWLockExclusive(&g_install_lock);
        return false;
    }

    // Reserve a dedicated 128 KB stack for the standby thread so STATUS_STACK_OVERFLOW on any
    // worker/game thread still has a pristine stack for dbghelp!MiniDumpWriteDump.
    g_worker_thread = CreateThread(nullptr, 128u * 1024u, &CrashDumpWorkerProc, nullptr, 0, nullptr);
    if (!g_worker_thread) {
        CloseHandle(g_crash_event); g_crash_event = nullptr;
        CloseHandle(g_stop_event);  g_stop_event  = nullptr;
        CloseHandle(g_done_event);  g_done_event  = nullptr;
        ReleaseSRWLockExclusive(&g_install_lock);
        return false;
    }

    g_prev_filter = SetUnhandledExceptionFilter(&TopLevelCrashFilter);
    g_installed.store(true, std::memory_order_release);
    ReleaseSRWLockExclusive(&g_install_lock);
    return true;
}

void UninstallCrashDumpHandler(bool process_terminating) noexcept {
    AcquireSRWLockExclusive(&g_install_lock);
    if (!g_installed.load(std::memory_order_acquire)) {
        ReleaseSRWLockExclusive(&g_install_lock);
        return;
    }

    SetUnhandledExceptionFilter(g_prev_filter);
    g_prev_filter = nullptr;
    g_installed.store(false, std::memory_order_release);

    if (!process_terminating) {
        if (g_stop_event) {
            SetEvent(g_stop_event);
        }
        bool worker_exited = true;
        if (g_worker_thread) {
            worker_exited = (WaitForSingleObject(g_worker_thread, 2000u) == WAIT_OBJECT_0);
            CloseHandle(g_worker_thread);
            g_worker_thread = nullptr;
        }
        if (worker_exited) {
            if (g_crash_event) { CloseHandle(g_crash_event); g_crash_event = nullptr; }
            if (g_stop_event)  { CloseHandle(g_stop_event);  g_stop_event  = nullptr; }
            if (g_done_event)  { CloseHandle(g_done_event);  g_done_event  = nullptr; }
            g_pMiniDumpWriteDump.store(nullptr, std::memory_order_release);
            if (g_dbghelp_mod) {
                FreeLibrary(g_dbghelp_mod);
                g_dbghelp_mod = nullptr;
            }
        }
        g_dump_triggered.clear(std::memory_order_release);
    }

    ReleaseSRWLockExclusive(&g_install_lock);
}

bool IsCrashDumpHandlerInstalled() noexcept {
    return g_installed.load(std::memory_order_acquire);
}

} // namespace eng::diag
