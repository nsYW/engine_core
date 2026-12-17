#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cwchar>

namespace eng {
namespace loader {

constexpr size_t kPathBufLen = 4096;

inline DWORD WINAPI MissingExportStub() {
    SetLastError(ERROR_PROC_NOT_FOUND);
    return 0;
}

inline FARPROC ResolveOrStub(HMODULE mod, const char* name) {
    FARPROC p = GetProcAddress(mod, name);
    return p ? p : reinterpret_cast<FARPROC>(&MissingExportStub);
}

inline HMODULE LoadSystemDll(const wchar_t* dll_filename) {
    wchar_t sys_dir[kPathBufLen] = {};
    UINT len = GetSystemDirectoryW(sys_dir, static_cast<UINT>(kPathBufLen));
    if (len == 0 || len + 32 >= kPathBufLen) return nullptr;

    wchar_t full_path[kPathBufLen] = {};
    if (_snwprintf_s(full_path, kPathBufLen, _TRUNCATE, L"%s\\%s", sys_dir, dll_filename) <= 0) {
        return nullptr;
    }
    return LoadLibraryW(full_path);
}

inline bool MatchTargetProcess(const wchar_t* target_exe_name, wchar_t* out_exe_dir, size_t out_cap) {
    if (!target_exe_name || !out_exe_dir || out_cap == 0) return false;
    wchar_t exe_path[kPathBufLen] = {};
    DWORD n = GetModuleFileNameW(nullptr, exe_path, static_cast<DWORD>(kPathBufLen));
    if (n == 0 || n >= kPathBufLen) return false;

    const wchar_t* slash = wcsrchr(exe_path, L'\\');
    const wchar_t* base = slash ? (slash + 1) : exe_path;
    if (_wcsicmp(base, target_exe_name) != 0) return false;

    if (slash) {
        size_t dir_len = static_cast<size_t>(slash - exe_path + 1);
        if (dir_len >= out_cap) return false;
        wmemcpy(out_exe_dir, exe_path, dir_len);
        out_exe_dir[dir_len] = L'\0';
    } else {
        out_exe_dir[0] = L'\0';
    }
    return true;
}

inline void LoadPluginsFromSubdir(const wchar_t* exe_dir,
                                  const wchar_t* plugin_subdir,
                                  const wchar_t* self_dll_name) {
    wchar_t pattern[kPathBufLen] = {};
    if (_snwprintf_s(pattern, kPathBufLen, _TRUNCATE, L"%s%s\\*.dll", exe_dir, plugin_subdir) <= 0) {
        return;
    }

    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileW(pattern, &fd);
    if (hFind == INVALID_HANDLE_VALUE) return;

    do {
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) continue;
        if (self_dll_name && _wcsicmp(fd.cFileName, self_dll_name) == 0) continue;
        if (GetModuleHandleW(fd.cFileName) != nullptr) continue;

        wchar_t dll_path[kPathBufLen] = {};
        if (_snwprintf_s(dll_path, kPathBufLen, _TRUNCATE, L"%s%s\\%s", exe_dir, plugin_subdir, fd.cFileName) > 0) {
            HMODULE hm = LoadLibraryExW(dll_path, nullptr,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
            if (!hm) {
                // Fallback for Win7 without KB2533623.
                LoadLibraryW(dll_path);
            }
        }
    } while (FindNextFileW(hFind, &fd));

    FindClose(hFind);
}

}
}
