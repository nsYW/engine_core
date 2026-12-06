#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "proxy_config.h"
#include "loader_core.h"

extern "C" {
FARPROC g_orig_GetFileVersionInfoA        = nullptr;
FARPROC g_orig_GetFileVersionInfoByHandle = nullptr;
FARPROC g_orig_GetFileVersionInfoExA      = nullptr;
FARPROC g_orig_GetFileVersionInfoExW      = nullptr;
FARPROC g_orig_GetFileVersionInfoSizeA    = nullptr;
FARPROC g_orig_GetFileVersionInfoSizeExA  = nullptr;
FARPROC g_orig_GetFileVersionInfoSizeExW  = nullptr;
FARPROC g_orig_GetFileVersionInfoSizeW    = nullptr;
FARPROC g_orig_GetFileVersionInfoW        = nullptr;
FARPROC g_orig_VerFindFileA               = nullptr;
FARPROC g_orig_VerFindFileW               = nullptr;
FARPROC g_orig_VerInstallFileA            = nullptr;
FARPROC g_orig_VerInstallFileW            = nullptr;
FARPROC g_orig_VerLanguageNameA           = nullptr;
FARPROC g_orig_VerLanguageNameW           = nullptr;
FARPROC g_orig_VerQueryValueA             = nullptr;
FARPROC g_orig_VerQueryValueW             = nullptr;
}

namespace {

HMODULE g_sys_version = nullptr;
bool g_plugins_loaded = false;

bool InitSystemVersion() {
    if (g_sys_version) return true;
    g_sys_version = eng::loader::LoadSystemDll(L"version.dll");
    if (!g_sys_version) return false;

    using eng::loader::ResolveOrStub;
    g_orig_GetFileVersionInfoA        = ResolveOrStub(g_sys_version, "GetFileVersionInfoA");
    g_orig_GetFileVersionInfoByHandle = ResolveOrStub(g_sys_version, "GetFileVersionInfoByHandle");
    g_orig_GetFileVersionInfoExA      = ResolveOrStub(g_sys_version, "GetFileVersionInfoExA");
    g_orig_GetFileVersionInfoExW      = ResolveOrStub(g_sys_version, "GetFileVersionInfoExW");
    g_orig_GetFileVersionInfoSizeA    = ResolveOrStub(g_sys_version, "GetFileVersionInfoSizeA");
    g_orig_GetFileVersionInfoSizeExA  = ResolveOrStub(g_sys_version, "GetFileVersionInfoSizeExA");
    g_orig_GetFileVersionInfoSizeExW  = ResolveOrStub(g_sys_version, "GetFileVersionInfoSizeExW");
    g_orig_GetFileVersionInfoSizeW    = ResolveOrStub(g_sys_version, "GetFileVersionInfoSizeW");
    g_orig_GetFileVersionInfoW        = ResolveOrStub(g_sys_version, "GetFileVersionInfoW");
    g_orig_VerFindFileA               = ResolveOrStub(g_sys_version, "VerFindFileA");
    g_orig_VerFindFileW               = ResolveOrStub(g_sys_version, "VerFindFileW");
    g_orig_VerInstallFileA            = ResolveOrStub(g_sys_version, "VerInstallFileA");
    g_orig_VerInstallFileW            = ResolveOrStub(g_sys_version, "VerInstallFileW");
    g_orig_VerLanguageNameA           = ResolveOrStub(g_sys_version, "VerLanguageNameA");
    g_orig_VerLanguageNameW           = ResolveOrStub(g_sys_version, "VerLanguageNameW");
    g_orig_VerQueryValueA             = ResolveOrStub(g_sys_version, "VerQueryValueA");
    g_orig_VerQueryValueW             = ResolveOrStub(g_sys_version, "VerQueryValueW");
    return true;
}

}

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)lpvReserved;
    if (fdwReason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hinstDLL);
        // Pin this proxy DLL for process lifetime so exported version.dll thunks can never be unmapped.
        HMODULE hPinnedSelf = nullptr;
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                           reinterpret_cast<LPCWSTR>(&DllMain), &hPinnedSelf);
        if (!InitSystemVersion()) return FALSE;

        wchar_t exe_dir[eng::loader::kPathBufLen] = {};
        if (!g_plugins_loaded && eng::loader::MatchTargetProcess(ENG_PROXY_TARGET_EXE, exe_dir, eng::loader::kPathBufLen)) {
            g_plugins_loaded = true;
            eng::loader::LoadPluginsFromSubdir(exe_dir, ENG_PROXY_PLUGIN_SUBDIR, L"version.dll");
        }
    } else if (fdwReason == DLL_PROCESS_DETACH) {
        // Intentionally never FreeLibrary(g_sys_version): exported proxy thunks jump directly
        // through g_orig_* pointers and may still be invoked by other modules during shutdown.
    }
    return TRUE;
}
