#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>

#include "deferred_mt_init.h"
#include "hook_util.h"

#include <atomic>
#include <cstring>

namespace eng::startup {

namespace {

using FnGetStartupInfoW        = VOID(WINAPI*)(LPSTARTUPINFOW);
using FnGetEnvironmentStringsW = LPWCH(WINAPI*)();
using FnGetCommandLineW        = LPWSTR(WINAPI*)();
using FnGetCommandLineA        = LPSTR(WINAPI*)();
using FnNtQuerySystemInfo      = NTSTATUS(NTAPI*)(SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);

// 0=unarmed, 1=arming, 2=armed, 3=fired
std::atomic<uint32_t>                g_arm_state{0u};
std::atomic<DeferredStartupCallback> g_cb{nullptr};
std::atomic<void*>                   g_cb_ctx{nullptr};
std::atomic<void*>                   g_orig_get_startup_info_w{nullptr};
std::atomic<void*>                   g_orig_get_env_strings_w{nullptr};
std::atomic<void*>                   g_orig_get_cmd_line_w{nullptr};
std::atomic<void*>                   g_orig_get_cmd_line_a{nullptr};
std::atomic<uintptr_t>               g_iat_slot{0u};
std::atomic<void*>                   g_armed_detour{nullptr};
std::atomic<uint32_t>                g_call_count{0u};
std::atomic<uint32_t>                g_required_calls{1u};
std::atomic<bool>                    g_async_fire_on_call1{false};
std::atomic<bool>                    g_call1_returned{false};
std::atomic<bool>                    g_cancel_requested{false};
std::atomic<bool>                    g_fired{false};

// Loader-lock-safe thread counter via ntdll!NtQuerySystemInformation(SystemProcessInformation)
// with direct VirtualAlloc scratch (avoids CreateToolhelp32Snapshot inside DllMain).
uint32_t CountCurrentProcessThreads() noexcept {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return 0u;
    auto fn_qsi = reinterpret_cast<FnNtQuerySystemInfo>(
        GetProcAddress(ntdll, "NtQuerySystemInformation"));
    if (!fn_qsi) return 0u;

    const uintptr_t self_pid = static_cast<uintptr_t>(GetCurrentProcessId());
    constexpr NTSTATUS kStatusInfoLengthMismatch = static_cast<NTSTATUS>(0xC0000004L);

    ULONG buf_sz = 256u * 1024u;
    constexpr ULONG kMaxBufSz = 8u * 1024u * 1024u;

    for (int attempt = 0; attempt < 5; ++attempt) {
        void* mem = VirtualAlloc(nullptr, buf_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!mem) return 0u;

        ULONG ret_len = 0u;
        const NTSTATUS st = fn_qsi(SystemProcessInformation, mem, buf_sz, &ret_len);
        if (st >= 0) {
            uint32_t result = 0u;
            const auto* base = reinterpret_cast<const uint8_t*>(mem);
            size_t off = 0u;
            while (off + sizeof(SYSTEM_PROCESS_INFORMATION) <= buf_sz) {
                const auto* spi = reinterpret_cast<const SYSTEM_PROCESS_INFORMATION*>(base + off);
                if (reinterpret_cast<uintptr_t>(spi->UniqueProcessId) == self_pid) {
                    result = spi->NumberOfThreads;
                    break;
                }
                if (spi->NextEntryOffset == 0u || spi->NextEntryOffset > buf_sz - off) {
                    break;
                }
                off += spi->NextEntryOffset;
            }
            VirtualFree(mem, 0, MEM_RELEASE);
            return result;
        }
        VirtualFree(mem, 0, MEM_RELEASE);
        if (st != kStatusInfoLengthMismatch) {
            return 0u;
        }
        ULONG next_sz = (ret_len > buf_sz) ? (ret_len + 65536u) : (buf_sz * 2u);
        if (next_sz > kMaxBufSz) return 0u;
        buf_sz = next_sz;
    }
    return 0u;
}

bool IsWineProton() noexcept {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    return ntdll && GetProcAddress(ntdll, "wine_get_version") != nullptr;
}

bool IsEarlyProcessStartup(bool has_dynamic_crt, bool has_steamstub_bind) noexcept {
    FILETIME ft_create{}, ft_exit{}, ft_kernel{}, ft_user{};
    if (!GetProcessTimes(GetCurrentProcess(), &ft_create, &ft_exit, &ft_kernel, &ft_user)) {
        return true;
    }
    // 80 ms in 100-ns FILETIME ticks (immune to slow >5s cold boots / AV scans in DllMain).
    constexpr uint64_t kMaxEarlyUserTime100ns        = 800000ULL;
    // 20 ms window covering Steam/Epic Overlay or Wine/Proton helper threads spawned during DllMain.
    constexpr uint64_t kMaxOverlayEarlyUserTime100ns = 200000ULL;
    const uint64_t user_100ns =
        (static_cast<uint64_t>(ft_user.dwHighDateTime) << 32) | ft_user.dwLowDateTime;
    if (user_100ns >= kMaxEarlyUserTime100ns) {
        return false;
    }
    const uint32_t thread_count = CountCurrentProcessThreads();
    if (thread_count == 0u || thread_count == 1u) {
        // Query unavailable or pure single-thread startup within 80 ms user CPU time.
        return true;
    }
    if (user_100ns < kMaxOverlayEarlyUserTime100ns) {
        if (thread_count <= 4u || IsWineProton() || !has_dynamic_crt || has_steamstub_bind) {
            return true;
        }
    }
    return false;
}

void FireOnce() noexcept {
    if (g_cancel_requested.load(std::memory_order_acquire)) return;
    if (g_fired.exchange(true, std::memory_order_acq_rel)) return;
    g_arm_state.store(3u, std::memory_order_release);
    DeferredStartupCallback cb = g_cb.exchange(nullptr, std::memory_order_acq_rel);
    void* ctx = g_cb_ctx.exchange(nullptr, std::memory_order_acq_rel);
    if (cb) cb(ctx);
}

struct AsyncCuiFallbackParam {
    HANDLE main_thread_dup = nullptr;
};

DWORD WINAPI DeferredAsyncFireProc(LPVOID raw_param) {
    auto* param = reinterpret_cast<AsyncCuiFallbackParam*>(raw_param);
    HANDLE hMain = param ? param->main_thread_dup : nullptr;
    if (param) {
        VirtualFree(param, 0, MEM_RELEASE);
    }

    // Wait for DetourGetStartupInfoW to finish invoking original GetStartupInfoW and return.
    uint32_t spin = 0u;
    while (!g_call1_returned.load(std::memory_order_acquire)) {
        if (g_cancel_requested.load(std::memory_order_acquire)) {
            if (hMain) CloseHandle(hMain);
            return 0;
        }
        if (++spin > 10000u) break;
        SwitchToThread();
    }

    // Observe main-thread user CPU time advancing past __acrt_initialize_stdio -> _initterm_e/_initterm
    // with cooperative SwitchToThread yields (no blind Sleep(1) race; abortable on cancellation).
    if (hMain) {
        FILETIME c0{}, e0{}, k0{}, u0{};
        const bool have_t0 = (GetThreadTimes(hMain, &c0, &e0, &k0, &u0) != FALSE);
        const uint64_t u0_ticks = (static_cast<uint64_t>(u0.dwHighDateTime) << 32) | u0.dwLowDateTime;
        for (int iter = 0; iter < 64; ++iter) {
            if (g_cancel_requested.load(std::memory_order_acquire)) {
                CloseHandle(hMain);
                return 0;
            }
            SwitchToThread();
            if (have_t0) {
                FILETIME c1{}, e1{}, k1{}, u1{};
                if (GetThreadTimes(hMain, &c1, &e1, &k1, &u1)) {
                    const uint64_t u1_ticks = (static_cast<uint64_t>(u1.dwHighDateTime) << 32) | u1.dwLowDateTime;
                    if (u1_ticks > u0_ticks) break;
                }
            }
        }
        CloseHandle(hMain);
    } else {
        for (int iter = 0; iter < 16; ++iter) {
            if (g_cancel_requested.load(std::memory_order_acquire)) return 0;
            SwitchToThread();
        }
    }

    if (!g_cancel_requested.load(std::memory_order_acquire)) {
        FireOnce();
    }
    return 0;
}

uintptr_t ResolveIatSlotFromList(uintptr_t host_base,
                                 const char* const* dlls,
                                 size_t dll_count,
                                 const char* func_name) noexcept {
    for (size_t i = 0; i < dll_count; ++i) {
        const uintptr_t slot = perf_hook::ResolveIatSlotSafe(host_base, dlls[i], func_name);
        if (slot != 0u) return slot;
    }
    return 0u;
}

VOID WINAPI DetourGetStartupInfoW(LPSTARTUPINFOW lpStartupInfo) {
    auto orig = reinterpret_cast<FnGetStartupInfoW>(
        g_orig_get_startup_info_w.load(std::memory_order_acquire));

    const uint32_t hit = g_call_count.fetch_add(1u, std::memory_order_acq_rel) + 1u;
    const uint32_t req = g_required_calls.load(std::memory_order_acquire);
    const bool should_fire = (req > 0u) && (hit >= req);

    if (should_fire) {
        const uintptr_t slot = g_iat_slot.exchange(0u, std::memory_order_acq_rel);
        g_armed_detour.store(nullptr, std::memory_order_release);
        if (slot != 0u && orig) {
            perf_hook::SwapPtrSlotLocked(
                slot,
                reinterpret_cast<void*>(orig),
                reinterpret_cast<void*>(&DetourGetStartupInfoW),
                nullptr);
        }
    }

    if (orig) orig(lpStartupInfo);

    if (should_fire) {
        if (g_async_fire_on_call1.load(std::memory_order_acquire)) {
            // Rare CUI /MT fallback without GetEnvironmentStringsW / GetCommandLine*:
            // NEVER run heavy init synchronously on Call #1 (inside __acrt_initialize_stdio).
            // OS Loader Lock is already released here, so offloading to a 1-shot thread is safe.
            auto* param = reinterpret_cast<AsyncCuiFallbackParam*>(
                VirtualAlloc(nullptr, sizeof(AsyncCuiFallbackParam), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
            if (param) {
                HANDLE hDup = nullptr;
                DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                                GetCurrentProcess(), &hDup,
                                THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0);
                param->main_thread_dup = hDup;
            }
            HANDLE h = CreateThread(nullptr, 0, &DeferredAsyncFireProc, param, 0, nullptr);
            g_call1_returned.store(true, std::memory_order_release);
            if (h) {
                CloseHandle(h);
            } else {
                if (param) {
                    if (param->main_thread_dup) CloseHandle(param->main_thread_dup);
                    VirtualFree(param, 0, MEM_RELEASE);
                }
                // Fail-closed: mark fired without blocking CRT init if thread creation fails.
                g_cb.store(nullptr, std::memory_order_release);
                g_cb_ctx.store(nullptr, std::memory_order_release);
                g_arm_state.store(3u, std::memory_order_release);
            }
        } else {
            FireOnce();
        }
    }
}

LPWCH WINAPI DetourGetEnvironmentStringsW() {
    auto orig = reinterpret_cast<FnGetEnvironmentStringsW>(
        g_orig_get_env_strings_w.load(std::memory_order_acquire));

    const uintptr_t slot = g_iat_slot.exchange(0u, std::memory_order_acq_rel);
    g_armed_detour.store(nullptr, std::memory_order_release);
    if (slot != 0u && orig) {
        perf_hook::SwapPtrSlotLocked(
            slot,
            reinterpret_cast<void*>(orig),
            reinterpret_cast<void*>(&DetourGetEnvironmentStringsW),
            nullptr);
    }

    LPWCH ret = orig ? orig() : nullptr;
    FireOnce();
    return ret;
}

LPWSTR WINAPI DetourGetCommandLineW() {
    auto orig = reinterpret_cast<FnGetCommandLineW>(
        g_orig_get_cmd_line_w.load(std::memory_order_acquire));

    const uintptr_t slot = g_iat_slot.exchange(0u, std::memory_order_acq_rel);
    g_armed_detour.store(nullptr, std::memory_order_release);
    if (slot != 0u && orig) {
        perf_hook::SwapPtrSlotLocked(
            slot,
            reinterpret_cast<void*>(orig),
            reinterpret_cast<void*>(&DetourGetCommandLineW),
            nullptr);
    }

    LPWSTR ret = orig ? orig() : nullptr;
    FireOnce();
    return ret;
}

LPSTR WINAPI DetourGetCommandLineA() {
    auto orig = reinterpret_cast<FnGetCommandLineA>(
        g_orig_get_cmd_line_a.load(std::memory_order_acquire));

    const uintptr_t slot = g_iat_slot.exchange(0u, std::memory_order_acq_rel);
    g_armed_detour.store(nullptr, std::memory_order_release);
    if (slot != 0u && orig) {
        perf_hook::SwapPtrSlotLocked(
            slot,
            reinterpret_cast<void*>(orig),
            reinterpret_cast<void*>(&DetourGetCommandLineA),
            nullptr);
    }

    LPSTR ret = orig ? orig() : nullptr;
    FireOnce();
    return ret;
}

bool TryArmSingleShotIatHook(uintptr_t slot,
                             void* detour_fn,
                             std::atomic<void*>& orig_store) noexcept {
    if (!slot || !detour_fn) return false;
    void* cur = nullptr;
    if (!perf_hook::SafeReadBytes(slot, &cur, sizeof(cur)) || !cur) return false;

    orig_store.store(cur, std::memory_order_release);
    g_iat_slot.store(slot, std::memory_order_release);
    g_armed_detour.store(detour_fn, std::memory_order_release);

    void* prev = nullptr;
    if (perf_hook::SwapPtrSlotLocked(slot, detour_fn, nullptr, &prev)) {
        if (prev && prev != cur) {
            orig_store.store(prev, std::memory_order_release);
        }
        g_arm_state.store(2u, std::memory_order_release);
        return true;
    }

    g_iat_slot.store(0u, std::memory_order_release);
    g_armed_detour.store(nullptr, std::memory_order_release);
    orig_store.store(nullptr, std::memory_order_release);
    return false;
}

bool InspectHostPeSafe(uintptr_t host_base,
                       HostStartupLayout& out_layout,
                       bool& out_has_steamstub_bind) noexcept {
    out_has_steamstub_bind = false;
    __try {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(host_base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return false;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
            host_base + static_cast<size_t>(dos->e_lfanew));
        if (nt->Signature != IMAGE_NT_SIGNATURE ||
            nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            return false;
        }
        out_layout.subsystem = nt->OptionalHeader.Subsystem;
        const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
        const WORD num_sec = nt->FileHeader.NumberOfSections;
        for (WORD i = 0; i < num_sec; ++i) {
            if (_strnicmp(reinterpret_cast<const char*>(sec[i].Name), ".bind", 5) == 0 &&
                sec[i].Name[5] == '\0') {
                out_has_steamstub_bind = true;
                break;
            }
        }
        const auto& imp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (imp_dir.VirtualAddress && imp_dir.Size >= sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
            const auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(
                host_base + imp_dir.VirtualAddress);
            for (; desc->Name != 0u; ++desc) {
                const char* mod_name = reinterpret_cast<const char*>(host_base + desc->Name);
                if (_stricmp(mod_name, "ucrtbase.dll") == 0 ||
                    _strnicmp(mod_name, "api-ms-win-crt-runtime", 22) == 0 ||
                    _strnicmp(mod_name, "msvcr", 5) == 0) {
                    out_layout.has_dynamic_crt = true;
                    break;
                }
            }
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool QueryHostStartupLayoutInternal(uintptr_t host_base,
                                    HostStartupLayout& out_layout,
                                    bool& out_has_steamstub_bind) noexcept {
    out_layout = HostStartupLayout{};
    out_has_steamstub_bind = false;
    if (!host_base) {
        host_base = reinterpret_cast<uintptr_t>(GetModuleHandleA(nullptr));
    }
    if (!host_base) {
        out_layout.is_early_boot = IsEarlyProcessStartup(false, false);
        return false;
    }
    const bool pe_ok = InspectHostPeSafe(host_base, out_layout, out_has_steamstub_bind);
    out_layout.is_early_boot = IsEarlyProcessStartup(out_layout.has_dynamic_crt, out_has_steamstub_bind);
    return pe_ok;
}

} // namespace

bool QueryHostStartupLayout(uintptr_t host_base, HostStartupLayout& out_layout) noexcept {
    bool has_steamstub_bind = false;
    return QueryHostStartupLayoutInternal(host_base, out_layout, has_steamstub_bind);
}

bool ScheduleDeferredStartup(DeferredStartupCallback cb, void* user_ctx) noexcept {
    if (!cb) return false;

    uint32_t expected = 0u;
    if (!g_arm_state.compare_exchange_strong(expected, 1u, std::memory_order_acq_rel)) {
        return false;
    }

    g_cb.store(cb, std::memory_order_release);
    g_cb_ctx.store(user_ctx, std::memory_order_release);
    g_fired.store(false, std::memory_order_release);
    g_cancel_requested.store(false, std::memory_order_release);
    g_call1_returned.store(false, std::memory_order_release);
    g_async_fire_on_call1.store(false, std::memory_order_release);

    const uintptr_t host_base = reinterpret_cast<uintptr_t>(GetModuleHandleA(nullptr));
    HostStartupLayout layout{};
    bool has_steamstub_bind = false;
    if (!QueryHostStartupLayoutInternal(host_base, layout, has_steamstub_bind) || !layout.is_early_boot) {
        FireOnce();
        return true;
    }

    // Pin the current module so our 1-shot IAT detour can never be unmapped before firing.
    HMODULE hSelf = nullptr;
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                       reinterpret_cast<LPCSTR>(&DetourGetStartupInfoW), &hSelf);

    const bool is_static_cui = (!layout.has_dynamic_crt && layout.subsystem == IMAGE_SUBSYSTEM_WINDOWS_CUI);
    const bool forbid_sync_fire = is_static_cui || has_steamstub_bind;
    if (is_static_cui) {
        static constexpr const char* kEnvDlls[] = {
            "kernel32.dll",
            "api-ms-win-core-processenvironment-l1-1-0.dll",
            "api-ms-win-core-processenvironment-l1-1-1.dll",
            "kernelbase.dll"
        };
        const uintptr_t env_slot = ResolveIatSlotFromList(
            host_base, kEnvDlls, sizeof(kEnvDlls) / sizeof(kEnvDlls[0]), "GetEnvironmentStringsW");
        if (TryArmSingleShotIatHook(env_slot,
                                    reinterpret_cast<void*>(&DetourGetEnvironmentStringsW),
                                    g_orig_get_env_strings_w)) {
            return true;
        }
        // Secondary synchronous CUI /MT post-CRT anchors: GetCommandLineW / GetCommandLineA.
        const uintptr_t cmdw_slot = ResolveIatSlotFromList(
            host_base, kEnvDlls, sizeof(kEnvDlls) / sizeof(kEnvDlls[0]), "GetCommandLineW");
        if (TryArmSingleShotIatHook(cmdw_slot,
                                    reinterpret_cast<void*>(&DetourGetCommandLineW),
                                    g_orig_get_cmd_line_w)) {
            return true;
        }
        const uintptr_t cmda_slot = ResolveIatSlotFromList(
            host_base, kEnvDlls, sizeof(kEnvDlls) / sizeof(kEnvDlls[0]), "GetCommandLineA");
        if (TryArmSingleShotIatHook(cmda_slot,
                                    reinterpret_cast<void*>(&DetourGetCommandLineA),
                                    g_orig_get_cmd_line_a)) {
            return true;
        }
    }

    static constexpr const char* kProcThreadDlls[] = {
        "kernel32.dll",
        "api-ms-win-core-processthreads-l1-1-0.dll",
        "api-ms-win-core-processthreads-l1-1-1.dll",
        "api-ms-win-core-processthreads-l1-1-2.dll",
        "kernelbase.dll"
    };
    const uintptr_t slot = ResolveIatSlotFromList(
        host_base, kProcThreadDlls, sizeof(kProcThreadDlls) / sizeof(kProcThreadDlls[0]), "GetStartupInfoW");
    if (!slot) {
        if (forbid_sync_fire) {
            // Static /MT CUI or SteamStub (.bind) packed host with unavailable IAT: never run synchronously inside DllMain.
            g_cb.store(nullptr, std::memory_order_release);
            g_cb_ctx.store(nullptr, std::memory_order_release);
            g_arm_state.store(0u, std::memory_order_release);
            return false;
        }
        FireOnce();
        return true;
    }

    void* cur = nullptr;
    if (!perf_hook::SafeReadBytes(slot, &cur, sizeof(cur)) || !cur) {
        if (forbid_sync_fire) {
            g_cb.store(nullptr, std::memory_order_release);
            g_cb_ctx.store(nullptr, std::memory_order_release);
            g_arm_state.store(0u, std::memory_order_release);
            return false;
        }
        FireOnce();
        return true;
    }

    g_call_count.store(0u, std::memory_order_release);
    const uint32_t req_calls =
        (!layout.has_dynamic_crt && layout.subsystem == IMAGE_SUBSYSTEM_WINDOWS_GUI) ? 2u : 1u;
    g_required_calls.store(req_calls, std::memory_order_release);
    g_async_fire_on_call1.store(is_static_cui, std::memory_order_release);
    g_orig_get_startup_info_w.store(cur, std::memory_order_release);
    g_iat_slot.store(slot, std::memory_order_release);
    g_armed_detour.store(reinterpret_cast<void*>(&DetourGetStartupInfoW), std::memory_order_release);

    void* prev = nullptr;
    if (!perf_hook::SwapPtrSlotLocked(
            slot, reinterpret_cast<void*>(&DetourGetStartupInfoW), nullptr, &prev)) {
        g_iat_slot.store(0u, std::memory_order_release);
        g_armed_detour.store(nullptr, std::memory_order_release);
        g_orig_get_startup_info_w.store(nullptr, std::memory_order_release);
        if (forbid_sync_fire) {
            g_cb.store(nullptr, std::memory_order_release);
            g_cb_ctx.store(nullptr, std::memory_order_release);
            g_arm_state.store(0u, std::memory_order_release);
            return false;
        }
        FireOnce();
        return true;
    }
    if (prev && prev != cur) {
        g_orig_get_startup_info_w.store(prev, std::memory_order_release);
    }
    g_arm_state.store(2u, std::memory_order_release);
    return true;
}

void CancelDeferredStartup() noexcept {
    g_cancel_requested.store(true, std::memory_order_release);
    g_cb.store(nullptr, std::memory_order_release);
    g_cb_ctx.store(nullptr, std::memory_order_release);
    g_async_fire_on_call1.store(false, std::memory_order_release);

    const uintptr_t slot = g_iat_slot.exchange(0u, std::memory_order_acq_rel);
    void* expected_detour = g_armed_detour.exchange(nullptr, std::memory_order_acq_rel);
    if (slot != 0u && expected_detour != nullptr) {
        void* orig = nullptr;
        if (expected_detour == reinterpret_cast<void*>(&DetourGetStartupInfoW)) {
            orig = g_orig_get_startup_info_w.load(std::memory_order_acquire);
        } else if (expected_detour == reinterpret_cast<void*>(&DetourGetEnvironmentStringsW)) {
            orig = g_orig_get_env_strings_w.load(std::memory_order_acquire);
        } else if (expected_detour == reinterpret_cast<void*>(&DetourGetCommandLineW)) {
            orig = g_orig_get_cmd_line_w.load(std::memory_order_acquire);
        } else if (expected_detour == reinterpret_cast<void*>(&DetourGetCommandLineA)) {
            orig = g_orig_get_cmd_line_a.load(std::memory_order_acquire);
        }
        if (orig) {
            // CAS-restore only when slot still holds our detour (never clobber chained hooks).
            perf_hook::SwapPtrSlotLocked(slot, orig, expected_detour, nullptr);
        }
    }

    uint32_t expected_state = 2u;
    g_arm_state.compare_exchange_strong(expected_state, 0u, std::memory_order_acq_rel);
}

bool HasDeferredStartupFired() noexcept {
    return g_fired.load(std::memory_order_acquire);
}

} // namespace eng::startup
