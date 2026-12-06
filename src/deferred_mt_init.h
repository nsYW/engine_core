#pragma once
// -----------------------------------------------------------------------------
// engine_core: Deferred static-CRT (/MT) startup hook.
// Prevents CreateThread / TLS-callback / CRT-lock races during DLL_PROCESS_ATTACH
// on static-/MT hosts (Stellaris, HOI4, etc.) by firing right before WinMain/main.
// -----------------------------------------------------------------------------

#include <cstdint>

namespace eng::startup {

using DeferredStartupCallback = void(*)(void* user_ctx);

struct HostStartupLayout {
    uint16_t subsystem       = 0;     // IMAGE_SUBSYSTEM_WINDOWS_GUI (2) or CUI (3)
    bool     has_dynamic_crt = false; // Imports ucrtbase / api-ms-win-crt-runtime / msvcr*
    bool     is_early_boot   = false; // Single-thread process && user-mode CPU time < 80ms
};

bool QueryHostStartupLayout(uintptr_t host_base, HostStartupLayout& out_layout) noexcept;

// Installs a 1-shot IAT hook on the host executable to invoke `cb(user_ctx)` strictly AFTER
// MSVC static CRT _initterm_e, _initterm, and __dyn_tls_init complete:
//   - Static /MT GUI hosts (HOI4, Stellaris): fires on GetStartupInfoW Call #2 (__scrt_get_show_window_mode)
//   - Dynamic /MD GUI hosts: fires on GetStartupInfoW Call #1
//   - Static /MT CUI hosts: fires on GetEnvironmentStringsW (post __dyn_tls_init), or async-defers off
//     GetStartupInfoW Call #1 if no GetEnvironmentStringsW IAT slot exists (never runs synchronously on Call #1)
// If the process is already past early startup (late inject) or no hookable IAT slot exists,
// invokes `cb(user_ctx)` immediately and returns true.
bool ScheduleDeferredStartup(DeferredStartupCallback cb, void* user_ctx = nullptr) noexcept;

// Cancels an armed (not yet fired) deferred startup callback and safely CAS-restores the IAT slot
// if no other DLL has chained on top of our detour.
void CancelDeferredStartup() noexcept;

bool HasDeferredStartupFired() noexcept;

} // namespace eng::startup
