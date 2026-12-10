#pragma once
// Deferred static-CRT (/MT) startup hook: invokes cb after CRT _initterm/__dyn_tls_init complete.

#include <cstdint>

namespace eng::startup {

using DeferredStartupCallback = void(*)(void* user_ctx);

struct HostStartupLayout {
    uint16_t subsystem       = 0;     // IMAGE_SUBSYSTEM_WINDOWS_GUI (2) or CUI (3)
    bool     has_dynamic_crt = false;
    bool     is_early_boot   = false;
};

bool QueryHostStartupLayout(uintptr_t host_base, HostStartupLayout& out_layout) noexcept;

// Installs a 1-shot IAT hook to run cb(user_ctx) post-CRT init; runs immediately on late inject.
bool ScheduleDeferredStartup(DeferredStartupCallback cb, void* user_ctx = nullptr) noexcept;

// Cancels an unfired callback and CAS-restores the IAT slot if unchained.
void CancelDeferredStartup() noexcept;

bool HasDeferredStartupFired() noexcept;

} // namespace eng::startup
