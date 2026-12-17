#pragma once

#include <cstdint>

namespace eng::startup {

using DeferredStartupCallback = void(*)(void* user_ctx);

struct HostStartupLayout {
    uint16_t subsystem       = 0;
    bool     has_dynamic_crt = false;
    bool     is_early_boot   = false;
};

bool QueryHostStartupLayout(uintptr_t host_base, HostStartupLayout& out_layout) noexcept;

bool ScheduleDeferredStartup(DeferredStartupCallback cb, void* user_ctx = nullptr) noexcept;

void CancelDeferredStartup() noexcept;

bool HasDeferredStartupFired() noexcept;

}
