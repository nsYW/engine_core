#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstddef>
#include <cstdint>

namespace eng::mem {

struct WxDualMap {
    HANDLE           section         = nullptr;
    uint8_t*         rw_base         = nullptr;
    uint8_t*         rx_base         = nullptr;
    size_t           size            = 0;
    bool             wx_dual         = false;
    bool             used_large_page = false;
    // Additive fields appended at the end for 100% ABI compatibility:
    void*            unwind_table    = nullptr;
    RUNTIME_FUNCTION unwind_entry    = {};
};

// Allocates a W^X dual-mapped region (rw_base = PAGE_READWRITE, rx_base = PAGE_EXECUTE_READ).
// Falls back to VirtualAlloc(PAGE_EXECUTE_READWRITE) only if section mapping fails (e.g. restricted sandbox).
bool AllocWxDualMap(size_t min_bytes, bool prefer_large_pages, WxDualMap& out) noexcept;
// Overload with optional strict W^X enforcement (when strict_wx == true, fails closed instead of RWX fallback).
bool AllocWxDualMap(size_t min_bytes, bool prefer_large_pages, WxDualMap& out, bool strict_wx) noexcept;
void FreeWxDualMap(WxDualMap& region) noexcept;

// Flushes the instruction cache on the executable RX view after writing code through rw_base.
bool FlushCodeView(const WxDualMap& region, size_t offset = 0, size_t bytes = 0) noexcept;

// Registers / unregisters a minimal leaf x64 RUNTIME_FUNCTION + UNWIND_INFO table for the RX view
// via ntdll!RtlAddGrowableFunctionTable so SEH/stack unwinding works cleanly across JIT/trampoline code.
bool RegisterGrowableUnwindTable(WxDualMap& region, size_t code_offset = 0, size_t code_size = 0) noexcept;
void UnregisterGrowableUnwindTable(WxDualMap& region, bool process_terminating = false) noexcept;

struct DataRegion {
    void*  ptr             = nullptr;
    size_t size            = 0;
    bool   used_large_page = false;
};

bool AllocDataRegion(size_t min_bytes, bool prefer_large_pages, DataRegion& out) noexcept;
void FreeDataRegion(DataRegion& region) noexcept;

}
