#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cstddef>
#include <cstdint>

namespace eng::mem {

struct WxDualMap {
    HANDLE   section         = nullptr;
    uint8_t* rw_base         = nullptr;
    uint8_t* rx_base         = nullptr;
    size_t   size            = 0;
    bool     wx_dual         = false;
    bool     used_large_page = false;
};

// Allocates a W^X dual-mapped region (rw_base = PAGE_READWRITE, rx_base = PAGE_EXECUTE_READ).
// Falls back to VirtualAlloc(PAGE_EXECUTE_READWRITE) only if section mapping fails (e.g. restricted sandbox).
bool AllocWxDualMap(size_t min_bytes, bool prefer_large_pages, WxDualMap& out) noexcept;
void FreeWxDualMap(WxDualMap& region) noexcept;

struct DataRegion {
    void*  ptr             = nullptr;
    size_t size            = 0;
    bool   used_large_page = false;
};

bool AllocDataRegion(size_t min_bytes, bool prefer_large_pages, DataRegion& out) noexcept;
void FreeDataRegion(DataRegion& region) noexcept;

}
