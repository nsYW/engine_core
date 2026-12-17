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
    // Append-only fields for ABI compatibility.
    void*            unwind_table    = nullptr;
    RUNTIME_FUNCTION unwind_entry    = {};
};

bool AllocWxDualMap(size_t min_bytes, bool prefer_large_pages, WxDualMap& out) noexcept;
bool AllocWxDualMap(size_t min_bytes, bool prefer_large_pages, WxDualMap& out, bool strict_wx) noexcept;

bool AllocNearWxDualMap(uintptr_t anchor_addr,
                        size_t size,
                        WxDualMap& out,
                        bool strict_wx = true,
                        uint64_t max_dist = 0x70000000ULL) noexcept;
void FreeWxDualMap(WxDualMap& region) noexcept;

bool FlushCodeView(const WxDualMap& region, size_t offset = 0, size_t bytes = 0) noexcept;

using FnRtlAddGrowableFunctionTable = DWORD(NTAPI*)(
    PVOID* DynamicTable,
    PRUNTIME_FUNCTION FunctionTable,
    DWORD EntryCount,
    DWORD MaximumEntryCount,
    ULONG_PTR RangeBase,
    ULONG_PTR RangeEnd);
using FnRtlGrowFunctionTable           = VOID(NTAPI*)(PVOID DynamicTable, DWORD NewEntryCount);
using FnRtlDeleteGrowableFunctionTable = VOID(NTAPI*)(PVOID DynamicTable);

struct GrowableFunctionTableApi {
    FnRtlAddGrowableFunctionTable    add_table    = nullptr;
    FnRtlGrowFunctionTable           grow_table   = nullptr;
    FnRtlDeleteGrowableFunctionTable delete_table = nullptr;
};

const GrowableFunctionTableApi& GetGrowableFunctionTableApi() noexcept;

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
