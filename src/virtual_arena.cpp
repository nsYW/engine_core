#include "virtual_arena.h"
#include "os_tune.h"
#include "cpu_features.h"
#include <atomic>
#include <cstring>

namespace eng::mem {

namespace {

using FnRtlAddGrowableFunctionTable = DWORD(NTAPI*)(
    PVOID* DynamicTable,
    PRUNTIME_FUNCTION FunctionTable,
    DWORD EntryCount,
    DWORD MaximumEntryCount,
    ULONG_PTR RangeBase,
    ULONG_PTR RangeEnd);
using FnRtlDeleteGrowableFunctionTable = VOID(NTAPI*)(PVOID DynamicTable);

std::atomic<int>                 g_unwind_fn_state{0};
FnRtlAddGrowableFunctionTable    g_pRtlAddGrowableFunctionTable    = nullptr;
FnRtlDeleteGrowableFunctionTable g_pRtlDeleteGrowableFunctionTable = nullptr;

void EnsureUnwindApisResolved() noexcept {
    if (g_unwind_fn_state.load(std::memory_order_acquire) == 2) return;
    int exp = 0;
    if (g_unwind_fn_state.compare_exchange_strong(exp, 1, std::memory_order_acq_rel)) {
        HMODULE nt = GetModuleHandleW(L"ntdll.dll");
        if (nt) {
            g_pRtlAddGrowableFunctionTable = reinterpret_cast<FnRtlAddGrowableFunctionTable>(
                GetProcAddress(nt, "RtlAddGrowableFunctionTable"));
            g_pRtlDeleteGrowableFunctionTable = reinterpret_cast<FnRtlDeleteGrowableFunctionTable>(
                GetProcAddress(nt, "RtlDeleteGrowableFunctionTable"));
        }
        g_unwind_fn_state.store(2, std::memory_order_release);
    } else {
        while (g_unwind_fn_state.load(std::memory_order_acquire) != 2) {
            YieldProcessor();
        }
    }
}

bool AllocWxDualMapImpl(size_t min_bytes, bool prefer_large_pages, WxDualMap& out, bool strict_wx) noexcept {
    out = {};
    if (min_bytes == 0) return false;
    const size_t sz = (min_bytes + 65535u) & ~size_t(65535u);

    if (prefer_large_pages && !eng::cpu::IsLowRamMachine() && eng::os::CanUseLargePages()) {
        const size_t lp_min = eng::os::GetLargePageMinBytes();
        if (lp_min > 0 && (lp_min & (lp_min - 1u)) == 0) {
            const size_t lp_sz = (sz + lp_min - 1u) & ~(lp_min - 1u);
            HANDLE hMap = CreateFileMappingW(
                INVALID_HANDLE_VALUE, nullptr,
                PAGE_EXECUTE_READWRITE | SEC_LARGE_PAGES | SEC_COMMIT,
                static_cast<DWORD>(lp_sz >> 32),
                static_cast<DWORD>(lp_sz & 0xFFFFFFFFu),
                nullptr);
            if (hMap) {
                auto* rw = reinterpret_cast<uint8_t*>(
                    MapViewOfFile(hMap, FILE_MAP_WRITE | FILE_MAP_LARGE_PAGES, 0, 0, lp_sz));
                auto* rx = reinterpret_cast<uint8_t*>(
                    MapViewOfFile(hMap, FILE_MAP_READ | FILE_MAP_EXECUTE | FILE_MAP_LARGE_PAGES, 0, 0, lp_sz));
                if (rw && rx) {
                    out.section         = hMap;
                    out.rw_base         = rw;
                    out.rx_base         = rx;
                    out.size            = lp_sz;
                    out.wx_dual         = true;
                    out.used_large_page = true;
                    return true;
                }
                if (rw) UnmapViewOfFile(rw);
                if (rx) UnmapViewOfFile(rx);
                CloseHandle(hMap);
            }
        }
    }

    HANDLE hMap = CreateFileMappingW(
        INVALID_HANDLE_VALUE, nullptr, PAGE_EXECUTE_READWRITE,
        static_cast<DWORD>(sz >> 32),
        static_cast<DWORD>(sz & 0xFFFFFFFFu),
        nullptr);
    if (hMap) {
        auto* rw = reinterpret_cast<uint8_t*>(MapViewOfFile(hMap, FILE_MAP_WRITE, 0, 0, sz));
        auto* rx = reinterpret_cast<uint8_t*>(MapViewOfFile(hMap, FILE_MAP_READ | FILE_MAP_EXECUTE, 0, 0, sz));
        if (rw && rx) {
            out.section         = hMap;
            out.rw_base         = rw;
            out.rx_base         = rx;
            out.size            = sz;
            out.wx_dual         = true;
            out.used_large_page = false;
            return true;
        }
        if (rw) UnmapViewOfFile(rw);
        if (rx) UnmapViewOfFile(rx);
        CloseHandle(hMap);
    }

    if (strict_wx) {
        return false;
    }

    auto* p = reinterpret_cast<uint8_t*>(
        VirtualAlloc(nullptr, sz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (!p) return false;
    out.section         = nullptr;
    out.rw_base         = p;
    out.rx_base         = p;
    out.size            = sz;
    out.wx_dual         = false;
    out.used_large_page = false;
    return true;
}

} // namespace

bool AllocWxDualMap(size_t min_bytes, bool prefer_large_pages, WxDualMap& out) noexcept {
    return AllocWxDualMapImpl(min_bytes, prefer_large_pages, out, false);
}

bool AllocWxDualMap(size_t min_bytes, bool prefer_large_pages, WxDualMap& out, bool strict_wx) noexcept {
    return AllocWxDualMapImpl(min_bytes, prefer_large_pages, out, strict_wx);
}

bool FlushCodeView(const WxDualMap& region, size_t offset, size_t bytes) noexcept {
    if (!region.rx_base || region.size == 0u || offset >= region.size) return false;
    const size_t max_len = region.size - offset;
    const size_t len = (bytes == 0u || bytes > max_len) ? max_len : bytes;
    return FlushInstructionCache(GetCurrentProcess(), region.rx_base + offset, len) != FALSE;
}

bool RegisterGrowableUnwindTable(WxDualMap& region, size_t code_offset, size_t code_size) noexcept {
    if (!region.rx_base || !region.rw_base || region.size < 32u || region.size > 0x7FFFFFFFu) {
        return false;
    }
    if (region.unwind_table != nullptr) {
        return true;
    }
    EnsureUnwindApisResolved();
    if (!g_pRtlAddGrowableFunctionTable) return false;

    size_t eff_size = code_size;
    if (eff_size == 0u) {
        if (code_offset + 16u > region.size) return false;
        eff_size = region.size - code_offset - 16u;
    }
    if (code_offset >= region.size || eff_size == 0u || code_offset + eff_size > region.size) {
        return false;
    }

    // Place 4-byte leaf UNWIND_INFO (Version=1, Flags=0, Prolog=0, Codes=0, Frame=0) inside the region.
    size_t unwind_rva = 0u;
    if (code_offset + eff_size + 16u <= region.size) {
        unwind_rva = (region.size - 16u) & ~size_t(3u);
    } else if (code_offset >= 4u) {
        unwind_rva = 0u;
    } else {
        return false;
    }

    static constexpr uint8_t kLeafUnwindInfo[4] = { 0x01u, 0x00u, 0x00u, 0x00u };
    std::memcpy(region.rw_base + unwind_rva, kLeafUnwindInfo, sizeof(kLeafUnwindInfo));

    region.unwind_entry.BeginAddress = static_cast<DWORD>(code_offset);
    region.unwind_entry.EndAddress   = static_cast<DWORD>(code_offset + eff_size);
    region.unwind_entry.UnwindData   = static_cast<DWORD>(unwind_rva);

    void* table = nullptr;
    const DWORD status = g_pRtlAddGrowableFunctionTable(
        &table,
        &region.unwind_entry,
        1u,
        1u,
        reinterpret_cast<ULONG_PTR>(region.rx_base),
        reinterpret_cast<ULONG_PTR>(region.rx_base + region.size));
    if (status != 0u || !table) {
        region.unwind_entry = {};
        return false;
    }
    region.unwind_table = table;
    return true;
}

void UnregisterGrowableUnwindTable(WxDualMap& region, bool process_terminating) noexcept {
    if (!region.unwind_table) return;
    if (!process_terminating) {
        EnsureUnwindApisResolved();
        if (g_pRtlDeleteGrowableFunctionTable) {
            g_pRtlDeleteGrowableFunctionTable(region.unwind_table);
        }
    }
    region.unwind_table = nullptr;
    region.unwind_entry = {};
}

void FreeWxDualMap(WxDualMap& region) noexcept {
    UnregisterGrowableUnwindTable(region, false);
    if (region.wx_dual) {
        if (region.rw_base) UnmapViewOfFile(region.rw_base);
        if (region.rx_base) UnmapViewOfFile(region.rx_base);
        if (region.section) CloseHandle(region.section);
    } else if (region.rw_base) {
        VirtualFree(region.rw_base, 0, MEM_RELEASE);
    }
    region = {};
}

bool AllocDataRegion(size_t min_bytes, bool prefer_large_pages, DataRegion& out) noexcept {
    out = {};
    if (min_bytes == 0) return false;

    if (prefer_large_pages && !eng::cpu::IsLowRamMachine() && eng::os::CanUseLargePages()) {
        const size_t lp_min = eng::os::GetLargePageMinBytes();
        if (lp_min > 0 && (lp_min & (lp_min - 1u)) == 0) {
            const size_t lp_sz = (min_bytes + lp_min - 1u) & ~(lp_min - 1u);
            void* p = VirtualAlloc(nullptr, lp_sz, MEM_COMMIT | MEM_RESERVE | MEM_LARGE_PAGES, PAGE_READWRITE);
            if (p) {
                out.ptr             = p;
                out.size            = lp_sz;
                out.used_large_page = true;
                return true;
            }
        }
    }

    const size_t sz = (min_bytes + 4095u) & ~size_t(4095u);
    void* p = VirtualAlloc(nullptr, sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return false;
    out.ptr             = p;
    out.size            = sz;
    out.used_large_page = false;
    return true;
}

void FreeDataRegion(DataRegion& region) noexcept {
    if (region.ptr) {
        VirtualFree(region.ptr, 0, MEM_RELEASE);
    }
    region = {};
}

}
