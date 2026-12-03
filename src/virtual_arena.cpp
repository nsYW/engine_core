#include "virtual_arena.h"
#include "os_tune.h"
#include "cpu_features.h"

namespace eng::mem {

bool AllocWxDualMap(size_t min_bytes, bool prefer_large_pages, WxDualMap& out) noexcept {
    out = {};
    if (min_bytes == 0) return false;
    const size_t sz = (min_bytes + 65535u) & ~size_t(65535u);

    if (prefer_large_pages && !eu4_cpu::IsLowRamMachine() && eu4_ostune::CanUseLargePages()) {
        const size_t lp_min = eu4_ostune::GetLargePageMinBytes();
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

void FreeWxDualMap(WxDualMap& region) noexcept {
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

    if (prefer_large_pages && !eu4_cpu::IsLowRamMachine() && eu4_ostune::CanUseLargePages()) {
        const size_t lp_min = eu4_ostune::GetLargePageMinBytes();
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
