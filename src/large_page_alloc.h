#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <atomic>
#include <cstddef>
#include <cstdint>

namespace engine_core {

namespace detail {

inline std::atomic<int>    g_lp_probe_state{0};
inline std::atomic<bool>   g_lp_ready{false};
inline std::atomic<size_t> g_lp_min_bytes{0u};

inline bool IsPowerOfTwoSize(size_t v) noexcept {
    return v != 0u && (v & (v - 1u)) == 0u;
}

} // namespace detail

inline bool TryEnableLockMemoryPrivilege() noexcept {
    if (detail::g_lp_probe_state.load(std::memory_order_acquire) == 2) {
        return detail::g_lp_ready.load(std::memory_order_relaxed);
    }

    int expected = 0;
    if (!detail::g_lp_probe_state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
        while (detail::g_lp_probe_state.load(std::memory_order_acquire) != 2) {
            YieldProcessor();
        }
        return detail::g_lp_ready.load(std::memory_order_relaxed);
    }

    bool   ready  = false;
    size_t lp_min = 0u;

    HMODULE advapi = GetModuleHandleW(L"advapi32.dll");
    bool    loaded = false;
    if (!advapi) {
        advapi = LoadLibraryW(L"advapi32.dll");
        loaded = (advapi != nullptr);
    }

    if (advapi) {
        using FnOpenProcessToken      = BOOL(WINAPI*)(HANDLE, DWORD, PHANDLE);
        using FnLookupPrivilegeValueW = BOOL(WINAPI*)(LPCWSTR, LPCWSTR, PLUID);
        using FnAdjustTokenPrivileges = BOOL(WINAPI*)(HANDLE, BOOL, PTOKEN_PRIVILEGES, DWORD, PTOKEN_PRIVILEGES, PDWORD);

        auto pOpenProcessToken      = reinterpret_cast<FnOpenProcessToken>(GetProcAddress(advapi, "OpenProcessToken"));
        auto pLookupPrivilegeValueW = reinterpret_cast<FnLookupPrivilegeValueW>(GetProcAddress(advapi, "LookupPrivilegeValueW"));
        auto pAdjustTokenPrivileges = reinterpret_cast<FnAdjustTokenPrivileges>(GetProcAddress(advapi, "AdjustTokenPrivileges"));

        if (pOpenProcessToken && pLookupPrivilegeValueW && pAdjustTokenPrivileges) {
            HANDLE token = nullptr;
            if (pOpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token) && token) {
                LUID luid{};
                if (pLookupPrivilegeValueW(nullptr, L"SeLockMemoryPrivilege", &luid)) {
                    TOKEN_PRIVILEGES tp{};
                    tp.PrivilegeCount           = 1u;
                    tp.Privileges[0].Luid       = luid;
                    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

                    SetLastError(ERROR_SUCCESS);
                    const BOOL  adj_ok  = pAdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
                    const DWORD adj_err = GetLastError();
                    if (adj_ok && adj_err == ERROR_SUCCESS) {
                        const size_t min_bytes = static_cast<size_t>(GetLargePageMinimum());
                        constexpr size_t kMinLargePage = 2u * 1024u * 1024u;
                        if (min_bytes >= kMinLargePage && detail::IsPowerOfTwoSize(min_bytes)) {
                            ready  = true;
                            lp_min = min_bytes;
                        }
                    }
                }
                CloseHandle(token);
            }
        }
    }

    if (loaded) {
        FreeLibrary(advapi);
    }

    detail::g_lp_min_bytes.store(lp_min, std::memory_order_relaxed);
    detail::g_lp_ready.store(ready, std::memory_order_relaxed);
    detail::g_lp_probe_state.store(2, std::memory_order_release);
    return ready;
}

inline size_t GetCachedLargePageMinimum() noexcept {
    if (!TryEnableLockMemoryPrivilege()) {
        return 0u;
    }
    return detail::g_lp_min_bytes.load(std::memory_order_relaxed);
}

inline void* AllocLargeOrFallback(size_t bytes,
                                  bool* out_used_large_pages = nullptr,
                                  size_t* out_alloc_bytes = nullptr) noexcept {
    if (out_used_large_pages) *out_used_large_pages = false;
    if (out_alloc_bytes) *out_alloc_bytes = 0u;
    if (bytes == 0u) return nullptr;

    constexpr size_t kLargePageThreshold = 256u * 1024u;
    if (bytes >= kLargePageThreshold && TryEnableLockMemoryPrivilege()) {
        const size_t lp_min = detail::g_lp_min_bytes.load(std::memory_order_relaxed);
        if (lp_min >= (2u * 1024u * 1024u) && detail::IsPowerOfTwoSize(lp_min)) {
            const size_t mask = lp_min - 1u;
            if (bytes <= (SIZE_MAX - mask)) {
                const size_t rounded = (bytes + mask) & ~mask;
                void* p = VirtualAlloc(nullptr, rounded, MEM_COMMIT | MEM_RESERVE | MEM_LARGE_PAGES, PAGE_READWRITE);
                if (p != nullptr) {
                    if (out_used_large_pages) *out_used_large_pages = true;
                    if (out_alloc_bytes) *out_alloc_bytes = rounded;
                    return p;
                }
            }
        }
    }

    void* p = VirtualAlloc(nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (p != nullptr) {
        constexpr size_t kPageMask = 4095u;
        const size_t     alloc_sz  = (bytes <= (SIZE_MAX - kPageMask)) ? ((bytes + kPageMask) & ~kPageMask) : bytes;
        if (out_used_large_pages) *out_used_large_pages = false;
        if (out_alloc_bytes) *out_alloc_bytes = alloc_sz;
    }
    return p;
}

inline void FreeLargeOrFallback(void* ptr) noexcept {
    if (ptr != nullptr) {
        VirtualFree(ptr, 0u, MEM_RELEASE);
    }
}

class LargePageBuffer {
public:
    LargePageBuffer() noexcept = default;
    ~LargePageBuffer() noexcept { Release(); }

    LargePageBuffer(const LargePageBuffer&) = delete;
    LargePageBuffer& operator=(const LargePageBuffer&) = delete;

    LargePageBuffer(LargePageBuffer&& other) noexcept
        : ptr_(other.ptr_),
          size_(other.size_),
          alloc_size_(other.alloc_size_),
          used_large_pages_(other.used_large_pages_) {
        other.ptr_              = nullptr;
        other.size_             = 0u;
        other.alloc_size_       = 0u;
        other.used_large_pages_ = false;
    }

    LargePageBuffer& operator=(LargePageBuffer&& other) noexcept {
        if (this != &other) {
            Release();
            ptr_                    = other.ptr_;
            size_                   = other.size_;
            alloc_size_             = other.alloc_size_;
            used_large_pages_       = other.used_large_pages_;
            other.ptr_              = nullptr;
            other.size_             = 0u;
            other.alloc_size_       = 0u;
            other.used_large_pages_ = false;
        }
        return *this;
    }

    bool Alloc(size_t bytes) noexcept {
        Release();
        if (bytes == 0u) return false;

        bool   used_lp  = false;
        size_t alloc_sz = 0u;
        void*  p        = AllocLargeOrFallback(bytes, &used_lp, &alloc_sz);
        if (!p) return false;

        ptr_              = p;
        size_             = bytes;
        alloc_size_       = alloc_sz;
        used_large_pages_ = used_lp;
        return true;
    }

    void Release() noexcept {
        if (ptr_ != nullptr) {
            FreeLargeOrFallback(ptr_);
            ptr_              = nullptr;
            size_             = 0u;
            alloc_size_       = 0u;
            used_large_pages_ = false;
        }
    }

    [[nodiscard]] void*       data() noexcept { return ptr_; }
    [[nodiscard]] const void* data() const noexcept { return ptr_; }
    [[nodiscard]] size_t      size() const noexcept { return size_; }
    [[nodiscard]] size_t      alloc_size() const noexcept { return alloc_size_; }
    [[nodiscard]] bool        used_large_pages() const noexcept { return used_large_pages_; }
    [[nodiscard]] explicit    operator bool() const noexcept { return ptr_ != nullptr; }

private:
    void*  ptr_              = nullptr;
    size_t size_             = 0u;
    size_t alloc_size_       = 0u;
    bool   used_large_pages_ = false;
};

static_assert(alignof(LargePageBuffer) <= 8u, "LargePageBuffer alignment must not exceed 8");

} // namespace engine_core
