#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "slab_alloc.h"
#include "async_log.h"
#include "compat_shield.h"
#include "cpu_features.h"
#include "hook_util.h"
#include "x64_len_dec.h"
#include "mimalloc.h"
#include <atomic>
#include <cstdio>
#include <cstring>

namespace eng::slab {

namespace {

constexpr size_t kMaxMimallocBytes = 16ULL * 1024 * 1024;
constexpr uint32_t kStatFlushMask  = 63u;

SlabBinding g_binding{};
alignas(128) std::atomic<HANDLE> g_crt_heap{nullptr};
alignas(128) std::atomic<bool>   g_accept_new{false};
alignas(128) std::atomic<bool>   g_initialized{false};
alignas(128) std::atomic<int>    g_init_state{0}; // 0=uninit, 1=initializing, 2=initialized

alignas(128) std::atomic<uint64_t> g_passthrough_allocs{0};
alignas(128) std::atomic<uint64_t> g_cross_dll_frees{0};
uint64_t g_shielded_hooks = 0;

std::atomic<DWORD> g_passthrough_tls{TLS_OUT_OF_INDEXES};

using FnHeapAlloc   = LPVOID(WINAPI*)(HANDLE, DWORD, SIZE_T);
using FnHeapFree    = BOOL(WINAPI*)(HANDLE, DWORD, LPVOID);
using FnHeapReAlloc = LPVOID(WINAPI*)(HANDLE, DWORD, LPVOID, SIZE_T);
using FnHeapSize    = SIZE_T(WINAPI*)(HANDLE, DWORD, LPCVOID);

using FnRtlFreeHeap       = BOOLEAN(NTAPI*)(PVOID, ULONG, PVOID);
using FnRtlReAllocateHeap = PVOID(NTAPI*)(PVOID, ULONG, PVOID, SIZE_T);
using FnRtlSizeHeap       = SIZE_T(NTAPI*)(PVOID, ULONG, PVOID);

FnHeapAlloc   g_orig_heap_alloc   = nullptr;
FnHeapFree    g_orig_heap_free    = nullptr;
FnHeapReAlloc g_orig_heap_realloc = nullptr;
FnHeapSize    g_orig_heap_size    = nullptr;

FnRtlFreeHeap       g_orig_rtl_free_heap    = nullptr;
FnRtlReAllocateHeap g_orig_rtl_realloc_heap = nullptr;
FnRtlSizeHeap       g_orig_rtl_size_heap    = nullptr;

bool g_ntdll_tramp_near = false;

__forceinline HANDLE GetHostCrtHeap() {
    HANDLE h = g_crt_heap.load(std::memory_order_relaxed);
    if (h) return h;
    HANDLE cur = nullptr;
    if (g_binding.host_base && g_binding.rva_crt_heap_ptr) {
        cur = *reinterpret_cast<HANDLE const*>(g_binding.host_base + g_binding.rva_crt_heap_ptr);
    } else {
        // Zero-signature ProcessHeap mode (static /MT hosts like HOI4 & Stellaris use GetProcessHeap()).
        cur = GetProcessHeap();
    }
    if (cur) g_crt_heap.store(cur, std::memory_order_release);
    return cur;
}

__forceinline size_t AlignReq16(size_t bytes) {
    return (bytes <= 16) ? 16 : ((bytes + 15ULL) & ~15ULL);
}

BOOLEAN NTAPI DetourRtlFreeHeap(PVOID hHeap, ULONG flags, PVOID BaseAddress) {
    if (BaseAddress && mi_is_in_heap_region(BaseAddress)) {
        mi_free(BaseAddress);
        return TRUE;
    }
    return g_orig_rtl_free_heap(hHeap, flags, BaseAddress);
}

PVOID NTAPI DetourRtlReAllocateHeap(PVOID hHeap, ULONG flags, PVOID BaseAddress, SIZE_T Size) {
    if (BaseAddress && mi_is_in_heap_region(BaseAddress)) {
        if (Size > (static_cast<SIZE_T>(-1) - 16ULL)) {
            if (flags & HEAP_GENERATE_EXCEPTIONS) RaiseException(STATUS_NO_MEMORY, 0, 0, nullptr);
            return nullptr;
        }
        bool in_place = (flags & HEAP_REALLOC_IN_PLACE_ONLY) != 0;
        bool zero_mem = (flags & HEAP_ZERO_MEMORY) != 0;
        size_t req = AlignReq16(Size);
        if (in_place) {
            size_t old_sz = mi_usable_size(BaseAddress);
            if (req <= old_sz) return BaseAddress;
            void* p = mi_expand(BaseAddress, req);
            if (!p) {
                if (flags & HEAP_GENERATE_EXCEPTIONS) RaiseException(STATUS_NO_MEMORY, 0, 0, nullptr);
                return nullptr;
            }
            if (zero_mem && req > old_sz) memset(reinterpret_cast<uint8_t*>(p) + old_sz, 0, req - old_sz);
            return p;
        }
        void* p = zero_mem ? mi_rezalloc(BaseAddress, req) : mi_realloc(BaseAddress, req);
        if (!p && (flags & HEAP_GENERATE_EXCEPTIONS)) RaiseException(STATUS_NO_MEMORY, 0, 0, nullptr);
        return p;
    }
    return g_orig_rtl_realloc_heap(hHeap, flags, BaseAddress, Size);
}

SIZE_T NTAPI DetourRtlSizeHeap(PVOID hHeap, ULONG flags, PVOID BaseAddress) {
    if (BaseAddress && mi_is_in_heap_region(BaseAddress)) {
        return mi_usable_size(BaseAddress);
    }
    return g_orig_rtl_size_heap(hHeap, flags, BaseAddress);
}

LPVOID WINAPI DetourHeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes) {
    constexpr DWORD kAllowedFlags = HEAP_ZERO_MEMORY | HEAP_NO_SERIALIZE;
    if (g_accept_new.load(std::memory_order_relaxed) &&
        dwBytes <= kMaxMimallocBytes &&
        (dwFlags & ~kAllowedFlags) == 0 &&
        hHeap == GetHostCrtHeap() && hHeap != nullptr) {
        size_t req = AlignReq16(dwBytes);
        void* p = (dwFlags & HEAP_ZERO_MEMORY) ? mi_zalloc(req) : mi_malloc(req);
        if (p) return p;
    }
    const DWORD tls_slot = g_passthrough_tls.load(std::memory_order_relaxed);
    if (tls_slot != TLS_OUT_OF_INDEXES) {
        const DWORD prev_err = GetLastError();
        uintptr_t batch = reinterpret_cast<uintptr_t>(TlsGetValue(tls_slot)) + 1u;
        if ((batch & kStatFlushMask) == 0u) {
            g_passthrough_allocs.fetch_add(64, std::memory_order_relaxed);
            batch = 0u;
        }
        TlsSetValue(tls_slot, reinterpret_cast<LPVOID>(batch));
        SetLastError(prev_err);
    } else {
        g_passthrough_allocs.fetch_add(1, std::memory_order_relaxed);
    }
    return g_orig_heap_alloc(hHeap, dwFlags, dwBytes);
}

BOOL WINAPI DetourHeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem) {
    if (lpMem && mi_is_in_heap_region(lpMem)) {
        mi_free(lpMem);
        return TRUE;
    }
    return g_orig_heap_free(hHeap, dwFlags, lpMem);
}

SIZE_T WINAPI DetourHeapSize(HANDLE hHeap, DWORD dwFlags, LPCVOID lpMem) {
    if (lpMem && mi_is_in_heap_region(lpMem)) {
        return mi_usable_size(lpMem);
    }
    return g_orig_heap_size(hHeap, dwFlags, lpMem);
}

LPVOID WINAPI DetourHeapReAlloc(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem, SIZE_T dwBytes) {
    if (lpMem && mi_is_in_heap_region(lpMem)) {
        if (dwBytes > (static_cast<SIZE_T>(-1) - 16ULL)) {
            if (dwFlags & HEAP_GENERATE_EXCEPTIONS) RaiseException(STATUS_NO_MEMORY, 0, 0, nullptr);
            return nullptr;
        }
        bool in_place = (dwFlags & HEAP_REALLOC_IN_PLACE_ONLY) != 0;
        bool zero_mem = (dwFlags & HEAP_ZERO_MEMORY) != 0;
        size_t req = AlignReq16(dwBytes);
        if (in_place) {
            size_t old_sz = mi_usable_size(lpMem);
            if (req <= old_sz) return lpMem;
            void* p = mi_expand(lpMem, req);
            if (!p) {
                if (dwFlags & HEAP_GENERATE_EXCEPTIONS) RaiseException(STATUS_NO_MEMORY, 0, 0, nullptr);
                return nullptr;
            }
            if (zero_mem && req > old_sz) {
                memset(reinterpret_cast<uint8_t*>(p) + old_sz, 0, req - old_sz);
            }
            return p;
        }
        void* p = zero_mem ? mi_rezalloc(lpMem, req) : mi_realloc(lpMem, req);
        if (!p && (dwFlags & HEAP_GENERATE_EXCEPTIONS)) RaiseException(STATUS_NO_MEMORY, 0, 0, nullptr);
        return p;
    }
    return g_orig_heap_realloc(hHeap, dwFlags, lpMem, dwBytes);
}

bool VerifyIatPointsToKernelOrNtdll(uintptr_t slot_addr, HMODULE hK32, HMODULE hKBase,
                                    HMODULE hNt,
                                    const char* k32_name, const char* nt_name) {
    void* cur = nullptr;
    if (!perf_hook::SafeReadBytes(slot_addr, &cur, sizeof(cur)) || !cur) return false;
    void* exp1 = hK32   ? reinterpret_cast<void*>(GetProcAddress(hK32,   k32_name)) : nullptr;
    void* exp2 = hNt    ? reinterpret_cast<void*>(GetProcAddress(hNt,    nt_name))  : nullptr;
    void* exp3 = hKBase ? reinterpret_cast<void*>(GetProcAddress(hKBase, k32_name)) : nullptr;
    return (cur == exp1 || cur == exp2 || cur == exp3);
}

void AppendLog(const char* path, const char* line) {
    eng::log::AppendLinePath(path, line);
}

void ConfigureMimalloc() {
    mi_process_init();

    const bool low_ram = eng::cpu::IsLowRamMachine();
    // On-demand slice commit prevents multi-GB per-thread virtual commit spikes (20GB+ on 28T mods).
    mi_option_set(mi_option_eager_commit, 0);
    mi_option_set(mi_option_purge_delay, low_ram ? 10 : 200);
    mi_option_set(mi_option_show_errors, 0);
    mi_option_set(mi_option_show_stats, 0);
    mi_option_set(mi_option_verbose, 0);
    mi_option_set(mi_option_destroy_on_exit, 0);
}

}

bool InitSlabAllocator(const SlabBinding& binding, const char* log_path) {
    if (g_initialized.load(std::memory_order_acquire)) return true;

    int expected = 0;
    if (!g_init_state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
        while (g_init_state.load(std::memory_order_acquire) == 1) {
            YieldProcessor();
        }
        return g_initialized.load(std::memory_order_acquire);
    }

    struct InitStateResetGuard {
        bool committed = false;
        ~InitStateResetGuard() {
            if (!committed) {
                g_init_state.store(0, std::memory_order_release);
            }
        }
    } init_guard;

    g_binding = binding;
    const uintptr_t host_base = binding.host_base;
    if (!host_base || !binding.rva_iat_heap_alloc || !binding.rva_iat_heap_free ||
        !binding.rva_iat_heap_realloc || !binding.rva_iat_heap_size) {
        return false;
    }

    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) {
        AppendLog(log_path, "[mimalloc] ntdll.dll not found - fallback to native heap");
        return false;
    }
    void* pRtlFree    = reinterpret_cast<void*>(GetProcAddress(hNtdll, "RtlFreeHeap"));
    void* pRtlReAlloc = reinterpret_cast<void*>(GetProcAddress(hNtdll, "RtlReAllocateHeap"));
    void* pRtlSize    = reinterpret_cast<void*>(GetProcAddress(hNtdll, "RtlSizeHeap"));
    if (!pRtlFree || !pRtlReAlloc || !pRtlSize) {
        AppendLog(log_path, "[mimalloc] ntdll Rtl*Heap exports missing - fallback to native heap");
        return false;
    }

    HMODULE hK32   = GetModuleHandleA("kernel32.dll");
    HMODULE hKBase = GetModuleHandleA("kernelbase.dll");
    bool iat_match =
        VerifyIatPointsToKernelOrNtdll(host_base + binding.rva_iat_heap_alloc,   hK32, hKBase, hNtdll, "HeapAlloc",   "RtlAllocateHeap") &&
        VerifyIatPointsToKernelOrNtdll(host_base + binding.rva_iat_heap_free,    hK32, hKBase, hNtdll, "HeapFree",    "RtlFreeHeap") &&
        VerifyIatPointsToKernelOrNtdll(host_base + binding.rva_iat_heap_realloc, hK32, hKBase, hNtdll, "HeapReAlloc", "RtlReAllocateHeap") &&
        VerifyIatPointsToKernelOrNtdll(host_base + binding.rva_iat_heap_size,    hK32, hKBase, hNtdll, "HeapSize",    "RtlSizeHeap");
    if (!iat_match) {
        eng::compat::g_foreign_heap_hooked.store(true, std::memory_order_release);
        char msg[240];
        sprintf_s(msg, "[mimalloc] %s IAT slot signature mismatch (possible foreign heap hook) - safe fallback to native heap",
                  binding.host_name ? binding.host_name : "host.exe");
        AppendLog(log_path, msg);
        return false;
    }

    GetHostCrtHeap();
    ConfigureMimalloc();
    if (g_passthrough_tls.load(std::memory_order_relaxed) == TLS_OUT_OF_INDEXES) {
        const DWORD slot = TlsAlloc();
        if (slot != TLS_OUT_OF_INDEXES) {
            g_passthrough_tls.store(slot, std::memory_order_release);
        }
    }

    // Pin DLL in memory permanently before activating ntdll shields so FreeLibrary can never unmap them.
    HMODULE hPin = nullptr;
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                       reinterpret_cast<LPCSTR>(&DetourRtlFreeHeap), &hPin);

    // Atomic transactional install via unified PatchRegistry (SEH + prologue safety + CET ENDBR64 + W^X RX seal)
    perf_hook::PatchTransaction txn(false);
    bool n0 = false, n1 = false, n2 = false;
    bool ok = true;
    ok = ok && perf_hook::InstallInlineVerified("ntdll!RtlFreeHeap",
        reinterpret_cast<uintptr_t>(pRtlFree), 0u, true,
        reinterpret_cast<void*>(&DetourRtlFreeHeap),
        reinterpret_cast<void**>(&g_orig_rtl_free_heap), &n0, true);
    ok = ok && perf_hook::InstallInlineVerified("ntdll!RtlReAllocateHeap",
        reinterpret_cast<uintptr_t>(pRtlReAlloc), 0u, true,
        reinterpret_cast<void*>(&DetourRtlReAllocateHeap),
        reinterpret_cast<void**>(&g_orig_rtl_realloc_heap), &n1, true);
    ok = ok && perf_hook::InstallInlineVerified("ntdll!RtlSizeHeap",
        reinterpret_cast<uintptr_t>(pRtlSize), 0u, true,
        reinterpret_cast<void*>(&DetourRtlSizeHeap),
        reinterpret_cast<void**>(&g_orig_rtl_size_heap), &n2, true);
    if (!ok) {
        AppendLog(log_path, "[mimalloc] ntdll Rtl*Heap verified commit failed - rolled back cleanly");
        return false;
    }

    ok = ok && perf_hook::InstallPtrSlotPatch("IAT!HeapFree",
        host_base + binding.rva_iat_heap_free, 0,
        reinterpret_cast<void*>(&DetourHeapFree),
        reinterpret_cast<void**>(&g_orig_heap_free), true);
    ok = ok && perf_hook::InstallPtrSlotPatch("IAT!HeapSize",
        host_base + binding.rva_iat_heap_size, 0,
        reinterpret_cast<void*>(&DetourHeapSize),
        reinterpret_cast<void**>(&g_orig_heap_size), true);
    ok = ok && perf_hook::InstallPtrSlotPatch("IAT!HeapReAlloc",
        host_base + binding.rva_iat_heap_realloc, 0,
        reinterpret_cast<void*>(&DetourHeapReAlloc),
        reinterpret_cast<void**>(&g_orig_heap_realloc), true);
    ok = ok && perf_hook::InstallPtrSlotPatch("IAT!HeapAlloc",
        host_base + binding.rva_iat_heap_alloc, 0,
        reinterpret_cast<void*>(&DetourHeapAlloc),
        reinterpret_cast<void**>(&g_orig_heap_alloc), true);
    if (!ok) {
        char msg[240];
        sprintf_s(msg, "[mimalloc] %s IAT hook failed - rolled back cleanly to native heap",
                  binding.host_name ? binding.host_name : "host.exe");
        AppendLog(log_path, msg);
        return false;
    }

    txn.Commit();
    g_ntdll_tramp_near = (n0 && n1 && n2);
    g_shielded_hooks = 3;
    g_accept_new.store(true, std::memory_order_release);
    g_initialized.store(true, std::memory_order_release);
    init_guard.committed = true;
    g_init_state.store(2, std::memory_order_release);
    char msg[240];
    sprintf_s(msg, "  [IAT+RtlShield %s] Microsoft mimalloc v2.1.9 (eager_commit=0, purge=%dms, W^X RX tramp, %s ntdll shield) : OK",
              binding.log_tag ? binding.log_tag : "engine",
              eng::cpu::IsLowRamMachine() ? 10 : 200,
              g_ntdll_tramp_near ? "5B-near" : "14B-abs");
    AppendLog(log_path, msg);
    return true;
}

bool InitSlabAllocatorAutoIat(uintptr_t host_base,
                              const char* host_name,
                              const char* log_tag,
                              const char* log_path) {
    if (!host_base) {
        host_base = reinterpret_cast<uintptr_t>(GetModuleHandleA(nullptr));
    }
    if (!host_base) return false;

    auto resolve_heap_rva = [host_base](const char* fn) -> uintptr_t {
        static constexpr const char* kHeapDlls[] = {
            "kernel32.dll",
            "api-ms-win-core-heap-l1-1-0.dll",
            "api-ms-win-core-heap-l1-2-0.dll",
            "kernelbase.dll"
        };
        for (const char* dll : kHeapDlls) {
            const uintptr_t slot = perf_hook::ResolveIatSlotSafe(host_base, dll, fn);
            if (slot > host_base) return slot - host_base;
        }
        return 0u;
    };

    SlabBinding b{};
    b.host_base            = host_base;
    b.host_name            = host_name ? host_name : "host.exe";
    b.log_tag              = log_tag ? log_tag : "engine";
    b.rva_crt_heap_ptr     = 0u; // ProcessHeap mode
    b.rva_iat_heap_alloc   = resolve_heap_rva("HeapAlloc");
    b.rva_iat_heap_free    = resolve_heap_rva("HeapFree");
    b.rva_iat_heap_realloc = resolve_heap_rva("HeapReAlloc");
    b.rva_iat_heap_size    = resolve_heap_rva("HeapSize");
    if (!b.rva_iat_heap_alloc || !b.rva_iat_heap_free ||
        !b.rva_iat_heap_realloc || !b.rva_iat_heap_size) {
        AppendLog(log_path, "[mimalloc] AutoIat failed to resolve KERNEL32 Heap* IAT slots");
        return false;
    }
    return InitSlabAllocator(b, log_path);
}

void ShutdownSlabAllocator() {
    g_accept_new.store(false, std::memory_order_release);
}

SlabStats GetSlabStats() {
    SlabStats s{};
    s.active = g_initialized.load(std::memory_order_acquire);
    s.passthrough_allocs = g_passthrough_allocs.load(std::memory_order_relaxed);
    s.cross_dll_frees = g_cross_dll_frees.load(std::memory_order_relaxed);
    s.shielded_dlls = g_shielded_hooks;
    if (s.active) {
        size_t elapsed = 0, user_ms = 0, sys_ms = 0, cur_rss = 0, peak_rss = 0, cur_commit = 0, peak_commit = 0, pf = 0;
        mi_process_info(&elapsed, &user_ms, &sys_ms, &cur_rss, &peak_rss, &cur_commit, &peak_commit, &pf);
        s.current_commit_mb = cur_commit / (1024ULL * 1024ULL);
        s.peak_commit_mb = peak_commit / (1024ULL * 1024ULL);
    }
    return s;
}

bool InitSlabArenaForTest() {
    ConfigureMimalloc();
    g_accept_new.store(true, std::memory_order_release);
    return true;
}

void* TestSlabAlloc(size_t bytes, bool zero_mem) {
    size_t req = AlignReq16(bytes);
    return zero_mem ? mi_zalloc(req) : mi_malloc(req);
}

void TestSlabFree(void* ptr) {
    if (ptr && mi_is_in_heap_region(ptr)) mi_free(ptr);
}

void* TestSlabReAlloc(void* ptr, size_t new_bytes, bool zero_mem, bool in_place_only) {
    if (!ptr || !mi_is_in_heap_region(ptr)) return nullptr;
    size_t req = AlignReq16(new_bytes);
    if (in_place_only) {
        size_t old_sz = mi_usable_size(ptr);
        if (req <= old_sz) return ptr;
        void* p = mi_expand(ptr, req);
        if (!p) return nullptr;
        if (zero_mem && req > old_sz) memset(reinterpret_cast<uint8_t*>(p) + old_sz, 0, req - old_sz);
        return p;
    }
    return zero_mem ? mi_rezalloc(ptr, req) : mi_realloc(ptr, req);
}

size_t TestSlabSize(void* ptr) {
    if (!ptr || !mi_is_in_heap_region(ptr)) return 0;
    return mi_usable_size(ptr);
}

bool TestIsInSlabArena(const void* ptr) {
    return ptr != nullptr && mi_is_in_heap_region(ptr);
}

bool TestVerifyNtdllPrologues() {
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) return false;
    const char* names[3] = { "RtlFreeHeap", "RtlReAllocateHeap", "RtlSizeHeap" };
    void* p0 = reinterpret_cast<void*>(GetProcAddress(hNtdll, names[0]));
    if (!p0) return false;

    // Verify 5-byte near-jump allocation near ntdll + W^X transition via unified PatchRegistry
    bool is_near = false;
    if (!perf_hook::ProbeNearPoolWxForAnchor(reinterpret_cast<uintptr_t>(p0), &is_near)) {
        printf("[FAIL] ProbeNearPoolWxForAnchor failed\n");
        return false;
    }

    size_t min_bytes = is_near ? 5 : 14;
    for (int i = 0; i < 3; ++i) {
        auto* p = reinterpret_cast<const uint8_t*>(GetProcAddress(hNtdll, names[i]));
        if (!p) return false;
        uint8_t buf[64]{};
        if (!perf_hook::SafeReadBytes(reinterpret_cast<uintptr_t>(p), buf, sizeof(buf))) return false;
        const size_t cet_off = sig_x64::ResolveCetSafePatchOffset(buf, sizeof(buf));
        size_t len = 0u;
        if (!sig_x64::VerifySafeProloguePatch(buf + cet_off, sizeof(buf) - cet_off, min_bytes, true, len) ||
            len < min_bytes) {
            printf("[FAIL] ntdll!%s safe prologue decode failed (len=%zu, need=%zu)\n", names[i], len, min_bytes);
            return false;
        }
    }
    return true;
}

}
