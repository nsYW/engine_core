#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>
#include <intrin.h>
#include "hook_util.h"
#include "compat_shield.h"
#include "virtual_arena.h"
#include "x64_len_dec.h"
#include <algorithm>
#include <atomic>
#include <cstring>

namespace perf_hook {

namespace {

constexpr size_t kChunkSize               = 64 * 1024;
constexpr size_t kChunkUnwindResv         = 16;  // Offset 0..15 reserved for 4-byte leaf UNWIND_INFO + 16B alignment
constexpr size_t kLeafChunkUnwindResv     = 32;  // Offset 0..31 reserved for 20-byte exact leaf-wrapper UNWIND_INFO + 16B alignment
constexpr size_t kLeafWrapperStride       = 128;
constexpr size_t kLeafWrapperCodeLen      = 0x6Fu; // 111 bytes (ENDBR64 + prolog + call + epilog + ret)
constexpr size_t kMaxLeafWrappersPerChunk = (kChunkSize - kLeafChunkUnwindResv) / kLeafWrapperStride;
constexpr size_t kMaxPoolChunks           = 64;
constexpr size_t kMaxHooks                = 8192;
constexpr size_t kMaxHookConflicts        = 64;
constexpr size_t kMaxColdChunkModules     = 32;

constexpr unsigned char kEndbr64Bytes[4] = { 0xF3u, 0x0Fu, 0x1Eu, 0xFAu };
constexpr unsigned char kLeafUnwindInfo[4] = { 0x01u, 0x00u, 0x00u, 0x00u };

// Exact x64 UNWIND_INFO (20 bytes, 4-byte aligned at leaf-wrapper chunk offset 0) matching:
//   +0x00: F3 0F 1E FA             endbr64       (4B)
//   +0x04: 51                      push rcx      (end 0x05)
//   +0x05: 52                      push rdx      (end 0x06)
//   +0x06: 41 50                   push r8       (end 0x08)
//   +0x08: 41 51                   push r9       (end 0x0A)
//   +0x0A: 41 52                   push r10      (end 0x0C)
//   +0x0C: 41 53                   push r11      (end 0x0E)
//   +0x0E: 48 81 EC 88 00 00 00    sub rsp, 0x88 (end 0x15; total frame = 0xB8 = 23*8 bytes)
constexpr unsigned char kLeafWrapperUnwindInfo[20] = {
    0x01u,        // Version=1, Flags=0
    0x15u,        // SizeOfProlog = 21 bytes
    0x08u,        // CountOfCodes = 8 (2 slots UWOP_ALLOC_LARGE + 6 slots UWOP_PUSH_NONVOL)
    0x00u,        // FrameRegister=0, FrameOffset=0
    0x15u, 0x01u, // CodeOffset=0x15, UWOP_ALLOC_LARGE(1), OpInfo=0
    0x11u, 0x00u, // Allocation size / 8 = 0x88 / 8 = 17 (0x0011)
    0x0Eu, 0xB0u, // CodeOffset=0x0E, UWOP_PUSH_NONVOL(0), R11(11)
    0x0Cu, 0xA0u, // CodeOffset=0x0C, UWOP_PUSH_NONVOL(0), R10(10)
    0x0Au, 0x90u, // CodeOffset=0x0A, UWOP_PUSH_NONVOL(0), R9(9)
    0x08u, 0x80u, // CodeOffset=0x08, UWOP_PUSH_NONVOL(0), R8(8)
    0x06u, 0x20u, // CodeOffset=0x06, UWOP_PUSH_NONVOL(0), RDX(2)
    0x05u, 0x10u  // CodeOffset=0x05, UWOP_PUSH_NONVOL(0), RCX(1)
};

using FnVirtualAlloc2 = PVOID(WINAPI*)(HANDLE, PVOID, SIZE_T, ULONG, ULONG, MEM_EXTENDED_PARAMETER*, ULONG);
using FnNtQuerySystemInfo = NTSTATUS(NTAPI*)(SYSTEM_INFORMATION_CLASS, PVOID, ULONG, PULONG);
using FnRtlDllShutdownInProgress = BOOLEAN(NTAPI*)();

std::atomic<int>                        g_os_api_state{0};
FnVirtualAlloc2                         g_pVirtualAlloc2     = nullptr;
FnNtQuerySystemInfo                     g_pNtQuerySystemInfo = nullptr;
std::atomic<FnRtlDllShutdownInProgress> g_pRtlDllShutdownInProgress{nullptr};
std::atomic<int>                        g_cx16_state{0};

void EnsureOsApisResolved() noexcept {
    if (g_os_api_state.load(std::memory_order_acquire) == 2) return;
    int exp = 0;
    if (g_os_api_state.compare_exchange_strong(exp, 1, std::memory_order_acq_rel)) {
        HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
        if (kb) {
            g_pVirtualAlloc2 = reinterpret_cast<FnVirtualAlloc2>(GetProcAddress(kb, "VirtualAlloc2"));
        }
        HMODULE nt = GetModuleHandleW(L"ntdll.dll");
        if (nt) {
            g_pNtQuerySystemInfo = reinterpret_cast<FnNtQuerySystemInfo>(
                GetProcAddress(nt, "NtQuerySystemInformation"));
            g_pRtlDllShutdownInProgress.store(
                reinterpret_cast<FnRtlDllShutdownInProgress>(GetProcAddress(nt, "RtlDllShutdownInProgress")),
                std::memory_order_release);
        }
        g_cx16_state.store(
            (IsProcessorFeaturePresent(PF_COMPARE_EXCHANGE128) != FALSE) ? 2 : 1,
            std::memory_order_relaxed);
        (void)eng::mem::GetGrowableFunctionTableApi();
        eng::mem::WxDualMap warm_dummy{};
        (void)eng::mem::AllocNearWxDualMap(0u, 0u, warm_dummy, true);
        g_os_api_state.store(2, std::memory_order_release);
    } else {
        while (g_os_api_state.load(std::memory_order_acquire) != 2) {
            YieldProcessor();
        }
    }
}

bool HasCmpXchg16b() noexcept {
    int st = g_cx16_state.load(std::memory_order_relaxed);
    if (st == 0) {
        st = (IsProcessorFeaturePresent(PF_COMPARE_EXCHANGE128) != FALSE) ? 2 : 1;
        g_cx16_state.store(st, std::memory_order_relaxed);
    }
    return st == 2;
}

bool IsProcessShuttingDownSafe() noexcept {
    FnRtlDllShutdownInProgress fn = g_pRtlDllShutdownInProgress.load(std::memory_order_acquire);
    if (!fn) {
        HMODULE nt = GetModuleHandleW(L"ntdll.dll");
        if (nt) {
            fn = reinterpret_cast<FnRtlDllShutdownInProgress>(
                GetProcAddress(nt, "RtlDllShutdownInProgress"));
            g_pRtlDllShutdownInProgress.store(fn, std::memory_order_release);
        }
    }
    return fn && (fn() != 0);
}

bool IsCurrentThreadHoldingLoaderLockSafe() noexcept {
    __try {
        const uintptr_t peb = static_cast<uintptr_t>(__readgsqword(0x60u));
        if (!peb) return false;
        const auto* cs = *reinterpret_cast<RTL_CRITICAL_SECTION* const*>(peb + 0x110u);
        if (!cs) return false;
        const HANDLE self_tid = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(GetCurrentThreadId()));
        return cs->OwningThread == self_tid && cs->RecursionCount > 0;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool SafeCompareExchangePtr(void* addr, void* exchange, void* comparand, void*& out_prev) noexcept {
    out_prev = nullptr;
    if (!addr) return false;
    __try {
        out_prev = InterlockedCompareExchangePointer(
            reinterpret_cast<void* volatile*>(addr), exchange, comparand);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        out_prev = nullptr;
        return false;
    }
}

bool PageHasExecuteProt(uintptr_t addr) noexcept {
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<const void*>(addr), &mbi, sizeof(mbi)) == 0u) {
        return false;
    }
    const DWORD p = mbi.Protect & 0xFFu;
    return p == PAGE_EXECUTE ||
           p == PAGE_EXECUTE_READ ||
           p == PAGE_EXECUTE_READWRITE ||
           p == PAGE_EXECUTE_WRITECOPY;
}

DWORD SelectWritableProtPreservingExec(uintptr_t addr, size_t len) noexcept {
    if (PageHasExecuteProt(addr)) return PAGE_EXECUTE_READWRITE;
    if (len > 1u) {
        const uintptr_t end_addr = addr + len - 1u;
        if ((end_addr >> 12) != (addr >> 12) && PageHasExecuteProt(end_addr)) {
            return PAGE_EXECUTE_READWRITE;
        }
    }
    return PAGE_READWRITE;
}

// Direct kernel VirtualAlloc RAII scratch buffer (zero CRT heap / RtlpHeapLock contact).
struct VirtualAllocScratch {
    uint8_t* ptr  = nullptr;
    size_t   size = 0;

    bool Alloc(size_t bytes) noexcept {
        Reset();
        if (bytes == 0u) return false;
        void* mem = VirtualAlloc(nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!mem) return false;
        ptr  = reinterpret_cast<uint8_t*>(mem);
        size = bytes;
        return true;
    }

    void Reset() noexcept {
        if (ptr) {
            VirtualFree(ptr, 0, MEM_RELEASE);
            ptr  = nullptr;
            size = 0;
        }
    }

    ~VirtualAllocScratch() noexcept { Reset(); }
    VirtualAllocScratch() = default;
    VirtualAllocScratch(const VirtualAllocScratch&) = delete;
    VirtualAllocScratch& operator=(const VirtualAllocScratch&) = delete;
};

SRWLOCK               g_reg_lock = SRWLOCK_INIT;
std::atomic<uint32_t> g_reg_owner_tid{0};
uint32_t              g_reg_recursion = 0;

struct RegistryLockGuard {
    bool acquired = false;
    RegistryLockGuard() noexcept {
        const uint32_t tid = GetCurrentThreadId();
        if (g_reg_owner_tid.load(std::memory_order_relaxed) == tid) {
            ++g_reg_recursion;
            return;
        }
        AcquireSRWLockExclusive(&g_reg_lock);
        g_reg_owner_tid.store(tid, std::memory_order_relaxed);
        g_reg_recursion = 1;
        acquired = true;
    }
    ~RegistryLockGuard() noexcept {
        if (--g_reg_recursion == 0) {
            g_reg_owner_tid.store(0, std::memory_order_relaxed);
            ReleaseSRWLockExclusive(&g_reg_lock);
        }
    }
    RegistryLockGuard(const RegistryLockGuard&) = delete;
    RegistryLockGuard& operator=(const RegistryLockGuard&) = delete;
};

struct PoolChunk {
    HANDLE            h_section          = nullptr;
    unsigned char*    rw_base            = nullptr;
    unsigned char*    rx_base            = nullptr;
    size_t            size               = 0;
    size_t            used               = 0;
    uintptr_t         anchor             = 0;
    bool              is_near            = false;
    bool              is_wx_dual         = false; // rw_base(RW) != rx_base(RX), zero VirtualProtect flips
    bool              is_rx              = false; // always true when is_wx_dual == true
    bool              dirty_icache       = false;
    bool              is_leaf_wrapper    = false; // dedicated chunk with exact leaf-wrapper UNWIND_INFO
    RUNTIME_FUNCTION  rt_func            = {};
    RUNTIME_FUNCTION* leaf_rt_funcs      = nullptr;
    uint32_t          leaf_rt_count      = 0;
    uint32_t          leaf_rt_registered = 0;
    uint32_t          leaf_rt_cap        = 0;
    void*             unwind_table       = nullptr;
    bool              unwind_registered  = false;
};

PoolChunk  g_chunks[kMaxPoolChunks]{};
size_t     g_chunk_count = 0;
HookRecord   g_hooks[kMaxHooks]{};
uint32_t     g_hook_owner_tid[kMaxHooks]{};
uintptr_t    g_hook_entry_addr[kMaxHooks]{}; // Original pre-CET-shift entry address for UninstallPatchByTarget
size_t       g_hook_count = 0;
HookConflict g_conflicts[kMaxHookConflicts]{};
size_t       g_conflict_stored = 0;
size_t       g_conflict_total  = 0;

inline bool RangesOverlap(uintptr_t a_beg, size_t a_len,
                          uintptr_t b_beg, size_t b_len) noexcept {
    if (a_len == 0u || b_len == 0u) return false;
    if (a_beg <= b_beg) {
        return static_cast<size_t>(b_beg - a_beg) < a_len;
    }
    return static_cast<size_t>(a_beg - b_beg) < b_len;
}

inline size_t ActiveRecordSpanLen(const HookRecord& rec) noexcept {
    return (rec.kind == HookKind::PtrSlot || rec.kind == HookKind::VTableAtomic)
               ? sizeof(void*)
               : rec.patch_len;
}

inline const HookRecord* FindOverlappingActiveHookLocked(uintptr_t req_addr, size_t req_len) noexcept {
    for (size_t i = 0; i < g_hook_count; ++i) {
        const HookRecord& rec = g_hooks[i];
        if (!rec.active) continue;
        if (RangesOverlap(req_addr, req_len, rec.target_addr, ActiveRecordSpanLen(rec))) {
            return &rec;
        }
    }
    return nullptr;
}

inline bool RejectIfOverlapsActiveLocked(const char* name, uintptr_t req_addr, size_t req_len) noexcept {
    const HookRecord* existing = FindOverlappingActiveHookLocked(req_addr, req_len);
    if (!existing) return false;
    ++g_conflict_total;
    if (g_conflict_stored < kMaxHookConflicts) {
        HookConflict& cf = g_conflicts[g_conflict_stored++];
        cf.rejected_name = name ? name : "<unnamed>";
        cf.existing_name = existing->name ? existing->name : "<unnamed>";
        cf.rejected_addr = req_addr;
        cf.rejected_len  = req_len;
        cf.existing_addr = existing->target_addr;
        cf.existing_len  = ActiveRecordSpanLen(*existing);
    }
    return true;
}

inline HookRecord& AllocHookRecordLocked(uintptr_t orig_entry_addr = 0u) noexcept {
    const size_t idx = g_hook_count++;
    g_hook_owner_tid[idx]  = GetCurrentThreadId();
    g_hook_entry_addr[idx] = orig_entry_addr;
    return g_hooks[idx];
}

struct SuspendedThreads {
    static constexpr size_t kInlineCap     = 256;
    static constexpr size_t kMaxDynamicCap = 16384;

    HANDLE  inline_handles[kInlineCap]{};
    DWORD   inline_tids[kInlineCap]{};
    HANDLE* handles      = inline_handles;
    DWORD*  tids         = inline_tids;
    HANDLE* heap_handles = nullptr;
    DWORD*  heap_tids    = nullptr;
    size_t  capacity     = kInlineCap;
    size_t  count        = 0;
    VirtualAllocScratch qsi_buf;

    SuspendedThreads() = default;
    SuspendedThreads(const SuspendedThreads&) = delete;
    SuspendedThreads& operator=(const SuspendedThreads&) = delete;

    bool ContainsTid(DWORD tid) const noexcept {
        for (size_t i = 0; i < count; ++i) {
            if (tids[i] == tid) return true;
        }
        return false;
    }

    bool GrowIfNeeded() noexcept {
        if (count < capacity) return true;
        if (capacity >= kMaxDynamicCap) return false;
        size_t new_cap = capacity * 2;
        if (new_cap > kMaxDynamicCap) new_cap = kMaxDynamicCap;
        // Direct kernel VirtualAlloc instead of CRT/NT heap so already-suspended
        // threads holding RtlpHeapLock can NEVER deadlock this growth path.
        void* mem_h = VirtualAlloc(nullptr, new_cap * sizeof(HANDLE), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!mem_h) return false;
        void* mem_t = VirtualAlloc(nullptr, new_cap * sizeof(DWORD), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!mem_t) {
            VirtualFree(mem_h, 0, MEM_RELEASE);
            return false;
        }
        auto* new_h = reinterpret_cast<HANDLE*>(mem_h);
        auto* new_t = reinterpret_cast<DWORD*>(mem_t);
        memcpy(new_h, handles, count * sizeof(HANDLE));
        memcpy(new_t, tids, count * sizeof(DWORD));
        if (heap_handles) VirtualFree(heap_handles, 0, MEM_RELEASE);
        if (heap_tids)    VirtualFree(heap_tids, 0, MEM_RELEASE);
        heap_handles = new_h;
        heap_tids    = new_t;
        handles      = new_h;
        tids         = new_t;
        capacity     = new_cap;
        return true;
    }

    bool StabilizeSuspendedThreads() {
        EnsureOsApisResolved();
        const FnNtQuerySystemInfo fn_qsi = g_pNtQuerySystemInfo;
        if (!fn_qsi) return false;

        const DWORD self_tid = GetCurrentThreadId();
        const uintptr_t self_pid = static_cast<uintptr_t>(GetCurrentProcessId());
        constexpr NTSTATUS kStatusInfoLengthMismatch = static_cast<NTSTATUS>(0xC0000004L);
        constexpr ULONG kInitBufSz = 256u * 1024u;
        constexpr ULONG kMaxBufSz  = 8u * 1024u * 1024u;

        if (!qsi_buf.ptr && !qsi_buf.Alloc(kInitBufSz)) {
            return false;
        }

        constexpr int kMaxStabilizePasses = 3;
        for (int pass = 0; pass < kMaxStabilizePasses; ++pass) {
            bool queried = false;
            for (int attempt = 0; attempt < 5; ++attempt) {
                ULONG ret_len = 0u;
                const NTSTATUS st = fn_qsi(
                    SystemProcessInformation,
                    qsi_buf.ptr,
                    static_cast<ULONG>(qsi_buf.size),
                    &ret_len);
                if (st >= 0) {
                    queried = true;
                    break;
                }
                if (st != kStatusInfoLengthMismatch) {
                    break;
                }
                const ULONG cur_sz = static_cast<ULONG>(qsi_buf.size);
                const ULONG next_sz = (ret_len > cur_sz) ? (ret_len + 65536u) : (cur_sz * 2u);
                if (next_sz <= cur_sz || next_sz > kMaxBufSz || !qsi_buf.Alloc(next_sz)) {
                    break;
                }
            }
            if (!queried) {
                return false;
            }

            bool found_proc = false;
            bool ok = true;
            size_t newly_suspended = 0u;
            const uint8_t* base = qsi_buf.ptr;
            const size_t buf_sz = qsi_buf.size;
            size_t off = 0u;

            while (off + sizeof(SYSTEM_PROCESS_INFORMATION) <= buf_sz) {
                const auto* spi = reinterpret_cast<const SYSTEM_PROCESS_INFORMATION*>(base + off);
                if (reinterpret_cast<uintptr_t>(spi->UniqueProcessId) == self_pid) {
                    found_proc = true;
                    const size_t entry_end =
                        (spi->NextEntryOffset != 0u && spi->NextEntryOffset <= buf_sz - off)
                            ? (off + spi->NextEntryOffset)
                            : buf_sz;
                    const size_t threads_off = off + sizeof(SYSTEM_PROCESS_INFORMATION);
                    const size_t max_threads =
                        (entry_end > threads_off)
                            ? ((entry_end - threads_off) / sizeof(SYSTEM_THREAD_INFORMATION))
                            : 0u;
                    const size_t num_threads =
                        (static_cast<size_t>(spi->NumberOfThreads) < max_threads)
                            ? static_cast<size_t>(spi->NumberOfThreads)
                            : max_threads;
                    const auto* threads =
                        reinterpret_cast<const SYSTEM_THREAD_INFORMATION*>(base + threads_off);

                    for (size_t t = 0u; t < num_threads; ++t) {
                        const DWORD tid = static_cast<DWORD>(
                            reinterpret_cast<uintptr_t>(threads[t].ClientId.UniqueThread));
                        if (tid == 0u || tid == self_tid) continue;
                        if (ContainsTid(tid)) continue;
                        if (!GrowIfNeeded()) {
                            ok = false;
                            break;
                        }
                        HANDLE h = OpenThread(
                            THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_LIMITED_INFORMATION,
                            FALSE, tid);
                        if (!h) {
                            if (GetLastError() == ERROR_INVALID_PARAMETER) {
                                continue;
                            }
                            ok = false;
                            break;
                        }
                        if (SuspendThread(h) != static_cast<DWORD>(-1)) {
                            handles[count] = h;
                            tids[count]    = tid;
                            ++count;
                            ++newly_suspended;
                        } else {
                            DWORD exit_code = 0;
                            const bool exited = (GetExitCodeThread(h, &exit_code) && exit_code != STILL_ACTIVE);
                            CloseHandle(h);
                            if (!exited) {
                                ok = false;
                                break;
                            }
                        }
                    }
                    break;
                }
                if (spi->NextEntryOffset == 0u || spi->NextEntryOffset > buf_sz - off) {
                    break;
                }
                off += spi->NextEntryOffset;
            }

            if (!found_proc || !ok) {
                return false;
            }
            if (newly_suspended == 0u) {
                break;
            }
        }
        return true;
    }

    bool SuspendOthers(uintptr_t patch_start, size_t patch_len) {
        if (!StabilizeSuspendedThreads()) {
            ResumeAll();
            return false;
        }
        if (patch_start != 0 && patch_len > 0) {
            if (!EnsureRipNotInRange(patch_start, patch_len, true)) {
                ResumeAll();
                return false;
            }
        }
        return true;
    }

    bool EnsureRipNotInRange(uintptr_t patch_start, size_t patch_len, bool allow_resume = true) {
        if (patch_start == 0 || patch_len == 0) return true;
        for (int round = 0; round < 3; ++round) {
            bool any_resumed = false;
            for (size_t i = 0; i < count; ++i) {
                HANDLE h = handles[i];
                if (!h) continue;
                bool clear = false;
                for (int retry = 0; retry < 16; ++retry) {
                    CONTEXT ctx{};
                    ctx.ContextFlags = CONTEXT_CONTROL;
                    if (!GetThreadContext(h, &ctx)) {
                        // Fail-closed: only treat as clear if the thread is confirmed dead/exited.
                        DWORD exit_code = 0;
                        if (GetExitCodeThread(h, &exit_code) && exit_code != STILL_ACTIVE) {
                            CloseHandle(h);
                            handles[i] = nullptr;
                            tids[i]    = 0u;
                            clear = true;
                            break;
                        }
                        return false;
                    }
                    if (ctx.Rip >= patch_start && (ctx.Rip - patch_start) < patch_len) {
                        if (!allow_resume) return false;
                        any_resumed = true;
                        ResumeThread(h);
                        Sleep(0);
                        if (SuspendThread(h) == static_cast<DWORD>(-1)) {
                            DWORD exit_code = 0;
                            const bool exited = (GetExitCodeThread(h, &exit_code) && exit_code != STILL_ACTIVE);
                            CloseHandle(h);
                            handles[i] = nullptr;
                            tids[i]    = 0u;
                            if (exited) {
                                clear = true;
                                break;
                            }
                            return false;
                        }
                    } else {
                        clear = true;
                        break;
                    }
                }
                if (!clear) return false;
            }
            if (!any_resumed) return true;
            if (!StabilizeSuspendedThreads()) return false;
        }
        return false;
    }

    void ResumeAll() {
        for (size_t i = 0; i < count; ++i) {
            HANDLE h = handles[i];
            if (h) {
                ResumeThread(h);
                CloseHandle(h);
                handles[i] = nullptr;
            }
            tids[i] = 0u;
        }
        count = 0;
        if (heap_handles) {
            VirtualFree(heap_handles, 0, MEM_RELEASE);
            heap_handles = nullptr;
            handles      = inline_handles;
        }
        if (heap_tids) {
            VirtualFree(heap_tids, 0, MEM_RELEASE);
            heap_tids = nullptr;
            tids      = inline_tids;
        }
        capacity = kInlineCap;
        qsi_buf.Reset();
    }

    ~SuspendedThreads() {
        ResumeAll();
    }
};

uint32_t         g_batch_depth      = 0;
bool             g_batch_has_writes = false;
SuspendedThreads g_batch_guard;

inline bool InHookBatchLocked() noexcept {
    return g_batch_depth > 0u;
}

bool FitsRel32(uintptr_t src_after_jmp, uintptr_t dst) {
    int64_t diff = static_cast<int64_t>(dst) - static_cast<int64_t>(src_after_jmp);
    return diff >= INT32_MIN && diff <= INT32_MAX;
}

unsigned char* TryVirtualAlloc2Near(uintptr_t min_addr, uintptr_t max_addr, size_t size) {
    FnVirtualAlloc2 fn = g_pVirtualAlloc2;
    if (!fn) return nullptr;

    MEM_ADDRESS_REQUIREMENTS req{};
    req.LowestStartingAddress = reinterpret_cast<PVOID>(min_addr);
    req.HighestEndingAddress  = reinterpret_cast<PVOID>(max_addr);
    req.Alignment             = 0;

    MEM_EXTENDED_PARAMETER param{};
    param.Type    = MemExtendedParameterAddressRequirements;
    param.Pointer = &req;

    // Allocate strictly PAGE_READWRITE (W^X: never allocate permanent RWX!)
    void* p = fn(GetCurrentProcess(), nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE, &param, 1);
    return reinterpret_cast<unsigned char*>(p);
}

unsigned char* AllocNearRwRegion(uintptr_t anchor_addr, size_t region_size) {
    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    const uintptr_t gran = si.dwAllocationGranularity ? si.dwAllocationGranularity : 0x10000;
    const uintptr_t max_dist = 0x70000000ULL;

    uintptr_t min_addr = (anchor_addr > max_dist) ? (anchor_addr - max_dist) : gran;
    if (min_addr < reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress))
        min_addr = reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress);
    uintptr_t max_addr = anchor_addr + max_dist;
    if (max_addr > reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress))
        max_addr = reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress);

    min_addr = (min_addr + gran - 1) & ~(gran - 1);
    max_addr = (max_addr & ~(gran - 1)) - 1;

    if (min_addr + region_size <= max_addr) {
        if (unsigned char* p2 = TryVirtualAlloc2Near(min_addr, max_addr, region_size)) {
            memset(p2, 0xCC, region_size);
            return p2;
        }
    }

    // Fallback for Win7/older OS builds: VirtualQuery scan
    for (int dir = 0; dir < 2; ++dir) {
        uintptr_t cur = (dir == 0) ? ((anchor_addr + 0x04000000ULL) & ~(gran - 1))
                                   : ((anchor_addr > 0x04000000ULL) ? ((anchor_addr - 0x04000000ULL) & ~(gran - 1)) : min_addr);
        for (int tries = 0; tries < 4096; ++tries) {
            if (cur < min_addr || cur > max_addr) break;
            MEMORY_BASIC_INFORMATION mbi{};
            if (!VirtualQuery(reinterpret_cast<void*>(cur), &mbi, sizeof(mbi))) break;
            if (mbi.State == MEM_FREE && mbi.RegionSize >= region_size) {
                const uintptr_t reg_beg = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
                const uintptr_t reg_end = reg_beg + mbi.RegionSize;
                const uintptr_t low     = (reg_beg > min_addr) ? reg_beg : min_addr;
                const uintptr_t high    = (reg_end < max_addr + 1) ? reg_end : (max_addr + 1);
                if (high > low && (high - low) >= region_size) {
                    uintptr_t cand = (dir == 0)
                        ? ((low + gran - 1) & ~(gran - 1))
                        : ((high - region_size) & ~(gran - 1));
                    if (cand >= low && cand + region_size <= high) {
                        void* p = VirtualAlloc(reinterpret_cast<void*>(cand), region_size,
                                               MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                        if (p) {
                            memset(p, 0xCC, region_size);
                            return reinterpret_cast<unsigned char*>(p);
                        }
                    }
                }
            }
            if (dir == 0) {
                uintptr_t next = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
                if (next <= cur) break;
                cur = (next + gran - 1) & ~(gran - 1);
            } else {
                uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
                if (base <= min_addr + gran) break;
                cur = (base - gran) & ~(gran - 1);
            }
        }
    }
    return nullptr;
}

bool EnsureChunkWritable(PoolChunk& c, bool threads_suspended) {
    if (!c.rx_base || !c.rw_base) return false;
    // Dual-mapped W^X chunks always have a permanently writable rw_base alongside permanently RX rx_base.
    if (c.is_wx_dual) return true;
    if (!c.is_rx) return true;
    // Win7 single-view fallback: never strip EXECUTE from a live chunk while other threads may be executing trampolines!
    DWORD prot = (threads_suspended || g_hook_count == 0) ? PAGE_READWRITE : PAGE_EXECUTE_READWRITE;
    DWORD old_prot = 0;
    if (!VirtualProtect(c.rx_base, c.size, prot, &old_prot)) return false;
    c.is_rx = false;
    if (InHookBatchLocked()) g_batch_has_writes = true;
    return true;
}

// Registers growable x64 RUNTIME_FUNCTION + UNWIND_INFO tables for any newly created chunks
// or newly added leaf wrappers.
// MUST ONLY be called when no other threads are suspended (acquires ntdll dynamic function table lock).
void RegisterPendingUnwindTablesLocked() noexcept {
    const auto& gft = eng::mem::GetGrowableFunctionTableApi();
    for (size_t i = 0; i < g_chunk_count; ++i) {
        PoolChunk& c = g_chunks[i];
        if (!c.rx_base) continue;

        if (c.is_leaf_wrapper) {
            if (!c.leaf_rt_funcs || c.leaf_rt_count == 0u) continue;
            if (!c.unwind_registered) {
                if (gft.add_table) {
                    void* table = nullptr;
                    const DWORD status = gft.add_table(
                        &table,
                        c.leaf_rt_funcs,
                        c.leaf_rt_count,
                        c.leaf_rt_cap,
                        reinterpret_cast<ULONG_PTR>(c.rx_base),
                        reinterpret_cast<ULONG_PTR>(c.rx_base + c.size));
                    if (status == 0u && table) {
                        c.unwind_table       = table;
                        c.unwind_registered  = true;
                        c.leaf_rt_registered = c.leaf_rt_count;
                    }
                } else {
                    // Win7 fallback: register per-wrapper RUNTIME_FUNCTION via kernel32!RtlAddFunctionTable.
                    for (uint32_t j = 0u; j < c.leaf_rt_count; ++j) {
                        RtlAddFunctionTable(&c.leaf_rt_funcs[j], 1u, reinterpret_cast<DWORD64>(c.rx_base));
                    }
                    c.unwind_registered  = true;
                    c.leaf_rt_registered = c.leaf_rt_count;
                }
            } else if (c.leaf_rt_registered < c.leaf_rt_count) {
                if (gft.grow_table && c.unwind_table) {
                    MemoryBarrier();
                    gft.grow_table(c.unwind_table, c.leaf_rt_count);
                    c.leaf_rt_registered = c.leaf_rt_count;
                } else if (!gft.add_table) {
                    for (uint32_t j = c.leaf_rt_registered; j < c.leaf_rt_count; ++j) {
                        RtlAddFunctionTable(&c.leaf_rt_funcs[j], 1u, reinterpret_cast<DWORD64>(c.rx_base));
                    }
                    c.leaf_rt_registered = c.leaf_rt_count;
                }
            }
            continue;
        }

        if (c.unwind_registered || !gft.add_table) continue;
        void* table = nullptr;
        const DWORD status = gft.add_table(
            &table,
            &c.rt_func,
            1u,
            1u,
            reinterpret_cast<ULONG_PTR>(c.rx_base),
            reinterpret_cast<ULONG_PTR>(c.rx_base + c.size));
        if (status == 0u && table) {
            c.unwind_table      = table;
            c.unwind_registered = true;
        }
    }
}

// Single-view chunk for legacy external callers (AllocNearStub / AllocNearStubForAnchor)
// that write machine code directly into the returned address and execute at that same address.
PoolChunk* AddSingleViewPoolChunk(uintptr_t anchor_addr, bool allow_far_fallback, bool threads_suspended) {
    if (g_chunk_count >= kMaxPoolChunks) return nullptr;
    unsigned char* p = nullptr;
    bool is_near = false;
    if (anchor_addr != 0) {
        p = AllocNearRwRegion(anchor_addr, kChunkSize);
        if (p) is_near = true;
    }
    if (!p && allow_far_fallback) {
        p = reinterpret_cast<unsigned char*>(
            VirtualAlloc(nullptr, kChunkSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (p) memset(p, 0xCC, kChunkSize);
    }
    if (!p) return nullptr;

    // Place valid 4-byte leaf UNWIND_INFO at offset 0 of the chunk (RVA = 0 relative to chunk base).
    memcpy(p, kLeafUnwindInfo, sizeof(kLeafUnwindInfo));

    PoolChunk& c = g_chunks[g_chunk_count++];
    c = {};
    c.rw_base              = p;
    c.rx_base              = p;
    c.size                 = kChunkSize;
    c.used                 = kChunkUnwindResv;
    c.anchor               = anchor_addr;
    c.is_near              = is_near;
    c.is_wx_dual           = false;
    c.is_rx                = false;
    c.rt_func.BeginAddress = static_cast<DWORD>(kChunkUnwindResv);
    c.rt_func.EndAddress   = static_cast<DWORD>(kChunkSize);
    c.rt_func.UnwindData   = 0u;

    eng::compat::RegisterSelfCodeRange(reinterpret_cast<uintptr_t>(c.rx_base), c.size);
    if (!threads_suspended) {
        RegisterPendingUnwindTablesLocked();
    }
    return &c;
}

// Dual-mapped W^X chunk (rw_base = PAGE_READWRITE, rx_base = PAGE_EXECUTE_READ near anchor)
// with transparent Win7 single-view fallback when dual-mapping is unavailable.
PoolChunk* AddDualPoolChunk(uintptr_t anchor_addr,
                            bool allow_far_fallback,
                            bool threads_suspended,
                            bool is_leaf_wrapper) {
    if (g_chunk_count >= kMaxPoolChunks) return nullptr;

    RUNTIME_FUNCTION* leaf_table = nullptr;
    if (is_leaf_wrapper) {
        void* mem = VirtualAlloc(
            nullptr,
            kMaxLeafWrappersPerChunk * sizeof(RUNTIME_FUNCTION),
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE);
        if (!mem) return nullptr;
        leaf_table = reinterpret_cast<RUNTIME_FUNCTION*>(mem);
    }

    eng::mem::WxDualMap map{};
    bool is_near = false;
    bool got_map = false;
    if (anchor_addr != 0) {
        if (eng::mem::AllocNearWxDualMap(anchor_addr, kChunkSize, map, true)) {
            got_map = true;
            is_near = FitsRel32(anchor_addr + 5u, reinterpret_cast<uintptr_t>(map.rx_base));
        }
    }
    if (!got_map && allow_far_fallback) {
        if (eng::mem::AllocWxDualMap(kChunkSize, false, map, true)) {
            got_map = true;
        } else {
            auto* p = reinterpret_cast<unsigned char*>(
                VirtualAlloc(nullptr, kChunkSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
            if (p) {
                map.section = nullptr;
                map.rw_base = p;
                map.rx_base = p;
                map.size    = kChunkSize;
                map.wx_dual = false;
                got_map     = true;
            }
        }
    }
    if (!got_map || !map.rw_base || !map.rx_base) {
        if (leaf_table) VirtualFree(leaf_table, 0, MEM_RELEASE);
        return nullptr;
    }

    memset(map.rw_base, 0xCC, map.size);
    if (is_leaf_wrapper) {
        memcpy(map.rw_base, kLeafWrapperUnwindInfo, sizeof(kLeafWrapperUnwindInfo));
    } else {
        memcpy(map.rw_base, kLeafUnwindInfo, sizeof(kLeafUnwindInfo));
    }

    PoolChunk& c = g_chunks[g_chunk_count++];
    c = {};
    c.h_section            = map.section;
    c.rw_base              = map.rw_base;
    c.rx_base              = map.rx_base;
    c.size                 = map.size;
    c.used                 = is_leaf_wrapper ? kLeafChunkUnwindResv : kChunkUnwindResv;
    c.anchor               = anchor_addr;
    c.is_near              = is_near;
    c.is_wx_dual           = map.wx_dual;
    c.is_rx                = map.wx_dual; // RX view is already PAGE_EXECUTE_READ when wx_dual == true
    c.dirty_icache         = map.wx_dual;
    c.is_leaf_wrapper      = is_leaf_wrapper;
    c.rt_func.BeginAddress = static_cast<DWORD>(c.used);
    c.rt_func.EndAddress   = static_cast<DWORD>(c.size);
    c.rt_func.UnwindData   = 0u;
    c.leaf_rt_funcs        = leaf_table;
    c.leaf_rt_cap          = is_leaf_wrapper ? static_cast<uint32_t>(kMaxLeafWrappersPerChunk) : 0u;

    eng::compat::RegisterSelfCodeRange(reinterpret_cast<uintptr_t>(c.rx_base), c.size);
    if (!threads_suspended && !is_leaf_wrapper) {
        RegisterPendingUnwindTablesLocked();
    }
    return &c;
}

void* AllocCodeInternal(uintptr_t anchor_addr,
                        size_t bytes,
                        bool threads_suspended,
                        bool* out_is_near,
                        bool allow_far_fallback = true) {
    if (out_is_near) *out_is_near = false;
    if (bytes == 0 || bytes > (kChunkSize - kChunkUnwindResv)) return nullptr;

    for (size_t i = 0; i < g_chunk_count; ++i) {
        PoolChunk& c = g_chunks[i];
        if (c.is_wx_dual || c.is_leaf_wrapper) continue;
        size_t aligned = (c.used + 15) & ~size_t(15);
        if (aligned + bytes > c.size) continue;
        uintptr_t cand = reinterpret_cast<uintptr_t>(c.rx_base + aligned);
        bool near_ok = (anchor_addr == 0) ? c.is_near : FitsRel32(anchor_addr + 5, cand);
        if (anchor_addr != 0 && !near_ok) continue;
        if (!EnsureChunkWritable(c, threads_suspended)) return nullptr;
        c.used = aligned + bytes;
        if (out_is_near) *out_is_near = near_ok;
        return reinterpret_cast<void*>(cand);
    }

    PoolChunk* created = AddSingleViewPoolChunk(anchor_addr, allow_far_fallback, threads_suspended);
    if (!created) return nullptr;
    size_t aligned = (created->used + 15) & ~size_t(15);
    if (aligned + bytes > created->size) return nullptr;
    uintptr_t cand = reinterpret_cast<uintptr_t>(created->rx_base + aligned);
    created->used = aligned + bytes;
    if (out_is_near) {
        *out_is_near = (anchor_addr == 0) ? created->is_near : FitsRel32(anchor_addr + 5, cand);
    }
    return reinterpret_cast<void*>(cand);
}

bool AllocDualCodeInternal(uintptr_t anchor_addr,
                           size_t bytes,
                           bool threads_suspended,
                           unsigned char*& out_rw,
                           unsigned char*& out_rx,
                           bool* out_is_near,
                           bool allow_far_fallback = true) {
    out_rw = nullptr;
    out_rx = nullptr;
    if (out_is_near) *out_is_near = false;
    if (bytes == 0 || bytes > (kChunkSize - kChunkUnwindResv)) return false;

    // Pass 1: prefer permanently dual-mapped W^X chunks (zero VirtualProtect ever!).
    // Pass 2: reuse compatible single-view chunks (e.g. Win7 fallback) before creating a new chunk.
    for (int pass = 0; pass < 2; ++pass) {
        for (size_t i = 0; i < g_chunk_count; ++i) {
            PoolChunk& c = g_chunks[i];
            if (c.is_leaf_wrapper) continue;
            if ((pass == 0) != c.is_wx_dual) continue;
            size_t aligned = (c.used + 15) & ~size_t(15);
            if (aligned + bytes > c.size) continue;
            uintptr_t cand_rx = reinterpret_cast<uintptr_t>(c.rx_base + aligned);
            bool near_ok = (anchor_addr == 0) ? c.is_near : FitsRel32(anchor_addr + 5, cand_rx);
            if (anchor_addr != 0 && !near_ok) continue;
            if (!EnsureChunkWritable(c, threads_suspended)) return false;
            c.used = aligned + bytes;
            if (c.is_wx_dual) c.dirty_icache = true;
            out_rw = c.rw_base + aligned;
            out_rx = c.rx_base + aligned;
            if (out_is_near) *out_is_near = near_ok;
            return true;
        }
    }

    PoolChunk* created = (anchor_addr != 0)
        ? AddDualPoolChunk(anchor_addr, false, threads_suspended, false)
        : nullptr;
    if (!created && allow_far_fallback) {
        for (int pass = 0; pass < 2; ++pass) {
            for (size_t i = 0; i < g_chunk_count; ++i) {
                PoolChunk& c = g_chunks[i];
                if (c.is_leaf_wrapper) continue;
                if ((pass == 0) != c.is_wx_dual) continue;
                size_t aligned = (c.used + 15) & ~size_t(15);
                if (aligned + bytes > c.size) continue;
                if (!EnsureChunkWritable(c, threads_suspended)) return false;
                c.used = aligned + bytes;
                if (c.is_wx_dual) c.dirty_icache = true;
                out_rw = c.rw_base + aligned;
                out_rx = c.rx_base + aligned;
                if (out_is_near) {
                    *out_is_near = (anchor_addr == 0)
                        ? c.is_near
                        : FitsRel32(anchor_addr + 5, reinterpret_cast<uintptr_t>(out_rx));
                }
                return true;
            }
        }
        created = AddDualPoolChunk(0u, true, threads_suspended, false);
    }
    if (!created) return false;
    size_t aligned = (created->used + 15) & ~size_t(15);
    if (aligned + bytes > created->size) return false;
    created->used = aligned + bytes;
    if (created->is_wx_dual) created->dirty_icache = true;
    out_rw = created->rw_base + aligned;
    out_rx = created->rx_base + aligned;
    if (out_is_near) {
        *out_is_near = (anchor_addr == 0)
            ? created->is_near
            : FitsRel32(anchor_addr + 5, reinterpret_cast<uintptr_t>(out_rx));
    }
    return true;
}

void WriteRel32Jmp(unsigned char* dst_buf, uintptr_t src_addr, uintptr_t target) {
    int64_t diff = static_cast<int64_t>(target) - static_cast<int64_t>(src_addr + 5);
    dst_buf[0] = 0xE9;
    *reinterpret_cast<int32_t*>(dst_buf + 1) = static_cast<int32_t>(diff);
}

void WriteAbsJmp64(unsigned char* dst, uint64_t target) {
    dst[0] = 0xFF;
    dst[1] = 0x25;
    *reinterpret_cast<uint32_t*>(dst + 2) = 0;
    *reinterpret_cast<uint64_t*>(dst + 6) = target;
}

bool RelocatePrologueToTrampoline(uintptr_t target_addr,
                                  const unsigned char* orig_bytes,
                                  size_t patch_len,
                                  unsigned char* tramp_rw,
                                  uintptr_t tramp_rx_addr,
                                  size_t tramp_cap) {
    if (!tramp_rw || !tramp_rx_addr || tramp_cap < 4u + 14u) return false;

    // Always emit Intel CET ENDBR64 (F3 0F 1E FA) at tramp[0..3] so indirect calls
    // through *out_orig (g_orig_fn(...)) are 100% CET-IBT compliant.
    memcpy(tramp_rw, kEndbr64Bytes, sizeof(kEndbr64Bytes));

    size_t src_pos = 0;
    size_t dst_pos = sizeof(kEndbr64Bytes);

    while (src_pos < patch_len) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(orig_bytes + src_pos, patch_len - src_pos);
        if (ins.len == 0 || src_pos + ins.len > patch_len) {
            return false;
        }

        if (ins.has_rip_rel) {
            if (ins.is_branch_or_call) {
                if (ins.modrm_off >= ins.len || orig_bytes[src_pos + ins.opcode_off] != 0xFFu) {
                    return false;
                }
                const uint8_t reg = static_cast<uint8_t>((orig_bytes[src_pos + ins.modrm_off] >> 3) & 7u);
                if (reg == 3u || reg == 5u) return false;
                if (reg == 2u) {
                    if ((src_pos + ins.len) < patch_len) return false;
                } else if (reg != 4u) {
                    return false;
                }
            }
            if (ins.disp_size != 4 || dst_pos + ins.len + 14 > tramp_cap) return false;
            const int64_t orig_tgt = static_cast<int64_t>(target_addr + src_pos + ins.len) +
                                     static_cast<int64_t>(ins.disp32);
            if (orig_tgt >= static_cast<int64_t>(target_addr) &&
                orig_tgt < static_cast<int64_t>(target_addr + patch_len)) {
                return false;
            }
            const int64_t new_disp = orig_tgt - static_cast<int64_t>(tramp_rx_addr + dst_pos + ins.len);
            if (new_disp < INT32_MIN || new_disp > INT32_MAX) return false;
            memcpy(tramp_rw + dst_pos, orig_bytes + src_pos, ins.len);
            const int32_t d32 = static_cast<int32_t>(new_disp);
            memcpy(tramp_rw + dst_pos + ins.disp_off, &d32, 4);
            dst_pos += ins.len;
        } else if (ins.is_direct_call_rel32 || ins.is_direct_jmp_rel32) {
            if (ins.is_direct_call_rel32 && (src_pos + ins.len) < patch_len) {
                // Fail-closed: an in-flight call's return address (target_addr + src_pos + ins.len)
                // lies strictly inside the overwritten patch region (e.g. InlineAbs14) and would be torn on RET.
                return false;
            }
            const int64_t orig_tgt = static_cast<int64_t>(target_addr + src_pos + ins.len) +
                                     static_cast<int64_t>(ins.rel32);
            if (orig_tgt >= static_cast<int64_t>(target_addr) &&
                orig_tgt < static_cast<int64_t>(target_addr + patch_len)) {
                return false;
            }
            const int64_t new_rel = orig_tgt - static_cast<int64_t>(tramp_rx_addr + dst_pos + ins.len);
            if (new_rel >= INT32_MIN && new_rel <= INT32_MAX) {
                if (dst_pos + ins.len + 14 > tramp_cap) return false;
                memcpy(tramp_rw + dst_pos, orig_bytes + src_pos, ins.len);
                const int32_t r32 = static_cast<int32_t>(new_rel);
                memcpy(tramp_rw + dst_pos + ins.imm_off, &r32, 4);
                dst_pos += ins.len;
            } else if (ins.is_direct_jmp_rel32) {
                if (dst_pos + 14 + 14 > tramp_cap) return false;
                WriteAbsJmp64(tramp_rw + dst_pos, static_cast<uint64_t>(orig_tgt));
                dst_pos += 14;
            } else {
                return false;
            }
        } else if (ins.is_branch_or_call) {
            return false;
        } else {
            if (dst_pos + ins.len + 14 > tramp_cap) return false;
            memcpy(tramp_rw + dst_pos, orig_bytes + src_pos, ins.len);
            dst_pos += ins.len;
        }
        src_pos += ins.len;
    }

    // Prefer a 5-byte direct E9 rel32 return jump back into the host function body:
    // direct branches never trigger Intel CET-IBT #CP faults on mid-function targets and save 9 bytes.
    const uintptr_t ret_target   = target_addr + patch_len;
    const uintptr_t ret_jmp_addr = tramp_rx_addr + dst_pos;
    if (FitsRel32(ret_jmp_addr + 5u, ret_target)) {
        if (dst_pos + 5u > tramp_cap) return false;
        WriteRel32Jmp(tramp_rw + dst_pos, ret_jmp_addr, ret_target);
        return true;
    }

    if (dst_pos + 14u > tramp_cap) return false;
    WriteAbsJmp64(tramp_rw + dst_pos, static_cast<uint64_t>(ret_target));
    return true;
}

void WritePatchedBytes(unsigned char* target, const unsigned char* patch, size_t len) {
    const uintptr_t addr = reinterpret_cast<uintptr_t>(target);
    if (len <= 8u && ((addr & 0x3Fu) + 8u) <= 64u) {
        auto* slot = reinterpret_cast<volatile LONG64*>(target);
        for (;;) {
            const LONG64 old_val = *slot;
            uint64_t new_val = static_cast<uint64_t>(old_val);
            memcpy(&new_val, patch, len);
            if (_InterlockedCompareExchange64(slot, static_cast<LONG64>(new_val), old_val) == old_val) {
                break;
            }
        }
    } else if (len <= 16u && ((addr & 0x0Fu) + len) <= 16u && HasCmpXchg16b()) {
        // Atomic 16-byte LOCK CMPXCHG16B covering aligned 16B slot (same page as target).
        const uintptr_t base16 = addr & ~uintptr_t(0x0Fu);
        const size_t    off16  = static_cast<size_t>(addr - base16);
        auto* slot128 = reinterpret_cast<volatile LONG64*>(base16);
        LONG64 cmp[2];
        cmp[0] = slot128[0];
        cmp[1] = slot128[1];
        for (;;) {
            unsigned char merged[16];
            memcpy(merged, cmp, 16);
            memcpy(merged + off16, patch, len);
            LONG64 exch_lo = 0;
            LONG64 exch_hi = 0;
            memcpy(&exch_lo, merged, 8);
            memcpy(&exch_hi, merged + 8, 8);
            if (_InterlockedCompareExchange128(slot128, exch_hi, exch_lo, cmp) != 0) {
                break;
            }
        }
    } else {
        memcpy(target, patch, len);
    }
}

bool RestoreRecord(HookRecord& rec) {
    if (!rec.active) return false;
    if (rec.kind == HookKind::VTableAtomic || rec.kind == HookKind::PtrSlot) {
        const DWORD rw_prot = SelectWritableProtPreservingExec(rec.target_addr, sizeof(void*));
        DWORD old_prot = 0;
        if (!VirtualProtect(reinterpret_cast<void*>(rec.target_addr), sizeof(void*), rw_prot, &old_prot)) {
            return false;
        }
        InterlockedExchangePointer(reinterpret_cast<void* volatile*>(rec.target_addr), rec.trampoline);
        if (InHookBatchLocked()) g_batch_has_writes = true;
        DWORD tmp = 0;
        VirtualProtect(reinterpret_cast<void*>(rec.target_addr), sizeof(void*), old_prot, &tmp);
        rec.active = false;
        return true;
    } else {
        auto* target = reinterpret_cast<unsigned char*>(rec.target_addr);
        SuspendedThreads local_guard;
        bool rip_safe = true;
        if (!InHookBatchLocked()) {
            if (!local_guard.SuspendOthers(rec.target_addr, rec.patch_len)) {
                return false;
            }
            rip_safe = local_guard.EnsureRipNotInRange(rec.target_addr, rec.patch_len, true);
        } else {
            rip_safe = g_batch_guard.EnsureRipNotInRange(rec.target_addr, rec.patch_len, !g_batch_has_writes);
        }
        if (!rip_safe) {
            return false;
        }
        DWORD old_prot = 0;
        if (!VirtualProtect(target, rec.patch_len, PAGE_EXECUTE_READWRITE, &old_prot)) {
            return false;
        }
        WritePatchedBytes(target, rec.orig_bytes, rec.patch_len);
        if (InHookBatchLocked()) g_batch_has_writes = true;
        DWORD tmp = 0;
        VirtualProtect(target, rec.patch_len, old_prot, &tmp);
        FlushInstructionCache(GetCurrentProcess(), target, rec.patch_len);
        rec.active = false;
        return true;
    }
}

bool SealNearPoolLocked() {
    bool all_ok = true;
    for (size_t i = 0; i < g_chunk_count; ++i) {
        PoolChunk& c = g_chunks[i];
        if (!c.rx_base) continue;
        if (c.is_wx_dual) {
            if (c.dirty_icache) {
                FlushInstructionCache(GetCurrentProcess(), c.rx_base, c.used ? c.used : c.size);
                c.dirty_icache = false;
            }
            c.is_rx = true;
            continue;
        }
        if (c.is_rx) continue;
        DWORD old_prot = 0;
        if (!VirtualProtect(c.rx_base, c.size, PAGE_EXECUTE_READ, &old_prot)) {
            all_ok = false;
            continue;
        }
        FlushInstructionCache(GetCurrentProcess(), c.rx_base, c.used ? c.used : c.size);
        c.is_rx        = true;
        c.dirty_icache = false;
    }
    return all_ok;
}

// Zero-heap, zero-loader-lock PE64 .pdata + UNW_FLAG_CHAININFO cold-chunk verifier.

struct MappedPePdataInfo {
    uintptr_t               mod_base      = 0;
    uint32_t                size_of_image = 0;
    const RUNTIME_FUNCTION* pdata         = nullptr;
    size_t                  pdata_count   = 0;
    uint32_t                primary_begin = 0;
    uint32_t                primary_end   = 0;
    bool                    valid         = false;
    bool                    has_primary   = false;
};

uint32_t ResolvePdataPrimaryBeginSafe(uintptr_t mod_base,
                                      uint32_t size_of_image,
                                      uint32_t begin_rva,
                                      uint32_t unwind_rva) noexcept {
    uint32_t cur_begin  = begin_rva;
    uint32_t cur_unwind = unwind_rva;
    __try {
        for (int hop = 0; hop < 8; ++hop) {
            if ((cur_unwind & 1u) != 0u) {
                const uint32_t rf_rva = cur_unwind & ~1u;
                if (rf_rva > size_of_image || size_of_image - rf_rva < sizeof(RUNTIME_FUNCTION)) break;
                const auto* rf = reinterpret_cast<const RUNTIME_FUNCTION*>(mod_base + rf_rva);
                if (rf->EndAddress <= rf->BeginAddress || rf->EndAddress > size_of_image) break;
                if (rf->BeginAddress == cur_begin && rf->UnwindData == cur_unwind) break;
                cur_begin  = rf->BeginAddress;
                cur_unwind = rf->UnwindData;
                continue;
            }
            if (cur_unwind > size_of_image || size_of_image - cur_unwind < 4u) break;
            const auto* ui = reinterpret_cast<const uint8_t*>(mod_base + cur_unwind);
            const uint8_t ver_flags = ui[0];
            const uint8_t version   = static_cast<uint8_t>(ver_flags & 0x07u);
            const uint8_t flags     = static_cast<uint8_t>((ver_flags >> 3) & 0x1Fu);
            if (version != 1u && version != 2u) break;
            if ((flags & 0x04u) == 0u) break; // UNW_FLAG_CHAININFO

            const uint32_t code_count = ui[2];
            const uint32_t chain_off  = 4u + (((code_count + 1u) & ~1u) * 2u);
            if (cur_unwind > size_of_image || chain_off > size_of_image - cur_unwind) break;
            const uint32_t rf_rva = cur_unwind + chain_off;
            if (size_of_image - rf_rva < sizeof(RUNTIME_FUNCTION)) break;

            const auto* rf = reinterpret_cast<const RUNTIME_FUNCTION*>(mod_base + rf_rva);
            if (rf->EndAddress <= rf->BeginAddress || rf->EndAddress > size_of_image) break;
            if (rf->BeginAddress == cur_begin && rf->UnwindData == cur_unwind) break;
            cur_begin  = rf->BeginAddress;
            cur_unwind = rf->UnwindData;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return cur_begin;
    }
    return cur_begin;
}

bool QueryMappedPePdataForTarget(uintptr_t target_addr, MappedPePdataInfo& out) noexcept {
    out = {};
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(reinterpret_cast<const void*>(target_addr), &mbi, sizeof(mbi))) {
        return false;
    }
    if (mbi.State != MEM_COMMIT || mbi.Type != MEM_IMAGE || !mbi.AllocationBase) {
        return false;
    }
    const uintptr_t mod_base = reinterpret_cast<uintptr_t>(mbi.AllocationBase);
    if (target_addr < mod_base) return false;

    __try {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(mod_base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return false;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
            mod_base + static_cast<size_t>(dos->e_lfanew));
        if (nt->Signature != IMAGE_NT_SIGNATURE ||
            nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            return false;
        }
        const uint32_t img_sz = nt->OptionalHeader.SizeOfImage;
        const uintptr_t diff  = target_addr - mod_base;
        if (img_sz == 0u || diff >= img_sz) return false;
        const uint32_t target_rva = static_cast<uint32_t>(diff);

        const auto& exc = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (!exc.VirtualAddress || exc.Size < sizeof(RUNTIME_FUNCTION) ||
            exc.VirtualAddress >= img_sz || exc.Size > img_sz - exc.VirtualAddress) {
            return false;
        }

        const auto* pdata = reinterpret_cast<const RUNTIME_FUNCTION*>(mod_base + exc.VirtualAddress);
        const size_t cnt  = exc.Size / sizeof(RUNTIME_FUNCTION);

        out.mod_base      = mod_base;
        out.size_of_image = img_sz;
        out.pdata         = pdata;
        out.pdata_count   = cnt;
        out.valid         = true;

        size_t lo = 0u;
        size_t hi = cnt;
        while (lo < hi) {
            const size_t mid = lo + ((hi - lo) >> 1);
            if (pdata[mid].EndAddress <= target_rva) {
                lo = mid + 1u;
            } else {
                hi = mid;
            }
        }
        if (lo < cnt && pdata[lo].BeginAddress <= target_rva && target_rva < pdata[lo].EndAddress) {
            const uint32_t pbegin = ResolvePdataPrimaryBeginSafe(
                mod_base, img_sz, pdata[lo].BeginAddress, pdata[lo].UnwindData);
            if (pbegin == target_rva && pdata[lo].BeginAddress == target_rva) {
                out.primary_begin = pdata[lo].BeginAddress;
                out.primary_end   = pdata[lo].EndAddress;
                out.has_primary   = true;
            }
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        out = {};
        return false;
    }
}

bool HasPrologueCallTear(const uint8_t* patch_bytes, size_t patch_len) noexcept {
    size_t off = 0u;
    while (off < patch_len) {
        const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(patch_bytes + off, patch_len - off);
        if (ins.len == 0u || off + ins.len > patch_len) return true;
        if (ins.is_direct_call_rel32) {
            if (off == 0u && patch_len > 5u) return true;
            if (off + ins.len < patch_len) return true;
        } else if (ins.has_rip_rel && ins.is_branch_or_call) {
            if (ins.modrm_off >= ins.len || patch_bytes[off + ins.opcode_off] != 0xFFu) return true;
            const uint8_t reg = static_cast<uint8_t>((patch_bytes[off + ins.modrm_off] >> 3) & 7u);
            if (reg == 3u || reg == 5u) return true;
            if (reg == 2u && (off + ins.len) < patch_len) return true;
            if (reg != 2u && reg != 4u) return true;
        }
        off += ins.len;
    }
    return false;
}

struct ColdChunkEntry {
    uint32_t root_primary_begin;
    uint32_t begin_rva;
    uint32_t end_rva;
};

struct ModuleColdChunkCache {
    uintptr_t               mod_base      = 0;
    uint32_t                size_of_image = 0;
    const RUNTIME_FUNCTION* pdata         = nullptr;
    size_t                  pdata_count   = 0;
    ColdChunkEntry*         entries       = nullptr;
    size_t                  count         = 0;
    bool                    valid         = false;
};

ModuleColdChunkCache g_cold_caches[kMaxColdChunkModules]{};
size_t               g_cold_cache_count      = 0;
size_t               g_cold_cache_next_evict = 0;

bool ScanPdataColdChunksSafe(const MappedPePdataInfo& pe_info,
                             ColdChunkEntry* dst,
                             size_t dst_cap,
                             size_t& out_count,
                             size_t& out_total_chained) noexcept {
    out_count = 0u;
    out_total_chained = 0u;
    __try {
        const RUNTIME_FUNCTION* pdata = pe_info.pdata;
        const size_t cnt = pe_info.pdata_count;
        const uintptr_t mod_base = pe_info.mod_base;
        const uint32_t img_sz = pe_info.size_of_image;

        for (size_t i = 0; i < cnt; ++i) {
            const RUNTIME_FUNCTION rf = pdata[i];
            if (rf.BeginAddress == 0u || rf.EndAddress <= rf.BeginAddress || rf.EndAddress > img_sz) {
                continue;
            }
            bool maybe_chained = (rf.UnwindData & 1u) != 0u;
            if (!maybe_chained) {
                if (rf.UnwindData >= img_sz) continue;
                const uint8_t ver_flags = *reinterpret_cast<const uint8_t*>(mod_base + rf.UnwindData);
                if ((((ver_flags >> 3) & 0x1Fu) & 0x04u) != 0u) {
                    maybe_chained = true;
                }
            }
            if (!maybe_chained) continue;

            uint32_t cur_begin  = rf.BeginAddress;
            uint32_t cur_unwind = rf.UnwindData;
            for (int hop = 0; hop < 8; ++hop) {
                if ((cur_unwind & 1u) != 0u) {
                    const uint32_t rf_rva = cur_unwind & ~1u;
                    if (rf_rva > img_sz || img_sz - rf_rva < sizeof(RUNTIME_FUNCTION)) break;
                    const auto* crf = reinterpret_cast<const RUNTIME_FUNCTION*>(mod_base + rf_rva);
                    if (crf->EndAddress <= crf->BeginAddress || crf->EndAddress > img_sz) break;
                    if (crf->BeginAddress == cur_begin && crf->UnwindData == cur_unwind) break;
                    cur_begin  = crf->BeginAddress;
                    cur_unwind = crf->UnwindData;
                    continue;
                }
                if (cur_unwind > img_sz || img_sz - cur_unwind < 4u) break;
                const auto* ui = reinterpret_cast<const uint8_t*>(mod_base + cur_unwind);
                const uint8_t ver_flags = ui[0];
                const uint8_t version   = static_cast<uint8_t>(ver_flags & 0x07u);
                const uint8_t flags     = static_cast<uint8_t>((ver_flags >> 3) & 0x1Fu);
                if (version != 1u && version != 2u) break;
                if ((flags & 0x04u) == 0u) break;

                const uint32_t code_count = ui[2];
                const uint32_t chain_off  = 4u + (((code_count + 1u) & ~1u) * 2u);
                if (cur_unwind > img_sz || chain_off > img_sz - cur_unwind) break;
                const uint32_t rf_rva = cur_unwind + chain_off;
                if (img_sz - rf_rva < sizeof(RUNTIME_FUNCTION)) break;

                const auto* crf = reinterpret_cast<const RUNTIME_FUNCTION*>(mod_base + rf_rva);
                if (crf->EndAddress <= crf->BeginAddress || crf->EndAddress > img_sz) break;
                if (crf->BeginAddress == cur_begin && crf->UnwindData == cur_unwind) break;
                cur_begin  = crf->BeginAddress;
                cur_unwind = crf->UnwindData;
            }

            if (cur_begin == rf.BeginAddress) continue;
            ++out_total_chained;
            if (dst && out_count < dst_cap) {
                dst[out_count++] = ColdChunkEntry{ cur_begin, rf.BeginAddress, rf.EndAddress };
            }
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

const ModuleColdChunkCache* GetOrBuildColdChunkCacheLocked(const MappedPePdataInfo& pe_info) noexcept {
    for (size_t i = 0; i < g_cold_cache_count; ++i) {
        const ModuleColdChunkCache& c = g_cold_caches[i];
        if (c.valid &&
            c.mod_base == pe_info.mod_base &&
            c.size_of_image == pe_info.size_of_image &&
            c.pdata == pe_info.pdata &&
            c.pdata_count == pe_info.pdata_count) {
            return &c;
        }
    }

    size_t dummy_written = 0u;
    size_t total_chained = 0u;
    if (!ScanPdataColdChunksSafe(pe_info, nullptr, 0u, dummy_written, total_chained)) {
        return nullptr;
    }

    ColdChunkEntry* entries = nullptr;
    size_t entry_count = 0u;
    if (total_chained > 0u) {
        void* mem = VirtualAlloc(
            nullptr,
            total_chained * sizeof(ColdChunkEntry),
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE);
        if (!mem) return nullptr;
        entries = reinterpret_cast<ColdChunkEntry*>(mem);
        size_t pass2_total = 0u;
        if (!ScanPdataColdChunksSafe(pe_info, entries, total_chained, entry_count, pass2_total)) {
            VirtualFree(entries, 0, MEM_RELEASE);
            return nullptr;
        }
        std::sort(entries, entries + entry_count,
                  [](const ColdChunkEntry& a, const ColdChunkEntry& b) noexcept {
                      if (a.root_primary_begin != b.root_primary_begin) {
                          return a.root_primary_begin < b.root_primary_begin;
                      }
                      return a.begin_rva < b.begin_rva;
                  });
    }

    size_t slot = 0u;
    if (g_cold_cache_count < kMaxColdChunkModules) {
        slot = g_cold_cache_count++;
    } else {
        slot = g_cold_cache_next_evict % kMaxColdChunkModules;
        g_cold_cache_next_evict = (slot + 1u) % kMaxColdChunkModules;
        if (g_cold_caches[slot].entries) {
            VirtualFree(g_cold_caches[slot].entries, 0, MEM_RELEASE);
        }
    }

    ModuleColdChunkCache& dst = g_cold_caches[slot];
    dst.mod_base      = pe_info.mod_base;
    dst.size_of_image = pe_info.size_of_image;
    dst.pdata         = pe_info.pdata;
    dst.pdata_count   = pe_info.pdata_count;
    dst.entries       = entries;
    dst.count         = entry_count;
    dst.valid         = true;
    return &dst;
}

bool CheckColdChunkListForInbound(const MappedPePdataInfo& pe_info,
                                  const ColdChunkEntry* list,
                                  size_t list_count,
                                  uint32_t patch_beg_rva,
                                  size_t patch_len,
                                  uint8_t* stack_scratch,
                                  size_t stack_scratch_cap) noexcept {
    const int64_t pbeg = static_cast<int64_t>(patch_beg_rva);
    const int64_t pend = pbeg + static_cast<int64_t>(patch_len);

    VirtualAllocScratch dyn_scratch;
    for (size_t i = 0; i < list_count; ++i) {
        const ColdChunkEntry& e = list[i];
        size_t span = static_cast<size_t>(e.end_rva - e.begin_rva);
        if (span > 65536u) span = 65536u;
        uint8_t* code = stack_scratch;
        if (span > stack_scratch_cap) {
            if (dyn_scratch.size < span && !dyn_scratch.Alloc(span)) {
                return true; // Fail-closed if unable to verify cold chunk
            }
            code = dyn_scratch.ptr;
        }
        if (!SafeReadBytes(pe_info.mod_base + e.begin_rva, code, span)) {
            return true; // Fail-closed on unreadable cold chunk
        }

        size_t coff = 0u;
        while (coff < span) {
            const sig_x64::InsnInfo ins = sig_x64::DecodeInsn(code + coff, span - coff);
            if (ins.len == 0u) {
                ++coff;
                continue;
            }
            if (ins.is_rel8_branch && ins.imm_size == 1u && coff + ins.imm_off < span) {
                const int8_t rel8 = static_cast<int8_t>(code[coff + ins.imm_off]);
                const int64_t tgt = static_cast<int64_t>(e.begin_rva) +
                                    static_cast<int64_t>(coff) + ins.len + rel8;
                if (tgt > pbeg && tgt < pend) return true;
            } else if (ins.is_direct_call_rel32 || ins.is_direct_jmp_rel32 || ins.is_jcc_rel32) {
                const int64_t tgt = static_cast<int64_t>(e.begin_rva) +
                                    static_cast<int64_t>(coff) + ins.len + ins.rel32;
                if (tgt > pbeg && tgt < pend) return true;
            }
            coff += ins.len;
        }
    }
    return false;
}

bool ColdChunksHaveInboundBranch(const MappedPePdataInfo& pe_info,
                                 uint32_t patch_beg_rva,
                                 size_t patch_len,
                                 uint8_t* stack_scratch,
                                 size_t stack_scratch_cap) noexcept {
    if (!pe_info.valid || !pe_info.has_primary || !pe_info.pdata || pe_info.pdata_count == 0u) {
        return false;
    }

    ColdChunkEntry local_matches[64]{};
    size_t local_count = 0u;
    bool overflowed_local = false;
    {
        RegistryLockGuard lock;
        const ModuleColdChunkCache* cache = GetOrBuildColdChunkCacheLocked(pe_info);
        if (!cache) {
            return true; // Fail-closed if .pdata cache build failed
        }
        if (cache->count == 0u || !cache->entries) {
            return false;
        }
        const ColdChunkEntry* beg = cache->entries;
        const ColdChunkEntry* end = cache->entries + cache->count;
        const ColdChunkEntry* it = std::lower_bound(
            beg, end, pe_info.primary_begin,
            [](const ColdChunkEntry& e, uint32_t key) noexcept {
                return e.root_primary_begin < key;
            });
        while (it != end && it->root_primary_begin == pe_info.primary_begin) {
            if (local_count < 64u) {
                local_matches[local_count++] = *it;
            } else {
                overflowed_local = true;
                break;
            }
            ++it;
        }
        if (overflowed_local) {
            // Rare function with >64 cold chunks: verify directly while holding the cache stable.
            const ColdChunkEntry* first = std::lower_bound(
                beg, end, pe_info.primary_begin,
                [](const ColdChunkEntry& e, uint32_t key) noexcept {
                    return e.root_primary_begin < key;
                });
            size_t total_matches = 0u;
            for (const ColdChunkEntry* p = first; p != end && p->root_primary_begin == pe_info.primary_begin; ++p) {
                ++total_matches;
            }
            return CheckColdChunkListForInbound(
                pe_info, first, total_matches, patch_beg_rva, patch_len, stack_scratch, stack_scratch_cap);
        }
    }

    if (local_count == 0u) return false;
    return CheckColdChunkListForInbound(
        pe_info, local_matches, local_count, patch_beg_rva, patch_len, stack_scratch, stack_scratch_cap);
}

bool InstallInlineAutoInternal(const char* name,
                               uintptr_t orig_entry_addr,
                               uintptr_t patch_addr,
                               size_t near_len,
                               size_t abs_len,
                               void* detour_fn,
                               void** out_orig,
                               bool* out_used_near5,
                               bool pinned_permanent) {
    if (out_used_near5) *out_used_near5 = false;
    if (!patch_addr || !detour_fn || !out_orig) return false;
    EnsureOsApisResolved();
    RegistryLockGuard lock;
    if (g_hook_count >= kMaxHooks) return false;

    const bool in_batch = InHookBatchLocked();
    if (!in_batch) {
        if (!SealNearPoolLocked()) return false;
    }

    const size_t probe_len = (near_len >= 5 && near_len <= 28) ? near_len : abs_len;
    if (probe_len < 5 || probe_len > 32) return false;
    if (RejectIfOverlapsActiveLocked(name, patch_addr, probe_len)) return false;

    const size_t max_possible_len = (abs_len > near_len) ? abs_len : near_len;
    const bool allow_far_fallback = (abs_len >= 14u && abs_len <= 32u);
    bool committed_ok = false;
    {
        SuspendedThreads local_guard;
        if (in_batch) {
            if (!g_batch_guard.EnsureRipNotInRange(patch_addr, max_possible_len, !g_batch_has_writes)) return false;
        } else {
            if (!local_guard.SuspendOthers(patch_addr, max_possible_len)) return false;
            if (!local_guard.EnsureRipNotInRange(patch_addr, max_possible_len, true)) return false;
        }

        // +4 for leading ENDBR64 in trampoline + 32 slack
        const size_t tramp_cap = max_possible_len + 36u;
        bool is_near = false;
        unsigned char* stub_rw = nullptr;
        unsigned char* stub_rx = nullptr;
        if (!AllocDualCodeInternal(patch_addr, 16u + tramp_cap, true, stub_rw, stub_rx, &is_near, allow_far_fallback) ||
            !stub_rw || !stub_rx) {
            if (!in_batch) SealNearPoolLocked();
            return false;
        }

        const bool use_near5 = is_near && (near_len >= 5 && near_len <= 28) &&
                               FitsRel32(patch_addr + 5, reinterpret_cast<uintptr_t>(stub_rx));
        const size_t actual_len = use_near5 ? near_len : abs_len;
        if (use_near5) {
            if (actual_len < 5 || actual_len > 28) {
                if (!in_batch) SealNearPoolLocked();
                return false;
            }
        } else {
            if (actual_len < 14 || actual_len > 32) {
                if (!in_batch) SealNearPoolLocked();
                return false;
            }
        }
        if (actual_len > probe_len && RejectIfOverlapsActiveLocked(name, patch_addr, actual_len)) {
            if (!in_batch) SealNearPoolLocked();
            return false;
        }

        unsigned char orig_bytes[32]{};
        if (!SafeReadBytes(patch_addr, orig_bytes, actual_len)) {
            if (!in_batch) SealNearPoolLocked();
            return false;
        }

        unsigned char* tramp_rw = nullptr;
        unsigned char* tramp_rx = nullptr;
        if (use_near5) {
            WriteAbsJmp64(stub_rw, reinterpret_cast<uint64_t>(detour_fn));
            tramp_rw = stub_rw + 16;
            tramp_rx = stub_rx + 16;
        } else {
            tramp_rw = stub_rw;
            tramp_rx = stub_rx;
        }
        if (!RelocatePrologueToTrampoline(
                patch_addr, orig_bytes, actual_len,
                tramp_rw, reinterpret_cast<uintptr_t>(tramp_rx), tramp_cap)) {
            if (!in_batch) SealNearPoolLocked();
            return false;
        }

        if (!in_batch) {
            if (!SealNearPoolLocked()) return false;
        }

        *out_orig = tramp_rx;
        MemoryBarrier();

        auto* target = reinterpret_cast<unsigned char*>(patch_addr);
        DWORD old_prot = 0;
        if (!VirtualProtect(target, actual_len, PAGE_EXECUTE_READWRITE, &old_prot)) {
            *out_orig = nullptr;
            return false;
        }

        unsigned char patch[32]{};
        if (use_near5) {
            WriteRel32Jmp(patch, patch_addr, reinterpret_cast<uintptr_t>(stub_rx));
            for (size_t i = 5; i < actual_len; ++i) patch[i] = 0x90;
        } else {
            WriteAbsJmp64(patch, reinterpret_cast<uint64_t>(detour_fn));
            for (size_t i = 14; i < actual_len; ++i) patch[i] = 0x90;
        }
        WritePatchedBytes(target, patch, actual_len);
        if (in_batch) g_batch_has_writes = true;

        DWORD tmp = 0;
        VirtualProtect(target, actual_len, old_prot, &tmp);
        FlushInstructionCache(GetCurrentProcess(), target, actual_len);

        HookRecord& rec = AllocHookRecordLocked(orig_entry_addr);
        rec.name             = name;
        rec.kind             = use_near5 ? HookKind::InlineNear5 : HookKind::InlineAbs14;
        rec.target_addr      = patch_addr;
        rec.trampoline       = tramp_rx;
        rec.patch_len        = actual_len;
        memcpy(rec.orig_bytes, orig_bytes, actual_len);
        rec.active           = true;
        rec.pinned_permanent = pinned_permanent;
        if (out_used_near5) *out_used_near5 = use_near5;
        committed_ok = true;
    }

    if (!in_batch) {
        RegisterPendingUnwindTablesLocked();
    }
    return committed_ok;
}

} // namespace

bool SafeReadBytes(uintptr_t addr, void* out, size_t len) {
    if (!addr || !out || len == 0) return false;
    __try {
        memcpy(out, reinterpret_cast<const void*>(addr), len);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool InitNearPool(uintptr_t anchor_addr) {
    EnsureOsApisResolved();
    RegistryLockGuard lock;
    const bool in_batch = InHookBatchLocked();
    for (size_t i = 0; i < g_chunk_count; ++i) {
        if (!g_chunks[i].is_leaf_wrapper && g_chunks[i].is_near &&
            FitsRel32(anchor_addr + 5, reinterpret_cast<uintptr_t>(g_chunks[i].rx_base))) {
            if (!in_batch) RegisterPendingUnwindTablesLocked();
            return true;
        }
    }
    return AddDualPoolChunk(anchor_addr, false, in_batch, false) != nullptr;
}

void* AllocNearStub(size_t bytes) {
    EnsureOsApisResolved();
    RegistryLockGuard lock;
    uintptr_t anchor = (g_chunk_count > 0) ? g_chunks[0].anchor : 0;
    return AllocCodeInternal(anchor, bytes, InHookBatchLocked(), nullptr, true);
}

void* AllocNearStubForAnchor(uintptr_t anchor_addr, size_t bytes, bool* out_is_near) {
    EnsureOsApisResolved();
    RegistryLockGuard lock;
    return AllocCodeInternal(anchor_addr, bytes, InHookBatchLocked(), out_is_near, true);
}

bool SealNearPool() {
    RegistryLockGuard lock;
    const bool ok = SealNearPoolLocked();
    if (!InHookBatchLocked()) {
        RegisterPendingUnwindTablesLocked();
    }
    return ok;
}

void ShutdownNearPool(bool process_terminating) {
    if (process_terminating) return;
    EnsureOsApisResolved();
    const auto& gft = eng::mem::GetGrowableFunctionTableApi();
    RegistryLockGuard lock;
    for (size_t i = 0; i < g_chunk_count; ++i) {
        PoolChunk& c = g_chunks[i];
        if (!c.unwind_registered) continue;
        if (c.unwind_table && gft.delete_table) {
            gft.delete_table(c.unwind_table);
            c.unwind_table = nullptr;
        } else if (c.is_leaf_wrapper && !gft.add_table && c.leaf_rt_funcs) {
            for (uint32_t j = 0u; j < c.leaf_rt_registered; ++j) {
                RtlDeleteFunctionTable(&c.leaf_rt_funcs[j]);
            }
        }
        c.unwind_registered  = false;
        c.leaf_rt_registered = 0u;
    }
}

void BeginHookBatch() {
    EnsureOsApisResolved();
    RegistryLockGuard lock;
    if (g_batch_depth > 0u) {
        ++g_batch_depth;
        return;
    }
    if (g_batch_guard.SuspendOthers(0, 0)) {
        g_batch_depth = 1u;
        g_batch_has_writes = false;
    }
}

void EndHookBatch() {
    RegistryLockGuard lock;
    if (g_batch_depth == 0u) return;
    if (--g_batch_depth > 0u) return;
    g_batch_has_writes = false;
    SealNearPoolLocked();
    g_batch_guard.ResumeAll();
    RegisterPendingUnwindTablesLocked();
}

bool InstallRawNear5Jump(const char* name,
                         uintptr_t target_addr,
                         const unsigned char* expected,
                         size_t len,
                         void* stub_target) {
    if (!target_addr || !expected || len < 5 || len > 24 || !stub_target) return false;
    EnsureOsApisResolved();
    RegistryLockGuard lock;
    if (g_hook_count >= kMaxHooks) return false;

    unsigned char cur_bytes[32]{};
    if (!SafeReadBytes(target_addr, cur_bytes, len)) return false;

    const size_t cet_off = sig_x64::ResolveCetSafePatchOffset(cur_bytes, len);
    if (cet_off > 0u && len < cet_off + 5u) return false;
    const uintptr_t patch_addr = target_addr + cet_off;
    const size_t    patch_len  = len - cet_off;
    if (RejectIfOverlapsActiveLocked(name, patch_addr, patch_len)) return false;
    if (memcmp(cur_bytes, expected, len) != 0) return false;
    const unsigned char* patch_cur = cur_bytes + cet_off;

    {
        const sig_x64::InsnInfo first_ins = sig_x64::DecodeInsn(patch_cur, patch_len);
        if (first_ins.len > 0 && first_ins.is_direct_call_rel32 && patch_len > first_ins.len) {
            return false;
        }
    }
    auto* target = reinterpret_cast<unsigned char*>(patch_addr);
    if (!FitsRel32(patch_addr + 5, reinterpret_cast<uintptr_t>(stub_target))) return false;

    const bool in_batch = InHookBatchLocked();
    if (!in_batch) {
        if (!SealNearPoolLocked()) return false;
    }

    {
        SuspendedThreads local_guard;
        if (in_batch) {
            if (!g_batch_guard.EnsureRipNotInRange(patch_addr, patch_len, !g_batch_has_writes)) return false;
        } else {
            if (!local_guard.SuspendOthers(patch_addr, patch_len)) return false;
            if (!local_guard.EnsureRipNotInRange(patch_addr, patch_len, true)) return false;
        }

        unsigned char verify_bytes[32]{};
        if (!SafeReadBytes(target_addr, verify_bytes, len) ||
            memcmp(verify_bytes, expected, len) != 0) {
            return false;
        }

        DWORD old_prot = 0;
        if (!VirtualProtect(target, patch_len, PAGE_EXECUTE_READWRITE, &old_prot)) return false;

        unsigned char patch[32]{};
        WriteRel32Jmp(patch, patch_addr, reinterpret_cast<uintptr_t>(stub_target));
        for (size_t i = 5; i < patch_len; ++i) patch[i] = 0x90;
        WritePatchedBytes(target, patch, patch_len);
        if (in_batch) g_batch_has_writes = true;

        DWORD tmp = 0;
        VirtualProtect(target, patch_len, old_prot, &tmp);
        FlushInstructionCache(GetCurrentProcess(), target, patch_len);

        HookRecord& rec = AllocHookRecordLocked(target_addr);
        rec.name             = name;
        rec.kind             = HookKind::InlineNear5;
        rec.target_addr      = patch_addr;
        rec.trampoline       = stub_target;
        rec.patch_len        = patch_len;
        memcpy(rec.orig_bytes, patch_cur, patch_len);
        rec.active           = true;
        rec.pinned_permanent = false;
    }

    if (!in_batch) {
        RegisterPendingUnwindTablesLocked();
    }
    return true;
}

bool CheckPrologue(uintptr_t target_addr, const unsigned char* expected, size_t len) {
    if (!target_addr || !expected || len == 0 || len > 64) return false;
    unsigned char buf[64]{};
    return SafeReadBytes(target_addr, buf, len) && memcmp(buf, expected, len) == 0;
}

bool CheckVTableSlot(uintptr_t slot_addr, uintptr_t expected_fn) {
    if (!slot_addr || !expected_fn) return false;
    uintptr_t cur = 0;
    return SafeReadBytes(slot_addr, &cur, sizeof(cur)) && cur == expected_fn;
}

bool InstallPtrSlotPatch(const char* name,
                         uintptr_t slot_addr,
                         uintptr_t expected_ptr,
                         void* new_ptr,
                         void** out_orig,
                         bool pinned_permanent) {
    if (!slot_addr || !new_ptr) return false;
    RegistryLockGuard lock;
    if (g_hook_count >= kMaxHooks) return false;
    if (RejectIfOverlapsActiveLocked(name, slot_addr, sizeof(void*))) return false;

    void* cur = nullptr;
    if (!SafeReadBytes(slot_addr, &cur, sizeof(cur))) return false;
    if (expected_ptr != 0) {
        if (reinterpret_cast<uintptr_t>(cur) != expected_ptr) return false;
    } else if (!cur) {
        return false;
    }

    const DWORD rw_prot = SelectWritableProtPreservingExec(slot_addr, sizeof(void*));
    DWORD old_prot = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(slot_addr), sizeof(void*), rw_prot, &old_prot)) {
        if (out_orig) *out_orig = nullptr;
        return false;
    }

    auto* slot = reinterpret_cast<void* volatile*>(slot_addr);
    void* prev = cur;
    bool swapped = false;
    for (int attempt = 0; attempt < 16; ++attempt) {
        if (expected_ptr != 0) {
            if (reinterpret_cast<uintptr_t>(cur) != expected_ptr) break;
        } else if (!cur) {
            break;
        }
        if (out_orig) *out_orig = cur;
        MemoryBarrier();
        prev = InterlockedCompareExchangePointer(slot, new_ptr, cur);
        if (prev == cur) {
            swapped = true;
            break;
        }
        cur = prev;
    }

    DWORD tmp = 0;
    VirtualProtect(reinterpret_cast<void*>(slot_addr), sizeof(void*), old_prot, &tmp);

    if (!swapped) {
        if (out_orig) *out_orig = nullptr;
        return false;
    }
    if (InHookBatchLocked()) g_batch_has_writes = true;

    HookRecord& rec = AllocHookRecordLocked(slot_addr);
    rec.name             = name;
    rec.kind             = HookKind::PtrSlot;
    rec.target_addr      = slot_addr;
    rec.trampoline       = prev;
    rec.patch_len        = 0;
    rec.active           = true;
    rec.pinned_permanent = pinned_permanent;
    return true;
}

bool SwapPtrSlotLocked(uintptr_t slot_addr,
                       void* new_ptr,
                       void* expected_cur,
                       void** out_prev) noexcept {
    if (!slot_addr || !new_ptr) return false;
    RegistryLockGuard lock;
    const DWORD rw_prot = SelectWritableProtPreservingExec(slot_addr, sizeof(void*));
    DWORD old_prot = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(slot_addr), sizeof(void*), rw_prot, &old_prot)) {
        return false;
    }
    auto* slot = reinterpret_cast<void* volatile*>(slot_addr);
    void* prev = nullptr;
    bool swapped = false;
    if (expected_cur != nullptr) {
        prev = InterlockedCompareExchangePointer(slot, new_ptr, expected_cur);
        swapped = (prev == expected_cur);
    } else {
        prev = InterlockedExchangePointer(slot, new_ptr);
        swapped = true;
    }
    if (swapped && InHookBatchLocked()) g_batch_has_writes = true;
    DWORD tmp = 0;
    VirtualProtect(reinterpret_cast<void*>(slot_addr), sizeof(void*), old_prot, &tmp);
    if (out_prev) *out_prev = prev;
    return swapped;
}

bool InstallVTableHook(const char* name,
                       uintptr_t slot_addr,
                       uintptr_t expected_fn,
                       void* detour_fn,
                       void** out_orig) {
    if (!slot_addr || !detour_fn || !out_orig) return false;
    RegistryLockGuard lock;
    if (!InstallPtrSlotPatch(name, slot_addr, expected_fn, detour_fn, out_orig, false)) {
        return false;
    }
    g_hooks[g_hook_count - 1].kind = HookKind::VTableAtomic;
    return true;
}

bool InstallVTableHookMulti(const char* name,
                            const uintptr_t* slot_addrs,
                            size_t slot_count,
                            uintptr_t expected_fn,
                            void* detour_fn,
                            void** out_orig) {
    if (!slot_addrs || slot_count == 0 || !detour_fn || !out_orig) return false;
    RegistryLockGuard lock;
    if (slot_count > kMaxHooks || g_hook_count > kMaxHooks - slot_count) return false;
    for (size_t i = 0; i < slot_count; ++i) {
        if (!slot_addrs[i]) return false;
        for (size_t j = i + 1; j < slot_count; ++j) {
            if (RangesOverlap(slot_addrs[i], sizeof(void*), slot_addrs[j], sizeof(void*))) {
                return false;
            }
        }
    }
    for (size_t i = 0; i < slot_count; ++i) {
        if (RejectIfOverlapsActiveLocked(name, slot_addrs[i], sizeof(void*))) return false;
    }
    for (size_t i = 0; i < slot_count; ++i) {
        if (!CheckVTableSlot(slot_addrs[i], expected_fn)) return false;
    }
    *out_orig = reinterpret_cast<void*>(expected_fn);
    MemoryBarrier();

    size_t patched = 0;
    bool all_ok = true;
    {
        PatchTransaction txn(false);
        for (size_t i = 0; i < slot_count; ++i) {
            void* tmp_orig = nullptr;
            if (!InstallVTableHook(name, slot_addrs[i], expected_fn, detour_fn, &tmp_orig)) {
                all_ok = false;
                break;
            }
            ++patched;
        }
        if (all_ok) {
            txn.Commit();
        }
    }
    if (!all_ok) {
        if (patched == 0u) {
            MemoryBarrier();
            *out_orig = nullptr;
        }
        return false;
    }
    return true;
}

bool InstallHookNear5(const char* name,
                      uintptr_t target_addr,
                      const unsigned char* expected_full,
                      size_t verify_len,
                      size_t near_len,
                      void* detour_fn,
                      void** out_orig) {
    if (!target_addr || !expected_full || !detour_fn || !out_orig) return false;
    if (near_len < 5 || near_len > 28 || verify_len < near_len || verify_len > 32) return false;
    EnsureOsApisResolved();
    RegistryLockGuard lock;
    if (g_hook_count >= kMaxHooks) return false;

    unsigned char cur_bytes[32]{};
    if (!SafeReadBytes(target_addr, cur_bytes, verify_len)) return false;

    // Intel CET ENDBR64 preservation: shift patch site past leading F3 0F 1E FA.
    const size_t cet_off = sig_x64::ResolveCetSafePatchOffset(cur_bytes, near_len);
    if (cet_off > 0u && near_len < cet_off + 5u) return false;
    const uintptr_t patch_addr      = target_addr + cet_off;
    const size_t    actual_near_len = near_len - cet_off;
    if (RejectIfOverlapsActiveLocked(name, patch_addr, actual_near_len)) return false;
    if (memcmp(cur_bytes, expected_full, verify_len) != 0) return false;
    const unsigned char* patch_cur  = cur_bytes + cet_off;
    auto* target = reinterpret_cast<unsigned char*>(patch_addr);

    const bool in_batch = InHookBatchLocked();
    if (!in_batch) {
        if (!SealNearPoolLocked()) return false;
    }

    bool committed_ok = false;
    {
        SuspendedThreads local_guard;
        if (in_batch) {
            if (!g_batch_guard.EnsureRipNotInRange(patch_addr, actual_near_len, !g_batch_has_writes)) return false;
        } else {
            if (!local_guard.SuspendOthers(patch_addr, actual_near_len)) return false;
            if (!local_guard.EnsureRipNotInRange(patch_addr, actual_near_len, true)) return false;
        }

        unsigned char verify_bytes[32]{};
        if (!SafeReadBytes(target_addr, verify_bytes, verify_len) ||
            memcmp(verify_bytes, expected_full, verify_len) != 0) {
            return false;
        }

        // +4 for leading ENDBR64 in trampoline + 32 slack; allow_far_fallback=false avoids leaking 64KB far chunks!
        const size_t tramp_cap = actual_near_len + 36u;
        bool is_near = false;
        unsigned char* relay_rw = nullptr;
        unsigned char* relay_rx = nullptr;
        if (!AllocDualCodeInternal(patch_addr, 16u + tramp_cap, true, relay_rw, relay_rx, &is_near, false) ||
            !relay_rw || !relay_rx || !is_near ||
            !FitsRel32(patch_addr + 5, reinterpret_cast<uintptr_t>(relay_rx))) {
            if (!in_batch) SealNearPoolLocked();
            return false;
        }

        unsigned char* tramp_rw = relay_rw + 16;
        unsigned char* tramp_rx = relay_rx + 16;
        WriteAbsJmp64(relay_rw, reinterpret_cast<uint64_t>(detour_fn));
        if (!RelocatePrologueToTrampoline(
                patch_addr, patch_cur, actual_near_len,
                tramp_rw, reinterpret_cast<uintptr_t>(tramp_rx), tramp_cap)) {
            if (!in_batch) SealNearPoolLocked();
            return false;
        }

        if (!in_batch) {
            if (!SealNearPoolLocked()) return false;
        }

        *out_orig = tramp_rx;
        MemoryBarrier();

        DWORD old_prot = 0;
        if (!VirtualProtect(target, actual_near_len, PAGE_EXECUTE_READWRITE, &old_prot)) {
            *out_orig = nullptr;
            return false;
        }

        unsigned char patch[32]{};
        WriteRel32Jmp(patch, patch_addr, reinterpret_cast<uintptr_t>(relay_rx));
        for (size_t i = 5; i < actual_near_len; ++i) patch[i] = 0x90;
        WritePatchedBytes(target, patch, actual_near_len);
        if (in_batch) g_batch_has_writes = true;

        DWORD tmp = 0;
        VirtualProtect(target, actual_near_len, old_prot, &tmp);
        FlushInstructionCache(GetCurrentProcess(), target, actual_near_len);

        HookRecord& rec = AllocHookRecordLocked(target_addr);
        rec.name             = name;
        rec.kind             = HookKind::InlineNear5;
        rec.target_addr      = patch_addr;
        rec.trampoline       = tramp_rx;
        rec.patch_len        = actual_near_len;
        memcpy(rec.orig_bytes, patch_cur, actual_near_len);
        rec.active           = true;
        rec.pinned_permanent = false;
        committed_ok = true;
    }

    if (!in_batch) {
        RegisterPendingUnwindTablesLocked();
    }
    return committed_ok;
}

bool InstallHook(const char* name,
                 uintptr_t target_addr,
                 const unsigned char* expected,
                 size_t patch_len,
                 void* detour_fn,
                 void** out_orig) {
    return InstallHookNear5(name, target_addr, expected, patch_len, patch_len, detour_fn, out_orig);
}

bool InstallCodeBytesPatch(const char* name,
                           uintptr_t target_addr,
                           const unsigned char* expected,
                           const unsigned char* patch_bytes,
                           size_t len) {
    if (!target_addr || !patch_bytes || len == 0 || len > 32) return false;
    RegistryLockGuard lock;
    if (g_hook_count >= kMaxHooks) return false;
    if (RejectIfOverlapsActiveLocked(name, target_addr, len)) return false;

    unsigned char cur_bytes[32]{};
    if (!SafeReadBytes(target_addr, cur_bytes, len)) return false;
    if (expected && memcmp(cur_bytes, expected, len) != 0) return false;

    SuspendedThreads local_guard;
    const bool in_batch = InHookBatchLocked();
    if (in_batch) {
        if (!g_batch_guard.EnsureRipNotInRange(target_addr, len, !g_batch_has_writes)) return false;
    } else {
        if (!local_guard.SuspendOthers(target_addr, len)) return false;
        if (!local_guard.EnsureRipNotInRange(target_addr, len, true)) return false;
    }

    unsigned char verify_bytes[32]{};
    if (!SafeReadBytes(target_addr, verify_bytes, len) ||
        memcmp(verify_bytes, cur_bytes, len) != 0) {
        return false;
    }

    auto* target = reinterpret_cast<unsigned char*>(target_addr);
    DWORD old_prot = 0;
    if (!VirtualProtect(target, len, PAGE_EXECUTE_READWRITE, &old_prot)) return false;

    WritePatchedBytes(target, patch_bytes, len);
    if (in_batch) g_batch_has_writes = true;

    DWORD tmp = 0;
    VirtualProtect(target, len, old_prot, &tmp);
    FlushInstructionCache(GetCurrentProcess(), target, len);

    HookRecord& rec = AllocHookRecordLocked(target_addr);
    rec.name             = name;
    rec.kind             = HookKind::CodeBytes;
    rec.target_addr      = target_addr;
    rec.trampoline       = nullptr;
    rec.patch_len        = len;
    memcpy(rec.orig_bytes, cur_bytes, len);
    rec.active           = true;
    rec.pinned_permanent = false;
    return true;
}

bool InstallInlineAuto(const char* name,
                       uintptr_t target_addr,
                       size_t near_len,
                       size_t abs_len,
                       void* detour_fn,
                       void** out_orig,
                       bool* out_used_near5,
                       bool pinned_permanent) {
    if (out_used_near5) *out_used_near5 = false;
    if (!target_addr || !detour_fn || !out_orig) return false;

    // Detect leading Intel CET ENDBR64 (F3 0F 1E FA) and shift patch site to target_addr + 4.
    uint8_t hdr[4]{};
    uintptr_t patch_addr = target_addr;
    if (SafeReadBytes(target_addr, hdr, sizeof(hdr))) {
        const size_t cet_off = sig_x64::ResolveCetSafePatchOffset(hdr, sizeof(hdr));
        if (cet_off > 0u) {
            patch_addr = target_addr + cet_off;
            uint8_t post_bytes[32]{};
            const bool post_ok = SafeReadBytes(patch_addr, post_bytes, sizeof(post_bytes));
            if (near_len > 0u) {
                if (near_len >= cet_off + 5u) {
                    near_len -= cet_off;
                } else {
                    near_len = post_ok ? sig_x64::AutoComputeRelocatableLen(post_bytes, sizeof(post_bytes), 5u) : 0u;
                }
            }
            if (abs_len > 0u) {
                if (abs_len >= cet_off + 14u) {
                    abs_len -= cet_off;
                } else {
                    abs_len = post_ok ? sig_x64::AutoComputeRelocatableLen(post_bytes, sizeof(post_bytes), 14u) : 0u;
                }
            }
        }
    }

    return InstallInlineAutoInternal(name, target_addr, patch_addr, near_len, abs_len,
                                     detour_fn, out_orig, out_used_near5, pinned_permanent);
}

bool InstallInlineVerified(const char* name,
                           uintptr_t target_addr,
                           size_t fn_size,
                           bool allow_relocatable,
                           void* detour_fn,
                           void** out_orig,
                           bool* out_used_near5,
                           bool pinned_permanent) {
    if (out_used_near5) *out_used_near5 = false;
    if (!target_addr || !detour_fn || !out_orig) return false;

    // Zero-heap, zero-loader-lock PE64 .pdata probe (resolves exact primary span & PGO cold chunks).
    MappedPePdataInfo pe_info{};
    QueryMappedPePdataForTarget(target_addr, pe_info);

    size_t read_len = fn_size;
    if (read_len == 0u) {
        if (pe_info.valid && pe_info.has_primary && pe_info.primary_end > pe_info.primary_begin) {
            read_len = static_cast<size_t>(pe_info.primary_end - pe_info.primary_begin);
        } else {
            read_len = 256u;
        }
    }
    if (read_len > 65536u) read_len = 65536u;

    // Zero CRT heap contact: stack buffer up to 4096 B, direct kernel VirtualAlloc RAII guard above 4096 B.
    uint8_t stack_buf[4096]{};
    VirtualAllocScratch dyn_buf;
    uint8_t* bytes = stack_buf;
    if (read_len > sizeof(stack_buf)) {
        if (!dyn_buf.Alloc(read_len)) return false;
        bytes = dyn_buf.ptr;
    }

    if (!SafeReadBytes(target_addr, bytes, read_len)) {
        if (fn_size != 0u) return false;
        const size_t page_rem = 4096u - static_cast<size_t>(target_addr & 4095u);
        if (page_rem < 5u || page_rem >= read_len) return false;
        read_len = page_rem;
        if (!SafeReadBytes(target_addr, bytes, read_len)) return false;
    }

    // Shift past leading Intel CET ENDBR64 (F3 0F 1E FA) / ENDBR32 if present.
    const size_t cet_off = sig_x64::ResolveCetSafePatchOffset(bytes, read_len);
    if (read_len <= cet_off || (read_len - cet_off) < 5u) return false;

    const uintptr_t patch_addr = target_addr + cet_off;
    const uint8_t*  eff_bytes  = bytes + cet_off;
    const size_t    eff_len    = read_len - cet_off;
    const uint32_t  patch_rva  = (pe_info.valid && pe_info.has_primary)
                                     ? static_cast<uint32_t>(pe_info.primary_begin + cet_off)
                                     : 0u;

    uint8_t cold_scratch[2048]{};

    // Check near_len (5B) first; only verify and attempt abs_len (14B) if near-5 verification or install fails.
    size_t near_len = 0u;
    if (sig_x64::VerifySafeProloguePatch(eff_bytes, eff_len, 5u, allow_relocatable, near_len)) {
        if (HasPrologueCallTear(eff_bytes, near_len) ||
            (pe_info.has_primary &&
             ColdChunksHaveInboundBranch(pe_info, patch_rva, near_len, cold_scratch, sizeof(cold_scratch)))) {
            near_len = 0u;
        }
    } else {
        near_len = 0u;
    }

    if (near_len > 0u) {
        if (InstallInlineAutoInternal(name, target_addr, patch_addr, near_len, 0u,
                                      detour_fn, out_orig, out_used_near5, pinned_permanent)) {
            return true;
        }
        RegistryLockGuard lock;
        if (FindOverlappingActiveHookLocked(patch_addr, near_len) != nullptr) {
            return false;
        }
    }

    size_t abs_len = 0u;
    if (sig_x64::VerifySafeProloguePatch(eff_bytes, eff_len, 14u, allow_relocatable, abs_len)) {
        if (HasPrologueCallTear(eff_bytes, abs_len) ||
            (pe_info.has_primary &&
             ColdChunksHaveInboundBranch(pe_info, patch_rva, abs_len, cold_scratch, sizeof(cold_scratch)))) {
            abs_len = 0u;
        }
    } else {
        abs_len = 0u;
    }

    if (abs_len == 0u) {
        return false;
    }

    return InstallInlineAutoInternal(name, target_addr, patch_addr, 0u, abs_len,
                                     detour_fn, out_orig, out_used_near5, pinned_permanent);
}

bool UninstallPatchByTarget(uintptr_t target_addr) {
    if (!target_addr) return false;
    RegistryLockGuard lock;
    for (size_t i = g_hook_count; i > 0; --i) {
        HookRecord& rec = g_hooks[i - 1];
        if (rec.active && (rec.target_addr == target_addr || g_hook_entry_addr[i - 1] == target_addr)) {
            return RestoreRecord(rec);
        }
    }
    return false;
}

void UninstallAllHooks() {
    RegistryLockGuard lock;
    for (size_t i = g_hook_count; i > 0; --i) {
        HookRecord& rec = g_hooks[i - 1];
        if (!rec.active || rec.pinned_permanent) continue;
        RestoreRecord(rec);
    }
}

bool WaitForHooksQuiescent(uint32_t grace_ms) {
    // WARNING: Must NOT be called inside DllMain!
    FlushProcessWriteBuffers();
    const uint32_t bounded_ms = (grace_ms > 5000u) ? 5000u : grace_ms;
    if (bounded_ms > 0u) {
        Sleep(bounded_ms);
        FlushProcessWriteBuffers();
    }
    return true;
}

PatchTransaction::PatchTransaction(bool use_batch)
    : start_index_(0), owner_tid_(GetCurrentThreadId()), use_batch_(use_batch), committed_(false) {
    EnsureOsApisResolved();
    RegistryLockGuard lock;
    start_index_ = g_hook_count;
    if (use_batch) {
        if (g_batch_depth > 0u) {
            ++g_batch_depth;
            use_batch_ = true;
        } else if (g_batch_guard.SuspendOthers(0, 0)) {
            g_batch_depth = 1u;
            g_batch_has_writes = false;
            use_batch_ = true;
        } else {
            use_batch_ = false;
        }
    }
}

PatchTransaction::~PatchTransaction() {
    if (!committed_) {
        Rollback();
    }
    if (use_batch_) {
        EndHookBatch();
    }
}

void PatchTransaction::Rollback() {
    if (committed_) return;
    RegistryLockGuard lock;
    for (size_t i = g_hook_count; i > start_index_; --i) {
        if (g_hook_owner_tid[i - 1] != owner_tid_) continue;
        HookRecord& rec = g_hooks[i - 1];
        if (rec.active) {
            RestoreRecord(rec);
        }
    }
    while (g_hook_count > start_index_ &&
           !g_hooks[g_hook_count - 1].active &&
           g_hook_owner_tid[g_hook_count - 1] == owner_tid_) {
        --g_hook_count;
    }
    committed_ = true;
}

// RAII ShadowVTableHook (clones from orig_vtable - 1 to preserve MSVC RTTI COL).

ShadowVTableHook::~ShadowVTableHook() noexcept {
    Detach(false);
}

bool ShadowVTableHook::Attach(void* obj_instance, size_t slot_count) noexcept {
    if (attached_ || !obj_instance || slot_count == 0u || slot_count > 4096u) return false;
    EnsureOsApisResolved();

    void** orig_vt = nullptr;
    if (!SafeReadBytes(reinterpret_cast<uintptr_t>(obj_instance), &orig_vt, sizeof(orig_vt)) || !orig_vt) {
        return false;
    }

    const size_t total_ptrs  = slot_count + 1u;
    const size_t total_bytes = total_ptrs * sizeof(void*);
    void* mem = VirtualAlloc(nullptr, total_bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) return false;

    auto** shadow_buf = reinterpret_cast<void**>(mem);
    // Clone starting at (orig_vtable - 1) so shadow_buf[0] preserves MSVC RTTICompleteObjectLocator*.
    const uintptr_t src_addr = reinterpret_cast<uintptr_t>(orig_vt - 1);
    if (!SafeReadBytes(src_addr, shadow_buf, total_bytes)) {
        // Fallback if vtable[-1] is unmapped (e.g. /GR- synthetic vtable at page start): copy slots only.
        shadow_buf[0] = nullptr;
        if (!SafeReadBytes(reinterpret_cast<uintptr_t>(orig_vt), shadow_buf + 1, slot_count * sizeof(void*))) {
            VirtualFree(mem, 0, MEM_RELEASE);
            return false;
        }
    }

    void** new_vt = shadow_buf + 1;
    void* prev = nullptr;
    if (!SafeCompareExchangePtr(obj_instance,
                                reinterpret_cast<void*>(new_vt),
                                reinterpret_cast<void*>(orig_vt),
                                prev) ||
        prev != reinterpret_cast<void*>(orig_vt)) {
        VirtualFree(mem, 0, MEM_RELEASE);
        return false;
    }

    instance_     = obj_instance;
    orig_vtable_  = orig_vt;
    shadow_alloc_ = shadow_buf;
    slot_count_   = slot_count;
    attached_     = true;
    return true;
}

bool ShadowVTableHook::HookSlot(size_t slot_index, void* detour_fn, void** out_orig) noexcept {
    if (!attached_ || !shadow_alloc_ || !orig_vtable_ || slot_index >= slot_count_ || !detour_fn) {
        return false;
    }
    void** shadow_vt = shadow_alloc_ + 1;
    if (out_orig) *out_orig = orig_vtable_[slot_index];
    InterlockedExchangePointer(reinterpret_cast<void* volatile*>(&shadow_vt[slot_index]), detour_fn);
    return true;
}

bool ShadowVTableHook::UnhookSlot(size_t slot_index) noexcept {
    if (!attached_ || !shadow_alloc_ || !orig_vtable_ || slot_index >= slot_count_) {
        return false;
    }
    void** shadow_vt = shadow_alloc_ + 1;
    InterlockedExchangePointer(reinterpret_cast<void* volatile*>(&shadow_vt[slot_index]), orig_vtable_[slot_index]);
    return true;
}

void ShadowVTableHook::Detach(bool process_terminating) noexcept {
    if (!attached_) return;
    void** shadow_vt = shadow_alloc_ ? (shadow_alloc_ + 1) : nullptr;
    const bool unsafe_env = process_terminating ||
                            IsProcessShuttingDownSafe() ||
                            IsCurrentThreadHoldingLoaderLockSafe();
    bool restored = false;
    if (!process_terminating && instance_ && orig_vtable_ && shadow_vt) {
        void* prev = nullptr;
        if (SafeCompareExchangePtr(instance_,
                                   reinterpret_cast<void*>(orig_vtable_),
                                   reinterpret_cast<void*>(shadow_vt),
                                   prev)) {
            restored = (prev == reinterpret_cast<void*>(shadow_vt));
        }
    }
    if (restored && shadow_alloc_ && !unsafe_env) {
        WaitForHooksQuiescent(20u);
        VirtualFree(shadow_alloc_, 0, MEM_RELEASE);
    }
    instance_     = nullptr;
    orig_vtable_  = nullptr;
    shadow_alloc_ = nullptr;
    slot_count_   = 0;
    attached_     = false;
}

HookStats GetHookStats() {
    RegistryLockGuard lock;
    HookStats st{};
    for (size_t i = 0; i < g_hook_count; ++i) {
        if (!g_hooks[i].active) continue;
        switch (g_hooks[i].kind) {
            case HookKind::VTableAtomic:
                st.vtable_hooks++;
                break;
            case HookKind::InlineNear5:
                st.inline_near5_hooks++;
                st.total_text_bytes_patched += g_hooks[i].patch_len;
                break;
            case HookKind::InlineAbs14:
                st.inline_abs14_hooks++;
                st.total_text_bytes_patched += g_hooks[i].patch_len;
                break;
            case HookKind::CodeBytes:
                st.code_bytes_patches++;
                st.total_text_bytes_patched += g_hooks[i].patch_len;
                break;
            case HookKind::PtrSlot:
                st.ptr_slot_patches++;
                break;
        }
    }
    st.near_pool_chunks = g_chunk_count;
    bool all_rx = (g_chunk_count > 0);
    for (size_t i = 0; i < g_chunk_count; ++i) {
        if (!g_chunks[i].is_rx) { all_rx = false; break; }
    }
    st.pool_is_wx_sealed = all_rx;
    st.duplicate_rejected = g_conflict_total;
    return st;
}

size_t GetHookConflictCount() {
    RegistryLockGuard lock;
    return g_conflict_stored;
}

bool GetHookConflict(size_t index, HookConflict* out) {
    if (!out) return false;
    RegistryLockGuard lock;
    if (index >= g_conflict_stored) return false;
    *out = g_conflicts[index];
    return true;
}

uint32_t GetNearPoolProtectionForTest() {
    RegistryLockGuard lock;
    if (g_chunk_count == 0 || !g_chunks[0].rx_base) return 0;
    uint32_t first_prot = 0;
    for (size_t i = 0; i < g_chunk_count; ++i) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQuery(g_chunks[i].rx_base, &mbi, sizeof(mbi))) return 0;
        if (i == 0) {
            first_prot = static_cast<uint32_t>(mbi.Protect);
        } else if (static_cast<uint32_t>(mbi.Protect) != first_prot) {
            return static_cast<uint32_t>(mbi.Protect);
        }
    }
    return first_prot;
}

bool ProbeNearPoolWxForAnchor(uintptr_t anchor_addr, bool* out_is_near) {
    EnsureOsApisResolved();
    if (out_is_near) *out_is_near = false;

    eng::mem::WxDualMap map{};
    if (eng::mem::AllocNearWxDualMap(anchor_addr, kChunkSize, map, true) && map.rx_base) {
        const bool is_near = (anchor_addr == 0u)
            ? true
            : FitsRel32(anchor_addr + 5u, reinterpret_cast<uintptr_t>(map.rx_base));
        bool wx_ok = false;
        if (map.wx_dual) {
            MEMORY_BASIC_INFORMATION mbi{};
            wx_ok = VirtualQuery(map.rx_base, &mbi, sizeof(mbi)) != 0 &&
                    mbi.Protect == PAGE_EXECUTE_READ;
        } else {
            DWORD old_p = 0;
            wx_ok = VirtualProtect(map.rx_base, map.size, PAGE_EXECUTE_READ, &old_p) != FALSE;
        }
        eng::mem::FreeWxDualMap(map);
        if (out_is_near) *out_is_near = is_near;
        return wx_ok;
    }

    unsigned char* p = AllocNearRwRegion(anchor_addr, 4096);
    bool is_near = (p != nullptr);
    if (!p) {
        p = reinterpret_cast<unsigned char*>(
            VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (!p) return false;
    }
    DWORD old_p = 0;
    bool wx_ok = VirtualProtect(p, 4096, PAGE_EXECUTE_READ, &old_p) != FALSE;
    VirtualFree(p, 0, MEM_RELEASE);
    if (out_is_near) *out_is_near = is_near;
    return wx_ok;
}

uintptr_t EmitLtcgSafeLeafWrapper(uintptr_t target_detour, uintptr_t anchor_addr) noexcept {
    if (!target_detour) return 0u;
    EnsureOsApisResolved();
    RegistryLockGuard lock;

    const bool in_batch = InHookBatchLocked();
    PoolChunk* chosen = nullptr;
    for (size_t i = 0; i < g_chunk_count; ++i) {
        PoolChunk& c = g_chunks[i];
        if (!c.is_leaf_wrapper || !c.rx_base || !c.rw_base || !c.leaf_rt_funcs) continue;
        if (c.leaf_rt_count >= c.leaf_rt_cap) continue;
        const size_t slot_off = kLeafChunkUnwindResv + static_cast<size_t>(c.leaf_rt_count) * kLeafWrapperStride;
        if (slot_off + kLeafWrapperStride > c.size) continue;
        if (anchor_addr != 0u && !FitsRel32(anchor_addr + 5u, reinterpret_cast<uintptr_t>(c.rx_base + slot_off))) {
            continue;
        }
        if (!EnsureChunkWritable(c, in_batch)) continue;
        chosen = &c;
        break;
    }

    if (!chosen) {
        const bool allow_far = (anchor_addr == 0u);
        chosen = AddDualPoolChunk(anchor_addr, allow_far, in_batch, true);
        if (!chosen || !chosen->rw_base || !chosen->rx_base || !chosen->leaf_rt_funcs) {
            if (!in_batch && chosen) SealNearPoolLocked();
            return 0u;
        }
    }

    const uint32_t slot_idx = chosen->leaf_rt_count;
    const size_t   slot_off = kLeafChunkUnwindResv + static_cast<size_t>(slot_idx) * kLeafWrapperStride;
    if (slot_idx >= chosen->leaf_rt_cap || slot_off + kLeafWrapperStride > chosen->size) {
        if (!in_batch) SealNearPoolLocked();
        return 0u;
    }
    if (anchor_addr != 0u && !FitsRel32(anchor_addr + 5u, reinterpret_cast<uintptr_t>(chosen->rx_base + slot_off))) {
        if (!in_batch) SealNearPoolLocked();
        return 0u;
    }

    unsigned char* p = chosen->rw_base + slot_off;
    unsigned char* const start_rw = p;

    // Entry RSP % 16 == 8.
    // +0x00: ENDBR64 (4B, CET-IBT landing pad for indirect jumps from near relays)
    // +0x04: push rcx..r11 (6*8 = 48B -> RSP % 16 == 8)
    // +0x0E: sub rsp, 0x88 (136B -> RSP % 16 == 0, total frame = 0xB8 = 23*8 bytes)
    // [rsp+0x00..0x1F]: 32B Win64 shadow space; [rsp+0x20..0x7F]: 6*16B XMM0..5 save area.
    static constexpr uint8_t kProlog[] = {
        0xF3u, 0x0Fu, 0x1Eu, 0xFAu,                      // endbr64
        0x51u,                                           // push rcx
        0x52u,                                           // push rdx
        0x41u, 0x50u,                                    // push r8
        0x41u, 0x51u,                                    // push r9
        0x41u, 0x52u,                                    // push r10
        0x41u, 0x53u,                                    // push r11
        0x48u, 0x81u, 0xECu, 0x88u, 0x00u, 0x00u, 0x00u, // sub  rsp, 0x88
        0x0Fu, 0x11u, 0x44u, 0x24u, 0x20u,               // movups [rsp+0x20], xmm0
        0x0Fu, 0x11u, 0x4Cu, 0x24u, 0x30u,               // movups [rsp+0x30], xmm1
        0x0Fu, 0x11u, 0x54u, 0x24u, 0x40u,               // movups [rsp+0x40], xmm2
        0x0Fu, 0x11u, 0x5Cu, 0x24u, 0x50u,               // movups [rsp+0x50], xmm3
        0x0Fu, 0x11u, 0x64u, 0x24u, 0x60u,               // movups [rsp+0x60], xmm4
        0x0Fu, 0x11u, 0x6Cu, 0x24u, 0x70u,               // movups [rsp+0x70], xmm5
        0x48u, 0xB8u                                     // mov  rax, imm64
    };
    memcpy(p, kProlog, sizeof(kProlog));
    p += sizeof(kProlog);

    const uint64_t fn_addr = static_cast<uint64_t>(target_detour);
    memcpy(p, &fn_addr, 8u);
    p += 8u;

    static constexpr uint8_t kEpilog[] = {
        0xFFu, 0xD0u,                                    // call rax (return value in rax)
        0x0Fu, 0x10u, 0x6Cu, 0x24u, 0x70u,               // movups xmm5, [rsp+0x70]
        0x0Fu, 0x10u, 0x64u, 0x24u, 0x60u,               // movups xmm4, [rsp+0x60]
        0x0Fu, 0x10u, 0x5Cu, 0x24u, 0x50u,               // movups xmm3, [rsp+0x50]
        0x0Fu, 0x10u, 0x54u, 0x24u, 0x40u,               // movups xmm2, [rsp+0x40]
        0x0Fu, 0x10u, 0x4Cu, 0x24u, 0x30u,               // movups xmm1, [rsp+0x30]
        0x0Fu, 0x10u, 0x44u, 0x24u, 0x20u,               // movups xmm0, [rsp+0x20]
        0x48u, 0x81u, 0xC4u, 0x88u, 0x00u, 0x00u, 0x00u, // add  rsp, 0x88
        0x41u, 0x5Bu,                                    // pop  r11
        0x41u, 0x5Au,                                    // pop  r10
        0x41u, 0x59u,                                    // pop  r9
        0x41u, 0x58u,                                    // pop  r8
        0x5Au,                                           // pop  rdx
        0x59u,                                           // pop  rcx
        0xC3u                                            // ret
    };
    memcpy(p, kEpilog, sizeof(kEpilog));
    p += sizeof(kEpilog);

    static_assert(sizeof(kProlog) + 8u + sizeof(kEpilog) == kLeafWrapperCodeLen,
                  "Leaf wrapper code length must match UNWIND_INFO RUNTIME_FUNCTION span");
    (void)start_rw;

    RUNTIME_FUNCTION& rf = chosen->leaf_rt_funcs[slot_idx];
    rf.BeginAddress = static_cast<DWORD>(slot_off);
    rf.EndAddress   = static_cast<DWORD>(slot_off + kLeafWrapperCodeLen);
    rf.UnwindData   = 0u; // Shared 20-byte kLeafWrapperUnwindInfo at chunk offset 0
    MemoryBarrier();

    const size_t prev_used = chosen->used;
    chosen->leaf_rt_count = slot_idx + 1u;
    chosen->used          = slot_off + kLeafWrapperStride;
    if (chosen->is_wx_dual) {
        chosen->dirty_icache = true;
    }

    if (!in_batch) {
        if (!SealNearPoolLocked()) {
            chosen->leaf_rt_count = slot_idx;
            chosen->used          = prev_used;
            rf = {};
            return 0u;
        }
        RegisterPendingUnwindTablesLocked();
    }

    return reinterpret_cast<uintptr_t>(chosen->rx_base + slot_off);
}

uintptr_t ResolveIatSlotSafe(uintptr_t module_base,
                             const char* dll_name_ci,
                             const char* func_name) {
    if (!module_base || !dll_name_ci || !func_name) return 0u;
    __try {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(module_base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < static_cast<LONG>(sizeof(IMAGE_DOS_HEADER))) {
            return 0u;
        }
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
            module_base + static_cast<size_t>(dos->e_lfanew));
        if (nt->Signature != IMAGE_NT_SIGNATURE ||
            nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            return 0u;
        }
        const uint32_t img_sz = nt->OptionalHeader.SizeOfImage;
        if (img_sz == 0u || nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_IMPORT) {
            return 0u;
        }
        const auto& imp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (!imp_dir.VirtualAddress || imp_dir.Size < sizeof(IMAGE_IMPORT_DESCRIPTOR) ||
            imp_dir.VirtualAddress >= img_sz || imp_dir.Size > img_sz - imp_dir.VirtualAddress) {
            return 0u;
        }

        const auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(
            module_base + imp_dir.VirtualAddress);
        const size_t max_descs = imp_dir.Size / sizeof(IMAGE_IMPORT_DESCRIPTOR);
        for (size_t d = 0; d < max_descs && desc[d].Name != 0u; ++d) {
            if (desc[d].Name >= img_sz) continue;
            const char* mod_name = reinterpret_cast<const char*>(module_base + desc[d].Name);
            if (_stricmp(mod_name, dll_name_ci) != 0) continue;
            if (!desc[d].OriginalFirstThunk || !desc[d].FirstThunk) continue;
            if (desc[d].OriginalFirstThunk >= img_sz || desc[d].FirstThunk >= img_sz) continue;
            const auto* oft = reinterpret_cast<const IMAGE_THUNK_DATA64*>(
                module_base + desc[d].OriginalFirstThunk);
            const auto* ft  = reinterpret_cast<const IMAGE_THUNK_DATA64*>(
                module_base + desc[d].FirstThunk);
            const size_t max_oft = (img_sz - desc[d].OriginalFirstThunk) / sizeof(IMAGE_THUNK_DATA64);
            const size_t max_ft  = (img_sz - desc[d].FirstThunk) / sizeof(IMAGE_THUNK_DATA64);
            const size_t max_thunks = (max_oft < max_ft) ? max_oft : max_ft;
            for (size_t i = 0; i < max_thunks && oft[i].u1.AddressOfData != 0u; ++i) {
                if (IMAGE_SNAP_BY_ORDINAL64(oft[i].u1.Ordinal)) continue;
                const uint64_t name_rva = oft[i].u1.AddressOfData;
                if (name_rva >= img_sz || img_sz - static_cast<uint32_t>(name_rva) <= sizeof(WORD)) continue;
                const auto* ibn = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(
                    module_base + static_cast<size_t>(name_rva));
                if (strcmp(reinterpret_cast<const char*>(ibn->Name), func_name) == 0) {
                    return reinterpret_cast<uintptr_t>(&ft[i].u1.Function);
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0u;
    }
    return 0u;
}

uintptr_t ResolveDelayIatSlotSafe(uintptr_t module_base,
                                  const char* dll_name_ci,
                                  const char* func_name) {
    if (!module_base || !dll_name_ci || !func_name) return 0u;
    __try {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(module_base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < static_cast<LONG>(sizeof(IMAGE_DOS_HEADER))) {
            return 0u;
        }
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
            module_base + static_cast<size_t>(dos->e_lfanew));
        if (nt->Signature != IMAGE_NT_SIGNATURE ||
            nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            return 0u;
        }
        const uint32_t img_sz = nt->OptionalHeader.SizeOfImage;
        if (img_sz == 0u || nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT) {
            return 0u;
        }
        const auto& dly_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
        if (!dly_dir.VirtualAddress || dly_dir.Size < sizeof(IMAGE_DELAYLOAD_DESCRIPTOR) ||
            dly_dir.VirtualAddress >= img_sz || dly_dir.Size > img_sz - dly_dir.VirtualAddress) {
            return 0u;
        }

        const auto* desc = reinterpret_cast<const IMAGE_DELAYLOAD_DESCRIPTOR*>(
            module_base + dly_dir.VirtualAddress);
        const size_t max_descs = dly_dir.Size / sizeof(IMAGE_DELAYLOAD_DESCRIPTOR);
        for (size_t d = 0; d < max_descs && desc[d].DllNameRVA != 0u; ++d) {
            const bool rva_based = (desc[d].Attributes.AllAttributes & 1u) != 0u;
            const uintptr_t base_off = rva_based ? module_base : 0u;

            if (rva_based && desc[d].DllNameRVA >= img_sz) continue;
            const char* mod_name = reinterpret_cast<const char*>(base_off + desc[d].DllNameRVA);
            if (_stricmp(mod_name, dll_name_ci) != 0) continue;

            if (!desc[d].ImportNameTableRVA || !desc[d].ImportAddressTableRVA) continue;
            if (rva_based && (desc[d].ImportNameTableRVA >= img_sz || desc[d].ImportAddressTableRVA >= img_sz)) {
                continue;
            }
            const auto* int_tab = reinterpret_cast<const IMAGE_THUNK_DATA64*>(base_off + desc[d].ImportNameTableRVA);
            const auto* iat_tab = reinterpret_cast<const IMAGE_THUNK_DATA64*>(base_off + desc[d].ImportAddressTableRVA);
            size_t max_thunks = static_cast<size_t>(-1);
            if (rva_based) {
                const size_t max_int = (img_sz - desc[d].ImportNameTableRVA) / sizeof(IMAGE_THUNK_DATA64);
                const size_t max_iat = (img_sz - desc[d].ImportAddressTableRVA) / sizeof(IMAGE_THUNK_DATA64);
                max_thunks = (max_int < max_iat) ? max_int : max_iat;
            }
            for (size_t i = 0; i < max_thunks && int_tab[i].u1.AddressOfData != 0u; ++i) {
                if (IMAGE_SNAP_BY_ORDINAL64(int_tab[i].u1.Ordinal)) continue;
                const uint64_t addr_data = int_tab[i].u1.AddressOfData;
                if (rva_based && (addr_data >= img_sz || img_sz - static_cast<uint32_t>(addr_data) <= sizeof(WORD))) {
                    continue;
                }
                const auto* ibn = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(
                    base_off + static_cast<size_t>(addr_data));
                if (strcmp(reinterpret_cast<const char*>(ibn->Name), func_name) == 0) {
                    return reinterpret_cast<uintptr_t>(&iat_tab[i].u1.Function);
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0u;
    }
    return 0u;
}

bool InstallIatHook(const char* name,
                    uintptr_t module_base,
                    const char* dll_name_ci,
                    const char* func_name,
                    void* detour_fn,
                    void** out_orig,
                    bool pinned_permanent) {
    const uintptr_t slot = ResolveIatSlotSafe(module_base, dll_name_ci, func_name);
    if (!slot) return false;
    return InstallPtrSlotPatch(name, slot, 0u, detour_fn, out_orig, pinned_permanent);
}

}
