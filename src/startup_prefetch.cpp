#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "startup_prefetch.h"
#include "fpu_guard.h"
#include "os_tune.h"
#include "par_pool.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <utility>

namespace eng::io {

namespace {

static_assert(sizeof(SRWLOCK) == sizeof(void*), "SRWLOCK must be pointer-sized");
static_assert(sizeof(CONDITION_VARIABLE) == sizeof(void*), "CONDITION_VARIABLE must be pointer-sized");
static_assert(sizeof(DWORD) == sizeof(uint32_t), "DWORD must be 32-bit");
static_assert(sizeof(wchar_t) == sizeof(uint16_t), "Windows wchar_t must be 16-bit UTF-16");

constexpr size_t   kManifestHeaderWireSize  = 28u; // magic(4) + version(4) + playset_hash(8) + entry_count(4) + fnv1a(8)
constexpr size_t   kManifestHeaderPrefixLen = 20u; // magic(4) + version(4) + playset_hash(8) + entry_count(4)
constexpr size_t   kEntryHeaderWireSize     = 12u; // char_count(4) + file_size(8)
constexpr size_t   kMinEntryWireSize        = kEntryHeaderWireSize + sizeof(uint16_t);
constexpr uint32_t kMaxPathChars            = 32768u;
constexpr uint32_t kHardMaxManifestEntries  = 262144u;

constexpr size_t   kReadChunkBytes          = 256u * 1024u;
constexpr uint64_t kMappedPrefetchMinBytes  = 1024ULL * 1024ULL;
constexpr uint64_t kMapWindowBytes          = 16ULL * 1024ULL * 1024ULL;
constexpr DWORD    kWriteChunkBytes         = 64u * 1024u * 1024u;

constexpr uint64_t kFnv1aOffsetBasis        = 0xCBF29CE484222325ULL;
constexpr uint64_t kFnv1aPrime              = 0x00000100000001B3ULL;

std::atomic<uint64_t> g_manifest_temp_seq{0u};

struct PrefetchMemoryRangeEntry {
    void*  VirtualAddress;
    size_t NumberOfBytes;
};

using PrefetchVirtualMemoryFn = BOOL(WINAPI*)(HANDLE, ULONG_PTR, PrefetchMemoryRangeEntry*, ULONG);

class ScopedSrwExclusive {
public:
    explicit ScopedSrwExclusive(SRWLOCK* lock) noexcept : lock_(lock), locked_(true) {
        AcquireSRWLockExclusive(lock_);
    }
    ~ScopedSrwExclusive() noexcept {
        if (locked_) {
            ReleaseSRWLockExclusive(lock_);
        }
    }

    ScopedSrwExclusive(const ScopedSrwExclusive&) = delete;
    ScopedSrwExclusive& operator=(const ScopedSrwExclusive&) = delete;

    void unlock() noexcept {
        if (locked_) {
            ReleaseSRWLockExclusive(lock_);
            locked_ = false;
        }
    }

    void relock() noexcept {
        if (!locked_) {
            AcquireSRWLockExclusive(lock_);
            locked_ = true;
        }
    }

private:
    SRWLOCK* lock_;
    bool     locked_;
};

class ScopedSrwShared {
public:
    explicit ScopedSrwShared(SRWLOCK* lock) noexcept : lock_(lock), locked_(true) {
        AcquireSRWLockShared(lock_);
    }
    ~ScopedSrwShared() noexcept {
        if (locked_) {
            ReleaseSRWLockShared(lock_);
        }
    }

    ScopedSrwShared(const ScopedSrwShared&) = delete;
    ScopedSrwShared& operator=(const ScopedSrwShared&) = delete;

    void unlock() noexcept {
        if (locked_) {
            ReleaseSRWLockShared(lock_);
            locked_ = false;
        }
    }

private:
    SRWLOCK* lock_;
    bool     locked_;
};

std::atomic<int>        g_qpc_freq_state{0};
int64_t                 g_qpc_freq = 1LL;
std::atomic<int>        g_prefetch_vm_state{0};
PrefetchVirtualMemoryFn g_prefetch_vm_fn = nullptr;
std::atomic<int>        g_alloc_gran_state{0};
DWORD                   g_alloc_granularity = 65536u;

uint64_t QueryMonotonicMicros() noexcept {
    if (g_qpc_freq_state.load(std::memory_order_acquire) != 2) {
        int expected = 0;
        if (g_qpc_freq_state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
            LARGE_INTEGER li{};
            QueryPerformanceFrequency(&li);
            g_qpc_freq = (li.QuadPart > 0) ? li.QuadPart : 1LL;
            g_qpc_freq_state.store(2, std::memory_order_release);
        } else {
            uint32_t spins = 0u;
            while (g_qpc_freq_state.load(std::memory_order_acquire) != 2) {
                if (spins < 64u) {
                    YieldProcessor();
                    ++spins;
                } else {
                    SwitchToThread();
                }
            }
        }
    }
    LARGE_INTEGER now{};
    QueryPerformanceCounter(&now);
    const uint64_t ticks = (now.QuadPart > 0) ? static_cast<uint64_t>(now.QuadPart) : 0u;
    const uint64_t f     = static_cast<uint64_t>(g_qpc_freq);
    const uint64_t sec   = ticks / f;
    const uint64_t rem   = ticks % f;
    return sec * 1000000ULL + (rem * 1000000ULL) / f;
}

uint64_t SafeDeltaUs(uint64_t t1, uint64_t t0) noexcept {
    return (t1 >= t0) ? (t1 - t0) : 0u;
}

bool IsDllShutdownInProgress() noexcept {
    using RtlDllShutdownInProgressFn = BOOLEAN(NTAPI*)(void);
    const HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!hNtdll) {
        return false;
    }
    const auto fn = reinterpret_cast<RtlDllShutdownInProgressFn>(
        GetProcAddress(hNtdll, "RtlDllShutdownInProgress"));
    return fn != nullptr && fn() != 0;
}

PrefetchVirtualMemoryFn ResolvePrefetchVirtualMemory() noexcept {
    if (g_prefetch_vm_state.load(std::memory_order_acquire) != 2) {
        int expected = 0;
        if (g_prefetch_vm_state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
            const HMODULE hK32 = GetModuleHandleW(L"kernel32.dll");
            g_prefetch_vm_fn = hK32
                ? reinterpret_cast<PrefetchVirtualMemoryFn>(GetProcAddress(hK32, "PrefetchVirtualMemory"))
                : nullptr;
            g_prefetch_vm_state.store(2, std::memory_order_release);
        } else {
            uint32_t spins = 0u;
            while (g_prefetch_vm_state.load(std::memory_order_acquire) != 2) {
                if (spins < 64u) {
                    YieldProcessor();
                    ++spins;
                } else {
                    SwitchToThread();
                }
            }
        }
    }
    return g_prefetch_vm_fn;
}

DWORD QueryAllocationGranularity() noexcept {
    if (g_alloc_gran_state.load(std::memory_order_acquire) != 2) {
        int expected = 0;
        if (g_alloc_gran_state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
            SYSTEM_INFO si{};
            GetSystemInfo(&si);
            g_alloc_granularity = (si.dwAllocationGranularity != 0u) ? si.dwAllocationGranularity : 65536u;
            g_alloc_gran_state.store(2, std::memory_order_release);
        } else {
            uint32_t spins = 0u;
            while (g_alloc_gran_state.load(std::memory_order_acquire) != 2) {
                if (spins < 64u) {
                    YieldProcessor();
                    ++spins;
                } else {
                    SwitchToThread();
                }
            }
        }
    }
    return g_alloc_granularity;
}

wchar_t AsciiLowerW(wchar_t ch) noexcept {
    if (ch >= L'A' && ch <= L'Z') {
        return static_cast<wchar_t>(ch + (L'a' - L'A'));
    }
    return ch;
}

bool EqualsAsciiIgnoreCase(std::wstring_view a, std::wstring_view lower_b) noexcept {
    if (a.size() != lower_b.size()) {
        return false;
    }
    for (size_t i = 0u; i < a.size(); ++i) {
        if (AsciiLowerW(a[i]) != lower_b[i]) {
            return false;
        }
    }
    return true;
}

bool EndsWithAsciiIgnoreCase(std::wstring_view str, std::wstring_view lower_suffix) noexcept {
    if (str.size() < lower_suffix.size()) {
        return false;
    }
    const size_t offset = str.size() - lower_suffix.size();
    for (size_t i = 0u; i < lower_suffix.size(); ++i) {
        if (AsciiLowerW(str[offset + i]) != lower_suffix[i]) {
            return false;
        }
    }
    return true;
}

uint64_t Fnv1aUpdate(uint64_t hash, const uint8_t* data, size_t len) noexcept {
    for (size_t i = 0u; i < len; ++i) {
        hash ^= static_cast<uint64_t>(data[i]);
        hash *= kFnv1aPrime;
    }
    return hash;
}

void AppendLe32(std::vector<uint8_t>& out, uint32_t v) {
    uint8_t tmp[4];
    std::memcpy(tmp, &v, sizeof(tmp));
    out.insert(out.end(), tmp, tmp + sizeof(tmp));
}

void AppendLe64(std::vector<uint8_t>& out, uint64_t v) {
    uint8_t tmp[8];
    std::memcpy(tmp, &v, sizeof(tmp));
    out.insert(out.end(), tmp, tmp + sizeof(tmp));
}

uint32_t ReadLe32(const uint8_t* ptr) noexcept {
    uint32_t v = 0u;
    std::memcpy(&v, ptr, sizeof(v));
    return v;
}

uint64_t ReadLe64(const uint8_t* ptr) noexcept {
    uint64_t v = 0u;
    std::memcpy(&v, ptr, sizeof(v));
    return v;
}

bool IsAbsoluteWindowsPath(const std::wstring& p) noexcept {
    if (p.size() >= 3u &&
        ((p[0] >= L'A' && p[0] <= L'Z') || (p[0] >= L'a' && p[0] <= L'z')) &&
        p[1] == L':' && p[2] == L'\\') {
        return true;
    }
    if (p.size() >= 2u && p[0] == L'\\' && p[1] == L'\\') {
        return true;
    }
    return false;
}

std::wstring NormalizeWindowsPathForWin32(const std::wstring& raw) {
    if (raw.empty()) {
        return {};
    }
    std::wstring norm = raw;
    for (wchar_t& ch : norm) {
        if (ch == L'/') {
            ch = L'\\';
        }
    }
    const bool has_ext =
        (norm.size() >= 4u && norm[0] == L'\\' && norm[1] == L'\\' &&
         (norm[2] == L'?' || norm[2] == L'.') && norm[3] == L'\\');
    if (has_ext) {
        return norm;
    }

    const bool is_abs = IsAbsoluteWindowsPath(norm);
    if (!is_abs || norm.size() >= 200u) {
        const DWORD need = GetFullPathNameW(norm.c_str(), 0u, nullptr, nullptr);
        if (need > 0u) {
            std::wstring full(static_cast<size_t>(need), L'\0');
            const DWORD got = GetFullPathNameW(norm.c_str(), need, full.data(), nullptr);
            if (got > 0u && got < need) {
                full.resize(static_cast<size_t>(got));
                if (full.size() >= 4u && full[0] == L'\\' && full[1] == L'\\' &&
                    (full[2] == L'?' || full[2] == L'.') && full[3] == L'\\') {
                    return full;
                }
                if (full.size() >= 2u && full[0] == L'\\' && full[1] == L'\\') {
                    return L"\\\\?\\UNC\\" + full.substr(2u);
                }
                return L"\\\\?\\" + full;
            }
        }
        if (is_abs) {
            if (norm.size() >= 2u && norm[0] == L'\\' && norm[1] == L'\\') {
                return L"\\\\?\\UNC\\" + norm.substr(2u);
            }
            return L"\\\\?\\" + norm;
        }
    }
    return norm;
}

HANDLE CreateFileWithRetry(
    LPCWSTR                  lpFileName,
    DWORD                    dwDesiredAccess,
    DWORD                    dwShareMode,
    DWORD                    dwCreationDisposition,
    DWORD                    dwFlagsAndAttributes,
    const std::atomic<bool>* cancel_flag = nullptr) noexcept
{
    static constexpr DWORD kBackoffMs[2] = {5u, 15u};
    constexpr int kMaxAttempts = 3;
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
        if (cancel_flag && cancel_flag->load(std::memory_order_acquire)) {
            return INVALID_HANDLE_VALUE;
        }
        HANDLE h = CreateFileW(
            lpFileName,
            dwDesiredAccess,
            dwShareMode,
            nullptr,
            dwCreationDisposition,
            dwFlagsAndAttributes,
            nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            return h;
        }
        const DWORD err = GetLastError();
        if (err != ERROR_SHARING_VIOLATION && err != ERROR_ACCESS_DENIED) {
            return INVALID_HANDLE_VALUE;
        }
        if (attempt + 1 < kMaxAttempts) {
            if (cancel_flag && cancel_flag->load(std::memory_order_acquire)) {
                return INVALID_HANDLE_VALUE;
            }
            Sleep(kBackoffMs[attempt]);
        }
    }
    return INVALID_HANDLE_VALUE;
}

bool DeleteFileWithRetry(LPCWSTR lpFileName) noexcept {
    static constexpr DWORD kBackoffMs[2] = {5u, 15u};
    constexpr int kMaxAttempts = 3;
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
        if (DeleteFileW(lpFileName)) {
            return true;
        }
        const DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            return true;
        }
        if (err != ERROR_SHARING_VIOLATION && err != ERROR_ACCESS_DENIED) {
            return false;
        }
        if (attempt + 1 < kMaxAttempts) {
            Sleep(kBackoffMs[attempt]);
        }
    }
    return false;
}

bool AtomicMoveReplace(const std::wstring& tmp_path, const std::wstring& target_path) noexcept {
    static constexpr DWORD kBackoffMs[7] = {5u, 10u, 20u, 40u, 80u, 160u, 320u};
    constexpr int kMaxAttempts = 8;
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
        if (MoveFileExW(tmp_path.c_str(), target_path.c_str(),
                        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            return true;
        }
        const DWORD err = GetLastError();
        if (err != ERROR_SHARING_VIOLATION && err != ERROR_ACCESS_DENIED) {
            return false;
        }
        if (attempt + 1 < kMaxAttempts) {
            Sleep(kBackoffMs[attempt]);
        }
    }
    return false;
}

bool WriteAllBytes(HANDLE hFile, const uint8_t* data, size_t len) noexcept {
    size_t offset = 0u;
    while (offset < len) {
        const size_t rem = len - offset;
        const DWORD to_write = (rem > kWriteChunkBytes) ? kWriteChunkBytes : static_cast<DWORD>(rem);
        DWORD written = 0u;
        if (!WriteFile(hFile, data + offset, to_write, &written, nullptr) || written == 0u) {
            return false;
        }
        offset += static_cast<size_t>(written);
    }
    return true;
}

bool ReadExactBytes(HANDLE hFile, uint8_t* dst, size_t len) noexcept {
    size_t offset = 0u;
    while (offset < len) {
        const size_t rem = len - offset;
        const DWORD to_read = (rem > kWriteChunkBytes) ? kWriteChunkBytes : static_cast<DWORD>(rem);
        DWORD got = 0u;
        if (!ReadFile(hFile, dst + offset, to_read, &got, nullptr) || got == 0u) {
            return false;
        }
        offset += static_cast<size_t>(got);
    }
    return true;
}

uint64_t ReserveBudget(std::atomic<uint64_t>& reserved, uint64_t budget, uint64_t wanted) noexcept {
    uint64_t cur = reserved.load(std::memory_order_relaxed);
    for (;;) {
        if (cur >= budget) {
            return 0u;
        }
        const uint64_t avail = budget - cur;
        const uint64_t grant = (wanted < avail) ? wanted : avail;
        if (reserved.compare_exchange_weak(cur, cur + grant, std::memory_order_relaxed)) {
            return grant;
        }
    }
}

bool TryMappedPrefetch(
    HANDLE                   hFile,
    uint64_t                 to_read,
    const std::atomic<bool>& cancel,
    uint64_t&                out_prefetched) noexcept
{
    out_prefetched = 0u;
    const PrefetchVirtualMemoryFn prefetch_fn = ResolvePrefetchVirtualMemory();
    if (!prefetch_fn) {
        return false;
    }
    const DWORD gran = QueryAllocationGranularity();
    if (gran == 0u || (kMapWindowBytes % static_cast<uint64_t>(gran)) != 0u) {
        return false;
    }

    HANDLE hMap = CreateFileMappingW(hFile, nullptr, PAGE_READONLY, 0u, 0u, nullptr);
    if (!hMap) {
        return false;
    }

    const HANDLE hProc = GetCurrentProcess();
    uint64_t offset = 0u;
    bool all_ok = true;
    while (offset < to_read) {
        if (cancel.load(std::memory_order_acquire)) {
            break;
        }
        const uint64_t rem = to_read - offset;
        const size_t win = static_cast<size_t>((rem > kMapWindowBytes) ? kMapWindowBytes : rem);
        const DWORD off_hi = static_cast<DWORD>(offset >> 32u);
        const DWORD off_lo = static_cast<DWORD>(offset & 0xFFFFFFFFULL);

        void* view = MapViewOfFile(hMap, FILE_MAP_READ, off_hi, off_lo, win);
        if (!view) {
            all_ok = false;
            break;
        }

        PrefetchMemoryRangeEntry entry{view, win};
        const BOOL ok = prefetch_fn(hProc, 1u, &entry, 0u);
        UnmapViewOfFile(view);

        if (!ok) {
            all_ok = false;
            break;
        }
        offset += static_cast<uint64_t>(win);
    }

    CloseHandle(hMap);
    out_prefetched = offset;
    return all_ok;
}

uint64_t StreamSequentialRead(
    HANDLE                   hFile,
    uint64_t                 start_offset,
    uint64_t                 to_read,
    const std::atomic<bool>& cancel,
    std::vector<uint8_t>&    scratch) noexcept
{
    if (to_read == 0u || scratch.empty()) {
        return 0u;
    }
    if (start_offset > 0u) {
        LARGE_INTEGER pos{};
        pos.QuadPart = static_cast<LONGLONG>(start_offset);
        if (!SetFilePointerEx(hFile, pos, nullptr, FILE_BEGIN)) {
            return 0u;
        }
    }

    uint64_t total_read = 0u;
    const uint64_t chunk_cap = static_cast<uint64_t>(scratch.size());
    while (total_read < to_read) {
        if (cancel.load(std::memory_order_acquire)) {
            break;
        }
        const uint64_t rem = to_read - total_read;
        const DWORD want = static_cast<DWORD>((rem > chunk_cap) ? chunk_cap : rem);
        DWORD got = 0u;
        if (!ReadFile(hFile, scratch.data(), want, &got, nullptr) || got == 0u) {
            break;
        }
        total_read += static_cast<uint64_t>(got);
    }
    return total_read;
}

} // namespace

namespace detail {

struct PrefetchRunState {
    std::vector<std::wstring>    paths;
    uint64_t                     files_scheduled = 0u;
    uint64_t                     max_total_bytes = 0u;
    uint64_t                     start_us        = 0u;
    eng::par::DeterministicPool* pool            = nullptr;

    std::atomic<uint64_t>        next_index{0u};
    std::atomic<uint64_t>        bytes_reserved{0u};
    std::atomic<uint64_t>        files_prefetched{0u};
    std::atomic<uint64_t>        files_missing{0u};
    std::atomic<uint64_t>        bytes_prefetched{0u};
    std::atomic<uint64_t>        elapsed_us{0u};
    std::atomic<uint32_t>        active_workers{0u};
    std::atomic<bool>            cancel{false};
    std::atomic<bool>            finished{false};

    void release_worker_ref() noexcept {
        if (active_workers.fetch_sub(1u, std::memory_order_acq_rel) == 1u) {
            const uint64_t end_us = QueryMonotonicMicros();
            elapsed_us.store(SafeDeltaUs(end_us, start_us), std::memory_order_release);
            finished.store(true, std::memory_order_release);
        }
    }
};

} // namespace detail

namespace {

// Prefetches a single file into the OS page cache / RAM.
// Returns false when the worker should stop (cancelled or byte budget exhausted).
bool PrefetchSingleFile(
    detail::PrefetchRunState& state,
    const std::wstring&       raw_path,
    std::vector<uint8_t>&     scratch) noexcept
{
    if (state.cancel.load(std::memory_order_acquire)) {
        return false;
    }
    if (state.bytes_reserved.load(std::memory_order_relaxed) >= state.max_total_bytes) {
        return false;
    }
    if (raw_path.empty()) {
        state.files_missing.fetch_add(1u, std::memory_order_relaxed);
        return true;
    }

    std::wstring norm_path;
    try {
        norm_path = NormalizeWindowsPathForWin32(raw_path);
    } catch (...) {
        state.files_missing.fetch_add(1u, std::memory_order_relaxed);
        return true;
    }

    HANDLE hFile = CreateFileWithRetry(
        norm_path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
        &state.cancel);

    if (hFile == INVALID_HANDLE_VALUE) {
        if (!state.cancel.load(std::memory_order_acquire)) {
            state.files_missing.fetch_add(1u, std::memory_order_relaxed);
        }
        return !state.cancel.load(std::memory_order_acquire);
    }

    LARGE_INTEGER li{};
    if (!GetFileSizeEx(hFile, &li) || li.QuadPart < 0) {
        CloseHandle(hFile);
        state.files_missing.fetch_add(1u, std::memory_order_relaxed);
        return true;
    }

    const uint64_t file_bytes = static_cast<uint64_t>(li.QuadPart);
    if (file_bytes == 0u) {
        CloseHandle(hFile);
        state.files_prefetched.fetch_add(1u, std::memory_order_relaxed);
        return true;
    }

    const uint64_t grant = ReserveBudget(state.bytes_reserved, state.max_total_bytes, file_bytes);
    if (grant == 0u) {
        CloseHandle(hFile);
        return false;
    }

    uint64_t actual_read = 0u;
    if (grant >= kMappedPrefetchMinBytes) {
        uint64_t mapped_bytes = 0u;
        const bool mapped_ok = TryMappedPrefetch(hFile, grant, state.cancel, mapped_bytes);
        actual_read = mapped_bytes;
        if (!mapped_ok && actual_read < grant && !state.cancel.load(std::memory_order_acquire)) {
            actual_read += StreamSequentialRead(hFile, actual_read, grant - actual_read, state.cancel, scratch);
        }
    } else {
        actual_read = StreamSequentialRead(hFile, 0u, grant, state.cancel, scratch);
    }

    CloseHandle(hFile);

    if (actual_read < grant && !state.cancel.load(std::memory_order_acquire)) {
        state.bytes_reserved.fetch_sub(grant - actual_read, std::memory_order_relaxed);
    }

    if (actual_read > 0u) {
        state.bytes_prefetched.fetch_add(actual_read, std::memory_order_relaxed);
        state.files_prefetched.fetch_add(1u, std::memory_order_relaxed);
    }

    return !state.cancel.load(std::memory_order_acquire) &&
           (state.bytes_reserved.load(std::memory_order_relaxed) < state.max_total_bytes);
}

struct WorkerLaunchParam {
    std::shared_ptr<detail::PrefetchRunState> state;
};

unsigned long __stdcall DirectPrefetchWorkerEntry(void* raw_param) {
    std::unique_ptr<WorkerLaunchParam> param(static_cast<WorkerLaunchParam*>(raw_param));
    if (!param || !param->state) {
        return 0u;
    }

    auto state = std::move(param->state);
    struct WorkerGuard {
        std::shared_ptr<detail::PrefetchRunState> st;
        ~WorkerGuard() noexcept {
            if (st) {
                st->release_worker_ref();
            }
        }
    } guard{state};

    eng::os::SteerBackgroundThreadToEfficiencyCores();
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
    eng::fpu::EnsureDeterministicMxcsr();

    std::vector<uint8_t> scratch;
    try {
        scratch.resize(kReadChunkBytes);
    } catch (...) {
        return 0u;
    }

    const uint64_t total = static_cast<uint64_t>(state->paths.size());
    for (;;) {
        if (state->cancel.load(std::memory_order_acquire)) {
            break;
        }
        if (state->bytes_reserved.load(std::memory_order_relaxed) >= state->max_total_bytes) {
            break;
        }
        const uint64_t idx = state->next_index.fetch_add(1u, std::memory_order_relaxed);
        if (idx >= total) {
            break;
        }
        if (!PrefetchSingleFile(*state, state->paths[static_cast<size_t>(idx)], scratch)) {
            break;
        }
    }

    return 0u;
}

struct PoolPrefetchDispatchContext {
    detail::PrefetchRunState*         state       = nullptr;
    size_t                            base_offset = 0u;
    std::vector<std::vector<uint8_t>> slot_scratches;
};

void PoolPrefetchTaskCallback(void* raw_ctx, int32_t index, std::atomic<int32_t>* pool_cancel) {
    auto* ctx = static_cast<PoolPrefetchDispatchContext*>(raw_ctx);
    auto* st  = ctx->state;
    if (st->cancel.load(std::memory_order_acquire) ||
        st->bytes_reserved.load(std::memory_order_relaxed) >= st->max_total_bytes) {
        if (pool_cancel) {
            pool_cancel->store(1, std::memory_order_relaxed);
        }
        return;
    }

    eng::fpu::EnsureDeterministicMxcsr();
    const uint32_t slot = eng::par::DeterministicPool::CurrentWorkerIndex();

    std::vector<uint8_t> fallback_scratch;
    std::vector<uint8_t>* scratch_ptr = nullptr;
    if (slot < ctx->slot_scratches.size()) {
        scratch_ptr = &ctx->slot_scratches[slot];
    } else {
        scratch_ptr = &fallback_scratch;
    }

    if (scratch_ptr->empty()) {
        try {
            scratch_ptr->resize(kReadChunkBytes);
        } catch (...) {
            return;
        }
    }

    const size_t path_idx = ctx->base_offset + static_cast<size_t>(index);
    if (path_idx >= st->paths.size()) {
        return;
    }
    if (!PrefetchSingleFile(*st, st->paths[path_idx], *scratch_ptr)) {
        if (pool_cancel) {
            pool_cancel->store(1, std::memory_order_relaxed);
        }
    }
}

unsigned long __stdcall PoolCoordinatorEntry(void* raw_param) {
    std::unique_ptr<WorkerLaunchParam> param(static_cast<WorkerLaunchParam*>(raw_param));
    if (!param || !param->state) {
        return 0u;
    }

    auto state = std::move(param->state);
    struct WorkerGuard {
        std::shared_ptr<detail::PrefetchRunState> st;
        ~WorkerGuard() noexcept {
            if (st) {
                st->release_worker_ref();
            }
        }
    } guard{state};

    eng::os::SteerBackgroundThreadToEfficiencyCores();
    eng::fpu::EnsureDeterministicMxcsr();

    auto* pool = state->pool;
    const size_t total = state->paths.size();
    if (!pool || total == 0u) {
        return 0u;
    }

    pool->EnsureStarted();
    const uint32_t shard_slots = (std::max)(1u, pool->MaxShardCount());

    PoolPrefetchDispatchContext dispatch_ctx{};
    dispatch_ctx.state = state.get();
    try {
        dispatch_ctx.slot_scratches.resize(shard_slots);
    } catch (...) {
        return 0u;
    }

    const size_t max_batch = static_cast<size_t>((std::numeric_limits<int32_t>::max)());
    size_t offset = 0u;
    while (offset < total) {
        if (state->cancel.load(std::memory_order_acquire) ||
            state->bytes_reserved.load(std::memory_order_relaxed) >= state->max_total_bytes) {
            break;
        }
        const size_t rem = total - offset;
        const int32_t batch_count = static_cast<int32_t>((rem > max_batch) ? max_batch : rem);
        dispatch_ctx.base_offset = offset;

        const eng::par::DispatchResult res =
            pool->DispatchWithThreshold(0, batch_count, 1u, &dispatch_ctx, &PoolPrefetchTaskCallback);

        if (res == eng::par::DispatchResult::Busy) {
            std::vector<uint8_t> inline_scratch;
            try {
                inline_scratch.resize(kReadChunkBytes);
            } catch (...) {
                return 0u;
            }
            for (int32_t i = 0; i < batch_count; ++i) {
                if (!PrefetchSingleFile(*state, state->paths[offset + static_cast<size_t>(i)], inline_scratch)) {
                    return 0u;
                }
            }
        }
        offset += static_cast<size_t>(batch_count);
    }

    return 0u;
}

} // namespace

StartupPrefetchEngine::StartupPrefetchEngine(size_t max_entries) noexcept
    : max_entries_(max_entries)
{
    InitializeSRWLock(reinterpret_cast<SRWLOCK*>(&rec_srw_));
    InitializeSRWLock(reinterpret_cast<SRWLOCK*>(&run_srw_));
    InitializeConditionVariable(reinterpret_cast<CONDITION_VARIABLE*>(&run_cv_));
}

StartupPrefetchEngine::~StartupPrefetchEngine() {
    shutdown(IsDllShutdownInProgress());
}

std::wstring StartupPrefetchEngine::normalize_path(std::wstring_view raw_path) {
    if (raw_path.empty()) {
        return {};
    }
    for (wchar_t ch : raw_path) {
        if (ch == L'\0') {
            return {};
        }
    }

    std::wstring s;
    s.reserve(raw_path.size());
    for (wchar_t ch : raw_path) {
        if (ch == L'\\') {
            s.push_back(L'/');
        } else {
            s.push_back(AsciiLowerW(ch));
        }
    }

    // Strip Win32 extended-length prefixes while preserving UNC double slash.
    if (s.size() >= 8u && s.compare(0u, 8u, L"//?/unc/") == 0) {
        s.replace(0u, 8u, L"//");
    } else if (s.size() >= 4u && s.compare(0u, 4u, L"//?/") == 0) {
        s.erase(0u, 4u);
    }

    const bool is_unc = (s.size() >= 2u && s[0] == L'/' && s[1] == L'/');

    // Collapse consecutive slashes (preserving leading "//" for UNC paths).
    std::wstring collapsed;
    collapsed.reserve(s.size());
    size_t idx = 0u;
    if (is_unc) {
        collapsed.append(L"//");
        idx = 2u;
        while (idx < s.size() && s[idx] == L'/') {
            ++idx;
        }
    }
    bool prev_slash = false;
    for (; idx < s.size(); ++idx) {
        const wchar_t ch = s[idx];
        if (ch == L'/') {
            if (!prev_slash) {
                collapsed.push_back(L'/');
                prev_slash = true;
            }
        } else {
            collapsed.push_back(ch);
            prev_slash = false;
        }
    }
    s.swap(collapsed);

    while (s.size() >= 2u && s[0] == L'.' && s[1] == L'/') {
        s.erase(0u, 2u);
    }

    size_t pos = 0u;
    while ((pos = s.find(L"/./", pos)) != std::wstring::npos) {
        s.erase(pos, 2u);
    }

    while (s.size() >= 2u && s[s.size() - 2u] == L'/' && s[s.size() - 1u] == L'.') {
        s.erase(s.size() - 2u, 2u);
    }

    while (s.size() > 1u && s.back() == L'/') {
        if (is_unc && s.size() == 2u) {
            break;
        }
        if (s.size() == 3u && s[1] == L':' && s[2] == L'/') {
            break;
        }
        s.pop_back();
    }

    if (s.empty() || s == L".") {
        return {};
    }
    return s;
}

bool StartupPrefetchEngine::is_dynamic_path(std::wstring_view path) noexcept {
    if (path.empty()) {
        return true;
    }

    static constexpr std::wstring_view kDynamicSegments[] = {
        L"save games",
        L"savegames",
        L"logs",
        L"cache",
        L"shadercache",
        L"shader_cache",
        L"crashes",
        L"dumps"
    };

    static constexpr std::wstring_view kDynamicExtensions[] = {
        L".tmp",
        L".tmp_commit",
        L".tmp_manifest",
        L".log",
        L".dmp",
        L".bak",
        L".part",
        L".lock"
    };

    size_t pos = 0u;
    std::wstring_view last_segment;
    while (pos < path.size()) {
        while (pos < path.size() && (path[pos] == L'/' || path[pos] == L'\\')) {
            ++pos;
        }
        if (pos >= path.size()) {
            break;
        }
        size_t end = pos;
        while (end < path.size() && path[end] != L'/' && path[end] != L'\\') {
            ++end;
        }
        const std::wstring_view seg = path.substr(pos, end - pos);
        last_segment = seg;
        for (const auto& dyn : kDynamicSegments) {
            if (EqualsAsciiIgnoreCase(seg, dyn)) {
                return true;
            }
        }
        pos = end;
    }

    if (last_segment.empty()) {
        return true;
    }

    for (const auto& ext : kDynamicExtensions) {
        if (EndsWithAsciiIgnoreCase(last_segment, ext)) {
            return true;
        }
    }

    return false;
}

bool StartupPrefetchEngine::record_access(std::wstring_view path, uint64_t file_size) {
    if (!recording_active_.load(std::memory_order_acquire) ||
        terminating_.load(std::memory_order_acquire)) {
        return false;
    }
    if (max_entries_ == 0u || path.empty()) {
        return false;
    }

    std::wstring norm = normalize_path(path);
    if (norm.empty() || norm.size() > kMaxPathChars || is_dynamic_path(norm)) {
        return false;
    }

    auto* srw = reinterpret_cast<SRWLOCK*>(&rec_srw_);
    ScopedSrwExclusive lk(srw);

    if (!recording_active_.load(std::memory_order_acquire) ||
        recorded_.size() >= max_entries_) {
        return false;
    }

    if (seen_paths_.find(norm) != seen_paths_.end()) {
        return false;
    }

    // Reserve vector slot before mutating seen_paths_ so bad_alloc never leaves containers desynced.
    recorded_.reserve(recorded_.size() + 1u);
    auto [it, inserted] = seen_paths_.insert(norm);
    if (!inserted) {
        return false;
    }
    recorded_.push_back(RecordedEntry{std::move(norm), file_size});
    return true;
}

void StartupPrefetchEngine::stop_recording() noexcept {
    recording_active_.store(false, std::memory_order_release);
}

void StartupPrefetchEngine::reset_recording(bool active) {
    if (terminating_.load(std::memory_order_acquire)) {
        return;
    }
    auto* srw = reinterpret_cast<SRWLOCK*>(&rec_srw_);
    ScopedSrwExclusive lk(srw);
    recorded_.clear();
    seen_paths_.clear();
    recording_active_.store(active, std::memory_order_release);
}

bool StartupPrefetchEngine::is_recording() const noexcept {
    return recording_active_.load(std::memory_order_acquire);
}

size_t StartupPrefetchEngine::recorded_count() const noexcept {
    if (terminating_.load(std::memory_order_acquire)) {
        return 0u;
    }
    auto* srw = reinterpret_cast<SRWLOCK*>(&rec_srw_);
    ScopedSrwShared lk(srw);
    return recorded_.size();
}

std::vector<std::wstring> StartupPrefetchEngine::snapshot_recorded_paths() const {
    std::vector<std::wstring> out;
    if (terminating_.load(std::memory_order_acquire)) {
        return out;
    }
    auto* srw = reinterpret_cast<SRWLOCK*>(&rec_srw_);
    ScopedSrwShared lk(srw);
    out.reserve(recorded_.size());
    for (const auto& entry : recorded_) {
        out.push_back(entry.path);
    }
    return out;
}

bool StartupPrefetchEngine::save_manifest(const std::wstring& manifest_path, uint64_t playset_hash) const {
    if (manifest_path.empty() || terminating_.load(std::memory_order_acquire)) {
        return false;
    }

    std::vector<RecordedEntry> snapshot;
    {
        auto* srw = reinterpret_cast<SRWLOCK*>(&rec_srw_);
        ScopedSrwShared lk(srw);
        snapshot = recorded_;
    }

    size_t est_bytes = kManifestHeaderWireSize;
    for (const auto& e : snapshot) {
        const size_t entry_bytes = kEntryHeaderWireSize + e.path.size() * sizeof(uint16_t);
        if (entry_bytes > kMaxManifestFileBytes - est_bytes) {
            break;
        }
        est_bytes += entry_bytes;
    }

    std::vector<uint8_t> wire;
    wire.reserve(est_bytes);
    wire.resize(kManifestHeaderWireSize, 0u);

    uint32_t written_entries = 0u;
    for (const auto& e : snapshot) {
        if (e.path.empty() || e.path.size() > kMaxPathChars) {
            continue;
        }
        const size_t payload_len = e.path.size() * sizeof(uint16_t);
        const size_t entry_bytes = kEntryHeaderWireSize + payload_len;
        if (written_entries >= kHardMaxManifestEntries ||
            entry_bytes > kMaxManifestFileBytes - wire.size()) {
            break;
        }
        AppendLe32(wire, static_cast<uint32_t>(e.path.size()));
        AppendLe64(wire, e.file_size);
        const auto* raw_chars = reinterpret_cast<const uint8_t*>(e.path.data());
        wire.insert(wire.end(), raw_chars, raw_chars + payload_len);
        ++written_entries;
    }

    ManifestHeader hdr{};
    hdr.magic        = kManifestMagic;
    hdr.version      = kManifestVersion;
    hdr.playset_hash = playset_hash;
    hdr.entry_count  = written_entries;

    std::memcpy(wire.data() + 0u,  &hdr.magic,        sizeof(hdr.magic));
    std::memcpy(wire.data() + 4u,  &hdr.version,      sizeof(hdr.version));
    std::memcpy(wire.data() + 8u,  &hdr.playset_hash, sizeof(hdr.playset_hash));
    std::memcpy(wire.data() + 16u, &hdr.entry_count,  sizeof(hdr.entry_count));

    uint64_t checksum = kFnv1aOffsetBasis;
    checksum = Fnv1aUpdate(checksum, wire.data(), kManifestHeaderPrefixLen);
    if (wire.size() > kManifestHeaderWireSize) {
        checksum = Fnv1aUpdate(checksum, wire.data() + kManifestHeaderWireSize, wire.size() - kManifestHeaderWireSize);
    }
    hdr.fnv1a_checksum = checksum;
    std::memcpy(wire.data() + 20u, &hdr.fnv1a_checksum, sizeof(hdr.fnv1a_checksum));

    const std::wstring norm_target = NormalizeWindowsPathForWin32(manifest_path);
    if (norm_target.empty()) {
        return false;
    }

    const uint64_t seq = g_manifest_temp_seq.fetch_add(1u, std::memory_order_relaxed) + 1u;
    const DWORD pid = GetCurrentProcessId();
    const std::wstring tmp_path = NormalizeWindowsPathForWin32(
        norm_target + L"." + std::to_wstring(pid) + L"." + std::to_wstring(seq) + L".tmp_manifest");

    HANDLE hFile = CreateFileWithRetry(
        tmp_path.c_str(),
        GENERIC_WRITE,
        0u,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN);
    if (hFile == INVALID_HANDLE_VALUE) {
        return false;
    }

    bool ok = WriteAllBytes(hFile, wire.data(), wire.size());
    if (ok && !FlushFileBuffers(hFile)) {
        ok = false;
    }
    if (!CloseHandle(hFile)) {
        ok = false;
    }

    if (!ok) {
        DeleteFileWithRetry(tmp_path.c_str());
        return false;
    }

    if (!AtomicMoveReplace(tmp_path, norm_target)) {
        DeleteFileWithRetry(tmp_path.c_str());
        return false;
    }

    return true;
}

bool StartupPrefetchEngine::load_manifest(
    const std::wstring&        manifest_path,
    uint64_t                   expected_playset_hash,
    std::vector<std::wstring>& out_paths)
{
    out_paths.clear();
    if (manifest_path.empty()) {
        return false;
    }

    const std::wstring norm_path = NormalizeWindowsPathForWin32(manifest_path);
    if (norm_path.empty()) {
        return false;
    }

    HANDLE hFile = CreateFileWithRetry(
        norm_path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN);
    if (hFile == INVALID_HANDLE_VALUE) {
        return false;
    }

    LARGE_INTEGER li{};
    const BOOL got_size = GetFileSizeEx(hFile, &li);
    if (!got_size ||
        li.QuadPart < static_cast<LONGLONG>(kManifestHeaderWireSize) ||
        li.QuadPart > static_cast<LONGLONG>(kMaxManifestFileBytes)) {
        CloseHandle(hFile);
        return false;
    }

    const size_t file_size = static_cast<size_t>(li.QuadPart);
    std::vector<uint8_t> raw;
    try {
        raw.resize(file_size);
    } catch (...) {
        CloseHandle(hFile);
        return false;
    }

    const bool read_ok = ReadExactBytes(hFile, raw.data(), file_size);
    CloseHandle(hFile);
    if (!read_ok) {
        return false;
    }

    ManifestHeader hdr{};
    hdr.magic          = ReadLe32(raw.data() + 0u);
    hdr.version        = ReadLe32(raw.data() + 4u);
    hdr.playset_hash   = ReadLe64(raw.data() + 8u);
    hdr.entry_count    = ReadLe32(raw.data() + 16u);
    hdr.fnv1a_checksum = ReadLe64(raw.data() + 20u);

    if (hdr.magic != kManifestMagic ||
        hdr.version != kManifestVersion ||
        hdr.playset_hash != expected_playset_hash) {
        return false;
    }

    const size_t payload_bytes = file_size - kManifestHeaderWireSize;
    if (hdr.entry_count > kHardMaxManifestEntries ||
        static_cast<uint64_t>(hdr.entry_count) * static_cast<uint64_t>(kMinEntryWireSize) >
            static_cast<uint64_t>(payload_bytes)) {
        return false;
    }

    // Verify FNV-1a checksum across header prefix + payload BEFORE reserving out_paths.
    uint64_t computed = kFnv1aOffsetBasis;
    computed = Fnv1aUpdate(computed, raw.data(), kManifestHeaderPrefixLen);
    if (payload_bytes > 0u) {
        computed = Fnv1aUpdate(computed, raw.data() + kManifestHeaderWireSize, payload_bytes);
    }
    if (computed != hdr.fnv1a_checksum) {
        return false;
    }

    std::vector<std::wstring> parsed;
    parsed.reserve(hdr.entry_count);

    size_t cursor = kManifestHeaderWireSize;
    for (uint32_t i = 0u; i < hdr.entry_count; ++i) {
        if (cursor + kEntryHeaderWireSize > file_size) {
            return false;
        }
        const uint32_t char_count = ReadLe32(raw.data() + cursor);
        cursor += kEntryHeaderWireSize;

        if (char_count == 0u || char_count > kMaxPathChars) {
            return false;
        }
        const uint64_t byte_len = static_cast<uint64_t>(char_count) * sizeof(uint16_t);
        if (byte_len > static_cast<uint64_t>(file_size - cursor)) {
            return false;
        }

        std::wstring path(static_cast<size_t>(char_count), L'\0');
        std::memcpy(path.data(), raw.data() + cursor, static_cast<size_t>(byte_len));
        cursor += static_cast<size_t>(byte_len);

        for (wchar_t ch : path) {
            if (ch == L'\0') {
                return false;
            }
        }
        parsed.push_back(std::move(path));
    }

    if (cursor != file_size) {
        return false;
    }

    out_paths = std::move(parsed);
    return true;
}

bool StartupPrefetchEngine::launch_prefetch(
    std::vector<std::wstring>    paths,
    uint32_t                     max_threads,
    uint64_t                     max_total_bytes,
    eng::par::DeterministicPool* pool)
{
    if (terminating_.load(std::memory_order_acquire)) {
        return false;
    }

    auto* srw = reinterpret_cast<SRWLOCK*>(&run_srw_);
    auto* cv  = reinterpret_cast<CONDITION_VARIABLE*>(&run_cv_);

    auto state = std::make_shared<detail::PrefetchRunState>();
    state->files_scheduled = static_cast<uint64_t>(paths.size());
    state->max_total_bytes = max_total_bytes;
    state->start_us        = QueryMonotonicMicros();
    state->pool            = pool;
    state->paths           = std::move(paths);

    {
        ScopedSrwExclusive lk(srw);
        for (;;) {
            while (joining_ && !terminating_.load(std::memory_order_acquire)) {
                SleepConditionVariableSRW(cv, srw, INFINITE, 0u);
            }
            if (terminating_.load(std::memory_order_acquire) || launching_) {
                return false;
            }
            if (current_run_ && !current_run_->finished.load(std::memory_order_acquire)) {
                return false;
            }
            if (!worker_handles_.empty()) {
                joining_ = true;
                std::vector<void*> stale_handles;
                stale_handles.swap(worker_handles_);
                lk.unlock();
                for (void* h : stale_handles) {
                    if (h) {
                        WaitForSingleObject(reinterpret_cast<HANDLE>(h), INFINITE);
                        CloseHandle(reinterpret_cast<HANDLE>(h));
                    }
                }
                lk.relock();
                joining_ = false;
                WakeAllConditionVariable(cv);
                continue;
            }
            break;
        }

        if (state->paths.empty() || max_total_bytes == 0u) {
            state->elapsed_us.store(0u, std::memory_order_release);
            state->finished.store(true, std::memory_order_release);
            current_run_ = std::move(state);
            return true;
        }

        // Hold a sentinel ref (+1) during thread spawn so early-finishing workers cannot
        // finalize elapsed_us before all threads have been launched.
        state->active_workers.store(1u, std::memory_order_release);
        current_run_ = state;
        launching_   = true;
    }

    // Pin our containing module while background prefetch threads are alive.
    HMODULE hPin = nullptr;
    GetModuleHandleExA(
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
        reinterpret_cast<LPCSTR>(&DirectPrefetchWorkerEntry),
        &hPin);

    uint32_t target_threads = (max_threads == 0u) ? 1u : max_threads;
    if (target_threads > kHardMaxPrefetchThreads) {
        target_threads = kHardMaxPrefetchThreads;
    }
    const uint64_t path_cnt = static_cast<uint64_t>(state->paths.size());
    if (static_cast<uint64_t>(target_threads) > path_cnt) {
        target_threads = static_cast<uint32_t>(path_cnt);
    }

    std::vector<void*> handles;
    try {
        if (pool != nullptr) {
            handles.reserve(1u);
            auto param = std::make_unique<WorkerLaunchParam>();
            param->state = state;
            state->active_workers.fetch_add(1u, std::memory_order_acq_rel);
            HANDLE h = CreateThread(nullptr, 0u, &PoolCoordinatorEntry, param.get(), 0u, nullptr);
            if (h) {
                param.release();
                handles.push_back(h);
            } else {
                state->active_workers.fetch_sub(1u, std::memory_order_acq_rel);
            }
        } else {
            handles.reserve(target_threads);
            for (uint32_t i = 0u; i < target_threads; ++i) {
                auto param = std::make_unique<WorkerLaunchParam>();
                param->state = state;
                state->active_workers.fetch_add(1u, std::memory_order_acq_rel);
                HANDLE h = CreateThread(nullptr, 0u, &DirectPrefetchWorkerEntry, param.get(), 0u, nullptr);
                if (h) {
                    param.release();
                    handles.push_back(h);
                } else {
                    state->active_workers.fetch_sub(1u, std::memory_order_acq_rel);
                    break;
                }
            }
        }
    } catch (...) {
        // Proceed with any already-spawned workers (or cleanly tear down below if none).
    }

    {
        ScopedSrwExclusive lk(srw);
        launching_ = false;
        if (handles.empty()) {
            state->release_worker_ref();
            WakeAllConditionVariable(cv);
            return false;
        }
        if (terminating_.load(std::memory_order_acquire)) {
            state->cancel.store(true, std::memory_order_release);
            state->release_worker_ref();
            for (void* h : handles) {
                if (h) {
                    CloseHandle(reinterpret_cast<HANDLE>(h));
                }
            }
            WakeAllConditionVariable(cv);
            return false;
        }
        worker_handles_ = std::move(handles);
        WakeAllConditionVariable(cv);
    }

    state->release_worker_ref();
    return true;
}

void StartupPrefetchEngine::JoinWorkersInternal(bool request_cancel) {
    if (terminating_.load(std::memory_order_acquire)) {
        return;
    }

    auto* srw = reinterpret_cast<SRWLOCK*>(&run_srw_);
    auto* cv  = reinterpret_cast<CONDITION_VARIABLE*>(&run_cv_);

    std::vector<void*> handles;
    {
        ScopedSrwExclusive lk(srw);
        if (request_cancel && current_run_) {
            current_run_->cancel.store(true, std::memory_order_release);
        }
        while ((joining_ || launching_) && !terminating_.load(std::memory_order_acquire)) {
            SleepConditionVariableSRW(cv, srw, INFINITE, 0u);
            if (request_cancel && current_run_) {
                current_run_->cancel.store(true, std::memory_order_release);
            }
        }
        if (terminating_.load(std::memory_order_acquire) || worker_handles_.empty()) {
            return;
        }
        joining_ = true;
        handles.swap(worker_handles_);
    }

    for (void* h : handles) {
        if (h) {
            WaitForSingleObject(reinterpret_cast<HANDLE>(h), INFINITE);
            CloseHandle(reinterpret_cast<HANDLE>(h));
        }
    }

    {
        ScopedSrwExclusive lk(srw);
        joining_ = false;
        WakeAllConditionVariable(cv);
    }
}

void StartupPrefetchEngine::cancel_and_join() {
    JoinWorkersInternal(true);
}

void StartupPrefetchEngine::wait_complete() {
    JoinWorkersInternal(false);
}

void StartupPrefetchEngine::shutdown(bool process_terminating) {
    stop_recording();
    if (process_terminating) {
        terminating_.store(true, std::memory_order_release);
        // Never wait on worker handles or block on locks during DllMain(DLL_PROCESS_DETACH).
        auto* srw = reinterpret_cast<SRWLOCK*>(&run_srw_);
        if (TryAcquireSRWLockShared(srw)) {
            if (current_run_) {
                current_run_->cancel.store(true, std::memory_order_release);
            }
            ReleaseSRWLockShared(srw);
        }
        return;
    }
    cancel_and_join();
    terminating_.store(true, std::memory_order_release);
}

bool StartupPrefetchEngine::is_running() const noexcept {
    if (terminating_.load(std::memory_order_acquire)) {
        return false;
    }
    auto* srw = reinterpret_cast<SRWLOCK*>(&run_srw_);
    ScopedSrwShared lk(srw);
    return current_run_ && !current_run_->finished.load(std::memory_order_acquire);
}

PrefetchStats StartupPrefetchEngine::stats() const noexcept {
    PrefetchStats out{};
    if (terminating_.load(std::memory_order_acquire)) {
        return out;
    }
    std::shared_ptr<detail::PrefetchRunState> run;
    {
        auto* srw = reinterpret_cast<SRWLOCK*>(&run_srw_);
        ScopedSrwShared lk(srw);
        run = current_run_;
    }
    if (!run) {
        return out;
    }
    out.files_scheduled  = run->files_scheduled;
    out.files_prefetched = run->files_prefetched.load(std::memory_order_acquire);
    out.files_missing    = run->files_missing.load(std::memory_order_acquire);
    out.bytes_prefetched = run->bytes_prefetched.load(std::memory_order_acquire);
    if (run->finished.load(std::memory_order_acquire)) {
        out.elapsed_us = run->elapsed_us.load(std::memory_order_acquire);
    } else {
        out.elapsed_us = SafeDeltaUs(QueryMonotonicMicros(), run->start_us);
    }
    return out;
}

} // namespace eng::io
