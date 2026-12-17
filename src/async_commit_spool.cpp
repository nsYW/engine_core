#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "async_commit_spool.h"
#include "fpu_guard.h"
#include "hook_util.h"
#include "os_tune.h"

#include <utility>

namespace eng::save {

namespace {

static_assert(sizeof(SRWLOCK) == sizeof(void*), "SRWLOCK must be pointer-sized");
static_assert(sizeof(CONDITION_VARIABLE) == sizeof(void*), "CONDITION_VARIABLE must be pointer-sized");
static_assert(sizeof(DWORD) == sizeof(uint32_t), "DWORD must be 32-bit");

constexpr DWORD  kWriteChunkBytes = 64u * 1024u * 1024u; // 64 MiB per WriteFile call
constexpr size_t kMaxExitSpools   = 64u;

struct ExitSpoolSlot {
    std::atomic<uintptr_t> ptr{0u};     // 0=empty, 1=removing, >1=AsyncCommitSpool*
    std::atomic<uint32_t>  readers{0u}; // active FlushAllRegisteredSpools readers
};

using FnExitProcess = void(WINAPI*)(UINT);

ExitSpoolSlot               g_exit_spools[kMaxExitSpools]{};
std::atomic<int>            g_exit_barrier_state{0}; // 0=uninit, 1=installing, 2=installed
std::atomic<FnExitProcess>  g_orig_exit_process{nullptr};
std::atomic<bool>           g_exit_flush_entered{false};

void WINAPI DetourExitProcessFlushBarrier(UINT exit_code) {
    if (!g_exit_flush_entered.exchange(true, std::memory_order_acq_rel)) {
        (void)FlushAllRegisteredSpools(15000u);
    }
    const FnExitProcess orig = g_orig_exit_process.load(std::memory_order_acquire);
    if (orig) {
        orig(exit_code);
    } else {
        ::ExitProcess(exit_code);
    }
}

std::atomic<uint64_t> g_commit_temp_seq{0u};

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

uint64_t SafeDeltaUs(uint64_t t1, uint64_t t0) noexcept {
    return (t1 >= t0) ? (t1 - t0) : 0u;
}

bool WriteAllBytes(HANDLE hFile, const uint8_t* data, size_t len, uint64_t& total_written) noexcept {
    size_t offset = 0u;
    while (offset < len) {
        const size_t rem = len - offset;
        const DWORD to_write = (rem > kWriteChunkBytes) ? kWriteChunkBytes : static_cast<DWORD>(rem);
        DWORD written = 0u;
        if (!WriteFile(hFile, data + offset, to_write, &written, nullptr) || written == 0u) {
            return false;
        }
        offset += static_cast<size_t>(written);
        total_written += static_cast<uint64_t>(written);
    }
    return true;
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

std::wstring NormalizeWindowsPath(const std::wstring& raw) {
    if (raw.empty()) return {};
    std::wstring norm = raw;
    for (wchar_t& ch : norm) {
        if (ch == L'/') ch = L'\\';
    }
    const bool has_ext =
        (norm.size() >= 4u && norm[0] == L'\\' && norm[1] == L'\\' &&
         (norm[2] == L'?' || norm[2] == L'.') && norm[3] == L'\\');
    if (has_ext) {
        return norm;
    }

    const bool is_abs = IsAbsoluteWindowsPath(norm);
    if (!is_abs || norm.size() >= 200u) {
        DWORD need = GetFullPathNameW(norm.c_str(), 0u, nullptr, nullptr);
        if (need > 0u) {
            std::wstring full(static_cast<size_t>(need), L'\0');
            DWORD got = GetFullPathNameW(norm.c_str(), need, full.data(), nullptr);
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
    LPCWSTR lpFileName,
    DWORD   dwDesiredAccess,
    DWORD   dwShareMode,
    DWORD   dwCreationDisposition,
    DWORD   dwFlagsAndAttributes) noexcept
{
    static constexpr DWORD kBackoffMs[2] = {5u, 15u};
    constexpr int kMaxAttempts = 3;
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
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

bool AtomicCommitFile(
    const std::wstring&         target_path,
    const std::wstring&         tmp_path,
    const std::vector<uint8_t>* transformed_buf,
    const ShardedSavePayload&   payload,
    uint64_t&                   out_written) noexcept
{
    out_written = 0u;
    HANDLE hFile = CreateFileWithRetry(
        tmp_path.c_str(),
        GENERIC_WRITE,
        0u,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN);
    if (hFile == INVALID_HANDLE_VALUE) {
        return false;
    }

    bool write_ok = true;
    if (transformed_buf != nullptr) {
        if (!transformed_buf->empty()) {
            write_ok = WriteAllBytes(hFile, transformed_buf->data(), transformed_buf->size(), out_written);
        }
    } else {
        write_ok = payload.for_each_chunk([&](const uint8_t* ptr, size_t len) noexcept -> bool {
            return WriteAllBytes(hFile, ptr, len, out_written);
        });
    }

    if (write_ok) {
        if (!FlushFileBuffers(hFile)) {
            write_ok = false;
        }
    }

    if (!CloseHandle(hFile)) {
        write_ok = false;
    }
    hFile = INVALID_HANDLE_VALUE;

    if (!write_ok) {
        DeleteFileWithRetry(tmp_path.c_str());
        out_written = 0u;
        return false;
    }

    if (!AtomicMoveReplace(tmp_path, target_path)) {
        DeleteFileWithRetry(tmp_path.c_str());
        out_written = 0u;
        return false;
    }

    return true;
}

} // namespace

AsyncCommitSpool::AsyncCommitSpool(size_t max_queue_depth) noexcept
    : max_queue_depth_(max_queue_depth > 0u ? max_queue_depth : 1u)
{
    InitializeSRWLock(reinterpret_cast<SRWLOCK*>(&srw_storage_));
    InitializeConditionVariable(reinterpret_cast<CONDITION_VARIABLE*>(&cv_work_storage_));
    InitializeConditionVariable(reinterpret_cast<CONDITION_VARIABLE*>(&cv_space_storage_));
    InitializeConditionVariable(reinterpret_cast<CONDITION_VARIABLE*>(&cv_idle_storage_));
}

AsyncCommitSpool::~AsyncCommitSpool() {
    UnregisterFromProcessExitFlush();
    shutdown(eng::os::IsDllShutdownInProgress());
}

unsigned long __stdcall AsyncCommitSpool::WorkerThreadEntry(void* param) {
    auto* self = static_cast<AsyncCommitSpool*>(param);
    if (self) {
        self->WorkerLoop();
    }
    return 0u;
}

bool AsyncCommitSpool::EnsureWorkerStartedLocked() {
    if (worker_started_) return true;
    if (terminating_.load(std::memory_order_acquire)) return false;

    HMODULE hPin = nullptr;
    GetModuleHandleExA(
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
        reinterpret_cast<LPCSTR>(&WorkerThreadEntry),
        &hPin);

    HANDLE h = CreateThread(nullptr, 0u, &WorkerThreadEntry, this, 0u, nullptr);
    if (!h) {
        return false;
    }
    worker_handle_  = h;
    worker_started_ = true;
    worker_exited_  = false;
    return true;
}

AsyncCommitSpool::CommitOutcome AsyncCommitSpool::ExecuteCommit(const SaveCommitRequest& req) {
    CommitOutcome out{};
    out.raw_bytes = static_cast<uint64_t>(req.payload.total_bytes());

    std::vector<uint8_t> transformed_buf;
    const std::vector<uint8_t>* transformed_ptr = nullptr;
    bool transform_ok = true;

    if (req.transform_fn) {
        const uint64_t t_comp0 = detail::QueryMonotonicMicros();
        try {
            transform_ok = req.transform_fn(req.payload, transformed_buf);
        } catch (...) {
            transform_ok = false;
        }
        out.compress_us = SafeDeltaUs(detail::QueryMonotonicMicros(), t_comp0);
        transformed_ptr = &transformed_buf;
    }

    if (!transform_ok) {
        out.ok = false;
        return out;
    }

    if (req.target_path.empty()) {
        // Memory-only transform / callback bypass (e.g., MP Hotjoin network stream).
        out.written_bytes = transformed_ptr
            ? static_cast<uint64_t>(transformed_ptr->size())
            : out.raw_bytes;
        out.ok = true;
        return out;
    }

    const uint64_t t_disk0 = detail::QueryMonotonicMicros();
    const std::wstring norm_target = NormalizeWindowsPath(req.target_path);
    const uint64_t seq = g_commit_temp_seq.fetch_add(1u, std::memory_order_relaxed) + 1u;
    const DWORD pid = GetCurrentProcessId();
    const std::wstring tmp_path = NormalizeWindowsPath(
        norm_target + L"." + std::to_wstring(pid) + L"." + std::to_wstring(seq) + L".tmp_commit");

    uint64_t written = 0u;
    const bool disk_ok = AtomicCommitFile(norm_target, tmp_path, transformed_ptr, req.payload, written);
    out.disk_commit_us = SafeDeltaUs(detail::QueryMonotonicMicros(), t_disk0);
    out.written_bytes  = written;
    out.ok             = disk_ok;
    return out;
}

void AsyncCommitSpool::WorkerLoop() {
    worker_tid_.store(static_cast<uint32_t>(GetCurrentThreadId()), std::memory_order_release);

    struct WorkerExitGuard {
        AsyncCommitSpool* self;
        ~WorkerExitGuard() noexcept {
            self->worker_tid_.store(0u, std::memory_order_release);
            if (!self->terminating_.load(std::memory_order_acquire)) {
                auto* srw     = reinterpret_cast<SRWLOCK*>(&self->srw_storage_);
                auto* cv_idle = reinterpret_cast<CONDITION_VARIABLE*>(&self->cv_idle_storage_);
                ScopedSrwExclusive lk(srw);
                self->worker_started_ = false;
                self->worker_exited_  = true;
                WakeAllConditionVariable(cv_idle);
            }
        }
    } exit_guard{this};

    eng::os::SteerBackgroundThreadToEfficiencyCores();
    eng::fpu::EnsureDeterministicMxcsr();

    auto* srw      = reinterpret_cast<SRWLOCK*>(&srw_storage_);
    auto* cv_work  = reinterpret_cast<CONDITION_VARIABLE*>(&cv_work_storage_);
    auto* cv_space = reinterpret_cast<CONDITION_VARIABLE*>(&cv_space_storage_);
    auto* cv_idle  = reinterpret_cast<CONDITION_VARIABLE*>(&cv_idle_storage_);

    for (;;) {
        SaveCommitRequest req{};
        {
            ScopedSrwExclusive lk(srw);
            while (queue_.empty() && !stop_worker_ && !terminating_.load(std::memory_order_acquire)) {
                SleepConditionVariableSRW(cv_work, srw, INFINITE, 0u);
            }
            if (queue_.empty()) {
                break;
            }
            req = std::move(queue_.front());
            queue_.pop_front();
            WakeConditionVariable(cv_space);
        }

        eng::fpu::EnsureDeterministicMxcsr();
        const CommitOutcome outcome = ExecuteCommit(req);

        if (req.on_complete) {
            try {
                req.on_complete(outcome.ok, outcome.written_bytes);
            } catch (...) {
            }
        }

        {
            ScopedSrwExclusive lk(srw);
            if (outcome.ok) {
                ++stats_.jobs_completed;
            } else {
                ++stats_.jobs_failed;
            }
            stats_.last_compress_us    = outcome.compress_us;
            stats_.last_disk_commit_us = outcome.disk_commit_us;
            stats_.last_raw_bytes      = outcome.raw_bytes;
            stats_.last_written_bytes  = outcome.written_bytes;

            if (pending_jobs_ > 0u) {
                --pending_jobs_;
            }
            stats_.pending_jobs = pending_jobs_;

            if (pending_jobs_ == 0u) {
                WakeAllConditionVariable(cv_idle);
            }
        }
    }
}

bool AsyncCommitSpool::submit(SaveCommitRequest req) {
    const uint64_t t0 = detail::QueryMonotonicMicros();
    auto* srw      = reinterpret_cast<SRWLOCK*>(&srw_storage_);
    auto* cv_work  = reinterpret_cast<CONDITION_VARIABLE*>(&cv_work_storage_);
    auto* cv_space = reinterpret_cast<CONDITION_VARIABLE*>(&cv_space_storage_);

    const uint32_t cur_tid   = static_cast<uint32_t>(GetCurrentThreadId());
    const bool     on_worker = (cur_tid == worker_tid_.load(std::memory_order_acquire));

    if (req.mode == SaveCommitMode::SyncDirect) {
        if (terminating_.load(std::memory_order_acquire)) {
            if (req.on_complete) {
                try {
                    req.on_complete(false, 0u);
                } catch (...) {
                }
            }
            return false;
        }
        auto* cv_idle = reinterpret_cast<CONDITION_VARIABLE*>(&cv_idle_storage_);
        {
            ScopedSrwExclusive lk(srw);
            if (!accepting_ || terminating_.load(std::memory_order_acquire)) {
                lk.unlock();
                if (req.on_complete) {
                    try {
                        req.on_complete(false, 0u);
                    } catch (...) {
                    }
                }
                return false;
            }
            if (!req.target_path.empty() && !on_worker) {
                while (pending_jobs_ > 0u && accepting_ && !terminating_.load(std::memory_order_acquire)) {
                    SleepConditionVariableSRW(cv_idle, srw, INFINITE, 0u);
                }
                if (!accepting_ || terminating_.load(std::memory_order_acquire)) {
                    lk.unlock();
                    if (req.on_complete) {
                        try {
                            req.on_complete(false, 0u);
                        } catch (...) {
                        }
                    }
                    return false;
                }
            }
            ++active_sync_commits_;
        }

        struct SyncCommitGuard {
            SRWLOCK*            srw;
            CONDITION_VARIABLE* cv_idle;
            uint32_t*           active_sync;
            std::atomic<bool>*  terminating;
            bool                released = false;
            ~SyncCommitGuard() noexcept {
                if (!released && !terminating->load(std::memory_order_acquire)) {
                    ScopedSrwExclusive lk(srw);
                    if (*active_sync > 0u) {
                        --(*active_sync);
                    }
                    if (*active_sync == 0u) {
                        WakeAllConditionVariable(cv_idle);
                    }
                }
            }
        } sync_guard{srw, cv_idle, &active_sync_commits_, &terminating_};

        const CommitOutcome outcome = ExecuteCommit(req);
        if (req.on_complete) {
            try {
                req.on_complete(outcome.ok, outcome.written_bytes);
            } catch (...) {
            }
        }
        if (!terminating_.load(std::memory_order_acquire)) {
            ScopedSrwExclusive lk(srw);
            ++stats_.jobs_submitted;
            if (outcome.ok) {
                ++stats_.jobs_completed;
            } else {
                ++stats_.jobs_failed;
            }
            stats_.last_handoff_us     = 0u;
            stats_.last_compress_us    = outcome.compress_us;
            stats_.last_disk_commit_us = outcome.disk_commit_us;
            stats_.last_raw_bytes      = outcome.raw_bytes;
            stats_.last_written_bytes  = outcome.written_bytes;
            if (active_sync_commits_ > 0u) {
                --active_sync_commits_;
            }
            sync_guard.released = true;
            if (active_sync_commits_ == 0u) {
                WakeAllConditionVariable(cv_idle);
            }
        } else {
            sync_guard.released = true;
        }
        return outcome.ok;
    }

    // AsyncBackground path: bounded FIFO handoff to single ordered background worker.
    ScopedSrwExclusive lk(srw);
    if (on_worker && accepting_ && !terminating_.load(std::memory_order_acquire) &&
        queue_.size() >= max_queue_depth_) {
        ++stats_.jobs_submitted;
        ++stats_.jobs_failed;
        lk.unlock();
        if (req.on_complete) {
            try {
                req.on_complete(false, 0u);
            } catch (...) {
            }
        }
        return false;
    }

    while (accepting_ && !terminating_.load(std::memory_order_acquire) &&
           queue_.size() >= max_queue_depth_) {
        SleepConditionVariableSRW(cv_space, srw, INFINITE, 0u);
    }

    if (!accepting_ || terminating_.load(std::memory_order_acquire)) {
        lk.unlock();
        if (req.on_complete) {
            try {
                req.on_complete(false, 0u);
            } catch (...) {
            }
        }
        return false;
    }

    if (!EnsureWorkerStartedLocked()) {
        ++stats_.jobs_submitted;
        ++stats_.jobs_failed;
        lk.unlock();
        if (req.on_complete) {
            try {
                req.on_complete(false, 0u);
            } catch (...) {
            }
        }
        return false;
    }

    queue_.push_back(std::move(req));
    ++stats_.jobs_submitted;
    ++pending_jobs_;
    stats_.pending_jobs    = pending_jobs_;
    stats_.last_handoff_us = SafeDeltaUs(detail::QueryMonotonicMicros(), t0);

    WakeConditionVariable(cv_work);
    return true;
}

void AsyncCommitSpool::barrier_flush() {
    (void)barrier_flush_timeout(INFINITE);
}

bool AsyncCommitSpool::barrier_flush_timeout(uint32_t timeout_ms) noexcept {
    if (terminating_.load(std::memory_order_acquire)) return false;
    if (static_cast<uint32_t>(GetCurrentThreadId()) == worker_tid_.load(std::memory_order_acquire)) {
        return true;
    }

    auto* srw     = reinterpret_cast<SRWLOCK*>(&srw_storage_);
    auto* cv_idle = reinterpret_cast<CONDITION_VARIABLE*>(&cv_idle_storage_);

    ScopedSrwExclusive lk(srw);
    if (pending_jobs_ == 0u && active_sync_commits_ == 0u) {
        return true;
    }
    if (timeout_ms == INFINITE) {
        while ((pending_jobs_ > 0u || active_sync_commits_ > 0u) &&
               !terminating_.load(std::memory_order_acquire)) {
            SleepConditionVariableSRW(cv_idle, srw, INFINITE, 0u);
        }
        return (pending_jobs_ == 0u && active_sync_commits_ == 0u);
    }

    const uint64_t deadline = GetTickCount64() + static_cast<uint64_t>(timeout_ms);
    while ((pending_jobs_ > 0u || active_sync_commits_ > 0u) &&
           !terminating_.load(std::memory_order_acquire)) {
        const uint64_t now = GetTickCount64();
        if (now >= deadline) {
            return false;
        }
        const uint64_t rem = deadline - now;
        const DWORD wait_ms = (rem > 0xFFFFFFFEULL) ? 0xFFFFFFFEu : static_cast<DWORD>(rem);
        if (!SleepConditionVariableSRW(cv_idle, srw, wait_ms, 0u)) {
            if (GetLastError() == ERROR_TIMEOUT) {
                return (pending_jobs_ == 0u && active_sync_commits_ == 0u);
            }
        }
    }
    return (pending_jobs_ == 0u && active_sync_commits_ == 0u);
}

bool AsyncCommitSpool::RegisterForProcessExitFlush() noexcept {
    const uintptr_t self = reinterpret_cast<uintptr_t>(this);
    for (size_t i = 0u; i < kMaxExitSpools; ++i) {
        if (g_exit_spools[i].ptr.load(std::memory_order_acquire) == self) {
            return true;
        }
    }

    size_t claimed = kMaxExitSpools;
    for (size_t i = 0u; i < kMaxExitSpools; ++i) {
        uintptr_t expected = 0u;
        if (g_exit_spools[i].ptr.compare_exchange_strong(
                expected, self, std::memory_order_seq_cst, std::memory_order_relaxed)) {
            claimed = i;
            break;
        }
        if (expected == self) {
            return true;
        }
    }
    if (claimed == kMaxExitSpools) {
        return false;
    }

    // Deduplicate if a concurrent call registered the same spool in an earlier slot.
    for (size_t i = 0u; i < claimed; ++i) {
        if (g_exit_spools[i].ptr.load(std::memory_order_seq_cst) == self) {
            uintptr_t expected = self;
            if (g_exit_spools[claimed].ptr.compare_exchange_strong(
                    expected, 1u, std::memory_order_seq_cst, std::memory_order_relaxed)) {
                uint32_t spins = 0u;
                while (g_exit_spools[claimed].readers.load(std::memory_order_acquire) != 0u) {
                    if (spins < 64u) {
                        YieldProcessor();
                        ++spins;
                    } else {
                        SwitchToThread();
                    }
                }
                g_exit_spools[claimed].ptr.store(0u, std::memory_order_release);
            }
            return true;
        }
    }
    return true;
}

void AsyncCommitSpool::UnregisterFromProcessExitFlush() noexcept {
    const uintptr_t self = reinterpret_cast<uintptr_t>(this);
    const bool dll_shutdown = eng::os::IsDllShutdownInProgress();
    for (size_t i = 0u; i < kMaxExitSpools; ++i) {
        uintptr_t expected = self;
        if (g_exit_spools[i].ptr.compare_exchange_strong(
                expected, dll_shutdown ? 0u : 1u,
                std::memory_order_seq_cst, std::memory_order_relaxed)) {
            if (!dll_shutdown) {
                uint32_t spins = 0u;
                while (g_exit_spools[i].readers.load(std::memory_order_acquire) != 0u) {
                    if (spins < 64u) {
                        YieldProcessor();
                        ++spins;
                    } else {
                        SwitchToThread();
                    }
                }
                g_exit_spools[i].ptr.store(0u, std::memory_order_release);
            }
        }
    }
}

bool FlushAllRegisteredSpools(uint32_t timeout_ms) noexcept {
    const bool bounded = (timeout_ms != INFINITE);
    const uint64_t deadline = bounded ? (GetTickCount64() + static_cast<uint64_t>(timeout_ms)) : 0ULL;
    bool all_drained = true;

    for (size_t i = 0u; i < kMaxExitSpools; ++i) {
        g_exit_spools[i].readers.fetch_add(1u, std::memory_order_seq_cst);
        const uintptr_t raw = g_exit_spools[i].ptr.load(std::memory_order_seq_cst);
        if (raw > 1u) {
            uint32_t rem_ms = INFINITE;
            if (bounded) {
                const uint64_t now = GetTickCount64();
                if (now >= deadline) {
                    rem_ms = 0u;
                } else {
                    const uint64_t diff = deadline - now;
                    rem_ms = (diff > 0xFFFFFFFEULL) ? 0xFFFFFFFEu : static_cast<uint32_t>(diff);
                }
            }
            auto* sp = reinterpret_cast<AsyncCommitSpool*>(raw);
            if (!sp->barrier_flush_timeout(rem_ms)) {
                all_drained = false;
            }
        }
        g_exit_spools[i].readers.fetch_sub(1u, std::memory_order_release);
    }
    return all_drained;
}

bool InstallProcessExitFlushBarrier(uintptr_t host_module_base) noexcept {
    const uintptr_t base = host_module_base
        ? host_module_base
        : reinterpret_cast<uintptr_t>(GetModuleHandleA(nullptr));
    if (!base) return false;

    for (;;) {
        int st = g_exit_barrier_state.load(std::memory_order_acquire);
        if (st == 2) return true;
        if (st == 1) {
            YieldProcessor();
            SwitchToThread();
            continue;
        }
        if (g_exit_barrier_state.compare_exchange_strong(st, 1, std::memory_order_acq_rel)) {
            break;
        }
    }

    struct ResetGuard {
        bool committed = false;
        ~ResetGuard() noexcept {
            if (!committed) {
                g_exit_barrier_state.store(0, std::memory_order_release);
            }
        }
    } guard;

    auto try_patch_iat = [](uintptr_t mod_base, const char* dll_name, const char* hook_name) noexcept -> bool {
        if (!mod_base) return false;
        const uintptr_t slot = perf_hook::ResolveIatSlotSafe(mod_base, dll_name, "ExitProcess");
        if (!slot) return false;

        void* pre = nullptr;
        if (!perf_hook::SafeReadBytes(slot, &pre, sizeof(pre)) || !pre) {
            return false;
        }
        if (pre == reinterpret_cast<void*>(&DetourExitProcessFlushBarrier)) {
            return true;
        }

        if (!g_orig_exit_process.load(std::memory_order_acquire)) {
            g_orig_exit_process.store(reinterpret_cast<FnExitProcess>(pre), std::memory_order_release);
        }
        void* iat_orig = pre;
        if (!perf_hook::InstallIatHook(hook_name,
                                       mod_base, dll_name, "ExitProcess",
                                       reinterpret_cast<void*>(&DetourExitProcessFlushBarrier),
                                       &iat_orig, true)) {
            return false;
        }
        if (iat_orig && iat_orig != reinterpret_cast<void*>(&DetourExitProcessFlushBarrier)) {
            FnExitProcess expected = nullptr;
            g_orig_exit_process.compare_exchange_strong(
                expected, reinterpret_cast<FnExitProcess>(iat_orig), std::memory_order_acq_rel);
        }
        return true;
    };

    bool any_patched = false;
    if (try_patch_iat(base, "kernel32.dll", "IAT!ExitProcess(AsyncCommitSpoolBarrier)")) {
        any_patched = true;
    }
    if (try_patch_iat(base, "api-ms-win-core-processthreads-l1-1-0.dll",
                      "IAT!ApiSetExitProcess(AsyncCommitSpoolBarrier)")) {
        any_patched = true;
    }
    if (HMODULE hUcrt = GetModuleHandleW(L"ucrtbase.dll")) {
        const uintptr_t ucrt_base = reinterpret_cast<uintptr_t>(hUcrt);
        if (try_patch_iat(ucrt_base, "api-ms-win-core-processthreads-l1-1-0.dll",
                          "IAT!ucrtbase!ApiSetExitProcess(AsyncCommitSpoolBarrier)")) {
            any_patched = true;
        }
        if (try_patch_iat(ucrt_base, "kernel32.dll",
                          "IAT!ucrtbase!ExitProcess(AsyncCommitSpoolBarrier)")) {
            any_patched = true;
        }
    }
    if (!any_patched) {
        return false;
    }

    guard.committed = true;
    g_exit_barrier_state.store(2, std::memory_order_release);
    return true;
}

void AsyncCommitSpool::shutdown(bool process_terminating) {
    if (process_terminating) {
        terminating_.store(true, std::memory_order_release);
        return;
    }
    if (terminating_.load(std::memory_order_acquire)) return;
    if (static_cast<uint32_t>(GetCurrentThreadId()) == worker_tid_.load(std::memory_order_acquire)) {
        return;
    }

    auto* srw      = reinterpret_cast<SRWLOCK*>(&srw_storage_);
    auto* cv_work  = reinterpret_cast<CONDITION_VARIABLE*>(&cv_work_storage_);
    auto* cv_space = reinterpret_cast<CONDITION_VARIABLE*>(&cv_space_storage_);
    auto* cv_idle  = reinterpret_cast<CONDITION_VARIABLE*>(&cv_idle_storage_);

    HANDLE hWorker = nullptr;
    {
        ScopedSrwExclusive lk(srw);
        accepting_ = false;
        WakeAllConditionVariable(cv_space);
        WakeAllConditionVariable(cv_idle);

        while ((pending_jobs_ > 0u || active_sync_commits_ > 0u) &&
               !terminating_.load(std::memory_order_acquire)) {
            SleepConditionVariableSRW(cv_idle, srw, INFINITE, 0u);
        }

        stop_worker_   = true;
        hWorker        = reinterpret_cast<HANDLE>(worker_handle_);
        worker_handle_ = nullptr;
        WakeAllConditionVariable(cv_work);

        if (hWorker == nullptr) {
            while (!worker_exited_ && !terminating_.load(std::memory_order_acquire)) {
                SleepConditionVariableSRW(cv_idle, srw, INFINITE, 0u);
            }
        }
    }

    if (hWorker != nullptr) {
        WaitForSingleObject(hWorker, INFINITE);
        CloseHandle(hWorker);
    }
}

SaveCommitTelemetry AsyncCommitSpool::telemetry() const noexcept {
    if (terminating_.load(std::memory_order_acquire)) {
        return stats_;
    }
    auto* srw = reinterpret_cast<SRWLOCK*>(&srw_storage_);
    ScopedSrwShared lk(srw);
    return stats_;
}

bool AsyncCommitSpool::is_worker_running() const noexcept {
    if (terminating_.load(std::memory_order_acquire)) {
        return false;
    }
    auto* srw = reinterpret_cast<SRWLOCK*>(&srw_storage_);
    ScopedSrwShared lk(srw);
    return worker_started_;
}

} // namespace eng::save
