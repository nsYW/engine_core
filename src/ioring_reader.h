#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstddef>
#include <cstdint>

namespace engine_core {

namespace detail {

struct IoRingOpaque;
using HIoRing = IoRingOpaque*;

constexpr uint32_t kIoRingVersion1 = 1u;
constexpr uint32_t kIoRingVersion3 = 300u;

constexpr uint32_t kIoRingCreateRequiredNone = 0u;
constexpr uint32_t kIoRingCreateAdvisoryNone = 0u;
constexpr uint32_t kIoRingSqeFlagsNone       = 0u;

constexpr uint32_t kIoRingRefRaw = 0u;

constexpr HRESULT kHrNtEndOfFile = static_cast<HRESULT>(0xD0000011u);

struct IoRingCreateFlags {
    uint32_t required;
    uint32_t advisory;
};

struct IoRingInfo {
    uint32_t          io_ring_version;
    IoRingCreateFlags flags;
    uint32_t          submission_queue_size;
    uint32_t          completion_queue_size;
};

struct IoRingHandleRef {
    uint32_t kind;
    union {
        HANDLE   handle;
        uint32_t index;
    } handle;
};

struct IoRingBufferRef {
    uint32_t kind;
    union {
        void*    address;
        uint64_t raw;
    } buffer;
};

struct IoRingCqe {
    uintptr_t user_data;
    HRESULT   result_code;
    uintptr_t information;
};

using FnCreateIoRing = HRESULT(WINAPI*)(
    uint32_t ioring_version,
    IoRingCreateFlags flags,
    uint32_t submission_queue_size,
    uint32_t completion_queue_size,
    HIoRing* out_handle);

using FnGetIoRingInfo = HRESULT(WINAPI*)(
    HIoRing io_ring,
    IoRingInfo* info);

using FnBuildIoRingReadFile = HRESULT(WINAPI*)(
    HIoRing io_ring,
    IoRingHandleRef file_ref,
    IoRingBufferRef data_ref,
    uint32_t number_of_bytes_to_read,
    uint64_t file_offset,
    uintptr_t user_data,
    uint32_t sqe_flags);

using FnBuildIoRingCancelRequest = HRESULT(WINAPI*)(
    HIoRing io_ring,
    IoRingHandleRef file,
    uintptr_t op_to_cancel,
    uintptr_t user_data);

using FnSubmitIoRing = HRESULT(WINAPI*)(
    HIoRing io_ring,
    uint32_t wait_operations,
    uint32_t milliseconds,
    uint32_t* submitted_entries);

using FnPopIoRingCompletion = HRESULT(WINAPI*)(
    HIoRing io_ring,
    IoRingCqe* cqe);

using FnCloseIoRing = HRESULT(WINAPI*)(HIoRing io_ring);

struct IoRingApi {
    FnCreateIoRing             create_ring    = nullptr;
    FnGetIoRingInfo            get_info       = nullptr;
    FnBuildIoRingReadFile      build_read     = nullptr;
    FnBuildIoRingCancelRequest build_cancel   = nullptr;
    FnSubmitIoRing             submit_ring    = nullptr;
    FnPopIoRingCompletion      pop_completion = nullptr;
    FnCloseIoRing              close_ring     = nullptr;

    [[nodiscard]] bool Complete() const noexcept {
        return create_ring && get_info && build_read && submit_ring && pop_completion && close_ring;
    }
};

inline bool ResolveIoRingApi(IoRingApi& out) noexcept {
    out = IoRingApi{};
    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    if (!kb) return false;

    out.create_ring    = reinterpret_cast<FnCreateIoRing>(GetProcAddress(kb, "CreateIoRing"));
    out.get_info       = reinterpret_cast<FnGetIoRingInfo>(GetProcAddress(kb, "GetIoRingInfo"));
    out.build_read     = reinterpret_cast<FnBuildIoRingReadFile>(GetProcAddress(kb, "BuildIoRingReadFile"));
    out.build_cancel   = reinterpret_cast<FnBuildIoRingCancelRequest>(GetProcAddress(kb, "BuildIoRingCancelRequest"));
    out.submit_ring    = reinterpret_cast<FnSubmitIoRing>(GetProcAddress(kb, "SubmitIoRing"));
    out.pop_completion = reinterpret_cast<FnPopIoRingCompletion>(GetProcAddress(kb, "PopIoRingCompletion"));
    out.close_ring     = reinterpret_cast<FnCloseIoRing>(GetProcAddress(kb, "CloseIoRing"));
    return out.Complete();
}

} // namespace detail

class IoRingBatchReader {
public:
    struct ReadRequest {
        HANDLE   file_handle = INVALID_HANDLE_VALUE;
        uint64_t offset      = 0u;
        void*    dst         = nullptr;
        uint32_t num_bytes   = 0u;
        uint32_t bytes_read  = 0u;
        bool     ok          = false;
    };

    IoRingBatchReader() noexcept = default;
    ~IoRingBatchReader() noexcept { Shutdown(); }

    IoRingBatchReader(const IoRingBatchReader&) = delete;
    IoRingBatchReader& operator=(const IoRingBatchReader&) = delete;

    IoRingBatchReader(IoRingBatchReader&& other) noexcept
        : api_(other.api_),
          ring_(other.ring_),
          fallback_event_(other.fallback_event_),
          queue_depth_(other.queue_depth_),
          using_ioring_(other.using_ioring_) {
        other.api_            = {};
        other.ring_           = nullptr;
        other.fallback_event_ = nullptr;
        other.queue_depth_    = 0u;
        other.using_ioring_   = false;
    }

    IoRingBatchReader& operator=(IoRingBatchReader&& other) noexcept {
        if (this != &other) {
            Shutdown();
            api_                  = other.api_;
            ring_                 = other.ring_;
            fallback_event_       = other.fallback_event_;
            queue_depth_          = other.queue_depth_;
            using_ioring_         = other.using_ioring_;
            other.api_            = {};
            other.ring_           = nullptr;
            other.fallback_event_ = nullptr;
            other.queue_depth_    = 0u;
            other.using_ioring_   = false;
        }
        return *this;
    }

    bool Init(uint32_t queue_depth = 64u, bool allow_ioring = true) noexcept {
        Shutdown();

        const uint32_t depth = (queue_depth < 2u) ? 64u : queue_depth;
        queue_depth_         = depth;
        using_ioring_        = false;

        if (!allow_ioring) {
            return true;
        }

        if (!detail::ResolveIoRingApi(api_)) {
            api_ = {};
            return true;
        }

        const detail::IoRingCreateFlags flags{
            detail::kIoRingCreateRequiredNone,
            detail::kIoRingCreateAdvisoryNone
        };

        detail::HIoRing h = nullptr;
        HRESULT hr = api_.create_ring(detail::kIoRingVersion3, flags, depth, depth, &h);
        if (FAILED(hr) || !h) {
            h  = nullptr;
            hr = api_.create_ring(detail::kIoRingVersion1, flags, depth, depth, &h);
        }

        if (SUCCEEDED(hr) && h) {
            detail::IoRingInfo info{};
            if (SUCCEEDED(api_.get_info(h, &info))) {
                const uint32_t actual_depth =
                    (info.submission_queue_size < info.completion_queue_size)
                        ? info.submission_queue_size
                        : info.completion_queue_size;
                if (actual_depth >= 2u) {
                    ring_         = h;
                    queue_depth_  = (depth < actual_depth) ? depth : actual_depth;
                    using_ioring_ = true;
                } else {
                    (void)api_.close_ring(h);
                    ring_         = nullptr;
                    using_ioring_ = false;
                }
            } else {
                (void)api_.close_ring(h);
                ring_         = nullptr;
                using_ioring_ = false;
            }
        } else {
            ring_         = nullptr;
            using_ioring_ = false;
        }
        return true;
    }

    void Shutdown() noexcept {
        if (ring_ != nullptr && api_.close_ring != nullptr) {
            (void)api_.close_ring(ring_);
        }
        ring_         = nullptr;
        using_ioring_ = false;
        if (fallback_event_ != nullptr) {
            CloseHandle(fallback_event_);
            fallback_event_ = nullptr;
        }
    }

    [[nodiscard]] bool IsUsingIoRing() const noexcept { return using_ioring_; }

    bool ReadBatch(ReadRequest* reqs, size_t count) noexcept {
        if (count == 0u) return true;
        if (!reqs) return false;

        for (size_t i = 0u; i < count; ++i) {
            reqs[i].bytes_read = 0u;
            reqs[i].ok         = false;
        }

        if (!using_ioring_ || !ring_ || count < 2u) {
            bool all_ok = true;
            for (size_t i = 0u; i < count; ++i) {
                if (!ReadSingleFallback(reqs[i])) {
                    all_ok = false;
                }
            }
            return all_ok;
        }

        const uint32_t max_chunk = (queue_depth_ >= 2u) ? queue_depth_ : 64u;
        size_t         base      = 0u;

        while (base < count) {
            const size_t remaining = count - base;
            if (remaining == 1u) {
                (void)ReadSingleFallback(reqs[base]);
                ++base;
                break;
            }

            const uint32_t chunk = static_cast<uint32_t>(remaining < max_chunk ? remaining : max_chunk);
            uint32_t       queued         = 0u;
            uint32_t       built_end      = 0u;
            bool           build_failed   = false;

            for (uint32_t k = 0u; k < chunk; ++k) {
                ReadRequest& req = reqs[base + k];
                if (req.file_handle == nullptr || req.file_handle == INVALID_HANDLE_VALUE ||
                    (req.num_bytes > 0u && req.dst == nullptr)) {
                    built_end = k + 1u;
                    continue;
                }
                if (req.num_bytes == 0u) {
                    req.ok    = true;
                    built_end = k + 1u;
                    continue;
                }

                detail::IoRingHandleRef href{};
                href.kind          = detail::kIoRingRefRaw;
                href.handle.handle = req.file_handle;

                detail::IoRingBufferRef bref{};
                bref.kind           = detail::kIoRingRefRaw;
                bref.buffer.address = req.dst;

                const HRESULT hr = api_.build_read(
                    ring_,
                    href,
                    bref,
                    req.num_bytes,
                    req.offset,
                    static_cast<uintptr_t>(base + k),
                    detail::kIoRingSqeFlagsNone);
                if (FAILED(hr)) {
                    build_failed = true;
                    break;
                }

                ++queued;
                built_end = k + 1u;
            }

            bool     submit_failed = false;
            uint32_t submitted     = 0u;
            uint32_t drained       = 0u;
            if (queued > 0u) {
                const HRESULT submit_hr = api_.submit_ring(ring_, queued, INFINITE, &submitted);
                if (SUCCEEDED(submit_hr)) {
                    while (drained < submitted) {
                        detail::IoRingCqe cqe{};
                        const HRESULT     pop_hr = api_.pop_completion(ring_, &cqe);
                        if (pop_hr == S_OK) {
                            ++drained;
                            (void)ApplyCqe(reqs, base, base + built_end, cqe);
                        } else if (pop_hr == S_FALSE) {
                            const HRESULT wait_hr = api_.submit_ring(ring_, submitted - drained, INFINITE, nullptr);
                            if (FAILED(wait_hr)) {
                                submit_failed = true;
                                break;
                            }
                        } else {
                            submit_failed = true;
                            break;
                        }
                    }
                    if (submitted < queued) {
                        submit_failed = true;
                    }
                } else {
                    submit_failed = true;
                }
            }

            if (submit_failed) {
                const uint32_t in_flight = (submitted > drained) ? (submitted - drained) : 0u;
                CancelAndDrainBeforeShutdown(reqs, base, base + built_end, in_flight);
                Shutdown();
                for (size_t i = base; i < count; ++i) {
                    if (!reqs[i].ok) {
                        (void)ReadSingleFallback(reqs[i]);
                    }
                }
                break;
            }

            if (build_failed) {
                for (size_t i = base + built_end; i < count; ++i) {
                    (void)ReadSingleFallback(reqs[i]);
                }
                break;
            }

            base += chunk;
        }

        bool all_ok = true;
        for (size_t i = 0u; i < count; ++i) {
            if (!reqs[i].ok) {
                all_ok = false;
                break;
            }
        }
        return all_ok;
    }

private:
    static bool ApplyCqe(ReadRequest* reqs,
                         size_t range_begin,
                         size_t range_end,
                         const detail::IoRingCqe& cqe) noexcept {
        const size_t idx = static_cast<size_t>(cqe.user_data);
        if (idx < range_begin || idx >= range_end) return false;

        if (SUCCEEDED(cqe.result_code) ||
            cqe.result_code == HRESULT_FROM_WIN32(ERROR_HANDLE_EOF) ||
            cqe.result_code == detail::kHrNtEndOfFile) {
            reqs[idx].bytes_read = static_cast<uint32_t>(cqe.information);
            reqs[idx].ok         = true;
        } else {
            reqs[idx].bytes_read = 0u;
            reqs[idx].ok         = false;
        }
        return true;
    }

    void CancelAndDrainBeforeShutdown(ReadRequest* reqs,
                                      size_t range_begin,
                                      size_t range_end,
                                      uint32_t in_flight) noexcept {
        if (!ring_ || !api_.pop_completion || !api_.submit_ring) return;

        constexpr uintptr_t kCancelUserData = ~uintptr_t{0};
        uint32_t remaining = in_flight;

        detail::IoRingCqe cqe{};
        while (api_.pop_completion(ring_, &cqe) == S_OK) {
            if (ApplyCqe(reqs, range_begin, range_end, cqe) && remaining > 0u) {
                --remaining;
            }
        }

        uint32_t cancel_queued = 0u;
        if (remaining > 0u && api_.build_cancel != nullptr) {
            for (size_t i = range_begin; i < range_end; ++i) {
                const ReadRequest& req = reqs[i];
                if (req.ok || req.num_bytes == 0u ||
                    req.file_handle == nullptr || req.file_handle == INVALID_HANDLE_VALUE) {
                    continue;
                }
                detail::IoRingHandleRef href{};
                href.kind          = detail::kIoRingRefRaw;
                href.handle.handle = req.file_handle;
                if (SUCCEEDED(api_.build_cancel(ring_, href, static_cast<uintptr_t>(i), kCancelUserData))) {
                    ++cancel_queued;
                }
            }
        }

        uint32_t cancel_submitted = 0u;
        if (cancel_queued > 0u) {
            (void)api_.submit_ring(ring_, remaining + cancel_queued, 2000u, &cancel_submitted);
        } else if (remaining > 0u) {
            (void)api_.submit_ring(ring_, remaining, 2000u, nullptr);
        }

        uint32_t to_drain = remaining + cancel_submitted;
        for (uint32_t pass = 0u; pass < 2u; ++pass) {
            while (api_.pop_completion(ring_, &cqe) == S_OK) {
                if (cqe.user_data != kCancelUserData) {
                    (void)ApplyCqe(reqs, range_begin, range_end, cqe);
                }
                if (to_drain > 0u) {
                    --to_drain;
                }
            }
            if (to_drain == 0u) break;
            if (FAILED(api_.submit_ring(ring_, to_drain, 2000u, nullptr))) break;
        }
    }

    bool ReadSingleFallback(ReadRequest& req) noexcept {
        req.bytes_read = 0u;
        req.ok         = false;

        if (req.file_handle == nullptr || req.file_handle == INVALID_HANDLE_VALUE ||
            (req.num_bytes > 0u && req.dst == nullptr)) {
            return false;
        }
        if (req.num_bytes == 0u) {
            req.ok = true;
            return true;
        }

        if (fallback_event_ == nullptr) {
            fallback_event_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (fallback_event_ == nullptr) {
                return false;
            }
        } else {
            ResetEvent(fallback_event_);
        }

        OVERLAPPED ov{};
        ov.Offset     = static_cast<DWORD>(req.offset & 0xFFFFFFFFull);
        ov.OffsetHigh = static_cast<DWORD>(req.offset >> 32u);
        ov.hEvent     = fallback_event_;

        DWORD got = 0u;
        BOOL  ok  = ReadFile(req.file_handle, req.dst, req.num_bytes, &got, &ov);
        if (!ok) {
            const DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                if (GetOverlappedResult(req.file_handle, &ov, &got, TRUE)) {
                    ok = TRUE;
                } else if (GetLastError() == ERROR_HANDLE_EOF) {
                    ok = TRUE;
                }
            } else if (err == ERROR_HANDLE_EOF) {
                ok = TRUE;
            }
        }

        if (ok) {
            req.bytes_read = static_cast<uint32_t>(got);
            req.ok         = true;
            return true;
        }
        return false;
    }

    detail::IoRingApi api_{};
    detail::HIoRing   ring_           = nullptr;
    HANDLE            fallback_event_ = nullptr;
    uint32_t          queue_depth_    = 0u;
    bool              using_ioring_   = false;
};

static_assert(alignof(IoRingBatchReader) <= 8u, "IoRingBatchReader alignment must not exceed 8");

} // namespace engine_core
