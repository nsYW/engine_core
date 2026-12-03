#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "async_log.h"
#include "os_tune.h"
#include <atomic>
#include <cstring>
#include <new>

namespace eu4_log {

namespace {

constexpr uint32_t kMaxProducers  = 256u;
constexpr uint32_t kRingSize      = 65536u;
constexpr uint32_t kRingMask      = kRingSize - 1u;
constexpr uint32_t kMaxLineBytes  = 2048u;

struct Channel {
    char   path[512]   = {};
    HANDLE handle      = INVALID_HANDLE_VALUE;
    bool   used        = false;
    bool   opened_once = false;
};

struct alignas(128) ProducerRing {
    alignas(128) std::atomic<uint32_t> write_pos{0};
    alignas(128) std::atomic<uint32_t> read_pos{0};
    alignas(128) std::atomic<uint32_t> owner_tid{0};
    alignas(128) uint8_t buf[kRingSize] = {};
};

struct alignas(128) GlobalLogState {
    std::atomic<bool>     initialized{false};
    std::atomic<bool>     thread_started{false};
    std::atomic<bool>     stop_flag{false};
    std::atomic<bool>     terminating{false};
    std::atomic<uint32_t> num_producers{0};
    std::atomic<uint32_t> num_channels{0};

    std::atomic<uint64_t> enqueued_lines{0};
    std::atomic<uint64_t> flushed_lines{0};
    std::atomic<uint64_t> dropped_lines{0};
    std::atomic<uint64_t> sync_fallbacks{0};

    SRWLOCK  channel_lock = SRWLOCK_INIT;
    SRWLOCK  drain_lock   = SRWLOCK_INIT;
    SRWLOCK  recycle_lock = SRWLOCK_INIT;
    HANDLE   wake_event   = nullptr;
    HANDLE   drain_thread = nullptr;
    Channel  channels[kMaxChannels]{};
};

GlobalLogState g_log{};
std::atomic<ProducerRing*> g_rings[kMaxProducers]{};

thread_local uint32_t t_ring_idx = 0xFFFFFFFFu;

// Caller MUST hold drain_lock (or terminating == true).
HANDLE EnsureChannelHandle(uint32_t ch_id) {
    if (ch_id >= kMaxChannels) return INVALID_HANDLE_VALUE;
    Channel& ch = g_log.channels[ch_id];
    if (ch.handle != INVALID_HANDLE_VALUE) return ch.handle;
    if (!ch.used || !ch.path[0]) return INVALID_HANDLE_VALUE;
    // Truncate cleanly at most ONCE per process launch; any subsequent re-open appends so logs are never wiped.
    if (!ch.opened_once) {
        ch.handle = CreateFileA(ch.path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (ch.handle != INVALID_HANDLE_VALUE) {
            ch.opened_once = true;
        }
    } else {
        ch.handle = CreateFileA(ch.path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    }
    return ch.handle;
}

void WriteRawDirect(uint32_t ch_id, const char* data, uint32_t len) {
    if (ch_id >= kMaxChannels || !data || len == 0) return;
    HANDLE h = EnsureChannelHandle(ch_id);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(h, data, len, &written, nullptr);
}

bool IsThreadDead(uint32_t tid) {
    if (tid == 0u) return true;
    HANDLE h = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid);
    if (!h) {
        return GetLastError() == ERROR_INVALID_PARAMETER;
    }
    DWORD code = 0;
    BOOL ok = GetExitCodeThread(h, &code);
    CloseHandle(h);
    return ok && (code != STILL_ACTIVE);
}

ProducerRing* AcquireThreadRing() {
    uint32_t idx = t_ring_idx;
    if (idx < kMaxProducers) {
        ProducerRing* cached = g_rings[idx].load(std::memory_order_acquire);
        if (cached && cached->owner_tid.load(std::memory_order_relaxed) == GetCurrentThreadId()) {
            return cached;
        }
        t_ring_idx = 0xFFFFFFFFu;
    }

    const DWORD tid = GetCurrentThreadId();
    uint32_t cur_n = g_log.num_producers.load(std::memory_order_acquire);
    if (cur_n < kMaxProducers) {
        uint32_t slot = g_log.num_producers.fetch_add(1, std::memory_order_acq_rel);
        if (slot < kMaxProducers) {
            void* mem = VirtualAlloc(nullptr, sizeof(ProducerRing), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (!mem) {
                return nullptr;
            }
            auto* ring = new (mem) ProducerRing{};
            ring->owner_tid.store(tid, std::memory_order_relaxed);
            g_rings[slot].store(ring, std::memory_order_release);
            t_ring_idx = slot;
            return ring;
        }
        g_log.num_producers.store(kMaxProducers, std::memory_order_release);
    }

    if (!g_log.terminating.load(std::memory_order_acquire) && TryAcquireSRWLockExclusive(&g_log.recycle_lock)) {
        for (uint32_t p = 0; p < kMaxProducers; ++p) {
            ProducerRing* r = g_rings[p].load(std::memory_order_acquire);
            if (!r) continue;
            const uint32_t otid = r->owner_tid.load(std::memory_order_acquire);
            if (r->read_pos.load(std::memory_order_acquire) == r->write_pos.load(std::memory_order_acquire) &&
                (otid == tid || IsThreadDead(otid))) {
                r->owner_tid.store(tid, std::memory_order_release);
                t_ring_idx = p;
                ReleaseSRWLockExclusive(&g_log.recycle_lock);
                return r;
            }
        }
        ReleaseSRWLockExclusive(&g_log.recycle_lock);
    }
    return nullptr;
}

// Must be called with drain_lock held (or during process termination).
void DrainAllRingsLocked() {
    constexpr uint32_t kBatchCap = 8192u;
    char     batch_buf[kBatchCap];
    uint32_t batch_ch  = kInvalidChannel;
    uint32_t batch_len = 0u;

    auto flush_batch = [&]() {
        if (batch_len > 0 && batch_ch < kMaxChannels) {
            WriteRawDirect(batch_ch, batch_buf, batch_len);
            batch_len = 0u;
        }
    };

    uint32_t n_prod = g_log.num_producers.load(std::memory_order_acquire);
    if (n_prod > kMaxProducers) n_prod = kMaxProducers;

    uint64_t drained = 0;
    for (uint32_t p = 0; p < n_prod; ++p) {
        ProducerRing* rp = g_rings[p].load(std::memory_order_acquire);
        if (!rp) continue;
        ProducerRing& r = *rp;
        uint32_t rd = r.read_pos.load(std::memory_order_relaxed);
        uint32_t wr = r.write_pos.load(std::memory_order_acquire);

        while (rd != wr) {
            uint32_t off = rd & kRingMask;
            if (kRingSize - off < 4u) {
                rd += (kRingSize - off);
                continue;
            }
            uint32_t hdr = 0;
            memcpy(&hdr, r.buf + off, 4u);
            if (hdr == 0xFFFFFFFFu) {
                rd += (kRingSize - off);
                continue;
            }
            uint32_t ch_id = hdr >> 24;
            uint32_t plen  = hdr & 0x00FFFFFFu;
            uint32_t rec_sz = (4u + plen + 3u) & ~3u;

            if (plen == 0 || rec_sz > kRingSize || static_cast<uint32_t>(wr - rd) < rec_sz) {
                rd = wr;
                break;
            }
            if (ch_id < kMaxChannels && off + 4u + plen <= kRingSize) {
                const char* payload = reinterpret_cast<const char*>(r.buf + off + 4u);
                if (plen >= kBatchCap) {
                    flush_batch();
                    WriteRawDirect(ch_id, payload, plen);
                } else {
                    if (batch_ch != ch_id || batch_len + plen > kBatchCap) {
                        flush_batch();
                        batch_ch = ch_id;
                    }
                    memcpy(batch_buf + batch_len, payload, plen);
                    batch_len += plen;
                }
                ++drained;
            }
            rd += rec_sz;
        }
        r.read_pos.store(rd, std::memory_order_release);
    }

    flush_batch();
    if (drained > 0) {
        g_log.flushed_lines.fetch_add(drained, std::memory_order_relaxed);
    }
}

DWORD WINAPI DrainThreadProc(LPVOID) {
    eu4_ostune::SteerBackgroundThreadToEfficiencyCores();
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);

    while (!g_log.stop_flag.load(std::memory_order_acquire)) {
        if (g_log.wake_event) {
            WaitForSingleObject(g_log.wake_event, 40);
        } else {
            Sleep(40);
        }
        AcquireSRWLockExclusive(&g_log.drain_lock);
        DrainAllRingsLocked();
        ReleaseSRWLockExclusive(&g_log.drain_lock);
    }
    AcquireSRWLockExclusive(&g_log.drain_lock);
    DrainAllRingsLocked();
    uint32_t n_ch = g_log.num_channels.load(std::memory_order_acquire);
    for (uint32_t i = 0; i < n_ch && i < kMaxChannels; ++i) {
        if (g_log.channels[i].handle != INVALID_HANDLE_VALUE) {
            FlushFileBuffers(g_log.channels[i].handle);
            CloseHandle(g_log.channels[i].handle);
            g_log.channels[i].handle = INVALID_HANDLE_VALUE;
        }
    }
    ReleaseSRWLockExclusive(&g_log.drain_lock);
    return 0;
}

}

void InitAsyncLogger() {
    bool expected = false;
    if (!g_log.initialized.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        return;
    }
    g_log.stop_flag.store(false, std::memory_order_release);
    g_log.wake_event = CreateEventW(nullptr, FALSE, FALSE, nullptr);
}

void StartBackgroundDrainThread() {
    if (!g_log.initialized.load(std::memory_order_acquire)) {
        InitAsyncLogger();
    }
    bool expected = false;
    if (!g_log.thread_started.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        return;
    }
    // Pin our DLL in memory so a rogue FreeLibrary can never unmap the background drain thread.
    HMODULE hPin = nullptr;
    GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                       reinterpret_cast<LPCSTR>(&DrainThreadProc), &hPin);
    HANDLE h = CreateThread(nullptr, 0, &DrainThreadProc, nullptr, 0, nullptr);
    if (h) {
        g_log.drain_thread = h;
    } else {
        g_log.thread_started.store(false, std::memory_order_release);
    }
}

uint32_t RegisterChannel(const char* path) {
    if (!path || !path[0]) return kInvalidChannel;
    if (!g_log.initialized.load(std::memory_order_acquire)) {
        InitAsyncLogger();
    }

    uint32_t cur = g_log.num_channels.load(std::memory_order_acquire);
    for (uint32_t i = 0; i < cur && i < kMaxChannels; ++i) {
        if (g_log.channels[i].used && _stricmp(g_log.channels[i].path, path) == 0) {
            return i;
        }
    }

    AcquireSRWLockExclusive(&g_log.channel_lock);
    cur = g_log.num_channels.load(std::memory_order_relaxed);
    for (uint32_t i = 0; i < cur && i < kMaxChannels; ++i) {
        if (g_log.channels[i].used && _stricmp(g_log.channels[i].path, path) == 0) {
            ReleaseSRWLockExclusive(&g_log.channel_lock);
            return i;
        }
    }
    if (cur >= kMaxChannels) {
        ReleaseSRWLockExclusive(&g_log.channel_lock);
        return kInvalidChannel;
    }
    strncpy_s(g_log.channels[cur].path, path, _TRUNCATE);
    g_log.channels[cur].handle = INVALID_HANDLE_VALUE;
    g_log.channels[cur].used   = true;
    g_log.num_channels.store(cur + 1, std::memory_order_release);
    ReleaseSRWLockExclusive(&g_log.channel_lock);
    return cur;
}

void AppendLine(uint32_t channel_id, const char* line) {
    if (channel_id >= kMaxChannels || !line) return;
    if (!g_log.initialized.load(std::memory_order_acquire)) {
        InitAsyncLogger();
    }

    size_t slen = strlen(line);
    if (slen > kMaxLineBytes - 2u) slen = kMaxLineBytes - 2u;
    uint32_t plen   = static_cast<uint32_t>(slen + 2u);
    uint32_t rec_sz = (4u + plen + 3u) & ~3u;

    ProducerRing* r = AcquireThreadRing();
    if (r) {
        uint32_t wr = r->write_pos.load(std::memory_order_relaxed);
        uint32_t rd = r->read_pos.load(std::memory_order_acquire);
        uint32_t used = wr - rd;
        uint32_t off  = wr & kRingMask;
        uint32_t tail_rem = kRingSize - off;

        uint32_t need = rec_sz;
        bool need_wrap = (tail_rem < rec_sz);
        if (need_wrap) {
            need += tail_rem;
        }

        if (used + need <= kRingSize) {
            if (need_wrap) {
                if (tail_rem >= 4u) {
                    uint32_t sentinel = 0xFFFFFFFFu;
                    memcpy(r->buf + off, &sentinel, 4u);
                }
                wr += tail_rem;
                off = 0;
            }
            uint32_t hdr = (channel_id << 24) | (plen & 0x00FFFFFFu);
            memcpy(r->buf + off, &hdr, 4u);
            if (slen > 0) memcpy(r->buf + off + 4u, line, slen);
            r->buf[off + 4u + slen]     = '\r';
            r->buf[off + 4u + slen + 1] = '\n';

            r->write_pos.store(wr + rec_sz, std::memory_order_release);
            g_log.enqueued_lines.fetch_add(1, std::memory_order_relaxed);

            if (g_log.thread_started.load(std::memory_order_relaxed)) {
                if (g_log.wake_event && (used == 0 || (used + need) >= (kRingSize >> 2))) {
                    SetEvent(g_log.wake_event);
                }
            } else if ((used + need) >= (kRingSize >> 1)) {
                FlushAll();
            }
            return;
        }
    }

    g_log.sync_fallbacks.fetch_add(1, std::memory_order_relaxed);
    char tmp[kMaxLineBytes];
    if (slen > 0) memcpy(tmp, line, slen);
    tmp[slen]     = '\r';
    tmp[slen + 1] = '\n';
    if (g_log.terminating.load(std::memory_order_acquire)) {
        WriteRawDirect(channel_id, tmp, plen);
    } else {
        AcquireSRWLockExclusive(&g_log.drain_lock);
        DrainAllRingsLocked();
        WriteRawDirect(channel_id, tmp, plen);
        ReleaseSRWLockExclusive(&g_log.drain_lock);
    }
    g_log.enqueued_lines.fetch_add(1, std::memory_order_relaxed);
    g_log.flushed_lines.fetch_add(1, std::memory_order_relaxed);
}

void AppendLinePath(const char* path, const char* line) {
    uint32_t ch = RegisterChannel(path);
    if (ch != kInvalidChannel) {
        AppendLine(ch, line);
    }
}

void FlushAll() {
    if (!g_log.initialized.load(std::memory_order_acquire)) return;
    if (g_log.terminating.load(std::memory_order_acquire)) {
        DrainAllRingsLocked();
        return;
    }
    AcquireSRWLockExclusive(&g_log.drain_lock);
    DrainAllRingsLocked();
    ReleaseSRWLockExclusive(&g_log.drain_lock);
}

void NotifyProcessTerminating() {
    g_log.terminating.store(true, std::memory_order_release);
}

void ShutdownAsyncLogger(bool process_terminating) {
    if (process_terminating) {
        g_log.terminating.store(true, std::memory_order_release);
    }
    if (!g_log.initialized.load(std::memory_order_acquire)) return;
    g_log.stop_flag.store(true, std::memory_order_release);

    if (process_terminating) {
        DrainAllRingsLocked();
        return;
    }

    bool had_thread = false;
    if (g_log.wake_event) {
        SetEvent(g_log.wake_event);
    }
    // Never WaitForSingleObject(drain_thread) inside DllMain (would deadlock on OS Loader Lock).
    if (g_log.drain_thread) {
        had_thread = true;
        CloseHandle(g_log.drain_thread);
        g_log.drain_thread = nullptr;
    }
    g_log.thread_started.store(false, std::memory_order_release);

    AcquireSRWLockExclusive(&g_log.drain_lock);
    DrainAllRingsLocked();
    uint32_t n_ch = g_log.num_channels.load(std::memory_order_acquire);
    for (uint32_t i = 0; i < n_ch && i < kMaxChannels; ++i) {
        if (g_log.channels[i].handle != INVALID_HANDLE_VALUE) {
            FlushFileBuffers(g_log.channels[i].handle);
            CloseHandle(g_log.channels[i].handle);
            g_log.channels[i].handle = INVALID_HANDLE_VALUE;
        }
    }
    ReleaseSRWLockExclusive(&g_log.drain_lock);

    if (g_log.wake_event && !had_thread) {
        CloseHandle(g_log.wake_event);
        g_log.wake_event = nullptr;
    }
}

LoggerStats GetLoggerStats() {
    LoggerStats s{};
    s.enqueued_lines  = g_log.enqueued_lines.load(std::memory_order_relaxed);
    s.flushed_lines   = g_log.flushed_lines.load(std::memory_order_relaxed);
    s.dropped_lines   = g_log.dropped_lines.load(std::memory_order_relaxed);
    s.sync_fallbacks  = g_log.sync_fallbacks.load(std::memory_order_relaxed);
    s.active_threads  = g_log.num_producers.load(std::memory_order_relaxed);
    s.active_channels = g_log.num_channels.load(std::memory_order_relaxed);
    return s;
}

}
