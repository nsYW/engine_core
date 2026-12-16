#ifndef NOMINMAX
#define NOMINMAX
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "zip_core.h"
#include "cpu_features.h"
#include "par_pool.h"
#include "zlib-ng.h"
#include "libdeflate.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <memory>
#include <vector>

namespace eng::zip {

namespace {

std::atomic<eng::par::DeterministicPool*> g_zip_pool{nullptr};
std::atomic<int>                          g_decomp_fls_state{0};
DWORD                                     g_decomp_fls = FLS_OUT_OF_INDEXES;

VOID WINAPI FlsFreeDecompressor(PVOID p) {
    if (p) {
        libdeflate_free_decompressor(static_cast<libdeflate_decompressor*>(p));
    }
}

DWORD EnsureDecompFlsSlot() noexcept {
    const int st = g_decomp_fls_state.load(std::memory_order_acquire);
    if (st == 2) return g_decomp_fls;
    int exp = 0;
    if (g_decomp_fls_state.compare_exchange_strong(exp, 1, std::memory_order_acq_rel)) {
        const DWORD slot = FlsAlloc(&FlsFreeDecompressor);
        if (slot != FLS_OUT_OF_INDEXES) {
            HMODULE hPin = nullptr;
            GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                               reinterpret_cast<LPCSTR>(&FlsFreeDecompressor), &hPin);
        }
        g_decomp_fls = slot;
        g_decomp_fls_state.store(2, std::memory_order_release);
    } else {
        while (g_decomp_fls_state.load(std::memory_order_acquire) != 2) {
            YieldProcessor();
        }
    }
    return g_decomp_fls;
}

eng::par::DeterministicPool& GetZipWorkerPool(int max_threads) {
    eng::par::DeterministicPool* p = g_zip_pool.load(std::memory_order_acquire);
    if (!p) {
        auto* created = new eng::par::DeterministicPool();
        eng::par::PoolConfig cfg{};
        cfg.max_threads         = (max_threads > 0) ? max_threads : 8;
        cfg.hard_pin_perf_cores = false;
        cfg.single_thread_mode  = false;
        cfg.spin_window_us      = 100u;
        cfg.inline_threshold    = 1u;
        created->Configure(cfg);
        eng::par::DeterministicPool* expected = nullptr;
        if (g_zip_pool.compare_exchange_strong(expected, created, std::memory_order_acq_rel)) {
            p = created;
        } else {
            delete created;
            p = expected;
        }
    }
    return *p;
}

bool DeflateSingleChunk(
    const uint8_t* data,
    size_t len,
    const uint8_t* dict,
    size_t dict_len,
    int level,
    bool is_last,
    std::vector<uint8_t>& out_buf,
    uint32_t& out_crc) {

    if (len > 0x7FFFFFFFu || dict_len > 0x7FFFFFFFu) return false;

    zng_stream zs{};
    int rc = zng_deflateInit2(&zs, level, Z_DEFLATED, -15, 9, Z_DEFAULT_STRATEGY);
    if (rc != Z_OK) return false;

    if (dict && dict_len > 0) {
        rc = zng_deflateSetDictionary(&zs, dict, static_cast<uint32_t>(dict_len));
        if (rc != Z_OK) {
            zng_deflateEnd(&zs);
            return false;
        }
    }

    size_t bound = static_cast<size_t>(zng_deflateBound(&zs, static_cast<unsigned long>(len))) + 64u;
    try {
        out_buf.resize(bound);
    } catch (...) {
        zng_deflateEnd(&zs);
        return false;
    }

    zs.next_in = const_cast<uint8_t*>(data);
    zs.avail_in = static_cast<uint32_t>(len);
    zs.next_out = out_buf.data();
    zs.avail_out = static_cast<uint32_t>(out_buf.size());

    const int flush_mode = is_last ? Z_FINISH : Z_SYNC_FLUSH;
    for (;;) {
        const size_t prev_out = zs.total_out;
        const uint32_t prev_in = zs.avail_in;
        rc = zng_deflate(&zs, flush_mode);
        if (is_last) {
            if (rc == Z_STREAM_END) break;
            if (rc != Z_OK && rc != Z_BUF_ERROR) {
                zng_deflateEnd(&zs);
                return false;
            }
        } else {
            if (rc != Z_OK && rc != Z_BUF_ERROR) {
                zng_deflateEnd(&zs);
                return false;
            }
            if (zs.avail_in == 0 && zs.avail_out > 0) break;
        }
        if (zs.avail_out == 0) {
            size_t produced = out_buf.size();
            try {
                out_buf.resize(produced + 65536u);
            } catch (...) {
                zng_deflateEnd(&zs);
                return false;
            }
            zs.next_out = out_buf.data() + produced;
            zs.avail_out = 65536u;
        } else if (rc == Z_BUF_ERROR || (zs.total_out == prev_out && zs.avail_in == prev_in)) {
            zng_deflateEnd(&zs);
            return false;
        }
    }

    size_t final_sz = zs.total_out;
    zng_deflateEnd(&zs);
    out_buf.resize(final_sz);

    out_crc = zng_crc32(0u, data, static_cast<uint32_t>(len));
    return true;
}

}

bool ParallelDeflateRaw(
    const uint8_t* src,
    size_t src_len,
    int level,
    uint32_t init_crc_inv,
    int max_threads,
    std::vector<uint8_t>& out_deflate,
    uint32_t& out_final_crc) {

    out_deflate.clear();
    if (level < 1 || level > 9) return false;

    const uint32_t base_crc = ~init_crc_inv;
    if (src_len == 0) {
        out_deflate = {0x03u, 0x00u};
        out_final_crc = base_crc;
        return true;
    }
    if (!src || src_len > 0x7FFFFFFFu) return false;

    constexpr size_t kParallelThreshold = 512u * 1024u;
    if (src_len < kParallelThreshold || max_threads <= 1) {
        uint32_t crc = 0;
        if (!DeflateSingleChunk(src, src_len, nullptr, 0, level, true, out_deflate, crc)) {
            return false;
        }
        out_final_crc = (base_crc == 0u)
            ? crc
            : zng_crc32_combine(base_crc, crc, static_cast<z_off_t>(src_len));
        return true;
    }

    const size_t chunk_size = (src_len >= 16u * 1024u * 1024u)
        ? (2u * 1024u * 1024u)
        : (1u * 1024u * 1024u);
    const size_t num_chunks = (src_len + chunk_size - 1u) / chunk_size;

    unsigned hw = eng::cpu::GetCpuFeatures().logical_cpus;
    if (hw == 0) hw = 4;
    int eff_max_threads = max_threads;
    if (eng::cpu::IsLowRamMachine() && eff_max_threads > 2) {
        eff_max_threads = 2;
    }
    size_t capped_threads = static_cast<size_t>((std::min)(
        (std::max)(1, eff_max_threads), static_cast<int>(hw)));
    size_t worker_cnt = (std::min)(capped_threads, num_chunks);

    const size_t wave_size = eng::cpu::IsLowRamMachine() ? (std::max)(worker_cnt, static_cast<size_t>(2u)) : num_chunks;
    out_deflate.clear();
    uint32_t acc_crc = base_crc;

    for (size_t wave_beg = 0; wave_beg < num_chunks; wave_beg += wave_size) {
        const size_t wave_end = (std::min)(wave_beg + wave_size, num_chunks);
        const size_t wave_cnt = wave_end - wave_beg;
        const size_t wave_workers = (std::min)(worker_cnt, wave_cnt);

        std::vector<std::vector<uint8_t>> chunk_outs;
        std::vector<uint32_t> chunk_crcs;
        std::vector<size_t> chunk_lens;
        try {
            chunk_outs.resize(wave_cnt);
            chunk_crcs.assign(wave_cnt, 0u);
            chunk_lens.assign(wave_cnt, 0u);
        } catch (...) {
            out_deflate.clear();
            return false;
        }
        std::atomic<bool> failed{false};
        struct WaveCtx {
            const uint8_t*                src;
            size_t                        src_len;
            size_t                        chunk_size;
            size_t                        num_chunks;
            size_t                        wave_beg;
            int                           level;
            std::vector<std::vector<uint8_t>>* chunk_outs;
            std::vector<uint32_t>*        chunk_crcs;
            std::vector<size_t>*          chunk_lens;
            std::atomic<bool>*            failed;
        };
        WaveCtx wctx{src, src_len, chunk_size, num_chunks, wave_beg, level,
                     &chunk_outs, &chunk_crcs, &chunk_lens, &failed};

        auto chunk_task = [](void* raw_ctx, int32_t li_i32, std::atomic<int32_t>* cancel) {
            auto* c = reinterpret_cast<WaveCtx*>(raw_ctx);
            if (c->failed->load(std::memory_order_relaxed)) return;
            const size_t li = static_cast<size_t>(li_i32);
            const size_t i  = c->wave_beg + li;
            const size_t off = i * c->chunk_size;
            const size_t len = (std::min)(c->chunk_size, c->src_len - off);
            const bool is_last = (i + 1u == c->num_chunks);

            const uint8_t* dict = nullptr;
            size_t dict_len = 0;
            if (i > 0) {
                dict_len = (std::min)(static_cast<size_t>(32768u), off);
                dict = c->src + (off - dict_len);
            }

            (*c->chunk_lens)[li] = len;
            uint32_t ccrc = 0;
            try {
                if (!DeflateSingleChunk(c->src + off, len, dict, dict_len, c->level, is_last,
                                        (*c->chunk_outs)[li], ccrc)) {
                    c->failed->store(true, std::memory_order_relaxed);
                    if (cancel) cancel->store(1, std::memory_order_relaxed);
                    return;
                }
                (*c->chunk_crcs)[li] = ccrc;
            } catch (...) {
                c->failed->store(true, std::memory_order_relaxed);
                if (cancel) cancel->store(1, std::memory_order_relaxed);
            }
        };

        if (wave_workers > 1 && wave_cnt > 1) {
            GetZipWorkerPool(static_cast<int>(capped_threads))
                .DispatchOrInline(0, static_cast<int32_t>(wave_cnt), &wctx, chunk_task);
        } else {
            for (size_t li = 0; li < wave_cnt; ++li) {
                chunk_task(&wctx, static_cast<int32_t>(li), nullptr);
            }
        }

        if (failed.load(std::memory_order_acquire)) {
            out_deflate.clear();
            return false;
        }

        size_t wave_out_bytes = 0;
        for (size_t li = 0; li < wave_cnt; ++li) wave_out_bytes += chunk_outs[li].size();
        size_t dst_off = out_deflate.size();
        try {
            out_deflate.resize(dst_off + wave_out_bytes);
        } catch (...) {
            out_deflate.clear();
            return false;
        }
        for (size_t li = 0; li < wave_cnt; ++li) {
            if (!chunk_outs[li].empty()) {
                std::memcpy(out_deflate.data() + dst_off, chunk_outs[li].data(), chunk_outs[li].size());
                dst_off += chunk_outs[li].size();
                std::vector<uint8_t>().swap(chunk_outs[li]);
            }
            acc_crc = zng_crc32_combine(acc_crc, chunk_crcs[li], static_cast<z_off_t>(chunk_lens[li]));
        }
    }

    out_final_crc = acc_crc;
    return true;
}

bool FastInflateRaw(
    const uint8_t* comp,
    size_t comp_len,
    uint8_t* dst,
    size_t dst_len,
    uint32_t expected_crc) {

    if (!comp || comp_len == 0 || !dst || dst_len == 0) return false;

    struct LocalDecompGuard {
        libdeflate_decompressor* ptr = nullptr;
        ~LocalDecompGuard() noexcept {
            if (ptr) libdeflate_free_decompressor(ptr);
        }
    } local_guard;

    libdeflate_decompressor* decomp = nullptr;
    const DWORD fls_slot = EnsureDecompFlsSlot();
    if (fls_slot != FLS_OUT_OF_INDEXES) {
        decomp = static_cast<libdeflate_decompressor*>(FlsGetValue(fls_slot));
        if (!decomp) {
            decomp = libdeflate_alloc_decompressor();
            if (!decomp) return false;
            if (!FlsSetValue(fls_slot, decomp)) {
                local_guard.ptr = decomp;
            }
        }
    } else {
        decomp = libdeflate_alloc_decompressor();
        if (!decomp) return false;
        local_guard.ptr = decomp;
    }

    size_t actual_out = 0;
    enum libdeflate_result res = libdeflate_deflate_decompress(
        decomp, comp, comp_len, dst, dst_len, &actual_out);
    if (res != LIBDEFLATE_SUCCESS || actual_out != dst_len) {
        return false;
    }

    uint32_t crc = libdeflate_crc32(0u, dst, dst_len);
    return crc == expected_crc;
}

bool BuildSingleEntryZip(
    const uint8_t* src,
    size_t src_len,
    const char* entry_name,
    int level,
    int max_threads,
    std::vector<uint8_t>& out_zip) {

    out_zip.clear();
    if (!src || src_len == 0u || src_len > 0x7FFFFFFFu || !entry_name || !entry_name[0]) {
        return false;
    }
    const size_t name_len = std::strlen(entry_name);
    if (name_len == 0u || name_len > 255u) {
        return false;
    }

    std::vector<uint8_t> comp;
    uint32_t crc = 0u;
    if (!ParallelDeflateRaw(src, src_len, level, 0xFFFFFFFFu, max_threads, comp, crc)) {
        return false;
    }
    if (comp.empty() || comp.size() > 0x7FFFFFFFu) {
        return false;
    }

    const size_t lfh_total = sizeof(ZipLocalHeader) + name_len;
    const size_t cd_off    = lfh_total + comp.size();
    const size_t cd_size   = sizeof(ZipCentralDirHeader) + name_len;
    const size_t total_sz  = cd_off + cd_size + sizeof(ZipEndOfCentralDir);
    if (total_sz > 0x7FFFFFFFu) {
        return false;
    }

    try {
        out_zip.resize(total_sz);
    } catch (...) {
        out_zip.clear();
        return false;
    }

    ZipLocalHeader lfh{};
    lfh.signature      = 0x04034B50u;
    lfh.version_needed = 20u;
    lfh.gp_flags       = 0u;
    lfh.method         = 8u;
    lfh.mod_time       = 0u;
    lfh.mod_date       = 0u;
    lfh.crc32          = crc;
    lfh.comp_size      = static_cast<uint32_t>(comp.size());
    lfh.uncomp_size    = static_cast<uint32_t>(src_len);
    lfh.fname_len      = static_cast<uint16_t>(name_len);
    lfh.extra_len      = 0u;

    ZipCentralDirHeader cd{};
    cd.signature       = 0x02014B50u;
    cd.version_made_by = 20u;
    cd.version_needed  = 20u;
    cd.gp_flags        = 0u;
    cd.method          = 8u;
    cd.mod_time        = 0u;
    cd.mod_date        = 0u;
    cd.crc32           = crc;
    cd.comp_size       = static_cast<uint32_t>(comp.size());
    cd.uncomp_size     = static_cast<uint32_t>(src_len);
    cd.fname_len       = static_cast<uint16_t>(name_len);
    cd.extra_len       = 0u;
    cd.comment_len     = 0u;
    cd.disk_start      = 0u;
    cd.internal_attr   = 0u;
    cd.external_attr   = 0u;
    cd.local_hdr_off   = 0u;

    ZipEndOfCentralDir eocd{};
    eocd.signature       = 0x06054B50u;
    eocd.disk_num        = 0u;
    eocd.cd_disk         = 0u;
    eocd.entries_on_disk = 1u;
    eocd.entries_total   = 1u;
    eocd.cd_size         = static_cast<uint32_t>(cd_size);
    eocd.cd_offset       = static_cast<uint32_t>(cd_off);
    eocd.comment_len     = 0u;

    uint8_t* p = out_zip.data();
    std::memcpy(p, &lfh, sizeof(lfh));
    p += sizeof(lfh);
    std::memcpy(p, entry_name, name_len);
    p += name_len;
    std::memcpy(p, comp.data(), comp.size());
    p += comp.size();
    std::memcpy(p, &cd, sizeof(cd));
    p += sizeof(cd);
    std::memcpy(p, entry_name, name_len);
    p += name_len;
    std::memcpy(p, &eocd, sizeof(eocd));
    return true;
}

bool ExtractSingleEntryZip(
    const uint8_t* zip_data,
    size_t zip_len,
    const char* entry_name,
    std::vector<uint8_t>& out_raw) {

    out_raw.clear();
    if (!zip_data || zip_len < sizeof(ZipEndOfCentralDir) || !entry_name || !entry_name[0]) {
        return false;
    }
    const size_t target_len = std::strlen(entry_name);

    ZipEndOfCentralDir eocd{};
    std::memcpy(&eocd, zip_data + zip_len - sizeof(eocd), sizeof(eocd));
    if (eocd.signature != 0x06054B50u || eocd.entries_total == 0u) {
        return false;
    }
    if (static_cast<size_t>(eocd.cd_offset) + sizeof(ZipCentralDirHeader) > zip_len) {
        return false;
    }

    size_t pos = eocd.cd_offset;
    for (uint16_t i = 0; i < eocd.entries_total; ++i) {
        if (pos + sizeof(ZipCentralDirHeader) > zip_len) return false;
        ZipCentralDirHeader cd{};
        std::memcpy(&cd, zip_data + pos, sizeof(cd));
        if (cd.signature != 0x02014B50u) return false;

        const size_t name_pos = pos + sizeof(ZipCentralDirHeader);
        const size_t next_pos = name_pos + cd.fname_len + cd.extra_len + cd.comment_len;
        if (next_pos > zip_len) return false;

        if (cd.fname_len == target_len && std::memcmp(zip_data + name_pos, entry_name, target_len) == 0) {
            if (cd.method != 8u || (cd.gp_flags & 8u) != 0u || cd.uncomp_size == 0u) return false;
            const size_t lfh_pos = cd.local_hdr_off;
            if (lfh_pos + sizeof(ZipLocalHeader) > zip_len) return false;
            ZipLocalHeader lfh{};
            std::memcpy(&lfh, zip_data + lfh_pos, sizeof(lfh));
            if (lfh.signature != 0x04034B50u ||
                lfh.version_needed != cd.version_needed ||
                lfh.gp_flags != cd.gp_flags ||
                lfh.method != cd.method ||
                lfh.mod_time != cd.mod_time ||
                lfh.mod_date != cd.mod_date ||
                lfh.crc32 != cd.crc32 ||
                lfh.comp_size != cd.comp_size ||
                lfh.uncomp_size != cd.uncomp_size ||
                lfh.fname_len != cd.fname_len) {
                return false;
            }
            const size_t data_pos = lfh_pos + sizeof(ZipLocalHeader) + lfh.fname_len + lfh.extra_len;
            if (data_pos + cd.comp_size > zip_len) return false;
            try {
                out_raw.resize(cd.uncomp_size);
            } catch (...) {
                out_raw.clear();
                return false;
            }
            if (!FastInflateRaw(zip_data + data_pos, cd.comp_size, out_raw.data(), out_raw.size(), cd.crc32)) {
                out_raw.clear();
                return false;
            }
            return true;
        }
        pos = next_pos;
    }
    return false;
}

void ShutdownZipWorkerPool(bool process_terminating) {
    eng::par::DeterministicPool* p = g_zip_pool.load(std::memory_order_acquire);
    if (p) {
        p->Shutdown(process_terminating, !process_terminating);
    }
}

}
