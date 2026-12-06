#pragma once
#include "par_pool.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <mutex>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace eng::save {

namespace detail {

uint64_t QueryMonotonicMicros() noexcept;
uint32_t ResolveThreadCount(uint32_t max_threads, const eng::par::DeterministicPool* pool) noexcept;
void     EnsureWorkerDeterministicFpu() noexcept;

using BlockTaskCallback = void(*)(void* ctx, uint32_t block_idx);

void DispatchBlocks(
    uint32_t                     num_blocks,
    uint32_t                     max_threads,
    eng::par::DeterministicPool* pool,
    void*                        ctx,
    BlockTaskCallback            run_block,
    std::atomic<int32_t>*        cancel_flag);

} // namespace detail

// Fast, zero-locale, zero-virtual byte writer backed by a contiguous std::vector<uint8_t>.
class ShardByteWriter {
public:
    explicit ShardByteWriter(std::vector<uint8_t>& buf) noexcept : buf_(buf) {}

    ShardByteWriter(const ShardByteWriter&) = delete;
    ShardByteWriter& operator=(const ShardByteWriter&) = delete;

    void reserve(size_t capacity) { buf_.reserve(capacity); }
    void clear() noexcept { buf_.clear(); }

    size_t size() const noexcept { return buf_.size(); }
    const uint8_t* data() const noexcept { return buf_.data(); }
    std::vector<uint8_t>& buffer() noexcept { return buf_; }
    const std::vector<uint8_t>& buffer() const noexcept { return buf_; }

    void write_bytes(const void* src, size_t len) {
        if (!src || len == 0u) return;
        const auto* p = static_cast<const uint8_t*>(src);
        buf_.insert(buf_.end(), p, p + len);
    }

    void write_str(std::string_view sv) {
        if (sv.empty()) return;
        const auto* p = reinterpret_cast<const uint8_t*>(sv.data());
        buf_.insert(buf_.end(), p, p + sv.size());
    }

    void write_char(char c) {
        buf_.push_back(static_cast<uint8_t>(c));
    }

    void write_u8(uint8_t v) {
        buf_.push_back(v);
    }

    void write_u16(uint16_t v) {
        uint8_t tmp[2];
        std::memcpy(tmp, &v, sizeof(tmp));
        buf_.insert(buf_.end(), tmp, tmp + sizeof(tmp));
    }

    void write_i16(int16_t v) {
        write_u16(static_cast<uint16_t>(v));
    }

    void write_u32(uint32_t v) {
        uint8_t tmp[4];
        std::memcpy(tmp, &v, sizeof(tmp));
        buf_.insert(buf_.end(), tmp, tmp + sizeof(tmp));
    }

    void write_i32(int32_t v) {
        write_u32(static_cast<uint32_t>(v));
    }

    void write_u64(uint64_t v) {
        uint8_t tmp[8];
        std::memcpy(tmp, &v, sizeof(tmp));
        buf_.insert(buf_.end(), tmp, tmp + sizeof(tmp));
    }

    void write_i64(int64_t v) {
        write_u64(static_cast<uint64_t>(v));
    }

    void write_f32(float v) {
        uint32_t bits = 0u;
        std::memcpy(&bits, &v, sizeof(bits));
        write_u32(bits);
    }

    void write_f64(double v) {
        uint64_t bits = 0u;
        std::memcpy(&bits, &v, sizeof(bits));
        write_u64(bits);
    }

    // Fast locale-independent ASCII decimal integer serialization.
    void write_dec_u64(uint64_t v) {
        char tmp[24];
        char* const end = tmp + sizeof(tmp);
        char* cur = end;
        do {
            *--cur = static_cast<char>('0' + (v % 10u));
            v /= 10u;
        } while (v != 0u);
        write_bytes(cur, static_cast<size_t>(end - cur));
    }

    void write_dec_i64(int64_t v) {
        if (v < 0) {
            write_char('-');
            const uint64_t mag = static_cast<uint64_t>(-(v + 1)) + 1u;
            write_dec_u64(mag);
        } else {
            write_dec_u64(static_cast<uint64_t>(v));
        }
    }

private:
    std::vector<uint8_t>& buf_;
};

// Owned contiguous byte shard covering half-open entity range [start_index, end_index).
struct SaveShardBuffer {
    std::vector<uint8_t> bytes;
    size_t               start_index = 0u;
    size_t               end_index   = 0u;

    size_t         size()  const noexcept { return bytes.size(); }
    const uint8_t* data()  const noexcept { return bytes.data(); }
    bool           empty() const noexcept { return bytes.empty(); }
};

// Ordered sequence of shards whose concatenation is 100% byte-identical to sequential [0..entity_count-1].
struct ShardedSavePayload {
    std::vector<SaveShardBuffer> shards;
    uint64_t                     serialize_us = 0u;

    size_t total_bytes() const noexcept {
        size_t sum = 0u;
        for (const auto& s : shards) {
            sum += s.bytes.size();
        }
        return sum;
    }

    bool empty() const noexcept {
        return total_bytes() == 0u;
    }

    void clear() noexcept {
        shards.clear();
        serialize_us = 0u;
    }

    void flatten_into(std::vector<uint8_t>& out) const {
        const size_t total = total_bytes();
        out.clear();
        out.resize(total);
        size_t offset = 0u;
        for (const auto& s : shards) {
            if (!s.bytes.empty()) {
                std::memcpy(out.data() + offset, s.bytes.data(), s.bytes.size());
                offset += s.bytes.size();
            }
        }
    }

    // Streams non-empty shards in exact ascending order to fn(const uint8_t* data, size_t len).
    // If fn returns a bool-convertible type, returning false aborts iteration and returns false.
    template <typename Fn>
    auto for_each_chunk(Fn&& fn) const {
        using Ret = std::invoke_result_t<Fn&, const uint8_t*, size_t>;
        if constexpr (!std::is_void_v<Ret> && std::is_convertible_v<Ret, bool>) {
            for (const auto& s : shards) {
                if (!s.bytes.empty()) {
                    if (!fn(s.bytes.data(), s.bytes.size())) {
                        return false;
                    }
                }
            }
            return true;
        } else {
            for (const auto& s : shards) {
                if (!s.bytes.empty()) {
                    fn(s.bytes.data(), s.bytes.size());
                }
            }
        }
    }
};

struct ParallelSaveConfig {
    uint32_t inline_threshold         = 64u;
    size_t   reserve_bytes_per_entity = 128u;
    uint32_t blocks_per_worker        = 4u;
    uint32_t max_blocks               = 1024u;
};

// Deterministic sharded parallel entity serialization engine.
// Performs zero disk I/O during serialization and produces a byte stream 100% identical to
// single-threaded sequential serialization in ascending entity index order [0..entity_count-1].
class ParallelSaveArena {
public:
    static constexpr size_t   kMaxShardInitialReserve = 64u * 1024u * 1024u;
    static constexpr uint32_t kHardMaxBlocks          = 65536u;

    template <typename Fn>
    static ShardedSavePayload serialize_entities(
        uint32_t                     entity_count,
        uint32_t                     max_threads,
        Fn&&                         serialize_one,
        eng::par::DeterministicPool* pool = nullptr,
        const ParallelSaveConfig&    cfg  = {})
    {
        auto safe_delta_us = [](uint64_t t1, uint64_t t0) noexcept -> uint64_t {
            return (t1 >= t0) ? (t1 - t0) : 0u;
        };

        const uint64_t t0 = detail::QueryMonotonicMicros();
        ShardedSavePayload payload{};
        if (entity_count == 0u) {
            payload.serialize_us = safe_delta_us(detail::QueryMonotonicMicros(), t0);
            return payload;
        }

        const uint32_t eff_threads = detail::ResolveThreadCount(max_threads, pool);
        const bool run_inline = (eff_threads <= 1u) || (entity_count <= cfg.inline_threshold);

        auto compute_reserve = [&](size_t count) noexcept -> size_t {
            if (cfg.reserve_bytes_per_entity == 0u || count == 0u) return 0u;
            if (count > kMaxShardInitialReserve / cfg.reserve_bytes_per_entity) {
                return kMaxShardInitialReserve;
            }
            return count * cfg.reserve_bytes_per_entity;
        };

        if (run_inline) {
            detail::EnsureWorkerDeterministicFpu();
            SaveShardBuffer shard{};
            shard.start_index = 0u;
            shard.end_index   = static_cast<size_t>(entity_count);
            const size_t hint = compute_reserve(static_cast<size_t>(entity_count));
            if (hint > 0u) shard.bytes.reserve(hint);

            ShardByteWriter writer(shard.bytes);
            for (uint32_t i = 0u; i < entity_count; ++i) {
                serialize_one(i, writer);
            }
            payload.shards.push_back(std::move(shard));
            payload.serialize_us = safe_delta_us(detail::QueryMonotonicMicros(), t0);
            return payload;
        }

        const uint32_t bpw = (cfg.blocks_per_worker == 0u) ? 1u : cfg.blocks_per_worker;
        const uint32_t cap = (cfg.max_blocks == 0u)
            ? 1u
            : ((cfg.max_blocks > kHardMaxBlocks) ? kHardMaxBlocks : cfg.max_blocks);
        uint64_t desired_blocks = static_cast<uint64_t>(eff_threads) * static_cast<uint64_t>(bpw);
        if (desired_blocks > cap) desired_blocks = cap;
        if (desired_blocks > kHardMaxBlocks) desired_blocks = kHardMaxBlocks;
        if (desired_blocks > entity_count) desired_blocks = entity_count;
        if (desired_blocks < 1u) desired_blocks = 1u;
        const uint32_t num_blocks = static_cast<uint32_t>(desired_blocks);

        payload.shards.resize(num_blocks);
        for (uint32_t b = 0u; b < num_blocks; ++b) {
            payload.shards[b].start_index =
                static_cast<size_t>((static_cast<uint64_t>(b) * entity_count) / num_blocks);
            payload.shards[b].end_index =
                static_cast<size_t>((static_cast<uint64_t>(b + 1u) * entity_count) / num_blocks);
        }

        using FnStorage = std::remove_reference_t<Fn>;
        struct BlockContext {
            ShardedSavePayload*  payload_ptr;
            FnStorage*           fn_ptr;
            size_t               reserve_per_entity;
            std::atomic<int32_t> cancel_flag{0};
            std::mutex           err_mtx;
            std::exception_ptr   first_err;
        };

        BlockContext ctx{
            &payload,
            &serialize_one,
            cfg.reserve_bytes_per_entity,
            {0},
            {},
            nullptr
        };

        auto run_block = [](void* raw_ctx, uint32_t block_idx) {
            auto* c = static_cast<BlockContext*>(raw_ctx);
            if (c->cancel_flag.load(std::memory_order_relaxed) != 0) return;

            detail::EnsureWorkerDeterministicFpu();
            SaveShardBuffer& target = c->payload_ptr->shards[block_idx];
            const uint32_t start = static_cast<uint32_t>(target.start_index);
            const uint32_t end   = static_cast<uint32_t>(target.end_index);

            try {
                std::vector<uint8_t> local_buf;
                const size_t count = static_cast<size_t>(end - start);
                if (c->reserve_per_entity > 0u && count > 0u) {
                    const size_t hint = (count > kMaxShardInitialReserve / c->reserve_per_entity)
                        ? kMaxShardInitialReserve
                        : (count * c->reserve_per_entity);
                    local_buf.reserve(hint);
                }

                ShardByteWriter writer(local_buf);
                for (uint32_t i = start; i < end; ++i) {
                    if (c->cancel_flag.load(std::memory_order_relaxed) != 0) return;
                    (*c->fn_ptr)(i, writer);
                }
                target.bytes = std::move(local_buf);
            } catch (...) {
                c->cancel_flag.store(1, std::memory_order_relaxed);
                std::lock_guard<std::mutex> lk(c->err_mtx);
                if (!c->first_err) {
                    c->first_err = std::current_exception();
                }
            }
        };

        detail::DispatchBlocks(num_blocks, eff_threads, pool, &ctx, run_block, &ctx.cancel_flag);

        if (ctx.first_err) {
            std::rethrow_exception(ctx.first_err);
        }

        payload.serialize_us = safe_delta_us(detail::QueryMonotonicMicros(), t0);
        return payload;
    }
};

} // namespace eng::save
