#pragma once
#include <cstddef>
#include <cstdint>
#include <vector>

namespace eng::zip {

#pragma pack(push, 1)
struct ZipLocalHeader {
    uint32_t signature;
    uint16_t version_needed;
    uint16_t gp_flags;
    uint16_t method;
    uint16_t mod_time;
    uint16_t mod_date;
    uint32_t crc32;
    uint32_t comp_size;
    uint32_t uncomp_size;
    uint16_t fname_len;
    uint16_t extra_len;
};

struct ZipCentralDirHeader {
    uint32_t signature;
    uint16_t version_made_by;
    uint16_t version_needed;
    uint16_t gp_flags;
    uint16_t method;
    uint16_t mod_time;
    uint16_t mod_date;
    uint32_t crc32;
    uint32_t comp_size;
    uint32_t uncomp_size;
    uint16_t fname_len;
    uint16_t extra_len;
    uint16_t comment_len;
    uint16_t disk_start;
    uint16_t internal_attr;
    uint32_t external_attr;
    uint32_t local_hdr_off;
};

struct ZipEndOfCentralDir {
    uint32_t signature;
    uint16_t disk_num;
    uint16_t cd_disk;
    uint16_t entries_on_disk;
    uint16_t entries_total;
    uint32_t cd_size;
    uint32_t cd_offset;
    uint16_t comment_len;
};
#pragma pack(pop)
static_assert(sizeof(ZipLocalHeader) == 30, "ZipLocalHeader must be 30 bytes");
static_assert(sizeof(ZipCentralDirHeader) == 46, "ZipCentralDirHeader must be 46 bytes");
static_assert(sizeof(ZipEndOfCentralDir) == 22, "ZipEndOfCentralDir must be 22 bytes");

bool ParallelDeflateRaw(
    const uint8_t* src,
    size_t src_len,
    int level,
    uint32_t init_crc_inv,
    int max_threads,
    std::vector<uint8_t>& out_deflate,
    uint32_t& out_final_crc);

bool FastInflateRaw(
    const uint8_t* comp,
    size_t comp_len,
    uint8_t* dst,
    size_t dst_len,
    uint32_t expected_crc);

bool BuildSingleEntryZip(
    const uint8_t* src,
    size_t src_len,
    const char* entry_name,
    int level,
    int max_threads,
    std::vector<uint8_t>& out_zip);

bool ExtractSingleEntryZip(
    const uint8_t* zip_data,
    size_t zip_len,
    const char* entry_name,
    std::vector<uint8_t>& out_raw);

// Cleanly shuts down the internal parallel deflate worker pool (pass process_terminating=true in DLL_PROCESS_DETACH).
void ShutdownZipWorkerPool(bool process_terminating = false);

}
