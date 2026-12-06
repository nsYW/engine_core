#pragma once
// -----------------------------------------------------------------------------
// engine_core: Zero-signature DX11 D3DCOMPILER_47.dll!D3DCompile disk DXBC cache.
// Permanently patch-immune across HOI4 / Stellaris / DX11 Clausewitz updates.
// -----------------------------------------------------------------------------

#include <cstddef>
#include <cstdint>
#include <vector>

namespace eng::gfx {

struct ShaderMacroPair {
    const char* name       = nullptr;
    const char* definition = nullptr;
};

struct ShaderCacheKey {
    uint64_t h1 = 0;
    uint64_t h2 = 0;
    bool operator==(const ShaderCacheKey& o) const noexcept { return h1 == o.h1 && h2 == o.h2; }
};

struct ShaderCacheConfig {
    uintptr_t      host_base        = 0;
    const wchar_t* cache_dir        = nullptr; // Created automatically if missing.
    const char*    compiler_dll     = "D3DCOMPILER_47.dll";
    const char*    log_path         = nullptr;
    bool           pinned_permanent = true;
};

struct ShaderCacheStats {
    uint64_t cache_hits      = 0;
    uint64_t cache_misses    = 0;
    uint64_t passthroughs    = 0;
    uint64_t corrupt_evicts  = 0;
    uint64_t bytes_saved     = 0;
    bool     active          = false;
};

// Pure-logic 128-bit composite key generator (testable offline without GPU/D3D).
ShaderCacheKey ComputeShaderCacheKey(const void* src_data,
                                     size_t src_size,
                                     const char* entrypoint,
                                     const char* target,
                                     uint32_t flags1,
                                     uint32_t flags2,
                                     const ShaderMacroPair* macros) noexcept;

// Pure-logic atomic disk cache load/save helpers (CRC32 + key + magic validated).
bool LoadCachedShaderBlob(const wchar_t* cache_dir,
                          const ShaderCacheKey& key,
                          std::vector<uint8_t>& out_bytes);

bool SaveCachedShaderBlob(const wchar_t* cache_dir,
                          const ShaderCacheKey& key,
                          const void* data,
                          size_t size);

// Installs static IAT hook on host_base's D3DCOMPILER_47.dll!D3DCompile.
bool InitD3DShaderCache(const ShaderCacheConfig& cfg);
void ShutdownD3DShaderCache();
ShaderCacheStats GetD3DShaderCacheStats() noexcept;

} // namespace eng::gfx
