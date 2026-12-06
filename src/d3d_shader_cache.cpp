#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "d3d_shader_cache.h"
#include "async_log.h"
#include "hook_util.h"
#include "sig_engine.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <cwchar>

namespace eng::gfx {

namespace {

constexpr uint32_t kShaderCacheMagic   = 0x43425844u; // "DXBC" cache header
constexpr uint32_t kShaderCacheVersion = 1u;
constexpr uint32_t kMaxCachedBlobBytes = 16u * 1024u * 1024u;
constexpr size_t   kCacheDirCap        = 1024u;
constexpr size_t   kMaxFileSuffixLen   = 96u;
constexpr size_t   kBlobPathCap        = kCacheDirCap + kMaxFileSuffixLen;
constexpr size_t   kMaxShaderMacros    = 2048u;

#pragma pack(push, 1)
struct DiskBlobHeader {
    uint32_t magic;
    uint32_t version;
    uint64_t h1;
    uint64_t h2;
    uint32_t payload_bytes;
    uint32_t payload_crc32;
};
#pragma pack(pop)

// Minimal COM vtable definition for ID3DBlob (avoids pulling d3dcommon.h / d3dcompiler.lib).
struct MiniD3DBlobVtbl {
    HRESULT(STDMETHODCALLTYPE* QueryInterface)(void*, const GUID&, void**);
    ULONG(STDMETHODCALLTYPE* AddRef)(void*);
    ULONG(STDMETHODCALLTYPE* Release)(void*);
    void*(STDMETHODCALLTYPE* GetBufferPointer)(void*);
    SIZE_T(STDMETHODCALLTYPE* GetBufferSize)(void*);
};
struct MiniD3DBlob {
    const MiniD3DBlobVtbl* lpVtbl;
};

using FnD3DCompile = HRESULT(WINAPI*)(LPCVOID pSrcData,
                                      SIZE_T SrcDataSize,
                                      LPCSTR pSourceName,
                                      const ShaderMacroPair* pDefines,
                                      void* pInclude,
                                      LPCSTR pEntrypoint,
                                      LPCSTR pTarget,
                                      UINT Flags1,
                                      UINT Flags2,
                                      MiniD3DBlob** ppCode,
                                      MiniD3DBlob** ppErrorMsgs);

using FnD3DCreateBlob = HRESULT(WINAPI*)(SIZE_T Size, MiniD3DBlob** ppBlob);

std::atomic<int>             g_init_state{0}; // 0=uninit, 1=initing, 2=hooked
std::atomic<FnD3DCompile>    g_orig_d3d_compile{nullptr};
std::atomic<FnD3DCreateBlob> g_d3d_create_blob{nullptr};
SRWLOCK                      g_cfg_lock = SRWLOCK_INIT;
wchar_t                      g_cache_dir[kCacheDirCap]{};
std::atomic<uint64_t>        g_compiler_salt{0u};
std::atomic<bool>            g_active{false};
std::atomic<uint64_t>        g_hits{0};
std::atomic<uint64_t>        g_misses{0};
std::atomic<uint64_t>        g_passthroughs{0};
std::atomic<uint64_t>        g_corrupt_evicts{0};
std::atomic<uint64_t>        g_bytes_saved{0};

bool ReadModulePeIdentity(HMODULE hMod, uint32_t& out_timestamp, uint32_t& out_size_of_image) noexcept {
    out_timestamp = 0u;
    out_size_of_image = 0u;
    if (!hMod) return false;
    __try {
        const auto base = reinterpret_cast<uintptr_t>(hMod);
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return false;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(
            base + static_cast<size_t>(dos->e_lfanew));
        if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
        out_timestamp = nt->FileHeader.TimeDateStamp;
        if (nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            out_size_of_image = nt->OptionalHeader.SizeOfImage;
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

uint64_t ComputeCompilerSalt(HMODULE hComp) noexcept {
    uint32_t pe_timestamp = 0u;
    uint32_t pe_size_of_image = 0u;
    ReadModulePeIdentity(hComp, pe_timestamp, pe_size_of_image);

    uint64_t salt = 14695981039346656037ULL;
    salt = sig_engine::Fnv1a64(&pe_timestamp, sizeof(pe_timestamp), salt);
    salt = sig_engine::Fnv1a64(&pe_size_of_image, sizeof(pe_size_of_image), salt);

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll) {
        using FnWineGetVersion = const char* (*)();
        auto fn_wine = reinterpret_cast<FnWineGetVersion>(GetProcAddress(ntdll, "wine_get_version"));
        if (fn_wine) {
            const char* ver = fn_wine();
            if (ver && ver[0] != '\0') {
                salt = sig_engine::Fnv1a64(ver, std::strlen(ver), salt);
            }
        }
    }
    return salt;
}

void FeedHash(uint64_t& h1, uint64_t& h2, const void* data, size_t len) noexcept {
    if (!data || len == 0u) return;
    h1 = sig_engine::Fnv1a64(data, len, h1);
    const auto* p = static_cast<const uint8_t*>(data);
    for (size_t i = 0; i < len; ++i) {
        h2 ^= static_cast<uint64_t>(p[i]) + 0x9E3779B97F4A7C15ULL + (h2 << 6) + (h2 >> 2);
    }
}

void FeedStr(uint64_t& h1, uint64_t& h2, const char* s) noexcept {
    if (!s) {
        const uint8_t tag = 0u;
        FeedHash(h1, h2, &tag, sizeof(tag));
        return;
    }
    const uint8_t tag = 1u;
    const uint64_t n = static_cast<uint64_t>(std::strlen(s));
    FeedHash(h1, h2, &tag, sizeof(tag));
    FeedHash(h1, h2, &n, sizeof(n));
    if (n > 0u) {
        FeedHash(h1, h2, s, static_cast<size_t>(n));
    }
}

void StripTrailingSeparatorsW(wchar_t* buf, size_t& len) noexcept {
    while (len > 1u && buf[len - 1u] == L'\\') {
        if (len == 3u && buf[1] == L':') break; // "X:\"
        if (len == 7u && std::wcsncmp(buf, L"\\\\?\\", 4u) == 0 && buf[5] == L':') break; // "\\?\X:\"
        buf[--len] = L'\0';
    }
}

bool NormalizeCacheDirW(const wchar_t* raw_dir, wchar_t* out, size_t out_cap) noexcept {
    if (!raw_dir || !raw_dir[0] || !out || out_cap == 0u) return false;
    const size_t max_in = (out_cap < kCacheDirCap) ? out_cap : kCacheDirCap;
    const size_t raw_len = wcsnlen(raw_dir, max_in);
    if (raw_len == 0u || raw_len >= max_in) return false; // Reject silent truncation

    wchar_t tmp[kCacheDirCap]{};
    for (size_t i = 0; i < raw_len; ++i) {
        tmp[i] = (raw_dir[i] == L'/') ? L'\\' : raw_dir[i];
    }
    tmp[raw_len] = L'\0';
    size_t len = raw_len;
    StripTrailingSeparatorsW(tmp, len);

    const bool has_ext_prefix =
        (len >= 4u && tmp[0] == L'\\' && tmp[1] == L'\\' &&
         (tmp[2] == L'?' || tmp[2] == L'.') && tmp[3] == L'\\');

    if (!has_ext_prefix && (len + kMaxFileSuffixLen >= MAX_PATH)) {
        wchar_t full_buf[kCacheDirCap]{};
        const DWORD full_len_dw = GetFullPathNameW(tmp, static_cast<DWORD>(kCacheDirCap), full_buf, nullptr);
        if (full_len_dw == 0u || full_len_dw >= kCacheDirCap) return false;
        size_t full_len = static_cast<size_t>(full_len_dw);
        StripTrailingSeparatorsW(full_buf, full_len);

        if (full_len >= 2u && full_buf[0] == L'\\' && full_buf[1] == L'\\') {
            // UNC path "\\server\share\..." -> "\\?\UNC\server\share\..."
            const size_t need = 8u + (full_len - 2u);
            if (need + 1u > out_cap || need + kMaxFileSuffixLen >= kBlobPathCap) return false;
            std::memcpy(out, L"\\\\?\\UNC\\", 8u * sizeof(wchar_t));
            std::memcpy(out + 8u, full_buf + 2u, (full_len - 2u + 1u) * sizeof(wchar_t));
            return true;
        }
        const size_t need = 4u + full_len;
        if (need + 1u > out_cap || need + kMaxFileSuffixLen >= kBlobPathCap) return false;
        std::memcpy(out, L"\\\\?\\", 4u * sizeof(wchar_t));
        std::memcpy(out + 4u, full_buf, (full_len + 1u) * sizeof(wchar_t));
        return true;
    }

    if (len + 1u > out_cap || len + kMaxFileSuffixLen >= kBlobPathCap) return false;
    std::memcpy(out, tmp, (len + 1u) * sizeof(wchar_t));
    return true;
}

bool EnsureDirectoryTreeW(const wchar_t* dir) {
    wchar_t buf[kCacheDirCap]{};
    if (!NormalizeCacheDirW(dir, buf, _countof(buf))) return false;

    const DWORD attr = GetFileAttributesW(buf);
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) return true;

    size_t start_idx = 0u;
    if (std::wcsncmp(buf, L"\\\\?\\UNC\\", 8u) == 0) {
        // Skip "\\?\UNC\server\share\"
        size_t pos = 8u;
        int slashes = 0;
        while (buf[pos] != L'\0' && slashes < 2) {
            if (buf[pos] == L'\\') ++slashes;
            ++pos;
        }
        start_idx = pos;
    } else if (std::wcsncmp(buf, L"\\\\?\\", 4u) == 0 && buf[4] != L'\0' && buf[5] == L':') {
        start_idx = (buf[6] == L'\\') ? 7u : 6u;
    } else if (buf[0] == L'\\' && buf[1] == L'\\') {
        size_t pos = 2u;
        int slashes = 0;
        while (buf[pos] != L'\0' && slashes < 2) {
            if (buf[pos] == L'\\') ++slashes;
            ++pos;
        }
        start_idx = pos;
    } else if (buf[0] != L'\0' && buf[1] == L':') {
        start_idx = (buf[2] == L'\\') ? 3u : 2u;
    }

    for (size_t i = start_idx; buf[i] != L'\0'; ++i) {
        if (buf[i] == L'\\') {
            if (i == 0u) continue;
            buf[i] = L'\0';
            CreateDirectoryW(buf, nullptr);
            buf[i] = L'\\';
        }
    }
    if (CreateDirectoryW(buf, nullptr)) return true;
    const DWORD a2 = GetFileAttributesW(buf);
    return (a2 != INVALID_FILE_ATTRIBUTES && (a2 & FILE_ATTRIBUTE_DIRECTORY));
}

bool BuildBlobPathW(const wchar_t* dir, const ShaderCacheKey& key, wchar_t* out, size_t cap) noexcept {
    wchar_t norm[kCacheDirCap]{};
    if (!NormalizeCacheDirW(dir, norm, _countof(norm))) return false;
    const size_t norm_len = std::wcslen(norm);
    const wchar_t* sep = (norm_len > 0u && norm[norm_len - 1u] == L'\\') ? L"" : L"\\";
    const int n = _snwprintf_s(out, cap, _TRUNCATE, L"%s%s%016llx_%016llx.dxbc",
                               norm, sep,
                               static_cast<unsigned long long>(key.h1),
                               static_cast<unsigned long long>(key.h2));
    return (n > 0) && (static_cast<size_t>(n) < cap);
}

bool VerifyCacheDirWritableW(const wchar_t* norm_dir) {
    if (!norm_dir || !norm_dir[0]) return false;
    const size_t dir_len = std::wcslen(norm_dir);
    const wchar_t* sep = (dir_len > 0u && norm_dir[dir_len - 1u] == L'\\') ? L"" : L"\\";
    wchar_t probe_path[kBlobPathCap]{};
    const int n = _snwprintf_s(probe_path, _countof(probe_path), _TRUNCATE,
                               L"%s%s.d3d_cache_probe.%lu.%lu.tmp",
                               norm_dir, sep,
                               static_cast<unsigned long>(GetCurrentProcessId()),
                               static_cast<unsigned long>(GetCurrentThreadId()));
    if (n <= 0 || static_cast<size_t>(n) >= _countof(probe_path)) return false;

    HANDLE h = CreateFileW(probe_path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_TEMPORARY, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    const uint32_t probe_tag = kShaderCacheMagic;
    DWORD written = 0;
    const BOOL ok = WriteFile(h, &probe_tag, static_cast<DWORD>(sizeof(probe_tag)), &written, nullptr);
    CloseHandle(h);
    DeleteFileW(probe_path);
    return (ok != FALSE) && (written == sizeof(probe_tag));
}

HRESULT WINAPI DetourD3DCompile(LPCVOID pSrcData,
                                SIZE_T SrcDataSize,
                                LPCSTR pSourceName,
                                const ShaderMacroPair* pDefines,
                                void* pInclude,
                                LPCSTR pEntrypoint,
                                LPCSTR pTarget,
                                UINT Flags1,
                                UINT Flags2,
                                MiniD3DBlob** ppCode,
                                MiniD3DBlob** ppErrorMsgs) {
    const FnD3DCompile orig_compile = g_orig_d3d_compile.load(std::memory_order_acquire);
    if (!orig_compile) return E_FAIL;

    bool defines_overflow = false;
    if (pDefines) {
        size_t cnt = 0u;
        while (cnt <= kMaxShaderMacros && pDefines[cnt].name != nullptr) {
            ++cnt;
        }
        if (cnt > kMaxShaderMacros) {
            defines_overflow = true;
        }
    }

    const FnD3DCreateBlob create_blob = g_d3d_create_blob.load(std::memory_order_acquire);

    // Guardrail: never cache when custom ID3DInclude* is supplied (included file contents could vary)
    // or when pDefines exceeds kMaxShaderMacros.
    if (!g_active.load(std::memory_order_acquire) ||
        !create_blob || !pSrcData || SrcDataSize == 0u ||
        pInclude != nullptr || defines_overflow || !ppCode) {
        g_passthroughs.fetch_add(1u, std::memory_order_relaxed);
        return orig_compile(pSrcData, SrcDataSize, pSourceName, pDefines, pInclude,
                            pEntrypoint, pTarget, Flags1, Flags2, ppCode, ppErrorMsgs);
    }

    wchar_t local_cache_dir[kCacheDirCap]{};
    AcquireSRWLockShared(&g_cfg_lock);
    std::memcpy(local_cache_dir, g_cache_dir, sizeof(local_cache_dir));
    ReleaseSRWLockShared(&g_cfg_lock);

    const ShaderCacheKey key = ComputeShaderCacheKey(
        pSrcData, static_cast<size_t>(SrcDataSize), pEntrypoint, pTarget, Flags1, Flags2, pDefines);

    std::vector<uint8_t> cached;
    if (LoadCachedShaderBlob(local_cache_dir, key, cached) && !cached.empty()) {
        MiniD3DBlob* blob = nullptr;
        if (SUCCEEDED(create_blob(cached.size(), &blob)) && blob && blob->lpVtbl) {
            void* dst = blob->lpVtbl->GetBufferPointer(blob);
            if (dst) {
                std::memcpy(dst, cached.data(), cached.size());
                *ppCode = blob;
                if (ppErrorMsgs) *ppErrorMsgs = nullptr;
                g_hits.fetch_add(1u, std::memory_order_relaxed);
                return S_OK;
            }
            blob->lpVtbl->Release(blob);
        }
    }

    g_misses.fetch_add(1u, std::memory_order_relaxed);
    const HRESULT hr = orig_compile(pSrcData, SrcDataSize, pSourceName, pDefines, pInclude,
                                    pEntrypoint, pTarget, Flags1, Flags2, ppCode, ppErrorMsgs);
    if (SUCCEEDED(hr) && ppCode && *ppCode && (*ppCode)->lpVtbl) {
        const void* ptr = (*ppCode)->lpVtbl->GetBufferPointer(*ppCode);
        const SIZE_T sz = (*ppCode)->lpVtbl->GetBufferSize(*ppCode);
        if (ptr && sz > 0u && sz <= kMaxCachedBlobBytes) {
            if (SaveCachedShaderBlob(local_cache_dir, key, ptr, static_cast<size_t>(sz))) {
                g_bytes_saved.fetch_add(static_cast<uint64_t>(sz), std::memory_order_relaxed);
            }
        }
    }
    return hr;
}

} // namespace

ShaderCacheKey ComputeShaderCacheKey(const void* src_data,
                                     size_t src_size,
                                     const char* entrypoint,
                                     const char* target,
                                     uint32_t flags1,
                                     uint32_t flags2,
                                     const ShaderMacroPair* macros) noexcept {
    uint64_t h1 = 14695981039346656037ULL;
    uint64_t h2 = 0x517CC1B727220A95ULL;
    const uint64_t compiler_salt = g_compiler_salt.load(std::memory_order_relaxed);
    FeedHash(h1, h2, &compiler_salt, sizeof(compiler_salt));
    FeedHash(h1, h2, &src_size, sizeof(src_size));
    FeedHash(h1, h2, src_data, src_size);
    FeedStr(h1, h2, entrypoint);
    FeedStr(h1, h2, target);
    FeedHash(h1, h2, &flags1, sizeof(flags1));
    FeedHash(h1, h2, &flags2, sizeof(flags2));
    uint64_t macro_count = 0u;
    if (macros) {
        for (size_t i = 0; i < kMaxShaderMacros && macros[i].name != nullptr; ++i) {
            FeedStr(h1, h2, macros[i].name);
            FeedStr(h1, h2, macros[i].definition);
            ++macro_count;
        }
    }
    FeedHash(h1, h2, &macro_count, sizeof(macro_count));
    return ShaderCacheKey{h1, h2};
}

bool LoadCachedShaderBlob(const wchar_t* cache_dir,
                          const ShaderCacheKey& key,
                          std::vector<uint8_t>& out_bytes) {
    out_bytes.clear();
    if (!cache_dir || !cache_dir[0]) return false;
    wchar_t path[kBlobPathCap]{};
    if (!BuildBlobPathW(cache_dir, key, path, _countof(path))) return false;

    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    DiskBlobHeader hdr{};
    DWORD nread = 0;
    const BOOL ok_hdr = ReadFile(h, &hdr, static_cast<DWORD>(sizeof(hdr)), &nread, nullptr);
    if (!ok_hdr || nread != sizeof(hdr) ||
        hdr.magic != kShaderCacheMagic || hdr.version != kShaderCacheVersion ||
        hdr.h1 != key.h1 || hdr.h2 != key.h2 ||
        hdr.payload_bytes == 0u || hdr.payload_bytes > kMaxCachedBlobBytes) {
        CloseHandle(h);
        DeleteFileW(path);
        g_corrupt_evicts.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }

    out_bytes.resize(hdr.payload_bytes);
    DWORD nread_body = 0;
    const BOOL ok_body = ReadFile(h, out_bytes.data(), hdr.payload_bytes, &nread_body, nullptr);
    CloseHandle(h);
    if (!ok_body || nread_body != hdr.payload_bytes ||
        sig_engine::Crc32(out_bytes.data(), out_bytes.size()) != hdr.payload_crc32) {
        out_bytes.clear();
        DeleteFileW(path);
        g_corrupt_evicts.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }
    return true;
}

bool SaveCachedShaderBlob(const wchar_t* cache_dir,
                          const ShaderCacheKey& key,
                          const void* data,
                          size_t size) {
    if (!cache_dir || !cache_dir[0] || !data || size == 0u || size > kMaxCachedBlobBytes) {
        return false;
    }
    if (!EnsureDirectoryTreeW(cache_dir)) return false;

    wchar_t final_path[kBlobPathCap]{};
    wchar_t tmp_path[kBlobPathCap + 64u]{};
    if (!BuildBlobPathW(cache_dir, key, final_path, _countof(final_path))) return false;
    const int tn = _snwprintf_s(tmp_path, _countof(tmp_path), _TRUNCATE, L"%s.%lu.%lu.tmp",
                                final_path,
                                static_cast<unsigned long>(GetCurrentProcessId()),
                                static_cast<unsigned long>(GetCurrentThreadId()));
    if (tn <= 0 || static_cast<size_t>(tn) >= _countof(tmp_path)) return false;

    DiskBlobHeader hdr{};
    hdr.magic         = kShaderCacheMagic;
    hdr.version       = kShaderCacheVersion;
    hdr.h1            = key.h1;
    hdr.h2            = key.h2;
    hdr.payload_bytes = static_cast<uint32_t>(size);
    hdr.payload_crc32 = sig_engine::Crc32(data, size);

    HANDLE h = CreateFileW(tmp_path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD w1 = 0, w2 = 0;
    const BOOL ok1 = WriteFile(h, &hdr, static_cast<DWORD>(sizeof(hdr)), &w1, nullptr);
    const BOOL ok2 = ok1 && WriteFile(h, data, static_cast<DWORD>(size), &w2, nullptr);
    CloseHandle(h);
    if (!ok2 || w1 != sizeof(hdr) || w2 != static_cast<DWORD>(size)) {
        DeleteFileW(tmp_path);
        return false;
    }
    if (!MoveFileExW(tmp_path, final_path, MOVEFILE_REPLACE_EXISTING)) {
        DeleteFileW(tmp_path);
        return false;
    }
    return true;
}

bool InitD3DShaderCache(const ShaderCacheConfig& cfg) {
    const uintptr_t host_base = cfg.host_base
                                    ? cfg.host_base
                                    : reinterpret_cast<uintptr_t>(GetModuleHandleA(nullptr));
    if (!host_base || !cfg.cache_dir || !cfg.cache_dir[0]) return false;

    const char* dll_name = (cfg.compiler_dll && cfg.compiler_dll[0]) ? cfg.compiler_dll : "D3DCOMPILER_47.dll";
    HMODULE hComp = GetModuleHandleA(dll_name);
    if (!hComp) return false;

    auto pCreateBlob = reinterpret_cast<FnD3DCreateBlob>(GetProcAddress(hComp, "D3DCreateBlob"));
    if (!pCreateBlob) return false;

    wchar_t norm_dir[kCacheDirCap]{};
    if (!NormalizeCacheDirW(cfg.cache_dir, norm_dir, _countof(norm_dir))) return false;
    if (!EnsureDirectoryTreeW(norm_dir)) return false;
    if (!VerifyCacheDirWritableW(norm_dir)) {
        if (cfg.log_path && cfg.log_path[0]) {
            eng::log::AppendLinePath(cfg.log_path, "[shader_cache] Cache directory not writable — shader cache disabled");
        }
        return false;
    }

    const uint64_t salt = ComputeCompilerSalt(hComp);

    for (;;) {
        int st = g_init_state.load(std::memory_order_acquire);
        if (st == 2) {
            // Already hooked: refresh config & re-enable WITHOUT re-hooking IAT over &DetourD3DCompile!
            AcquireSRWLockExclusive(&g_cfg_lock);
            std::memcpy(g_cache_dir, norm_dir, sizeof(g_cache_dir));
            ReleaseSRWLockExclusive(&g_cfg_lock);
            g_compiler_salt.store(salt, std::memory_order_release);
            g_d3d_create_blob.store(pCreateBlob, std::memory_order_release);
            g_active.store(true, std::memory_order_release);
            return true;
        }
        if (st == 1) {
            YieldProcessor();
            continue;
        }
        if (g_init_state.compare_exchange_strong(st, 1, std::memory_order_acq_rel)) {
            break;
        }
    }

    struct InitResetGuard {
        bool committed = false;
        ~InitResetGuard() {
            if (!committed) {
                g_init_state.store(0, std::memory_order_release);
            }
        }
    } init_guard;

    AcquireSRWLockExclusive(&g_cfg_lock);
    std::memcpy(g_cache_dir, norm_dir, sizeof(g_cache_dir));
    ReleaseSRWLockExclusive(&g_cfg_lock);
    g_compiler_salt.store(salt, std::memory_order_release);
    g_d3d_create_blob.store(pCreateBlob, std::memory_order_release);

    uintptr_t iat_slot = perf_hook::ResolveIatSlotSafe(host_base, dll_name, "D3DCompile");
    bool is_delay_iat = false;
    if (!iat_slot) {
        iat_slot = perf_hook::ResolveDelayIatSlotSafe(host_base, dll_name, "D3DCompile");
        is_delay_iat = (iat_slot != 0u);
    }
    if (!iat_slot) {
        return false;
    }

    void* cur_slot_val = nullptr;
    if (!perf_hook::SafeReadBytes(iat_slot, &cur_slot_val, sizeof(cur_slot_val)) || !cur_slot_val) {
        return false;
    }
    if (cur_slot_val == reinterpret_cast<void*>(&DetourD3DCompile)) {
        // Defensive guard against hooking over ourselves.
        if (g_orig_d3d_compile.load(std::memory_order_acquire) != nullptr) {
            init_guard.committed = true;
            g_active.store(true, std::memory_order_release);
            g_init_state.store(2, std::memory_order_release);
            return true;
        }
        return false;
    }

    FnD3DCompile resolved_orig = reinterpret_cast<FnD3DCompile>(cur_slot_val);
    if (is_delay_iat) {
        // If the .didat slot still points to an unresolved __tailMerge stub inside host_base,
        // resolve the real export directly so calling original never triggers __delayLoadHelper2
        // to overwrite our hooked .didat slot.
        uint32_t host_ts = 0u;
        uint32_t host_img_sz = 0u;
        const uintptr_t cur_uptr = reinterpret_cast<uintptr_t>(cur_slot_val);
        if (ReadModulePeIdentity(reinterpret_cast<HMODULE>(host_base), host_ts, host_img_sz) &&
            host_img_sz > 0u && cur_uptr >= host_base && cur_uptr < host_base + host_img_sz) {
            auto real_compile = reinterpret_cast<FnD3DCompile>(GetProcAddress(hComp, "D3DCompile"));
            if (!real_compile) return false;
            resolved_orig = real_compile;
        }
    }

    g_orig_d3d_compile.store(resolved_orig, std::memory_order_release);

    void* prev_slot_val = nullptr;
    if (!perf_hook::InstallPtrSlotPatch(is_delay_iat ? "DelayIAT!D3DCompile" : "IAT!D3DCompile",
                                        iat_slot, 0u,
                                        reinterpret_cast<void*>(&DetourD3DCompile),
                                        &prev_slot_val,
                                        cfg.pinned_permanent)) {
        g_orig_d3d_compile.store(nullptr, std::memory_order_release);
        return false;
    }
    if (!is_delay_iat && prev_slot_val && prev_slot_val != reinterpret_cast<void*>(&DetourD3DCompile)) {
        g_orig_d3d_compile.store(reinterpret_cast<FnD3DCompile>(prev_slot_val), std::memory_order_release);
    }

    init_guard.committed = true;
    g_active.store(true, std::memory_order_release);
    g_init_state.store(2, std::memory_order_release);

    if (cfg.log_path && cfg.log_path[0]) {
        eng::log::AppendLinePath(cfg.log_path,
            is_delay_iat ? "[shader_cache] DX11 D3DCompile Delay-IAT disk cache active"
                         : "[shader_cache] DX11 D3DCompile IAT disk cache active");
    }
    return true;
}

void ShutdownD3DShaderCache() {
    g_active.store(false, std::memory_order_release);
}

ShaderCacheStats GetD3DShaderCacheStats() noexcept {
    ShaderCacheStats st{};
    st.cache_hits     = g_hits.load(std::memory_order_relaxed);
    st.cache_misses   = g_misses.load(std::memory_order_relaxed);
    st.passthroughs   = g_passthroughs.load(std::memory_order_relaxed);
    st.corrupt_evicts = g_corrupt_evicts.load(std::memory_order_relaxed);
    st.bytes_saved    = g_bytes_saved.load(std::memory_order_relaxed);
    st.active         = g_active.load(std::memory_order_relaxed);
    return st;
}

} // namespace eng::gfx
