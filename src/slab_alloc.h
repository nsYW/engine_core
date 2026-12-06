#pragma once
#include <cstddef>
#include <cstdint>

namespace eng::slab {

struct SlabStats {
    uint64_t alloc_hits;
    uint64_t free_hits;
    uint64_t realloc_hits;
    uint64_t size_hits;
    uint64_t passthrough_allocs;
    uint64_t cross_dll_frees;
    uint64_t shielded_dlls;
    uint64_t current_commit_mb;
    uint64_t peak_commit_mb;
    bool     active;
};

struct SlabBinding {
    uintptr_t   host_base            = 0;
    const char* host_name            = "host.exe";
    const char* log_tag              = "engine";
    uintptr_t   rva_crt_heap_ptr     = 0;
    uintptr_t   rva_iat_heap_alloc   = 0;
    uintptr_t   rva_iat_heap_free    = 0;
    uintptr_t   rva_iat_heap_realloc = 0;
    uintptr_t   rva_iat_heap_size    = 0;
};

bool InitSlabAllocator(const SlabBinding& binding, const char* log_path);

// Zero-signature mode for static-CRT (/MT) hosts using GetProcessHeap() (e.g. HOI4, Stellaris):
// auto-resolves KERNEL32 HeapAlloc/HeapFree/HeapReAlloc/HeapSize IAT slots from host_base PE headers.
bool InitSlabAllocatorAutoIat(uintptr_t host_base,
                              const char* host_name,
                              const char* log_tag,
                              const char* log_path);

void ShutdownSlabAllocator();

SlabStats GetSlabStats();

bool InitSlabArenaForTest();
void* TestSlabAlloc(size_t bytes, bool zero_mem);
void  TestSlabFree(void* ptr);
void* TestSlabReAlloc(void* ptr, size_t new_bytes, bool zero_mem, bool in_place_only);
size_t TestSlabSize(void* ptr);
bool  TestIsInSlabArena(const void* ptr);
bool  TestVerifyNtdllPrologues();

}


