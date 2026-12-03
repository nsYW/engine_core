#pragma once
#include <cstddef>
#include <cstdint>

namespace perf_hook {

enum class HookKind : uint8_t {
    VTableAtomic = 0,
    InlineNear5  = 1,
    InlineAbs14  = 2,
    CodeBytes    = 3,
    PtrSlot      = 4
};

struct HookRecord {
    const char* name;
    HookKind kind;
    uintptr_t target_addr;
    void* trampoline;
    size_t patch_len;
    unsigned char orig_bytes[32];
    bool active;
    bool pinned_permanent;
};

struct HookStats {
    size_t vtable_hooks;
    size_t inline_near5_hooks;
    size_t inline_abs14_hooks;
    size_t code_bytes_patches;
    size_t ptr_slot_patches;
    size_t total_text_bytes_patched;
    size_t near_pool_chunks;
    bool   pool_is_wx_sealed;
};

bool InitNearPool(uintptr_t anchor_addr);

// Caller MUST call SealNearPool() (or InstallRawNear5Jump, which seals automatically) before executing the stub.
void* AllocNearStub(size_t bytes);
void* AllocNearStubForAnchor(uintptr_t anchor_addr, size_t bytes, bool* out_is_near = nullptr);

// Enforces W^X: seals all near trampoline/stub chunks to PAGE_EXECUTE_READ + FlushInstructionCache.
bool SealNearPool();

void BeginHookBatch();
void EndHookBatch();

bool SafeReadBytes(uintptr_t addr, void* out, size_t len);

bool InstallRawNear5Jump(const char* name,
                         uintptr_t target_addr,
                         const unsigned char* expected,
                         size_t len,
                         void* stub_target);

bool CheckPrologue(uintptr_t target_addr, const unsigned char* expected, size_t len);

bool CheckVTableSlot(uintptr_t slot_addr, uintptr_t expected_fn);

bool InstallVTableHook(const char* name,
                       uintptr_t slot_addr,
                       uintptr_t expected_fn,
                       void* detour_fn,
                       void** out_orig);

bool InstallVTableHookMulti(const char* name,
                            const uintptr_t* slot_addrs,
                            size_t slot_count,
                            uintptr_t expected_fn,
                            void* detour_fn,
                            void** out_orig);

bool InstallHookNear5(const char* name,
                      uintptr_t target_addr,
                      const unsigned char* expected_full,
                      size_t verify_len,
                      size_t near_len,
                      void* detour_fn,
                      void** out_orig);

bool InstallHook(const char* name,
                 uintptr_t target_addr,
                 const unsigned char* expected,
                 size_t patch_len,
                 void* detour_fn,
                 void** out_orig);

bool InstallCodeBytesPatch(const char* name,
                           uintptr_t target_addr,
                           const unsigned char* expected,
                           const unsigned char* patch_bytes,
                           size_t len);

bool InstallPtrSlotPatch(const char* name,
                         uintptr_t slot_addr,
                         uintptr_t expected_ptr,
                         void* new_ptr,
                         void** out_orig,
                         bool pinned_permanent = false);

bool InstallInlineAuto(const char* name,
                       uintptr_t target_addr,
                       size_t near_len,
                       size_t abs_len,
                       void* detour_fn,
                       void** out_orig,
                       bool* out_used_near5 = nullptr,
                       bool pinned_permanent = false);

bool UninstallPatchByTarget(uintptr_t target_addr);

void UninstallAllHooks();

class PatchTransaction {
public:
    explicit PatchTransaction(bool use_batch = false);
    ~PatchTransaction();

    void Commit() noexcept { committed_ = true; }
    void Rollback();

    PatchTransaction(const PatchTransaction&) = delete;
    PatchTransaction& operator=(const PatchTransaction&) = delete;

private:
    size_t   start_index_ = 0;
    uint32_t owner_tid_   = 0;
    bool     use_batch_   = false;
    bool     committed_   = false;
};

HookStats GetHookStats();

uint32_t GetNearPoolProtectionForTest();

// Diagnostic helper: verifies near-anchor allocation + W^X PAGE_EXECUTE_READ transition and frees the test page.
bool ProbeNearPoolWxForAnchor(uintptr_t anchor_addr, bool* out_is_near = nullptr);

}

namespace eng::patch {
using perf_hook::HookKind;
using perf_hook::HookRecord;
using perf_hook::HookStats;
using perf_hook::PatchTransaction;
using perf_hook::InitNearPool;
using perf_hook::AllocNearStub;
using perf_hook::AllocNearStubForAnchor;
using perf_hook::SealNearPool;
using perf_hook::BeginHookBatch;
using perf_hook::EndHookBatch;
using perf_hook::SafeReadBytes;
using perf_hook::InstallRawNear5Jump;
using perf_hook::CheckPrologue;
using perf_hook::CheckVTableSlot;
using perf_hook::InstallVTableHook;
using perf_hook::InstallVTableHookMulti;
using perf_hook::InstallHookNear5;
using perf_hook::InstallHook;
using perf_hook::InstallCodeBytesPatch;
using perf_hook::InstallPtrSlotPatch;
using perf_hook::InstallInlineAuto;
using perf_hook::UninstallPatchByTarget;
using perf_hook::UninstallAllHooks;
using perf_hook::GetHookStats;
using perf_hook::GetNearPoolProtectionForTest;
using perf_hook::ProbeNearPoolWxForAnchor;
}
