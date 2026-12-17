#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>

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

struct HookConflict {
    const char* rejected_name;
    const char* existing_name;
    uintptr_t   rejected_addr;
    size_t      rejected_len;
    uintptr_t   existing_addr;
    size_t      existing_len;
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
    size_t duplicate_rejected;
};

bool InitNearPool(uintptr_t anchor_addr);

// Caller must call SealNearPool() (or InstallRawNear5Jump) before executing the returned stub.
void* AllocNearStub(size_t bytes);
void* AllocNearStubForAnchor(uintptr_t anchor_addr, size_t bytes, bool* out_is_near = nullptr);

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

bool SwapPtrSlotLocked(uintptr_t slot_addr,
                       void* new_ptr,
                       void* expected_cur,
                       void** out_prev = nullptr) noexcept;

uintptr_t ResolveIatSlotSafe(uintptr_t module_base,
                             const char* dll_name_ci,
                             const char* func_name);

uintptr_t ResolveDelayIatSlotSafe(uintptr_t module_base,
                                  const char* dll_name_ci,
                                  const char* func_name);

bool InstallIatHook(const char* name,
                    uintptr_t module_base,
                    const char* dll_name_ci,
                    const char* func_name,
                    void* detour_fn,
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

bool InstallInlineVerified(const char* name,
                           uintptr_t target_addr,
                           size_t fn_size,
                           bool allow_relocatable,
                           void* detour_fn,
                           void** out_orig,
                           bool* out_used_near5 = nullptr,
                           bool pinned_permanent = false);

bool UninstallPatchByTarget(uintptr_t target_addr);

void UninstallAllHooks();

void ShutdownNearPool(bool process_terminating = false);

// WARNING: NEVER call inside DllMain (OS Loader Lock / FlushProcessWriteBuffers / Sleep deadlock).
bool WaitForHooksQuiescent(uint32_t grace_ms = 20);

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

class ShadowVTableHook {
public:
    ShadowVTableHook() noexcept = default;
    ~ShadowVTableHook() noexcept;

    ShadowVTableHook(const ShadowVTableHook&) = delete;
    ShadowVTableHook& operator=(const ShadowVTableHook&) = delete;

    bool Attach(void* obj_instance, size_t slot_count) noexcept;
    bool HookSlot(size_t slot_index, void* detour_fn, void** out_orig = nullptr) noexcept;
    bool UnhookSlot(size_t slot_index) noexcept;
    void Detach(bool process_terminating = false) noexcept;

    bool   IsAttached() const noexcept { return attached_; }
    size_t SlotCount() const noexcept { return slot_count_; }
    void** OriginalVTable() const noexcept { return orig_vtable_; }
    void** ShadowVTable() const noexcept { return shadow_alloc_ ? (shadow_alloc_ + 1) : nullptr; }

private:
    void*  instance_     = nullptr;
    void** orig_vtable_  = nullptr;
    void** shadow_alloc_ = nullptr;
    size_t slot_count_   = 0;
    bool   attached_     = false;
};

HookStats GetHookStats();
size_t GetHookConflictCount();
bool GetHookConflict(size_t index, HookConflict* out);

uint32_t GetNearPoolProtectionForTest();

bool ProbeNearPoolWxForAnchor(uintptr_t anchor_addr, bool* out_is_near = nullptr);

inline bool EmitRel32Jmp(uint8_t* dst, uintptr_t target) noexcept {
    if (!dst) return false;
    const int64_t disp = static_cast<int64_t>(target) -
                         static_cast<int64_t>(reinterpret_cast<uintptr_t>(dst) + 5u);
    if (disp < INT32_MIN || disp > INT32_MAX) return false;
    dst[0] = 0xE9u;
    const int32_t d = static_cast<int32_t>(disp);
    std::memcpy(dst + 1u, &d, 4u);
    return true;
}

inline bool EmitRel32Jcc(uint8_t* dst, uint8_t jcc_opcode2, uintptr_t target) noexcept {
    if (!dst) return false;
    const int64_t disp = static_cast<int64_t>(target) -
                         static_cast<int64_t>(reinterpret_cast<uintptr_t>(dst) + 6u);
    if (disp < INT32_MIN || disp > INT32_MAX) return false;
    dst[0] = 0x0Fu;
    dst[1] = jcc_opcode2;
    const int32_t d = static_cast<int32_t>(disp);
    std::memcpy(dst + 2u, &d, 4u);
    return true;
}

uintptr_t EmitLtcgSafeLeafWrapper(uintptr_t target_detour, uintptr_t anchor_addr = 0u) noexcept;

template <typename DetourFn, typename OrigFn = DetourFn>
inline bool InstallNear5Detour(const char* name,
                               uintptr_t target,
                               uint8_t near_len,
                               DetourFn detour,
                               OrigFn* out_orig) noexcept {
    if (!target || near_len < 5u || near_len > 24u) return false;
    unsigned char orig_bytes[24]{};
    if (!SafeReadBytes(target, orig_bytes, near_len)) return false;
    static_assert(sizeof(OrigFn) == sizeof(void*), "OrigFn must be pointer-sized");
    void* tramp_local = nullptr;
    void** out_slot = out_orig ? reinterpret_cast<void**>(out_orig) : &tramp_local;
    return InstallHookNear5(name, target, orig_bytes, near_len, near_len,
                            reinterpret_cast<void*>(detour), out_slot);
}

template <typename DetourFn, typename OrigFn = DetourFn>
inline bool InstallNear5LeafDetour(const char* name,
                                   uintptr_t target,
                                   uint8_t near_len,
                                   DetourFn detour,
                                   OrigFn* out_orig) noexcept {
    if (!target) return false;
    const uintptr_t wrapper = EmitLtcgSafeLeafWrapper(reinterpret_cast<uintptr_t>(detour), target);
    if (!wrapper) return false;
    return InstallNear5Detour(name, target, near_len, reinterpret_cast<void*>(wrapper), out_orig);
}

}

namespace eng::patch {
using perf_hook::HookKind;
using perf_hook::HookRecord;
using perf_hook::HookConflict;
using perf_hook::HookStats;
using perf_hook::PatchTransaction;
using perf_hook::ShadowVTableHook;
using perf_hook::InitNearPool;
using perf_hook::AllocNearStub;
using perf_hook::AllocNearStubForAnchor;
using perf_hook::SealNearPool;
using perf_hook::ShutdownNearPool;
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
using perf_hook::SwapPtrSlotLocked;
using perf_hook::ResolveIatSlotSafe;
using perf_hook::ResolveDelayIatSlotSafe;
using perf_hook::InstallIatHook;
using perf_hook::InstallInlineAuto;
using perf_hook::InstallInlineVerified;
using perf_hook::UninstallPatchByTarget;
using perf_hook::UninstallAllHooks;
using perf_hook::WaitForHooksQuiescent;
using perf_hook::GetHookStats;
using perf_hook::GetHookConflictCount;
using perf_hook::GetHookConflict;
using perf_hook::GetNearPoolProtectionForTest;
using perf_hook::ProbeNearPoolWxForAnchor;
using perf_hook::EmitRel32Jmp;
using perf_hook::EmitRel32Jcc;
using perf_hook::EmitLtcgSafeLeafWrapper;
using perf_hook::InstallNear5Detour;
using perf_hook::InstallNear5LeafDetour;
}
