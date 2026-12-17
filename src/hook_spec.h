#pragma once
#include "hook_util.h"
#include <cstddef>
#include <cstdint>

namespace eng::hook {

struct HookSpec {
    const char*   name;
    uintptr_t     rva;
    size_t        len;
    size_t        near_len;
    unsigned char prologue[24];
};

struct VTableHookSpec {
    const char* name;
    uintptr_t   slot_rva;
    uintptr_t   fn_rva;
};

template <typename Fn>
inline bool InstallNear5Typed(uintptr_t module_base, const HookSpec& spec, Fn detour, Fn* orig_out) {
    if (!module_base || spec.rva == 0 || spec.near_len < 5 ||
        spec.len > sizeof(spec.prologue) || spec.near_len > spec.len) return false;
    return perf_hook::InstallHookNear5(
        spec.name, module_base + spec.rva, spec.prologue, spec.len, spec.near_len,
        reinterpret_cast<void*>(detour), reinterpret_cast<void**>(orig_out));
}

template <typename Fn>
inline bool InstallVTableTyped(uintptr_t module_base, const VTableHookSpec& spec, Fn detour, Fn* orig_out) {
    if (!module_base || spec.slot_rva == 0 || spec.fn_rva == 0) return false;
    return perf_hook::InstallVTableHook(
        spec.name, module_base + spec.slot_rva, module_base + spec.fn_rva,
        reinterpret_cast<void*>(detour), reinterpret_cast<void**>(orig_out));
}

}
