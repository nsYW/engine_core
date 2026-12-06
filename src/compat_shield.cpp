#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#include "compat_shield.h"
#include <cstdio>
#include <cstring>

namespace eng::compat {

std::atomic<uint32_t> g_dll_load_epoch{1};
std::atomic<bool>     g_foreign_lexer_hooked{false};
std::atomic<bool>     g_foreign_qstr_hooked{false};
std::atomic<bool>     g_foreign_loc_hooked{false};
std::atomic<bool>     g_foreign_heap_hooked{false};

namespace {

uintptr_t g_host_base  = 0;
uintptr_t g_host_end   = 0;
uintptr_t g_self_base = 0;
uintptr_t g_self_end  = 0;

constexpr uint32_t kMaxSelfRanges = 64;
struct CodeRange {
    std::atomic<uintptr_t> beg{0};
    std::atomic<uintptr_t> end{0};
};
CodeRange             g_self_ranges[kMaxSelfRanges]{};
std::atomic<uint32_t> g_self_range_cnt{0};

char  g_self_label[128]      = {};
char  g_foreign_summary[256] = "none";
void* g_ldr_cookie           = nullptr;

struct UnicodeStringLocal {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
};
struct LdrDllLoadedData {
    ULONG                     Flags;
    const UnicodeStringLocal* FullDllName;
    const UnicodeStringLocal* BaseDllName;
    PVOID                     DllBase;
    ULONG                     SizeOfImage;
};
union LdrDllNotificationData {
    LdrDllLoadedData Loaded;
    LdrDllLoadedData Unloaded;
};
using FnLdrCallback = VOID(CALLBACK*)(ULONG NotificationReason, const LdrDllNotificationData* NotificationData, PVOID Context);
using FnLdrRegister = LONG(NTAPI*)(ULONG Flags, FnLdrCallback NotificationFunction, PVOID Context, PVOID* Cookie);
using FnLdrUnregister = LONG(NTAPI*)(PVOID Cookie);

void CALLBACK OnLdrDllNotification(ULONG reason, const LdrDllNotificationData*, PVOID) {
    if (reason == 1 ) {
        g_dll_load_epoch.fetch_add(1, std::memory_order_release);
    }
}

bool GetImageBounds(uintptr_t base, uintptr_t& out_end, uint32_t* out_ts = nullptr) {
    if (!base) return false;
    __try {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
        out_end = base + nt->OptionalHeader.SizeOfImage;
        if (out_ts) *out_ts = nt->FileHeader.TimeDateStamp;
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool IsSelfAddress(uintptr_t addr) {
    if (g_self_base && addr >= g_self_base && addr < g_self_end) return true;
    uint32_t n = g_self_range_cnt.load(std::memory_order_acquire);
    if (n > kMaxSelfRanges) n = kMaxSelfRanges;
    for (uint32_t i = 0; i < n; ++i) {
        uintptr_t end = g_self_ranges[i].end.load(std::memory_order_acquire);
        if (end == 0) continue;
        uintptr_t beg = g_self_ranges[i].beg.load(std::memory_order_relaxed);
        if (addr >= beg && addr < end) return true;
    }
    return false;
}

bool SafeReadBytes(uintptr_t addr, uint8_t* dst, size_t n) {
    __try {
        memcpy(dst, reinterpret_cast<const void*>(addr), n);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

bool SafeReadU64(uintptr_t addr, uint64_t& out) {
    __try {
        out = *reinterpret_cast<const uint64_t*>(addr);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

void ExtractBaseName(const char* full_path, char* out, size_t cap) {
    const char* slash = strrchr(full_path, '\\');
    const char* base  = slash ? (slash + 1) : full_path;
    strncpy_s(out, cap, base, _TRUNCATE);
}

bool ContainsAsciiICase(const char* hay, const char* needle) {
    if (!hay || !needle || !needle[0]) return false;
    size_t nlen = strlen(needle);
    for (const char* p = hay; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i]) {
            char a = p[i];
            char b = needle[i];
            if (a >= 'A' && a <= 'Z') a = static_cast<char>(a + 32);
            if (b >= 'A' && b <= 'Z') b = static_cast<char>(b + 32);
            if (a != b) break;
            ++i;
        }
        if (i == nlen) return true;
    }
    return false;
}

void ScanLoadedModules() {
    HMODULE mods[512]{};
    DWORD needed = 0;
    if (!EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &needed)) return;
    DWORD count = needed / sizeof(HMODULE);
    if (count > 512) count = 512;

    static const char* kNotablePatterns[] = {
        "unicode", "chinese", "cn_patch", "52", "han", "translation",
        "reshade", "specialk", "rtss", "d3d9", "dinput8", "dxgi", "imgui", "hook"
    };

    g_foreign_summary[0] = '\0';
    size_t pos = 0;
    for (DWORD i = 0; i < count; ++i) {
        uintptr_t mb = reinterpret_cast<uintptr_t>(mods[i]);
        if (mb == g_host_base || mb == g_self_base) continue;
        char full[MAX_PATH] = {};
        if (!GetModuleFileNameA(mods[i], full, MAX_PATH)) continue;
        if (ContainsAsciiICase(full, "\\windows\\system32\\") ||
            ContainsAsciiICase(full, "\\windows\\winsxs\\")) {
            continue;
        }
        char base[128] = {};
        ExtractBaseName(full, base, sizeof(base));
        bool notable = false;
        for (const char* pat : kNotablePatterns) {
            if (ContainsAsciiICase(base, pat)) { notable = true; break; }
        }
        if (notable) {
            if (pos > 0 && pos + 2 < sizeof(g_foreign_summary)) {
                g_foreign_summary[pos++] = ',';
                g_foreign_summary[pos++] = ' ';
            }
            size_t blen = strlen(base);
            if (pos + blen + 1 < sizeof(g_foreign_summary)) {
                memcpy(g_foreign_summary + pos, base, blen);
                pos += blen;
                g_foreign_summary[pos] = '\0';
            }
        }
    }
    if (pos == 0) {
        strncpy_s(g_foreign_summary, "none", _TRUNCATE);
    }
}

}

void RegisterSelfCodeRange(uintptr_t base, size_t size) {
    if (!base || size == 0) return;
    uint32_t idx = g_self_range_cnt.fetch_add(1u, std::memory_order_acq_rel);
    if (idx < kMaxSelfRanges) {
        g_self_ranges[idx].beg.store(base, std::memory_order_relaxed);
        g_self_ranges[idx].end.store(base + size, std::memory_order_release);
    } else {
        g_self_range_cnt.store(kMaxSelfRanges, std::memory_order_release);
    }
}

TargetInspection InspectTargetOwnership(uintptr_t target_addr, uintptr_t host_base) {
    TargetInspection res{};
    uint8_t raw[20]{};
    size_t read_sz = sizeof(raw);
    if (!target_addr) {
        res.kind = OwnerKind::Unreadable;
        return res;
    }
    if (!SafeReadBytes(target_addr, raw, sizeof(raw))) {
        read_sz = 16u;
        if (!SafeReadBytes(target_addr, raw, 16u)) {
            res.kind = OwnerKind::Unreadable;
            return res;
        }
    }

    // Skip leading Intel CET ENDBR64 (F3 0F 1E FA) / ENDBR32 (F3 0F 1E FB) before inspecting detour opcodes.
    size_t cet_off = 0u;
    if (read_sz >= 4u && raw[0] == 0xF3u && raw[1] == 0x0Fu && raw[2] == 0x1Eu &&
        (raw[3] == 0xFAu || raw[3] == 0xFBu)) {
        cet_off = 4u;
    }
    const uint8_t* b = raw + cet_off;
    const size_t avail = read_sz - cet_off;
    const uintptr_t eff_addr = target_addr + cet_off;
    res.opcode = (avail > 0u) ? b[0] : 0u;

    uintptr_t dst = 0;
    bool is_jump = false;

    if (avail >= 5u && b[0] == 0xE9) {
        int32_t rel = 0;
        memcpy(&rel, b + 1, 4);
        dst = static_cast<uintptr_t>(static_cast<intptr_t>(eff_addr + 5) + rel);
        is_jump = true;
    } else if (avail >= 2u && b[0] == 0xEB) {
        int8_t rel = static_cast<int8_t>(b[1]);
        dst = static_cast<uintptr_t>(static_cast<intptr_t>(eff_addr + 2) + rel);
        is_jump = true;
    } else if (avail >= 6u && b[0] == 0xFF && b[1] == 0x25) {
        int32_t disp = 0;
        memcpy(&disp, b + 2, 4);
        uintptr_t ptr_addr = static_cast<uintptr_t>(static_cast<intptr_t>(eff_addr + 6) + disp);
        uint64_t val = 0;
        if (SafeReadU64(ptr_addr, val)) {
            dst = static_cast<uintptr_t>(val);
            is_jump = true;
        }
    } else if (avail >= 12u && b[0] == 0x48 && b[1] == 0xB8 && b[10] == 0xFF && b[11] == 0xE0) {
        uint64_t val = 0;
        memcpy(&val, b + 2, 8);
        dst = static_cast<uintptr_t>(val);
        is_jump = true;
    } else if (avail >= 13u && b[0] == 0x49 && b[1] == 0xBB && b[10] == 0x41 && b[11] == 0xFF && b[12] == 0xE3) {
        uint64_t val = 0;
        memcpy(&val, b + 2, 8);
        dst = static_cast<uintptr_t>(val);
        is_jump = true;
    } else if (avail >= 14u && b[0] == 0x68 && b[5] == 0xC7 && b[6] == 0x44 && b[7] == 0x24 && b[8] == 0x04 && b[13] == 0xC3) {
        uint32_t lo = 0, hi = 0;
        memcpy(&lo, b + 1, 4);
        memcpy(&hi, b + 9, 4);
        dst = (static_cast<uintptr_t>(hi) << 32) | lo;
        is_jump = true;
    }

    if (!is_jump) {
        res.kind = OwnerKind::Clean;
        return res;
    }

    res.jump_target = dst;

    if (IsSelfAddress(dst)) {
        res.kind = OwnerKind::SelfHook;
        strncpy_s(res.owner_mod, g_self_label[0] ? g_self_label : "<self_plugin>", _TRUNCATE);
        return res;
    }

    uintptr_t final_dst = dst;
    uint8_t raw2[20]{};
    size_t read2_sz = sizeof(raw2);
    bool read2_ok = SafeReadBytes(dst, raw2, sizeof(raw2));
    if (!read2_ok) {
        read2_sz = 16u;
        read2_ok = SafeReadBytes(dst, raw2, 16u);
    }
    if (read2_ok) {
        size_t cet2 = 0u;
        if (read2_sz >= 4u && raw2[0] == 0xF3u && raw2[1] == 0x0Fu && raw2[2] == 0x1Eu &&
            (raw2[3] == 0xFAu || raw2[3] == 0xFBu)) {
            cet2 = 4u;
        }
        const uint8_t* b2 = raw2 + cet2;
        const size_t avail2 = read2_sz - cet2;
        const uintptr_t eff_dst = dst + cet2;
        if (avail2 >= 6u && b2[0] == 0xFF && b2[1] == 0x25) {
            int32_t disp = 0;
            memcpy(&disp, b2 + 2, 4);
            uint64_t val = 0;
            if (SafeReadU64(static_cast<uintptr_t>(static_cast<intptr_t>(eff_dst + 6) + disp), val)) {
                final_dst = static_cast<uintptr_t>(val);
            }
        } else if (avail2 >= 5u && b2[0] == 0xE9) {
            int32_t rel = 0;
            memcpy(&rel, b2 + 1, 4);
            final_dst = static_cast<uintptr_t>(static_cast<intptr_t>(eff_dst + 5) + rel);
        } else if (avail2 >= 12u && b2[0] == 0x48 && b2[1] == 0xB8 && b2[10] == 0xFF && b2[11] == 0xE0) {
            uint64_t val = 0;
            memcpy(&val, b2 + 2, 8);
            final_dst = static_cast<uintptr_t>(val);
        }
    }

    if (IsSelfAddress(final_dst)) {
        res.kind = OwnerKind::SelfHook;
        strncpy_s(res.owner_mod, g_self_label[0] ? g_self_label : "<self_plugin>", _TRUNCATE);
        return res;
    }

    uintptr_t host_end = g_host_end;
    if (host_base && host_end > host_base && final_dst >= host_base && final_dst < host_end) {
        res.kind = OwnerKind::Clean;
        return res;
    }

    HMODULE hOwner = nullptr;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           reinterpret_cast<LPCSTR>(final_dst), &hOwner) && hOwner) {
        char full[MAX_PATH] = {};
        if (GetModuleFileNameA(hOwner, full, MAX_PATH)) {
            ExtractBaseName(full, res.owner_mod, sizeof(res.owner_mod));
        } else {
            strncpy_s(res.owner_mod, "<unknown_module>", _TRUNCATE);
        }
        res.kind = OwnerKind::ForeignModule;
        res.jump_target = final_dst;
        return res;
    }

    res.kind = OwnerKind::ForeignAnonymous;
    strncpy_s(res.owner_mod, "<anonymous_hook>", _TRUNCATE);
    res.jump_target = final_dst;
    return res;
}

bool VerifyPeAnchors(uintptr_t host_base, const PeAnchorSpec* anchors, size_t count) {
    if (!host_base || !anchors || count == 0) return false;
    for (size_t i = 0; i < count; ++i) {
        const auto& a = anchors[i];
        if (!a.rva || !a.expected_prefix || a.prefix_len == 0 || a.prefix_len > 16) return false;
        uint8_t buf[16]{};
        if (!SafeReadBytes(host_base + a.rva, buf, a.prefix_len)) return false;
        bool match = (memcmp(buf, a.expected_prefix, a.prefix_len) == 0);
        if (!match && a.allow_rel32_jmp && buf[0] == 0xE9) match = true;
        if (!match) return false;
    }
    return true;
}

bool ProbeForeignLexerHooks(uintptr_t host_base, uintptr_t rva_get_next_token, uintptr_t rva_quoted_str) {
    if (!host_base) return false;
    bool gnt_foreign = false;
    if (rva_get_next_token) {
        auto ti_gnt = InspectTargetOwnership(host_base + rva_get_next_token, host_base);
        gnt_foreign = (ti_gnt.kind == OwnerKind::ForeignModule || ti_gnt.kind == OwnerKind::ForeignAnonymous);
        if (gnt_foreign) {
            g_foreign_lexer_hooked.store(true, std::memory_order_release);
        }
    }

    bool qstr_foreign = false;
    if (rva_quoted_str) {
        auto ti_qstr = InspectTargetOwnership(host_base + rva_quoted_str, host_base);
        qstr_foreign = (ti_qstr.kind == OwnerKind::ForeignModule || ti_qstr.kind == OwnerKind::ForeignAnonymous);
        if (qstr_foreign) {
            g_foreign_qstr_hooked.store(true, std::memory_order_release);
        }
    }

    return gnt_foreign || qstr_foreign;
}

PeIdentity InitCompatShield(uintptr_t host_base, uintptr_t self_base, const char* self_label) {
    g_host_base  = host_base;
    g_self_base = self_base;
    if (self_label && self_label[0]) {
        strncpy_s(g_self_label, self_label, _TRUNCATE);
    } else if (self_base) {
        char full[MAX_PATH] = {};
        if (GetModuleFileNameA(reinterpret_cast<HMODULE>(self_base), full, MAX_PATH)) {
            ExtractBaseName(full, g_self_label, sizeof(g_self_label));
        }
    }

    PeIdentity id{};
    if (GetImageBounds(host_base, g_host_end, &id.timestamp)) {
        id.valid_pe      = true;
        id.size_of_image = static_cast<uint32_t>(g_host_end - host_base);
    }
    GetImageBounds(self_base, g_self_end, nullptr);

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll && !g_ldr_cookie) {
        auto reg = reinterpret_cast<FnLdrRegister>(GetProcAddress(ntdll, "LdrRegisterDllNotification"));
        if (reg) {
            reg(0, &OnLdrDllNotification, nullptr, &g_ldr_cookie);
        }
    }

    ScanLoadedModules();

    sprintf_s(id.summary,
              "PE(img=0x%X, ts=0x%08X) | foreign_dlls=[%s]",
              id.size_of_image, id.timestamp, g_foreign_summary);
    return id;
}

void ShutdownCompatShield(bool process_terminating) {
    if (process_terminating) return;
    if (g_ldr_cookie) {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (ntdll) {
            auto unreg = reinterpret_cast<FnLdrUnregister>(GetProcAddress(ntdll, "LdrUnregisterDllNotification"));
            if (unreg) {
                unreg(g_ldr_cookie);
            }
        }
        g_ldr_cookie = nullptr;
    }
}

const char* GetDetectedForeignModsSummary() {
    return g_foreign_summary;
}

}
