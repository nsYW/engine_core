#pragma once
#include <cstdint>
#include <atomic>

namespace eng::compat {

enum class OwnerKind : uint8_t {
    Clean = 0,
    SelfHook,
    ForeignModule,
    ForeignAnonymous,
    Unreadable,
};

struct TargetInspection {
    OwnerKind kind         = OwnerKind::Clean;
    uintptr_t jump_target  = 0;
    uint8_t   opcode       = 0;
    char      owner_mod[128] = {};
};

struct PeAnchorSpec {
    uintptr_t      rva             = 0;
    const uint8_t* expected_prefix = nullptr;
    size_t         prefix_len      = 5;
    bool           allow_rel32_jmp = true;
};

struct PeIdentity {
    bool     valid_pe       = false;
    uint32_t size_of_image  = 0;
    uint32_t timestamp      = 0;
    bool     anchors_ok     = false;
    char     summary[256]   = {};
};

extern std::atomic<uint32_t> g_dll_load_epoch;

extern std::atomic<bool> g_foreign_lexer_hooked;
extern std::atomic<bool> g_foreign_qstr_hooked;
extern std::atomic<bool> g_foreign_loc_hooked;
extern std::atomic<bool> g_foreign_heap_hooked;

PeIdentity InitCompatShield(uintptr_t host_base, uintptr_t self_base, const char* self_label = nullptr);

void ShutdownCompatShield(bool process_terminating);

void RegisterSelfCodeRange(uintptr_t base, size_t size);

bool VerifyPeAnchors(uintptr_t host_base, const PeAnchorSpec* anchors, size_t count);

TargetInspection InspectTargetOwnership(uintptr_t target_addr, uintptr_t host_base);

bool ProbeForeignLexerHooks(uintptr_t host_base, uintptr_t rva_get_next_token, uintptr_t rva_quoted_str);

const char* GetDetectedForeignModsSummary();

}


