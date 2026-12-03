#pragma once
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <excpt.h>
#include <type_traits>

namespace eng::abi {

struct MsvcString {
    union {
        char  buf[16];
        char* ptr;
    };
    size_t size;
    size_t cap;

    const char* c_str() const noexcept { return cap >= 16 ? ptr : buf; }
};

template <typename T>
inline bool SafeReadPod(uintptr_t addr, T& out) noexcept {
    static_assert(std::is_trivially_copyable_v<T>, "SafeReadPod requires trivially copyable T");
    if (!addr) return false;
    __try {
        std::memcpy(&out, reinterpret_cast<const void*>(addr), sizeof(T));
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

struct ScopedBoolGuard {
    bool& ref;
    bool  prev;
    explicit ScopedBoolGuard(bool& r, bool val = true) noexcept : ref(r), prev(r) { ref = val; }
    ~ScopedBoolGuard() noexcept { ref = prev; }
    ScopedBoolGuard(const ScopedBoolGuard&) = delete;
    ScopedBoolGuard& operator=(const ScopedBoolGuard&) = delete;
};

}
