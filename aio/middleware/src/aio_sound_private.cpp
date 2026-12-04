// AIO private sound-definition identity: implementation (x86 host build).
//
// Every address here is a coordinate in the shipped "CM Shock Force 2.exe"
// (image base 0x00400000); nothing here is derived from a pack.  The module
// never writes the host definition table or its per-id state cache.
#include "aio_sound_private.h"

#ifdef _M_IX86

#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

// --- engine entry points and call shims (global scope for the inline asm) ----

extern "C" void EmitThunkEntry(void* audio, void* name, const float* args, void* position);
extern "C" void CallVolumeRandomiser(float gate, float* out);
extern "C" bool aio_sound_private_dispatch(unsigned definition_id, void* position);

static uint8_t* g_base = nullptr;
static uint8_t* g_trampoline = nullptr;
static uint8_t* g_emit_target = nullptr;
static uint8_t* g_volume_random = nullptr;
static uint8_t g_saved_entry[5] = {0};
static bool g_installed = false;

// Naked trampoline into the engine emitter, matching its call shape at
// 0x006CADBC..0x006CADF7 (verified against the decompiled engine call):
//   ECX = audio object, XMM2 = row+0x44, XMM3 = row+0x48,
//   stack = name string, row+0x3C, position, volume.
// The emitter returns with ret 0x10, so exactly those 16 bytes are left.
extern "C" __declspec(naked) void EmitThunkEntry(void* audio, void* name, const float* args,
                                                 void* position) {
    __asm {
        push ebp
        mov ebp, esp
        mov ecx, [ebp + 8]
        mov edx, [ebp + 16]
        movss xmm2, [edx + 8]
        movss xmm3, [edx + 12]
        movss xmm0, [edx + 4]
        sub esp, 4
        movss [esp], xmm0
        push dword ptr [ebp + 20]
        push dword ptr [edx]
        push dword ptr [ebp + 12]
        call dword ptr [g_emit_target]
        mov esp, ebp
        pop ebp
        ret
    }
}

// FUN_0074C310(gate @XMM0) -> volume @XMM0.  The image's own convention for
// this helper returns in XMM0, so the shim stores XMM0 to the out slot.
extern "C" __declspec(naked) void CallVolumeRandomiser(float gate, float* out) {
    __asm {
        movss xmm0, dword ptr [esp + 4]
        call dword ptr [g_volume_random]
        mov eax, dword ptr [esp + 8]
        movss dword ptr [eax], xmm0
        ret
    }
}

// __fastcall entry replaced at FUN_006CA840.  Native ids and every id outside
// the private domain replay the stolen prologue with ECX/EDX untouched; the
// private domain runs the extension and returns straight to the original
// caller (the engine function returns with a plain ret).
extern "C" __declspec(naked) void aio_sound_dispatch_stub(void) {
    __asm {
        cmp ecx, 800h
        jb native_id
        cmp ecx, 4800h
        jae native_id
        push edx
        push ecx
        call aio_sound_private_dispatch
        add esp, 8
        xor eax, eax
        ret
    native_id:
        jmp dword ptr [g_trampoline]
    }
}

extern "C" bool aio_sound_private_dispatch(unsigned definition_id, void* position) {
    return aio::DispatchPrivateSound(definition_id, position);
}

namespace aio {

namespace {

constexpr uint32_t kImageBase = 0x00400000u;
constexpr uint32_t kFallbackVa = 0x006CA840u;      // host sound fallback / consumer
constexpr uint32_t kStoreTestVa = 0x0068EE90u;     // "<name>.wav" store test
constexpr uint32_t kEmitterVa = 0x006C8B40u;       // sound emitter
constexpr uint32_t kVolumeRandomVa = 0x0074C310u;  // randomised volume for a positive gate
constexpr uint32_t kAppGlobalVa = 0x00E54A94u;     // engine object pointer
constexpr uint32_t kSoundSystemVa = 0x00E58B10u;   // sound system pointer (0 == inactive)
constexpr uint32_t kSoundGateVa = 0x00E034A4u;     // per-title sound enable bytes
constexpr uint32_t kStoreOffset = 0x54u;           // app + 0x54 == asset store
constexpr uint32_t kAppAudioOffset = 0x114u;       // app + 0x114 == audio system object
constexpr uint32_t kSoundSystemTitleOffset = 0xB2ACu;
constexpr uint32_t kSoundGateStride = 0x44u;  // 17 dwords * 4
// Captured engine constant at 0x30FFFFFE: 2^-30 for the rand() pair scale.
constexpr float kEngineVariantScale = 9.313224635931761e-10f;
constexpr uint32_t kBareVariant = 0xFFFFFFFFu;
constexpr size_t kTextCapacity = 255;

// MSVC std::string layout the engine builds (16-byte SSO union, size, capacity).
struct HostString {
    union {
        char buf[16];
        char* ptr;
    };
    uint32_t size;
    uint32_t capacity;
};
static_assert(sizeof(HostString) == 24, "host std::string is 24 bytes on x86");

// FUN_0068EE90: ECX = store (app + 0x54), stack = (std::string*, app).  Appends
// the literal ".wav" from 0x00BA805C and probes the store map at store + 0x94.
typedef bool(__thiscall* StoreTestFn)(void* store, void* text, void* app);

struct Row {
    uint32_t id;
    char name[kPrivateSoundNameBytes];
    float param_3c;
    float volume_gate;
    float param_44;
    float param_48;
    int16_t state;  // 0 uncomputed, -1 bare only, -2 verified empty, >0 numbered count
};

Row g_rows[kPrivateSoundMaxDefinitions];
uint16_t g_index[kPrivateSoundMaxDefinitions];  // row indices sorted by id
size_t g_row_count = 0;
size_t g_index_count = 0;

PrivateSoundKeyObserver g_key_observer = nullptr;
void* g_key_user = nullptr;
PrivateSoundEmitObserver g_emit_observer = nullptr;
void* g_emit_user = nullptr;

inline uint8_t* At(uint32_t va) { return g_base + (va - kImageBase); }

bool ValidName(const char* name, size_t* length) {
    if (name == nullptr) return false;
    const size_t len = std::strlen(name);
    if (len == 0 || len >= kPrivateSoundNameBytes) return false;
    if (std::strchr(name, '\t') || std::strchr(name, '\n') || std::strchr(name, '\r')) return false;
    *length = len;
    return true;
}

bool IdInDomain(uint32_t id) { return id >= kPrivateSoundIdBase && id < kPrivateSoundIdLimit; }

void RebuildIndex() {
    // Insertion sort over <= 512 entries: load-time only, no allocation.
    for (size_t i = 0; i < g_row_count; ++i) {
        const uint16_t value = static_cast<uint16_t>(i);
        size_t position = i;
        while (position > 0 && g_rows[g_index[position - 1]].id > g_rows[value].id) {
            g_index[position] = g_index[position - 1];
            --position;
        }
        g_index[position] = value;
    }
    g_index_count = g_row_count;
}

Row* FindRow(uint32_t id) {
    size_t low = 0;
    size_t high = g_index_count;
    while (low < high) {
        const size_t mid = (low + high) / 2;
        const uint32_t candidate = g_rows[g_index[mid]].id;
        if (candidate == id) return &g_rows[g_index[mid]];
        if (candidate < id) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    return nullptr;
}

void InitText(HostString& text, char* buffer, size_t length) {
    text.ptr = buffer;
    text.size = static_cast<uint32_t>(length);
    text.capacity = static_cast<uint32_t>(kTextCapacity);
    buffer[length] = '\0';
}

// Result of the engine store test; every candidate key is observed before the
// engine sees it.
bool StoreHas(void* store, void* app, const char* name) {
    char buffer[kTextCapacity + 1];
    HostString text;
    const size_t length = std::strlen(name);
    if (length > kTextCapacity) return false;
    std::memcpy(buffer, name, length);
    InitText(text, buffer, length);
    const bool found = reinterpret_cast<StoreTestFn>(At(kStoreTestVa))(store, &text, app);
    if (g_key_observer) g_key_observer(name, found, g_key_user);
    return found;
}

// The dispatcher's probe binding: it asks about the engine store for one id.
struct StoreKeyProbe {
    void* store;
    void* app;
};

bool StoreKeyProbeCallback(const char* name, void* user) {
    const StoreKeyProbe* probe = static_cast<const StoreKeyProbe*>(user);
    return StoreHas(probe->store, probe->app, name);
}

}  // namespace

// Shared with the pack loader: one definition of the dispatcher's key rule.
// probe order, the bare-name preference, the consecutive run and the 0x7FFF
// bound all match what DispatchPrivateSound does below, because that function
// now calls this one.
int ProbePrivateSoundVariants(const char* name, PrivateSoundKeyProbe probe, void* probe_user,
                              PrivateSoundKeySink served, void* served_user) {
    if (name == nullptr || name[0] == '\0' || probe == nullptr) return -2;
    char candidate[kPrivateSoundNameBytes + 16];
    const bool bare_found = probe(name, probe_user);
    std::snprintf(candidate, sizeof(candidate), "%s 0", name);
    const bool zero_found = probe(candidate, probe_user);
    if (bare_found && !zero_found) {
        if (served) served(name, served_user);
        return -1;
    }
    int count = 0;
    for (;;) {
        std::snprintf(candidate, sizeof(candidate), "%s %d", name, count);
        if (!probe(candidate, probe_user)) break;
        if (served) served(candidate, served_user);
        if (++count > 0x7FFF) break;
    }
    return count > 0 ? count : -2;
}

namespace {

// Mirrors 0x006CAD3B..0x006CAD8C: index = trunc((float)((rand()<<15)|rand()) *
// 2^-30 * count), clamped into the consecutive range.
int RandomVariantIndex(int count) {
    if (count <= 1) return 0;
    const unsigned r = (static_cast<unsigned>(rand()) << 15) | static_cast<unsigned>(rand());
    int index = static_cast<int>(static_cast<float>(r) * kEngineVariantScale *
                                 static_cast<float>(count));
    if (index >= count) index = count - 1;
    if (index < 0) index = 0;
    return index;
}

void EmitPrivate(const Row& row, uint32_t definition_id, const char* name, uint32_t variant_index,
                 void* position) {
    float volume = 1.0f;
    if (row.volume_gate > 0.0f) {
        CallVolumeRandomiser(row.volume_gate, &volume);
    }
    const float args[4] = {row.param_3c, volume, row.param_44, row.param_48};
    if (g_emit_observer) {
        g_emit_observer(name, definition_id, variant_index,
                        static_cast<uint32_t>(reinterpret_cast<uintptr_t>(position)), args,
                        g_emit_user);
        return;
    }
    void* app = *reinterpret_cast<void**>(At(kAppGlobalVa));
    void* audio = app ? *reinterpret_cast<void**>(static_cast<uint8_t*>(app) + kAppAudioOffset)
                      : nullptr;
    if (audio == nullptr) return;  // no audio system object: nothing to emit into
    char buffer[kTextCapacity + 1];
    HostString text;
    const size_t length = std::strlen(name);
    if (length > kTextCapacity) return;
    std::memcpy(buffer, name, length);
    InitText(text, buffer, length);
    EmitThunkEntry(audio, &text, args, position);
}

}  // namespace

bool DispatchPrivateSound(uint32_t definition_id, void* position) {
    if (!IdInDomain(definition_id)) return false;
    if (g_base == nullptr) return true;

    // Mirror the engine's own enable gate (FUN_006CA840 entry).
    const uint32_t sound_system = *reinterpret_cast<uint32_t*>(At(kSoundSystemVa));
    if (sound_system != 0) {
        const int which = *reinterpret_cast<int*>(
            reinterpret_cast<uint8_t*>(static_cast<uintptr_t>(sound_system)) +
            kSoundSystemTitleOffset);
        if (At(kSoundGateVa)[which * kSoundGateStride] != 0) return true;
    }

    Row* row = FindRow(definition_id);
    if (row == nullptr) return true;  // private domain, unregistered: no playback

    void* app = *reinterpret_cast<void**>(At(kAppGlobalVa));
    if (app == nullptr) return true;  // store not constructed yet: never cache this
    void* store = static_cast<uint8_t*>(app) + kStoreOffset;

    char candidate[kPrivateSoundNameBytes + 16];
    if (row->state == 0) {
        // The store probe goes through the same helper the pack loader uses, so
        // load-time verification and runtime dispatch cannot drift apart. The
        // helper returns the value this cache stores: -1 bare name only, >0 the
        // number of numbered variants, -2 nothing served. The int16_t conversion
        // is the existing cache width and is kept as it was.
        StoreKeyProbe probe{store, app};
        row->state = static_cast<int16_t>(
            ProbePrivateSoundVariants(row->name, &StoreKeyProbeCallback, &probe, nullptr, nullptr));
    }
    if (row->state == -2) return true;  // verified empty demand: no playback

    if (row->state == -1) {
        EmitPrivate(*row, definition_id, row->name, kBareVariant, position);
        return true;
    }
    const int count = row->state;
    const int variant = RandomVariantIndex(count);
    std::snprintf(candidate, sizeof(candidate), "%s %d", row->name, variant);
    EmitPrivate(*row, definition_id, candidate, static_cast<uint32_t>(variant), position);
    return true;
}

bool InstallPrivateSoundHook(void* host_base) {
    if (host_base == nullptr) return false;
    if (g_installed) return g_base == host_base;

    g_base = static_cast<uint8_t*>(host_base);
    uint8_t* entry = At(kFallbackVa);
    static const uint8_t expected[5] = {0x55, 0x8B, 0xEC, 0x6A, 0xFF};
    if (std::memcmp(entry, expected, sizeof(expected)) != 0) {
        g_base = nullptr;
        return false;
    }

    uint8_t* trampoline = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (trampoline == nullptr) {
        g_base = nullptr;
        return false;
    }
    std::memcpy(trampoline, entry, 5);
    trampoline[5] = 0xE9;
    const int32_t back = static_cast<int32_t>((entry + 5) - (trampoline + 10));
    std::memcpy(trampoline + 6, &back, sizeof(back));

    DWORD previous = 0;
    if (!VirtualProtect(entry, 5, PAGE_EXECUTE_READWRITE, &previous)) {
        VirtualFree(trampoline, 0, MEM_RELEASE);
        g_base = nullptr;
        return false;
    }
    std::memcpy(g_saved_entry, entry, 5);
    const int32_t forward =
        static_cast<int32_t>(reinterpret_cast<uint8_t*>(&aio_sound_dispatch_stub) - (entry + 5));
    entry[0] = 0xE9;
    std::memcpy(entry + 1, &forward, sizeof(forward));
    DWORD ignored = 0;
    VirtualProtect(entry, 5, previous, &ignored);
    FlushInstructionCache(GetCurrentProcess(), entry, 5);

    g_trampoline = trampoline;
    g_emit_target = At(kEmitterVa);
    g_volume_random = At(kVolumeRandomVa);
    g_installed = true;
    return true;
}

bool UninstallPrivateSoundHook() {
    if (!g_installed || g_base == nullptr) return false;
    uint8_t* entry = At(kFallbackVa);
    DWORD previous = 0;
    if (!VirtualProtect(entry, 5, PAGE_EXECUTE_READWRITE, &previous)) return false;
    std::memcpy(entry, g_saved_entry, 5);
    DWORD ignored = 0;
    VirtualProtect(entry, 5, previous, &ignored);
    FlushInstructionCache(GetCurrentProcess(), entry, 5);
    if (g_trampoline) {
        VirtualFree(g_trampoline, 0, MEM_RELEASE);
        g_trampoline = nullptr;
    }
    g_installed = false;
    g_base = nullptr;
    g_emit_target = nullptr;
    g_volume_random = nullptr;
    return true;
}

bool IsPrivateSoundHookInstalled() { return g_installed; }

bool RegisterPrivateSoundDefinitions(const PrivateSoundDefinition* definitions, size_t count,
                                     PrivateSoundRegistrationSummary* summary,
                                     std::string* error) {
    if (summary) *summary = PrivateSoundRegistrationSummary{};
    if (definitions == nullptr && count != 0) {
        if (error) *error = "definitions are null";
        return false;
    }

    // Pass 1: validate the batch against the domain, the current set and itself.
    size_t duplicates = 0;
    for (size_t i = 0; i < count; ++i) {
        const PrivateSoundDefinition& definition = definitions[i];
        size_t length = 0;
        if (!ValidName(definition.name, &length)) {
            if (error) *error = "definition " + std::to_string(i) + " has an unusable name";
            return false;
        }
        if (!IdInDomain(definition.definition_id)) {
            if (error) {
                *error = "definition '" + std::string(definition.name) + "' id " +
                         std::to_string(definition.definition_id) +
                         " is outside the private domain";
            }
            return false;
        }
        Row* existing = FindRow(definition.definition_id);
        if (existing != nullptr) {
            const bool identical =
                std::strcmp(existing->name, definition.name) == 0 &&
                existing->param_3c == definition.param_3c &&
                existing->volume_gate == definition.volume_gate &&
                existing->param_44 == definition.param_44 &&
                existing->param_48 == definition.param_48;
            if (!identical) {
                if (error) {
                    *error = "private id " + std::to_string(definition.definition_id) +
                             " is already bound to '" + existing->name + "'; refusing '" +
                             definition.name + "'";
                }
                return false;
            }
            ++duplicates;
            continue;
        }
        for (size_t j = 0; j < i; ++j) {
            if (definitions[j].definition_id == definition.definition_id) {
                if (error) {
                    *error = "the batch binds private id " +
                             std::to_string(definition.definition_id) + " more than once";
                }
                return false;
            }
            if (std::strcmp(definitions[j].name, definition.name) == 0) {
                if (error) {
                    *error = "the batch binds the name '" + std::string(definition.name) +
                             "' to more than one id";
                }
                return false;
            }
        }
        for (size_t k = 0; k < g_row_count; ++k) {
            if (std::strcmp(g_rows[k].name, definition.name) == 0) {
                if (error) {
                    *error = "the name '" + std::string(definition.name) +
                             "' is already bound to another private id";
                }
                return false;
            }
        }
        if (g_row_count + (count - duplicates) > kPrivateSoundMaxDefinitions) {
            if (error) *error = "private definition capacity exhausted";
            return false;
        }
    }

    // Pass 2: commit.
    size_t added = 0;
    for (size_t i = 0; i < count; ++i) {
        const PrivateSoundDefinition& definition = definitions[i];
        if (FindRow(definition.definition_id) != nullptr) continue;
        Row& row = g_rows[g_row_count++];
        std::memset(&row, 0, sizeof(row));
        row.id = definition.definition_id;
        const size_t length = std::strlen(definition.name);
        std::memcpy(row.name, definition.name, length);
        row.name[length] = '\0';
        row.param_3c = definition.param_3c;
        row.volume_gate = definition.volume_gate;
        row.param_44 = definition.param_44;
        row.param_48 = definition.param_48;
        row.state = 0;
        ++added;
    }
    if (added != 0) RebuildIndex();
    if (summary) {
        summary->definitions = g_row_count;
        summary->added = added;
        summary->already_present = duplicates;
    }
    return true;
}

void ResetPrivateSoundDefinitions() {
    g_row_count = 0;
    g_index_count = 0;
}

void InvalidatePrivateSoundCache() {
    for (size_t i = 0; i < g_row_count; ++i) g_rows[i].state = 0;
}

size_t PrivateSoundDefinitionCount() { return g_row_count; }

bool FindPrivateSoundDefinition(uint32_t definition_id, PrivateSoundDefinition* out) {
    const Row* row = FindRow(definition_id);
    if (row == nullptr) return false;
    if (out != nullptr) {
        out->definition_id = row->id;
        out->name = row->name;
        out->param_3c = row->param_3c;
        out->volume_gate = row->volume_gate;
        out->param_44 = row->param_44;
        out->param_48 = row->param_48;
    }
    return true;
}

void SetPrivateSoundKeyObserver(PrivateSoundKeyObserver observer, void* user) {
    g_key_observer = observer;
    g_key_user = user;
}

void SetPrivateSoundEmitObserver(PrivateSoundEmitObserver observer, void* user) {
    g_emit_observer = observer;
    g_emit_user = user;
}

namespace {

bool ParseHex32(const char* text, size_t length, uint32_t* value) {
    if (length == 0 || length > 8) return false;
    uint32_t result = 0;
    for (size_t i = 0; i < length; ++i) {
        const char c = text[i];
        uint32_t digit = 0;
        if (c >= '0' && c <= '9') {
            digit = static_cast<uint32_t>(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            digit = static_cast<uint32_t>(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
            digit = static_cast<uint32_t>(c - 'A' + 10);
        } else {
            return false;
        }
        result = (result << 4) | digit;
    }
    *value = result;
    return true;
}

bool ParseDecimalU32(const char* text, size_t length, uint32_t* value) {
    if (length == 0 || length > 10) return false;
    uint64_t result = 0;
    for (size_t i = 0; i < length; ++i) {
        const char c = text[i];
        if (c < '0' || c > '9') return false;
        result = result * 10 + static_cast<uint64_t>(c - '0');
        if (result > 0xFFFFFFFFull) return false;
    }
    *value = static_cast<uint32_t>(result);
    return true;
}

}  // namespace

bool LoadPrivateSoundDefinitionText(const char* text, size_t size,
                                    PrivateSoundRegistrationSummary* summary,
                                    std::string* error) {
    if (text == nullptr && size != 0) {
        if (error) *error = "definition document is null";
        return false;
    }
    // Parse into a bounded local batch first: registration stays all-or-nothing
    // across the whole document.
    static PrivateSoundDefinition batch[kPrivateSoundMaxDefinitions];
    static char names[kPrivateSoundMaxDefinitions][kPrivateSoundNameBytes];
    size_t count = 0;
    size_t line_number = 0;
    size_t cursor = 0;
    while (cursor < size) {
        size_t end = cursor;
        while (end < size && text[end] != '\n') ++end;
        const char* line = text + cursor;
        size_t length = end - cursor;
        cursor = end + 1;
        ++line_number;
        if (length != 0 && line[length - 1] == '\r') --length;
        if (length == 0 || line[0] == '#') continue;
        const char* field[6];
        size_t field_length[6];
        size_t field_count = 0;
        size_t start = 0;
        for (size_t i = 0; i <= length && field_count < 6; ++i) {
            if (i == length || line[i] == '\t') {
                field[field_count] = line + start;
                field_length[field_count] = i - start;
                ++field_count;
                start = i + 1;
            }
        }
        if (field_count != 6) {
            if (error) {
                *error = "line " + std::to_string(line_number) + " has " +
                         std::to_string(field_count) + " fields, expected 6";
            }
            return false;
        }
        uint32_t id = 0;
        uint32_t param_3c = 0;
        uint32_t volume_gate = 0;
        uint32_t param_44 = 0;
        uint32_t param_48 = 0;
        if (!ParseDecimalU32(field[0], field_length[0], &id) ||
            !ParseHex32(field[1], field_length[1], &param_3c) ||
            !ParseHex32(field[2], field_length[2], &volume_gate) ||
            !ParseHex32(field[3], field_length[3], &param_44) ||
            !ParseHex32(field[4], field_length[4], &param_48)) {
            if (error) {
                *error = "line " + std::to_string(line_number) + " has an invalid numeric field";
            }
            return false;
        }
        if (!IdInDomain(id)) {
            if (error) {
                *error = "line " + std::to_string(line_number) + " id " + std::to_string(id) +
                         " is outside the private domain";
            }
            return false;
        }
        if (field_length[5] == 0 || field_length[5] >= kPrivateSoundNameBytes) {
            if (error) {
                *error = "line " + std::to_string(line_number) +
                         " name does not fit the 60-byte definition window";
            }
            return false;
        }
        size_t name_length = 0;
        char name_buffer[kPrivateSoundNameBytes];
        std::memcpy(name_buffer, field[5], field_length[5]);
        name_buffer[field_length[5]] = '\0';
        if (!ValidName(name_buffer, &name_length) || name_length != field_length[5]) {
            if (error) {
                *error = "line " + std::to_string(line_number) + " name is unusable";
            }
            return false;
        }
        if (count >= kPrivateSoundMaxDefinitions) {
            if (error) {
                *error = "the document defines more than " +
                         std::to_string(kPrivateSoundMaxDefinitions) + " sounds";
            }
            return false;
        }
        std::memcpy(names[count], name_buffer, name_length);
        names[count][name_length] = '\0';
        batch[count].definition_id = id;
        batch[count].name = names[count];
        std::memcpy(&batch[count].param_3c, &param_3c, sizeof(float));
        std::memcpy(&batch[count].volume_gate, &volume_gate, sizeof(float));
        std::memcpy(&batch[count].param_44, &param_44, sizeof(float));
        std::memcpy(&batch[count].param_48, &param_48, sizeof(float));
        ++count;
    }
    if (count == 0) {
        if (error) *error = "the document defines no sound";
        return false;
    }
    return RegisterPrivateSoundDefinitions(batch, count, summary, error);
}

}  // namespace aio

#else  // !_M_IX86
#error "aio_sound_private is a 32-bit host module"
#endif
