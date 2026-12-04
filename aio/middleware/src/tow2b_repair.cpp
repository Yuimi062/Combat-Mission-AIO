#include "tow2b_repair.h"

#include "log.h"
#include "pak_loader.h"
#include "shadow_table.h"

#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <array>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace aio {

namespace {

constexpr uintptr_t kLinkImageBase = 0x00400000u;

// Projectile::Step (0x00665270) jump-table slot 5 (case class38 == 27 -> 0x12).
constexpr uintptr_t kStepJumpSlot5Va = 0x00665A94u;
constexpr uintptr_t kStepDefaultVa = 0x006653AEu;

// Preserved native class-27 helpers in CMSF2 v2.13.
constexpr uintptr_t kGuidanceVa = 0x00663AC0u;          // __thiscall uint8_t(proj, dt, elapsed)
constexpr uintptr_t kTargetPointHelperVa = 0x00663140u; // __thiscall void(proj, vec3*, arg1, arg2)
constexpr uintptr_t kClass27Add4Va = 0x006633C4u;       // ADDSD XMM0, qword ptr [0x00BAD408] (+4.0m)
constexpr uintptr_t kClass27Add4ConstVa = 0x00BAD408u;

// End-of-frame Projectile creation loop in CombatWorld update (0x007A67B0):
// 0x007A6C84: 8B B7 94 C7 00 00  MOV ESI, dword ptr [EDI + 0xC794]
// 0x007A6C8A: 3B B7 98 C7 00 00  CMP ESI, dword ptr [EDI + 0xC798]
// 0x007A6C90: 74 13              JE  0x007A6CA5
constexpr uintptr_t kFrameDrainHookVa = 0x007A6C84u;
constexpr uintptr_t kFrameDrainResumeVa = 0x007A6C8Au;
constexpr size_t kFrameDrainPatchBytes = 6u;

// Native Projectile creation helper taking (CombatWorld*, Req0x5C*).
constexpr uintptr_t kProjectileCreateVa = 0x007ABCE0u;
constexpr uintptr_t kVector3VftableVa = 0x00B95B10u;

// Source CMBS TOW-2B identities; resolved dynamically from ShadowTable.
constexpr uint32_t kSourceParentAmmoId = 474u;
constexpr uint32_t kSourceChildAmmoId = 475u;

// Native Projectile::Step incoming offsets & CMBS EFP scatter parameters.
constexpr size_t kProjOwnerOffset = 0x110u;
constexpr size_t kProjAmmoRowPtrOffset = 0x150u;
constexpr size_t kProjMemberTargetVecOffset = 0x190u;
constexpr size_t kProjMemberTargetXOffset = 0x194u;
constexpr size_t kProjMemberTargetYOffset = 0x198u;
constexpr size_t kProjMemberTargetZOffset = 0x19Cu;
constexpr size_t kProjTerminalStateOffset = 0x1A0u;
constexpr size_t kProjSourcePos1D0Offset = 0x1D0u;
constexpr size_t kProjSourcePos1D8Offset = 0x1D8u;
constexpr size_t kProjStateFlagOffset = 0x215u;

constexpr size_t kOwnerWeapon0Offset = 0x538u;
constexpr size_t kOwnerWeapon1Offset = 0x53Cu;
constexpr size_t kOwnerWeapon2Offset = 0x540u;
constexpr size_t kOwnerMountedObjOffset = 0x388u;
constexpr size_t kMountedSubObjOffset = 0x29Cu;
constexpr size_t kMountedWeaponOffset = 0xE4u;
constexpr size_t kWeaponFindAmmoSlotVtableOffset = 0x1B4u;

constexpr float kEfpSpreadSpan = 1.4f;
constexpr float kEfpSpreadHalf = 0.7f;
constexpr float kEfpDropZOffset = 4.0f;
constexpr float kRand30Inv = 1.0f / 1073741823.0f; // 1.0 / (2^30 - 1)

#pragma pack(push, 1)
struct Tow2bProjectileRequest {
    uintptr_t owner;            // +0x00
    uintptr_t vec0_vftable;     // +0x04
    float start_x;              // +0x08
    float start_y;              // +0x0C
    float start_z;              // +0x10
    uintptr_t vec1_vftable;     // +0x14
    float aim_x;                // +0x18
    float aim_y;                // +0x1C
    float aim_z;                // +0x20
    uint32_t target_ref_1d0;    // +0x24
    uint32_t target_ref_1d4;    // +0x28
    uint32_t target_ref_1d8;    // +0x2C
    uintptr_t vec2_vftable;     // +0x30
    float end_x;                // +0x34
    float end_y;                // +0x38
    float end_z;                // +0x3C
    float zero_40;              // +0x40
    float zero_44;              // +0x44
    float zero_48;              // +0x48
    uint32_t parent_ammo_row;   // +0x4C
    uintptr_t weapon_ptr;       // +0x50
    uint32_t child_ammo_id;     // +0x54
    uint32_t zero_58;           // +0x58
};
#pragma pack(pop)
static_assert(sizeof(Tow2bProjectileRequest) == 0x5Cu,
              "Tow2bProjectileRequest must match native 0x5C Projectile::Init payload");

using GuidanceFn = uint8_t(__thiscall*)(void* proj, uint32_t dt_ms, uint32_t elapsed_ms);
using TargetPointHelperFn = void(__thiscall*)(void* proj, void* out_vec3,
                                              uint32_t arg1, uint32_t arg2);
using CreateProjectileFn = void(__thiscall*)(void* combat_world, void* req_0x5c);
using FindAmmoSlotFn = int(__thiscall*)(void* weapon, uint32_t ammo_id);

uintptr_t g_host_base = 0;
std::string g_error_buffer;
Tow2bRepairState g_state = {};

std::mutex g_queue_mutex;
std::vector<Tow2bProjectileRequest> g_pending_requests;

// Exposed as static globals for naked assembly stubs (absolute 32-bit x86 operands).
uintptr_t g_tow2b_default_target = 0;
uint8_t* g_flush_trampoline = nullptr;

bool g_slot_patched = false;
uintptr_t g_saved_slot_target = 0;
bool g_drain_patched = false;
std::array<uint8_t, kFrameDrainPatchBytes> g_saved_drain_bytes{};

uintptr_t At(uintptr_t link_va) {
    return g_host_base + (link_va - kLinkImageBase);
}

struct PatchWriteOutcome {
    bool bytes_written = false;
    bool protection_restored = false;
    bool ok() const { return bytes_written && protection_restored; }
};

PatchWriteOutcome WriteProtectedBytes(uintptr_t addr, const void* bytes, size_t count) {
    PatchWriteOutcome outcome{};
    DWORD old_protect = 0;
    if (!VirtualProtect(reinterpret_cast<void*>(addr), count, PAGE_EXECUTE_READWRITE, &old_protect)) {
        return outcome;
    }
    std::memcpy(reinterpret_cast<void*>(addr), bytes, count);
    outcome.bytes_written = true;
    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<const void*>(addr), count);
    DWORD unused = 0;
    outcome.protection_restored =
        VirtualProtect(reinterpret_cast<void*>(addr), count, old_protect, &unused) != FALSE;
    return outcome;
}

bool ReadU32Safe(uintptr_t addr, uint32_t& out_val) {
    if (!IsReadableAddressRange(addr, sizeof(out_val))) return false;
    std::memcpy(&out_val, reinterpret_cast<const void*>(addr), sizeof(out_val));
    return true;
}

bool WeaponAcceptsChildAmmo(uintptr_t weapon_ptr, uint32_t child_ammo_id) {
    if (weapon_ptr == 0 || child_ammo_id == 0) return false;
    uint32_t vtable_addr = 0;
    if (!ReadU32Safe(weapon_ptr, vtable_addr) || vtable_addr == 0) return false;
    uint32_t fn_addr = 0;
    if (!ReadU32Safe(static_cast<uintptr_t>(vtable_addr) + kWeaponFindAmmoSlotVtableOffset,
                     fn_addr) ||
        fn_addr == 0) {
        return false;
    }
    const auto fn = reinterpret_cast<FindAmmoSlotFn>(static_cast<uintptr_t>(fn_addr));
    const int slot = fn(reinterpret_cast<void*>(weapon_ptr), child_ammo_id);
    return slot >= 0;
}

uintptr_t FindCompatibleWeapon(uintptr_t owner_ptr, uint32_t child_ammo_id) {
    if (!IsReadableAddressRange(owner_ptr, kOwnerWeapon2Offset + sizeof(uint32_t))) {
        return 0;
    }
    const std::array<size_t, 3> direct_offsets = {
        kOwnerWeapon0Offset,
        kOwnerWeapon1Offset,
        kOwnerWeapon2Offset,
    };
    for (size_t offset : direct_offsets) {
        uint32_t wpn = 0;
        if (ReadU32Safe(owner_ptr + offset, wpn) && wpn != 0 &&
            WeaponAcceptsChildAmmo(wpn, child_ammo_id)) {
            return wpn;
        }
    }
    uint32_t mounted_obj = 0;
    if (ReadU32Safe(owner_ptr + kOwnerMountedObjOffset, mounted_obj) && mounted_obj != 0) {
        uint32_t sub_obj = 0;
        if (ReadU32Safe(static_cast<uintptr_t>(mounted_obj) + kMountedSubObjOffset, sub_obj) &&
            sub_obj != 0) {
            uint32_t mounted_wpn = 0;
            if (ReadU32Safe(static_cast<uintptr_t>(sub_obj) + kMountedWeaponOffset, mounted_wpn) &&
                mounted_wpn != 0 && WeaponAcceptsChildAmmo(mounted_wpn, child_ammo_id)) {
                return mounted_wpn;
            }
        }
    }
    return 0;
}

float Uniform01() {
    const uint32_t lo = static_cast<uint32_t>(std::rand() & 0x7FFF);
    const uint32_t hi = static_cast<uint32_t>(std::rand() & 0x7FFF);
    const uint32_t r30 = (hi << 15) | lo;
    return static_cast<float>(r30) * kRand30Inv;
}

void SetIdentityError(const std::string& msg) {
    g_error_buffer = msg;
    g_state.efp_identity_error = g_error_buffer.c_str();
}

} // namespace

// Called from naked stub when Projectile::Step hits class38 == 27 (edx == 0x12).
extern "C" void __cdecl Tow2bClass27Handler(void* proj, uint32_t dt_ms, uint32_t elapsed_ms) {
    if (!g_state.installed || !proj) return;
    const uintptr_t proj_addr = reinterpret_cast<uintptr_t>(proj);
    if (!IsReadableAddressRange(proj_addr, kProjStateFlagOffset + 1u)) return;

    const auto* proj_bytes = static_cast<const uint8_t*>(proj);
    if (proj_bytes[kProjStateFlagOffset] == 0x81u) return;

    const auto guidance = reinterpret_cast<GuidanceFn>(At(kGuidanceVa));
    const uint8_t should_fire = guidance(proj, dt_ms, elapsed_ms);
    if (should_fire == 0) return;

    // 0x00663AC0 computes flight trajectory into a local Vector3; explicitly
    // refresh the member aim vector (+0x190, preserving 0x006633C4 +4.0m) and
    // transition terminal state (+0x1A0 = 3) before staging EFP submunitions.
    const auto target_helper = reinterpret_cast<TargetPointHelperFn>(At(kTargetPointHelperVa));
    target_helper(proj, const_cast<uint8_t*>(proj_bytes + kProjMemberTargetVecOffset), 0u, 1u);

    uint32_t terminal_state = 3u;
    std::memcpy(const_cast<uint8_t*>(proj_bytes + kProjTerminalStateOffset),
                &terminal_state, sizeof(terminal_state));

    uint32_t owner_u32 = 0;
    std::memcpy(&owner_u32, proj_bytes + kProjOwnerOffset, sizeof(owner_u32));
    if (owner_u32 == 0) return;

    const uintptr_t weapon_ptr = FindCompatibleWeapon(owner_u32, g_state.child_host_ammo_id);
    if (weapon_ptr == 0) {
        AIO_LOG_WARN("[Tow2bRepair] TOW-2B flyover skipped EFP spawn: no weapon on owner 0x%08X accepts child ammo %u",
                     owner_u32, g_state.child_host_ammo_id);
        return;
    }

    float aim_x = 0.0f;
    float aim_y = 0.0f;
    float aim_z = 0.0f;
    std::memcpy(&aim_x, proj_bytes + kProjMemberTargetXOffset, sizeof(aim_x));
    std::memcpy(&aim_y, proj_bytes + kProjMemberTargetYOffset, sizeof(aim_y));
    std::memcpy(&aim_z, proj_bytes + kProjMemberTargetZOffset, sizeof(aim_z));

    uint32_t target_ref_0 = 0;
    uint32_t target_ref_1 = 0;
    uint32_t target_ref_2 = 0;
    std::memcpy(&target_ref_0, proj_bytes + kProjSourcePos1D0Offset, sizeof(target_ref_0));
    std::memcpy(&target_ref_1, proj_bytes + kProjSourcePos1D0Offset + 4u, sizeof(target_ref_1));
    std::memcpy(&target_ref_2, proj_bytes + kProjSourcePos1D8Offset, sizeof(target_ref_2));

    uint32_t parent_ammo_row = 0;
    std::memcpy(&parent_ammo_row, proj_bytes + kProjAmmoRowPtrOffset, sizeof(parent_ammo_row));

    const uintptr_t vec_vftable = At(kVector3VftableVa);
    std::array<Tow2bProjectileRequest, 2> pair{};
    for (auto& req : pair) {
        const float jitter_x = Uniform01() * kEfpSpreadSpan - kEfpSpreadHalf;
        const float jitter_y = Uniform01() * kEfpSpreadSpan - kEfpSpreadHalf;
        const float efp_x = aim_x + jitter_x;
        const float efp_y = aim_y + jitter_y;
        const float efp_z = aim_z - kEfpDropZOffset;

        req.owner = owner_u32;
        req.vec0_vftable = vec_vftable;
        req.start_x = aim_x;
        req.start_y = aim_y;
        req.start_z = aim_z;
        req.vec1_vftable = vec_vftable;
        req.aim_x = efp_x;
        req.aim_y = efp_y;
        req.aim_z = efp_z;
        req.target_ref_1d0 = target_ref_0;
        req.target_ref_1d4 = target_ref_1;
        req.target_ref_1d8 = target_ref_2;
        req.vec2_vftable = vec_vftable;
        req.end_x = efp_x;
        req.end_y = efp_y;
        req.end_z = efp_z;
        req.zero_40 = 0.0f;
        req.zero_44 = 0.0f;
        req.zero_48 = 0.0f;
        req.parent_ammo_row = parent_ammo_row;
        req.weapon_ptr = weapon_ptr;
        req.child_ammo_id = g_state.child_host_ammo_id;
        req.zero_58 = 0u;
    }

    {
        std::lock_guard<std::mutex> lock(g_queue_mutex);
        g_pending_requests.push_back(pair[0]);
        g_pending_requests.push_back(pair[1]);
        g_state.enqueued_count += 2u;
    }
}

extern "C" void __cdecl Tow2bFlushPending(void* combat_world) {
    if (!g_state.installed || !combat_world) return;
    std::vector<Tow2bProjectileRequest> local;
    {
        std::lock_guard<std::mutex> lock(g_queue_mutex);
        if (g_pending_requests.empty()) return;
        local.swap(g_pending_requests);
    }

    const auto create_projectile = reinterpret_cast<CreateProjectileFn>(At(kProjectileCreateVa));
    for (auto& req : local) {
        if (!IsReadableAddressRange(req.weapon_ptr, sizeof(uint32_t))) {
            AIO_LOG_WARN("[Tow2bRepair] Dropped pending EFP request with invalid weapon 0x%08X",
                         static_cast<uint32_t>(req.weapon_ptr));
            continue;
        }
        create_projectile(combat_world, &req);
        ++g_state.spawned_count;
    }
}

__declspec(naked) void Tow2bClass27Stub() {
    // Projectile::Step slot 5 entry: edi=Projectile*, ebx=dt_ms, esi=elapsed_ms, edx=class38-9.
    // Every branch returns to 0x006653AE (matching CMBS 0x0066CF0A common tail).
    __asm {
        cmp edx, 0x12
        jne pass_through
        pushad
        pushfd
        push esi
        push ebx
        push edi
        call Tow2bClass27Handler
        add esp, 12
        popfd
        popad
    pass_through:
        jmp dword ptr [g_tow2b_default_target]
    }
}

__declspec(naked) void Tow2bFlushStub() {
    // Intercepted before native queue empty check at 0x007A6C84 (edi = CombatWorld*).
    __asm {
        pushad
        pushfd
        push edi
        call Tow2bFlushPending
        add esp, 4
        popfd
        popad
        jmp dword ptr [g_flush_trampoline]
    }
}

bool InstallTow2bRepair(void* host_base_ptr) {
    UninstallTow2bRepair();
    if (g_slot_patched || g_drain_patched) {
        SetIdentityError("previous TOW-2B hook rollback incomplete; refusing reinstall");
        return false;
    }
    std::memset(&g_state, 0, sizeof(g_state));
    g_error_buffer.clear();

    const uintptr_t base = reinterpret_cast<uintptr_t>(host_base_ptr);
    if (base == 0) {
        SetIdentityError("null host image base");
        return false;
    }
    g_host_base = base;

    auto& table = ShadowTable::Instance();
    uint32_t parent_id = 0;
    uint32_t child_id = 0;
    const bool has_parent = table.ResolveHostAmmoIdBySourceId("CMBS", kSourceParentAmmoId, parent_id);
    const bool has_child = table.ResolveHostAmmoIdBySourceId("CMBS", kSourceChildAmmoId, child_id);
    g_state.parent_host_ammo_id = parent_id;
    g_state.child_host_ammo_id = child_id;

    if (!has_parent || !has_child) {
        char buf[192];
        std::snprintf(buf, sizeof(buf),
                      "missing CMBS TOW-2B source ammo identity (parent 474 -> %u, child 475 -> %u)",
                      parent_id, child_id);
        SetIdentityError(buf);
        return false;
    }

    uint32_t child_pkey = 0;
    if (table.GetNativeAmmoPersistentKeyById(child_id, child_pkey)) {
        g_state.child_persistent_key = child_pkey;
        if (child_pkey == 0u) {
            char buf[192];
            std::snprintf(buf, sizeof(buf),
                          "CMBS child EFP (475 -> host %u) has zero persistent_key",
                          child_id);
            SetIdentityError(buf);
            return false;
        }
        uint32_t expected_pkey = 0u;
        if (PakLoader::Instance().GetExpectedTow2bChildPersistentKey(expected_pkey) &&
            child_pkey != expected_pkey) {
            char buf[192];
            std::snprintf(buf, sizeof(buf),
                          "CMBS child EFP (475 -> host %u) persistent_key=%u != manifest expected %u",
                          child_id, child_pkey, expected_pkey);
            SetIdentityError(buf);
            return false;
        }
    }

    std::string coverage_err;
    if (!table.VerifyTow2bWeaponCoverage(g_host_base, parent_id, child_id, &coverage_err)) {
        SetIdentityError(coverage_err.empty() ? "TOW-2B weapon coverage failed" : coverage_err);
        return false;
    }

    // Capture the current Step slot-5 target so a rollback restores exactly the
    // value this install replaced. The host image is the published CMSF2 build,
    // so the displaced target itself is not re-compared against a fixed address.
    const uintptr_t slot_va = At(kStepJumpSlot5Va);
    const uintptr_t default_va = At(kStepDefaultVa);
    uint32_t current_slot_target = 0;
    if (!ReadU32Safe(slot_va, current_slot_target)) {
        AIO_LOG_ERROR("[Tow2bRepair] Cannot read the Step slot-5 target at 0x%08X",
                      static_cast<uint32_t>(slot_va));
        return false;
    }

    static const uint8_t kDrainMovEsi[kFrameDrainPatchBytes] = {
        0x8Bu, 0xB7u, 0x94u, 0xC7u, 0x00u, 0x00u
    };

    // Build executable trampoline for 0x007A6C84 (6-byte replay + JMP 0x007A6C8A).
    auto* tramp = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 16u, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    if (!tramp) {
        AIO_LOG_ERROR("[Tow2bRepair] VirtualAlloc failed for frame drain trampoline");
        return false;
    }
    std::memcpy(tramp, kDrainMovEsi, kFrameDrainPatchBytes);
    const uintptr_t resume_va = At(kFrameDrainResumeVa);
    const int32_t tramp_rel =
        static_cast<int32_t>(resume_va - (reinterpret_cast<uintptr_t>(tramp) + kFrameDrainPatchBytes + 5u));
    tramp[kFrameDrainPatchBytes] = 0xE9u;
    std::memcpy(tramp + kFrameDrainPatchBytes + 1u, &tramp_rel, sizeof(tramp_rel));
    FlushInstructionCache(GetCurrentProcess(), tramp, 16u);
    g_flush_trampoline = tramp;

    // Install end-of-frame drain detour first, then expose Step slot 5.
    const uintptr_t drain_va = At(kFrameDrainHookVa);
    std::memcpy(g_saved_drain_bytes.data(), reinterpret_cast<const void*>(drain_va),
                kFrameDrainPatchBytes);
    std::array<uint8_t, kFrameDrainPatchBytes> drain_patch{};
    const int32_t drain_rel =
        static_cast<int32_t>(reinterpret_cast<uintptr_t>(&Tow2bFlushStub) - (drain_va + 5u));
    drain_patch[0] = 0xE9u;
    std::memcpy(drain_patch.data() + 1u, &drain_rel, sizeof(drain_rel));
    drain_patch[5] = 0x90u;

    const PatchWriteOutcome drain_write =
        WriteProtectedBytes(drain_va, drain_patch.data(), drain_patch.size());
    if (!drain_write.ok()) {
        if (drain_write.bytes_written) {
            g_drain_patched = true;
            const PatchWriteOutcome drain_rollback =
                WriteProtectedBytes(drain_va, g_saved_drain_bytes.data(), kFrameDrainPatchBytes);
            if (drain_rollback.bytes_written) {
                g_drain_patched = false;
            } else {
                AIO_LOG_ERROR("[Tow2bRepair] Rollback of 0x007A6C84 failed; keeping trampoline resident");
            }
        }
        if (!g_drain_patched) {
            VirtualFree(tramp, 0u, MEM_RELEASE);
            g_flush_trampoline = nullptr;
        }
        AIO_LOG_ERROR("[Tow2bRepair] Failed to patch 0x007A6C84 end-of-frame drain hook");
        return false;
    }
    g_drain_patched = true;

    g_saved_slot_target = current_slot_target;
    g_tow2b_default_target = default_va;
    const uint32_t stub_addr = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(&Tow2bClass27Stub));
    const PatchWriteOutcome slot_write =
        WriteProtectedBytes(slot_va, &stub_addr, sizeof(stub_addr));
    if (!slot_write.ok()) {
        if (slot_write.bytes_written) {
            g_slot_patched = true;
            const uint32_t orig_slot = static_cast<uint32_t>(current_slot_target);
            const PatchWriteOutcome slot_rollback =
                WriteProtectedBytes(slot_va, &orig_slot, sizeof(orig_slot));
            if (slot_rollback.bytes_written) {
                g_slot_patched = false;
            } else {
                AIO_LOG_ERROR("[Tow2bRepair] Rollback of Step slot 5 failed");
            }
        }
        const PatchWriteOutcome drain_rollback =
            WriteProtectedBytes(drain_va, g_saved_drain_bytes.data(), kFrameDrainPatchBytes);
        if (drain_rollback.bytes_written) {
            g_drain_patched = false;
            VirtualFree(tramp, 0u, MEM_RELEASE);
            g_flush_trampoline = nullptr;
        } else {
            AIO_LOG_ERROR("[Tow2bRepair] Rollback of 0x007A6C84 failed during slot-5 abort; "
                          "keeping trampoline resident");
        }
        AIO_LOG_ERROR("[Tow2bRepair] Failed to patch Step slot 5");
        return false;
    }
    g_slot_patched = true;

    g_state.step_slot_patched = true;
    g_state.flush_hook_installed = true;
    g_state.installed = true;
    g_state.efp_identity_error = nullptr;

    AIO_LOG_INFO("[Tow2bRepair] Installed: slot5=0x%08X drain=0x%08X parent=%u (CMBS:474) child=%u (CMBS:475 pkey=%u)",
                 static_cast<uint32_t>(slot_va), static_cast<uint32_t>(drain_va),
                 parent_id, child_id, child_pkey);
    return true;
}

void UninstallTow2bRepair() {
    g_state.installed = false;
    if (g_host_base != 0) {
        if (g_slot_patched) {
            const uint32_t orig = static_cast<uint32_t>(g_saved_slot_target);
            const PatchWriteOutcome slot_rollback =
                WriteProtectedBytes(At(kStepJumpSlot5Va), &orig, sizeof(orig));
            if (slot_rollback.bytes_written) {
                g_slot_patched = false;
                g_state.step_slot_patched = false;
            } else {
                AIO_LOG_ERROR("[Tow2bRepair] Uninstall failed to restore Step slot 5");
            }
        }
        if (g_drain_patched) {
            const PatchWriteOutcome drain_rollback = WriteProtectedBytes(
                At(kFrameDrainHookVa), g_saved_drain_bytes.data(), kFrameDrainPatchBytes);
            if (drain_rollback.bytes_written) {
                g_drain_patched = false;
                g_state.flush_hook_installed = false;
            } else {
                AIO_LOG_ERROR("[Tow2bRepair] Uninstall failed to restore 0x007A6C84; keeping trampoline resident");
            }
        }
    }
    if (!g_drain_patched && g_flush_trampoline != nullptr) {
        VirtualFree(g_flush_trampoline, 0u, MEM_RELEASE);
        g_flush_trampoline = nullptr;
    }
    {
        std::lock_guard<std::mutex> lock(g_queue_mutex);
        g_pending_requests.clear();
    }
}

bool IsTow2bRepairInstalled() {
    return g_state.installed;
}

Tow2bRepairState GetTow2bRepairState() {
    return g_state;
}

} // namespace aio
