#pragma once

#ifndef AIO_TOW2B_REPAIR_H
#define AIO_TOW2B_REPAIR_H

#include <stdint.h>

namespace aio {

// Direct-chain runtime repair for TOW-2B (class38 == 27) in CMSF2 v2.13:
//
// 1. Intercepts Projectile::Step switch slot 5 (0x00665A94) when
//    class38 - 9 == 0x12 (class38 == 27):
//    - Calls native top-attack flight guidance 0x00663AC0.
//    - When 0x00663AC0 returns AL != 0, refreshes the projectile's member aim
//      point via 0x00663140(projectile + 0x190, 0, 1) (preserving 0x006633C4
//      +4.0m) and writes projectile + 0x1A0 = 3.
//    - Resolves a compatible Weapon* carrying the child EFP ammo id and
//      stages two complete 0x5C Projectile init requests.
//    - Always returns to the common Step tail 0x006653AE (matching CMBS).
//
// 2. Intercepts end-of-frame drain at 0x007A6C84 (before the native empty check
//    0x007A6C90), replays the overwritten 6-byte MOV ESI,[EDI+0xC794], and
//    unconditionally drains staged 0x5C requests via native 0x007ABCE0.
//
// Before patching a byte, resolves (CMBS, 474) parent and (CMBS, 475) child
// EFP host ammo ids from ShadowTable (using persistent key 677 only as a
// consistency cross-check) and verifies that every installed Primary and
// Smallarm weapon row carrying parent carries child with positive velocity.

struct Tow2bRepairState {
    bool installed;
    bool step_slot_patched;
    bool flush_hook_installed;
    uint32_t parent_host_ammo_id;
    uint32_t child_host_ammo_id;
    uint32_t child_persistent_key;
    uint32_t enqueued_count;
    uint32_t spawned_count;
    const char* efp_identity_error;
};

bool InstallTow2bRepair(void* host_base);
void UninstallTow2bRepair();
bool IsTow2bRepairInstalled();
Tow2bRepairState GetTow2bRepairState();

} // namespace aio

#endif // AIO_TOW2B_REPAIR_H
