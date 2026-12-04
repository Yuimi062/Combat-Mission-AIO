// Generated from the authoritative CMSF2 v2.13 Ghidra decoded-instruction scan of
// every operand whose constant falls inside the Ammo counter-category table span
// [0x00ADA804, 0x00ADAD63]. Geometry (host image, span read): 38 rows x 0x24 at
// physical base 0x00ADA804; row +0x00 Name index, +0x04/+0x05/+0x06 flag bytes,
// +0x07 the NUL-terminated icon string, +0x20 the UI tail (not a successor).
// The appended row 38 starts at 0x00ADAD5C.
//
// The two UI loops in FUN_007311e0 walk the table:
//   MOV EAX,0x00ADA82D / CMP byte [EAX],0 / ADD EAX,0x24 / CMP EAX,0x00ADAD61 / JL
//   MOV EAX,0x00ADA82F / ... [EAX-1],[EAX-2] ... / CMP EAX,0x00ADAD63 / JL
// i.e. both scan starts are row 1 +0x05 and row 1 +0x07 and therefore table
// operands: with a union they must move with it. 0x00732B07 reads the flag byte
// of the category row (EAX = Ammo+0x58 category, LEA EAX,[EAX+EAX*8] then
// [EAX*4+base+6] = row(category)+0x06), so it moves too.
//
// The two end bounds sit past the native table (native_bytes 0x558 + 5 / + 7)
// and are rebased by InstallUnionTable's generic at-or-past-the-end rule to
// entry_count*0x24 + 5 / + 7. The earlier two-site version of this header kept
// the scan starts native and would have left the loop reading the old table
// while the bound pointed into the union.
#pragma once
#include "native_table_rebase.h"

namespace aio {
inline constexpr NativeTableOperandSite kAmmoCounterOperandSites[] = {
    {0x00332B07, 4, 8, 0x00000006, {0x80, 0x3C, 0x85, 0x0A, 0xA8, 0xAD, 0x00, 0x00}}, // FUN_007311e0: CMP byte ptr [EAX*0x4 + 0xada80a],0x0 (row +0x06; EAX = category*9)
    {0x00332E28, 1, 5, 0x00000029, {0xB8, 0x2D, 0xA8, 0xAD, 0x00}}, // FUN_007311e0: MOV EAX,0xada82d (scan start: row 1 +0x05)
    {0x00332E41, 1, 5, 0x0000055D, {0x3D, 0x61, 0xAD, 0xAD, 0x00}}, // FUN_007311e0: CMP EAX,0xadad61 (scan end: native_bytes + 5)
    {0x00332EA9, 1, 5, 0x0000002B, {0xB8, 0x2F, 0xA8, 0xAD, 0x00}}, // FUN_007311e0: MOV EAX,0xada82f (scan start: row 1 +0x07)
    {0x003331F5, 1, 5, 0x0000055F, {0x3D, 0x63, 0xAD, 0xAD, 0x00}}, // FUN_007311e0: CMP EAX,0xadad63 (scan end: native_bytes + 7)
};
} // namespace aio
