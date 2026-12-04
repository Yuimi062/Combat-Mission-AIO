// Generated from the authoritative Ghidra scan of the eight smallarm row-count
// bounds. Every site is `CMP <row>,0x1F` where the native table has 31 rows
// (0..30): FUN_005bab00 (global row floor 0xE9D530 and its per-row increment),
// FUN_005bbb20 (row < 0x1F), FUN_005bc190 (row < 0x1F), FUN_005bea30
// (row <= 0x1F), FUN_006b5000, FUN_00757b80 and FUN_0069E330 (the crew-row
// equipment consumer: `v12 = D40 row +0x18; if (v12 < 0x1F) append
// smallarm row v12`). The FUN_0069E330 compare was first missed because the
// crew-definition/D38/D40 operand sites were enumerated separately; without it
// a converted crew slot whose D40 row names an appended smallarm row (row 31+)
// silently yields no weapon even though the union installed the row.
// All eight are imm8 and the union grows the comparison value by the
// private-row count, i.e. entry_count.
// InstallPersonnelSmallArmTableUnion refuses entry_count > 0x7F because the
// native encoding is `83 /7 ib` and cannot take a wider immediate in place.
#pragma once
#include "native_table_rebase.h"

namespace aio {
inline constexpr NativeTableImmediateSite kPersonnelSmallArmRowBoundSites[] = {
    {0x001BAB03, 6, 7, 0x1F, {0x83, 0x3D, 0x30, 0xD5, 0xE9, 0x00, 0x1F}, 1}, // CMP dword ptr [0x00e9d530],0x1f
    {0x001BAC79, 2, 3, 0x1F, {0x83, 0xF8, 0x1F}, 1},                         // CMP EAX,0x1f
    {0x001BBB23, 2, 3, 0x1F, {0x83, 0xF8, 0x1F}, 1},                         // CMP EAX,0x1f (row < 31)
    {0x001BCD8F, 6, 7, 0x1F, {0x83, 0xBD, 0x48, 0xFF, 0xFF, 0xFF, 0x1F}, 1}, // CMP dword ptr [EBP + 0xffffff48],0x1f (row < 31)
    {0x001BEA5D, 2, 3, 0x1F, {0x83, 0xFF, 0x1F}, 1},                         // CMP EDI,0x1f (row <= 31)
    {0x002B5185, 2, 3, 0x1F, {0x83, 0xF9, 0x1F}, 1},                         // CMP ECX,0x1f
    {0x00357E7D, 2, 3, 0x1F, {0x83, 0xFE, 0x1F}, 1},                         // CMP ESI,0x1f
    // FUN_0069E330 (crew-definition -> D40 -> smallarm): `cmp eax,0x1F; jge skip`
    // right after the D40 +0x18 read. This is the compare that decides whether
    // the crew's equipment row contributes a weapon at all, so an appended
    // smallarm row (>= 31) was unreachable from every converted crew slot.
    {0x0029E460, 2, 3, 0x1F, {0x83, 0xF8, 0x1F}, 1},                         // CMP EAX,0x1f
};
} // namespace aio
