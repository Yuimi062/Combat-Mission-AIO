// Generated from the authoritative CMSF2 v2.13 Ghidra decoded-instruction scan of
// every operand whose constant falls inside the Ammo model-view consumer span
// [0x00AD9854, 0x00AD9D54). Host-image span read: physical row i is
//   0x00AD9850 + i*0x28 = [u32 row index][u32 kind][32-byte NUL token]
// so the consumer kind column is 0x00AD9854 (+0x04) and the token column is
// 0x00AD9858 (consumer +0x04). The 32 native rows end at 0x00AD9D50, whose dword
// is the row-32 index sentinel 0; the next structure starts at 0x00AD9D54
// (dword 0x64). The dword a consumer would read at row +0x24 is the NEXT
// physical row's index (row 31 reads the sentinel), not a fourth field: no
// captured instruction reads it.
//
// Five exact disp32 operands read the kind column (+0x00: kind gates) or the
// token column (+0x04); the row index is pre-multiplied by 5 (EAX*8 reaches
// row*0x28), so only the base needs retargeting. The union base is the consumer
// base 0x00AD9854, and private rows use the same consumer view (kind +0x00,
// token +0x04, 4 trailing pad bytes) in union order from row 32.
#pragma once
#include "native_table_rebase.h"

namespace aio {
inline constexpr NativeTableOperandSite kAmmoModelViewOperandSites[] = {
    {0x001B2E53, 3, 7, 0x00000000, {0x8B, 0x04, 0xC5, 0x54, 0x98, 0xAD, 0x00}}, // FUN_005b2e40: MOV EAX,[EAX*8+0xad9854] (kind)
    {0x001B46B4, 3, 8, 0x00000000, {0x83, 0x3C, 0xC5, 0x54, 0x98, 0xAD, 0x00, 0x03}}, // FUN_005b42c0: CMP dword ptr [EAX*8+0xad9854],0x3 (kind)
    {0x001B51E7, 3, 8, 0x00000000, {0x83, 0x3C, 0xFD, 0x54, 0x98, 0xAD, 0x00, 0x03}}, // FUN_005b5190: CMP dword ptr [EDI*8+0xad9854],0x3 (kind)
    {0x001B5207, 3, 7, 0x00000004, {0x8D, 0x0C, 0xFD, 0x58, 0x98, 0xAD, 0x00}}, // FUN_005b5190: LEA ECX,[EDI*8+0xad9858] (token)
    {0x001BBAF3, 3, 7, 0x00000000, {0x8B, 0x04, 0xC5, 0x54, 0x98, 0xAD, 0x00}}, // FUN_005bbae0: MOV EAX,[EAX*8+0xad9854] (kind)
};
} // namespace aio
