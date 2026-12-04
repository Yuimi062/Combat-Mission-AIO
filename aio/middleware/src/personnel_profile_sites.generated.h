// Generated from the authoritative Ghidra Listing of the four scalar operands
// that address the CMSF2 profile table base VA 0x00B6CE50 and its fallback end
// VA 0x00B728B0. Native geometry: 24 rows x 0x3C4; profile row N is at
// base + N*0x3C4. The fallback end is exactly base + 24*0x3C4 and is rebased by
// the installer's at-or-past-the-end rule to the union end. The operands at
// 0x00B728B8/0x00B728BC are fields of the next table (FUN_006D72F0/006D7E10),
// not profile rows, and are deliberately excluded.
#pragma once
#include "native_table_rebase.h"

namespace aio {
inline constexpr NativeTableOperandSite kPersonnelProfileOperandSites[] = {
    {0x0029D61A, 1, 5, 0x0, {0xBE, 0x50, 0xCE, 0xB6, 0x00}}, // VA 0069D61A MOV ESI, 0xb6ce50
    {0x0029D655, 2, 6, 0x5A60, {0x81, 0xFE, 0xB0, 0x28, 0xB7, 0x00}}, // VA 0069D655 CMP ESI, 0xb728b0
    {0x0029E571, 2, 6, 0x0, {0x81, 0xC1, 0x50, 0xCE, 0xB6, 0x00}}, // VA 0069E571 ADD ECX, 0xb6ce50
    {0x002A025F, 2, 6, 0x0, {0x81, 0xC1, 0x50, 0xCE, 0xB6, 0x00}}, // VA 006A025F ADD ECX, 0xb6ce50
    {0x002B5B60, 2, 6, 0x0, {0x81, 0xC1, 0x50, 0xCE, 0xB6, 0x00}}, // VA 006B5B60 ADD ECX, 0xb6ce50
};
} // namespace aio
