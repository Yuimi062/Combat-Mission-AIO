// Generated from the authoritative ReferenceManager inventory
// aio/analysis/porting_wave55_native_cmsf2.json,
// .appearance_native_0xff0_operand_inventory.references (37 references, no cap),
// plus the reader end sentinel from .appearance_native_reader_boundary_operands.
//
// Native appearance geometry: 59 rows x 0xFF0 at VA 0x00B2D440, physical range
// [0x00B2D440, 0x00B68090). The key column is row+0x04; FUN_0069F860 starts its
// key scan at 0x00B2D444 and compares the walking key pointer to 0x00B68094 =
// base + 59*0xFF0 + 4. The last site below carries delta native_bytes + 4, which
// the installer maps to union_bytes + 4. Only instructions with an exact scalar
// operand equal to the target are listed; register-relative reads derive from
// these bases and need no separate patch. The 0x14-byte selector table at
// 0x00ADD4A4 (36 entries, reader range [0x00ADD4A4,0x00ADD774)) is a separate
// table; this header does not patch it.
#pragma once
#include "native_table_rebase.h"

namespace aio {
inline constexpr NativeTableOperandSite kPersonnelAppearanceOperandSites[] = {
    {0x0029DC99, 2, 6, 0x8, {0x8B, 0x87, 0x48, 0xD4, 0xB2, 0x00}}, // VA 0069DC99 MOV EAX,dword ptr [EDI + 0xb2d448]
    {0x0029DD22, 2, 6, 0x8, {0x8B, 0x87, 0x48, 0xD4, 0xB2, 0x00}}, // VA 0069DD22 MOV EAX,dword ptr [EDI + 0xb2d448]
    {0x0029DDB2, 2, 6, 0x8, {0x8B, 0x87, 0x48, 0xD4, 0xB2, 0x00}}, // VA 0069DDB2 MOV EAX,dword ptr [EDI + 0xb2d448]
    {0x0029E5B2, 2, 6, 0x14C, {0x8B, 0x81, 0x8C, 0xD5, 0xB2, 0x00}}, // VA 0069E5B2 MOV EAX,dword ptr [ECX + 0xb2d58c]
    {0x0029E7E8, 2, 6, 0x0, {0x81, 0xC1, 0x40, 0xD4, 0xB2, 0x00}}, // VA 0069E7E8 ADD ECX,0xb2d440
    {0x002A00FD, 1, 5, 0x4, {0xB8, 0x44, 0xD4, 0xB2, 0x00}}, // VA 006A00FD MOV EAX,0xb2d444
    {0x002A010C, 1, 5, 0x3AC54, {0x3D, 0x94, 0x80, 0xB6, 0x00}}, // VA 006A010C CMP EAX,0xb68094
    {0x002A097A, 2, 6, 0x0, {0x81, 0xC1, 0x40, 0xD4, 0xB2, 0x00}}, // VA 006A097A ADD ECX,0xb2d440
    {0x002A0ECA, 2, 6, 0x8, {0x8B, 0x80, 0x48, 0xD4, 0xB2, 0x00}}, // VA 006A0ECA MOV EAX,dword ptr [EAX + 0xb2d448]
    {0x002A1151, 2, 6, 0x4C, {0x81, 0xC2, 0x8C, 0xD4, 0xB2, 0x00}}, // VA 006A1151 ADD EDX,0xb2d48c
    {0x002A11B3, 2, 6, 0x10C, {0x81, 0xC2, 0x4C, 0xD5, 0xB2, 0x00}}, // VA 006A11B3 ADD EDX,0xb2d54c
    {0x002A11D3, 2, 6, 0xC, {0x81, 0xC2, 0x4C, 0xD4, 0xB2, 0x00}}, // VA 006A11D3 ADD EDX,0xb2d44c
    {0x002A128D, 1, 5, 0x0, {0x05, 0x40, 0xD4, 0xB2, 0x00}}, // VA 006A128D ADD EAX,0xb2d440
    {0x002A1B34, 3, 7, 0x4, {0x0F, 0xB7, 0x80, 0x44, 0xD4, 0xB2, 0x00}}, // VA 006A1B34 MOVZX EAX,word ptr [EAX + 0xb2d444]
    {0x002A3092, 2, 6, 0x150, {0x8D, 0x80, 0x90, 0xD5, 0xB2, 0x00}}, // VA 006A3092 LEA EAX,[EAX + 0xb2d590]
    {0x002B5B71, 2, 6, 0x14C, {0x8B, 0x80, 0x8C, 0xD5, 0xB2, 0x00}}, // VA 006B5B71 MOV EAX,dword ptr [EAX + 0xb2d58c]
};

// FUN_0069F860's found-index fallback bound is an imm8 (83 F9 3B, CMP ECX,0x3B).
// It must accept the appended indices 59..entry_count-1, otherwise a private
// key match is forced to the fallback row. Width 1 is explicit: the native
// instruction has no room for a wider immediate. The CPU sign-extends this
// byte, so the in-place write is only correct for entry_count <= 0x7F; the
// installer switches to its 32-bit stub above that. This header is kept as the
// exact native imm8 site record, not as a 255-row capability claim.
inline constexpr NativeTableImmediateSite kPersonnelAppearanceByteBoundSites[] = {
    {0x002A011F, 2, 3, 0x3B, {0x83, 0xF9, 0x3B}, 1}, // VA 006A011F CMP ECX,0x3B
};
} // namespace aio
