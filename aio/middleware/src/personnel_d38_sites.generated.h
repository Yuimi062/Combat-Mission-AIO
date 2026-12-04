// Generated from the authoritative CMSF2 v2.13 Ghidra Listing of every scalar
// operand that addresses the personnel D38 weapon-set table. Search method:
// whole-program instruction scan for operands containing "0xb272"; all 23
// matches are listed here with their exact captured instruction bytes.
//
// Native D38 geometry (re-confirmed from memory 2026-11-07): 402 physical rows
// of 0x38 bytes starting at key/id base VA 0x00B272C0. Each row is
// [u32 record id][0x34 payload], so the consumer payload base is 0x00B272C4:
//
//   physical +0x00 (consumer -0x04): record id 0..401; the dword after the last
//         row at 0x00B2CAB0 is 0, and the next independent float array starts at
//         0x00B2CAB4 (FUN_0070DDE0 0x0070DF04 reads [EDX*4+0x00B2CAB4]).
//   payload +0x00: heavy-weapon selector (title-local; preserved)
//   payload +0x04: signed 16-bit selector gate word
//   payload +0x08/+0x0C and +0x10/+0x14: two grenade (id, count) pairs; the
//         count at +0x0C/+0x14 is a signed 16-bit value, not an Ammo id
//   payload +0x18/+0x1C and +0x20/+0x24: two ammo (id, count) pairs
//   payload +0x28/+0x2C: attachment ids (title-local; preserved)
//   payload +0x30: Support record id (kind=2 support pair; 0 = proven empty)
//   payload +0x34: this is the NEXT physical row's leading record id, because a
//         0x38-byte consumer window overlaps one dword of the following row. It
//         is not a field, not a chain and not a semantic index: row i's window
//         reads record id i+1 (row 401 reads the 0 sentinel). Do not write or
//         interpret it as a chain. No analyzed consumer reads it.
//
// The earlier 401-row figure was the enumerated index maximum, not the native
// extent. 402 consumer windows from 0x00B272C4 cover
// [0x00B272C4,0x00B2CAB4), the exact range before the float array; the physical
// copy includes the 402 record ids and therefore starts at 0x00B272C0. The
// source producer's `row_chain_index` at consumer +0x34 is the same adjacent
// read: source consumer 0x00B66CB4 = physical 0x00B66CB0 + 4, so its +0x34
// lands on the next row's leading dword (index+1 for a 0-based id sequence).
//
// Consumers derive the row address as index*7*8 (56 bytes): FUN_006336A0 does
// `LEA ESI,[EAX*0x8] / SUB ESI,EAX` then `[ESI*0x8 + 0xB272C4]`, and
// FUN_006A2C10 does `LEA ESI,[EAX*0x8] / SUB ESI,EAX / SHL ESI,0x3`. The union
// installer therefore retargets the absolute operands below and keeps the same
// 0x38 stride. Deltas are relative to the physical key/id base 0x00B272C0, i.e.
// a payload-relative site keeps its consumer delta and adds 4.
//
// All 23 sites are read-only MOV/MOVSX/CMP/LEA operands; no instruction writes
// this table. Private rows are [union key/index][0x34 payload] at the same
// 0x38 stride, exactly like D40: the installer writes the union row index into
// the leading dword, and the private payload must not carry a chain value.
#pragma once
#include "native_table_rebase.h"

namespace aio {
inline constexpr NativeTableOperandSite kPersonnelD38OperandSites[] = {
    {0x00233736, 3, 7, 0x4, {0x8B, 0x0C, 0xF5, 0xC4, 0x72, 0xB2, 0x00}}, // VA 00633736 MOV ECX,dword ptr [ESI*0x8 + 0xb272c4]
    {0x0023374A, 3, 7, 0x34, {0x8B, 0x04, 0xF5, 0xF4, 0x72, 0xB2, 0x00}}, // VA 0063374A MOV EAX,dword ptr [ESI*0x8 + 0xb272f4]
    {0x0023391E, 3, 7, 0x4, {0x8B, 0x0C, 0xCD, 0xC4, 0x72, 0xB2, 0x00}}, // VA 0063391E MOV ECX,dword ptr [ECX*0x8 + 0xb272c4]
    {0x00233B66, 3, 7, 0x4, {0x8B, 0x0C, 0xF5, 0xC4, 0x72, 0xB2, 0x00}}, // VA 00633B66 MOV ECX,dword ptr [ESI*0x8 + 0xb272c4]
    {0x00233B7A, 3, 7, 0x34, {0x8B, 0x04, 0xF5, 0xF4, 0x72, 0xB2, 0x00}}, // VA 00633B7A MOV EAX,dword ptr [ESI*0x8 + 0xb272f4]
    {0x00233CB2, 3, 7, 0x4, {0x8B, 0x0C, 0xCD, 0xC4, 0x72, 0xB2, 0x00}}, // VA 00633CB2 MOV ECX,dword ptr [ECX*0x8 + 0xb272c4]
    {0x0029E3B0, 3, 7, 0x4, {0x8B, 0x0C, 0xCD, 0xC4, 0x72, 0xB2, 0x00}}, // VA 0069E3B0 MOV ECX,dword ptr [ECX*0x8 + 0xb272c4]
    {0x0029E54A, 3, 7, 0x4, {0x8B, 0x0C, 0xCD, 0xC4, 0x72, 0xB2, 0x00}}, // VA 0069E54A MOV ECX,dword ptr [ECX*0x8 + 0xb272c4]
    {0x002A2CE0, 2, 6, 0x34, {0x8B, 0x8E, 0xF4, 0x72, 0xB2, 0x00}}, // VA 006A2CE0 MOV ECX,dword ptr [ESI + 0xb272f4]
    {0x002A2D25, 3, 7, 0x8, {0x0F, 0xBF, 0x8E, 0xC8, 0x72, 0xB2, 0x00}}, // VA 006A2D25 MOVSX ECX,word ptr [ESI + 0xb272c8]
    {0x002A2D36, 2, 6, 0x1C, {0x8D, 0x80, 0xDC, 0x72, 0xB2, 0x00}}, // VA 006A2D36 LEA EAX,[EAX + 0xb272dc]
    {0x002A2E07, 2, 6, 0xC, {0x8D, 0x88, 0xCC, 0x72, 0xB2, 0x00}}, // VA 006A2E07 LEA ECX,[EAX + 0xb272cc]
    {0x002A2EE3, 2, 6, 0x2C, {0x8D, 0x80, 0xEC, 0x72, 0xB2, 0x00}}, // VA 006A2EE3 LEA EAX,[EAX + 0xb272ec]
    {0x002B5043, 2, 6, 0x2C, {0x8D, 0x9A, 0xEC, 0x72, 0xB2, 0x00}}, // VA 006B5043 LEA EBX,[EDX + 0xb272ec]
    {0x002B5092, 2, 6, 0x4, {0x8B, 0x89, 0xC4, 0x72, 0xB2, 0x00}}, // VA 006B5092 MOV ECX,dword ptr [ECX + 0xb272c4]
    {0x002B51D3, 2, 6, 0x34, {0x8B, 0x90, 0xF4, 0x72, 0xB2, 0x00}}, // VA 006B51D3 MOV EDX,dword ptr [EAX + 0xb272f4]
    {0x002B53B3, 3, 8, 0x8, {0x66, 0x83, 0xBA, 0xC8, 0x72, 0xB2, 0x00, 0x00}}, // VA 006B53B3 CMP word ptr [EDX + 0xb272c8],0x0
    {0x002B53D7, 2, 6, 0x4, {0x8B, 0x82, 0xC4, 0x72, 0xB2, 0x00}}, // VA 006B53D7 MOV EAX,dword ptr [EDX + 0xb272c4]
    {0x002B5550, 2, 6, 0x1C, {0x8D, 0xB2, 0xDC, 0x72, 0xB2, 0x00}}, // VA 006B5550 LEA ESI,[EDX + 0xb272dc]
    {0x002B570E, 2, 6, 0x4, {0x8B, 0x8E, 0xC4, 0x72, 0xB2, 0x00}}, // VA 006B570E MOV ECX,dword ptr [ESI + 0xb272c4]
    {0x002B58A9, 2, 6, 0x34, {0x8B, 0x89, 0xF4, 0x72, 0xB2, 0x00}}, // VA 006B58A9 MOV ECX,dword ptr [ECX + 0xb272f4]
    {0x002B59A8, 2, 6, 0xC, {0x8D, 0x88, 0xCC, 0x72, 0xB2, 0x00}}, // VA 006B59A8 LEA ECX,[EAX + 0xb272cc]
    {0x00303FC1, 2, 7, 0x2C, {0x83, 0xB8, 0xEC, 0x72, 0xB2, 0x00, 0x00}}, // VA 00703FC1 CMP dword ptr [EAX + 0xb272ec],0x0
};
} // namespace aio
