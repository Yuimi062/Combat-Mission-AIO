#pragma once

#ifndef AIO_PRIMARY_PRIVATE_ROUTE_H
#define AIO_PRIMARY_PRIVATE_ROUTE_H

#include <cstddef>
#include <cstdint>

namespace aio {

// ---------------------------------------------------------------------------
// Exact private primary reference domain (class-1 factory FUN_005be870).
//
// The primary table is 118 native rows x 0x200 at 0x00BF3D40; the pack's private
// rows are appended after them. A private reference is the exact 16-bit value
//
//     tag = 0x8000 + (physical_ordinal - 118)
//
// and nothing else. The station descriptor stores the tag zero-extended
// (0x00008004); the class-1 consumers may load the same value through a signed
// int16 (0xFFFF8004). Both forms are accepted; a wider value whose low 16 bits
// happen to match is NOT a tag. Range tests are never used: a selector such as
// 0x8004 that is not in this exact table is refused instead of being fed to the
// native alias/chain layer (0x00AD9364 + (0x8004-0x85)*0x278 is out of bounds).
//
// This module is deliberately free of hook/windows dependencies so the offline
// acceptance harness can compile it against the real prepared ShadowTable rows
// and exercise the same resolution/store contract the detours use at runtime.
// ---------------------------------------------------------------------------
constexpr uint32_t kPrivatePrimaryTagBase = 0x8000u;
// READER_OBSERVED_NATIVE_PRIMARY_ROWS in shadow_table.h; private rows start here.
constexpr uint32_t kPrivatePrimaryFirstOrdinal = 118u;
// Stub-level refusal marker, used by exactly one detour: HK-PRD-06's availability
// selector returns it so its stub answers "availability 0" (the consumer's own
// not-available domain, no row indexed) instead of entering the native body with
// a tag. Every other hook fails the call with 0xE0A10001 instead of returning a
// value: the factory and FUN_005B6980 have no error return and their callers
// construct/index with whatever comes back, so an ordinal, a leaf id or native
// empty row 0 would all name a real weapon that the request did not ask for.
constexpr uint32_t kPrivatePrimaryRefusedOrdinal = 0xFFFFFFFFu;
// Object bytes required by the identity store: u32 at +0x5C and u32 at +0x60.
constexpr size_t kPrivatePrimaryIdentityBytes = 0x64;

// ---------------------------------------------------------------------------
// Private weapon leaf id band.
//
// The two native functions that own this domain, byte-verified from
// "CM Shock Force 2.exe" (file bytes, image base 0x400000):
//
//   FUN_0069E2B0 (0x0069E2B0, D38 weapon-set list expander)
//       51 89 0C 24 53        PUSH ECX / MOV [ESP],ECX / PUSH EBX
//       8B DA                 MOV EBX,EDX            (EDX = output vector)
//       81 F9 84 00 00 00     CMP ECX,0x84
//       7D 25                 JGE 0x0069E2E4         (weapon-set block domain)
//       85 C9 / 74 63         TEST ECX,ECX / JZ 0x0069E326   (0 = empty)
//       8B 43 04 3B 43 08 74 09 89 08 83 43 04 04   leaf append (or grow 0x4E7D00)
//   so the append domain is ECX in [1,0x84); ECX = 0x84 and every higher value
//   takes the 0x00AD9364 + (id-0x85)*0x278 block walk (0x84 itself indexes
//   block -1, i.e. reads the alias/block boundary, not a row).
//
//   FUN_0069E330 (0x0069E330, the only caller; reads D38 payload +0x00 at
//   0x0069E3B0 and hands it to the expander). Each expanded id is mapped to two
//   primary rows: id <= 0x76 names primary row `id` directly; any id > 0x76 is
//   an index into the 12-byte compound table at 0x00AD8D28 (lo row at +0,
//   hi row at +4) and both rows are passed to FUN_006406B0. The compared field
//   is the row's +0x08 packed weapon-class token, NOT the row identity: when
//   both rows' +0x08 read 0 the first pass terminates at 0x0069E44E and inserts
//   nothing (the authored "this row contributes no class" encoding).
//
// A converted D38 row ships the reserved private reference tag
// 0x8000+(ordinal-118) at +0x00, and its physical primary ordinal (118 + i) is
// a *primary row*, never a weapon id: feeding the ordinal to the expander makes
// 159 look like weapon-set block 26 (0x00AD9364 + 26*0x278) instead of row 159,
// and ordinals 118..131 would be read as the native alias ids 0x76..0x83 and
// silently name native rows. The private route therefore gives every prepared
// private row its own leaf id in [0x100, 0x100+N), above every id the native
// expander can emit, and the installer redirects every alias-table operand in
// the image to a private copy of the 12-byte table whose private entries are
// {lo = physical ordinal, hi = 0}. HK-PRD-08 enters the expander's leaf-append
// body directly with that id, so the native block dispatch is never consulted
// for a private selector.
constexpr uint32_t kPrivateWeaponLeafIdBase = 0x100u;

// 0 when the ordinal is not a prepared private primary row, otherwise the weapon
// id that names it inside the extended alias table.
uint32_t MakePrivateWeaponLeafId(uint32_t ordinal);

// Highest private leaf id + 1 (the alias table entry count the installer must
// allocate). 0 when no private row was prepared.
size_t GetPrivateWeaponLeafIdLimit();

// Builds the exact table from the primary row count that was actually prepared
// (GetPrimaryRowCount()). Rows <= 118 leave the route disabled with an empty
// table. Returns false if the table allocation fails or the private row count
// exceeds the 16-bit tag domain (0x8000 entries).
bool PreparePrivatePrimaryRoute(size_t primary_row_count);

size_t GetPrivatePrimaryRouteEntryCount();

// True when the value has one of the two accepted 16-bit tag shapes.
bool IsPrivatePrimaryTagShape(uint32_t selector);

// 0 when not ready, not a tag shape, or not registered. Otherwise the physical
// ordinal (>= 118) of the prepared private row.
uint32_t ResolvePrivatePrimaryTag(uint32_t selector);

// True when the ordinal is one of the prepared private rows.
bool IsPrivatePrimaryOrdinal(uint32_t ordinal);

// Writes the resolved identity to object +0x5C and the secondary primary row to
// +0x60. ordinal must be one of the prepared private rows; secondary is either
// 0 (single-primary selector: the native <0x77 rule) or another prepared private
// primary row. Anything else (including 0 as the primary) is refused without
// touching the object. object_size is the minimum allocation size the caller
// knows.
bool StorePrivatePrimaryIdentity(void* object, size_t object_size, uint32_t ordinal,
                                 uint32_t secondary);

// Bounded once-per-row logging gates. Each returns true exactly once per row
// after Prepare; the vectors are sized to the prepared row count, so runtime
// logging cannot grow without bound and no allocation happens per call.
bool MarkPrivatePrimaryResolutionLogged(uint32_t ordinal);
bool MarkPrivatePrimaryStoredLogged(uint32_t ordinal);
// Separate mask, so the selector-domain hand-off at HK-PRD-05U logs once per row
// even when the resolution and identity lines for that row already fired.
bool MarkPrivatePrimaryHandoffLogged(uint32_t ordinal);
// Separate mask, so the Gun+0x60 secondary physical-row factory route at HK-PRD-00
// logs once per row even when resolution/identity/handoff already fired.
bool MarkPrivatePrimarySecondaryFactoryLogged(uint32_t ordinal);
void ResetPrivatePrimaryLogGates();

} // namespace aio

#endif // AIO_PRIMARY_PRIVATE_ROUTE_H
