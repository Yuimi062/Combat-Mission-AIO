#pragma once

#ifndef AIO_GUN_PRIMARY_CAPABILITY_H
#define AIO_GUN_PRIMARY_CAPABILITY_H

#include <cstddef>
#include <cstdint>

namespace aio {

// ---------------------------------------------------------------------------
// CMBS Gun primary capability, ported onto the CMSF2 Gun receiver for the
// appended private primary rows only.
//
// Source (cmbs_unpacked.exe), Gun vtables 0x00B9C2BC (base) / 0x00B9C700
// (class-1 factory case 3), all cells and bodies captured from the real image
// (aio/.tmp/toolchain-batch6-primary-methods/results/cmbs/tasks/
//  cmbs-gun-target-056.json = +0xE0, ...-086.json = +0x158):
//
//   +0xE0  FUN_005BF540
//          56 8B F1 8B 06 8B 80 F8 00 00 00 FF D0 84 C0 74 14
//          69 46 64 D8 02 00 00 80 B8 78 AA BF 00 00 74 04 B0 01 5E C3
//          32 C0 5E C3
//          => ( this->vfn[+0xF8](this) != 0 ) && row(this+0x64)[+0x1C8] != 0
//          (0x00BFAA78 - row base 0x00BFA8B0 = 0x1C8)
//
//   +0x158 FUN_005BF380   (float10 in ST0)
//          51 69 51 64 D8 02 00 00 F3 0F 10 82 68 AA BF 00
//          0F 2E 05 90 E4 BA 00 F3 0F 11 04 24 9F F6 C4 44 7B 0B
//          D9 04 24 D8 0D 24 E8 BA 00 59 C3
//          80 BA 78 AA BF 00 00 74 0D
//          8B 01 8B 80 54 01 00 00 83 C4 04 FF E0
//          F3 0F 10 82 0C AA BF 00 ... (local formula, double pi/12)
//          UCOMISS v,0.0f / LAHF / TEST AH,0x44 / JNP ordered_equal only
//          (ordered non-equal and unordered/NaN both have even parity and fall
//           through to the multiply), so:
//          v != 0.0f (and unordered/NaN) -> (float10)v * 0.017453292f
//          ordered equal:
//            row[+0x1C8] != 0 -> tail call this->vfn[+0x154]()
//            otherwise        -> local formula with double 0.26179938577115536
//
//   +0x154 FUN_005BF330   same local formula, double 0.7853981573134661
//   +0xF8  FUN_005BDCB0   idx=[this+0x64]; idx<=0 -> 0; else row+0x180 byte != 0
//
// Host (CM Shock Force 2.exe), Gun vtables 0x00B9A534 (base) / 0x00B998D0
// (constructed object), all cells and bodies captured from the real image:
//
//   +0xE0  0x004736A0  32 C0 C3  (XOR AL,AL / RET). The same address is
//                      installed at +0x4C/+0x80/+0x8C/+0xCC/+0x16C/+0x170/
//                      +0x17C/+0x180/+0x18C of the base vtable (the derived
//                      vtable overrides +0x16C..+0x18C), so the shared function
//                      body is never patched.
//   +0xF8  FUN_005B7B10  idx=[this+0x5C]; idx<=0 -> 0; else row+0x180 byte != 0
//   +0x158 FUN_005B9120  the same two arithmetic paths (bit-identical constants
//                        0x3C8EFA35, 0x42D17B44, 0x42DF587D, 0x3D902D6F,
//                        0x3FD0C15236000000) but no +0x1C8 read and no +0x154
//                        dispatch.
//   +0x154 FUN_005B90D0  the 0.7853981573134661 formula.
//
// Every absolute operand of those three bodies is a HIGHLOW base relocation and
// the +0x1B8/+0x15C/+0x180 operands are also three of the 141 primary-table
// sites that InstallPrimaryTableRebase rewrites onto the installed union. This
// module therefore verifies each body as: fixed opcode bytes exactly, image
// constants equal to their ASLR-relocated address, and primary-table operands
// equal to `primary_rows + row_delta` of the table handed in. A build whose
// bodies still read the native table is refused ("primary-union-not-installed")
// because the native +0xF8/+0x154/+0x158 would then reach appended rows through
// the wrong base.
//
// Scope: the CMBS primary table is 56 rows; CMSF2's native reader table is 118
// rows. The pack appends its converted CMBS rows after the native 118-row
// prefix of the installed primary union (ShadowTable::PreparePrimaryRows +
// InstallPrimaryTableRebase). Only those appended rows carry CMBS source
// identity. Therefore this module:
//
//   * refuses to install when the bound table has no appended row
//     (`row_count <= kGunPrimaryNativeRows` -> "no-private-rows"), and the
//     production entry refuses when no union was installed
//     ("primary-union-missing"), so a pack without private primary rows leaves
//     every Gun object's behaviour native;
//   * installs exactly four vtable cells (the +0xE0 and +0x158 cells of the
//     base and derived Gun vtables) and nothing else;
//   * keeps every native row (index < 118) on the original behaviour: +0xE0
//     returns the constant-false thunk's 0 without consulting the gate or the
//     row byte, and +0x158 calls the original FUN_005B9120. This is what keeps
//     the host's own flagged rows 109/110 unchanged even though they carry
//     +0x1C8 = 1;
//   * applies the source predicate / dispatch only to appended rows
//     (118 <= index < row_count). The flag byte itself is never rewritten, so
//     the private row keeps the converted source value.
//
// Row coordinates on each side are the immediates of the real functions
// (source 0x00bfaa68 / 0x00bfaa0c / 0x00bfaa78 against row base 0x00BFA8B0;
// host 0x00bf3ef8 / 0x00bf3e9c against row base 0x00BF3D40), not the
// crosswalk's +0xD8 field-shift rule.
// ---------------------------------------------------------------------------

// Host VAs (preferred base 0x00400000).
constexpr uint32_t kGunPrimaryHostE0ThunkRva = 0x004736A0;
constexpr uint32_t kGunPrimaryHostF8Rva = 0x005B7B10;
constexpr uint32_t kGunPrimaryHost154Rva = 0x005B90D0;
constexpr uint32_t kGunPrimaryHost158Rva = 0x005B9120;
constexpr uint32_t kGunPrimaryHostVtableBaseRva = 0x00B9A534;
constexpr uint32_t kGunPrimaryHostVtableDerivedRva = 0x00B998D0;
constexpr uint32_t kGunPrimaryVtableE0Slot = 0x0E0;
constexpr uint32_t kGunPrimaryVtable158Slot = 0x158;
constexpr uint32_t kGunPrimaryHostVtableE0BaseCell = kGunPrimaryHostVtableBaseRva + kGunPrimaryVtableE0Slot;
constexpr uint32_t kGunPrimaryHostVtable158BaseCell = kGunPrimaryHostVtableBaseRva + kGunPrimaryVtable158Slot;
constexpr uint32_t kGunPrimaryHostVtableE0DerivedCell =
    kGunPrimaryHostVtableDerivedRva + kGunPrimaryVtableE0Slot;
constexpr uint32_t kGunPrimaryHostVtable158DerivedCell =
    kGunPrimaryHostVtableDerivedRva + kGunPrimaryVtable158Slot;
// Native primary table geometry and the object fields the receiver uses.
constexpr uint32_t kGunPrimaryNativeTableRva = 0x00BF3D40;
constexpr uint32_t kGunPrimaryNativeStride = 0x200;
constexpr uint32_t kGunPrimaryRowIndexOffset = 0x5C;
constexpr uint32_t kGunPrimaryRowFlag1C8 = 0x1C8;
constexpr uint32_t kGunPrimaryRowAngle1B8 = 0x1B8;
constexpr uint32_t kGunPrimaryRowAngle15C = 0x15C;
constexpr uint32_t kGunPrimaryRowGate180 = 0x180;
// Native reader-prefix length of the primary table. Appended CMBS rows start
// here; every index below it is a native row and keeps native behaviour.
constexpr uint32_t kGunPrimaryNativeRows = 118;

struct GunPrimaryCapabilityResult {
    bool installed;
    const char* status;      // see GunPrimaryCapabilityStatusText
    uint32_t cells_matched;  // cells whose current target equalled the expectation
    uint32_t cells_written;
    const void* table;       // row 0 of the table the consumers read
    size_t rows;             // total rows, native prefix included
    size_t native_rows;      // native prefix of that table (always 118)
    uint32_t flagged_rows;   // appended rows whose +0x1C8 byte is nonzero
};

// Installs the four cell repoints after verifying the host function bodies,
// their primary-table operands, and every cell target, so a different build
// refuses instead of half-applying. `primary_rows` must be row 0 of the
// installed primary union and `row_count` its full row count (native 118 rows
// plus the appended private rows); the call is refused with "no-private-rows"
// when it has no appended row, and with "primary-union-not-installed" when the
// verified bodies still address the native table. A refused call writes
// nothing. Safe to call repeatedly: the second call reports "already-installed".
GunPrimaryCapabilityResult InstallGunPrimaryCapability(uintptr_t host_base,
                                                       const void* primary_rows,
                                                       size_t row_count);

// Production entry point. `union_rows`/`union_row_count` are exactly what the
// loader already holds after a successful InstallPrimaryTableRebase:
// GetRebasedPrimaryTable() and ShadowTable::GetPrimaryRowCount(). A null union
// reports "primary-union-missing" without writing anything, so a pack without
// private primary rows is logged as normal and not as an error.
GunPrimaryCapabilityResult InstallGunPrimaryCapabilityForPrimaryUnion(uintptr_t host_base,
                                                                     const void* union_rows,
                                                                     size_t union_row_count);

// Restores every cell this module wrote, but only while it still holds this
// module's detour, so a foreign edit is never overwritten. `rows_kept_bound` is
// nonzero when at least one owned cell still holds the detour after the attempt
// (its write failed, the cell was unreadable, or a foreign write re-installed
// it): the primary union binding is then kept, because a live detour reads its
// row through that union and must never be left pointing at freed storage.
struct GunUninstallResult {
    const char* status;        // "uninstalled" / "cells-still-detoured" / "not-installed"
    size_t rows_kept_bound;    // owned cells still holding the detour
};
GunUninstallResult UninstallGunPrimaryCapability();

bool GunPrimaryCapabilityInstalled();

// The pure consumers. They are what the two detours execute and are exported so
// an offline harness can drive the identical decision code against a real
// mapped image. `gun` must be a live Gun object (or one whose +0x5C and vtable
// are laid out like one). A native row always takes the native path.
bool GunPrimaryCapabilityE0(const void* gun);
double GunPrimaryCapability158(const void* gun);

const char* GunPrimaryCapabilityStatusText(const GunPrimaryCapabilityResult& result);

}  // namespace aio

#endif  // AIO_GUN_PRIMARY_CAPABILITY_H
