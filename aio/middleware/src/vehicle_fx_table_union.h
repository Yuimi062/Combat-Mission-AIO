#pragma once

#ifndef AIO_VEHICLE_FX_TABLE_UNION_H
#define AIO_VEHICLE_FX_TABLE_UNION_H

// Vehicle loop-FX record table: host rows + appended CMBS records.
//
// A converted vehicle row addresses a loop-FX record through the two dwords at
// row +0x174 (mode 0 / idle) and +0x178 (mode 1 / move).  The records live in a
// separate 0x3C-stride array; under the conversion those dwords carry a plain
// index into it, never a pointer.
//
// Captured consumers (host image, verified byte-exact at each instruction):
//
//   0x00786F56  LEA EDX,[ECX+0x00B2CE2C]        record base, row0 - 0x30
//   0x00787085  MOV EAX,[ESI+0x00B2CE54]        row0 - 8   (host row -1 +0x34)
//   0x00786FDC  MOVSS XMM1,[ESI+0x00B2CE58]     row0 - 4
//   0x00786FFC  MOVSS XMM1,[ESI+0x00B2CE5C]     row0       (record +0x00)
//   0x00786FB2  MOVZX EAX,BYTE[ESI+0x00B2CE60]  row0 + 4
//   0x00786FC3  MOVZX EAX,BYTE[ESI+0x00B2CE61]  row0 + 5
//   0x0078761B  MOVSS XMM0,[EAX*4+0x00B2CE5C]   row0, EAX = index*0x3C
//
// Row 0 of the array is at 0x00B2CE5C; its consumed f32 is at record +0x00 and
// its name at +0x0C (`vehicle loop engine idle`).  Rows 0..24 carry names, row
// 24 being `flames`; row 25 (100.0, no name) is outside the addressable table.
//
// FUN_00786E70 also reads the 0x30 bytes before row 0 and one byte past the last
// row, which the host image holds zeroed.  The private copy reproduces that
// zeroed window, so a relocation preserves every read, positive or negative.
//
// Inventory: a decoded-instruction pass over the whole .text finds exactly
// those seven absolute displacements and no row-count compare, so a private
// index cannot be rejected by the host as out of range.
//
// Fidelity: the prefix is copied from the loaded host image, never from the
// pack, so a host index reads the host record byte-for-byte.  An appended row is
// the CMBS record (0x00B7D4AC, same stride, f32 at +0x00, name at +0x0C) copied
// at the full stride, so every field FUN_00786E70 reads comes from one title.

// The implementation lives in native_table_rebase.cpp so the FX array shares the
// merged-table installer, its ASLR-aware originals, its thread-pause batch and
// its proven-back uninstall with every other union here.

#include <cstddef>
#include <cstdint>

namespace aio {

// `payload_base` holds `entry_count` complete 0x3C record images: the first
// kVehicleFxHostRows are the host rows, the rest the appended CMBS records.
// `host_base` is the loaded module base.  Returns true when nothing needed
// rewriting (no appended row).  On any unproven step the records are kept and
// the private allocation stays resident (a rewritten displacement may still
// address it); false is returned and UninstallVehicleFxTableUnion retries.
bool PrepareVehicleFxTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                size_t entry_count);

constexpr size_t kVehicleFxHostRowsForUninstall = 25;

// Row 0 of the installed array, or nullptr when no appended row was installed.
const uint8_t* GetInstalledVehicleFxTable();
size_t GetInstalledVehicleFxRowCount();

// Restores the seven displacements and page protection. The canonical owner
// retains the data view; this entry does not release the shared reservation.
bool UninstallVehicleFxTableUnion();

}  // namespace aio

#endif  // AIO_VEHICLE_FX_TABLE_UNION_H
