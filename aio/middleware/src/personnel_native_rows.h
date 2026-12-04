#pragma once

// Native union installers for converted personnel rows. Declarations live here
// so this owner can call them from aio_middleware.cpp/hooks.cpp; the
// implementations and their operand whitelists are owned by
// native_table_rebase.cpp/.h. Preparation joins the single outer native batch.
//
// Getters return the address that replaces the native consumer operand base:
//   D40       -> replaces 0x00B23EC4 (smallarm column = ret + 0x18 + row*0x40)
//   crew def  -> replaces 0x00C52D80
//   profile   -> replaces 0x00B6CE50
//   appearance-> replaces 0x00B2D440 (+0x14C is the variant column)
// Row counts include the native prefix rows.

#include <stddef.h>
#include <stdint.h>

namespace aio {

bool PreparePersonnelD40TableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                   size_t entry_count);
bool PreparePersonnelCrewDefinitionTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                              size_t entry_count);
bool PreparePersonnelProfileTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                       size_t entry_count);
bool PreparePersonnelAppearanceTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                          size_t entry_count);

void* GetUnionPersonnelD40Table();
size_t GetUnionPersonnelD40RowCount();
void* GetUnionPersonnelCrewDefinitionTable();
void* GetUnionPersonnelProfileTable();
void* GetUnionPersonnelAppearanceTable();
size_t GetUnionPersonnelAppearanceRowCount();

} // namespace aio
