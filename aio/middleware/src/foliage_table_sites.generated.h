// Verified against CM Shock Force 2.exe (v2.13) .text + .rdata.
// Table A (FoliagePlacementTable): 37 rows x 0x14 at 0x00A7C860 (RVA 0x0067C860).
// Table B (TreeSpeciesTable):       9 rows  x 0x94 at 0x00A512F8 (RVA 0x006512F8).
#pragma once
#include "native_table_rebase.h"

namespace aio {

inline constexpr uintptr_t kFoliagePlacementNativeRow0Rva = 0x0067C860; // 0x00A7C860 - 0x00400000
inline constexpr size_t    kFoliagePlacementNativeRows    = 37;
inline constexpr size_t    kFoliagePlacementStride        = 0x14;

inline constexpr NativeTableOperandSite kFoliagePlacementOperandSites[] = {
    // FUN_004ecb80:
    {0x000ECDD2, 2, 10, 0x00000008, {0x69, 0x83, 0x68, 0xC8, 0xA7, 0x00, 0x5D, 0x97, 0x00, 0x00}}, // IMUL EAX,dword ptr [EBX + 0xA7C868],0x975D
    {0x000ECDEE, 2,  6, 0x00000004, {0x8B, 0x83, 0x64, 0xC8, 0xA7, 0x00}},                         // MOV EAX,dword ptr [EBX + 0xA7C864]
    {0x000ED02E, 2,  7, 0x00000010, {0x80, 0xB9, 0x70, 0xC8, 0xA7, 0x00, 0x00}},                   // CMP byte ptr [ECX + 0xA7C870],0x0
    {0x000ED116, 2,  6, 0x00000008, {0x8B, 0x98, 0x68, 0xC8, 0xA7, 0x00}},                         // MOV EBX,dword ptr [EAX + 0xA7C868]
    {0x000ED36E, 2,  6, 0x0000000C, {0x8B, 0x80, 0x6C, 0xC8, 0xA7, 0x00}},                         // MOV EAX,dword ptr [EAX + 0xA7C86C]
    // FUN_005a3460:
    {0x001A3690, 2,  6, 0x00000004, {0x39, 0x90, 0x64, 0xC8, 0xA7, 0x00}},                         // CMP dword ptr [EAX + 0xA7C864],EDX
    {0x001A3698, 2,  6, 0x00000008, {0x39, 0xB8, 0x68, 0xC8, 0xA7, 0x00}},                         // CMP dword ptr [EAX + 0xA7C868],EDI
    {0x001A36A4, 2,  6, 0x00000010, {0x38, 0x98, 0x70, 0xC8, 0xA7, 0x00}},                         // CMP byte ptr [EAX + 0xA7C870],BL
    // FUN_005a7880:
    {0x001A83E8, 2,  6, 0x00000008, {0x8B, 0xBE, 0x68, 0xC8, 0xA7, 0x00}},                         // MOV EDI,dword ptr [ESI + 0xA7C868]
    {0x001A846F, 2,  6, 0x00000004, {0xFF, 0xB0, 0x64, 0xC8, 0xA7, 0x00}},                         // PUSH dword ptr [EAX + 0xA7C864]
};

inline constexpr NativeTableImmediateSite kFoliagePlacementBoundSites[] = {
    // FUN_005a3460: CMP EAX,0x2E4 -> CMP EAX, entry_count * 0x14 (rewrite=2)
    {0x001A36B4, 1, 5, 0x000002E4, {0x3D, 0xE4, 0x02, 0x00, 0x00}, 0, 2},
};

inline constexpr uintptr_t kTreeSpeciesNativeRow0Rva = 0x006512F8; // 0x00A512F8 - 0x00400000
inline constexpr size_t    kTreeSpeciesNativeRows    = 9;
inline constexpr size_t    kTreeSpeciesStride        = 0x94;

inline constexpr NativeTableOperandSite kTreeSpeciesOperandSites[] = {
    // FUN_004ecb80:
    {0x000ED12F, 1, 5, 0x00000000, {0x05, 0xF8, 0x12, 0xA5, 0x00}}, // ADD EAX,0xA512F8
    // FUN_004fa690:
    {0x000FAF00, 1, 5, 0x00000000, {0x05, 0xF8, 0x12, 0xA5, 0x00}}, // ADD EAX,0xA512F8
};

} // namespace aio
