// Generated from the authoritative Ghidra instruction scan of every scalar operand
// that addresses the shared model-stem/metadata view table. Layout proven from raw
// host memory 2026-11-07:
//
//   physical row i = 0x00A86F60 + i*0x30 = [u32 prefix/index][32-byte stem][3 metadata dwords]
//   consumer base  = 0x00A86F64 = physical + 4 (every patch site below reads this base)
//   consumer +0x2C = physical + 0x30 = the NEXT physical row's prefix, NOT a fourth field.
//   Row i's prefix is i for native rows 0..327 (row 0 prefix 0 at 0xA86F60, row 327
//   prefix 327 at 0xA8ACB0). Row 327's consumer window runs to 0xA8ACE4; the dword at
//   0xA8ACE0 is row 328's prefix 0 (the sentinel) and 0xA8ACE4 begins an unrelated
//   structure (empty stem, +0x2C float 1000.0). Native extent is therefore exactly
//   328 physical rows = 0x3D80 bytes, copied from 0xA86F60.
//
// The 9 sites cover both readers of this table: primary row +0x178/+0x17C name and
// metadata getters (FUN_005B7A80/FUN_005B7310/FUN_005B9290) and the smallarm row
// +0x178 tag reader (FUN_005BB1E0). Deltas below are PHYSICAL-base-relative
// (consumer delta + 4), so InstallUnionTable-style rebasing maps them onto
// union_physical + delta and the getter returns union + 4.
//
// Private rows are appended contiguously by the runtime from row 328 upward
// (the shared view pipeline owns the allocation; primary views and launcher
// tags are dispatched as declared rows). Native rows 0..327 and the sentinel
// after row 327 are never overwritten.
#pragma once
#include "native_table_rebase.h"

namespace aio {
inline constexpr uint32_t kPersonnelNameViewNativeRows = 328;
inline constexpr size_t kPersonnelNameViewStride = 0x30;
inline constexpr size_t kPersonnelNameViewLogicalBytes = 0x2C; // stem + 3 metadata dwords
inline constexpr size_t kPersonnelNameViewPrefixBytes = 0x04;  // physical base = consumer - 4
inline constexpr uint32_t kPersonnelNameViewPrivateRowLimit = 0x10000;

inline constexpr NativeTableOperandSite kPersonnelNameViewOperandSites[] = {
    {0x001B7328, 2, 6, 0x24, {0x8B, 0x80, 0x84, 0x6F, 0xA8, 0x00}}, // MOV EAX,dword ptr [EAX + 0xa86f84] (consumer +0x20)
    {0x001B733B, 2, 6, 0x24, {0x8B, 0x80, 0x84, 0x6F, 0xA8, 0x00}}, // MOV EAX,dword ptr [EAX + 0xa86f84] (consumer +0x20)
    {0x001B7A99, 2, 6, 0x04, {0x81, 0xC2, 0x64, 0x6F, 0xA8, 0x00}}, // ADD EDX,0xa86f64 (consumer base)
    {0x001B7ACA, 2, 6, 0x04, {0x81, 0xC2, 0x64, 0x6F, 0xA8, 0x00}}, // ADD EDX,0xa86f64 (consumer base)
    {0x001B92A8, 2, 6, 0x28, {0x8B, 0x80, 0x88, 0x6F, 0xA8, 0x00}}, // MOV EAX,dword ptr [EAX + 0xa86f88] (consumer +0x24)
    {0x001B92BB, 2, 6, 0x28, {0x8B, 0x80, 0x88, 0x6F, 0xA8, 0x00}}, // MOV EAX,dword ptr [EAX + 0xa86f88] (consumer +0x24)
    {0x001BB1F4, 2, 6, 0x04, {0x81, 0xC2, 0x64, 0x6F, 0xA8, 0x00}}, // ADD EDX,0xa86f64 (consumer base)
    {0x001BB2C3, 2, 6, 0x24, {0x8B, 0x80, 0x84, 0x6F, 0xA8, 0x00}}, // MOV EAX,dword ptr [EAX + 0xa86f84] (consumer +0x20)
    {0x001BBD03, 2, 6, 0x28, {0x8B, 0x80, 0x88, 0x6F, 0xA8, 0x00}}, // MOV EAX,dword ptr [EAX + 0xa86f88] (consumer +0x24)
};
} // namespace aio
