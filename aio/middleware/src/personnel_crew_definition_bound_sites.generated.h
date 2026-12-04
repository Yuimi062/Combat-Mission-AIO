// Generated from the authoritative CMSF2 Listing of every row-count comparison
// that bounds the crew-definition table at VA 0x00C52D80 (815 native rows of
// 0x18 bytes; private rows are appended from union row 815).
//
// FUN_006B5320 (inventory aggregation) reads the crew-definition row at
// `0xC52D80 + index * 0x18` but first guards the index:
//
//   006B5378 LEA EAX,[EDI - 0x1]        ; EDI = crew-definition row index
//   006B537B MOV dword ptr [EBP - 0x4],0x0
//   006B5382 CMP EAX,0x32D
//   006B5387 JA 0x006B5649              ; skip when (index - 1) > 0x32D
//
// `0x32D` is the last native index (814) minus one, i.e. the guard accepts
// 1..814 and rejects the null row 0. A private union row 815+ therefore never
// reaches the aggregator. The installer raises the immediate to
// `entry_count - 2` so index 815 (`entry_count = 816`) satisfies
// `(815 - 1) <= 814`; row 0 stays rejected and the native 815-row behaviour is
// unchanged. The instruction is `CMP EAX,imm32` (3D + 4-byte immediate), so the
// immediate is rewritten in place with no encoding change.
#pragma once
#include "native_table_rebase.h"

namespace aio {
inline constexpr NativeTableImmediateSite kPersonnelCrewDefinitionRowBoundSites[] = {
    {0x002B5382, 1, 5, 0x32D, {0x3D, 0x2D, 0x03, 0x00, 0x00}}, // CMP EAX,0x32d (index-1 bound)
};
} // namespace aio
