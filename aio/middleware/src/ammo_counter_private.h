#pragma once
#include <stdint.h>

namespace aio {

// Runtime consumption of converted Ammo counter categories.
//
// The native 38-row category table, the 38-dword aggregate buffer and the
// per-entity root+0x2A0 icon-pointer array are never resized. This module keeps
// the converted category counts beside the native aggregate, keyed by the
// aggregate buffer address and scoped to the thread that owns that stack frame.
// The two native aggregate writers are diverted (HK-AC-01/02), the one
// loop-external Ammo+0x58 reader is translated (HK-AC-03), and the native
// display loop is extended after category 37 by reusing its own drawing block
// with a private row/count/icon slot (HK-AC-04), and the native aggregation
// epilogue releases the per-call record (HK-AC-05).
//
// Lifetime: all six captured callers of FUN_00711510 pass clear=1, and that
// call is the native memset that starts a fresh aggregate. A clear=1 therefore
// resets the side counts for that exact buffer address; clear=0 keeps them, as
// the native aggregate also keeps accumulating.
//
// The record for one aggregation is created at FUN_00711510 entry (HK-AC-00)
// and released at the function's own epilogue (HK-AC-05). The five callers
// other than the FUN_007311E0 display call site only read the native dwords
// after the call; they never read this module's side counts, so the record is
// dead the moment FUN_00711510 returns. The display call site is identified by
// its continuation address and keeps its record until the display loop's own
// end bound reaches HK-AC-04, which consumes the private rows and then releases
// the record. Released records go to a per-thread free list and are reused, so
// the HeapAlloc count is bounded by the peak number of simultaneously live
// aggregation frames, not by every stack address ever observed. A thread-exit
// guard frees that thread's records. Icons are not part of the record: see the
// bounded per-ordinal icon cache note in the implementation.

void AmmoCounterPrivateInitialize(uintptr_t host_base);

// Frees this thread's counter records and drops the host binding. The bounded
// per-ordinal icon cache is intentionally not destroyed here: an Image deleting
// destructor calls glDeleteTextures and is only valid inside the render thread's
// display context. Shutdown reports how many Images stay resident.
void AmmoCounterPrivateShutdown();

// The live Ammo table row base: the union table when one is installed, the
// native table otherwise. Set from the AC-03 instruction's live displacement at
// hook-install time.
void AmmoCounterPrivateSetAmmoTableBase(uint32_t row_base);

// Buffer-scoped converted counts. Reset is the clear=1 boundary; Add is a
// native aggregate write diverted to a private ordinal. Records are recycled.
void AmmoCounterPrivateResetBuffer(void* buffer);
void AmmoCounterPrivateAdd(void* buffer, uint32_t ordinal, int32_t count);

// Diagnostics used by the isolated smoke harness.
uint32_t AmmoCounterPrivateLiveStateCount();
uint32_t AmmoCounterPrivateFreeStateCount();
uint32_t AmmoCounterPrivateCachedIconCount();
uint32_t AmmoCounterPrivateHeapRecordBlocks();

// Context filled by HKAC04_UiLoopControl and consumed by the naked stub. The
// target is a module global because the stub has no spare callee-saved register
// after restoring the native register set.
struct AmmoCounterUiLoopCtx {
    uint32_t eax;
    uint32_t edx;
    uint32_t ecx;
    uint32_t row_local;
    uint32_t buffer_local;
    uint32_t array_local;
};
extern uint32_t g_ammo_counter_ui_target;

// Hook helpers called from the naked stubs in hooks.cpp.
extern "C" void HKAC00_ResetIfClear(void* buffer, uint32_t clear);
extern "C" void HKAC01_AccumulateTreeNode(uint32_t node, uint32_t buffer);
extern "C" void HKAC02_LauncherAccumulate(uint32_t launcher, uint32_t buffer);
extern "C" uint32_t HKAC03_ResolveCategory(uint32_t ammo_id);
extern "C" void HKAC04_UiLoopControl(AmmoCounterUiLoopCtx* ctx, uint32_t eax,
                                     uint32_t edx, uint32_t ecx, uintptr_t ebp,
                                     uint32_t edi);
// FUN_00711510 epilogue. `return_address` is the caller continuation captured
// on the stack at the native RET; the FUN_007311E0 display call site keeps its
// record for HK-AC-04, every other caller's record is released here.
extern "C" void HKAC05_ReleaseAtReturn(void* buffer, uint32_t clear,
                                       uintptr_t return_address);
// FUN_007311E0's vehicle branch aggregates its own 0x98-byte stack buffer
// (0x00732E28..0x00732E46 zeroes, 0x00732E55 calls FUN_005142C0) without going
// through Team::+0x80 (FUN_00711510), so no record exists for the display loop
// that follows. HK-AC-06 calls this at the branch start; HK-AC-04 releases the
// record at the same frame's loop bound.
extern "C" void HKAC06_EnsureAggregationRecord(void* buffer);

} // namespace aio
