#pragma once

// Private SoldierView overflow pool.
// Slot addresses are stable for the load generation.
// A/B row counts are frozen by InstallSoldierViewOverflowHooks; this pool
// does not read PublishedRowCount or live union operands.

#include <cstddef>
#include <cstdint>

namespace aio {

enum class SvFreezeResult : uint32_t {
    Failed = 0,
    NoOverflow = 1,
    Ready = 2,
};

// generation is the canonical load generation captured at hook install.
// rows_a / rows_b are that generation's prefix+private totals (native floors
// 31 and 11). Below-floor counts fail. Both floors mean no allocation.
// A later freeze with a different size fails while any slot is live.
SvFreezeResult SvPoolFreeze(uint32_t generation, uint32_t rows_a, uint32_t rows_b);

bool SvPoolHooksInstalled();
void SvPoolNoteHooksInstalled();

// True when an owner, borrow, retiring slot, or slab live count is reserved,
// or the pool lock is already held. An empty result is not proof that an
// expanded union was never published. Does not wait on the lock.
bool SvPoolHasLiveReservation();

// Clear the installed flag only after every previously Active HK-SV site
// read back equal to its backup.
void SvPoolNoteHooksRemoved();

// Frozen prefix+private total for arm 0 (smallarm) or 1 (mortar).
// Native floors before the first successful freeze.
uint32_t SvPoolUnionRows(uint32_t arm);

struct SvChunk;

// Find or create the owner's slot, zero it, publish it, and borrow it.
// Null: no overflow, generation mismatch, OOM, the calling thread cannot
// record another borrow, or this owner is retiring. A retiring owner is
// refused on every thread and is not rebuilt. Does not fall back to a
// per-owner VirtualAlloc.
SvChunk* SvPoolAcquire(uint32_t owner);

// Pointer-slot address. half is 0 or 4. Null if the index is outside the
// frozen lane. Does not move the slot.
void** SvPoolSlotAddr(SvChunk* chunk, uint32_t arm, uint32_t half, uint32_t extra_idx);

// Drop the borrow taken by the matching SvPoolAcquire on this thread.
void SvPoolEndBorrow();

// Hand the published slot to the caller once and keep the owner reserved.
// A second call returns null and does not clear that reservation.
SvChunk* SvPoolDetach(uint32_t owner);

// Wait until in-flight slot-address uses end, destroy each non-null object
// with vptr[0](object, 1), then return the slot. The owner stays reserved
// until that return completes. A repeat call does not recycle the slot again
// and does not clear another owner's reservation. Frees an empty slab only
// after the return. No Logger and no STL.
void SvPoolDestroyAndReturn(SvChunk* chunk);

}  // namespace aio

extern "C" void __cdecl HK_SV_EndBorrow();
