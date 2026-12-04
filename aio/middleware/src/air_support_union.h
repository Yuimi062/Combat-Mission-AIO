#pragma once
// Class-specific merged-table installer for the CMSF2 air-support family
// (type_tag 10 aircraft / window / weapon tables).
//
// The three host tables are static image tables:
//   aircraft 102 x 0x80 at 0x00B74A70 (physical row base; +0x00 row ordinal,
//            +0x04 id, +0x08 window index, +0x0C purpose, +0x10 entries,
//            +0x4C purpose structure).  The identity scans FUN_005d0fe0,
//            FUN_006e7ab0 and FUN_006e7b20 start at the id column 0x00B74A74
//            and compare below 0x00B77D74;
//   window    24 physical records x 0x3C at 0x00B74350; each record is
//            +0x00 row ordinal and +0x04..+0x3B window fields.  Every captured
//            consumer addresses the FIELD base 0x00B74354 (= record+0x04), so
//            a field-base row's +0x38 is the NEXT record's +0x00 ordinal, not a
//            field.  The following table's record prefix/ordinal is 0x00B748F0
//            and its field base 0x00B748F4 is read by FUN_006E6AA0.  The
//            native prefix is the 24 physical records 0x00B74350..0x00B748F0;
//            appended private records are full 0x3C records whose +0x00 is the
//            union row and whose +0x04..+0x3B are the converted fields.  The
//            generated window site deltas are record-base relative, i.e. they
//            include the +4 field-base prefix;
//   weapon    43 physical records x 0x50 at 0x00E3ECE0 (+0x00 row ordinal,
//            +0x04..+0x4F fields), indexed directly by the entry ids and
//            initialized by FUN_006EE730 while its counter is below 0x2B.
//
// CanonicalTables owns the one final span per table (ids 44/45/46), including
// the native prefix and the one slack row.  This module borrows that span.  It
// does not allocate a second table body, does not copy the native prefix again,
// and does not VirtualFree the partition.  Private rows are written once into
// the borrowed span.  Operand rebase keeps the physical geometry: a delta below
// the native table size stays, an at-or-past-the-end delta moves by the size
// difference, and window deltas already include the +4 field view.
//
// The caller owns the pause.  Preflight does not patch.  Apply and Restore do
// not pause, resume, allocate, log, or free.  The seven SoldierView hooks must
// already be visible before Apply; this module does not install them and does
// not call Hooks::InstallAll.
#include <cstddef>
#include <cstdint>
#include <string>

namespace aio {

struct AirSupportUnionInputs {
    // Each pointer names the first PRIVATE row.  The native prefix is already
    // in the canonical span.  entry_count is the total union row count
    // including the native prefix, not the slack row.
    //
    // An aircraft private row is the full physical 0x80-byte record:
    //   +0x00 u32 row ordinal (union row index; every native row carries its
    //         own index here and no captured instruction loads it),
    //   +0x04 u32 aircraft id (16-bit identity used by the save/stream scans
    //         FUN_006e7ab0 / FUN_006e7b20 and the union's own row lookup),
    //   +0x08 u32 window union row,
    //   +0x0C u32 purpose,
    //   +0x10 five 0x0C entries (weapon union row, i16 count, tail dword),
    //   +0x4C 0x20-byte purpose structure,
    //   +0x6C..+0x7F zero.
    const uint8_t* aircraft_rows = nullptr;
    size_t aircraft_row_count = 0;
    // A window private row is the full physical 0x3C-byte record:
    //   +0x00 u32 row ordinal,
    //   +0x04..+0x3B the converted window fields (consumers address this as
    //         the field base 0x00B74354 = record+0x04).
    // The field-base +0x38 is the NEXT record's +0x00 ordinal, not a field.
    // The zeroed slack record is the final terminator and is not part of
    // entry_count.
    const uint8_t* window_rows = nullptr;
    size_t window_row_count = 0;
    const uint8_t* weapon_rows = nullptr;
    size_t weapon_row_count = 0;
};

// Before the caller's pause.  Borrows each expanded table's final span, checks
// NativePrefixInitialized, planned geometry (including the one slack row), and
// every operand/immediate, and copies private rows once into that span.  No
// code byte is written.  A table whose count is not above its native row count
// is not attempted; a plan that still has private rows for it is a refusal.
// error may be null.  On success the scratch for Apply/Restore is ready.
bool PreflightAirSupportUnions(uintptr_t host_base,
                               const AirSupportUnionInputs& inputs,
                               std::string* error);

// Caller has already suspended every other thread.  Patches the preflighted
// writes in attempt order (window, then weapon, then aircraft).  Each attempted
// write keeps its undo record before the store; page originals are immutable
// across retries and FlushInstructionCache debt is recorded before writes.
// Does not pause, resume, allocate, log, or free.  Apply failure keeps recovery
// state without retaining the arena; Restore failure retains it.
bool ApplyAirSupportUnionsPaused();

// Caller has already suspended every other thread.  Restores in reverse attempt
// order, independently attempting all writes and settling every opened page.
// Before any applied weapon operand is restored, the native-prefix +0x4C chart
// pointers from the union copy are published back into the image table.  A
// publish refusal writes no code byte.  Restore failure retains the arena.
bool RestoreAirSupportUnionsPaused();

// Caller has resumed after RestoreAirSupportUnionsPaused returned true.  Drops
// non-owning pointers and scratch only when no byte, page, or flush debt remains.
// Does not free the arena or clear a retain flag.
bool FinishAirSupportRestore();

// Reachability of the appended rows (measured, not assumed):
//   * aircraft  the three identity scans walk the id column with the at-or-past-
//     the-end rule, so rows 102.. are matched; the air-support spawn path reads
//     a union aircraft row index, multiplies by 0x80 and then reads that row's
//     +0x08 window index.
//   * window    private records are reachable ONLY through that aircraft +0x08
//     value.  There is no window link column.
//   * weapon    private rows are reachable through an aircraft entry[].weapon_id;
//     their +0x4C chart pointer is produced only when FUN_006EE730's row bound
//     is raised, which Apply does.
//
// FUN_006EE730 contract (verified from the original callers, the decoded
// instruction stream, and an offline run of the shipped code):
//   * prototype is void __fastcall(char keep_going); the argument travels in CL
//     and the loop tail tests [EBP-0x11] (0 = one row, nonzero = continue).
//   * the loop condition is the global counter 0x00E3FFA0 compared against the
//     patched bound (CMP EAX,imm8 at 0x006EE773 and 0x006EE942, `jge` exit /
//     `jl` continue, i.e. signed).  The image ships that counter as 1.
//   * the immediate form at the writer bounds and the consumer guard
//     (0x006EB4A2) is `83 /7 ib`.  Only 0x00..0x7F keep the captured semantics.
//     A weapon union above 127 rows is refused in preflight, before any patch.
//   * a manual image map must bind the import table before this writer runs:
//     operator new is FUN_00951FB4 -> FUN_009537EF = JMP [IAT malloc].

// Initializes any appended weapon rows the host's own pass has not reached.
// Call after ApplyAirSupportUnionsPaused has returned and the caller has
// resumed, before global ready, while no consumer is reading the expanded
// operands.  This function may enter the native writer and therefore may
// native-allocate.  It is not called from Apply or Restore.  On false the
// caller aborts through Restore; this function does not roll the family back
// and does not skip or invent chart objects.
//
// Completion is the union copy's private +0x4C slots, not the counter sitting
// at the union bound.  A CL=1 sweep from the shared index is not used: two
// callers that read the same index both chart that row and skip the next.
//   * weapon table was not expanded -> already complete;
//   * missing private charts == 0 -> already complete;
//   * counter < native rows -> the host's later FUN_006EE730(CL=1) covers the
//     whole union, so nothing is invoked here;
//   * otherwise each still-empty private row is aimed by writing the index to
//     that row and calling the writer with CL=0.  After the walk the index is
//     only ever raised to the union bound, never pulled back.
// A counter of 0 is refused: the image ships 1 and row 0 is the no-weapon
// sentinel.
bool ResumeAirSupportWeaponChartInitialization(uintptr_t host_base);

// Read-only status of the weapon chart initialization.  `bound` is the
// immediate currently patched into both writer compare sites (the native 43
// when no union is installed).  union_installed is true only when every weapon
// write was verified and the family is live, not when a partial write exists.
struct AirSupportWeaponChartStatus {
    bool union_installed = false;
    uint32_t bound = 0;
    uint32_t counter = 0;
    size_t rows = 0;
    size_t private_rows = 0;
    size_t private_rows_with_chart = 0;
};
bool QueryAirSupportWeaponChartStatus(uintptr_t host_base,
                                      AirSupportWeaponChartStatus* status);

// Borrowed span bases (row 0, not a field address), or nullptr unless that
// table's writes were all verified and the family is live.  Row counts include
// the native prefix and exclude slack.  A partial apply reports nullptr / 0.
void* GetUnionAirSupportAircraftTable();
size_t GetUnionAirSupportAircraftRowCount();
void* GetUnionAirSupportWindowTable();
size_t GetUnionAirSupportWindowRowCount();
void* GetUnionAirSupportWeaponTable();
size_t GetUnionAirSupportWeaponRowCount();

}  // namespace aio
