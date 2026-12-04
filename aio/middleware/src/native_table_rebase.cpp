#include <windows.h>
#include <tlhelp32.h>
#include <atomic>
#include <cstring>
#include <vector>
#include <new>
#include <limits>
#include <algorithm>
#include <unordered_set>
#include "native_table_rebase.h"
#include "primary_private_route.h"
#include "shadow_table.h"
#include "canonical_tables.h"
#include "body_name_sites.generated.h"
#include "static_descriptor_sites.generated.h"
#include "primary_weapon_sites.generated.h"
#include "vehicle_table_sites.generated.h"
#include "crew_template_sites.generated.h"
#include "station_descriptor_sites.generated.h"
#include "personnel_d38_sites.generated.h"
#include "personnel_d40_sites.generated.h"
#include "squad_sites.generated.h"
#include "support_sites.generated.h"
#include "name_view_sites.generated.h"
#include "personnel_smallarm_sites.generated.h"
#include "personnel_smallarm_bound_sites.generated.h"
#include "personnel_crew_definition_sites.generated.h"
#include "personnel_crew_definition_bound_sites.generated.h"
#include "personnel_profile_sites.generated.h"
#include "personnel_appearance_sites.generated.h"
#include "pool_table_sites.generated.h"
#include "ammo_table_sites.generated.h"
#include "ammo_descriptor_sites.generated.h"
#include "ammo_model_view_sites.generated.h"
#include "foliage_table_sites.generated.h"
#include "facade_style_sites.generated.h"
#include "roof_style_sites.generated.h"
#include "grenade_table_union.h"
#include "grenade_class5_pool_union.h"
#include "station_mortar_union.h"
#include "air_support_union.h"
#include "log.h"

static_assert(sizeof(void*) == 4, "Native table operands require CMSF2 x86");

namespace aio {
namespace {
uint8_t* BorrowData(TableId id, size_t bytes) {
    return CanonicalTables::Instance().BorrowPartition(id, bytes);
}
void ReleaseData(void* block) {
    if (block == nullptr) return;
    if (CanonicalTables::Instance().AddressInReservation(block)) return;
    VirtualFree(block, 0, MEM_RELEASE);
}
void NoteRestoreFailure() {
    CanonicalTables::Instance().RetainAfterRestoreFailure();
}
TableId UnionTableId(const char* label) {
    struct Item { const char* name; TableId id; };
    static const Item kItems[] = {
        {"BodyName", TableId::kPersonnelBodyName},
        {"StaticDescriptor", TableId::kPersonnelStaticDescriptor},
        {"Primary", TableId::kPrimaryWeapon},
        {"PersonnelNameViewUnion", TableId::kPersonnelNameView},
        {"VehicleFxUnion", TableId::kVehicleFx},
        {"AmmoDescriptorUnion", TableId::kAmmoDescriptor},
        {"AmmoUnion", TableId::kAmmo},
        {"VehicleUnion", TableId::kVehicle},
        {"CrewTemplateUnion", TableId::kCrewTemplate},
        {"StationDescriptorUnion", TableId::kStationDescriptor},
        {"PersonnelD38Union", TableId::kPersonnelD38},
        {"PersonnelD40Union", TableId::kPersonnelD40},
        {"PersonnelSquadUnion", TableId::kPersonnelSquad},
        {"SupportSelectorUnion", TableId::kPersonnelSupportSelector},
        {"SupportPayloadUnion", TableId::kPersonnelSupportPayload},
        {"AmmoModelViewUnion", TableId::kAmmoModelView},
        {"PersonnelSmallArmUnion", TableId::kPersonnelSmallarm},
        {"PersonnelCrewDefinitionUnion", TableId::kPersonnelCrewDefinition},
        {"PersonnelProfileUnion", TableId::kPersonnelProfile},
        {"PersonnelAppearanceUnion", TableId::kPersonnelAppearance},
        {"PoolUnion", TableId::kPool},
        {"TreeSpeciesUnion", TableId::kFoliageSpecies},
        {"FoliagePlacementUnion", TableId::kFoliagePlacement},
        {"FacadeStyleUnion", TableId::kFacadeStyle},
        {"RoofStyleUnion", TableId::kRoofStyle},
    };
    if (label == nullptr) return TableId::kNone;
    for (const Item& item : kItems) {
        if (std::strcmp(label, item.name) == 0) return item.id;
    }
    return TableId::kNone;
}
constexpr uintptr_t kPreferredBase = 0x400000;

// Only an in-process bounded thread snapshot is paused. Existing suspend counts
// are preserved: every successful SuspendThread gets exactly one ResumeThread.
// Allocate/open all handles before pausing; the paused section uses no logger,
// containers or heap allocation.
struct PausedThreads {
    HANDLE handles[512]{};
    size_t count = 0;
    size_t suspended = 0;
    unsigned resume_attempts = 0;

    bool Gather() {
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snapshot == INVALID_HANDLE_VALUE) return false;
        THREADENTRY32 entry{};
        entry.dwSize = sizeof(entry);
        BOOL more = Thread32First(snapshot, &entry);
        bool ok = more != FALSE;
        while (more && ok) {
            if (entry.th32OwnerProcessID == GetCurrentProcessId() &&
                entry.th32ThreadID != GetCurrentThreadId()) {
                HANDLE thread = OpenThread(THREAD_SUSPEND_RESUME | THREAD_QUERY_LIMITED_INFORMATION,
                                           FALSE, entry.th32ThreadID);
                if (!thread) {
                    if (GetLastError() != ERROR_INVALID_PARAMETER) ok = false;
                } else if (count == sizeof(handles) / sizeof(handles[0])) {
                    CloseHandle(thread);
                    ok = false;
                } else {
                    handles[count++] = thread;
                }
            }
            more = Thread32Next(snapshot, &entry);
        }
        if (ok && GetLastError() != ERROR_NO_MORE_FILES) ok = false;
        CloseHandle(snapshot);
        return ok;
    }

    bool Suspend() {
        while (suspended < count) {
            if (SuspendThread(handles[suspended]) == static_cast<DWORD>(-1)) {
                DWORD exit_code = STILL_ACTIVE;
                if (GetExitCodeThread(handles[suspended], &exit_code) && exit_code != STILL_ACTIVE) {
                    // A terminated handle needs no resume. Keep handles before
                    // this position contiguous for the destructor.
                    CloseHandle(handles[suspended]);
                    handles[suspended] = handles[count - 1];
                    handles[count - 1] = nullptr;
                    --count;
                    continue;
                }
                return false;
            }
            ++suspended;
        }
        return true;
    }

    bool Resume() {
        // Preserve failed live handles at the front for one bounded retry.
        // A successful resume is removed permanently, preserving prior counts.
        if (!suspended || resume_attempts >= 2) return suspended == 0;
        ++resume_attempts;
        const size_t pending = suspended;
        suspended = 0;
        for (size_t i = 0; i < pending; ++i) {
            HANDLE thread = handles[i];
            if (ResumeThread(thread) == static_cast<DWORD>(-1)) {
                DWORD exit_code = STILL_ACTIVE;
                if (!GetExitCodeThread(thread, &exit_code) || exit_code == STILL_ACTIVE) {
                    handles[i] = handles[suspended];
                    handles[suspended++] = thread;
                }
            }
        }
        return suspended == 0;
    }

    ~PausedThreads() {
        if (suspended != 0) {
            for (size_t i = 0; i < count; ++i) handles[i] = nullptr;
            return;
        }
        for (size_t i = 0; i < count; ++i) CloseHandle(handles[i]);
    }
};

}
namespace { void NoteNativePauseUnproven(); }

struct NativeTablePause {
    PausedThreads threads;
    bool suspended = false;
};
static NativeTablePause* s_retained_native_pause = nullptr;
NativeTablePause* PrepareNativeTablePause() {
    if (s_retained_native_pause != nullptr) return nullptr;
    auto* pause = new (std::nothrow) NativeTablePause();
    if (pause == nullptr || !pause->threads.Gather()) { delete pause; return nullptr; }
    return pause;
}
bool SuspendNativeTablePause(NativeTablePause* pause) {
    if (pause == nullptr || pause->suspended) return false;
    if (!pause->threads.Suspend()) {
        if (pause->threads.suspended != 0) {
            pause->suspended = true;
            s_retained_native_pause = pause;
            NoteNativePauseUnproven();
        }
        return false;
    }
    pause->suspended = true;
    return true;
}
bool ResumeNativeTablePause(NativeTablePause* pause) {
    if (pause == nullptr || !pause->suspended) return false;
    if (!pause->threads.Resume()) {
        s_retained_native_pause = pause;
        NoteNativePauseUnproven();
        return false;
    }
    pause->suspended = false;
    return true;
}
void RetainNativeTablePause(NativeTablePause* pause) {
    if (pause != nullptr) {
        s_retained_native_pause = pause;
        NoteNativePauseUnproven();
    }
}
void ReleaseNativeTablePause(NativeTablePause* pause) {
    if (pause == nullptr || pause->suspended) return;
    if (s_retained_native_pause == pause) s_retained_native_pause = nullptr;
    delete pause;
}

namespace {

bool ReadBytes(const void* address, void* output, size_t count) {
    SIZE_T copied = 0;
    return ReadProcessMemory(GetCurrentProcess(), address, output, count, &copied) &&
           copied == count;
}


// Fixed-width code bytes for the wide row bound (the eight-byte JMP). POD
// locals only so MSVC SEH can contain a fault without losing cleanup state.
// `out_written` reports how many bytes were stored before a fault: a partially
// written instruction must still be restored from the captured original.
bool WriteFixedCodeBytes(uint8_t* address, const uint8_t* bytes, size_t count,
                         size_t* out_written = nullptr) {
    if (out_written) *out_written = 0;
    __try {
        for (size_t i = 0; i < count; ++i) {
            address[i] = bytes[i];
            if (out_written) *out_written = i + 1;
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}


// Native geometry of the primary weapon rows; the producer below walks exactly
// this many pages before the union appends private ones.
constexpr size_t kPrimaryNativeRows = 118;

// Primary ballistics producer FUN_005B6800 (time-sliced pump FUN_005B1DD0).
//
// The producer walks its own row cursor [0x00E9D53C], appends one page vector
// (12 bytes: _Myfirst/_Mylast/_Myend) per row to 0x00E59834/38/3C, and fills
// that page from the row's 24 slots by calling the chart constructor
// FUN_005B2070. Its row bound is an imm8 at two places:
//
//   0x001B6803  CMP dword ptr [0x00E9D53C],0x76   83 3D <abs32> 76   (7 bytes)
//   0x001B6961  CMP EAX,0x76                      83 F8 76           (3 bytes)
//               JL  0x001B6827                    0F 8C <rel32>      (6 bytes)
//
// 0x76 is the native 118-row count. The consumer FUN_005B9A60 indexes the outer
// vector by the row's own +0x00 ordinal -- `(*(u32**)0x00E59834)[row[0x00]]` --
// so every appended union row (ordinal >= 118) reads a page the producer never
// built. The imm8 is sign-extended, so a union count past 127 cannot be encoded
// in place; those counts rewrite each site into a five-byte JMP to a private
// stub that performs the same compare with a 32-bit immediate and resumes the
// native path:
//
//   entry guard stub (the JGE at 0x001B6812 still consumes the CMP's flags --
//   PUSH EBX/EBP/ESI/EDI and MOV [ESP+0x17],CL in between touch none):
//       81 3D <abs32 [0x00E9D53C]> <entry_count>   CMP dword ptr [abs32],imm32
//       E9 <rel32>                                 JMP 0x001B680A
//
//   tail stub (the native CMP and its JL are both rewritten):
//       81 F8 <entry_count>   CMP EAX,imm32
//       0F 8C <rel32>         JL  0x001B6827   (native loop continuation)
//       E9 <rel32>            JMP 0x001B696A  (native MOV AL,1 return path)
//
// The row cursor is never reset: a producer that already completed the 118
// native pages continues from row 118 on its next pump tick and appends the
// private pages, which is exactly the state the native pump leaves behind. No
// page, chart or row is synthesised here -- only the native constructor is
// allowed to run, one more time per appended row.
constexpr uint8_t kPrimaryProducerNativeBound = 0x76;
constexpr uint32_t kPrimaryProducerEntryGuardRva = 0x001B6803;
constexpr uint32_t kPrimaryProducerEntryResumeRva = 0x001B680A;
constexpr uint32_t kPrimaryProducerTailCompareRva = 0x001B6961;
constexpr uint32_t kPrimaryProducerTailJumpRva = 0x001B6964;
constexpr uint32_t kPrimaryProducerTailLessRva = 0x001B6827;
constexpr uint32_t kPrimaryProducerTailResumeRva = 0x001B696A;
constexpr uint32_t kPrimaryProducerRowCursorRva = 0x00E9D53C;
constexpr size_t kPrimaryProducerEntryGuardBytes = 7;
constexpr size_t kPrimaryProducerTailBytes = 9; // CMP EAX,imm8 + JL rel32
constexpr uint8_t kPrimaryProducerNop = 0x90;

struct PrimaryProducerCoverage {
    uint32_t bound = 0;
};
PrimaryProducerCoverage s_primary_coverage;
uint32_t s_prepared_primary_bound = 0;

struct UnionTableState {
    void* retained_table = nullptr;  // canonical, non-owning
    size_t rows = 0;
    bool installed = false;
    bool resume_failed = false;
    bool NeedsCleanup() const { return retained_table != nullptr || rows != 0; }
};
UnionTableState s_body_names;
UnionTableState s_static_descriptors;
UnionTableState s_primary_weapons;
UnionTableState s_name_view_operands;
UnionTableState s_alias_union;
UnionTableState s_primary_producer;
struct WeaponAliasState {
    void* table = nullptr;
    size_t entries = 0;
    bool suspension_unresolved = false;
    std::atomic<bool> installed{false};
};
WeaponAliasState s_weapon_alias;
UnionTableState s_vehicle_union;
UnionTableState s_ammo_union;
UnionTableState s_ammo_descriptors;
UnionTableState s_crew_templates;
UnionTableState s_station_descriptors;
UnionTableState s_personnel_d38;
UnionTableState s_personnel_d40;
UnionTableState s_personnel_squad;
UnionTableState s_support_selector;
UnionTableState s_support_payload;
UnionTableState s_personnel_crew_definitions;
UnionTableState s_personnel_profiles;
UnionTableState s_personnel_appearances;
UnionTableState s_personnel_smallarm;
UnionTableState s_ammo_model_views;
UnionTableState s_pool_union;
UnionTableState s_tree_species_union;
UnionTableState s_foliage_placement_union;
UnionTableState s_facade_style_union;
UnionTableState s_roof_style_union;

// Crew-template table row 0 as an image RVA; the registry owns the constant so
// the loader, resolver and installer cannot disagree.
constexpr uintptr_t kCrewTemplateNativeRow0Rva = RVA_NATIVE_CREW_TEMPLATE_ROW0;

// Native row-count immediates encode the same limit in different forms, so the
// rewrite differs by table: the vehicle bounds carry the row count itself
// (`CMP reg,0xB4`), while the Ammo bounds carry the 593-row count shifted into
// `id-1 <= 0x24F` / `0 < id && id < 0x251`, so all of them take one increment.
// Only consulted when a table actually passes bound sites; a table whose scan
// limits are address operands passes none.
enum class RowBoundForm {
    AbsoluteRowCount,   // +0x24F / 0x251 style: the immediate is the valid row count
    PlusRowDelta,       // immediate is a count that rises by (entry_count - native_rows)
    // `index - 1 <= imm` guard (crew-definition FUN_006B5320 @0x006B5382). The
    // native immediate 0x32D is (native_rows - 1) - 1, so that row 0 stays
    // rejected and the last native row is accepted. The correct bound for a
    // union of entry_count rows is `(entry_count - 1) - 1`.
    LastRowMinusOne,
};

struct UnionTableSpec {
    const char* label;
    uintptr_t native_row0_rva;      // native row 0 as an image-base RVA
    size_t native_rows;             // rows the native table actually holds
    size_t prefix_rows;             // rows before the payload (>= native_rows)
    size_t stride;
    size_t slack_rows;
    const NativeTableOperandSite* sites;
    size_t site_count;
    const NativeTableImmediateSite* bound_sites;
    size_t bound_site_count;
    RowBoundForm bound_form;
    bool write_row_index;           // project the union row into row +0x00
    size_t max_entry_count;
    size_t tail_bytes = 0;
};

// A 32-bit replacement for a native reader clamp whose bound is an imm8
// (`CMP ECX,0x3B`, encoding 83 F9 3B). The imm8 is sign-extended by the CPU, so
// values 0x80..0xFF would compare against a negative dword; the header carried a
// 255-row cap as a stop-gap, which silently forced every found index to the
// fallback once entry_count crossed 127. The clamp instead becomes an
// eight-byte JMP to a private executable stub:
//
//   CMP ECX, imm32     ; 81 F9 <entry_count>
//   MOV EAX, 1         ; B8 01 00 00 00
//   JMP resume_rva     ; E9 <rel32>  (the surviving CMOVGE + store)
//
// The stub keeps the exact native semantics: signed compare against the real
// row count, then the native CMOVGE clamps only an out-of-range found index to
// 1. The read path's not-found fallback (store 1) is untouched, and no global
// date/key threshold is involved. `instruction_rva` names the original CMP;
// `resume_rva` names the instruction after the overwritten MOV EAX,1.
struct WideRowBoundStub {
    uint32_t instruction_rva;
    uint8_t original_bytes[8];
    uint32_t resume_rva;
    uint32_t bound;
};

// --- Vehicle side table: availability block, captured outside the generator ---
//
// `kVehicleOperandSites` is generated from a Ghidra scan of the row span
// 0x00C63610..0x00E03474 (the row table plus four bytes). FUN_00583640 also
// builds a per-row *availability* table: it walks the 0x24BC-byte tail block of
// every row as a raw pointer sequence,
//
//   0x001836A9  MOV EDI,0x00C65ACC          ; row 0 block = row0 + 0x24BC
//   0x0018378C  CMP EDI,0x00E0592C          ; start + 180 rows * 0x24F8
//   0x00183792  JL  <body>
//
// and writes one {float weight, uint32 tier} pair per visited row into the block
// allocated at 0x00183696 (`PUSH 0x5A0`, i.e. 180 * 8 bytes). The scan window
// stops 0x24B8 before 0x00E0592C, so neither operand was ever enumerated.
//
// With a merged vehicle table installed the walk start is retargeted (site
// 0x001836A9, delta 0x24BC) but the end stayed the host address. That is not a
// cosmetic mismatch: the walk leaves the private allocation and keeps reading
// until it faults (the recorded 0xC0000005 at RVA 0x00183730 with
// EDX=EDI=table+0x24BC+275*0x24F8, one stride past a 267+8-row allocation), and
// when the private table happens to sit above the stale bound the same loop
// stops after one row, leaving entries 1..entry_count-1 of the availability
// block uninitialised. FUN_00581FF0 then reads those entries through
// `Block + 8*row + 4` as the per-row "available today" gate, so the purchase
// group candidate set changes with the heap contents of every run.
//
// Both operands therefore belong to the same row count as the table:
constexpr uint32_t kVehicleAvailabilityEntryBytes = 8;

inline constexpr NativeTableOperandSite kVehicleBlockWalkEndSites[] = {
    // FUN_00583640 @0x0058378C: CMP EDI,0x00E0592C (end of the block walk).
    // delta = 180 rows * 0x24F8 + 0x24BC, so the at-or-past-the-end rule maps it
    // to `private_entry_count * 0x24F8 + 0x24BC` = start + entry_count rows.
    {0x0018378C, 2, 6, 0x001A231C, {0x81, 0xFF, 0x2C, 0x59, 0xE0, 0x00}},
};

inline constexpr NativeTableImmediateSite kVehicleAvailabilityBlockSites[] = {
    // FUN_00583640 @0x00583696: PUSH 0x5A0 -> PUSH entry_count * 8.
    {0x00183696, 1, 5, 0x000005A0, {0x68, 0xA0, 0x05, 0x00, 0x00}, 0, 1},
};

// Regenerating kVehicleOperandSites from a wider scan would duplicate the two
// entries above; fail the build instead of writing the same operand twice (the
// second write would land on bytes the first one already changed).
constexpr bool VehicleSupplementalSitesAreNotGenerated() {
    for (const NativeTableOperandSite& site : kVehicleOperandSites) {
        if (site.instruction_rva == kVehicleBlockWalkEndSites[0].instruction_rva) return false;
    }
    for (const NativeTableImmediateSite& site : kVehicleRowBoundSites) {
        if (site.instruction_rva == kVehicleAvailabilityBlockSites[0].instruction_rva) return false;
    }
    return true;
}
static_assert(VehicleSupplementalSitesAreNotGenerated(),
              "the generated vehicle whitelist now covers a supplemental site; remove the "
              "duplicate from native_table_rebase.cpp");

// The end-bound rule `new_table_bytes + (delta - native_table_bytes)` covers the
// Ammo token scan (`table + 0x10 + 593*0x6C`) and row-field scan
// (`row 1 + 0x30 + 592*0x6C`), the vehicle token scan at `native_bytes + 4`, and
// the vehicle row-block walk end at `native_bytes + 0x24BC`. Assert the vehicle
// whitelists carry no other at-or-past-end operand, so the general rule keeps
// reproducing each of them exactly.
constexpr bool VehicleEndBoundsAreDocumented() {
    constexpr size_t kNativeBytes = NATIVE_VEHICLE_ROW_COUNT * VEHICLE_RECORD_STRIDE;
    constexpr size_t kOperandCount = sizeof(kVehicleOperandSites) / sizeof(kVehicleOperandSites[0]);
    for (size_t i = 0; i < kOperandCount; ++i) {
        const uint32_t delta = kVehicleOperandSites[i].physical_delta;
        if (delta < kNativeBytes) continue;
        if (delta != kNativeBytes + 4u && delta != kNativeBytes + 0x24BCu) return false;
    }
    for (size_t i = 0; i < sizeof(kVehicleBlockWalkEndSites) / sizeof(kVehicleBlockWalkEndSites[0]); ++i) {
        if (kVehicleBlockWalkEndSites[i].physical_delta != kNativeBytes + 0x24BCu) return false;
    }
    return true;
}
static_assert(VehicleEndBoundsAreDocumented(),
              "vehicle end-bound operands must be native_table_bytes + 4 or "
              "native_table_bytes + 0x24BC");

// Maps a captured operand delta onto the private union table. `physical_delta`
// is the two's-complement byte offset the instruction holds; interpreted as
// int32 it is negative for the two crew-template consumers that add `row0 - 4`
// and then read `[reg + 0x1C]` (the row's +0x18 slot array). Only a delta that
// is non-negative AND at or past the native table end takes the end-bound
// remap; every other delta, negative included, addresses `table + delta`.
int64_t UnionPrivateOffset(uint32_t physical_delta, size_t native_bytes,
                           size_t valid_bytes) {
    const int64_t delta = static_cast<int32_t>(physical_delta);
    if (delta >= 0 && delta >= static_cast<int64_t>(native_bytes)) {
        return static_cast<int64_t>(valid_bytes) + delta -
               static_cast<int64_t>(native_bytes);
    }
    return delta;
}

// Merged-table installer shared by the Ammo and vehicle tables (ADR 0005).
//
// Layout: native prefix rows were copied into the canonical reservation once
// by InitializeCanonicalNativePrefixes, followed by prefix gaps and private
// rows written directly by the loader. Installer-owned index fields and slack
// remain zero/rewritten as specified by each table contract.
// Patch set: every whitelisted operand is retargeted to `table + private_delta`,
// where an at-or-past-the-end delta is rebased by the table-size difference, and
// every row bound is raised with the table's own encoding. `physical_delta` is a
// SIGNED byte offset from native row 0: a negative value (the crew-template
// consumers that add `row0 - 4` and read `[reg + 0x1C]`) keeps its sign and lands
// before row 0, while only a non-negative delta at or past `native_bytes` takes
// the end-bound remap. Verification happens twice (before the pause and again
// after the threads stop), and a failed write, protection change or resume
// restores every applied byte in reverse order.

// Only patch metadata lives here; all row bodies are borrowed from Canonical.
struct NativePatch {
    uint8_t* instruction = nullptr;
    uint8_t original[15]{};
    uint8_t replacement[15]{};
    uint8_t size = 0, offset = 0, width = 0, attempted_bytes = 0;
    uint8_t written_bytes = 0, restore_attempted_bytes = 0, restored_bytes = 0;
    uint32_t byte_owner[15]{};
    UnionTableState* owner = nullptr;
    bool flush_owed = false;
};
struct NativePage {
    uint8_t* address = nullptr;
    DWORD original = 0;
    bool known = false, owed = false;
};
std::vector<NativePatch> s_native_patches;
std::vector<NativePage> s_native_pages;
std::vector<void*> s_native_stubs;
std::vector<uint32_t> s_native_relocations;
UnionTableState* s_native_states[64]{};
size_t s_native_state_count = 0, s_native_attempt_count = 0;
UnionTableState* s_native_current_state = nullptr;
uintptr_t s_staged_native_host = 0;
size_t s_native_page_size = 0;
bool s_staging_native_tables = false, s_native_prepared = false;
bool s_native_restore_proven = false;
void NoteNativePauseUnproven() {
    s_weapon_alias.suspension_unresolved = true;
    for (size_t i = 0; i < s_native_state_count; ++i) s_native_states[i]->resume_failed = true;
}

bool ReadNativeRelocations(uintptr_t host) {
    IMAGE_DOS_HEADER dos{};
    IMAGE_NT_HEADERS32 nt{};
    if (!ReadBytes(reinterpret_cast<void*>(host), &dos, sizeof(dos)) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 ||
        !ReadBytes(reinterpret_cast<void*>(host + dos.e_lfanew), &nt, sizeof(nt)) ||
        nt.Signature != IMAGE_NT_SIGNATURE ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC ||
        nt.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_BASERELOC) return false;
    const auto& directory = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (!directory.Size) return host == nt.OptionalHeader.ImageBase;
    if (directory.VirtualAddress >= nt.OptionalHeader.SizeOfImage ||
        directory.Size > nt.OptionalHeader.SizeOfImage - directory.VirtualAddress) return false;
    std::vector<uint8_t> bytes(directory.Size);
    if (!ReadBytes(reinterpret_cast<void*>(host + directory.VirtualAddress),
                   bytes.data(), bytes.size())) return false;
    for (size_t offset = 0; offset < bytes.size();) {
        IMAGE_BASE_RELOCATION block{};
        if (bytes.size() - offset < sizeof(block)) return false;
        std::memcpy(&block, bytes.data() + offset, sizeof(block));
        if (block.SizeOfBlock < sizeof(block) || block.SizeOfBlock > bytes.size() - offset ||
            (block.SizeOfBlock - sizeof(block)) % sizeof(uint16_t)) return false;
        for (size_t at = sizeof(block); at < block.SizeOfBlock; at += sizeof(uint16_t)) {
            uint16_t item = 0;
            std::memcpy(&item, bytes.data() + offset + at, sizeof(item));
            const unsigned type = item >> 12;
            if (type == IMAGE_REL_BASED_ABSOLUTE) continue;
            if (type != IMAGE_REL_BASED_HIGHLOW || block.VirtualAddress > nt.OptionalHeader.SizeOfImage ||
                (item & 0xFFFu) > nt.OptionalHeader.SizeOfImage - block.VirtualAddress ||
                sizeof(uint32_t) > nt.OptionalHeader.SizeOfImage - block.VirtualAddress -
                    (item & 0xFFFu)) return false;
            s_native_relocations.push_back(block.VirtualAddress + (item & 0xFFFu));
        }
        offset += block.SizeOfBlock;
    }
    std::sort(s_native_relocations.begin(), s_native_relocations.end());
    return true;
}

bool StageNativeState(UnionTableState& state, void* table, size_t rows) {
    if (!s_staging_native_tables || state.NeedsCleanup() ||
        s_native_state_count == sizeof(s_native_states) / sizeof(s_native_states[0])) return false;
    s_native_states[s_native_state_count++] = &state;
    s_native_current_state = &state;
    state.retained_table = table;
    state.rows = rows;
    return true;
}

bool StageNativePatch(uint32_t rva, const uint8_t* captured, uint8_t size,
                      uint8_t offset, uint8_t width, const void* replacement) {
    if (!s_staging_native_tables || !size || size > 15 || !width ||
        offset + width > size || !captured || !replacement) return false;
    NativePatch patch{};
    patch.owner = s_native_current_state;
    patch.instruction = reinterpret_cast<uint8_t*>(s_staged_native_host + rva);
    patch.size = size; patch.offset = offset; patch.width = width;
    std::memcpy(patch.original, captured, size);
    auto relocation = std::lower_bound(s_native_relocations.begin(), s_native_relocations.end(), rva);
    for (; relocation != s_native_relocations.end() && *relocation < rva + size; ++relocation) {
        const size_t at = *relocation - rva;
        if (at + sizeof(uint32_t) > size) return false;
        uint32_t address = 0;
        std::memcpy(&address, patch.original + at, sizeof(address));
        address += static_cast<uint32_t>(s_staged_native_host - kPreferredBase);
        std::memcpy(patch.original + at, &address, sizeof(address));
    }
    uint8_t observed[15]{};
    if (!ReadBytes(patch.instruction, observed, size) ||
        std::memcmp(observed, patch.original, size) != 0) return false;
    std::memcpy(patch.replacement, patch.original, size);
    std::memcpy(patch.replacement + offset, replacement, width);
    const uintptr_t field = reinterpret_cast<uintptr_t>(patch.instruction + offset);
    for (const auto& existing : s_native_patches) {
        const uintptr_t other = reinterpret_cast<uintptr_t>(existing.instruction + existing.offset);
        if (field < other + existing.width && other < field + width) return false;
    }
    const uintptr_t first = field - field % s_native_page_size;
    const uintptr_t last = (field + width - 1) - (field + width - 1) % s_native_page_size;
    for (uintptr_t page = first;; page += s_native_page_size) {
        bool found = false;
        for (const auto& existing : s_native_pages)
            if (reinterpret_cast<uintptr_t>(existing.address) == page) { found = true; break; }
        if (!found) s_native_pages.push_back({reinterpret_cast<uint8_t*>(page)});
        if (page == last) break;
    }
    s_native_patches.push_back(patch);
    return true;
}

bool StageNativeOperand(const NativeTableOperandSite& site, uint32_t replacement) {
    return StageNativePatch(site.instruction_rva, site.instruction_bytes,
                            site.instruction_size, site.field_offset, 4, &replacement);
}

bool OpenNativePage(NativePage& page) {
    DWORD observed = 0;
    if (!VirtualProtect(page.address, s_native_page_size, PAGE_EXECUTE_READWRITE, &observed))
        return false;
    if (!page.known) { page.original = observed; page.known = true; }
    page.owed = true;
    return true;
}

bool SettleNativePages() {
    bool ok = true;
    for (size_t i = s_native_pages.size(); i > 0; --i) {
        auto& page = s_native_pages[i - 1];
        if (!page.owed) continue;
        DWORD ignored = 0;
        if (!page.known ||
            !VirtualProtect(page.address, s_native_page_size, page.original, &ignored)) ok = false;
        else page.owed = false;
    }
    return ok;
}

bool FlushNativePatches() {
    bool owed = false;
    for (const auto& patch : s_native_patches) if (patch.flush_owed) { owed = true; break; }
    if (!owed) return true;
    if (!FlushInstructionCache(GetCurrentProcess(), nullptr, 0)) return false;
    for (auto& patch : s_native_patches) patch.flush_owed = false;
    return true;
}

// Record the attempted byte before the store, including a faulting store.
bool StoreNativePatch(NativePatch& patch, bool restore) {
    __try {
        for (uint8_t i = 0; i < patch.width; ++i) {
            patch.flush_owed = true;
            if (restore) {
                if (patch.restore_attempted_bytes < i + 1) patch.restore_attempted_bytes = i + 1;
            } else patch.attempted_bytes = i + 1;
            reinterpret_cast<volatile uint8_t*>(patch.instruction)[patch.offset + i] =
                (restore ? patch.original : patch.replacement)[patch.offset + i];
            if (restore) {
                if (patch.restored_bytes < i + 1) patch.restored_bytes = i + 1;
            } else patch.written_bytes = i + 1;
        }
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

bool NativePatchOwned(const NativePatch& patch, const uint8_t* observed) {
    for (size_t i = 0; i < patch.size; ++i) {
        const uint32_t owner_index = patch.byte_owner[i];
        if (owner_index == UINT32_MAX) {
            if (observed[i] != patch.original[i]) return false;
            continue;
        }
        const auto& owner = s_native_patches[owner_index];
        const size_t byte = patch.instruction + i - (owner.instruction + owner.offset);
        const uint8_t original = owner.original[owner.offset + byte];
        const uint8_t replacement = owner.replacement[owner.offset + byte];
        if (byte >= owner.attempted_bytes || byte < owner.restored_bytes) {
            if (observed[i] != original) return false;
        } else if (byte < owner.written_bytes && byte >= owner.restore_attempted_bytes) {
            if (observed[i] != replacement) return false;
        } else if (observed[i] != original && observed[i] != replacement) return false;
    }
    return true;
}

bool WriteRelativeJump32(uint8_t* at, uintptr_t target) {
    const uint32_t displacement = static_cast<uint32_t>(
        target - (reinterpret_cast<uintptr_t>(at) + 5));
    at[0] = 0xE9;
    std::memcpy(at + 1, &displacement, sizeof(displacement));
    return true;
}

bool PrepareUnionTable(uintptr_t host_base, const uint8_t* payload_base,
                       size_t entry_count, const UnionTableSpec& spec,
                       UnionTableState& state,
                       const WideRowBoundStub* wide_bound = nullptr) {
    if (entry_count <= spec.prefix_rows) return true;
    if (!s_staging_native_tables || host_base != s_staged_native_host || !payload_base ||
        !spec.stride || !spec.sites || !spec.site_count ||
        (spec.bound_site_count && !spec.bound_sites) || entry_count > spec.max_entry_count ||
        spec.slack_rows > (std::numeric_limits<size_t>::max)() / spec.stride ||
        entry_count > (std::numeric_limits<size_t>::max)() / spec.stride - spec.slack_rows)
        return false;
    const TableId id = UnionTableId(spec.label);
    PlannedTable planned{};
    MaterializeSpan span{};
    const size_t valid_bytes = entry_count * spec.stride;
    const size_t row_bytes = (entry_count + spec.slack_rows) * spec.stride;
    if (spec.tail_bytes > (std::numeric_limits<size_t>::max)() - row_bytes ||
        !CanonicalTables::Instance().Planned(id, &planned) ||
        !CanonicalTables::Instance().SpanFor(id, &span) ||
        planned.stride != spec.stride || planned.prefix_rows != spec.prefix_rows ||
        planned.private_rows != entry_count - spec.prefix_rows ||
        !CanonicalTables::Instance().NativePrefixInitialized(id)) return false;
    auto* table = BorrowData(id, row_bytes + spec.tail_bytes);
    if (!table || span.bytes != table || !StageNativeState(state, table, entry_count)) return false;
    if (spec.write_row_index) {
        for (size_t i = spec.prefix_rows; i < entry_count; ++i) {
            const uint32_t row = static_cast<uint32_t>(i);
            std::memcpy(table + i * spec.stride, &row, sizeof(row));
        }
    }
    std::memset(table + valid_bytes, 0, row_bytes + spec.tail_bytes - valid_bytes);
    for (size_t i = 0; i < spec.site_count; ++i) {
        const auto& site = spec.sites[i];
        const int64_t target = static_cast<int64_t>(reinterpret_cast<uintptr_t>(table)) +
            UnionPrivateOffset(site.physical_delta, spec.native_rows * spec.stride, valid_bytes);
        if (target < 0 || target > UINT32_MAX ||
            !StageNativeOperand(site, static_cast<uint32_t>(target))) return false;
    }
    for (size_t i = 0; i < spec.bound_site_count; ++i) {
        const auto& site = spec.bound_sites[i];
        uint64_t replacement = 0;
        if (site.rewrite == 1) replacement = entry_count * uint64_t(kVehicleAvailabilityEntryBytes);
        else if (site.rewrite == 2) replacement = entry_count * uint64_t(spec.stride);
        else if (site.rewrite != 0) return false;
        else if (spec.bound_form == RowBoundForm::AbsoluteRowCount) replacement = entry_count;
        else if (spec.bound_form == RowBoundForm::LastRowMinusOne) replacement = entry_count - 2;
        else replacement = site.original_value + uint64_t(entry_count - spec.native_rows);
        const uint8_t width = site.width ? site.width : 4;
        if ((width != 1 && width != 2 && width != 4) ||
            replacement > (width == 1 ? 0x7Fu : width == 2 ? 0xFFFFu : UINT32_MAX)) return false;
        const uint32_t value = static_cast<uint32_t>(replacement);
        if (!StageNativePatch(site.instruction_rva, site.instruction_bytes,
                              site.instruction_size, site.field_offset, width, &value)) return false;
    }
    if (wide_bound) {
        auto* stub = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000,
            MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        if (!stub) return false;
        s_native_stubs.push_back(stub);
        stub[0] = 0x81; stub[1] = 0xF9;
        std::memcpy(stub + 2, &wide_bound->bound, 4);
        stub[6] = 0xB8;
        const uint32_t one = 1;
        std::memcpy(stub + 7, &one, 4);
        uint8_t jump[8] = {0xE9, 0, 0, 0, 0, 0x90, 0x90, 0x90};
        const uint32_t relative = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(stub) -
            (host_base + wide_bound->instruction_rva + 5));
        std::memcpy(jump + 1, &relative, 4);
        if (!WriteRelativeJump32(stub + 11, host_base + wide_bound->resume_rva) ||
            !FlushInstructionCache(GetCurrentProcess(), stub, 16) ||
            !StageNativePatch(wide_bound->instruction_rva, wide_bound->original_bytes,
                              8, 0, 8, jump)) return false;
    }
    return true;
}

// Vehicle loop-FX record table (row 0 at VA 0x00B2CE5C, stride 0x3C).
//
// FUN_007874F0 takes vehicle +0x174 (mode 0) / +0x178 (mode 1) as a record index
// and reads `[index*0x3C + 0x00B2CE5C]`; FUN_00786E70 reads the same array plus
// row0 - 0x30 / -8 / -4 and row0 + 4 / +5.  A decoded-instruction pass over the
// whole .text finds exactly those seven absolute displacements and no row-count
// compare, so a private index cannot be rejected by the host.
//
// The rows are a merged table like every other union here, with one difference:
// the payload already carries the host prefix (the loader captured rows 0..24
// from the image and validated them), so `payload_base` is the FULL row vector
// and the appended block starts at `payload_base + prefix * stride`.  Copying
// `payload_base` for the appended block instead - the bug this replaces - would
// stage row 0 (`vehicle loop engine idle`, f32 0.0) as the appended record and
// leave the converted `flames` (300.0) unreachable.
constexpr uintptr_t kFxTableRva = 0x00B2CE5C - 0x00400000;
constexpr size_t kFxStride = 0x3C;
constexpr size_t kFxHostRows = 25;
constexpr size_t kFxMaxAppendedRows = 64;
static_assert(0x00B2CE2C + 0x30 == 0x00B2CE5C, "row0 - 0x30 is the captured LEA base");

// `physical_delta` is the byte offset from row 0 in the private allocation, so
// the negative pre-row reads keep their sign and the appended rows are reached by
// `index*0x3C` through the +0x00 sites.
constexpr NativeTableOperandSite kFxOperandSites[] = {
    // FUN_00786E70 @0x00786F56: LEA EDX,[ECX+0x00B2CE2C]  (row0 - 0x30)
    {0x00386F56, 2, 6, 0xFFFFFFD0, {0x8D, 0x91, 0x2C, 0xCE, 0xB2, 0x00}},
    // FUN_00786E70 @0x00787085: MOV EAX,[ESI+0x00B2CE54]  (row0 - 8)
    {0x00387085, 2, 6, 0xFFFFFFF8, {0x8B, 0x86, 0x54, 0xCE, 0xB2, 0x00}},
    // FUN_00786E70 @0x00786FDC: MOVSS XMM1,[ESI+0x00B2CE58] (row0 - 4)
    {0x00386FDC, 4, 8, 0xFFFFFFFC, {0xF3, 0x0F, 0x10, 0x8E, 0x58, 0xCE, 0xB2, 0x00}},
    // FUN_00786E70 @0x00786FFC: MOVSS XMM1,[ESI+0x00B2CE5C] (record +0x00)
    {0x00386FFC, 4, 8, 0x00000000, {0xF3, 0x0F, 0x10, 0x8E, 0x5C, 0xCE, 0xB2, 0x00}},
    // FUN_00786E70 @0x00786FB2 / @0x00786FC3: bytes at row0 + 4 / + 5
    {0x00386FB2, 3, 7, 0x00000004, {0x0F, 0xB6, 0x86, 0x60, 0xCE, 0xB2, 0x00}},
    {0x00386FC3, 3, 7, 0x00000005, {0x0F, 0xB6, 0x86, 0x61, 0xCE, 0xB2, 0x00}},
    // FUN_007874F0 @0x0078761B: MOVSS XMM0,[EAX*4+0x00B2CE5C], EAX = index*0x3C
    {0x0038761B, 5, 9, 0x00000000, {0xF3, 0x0F, 0x10, 0x04, 0x85, 0x5C, 0xCE, 0xB2, 0x00}},
};
constexpr size_t kFxSiteCount = sizeof(kFxOperandSites) / sizeof(kFxOperandSites[0]);
UnionTableState s_vehicle_fx;


} // namespace

bool BeginCanonicalNativeTablePreflight(uintptr_t host_base) {
    if (!host_base || s_staging_native_tables || s_native_prepared ||
        s_native_state_count || CanonicalTables::Instance().RetainedAfterRestoreFailure())
        return false;
    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    if (!info.dwPageSize) return false;
    s_native_page_size = info.dwPageSize;
    s_staged_native_host = host_base;
    s_native_relocations.clear();
    if (!ReadNativeRelocations(host_base)) {
        s_native_relocations.clear();
        s_staged_native_host = 0;
        return false;
    }
    s_staging_native_tables = true;
    s_native_restore_proven = false;
    return true;
}

bool PreflightCanonicalNativeTables(uintptr_t host_base) {
    if (!s_staging_native_tables || host_base != s_staged_native_host ||
        !PreparePrimaryProducerRowCoverage(host_base)) return false;
    if (s_native_patches.size() > UINT32_MAX) return false;
    std::vector<uint32_t> fields;
    fields.reserve(s_native_patches.size());
    for (uint32_t i = 0; i < s_native_patches.size(); ++i) fields.push_back(i);
    std::sort(fields.begin(), fields.end(), [](uint32_t a, uint32_t b) {
        const auto& left = s_native_patches[a];
        const auto& right = s_native_patches[b];
        return left.instruction + left.offset < right.instruction + right.offset;
    });
    for (auto& patch : s_native_patches) {
        for (size_t byte = 0; byte < patch.size; ++byte) {
            patch.byte_owner[byte] = UINT32_MAX;
            const auto* address = patch.instruction + byte;
            auto found = std::upper_bound(fields.begin(), fields.end(), address,
                [](const uint8_t* value, uint32_t index) {
                    const auto& owner = s_native_patches[index];
                    return value < owner.instruction + owner.offset;
                });
            if (found == fields.begin()) continue;
            const uint32_t index = *--found;
            const auto& owner = s_native_patches[index];
            if (address < owner.instruction + owner.offset + owner.width)
                patch.byte_owner[byte] = index;
        }
    }
    s_staging_native_tables = false;
    s_native_prepared = true;
    return true;
}

bool ApplyCanonicalNativeTablesPaused() {
    if (!s_native_prepared || s_native_attempt_count) return false;
    for (const auto& patch : s_native_patches) {
        uint8_t observed[15]{};
        if (!ReadBytes(patch.instruction, observed, patch.size) ||
            std::memcmp(observed, patch.original, patch.size) != 0) return false;
    }
    bool ok = true;
    for (auto& page : s_native_pages) {
        if (!OpenNativePage(page)) { ok = false; break; }
    }
    if (ok) {
        for (size_t i = 0; i < s_native_patches.size(); ++i) {
            auto& patch = s_native_patches[i];
            s_native_attempt_count = i + 1;
            uint8_t observed[15]{};
            if (!StoreNativePatch(patch, false) ||
                !ReadBytes(patch.instruction + patch.offset, observed, patch.width) ||
                std::memcmp(observed, patch.replacement + patch.offset, patch.width) != 0) {
                ok = false;
                break;
            }
        }
    }
    const bool flushed = FlushNativePatches();
    const bool settled = SettleNativePages();
    if (!ok || !flushed || !settled) return false;
    for (size_t i = 0; i < s_native_state_count; ++i) s_native_states[i]->installed = true;
    s_primary_coverage.bound = s_prepared_primary_bound;
    s_weapon_alias.installed.store(s_alias_union.installed, std::memory_order_release);
    return true;
}

static bool RestoreNativePatchesPaused(UnionTableState* only) {
    bool ok = true;
    for (size_t i = 0; i < s_native_state_count; ++i)
        if (!only || only == s_native_states[i]) s_native_states[i]->installed = false;
    if (!only || only == &s_alias_union)
        s_weapon_alias.installed.store(false, std::memory_order_release);
    if (!only || only == &s_primary_producer) s_primary_coverage.bound = 0;
    for (size_t i = s_native_attempt_count; i > 0; --i) {
        auto& patch = s_native_patches[i - 1];
        if ((only && only != patch.owner) || !patch.attempted_bytes) continue;
        uint8_t observed[15]{};
        if (!ReadBytes(patch.instruction, observed, patch.size) ||
            !NativePatchOwned(patch, observed)) { ok = false; continue; }
        if (std::memcmp(observed + patch.offset, patch.original + patch.offset,
                        patch.width) != 0) {
            const uintptr_t first = reinterpret_cast<uintptr_t>(patch.instruction + patch.offset);
            const uintptr_t last = first + patch.width - 1;
            bool writable = true;
            for (auto& page : s_native_pages) {
                const uintptr_t start = reinterpret_cast<uintptr_t>(page.address);
                if (first < start + s_native_page_size && last >= start &&
                    !OpenNativePage(page)) writable = false;
            }
            if (!writable || !StoreNativePatch(patch, true) ||
                !ReadBytes(patch.instruction + patch.offset, observed, patch.width) ||
                std::memcmp(observed, patch.original + patch.offset, patch.width) != 0) {
                ok = false;
                continue;
            }
        }
        patch.attempted_bytes = 0;
    }
    const bool flushed = FlushNativePatches();
    const bool settled = SettleNativePages();
    if (!only) s_native_restore_proven = ok && flushed && settled;
    return ok && flushed && settled;
}

bool RestoreCanonicalNativeTablesPaused() {
    return RestoreNativePatchesPaused(nullptr);
}

bool FinishCanonicalNativeTableRestore() {
    if (!s_native_restore_proven ||
        CanonicalTables::Instance().RetainedAfterRestoreFailure()) return false;
    for (const auto& patch : s_native_patches)
        if (patch.attempted_bytes || patch.flush_owed) return false;
    for (const auto& page : s_native_pages) if (page.owed) return false;
    bool freed = true;
    for (auto& stub : s_native_stubs) {
        if (stub && !VirtualFree(stub, 0, MEM_RELEASE)) freed = false;
        else stub = nullptr;
    }
    if (!freed) return false;
    for (size_t i = 0; i < s_native_state_count; ++i) *s_native_states[i] = UnionTableState{};
    s_native_state_count = s_native_attempt_count = 0;
    s_native_current_state = nullptr;
    s_weapon_alias.table = nullptr;
    s_weapon_alias.entries = 0;
    s_prepared_primary_bound = s_primary_coverage.bound = 0;
    s_native_patches.clear();
    s_native_pages.clear();
    s_native_stubs.clear();
    s_native_relocations.clear();
    s_staging_native_tables = s_native_prepared = s_native_restore_proven = false;
    s_staged_native_host = 0;
    return true;
}

static bool UninstallUnionTable(UnionTableState& state, const char*) {
    if (!state.NeedsCleanup()) return true;
    NativeTablePause* pause = PrepareNativeTablePause();
    if (!pause) return false;
    if (!SuspendNativeTablePause(pause)) {
        ReleaseNativeTablePause(pause);
        return false;
    }
    const bool restored = RestoreNativePatchesPaused(&state);
    const bool resumed = ResumeNativeTablePause(pause);
    if (!resumed) {
        state.resume_failed = true;
        RetainNativeTablePause(pause);
    } else ReleaseNativeTablePause(pause);
    if (!restored || !resumed) NoteRestoreFailure();
    return restored && resumed;
}

bool UninstallCanonicalNativeTables() {
    NativeTablePause* pause = PrepareNativeTablePause();
    if (!pause) return false;
    if (!SuspendNativeTablePause(pause)) {
        ReleaseNativeTablePause(pause);
        return false;
    }
    const bool restored = RestoreCanonicalNativeTablesPaused();
    const bool resumed = ResumeNativeTablePause(pause);
    if (!resumed) RetainNativeTablePause(pause);
    else ReleaseNativeTablePause(pause);
    if (!restored || !resumed) NoteRestoreFailure();
    // Public uninstall cannot prove callback quiescence; keep executable storage.
    return restored && resumed;
}

bool InitializeCanonicalNativePrefixes(uintptr_t host_base) {
    if (host_base == 0 || !CanonicalTables::Instance().Materialized()) return false;
    struct PrefixSource { TableId id; uintptr_t rva; };
    const PrefixSource sources[] = {
        {TableId::kVehicle, RVA_NATIVE_VEHICLE_ROW0},
        {TableId::kVehicleFx, 0x0072CE5Cu},
        {TableId::kAmmo, RVA_NATIVE_AMMO_TABLE},
        {TableId::kAmmoDescriptor, RVA_NATIVE_AMMO_DESCRIPTOR_ROW0},
        {TableId::kAmmoModelView, RVA_NATIVE_AMMO_MODEL_VIEW_ROW0 - sizeof(uint32_t)},
        {TableId::kAmmoCounter, RVA_NATIVE_AMMO_COUNTER_ROW0},
        {TableId::kCrewTemplate, RVA_NATIVE_CREW_TEMPLATE_ROW0},
        {TableId::kPool, RVA_NATIVE_POOL_ROW0},
        {TableId::kPrimaryWeapon, 0x007F3D40u},
        {TableId::kPersonnelBodyName, RVA_NATIVE_BODY_NAME_ROW0},
        {TableId::kPersonnelStaticDescriptor, RVA_NATIVE_STATIC_DESCRIPTOR_ROW0},
        {TableId::kPersonnelNameView, 0x00686F60u},
        {TableId::kPersonnelSquad, RVA_NATIVE_SQUAD_ROW0},
        {TableId::kPersonnelSupportSelector, RVA_NATIVE_SUPPORT_SELECTOR_ROW0},
        {TableId::kPersonnelSupportPayload, RVA_NATIVE_SUPPORT_PAYLOAD_ROW0},
        {TableId::kPersonnelD38, RVA_NATIVE_PERSONNEL_WEAPON_SET_PHYSICAL0},
        {TableId::kPersonnelD40, RVA_NATIVE_PERSONNEL_D40_KEY0},
        {TableId::kPersonnelSmallarm, RVA_NATIVE_PERSONNEL_SMALLARM_ROW0},
        {TableId::kPersonnelCrewDefinition, RVA_NATIVE_PERSONNEL_CREW_DEFINITION_ROW0},
        {TableId::kPersonnelProfile, RVA_NATIVE_PERSONNEL_PROFILE_ROW0},
        {TableId::kPersonnelAppearance, RVA_NATIVE_PERSONNEL_APPEARANCE_ROW0},
        {TableId::kStationDescriptor, RVA_NATIVE_STATION_DESCRIPTOR_ROW0},
        {TableId::kStationMortar, MORTAR_PROFILE_NATIVE_ROW0_RVA},
        {TableId::kGrenadeRow, GRENADE_NATIVE_ROW0_RVA},
        {TableId::kGrenadeName, GRENADE_NATIVE_NAME_RVA},
        {TableId::kGrenadeClass, GRENADE_NATIVE_CLASS_RVA},
        {TableId::kGrenadeClass5Pool, GRENADE_CLASS5_POOL_NATIVE_RVA},
        {TableId::kAirSupportAircraft, RVA_NATIVE_AIR_AIRCRAFT_ROW0},
        {TableId::kAirSupportWindow, RVA_NATIVE_AIR_WINDOW_ROW0},
        {TableId::kAirSupportWeapon, RVA_NATIVE_AIR_WEAPON_ROW0},
        {TableId::kFoliageSpecies, kTreeSpeciesNativeRow0Rva},
        {TableId::kFoliagePlacement, kFoliagePlacementNativeRow0Rva},
        {TableId::kFacadeStyle, kFacadeStyleNativePhysicalVa - kPreferredBase},
        {TableId::kRoofStyle, kRoofStyleNativePhysicalVa - kPreferredBase},
    };
    for (const PrefixSource& source : sources) {
        PlannedTable plan{};
        if (!CanonicalTables::Instance().Planned(source.id, &plan) || plan.native_rows == 0 ||
            CanonicalTables::Instance().NativePrefixInitialized(source.id)) continue;
        MaterializeSpan span{};
        if (!CanonicalTables::Instance().SpanFor(source.id, &span) || span.stride != plan.stride ||
            !CanonicalTables::Instance().InitializeNativePrefix(
                source.id, reinterpret_cast<const uint8_t*>(host_base + source.rva),
                static_cast<size_t>(plan.native_rows) * plan.stride)) return false;
    }
    for (uint32_t id = 1; id < kTableIdLimit; ++id) {
        PlannedTable plan{};
        if (!CanonicalTables::Instance().Planned(static_cast<TableId>(id), &plan)) continue;
        if (plan.native_rows != 0 &&
            !CanonicalTables::Instance().NativePrefixInitialized(
                static_cast<TableId>(id))) return false;
    }
    return true;
}

bool PrepareVehicleFxTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                size_t entry_count) {
    if (entry_count <= kFxHostRows) return true;
    if (!host_base || !payload_base) return false;
    if (s_vehicle_fx.retained_table) return s_vehicle_fx.installed;
    const size_t appended = entry_count - kFxHostRows;
    if (appended > kFxMaxAppendedRows) {
        AIO_LOG_ERROR("[VehicleFxUnion] %zu appended rows exceed the %zu-row bound",
                      appended, kFxMaxAppendedRows);
        return false;
    }
    const UnionTableSpec spec{
        "VehicleFxUnion",
        kFxTableRva,
        kFxHostRows,
        kFxHostRows,
        kFxStride,
        0,
        kFxOperandSites,
        kFxSiteCount,
        nullptr,
        0,
        RowBoundForm::AbsoluteRowCount,  // unused: no bound site
        false,                           // +0x00 is the consumed f32, not an index
        kFxHostRows + kFxMaxAppendedRows,
    };
    // The payload's own prefix is the host copy; only the tail is appended, so a
    // converted row can never be shadowed by row 0 of the same payload.
    return PrepareUnionTable(host_base, payload_base + kFxHostRows * kFxStride,
                             entry_count, spec, s_vehicle_fx);
}

bool UninstallVehicleFxTableUnion() {
    return UninstallUnionTable(s_vehicle_fx, "VehicleFxUnion");
}

bool VehicleFxUnionInstalled() { return s_vehicle_fx.installed; }

void* GetVehicleFxTable() {
    return s_vehicle_fx.installed ? s_vehicle_fx.retained_table : nullptr;
}

size_t GetVehicleFxRowCount() { return s_vehicle_fx.installed ? s_vehicle_fx.rows : 0; }

namespace {
// Outcome of one 4-byte operand write. The three facts are independent on
// purpose: a failure after the field byte was stored is still a side effect the
// caller must be able to roll back, so `field_written` (the store happened) and
// `proven` (read-back equals the new value) are reported separately from the
// page-attribute restore.
struct DwordWriteOutcome {
    bool proven = false;        // read-back equals `value`
    bool field_written = false; // the store was executed (whether or not proven)
    bool protection_restored = false; // VirtualProtect put the old attribute back
    // Facts recorded as soon as they are known, so a caller that fails the write
    // can still roll it back: the pre-write value (read before the store) and the
    // page attribute observed before the store.
    uint32_t previous = 0;
    bool previous_known = false;
    DWORD protection = 0;
    bool protection_known = false;
};

// A 4-byte operand write with SEH containment and a bounded read-back proof.
// Every fact a rollback needs is reported through `outcome` BEFORE it can be
// lost to a later failure: `previous`/`protection` are filled in as soon as they
// are observed, and `field_written` is set immediately after the store.
DwordWriteOutcome WriteOperandDword(uint8_t* field, uint32_t value) {
    DwordWriteOutcome outcome;
    __try {
        DWORD old_protect = 0;
        if (!VirtualProtect(field, sizeof(uint32_t), PAGE_EXECUTE_READWRITE, &old_protect)) {
            return outcome;
        }
        outcome.protection = old_protect;
        outcome.protection_known = true;
        uint32_t previous = 0;
        std::memcpy(&previous, field, sizeof(previous));
        outcome.previous = previous;
        outcome.previous_known = true;
        std::memcpy(field, &value, sizeof(value));
        outcome.field_written = true;
        DWORD ignored = 0;
        outcome.protection_restored =
            VirtualProtect(field, sizeof(uint32_t), old_protect, &ignored) != FALSE;
        if (!FlushInstructionCache(GetCurrentProcess(), field, sizeof(uint32_t))) {
            return outcome;
        }
        uint32_t observed = 0;
        if (!ReadBytes(field, &observed, sizeof(observed))) return outcome;
        outcome.proven = observed == value;
        return outcome;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return outcome;
    }
}
}  // namespace

bool WriteTargetPointer32(void* address, uint32_t new_val, uint32_t* out_old_val) {
    if (!address) return false;
    const DwordWriteOutcome outcome =
        WriteOperandDword(static_cast<uint8_t*>(address), new_val);
    // This helper has no rollback channel: it reports true only for a fully
    // proven write, and a caller that needs the pre-write value on failure must
    // use WriteOperandDword's outcome instead.
    if (out_old_val && outcome.previous_known) *out_old_val = outcome.previous;
    return outcome.proven && outcome.protection_restored;
}


bool PrepareBodyNameRebase(uintptr_t host_base, const uint8_t* payload_base,
                           size_t entry_count) {
    const UnionTableSpec spec{"BodyName", 0xB686C0 - kPreferredBase, 18, 18, 0x44, 0,
        kBodyNameOperandSites, sizeof(kBodyNameOperandSites) / sizeof(kBodyNameOperandSites[0]),
        nullptr, 0, RowBoundForm::AbsoluteRowCount, false, 0x7FFFFFFFu / 0x44};
    return PrepareUnionTable(host_base, payload_base, entry_count, spec, s_body_names);
}

bool PrepareStaticDescriptorRebase(uintptr_t host_base, const uint8_t* payload_base,
                                   size_t entry_count) {
    const UnionTableSpec spec{"StaticDescriptor", 0xB69E00 - kPreferredBase,
        137, 137, 0x3C, 0, kStaticDescriptorOperandSites,
        sizeof(kStaticDescriptorOperandSites) / sizeof(kStaticDescriptorOperandSites[0]),
        nullptr, 0, RowBoundForm::AbsoluteRowCount, false, 0x7FFFFFFFu / 0x3C};
    return PrepareUnionTable(host_base, payload_base, entry_count, spec, s_static_descriptors);
}
void* GetRebasedPrimaryTable() {
    // Only a proven install publishes the union: a retained table whose operand
    // batch is unproven stays resident but is not handed to consumers, which keep
    // reading the native 118-row table.
    return s_primary_weapons.installed ? s_primary_weapons.retained_table : nullptr;
}

bool PreparePrimaryTableRebase(uintptr_t host_base, const uint8_t* payload_base,
                               size_t entry_count, void** out_rebased_table) {
    if (out_rebased_table) *out_rebased_table = nullptr;
    const UnionTableSpec spec{"Primary", 0x007F3D40u, kPrimaryNativeRows,
        kPrimaryNativeRows, 0x200, 0, kPrimaryWeaponOperandSites,
        sizeof(kPrimaryWeaponOperandSites) / sizeof(kPrimaryWeaponOperandSites[0]),
        nullptr, 0, RowBoundForm::AbsoluteRowCount, false, (0x7FFFFFFFu - 0x24) / 0x200, 0x24};
    if (!PrepareUnionTable(host_base, payload_base, entry_count, spec, s_primary_weapons))
        return false;
    if (out_rebased_table) *out_rebased_table = s_primary_weapons.retained_table;
    return true;
}

bool PreparePrimaryProducerRowCoverage(uintptr_t host_base) {
    if (!s_staging_native_tables || host_base != s_staged_native_host) return false;
    const size_t count = s_primary_weapons.rows;
    if (count <= kPrimaryNativeRows) return true;
    if (!StageNativeState(s_primary_producer, nullptr, count)) return false;
    const uint32_t bound = static_cast<uint32_t>(count);
    uint8_t guard[7] = {0x83, 0x3D, 0, 0, 0, 0, 0x76};
    const uint32_t cursor = kPrimaryProducerRowCursorRva;
    std::memcpy(guard + 2, &cursor, 4);
    uint8_t tail[9] = {0x83, 0xF8, 0x76, 0x0F, 0x8C};
    const uint32_t less = kPrimaryProducerTailLessRva - kPrimaryProducerTailResumeRva;
    std::memcpy(tail + 5, &less, 4);
    if (count <= 0x7F) {
        const uint8_t byte = static_cast<uint8_t>(count);
        if (!StageNativePatch(kPrimaryProducerEntryGuardRva, guard, 7, 6, 1, &byte) ||
            !StageNativePatch(kPrimaryProducerTailCompareRva, tail, 9, 2, 1, &byte)) return false;
    } else {
        auto* page = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000,
            MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        if (!page) return false;
        s_native_stubs.push_back(page);
        const uint32_t live_cursor = static_cast<uint32_t>(host_base + cursor - kPreferredBase);
        page[0] = 0x81; page[1] = 0x3D;
        std::memcpy(page + 2, &live_cursor, 4);
        std::memcpy(page + 6, &bound, 4);
        WriteRelativeJump32(page + 10, host_base + kPrimaryProducerEntryResumeRva);
        auto* second = page + 0x40;
        second[0] = 0x81; second[1] = 0xF8;
        std::memcpy(second + 2, &bound, 4);
        second[6] = 0x0F; second[7] = 0x8C;
        const uint32_t loop = static_cast<uint32_t>(host_base + kPrimaryProducerTailLessRva -
            (reinterpret_cast<uintptr_t>(second) + 12));
        std::memcpy(second + 8, &loop, 4);
        WriteRelativeJump32(second + 12, host_base + kPrimaryProducerTailResumeRva);
        uint8_t guard_jump[7] = {0xE9, 0, 0, 0, 0, 0x90, 0x90};
        uint8_t tail_jump[9] = {0xE9, 0, 0, 0, 0, 0x90, 0x90, 0x90, 0x90};
        const uint32_t entry_relative = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(page) -
            (host_base + kPrimaryProducerEntryGuardRva + 5));
        const uint32_t tail_relative = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(second) -
            (host_base + kPrimaryProducerTailCompareRva + 5));
        std::memcpy(guard_jump + 1, &entry_relative, 4);
        std::memcpy(tail_jump + 1, &tail_relative, 4);
        if (!FlushInstructionCache(GetCurrentProcess(), page, 0x1000) ||
            !StageNativePatch(kPrimaryProducerEntryGuardRva, guard, 7, 0, 7, guard_jump) ||
            !StageNativePatch(kPrimaryProducerTailCompareRva, tail, 9, 0, 9, tail_jump)) return false;
    }
    s_prepared_primary_bound = bound;
    return true;
}

bool UninstallPrimaryProducerRowCoverage() {
    return UninstallUnionTable(s_primary_producer, "PrimaryProducer");
}

uint32_t GetPrimaryProducerRowBound() { return s_primary_coverage.bound; }

bool UninstallPrimaryTableRebase() {
    const bool producer = UninstallPrimaryProducerRowCoverage();
    const bool primary = UninstallUnionTable(s_primary_weapons, "Primary");
    return producer && primary;
}

namespace {
// -- private weapon-id compound table (FUN_0069E330) --------------------------
//
// FUN_0069E330 addresses one 12-byte entry per expanded weapon id as
// `[id*3*4 + disp32]` (0x0069E3D3/0x0069E412 compute id*3), i.e. entry `id`
// starts at table + id*12. The native table is 133 entries (ids 0x00..0x84,
// 1596 bytes) at 0x00AD8D28 and ends exactly where the 0x00AD9364 weapon-set
// block table begins, so it cannot be extended in place. The private copy keeps
// the first 0x100 ids byte-identical to the host image and appends the private
// leaf ids after them.
constexpr uintptr_t kWeaponAliasNativeRva = 0x006D8D28;  // 0x00AD8D28
constexpr size_t kWeaponAliasEntryBytes = 12;
constexpr size_t kWeaponAliasCopiedIds = 0x100;

// Every instruction in the image that reads the 12-byte alias table. The four
// FUN_0069E330 operands are the ones 91 retargeted; the rest are the same read
// performed by the other consumers of the resolver's id domain:
//
//   FUN_005B6980 @0x005B6AE9  hi, resolver-internal variant lookup (native ids only)
//   FUN_005B6F60 @0x005B7097/0x005B70A1  lo/hi, Gun base ctor (object +0x5C/+0x60)
//   FUN_005BE870 @0x005BE8D2  lo, factory gate row
//   FUN_006338B0 @0x00633960/0x0063396A  lo/hi, availability
//   FUN_00633C60 @0x00633CF4/0x00633CFE  lo/hi, availability
//   FUN_006B5000 @0x006B50AA  lo, primary row; 0x006B50DA lo for the class-B id
//   FUN_006B5320 @0x006B53FE/0x006B5405 and 0x006B5483/0x006B548A  lo/hi, inventory
//   FUN_006B5680 @0x006B5733/0x006B573D and 0x006B57B9/0x006B57C0  lo/hi, parameters
//   FUN_006B5230 @0x006B528E/0x006B52B1  lo (id 0x77..0x83 branch)
//               @0x006B5278/0x006B52BA  hi (same branch)
//
// `physical_delta` is the byte offset the instruction's disp32 has from
// 0x00AD8D28, so the retargeted disp is `table + physical_delta`: 0 for the lo
// column, 4 for the hi column, and 0x594 for the two instructions whose index
// is `3*(id - 0x77)`, which folds the id-119 entry base into the displacement
// (effective address `0x00AD8D28 + 12*id` is unchanged). Retargeting is
// byte-neutral for every native id: the private copy's first 0x100 entries are
// byte-identical to the host image and native ids stop at 0x84. It is what makes
// the private leaf ids (0x100 + ordinal - 118) readable at all - the resolver
// hands those ids to these consumers, and the native table ends after 133
// entries (0x00AD8D28 + 133*12 = 0x00AD9364, the weapon-set block table).
inline constexpr NativeTableOperandSite kWeaponAliasOperandSites[] = {
    {0x0029E3D6, 3, 7, 0, {0x8B, 0x14, 0x8D, 0x28, 0x8D, 0xAD, 0x00}},
    {0x0029E3DD, 3, 7, 4, {0x8B, 0x0C, 0x8D, 0x2C, 0x8D, 0xAD, 0x00}},
    {0x0029E415, 3, 7, 0, {0x8B, 0x0C, 0x85, 0x28, 0x8D, 0xAD, 0x00}},
    {0x0029E41C, 3, 7, 4, {0x8B, 0x3C, 0x85, 0x2C, 0x8D, 0xAD, 0x00}},
    {0x001B6AE9, 3, 7, 4, {0x8B, 0x0C, 0x85, 0x2C, 0x8D, 0xAD, 0x00}},
    {0x001B7097, 3, 7, 0, {0x8B, 0x04, 0x8D, 0x28, 0x8D, 0xAD, 0x00}},
    {0x001B70A1, 3, 7, 4, {0x8B, 0x04, 0x8D, 0x2C, 0x8D, 0xAD, 0x00}},
    {0x001BE8D2, 3, 7, 0, {0x8B, 0x34, 0x85, 0x28, 0x8D, 0xAD, 0x00}},
    {0x00233960, 3, 7, 0, {0x8B, 0x3C, 0x85, 0x28, 0x8D, 0xAD, 0x00}},
    {0x0023396A, 3, 7, 4, {0x8B, 0x04, 0x85, 0x2C, 0x8D, 0xAD, 0x00}},
    {0x00233CF4, 3, 7, 0, {0x8B, 0x34, 0x85, 0x28, 0x8D, 0xAD, 0x00}},
    {0x00233CFE, 3, 7, 4, {0x8B, 0x04, 0x85, 0x2C, 0x8D, 0xAD, 0x00}},
    {0x002B50AA, 3, 7, 0, {0x8B, 0x1C, 0x85, 0x28, 0x8D, 0xAD, 0x00}},
    {0x002B50DA, 3, 7, 0x594, {0x8B, 0x3C, 0x85, 0xBC, 0x92, 0xAD, 0x00}},
    {0x002B53FE, 3, 7, 0, {0x8B, 0x0C, 0x85, 0x28, 0x8D, 0xAD, 0x00}},
    {0x002B5405, 3, 7, 4, {0x8B, 0x04, 0x85, 0x2C, 0x8D, 0xAD, 0x00}},
    {0x002B5483, 3, 7, 0, {0x8B, 0x34, 0x85, 0x28, 0x8D, 0xAD, 0x00}},
    {0x002B548A, 3, 7, 4, {0x8B, 0x04, 0x85, 0x2C, 0x8D, 0xAD, 0x00}},
    {0x002B5733, 3, 7, 0, {0x8B, 0x34, 0x85, 0x28, 0x8D, 0xAD, 0x00}},
    {0x002B573D, 3, 7, 4, {0x8B, 0x04, 0x85, 0x2C, 0x8D, 0xAD, 0x00}},
    {0x002B57B9, 3, 7, 0, {0x8B, 0x34, 0x85, 0x28, 0x8D, 0xAD, 0x00}},
    {0x002B57C0, 3, 7, 4, {0x8B, 0x04, 0x85, 0x2C, 0x8D, 0xAD, 0x00}},
    {0x002B528E, 3, 7, 0x594, {0x8B, 0x0C, 0xBD, 0xBC, 0x92, 0xAD, 0x00}},
    {0x002B52B1, 3, 7, 0x594, {0x8B, 0x0C, 0xBD, 0xBC, 0x92, 0xAD, 0x00}},
    {0x002B5278, 3, 7, 0x598, {0x8B, 0x0C, 0xBD, 0xC0, 0x92, 0xAD, 0x00}},
    {0x002B52BA, 3, 7, 0x598, {0x8B, 0x0C, 0xBD, 0xC0, 0x92, 0xAD, 0x00}},
};
constexpr size_t kWeaponAliasSiteCount =
    sizeof(kWeaponAliasOperandSites) / sizeof(kWeaponAliasOperandSites[0]);
static_assert(kWeaponAliasSiteCount == 26,
              "the alias operands are the 26 captured alias-table reads");

}  // namespace

bool PreparePrivateWeaponAliasTable(uintptr_t host_base) {
    if (!s_staging_native_tables || host_base != s_staged_native_host ||
        s_weapon_alias.table || s_weapon_alias.suspension_unresolved) return false;
    const size_t private_rows = GetPrivatePrimaryRouteEntryCount();
    if (!private_rows) return true;
    const size_t limit = GetPrivateWeaponLeafIdLimit();
    if (limit <= kWeaponAliasCopiedIds || limit > SIZE_MAX / kWeaponAliasEntryBytes) return false;
    auto* table = CanonicalTables::Instance().BorrowHostRegion(
        CanonicalTables::HostRegion::kWeaponAlias, limit * kWeaponAliasEntryBytes);
    if (!table || !StageNativeState(s_alias_union, table, limit)) return false;
    s_weapon_alias.table = table;
    s_weapon_alias.entries = limit;
    if (!ReadBytes(reinterpret_cast<void*>(host_base + kWeaponAliasNativeRva), table,
                   kWeaponAliasCopiedIds * kWeaponAliasEntryBytes)) return false;
    for (size_t i = 0; i < private_rows; ++i) {
        const uint32_t ordinal = kPrivatePrimaryFirstOrdinal + static_cast<uint32_t>(i);
        const uint32_t id = MakePrivateWeaponLeafId(ordinal);
        if (id < kWeaponAliasCopiedIds || id >= limit) return false;
        const uint32_t entry[3] = {ordinal, 0, 0};
        std::memcpy(table + id * kWeaponAliasEntryBytes, entry, sizeof(entry));
    }
    for (const auto& site : kWeaponAliasOperandSites) {
        if (!StageNativeOperand(site, static_cast<uint32_t>(
            reinterpret_cast<uintptr_t>(table) + site.physical_delta))) return false;
    }
    return true;
}

void* GetPrivateWeaponAliasTable() {
    return s_weapon_alias.installed.load(std::memory_order_acquire) ? s_weapon_alias.table
                                                                    : nullptr;
}

size_t GetPrivateWeaponAliasEntryCount() {
    return s_weapon_alias.installed.load(std::memory_order_acquire) ? s_weapon_alias.entries : 0;
}

bool PrivateWeaponAliasThreadStateIsUnproven() { return s_weapon_alias.suspension_unresolved; }

bool UninstallPrivateWeaponAliasTable() {
    return UninstallUnionTable(s_alias_union, "WeaponAlias");
}

#if defined(AIO_ALIAS_OFFLINE_RELEASE)
// Offline-only release of the retired allocation. The name carries the precondition
// that no other translation unit can check: the caller asserts that this build has
// no consumer which could hold a private leaf id - no detour is installed, no game
// thread is running the consumers, and the process is a private PE mapping. It is
// compiled only for the harnesses that define AIO_ALIAS_OFFLINE_RELEASE, so the
// production build has no way to free the identity domain.
bool ReleaseRetiredPrivateWeaponAliasTableForOfflineHarness() {
    if (s_weapon_alias.suspension_unresolved ||
        CanonicalTables::Instance().RetainedAfterRestoreFailure()) return false;
    for (const auto& patch : s_native_patches)
        if (patch.owner == &s_alias_union && (patch.attempted_bytes || patch.flush_owed))
            return false;
    for (const auto& page : s_native_pages) if (page.owed) return false;
    s_weapon_alias.installed.store(false, std::memory_order_release);
    s_weapon_alias.table = nullptr;
    s_weapon_alias.entries = 0;
    return true;  // Canonical remains the sole allocation owner.
}
#endif  // AIO_ALIAS_OFFLINE_RELEASE

// Every captured Ammo descriptor operand addresses a field inside the native 40
// rows, so the shared at-or-past-the-end rule is never reached. Assert that
// instead of relying on it: an operand beyond the native extent would mean the
// captured inventory spans the neighbouring native table.
constexpr bool AmmoDescriptorDeltasInsideNativeRows() {
    constexpr size_t kNativeBytes =
        NATIVE_AMMO_DESCRIPTOR_ROW_COUNT * AMMO_DESCRIPTOR_ROW_STRIDE;
    constexpr size_t kSiteCount =
        sizeof(kAmmoDescriptorOperandSites) / sizeof(kAmmoDescriptorOperandSites[0]);
    for (size_t i = 0; i < kSiteCount; ++i) {
        const auto& site = kAmmoDescriptorOperandSites[i];
        if (static_cast<size_t>(site.physical_delta) + sizeof(uint32_t) > kNativeBytes) return false;
        if (site.instruction_size > 15u) return false;
        if (static_cast<size_t>(site.field_offset) + sizeof(uint32_t) >
            static_cast<size_t>(site.instruction_size)) {
            return false;
        }
    }
    return true;
}
static_assert(AmmoDescriptorDeltasInsideNativeRows(),
              "every Ammo descriptor operand must address a field inside the 40 native rows");

bool PrepareAmmoDescriptorTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                     size_t entry_count) {
    static_assert(sizeof(kAmmoDescriptorOperandSites) /
                      sizeof(kAmmoDescriptorOperandSites[0]) == 169,
                  "the Ammo descriptor address whitelist is the 169 captured table operands");
    static_assert(NATIVE_AMMO_DESCRIPTOR_ROW_COUNT * AMMO_DESCRIPTOR_ROW_STRIDE == 3040,
                  "the native Ammo descriptor table is 40 * 0x4C = 3040 bytes");

    if (entry_count <= NATIVE_AMMO_DESCRIPTOR_ROW_COUNT) return true;
    if (!host_base || !payload_base) return false;
    if (entry_count > AMMO_DESCRIPTOR_UNION_MAX_ROWS) {
        AIO_LOG_ERROR("[AmmoDescriptorUnion] %zu rows exceed the %u-row implementation bound; no operands changed",
                      entry_count, static_cast<unsigned>(AMMO_DESCRIPTOR_UNION_MAX_ROWS));
        return false;
    }

    const UnionTableSpec spec{
        "AmmoDescriptorUnion",
        RVA_NATIVE_AMMO_DESCRIPTOR_ROW0,
        NATIVE_AMMO_DESCRIPTOR_ROW_COUNT,
        NATIVE_AMMO_DESCRIPTOR_ROW_COUNT,  // no placeholder rows before the payload
        AMMO_DESCRIPTOR_ROW_STRIDE,
        0,                                 // no native append path
        kAmmoDescriptorOperandSites,
        sizeof(kAmmoDescriptorOperandSites) / sizeof(kAmmoDescriptorOperandSites[0]),
        nullptr,
        0,
        RowBoundForm::AbsoluteRowCount,    // unused with a zero bound-site count
        false,                             // +0x00 is the packed class code, never the union row
        AMMO_DESCRIPTOR_UNION_MAX_ROWS,
    };
    return PrepareUnionTable(host_base, payload_base, entry_count, spec, s_ammo_descriptors);
}

bool PrepareAmmoTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                           size_t entry_count) {
    // 593 native rows (`NATIVE_MAX_AMMO_ID + 1`, IDs 1..592 plus row 0). The
    // private ID base is 596, so rows 593..595 exist only as placeholders: no
    // valid ID named them before, and they stay zero (the native absent-record
    // encoding) instead of importing the weapon-station table that starts four
    // bytes past the Ammo table.
    constexpr size_t kNativeRows = NATIVE_MAX_AMMO_ID + 1;
    constexpr size_t kPrefixRows = SHADOW_AMMO_BASE;
    static_assert(kNativeRows == 593, "native Ammo table is 593 rows (0..592)");
    static_assert(kPrefixRows == kNativeRows + 3,
                  "private Ammo IDs start at 596: three unused rows precede them");
    static_assert(sizeof(kAmmoOperandSites) / sizeof(kAmmoOperandSites[0]) == 308,
                  "the Ammo operand whitelist is 308 table operands after the four "
                  "primary-table scan bounds moved to primary_weapon_sites.generated.h");
    static_assert(sizeof(kAmmoRowBoundSites) / sizeof(kAmmoRowBoundSites[0]) == 32,
                  "the Ammo row bound rewrite set is the 32 verified 593-row comparisons");

    const UnionTableSpec spec{
        "AmmoUnion",
        RVA_NATIVE_AMMO_TABLE,
        kNativeRows,
        kPrefixRows,
        AMMO_RECORD_STRIDE,
        0,                                              // no native append path
        kAmmoOperandSites,
        sizeof(kAmmoOperandSites) / sizeof(kAmmoOperandSites[0]),
        kAmmoRowBoundSites,
        sizeof(kAmmoRowBoundSites) / sizeof(kAmmoRowBoundSites[0]),
        RowBoundForm::PlusRowDelta,
        false,                                          // rows carry their own +0x00
        SHADOW_AMMO_END_ID,
    };
    return PrepareUnionTable(host_base, payload_base, entry_count, spec, s_ammo_union);
}


bool PrepareVehicleTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                              size_t entry_count, size_t slack_rows) {
    constexpr size_t kSiteCount =
        sizeof(kVehicleOperandSites) / sizeof(kVehicleOperandSites[0]);
    constexpr size_t kBoundCount =
        sizeof(kVehicleRowBoundSites) / sizeof(kVehicleRowBoundSites[0]);
    static_assert(kSiteCount > 0, "vehicle operand whitelist must not be empty");
    static_assert(kBoundCount == 5,
                  "the vehicle row bound rewrite set is the five verified 180-row comparisons");

    if (entry_count <= NATIVE_VEHICLE_ROW_COUNT) return true;
    if (!host_base || !payload_base || slack_rows == 0) return false;
    if (entry_count > MAX_SIGNED_VEHICLE_TOKEN ||
        entry_count + slack_rows > MAX_SIGNED_VEHICLE_TOKEN) return false;

    // Slack rows are part of the allocation only: the native append path
    // (FUN_0074f4c0 + DAT_00E3FFAC) writes past the last valid row, and an
    // unallocated write would corrupt unrelated memory. They stay zero and are
    // never valid rows, so the row-count bounds and the token-scan end both stop
    // at entry_count.
    //
    // The generated whitelist is merged with the two operands the generator's
    // scan window cannot reach (see kVehicleBlockWalkEndSites): the row-block
    // walk end and the availability-block allocation. Both are verified and
    // written in the same suspended batch as every other vehicle operand, so no
    // reader can observe a raised walk bound with the native allocation size.
    auto merged_sites = [&]() {
        std::vector<NativeTableOperandSite> sites(
            kVehicleOperandSites, kVehicleOperandSites + kSiteCount);
        sites.insert(sites.end(),
                     kVehicleBlockWalkEndSites,
                     kVehicleBlockWalkEndSites +
                         sizeof(kVehicleBlockWalkEndSites) / sizeof(kVehicleBlockWalkEndSites[0]));
        return sites;
    }();
    auto merged_bounds = [&]() {
        std::vector<NativeTableImmediateSite> bounds(
            kVehicleRowBoundSites, kVehicleRowBoundSites + kBoundCount);
        bounds.insert(
            bounds.end(), kVehicleAvailabilityBlockSites,
            kVehicleAvailabilityBlockSites +
                sizeof(kVehicleAvailabilityBlockSites) /
                    sizeof(kVehicleAvailabilityBlockSites[0]));
        return bounds;
    }();

    const UnionTableSpec spec{
        "VehicleUnion",
        RVA_NATIVE_VEHICLE_ROW0,
        NATIVE_VEHICLE_ROW_COUNT,
        NATIVE_VEHICLE_ROW_COUNT,
        VEHICLE_RECORD_STRIDE,
        slack_rows,
        merged_sites.data(),
        merged_sites.size(),
        merged_bounds.data(),
        merged_bounds.size(),
        RowBoundForm::AbsoluteRowCount,
        true,                                           // project the row index into +0x00
        MAX_SIGNED_VEHICLE_TOKEN,
    };
    return PrepareUnionTable(host_base, payload_base, entry_count, spec, s_vehicle_union);
}

void* GetUnionVehicleTable() {
    // A retained table from a failed batch is never published: the consumer must
    // fall back to the native rows, whose pointers it can still verify.
    return s_vehicle_union.installed ? s_vehicle_union.retained_table : nullptr;
}

size_t GetUnionVehicleRowCount() {
    return s_vehicle_union.rows;
}

bool PrepareCrewTemplateTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                   size_t entry_count) {
    // 749 native rows x 0x54 at 0x00B7C724; +0x18 is the seven-slot array and
    // +0x50 is the row's own index + 1. The converted rows come from the packs
    // (union indices assigned by (source_title, source_crew_template_id)), so the
    // installer never invents an identity. The table cannot grow in place:
    // 0xB8BCE8 is both the table end and the first byte of a following
    // 0x1C-stride array.
    constexpr size_t kNativeRows = static_cast<size_t>(kCrewTemplateNativeRows);
    constexpr size_t kStride = static_cast<size_t>(kCrewTemplateRowStride);
    static_assert(kNativeRows == NATIVE_CREW_TEMPLATE_ROW_COUNT,
                  "the generated crew-template header and ShadowTable agree on the row count");
    static_assert(kStride == CREW_TEMPLATE_RECORD_STRIDE,
                  "the generated crew-template header and ShadowTable agree on the stride");
    static_assert(sizeof(kCrewTemplateOperandSites) / sizeof(kCrewTemplateOperandSites[0]) == 37,
                  "the crew-template address whitelist is the 34 read operands (including "
                  "the two row0 - 4 dispatch bases) plus the three token-scan table-end compares");

    if (entry_count <= kNativeRows) return true;
    if (!payload_base || !host_base) return false;

    // The save path writes a row's +0x00 token and the load scan maps the token
    // back to a row index, so an appended token that also appears in the native
    // 749 rows would make the scan ambiguous. Refuse before touching anything.
    const size_t appended_rows = entry_count - kNativeRows;
    uint8_t native_token_bytes[sizeof(uint16_t)] = {};
    for (size_t i = 0; i < kNativeRows; ++i) {
        if (!ReadBytes(reinterpret_cast<const void*>(
                           host_base + kCrewTemplateNativeRow0Rva + i * kStride),
                       native_token_bytes, sizeof(native_token_bytes))) {
            AIO_LOG_ERROR("[CrewTemplateUnion] Cannot read native row %zu; no operands changed", i);
            return false;
        }
        uint16_t native_token = 0;
        std::memcpy(&native_token, native_token_bytes, sizeof(native_token));
        for (size_t j = 0; j < appended_rows; ++j) {
            uint16_t appended_token = 0;
            std::memcpy(&appended_token, payload_base + j * kStride, sizeof(appended_token));
            if (appended_token == native_token) {
                AIO_LOG_ERROR("[CrewTemplateUnion] Converted row %zu token %u collides with native row %zu; no operands changed",
                              j, static_cast<unsigned>(appended_token), i);
                return false;
            }
        }
    }
    // +0x50 must be the row's own index + 1; the assignment wrote it, so a
    // mismatch means the payload and the entry count disagree.
    for (size_t j = 0; j < appended_rows; ++j) {
        uint32_t self_index = 0;
        std::memcpy(&self_index, payload_base + j * kStride + CREW_TEMPLATE_SELF_INDEX_OFFSET,
                    sizeof(self_index));
        if (self_index != static_cast<uint32_t>(kNativeRows + j + 1)) {
            AIO_LOG_ERROR("[CrewTemplateUnion] Converted row %zu self index %u is not %zu",
                          j, self_index, kNativeRows + j + 1);
            return false;
        }
    }

    const UnionTableSpec spec{
        "CrewTemplateUnion",
        kCrewTemplateNativeRow0Rva,
        kNativeRows,
        kNativeRows,
        kStride,
        0,
        kCrewTemplateOperandSites,
        sizeof(kCrewTemplateOperandSites) / sizeof(kCrewTemplateOperandSites[0]),
        // No fixed-count immediate is left: the three token-scan limits hold the
        // absolute native table-end address, so they are address operands above
        // (physical_delta 0xF5C4) and reach the union table end by the same
        // at-or-past-the-end rule as every other end operand.
        nullptr,
        0,
        RowBoundForm::AbsoluteRowCount,  // unused with a zero bound-site count
        false,  // +0x00 is the token; the assignment already wrote +0x50
        entry_count + 1,
    };
    return PrepareUnionTable(host_base, payload_base, entry_count, spec, s_crew_templates);
}

bool UninstallCrewTemplateTableUnion() {
    return UninstallUnionTable(s_crew_templates, "CrewTemplateUnion");
}

bool PrepareStationDescriptorTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                        size_t entry_count) {
    // 109 id-first rows x 0x1C at 0x00B8E770 (aio/analysis/aps_host_data_port_20261106.md
    // §2). The generated operand header is union-row-relative: the 63 class
    // operands carry delta 0x04 + class_field, and the 0x00766115 id read carries
    // delta 0x00. FUN_00765080's `CMP dword ptr [ECX*4+0xB8E770],0x69` uses
    // ECX = descriptor index * 7, so the scale-4 address walks the same 0x1C
    // stride and must follow the appended ids; leaving it on the old table reads
    // past the native 109 rows for every private id.
    constexpr size_t kNativeRows = static_cast<size_t>(NATIVE_STATION_DESCRIPTOR_ROWS);
    constexpr size_t kStride = STATION_DESCRIPTOR_ROW_STRIDE;
    constexpr size_t kSiteCount =
        sizeof(kStationDescriptorOperandSites) / sizeof(kStationDescriptorOperandSites[0]);
    static_assert(kStride == 0x1C, "station descriptor rows are 28 bytes");
    static_assert(kNativeRows == 109, "the native station table has 109 rows");
    static_assert(kSiteCount > 0, "the station operand whitelist must not be empty");

    if (entry_count <= kNativeRows) return true;
    if (!payload_base || !host_base) return false;
    // Station ids are u32; no native row-count compare or end bound exists. The
    // only hard limit is the union allocator's 0x7FFFFFFF-byte bound, expressed
    // in rows here so the multiply cannot wrap. Do not reintroduce a
    // generated-count gate.
    constexpr size_t kMaxRows = 0x7FFFFFFFu / kStride;
    if (entry_count > kMaxRows) {
        AIO_LOG_ERROR("[StationDescriptorUnion] %zu rows exceed the allocator row bound",
                      entry_count);
        return false;
    }
    // ShadowTable::PrepareStationDescriptorUnionRows builds the payload as the
    // 109 native id-first rows followed by the appended rows. The generic
    // installer copies the native rows from the host image itself, so it must
    // receive only the appended region; otherwise it would append copies of the
    // native prefix instead of the pack rows.
    const size_t kNativeBytes = kNativeRows * kStride;
    const uint8_t* private_payload = payload_base + kNativeBytes;
    // The payload must already carry the appended ids; ShadowTable composed
    // them, and a mismatch means the payload and the entry count disagree.
    for (size_t i = 0; i < entry_count - kNativeRows; ++i) {
        uint32_t id = 0;
        std::memcpy(&id, private_payload + i * kStride, sizeof(id));
        if (id != static_cast<uint32_t>(kNativeRows + i)) {
            AIO_LOG_ERROR("[StationDescriptorUnion] Converted row %zu id %u is not %zu",
                          i, id, kNativeRows + i);
            return false;
        }
    }

    const UnionTableSpec spec{
        "StationDescriptorUnion",
        RVA_NATIVE_STATION_DESCRIPTOR_ROW0,
        kNativeRows,
        kNativeRows,
        kStride,
        0,
        kStationDescriptorOperandSites,
        kSiteCount,
        // No row-count immediate and no end-compare operand: the class scan
        // compares a field value (0x69), not a table bound.
        nullptr,
        0,
        RowBoundForm::AbsoluteRowCount,  // unused with a zero bound-site count
        true,                            // +0x00 is the id; keep it = appended id
        kMaxRows,
    };
    return PrepareUnionTable(host_base, private_payload, entry_count, spec, s_station_descriptors);
}

constexpr uintptr_t kPersonnelD38Row0Rva = 0x00B272C0 - 0x400000;
constexpr uintptr_t kPersonnelD40Row0Rva = 0x00B23EC0 - 0x400000;
constexpr uintptr_t kPersonnelSquadRow0Rva = 0x00B729D0 - 0x400000;
constexpr uintptr_t kSupportSelectorRow0Rva = 0x00B77D70 - 0x400000;
constexpr uintptr_t kSupportPayloadRow0Rva = 0x00B78040 - 0x400000;
constexpr uintptr_t kPersonnelCrewDefinitionRow0Rva = 0x00C52D80 - 0x400000;
constexpr uintptr_t kPersonnelProfileRow0Rva = 0x00B6CE50 - 0x400000;
constexpr uintptr_t kPersonnelAppearanceRow0Rva = 0x00B2D440 - 0x400000;

bool PreparePersonnelD38TableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                   size_t entry_count) {
    // Plain 0x38-stride weapon-set table at physical key/id base 0x00B272C0
    // (aio/analysis/personnel_d38_union_20261107.md). Each row is
    // [u32 record id][0x34 payload], so consumers address the payload base
    // 0x00B272C4 (physical + 4). Native rows are ids 0..401; the dword after
    // the last row at 0x00B2CAB0 is the 0 sentinel that row 401's consumer
    // window reads at +0x34, and the next independent float array begins at
    // 0x00B2CAB4 = 0x00B272C4 + 402*0x38 (Listing reference
    // `[EDX*0x4+0x00B2CAB4]` from FUN_0070DDE0 at 0x0070DF04). The old
    // 401-row figure was an enumerated index maximum, not the table extent.
    //
    // The consumer window's +0x34 is the NEXT physical row's leading record id,
    // not a field or a chain: it is the same adjacent dword the source producer
    // named `row_chain_index` at source consumer 0x00B66CB4 (= physical
    // 0x00B66CB0 + 4). No analyzed consumer reads it. Private rows therefore
    // mirror D40's [key][payload] form: ShadowTable provides the 0x34 payload
    // and this installer writes the union row index into the leading dword, so
    // a private row's +0x34 is the next row's key (or the trailing zero
    // sentinel), never a producer chain value.
    //
    // There is no row-count immediate and no end-compare operand: an instruction
    // scan for operands containing "0xb2ca" finds no code reference to the
    // table end. The 23 whitelisted operands are row-base or row-field reads;
    // their deltas are physical-base-relative (payload delta + 4), and consumers
    // build the row address as index*7*8, so the union keeps the 0x38 stride.
    constexpr size_t kNativeRows = 402;
    constexpr size_t kStride = 0x38;
    constexpr size_t kSiteCount =
        sizeof(kPersonnelD38OperandSites) / sizeof(kPersonnelD38OperandSites[0]);
    static_assert(kStride == 0x38, "D38 rows are 0x38 bytes");
    static_assert(kNativeRows == 402,
                  "0xB272C0 + 402*0x38 = 0xB2CAB0, then the 0 sentinel and the "
                  "float array at 0xB2CAB4");
    static_assert(kSiteCount == 23, "the D38 operand whitelist has 23 captured sites");

    if (entry_count <= kNativeRows) return true;
    if (!host_base || !payload_base) return false;
    // One slack row supplies the zero sentinel dword read by the last private
    // row's consumer window at +0x34. Valid rows stay 0..entry_count-1.
    constexpr size_t kSlackRows = 1;
    constexpr size_t kMaxRows = 0x7FFFFFFFu / kStride - kSlackRows;
    if (entry_count > kMaxRows) {
        AIO_LOG_ERROR("[PersonnelD38Union] %zu rows exceed the allocator row bound",
                      entry_count);
        return false;
    }

    const UnionTableSpec spec{
        "PersonnelD38Union",
        kPersonnelD38Row0Rva,
        kNativeRows,
        kNativeRows,
        kStride,
        kSlackRows,
        kPersonnelD38OperandSites,
        kSiteCount,
        nullptr,
        0,
        RowBoundForm::AbsoluteRowCount,  // no row-count immediate exists
        true,  // private row +0x00 is the union index/key, exactly like D40
        kMaxRows,
    };
    return PrepareUnionTable(host_base, payload_base, entry_count, spec, s_personnel_d38);
}

void* GetUnionPersonnelD38Table() {
    if (!s_personnel_d38.installed || !s_personnel_d38.retained_table) return nullptr;
    // Native consumers address the payload base 0x00B272C4 = physical 0xB272C0
    // + 4. Return that base, matching GetUnionPersonnelD40Table.
    return static_cast<uint8_t*>(s_personnel_d38.retained_table) + sizeof(uint32_t);
}

size_t GetUnionPersonnelD38RowCount() {
    return s_personnel_d38.rows;
}

bool PreparePersonnelD40TableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                   size_t entry_count) {
    constexpr size_t kNativeRows = 208;
    constexpr size_t kStride = 0x40;
    constexpr size_t kSiteCount =
        sizeof(kPersonnelD40OperandSites) / sizeof(kPersonnelD40OperandSites[0]);
    static_assert(kStride == 0x40, "D40 slots are 0x40 bytes");
    static_assert(kNativeRows == 208,
                  "D40 has 208 slots: key 207 at 0xB27280, payload end 0xB272C4 "
                  "is the first byte of the 0x38-stride table at 0xB272C4");
    static_assert(kSiteCount > 0, "the D40 operand whitelist must not be empty");

    if (entry_count <= kNativeRows) return true;
    if (!host_base || !payload_base) return false;

    // One slack row supplies the dword after the last valid row. The last D40
    // consumer window is 0x3C bytes, so a row at the allocation edge reads the
    // slack row's key rather than the following page. Valid rows stay
    // 0..entry_count-1; the slack row is never referenced by an index.
    constexpr size_t kSlackRows = 1;

    const UnionTableSpec spec{
        "PersonnelD40Union",
        kPersonnelD40Row0Rva,
        kNativeRows,
        kNativeRows,
        kStride,
        kSlackRows,
        kPersonnelD40OperandSites,
        kSiteCount,
        // D40 consumers index the payload base by crew-definition +0x14 with
        // `index * 0x40`; no native row-count compare exists to widen.
        nullptr,
        0,
        RowBoundForm::AbsoluteRowCount,
        true,  // private slot +0x00 is the union index/key
        0x7FFFFFFFu / kStride,
    };
    return PrepareUnionTable(host_base, payload_base, entry_count, spec, s_personnel_d40);
}

void* GetUnionPersonnelD40Table() {
    if (!s_personnel_d40.installed || !s_personnel_d40.retained_table) return nullptr;
    // Native consumers name the payload base 0x00B23EC4, four bytes past the
    // key/index base copied into the union. This getter returns that payload
    // base, not the physical key base: WPN15A's payload + 0x18 is physical
    // +0x1C (the smallarm column at native 0x00B23EDC).
    return static_cast<uint8_t*>(s_personnel_d40.retained_table) + sizeof(uint32_t);
}

size_t GetUnionPersonnelD40RowCount() {
    return s_personnel_d40.rows;
}

bool PreparePersonnelSquadTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                     size_t entry_count) {
    // Plain 0x28-stride type-5 squad table at physical base 0x00B729D0.
    // Each row is [u32 index][u16 token + 2 pad][u32 Name][u32 Name][u32][u32]
    // [u8 formation + 3 pad][u32 team0][u32 team1][u32 team2]:
    //   +0x00 row index (== row number in all 125 native rows),
    //   +0x04 persistent u16 token,
    //   +0x08/+0x0C prepared Name indices,
    //   +0x10/+0x14 header dwords,
    //   +0x18 formation-type byte,
    //   +0x1C/+0x20/+0x24 team ids (type-6 crew-template rows; 0 = empty).
    // The table ends at 0x00B73D58; the dword there is the first dword of an
    // unrelated NUL-terminated string, so no row field crosses a neighbour
    // table and no slack is required for a field read. FUN_006d4ce0 scans the
    // token column from 0x00B729D4 and compares the walking pointer to
    // 0x00B73D5C = token base + 125*0x28, four bytes past the last row; the
    // compare address is not dereferenced. FUN_006d4d00 and the other consumers
    // listed in squad_sites.generated.h index rows with id*5*8 and read fields
    // through the row base, so only the captured absolute operands need
    // retargeting.
    //
    // Private rows are [u32 index][0x24 payload] at the same stride, appended
    // from row 125 in the order ShadowTable::PreparePersonnelSquadUnionRows
    // assigned (sorted by source title/squad id). The installer writes each
    // appended row's +0x00 to its union index and keeps the producer payload
    // otherwise verbatim. One zero guard row is allocated so a hypothetical
    // next-row read stays inside the allocation; valid rows remain
    // 0..entry_count-1 and the scan bound keeps following
    // `valid_bytes + (native_bytes + 4 - native_bytes)`.
    constexpr size_t kNativeRows = kPersonnelSquadNativeRows;
    constexpr size_t kStride = kPersonnelSquadStride;
    constexpr size_t kSiteCount =
        sizeof(kPersonnelSquadOperandSites) / sizeof(kPersonnelSquadOperandSites[0]);
    static_assert(kStride == 0x28, "squad rows are 0x28 bytes");
    static_assert(kNativeRows == 125,
                  "0xB729D0 + 125*0x28 = 0xB73D58; token scan end 0xB73D5C = "
                  "0xB729D4 + 125*0x28");
    static_assert(kSiteCount == 23, "the squad operand whitelist has 23 captured sites");
    static_assert(kPersonnelSquadScanEndDelta == kNativeRows * kStride + 4,
                  "token scan end = token base + 125*0x28 = table end + 4");

    if (entry_count <= kNativeRows) return true;
    if (!host_base || !payload_base) return false;
    constexpr size_t kSlackRows = 1;
    constexpr size_t kMaxRows = 0x7FFFFFFFu / kStride - kSlackRows;
    if (entry_count > kMaxRows) {
        AIO_LOG_ERROR("[PersonnelSquadUnion] %zu rows exceed the allocator row bound",
                      entry_count);
        return false;
    }

    const UnionTableSpec spec{
        "PersonnelSquadUnion",
        kPersonnelSquadRow0Rva,
        kNativeRows,
        kNativeRows,
        kStride,
        kSlackRows,
        kPersonnelSquadOperandSites,
        kSiteCount,
        // No row-count immediate exists; the two token-scan bounds are address
        // operands and take the generic at-or-past-the-end rule.
        nullptr,
        0,
        RowBoundForm::AbsoluteRowCount,
        true,  // +0x00 is the row index; appended rows carry their union index
        kMaxRows,
    };
    return PrepareUnionTable(host_base, payload_base, entry_count, spec, s_personnel_squad);
}

void* GetUnionPersonnelSquadTable() {
    if (!s_personnel_squad.installed || !s_personnel_squad.retained_table) return nullptr;
    // Native consumers address the physical row base 0x00B729D0 directly
    // (row id * 5 * 8 + base), not a +4 consumer base.
    return s_personnel_squad.retained_table;
}

size_t GetUnionPersonnelSquadRowCount() {
    return s_personnel_squad.rows;
}

// ---------------------------------------------------------------------------
// Type_tag 9 support selector + payload tables (0x00B77D70 / 0x00B78040).
//
// The two tables are adjacent, so a private row cannot be appended in place.
// Each installer therefore copies its native rows into a private allocation and
// retargets only the captured consumers; the native table itself is untouched.
// The selector's +0x04 and the payload's +0x04 are persisted 16-bit stream keys
// (FUN_00728160 case 9 / FUN_006e50b0 read the wire value, scan the key column
// and store the matching row index). A private key must be positive, fit the
// 16-bit wire domain, and differ from every native key and every other private
// key of the same table; a duplicate would make the scan resolve a save to the
// wrong row.
namespace {

bool ValidateSupportStreamKeys(const char* label, uintptr_t host_base,
                               uintptr_t native_row0_rva, size_t native_rows,
                               size_t stride, const uint8_t* payload_base,
                               size_t private_rows) {
    std::unordered_set<uint32_t> known;
    known.reserve(native_rows + private_rows);
    uint8_t bytes[sizeof(uint32_t)] = {};
    for (size_t i = 0; i < native_rows; ++i) {
        if (!ReadBytes(reinterpret_cast<const void*>(
                           host_base + native_row0_rva + i * stride + 0x04),
                       bytes, sizeof(bytes))) {
            AIO_LOG_ERROR("[%s] Cannot read native row %zu stream key", label, i);
            return false;
        }
        uint32_t key = 0;
        std::memcpy(&key, bytes, sizeof(key));
        known.insert(key);
    }
    for (size_t i = 0; i < private_rows; ++i) {
        std::memcpy(bytes, payload_base + i * stride + 0x04, sizeof(bytes));
        uint32_t key = 0;
        std::memcpy(&key, bytes, sizeof(key));
        if (key == 0 || key > 0x7FFFu) {
            AIO_LOG_ERROR("[%s] Private row %zu stream key %u is outside the positive "
                          "16-bit wire domain", label, i, key);
            return false;
        }
        if (!known.insert(key).second) {
            AIO_LOG_ERROR("[%s] Private row %zu stream key %u collides with a native or "
                          "another private row", label, i, key);
            return false;
        }
    }
    return true;
}

}  // namespace

bool PrepareSupportSelectorTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                      size_t entry_count) {
    // 36 rows x 0x14 at 0x00B77D70. The native table ends exactly at
    // 0x00B78040, the payload table's first byte. FUN_00728160 case 9 reads a
    // 16-bit wire key, scans this table's +0x04 column from 0x00B77D74 with a
    // 0x14 stride and compares the walking pointer to 0x00B78044 = selector
    // base + 36*0x14 + 4, then stores the matched index at object +0x0C; the
    // constructor FUN_006e4d50 indexes +0x08/+0x0C/+0x10 by that index and
    // addresses the payload as 0x00B78040 + payload_index*0xB0. The 15 captured
    // operands (12 field reads + the +0x04 key read + the scan start/end) are
    // retargeted; register-relative reads follow the row base and need no site.
    constexpr size_t kNativeRows = kSupportSelectorNativeRows;
    constexpr size_t kStride = kSupportSelectorStride;
    constexpr size_t kSiteCount =
        sizeof(kSupportSelectorOperandSites) / sizeof(kSupportSelectorOperandSites[0]);
    static_assert(kStride == 0x14, "support selector rows are 0x14 bytes");
    static_assert(kNativeRows == 36,
                  "0xB77D70 + 36*0x14 = 0xB78040, the payload table base");
    static_assert(kSiteCount == 15,
                  "the selector whitelist has 15 captured sites (12 fields + key read + "
                  "scan start/end)");
    static_assert(kSupportSelectorScanEndDelta == kNativeRows * kStride + 4,
                  "selector key-scan end = selector base + 36*0x14 + 4");
    if (entry_count <= kNativeRows) return true;
    if (!host_base || !payload_base) return false;
    constexpr size_t kSlackRows = 1;
    constexpr size_t kMaxRows = 0x7FFFFFFFu / kStride - kSlackRows;
    if (entry_count > kMaxRows) {
        AIO_LOG_ERROR("[SupportSelectorUnion] %zu rows exceed the allocator row bound",
                      entry_count);
        return false;
    }
    if (!ValidateSupportStreamKeys("SupportSelectorUnion", host_base,
                                   kSupportSelectorRow0Rva, kNativeRows, kStride,
                                   payload_base, entry_count - kNativeRows)) {
        return false;
    }
    const UnionTableSpec spec{
        "SupportSelectorUnion",
        kSupportSelectorRow0Rva,
        kNativeRows,
        kNativeRows,
        kStride,
        kSlackRows,
        kSupportSelectorOperandSites,
        kSiteCount,
        nullptr,
        0,
        RowBoundForm::AbsoluteRowCount,
        true,  // +0x00 is the row id; appended rows carry their union index
        kMaxRows,
    };
    return PrepareUnionTable(host_base, payload_base, entry_count, spec, s_support_selector);
}

void* GetUnionSupportSelectorTable() {
    if (!s_support_selector.installed || !s_support_selector.retained_table) return nullptr;
    return s_support_selector.retained_table;
}

size_t GetUnionSupportSelectorRowCount() {
    return s_support_selector.rows;
}

bool PrepareSupportPayloadTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                     size_t entry_count) {
    // 25 rows x 0xB0 at 0x00B78040. Row fields used by captured consumers:
    //   +0x00 row id (no captured reader; kept = union row),
    //   +0x04 persisted payload stream key (FUN_006e50b0),
    //   +0x08/+0x0C/+0x10 Name ordinals,
    //   +0x14 parameter-table index (0x20 stride at 0x00B74908),
    //   +0x18..+0x38 scalar fields read by the artillery/AI paths,
    //   +0x34 five (Ammo row, count) pairs, +0x5C NUL token,
    //   +0xA4/+0xA8/+0xAC secondary identity dwords.
    // FUN_006e50b0 walks +0x04 from 0x00B78044 with a 0xB0 stride and compares
    // the walking pointer to 0x00B79174 = base + 4 + 25*0xB0. FUN_005b7d30 /
    // FUN_005bb420 / FUN_005bd650 (and their FUN_006e45e0 / FUN_006e4610 /
    // FUN_006e4640 twins) walk row 1's +0xA4/+0xA8/+0xAC with the same stride
    // and compare to base + 25*0xB0 + field (0x00B79214/18/1C). All four end
    // operands take the generic at-or-past-the-end rule so appended rows stay
    // inside every scan. The following 0x1C-stride table at 0x00B79174 and its
    // [reg*4+const] consumers are a different structure and are not patched.
    constexpr size_t kNativeRows = kSupportPayloadNativeRows;
    constexpr size_t kStride = kSupportPayloadStride;
    constexpr size_t kSiteCount =
        sizeof(kSupportPayloadOperandSites) / sizeof(kSupportPayloadOperandSites[0]);
    static_assert(kStride == 0xB0, "support payload rows are 0xB0 bytes");
    static_assert(kNativeRows == 25,
                  "0xB78040 + 25*0xB0 = 0xB79170; main scan end 0xB79174");
    static_assert(kSiteCount == 73, "the payload whitelist has 73 captured sites");
    static_assert(kSupportPayloadScanEndDelta == 4 + kNativeRows * kStride,
                  "payload main scan end = payload base + 4 + 25*0xB0");
    if (entry_count <= kNativeRows) return true;
    if (!host_base || !payload_base) return false;
    constexpr size_t kSlackRows = 1;
    constexpr size_t kMaxRows = 0x7FFFFFFFu / kStride - kSlackRows;
    if (entry_count > kMaxRows) {
        AIO_LOG_ERROR("[SupportPayloadUnion] %zu rows exceed the allocator row bound",
                      entry_count);
        return false;
    }
    if (!ValidateSupportStreamKeys("SupportPayloadUnion", host_base,
                                   kSupportPayloadRow0Rva, kNativeRows, kStride,
                                   payload_base, entry_count - kNativeRows)) {
        return false;
    }
    const UnionTableSpec spec{
        "SupportPayloadUnion",
        kSupportPayloadRow0Rva,
        kNativeRows,
        kNativeRows,
        kStride,
        kSlackRows,
        kSupportPayloadOperandSites,
        kSiteCount,
        nullptr,
        0,
        RowBoundForm::AbsoluteRowCount,
        true,  // +0x00 is the row id; appended rows carry their union index
        kMaxRows,
    };
    return PrepareUnionTable(host_base, payload_base, entry_count, spec, s_support_payload);
}

void* GetUnionSupportPayloadTable() {
    if (!s_support_payload.installed || !s_support_payload.retained_table) return nullptr;
    return s_support_payload.retained_table;
}

size_t GetUnionSupportPayloadRowCount() {
    return s_support_payload.rows;
}


// ---------------------------------------------------------------------------
// Shared model-stem/metadata view union (0x30 stride, physical base 0xA86F60,
// consumer base +4) and the smallarm table union that indexes it.


bool PreparePersonnelNameViewUnion(uintptr_t host_base,
                                   const uint8_t* payload_base,
                                   size_t entry_count) {
    constexpr size_t kNativeRows = kPersonnelNameViewNativeRows;
    constexpr size_t kStride = kPersonnelNameViewStride;
    if (entry_count <= kNativeRows) return true;
    if (entry_count > kPersonnelNameViewPrivateRowLimit) {
        AIO_LOG_ERROR("[PersonnelNameViewUnion] %zu rows exceed the private window %u",
                      entry_count, kPersonnelNameViewPrivateRowLimit - 1);
        return false;
    }
    if (!host_base || !payload_base) return false;
    if (s_name_view_operands.retained_table) return s_name_view_operands.installed;
    if (!s_staging_native_tables || host_base != s_staged_native_host) return false;

    MaterializeSpan span{};
    PlannedTable planned{};
    if (!CanonicalTables::Instance().Planned(TableId::kPersonnelNameView, &planned) ||
        !CanonicalTables::Instance().SpanFor(TableId::kPersonnelNameView, &span) ||
        planned.private_rows != entry_count - kNativeRows ||
        planned.prefix_rows != kNativeRows || planned.stride != kStride ||
        span.bytes == nullptr ||
        payload_base != span.bytes + kNativeRows * kStride + kPersonnelNameViewPrefixBytes ||
        !CanonicalTables::Instance().NativePrefixInitialized(TableId::kPersonnelNameView)) {
        return false;
    }
    if (entry_count > (0x7FFFFFFFu - kPersonnelNameViewPrefixBytes) / kStride) return false;

    uint8_t* table = CanonicalTables::Instance().BorrowPartition(
        TableId::kPersonnelNameView, entry_count * kStride + kPersonnelNameViewPrefixBytes);
    if (!table || table != span.bytes) return false;

    for (size_t i = 0; i < entry_count; ++i) {
        uint32_t ordinal = 0;
        std::memcpy(&ordinal, table + i * kStride, sizeof(ordinal));
        if (ordinal != i) {
            AIO_LOG_ERROR("[PersonnelNameViewUnion] Row %zu prefix %u disagrees with canonical ordinal",
                          i, ordinal);
            return false;
        }
        if (i >= kNativeRows) {
            const uint8_t* stem = table + i * kStride + kPersonnelNameViewPrefixBytes;
            bool terminated = false;
            for (size_t b = 0; b < 0x20; ++b) {
                if (stem[b] == 0) {
                    terminated = true;
                    break;
                }
            }
            if (!terminated) {
                AIO_LOG_ERROR("[PersonnelNameViewUnion] Row %zu stem is not NUL terminated", i);
                return false;
            }
        }
    }
    uint32_t tail = 0;
    std::memcpy(&tail, table + entry_count * kStride, sizeof(tail));
    if (tail != 0) {
        AIO_LOG_ERROR("[PersonnelNameViewUnion] Tail sentinel after row %zu is %u, expected 0",
                      entry_count - 1, tail);
        return false;
    }

    if (!StageNativeState(s_name_view_operands, table, entry_count)) return false;
    for (const auto& site : kPersonnelNameViewOperandSites) {
        if (!StageNativeOperand(site, static_cast<uint32_t>(
            reinterpret_cast<uintptr_t>(table) + site.physical_delta))) return false;
    }
    return true;
}

void* GetUnionPersonnelNameViewTable() {
    if (!s_name_view_operands.installed || !s_name_view_operands.retained_table) return nullptr;
    return static_cast<uint8_t*>(s_name_view_operands.retained_table) +
           kPersonnelNameViewPrefixBytes;
}

size_t GetUnionPersonnelNameViewRowCount() {
    return s_name_view_operands.rows;
}

// --- Separate Ammo registries ------------------------------------------------
//
// The Ammo model-view registry (0x28-kind/token rows) and the counter-category
// registry (0x24 icon rows) are distinct native tables: the shared 0x30
// name-view pipeline never touches them, and neither table is merged into the
// Ammo payload rows. Each gets its own union, appended after the native rows.

namespace {
constexpr size_t kAmmoModelViewNativeRows = 32;
constexpr size_t kAmmoModelViewStride = 0x28;
// ShadowTable::PrepareAmmoModelViewUnionRows prepares at most 32 private rows
// (AMMO_MODEL_VIEW_UNION_MAX_ROWS = 64 total); the installer enforces the same
// staging bound so a payload from any other producer cannot exceed the contract.
constexpr size_t kAmmoModelViewMaxRows = 64;
// Physical row 0 is 0x00AD9850; consumers address the kind column 4 bytes later
// (0x00AD9854) and the token column at +8 (0x00AD9858), so the union base and
// every captured delta below are consumer-relative.
} // namespace

bool PrepareAmmoModelViewUnion(uintptr_t host_base, const uint8_t* payload_base,
                               size_t entry_count) {
    // Host image (span read 2026-11-07): physical row i at 0x00AD9850 + i*0x28
    // is [u32 row index][u32 kind][32-byte NUL token]. The 32 native rows hold
    // index i and the dword after the last token at 0x00AD9D50 is the row-32
    // index sentinel 0; the next structure starts at 0x00AD9D54 (dword 0x64).
    // Every consumer in ammo_model_view_sites.generated.h reads the kind column
    // (physical +4, consumer +0x00) or the token column (physical +8, consumer
    // +0x04), and Ammo row +0x54 supplies the row index. The 4 bytes at
    // consumer +0x24 are the NEXT physical row's index (row 31 reads the row-32
    // zero sentinel), i.e. the same adjacent-dword shape as D38's +0x34: no
    // captured instruction reads that slot. The installer still reproduces the
    // native i+1/0 values in the staged rows so the copied invariant survives,
    // because it costs nothing and keeps the union byte-compatible.
    //
    // Canonical owns physical rows, with the consumer view four bytes later.
    // Private kind/token bytes were converted once by the binary materializer.
    if (entry_count <= kAmmoModelViewNativeRows) return true;
    if (entry_count > kAmmoModelViewMaxRows) {
        AIO_LOG_ERROR("[AmmoModelViewUnion] %zu rows exceed the allocator row bound",
                      entry_count);
        return false;
    }
    if (!host_base || !payload_base) return false;
    if (s_ammo_model_views.retained_table) return s_ammo_model_views.installed;

    MaterializeSpan span{};
    PlannedTable planned{};
    if (!CanonicalTables::Instance().Planned(TableId::kAmmoModelView, &planned) ||
        !CanonicalTables::Instance().SpanFor(TableId::kAmmoModelView, &span) ||
        planned.private_rows != entry_count - kAmmoModelViewNativeRows ||
        planned.prefix_rows != kAmmoModelViewNativeRows ||
        planned.stride != kAmmoModelViewStride || span.bytes == nullptr ||
        payload_base != span.bytes + kAmmoModelViewNativeRows * kAmmoModelViewStride + 4 ||
        !s_staging_native_tables || host_base != s_staged_native_host ||
        !CanonicalTables::Instance().NativePrefixInitialized(TableId::kAmmoModelView))
        return false;
    uint8_t* table = CanonicalTables::Instance().BorrowPartition(
        TableId::kAmmoModelView, entry_count * kAmmoModelViewStride + 4);
    if (!table || table != span.bytes) return false;
    for (size_t i = 0; i < entry_count; ++i) {
        uint32_t ordinal = 0;
        std::memcpy(&ordinal, table + i * kAmmoModelViewStride, sizeof(ordinal));
        if (ordinal != i) return false;
    }
    uint32_t tail = 0;
    std::memcpy(&tail, table + entry_count * kAmmoModelViewStride, sizeof(tail));
    if (tail || !StageNativeState(s_ammo_model_views, table, entry_count)) return false;
    for (const auto& site : kAmmoModelViewOperandSites) {
        const int64_t target = static_cast<int64_t>(reinterpret_cast<uintptr_t>(table)) + 4 +
            UnionPrivateOffset(site.physical_delta,
                               kAmmoModelViewNativeRows * kAmmoModelViewStride,
                               entry_count * kAmmoModelViewStride);
        if (target < 0 || target > UINT32_MAX ||
            !StageNativeOperand(site, static_cast<uint32_t>(target))) return false;
    }
    return true;
}

void* GetUnionAmmoModelViewTable() {
    if (!s_ammo_model_views.installed || !s_ammo_model_views.retained_table) return nullptr;
    return static_cast<uint8_t*>(s_ammo_model_views.retained_table) + 4;
}

size_t GetUnionAmmoModelViewRowCount() {
    return s_ammo_model_views.rows;
}

void* GetUnionAmmoTable() {
    if (!s_ammo_union.installed || !s_ammo_union.retained_table) return nullptr;
    return s_ammo_union.retained_table;
}

size_t GetUnionAmmoRowCount() {
    return s_ammo_union.rows;
}


bool PreparePersonnelSmallArmTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                        size_t entry_count) {
    constexpr size_t kNativeRows = 31;
    constexpr size_t kStride = 0x1CC;
    constexpr size_t kSiteCount = sizeof(kPersonnelSmallArmOperandSites) /
                                  sizeof(kPersonnelSmallArmOperandSites[0]);
    constexpr size_t kBoundCount = sizeof(kPersonnelSmallArmRowBoundSites) /
                                   sizeof(kPersonnelSmallArmRowBoundSites[0]);
    constexpr size_t kSlackRows = 1;
    constexpr size_t kMaxRows = (0x7FFFFFFFu - kSlackRows) / kStride;
    static_assert(kStride == 0x1CC, "smallarm rows are 0x1CC bytes");
    static_assert(kSiteCount == 79, "the smallarm address whitelist has 79 captured sites");
    static_assert(kBoundCount == 8,
                  "the smallarm row-bound rewrite set has 8 imm8 compares (including the "
                  "FUN_0069E330 crew-equipment compare at 0x0069E460)");

    if (entry_count <= kNativeRows) return true;
    if (!host_base || !payload_base) return false;
    // The eight native row bounds are `83 /7 1F` imm8 compares; a wider value
    // cannot be written in place without replacing the following instruction.
    if (entry_count > 0x7F) {
        AIO_LOG_ERROR("[PersonnelSmallArmUnion] %zu rows do not fit the native imm8 row bounds",
                      entry_count);
        return false;
    }
    // A private row that names a private view row is already guaranteed by
    // ShadowTable to be in the installed union's map; when every tag is a
    // native index (< 328) the name-view union is not needed and the value
    // passes through unchanged.
    const size_t private_rows = entry_count - kNativeRows;
    MaterializeSpan smallarm_span{};
    PlannedTable smallarm_plan{};
    if (!CanonicalTables::Instance().Planned(TableId::kPersonnelSmallarm, &smallarm_plan) ||
        !CanonicalTables::Instance().SpanFor(TableId::kPersonnelSmallarm, &smallarm_span) ||
        smallarm_plan.private_rows != private_rows || smallarm_plan.stride != kStride ||
        smallarm_span.bytes == nullptr) return false;
    const uint8_t* adjusted = smallarm_span.bytes + smallarm_span.private_row0 * smallarm_span.stride;
    for (size_t i = 0; i < private_rows; ++i) {
        const uint8_t* row = adjusted + i * kStride;
        uint32_t tag_row = 0;
        std::memcpy(&tag_row, row + PERSONNEL_SMALLARM_TAG_OFFSET, sizeof(tag_row));
        if (tag_row >= kPersonnelNameViewNativeRows && tag_row >= s_name_view_operands.rows) {
            AIO_LOG_ERROR("[PersonnelSmallArmUnion] Private row %zu references name-view row %u "
                          "outside prepared table (%zu rows)",
                          i, tag_row, s_name_view_operands.rows);
            return false;
        }
    }

    const UnionTableSpec spec{
        "PersonnelSmallArmUnion",
        RVA_NATIVE_PERSONNEL_SMALLARM_ROW0,
        kNativeRows,
        kNativeRows,
        kStride,
        kSlackRows,
        kPersonnelSmallArmOperandSites,
        kSiteCount,
        kPersonnelSmallArmRowBoundSites,
        kBoundCount,
        RowBoundForm::AbsoluteRowCount,
        true,  // private row +0x00 is the union row index
        kMaxRows,
    };
    return PrepareUnionTable(host_base, smallarm_span.bytes, entry_count, spec, s_personnel_smallarm);
}

void* GetUnionPersonnelSmallArmTable() {
    if (!s_personnel_smallarm.installed || !s_personnel_smallarm.retained_table) return nullptr;
    // Native consumers view the row from +0x20 (0xC12370 + 0x20 = 0xC12390).
    return static_cast<uint8_t*>(s_personnel_smallarm.retained_table) + 0x20;
}

void* GetUnionPersonnelSmallArmRowBase() {
    if (!s_personnel_smallarm.installed || !s_personnel_smallarm.retained_table) return nullptr;
    // Row base: the value the rebased +0x174 / +0x34 operands address.
    return s_personnel_smallarm.retained_table;
}

size_t GetUnionPersonnelSmallArmRowCount() {
    return s_personnel_smallarm.rows;
}

bool PreparePersonnelCrewDefinitionTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                              size_t entry_count) {
    constexpr size_t kNativeRows = 815;
    constexpr size_t kStride = 0x18;
    constexpr size_t kMaxRows = 65536;  // token at +0x04 is read as u16
    constexpr size_t kSiteCount = sizeof(kPersonnelCrewDefinitionOperandSites) /
                                  sizeof(kPersonnelCrewDefinitionOperandSites[0]);
    constexpr size_t kBoundCount = sizeof(kPersonnelCrewDefinitionRowBoundSites) /
                                   sizeof(kPersonnelCrewDefinitionRowBoundSites[0]);
    static_assert(kStride == 0x18, "crew-definition rows are 0x18 bytes");
    static_assert(kNativeRows == 815,
                  "C52D84 + 815*0x18 = C579EC is the native token-scan end");
    static_assert(kSiteCount > 0, "the crew-definition operand whitelist must not be empty");
    static_assert(kBoundCount == 1,
                  "the crew-definition index-1 bound is the single FUN_006B5320 guard");

    if (entry_count <= kNativeRows) return true;
    if (!host_base || !payload_base) return false;

    const UnionTableSpec spec{
        "PersonnelCrewDefinitionUnion",
        kPersonnelCrewDefinitionRow0Rva,
        kNativeRows,
        kNativeRows,
        kStride,
        0,
        kPersonnelCrewDefinitionOperandSites,
        kSiteCount,
        kPersonnelCrewDefinitionRowBoundSites,
        kBoundCount,
        RowBoundForm::LastRowMinusOne,
        true,  // private row +0x00 is rewritten to the global union index
        kMaxRows,
    };
    return PrepareUnionTable(host_base, payload_base, entry_count, spec,
                             s_personnel_crew_definitions);
}

void* GetUnionPersonnelCrewDefinitionTable() {
    return s_personnel_crew_definitions.installed
               ? s_personnel_crew_definitions.retained_table
               : nullptr;
}

bool PreparePersonnelProfileTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                       size_t entry_count) {
    constexpr size_t kNativeRows = 24;
    constexpr size_t kStride = 0x3C4;
    constexpr size_t kSiteCount =
        sizeof(kPersonnelProfileOperandSites) / sizeof(kPersonnelProfileOperandSites[0]);
    static_assert(kStride == 0x3C4, "profile rows are 0x3C4 bytes");
    static_assert(kNativeRows == 24, "B6CE50 + 24*0x3C4 = B728B0");
    static_assert(kSiteCount > 0, "the profile operand whitelist must not be empty");

    if (entry_count <= kNativeRows) return true;
    if (!host_base || !payload_base) return false;

    const UnionTableSpec spec{
        "PersonnelProfileUnion",
        kPersonnelProfileRow0Rva,
        kNativeRows,
        kNativeRows,
        kStride,
        0,
        kPersonnelProfileOperandSites,
        kSiteCount,
        nullptr,
        0,
        RowBoundForm::AbsoluteRowCount,
        false,  // +0x00 is native profile data, not the union index
        0x7FFFFFFFu / kStride,
    };
    return PrepareUnionTable(host_base, payload_base, entry_count, spec, s_personnel_profiles);
}

void* GetUnionPersonnelProfileTable() {
    return s_personnel_profiles.installed ? s_personnel_profiles.retained_table : nullptr;
}

bool PreparePersonnelAppearanceTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                          size_t entry_count) {
    constexpr size_t kNativeRows = 59;
    constexpr size_t kStride = 0xFF0;
    constexpr size_t kSiteCount = sizeof(kPersonnelAppearanceOperandSites) /
                                  sizeof(kPersonnelAppearanceOperandSites[0]);
    static_assert(kStride == 0xFF0, "appearance rows are 0xFF0 bytes");
    static_assert(kNativeRows == 59,
                  "B2D444 + 59*0xFF0 = B68094 is the native key-scan end");
    static_assert(kSiteCount > 0, "the appearance operand whitelist must not be empty");

    if (entry_count <= kNativeRows) return true;
    if (!host_base || !payload_base) return false;

    // Native reader FUN_0069F860:
    //   006A00FD MOV EAX,0x00B2D444          ; key column walk start
    //   006A0102 CMP EDX,[EAX] / 006A0104 JZ ; EDX = MOVSX16 wire key
    //   006A0106 ADD EAX,0xFF0 / ... / 006A010C CMP EAX,0x00B68094
    //   006A0113 MOV [ESI+0x348],1           ; not-found fallback, untouched
    //   006A011F CMP ECX,0x3B                ; found-index clamp, imm8 (83 F9 3B)
    //   006A0122 MOV EAX,1 / 006A0127 CMOVGE ECX,EAX / 006A012A MOV [ESI+0x348],ECX
    //
    // The imm8 is sign-extended, so entry_count 0x80..0xFF would make the clamp
    // compare ECX against a negative dword and force every found index to 1.
    // 0..0x7F keeps the native encoding byte-for-byte; above that the installer
    // replaces the three-byte CMP and the five-byte MOV into EAX with an
    // eight-byte JMP to a private stub that performs `CMP ECX,entry_count` with
    // a real 32-bit immediate, reloads EAX=1 and resumes at the native CMOVGE.
    // The reader's found index is bounded by the rewritten scan end, so the
    // clamp remains a defensive path with the same meaning at any row count.
    constexpr size_t kMaxRows = 0x7FFFFFFFu / kStride;
    if (entry_count > kMaxRows) {
        AIO_LOG_ERROR("[PersonnelAppearanceUnion] %zu rows exceed the allocator row bound",
                      entry_count);
        return false;
    }

    const NativeTableImmediateSite* bound_sites = nullptr;
    size_t bound_site_count = 0;
    WideRowBoundStub wide_bound{};
    const WideRowBoundStub* wide_bound_ptr = nullptr;
    if (entry_count <= 0x7F) {
        bound_sites = kPersonnelAppearanceByteBoundSites;
        bound_site_count =
            sizeof(kPersonnelAppearanceByteBoundSites) /
            sizeof(kPersonnelAppearanceByteBoundSites[0]);
    } else {
        // Instruction 006A011F (CMP ECX,0x3B) plus 006A0122 (MOV EAX,1). The next
        // instruction, 006A0127 (CMOVGE ECX,EAX), is not modified. The only branch
        // to 006A011F is the key-match JZ at 006A0104; nothing targets 006A0122.
        wide_bound.instruction_rva = 0x002A011F;
        const uint8_t kOriginal[8] = {0x83, 0xF9, 0x3B, 0xB8, 0x01, 0x00, 0x00, 0x00};
        std::memcpy(wide_bound.original_bytes, kOriginal, sizeof(kOriginal));
        wide_bound.resume_rva = 0x002A0127;
        wide_bound.bound = static_cast<uint32_t>(entry_count);
        wide_bound_ptr = &wide_bound;
    }

    const UnionTableSpec spec{
        "PersonnelAppearanceUnion",
        kPersonnelAppearanceRow0Rva,
        kNativeRows,
        kNativeRows,
        kStride,
        0,
        kPersonnelAppearanceOperandSites,
        kSiteCount,
        bound_sites,
        bound_site_count,
        RowBoundForm::AbsoluteRowCount,  // 0x3B -> entry_count
        true,  // private row +0x00 is the union index; caller writes +0x04 key
        kMaxRows,
    };
    return PrepareUnionTable(host_base, payload_base, entry_count, spec,
                             s_personnel_appearances, wide_bound_ptr);
}

void* GetUnionPersonnelAppearanceTable() {
    return s_personnel_appearances.installed ? s_personnel_appearances.retained_table : nullptr;
}

size_t GetUnionPersonnelAppearanceRowCount() {
    return s_personnel_appearances.rows;
}

void* GetUnionStationDescriptorTable() {
    // Same rule as every other union getter: only a proven batch publishes the
    // table. The hook verifiers treat a non-null pointer as "the live union".
    return s_station_descriptors.installed ? s_station_descriptors.retained_table : nullptr;
}

size_t GetUnionStationDescriptorRowCount() {
    return s_station_descriptors.rows;
}

bool PreparePoolTableUnion(uintptr_t host_base, const uint8_t* union_rows,
                           size_t entry_count) {
    constexpr size_t kNativeRows = kPoolNativeRows;
    constexpr size_t kStride = kPoolStride;
    constexpr size_t kSiteCount = sizeof(kPoolOperandSites) / sizeof(kPoolOperandSites[0]);
    static_assert(kNativeRows == NATIVE_POOL_ROW_COUNT,
                  "pool native row count must match ShadowTable");
    static_assert(kStride == POOL_RECORD_STRIDE,
                  "pool record stride must match 0xD0");
    static_assert(kPoolNativeRow0Rva == RVA_NATIVE_POOL_ROW0,
                  "pool row 0 RVA must match 0x006E0770");
    static_assert(kSiteCount == 22,
                  "pool operand whitelist must contain the 22 verified sites");
    static_assert(kPoolTokenScanEndDelta == kNativeRows * kStride + 4,
                  "token scan end 0x00AE68F4 = table base + 120*0xD0 + 4");

    if (entry_count <= kNativeRows) return true;
    if (!host_base || !union_rows) return false;

    constexpr size_t kSlackRows = 1;
    constexpr size_t kMaxRows = 0x7FFFFFFFu / kStride - kSlackRows;
    if (entry_count > kMaxRows) {
        AIO_LOG_ERROR("[PoolUnion] %zu rows exceed the allocator row bound", entry_count);
        return false;
    }

    const uint8_t* payload_base = union_rows + kNativeRows * kStride;
    const UnionTableSpec spec{
        "PoolUnion",
        kPoolNativeRow0Rva,
        kNativeRows,
        kNativeRows,
        kStride,
        kSlackRows,
        kPoolOperandSites,
        kSiteCount,
        nullptr,
        0,
        RowBoundForm::AbsoluteRowCount,
        true,   // project union row ordinal into appended +0x00, keeping validated +0x04 token
        kMaxRows,
    };
    return PrepareUnionTable(host_base, payload_base, entry_count, spec, s_pool_union);
}

bool UninstallPoolTableUnion() {
    return UninstallUnionTable(s_pool_union, "PoolUnion");
}

void* GetUnionPoolTable() {
    return s_pool_union.installed ? s_pool_union.retained_table : nullptr;
}

size_t GetUnionPoolRowCount() {
    return s_pool_union.rows;
}

bool PrepareFoliageTableUnion(uintptr_t host_base,
                              const uint8_t* species_union_rows, size_t species_count,
                              const uint8_t* placement_union_rows, size_t placement_count) {
    constexpr size_t kSpeciesSiteCount =
        sizeof(kTreeSpeciesOperandSites) / sizeof(kTreeSpeciesOperandSites[0]);
    constexpr size_t kPlacementSiteCount =
        sizeof(kFoliagePlacementOperandSites) / sizeof(kFoliagePlacementOperandSites[0]);
    constexpr size_t kPlacementBoundCount =
        sizeof(kFoliagePlacementBoundSites) / sizeof(kFoliagePlacementBoundSites[0]);
    static_assert(kSpeciesSiteCount == 2, "expected 2 TreeSpecies operand sites");
    static_assert(kPlacementSiteCount == 10, "expected 10 FoliagePlacement operand sites");
    static_assert(kPlacementBoundCount == 1, "expected 1 FoliagePlacement loop bound site");

    if (species_count <= kTreeSpeciesNativeRows &&
        placement_count <= kFoliagePlacementNativeRows) {
        return true;
    }
    if (!host_base || !species_union_rows || !placement_union_rows) return false;
    if (species_count <= kTreeSpeciesNativeRows || placement_count <= kFoliagePlacementNativeRows) {
        return false;
    }

    const uint8_t* species_payload =
        species_union_rows + kTreeSpeciesNativeRows * kTreeSpeciesStride;
    const UnionTableSpec species_spec{
        "TreeSpeciesUnion",
        kTreeSpeciesNativeRow0Rva,
        kTreeSpeciesNativeRows,
        kTreeSpeciesNativeRows,
        kTreeSpeciesStride,
        1,
        kTreeSpeciesOperandSites,
        kSpeciesSiteCount,
        nullptr,
        0,
        RowBoundForm::AbsoluteRowCount,
        true,
        64,
    };
    if (!PrepareUnionTable(host_base, species_payload, species_count,
                           species_spec, s_tree_species_union)) {
        return false;
    }

    const uint8_t* placement_payload =
        placement_union_rows + kFoliagePlacementNativeRows * kFoliagePlacementStride;
    const UnionTableSpec placement_spec{
        "FoliagePlacementUnion",
        kFoliagePlacementNativeRow0Rva,
        kFoliagePlacementNativeRows,
        kFoliagePlacementNativeRows,
        kFoliagePlacementStride,
        1,
        kFoliagePlacementOperandSites,
        kPlacementSiteCount,
        kFoliagePlacementBoundSites,
        kPlacementBoundCount,
        RowBoundForm::AbsoluteRowCount,
        true,
        128,
    };
    return PrepareUnionTable(host_base, placement_payload, placement_count,
                              placement_spec, s_foliage_placement_union);
}

bool UninstallFoliageTableUnion() {
    if (FoliageUnionHadResumeFailure()) {
        OutputDebugStringA("[FoliageUnion] Skipping uninstall after thread resume failure\n");
        return false;
    }
    const bool ok_place = !s_foliage_placement_union.NeedsCleanup() ||
                          UninstallUnionTable(s_foliage_placement_union, "FoliagePlacementUnion");
    if (s_foliage_placement_union.resume_failed) return false;
    const bool ok_spec = !s_tree_species_union.NeedsCleanup() ||
                         UninstallUnionTable(s_tree_species_union, "TreeSpeciesUnion");
    return ok_place && ok_spec;
}

bool HasRetainedFoliageUnionTables() {
    return s_tree_species_union.NeedsCleanup() ||
           s_foliage_placement_union.NeedsCleanup();
}

bool FoliageUnionHadResumeFailure() {
    return s_tree_species_union.resume_failed || s_foliage_placement_union.resume_failed;
}

bool FoliageUnionNeedsCleanup() {
    return s_tree_species_union.NeedsCleanup() || s_foliage_placement_union.NeedsCleanup();
}

void* GetUnionTreeSpeciesTable() {
    return s_tree_species_union.installed ? s_tree_species_union.retained_table : nullptr;
}

size_t GetUnionTreeSpeciesRowCount() {
    return s_tree_species_union.rows;
}

void* GetUnionFoliagePlacementTable() {
    return s_foliage_placement_union.installed ? s_foliage_placement_union.retained_table : nullptr;
}

size_t GetUnionFoliagePlacementRowCount() {
    return s_foliage_placement_union.rows;
}

bool PrepareFacadeStyleTableUnion(uintptr_t host_base,
                                  const uint8_t* union_rows, size_t entry_count) {
    constexpr size_t kSiteCount =
        sizeof(kFacadeStyleOperandSites) / sizeof(kFacadeStyleOperandSites[0]);
    constexpr size_t kBoundCount =
        sizeof(kFacadeStyleBoundSites) / sizeof(kFacadeStyleBoundSites[0]);
    static_assert(kSiteCount == 33, "expected 33 FacadeStyle operand sites");
    static_assert(kBoundCount == 1, "expected 1 FacadeStyle bound site");

    if (entry_count <= kFacadeStyleNativeRows) {
        return true;
    }
    if (!host_base || !union_rows || entry_count > 127) {
        return false;
    }

    const uint8_t* payload =
        union_rows + kFacadeStyleNativeRows * kFacadeStyleStride;
    const UnionTableSpec spec{
        "FacadeStyleUnion",
        kFacadeStyleNativePhysicalVa - 0x00400000u,
        kFacadeStyleNativeRows,
        kFacadeStyleNativeRows,
        kFacadeStyleStride,
        1,
        kFacadeStyleOperandSites,
        kSiteCount,
        kFacadeStyleBoundSites,
        kBoundCount,
        RowBoundForm::AbsoluteRowCount,
        true,
        127,
    };
    return PrepareUnionTable(host_base, payload, entry_count, spec, s_facade_style_union);
}

bool UninstallFacadeStyleTableUnion() {
    if (s_facade_style_union.resume_failed) {
        OutputDebugStringA("[FacadeStyleUnion] Skipping uninstall after thread resume failure\n");
        return false;
    }
    return !s_facade_style_union.NeedsCleanup() ||
           UninstallUnionTable(s_facade_style_union, "FacadeStyleUnion");
}

bool FacadeStyleUnionInstalled() {
    return s_facade_style_union.installed;
}

bool HasRetainedFacadeStyleUnionTable() {
    return s_facade_style_union.NeedsCleanup();
}

bool FacadeStyleUnionHadResumeFailure() {
    return s_facade_style_union.resume_failed;
}

bool FacadeStyleUnionNeedsCleanup() {
    return s_facade_style_union.NeedsCleanup();
}

void* GetFacadeStyleTable() {
    return s_facade_style_union.installed ? s_facade_style_union.retained_table : nullptr;
}

size_t GetFacadeStyleRowCount() {
    return s_facade_style_union.rows;
}

bool PrepareRoofStyleTableUnion(uintptr_t host_base,
                                const uint8_t* union_rows, size_t entry_count) {
    constexpr size_t kSiteCount =
        sizeof(kRoofStyleOperandSites) / sizeof(kRoofStyleOperandSites[0]);
    constexpr size_t kBoundCount =
        sizeof(kRoofStyleBoundSites) / sizeof(kRoofStyleBoundSites[0]);
    static_assert(kSiteCount == 28, "expected 28 RoofStyle operand sites");
    static_assert(kBoundCount == 1, "expected 1 RoofStyle bound site");

    if (entry_count <= kRoofStyleNativeRows) {
        return true;
    }
    if (!host_base || !union_rows || entry_count > 127) {
        return false;
    }

    const uint8_t* payload =
        union_rows + kRoofStyleNativeRows * kRoofStyleStride;
    const UnionTableSpec spec{
        "RoofStyleUnion",
        kRoofStyleNativePhysicalVa - 0x00400000u,
        kRoofStyleNativeRows,
        kRoofStyleNativeRows,
        kRoofStyleStride,
        1,
        kRoofStyleOperandSites,
        kSiteCount,
        kRoofStyleBoundSites,
        kBoundCount,
        RowBoundForm::AbsoluteRowCount,
        true,
        127,
    };
    return PrepareUnionTable(host_base, payload, entry_count, spec, s_roof_style_union);
}

bool UninstallRoofStyleTableUnion() {
    if (s_roof_style_union.resume_failed) {
        OutputDebugStringA("[RoofStyleUnion] Skipping uninstall after thread resume failure\n");
        return false;
    }
    return !s_roof_style_union.NeedsCleanup() ||
           UninstallUnionTable(s_roof_style_union, "RoofStyleUnion");
}

bool RoofStyleUnionInstalled() {
    return s_roof_style_union.installed;
}

bool HasRetainedRoofStyleUnionTable() {
    return s_roof_style_union.NeedsCleanup();
}

bool RoofStyleUnionHadResumeFailure() {
    return s_roof_style_union.resume_failed;
}

bool RoofStyleUnionNeedsCleanup() {
    return s_roof_style_union.NeedsCleanup();
}

void* GetRoofStyleTable() {
    return s_roof_style_union.installed ? s_roof_style_union.retained_table : nullptr;
}

size_t GetRoofStyleRowCount() {
    return s_roof_style_union.rows;
}

} // namespace aio
