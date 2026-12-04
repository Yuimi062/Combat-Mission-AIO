#pragma once
#include <cstddef>
#include <cstdint>

namespace aio {
struct NativeTableOperandSite {
    uint32_t instruction_rva;
    uint8_t field_offset;
    uint8_t instruction_size;
    // Byte offset from native row 0, stored as two's complement so a consumer
    // that addresses `row0 - k` keeps its sign. The union installer reads it as
    // int32: a negative value maps to `table + delta`, and only a non-negative
    // value at or past the native table end takes the end-bound remap.
    uint32_t physical_delta;
    uint8_t instruction_bytes[15];
};

// A 4-byte immediate embedded in a native instruction whose value is a table
// row-count bound rather than an address. It is rewritten in the same verified
// batch as address operands, with the same suspend/rollback discipline.
//
// Prepared bounds join the outer native-table batch. Width 1 or 2 writes only
// that immediate; width 0 retains the four-byte encoding.
struct NativeTableImmediateSite {
    uint32_t instruction_rva;
    uint8_t field_offset;
    uint8_t instruction_size;
    uint32_t original_value;
    uint8_t instruction_bytes[15];
    // 0 keeps the historical 4-byte immediate write. 1 is used by the
    // appearance reader's `CMP ECX,imm8` fallback bound, whose native encoding
    // is 83 F9 3B and cannot take a wider replacement without overwriting the
    // following instruction; the CPU sign-extends that byte, so width 1 is only
    // valid for values 0x00..0x7F. Larger appearance unions install the scoped
    // 32-bit stub in native_table_rebase.cpp instead of writing an imm8.
    // Aggregate initialization leaves this zero for the existing four-byte bound
    // headers.
    uint8_t width;
    // Site-local rewrite rule, applied instead of the table's RowBoundForm when
    // non-zero. 1 = `entry_count * kVehicleAvailabilityEntryBytes`: FUN_00583640
    // allocates the per-row availability block for exactly the rows its own
    // pointer walk covers, so a union that raises that walk's row count has to
    // raise the allocation in the same verified batch or the extra rows are
    // written past the block. Every generated bound header leaves this zero.
    uint8_t rewrite;
};

// Called once, after pack preparation and module pinning, before game hooks.
// No-op when no private rows were prepared. Installed storage lives until exit.
bool PrepareBodyNameRebase(uintptr_t host_base, const uint8_t* payload_base,
                           size_t entry_count);
bool PrepareStaticDescriptorRebase(uintptr_t host_base, const uint8_t* payload_base,
                                   size_t entry_count);
// Primary weapon rows. Native geometry: 118 rows x 0x200 at 0x00BF3D40.
// `payload_base` is the prepared consumer view. The canonical owner holds the
// sole final row body; preparation registers the 141 captured operands without
// publishing them. The scan bound 0x24 bytes past the native end targets the
// reserved zero tail. Apply/restore run under the caller's single outer pause.
bool PreparePrimaryTableRebase(uintptr_t host_base, const uint8_t* payload_base,
                               size_t entry_count, void** out_rebased_table);
bool PreparePrimaryProducerRowCoverage(uintptr_t host_base);
// Returns true only when every rewritten bound instruction was read back as the
// captured bytes and every suspended thread resumed. On any unproven step the
// site records and the private stub page stay installed (a rewritten JMP may
// still reach the stub) and false is returned; a later call retries.
bool UninstallPrimaryProducerRowCoverage();
// Installed producer row bound (0 before the coverage install, else the union
// row count). Used by the offline harness to report the live bound.
uint32_t GetPrimaryProducerRowBound();
// Restores the primary operands and producer bound. Data, executable stubs and
// records remain resident; this standalone entry cannot prove reader quiescence.
bool UninstallPrimaryTableRebase();

// Private weapon-id compound table (native 0x00AD8D28). FUN_0069E330 maps every
// expanded weapon id above 0x76 through a 12-byte entry {lo_row, hi_row,
// next_id} at table + id*12; the native table holds the 133 ids 0x00..0x84 and
// ends where the 0x00AD9364 weapon-set block table starts, so an in-place append
// is impossible. The installer copies the first 0x100 ids byte-for-byte from the
// host image (every id a native selector can produce reads the host bytes) and
// appends one entry per prepared private primary row: id 0x100+i ->
// {lo = 118+i, hi = 0}. Every alias-table operand in the image (26 captured
// reads: FUN_0069E330's four, plus the FUN_005B6980/5B6F60/5BE870/6338B0/633C60/
// 6B5000/6B5230/6B5320/6B5680 reads that map the resolver's id back to a row)
// is retargeted to that copy in one verified batch. A native id still reads the
// byte-identical copied entries and never observes a private entry; a private
// leaf id read through the copy yields {lo = physical ordinal, hi = 0}. Returns true
// when no private row was prepared, or when the batch applied and published.
// Storage lives until process exit in the production build. If the batch cannot be
// applied, every written operand is restored and proven by a read-back; an operand
// that cannot be proven back, a protection batch that could not be replayed in
// full, a rollback whose FlushInstructionCache failed, or a thread resume that
// stayed incomplete keeps the private table and its records resident (install then
// returns false and a later UninstallPrivateWeaponAliasTable restores what is
// recorded), so no instruction can be left pointing at freed storage. Any retained
// table refuses a second install, including the no-private-rows no-op path. The
// install is published (GetPrivateWeaponAliasTable returns the table) only when
// every operand, the whole protection batch and the resume of every suspended
// thread are proven; otherwise the operands stay installed, the table stays
// resident and uninstallable, consumers keep refusing, and install returns false.
bool PreparePrivateWeaponAliasTable(uintptr_t host_base);
// Base that replaced the native 0x00AD8D28 (entry 0 of the private copy), or
// nullptr before a successful install (also nullptr while a failed install
// retains the unproven operands). Offline verification reads the live entries
// through it.
void* GetPrivateWeaponAliasTable();
size_t GetPrivateWeaponAliasEntryCount();
// Restores ownership-checked alias operands and their original page protection.
// Retains the canonical view and recovery records: resolved private leaf IDs
// can outlive route removal. An unproven thread resume blocks further installs.
bool UninstallPrivateWeaponAliasTable();
// True while an alias install or uninstall could not prove that every thread it
// suspended resumed. In that state this module makes no logger call about the alias
// tables: Logger::Log formats through the CRT and then takes its own critical section
// and the FILE lock, and a thread that is still suspended may hold either, so the
// call could block forever. The facts stay in the alias state and in DebugView.
bool PrivateWeaponAliasThreadStateIsUnproven();
#if defined(AIO_ALIAS_OFFLINE_RELEASE)
// Offline-only release of the retired allocation. Defined only for builds that
// define AIO_ALIAS_OFFLINE_RELEASE (the offline harnesses); the production build has
// no symbol that can free the private id table. The caller asserts what the module
// cannot check: no detour is installed and no consumer can hold a private leaf id.
// Refuses unless every operand is proven native, the protection batch is restored,
// no thread resume is outstanding, and the flush succeeds.
bool ReleaseRetiredPrivateWeaponAliasTableForOfflineHarness();
#endif

// Merged Ammo table (ADR 0005, feasibility aio/analysis/ammo_table_union_feasibility_20261106.md).
// The union table holds `entry_count = max(private Ammo ID) + 1` rows: the native 593 rows
// (0..592) copied from the host image, three unused placeholder rows (593..595) that stay zero
// like every other unassigned row, and the private rows from `payload_base` (payload row i is
// union row SHADOW_AMMO_BASE + i, holes zero-filled). All 308 whitelisted operand sites, the 32
// row-count immediates and the 9 one-past-the-end scan bounds are rewritten in one verified
// batch. The end-bound rule is `new_table_bytes + (physical_delta - native_table_bytes)`, which is
// what lets the native token/row-field scans reach the appended rows. Returns true when no
// private row was prepared; storage lives until process exit.
bool PrepareAmmoTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                           size_t entry_count);
// Retained union row base (row 0, not the +0x58 field), or nullptr before a
// successful install. The private-counter runtime uses it to read Ammo+0x58
// through the same rebased table the native instructions use.
void* GetUnionAmmoTable();
size_t GetUnionAmmoRowCount();

// Merged Ammo descriptor table (Ammo row +0x14 -> 0x4C record). The native table
// is exactly 40 rows x 0x4C at 0x00ADAE00 (RVA 0x006DAE00): the following native
// object starts at 0x00ADB9E0 and every Ammo row in both titles references a
// descriptor ID in 0..39, so the native row count and the reachable ID domain
// agree. `payload_base` supplies the `entry_count - 40` converted rows in
// union-row order (payload row i is union row 40 + i). Each record ships
// complete, including the +0x00 class code the native predicate compares with 6
// and the +0x44 prepared Name index; the installer rewrites neither. All
// captured address operands carry deltas below 3040 bytes, so they are retargeted
// to `table + delta` with no end-bound rule. Returns true when no converted row
// was prepared.
bool PrepareAmmoDescriptorTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                     size_t entry_count);

// Merged vehicle table (ADR 0005). The native 180 rows are copied from the host
// image; `payload_base` supplies the `entry_count - 180` converted rows in
// union-row order (payload row i is union row 180 + i). `slack_rows` extra rows
// are reserved so the native append path (FUN_0074f4c0 + DAT_00E3FFAC) cannot
// write past the allocation. Every whitelisted direct operand site and the five
// row-count immediates are rewritten in one verified batch; the row-count bound
// is the valid row count (entry_count) and excludes slack, while the token-scan
// upper bound ends at the last valid row. Returns true when nothing needed
// rewriting (no converted rows). Installed storage lives until process exit.
// Shares the merged-table installer with InstallAmmoTableUnion, so both tables
// use one verification/rollback path.
bool PrepareVehicleTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                              size_t entry_count, size_t slack_rows);
void* GetUnionVehicleTable();
size_t GetUnionVehicleRowCount();   // valid rows including the native 180, or 0

// Merged crew-template table (ADR 0005, third table). The native table is 749
// rows x 0x54 at 0x00B7C724. Its 34 read-only address operands (row base, +0x04,
// +0x08, slot array base +0x18, slot[0].dword1 +0x1C, and the two `row0 - 4`
// dispatch bases at 0x001CA371/0x0011F126 that address `row0 - 4` and read
// `[reg + 0x1C]`, i.e. the row's +0x18 slot array) and the three
// `CMP EAX,0xB8BCE8` token-scan limits form one address whitelist of 37 sites:
// the compares hold the absolute native table-end address (row 0 +
// 749 * 0x54 = 0xF5C4 past the row-0 address), exactly as the loop builds it
// with `MOV EAX,0xB7C724` / `ADD EAX,0x54`, so their original value follows the
// host base under ASLR like every other operand. They are therefore rebased by
// the same at-or-past-the-end rule and land on `table + entry_count * stride`,
// not rewritten as a byte count; the two negative deltas are signed offsets and
// land on `table - 4`. No bound immediate remains for this table, so the
// installer passes no bound-site array. `payload_base` supplies the
// `entry_count - 749` converted rows in union-row order; the union rows and each
// row's +0x50 self index are assigned by ShadowTable::PrepareCrewTemplateUnionRows
// from pack data. An appended token that collides with a native token refuses the
// install. Returns true when nothing needed rewriting (no converted rows).
bool PrepareCrewTemplateTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                   size_t entry_count);

// Merged vehicle loop-FX record table (row 0 at VA 0x00B2CE5C, RVA 0x0072CE5C,
// stride 0x3C). FUN_007874F0 indexes it by vehicle +0x174 / +0x178 and reads the
// f32 at `[index*0x3C + 0x00B2CE5C]`; FUN_00786E70 reads the same array plus the
// 0x30 bytes before row 0 and rows 0 + 4 / +5. A decoded-instruction pass over
// .text finds exactly those seven absolute displacements and no row-count
// compare. `payload_base` is the FULL row vector the loader registered: rows
// 0..24 are the host image bytes it captured and validated, and only the rows
// past 24 are appended, so a converted record can never be shadowed by part of
// the payload being copied twice. Originals are computed from the loaded module
// base, so an ASLR-relocated image matches and restores correctly. Returns true
// when nothing needed rewriting (no appended row).
bool PrepareVehicleFxTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                size_t entry_count);

// Restores the seven displacements to the bytes this install verified under
// suspended threads with temporary RW pages, then releases the allocation. A
// failure keeps the records and the allocation so no displacement can point at
// freed storage; a later call retries. Returns true when nothing is installed.
bool UninstallVehicleFxTableUnion();
bool VehicleFxUnionInstalled();
void* GetVehicleFxTable();
size_t GetVehicleFxRowCount();

// Restores every crew-template operand to the exact native bytes the install
// verified (including the two `row0 - 4` bases) and releases the union table.
// The game runtime keeps merged tables installed until process exit; this path
// exists for offline verification that an uninstall returns the original bytes.
// Returns true when nothing is installed; a failed write leaves the table
// retained and every already-restored byte in place.
bool UninstallCrewTemplateTableUnion();

// Merged station-descriptor table (private rows: APS class 11, HeavyGun
// class 1, class-14 scalar magnitude). The native table is 109
// id-first rows x 0x1C at 0x00B8E770; consumers index `class_base + id * 0x1C`,
// and the id at +0x00 is the row's own index, so appended rows take ids 109..
// and the pack's vehicle reference markers are rewritten to those ids.
// `payload_base` is the full buffer prepared by
// ShadowTable::PrepareStationDescriptorUnionRows: the 109 native id-first rows
// followed by the converted rows. The installer copies the native rows from the
// host image itself, skips that native prefix in payload_base, and overwrites
// each appended row's +0x00 with id 109+i after validating the payload already
// carries it. The operand header is now union-relative:
// the 63 class operands carry delta 0x04 + class_field, and FUN_00765080's
// 0x00766115 `CMP [ECX*4+0xB8E770],0x69` id read carries delta 0x00, so every
// known prefix/field consumer reads the same union row. No operand is an end
// compare and no row-count immediate exists, so no bound site is passed.
// Returns true when no converted row was prepared. Storage lives until exit.
bool PrepareStationDescriptorTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                        size_t entry_count);
void* GetUnionStationDescriptorTable();
size_t GetUnionStationDescriptorRowCount();

// Private D38 weapon-set rows. Native geometry: 402 rows of 0x38 bytes starting
// at the physical key/id base 0x00B272C0; each row is [u32 record id][0x34
// payload], so consumers address the payload base 0x00B272C4 (physical + 4).
// Payload fields: +0x00 heavy-weapon selector, +0x04 signed 16-bit selector
// gate, two grenade (id, count) pairs at +0x08/+0x10, two ammo (id, count)
// pairs at +0x18/+0x20, attachment ids at +0x28/+0x2C, Support id at +0x30
// (zero is the proven empty encoding). The
// 0x38-byte consumer window's +0x34 is the NEXT physical row's leading record
// id, not a field and not a chain: ids are 0..401 and the dword at 0x00B2CAB0
// is the 0 sentinel read by row 401's +0x34. The next independent float array
// begins at 0x00B2CAB4 (Listing reference `[EDX*0x4+0x00B2CAB4]` at
// 0x0070DF04). `payload_base` supplies `entry_count - 402` private slots in
// D40's [u32 union_index][0x34 payload] form at 0x38 stride; the installer
// copies the native rows from the key/id base, appends the private slots,
// overwrites each appended leading dword with the union row index (so a
// producer chain value is never consumed) and retargets all 23 captured
// operands, whose deltas are physical-base-relative (payload delta + 4). No
// row-count immediate or end-compare operand exists for this table. Returns
// true when no private row was prepared. `GetUnionPersonnelD38Table()` returns
// the payload/consumer base (union + 4, the value replacing native 0x00B272C4),
// or nullptr before a successful install; it is NOT the physical key/id base.
bool PreparePersonnelD38TableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                   size_t entry_count);
void* GetUnionPersonnelD38Table();
size_t GetUnionPersonnelD38RowCount();

// Private D40 equipment rows. Native geometry: 208 rows x 0x40 starting at the
// key/index base 0x00B23EC0; each row is [u32 key][0x3C payload], consumer base
// 0x00B23EC4. The last native key is 207 at 0x00B27280 and its payload ends at
// 0x00B272C0; the four bytes at 0x00B272C0..0x00B272C3 are D38's row-0 record
// id (D38 physical base 0x00B272C0, payload base 0x00B272C4), i.e. the same
// next-key overlap the D40 consumer window row 207 reads at +0x3C, not a D40
// payload byte. So 208 is fixed by the adjacent D38 row-0 id presence and by
// key 208 not existing at 0x00B272C0, not by the largest referenced index.
// `payload_base` supplies
// `entry_count - 208` private slots in the same [u32 union_index][0x3C payload]
// form; the installer copies the native rows from the key base, appends the
// private slots and rewrites all 33 captured scalar operands (deltas already
// shifted +4 in the generated header). Returns true when no private row was
// prepared. `GetUnionPersonnelD40Table()` returns the payload/consumer base
// (union + 4, the value that replaces native 0x00B23EC4), or nullptr before a
// successful install. It is NOT the physical key/index base 0x00B23EC0:
// payload + 0x18 is physical +0x1C, the WPN15A smallarm column (listed site
// 0x002B517B reads [EAX+0xB23EDC]). `GetUnionPersonnelD40RowCount()` is the
// full row count including the 208 native slots.
bool PreparePersonnelD40TableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                   size_t entry_count);
void* GetUnionPersonnelD40Table();
size_t GetUnionPersonnelD40RowCount();

// Private type-5 squad rows. Native geometry: 125 rows x 0x28 at physical base
// 0x00B729D0; each row is [u32 row index][u32 token/u16+2 pad][u32 Name]
// [u32 Name][u32][u32][u8 formation-type + 3 pad][u32 team0][u32 team1]
// [u32 team2]. Row 0 is the empty row and every native row i carries its own
// index at +0x00. The table ends at 0x00B73D58 (the dword there is the first
// dword of an unrelated NUL-terminated string) and FUN_006d4ce0's token scan
// compares the walking pointer to 0x00B73D5C = token base 0x00B729D4 +
// 125*0x28, four bytes past the last row, so no row field crosses a neighbour
// table. `payload_base` supplies `entry_count - 125` rows in union-row order
// from ShadowTable::PreparePersonnelSquadUnionRows (sorted by source
// title/squad id); the installer copies the 125 native rows, appends the
// private rows, overwrites each appended +0x00 with its union index, and
// patches the 23 captured operands, including the two token-scan end compares,
// with the generic at-or-past-the-end rule. There is no row-count immediate.
// One zero guard row is allocated; valid rows remain 0..entry_count-1.
// Returns true when no private row was prepared. `GetUnionPersonnelSquadTable()`
// returns the physical row-0 base (the value that replaces native 0x00B729D0;
// consumers do not use a +4 consumer base), or nullptr before a successful
// install. It is NOT the token base: +0x04 is the persistent u16 token.
bool PreparePersonnelSquadTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                     size_t entry_count);
void* GetUnionPersonnelSquadTable();
size_t GetUnionPersonnelSquadRowCount();

// Merged type_tag 9 support selector table. Native geometry: 36 rows x 0x14 at
// 0x00B77D70; row +0x00 is the row id, +0x04 the persisted selector stream key
// scanned by FUN_00728160 (0x00728529 start, 0x00728538 end compare
// 0x00B78044 = selector base + 36*0x14 + 4), +0x08 the payload index, +0x0C the
// count scale and +0x10 the count floor. `payload_base` supplies
// `entry_count - 36` dense rows from ShadowTable::PreparePersonnelSupportUnionRows
// (sorted by (source_title, source_id)); the installer copies the 36 native rows,
// appends the private rows, overwrites each appended +0x00 with its union row and
// retargets the 15 captured operands. A private +0x04 stream key must be a unique
// positive 16-bit value that no native row carries. One zero guard row follows.
// Returns true when no private row was prepared. The 36 native rows remain in
// place; only the captured consumers are retargeted.
bool PrepareSupportSelectorTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                      size_t entry_count);
void* GetUnionSupportSelectorTable();
size_t GetUnionSupportSelectorRowCount();

// Merged type_tag 9 support payload table. Native geometry: 25 rows x 0xB0 at
// 0x00B78040 (the byte after the selector table). `payload_base` supplies
// `entry_count - 25` dense rows. The four captured key scans must reach the
// appended rows: the main scan FUN_006e50b0 walks +0x04 from 0x00B78044 and
// compares against 0x00B79174 = base + 4 + 25*0xB0; the secondary scans walk
// row 1's +0xA4/+0xA8/+0xAC and compare against base + 25*0xB0 + field. All
// four end operands take the generic at-or-past-the-end rule. 73 field/scan
// operands are retargeted, each appended +0x00 is written to its union row and
// a private +0x04 key must be a unique positive 16-bit value no native row
// carries. Bytes +0xB0..+0x187 of the CMBS source row have no captured consumer
// and are not part of the host row. Returns true when no private row was
// prepared.
bool PrepareSupportPayloadTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                     size_t entry_count);
void* GetUnionSupportPayloadTable();
size_t GetUnionSupportPayloadRowCount();

// Shared model-stem/metadata view table (native physical base 0x00A86F60,
// consumer base 0x00A86F64). Physical row i is
//   [u32 prefix/index][32-byte stem][3 metadata dwords]
// so consumer +0x2C is the NEXT physical row's prefix, not a fourth field.
// Rows 0..327 are native (row 0 is the empty index-0 row, row 327
// `blowpipe-manpad`); the dword at 0xA8ACE0 is row 328's zero prefix sentinel
// and an unrelated structure starts at 0xA8ACE4. The installer copies exactly
// 328 physical rows from 0xA86F60 into a private allocation and writes the
// declared private rows at the union indices the shared view pipeline assigned
// (contiguous from 328; no fixed index is compiled in). Each private row's
// prefix is its own union index and the tail prefix after the highest row is
// zero. `payload_base` borrows CanonicalTables' private rows (+4 consumer view
// of row 328) and `entry_count` is the total row count (328 + private rows).
// The installer verifies the native prefix, private-row prefixes, stem NUL
// termination and trailing zero sentinel directly in CanonicalTables and stages
// the nine consumer operand sites against that partition.
// Returns true when `entry_count <= 328`. Call once with the complete set of
// declared rows; a later call after a successful install is a no-op that
// returns the first install's result.
bool PreparePersonnelNameViewUnion(uintptr_t host_base,
                                   const uint8_t* payload_base,
                                   size_t entry_count);
void* GetUnionPersonnelNameViewTable();   // consumer base = retained physical + 4
size_t GetUnionPersonnelNameViewRowCount();

// 0x00C12370 (consumer view origin +0x20). `payload_base` supplies
// `entry_count - 31` full 0x1CC rows in dense union-row order; each appended
// row's +0x00 is rewritten to its union index and its +0x178 model-view index
// is remapped through the installed name-view mapping when the declared value
// differs from the assigned union row. Install the name-view union first when a
// private row names a private view row; native view indices pass through
// unchanged and need no union. The 79 captured address operands and the two
// 0xC15B28 token-scan ends are rebased in one verified batch; the seven
// `CMP <row>,0x1F` bounds grow to entry_count.
bool PreparePersonnelSmallArmTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                        size_t entry_count);
void* GetUnionPersonnelSmallArmTable();   // consumer view base = union + 0x20
// Physical row base (the value the rebased +0x174/+0x34 operands address), or
// nullptr before a successful install. The private-counter runtime reads a
// converted row's +0x174 through this base.
void* GetUnionPersonnelSmallArmRowBase();
size_t GetUnionPersonnelSmallArmRowCount();

// Separate Ammo model-view registry. Physical geometry: 32 rows x 0x28 at
// 0x00AD9850, each row [u32 row index][u32 kind][32-byte NUL token]; consumers
// address the kind column at 0x00AD9854 (row 0 + 4) and the token column at
// 0x00AD9858. The 32 native rows end at 0x00AD9D50 (row-32 index sentinel 0)
// and the next structure starts at 0x00AD9D54. The dword at consumer +0x24 is
// the NEXT physical row's index (row 31 reads the sentinel), not a fourth
// field; no captured instruction reads it, but the installer reproduces the
// native i+1/0 values. `payload_base` supplies `entry_count - 32` private rows
// in the same consumer view (kind +0x00, token +0x04, 4 trailing pad bytes) in
// union order, and the five kind/token operands are rebased to the consumer
// base. The table is independent of the shared 0x30 name-view pipeline and of
// the Ammo payload rows. Returns true when no private row was prepared.
bool PrepareAmmoModelViewUnion(uintptr_t host_base, const uint8_t* payload_base,
                               size_t entry_count);
void* GetUnionAmmoModelViewTable();   // consumer base; rows are read as kind/token
size_t GetUnionAmmoModelViewRowCount();

// Private counter categories are not a native table union: the 38-row table,
// the 38-dword aggregate and the root+0x2A0 pointer array stay unchanged. The
// converted 0x24 rows live in ShadowTable's private payload and are consumed by
// the runtime hooks in ammo_counter_private.cpp.

// Private crew-definition rows. Native geometry: 815 rows x 0x18 at 0x00C52D80;
// +0x00 self index, +0x04 u16 token, +0x08 role, +0x0C profile index, +0x10
// weapon set, +0x14 equipment (D40) index. FUN_0069F860 starts the token scan at
// 0x00C52D84 and ends at 0x00C579EC = token base + 815*0x18. `payload_base`
// supplies `entry_count - 815` rows in union order; the installer rewrites each
// appended +0x00 to the global union index and patches all 68 captured operands,
// including the scan start and the at-or-past-the-end scan sentinel. The u16
// token reader bounds the useful union to 65536 rows. Returns true when no
// private row was prepared.
bool PreparePersonnelCrewDefinitionTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                              size_t entry_count);
void* GetUnionPersonnelCrewDefinitionTable();

// Private profile rows. Native geometry: 24 rows x 0x3C4 at 0x00B6CE50; the
// selector fallback end is 0x00B728B0 = base + 24*0x3C4. `payload_base` supplies
// `entry_count - 24` rows in union order; the four base operands and the
// fallback end are rebased by the same verified batch. The operands at
// 0x00B728B8/0x00B728BC belong to the following table and are not patched.
// Returns true when no private row was prepared.
bool PreparePersonnelProfileTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                       size_t entry_count);
void* GetUnionPersonnelProfileTable();

// Private appearance FF0 rows. Native geometry: 59 rows x 0xFF0 at 0x00B2D440;
// key column row+0x04; FUN_0069F860's key scan starts at 0x00B2D444 and compares
// the walking key pointer to 0x00B68094 = base + 59*0xFF0 + 4. `payload_base`
// supplies `entry_count - 59` reserved slots in physical ordinal order; emitted
// slots carry the producer row and key 0x140+ordinal, reserved holes stay
// zero-payload with a gap key that cannot equal any sign-extended 16-bit wire
// key (allowed keys are 0x0000..0x7FFF or 0xFFFF8000..0xFFFFFFFF, so the gap key
// must lie outside both; 0x00008000 is one such value). The installer rewrites
// each +0x00 to the global union index (the payload owns the +0x04 key) and
// patches the captured base/key operands plus the at-or-past-the-end key
// sentinel. The found-index fallback bound at 0x006A011F is `CMP ECX,0x3B`
// (imm8, sign-extended). For entry_count <= 0x7F the native imm8 is rewritten in
// place; above 0x7F the installer replaces the three-byte CMP and the following
// five-byte `MOV EAX,1` with a JMP to a private stub that performs
// `CMP ECX,entry_count` with a 32-bit immediate and resumes at the native
// CMOVGE, so the native signed clamp/fallback semantics hold at any feasible row
// count. The separate 0x14-byte selector table at 0x00ADD4A4 is not unioned
// here. Returns true when no private row was prepared.
bool PreparePersonnelAppearanceTableUnion(uintptr_t host_base, const uint8_t* payload_base,
                                          size_t entry_count);
void* GetUnionPersonnelAppearanceTable();
size_t GetUnionPersonnelAppearanceRowCount();

// Merged type-3 pool table (native 120 rows x 0xD0 at 0x00AE0770 + appended
// private rows starting at 120). `union_rows` is the full contiguous buffer
// assembled by ShadowTable::PreparePoolUnionRows (120 native prefix + N private
// rows); the installer copies the native prefix directly from the host image,
// appends rows 120..entry_count-1, writes each appended +0x00 ordinal while
// preserving its validated 16-bit persistent token at +0x04, allocates one zero
// guard row, and retargets the 22 whitelisted pool-table operands (including
// the two 0x00AE68F4 token-scan end compares). Returns true when
// entry_count <= 120 (no private pools). Storage lives until exit (or
// UninstallPoolTableUnion for offline harnesses).
bool PreparePoolTableUnion(uintptr_t host_base, const uint8_t* union_rows,
                           size_t entry_count);
bool UninstallPoolTableUnion();
void* GetUnionPoolTable();
size_t GetUnionPoolRowCount();

bool PrepareFoliageTableUnion(uintptr_t host_base,
                              const uint8_t* species_union_rows, size_t species_count,
                              const uint8_t* placement_union_rows, size_t placement_count);
bool UninstallFoliageTableUnion();
bool HasRetainedFoliageUnionTables();
bool FoliageUnionHadResumeFailure();
bool FoliageUnionNeedsCleanup();
void* GetUnionTreeSpeciesTable();
size_t GetUnionTreeSpeciesRowCount();
void* GetUnionFoliagePlacementTable();
size_t GetUnionFoliagePlacementRowCount();

bool PrepareFacadeStyleTableUnion(uintptr_t host_base,
                                  const uint8_t* union_rows, size_t entry_count);
bool UninstallFacadeStyleTableUnion();
bool FacadeStyleUnionInstalled();
bool HasRetainedFacadeStyleUnionTable();
bool FacadeStyleUnionHadResumeFailure();
bool FacadeStyleUnionNeedsCleanup();
void* GetFacadeStyleTable();
size_t GetFacadeStyleRowCount();

bool PrepareRoofStyleTableUnion(uintptr_t host_base,
                                const uint8_t* union_rows, size_t entry_count);
bool UninstallRoofStyleTableUnion();
bool RoofStyleUnionInstalled();
bool HasRetainedRoofStyleUnionTable();
bool RoofStyleUnionHadResumeFailure();
bool RoofStyleUnionNeedsCleanup();
void* GetRoofStyleTable();
size_t GetRoofStyleRowCount();

bool BeginCanonicalNativeTablePreflight(uintptr_t host_base);
bool PreflightCanonicalNativeTables(uintptr_t host_base);
bool ApplyCanonicalNativeTablesPaused();
bool RestoreCanonicalNativeTablesPaused();
bool FinishCanonicalNativeTableRestore();

struct NativeTablePause;
NativeTablePause* PrepareNativeTablePause();
bool SuspendNativeTablePause(NativeTablePause* pause);
bool ResumeNativeTablePause(NativeTablePause* pause);
void RetainNativeTablePause(NativeTablePause* pause);
void ReleaseNativeTablePause(NativeTablePause* pause);
void* GetRebasedPrimaryTable();
// Restore canonical native-table operand batches in reverse install order.
// Storage remains owned by CanonicalTables until the caller releases it.
bool UninstallCanonicalNativeTables();

// Copy every planned native host prefix into the canonical reservation before
// cross-table validation or any native operand installation.
bool InitializeCanonicalNativePrefixes(uintptr_t host_base);
bool WriteTargetPointer32(void* address, uint32_t new_val, uint32_t* out_old_val = nullptr);
} // namespace aio
