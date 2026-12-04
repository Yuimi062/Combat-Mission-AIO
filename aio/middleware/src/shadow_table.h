#pragma once

#ifndef AIO_SHADOW_TABLE_H
#define AIO_SHADOW_TABLE_H

#include <stdint.h>
#include <stddef.h>
#include <string>
#include <vector>
#include <array>
#include <functional>
#include <map>
#include <unordered_map>
#include <unordered_set>
#include <mutex>
#include "canonical_tables.h"

namespace aio {

// Host native formation-slot constant baseline (see AIO-T1-20261018-01 §1)
constexpr uintptr_t DEFAULT_HOST_IMAGE_BASE = 0x00400000;

// Reads one committed, readable, non-guarded range of this process.  Defined in
// shadow_table.cpp; declared here because the hook handlers receive native
// pointers they must validate before dereferencing (the WPN-10/WPN-11 listing
// handlers read `weapon_obj + 0x5C` from an argument, not from a shadow row).
bool IsReadableAddressRange(uintptr_t address, size_t size);
// Formation-record row 0 is 0x00C15B30, proven by the displacements the native
// consumers add to `fid * 0x180`:
//   0x005CA39A  LEA ECX,[ESI+0x00C15B30]   (FUN_005CA2C0 case 2 -> FUN_005C92D0)
//   0x00725E7A  ADD ECX,0x00C15B30         (FUN_00725DF0 -> FUN_005C9250)
//   0x005826FC  ADD ESI,0x00C15B30         (FUN_005826E0, reads [ESI+0x8]/[ESI+0x1C])
//   0x007248FB  ADD ESI,0x00C15B54         (= row+0x24, the 17-slot child area)
//   0x005CA3B3  LEA ESI,[ESI+0x00C15B58]   (= row+0x28, the same child area)
// 0x00C15B28 is NOT a record: it is the end of the 31-row 0x1CC-stride small-arm
// token table (0x00C12370 + 4 + 31*0x1CC) and sits eight bytes before row 0, so
// a row base taken from it reads every field eight bytes early.
constexpr uintptr_t RVA_NATIVE_SLOT0        = 0x00815B30; // 0x00C15B30 - 0x00400000, row 0
constexpr uintptr_t RVA_NATIVE_SLOT1        = 0x00815CB0; // 0x00C15CB0 - 0x00400000, row 1
constexpr uintptr_t RVA_NATIVE_TABLE_END    = 0x00850AB0; // 0x00C50AB0 - 0x00400000, row 629
constexpr size_t    FORMATION_RECORD_STRIDE = 0x180;      // 384 bytes
constexpr uint32_t  NATIVE_MAX_SLOT_INDEX   = 628;        // Slot 0..628
constexpr uint32_t  NATIVE_STACK_GUARD_LIMIT= 632;        // acStack_28c[632] canary boundary
constexpr uint32_t  VIRTUAL_SLOT_BASE       = 10000;      // starting offset for shadow formation virtual slots
constexpr uint32_t  NATIVE_MAX_POOL_SLOT    = 119;        // FUN_00723fd0 DB has 0x78 groups (0..119)
// Native pool table at 0x00AE0770 (120 rows x 0xD0; FUN_007291D0 scans to 0x00AE68F4).
constexpr size_t    NATIVE_POOL_SLOT_COUNT  = 120;
constexpr uint32_t  NATIVE_POOL_ROW_COUNT   = 120;
constexpr size_t    POOL_RECORD_STRIDE      = 0xD0;
constexpr uintptr_t RVA_NATIVE_POOL_ROW0    = 0x006E0770; // 0x00AE0770 - 0x00400000
constexpr uint32_t  CMBS_MAX_POOL_SLOT      = 124;        // CMBS template table has 125 slots (0..124)
constexpr uint32_t  DEFAULT_SHADOW_POOL_TOKEN_BASE = 9000;

// Supported mixed {Formation, Pool} expansion depth. This is the single authoritative
// bound: ShadowTable::PreparePoolUnionRows (load-time declaration gate) and
// DbPrivatePoolRegistry::RebuildForDb (per-db derivation gate) must admit exactly the
// same structures. Depth and wire history are separate dimensions: a declared history
// vector may carry up to kMaxPoolWireHistoryLen items while expansion depth stays here.
constexpr uint32_t  kMaxMixedExpansionDepth = 64u;
// Wire-format pool history hard limit (native reads a byte-counted vector).
constexpr uint32_t  kMaxPoolWireHistoryLen  = 255u;

struct PoolIdentityKey {
    std::string pack_scope;
    uint32_t source_pool_slot = 0;
    bool operator==(const PoolIdentityKey& o) const {
        return source_pool_slot == o.source_pool_slot && pack_scope == o.pack_scope;
    }
};
struct PoolIdentityKeyHash {
    size_t operator()(const PoolIdentityKey& k) const {
        return std::hash<std::string>{}(k.pack_scope) ^
               (std::hash<uint32_t>{}(k.source_pool_slot) * 0x9e3779b9u);
    }
};

struct PreparedPoolUnionMeta {
    uint32_t union_row = 0;          // 120 .. 120 + N - 1
    uint32_t persistent_token = 0;   // stable u16 in [1, 0x7FFF], non-host, permanently unique per logical identity
    std::string logical_pack_id;
    std::string pack_scope;
    std::string source_title;
    uint32_t source_pool_slot = 0;
    uint32_t host_name_id = 0;
    uint8_t flags = 0;
    std::string declared_name;
    uint32_t source_nation = 0;
    bool has_source_nation = false;
};

struct SourceProvenance {
    std::string logical_pack_id;
    std::string pack_scope;
    std::string source_title;
    uint32_t source_id = 0;
    uint32_t descriptor_ordinal = 0;
    uint32_t union_row = 0;
    uint32_t wire_token = 0;
    uint32_t source_nation = 0;
    bool has_source_nation = false;
    uint32_t asset_profile_id = 0; // 1-based SourceAssetRegistry ID (0 = unset/missing)
};
constexpr uintptr_t RVA_NATIVE_VEHICLE_ROW0 = 0x00863610; // 0x00C63610 - 0x00400000
constexpr uint32_t  NATIVE_VEHICLE_ROW_COUNT = 180;       // FUN_00750450 token scan: C63614..E03474
constexpr size_t    VEHICLE_RECORD_STRIDE = 0x24F8;
// Vehicle row -> loop-FX record index (source +0x024C / +0x0250 become host
// +0x174 / +0x178). The record array itself is a separate 0x3C-stride table at
// 0x00B2CE5C; those two dwords are plain indices into it.
constexpr size_t    VEHICLE_FX_IDLE_OFFSET = 0x174;
constexpr size_t    VEHICLE_FX_MOVE_OFFSET = 0x178;
constexpr size_t    VEHICLE_FX_RECORD_STRIDE = 0x3C;
// Host-side FX rows the loader captures byte-for-byte as the private prefix:
// 0x00B2CE5C + 25 * 0x3C ends where the last name-bearing row (`flames`) ends.
constexpr uint32_t  VEHICLE_FX_HOST_ROWS = 25;

// Crew-template table: 749 rows x 0x54 at 0x00B7C724; +0x18 is the 7-slot array
// (crew-definition row, seat value per 8 bytes) and +0x50 is the self index.
constexpr uintptr_t RVA_NATIVE_CREW_TEMPLATE_ROW0 = 0x0077C724;
constexpr uint32_t  NATIVE_CREW_TEMPLATE_ROW_COUNT = 749;
constexpr size_t    CREW_TEMPLATE_RECORD_STRIDE = 0x54;
constexpr size_t    CREW_TEMPLATE_SELF_INDEX_OFFSET = 0x50;
// Squad table: 125 rows x 0x28 at 0x00B729D0 (cross_title_unit_mapping §2).
// +0x04 is the persisted 16-bit token, +0x18 the formation type byte and
// +0x1C/+0x20/+0x24 the three team ids that index the crew-template table
// (0x00B7C720, stride 0x54, 749 rows) the crew-template union rebases.
constexpr uintptr_t RVA_NATIVE_SQUAD_ROW0 = 0x007729D0; // 0x00B729D0
constexpr uint32_t  NATIVE_SQUAD_ROWS = 125;
constexpr size_t    SQUAD_RECORD_STRIDE = 0x28;
constexpr size_t    SQUAD_TOKEN_OFFSET = 0x04;
constexpr size_t    SQUAD_TEAM_SLOT_OFFSET = 0x1C;
constexpr uint32_t  SQUAD_TEAM_SLOT_COUNT = 3;
// A private squad row's team field is either a native crew-template row
// (<749), a private tag 0x4A000000|source_team_id, or an untagged source team
// id that resolves through the crew-template union. Only the resolved union row
// is written into the squad payload.
constexpr uint32_t  PERSONNEL_CREW_TEMPLATE_SOURCE_REFERENCE_BASE = 0x4A000000;
// Type_tag 9 support selector + payload tables. They are adjacent in .rdata:
// selector 36 x 0x14 at 0x00B77D70 ends exactly at the payload 25 x 0xB0 base
// 0x00B78040. +0x04 in both tables is the persisted 16-bit stream key scanned
// by FUN_00728160 case 9 / FUN_006e50b0 before the row index is stored.
constexpr uintptr_t RVA_NATIVE_SUPPORT_SELECTOR_ROW0 = 0x00777D70; // 0x00B77D70
constexpr uint32_t  NATIVE_SUPPORT_SELECTOR_ROWS = 36;
constexpr size_t    SUPPORT_SELECTOR_STRIDE = 0x14;
constexpr size_t    SUPPORT_SELECTOR_STREAM_KEY_OFFSET = 0x04;
constexpr uintptr_t RVA_NATIVE_SUPPORT_PAYLOAD_ROW0 = 0x00778040; // 0x00B78040
constexpr uint32_t  NATIVE_SUPPORT_PAYLOAD_ROWS = 25;
constexpr size_t    SUPPORT_PAYLOAD_STRIDE = 0xB0;
constexpr size_t    SUPPORT_PAYLOAD_STREAM_KEY_OFFSET = 0x04;
// +0x5C is a 20-byte NUL-terminated silhouette token read by FUN_006e59a0.
// +0x70..+0xA3 is the availability/rarity block (52 bytes) shared with the
// native 25 rows and must never host token text; a private row only rewrites
// the 20 token bytes. Private CMBS silhouettes use aio_cmbs_s<8 hex> (19 with
// NUL) so the name fits without touching the field after it.
constexpr size_t    SUPPORT_PAYLOAD_TOKEN_OFFSET = 0x5C;
constexpr size_t    SUPPORT_PAYLOAD_TOKEN_BYTES = 0x70 - SUPPORT_PAYLOAD_TOKEN_OFFSET;
// Mortar-eligibility column read by FUN_005bd650 (and the two scan twins):
// it holds the mortar profile union row this payload serves, compared for
// equality against the object's own profile row.  The value is the row
// returned by MortarProfileUnion::ResolveUnionRow, so private rows carry their
// appended union row (11+) exactly like native rows carry 0..10.
constexpr size_t    SUPPORT_PAYLOAD_MORTAR_PROFILE_OFFSET = 0xA4;
constexpr uint32_t  SUPPORT_STREAM_KEY_LIMIT = 0x7FFF;  // signed 16-bit wire key
// Type_tag 10 air-support tables.  All three live in .rdata and are addressed
// by the captured consumers:
//   aircraft 102 x 0x80 at 0x00B74A70: +0x00 row ordinal, +0x04 private 16-bit
//     stream id, +0x08 window union row, +0x0C purpose, +0x10 five 0x0C entries
//     (weapon union row, i16 count, tail dword), +0x4C purpose structure.  The
//     identity scans FUN_005d0fe0/FUN_006e7ab0/FUN_006e7b20 walk the id column
//     0x00B74A74 up to 0x00B77D74; the table itself ends at 0x00B77D70, which
//     is where the adjacent type_tag 9 selector row 0 begins.
//   window 24 physical records x 0x3C at 0x00B74350: +0x00 row ordinal,
//     +0x04..+0x3B fields.  Captured consumers address the FIELD base
//     0x00B74354 (= record+0x04), so a field-base row's +0x38 is the NEXT
//     record's +0x00 ordinal, never a data field of the current row.
//   weapon 43 rows x 0x50 at 0x00E3ECE0: +0x00 row ordinal, +0x04..+0x4F
//     fields; FUN_006ee730 initializes rows while its counter is below 0x2B.
constexpr uintptr_t RVA_NATIVE_AIR_AIRCRAFT_ROW0 = 0x00774A70;  // 0x00B74A70
constexpr uint32_t  NATIVE_AIR_AIRCRAFT_ROWS = 102;
constexpr size_t    AIR_AIRCRAFT_STRIDE = 0x80;
constexpr size_t    AIR_AIRCRAFT_ORDINAL_OFFSET = 0x00;
constexpr size_t    AIR_AIRCRAFT_STREAM_ID_OFFSET = 0x04;
constexpr size_t    AIR_AIRCRAFT_WINDOW_OFFSET = 0x08;
constexpr size_t    AIR_AIRCRAFT_ENTRY_OFFSET = 0x10;
constexpr size_t    AIR_AIRCRAFT_ENTRY_STRIDE = 0x0C;
constexpr uint32_t  AIR_AIRCRAFT_ENTRY_COUNT = 5;
constexpr size_t    AIR_AIRCRAFT_ENTRY_WEAPON_OFFSET = 0x00;
constexpr uintptr_t RVA_NATIVE_AIR_WINDOW_ROW0 = 0x00774350;   // 0x00B74350
constexpr uint32_t  NATIVE_AIR_WINDOW_ROWS = 24;
constexpr size_t    AIR_WINDOW_STRIDE = 0x3C;
constexpr size_t    AIR_WINDOW_ORDINAL_OFFSET = 0x00;
constexpr uintptr_t RVA_NATIVE_AIR_WEAPON_ROW0 = 0x00A3ECE0;   // 0x00E3ECE0
constexpr uint32_t  NATIVE_AIR_WEAPON_ROWS = 43;
constexpr size_t    AIR_WEAPON_STRIDE = 0x50;
constexpr size_t    AIR_WEAPON_ORDINAL_OFFSET = 0x00;
constexpr size_t    AIR_WEAPON_AMMO_INDEX_OFFSET = 0x1C;
// Deterministic private 16-bit aircraft identity (the save/stream token at
// aircraft row +0x04).  The value is a pure function of the source identity:
// AIR_STREAM_ID_BASE + source aircraft row index.  It is therefore identical in
// every scope/pack/load order, distinct for distinct source rows, and never
// collides with the native id column (whose values are all below the base).
// The band ends at AIR_STREAM_ID_LIMIT; a source index that would leave the
// band is refused, never wrapped or hashed.  The union ROW (node+0x0C and
// row+0x00) is a different number assigned at prepare time.
constexpr uint32_t  AIR_STREAM_ID_BASE = 0x4000;
constexpr uint32_t  AIR_STREAM_ID_LIMIT = 0x7FFF;
constexpr uint32_t  AIR_STREAM_ID_MAX_SOURCE = AIR_STREAM_ID_LIMIT - AIR_STREAM_ID_BASE;
constexpr size_t    VEHICLE_PERSISTENT_TOKEN_OFFSET = 0x4;
constexpr uint32_t  MAX_SIGNED_VEHICLE_TOKEN = 0x7FFF;
// Body-name reader-observed consumer window: [u32 index][64-byte payload].
// The 18 copied rows are the captured reader set, not a proven table capacity.
constexpr uintptr_t RVA_NATIVE_BODY_NAME_ROW0 = 0x007686C0; // 0x00B686C0 - image base
constexpr size_t    BODY_NAME_ROW_STRIDE = 0x44;
constexpr size_t    BODY_NAME_PAYLOAD_OFFSET = 0x4;
constexpr size_t    BODY_NAME_PAYLOAD_BYTES = 0x40;
constexpr uint32_t  READER_OBSERVED_NATIVE_BODY_NAME_ROWS = 18;
// Static-equipment descriptor key reader window. The reader compares a
// signed WORD input against the DWORD at each payload start. This is the
// observed serialization-reader range, not a declared native table capacity.
constexpr uintptr_t RVA_NATIVE_STATIC_DESCRIPTOR_ROW0 = 0x00769E00; // 0x00B69E00 - image base
constexpr size_t    STATIC_DESCRIPTOR_ROW_STRIDE = 0x3C;
constexpr size_t    STATIC_DESCRIPTOR_PAYLOAD_OFFSET = 0x4;
constexpr size_t    STATIC_DESCRIPTOR_PAYLOAD_BYTES = 0x38;
constexpr uint32_t  READER_OBSERVED_NATIVE_STATIC_DESCRIPTOR_ROWS = 137;
constexpr uint32_t  MAX_SIGNED_STATIC_DESCRIPTOR_KEY = 0x7FFF;
// Private rows are appended after the reader-observed native prefixes. The
// appearance artifact allocates body-name indices from 18 and descriptor
// indices from 137; the preparers keep those prefixes byte-identical and only
// remap a private row when a second pack declares the same local index.
constexpr uint32_t  PERSONNEL_BODY_NAME_FIRST_PRIVATE_ROW =
    READER_OBSERVED_NATIVE_BODY_NAME_ROWS;
constexpr uint32_t  PERSONNEL_STATIC_DESCRIPTOR_FIRST_PRIVATE_ROW =
    READER_OBSERVED_NATIVE_STATIC_DESCRIPTOR_ROWS;
// The modern appearance reader loads a signed 16-bit selector and compares its
// sign-extended value against the dword key column. A hole must therefore be a
// value no sign-extended int16 can produce: 0x00008000 is outside
// [0xFFFF8000, 0x00007FFF]. 0xFFFFFFFF would collide with selector -1.
constexpr uint32_t  PERSONNEL_APPEARANCE_HOLE_KEY = 0x00008000u;
static_assert(PERSONNEL_APPEARANCE_HOLE_KEY > 0x7FFFu,
              "appearance hole keys must be unreachable from a signed int16 selector");
// CMSF2 primary key reader window; this is the observed prefix size, not a
// claim about native allocation capacity.
constexpr size_t    PRIMARY_RECORD_STRIDE = 0x200;
constexpr uint32_t  READER_OBSERVED_NATIVE_PRIMARY_ROWS = 118;
constexpr uint32_t  MAX_SIGNED_PRIMARY_KEY = 0x7FFF;
// Station-descriptor table (vehicle station class/mount dispatch): 109 28-byte
// rows at 0x00B8E770, ids 0..108; row 0 is the all-zero sentinel and row 108 the
// class-9 terminator (aio/analysis/aps_host_data_port_20261106.md §2). A row is
// `[u32 id][24 payload bytes]`; the payload is NOT a naturally aligned struct:
// consumers read the class as an unaligned dword at class_base + id*0x1C
// (payload + 0x00) and the APS parameter index as an unaligned dword at
// 0x00B8E782 + id*0x1C (payload + 0x0E), using its low 16 bits. The natural
// `u16 payload / u32 d12` split would invent a 2-byte gap that the reader does
// not have, so this module keeps the payload bytes verbatim and only performs the
// documented unaligned reads for validation.
// The sweep of every scalar operand that addresses this table is
// station_descriptor_sites.generated.h (offsets are relative to the class base
// 0x00B8E774, which is why the site deltas are payload offsets 0x0/0xE/...).
// Growing in place is impossible: row 109 would overwrite the 0xC-stride table
// at 0x00B8F360. No dispatch path bounds-checks the id, so appended rows are
// only reachable through a rebased copy of the whole table.
constexpr uintptr_t RVA_NATIVE_STATION_DESCRIPTOR_ROW0 = 0x0078E770; // 0x00B8E770 - image base
constexpr uintptr_t RVA_NATIVE_STATION_DESCRIPTOR_CLASS0 = 0x0078E774; // +0x04
constexpr size_t    STATION_DESCRIPTOR_ROW_STRIDE = 0x1C;
constexpr size_t    STATION_DESCRIPTOR_PAYLOAD_BYTES = 0x18;
constexpr uint32_t  NATIVE_STATION_DESCRIPTOR_ROWS = 109;
constexpr size_t    STATION_DESCRIPTOR_ID_OFFSET = 0x00;
// Row-level offset of the class dword (the value every consumer operand reads);
// it equals payload + 0x00 because the payload starts after the id.
constexpr size_t    STATION_DESCRIPTOR_ROW_CLASS_OFFSET = 0x04;
// Offsets INSIDE the 24-byte payload as the native readers use them (unaligned).
constexpr size_t    STATION_DESCRIPTOR_PAYLOAD_CLASS_OFFSET = 0x00;  // row + 0x04
constexpr size_t    STATION_DESCRIPTOR_PAYLOAD_PARAM_OFFSET = 0x0E;  // row + 0x12
// Pack-local station reference encoding: 0x41000000 | descriptor_ordinal. The
// loader rewrites the declared vehicle row offsets to the appended station id.
constexpr uint32_t  STATION_DESCRIPTOR_REFERENCE_BASE = 0x41000000;
// Largest ordinal the reference band may carry, i.e. the band is
// [0x41000000, 0x41000FFF]. This mirrors the pack's own reference_encoding
// (`base 0x41000000`, `ordinal_limit 4095`), so a producer mask of
// 0xFFFFF000 and this module's band test are the same condition. Both the
// vehicle reference sites and the slot station sites use it; there is no
// second, wider limit.
constexpr uint32_t  STATION_DESCRIPTOR_REFERENCE_ORDINAL_LIMIT = 0x0FFF;
static_assert(STATION_DESCRIPTOR_REFERENCE_BASE + STATION_DESCRIPTOR_REFERENCE_ORDINAL_LIMIT >
                  STATION_DESCRIPTOR_REFERENCE_BASE,
              "station reference band must not wrap");
// Vehicle row slot array the station binding compares against. FUN_0075F710
// reads slot+0x12 (dword) and slot+0x16 (byte) and compares them as plain
// integers against this row's station[j] descriptor id and subkey, so only a
// field inside this array is a legal slot station site.
constexpr uintptr_t VEHICLE_SLOT_ARRAY_BASE = 0x128A;
constexpr size_t    VEHICLE_SLOT_ARRAY_STRIDE = 0x1C;
constexpr uint32_t  VEHICLE_SLOT_ARRAY_COUNT = 31;
constexpr size_t    VEHICLE_SLOT_STATION_REFERENCE_OFFSET = 0x12;
// A class-1 station descriptor's payload +0x0E carries the primary reference
// tag the class-1 factory's resolver maps to a physical primary ordinal:
// 0x8000 + (physical ordinal - 118). The HeavyGun object stores the physical
// ordinal, never the tag; a tag in this field is not an ordinal.
constexpr uint32_t  STATION_DESCRIPTOR_PRIMARY_REFERENCE_BASE = 0x8000;
// A class-14 station descriptor's payload +0x0E is a scalar magnitude, not an
// index or a reference: host FUN_00788810 (0x00788A88) loads the full dword,
// floors it at 2000 and compares it against 22800.0, and the CMBS mirror
// FUN_007902B0 (0x00790528) is the same shape with byte-identical constants.
// The payload bytes are installed verbatim; classes 2 and 3 (launcher/mortar
// ids) have no host crosswalk and stay rejected.

// ---------------------------------------------------------------------------
// Personnel private rows (D40 equipment, crew definition, profile, appearance)
//
// Native geometry, all verified from the host Listing and captures:
//   D40 equipment table   0x00B23EC4, stride 0x40, 208 payload rows; a row is
//                         [ammo pair 0][pair 1][pair 2][smallarm +0x18][tail].
//                         The 4-byte key/index of row i sits at payload_i - 4
//                         (0x00B23EC0 + i*0x40), i.e. the captured reader key.
//   crew definition       0x00C52D80, stride 0x18, 815 rows; +0x00 self index,
//                         +0x04 token, +0x08 role, +0x0C profile row,
//                         +0x10 weapon-set row, +0x14 D40 equipment row.
//   profile               0x00B6CE50, stride 0x3C4, 24 rows; selector entry
//                         stride 0x14 starting at +0x04 (prefix dword at +0).
//   appearance FF0        0x00B2D440, stride 0xFF0, 59 reader-observed native
//                         rows; +0x00 redirect, +0x04 persistent key,
//                         +0x08 body-name index, +0x14C variant index.
// Appending is impossible in place (each table ends at another table), so the
// installers copy the native rows and append the private rows in one union.
// Pack artifacts carry tags; this module assigns the union rows and rewrites
// every tag to the assigned index before any installer copies the payload.
constexpr uintptr_t RVA_NATIVE_PERSONNEL_D40_KEY0 = 0x00723EC0; // 0x00B23EC0
constexpr uintptr_t RVA_NATIVE_PERSONNEL_D40_PAYLOAD0 = 0x00723EC4; // 0x00B23EC4
constexpr uint32_t  NATIVE_PERSONNEL_D40_ROWS = 208;
constexpr size_t    PERSONNEL_D40_STRIDE = 0x40;
constexpr size_t    PERSONNEL_D40_PAYLOAD_BYTES = 0x3C;
constexpr size_t    PERSONNEL_D40_SMALLARM_OFFSET = 0x18;
// +0x34 inside the 0x3C consumer payload: the supplementary heavy-weapon
// selector. A private target stores the reserved reference tag
// 0x8000+(declared-118), exactly like D38 +0x00 and the class-1 station
// payload; the union assembler rewrites it to the assigned tag.
constexpr size_t    PERSONNEL_D40_SUPPLEMENTARY_SELECTOR_OFFSET = 0x34;
constexpr size_t    PERSONNEL_D40_KEY_OFFSET = 0x3C;

constexpr uintptr_t RVA_NATIVE_PERSONNEL_CREW_DEFINITION_ROW0 = 0x00852D80; // 0x00C52D80
constexpr uint32_t  NATIVE_PERSONNEL_CREW_DEFINITION_ROWS = 815;
constexpr size_t    PERSONNEL_CREW_DEFINITION_STRIDE = 0x18;
constexpr size_t    PERSONNEL_CREW_DEFINITION_SELF_INDEX_OFFSET = 0x00;
constexpr size_t    PERSONNEL_CREW_DEFINITION_TOKEN_OFFSET = 0x04;
constexpr size_t    PERSONNEL_CREW_DEFINITION_ROLE_OFFSET = 0x08;
constexpr size_t    PERSONNEL_CREW_DEFINITION_PROFILE_OFFSET = 0x0C;
constexpr size_t    PERSONNEL_CREW_DEFINITION_WEAPON_SET_OFFSET = 0x10;
constexpr size_t    PERSONNEL_CREW_DEFINITION_EQUIPMENT_OFFSET = 0x14;
constexpr uint32_t  NATIVE_PERSONNEL_ROLE_ROWS = 32;
// Weapon-set (D38) table: a plain 0x38-stride physical array whose first row
// starts at 0x00B272C0. Each physical row is [u32 record id][0x34 consumer
// payload], so the consumer payload base is 0x00B272C4 (= physical + 4) and
// the +0x34 consumer window is the next physical row's leading id, not a
// producer chain field. The table extent is fixed by
// 0xB272C0 + 402*0x38 = 0xB2CAB0, the zero sentinel dword, and the independent
// float array at 0xB2CAB4 (Listing `[EDX*0x4+0xB2CAB4]` at 0x0070DF04). The
// old 401-row figure was the converter's enumerated index maximum; valid
// native indices are 0..401. Private rows are appended from union row 402 and
// the installer writes the union index into the leading dword. The consumer
// reads the support id at payload + 0x30 (physical + 0x34, native operand
// 0x00B272F4).
constexpr uintptr_t RVA_NATIVE_PERSONNEL_WEAPON_SET_PHYSICAL0 = 0x007272C0; // 0x00B272C0
constexpr uintptr_t RVA_NATIVE_PERSONNEL_WEAPON_SET_PAYLOAD0 = 0x007272C4; // 0x00B272C4
constexpr uint32_t  NATIVE_PERSONNEL_WEAPON_SET_ROWS = 402;
constexpr size_t    NATIVE_PERSONNEL_WEAPON_SET_STRIDE = 0x38;
constexpr size_t    PERSONNEL_WEAPON_SET_BYTES = 0x38;
constexpr size_t    PERSONNEL_WEAPON_SET_PAYLOAD_BYTES = 0x34;
constexpr size_t    PERSONNEL_WEAPON_SET_SUPPORT_OFFSET = 0x30;
constexpr uint32_t  PERSONNEL_D38_REFERENCE_BASE = 0x46000000;
// D38 payload +0x00 combination selector. The factory's native selector domain
// ends at 0x84 (FUN_005b6980 `CMP EDI,0x84`), and the private single-primary
// carrier is the 16-bit tag 0x8000..0xFFFF with a zero or 0xFFFF high word
// (IsPrivatePrimaryTagShape). 0x49xxxxxx is outside both, matches no accepted
// tag shape, and is unused by every other reference base in this table
// (0x41..0x48). Low 16 bits carry the producer's combination selector
// (the source selector that picks the primary/secondary pair); the installer
// rewrites it to a process-global combination index with the same base, exactly
// as it rewrites the other pack-local reference tags.
constexpr uint32_t  PERSONNEL_D38_COMBINATION_REFERENCE_BASE = 0x49000000;
constexpr uint32_t  PERSONNEL_D38_COMBINATION_REFERENCE_MASK = 0xFFFF0000;
constexpr uint32_t  PERSONNEL_D38_COMBINATION_ORDINAL_LIMIT = 0x10000;
// D40 +0x18 / crew-definition equipment references: a pack-local launcher row
// ordinal is tagged so the loader can resolve it to the assigned smallarm
// union row instead of trusting a pack-local index.
constexpr uint32_t  PERSONNEL_SMALLARM_REFERENCE_BASE = 0x47000000;
// Smallarm table: 31 native physical rows x 0x1CC at 0x00C12370 (consumer
// view origin +0x20; ids 1..30, emitter bound CMP reg,0x1F). Converted full
// rows are appended densely from row 31; +0x00 is the row's own global index
// and +0x04 a fresh 16-bit token. D40 +0x18 stores this union row index.
constexpr uintptr_t RVA_NATIVE_PERSONNEL_SMALLARM_ROW0 = 0x00812370; // 0x00C12370
constexpr uint32_t  NATIVE_PERSONNEL_SMALLARM_ROWS = 31;
constexpr size_t    PERSONNEL_SMALLARM_STRIDE = 0x1CC;
constexpr size_t    PERSONNEL_SMALLARM_SELF_INDEX_OFFSET = 0x00;
constexpr size_t    PERSONNEL_SMALLARM_TOKEN_OFFSET = 0x04;
// Smallarm tag dictionary: the 0x30-stride table at 0xA86F64 is the single
// model-stem/metadata view table shared by the smallarm +0x178 tag reader
// (FUN_005BB1E0) and the primary Gun name/metadata getters (FUN_005B7A80 /
// FUN_005B7310 / FUN_005B9290). Native geometry: physical stride 0x30, logical
// row 0x2C; the dword at consumer-4 is the row's prefix (row index) and the
// last logical dword (+0x2C) is the NEXT row's prefix slot, never a row field.
// The host carries 328 native rows (0..327). The shared view pipeline appends
// converted views contiguously from 328; there is no gap window. Rows 232/233
// are native pf30k/pf30 and MUST NOT be overwritten; a converted smallarm row
// that still names the legacy pack-local identity 232/233 resolves through the
// pipeline's declared-view alias list instead. One shared patch list serves
// every producer.
constexpr uintptr_t RVA_NATIVE_PERSONNEL_SMALLARM_TAG_ROW0 = 0x00686F64; // 0x00A86F64
constexpr size_t    PERSONNEL_SMALLARM_TAG_STRIDE = 0x30;
constexpr size_t    PERSONNEL_SMALLARM_TAG_NAME_BYTES = 0x20;
constexpr size_t    PERSONNEL_SMALLARM_TAG_METADATA_OFFSET = 0x20;
constexpr size_t    PERSONNEL_SMALLARM_TAG_METADATA_DWORDS = 3;
constexpr size_t    PERSONNEL_NAME_VIEW_LOGICAL_BYTES = 0x2C;
constexpr uint32_t  NATIVE_PERSONNEL_NAME_VIEW_ROWS = 328;
constexpr uint32_t  PERSONNEL_NAME_VIEW_PRIVATE_START = NATIVE_PERSONNEL_NAME_VIEW_ROWS;
constexpr uint32_t  PERSONNEL_NAME_VIEW_NATIVE_ROW_LIMIT = NATIVE_PERSONNEL_NAME_VIEW_ROWS;
// Shared private-union row domain: the maximum number of converted rows any
// personnel union may append after its native table. This is the single
// definition; personnel_equipment.h includes this header and uses the same
// bound for the declared host-id ranges, so it must stay defined before every
// consumer in this file.
constexpr uint32_t  PERSONNEL_PRIVATE_UNION_ROW_LIMIT = 4096;
constexpr uint32_t  PERSONNEL_NAME_VIEW_ROW_LIMIT =
    PERSONNEL_NAME_VIEW_PRIVATE_START + PERSONNEL_PRIVATE_UNION_ROW_LIMIT;
// Native rows that no allocation may overwrite even though they are unused by
// the currently captured consumers; the producer keeps them byte-identical.
constexpr uint32_t  PERSONNEL_NAME_VIEW_PROTECTED_FIRST = 232;
constexpr uint32_t  PERSONNEL_NAME_VIEW_PROTECTED_LAST = 233;
// The smallarm row field the native tag reader indexes:
// DAT_00C124E8 = 0xC12370 + 0x178.
constexpr size_t    PERSONNEL_SMALLARM_TAG_OFFSET = 0x178;
// Smallarm row +0x174 is a counter-category reference. FUN_005BBD50 loads the
// dword (the captured operand site at VA 0x005BBD5C) and executes
// `INC dword ptr [EDX + category*4]` against a fixed 38-dword aggregate; both
// aggregate callers own exactly 0x98 bytes. The 0x44000000 private counter
// tag is not a native index and cannot be installed while the native walk is
// live; the runtime replaces the whole FUN_005BBD50 body (aio middleware
// HK-AC-02) and routes a tagged reference to the per-buffer private counts,
// so a converted smallarm row may carry either a native 0..37 category or a
// bound private reference.
constexpr size_t    PERSONNEL_SMALLARM_COUNTER_INDEX_OFFSET = 0x174;

constexpr uintptr_t RVA_NATIVE_PERSONNEL_PROFILE_ROW0 = 0x0076CE50; // 0x00B6CE50
constexpr uint32_t  NATIVE_PERSONNEL_PROFILE_ROWS = 24;
constexpr size_t    PERSONNEL_PROFILE_STRIDE = 0x3C4;
constexpr size_t    PERSONNEL_PROFILE_SELECTOR_RESULT_OFFSET = 0x04;
constexpr size_t    PERSONNEL_PROFILE_SELECTOR_STRIDE = 0x14;
constexpr size_t    PERSONNEL_PROFILE_SELECTOR_LIMIT = 48;

constexpr uintptr_t RVA_NATIVE_PERSONNEL_APPEARANCE_ROW0 = 0x0072D440; // 0x00B2D440
constexpr uint32_t  NATIVE_PERSONNEL_APPEARANCE_ROWS = 59;
constexpr size_t    PERSONNEL_APPEARANCE_STRIDE = 0xFF0;
constexpr size_t    PERSONNEL_APPEARANCE_REDIRECT_OFFSET = 0x00;
constexpr size_t    PERSONNEL_APPEARANCE_KEY_OFFSET = 0x04;
constexpr size_t    PERSONNEL_APPEARANCE_BODY_NAME_OFFSET = 0x08;
constexpr size_t    PERSONNEL_APPEARANCE_VARIANT_OFFSET = 0x14C;
// Thirty-six 0x68-byte equipment-slot blocks start at +0x150, and 0x150 +
// 36*0x68 == 0xFF0 fills the row exactly: this is the native domain bound, not a
// local limit. A slot's +0x00 is the static-descriptor row it selects, +0x04 is
// the probability float, +0x08..+0x54 are twenty condition dwords
// (primary-table ordinals, not descriptor rows), and +0x58..+0x64 are four
// signed descriptor prerequisites. The native consumer FUN_006a3050 stops the
// whole walk at the first slot whose +0x00 descriptor is 0 (0x006a30a1
// CMP [EAX],0 / JZ), with 0x24 as the iteration cap (0x006a343f), so slots at or
// past that terminator are never read and must not be relocated or validated.
constexpr size_t    PERSONNEL_APPEARANCE_SLOT_OFFSET = 0x150;
constexpr size_t    PERSONNEL_APPEARANCE_SLOT_STRIDE = 0x68;
constexpr uint32_t  PERSONNEL_APPEARANCE_SLOT_COUNT = 36;
constexpr size_t    PERSONNEL_APPEARANCE_SLOT_DESCRIPTOR_OFFSET = 0x00;
constexpr size_t    PERSONNEL_APPEARANCE_SLOT_CONDITION_OFFSET = 0x08;
constexpr uint32_t  PERSONNEL_APPEARANCE_SLOT_CONDITION_COUNT = 20;
constexpr size_t    PERSONNEL_APPEARANCE_SLOT_PREREQUISITE_OFFSET = 0x58;
constexpr uint32_t  PERSONNEL_APPEARANCE_SLOT_PREREQUISITE_COUNT = 4;
constexpr uint32_t  NATIVE_PERSONNEL_APPEARANCE_LAST_RESULT = 0x3B; // wrapper passthrough bound
// Profile selector results for appended appearance rows use a code above every
// native result/date code. Native codes 60..62 keep the 0xDC date-table path;
// the runtime translates this code to the appearance row index before the
// wrapper's 0x3B comparison. Code 0x140+k addresses union row 59+k.
constexpr uint32_t  PRIVATE_PERSONNEL_PROFILE_RESULT_BASE = 0x140;

// Pack-local reference tags; the runtime resolves them to union indices and
// never writes a tag into native memory.
constexpr uint32_t  PERSONNEL_D40_REFERENCE_BASE = 0x42000000;
constexpr uint32_t  PERSONNEL_CREW_DEFINITION_REFERENCE_BASE = 0x43000000;
constexpr uint32_t  PERSONNEL_PROFILE_REFERENCE_BASE = 0x44000000;
constexpr uint32_t  PERSONNEL_APPEARANCE_REFERENCE_BASE = 0x45000000;
constexpr uint32_t  PERSONNEL_PRIVATE_ORDINAL_LIMIT = 0x1000;

struct PersonnelD40Registration {
    // Resource identity (source title) of the artifact that produced the row.
    std::string source_title;
    // Installed pack whose primary-rows document declared the pack-local
    // ordinals this row's payload encodes. Two packs converted from one source
    // title have distinct scopes, so their declared ordinals never merge.
    std::string pack_scope;
    uint32_t descriptor_ordinal = 0;
    uint32_t source_template_id = 0;
    uint32_t source_d40_id = 0;
    uint32_t pack_ordinal = 0;
    RowHandle handle{};
    // Producer metadata for payload +0x34 (the supplementary heavy-weapon
    // selector). The shipped dword is a pack-local primary identity: a resolved
    // target ships the reference tag the producer built plus that row's
    // persistent key when known; the union assembler verifies the dword against
    // this pack's declared map and rewrites it to the identity the loader
    // assigned. An unresolved record keeps the source-domain dword and is never
    // relocated by guess.
    bool has_primary_selector_key = false;
    uint32_t primary_selector_key = 0;
    bool primary_selector_source_domain = false;
};

struct PersonnelD40PrivateRow : PersonnelD40Registration {
    std::array<uint8_t, PERSONNEL_D40_PAYLOAD_BYTES> payload{};
};

// One converted weapon-set (D38) row: the artifact ships exactly the 0x34
// consumer payload (PERSONNEL_WEAPON_SET_PAYLOAD_BYTES) with the consumer-bound
// Ammo pair ids already translated by the producer. The container keeps the
// 0x38 physical stride so the union assembler can write the row index at
// +0x00; the trailing dword is zero, because on the host that position is the
// next physical row's leading id and is never a field of this row. The source
// identity is (source_title, source_weapon_set_id); descriptor_ordinal is the
// pack-local tag ordinal used by crew-definition +0x10.
struct PersonnelD38Registration {
    // Resource identity (source title) of the artifact that produced the row.
    std::string source_title;
    // Installed pack whose primary-rows document declared the pack-local
    // ordinals this row's payload encodes. Two packs converted from one source
    // title have distinct scopes, so their declared ordinals never merge.
    std::string pack_scope;
    uint32_t descriptor_ordinal = 0;
    uint32_t source_template_id = 0;
    uint32_t source_weapon_set_id = 0;
    uint32_t pack_ordinal = 0;
    RowHandle handle{};
    // Producer metadata for payload +0x00 (the primary selector). The dword is
    // either a native host ordinal (0..117) or the producer's pack-local
    // identity of one of this pack's appended primary rows, written as that
    // row's declared ordinal or as the reference tag 0x8000+(declared-118).
    // When the artifact resolved it, it ships the target row's persistent key
    // here; the union assembler validates the dword against the prepared
    // mapping and rewrites it to the ordinal the loader actually assigned, so a
    // pack appended after another pack never selects that pack's row. An
    // already-installed physical tag is not a carrier form: the assembler
    // writes it, so a row that ships one has no producer and is refused.
    // 0 = no key supplied.
    bool has_primary_selector_key = false;
    uint32_t primary_selector_key = 0;
    // Set when the artifact explicitly records its primary-selector field as
    // unresolved (the shipped dword is still in the source title's domain).
    // Such a value is never relocated: it names no row of this pack, and
    // guessing a mapping would install a different weapon. The row itself
    // stays installable with the producer's recorded unresolved semantics.
    bool primary_selector_source_domain = false;
    // Set when the payload +0x00 is a combination identity. The carrier must
    // declare that identity and both rows' persistent keys; the loader
    // cross-checks them against pairs[] before the row is installable, and the
    // union assembler refuses a combination row that still carries a
    // single-primary key.
    bool has_combination_declaration = false;
    uint32_t combination_identity = 0;
    uint32_t combination_primary_logical_ordinal = 0;
    uint32_t combination_primary_persistent_key = 0;
    uint32_t combination_secondary_logical_ordinal = 0;
    uint32_t combination_secondary_persistent_key = 0;
};

struct PersonnelD38PrivateRow : PersonnelD38Registration {
    std::array<uint8_t, PERSONNEL_WEAPON_SET_BYTES> payload{};
};

// One converted D38 weapon-set row whose selector names a primary/secondary
// pair instead of a single weapon-set row. The pack document supplies the
// pair's logical primary-table ordinals (pack-local identities); the union
// assembler relocates both to the physical rows it assigned and republishes the
// combination selector as PERSONNEL_D38_COMBINATION_REFERENCE_BASE | a
// process-global 1-based combination index.
struct PersonnelD38CombinationPair {
    std::string pack_scope;
    // Pack-local combination selector carried in the row payload's low 16 bits.
    uint32_t combination_selector = 0;
    uint32_t primary_logical_ordinal = 0;
    uint32_t secondary_logical_ordinal = 0;
    // Persistent keys of those two rows. Relocation checks the key against the
    // ordinal's recorded key, so a pair that mixes the two identities fails
    // assembly instead of binding another row.
    uint32_t primary_persistent_key = 0;
    uint32_t secondary_persistent_key = 0;
};

// One complete converted smallarm row (native 0x1CC layout). The producer
// assigns the global row index/token before the pack ships it.
struct PersonnelSmallarmRegistration {
    std::string source_title;
    uint32_t source_id = 0;
    uint32_t descriptor_ordinal = 0;
    uint32_t token = 0;
    uint32_t pack_ordinal = 0;
    RowHandle handle{};
    // The producer's own completion marker for this converted row. It is not an
    // admission gate for the row itself (the geometry checks decide that), but a
    // class-2 station descriptor may only name a row the producer marks ready:
    // an incomplete row would make the native case-4 reader build a launcher
    // from bytes the producer never finished.
    bool runtime_ready = false;
    // Set only from the pack document's explicit `tag_zero_rows` declaration
    // (status MOUNTED_ONLY_TAG_ZERO_ROW_EMITTED, requirement_basis
    // mounted_only, every usage consumer station_class2_mounted with
    // required=false, and the row's own +0x178 really zero). Such a row's
    // +0x178 zero is a real producer value: the only consumer is the mounted
    // class-2 path, which builds no model rig and never reads +0x178, so the
    // name-view resolution is skipped for it and the zero installs unchanged.
    // An undeclared tag-zero row keeps failing preparation.
    bool tag_zero_mounted_only = false;
};

struct PersonnelSmallarmPrivateRow : PersonnelSmallarmRegistration {
    std::array<uint8_t, PERSONNEL_SMALLARM_STRIDE> payload{};
};

// One converted smallarm tag entry; the producer supplies the 32-byte name
// and the three metadata dwords. The appended index+1 is validated, not guessed.
struct PersonnelSmallarmTagEntry {
    std::string source_title;
    uint32_t index = 0;
    std::array<uint8_t, PERSONNEL_SMALLARM_TAG_NAME_BYTES> name{};
    std::array<uint32_t, 3> metadata{};
    uint32_t id_plus_one = 0;
};

// One row of the single model-stem/metadata view table at 0xA86F64 shared by
// the smallarm tag reader and the primary model-name getters. `local_index` is
// the producer's pack-local identity (tag entry index / source name index);
// `target_index` is the row the shared allocation assigns. Several local
// identities may share one target row when their full payload is identical;
// the runtime writes each distinct target row exactly once.
struct PersonnelNameViewPrivateRow {
    std::string source_title;
    uint32_t local_index = 0;
    uint32_t target_index = 0;
    uint32_t pack_ordinal = 0;
    bool smallarm_tag = false;
    std::array<uint8_t, PERSONNEL_NAME_VIEW_LOGICAL_BYTES> payload{};
};

// One converted squad row (0x28 native layout). The three team fields are
// rewritten to crew-template union rows; the row's own token must stay unique
// against the 125 native rows.
struct PersonnelSquadRegistration {
    std::string source_title;
    uint32_t descriptor_ordinal = 0;
    uint32_t source_squad_id = 0;
    uint32_t pack_ordinal = 0;
    RowHandle handle{};
};

struct PersonnelSquadPrivateRow : PersonnelSquadRegistration {
    std::array<uint8_t, SQUAD_RECORD_STRIDE> payload{};
};

// Type_tag 9 support rows. The selector row is [u32 union id][u32 persisted
// stream key][u32 payload union row][u32 scale][u32 floor]; the pack declares
// the source payload identity beside it and PreparePersonnelSupportUnionRows
// rebinds both union indices. The payload row is the full 0xB0 host window; its
// +0x00 and +0x04 are rewritten at prepare time. Identity is the pair
// (source_title, source_id) / (source_title, source_payload_id).
struct PersonnelSupportSelectorRegistration {
    std::string source_title;
    uint32_t source_id = 0;
    uint32_t source_payload_id = 0;
    uint32_t stream_key = 0;
    uint32_t pack_ordinal = 0;
    RowHandle handle{};
};

struct PersonnelSupportSelectorPrivateRow : PersonnelSupportSelectorRegistration {
    std::array<uint8_t, SUPPORT_SELECTOR_STRIDE> payload{};
};

struct PersonnelSupportPayloadRegistration {
    std::string source_title;
    // Installed pack whose manifest declared this source row. The union
    // identity stays (source_title, source_payload_id): two packs converted
    // from one source title keep one row identity, but their nation profiles
    // are keyed by (pack_scope, source_title, nation), so the finalized
    // provenance must carry the declaring pack's scope, never the title.
    std::string pack_scope;
    uint32_t source_payload_id = 0;
    uint32_t stream_key = 0;
    // Source mortar profile id copied from the source row's mortar-eligibility
    // column.  Zero means the source row names no profile row and the union
    // row keeps a zero column.
    uint32_t source_mortar_profile_id = 0;
    uint32_t pack_ordinal = 0;
    RowHandle handle{};
};

struct PersonnelSupportPayloadPrivateRow : PersonnelSupportPayloadRegistration {
    std::array<uint8_t, SUPPORT_PAYLOAD_STRIDE> payload{};
};

// Type_tag 10 air-support rows.  Aircraft rows are full physical 0x80 records;
// window rows are full physical 0x3C records; weapon rows are full 0x50
// records.  PrepareAirSupportUnionRows assigns the global union rows by
// (source_title, source id), rewrites each private row's +0x00 ordinal, the
// aircraft's +0x04 stream id / +0x08 window row and every entry's weapon row,
// then exposes borrowed views of the final canonical partitions.
// Identity pairs: (source_title, source_id) / (…, source_window_index) /
// (…, source_weapon_id).
struct AirSupportWeaponEntry {
    uint32_t slot_index = 0;
    uint32_t source_weapon_id = 0;
    int16_t count = 0;
};

struct AirSupportAircraftRegistration {
    std::string source_title;
    // Installed pack whose manifest declared this source row. The union
    // identity stays (source_title, source_id); the scope is carried only so
    // the finalized provenance can resolve its nation profile, which is keyed
    // by (pack_scope, source_title, nation), never by the title alone.
    std::string pack_scope;
    uint32_t source_id = 0;
    uint32_t declared_union_row = 0;
    uint32_t stream_id = 0;
    uint32_t source_window_index = 0;
    uint32_t entry_count = 0;
    std::array<AirSupportWeaponEntry, AIR_AIRCRAFT_ENTRY_COUNT> entries{};
    uint32_t pack_ordinal = 0;
    RowHandle handle{};
};

struct AirSupportAircraftPrivateRow : AirSupportAircraftRegistration {
    std::array<uint8_t, AIR_AIRCRAFT_STRIDE> payload{};
};

struct AirSupportWindowRegistration {
    std::string source_title;
    uint32_t source_window_index = 0;
    uint32_t declared_union_row = 0;
    uint32_t pack_ordinal = 0;
    RowHandle handle{};
};

struct AirSupportWindowPrivateRow : AirSupportWindowRegistration {
    std::array<uint8_t, AIR_WINDOW_STRIDE> payload{};
};

struct AirSupportWeaponRegistration {
    std::string source_title;
    uint32_t source_weapon_id = 0;
    uint32_t declared_union_row = 0;
    uint32_t pack_ordinal = 0;
    RowHandle handle{};
};

struct AirSupportWeaponPrivateRow : AirSupportWeaponRegistration {
    std::array<uint8_t, AIR_WEAPON_STRIDE> payload{};
};

struct PersonnelCrewDefinitionRegistration {
    std::string source_title;
    uint32_t descriptor_ordinal = 0;
    uint32_t source_crew_definition_row = 0;
    uint32_t pack_ordinal = 0;
    RowHandle handle{};
};

struct PersonnelCrewDefinitionPrivateRow : PersonnelCrewDefinitionRegistration {
    std::array<uint8_t, PERSONNEL_CREW_DEFINITION_STRIDE> payload{};
};

struct PersonnelProfileRegistration {
    std::string source_title;
    uint32_t descriptor_ordinal = 0;
    uint32_t source_profile_row_id = 0;
    uint32_t selector_entry_count = 0;  // native consumer reads at most 48 entries
    uint32_t pack_ordinal = 0;
    RowHandle handle{};
};

struct PersonnelProfilePrivateRow : PersonnelProfileRegistration {
    std::array<uint8_t, PERSONNEL_PROFILE_STRIDE> payload{};
};

struct PersonnelAppearanceRegistration {
    // Resource identity (source title) of the artifact that produced the row.
    std::string source_title;
    // Installed pack whose primary-rows document declared the pack-local
    // ordinals the condition dwords encode. Two packs converted from one source
    // title have distinct scopes, so their declared ordinals never merge.
    std::string pack_scope;
    uint32_t descriptor_ordinal = 0;
    uint32_t source_appearance_result_id = 0;
    uint32_t pack_ordinal = 0;
    RowHandle handle{};
    // Producer projection of the twenty condition dwords in each slot block:
    // one entry per mapped dword, carrying its slot, its position in the
    // twenty-dword list and the target primary row's persistent key. The union
    // assembler validates the payload dword against that key and rewrites it to
    // the ordinal the primary table assigned. Positions without an entry are
    // the producer's unmapped zeros and stay untouched.
    struct ConditionBinding {
        uint32_t slot_index = 0;
        uint32_t position = 0;
        uint32_t host_persistent_key = 0;
    };
    std::vector<ConditionBinding> condition_bindings;
};

struct PersonnelAppearancePrivateRow : PersonnelAppearanceRegistration {
    std::array<uint8_t, PERSONNEL_APPEARANCE_STRIDE> payload{};
};

// The appearance artifact's private_body_name_rows: target_name_index (local,
// 18+I), target_stem and the 64-byte payload copied into the native row payload.
struct PersonnelBodyNameRegistration {
    std::string source_title;
    uint32_t source_index = 0;
    std::string target_stem;
    uint32_t pack_ordinal = 0;
    RowHandle handle{};
};

// The appearance artifact's private_descriptor_rows: target_descriptor_index
// (local, 137+I), the wire persistent key at payload +0, and the 56 payload
// bytes. +4 is the source prefix index and is preserved verbatim, including the
// nonzero value 2 carried by the real converted rows.
struct PersonnelStaticDescriptorRegistration {
    std::string source_title;
    uint32_t source_index = 0;
    uint32_t persistent_key = 0;
    uint32_t source_key = 0;
    uint32_t pack_ordinal = 0;
    RowHandle handle{};
};

struct PrimaryRowRegistration {
    std::string pack_scope;
    std::string source_title;
    uint32_t host_persistent_key = 0;
    uint32_t declared_ordinal = 0;
    uint32_t pack_ordinal = 0;
    RowHandle handle{};
};

struct AmmoNativeRecord_108B {
    std::array<uint8_t, 0x6C> bytes{};
};
static_assert(sizeof(AmmoNativeRecord_108B) == 0x6C,
              "AmmoNativeRecord_108B must match the CMSF2 0x6C-byte native ammo row");

struct AmmoPrivateRecordInput {
    AmmoNativeRecord_108B record;
    uint32_t host_persistent_key = 0;
    uint32_t host_ammo_id = 0;
};

// G4 cross-title weapons (CMBS -> CMSF2): key constants and memory-layout baseline
constexpr uintptr_t RVA_NATIVE_AMMO_TABLE = 0x00802940; // 0x00C02940 - image base
constexpr uint32_t NATIVE_MAX_WEAPON_ID = 31;
constexpr uint32_t SHADOW_WEAPON_BASE   = 1000;
constexpr uint32_t NATIVE_MAX_AMMO_ID   = 592; // inclusive: FUN_005B5050 normal rows 1..0x250
constexpr uint32_t NATIVE_AMMO_CURRENT_SELECTOR = 0x252;
constexpr uint32_t NATIVE_AMMO_DEFAULT_SELECTOR = 0x253;
// 0x251 is not proven available; do not allocate it or either dynamic selector.
constexpr uint32_t SHADOW_AMMO_BASE     = NATIVE_AMMO_DEFAULT_SELECTOR + 1;
constexpr uint32_t SHADOW_AMMO_CAPACITY = 1024;
// Exclusive end of the private Ammo interval. The row for shadow Ammo ID `id`
// is exactly `id - SHADOW_AMMO_BASE`; IDs outside the interval have no row and
// must fail explicitly instead of indexing the pool or substituting a native row.
constexpr uint32_t SHADOW_AMMO_END_ID   = SHADOW_AMMO_BASE + SHADOW_AMMO_CAPACITY;
static_assert(SHADOW_AMMO_BASE > NATIVE_MAX_AMMO_ID,
              "private Ammo IDs must start after the largest normal native Ammo ID");
static_assert(SHADOW_AMMO_END_ID > SHADOW_AMMO_BASE,
              "private Ammo ID interval must be non-empty");
constexpr size_t   AMMO_RECORD_STRIDE   = 0x6C; // equal stride alone does not prove field/identity equivalence
// Ammo descriptor table: a native Ammo row's +0x14 is the descriptor row index,
// and every consumer computes `0x00ADAE00 + index * 0x4C`. The table holds
// exactly 40 rows: 0x00ADAE00 + 40 * 0x4C = 0x00ADB9E0 is where the following
// 8-byte-stride float table starts (ADDSS XMM0,[EDX*0x8 + 0x00ADB9E4] at
// 0x005BA96B), and the host Ammo capture references descriptor IDs 0..39 only.
// The consumer view begins four bytes into each physical record, so view +0x40
// is physical +0x44 (the prepared Name index) and view +0x04 is physical +0x08.
constexpr uintptr_t RVA_NATIVE_AMMO_DESCRIPTOR_ROW0 = 0x006DAE00;
constexpr size_t    AMMO_DESCRIPTOR_ROW_STRIDE = 0x4C;
constexpr size_t    AMMO_DESCRIPTOR_NAME_OFFSET = 0x44;
constexpr uint32_t  NATIVE_AMMO_DESCRIPTOR_ROW_COUNT = 40;
// Offset inside a native 0x6C Ammo row that names its descriptor row.
constexpr size_t    AMMO_ROW_DESCRIPTOR_INDEX_OFFSET = 0x14;
// Implementation bound for appended private descriptor rows. It is not a native
// table-capacity claim; native capacity is the 40 rows above.
constexpr uint32_t  AMMO_DESCRIPTOR_UNION_MAX_ROWS = NATIVE_AMMO_DESCRIPTOR_ROW_COUNT + 512;
// The pack encodes a converted descriptor in a private Ammo row's +0x14 as
// `PRIVATE_AMMO_DESCRIPTOR_REFERENCE_BASE | descriptor_ordinal`. The ordinal is
// pack-local; the runtime replaces the tag with the union descriptor index it
// allocated, so a pack never supplies a table index. An untagged value must be
// a native descriptor index (below NATIVE_AMMO_DESCRIPTOR_ROW_COUNT).
constexpr uint32_t  PRIVATE_AMMO_DESCRIPTOR_REFERENCE_BASE = 0x40000000;
constexpr uint32_t  PRIVATE_AMMO_DESCRIPTOR_ORDINAL_LIMIT = 0x1000;
constexpr uint32_t  PRIVATE_AMMO_DESCRIPTOR_REFERENCE_END =
    PRIVATE_AMMO_DESCRIPTOR_REFERENCE_BASE + PRIVATE_AMMO_DESCRIPTOR_ORDINAL_LIMIT;

// Ammo model-view physical rows are [u32 ordinal][u32 kind][32-byte token].
// Consumers start at physical +4 (0x00AD9854), so their +0x24 is the
// next row's ordinal, not payload. The arena includes a four-byte zero tail.
// This is not the shared personnel name-view table or an Ammo payload row.
constexpr uintptr_t RVA_NATIVE_AMMO_MODEL_VIEW_ROW0 = 0x00AD9854 - 0x00400000;
constexpr size_t    AMMO_MODEL_VIEW_ROW_STRIDE = 0x28;
constexpr size_t    AMMO_MODEL_VIEW_TOKEN_OFFSET = 0x04;
constexpr size_t    AMMO_MODEL_VIEW_TOKEN_BYTES = 0x20;
constexpr size_t    AMMO_MODEL_VIEW_SUCCESSOR_OFFSET = 0x24;
constexpr uint32_t  NATIVE_AMMO_MODEL_VIEW_ROW_COUNT = 32;
// InstallAmmoModelViewUnion stages native row 31 plus the private tail and
// refuses more than 64 rows in total, so preparing more would hand the
// installer a payload it must reject.
constexpr uint32_t  AMMO_MODEL_VIEW_UNION_MAX_ROWS = 64;
// A private Ammo row's +0x54 is the model-view index the captured consumers
// read (kind/token). A converted view is encoded as
// `PRIVATE_AMMO_MODEL_VIEW_REFERENCE_BASE | source_view_ordinal`; the runtime
// replaces the tag with the union row it assigned. Untagged values must be
// native view indices (below NATIVE_AMMO_MODEL_VIEW_ROW_COUNT).
constexpr size_t    AMMO_ROW_MODEL_VIEW_INDEX_OFFSET = 0x54;
constexpr uint32_t  PRIVATE_AMMO_MODEL_VIEW_REFERENCE_BASE = 0x42000000;
// The installer refuses more than AMMO_MODEL_VIEW_UNION_MAX_ROWS rows in
// total, so a private ordinal at or beyond this bound can never be installed.
constexpr uint32_t  PRIVATE_AMMO_MODEL_VIEW_ORDINAL_LIMIT =
    AMMO_MODEL_VIEW_UNION_MAX_ROWS - NATIVE_AMMO_MODEL_VIEW_ROW_COUNT;
constexpr uint32_t  PRIVATE_AMMO_MODEL_VIEW_REFERENCE_END =
    PRIVATE_AMMO_MODEL_VIEW_REFERENCE_BASE + PRIVATE_AMMO_MODEL_VIEW_ORDINAL_LIMIT;

// Ammo counter-category registry: a separate native table, 38 rows x 0x24 at
// 0x00ADA804. +0x00 prepared host Name index, +0x04 flags, +0x07 NUL icon,
// +0x20 dword no captured consumer reads. The UI loops compare against static
// address immediates and must keep walking exactly those 38 rows.
//
// Private categories are NOT appended to that table. The category index is
// also a direct index into a fixed 38-dword buffer in both aggregate
// consumers: CMSF2 FUN_005142C0 does
// `*(int *)(param_2 + [0x00C02998 + ammo_id*0x6C]*4) += count` with no bound,
// FUN_00711510 memsets param_2 to 0x98 before the walk, and FUN_007311E0
// clears 38 per-category dwords into a 0x98-byte stack slot before calling
// it. A private row appended to the native table would therefore be an
// out-of-bounds write even before the UI display loop reads it.
//
// The runtime keeps the native 38-row table, the 38-dword aggregate and the
// per-entity root+0x2A0 pointer array unchanged. Converted categories live in
// a separate, contiguous 0x24-stride payload owned by this registry; the
// runtime hooks (aio/middleware/src/ammo_counter_private.cpp) divert the two
// aggregate writes into a per-buffer private count array and extend the
// native display loop after category 37 with those private rows. A private
// reference is `PRIVATE_AMMO_COUNTER_REFERENCE_BASE | ordinal`, where ordinal
// is assigned by PrepareAmmoCounterPrivateRows after sorting by
// (source_title, source_category); the pack's ordinal is only an input and is
// rewritten to the assigned one before the Ammo/smallarm payloads install.
constexpr uintptr_t RVA_NATIVE_AMMO_COUNTER_ROW0 = 0x00ADA804 - 0x00400000;
constexpr size_t    AMMO_COUNTER_ROW_STRIDE = 0x24;
constexpr size_t    AMMO_COUNTER_NAME_OFFSET = 0x00;
constexpr size_t    AMMO_COUNTER_ICON_OFFSET = 0x07;
constexpr size_t    AMMO_COUNTER_TRAILING_OFFSET = 0x20;
constexpr uint32_t  NATIVE_AMMO_COUNTER_ROW_COUNT = 38;
// A private Ammo row's +0x58 is the counter-category reference. A native
// category keeps its 0..37 value; a converted category uses
// `PRIVATE_AMMO_COUNTER_REFERENCE_BASE | ordinal`. The tagged value is never
// used as an index: the two aggregate consumers divert it, FUN_006B2300 only
// tests zero/nonzero (the source semantics), and FUN_007311E0's one
// loop-external read is translated to the source row's +0x06 flag before the
// native table is indexed.
constexpr size_t    AMMO_ROW_COUNTER_INDEX_OFFSET = 0x58;
constexpr uint32_t  PRIVATE_AMMO_COUNTER_REFERENCE_BASE = 0x44000000;
// Upper bound on converted categories in one process. The runtime's per-buffer
// count/icon arrays are fixed-size; the loader refuses a pack set above this
// bound instead of silently truncating. The CMSF2 producer currently emits at
// most four (RPG-22/RPG-26/RPO/Igla-S), so the bound is not a demand estimate.
constexpr uint32_t  PRIVATE_AMMO_COUNTER_PRIVATE_ROW_LIMIT = 64;
constexpr uint32_t  PRIVATE_AMMO_COUNTER_REFERENCE_END =
    PRIVATE_AMMO_COUNTER_REFERENCE_BASE + PRIVATE_AMMO_COUNTER_PRIVATE_ROW_LIMIT;

constexpr size_t   WEAPON_RECORD_STRIDE = 0x1CC; // 460 bytes
constexpr size_t   VEHICLE_ARMOR_STRIDE = 952;   // 14 sections * 68 bytes (0x3B8)

#pragma pack(push, 1)
// Legacy demo layout; the member names below are not a verified native schema.
// Native primary rows are 0x200 (CMSF2) / 0x2D8 (CMBS): 0x1CC prefix plus
// a 52 / 268-byte step-profile tail. This container is not a complete primary
// row and must not receive the new primary conversions or private primary IDs.
struct RawWeaponRecord_460B {
    float    caliber_mm;        // +0x00: caliber (mm)
    uint32_t burst_size_code;   // +0x04: burst mode
    uint8_t  pad_optics[0x2C];  // +0x08 ~ +0x33
    uint32_t ammo_entries[72];  // +0x34: 24 groups of 12B (ammo_id 4B, count 4B, flag 4B)
    float    reload_time_sec;   // +0x154
    float    cyclic_rate_rpm;   // +0x158
    uint8_t  weapon_class_type; // +0x15C: 1=rifle, 2=machine gun, 3=sniper, 4=launcher
    uint8_t  pad_end[0x6F];     // through 0x1CC (460 bytes)
};

#pragma pack(pop)

static_assert(sizeof(RawWeaponRecord_460B) == WEAPON_RECORD_STRIDE,
              "RawWeaponRecord_460B geometry mismatch: must be exactly 460 bytes (0x1CC)");

struct ShadowWeapon {
    uint32_t weapon_id;         // >= 1000
    uint32_t weapon_type;       // 0=heavy/launcher, 1=small arm, 2=vehicle mount
    std::string name;           // e.g. "AK-74M", "125mm 2A46M-5"
    std::string caliber_name;   // e.g. "5.45 mm", "125 mm"
    uint32_t default_ammo_id;   // e.g. 592
    float caliber;              // e.g. 5.45f, 125.0f
    uint32_t mount_category;    // 1=main gun, 2=coax, 3=rws
    RowHandle handle{};
    const RawWeaponRecord_460B* Payload() const;
};

// Infantry/squad weapon structure (HK-WPN-15)
// A ShadowWeapon row is a converted primary definition; no hardcoded demo set
// is registered. The infantry weapon path consumes the native D38/D40 tables
// and the personnel private unions instead.

#pragma pack(push, 1)
// Native 384-byte (0x180) binary geometry structure for a formation record
struct SubUnitSlotRaw {
    uint32_t count;     // +0x00
    uint32_t type_tag;  // +0x04 (2=formation, 4=vehicle, 5=infantry squad, 6=HQ, etc.)
    uint32_t fid;       // +0x08 (child slot id / target_slot)
    uint32_t param1;    // +0x0C
    uint32_t param2;    // +0x10
};

// Native 384-byte (0x180) binary geometry structure for a formation record
struct FormationRecordRaw {
    // Native geometry (CM Shock Force 2.exe, record base 0x00C15B30, 629 rows,
    // stride 0x180, table end 0x00C50AB0).  Five independent consumers agree:
    //   FUN_00724850 case 2  : add esi,0xC15B54 / cmp [esi],0 / mov edx,[esi+8]
    //                          mov ecx,[esi+4] / push [esi+0xC]  -> row at +0x24
    //   FUN_00582DA0         : &DAT_00C15B5C (= base+0x2C) + row*0x60 dwords,
    //                          piVar6[-2] count, [-1] type, *piVar6 target
    //   FUN_00727FC0         : row+0x2C target, row+0x28 type == 2
    //   FUN_005826E0         : slot walk piVar8[-1] count, *piVar8 type,
    //                          piVar8[1] target, stride 5; validity byte +0x1C
    //   FUN_005CA2C0 case 2  : ESI = row+0x28, presence [ESI-4], id [ESI+4]
    // So the 17-slot area starts at +0x24 (0x24 + 17*0x14 = 0x178) and the two
    // dwords +0x178/+0x17C are a trailing pair read by FUN_00580670 and
    // FUN_007238C0, not a slot.
    struct Fields {
        // Offsets are proven against a POPULATED native row in the shipped image,
        // not against a zero-filled slot: 0x00C15CB0 (= row 1 of the 0x180-stride
        // table at 0x00C15B30) reads
        //   +0x00 1        +0x04 1        +0x08 8        +0x0C 0x919
        //   +0x10 0x1E1    +0x14 0        +0x18 0        +0x1C 1
        //   +0x20 0x64     +0x24 {count=1,type=6,target=1,0,0}
        // Row 0 (0x00C15B30) is the all-zero empty row. The per-row identity is
        // the 16-bit token at +0x04 (0x005C9BFE MOVZX EAX,word [EAX+0xC15B34]
        // with EAX = row*0x180, and 0x00727AD3 MOV EBP,[EAX+0xC15B34]); +0x00 is
        // a second per-row id.
        uint32_t reserved_0x00;     // +0x00 per-row id (row 100/400/628 read 100/400/628)
        uint16_t persistent_token;  // +0x04 persisted 16-bit token (save + identity sites)
        uint16_t token_pad;         // +0x06
        uint32_t echelon;           // +0x08: FUN_005826E0's child==parent-1 ladder,
                                    //        0x0057D80D CMP [ECX+0xC15B38],8,
                                    //        0x007268E2 CMP [EAX+0xC15B38],0
        uint32_t name_prefix_idx;   // +0x0C Name-dictionary ordinal. FUN_0072DE70 is
                                    //        entered with ECX=&row+0x0C; style 1 reads
                                    //        *ECX, i.e. this dword (prefix word, e.g.
                                    //        "Motor Rifle").
        uint32_t name_suffix_idx;   // +0x10 Name-dictionary ordinal. FUN_0072DE70
                                    //        reads param_1[1] (= row+0x10) for styles
                                    //        2/3/4/5/6 (unit-type word, e.g.
                                    //        "Battalion"); HK-16a's original site
                                    //        tests it != 0 at 0x005202DA.
        uint32_t reserved_0x14;     // +0x14 service/availability word; the current
                                    //        export does not decode it (no date is
                                    //        invented here).
        uint32_t reserved_0x18;     // +0x18 service/availability word; undecoded.
        uint8_t  valid;             // +0x1C the byte HK-16a's original site tests
                                    //        (0x005202E3 CMP byte [row+0xC15B4C],0).
                                    //        Real rows read 1; this is one byte of
                                    //        the +0x14..+0x20 service/availability
                                    //        group, not a dedicated boolean.
        uint8_t  valid_pad[3];      // +0x1D..+0x1F
        uint32_t native_ratio;      // +0x20 raw ratio DWORD. FUN_00725140 reads it
                                    //        (0x0072528C / 0x007252B1), multiplies the
                                    //        caller's result by it and divides by 100,
                                    //        clamping a positive result to >= 1. Not a
                                    //        date: the value is carried verbatim.
        SubUnitSlotRaw sub_units[17]; // +0x24..+0x177, native 17-row child area
        uint32_t trailing_0x178;    // +0x178 trailing pair dword 0 (FUN_00580670 / FUN_007238C0)
        uint32_t trailing_0x17C;    // +0x17C trailing pair dword 1
    };

    union {
        uint32_t words[96]; // 96 * 4 = 384 bytes
        Fields fields;
    };
};
#pragma pack(pop)

static_assert(sizeof(SubUnitSlotRaw) == 0x14,
              "Native formation child row must be five DWORDs (0x14 bytes)");
static_assert(offsetof(FormationRecordRaw, fields) == 0,
              "FormationRecordRaw fields must begin at record offset zero");
static_assert(offsetof(FormationRecordRaw::Fields, persistent_token) == 0x04,
              "Persisted 16-bit token is at +0x04 (0x005C9BFE / 0x00727AD3)");
static_assert(offsetof(FormationRecordRaw::Fields, echelon) == 0x08,
              "Echelon is at +0x08 (FUN_005826E0 ladder, 0x0057D80D, 0x007268E2)");
static_assert(offsetof(FormationRecordRaw::Fields, name_prefix_idx) == 0x0C,
              "Name prefix ordinal is at +0x0C (FUN_0072DE70 style 1 reads row+0x0C)");
static_assert(offsetof(FormationRecordRaw::Fields, name_suffix_idx) == 0x10,
              "Name suffix ordinal is at +0x10 (FUN_0072DE70 styles 2/3/4/5/6, "
              "0x005202DA tests it != 0)");
static_assert(offsetof(FormationRecordRaw::Fields, valid) == 0x1C,
              "Native validity byte is at +0x1C (FUN_005826E0 / 0x0057D7E0)");
static_assert(offsetof(FormationRecordRaw::Fields, native_ratio) == 0x20,
              "The ratio dword is at +0x20 (FUN_00725140, 0x0072528C / 0x007252B1)");
static_assert(offsetof(FormationRecordRaw::Fields, sub_units) == 0x24,
              "Native formation child rows must begin at offset 0x24");
static_assert(offsetof(FormationRecordRaw::Fields, trailing_0x178) == 0x178,
              "The native trailing pair starts at +0x178");
static_assert(sizeof(FormationRecordRaw::Fields) -
                  offsetof(FormationRecordRaw::Fields, sub_units) == 17 * 0x14 + 8,
              "Native formation child area must contain exactly 17 rows plus the "
              "trailing pair");
static_assert(sizeof(FormationRecordRaw) == FORMATION_RECORD_STRIDE,
              "FormationRecordRaw geometry mismatch: must be exactly 384 bytes (0x180)");

// Subunit slot definitions (up to 17 entries)
struct SubUnitSlot {
    uint32_t slot_index;
    uint32_t count;
    uint32_t type_tag;     // 2=formation, 4=vehicle, 5=infantry squad, 6=HQ, etc.
    uint32_t target_slot;  // fid / virtual_slot_index (formerly target_token)
    uint32_t param1;
    uint32_t param2;
    bool has_source_target_id = false;
    uint32_t source_target_id = 0;
    bool has_source_param1 = false;
    uint32_t source_param1 = 0;
    // Assigned merged crew-template row this slot's declared source crew
    // template resolved to (the same value param1 now carries). The leaf
    // builder must NOT store it verbatim in node+0x18 before the native option
    // selector runs: CMSF2 FUN_00723FD0 rewrites node+0x18 when it is above
    // 0x2EC (CMP EAX,0x2ED at 0x00724561/0x0072456F), redirects 0x2EE..0x2F3
    // through the 0x00AD5B50 table, and clears the field when that lookup
    // fails, so an appended row (>= 749) is only valid immediately before the
    // actual crew consumer reads it. Use SelectorSafeCrewTemplateIndex for the
    // build-time write and RegisterCrewTemplateLowering for the late step.
    bool has_resolved_crew_template_row = false;
    uint32_t resolved_crew_template_row = 0;
    bool has_shadow_vehicle_request = false;
    bool requests_shadow_vehicle = false;
    std::vector<uint32_t> weapons; // bound CMBS weapon ID list (e.g. 1001, 1002, 1004)
};

// Vehicle source identity is intentionally unresolved until a stable TOENode identity
// survives native creation, cloning, reordering and save/load. In particular, +0x28
// is native persisted state and is not used as an AIO row key.
struct ShadowVehicleSourceContext {
    std::string source_title;
    std::string pack_scope;
    std::string logical_pack_id;
    uint32_t source_vehicle_id = 0;
    uint32_t host_vehicle_id = 0;
    uint32_t source_param1 = 0;
    uint32_t formation_virtual_slot = 0;
    uint32_t source_nation = 0;
    bool has_source_nation = false;
    bool has_source_param1 = false;
    bool has_source_vehicle_id = false;
    bool requests_shadow_vehicle = false;
};

enum class ShadowPersonnelSourceDomain : uint32_t {
    Squad = 5,
    Team = 6
};

// Source identity for a type-5 squad or type-6 team leaf. source_target_id is
// title-local in source_domain; it is not a SoldierTemplate ID or host slot.
struct ShadowPersonnelSourceContext {
    std::string source_title;
    ShadowPersonnelSourceDomain source_domain = ShadowPersonnelSourceDomain::Squad;
    uint32_t source_target_id = 0;
    uint32_t host_target_slot = 0;
    uint32_t formation_virtual_slot = 0;
    uint32_t source_slot_index = 0;
    uint32_t source_param1 = 0;
    bool has_source_target_id = false;
    bool has_source_param1 = false;
};

// Private shadow vehicle record (avoids globally polluting the native CMSF2 vehicle table at 0x00C63610)
struct ShadowVehicleRecord {
    uint32_t vehicle_id = 0;
    uint32_t virtual_slot_index = 0;
    uint32_t host_template_vehicle_id = 0;
    std::string source_title;
    std::string pack_scope;
    std::string logical_pack_id;
    uint32_t source_vehicle_id = 0;
    bool has_source_vehicle_id = false;
    // Provenance of this row, never an inferred property of its bytes.
    // true  = loaded as an explicitly verified host-conversion profile
    //         (RegisterShadowVehicleProfile, requires manifest verified tier);
    // false = loaded as a host-layout runtime candidate
    //         (RegisterVehicleRuntimeRow, manifest host_layout_candidates tier).
    // Consumers that require verification must test this flag; the row's mere
    // presence in a registry is not a verification result.
    bool verified_profile = false;
    std::string display_name;            // actual vehicle display name (e.g. "T-72B3", "BMP-2M (Berezhok)", "T-90A")
    uint32_t main_wpn = 0;
    uint32_t coax_wpn = 0;
    uint32_t third_wpn = 0;
    uint32_t main_mount = 0;
    uint32_t coax_mount = 0;
    uint32_t third_mount = 0;
    uint32_t persistent_token = 0;
    uint32_t pack_ordinal = 0;
    RowHandle handle{};
};

struct ShadowVehicleKey {
    std::string source_title;
    uint32_t source_vehicle_id = 0;

    bool operator==(const ShadowVehicleKey& other) const {
        return source_title == other.source_title &&
               source_vehicle_id == other.source_vehicle_id;
    }
};

struct ShadowVehicleKeyHash {
    size_t operator()(const ShadowVehicleKey& key) const {
        const size_t title_hash = std::hash<std::string>{}(key.source_title);
        return title_hash ^ (static_cast<size_t>(key.source_vehicle_id) +
                             0x9e3779b9u + (title_hash << 6) + (title_hash >> 2));
    }
};

// One converted vehicle's loop-FX routing, declared by the pack's
// data/vehicle_fx_union_rows.json: the private row each of its two index dwords
// must name after the loader installs the merged record array.
struct VehicleFxBinding {
    ShadowVehicleKey key;
    std::string pack_scope;
    std::array<uint32_t, 2> private_index{};  // +0x174 idle, +0x178 move
};

// Roster availability record, the host (month, year, tier) triple consumed by
// FUN_006335F0. Source roster entries carry up to 11 of them; the host reads at
// most 2. Kept on the formation so the TOE node can resolve +0x114 without a
// second pack read.
struct AvailabilityRecord {
    uint32_t month;
    uint32_t year;
    uint32_t tier;
};
static_assert(sizeof(AvailabilityRecord) == 0x0C,
              "availability records are 0xC apart in host memory");
// State of one listing's own availability array. The pack document expresses
// three different things and they must never be folded together:
//   Absent  — `rarity_records` was null (the producer marks the listing's blocks
//             as disagreeing, so no single array is known);
//   Records — an array with at least one record, kept in source order;
//   Empty   — an explicitly empty array, which the source scan answers as 7.
//             The document cannot distinguish "record area present but empty"
//             from "first record year 0" (the reader breaks before appending),
//             and both answer 7, so the two are not separated here.
enum class ListingAvailabilityState : uint8_t { Absent = 0, Records = 1, Empty = 2 };
// Source roster tables carry at most 11 availability records per formation.
constexpr size_t kMaxFormationRarityRecords = 11;

// Shadow formation descriptor
struct ShadowFormation {
    uint16_t source_token;
    uint16_t host_token;
    uint32_t virtual_slot_index;
    uint32_t echelon;
    uint32_t nation = 0;
    uint32_t branch = 0;
    uint32_t category = 0;
    std::string source_title;
    // Identity of the installed pack that registered this formation
    // (manifest.pack_scope = the resolved pack directory). `source_title` is a
    // resource owner shared by every conversion of one title, so the editor
    // joins a formation row to its purchase listing on
    // (pack_scope, source_token), never on the title.
    std::string pack_scope;
    // Declared purchase carrier identity. `aio_category_id` is mutually
    // exclusive with `category` in formations.json (the loader refuses a row
    // that declares both). Non-zero means the editor resolves this formation
    // through (pack_scope, aio_category_id, source_side) and never through
    // `category`; 0 keeps the host-row `category` path.
    uint32_t aio_category_id = 0;
    // Source side (0=US, 1=Russia, 2=Ukraine; same domain as `nation`). Kept
    // beside the category id so the resolution can verify the listing it lands
    // in belongs to the same side instead of trusting the id alone.
    uint32_t source_side = 0;
    std::string debug_name;
    std::vector<std::string> capabilities;
    std::vector<SubUnitSlot> sub_units;
    uint32_t pack_ordinal = 0;
    RowHandle handle{};
    FormationRecordRaw* Payload() const;
    // Host Name-dictionary ordinal projected into canonical row body +0x0C/+0x10 — the actual fields
    // read by native name consumer FUN_0072DE70. 0 = this source entry did not declare one (do not fabricate entry 0).
    uint32_t name_prefix_host_index = 0;
    uint32_t name_suffix_host_index = 0;
    // Native ratio DWORD from source row +0x20, projected into canonical row body +0x20. Not a date/availability value.
    uint32_t native_ratio = 0;
    // Roster availability records (from roster {month, year, tier}, up to 11 retained);
    // purchase node +0x114 is semantically resolved from them by FUN_006335F0; empty by default = native "unrestricted" (7).
    std::vector<AvailabilityRecord> rarity_records;
};
// ----------------------------------------------------------------------------
// tag3 equipment-option pool (0x00AE0770, stride 0xD0): shadow row
// Layout is byte-for-byte identical to host HostTemplateRecord: 0x10 header + 8×0x18 candidates + 0x10 tail.
// slot_index(+0x00)/token(+0x04) are host purchase-group carriers passed to native readers: native code reads
// this row (or its candidate-array base) as 0x00AE0770 + slot*0xD0, so both fields
// must lie in the native 1..119 group domain. The pool record identity is the
// ShadowTable registry key (SHADOW_POOL_SLOT_BASE + source slot), not this header field.
// child_token's domain is determined by child_type and resolved by the loader while
// assembling the merged tables (ADR 0005):
//   type-4 candidate -> union_row = 180 + i (vehicle merged-table row, may be >= 180);
//   type-5 candidate -> 125 + i (squad merged-table row, assigned by PreparePersonnelSquadUnionRows);
//   type-6 candidate -> 749 + i (crew-template/team merged-table row, assigned by PrepareCrewTemplateUnionRows);
//   type-3 candidate -> target pool's host runtime slot (shadow pool 9000+source slot, HOST_EQ host slot);
//   0   = unused candidate slot.
// Candidates without a bound source identity are not registered and do not fall back to the host template.
// The native purchase selector (FUN_00723FD0) treats candidate child_token as a *host purchase-group index*,
// so only its read uses ShadowTable's host view (same 0xD0 row, with type-3 candidate tokens
// rewritten as host group carriers); availability recursion (FUN_005CA2C0 case 3) and TOE descent
// (FUN_005826E0, using the candidate token as the next 0xD0 slot) read the runtime token in this structure.
// ----------------------------------------------------------------------------
// (FUN_005826E0, using the candidate token as the next 0xD0 slot) read the runtime token in this structure.
// ----------------------------------------------------------------------------
#pragma pack(push, 1)
struct ShadowPoolCandidate {
    int32_t child_type;   // +0x00, same as host (4=vehicle, 5=squad, 6=crew-template/team; nested type3 is already expanded)
    int32_t child_token;  // +0x04, corresponding merged-table row (domain depends on child_type; not declared by pack before assembly)
    int32_t str_id;       // +0x08
    int32_t tier;         // +0x0C {0,2,4}
    int32_t param1;       // +0x10
    int32_t param2;       // +0x14
};

struct ShadowPool {
    int32_t slot_index;                     // +0x00 (CMBS pool slot number)
    int32_t token;                          // +0x04
    int32_t name_id;                        // +0x08
    int32_t flags;                          // +0x0C
    ShadowPoolCandidate candidates[8];        // +0x10 8×0x18
};
#pragma pack(pop)

// Pack-local source identity of a type-5/type-6 pool candidate. The pack does
// not ship the union row: the loader resolves (child_type, source_target_id)
// through the squad or crew-template union after every pack is registered, so a
// producer-local host_target_slot from one pack can never name another pack's
// row. child_type 0 marks an unused registration slot.
struct ShadowPoolPersonnelSource {
    uint32_t child_type = 0;        // 5 = squad table, 6 = crew-template table
    uint32_t source_target_id = 0;  // pack-local source squad/team identity
};

// Pack-local source identity of a type-2 pool candidate. The pack names the
// source formation by its persistent source token; the loader resolves it to
// the virtual_slot_index of the shadow formation this same load registered.
// A producer-local slot number is never serialized: the shadow formation's
// virtual slot depends on the whole loaded set.
struct ShadowPoolFormationSource {
    uint32_t child_type = 0;              // 2
    uint32_t candidate_slot = 0;          // captured direct-candidate index
    uint32_t source_formation_id = 0;     // provenance only
    uint32_t source_formation_token = 0;  // persistent source token to resolve
};

// Pack-local source identity of a type-9 pool candidate (off-map support).
struct ShadowPoolSupportSource {
    uint32_t child_type = 0;       // 9
    uint32_t candidate_slot = 0;   // captured direct-candidate index
    uint32_t source_support_id = 0;  // resolves through the selector union rows
};

static_assert(sizeof(ShadowPoolCandidate) == 0x18,
              "ShadowPoolCandidate must match the native 0x18 candidate stride");
static_assert(sizeof(ShadowPool) == 0xD0,
              "ShadowPool must match the native 0xD0 pool record stride");

class ShadowTable {
public:
    static ShadowTable& Instance() {
        // Process-lifetime singleton, deliberately never destroyed.  The table
        // keeps heap payloads (shadow formations/weapons and the 108-byte Ammo
        // pool) plus views of the mapped host image; a destructor that runs from
        // CRT/atexit teardown invalidly frees them in an offline harness that
        // manually maps and rebases the host image (measured: 0xC0000005 in
        // ntdll after main returns, even with no pack registered).  Callers that
        // need the state gone use Cleanup() explicitly; nothing requires the
        // destructor to run.
        static ShadowTable* instance = new ShadowTable();
        return *instance;
    }

    void Init(uintptr_t host_base);
    void Cleanup();
    void RegisterLoadedPackIdentity(const std::string& pack_scope,
                                  const std::string& logical_pack_id,
                                  const std::string& source_title);

    // Private body-name rows are registered per pack and become part of a
    // single deterministic table only after every pack is known. The preparer
    // seeds the 18 reader-observed native rows and appends the private rows
    // sorted by (source_title, source_index); a second pack that reused the
    // same local index receives the next global index instead of overwriting
    // the first order. Payload rows are [union index DWORD][64 payload bytes];
    // the exposed payload base is four bytes into row zero.
    bool AddPersonnelBodyNamePrivateRow(const std::string& source_title,
                                        uint32_t source_index,
                                        const std::string& target_stem,
                                        const uint8_t* payload, size_t payload_size,
                                        uint32_t pack_ordinal);
    bool PreparePersonnelBodyNameUnionRows();
    bool ResolvePersonnelBodyNameUnionRow(const std::string& source_title,
                                          uint32_t source_index,
                                          uint32_t& union_row) const;
    const uint8_t* GetBodyNamePayloadBase() const;
    size_t GetBodyNameEntryCount() const;

    // Same model for the [row index DWORD][0x38-byte payload] static
    // descriptor table: 137 native rows plus private rows appended in
    // (source_title, source_index) order. The +4 source prefix index is kept
    // byte-for-byte; only the key uniqueness and index domain are enforced.
    bool AddPersonnelStaticDescriptorPrivateRow(const std::string& source_title,
                                                uint32_t source_index,
                                                uint32_t persistent_key,
                                                const uint8_t* payload, size_t payload_size,
                                                uint32_t source_key, uint32_t pack_ordinal);
    bool PreparePersonnelStaticDescriptorUnionRows();
    bool ResolvePersonnelStaticDescriptorUnionRow(const std::string& source_title,
                                                  uint32_t source_index,
                                                  uint32_t& union_row) const;
    const uint8_t* GetStaticDescriptorPayloadBase() const;
    size_t GetStaticDescriptorEntryCount() const;

    // Register an imported cross-title shadow formation
    bool RegisterFormation(const ShadowFormation& formation);
    bool RegisterFormationInPack(const std::string& logical_pack_id,
                                 const ShadowFormation& formation,
                                 bool has_declared_nation);
    bool PrepareCanonicalFormations();

    // Queries by various dimensions (safe with no pending work; misses use a safe fallback)
    const ShadowFormation* FindByToken(uint16_t host_token) const;
    const ShadowFormation* FindByVirtualSlot(uint32_t virtual_slot) const;

    // Get the final host-row pointer; unknown identity uses the null slot, while a registered but not-yet-materialized row returns nullptr.
    const FormationRecordRaw* GetRawByToken(uint16_t host_token) const;
    const FormationRecordRaw* GetRawByVirtualSlot(uint32_t virtual_slot) const;

    // Unified slot-to-record resolver: slot>628 uses the shadow table; slot<=628 computes the host native-table address directly
    // (the formation table is in the host .data section: host_base + RVA_NATIVE_SLOT0 + slot*0x180)
    const FormationRecordRaw* GetRawByAnySlot(uint32_t slot) const;

    // Explicit GetRawByAnySlot variant: whether `slot` is a real index (on a miss, use
    // null slot 0 so the consumer can continue as an "empty formation") or an unchecked
    // number (neither a registered shadow row nor a host row in `1..628`). The latter
    // must not masquerade as an empty-formation row. A hit is still returned by index,
    // preserving the caller's zero-copy single lookup; on false, *out_record is a safely readable null slot.
    bool GetRawByAnySlotResolved(uint32_t slot, const FormationRecordRaw*& out_record) const;
    // HK-01-specific reverse lookup conversion: return the virtual slot on a hit, fallback on a miss (default 1)
    uint32_t ResolveTokenToSlot(uint16_t host_token, uint32_t fallback_slot = 1) const;
    // Check whether the given slot is a shadow-table pseudo-slot (>= 632)
    bool IsVirtualSlot(uint32_t slot) const {
        return slot >= NATIVE_STACK_GUARD_LIMIT;
    }
    // Get the real address of native formation record row 0 in the current process (0x00C15B30, the all-zero null row).
    // This is the base for the native consumer instruction `row*0x180 + 0x00C15B30`; callers use it directly as
    // FormationRecordRaw*, with no additional offset adjustment.
    // 0 when no host image base has been installed: without it this value would
    // be a small non-null pointer into unmapped memory, which every caller's
    // "non-zero means readable" test would accept. Callers already treat 0 as
    // "no native row"; the mapped-host result is unchanged.
    uintptr_t GetNativeSlot0Address() const {
        if (m_host_base == 0) return 0;
        return m_host_base + RVA_NATIVE_SLOT0;
    }
    // G4 cross-title weapon and ammunition management interface
    // ------------------------------------------------------------------------
    // ShadowWeapon rows have no verified production producer yet. The lookup
    // remains for the WPN hooks, which fall back to the native value when no
    // converted row exists; there is no hardcoded default set. Registration is
    // explicit: nothing synthesizes a default weapon set, and the raw record is
    // the row the pack shipped, not a reinterpretation of a native table.
    bool RegisterWeapon(const ShadowWeapon& weapon);
    const ShadowWeapon* FindWeaponById(uint32_t weapon_id) const;
    // True only when a production caller actually registered a converted weapon
    // row. Nothing in the middleware calls RegisterWeapon today, so the map is
    // empty and every WPN text hook would read the native weapon object's +0x5C
    // cell for a lookup that can only miss. Install sites read this instead of
    // installing those handlers unconditionally.
    bool HasRegisteredWeaponOverrides() const { return !m_weapon_map.empty(); }
    const RawWeaponRecord_460B* GetRawWeaponById(uint32_t weapon_id) const;

    // Prepare the single canonical primary table after all packs are materialized.
    // The returned payload base
    // points four bytes into row zero, so payload_base - 4 is the full table.
    // Register identity from one borrowed disk row; final bytes live only in Canonical.
    bool RegisterPrimaryRow(const std::string& pack_scope,
                            const std::string& source_title, uint32_t pack_ordinal,
                            uint32_t host_persistent_key,
                            const uint8_t* bytes, size_t byte_count);
    // Called once after all canonical rows and the native prefix are materialized.
    bool PreparePrimaryRows();
    const uint8_t* GetPrimaryPayloadBase() const;
    size_t GetPrimaryRowCount() const;
    // Validate the appended primary rows' model-view fields (+0x178/+0x17C)
    // against the prepared shared view union. Named after they are loaded and
    // after PreparePersonnelNameViewUnionRows: a private index that is not one
    // of the appended rows fails the load; native rows 0..327 are untouched.
    bool PreparePrimaryRowNameViews();
    bool FindPrimaryOrdinalByPersistentKey(uint32_t host_persistent_key,
                                           uint32_t& ordinal) const;
    bool GetPrimaryPersistentKeyByOrdinal(uint32_t ordinal,
                                          uint32_t& host_persistent_key) const;
    // Maps a pack-local primary identity to the ordinal the prepared primary
    // table assigned. local_value is either the producer's declared row
    // ordinal (the shipped row's +0x00) or its reference tag
    // 0x8000 + (declared - 118); a value in the documented tag band is decoded
    // as a tag only and is never re-read as a declared ordinal, so class-1
    // station payloads, D38/D40 selectors and appearance condition ordinals
    // share one resolver without one domain being guessed into the other.
    //
    // pack_scope selects the pack whose declared ordinals were captured before
    // the loader overwrote +0x00, so a declared ordinal that exists for this
    // pack is authoritative: when declared_key is nonzero it must equal that
    // row's persistent key, and a mismatch is refused instead of relocating the
    // reference onto another pack's row or silently accepting a physical tag.
    // When the value names no declared row of this pack, only declared_key can
    // identify the target; it must resolve to a native row or to a row this
    // pack owns, and a key naming another pack's private row is refused.
    //
    // Returns false when this pack never declared the identity, the tag/key
    // disagree, the key names another pack's row, or the key has no prepared
    // row.
    bool RelocatePrimaryIdentity(const std::string& pack_scope, uint32_t local_value,
                                 uint32_t declared_key, uint32_t& assigned_ordinal) const;
    // 0x8000 + (assigned_ordinal - 118); the exact class-1 reference-tag
    // encoding the prepared table's runtime resolver expects.
    static constexpr uint32_t PrimaryReferenceTag(uint32_t assigned_ordinal) {
        return STATION_DESCRIPTOR_PRIMARY_REFERENCE_BASE +
               (assigned_ordinal - READER_OBSERVED_NATIVE_PRIMARY_ROWS);
    }
    // Decodes the reference tag back to the *assigned* ordinal it encodes.
    // Only the documented carrier shape is accepted: 0x8000..0xFFFF as a
    // zero-extended 16-bit value or with the two high bytes set to 0xFFFF.
    // The result is the physical row the runtime resolver publishes, so it is
    // never equal to a pack-local declared ordinal in general — callers must
    // verify it with PrimaryOrdinalBelongsToPack, not re-run the declared
    // ordinal resolver on it.
    static bool DecodePrimaryReferenceTag(uint32_t value, uint32_t& assigned_ordinal);
    // True when assigned_ordinal is one of the physical primary rows this pack
    // received. Rows are assigned in load order, so a pack loaded after another
    // pack's rows lands at a shifted ordinal; the persisted owner map is the
    // only exact reverse identity. Never infers ownership from the ordinal
    // arithmetic alone.
    bool PrimaryOrdinalBelongsToPack(const std::string& pack_scope,
                                     uint32_t assigned_ordinal) const;

    // HK-WPN-15 infantry/squad weapon management interface
    // Formation child weapon lists registered from the pack's sub_units
    // `weapons` arrays. Two keys, because the WPN hooks see both the record's
    // (type_tag, target_slot) child identity and the owning formation's
    // (host_token, slot_index); neither list is inferred from the other.
    // Lookups return nullptr when this load declared nothing for the key.
    void RegisterUnitWeapons(uint32_t type_tag, uint32_t target_slot,
                             const std::vector<uint32_t>& weapon_ids);
    const std::vector<uint32_t>* FindUnitWeapons(uint32_t type_tag,
                                                 uint32_t target_slot) const;
    void RegisterSlotWeapons(uint16_t host_token, uint32_t slot_index,
                             const std::vector<uint32_t>& weapon_ids);
    const std::vector<uint32_t>* FindSlotWeapons(uint16_t host_token,
                                                 uint32_t slot_index) const;

    uint8_t* GetShadowAmmoTableBase() const;
    // Highest registered shadow Ammo row index + 1, or 0 when none. The rebase
    // entry count is SHADOW_AMMO_BASE + this span, so every registered ID has a
    // row in the contiguous table and no fixture-specific count is assumed.
    uint32_t GetShadowAmmoRegisteredSpan() const;

    // Returns the pool row for a registered shadow Ammo ID, or nullptr when the
    // ID is outside [SHADOW_AMMO_BASE, SHADOW_AMMO_END_ID) or has no registered
    // row. The row index is exactly ammo_id - SHADOW_AMMO_BASE; this never
    // returns native storage or a zero-substituted row for an unregistered ID.
    uint8_t* GetShadowAmmoRecordById(uint32_t ammo_id) const;

    // Registration keeps host identity only. Canonical materializes row bytes.
    bool RegisterNativeAmmoRow(uint32_t host_ammo_id, uint32_t host_persistent_key);
    bool PrepareCanonicalAmmoRows();
    // Returns the sole final canonical row, never a private staging allocation.
    const AmmoNativeRecord_108B* FindNativeAmmoRowById(uint32_t host_ammo_id) const;
    bool GetNativeAmmoPersistentKeyById(uint32_t host_ammo_id,
                                        uint32_t& host_persistent_key) const;
    bool RegisterSourceAmmoIdentity(const std::string& source_title,
                                    uint32_t source_ammo_id,
                                    uint32_t host_ammo_id);
    bool ResolveHostAmmoIdBySourceId(const std::string& source_title,
                                     uint32_t source_ammo_id,
                                     uint32_t& host_ammo_id) const;
    bool HasAnyShadowAmmoWithClass38(uint32_t class38_value) const;
    bool VerifyTow2bWeaponCoverage(uintptr_t host_base,
                                   uint32_t parent_host_ammo_id,
                                   uint32_t child_host_ammo_id,
                                   std::string* out_error = nullptr) const;
    // ------------------------------------------------------------------
    // Private Ammo descriptor row (Ammo +0x14 -> native 0x4C descriptor record)
    // ------------------------------------------------------------------
    // Registers one complete 76-byte physical descriptor record exactly as the
    // pack shipped it. `name_index` is the prepared host Name index the record
    // must already carry at +0x44; a mismatch is rejected instead of rewriting
    // the row, so this side never invents a descriptor field. Union indices are
    // assigned only after every pack is registered, sorted by
    // (source_title, source_descriptor_id), from NATIVE_AMMO_DESCRIPTOR_ROW_COUNT.
    // Preparing storage installs and rebases nothing.
    bool AddAmmoDescriptorRow(const std::string& source_title,
                              uint32_t source_descriptor_id,
                              uint32_t name_index,
                              const uint8_t* row,
                              size_t row_size, uint32_t pack_ordinal);
    bool PrepareAmmoDescriptorUnionRows();
    const uint8_t* GetAmmoDescriptorUnionPayloadBase() const;
    size_t GetAmmoDescriptorUnionEntryCount() const { return m_ammo_descriptor_union_row_count; }
    bool ResolveAmmoDescriptorUnionRow(const std::string& source_title,
                                       uint32_t source_descriptor_id,
                                       uint32_t& union_row) const;
    // True only for an assigned converted row (NATIVE_AMMO_DESCRIPTOR_ROW_COUNT ..
    // entry_count-1). A native descriptor index is not a row of this payload.
    bool IsAmmoDescriptorUnionRow(uint32_t union_row) const {
        return m_ammo_descriptor_union_row_count > NATIVE_AMMO_DESCRIPTOR_ROW_COUNT &&
               union_row >= NATIVE_AMMO_DESCRIPTOR_ROW_COUNT &&
               union_row < m_ammo_descriptor_union_row_count;
    }
    uint32_t GetAmmoDescriptorNameIndex(uint32_t union_row) const;

    // Single write path for a private Ammo row's +0x14 descriptor index. It
    // updates the one contiguous pool row that InstallAmmoTableUnion copies, so
    // an offline getter and the native table cannot disagree. Callers must bind
    // before the Ammo union payload is installed.
    bool SetPrivateAmmoDescriptorIndex(uint32_t host_ammo_id, uint32_t descriptor_row);
    // host_ammo_id -> the descriptor row its +0x14 currently names. Present only
    // for rows bound through SetPrivateAmmoDescriptorIndex, so an offline check
    // can tell a shipped value from a runtime-allocated one.
    bool GetPrivateAmmoDescriptorBinding(uint32_t host_ammo_id,
                                        uint32_t& descriptor_row) const {
        auto it = m_ammo_descriptor_bindings.find(host_ammo_id);
        if (it == m_ammo_descriptor_bindings.end()) return false;
        descriptor_row = it->second;
        return true;
    }
    size_t GetPrivateAmmoDescriptorBindingCount() const { return m_ammo_descriptor_bindings.size(); }
    // Counts registered private Ammo rows whose +0x14 still holds the tagged
    // pack-local reference (0x40000000 | ordinal). Nonzero after binding means a
    // converted reference survived into the payload that InstallAmmoTableUnion
    // would copy, and a native reader would use it as a descriptor row index.
    size_t CountTaggedAmmoDescriptorReferences() const;
    // Bindings whose descriptor row is an appended private row. The merged
    // descriptor table is only worth installing when this is nonzero: the
    // native rows already serve every untagged reference.
    size_t GetAmmoDescriptorUnionBindingCount() const {
        size_t count = 0;
        for (const auto& entry : m_ammo_descriptor_bindings) {
            if (entry.second >= NATIVE_AMMO_DESCRIPTOR_ROW_COUNT) ++count;
        }
        return count;
    }
    // Converted mount categories come only from registered rows. No defaults
    // are installed; an unknown mount keeps the native fallback.
    void RegisterMount(uint32_t mount_id, uint32_t category);
    uint32_t GetMountCategory(uint32_t mount_id, uint32_t fallback = 1) const;

    // ------------------------------------------------------------------
    // Ammo model-view registry and counter-category registry
    // ------------------------------------------------------------------
    // Validates one disk consumer window; retains identity, never row bytes.
    bool AddAmmoModelViewRow(const std::string& source_title, uint32_t source_view_id,
                             uint32_t kind, const uint8_t* row, size_t row_size,
                             uint32_t pack_ordinal);
    // Resolves final canonical handles after all packages are materialized.
    bool PrepareAmmoModelViewUnionRows();
    const uint8_t* GetAmmoModelViewUnionPayloadBase() const;
    size_t GetAmmoModelViewUnionEntryCount() const { return m_ammo_model_view_union_row_count; }
    bool ResolveAmmoModelViewUnionRow(const std::string& source_title, uint32_t source_view_id,
                                      uint32_t& union_row) const;
    bool IsAmmoModelViewUnionRow(uint32_t union_row) const {
        return m_ammo_model_view_union_row_count > NATIVE_AMMO_MODEL_VIEW_ROW_COUNT &&
               union_row >= NATIVE_AMMO_MODEL_VIEW_ROW_COUNT &&
               union_row < m_ammo_model_view_union_row_count;
    }
    // Single write path for a private Ammo row's +0x54 model-view index. It
    // updates the one contiguous pool row InstallAmmoTableUnion copies, so an
    // offline getter and the native table cannot disagree.
    bool SetPrivateAmmoModelViewIndex(uint32_t host_ammo_id, uint32_t view_row);
    bool GetPrivateAmmoModelViewBinding(uint32_t host_ammo_id, uint32_t& view_row) const {
        auto it = m_ammo_model_view_bindings.find(host_ammo_id);
        if (it == m_ammo_model_view_bindings.end()) return false;
        view_row = it->second;
        return true;
    }
    size_t GetPrivateAmmoModelViewBindingCount() const {
        return m_ammo_model_view_bindings.size();
    }
    // Counts registered private Ammo rows whose +0x54 still holds the tagged
    // pack-local reference. Nonzero after binding means the Ammo payload would
    // reach a native reader as a 0x42xxxxxx row index.
    size_t CountTaggedAmmoModelViewReferences() const;

    // Ammo counter categories: the native 38-row table is never extended. A
    // converted category is a complete 0x24 icon row stored in this registry;
    // `AddAmmoCounterRow` validates its host Name/icon identity and keeps it
    // for PrepareAmmoCounterPrivateRows. The native 38-row table still loads:
    // an empty document is the expected pack shape.
    bool AddAmmoCounterRow(const std::string& source_title, uint32_t source_category,
                           uint32_t name_index, const uint8_t* row, size_t row_size,
                           uint32_t pack_ordinal);
    // Sorts the registered rows by (source_title, source_category), assigns
    // ordinals 0..N-1 and assembles the contiguous 0x24-stride payload the
    // runtime display pass walks. Refuses more than
    // PRIVATE_AMMO_COUNTER_PRIVATE_ROW_LIMIT rows instead of truncating.
    bool PrepareAmmoCounterPrivateRows();
    const uint8_t* GetAmmoCounterPrivatePayloadBase() const;
    uint32_t GetAmmoCounterPrivateRowCount() const { return m_ammo_counter_private_row_count; }
    bool ResolveAmmoCounterPrivateOrdinal(const std::string& source_title,
                                          uint32_t source_category,
                                          uint32_t& ordinal) const;
    const uint8_t* GetAmmoCounterPrivateRow(uint32_t ordinal) const {
        const uint8_t* base = GetAmmoCounterPrivatePayloadBase();
        return base && ordinal < m_ammo_counter_private_row_count
            ? base + static_cast<size_t>(ordinal) * AMMO_COUNTER_ROW_STRIDE : nullptr;
    }
    // Single write path for a private Ammo row's +0x58 reference. `reference`
    // is either a native category 0..37 or a tagged
    // PRIVATE_AMMO_COUNTER_REFERENCE_BASE|ordinal that resolves to a prepared
    // private row. Only the tagged form records a binding; the runtime uses it
    // to divert the aggregate write.
    bool SetPrivateAmmoCounterIndex(uint32_t host_ammo_id, uint32_t reference);
    bool GetPrivateAmmoCounterBinding(uint32_t host_ammo_id, uint32_t& ordinal) const {
        auto it = m_ammo_counter_bindings.find(host_ammo_id);
        if (it == m_ammo_counter_bindings.end()) return false;
        ordinal = it->second;
        return true;
    }
    size_t GetPrivateAmmoCounterBindingCount() const { return m_ammo_counter_bindings.size(); }
    // Counts registered private Ammo rows whose +0x58 still carries a tagged
    // reference that is not bound to a prepared private row.
    size_t CountUnboundAmmoCounterReferences() const;
    // Rewrites one converted smallarm row's +0x174 to the loader-assigned
    // private reference. The pack's producer ordinal is only an input; the
    // runtime's sorted ordinal is authoritative, so this updates both the
    // source row and the union payload the installer copies.
    bool SetPrivateSmallarmCounterReference(const std::string& source_title,
                                            uint32_t descriptor_ordinal,
                                            uint32_t reference);
    // Counts converted smallarm rows whose +0x174 tagged reference does not
    // resolve to a prepared private row. Zero after BindAmmoCounterRows.
    size_t CountUnboundSmallarmCounterReferences() const;


    bool ApplyHostWeaponOverrides();
    bool RegisterShadowVehicleProfile(const ShadowVehicleSourceContext& context,
                                      const ShadowVehicleRecord& record,
                                      const uint8_t* row, size_t row_size);
    const ShadowVehicleRecord* FindShadowVehicleProfile(
        const ShadowVehicleSourceContext& context) const;
    // Vehicle merged table (ADR 0005): contiguous table of 180 native rows plus appended converted rows
    // ------------------------------------------------------------------
    // Assigns a deterministic union row to every registered vehicle row
    // (sorted by (source_title, source_vehicle_id); union_row = 180 + i) and
    // assembles the contiguous converted-row payload. It then resolves every
    // tag-4 shadow leaf and every deliverable tag-3 pool candidate of the
    // loaded packs to its union row. An unresolvable leaf keeps the token the
    // pack declared; no source vehicle is ever routed to its host template.
    // Idempotent; returns false only on an inconsistent registry.
    bool PrepareVehicleUnionRows();
    // Writes every declared loop-FX binding into the prepared vehicle payload:
    // row +0x174/+0x178 receive the private FX row each vehicle must name.
    // Returns the number of dwords written, or 0 when a binding has no converted
    // row or a row lies outside the payload.
    size_t ApplyVehicleFxBindings();
    const uint8_t* GetVehicleUnionPayloadBase() const;
    // Vehicle loop sound table (loop-FX): native prefix rows plus appended converted rows
    // ------------------------------------------------------------------
    // Registers only source row counts and binding metadata. CanonicalTables
    // copies the real native prefix and materializes each private FX row once.
    bool RegisterVehicleFxTable(uint32_t private_row_count, uint32_t host_row_count,
                                uint32_t pack_ordinal,
                                const std::vector<VehicleFxBinding>& bindings);
    const uint8_t* GetVehicleFxPayloadBase() const;
    size_t GetVehicleFxEntryCount() const { return m_vehicle_fx_row_count; }
    size_t GetVehicleUnionEntryCount() const { return m_vehicle_union_row_count; }

    bool ResolveVehicleUnionRow(const std::string& source_title,
                                uint32_t source_vehicle_id,
                                uint32_t& union_row) const;
    bool ResolveVehicleUnionRowInPack(const std::string& pack_scope,
                                      uint32_t source_vehicle_id,
                                      uint32_t& union_row) const;

    // Crew-template merged table (ADR 0005, third table): 749 native rows plus appended converted rows
    // ------------------------------------------------------------------
    // Registers one source crew-template row exactly as the pack shipped it
    // (0x54 native-layout bytes, token kept verbatim at +0x00). The source
    // identity is what the union row is keyed on; merged_row_index and
    // self_id_0x50 are never read from the pack.
    bool AddCrewTemplateRowInPack(const std::string& pack_scope,
                                  const std::string& logical_pack_id,
                                  const std::string& source_title,
                                  uint32_t source_crew_template_id,
                                  uint32_t token, const uint8_t* row, size_t row_size,
                                  uint32_t pack_ordinal,
                                  bool has_source_nation = false,
                                  uint32_t source_nation = 0);
    // Sorts the registered rows by (source_title, source_crew_template_id),
    // assigns union_row = NATIVE_CREW_TEMPLATE_ROW_COUNT + i, writes
    // +0x50 = union_row + 1, rejects duplicate tokens (the save path writes the
    // token and the load scan maps it back to an index, so tokens must be
    // unique), and assembles the contiguous payload. It then resolves every
    // tag-4 leaf and every tag-3 pool slot whose declared source crew-template
    // id (source_param1) resolves into this union. There is no separate team
    // table: a tag-3 slot's param1 is the same source team-row/crew-view index
    // the tag-4 leaves use, so both resolve through this one map.
    //
    // The resolved row is written into the slot and the raw record child
    // (param1), but it is NOT a value the native option selector may see:
    // BuildLeafNode must write SelectorSafeCrewTemplateIndex(param1) into
    // node+0x18/+0x1C and register the row with RegisterCrewTemplateLowering,
    // and the late crew consumer must lower it back before the read. A declared
    // template that no loaded pack contributed fails the load: writing a source
    // id there would address an unrelated native crew.
    // Returns false on an inconsistent registry or an unresolvable leaf.
    bool PrepareCrewTemplateUnionRows();
    const uint8_t* GetCrewTemplateUnionPayloadBase() const;
    size_t GetCrewTemplateUnionEntryCount() const { return m_crew_template_union_row_count; }
    bool ResolveCrewTemplateUnionRow(const std::string& source_title,
                                     uint32_t source_crew_template_id,
                                     uint32_t& union_row) const;
    bool ResolveCrewTemplateUnionRowInPack(const std::string& pack_scope,
                                           uint32_t source_crew_template_id,
                                           uint32_t& union_row) const;
    // True only for an assigned converted row (NATIVE_CREW_TEMPLATE_ROW_COUNT ..
    // entry_count-1). Native rows are not reachable this way: the appended rows
    // are exactly the merged payload, and a source crew-template id is not a row.
    bool IsCrewTemplateUnionRow(uint32_t union_row) const {
        return union_row >= NATIVE_CREW_TEMPLATE_ROW_COUNT &&
               union_row < m_crew_template_union_row_count;
    }
    // Value that may be stored in node+0x18/+0x1C before the native option
    // selector runs. CMSF2 FUN_00723FD0 leaves 1..0x2EC untouched and rewrites
    // anything above it (0x2EE..0x2F3 through 0x00AD5B50, other high values may
    // be replaced from the candidate chain or cleared), so only a native row
    // survives that phase. A resolved merged row returns 0, which makes the
    // selector fall back to the pool's own candidate value; the late step
    // restores the merged row from the lowering registry.
    static uint32_t SelectorSafeCrewTemplateIndex(uint32_t crew_template_row) {
        return crew_template_row <= 0x2EC ? crew_template_row : 0;
    }
    // Late lowering registry, keyed by the exact TOENode that owns the row.
    // Clone propagation copies a direct entry without reading the new node;
    // tree teardown removes entries before native addresses can be recycled.
    // Lookup may walk child pointers, but never infers identity from node slots.
    bool RegisterCrewTemplateLowering(void* node, uint32_t source_id, uint32_t union_row);
    bool CopyCrewTemplateLowering(const void* source_node, void* destination_node);
    bool LookupCrewTemplateLowering(const void* node, uint32_t& union_row) const;
    // Exact key only, no child walk. LookupCrewTemplateLowering descends into
    // node+0x30 children, so its answer is "some node in this subtree owns a
    // row", not "this node owns a row". A caller that must attribute the row to
    // the exact node it was handed - the save serializer at FUN_00727A60
    // 0x00727D28, which writes the token the load scanner maps back to an index
    // for THIS node's +0x18 - cannot use the recursive form: a borrowed
    // descendant row would be persisted as this node's crew and the round trip
    // would move the crew to the wrong slot.
    bool LookupCrewTemplateLoweringExact(const void* node, uint32_t& union_row) const;
    void ForgetCrewTemplateLowering(void* node);
    size_t GetCrewTemplateLoweringCount() const { return m_crew_template_lowering.size(); }
    // Union rows are 180..180+N-1. This is an addressing-domain lookup, not a
    // virtual-slot lookup and not an identity claim.
    const ShadowVehicleRecord* FindVehicleByUnionRow(uint32_t union_row) const;
    // ------------------------------------------------------------------
    // Station-descriptor merged table (private rows: APS class 11, HeavyGun
    // class 1, class 14 scalar magnitude)
    // ------------------------------------------------------------------
    // One source descriptor as its true physical shape: a 4-byte source id plus
    // the 24 payload bytes of the id-first row. The payload is kept verbatim
    // because the native readers use unaligned dword reads inside it; no field
    // struct (and no natural-alignment padding) may be imposed on it.
    struct StationDescriptorSourceRow {
        static constexpr uint32_t kReferenceBase = STATION_DESCRIPTOR_REFERENCE_BASE;
        std::string source_title;
        std::string pack_scope;
        uint32_t source_descriptor_id = 0;
        uint32_t descriptor_ordinal = 0;
        uint32_t reference_value = 0;
        uint32_t primary_persistent_key = 0;
        uint32_t pack_ordinal = 0;
        RowHandle handle{};
        // Class-2 rows: payload +0x0E is the dense index into the smallarm
        // union this load prepares, and the binding names the source smallarm
        // row that index must carry. The declared entry count is the emitting
        // pack's own union size (31 native rows + its private rows), so a
        // stale document is rejected instead of naming another pack's row.
        bool has_class2_smallarm_binding = false;
        uint32_t class2_smallarm_source_id = 0;
        uint32_t class2_smallarm_target_row = 0;
        uint32_t class2_smallarm_union_entry_count = 0;
        // Class-5 rows: payload +0x0E is the pack-local
        // 0x4E000000|source_pool_index tag until the loader rewrites it to the
        // union pool row the class-5 pool union assigned. The binding names the
        // source pool row, the declared union row and the source Grenade id, so
        // the rewrite can only reach the pool row this pack converted.
        bool has_class5_pool_binding = false;
        uint32_t class5_source_pool_index = 0;
        uint32_t class5_union_pool_row = 0;
        uint32_t class5_source_grenade_id = 0;
        // Class-3 rows: payload +0x0E is the pack-local
        // 0x4D000000|source_profile_id reference until the loader rewrites it to
        // the mortar profile union row the standalone profile table assigned.
        // A payload below the native profile row count is a legal direct native
        // index and carries no binding. The declared profile id is kept so the
        // binder can prove the tag names the converted profile of this pack.
        bool has_mortar_profile_binding = false;
        uint32_t mortar_source_profile_id = 0;
    };
    // Unaligned payload readers; registration borrows one input row only.
    static uint32_t StationPayloadClass(const uint8_t* payload);
    static uint32_t StationPayloadParamIndex(const uint8_t* payload);
    bool AddStationDescriptorRow(const StationDescriptorSourceRow& row,
                                 const uint8_t* payload, size_t payload_bytes);
    // Declares which 4-byte fields of a private vehicle row hold the pack-local
    // station reference. Binding only touches these offsets; the tag value is
    // never searched for, because 0x41000000 is also a common float payload.
    bool AddStationDescriptorVehicleSite(const std::string& source_title,
                                         uint32_t source_vehicle_id,
                                         const std::vector<uint32_t>& host_offsets,
                                         const std::string& pack_scope = "");
    // Declares the vehicle-row slot fields whose station binding is a dword the
    // slot compares against its own station array (FUN_0075F710 reads slot+0x12
    // and slot+0x16 and compares them as a plain integer against the row's
    // station[j] descriptor id and subkey). The converted row may already carry
    // a native descriptor id here, so these offsets differ from the strict
    // vehicle sites: a value inside the pack-local band must resolve, any other
    // non-zero value is the converted native id and is left alone.
    bool AddStationDescriptorSlotSite(const std::string& source_title,
                                      uint32_t source_vehicle_id,
                                      const std::vector<uint32_t>& host_offsets,
                                      const std::string& pack_scope = "");
    // Validates the canonical native prefix and binds the final private rows.
    bool PrepareStationDescriptorUnionRows();
    // Loader binders mutate the same canonical row later published to native.
    uint8_t* GetMutableStationDescriptorPayload(size_t index);
    const uint8_t* GetStationDescriptorUnionPayloadBase() const;
    uintptr_t HostBase() const { return m_host_base; }
    size_t GetStationDescriptorUnionEntryCount() const { return m_station_descriptor_union_row_count; }
    bool ResolveStationDescriptorUnionRow(const std::string& source_title,
                                          uint32_t source_descriptor_id,
                                          uint32_t& union_row) const;
    // Rewrites every declared vehicle-row reference from the pack-local
    // 0x41000000|ordinal marker to the assigned union row. Must run after
    // PrepareStationDescriptorUnionRows and before the vehicle union payload is
    // installed. Returns false when a reference has no registered row.
    bool BindStationDescriptorReferences();
    size_t StationDescriptorBoundReferenceCount() const {
        return m_station_descriptor_bound_references;
    }
    // Per-field record of every rewrite BindStationDescriptorReferences made.
    // The offline harness observes the installed vehicle rows through this list
    // (source title + vehicle id + host offset + assigned union row); production
    // only logs the count.
    struct StationDescriptorBoundReference {
        std::string source_title;
        uint32_t source_vehicle_id = 0;
        uint32_t host_offset = 0;
        uint32_t union_row = 0;
    };
    const std::vector<StationDescriptorBoundReference>&
        StationDescriptorBoundReferences() const {
        return m_station_descriptor_bound_reference_rows;
    }
    // Registered private station rows in registration order. The harness reads
    // each row's class/payload through this accessor instead of re-parsing the
    // pack document.
    size_t GetStationDescriptorSourceRowCount() const {
        return m_station_descriptor_source_rows.size();
    }
    const StationDescriptorSourceRow* GetStationDescriptorSourceRow(size_t index) const {
        return index < m_station_descriptor_source_rows.size()
                   ? &m_station_descriptor_source_rows[index]
                   : nullptr;
    }

    // ------------------------------------------------------------------
    // Personnel private-row unions (D38/D40/crew definition/profile/appearance).
    // Registration only stores complete rows; blocked producer rows are the
    // caller's explicit responsibility and are never installed. Union rows are
    // assigned deterministically by (source_title, descriptor_ordinal) after
    // every pack is registered, so pack load order never changes an index.
    // ------------------------------------------------------------------
    // The artifact reserves a fixed private span per source title (19 rows for
    // the CMBS appearance document). Later packs are appended after the whole
    // reserved span, so a pack-local ordinal can never collide with another
    // pack's ordinal. The supported total is bounded by the signed 16-bit
    // selector key domain: private key 0x140 + offset <= 0x7FFF, i.e. at most
    // 0x7EC0 private rows across all installed packs (the installer widens the
    // native `CMP ECX,0x3B` imm8 to a 32-bit entry_count compare above 0x7F).
    // Required before PreparePersonnelPrivateUnionRows.
    bool AddPersonnelAppearancePrivateSpan(const std::string& source_title,
                                           uint32_t reserved_private_rows);
    bool AddPersonnelAppearancePrivateSpanInPack(const std::string& pack_scope,
                                                 const std::string& logical_pack_id,
                                                 const std::string& source_title,
                                                 uint32_t reserved_private_rows);
    bool AddPersonnelD38PrivateRow(const PersonnelD38PrivateRow& row);
    // Registers one published primary/secondary combination. combination_selector
    // is unique inside the pack; the D38 row's payload +0x00 carries
    // PERSONNEL_D38_COMBINATION_REFERENCE_BASE | combination_selector. The union
    // assembler relocates both logical rows to the physical primary-table
    // ordinals this loader assigned and republishes the selector as
    // BASE | global_index, so two packs never share a combination identity.
    bool AddPersonnelD38CombinationPair(const PersonnelD38CombinationPair& pair);
    size_t GetPersonnelD38CombinationPairCount() const {
        return m_personnel_d38_combination_pairs.size();
    }
    static bool IsPersonnelD38CombinationSelector(uint32_t selector) {
        return (selector & PERSONNEL_D38_COMBINATION_REFERENCE_MASK) ==
               PERSONNEL_D38_COMBINATION_REFERENCE_BASE;
    }
    // Installed combination selector (BASE | global index) -> the physical
    // primary and secondary primary-table rows. False when the selector is not
    // a combination token, the pack published no such pair, or the pair was
    // never relocated; a caller must refuse the construction in that case.
    bool ResolvePersonnelD38CombinationSelector(uint32_t selector,
                                                uint32_t& primary_assigned,
                                                uint32_t& secondary_assigned) const;
    bool AddPersonnelSmallarmPrivateRow(const PersonnelSmallarmPrivateRow& row);
    bool AddPersonnelSmallarmTagEntry(const PersonnelSmallarmTagEntry& entry);
    // Single shared model-stem/metadata view union. Every producer (launcher
    // tags, primary model names, ammo view stems) registers rows here; the
    // allocation is one patch list so no two installers write the same rows.
    // A row identical to an already allocated row shares its target index.
    bool AddPersonnelNameViewPrivateRow(const PersonnelNameViewPrivateRow& row);
    bool PreparePersonnelNameViewUnionRows();
    const uint8_t* GetPersonnelNameViewUnionPayloadBase() const;
    size_t GetPersonnelNameViewUnionEntryCount() const {
        return m_personnel_name_view_union_row_count;
    }
    size_t GetPersonnelNameViewPatchCount() const {
        return m_personnel_name_view_patches.size();
    }
    bool GetPersonnelNameViewPatch(size_t i, uint32_t& target_index,
                                   std::array<uint8_t, PERSONNEL_NAME_VIEW_LOGICAL_BYTES>& payload) const;
    // Reads a native (host image) or allocated private view row.
    bool GetPersonnelNameViewRow(uint32_t row_index,
                                 std::array<uint8_t, PERSONNEL_NAME_VIEW_LOGICAL_BYTES>& out) const;
    bool ResolvePersonnelNameViewUnionRow(const std::string& source_title,
                                          uint32_t local_index,
                                          uint32_t& target_index) const;
    // Reads a smallarm row's +0x178 tag index and resolves the name-view row.
    bool ResolvePersonnelSmallarmTagRow(uint32_t smallarm_union_row,
                                        uint32_t& name_view_row) const;
    bool ResolvePersonnelSmallarmModelStem(uint32_t smallarm_union_row,
                                           std::string& stem) const;
    bool AddPersonnelSquadPrivateRow(const PersonnelSquadPrivateRow& row);
    bool AddPersonnelSquadPrivateRowInPack(const std::string& pack_scope,
                                           const std::string& logical_pack_id,
                                           const PersonnelSquadPrivateRow& row,
                                           bool has_source_nation = false,
                                           uint32_t source_nation = 0);
    // Assigns union rows 125+i (sorted by source squad id), rewrites each
    // row's three team fields to crew-template union rows, rejects a token
    // that collides with the 125 native rows, and resolves every tag-5 leaf to
    // its union row. Requires the crew-template union to be prepared.
    bool PreparePersonnelSquadUnionRows();
    const uint8_t* GetPersonnelSquadUnionPayloadBase() const {
        return GetCanonicalPrivatePayload(TableId::kPersonnelSquad);
    }
    size_t GetPersonnelSquadUnionEntryCount() const {
        return m_personnel_squad_union_row_count;
    }
    bool ResolvePersonnelSquadUnionRow(const std::string& source_title,
                                       uint32_t source_squad_id,
                                       uint32_t& union_row) const;
    bool ResolvePersonnelSquadUnionRowInPack(const std::string& pack_scope,
                                             uint32_t source_squad_id,
                                             uint32_t& union_row) const;
    const uint8_t* GetPersonnelSquadRow(uint32_t union_or_native_row) const;
    // Type_tag 9 support rows. Identities are (source_title, source_id) for
    // selectors and (source_title, source_payload_id) for payloads; the pack
    // never fixes a union row. Each payload row also carries the declaring
    // pack's scope (manifest.pack_scope) so finalized provenance resolves its
    // nation profile by (pack_scope, source_title, nation) instead of the
    // shared title. Prepare sorts each collection by identity,
    // assigns payload rows 25+j first, rebinds every selector +0x08 to the
    // payload's assigned union row (a missing payload refuses the whole set),
    // writes each selector/payload +0x00 and +0x04, checks both stream-key
    // columns for a positive 16-bit value that collides with neither a native
    // row nor another private row, and resolves every type-9 formation leaf by
    // (source_title, source_target_id) to the selector union row. Returns false
    // when any row is duplicate, unbound, or colliding; partial success is not
    // retained.
    bool AddPersonnelSupportSelectorPrivateRow(
        const PersonnelSupportSelectorPrivateRow& row);
    bool AddPersonnelSupportPayloadPrivateRow(const PersonnelSupportPayloadPrivateRow& row);
    bool PreparePersonnelSupportUnionRows();
    const uint8_t* GetSupportSelectorUnionPayloadBase() const {
        return GetCanonicalPrivatePayload(TableId::kPersonnelSupportSelector);
    }
    size_t GetSupportSelectorUnionEntryCount() const {
        return m_support_selector_union_row_count;
    }
    const uint8_t* GetSupportPayloadUnionPayloadBase() const {
        return GetCanonicalPrivatePayload(TableId::kPersonnelSupportPayload);
    }
    size_t GetSupportPayloadUnionEntryCount() const {
        return m_support_payload_union_row_count;
    }
    bool ResolvePersonnelSupportSelectorUnionRow(const std::string& source_title,
                                                 uint32_t source_id,
                                                 uint32_t& union_row) const;
    bool ResolvePersonnelSupportPayloadUnionRow(const std::string& source_title,
                                                uint32_t source_payload_id,
                                                uint32_t& union_row) const;
    // Type_tag 10 air-support rows.  PrepareAirSupportUnionRows assigns the
    // aircraft rows 102+i, window records 24+i and weapon rows 43+i (each
    // sorted by (source_title, source id)), rewrites every private +0x00
    // ordinal, the aircraft +0x04 stream id / +0x08 window union row and each
    // entry's weapon union row, checks the private stream ids against the
    // native id column and each other, and rebinds every type-10 formation leaf
    // by (source_title, source_target_id) to the aircraft union row.  Each
    // aircraft row also carries the declaring pack's manifest.pack_scope for
    // finalized provenance; two scopes declaring one source identity are
    // refused instead of merged.  Returns
    // false when any row is duplicate, unbound or colliding; partial success is
    // not retained.
    bool AddAirSupportAircraftPrivateRow(const AirSupportAircraftPrivateRow& row);
    bool AddAirSupportWindowPrivateRow(const AirSupportWindowPrivateRow& row);
    bool AddAirSupportWeaponPrivateRow(const AirSupportWeaponPrivateRow& row);
    bool PrepareAirSupportUnionRows();
    const uint8_t* GetAirSupportAircraftUnionPayloadBase() const {
        return GetCanonicalPrivatePayload(TableId::kAirSupportAircraft);
    }
    size_t GetAirSupportAircraftUnionEntryCount() const {
        return m_air_aircraft_union_row_count;
    }
    const uint8_t* GetAirSupportWindowUnionPayloadBase() const {
        return GetCanonicalPrivatePayload(TableId::kAirSupportWindow);
    }
    size_t GetAirSupportWindowUnionEntryCount() const {
        return m_air_window_union_row_count;
    }
    const uint8_t* GetAirSupportWeaponUnionPayloadBase() const {
        return GetCanonicalPrivatePayload(TableId::kAirSupportWeapon);
    }
    size_t GetAirSupportWeaponUnionEntryCount() const {
        return m_air_weapon_union_row_count;
    }
    bool ResolveAirSupportAircraftUnionRow(const std::string& source_title,
                                           uint32_t source_id,
                                           uint32_t& union_row) const;
    bool ResolveAirSupportWindowUnionRow(const std::string& source_title,
                                         uint32_t source_window_index,
                                         uint32_t& union_row) const;
    bool ResolveAirSupportWeaponUnionRow(const std::string& source_title,
                                         uint32_t source_weapon_id,
                                         uint32_t& union_row) const;
    // The one private stream-id rule shared by the producer, the loader check
    // and any leaf builder: AIR_STREAM_ID_BASE + source aircraft row index,
    // refused when the index leaves [1, AIR_STREAM_ID_MAX_SOURCE].  It never
    // depends on the pack scope, the selected roots or the load order.
    static bool AirSupportStreamIdForSource(uint32_t source_id,
                                            uint32_t& stream_id);
    bool AddPersonnelD40PrivateRow(const PersonnelD40PrivateRow& row);
    bool AddPersonnelCrewDefinitionPrivateRow(const PersonnelCrewDefinitionPrivateRow& row);
    bool AddPersonnelCrewDefinitionPrivateRowInPack(
        const std::string& pack_scope, const std::string& logical_pack_id,
        const PersonnelCrewDefinitionPrivateRow& row, bool has_source_nation = false,
        uint32_t source_nation = 0, bool has_selected_appearance = false,
        uint32_t selected_appearance_result_id = 0);
    bool AddPersonnelProfilePrivateRow(const PersonnelProfilePrivateRow& row);
    bool AddPersonnelProfilePrivateRowInPack(const std::string& pack_scope,
                                             const std::string& logical_pack_id,
                                             const PersonnelProfilePrivateRow& row);
    bool AddPersonnelAppearancePrivateRow(const PersonnelAppearancePrivateRow& row);
    bool AddPersonnelAppearancePrivateRowInPack(const std::string& pack_scope,
                                                const std::string& logical_pack_id,
                                                const PersonnelAppearancePrivateRow& row,
                                                uint32_t declared_persistent_key = 0,
                                                bool has_source_nation = false,
                                                uint32_t source_nation = 0);
    void AddPersonnelAppearanceNationHint(const std::string& pack_scope,
                                          uint32_t source_appearance_result_id,
                                          uint32_t source_nation);
    // Assigns union rows, resolves 0x42/0x43/0x44/0x45 tags to the assigned
    // indices (0x45 through the appearance artifact's result identity), and
    // assembles the four contiguous payloads. Returns false when a referenced
    // row is absent, a tag is out of range, a token/key collides, or a field
    // cannot be expressed in the native row. Partial success is not retained:
    // on failure no union row is reported.
    bool PreparePersonnelPrivateUnionRows();
    const uint8_t* GetPersonnelD38UnionPayloadBase() const;
    size_t GetPersonnelD38UnionEntryCount() const { return m_personnel_d38_union_row_count; }
    // Private D38 rows in the union order the payload base uses (sorted by
    // (source_title, descriptor_ordinal)). A consumer that must name the source
    // identity of physical private row i reads it from here; the pack-local
    // ordinal alone does not name a title.
    size_t GetPersonnelD38SourceRowCount() const {
        return m_personnel_d38_source_rows.size();
    }
    const PersonnelD38Registration* GetPersonnelD38SourceRow(size_t private_index) const {
        const uint32_t row = NATIVE_PERSONNEL_WEAPON_SET_ROWS +
                             static_cast<uint32_t>(private_index);
        for (const auto& source : m_personnel_d38_source_rows) {
            if (source.handle.valid() && source.handle.row == row) return &source;
        }
        return nullptr;
    }
    bool ResolvePersonnelD38UnionRow(const std::string& source_title,
                                     uint32_t descriptor_ordinal,
                                     uint32_t& union_row) const;
    // Native 0..400 rows read the host image; appended rows read the prepared
    // payload. Returns nullptr outside both domains.
    const uint8_t* GetPersonnelD38Row(uint32_t union_or_native_row) const;
    // Appended smallarm rows: payload is the dense private region (row 31+i).
    const uint8_t* GetPersonnelSmallarmUnionPayloadBase() const;
    size_t GetPersonnelSmallarmUnionEntryCount() const {
        return m_personnel_smallarm_union_row_count;
    }
    bool ResolvePersonnelSmallarmUnionRow(const std::string& source_title,
                                          uint32_t descriptor_ordinal,
                                          uint32_t& union_row) const;
    // Native 0..30 rows read the host image; appended rows read the prepared
    // payload. Returns nullptr outside both domains.
    const uint8_t* GetPersonnelSmallarmRow(uint32_t union_or_native_row) const;
    // Class-2 station rows name a source smallarm id; these read the rows this
    // load registered for that title. The union resolver returns the final
    // dense row assigned after every pack is registered.
    bool GetPersonnelSmallarmSourceRowOrdinal(const std::string& source_title,
                                              uint32_t source_smallarm_id,
                                              uint32_t& descriptor_ordinal) const;
    // The producer's runtime_ready marker for a registered source row. Absent
    // from the document means false: a class-2 station descriptor never names
    // a row the producer has not marked complete.
    bool GetPersonnelSmallarmSourceRowRuntimeReady(const std::string& source_title,
                                                   uint32_t source_smallarm_id,
                                                   bool& ready) const;
    bool ResolvePersonnelSmallarmUnionRowBySourceId(const std::string& source_title,
                                                    uint32_t source_smallarm_id,
                                                    uint32_t& union_row) const;
    uint32_t GetPersonnelSmallarmRowLimit() const {
        return m_personnel_smallarm_union_row_count > NATIVE_PERSONNEL_SMALLARM_ROWS
                   ? m_personnel_smallarm_union_row_count
                   : NATIVE_PERSONNEL_SMALLARM_ROWS;
    }
    const uint8_t* GetPersonnelD40UnionPayloadBase() const;
    size_t GetPersonnelD40UnionEntryCount() const { return m_personnel_d40_union_row_count; }
    const uint8_t* GetPersonnelCrewDefinitionUnionPayloadBase() const;
    size_t GetPersonnelCrewDefinitionUnionEntryCount() const {
        return m_personnel_crew_definition_union_row_count;
    }
    const uint8_t* GetPersonnelProfileUnionPayloadBase() const;
    size_t GetPersonnelProfileUnionEntryCount() const {
        return m_personnel_profile_union_row_count;
    }
    const uint8_t* GetPersonnelAppearanceUnionPayloadBase() const;
    size_t GetPersonnelAppearanceUnionEntryCount() const {
        return m_personnel_appearance_union_row_count;
    }
    // Resolves a pack tag/ordinal to the assigned union row. The appearance
    // resolver keys on the source result id (0x45 tag domain), not on an
    // ordinal, because the appearance artifact allocates by result identity.
    bool ResolvePersonnelD38UnionRowInPack(const std::string& pack_scope,
                                           uint32_t descriptor_ordinal,
                                           uint32_t& union_row) const;
    bool ResolvePersonnelD40UnionRow(const std::string& source_title, uint32_t descriptor_ordinal,
                                     uint32_t& union_row) const;
    bool ResolvePersonnelD40UnionRowInPack(const std::string& pack_scope,
                                           uint32_t descriptor_ordinal,
                                           uint32_t& union_row) const;
    bool ResolvePersonnelCrewDefinitionUnionRow(const std::string& source_title,
                                                uint32_t descriptor_ordinal,
                                                uint32_t& union_row) const;
    bool ResolvePersonnelCrewDefinitionUnionRowInPack(const std::string& pack_scope,
                                                      uint32_t descriptor_ordinal,
                                                      uint32_t& union_row) const;
    bool ResolvePersonnelProfileUnionRow(const std::string& source_title,
                                         uint32_t descriptor_ordinal,
                                         uint32_t& union_row) const;
    bool ResolvePersonnelProfileUnionRowInPack(const std::string& pack_scope,
                                               uint32_t descriptor_ordinal,
                                               uint32_t& union_row) const;
    bool ResolvePersonnelAppearanceUnionRow(const std::string& source_title,
                                            uint32_t source_appearance_result_id,
                                            uint32_t& union_row) const;
    bool ResolvePersonnelAppearanceUnionRowInPack(const std::string& pack_scope,
                                                  uint32_t source_appearance_result_id,
                                                  uint32_t& union_row) const;
    // The converted profile selector carries a private code 0x140+private_offset
    // where private_offset is the appearance union row minus the native 59.
    // That code is exactly the appearance row's +0x04 key, so the modern
    // FUN_0069F860 key scan resolves it natively; no legacy 0x69D470 hook and
    // no native date-code remap is installed.
    bool ResolvePersonnelProfileResultCode(uint32_t result_code,
                                           uint32_t& appearance_row) const;
    // Resolves the D40 row a crew-definition row indexes to its smallarm column
    // address (native or union), for load-time verification and WPN15 hooks.
    // Returns nullptr when the index names no row.
    const uint8_t* GetPersonnelD40SmallarmColumn(uint32_t d40_union_or_native_row) const;
    // Returns the 0x3C payload bytes of a native or appended D40 row, i.e. the
    // row the native consumer indexes at 0x00B23EC4 + row*0x40.
    const uint8_t* GetPersonnelD40Row(uint32_t d40_union_or_native_row) const;
    uint32_t GetPersonnelD40RowLimit() const {
        return m_personnel_d40_union_row_count > NATIVE_PERSONNEL_D40_ROWS
                   ? m_personnel_d40_union_row_count
                   : NATIVE_PERSONNEL_D40_ROWS;
    }
    // Returns the crew-definition row (native 0..814 or appended union row) so a
    // caller reads the same bytes the native consumer indexes.
    const uint8_t* GetPersonnelCrewDefinitionRow(uint32_t union_row) const;
    size_t PersonnelPrivateRowCount() const {
        return m_personnel_d40_source_rows.size() + m_personnel_crew_definition_source_rows.size() +
               m_personnel_profile_source_rows.size() + m_personnel_appearance_source_rows.size();
    }

    // Resolves a type-5/6 source row through the nearest shadow formation
    // ancestor. This is a stateless lookup and never mutates the TOENode.
    bool ResolveShadowPersonnelContext(const void* toe_node,
                                       ShadowPersonnelSourceContext& context,
                                       const char** failure_reason = nullptr) const;
    bool RegisterVehicleRuntimeRow(uint32_t virtual_slot,
                                   uint32_t pack_ordinal,
                                   const void* row_0x24f8,
                                   size_t row_size = 0x24F8,
                                   uint32_t source_vehicle_id = 0,
                                   bool has_source_vehicle_id = false,
                                   const std::string& source_title = "",
                                   uint32_t host_template_vehicle_id = 0,
                                   const std::string& display_name = "",
                                   const std::string& pack_scope = "",
                                   const std::string& logical_pack_id = "",
                                   bool has_source_nation = false,
                                   uint32_t source_nation = 0);
    const std::string& GetVehicleDisplayName(uint32_t virtual_slot) const;
    const ShadowVehicleRecord* FindVehicleByVirtualSlot(uint32_t virtual_slot) const;
    const ShadowVehicleRecord* FindVehicleBySourceId(const std::string& source_title,
                                                     uint32_t source_vehicle_id) const;
    const ShadowVehicleRecord* FindVehicleBySourceIdInPack(const std::string& pack_scope,
                                                           uint32_t source_vehicle_id) const;
    bool IsHostPoolTokensReady() const { return m_host_pool_tokens_ready; }
    // tag3 equipment-option pool: three identity layers and contiguous Pool Table Union (0x00AE0770, stride 0xD0)
    //
    //   1. Definition-layer logical identity: PoolIdentityKey { pack_scope, source_pool_slot }.
    //      Different pack_scope values may declare the same source_pool_slot; they are valid and do not overwrite each other.
    //   2. Derived-layer runtime row number: PreparePoolUnionRows() assembles host 0..119 and all private pools
    //      (union_row = 120 .. 120 + N - 1) into an immutable contiguous table and checks the mixed graph.
    //      HOST_EQUIVALENT pools resolve directly to a proven host slot 1..119.
    //   3. Stable persistent token: [1, 0x7FFF], empirically disjoint from the host's 120 rows (+0x04) and unique across
    //      loaded packs. External invariant: persistent_token is permanently stable for its historical logical identity
    //      and must not be reused across packs; deduplication within the current loaded set does not replace permanent
    //      external partitioning, and the mutable install path pack_scope is not written to saves.
    // Public read-only contract and preparation entry for the five-layer Pool Union
    // ------------------------------------------------------------------------
    bool RegisterHostEquivalentPool(const std::string& pack_scope,
                                    uint32_t source_pool_slot,
                                    uint32_t host_slot);
    int  FindHostEquivalentPoolSlot(const std::string& pack_scope,
                                    uint32_t source_pool_slot) const;
    bool IsHostEquivalentHostSlot(uint32_t host_slot) const;
    bool HasPoolRemap(const std::string& pack_scope, uint32_t source_pool_slot) const;

    bool RegisterShadowPoolRecord(const PoolIdentityKey& key,
                                  uint32_t persistent_token,
                                  const ShadowPool& pool,
                                  const uint32_t* candidate_source_ids,
                                  const std::string& source_title,
                                  uint32_t pack_ordinal,
                                  bool has_declared_name,
                                  const std::string& declared_name,
                                  const ShadowPoolPersonnelSource* personnel_sources = nullptr,
                                  const ShadowPoolFormationSource* formation_sources = nullptr,
                                  const ShadowPoolSupportSource* support_sources = nullptr);
    bool PrepareCanonicalPoolRows();
    bool ResolveShadowPoolFormationAndSupportCandidates();
    bool ResolveShadowFormationVirtualSlot(const std::string& source_title,
                                           uint32_t source_formation_token,
                                           uint32_t& virtual_slot) const;
    bool ResolveShadowFormationVirtualSlotInPack(const std::string& pack_scope,
                                                 uint32_t source_formation_token,
                                                 uint32_t& virtual_slot) const;
    bool ResolveShadowPoolPersonnelCandidates();
    bool ResolveShadowPoolNestedCandidates();

    // Public read-only contract and preparation entry for the five-layer Pool Union
    bool PreparePoolUnionRows(uintptr_t host_base);
    const uint8_t* GetPoolUnionBuffer() const;
    size_t GetPoolUnionRowCount() const; // 0 if no private pools, else 120 + N
    const PreparedPoolUnionMeta* FindPoolUnionMeta(uint32_t union_row) const;
    const ShadowPool* FindShadowPoolByUnionRow(uint32_t union_row) const;
    bool ResolvePoolUnionRow(const std::string& pack_scope,
                             uint32_t source_pool_slot,
                             uint32_t& out_union_row) const;
    void SetHostPoolTokens(const uint32_t* tokens, size_t count);
    bool IsHostPoolToken(uint32_t token) const;
    bool FindPoolUnionRowByToken(uint32_t token, uint32_t& out_union_row) const;
    bool IsPoolUnionInstalled() const;
    void SetPoolUnionInstalled(bool installed);

    bool HasAnyShadowPoolRecord() const {
        return !m_shadow_pool_entries.empty();
    }
    static size_t GetShadowPoolDeliverableCount(const ShadowPool& pool);
    static const int32_t* GetShadowPoolFlagsPtr(const ShadowPool& pool);

    const std::string& GetPoolDisplayName(uint32_t union_row) const;
    bool HasPoolDisplayName(uint32_t union_row) const;
    const std::string& GetPoolPreviewText(uint32_t union_row) const;

    // Compatibility lookups for untouched consumers (editor_selector.cpp)
    const ShadowPool* FindShadowPoolRecord(uint32_t union_row) const;
    const ShadowPool* FindShadowPoolRecordBySource(uint32_t source_pool_slot) const;
    const ShadowPool* FindShadowPoolRecordBySource(const std::string& pack_scope,
                                                   uint32_t source_pool_slot) const;

    // CMBS nation Typical soft-factor table (exported from 0x00C4E990; aio_bs_nation 0=US, 1=RUS, 2=UKR).
    // At runtime, prebuild a 0x304-byte host-shaped synthetic nation_row buffer per host_category (1..15),
    // storing (lead, exp, mot, fit, sup) at +0xC4 + host_category*0x24 + {+0x08,+0x0C,+0x10,+0x14,+0x18}.
    struct CMBSTypicalSoftFactors {
        uint32_t lead = 0;
        uint32_t exp = 0;
        uint32_t mot = 0;
        uint32_t fit = 0;
        uint32_t sup = 0;
    };
    static constexpr size_t CMBS_SYNTHETIC_NATION_ROW_STRIDE = 0x304u;
    static constexpr size_t CMBS_NATION_COUNT = 3u;
    static constexpr uint32_t CMBS_HOST_CATEGORY_MAX = 15u;

    void ClearCMBSNationSoftFactors();
    bool SetCMBSNationDefaultSoftFactors(int32_t bs_nation,
                                         const CMBSTypicalSoftFactors& factors);
    bool SetCMBSNationSoftFactors(int32_t bs_nation, uint32_t host_category,
                                  const CMBSTypicalSoftFactors& factors);
    const uint8_t* GetCMBSSyntheticNationRow(int32_t bs_nation) const;
    bool ResolveCMBSTypicalSoftFactors(int32_t bs_nation, uint32_t host_category,
                                       CMBSTypicalSoftFactors& out) const;


    size_t GetTotalCount() const {
        return m_token_map.size();
    }
    const std::vector<ShadowFormation*>& records() const {
        return m_records;
    }

    // Step 1: O(1) reversible provenance lookups by runtime union slot/row or
    // 16-bit serialized save token/key. Native rows, unset slots, and
    // Appearance hole keys (0x8000) return nullptr.
    const SourceProvenance* FindFormationProvenanceByVirtualSlot(uint32_t virtual_slot) const;
    const SourceProvenance* FindFormationProvenanceByWireToken(uint16_t host_token) const;
    const SourceProvenance* FindVehicleProvenanceByUnionRow(uint32_t union_row) const;
    const SourceProvenance* FindVehicleProvenanceByWireToken(uint32_t token) const;
    const SourceProvenance* FindSquadProvenanceByUnionRow(uint32_t union_row) const;
    const SourceProvenance* FindSquadProvenanceByWireToken(uint16_t token) const;
    const SourceProvenance* FindCrewTemplateProvenanceByUnionRow(uint32_t union_row) const;
    const SourceProvenance* FindCrewTemplateProvenanceByWireToken(uint16_t token) const;
    const SourceProvenance* FindCrewDefinitionProvenanceByUnionRow(uint32_t union_row) const;
    const SourceProvenance* FindCrewDefinitionProvenanceByWireToken(uint16_t token) const;
    const SourceProvenance* FindAppearanceProvenanceByUnionRow(uint32_t union_row) const;
    const SourceProvenance* FindAppearanceProvenanceByWireKey(uint16_t key) const;
    const SourceProvenance* FindPoolProvenanceByUnionRow(uint32_t union_row) const;
    const SourceProvenance* FindPoolProvenanceByWireToken(uint16_t token) const;
    const SourceProvenance* FindSupportPayloadProvenanceByUnionRow(uint32_t union_row) const;
    const SourceProvenance* FindAirSupportAircraftProvenanceByUnionRow(uint32_t union_row) const;

    // Populates Formation/Pool/Vehicle/CrewTemplate/Squad nation provenance
    // using loaded formations, pools, and external pack hints (e.g.
    // purchase entries and Single Vehicle membership) after all tables prepare.
    void FinalizeCrossTableNationProvenance(
        const std::unordered_map<uint32_t, std::unordered_set<uint32_t>>& formation_side_hints,
        const std::unordered_map<PoolIdentityKey, std::unordered_set<uint32_t>, PoolIdentityKeyHash>&
            vehicle_side_hints,
        const std::unordered_map<PoolIdentityKey, std::unordered_set<uint32_t>, PoolIdentityKeyHash>&
            crew_template_side_hints);

    // Pre-resolves SourceAssetRegistry profile IDs onto every SourceProvenance
    // and fails if any record with has_source_nation == true lacks a profile.
    bool ResolveAndValidateAssetProfiles(std::string* out_error = nullptr);

private:
    const uint8_t* GetCanonicalPrivatePayload(TableId table) const;
    uint8_t* ResolveCanonicalPrivateRow(TableId table, uint32_t pack_ordinal,
                                        uint32_t source_key, uint32_t expected_stride,
                                        RowHandle& handle) const;
    ShadowTable();
    ~ShadowTable();

    void BindAssetProfileIds();

    // B17: derive each pool row's candidate-preview text from the already
    // resolved source relations. Runs once, at the success tail of
    // ResolveShadowPoolNestedCandidates, when every nested tag3 token names its
    // target's runtime slot. Display only: no candidate, token, slot or
    // selection rule is touched.
    void BuildShadowPoolPreviewTexts();
    bool CollectShadowPoolPreviewNames(const PoolIdentityKey& key,
                                       std::vector<PoolIdentityKey>& path,
                                       std::vector<const char*>& names,
                                       std::string& failure) const;

    // Second half of PrepareCrewTemplateUnionRows: rewrites every tag-4 leaf
    // that declares a source crew-template id to its merged union row. Runs with
    // an empty converted-row set too, so a pack that declares crew templates
    // without contributing the rows fails instead of keeping source ids in a
    // native index field.
    bool ResolveCrewTemplateLeaves();

    uintptr_t m_host_base;
    FormationRecordRaw m_null_record; // local safe null-slot fallback object
    std::vector<ShadowFormation*> m_records;
    std::unordered_map<uint16_t, ShadowFormation*> m_token_map;
    std::unordered_map<uint32_t, ShadowFormation*> m_slot_map;
    // Shadow weapon and ammunition storage
    std::vector<ShadowWeapon*> m_weapons;
    std::unordered_map<uint32_t, ShadowWeapon*> m_weapon_map;
    // forms the registers build: (type_tag << 32) | target_slot and
    // (host_token << 16) | (slot_index & 0xFFFF). These are per-load data and
    // are cleared with the rest of the shadow registry.
    std::unordered_map<uint64_t, std::vector<uint32_t>> m_unit_weapon_map;
    std::unordered_map<uint32_t, std::vector<uint32_t>> m_slot_weapon_map;
    uint32_t m_shadow_ammo_span = 0; // highest registered row index + 1
    std::unordered_map<uint32_t, uint32_t> m_mount_category_map;
    // Registered host IDs point into the canonical generation after materialization.
    std::unordered_map<uint32_t, RowHandle> m_registered_ammo_ids;
    std::unordered_map<uint32_t, uint32_t> m_native_ammo_keys;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_source_ammo_to_host_id;
    std::vector<std::pair<uint32_t, uint32_t>> m_source_ammo_aliases;
    // Converted descriptor rows in deterministic union order; payload row i is
    // union row NATIVE_AMMO_DESCRIPTOR_ROW_COUNT + i.
    struct AmmoDescriptorSourceRow {
        std::string source_title;
        uint32_t source_descriptor_id = 0;
        uint32_t pack_ordinal = 0;
        RowHandle handle{};
    };
    std::vector<AmmoDescriptorSourceRow> m_ammo_descriptor_source_rows;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_ammo_descriptor_union_row_by_key;
    uint32_t m_ammo_descriptor_union_row_count = 0;
    // Private Ammo IDs whose +0x14 was bound through the single write path, and
    // the descriptor row each was bound to.
    std::unordered_map<uint32_t, uint32_t> m_ammo_descriptor_bindings;
    // Validated model-view identities; the only payload is in CanonicalTables.
    struct AmmoModelViewSourceRow {
        std::string source_title;
        uint32_t source_view_id = 0;
        uint32_t pack_ordinal = 0;
        RowHandle handle{};
    };
    std::vector<AmmoModelViewSourceRow> m_ammo_model_view_source_rows;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_ammo_model_view_union_row_by_key;
    uint32_t m_ammo_model_view_union_row_count = 0;
    // Private Ammo IDs whose +0x54 was bound, and the view row each names.
    std::unordered_map<uint32_t, uint32_t> m_ammo_model_view_bindings;
    // Private counter rows borrow the canonical tail after the unchanged host prefix.
    struct AmmoCounterSourceRow {
        std::string source_title;
        uint32_t source_category = 0;
        uint32_t pack_ordinal = 0;
        RowHandle handle{};
    };
    std::vector<AmmoCounterSourceRow> m_ammo_counter_source_rows;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_ammo_counter_private_ordinal_by_key;
    uint32_t m_ammo_counter_private_row_count = 0;
    // Private Ammo IDs whose +0x58 was bound to a converted category, and the
    // assigned private ordinal each names.
    std::unordered_map<uint32_t, uint32_t> m_ammo_counter_bindings;
    std::unordered_map<PoolIdentityKey, ShadowVehicleRecord, PoolIdentityKeyHash>
        m_source_shadow_vehicle_records;
    // Host save files contain a signed 16-bit vehicle-definition token. This
    // index maps that token domain to a registered row key; it holds both
    // verified profiles and runtime candidates, so a hit is a row lookup and
    // NOT a verification outcome. Callers that need verification must test
    // ShadowVehicleRecord::verified_profile. Source IDs and virtual slots are
    // separate domains.
    std::unordered_map<int32_t, PoolIdentityKey> m_vehicle_profiles_by_persistent_token;
    // Virtual slots index the same metadata/handle as the source registry.
    std::unordered_map<uint32_t, PoolIdentityKey> m_virtual_slot_vehicle_records;
    std::unordered_map<PoolIdentityKey, uint32_t, PoolIdentityKeyHash>
        m_vehicle_union_row_by_key;
    uint32_t m_vehicle_union_row_count = 0;
    // FX bindings keep pack-local indices until canonical rows are assigned.
    uint32_t m_vehicle_fx_pack_ordinal = 0;
    uint32_t m_vehicle_fx_row_count = 0;
    std::unordered_map<PoolIdentityKey, std::array<uint32_t, 2>, PoolIdentityKeyHash>
        m_vehicle_fx_bindings;
    // Merged crew-template table payload: converted rows in deterministic union
    // order; payload row i is union row NATIVE_CREW_TEMPLATE_ROW_COUNT + i.
    struct CrewTemplateSourceRow {
        std::string source_title;
        std::string pack_scope;
        std::string logical_pack_id;
        uint32_t source_crew_template_id = 0;
        uint32_t token = 0;
        uint32_t source_nation = 0;
        bool has_source_nation = false;
        uint32_t pack_ordinal = 0;
        RowHandle handle{};
    };
    std::vector<CrewTemplateSourceRow> m_crew_template_source_rows;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_crew_template_union_row_by_key;
    uint32_t m_crew_template_union_row_count = 0;
    // TOENode -> merged crew-template row. Native nodes are recycled, so the
    // owner unregisters entries when the node tree is destroyed. Clone hooks
    // copy only a node's direct registration; slot values are not globally unique.
    std::unordered_map<const void*, uint32_t> m_crew_template_lowering;
    struct StationDescriptorVehicleSiteRow {
        std::string source_title;
        std::string pack_scope;
        uint32_t source_vehicle_id = 0;
        std::vector<uint32_t> host_offsets;
    };
    // Same shape, different value domain: a slot site dword may already hold a
    // converted native station id, so only a pack-local band value is rewritten.
    using StationDescriptorSlotSiteRow = StationDescriptorVehicleSiteRow;
    std::vector<StationDescriptorSourceRow> m_station_descriptor_source_rows;
    // Station payloads are owned exclusively by CanonicalTables.
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_station_descriptor_union_row_by_key;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_station_descriptor_union_row_by_reference;
    std::vector<StationDescriptorVehicleSiteRow> m_station_descriptor_vehicle_sites;
    std::vector<StationDescriptorSlotSiteRow> m_station_descriptor_slot_sites;
    uint32_t m_station_descriptor_union_row_count = 0;
    size_t m_station_descriptor_bound_references = 0;
    std::vector<StationDescriptorBoundReference> m_station_descriptor_bound_reference_rows;
    // Personnel private rows in deterministic union order. D40 payload rows are
    // key-first: [u32 union index][0x3C payload]; the native copy starts at the
    // key base 0x00B23EC0, so every D40 consumer delta shifts by +4 in the
    // installer's whitelist. Appearance rows keep the native 0xFF0 layout with
    // +0x00/+0x04 rewritten to the union index.
    std::vector<PersonnelD38Registration> m_personnel_d38_source_rows;
    // Combination pairs as published (pack-local) and the installed form:
    // (pack_scope, selector) -> 1-based global index, index-1 -> physical
    // (primary, secondary). Published only after PreparePersonnelPrivateUnionRows
    // relocated both rows; the runtime resolver reads the installed token.
    std::vector<PersonnelD38CombinationPair> m_personnel_d38_combination_pairs;
    std::map<std::string, std::map<uint32_t, uint32_t>>
        m_personnel_d38_combination_global_index;
    std::vector<std::pair<uint32_t, uint32_t>> m_personnel_d38_combination_assigned;
    std::vector<PersonnelSmallarmRegistration> m_personnel_smallarm_source_rows;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_personnel_smallarm_union_row_by_source;
    // Shared-view identities and handles; no retained name/token payload.
    struct PersonnelNameViewRegistration {
        std::string source_title;
        uint32_t local_index = 0;
        uint32_t source_key = 0;
        uint32_t pack_ordinal = 0;
        bool smallarm_tag = false;
        RowHandle handle{};
    };
    std::vector<PersonnelNameViewRegistration> m_personnel_name_view_source_rows;
    std::vector<RowHandle> m_personnel_name_view_patches;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_personnel_name_view_row_by_local;
    std::unordered_map<uint32_t, uint32_t> m_personnel_name_view_patch_by_target;
    uint32_t m_personnel_name_view_union_row_count = 0;
    // Converted squad rows (type-5) appended after the 125 native rows; type-6
    // teams are the crew-template table above, not a second table.
    std::vector<PersonnelSquadRegistration> m_personnel_squad_source_rows;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_personnel_squad_union_row_by_source;
    uint32_t m_personnel_squad_union_row_count = 0;
    // Type_tag 9 support rows: dense payload region (25+j) and selector region
    // (36+i), both sorted by (source_title, source id). The maps hold the
    // assigned union row per source identity for leaf/pool resolution.
    std::vector<PersonnelSupportSelectorRegistration> m_support_selector_source_rows;
    std::vector<PersonnelSupportPayloadRegistration> m_support_payload_source_rows;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_support_selector_union_row_by_source;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_support_payload_union_row_by_source;
    uint32_t m_support_selector_union_row_count = NATIVE_SUPPORT_SELECTOR_ROWS;
    uint32_t m_support_payload_union_row_count = NATIVE_SUPPORT_PAYLOAD_ROWS;
    // Type_tag 10 air-support rows: aircraft (102+i), window (24+i) and weapon
    // (43+i), each sorted by (source_title, source id).  The maps hold the
    // assigned union row per source identity for leaf and pool resolution.
    std::vector<AirSupportAircraftRegistration> m_air_aircraft_source_rows;
    std::vector<AirSupportWindowRegistration> m_air_window_source_rows;
    std::vector<AirSupportWeaponRegistration> m_air_weapon_source_rows;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_air_aircraft_union_row_by_source;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_air_window_union_row_by_source;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_air_weapon_union_row_by_source;
    uint32_t m_air_aircraft_union_row_count = NATIVE_AIR_AIRCRAFT_ROWS;
    uint32_t m_air_window_union_row_count = NATIVE_AIR_WINDOW_ROWS;
    uint32_t m_air_weapon_union_row_count = NATIVE_AIR_WEAPON_ROWS;
    std::vector<PersonnelD40Registration> m_personnel_d40_source_rows;
    std::vector<PersonnelCrewDefinitionRegistration> m_personnel_crew_definition_source_rows;
    std::vector<PersonnelProfileRegistration> m_personnel_profile_source_rows;
    std::vector<PersonnelAppearanceRegistration> m_personnel_appearance_source_rows;
    std::unordered_map<std::string, uint32_t> m_personnel_appearance_private_spans;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_personnel_d38_union_row_by_ordinal;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_personnel_smallarm_union_row_by_ordinal;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_personnel_d40_union_row_by_ordinal;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_personnel_crew_definition_union_row_by_ordinal;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_personnel_profile_union_row_by_ordinal;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_personnel_appearance_union_row_by_result;
    uint32_t m_personnel_d38_union_row_count = 0;
    uint32_t m_personnel_smallarm_union_row_count = 0;
    uint32_t m_personnel_d40_union_row_count = 0;
    uint32_t m_personnel_crew_definition_union_row_count = 0;
    uint32_t m_personnel_profile_union_row_count = 0;
    uint32_t m_personnel_appearance_union_row_count = 0;
    struct ShadowPoolEntry {
        PoolIdentityKey key;
        std::string logical_pack_id;
        std::string source_title;
        uint32_t persistent_token = 0;
        uint32_t union_row = 0; // 0 before PreparePoolUnionRows, 120+ after
        uint32_t source_nation = 0;
        bool has_source_nation = false;
        bool has_declared_name = false;
        std::string declared_name;
        std::string preview_text;
        uint32_t pack_ordinal = 0;
        RowHandle handle{};
        ShadowPool* Payload() const;
        std::array<uint32_t, 8> nested_source_targets{};
        std::array<uint32_t, 8> candidate_source_ids{};
        std::array<ShadowPoolPersonnelSource, 8> personnel_sources{};
        std::array<ShadowPoolFormationSource, 8> formation_sources{};
        std::array<ShadowPoolSupportSource, 8> support_sources{};
    };
    // (pack_scope, source_pool_slot) -> host_slot (1..119 for HOST_EQUIVALENT)
    std::unordered_map<PoolIdentityKey, uint32_t, PoolIdentityKeyHash>
        m_host_equivalent_pool_slots;
    // (pack_scope, source_pool_slot) -> registered private pool definition + candidates
    std::unordered_map<PoolIdentityKey, ShadowPoolEntry, PoolIdentityKeyHash>
        m_shadow_pool_entries;
    // Derived union mappings assembled by PreparePoolUnionRows(host_base).
    std::unordered_map<PoolIdentityKey, uint32_t, PoolIdentityKeyHash>
        m_pool_union_row_by_key;
    std::vector<PoolIdentityKey> m_pool_keys_by_union_row;
    std::vector<PreparedPoolUnionMeta> m_prepared_pool_union_meta;
    std::unordered_map<uint32_t, uint32_t> m_pool_union_row_by_token;
    bool m_pool_union_installed = false;
    // Live 120-row snapshot of host pool table +0x04 persistent tokens.
    std::unordered_set<uint32_t> m_host_pool_tokens;
    bool m_host_pool_tokens_ready = false;
    // Body-name registrations point into the single canonical physical table.
    std::vector<PersonnelBodyNameRegistration> m_personnel_body_name_source_rows;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_personnel_body_name_union_row_by_source_index;
    // Descriptor keys are checked against the canonical native prefix.
    std::vector<PersonnelStaticDescriptorRegistration> m_personnel_static_descriptor_source_rows;
    std::unordered_map<ShadowVehicleKey, uint32_t, ShadowVehicleKeyHash>
        m_personnel_static_descriptor_union_row_by_source_index;
    std::unordered_map<uint32_t, uint32_t> m_personnel_static_descriptor_union_row_by_key;
    mutable std::mutex m_primary_rows_mutex;
    std::vector<PrimaryRowRegistration> m_primary_source_rows;
    std::unordered_map<uint32_t, uint32_t> m_primary_key_to_ordinal;
    // Installed pack scope -> (producer-declared ordinal -> persistent key),
    // captured from that pack's primary-rows document before the assigned
    // ordinal overwrites +0x00. The declared ordinal is the identity class-1
    // tags, D38 selectors, D40 supplementary fields and appearance condition
    // dwords carry, so it is the only safe way to map a pack-local reference to
    // the union row this loader assigned; the blind "118 + document position"
    // offset is wrong as soon as another pack appended rows first. The map is
    // keyed by the installed pack, not the source title, because two packs
    // converted from one title may both start at declared 118 with different
    // keys and must each resolve through their own document.
    std::map<std::string, std::map<uint32_t, uint32_t>> m_primary_local_key_by_pack;
    // Assigned ordinal -> owning pack scope; native rows have no private owner.
    // Physical tags are checked against this map, never decoded as local ordinals.
    std::vector<std::string> m_primary_assigned_pack_scope;

    std::array<std::array<uint8_t, CMBS_SYNTHETIC_NATION_ROW_STRIDE>, CMBS_NATION_COUNT>
        m_cmbs_synthetic_nation_rows{};
    std::array<std::array<CMBSTypicalSoftFactors, CMBS_HOST_CATEGORY_MAX + 1u>, CMBS_NATION_COUNT>
        m_cmbs_typical_by_cat{};
    std::array<std::array<bool, CMBS_HOST_CATEGORY_MAX + 1u>, CMBS_NATION_COUNT>
        m_cmbs_typical_cat_ready{};
    std::array<CMBSTypicalSoftFactors, CMBS_NATION_COUNT> m_cmbs_typical_defaults{};
    std::array<bool, CMBS_NATION_COUNT> m_cmbs_typical_default_ready{};
    std::array<bool, CMBS_NATION_COUNT> m_cmbs_synthetic_row_ready{};

    // Step 1: Pack identity, cross-pack isolation keys, per-row provenance
    // metadata, and O(1) reverse lookup indices.
    struct ProvenanceSlot {
        bool valid = false;
        SourceProvenance provenance;
    };
    struct PackRowNationMeta {
        std::string pack_scope;
        std::string logical_pack_id;
        uint32_t persistent_key = 0;
        uint32_t source_nation = 0;
        bool has_source_nation = false;
        bool nation_conflict = false;
        bool has_selected_appearance = false;
        uint32_t selected_appearance_result_id = 0;
    };
    struct AppearanceNationHint {
        uint32_t source_nation = 0;
        bool valid = false;
        bool conflict = false;
    };
    std::unordered_map<std::string, std::string> m_logical_pack_id_by_scope;
    std::unordered_set<uint32_t> m_formation_declared_nation_by_slot;
    std::unordered_map<uint32_t, SourceProvenance> m_formation_provenance_by_slot;
    std::unordered_map<uint16_t, SourceProvenance> m_formation_provenance_by_token;
    std::unordered_map<PoolIdentityKey, uint32_t, PoolIdentityKeyHash>
        m_vehicle_union_row_by_pack_key;
    std::unordered_map<PoolIdentityKey, PackRowNationMeta, PoolIdentityKeyHash>
        m_vehicle_meta_by_pack_key;
    std::unordered_map<uint32_t, PackRowNationMeta> m_vehicle_meta_by_slot;
    std::unordered_set<uint32_t> m_vehicle_tokens_registered;
    std::vector<ProvenanceSlot> m_vehicle_provenance_slots;
    std::unordered_map<uint32_t, SourceProvenance> m_vehicle_provenance_by_token;
    std::unordered_map<PoolIdentityKey, uint32_t, PoolIdentityKeyHash>
        m_crew_template_union_row_by_pack_key;
    std::vector<ProvenanceSlot> m_crew_template_provenance_slots;
    std::unordered_map<uint16_t, SourceProvenance> m_crew_template_provenance_by_token;
    std::unordered_map<PoolIdentityKey, PackRowNationMeta, PoolIdentityKeyHash>
        m_squad_meta_by_pack_key;
    std::unordered_map<PoolIdentityKey, uint32_t, PoolIdentityKeyHash>
        m_personnel_squad_union_row_by_pack_key;
    std::vector<ProvenanceSlot> m_squad_provenance_slots;
    std::vector<ProvenanceSlot> m_support_payload_provenance_slots;
    std::vector<ProvenanceSlot> m_air_support_aircraft_provenance_slots;
    std::unordered_map<uint16_t, SourceProvenance> m_squad_provenance_by_token;
    std::unordered_map<PoolIdentityKey, PackRowNationMeta, PoolIdentityKeyHash>
        m_crew_def_meta_by_pack_ordinal;
    std::vector<PackRowNationMeta> m_squad_source_meta;
    std::vector<PackRowNationMeta> m_crew_def_source_meta;
    std::vector<PackRowNationMeta> m_profile_source_meta;
    std::unordered_map<PoolIdentityKey, PackRowNationMeta, PoolIdentityKeyHash>
        m_profile_meta_by_pack_ordinal;
    std::unordered_map<PoolIdentityKey, PackRowNationMeta, PoolIdentityKeyHash>
        m_appearance_meta_by_pack_result;
    std::unordered_map<PoolIdentityKey, AppearanceNationHint, PoolIdentityKeyHash>
        m_appearance_nation_hints;
    std::map<std::string, uint32_t> m_personnel_appearance_private_spans_by_pack;
    std::unordered_map<PoolIdentityKey, uint32_t, PoolIdentityKeyHash>
        m_personnel_d38_union_row_by_pack_ordinal;
    std::unordered_map<PoolIdentityKey, uint32_t, PoolIdentityKeyHash>
        m_personnel_d40_union_row_by_pack_ordinal;
    std::unordered_map<PoolIdentityKey, uint32_t, PoolIdentityKeyHash>
        m_personnel_crew_definition_union_row_by_pack_ordinal;
    std::unordered_map<PoolIdentityKey, uint32_t, PoolIdentityKeyHash>
        m_personnel_profile_union_row_by_pack_ordinal;
    std::unordered_map<PoolIdentityKey, uint32_t, PoolIdentityKeyHash>
        m_personnel_appearance_union_row_by_pack_result;
    std::vector<ProvenanceSlot> m_crew_def_provenance_slots;
    std::unordered_map<uint16_t, SourceProvenance> m_crew_def_provenance_by_token;
    std::vector<ProvenanceSlot> m_appearance_provenance_slots;
    std::unordered_map<uint16_t, SourceProvenance> m_appearance_provenance_by_key;
    std::vector<ProvenanceSlot> m_pool_provenance_slots;
    std::unordered_map<uint16_t, SourceProvenance> m_pool_provenance_by_token;
    bool m_has_saved_provenance_hints = false;
    std::unordered_map<uint32_t, std::unordered_set<uint32_t>> m_saved_formation_side_hints;
    std::unordered_map<PoolIdentityKey, std::unordered_set<uint32_t>, PoolIdentityKeyHash>
        m_saved_vehicle_side_hints;
    std::unordered_map<PoolIdentityKey, std::unordered_set<uint32_t>, PoolIdentityKeyHash>
        m_saved_crew_template_side_hints;
    void RecomputeCrossTableNationProvenance();
};

} // namespace aio

#endif // AIO_SHADOW_TABLE_H
