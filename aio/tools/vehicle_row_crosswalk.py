#!/usr/bin/env python3
"""Field-level CMBS (0x26A8) -> CMSF2 (0x24F8) vehicle-row conversion.

Every host byte of the 0x24F8 row is covered by exactly one registry entry and
assigned one of four classes:

``source_converted``
    The value is written from the CMBS source row at the paired position.  The
    position is only used where a native consumer pair proves the same field is
    read in both programs (see ``EVIDENCE`` and ``MOBILITY_FIELDS``,
    ``CATEGORY_FIELDS``, ``KEYED_FIELDS``, ``PROPERTY_FIELDS``,
    ``STATION_FIELDS``).  Where a title-local value domain is involved the entry
    carries an explicit crosswalk gate and is *not* written on numeric equality.

``host_structural``
    The value is assigned by this generator from a declared rule (persistent
    token, proxy row index, target model alias).  It is not a source definition
    and never carries template content.  The model field is written from the
    vehicle asset export's own ``source_target_mapping.json`` (the catalog the
    pack builder copies model files and names the archive entries from), never
    from the logical source token and never from a locally assembled prefix.

+0x000 is engine-populated, not converted.  ``InstallUnionTable`` with
``write_row_index`` writes ``prefix_rows + i`` into the first dword of every
appended payload row, and the only consumer that dereferences the dword as a row
index (``FUN_00765080`` @0x007658B6 ``ADD EAX,0xc63790``) is itself in the union
retarget whitelist, so after install it indexes the private table and reaches the
row's own category block.  The generator still writes the wave-25 index where the
grade names one and, for NONE rows, the index ``vehicle_template_structural_map.py``
derives from an exact per-structure match; a row with no such evidence writes 0
and is *not* blocked on the field.  ``index_verification`` records whether that
index was checked against the rows in hand (``equivalent``, ``mismatch``,
``host_row_not_loaded``) without turning a mismatch into a blocker.

``battle_instance_state``
    +0x1F48 is produced by the host startup scan FUN_00778500.  The scan's row
    bound at 0x00778A4A stops at row 179, so a merged row is never scanned; the
    converter therefore composes the scan itself from the row's own +0x1F34 /
    +0x1F38 / +0x1F40 / +0x108 and the captured host tables, and records every
    composed slot under ``startup_pass_output.scan_dependencies``.  A slot whose
    scan input is uncaptured keeps the authored value and is reported there.

``unresolved``
    No evidenced value exists.  The bytes stay zero and the entry lists its
    dependencies.  An entry with ``blocks=True`` makes the whole row
    non-runnable; an entry with ``blocks=False`` records a field whose dependent
    consumer was not located in the checked set (the row is still emitted with
    that byte zero and the gap named).

``unknown``
    A field whose semantics are unproven, inside a host/source container that
    was otherwise paired.  When a single source cell corresponds to the host
    span, the source bytes are copied opaquely and recorded in
    ``opaque_source_entries``; a row-level host-only gap keeps its host bytes
    and carries ``status=host_only_no_single_source``.  Both are admission
    warnings, not hard blocks: the row's ``status`` and ``blocking`` describe
    only structural refusals, while ``admission_warnings`` carries the semantic
    census with its host offsets and paired source offsets.

Two runtime cross-checks run at generation time:

* every entry sourced from a field judgement is re-checked against a fresh read
  of ``aio/.tmp/NativeReadFields-20261105/Fields{A..E}.json`` (host offset,
  source offset, disposition, and that the group has judged all it declares), so
  a re-judged field blocks instead of converting with a stale pairing;
* ``apply_startup_pass`` runs the four FUN_00778500 sub-loops that the merged
  row would otherwise never see: sub-loop A (the +0x120/+0x124 0.9 fill),
  sub-loop B (angle normalisation) and sub-loop C (slot allocation / type byte)
  write their terminal values, because FUN_00778500 and CMBS FUN_0077FD90 are
  instruction-isomorphic and share every float operand; sub-loop D is composed
  from the row and the captured host tables, and only an unproven input is
  reported.

Row bytes are never copied from a host template.  The host template row is only
used to record which native row supplies the proxy index and, in the JSON, the
template bytes that a *blocked* field would have needed -- never written.

Usage:
    python aio/tools/vehicle_row_crosswalk.py --out-dir aio/.tmp/rows --token-base 8000 \
        --source-effective aio/db/derived/materialized_vehicles/cmbs_stage1.json \
        --source-export-dir aio/.tmp/unified-source-<run> \
        --vehicle-asset-mapping aio/.tmp/vehicle-full-native-20261105/assets-full/source_target_mapping.json

    # NONE-grade structural index comes from the default
    # aio/analysis/porting_wave25_vehicle_template_structural_map.json; pass
    # --structural-templates to point at a freshly generated one.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
from functools import lru_cache
import sys
from pathlib import Path
from typing import Any, Callable

import station_payload_domain

ROOT = Path(__file__).resolve().parents[2]

JUDGMENT_DIR = ROOT / "aio/.tmp/NativeReadFields-20261105"
JUDGMENT_GROUPS = ("FieldsA", "FieldsB", "FieldsC", "FieldsD", "FieldsE")


@lru_cache(maxsize=1)
def load_judgment_inputs(directory: str | None = None) -> dict[str, Any]:
    """Read the five field judgements and index them by host row offset.

    The converter integrates a judged offset only while the judgement still says
    the same thing: each write is cross-checked against a fresh read of the group
    file (host offset -> source offset + disposition) so a re-judged field is
    blocked instead of silently converted with a stale pairing.
    """
    base = Path(directory) if directory else JUDGMENT_DIR
    by_offset: dict[int, dict[str, Any]] = {}
    groups: dict[str, Any] = {}
    for group in JUDGMENT_GROUPS:
        path = base / f"{group}.json"
        record: dict[str, Any] = {"file": str(path), "loaded": False, "status": None,
                                  "field_count": 0, "open_items": 0}
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            record["error"] = f"{type(exc).__name__}: {exc}"
            groups[group] = record
            continue
        status = data.get("status")
        open_items = data.get("open_items")
        record["status"] = status if isinstance(status, str) else None
        record["open_items"] = len(open_items) if isinstance(open_items, list) else 0
        fields = data.get("fields")
        if isinstance(fields, list):
            record["field_count"] = len(fields)
            record["loaded"] = True
            judged = 0
            for field in fields:
                if not isinstance(field, dict):
                    continue
                if isinstance(field.get("disposition"), str) and isinstance(field.get("tier"), str):
                    judged += 1
                raw = field.get("host_offset")
                try:
                    offset = int(str(raw).strip(), 16)
                except (TypeError, ValueError):
                    continue
                by_offset[offset] = {
                    "group": group,
                    "disposition": field.get("disposition"),
                    "source_offset": field.get("source_offset"),
                    "tier": field.get("tier"),
                    "status": record["status"],
                }
            record["judged_fields"] = judged
            record["ready"] = bool(fields) and judged == len(fields)
        groups[group] = record
    return {"groups": groups, "by_offset": by_offset}


HOST_ROW_SIZE = 0x24F8
SOURCE_ROW_SIZE = 0x26A8
ROW_SHIFT = 0xD8

HOST_TABLE_BASE_VA = 0x00C63610
HOST_ROW_COUNT = 180

# The station consumers index the class-field base (physical +0x04), but a
# descriptor *row* is the id-first physical 28 bytes: id at +0x00, 24-byte
# consumer payload at +0x04.  A 28-byte read from the class base is a shifted
# window whose last four bytes are the NEXT row's id, so row reads and row
# comparisons start at the physical base instead.
HOST_DESCRIPTOR_PHYSICAL_TABLE_VA = 0x00B8E770
SOURCE_DESCRIPTOR_PHYSICAL_TABLE_VA = 0x00B94E40
HOST_CLASS_DISPATCH_VA = 0x00B8FE44
SOURCE_CLASS_DISPATCH_VA = 0x00B93EF4
DESCRIPTOR_STRIDE = 0x1C
DESCRIPTOR_ROW_COUNT = 109
# Source extent read and verified by source_station_records: ids 0..78; the
# next domain's zero sentinel at 0x00B956E4 is not row 79.
SOURCE_DESCRIPTOR_ROW_COUNT = 79

# HeavyWeapon / primary physical rows (wave67 correction, confirmed by the
# primary-record owner's live listing).  0x00BF3E9C / 0x00BFAA0C are interior
# windows at row+0x15C, not table origins.  A class-1 station descriptor's
# payload is a title-local ordinal in this table, so the descriptor mapping is
# only accepted together with the owner's key/gate/row binding.
SOURCE_PRIMARY_ROW0_VA = 0x00BFA8B0
SOURCE_PRIMARY_ROW_COUNT = 56
SOURCE_PRIMARY_STRIDE = 0x2D8
HOST_PRIMARY_ROW0_VA = 0x00BF3D40
HOST_PRIMARY_ROW_COUNT = 118
HOST_PRIMARY_STRIDE = 0x200
HOST_PRIMARY_ROW_BYTES = HOST_PRIMARY_STRIDE
PRIMARY_BINDINGS_SCHEMA = "aio.primary-native-row-bindings.v1"

# Reference band a vehicle row's station key / cross-station reference carries
# when the source descriptor resolved to a prepared private descriptor row
# (schema aio.station-private-descriptors.v2).  The runtime union installer
# resolves base+ordinal to the final descriptor index before any descriptor
# consumer reads the field; a band value without a matching private row is an
# error, never a native-index fallback.  Mirrors the Ammo +0x14 private
# descriptor reference (ammo_row_crosswalk.PRIVATE_DESCRIPTOR_REFERENCE_BASE).
PRIVATE_STATION_DESCRIPTOR_REFERENCE_BASE = 0x41000000

# Classes the private station document may carry.  Class 11 (APS) rows keep the
# source payload verbatim and select a proven parameter row; class 1
# (primary-selector) rows replace the payload DWORD's low 16 bits with the
# primary producer's reference tag, which the exact tag resolver maps to the
# physical primary ordinal before the class-1 factory stores +0x5C; class 14
# (scalar magnitude) rows keep the source payload verbatim because the only
# class-14 consumer (host FUN_00788810 @0x00788A88, source mirror FUN_007902B0
# @0x00790528) reads it as a load/weight magnitude, floors it at 2000 and
# compares it with 22800.0 -- never as an index or a reference.
STATION_PRIVATE_APS_CLASS = 11
STATION_PRIVATE_CLASS1_CLASS = 1
STATION_PRIVATE_CLASS2_CLASS = 2
STATION_PRIVATE_CLASS3_CLASS = 3
STATION_PRIVATE_CLASS5_CLASS = 5
STATION_PRIVATE_CLASS12_CLASS = 12
STATION_PRIVATE_CLASS14_CLASS = 14
# Classes whose descriptor payload is an index into a captured title-local
# table.  Their 22-byte descriptor equality outside the low 16 payload bits is
# not an identity; station_payload_domain resolves the consumer domain.
STATION_PAYLOAD_DOMAIN_CLASSES = (3, 5, 12)
STATION_PRIVATE_C3_SEMANTICS = "mortar_profile_reference"
STATION_PRIVATE_C3_TRANSFORM = (
    "source 24 bytes with the unaligned +0x0E DWORD replaced by "
    "0x4D000000|source_profile_id; the runtime profile union binds it to the "
    "assigned dense profile row")
STATION_PRIVATE_C3_PROFILE_REFERENCE_BASE = (
    station_payload_domain.CLASS3_PROFILE_REFERENCE_BASE)
STATION_PRIVATE_C3_PROFILE_REFERENCE_MASK = (
    station_payload_domain.CLASS3_PROFILE_REFERENCE_MASK)
STATION_PRIVATE_C14_SEMANTICS = "scalar_magnitude"
STATION_PRIVATE_C14_TRANSFORM = "verbatim"
STATION_PRIVATE_C14_SOURCE_CONSUMER_VA = "0x00790528"
STATION_PRIVATE_C14_HOST_CONSUMER_VA = "0x00788A88"
# The class-2 payload DWORD's position inside the 24-byte consumer payload (the
# unaligned physical +0x12 DWORD).  The source bytes hold a source smallarm id;
# the installed row holds the same-run smallarm union's dense index of that id's
# row, and no other payload byte moves.
STATION_PRIVATE_C2_DWORD_OFFSET = 0x0E
STATION_PRIVATE_C2_BINDING_FIELDS = (
    "source_smallarm_id", "target_smallarm_union_row", "union_entry_count")
STATION_PRIVATE_CLASSES = (STATION_PRIVATE_CLASS1_CLASS,
                           STATION_PRIVATE_CLASS2_CLASS,
                           STATION_PRIVATE_CLASS3_CLASS,
                           STATION_PRIVATE_CLASS5_CLASS,
                           STATION_PRIVATE_CLASS12_CLASS,
                           STATION_PRIVATE_APS_CLASS,
                           STATION_PRIVATE_CLASS14_CLASS)
# The native smallarm table has 31 rows; produced rows start at that dense
# index.  A class-2 binding must name a produced row in [31, entry_count).
STATION_PRIVATE_C2_NATIVE_UNION_ROWS = 31
PRIMARY_REFERENCE_TAG_BASE = 0x8000
PRIMARY_REFERENCE_ANCHOR_ORDINAL = 118
PRIMARY_REFERENCE_TAG_MAX = 0xFFFF
PRIMARY_PRIVATE_ROW_BYTES = 0x200
PRIMARY_PRIVATE_ROW_ORDINAL_OFFSET = 0x00
PRIMARY_PRIVATE_ROW_KEY_OFFSET = 0x04
PRIMARY_PRIVATE_ROW_KEY_MAX = 0x7FFF
PRIMARY_PRIVATE_ROW_GATE_OFFSET = 0x180
CLASS1_BINDING_STATUS_PRIVATE = "private_row"
STATION_PAYLOAD_DWORD_OFFSET_IN_PAYLOAD = 0x0E

HOST_CATEGORY_LOOKUP_VA = 0x00B8D9CC
SOURCE_CATEGORY_LOOKUP_VA = 0x00B8469C
CATEGORY_LOOKUP_STRIDE = 0x2C

VEHICLE_TOKEN_MIN = 1
VEHICLE_TOKEN_MAX = 0x7FFF

DEFAULT_SOURCE_EXE = Path("cmbs_unpacked.exe")
DEFAULT_HOST_EXE = Path("CM Shock Force 2.exe")
# The source *effective* initialization result (FUN_0073CF70 applied).  It is a
# separate stage from the raw table bytes and is never substituted by them: the
# raw rows come from the canonical unified source export (--source-export-dir)
# and are verified against this document's own raw_hex.
DEFAULT_SOURCE_EFFECTIVE = ROOT / "aio/db/derived/materialized_vehicles/cmbs_stage1.json"
DEFAULT_TEMPLATE_GRADES = ROOT / "aio/analysis/porting_wave25_vehicle_template_grades.json"
# NONE-graded vehicles are searched for a structurally equivalent host row by
# vehicle_template_structural_map.py; only a *unique* equivalence on the
# classification-walk operands becomes a template index.
DEFAULT_STRUCTURAL_TEMPLATES = (
    ROOT / "aio/analysis/porting_wave25_vehicle_template_structural_map.json"
)
DEFAULT_DESC_CROSSWALK = ROOT / "aio/analysis/porting_wave25_station_desc_crosswalk.json"
DEFAULT_ASSET_VERIFICATION = ROOT / "aio/.tmp/vehicle-full-native-20261105/verification.json"
# The materialized vehicle asset export is the target-name authority for row
# +0x2482, and it has no default: a fixed path would pin one run's export (the
# 2026-11-05 export predates BRDM-2 and the token join) as if it were the
# source of truth for every conversion.  Callers pass the export directory the
# pack ships from, and the row is refused when no identity is published.
DEFAULT_VEHICLE_ASSET_MAPPING = None
DEFAULT_REF_MAP = ROOT / "aio/analysis/porting_wave4_host_vehicle_fields.json"

# ---------------------------------------------------------------------------
# Native consumer evidence (both programs; function addresses are image VAs)
# ---------------------------------------------------------------------------

EVIDENCE = {
    "carried_weapons": {
        "host": ["FUN_00757F60: two 8B records at row+0x2472/+0x247A; kind 1 calls FUN_005BEA30(...,0,4)"],
        "source": ["FUN_0075FC10: two 8B records at row+0x254A/+0x2552; kind 1 calls FUN_005C4D40(...,0,4)"],
        "note": ("u32 kind, s16 weapon_id, s16 count. A zero id/count terminates the array. "
                 "Kind 1 indexes the installed SmallArm union, not Ammo or station descriptors. "
                 "See aio/analysis/vehicle_weapon_mount_spawn_dataflow_20261117.md §2.2."),
    },
    "host_row_self_index": {
        "host": ["FUN_00765080 @0x007658C0  C63790 + *row[+0x000]*24F8 (category walk of the row named by its own +0x000)"],
        "source": ["FUN_0076CCF0 @0x0076D083  C4F278 + *row[+0x000]*26A8"],
        "note": "Proxy index for native-table consumers. Not a source definition.",
    },
    "persistent_token": {
        "host": [
            "FUN_007291F0 @0x007291F2..0x00729202  C63614 + idx*24F8 token compare",
            "FUN_00750450 @0x00750959..0x0075097C  stream token -> row index",
            "FUN_00727A60 @0x00727AEA..0x00727AFC  row+4 word serialized",
        ],
        "source": [
            "CMBS persistent token at row+0x004 (cmbs_vehicles.json persistent_token, consumers FUN_00730AC0/FUN_00731B60)",
        ],
        "note": "AIO allocates the value; the loader validates [1,0x7FFF].",
    },
    "mobility": {
        "host": [
            "FUN_00765080 @0x0076671C  row[+0x10C] clamp 4..300, /30",
            "FUN_00765080 @0x007666FB..0x0076671C  row[+0x150], row[+0x154], row[+0x158], row[+0x15C]",
            "FUN_00765080 @0x0076613E..0x007661C8  row[+0x13A] (FUN_00503960 step 0.2), row[+0x13E] branch 1.05/0.9",
            "FUN_006FEE90 @0x006FF160..0x006FF1D8  row[+0x10C], [+0x114], [+0x118], [+0x11C]",
            "FUN_0051F040 @0x0051F040..0x0051F095  row[+0x158], [+0x15C] positive gate",
            "FUN_0074F4C0 @0x0074F608  row[+0x142] -> Spottable base",
        ],
        "source": [
            "FUN_0076CCF0 mirrors every listed host read at source+0xD8 (C4F200..C4F254, C4F294 loop)",
            "FUN_00707610 @0x007078E0..0x00707960  source[+0x1E4] (paired interaction consumer)",
            "FUN_00757750 @0x00757750  source[+0x21A]",
        ],
        "note": "Host +0x108..+0x15C <-> source +0x1E0..+0x234 (uniform 0xD8 shift).",
    },
    # The row-local quotient +0x16C / +0x168 (and its +0x170 factor) is read by a
    # consumer outside the FUN_00765080 / FUN_0076CCF0 family walk above, so the
    # +0x108..+0x15C note does not cover it.  The pairing is established by nine
    # same-expression instruction pairs inside the cross-title twin functions
    # (host FUN_0076E270 / CMBS FUN_00775A50): identical operand shapes at the
    # same expression position, displacement always 0xD8 apart, and the row
    # pointer comes from [obj+0x10C] on both sides.  Only the expression role is
    # established - the physical unit of the value is not.
    "fx_factor_index": {
        "host": [
            "FUN_007763E0 @0x00776444  MOV EAX,[ECX+0x164]",
            "FUN_007763E0 @0x00776456  LEA EAX,[EAX+EAX*2] (index*3)",
            "FUN_007763E0 @0x00776465  MULSS XMM1,[EAX*4+0xB8F364] (stride 0xC; third dword type unproven)",
            "FUN_0077F200 @0x0077FE56  MOVSS xmm0,[EAX*4+0xB8F360] -> CVTPS2PD -> MULSD (other array view)",
        ],
        "source": [
            "CMBS FUN_0077DBF0 @0x0077DC54 / 0x0077DC66 / 0x0077DC75  the host +0x164 instructions "
            "with +0x23C and the source arrays 0xB94B48 / 0xB94B44",
            "CMBS FUN_00786AD0 @0x0078772F  the same instructions with 0xB94B44",
        ],
        "note": ("Both factor arrays are byte-identical for indices 0..3 (54 B and 50 B) and differ "
                 "from index 4 on, so 0..3 is the proven domain; the index is copied unchanged and "
                 "the row is blocked outside that domain rather than writing an index into the "
                 "wrong array entry."),
    },
    "fx_index_remap": {
        "host": [
            "FUN_007874F0 (1866 B) mode 0 MOV EDX,[EAX+0x174] @0x007875F2, mode 1 MOV EDX,[EAX+0x178] @0x00787605",
            "then index*0x3C into the record table at 0x00B2CE5C",
        ],
        "source": [
            "CMBS FUN_0078EF90 (1866 B) mode 0 MOV EDX,[EAX+0x24C] @0x0078F092, mode 1 MOV EDX,[EAX+0x250] @0x0078F0A5",
            "then index*0x3C into the record table at 0x00B7D4AC",
        ],
        "note": ("The two tables hold the same record names in a different order (host 25 name-bearing "
                 "records, source 15), so the field is an index into a title-local table and is "
                 "remapped by exact NUL-terminated record name (the terminated text inside the 0x30 "
                 "bytes that remain in the record; no fixed field width is assumed).  The mapping "
                 "reproduced here equals "
                 "aio/.tmp/Wave30-20261106/adjacent-fields/fx_index_crosswalk.json entry for entry "
                 "(0:0,1:1,2:2,3:5,4:6,5:7,6:8,7:9,8:10,9:11,10:12,11:13,12:14,13:15,14:24).  An "
                 "index with no same-named host record blocks the row.  The consumed record content "
                 "is the host title's own definition; 'flames' differs (host f32 260.0 vs CMBS "
                 "300.0), which is host-definition reuse, not an identical port."),
    },
    "mobility_quotient": {
        "host": [
            "FUN_0076E270 @0x0076E2CC / 0x0076E5EB / 0x0076E735  MOVSS from [row+0x16C] (dividend)",
            "FUN_0076E270 @0x0076E2DA / 0x0076E609 / 0x0076E748  DIVSS [row+0x168] into that value",
            "FUN_0076E270 @0x0076E2F9 / 0x0076E625 / 0x0076E770  MULSS [row+0x170]",
        ],
        "source": [
            "CMBS FUN_00775A50 @0x00775AAC / 0x00775DCB / 0x00775F15  the same MOVSS from [row+0x244]",
            "CMBS FUN_00775A50 @0x00775ABA / 0x00775DE9 / 0x00775F28  the same DIVSS [row+0x240]",
            "CMBS FUN_00775A50 @0x00775AD9 / 0x00775E05 / 0x00775F50  the same MULSS [row+0x248]",
        ],
        "note": ("Host +0x16C <-> source +0x244 (also +0x168 <-> +0x240 and +0x170 <-> +0x248): nine "
                 "same-expression pairs in the twin functions, constant 0xD8 displacement, row "
                 "pointer [obj+0x10C] on both sides.  The field is per-row data copied verbatim: "
                 "source 0 is written as 0.  In FUN_0076E270 the quotient [row+0x16C]/[row+0x168] is "
                 "the divisor of a 0.5 scalar that the function itself derives from the unit's own "
                 "vector (FUN_004E44B0 sqrt result); the physical unit of these three fields is not "
                 "established.  A 0 dividend therefore yields a 0 quotient and the following "
                 "division is non-finite - for any row this consumer runs on, whichever row "
                 "supplies a 0.  Whether a given 0 row reaches FUN_0076E270 is not established per "
                 "row (3 of 180 host rows and 1 of 89 source rows hold 0), so the field is copied, "
                 "never gated, clamped or taken from another row's value."),
    },
    "category": {
        "host": [
            "FUN_00782640 @0x00782842..0x00782864  *rec == requested class (14 x 0x44 at +0x180)",
            "FUN_00782640 @0x007828B1..0x007828C3  rec[+0x04] byte vs category subkey",
            "FUN_00782640 @0x00782A2A  rec[+0x0C] *0x2C -> 0xB8D9CC/+4/+0xC lookup",
            "FUN_00765080 @0x007658F8..0x0076590C  rec[+0x1C]/24.0 when class==2 and subkey byte==0",
            "FUN_0076(0C70) @0x00760C70  rec[+0x10] * 0.017453292",
            "FUN_0075C320 @0x0075D2E1  row[+0x19C + n*0x44] frame consumer",
            "FUN_0075C320 @0x0075D509  row[+0x1AC + k*0x44] frame consumer",
            "FUN_0075C320 @0x0075D693  row[+0x1A4 + k*0x44] frame consumer",
            "FUN_0075C320 @0x0075D6B9  row[+0x1A0 + k*0x44] frame consumer",
            "FUN_0075C320 @0x0075DBDF  row[+0x1A8 + k*0x44] frame consumer",
        ],
        "source": [
            "FUN_0078A010 mirrors the class/subkey/mechanic reads (C4F278..C4F2D8)",
            "FUN_007688B0  source rec[+0x10] * 0.017453292 (BAE824)",
            "FUN_0076CCF0 @0x0076D72A  source rec[+0x1C]/24.0",
            "FUN_00763FA0 @0x00764FCF  row[+0x274 + n*0x44] frame consumer",
            "FUN_00763FA0 @0x0076521B  row[+0x284 + k*0x44] frame consumer",
            "FUN_00763FA0 @0x007652DD  row[+0x27C + k*0x44] frame consumer",
            "FUN_00763FA0 @0x00765303  row[+0x278 + k*0x44] frame consumer",
            "FUN_00763FA0 @0x007657A1  row[+0x280 + k*0x44] frame consumer",
            "FUN_0074F050 @0x0074F0E1  clamp base  = row[+0x190 + k*0x44]",
            "FUN_0074F050 @0x0074F0C5  clamp half  = row[+0x194 + k*0x44]",
        ],
        "note": ("Lookup table slices for the referenced mechanic ids are byte-identical in both programs. "
                 "The frame consumer pair reads category +0x1C/+0x20/+0x24/+0x28/+0x2C in both titles "
                 "with the same 0x44 stride. The class==2/subkey==0 guard belongs to the separate "
                 "/24.0 consumer and does not govern the frame reads. Conversion preserves the source "
                 "f32 values and leaves the arithmetic to the native consumers."),
    },
    "keyed": {
        "host": [
            "FUN_00782640 @0x00782CE7..0x00782D26  key rec[+0x00], byte rec[+0x04], rec[+0x06], rec[+0x0A]",
            "FUN_00782640 @0x00782D95..0x00782DE9  result rec[+0x0E], angle rec[+0x16]*0.017453292",
        ],
        "source": [
            "FUN_0078A010 mirrors at C51040 (source keyed base +0x1FFE)",
        ],
        "note": "Keyed records pair by (class, subkey) with the category record; angles are degrees in both.",
    },
    "seat_heading": {
        "host": [
            "FUN_00789970 @0x00789B03 movss xmm2,dword ptr [eax+ecx+0x548] (eax = row, ecx = ordinal*0x6E) "
            "then 0x00789B0C mulss xmm2,dword ptr [0x00BAC254] (deg->rad), added to the seat heading and wrapped to [0,2pi)",
        ],
        "source": [
            "CMBS FUN_00791410 @0x007915CF movss xmm0,dword ptr [edx+eax*1+0x620] (:0x007915D8 x [0x00BAE824], "
            "the same 0x3C8EFA35 deg->rad constant), after the branch at 0x007915AC "
            "cmp byte ptr [ecx*2+0x00B940DC],0 (table byte index = dword [row+0x61C+ordinal*0x6E])",
        ],
        "note": ("FUN_0078D690 @0x0078D92E and CMBS FUN_007951C0 @0x0079545E reach the pair as the same "
                 "end-of-loop call, so the seat ordinal and the row are the same object in both titles. "
                 "Both read f32 degrees and convert with the degree-to-radian constant, so the value domain "
                 "is the raw copy and no conversion is applied by this crosswalk; source key 12 keeps the "
                 "static table byte 0 for CMBS 47 ordinal 3..6, so that branch reads the row angle "
                 "(90/270/90/270) while the installed host row reads 0. all source values are "
                 "copied verbatim"),
    },
    "property": {
        "host": [
            "FUN_00765080 @0x00765330..0x00765413  zero-terminated 31 x 0x6E walk at +0x538",
            "FUN_007608F0 @0x00760A2A..0x00760A74  property rec[+0x00], rec[+0x04] vs station +0x40/+0x44",
        ],
        "source": [
            "FUN_0076CCF0 @0x0076D410..0x0076D43B  mirrored walk at +0x610",
            "FUN_0075F8A0 counterpart station scan",
        ],
        "note": "Record prefix (key/subkey) is the station-matching domain; the six ids at +0x2A/+0x2E/+0x3C/+0x40/+0x52/+0x56 are armor/material ids consumed through the `material` chain.",
    },
    "material": {
        "host": [
            "FUN_00765080 @0x007651BC..0x007651EB  SHL id,4 -> [0xB8F8FC+id*0x10] -> *9 -> [0xADD78C+r*0x24] -> *7 -> byte[0xA8ACE8+i*0x1C+0x04], float[0xA8ACE8+i*0x1C+0x0C]",
            "FUN_00765080 @0x00765226, 0x00765286, 0x007652E6, 0x00765346, 0x007653A6  same chain for property +0x2A/+0x2E/+0x3C/+0x40/+0x52/+0x56",
            "secondary record getter 0x005BFE30 reads +0x00..+0x14; 0x006B8470 reads +0x18/+0x1C",
            "tertiary record readers: 0x006B0390 byte +0x00, 0x006BE260 byte +0x08, 0x006B8100 byte +0x10",
        ],
        "source": [
            "FUN_0076CCF0 @0x0076CE34..0x0076CE5B  identical instruction shape on 0xB9449C / 0xA9BD0C / 0xAEFFA8 / 0xAEFFB0 (six repetitions at 0x76CE34,0x76CE96,0x76CEF6,0x76CF56,0x76CFB6,0x76D016)",
            "secondary record getter 0x005C61C0 reads +0x00..+0x14; 0x006C06C0 reads +0x18/+0x1C",
            "tertiary record readers: 0x006B82B0 byte +0x00, 0x006C64E0 byte +0x08, 0x006C0350 byte +0x10",
        ],
        "note": ("Both titles resolve the same id through the same three-level chain before computing "
                 "armor.  Each record has several real readers, so the compared range is the union of "
                 "them, not just the six armor-site spans: primary +0x00..+0x03 (exempt +0x04..+0x0F), "
                 "secondary +0x00..+0x1F (exempt +0x20..+0x23), tertiary +0x00..+0x13 (exempt "
                 "+0x14..+0x1B).  A difference inside a compared range blocks the row; only an exempt "
                 "tail difference is reported as non-blocking.  The tertiary base is 0xA8ACE8 / "
                 "0xAEFFA8 (stride 0x1C), not the consumer's +0x04/+0x08 offsets."),
    },
    "station": {
        "host": [
            "FUN_00765080 @0x007657A0  station[+0x00] -> descriptor 0xB8E774+id*0x1C class switch",
            "FUN_007608F0 @0x00760907..0x007609B2  entity+0x10C row pointer, station +0x00, +0x40, +0x44, +0x46, +0x4E, +0x52",
            "FUN_0074F4C0 @0x0074FE15..0x0074FE79  station +0x00 (==0x6A check), +0x06 == 4, byte +0x0A",
            "FUN_00760740 / FUN_007606E0  Sub[3] loop at +0x40+j*0x0E (j=0..2: key +0x00, subkey +0x04, first zero terminates)",
            "FUN_00789680 @0x007897A0  reads sub[1].cond (+0x54) after sub[1].key/subkey (+0x4E/+0x52) match",
            "FUN_0077E2A0 @0x0077E516/1D & FUN_0077F200 @0x0077F394  read u32 station+0x10 -> 9x9 matrix 0x00B90550 & tier table 0x00B903E0",
            "0x0077E809  reads f32 station+0x18 (COMISS 0.0)",
            "FUN_00765080 @0x007657CB & FUN_00788810 @0x007889EA  read f32 station+0x6A (divisor when != 0.0)",
            "FUN_00766B40 @0x00766B5A, FUN_00763450, FUN_0078DD50, 0x0055F464  read u8 station+0x6E (independent of +0x6F)",
            "FUN_00783D00 @0x00783D5B  reads u8 station+0x6F (independent of +0x6E)",
            "FUN_005B75B0 & FUN_00761AD0  read f32 station+0x70 and u8 station+0x74",
        ],
        "source": [
            "FUN_0076CCF0 @0x0076D5D8..0x0076D667  mirrored station walk at +0x16C6",
            "FUN_007583F0 @0x00758F80  source station dispatch",
            "FUN_00768380 / FUN_00768320  Sub[3] loop at +0x40+j*0x0E (j=0..2)",
            "FUN_00791120 @0x00791240  reads sub[1].cond (+0x54)",
            "FUN_00785B70 @0x00785DE9/F0 & FUN_00786AD0 @0x00786C64  read u32 station+0x10 -> 0x00B957B0 (9x9, 0B diff vs host) & 0x00B956F0",
            "0x007860D9  reads f32 station+0x18 (COMISS 0.0)",
            "FUN_0076CCF0 @0x0076D43B & FUN_007902B0 @0x0079048A  read f32 station+0x6A",
            "FUN_0076E7B0, FUN_0076B0C0, FUN_00795880, 0x00565606  read u8 station+0x6E",
            "FUN_0078B6C0 @0x0078B71B  reads u8 station+0x6F",
            "FUN_005BD750 & FUN_00769740  read f32 station+0x70 and u8 station+0x74",
        ],
        "note": "Descriptor id and descriptor payload are title-local; mapping requires content-matched crosswalk evidence. Sub[2].cond (+0x62) has no verified consumer anchor and stays unknown.",
    },
    "smoke_seed": {
        "host": [
            "FUN_00758D90 @0x007590C0 MOVZX ECX,word [ESI+0x2438]; 0x007590C7 TEST CX,CX; 0x007590CA JLE (non-positive is skipped)",
            "FUN_00758D90 @0x007590CC MOV EAX,dword [ESI+0x2434] (the map key)",
            "FUN_00758D90 @0x007590DC MOV word [EBP-0x1C],CX; 0x007590E7 CALL 0x0076AC50 with ECX=[EBX+0x2A4] (insert key->count)",
            "FUN_00757B80 @0x00757CD4 LEA EAX,[EDI+0xB8F454] and 0x00757CF1 MOV EAX,[EDI+0xB8F454] ('+0x00 Grenade key') look the same map up by the bound class-5 pool row, then 0x00757D27 writes station+8",
            "new vehicles seed through 0x0074FB00, then 0x0074FB0C -> 0x00751CF0 -> 0x00757B80",
        ],
        "source": [
            "FUN_00760A60 @0x00760D90 MOVZX ECX,word [ESI+0x2510]; 0x00760D97 TEST CX,CX; 0x00760D9A JLE",
            "FUN_00760A60 @0x00760D9C MOV EAX,dword [ESI+0x250C]; 0x00760DAC MOV word [EBP-0x1C],CX",
            "the source instructions are shape-identical to the host pair, so the count is "
            "copied verbatim and the key is lowered to the installed Grenade union row",
        ],
        "note": ("The pair is the vehicle's default smoke load: a signed16 count at +0x2510/+0x2438 "
                 "and a Grenade identity at +0x250C/+0x2434. FUN_0076AC50 inserts +0x2434 "
                 "unchanged as the veh+0x2A4 map key (FUN_00501BF0 only lower_bounds on the "
                 "dword), and FUN_00757B80 @0x00757CC8 looks that map up with the class-5 pool "
                 "row's +0x00, so the two values must be equal. The pool row's +0x00 is written "
                 "by grenade_class5_pool_union.cpp from GrenadeTableUnion::ResolveInstalledRow, "
                 "so the vehicle row carries that resolved installed row - the source identity "
                 "is never the row value, never an Ammo id, never a pool row, and never a "
                 "literal. The count keeps its native signed16 domain: zero and negative values "
                 "are written unchanged, because the consumer's TEST/JLE already skips them."),
    },
    "inventory": {
        "host": [
            "FUN_00765080 @0x00765A03..0x00765A56  seven (id,count) pairs at +0x23C4 and seven at +0x243A",
        ],
        "source": [
            "FUN_0076CCF0 mirrors at +0x249C and +0x2512",
        ],
        "note": "Ammo ids are title-local (measured shift on shared vehicles, e.g. 306->312); counts are source definitions in their own right but only meaningful with a mapped id, so a count is blocked solely when its own slot id is.",
    },
    "model_token": {
        "host": [
            "FUN_006CD770 references row+0x2482 (model/collision asset token)",
            "FUN_00735200 @0x007352F0..0x0073530D  writes 48-byte token window at row+0x2482",
        ],
        "source": [
            "FUN_0073CF70 @0x0073D060..0x0073D07D  writes 48-byte token window at row+0x255A",
        ],
        "note": ("Value is the materialized target model name (basename stem) taken from the "
                 "vehicle asset export's source_target_mapping.json for this source model token; "
                 "the logical source token at source +0x255A stays in the row document as the "
                 "source identity and is never written to the host field."),
    },
    "crew_posture": {
        "host": [
            "FUN_007630A0 @0x007630A0..0x007632E0 / FUN_00763070 @0x00763070 (property +0x32/+0x36/+0x44/+0x48/+0x4C/+0x5A/+0x5E, station +0x4A/+0x58/+0x66, slot +0x0A/+0x0E)",
            "FUN_006C4A70 @0x006C4A70..0x006C5100 cases 0..0x25 (37) and animation table 0x00E04768..0x00E04DF8 (stride 0x38, 30 entries prop_val=8..37; enum 29 inserts 'standing-in-hatch-tight-russian')",
        ],
        "source": [
            "FUN_0076AD10 @0x0076AD10 / FUN_0076ACE0 @0x0076ACE0 (identical offsets relative to property +0x610, station +0x16C6, slot +0x1362)",
            "FUN_006CCE10 @0x006CCE10 cases 0..0x24 (36) and animation table 0x00D26F18..0x00D27538 (stride 0x38, 29 entries prop_val=8..36)",
        ],
        "note": ("Values 0..28 map 1-to-1 (anim[0..20] = 8..28 are byte-identical across titles); "
                 "CMBS values 29..36 shift by +1 to 30..37 because CMSF2 inserted enum 29 "
                 "('standing-in-hatch-tight-russian'). Values above 36 are refused."),
    },
    "judged_fieldsA": {
        "host": [
            "aio/.tmp/NativeReadFields-20261105/FieldsA.json (status complete): +0x00F0 six read sites FUN_00581FF0/FUN_00582350/FUN_005832E0/FUN_005CA2C0/FUN_00724850/FUN_00725DF0",
        ],
        "source": [
            "Six mirrored CMBS sites FUN_00587D10/FUN_00588060/FUN_00589010/FUN_005D06B0/FUN_0072D260/FUN_0072E7F0 read source +0x01C8",
        ],
        "note": "Offset pairing VERIFIED by the one-for-one consumer mirror; the packed two-nibble meaning is recorded INFERRED by the judgement, so the row is marked INFERRED.",
    },
    "name_id_group": {
        "host": [
            "FieldsA name_id_group: +0x00F4..+0x0104 (host row19 1559/2328/0/1735/1683) read at 0x00C8F56C..0x00C8F580",
            "FieldsA: host gate FUN_005832E0 @0x5833B7 CMP dword [ECX+0xC63704],0",
            "FieldsB +0x0100/+0x0104: 0x34-stride runtime 'name' record vector via [[0x00E54A94]+0x110]+0x38, key literal 'name'; negative => no override, 0 => default slot from [mapnode+0x40]",
        ],
        "source": [
            "FieldsA: source +0x01CC..+0x01DC read at 0x00C6E874 via FUN_00589010 @0x5890E4",
            "Parser r7 resolves the same range as 'Indices into strings.txt Name dictionary' (1462 -> M1128, 2212 -> Stryker, 1635 -> Mobile Gun System, 1584 -> MGS)",
        ],
        "note": ("Name ids are title-local dictionary ordinals, so they are remapped through the aio.cmbs.name-namespace catalog "
                 "(materialize_cmbs_names.build_name_namespace): exact complete-block matches reuse the existing host ordinal, "
                 "everything else uses the prepared appended ordinal and makes the row depend on z_aio_cmbs_names.brz. "
                 "Never copied numerically."),
    },
    "judged_fieldsB": {
        "host": [
            "FieldsB: +0x2384 is the first of 16 grid dwords; FUN_006D0EB0 @0x6D106F forms row+0x2384, reads it in a 4x4 loop (+4 per element to +0x23C3) and indexes [0x00E58B10]+0xB1A8",
        ],
        "source": [
            "FieldsB: FUN_006D9350 @0x006D950F forms source row+0x245C with the same loop bounds and indexes [0x00D7B6B4]+0xB27C",
        ],
        "note": "Both image tables start with the same five glyphs ('def poor'..'def excellent'), so indices 0..4 transfer unchanged; index >=5 has a different table tail per title and blocks the row instead of being shifted.",
    },
    "judged_fieldsC": {
        "host": [
            "FieldsC: +0x0139/+0x0160/+0x0168/+0x0170 read sites FUN_00755DF0, FUN_00725910, FUN_006CEED0 (three twin pairs with identical instruction offsets)",
        ],
        "source": [
            "FieldsC: mirrored sites in FUN_0075DB10, FUN_0072E310, FUN_006D7370 at source +0x0211/+0x0238/+0x0240/+0x0248; both images write only +0x120/+0x124, never these four",
        ],
        "note": "Static per-row definitions in both titles; access counts per field are identical across titles, so the +0xD8 pairing is structural.",
    },
    "judged_fieldsD": {
        "host": [
            "FieldsD: FUN_00778500 is instruction-isomorphic (351 instructions) with CMBS FUN_0077FD90; the twins' own operands give +0x198<->+0x270, +0x560<->+0x638, +0x128A<->+0x1362, +0x1F48<->+0x2020",
        ],
        "source": [
            "FieldsD: source values read from the parser r7 record for source_index=13",
        ],
        "note": "Both twins are the same one-shot startup pass; slot-array bounds, station-property extents and the category selector agree in both.",
    },
    "judged_fieldsE": {
        "host": [
            "FieldsE: FUN_0074E090 body (the reads live in FUN_0074E090's shared continuation block; 0x74E1D5 is a mid-function entry, not a function head) and FUN_00782640 for +0x2374",
            "FieldsE per-seat: FUN_0074E5F0 computes edi = row + byte[obj+0x92]*0x6E once and reads [edi+0x544]/[edi+0x56A]/[edi+0x57C]/[edi+0x592] at 0x0074E63C/0x0074E716/0x0074E71F/0x0074E661 and 0x0074E72F; FUN_0074E090's tail reads the same three through [edi+ebp+0x00C63B54/7A/8C] with ebp = seatIdx*0x6E and passes each to FUN_0074DCE0, which returns immediately when the value is non-zero",
        ],
        "source": [
            "FieldsE: CMBS twins FUN_00756455 (mid-function entry 0x756455 in FUN_00756310) and FUN_0078A010 read source +0x061C/+0x0642/+0x0654/+0x066A/+0x244C",
            "FieldsE per-seat: CMBS FUN_00756310 has the identical site sequence at 0x007568BC/0x00756996/0x0075699F/0x007568E1 and 0x007569AF on the same edi = row + seatIdx*0x6E, i.e. +0x61C/+0x642/+0x654/+0x66A",
        ],
        "note": "Both titles read each property record at the live seat index and apply the same +0xD8 shift; the armor-angle gate table the +0x0C value selects is byte-identical in the two images. The four inputs are therefore per-seat, not property[0]-only.",
    },
    "seat_cross_reference": {
        "host": [
            "FUN_00785B93: esi = [ecx+0x10C]+0x538 (seat array) then +seatIdx*0x6E; 0x00785B75 mov edi,[esi+0x20]; 0x00785B85 imul ecx,[eax],0x24F8; 0x00785B8B add ecx,0x00C63B48; 0x00785B93 cmp [ecx],edi; 0x00785B97 mov al,[ecx+4]; 0x00785B9A cmp al,[esi+0x24]; 0x00785B9D je found; 0x00785BA0 add ecx,0x6E; bound 31",
        ],
        "source": [
            "CMBS 0x0078D555 mov edi,[esi+0x20]; 0x0078D565 imul ecx,[eax],0x26A8; 0x0078D56B add ecx,0x00C4F630; 0x0078D573 cmp [ecx],edi; 0x0078D577 mov al,[ecx+4]; 0x0078D57A cmp al,[esi+0x24]; 0x0078D57D je found; 0x0078D580 add ecx,0x6E; 0x0078D583 cmp edx,0x1F",
        ],
        "note": "The current seat's (+0x20 dword, +0x24 byte) pair is matched against every candidate seat's (+0x00, +0x04) pair to yield a seat index; both titles use the identical instruction sequence on a 0x6E stride with a 31-seat bound, so the value domain is the raw copy. 176 source seats carry a non-zero pair and 175 resolve to a real seat of the same row.",
    },
    "seat_record_words": {
        "host": [
            "FUN_00785AD0 @0x00785B54 movzx edi,BYTE PTR [esi+0x1C] with esi = [ecx+0x10C]+0x538+seatIdx*0x6E, taken when [esi+0x28] == 0xFF and byte[obj+0x94] > 0x1E; 0x00785BBF re-reads the same byte after the (+0x20,+0x24) resolver moves esi to the matched seat, so the chain walks +0x1C",
            "startup_pass sub-loop: row[base+0x1C] == 0xFF and dword[row,base+0x20] == 0 -> assign the first free 0x1C slot and write it to +0x1C; the gate reads this byte before any allocation, so a zero here makes the whole allocator unreachable",
            "FUN_007851E0 walks the same 0x6E seat array comparing each record's +0x00 dword (0x00785218 / 0x00785299 .text only); FUN_007858F0 resolves a (dword,byte) pair to a seat index and records it in the row's +0x94 byte",
        ],
        "source": [
            "CMBS 0x0078D534 movzx edi,BYTE PTR [esi+0x1C] in the same chain-walk shape as host 0x00785B54, on the 0x6E seat array at base 0x00C4F630",
        ],
        "note": ("The +0x1C/+0x1E/+0x26 words belong to the same 0x6E seat record as +0x20/+0x24 and are copied raw. "
                 "+0x1C is the slot index that both the seat-chain fallback and the startup allocator gate read; the two words are the "
                 "station/link words of that record. The band was an unresolved residual, so every converted seat carried zero and the "
                 "0xFF allocator gate never fired. Source non-zero seats in the 87 converted rows: 576 at +0x1C, 322 at +0x1E, 210 at +0x26."),
    },
    "keyed_table": {
        "host": [
            "FieldsA: FUN_005832E0 @0x583426 passes row+0x24BC to FUN_006335F0 (record stride 0x1C, selector +0x18, loop guard 'if (1 < iVar3) return' = 2 entries)",
            "FieldsA: FUN_00583640 @0x5836A9 walks every row's 0x24BC block reading selector +0x18 and the 12-byte entries",
        ],
        "source": [
            "FieldsA: FUN_00589010 @0x589154 / FUN_00589370 @0x5893D9 use source base 0xC515B4 = 0xC4F020+0x2594; FUN_0063AB70 uses record stride 0x88, selector +0x84, up to 11 entries ('if (10 < iVar4) return')",
        ],
        "note": ("Records are copied one-for-one and entries stop at the key2==0 terminator on both sides. A source record with more than the host's "
                 "2 effective entries blocks the row - the capacity difference is never resolved by truncation. Host block 0x24BC..0x24F4 = 2 records, "
                 "the trailing 4 bytes are outside any record and stay an unresolved residual."),
    },
    "slot_array": {
        "host": [
            "FieldsD: FUN_00778500 @0x7786CB and @0x778712 LEA the block (0xC6489A = 0xC63610+0x128A), step 0x1C, bound 'CMP EDX,0x1F'; type 0 marks a free slot and the pass appends {type=2, station key, u16, 9|10, 0xB|0xC}",
        ],
        "source": [
            "FieldsD: FUN_0077FD90 @0x77FF5B / @0x77FFA2 form source 0xC50382 = 0xC4F020+0x1362 with the same stride/bound and the same type-2 append",
        ],
        "sensor_chain": [
            "FieldsF: the block is the per-vehicle observation-device slot array, not an armor category. Host dispatch FUN_0075F630 @0x75F630 reads row+0x128A+i*0x1C, stops on a zero first dword, and resolves the slot through the type table; host FUN_0075F5B0 @0x75F5B0 @0x75F5BE gates activation on '0 < *(int*)(0x00B8D770 + code*0x16)' and writes the device state at this+0x13C+i*0x38; host FUN_0075F710 @0x75F710 binds the slot to a station by comparing slot+0x12 and slot+0x16 against this row's own station[0..19] array (station base 0x15EE, +0x00 descriptor id, +0x04 subkey) and then calls FUN_007608f0 (station availability gate, the Class 6 optics/seat path).",
            "FieldsF: the source twin indexes 0x00B93C40 + code*0x16 (FUN_00763260 @0x7632C2 'IMUL EDX,[EAX+ECX*4+0x1362],0x16' + 'CMP [EDX+0xB93C40],0' @0x7632D4 'JLE'), i.e. the same 0x16-stride type table and the same +0 gating field.",
            "FieldsF: the type-record region at 0x00B8D770 (host) and 0x00B93C40 (source) returns identical bytes: the transcribed 599-byte prefix of each is byte-for-byte equal (see the raw artifact), so a slot code indexes the same bytes on both titles. This is bounded to the type-record lookup; it says nothing about the rest of the 0x1C slot record or the per-title consumer context, and the raw pairing covers a 599-byte prefix of the 616-byte extent, not an independently enumerated code-to-record map.",
            "FieldsF: the slot station binding was a real remap gap and the producer now rewrites it. FUN_0075F710 @0x75F736 selects the row by 'row+0x000' and then compares the slot against the row's OWN station array: 0x00C64BFE - 0x00C63610 = 0x15EE, so the array is station[0..19] (0x76 stride, 'CMP EDX,0x14' 20 entries, 'ADD ECX,0x76'). The compared fields are unaligned slot offsets - 'MOV ESI,[EDI+0x129C]' with EDI = row+slot*0x1C is slot+0x12, 'MOV AL,[EDI+0x12A0]' is slot+0x16 - matched against station[n].descriptor_id (station base +0x00) and station[n].subkey (+0x04). They are NOT the startup writer's fields: FUN_00778500 only writes +0x00/+0x04/+0x08/+0x0A/+0x0E ('MOV dword [ECX],2' @0x7786E1, 'MOV [ECX+0x4],EAX' @0x7786EA, 'MOV [ECX+0x8],AX' @0x7786F1, 'MOV [ECX+0xA],9' @0x7786F5, 'MOV [ECX+0xE],0xB' @0x7786FC), so +0x12/+0x16 come from the source row alone. A zero reference returns 1 at 0x75F749 without searching, which covers 435 of the 449 used slots. The 14 non-zero slots (type 26, reference 56, subkey 0) each match a source station whose descriptor_id is 56 with subkey 0, and that station converts to host 80, so 'CMP ESI,[ECX]' compared 56 against 80 and could never match. The emitted row now writes the value the converted station array already carries, using one source of truth and no second mapping; offline replay over the 87 rows gives 14/14 row_station_value with no other route. A private-band station value (0x41000000|ordinal) is deliberately not written into the slot: the loader binds the station keys and both cross-station lists only, so a tag there would reach the native consumer as an index; that route is recorded as private_tag_needs_slot_reference_binder and is 0 cases in this pack.",
        ],
        "note": ("31 x 0x1C bytes are transferred as one block. The record-type alphabets are NOT shared (host 17 codes, source 16, 13 common; "
                 "6/23/25/27 CMSF2-only and 4/10/16/18 CMBS-only), so per-code meaning is unproven and the field is tier INFERRED: every row lists "
                 "the codes it carries that fall outside the proven append vocabulary {2,9,10,11,12}. What IS proven is narrower than the whole "
                 "record: the type-record region at 0x00B8D770 (host) and 0x00B93C40 (source) returns identical bytes over the "
                 "transcribed 599-byte prefix of its 616-byte extent, so a slot's code indexes the same bytes on both titles; see "
                 "sensor_chain. That establishes the type-record lookup "
                 "only. The remaining bytes of each 0x1C slot - in particular the station-reference dword at +0x129C and the subkey byte at "
                 "+0x12A0 - and the consumer context around them are judged separately in sensor_chain and are not covered by this identity. "
                 "The transfer is not truncated."),
    },
    "battle_state": {
        "host": [
            "FieldsD: FUN_00778500 @0x77875F LEA (0xC65558 = 0xC63610+0x1F48), guard 'CMP dword [EDX],0 / JG' @0x77877A, inputs +0x1F38/+0x1F34/+0x1F40 and category selector +0x108",
            "FieldsD: the pass runs once per process start - FUN_007355B0 (UserApplication constructor) calls FUN_00778500 unconditionally and has a single caller FUN_006126A0",
        ],
        "source": [
            "FieldsD: CMBS twin FUN_0077FD90 @0x77FFEF..0x78029C computes the same dword at +0x2020",
        ],
        "note": ("FieldsD: 0 is the pre-computation state, not a definition - +0x1F48 is 0 in every slot "
                 "of every row of both shipped images while the input quantity +0x1F38 is non-zero for "
                 "2637/2643 host and 1434/1436 source marked entries. The single writer is the startup "
                 "scan FUN_00778500, and its row bound at 0x00778A4A (CMP EAX,0xB4) stops at row 179, so "
                 "a merged row is never scanned and keeps 0. The row therefore records each keyed slot "
                 "whose value would come from the scan in startup_pass_output.scan_dependencies; "
                 "non-blocking per the assignment, with StartupPass owning the coverage verdict."),
    },
    "glyph_grid": {
        "host": [
            "FieldsB: FUN_006D0EB0 @0x006D10B0 MOV EAX,dword [EDI] in the 4x4 loop, EDI += 4 to +0x23C3; @0x006D10C2 index into [0x00E58B10]+0xB1A8",
        ],
        "source": [
            "FieldsB: FUN_006D9350 @0x006D9550 the same 4x4 loop over source +0x245C..+0x249B",
        ],
        "note": "Indices 0..4 are the same five glyph entries in both image tables; the tails differ, so a value >=5 blocks the row.",
    },
}

# Index-based consumers (address computed as table_base + index*stride).  Listed
# per vehicle for the routing review; NOT treated as a per-row blocker here.
# Some entries also reach the row through the pointer stored at entity +0x10C;
# where "+0x10C" appears it is that entity-side type pointer, not a row field.
INDEX_BASED_CONSUMERS = [
    {"function": "FUN_00765080", "va": "0x00765080", "entry": "0x00765178",
     "stride_expression": "C63610 + param_1*0x24F8",
     "offsets": ["+0x000", "+0x10C", "+0x124", "+0x130", "+0x13A", "+0x13E",
                 "+0x150", "+0x154", "+0x158", "+0x15C", "+0x180", "+0x19C",
                 "+0x1E0", "+0x1F26", "+0x23C4", "+0x243A"]},
    {"function": "FUN_00782640", "va": "0x00782640", "entry": "0x00782682",
     "stride_expression": "C63790 + param_2*0x24F8",
     "offsets": ["+0x180", "+0x184", "+0x18C", "+0x1F26", "+0x1F2A", "+0x1F2C",
                 "+0x1F30", "+0x1F3C", "+0x2374"]},
    {"function": "FUN_006FEE90", "va": "0x006FEE90", "entry": "0x006FF160",
     "stride_expression": "**(int**)(obj+0x10C) * 0x24F8 (value -> index)",
     "offsets": ["+0x10C", "+0x114", "+0x118", "+0x11C"]},
    {"function": "FUN_006CEED0", "va": "0x006CEED0", "entry": "0x006CF68A",
     "stride_expression": "row[+0x15C]/row[+0x10C] ratio",
     "offsets": ["+0x10C", "+0x158", "+0x15C", "+0x168", "+0x170"]},
    {"function": "FUN_0076E270", "va": "0x0076E270", "entry": "0x0076E2CC",
     "stride_expression": "row pointer from [obj+0x10C]; [row+0x16C]/[row+0x168] quotient, [row+0x170] factor",
     "offsets": ["+0x168", "+0x16C", "+0x170"]},
    {"function": "FUN_0051F040", "va": "0x0051F040", "entry": "0x0051F04A",
     "stride_expression": "C63610 + index*0x24F8",
     "offsets": ["+0x158", "+0x15C", "+0x1F26"]},
    {"function": "FUN_0074F4C0", "va": "0x0074F4C0", "entry": "0x0074F68C",
     "stride_expression": "C63610 + param_2*0x24F8",
     "offsets": ["+0x142", "+0x15EE", "+0x15F4", "+0x15F8"]},
    {"function": "FUN_00750450", "va": "0x00750450", "entry": "0x0075098D",
     "stride_expression": "C63610 + index*0x24F8",
     "offsets": ["+0x004", "+0x15EE"]},
    {"function": "FUN_007608F0", "va": "0x007608F0", "entry": "0x00760907",
     "stride_expression": "C63B48 + **(int**)(obj+0x10C)*0x24F8 (row+0x000 deref -> index)",
     "offsets": ["+0x000", "+0x15EE", "+0x15F4", "+0x15F8", "+0x1634", "+0x1664",
                 "+0x1668", "+0x538"]},
    {"function": "FUN_00724850", "va": "0x00724850", "entry": "0x00724F40",
     "stride_expression": "calls FUN_00765080(param_9) with a row index",
     "offsets": ["+0x10C", "+0x124", "+0x158", "+0x15C"]},
]

# ---------------------------------------------------------------------------
# Field tables (all offsets are row-relative)
# ---------------------------------------------------------------------------

# (host_offset, source_offset, width, encoding, name[, note])
# Everything here is row-relative.  A row is only added when a native consumer
# read of the same field exists in both programs; the note keeps the site pair.
MOBILITY_FIELDS = (
    (0x108, 0x1E0, 4, "u32", "faction_or_class_code"),
    (0x10C, 0x1E4, 4, "f32", "physical_scalar_0"),
    (0x110, 0x1E8, 4, "f32", "physical_scalar_1",
     "host FUN_00771440 @0x0077163F / CMBS FUN_00778C30 @0x00778E2F MOVSS xmm1,[reg+disp], same "
     "encoding with the 0xD8 displacement; row base MOV ESI,[EBX+0x10C] at @0x00771621 / "
     "@0x00778E11, and the next read is the declared +0x118<->+0x1F0"),
    (0x114, 0x1EC, 4, "f32", "physical_scalar_2"),
    (0x118, 0x1F0, 4, "f32", "physical_scalar_3"),
    (0x11C, 0x1F4, 4, "f32", "physical_scalar_4"),
    (0x120, 0x1F8, 4, "f32", "physical_scalar_5"),
    (0x124, 0x1FC, 4, "f32", "physical_scalar_6"),
    (0x130, 0x208, 4, "u32", "physical_index_0"),
    (0x134, 0x20C, 4, "u32", "physical_presence_dword_0",
     "host FUN_0075BED0 @0x0075BEF7 CMP dword [reg+0x134],0 / CMBS FUN_00763B40 @0x00763B67 the "
     "same at +0x20C; a nonzero value gates a virtual call, so the dword is copied verbatim "
     "(observed 0 and 2 - not a boolean)"),
    (0x138, 0x210, 1, "u8", "physical_flag_byte_0",
     "host FUN_0078F7E0 @0x007903CB CMP byte [reg+0x138],0 / CMBS FUN_00797310 @0x00797EFB at "
     "+0x210; the byte flag selects which constant pair is used"),
    (0x13A, 0x212, 4, "f32", "normalizer_scalar"),
    (0x13E, 0x216, 4, "u32", "physical_branch_code"),
    (0x142, 0x21A, 4, "u32", "constructor_scalar"),
    (0x146, 0x21E, 4, "f32", "physical_scalar_7",
     "host FUN_00771440 @0x007719D8 and FUN_0078A3C0 @0x0078A486 / CMBS FUN_00778C30 @0x007791C8 "
     "and FUN_00791E90 @0x00791F56: MOVSS followed by the same UCOMISS-against-0.0 gate"),
    (0x150, 0x228, 4, "u32", "physical_index_1"),
    (0x154, 0x22C, 4, "f32", "speed_scalar_0"),
    (0x158, 0x230, 4, "f32", "speed_scalar_1"),
    (0x15C, 0x234, 4, "f32", "speed_scalar_2"),
)

# +0x16C sits in the same scalar block but is read by FUN_0076E270 (row pointer
# [obj+0x10C]), not by the FUN_00765080 / FUN_0076CCF0 walk that MOBILITY_FIELDS
# documents.  It is therefore a separate row here instead of a MOBILITY_FIELDS
# member: the first version of this table omitted it, the byte stayed a zero
# residual, and the consumer divided by it.  (host, source, width, encoding, name)
MOBILITY_QUOTIENT_FIELDS = (
    (0x16C, 0x244, 4, "f32", "mobility_quotient_dividend"),
)
MOBILITY_QUOTIENT_NOTE = (
    "Dividend of the row-local quotient [row+0x16C] / [row+0x168] that FUN_0076E270 "
    "evaluates at three sites and uses as the divisor of the 0.5 scalar it derives from "
    "the unit's own vector (CMBS twin FUN_00775A50 reads +0x244 / +0x240 / +0x248 at the "
    "same expression positions); per-row data, source 0 stays 0, no clamp and no "
    "cross-row fallback")

# +0x164 -> +0x23C: index into a 4-entry factor array with stride 0xC.  Both
# consumer views read entry+0x00 and entry+0x04 as f32; the third dword of an
# entry is an integer 0..3 and its type is not established, so nothing is claimed
# about it.  Host 0x00B8F360/0x00B8F364 and source 0x00B94B44/0x00B94B48 hold the
# same bytes for indices 0..3 only; entry 4 already differs in both arrays, so
# the proven domain is 0..3 and every one of the 89 source rows is inside it.
FX_FACTOR_INDEX_PROVEN_MAX = 3

# +0x174 / +0x178: indices into the 0x3C-stride loop-FX record table (the record
# name starts at record+0x0C and is NUL-terminated).  The two titles order the
# records differently, so the index is remapped by exact record name, never copied.
# Counts are the name-bearing records seen in the captured tables (host 0..24,
# source 0..14); they bound the lookup, they are not claimed as a code bound.
FX_RECORD_TABLE_HOST = 0x00B2CE5C
FX_RECORD_TABLE_SOURCE = 0x00B7D4AC
FX_RECORD_STRIDE = 0x3C
FX_RECORD_NAME_OFF = 0x0C
# The name is NUL-terminated from record+0x0C; 0x30 bytes remain inside the
# record.  The longest measured name is 36 characters, but the field capacity is
# not proven, so the comparison uses the terminated text inside that window and
# never a fixed field width.
FX_RECORD_NAME_WINDOW = FX_RECORD_STRIDE - FX_RECORD_NAME_OFF
FX_RECORD_HOST_COUNT = 25
FX_RECORD_SOURCE_COUNT = 15

FX_INDEX_NOTE = (
    "Index into the 0x3C-stride loop-FX record table (host 0x00B2CE5C / CMBS 0x00B7D4AC, name at "
    "record+0x0C); the source index is remapped by exact record name, never copied.  The record's "
    "own dword+8 is that table's ordinal+1 and is not a row field.  Record content is the host "
    "title's definition: for 'flames' the host record consumes f32 260.0 where CMBS uses 300.0, so "
    "a row mapped there reuses the host sound definition instead of reproducing the CMBS one")

CATEGORY_BASE_HOST = 0x180
CATEGORY_BASE_SOURCE = 0x258
CATEGORY_STRIDE = 0x44
CATEGORY_COUNT = 14

# Crew seat array: 31 x 0x6E, role and optic dwords at +0x00/+0x04.  The property
# block starts at the same offset as the array, so these constants already exist
# below as PROPERTY_BASE_*; the seat view is named separately because it is a
# different consumer (FUN_00765080's seat walk, not the property mechanic reads).
SEAT_BASE_HOST = 0x538
SEAT_BASE_SOURCE = 0x610
SEAT_STRIDE = 0x6E
SEAT_COUNT = 31


def _classification_walk(row: bytes | bytearray, base: int) -> tuple[tuple[int, ...], tuple[bool, ...]]:
    """The exact operands of the category walk in host FUN_00765080.

    ``0x007658AE  IMUL EAX,dword ptr [EDI],0x24F8`` + ``0x007658B6 ADD EAX,0xC63790``
    name the *static* row by the passed row's ``+0x000``; the loop then reads
    ``class_key`` (dword +0x00) and, only under ``class_key == 2``, the
    ``class_subkey`` byte at +0x04 (``0x007658C7 CMP byte ptr [EAX+0x4],0``),
    stopping at 14 records or ``class_key == 0``.  Everything else in a category
    record (mechanic index, angle, init scalar) is read from the passed row, not
    from the row this index selects.
    """
    classes: list[int] = []
    subkey_zero: list[bool] = []
    for index in range(CATEGORY_COUNT):
        offset = base + index * CATEGORY_STRIDE
        class_key = struct.unpack_from("<I", row, offset)[0]
        classes.append(class_key)
        if class_key == 2:
            subkey_zero.append(row[offset + 4] == 0)
    return tuple(classes), tuple(subkey_zero)


def _seat_structure(row: bytes | bytearray, base: int) -> tuple[tuple[int, int], ...]:
    """The crew seat array the same consumer reads from the row it is called with.

    ``0x00765160 IMUL EAX,EAX,0x24F8`` / ``0x00765197 LEA ESI,[EAX+0x566]`` walk
    31 entries of 0x6E up to the first zero role at row+0x538.  A pool candidate
    passes the host-template id, so this is another structure the named row
    supplies; it is therefore part of the structural equivalence check.
    """
    seats: list[tuple[int, int]] = []
    for index in range(SEAT_COUNT):
        offset = base + index * SEAT_STRIDE
        seats.append((struct.unpack_from("<I", row, offset)[0],
                      struct.unpack_from("<I", row, offset + 4)[0]))
    while seats and seats[-1] == (0, 0):
        seats.pop()
    return tuple(seats)


KEYED_BASE_HOST = 0x1F26
KEYED_BASE_SOURCE = 0x1FFE
KEYED_STRIDE = 0x26
KEYED_COUNT = 29

PROPERTY_BASE_HOST = 0x538
PROPERTY_BASE_SOURCE = 0x610
PROPERTY_STRIDE = 0x6E
PROPERTY_COUNT = 31
PROPERTY_MECHANIC_OFFSETS = (0x2A, 0x2E, 0x3C, 0x40, 0x52, 0x56)

# Remaining unpromoted seat-availability residuals (empty once +0x62/+0x6B are promoted).
SEAT_READ_ONLY_RESIDUALS: tuple[tuple[int, int, str], ...] = ()


def _seat_residual_note(offset: int, size: int) -> str | None:
    """Reader evidence for a residual range that covers a read seat-record byte.

    Returns None when the range is outside the seat array, straddles a seat
    boundary, or covers no proven reader, so the caller keeps the generic note.
    A straddling range is left unannotated instead of being attributed to a
    guessed seat index.
    """
    seat_end = PROPERTY_BASE_HOST + PROPERTY_COUNT * PROPERTY_STRIDE
    if offset < PROPERTY_BASE_HOST or offset + size > seat_end:
        return None
    relative = (offset - PROPERTY_BASE_HOST) % PROPERTY_STRIDE
    if relative + size > PROPERTY_STRIDE:
        return None
    covered = [
        evidence
        for rel, width, evidence in SEAT_READ_ONLY_RESIDUALS
        if relative <= rel and rel + width <= relative + size
    ]
    if not covered:
        return None
    return ("no evidenced source field; the bytes stay unconverted, but a host consumer "
            "IS checked for " + "; ".join(covered) +
            " - do not read this range as evidence of an unread field")

STATION_BASE_HOST = 0x15EE
STATION_BASE_SOURCE = 0x16C6
STATION_STRIDE = 0x76
STATION_COUNT = 20
# AS-1: two cross-station reference lists of 3 {u32 id, u8 subkey, u8 pad} entries.
STATION_REF_ENTRIES = 3
STATION_REF_STRIDE = 6
STATION_REF_LIST_A = 0x1C
STATION_REF_LIST_B = 0x2E
# Sub[3]: nested 3-slot crew/posture sub-records inside each Station (stride 0x0E).
STATION_SUB_BASE = 0x40
STATION_SUB_STRIDE = 0x0E
STATION_SUB_COUNT = 3
# station+0x10 indexes a 9x9 float matrix in both titles (Host 0x00B90550, CMBS 0x00B957B0, 0x144B).
STATION_ARMOR_FACE_TABLE_MAX = 8
STATION_ARMOR_FACE_HOST_MATRIX = 0x00B90550
STATION_ARMOR_FACE_SOURCE_MATRIX = 0x00B957B0
STATION_ARMOR_FACE_MATRIX_BYTES = 0x144

_PAIRED_OPAQUE_CONTAINERS: tuple[tuple[str, int, int, int], ...] = (
    ("armor", CATEGORY_BASE_HOST, CATEGORY_BASE_SOURCE, CATEGORY_COUNT * CATEGORY_STRIDE),
    ("crew", PROPERTY_BASE_HOST, PROPERTY_BASE_SOURCE, PROPERTY_COUNT * PROPERTY_STRIDE),
    ("station", STATION_BASE_HOST, STATION_BASE_SOURCE, STATION_COUNT * STATION_STRIDE),
    ("keyed", KEYED_BASE_HOST, KEYED_BASE_SOURCE, KEYED_COUNT * KEYED_STRIDE),
)


def _paired_opaque_container(
        family: str, host_offset: int, size: int
) -> tuple[int, int, int, str] | None:
    """Return (source_offset, source_base, source_end, family) for a paired cell.

    The host span and the mapped source span must both stay inside the *same*
    declared container.  A row-level shift is deliberately not applied to
    host-only gaps, and an out-of-container result is refused rather than
    clipped.
    """
    for container_family, host_base, source_base, span in _PAIRED_OPAQUE_CONTAINERS:
        if family != container_family:
            continue
        if (host_base <= host_offset
                and host_offset + size <= host_base + span):
            source_offset = source_base + (host_offset - host_base)
            if (source_base <= source_offset
                    and source_offset + size <= source_base + span):
                return (source_offset, source_base, source_base + span,
                        container_family)
    return None


def _paired_opaque_source_offset(family: str, host_offset: int, size: int) -> int | None:
    """Return the source offset for an opaque gap inside a matched container.

    Only complete cells whose host and mapped source spans lie inside one of
    the declared host/source pairs qualify.  A row-level ``+0xD8`` delta is
    deliberately not applied: host-only gaps must never be assigned invented
    source coordinates.
    """
    found = _paired_opaque_container(family, host_offset, size)
    return found[0] if found is not None else None


INVENTORY_LISTS = (
    (0x23C4, 0x249C, "inventory_a"),
    (0x243A, 0x2512, "inventory_b"),
)
INVENTORY_SLOTS = 7
CARRIED_WEAPONS_HOST = 0x2472
CARRIED_WEAPONS_SOURCE = 0x254A
CARRIED_WEAPONS_SIZE = 16

# AS-2: the vehicle's default smoke load. FUN_00758D90 @0x007590C0/0x007590CC reads
# a signed16 count and a dword key straight out of the row and inserts them into the
# +0x2A4 map; FUN_00760A60 @0x00760D90/0x00760D9C does the same at the source offsets.
# The key is the same domain as the class-5 pool row's +0x00 (recorded by the operand
# generator as "Grenade key"): the pool binder writes the installed Grenade union row
# there, so this field must carry that installed row, not the source id.
SMOKE_SEED_HOST_KEY = 0x2434
SMOKE_SEED_HOST_COUNT = 0x2438
SMOKE_SEED_SOURCE_KEY = 0x250C
SMOKE_SEED_SOURCE_COUNT = 0x2510

MODEL_TOKEN_HOST = 0x2482
MODEL_TOKEN_SOURCE = 0x255A
MODEL_TOKEN_SIZE = 48

# Optional-part selector block immediately after the 0x30-byte model token, at the
# same distance in both programs (+0xD8 uniform shift).  Host FUN_00766D30 reads
# the count byte at 0x00767937 (MOV DL,byte ptr [EAX+0x24B2], clamped to 4 at
# 0x00767943) and indexes the int8 list at 0x00767957 (MOVSX EAX,byte ptr
# [EAX+ECX*0x1+0x24B3]); source FUN_0076E9A0 carries the identical read shape at
# 0x0076F68B / 0x0076F6A8 on +0x258A/+0x258B.  A selector that equals the atoi of
# a part name's trailing digits sets the flag byte at 0x00767966, and the append at
# 0x00767A42..0x00767A4C stores the per-part entry with that flag at entry+0x10.
# Only the five bytes these two readers address are registered; the tail
# [0x24B7,0x24BC) has no proven reader on either side and stays an unknown
# residual.
MODEL_SELECTOR_HOST = 0x24B2
MODEL_SELECTOR_SOURCE = 0x258A
MODEL_SELECTOR_SIZE = 5

# Armor/material id chain (property record +0x2A/+0x2E/+0x3C/+0x40/+0x52/+0x56).
# host  FUN_00765080 @0x007651BC..0x007651EB: id -> SHL 4 -> [0xB8F8FC+id*0x10]
#       (the primary record's first DWORD) -> *9 -> [0xADD78C+r*0x24]
#       -> *7 -> 0xA8ACE8+idx*0x1C byte +0x04 / float +0x0C
# source FUN_0076CCF0 @0x0076CE31..0x0076CE5B: identical instruction shape on
#       0xB9449C / 0xA9BD0C / 0xAEFFA8 / 0xAEFFB0
# The 0x24-byte secondary records start at 0xA9BCF4 / 0xADD774.  The consumer
# addresses 0xA9BD0C / 0xADD78C are the record's +0x18 DWORD, which selects the
# tertiary record.
#
# Every record in this chain has *several* real consumers, so "title-local" is
# only true for the byte ranges no reviewed getter reads:
#   * primary 0x10-byte record: the six armor sites read +0x00..+0x03; the rest
#     (+0x04..+0x0F) is exempt.
#   * secondary 0x24-byte record: the getter host 0x005BFE30 / source 0x005C61C0
#     reads +0x00..+0x14, and host 0x006B8470 / source 0x006C06C0 reads +0x18 and
#     +0x1C; only +0x20..+0x23 is exempt.
#   * tertiary 0x1C-byte record (host base 0xA8ACE8 / source 0xAEFFA8): byte
#     getter host 0x006B0390 / source 0x006B82B0 reads +0x00, host 0x006BE260 /
#     source 0x006C64E0 reads +0x08, host 0x006B8100 / source 0x006C0350 reads
#     +0x10, and the armor sites read the float at +0x0C; +0x00..+0x13 is
#     therefore compared and only +0x14..+0x1B is exempt.
MATERIAL_PRIMARY_HOST = 0x00B8F8FC
MATERIAL_PRIMARY_SOURCE = 0x00B9449C
MATERIAL_PRIMARY_STRIDE = 0x10
MATERIAL_PRIMARY_COMPARED_BYTES = range(0x00, 0x04)
MATERIAL_SECONDARY_ROW_HOST = 0x00ADD774
MATERIAL_SECONDARY_ROW_SOURCE = 0x00A9BCF4
MATERIAL_SECONDARY_INDEX_OFFSET = 0x18
MATERIAL_SECONDARY_STRIDE = 0x24
# +0x00..+0x14 (getter) and +0x18..+0x1C (index/flag) are read; +0x20..+0x23 is
# the only unread tail.
MATERIAL_SECONDARY_COMPARED_BYTES = tuple(range(0x00, 0x20))
MATERIAL_TERTIARY_BYTE_HOST = 0x00A8ACE8
MATERIAL_TERTIARY_BYTE_SOURCE = 0x00AEFFA8
MATERIAL_TERTIARY_STRIDE = 0x1C
# Real read sites inside the tertiary record: byte +0x00, byte +0x08, byte
# +0x10 and the float at +0x0C; the whole +0x00..+0x13 head is compared anyway so
# a change in any already-read field blocks.
MATERIAL_TERTIARY_COMPARED_HEAD_BYTES = 0x14
MATERIAL_TERTIARY_BYTE_OFFSETS = (0x00, 0x08, 0x10)
MATERIAL_TERTIARY_FLOAT_OFFSET = 0x0C
MATERIAL_EVIDENCE_READERS = {
    "secondary": {
        "host": ["0x005BFE30 reads +0x00..+0x14", "0x006B8470 reads +0x18/+0x1C"],
        "source": ["0x005C61C0 reads +0x00..+0x14", "0x006C06C0 reads +0x18/+0x1C"],
        "exempt": "+0x20..+0x23",
    },
    "tertiary": {
        "host": ["0x006B0390 reads byte +0x00", "0x006BE260 reads byte +0x08",
                 "0x006B8100 reads byte +0x10", "armor sites read float +0x0C"],
        "source": ["0x006B82B0 reads byte +0x00", "0x006C64E0 reads byte +0x08",
                   "0x006C0350 reads byte +0x10"],
        "exempt": "+0x14..+0x1B",
    },
    "primary": {
        "note": "the six armor sites read only the record's first DWORD",
        "exempt": "+0x04..+0x0F",
    },
}

AMMO_CROSSWALK_OK_STATUS = frozenset(
    {"EXACT", "VERIFIED", "CONFIRMED", "MAPPED", "OK", "MATCH", "EXACT_MATCH", "SHADOW_ROW_ASSIGNED",
     "NATIVE_ROW_REUSED"}
)
# The two row-identity routes are kept apart on purpose: SHADOW_ROW_ASSIGNED names an id that only
# exists in the private merged table, NATIVE_ROW_REUSED names an id the host image already ships.
# Both are usable as a host ammo id, but the entry's own status travels into the evidence instead of
# being rewritten to one shared label.

# ---------------------------------------------------------------------------
# Judged host-read fields
# ---------------------------------------------------------------------------
# Every offset that host native code addresses directly used to be carried as a
# blocked "native_read" placeholder (aio/.tmp/vehicle-table-union-20261105/
# vehicle_table_operands.json, 141 rewritable sites / 43 distinct row fields) with
# the note "no paired source consumer".  The five field-group judgements in
# aio/.tmp/NativeReadFields-20261105/Fields{A,B,C,D,E}.json replace that
# placeholder: each offset now converts from its paired source offset, keeps
# blocking only where the judgement leaves a title-local value domain unresolved,
# or is rewritten by a declared rule (battle instance state).

# Name-resource extension the prepared Name ordinals live in; only rows that need
# an appended ordinal depend on it.
NAME_RESOURCE_DEPENDENCY = "z_aio_cmbs_names.brz"

# FieldsA name_id_group: five consecutive dwords that index the title-local
# strings.txt "Name" dictionary (model, family, qualifier, category full,
# category short).  host +0x00F4..+0x0104 <-> source +0x01CC..+0x01DC.
# (host_offset, source_offset, name, tier, note)
NAME_ID_FIELDS = (
    (0x00F4, 0x01CC, "model_name_id", "VERIFIED",
     "FieldsA: first slot of the Name-id group; the host gate CMP dword [ECX+0xC63704],0 "
     "@0x5833B7 mirrors the CMBS CMP dword [ECX+0xC4F1EC],0 @0x5890E4"),
    (0x00F8, 0x01D0, "family_name_id", "VERIFIED",
     "FieldsA name_id_group second slot (family name); same contiguous five-dword group at "
     "the constant +0xD8 delta"),
    (0x00FC, 0x01D4, "qualifier_id", "VERIFIED",
     "FieldsA name_id_group third slot (qualifier); 0 in both reference rows and the group "
     "shape (third slot 0) matches"),
    (0x0100, 0x01D8, "category_full_id", "INFERRED",
     "FieldsB: the host reads a 0x34-stride runtime 'name' record vector; FieldsA and parser "
     "r7 resolve the source id through the strings.txt Name section.  Mapped on the inference "
     "that the runtime name vector is loaded in strings.txt Name order - FieldsB records the "
     "string-to-index correspondence itself as UNKNOWN.  Negative indices (no-override path) "
     "and 0 (default slot) are preserved verbatim, never mapped"),
    (0x0104, 0x01DC, "category_short_id", "INFERRED",
     "Same group, same inference and same negative/zero preservation as +0x0100"),
)

# FieldsA +0x24BC: keyed numeric lookup table over the last 0x3C bytes of the row
# (host reader FUN_005832E0 @0x583426 passes row+0x24BC as `this` to FUN_006335F0).
# host   : 2 records x 0x1C - two 12-byte entries {key1,key2,value} + selector +0x18
# source : 2 records x 0x88 - up to 11 entries, selector at +0x84
KEYED_TABLE_HOST = 0x24BC
KEYED_TABLE_SOURCE = 0x2594
KEYED_TABLE_RECORD_HOST = 0x1C
KEYED_TABLE_RECORD_SOURCE = 0x88
KEYED_TABLE_RECORDS = 2
KEYED_TABLE_ENTRY_SIZE = 0x0C
KEYED_TABLE_SELECTOR_HOST = 0x18
KEYED_TABLE_SELECTOR_SOURCE = 0x84
KEYED_TABLE_ENTRY_CAPACITY_HOST = 2
KEYED_TABLE_ENTRY_CAPACITY_SOURCE = 11
KEYED_TABLE_HOST_SIZE = KEYED_TABLE_RECORDS * KEYED_TABLE_RECORD_HOST
KEYED_TABLE_SOURCE_SIZE = KEYED_TABLE_RECORDS * KEYED_TABLE_RECORD_SOURCE

# Explicit per-structure host<->source span correspondence derived from layout constants
# (never conflate +0x23C4..+0x249C; host +0x2482 already enters model_asset_token).
def _fmt_span(base: int, size: int) -> str:
    return f"+0x{base:04X}..+0x{base + size:04X}"

HOST_SOURCE_DOMAIN_SPANS: tuple[dict[str, Any], ...] = (
    {"name": "categories", "host_range": _fmt_span(CATEGORY_BASE_HOST, CATEGORY_COUNT * CATEGORY_STRIDE),
     "source_range": _fmt_span(CATEGORY_BASE_SOURCE, CATEGORY_COUNT * CATEGORY_STRIDE), "layout": "14 x 0x44"},
    {"name": "crew_seats", "host_range": _fmt_span(PROPERTY_BASE_HOST, PROPERTY_COUNT * PROPERTY_STRIDE),
     "source_range": _fmt_span(PROPERTY_BASE_SOURCE, PROPERTY_COUNT * PROPERTY_STRIDE), "layout": "31 x 0x6E"},
    {"name": "observation_slots", "host_range": _fmt_span(0x128A, 31 * 0x1C),
     "source_range": _fmt_span(0x1362, 31 * 0x1C), "layout": "31 x 0x1C"},
    {"name": "stations", "host_range": _fmt_span(STATION_BASE_HOST, STATION_COUNT * STATION_STRIDE),
     "source_range": _fmt_span(STATION_BASE_SOURCE, STATION_COUNT * STATION_STRIDE), "layout": "20 x 0x76 (incl. Sub[3] x 0x0E)"},
    {"name": "keyed_records", "host_range": _fmt_span(KEYED_BASE_HOST, KEYED_COUNT * KEYED_STRIDE),
     "source_range": _fmt_span(KEYED_BASE_SOURCE, KEYED_COUNT * KEYED_STRIDE), "layout": "29 x 0x26"},
    {"name": "armor_class_index", "host_range": _fmt_span(0x2374, 4),
     "source_range": _fmt_span(0x244C, 4), "layout": "1 x u32"},
    {"name": "glyph_grid_4x4", "host_range": _fmt_span(0x2384, 0x40),
     "source_range": _fmt_span(0x245C, 0x40), "layout": "16 x u32"},
    {"name": "inventory_a", "host_range": _fmt_span(INVENTORY_LISTS[0][0], INVENTORY_SLOTS * 8),
     "source_range": _fmt_span(INVENTORY_LISTS[0][1], INVENTORY_SLOTS * 8), "layout": "7 x 8B"},
    {"name": "smoke_seed", "host_range": _fmt_span(SMOKE_SEED_HOST_KEY, 6),
     "source_range": _fmt_span(SMOKE_SEED_SOURCE_KEY, 6), "layout": "u32 + s16"},
    {"name": "inventory_b", "host_range": _fmt_span(INVENTORY_LISTS[1][0], INVENTORY_SLOTS * 8),
     "source_range": _fmt_span(INVENTORY_LISTS[1][1], INVENTORY_SLOTS * 8), "layout": "7 x 8B"},
    {"name": "carried_weapons", "host_range": _fmt_span(CARRIED_WEAPONS_HOST, CARRIED_WEAPONS_SIZE),
     "source_range": _fmt_span(CARRIED_WEAPONS_SOURCE, CARRIED_WEAPONS_SIZE),
     "layout": "2 x {u32 kind, s16 weapon_id, s16 count}"},
    {"name": "model_asset_token", "host_range": _fmt_span(MODEL_TOKEN_HOST, MODEL_TOKEN_SIZE),
     "source_range": _fmt_span(MODEL_TOKEN_SOURCE, MODEL_TOKEN_SIZE), "layout": "48B NUL token"},
    {"name": "model_part_selectors", "host_range": _fmt_span(MODEL_SELECTOR_HOST, MODEL_SELECTOR_SIZE),
     "source_range": _fmt_span(MODEL_SELECTOR_SOURCE, MODEL_SELECTOR_SIZE), "layout": "u8 count + 4 x int8"},
    {"name": "keyed_numeric_table", "host_range": _fmt_span(KEYED_TABLE_HOST, KEYED_TABLE_HOST_SIZE),
     "source_range": _fmt_span(KEYED_TABLE_SOURCE, KEYED_TABLE_SOURCE_SIZE), "layout": "2 x 0x1C <- 2 x 0x88"},
)

# FieldsD +0x128A: 31 authored slot records of 0x1C bytes (record type dword at
# slot+0x00), host +0x128A..+0x15EE <-> source +0x1362..+0x16C6.  The registry's
# old split (+0x128A dword + residual_128E) was a byte-range artefact.
SLOT_ARRAY_HOST = 0x128A
SLOT_ARRAY_SOURCE = 0x1362
SLOT_ARRAY_COUNT = 31
SLOT_ARRAY_STRIDE = 0x1C
SLOT_ARRAY_SIZE = SLOT_ARRAY_COUNT * SLOT_ARRAY_STRIDE
# Record-type vocabulary proven shared: only the startup writer's own codes are
# proven in both titles (FUN_00778500 / FUN_0077FD90 append type 2 with +0xA=9 or
# 10 and +0xE=0xB or 0xC through instruction-identical code).
SLOT_ARRAY_PROVEN_TYPES = frozenset({2, 9, 10, 11, 12})

# FieldsF: two further fields of the same 0x1C record are read by the station
# binder FUN_0075F710 @0x75F736 as unaligned slot offsets - 'MOV ESI,[EDI+0x129C]'
# with EDI = row + slot*0x1C is slot+0x12 and 'MOV AL,[EDI+0x12A0]' is slot+0x16 -
# and compared against station[n].descriptor_id (station base +0x00) and
# station[n].subkey (+0x04).  FUN_00778500 never writes them; they come from the
# source row alone.
SLOT_STATION_REF = 0x12
SLOT_STATION_SUB = 0x16

# Single band definition, shared with the runtime binder
# (shadow_table.h STATION_DESCRIPTOR_REFERENCE_BASE / _ORDINAL_LIMIT) and with the
# pack document's reference_encoding. A slot station value in this band is a
# pack-private descriptor reference that the loader must lower; anything else
# non-zero is already a native id.
STATION_DESCRIPTOR_REFERENCE_ORDINAL_LIMIT = 0x0FFF


def _is_station_reference_band(value: int) -> bool:
    """True when ``value`` is a pack-private 0x41000000|ordinal reference."""
    if value < PRIVATE_STATION_DESCRIPTOR_REFERENCE_BASE:
        return False
    return value - PRIVATE_STATION_DESCRIPTOR_REFERENCE_BASE <= (
        STATION_DESCRIPTOR_REFERENCE_ORDINAL_LIMIT)


def _slot_site_bytes(values: list[str] | None) -> list[int]:
    """Rows-index copy of the slot station-site offsets, as integers."""
    return sorted(int(value, 16) for value in (values or []))

# FieldsB +0x2384: one 4x4 grid of UI image-table indices (16 dwords).
GLYPH_GRID_HOST = 0x2384
GLYPH_GRID_SOURCE = 0x245C
GLYPH_GRID_SIZE = 0x40
GLYPH_GRID_MAX_INDEX = 4

# Crew/station posture animation enum domain (CMSF2 FUN_006C4A70 vs CMBS FUN_006CCE10).
# Values 0..28 map identically across both titles (anim[0..20] = 8..28 are byte-identical);
# CMSF2 inserts anim[21] ("standing-in-hatch-tight-russian") at enum 29 (0x1D), shifting
# CMBS enums 29..36 (anim[21..28]) to CMSF2 30..37 (anim[22..29]).
CREW_POSTURE_SHIFT_THRESHOLD = 29
CREW_POSTURE_SOURCE_MAX = 36
CREW_POSTURE_HOST_MAX = 37
SLOT_ARRAY_POSTURE_MAX = 28


def _remap_crew_posture_enum(value: int) -> tuple[int | None, str | None]:
    """Map a CMBS crew/station posture enum to CMSF2's table, or refuse out-of-domain values."""
    if value < 0 or value > CREW_POSTURE_SOURCE_MAX:
        return None, (
            f"source posture enum {value} outside proven CMBS domain "
            f"[0, {CREW_POSTURE_SOURCE_MAX}]"
        )
    if value < CREW_POSTURE_SHIFT_THRESHOLD:
        return value, None
    return value + 1, None


def _station_subslot_check(source_row: bytes, host_row: bytes) -> dict[str, Any]:
    """Compare each station's ordered active Sub[3] sequence with its host row.

    ``source_row`` is the effective FUN_0073CF70 row; raw bytes are not an input
    here.  ``host_row`` is the encoded row after conversion and the one startup
    pass.  The native walk stops at the first zero Sub.key, so only that active
    prefix is compared.  The comparison is index-stable and keeps duplicates:
    these are sequences, not role sets.  ``key``/``subkey``/known ``cond`` are
    source-domain values copied one-for-one; ``posture`` uses the real posture
    conversion (29..36 -> +1).  ``sub[2].cond`` has no paired consumer and is
    reported as unverified rather than compared or copied.

    Result keys: ``passed`` (no known mismatch and no unverified value),
    ``checked_stations`` (the ordered station list), ``mismatches`` and
    ``unverified``.  Each checked station carries ``station_index``,
    ``source_active_subslots``, ``host_active_subslots``, ``source_slots`` and
    ``host_slots``; slots are ordered dicts with
    ``index``/``key``/``subkey``/``cond``/``posture``.
    """
    stations: list[dict[str, Any]] = []
    mismatches: list[dict[str, Any]] = []
    unverified: list[dict[str, Any]] = []

    for station_index in range(STATION_COUNT):
        source_base = STATION_BASE_SOURCE + station_index * STATION_STRIDE
        host_base = STATION_BASE_HOST + station_index * STATION_STRIDE
        source_slots: list[dict[str, Any]] = []
        host_slots: list[dict[str, Any]] = []

        for sub_index in range(STATION_SUB_COUNT):
            rel = STATION_SUB_BASE + sub_index * STATION_SUB_STRIDE
            key = struct.unpack_from("<I", source_row, source_base + rel)[0]
            if key == 0:
                break
            source_slots.append({
                "index": sub_index,
                "key": key,
                "subkey": source_row[source_base + rel + 0x04],
                "cond": struct.unpack_from("<I", source_row, source_base + rel + 0x06)[0],
                "posture": struct.unpack_from("<I", source_row, source_base + rel + 0x0A)[0],
            })

        for sub_index in range(STATION_SUB_COUNT):
            rel = STATION_SUB_BASE + sub_index * STATION_SUB_STRIDE
            key = struct.unpack_from("<I", host_row, host_base + rel)[0]
            if key == 0:
                break
            host_slots.append({
                "index": sub_index,
                "key": key,
                "subkey": host_row[host_base + rel + 0x04],
                "cond": struct.unpack_from("<I", host_row, host_base + rel + 0x06)[0],
                "posture": struct.unpack_from("<I", host_row, host_base + rel + 0x0A)[0],
            })

        if len(source_slots) != len(host_slots):
            mismatches.append({
                "station_index": station_index,
                "sub_index": min(len(source_slots), len(host_slots)),
                "field": "active_subslots",
                "expected": len(source_slots),
                "actual": len(host_slots),
                "name": f"station[{station_index}].active_subslots",
                "host_offset": f"+0x{host_base + STATION_SUB_BASE:04X}",
                "size": 4,
                "reason": ("source active Sub[3] prefix ends at the first zero key; "
                           "the host row's active prefix has a different length"),
            })

        for position in range(min(len(source_slots), len(host_slots))):
            source_slot = source_slots[position]
            host_slot = host_slots[position]
            sub_index = source_slot["index"]
            rel = STATION_SUB_BASE + sub_index * STATION_SUB_STRIDE
            for field, size, field_offset in (("key", 4, 0x00), ("subkey", 1, 0x04)):
                if source_slot[field] != host_slot[field]:
                    mismatches.append({
                        "station_index": station_index,
                        "sub_index": sub_index,
                        "field": field,
                        "expected": source_slot[field],
                        "actual": host_slot[field],
                        "name": f"station[{station_index}].sub[{sub_index}].{field}",
                        "host_offset": f"+0x{host_base + rel + field_offset:04X}",
                        "size": size,
                        "reason": ("ordered station Sub tuple does not match at the same "
                                   "index; a missing/extra slot is not silently reordered"),
                    })
            if sub_index < 2:
                if source_slot["cond"] != host_slot["cond"]:
                    mismatches.append({
                        "station_index": station_index,
                        "sub_index": sub_index,
                        "field": "cond",
                        "expected": source_slot["cond"],
                        "actual": host_slot["cond"],
                        "name": f"station[{station_index}].sub[{sub_index}].cond",
                        "host_offset": f"+0x{host_base + rel + 0x06:04X}",
                        "size": 4,
                        "reason": "known Sub.cond value was not copied to the same index",
                    })
            expected_posture, posture_error = _remap_crew_posture_enum(source_slot["posture"])
            if expected_posture is None:
                mismatches.append({
                    "station_index": station_index,
                    "sub_index": sub_index,
                    "field": "posture",
                    "expected": None,
                    "actual": host_slot["posture"],
                    "name": f"station[{station_index}].sub[{sub_index}].posture",
                    "host_offset": f"+0x{host_base + rel + 0x0A:04X}",
                    "size": 4,
                    "reason": posture_error,
                })
            elif host_slot["posture"] != expected_posture:
                mismatches.append({
                    "station_index": station_index,
                    "sub_index": sub_index,
                    "field": "posture",
                    "expected": expected_posture,
                    "actual": host_slot["posture"],
                    "name": f"station[{station_index}].sub[{sub_index}].posture",
                    "host_offset": f"+0x{host_base + rel + 0x0A:04X}",
                    "size": 4,
                    "reason": ("posture does not follow the verified enum conversion "
                               "(0..28 unchanged, 29..36 shifted by +1)"),
                })

        for source_slot in source_slots:
            if source_slot["index"] != 2:
                continue
            host_cond = next(
                (slot["cond"] for slot in host_slots if slot["index"] == 2), None)
            unverified.append({
                "station_index": station_index,
                "sub_index": 2,
                "field": "cond",
                "source": source_slot["cond"],
                "host": host_cond,
                "name": f"station[{station_index}].sub[2].cond",
                "reason": ("sub[2].cond (+0x62) has no paired source/host consumer; "
                           "neither a zero nor a nonzero source value is verified, and "
                           "the host value is not treated as a copied value"),
            })

        stations.append({
            "station_index": station_index,
            "source_active_subslots": len(source_slots),
            "host_active_subslots": len(host_slots),
            "source_slots": source_slots,
            "host_slots": host_slots,
        })

    return {
        "passed": not mismatches and not unverified,
        "checked_stations": stations,
        "mismatches": mismatches,
        "unverified": unverified,
    }


def _loader_static_candidates(source_row: bytes) -> dict[str, Any]:
    """List static seat/main-station subslot matches; make no runtime claim.

    ``source_row`` is the effective FUN_0073CF70 row, not raw bytes.  The walk
    stops at the first zero seat role/sub key, matching the native first-zero
    break; a row with exactly two active seats is the only static precondition.
    The seat side is the row-seat comparison in FUN_007606E0 (role +0x00 u32,
    subkey +0x04 u8); FUN_0078D4C0 is category dispatch, not the seat-match rule.
    This does not name a commander, decide that a station is inactive, or assert
    that loading is reachable at runtime.  Candidates preserve the seat index,
    seat role/subkey, station/sub index and source position.
    """
    seats: list[dict[str, Any]] = []
    for seat_index in range(SEAT_COUNT):
        offset = SEAT_BASE_SOURCE + seat_index * SEAT_STRIDE
        role = struct.unpack_from("<I", source_row, offset)[0]
        if role == 0:
            break
        seats.append({
            "seat_index": seat_index,
            "role": role,
            "subkey": source_row[offset + 4],
        })

    result: dict[str, Any] = {
        "scope": ("static match only: effective-row first-zero walks; no runtime "
                  "loader reachability, commander name, or station active/inactive decision"),
        "main_station_index": 0,
        "minimum_sub_index": 1,
        "seat_count": len(seats),
        "candidate_count": 0,
        "candidates": [],
    }
    if len(seats) != 2:
        return result

    station_base = STATION_BASE_SOURCE
    for sub_index in range(STATION_SUB_COUNT):
        rel = STATION_SUB_BASE + sub_index * STATION_SUB_STRIDE
        key = struct.unpack_from("<I", source_row, station_base + rel)[0]
        if key == 0:
            break
        if sub_index < 1:
            continue
        subkey = source_row[station_base + rel + 0x04]
        for seat in seats:
            if key != seat["role"] or subkey != seat["subkey"]:
                continue
            result["candidates"].append({
                "seat_index": seat["seat_index"],
                "seat_role": seat["role"],
                "seat_subkey": seat["subkey"],
                "station_index": 0,
                "sub_index": sub_index,
                "station_key": key,
                "station_subkey": subkey,
                "station_subslot_position": 0 * STATION_SUB_COUNT + sub_index,
                "source_offset": f"+0x{station_base + rel:04X}",
            })
    result["candidate_count"] = len(result["candidates"])
    return result


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_DEFAULT_TIER_BY_CLASSIFICATION: dict[str, str] = {
    "source_converted": "VERIFIED",
    "host_structural": "HOST_STRUCTURAL",
    "battle_instance_state": "VERIFIED",
    "proven_unconsumed": "VERIFIED",
    "unknown": "UNKNOWN",
    "unresolved": "UNRESOLVED",
}

_NON_WRITE_CONVERSIONS: frozenset[str] = frozenset({"unknown", "proven_unconsumed"})
_BLOCKING_CLASSIFICATIONS: frozenset[str] = frozenset({"unknown", "unresolved"})
_BLOCKING_TIERS: frozenset[str] = frozenset({"UNKNOWN", "UNRESOLVED"})


def _entry_requires_block(classification: str, tier: str | None) -> bool:
    return classification in _BLOCKING_CLASSIFICATIONS or tier in _BLOCKING_TIERS


def _entry(host_offset: int, size: int, family: str, classification: str,
           name: str, **kwargs: Any) -> dict[str, Any]:
    if classification not in _DEFAULT_TIER_BY_CLASSIFICATION:
        raise ValueError(f"unsupported field classification {classification!r} at +0x{host_offset:04X}")
    evidence_key = kwargs.pop("evidence_key", None)
    if classification == "proven_unconsumed" and not evidence_key:
        raise ValueError(f"proven_unconsumed requires evidence_key at +0x{host_offset:04X} ({name})")
    default_conversion = classification if classification in _NON_WRITE_CONVERSIONS else None
    tier = kwargs.pop("tier", _DEFAULT_TIER_BY_CLASSIFICATION[classification])
    must_block = _entry_requires_block(classification, tier)
    if "blocks" in kwargs:
        explicit_blocks = bool(kwargs.pop("blocks"))
        if must_block and not explicit_blocks:
            raise ValueError(
                f"cannot set blocks=False for {classification}/{tier} field at +0x{host_offset:04X} ({name})"
            )
        blocks = explicit_blocks
    else:
        blocks = must_block
    source_size = kwargs.pop("source_size", size)
    source_offset = kwargs.pop("source_offset", None)
    entry = {
        "host_offset": host_offset,
        "host_offset_hex": f"+0x{host_offset:04X}",
        "size": size,
        "host_span": [host_offset, host_offset + size],
        "family": family,
        "classification": classification,
        "name": name,
        "source_offset": source_offset,
        "source_span": [source_offset, source_offset + source_size] if source_offset is not None else None,
        "conversion": kwargs.pop("conversion", default_conversion),
        "evidence_key": evidence_key,
        "gate": kwargs.pop("gate", None),
        "applicable": kwargs.pop("applicable", "row"),
        "blocks": blocks,
        "block_reason": kwargs.pop("block_reason", None),
        "note": kwargs.pop("note", ""),
        "tier": tier,
    }
    entry.update(kwargs)
    if entry["source_offset"] is not None:
        entry["source_offset_hex"] = f"+0x{entry['source_offset']:04X}"
    return entry


def _categories() -> list[dict[str, Any]]:
    out = []
    for index in range(CATEGORY_COUNT):
        host = CATEGORY_BASE_HOST + index * CATEGORY_STRIDE
        src = CATEGORY_BASE_SOURCE + index * CATEGORY_STRIDE
        out.append(_entry(host, 4, "armor", "source_converted", f"category[{index}].class_key",
                          source_offset=src, conversion="u32", evidence_key="category",
                          gate="category_key"))
        out.append(_entry(host + 4, 1, "armor", "source_converted", f"category[{index}].class_subkey",
                          source_offset=src + 4, conversion="u8", evidence_key="category",
                          gate="category_key"))
        out.append(_entry(host + 0x0C, 4, "armor", "source_converted", f"category[{index}].mechanic_index",
                          source_offset=src + 0x0C, conversion="u32", evidence_key="category",
                          gate="category_lookup"))
        out.append(_entry(host + 0x10, 4, "armor", "source_converted", f"category[{index}].angle_deg",
                          source_offset=src + 0x10, conversion="f32", evidence_key="category"))
        out.append(_entry(host + 0x14, 4, "armor", "source_converted",
                          f"category[{index}].clamp_half_deg",
                          source_offset=src + 0x14, conversion="f32", evidence_key="category",
                          note=("read by FUN_0074F050 @0x0074F0C5 as the clamp half-width and compared "
                                "with 180.0 at @0x0074F0CE; >=180 (finite) skips the clamp, a NaN falls "
                                "into it. Native rows carry 180.1 / -1.0 / 2.0 / 10.0 / 30.0; the value "
                                "is a verbatim f32 copy with no normalization.")))
        out.append(_entry(host + 0x1C, 4, "armor", "source_converted", f"category[{index}].init_scalar",
                          source_offset=src + 0x1C, conversion="f32", evidence_key="category"))
        # Category tail triple read by FUN_0078D690 on the same 0x44 record
        # (row = [veh+0x10C], index = category/pose index, ESI = 17*index):
        #   0x0078D82A MOV ECX,[EBX+0x10C]
        #   0x0078D830 MOV EAX,[ECX+ESI*4+0x1B0]   ; +0x30 u32
        #   0x0078D83D CMP EAX,[EDX+ECX+0x538]     ; == seat role dword
        #   0x0078D853 MOV AL,byte [ECX+ESI*4+0x1B4] ; +0x34 u8
        #   0x0078D860 CMP AL,byte [EDX+ECX+0x53C] ; == seat +0x04 low byte
        #   0x0078D872 MOV EAX,[ECX+ESI*4+0x1B6]   ; +0x36 u32, 2-byte aligned
        #   0x0078D879 CMP EAX,0x3 / 0x0078D87C JZ  ; 3 is the wildcard
        #   0x0078D881 CMP EAX,[param_2+0xB0]      ; otherwise must equal the caller field
        # All three are verbatim copies: the source record is the same 0x44 layout
        # at source +0x258 (already proven equivalent for every other category
        # field), and the materialized source carries the same value domain as the
        # native host rows (M1200 23/18/18 and 0/3/2 vs native row 150
        # 23/18/18 and 0/3/3).  No normalization and no 0xD8 shift is applied.
        out.append(_entry(host + 0x30, 4, "armor", "source_converted",
                          f"category[{index}].seat_role_key",
                          source_offset=src + 0x30, conversion="u32", evidence_key="category",
                          note=("u32 compared with the current seat's role dword "
                                "(row+0x538+seat*0x6E) at 0x0078D83D; a mismatch rejects the "
                                "category block. Verbatim copy; domain is the seat role id field, "
                                "not a global enum and not an index.")))
        out.append(_entry(host + 0x34, 1, "armor", "source_converted",
                          f"category[{index}].seat_role_subkey",
                          source_offset=src + 0x34, conversion="u8", evidence_key="category",
                          note=("low byte only, compared with the seat's +0x04 low byte at "
                                "0x0078D860. The seat side keeps information in the high bytes "
                                "(seat+0x04 is 0x00010000 / 0x00020000 in the materialized rows), "
                                "which is why the consumer reads a single byte.")))
        out.append(_entry(host + 0x36, 4, "armor", "source_converted",
                          f"category[{index}].admission_class",
                          source_offset=src + 0x36, conversion="u32", evidence_key="category",
                          note=("u32 at an unaligned (2-byte aligned) offset, read at 0x0078D872. "
                                "Value 3 is the wildcard ('always admit'); any other value must "
                                "equal the caller's [param_2+0xB0]. Verbatim copy.")))
        # Remaining consumed fields of the same record, with the source-side reader
        # proven on the project Ghidra database (cmbs_unpacked.exe), same
        # record-relative offset and width on both titles:
        #   +0x06 u32: host 0x0078D7FD CMP [ECX+ESI*4+0x186],0  / source
        #              0x0079532D CMP [ECX+ESI*4+0x25E],0 and 0x00762DD2 (FUN_007628C0)
        #   +0x0A u8 : host 0x0075A599 (compare with a lookup record's +0x04) / source
        #              0x00762E0C CMP AL,byte [ESI+EDI*4+0x262]
        #   +0x18 f32: host startup 0x00778629..0x0077868B + 0x0075A510 / source
        #              0x00762D80 [..+0x270] (FUN_007628C0) and the startup twin
        #              0x0077FEB9..0x0077FF1B (CMBS FUN_0077FD90)
        #   +0x40 f32: host 0x0075A53F [..+0x1C0] / source 0x00762DAF [..+0x298]
        # The 0x30/0x34/0x36 triple above is the FUN_0078D690 admission gate; these
        # four belong to other consumers, so they are separate entries.
        out.append(_entry(host + 0x06, 4, "armor", "source_converted",
                          f"category[{index}].spare_class_ref",
                          source_offset=src + 0x06, conversion="u32", evidence_key="category",
                          note=("u32 outer guard: host 0x0078D7FD tests it for zero before the "
                                "category block is admitted; source 0x0079532D tests the same "
                                "record offset. Values seen in the materialized source are "
                                "0/1/2/3. The table the value refers to is not identified, so this "
                                "is a verbatim copy, not a resolved reference.")))
        out.append(_entry(host + 0x0A, 1, "armor", "source_converted",
                          f"category[{index}].spare_class_subkey",
                          source_offset=src + 0x0A, conversion="u8", evidence_key="category",
                          note=("u8 paired with spare_class_ref: source 0x00762E0C compares it "
                                "against a lookup record's +0x04 byte at the same record-relative "
                                "offset. Copy together with +0x06; a lone copy would pair the "
                                "wrong subkey. Domain 0/1/2/3 in the materialized data.")))
        out.append(_entry(host + 0x18, 4, "armor", "source_converted",
                          f"category[{index}].angle_second",
                          source_offset=src + 0x18, conversion="f32", evidence_key="category",
                          note=("second angle of the same record: host startup "
                                "0x00778629..0x0077868B renormalizes it only when outside "
                                "[0,360) and 0x0075A510 reads it; source 0x00762D80 reads the "
                                "record at +0x270. Verbatim f32 copy with no normalization, so "
                                "the startup pass sees the authored angle. Physical unit is not "
                                "established; the observed repertoire is -55/0/55/180.")))
        for rel, name in ((0x20, "frame_operand_20"), (0x24, "frame_operand_24"),
                          (0x28, "frame_operand_28"), (0x2C, "frame_operand_2C")):
            out.append(_entry(host + rel, 4, "armor", "source_converted",
                              f"category[{index}].{name}",
                              source_offset=src + rel, conversion="f32", evidence_key="category"))
    return out


def _keyed() -> list[dict[str, Any]]:
    out = []
    for index in range(KEYED_COUNT):
        host = KEYED_BASE_HOST + index * KEYED_STRIDE
        src = KEYED_BASE_SOURCE + index * KEYED_STRIDE
        out.append(_entry(host, 4, "keyed", "source_converted", f"keyed[{index}].class_key",
                          source_offset=src, conversion="u32", evidence_key="keyed"))
        out.append(_entry(host + 4, 1, "keyed", "source_converted", f"keyed[{index}].class_subkey",
                          source_offset=src + 4, conversion="u8", evidence_key="keyed"))
        out.append(_entry(host + 6, 4, "keyed", "source_converted", f"keyed[{index}].predicate_a",
                          source_offset=src + 6, conversion="u32", evidence_key="keyed"))
        out.append(_entry(host + 0xA, 4, "keyed", "source_converted", f"keyed[{index}].predicate_b",
                          source_offset=src + 0xA, conversion="u32", evidence_key="keyed"))
        # The id itself is carried verbatim: it is the record's authored value and
        # the index the consumer uses. Whether a host result row of the same
        # number means the same thing is a separate, still-open question, so the
        # field is tagged ``unresolved`` for identity while the bytes are copied.
        out.append(_entry(host + 0x0E, 4, "keyed", "source_converted", f"keyed[{index}].result_id",
                          source_offset=src + 0x0E, conversion="u32", evidence_key="keyed",
                          applicable="active_keyed", block_reason="keyed_result_id_unresolved",
                          tier="UNRESOLVED", admission="warning",
                          note=("authored keyed result id (source +0x0E, host +0x1F34). Copied "
                                "verbatim because apply_startup_pass reads it locally, while "
                                "cross-title identity of the result row it selects is not closed; "
                                "the bytes stay faithful and the unresolved identity is an "
                                "admission warning, not a hard block")))
        # Numeric payload of the same record, declared by the source materializer
        # and carried unchanged through FUN_0077FD90: no identity is involved, so
        # the authored value (zero included) is the value to write.  The bytes go
        # across verbatim: qty is an f32 in both titles, and +0x1A is read as an
        # i32 magnitude by the scan (+0x1F40 != 0 scales the result), so neither a
        # float round-trip nor a sign interpretation may be introduced here.
        out.append(_entry(host + 0x12, 4, "keyed", "source_converted", f"keyed[{index}].qty",
                          source_offset=src + 0x12, conversion="f32_bits", evidence_key="keyed",
                          note=("authored quantity of this keyed record (source +0x12 f32, host +0x1F38): "
                                "FUN_0073CF70 writes it, FUN_0077FD90 preserves it on all 1,516 active "
                                "slots, and it is the value host FUN_00778500 sub-loop D reads at "
                                "0x00778783 MOVSS XMM1,[EDX-0x10]. No identity or cross-title lookup is "
                                "involved, so the value is copied byte-for-byte; a value the author left "
                                "at 0 stays 0")))
        out.append(_entry(host + 0x1A, 4, "keyed", "source_converted", f"keyed[{index}].residual",
                          source_offset=src + 0x1A, conversion="f32_bits", evidence_key="keyed",
                          note=("residual magnitude of the same record (source +0x1A, host +0x1F40): "
                                "FUN_0073CF70 writes it and FUN_0077FD90 preserves it. The consumer treats "
                                "it as a signed dword (0x007787A2 MOV EAX,[EDX-0x8]; non-zero scales the "
                                "sub-loop D result by 0.9), so the four source bytes are carried unchanged "
                                "rather than re-signed. Authored 0 stays 0")))
        out.append(_entry(host + 0x16, 4, "keyed", "source_converted", f"keyed[{index}].angle_deg",
                          source_offset=src + 0x16, conversion="f32", evidence_key="keyed"))
        out.append(_entry(host + 0x22, 4, "keyed", "battle_instance_state",
                          f"keyed[{index}].battle_result",
                          conversion="startup_pass_result", evidence_key="battle_state",
                          applicable="active_keyed", tier="VERIFIED", blocks=False,
                          note=EVIDENCE["battle_state"]["note"]))
    return out


def _validate_struct_specs(specs: tuple[dict[str, Any], ...], stride: int, label: str) -> None:
    ordered = sorted(specs, key=lambda item: (item["rel"], -item["size"]))
    for prev, nxt in zip(ordered, ordered[1:]):
        if prev["rel"] + prev["size"] > nxt["rel"]:
            raise ValueError(f"{label}: overlap at +0x{nxt['rel']:02X} ({nxt['name']})")
    if ordered and ordered[-1]["rel"] + ordered[-1]["size"] > stride:
        raise ValueError(f"{label}: exceeds stride 0x{stride:X}")


def _materialize_declarative_array(
    *,
    host_base: int,
    source_base: int,
    stride: int,
    count: int,
    prefix: str,
    specs: tuple[dict[str, Any], ...],
    applicable_scope: str,
    validate: bool = True,
) -> list[dict[str, Any]]:
    """Expand a declarative nested record layout into registry entries with paired spans."""
    if validate:
        _validate_struct_specs(specs, stride, prefix)
    out: list[dict[str, Any]] = []
    for index in range(count):
        host = host_base + index * stride
        src = source_base + index * stride
        for spec in specs:
            if spec.get("index0_only") and index != 0:
                continue
            if spec.get("skip_index0") and index == 0:
                continue
            rel = spec["rel"]
            src_rel = spec.get("source_rel", rel)
            classification = spec["classification"]
            name = (
                spec["index0_name"]
                if index == 0 and spec.get("index0_name")
                else f"{prefix}[{index}].{spec['name']}"
            )
            extra: dict[str, Any] = {
                "conversion": spec["conversion"],
                "applicable": spec.get("applicable", applicable_scope),
                "note": spec.get("note", ""),
            }
            if spec.get("evidence_key") is not None:
                extra["evidence_key"] = spec["evidence_key"]
            if classification != "unknown" and src_rel is not None:
                extra["source_offset"] = src + src_rel
                if spec.get("source_size") is not None:
                    extra["source_size"] = spec["source_size"]
            if spec.get("gate") is not None:
                extra["gate"] = spec["gate"]
            if "blocks" in spec:
                extra["blocks"] = spec["blocks"]
            if spec.get("block_reason") is not None:
                extra["block_reason"] = spec["block_reason"]
            if spec.get("tier") is not None:
                extra["tier"] = spec["tier"]
            if spec.get("admission") is not None:
                extra["admission"] = spec["admission"]
            out.append(_entry(host + rel, spec["size"], spec["family"], classification, name, **extra))
    return out


CREW_SEAT_LAYOUT: tuple[dict[str, Any], ...] = (
    {"rel": 0x00, "size": 4, "family": "crew", "classification": "source_converted", "name": "station_key", "conversion": "u32", "evidence_key": "property"},
    {"rel": 0x04, "size": 1, "family": "crew", "classification": "source_converted", "name": "station_subkey", "conversion": "u8", "evidence_key": "property"},
    {"rel": 0x06, "size": 4, "family": "crew", "classification": "source_converted", "name": "mount_key", "conversion": "u32", "evidence_key": "property",
     "note": "seat+0x06 u32 compared with category entry +0x00 by FUN_007569D0 / CMBS FUN_0075E6F0"},
    {"rel": 0x0A, "size": 1, "family": "crew", "classification": "source_converted", "name": "mount_subkey", "conversion": "u8", "evidence_key": "property",
     "note": "seat+0x0A u8 compared with category entry +0x04 by FUN_007569D0 / CMBS FUN_0075E6F0"},
    {"rel": 0x0C, "size": 4, "family": "crew", "classification": "source_converted", "name": "armor_angle_skip_index", "conversion": "u32", "evidence_key": "judged_fieldsE",
     "note": "FieldsE per-seat input at live seat index"},
    {"rel": 0x10, "size": 4, "family": "crew", "classification": "source_converted", "name": "seat_heading_deg", "conversion": "f32", "evidence_key": "seat_heading",
     "note": "seat heading in degrees read by FUN_00789970 / CMBS FUN_00791410"},
    {"rel": 0x14, "size": 4, "family": "crew", "classification": "source_converted", "name": "seat_height_deg", "conversion": "f32", "evidence_key": "judged_fieldsE",
     "note": "seat availability predicate float (-1.0 sentinel preserved)"},
    {"rel": 0x1C, "size": 1, "family": "crew", "classification": "source_converted", "name": "slot_index", "conversion": "u8", "evidence_key": "seat_record_words",
     "note": "seat+0x1C u8 read by FUN_00785AD0 / FUN_0078D534 and 0xFF allocator gate"},
    {"rel": 0x1E, "size": 2, "family": "crew", "classification": "source_converted", "name": "station_word", "conversion": "u16", "evidence_key": "seat_record_words"},
    {"rel": 0x20, "size": 4, "family": "crew", "classification": "source_converted", "name": "seat_link_key", "conversion": "u32", "evidence_key": "seat_cross_reference"},
    {"rel": 0x24, "size": 1, "family": "crew", "classification": "source_converted", "name": "seat_link_subkey", "conversion": "u8", "evidence_key": "seat_cross_reference"},
    {"rel": 0x26, "size": 2, "family": "crew", "classification": "source_converted", "name": "link_word", "conversion": "u16", "evidence_key": "seat_record_words"},
    {"rel": 0x28, "size": 1, "family": "crew", "classification": "source_converted", "name": "type_authored", "index0_name": "property_type_authored", "conversion": "u8", "evidence_key": "judged_fieldsD",
     "note": "FieldsD: authored seat-type byte {0,1} rewritten by FUN_00778500 / FUN_0077FD90"},
    *(
        {"rel": off, "size": 4, "family": "armor", "classification": "source_converted",
         "name": f"mechanic_id_plus_{off:02X}", "conversion": "u32", "evidence_key": "material",
         "gate": "material_row", "blocks": True, "block_reason": "material_domain",
         "note": "armor/material id compared across primary/secondary/tertiary consumed spans"}
        for off in PROPERTY_MECHANIC_OFFSETS
    ),
    {"rel": 0x32, "size": 4, "family": "crew", "classification": "source_converted", "name": "derived_angle_gate_0", "conversion": "crew_posture_enum", "evidence_key": "judged_fieldsE", "gate": "crew_posture_enum", "blocks": True, "block_reason": "crew_posture_enum_domain"},
    {"rel": 0x36, "size": 4, "family": "crew", "classification": "source_converted", "name": "posture_anim_1", "conversion": "crew_posture_enum", "evidence_key": "crew_posture", "gate": "crew_posture_enum", "blocks": True, "block_reason": "crew_posture_enum_domain"},
    {"rel": 0x3A, "size": 1, "family": "crew", "classification": "source_converted", "name": "seat_flag_3a", "conversion": "u8", "evidence_key": "judged_fieldsE"},
    {"rel": 0x44, "size": 4, "family": "crew", "classification": "source_converted", "name": "derived_angle_gate_1", "conversion": "crew_posture_enum", "evidence_key": "judged_fieldsE", "gate": "crew_posture_enum", "blocks": True, "block_reason": "crew_posture_enum_domain"},
    {"rel": 0x48, "size": 4, "family": "crew", "classification": "source_converted", "name": "posture_anim_3", "conversion": "crew_posture_enum", "evidence_key": "crew_posture", "gate": "crew_posture_enum", "blocks": True, "block_reason": "crew_posture_enum_domain"},
    {"rel": 0x4C, "size": 4, "family": "crew", "classification": "source_converted", "name": "posture_anim_4", "conversion": "crew_posture_enum", "evidence_key": "crew_posture", "gate": "crew_posture_enum", "blocks": True, "block_reason": "crew_posture_enum_domain"},
    {"rel": 0x50, "size": 1, "family": "crew", "classification": "source_converted", "name": "seat_flag_50", "conversion": "u8", "evidence_key": "judged_fieldsE"},
    {"rel": 0x51, "size": 1, "family": "crew", "classification": "source_converted", "name": "crew_posture_gate_flag_51", "conversion": "u8", "evidence_key": "property",
     "note": "seat+0x51 u8 flag: host FUN_00763450/0x0076415A & FUN_0078DD50/0x0078E1B9 vs CMBS FUN_0076B0C0/0x0076BDCA & FUN_00795880/0x00795CE9 (domain {0,1})"},
    {"rel": 0x5A, "size": 4, "family": "crew", "classification": "source_converted", "name": "derived_angle_gate_2", "conversion": "crew_posture_enum", "evidence_key": "judged_fieldsE", "gate": "crew_posture_enum", "blocks": True, "block_reason": "crew_posture_enum_domain"},
    {"rel": 0x5E, "size": 4, "family": "crew", "classification": "source_converted", "name": "posture_anim_6", "conversion": "crew_posture_enum", "evidence_key": "crew_posture", "gate": "crew_posture_enum", "blocks": True, "block_reason": "crew_posture_enum_domain"},
    {"rel": 0x62, "size": 1, "family": "crew", "classification": "source_converted", "name": "seat_flag_62", "conversion": "u8", "evidence_key": "judged_fieldsE",
     "note": "seat+0x62 u8 flag: host FUN_0074E740/FUN_00783700 vs CMBS FUN_0078B0E0@0x0078B1AC (domain {0,1})"},
    {"rel": 0x64, "size": 4, "family": "crew", "classification": "source_converted", "name": "station_fallback_key", "conversion": "u32", "evidence_key": "property"},
    {"rel": 0x68, "size": 1, "family": "crew", "classification": "source_converted", "name": "station_fallback_subkey", "conversion": "u8", "evidence_key": "property"},
    {"rel": 0x6A, "size": 1, "family": "crew", "classification": "source_converted", "name": "crew_survival_decay", "conversion": "u8", "evidence_key": "property"},
    {"rel": 0x6B, "size": 1, "family": "crew", "classification": "source_converted", "name": "primary_seat_suppress_flag_6b", "conversion": "u8", "evidence_key": "property",
     "note": "seat+0x6B u8 flag: host FUN_0074E5F0@0x0074E61D vs CMBS FUN_00756870@0x0075689D (domain {0,1})"},
    {"rel": 0x6C, "size": 1, "family": "crew", "classification": "source_converted", "name": "seat_disable_flag_6c", "conversion": "u8", "evidence_key": "property",
     "note": "seat+0x6C u8 flag: host FUN_00783590/FUN_00758950 vs CMBS FUN_0078AF60 (domain {0})"},
)


def _properties() -> list[dict[str, Any]]:
    return _materialize_declarative_array(
        host_base=PROPERTY_BASE_HOST,
        source_base=PROPERTY_BASE_SOURCE,
        stride=PROPERTY_STRIDE,
        count=PROPERTY_COUNT,
        prefix="property",
        specs=CREW_SEAT_LAYOUT,
        applicable_scope="active_seat",
    )


def _station_sub_specs() -> tuple[dict[str, Any], ...]:
    specs: list[dict[str, Any]] = []
    for sub_idx in range(STATION_SUB_COUNT):
        base = STATION_SUB_BASE + sub_idx * STATION_SUB_STRIDE
        specs.extend((
            {"rel": base + 0x00, "size": 4, "family": "station", "classification": "source_converted",
             "name": f"sub[{sub_idx}].key", "conversion": "u32", "evidence_key": "station",
             "note": "Sub[3] key: walked by FUN_00760740 / FUN_007606E0 vs CMBS FUN_00768380 / FUN_00768320 (first zero terminates)"},
            {"rel": base + 0x04, "size": 1, "family": "station", "classification": "source_converted",
             "name": f"sub[{sub_idx}].subkey", "conversion": "u8", "evidence_key": "station",
             "note": "Sub[3] subkey: matched alongside sub[j].key against crew seat (+0x00, +0x04)"},
            {"rel": base + 0x06, "size": 4, "family": "station",
             "classification": "source_converted" if sub_idx in (0, 1) else "unknown",
             "name": f"sub[{sub_idx}].cond" if sub_idx in (0, 1) else f"sub[{sub_idx}].unknown_cond",
             "conversion": "u32" if sub_idx in (0, 1) else "opaque_bytes",
             "evidence_key": "station" if sub_idx in (0, 1) else None,
             "applicable": "active_station",
             **({"blocks": True, "block_reason": "unverified_unknown_field", "tier": "UNKNOWN",
                 "admission": "warning",
                 "note": "sub[2].cond (+0x62): semantics are unproven; its bytes are copied from the paired station container and remain an admission warning, not a hard block"}
                if sub_idx == 2 else
                {"note": ("sub[0].cond (+0x46) read by FUN_007608F0/FUN_0078B1D0; "
                          "sub[1].cond (+0x54) read by FUN_00789680@0x007897A0 vs CMBS FUN_00791120@0x00791240")})},
            {"rel": base + 0x0A, "size": 4, "family": "station", "classification": "source_converted",
             "name": f"sub[{sub_idx}].posture", "conversion": "crew_posture_enum",
             "evidence_key": "crew_posture", "gate": "crew_posture_enum",
             "blocks": True, "block_reason": "crew_posture_enum_domain",
             "note": "Sub[3] posture: FUN_007630A0 / FUN_0076AD10 index +0x4A + j*0x0E (0..28 unchanged, 29..36 -> +1)"},
        ))
    return tuple(specs)


def _station_ref_specs() -> tuple[dict[str, Any], ...]:
    specs: list[dict[str, Any]] = []
    for list_offset, list_name in ((STATION_REF_LIST_A, "ref_a"), (STATION_REF_LIST_B, "ref_b")):
        for entry_idx in range(STATION_REF_ENTRIES):
            base = list_offset + entry_idx * STATION_REF_STRIDE
            specs.extend((
                {"rel": base + 0x00, "size": 4, "family": "station", "classification": "source_converted",
                 "name": f"{list_name}[{entry_idx}].descriptor_id", "conversion": "descriptor_id_ref",
                 "evidence_key": "station", "gate": "descriptor_ref", "blocks": True,
                 "block_reason": "station_ref_descriptor_domain",
                 "note": "AS-1/AS-2: cross-station descriptor reference"},
                {"rel": base + 0x04, "size": 1, "family": "station", "classification": "source_converted",
                 "name": f"{list_name}[{entry_idx}].subkey", "conversion": "u8", "evidence_key": "station"},
                {"rel": base + 0x05, "size": 1, "family": "station", "classification": "source_converted",
                 "name": f"{list_name}[{entry_idx}].pad", "conversion": "u8", "evidence_key": "station"},
            ))
    return tuple(specs)


STATION_SUB_LAYOUT: tuple[dict[str, Any], ...] = _station_sub_specs()
STATION_REF_LAYOUT: tuple[dict[str, Any], ...] = _station_ref_specs()

STATION_LAYOUT: tuple[dict[str, Any], ...] = (
    {"rel": 0x00, "size": 4, "family": "station", "classification": "source_converted", "name": "descriptor_id",
     "conversion": "mapped_descriptor", "evidence_key": "station", "gate": "descriptor", "blocks": True,
     "block_reason": "station_descriptor_domain"},
    {"rel": 0x04, "size": 1, "family": "station", "classification": "source_converted", "name": "subkey",
     "conversion": "u8", "evidence_key": "station"},
    {"rel": 0x06, "size": 4, "family": "station", "classification": "source_converted", "name": "mount_type",
     "conversion": "u32", "evidence_key": "station"},
    {"rel": 0x0A, "size": 1, "family": "station", "classification": "source_converted", "name": "mount_index",
     "conversion": "u8", "evidence_key": "station"},
    {"rel": 0x0C, "size": 4, "family": "station", "classification": "source_converted", "name": "gate_value",
     "conversion": "u32", "evidence_key": "station"},
    {"rel": 0x10, "size": 4, "family": "station", "classification": "source_converted", "name": "armor_face_index",
     "conversion": "u32", "evidence_key": "station", "gate": "station_armor_face", "blocks": True,
     "block_reason": "station_armor_face_domain",
     "note": "station+0x10 u32 index [0..8] into identical 9x9 matrix (host 0x00B90550 / CMBS 0x00B957B0) in FUN_0077E2A0 / FUN_00785B70"},
    {"rel": 0x14, "size": 4, "family": "station", "classification": "source_converted", "name": "effect_scalar",
     "conversion": "f32_bits", "evidence_key": "station"},
    {"rel": 0x18, "size": 4, "family": "station", "classification": "source_converted", "name": "threshold_scalar_18",
     "conversion": "f32_bits", "evidence_key": "station",
     "note": "station+0x18 f32: host 0x0077E809 vs CMBS 0x007860D9 (COMISS 0.0)"},
    *STATION_REF_LAYOUT,
    *STATION_SUB_LAYOUT,
    {"rel": 0x6A, "size": 4, "family": "station", "classification": "source_converted", "name": "effect_divisor_6a",
     "conversion": "f32_bits", "evidence_key": "station",
     "note": "station+0x6A f32: host FUN_00765080@0x007657CB & FUN_00788810@0x007889EA vs CMBS FUN_0076CCF0@0x0076D43B & FUN_007902B0@0x0079048A"},
    {"rel": 0x6E, "size": 1, "family": "station", "classification": "source_converted", "name": "mount_category_flag_6e",
     "conversion": "u8", "evidence_key": "station",
     "note": "station+0x6E u8 flag (checked independently of +0x6F): host FUN_00766B40/0x00763450/0x0078DD50 vs CMBS FUN_0076E7B0/0x0076B0C0/0x00795880 (domain {0,1})"},
    {"rel": 0x6F, "size": 1, "family": "station", "classification": "source_converted", "name": "weapon_transfer_flag_6f",
     "conversion": "u8", "evidence_key": "station",
     "note": "station+0x6F u8 flag (checked independently of +0x6E): host FUN_00783D00@0x00783D5B vs CMBS FUN_0078B6C0@0x0078B71B (domain {0,1})"},
    {"rel": 0x70, "size": 4, "family": "station", "classification": "source_converted", "name": "damage_scale_70",
     "conversion": "f32_bits", "evidence_key": "station",
     "note": "station+0x70 f32: host FUN_005B75B0 & FUN_00761AD0 vs CMBS FUN_005BD750 & FUN_00769740"},
    {"rel": 0x74, "size": 1, "family": "station", "classification": "source_converted", "name": "damage_skip_flag_74",
     "conversion": "u8", "evidence_key": "station",
     "note": "station+0x74 u8 flag: host FUN_005B75B0 & FUN_00761AD0 vs CMBS FUN_005BD750 & FUN_00769740"},
)


def _stations() -> list[dict[str, Any]]:
    return _materialize_declarative_array(
        host_base=STATION_BASE_HOST,
        source_base=STATION_BASE_SOURCE,
        stride=STATION_STRIDE,
        count=STATION_COUNT,
        prefix="station",
        specs=STATION_LAYOUT,
        applicable_scope="active_station",
    )


def _inventory() -> list[dict[str, Any]]:
    out = []
    for host_base, src_base, list_name in INVENTORY_LISTS:
        for slot in range(INVENTORY_SLOTS):
            host = host_base + slot * 8
            src = src_base + slot * 8
            out.append(_entry(host, 4, "inventory", "source_converted", f"{list_name}[{slot}].ammo_id",
                              source_offset=src, conversion="mapped_ammo_id", evidence_key="inventory",
                              gate="ammo_id", blocks=True,
                              block_reason="ammo_id_domain",
                              note="ammo ids are title-local; the host id is written only from an approved ammo crosswalk entry, never inferred"))
            out.append(_entry(host + 4, 4, "inventory", "source_converted", f"{list_name}[{slot}].round_count",
                              source_offset=src + 4, conversion="u32", evidence_key="inventory",
                              gate="ammo_pair", blocks=True,
                              block_reason="ammo_id_domain",
                              note="the count is the source definition and is written as-is; it is blocked only while the id in the same slot is unmapped"))
    # AS-2: the vehicle's default smoke load is (Grenade identity, signed16 count).
    # Host +0x2434/+0x2438 -> source +0x250C/+0x2510, shape-identical
    # (FUN_00758D90 @0x007590C0/0x007590CC vs FUN_00760A60 @0x00760D90/0x00760D9C).
    #
    # FUN_0076AC50 inserts +0x2434 unchanged as the veh+0x2A4 map key (its lookup is
    # FUN_00501BF0, a std::map lower_bound that compares the dword verbatim -- no
    # domain conversion), and FUN_00757B80 looks that map up with the class-5 pool
    # row's +0x00. That field is written by grenade_class5_pool_union.cpp:494 from
    # GrenadeTableUnion::ResolveInstalledRow, so the vehicle row must carry that
    # same installed row. It is derived offline from the same-run Grenade documents
    # here; writing the source id, a pool row, an Ammo id, or a literal row is
    # refused, and an identity registered in neither domain blocks the row.
    out.append(_entry(SMOKE_SEED_HOST_KEY, 4, "inventory", "source_converted",
                      "smoke_seed.grenade_installed_row",
                      source_offset=SMOKE_SEED_SOURCE_KEY, conversion="mapped_grenade_row",
                      evidence_key="smoke_seed", gate="grenade_identity", blocks=True,
                      block_reason="grenade_identity_unresolved",
                      note=("FUN_00758D90 @0x007590CC reads this dword as the key of the "
                            "+0x2A4 map and FUN_00757B80 @0x00757CF1 looks that map up with "
                            "the class-5 pool row's +0x00 ('Grenade key'), so both sides are "
                            "the Grenade union row domain. Source +0x250C (FUN_00760A60 "
                            "@0x00760D9C) is the source Grenade identity, lowered here to the "
                            "installed Grenade union row through the same rule "
                            "grenade_class5_pool_union.cpp applies to the pool row's +0x00 "
                            "(GLOBAL_SORTED_ALLOCATION from native_rows 15). The identity "
                            "must resolve; it is never an Ammo id, never a pool row, never "
                            "a literal row, and never re-keyed through the Ammo crosswalk.")))
    out.append(_entry(SMOKE_SEED_HOST_COUNT, 2, "inventory", "source_converted",
                      "smoke_seed.count",
                      source_offset=SMOKE_SEED_SOURCE_COUNT, conversion="s16",
                      evidence_key="smoke_seed", gate="smoke_seed_count",
                      note=("signed16 at FUN_00758D90 @0x007590C0 (MOVZX then TEST CX,CX / JLE): "
                            "zero and negative counts are written unchanged and skipped by the "
                            "consumer, so the value is never clamped or normalised. Source "
                            "+0x2510 is the same field (FUN_00760A60 @0x00760D90).")))
    out.append(_entry(CARRIED_WEAPONS_HOST, CARRIED_WEAPONS_SIZE,
                      "inventory", "source_converted", "carried_weapons",
                      source_offset=CARRIED_WEAPONS_SOURCE,
                      conversion="mapped_carried_weapons", evidence_key="carried_weapons",
                      gate="carried_weapons", blocks=True,
                      block_reason="carried_weapon_identity_unresolved",
                      note=("Two 8B records; preserve kind/count and lower active kind-1 "
                            "SmallArm ids through this pack's ready union rows. "
                            "An unsupported active kind or missing union row blocks the vehicle.")))
    return out


def _judged_fields() -> list[dict[str, Any]]:
    """The host-read offsets, carrying their field-group judgement.

    Each offset that host native code addresses directly now converts from the
    paired source offset the judgement established, keeps blocking only on the
    title-local value domain the judgement leaves open, or is rewritten by a
    declared rule (battle instance state).
    """
    out: list[dict[str, Any]] = []

    # FieldsA: packed two-nibble selector; pairing verified, nibble meaning INFERRED.
    out.append(_entry(0x00F0, 4, "identity", "source_converted", "load_condition_display_mask",
                      source_offset=0x01C8, conversion="u32", evidence_key="judged_fieldsA",
                      tier="INFERRED",
                      note=("FieldsA INFERRED: FUN_006406B0 splits the dword into two 4-bit indices and "
                            "FUN_00640970 returns the first enabled candidate from the 0x7C-stride table "
                            "at 0x00C52960; the six host read sites are mirrored one-for-one by six CMBS "
                            "sites, so the offset pairing is verified and the nibble meaning is not")))
    for host, src, name, tier, note in NAME_ID_FIELDS:
        out.append(_entry(host, 4, "identity", "source_converted", name,
                          source_offset=src, conversion="mapped_name_id",
                          evidence_key="name_id_group", tier=tier, gate="name_id",
                          blocks=True, block_reason="name_id_domain", note=note))

    # FieldsC: static per-row definitions with the same access counts in both titles.
    out.append(_entry(0x0139, 1, "mobility", "source_converted", "mount_flag_byte",
                      source_offset=0x0211, conversion="u8", evidence_key="judged_fieldsC",
                      note="FieldsC: FUN_00755DF0 / CMBS FUN_0075DB10 are a byte-identical 123-byte pair"))
    out.append(_entry(0x0160, 4, "mobility", "source_converted", "roster_scalar",
                      source_offset=0x0238, conversion="u32", evidence_key="judged_fieldsC",
                      note="FieldsC: FUN_00725910 / CMBS FUN_0072E310; only 0 and 3000 occur in either image"))
    out.append(_entry(0x0168, 4, "mobility", "source_converted", "hud_bar_scalar_0",
                      source_offset=0x0240, conversion="f32", evidence_key="judged_fieldsC",
                      note="FieldsC: five-breakpoint HUD bar, FUN_006CEED0 / CMBS FUN_006D7370"))
    out.append(_entry(0x0170, 4, "mobility", "source_converted", "hud_bar_scalar_1",
                      source_offset=0x0248, conversion="f32", evidence_key="judged_fieldsC",
                      note="FieldsC: second HUD bar scalar of the same twin pair"))

    # FieldsD
    # +0x0198 (category[0].+0x18, the second angle) is emitted by the per-index
    # category loop above, and +0x0560 (`property_type_authored`) is emitted by
    # CREW_SEAT_LAYOUT (`property[0].+0x28`), so neither is duplicated here.
    out.append(_entry(SLOT_ARRAY_HOST, SLOT_ARRAY_SIZE, "armor", "source_converted", "slot_array",
                      source_offset=SLOT_ARRAY_SOURCE, conversion="slot_array_block",
                      evidence_key="slot_array", tier="INFERRED", blocks=False,
                      note=EVIDENCE["slot_array"]["note"]))

    # FieldsB
    out.append(_entry(GLYPH_GRID_HOST, GLYPH_GRID_SIZE, "model", "source_converted",
                      "glyph_grid_4x4", source_offset=GLYPH_GRID_SOURCE,
                      conversion="mapped_glyph_grid", evidence_key="glyph_grid",
                      gate="glyph_index", blocks=True, block_reason="glyph_index_domain",
                      note=("FieldsB: the registry's +0x2384 dword + residual_2388 split was a "
                            "byte-range artefact; the whole 0x40 block is one 4x4 grid of UI "
                            "image-table indices")))

    # FieldsE: the row-level armor class index.  The four seat-relative FieldsE
    # inputs (+0x0C/+0x32/+0x44/+0x5A) are emitted per seat record in
    # ``_properties()``: the host consumer indexes them with the live seat index,
    # so a flat property[0] entry left every other seat zero.
    out.append(_entry(0x2374, 4, "keyed", "source_converted", "armor_class_index",
                      source_offset=0x244C, conversion="u32", evidence_key="judged_fieldsE",
                      note=("FieldsE: row selector into the 0x1C-stride armor class table; "
                            "FUN_00782640 / CMBS FUN_0078A010 are the same 2119-byte pair and "
                            "mirror every dependent table")))

    # FieldsA +0x24BC keyed numeric table.
    out.append(_entry(KEYED_TABLE_HOST, KEYED_TABLE_HOST_SIZE, "numeric_table",
                      "source_converted", "keyed_numeric_table",
                      source_offset=KEYED_TABLE_SOURCE,
                      source_size=KEYED_TABLE_SOURCE_SIZE,
                      conversion="keyed_table_capacity_checked", evidence_key="keyed_table",
                      gate="keyed_table", blocks=True,
                      block_reason="keyed_table_capacity",
                      note=EVIDENCE["keyed_table"]["note"]))
    return out


def build_registry() -> list[dict[str, Any]]:
    """Return the complete, gap-free partition of the 0x24F8 host row."""
    fields: list[dict[str, Any]] = [
        _entry(0x000, 4, "identity", "host_structural", "proxy_row_index",
               conversion="proxy_index", evidence_key="host_row_self_index",
               blocks=True, block_reason="proxy_index_unrouted",
               note="assigned the host_template_vehicle_id proxy; HK-VEH routing review owns reachability"),
        _entry(0x004, 4, "identity", "host_structural", "persistent_token",
               conversion="persistent_token", evidence_key="persistent_token",
               blocks=True, block_reason="persistent_token_unassigned"),
    ]
    # +0x164 / +0x174 / +0x178 were residual bytes although both programs read
    # them through the row pointer.  +0x164 is a direct index (proven domain
    # 0..3); +0x174 / +0x178 index a title-local record table and are remapped
    # by name.  +0x17C stays an explicit unresolved residual.
    fields.append(_entry(0x164, 4, "mobility", "source_converted", "fx_factor_index",
                         source_offset=0x23C, conversion="u32",
                         evidence_key="fx_factor_index", gate="fx_factor_domain",
                         blocks=True, block_reason="fx_factor_index_out_of_proven_domain",
                         note=("Index into a 4-entry factor array (stride 0xC; both consumer views read entry+0x00 "
                               "and entry+0x04 as f32, the third dword's type is not established); "
                               "host 0xB8F360/0xB8F364 and CMBS 0xB94B44/0xB94B48 are byte-identical "
                               "for indices 0..3 and all 89 source rows are inside that domain. "
                               "Both consumer views (FUN_007763E0 / FUN_0077F200 and their CMBS "
                               "twins) read it the same way")))
    fields.append(_entry(0x12C, 4, "mobility", "source_converted", "class_record_index",
                         source_offset=0x204, conversion="u32",
                         evidence_key="class_record_index",
                         note=("Index into the 0x2C-stride class table (host 0x00B8BED4 / CMBS "
                               "0x00B92F24). Only record+0x00 is consumed there (compared with "
                               "0/2/3, or copied into a register); inside the 2024-byte window read "
                               "for this check that byte is identical in both titles, so the index "
                               "is copied unchanged. The one two-byte difference inside the window "
                               "sits at window byte 2022..2023, a position no consumer reads. No "
                               "domain gate: the window is a read extent, not a proven array bound")))
    for host, src, name in (
        (0x174, 0x24C, "fx_loop_idle_index"),
        (0x178, 0x250, "fx_loop_move_index"),
    ):
        fields.append(_entry(host, 4, "mobility", "source_converted", name,
                             source_offset=src, conversion="mapped_fx_index",
                             evidence_key="fx_index_remap", gate="fx_index",
                             blocks=True, block_reason="fx_record_index_unmapped",
                             note=FX_INDEX_NOTE))
    for item in MOBILITY_FIELDS:
        host, src, size, encoding, name = item[:5]
        fields.append(_entry(host, size, "mobility", "source_converted", name,
                             source_offset=src, conversion=encoding, evidence_key="mobility",
                             note=item[5] if len(item) > 5 else None))
    # +0x16C sits inside the mobility interval but is consumed by FUN_0076E270,
    # not by the FUN_00765080 / FUN_0076CCF0 family walk, so MOBILITY_FIELDS (and
    # its note) never covered it and the byte stayed a zero residual.  The name
    # records the proven expression role only; the unit is unproven.  The value is
    # the source row's f32 verbatim, including 0.0.
    for host, src, size, encoding, name in MOBILITY_QUOTIENT_FIELDS:
        fields.append(_entry(host, size, "mobility", "source_converted", name,
                             source_offset=src, conversion=encoding,
                             evidence_key="mobility_quotient",
                             note=MOBILITY_QUOTIENT_NOTE))
    fields.extend(_categories())
    fields.extend(_keyed())
    fields.extend(_properties())
    fields.extend(_stations())
    fields.extend(_inventory())
    fields.extend(_judged_fields())
    fields.append(_entry(MODEL_TOKEN_HOST, MODEL_TOKEN_SIZE, "model", "host_structural", "model_asset_token",
                         source_offset=MODEL_TOKEN_SOURCE, conversion="asset_token",
                         evidence_key="model_token", blocks=True,
                         block_reason="model_asset_token_unresolved",
                         note=("written from the export's published model-token identity for the "
                               "source token the effective row carries at +0x255A")))
    # The five bytes the part-selector readers address: one count byte plus four
    # int8 selectors.  Both programs read exactly this shape at the same distance
    # past the model token (host 0x00767937/0x00767957, source 0x0076F68B/0x0076F6A8),
    # so the pairing is verified and the bytes are copied verbatim; the value is
    # never rebuilt from a host template.  The remaining five bytes of the 10-byte
    # gap stay an unknown residual: the same distance does not prove a reader.
    fields.append(_entry(MODEL_SELECTOR_HOST, MODEL_SELECTOR_SIZE, "model", "source_converted",
                         "part_selector_list",
                         source_offset=MODEL_SELECTOR_SOURCE, conversion="bytes",
                         evidence_key="model_part_selectors",
                         note=("1-byte count + 4 int8 selectors at +0x24B2/+0x24B3 (source "
                               "+0x258A/+0x258B). FUN_00766D30 clamps the count to 4 and "
                               "compares each selector with the atoi of a part name's trailing "
                               "digits; FUN_0076E9A0 reads the same pair in CMBS. The byte "
                               "correspondence and the verbatim copy are verified; the role of "
                               "the list (which optional parts of the model a row asks for) is "
                               "inferred from that comparison and is not a per-instance "
                               "visibility or hide flag")))

    fields.sort(key=lambda e: (e["host_offset"], -e["size"]))
    for previous, following in zip(fields, fields[1:]):
        if previous["host_offset"] + previous["size"] > following["host_offset"]:
            raise ValueError(f"registry overlap at +0x{following['host_offset']:04X}")

    def _unknown_scope(offset: int) -> tuple[str, str, str]:
        if CATEGORY_BASE_HOST <= offset < CATEGORY_BASE_HOST + CATEGORY_COUNT * CATEGORY_STRIDE:
            return "armor", "active_category", "unverified_unknown_field"
        if PROPERTY_BASE_HOST <= offset < PROPERTY_BASE_HOST + PROPERTY_COUNT * PROPERTY_STRIDE:
            return "crew", "active_seat", "unverified_unknown_field"
        if STATION_BASE_HOST <= offset < STATION_BASE_HOST + STATION_COUNT * STATION_STRIDE:
            return "station", "active_station", "unverified_unknown_field"
        if KEYED_BASE_HOST <= offset < KEYED_BASE_HOST + KEYED_COUNT * KEYED_STRIDE:
            return "keyed", "active_keyed", "unverified_unknown_field"
        return "residual", "row", "unmapped_host_gap"

    def residual(offset: int, size: int) -> dict[str, Any]:
        family, applicable, block_reason = _unknown_scope(offset)
        seat_note = _seat_residual_note(offset, size)
        opaque_source = _paired_opaque_source_offset(family, offset, size)
        default_note = (
            "unmapped host-only gap without explicit source correspondence; no source coordinate is invented"
            if applicable == "row"
            else "unverified field inside a paired host/source container; opaque source bytes are retained when the whole cell fits the container"
        )
        if opaque_source is not None:
            default_note += "; source bytes are copied from the paired container and the semantic gap remains a warning"
        return _entry(offset, size, family, "unknown", f"unknown_{offset:04X}",
                      conversion="opaque_bytes" if opaque_source is not None else "unknown",
                      source_offset=opaque_source,
                      applicable=applicable,
                      blocks=True,
                      block_reason=block_reason,
                      tier="UNKNOWN",
                      admission="warning",
                      note=(seat_note or default_note))

    filled: list[dict[str, Any]] = []
    cursor = 0
    for entry in fields:
        if entry["host_offset"] > cursor:
            filled.append(residual(cursor, entry["host_offset"] - cursor))
        filled.append(entry)
        cursor = entry["host_offset"] + entry["size"]
    if cursor < HOST_ROW_SIZE:
        filled.append(residual(cursor, HOST_ROW_SIZE - cursor))
    return filled


# ---------------------------------------------------------------------------
# Binary access
# ---------------------------------------------------------------------------

def _pe_sections(path: Path) -> list[tuple[int, int, int]]:
    data = path.read_bytes()[:0x400]
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    section_count = struct.unpack_from("<H", data, e_lfanew + 6)[0]
    optional = e_lfanew + 0x18
    image_base = struct.unpack_from("<I", data, optional + 28)[0]
    table = optional + struct.unpack_from("<H", data, e_lfanew + 0x14)[0]
    sections = []
    for index in range(section_count):
        header = data[table + index * 40: table + (index + 1) * 40]
        virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from("<IIII", header, 8)
        sections.append((image_base + virtual_address, raw_size, raw_offset))
    return sections


class Image:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = path.read_bytes()
        self.sections = _pe_sections(path)

    def read(self, va: int, size: int) -> bytes:
        for base, span, raw in self.sections:
            if base <= va < base + span:
                start = raw + (va - base)
                return self.data[start:start + size]
        raise ValueError(f"VA 0x{va:X} is outside {self.path}")


# ---------------------------------------------------------------------------
# Gates
# ---------------------------------------------------------------------------

def _descriptor_payload(row: bytes) -> tuple[Any, ...]:
    """The 24-byte consumer payload of a physical 28-byte descriptor row.

    ``row`` is the id-first physical row (id at +0x00).  The payload is
    ``+0x04..+0x1B``.  Its unaligned payload DWORD at +0x12 carries the
    title-local payload index in its low 16 bits, which legitimately differs
    between titles even for an equivalent descriptor, so that half is excluded
    from the equality check.  Every other payload byte is compared verbatim:
    class, fam, f08, c0C/c0D, the DWORD's high half, d12, c16 and the trailing
    byte.  Nothing is reinterpreted through natural alignment.
    """
    return (row[0x04:0x12], row[0x14:0x1C])


def load_ammo_crosswalk(path: Path | None) -> tuple[dict[int, int] | None, str, dict[int, str]]:
    """Read another agent's ammo crosswalk.  None means "no approved mapping".

    Only entries whose status is an approved one are usable; nothing is inferred
    from numeric proximity.  Accepted shapes: a top-level list, or a list/dict
    under ``crosswalk``/``entries``/``mappings``/``ammo``.  The entry's own
    status string is returned alongside the id pair so a reused native row and a
    privately assigned shadow row stay distinguishable downstream.
    """
    if path is None:
        return None, "not_provided", {}
    if not path.is_file():
        return None, f"missing:{path}", {}

    data = json.loads(path.read_text(encoding="utf-8-sig"))
    entries: list[Any]
    if isinstance(data, list):
        entries = data
    else:
        entries = []
        for key in ("crosswalk", "entries", "mappings", "ammo", "rows", "records"):
            value = data.get(key)
            if isinstance(value, list):
                entries = value
                break
            if isinstance(value, dict):
                entries = [
                    dict(v, source_id=k) if isinstance(v, dict) else {"source_id": k, "host_ammo_id": v}
                    for k, v in value.items()
                ]
                break
        else:
            raise ValueError(f"no convertible ammo crosswalk list in {path}")

    source_keys = ("source_id", "cmbs_ammo_id", "cmbs_id", "source", "from", "cmbs")
    host_keys = ("host_ammo_id", "host_id", "cmsf2_ammo_id", "to", "host", "cmsf2")
    status_keys = ("status", "confidence", "verdict", "grade", "state")

    def _int(entry: dict[str, Any], keys: tuple[str, ...]) -> int | None:
        for key in keys:
            value = entry.get(key)
            if isinstance(value, bool):
                continue
            if isinstance(value, int):
                return value
            if isinstance(value, str) and value.strip().isdigit():
                return int(value.strip())
        return None

    mapping: dict[int, int] = {}
    statuses: dict[int, str] = {}
    rejected = 0
    for entry in entries:
        if not isinstance(entry, dict):
            rejected += 1
            continue
        source_id = _int(entry, source_keys)
        host_id = _int(entry, host_keys)
        status = ""
        for key in status_keys:
            value = entry.get(key)
            if isinstance(value, str) and value.strip():
                status = value.strip().upper()
                break
        if source_id is None or host_id is None or status not in AMMO_CROSSWALK_OK_STATUS:
            rejected += 1
            continue
        if host_id <= 0:
            rejected += 1
            continue
        mapping[source_id] = host_id
        statuses[source_id] = status
    return (mapping, f"loaded:{len(mapping)}_usable/{len(entries)}_entries:{rejected}_rejected",
            statuses)


class Gates:
    """Runtime checks for every title-local value domain this converter touches."""

    @staticmethod
    def load_carried_smallarms(path: Path | None, source_title: str) -> dict[int, dict[str, Any]]:
        if path is None:
            return {}
        if path.suffix.lower() == ".bin":
            from binary_pack_codec import BinaryPackReader
            reader = BinaryPackReader(path)
            if reader.source_title.upper() != source_title.upper():
                raise ValueError(f"{path}: SmallArm union belongs to {reader.source_title}, not {source_title}")
            document = {
                "schema": "aio.cmx2.smallarm-union.v1", "native_rows": 31,
                "rows": [
                    {"index": ident[2], "source_smallarm_id": ident[0],
                     "runtime_ready": bool(ident[3] & 1), "row_hex": raw.hex()}
                    for raw, ident in reader.rows_with_identities(33)
                    if ident is not None],
            }
        else:
            document = json.loads(path.read_text(encoding="utf-8-sig"))
        # Reuse the station producer's dense-index and row-identity authority.
        from source_station_records import _index_smallarm_union_for_class2
        return _index_smallarm_union_for_class2(document, str(path))["by_source"]

    @staticmethod
    def convert_carried_weapons(
            source_row: bytes, smallarms: dict[int, dict[str, Any]],
    ) -> tuple[bytes, list[dict[str, Any]]]:
        raw = bytearray(source_row[CARRIED_WEAPONS_SOURCE:
                                   CARRIED_WEAPONS_SOURCE + CARRIED_WEAPONS_SIZE])
        if len(raw) != CARRIED_WEAPONS_SIZE:
            raise ValueError("vehicle carried-weapon array is truncated")
        records = []
        terminated = False
        for offset in (0, 8):
            kind, source_id, count = struct.unpack_from("<Ihh", raw, offset)
            record = {"slot": offset // 8, "kind": kind,
                      "source_smallarm_id": source_id, "count": count}
            if terminated or source_id == 0 or count == 0:
                terminated = True
                record["route"] = "native_terminator_or_unconsumed_tail"
            else:
                if kind != 1:
                    raise ValueError(f"carried weapon slot {offset // 8}: unsupported active kind {kind}")
                target = smallarms.get(source_id)
                if (target is None or target.get("runtime_ready") is not True
                        or target.get("unresolved_fields") or target.get("unresolved_field_count")):
                    raise ValueError(f"carried weapon slot {offset // 8}: source SmallArm {source_id} has no ready union row")
                index = target["index"]
                if not 0 < index <= 0x7FFF:
                    raise ValueError(f"carried weapon slot {offset // 8}: union row {index} is not a positive s16")
                struct.pack_into("<h", raw, offset + 4, index)
                record.update(route="same_pack_smallarm_union", target_smallarm_union_row=index)
            records.append(record)
        return bytes(raw), records

    def __init__(self, host: Image, source: Image, crosswalk_path: Path,
                 ammo_crosswalk_path: Path | None = None,
                 station_private_refs: dict[int, dict[str, Any]] | None = None,
                 class3_union_identities: list[tuple[str, int]] | None = None,
                 primary_bindings: dict[str, Any] | None = None,
                 class5_pool_document: dict[str, Any] | None = None,
                 grenade_row_references: dict[str, Any] | None = None,
                 grenade_private_rows: dict[str, Any] | None = None,
                 sound_private_identity_path: Path | None = None,
                 source_title: str = "CMBS",
                 smallarm_union_path: Path | None = None) -> None:
        self.host = host
        self.source = source
        self.source_title = source_title
        self.carried_smallarms = self.load_carried_smallarms(smallarm_union_path, source_title)
        # The same-run private sound export, parsed once.  A row that carries a
        # private +0xE8 must be re-converted with this authority, otherwise the
        # live native comparison below would reject the very bytes the producer
        # wrote.  An explicit bad document is refused here, never ignored.
        self.sound_private_authority: dict[int, dict[str, Any]] | None = None
        if sound_private_identity_path is not None:
            try:
                sound_document = json.loads(
                    sound_private_identity_path.read_text(encoding="utf-8-sig"))
                self.sound_private_authority = (
                    station_payload_domain.load_private_sound_authority(
                        sound_document))
            except (OSError, ValueError) as exc:
                raise ValueError(
                    f"--sound-private-identity is not usable: {exc}") from exc
        data = json.loads(crosswalk_path.read_text(encoding="utf-8-sig"))
        self.descriptor_crosswalk = {int(e["cmbs_desc_id"]): e for e in data["crosswalk"]}
        self.descriptor_cache: dict[int, tuple[bool, str, int | None]] = {}
        self.descriptor_detail: dict[int, dict[str, Any]] = {}
        self.primary_bindings = primary_bindings or {}
        self.class5_pool_document = class5_pool_document or {}
        self.grenade_row_references = grenade_row_references or {}
        self.grenade_private_rows = grenade_private_rows or {}
        self.class5_pool_rows: dict[int, dict[str, Any]] = {}
        for entry in self.class5_pool_document.get("pool_rows") or []:
            if isinstance(entry, dict) and entry.get("source_title") == source_title:
                self.class5_pool_rows[int(entry.get("source_pool_index", -1))] = entry
        # Vehicle id -> the class-5 pool rows that vehicle's own station list
        # actually demands (``convert_cmbs_grenade_class5_pool.py`` walks the
        # source station list until the first zero slot, so this is the real
        # demand and not a catalog census). A vehicle absent from this mapping
        # has no class-5 pool binding at all.
        self.class5_descriptor_bindings: dict[int, int] = {}
        for entry in self.class5_pool_document.get("descriptor_bindings") or []:
            if isinstance(entry, dict):
                self.class5_descriptor_bindings[int(entry["source_descriptor_id"])] = int(
                    entry["source_pool_index"])
        self.vehicle_class5_pools: dict[int, list[int]] = {}
        for descriptor_id, vehicle_ids in (
                self.class5_pool_document.get("class5_descriptor_references") or {}).items():
            pool_index = self.class5_descriptor_bindings.get(int(descriptor_id))
            if pool_index is None:
                continue
            for vehicle_id in vehicle_ids:
                self.vehicle_class5_pools.setdefault(int(vehicle_id), []).append(pool_index)
        self.host_descriptor_rows = [
            host.read(HOST_DESCRIPTOR_PHYSICAL_TABLE_VA + index * DESCRIPTOR_STRIDE,
                      DESCRIPTOR_STRIDE)
            for index in range(DESCRIPTOR_ROW_COUNT)]
        self.source_descriptor_rows = [
            source.read(SOURCE_DESCRIPTOR_PHYSICAL_TABLE_VA + index * DESCRIPTOR_STRIDE,
                        DESCRIPTOR_STRIDE)
            for index in range(SOURCE_DESCRIPTOR_ROW_COUNT)]
        self.lookup_cache: dict[int, tuple[bool, str]] = {}
        self.material_cache: dict[int, tuple[bool, str, dict[str, Any]]] = {}
        self.ammo_map, self.ammo_state, self.ammo_status = load_ammo_crosswalk(ammo_crosswalk_path)
        self.ammo_cache: dict[int, tuple[bool, str, int | None, dict[str, Any]]] = {}
        self.fx_cache: dict[int, tuple[bool, str, int | None, dict[str, Any]]] = {}
        self.name_cache: dict[int, tuple[bool, str, int | None, dict[str, Any]]] = {}
        # Station private descriptor references (schema
        # aio.station-private-descriptors.v2, produced by
        # source_station_records.prepare_station_private_descriptor_rows, or the
        # loader pack document aio.cmx2.station-descriptor-rows.v1 derived from
        # it).  A source descriptor id present here has no host counterpart but a
        # consumer-proven host mechanism, so the vehicle row's station key /
        # cross-station reference carries
        # PRIVATE_STATION_DESCRIPTOR_REFERENCE_BASE + ordinal and the runtime
        # union installer resolves it.  Any other unresolved id stays blocked.
        self.station_private_refs = station_private_refs or {}
        # The class-3 mortar union's identity set.  Every consumer that resolves
        # a profile id to (union row, stream key) has to sort over the SAME set:
        # the allocator assigns union_row = CLASS3_HOST_ROW_COUNT + ordinal, so a
        # consumer that sees only the descriptor-referenced profiles places every
        # id at a different row than the producer that also carries the D38-only
        # profiles.  This list is that one set when the caller supplies it.
        self.class3_union_identities = (
            sorted({(str(title), int(profile_id))
                    for title, profile_id in class3_union_identities})
            if class3_union_identities else None)
        self.station_private_base = PRIVATE_STATION_DESCRIPTOR_REFERENCE_BASE
        self.station_private_cache: dict[int, tuple[bool, str, int | None, dict[str, Any]]] = {}
        self.name_namespace_error: str | None = None
        self.name_namespace_entries: list[dict[str, Any]] = []
        self.name_namespace_summary: dict[str, Any] = {}
        try:
            from materialize_cmbs_names import build_name_namespace

            catalog, _merged = build_name_namespace(ROOT / "aio")
            self.name_namespace_entries = catalog["entries"]
            self.name_namespace_summary = catalog["summary"]
        except Exception as exc:  # the namespace is optional input, not a converter crash
            self.name_namespace_error = f"{type(exc).__name__}: {exc}"

    def name_id(self, source_id: int) -> tuple[bool, str, int | None, dict[str, Any]]:
        """Map a CMBS Name ordinal to the host Name ordinal carrying the same text.

        Only a complete raw-block match reuses an existing host ordinal
        (``existing_host_name_index``); every other non-zero source Name uses its
        prepared appended ordinal (``prepared_host_index``), which makes the row
        depend on the z_aio_cmbs_names.brz extension.
        """
        if source_id in self.name_cache:
            return self.name_cache[source_id]
        if self.name_namespace_error is not None:
            result = (False, "name_namespace_unavailable", None,
                      {"error": self.name_namespace_error})
        elif not 0 <= source_id < len(self.name_namespace_entries):
            result = (False, "name_id_out_of_namespace", None,
                      {"source_id": source_id,
                       "namespace_entries": len(self.name_namespace_entries)})
        else:
            entry = self.name_namespace_entries[source_id]
            detail = {"source_id": source_id, "source_text": entry.get("source_text"),
                      "existing_host_name_index": entry.get("existing_host_name_index"),
                      "prepared_host_index": entry.get("prepared_host_index"),
                      "existing_host_name_candidates": entry.get("existing_host_name_candidates")}
            existing = entry.get("existing_host_name_index")
            if existing is not None:
                result = (True, "existing_host_name_index", int(existing),
                          detail | {"route": "existing_host_name_index"})
            else:
                result = (True, "prepared_host_name_index", int(entry["prepared_host_index"]),
                          detail | {"route": "prepared_host_name_index",
                                    "resource": NAME_RESOURCE_DEPENDENCY})
        self.name_cache[source_id] = result
        return result

    def station_private_descriptor(
            self, source_id: int) -> tuple[bool, str, int | None, dict[str, Any]] | None:
        """Validate one private station descriptor reference from the v2 document.

        Returns ``None`` when the source descriptor has no prepared private row,
        so the caller falls through to the native route.  Otherwise the row is
        checked against what the pack will actually install:

        * class 11 (APS): the producer already proved the payload's parameter-row
          window, so the reference value is the only thing to produce;
        * class 1 (primary-selector): the payload low 16 bits must be the primary
          producer's reference tag, the binding must name a complete private
          primary row, and that row's raw bytes (ordinal, key, +0x180 gate,
          digest) must still match.  A physical ordinal or the persistent key in
          the payload is never accepted, because the factory would resolve it
          through the alias/chain tables to a different row.
        * class 2 (launcher): the installed payload's +0x0E DWORD must be the
          same-run smallarm union's dense index the binding names, and the
          untouched source payload must still carry that binding's source
          smallarm id at the same offset.  The union row must be one the pack's
          union actually ships at that index with its own entry count; nothing
          else in the 24 bytes may differ.
        * class 14 (scalar magnitude): the payload is a load/weight value, so the
          reference value is the only thing to produce and the row's
          ``payload_scalar`` evidence travels with the detail unchanged.
        """
        if source_id in self.station_private_cache:
            return self.station_private_cache[source_id]
        entry = self.station_private_refs.get(source_id)
        if entry is None:
            return None
        source_class = entry.get("source_class_u32")
        if source_class == STATION_PRIVATE_APS_CLASS:
            reference = self.station_private_base + int(entry["descriptor_ordinal"])
            detail = self._station_private_detail(entry)
            result = (True, "station_private_descriptor_reference", reference, detail)
        elif source_class == STATION_PRIVATE_CLASS2_CLASS:
            result = self._class2_private_descriptor(source_id, entry)
        elif source_class == STATION_PRIVATE_CLASS3_CLASS:
            result = self._class3_private_descriptor(source_id, entry)
        elif source_class == STATION_PRIVATE_CLASS5_CLASS:
            result = self._class5_private_descriptor(source_id, entry)
        elif source_class == STATION_PRIVATE_CLASS14_CLASS:
            reference = self.station_private_base + int(entry["descriptor_ordinal"])
            detail = self._station_private_detail(entry)
            result = (True, "station_private_class14_scalar_reference", reference, detail)
        elif source_class == STATION_PRIVATE_CLASS12_CLASS:
            result = self._class12_private_descriptor(source_id, entry)
        elif source_class == STATION_PRIVATE_CLASS1_CLASS:
            result = self._class1_private_descriptor(source_id, entry)
        else:
            result = (False, "station_private_descriptor_class_unknown", None, {
                "source_descriptor_id": source_id,
                "source_class_u32": source_class,
                "row_ref": entry.get("row_ref"),
            })
        self.station_private_cache[source_id] = result
        return result

    def _station_private_detail(self, entry: dict[str, Any]) -> dict[str, Any]:
        detail = {
            "source_descriptor_id": entry.get("source_descriptor_id"),
            "source_class_u32": entry.get("source_class_u32"),
            "route": "station_private_descriptor_reference",
            "descriptor_reference_hex": entry.get("descriptor_reference_hex"),
            "row_ref": entry.get("row_ref"),
            "runtime_index_allocation": entry.get("runtime_index_allocation"),
            "evidence": "aio.station-private-descriptors.v2",
        }
        if entry.get("source_class_u32") == STATION_PRIVATE_CLASS1_CLASS:
            detail["primary_reference_tag"] = entry.get("primary_reference_tag")
            detail["primary_binding"] = entry.get("primary_binding")
        elif entry.get("source_class_u32") == STATION_PRIVATE_CLASS2_CLASS:
            binding = entry.get("class2_smallarm_binding")
            detail["class2_smallarm_binding"] = binding
            if isinstance(binding, dict):
                detail["source_smallarm_id"] = binding.get("source_smallarm_id")
                detail["target_smallarm_union_row"] = binding.get(
                    "target_smallarm_union_row")
                detail["union_entry_count"] = binding.get("union_entry_count")
        elif entry.get("source_class_u32") == STATION_PRIVATE_CLASS3_CLASS:
            profile = entry.get("mortar_profile")
            detail["mortar_profile"] = profile
            if isinstance(profile, dict):
                detail["source_profile_id"] = profile.get("source_profile_id")
                detail["prepared_union_row"] = profile.get("prepared_union_row")
                detail["prepared_stream_key"] = profile.get("prepared_stream_key")
                detail["profile_reference_hex"] = profile.get(
                    "profile_reference_hex")
                detail["consumer_fields"] = profile.get("consumer_fields")
        elif entry.get("source_class_u32") == STATION_PRIVATE_CLASS14_CLASS:
            # The class-14 payload is a magnitude: publish the producer's
            # scalar evidence (offset/width/value/semantics/consumer VAs) and
            # never a primary tag or binding.
            detail["payload_scalar"] = entry.get("payload_scalar")
        return detail

    def _class1_private_descriptor(
            self, source_id: int, entry: dict[str, Any]
    ) -> tuple[bool, str, int | None, dict[str, Any]]:
        """Verify a prepared class-1 descriptor row and the primary row it names."""
        detail = self._station_private_detail(entry)
        reasons: list[str] = []

        def fail(note: str) -> tuple[bool, str, int | None, dict[str, Any]]:
            detail["reasons"] = reasons
            return (False, note, None, detail)

        def check(condition: bool, reason: str) -> None:
            if not condition:
                reasons.append(reason)

        check(0 <= source_id < SOURCE_DESCRIPTOR_ROW_COUNT,
              "source_descriptor_id_outside_proven_extent")
        if reasons:
            return fail("station_private_class1_source_descriptor_out_of_extent")
        src_row = self.source_descriptor_rows[source_id]
        check(struct.unpack_from("<I", src_row, 0x00)[0] == source_id,
              "source_descriptor_row_id_mismatch")
        check(struct.unpack_from("<I", src_row, 0x04)[0] == STATION_PRIVATE_CLASS1_CLASS,
              "source_descriptor_class_not_class1")
        payload_dword = struct.unpack_from("<I", src_row, 0x12)[0]
        check(not payload_dword & 0xFFFF0000,
              "source_payload_dword_high_half_nonzero")
        source_selector = payload_dword & 0xFFFF
        check(entry.get("source_payload_index") == source_selector,
              "prepared_row_source_payload_index_mismatch")
        if reasons:
            return fail("station_private_class1_source_row_mismatch")

        binding = (self.primary_bindings.get("by_descriptor") or {}).get(source_id)
        if binding is None:
            reasons.append("class1_primary_binding_missing")
            return fail("descriptor_class1_private_binding_missing")
        status = binding.get("status")
        if status != CLASS1_BINDING_STATUS_PRIVATE:
            reasons.append(f"class1_primary_binding_status_{status}")
            return fail("descriptor_class1_private_binding_incomplete")
        check(binding.get("source_payload_ordinal") == source_selector,
              "class1_primary_binding_source_selector_mismatch")
        source_index = binding.get("source_primary_index")
        check(not isinstance(source_index, bool) and isinstance(source_index, int)
              and 0 <= source_index < SOURCE_PRIMARY_ROW_COUNT,
              "class1_primary_binding_source_index_invalid")
        target = binding.get("target_primary_ordinal")
        tag = binding.get("target_reference_value")
        key = binding.get("target_persistent_key")
        check(not isinstance(target, bool) and isinstance(target, int)
              and target >= PRIMARY_REFERENCE_ANCHOR_ORDINAL,
              "class1_primary_binding_target_not_appended")
        check(not isinstance(tag, bool) and isinstance(tag, int)
              and 0 < tag <= PRIMARY_REFERENCE_TAG_MAX,
              "class1_primary_binding_tag_out_of_16_bits")
        check(not isinstance(key, bool) and isinstance(key, int)
              and 1 <= key <= PRIMARY_PRIVATE_ROW_KEY_MAX,
              "class1_primary_binding_target_key_invalid")
        check(binding.get("requires_selector_resolver") is True,
              "class1_primary_binding_without_selector_resolver")
        check(binding.get("target_payload_ordinal") == tag,
              "class1_primary_binding_payload_ordinal_not_the_reference_tag")
        if (not isinstance(target, bool) and isinstance(target, int)
                and isinstance(tag, int) and not isinstance(tag, bool)
                and target >= PRIMARY_REFERENCE_ANCHOR_ORDINAL):
            check(tag == (PRIMARY_REFERENCE_TAG_BASE + target
                          - PRIMARY_REFERENCE_ANCHOR_ORDINAL),
                  "class1_primary_binding_tag_not_encodable")
        if reasons:
            return fail("station_private_class1_binding_mismatch")

        source_row = (self.primary_bindings.get("rows") or {}).get(source_index)
        if source_row is None:
            reasons.append("class1_primary_binding_source_row_missing")
            return fail("station_private_class1_source_row_missing")
        check(source_row.get("source_persistent_key")
              == binding.get("source_persistent_key"),
              "class1_primary_binding_source_key_mismatch")
        check(source_row.get("source_gate_byte_at_0x180")
              == binding.get("source_gate_byte_at_0x180"),
              "class1_primary_binding_source_gate_mismatch")
        source_primary = self.source.read(
            SOURCE_PRIMARY_ROW0_VA + source_index * SOURCE_PRIMARY_STRIDE,
            SOURCE_PRIMARY_STRIDE)
        check(struct.unpack_from("<I", source_primary, 0)[0] == source_index,
              "source_primary_row_ordinal_mismatch")
        check(struct.unpack_from("<I", source_primary, 4)[0]
              == binding.get("source_persistent_key"),
              "source_primary_row_key_mismatch")
        check(source_primary[0x180] == binding.get("source_gate_byte_at_0x180"),
              "source_primary_gate_byte_mismatch")

        target_block = source_row.get("target")
        if not isinstance(target_block, dict):
            reasons.append("class1_primary_target_row_missing")
            return fail("station_private_class1_target_row_missing")
        check(target_block.get("kind") == "private_row",
              "class1_primary_target_kind_not_private")
        check(target_block.get("logical_ordinal") == target,
              "class1_primary_target_logical_ordinal_mismatch")
        check(target_block.get("target_primary_ordinal") == target,
              "class1_primary_target_ordinal_mismatch")
        check(target_block.get("target_persistent_key") == key,
              "class1_primary_target_key_mismatch")
        check(target_block.get("payload_ordinal") == tag,
              "class1_primary_target_payload_ordinal_mismatch")
        check(target_block.get("payload_reachable") is True,
              "class1_primary_target_payload_not_reachable")
        raw_hex = target_block.get("raw_hex")
        private_row: bytes | None = None
        if isinstance(raw_hex, str):
            try:
                private_row = bytes.fromhex(raw_hex)
            except ValueError:
                private_row = None
        check(private_row is not None
              and len(private_row) == PRIMARY_PRIVATE_ROW_BYTES,
              "class1_primary_target_row_bytes_missing_or_short")
        if private_row is not None and len(private_row) == PRIMARY_PRIVATE_ROW_BYTES:
            check(struct.unpack_from("<I", private_row, PRIMARY_PRIVATE_ROW_ORDINAL_OFFSET)[0]
                  == target, "class1_primary_target_row_ordinal_mismatch")
            check(struct.unpack_from("<I", private_row, PRIMARY_PRIVATE_ROW_KEY_OFFSET)[0]
                  == key, "class1_primary_target_row_key_mismatch")
            check(private_row[PRIMARY_PRIVATE_ROW_GATE_OFFSET]
                  == binding.get("target_gate_byte_at_0x180"),
                  "class1_primary_target_row_gate_mismatch")
            digest = hashlib.sha256(private_row).hexdigest()
            check(target_block.get("row_sha256") == digest,
                  "class1_primary_target_row_digest_mismatch")
            check(binding.get("row_sha256") == digest,
                  "class1_primary_binding_row_digest_mismatch")
        if reasons:
            return fail("station_private_class1_target_row_mismatch")

        prepared_hex = entry.get("payload_hex")
        prepared = bytes.fromhex(prepared_hex) if isinstance(prepared_hex, str) else b""
        check(len(prepared) == 24, "prepared_row_payload_not_24_bytes")
        if len(prepared) == 24:
            low = STATION_PAYLOAD_DWORD_OFFSET_IN_PAYLOAD
            source_payload = src_row[0x04:0x04 + 24]
            check(prepared[low:low + 2] == tag.to_bytes(2, "little"),
                  "prepared_row_low16_not_the_reference_tag")
            check(int.from_bytes(prepared[low + 2:low + 4], "little") == 0,
                  "prepared_row_payload_high_half_nonzero")
            check(prepared[:low] == source_payload[:low]
                  and prepared[low + 2:] == source_payload[low + 2:],
                  "prepared_row_payload_not_the_source_bytes")
            check(int.from_bytes(prepared[0:4], "little")
                  == STATION_PRIVATE_CLASS1_CLASS,
                  "prepared_row_class_not_class1")
        prepared_binding = entry.get("primary_binding") or {}
        check(entry.get("primary_reference_tag") == tag,
              "prepared_row_reference_tag_mismatch")
        check(prepared_binding.get("target_primary_ordinal") == target,
              "prepared_row_target_ordinal_mismatch")
        check(prepared_binding.get("target_persistent_key") == key,
              "prepared_row_target_key_mismatch")
        check(entry.get("descriptor_reference_value_u32")
              == self.station_private_base + int(entry["descriptor_ordinal"]),
              "prepared_row_reference_value_not_base_plus_ordinal")
        if reasons:
            return fail("station_private_class1_prepared_row_mismatch")
        detail.update({
            "route": "station_private_class1_descriptor_reference",
            "descriptor_reference_hex": entry.get("descriptor_reference_hex"),
            "primary_reference_tag": tag,
            "target_primary_ordinal": target,
            "target_persistent_key": key,
            "source_primary_index": source_index,
            "target_row_sha256": binding.get("row_sha256"),
            "binding_path": self.primary_bindings.get("path"),
            "note": (
                "the descriptor payload carries the primary reference tag; the "
                "exact tag resolver maps it to the physical row at the class-1 "
                "factory join, and the vehicle station key carries "
                "0x41000000+ordinal"),
        })
        return (True, "station_private_class1_descriptor_reference",
                self.station_private_base + int(entry["descriptor_ordinal"]), detail)

    def _class2_private_descriptor(
            self, source_id: int, entry: dict[str, Any]
    ) -> tuple[bool, str, int | None, dict[str, Any]]:
        """Verify a prepared class-2 launcher row against its source payload.

        The producer already resolved the source smallarm id against the
        same-run union.  This gate re-reads the source descriptor row and the
        document's two payloads so a stale or hand-edited pairing cannot reach a
        vehicle row: the source bytes must still be the ones the descriptor row
        carries, the binding's source id must be the source payload's +0x0E
        DWORD, the installed payload must be those bytes with only that DWORD
        replaced by the binding's union row, and the union row must be a produced
        row of the declared entry count.
        """
        detail = self._station_private_detail(entry)
        reasons: list[str] = []

        def fail(note: str) -> tuple[bool, str, int | None, dict[str, Any]]:
            detail["reasons"] = reasons
            return (False, note, None, detail)

        def check(condition: bool, reason: str) -> None:
            if not condition:
                reasons.append(reason)

        check(0 <= source_id < SOURCE_DESCRIPTOR_ROW_COUNT,
              "source_descriptor_id_outside_proven_extent")
        if reasons:
            return fail("station_private_class2_source_descriptor_out_of_extent")
        source_row = self.source_descriptor_rows[source_id]
        check(struct.unpack_from("<I", source_row, 0x00)[0] == source_id,
              "source_descriptor_row_id_mismatch")
        check(struct.unpack_from("<I", source_row, 0x04)[0]
              == STATION_PRIVATE_CLASS2_CLASS,
              "source_descriptor_row_class_not_class2")
        binding = entry.get("class2_smallarm_binding")
        if not isinstance(binding, dict):
            reasons.append("class2_smallarm_binding_missing")
            return fail("station_private_class2_binding_missing")
        for label in STATION_PRIVATE_C2_BINDING_FIELDS:
            value = binding.get(label)
            if isinstance(value, bool) or not isinstance(value, int):
                reasons.append(f"class2_smallarm_binding_{label}_not_integer")
        source_payload_hex = entry.get("source_payload_hex")
        payload_hex = entry.get("payload_hex")
        if not isinstance(source_payload_hex, str) or len(source_payload_hex) != 48:
            reasons.append("class2_source_payload_hex_missing")
        if not isinstance(payload_hex, str) or len(payload_hex) != 48:
            reasons.append("class2_payload_hex_missing")
        if reasons:
            return fail("station_private_class2_binding_or_payload_invalid")
        source_payload = bytes.fromhex(source_payload_hex)
        payload = bytes.fromhex(payload_hex)
        physical_payload = source_row[0x04:0x1C]
        check(source_payload == physical_payload,
              "class2_source_payload_not_the_descriptor_row_bytes")
        low = STATION_PRIVATE_C2_DWORD_OFFSET
        source_dword = int.from_bytes(source_payload[low:low + 4], "little")
        check(source_dword == binding["source_smallarm_id"],
              "class2_source_payload_dword_not_binding_source_smallarm_id")
        expected = bytearray(source_payload)
        expected[low:low + 4] = int(binding["target_smallarm_union_row"]).to_bytes(
            4, "little")
        check(payload == bytes(expected),
              "class2_payload_not_source_bytes_with_only_the_dword_replaced")
        entry_count = binding["union_entry_count"]
        check(entry_count > STATION_PRIVATE_C2_NATIVE_UNION_ROWS,
              "class2_union_entry_count_not_above_native_rows")
        check(STATION_PRIVATE_C2_NATIVE_UNION_ROWS
              <= binding["target_smallarm_union_row"] < entry_count,
              "class2_target_union_row_outside_produced_rows")
        check(entry.get("descriptor_reference_value_u32")
              == self.station_private_base + int(entry["descriptor_ordinal"]),
              "prepared_row_reference_value_not_base_plus_ordinal")
        if reasons:
            return fail("station_private_class2_prepared_row_mismatch")
        detail.update({
            "route": "station_private_class2_descriptor_reference",
            "descriptor_reference_hex": entry.get("descriptor_reference_hex"),
            "source_smallarm_id": binding["source_smallarm_id"],
            "target_smallarm_union_row": binding["target_smallarm_union_row"],
            "union_entry_count": entry_count,
            "source_payload_hex": source_payload.hex(),
            "note": (
                "the source payload's +0x0E DWORD is the source smallarm id; the "
                "installed row carries the same-run union's dense index of that "
                "row, and the vehicle station key carries 0x41000000+ordinal"),
        })
        return (True, "station_private_class2_descriptor_reference",
                self.station_private_base + int(entry["descriptor_ordinal"]), detail)

    def _class3_private_descriptor(
            self, source_id: int, entry: dict[str, Any]
    ) -> tuple[bool, str, int | None, dict[str, Any]]:
        """Verify a prepared class-3 mortar-profile descriptor row.

        The source descriptor payload is a title-local class-3 profile index.
        The host no longer carries that profile's values in any static row
        because the profile's Ammo list resolves to this run's private Ammo
        rows.  The private descriptor row therefore carries the source 24 bytes
        with only the unaligned payload DWORD replaced by the profile reference
        tag; the standalone profile union binds that tag to the dense installed
        row, and the vehicle station key carries 0x41000000+ordinal.

        This gate re-derives the converted 0x150-byte profile row from the live
        source/host images and the same-run Ammo crosswalk, so a hand-edited
        document cannot install different consumer values.  The preview union
        row and stream key must be the deterministic identity-sorted assignment
        over every class-3 row this document carries.
        """
        detail = self._station_private_detail(entry)
        reasons: list[str] = []

        def fail(note: str) -> tuple[bool, str, int | None, dict[str, Any]]:
            detail["reasons"] = reasons
            return (False, note, None, detail)

        def check(condition: bool, reason: str) -> None:
            if not condition:
                reasons.append(reason)

        check(0 <= source_id < SOURCE_DESCRIPTOR_ROW_COUNT,
              "source_descriptor_id_outside_proven_extent")
        if reasons:
            return fail("station_private_class3_source_descriptor_out_of_extent")
        source_row = self.source_descriptor_rows[source_id]
        check(struct.unpack_from("<I", source_row, 0x00)[0] == source_id,
              "source_descriptor_row_id_mismatch")
        check(struct.unpack_from("<I", source_row, 0x04)[0]
              == STATION_PRIVATE_CLASS3_CLASS,
              "source_descriptor_row_class_not_class3")
        payload_dword = struct.unpack_from("<I", source_row, 0x12)[0]
        profile_id = entry.get("source_payload_index")
        check(not isinstance(profile_id, bool) and isinstance(profile_id, int)
              and 0 <= profile_id
              < station_payload_domain.CLASS3_SOURCE_ROW_COUNT,
              "class3_source_profile_outside_proven_rows")
        check(payload_dword & 0xFFFF0000 == 0,
              "class3_source_payload_dword_high_half_nonzero")
        check((payload_dword & 0xFFFF) == profile_id,
              "class3_source_payload_dword_not_the_profile_id")
        profile = entry.get("mortar_profile")
        if not isinstance(profile, dict):
            reasons.append("class3_mortar_profile_block_missing")
            return fail("station_private_class3_profile_block_missing")
        check(profile.get("source_profile_id") == profile_id,
              "class3_profile_block_source_id_mismatch")
        payload_hex = entry.get("payload_hex")
        if not isinstance(payload_hex, str) or len(payload_hex) != 48:
            reasons.append("class3_payload_hex_missing")
            return fail("station_private_class3_payload_invalid")
        payload = bytes.fromhex(payload_hex)
        physical_payload = source_row[0x04:0x1C]
        reference = STATION_PRIVATE_C3_PROFILE_REFERENCE_BASE | int(profile_id)
        expected = bytearray(physical_payload)
        expected[STATION_PRIVATE_C2_DWORD_OFFSET:
                 STATION_PRIVATE_C2_DWORD_OFFSET + 4] = reference.to_bytes(4, "little")
        check(payload == bytes(expected),
              "class3_payload_not_source_bytes_with_only_the_reference_dword")
        check(int.from_bytes(payload[0x0E:0x12], "little") == reference,
              "class3_payload_dword_not_the_profile_reference")
        # Deterministic identity-sorted assignment over every class-3 identity
        # the mortar union registers for this run.  The descriptor-referenced
        # rows are the minimum: a D38 ``+0x30`` reference can name a profile no
        # station descriptor mentions, and that profile is still part of the
        # same union, so restricting the sort to the descriptor set would place
        # every id at a different row than the producer did.
        class3_entries = [
            value for value in self.station_private_refs.values()
            if value.get("source_class_u32") == STATION_PRIVATE_CLASS3_CLASS]
        identities = []
        valid_assignments = True
        for value in class3_entries:
            block = value.get("mortar_profile")
            if not isinstance(block, dict):
                valid_assignments = False
                break
            value_id = block.get("source_profile_id")
            if isinstance(value_id, bool) or not isinstance(value_id, int):
                valid_assignments = False
                break
            identities.append((self.source_title, value_id))
        check(valid_assignments and len(identities) == len(class3_entries),
              "class3_document_profile_identities_invalid")
        identities = self._class3_union_identity_set(identities)
        native_keys = []
        for index in range(station_payload_domain.CLASS3_HOST_ROW_COUNT):
            native_keys.append(struct.unpack_from(
                "<I", self.host.read(
                    station_payload_domain.CLASS3_HOST_ROW_BASE
                    + index * station_payload_domain.CLASS3_HOST_STRIDE
                    + station_payload_domain.CLASS3_STREAM_KEY_OFFSET, 4), 0)[0])
        assignment = None
        try:
            assignments = station_payload_domain.class3_assign_private_identities(
                identities, native_keys)
            assignment = next(
                (value for value in assignments
                 if value["source_profile_id"] == profile_id), None)
        except ValueError as exc:
            reasons.append(f"class3_private_assignment_invalid: {exc}")
        check(assignment is not None, "class3_source_profile_not_in_document")
        if assignment is not None:
            check(profile.get("prepared_union_row") == assignment["union_row"],
                  "class3_prepared_union_row_not_the_assigned_row")
            check(profile.get("prepared_stream_key") == assignment["stream_key"],
                  "class3_prepared_stream_key_not_the_assigned_key")
        if reasons:
            return fail("station_private_class3_assignment_invalid")
        assert assignment is not None
        conversion = station_payload_domain.class3_convert_profile(
            self.source, self.host, int(profile_id), self.ammo_map,
            self.name_namespace_entries,
            assignment["union_row"], assignment["stream_key"],
            ammo_status=self.ammo_status,
            private_sound_authority=self.sound_private_authority)
        detail["profile_conversion"] = conversion
        if not conversion.get("ok"):
            reasons.extend(conversion.get("unresolved_reasons") or
                           ["class3_profile_conversion_failed"])
            return fail("station_private_class3_profile_conversion_failed")
        check(profile.get("host_row_hex") == conversion["host_row_hex"],
              "class3_host_row_differs_from_live_conversion")
        check(profile.get("source_row_hex") == conversion["source_row_hex"],
              "class3_source_row_differs_from_live_source")
        check(profile.get("name") == conversion.get("name"),
              "class3_name_binding_differs_from_live_conversion")
        check(profile.get("ammo_bindings") == conversion.get("ammo_bindings"),
              "class3_ammo_bindings_differ_from_live_conversion")
        check(entry.get("descriptor_reference_value_u32")
              == self.station_private_base + int(entry["descriptor_ordinal"]),
              "prepared_row_reference_value_not_base_plus_ordinal")
        if reasons:
            return fail("station_private_class3_prepared_row_mismatch")
        detail.update({
            "route": "station_private_class3_mortar_profile_reference",
            "descriptor_reference_hex": entry.get("descriptor_reference_hex"),
            "source_profile_id": profile_id,
            "profile_reference_hex": "0x%08X" % reference,
            "prepared_union_row": assignment["union_row"],
            "prepared_stream_key": assignment["stream_key"],
            "host_row_hex": conversion["host_row_hex"],
            "name_binding": conversion.get("name"),
            "ammo_bindings": conversion.get("ammo_bindings"),
            "consumer_fields": conversion.get("consumer_fields"),
            "note": (
                "the class-3 descriptor payload is the source profile index; the "
                "private descriptor carries 0x4D000000|profile id until the "
                "profile union binds the installed row, and the vehicle station "
                "key carries 0x41000000+ordinal"),
        })
        return (True, "station_private_class3_mortar_profile_reference",
                self.station_private_base + int(entry["descriptor_ordinal"]), detail)

    def _class5_private_descriptor(
            self, source_id: int, entry: dict[str, Any]
    ) -> tuple[bool, str, int | None, dict[str, Any]]:
        """Verify a prepared class-5 smoke/loadout pool reference row.

        The descriptor payload ``+0x0E`` becomes ``0x4E000000|source_pool_index``
        and the class-5 pool union binds it to the assigned union pool row.  The
        row is verified against the source descriptor bytes, the same-run pool
        document (the pool row's hex and its Grenade identity/tag), and the
        deterministic union-row preview the runtime recomputes.  The pool row
        itself is checked byte-for-byte against a live conversion, so a stale or
        hand-edited document is refused.
        """
        detail = self._station_private_detail(entry)
        reasons: list[str] = []

        def fail(note: str) -> tuple[bool, str, int | None, dict[str, Any]]:
            detail["reasons"] = reasons
            return (False, note, None, detail)

        def check(condition: bool, reason: str) -> None:
            if not condition:
                reasons.append(reason)

        check(0 <= source_id < SOURCE_DESCRIPTOR_ROW_COUNT,
              "source_descriptor_id_outside_proven_extent")
        if reasons:
            return fail("station_private_class5_source_descriptor_out_of_extent")
        src_row = self.source_descriptor_rows[source_id]
        check(struct.unpack_from("<I", src_row, 0x00)[0] == source_id,
              "source_descriptor_row_id_mismatch")
        check(struct.unpack_from("<I", src_row, 0x04)[0] == STATION_PRIVATE_CLASS5_CLASS,
              "source_descriptor_class_not_class5")
        payload_dword = struct.unpack_from("<I", src_row, 0x12)[0]
        check(not payload_dword & 0xFFFF0000,
              "source_payload_dword_high_half_nonzero")
        pool_index = payload_dword & 0xFFFF
        check(entry.get("source_payload_index") == pool_index,
              "prepared_row_source_payload_index_mismatch")
        if reasons:
            return fail("station_private_class5_source_row_mismatch")
        pool = entry.get("class5_pool_row")
        if not isinstance(pool, dict):
            reasons.append("class5_pool_row_binding_missing")
            return fail("station_private_class5_pool_row_missing")
        check(pool.get("source_pool_index") == pool_index,
              "class5_binding_pool_index_mismatch")
        expected_tag = (station_payload_domain.CLASS5_POOL_REFERENCE_BASE
                        | pool_index)
        check(pool.get("pool_reference_value_u32") == expected_tag,
              "class5_pool_reference_tag_mismatch")
        payload_hex = entry.get("payload_hex")
        check(isinstance(payload_hex, str)
              and len(payload_hex) == 48,
              "class5_payload_hex_missing_or_short")
        if isinstance(payload_hex, str) and len(payload_hex) == 48:
            prepared = bytes.fromhex(payload_hex)
            check(struct.unpack_from("<I", prepared, 0x0E)[0] == expected_tag,
                  "class5_prepared_payload_dword_not_the_pool_tag")
            check(prepared[:0x0E] == src_row[0x04:0x12]
                  and prepared[0x12:] == src_row[0x16:0x1C],
                  "class5_prepared_payload_bytes_differ_from_source")
        document_row = self.class5_pool_rows.get(pool_index)
        check(document_row is not None,
              "class5_pool_row_not_in_same_run_document")
        if document_row is not None:
            check(pool.get("union_pool_row") == document_row.get("union_pool_row"),
                  "class5_pool_union_row_differs_from_document")
            check(pool.get("row_hex") == document_row.get("row_hex"),
                  "class5_pool_row_hex_differs_from_document")
            check(pool.get("source_grenade_id")
                  == document_row.get("source_grenade_id"),
                  "class5_pool_grenade_identity_differs_from_document")
            live = station_payload_domain.class5_convert_pool_row(
                self.source, pool_index,
                int(pool.get("union_pool_row") or -1), host=self.host,
                private_sound_authority=self.sound_private_authority)
            detail["pool_conversion"] = live
            if live.get("ok"):
                check(pool.get("row_hex") == live["row_hex"],
                      "class5_pool_row_hex_differs_from_live_conversion")
                check(pool.get("source_row_hex") == live["source_row_hex"],
                      "class5_pool_source_row_differs_from_live_source")
                document_sound = pool.get("sound_identity")
                live_sound = live.get("sound_identity") or {}
                check(isinstance(document_sound, dict),
                      "class5_pool_sound_identity_missing")
                if isinstance(document_sound, dict):
                    # Only the fields a status defines are compared: a native or
                    # silent entry carries no private fields and any extra field
                    # it may grow later is ignored rather than required.
                    for key in ("status", "source_sound_id", "host_sound_id",
                                "sound_name"):
                        check(document_sound.get(key) == live_sound.get(key),
                              f"class5_sound_identity_{key}_differs_from_live_conversion")
                    if (document_sound.get("status")
                            == station_payload_domain.CLASS5_SOUND_STATUS_RESOLVED):
                        try:
                            fresh_row = bytes.fromhex(pool.get("row_hex") or "")
                        except (TypeError, ValueError):
                            fresh_row = b""
                        host_sound_id = document_sound.get("host_sound_id")
                        check(not isinstance(host_sound_id, bool)
                              and isinstance(host_sound_id, int)
                              and len(fresh_row) == 0x2C
                              and struct.unpack_from("<I", fresh_row, 0x28)[0]
                              == host_sound_id,
                              "class5_pool_row_plus28_not_the_resolved_host_sound_id")
                    elif (document_sound.get("status")
                          == station_payload_domain.CLASS5_SOUND_STATUS_PRIVATE):
                        try:
                            fresh_row = bytes.fromhex(pool.get("row_hex") or "")
                        except (TypeError, ValueError):
                            fresh_row = b""
                        private_id = document_sound.get("private_definition_id")
                        check(not isinstance(private_id, bool)
                              and isinstance(private_id, int)
                              and len(fresh_row) == 0x2C
                              and struct.unpack_from("<I", fresh_row, 0x28)[0]
                              == private_id,
                              "class5_pool_row_plus28_not_the_private_definition_id")
                        check(document_sound.get("host_sound_id") is None,
                              "class5_private_sound_identity_carries_a_host_id")
                        for key in ("private_definition_id",
                                    "private_definition_name"):
                            check(document_sound.get(key) == live_sound.get(key),
                                  "class5_sound_identity_"
                                  f"{key}_differs_from_live_conversion")
                    elif (document_sound.get("status")
                          == station_payload_domain.CLASS5_SOUND_STATUS_SILENT):
                        try:
                            fresh_row = bytes.fromhex(pool.get("row_hex") or "")
                        except (TypeError, ValueError):
                            fresh_row = b""
                        check(len(fresh_row) == 0x2C
                              and struct.unpack_from("<I", fresh_row, 0x28)[0] == 0
                              and document_sound.get("source_sound_id") == 0,
                              "class5_silent_sound_row_is_not_zero")
                    else:
                        reasons.append("class5_sound_identity_unresolved")
            else:
                reasons.extend(live.get("unresolved_reasons") or
                               ["class5_pool_live_conversion_failed"])
        grenade_id = pool.get("source_grenade_id")
        if isinstance(grenade_id, int) and not isinstance(grenade_id, bool):
            binding = self.class5_grenade_binding(grenade_id)
            detail["grenade_binding"] = binding
            if binding is not None:
                check(binding.get("status") == "converted"
                      or binding.get("status") == "native_bound",
                      "class5_grenade_row_not_converted")
        check(entry.get("descriptor_reference_value_u32")
              == self.station_private_base + int(entry["descriptor_ordinal"]),
              "prepared_row_reference_value_not_base_plus_ordinal")
        if reasons:
            return fail("station_private_class5_prepared_row_mismatch")
        detail.update({
            "route": "station_private_class5_pool_reference",
            "descriptor_reference_hex": entry.get("descriptor_reference_hex"),
            "source_pool_index": pool_index,
            "pool_reference_hex": "0x%08X" % expected_tag,
            "union_pool_row": pool.get("union_pool_row"),
            "source_grenade_id": grenade_id,
            "pool_row_hex": pool.get("row_hex"),
            "unresolved_fields": pool.get("unresolved_fields"),
            "note": (
                "the class-5 descriptor payload is a source pool index; the "
                "private descriptor carries 0x4E000000|pool index until the "
                "class-5 pool union binds the installed row, whose +0x00 is the "
                "installed Grenade union row (native or appended) -- the "
                "smokescreen effect scalar/count/x2 branch therefore reads the "
                "converted source data"),
        })
        return (True, "station_private_class5_pool_reference",
                self.station_private_base + int(entry["descriptor_ordinal"]), detail)

    def class5_grenade_binding(self, source_grenade_id: int) -> dict[str, Any] | None:
        """Join one class-5 pool Grenade id onto the converted row document.

        ``grenade_private_rows.json`` / ``grenade_row_references.json`` are the
        converter's outputs.  When the gate is given neither document, the
        binding is unknown and the check is skipped; when given, the pool's
        Grenade id must appear in the demand and be converted (native or
        appended), never left as a source-only id.
        """
        if not self.grenade_row_references:
            return None
        for row in self.grenade_row_references.get("entries") or []:
            if int(row.get("source_grenade_id", 0)) == source_grenade_id:
                mode = row.get("mode")
                return {
                    "status": "native_bound" if mode == "native" else "converted",
                    "mode": mode,
                    "host_row": row.get("host_row"),
                    "reference": row.get("reference"),
                }
        return {"status": "missing", "mode": None,
                "note": "the class-5 pool row names a Grenade id the same-run "
                        "conversion did not demand/convert"}

    def grenade_installed_row(self, vehicle_id: int, source_grenade_id: int) -> dict[str, Any]:
        """Resolve the installed Grenade row a vehicle row must name at +0x2434.

        The value must equal the ``+0x00`` of the class-5 pool row that this
        vehicle's own station list demands, because ``FUN_0076AC50`` inserts the
        dword unchanged as the ``veh+0x2A4`` map key and ``FUN_00757B80`` looks
        that map up with the bound pool row's ``+0x00``.  A vehicle with no
        class-5 pool binding therefore has nothing for the consumer to find: its
        pair stays zero and the row is not blocked (a zero ``+0x2438`` is skipped
        by the consumer's ``TEST CX,CX / JLE``).  The pool association is the
        producer's own demand walk, never a Grenade-identity lookup, so a vehicle
        is never given a key just because the identity happens to be converted.
        """
        pool_indices = sorted(set(self.vehicle_class5_pools.get(vehicle_id) or []))
        if not pool_indices:
            return {"status": "no_class5_pool", "installed_row": 0,
                    "note": ("the vehicle's station list demands no class-5 pool, so "
                             "there is no bound pool row for the consumer to match; the "
                             "pair stays zero and the row is not blocked")}
        pool_grenade_ids = {
            int(self.class5_pool_rows[index]["source_grenade_id"])
            for index in pool_indices if index in self.class5_pool_rows}
        if source_grenade_id not in pool_grenade_ids:
            return {"status": "unmatched_class5_pool",
                    "note": ("the vehicle's class-5 pool rows carry Grenade identities "
                             f"{sorted(pool_grenade_ids)} but the row key is "
                             f"{source_grenade_id}; the pair does not describe a bound "
                             "pool row")}
        binding = self.class5_grenade_binding(source_grenade_id)
        if binding is None:
            return {"status": "unknown",
                    "note": "no grenade_row_references document was supplied, so the "
                            "installed row of this identity cannot be resolved"}
        if binding.get("status") == "missing":
            return {"status": "missing", "source_grenade_id": source_grenade_id,
                    "note": binding.get("note")}
        if binding.get("mode") == "native":
            return {"status": "resolved", "mode": "native",
                    "installed_row": int(binding["host_row"]),
                    "source_grenade_id": source_grenade_id}
        policy = (self.grenade_private_rows or {}).get("identity_policy") or {}
        order = policy.get("order")
        if policy.get("status") != "GLOBAL_SORTED_ALLOCATION" or order != "(source_title, source_grenade_id)":
            return {"status": "unknown", "source_grenade_id": source_grenade_id,
                    "note": "grenade_private_rows.json#/identity_policy is absent or does "
                            "not declare GLOBAL_SORTED_ALLOCATION ordered by "
                            "(source_title, source_grenade_id), so the private union row "
                            "cannot be derived"}
        appends = sorted(
            (str(entry.get("source_title")), int(entry.get("source_grenade_id", 0)))
            for entry in (self.grenade_row_references.get("entries") or [])
            if entry.get("mode") == "appended")
        identity = (self.source_title, source_grenade_id)
        if identity not in appends:
            return {"status": "missing", "source_grenade_id": source_grenade_id,
                    "note": "the identity is not an appended Grenade row of this run"}
        return {"status": "resolved", "mode": "appended",
                "installed_row": int(policy.get("native_rows", 15)) + appends.index(identity),
                "source_grenade_id": source_grenade_id}

    def _class12_private_descriptor(
            self, source_id: int, entry: dict[str, Any]
    ) -> tuple[bool, str, int | None, dict[str, Any]]:
        """Verify a prepared class-12 payload-preserving descriptor row.

        Class 12 takes dispatch case 0, so no runtime object is constructed.
        Two captured consumers nevertheless read the descriptor payload and
        index a 0x10-byte table (``FUN_0066C160`` source / ``FUN_00664950``
        host, plus case 0xc of ``FUN_0076CCF0`` / ``FUN_00765080``).  The host
        has no native class-12 descriptor with the source payload, but the host
        table row at the source payload is byte-identical to the source row.
        The private row carries the source 24-byte payload verbatim; this gate
        re-reads both table rows and requires the producer's evidence to agree,
        so a hand-edited document cannot install a different row.
        """
        detail = self._station_private_detail(entry)
        reasons: list[str] = []

        def fail(note: str) -> tuple[bool, str, int | None, dict[str, Any]]:
            detail["reasons"] = reasons
            return (False, note, None, detail)

        def check(condition: bool, reason: str) -> None:
            if not condition:
                reasons.append(reason)

        check(0 <= source_id < SOURCE_DESCRIPTOR_ROW_COUNT,
              "source_descriptor_id_outside_proven_extent")
        if reasons:
            return fail("station_private_class12_source_descriptor_out_of_extent")
        source_row = self.source_descriptor_rows[source_id]
        check(struct.unpack_from("<I", source_row, 0x00)[0] == source_id,
              "source_descriptor_row_id_mismatch")
        check(struct.unpack_from("<I", source_row, 0x04)[0]
              == STATION_PRIVATE_CLASS12_CLASS,
              "source_descriptor_row_class_not_class12")
        payload_hex = entry.get("payload_hex")
        if not isinstance(payload_hex, str) or len(payload_hex) != 48:
            reasons.append("class12_payload_hex_missing")
            return fail("station_private_class12_payload_invalid")
        payload = bytes.fromhex(payload_hex)
        check(payload == source_row[0x04:0x1C],
              "class12_payload_not_the_source_descriptor_bytes")
        payload_index = entry.get("source_payload_index")
        check(not isinstance(payload_index, bool)
              and isinstance(payload_index, int)
              and 0 <= payload_index < station_payload_domain.CLASS12_TABLE_ROWS,
              "class12_payload_index_outside_proven_rows")
        if isinstance(payload_index, int) and not isinstance(payload_index, bool):
            check(int.from_bytes(payload[0x0E:0x12], "little") == payload_index,
                  "class12_payload_dword_not_the_declared_index")
            check(int.from_bytes(payload[0x10:0x12], "little") == 0,
                  "class12_payload_dword_high_half_nonzero")
        else:
            payload_index = None
        table_evidence = entry.get("class12_payload_table")
        if not isinstance(table_evidence, dict):
            table_evidence = entry.get("payload_table")
        if not isinstance(table_evidence, dict):
            reasons.append("class12_payload_table_evidence_missing")
        if reasons:
            return fail("station_private_class12_payload_or_evidence_invalid")
        assert payload_index is not None
        source_table = station_payload_domain.class12_table_row(
            self.source, payload_index, True)
        host_table = station_payload_domain.class12_table_row(
            self.host, payload_index, False)
        check(source_table["row_hex"] == host_table["row_hex"],
              "class12_source_and_host_table_rows_differ")
        candidates = [
            index for index, host_row in enumerate(self.host_descriptor_rows)
            if (struct.unpack_from("<I", host_row, 0x04)[0]
                == STATION_PRIVATE_CLASS12_CLASS
                and _descriptor_payload(host_row) == _descriptor_payload(source_row))]
        check(bool(candidates), "class12_host_native_22byte_row_missing")
        check(all(struct.unpack_from("<I", self.host_descriptor_rows[index], 0x12)[0]
                  != payload_index for index in candidates),
              "class12_host_native_row_already_carries_this_payload")
        check(table_evidence.get("source_table_row_hex") == source_table["row_hex"],
              "class12_evidence_source_table_row_mismatch")
        check(table_evidence.get("host_table_row_hex") == host_table["row_hex"],
              "class12_evidence_host_table_row_mismatch")
        check(table_evidence.get("payload_index") == payload_index,
              "class12_evidence_payload_index_mismatch")
        check(entry.get("descriptor_reference_value_u32")
              == self.station_private_base + int(entry["descriptor_ordinal"]),
              "prepared_row_reference_value_not_base_plus_ordinal")
        if reasons:
            return fail("station_private_class12_prepared_row_mismatch")
        detail.update({
            "route": "station_private_class12_payload_reference",
            "descriptor_reference_hex": entry.get("descriptor_reference_hex"),
            "payload_index": payload_index,
            "source_table_row_hex": source_table["row_hex"],
            "host_table_row_hex": host_table["row_hex"],
            "host_native_descriptor_candidates": candidates,
            "note": (
                "class 12 builds no runtime object; the captured consumers index "
                "the 0x10-byte table with the payload and the two rows are "
                "byte-identical, so the private row preserves the source payload "
                "verbatim while the vehicle station key carries "
                "0x41000000+ordinal"),
        })
        return (True, "station_private_class12_payload_reference",
                self.station_private_base + int(entry["descriptor_ordinal"]), detail)

    def descriptor(self, source_id: int) -> tuple[bool, str, int | None]:
        if source_id in self.descriptor_cache:
            return self.descriptor_cache[source_id]
        entry = self.descriptor_crosswalk.get(source_id)
        if not 0 <= source_id < SOURCE_DESCRIPTOR_ROW_COUNT:
            result = (False, "source_descriptor_id_outside_proven_extent", None)
        else:
            src_row = self.source_descriptor_rows[source_id]
            if struct.unpack_from("<I", src_row, 0)[0] != source_id:
                result = (False, "source_descriptor_row_id_mismatch", None)
            elif struct.unpack_from("<I", src_row, 0x04)[0] == 1:
                result, detail = self._descriptor_class1(source_id, src_row, entry or {})
                if detail:
                    self.descriptor_detail[source_id] = detail
            elif struct.unpack_from("<I", src_row, 0x04)[0] in STATION_PAYLOAD_DOMAIN_CLASSES:
                result, detail = self._descriptor_payload_domain(
                    source_id, src_row, entry or {})
                self.descriptor_detail[source_id] = detail
            elif entry is None:
                result = (False, "descriptor_not_in_crosswalk", None)
            elif entry.get("confidence") != "EXACT":
                result = (False, f"descriptor_confidence_{entry.get('confidence')}", None)
            else:
                host_id = int(entry["host_desc_id"])
                if not 0 <= host_id < DESCRIPTOR_ROW_COUNT:
                    result = (False, "host_descriptor_id_out_of_range", None)
                else:
                    host_row = self.host_descriptor_rows[host_id]
                    if struct.unpack_from("<I", host_row, 0)[0] != host_id:
                        result = (False, "host_descriptor_row_id_mismatch", None)
                    elif _descriptor_payload(src_row) != _descriptor_payload(host_row):
                        result = (False, "descriptor_payload_bytes_differ", None)
                    else:
                        result = (True, "descriptor_payload_bytes_equal", host_id)
        self.descriptor_cache[source_id] = result
        return result

    def _class3_profile_assignment(self, source_payload: int) -> dict[str, Any] | None:
        """Preview the identity-sorted union row/stream key for one profile.

        This is the same assignment the standalone mortar union module applies
        over the class-3 rows the station document carries, restricted to the
        live document.  It only supplies the preview bytes to the consumer-domain
        resolver; the runtime re-assigns against every registered pack.
        """
        entries = [value for value in self.station_private_refs.values()
                   if value.get("source_class_u32") == STATION_PRIVATE_CLASS3_CLASS]
        identities: list[tuple[str, int]] = []
        for entry in entries:
            block = entry.get("mortar_profile")
            profile_id = (block.get("source_profile_id")
                          if isinstance(block, dict) else None)
            if isinstance(profile_id, bool) or not isinstance(profile_id, int):
                return None
            identities.append((self.source_title, profile_id))
        if not any(profile_id == source_payload for _, profile_id in identities):
            return None
        identities = self._class3_union_identity_set(identities)
        native_keys = [
            struct.unpack_from(
                "<I", self.host.read(
                    station_payload_domain.CLASS3_HOST_ROW_BASE
                    + index * station_payload_domain.CLASS3_HOST_STRIDE
                    + station_payload_domain.CLASS3_STREAM_KEY_OFFSET, 4), 0)[0]
            for index in range(station_payload_domain.CLASS3_HOST_ROW_COUNT)]
        try:
            assignments = station_payload_domain.class3_assign_private_identities(
                identities, native_keys)
        except ValueError:
            return None
        return next((value for value in assignments
                     if value["source_profile_id"] == source_payload), None)

    def _class3_union_identity_set(
            self, descriptor_identities: list[tuple[str, int]]
            ) -> list[tuple[str, int]]:
        """The identity set every class-3 consumer has to sort over.

        ``class3_assign_private_identities`` derives a row from the position of
        an identity in an identity-sorted sequence, so two consumers that see
        different sets disagree about every row.  The descriptor-referenced
        profiles are always included; when the caller supplies the union's own
        identity set (the profiles the same run converted), that set is the
        authority and the descriptor rows must be a subset of it.  A descriptor
        profile outside it means the two documents describe different unions, so
        the caller's set is refused rather than silently narrowed.
        """
        if self.class3_union_identities is None:
            return sorted({(str(title), int(profile_id))
                           for title, profile_id in descriptor_identities})
        union = set(self.class3_union_identities)
        descriptor = {(str(title), int(profile_id))
                      for title, profile_id in descriptor_identities}
        if not descriptor <= union:
            raise ValueError(
                "the station document references class-3 profile(s) "
                f"{sorted(descriptor - union)} that the run's mortar union did "
                "not register")
        return sorted(union)

    def _descriptor_payload_domain(
            self, source_id: int, src_row: bytes, entry: dict[str, Any]
            ) -> tuple[tuple[bool, str, int | None], dict[str, Any]]:
        """Resolve class 3/5/12 through the captured consumer domain.

        The wave-25 crosswalk compares the 24-byte descriptor payload with the
        low 16 bits of the ``+0x12`` DWORD excluded.  For classes 3, 5 and 12
        that half is not a selector: it is the index into a title-local table
        the constructor or a later consumer reads.  The candidates here are the
        actual host descriptor rows whose class and 22-byte payload outside that
        half are equal; ``station_payload_domain`` then compares the values the
        captured consumers read, not the index numbers.

        A native reuse is returned only when the module finds exactly one host
        profile whose consumer-visible values are identical.  A class-12 row
        with no equal native profile but an equal host table row at the source
        payload is reported as ``private_row_required``; the private-row
        producer must carry that payload verbatim.  Everything else is an
        explicit unresolved result with the compared rows and values, never a
        same-number fallback.
        """
        source_class = struct.unpack_from("<I", src_row, 0x04)[0]
        source_payload = struct.unpack_from("<I", src_row, 0x12)[0]
        host_candidates: list[dict[str, Any]] = []
        source_payload_key = _descriptor_payload(src_row)
        for host_id, host_row in enumerate(self.host_descriptor_rows):
            if struct.unpack_from("<I", host_row, 0x04)[0] != source_class:
                continue
            if _descriptor_payload(host_row) != source_payload_key:
                continue
            host_candidates.append({
                "descriptor_id": host_id,
                "payload": struct.unpack_from("<I", host_row, 0x12)[0],
                "payload_equal": True,
                "row_hex": host_row.hex(),
            })
        detail: dict[str, Any] = {
            "source_descriptor_id": source_id,
            "source_class_u32": source_class,
            "source_payload_u32": source_payload,
            "crosswalk_host_descriptor": entry.get("host_desc_id"),
            "crosswalk_confidence": entry.get("confidence"),
            "host_descriptor_candidates": host_candidates,
            "consumer_domain": None,
        }
        if source_class == 5:
            prepared_pool_row = None
            pool_entry = self.class5_pool_rows.get(source_payload)
            if pool_entry is not None:
                prepared_pool_row = {
                    "ok": True,
                    "source_pool_index": source_payload,
                    "union_pool_row": pool_entry.get("union_pool_row"),
                    "source_grenade_id": pool_entry.get("source_grenade_id"),
                    "row_hex": pool_entry.get("row_hex"),
                    "source_row_hex": pool_entry.get("source_row_hex"),
                }
            resolution = station_payload_domain.resolve_class5(
                self.source, self.host, source_payload, host_candidates,
                prepared_pool_row=prepared_pool_row)
        elif source_class == 12:
            resolution = station_payload_domain.resolve_class12(
                self.source, self.host, source_payload, host_candidates)
        else:
            preview = self._class3_profile_assignment(source_payload)
            resolution = station_payload_domain.resolve_class3(
                self.source, self.host, source_payload, host_candidates,
                self.ammo_map,
                name_entries=self.name_namespace_entries,
                prepared_union_row=preview["union_row"] if preview else 0,
                prepared_stream_key=preview["stream_key"] if preview else 0)
        detail["consumer_domain"] = resolution
        if resolution.get("native_reuse_ok"):
            host_id = resolution.get("host_descriptor_id")
            if (isinstance(host_id, bool) or not isinstance(host_id, int)
                    or not 0 <= host_id < DESCRIPTOR_ROW_COUNT):
                detail["note"] = "payload-domain resolution named no usable host row"
                return (False, "descriptor_payload_domain_host_id_invalid", None), detail
            host_row = self.host_descriptor_rows[host_id]
            if (struct.unpack_from("<I", host_row, 0x04)[0] != source_class
                    or _descriptor_payload(host_row) != source_payload_key):
                detail["note"] = (
                    "the payload-domain resolver named a host row whose "
                    "class/22-byte payload is not the source candidate")
                return (False, "descriptor_payload_domain_host_row_mismatch", None), detail
            detail["host_descriptor_id"] = host_id
            detail["host_payload_u32"] = resolution.get("host_payload")
            detail["note"] = (
                "the host descriptor was chosen by the captured consumer values "
                "(class-5 pool/effect rows, class-3 translated ammo profile, or "
                "class-12 table row), not by same-number payload equality")
            return (True, "descriptor_payload_domain_equal", host_id), detail
        if resolution.get("private_row_required"):
            if source_class == STATION_PRIVATE_CLASS5_CLASS:
                private = self.station_private_descriptor(source_id)
                detail["private_station_row"] = private[3] if private else None
                if private is not None and private[0]:
                    detail["note"] = (
                        "no host native pool row reproduces every captured "
                        "class-5 consumer value and the projectile identity; the "
                        "prepared class-5 descriptor row names the private pool "
                        "row whose +0x00 is the installed Grenade union row, "
                        "including the x2 effect branch")
                    return (True, private[1], private[2]), detail
                detail["note"] = (
                    "the class-5 pool conversion is complete, but the class-5 "
                    "station descriptor row is not registered in the same-run "
                    "private descriptor document")
                return (False, "descriptor_payload_domain_private_pool_row_missing",
                        None), detail
            if source_class == STATION_PRIVATE_CLASS3_CLASS:
                private = self.station_private_descriptor(source_id)
                detail["private_station_row"] = private[3] if private else None
                if private is not None and private[0]:
                    detail["note"] = (
                        "no static host profile can carry the same-run private "
                        "Ammo ids; the prepared class-3 descriptor row names the "
                        "profile reference and the standalone profile union "
                        "installs the converted 0x150-byte host row")
                    return (True, private[1], private[2]), detail
                detail["note"] = (
                    "the private mortar profile conversion is complete, but the "
                    "class-3 station descriptor row is not registered in the "
                    "same-run private descriptor document")
                return (False, "descriptor_payload_domain_private_profile_required",
                        None), detail
            detail["note"] = (
                "no host native descriptor carries the equal consumer row; a "
                "private descriptor row with the source payload verbatim can "
                "install it, but only when the pack/runtime accepts class 12")
            return (False, "descriptor_payload_domain_private_row_required", None), detail
        detail["note"] = resolution.get("unresolved_reason") or (
            "the captured consumer values do not match any host descriptor row")
        return (False, "descriptor_payload_domain_unresolved", None), detail

    def _descriptor_class1(self, source_id: int, src_row: bytes,
                           entry: dict[str, Any]
                           ) -> tuple[tuple[bool, str, int | None], dict[str, Any]]:
        """Resolve a class-1 (HeavyGun) descriptor through the primary bindings.

        Two complete routes exist and nothing else is accepted:

        * ``private_row``: the descriptor is installed as a private station row
          whose payload low 16 bits carry the bound primary reference tag; every
          byte of that row and of the private primary row it names is checked in
          ``station_private_descriptor``.  A missing prepared row blocks instead
          of falling back to any native descriptor.
        * ``host_native_row``: descriptor byte equality deliberately excludes the
          payload ordinal, so it cannot prove which HeavyWeapon row the station
          will mount.  The host descriptor chosen here must carry exactly that
          payload ordinal (a native row ordinal below 118, never an alias cell)
          and the same non-payload bytes; the named host primary row is re-read
          and checked (ordinal, persistent key, +0x180 gate byte, digest).

        An incomplete private row, an unknown status, or a missing binding all
        stay blocked instead of using the payload-similarity crosswalk.
        """
        binding = (self.primary_bindings.get("by_descriptor") or {}).get(source_id)
        if binding is None:
            return (False, "descriptor_class1_primary_binding_missing", None), {
                "note": ("no class1_station_payload_bindings entry for this source "
                         "descriptor; the payload ordinal is a title-local HeavyWeapon "
                         "row and descriptor byte equality does not resolve it"),
                "crosswalk_host_descriptor": entry.get("host_desc_id"),
            }
        if binding.get("status") == CLASS1_BINDING_STATUS_PRIVATE:
            private = self.station_private_descriptor(source_id)
            if private is None:
                return (False, "descriptor_class1_private_descriptor_row_missing", None), {
                    "binding": binding,
                    "note": ("the primary binding names a complete private primary "
                             "row, so the class-1 station descriptor must be prepared "
                             "as a private row in aio.station-private-descriptors.v2; "
                             "no native descriptor is substituted"),
                }
            ok, note, _reference, detail = private
            return (ok, note, None), detail
        if binding.get("status") != "host_native_row":
            return (False, f"descriptor_class1_binding_status_{binding.get('status')}", None), {
                "binding": binding}
        payload_dword = struct.unpack_from("<I", src_row, 0x12)[0]
        if payload_dword & 0xFFFF0000:
            return (False, "descriptor_class1_payload_dword_high_half_nonzero", None), {
                "payload_dword": payload_dword}
        source_ordinal = payload_dword & 0xFFFF
        if source_ordinal != binding.get("source_payload_ordinal"):
            return (False, "descriptor_class1_binding_source_ordinal_mismatch", None), {
                "source_descriptor_payload_ordinal": source_ordinal,
                "binding_source_payload_ordinal": binding.get("source_payload_ordinal")}
        source_index = binding.get("source_primary_index")
        if (isinstance(source_index, bool) or not isinstance(source_index, int)
                or not 0 <= source_index < SOURCE_PRIMARY_ROW_COUNT):
            return (False, "descriptor_class1_binding_source_index_invalid", None), {
                "source_primary_index": source_index}
        source_primary = self.source.read(
            SOURCE_PRIMARY_ROW0_VA + source_index * SOURCE_PRIMARY_STRIDE,
            SOURCE_PRIMARY_STRIDE)
        if struct.unpack_from("<I", source_primary, 0)[0] != source_index:
            return (False, "source_primary_row_ordinal_mismatch", None), {
                "source_primary_index": source_index}
        if struct.unpack_from("<I", source_primary, 4)[0] != binding.get(
                "source_persistent_key"):
            return (False, "source_primary_row_key_mismatch", None), {
                "source_primary_index": source_index,
                "binding_source_persistent_key": binding.get("source_persistent_key")}
        target = binding.get("target_primary_ordinal")
        if (isinstance(target, bool) or not isinstance(target, int)
                or not 0 <= target < HOST_PRIMARY_ROW_COUNT):
            return (False, "descriptor_class1_binding_target_invalid", None), {
                "target_primary_ordinal": target}
        host_primary = self.host.read(
            HOST_PRIMARY_ROW0_VA + target * HOST_PRIMARY_STRIDE, HOST_PRIMARY_ROW_BYTES)
        if struct.unpack_from("<I", host_primary, 0)[0] != target:
            return (False, "host_primary_row_ordinal_mismatch", None), {
                "target_primary_ordinal": target}
        if struct.unpack_from("<I", host_primary, 4)[0] != binding.get(
                "target_persistent_key"):
            return (False, "host_primary_row_key_mismatch", None), {
                "target_primary_ordinal": target,
                "binding_target_persistent_key": binding.get("target_persistent_key")}
        declared_sha = binding.get("host_row_sha256")
        actual_sha = hashlib.sha256(host_primary).hexdigest()
        if isinstance(declared_sha, str) and declared_sha and actual_sha != declared_sha:
            return (False, "host_primary_row_digest_mismatch", None), {
                "target_primary_ordinal": target,
                "declared_sha256": declared_sha,
                "actual_sha256": actual_sha}
        if host_primary[0x180] != binding.get("target_gate_byte_at_0x180"):
            return (False, "host_primary_gate_byte_mismatch", None), {
                "target_primary_ordinal": target,
                "host_gate_byte": host_primary[0x180],
                "binding_target_gate_byte": binding.get("target_gate_byte_at_0x180")}
        if source_primary[0x180] != binding.get("source_gate_byte_at_0x180"):
            return (False, "source_primary_gate_byte_mismatch", None), {
                "source_primary_index": source_index,
                "source_gate_byte": source_primary[0x180],
                "binding_source_gate_byte": binding.get("source_gate_byte_at_0x180")}
        target_payload = binding.get("target_payload_ordinal")
        if target_payload != target:
            return (False, "descriptor_class1_target_payload_not_direct", None), {
                "target_payload_ordinal": target_payload,
                "target_primary_ordinal": target}
        candidates = [
            index for index, host_row in enumerate(self.host_descriptor_rows)
            if (_descriptor_payload(host_row) == _descriptor_payload(src_row)
                and struct.unpack_from("<I", host_row, 0x12)[0] == target)]
        preferred = entry.get("host_desc_id")
        if len(candidates) == 1:
            host_id = candidates[0]
        elif isinstance(preferred, int) and preferred in candidates:
            host_id = preferred
        elif not candidates:
            return (False, "descriptor_class1_target_payload_row_missing", None), {
                "target_payload_ordinal": target,
                "crosswalk_host_descriptor": preferred}
        else:
            return (False, "descriptor_class1_target_payload_row_ambiguous", None), {
                "target_payload_ordinal": target,
                "candidates": candidates,
                "crosswalk_host_descriptor": preferred}
        if struct.unpack_from("<I", self.host_descriptor_rows[host_id], 0)[0] != host_id:
            return (False, "host_descriptor_row_id_mismatch", None), {
                "host_descriptor_id": host_id}
        return (True, "descriptor_class1_primary_row_binding", host_id), {
            "route": "class1_primary_row_binding",
            "source_descriptor_id": source_id,
            "source_payload_ordinal": source_ordinal,
            "source_primary_index": source_index,
            "source_persistent_key": binding.get("source_persistent_key"),
            "target_primary_ordinal": target,
            "target_persistent_key": binding.get("target_persistent_key"),
            "target_payload_ordinal": target_payload,
            "target_gate_byte_at_0x180": binding.get("target_gate_byte_at_0x180"),
            "source_gate_byte_at_0x180": binding.get("source_gate_byte_at_0x180"),
            "host_row_sha256": actual_sha,
            "host_descriptor_id": host_id,
            "crosswalk_host_descriptor": preferred,
            "binding_path": self.primary_bindings.get("path"),
        }

    @staticmethod
    def _fx_record_name(image: "Image", table_va: int, index: int) -> bytes | None:
        """Return the NUL-terminated record name, or None if the window has no terminator."""
        blob = image.read(table_va + index * FX_RECORD_STRIDE + FX_RECORD_NAME_OFF, FX_RECORD_NAME_WINDOW)
        head, terminator, _rest = blob.partition(b"\x00")
        return head if terminator else None

    def fx_index(self, source_index: int) -> tuple[bool, str, int | None, dict[str, Any]]:
        """Remap a title-local loop-FX record index by exact record name.

        The host and source record tables hold the same names in a different
        order, so the numeric index is not portable.  Only a single exact match
        against a name-bearing host record is usable; anything else blocks.
        """
        if source_index in self.fx_cache:
            return self.fx_cache[source_index]
        detail: dict[str, Any] = {"source_index": source_index}
        if not 0 <= source_index < FX_RECORD_SOURCE_COUNT:
            result = (False, "fx_record_index_out_of_table", None, detail)
        else:
            src_name = self._fx_record_name(self.source, FX_RECORD_TABLE_SOURCE, source_index)
            if src_name is None:
                result = (False, "fx_record_name_unterminated", None, detail)
            else:
                detail["source_record_name"] = src_name.decode("ascii", "replace")
                matches = [
                    host_index for host_index in range(FX_RECORD_HOST_COUNT)
                    if self._fx_record_name(self.host, FX_RECORD_TABLE_HOST, host_index) == src_name
                ]
                if not matches:
                    result = (False, "fx_record_name_not_in_host_table", None, detail)
                elif len(matches) > 1:
                    result = (False, "fx_record_name_not_unique_in_host_table", None,
                              detail | {"host_matches": matches})
                else:
                    host_index = matches[0]
                    detail["host_index"] = host_index
                    detail["host_record_name"] = src_name.decode("ascii", "replace")
                    result = (True, "fx_record_name_matched", host_index, detail)
        self.fx_cache[source_index] = result
        return result

    def category_lookup(self, mechanic_id: int) -> tuple[bool, str]:
        if mechanic_id in self.lookup_cache:
            return self.lookup_cache[mechanic_id]
        src = self.source.read(SOURCE_CATEGORY_LOOKUP_VA + mechanic_id * CATEGORY_LOOKUP_STRIDE, CATEGORY_LOOKUP_STRIDE)
        host = self.host.read(HOST_CATEGORY_LOOKUP_VA + mechanic_id * CATEGORY_LOOKUP_STRIDE, CATEGORY_LOOKUP_STRIDE)
        src_key = (struct.unpack_from("<I", src, 0x00)[0], struct.unpack_from("<I", src, 0x04)[0],
                    src[0x0C:0x10])
        host_key = (struct.unpack_from("<I", host, 0x00)[0], struct.unpack_from("<I", host, 0x04)[0],
                     host[0x0C:0x10])
        result = (src_key == host_key, "lookup_row_equal" if src_key == host_key else "lookup_row_differs")
        self.lookup_cache[mechanic_id] = result
        return result

    def material_row_equal(self, material_id: int) -> tuple[bool, str, dict[str, Any]]:
        """Compare the spans the paired armor consumer reads for this id.

        Chain (FUN_00765080 / FUN_0076CCF0, six instruction-identical sites in
        each title): primary[id*0x10] DWORD at +0 -> secondary record
        [resolved*0x24] DWORD at +0x18 -> tertiary index -> tertiary record
        [index*0x1C] byte +0x00 / byte +0x08 / byte +0x10 and float +0x0C.

        The six armor sites are not the only readers of these records, so each
        record's compared range is the union of every reviewed reader:
        primary +0x00..+0x03 (the sites' DWORD), secondary +0x00..+0x1F (getter
        host 0x005BFE30 / source 0x005C61C0 reads +0x00..+0x14, host 0x006B8470
        / source 0x006C06C0 reads +0x18/+0x1C; only +0x20..+0x23 is exempt),
        tertiary +0x00..+0x13 (byte readers host 0x006B0390/0x006BE260/0x006B8100
        and source 0x006B82B0/0x006C64E0/0x006C0350 plus the float at +0x0C; only
        +0x14..+0x1B is exempt).  A difference inside a compared range blocks the
        row; a difference in an exempt tail is published under
        ``unconsumed_record_differences`` and never called "unconsumed" for a
        field that a real reader reads.
        """
        if material_id in self.material_cache:
            return self.material_cache[material_id]
        detail: dict[str, Any] = {"source_id": material_id}
        if material_id in (0, 1):
            # FUN_00765080 @0x007651B8 jumps over the lookup for 0 and 1 in both titles.
            result = (True, "consumer_skips_id_0_1", detail | {"branch": "zero_or_one"})
            self.material_cache[material_id] = result
            return result

        primary_source = MATERIAL_PRIMARY_SOURCE + material_id * MATERIAL_PRIMARY_STRIDE
        primary_host = MATERIAL_PRIMARY_HOST + material_id * MATERIAL_PRIMARY_STRIDE
        detail["primary_row"] = {"source": f"0x{primary_source:08X}", "host": f"0x{primary_host:08X}",
                                 "size": MATERIAL_PRIMARY_STRIDE,
                                 "consumed": "u32+0x00"}
        try:
            src_row = self.source.read(primary_source, MATERIAL_PRIMARY_STRIDE)
            host_row = self.host.read(primary_host, MATERIAL_PRIMARY_STRIDE)
        except ValueError:
            result = (False, "primary_row_out_of_range", detail)
            self.material_cache[material_id] = result
            return result
        resolved_source = struct.unpack_from("<I", src_row, 0x00)[0]
        resolved_host = struct.unpack_from("<I", host_row, 0x00)[0]
        detail["resolved_index"] = resolved_source
        detail["host_resolved_index"] = resolved_host
        if resolved_source != resolved_host:
            detail["source_hex"] = src_row.hex()
            detail["host_hex"] = host_row.hex()
            detail["diff_octets"] = [i for i in range(MATERIAL_PRIMARY_STRIDE)
                                     if src_row[i] != host_row[i]]
            result = (False, "primary_lookup_dword_differs", detail)
            self.material_cache[material_id] = result
            return result
        unconsumed: dict[str, Any] = {}
        primary_diffs = [i for i in MATERIAL_PRIMARY_COMPARED_BYTES
                         if src_row[i] != host_row[i]]
        if primary_diffs:
            detail["consumed_primary_differences"] = [{
                "offset": f"+0x{i:02X}",
                "source_hex": src_row[i:i + 1].hex(),
                "host_hex": host_row[i:i + 1].hex(),
            } for i in primary_diffs]
            result = (False, "primary_consumed_field_differs", detail)
            self.material_cache[material_id] = result
            return result
        if src_row != host_row:
            unconsumed["primary_row"] = {
                "source_hex": src_row.hex(),
                "host_hex": host_row.hex(),
                "diff_octets": [i for i in range(MATERIAL_PRIMARY_STRIDE)
                                if src_row[i] != host_row[i]],
                "scope": ("the six armor sites read only the record's first DWORD; "
                          "+0x04..+0x0F is the only exempt range"),
            }

        resolved = resolved_source
        secondary_source = MATERIAL_SECONDARY_ROW_SOURCE + resolved * MATERIAL_SECONDARY_STRIDE
        secondary_host = MATERIAL_SECONDARY_ROW_HOST + resolved * MATERIAL_SECONDARY_STRIDE
        detail["secondary_row"] = {"source": f"0x{secondary_source:08X}",
                                   "host": f"0x{secondary_host:08X}",
                                   "size": MATERIAL_SECONDARY_STRIDE,
                                   "consumed": f"u32+0x{MATERIAL_SECONDARY_INDEX_OFFSET:02X}"}
        try:
            src_second = self.source.read(secondary_source, MATERIAL_SECONDARY_STRIDE)
            host_second = self.host.read(secondary_host, MATERIAL_SECONDARY_STRIDE)
        except ValueError:
            result = (False, "secondary_row_out_of_range", detail)
            self.material_cache[material_id] = result
            return result
        tertiary_source_index = struct.unpack_from(
            "<I", src_second, MATERIAL_SECONDARY_INDEX_OFFSET)[0]
        tertiary_host_index = struct.unpack_from(
            "<I", host_second, MATERIAL_SECONDARY_INDEX_OFFSET)[0]
        detail["tertiary_index"] = tertiary_source_index
        detail["host_tertiary_index"] = tertiary_host_index
        if tertiary_source_index != tertiary_host_index:
            window = slice(MATERIAL_SECONDARY_INDEX_OFFSET,
                           MATERIAL_SECONDARY_INDEX_OFFSET + 4)
            detail["secondary_consumed_source_hex"] = src_second[window].hex()
            detail["secondary_consumed_host_hex"] = host_second[window].hex()
            result = (False, "secondary_index_dword_differs", detail)
            self.material_cache[material_id] = result
            return result
        if src_second != host_second:
            consumed_diffs = [i for i in MATERIAL_SECONDARY_COMPARED_BYTES
                              if src_second[i] != host_second[i]]
            if consumed_diffs:
                detail["consumed_secondary_differences"] = [{
                    "offset": f"+0x{i:02X}",
                    "source_hex": src_second[i:i + 1].hex(),
                    "host_hex": host_second[i:i + 1].hex(),
                    "reader": (
                        "getter host 0x005BFE30 / source 0x005C61C0 (+0x00..+0x14) "
                        "or host 0x006B8470 / source 0x006C06C0 (+0x18/+0x1C)"),
                } for i in consumed_diffs]
                result = (False, "secondary_consumed_field_differs", detail)
                self.material_cache[material_id] = result
                return result
            unconsumed["secondary_row"] = {
                "source_hex": src_second.hex(),
                "host_hex": host_second.hex(),
                "diff_octets": [i for i in range(MATERIAL_SECONDARY_STRIDE)
                                if src_second[i] != host_second[i]],
                "scope": (f"only +0x{MATERIAL_SECONDARY_COMPARED_BYTES[0]:02X}.."
                          f"+0x{MATERIAL_SECONDARY_COMPARED_BYTES[-1]:02X} is read "
                          "by the secondary getters/index consumer; +0x20..+0x23 is "
                          "the unread tail"),
            }

        tertiary = tertiary_source_index
        source_va = MATERIAL_TERTIARY_BYTE_SOURCE + tertiary * MATERIAL_TERTIARY_STRIDE
        host_va = MATERIAL_TERTIARY_BYTE_HOST + tertiary * MATERIAL_TERTIARY_STRIDE
        detail["tertiary_row"] = {"source": f"0x{source_va:08X}", "host": f"0x{host_va:08X}",
                                  "size": MATERIAL_TERTIARY_STRIDE,
                                  "consumed": ("byte+0x00", "byte+0x08", "byte+0x10",
                                               "float+0x0C")}
        try:
            src_tertiary = self.source.read(source_va, MATERIAL_TERTIARY_STRIDE)
            host_tertiary = self.host.read(host_va, MATERIAL_TERTIARY_STRIDE)
        except ValueError:
            result = (False, "tertiary_row_out_of_range", detail)
            self.material_cache[material_id] = result
            return result
        head_diffs = [i for i in range(MATERIAL_TERTIARY_COMPARED_HEAD_BYTES)
                      if src_tertiary[i] != host_tertiary[i]]
        if head_diffs:
            detail["consumed_tertiary_differences"] = [{
                "offset": f"+0x{i:02X}",
                "source_hex": src_tertiary[i:i + 1].hex(),
                "host_hex": host_tertiary[i:i + 1].hex(),
                "read_by": (
                    "byte getter" if i in MATERIAL_TERTIARY_BYTE_OFFSETS else
                    "float/armor read" if i == MATERIAL_TERTIARY_FLOAT_OFFSET else
                    "within the compared +0x00..+0x13 head"),
            } for i in head_diffs]
            result = (False, "tertiary_consumed_field_differs", detail)
            self.material_cache[material_id] = result
            return result
        if src_tertiary != host_tertiary:
            unconsumed["tertiary_row"] = {
                "source_hex": src_tertiary.hex(),
                "host_hex": host_tertiary.hex(),
                "diff_octets": [i for i in range(MATERIAL_TERTIARY_STRIDE)
                                if src_tertiary[i] != host_tertiary[i]],
                "scope": (f"the real readers cover +0x00..+0x13 (bytes +0x00/+0x08/"
                          f"+0x10, float +0x0C); only +0x14..+0x1B is exempt"),
            }

        if unconsumed:
            detail["unconsumed_record_differences"] = unconsumed
            detail["scope"] = ("every consumed span is equal; the listed remaining record "
                               "bytes are opaque here and are not read by the paired armor sites")
        result = (True, "material_consumed_chain_equal", detail)
        self.material_cache[material_id] = result
        return result

    def ammo_id(self, source_id: int) -> tuple[bool, str, int | None, dict[str, Any]]:
        if source_id in self.ammo_cache:
            return self.ammo_cache[source_id]
        detail: dict[str, Any] = {"source_id": source_id, "crosswalk_state": self.ammo_state}
        if self.ammo_map is None:
            result = (False, "ammo_crosswalk_not_provided", None, detail)
        elif source_id not in self.ammo_map:
            result = (False, "ammo_id_not_in_crosswalk", None, detail)
        else:
            host_id = self.ammo_map[source_id]
            detail["host_ammo_id"] = host_id
            detail["entry_status"] = self.ammo_status[source_id]
            result = (True, "ammo_crosswalk_entry", host_id, detail)
        self.ammo_cache[source_id] = result
        return result


# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------

SOURCE_EFFECTIVE_SCHEMA = "cmx2-aio-cmbs-materialized-vehicles/v1"


def load_source_rows(path: Path) -> dict[int, bytes]:
    """Read only the effective row bytes of a materialized source document."""
    rows, _, _ = load_source_effective(path)
    return rows


def resolve_template_index(template: dict[str, Any]) -> tuple[int, str]:
    """Return (host row index, where it came from) for one template record.

    The wave-25 grade is the authority.  Only when it names no index does the
    structural entry apply, and only when that entry says the equivalence is
    unique.  Both the host-row read in ``generate`` and the row builder must
    resolve this identically: the builder's stale check compares the source row
    against the host row that this index names.
    """
    raw = template.get("host_template")
    if raw is not None and not isinstance(raw, bool):
        return int(raw), "wave25_grade"
    structural = template.get("structural_template") or {}
    if structural.get("status") == "mapped" and structural.get("structural_host_template") is not None:
        return int(structural["structural_host_template"]), "structural_map"
    return -1, "wave25_grade"


def load_source_effective(
    path: Path,
) -> tuple[dict[int, bytes], dict[int, bytes], dict[str, Any]]:
    """Return (effective rows, raw rows, provenance) for one materializer document.

    ``raw_rows`` holds the rows whose document carries ``raw_hex``: it is the
    same-stage precondition record, not a substitute for the canonical export."""
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if data.get("schema") != SOURCE_EFFECTIVE_SCHEMA:
        raise ValueError(f"unexpected source schema in {path}")
    if data.get("source_stage") != "FUN_0073CF70":
        raise ValueError(f"unexpected source_stage {data.get('source_stage')!r} in {path}; expected 'FUN_0073CF70'")
    boundary = data.get("normalization_boundary")
    if not isinstance(boundary, dict) or boundary.get("completed_stage") != "FUN_0073CF70":
        raise ValueError(
            f"missing or mismatched normalization_boundary.completed_stage in {path}; expected 'FUN_0073CF70'"
        )
    pass_count = data.get("pass_count")
    if isinstance(pass_count, bool) or not isinstance(pass_count, int) or pass_count < 1:
        raise ValueError(f"invalid pass_count {pass_count!r} in {path}; expected integer >= 1")
    rows: dict[int, bytes] = {}
    raw_rows: dict[int, bytes] = {}
    for row in data["rows"]:
        effective = bytes.fromhex(row["effective_hex"])
        if len(effective) != SOURCE_ROW_SIZE:
            raise ValueError(f"source row {row['id']} has {len(effective)} bytes")
        source_id = int(row["id"])
        rows[source_id] = effective
        raw = row.get("raw_hex")
        if isinstance(raw, str) and raw:
            raw_rows[source_id] = bytes.fromhex(raw)
    va_by_id = {int(row["id"]): row.get("ghidra_address")
                for row in data["rows"] if isinstance(row.get("ghidra_address"), str)}
    differing = sorted(source_id for source_id, raw in raw_rows.items()
                       if raw != rows[source_id])
    provenance = {
        "path": str(path),
        "schema": data.get("schema"),
        "source_stage": data.get("source_stage"),
        "source_table": data.get("source_table"),
        "normalization_boundary": data.get("normalization_boundary"),
        "pass_count": data.get("pass_count"),
        "row_count": len(rows),
        "row_size": SOURCE_ROW_SIZE,
        "rows_with_raw_record": len(raw_rows),
        "rows_where_raw_differs_from_effective": len(differing),
        "raw_differs_sample_ids": differing[:10],
        "raw_va_by_id": va_by_id,
        "stage": "source_effective_initialization_applied",
        "stage_contract": {
            "accepted_input_stage": "FUN_0073CF70",
            "completed_stage": boundary.get("completed_stage"),
            "pass_count": pass_count,
            "raw_vs_effective_distinct": True,
        },
        "note": ("effective_hex is FUN_0073CF70's fixed point; raw_hex is the same row "
                 "before the materializer.  A consumer that needs raw bytes reads them "
                 "from the canonical export, never from this document's effective column."),
    }
    return rows, raw_rows, provenance


def verify_canonical_vehicle_source(
    source_export_dir: Path,
    effective_rows: dict[int, bytes],
    effective_provenance: dict[str, Any],
) -> dict[str, Any]:
    """Verify the canonical export's vehicle rows against the effective document.

    The canonical unified export is the authoritative source of raw source bytes
    (``source_record_input`` returns the record verbatim: id, VA, offset, size,
    raw hex, decoded fields, unknown spans).  Nothing is remapped here: the check
    is that both sides name the same rows, that the raw bytes are identical, and
    that the effective document really is a later stage of those same rows.
    """
    try:
        import source_record_input
    except ImportError as exc:  # pragma: no cover - import-time contract
        raise RuntimeError(
            "the canonical source input module aio/tools/source_record_input.py is "
            "required for --source-export-dir") from exc

    records = source_record_input.read_source_records(source_export_dir, "vehicle")
    effective_path = effective_provenance.get("path")
    effective_doc = json.loads(Path(effective_path).read_text(encoding="utf-8-sig"))
    raw_by_id = {int(row["id"]): row.get("raw_hex") for row in effective_doc["rows"]}
    address_by_id = {int(row["id"]): row.get("ghidra_address") for row in effective_doc["rows"]}

    problems: list[str] = []
    checked = 0
    raw_equal = 0
    va_matches = 0
    seen: set[int] = set()
    for record in records:
        source_index = record.get("source_index")
        if not isinstance(source_index, int):
            problems.append(f"record without integer source_index: {record.get('raw_va')}")
            continue
        if source_index in seen:
            problems.append(f"duplicate source_index {source_index} in the canonical export")
            continue
        seen.add(source_index)
        if source_index not in effective_rows:
            problems.append(f"canonical vehicle {source_index} has no effective row")
            continue
        raw_bytes = record.get("raw_bytes")
        if not isinstance(raw_bytes, str):
            problems.append(f"canonical vehicle {source_index} carries no raw_bytes")
            continue
        if len(raw_bytes) // 2 != SOURCE_ROW_SIZE:
            problems.append(
                f"canonical vehicle {source_index} raw size {len(raw_bytes) // 2} "
                f"!= {SOURCE_ROW_SIZE}")
            continue
        if record.get("raw_size") not in (None, SOURCE_ROW_SIZE):
            problems.append(
                f"canonical vehicle {source_index} declares raw_size {record.get('raw_size')}")
        checked += 1
        if raw_by_id.get(source_index) == raw_bytes:
            raw_equal += 1
        else:
            problems.append(
                f"canonical vehicle {source_index} raw bytes differ from the effective "
                "document's raw_hex")
        declared_va = address_by_id.get(source_index)
        if (isinstance(declared_va, str) and isinstance(record.get("raw_va"), str)
                and declared_va.lower() == record["raw_va"].lower()):
            va_matches += 1
        else:
            problems.append(
                f"canonical vehicle {source_index} raw_va {record.get('raw_va')!r} differs "
                f"from {declared_va!r}")

    missing = sorted(set(effective_rows) - seen)
    if missing:
        problems.append(f"effective rows absent from the canonical export: {missing[:10]}")
    if problems:
        raise ValueError("canonical source verification failed: " + "; ".join(problems[:10]))

    return {
        "mode": "canonical_export",
        "export_dir": str(source_export_dir),
        "entity_type": "vehicle",
        "records": len(records),
        "checked": checked,
        "raw_bytes_equal": raw_equal,
        "raw_va_equal": va_matches,
        "effective_stage": effective_provenance.get("stage"),
        "effective_path": effective_provenance.get("path"),
        "rows_where_source_is_already_effective": (
            effective_provenance["row_count"]
            - effective_provenance["rows_where_raw_differs_from_effective"]),
        "rows_where_materializer_changed_bytes":
            effective_provenance["rows_where_raw_differs_from_effective"],
        "problems": [],
    }


def load_templates(path: Path) -> dict[int, dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    return {int(k): v for k, v in data["vehicles"].items()}


def load_structural_templates(path: Path | None) -> dict[int, dict[str, Any]]:
    """Read the NONE-grade structural search result.

    The document is produced by ``vehicle_template_structural_map.py`` from the
    classification-walk operands of host FUN_00765080 (see that module).  It is
    an optional source of a pre-install index: only ``status == "mapped"``
    entries carry one, and no outcome of this document blocks a row.
    """
    if path is None or not path.is_file():
        return {}
    document = json.loads(path.read_text(encoding="utf-8-sig"))
    if document.get("schema") != "aio.vehicle_template_structural_map.v1":
        raise ValueError(f"{path}: unexpected schema {document.get('schema')!r}")
    return {int(key): entry for key, entry in document.get("vehicles", {}).items()}


def index_model_target_aliases(document: dict[str, Any],
                                origin: str = "source_target_mapping.json"
                                ) -> dict[str, dict[str, Any]]:
    """Index one vehicle asset export catalog by source model token.

    ``source_target_mapping.json`` is written by
    ``materialize_cmbs_vehicle_assets.py`` and is the same catalog
    ``pack_builder.py`` copies model files from and names the
    ``z_aio_cmbs_vehicles_models.brz`` entries after, so the row's +0x2482 value
    and the packed archive entry cannot name two different resources.

    The key is the source ``.mdr`` stem -- the token the source row carries at
    +0x255A -- and each value carries the export's target basename stem, its
    target filename and the source vehicles the export recorded as owners.  The
    source identity and the target alias stay separate values; nothing here
    derives one from the other.
    """
    rows = document.get("models")
    if not isinstance(rows, list):
        raise ValueError(f"{origin} holds no models list")
    aliases: dict[str, dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        source_name = row.get("source_filename")
        target_name = row.get("target_filename")
        target_path = row.get("target_path")
        if not isinstance(source_name, str) or not isinstance(target_name, str):
            continue
        if not source_name.lower().endswith(".mdr") or not target_name.lower().endswith(".mdr"):
            continue
        if not isinstance(target_path, str) or not target_path.startswith("models/"):
            raise ValueError(
                f"{origin}: model {target_name!r} is not exported under models/ ({target_path!r})")
        key = Path(source_name).stem.casefold()
        if not key:
            continue
        alias = {
            "target_token": Path(target_name).stem,
            "target_model_filename": target_name,
            "target_path": target_path,
            "source_vehicle_ids": sorted(int(value) for value in row.get("source_vehicle_ids") or []),
        }
        previous = aliases.get(key)
        if previous is not None and previous != alias:
            raise ValueError(
                f"{origin}: source model token {key!r} maps to more than one target "
                f"({previous['target_model_filename']!r} and {target_name!r})")
        aliases[key] = alias
    return aliases


# Names of the two documents an export publishes next to its mapping: the full
# materialization run's binding document and the identity rebuilt from an
# existing export by ``materialize_cmbs_vehicle_assets.py
# --rebuild-token-identity``.  Both carry the same ``token_index`` join.
MODEL_BINDING_SCHEMA = "aio.cmbs.vehicle-model-token-bindings.v1"
MODEL_BINDING_FILENAME = "vehicle_model_token_bindings.json"
MODEL_IDENTITY_SCHEMA = "aio.cmbs.vehicle-model-token-identity/v1"
MODEL_IDENTITY_FILENAME = "vehicle_model_token_identity.json"
# The export names every target after its source stem; the row's +0x2482 value
# is the target stem, so the identity states the naming rule it checks.
MODEL_TARGET_NAMESPACE = "aio_cmbs_"


def _identity_owners(values: Any) -> list[int]:
    """Read an owner list as source vehicle ids (bools and strings refused).

    Owner ids are the manifest's numeric vehicle ids; a string id would be a
    different key space, so it is dropped rather than coerced.
    """
    owners: set[int] = set()
    for value in values or []:
        if isinstance(value, bool) or not isinstance(value, int):
            continue
        owners.add(value)
    return sorted(owners)


def _identity_entry(origin: str, target_filename: Any, target_path: Any,
                    owners: Any = None, display_names: Any = None) -> dict[str, Any] | None:
    """Normalize one token row; ``None`` when it cannot name a shipped model."""
    if not isinstance(target_filename, str) or not target_filename:
        return None
    if not isinstance(target_path, str) or not target_path.startswith("models/"):
        return None
    return {
        "target_token": Path(target_filename).stem,
        "target_filename": target_filename,
        "target_path": target_path,
        "owners": _identity_owners(owners),
        "display_names": [name for name in (display_names or []) if isinstance(name, str)],
        "origins": [origin],
    }


def build_model_token_identity(mapping: dict[str, Any], origin: str,
                               binding_documents: tuple[tuple[str, dict[str, Any]], ...] = (),
                               ) -> dict[str, Any]:
    """Join every published model-token identity of one vehicle asset export.

    The conversion may only write ``+0x2482`` from an identity the export
    published, and every source below is such a publication:

    * ``models[]`` row fields written by ``materialize_cmbs_vehicle_assets.py``
      (``source_model_token``, ``source_model_tokens``, ``target_model_token``,
      ``model_role``, ``source_vehicle_ids``);
    * the mapping's embedded compact index ``vehicle_model_token_bindings``;
    * a full binding document (``vehicle_model_token_bindings.json``) whose
      ``token_index`` and ``vehicles[]`` name each token and its owners;
    * a rebuilt identity document (``vehicle_model_token_identity.json``) with
      the same two sections, produced from the shared manifest for an export
      that predates the join.

    All sources are merged, never ranked: a token that names two targets, or a
    vehicle claimed by two tokens, is recorded in ``token_conflicts`` /
    ``owner_conflicts`` and is refused by
    :func:`resolve_model_target_token`.  Nothing here derives a token from a
    file name or a target from a token; the identity joins values the export
    already published.
    """
    rows = mapping.get("models")
    if rows is None:
        rows = []
    if not isinstance(rows, list):
        raise ValueError(f"{origin} holds no models list")
    rows_by_target: dict[str, dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        target_name = row.get("target_filename")
        target_path = row.get("target_path")
        if not isinstance(target_name, str) or not target_name.lower().endswith(".mdr"):
            continue
        if not isinstance(target_path, str) or not target_path.startswith("models/"):
            raise ValueError(
                f"{origin}: model {target_name!r} is not exported under models/ "
                f"({target_path!r})")
        rows_by_target[target_name] = row

    tokens: dict[str, dict[str, Any]] = {}
    cases: dict[str, str | None] = {}
    owner_claims: dict[int, set[str]] = {}
    token_conflicts: dict[str, dict[str, Any]] = {}
    problems: list[dict[str, Any]] = []
    sources: list[str] = []

    def note(source: str) -> None:
        if source not in sources:
            sources.append(source)

    def claim(owner_id: int, token: str) -> None:
        owner_claims.setdefault(owner_id, set()).add(token)

    def add_token(token: Any, target_filename: Any, target_path: Any,
                  owners: Any, display_names: Any, source: str) -> None:
        if not isinstance(token, str) or not token:
            return
        entry = _identity_entry(source, target_filename, target_path, owners, display_names)
        if entry is None:
            problems.append({
                "code": "identity_row_without_shipped_target",
                "source": source,
                "source_model_token": token,
                "target_filename": target_filename,
                "target_path": target_path,
            })
            return
        for owner_id in entry["owners"]:
            claim(owner_id, token)
        previous = tokens.get(token)
        if previous is None:
            tokens[token] = entry
        elif (previous["target_filename"] != entry["target_filename"]
              or previous["target_token"] != entry["target_token"]
              or previous["target_path"] != entry["target_path"]):
            conflict = token_conflicts.setdefault(token, {
                "source_model_token": token,
                "targets": [{"target_filename": previous["target_filename"],
                             "target_token": previous["target_token"],
                             "origins": list(previous["origins"])}],
            })
            incoming = {"target_filename": entry["target_filename"],
                        "target_token": entry["target_token"],
                        "origins": [source]}
            if incoming not in conflict["targets"]:
                conflict["targets"].append(incoming)
        else:
            if source not in previous["origins"]:
                previous["origins"].append(source)
            previous["owners"] = sorted(set(previous["owners"]) | set(entry["owners"]))
            for name in entry["display_names"]:
                if name not in previous["display_names"]:
                    previous["display_names"].append(name)
        folded = token.casefold()
        if folded in cases and cases[folded] is not None and cases[folded] != token:
            cases[folded] = None
        elif folded not in cases:
            cases[folded] = token

    # 1. the mapping's own row fields
    field_rows = 0
    for target_name, row in rows_by_target.items():
        target_token = row.get("target_model_token")
        token = row.get("source_model_token")
        token_list = row.get("source_model_tokens")
        role = row.get("model_role")
        if target_token is None and token is None and not token_list:
            continue
        field_rows += 1
        note("mapping_row_fields")
        if not isinstance(target_token, str) or not target_token:
            problems.append({"code": "row_field_missing_target_model_token",
                             "target_filename": target_name})
            continue
        if target_token != Path(target_name).stem:
            problems.append({"code": "row_field_target_token_differs_from_filename",
                             "target_filename": target_name,
                             "target_model_token": target_token})
            continue
        if role not in ("base", "lod"):
            problems.append({"code": "row_field_model_role_unknown",
                             "target_filename": target_name, "model_role": role})
            continue
        claimed = [value for value in (token_list if isinstance(token_list, list) else [token])
                   if isinstance(value, str) and value]
        if not claimed:
            problems.append({"code": "row_field_missing_source_model_token",
                             "target_filename": target_name})
            continue
        if role == "base":
            for value in claimed:
                add_token(value, target_name, row.get("target_path"),
                          row.get("source_vehicle_ids"), None, "mapping_row_fields")
    if field_rows:
        for target_name, row in rows_by_target.items():
            if row.get("model_role") != "lod":
                continue
            index = row.get("runtime_lod_index")
            if isinstance(index, bool) or not isinstance(index, int) or index < 1:
                problems.append({"code": "lod_row_without_runtime_index",
                                 "target_filename": target_name,
                                 "runtime_lod_index": index})
                continue
            for value in row.get("source_model_tokens") or []:
                base = tokens.get(value) if isinstance(value, str) else None
                if base is None:
                    continue
                expected = f"{base['target_token']}-lod-{index}"
                if Path(target_name).stem != expected:
                    # The host derives this name from the base token; an export
                    # that shipped another name would not be found by that
                    # derivation, so the mismatch is published instead of
                    # accepted as an alternative LOD name.
                    problems.append({"code": "lod_target_not_derived_from_token",
                                     "target_filename": target_name,
                                     "source_model_token": value,
                                     "expected_target_token": expected})

    # 2. the mapping's embedded compact index
    embedded = mapping.get("vehicle_model_token_bindings")
    if isinstance(embedded, dict):
        if embedded.get("schema") not in (None, MODEL_BINDING_SCHEMA):
            problems.append({"code": "embedded_index_schema_unknown",
                             "schema": embedded.get("schema")})
        index = embedded.get("tokens")
        if isinstance(index, dict):
            note("mapping_token_index")
            for token, entry in index.items():
                if not isinstance(entry, dict):
                    problems.append({"code": "embedded_index_row_not_an_object",
                                     "source_model_token": token})
                    continue
                add_token(token, entry.get("target_filename"), entry.get("target_path"),
                          entry.get("source_vehicle_ids"), entry.get("display_names"),
                          "mapping_token_index")

    # 3./4. sibling or explicitly named identity documents
    for source, document in binding_documents:
        if not isinstance(document, dict):
            problems.append({"code": "identity_document_not_an_object", "source": source})
            continue
        schema = document.get("schema")
        if schema not in (MODEL_BINDING_SCHEMA, MODEL_IDENTITY_SCHEMA):
            problems.append({"code": "identity_document_schema_unknown",
                             "source": source, "schema": schema})
            continue
        index = document.get("token_index")
        if isinstance(index, dict):
            note(source)
            for token, entry in index.items():
                if not isinstance(entry, dict):
                    problems.append({"code": "identity_index_row_not_an_object",
                                     "source": source, "source_model_token": token})
                    continue
                add_token(token, entry.get("target_filename"), entry.get("target_path"),
                          entry.get("source_vehicle_ids"), entry.get("display_names"), source)
        for vehicle in document.get("vehicles") or []:
            if not isinstance(vehicle, dict):
                continue
            effective = vehicle.get("source_model_token")
            if not isinstance(effective, str) or not effective:
                continue
            owner_id = vehicle.get("source_vehicle_id")
            if isinstance(owner_id, bool) or not isinstance(owner_id, int):
                owner = vehicle.get("owner")
                owner_id = (int(owner.rsplit(":", 1)[1])
                            if isinstance(owner, str) and owner.rsplit(":", 1)[-1].isdigit()
                            else None)
            if isinstance(owner_id, int):
                note(source)
                claim(owner_id, effective)

    # Owners published by a token are the proven carriers of that model token
    # (the manifest's static source-token capture, shared and inherited rows
    # included).  The mapping row's ``source_vehicle_ids`` is the pack's copy
    # selection instead: pack_builder copies a model for the owners its row
    # lists.  A proven carrier the row does not list is recorded here and never
    # turns into a refusal -- a vehicle the export did materialize the same
    # target for still resolves, because refusing it would reject a selected
    # vehicle that genuinely carries a shared token.  The row is not claimed as
    # packed for that vehicle either: only the coverage/pack report can say that.
    for token, entry in tokens.items():
        row = rows_by_target.get(entry["target_filename"]) or {}
        row_owners = set(_identity_owners(row.get("source_vehicle_ids")))
        missing = sorted(set(entry["owners"]) - row_owners) if row_owners else []
        if missing:
            problems.append({"code": "model_row_selection_missing_token_owner",
                             "source_model_token": token,
                             "target_filename": entry["target_filename"],
                             "token_owners_absent_from_row": missing,
                             "model_row_owners": sorted(row_owners),
                             "effect": ("identity accepts these owners; pack_builder copies the "
                                        "model only for the owners the mapping row lists")})
            entry["not_in_model_row_selection"] = missing

    by_owner: dict[int, str] = {}
    owner_conflicts: dict[str, dict[str, Any]] = {}
    for owner_id, claimed in sorted(owner_claims.items()):
        distinct = sorted(claimed)
        if len(distinct) == 1:
            by_owner[owner_id] = distinct[0]
        else:
            owner_conflicts[str(owner_id)] = {"source_vehicle_id": owner_id,
                                              "tokens": distinct}
    return {
        "schema": "aio.cmbs.model-token-identity-state/v1",
        "mapping": origin,
        "documents": {name: document.get("path") or name
                      for name, document in binding_documents},
        "published": bool(sources),
        "sources": sources,
        "model_rows": rows_by_target,
        "tokens": tokens,
        "tokens_casefold": cases,
        "by_owner": by_owner,
        "owner_conflicts": owner_conflicts,
        "token_conflicts": token_conflicts,
        "problems": problems,
        "scope": ("published export identity only (mapping row fields, the embedded token "
                  "index, and the binding/identity documents an export writes); no token is "
                  "derived from a file name and no target is derived from a token"),
    }


def resolve_model_target_token(identity: dict[str, Any] | None, source_id: int,
                               row_token: str) -> tuple[dict[str, Any] | None,
                                                        str | None, dict[str, Any]]:
    """Resolve the target model an export publishes for one source vehicle row.

    Returns ``(entry, gate_note, detail)``.  ``entry`` is the published target
    for the row's effective ``+0x255A`` token; a ``gate_note`` means the row
    must be refused and names the exact disagreement, never a substitute:

    * ``no_published_model_token_identity``: the export has no token join at all;
    * ``owner_model_token_conflict``: two tokens claim this vehicle;
    * ``source_row_token_conflicts_with_published_binding``: the effective row
      token and the token the export binds to this vehicle differ;
    * ``source_row_token_empty_without_proven_binding``: the row carries no
      token and the export binds none to it (the source inheritance four rows
      use is applied by the effective stage; this is the residual case);
    * ``no_materialized_target_alias``: no exported model for that token;
    * ``token_target_conflict``: the token names more than one target;
    * ``target_alias_owner_mismatch``: the target's published owners exclude
      this vehicle.  A vehicle the identity does list as a carrier is accepted
      even when the mapping row's pack selection does not name it; that
      selection gap is recorded in the identity, not turned into a refusal.
    """
    if not isinstance(identity, dict) or not identity.get("published"):
        return None, "no_published_model_token_identity", {
            "authority": ("an export that publishes source_model_token/"
                          "target_model_token rows, vehicle_model_token_bindings.json "
                          "or a rebuilt vehicle_model_token_identity.json"),
            "rebuild": ("python -B aio/tools/materialize_cmbs_vehicle_assets.py "
                        "--rebuild-token-identity --export-dir <EXPORT> --vehicle <id>"),
        }
    conflict = identity["owner_conflicts"].get(str(source_id))
    if conflict is not None:
        return None, "owner_model_token_conflict", conflict
    bound = identity["by_owner"].get(source_id)
    token = row_token
    if row_token:
        if bound is not None and bound != row_token:
            return None, "source_row_token_conflicts_with_published_binding", {
                "row_token": row_token,
                "published_token": bound,
            }
    else:
        if bound is None:
            return None, "source_row_token_empty_without_proven_binding", {
                "row_token": "",
                "published_owner_token": None,
            }
        token = bound
    entry = identity["tokens"].get(token)
    if entry is None:
        folded = identity.get("tokens_casefold", {}).get(token.casefold())
        entry = identity["tokens"].get(folded) if folded else None
        if entry is not None:
            token = folded
    if entry is None:
        return None, "no_materialized_target_alias", {
            "source_token": token,
            "lookup": ("the export's published token join for "
                       f"{MODEL_BINDING_FILENAME}/{MODEL_IDENTITY_FILENAME}"),
        }
    token_conflict = identity["token_conflicts"].get(token)
    if token_conflict is not None:
        return None, "token_target_conflict", token_conflict
    owners = entry.get("owners") or []
    if owners and source_id not in owners:
        return None, "target_alias_owner_mismatch", {
            "source_token": token,
            "target_model_filename": entry["target_filename"],
            "recorded_owner_vehicles": owners,
        }
    return entry, None, {"source_token": token,
                         "target_token": entry["target_token"],
                         "identity_origins": list(entry.get("origins") or []),
                         "model_row_selection_owners": _identity_owners(
                             (identity.get("model_rows") or {})
                             .get(entry["target_filename"], {})
                             .get("source_vehicle_ids")),
                         "not_in_model_row_selection": entry.get("not_in_model_row_selection")}


def load_model_token_identity(mapping_path: Path | None,
                              binding_path: Path | None = None,
                              identity_path: Path | None = None,
                              manifest_path: Path | None = None) -> dict[str, Any]:
    """Read the published model-token identity of one vehicle asset export.

    The mapping's own ``models[]`` token fields and embedded
    ``vehicle_model_token_bindings`` index are always read.  A sibling document
    the export wrote (``vehicle_model_token_bindings.json`` from the full
    materialization run, ``vehicle_model_token_identity.json`` from the
    rebuild) is used when present; an explicitly named document must exist.

    ``manifest_path`` is the shared resource manifest.  When it is given, the
    export's identity is also joined in memory from that manifest and the
    mapping rows
    (``resolve_cmbs_asset_variants.join_export_model_token_identity`` -- the
    same implementation the rebuild writes out), so an export whose rows
    predate the token fields still binds without any prepared identity file.
    Every source is merged and cross-checked; a disagreement is published as a
    conflict, never resolved by preference.

    Identity comes only from what the export or the shared manifest publishes; a
    mapping that publishes nothing and no manifest still yields a state with
    ``published: False``, so the caller refuses the model field with one named
    reason.
    """
    if mapping_path is None:
        return build_model_token_identity({}, "no vehicle asset export")
    if not mapping_path.is_file():
        raise FileNotFoundError(f"vehicle asset export mapping is missing: {mapping_path}")
    mapping = json.loads(mapping_path.read_text(encoding="utf-8-sig"))
    documents: list[tuple[str, dict[str, Any]]] = []
    for explicit, filename, source in (
            (binding_path, MODEL_BINDING_FILENAME, "vehicle_model_token_bindings"),
            (identity_path, MODEL_IDENTITY_FILENAME, "vehicle_model_token_identity")):
        path = Path(explicit) if explicit is not None else mapping_path.parent / filename
        if explicit is not None and not path.is_file():
            raise FileNotFoundError(f"vehicle model token identity is missing: {path}")
        if not path.is_file():
            continue
        documents.append((source, json.loads(path.read_text(encoding="utf-8-sig"))))
    if manifest_path is not None:
        manifest_path = Path(manifest_path)
        if not manifest_path.is_file():
            raise FileNotFoundError(f"vehicle asset resource manifest is missing: {manifest_path}")
        # Imported here: the pack path imports this module for the alias index
        # only and must not pull the manifest/archive modules in at import time.
        from resolve_cmbs_asset_variants import join_export_model_token_identity
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
        documents.append(("manifest_join", join_export_model_token_identity(
            manifest, mapping, export_dir=mapping_path.parent,
            mapping_origin=str(mapping_path))))
    return build_model_token_identity(mapping, str(mapping_path), tuple(documents))


def load_asset_tokens(path: Path) -> dict[int, dict[str, Any]]:
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    out: dict[int, dict[str, Any]] = {}
    for key, value in (data.get("owner_model_status") or {}).items():
        if not key.startswith("vehicle:cmbs:"):
            continue
        out[int(key.rsplit(":", 1)[1])] = value
    return out


def load_primary_row_bindings(path: Path | None) -> dict[str, Any]:
    """Read the primary-record owner's class-1 station payload bindings.

    A class-1 station descriptor payload is a title-local HeavyWeapon ordinal,
    not a persistent key, so descriptor byte equality (which deliberately
    excludes that ordinal) cannot prove the weapon.  This document names the
    key-faithful target row for each source descriptor and carries its gate
    byte and full row digest; the converter accepts a class-1 mapping only when
    those values still match the image being read.
    """
    if path is None:
        return {}
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"primary row bindings are missing: {path}")
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data, dict) or data.get("schema") != PRIMARY_BINDINGS_SCHEMA:
        raise ValueError(
            f"{path} is not a {PRIMARY_BINDINGS_SCHEMA} document")
    rows: dict[int, dict[str, Any]] = {}
    for index, row in enumerate(data.get("rows") or []):
        if not isinstance(row, dict):
            raise ValueError(f"{path} rows[{index}] is not an object")
        source_index = row.get("source_primary_index")
        if (isinstance(source_index, bool) or not isinstance(source_index, int)
                or not 0 <= source_index < SOURCE_PRIMARY_ROW_COUNT):
            raise ValueError(f"{path} rows[{index}] has an invalid source_primary_index")
        rows[source_index] = row
    by_descriptor: dict[int, dict[str, Any]] = {}
    for index, binding in enumerate(data.get("class1_station_payload_bindings") or []):
        if not isinstance(binding, dict):
            raise ValueError(f"{path} class1_station_payload_bindings[{index}] is not an object")
        descriptor_id = binding.get("source_descriptor_id")
        if (isinstance(descriptor_id, bool) or not isinstance(descriptor_id, int)
                or descriptor_id <= 0):
            raise ValueError(
                f"{path} class1_station_payload_bindings[{index}] has no valid descriptor id")
        if descriptor_id in by_descriptor:
            raise ValueError(
                f"{path} binds source descriptor {descriptor_id} twice")
        by_descriptor[descriptor_id] = binding
    return {
        "path": str(path),
        "document": data,
        "rows": rows,
        "by_descriptor": by_descriptor,
    }


def load_reference_map(path: Path) -> dict[int, list[dict[str, Any]]]:
    """Row offset -> static consumers recorded in the wave4 host capture."""
    if not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    out: dict[int, list[dict[str, Any]]] = {}
    for address, refs in (data.get("references_by_address") or {}).items():
        offset = int(address, 16) - HOST_TABLE_BASE_VA
        if 0 <= offset < HOST_ROW_SIZE:
            out[offset] = [
                {"function": r.get("from_function"), "from": r.get("from_address"), "type": r.get("type")}
                for r in refs
            ]
    return out


def load_recorded_tokens(out_dir: Path) -> dict[int, int]:
    assignments: dict[int, int] = {}
    if not out_dir.is_dir():
        return assignments
    for path in sorted(out_dir.glob("*_row.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        token = data.get("persistent_token")
        source_id = data.get("source_vehicle_id")
        if isinstance(token, int) and isinstance(source_id, int) and VEHICLE_TOKEN_MIN <= token <= VEHICLE_TOKEN_MAX:
            assignments[source_id] = token
    return assignments


# ---------------------------------------------------------------------------
# Row construction
# ---------------------------------------------------------------------------

def _f32(row: bytes, offset: int) -> float:
    value = struct.unpack_from("<f", row, offset)[0]
    if not math.isfinite(value):
        raise ValueError(f"non-finite source float at +0x{offset:X}")
    return value


# ---------------------------------------------------------------------------
# Keyed numeric table (+0x24BC) conversion
# ---------------------------------------------------------------------------

def convert_keyed_table(source_row: bytes) -> tuple[bytes | None, dict[str, Any], str | None]:
    """Copy the two 0x88 source records into the two 0x1C host records.

    Both readers stop at the first entry whose key2 is 0 (FUN_006335F0 host,
    FUN_0063AB70 source), so the effective entry count is the prefix before that
    terminator.  The host holds 2 entries and the source up to 11: a source record
    with more effective entries blocks the row instead of being truncated.
    """
    out = bytearray(KEYED_TABLE_HOST_SIZE)
    detail: dict[str, Any] = {
        "source_record_stride": f"0x{KEYED_TABLE_RECORD_SOURCE:X}",
        "host_record_stride": f"0x{KEYED_TABLE_RECORD_HOST:X}",
        "source_entry_capacity": KEYED_TABLE_ENTRY_CAPACITY_SOURCE,
        "host_entry_capacity": KEYED_TABLE_ENTRY_CAPACITY_HOST,
        "records": [],
    }
    for record in range(KEYED_TABLE_RECORDS):
        src_record = KEYED_TABLE_SOURCE + record * KEYED_TABLE_RECORD_SOURCE
        entries: list[tuple[int, int, int]] = []
        for index in range(KEYED_TABLE_ENTRY_CAPACITY_SOURCE):
            base = src_record + index * KEYED_TABLE_ENTRY_SIZE
            key1, key2, value = struct.unpack_from("<III", source_row, base)
            if key2 == 0:
                break
            entries.append((key1, key2, value))
        selector = struct.unpack_from("<I", source_row, src_record + KEYED_TABLE_SELECTOR_SOURCE)[0]
        detail["records"].append({
            "record": record,
            "selector": selector,
            "effective_entries": len(entries),
            "entries": [list(entry) for entry in entries],
        })
        if len(entries) > KEYED_TABLE_ENTRY_CAPACITY_HOST:
            return None, detail, "keyed_table_capacity"
        host_record = record * KEYED_TABLE_RECORD_HOST
        for index, (key1, key2, value) in enumerate(entries):
            struct.pack_into("<III", out, host_record + index * KEYED_TABLE_ENTRY_SIZE,
                             key1, key2, value)
        struct.pack_into("<I", out, host_record + KEYED_TABLE_SELECTOR_HOST, selector)
    return bytes(out), detail, None


# ---------------------------------------------------------------------------
# Startup-pass emulation (aio/analysis/vehicle_startup_pass_coverage_20261106.md)
# ---------------------------------------------------------------------------
#
# The union row bound immediate at 0x778A4A (CMP EAX,0xB4; JL) still limits the
# startup scan to rows 1..179, so a merged row is never processed.  Per
# aio/analysis/vehicle_startup_pass_coverage_20261106.md plan D the converter
# writes the scan's terminal values into the row; only a rule that cannot be
# reproduced offline stays refused.
#
# FUN_00778500 (host, 351 instructions) and CMBS FUN_0077FD90 (351 instructions)
# are instruction-isomorphic over the four sub-loops, and every float operand they
# use is bit-identical in the two images, so sub-loops A and B are the *source
# row's* runtime definition and not an inference about the host:
#
#   0.90 double        0x3FECCCCCCCCCCCCD   host 0x00BACFE8  CMBS 0x00BAF5B8
#   deg->rad float32   0x3C8EFA35           host 0x00BAC254  CMBS 0x00BAE824
#   2*pi float32       0x40C90FDB           host 0x00BADAF4  CMBS 0x00BB00C4
#   -2*pi float32      0xC0C90FDB           host 0x00BAE3AC  CMBS 0x00BB0984
#   rad->deg float32   0x42652EE1           host 0x00BADD64  CMBS 0x00BB0330
#   360.0 float32      0x43B40000           host 0x00BADEC8  CMBS 0x00BB0498
#   rounding addend    0x3FE0000000000000   host 0x00BACDD0  CMBS 0x00BAF3A8
#   1.0 threshold      0x3F800000           host 0x00BAC83C  CMBS 0x00BAEE1C
#
# Row-field pairing between the scans is the same 0xD8 delta the record uses
# (host +0x120 <-> CMBS +0x1F8, +0x190 <-> +0x268, +0x560 <-> +0x638,
# +0x128A <-> +0x1362, +0x1F48 <-> +0x2020); row strides are 0x24F8 / 0x26A8.
#
# The only operands that differ are the two title-local result tables sub-loop D
# indexes (host 0x00B900B4 -> 0x00B8F814, CMBS 0x00B94274 -> 0x00B94004).  The
# captured host copies of both tables are the values the scan reads, so D is
# composed (see ``apply_startup_pass``); the title-local result identity that
# those numbers name is a separate, still-open question.

STARTUP_PASS_NOTE = (
    "plan_d_terminal_values (union bound 0x778A4A unpatched); sub-loops A (mobility 0.9 fill) "
    "and B (angle normalization) reproduce the host rule, sub-loop C writes its terminal "
    "slot/type values, sub-loop D composed from the captured host tables"
)

STARTUP_PASS_EVIDENCE = {
    "sub_loop_a": {
        "rule": ("+0x120 == 0 -> (float)((double)+0x11C * 0.9); then +0x124 == 0 -> "
                 "(float)((double)<effective +0x120> * 0.9)"),
        "host_fun": "FUN_00778500",
        "host_instructions": [
            "0x00778556 MOVSS XMM1,[EBP+0xC63730]  (read +0x120)",
            "0x00778567 MOVSS XMM0,[EBP+0xC6372C]  (read +0x11C)",
            "0x00778572 MULSD XMM0,[0x00BACFE8]    (double 0.9)",
            "0x0077857A MOVSS [EBP+0xC63730],XMM1  (write +0x120)",
            "0x00778582 MOVSS XMM0,[EBP+0xC63734]  (read +0x124)",
            "0x00778593 CVTPS2PD XMM0,XMM1         (effective +0x120)",
            "0x00778596 MULSD XMM0,XMM7",
            "0x0077859E MOVSS [EBP+0xC63734],XMM0  (write +0x124)",
        ],
        "source_fun": "FUN_0077FD90",
        "source_instructions": [
            "0x0077FDE6 MOVSS XMM1,[EBP+0xC4F218]  (read +0x1F8)",
            "0x0077FDF7 MOVSS XMM0,[EBP+0xC4F214]  (read +0x1F4)",
            "0x0077FE02 MULSD XMM0,[0x00BAF5B8]    (double 0.9, same bytes)",
            "0x0077FE0A MOVSS [EBP+0xC4F218],XMM1",
            "0x0077FE12 MOVSS XMM0,[EBP+0xC4F21C]  (read +0x1FC)",
            "0x0077FE23 CVTPS2PD XMM0,XMM1",
            "0x0077FE26 MULSD XMM0,XMM7",
            "0x0077FE2E MOVSS [EBP+0xC4F21C],XMM0",
        ],
    },
    "sub_loop_b": {
        "rule": ("angle outside [0,360) -> r = f32(angle*deg2rad); if r>=2pi or r<=-2pi: "
                 "r = f32(fmod(double r, double 2pi)); if r<0: r = f32(r+2pi); if r>=2pi: "
                 "r = 0; write f32(r*rad2deg)"),
        "host_fun": "FUN_00778500",
        "host_instructions": [
            "0x007785B1 MOVSS XMM0,[ESI-0x8]      (read +0x190)",
            "0x007785B6 COMISS XMM0,[0x00BADEC8]  (360.0), 0x007785BB COMISS 0,XMM0",
            "0x007785C0 MULSS XMM0,[0x00BAC254]   (deg->rad)",
            "0x007785C4 COMISS XMM0,[0x00BADAF4]  (2pi), 0x007785C7 JC",
            "0x007785CC CALL 0x0074C0C0           (fmodf via double)",
            "0x007785E0 COMISS [0x00BAE3AC],XMM0  (-2pi), 0x007785E3 JC",
            "0x007785F5 ADDSS XMM0,XMM2           (+2pi)",
            "0x007785F9..0x00778601 COMISS 2pi / XORPS  (wrap to 0)",
            "0x00778604 MULSS XMM0,[0x00BADD64]   (rad->deg)",
            "0x00778624 MOVSS [ESI-0x8],XMM0      (write +0x190)",
            "0x00778629/0x00778637/0x0077863B/0x00778643/0x00778657/0x0077866C/"
            "0x00778670..0x00778678/0x0077867B/0x0077868B  (same for +0x198)",
        ],
        "fmod_helper": ("host FUN_0074C0C0: CVTSS2SD both operands, FLD/CALL 0x00997252, "
                        "CVTPD2PS -> float fmod"),
        "source_fun": "FUN_0077FD90",
        "source_instructions": [
            "0x0077FE41 MOVSS XMM0,[ESI-0x8]      (read +0x268)",
            "0x0077FE46 COMISS XMM0,[0x00BB0498]  (360.0), 0x0077FE4B COMISS 0,XMM0",
            "0x0077FE50 MULSS XMM0,[0x00BAE824]   (deg->rad)",
            "0x0077FE54 COMISS XMM0,[0x00BB00C4]  (2pi), 0x0077FE57 JC",
            "0x0077FE5C CALL 0x007542A0           (fmodf via double)",
            "0x0077FE70 COMISS [0x00BB0984],XMM0  (-2pi), 0x0077FE73 JC",
            "0x0077FE85 ADDSS XMM0,XMM2           (+2pi)",
            "0x0077FE89..0x0077FE91 COMISS 2pi / XORPS",
            "0x0077FE94 MULSS XMM0,[0x00BB0330]   (rad->deg)",
            "0x0077FEB4 MOVSS [ESI-0x8],XMM0      (write +0x268)",
            "0x0077FEB9/0x0077FEC7/0x0077FECB/0x0077FED3/0x0077FEE7/0x0077FEFC/"
            "0x0077FF00..0x0077FF08/0x0077FF0B/0x0077FF1B  (same for +0x270)",
        ],
    },
    "sub_loop_c": {
        "host_fun": "FUN_00778500",
        "host_instructions": [
            "0x007786B3 CMP [ESI-0x28],0           (station key break)",
            "0x007786BD CMP byte [ESI-0xC],0xFF / 0x007786C3 CMP [ESI-0x8],0",
            "0x007786E1..0x00778703 type-9 slot append (0x1C stride at 0xC6489A)",
            "0x00778706..0x0077870E +0x560 == 0 -> 0xFF",
            "0x00778728..0x0077874A type-10 slot append",
        ],
        "source_fun": "FUN_0077FD90",
        "source_instructions": [
            "0x0077FF43 CMP [ESI-0x28],0",
            "0x0077FF4D CMP byte [ESI-0xC],0xFF / 0x0077FF53 CMP [ESI-0x8],0",
            "0x0077FF71..0x0077FF93 type-9 slot append (0xC50382)",
            "0x0077FF96..0x0077FF9E +0x638 == 0 -> 0xFF",
            "0x0077FFB8..0x0077FFDA type-10 slot append",
        ],
    },
    "sub_loop_d": {
        "rule": ("+0x1F48 <= 0 and +0x1F38 > 0 -> bucket from round(+0x1F38+0.5) and the "
                 "+0x108 switch; index +0x1F34 into 0x00B900B4 (stride 0x1C) then "
                 "0x00B8F814 (stride 0x14), value > 1.0 forces 0xFA"),
        "host_fun": "FUN_00778500",
        "host_instructions": [
            "0x00778770 CMP [EDX-0x22],0           (+0x1F26 break)",
            "0x0077877A CMP [EDX],0 / 0x0077877D JG (+0x1F48 > 0)",
            "0x00778783 MOVSS XMM1,[EDX-0x10] / 0x0077878B JBE (+0x1F38 <= 0)",
            "0x00778791 MOV EDI,[EDX-0x14]         (+0x1F34)",
            "0x0077879D MOV EAX,[EAX*4+0x00B900B4] (stride 0x1C)",
            "0x007787A7 MOVSS XMM0,[EAX*4+0x00B8F814] (stride 0x14)",
            "0x007787B0 COMISS XMM0,[0x00BAC83C]   (1.0)",
            "0x007787B5 MOV [EDX],0xFA",
            "0x007787C0 MOV EAX,[EBP+0xC63718]     (+0x108 category)",
            "0x007787C6..0x007787CF CVTPS2PD/ADDSD 0.5/CVTTSD2SI (round)",
            "0x007787D6 JMP [EAX*4+0x00778A60]     (switch)",
            "0x00778A0C MOV [EDX],EAX              (write +0x1F48)",
        ],
        "source_fun": "FUN_0077FD90",
        "source_instructions": [
            "0x00780000 CMP [EDX-0x22],0",
            "0x0078000A CMP [EDX],0 / 0x0078000D JG",
            "0x00780013 MOVSS XMM1,[EDX-0x10] / 0x0078001B JBE",
            "0x00780021 MOV EDI,[EDX-0x14]",
            "0x0078002D MOV EAX,[EAX*4+0x00B94274]",
            "0x00780037 MOVSS XMM0,[EAX*4+0x00B94004]",
            "0x00780040 COMISS XMM0,[0x00BAEE1C]",
            "0x00780045 MOV [EDX],0xFA",
            "0x00780050 MOV EAX,[EBP+0xC4F200]     (+0x1E0)",
            "0x00780056..0x0078005F CVTPS2PD/ADDSD/CVTTSD2SI",
            "0x00780066 JMP [EAX*4+0x007802EC]",
            "0x0078029C MOV [EDX],EAX",
        ],
        "composition": ("+0x1F34 indexes the host keyed-result table 0x00B900B4 (stride 0x1C), "
                        "whose first dword indexes 0x00B8F814 (stride 0x14); both are captured "
                        "host bytes, and for every id the source uses the source and host chains "
                        "reach the same nested float.  +0x1F38/+0x1F40 are converted source "
                        "fields.  The dispatch is captured for selectors 9/10 only; any other "
                        "selector leaves the slot authored and is reported, never guessed"),
    },
}


def _f32_bits(bits: int) -> float:
    """The float32 with the given IEEE-754 bit pattern."""
    return struct.unpack("<f", struct.pack("<I", bits))[0]


def _f32_of(value: float) -> float:
    """Round a double to binary32 (CVTPD2PS / CVTSD2SS)."""
    return struct.unpack("<f", struct.pack("<f", value))[0]


STARTUP_FACTOR_F64 = struct.unpack("<d", bytes.fromhex("cdccccccccccec3f"))[0]  # 0.9
STARTUP_DEG_TO_RAD = _f32_bits(0x3C8EFA35)
STARTUP_TWO_PI = _f32_bits(0x40C90FDB)
STARTUP_NEG_TWO_PI = _f32_bits(0xC0C90FDB)
STARTUP_RAD_TO_DEG = _f32_bits(0x42652EE1)
STARTUP_ANGLE_LIMIT = _f32_bits(0x43B40000)
# Sub-loop D constants.  The threshold is the row-level gate the scan compares a
# result row's first float with (`0x007787B0 COMISS XMM0,[0x00BAC83C]`, 1.0);
# the switch base and its case target are the dispatch operands
# (`0x007787DC JMP [EAX*4+0x00778A60]` -> 0x007787E3).
STARTUP_KEYED_THRESHOLD = _f32_bits(0x3F800000)
STARTUP_KEYED_SWITCH_BASE = 0x00778A60
STARTUP_KEYED_SWITCH_CASE = 0x007787E3
KEYED_NATIVE_CAPTURE_PATH = (Path(__file__).resolve().parents[1]
                             / "analysis/porting_wave33_keyed_native.json")
# Rows the nested capture holds (380 bytes / 0x14).  Used as the hard bound of the
# composed swing, since the native chain itself has none.
KEYED_NESTED_CAPTURE_ROWS = 19
# Selector-9 block constants (CMBS 0x00BAE874/0x00BAE65C/0x00BAFE00/0x00BB049C and
# host 0x00BAC2A4/0x00BAC090/0x00BAD828/0x00BADECC, byte-identical pairs read in
# wave21_vehicle_host_selector.json).
_CASE9_A, _CASE9_B, _CASE9_C, _CASE9_D = (
    _f32_bits(0x3CF7A919), _f32_bits(0x38BD7C6F),
    _f32_bits(0x40632CA5), _f32_bits(0x43B76000))


def _case9_value(rounded: int) -> int:
    """Selector-9/10 block of the host scan with per-instruction f32 rounding.

    ``rounded`` is the CVTTSD2SI result of ``round(qty + 0.5)``.  Branches (the
    Listing bound is 0x0F / 0x77, i.e. 16 / 120):
    ``< 0x10 -> 0x140``, ``>= 0x78 -> 0xDC``, else the polynomial
    ``(((a - x*b)*x - c)*x + d)`` evaluated in single precision
    (0x007787F7..0x0077882D).  ``0x140`` and ``0xDC`` are ints, the polynomial
    result is the CVTTSS2SI integer.
    """
    if rounded < 0x10:
        return 0x140
    if rounded >= 0x78:
        return 0xDC
    x = _f32_of(float(rounded))
    value = _f32_of(_CASE9_A - _f32_of(x * _CASE9_B))
    value = _f32_of(value * x)
    value = _f32_of(value - _CASE9_C)
    value = _f32_of(value * x)
    value = _f32_of(value + _CASE9_D)
    return int(value)


def load_keyed_native_captures(path: Path = KEYED_NATIVE_CAPTURE_PATH) -> dict[str, Any]:
    """Decode the captured host result table and dispatch switch.

    Both captures are read from the audited evidence document rather than from a
    live image; their program/address/geometry are checked here so a capture for
    the other title can never be used as if it were the host's.
    """
    document = json.loads(path.read_text(encoding="utf-8-sig"))
    if document.get("schema") != "aio.cmbs_wave33_keyed_native_captures.v1":
        raise ValueError(f"{path}: unexpected keyed capture schema")
    tables = document["static_table_captures"]
    decoded: dict[str, Any] = {}
    for name, expected_program, expected_address, stride in (
            ("host_result_table", document.get("host_program"), "0x00B900B4", 0x1C),
            ("host_nested_table", document.get("host_program"), "0x00B8F814", 0x14),
            ("host_switch_table", document.get("host_program"), "0x00778A84", 4)):
        capture = tables.get(name)
        if not isinstance(capture, dict):
            raise ValueError(f"{path}: missing {name} capture")
        if capture.get("program_name") != expected_program:
            raise ValueError(f"{path}: {name} came from {capture.get('program_name')!r}")
        if str(capture.get("program_address", "")).upper() != expected_address.upper():
            raise ValueError(f"{path}: {name} address {capture.get('program_address')!r}")
        if int(capture.get("row_stride_bytes", 0)) != stride:
            raise ValueError(f"{path}: {name} stride")
        raw = bytes.fromhex(capture.get("raw_hex") or "")
        count = int(capture.get("captured_row_count", 0))
        if not count or len(raw) != stride * count:
            raise ValueError(f"{path}: {name} geometry")
        decoded[name] = ([raw[i * stride:(i + 1) * stride] for i in range(count)], capture)
    return decoded


def _host_switch_target(selector: int, switch_rows: list[bytes]) -> int | None:
    """The captured dispatch target for ``selector``, or None when uncertified.

    Only selectors 9 and 10 were read; the native table has no bound check, so an
    uncaptured selector must fail closed rather than reuse a neighbour's target.
    """
    capture = load_keyed_native_captures()["host_switch_table"][1]
    first = int(capture.get("first_index", 0))
    index = selector - first
    if not 0 <= index < len(switch_rows):
        return None
    return struct.unpack("<I", switch_rows[index])[0]


def _is_startup_zero(value: float) -> bool:
    """``UCOMISS x,0`` + ``LAHF`` + ``TEST AH,0x44`` + ``JP``: fill only when equal.

    ``TEST AH,0x44`` ANDs the ZF (0x40) and PF (0x04) flags copied by ``LAHF`` and
    ``JP`` skips the fill when that result has even parity.  Equal (+/-0.0) sets
    ZF and clears PF -> odd parity -> fill.  Unordered (NaN) sets both ZF and PF
    -> 0x44 -> even parity -> JP taken -> the fill is skipped, so a NaN keeps its
    value (0x0077855E..0x00778565 / 0x0077FDEE..0x0077FDF5).
    """
    return value == 0.0


def _startup_factor(value: float) -> float:
    """``CVTPS2PD`` -> ``MULSD 0.9`` -> ``CVTPD2PS`` (0x00778572 / 0x0077FE02)."""
    return _f32_of(value * STARTUP_FACTOR_F64)


def _startup_normalize_angle(value: float) -> float:
    """The out-of-range angle branch (0x007785C0..0x00778624 / 0x0077FE50..0x0077FEB4)."""
    radians = _f32_of(value * STARTUP_DEG_TO_RAD)          # MULSS deg->rad
    if radians >= STARTUP_TWO_PI:                          # COMISS 2pi / JC
        radians = _f32_of(math.fmod(radians, STARTUP_TWO_PI))
    elif radians < 0.0:
        if radians <= STARTUP_NEG_TWO_PI:
            radians = _f32_of(math.fmod(radians, STARTUP_TWO_PI))
        radians = _f32_of(radians + STARTUP_TWO_PI)        # ADDSS +2pi
    if radians >= STARTUP_TWO_PI:                          # wrap to 0
        radians = 0.0
    return _f32_of(radians * STARTUP_RAD_TO_DEG)           # MULSS rad->deg


def _first_free_slot(row: bytearray) -> int | None:
    for index in range(SLOT_ARRAY_COUNT):
        if struct.unpack_from("<I", row, SLOT_ARRAY_HOST + index * SLOT_ARRAY_STRIDE)[0] == 0:
            return index
    return None


def _write_slot(row: bytearray, slot: int, station_key: int, station_sub: int,
                code_a: int, code_e: int) -> None:
    base = SLOT_ARRAY_HOST + slot * SLOT_ARRAY_STRIDE
    struct.pack_into("<I", row, base, 2)
    struct.pack_into("<i", row, base + 4, station_key)
    struct.pack_into("<H", row, base + 8, station_sub & 0xFFFF)
    struct.pack_into("<I", row, base + 0xA, code_a)
    struct.pack_into("<I", row, base + 0xE, code_e)


def apply_startup_pass(row: bytearray, host: "Image") -> dict[str, Any]:
    """Run the four FUN_00778500 sub-loops over one emitted row, offline."""
    writes: list[dict[str, Any]] = []
    problems: list[dict[str, Any]] = []
    appended_slots: list[int] = []
    dependencies: list[dict[str, Any]] = []

    def recorded(offset: int, size: int, name: str, value: Any, rule: str,
                 family: str = "keyed") -> None:
        writes.append({"host_offset": f"+0x{offset:04X}", "size": size, "name": name,
                       "value": value, "rule": rule, "tier": "VERIFIED",
                       "family": family})

    def refuse(offset: int, size: int, family: str, name: str, reason: str, rule: str) -> None:
        problems.append({
            "host_offset": offset, "size": size, "family": family, "name": name,
            "reason": reason, "rule": rule, "tier": "VERIFIED",
        })

    # Sub-loop A: +0x120/+0x124 0.9 fill
    # (host 0x00778556..0x0077859E, CMBS 0x0077FDE6..0x0077FE2E; same double 0.9).
    # Both titles apply it to this field pair, so the authored 0 is the
    # pre-scan state and the filled value is the runtime definition.
    scalar_120 = struct.unpack_from("<f", row, 0x120)[0]
    if _is_startup_zero(scalar_120):
        filled = _startup_factor(struct.unpack_from("<f", row, 0x11C)[0])
        struct.pack_into("<f", row, 0x120, filled)
        recorded(0x120, 4, "physical_scalar_5", filled,
                 "0 -> (float)((double)+0x011C * 0.9); host 0x00778567..0x0077857A, "
                 "CMBS 0x0077FDF7..0x0077FE0A")
        scalar_120 = filled
    scalar_124 = struct.unpack_from("<f", row, 0x124)[0]
    if _is_startup_zero(scalar_124):
        filled = _startup_factor(scalar_120)
        struct.pack_into("<f", row, 0x124, filled)
        recorded(0x124, 4, "physical_scalar_6", filled,
                 "0 -> (float)((double)<effective +0x0120> * 0.9); host 0x00778593..0x0077859E, "
                 "CMBS 0x0077FE23..0x0077FE2E")

    # Sub-loop B: 14 category records, two angles each
    # (host 0x007785B1..0x0077868B, CMBS 0x0077FE41..0x0077FF1B).
    # The [0,360) window is tested first and only an out-of-range value is
    # renormalised, so an in-range angle passes through untouched.
    for index in range(CATEGORY_COUNT):
        for relative in (0x10, 0x18):
            offset = CATEGORY_BASE_HOST + index * CATEGORY_STRIDE + relative
            value = struct.unpack_from("<f", row, offset)[0]
            if value >= STARTUP_ANGLE_LIMIT or value < 0.0:
                normalized = _startup_normalize_angle(value)
                struct.pack_into("<f", row, offset, normalized)
                recorded(offset, 4, f"category[{index}].angle_plus_{relative:02X}", normalized,
                         f"{value!r} -> deg*0.017453292, fmod 2pi above/below, wrap >=2pi to 0, "
                         f"* 57.29578; host 0x007785C0..0x00778624 / 0x00778637..0x0077868B, "
                         f"CMBS 0x0077FE50..0x0077FEB4 / 0x0077FEC7..0x0077FF1B")

    # Sub-loop C: 31 station properties, slot allocation + type byte.
    for index in range(PROPERTY_COUNT):
        base = PROPERTY_BASE_HOST + index * PROPERTY_STRIDE
        station_key = struct.unpack_from("<i", row, base)[0]
        if station_key == 0:
            break
        station_sub = struct.unpack_from("<H", row, base + 4)[0]
        if row[base + 0x1C] == 0xFF and struct.unpack_from("<i", row, base + 0x20)[0] == 0:
            slot = _first_free_slot(row)
            if slot is not None:
                _write_slot(row, slot, station_key, station_sub, 9, 0xB)
                row[base + 0x1C] = slot
                appended_slots.append(slot)
                recorded(base + 0x1C, 1, f"property[{index}].slot_index", slot,
                         "+0x554 == 0xFF and +0x558 == 0 -> first free 0x1C slot")
                recorded(SLOT_ARRAY_HOST + slot * SLOT_ARRAY_STRIDE, SLOT_ARRAY_STRIDE,
                         f"slot[{slot}]", {"type": 2, "station_key": station_key,
                                           "station_sub": station_sub,
                                           "+0xA": 9, "+0xE": 0xB}, "type-2 append")
        if row[base + 0x28] == 0:
            row[base + 0x28] = 0xFF
            recorded(base + 0x28, 1, f"property[{index}].type_byte", 0xFF,
                     "authored 0 -> 0xFF")
        else:
            slot = _first_free_slot(row)
            if slot is not None:
                _write_slot(row, slot, station_key, station_sub, 10, 0xC)
                row[base + 0x28] = slot
                appended_slots.append(slot)
                recorded(base + 0x28, 1, f"property[{index}].type_byte", slot,
                         "+0x560 != 0 -> first free 0x1C slot")
                recorded(SLOT_ARRAY_HOST + slot * SLOT_ARRAY_STRIDE, SLOT_ARRAY_STRIDE,
                         f"slot[{slot}]", {"type": 2, "station_key": station_key,
                                           "station_sub": station_sub,
                                           "+0xA": 10, "+0xE": 0xC}, "type-2 append")

    # Sub-loop D: 29 keyed entries, the +0x1F48 battle result.
    #
    # The host scan (FUN_00778500, 0x00778770..0x00778A0C) is composed here on the
    # converted row.  Everything it reads is either the row itself (+0x1F48, +0x1F38,
    # +0x1F40, the +0x108 selector) or one of two captured host globals: the result
    # table 0x00B900B4 -> nested 0x00B8F814 and the +0x108 dispatch that every
    # captured slot sends to 0x007787E3 (the selector-9/10 block of
    # wave21_vehicle_host_selector.json).  Nothing is inferred from the source title.
    #
    # +0x1F34 (the record's keyed result id) is *not* written: it is a host
    # identity, and the source ids 7/10/13..18 are absent from the host table's
    # other columns.  That does not block the scan composition above: for every id
    # the source corpus uses, the host row at that id carries the same first dword
    # and the same nested float as the source (7 -> nested 7 = 2.0, 8 -> nested
    # 8 = 1.0), so the composed bucket equals the value the host scan would reach
    # for that id.  A slot whose scan input is outside the captured rows keeps its
    # authored (pre-scan) +0x1F48 and raises a field-level diagnostic instead of a
    # fabricated value.
    captures = load_keyed_native_captures()
    host_result_rows, host_result_meta = captures["host_result_table"]
    host_nested_rows, host_nested_meta = captures["host_nested_table"]
    host_switch_rows, host_switch_meta = captures["host_switch_table"]
    selector = struct.unpack_from("<I", row, 0x108)[0]
    # Only selectors 9 and 10 were read; every other +0x108 value is uncertified,
    # so the affected records keep their authored value and are reported.
    switch_target = _host_switch_target(selector, host_switch_rows)
    if switch_target != STARTUP_KEYED_SWITCH_CASE:
        switch_target = None
    for index in range(KEYED_COUNT):
        entry = 0x1F48 + index * KEYED_STRIDE
        if struct.unpack_from("<I", row, entry - 0x22)[0] == 0:
            break
        current = struct.unpack_from("<i", row, entry)[0]
        threshold = struct.unpack_from("<f", row, entry - 0x10)[0]
        if current > 0 or threshold <= 0.0:
            continue
        result_id = struct.unpack_from("<i", row, entry - 0x14)[0]
        residual = struct.unpack_from("<i", row, entry - 0x8)[0]
        dependency = {
            "host_offset": f"+0x{entry:04X}",
            "name": f"keyed[{index}].battle_result",
            "result_id_1F34": result_id,
            "threshold_1F38": threshold,
            "residual_1F40": residual,
            "category": selector,
        }
        if switch_target is None:
            dependency["reason"] = "startup_scan_dispatch_uncaptured"
            dependencies.append(dependency)
            refuse(entry, 4, "keyed", f"keyed[{index}].battle_result",
                   "startup_pass_battle_result_unreproducible",
                   f"+0x108 selector {selector} has no captured entry in the host dispatch "
                   f"{host_switch_meta['program_address']}+selector*4")
            continue
        if not 0 <= result_id < len(host_result_rows):
            dependency["reason"] = "startup_scan_result_id_outside_captured_table"
            dependencies.append(dependency)
            refuse(entry, 4, "keyed", f"keyed[{index}].battle_result",
                   "startup_pass_battle_result_unreproducible",
                   f"+0x1F34={result_id} is outside the captured host result rows 0.."
                   f"{len(host_result_rows) - 1}; the native chain has no bound check")
            continue
        nested_id = struct.unpack_from("<I", host_result_rows[result_id], 0)[0]
        # The capture holds 19 rows x 0x14 of the nested table; 0x007787A7 scales
        # the loaded id by 5 and reads a float at [EAX*4], i.e. nested+0x00.
        if nested_id >= KEYED_NESTED_CAPTURE_ROWS:
            dependency["reason"] = "startup_scan_nested_id_outside_captured_table"
            dependencies.append(dependency)
            refuse(entry, 4, "keyed", f"keyed[{index}].battle_result",
                   "startup_pass_battle_result_unreproducible",
                   f"host result row {result_id} names nested index {nested_id}, outside the "
                   f"captured nested rows 0..{KEYED_NESTED_CAPTURE_ROWS - 1}")
            continue
        nested_value = struct.unpack_from("<f", host_nested_rows[nested_id], 0)[0]
        # `0x007787B0 COMISS XMM0,[0x00BAC83C]` compares the nested float with 1.0
        # and the following JBE takes the bucket path, so only a value strictly
        # greater than 1.0 forces 0xFA.
        if nested_value > STARTUP_KEYED_THRESHOLD:
            value = 250
            rule = ("nested threshold > 1.0 forces 0xFA "
                    "(0x007787B5 MOV [EDX],0xFA)")
            dependency["result_route"] = "nested_threshold"
        else:
            rounded = int(threshold + 0.5)
            value = _case9_value(rounded)
            rule = ("round(+0x1F38+0.5) -> selector-9/10 block "
                    "(0x007787F7..0x0077882D, 0x00778A0C MOV [EDX],EAX)")
            dependency["result_route"] = "selector_block"
            dependency["rounded_1F38"] = rounded
        if residual != 0:
            value = _f32_of(value * STARTUP_FACTOR_F64)
            rule += "; +0x1F40 != 0 scales by 0.9"
        # Identity of the row this composition reads.  Both titles' scanning
        # consumers index their own table with the row's keyed +0x0E and then read
        # the nested table's first float, and for every id the source uses that
        # pair is byte-equal across titles (7 -> 2.0, 8 -> 1.0), so the scan's own
        # result does not depend on which title's tables are installed.  A field
        # the *other* keyed consumer returns (+0x1F2C block, FUN_00782640 vs source
        # FUN_0078A010) does not read this result id at all, so it is not a
        # competing reading of this value.
        dependency["host_result_row_first_dword"] = struct.unpack_from(
            "<I", host_result_rows[result_id], 0)[0]
        dependency["host_consumer_reading"] = "result_table_scan"
        # dword either way: an untruncated 0.9 product stays a float, while
        # CVTTSD2SI already produced an integer.
        if isinstance(value, float):
            struct.pack_into("<f", row, entry, value)
        else:
            struct.pack_into("<i", row, entry, value)
        stored = struct.unpack("<f" if isinstance(value, float) else "<i",
                               bytes(row[entry:entry + 4]))[0]
        recorded(entry, 4, f"keyed[{index}].battle_result", stored, rule)
        dependency["reason"] = "startup_scan_composed"
        dependency["value"] = stored
        dependencies.append(dependency)

    return {"writes": writes, "problems": problems, "appended_slots": appended_slots,
            "dependencies": dependencies, "evidence": STARTUP_PASS_EVIDENCE}


# The loader reads this exact schema name and the four buckets below; see
# aio/tools/loader_vehicle_rows.py SOURCE_COVERAGE_SCHEMA.
SOURCE_COVERAGE_SCHEMA = "aio.vehicle-row-source-coverage.v1"


def _source_coverage(source_row: bytes, provenance: list[dict[str, Any]],
                     source_sha256: str, registry: list[dict[str, Any]]) -> dict[str, Any]:
    """Classify every source byte of this row by what actually happened to it.

    Only a field the converter really wrote counts as ``mapped``: ``provenance``
    holds exactly the records that reached a host offset, so a registry entry that
    was skipped, gate-failed or never written cannot inflate the number.

    ``structural`` holds source ranges whose host destination is a structural
    value rather than a copy of the source bytes. The row prefix is the only such
    range established so far: the installer overwrites host ``+0x000`` with the
    private row index and host ``+0x004`` with the persistent token, and the source
    row carries the same pair at ``+0x000``/``+0x004`` (source id and token), so
    the source bytes do have a defined destination -- they are replaced by the run
    values, not lost. Those bytes are still reported with their source values so a
    later link can compare them.

    Every range is emitted whether or not it is non-zero; the non-zero subset is
    reported separately so a reader can tell "this byte is 0 in this row" from
    "this byte has no destination". The bytes themselves live in
    ``data/source_vehicle_records*.json``; this table indexes them by sha256.

    ``registry`` is passed in because building it per row would repeat the same
    work 87 times.
    """
    named: set[int] = set()
    written: set[int] = set()
    for entry in registry:
        start = entry.get("source_offset")
        if start is not None:
            named.update(range(start, start + entry["size"]))
    for record in provenance:
        start = record.get("source_offset")
        if not start:
            continue
        # The source width is the width actually read, never the host field size:
        # `source_raw_hex` is the exact slice the converter read, and aggregate
        # blocks (keyed table, slot array, glyph grid) are wider than the host
        # destination they fill. A record without that slice (an assembled value
        # such as a proxy index) names no source bytes and contributes nothing.
        # A record that declares exact consumed spans (an aggregate whose reader
        # stops early, such as the keyed table) uses those spans: the raw window is
        # wider than what the reader consumes, and the bytes past the stop have no
        # reader on either side. Otherwise the raw slice is the consumed range.
        precise = record.get("source_mapped_spans")
        if precise:
            for span_start, span_length in precise:
                written.update(range(int(span_start), int(span_start) + int(span_length)))
            continue
        raw_hex = record.get("source_raw_hex")
        if not isinstance(raw_hex, str) or not raw_hex:
            continue
        width = len(raw_hex) // 2
        offset = int(start, 16)
        written.update(range(offset, offset + width))

    structural: dict[int, str] = {}
    for offset in range(0, 8):
        structural[offset] = "row_prefix_installer_replaces"

    row_size = len(source_row)

    def runs_of(mask: set[int], only_nonzero: bool) -> list[list[int]]:
        out_: list[list[int]] = []
        start: int | None = None
        for offset in range(row_size):
            hit = offset in mask and (source_row[offset] != 0 if only_nonzero else True)
            if hit and start is None:
                start = offset
            elif not hit and start is not None:
                out_.append([start, offset - start])
                start = None
        if start is not None:
            out_.append([start, row_size - start])
        return out_

    # The four buckets are a partition of the row: every byte is in exactly one of
    # mapped / structural / named_but_not_written / unnamed. An aggregate source
    # block can be wider than the host destination it fills, so `written` (real
    # source spans) is subtracted from the other three rather than assumed equal
    # to the registry's named set.
    written -= set(structural)
    named_but_not_written = named - written - set(structural)
    unnamed = set(range(row_size)) - named - written - set(structural)
    return {
        "schema": SOURCE_COVERAGE_SCHEMA,
        "source_sha256": source_sha256,
        "row_bytes": row_size,
        "mapped": {"bytes": len(written),
                   "runs": runs_of(written, False),
                   "nonzero_runs": runs_of(written, True)},
        "structural": {
            "runs": runs_of(set(structural), False),
            "values_hex": {f"+0x{o:04X}": source_row[o:o + 4].hex()
                           for o in (0, 4)},
            "note": ("host +0x000 takes the private row index and host +0x004 the "
                     "persistent token; the source row carries the source id and "
                     "token in the same two dwords, so this is a structural "
                     "replacement, not a lost range"),
        },
        "named_but_not_written": {"bytes": len(named_but_not_written),
                                  "runs": runs_of(named_but_not_written, False),
                                  "nonzero_runs": runs_of(named_but_not_written, True),
                                  "note": ("registry ranges this row did not write "
                                           "(skipped, gate-failed or blocked); not "
                                           "counted as mapped")},
        "unnamed": {"bytes": len(unnamed),
                    "runs": runs_of(unnamed, False),
                    "nonzero_runs": runs_of(unnamed, True),
                    "note": ("source bytes no registry entry names; the row is "
                             "identified by source_sha256, the bytes stay preserved "
                             "in data/source_vehicle_records*.json")},
    }


def build_vehicle_row(
    source_id: int,
    source_row: bytes,
    template: dict[str, Any],
    host_template_row: bytes,
    persistent_token: int,
    gates: Gates,
    asset: dict[str, Any] | None,
    model_identity: dict[str, Any] | None = None,
    fields: list[dict[str, Any]] | None = None,
    source_file: str | None = None,
) -> tuple[bytes, dict[str, Any]]:
    row = bytearray(HOST_ROW_SIZE)
    if fields is None:
        fields = build_registry()
    judgments = load_judgment_inputs()
    provenance: list[dict[str, Any]] = []
    blocking: dict[str, dict[str, Any]] = {}
    admission_warning_groups: dict[str, dict[str, Any]] = {}
    unresolved_non_blocking: dict[str, int] = {}
    applicable_unknown_entries: list[dict[str, Any]] = []
    inapplicable_unknown_entries: list[dict[str, Any]] = []
    proven_unconsumed_entries: list[dict[str, Any]] = []
    opaque_source_entries: list[dict[str, Any]] = []
    resource_dependencies: set[str] = set()
    name_dependency_fields: list[dict[str, Any]] = []
    station_private_reference_offsets: list[int] = []

    def _active_prefix_count(base: int, stride: int, count: int) -> int:
        active = 0
        for idx in range(count):
            if struct.unpack_from("<I", source_row, base + idx * stride)[0] == 0:
                break
            active += 1
        return active

    active_category_count = _active_prefix_count(CATEGORY_BASE_SOURCE, CATEGORY_STRIDE, CATEGORY_COUNT)
    active_seat_count = _active_prefix_count(PROPERTY_BASE_SOURCE, PROPERTY_STRIDE, PROPERTY_COUNT)
    active_keyed_count = _active_prefix_count(KEYED_BASE_SOURCE, KEYED_STRIDE, KEYED_COUNT)
    active_station_indices = {
        idx for idx in range(STATION_COUNT)
        if struct.unpack_from("<I", source_row, STATION_BASE_SOURCE + idx * STATION_STRIDE)[0] != 0
    }

    def _is_entry_applicable(entry: dict[str, Any]) -> bool:
        scope = entry.get("applicable") or "row"
        host_off = entry["host_offset"]
        if scope == "row":
            return True
        if scope == "active_category":
            idx = (host_off - CATEGORY_BASE_HOST) // CATEGORY_STRIDE
            return 0 <= idx < active_category_count
        if scope == "active_seat":
            idx = (host_off - PROPERTY_BASE_HOST) // PROPERTY_STRIDE
            return 0 <= idx < active_seat_count
        if scope == "active_station":
            idx = (host_off - STATION_BASE_HOST) // STATION_STRIDE
            return idx in active_station_indices
        if scope == "active_keyed":
            idx = (host_off - KEYED_BASE_HOST) // KEYED_STRIDE
            return 0 <= idx < active_keyed_count
        raise ValueError(f"unknown applicability scope {scope!r} at {entry.get('host_offset_hex')}")

    def _enforce_entry_admission(entry: dict[str, Any]) -> bool:
        if not _entry_requires_block(entry["classification"], entry.get("tier")):
            return True
        applicable = _is_entry_applicable(entry)
        scope = entry.get("applicable") or "row"
        summary_rec = {
            "host_offset": entry["host_offset_hex"],
            "size": entry["size"],
            "family": entry["family"],
            "name": entry["name"],
            "applicable_scope": scope,
            "conversion": entry.get("conversion") or entry["classification"],
            "tier": entry.get("tier"),
        }
        if not applicable:
            inapplicable_unknown_entries.append(summary_rec)
            return False
        applicable_unknown_entries.append(summary_rec)
        reason = entry.get("block_reason") or (
            "unverified_unknown_field"
            if entry["classification"] in _BLOCKING_CLASSIFICATIONS
            else "unresolved_field_evidence"
        )
        detail = {
            "host_offset": entry["host_offset_hex"],
            "size": entry["size"],
            "applicable_scope": scope,
            "classification": entry["classification"],
            "tier": entry.get("tier"),
            "conversion": entry.get("conversion"),
            "source_offset": entry.get("source_offset_hex"),
        }
        if entry.get("admission") == "warning":
            warning(
                entry,
                reason,
                f"applicable {scope} field is semantically unclosed but admitted as a warning "
                f"(classification={entry['classification']}, tier={entry.get('tier')})",
                detail,
            )
            return True
        block(
            entry,
            reason,
            f"applicable {scope} field is unclosed (classification={entry['classification']}, tier={entry.get('tier')})",
            detail,
        )
        return False

    template_index, template_source = resolve_template_index(template)
    structural = template.get("structural_template") or {}
    grade = template.get("grade", "NONE")

    def write(entry: dict[str, Any], data: bytes) -> None:
        row[entry["host_offset"]:entry["host_offset"] + entry["size"]] = data

    def block(entry: dict[str, Any], reason: str, gate_note: str | None = None,
              extra: dict[str, Any] | None = None) -> None:
        bucket = blocking.setdefault(reason, {
            "reason": reason,
            "family": entry["family"],
            "class": "unresolved",
            "count": 0,
            "offsets": [],
            "source_offsets": [],
            "path": EVIDENCE.get(entry.get("evidence_key") or "", {}).get("note", ""),
        })
        bucket["count"] += 1
        if len(bucket["offsets"]) < 8:
            bucket["offsets"].append(entry["host_offset_hex"])
            if entry.get("source_offset_hex"):
                bucket["source_offsets"].append(entry["source_offset_hex"])
        if gate_note:
            bucket["gate"] = gate_note
        if extra:
            details = bucket.setdefault("details", [])
            if len(details) < 8:
                details.append(extra)

    def warning(entry: dict[str, Any], reason: str, gate_note: str | None = None,
                extra: dict[str, Any] | None = None) -> None:
        bucket = admission_warning_groups.setdefault(reason, {
            "reason": reason,
            "classification": entry["classification"],
            "family": entry["family"],
            "class": entry["classification"],
            "tier": entry.get("tier"),
            "count": 0,
            "offsets": [],
            "source_offsets": [],
            "path": EVIDENCE.get(entry.get("evidence_key") or "", {}).get("note", ""),
        })
        bucket["count"] += 1
        if len(bucket["offsets"]) < 8:
            bucket["offsets"].append(entry["host_offset_hex"])
            if entry.get("source_offset_hex"):
                bucket["source_offsets"].append(entry["source_offset_hex"])
        if gate_note:
            bucket["gate"] = gate_note
        if extra:
            details = bucket.setdefault("details", [])
            if len(details) < 8:
                details.append(extra)

    # Row index at +0x000.
    #
    # This dword is not a source field and not a conversion. The merged-table
    # installer overwrites it for every appended row: InstallUnionTable with
    # write_row_index (middleware/src/native_table_rebase.cpp) writes
    # prefix_rows + i into the first dword of each private row. The one consumer
    # that dereferences the field as a row index -- FUN_00765080 @0x007658B6
    # `ADD EAX,0xc63790` -- is itself in the union retarget whitelist
    # (vehicle_table_sites.generated.h, physical_delta 0x180), so after install
    # it indexes the private table and lands on the row's own category block.
    # A row without a pre-install index is therefore not blocked on one; the
    # generator still writes the graded index where evidence gives it, so that
    # the pack's registration value and any pre-install read stay deterministic.
    index_verification = "not_checked"
    index_detail: dict[str, Any] | None = None
    if 0 <= template_index < HOST_ROW_COUNT and template_source == "structural_map":
        # The structural map is a derived document. Recompute the walk operands
        # from the rows actually in hand so a regenerated source stage or a
        # different host image cannot leave a mismatched index in the row.
        if len(host_template_row) < HOST_ROW_SIZE:
            index_verification = "host_row_not_loaded"
            index_detail = {
                "host_template": template_index,
                "host_row_bytes": len(host_template_row),
                "expected_bytes": HOST_ROW_SIZE,
                "map": str(DEFAULT_STRUCTURAL_TEMPLATES),
            }
            template_index = -1
        else:
            source_ops = _classification_walk(source_row, CATEGORY_BASE_SOURCE)
            host_ops = _classification_walk(host_template_row, CATEGORY_BASE_HOST)
            source_seats = _seat_structure(source_row, SEAT_BASE_SOURCE)
            host_seats = _seat_structure(host_template_row, SEAT_BASE_HOST)
            if source_ops == host_ops and source_seats == host_seats:
                index_verification = "equivalent"
            else:
                index_verification = "mismatch"
                index_detail = {
                    "host_template": template_index,
                    "source_walk": {"class_keys": list(source_ops[0]),
                                    "class2_subkey_is_zero": list(source_ops[1])},
                    "host_walk": {"class_keys": list(host_ops[0]),
                                  "class2_subkey_is_zero": list(host_ops[1])},
                    "source_seat_roles": [list(pair) for pair in source_seats],
                    "host_seat_roles": [list(pair) for pair in host_seats],
                    "map": str(DEFAULT_STRUCTURAL_TEMPLATES),
                }
                template_index = -1
    elif template_source == "wave25_grade" and 0 <= template_index < HOST_ROW_COUNT:
        index_verification = "graded_match"

    struct.pack_into("<I", row, 0x000, template_index if template_index >= 0 else 0)

    struct.pack_into("<I", row, 0x004, persistent_token)

    for entry in fields:
        if entry["classification"] == "source_converted":
            src = entry["source_offset"]
            gate = entry.get("gate")
            allowed = True
            gate_note = None
            gate_detail = None
            mapped_value = None
            judged_field = judgments["by_offset"].get(entry["host_offset"])
            if judged_field is not None:
                disposition = judged_field.get("disposition")
                declared = judged_field.get("source_offset")
                group_record = judgments["groups"].get(judged_field["group"], {})
                judged_src: int | None = None
                if isinstance(declared, str):
                    try:
                        judged_src = int(declared.strip(), 16)
                    except ValueError:
                        judged_src = None
                if not group_record.get("ready"):
                    block(entry, f"judgment_pending_{judged_field['group']}",
                          f"{judged_field['group']} has not judged every field it declares "
                          f"({group_record.get('judged_fields')}/{group_record.get('field_count')})")
                    continue
                if isinstance(disposition, str) and disposition != "source_converted":
                    block(entry, f"judgment_disposition_{disposition}",
                          f"{judged_field['group']} judged +0x{entry['host_offset']:04X} as {disposition}")
                    continue
                if judged_src is not None and judged_src != src:
                    block(entry, "judgment_source_offset_changed",
                          f"{judged_field['group']} now pairs +0x{entry['host_offset']:04X} with "
                          f"+0x{judged_src:04X}, the converter uses +0x{src:04X}")
                    continue
            # ``unresolved`` entries have no source offset pair, so none of them
            # reaches this loop.  The keyed +0x0E result id is one of them: the
            # host row keeps 0 there and the not-written range is reported in
            # source_coverage.  A numeric copy is not an option -- the host chain
            # 0x00766491 indexes the *host* result table 0x00B900B4 with this
            # value, and among the ids the source uses only 7/10/13 resolve to a
            # host row whose consumed slices equal the source's (see
            # ``keyed_result_identity`` below); the rest would silently read
            # another title's result, categories and coefficients.
            if gate == "descriptor":
                source_descriptor = struct.unpack_from("<I", source_row, src)[0]
                private = gates.station_private_descriptor(source_descriptor)
                if private is not None:
                    allowed, gate_note, mapped_value, gate_detail = private
                    if allowed:
                        station_private_reference_offsets.append(entry["host_offset"])
                else:
                    ok, gate_note, mapped = gates.descriptor(source_descriptor)
                    allowed = ok
                    mapped_value = mapped
                    gate_detail = gates.descriptor_detail.get(source_descriptor)
            elif gate == "descriptor_ref":
                # AS-2: a cross-station reference id takes exactly the same mapping
                # as station[i].descriptor_id; a zero entry is the "no dependency"
                # sentinel (FUN_00760810 returns 1 on it) and stays 0.
                reference = struct.unpack_from("<I", source_row, src)[0]
                if reference == 0:
                    allowed, gate_note, mapped_value = True, "zero_reference_preserved", 0
                else:
                    private = gates.station_private_descriptor(reference)
                    if private is not None:
                        allowed, gate_note, mapped_value, gate_detail = private
                        if allowed:
                            station_private_reference_offsets.append(entry["host_offset"])
                    else:
                        ok, gate_note, mapped = gates.descriptor(reference)
                        allowed, mapped_value = ok, mapped
                        gate_detail = gates.descriptor_detail.get(reference)
            elif gate == "fx_factor_domain":
                value = struct.unpack_from("<I", source_row, src)[0]
                allowed = value <= FX_FACTOR_INDEX_PROVEN_MAX
                gate_note = ("fx_factor_index_in_proven_domain" if allowed
                             else "fx_factor_index_out_of_proven_domain")
                gate_detail = {
                    "source_value": value,
                    "proven_max": FX_FACTOR_INDEX_PROVEN_MAX,
                    "note": "the two factor arrays are byte-identical for indices 0..3 only",
                }
                mapped_value = value
            elif gate == "station_armor_face":
                value = struct.unpack_from("<I", source_row, src)[0]
                matrix_ok = getattr(gates, "_station_armor_face_matrix_ok", None)
                if matrix_ok is None:
                    matrix_ok = (
                        gates.host.read(STATION_ARMOR_FACE_HOST_MATRIX, STATION_ARMOR_FACE_MATRIX_BYTES)
                        == gates.source.read(STATION_ARMOR_FACE_SOURCE_MATRIX, STATION_ARMOR_FACE_MATRIX_BYTES)
                    )
                    gates._station_armor_face_matrix_ok = matrix_ok
                allowed = bool(matrix_ok and value <= STATION_ARMOR_FACE_TABLE_MAX)
                gate_note = (
                    "station_armor_face_in_proven_9x9_domain"
                    if allowed
                    else ("station_armor_face_matrix_mismatch" if not matrix_ok else "station_armor_face_out_of_9x9_range")
                )
                gate_detail = {
                    "source_value": value,
                    "proven_max": STATION_ARMOR_FACE_TABLE_MAX,
                    "host_source_9x9_equal": matrix_ok,
                }
                mapped_value = value
            elif gate == "fx_index":
                value = struct.unpack_from("<I", source_row, src)[0]
                allowed, gate_note, mapped_value, gate_detail = gates.fx_index(value)
            elif gate == "category_lookup":
                ok, gate_note = gates.category_lookup(struct.unpack_from("<I", source_row, src)[0])
                allowed = ok
            elif gate == "material_row":
                ok, gate_note, gate_detail = gates.material_row_equal(
                    struct.unpack_from("<I", source_row, src)[0])
                allowed = ok
            elif gate == "carried_weapons":
                try:
                    mapped_value, carried_records = gates.convert_carried_weapons(
                        source_row, gates.carried_smallarms)
                    gate_note = "same_pack_smallarm_union"
                    gate_detail = {"records": carried_records}
                except ValueError as exc:
                    allowed, gate_note = False, str(exc)
            elif gate == "ammo_id":
                value = struct.unpack_from("<I", source_row, src)[0]
                if value == 0:
                    allowed, gate_note, gate_detail = True, "empty_slot_consumer_skip", {
                        "source_id": 0,
                        "note": "empty slot: host FUN_00765080 @0x007654F3 skips entries whose count <= 0",
                    }
                else:
                    allowed, gate_note, mapped_value, gate_detail = gates.ammo_id(value)
            elif gate == "grenade_identity":
                # AS-2 smoke seed: the source id is only the lookup key. The loader
                # maps that Grenade identity to the installed union row through
                # GrenadeTableUnion::ResolveInstalledRow, and the class-5 pool binder
                # writes the same installed row into the pool row's +0x00
                # (grenade_class5_pool_union.cpp), so FUN_00757B80 compares this
                # field against that +0x00. The host field therefore receives the
                # installed row, never the source id; a vehicle with no class-5
                # pool gets zero.
                value = struct.unpack_from("<I", source_row, src)[0]
                resolved = gates.grenade_installed_row(source_id, value) if value else {
                    "status": "resolved", "mode": "none", "installed_row": 0,
                    "note": "zero key: the host consumer's TEST/JLE on the count skips "
                            "the insert, so an empty slot keeps 0",
                }
                if resolved.get("status") == "no_class5_pool":
                    # The vehicle demands no class-5 pool, so the consumer has no
                    # bound row to match. The pair is zero and the row stays
                    # runnable, exactly like any other empty smoke slot.
                    allowed, gate_note = True, "no_class5_pool_zero"
                    mapped_value = 0
                    gate_detail = resolved
                elif resolved.get("status") != "resolved":
                    allowed, gate_note, gate_detail = False, "grenade_identity_unresolved", resolved
                else:
                    allowed, gate_note = True, "grenade_installed_row"
                    mapped_value = int(resolved["installed_row"])
                    gate_detail = {
                        "source_grenade_id": value,
                        "installed_row": mapped_value,
                        "mode": resolved.get("mode"),
                        "route": "grenade_table_union_resolve_installed_row",
                        "note": ("FUN_0076AC50 inserts this dword unchanged as the veh+0x2A4 "
                                 "map key (lower_bound in FUN_00501BF0 compares it verbatim, "
                                 "no domain change), and FUN_00757B80 looks that map up with "
                                 "the class-5 pool row's +0x00, which "
                                 "grenade_class5_pool_union.cpp writes from "
                                 "GrenadeTableUnion::ResolveInstalledRow. The source identity "
                                 "is therefore lowered to that installed row here - never "
                                 "left as the source id, never a pool index, never an Ammo id."),
                    }
            elif gate == "smoke_seed_count":
                # signed16 native domain: FUN_00758D90 @0x007590C0 MOVZXes the host
                # word and TEST CX,CX / JLE skips it, so zero and negative counts are
                # written unchanged and never clamped or normalised. A vehicle whose
                # station list demands no class-5 pool has nothing for the consumer
                # to match, so the pair is zero on both sides (the pair is a bound
                # pool row's Grenade key plus its count; one without the other is
                # not a description of anything).
                pool_indices = gates.vehicle_class5_pools.get(source_id) or []
                if not pool_indices:
                    allowed, gate_note = True, "no_class5_pool_zero"
                    mapped_value = 0
                    gate_detail = {
                        "source_value": struct.unpack_from("<h", source_row, src)[0],
                        "route": "no_class5_pool_zero",
                        "pools": [],
                        "note": ("the vehicle's station list demands no class-5 pool "
                                 "(convert_cmbs_grenade_class5_pool.py walks the source "
                                 "station list to the first zero slot), so the seed pair "
                                 "stays zero on both sides and the row is not blocked"),
                    }
                else:
                    raw = struct.unpack_from("<h", source_row, src)[0]
                    allowed, gate_note, gate_detail = True, "signed16_preserved", {
                        "source_value": raw,
                        "route": "signed16_verbatim",
                        "pools": sorted(set(pool_indices)),
                        "note": ("FUN_00758D90 @0x007590C0 MOVZX ECX,word [ESI+0x2438]; "
                                 "0x007590C7 TEST CX,CX; 0x007590CA JLE skips a non-positive "
                                 "count. FUN_00760A60 @0x00760D90 is the same sequence on "
                                 "source +0x2510, so the value is copied as a signed16 and "
                                 "the consumer decides."),
                    }
                    mapped_value = raw & 0xFFFF
            elif gate == "ammo_pair":
                paired = struct.unpack_from("<I", source_row, src - 4)[0]
                count = struct.unpack_from("<I", source_row, src)[0]
                if paired == 0 and count == 0:
                    allowed, gate_note, gate_detail = True, "empty_slot_consumer_skip", {
                        "source_id": 0,
                        "note": "empty slot: host FUN_00765080 @0x007654F3 skips entries whose count <= 0",
                    }
                else:
                    allowed, gate_note, _paired_host, gate_detail = gates.ammo_id(paired)
            elif gate == "name_id":
                raw = struct.unpack_from("<i", source_row, src)[0]
                if raw < 0:
                    # FieldsB: a negative index takes the no-override path in the
                    # host name builder, so the value is kept verbatim.
                    allowed, gate_note = True, "negative_preserved"
                    mapped_value = raw & 0xFFFFFFFF
                    gate_detail = {
                        "source_value": raw,
                        "route": "negative_preserved",
                        "note": "negative index selects no name override (FUN_005D0FE0 @0x005D12B3 JS, FUN_006CD770 @0x006CDB86 JS); never mapped",
                    }
                elif raw == 0:
                    allowed, gate_note = True, "zero_sentinel_preserved"
                    mapped_value = 0
                    gate_detail = {
                        "source_value": 0,
                        "route": "zero_sentinel_preserved",
                        "note": "0 selects the default slot chosen by the map-node flag byte (FUN_006CD770 @0x006CDBF4..0x006CDC02); never mapped",
                    }
                else:
                    allowed, gate_note, mapped_value, gate_detail = gates.name_id(raw)
            elif gate == "glyph_index":
                values = list(struct.unpack_from(f"<{GLYPH_GRID_SIZE // 4}I", source_row, src))
                bad = [index for index, value in enumerate(values) if value > GLYPH_GRID_MAX_INDEX]
                allowed = not bad
                gate_note = "glyph_grid_in_verified_range" if allowed else "glyph_index_above_verified_range"
                gate_detail = {
                    "grid": values,
                    "verified_max": GLYPH_GRID_MAX_INDEX,
                    "out_of_range_elements": bad,
                    "note": "indices 0..4 are the same five glyph entries in both image tables; the tails differ per title",
                }
                mapped_value = struct.pack(f"<{GLYPH_GRID_SIZE // 4}I", *values)
            elif gate == "keyed_table":
                mapped_value, gate_detail, problem = convert_keyed_table(source_row)
                allowed = problem is None
                gate_note = "keyed_table_copied" if allowed else problem
            elif gate == "crew_posture_enum":
                raw_posture = struct.unpack_from("<I", source_row, src)[0]
                mapped_value, problem = _remap_crew_posture_enum(raw_posture)
                allowed = problem is None
                gate_note = (
                    "crew_posture_zero" if raw_posture == 0
                    else ("crew_posture_shifted_plus1"
                          if raw_posture >= CREW_POSTURE_SHIFT_THRESHOLD
                          else "crew_posture_shared")
                ) if allowed else problem
                gate_detail = {
                    "source_posture_enum": raw_posture,
                    "host_posture_enum": mapped_value,
                }
            if not allowed:
                if entry["blocks"]:
                    block(entry, entry["block_reason"], gate_note, gate_detail)
                else:
                    unresolved_non_blocking[entry["family"]] = unresolved_non_blocking.get(entry["family"], 0) + 1
                continue

            record: dict[str, Any] = {
                "host_offset": entry["host_offset_hex"],
                "size": entry["size"],
                "family": entry["family"],
                "classification": "source_converted",
                "name": entry["name"],
                "source_offset": entry["source_offset_hex"],
                "conversion": entry["conversion"],
                "evidence": entry.get("evidence_key"),
                "tier": entry["tier"],
            }
            if entry["conversion"] == "mapped_carried_weapons":
                write(entry, mapped_value)
                record["source_raw_hex"] = source_row[src:src + CARRIED_WEAPONS_SIZE].hex()
                record["records"] = gate_detail["records"]
            elif entry["conversion"] in ("mapped_descriptor", "descriptor_id_ref"):
                struct.pack_into("<I", row, entry["host_offset"], int(mapped_value))
                record["source_raw_hex"] = source_row[src:src + 4].hex()
                record["mapped_host_id"] = mapped_value
            elif entry["conversion"] == "mapped_name_id":
                source_value = struct.unpack_from("<i", source_row, src)[0]
                host_value = int(mapped_value) if mapped_value is not None else 0
                struct.pack_into("<I", row, entry["host_offset"], host_value & 0xFFFFFFFF)
                record["source_raw_hex"] = source_row[src:src + 4].hex()
                record["source_value"] = source_value
                record["mapped_host_id"] = host_value
                route = (gate_detail or {}).get("route", "existing_host_name_index")
                record["name_route"] = route
                if route == "prepared_host_name_index":
                    resource_dependencies.add(NAME_RESOURCE_DEPENDENCY)
                name_dependency_fields.append({
                    "host_offset": entry["host_offset_hex"],
                    "name": entry["name"],
                    "source_value": source_value,
                    "mapped_host_id": host_value,
                    "name_route": route,
                })
            elif entry["conversion"] == "mapped_ammo_id":
                source_value = struct.unpack_from("<I", source_row, src)[0]
                host_value = int(mapped_value) if mapped_value is not None else 0
                struct.pack_into("<I", row, entry["host_offset"], host_value)
                record["source_raw_hex"] = source_row[src:src + 4].hex()
                record["source_value"] = source_value
                record["mapped_host_id"] = host_value
            elif entry["conversion"] == "mapped_fx_index":
                source_value = struct.unpack_from("<I", source_row, src)[0]
                host_value = int(mapped_value) if mapped_value is not None else 0
                struct.pack_into("<I", row, entry["host_offset"], host_value & 0xFFFFFFFF)
                record["source_raw_hex"] = source_row[src:src + 4].hex()
                record["source_value"] = source_value
                record["mapped_host_index"] = host_value
                record["source_record_name"] = (gate_detail or {}).get("source_record_name")
                record["host_record_name"] = (gate_detail or {}).get("host_record_name")
            elif entry["conversion"] == "u8":
                row[entry["host_offset"]] = source_row[src]
                record["source_raw_hex"] = source_row[src:src + 1].hex()
                record["value"] = source_row[src]
            elif entry["conversion"] == "u16":
                value = struct.unpack_from("<H", source_row, src)[0]
                struct.pack_into("<H", row, entry["host_offset"], value)
                record["source_raw_hex"] = source_row[src:src + 2].hex()
                record["value"] = value
            elif entry["conversion"] == "f32":
                value = _f32(source_row, src)
                struct.pack_into("<f", row, entry["host_offset"], value)
                record["source_raw_hex"] = source_row[src:src + 4].hex()
                record["value"] = value
            elif entry["conversion"] == "f32_bits":
                # Byte-faithful copy: the four source bytes are written unchanged, so
                # a value the f32 reader/writer pair would re-round (subnormals,
                # NaN payloads) still lands verbatim.
                raw = source_row[src:src + 4]
                row[entry["host_offset"]:entry["host_offset"] + 4] = raw
                record["source_raw_hex"] = raw.hex()
                record["value"] = struct.unpack("<f", raw)[0]
            elif entry["conversion"] == "bytes":
                # Byte-faithful block copy for a field the native readers address as
                # a group of single bytes (a count byte plus its int8 list).  The
                # width is the registry size, so nothing beyond the proven span is
                # ever read or written.
                raw = source_row[src:src + entry["size"]]
                row[entry["host_offset"]:entry["host_offset"] + entry["size"]] = raw
                record["source_raw_hex"] = raw.hex()
                record["value"] = list(raw)
                # The first byte is the count the native clamp reads, the rest the
                # int8 selector list; both are the source bytes untouched.
                record["count"] = raw[0]
                record["selectors"] = list(raw[1:])
            elif entry["conversion"] == "mapped_grenade_row":
                struct.pack_into("<I", row, entry["host_offset"], int(mapped_value) & 0xFFFFFFFF)
                record["source_raw_hex"] = source_row[src:src + 4].hex()
                record["source_value"] = struct.unpack_from("<I", source_row, src)[0]
                record["mapped_host_id"] = int(mapped_value)
                record["grenade_installed_row"] = int(mapped_value)
            elif entry["conversion"] == "s16":
                value = struct.unpack_from("<h", source_row, src)[0]
                shipped = value if mapped_value is None else int(mapped_value) & 0xFFFF
                if shipped & 0x8000:
                    shipped -= 0x10000
                struct.pack_into("<H", row, entry["host_offset"], shipped & 0xFFFF)
                record["source_raw_hex"] = source_row[src:src + 2].hex()
                record["source_value"] = value
                record["value"] = shipped
            elif entry["conversion"] == "u32":
                value = struct.unpack_from("<I", source_row, src)[0]
                struct.pack_into("<I", row, entry["host_offset"], value)
                record["source_raw_hex"] = source_row[src:src + 4].hex()
                record["value"] = value
            elif entry["conversion"] == "crew_posture_enum":
                source_value = struct.unpack_from("<I", source_row, src)[0]
                remapped = mapped_value if isinstance(mapped_value, int) else None
                if remapped is None:
                    remapped, problem = _remap_crew_posture_enum(source_value)
                    if remapped is None:
                        raise ValueError(f"unvalidated crew_posture_enum: {problem}")
                struct.pack_into("<I", row, entry["host_offset"], remapped)
                record["source_raw_hex"] = source_row[src:src + 4].hex()
                record["source_value"] = source_value
                record["value"] = remapped
            elif entry["conversion"] == "mapped_glyph_grid":
                write(entry, mapped_value)
                record["source_raw_hex"] = source_row[src:src + GLYPH_GRID_SIZE].hex()
                record["value"] = list(struct.unpack_from(f"<{GLYPH_GRID_SIZE // 4}I", mapped_value))
            elif entry["conversion"] == "keyed_table_capacity_checked":
                write(entry, mapped_value)
                record["source_raw_hex"] = source_row[src:src + KEYED_TABLE_RECORDS * KEYED_TABLE_RECORD_SOURCE].hex()
                record["records"] = (gate_detail or {}).get("records")
                # The native readers stop at the first entry whose key2 is 0, so
                # only the 12 bytes of each effective entry and the 4-byte selector
                # reach the host. The remainder of the record is read by nothing on
                # either side and is therefore not a mapped source range.
                spans: list[list[int]] = []
                for record_index, record_detail in enumerate(record["records"] or []):
                    base = src + record_index * KEYED_TABLE_RECORD_SOURCE
                    count = int(record_detail.get("effective_entries") or 0)
                    if count:
                        spans.append([base, count * KEYED_TABLE_ENTRY_SIZE])
                    spans.append([base + KEYED_TABLE_SELECTOR_SOURCE, 4])
                record["source_mapped_spans"] = spans
            elif entry["conversion"] == "slot_array_block":
                posture_violations = []
                slot_posture_values: list[int] = []
                for slot_idx in range(SLOT_ARRAY_COUNT):
                    slot_off = src + slot_idx * SLOT_ARRAY_STRIDE
                    for rel in (0x0A, 0x0E):
                        pval = struct.unpack_from("<I", source_row, slot_off + rel)[0]
                        slot_posture_values.append(pval)
                        if pval > SLOT_ARRAY_POSTURE_MAX:
                            posture_violations.append({
                                "slot": slot_idx,
                                "offset": f"+0x{rel:02X}",
                                "value": pval,
                            })
                if posture_violations:
                    block(entry, "crew_posture_enum_domain",
                          f"slot_array posture enum above {SLOT_ARRAY_POSTURE_MAX}",
                          {"violations": posture_violations[:8]})
                    continue
                write(entry, source_row[src:src + SLOT_ARRAY_SIZE])
                types = [struct.unpack_from("<I", source_row, src + i * SLOT_ARRAY_STRIDE)[0]
                         for i in range(SLOT_ARRAY_COUNT)]
                used = len(types) - types[::-1].count(0)
                unproven = sorted({code for code in types if code and code not in SLOT_ARRAY_PROVEN_TYPES})
                record["source_raw_hex"] = source_row[src:src + SLOT_ARRAY_SIZE].hex()
                record["slot_type_codes"] = types
                record["slot_used_entries"] = used
                record["unproven_type_codes"] = unproven
                record["proven_type_vocabulary"] = sorted(SLOT_ARRAY_PROVEN_TYPES)
                record["slot_posture_max"] = max(slot_posture_values) if slot_posture_values else 0
            else:
                raise ValueError(f"unknown conversion {entry['conversion']}")
            if gate_note:
                record["gate"] = gate_note
            if gate_detail:
                record["gate_detail"] = gate_detail
            provenance.append(record)
            _enforce_entry_admission(entry)

        elif entry["classification"] == "host_structural":
            record = {
                "host_offset": entry["host_offset_hex"],
                "size": entry["size"],
                "family": entry["family"],
                "classification": "host_structural",
                "name": entry["name"],
                "conversion": entry["conversion"],
                "evidence": entry.get("evidence_key"),
            }
            if entry["conversion"] == "asset_token":
                # The effective row already carries the token FUN_0073CF70
                # installs: four source rows have an empty +0x255A window in the
                # raw table and receive it from the row they are initialized
                # from, and that initialization is exactly what makes their
                # effective row carry a token.  The value is read as-is; this
                # reader never re-derives an inheritance.
                token = source_row[MODEL_TOKEN_SOURCE:MODEL_TOKEN_SOURCE + MODEL_TOKEN_SIZE].split(b"\x00")[0]
                record["source_token"] = token.decode("ascii", "replace")
                record["source_offset"] = entry["source_offset_hex"]
                record["asset_materialized_models"] = (asset or {}).get("materialized", 0)
                alias, gate_note, gate_detail = resolve_model_target_token(
                    model_identity, source_id, record["source_token"])
                if alias is None:
                    # No published identity resolves this row's token: the host
                    # field stays zero and the row is refused.  A source token, a
                    # native model name, a same-stem file or a locally built
                    # prefix is never substituted for a published target.
                    block(entry, "model_asset_token_unresolved", gate_note, gate_detail)
                    continue
                record["effective_token"] = gate_detail.get("source_token")
                record["identity_origins"] = gate_detail.get("identity_origins")
                record["target_alias_owners"] = alias.get("owners")
                record["model_row_selection_owners"] = gate_detail.get(
                    "model_row_selection_owners")
                try:
                    name = alias["target_token"].encode("ascii")
                except UnicodeEncodeError:
                    block(entry, "model_asset_token_unresolved", "target_alias_not_ascii",
                          {"target_model_filename": alias.get("target_filename")})
                    continue
                if not name or len(name) > MODEL_TOKEN_SIZE - 1:
                    # The native writer window is 48 bytes with its NUL terminator.
                    # Truncating would silently name a different resource, so the
                    # row is refused instead of writing a shortened token.
                    block(entry, "model_asset_token_unresolved",
                          "target_alias_exceeds_native_window",
                          {"target_model_filename": alias.get("target_filename"),
                           "target_token_bytes": len(name),
                           "native_window_bytes": MODEL_TOKEN_SIZE})
                    continue
                row[MODEL_TOKEN_HOST:MODEL_TOKEN_HOST + len(name)] = name
                row[MODEL_TOKEN_HOST + len(name)] = 0
                # The native reader takes the token up to (not including) its NUL
                # in the source window and the host writer emits exactly the target
                # bytes plus one NUL, so the consumed source range is the source
                # token plus its terminator. Whatever sits past that NUL in the
                # 48-byte window is not part of this identity and is not mapped.
                record["source_mapped_spans"] = [[
                    MODEL_TOKEN_SOURCE, len(record["source_token"]) + 1]]
                record["value"] = alias["target_token"]
                record["target_model_filename"] = alias.get("target_filename")
                record["target_model_path"] = alias.get("target_path")
            elif entry["conversion"] == "persistent_token":
                record["value"] = persistent_token
                if persistent_token == 0:
                    block(entry, "persistent_token_unassigned", "no_token_base_or_record")
            elif entry["conversion"] == "proxy_index":
                record["value"] = template_index
                record["host_template_grade"] = grade
                record["note"] = "proxy index for native table consumers, not a source definition"
            provenance.append(record)
            _enforce_entry_admission(entry)

        elif entry["classification"] == "battle_instance_state":
            # Written by the startup-pass emulation below, not by a source field:
            # active slots carry their initial 0 state until that pass runs.
            if _is_entry_applicable(entry) and not _entry_requires_block(entry["classification"], entry.get("tier")):
                provenance.append({
                    "host_offset": entry["host_offset_hex"],
                    "size": entry["size"],
                    "family": entry["family"],
                    "classification": "battle_instance_state",
                    "name": entry["name"],
                    "conversion": entry["conversion"],
                    "evidence": entry.get("evidence_key"),
                    "tier": entry["tier"],
                    "value": 0,
                    "note": entry["note"],
                })
            _enforce_entry_admission(entry)

        elif entry["classification"] == "proven_unconsumed":
            if not entry.get("evidence_key"):
                block(entry, "proven_unconsumed_without_evidence",
                      "proven_unconsumed entry lacks consumer exclusion evidence")
                continue
            if _enforce_entry_admission(entry):
                proven_unconsumed_entries.append({
                    "host_offset": entry["host_offset_hex"],
                    "size": entry["size"],
                    "family": entry["family"],
                    "name": entry["name"],
                    "evidence_key": entry.get("evidence_key"),
                })

        elif entry["classification"] in ("unknown", "unresolved"):
            # Unknown bytes are copied only through a declared host/source
            # container.  Neither a row-level delta nor an explicit relative
            # coordinate is trusted: the helper proves the whole host span and
            # the whole mapped source span fit the same container.
            paired = _paired_opaque_container(
                entry["family"], entry["host_offset"], entry["size"])
            source_container = None
            if paired is not None:
                opaque_source, source_base, source_end_limit, container_family = paired
                source_container = {
                    "family": container_family,
                    "source_base": f"+0x{source_base:04X}",
                    "source_end": f"+0x{source_end_limit:04X}",
                    "source_bytes": source_end_limit - source_base,
                }
                entry["source_offset"] = opaque_source
                entry["source_offset_hex"] = f"+0x{opaque_source:04X}"
                entry["source_span"] = [
                    opaque_source, opaque_source + entry["size"]]
                entry["conversion"] = "opaque_bytes"
            else:
                opaque_source = None
                if entry.get("source_offset") is not None:
                    block(
                        entry,
                        "opaque_source_without_declared_pair",
                        "unknown field carries a source coordinate but its family/host span "
                        "does not fit a declared paired container",
                    )
                    continue
            copy_ok = opaque_source is not None
            if copy_ok:
                source_end = opaque_source + entry["size"]
                if (source_base <= opaque_source and source_end <= source_end_limit
                        and source_end <= len(source_row)
                        and entry["host_offset"] >= 0
                        and entry["host_offset"] + entry["size"] <= len(row)):
                    pass
                else:
                    block(
                        entry,
                        "opaque_source_outside_paired_container",
                        f"paired-container bytes fall outside the declared source or host "
                        f"container/row (source +0x{opaque_source:04X}..+0x{source_end:04X}, "
                        f"container +0x{source_base:04X}..+0x{source_end_limit:04X}, "
                        f"host {entry['host_offset_hex']} size {entry['size']})",
                    )
                    continue
            admitted = _enforce_entry_admission(entry)
            applicable = _is_entry_applicable(entry)
            # A declared paired source span is physical data, not a semantic
            # claim: copy it even when the field is inactive.  Applicability
            # only decides whether the warning/audit calls it a live field.
            preserve = copy_ok and (admitted or entry.get("admission") == "warning")
            if preserve or (applicable and admitted):
                host_start = entry["host_offset"]
                host_end = host_start + entry["size"]
                source_raw = None
                if preserve:
                    source_raw = source_row[opaque_source:opaque_source + entry["size"]]
                    write(entry, source_raw)
                # Record the final row bytes.  For a preserved copy this is the
                # copied source slice; for a host-only field it is the retained
                # (zeroed) host cell.
                host_raw = bytes(row[host_start:host_end])
                status = ("paired_source_copy" if preserve
                          else "host_only_no_single_source")
                conversion = ("opaque_bytes" if preserve
                              else (entry.get("conversion") or "unknown"))
                source_file_value = str(source_file) if source_file is not None else None
                provenance.append({
                    "host_offset": entry["host_offset_hex"],
                    "size": entry["size"],
                    "family": entry["family"],
                    "classification": entry["classification"],
                    "name": entry["name"],
                    "conversion": conversion,
                    "evidence": ("opaque_paired_container" if preserve
                                 else "host_only_gap"),
                    "tier": entry.get("tier"),
                    "admission": "warning" if applicable else "inactive_preserved",
                    "semantic_applicable": applicable,
                    "blocks": False,
                    "warning_reason": entry.get("block_reason") or "unverified_unknown_field",
                    "applicable_scope": entry.get("applicable"),
                    "source_file": source_file_value if preserve else None,
                    "source_container": source_container if preserve else None,
                    "source_offset": entry.get("source_offset_hex") if preserve else None,
                    "source_span": entry.get("source_span") if preserve else None,
                    "source_mapped_spans": (
                        [[opaque_source, opaque_source + entry["size"]]]
                        if preserve else []),
                    "source_raw_hex": source_raw.hex() if source_raw is not None else None,
                    "host_raw_hex": host_raw.hex(),
                    "opaque_copy_status": status,
                    "note": entry["note"],
                })
                if preserve:
                    opaque_source_entries.append({
                        "host_offset": entry["host_offset_hex"],
                        "host_raw_hex": host_raw.hex(),
                        "size": entry["size"],
                        "family": entry["family"],
                        "name": entry["name"],
                        "container": entry["family"],
                        "classification": entry["classification"],
                        "conversion": conversion,
                        "status": status,
                        "semantic_applicable": applicable,
                        "source_file": source_file_value,
                        "source_container": source_container,
                        "source_offset": entry.get("source_offset_hex"),
                        "source_raw_hex": source_raw.hex() if source_raw is not None else None,
                        "note": ("opaque paired-container bytes copied from the source row; "
                                 "semantics remain unproven and are audited as a warning"
                                 if applicable else
                                 "opaque paired-container bytes preserved for an inactive field; "
                                 "semantic warning applicability is recorded separately"),
                    })

        else:
            raise ValueError(f"unsupported classification {entry['classification']!r} at {entry.get('host_offset_hex')}")

    # AS-3: every non-zero cross-station reference must name a descriptor id that
    # this row's own 20 stations carry.  The native lookup fails silently
    # (FUN_00760810 leaves its index at 0 when nothing matches; FUN_0075F3A0 /
    # FUN_00784150 return 0), so a stale reference cannot be observed at runtime.
    station_ids = {
        struct.unpack_from("<I", row, STATION_BASE_HOST + index * STATION_STRIDE)[0]
        for index in range(STATION_COUNT)
    }
    station_ids.discard(0)
    station_references: list[dict[str, Any]] = []
    for entry in fields:
        if entry.get("conversion") != "descriptor_id_ref":
            continue
        host_offset = entry["host_offset"]
        host_id = struct.unpack_from("<I", row, host_offset)[0]
        reference_source_id = struct.unpack_from("<I", source_row, entry["source_offset"])[0]
        if reference_source_id == 0:
            kind = "zero_sentinel"
        elif host_id == 0:
            kind = "unmapped"
        else:
            kind = "remapped"
        resolved = kind != "unmapped" and (host_id == 0 or host_id in station_ids)
        station_references.append({
            "host_offset": entry["host_offset_hex"],
            "name": entry["name"],
            "source_id": reference_source_id,
            "host_id": host_id,
            "kind": kind,
            "resolved_in_row": resolved,
        })
        if kind == "remapped" and not resolved:
            block(_entry(host_offset, 4, "station", "source_converted", entry["name"],
                         evidence_key="station", tier="VERIFIED"),
                  "station_ref_unresolved_in_row",
                  "reference id has no matching station[j].descriptor_id in this row",
                  extra={"host_offset": entry["host_offset_hex"], "source_id": reference_source_id,
                         "host_id": host_id, "stations": sorted(station_ids)})

    # FieldsF: the slot array's station binding is a second reference field the
    # block transfer leaves in the source domain.  FUN_0075F710 @0x75F736 reads
    # slot+0x12 and slot+0x16 and compares them against this row's own station
    # array (+0x00 descriptor id, +0x04 subkey); a zero reference returns 1 at
    # 0x75F749 without searching, so only a non-zero reference reaches the
    # comparison.  Writing the value the converted row already carries for the
    # matching station keeps one source of truth and needs no second mapping.
    #
    # Runtime stage: PrepareVehicleUnionRows copies the pack row and overwrites
    # row+0x000 with the assigned union row number, so at run time the consumer's
    # 'IMUL [row+0x000],0x24F8' base resolves to this private row's own station
    # array.  The authored +0x000 (the template proxy) only matters before that
    # install step; it does not select a look-up row afterwards.
    #
    # A station whose descriptor id is a pack-private 0x41000000|ordinal value is
    # written here too - the same rule, no special case - and its offset is
    # declared so the runtime binder can lower the value.
    station_routes: dict[int, str] = {}
    for record in provenance:
        if record.get("name", "").startswith("station[") and record["name"].endswith(
                ".descriptor_id"):
            station_routes[record["host_offset"]] = str(
                record.get("gate") or record.get("route") or "")
    slot_station_references: list[dict[str, Any]] = []
    slot_station_site_offsets: list[int] = []
    for slot in range(SLOT_ARRAY_COUNT):
        host_slot = SLOT_ARRAY_HOST + slot * SLOT_ARRAY_STRIDE
        if struct.unpack_from("<I", row, host_slot)[0] == 0:
            break
        source_slot = SLOT_ARRAY_SOURCE + slot * SLOT_ARRAY_STRIDE
        reference = struct.unpack_from("<I", source_row, source_slot + SLOT_STATION_REF)[0]
        if reference == 0:
            continue
        subkey = source_row[source_slot + SLOT_STATION_SUB]
        matched = None
        for index in range(STATION_COUNT):
            station = STATION_BASE_SOURCE + index * STATION_STRIDE
            if (struct.unpack_from("<I", source_row, station)[0] == reference
                    and source_row[station + 4] == subkey):
                matched = index
                break
        detail = {
            "slot": slot,
            "host_offset": f"+0x{host_slot + SLOT_STATION_REF:04X}",
            "source_station_id": reference,
            "source_station_subkey": subkey,
            "station_index": matched,
        }
        if matched is None:
            # The source row itself carries no station with this id+subkey, so the
            # native lookup would also miss and settle on index 0.  This is the
            # source's own state, not a conversion loss: keep the reference byte
            # for byte and record it without refusing the row.
            detail["route"] = "source_reference_absent_in_source_stations"
        else:
            host_id = struct.unpack_from(
                "<I", row, STATION_BASE_HOST + matched * STATION_STRIDE)[0]
            station_offset = STATION_BASE_HOST + matched * STATION_STRIDE
            station_route = station_routes.get(f"+0x{station_offset:04X}", "")
            detail["station_descriptor_id"] = host_id
            detail["station_route"] = station_route
            if host_id == 0:
                # The source row named a station and the converted row lost that
                # station's identity: a real conversion failure, not a native miss.
                detail["route"] = "matched_source_station_has_empty_host_slot"
                block(_entry(host_slot + SLOT_STATION_REF, 4, "station", "source_converted",
                             f"slot[{slot}].station_reference",
                             evidence_key="slot_array", tier="VERIFIED"),
                      "slot_station_reference_target_empty",
                      "the source slot names station %d (id %d) but the converted row "
                      "carries 0 at that station's descriptor_id" % (matched, reference),
                      extra={"slot": slot, "station_index": matched,
                             "source_station_id": reference})
            else:
                # One write rule, no special case: the slot carries exactly the value
                # the converted station array carries.  A private 0x41000000|ordinal
                # tag is written here and its offset declared, so the runtime binder
                # lowers it exactly as it lowers the station key; a native value needs
                # no rewrite and is therefore not declared.  Writing the source id in
                # the private case would leave a non-band value that the binder
                # silently keeps, and the slot would compare against a stale id.
                struct.pack_into("<I", row, host_slot + SLOT_STATION_REF, host_id)
                private_station = station_route.startswith("station_private")
                band = _is_station_reference_band(host_id)
                detail["station_private_route"] = private_station
                detail["station_value_in_band"] = band
                if private_station != band:
                    # Route identity and value must agree; a mismatch means one of
                    # them was produced by a different rule than this row.  The tag is
                    # left unregistered, so without a refusal the row would ship with a
                    # slot the binder cannot account for.
                    detail["route"] = "station_route_and_band_disagree"
                    block(_entry(host_slot + SLOT_STATION_REF, 4, "station",
                                 "source_converted", f"slot[{slot}].station_reference",
                                 evidence_key="slot_array", tier="VERIFIED"),
                          "slot_station_route_band_disagreement",
                          "station %d has route %r but value 0x%08X, which is %s the "
                          "0x41000000+0x0FFF band" % (
                              matched, station_route, host_id,
                              "inside" if band else "outside"),
                          extra={"slot": slot, "station_index": matched,
                                 "station_route": station_route,
                                 "host_offset": f"+0x{host_slot + SLOT_STATION_REF:04X}"})
                elif band:
                    slot_station_site_offsets.append(host_slot + SLOT_STATION_REF)
                    detail["route"] = "private_tag_needs_slot_reference_binder"
                else:
                    detail["route"] = "row_station_value"
        slot_station_references.append(detail)

    startup = apply_startup_pass(row, gates.host)
    by_offset = {record["host_offset"]: record for record in provenance}
    for change in startup["writes"]:
        existing = by_offset.get(change["host_offset"])
        if change["name"].endswith(".battle_result"):
            # Sub-loop D computes each keyed[index].battle_result in-place inside
            # its registered 4-byte battle_instance_state slot (+0x1F48 + index*0x26).
            if existing is not None and existing.get("name") == change["name"]:
                existing["classification"] = "battle_instance_state"
                existing["conversion"] = "startup_pass_result"
                existing["evidence"] = "battle_state"
                existing["tier"] = change["tier"]
                existing["value"] = change["value"]
                existing["precomputed_by_startup_pass"] = True
                existing["rule"] = change["rule"]
            else:
                provenance.append({
                    "host_offset": change["host_offset"],
                    "size": change["size"],
                    "family": "keyed",
                    "classification": "battle_instance_state",
                    "name": change["name"],
                    "conversion": "startup_pass_result",
                    "evidence": "battle_state",
                    "tier": change["tier"],
                    "value": change["value"],
                    "precomputed_by_startup_pass": True,
                    "rule": change["rule"],
                })
            continue
        if existing is not None and existing["size"] == change["size"]:
            # A keyed slot starts at 0 and the scan's dword is 0 for 770 of the
            # 1,516 active records (0.0 and 0 are the same 32 bits), so an equal
            # pair must still be recorded as the scan's final value.
            prior = existing.get("value")
            if prior != change["value"] or type(prior) is not type(change["value"]):
                existing["value_before_startup_pass"] = prior
            existing["value"] = change["value"]
            existing["precomputed_by_startup_pass"] = True
        elif existing is not None:
            existing["precomputed_by_startup_pass"] = True
            existing["startup_pass_override"] = {
                "offset": change["host_offset"], "size": change["size"],
                "value": change["value"], "rule": change["rule"],
            }
    if startup["appended_slots"]:
        slot_array_record = by_offset.get("+0x128A")
        if slot_array_record is not None:
            slot_array_record["startup_appended_slots"] = startup["appended_slots"]
    for problem in startup["problems"]:
        problem_entry = _entry(problem["host_offset"], problem["size"], problem["family"],
                               "source_converted", problem["name"],
                               evidence_key="battle_state", tier=problem["tier"])
        block(problem_entry, problem["reason"], problem["rule"])

    station_subslot_check = _station_subslot_check(source_row, row)
    for mismatch in station_subslot_check["mismatches"]:
        block(
            _entry(int(mismatch["host_offset"], 16), mismatch["size"], "station",
                   "source_converted", mismatch["name"], evidence_key="station"),
            "station_subslot_sequence_mismatch",
            mismatch["reason"],
            extra={
                "station_index": mismatch["station_index"],
                "sub_index": mismatch["sub_index"],
                "field": mismatch["field"],
                "expected": mismatch["expected"],
                "actual": mismatch["actual"],
            },
        )

    loader_static_candidates = _loader_static_candidates(source_row)

    # Coverage remains diagnostic provenance. Unknown non-zero source bytes do not
    # block export: the source record is shipped alongside the host-layout row.
    coverage = _source_coverage(source_row, provenance,
                                hashlib.sha256(source_row).hexdigest(), fields)

    blocking_list = sorted(blocking.values(), key=lambda b: (-b["count"], b["reason"]))
    admission_warnings = sorted(
        admission_warning_groups.values(), key=lambda w: (-w["count"], w["reason"]))
    status = "runnable" if not blocking_list else "blocked"
    field_tiers = {record.get("tier") for record in provenance}
    row_tier = "INFERRED" if "INFERRED" in field_tiers else "VERIFIED"
    # The host model field (row +0x2482) and the packed archive entry must name one
    # resource.  Both sides read the same export catalog, so the row document
    # records the value it wrote next to the source identity it came from.
    model_field = next((record for record in provenance
                        if record.get("name") == "model_asset_token"), None)
    model_target = None
    if model_field is not None and model_field.get("value"):
        model_target = {
            "source_token": model_field.get("source_token"),
            "effective_token": model_field.get("effective_token"),
            "source_offset": model_field.get("source_offset"),
            "target_token": model_field.get("value"),
            "target_model_filename": model_field.get("target_model_filename"),
            "target_model_path": model_field.get("target_model_path"),
            "target_alias_owners": model_field.get("target_alias_owners"),
            "identity_origins": model_field.get("identity_origins"),
            "host_offset": model_field.get("host_offset"),
            "host_field_bytes": MODEL_TOKEN_SIZE,
            "authority": ("the export's published model-token identity: models[] "
                          "source_model_token/target_model_token rows, the embedded "
                          "vehicle_model_token_bindings index, or the export's "
                          "vehicle_model_token_bindings.json / rebuilt "
                          "vehicle_model_token_identity.json token_index"),
        }
    meta = {
        "source_title": "CMBS",
        "source_vehicle_id": source_id,
        "source_row_stride": f"0x{SOURCE_ROW_SIZE:X}",
        "host_row_stride": f"0x{HOST_ROW_SIZE:X}",
        "host_template_vehicle_id": template_index if template_index >= 0 else None,
        "host_template_evidence": {
            "grade": grade,
            "host_token": template.get("host_token"),
            "host_display_name": template.get("host_display_name"),
            "source_display_name": template.get("source_display_name"),
            "category": template.get("category"),
            "source": "aio/analysis/porting_wave25_vehicle_template_grades.json",
            "role": "proxy index only; template bytes are never used as source values",
            "index_source": template_source,
            "index_classification": "installer_populated",
            "index_verification": index_verification,
            "index_detail": index_detail,
            "structural_template": structural or None,
            "runtime_projection": (
                "native_table_rebase.cpp InstallUnionTable (write_row_index) overwrites an "
                "appended payload row's +0x000 with its union row (prefix_rows+i) when the "
                "merged table is installed, and FUN_00765080's `ADD EAX,0xc63790` operand is in "
                "kVehicleOperandSites (physical_delta 0x180), so the row-index walk follows the "
                "private table. +0x000 is engine-populated at install time; the value written "
                "here is the pre-install registration value, not a converted source field"),
        },
        "persistent_token": persistent_token,
        "row_origin": {
            "buffer": "zeroed_0x24F8",
            "host_template_bytes_used": False,
            "note": ("every byte is written by a declared source-converted field or by a declared "
                     "host_structural value; the host template row supplies the proxy index only, "
                     "so this row is a host-layout candidate, not a host-converted row"),
        },
        "manifest_tier_hint": "host_layout_candidate",
        "verification_tier": "UNVERIFIED_CROSS_TITLE_CANDIDATE",
        "row_tier": row_tier,
        "row_tier_scope": "tiers of the written fields; blocked fields are listed in blocking",
        "startup_pass": STARTUP_PASS_NOTE,
        "startup_pass_output": {
            "writes": startup["writes"],
            "problems": startup["problems"],
            "scan_dependencies": startup["dependencies"],
            "rule_source": "aio/analysis/vehicle_startup_pass_coverage_20261106.md section 2",
            "note": ("plan D: sub-loops A (mobility 0.9 fill) and B (angle normalisation) are "
                     "executed here because FUN_00778500 and CMBS FUN_0077FD90 are "
                     "instruction-isomorphic and share every float operand, so the result is the "
                     "source row's runtime definition; sub-loop C writes its terminal "
                     "slot/type values; sub-loop D is composed from each record's own "
                     "+0x1F34/+0x1F38/+0x1F40 and the captured host tables 0x00B900B4 -> "
                     "0x00B8F814 with the captured selector-9/10 dispatch, and any uncaptured "
                     "input leaves the slot authored and is reported under scan_dependencies. "
                     "The union bound immediate at 0x778A4A stays 0xB4, so the scan never "
                     "reaches a merged row and these values must be final"),
            "evidence": startup["evidence"],
        },
        "station_reference_check": {
            "entries_per_list": STATION_REF_ENTRIES,
            "list_offsets": [f"+0x{STATION_REF_LIST_A:02X}", f"+0x{STATION_REF_LIST_B:02X}"],
            "nonzero_references": sum(1 for r in station_references if r["source_id"]),
            "remapped_references": sum(1 for r in station_references if r["kind"] == "remapped"),
            "unmapped_references": sum(1 for r in station_references if r["kind"] == "unmapped"),
            "resolved_references": sum(1 for r in station_references
                                       if r["kind"] == "remapped" and r["resolved_in_row"]),
            "unresolved": [r for r in station_references
                           if r["kind"] == "remapped" and not r["resolved_in_row"]],
            "references": station_references,
            "rule": ("AS-3: a non-zero reference id must equal some station[j].descriptor_id in "
                     "the converted row; otherwise the row is refused because the native lookup "
                     "falls back to station 0 silently"),
        },
        "slot_station_reference_check": {
            "reference_offset": f"+0x{SLOT_STATION_REF:02X}",
            "subkey_offset": f"+0x{SLOT_STATION_SUB:02X}",
            "nonzero_references": len(slot_station_references),
            "rewritten": sum(1 for r in slot_station_references
                             if r["route"] in ("row_station_value",
                                               "private_tag_needs_slot_reference_binder")),
            "native_values": sum(1 for r in slot_station_references
                                 if r["route"] == "row_station_value"),
            "private_tags": sum(1 for r in slot_station_references
                                if r["route"] == "private_tag_needs_slot_reference_binder"),
            "route_band_disagreements": [r for r in slot_station_references
                                         if r["route"] == "station_route_and_band_disagree"],
            "source_absent": sum(1 for r in slot_station_references
                                 if r["route"] == "source_reference_absent_in_source_stations"),
            "references": slot_station_references,
            "rule": ("FieldsF: slot+0x12/+0x16 is the station binding FUN_0075F710 @0x75F736 "
                     "compares against this row's own station[n].descriptor_id/subkey; a zero "
                     "reference returns 1 at 0x75F749 and never searches. The value written is "
                     "the one the converted station array already carries, so no second mapping "
                     "exists: a native value is compared directly, a pack-private "
                     "0x41000000|ordinal tag is lowered by the runtime slot binder. A reference "
                     "the source row itself does not carry keeps its bytes (the native lookup "
                     "would also settle on index 0). A source station whose converted "
                     "descriptor_id is 0 is a conversion failure and blocks the row. The "
                     "+0x16 subkey is a plain byte comparison, not a reference, so it is never "
                     "declared or rewritten"),
        },
        "station_subslot_check": station_subslot_check,
        "crew_loader_static_candidates": loader_static_candidates,
        "slot_station_site_offsets": [f"+0x{o:04X}"
                                      for o in sorted(slot_station_site_offsets)],
        "station_private_reference_offsets": sorted(
            set(station_private_reference_offsets)),
        "station_private_reference_rule": (
            "host offsets whose value is PRIVATE_STATION_DESCRIPTOR_REFERENCE_BASE+ordinal; "
            "the pack's station_descriptor_rows.json must declare them in "
            "vehicle_reference_sites so the loader rewrites each one to the appended union "
            "row before any descriptor consumer reads it. Observation-slot station bindings "
            "do NOT belong here: the loader's station-site binder rejects any non-zero value "
            "outside the private band, and a converted slot legitimately carries a native id. "
            "Those offsets go to vehicle_slot_station_sites instead; see "
            "slot_station_reference_check"),
        "resource_dependencies": sorted(resource_dependencies),
        "judgment_inputs": {
            group: {k: v for k, v in record.items() if k != "file"}
            for group, record in judgments["groups"].items()
        },
        "name_dependency": {
            "required": NAME_RESOURCE_DEPENDENCY in resource_dependencies,
            "resource": NAME_RESOURCE_DEPENDENCY,
            "prepared_indices": sorted({field["mapped_host_id"] for field in name_dependency_fields
                                        if field["name_route"] == "prepared_host_name_index"}),
            "fields": name_dependency_fields,
        },
        "model_target": model_target,
        "status": status,
        "runnable": status == "runnable",
        "blocking": blocking_list,
        "blocking_reasons": [b["reason"] for b in blocking_list],
        "admission_warnings": admission_warnings,
        "warning_reasons": [w["reason"] for w in admission_warnings],
        "fields": provenance,
        "opaque_source_entries": opaque_source_entries,
        "field_counts": {
            "source_converted": sum(1 for f in provenance if f["classification"] == "source_converted"),
            "host_structural": sum(1 for f in provenance if f["classification"] == "host_structural"),
            "proven_unconsumed": len(proven_unconsumed_entries),
            "unknown_applicable": len(applicable_unknown_entries),
            "unknown_inapplicable": len(inapplicable_unknown_entries),
            "opaque_source_copies": sum(
                1 for e in opaque_source_entries
                if e.get("status") == "paired_source_copy"),
        },
        "unknown_field_audit": {
            "applicable_count": len(applicable_unknown_entries),
            "applicable_bytes": sum(item["size"] for item in applicable_unknown_entries),
            "inapplicable_count": len(inapplicable_unknown_entries),
            "inapplicable_bytes": sum(item["size"] for item in inapplicable_unknown_entries),
            "proven_unconsumed_count": len(proven_unconsumed_entries),
            "opaque_source_copy_count": sum(
                1 for e in opaque_source_entries
                if e.get("status") == "paired_source_copy"),
            "opaque_host_only_count": sum(
                1 for f in provenance
                if f.get("opaque_copy_status") == "host_only_no_single_source"),
            "active_record_bounds": {
                "active_categories": active_category_count,
                "active_seats": active_seat_count,
                "active_stations": sorted(active_station_indices),
                "active_keyed": active_keyed_count,
            },
            "applicable_by_family": {
                fam: sum(1 for item in applicable_unknown_entries if item["family"] == fam)
                for fam in sorted({item["family"] for item in applicable_unknown_entries})
            },
            "paired_source_containers": [
                {
                    "family": family,
                    "host_base": f"+0x{host_base:04X}",
                    "host_end": f"+0x{host_base + span:04X}",
                    "source_base": f"+0x{source_base:04X}",
                    "source_end": f"+0x{source_base + span:04X}",
                    "source_bytes": span,
                }
                for family, host_base, source_base, span in _PAIRED_OPAQUE_CONTAINERS
            ],
        },
        "unresolved_non_blocking_count": sum(unresolved_non_blocking.values()),
        "unresolved_non_blocking_by_family": dict(sorted(unresolved_non_blocking.items())),
        "source_coverage": coverage,
        "index_based_consumers": INDEX_BASED_CONSUMERS,
        "field_registry_ref": "field_registry.json",
        "row_sha256": hashlib.sha256(bytes(row)).hexdigest(),
        "nonzero_byte_count": sum(1 for b in row if b),
    }
    return bytes(row), meta


# ---------------------------------------------------------------------------
# Driver
# ---------------------------------------------------------------------------

def _refs_from_source_document(document: dict, path: Path) -> dict[int, dict[str, Any]]:
    """Project the source-stage document to the private reference map.

    ``aio.station-private-descriptors.v2`` is the source-stage artifact: every
    row carries its physical 28-byte provenance, the ordinal the installer will
    assign and the reference value the vehicle fields must carry.  The reference
    map is exactly that tuple, so the converter reads one authority instead of
    re-deriving ordinals or reading the pack's install document.
    """
    if document.get("schema") != "aio.station-private-descriptors.v2":
        raise ValueError(
            f"{path} declares schema {document.get('schema')!r}; expected "
            f"'aio.station-private-descriptors.v2' (physical 28-byte rows)")
    refs: dict[int, dict[str, Any]] = {}
    ordinals: dict[int, int] = {}
    for row in document.get("rows") or []:
        if not isinstance(row, dict):
            raise ValueError(f"{path}: a station descriptor row is not an object")
        descriptor_id = row.get("source_descriptor_id")
        ordinal = row.get("descriptor_ordinal")
        reference = row.get("descriptor_reference_value_u32")
        if type(descriptor_id) is not int or descriptor_id <= 0:
            raise ValueError(f"{path}: row has no valid source_descriptor_id")
        if type(ordinal) is not int or ordinal < 0:
            raise ValueError(f"{path}: row {descriptor_id} has no valid ordinal")
        if type(reference) is not int or reference != (
                PRIVATE_STATION_DESCRIPTOR_REFERENCE_BASE + ordinal):
            raise ValueError(
                f"{path}: row {descriptor_id} reference 0x{reference:08X} does not "
                f"match base+ordinal")
        if descriptor_id in refs:
            raise ValueError(
                f"{path}: source descriptor {descriptor_id} appears twice")
        if ordinal in ordinals:
            raise ValueError(
                f"{path}: ordinal {ordinal} is reused by descriptors "
                f"{ordinals[ordinal]} and {descriptor_id}")
        ordinals[ordinal] = descriptor_id
        payload_hex = row.get("payload_hex")
        physical_hex = row.get("source_physical_row_hex")
        if not isinstance(payload_hex, str) or len(payload_hex) != 48:
            raise ValueError(
                f"{path}: row {descriptor_id} payload_hex is not the 24-byte "
                f"physical payload")
        if not isinstance(physical_hex, str) or len(physical_hex) != 56:
            raise ValueError(
                f"{path}: row {descriptor_id} source_physical_row_hex is not the "
                f"28-byte physical row")
        try:
            payload = bytes.fromhex(payload_hex)
            physical = bytes.fromhex(physical_hex)
        except ValueError as exc:
            raise ValueError(f"{path}: row {descriptor_id} is not hex: {exc}") from exc
        if int.from_bytes(physical[0:4], "little") != descriptor_id:
            raise ValueError(
                f"{path}: row {descriptor_id} physical provenance id does not match")
        source_class = row.get("source_class_u32")
        if source_class not in STATION_PRIVATE_CLASSES:
            raise ValueError(
                f"{path}: row {descriptor_id} source_class_u32 {source_class!r} is "
                f"not one of {STATION_PRIVATE_CLASSES}")
        if int.from_bytes(physical[4:8], "little") != source_class:
            raise ValueError(
                f"{path}: row {descriptor_id} physical class is not "
                f"{source_class}")
        ref_entry = {
            "descriptor_ordinal": ordinal,
            "descriptor_reference_value_u32": reference,
            "descriptor_reference_hex": "0x%08X" % reference,
            "source_descriptor_id": descriptor_id,
            "source_class_u32": source_class,
            "source_payload_index": row.get("source_payload_index"),
            "payload_hex": payload.hex(),
            "payload_bytes": len(payload),
            "runtime_index_allocation": "runtime_cross_pack_union",
            "runtime_scope": (
                "offline conversion artifact only: the private row is not installed "
                "and the runtime descriptor-table read is not verified"),
            "row_ref": f"station_private_descriptors#/rows/{ordinal}",
        }
        if source_class == STATION_PRIVATE_APS_CLASS:
            if physical[4:] != payload:
                raise ValueError(
                    f"{path}: row {descriptor_id} payload is not physical "
                    f"+0x04..+0x1B")
        elif source_class == STATION_PRIVATE_CLASS14_CLASS:
            # Class 14 is the scalar magnitude class: the payload is copied from
            # the source row unchanged and must prove it, and the producer's
            # class14_scalar evidence block must name the same field, width,
            # value and both consumer read sites.  No primary tag or binding is
            # legal here.
            if physical[4:] != payload:
                raise ValueError(
                    f"{path}: class-14 row {descriptor_id} payload is not physical "
                    f"+0x04..+0x1B (the class-14 payload is carried verbatim)")
            low = STATION_PAYLOAD_DWORD_OFFSET_IN_PAYLOAD
            scalar_dword = int.from_bytes(payload[low:low + 4], "little")
            if scalar_dword & 0xFFFF0000:
                raise ValueError(
                    f"{path}: class-14 row {descriptor_id} payload DWORD "
                    f"0x{scalar_dword:08X} has a nonzero high half; the proven "
                    f"class-14 row domain of both titles is 0x0000xxxx")
            scalar = row.get("class14_scalar")
            if not isinstance(scalar, dict):
                raise ValueError(
                    f"{path}: class-14 row {descriptor_id} carries no "
                    f"class14_scalar evidence block")
            if (scalar.get("payload_offset") != low
                    or scalar.get("payload_width_bytes") != 4):
                raise ValueError(
                    f"{path}: class-14 row {descriptor_id} class14_scalar does not "
                    f"name the 4-byte unaligned payload DWORD at +0x{low:02X}")
            if scalar.get("semantics") != STATION_PRIVATE_C14_SEMANTICS:
                raise ValueError(
                    f"{path}: class-14 row {descriptor_id} class14_scalar semantics "
                    f"{scalar.get('semantics')!r} is not "
                    f"{STATION_PRIVATE_C14_SEMANTICS!r}")
            if scalar.get("transform") != STATION_PRIVATE_C14_TRANSFORM:
                raise ValueError(
                    f"{path}: class-14 row {descriptor_id} class14_scalar transform "
                    f"{scalar.get('transform')!r} is not "
                    f"{STATION_PRIVATE_C14_TRANSFORM!r}")
            if scalar.get("value_u32") != scalar_dword:
                raise ValueError(
                    f"{path}: class-14 row {descriptor_id} class14_scalar value "
                    f"{scalar.get('value_u32')!r} differs from its payload DWORD")
            if (scalar.get("source_consumer_va")
                    != STATION_PRIVATE_C14_SOURCE_CONSUMER_VA
                    or scalar.get("host_consumer_va")
                    != STATION_PRIVATE_C14_HOST_CONSUMER_VA):
                raise ValueError(
                    f"{path}: class-14 row {descriptor_id} class14_scalar does not "
                    f"name the proven consumer read sites "
                    f"{STATION_PRIVATE_C14_SOURCE_CONSUMER_VA} / "
                    f"{STATION_PRIVATE_C14_HOST_CONSUMER_VA}")
            ref_entry["payload_scalar"] = {
                "offset": low,
                "width_bytes": 4,
                "value_u32": scalar_dword,
                "semantics": STATION_PRIVATE_C14_SEMANTICS,
                "transform": STATION_PRIVATE_C14_TRANSFORM,
                "source_consumer_va": STATION_PRIVATE_C14_SOURCE_CONSUMER_VA,
                "host_consumer_va": STATION_PRIVATE_C14_HOST_CONSUMER_VA,
            }
        elif source_class == STATION_PRIVATE_CLASS12_CLASS:
            # Class 12 is a payload-preserving descriptor: its 24 bytes are the
            # source row's bytes verbatim, and the payload is the 0x10-byte table
            # index both titles read.  The producer must carry the table-row
            # equality evidence; the live gate re-reads both rows.
            if physical[4:] != payload:
                raise ValueError(
                    f"{path}: class-12 row {descriptor_id} payload is not physical "
                    f"+0x04..+0x1B (the class-12 payload is carried verbatim)")
            payload_index = row.get("source_payload_index")
            if (isinstance(payload_index, bool) or not isinstance(payload_index, int)
                    or not 0 <= payload_index
                    < station_payload_domain.CLASS12_TABLE_ROWS):
                raise ValueError(
                    f"{path}: class-12 row {descriptor_id} payload index "
                    f"{payload_index!r} is outside the proven 0.."
                    f"{station_payload_domain.CLASS12_TABLE_ROWS - 1} rows")
            dword = int.from_bytes(payload[0x0E:0x12], "little")
            if dword != payload_index or int.from_bytes(payload[0x10:0x12], "little") != 0:
                raise ValueError(
                    f"{path}: class-12 row {descriptor_id} payload DWORD "
                    f"0x{dword:08X} is not the declared index {payload_index} with "
                    f"a zero high half")
            table = row.get("class12_payload_table")
            if not isinstance(table, dict):
                raise ValueError(
                    f"{path}: class-12 row {descriptor_id} carries no "
                    f"class12_payload_table evidence block")
            source_hex = table.get("source_table_row_hex")
            host_hex = table.get("host_table_row_hex")
            if (not isinstance(source_hex, str)
                    or len(source_hex) != station_payload_domain.CLASS12_TABLE_STRIDE * 2
                    or not isinstance(host_hex, str)
                    or len(host_hex) != station_payload_domain.CLASS12_TABLE_STRIDE * 2):
                raise ValueError(
                    f"{path}: class-12 row {descriptor_id} class12_payload_table "
                    f"does not carry two {station_payload_domain.CLASS12_TABLE_STRIDE}-"
                    f"byte rows")
            if source_hex != host_hex:
                raise ValueError(
                    f"{path}: class-12 row {descriptor_id} source and host table "
                    f"rows are not byte-identical")
            if table.get("payload_index") != payload_index:
                raise ValueError(
                    f"{path}: class-12 row {descriptor_id} class12_payload_table "
                    f"payload_index differs from source_payload_index")
            ref_entry["payload_table"] = {
                "payload_index": payload_index,
                "source_table_row_hex": source_hex,
                "host_table_row_hex": host_hex,
                "source_consumer_sites": table.get("source_consumer_sites"),
                "host_consumer_sites": table.get("host_consumer_sites"),
            }
        elif source_class == STATION_PRIVATE_CLASS3_CLASS:
            # Class 3 is the mortar profile: the descriptor payload DWORD names
            # the source profile row and the installed payload carries the
            # pack-local reference tag 0x4D000000|source_profile_id until the
            # profile union binds it to the dense installed row.  All other
            # source payload bytes are copied unchanged, and the profile block
            # proves the converted 0x150-byte host row.
            profile = row.get("mortar_profile")
            if not isinstance(profile, dict):
                raise ValueError(
                    f"{path}: class-3 row {descriptor_id} carries no "
                    f"mortar_profile block")
            profile_id = profile.get("source_profile_id")
            if (isinstance(profile_id, bool) or not isinstance(profile_id, int)
                    or not 0 <= profile_id
                    < station_payload_domain.CLASS3_SOURCE_ROW_COUNT):
                raise ValueError(
                    f"{path}: class-3 row {descriptor_id} mortar_profile "
                    f"source_profile_id {profile_id!r} is outside the proven "
                    f"0..{station_payload_domain.CLASS3_SOURCE_ROW_COUNT - 1} rows")
            if row.get("source_payload_index") != profile_id:
                raise ValueError(
                    f"{path}: class-3 row {descriptor_id} source_payload_index "
                    f"{row.get('source_payload_index')!r} is not the profile id "
                    f"{profile_id}")
            reference = STATION_PRIVATE_C3_PROFILE_REFERENCE_BASE | profile_id
            payload_dword = int.from_bytes(payload[0x0E:0x12], "little")
            if payload_dword != reference:
                raise ValueError(
                    f"{path}: class-3 row {descriptor_id} payload DWORD "
                    f"0x{payload_dword:08X} is not 0x4D000000|{profile_id}")
            expected = bytearray(physical[4:])
            expected[0x0E:0x12] = reference.to_bytes(4, "little")
            if payload != bytes(expected):
                raise ValueError(
                    f"{path}: class-3 row {descriptor_id} payload is not the "
                    f"source 24 bytes with only the +0x0E DWORD replaced")
            source_row_hex = profile.get("source_row_hex")
            host_row_hex = profile.get("host_row_hex")
            if (not isinstance(source_row_hex, str)
                    or len(source_row_hex)
                    != station_payload_domain.CLASS3_SOURCE_ROW_BYTES * 2):
                raise ValueError(
                    f"{path}: class-3 row {descriptor_id} mortar_profile "
                    f"source_row_hex is not the {station_payload_domain.CLASS3_SOURCE_ROW_BYTES}-"
                    f"byte source row")
            if (not isinstance(host_row_hex, str)
                    or len(host_row_hex)
                    != station_payload_domain.CLASS3_HOST_ROW_BYTES * 2):
                raise ValueError(
                    f"{path}: class-3 row {descriptor_id} mortar_profile "
                    f"host_row_hex is not the {station_payload_domain.CLASS3_HOST_ROW_BYTES}-"
                    f"byte host row")
            source_profile_row = bytes.fromhex(source_row_hex)
            converted_host_row = bytes.fromhex(host_row_hex)
            if int.from_bytes(source_profile_row[0:4], "little") != profile_id:
                raise ValueError(
                    f"{path}: class-3 row {descriptor_id} source profile self id "
                    f"does not match {profile_id}")
            union_row = profile.get("prepared_union_row")
            stream_key = profile.get("prepared_stream_key")
            if (isinstance(union_row, bool) or not isinstance(union_row, int)
                    or union_row < station_payload_domain.CLASS3_HOST_ROW_COUNT):
                raise ValueError(
                    f"{path}: class-3 row {descriptor_id} prepared_union_row "
                    f"{union_row!r} is not an appended profile row")
            if (isinstance(stream_key, bool) or not isinstance(stream_key, int)
                    or not station_payload_domain.CLASS3_PRIVATE_STREAM_KEY_START
                    <= stream_key
                    <= station_payload_domain.CLASS3_PRIVATE_STREAM_KEY_LIMIT):
                raise ValueError(
                    f"{path}: class-3 row {descriptor_id} prepared_stream_key "
                    f"{stream_key!r} is outside the private key range")
            if (int.from_bytes(converted_host_row[0:4], "little") != union_row
                    or int.from_bytes(converted_host_row[4:8], "little") != stream_key):
                raise ValueError(
                    f"{path}: class-3 row {descriptor_id} host row +0x00/+0x04 "
                    f"do not carry the declared union row/stream key")
            name = profile.get("name")
            if not isinstance(name, dict):
                raise ValueError(
                    f"{path}: class-3 row {descriptor_id} mortar_profile carries "
                    f"no Name binding")
            host_name_index = name.get("host_name_index")
            if (isinstance(host_name_index, bool)
                    or not isinstance(host_name_index, int)
                    or int.from_bytes(converted_host_row[0x08:0x0C], "little")
                    != host_name_index):
                raise ValueError(
                    f"{path}: class-3 row {descriptor_id} host row +0x08 is not "
                    f"the declared host Name index")
            bindings = profile.get("ammo_bindings")
            if not isinstance(bindings, list) or not bindings:
                raise ValueError(
                    f"{path}: class-3 row {descriptor_id} mortar_profile carries "
                    f"no Ammo bindings")
            for binding in bindings:
                if not isinstance(binding, dict):
                    raise ValueError(
                        f"{path}: class-3 row {descriptor_id} Ammo binding is not "
                        f"an object")
                slot = binding.get("slot")
                source_ammo_id = binding.get("source_ammo_id")
                host_ammo_id = binding.get("host_ammo_id")
                if (isinstance(slot, bool) or not isinstance(slot, int)
                        or not 0 <= slot < station_payload_domain.CLASS3_LIST_MAX):
                    raise ValueError(
                        f"{path}: class-3 row {descriptor_id} Ammo slot {slot!r} "
                        f"is outside the 24-entry list")
                if (isinstance(source_ammo_id, bool)
                        or not isinstance(source_ammo_id, int) or source_ammo_id <= 0):
                    raise ValueError(
                        f"{path}: class-3 row {descriptor_id} Ammo slot {slot} has "
                        f"no source id")
                if (isinstance(host_ammo_id, bool)
                        or not isinstance(host_ammo_id, int) or host_ammo_id <= 0):
                    raise ValueError(
                        f"{path}: class-3 row {descriptor_id} Ammo slot {slot} has "
                        f"no host id")
                offset = (station_payload_domain.CLASS3_LIST_OFFSET
                          + slot * station_payload_domain.CLASS3_LIST_STRIDE)
                if int.from_bytes(converted_host_row[offset:offset + 4],
                                  "little") != host_ammo_id:
                    raise ValueError(
                        f"{path}: class-3 row {descriptor_id} host row list slot "
                        f"{slot} is not the declared Ammo id {host_ammo_id}")
            ref_entry["mortar_profile"] = {
                "source_profile_id": profile_id,
                "source_row_hex": source_row_hex,
                "host_row_hex": host_row_hex,
                "prepared_union_row": union_row,
                "prepared_stream_key": stream_key,
                "name": name,
                "ammo_bindings": bindings,
                "consumer_fields": profile.get("consumer_fields"),
                "consumer_sites": profile.get("consumer_sites"),
                "profile_reference_value_u32": reference,
                "profile_reference_hex": "0x%08X" % reference,
            }
        elif source_class == STATION_PRIVATE_CLASS2_CLASS:
            # Class 2 is a launcher: the source payload's +0x0E DWORD is a source
            # smallarm id, and the installed payload replaces exactly that DWORD
            # with the same-run union's dense index.  The binding must name the
            # source id the untouched bytes carry and a produced union row of
            # the declared entry count; nothing else in the 24 bytes may differ.
            source_payload_hex = row.get("source_payload_hex")
            if not isinstance(source_payload_hex, str) or len(source_payload_hex) != 48:
                raise ValueError(
                    f"{path}: class-2 row {descriptor_id} carries no 24-byte "
                    f"source_payload_hex; the verbatim source payload is required")
            source_payload = bytes.fromhex(source_payload_hex)
            if physical[4:] != source_payload:
                raise ValueError(
                    f"{path}: class-2 row {descriptor_id} source_payload_hex is not "
                    f"physical +0x04..+0x1B")
            binding = row.get("class2_smallarm_binding")
            if not isinstance(binding, dict):
                raise ValueError(
                    f"{path}: class-2 row {descriptor_id} carries no "
                    f"class2_smallarm_binding")
            low = STATION_PRIVATE_C2_DWORD_OFFSET
            source_dword = int.from_bytes(source_payload[low:low + 4], "little")
            target_row = binding.get("target_smallarm_union_row")
            entry_count = binding.get("union_entry_count")
            if source_dword != binding.get("source_smallarm_id"):
                raise ValueError(
                    f"{path}: class-2 row {descriptor_id} source payload +0x0E "
                    f"DWORD {source_dword} is not its binding's source smallarm id")
            for label, value in (("target_smallarm_union_row", target_row),
                                 ("union_entry_count", entry_count)):
                if isinstance(value, bool) or not isinstance(value, int):
                    raise ValueError(
                        f"{path}: class-2 row {descriptor_id} binding {label} is "
                        f"not an integer")
            if entry_count <= STATION_PRIVATE_C2_NATIVE_UNION_ROWS:
                raise ValueError(
                    f"{path}: class-2 row {descriptor_id} union_entry_count "
                    f"{entry_count} has no produced row")
            if not (STATION_PRIVATE_C2_NATIVE_UNION_ROWS <= target_row < entry_count):
                raise ValueError(
                    f"{path}: class-2 row {descriptor_id} target union row "
                    f"{target_row} is outside the produced rows "
                    f"{STATION_PRIVATE_C2_NATIVE_UNION_ROWS}..{entry_count - 1}")
            if binding.get("target_union_row_runtime_ready") is not True:
                raise ValueError(
                    f"{path}: class-2 row {descriptor_id} does not declare its "
                    f"target union row runtime_ready; an unresolved row builds a "
                    f"wrong or empty weapon and is never bound")
            expected = bytearray(source_payload)
            expected[low:low + 4] = target_row.to_bytes(4, "little")
            if payload != bytes(expected):
                raise ValueError(
                    f"{path}: class-2 row {descriptor_id} payload is not the source "
                    f"24 bytes with only the +0x0E DWORD replaced")
            ref_entry["source_payload_hex"] = source_payload.hex()
            ref_entry["class2_smallarm_binding"] = {
                "source_smallarm_id": source_dword,
                "target_smallarm_union_row": target_row,
                "union_entry_count": entry_count,
                "target_union_row_runtime_ready": binding.get(
                    "target_union_row_runtime_ready"),
                "target_model_stem": binding.get("target_model_stem"),
            }
        elif source_class == STATION_PRIVATE_CLASS5_CLASS:
            # Class 5 is the vehicle smoke/loadout pool reference: the source
            # payload's +0x0E DWORD is a source pool index, and the prepared
            # payload replaces exactly that DWORD with 0x4E000000|pool index.
            # The pool row the tag names must be the same-run conversion of
            # that source pool row, and its +0x28 must already be the host
            # sound id resolved by definition name (or the legal zero
            # sentinel).  The station pack builder repeats these checks; this
            # map is the vehicle-field authority, so it never projects a
            # class-5 row it cannot prove.
            source_payload_hex = row.get("source_payload_hex")
            if not isinstance(source_payload_hex, str) or len(source_payload_hex) != 48:
                raise ValueError(
                    f"{path}: class-5 row {descriptor_id} carries no 24-byte "
                    f"source_payload_hex; the verbatim source payload is required")
            source_payload = bytes.fromhex(source_payload_hex)
            if physical[4:] != source_payload:
                raise ValueError(
                    f"{path}: class-5 row {descriptor_id} source_payload_hex is not "
                    f"physical +0x04..+0x1B")
            pool = row.get("class5_pool_row")
            if not isinstance(pool, dict):
                raise ValueError(
                    f"{path}: class-5 row {descriptor_id} carries no "
                    f"class5_pool_row binding")
            low = STATION_PAYLOAD_DWORD_OFFSET_IN_PAYLOAD
            source_pool_index = int.from_bytes(source_payload[low:low + 4], "little")
            if source_pool_index & 0xFFFF0000:
                raise ValueError(
                    f"{path}: class-5 row {descriptor_id} source payload +0x0E "
                    f"DWORD 0x{source_pool_index:08X} has a nonzero high half")
            if pool.get("source_pool_index") != source_pool_index:
                raise ValueError(
                    f"{path}: class-5 row {descriptor_id} binding pool index "
                    f"{pool.get('source_pool_index')!r} is not the source payload "
                    f"index {source_pool_index}")
            expected_tag = station_payload_domain.CLASS5_POOL_REFERENCE_BASE | source_pool_index
            if pool.get("pool_reference_value_u32") != expected_tag:
                raise ValueError(
                    f"{path}: class-5 row {descriptor_id} binding pool reference "
                    f"0x{int(pool.get('pool_reference_value_u32') or 0):08X} is not "
                    f"0x{expected_tag:08X}")
            if int.from_bytes(payload[low:low + 4], "little") != expected_tag:
                raise ValueError(
                    f"{path}: class-5 row {descriptor_id} payload +0x0E DWORD is "
                    f"not the pool reference tag 0x{expected_tag:08X}")
            if payload[:low] != source_payload[:low] or (
                    payload[low + 4:] != source_payload[low + 4:]):
                raise ValueError(
                    f"{path}: class-5 row {descriptor_id} payload changed bytes "
                    f"other than the +0x0E DWORD")
            sound = pool.get("sound_identity")
            if not isinstance(sound, dict):
                raise ValueError(
                    f"{path}: class-5 row {descriptor_id} pool binding carries no "
                    f"sound identity; a raw source +0x28 is never installed")
            try:
                pool_row = bytes.fromhex(pool.get("row_hex") or "")
            except (TypeError, ValueError) as exc:
                raise ValueError(
                    f"{path}: class-5 row {descriptor_id} pool row is not hex") from exc
            if len(pool_row) != 0x2C:
                raise ValueError(
                    f"{path}: class-5 row {descriptor_id} pool row is not 0x2C bytes")
            sound_status = sound.get("status")
            if sound_status == station_payload_domain.CLASS5_SOUND_STATUS_RESOLVED:
                host_sound_id = sound.get("host_sound_id")
                if (isinstance(host_sound_id, bool)
                        or not isinstance(host_sound_id, int)
                        or host_sound_id <= 0
                        or int.from_bytes(pool_row[0x28:0x2C], "little") != host_sound_id):
                    raise ValueError(
                        f"{path}: class-5 row {descriptor_id} resolved sound "
                        f"identity is not the pool row's +0x28 host id")
                if not sound.get("sound_name"):
                    raise ValueError(
                        f"{path}: class-5 row {descriptor_id} resolved sound "
                        f"identity carries no definition name")
            elif sound_status == station_payload_domain.CLASS5_SOUND_STATUS_SILENT:
                if (sound.get("source_sound_id") != 0
                        or sound.get("host_sound_id") != 0
                        or int.from_bytes(pool_row[0x28:0x2C], "little") != 0):
                    raise ValueError(
                        f"{path}: class-5 row {descriptor_id} silent sound "
                        f"identity is not the zero sentinel")
            elif (sound_status
                  == station_payload_domain.CLASS5_SOUND_STATUS_PRIVATE):
                # A row shipped with this run's private definition id.  The id
                # must be the source index plus the private base and sit inside
                # the private range; the row's +0x28 must be exactly that id and
                # no host definition is claimed for it.
                source_sound_id = sound.get("source_sound_id")
                private_id = sound.get("private_definition_id")
                if (isinstance(source_sound_id, bool)
                        or not isinstance(source_sound_id, int)
                        or source_sound_id <= 0):
                    raise ValueError(
                        f"{path}: class-5 row {descriptor_id} private sound "
                        f"identity carries no positive source sound id")
                if (isinstance(private_id, bool)
                        or not isinstance(private_id, int)
                        or private_id != (station_payload_domain
                                          .CLASS5_SOUND_PRIVATE_ID_BASE
                                          + source_sound_id)
                        or not (station_payload_domain
                                .CLASS5_SOUND_PRIVATE_ID_BASE
                                + station_payload_domain
                                .CLASS5_SOUND_PRIVATE_SOURCE_ID_MIN
                                <= private_id
                                <= station_payload_domain
                                .CLASS5_SOUND_PRIVATE_ID_BASE
                                + station_payload_domain
                                .CLASS5_SOUND_PRIVATE_SOURCE_ID_MAX)):
                    raise ValueError(
                        f"{path}: class-5 row {descriptor_id} private definition "
                        f"id is not 0x800 + source sound id inside the private "
                        f"range")
                if int.from_bytes(pool_row[0x28:0x2C], "little") != private_id:
                    raise ValueError(
                        f"{path}: class-5 row {descriptor_id} private sound "
                        f"identity is not the pool row's +0x28 private id")
                if sound.get("host_sound_id") is not None:
                    raise ValueError(
                        f"{path}: class-5 row {descriptor_id} private sound "
                        f"identity must not claim a host definition id")
                if not sound.get("sound_name"):
                    raise ValueError(
                        f"{path}: class-5 row {descriptor_id} private sound "
                        f"identity carries no source definition name")
                if not sound.get("private_definition_name"):
                    raise ValueError(
                        f"{path}: class-5 row {descriptor_id} private sound "
                        f"identity carries no private definition name")
            else:
                raise ValueError(
                    f"{path}: class-5 row {descriptor_id} sound identity status "
                    f"{sound_status!r} is not installable")
            grenade_id = pool.get("source_grenade_id")
            if (isinstance(grenade_id, bool) or not isinstance(grenade_id, int)
                    or grenade_id <= 0
                    or int.from_bytes(pool_row[0:4], "little")
                    != (pool.get("grenade_reference_tag") or 0)):
                raise ValueError(
                    f"{path}: class-5 row {descriptor_id} pool row +0x00 is not "
                    f"the declared Grenade reference tag")
            ref_entry["source_payload_hex"] = source_payload.hex()
            ref_entry["class5_pool_row"] = {
                "source_pool_index": source_pool_index,
                "source_grenade_id": grenade_id,
                "grenade_reference_tag": pool.get("grenade_reference_tag"),
                "union_pool_row": pool.get("union_pool_row"),
                "pool_reference_value_u32": expected_tag,
                "pool_reference_hex": "0x%08X" % expected_tag,
                "row_hex": pool.get("row_hex"),
                "source_row_hex": pool.get("source_row_hex"),
                "unresolved_fields": pool.get("unresolved_fields"),
                "sound_identity": dict(sound),
            }
        else:
            tag = row.get("primary_reference_tag")
            binding = row.get("primary_binding")
            if (isinstance(tag, bool) or not isinstance(tag, int)
                    or not 0 < tag <= PRIMARY_REFERENCE_TAG_MAX):
                raise ValueError(
                    f"{path}: class-1 row {descriptor_id} carries no 16-bit "
                    f"primary_reference_tag")
            if not isinstance(binding, dict):
                raise ValueError(
                    f"{path}: class-1 row {descriptor_id} carries no primary_binding")
            target = binding.get("target_primary_ordinal")
            if (isinstance(target, bool) or not isinstance(target, int)
                    or target < PRIMARY_REFERENCE_ANCHOR_ORDINAL):
                raise ValueError(
                    f"{path}: class-1 row {descriptor_id} primary_binding has no "
                    f"appended target ordinal")
            if tag != (PRIMARY_REFERENCE_TAG_BASE + target
                       - PRIMARY_REFERENCE_ANCHOR_ORDINAL):
                raise ValueError(
                    f"{path}: class-1 row {descriptor_id} tag 0x{tag:04X} is not "
                    f"0x8000 + ordinal - {PRIMARY_REFERENCE_ANCHOR_ORDINAL}")
            low = STATION_PAYLOAD_DWORD_OFFSET_IN_PAYLOAD
            if payload[low:low + 2] != tag.to_bytes(2, "little"):
                raise ValueError(
                    f"{path}: class-1 row {descriptor_id} payload low 16 bits are "
                    f"not the reference tag")
            if int.from_bytes(payload[low + 2:low + 4], "little") != 0:
                raise ValueError(
                    f"{path}: class-1 row {descriptor_id} payload DWORD high half "
                    f"is not zero")
            if (physical[4:4 + low] != payload[:low]
                    or physical[4 + low + 2:] != payload[low + 2:]):
                raise ValueError(
                    f"{path}: class-1 row {descriptor_id} payload is not the source "
                    f"row's bytes with only the low 16 bits replaced")
            ref_entry["primary_reference_tag"] = tag
            ref_entry["primary_binding"] = {
                "source_primary_index": binding.get("source_primary_index"),
                "source_persistent_key": binding.get("source_persistent_key"),
                "target_primary_ordinal": target,
                "target_persistent_key": binding.get("target_persistent_key"),
                "target_reference_value_u32": tag,
                "requires_selector_resolver": True,
            }
        refs[descriptor_id] = ref_entry
    return refs


def load_class3_union_identities(
        mortar_profiles_path: Path) -> list[tuple[str, int]]:
    """The class-3 profiles the same run's mortar union registered.

    ``station_mortar_profiles.json`` is the producer's own record of which
    profiles it converted and at which union row.  Reading its identities here
    makes the vehicle converter sort over exactly the set the producer did, so a
    descriptor-referenced profile and a D38-only profile cannot be assigned two
    different rows by two consumers.
    """
    try:
        document = json.loads(
            Path(mortar_profiles_path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read {mortar_profiles_path}: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError(f"{mortar_profiles_path} is not a JSON object")
    if document.get("schema") != "aio.cmx2.station-mortar-profiles.v1":
        raise ValueError(
            f"{mortar_profiles_path}: expected aio.cmx2.station-mortar-profiles.v1")
    identities: list[tuple[str, int]] = []
    for profile in document.get("profiles") or []:
        if not isinstance(profile, dict):
            raise ValueError(f"{mortar_profiles_path}: profile row is not an object")
        profile_id = profile.get("source_profile_id")
        if isinstance(profile_id, bool) or not isinstance(profile_id, int):
            raise ValueError(
                f"{mortar_profiles_path}: profile row carries no integer "
                "source_profile_id")
        identities.append((str(document.get("source_title") or "CMBS"),
                           int(profile_id)))
    if not identities:
        raise ValueError(f"{mortar_profiles_path}: carries no converted profile")
    return sorted(set(identities))


def load_station_private_refs(
    source_export_dir: Path | None,
    station_source_document_path: Path | None = None,
) -> tuple[dict[int, dict[str, Any]], dict[str, Any]]:
    """Read the station private descriptor references.

    Two inputs, in this order:

    * ``station_source_document_path``: the source-stage document written by
      ``materialize_primary_and_ammo_pack --station-source-records-out``
      (aio.station-private-descriptors.v2).  When given it is the authority for
      the private references, because it is the only document that can carry the
      class-1 rows prepared from the primary bindings; the export's own
      station section is then not consulted.
    * ``source_export_dir``: the canonical export's
      ``vehicle_station_source.station_private_descriptor_refs`` and v2 source
      document, used only when no explicit station document is given.

    Without either input the map stays empty and every private descriptor keeps
    its blocked field — an effective-document-only run has no private descriptor
    input and must not invent one.
    """
    if station_source_document_path is not None:
        try:
            document = json.loads(
                station_source_document_path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as exc:
            raise ValueError(
                f"cannot read {station_source_document_path}: {exc}") from exc
        if not isinstance(document, dict):
            raise ValueError(
                f"{station_source_document_path} is not a JSON object")
        refs = _refs_from_source_document(document, station_source_document_path)
        return refs, {
            "mode": "source_document",
            "path": str(station_source_document_path),
            "schema": document.get("schema"),
            "refs": len(refs),
            "rows": len(document.get("rows") or []),
            "class_counts": (document.get("summary") or {}).get("class_counts"),
            "export_refs_ignored": source_export_dir is not None,
            "note": ("the explicit source document is the authority; the export's "
                     "own station section is not merged, so a class-1 row cannot "
                     "be shadowed by an older class-11-only projection"),
        }
    if source_export_dir is None:
        return {}, {"mode": "no_source_export", "refs": 0}
    import source_record_input

    station = source_record_input.read_station_private_descriptors(source_export_dir)
    refs = station.get("refs") or {}
    document = station.get("document") or {}
    provenance = {
        "mode": "canonical_export",
        "export_dir": str(source_export_dir),
        "schema": document.get("schema"),
        "refs": len(refs),
        "rows": (document.get("summary") or {}).get("row_count"),
        "source_descriptor_ids": (document.get("summary") or {}).get(
            "source_descriptor_ids"),
        "gaps": (document.get("summary") or {}).get("gaps"),
    }
    return {int(k): dict(v) for k, v in refs.items()}, provenance


def generate(
    out_dir: Path,
    token_base: int | None,
    source_title: str = "CMBS",
    vehicle_ids: list[int] | None = None,
    host_exe: Path = DEFAULT_HOST_EXE,
    source_exe: Path = DEFAULT_SOURCE_EXE,
    source_effective_path: Path = DEFAULT_SOURCE_EFFECTIVE,
    template_path: Path = DEFAULT_TEMPLATE_GRADES,
    crosswalk_path: Path = DEFAULT_DESC_CROSSWALK,
    asset_path: Path = DEFAULT_ASSET_VERIFICATION,
    model_mapping_path: Path | None = DEFAULT_VEHICLE_ASSET_MAPPING,
    ref_map_path: Path = DEFAULT_REF_MAP,
    ammo_crosswalk_path: Path | None = None,
    source_export_dir: Path | None = None,
    structural_template_path: Path | None = DEFAULT_STRUCTURAL_TEMPLATES,
    station_source_document_path: Path | None = None,
    primary_row_bindings_path: Path | None = None,
    class5_pool_path: Path | None = None,
    grenade_references_path: Path | None = None,
    grenade_private_rows_path: Path | None = None,
    mortar_profiles_path: Path | None = None,
    sound_private_identity_path: Path | None = None,
    model_binding_path: Path | None = None,
    model_identity_path: Path | None = None,
    model_manifest_path: Path | None = None,
    identity_registry_path: Path | None = None,
    pack_id: str | None = None,
    smallarm_union_path: Path | None = None,
) -> dict[str, Any]:
    """Convert source vehicle rows into host-layout 0x24F8 rows.

    Two source stages stay separate and each has its own input:

    * raw source bytes come from the canonical unified export
      (``source_export_dir``, read through ``source_record_input``);
    * the effective row bytes come from the native materializer's document
      (``source_effective_path``), because FUN_0073CF70 rewrites bytes the
      conversion reads.

    When both are given the canonical raw rows are verified against the
    effective document's own ``raw_hex``/VA; a disagreement aborts instead of
    letting raw substitute for effective (or the reverse).

    ``model_mapping_path`` is the vehicle asset export's
    ``source_target_mapping.json`` and has no default.  Its published token
    identity -- the ``models[]`` token fields, the embedded
    ``vehicle_model_token_bindings`` index, and the export's sibling
    ``vehicle_model_token_bindings.json`` / rebuilt
    ``vehicle_model_token_identity.json`` (or the explicit ``model_binding_path``
    / ``model_identity_path``) -- is the only authority for row +0x2482.
    ``model_manifest_path`` is the shared resource manifest; when it is given
    the identity is also joined in memory from it and the mapping rows (the same
    join ``materialize_cmbs_vehicle_assets.py --rebuild-token-identity``
    writes), so an export whose rows predate the token fields needs no prepared
    identity file.  Without any published identity every model field is refused
    with ``no_published_model_token_identity``.
    """
    if not host_exe.is_file():
        raise FileNotFoundError(host_exe)
    if not source_exe.is_file():
        raise FileNotFoundError(source_exe)
    if token_base is not None and not (VEHICLE_TOKEN_MIN <= token_base <= VEHICLE_TOKEN_MAX):
        raise ValueError(f"token base {token_base} outside [1,0x{VEHICLE_TOKEN_MAX:X}]")

    out_dir.mkdir(parents=True, exist_ok=True)
    host = Image(host_exe)
    source = Image(source_exe)
    station_private_refs, station_private_provenance = load_station_private_refs(
        source_export_dir, station_source_document_path)
    primary_bindings = load_primary_row_bindings(primary_row_bindings_path)
    class5_pool_document = None
    if class5_pool_path is not None:
        class5_pool_document = json.loads(
            class5_pool_path.read_text(encoding="utf-8-sig"))
        if class5_pool_document.get("schema") != "aio.cmx2.grenade-class5-pool.v1":
            raise ValueError(
                f"{class5_pool_path}: expected aio.cmx2.grenade-class5-pool.v1")
    grenade_references = None
    if grenade_references_path is not None:
        grenade_references = json.loads(
            grenade_references_path.read_text(encoding="utf-8-sig"))
        if grenade_references.get("schema") != "aio.cmx2.grenade-row-references.v1":
            raise ValueError(
                f"{grenade_references_path}: expected aio.cmx2.grenade-row-references.v1")
    grenade_private_rows = None
    if grenade_private_rows_path is not None:
        grenade_private_rows = json.loads(
            grenade_private_rows_path.read_text(encoding="utf-8-sig"))
    class3_union_identities = (
        load_class3_union_identities(mortar_profiles_path)
        if mortar_profiles_path is not None else None)
    gates = Gates(host, source, crosswalk_path, ammo_crosswalk_path,
                  station_private_refs=station_private_refs,
                  class3_union_identities=class3_union_identities,
                  primary_bindings=primary_bindings,
                  class5_pool_document=class5_pool_document,
                  grenade_row_references=grenade_references,
                  grenade_private_rows=grenade_private_rows,
                  sound_private_identity_path=sound_private_identity_path,
                  source_title=source_title, smallarm_union_path=smallarm_union_path)
    rows, effective_raw_rows, effective_provenance = load_source_effective(source_effective_path)
    if source_export_dir is not None:
        source_input = verify_canonical_vehicle_source(
            source_export_dir, rows, effective_provenance)
    else:
        source_input = {
            "mode": "effective_document_only",
            "export_dir": None,
            "effective_path": str(source_effective_path),
            "effective_stage": effective_provenance.get("stage"),
            "records": effective_provenance["row_count"],
            "note": ("no canonical export was given; raw source bytes were not "
                     "re-verified in this run"),
        }
    templates = load_templates(template_path)
    structural_templates = load_structural_templates(structural_template_path)
    for source_id, entry in structural_templates.items():
        target = templates.setdefault(source_id, {"host_template": None, "grade": "NONE"})
        # The wave-25 grade stays the authority on the vehicle match. The
        # structural entry only answers what +0x000 needs, and only for NONE.
        if target.get("host_template") is None:
            target["structural_template"] = entry
    assets = load_asset_tokens(asset_path)
    model_identity = load_model_token_identity(
        model_mapping_path, model_binding_path, model_identity_path, model_manifest_path)
    ref_map = load_reference_map(ref_map_path)

    registry = build_registry()
    for entry in registry:
        consumed = ref_map.get(entry["host_offset"])
        if consumed:
            entry["static_consumers"] = consumed

    ids = sorted(vehicle_ids if vehicle_ids is not None else rows)
    scan_write_rows = 0
    scan_dependency_rows = 0
    if identity_registry_path is not None:
        from pack_wire_identity import WireIdentityLedger, read_native_host_tokens  # noqa: E402
        native_veh_tokens = read_native_host_tokens(host_exe, "vehicle")
        source_veh_tokens: set[int] = set()
        for source_id in ids:
            src_row = rows.get(source_id) or b""
            if len(src_row) >= 8:
                val = struct.unpack_from("<I", src_row, 0x04)[0]
                if 1 <= (val & 0xFFFF) <= 0xFFFF:
                    source_veh_tokens.add(int(val & 0xFFFF))
        ledger = WireIdentityLedger.load(identity_registry_path)
        min_tok = (
            int(token_base)
            if (token_base is not None and 16384 <= int(token_base) <= VEHICLE_TOKEN_MAX)
            else 16384
        )
        alloc_map = ledger.allocate(
            "vehicle",
            pack_id or "aio_cmbs_runtime",
            [str(sid) for sid in ids],
            host_exe=host_exe,
            native_tokens=native_veh_tokens,
            forbidden_tokens=source_veh_tokens,
            min_token=min_tok,
            max_token=VEHICLE_TOKEN_MAX,
            commit=True,
            retire_missing=False,
        )
        ledger.save(identity_registry_path)
        recorded = {}
        allocated = {sid: int(alloc_map[str(sid)]) for sid in ids}
    else:
        recorded = load_recorded_tokens(out_dir)
        occupied = set(recorded.values())
        allocated = {}
        next_token = token_base
        for source_id in ids:
            if source_id in recorded:
                continue
            if next_token is None:
                continue
            while next_token in occupied:
                next_token += 1
            if next_token > VEHICLE_TOKEN_MAX:
                break
            allocated[source_id] = next_token
            occupied.add(next_token)
            next_token += 1

    input_paths = {
        Path(module.__file__).resolve()
        for module in tuple(sys.modules.values())
        if getattr(module, "__file__", None)
        and Path(module.__file__).resolve().parent == Path(__file__).resolve().parent
        and Path(module.__file__).suffix == ".py"
    }
    input_paths.update(path.resolve() for path in (
        host_exe, source_exe, source_effective_path, template_path, crosswalk_path,
        asset_path, model_mapping_path, ref_map_path, ammo_crosswalk_path,
        structural_template_path, station_source_document_path,
        primary_row_bindings_path, class5_pool_path, grenade_references_path,
        grenade_private_rows_path, sound_private_identity_path, model_binding_path,
        model_identity_path, model_manifest_path, KEYED_NATIVE_CAPTURE_PATH,
    ) if path is not None and path.is_file())
    input_paths.update(JUDGMENT_DIR / f"{group}.json" for group in JUDGMENT_GROUPS)
    producer_inputs = {
        str(path): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(input_paths)
    }
    results: list[dict[str, Any]] = []
    # The registry built above (with its static_consumers annotations) is the one
    # table for the whole run; rebuilding it per row would drop those annotations.
    vehicle_fields = registry
    for source_id in ids:
        template = templates.get(source_id, {"host_template": -1, "grade": "NONE"})
        template_index, _template_source = resolve_template_index(template)
        host_row = b""
        if 0 <= template_index < HOST_ROW_COUNT:
            host_row = host.read(HOST_TABLE_BASE_VA + template_index * HOST_ROW_SIZE, HOST_ROW_SIZE)
        token = recorded.get(source_id) or allocated.get(source_id) or 0
        row, meta = build_vehicle_row(
            source_id=source_id,
            source_row=rows[source_id],
            template=template,
            host_template_row=host_row,
            persistent_token=token,
            gates=gates,
            asset=assets.get(source_id),
            model_identity=model_identity,
            fields=vehicle_fields,
            source_file=str(source_effective_path),
        )
        bin_name = f"{source_title}_{source_id}_row.bin"
        json_name = f"{source_title}_{source_id}_row.json"
        raw_row = effective_raw_rows.get(source_id)
        meta["source_record"] = {
            "raw_va": effective_provenance["raw_va_by_id"].get(source_id),
            "raw_sha256": hashlib.sha256(raw_row).hexdigest() if raw_row is not None else None,
            "effective_sha256": hashlib.sha256(rows[source_id]).hexdigest(),
            "raw_equals_effective": (raw_row == rows[source_id]) if raw_row is not None else None,
            "effective_input": str(source_effective_path),
            "raw_input": source_input["mode"],
            "note": ("the converted row reads the effective source bytes; raw_bytes is the "
                     "same source row before FUN_0073CF70 and never replaces it"),
        }
        meta["runtime_row_file"] = bin_name if meta["runnable"] else None
        meta["row_sha256"] = hashlib.sha256(row).hexdigest()
        if meta["startup_pass_output"]["writes"]:
            scan_write_rows += 1
        if meta["startup_pass_output"]["scan_dependencies"]:
            scan_dependency_rows += 1
        if meta["runnable"]:
            (out_dir / bin_name).write_bytes(row)
        else:
            # A cell that is not runnable must not leave an earlier run's bin behind:
            # the file's presence is what a loader checks.
            (out_dir / bin_name).unlink(missing_ok=True)
        (out_dir / json_name).write_text(json.dumps(meta, indent=2, ensure_ascii=False), encoding="utf-8")
        results.append({
            "source_vehicle_id": source_id,
            "status": meta["status"],
            "runnable": meta["runnable"],
            "blocking_reasons": meta["blocking_reasons"],
            "warning_reasons": meta["warning_reasons"],
            "admission_warning_count": sum(
                warning["count"] for warning in meta["admission_warnings"]),
            "unknown_field_audit": meta["unknown_field_audit"],
            "opaque_source_copy_count": meta["unknown_field_audit"]["opaque_source_copy_count"],
            "host_template_vehicle_id": meta["host_template_vehicle_id"],
            "host_template_index_source": meta["host_template_evidence"]["index_source"],
            "row_index_classification": "installer_populated",
            "row_index_verification": meta["host_template_evidence"]["index_verification"],
            "structural_template_status": (
                (meta["host_template_evidence"].get("structural_template") or {}).get("status")),
            "persistent_token": token,
            "runtime_row_file": meta["runtime_row_file"],
            "model_target": meta.get("model_target"),
            "station_private_reference_offsets": meta[
                "station_private_reference_offsets"],
            "slot_station_site_offsets": _slot_site_bytes(meta.get("slot_station_site_offsets")),
        })

    summary = {
        "schema": "cmx2-aio-cmbs-vehicle-row-crosswalk/v1",
        "source_title": source_title,
        "producer_inputs": producer_inputs,
        "host_row_stride": f"0x{HOST_ROW_SIZE:X}",
        "source_row_stride": f"0x{SOURCE_ROW_SIZE:X}",
        "row_shift": f"0x{ROW_SHIFT:X}",
        "domain_spans": HOST_SOURCE_DOMAIN_SPANS,
        "declarative_layouts": {
            "crew_seats": {"count": PROPERTY_COUNT, "stride": f"0x{PROPERTY_STRIDE:X}", "host_base": f"+0x{PROPERTY_BASE_HOST:04X}", "source_base": f"+0x{PROPERTY_BASE_SOURCE:04X}"},
            "stations": {"count": STATION_COUNT, "stride": f"0x{STATION_STRIDE:X}", "host_base": f"+0x{STATION_BASE_HOST:04X}", "source_base": f"+0x{STATION_BASE_SOURCE:04X}"},
            "station_sub": {"count": STATION_SUB_COUNT, "stride": f"0x{STATION_SUB_STRIDE:X}", "station_rel_base": f"+0x{STATION_SUB_BASE:02X}"},
        },
        "cells": len(ids),
        "runnable": sum(1 for r in results if r["status"] == "runnable"),
        "blocked": sum(1 for r in results if r["status"] != "runnable"),
        "token_base": token_base,
        "source_input": {
            **source_input,
            "effective": effective_provenance,
            "ammo_crosswalk": {
                "path": str(ammo_crosswalk_path) if ammo_crosswalk_path else None,
                "state": gates.ammo_state,
            },
        },
        "rows": results,
        "blocking_reason_counts": _reason_counts(results),
        "warning_reason_counts": _warning_reason_counts(results),
        "admission_warning_count": sum(
            row.get("admission_warning_count", 0) for row in results),
        "field_class_counts": _class_counts(registry),
        "model_target_mapping": {
            "path": str(model_mapping_path) if model_mapping_path is not None else None,
            "identity_documents": model_identity.get("documents"),
            "identity_published": model_identity.get("published"),
            "identity_sources": model_identity.get("sources"),
            "identity_scope": model_identity.get("scope"),
            "source_model_tokens_known": len(model_identity.get("tokens") or {}),
            "source_vehicles_bound": len(model_identity.get("by_owner") or {}),
            "owner_token_conflicts": model_identity.get("owner_conflicts"),
            "token_target_conflicts": model_identity.get("token_conflicts"),
            "identity_problem_count": len(model_identity.get("problems") or []),
            "identity_problems_by_code": _reason_counts(
                [{"blocking_reasons": [problem["code"]]}
                 for problem in model_identity.get("problems") or []]),
            "identity_problems": (model_identity.get("problems") or [])[:20],
            "rows_with_target": sum(1 for r in results if r.get("model_target")),
            "rows_without_target": sum(1 for r in results if not r.get("model_target")),
        },
        "row_index_field": {
            "host_offset": "+0x000",
            "classification": "installer_populated",
            "written_value": "pre-install registration value (0 when no index has evidence)",
            "installer": ("InstallUnionTable write_row_index (native_table_rebase.cpp) writes "
                          "prefix_rows+i into +0x000 of every appended payload row"),
            "consumer_retarget": ("FUN_00765080 @0x007658B6 ADD EAX,0xc63790 is in "
                                  "kVehicleOperandSites with physical_delta 0x180, so the walk "
                                  "follows the private table after install"),
            "blocking": False,
        },
        "structural_template_mapping": {
            "path": str(structural_template_path) if structural_template_path is not None else None,
            "entries": len(structural_templates),
            "mapped": sum(1 for e in structural_templates.values() if e.get("status") == "mapped"),
            "ambiguous": sum(1 for e in structural_templates.values() if e.get("status") == "ambiguous"),
            "no_equivalent": sum(1 for e in structural_templates.values()
                                 if e.get("status") == "no_equivalent"),
            "rows_using_structural_index": sum(
                1 for r in results if r.get("host_template_index_source") == "structural_map"),
        },
        "gates": {
            "descriptor": {
                "checked": len(gates.descriptor_cache),
                "routes": {
                    note: sum(1 for _, n, _ in gates.descriptor_cache.values() if n == note)
                    for note in sorted({n for _, n, _ in gates.descriptor_cache.values()})
                },
                "class1_bindings": {
                    "path": primary_bindings.get("path"),
                    "entries": len(primary_bindings.get("by_descriptor") or {}),
                    "used": sorted(gates.descriptor_detail),
                },
                "host_descriptor_overrides": {
                    str(source_id): {"crosswalk_host_descriptor": detail.get("crosswalk_host_descriptor"),
                                     "bound_host_descriptor": detail.get("host_descriptor_id"),
                                     "target_payload_ordinal": detail.get("target_payload_ordinal")}
                    for source_id, detail in sorted(gates.descriptor_detail.items())
                    if detail.get("crosswalk_host_descriptor") != detail.get("host_descriptor_id")
                },
            },
            "station_private_descriptors": {
                **station_private_provenance,
                "mapped_source_descriptor_ids": sorted(gates.station_private_refs),
                "reference_base": "0x%08X" % gates.station_private_base,
                "classes": {
                    str(cls): sorted(
                        sid for sid, entry in gates.station_private_refs.items()
                        if entry.get("source_class_u32") == cls)
                    for cls in STATION_PRIVATE_CLASSES
                },
                "checked": len(gates.station_private_cache),
                "routes": {
                    note: sum(1 for _, n, _, _ in gates.station_private_cache.values()
                              if n == note)
                    for note in sorted({n for _, n, _, _ in gates.station_private_cache.values()})
                },
                "class1_bindings": {
                    "path": primary_bindings.get("path"),
                    "entries": len(primary_bindings.get("by_descriptor") or {}),
                    "private_rows_used": sorted(
                        sid for sid, value in gates.station_private_cache.items()
                        if value[0] and value[1] == "station_private_class1_descriptor_reference"),
                },
            },
            "category_lookup": {"checked": len(gates.lookup_cache)},
            "material_row": {
                "checked": len(gates.material_cache),
                "equal": sum(1 for ok, _, _ in gates.material_cache.values() if ok),
                "unequal": sum(1 for ok, _, _ in gates.material_cache.values() if not ok),
                "unequal_notes": sorted({note for ok, note, _ in gates.material_cache.values() if not ok}),
            },
            "ammo_id": {
                "crosswalk_path": str(ammo_crosswalk_path) if ammo_crosswalk_path else None,
                "crosswalk_state": gates.ammo_state,
                "checked": len(gates.ammo_cache),
                "mapped": sum(1 for ok, _, _, _ in gates.ammo_cache.values() if ok),
            },
            "name_id": {
                "namespace_state": gates.name_namespace_error or
                f"loaded:{len(gates.name_namespace_entries)}_source_names",
                "checked": len(gates.name_cache),
                "existing_host_index": sum(1 for ok, _, _, detail in gates.name_cache.values()
                                           if ok and detail.get("route") == "existing_host_name_index"),
                "prepared_host_index": sum(1 for ok, _, _, detail in gates.name_cache.values()
                                           if ok and detail.get("route") == "prepared_host_name_index"),
                "zero_sentinel": sum(1 for ok, _, _, detail in gates.name_cache.values()
                                     if ok and detail.get("route") == "zero_sentinel_preserved"),
                "blocked": sum(1 for ok, _, _, _ in gates.name_cache.values() if not ok),
            },
            "startup_pass": {
                "rows_with_scan_writes": scan_write_rows,
                "rows_with_scan_dependencies": scan_dependency_rows,
                "refused_rows": {
                    reason: counts for reason, counts in _reason_counts(results).items()
                    if reason.startswith("startup_pass_")
                },
            },
        },
    }
    changed_inputs = [path for path, digest in producer_inputs.items()
                      if hashlib.sha256(Path(path).read_bytes()).hexdigest() != digest]
    if changed_inputs:
        raise ValueError(f"vehicle conversion inputs changed during generation: {changed_inputs}")
    (out_dir / "rows_index.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")
    (out_dir / "field_registry.json").write_text(json.dumps(registry, indent=2, ensure_ascii=False), encoding="utf-8")
    return summary


def _reason_counts(results: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in results:
        for reason in row["blocking_reasons"]:
            counts[reason] = counts.get(reason, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: -kv[1]))


def _warning_reason_counts(results: list[dict[str, Any]]) -> dict[str, int]:
    """Count admission warnings per reason, separately from hard blockers."""
    counts: dict[str, int] = {}
    for row in results:
        for reason in row.get("warning_reasons", []):
            counts[reason] = counts.get(reason, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: -kv[1]))


def _class_counts(registry: list[dict[str, Any]]) -> dict[str, Any]:
    by_class: dict[str, int] = {}
    by_family: dict[str, int] = {}
    bytes_by_class: dict[str, int] = {}
    for entry in registry:
        by_class[entry["classification"]] = by_class.get(entry["classification"], 0) + 1
        bytes_by_class[entry["classification"]] = bytes_by_class.get(entry["classification"], 0) + entry["size"]
        by_family[entry["family"]] = by_family.get(entry["family"], 0) + entry["size"]
    return {"entries": by_class, "bytes": bytes_by_class, "bytes_by_family": by_family}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--token-base", type=int, default=None)
    parser.add_argument("--source-title", type=str, default="CMBS")
    parser.add_argument("--vehicles", type=str, default="")
    parser.add_argument("--exe", type=Path, default=DEFAULT_HOST_EXE)
    parser.add_argument("--source-exe", type=Path, default=DEFAULT_SOURCE_EXE)
    parser.add_argument("--source-effective", type=Path, default=DEFAULT_SOURCE_EFFECTIVE,
                        help="source-effective row document (FUN_0073CF70 applied); "
                             "the raw table rows are a different stage and never replace it")
    parser.add_argument("--source-export-dir", type=Path, default=None,
                        help="canonical unified source export root; its vehicle records "
                             "(read through source_record_input) are verified byte-for-byte "
                             "against --source-effective")
    parser.add_argument("--template-grades", type=Path, default=DEFAULT_TEMPLATE_GRADES)
    parser.add_argument("--desc-crosswalk", type=Path, default=DEFAULT_DESC_CROSSWALK)
    parser.add_argument("--asset-verification", type=Path, default=DEFAULT_ASSET_VERIFICATION)
    parser.add_argument("--vehicle-asset-mapping", type=Path, default=DEFAULT_VEHICLE_ASSET_MAPPING,
                        help="source_target_mapping.json of the vehicle asset export that supplies "
                             "the packed models; its published token identity names the target model "
                             "written to row +0x2482 and the archive entries the pack ships. No "
                             "default: the export of the run being packed must be passed.")
    parser.add_argument("--vehicle-assets-dir", type=Path, default=None,
                        help="completed vehicle asset export directory; its "
                             "source_target_mapping.json is used when --vehicle-asset-mapping is "
                             "not given, and its sibling identity documents are read from here")
    parser.add_argument("--vehicle-model-bindings", type=Path, default=None,
                        help="explicit vehicle_model_token_bindings.json of the export "
                             "(the full materialization run's binding document). When omitted, a "
                             "sibling document next to the mapping is used if present")
    parser.add_argument("--vehicle-model-identity", type=Path, default=None,
                        help="explicit vehicle_model_token_identity.json rebuilt from an existing "
                             "export by materialize_cmbs_vehicle_assets.py "
                             "--rebuild-token-identity. When omitted, a sibling document next to "
                             "the mapping is used if present")
    parser.add_argument("--vehicle-asset-manifest", type=Path, default=None,
                        help="shared vehicle resource manifest (resource_manifests/cmbs_to_"
                             "cmsf2.json). When given, the export's token identity is joined in "
                             "memory from the manifest and the mapping rows, so an export whose "
                             "rows predate the token fields binds without a prepared identity file")
    parser.add_argument("--ref-map", type=Path, default=DEFAULT_REF_MAP)
    parser.add_argument("--structural-templates", type=Path, default=DEFAULT_STRUCTURAL_TEMPLATES,
                        help="structural template search result for NONE-graded vehicles "
                             "(vehicle_template_structural_map.py); a unique classification-walk "
                             "equivalence supplies +0x000, an ambiguous or absent one is reported "
                             "as its own blocking reason")
    parser.add_argument("--ammo-crosswalk", type=Path, default=None,
                        help="Approved ammo id crosswalk (source_id -> host_ammo_id with status). "
                             "Without it every inventory ammo id stays blocked.")
    parser.add_argument("--smallarm-union", type=Path, default=None,
                        help="same-pack smallarm_union.json or runtime_tables.aio.bin; "
                             "required for active vehicle carried-weapon SmallArm ids")
    parser.add_argument("--station-source-records", type=Path, default=None,
                        help="source-stage station private descriptor document "
                             "(aio.station-private-descriptors.v2) supplying the private "
                             "station references for class 11 and class 1; the explicit "
                             "document wins over the export's own station section")
    parser.add_argument("--sound-private-identity", type=Path, default=None,
                        help="same-run aio.sound-private-identity.v1 export; a class-3 "
                             "profile's +0xE8 private definition id is then re-converted "
                             "with that authority instead of the native name match. "
                             "Without it the native check is unchanged.")
    parser.add_argument("--primary-row-bindings", type=Path, default=None,
                        help="primary producer's aio.primary-native-row-bindings.v1 "
                             "document. A class-1 station descriptor payload is a "
                             "title-local primary selector, so a class-1 descriptor is "
                             "either a host native row named by these bindings or a "
                             "private row whose payload low 16 bits carry the binding's "
                             "reference tag (0x8000 + physical ordinal - 118); without "
                             "the document class-1 descriptor fields stay blocked.")
    parser.add_argument("--class5-pool-rows", type=Path, default=None,
                        help="same-run aio.cmx2.grenade-class5-pool.v1 document "
                             "(convert_cmbs_grenade_class5_pool.py); a class-5 station "
                             "descriptor is then a private pool reference and its pool "
                             "row is re-converted from the live source bytes")
    parser.add_argument("--grenade-row-references", type=Path, default=None,
                        help="same-run aio.cmx2.grenade-row-references.v1 document; a "
                             "class-5 pool row's Grenade identity must appear in it as a "
                             "converted (native or appended) row")
    parser.add_argument("--mortar-profiles", type=Path, default=None,
                        help="same-run data/station_mortar_profiles.json "
                             "(aio.cmx2.station-mortar-profiles.v1); its converted "
                             "profile identities are the class-3 mortar union's "
                             "identity set, so this converter assigns the same "
                             "union row and stream key the producer did, including "
                             "the D38-only profiles no station descriptor names")
    parser.add_argument("--grenade-private-rows", type=Path, default=None,
                        help="same-run aio grenade_private_rows.json document; its "
                             "identity_policy is the allocation rule that turns a "
                             "converted Grenade identity into the installed union row "
                             "written to vehicle row +0x2434. Without it a non-native "
                             "identity stays unresolved and the row is refused.")
    parser.add_argument("--identity-registry", type=Path, default=None,
                        help="permanent wire identity ledger JSON shared across pack stages")
    parser.add_argument("--pack-id", type=str, default="aio_cmbs_runtime",
                        help="pack_id owner recorded in --identity-registry")
    args = parser.parse_args()
    ids = [int(x) for x in args.vehicles.split(",") if x.strip()] or None
    mapping = args.vehicle_asset_mapping
    if mapping is None and args.vehicle_assets_dir is not None:
        if not args.vehicle_assets_dir.is_dir():
            parser.error(f"--vehicle-assets-dir is not a directory: {args.vehicle_assets_dir}")
        mapping = args.vehicle_assets_dir / "source_target_mapping.json"
    summary = generate(
        out_dir=args.out_dir,
        token_base=args.token_base,
        source_title=args.source_title,
        vehicle_ids=ids,
        host_exe=args.exe,
        source_exe=args.source_exe,
        source_effective_path=args.source_effective,
        source_export_dir=args.source_export_dir,
        template_path=args.template_grades,
        crosswalk_path=args.desc_crosswalk,
        asset_path=args.asset_verification,
        model_mapping_path=mapping,
        ref_map_path=args.ref_map,
        structural_template_path=args.structural_templates,
        ammo_crosswalk_path=args.ammo_crosswalk,
        smallarm_union_path=args.smallarm_union,
        station_source_document_path=args.station_source_records,
        primary_row_bindings_path=args.primary_row_bindings,
        class5_pool_path=args.class5_pool_rows,
        grenade_references_path=args.grenade_row_references,
        grenade_private_rows_path=args.grenade_private_rows,
        mortar_profiles_path=args.mortar_profiles,
        sound_private_identity_path=args.sound_private_identity,
        model_binding_path=args.vehicle_model_bindings,
        model_identity_path=args.vehicle_model_identity,
        model_manifest_path=args.vehicle_asset_manifest,
        identity_registry_path=args.identity_registry,
        pack_id=args.pack_id,
    )
    print(json.dumps({
        "cells": summary["cells"],
        "runnable": summary["runnable"],
        "blocked": summary["blocked"],
        "blocking_reason_counts": summary["blocking_reason_counts"],
        "warning_reason_counts": summary["warning_reason_counts"],
        "admission_warning_count": summary["admission_warning_count"],
        "model_target_mapping": summary["model_target_mapping"],
        "gates": summary["gates"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
