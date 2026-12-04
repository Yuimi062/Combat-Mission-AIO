#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Allocate pack-private D40, crew-definition and profile rows from source context.

The producer answers one question the crew-template converter deliberately does
not: when a source crew-definition slice's D40 packet requests resolve to host
Ammo rows that exist only in the pack's private Ammo interval, which *target*
personnel rows can carry those proven fields?  It builds, per source context:

* one private D40 row (0x3C payload bytes) whose three (ammo id, count) pairs
  are the context-scoped packet bindings and whose remaining proven fields are
  translated or explicitly marked unresolved;
* one private crew-definition row (0x18 bytes) whose +0x14 references the
  private D40 row, whose +0x0C references a private profile row when the source
  profile identity is not a native host row, and whose +0x10 reuses a native
  weapon-set row only when the compared +0x28 content window is equal;
* one private profile row (0x3C4 bytes) that keeps the source selector
  structure (result/first/second/fourth/third at +0x04+i*0x14) and replaces
  each result dword with either a native host appearance row index or a typed
  private-appearance reference.

Identity domains are kept explicit.  Pack artifacts carry tagged references::

    0x42000000 | ordinal   private D40 row
    0x43000000 | ordinal   private crew-definition row
    0x44000000 | ordinal   private profile row
    0x45000000 | source appearance result id   private appearance row

The runtime must resolve every tag to the union index it assigns in
(source_title, ordinal) order and write the final index into the consumer
field; a tag is never a memory value.  The expected union bases are the native
row counts: D40 208 rows (0x00B23EC4 + 208*0x40 = 0x00B272C4, the weapon-set
table base), crew-definition 815 rows (0x00C52D80), profile 24 captured host
rows (0x00B6CE50).  The D40 row is 0x3C payload bytes; its +0x00 is the first
pair and there is no self-index prefix.  The 64-byte consumer window includes
the next row's first dword at +0x3C, which is not part of this payload.

Weapon-set reuse: private D38 rows are allocated per source weapon-set
identity (this producer's source title + source_d38_id), not per source
context.  Contexts that name one identity and convert to a byte-identical
0x34 payload share one private row (``source_contexts`` lists every consuming
context; ``shared_reuse_count`` counts the reused ones), each context's
crew-definition +0x10 points at the same ``0x46000000`` tag, and the row keeps
one real ``source_template_id``/``source_d38_id`` owner.  The payload equality
is the share's required evidence, not its identity: equal bytes from two
different source ids stay two rows, because the loader's runtime identity is
(source_title, source_weapon_set_id) and no metadata list can alias a consumed
source id.  One identity whose contexts translate to different payload bytes
raises AllocError naming every context; byte-identical contexts that disagree
on which fields are unresolved keep one row carrying the union of their
unresolved lists plus a ``payload_conflict`` record naming each divergent
context, so a complete context never masks another's gap.

Nothing here invents a cross-title identity.  A nonzero field with no proven
translation makes the row incomplete and lists the exact field and missing
input; unknown bytes are never zeroed.  No unit tests, no game, no runtime
writes: this tool only reads exported JSON and the explicit host executable.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from convert_cmbs_personnel_profile import (  # noqa: E402
    compile_private_profile_row,
    appearance_target_from_artifact,
    normalize_appearance_target,
)

SCHEMA = "aio.private-personnel-d40-crew-rows.v1"
SOURCE_FIELDS_SCHEMA = "cmx2-aio-source-fields/v1"
PACKET_BINDINGS_SCHEMA = "aio.personnel-packet-bindings.v1"
CREW_TEMPLATE_ROWS_SCHEMA = "cmsf2-crew-template-merged-rows-v1"
ROLE_BINDINGS_SCHEMA = "aio.cmx2.personnel-role-catalog.wave62.v1"
APPEARANCE_PRIVATE_ROWS_SCHEMA = "aio.cmx2.personnel-appearance-private-rows.v1"

SOURCE_TITLE = "CMBS"
TARGET_TITLE = "CMSF2"

NATIVE_D40_ROWS = 208
# Physical D40 union: row base 0x00B23EC0, stride 0x40, 208 rows; the payload
# base the consumers use is 0x00B23EC4 (row base + 4-byte index prefix), so
# 0x00B23EC0 + 208*0x40 == 0x00B272C0 is the physical end.  The next table
# (D38/weapon-set consumer windows, 0x38 stride) starts at 0x00B272C4; the
# earlier "payload base + 208*0x40" arithmetic landed on the D38 base and was
# off by the 4-byte prefix, not a capacity claim.
NATIVE_D40_ROW_BASE = 0x00B23EC0
NATIVE_D40_PAYLOAD_BASE = 0x00B23EC4
NATIVE_D40_PHYSICAL_END = 0x00B272C0
NATIVE_D38_ROW_BASE = 0x00B272C4
NATIVE_D38_STRIDE = 0x38
# Row count from the consumer-window enumeration used by the delivered converter.
# The native backend owner confirmed 402 physical rows (indices 0..401) for the
# D38 table; private D38 union indices start after this bound.
NATIVE_D38_ROWS_ENUMERATED = 402
NATIVE_CREW_DEFINITION_ROWS = 815
NATIVE_PROFILE_ROWS = 24       # captured host profile row count (not capacity)
# Smallarm union (middleware/src/shadow_table.h): 31 native physical rows at
# 0x00C12370, stride 0x1CC; converted rows are appended from row 31 and the D40
# +0x18 field stores that union row index.
NATIVE_SMALLARM_ROWS = 31
D40_PAYLOAD_BYTES = 0x3C
# D38 physical row: 0x00B66CB0 + id*0x38 = [u32 record index prefix][0x34 payload];
# every consumer addresses the payload start 0x00B66CB4 + id*0x38.  A 0x38-byte read
# from the payload start therefore ends on the *next* record's index prefix at
# payload+0x34, which no captured consumer loads (ReferenceManager scan: readers at
# payload +0x00..+0x30 only; 0x00B66CE8/0x00B66CB0 have zero references).  The payload
# is 0x34 bytes and must never be emitted as 0x38.
D38_WINDOW_BYTES = 0x38
D38_PAYLOAD_BYTES = 0x34
# D38 payload fields (aio/tools/source_primary_weapon_requests.py FIELD_EVIDENCE):
#   +0x00 u32 primary-table selector (FUN_005BCB40 at the emitter/inventory/weight
#         consumers); +0x04 i16 gate (FUN_006BD420 branch requires signed16 > 0);
#   +0x08/+0x0C and +0x10/+0x14 grenade-pool row index + i16 count;
#   +0x18/+0x1C and +0x20/+0x24 Ammo packet id + i16 count (FUN_006BD420 id-first,
#         zero id stops; FUN_006AA820 passes &payload[0x18] to FUN_006AB080);
#   +0x28/+0x2C equipment/charge ids (never proven to be Ammo);
#   +0x30 Support table index (0x00A9D494/0x228) -- a class-3 support/mortar
#         profile row index in both titles (host view 0x00ADDCC4/0x150); resolved
#         only by convert_cmbs_support_crosswalk.py's consumer-equal crosswalk.
D38_PAIR_OFFSETS = (0x18, 0x20)
D38_GRENADE_SLOTS = ((0x08, 0x0C), (0x10, 0x14))
D38_EQUIPMENT_SLOTS = (0x28, 0x2C)
D38_PRIMARY_SELECTOR_OFFSET = 0x00
D38_GATE_WORD_OFFSET = 0x04
D38_SUPPORT_OFFSET = 0x30
# D40 payload +0x34 is the supplementary HeavyWeapon selector (same keyed
# resolver rule as D38 +0x00); +0x18 is the smallarm class; +0x38 is the issued
# unit count of that supplementary weapon.  +0x3C of the 0x40 consumer window is
# the next record's index prefix and is never part of the payload.
D40_SUPPLEMENTARY_SELECTOR_OFFSET = 0x34
D40_SUPPLEMENTARY_UNITS_OFFSET = 0x38
CREW_DEFINITION_BYTES = 0x18
PROFILE_BYTES = 0x3C4
PROFILE_SELECTOR_OFFSET = 0x04
PROFILE_SELECTOR_STRIDE = 0x14
PROFILE_SELECTOR_LIMIT = 48

PRIVATE_D40_REFERENCE_BASE = 0x42000000
PRIVATE_CREW_DEFINITION_REFERENCE_BASE = 0x43000000
PRIVATE_PROFILE_REFERENCE_BASE = 0x44000000
PRIVATE_APPEARANCE_REFERENCE_BASE = 0x45000000
PRIVATE_D38_REFERENCE_BASE = 0x46000000
PRIVATE_SMALLARM_REFERENCE_BASE = 0x47000000
PRIVATE_D40_ORDINAL_LIMIT = 0x1000
PRIVATE_CREW_DEFINITION_ORDINAL_LIMIT = 0x1000
PRIVATE_PROFILE_ORDINAL_LIMIT = 0x1000
PRIVATE_D38_ORDINAL_LIMIT = 0x1000

D40_CONSUMER_EVIDENCE = [
    "analysis/porting_wave55_native_cmsf2.json: FUN_006A2C10 reads pairs at "
    "0x00B23EC4+idx*0x40 +0x00/+0x04, +0x08/+0x0C, +0x10/+0x14, the class word "
    "at +0x18, the opaque copied tail at +0x20..+0x30 (Soldier +0x574..+0x583, "
    "byte +0x26 becomes the +0x584 bool) and the +0x34/+0x38 factory call",
    "Ghidra CM Shock Force 2.exe: FUN_006A2C10 @0x006A2D54 pushes D40 +0x38, "
    "@0x006A2D5A pushes D40 +0x34, then CALL FUN_006A3470.  FUN_006A3470 passes "
    "the +0x34 value as ECX to the keyed factory FUN_005BE870 (@0x006A34AA..0x006A34B0) "
    "and uses +0x38 as a count: signed compare against 1 at 0x006A34C9/0x006A34D2, "
    "then (value*0x00A86F20[mode]-1.0)*vtable+0x7C+0.5 at 0x006A34EA..0x006A351F "
    "before FUN_006B3FA0 emits the rounds",
    "Ghidra CM Shock Force 2.exe: FUN_006B5000 @0x006B50BF and FUN_006B5320 "
    "@0x006B5452 pass D40 +0x34 to the keyed resolver FUN_005B6980; neither "
    "function reads +0x38",
    "Ghidra cmbs_unpacked.exe: source mirror FUN_006AA820 @0x006AA963 pushes "
    "+0x38 and @0x006AA969 pushes +0x34 before CALL FUN_006AB080; FUN_006AB080 "
    "gates its factory block on +0x34 and computes the same count formula at "
    "0x006AB0D9/0x006AB0E2/0x006AB0FA..0x006AB12F with the same 1.0/0.5 "
    "constants (0x00BAF668/0x00BAF3A8)",
    "analysis/porting_wave55_native_cmsf2.json: FUN_0069E780 @0x0069F0CD copies "
    "D40 +0x1C to Soldier +0x570; CMBS FUN_006A6330 @0x006A6C7D has the identical "
    "instruction shape, so +0x1C is an identity copy",
    "analysis/porting_wave55_native_cmbs.json: source mirrors FUN_006AA820, "
    "FUN_006BD420, FUN_006BD100",
]
# Identity-copied D40 fields: the source and host constructors execute the same
# copy sequence (same destination Soldier offsets, same byte-normalization rule),
# so preserving the source bytes is the proven mapping for a private row.
D40_IDENTITY_COPY_FIELDS = (
    {"offset_bytes": 0x1C, "width_bytes": 4,
     "consumer": "D40 +0x1C -> Soldier +0x570",
     "source_site": "FUN_006A6330 @0x006A6C7D..0x006A6C83",
     "host_site": "FUN_0069E780 @0x0069F0CD..0x0069F0D3"},
    {"offset_bytes": 0x20, "width_bytes": 0x10,
     "consumer": "D40 +0x20..+0x2F -> Soldier +0x574..+0x583",
     "source_site": "FUN_006AA820 @0x006AAC18..0x006AAC26",
     "host_site": "FUN_006A2C10 @0x006A3008..0x006A3016",
     "normalization": "byte +0x26 is also copied to the +0x584 bool and +0x57A is cleared in both titles"},
    {"offset_bytes": 0x30, "width_bytes": 4,
     "consumer": "D40 +0x30 -> Soldier +0x584 before the +0x26 bool overwrite",
     "source_site": "FUN_006AA820 @0x006AAC26..0x006AAC44",
     "host_site": "FUN_006A2C10 @0x006A3016..0x006A3034"},
)
# D40 +0x34 is a factory input selector (the keyed resolver domain) and +0x38 is
# the scalar quantity issued with the resolved supplementary weapon.  A zero
# value is the exact no-op case; a nonzero +0x34 is written only from the primary
# owner's typed selector binding, and a nonzero +0x38 only from the typed
# supplementary field binding carried by the same request.  Neither is guessed.
D40_KEYED_PAIR_FIELDS = (D40_SUPPLEMENTARY_SELECTOR_OFFSET,
                         D40_SUPPLEMENTARY_UNITS_OFFSET)
D38_CONSUMER_EVIDENCE = [
    "source FUN_006AA820 reads the +0x04 gate word, the count-first pairs at "
    "+0x08/+0x10, the resolver pair array at +0x18/+0x20, the +0x28/+0x2C "
    "attachment ids and the +0x30 support id",
    "host FUN_006A2C10 reads the same +0x04 word, +0x08/+0x10 pairs, +0x18 "
    "resolver array, +0x28/+0x2C attachment ids and +0x30 gate",
    "host FUN_006B5680 reads +0x00 selector, +0x08 pairs and +0x30 gate; the "
    "+0x34 dword is the adjacent next-row index and is not read",
    "source FUN_006BD420 / FUN_006BD100 read +0x00 through FUN_005BCB40, +0x04 "
    "as the selector gate word, +0x18 pair ids and +0x30 as the kind=2 Support id",
]
CREW_DEFINITION_CONSUMER_EVIDENCE = [
    "analysis/crew_template_mapping_20261106.md section 4.5: host crew-def "
    "table 0x00C52D80, stride 0x18, 815 rows; +0x04 token, +0x08 role, +0x0C "
    "profile, +0x10 weapon set, +0x14 equipment",
    "analysis/crew_template_mapping_20261106.md section 4.6: crew slot dword0 "
    "is the crew-definition row index; dword1 is the per-seat initial value",
    "analysis/porting_wave55_native_cmsf2.json: FUN_0069F860 token scan and "
    "profile index; FUN_006A1380 crew slot consumption",
]
PROFILE_CONSUMER_EVIDENCE = [
    "analysis/crew_template_mapping_20261106.md section 4.5: FUN_0069F860 "
    "computes 0x00B6CE50 + profile_index*0x3C4",
    "analysis/profile_predicate_inputs_20261107_first_input.md section 1: "
    "host profile selector FUN_0069D550 and country descriptor table",
    "analysis/profile_predicate_inputs_20261107_first_input.md section 3: "
    "same-number host profile rows are not identity targets",
]


class AllocError(Exception):
    """The inputs are missing, inconsistent, or use an unexpected geometry."""


def _load_json(path: Path, label: str) -> Dict[str, Any]:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise AllocError(f"{label} is unreadable: {exc}") from exc
    except ValueError as exc:
        raise AllocError(f"{label} is not valid JSON: {exc}") from exc
    if not isinstance(value, dict):
        raise AllocError(f"{label} must be a JSON object")
    return value


def _u32(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<I", raw, offset)[0]


def _i32(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<i", raw, offset)[0]


def _hex_bytes(value: Any, label: str, expected: int) -> bytes:
    if not isinstance(value, str):
        raise AllocError(f"{label} has no hex bytes")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise AllocError(f"{label} has malformed hex: {exc}") from exc
    if len(raw) != expected:
        raise AllocError(f"{label} carries {len(raw)} bytes, expected {expected}")
    return raw


def _records_by_family(document: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
    if document.get("schema") != SOURCE_FIELDS_SCHEMA:
        raise AllocError(
            f"source fields schema must be {SOURCE_FIELDS_SCHEMA!r}, got "
            f"{document.get('schema')!r}")
    if document.get("source_title") != SOURCE_TITLE:
        raise AllocError(
            f"source fields title must be {SOURCE_TITLE!r}, got "
            f"{document.get('source_title')!r}")
    records = document.get("records")
    if not isinstance(records, list) or not records:
        raise AllocError("source fields document carries no records")
    families: Dict[str, List[Dict[str, Any]]] = {}
    for record in records:
        if not isinstance(record, dict):
            raise AllocError("source field records must be objects")
        families.setdefault(record.get("entity_type"), []).append(record)
    return families


def _index(records: Iterable[Dict[str, Any]], family: str) -> Dict[int, Dict[str, Any]]:
    indexed: Dict[int, Dict[str, Any]] = {}
    for record in records:
        index = record.get("source_index")
        if type(index) is not int:
            raise AllocError(f"{family} record has no integer source_index")
        if index in indexed:
            raise AllocError(f"{family} repeats source index {index}")
        indexed[index] = record
    return indexed


def _source_template_raw(record: Dict[str, Any], template_id: int) -> bytes:
    """The 24-byte reader slice starts four bytes into the physical 0x18 row.

    raw +0x00 is the wire key (physical +0x04), +0x04 role (physical +0x08),
    +0x08 profile (physical +0x0C), +0x0C weapon set (physical +0x10), +0x10
    equipment (physical +0x14).  raw +0x14 is the next row's self index.
    """
    raw = _hex_bytes(record.get("raw_bytes"), f"personnel_soldier_template[{template_id}]", 0x18)
    if record.get("raw_size") != 0x18:
        raise AllocError(
            f"personnel_soldier_template[{template_id}] declares raw_size "
            f"{record.get('raw_size')!r}, expected 24")
    return raw


def _source_d40_raw(record: Dict[str, Any], d40_id: int) -> bytes:
    """The 64-byte consumer window at 0x00B63B54 + d40_id*0x40.

    Payload is the first 0x3C bytes; +0x3C is the next row's first pair dword.
    """
    raw = _hex_bytes(record.get("raw_bytes"), f"personnel_weapon_definition_40[{d40_id}]", 0x40)
    if record.get("raw_size") != 0x40:
        raise AllocError(
            f"personnel_weapon_definition_40[{d40_id}] declares raw_size "
            f"{record.get('raw_size')!r}, expected 64")
    return raw


def _d40_consumed_words(raw: bytes) -> List[Dict[str, Any]]:
    """The pair words both native consumers read (count-first and id-first).

    Kept here as the single implementation; convert_cmbs_crew_templates imports
    this function instead of keeping a second copy.
    """
    if len(raw) < D40_PAYLOAD_BYTES:
        raise AllocError("D40 consumer window is shorter than 0x3C bytes")
    count_first_active = True
    id_first_active = True
    words: List[Dict[str, Any]] = []
    terminating_slot: Optional[int] = None
    for slot in range(3):
        if not count_first_active and not id_first_active:
            break
        offset = slot * 8
        packet_id = _u32(raw, offset)
        count = _i32(raw, offset + 4)
        entry: Dict[str, Any] = {
            "slot_index": slot,
            "packet_id_read": False,
            "packet_id": None,
            "count_read": False,
            "count": None,
        }
        if count_first_active:
            entry["count_read"] = True
            entry["count"] = count
            if count >= 1:
                entry["packet_id_read"] = True
                entry["packet_id"] = packet_id
        if id_first_active:
            entry["packet_id_read"] = True
            entry["packet_id"] = packet_id
            if packet_id != 0:
                entry["count_read"] = True
                entry["count"] = count
        if count_first_active and count < 1:
            count_first_active = False
        if id_first_active and packet_id == 0:
            id_first_active = False
        words.append(entry)
        if not count_first_active and not id_first_active:
            terminating_slot = slot
            break
    if terminating_slot is not None:
        words = [word for word in words if word["slot_index"] < terminating_slot]
    return words


def _binding_map(document: Dict[str, Any]) -> Dict[Tuple[int, int, int], Dict[str, Any]]:
    if document.get("schema") != PACKET_BINDINGS_SCHEMA:
        raise AllocError(
            f"packet bindings schema must be {PACKET_BINDINGS_SCHEMA!r}, got "
            f"{document.get('schema')!r}")
    bindings = document.get("bindings")
    if not isinstance(bindings, list):
        raise AllocError("packet bindings document carries no bindings list")
    resolved: Dict[Tuple[int, int, int], Dict[str, Any]] = {}
    for entry in bindings:
        if not isinstance(entry, dict):
            raise AllocError("packet bindings entries must be objects")
        if entry.get("status") != "HOST_RESOLVED":
            continue
        key = entry.get("binding_key") or {}
        d40_id = key.get("source_d40_id")
        slot = entry.get("request_slot")
        if type(d40_id) is not int or type(slot) is not int:
            continue
        template_ids = entry.get("source_template_ids") or []
        if not template_ids:
            raise AllocError(
                f"HOST_RESOLVED binding for D40 {d40_id} slot {slot} names no "
                "owning template")
        for template_id in template_ids:
            if type(template_id) is not int:
                raise AllocError("packet binding template id is not an integer")
            scope = (template_id, d40_id, slot)
            if scope in resolved:
                raise AllocError(f"packet bindings repeat resolved scope {scope}")
            resolved[scope] = {
                "source_packet_id": entry.get("source_packet_id"),
                "host_ammo_id": entry.get("host_ammo_id"),
                "base_count": entry.get("base_count"),
                "crosswalk_status": entry.get("crosswalk_status"),
                "private_host_row": entry.get("crosswalk_status") == "shadow_row_assigned",
            }
    return resolved


def _role_map(document: Dict[str, Any]) -> Dict[int, int]:
    if document.get("schema") != ROLE_BINDINGS_SCHEMA:
        raise AllocError(
            f"role bindings schema must be {ROLE_BINDINGS_SCHEMA!r}, got "
            f"{document.get('schema')!r}")
    raw = document.get("role_map")
    if not isinstance(raw, dict):
        raise AllocError("role bindings document carries no role_map")
    mapped: Dict[int, int] = {}
    for source, host in raw.items():
        try:
            source_id = int(source)
        except (TypeError, ValueError) as exc:
            raise AllocError(f"role_map key {source!r} is not an integer") from exc
        if type(host) is not int:
            raise AllocError(f"role_map[{source}] is not an integer")
        mapped[source_id] = host
    return mapped


SMALLARM_RECORDS_SCHEMA = "aio.cmx2.smallarm-records.v1"
SMALLARM_UNION_SCHEMA = "aio.cmx2.smallarm-union.v1"
SUPPORT_MAP_KEYS = ("support_map", "support_source_to_host")
# D38 +0x30 private reference tag (station_payload_domain.CLASS3_PROFILE_REFERENCE_BASE):
# the runtime mortar union resolves it to the union row it assigned.
SUPPORT_PROFILE_REFERENCE_BASE = 0x4D000000


def _smallarm_map(document: Dict[str, Any]
                  ) -> Tuple[Dict[int, int], Dict[int, Dict[str, Any]],
                             Dict[int, Dict[str, Any]]]:
    """Read approved native smallarm aliases and any private-row decisions.

    Accepts both the legacy equipment alias document and the smallarm-record
    producer's ``aio.cmx2.smallarm-records.v1`` document.  ``smallarm_map`` is
    the approved native reuse map in both.  The records schema additionally
    carries ``private_row_map``; those source ids have a private target row but
    no native id, so the D40 ``+0x18`` field cannot carry them until the
    smallarm table union is installed.  They are returned as typed references
    instead of being silently treated as unmapped.
    """
    schema = document.get("schema")
    raw = document.get("smallarm_map")
    if not isinstance(raw, dict):
        raise AllocError("smallarm alias document carries no smallarm_map")
    mapped: Dict[int, int] = {}
    for source, host in raw.items():
        try:
            source_id = int(source)
        except (TypeError, ValueError) as exc:
            raise AllocError(f"smallarm_map key {source!r} is not an integer") from exc
        if type(host) is not int:
            raise AllocError(f"smallarm_map[{source}] is not an integer")
        mapped[source_id] = host
    private: Dict[int, Dict[str, Any]] = {}
    class_targets: Dict[int, Dict[str, Any]] = {}
    if schema == SMALLARM_RECORDS_SCHEMA:
        raw_private = document.get("private_row_map") or {}
        if not isinstance(raw_private, dict):
            raise AllocError("smallarm records document carries a malformed private_row_map")
        for source, index in raw_private.items():
            try:
                source_id = int(source)
            except (TypeError, ValueError) as exc:
                raise AllocError(
                    f"private_row_map key {source!r} is not an integer") from exc
            if type(index) is not int:
                raise AllocError(f"private_row_map[{source}] is not an integer")
            private[source_id] = {
                "private_row_index": index,
                "private_reference": f"0x{PRIVATE_SMALLARM_REFERENCE_BASE | index:08X}",
            }
        raw_classes = document.get("d40_class_targets") or {}
        if not isinstance(raw_classes, dict):
            raise AllocError("d40_class_targets must be an object keyed by class id")
        for klass, target in raw_classes.items():
            try:
                class_id = int(klass)
            except (TypeError, ValueError) as exc:
                raise AllocError(
                    f"d40_class_targets key {klass!r} is not an integer") from exc
            if not isinstance(target, dict):
                raise AllocError(f"d40_class_targets[{klass}] is not an object")
            class_targets[class_id] = target
    return mapped, private, class_targets


def _smallarm_union_rows(document: Dict[str, Any]) -> Dict[int, Dict[str, Any]]:
    """Index the pack's ``data/smallarm_union.json`` rows by union row index.

    The smallarm producer owns the union: native rows 0..30 followed by the
    private rows it emits (``rows[].index``), with ``entry_count`` declaring the
    installed union size.  A D40 ``+0x18`` class index may only carry a union
    row index that this document actually declares, because the runtime
    resolves the index through the installed union.  Accepts the pack document
    itself or the converter document's ``pack_contract`` block.
    """
    block = document
    if isinstance(document.get("pack_contract"), dict):
        block = document["pack_contract"]
    if block.get("schema") != SMALLARM_UNION_SCHEMA:
        raise AllocError(
            "smallarm union document schema must be "
            f"{SMALLARM_UNION_SCHEMA!r}, got {block.get('schema')!r}")
    entry_count = block.get("entry_count")
    if type(entry_count) is not int or entry_count < NATIVE_SMALLARM_ROWS:
        raise AllocError(
            "smallarm union document must declare an entry_count of at least the "
            f"{NATIVE_SMALLARM_ROWS} native rows, got {entry_count!r}")
    raw_rows = block.get("rows")
    if not isinstance(raw_rows, list):
        raise AllocError("smallarm union document must carry a rows list")
    if entry_count == NATIVE_SMALLARM_ROWS:
        # The producer installs the 31 native rows alone when the closure
        # demands no private smallarm row (its own `rows` and `tag_entries` are
        # then empty).  That is a zero demand: there is no private union row to
        # index, so every +0x18 class index keeps its existing meaning.
        if raw_rows:
            raise AllocError(
                f"smallarm union declares only the {NATIVE_SMALLARM_ROWS} native rows "
                f"but carries {len(raw_rows)} private row(s)")
        return {}
    if not raw_rows:
        raise AllocError(
            f"smallarm union declares {entry_count} entries but carries no row above "
            f"the {NATIVE_SMALLARM_ROWS} native rows")
    rows: Dict[int, Dict[str, Any]] = {}
    for row in raw_rows:
        if not isinstance(row, dict):
            raise AllocError("smallarm union rows must be objects")
        index = row.get("index")
        if type(index) is not int or not NATIVE_SMALLARM_ROWS <= index < entry_count:
            raise AllocError(
                f"smallarm union row index {index!r} is outside "
                f"{NATIVE_SMALLARM_ROWS}..{entry_count - 1}")
        if index in rows:
            raise AllocError(f"smallarm union document repeats row index {index}")
        rows[index] = row
    return rows


SUPPORT_CROSSWALK_SCHEMA = "aio.cmx2.support-record-crosswalk.v1"


def _support_map(document: Dict[str, Any]
                 ) -> Tuple[Dict[int, int], Dict[int, int],
                            Dict[int, Dict[str, Any]], Optional[set]]:
    """Read the D38 ``+0x30`` support crosswalk, with its evidence.

    The field is a class-3 support/mortar profile row index in both titles (see
    ``convert_cmbs_support_crosswalk.py``).  Three document shapes are accepted:

    * the typed ``aio.cmx2.support-record-crosswalk.v1`` producer document.  A
      ``native_row_equivalent`` entry maps to the host row the producer proved
      consumer-equal.  A ``private_profile_binding`` entry names the converted
      class-3 profile the same run produced: the payload carries
      ``0x4D000000|source_profile_id`` and the runtime mortar union rewrites it
      to the union row this load assigns, so no union row number is guessed
      here.  The entry's evidence is returned either way.
    * a plain ``support_map`` object, kept for callers that already hold an
      approved native crosswalk; it carries no per-entry evidence.
    * a plain ``support_map`` plus ``private_support_map`` (the same producer
      document without its schema).  ``private_support_map`` values are either
      the ``0x4D000000|id`` integer or an object carrying
      ``profile_reference_value``/``profile_reference``.
    """
    raw = None
    for key in SUPPORT_MAP_KEYS:
        if isinstance(document.get(key), dict):
            raw = document[key]
            break
    if raw is None:
        raise AllocError("support map document carries no support_map object")
    evidence: Dict[int, Dict[str, Any]] = {}
    # None means the document is a plain map with no per-id entry set, so an
    # absent id cannot be distinguished from an unconverted one.
    known: Optional[set] = None
    private_raw = document.get("private_support_map")
    private: Dict[int, int] = {}
    if private_raw is not None:
        if not isinstance(private_raw, dict):
            raise AllocError("private_support_map must be an object")
        for source, value in private_raw.items():
            try:
                source_id = int(source)
            except (TypeError, ValueError) as exc:
                raise AllocError(
                    f"private_support_map key {source!r} is not an integer") from exc
            reference = None
            if isinstance(value, dict):
                reference = value.get("profile_reference_value")
                if reference is None and isinstance(value.get("profile_reference"), str):
                    reference = int(value["profile_reference"], 16)
            elif type(value) is int:
                reference = value
            if type(reference) is not int or \
                    (reference & 0xFF000000) != SUPPORT_PROFILE_REFERENCE_BASE:
                raise AllocError(
                    f"private_support_map[{source}] is not a "
                    f"0x{SUPPORT_PROFILE_REFERENCE_BASE:08X}|source_profile_id "
                    "reference")
            private[source_id] = reference
    if document.get("schema") == SUPPORT_CROSSWALK_SCHEMA:
        # A typed document always carries an entry set, even when it is empty:
        # an id it does not declare is an input inconsistency, not an unresolved
        # semantic.
        known = set()
        for entry in document.get("entries") or []:
            if not isinstance(entry, dict):
                raise AllocError("support crosswalk entries must be objects")
            source_id = entry.get("source_support_id")
            if type(source_id) is not int:
                raise AllocError("support crosswalk entry has no integer "
                                 "source_support_id")
            known.add(source_id)
            status = entry.get("status")
            if status == "private_profile_binding":
                reference = entry.get("profile_reference_value")
                if type(reference) is not int:
                    raise AllocError(
                        f"support crosswalk entry {source_id} claims "
                        "private_profile_binding without an integer "
                        "profile_reference_value")
                if source_id in private and private[source_id] != reference:
                    raise AllocError(
                        f"support crosswalk entry {source_id} names reference "
                        f"0x{reference:08X} but private_support_map carries "
                        f"0x{private[source_id]:08X}")
                private[source_id] = reference
                evidence[source_id] = {
                    "identity_domain": document.get("identity_domain"),
                    "host_row_domain": "private",
                    "profile_reference": entry.get("profile_reference"),
                    "prepared_union_row": entry.get("prepared_union_row"),
                    "prepared_stream_key": entry.get("prepared_stream_key"),
                    "source_name": entry.get("source_name"),
                    "host_name": entry.get("host_name"),
                    "private_profile_basis": entry.get("private_profile_basis"),
                }
                continue
            if status != "native_row_equivalent":
                continue
            host_row = entry.get("host_support_row")
            if type(host_row) is not int or host_row < 0:
                raise AllocError(
                    f"support crosswalk entry {source_id} claims native_row_equivalent "
                    "without a non-negative integer host_support_row")
            declared = raw.get(str(source_id), raw.get(source_id))
            if declared != host_row:
                raise AllocError(
                    f"support crosswalk entry {source_id} names host row {host_row} "
                    f"but support_map carries {declared!r}")
            evidence[source_id] = {
                "identity_domain": document.get("identity_domain"),
                "host_row_domain": "native",
                "host_support_row": host_row,
                "host_row_address": entry.get("host_row_address"),
                "title_local_differences": entry.get("title_local_differences") or [],
                "consumer_sites": document.get("consumer_sites"),
                "equivalence_rule": document.get("equivalence_rule"),
                "ammo_bindings": entry.get("ammo_bindings") or [],
                "source_name": entry.get("source_name"),
                "host_name": entry.get("host_name"),
            }
    mapped: Dict[int, int] = {}
    for source, host in raw.items():
        try:
            source_id = int(source)
        except (TypeError, ValueError) as exc:
            raise AllocError(f"support_map key {source!r} is not an integer") from exc
        if type(host) is not int:
            raise AllocError(f"support_map[{source}] is not an integer")
        mapped[source_id] = host
    for source_id in private:
        if source_id in mapped:
            raise AllocError(
                f"source support id {source_id} is declared both as native row "
                f"{mapped[source_id]} and as a private profile reference")
    return mapped, private, evidence, known


GRENADE_CROSSWALK_SCHEMA = "aio.grenade_crosswalk.v1"
GRENADE_ROW_REFERENCES_SCHEMA = "aio.cmx2.grenade-row-references.v1"
GRENADE_REFERENCE_BASE = 0x48000000
PRIMARY_REQUESTS_SCHEMA = "aio.cmx2.primary-weapon-requests.v1"
PRIMARY_BINDINGS_SCHEMA = "aio.primary-native-row-bindings.v1"
FIELD_MAPPINGS_SCHEMA = "aio.cmx2.personnel-field-mappings.v1"


def _grenade_map(document: Dict[str, Any]) -> Dict[int, int]:
    """source Grenade-pool row index -> host grenade row index.

    Only ``mapping_status == "mapped"`` entries with an integer ``host_id``
    qualify.  The crosswalk producer compares the exact 0x2C row bytes except
    the row ordinal and the title-local name index, so a mapped entry is a
    real row identity, not a same-number guess.  ``sentinel`` and
    ``unsupported`` entries stay unmapped.
    """
    if document.get("schema") != GRENADE_CROSSWALK_SCHEMA:
        raise AllocError(
            f"grenade crosswalk schema must be {GRENADE_CROSSWALK_SCHEMA!r}, got "
            f"{document.get('schema')!r}")
    mapped: Dict[int, int] = {}
    for entry in document.get("entries") or []:
        if not isinstance(entry, dict):
            raise AllocError("grenade crosswalk entries must be objects")
        source_id = entry.get("source_id")
        if type(source_id) is not int:
            raise AllocError("grenade crosswalk entry has no integer source_id")
        if entry.get("mapping_status") != "mapped":
            continue
        host_id = entry.get("host_id")
        if type(host_id) is not int:
            raise AllocError(
                f"grenade crosswalk entry {source_id} claims mapped without an integer host_id")
        mapped[source_id] = host_id
    return mapped


def _grenade_reference_map(document: Dict[str, Any]) -> Dict[int, int]:
    """source Grenade-pool row index -> 0x48000000-tagged runtime reference.

    The demand-driven converter emits these for source rows that have no exact
    native host row. The tag is pack-independent: the loader resolves
    (source_title, low 24 bits) against the global Grenade union and writes the
    assigned union row into the D38 payload. A tag is never a memory row index
    and must not be consumed before that binding.
    """
    if document.get("schema") != GRENADE_ROW_REFERENCES_SCHEMA:
        raise AllocError(
            f"grenade row-references schema must be {GRENADE_ROW_REFERENCES_SCHEMA!r}, got "
            f"{document.get('schema')!r}")
    references: Dict[int, int] = {}
    for entry in document.get("entries") or []:
        if not isinstance(entry, dict):
            raise AllocError("grenade row-reference entries must be objects")
        source_id = entry.get("source_grenade_id")
        if type(source_id) is not int:
            raise AllocError("grenade row-reference entry has no integer source_grenade_id")
        if entry.get("mode") != "appended":
            continue
        reference = entry.get("reference")
        if type(reference) is not int:
            raise AllocError(
                f"appended grenade row {source_id} has no integer reference tag")
        if (reference & 0xFF000000) != GRENADE_REFERENCE_BASE:
            raise AllocError(
                f"appended grenade row {source_id} reference {reference:#010x} is outside "
                f"the {GRENADE_REFERENCE_BASE:#010x} tag band")
        if (reference & 0x00FFFFFF) != source_id:
            raise AllocError(
                f"appended grenade row {source_id} reference {reference:#010x} does not "
                "carry its own source id in the low 24 bits")
        references[source_id] = reference
    return references


def _primary_request_index(document: Dict[str, Any]
                           ) -> Dict[Tuple[int, int], Dict[str, Any]]:
    """(template, d38) -> typed primary-selector request for that D38 row.

    Only ``primary_weapon_selector`` requests describe D38 +0x00; the
    ``supplementary_heavyweapon_selector`` requests describe D40 +0x34 and are
    indexed by :func:`_supplementary_request_index`.
    """
    if document.get("schema") != PRIMARY_REQUESTS_SCHEMA:
        raise AllocError(
            f"primary weapon requests schema must be {PRIMARY_REQUESTS_SCHEMA!r}, got "
            f"{document.get('schema')!r}")
    index: Dict[Tuple[int, int], Dict[str, Any]] = {}
    for request in document.get("requests") or []:
        if not isinstance(request, dict):
            raise AllocError("primary weapon requests must be objects")
        if request.get("request_type") != "primary_weapon_selector":
            continue
        owner = request.get("owner") or {}
        template_id = owner.get("template_id")
        d38_id = owner.get("d38_id")
        if type(template_id) is not int or type(d38_id) is not int:
            raise AllocError("primary weapon request has no integer template/d38 owner")
        index[(template_id, d38_id)] = request
    return index


def _supplementary_request_index(document: Dict[str, Any]
                                 ) -> Dict[Tuple[int, int], Dict[str, Any]]:
    """(template, d40) -> typed supplementary request (D40 +0x34 and fields)."""
    if document.get("schema") != PRIMARY_REQUESTS_SCHEMA:
        raise AllocError(
            f"primary weapon requests schema must be {PRIMARY_REQUESTS_SCHEMA!r}, got "
            f"{document.get('schema')!r}")
    index: Dict[Tuple[int, int], Dict[str, Any]] = {}
    for request in document.get("requests") or []:
        if not isinstance(request, dict):
            raise AllocError("primary weapon requests must be objects")
        if request.get("request_type") != "supplementary_heavyweapon_selector":
            continue
        owner = request.get("owner") or {}
        template_id = owner.get("template_id")
        d40_id = owner.get("d40_id")
        if type(template_id) is not int or type(d40_id) is not int:
            raise AllocError("supplementary request has no integer template/d40 owner")
        index[(template_id, d40_id)] = request
    return index


def _supplementary_field_bindings(request: Dict[str, Any]
                                  ) -> Dict[int, Dict[str, Any]]:
    """Typed non-selector D40 field bindings carried by a request.

    The primary request producer decodes and proves these fields (currently
    D40 +0x38, the issued-unit count of the supplementary weapon).  A binding
    must name an integer offset and, when ``status == "mapped"``, an integer
    ``target_value``; an unmapped binding is ignored so the allocator preserves
    the source bytes and reports the field unresolved instead of guessing.
    """
    bindings: Dict[int, Dict[str, Any]] = {}
    for binding in request.get("field_bindings") or []:
        if not isinstance(binding, dict):
            raise AllocError("supplementary field bindings must be objects")
        offset = binding.get("offset_bytes")
        if type(offset) is not int or isinstance(offset, bool):
            raise AllocError("supplementary field binding has no integer offset_bytes")
        if offset == D40_SUPPLEMENTARY_SELECTOR_OFFSET:
            raise AllocError(
                "D40 +0x34 is the supplementary HeavyWeapon selector and is "
                "resolved from the primary owner's selector binding, never from "
                "a scalar field binding")
        if offset < 0 or offset > D40_PAYLOAD_BYTES - 4:
            raise AllocError(
                f"supplementary field binding offset {offset} is outside the "
                f"{D40_PAYLOAD_BYTES}-byte payload")
        if offset in bindings:
            raise AllocError(
                f"supplementary request repeats field binding offset {offset}")
        if binding.get("status") != "mapped":
            continue
        target = binding.get("target_value")
        if type(target) is not int or isinstance(target, bool):
            raise AllocError(
                f"mapped supplementary field binding at offset {offset} has no "
                "integer target_value")
        bindings[offset] = binding
    return bindings


def _primary_binding_rows(document: Dict[str, Any]) -> Dict[int, Dict[str, Any]]:
    """source primary row ordinal -> the producer's binding row."""
    if document.get("schema") != PRIMARY_BINDINGS_SCHEMA:
        raise AllocError(
            f"primary row bindings schema must be {PRIMARY_BINDINGS_SCHEMA!r}, got "
            f"{document.get('schema')!r}")
    rows: Dict[int, Dict[str, Any]] = {}
    for row in document.get("rows") or []:
        if not isinstance(row, dict):
            raise AllocError("primary binding rows must be objects")
        index = row.get("source_primary_index")
        if not isinstance(index, int) or isinstance(index, bool):
            continue
        rows[index] = row
    return rows


def _primary_selector_target(rows: Dict[int, Dict[str, Any]], ordinal: Any
                             ) -> Dict[str, Any]:
    """Host selector input for one resolved source primary row, or a typed reason.

    A native host row carries ``target_selector_input`` = its physical row
    ordinal with ``selector_reachability == "native_direct_payload"``, so that
    value is a legal keyed-resolver input.  A private primary row has
    ``target_selector_input == None`` and carries a reserved
    ``target_reference_value`` tag instead: the payload carrier holds that tag
    and the runtime selector resolver maps it to the physical row, so the
    physical ordinal is never written into a selector field.
    """
    if not isinstance(ordinal, int) or isinstance(ordinal, bool):
        return {"status": "NO_RESOLVED_SOURCE_PRIMARY_ROW", "target": None}
    row = rows.get(ordinal)
    if row is None:
        return {"status": "PRIMARY_BINDING_ROW_MISSING", "target": None,
                "source_primary_index": ordinal}
    resolution = row.get("resolution")
    target = row.get("target") or {}
    if resolution == "host_native_row":
        selector = target.get("target_selector_input", row.get("target_selector_input"))
        if isinstance(selector, int) and not isinstance(selector, bool):
            return {"status": "NATIVE_SELECTOR_TARGET", "target": selector,
                    "source_primary_index": ordinal,
                    "reachability": row.get("selector_reachability")}
        return {"status": "NATIVE_ROW_WITHOUT_SELECTOR_INPUT", "target": None,
                "source_primary_index": ordinal}
    if resolution == "private_row_complete":
        # A private row keeps ``target_selector_input == None``: the physical
        # ordinal is not a legal *input*.  The payload carrier holds the
        # reserved private reference tag (``target_reference_value``), which
        # the runtime selector resolver maps to the physical row before the
        # factory runs; ``requires_selector_resolver`` records that contract.
        # Writing the tag (not the physical ordinal) is what the primary
        # producer's class-1/D38 reference rule requires.
        reference_tag = row.get("target_reference_value")
        if type(reference_tag) is not int or reference_tag < 0:
            return {"status": "PRIVATE_ROW_WITHOUT_REFERENCE_TAG", "target": None,
                    "source_primary_index": ordinal,
                    "target_primary_ordinal": target.get("target_primary_ordinal"),
                    "requires_selector_resolver": row.get("requires_selector_resolver")}
        return {"status": "PRIVATE_REFERENCE_TAG_REQUIRES_SELECTOR_RESOLVER",
                "target": reference_tag,
                "source_primary_index": ordinal,
                "target_reference_value": reference_tag,
                "target_primary_ordinal": target.get("target_primary_ordinal"),
                "target_persistent_key": target.get("target_persistent_key"),
                "requires_selector_resolver": row.get("requires_selector_resolver"),
                "reachability": row.get("selector_reachability"),
                "rule": (
                    "the payload carrier holds the reserved private reference tag; "
                    "the runtime selector resolver maps it to the physical row, so the "
                    "physical ordinal is never written into a selector field")}
    return {"status": f"PRIMARY_ROW_{resolution or 'UNRESOLVED'}", "target": None,
            "source_primary_index": ordinal,
            "blocked_reasons": row.get("blocked_reasons")}


def _field_mappings(document: Dict[str, Any]) -> Dict[int, int]:
    """Read the typed cross-title D38 field-mapping interface.

    Only ``d38_equipment_id`` entries are consumed here: ``source_id`` ->
    ``target_id`` for D38 +0x28/+0x2C.  D40 fields are not identity mappings and
    are carried by the primary request producer's typed ``field_bindings``
    instead (see :func:`_supplementary_field_bindings`), so this document never
    carries a D40 entry.  Only entries with ``status == "mapped"`` and an
    integer target are used.
    """
    if document.get("schema") != FIELD_MAPPINGS_SCHEMA:
        raise AllocError(
            f"field mappings schema must be {FIELD_MAPPINGS_SCHEMA!r}, got "
            f"{document.get('schema')!r}")
    equipment: Dict[int, int] = {}
    for entry in document.get("entries") or []:
        if not isinstance(entry, dict):
            raise AllocError("field mapping entries must be objects")
        if entry.get("status") != "mapped":
            continue
        kind = entry.get("kind")
        target = entry.get("target_value", entry.get("target_id"))
        if type(target) is not int:
            raise AllocError(f"mapped field entry has no integer target: {entry!r}")
        if kind != "d38_equipment_id":
            raise AllocError(
                f"unknown field mapping kind {kind!r}; D40 fields belong to the "
                "primary request's typed field_bindings")
        source = entry.get("source_id", entry.get("source_value"))
        if type(source) is not int:
            raise AllocError("d38_equipment_id entry has no integer source id")
        equipment[source] = target
    return equipment


def _loader_profile_status(status: str) -> str:
    """Map the compiler status onto the loader's accepted profile vocabulary.

    ``pak_loader.cpp`` installs only ``ALLOCATED_COMPLETE_PROFILE_ROW``; it
    treats ``ALLOCATED_STRUCTURE_PENDING_APPEARANCE_ROWS`` and
    ``BLOCKED_UNRESOLVED_SELECTOR_RESULTS`` as producer-blocked rows and logs
    them without installing.  Any other string is a hard load error, so the
    precise compiler reason stays in ``producer_status``/``blocked_reason``
    while the emitted status is one of the three accepted values.
    """
    if status == "ALLOCATED_COMPLETE_PROFILE_ROW":
        return status
    if status == "ALLOCATED_PENDING_APPEARANCE_ROWS":
        return "ALLOCATED_STRUCTURE_PENDING_APPEARANCE_ROWS"
    return "BLOCKED_UNRESOLVED_SELECTOR_RESULTS"


def _appearance_target_map(document: Dict[str, Any]) -> Dict[int, Dict[str, Any]]:
    """Reads the appearance owner's per-result identity map into compiler targets.

    The identity is four separate values, not one number: the physical 0xFF0
    row index, the independent ``+0x04`` signed-WORD key, the ``+0x14C``
    variant and the profile result dword.  This uses the *same* resolver the
    profile stage uses (:func:`appearance_target_from_artifact`), so the
    allocator can never promote a row the appearance owner marked complete but
    not installable, nor a row whose key/result pair disagrees with the
    ``0x140 + (union - 59)`` code the loader writes.  A blocked result is
    never given a numeric stand-in.
    """
    if document.get("schema") != APPEARANCE_PRIVATE_ROWS_SCHEMA:
        raise AllocError(
            f"appearance private rows schema must be "
            f"{APPEARANCE_PRIVATE_ROWS_SCHEMA!r}, got {document.get('schema')!r}")
    entries = document.get("appearance_result_identity_map")
    if not isinstance(entries, list):
        raise AllocError("appearance private rows carry no appearance_result_identity_map")
    targets: Dict[int, Dict[str, Any]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise AllocError("appearance identity entries must be objects")
        source_result = entry.get("source_appearance_result_id")
        if type(source_result) is not int:
            raise AllocError("appearance identity entry has no integer source id")
        if source_result in targets:
            raise AllocError(f"appearance identity map repeats source result {source_result}")
        targets[source_result] = normalize_appearance_target(
            appearance_target_from_artifact(document, source_result))
    return targets


def _manual_appearance_targets(document: Dict[str, Any]) -> Dict[int, Dict[str, Any]]:
    raw_targets = document.get("targets")
    if not isinstance(raw_targets, dict):
        raise AllocError("appearance targets document carries no targets object")
    targets: Dict[int, Dict[str, Any]] = {}
    for key, value in raw_targets.items():
        try:
            source_result = int(key)
        except (TypeError, ValueError) as exc:
            raise AllocError(f"appearance target key {key!r} is not an integer") from exc
        if not isinstance(value, dict):
            raise AllocError(f"appearance target {key} is not an object")
        targets[source_result] = value
    return targets


def _d38_source_fields(raw: bytes) -> Dict[str, Any]:
    """Decode the D38 payload fields the analyzed consumers actually read.

    ``raw`` is the 0x38-byte read *from the payload start*; only the first 0x34
    bytes are this record.  payload+0x34 is the next record's index prefix and is
    not decoded as a field.
    """
    if len(raw) != D38_WINDOW_BYTES:
        raise AllocError(f"D38 consumer window is {len(raw)} bytes, expected 0x38")
    return {
        "payload_bytes": D38_PAYLOAD_BYTES,
        "selector": _u32(raw, D38_PRIMARY_SELECTOR_OFFSET),
        "gate_word_i16": struct.unpack_from("<h", raw, D38_GATE_WORD_OFFSET)[0],
        "grenade_slots": [
            {"row_index": _u32(raw, row), "count_i16": struct.unpack_from("<h", raw, count)[0],
             "row_index_offset": row, "count_offset": count}
            for row, count in D38_GRENADE_SLOTS],
        "ammo_pairs": [
            (struct.unpack_from("<I", raw, offset)[0],
             struct.unpack_from("<i", raw, offset + 4)[0])
            for offset in D38_PAIR_OFFSETS],
        "equipment_ids": [_u32(raw, offset) for offset in D38_EQUIPMENT_SLOTS],
        "support_record_id": _u32(raw, D38_SUPPORT_OFFSET),
        "unconsumed_overlap_dword": _u32(raw, D38_PAYLOAD_BYTES),
        "payload_hex": raw[:D38_PAYLOAD_BYTES].hex(),
    }


def _build_d38_row(source_raw: bytes,
                   d38_bindings: Dict[int, Dict[str, Any]],
                   *,
                   support_map: Dict[int, int] | None = None,
                   private_support_map: Dict[int, int] | None = None,
                   support_map_supplied: bool = False,
                   support_known_ids: Optional[set] = None,
                   support_evidence: Optional[Dict[int, Dict[str, Any]]] = None,
                   grenade_map: Dict[int, int] | None = None,
                   grenade_reference_map: Dict[int, int] | None = None,
                   equipment_map: Dict[int, int] | None = None,
                   primary_selector_target: Optional[int] = None,
                   primary_request: Optional[Dict[str, Any]] = None,
                   primary_selector_status: Optional[Dict[str, Any]] = None
                   ) -> Dict[str, Any]:
    """Translate one source D38 payload into a private host D38 payload candidate.

    Field rules (aio/tools/source_primary_weapon_requests.py FIELD_EVIDENCE):

    * +0x00 primary-table selector -- resolved through FUN_005BCB40.  The source
      value is title-local, so the host selector that resolves to the ported
      primary row must come from the primary owner's bindings; without it the
      field stays source-domain and the row is blocked (never copied as if the
      number meant the same weapon on the host).
    * +0x04 i16 gate -- identity: the whole d38 branch runs only when signed16 > 0
      in both titles.
    * +0x08/+0x0C and +0x10/+0x14 grenade row + count -- the row index is a CMBS
      Grenade-pool index translated through the approved exact-row crosswalk
      (``aio.grenade_crosswalk.v1``); zero is the proven "no grenade" case.  The
      i16 count is the named grenade quantity and stays.
    * +0x18/+0x1C and +0x20/+0x24 -- the two Ammo pairs.  Each nonzero packet id
      is translated through the (template, d38, pair-slot) HOST_RESOLVED binding;
      the i16 count stays as the source signed value.  Zero id terminates the
      native loop and is preserved.
    * +0x28/+0x2C equipment/charge ids -- never proven to be Ammo; zero preserved,
      a nonzero id is translated only through the typed field-mapping interface
      (``--field-mappings``), never by a same-number guess.
    * +0x30 Support id -- zero is the proven "no Support pair" sentinel; nonzero
      is a class-3 support/mortar profile row index in both titles (source row
      0x00A9D3B0/0x228, host row 0x00ADDBE0/0x150, view +0xE4).  A source row
      with a native equal takes that row from the approved crosswalk
      (``convert_cmbs_support_crosswalk.py``); a source row no host row equals
      carries ``0x4D000000|source_profile_id`` and the runtime mortar union
      rewrites it to the converted profile row this load assigned.  A source
      number is never installable: source Support 5 is the host's row 5,
      "l9a1 mortar".  When the supplied crosswalk is the typed document but has
      no entry for the id at all, that is an input inconsistency and raises;
      when it carries the id with a non-binding status the source bytes are kept
      and named unresolved, which the importer turns into a blocking
      ``SUPPORT_PRIVATE_ROW_UNRESOLVED_FIELDS`` gap before registration.
    * payload+0x34 -- NOT this record: it is the next physical row's index prefix
      (physical base 0x00B66CB0, stride 0x38).  Never written, never emitted.
    """
    source = _d38_source_fields(source_raw)
    target = bytearray(source_raw[:D38_PAYLOAD_BYTES])
    unresolved: List[Dict[str, Any]] = []
    field_initialization: List[Dict[str, Any]] = []

    selector = source["selector"]
    if selector == 0:
        field_initialization.append({
            "field": "primary_selector", "offset_bytes": D38_PRIMARY_SELECTOR_OFFSET,
            "status": "ZERO_SELECTOR_PRESERVED"})
    elif primary_selector_target is not None:
        struct.pack_into("<I", target, D38_PRIMARY_SELECTOR_OFFSET, primary_selector_target)
        field_initialization.append({
            "field": "primary_selector", "offset_bytes": D38_PRIMARY_SELECTOR_OFFSET,
            "status": "TYPED_PRIMARY_SELECTOR_TARGET",
            "source_selector": selector,
            "target_selector": primary_selector_target,
            "resolution": primary_selector_status,
            "requires_selector_resolver": (
                (primary_selector_status or {}).get("requires_selector_resolver")),
            "request": primary_request})
    else:
        unresolved.append({
            "field": "primary_selector",
            "offset_bytes": D38_PRIMARY_SELECTOR_OFFSET,
            "source_value": selector,
            "reason": ("the source primary selector resolves through FUN_005BCB40 in the "
                       "source primary table; the host selector that reaches the ported "
                       "primary row is required from the primary producer's bindings"),
            "primary_request": primary_request,
        })
        field_initialization.append({
            "field": "primary_selector", "offset_bytes": D38_PRIMARY_SELECTOR_OFFSET,
            "status": "SOURCE_BYTES_PRESERVED_UNRESOLVED",
            "request": primary_request})
    field_initialization.append({
        "field": "gate_word", "offset_bytes": D38_GATE_WORD_OFFSET,
        "status": "IDENTITY_COPY_PROVEN",
        "value_i16": source["gate_word_i16"],
        "note": "FUN_006BD420 0x006BD4B3 and FUN_006AA820 0x006AA935 read the same i16 gate in both titles"})

    for slot, grenade in enumerate(source["grenade_slots"]):
        row_index = grenade["row_index"]
        if row_index == 0:
            field_initialization.append({
                "field": f"grenade_slot[{slot}]", "offset_bytes": grenade["row_index_offset"],
                "status": "ZERO_ROW_PRESERVED"})
            continue
        target_row = (grenade_map or {}).get(row_index)
        if target_row is None:
            reference = (grenade_reference_map or {}).get(row_index)
            if reference is not None:
                struct.pack_into("<I", target, grenade["row_index_offset"], reference)
                field_initialization.append({
                    "field": f"grenade_slot[{slot}]",
                    "offset_bytes": grenade["row_index_offset"],
                    "status": "TYPED_GRENADE_RUNTIME_REFERENCE",
                    "source_row_index": row_index,
                    "reference": reference,
                    "count_i16": grenade["count_i16"],
                    "count_status": "COUNT_PRESERVED_AS_NAMED_GRENADE_QUANTITY",
                    "basis": (
                        "aio.cmx2.grenade-row-references.v1 appended entry; the tag "
                        f"{GRENADE_REFERENCE_BASE:#010x}|source_id is resolved to the global "
                        "Grenade union row after every pack is registered, never consumed as "
                        "a row index before that binding")})
                continue
            unresolved.append({
                "field": f"grenade_slot[{slot}]",
                "offset_bytes": grenade["row_index_offset"],
                "source_value": row_index,
                "count_i16": grenade["count_i16"],
                "reason": ("CMBS Grenade-pool row index (0x00A9B6D0/0x2C); the host grenade "
                           "row must come from the approved crosswalk "
                           "(db/derived/equipment/cmbs_to_cmsf2_grenade_crosswalk.json), "
                           "never a same-number guess"),
            })
            field_initialization.append({
                "field": f"grenade_slot[{slot}]", "offset_bytes": grenade["row_index_offset"],
                "status": "SOURCE_BYTES_PRESERVED_UNRESOLVED"})
            continue
        struct.pack_into("<I", target, grenade["row_index_offset"], target_row)
        field_initialization.append({
            "field": f"grenade_slot[{slot}]", "offset_bytes": grenade["row_index_offset"],
            "status": "TYPED_GRENADE_CROSSWALK_BINDING",
            "source_row_index": row_index,
            "target_row_index": target_row,
            "count_i16": grenade["count_i16"],
            "count_status": "COUNT_PRESERVED_AS_NAMED_GRENADE_QUANTITY",
            "basis": ("aio.grenade_crosswalk.v1 entry with mapping_status=mapped and an "
                      "integer host_id; the comparison covers the exact 0x2C row bytes "
                      "except the row ordinal and the title-local name index")})

    for slot, offset in enumerate(D38_PAIR_OFFSETS):
        packet_id, count = source["ammo_pairs"][slot]
        if packet_id == 0:
            field_initialization.append({
                "field": f"ammo_pair[{slot}]", "offset_bytes": offset,
                "status": "ZERO_PACKET_ID_PRESERVED"})
            continue
        binding = d38_bindings.get(slot)
        if binding is None or binding["source_packet_id"] != packet_id:
            unresolved.append({
                "field": f"ammo_pair[{slot}]",
                "offset_bytes": offset,
                "source_packet_id": packet_id,
                "base_count": count,
                "reason": "no HOST_RESOLVED binding for this (template, d38, pair) context",
            })
            field_initialization.append({
                "field": f"ammo_pair[{slot}]", "offset_bytes": offset,
                "status": "SOURCE_BYTES_PRESERVED_UNRESOLVED"})
            continue
        if binding.get("base_count") is not None and binding["base_count"] != count:
            unresolved.append({
                "field": f"ammo_pair[{slot}]",
                "offset_bytes": offset,
                "source_packet_id": packet_id,
                "base_count": count,
                "binding_base_count": binding["base_count"],
                "reason": "the binding count differs from this row's pair count",
            })
            field_initialization.append({
                "field": f"ammo_pair[{slot}]", "offset_bytes": offset,
                "status": "SOURCE_BYTES_PRESERVED_UNRESOLVED"})
            continue
        struct.pack_into("<I", target, offset, binding["target_packet_id"])
        field_initialization.append({
            "field": f"ammo_pair[{slot}]", "offset_bytes": offset,
            "status": "TYPED_AMMO_BINDING",
            "source_packet_id": packet_id,
            "target_packet_id": binding["target_packet_id"],
            "base_count": count})

    for slot, offset in enumerate(D38_EQUIPMENT_SLOTS):
        value = source["equipment_ids"][slot]
        if value == 0:
            field_initialization.append({
                "field": f"equipment_id[{slot}]", "offset_bytes": offset,
                "status": "ZERO_PRESERVED"})
            continue
        target_value = (equipment_map or {}).get(value)
        if target_value is None:
            unresolved.append({
                "field": f"equipment_id[{slot}]", "offset_bytes": offset,
                "source_value": value,
                "reason": ("CMBS equipment/charge id emitted by FUN_006BD100 0x006BD143 / "
                           "FUN_006AA820 0x006AAAF3; its full domain is not established, so "
                           "the id is only translated through an explicit typed mapping "
                           "document (--field-mappings), never by a same-number guess")})
            field_initialization.append({
                "field": f"equipment_id[{slot}]", "offset_bytes": offset,
                "status": "SOURCE_BYTES_PRESERVED_UNRESOLVED"})
            continue
        struct.pack_into("<I", target, offset, target_value)
        field_initialization.append({
            "field": f"equipment_id[{slot}]", "offset_bytes": offset,
            "status": "TYPED_EQUIPMENT_MAPPING",
            "source_value": value,
            "target_value": target_value})

    support_id = source["support_record_id"]
    if support_id == 0:
        field_initialization.append({
            "field": "support_record_id", "offset_bytes": D38_SUPPORT_OFFSET,
            "status": "ZERO_SUPPORT_SENTINEL_PROVEN"})
    elif private_support_map and support_id in private_support_map:
        reference = private_support_map[support_id]
        struct.pack_into("<I", target, D38_SUPPORT_OFFSET, reference)
        initialized = {
            "field": "support_record_id", "offset_bytes": D38_SUPPORT_OFFSET,
            "status": "TYPED_SUPPORT_PRIVATE_PROFILE_REFERENCE",
            "identity_domain": (
                "class-3 support/mortar profile row index; the converted row has "
                "no native equal, so the field carries the runtime reference tag"),
            "source_support_id": support_id,
            "profile_reference": f"0x{reference:08X}",
            "source_profile_id": reference & 0x00FFFFFF,
            "requires_runtime_binding": True,
            "binding_rule": (
                "MortarProfileUnion::BindD38PrivatePayload rewrites the tag to the "
                "union row this load assigned and refuses a tag whose profile was "
                "not prepared; the source number is never published"),
        }
        evidence = (support_evidence or {}).get(support_id)
        if evidence:
            initialized["crosswalk"] = evidence
        field_initialization.append(initialized)
    elif support_map and support_id in support_map:
        struct.pack_into("<I", target, D38_SUPPORT_OFFSET, support_map[support_id])
        initialized = {
            "field": "support_record_id", "offset_bytes": D38_SUPPORT_OFFSET,
            "status": "TYPED_SUPPORT_BINDING",
            "identity_domain": (
                "class-3 support/mortar profile row index (0x00A9D494/0x228 "
                "source view; 0x00ADDCC4/0x150 host view)"),
            "source_support_id": support_id,
            "target_support_id": support_map[support_id]}
        evidence = (support_evidence or {}).get(support_id)
        if evidence:
            initialized["crosswalk"] = evidence
        field_initialization.append(initialized)
    elif (support_map_supplied and support_known_ids is not None
          and support_id not in support_known_ids):
        # The typed crosswalk was supplied but does not even carry this id, so the
        # document and the source rows disagree; that is an input error, not an
        # unresolved semantic.
        raise AllocError(
            f"source Support id {support_id} has no entry in the supplied "
            f"{SUPPORT_CROSSWALK_SCHEMA} document; regenerate the crosswalk for "
            "these source rows")
    else:
        unresolved.append({
            "field": "support_record_id", "offset_bytes": D38_SUPPORT_OFFSET,
            "source_value": support_id,
            "reason": (
                "nonzero source Support id with no approved cross-title map"
                + ("; the supplied crosswalk carries the id but no binding (its "
                   "own status says the row is not converted), and the source "
                   "number is not installable: the host consumer would read an "
                   "unrelated class-3 row"
                   if support_map_supplied and support_known_ids is not None
                   and support_id in support_known_ids else ""))})
        field_initialization.append({
            "field": "support_record_id", "offset_bytes": D38_SUPPORT_OFFSET,
            "status": "SOURCE_BYTES_PRESERVED_UNRESOLVED"})

    payload = bytes(target)
    if len(payload) != D38_PAYLOAD_BYTES:
        raise AllocError("D38 payload assembly produced the wrong length")
    return {
        "payload": payload,
        "unresolved": unresolved,
        "field_initialization": field_initialization,
        "source_fields": source,
    }


def _host_d38_reuse(host: Any, candidate_payload: bytes) -> Optional[int]:
    """Return a host D38 row whose payload equals the fully translated candidate.

    The host table has the same shape: a 4-byte record index prefix followed by
    the 0x34-byte payload (``HostTables.weapon_set_row`` reads the 0x38 window
    from the row base, so the payload starts at +0x04).  Comparing a candidate
    payload against the host window's first bytes would compare prefixes, which is
    exactly the confusion the physical layout invites; the comparison is therefore
    payload-to-payload only.
    """
    if len(candidate_payload) != D38_PAYLOAD_BYTES:
        raise AllocError("D38 reuse candidate is not a 0x34-byte payload")
    for index in range(NATIVE_D38_ROWS_ENUMERATED):
        try:
            raw = host.weapon_set_row(index)
        except Exception:
            break
        if len(raw) != D38_WINDOW_BYTES:
            break
        if raw[4:4 + D38_PAYLOAD_BYTES] == candidate_payload:
            return index
    return None


def _complete_payloads(paths: List[Path]) -> Dict[Tuple[int, int], Dict[str, Any]]:
    payloads: Dict[Tuple[int, int], Dict[str, Any]] = {}
    for path in paths:
        document = _load_json(path, "complete D40 payload")
        projection = document.get("target_d40_payload_projection")
        if not isinstance(projection, dict):
            raise AllocError(f"{path} carries no target_d40_payload_projection")
        raw_hex = projection.get("raw_target_payload_hex")
        raw = _hex_bytes(raw_hex, f"{path} target D40 payload", D40_PAYLOAD_BYTES)
        template_id = document.get("source_template_id")
        d40_id = document.get("source_d40_id")
        if type(template_id) is not int or type(d40_id) is not int:
            raise AllocError(f"{path} does not name source_template_id/source_d40_id")
        scope = (template_id, d40_id)
        if scope in payloads:
            raise AllocError(f"complete payloads repeat scope {scope}")
        payloads[scope] = {
            "path": str(path),
            "raw": raw,
            "projection": projection,
            "source_window_hex": ((document.get("source_d40_consumer_window") or {})
                                  .get("raw_bytes_hex")),
        }
    return payloads


POOL_CREW_SOURCE_SCHEMA = "aio.cmx2.pool-crew-source-rows.v1"
# The reference kind ``source_crew_records._formation_slot_edges`` emits for a
# consumed type-tag 3 leaf (the same spelling as
# ``source_group_records.POOL_CREW_REFERENCE_KIND``).  A crew view reached only
# by direct type-tag 4 formation slots is a real crew view but not a pool crew
# row: the pool document emits a view for every crew index a constructed slot
# reaches, while a row exists only for the type-tag 3 consumer path.
POOL_CREW_REFERENCE_KIND = "formation_tag3_pool_crew_view"
# The direct reference kind the same scanner emits for a type-tag 4 formation
# slot leaf.  A view without a pool row must carry THIS kind: an unknown kind
# string is not evidence that the view is directly reachable, and merging it
# would invent a crew view the export never named.
DIRECT_CREW_REFERENCE_KIND = "formation_tag4_crew_view"
SPECIALIST_TEAM_REFERENCE_KIND = "specialist_teams_catalog_row"


def _normalise_crew_view_slots(slots: Any, label: str) -> List[Dict[str, int]]:
    """Occupied crew-view slots as ``{slot_index, crew_definition_row, seat_value}``.

    The export's crew view and the pool crew source document both describe the
    same 0x54 row's +0x04 window; only occupied seats participate in the
    comparison (a zero dword0 terminates the seat list).
    """
    if not isinstance(slots, list):
        raise AllocError(f"{label} carries no slots list")
    normalized: List[Dict[str, int]] = []
    for index, slot in enumerate(slots):
        if not isinstance(slot, dict):
            raise AllocError(f"{label} slot {index} is not an object")
        slot_index = slot.get("slot_index")
        crew_row = slot.get("crew_definition_row")
        seat_value = slot.get("seat_value")
        if any(type(value) is not int for value in (slot_index, crew_row, seat_value)):
            raise AllocError(
                f"{label} slot {index} needs integer slot_index/crew_definition_row/seat_value")
        if crew_row == 0:
            continue
        normalized.append({
            "slot_index": int(slot_index),
            "crew_definition_row": int(crew_row),
            "seat_value": int(seat_value),
        })
    return normalized


def _require_direct_crew_view_reference(view: Dict[str, Any], crew_id: int) -> None:
    """Refuses a rowless pool document view no direct formation slot reaches.

    ``source_crew_records`` emits a view for every crew index a constructed
    formation slot reaches and records the reference kinds on the view.  A view
    without a pool row is legitimate exactly when the type-tag 3 pool path did
    not reach it AND a direct type-tag 4 formation slot does reach it.  A view
    whose references include the pool path is a missing row, a view with no
    recorded reference is unreachable, and a view carrying only unknown kinds is
    not proven directly reachable either.
    """
    kinds = view.get("source_reference_kinds")
    if not isinstance(kinds, list) or not kinds:
        raise AllocError(
            f"pool crew view {crew_id} has no row in the same document and carries no "
            "source_reference_kinds; the view would not be reachable")
    if any(not isinstance(kind, str) or not kind for kind in kinds):
        raise AllocError(
            f"pool crew view {crew_id} carries a malformed source_reference_kind")
    if DIRECT_CREW_REFERENCE_KIND not in kinds and SPECIALIST_TEAM_REFERENCE_KIND not in kinds:
        raise AllocError(
            f"pool crew view {crew_id} has no row in the same document and is not "
            f"referenced by a {DIRECT_CREW_REFERENCE_KIND} or {SPECIALIST_TEAM_REFERENCE_KIND} "
            f"slot (recorded kinds: {sorted(kinds)})")
    if POOL_CREW_REFERENCE_KIND in kinds or view.get("conditional_pool_reference"):
        raise AllocError(
            f"pool crew view {crew_id} is reached by the type-tag 3 pool path but has no "
            "row in the same document; the row was not exported")


def pool_crew_view_templates(document: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Crew-view templates declared by an ``aio.cmx2.pool-crew-source-rows.v1`` document.

    Every declared pool crew row must carry its +0x04 window: the row is the
    authority for the slots, so a row without a view cannot be expanded and is
    refused rather than assumed empty.  The document also carries a view for
    every crew index a scanned formation slot reaches directly (type-tag 4);
    those views have no pool row by construction and are returned as ordinary
    crew-view templates, so one merged crew-view block still compares them
    slot-for-slot with the canonical export.  A view reached by the type-tag 3
    pool path without a row, or a view nobody references, is refused.  The
    returned shape matches ``crew_view_source.crew_templates`` for the fields
    the allocator reads.

    An empty ``rows`` list is the producer's legitimate "the requested
    formations construct no type-tag 3 pool slot" answer; its own summary then
    reports zero pool slots, zero rows and zero unresolved extractions.  That is
    a zero demand, not a missing input: it returns no pool row template (only
    the directly referenced crew views the same document declares) and leaves
    the export's own crew views untouched.  A document that still declares a
    pool slot, an unresolved extraction, or an unreachable view is refused.
    """
    if not isinstance(document, dict):
        raise AllocError("pool crew source rows must be a JSON object")
    schema = document.get("schema")
    if schema != POOL_CREW_SOURCE_SCHEMA:
        raise AllocError(
            f"pool crew source rows schema must be {POOL_CREW_SOURCE_SCHEMA!r}, "
            f"got {schema!r}")
    rows = document.get("rows")
    if not isinstance(rows, list):
        raise AllocError("pool crew source rows must carry a rows list")
    views = document.get("crew_views")
    if not isinstance(views, list):
        raise AllocError("pool crew source rows must carry a crew_views list")
    row_ids: List[int] = []
    for row in rows:
        if not isinstance(row, dict):
            raise AllocError("pool crew rows must be objects")
        crew_id = row.get("crew_template_id")
        if type(crew_id) is not int or crew_id <= 0:
            raise AllocError(f"pool crew row has no positive integer crew_template_id: {row!r}")
        row_ids.append(crew_id)
    row_id_set = set(row_ids)
    templates: List[Dict[str, Any]] = []
    seen: set = set()
    for view in views:
        if not isinstance(view, dict):
            raise AllocError("pool crew views must be objects")
        crew_id = view.get("source_crew_template_id")
        if type(crew_id) is not int or crew_id <= 0:
            raise AllocError("pool crew view has no positive integer source_crew_template_id")
        if crew_id in seen:
            raise AllocError(f"pool crew views repeat source crew template {crew_id}")
        token = view.get("token")
        if type(token) is not int or token <= 0 or token > 0xFFFF:
            raise AllocError(f"pool crew view {crew_id} carries no 16-bit nonzero token")
        normalized = _normalise_crew_view_slots(view.get("slots"), f"pool crew view {crew_id}")
        if not normalized:
            raise AllocError(
                f"pool crew view {crew_id} declares no occupied slot; a crew row with no seat "
                "cannot be converted")
        if crew_id not in row_id_set:
            _require_direct_crew_view_reference(view, crew_id)
        templates.append({
            "source_crew_template_id": crew_id,
            "token": token,
            "crew_view_va": view.get("crew_view_va"),
            "team_row_va": view.get("team_row_va"),
            "conditional_pool_reference": bool(view.get("conditional_pool_reference")),
            "crew_binding_status": view.get("crew_binding_status"),
            "host_mapping_status": view.get("host_mapping_status"),
            "source_reference_kinds": list(view.get("source_reference_kinds") or []),
            "slots": normalized,
        })
        seen.add(crew_id)
    if not row_ids:
        unresolved = document.get("unresolved")
        if not isinstance(unresolved, list):
            raise AllocError("pool crew source rows must carry an unresolved list")
        if unresolved:
            raise AllocError(
                f"pool crew source rows publish no row but carry {len(unresolved)} "
                "unresolved pool extraction(s); a real pool demand is not empty")
        summary = document.get("summary")
        if not isinstance(summary, dict):
            raise AllocError("pool crew source rows must carry a summary object")
        for key in ("pool_slot_count", "row_count", "unresolved_count"):
            if key not in summary:
                raise AllocError(f"pool crew summary carries no {key} counter")
            count = summary[key]
            if type(count) is not int:
                raise AllocError(
                    f"pool crew summary.{key} must be an integer, not "
                    f"{type(count).__name__}")
            if count != 0:
                raise AllocError(
                    f"pool crew source rows carry no row but summary.{key}={count}; "
                    "the requested pool slots were not exported")
        return templates
    missing = sorted(row_id_set - seen)
    if missing:
        raise AllocError(
            f"pool crew rows {missing} carry no crew view; the team's slots were not read")
    return templates


def _merge_crew_view_templates(crew_view: Dict[str, Any],
                               extra_templates: Optional[Sequence[Dict[str, Any]]]) -> Dict[str, Any]:
    """Add the pool crew source document's crew views to the export's block.

    A converted pool slot names a source team row the canonical export's
    squad/team graph never reaches, so its crew view is legitimately absent
    from ``crew_view_source``.  The typed pool crew source document carries the
    same +0x04 window (read by ``source_crew_records.py`` at the same
    coordinates), so it is merged here instead of being treated as a second
    team family: the row is still one 0x54 team row, reached through a pool
    slot.  The document's direct type-tag 4 views travel the same way; the
    export normally carries them already.  A view that already exists must
    agree slot-for-slot; the export stays authoritative when both name the
    same row.
    """
    if not extra_templates:
        return crew_view
    templates = list(crew_view.get("crew_templates") or [])
    if not isinstance(crew_view.get("crew_templates", []), list):
        raise AllocError("crew_view_source.crew_templates is not a list")
    by_id: Dict[int, Dict[str, Any]] = {}
    for template in templates:
        if not isinstance(template, dict):
            raise AllocError("crew_view_source.crew_templates entries must be objects")
        template_id = template.get("source_crew_template_id")
        if type(template_id) is not int:
            raise AllocError("crew_view_source.crew_templates entry has no integer id")
        by_id[template_id] = template
    merged_count = 0
    for index, extra in enumerate(extra_templates):
        if not isinstance(extra, dict):
            raise AllocError(f"pool crew view {index} is not an object")
        template_id = extra.get("source_crew_template_id")
        if type(template_id) is not int or template_id <= 0:
            raise AllocError(
                f"pool crew view {index} has no positive integer source_crew_template_id")
        normalized = _normalise_crew_view_slots(
            extra.get("slots"), f"pool crew view {template_id}")
        existing = by_id.get(template_id)
        if existing is not None:
            existing_slots = _normalise_crew_view_slots(
                existing.get("slots"), f"crew_view_source entry {template_id}")
            if existing_slots != normalized:
                raise AllocError(
                    f"pool crew view {template_id} disagrees with the canonical crew view for "
                    "the same source row; the two readers are not looking at one row")
            continue
        template = {
            "source_crew_template_id": template_id,
            "identity_domain": "CMBS team-row / crew-view index",
            "crew_view_va": extra.get("crew_view_va"),
            "token": extra.get("token"),
            "conditional_pool_reference": bool(extra.get("conditional_pool_reference")),
            "crew_binding_status": extra.get("crew_binding_status"),
            "host_mapping_status": extra.get("host_mapping_status"),
            "source_reference_kinds": list(extra.get("source_reference_kinds") or []),
            "slots": normalized,
            "source": "pool_crew_source_rows",
        }
        templates.append(template)
        by_id[template_id] = template
        merged_count += 1
    merged = dict(crew_view)
    merged["crew_templates"] = templates
    if merged_count:
        merged["pool_crew_view_merge"] = {
            "merged_template_ids": sorted(
                template["source_crew_template_id"] for template in templates
                if template.get("source") == "pool_crew_source_rows"),
            "merged_template_count": merged_count,
            "rule": (
                "pool crew source rows declare the +0x04 crew window of source team rows the "
                "canonical export's squad/team graph does not reach; they are merged into one "
                "crew-view block, never a second team table"),
        }
    return merged


def _crew_slot_contexts(crew_view: Dict[str, Any],
                        templates: Dict[int, Dict[str, Any]],
                        d40s: Dict[int, Dict[str, Any]],
                        bindings: Dict[Tuple[int, int, int], Dict[str, Any]],
                        allowed_template_ids: Optional[set] = None
                        ) -> Tuple[Dict[Tuple[int, int], Dict[str, Any]], List[Dict[str, Any]]]:
    """Crew-view contexts for the declared root scope only.

    ``crew_view`` is the export's whole captured team/crew view.  Without
    ``allowed_template_ids`` every team row in it is a context; a root-driven
    caller passes the closure's own team ids so a catalogue row the declared
    roots never reach contributes no private row, team binding or slot.
    """
    contexts: Dict[Tuple[int, int], Dict[str, Any]] = {}
    slots: List[Dict[str, Any]] = []
    for template in crew_view.get("crew_templates") or []:
        if not isinstance(template, dict):
            raise AllocError("crew view template entries must be objects")
        crew_template_id = template.get("source_crew_template_id")
        if type(crew_template_id) is not int:
            raise AllocError("crew view template has no integer id")
        if allowed_template_ids is not None and crew_template_id not in allowed_template_ids:
            continue
        for slot in template.get("slots") or []:
            crew_row = slot.get("crew_definition_row")
            if type(crew_row) is not int or crew_row == 0:
                continue
            record = templates.get(crew_row)
            if record is None:
                continue
            raw = _source_template_raw(record, crew_row)
            d40_id = _u32(raw, 0x10)
            d40_record = d40s.get(d40_id)
            if d40_record is None:
                continue
            d40_raw = _source_d40_raw(d40_record, d40_id)
            words = _d40_consumed_words(d40_raw)
            slot_bindings: Dict[int, Dict[str, Any]] = {}
            unresolved: List[Dict[str, Any]] = []
            private_slots: List[int] = []
            for word in words:
                if not word["packet_id_read"] or word["packet_id"] in (None, 0):
                    continue
                scope = (crew_row, d40_id, word["slot_index"])
                binding = bindings.get(scope)
                if binding is None or binding["source_packet_id"] != word["packet_id"]:
                    unresolved.append({
                        "request_slot": word["slot_index"],
                        "source_packet_id": word["packet_id"],
                        "count": word["count"],
                        "status": "NO_HOST_RESOLVED_BINDING",
                    })
                    continue
                slot_bindings[word["slot_index"]] = binding
                if binding["private_host_row"]:
                    private_slots.append(word["slot_index"])
            context = contexts.setdefault((crew_row, d40_id), {
                "source_template_id": crew_row,
                "source_d40_id": d40_id,
                "source_template_raw": raw,
                "source_d40_raw": d40_raw,
                "consumed_words": words,
                "bindings": {},
                "unresolved_bindings": [],
                "private_slots": [],
                "crew_template_slots": [],
            })
            context["bindings"].update(slot_bindings)
            context["unresolved_bindings"].extend(unresolved)
            context["private_slots"].extend(private_slots)
            context["crew_template_slots"].append({
                "source_crew_template_id": crew_template_id,
                "slot_index": slot.get("slot_index"),
                "seat_value": slot.get("seat_value"),
            })
            slots.append({
                "source_crew_template_id": crew_template_id,
                "slot_index": slot.get("slot_index"),
                "source_crew_definition_row": crew_row,
                "source_d40_id": d40_id,
            })
    return contexts, slots


def _build_d40_payload(context: Dict[str, Any],
                       smallarm_map: Dict[int, int],
                       complete: Optional[Dict[str, Any]],
                       smallarm_private: Optional[Dict[int, Dict[str, Any]]] = None,
                       class_targets: Optional[Dict[int, Dict[str, Any]]] = None,
                       supplementary_selector_target: Optional[int] = None,
                       supplementary_selector_status: Optional[Dict[str, Any]] = None,
                       supplementary_fields: Optional[Dict[int, Dict[str, Any]]] = None,
                       smallarm_union_rows: Optional[Dict[int, Dict[str, Any]]] = None
                       ) -> Dict[str, Any]:
    raw = context["source_d40_raw"]
    # The generic path starts from the exact source payload: a field with no
    # proven translation keeps its source bytes instead of being zeroed.  Only
    # proven fields are overwritten below; the row is emitted only when every
    # consumer-reached field has a proven mapping.
    target = bytearray(complete["raw"]) if complete is not None else bytearray(raw[:D40_PAYLOAD_BYTES])
    unresolved: List[Dict[str, Any]] = []
    pairs: List[Dict[str, Any]] = []
    field_initialization: List[Dict[str, Any]] = []
    smallarm_private = smallarm_private or {}
    class_targets = class_targets or {}

    read_slots = {word["slot_index"] for word in context["consumed_words"]}
    for slot in range(3):
        offset = slot * 8
        source_id = _u32(raw, offset)
        source_count = _i32(raw, offset + 4)
        binding = context["bindings"].get(slot)
        if slot not in read_slots:
            if source_id != 0 or source_count != 0:
                unresolved.append({
                    "field": f"ammo_request[{slot}]",
                    "offset_bytes": offset,
                    "source_packet_id": source_id,
                    "source_count": source_count,
                    "reason": (
                        "both consumers stop before this pair; nonzero terminator "
                        "bytes have no proven translation"),
                })
                field_initialization.append({
                    "field": f"ammo_request[{slot}]", "offset_bytes": offset,
                    "status": "SOURCE_BYTES_PRESERVED_UNRESOLVED"})
            else:
                field_initialization.append({
                    "field": f"ammo_request[{slot}]", "offset_bytes": offset,
                    "status": "ZERO_TERMINATOR_PRESERVED"})
            target_id = source_id
            target_count = source_count
        elif source_id == 0:
            target_id = 0
            target_count = source_count
            field_initialization.append({
                "field": f"ammo_request[{slot}]", "offset_bytes": offset,
                "status": "ZERO_PACKET_ID_PRESERVED"})
        elif binding is None or binding["source_packet_id"] != source_id:
            unresolved.append({
                "field": f"ammo_request[{slot}]",
                "offset_bytes": offset,
                "source_packet_id": source_id,
                "source_count": source_count,
                "reason": "no HOST_RESOLVED binding for this request context",
            })
            target_id = source_id
            target_count = source_count
            field_initialization.append({
                "field": f"ammo_request[{slot}]", "offset_bytes": offset,
                "status": "SOURCE_BYTES_PRESERVED_UNRESOLVED"})
        elif binding.get("base_count") is not None and binding["base_count"] != source_count:
            unresolved.append({
                "field": f"ammo_request[{slot}]",
                "offset_bytes": offset,
                "source_packet_id": source_id,
                "source_count": source_count,
                "binding_base_count": binding["base_count"],
                "reason": (
                    "the HOST_RESOLVED binding was approved for a different base "
                    "count; the context key includes the count"),
            })
            target_id = source_id
            target_count = source_count
            field_initialization.append({
                "field": f"ammo_request[{slot}]", "offset_bytes": offset,
                "status": "SOURCE_BYTES_PRESERVED_UNRESOLVED"})
        else:
            target_id = binding["host_ammo_id"]
            target_count = source_count
            field_initialization.append({
                "field": f"ammo_request[{slot}]", "offset_bytes": offset,
                "status": "TYPED_AMMO_BINDING",
                "source_packet_id": source_id,
                "target_packet_id": target_id,
                "base_count": target_count})
        if complete is None:
            struct.pack_into("<I", target, offset, target_id)
            struct.pack_into("<i", target, offset + 4, target_count)
        pairs.append({
            "slot": slot,
            "source_packet_id": source_id,
            "source_count": source_count,
            "ammo_id": target_id,
            "count": target_count,
            "binding": binding,
        })

    class_id = _u32(raw, 0x18)
    # Only the producer's own payload comparison approves a native row. A
    # caller-supplied alias (the old CALLER_APPROVED_NATIVE_REUSE path that mapped
    # source 2 onto host 3, i.e. AT4CS onto AT4) is not evidence of equivalence and
    # is refused here; the producer's union row is the alternative target.
    approved_class_statuses = {
        "PROVEN_NATIVE_EQUIVALENT",
        "PROVEN_NATIVE_IDENTITY",
        "PROVEN_NATIVE_IDENTITY_RECORDED_DIFFERENCES",
    }
    union_class_statuses = {
        "IDENTITY_ONLY_NATIVE_ROW_NOT_EQUIVALENT",
        "NO_IDENTITY_MATCH",
    }
    if class_id == 0:
        target_smallarm = 0
        field_initialization.append({
            "field": "smallarm_class_index", "offset_bytes": 0x18,
            "status": "ZERO_SENTINEL_PRESERVED"})
    else:
        class_target = class_targets.get(class_id)
        native_smallarm = (class_target or {}).get("native_smallarm_id")
        private_index = (class_target or {}).get("private_row_index")
        union_index = (class_target or {}).get("union_row_index")
        target_kind = (class_target or {}).get("target_kind")
        status = (class_target or {}).get("status")
        if class_target is None:
            target_smallarm = None
            unresolved.append({
                "field": "smallarm_class_index",
                "offset_bytes": 0x18,
                "source_value": class_id,
                "reason": (
                    "the fresh smallarm-record producer supplies no "
                    "d40_class_targets entry for this class id"),
            })
            field_initialization.append({
                "field": "smallarm_class_index", "offset_bytes": 0x18,
                "status": "SOURCE_BYTES_PRESERVED_UNRESOLVED"})
        elif status in approved_class_statuses and type(native_smallarm) is int:
            target_smallarm = native_smallarm
            field_initialization.append({
                "field": "smallarm_class_index", "offset_bytes": 0x18,
                "status": "TYPED_CLASS_TARGET",
                "source_class_id": class_id,
                "target_smallarm_id": native_smallarm,
                "class_target_status": status})
        elif (target_kind == "union" and type(union_index) is int
              and union_index >= NATIVE_SMALLARM_ROWS):
            # The producer assigned this source class a row in the shared
            # smallarm union (native rows 0..30, private rows from 31).  When
            # the same pack ships the union document, that row index is a real
            # target: the D40 +0x18 consumer indexes the installed union and
            # the runtime resolves the index uniformly, so the index is written
            # instead of leaving the field unresolved.
            union_row = (smallarm_union_rows or {}).get(union_index)
            if union_row is not None:
                target_smallarm = union_index
                field_initialization.append({
                    "field": "smallarm_class_index",
                    "offset_bytes": 0x18,
                    "status": "TYPED_UNION_CLASS_TARGET",
                    "source_class_id": class_id,
                    "target_smallarm_id": union_index,
                    "target_union_row_index": union_index,
                    "private_smallarm_row_index": private_index,
                    "private_smallarm_row_id": union_row.get("row_id"),
                    "class_target_status": status,
                    "resolution": (
                        "the pack installs this union row; the runtime resolves "
                        "the D40 +0x18 index through the shared smallarm union"),
                })
            else:
                target_smallarm = None
                unresolved.append({
                    "field": "smallarm_class_index",
                    "offset_bytes": 0x18,
                    "source_value": class_id,
                    "reason": (
                        "the class target is a smallarm union row produced by the "
                        "smallarm producer; the pack does not declare that union row "
                        "(data/smallarm_union.json), so D40 +0x18 cannot carry its "
                        "index"),
                    "class_target_status": status,
                    "union_row_index": union_index,
                    "private_smallarm_row_index": private_index,
                })
                field_initialization.append({
                    "field": "smallarm_class_index", "offset_bytes": 0x18,
                    "status": "UNION_ROW_TARGET_PENDING_PACK_UNION",
                    "union_row_index": union_index,
                    "private_smallarm_row_index": private_index})
        elif type(private_index) is int:
            target_smallarm = None
            unresolved.append({
                "field": "smallarm_class_index",
                "offset_bytes": 0x18,
                "source_value": class_id,
                "reason": (
                    "the class target is a private smallarm row with no declared "
                    "union index; the D40 consumer indexes the union, so the exact "
                    "row index is required"),
                "class_target_status": status,
                "private_smallarm_row_index": private_index,
                "private_smallarm_reference": (
                    f"0x{PRIVATE_SMALLARM_REFERENCE_BASE | private_index:08X}"),
            })
            field_initialization.append({
                "field": "smallarm_class_index", "offset_bytes": 0x18,
                "status": "SOURCE_BYTES_PRESERVED_UNRESOLVED",
                "private_smallarm_row_index": private_index})
        else:
            target_smallarm = None
            unresolved.append({
                "field": "smallarm_class_index",
                "offset_bytes": 0x18,
                "source_value": class_id,
                "candidate_native_smallarm_id": (
                    (class_target or {}).get("candidate_native_smallarm_id")),
                "reason": (
                    "the smallarm-record producer did not approve a native id "
                    "for this class; only a review candidate exists"),
                "class_target_status": status,
            })
            field_initialization.append({
                "field": "smallarm_class_index", "offset_bytes": 0x18,
                "status": "SOURCE_BYTES_PRESERVED_UNRESOLVED",
                "class_target_status": status})
    if complete is None:
        # An unresolved class keeps the exact source dword; the row is reported as
        # blocked, so this byte is evidence, never a host id.
        struct.pack_into("<I", target, 0x18,
                         target_smallarm if target_smallarm is not None else class_id)

    if complete is None:
        for field in D40_IDENTITY_COPY_FIELDS:
            offset = field["offset_bytes"]
            width = field["width_bytes"]
            field_initialization.append({
                "field": f"identity_copy_0x{offset:02X}",
                "offset_bytes": offset,
                "status": "IDENTITY_COPY_PROVEN",
                "source_site": field["source_site"],
                "host_site": field["host_site"]})
            # The source bytes are already in target; no write is needed.
        for offset in D40_KEYED_PAIR_FIELDS:
            value = _u32(raw, offset)
            if value == 0:
                field_initialization.append({
                    "field": ("supplementary_selector"
                              if offset == D40_SUPPLEMENTARY_SELECTOR_OFFSET
                              else "supplementary_weapon_units"),
                    "offset_bytes": offset,
                    "status": ("ZERO_SELECTOR_PRESERVED"
                               if offset == D40_SUPPLEMENTARY_SELECTOR_OFFSET
                               else "ZERO_VALUE_PRESERVED")})
                continue
            if offset == D40_SUPPLEMENTARY_SELECTOR_OFFSET and supplementary_selector_target is not None:
                struct.pack_into("<I", target, offset, supplementary_selector_target)
                field_initialization.append({
                    "field": "supplementary_selector", "offset_bytes": offset,
                    "status": "TYPED_SUPPLEMENTARY_SELECTOR_TARGET",
                    "source_selector": value,
                    "target_selector": supplementary_selector_target,
                    "resolution": supplementary_selector_status})
                continue
            typed_field = (supplementary_fields or {}).get(offset)
            if typed_field is not None:
                struct.pack_into("<I", target, offset, typed_field["target_value"])
                field_initialization.append({
                    "field": typed_field.get("field", f"field_0x{offset:02X}"),
                    "offset_bytes": offset,
                    "status": "TYPED_SUPPLEMENTARY_FIELD",
                    "source_value": value,
                    "target_value": typed_field["target_value"],
                    "mapping_kind": typed_field.get("mapping_kind"),
                    "identity_domain": typed_field.get("identity_domain"),
                    "consumers": typed_field.get("consumers"),
                })
                continue
            unresolved.append({
                "field": ("supplementary_selector"
                          if offset == D40_SUPPLEMENTARY_SELECTOR_OFFSET
                          else "supplementary_weapon_units"),
                "offset_bytes": offset,
                "source_value": value,
                "reason": (
                    "the D40 +0x34 field is a HeavyWeapon row-ordinal selector "
                    "consumed by the keyed resolver FUN_005BE870/FUN_005B6980, so "
                    "it is written only from the primary owner's typed binding "
                    "(a private row carries the reference tag the runtime "
                    "selector resolver maps to the assigned ordinal; the "
                    "persistent key at HeavyWeapon row +0x04 is a different "
                    "field read by FUN_005B7100).  D40 +0x38 is an i32 issued-"
                    "unit count consumed as the factory call's count argument; "
                    "it is written only from the request's typed field binding. "
                    "Neither nonzero value is copied as a same-number guess."),
                "supplementary_selector_resolution": (
                    supplementary_selector_status
                    if offset == D40_SUPPLEMENTARY_SELECTOR_OFFSET else None),
            })
            field_initialization.append({
                "field": f"keyed_pair_0x{offset:02X}", "offset_bytes": offset,
                "status": "SOURCE_BYTES_PRESERVED_UNRESOLVED"})

    if complete is not None:
        # Validate the complete payload against the context, not against itself.
        for slot, pair in enumerate(pairs):
            offset = slot * 8
            if _u32(target, offset) != pair["ammo_id"]:
                raise AllocError(
                    f"complete payload for template {context['source_template_id']} "
                    f"D40 {context['source_d40_id']} disagrees on pair {slot} id: "
                    f"{_u32(target, offset)} vs {pair['ammo_id']}")
            if _i32(target, offset + 4) != pair["count"]:
                raise AllocError(
                    f"complete payload for template {context['source_template_id']} "
                    f"D40 {context['source_d40_id']} disagrees on pair {slot} count")
        if _u32(target, 0x18) != target_smallarm:
            raise AllocError(
                f"complete payload for template {context['source_template_id']} "
                f"D40 {context['source_d40_id']} disagrees on +0x18 smallarm: "
                f"{_u32(target, 0x18)} vs {target_smallarm}")
        if unresolved:
            raise AllocError(
                f"complete payload for template {context['source_template_id']} "
                f"D40 {context['source_d40_id']} still has unresolved fields "
                f"{[item['field'] for item in unresolved]}")
        pairs = [dict(pair, target_source="complete_payload_projection")
                 for pair in pairs]

    return {
        "payload": bytes(target) if not unresolved else None,
        "partial_payload": bytes(target),
        "pairs": pairs,
        "unresolved": unresolved,
        "field_initialization": field_initialization,
    }


def _existing_crew_row_references(document: Dict[str, Any],
                                  private_references: set) -> Dict[str, Any]:
    if document.get("schema") != CREW_TEMPLATE_ROWS_SCHEMA:
        raise AllocError(
            f"crew template rows schema must be {CREW_TEMPLATE_ROWS_SCHEMA!r}, got "
            f"{document.get('schema')!r}")
    checked = 0
    native = 0
    private = 0
    invalid: List[Dict[str, Any]] = []
    for row in document.get("rows") or []:
        if not isinstance(row, dict):
            continue
        for value in row.get("slot_crew_definition") or []:
            if type(value) is not int:
                invalid.append({"source_crew_template_id": row.get("source_crew_template_id"),
                                "value": value, "reason": "not an integer"})
                continue
            checked += 1
            if value == 0:
                continue
            if value < NATIVE_CREW_DEFINITION_ROWS:
                native += 1
            elif value in private_references:
                private += 1
            else:
                invalid.append({"source_crew_template_id": row.get("source_crew_template_id"),
                                "value": value,
                                "reason": "neither a native row nor an allocated private row"})
    return {
        "checked_slot_values": checked,
        "native_row_values": native,
        "private_row_values": private,
        "invalid_references": invalid,
        "status": "OK" if not invalid else "INVALID_REFERENCE",
    }


def _allocate_crew_tokens(needed: List[Tuple[int, int]], templates: Dict[int, Dict[str, Any]],
                          host_tokens: set[int],
                          *,
                          host_exe: Optional[Path] = None,
                          identity_registry_path: Optional[Path] = None,
                          pack_id: Optional[str] = None) -> Tuple[Dict[int, int], Dict[int, Tuple[int, str]]]:
    """Allocate permanent pack-local 16-bit crew-definition tokens outside [0..16383] and native/source tokens."""
    source: Dict[int, int] = {}
    order: List[int] = []
    for key in needed:
        template_id = key[0]
        if template_id in source:
            continue
        source[template_id] = _u32(_source_template_raw(templates[template_id], template_id), 0x00)
        order.append(template_id)
    claimed = set(int(value) & 0xFFFF for value in host_tokens)
    source_set = {tok for tok in source.values() if 1 <= tok <= 0xFFFF}
    targets: Dict[int, Tuple[int, str]] = {}
    valid_ids: List[int] = []
    for template_id in order:
        token = source[template_id]
        if token > 0xFFFF:
            targets[template_id] = (0, "UNRESOLVED_SOURCE_TOKEN_EXCEEDS_16_BITS")
        else:
            valid_ids.append(template_id)
    if valid_ids:
        if identity_registry_path is not None:
            from pack_wire_identity import WireIdentityLedger  # noqa: E402
            ledger = WireIdentityLedger.load(identity_registry_path)
            allocated = ledger.allocate(
                "crew_definition",
                pack_id or "aio_cmbs_runtime",
                [str(tid) for tid in valid_ids],
                host_exe=host_exe,
                native_tokens=claimed,
                forbidden_tokens=source_set,
                commit=True,
                retire_missing=False,
            )
            ledger.save(identity_registry_path)
            for template_id in valid_ids:
                targets[template_id] = (
                    int(allocated[str(template_id)]),
                    "PACK_PERMANENT_TOKEN_ALLOCATED",
                )
        else:
            blocked = claimed | source_set
            cursor = 16384
            for template_id in valid_ids:
                while cursor in blocked or cursor == 0x8000:
                    cursor += 1
                if cursor > 0x7FFF:
                    raise AllocError("no free permanent crew-definition token remains in [16384, 32767]")
                targets[template_id] = (cursor, "PACK_PERMANENT_TOKEN_ALLOCATED")
                blocked.add(cursor)
                cursor += 1
    return source, targets


def _template_context_summary(context: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Condense one resolved root profile context for a private crew row.

    The context document is produced by
    ``convert_cmbs_personnel_profile.derive_template_profile_contexts``: it
    carries the definition-time selector inputs, the actual resolver output
    (``resolution``) and the appearance owner's target.  Only the fields the
    pack and the team producer need are copied; the full resolution stays in
    the root batch document.
    """
    if not isinstance(context, dict):
        return None
    resolution = context.get("resolution") or {}
    selection = resolution.get("selection") or {}
    dependencies = resolution.get("dependencies") or {}
    target = context.get("appearance_target") or dependencies.get("appearance_target")
    return {
        "source_profile_definition_index": context.get("source_profile_definition_index"),
        "resolution_status": context.get("resolution_status"),
        "selector_inputs": selection.get("selector_inputs"),
        "selection_path": selection.get("selection_path"),
        "selected_selector_index": selection.get("selected_selector_index"),
        "selected_source_appearance_result_id": context.get(
            "source_appearance_result_id",
            selection.get("selected_source_appearance_result_id")),
        "host_appearance_variant_index": dependencies.get("host_appearance_variant_index"),
        "appearance_target_status": context.get("appearance_target_status"),
        "appearance_target": target,
        "host_appearance_identity_status": context.get("host_appearance_identity_status"),
    }


def _normalise_template_contexts(document: Dict[str, Any]) -> Dict[int, Dict[str, Any]]:
    """Normalise an explicit root/template context document.

    Accepted shapes:

    * ``{"contexts": [{"template_id": N, ...}, ...]}``
    * ``{"contexts": {"N": {...}, ...}}``
    * a bare list of context objects.
    * a bare mapping of template id to context object.

    The context payload is carried opaquely; this allocator only needs the
    template id set and passes the context back to the profile resolver.  No
    global/default context is invented here: a template without an explicit
    entry remains unresolved.
    """
    raw = None
    if isinstance(document, list):
        raw = document
    elif isinstance(document, dict):
        raw = document.get("contexts", document)
    if isinstance(raw, dict):
        items = []
        for key, value in raw.items():
            if not isinstance(value, dict):
                raise AllocError(f"template context {key!r} is not an object")
            items.append(dict(value, template_id=value.get("template_id", key)))
    elif isinstance(raw, list):
        items = raw
    else:
        raise AllocError("template context document carries no contexts object or list")
    normalised: Dict[int, Dict[str, Any]] = {}
    for item in items:
        if not isinstance(item, dict):
            raise AllocError("template context entries must be objects")
        try:
            template_id = int(item.get("template_id"))
        except (TypeError, ValueError) as exc:
            raise AllocError("template context entry has no integer template_id") from exc
        if template_id in normalised:
            raise AllocError(f"template context repeats template {template_id}")
        normalised[template_id] = item
    return normalised


def _compiled_from_plan(entry: Dict[str, Any]) -> Dict[str, Any]:
    """Adapt one root-stage profile compilation record to the compiler output shape.

    The plan is produced by
    ``convert_cmbs_personnel_profile.compile_root_profile_rows`` from the
    references the declared roots actually resolve; its record already carries
    the exact dropped/not-referenced/blocked accounting.  Nothing is
    recalculated here, and a plan that declares a complete row without a
    full-size payload is rejected rather than repaired.
    """
    if not isinstance(entry, dict):
        raise AllocError("profile row plan entries must be objects")
    status = entry.get("status")
    if not isinstance(status, str):
        raise AllocError("profile row plan entry has no producer status")
    payload_hex = entry.get("payload_hex")
    payload: Optional[bytes] = None
    if status == "ALLOCATED_COMPLETE_PROFILE_ROW":
        if not isinstance(payload_hex, str):
            raise AllocError(
                "profile row plan declares a complete row without payload_hex")
        try:
            payload = bytes.fromhex(payload_hex)
        except ValueError as exc:
            raise AllocError(f"profile row plan payload is not hex: {exc}") from exc
        if len(payload) != PROFILE_BYTES:
            raise AllocError(
                f"profile row plan payload is {len(payload)} bytes, expected {PROFILE_BYTES}")
    elif payload_hex is not None:
        try:
            payload = bytes.fromhex(payload_hex)
        except ValueError as exc:
            raise AllocError(f"profile row plan payload is not hex: {exc}") from exc
    return {
        "status": status,
        "payload": payload,
        "payload_hex": payload.hex() if payload is not None else None,
        "source_profile_row_id": entry.get("source_profile_row_id"),
        "source_selector_entry_count": entry.get("source_selector_entry_count"),
        "selector_entry_count": entry.get("selector_entry_count", 0),
        "translated_entries": entry.get("translated_entries") or [],
        "dropped_entries": entry.get("dropped_entries") or [],
        "not_referenced_entries": entry.get("not_referenced_entries") or [],
        "blocked_entries": entry.get("blocked_entries") or [],
        "pending_entries": entry.get("pending_entries") or [],
        "required_results": entry.get("required_results"),
        "selector_scope": entry.get("selector_scope"),
    }


def build_document(source_fields_path: Optional[Path],
                   packet_bindings_path: Optional[Path],
                   host_exe: Path,
                   role_bindings_path: Path,
                   *,
                   source_fields_document: Optional[Dict[str, Any]] = None,
                   packet_bindings_document: Optional[Dict[str, Any]] = None,
                   smallarm_aliases_path: Optional[Path] = None,
                   smallarm_union_path: Optional[Path] = None,
                   smallarm_union_document: Optional[Dict[str, Any]] = None,
                   complete_payload_paths: Optional[List[Path]] = None,
                   appearance_private_rows_path: Optional[Path] = None,
                   appearance_targets_path: Optional[Path] = None,
                   crew_template_rows_path: Optional[Path] = None,
                   source_country_scope: Optional[int] = None,
                   template_ids: Optional[Iterable[int]] = None,
                   template_contexts: Optional[Dict[str, Any]] = None,
                   profile_row_plan: Optional[Dict[str, Any]] = None,
                   support_map_path: Optional[Path] = None,
                   primary_requests_path: Optional[Path] = None,
                   primary_requests_document: Optional[Dict[str, Any]] = None,
                   primary_bindings_path: Optional[Path] = None,
                   primary_bindings_document: Optional[Dict[str, Any]] = None,
                   grenade_crosswalk_path: Optional[Path] = None,
                   grenade_crosswalk_document: Optional[Dict[str, Any]] = None,
                   grenade_references_path: Optional[Path] = None,
                   grenade_references_document: Optional[Dict[str, Any]] = None,
                   field_mappings_path: Optional[Path] = None,
                   field_mappings_document: Optional[Dict[str, Any]] = None,
                   crew_view_template_ids: Optional[Iterable[int]] = None,
                   crew_view_templates: Optional[Sequence[Dict[str, Any]]] = None,
                   identity_registry_path: Optional[Path] = None,
                   pack_id: Optional[str] = None
                   ) -> Dict[str, Any]:
    """Allocate every private personnel row the declared roots actually need.

    ``source_fields_document``/``packet_bindings_document`` accept an
    already-parsed document so one caller (the root batch helper) can load the
    117MB canonical export exactly once and feed both the packet-binding
    resolver and this allocator from the same parse.  The path arguments stay
    supported for the standalone CLI.

    ``primary_requests_document``/``primary_bindings_document`` are the
    primary owner's typed selector evidence: a D38 +0x00 or D40 +0x34 selector
    is only rewritten to a host value when the request resolves a source
    primary row and the binding row maps it to a native row whose
    ``target_selector_input`` is a legal keyed-resolver input.  A private
    primary row requires the runtime selector resolver, so the loader carries
    the binding's ``target_reference_value`` tag (never an unproven number and
    never the row's persistent key).  The same request document carries the
    producer's typed non-selector D40 field bindings (``field_bindings``);
    D40 +0x38 is one of those, an i32 issued-unit count.

    ``grenade_crosswalk_document`` translates the D38 +0x08/+0x10 grenade row
    indices through the approved exact-row crosswalk. ``field_mappings_document``
    is the typed interface for D38 +0x28/+0x2C equipment ids (``d38_equipment_id``
    entries); it carries no D40 entry.

    ``crew_view_templates`` supplies the crew views declared by
    ``aio.cmx2.pool-crew-source-rows.v1`` (see
    :func:`pool_crew_view_templates`): the converted pool slot's team row and
    the direct type-tag 4 crew views the same scan reached.  Those rows are the
    same 0x54 team rows the export's crew view carries; the export's squad/team
    graph may never reach them, so they are merged into one crew-view block and
    their crew-definition slices take the same private-row path.

    ``profile_row_plan`` is the root stage's reference-driven compilation
    (``convert_cmbs_personnel_profile.compile_root_profile_rows``).  When a
    source profile row is present there, its payload and per-entry dropped /
    blocked accounting are used verbatim instead of recompiling the whole
    captured row; rows absent from the plan keep the direct compilation path so
    the standalone CLI still works.
    """
    if source_fields_document is None:
        if source_fields_path is None:
            raise AllocError("source_fields path or document is required")
        source_document = _load_json(source_fields_path, "source fields document")
        source_fields_reference = str(source_fields_path)
    else:
        source_document = source_fields_document
        source_fields_reference = (str(source_fields_path)
                                   if source_fields_path is not None
                                   else "<in-memory source fields document>")
    if packet_bindings_document is None:
        if packet_bindings_path is None:
            raise AllocError("packet_bindings path or document is required")
        packet_bindings_document = _load_json(packet_bindings_path, "packet bindings")
        packet_bindings_reference = str(packet_bindings_path)
    else:
        packet_bindings_reference = (str(packet_bindings_path)
                                     if packet_bindings_path is not None
                                     else "<in-memory packet bindings document>")
    families = _records_by_family(source_document)
    templates = _index(families.get("personnel_soldier_template") or [],
                       "personnel_soldier_template")
    d40s = _index(families.get("personnel_weapon_definition_40") or [],
                  "personnel_weapon_definition_40")
    d38s = _index(families.get("personnel_weapon_definition_38") or [],
                  "personnel_weapon_definition_38")
    profiles = _index(families.get("personnel_profile_definition") or [],
                      "personnel_profile_definition")
    crew_view = source_document.get("crew_view_source")
    if not isinstance(crew_view, dict):
        raise AllocError("source fields document carries no crew_view_source block")
    crew_view = _merge_crew_view_templates(crew_view, crew_view_templates)
    bindings = _binding_map(packet_bindings_document)
    from personnel_packet_bindings import d38_loader_view  # local import, no cycle
    d38_bindings = d38_loader_view(packet_bindings_document)
    role_map = _role_map(_load_json(role_bindings_path, "role bindings"))
    smallarm_private: Dict[int, Dict[str, Any]] = {}
    smallarm_class_targets: Dict[int, Dict[str, Any]] = {}
    smallarm_aliases_document: Optional[Dict[str, Any]] = None
    if smallarm_aliases_path is not None:
        smallarm_aliases_document = _load_json(smallarm_aliases_path,
                                               "smallarm aliases")
        smallarm_map, smallarm_private, smallarm_class_targets = _smallarm_map(
            smallarm_aliases_document)
    else:
        smallarm_map = {}
    if smallarm_union_document is None and smallarm_union_path is not None:
        smallarm_union_document = _load_json(smallarm_union_path,
                                             "smallarm union rows")
    if smallarm_union_document is None and smallarm_aliases_path is not None:
        # The smallarm-record producer emits the union block it will install
        # (``pack_contract``) inside its own output; when the pack's
        # ``smallarm_union.json`` is not supplied separately, that declaration is
        # the same producer's contract and is used verbatim.
        embedded = smallarm_aliases_document.get("pack_contract")
        if isinstance(embedded, dict) and embedded.get("schema") == SMALLARM_UNION_SCHEMA:
            smallarm_union_document = embedded
    smallarm_union_rows: Dict[int, Dict[str, Any]] = (
        _smallarm_union_rows(smallarm_union_document)
        if smallarm_union_document is not None else {})
    support_map: Dict[int, int] = {}
    private_support_map: Dict[int, int] = {}
    support_evidence: Dict[int, Dict[str, Any]] = {}
    support_known_ids: Optional[set] = None
    support_map_supplied = support_map_path is not None
    if support_map_path is not None:
        support_map, private_support_map, support_evidence, support_known_ids = \
            _support_map(_load_json(support_map_path, "support map"))
    if grenade_crosswalk_document is None and grenade_crosswalk_path is not None:
        grenade_crosswalk_document = _load_json(grenade_crosswalk_path,
                                                "grenade crosswalk")
    grenade_map = (_grenade_map(grenade_crosswalk_document)
                   if grenade_crosswalk_document is not None else {})
    if grenade_references_document is None and grenade_references_path is not None:
        grenade_references_document = _load_json(grenade_references_path,
                                                 "grenade row references")
    grenade_reference_map = (_grenade_reference_map(grenade_references_document)
                             if grenade_references_document is not None else {})
    if field_mappings_document is None and field_mappings_path is not None:
        field_mappings_document = _load_json(field_mappings_path, "field mappings")
    if field_mappings_document is not None:
        equipment_field_map = _field_mappings(field_mappings_document)
    else:
        equipment_field_map = {}
    if primary_requests_document is None and primary_requests_path is not None:
        primary_requests_document = _load_json(primary_requests_path,
                                               "primary weapon requests")
    if primary_bindings_document is None and primary_bindings_path is not None:
        primary_bindings_document = _load_json(primary_bindings_path,
                                               "primary row bindings")
    primary_requests: Dict[Tuple[int, int], Dict[str, Any]] = {}
    supplementary_requests: Dict[Tuple[int, int], Dict[str, Any]] = {}
    if primary_requests_document is not None:
        primary_requests = _primary_request_index(primary_requests_document)
        supplementary_requests = _supplementary_request_index(primary_requests_document)
    primary_rows = (_primary_binding_rows(primary_bindings_document)
                    if primary_bindings_document is not None else {})
    primary_selector_targets: Dict[Tuple[int, int], Optional[int]] = {}
    primary_selector_resolutions: Dict[Tuple[int, int], Dict[str, Any]] = {}
    for request_key, request in primary_requests.items():
        resolved = (request.get("selector_resolution") or {}).get(
            "resolved_primary_row_index")
        resolution = _primary_selector_target(primary_rows, resolved)
        primary_selector_resolutions[request_key] = resolution
        primary_selector_targets[request_key] = resolution.get("target")
    supplementary_selector_targets: Dict[Tuple[int, int], Optional[int]] = {}
    supplementary_selector_resolutions: Dict[Tuple[int, int], Dict[str, Any]] = {}
    supplementary_field_map: Dict[Tuple[int, int], Dict[int, Dict[str, Any]]] = {}
    for request_key, request in supplementary_requests.items():
        resolved = (request.get("selector_resolution") or {}).get(
            "resolved_primary_row_index")
        resolution = _primary_selector_target(primary_rows, resolved)
        supplementary_selector_resolutions[request_key] = resolution
        supplementary_selector_targets[request_key] = resolution.get("target")
        supplementary_field_map[request_key] = _supplementary_field_bindings(request)
    complete = _complete_payloads(complete_payload_paths or [])
    appearance_targets: Dict[int, Dict[str, Any]] = {}
    appearance_document: Optional[Dict[str, Any]] = None
    if appearance_private_rows_path is not None:
        appearance_document = _load_json(appearance_private_rows_path,
                                         "appearance private rows")
        appearance_targets.update(_appearance_target_map(appearance_document))
    if appearance_targets_path is not None:
        appearance_targets.update(_manual_appearance_targets(
            _load_json(appearance_targets_path, "appearance targets")))
    planned_profile_rows: Dict[str, Any] = {}
    if profile_row_plan is not None:
        if (not isinstance(profile_row_plan, dict)
                or not isinstance(profile_row_plan.get("rows"), dict)):
            raise AllocError("profile row plan must be a document with a rows object")
        planned_profile_rows = profile_row_plan["rows"]

    allowed_crew_view_templates = (
        {int(value) for value in crew_view_template_ids}
        if crew_view_template_ids is not None else None)
    contexts, slot_records = _crew_slot_contexts(
        crew_view, templates, d40s, bindings,
        allowed_template_ids=allowed_crew_view_templates)
    # Root-driven template contexts: seed one private-row context per closure
    # soldier template, independent of crew-template slots.  The template's own
    # +0x08 profile and +0x10 equipment fields are the context keys.
    root_template_ids: List[int] = sorted({int(value) for value in (template_ids or [])})
    normalized_contexts: Dict[int, Dict[str, Any]] = {}
    if template_contexts is not None:
        normalized_contexts = _normalise_template_contexts(template_contexts)
        for key in normalized_contexts:
            if key not in root_template_ids:
                root_template_ids.append(key)
        root_template_ids.sort()
    template_context_gaps: List[Dict[str, Any]] = []
    for template_id in root_template_ids:
        record = templates.get(template_id)
        if record is None:
            template_context_gaps.append({
                "template_id": template_id,
                "reason_code": "SOURCE_SOLDIER_TEMPLATE_ROW_MISSING",
            })
            continue
        raw = _source_template_raw(record, template_id)
        d40_id = _u32(raw, 0x10)
        d40_record = d40s.get(d40_id)
        if d40_record is None:
            template_context_gaps.append({
                "template_id": template_id,
                "source_d40_id": d40_id,
                "reason_code": "SOURCE_D40_ROW_MISSING",
            })
            continue
        d40_raw = _source_d40_raw(d40_record, d40_id)
        words = _d40_consumed_words(d40_raw)
        context = contexts.setdefault((template_id, d40_id), {
            "source_template_id": template_id,
            "source_d40_id": d40_id,
            "source_template_raw": raw,
            "source_d40_raw": d40_raw,
            "consumed_words": words,
            "bindings": {},
            "unresolved_bindings": [],
            "private_slots": [],
            "crew_template_slots": [],
            "root_template": False,
        })
        context["root_template"] = True
        for word in words:
            if not word["packet_id_read"] or word["packet_id"] in (None, 0):
                continue
            scope = (template_id, d40_id, word["slot_index"])
            binding = bindings.get(scope)
            if binding is None or binding["source_packet_id"] != word["packet_id"]:
                gap = {
                    "request_slot": word["slot_index"],
                    "source_packet_id": word["packet_id"],
                    "count": word["count"],
                    "status": "NO_HOST_RESOLVED_BINDING",
                }
                if gap not in context["unresolved_bindings"]:
                    context["unresolved_bindings"].append(gap)
                continue
            context["bindings"][word["slot_index"]] = binding
            if binding["private_host_row"] and word["slot_index"] not in context["private_slots"]:
                context["private_slots"].append(word["slot_index"])
    # A converted soldier template with a complete 60-byte projection is a
    # private-row context even when no crew-template slot references it yet.
    for (template_id, d40_id), entry in complete.items():
        if template_id not in templates or d40_id not in d40s:
            raise AllocError(
                f"complete payload context ({template_id}, {d40_id}) is absent "
                "from the source fields export")
        contexts.setdefault((template_id, d40_id), {
            "source_template_id": template_id,
            "source_d40_id": d40_id,
            "source_template_raw": _source_template_raw(templates[template_id], template_id),
            "source_d40_raw": _source_d40_raw(d40s[d40_id], d40_id),
            "consumed_words": _d40_consumed_words(_source_d40_raw(d40s[d40_id], d40_id)),
            "bindings": {},
            "unresolved_bindings": [],
            "private_slots": [],
            "crew_template_slots": [],
            "root_template": False,
        })

    # Contexts that need a private row: an explicit root template, at least one
    # private Ammo binding, or an explicit complete payload conversion.
    needed = []
    for key, context in contexts.items():
        if key[0] in root_template_ids:
            needed.append(key)
        elif context["private_slots"]:
            needed.append(key)
        elif key in complete:
            needed.append(key)
    needed.sort()

    d40_rows: List[Dict[str, Any]] = []
    d40_by_context: Dict[Tuple[int, int], Dict[str, Any]] = {}
    for ordinal, key in enumerate(needed):
        context = contexts[key]
        complete_entry = complete.get(key)
        built = _build_d40_payload(context, smallarm_map, complete_entry,
                                   smallarm_private, smallarm_class_targets,
                                   supplementary_selector_target=(
                                       supplementary_selector_targets.get(key)),
                                   supplementary_selector_status=(
                                       supplementary_selector_resolutions.get(key)),
                                   supplementary_fields=(
                                       supplementary_field_map.get(key) or {}),
                                   smallarm_union_rows=smallarm_union_rows)
        template_raw = context["source_template_raw"]
        row = {
            "descriptor_ordinal": ordinal,
            "reference": f"0x{PRIVATE_D40_REFERENCE_BASE | ordinal:08X}",
            "expected_union_index": NATIVE_D40_ROWS + ordinal,
            "source_template_id": key[0],
            "source_d40_id": key[1],
            "source_d40_consumer_address": None,
            "payload_length_bytes": D40_PAYLOAD_BYTES,
            "payload_hex": built["payload"].hex() if built["payload"] is not None else None,
            "packet_pairs": built["pairs"],
            "role_index": _u32(template_raw, 0x04),
            "profile_definition_index": _u32(template_raw, 0x08),
            "source_weapon_set_id": _u32(template_raw, 0x0C),
            "source_d40_window_hex": context["source_d40_raw"].hex(),
            "source_d40_payload_hex": context["source_d40_raw"][:D40_PAYLOAD_BYTES].hex(),
            "source_d40_adjacent_dword": _u32(context["source_d40_raw"], D40_PAYLOAD_BYTES),
            "unresolved_fields": built["unresolved"],
            "status": ("ALLOCATED_COMPLETE_PAYLOAD" if built["payload"] is not None
                       else "BLOCKED_UNRESOLVED_FIELDS"),
            "runtime_ready": False,
            "consumer_references": [],
            "evidence": {
                "row_layout": (
                    "0x3C-byte payload at the class-B consumer base; +0x00 is the "
                    "first (ammo id, count) pair; the 64-byte consumer window adds "
                    "the next row's first dword at +0x3C"),
                "payload_source": ("complete_payload_projection" if complete_entry
                                   else "context_scoped_pair_and_zero_tail_projection"),
                "native_consumers": D40_CONSUMER_EVIDENCE,
            },
        }
        if complete_entry is not None:
            row["complete_payload_projection_ref"] = complete_entry["path"]
            row["complete_payload_projection_status"] = (
                complete_entry["projection"].get("status"))
            row["source_d40_window_hex"] = complete_entry.get("source_window_hex") or row["source_d40_window_hex"]
        d40_by_context[key] = row
        d40_rows.append(row)

    # Profile rows: one per distinct source profile index used by a private
    # crew-definition row.  The payload keeps the source selector structure and
    # replaces each result dword with a native index or a typed private ref.
    used_profiles: List[int] = []
    for key in needed:
        raw = contexts[key]["source_template_raw"]
        profile_id = _u32(raw, 0x08)
        if profile_id not in used_profiles:
            used_profiles.append(profile_id)
    used_profiles.sort()
    profile_template_contexts: Dict[int, Dict[str, Any]] = {}
    for key in needed:
        template_id = key[0]
        profile_id = _u32(contexts[key]["source_template_raw"], 0x08)
        summary = _template_context_summary(normalized_contexts.get(template_id))
        if summary is None:
            continue
        profile_template_contexts.setdefault(profile_id, {})[str(template_id)] = summary
    profile_rows: List[Dict[str, Any]] = []
    profile_by_source: Dict[int, Dict[str, Any]] = {}
    appearance_requirements: Dict[int, Dict[str, Any]] = {}
    for ordinal, profile_id in enumerate(used_profiles):
        record = profiles.get(profile_id)
        if record is None:
            raise AllocError(
                f"source profile {profile_id} is absent from the personnel_profile_definition family")
        raw = _hex_bytes(record.get("raw_bytes"), f"personnel_profile_definition[{profile_id}]",
                         PROFILE_BYTES)
        planned = planned_profile_rows.get(str(profile_id))
        if planned is not None:
            plan_scope = (planned.get("selector_scope") or {}).get(
                "source_country_descriptor_index")
            if plan_scope != source_country_scope:
                raise AllocError(
                    f"profile row plan for source profile {profile_id} was compiled "
                    f"for country scope {plan_scope}, not the declared "
                    f"{source_country_scope}")
            planned_source = planned.get("source_profile_row_id")
            if planned_source is not None and planned_source != profile_id:
                raise AllocError(
                    f"profile row plan entry {planned_source} does not match requested "
                    f"source profile {profile_id}")
            compiled = _compiled_from_plan(planned)
            compilation_source = "root_reference_compilation"
        else:
            compiled = compile_private_profile_row(
                raw, source_profile_row_id=profile_id,
                appearance_targets=appearance_targets,
                source_country_scope=source_country_scope)
            compilation_source = "allocator_whole_row_compilation"
        results = compiled["translated_entries"]
        blocked_results = compiled["blocked_entries"]
        pending_results = compiled["pending_entries"]
        dropped_results = compiled["dropped_entries"]
        for result in results + blocked_results + pending_results:
            source_result = result["source_appearance_result_id"]
            entry = appearance_requirements.setdefault(
                source_result, {
                    "source_appearance_result_id": source_result,
                    "target": appearance_targets.get(source_result),
                    "required_by_profile_rows": [],
                    "status": result.get("status") or result.get("reason"),
                })
            entry["required_by_profile_rows"].append({
                "source_profile_row_id": profile_id,
                "selector_index": result.get("selector_index", result.get("source_selector_index")),
            })
        profile_status = compiled["status"]
        payload = compiled["payload"]
        profile_payload_hex = (
            payload.hex() if (payload is not None
                              and profile_status == "ALLOCATED_COMPLETE_PROFILE_ROW")
            else None)
        row = {
            "descriptor_ordinal": ordinal,
            "reference": f"0x{PRIVATE_PROFILE_REFERENCE_BASE | ordinal:08X}",
            "expected_union_index": NATIVE_PROFILE_ROWS + ordinal,
            "source_profile_row_id": profile_id,
            "source_profile_address": record.get("raw_va"),
            "source_profile_raw_hex": raw.hex(),
            "payload_length_bytes": PROFILE_BYTES,
            "payload_hex": profile_payload_hex,
            "selector_entry_stride_bytes": PROFILE_SELECTOR_STRIDE,
            "selector_result_offset_bytes": PROFILE_SELECTOR_OFFSET,
            "source_selector_entry_count": compiled["source_selector_entry_count"],
            "selector_entry_count": compiled["selector_entry_count"],
            "selector_results": results,
            "dropped_selector_entries": dropped_results,
            "selector_scope": compiled["selector_scope"],
            "target_result_encoding": (
                "native host FF0 row index 0..58 or private result 0x140+k; "
                "k is the appearance row's position in the appearance artifact; "
                "0x45000000 tags are not emitted as complete rows"),
            "pending_appearance_row_count": len(pending_results),
            "blocked_selector_results": blocked_results,
            "not_referenced_selector_entries": compiled.get("not_referenced_entries") or [],
            "compilation_source": compilation_source,
            "required_results": compiled.get("required_results"),
            "required_by_root_templates": (
                planned.get("required_by_templates") if planned is not None else []),
            "producer_status": profile_status,
            "blocked_reason": (None if profile_status == "ALLOCATED_COMPLETE_PROFILE_ROW"
                               else profile_status),
            "status": _loader_profile_status(profile_status),
            "root_profile_contexts": profile_template_contexts.get(profile_id) or {},
            "runtime_ready": False,
            "consumer_references": [
                {
                    "kind": "crew_definition_row",
                    "field_offset_bytes": 0x0C,
                    "reference": f"0x{PRIVATE_PROFILE_REFERENCE_BASE | ordinal:08X}",
                }
            ],
            "evidence": {
                "selector_layout": (
                    "prefix DWORD at +0x00 (not read), result at +0x04+i*0x14, "
                    "first +0x08, second +0x0C, fourth +0x10, third +0x14"),
                "predicate_translation": (
                    "first wildcard 3 -> 8, second wildcard 10 -> 16, zero third/fourth "
                    "wildcards preserved; entries outside the declared source country "
                    "scope are dropped and recorded, never reindexed to host 1/2/3"),
                "native_consumers": PROFILE_CONSUMER_EVIDENCE,
            },
        }
        profile_by_source[profile_id] = row
        profile_rows.append(row)

    # Host tables for token uniqueness and weapon-set content equality.
    from convert_cmbs_crew_templates import HostTables, _crew_rows  # local import
    host = HostTables(Path(host_exe))
    host_crew_rows = _crew_rows(host)
    host_crew_tokens = set()
    for host_row in host_crew_rows:
        host_crew_tokens.add(_u32(bytes.fromhex(host_row["raw_hex"]), 0x04) & 0xFFFF)
    source_tokens, target_tokens = _allocate_crew_tokens(
        needed,
        templates,
        host_crew_tokens,
        host_exe=Path(host_exe),
        identity_registry_path=identity_registry_path,
        pack_id=pack_id,
    )

    # D38 (weapon-set) rows.  The old path selected a native D38 row from the
    # 0x0C-byte +0x28 content window and wrote that index into the private crew
    # row's +0x10, even though the pairs at +0x18/+0x20, the +0x00 selector, the
    # Support id and the +0x28/+0x2C tail were never compared or translated.
    # Here every proven field is translated and a native row is reused only when
    # the whole consumed 0x00..0x33 window matches; otherwise a real private
    # 0x38 row is allocated.
    d38_rows: List[Dict[str, Any]] = []
    d38_by_context: Dict[Tuple[int, int], Dict[str, Any]] = {}
    d38_contexts: List[Tuple[int, int]] = []
    for key in needed:
        template_id = key[0]
        d38_id = _u32(contexts[key]["source_template_raw"], 0x0C)
        if d38_id == 0:
            d38_by_context[(template_id, d38_id)] = {
                "mode": "zero",
                "status": "ZERO_WEAPON_SET_SENTINEL",
                "reference": None,
                "host_row_index": 0,
                "unresolved_fields": [],
            }
            continue
        if (template_id, d38_id) not in d38_contexts:
            d38_contexts.append((template_id, d38_id))
    d38_candidates: List[Dict[str, Any]] = []
    for template_id, d38_id in d38_contexts:
        record = d38s.get(d38_id)
        if record is None:
            d38_by_context[(template_id, d38_id)] = {
                "mode": "missing",
                "status": "SOURCE_D38_ROW_MISSING",
                "reference": None,
                "host_row_index": None,
                "unresolved_fields": [{
                    "field": "weapon_set_index",
                    "source_value": d38_id,
                    "reason": "the source D38 row is absent from the export",
                }],
            }
            continue
        raw = _hex_bytes(record.get("raw_bytes"),
                         f"personnel_weapon_definition_38[{d38_id}]",
                         D38_WINDOW_BYTES)
        slot_bindings = {slot: binding
                         for (tpl, d38, slot), binding in d38_bindings.items()
                         if tpl == template_id and d38 == d38_id}
        built = _build_d38_row(raw, slot_bindings, support_map=support_map,
                               private_support_map=private_support_map,
                               support_map_supplied=support_map_supplied,
                               support_known_ids=support_known_ids,
                               support_evidence=support_evidence,
                               grenade_map=grenade_map,
                               grenade_reference_map=grenade_reference_map,
                               equipment_map=equipment_field_map,
                               primary_selector_target=primary_selector_targets.get(
                                   (template_id, d38_id)),
                               primary_request=primary_requests.get((template_id, d38_id)),
                               primary_selector_status=primary_selector_resolutions.get(
                                   (template_id, d38_id)))
        native_index = _host_d38_reuse(host, built["payload"])
        d38_candidates.append({
            "template_id": template_id,
            "d38_id": d38_id,
            "raw": raw,
            "bindings": slot_bindings,
            "built": built,
            "native": native_index,
            "source_window_hex": raw.hex(),
        })
    # Source-equipment reuse: one private D38 row per source weapon-set
    # identity, scoped to this producer's source title.  Several contexts may
    # name the same source D38 row; when their complete 0x34-byte conversions
    # are byte-identical they share one private row and every consumer
    # reference points at that row.  The full-payload equality is a required
    # check for the share, not the identity: two contexts with equal payload
    # bytes but different source ids stay two rows, because the loader's
    # runtime identity is (source_title, source_weapon_set_id) and metadata
    # lists cannot alias a consumed source id.  One identity whose contexts
    # translate to different payload bytes blocks with an explicit AllocError
    # naming every context; byte-identical contexts that disagree on which
    # fields are unresolved keep one row carrying the union of their
    # unresolved lists, so no context is dropped, no second row for one
    # identity is emitted, and no identity is renumbered to dodge the loader's
    # duplicate rejection.
    d38_shared: Dict[Tuple[int, int], Dict[str, Any]] = {}
    private_d38_ordinal = 0
    for candidate in d38_candidates:
        template_id = candidate["template_id"]
        d38_id = candidate["d38_id"]
        if candidate["native"] is not None:
            d38_by_context[(template_id, d38_id)] = {
                "mode": "native",
                "status": "HOST_D38_FULL_WINDOW_EQUAL",
                "reference": None,
                "host_row_index": candidate["native"],
                "unresolved_fields": [],
            }
            continue
        identity = (SOURCE_TITLE, d38_id)
        entry = d38_shared.get(identity)
        if entry is None:
            entry = {
                "owner": (template_id, d38_id),
                "source_title": SOURCE_TITLE,
                "source_d38_id": d38_id,
                "built": candidate["built"],
                "source_window_hex": candidate["source_window_hex"],
                "payload": candidate["built"]["payload"],
                "unresolved": {json.dumps(item, sort_keys=True)
                               for item in candidate["built"]["unresolved"]},
                "members": [],
            }
            d38_shared[identity] = entry
        else:
            if candidate["built"]["payload"] != entry["payload"]:
                raise AllocError(
                    f"source weapon-set identity {identity[0]}:{identity[1]} was "
                    f"translated to two different 0x34-byte payloads by source "
                    f"templates {entry['owner'][0]} and {template_id} "
                    f"(contexts {entry['members']} + ({template_id}, {d38_id})); "
                    "the contexts must resolve to one runtime row, so the "
                    "translation disagreement (different bindings, maps or "
                    "selector resolutions) has to be fixed upstream instead of "
                    "picking one payload or renumbering the identity")
            member_unresolved = {json.dumps(item, sort_keys=True)
                                 for item in candidate["built"]["unresolved"]}
            if member_unresolved != entry["unresolved"]:
                # Deterministic accumulation across every member: keep the
                # union of all contexts' unresolved lists and each context's
                # own divergence, never only the latest pair.  Every list
                # leaving the JSON-string set is sorted on a stable key, so
                # identical runs produce identical output.
                only_in_member = member_unresolved - entry["unresolved"]
                entry.setdefault("context_unresolved_divergence", []).append({
                    "source_template_id": template_id,
                    "source_d38_id": d38_id,
                    "unresolved_fields": sorted(
                        (json.loads(item) for item in
                         only_in_member | (entry["unresolved"] - member_unresolved)),
                        key=lambda item: json.dumps(item, sort_keys=True)),
                })
                entry["unresolved"] = entry["unresolved"] | member_unresolved
        entry["members"].append((template_id, d38_id))
    for entry in d38_shared.values():
        if entry["unresolved"]:
            entry["status"] = "ALLOCATED_PRIVATE_D38_ROW_WITH_UNRESOLVED_SEMANTICS"
        else:
            entry["status"] = "ALLOCATED_PRIVATE_D38_ROW"
        union_index = NATIVE_D38_ROWS_ENUMERATED + private_d38_ordinal
        owner_template_id, owner_d38_id = entry["owner"]
        reference = f"0x{PRIVATE_D38_REFERENCE_BASE | private_d38_ordinal:08X}"
        row = {
            "descriptor_ordinal": private_d38_ordinal,
            "reference": reference,
            "expected_union_index": union_index,
            "source_template_id": owner_template_id,
            "source_d38_id": owner_d38_id,
            "payload_length_bytes": D38_PAYLOAD_BYTES,
            "payload_hex": entry["payload"].hex(),
            "source_window_hex": entry["source_window_hex"],
            "physical_row_geometry": (
                "[u32 record index prefix][0x34 payload] at 0x00B66CB0 + id*0x38; the "
                "emitted payload excludes the prefix and the neighbouring prefix that a "
                "0x38-byte consumer read overlaps at payload+0x34"),
            "source_selector": entry["built"]["source_fields"]["selector"],
            "source_ammo_pairs": [
                {"packet_id": pair[0], "count": pair[1]}
                for pair in entry["built"]["source_fields"]["ammo_pairs"]],
            "source_support_id": entry["built"]["source_fields"]["support_record_id"],
            "field_initialization": entry["built"]["field_initialization"],
            "unresolved_fields": sorted(
                (json.loads(item) for item in entry["unresolved"]),
                key=lambda item: json.dumps(item, sort_keys=True)),
            "status": entry["status"],
            "runtime_ready": False,
            "consumer_references": [],
            "source_contexts": [
                {
                    "source_template_id": member_template_id,
                    "source_d38_id": member_d38_id,
                }
                for member_template_id, member_d38_id in entry["members"]],
            "shared_reuse_count": max(0, len(entry["members"]) - 1),
            "evidence": D38_CONSUMER_EVIDENCE,
        }
        if entry.get("context_unresolved_divergence"):
            # Same identity, byte-identical payload, contexts that disagree on
            # which fields are unresolved: the row carries the union of every
            # member's unresolved list and names each divergent context, so no
            # context's gap is lost or masked by another's completeness.
            row["payload_conflict"] = {
                "identity": {"source_title": entry["source_title"],
                             "source_d38_id": entry["source_d38_id"]},
                "divergent_contexts": entry["context_unresolved_divergence"],
                "resolution": (
                    "one source weapon-set identity keeps exactly one private row; "
                    "the row's unresolved_fields is the union of every context's "
                    "unresolved list and every divergent context is named here, so "
                    "no context's gap disappears behind another's completeness"),
            }
        d38_rows.append(row)
        shared_reference = reference
        shared_status = entry["status"]
        shared_unresolved = sorted(
            (json.loads(item) for item in entry["unresolved"]),
            key=lambda item: json.dumps(item, sort_keys=True))
        for member_template_id, member_d38_id in entry["members"]:
            d38_by_context[(member_template_id, member_d38_id)] = {
                "mode": "private",
                "status": shared_status,
                "reference": shared_reference,
                "expected_union_index": union_index,
                "host_row_index": None,
                "unresolved_fields": [
                    dict(item) for item in shared_unresolved],
            }
        private_d38_ordinal += 1

    crew_rows: List[Dict[str, Any]] = []
    crew_by_template: Dict[int, Dict[str, Any]] = {}
    for ordinal, key in enumerate(needed):
        template_id = key[0]
        if template_id in crew_by_template:
            continue
        record = templates[template_id]
        raw = _source_template_raw(record, template_id)
        token = _u32(raw, 0x00)
        role_source = _u32(raw, 0x04)
        profile_source = _u32(raw, 0x08)
        d38_id = _u32(raw, 0x0C)
        unresolved: List[Dict[str, Any]] = []
        role_index = role_map.get(role_source)
        if role_index is None:
            unresolved.append({
                "field": "role_index",
                "source_value": role_source,
                "reason": "no native host role binding with equal non-name payload",
            })
        profile_row = profile_by_source.get(profile_source)
        if profile_row is None:
            unresolved.append({
                "field": "profile_index",
                "source_value": profile_source,
                "reason": "no private profile row allocated for this source profile",
            })
        elif profile_row["status"] != "ALLOCATED_COMPLETE_PROFILE_ROW":
            unresolved.append({
                "field": "profile_index",
                "source_value": profile_source,
                "reason": profile_row["status"],
                "profile_row_reference": profile_row["reference"],
                "blocked_selector_results": profile_row["blocked_selector_results"],
                "pending_appearance_row_count": profile_row["pending_appearance_row_count"],
            })
        d38_selection = d38_by_context.get((template_id, d38_id)) or {
            "mode": "missing",
            "status": "NO_D38_CONTEXT",
            "reference": None,
            "host_row_index": None,
            "unresolved_fields": [{
                "field": "weapon_set_index",
                "source_value": d38_id,
                "reason": "no D38 context was built for this template",
            }],
        }
        weapon_set_value: Optional[int] = None
        if d38_selection["mode"] == "zero":
            weapon_set_value = 0
        elif d38_selection["mode"] == "native":
            weapon_set_value = d38_selection["host_row_index"]
        elif d38_selection["mode"] == "private":
            weapon_set_value = int(d38_selection["reference"], 16)
        else:
            unresolved.append({
                "field": "weapon_set_index",
                "source_value": d38_id,
                "reason": d38_selection["status"],
            })
        d38_semantic_gaps = list(d38_selection.get("unresolved_fields") or [])
        d40_row = d40_by_context[key]
        equipment_reference = None
        if d40_row["status"] == "ALLOCATED_COMPLETE_PAYLOAD":
            equipment_reference = d40_row["reference"]
        else:
            unresolved.append({
                "field": "equipment_index",
                "source_value": d40_row["source_d40_id"],
                "reason": "private D40 row is not complete",
                "unresolved_fields": d40_row["unresolved_fields"],
            })
        token16 = source_tokens[template_id] & 0xFFFF
        target_token16, token_allocation = target_tokens[template_id]
        if token_allocation == "UNRESOLVED_SOURCE_TOKEN_EXCEEDS_16_BITS":
            unresolved.append({
                "field": "token",
                "source_value": source_tokens[template_id],
                "reason": "source wire key exceeds the 16-bit token domain",
            })
        token_refs = [
            {"field": "payload+0x04", "value": target_token16},
            {"field": "row.token", "value": target_token16},
        ]
        profile_reference = (profile_row["reference"] if profile_row is not None else None)
        payload = bytearray(CREW_DEFINITION_BYTES)
        struct.pack_into("<I", payload, 0x00, NATIVE_CREW_DEFINITION_ROWS + ordinal)
        struct.pack_into("<I", payload, 0x04, target_token16)
        struct.pack_into("<I", payload, 0x08, role_index if role_index is not None else 0)
        struct.pack_into("<I", payload, 0x0C,
                         int(profile_row["reference"], 16) if profile_row else 0)
        struct.pack_into("<I", payload, 0x10,
                         weapon_set_value if weapon_set_value is not None else 0)
        struct.pack_into("<I", payload, 0x14,
                         int(equipment_reference, 16) if equipment_reference else 0)
        row = {
            "descriptor_ordinal": ordinal,
            "reference": f"0x{PRIVATE_CREW_DEFINITION_REFERENCE_BASE | ordinal:08X}",
            "expected_union_index": NATIVE_CREW_DEFINITION_ROWS + ordinal,
            "source_crew_definition_row": template_id,
            "source_template_address": record.get("raw_va"),
            "source_template_raw_hex": raw.hex(),
            "token": target_token16,
            "source_token_u16": token16,
            "token_allocation": token_allocation,
            "token_references": token_refs,
            "role_index": role_index,
            "profile_index": profile_reference,
            "weapon_set_index": weapon_set_value,
            "weapon_set_mode": d38_selection["mode"],
            "weapon_set_selection": d38_selection,
            "weapon_set_semantic_gaps": d38_semantic_gaps,
            "equipment_index": equipment_reference,
            "payload_length_bytes": CREW_DEFINITION_BYTES,
            "payload_hex": payload.hex(),
            "source_role_index": role_source,
            "source_profile_definition_index": profile_source,
            "profile_row_status": (profile_row["status"] if profile_row is not None else None),
            "root_profile_context": _template_context_summary(
                normalized_contexts.get(template_id)),
            "source_weapon_set_id": d38_id,
            "source_d40_id": key[1],
            "packet_pairs": [
                {"slot": pair["slot"], "ammo_id": pair["ammo_id"],
                 "count": pair["count"],
                 "source_packet_id": pair["source_packet_id"],
                 "source_count": pair["source_count"]}
                for pair in d40_row.get("packet_pairs") or []],
            "unresolved_fields": unresolved,
            "chain_complete": (not unresolved and not d38_semantic_gaps),
            "chain_allocated": not unresolved,
            "producer_status": ("ALLOCATED_COMPLETE_ROW" if not unresolved and not d38_semantic_gaps
                                else "ALLOCATED_PRIVATE_CHAIN_WITH_D38_SEMANTIC_GAPS"
                                if not unresolved and d38_semantic_gaps
                                else "ALLOCATED_PRIVATE_CHAIN_BLOCKED_ON_D40_OR_PROFILE"
                                if weapon_set_value is not None
                                else "ALLOCATED_PRIVATE_CHAIN_BLOCKED_UNRESOLVED_FIELDS"),
            "status": ("ALLOCATED_COMPLETE_ROW" if not unresolved
                       else "BLOCKED_UNRESOLVED_FIELDS"),
            "runtime_ready": False,
            "consumer_references": [
                {
                    "kind": "crew_template_slot",
                    "field_offset_bytes": 0x18,
                    "field_stride_bytes": 0x08,
                    "reference": f"0x{PRIVATE_CREW_DEFINITION_REFERENCE_BASE | ordinal:08X}",
                }
            ],
            "evidence": {
                "row_layout": (
                    "physical 0x18 row: +0x00 self index (union row), +0x04 token, "
                    "+0x08 role, +0x0C profile, +0x10 weapon set, +0x14 equipment"),
                "cross_table_fields": (
                    "profile_index and equipment_index are tags resolved by the "
                    "loader; the payload carries the tags so the loader rewrites "
                    "exactly those fields"),
                "native_consumers": CREW_DEFINITION_CONSUMER_EVIDENCE,
            },
        }
        crew_by_template[template_id] = row
        crew_rows.append(row)

    # The D40 row's consumer is the private crew-definition row +0x14.
    for key, d40_row in d40_by_context.items():
        crew_row = crew_by_template.get(key[0])
        if crew_row is not None:
            d40_row["consumer_references"].append({
                "kind": "private_crew_definition_row",
                "field_offset_bytes": 0x14,
                "reference": crew_row["reference"],
                "source_template_id": key[0],
            })
    # Every context that reuses a shared private D38 row records its own
    # crew-definition consumer on that row; the owner keeps its provenance and
    # no consuming template disappears from the document.
    for d38_row in d38_rows:
        for context in d38_row.get("source_contexts") or []:
            crew_row = crew_by_template.get(context["source_template_id"])
            if (crew_row is not None
                    and crew_row.get("source_weapon_set_id") == context["source_d38_id"]):
                d38_row["consumer_references"].append({
                    "kind": "crew_definition_row",
                    "field_offset_bytes": 0x10,
                    "reference": crew_row["reference"],
                    "source_template_id": context["source_template_id"],
                })
    # Private crew-definition rows for crew slots that have no private D40 row
    # (the role/profile gap) are not allocated with a guessed D40; they are
    # reported as requirements with the exact source and missing fields.
    slot_bindings: List[Dict[str, Any]] = []
    for slot in slot_records:
        key = (slot["source_crew_definition_row"], slot["source_d40_id"])
        crew_row = crew_by_template.get(slot["source_crew_definition_row"])
        if crew_row is None:
            continue
        d40_context = d40_by_context.get(key)
        binding = {
            "source_crew_template_id": slot["source_crew_template_id"],
            "slot_index": slot["slot_index"],
            "source_crew_definition_row": slot["source_crew_definition_row"],
            "source_d40_id": slot["source_d40_id"],
            "private_crew_definition_reference": crew_row["reference"],
            "private_crew_definition_expected_union_index": crew_row["expected_union_index"],
            "private_d40_reference": d40_context["reference"] if d40_context else None,
            "private_d40_expected_union_index": (
                d40_context["expected_union_index"] if d40_context else None),
            "status": ("ALLOCATED_PRIVATE_CREW_DEFINITION_ROW"
                       if crew_row["status"] == "ALLOCATED_COMPLETE_ROW"
                       else "PENDING_PRIVATE_CREW_DEFINITION_FIELDS"),
            "unresolved_fields": crew_row["unresolved_fields"],
        }
        crew_row["consumer_references"].append({
            "kind": "source_crew_template_slot",
            "source_crew_template_id": slot["source_crew_template_id"],
            "slot_index": slot["slot_index"],
            "reference": crew_row["reference"],
        })
        slot_bindings.append(binding)

    # The complete-payload soldier template 259 has no crew-template slot; its
    # consumer is the template row itself (the D40 index at physical +0x14).
    template_bindings: List[Dict[str, Any]] = []
    team_slot_bindings: List[Dict[str, Any]] = []
    for (template_id, d40_id), d40_row in d40_by_context.items():
        if any(binding["source_crew_definition_row"] == template_id for binding in slot_bindings):
            continue
        crew_row = crew_by_template.get(template_id)
        template_bindings.append({
            "source_template_id": template_id,
            "source_d40_id": d40_id,
            "source_crew_definition_row": template_id,
            "consumer": "personnel_soldier_template +0x14 -> D40 row",
            "private_d40_reference": d40_row["reference"],
            "private_d40_expected_union_index": d40_row["expected_union_index"],
            "private_crew_definition_reference": (crew_row["reference"] if crew_row else None),
            "private_crew_definition_expected_union_index": (
                crew_row["expected_union_index"] if crew_row else None),
            "private_crew_definition_token": (crew_row["token"] if crew_row else None),
            "consumer_field_offset_bytes": 0x14,
            "consumer_payload": (
                "the 0x14-byte reader payload's dword at +0x10 is the D40 index; "
                "the 20-byte consumer payload is physical window +0x04..+0x17, so "
                "the D40 dword is window +0x14"),
            "status": d40_row["status"],
        })
    for crew_row in crew_rows:
        template_id = crew_row["source_crew_definition_row"]
        record = templates.get(template_id) or {}
        referenced_by = ((record.get("source_references") or {})
                         .get("referenced_by") or [])
        for reference in referenced_by:
            if reference.get("parent_kind") != "team_template_row":
                continue
            if (allowed_crew_view_templates is not None
                    and reference.get("parent_team_id")
                    not in allowed_crew_view_templates):
                # The export's team table is a catalogue; a team row the
                # declared roots do not reach never becomes a root team slot.
                continue
            team_slot_bindings.append({
                "parent_kind": "team_template_row",
                "parent_team_id": reference.get("parent_team_id"),
                "slot_index": reference.get("slot_index"),
                "row_offset_bytes": reference.get("row_offset"),
                "identity_domain": reference.get("identity_domain"),
                "source_crew_definition_row": template_id,
                "source_soldier_template_id": template_id,
                "private_crew_definition_reference": crew_row["reference"],
                "private_crew_definition_expected_union_index": (
                    crew_row["expected_union_index"]),
                "private_crew_definition_token": crew_row["token"],
                "role_index": crew_row["role_index"],
                "profile_row_reference": crew_row["profile_index"],
                "source_profile_definition_index": crew_row[
                    "source_profile_definition_index"],
                "weapon_set_index": crew_row["weapon_set_index"],
                "equipment_index": crew_row["equipment_index"],
                "crew_definition_status": crew_row["status"],
                "crew_definition_chain_complete": crew_row.get("chain_complete"),
                "installable": crew_row["status"] == "ALLOCATED_COMPLETE_ROW",
                "consumer": (
                    "team-template slot dword0 is the crew-definition row index; "
                    "the runtime rewrites the slot to this union index"),
            })

    private_references = {int(row["reference"], 16) for row in crew_rows}
    validation = None
    if crew_template_rows_path is not None:
        validation = _existing_crew_row_references(
            _load_json(crew_template_rows_path, "crew template rows"),
            private_references)

    unresolved_bindings = []
    for key in needed:
        context = contexts[key]
        for item in context["unresolved_bindings"]:
            unresolved_bindings.append({
                "source_template_id": key[0],
                "source_d40_id": key[1],
                **item,
            })

    requirements: List[Dict[str, Any]] = []
    if unresolved_bindings:
        requirements.append({
            "kind": "ammo_terminal_coverage",
            "description": (
                "nonzero source D40 requests without a HOST_RESOLVED binding for "
                "this exact (template, d40, slot) context; the Ammo crosswalk must "
                "cover the terminal id before a private row can carry it"),
            "items": unresolved_bindings,
        })
    smallarm_gaps = []
    for row in d40_rows:
        for item in row["unresolved_fields"]:
            if item.get("field") == "smallarm_class_index":
                smallarm_gaps.append({
                    "source_template_id": row["source_template_id"],
                    "source_d40_id": row["source_d40_id"],
                    "source_smallarm_id": item.get("source_value"),
                })
    if smallarm_gaps:
        requirements.append({
            "kind": "smallarm_aliases",
            "description": (
                "source smallarm class indices with no approved host alias; the "
                "alias needs a native payload comparison, not a same-number guess"),
            "items": smallarm_gaps,
        })
    field_gaps = []
    for row in d40_rows:
        for item in row["unresolved_fields"]:
            if item.get("field") not in ("ammo_request[0]", "ammo_request[1]",
                                         "ammo_request[2]", "smallarm_class_index"):
                field_gaps.append({
                    "source_template_id": row["source_template_id"],
                    "source_d40_id": row["source_d40_id"],
                    **item,
                })
    if field_gaps:
        requirements.append({
            "kind": "d40_field_semantics",
            "description": (
                "nonzero D40 payload fields with no proven cross-title mapping; "
                "they are preserved in the source evidence and are never zeroed"),
            "items": field_gaps,
        })
    if appearance_requirements:
        requirements.append({
            "kind": "appearance_targets",
            "description": (
                "private profile rows reference these source FF0 appearance "
                "results; a native host row index or a private appearance row is "
                "required, not the +0x14C variant index"),
            "items": [appearance_requirements[key] for key in sorted(appearance_requirements)],
        })
    if profile_row_plan is not None:
        plan_missing = [
            entry for entry in profile_row_plan.get("requirements") or []
            if entry.get("status") != "PRIVATE_APPEARANCE_ROW_INSTALLABLE"]
        if plan_missing:
            requirements.append({
                "kind": "profile_row_appearance_requests",
                "description": (
                    "the root's referenced templates select these source appearance "
                    "results, but no installable private appearance row exists for "
                    "them. Produce exactly these ids (the appearance producer's "
                    "requested_result_ids) before the profile rows can be written; "
                    "no native same-number row is substituted."),
                "source_country_scope": source_country_scope,
                "items": plan_missing,
            })
        plan_not_referenced = [
            {
                "source_profile_row_id": row["source_profile_row_id"],
                "required_results": row.get("required_results"),
                "not_referenced_selector_entries": row.get("not_referenced_selector_entries"),
            }
            for row in profile_rows if row.get("not_referenced_selector_entries")]
        if plan_not_referenced:
            requirements.append({
                "kind": "profile_selector_reference_scope",
                "description": (
                    "reference-driven compilation: scoped entries whose source "
                    "appearance result no referenced root template selects were not "
                    "carried into the private row. They are never remapped to a "
                    "host result; predicates and result ids are preserved here."),
                "items": plan_not_referenced,
            })
    allocated_tokens = list(crew_rows)
    if allocated_tokens:
        requirements.append({
            "kind": "crew_token_targets",
            "description": (
                "permanent pack-local 16-bit wire token allocated outside native host tokens and "
                "source tokens; both payload+0x04 and row.token carry it. The field is a pure "
                "equality key (three native scans compare it, the save path writes it back)."),
            "items": [{
                "source_crew_definition_row": row["source_crew_definition_row"],
                "source_token_u16": row["source_token_u16"],
                "target_token_u16": row["token"],
                "token_allocation": row["token_allocation"],
            } for row in allocated_tokens],
        })
    dropped_selector_rows = [row for row in profile_rows if row["dropped_selector_entries"]]
    if dropped_selector_rows:
        requirements.append({
            "kind": "profile_selector_scope",
            "description": (
                "private profile rows are complete only for the declared source "
                "country scope. Entries whose first input is another source country "
                "were dropped and recorded; they are never remapped to host syrian "
                "rows 1/2. Rebuild with a different --source-country for another "
                "root; do not merge scoped rows across countries."),
            "source_country_scope": source_country_scope,
            "items": [{
                "source_profile_row_id": row["source_profile_row_id"],
                "dropped_selector_entries": row["dropped_selector_entries"],
            } for row in dropped_selector_rows],
        })
    if d40_rows:
        requirements.append({
            "kind": "d40_installer_row_form",
            "description": (
                "the native D40 installer copies full 0x40 slots "
                "[u32 union index][0x3C payload] and overwrites +0x00; "
                "ShadowTable must expand each 0x3C payload_hex from this artifact "
                "to 0x40 before GetPersonnelD40UnionPayloadBase(). The getter "
                "returns union+4 (native payload base 0x00B23EC4)."),
            "payload_bytes": D40_PAYLOAD_BYTES,
            "installer_row_bytes": 0x40,
        })
    requirements.append({
        "kind": "runtime_union_whitelists",
        "description": (
            "the C++ owner requires complete operand whitelists before installing "
            "the D40 (0x00B23EC4, stride 0x40, 208 rows), crew-definition "
            "(0x00C52D80, stride 0x18, 815 rows), appearance (0x00B2D440, stride "
            "0xFF0, key at +0x04, 59 rows) and profile (0x00B6CE50, stride "
            "0x3C4, 24 captured rows) unions: instruction RVA, field offset, "
            "instruction size, physical delta, instruction bytes, plus every "
            "row-count immediate and at-or-past-end compare"),
        "tables": [
            {"base": "0x00B23EC4", "stride": 0x40, "native_rows": NATIVE_D40_ROWS},
            {"base": "0x00C52D80", "stride": 0x18, "native_rows": NATIVE_CREW_DEFINITION_ROWS},
            {"base": "0x00B2D440", "stride": 0xFF0, "native_rows": 59, "key_offset": 4},
            {"base": "0x00B6CE50", "stride": 0x3C4, "native_rows": NATIVE_PROFILE_ROWS},
        ],
    })

    summary = {
        "private_d40_rows": len(d40_rows),
        "private_d40_rows_complete": sum(
            1 for row in d40_rows if row["status"] == "ALLOCATED_COMPLETE_PAYLOAD"),
        "private_d40_rows_blocked": sum(
            1 for row in d40_rows if row["status"] != "ALLOCATED_COMPLETE_PAYLOAD"),
        "private_d38_rows": len(d38_rows),
        "private_d38_rows_native_reuse": sum(
            1 for entry in d38_by_context.values() if entry.get("mode") == "native"),
        "private_d38_rows_with_unresolved_semantics": sum(
            1 for row in d38_rows
            if row["status"] != "ALLOCATED_PRIVATE_D38_ROW"),
        "private_d38_contexts_allocated": sum(
            1 for entry in d38_by_context.values() if entry.get("mode") == "private"),
        "private_d38_rows_shared_reuse_contexts": sum(
            1 for row in d38_rows if row.get("shared_reuse_count")),
        "private_d38_rows_shared_reuse_saved_rows": sum(
            int(row.get("shared_reuse_count") or 0) for row in d38_rows),
        "private_d38_rows_with_payload_conflicts": sum(
            1 for row in d38_rows if row.get("payload_conflict")),
        "private_crew_definition_rows": len(crew_rows),
        "private_crew_definition_chain_allocated": sum(
            1 for row in crew_rows if row.get("chain_allocated")),
        "private_crew_definition_chain_complete": sum(
            1 for row in crew_rows if row.get("chain_complete")),
        "private_crew_definition_rows_complete": sum(
            1 for row in crew_rows if row["status"] == "ALLOCATED_COMPLETE_ROW"),
        "private_crew_definition_rows_blocked": sum(
            1 for row in crew_rows if row["status"] != "ALLOCATED_COMPLETE_ROW"),
        "private_profile_rows": len(profile_rows),
        "private_profile_rows_complete": sum(
            1 for row in profile_rows
            if row["status"] == "ALLOCATED_COMPLETE_PROFILE_ROW"),
        "private_profile_rows_pending_appearance": sum(
            1 for row in profile_rows
            if row["status"] == "ALLOCATED_STRUCTURE_PENDING_APPEARANCE_ROWS"),
        "private_profile_rows_blocked": sum(
            1 for row in profile_rows
            if row["status"] == "BLOCKED_UNRESOLVED_SELECTOR_RESULTS"),
        "private_profile_rows_blocked_scope": sum(
            1 for row in profile_rows
            if row.get("producer_status") == "BLOCKED_NO_SELECTOR_ENTRIES_IN_DECLARED_SCOPE"),
        "private_profile_rows_from_reference_compilation": sum(
            1 for row in profile_rows
            if row.get("compilation_source") == "root_reference_compilation"),
        "private_profile_rows_reference_complete": sum(
            1 for row in profile_rows
            if row.get("compilation_source") == "root_reference_compilation"
            and row["status"] == "ALLOCATED_COMPLETE_PROFILE_ROW"),
        "appearance_result_requirements": len(appearance_requirements),
        "appearance_result_requirements_blocked": sum(
            1 for entry in appearance_requirements.values()
            if (entry.get("target") or {}).get("kind") == "blocked"),
        "crew_slot_bindings": len(slot_bindings),
        "crew_slot_bindings_allocated": sum(
            1 for item in slot_bindings
            if item["status"] == "ALLOCATED_PRIVATE_CREW_DEFINITION_ROW"),
        "template_row_bindings": len(template_bindings),
        "team_template_slot_bindings": len(team_slot_bindings),
        "crew_view_template_scope": (
            sorted(allowed_crew_view_templates)
            if allowed_crew_view_templates is not None else "whole-export-catalogue"),
        "crew_view_pool_merged_template_ids": (
            (crew_view.get("pool_crew_view_merge") or {}).get("merged_template_ids") or []),
        "crew_view_pool_merged_template_count": (
            (crew_view.get("pool_crew_view_merge") or {}).get("merged_template_count") or 0),
        "existing_crew_slot_reference_check": validation,
    }
    return {
        "schema": SCHEMA,
        "source_title": SOURCE_TITLE,
        "target_title": TARGET_TITLE,
        "runtime_ready": False,
        "complete_personnel_rows_emitted": 0,
        "source_fields_reference": source_fields_reference,
        "packet_bindings_reference": packet_bindings_reference,
        "role_bindings_reference": str(role_bindings_path),
        "host_exe": str(host_exe),
        "id_domains": {
            "native_d40_rows": NATIVE_D40_ROWS,
            "native_crew_definition_rows": NATIVE_CREW_DEFINITION_ROWS,
            "native_profile_rows": NATIVE_PROFILE_ROWS,
            "private_d40_reference_base": f"0x{PRIVATE_D40_REFERENCE_BASE:08X}",
            "private_d38_reference_base": f"0x{PRIVATE_D38_REFERENCE_BASE:08X}",
            "native_d38_rows_enumerated": NATIVE_D38_ROWS_ENUMERATED,
            "private_crew_definition_reference_base": f"0x{PRIVATE_CREW_DEFINITION_REFERENCE_BASE:08X}",
            "private_profile_reference_base": f"0x{PRIVATE_PROFILE_REFERENCE_BASE:08X}",
            "private_appearance_reference_base": f"0x{PRIVATE_APPEARANCE_REFERENCE_BASE:08X}",
            "tag_rule": (
                "pack JSON carries tags only; the runtime resolves them to union "
                "indices and writes the final index into the declared consumer "
                "field. A tag is never written into native memory"),
            "d40_payload_bytes": D40_PAYLOAD_BYTES,
            "crew_definition_row_bytes": CREW_DEFINITION_BYTES,
            "profile_row_bytes": PROFILE_BYTES,
            "d40_native_extent_evidence": (
                "0x00B23EC4 + 208*0x40 == 0x00B272C4, the weapon-set table base; "
                "the host template reader scan references D40 indices 206 and 207"),
            "selector_shipping_requirement": (
                "a D38 +0x00 / D40 +0x34 resolved selector carries the reserved "
                "tag 0x8000+(declared-118); the pack that ships the row must also "
                "ship the declared primary_native_rows entry (the loader refuses "
                "a resolved selector whose row is missing from the same pack), "
                "and resolution.target_persistent_key is the row's persistent key"),
            "support_field_domain": (
                "D38 +0x30 is a class-3 support/mortar profile row index in both "
                "titles (source consumer view 0x00A9D494, stride 0x228, 7 rows; "
                "host consumer view 0x00ADDCC4, stride 0x150, 11 native rows), not "
                "a formation type_tag 7..11 support id. Only a consumer-equal "
                "native host row is written (value < 11, no loader tag rewrite); "
                "an unmatched source id keeps its source bytes and blocks the row"),
        },
        "private_d40_rows": d40_rows,
        "private_crew_definition_rows": crew_rows,
        "private_profile_rows": profile_rows,
        "private_d38_rows": d38_rows,
        "profile_row_plan_reference": (
            None if profile_row_plan is None else {
                "schema": profile_row_plan.get("schema"),
                "summary": profile_row_plan.get("summary"),
                "requirements": profile_row_plan.get("requirements") or [],
                "unresolved_template_count": len(
                    profile_row_plan.get("unresolved_templates") or []),
            }),
        "crew_slot_bindings": slot_bindings,
        "template_row_bindings": template_bindings,
        "team_template_slot_bindings": team_slot_bindings,
        "appearance_requirements": [appearance_requirements[key]
                                    for key in sorted(appearance_requirements)],
        "requirements": requirements,
        "validation": validation,
        "summary": summary,
    }


def private_rows_manifest(document: Dict[str, Any]) -> Dict[str, Any]:
    """Index an allocation document for the crew-template converter.

    Returns scoped maps plus the reference sets used to reject an emitted crew
    row that points at a row this document did not allocate.
    """
    if document.get("schema") != SCHEMA:
        raise AllocError(
            f"private personnel rows schema must be {SCHEMA!r}, got "
            f"{document.get('schema')!r}")
    d40_by_context: Dict[Tuple[int, int], Dict[str, Any]] = {}
    d40_references = set()
    for row in document.get("private_d40_rows") or []:
        if not isinstance(row, dict):
            raise AllocError("private D40 rows must be objects")
        key = (row.get("source_template_id"), row.get("source_d40_id"))
        if any(type(part) is not int for part in key):
            raise AllocError(f"private D40 row lacks an integer context: {key}")
        reference = row.get("reference")
        if not isinstance(reference, str):
            raise AllocError(f"private D40 row {key} has no reference")
        if key in d40_by_context:
            raise AllocError(f"private D40 rows repeat context {key}")
        d40_by_context[key] = row
        d40_references.add(int(reference, 16))
    crew_by_template: Dict[int, Dict[str, Any]] = {}
    crew_references = set()
    for row in document.get("private_crew_definition_rows") or []:
        if not isinstance(row, dict):
            raise AllocError("private crew-definition rows must be objects")
        template_id = row.get("source_crew_definition_row")
        if type(template_id) is not int:
            raise AllocError("private crew-definition row has no source template id")
        if template_id in crew_by_template:
            raise AllocError(f"private crew-definition rows repeat template {template_id}")
        reference = row.get("reference")
        if not isinstance(reference, str):
            raise AllocError(f"private crew-definition row {template_id} has no reference")
        crew_by_template[template_id] = row
        crew_references.add(int(reference, 16))
    profile_by_source: Dict[int, Dict[str, Any]] = {}
    for row in document.get("private_profile_rows") or []:
        if not isinstance(row, dict):
            raise AllocError("private profile rows must be objects")
        profile_id = row.get("source_profile_row_id")
        if type(profile_id) is not int:
            raise AllocError("private profile row has no source profile id")
        if profile_id in profile_by_source:
            raise AllocError(f"private profile rows repeat source profile {profile_id}")
        profile_by_source[profile_id] = row
    # Shared weapon-set rows: a row may serve several source contexts.  Every
    # context must resolve to exactly one row, and a context may not appear on
    # two rows.
    d38_by_context: Dict[Tuple[int, int], Dict[str, Any]] = {}
    d38_references = set()
    for row in document.get("private_d38_rows") or []:
        if not isinstance(row, dict):
            raise AllocError("private D38 rows must be objects")
        reference = row.get("reference")
        if not isinstance(reference, str):
            raise AllocError("private D38 row has no reference")
        if int(reference, 16) in d38_references:
            raise AllocError(f"private D38 rows repeat reference {reference}")
        d38_references.add(int(reference, 16))
        owner = (row.get("source_template_id"), row.get("source_d38_id"))
        if any(type(part) is not int for part in owner):
            raise AllocError(f"private D38 row {reference} lacks an integer owner context")
        contexts = row.get("source_contexts")
        if not isinstance(contexts, list):
            raise AllocError(
                f"private D38 row {reference} carries no source_contexts list")
        for context in contexts:
            if not isinstance(context, dict):
                raise AllocError(
                    f"private D38 row {reference} has a non-object source_context entry")
            key = (context.get("source_template_id"), context.get("source_d38_id"))
            if any(type(part) is not int for part in key):
                raise AllocError(
                    f"private D38 row {reference} has a non-integer source_context {key}")
            if key in d38_by_context:
                raise AllocError(
                    f"private D38 source context {key} appears on two weapon-set rows "
                    f"({d38_by_context[key].get('reference')!r} and {reference!r})")
            d38_by_context[key] = row
        if owner not in d38_by_context:
            raise AllocError(
                f"private D38 row {reference} owner context {owner} is missing from "
                "its source_contexts list")
    return {
        "document": document,
        "d40_by_context": d40_by_context,
        "crew_by_template": crew_by_template,
        "profile_by_source": profile_by_source,
        "d38_by_context": d38_by_context,
        "d40_references": d40_references,
        "crew_references": crew_references,
        "d38_references": d38_references,
    }


def load_private_rows(path: Path) -> Dict[str, Any]:
    """Load the allocation document for the crew-template converter."""
    return private_rows_manifest(_load_json(path, "private personnel rows"))


def _parse_complete_paths(values: Optional[List[str]]) -> List[Path]:
    if not values:
        return []
    paths: List[Path] = []
    for value in values:
        for part in value.replace(";", ",").split(","):
            part = part.strip()
            if part:
                paths.append(Path(part))
    return paths


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Allocate pack-private D40/crew-definition/profile rows from the "
            "canonical source fields export and the scoped packet bindings."))
    parser.add_argument("--source-fields", type=Path, required=True,
                        help="source_fields/cmbs_source_fields.json")
    parser.add_argument("--packet-bindings", type=Path, required=True,
                        help="personnel_packet_bindings.py output")
    parser.add_argument("--host-exe", type=Path, required=True,
                        help="CMSF2 executable, read statically")
    parser.add_argument("--role-bindings", type=Path, required=True,
                        help="native_personnel_role_bindings.json (role_map)")
    parser.add_argument("--smallarm-aliases", type=Path, default=None,
                        help="JSON with smallarm_map (native_equipment_bindings.json)")
    parser.add_argument("--complete-payload", action="append", default=None,
                        help=("wave58 complete D40 payload projection JSON; comma "
                              "separated values are accepted"))
    parser.add_argument("--appearance-private-rows", type=Path, default=None,
                        help=("appearance owner's "
                              "cmbs_personnel_appearance_private_rows.json "
                              "(aio.cmx2.personnel-appearance-private-rows.v1)"))
    parser.add_argument("--appearance-targets", type=Path, default=None,
                        help=("optional manual source_appearance_result_id -> target "
                              "override map (native index or private ordinal)"))
    parser.add_argument("--crew-template-rows", type=Path, default=None,
                        help="optional emitted crew_template_rows.json for reference validation")
    parser.add_argument("--source-country", type=int, default=None,
                        help=("source country descriptor index used to scope private "
                              "profile rows (0=American, 1=Russian, 2=Ukrainian); "
                              "omit only when every row must stay blocked rather than "
                              "silently unscoped"))
    parser.add_argument("--smallarm-records", type=Path, default=None,
                        help=("fresh convert_cmbs_smallarm_records.py output "
                              "(aio.cmx2.smallarm-records.v1); its d40_class_targets "
                              "is the approved class-id -> native smallarm map and "
                              "takes precedence over --smallarm-aliases"))
    parser.add_argument("--smallarm-union", type=Path, default=None,
                        help=("the pack's data/smallarm_union.json "
                              "(aio.cmx2.smallarm-union.v1); when it declares the union "
                              "row a class target names, D40 +0x18 carries that real "
                              "union index and the runtime resolves it uniformly"))
    parser.add_argument("--support-map", type=Path, default=None,
                        help=("D38 +0x30 Support crosswalk JSON: either the typed "
                              "aio.cmx2.support-record-crosswalk.v1 document from "
                              "convert_cmbs_support_crosswalk.py (per-row consumer "
                              "evidence, only native_row_equivalent entries are "
                              "usable) or a plain support_map object; without it a "
                              "nonzero Support id stays unresolved"))
    parser.add_argument("--dependency-slice", type=Path, default=None,
                        help=("root personnel dependency slice "
                              "(aio.cmx2.personnel-dependency-slices.root.v1); its "
                              "template_ids seed the private-row contexts"))
    parser.add_argument("--template-ids", default=None,
                        help="comma-separated root soldier template ids (override)")
    parser.add_argument("--pool-crew-rows", type=Path, default=None,
                        help=("pool crew source rows (aio.cmx2.pool-crew-source-rows.v1); "
                              "their crew views are merged into the export's crew-view block "
                              "so a converted pool slot's crew-definition rows are allocated "
                              "in the same private crew union"))
    parser.add_argument("--crew-view-template-ids", default=None,
                        help=("comma-separated source crew-template ids whose crew views may "
                              "become private-row contexts; without it a standalone run uses "
                              "the whole captured crew catalogue"))
    parser.add_argument("--template-contexts", type=Path, default=None,
                        help=("explicit root/template profile context document; "
                              "without it a profile selector stays unresolved"))
    parser.add_argument("--profile-row-plan", type=Path, default=None,
                        help=("root profile-row compilation "
                              "(aio.cmx2.personnel-profile-row-compilations.v1) from "
                              "convert_cmbs_personnel_profile.compile_root_profile_rows; "
                              "its rows are consumed verbatim instead of recompiling the "
                              "whole captured profile table"))
    parser.add_argument("--primary-requests", type=Path, default=None,
                        help=("source_primary_weapon_requests.py output "
                              "(aio.cmx2.primary-weapon-requests.v1); its typed "
                              "D38/D40 selector requests drive the +0x00/+0x34 "
                              "translations"))
    parser.add_argument("--primary-bindings", type=Path, default=None,
                        help=("primary producer's native_primary_row_bindings.json "
                              "(aio.primary-native-row-bindings.v1); maps a resolved "
                              "source primary row to its host row/witness"))
    parser.add_argument("--grenade-crosswalk", type=Path, default=None,
                        help=("db/derived/equipment/cmbs_to_cmsf2_grenade_crosswalk.json "
                              "(aio.grenade_crosswalk.v1); translates D38 +0x08/+0x10 "
                              "grenade row indices"))
    parser.add_argument("--grenade-row-references", type=Path, default=None,
                        help=("convert_cmbs_grenade_runtime_rows.py output "
                              "(aio.cmx2.grenade-row-references.v1); writes the "
                              "0x48000000|source_id runtime tag for a demanded Grenade "
                              "row with no native host row, to be resolved by the loader "
                              "after the global Grenade union is prepared"))
    parser.add_argument("--field-mappings", type=Path, default=None,
                        help=("typed cross-title field mappings "
                              "(aio.cmx2.personnel-field-mappings.v1): D38 "
                              "equipment ids; D40 fields travel in the primary "
                              "request's typed field_bindings"))
    parser.add_argument("--identity-registry", type=Path, default=None)
    parser.add_argument("--pack-id", type=str, default="aio_cmbs_runtime")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    template_ids = set()
    if args.dependency_slice is not None:
        slice_document = _load_json(args.dependency_slice, "dependency slice")
        raw_ids = slice_document.get("template_ids")
        if not isinstance(raw_ids, list):
            parser.exit(2, "refused: dependency slice carries no template_ids list\n")
        template_ids.update(int(value) for value in raw_ids)
    if args.template_ids:
        for part in args.template_ids.replace(";", ",").split(","):
            part = part.strip()
            if part:
                template_ids.add(int(part))
    template_contexts = None
    if args.template_contexts is not None:
        template_contexts = _load_json(args.template_contexts,
                                       "template contexts")
    profile_row_plan = None
    if args.profile_row_plan is not None:
        profile_row_plan = _load_json(args.profile_row_plan,
                                      "profile row plan")
    pool_crew_views: Optional[List[Dict[str, Any]]] = None
    pool_crew_ids: List[int] = []
    if args.pool_crew_rows is not None:
        pool_document = _load_json(args.pool_crew_rows, "pool crew source rows")
        pool_crew_views = pool_crew_view_templates(pool_document)
        # Only a row-backed view is a converted pool slot's crew view.  The
        # document also declares the direct type-tag 4 views it scanned; they
        # are merged as ordinary crew views but do not widen a pool-only scope.
        pool_crew_ids = sorted({
            row["crew_template_id"] for row in pool_document.get("rows") or []
            if isinstance(row, dict)
            and type(row.get("crew_template_id")) is int})
    crew_view_ids: Optional[List[int]] = None
    if args.crew_view_template_ids:
        crew_view_ids = [int(part) for part in
                         args.crew_view_template_ids.replace(";", ",").split(",")
                         if part.strip()]
    elif args.pool_crew_rows is not None and args.dependency_slice is None:
        # A pool-only invocation has no closure slice: scope the crew view to
        # the pool rows' own source crew templates instead of allocating for the
        # whole export catalogue.
        crew_view_ids = sorted(set(pool_crew_ids))
    smallarm_path = (args.smallarm_records if args.smallarm_records is not None
                     else args.smallarm_aliases)
    try:
        document = build_document(
            args.source_fields, args.packet_bindings, args.host_exe,
            args.role_bindings,
            smallarm_aliases_path=smallarm_path,
            smallarm_union_path=args.smallarm_union,
            complete_payload_paths=_parse_complete_paths(args.complete_payload),
            appearance_private_rows_path=args.appearance_private_rows,
            appearance_targets_path=args.appearance_targets,
            crew_template_rows_path=args.crew_template_rows,
            source_country_scope=args.source_country,
            template_ids=sorted(template_ids) or None,
            template_contexts=template_contexts,
            profile_row_plan=profile_row_plan,
            support_map_path=args.support_map,
            primary_requests_path=args.primary_requests,
            primary_bindings_path=args.primary_bindings,
            grenade_crosswalk_path=args.grenade_crosswalk,
            grenade_references_path=args.grenade_row_references,
            field_mappings_path=args.field_mappings,
            crew_view_template_ids=crew_view_ids,
            crew_view_templates=pool_crew_views,
            identity_registry_path=args.identity_registry,
            pack_id=args.pack_id)
    except (OSError, ValueError, KeyError, TypeError, AllocError) as exc:
        parser.exit(2, f"refused: {exc}\n")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n",
                           encoding="utf-8")
    print(json.dumps({"output": str(args.output), **document["summary"]},
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
