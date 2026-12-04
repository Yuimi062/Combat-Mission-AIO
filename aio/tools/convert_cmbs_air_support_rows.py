#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Convert the CMBS type_tag 10 air-support (aircraft) family into host rows.

The class, not the internal tag, is what the player sees: CMBS formation
children with ``type_tag 10`` are the flights named AH-64D Apache Longbow,
F-15E Strike Eagle, Su-25 Frogfoot, Mi-24 Hind, MQ-1C Gray Eagle and the other
fixed-wing / rotary-wing / UAV flights of the "Air Support" category.  The
source row is an aircraft definition (parameter-window index, purpose, up to
five weapon/count slots), and the host CMSF2 has the same family with an
8-byte field shift: the host physical row prepends TWO dwords (row ordinal
and 16-bit aircraft id), so every source field lands 8 bytes later:

    source aircraft row 0x158 stride       host physical aircraft row 0x80 stride
    (no leading columns)                   +0x00 row ordinal (0..101 native)
                                           +0x04 aircraft id (16-bit stream token)
    +0x00 window index          -->        +0x08 window index
    +0x04 purpose               -->        +0x0C purpose
    +0x08 entry[0].weapon_id    -->        +0x10 entry[0].weapon_id
    ... 5 x 0x0C entries ...               ... 5 x 0x0C entries ...
    +0x44 0x20-byte structure   -->        +0x4C 0x20-byte structure
                                           +0x6C..+0x7F zero in every native row

The host physical row base 0x00B74A70 is proven by the captured row-base
consumer at 0x006EB15D (`SHL EAX,7; ADD EAX,0x00B74A70; LEA ECX,[EAX+0x10]`,
reading entry[0].weapon_id), and the ordinal column equals the row index on
all 102 native rows.  The identity scans start at the id column 0x00B74A74
and compare below 0x00B77D74 (the id of a hypothetical row 102); that bound
is also the adjacent type_tag 9 selector row 0 coordinate, so the union copy
stops at the physical end 0x00B77D70 and never copies the next record.  The
dword an id-column view sees at +0x7C is the next physical row's +0x00
ordinal, not a per-row field: all 102 physical rows hold zero in +0x6C..+0x7F
and the private rows keep the same zero tail.

    source window record 0x3C at B7ED10 host window record 0x3C at B74350
    +0x00 row ordinal (0..22)          +0x00 row ordinal (0..23 native)
    +0x04/+0x08/+0x0C Name ordinals    same field offsets (title-local)
    +0x10..+0x3B window fields         same field offsets, carried verbatim
    field-base +0x38                   = next record's +0x00 ordinal; NOT a
                                       field and never copied/converted

    source weapon row 0x50 at D617B0   host weapon row 0x50 at E3ECE0
    +0x00 row ordinal                  +0x00 row ordinal (union row for private)
    +0x04 discriminator               +0x04
    +0x08 flag                        +0x08
    +0x1C Ammo row index              +0x1C (host Ammo union row)
    +0x28 f32                         host reads f32 at +0x3C; other fields map
                                      at the same offsets

Every identity is discovered from the run's closure; no source id list is
written down.  Host union rows are assigned densely by sorted source identity
(host native prefix + rank), which is the same late-binding convention the
squad/team/tag-9 producers use.  The private 16-bit aircraft stream id is not
ranked: it is 0x4000 + the source aircraft row index, so it is identical in
every scope, pack and load order.  A row whose dependency is unresolved is
reported as blocked and is never zero-filled.

The document this producer writes is a plan: the native installer in
``aio/middleware/src/air_support_union.{h,cpp}`` copies the host native prefix
from the image, appends the rows here, and retargets only the captured
operand sites.  The loader-side parameter wiring is owned by the public
pack/import owner; the exact contract is in the document's
``required_consumer`` block.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

import source_support_records as support
from parser_cmbs import MiniPE

ROWS_SCHEMA = "aio.cmx2.tag10-air-support-union-rows.v1"
SOURCE_SCHEMA = "aio.cmx2.tag10-air-support-source-records.v1"
AMMO_DEMAND_SCHEMA = "aio.cmx2.tag9-support-ammo-demands.v1"
PRODUCER = "convert_cmbs_air_support_rows.py"
SOURCE_TITLE = "CMBS"
TARGET_TITLE = "CMSF2"

# Host geometry.  Proven by authoritative CMSF2 v2.13 decoded instructions:
#   aircraft 102 physical rows x 0x80 at 0x00B74A70.  The row base (and its
#     +0x00 ordinal column) is the struct the captured consumer at 0x006EB15D
#     computes (`SHL EAX,7; ADD EAX,0x00B74A70; LEA ECX,[EAX+0x10]` for
#     entry[0].weapon_id), and every native row carries its own index there.
#     The identity scans start at the id column 0x00B74A74 and compare below
#     0x00B77D74 = 0x00B74A74 + 102*0x80; the physical table itself ends at
#     0x00B77D70, and 0x00B77D74 is the adjacent type_tag 9 selector row 0
#     coordinate.  The union copy must therefore stop at 0x00B77D70.
#   window 24 physical records x 0x3C at 0x00B74350: +0x00 row ordinal,
#     +0x04..+0x3B fields.  The captured consumers address the field base
#     0x00B74354 (= record+0x04) as `field_base + window_index*0x3C + field`;
#     FUN_006E8EB0 reads the +0x20 field at 0x00B74374, and FUN_006E84B0 reads
#     the +0x00 Name ordinal at 0x00B74354.  The dword at field-base +0x38 is
#     the next record's +0x00 ordinal; record 23's read lands on 0x00B748F0,
#     the following table's ordinal, whose field base 0x00B748F4 is read by
#     FUN_006E6AA0.  No decoded instruction references 0x00B74350, so the
#     ordinal column itself has no captured consumer; it is structural row
#     data, not a field of the preceding row.
#   weapon 43 rows x 0x50 at 0x00E3ECE0; the native writer FUN_006EE730 loops
#     while DAT_00E3FFA0 <= 0x2A and writes row +0x4C, and 0x00E3FA50 starts a
#     different object whose fields 0x00E3FA60/64/68 are read directly.
HOST_AIRCRAFT_BASE_VA = 0x00B74A70
HOST_AIRCRAFT_ID_COLUMN_VA = 0x00B74A74
HOST_AIRCRAFT_ROW_STRIDE = 0x80
HOST_AIRCRAFT_NATIVE_ROWS = 102
HOST_AIRCRAFT_ROW_END_VA = (HOST_AIRCRAFT_BASE_VA
                            + HOST_AIRCRAFT_NATIVE_ROWS * HOST_AIRCRAFT_ROW_STRIDE)
HOST_AIRCRAFT_ID_SCAN_BOUND_VA = (
    HOST_AIRCRAFT_ID_COLUMN_VA
    + HOST_AIRCRAFT_NATIVE_ROWS * HOST_AIRCRAFT_ROW_STRIDE)
HOST_AIRCRAFT_ORDINAL_OFFSET = 0x00
HOST_AIRCRAFT_ID_OFFSET = 0x04
HOST_AIRCRAFT_WINDOW_OFFSET = 0x08
HOST_AIRCRAFT_PURPOSE_OFFSET = 0x0C
HOST_AIRCRAFT_ENTRY_OFFSET = 0x10
HOST_AIRCRAFT_ENTRY_STRIDE = 0x0C
HOST_AIRCRAFT_ENTRY_COUNT = 5
HOST_AIRCRAFT_WEAPON_ID_OFFSET = 0x00
HOST_AIRCRAFT_ENTRY_COUNT_OFFSET = 0x04
HOST_AIRCRAFT_PURPOSE_STRUCTURE_OFFSET = 0x4C
HOST_AIRCRAFT_PURPOSE_STRUCTURE_BYTES = 0x20

# Host window table: 24 PHYSICAL records of 0x3C bytes at 0x00B74350.  Every
# captured consumer addresses the FIELD base 0x00B74354 (= record +0x04), so a
# field-base row's +0x38 is the NEXT physical record's +0x00 ordinal, not a
# current-row field.  The source table is the same layout: 23 records at
# 0x00B7ED10 (field base 0xB7ED14).  See the evidence block in
# source_support_records.TAG10_WINDOW_RECORD_BASE_VA.
HOST_WINDOW_RECORD_BASE_VA = 0x00B74350
HOST_WINDOW_FIELD_BASE_VA = 0x00B74354
HOST_WINDOW_ROW_STRIDE = 0x3C
HOST_WINDOW_NATIVE_ROWS = 24
HOST_WINDOW_ROW_BYTES = 0x3C
HOST_WINDOW_RECORD_ORDINAL_OFFSET = 0x00
HOST_WINDOW_FIELD_OFFSET = 0x04
HOST_WINDOW_FIELD_BYTES = 0x38
# Field-relative offsets: the three Name ordinals are fields +0x00/+0x04/+0x08.
HOST_WINDOW_NAME_OFFSETS: Tuple[int, ...] = (0x00, 0x04, 0x08)
HOST_WINDOW_RECORD_PREFIX = (
    "window records are physical 0x3C rows: +0x00 is the row ordinal and "
    "+0x04..+0x3B are the fields addressed by the consumer field base "
    "0x00B74354.  A field-base row's +0x38 is the NEXT record's +0x00 ordinal "
    "(row 23 reads record 24's ordinal), not a field.  The source table has the "
    "same layout at 0xB7ED10; a private record carries its union row at +0x00 "
    "and the source field bytes at +0x04..+0x3B, and the source field-base "
    "+0x38 (the next source ordinal) is never copied")

HOST_WEAPON_BASE_VA = 0x00E3ECE0
HOST_WEAPON_ROW_STRIDE = 0x50
HOST_WEAPON_NATIVE_ROWS = 43
HOST_WEAPON_ROW_BYTES = 0x50
HOST_WEAPON_RECORD_ORDINAL_OFFSET = 0x00
HOST_WEAPON_FIELD_OFFSET = 0x04
HOST_WEAPON_AMMO_INDEX_OFFSET = 0x1C
HOST_WEAPON_RECORD_PREFIX = (
    "weapon records are physical 0x50 rows: +0x00 is the row ordinal and "
    "+0x04..+0x4F are the fields; the native writer FUN_006EE730 writes +0x4C "
    "for every row it initializes but never rewrites the ordinal.  Private rows "
    "carry their union row at +0x00")

PRIVATE_AIRCRAFT_ID_BASE = 0x4000
PRIVATE_AIRCRAFT_ID_LIMIT = 0x7FFF
# Deterministic private stream identity: 0x4000 + source aircraft row index.
# It is a pure function of the source identity, so the same source row gets the
# same token in every scope, pack and load order, distinct source rows never
# collide, and the native id column (all values below the base) never matches a
# private token.  A source index that would leave the band is refused instead of
# wrapped or re-ranked.
PRIVATE_AIRCRAFT_ID_RULE = (
    "private 16-bit aircraft id = 0x4000 + source aircraft row index; no "
    "ranking, no per-scope allocation")
# The leading dword of the physical row is the row's own index (0..101 in every
# native row).  No captured instruction loads it; the private rows carry their
# union row index so the column keeps the native invariant.  The last dword of
# the id-column view (+0x7C) is the NEXT physical row's +0x00 ordinal, so it is
# not written per row at all.
ROW_ORDINAL_NATIVE_INVARIANT = (
    "the physical +0x00 dword equals the row index on all 102 native rows; no "
    "captured instruction loads it, and an id-column view (base 0x00B74A74) sees "
    "the next physical row's ordinal at its last dword because every physical row "
    "holds zero in +0x6C..+0x7F; that dword is not a field and is never written")

BLOCKER_SOURCE_ROW = "TAG10_SOURCE_ROW_UNREADABLE"
BLOCKER_WINDOW_ROW = "TAG10_WINDOW_ROW_UNREADABLE"
BLOCKER_WINDOW_NAME = "TAG10_WINDOW_NAME_UNRESOLVED"
BLOCKER_WEAPON_ROW = "TAG10_WEAPON_ROW_UNREADABLE"
BLOCKER_WEAPON_AMMO = "TAG10_WEAPON_AMMO_ROW_UNRESOLVED"
BLOCKER_AIRCRAFT_ENTRY = "TAG10_AIRCRAFT_ENTRY_UNRESOLVED"


# ---------------------------------------------------------------------------
# dependencies
# ---------------------------------------------------------------------------

class _PreparedNames:
    """Minimal prepared source Name ordinal -> host Name index lookup."""

    def __init__(self, document: Dict[str, Any]):
        if document.get("schema") != "aio.cmbs.name-namespace.v1":
            raise ValueError(
                "name namespace schema must be 'aio.cmbs.name-namespace.v1', got "
                f"{document.get('schema')!r}")
        entries = document.get("entries")
        if not isinstance(entries, list):
            raise ValueError("name namespace carries no entries list")
        self.by_source: Dict[int, Dict[str, Any]] = {}
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError("name namespace entries must be objects")
            index = entry.get("source_index")
            if type(index) is not int:
                raise ValueError("name namespace entry has no integer source_index")
            self.by_source[index] = entry

    def lookup(self, source_index: int) -> Tuple[int, str]:
        entry = self.by_source.get(source_index)
        if entry is None:
            raise ValueError(
                f"source Name index {source_index} is absent from the prepared Name "
                "namespace")
        existing = entry.get("existing_host_name_index")
        if existing is not None:
            if type(existing) is not int or existing < 0:
                raise ValueError(
                    f"source Name index {source_index} has a non-integer existing host "
                    f"index {existing!r}")
            return existing, "EXISTING_HOST_NAME"
        prepared = entry.get("prepared_host_index")
        if type(prepared) is not int or prepared < 0:
            raise ValueError(
                f"source Name index {source_index} has no prepared host index")
        return prepared, "PREPARED_APPEND_NAME"

    def text(self, source_index: int) -> Optional[str]:
        entry = self.by_source.get(source_index) or {}
        text = entry.get("source_text")
        return text if isinstance(text, str) else None


class _AmmoLookup:
    """Source Ammo row index -> host Ammo union row through the run crosswalk."""

    def __init__(self, document: Dict[str, Any]):
        schema = document.get("schema")
        if schema is not None and schema != "aio.ammo-crosswalk.v1":
            raise ValueError(
                f"ammo crosswalk schema must be 'aio.ammo-crosswalk.v1', got {schema!r}")
        mapping = document.get("ammo_id_map")
        if not isinstance(mapping, dict):
            raise ValueError("ammo crosswalk carries no ammo_id_map object")
        self.mapping = mapping

    def __call__(self, source_ammo_id: int) -> Tuple[int, str]:
        entry = self.mapping.get(str(int(source_ammo_id)))
        if not isinstance(entry, dict):
            return 0, "AMMO_CROSSWALK_NO_ENTRY"
        if entry.get("blocked"):
            reasons = ",".join(str(reason) for reason in entry.get("blocked_reasons") or [])
            return 0, f"AMMO_CROSSWALK_BLOCKED:{reasons or 'unspecified'}"
        host_ammo_id = entry.get("host_ammo_id")
        if type(host_ammo_id) is not int or host_ammo_id <= 0:
            return 0, "AMMO_CROSSWALK_NO_HOST_ROW"
        return host_ammo_id, str(entry.get("status") or "AMMO_CROSSWALK_RESOLVED")


def _load_json(path: Path, label: str) -> Dict[str, Any]:
    try:
        document = json.loads(path.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{label} {path} is not valid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError(f"{label} {path} is not a JSON object")
    return document


# ---------------------------------------------------------------------------
# discovery
# ---------------------------------------------------------------------------

def discover_tag10_needs(document: Dict[str, Any]) -> Dict[str, Any]:
    """Extract the typed (10, target_id) needs of a closure or personnel graph.

    The closure carries ``needs[].source_targets[]`` with a type_tag; the graph
    publishes the same pairs in ``report.tag10_records`` when a producer has
    recorded them.  One source id may be reached by several roots/slots; the
    owners are de-duplicated but never widened.
    """
    if not isinstance(document, dict):
        raise ValueError("the personnel document must be a JSON object")
    owners: Dict[int, List[Dict[str, Any]]] = {}
    reach_kinds: Dict[int, List[str]] = {}
    declared: set = set()
    findings: List[Dict[str, Any]] = []
    source = None
    report = document.get("report") if isinstance(document.get("report"), dict) else None

    if report is not None and isinstance(report.get("tag10_records"), dict):
        source = "personnel_graph.report.tag10_records"
        for key, record in sorted(report["tag10_records"].items()):
            if not isinstance(record, dict):
                raise ValueError(f"tag10 record {key!r} is not an object")
            try:
                target_id = int(record.get("source_id", key))
            except (TypeError, ValueError):
                raise ValueError(f"tag10 record {key!r} has no integer source_id")
            declared.add(target_id)
            owners.setdefault(target_id, [])
            for owner in record.get("owners") or []:
                if isinstance(owner, dict) and owner not in owners[target_id]:
                    owners[target_id].append(owner)
            reach_kinds[target_id] = sorted(
                {reach for reach in (record.get("reach_kinds") or [])
                 if isinstance(reach, str)})
    else:
        needs = document.get("needs")
        if not isinstance(needs, list):
            return {"ids": [], "owners": {}, "reach_kinds": {}, "source": None,
                    "findings": [], "declared_typed_ids": []}
        source = "closure.needs[source_targets.type_tag==10]"
        typed: set = set()
        for entry in document.get("needed_support_ids") or []:
            if isinstance(entry, dict) and entry.get("type_tag") == 10:
                value = entry.get("id")
                if type(value) is int:
                    typed.add(value)
        for entry in needs:
            if not isinstance(entry, dict) or entry.get("kind") != "support":
                continue
            for target in entry.get("source_targets") or []:
                if not isinstance(target, dict) or target.get("type_tag") != 10:
                    continue
                target_id = target.get("target_id")
                if type(target_id) is not int:
                    findings.append({"kind": "tag10_need_without_target_id",
                                     "need_id": entry.get("id")})
                    continue
                declared.add(target_id)
                owners.setdefault(target_id, []).append({
                    "root_formation_id": target.get("root_formation_id"),
                    "owner_formation_id": target.get("owner_formation_id"),
                    "slot_index": target.get("slot_index"),
                    "type_tag": target.get("type_tag"),
                    "target_id": target_id,
                    "via": target.get("via"),
                })
                kinds = reach_kinds.setdefault(target_id, [])
                via = target.get("via")
                if isinstance(via, str) and via not in kinds:
                    kinds.append(via)
        if typed and typed != declared:
            findings.append({
                "kind": "tag10_typed_need_set_disagreement",
                "needed_support_ids": sorted(typed),
                "source_targets": sorted(declared),
                "only_in_needed_support_ids": sorted(typed - declared),
                "only_in_source_targets": sorted(declared - typed),
            })
        for target_id, items in owners.items():
            unique: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}
            for owner in items:
                key = (str(owner.get("root_formation_id")),
                       str(owner.get("owner_formation_id")),
                       str(owner.get("slot_index")), str(owner.get("via")))
                unique.setdefault(key, owner)
            owners[target_id] = [unique[key] for key in sorted(unique)]
            reach_kinds[target_id] = sorted(reach_kinds.get(target_id) or [])
    return {
        "ids": sorted(declared),
        "owners": owners,
        "reach_kinds": reach_kinds,
        "source": source,
        "findings": findings,
        "declared_typed_ids": sorted(declared),
    }


# ---------------------------------------------------------------------------
# host native prefix
# ---------------------------------------------------------------------------

def _read_host_native_rows(host_pe: MiniPE) -> Dict[str, Any]:
    aircraft_ids: List[int] = []
    aircraft_ordinals: List[int] = []
    window_ordinals: List[int] = []
    window_tokens: List[str] = []
    weapon_ordinals: List[int] = []
    weapon_discriminators: List[int] = []
    for index in range(HOST_AIRCRAFT_NATIVE_ROWS):
        raw = host_pe.read_bytes_at_va(
            HOST_AIRCRAFT_BASE_VA + index * HOST_AIRCRAFT_ROW_STRIDE,
            HOST_AIRCRAFT_ROW_STRIDE)
        aircraft_ordinals.append(
            struct.unpack_from("<I", raw, HOST_AIRCRAFT_ORDINAL_OFFSET)[0])
        aircraft_ids.append(struct.unpack_from("<I", raw, HOST_AIRCRAFT_ID_OFFSET)[0])
    ordinal_mismatches = [index for index, value in enumerate(aircraft_ordinals)
                          if value != index]
    for index in range(HOST_WINDOW_NATIVE_ROWS):
        raw = host_pe.read_bytes_at_va(
            HOST_WINDOW_RECORD_BASE_VA + index * HOST_WINDOW_ROW_STRIDE,
            HOST_WINDOW_ROW_BYTES)
        window_ordinals.append(
            struct.unpack_from("<I", raw, HOST_WINDOW_RECORD_ORDINAL_OFFSET)[0])
        fields = raw[HOST_WINDOW_FIELD_OFFSET:]
        window_tokens.append(
            fields[support.TAG10_WINDOW_TOKEN_OFFSET:].split(b"\x00")[0]
            .decode("latin-1"))
    window_ordinal_mismatches = [
        index for index, value in enumerate(window_ordinals) if value != index]
    for index in range(HOST_WEAPON_NATIVE_ROWS):
        raw = host_pe.read_bytes_at_va(
            HOST_WEAPON_BASE_VA + index * HOST_WEAPON_ROW_STRIDE,
            HOST_WEAPON_ROW_BYTES)
        weapon_ordinals.append(
            struct.unpack_from("<I", raw, HOST_WEAPON_RECORD_ORDINAL_OFFSET)[0])
        weapon_discriminators.append(
            struct.unpack_from("<I", raw, HOST_WEAPON_FIELD_OFFSET)[0])
    weapon_ordinal_mismatches = [
        index for index, value in enumerate(weapon_ordinals) if value != index]
    return {
        "aircraft_ids": aircraft_ids,
        "aircraft_ordinals": aircraft_ordinals,
        "aircraft_ordinal_mismatches": ordinal_mismatches,
        "window_ordinals": window_ordinals,
        "window_ordinal_mismatches": window_ordinal_mismatches,
        "window_tokens": window_tokens,
        "weapon_ordinals": weapon_ordinals,
        "weapon_ordinal_mismatches": weapon_ordinal_mismatches,
        "weapon_discriminators": weapon_discriminators,
        "aircraft_prefix_sha256": hashlib.sha256(
            host_pe.read_bytes_at_va(
                HOST_AIRCRAFT_BASE_VA,
                HOST_AIRCRAFT_NATIVE_ROWS * HOST_AIRCRAFT_ROW_STRIDE)).hexdigest(),
        "window_prefix_sha256": hashlib.sha256(
            host_pe.read_bytes_at_va(
                HOST_WINDOW_RECORD_BASE_VA,
                HOST_WINDOW_NATIVE_ROWS * HOST_WINDOW_ROW_STRIDE)).hexdigest(),
        "weapon_prefix_sha256": hashlib.sha256(
            host_pe.read_bytes_at_va(
                HOST_WEAPON_BASE_VA,
                HOST_WEAPON_NATIVE_ROWS * HOST_WEAPON_ROW_STRIDE)).hexdigest(),
    }


def private_aircraft_stream_id(source_id: int) -> int:
    """The one deterministic private stream id for a source aircraft row index."""
    if (type(source_id) is not int or source_id <= 0
            or source_id > PRIVATE_AIRCRAFT_ID_LIMIT - PRIVATE_AIRCRAFT_ID_BASE):
        raise ValueError(
            f"source aircraft row {source_id!r} is outside the private stream band "
            f"(accepted 1..{PRIVATE_AIRCRAFT_ID_LIMIT - PRIVATE_AIRCRAFT_ID_BASE}); "
            "the token is never wrapped or re-ranked")
    return PRIVATE_AIRCRAFT_ID_BASE + source_id


def _allocate_private_aircraft_ids(source_ids: Sequence[int],
                                   native_ids: Iterable[int]) -> Dict[int, int]:
    """Map each source aircraft row to its stable private 16-bit stream id.

    The mapping is a pure function of the source row index (0x4000 + index),
    never of the selected roots, the pack set or the emission order, so two
    packs that both convert the same source row write the same token and a save
    written under one scope still resolves under another.  A token that equals a
    native id-column value is refused: the identity scan could otherwise return
    the native row.
    """
    used = {int(value) for value in native_ids}
    allocation: Dict[int, int] = {}
    for source_id in source_ids:
        value = private_aircraft_stream_id(source_id)
        if value in used:
            raise ValueError(
                f"private stream id {value} for source aircraft row {source_id} "
                "collides with a native id-column value")
        allocation[source_id] = value
        used.add(value)
    return allocation


# ---------------------------------------------------------------------------
# row builders
# ---------------------------------------------------------------------------

def build_host_window_row(source_window: Dict[str, Any], *, union_row: int,
                          name_lookup: Callable[[int], Tuple[int, str]]
                          ) -> Tuple[bytes, List[Dict[str, Any]]]:
    """Build one host 0x3C PHYSICAL parameter-window record.

    Record layout: +0x00 row ordinal (the private union row), +0x04..+0x3B the
    source window fields.  The source field base is 0xB7ED14 (= record+0x04),
    so the source field bytes at +0x00..+0x37 map to host record +0x04..+0x3B;
    the source field-base +0x38 is the NEXT source record's ordinal and is not
    a field, so it is never copied.  Only the three Name ordinals are
    title-local; every other field byte is carried verbatim because the host
    consumer reads the same field coordinates.
    """
    fields = bytes.fromhex(source_window["fields_hex"])
    if len(fields) != HOST_WINDOW_FIELD_BYTES:
        raise ValueError(
            f"source window {source_window['source_window_index']} field bytes are "
            f"{len(fields)}, not {HOST_WINDOW_FIELD_BYTES}")
    record_ordinal = source_window.get("record_ordinal")
    if record_ordinal is not None and record_ordinal != source_window["source_window_index"]:
        raise ValueError(
            f"source window {source_window['source_window_index']} record ordinal is "
            f"{record_ordinal}; the physical record prefix is not the row index")
    raw = bytearray(HOST_WINDOW_ROW_BYTES)
    struct.pack_into("<I", raw, HOST_WINDOW_RECORD_ORDINAL_OFFSET, union_row)
    raw[HOST_WINDOW_FIELD_OFFSET:] = fields
    relocations: List[Dict[str, Any]] = [{
        "host_offset": f"0x{HOST_WINDOW_RECORD_ORDINAL_OFFSET:02X}",
        "source_field": "none (row position)",
        "source_value": source_window.get("record_ordinal"),
        "host_value": union_row,
        "rule": ("physical record prefix: every host native record carries its "
                 "row index at +0x00; the private record carries its union row"),
    }]
    for offset in HOST_WINDOW_NAME_OFFSETS:
        source_value = struct.unpack_from("<I", fields, offset)[0]
        try:
            host_value, mode = name_lookup(source_value)
        except ValueError as exc:
            raise ValueError(
                f"source window {source_window['source_window_index']} name ordinal at "
                f"+0x{offset:02X}: {exc}") from exc
        host_offset = HOST_WINDOW_FIELD_OFFSET + offset
        struct.pack_into("<I", raw, host_offset, host_value)
        relocations.append({
            "host_offset": f"0x{host_offset:02X}",
            "source_field": f"window field +0x{offset:02X}",
            "source_value": source_value,
            "host_value": host_value,
            "rule": f"title-local Name ordinal -> prepared host Name index ({mode})",
        })
    relocations.append({
        "host_offset": f"0x{HOST_WINDOW_FIELD_OFFSET:02X}..0x3B",
        "source_field": "window field +0x00..+0x37",
        "source_value": None, "host_value": None,
        "rule": ("carried verbatim; the host consumers read field +0x0C/+0x10/"
                 "+0x14/+0x18/+0x1C/+0x20/+0x24/+0x25 relative to 0x00B74354"),
    })
    relocations.append({
        "host_offset": "field-base +0x38 (= 0x3C beyond the record)",
        "source_field": "window field +0x38 (next source record +0x00)",
        "source_value": source_window.get("next_record_ordinal"),
        "host_value": None,
        "rule": ("not a field and never converted: the field-base view's +0x38 is "
                 "the next physical record's +0x00 ordinal.  Appending private "
                 "records makes the slack record, not this source value, the "
                 "terminator"),
    })
    return bytes(raw), relocations


def build_host_weapon_row(source_weapon: Dict[str, Any], *, union_row: int,
                          host_ammo_id: int) -> Tuple[bytes, List[Dict[str, Any]]]:
    """Build one host 0x50 PHYSICAL weapon record; only Ammo is title-local.

    The source and host weapon tables both carry +0x00 = row ordinal and
    +0x04..+0x4F = fields.  The private record writes its union row at +0x00
    and carries the source field bytes at +0x04..+0x4F.
    """
    source_raw = bytearray(bytes.fromhex(source_weapon["raw_hex"]))
    if len(source_raw) != HOST_WEAPON_ROW_BYTES:
        raise ValueError(
            f"source weapon {source_weapon['source_weapon_id']} is {len(source_raw)} "
            f"bytes, not {HOST_WEAPON_ROW_BYTES}")
    source_ordinal = struct.unpack_from("<I", source_raw, 0x00)[0]
    if source_ordinal != source_weapon["source_weapon_id"]:
        raise ValueError(
            f"source weapon {source_weapon['source_weapon_id']} row prefix is "
            f"{source_ordinal}, not the source row id")
    source_ammo = struct.unpack_from("<I", source_raw, HOST_WEAPON_AMMO_INDEX_OFFSET)[0]
    if source_ammo != source_weapon["ammo_index"]:
        raise ValueError(
            f"source weapon {source_weapon['source_weapon_id']} raw +0x1C is "
            f"{source_ammo}, decoded as {source_weapon['ammo_index']}")
    raw = bytearray(HOST_WEAPON_ROW_BYTES)
    struct.pack_into("<I", raw, 0x00, union_row)
    raw[0x04:] = bytes(source_raw[0x04:])
    struct.pack_into("<I", raw, HOST_WEAPON_AMMO_INDEX_OFFSET, host_ammo_id)
    relocations = [{
        "host_offset": "0x00",
        "source_field": "weapon row +0x00 ordinal",
        "source_value": source_ordinal,
        "host_value": union_row,
        "rule": ("physical record prefix: native weapon rows carry their row index "
                 "at +0x00; the private record carries its union row"),
    }, {
        "host_offset": f"0x{HOST_WEAPON_AMMO_INDEX_OFFSET:02X}",
        "source_field": "weapon+0x1C Ammo row index",
        "source_value": source_ammo,
        "host_value": host_ammo_id,
        "rule": ("source CMBS Ammo row index -> host Ammo union row through the "
                 "run's ammo crosswalk"),
    }, {
        "host_offset": "0x04..0x1B,0x20..0x4F",
        "source_field": "the rest of the 0x50 physical row",
        "source_value": None, "host_value": None,
        "rule": ("carried verbatim; the host and source consumers read the same "
                 "field offsets. +0x4C is the runtime ballistic-chart pointer slot "
                 "written by FUN_006EE730 for every row it initializes; the private "
                 "rows keep the source bytes until that writer's row bound is "
                 "raised to the union row count"),
    }]
    return bytes(raw), relocations


def build_host_aircraft_row(source_row: Dict[str, Any], *, union_row: int,
                            aircraft_id: int, window_union_row: int,
                            weapon_union_rows: Dict[int, int]) -> Tuple[bytes, List[Dict[str, Any]]]:
    """Build one host physical 0x80 aircraft row.

    Layout (native-proven by the captured row-base consumer and every field
    operand): +0x00 ordinal, +0x04 id, +0x08 window, +0x0C purpose,
    +0x10 five 0x0C entries, +0x4C purpose structure, +0x6C..+0x7F zero.
    """
    raw = bytearray(HOST_AIRCRAFT_ROW_STRIDE)
    struct.pack_into("<I", raw, HOST_AIRCRAFT_ORDINAL_OFFSET, union_row)
    struct.pack_into("<I", raw, HOST_AIRCRAFT_ID_OFFSET, aircraft_id)
    struct.pack_into("<I", raw, HOST_AIRCRAFT_WINDOW_OFFSET, window_union_row)
    struct.pack_into("<I", raw, HOST_AIRCRAFT_PURPOSE_OFFSET, source_row["purpose"])
    relocations: List[Dict[str, Any]] = [
        {"host_offset": "0x00", "source_field": "none (row position)",
         "source_value": None, "host_value": union_row,
         "rule": ROW_ORDINAL_NATIVE_INVARIANT},
        {"host_offset": "0x04", "source_field": "none (private identity)",
         "source_value": None, "host_value": aircraft_id,
         "rule": ("private 16-bit aircraft id (stream/save token) = "
                  "0x4000 + source aircraft row index; FUN_006E7AB0/FUN_006E7B20 "
                  "match this value through the [0x00B74A74, 0x00B77D74) id-column "
                  "scan and return the union row index.  The value is a pure "
                  "function of the source identity, so it is identical in every "
                  "scope/pack/load order; the runtime leaf/node field is that union "
                  "row index, never this id")},
        {"host_offset": "0x08", "source_field": "row+0x00 window index",
         "source_value": source_row["window_index"], "host_value": window_union_row,
         "rule": "source parameter-window index -> private window union row"},
        {"host_offset": "0x0C", "source_field": "row+0x04 purpose",
         "source_value": source_row["purpose"], "host_value": source_row["purpose"],
         "rule": ("carried verbatim; host FUN_006E8AC0 reads this dword and no "
                  "captured source consumer reinterprets it")},
    ]
    decoded = 0
    for entry in source_row["entries"]:
        if entry.get("terminator"):
            break
        slot = entry["slot_index"]
        offset = HOST_AIRCRAFT_ENTRY_OFFSET + slot * HOST_AIRCRAFT_ENTRY_STRIDE
        weapon_id = entry["weapon_id"]
        if weapon_id not in weapon_union_rows:
            raise ValueError(
                f"source aircraft {source_row['source_id']} slot {slot} names weapon "
                f"{weapon_id} whose host row was not built")
        struct.pack_into("<I", raw, offset + HOST_AIRCRAFT_WEAPON_ID_OFFSET,
                         weapon_union_rows[weapon_id])
        struct.pack_into("<h", raw, offset + HOST_AIRCRAFT_ENTRY_COUNT_OFFSET,
                         entry["count_i16"])
        relocations.append({
            "host_offset": f"0x{offset:02X}/0x{offset + 4:02X}",
            "source_field": f"entry[{slot}] weapon_id/count",
            "source_value": [weapon_id, entry["count_i16"]],
            "host_value": [weapon_union_rows[weapon_id], entry["count_i16"]],
            "rule": ("source weapon id -> private weapon union row; the count "
                     "WORD is carried verbatim"),
        })
        decoded += 1
    structure = bytes.fromhex(source_row["purpose_structure_hex"])
    if len(structure) != HOST_AIRCRAFT_PURPOSE_STRUCTURE_BYTES:
        raise ValueError(
            f"source aircraft {source_row['source_id']} purpose structure is "
            f"{len(structure)} bytes")
    raw[HOST_AIRCRAFT_PURPOSE_STRUCTURE_OFFSET:
        HOST_AIRCRAFT_PURPOSE_STRUCTURE_OFFSET + len(structure)] = structure
    relocations.extend([
        {"host_offset": f"0x{HOST_AIRCRAFT_PURPOSE_STRUCTURE_OFFSET:02X}.."
                        f"0x{HOST_AIRCRAFT_PURPOSE_STRUCTURE_OFFSET + len(structure) - 1:02X}",
         "source_field": "row+0x44..+0x63",
         "source_value": source_row["purpose_structure_u32"], "host_value": None,
         "rule": ("0x20-byte purpose structure carried verbatim; the host and "
                  "source rows share its first dwords and the host FUN_006335F0 "
                  "lookup reads +0x00/+0x04/+0x08/+0x0C/+0x10/+0x14/+0x18")},
        {"host_offset": "0x6C..0x7F", "source_field": "none",
         "source_value": None, "host_value": 0,
         "rule": ("zero; every one of the 102 native physical rows carries zero in "
                  "these 0x14 bytes and no captured consumer addresses them.  The "
                  "id-column view's +0x7C is the NEXT physical row's +0x00 "
                  "ordinal, so it is not written as a per-row field")},
        {"host_offset": "unused entry slots", "source_field": "none",
         "source_value": None, "host_value": 0,
         "rule": ("entries after the source's zero-count terminator stay zero, "
                  "matching every native aircraft row's unused slots; the tail "
                  "dword of a decoded entry is zero in both the source table and "
                  "all native rows")},
    ])
    return bytes(raw), relocations


# ---------------------------------------------------------------------------
# main conversion
# ---------------------------------------------------------------------------

def read_source_scope(source_pe: MiniPE, ids: Sequence[int]) -> Dict[str, Any]:
    """Read the reached source aircraft rows and every weapon row they name.

    Shared by the demand-only pass and the full conversion so both walk exactly
    the same source scope; nothing here depends on the host image, the prepared
    Name namespace or the Ammo crosswalk.
    """
    source_rows: Dict[int, Dict[str, Any]] = {}
    source_row_errors: Dict[int, str] = {}
    for source_id in ids:
        if source_id <= 0:
            continue
        try:
            source_rows[source_id] = support.read_tag10_aircraft_row(source_pe, source_id)
        except (ValueError, support.SourceRangeNotFileBacked) as exc:
            source_row_errors[source_id] = str(exc)

    window_ids = sorted({row["window_index"] for row in source_rows.values()})
    windows: Dict[int, Dict[str, Any]] = {}
    window_errors: Dict[int, str] = {}
    for window_id in window_ids:
        try:
            windows[window_id] = support.read_tag10_window_row(source_pe, window_id)
        except (ValueError, support.SourceRangeNotFileBacked) as exc:
            window_errors[window_id] = str(exc)

    weapon_ids = sorted({
        entry["weapon_id"]
        for row in source_rows.values()
        for entry in row["entries"]
        if not entry.get("terminator") and entry["weapon_id"] != 0})
    weapons: Dict[int, Dict[str, Any]] = {}
    weapon_errors: Dict[int, str] = {}
    for weapon_id in weapon_ids:
        try:
            weapons[weapon_id] = support.read_tag10_weapon_row(source_pe, weapon_id)
        except (ValueError, support.SourceRangeNotFileBacked) as exc:
            weapon_errors[weapon_id] = str(exc)
    return {
        "source_rows": source_rows,
        "source_row_errors": source_row_errors,
        "windows": windows,
        "window_errors": window_errors,
        "weapons": weapons,
        "weapon_errors": weapon_errors,
    }


def build_ammo_demand(*, discovery: Dict[str, Any],
                      source_rows: Dict[int, Dict[str, Any]],
                      weapons: Dict[int, Dict[str, Any]],
                      closure_document: Dict[str, Any],
                      closure_path: Optional[str],
                      source_exe: Path) -> Dict[str, Any]:
    """Demand every nonzero source Ammo row a reached aircraft weapon names.

    Whether or not a host Ammo row is already resolved, the demand is the
    source-side set the same run must converge; the document uses the shared
    support-demand schema so the existing Ammo producer consumes it unchanged
    as one more ``--support_demand`` input.
    """
    ids = discovery["ids"]
    demands: Dict[int, Dict[str, Any]] = {}
    for source_id in ids:
        row = source_rows.get(source_id)
        if row is None:
            continue
        for entry in row["entries"]:
            if entry.get("terminator") or entry["weapon_id"] == 0:
                continue
            weapon = weapons.get(entry["weapon_id"]) or {}
            source_ammo_id = weapon.get("ammo_index") or 0
            if not source_ammo_id:
                continue
            demand = demands.setdefault(source_ammo_id, {
                "source_ammo_id": source_ammo_id,
                "identity_domain": "CMBS Ammo row index",
                "reference_count": 0,
                "source_weapon_ids": [],
                "aircraft_ids": [],
                "references": [],
            })
            demand["reference_count"] += 1
            if entry["weapon_id"] not in demand["source_weapon_ids"]:
                demand["source_weapon_ids"].append(entry["weapon_id"])
            if source_id not in demand["aircraft_ids"]:
                demand["aircraft_ids"].append(source_id)
            demand["references"].append({
                # The shared demand schema's three reference keys name this
                # family's (aircraft row, weapon row, slot) triple; the
                # identity_domains block below states that explicitly.
                "source_selector_id": source_id,
                "source_payload_id": entry["weapon_id"],
                "slot_index": entry["slot_index"],
                "source_aircraft_id": source_id,
                "source_weapon_id": entry["weapon_id"],
                "owners": discovery["owners"].get(source_id) or [],
            })
    for demand in demands.values():
        demand["source_weapon_ids"] = sorted(demand["source_weapon_ids"])
        demand["aircraft_ids"] = sorted(demand["aircraft_ids"])
    ammo_demand: Dict[str, Any] = {
        "schema": AMMO_DEMAND_SCHEMA,
        "producer": PRODUCER,
        "source_title": SOURCE_TITLE,
        "target_title": TARGET_TITLE,
        "family": "type_tag_10_air_support_aircraft_weapons",
        "document": closure_path,
        "source_exe": str(source_exe),
        "document_schema": closure_document.get("schema"),
        "discovery_source": discovery.get("source"),
        "typed_tag9_ids": [],
        "typed_tag10_ids": list(ids),
        "findings": discovery.get("findings") or [],
        "identity_domains": {
            "aircraft": support.TAG10_IDENTITY_DOMAIN,
            "weapon": "CMBS_0x00D617B0_source_weapon_row_stride_0x50",
            "ammo": "CMBS Ammo row index (source Ammo table)",
            "owners": "root/owner formation slot + reach kind from the closure/graph",
            "reference_keys": {
                "source_selector_id": "source type_tag 10 aircraft row index",
                "source_payload_id": "source 0xD617B0 weapon row id",
                "slot_index": "aircraft entry slot 0..4",
                "note": ("the shared aio.cmx2.tag9-support-ammo-demands.v1 schema's "
                         "three reference keys are reused; they name this family's "
                         "aircraft/weapon/slot triple, never a tag-9 selector or "
                         "payload"),
            },
        },
        "rule": (
            "every reached type_tag 10 aircraft row is followed to its five "
            "(weapon id, count) entries and each source weapon row's +0x1C Ammo "
            "row is a demand; the ids are read from the source executable, never "
            "guessed from a same-number table"),
    }
    if demands:
        ammo_demand.update({
            "empty": False,
            "demand_ids": sorted(demands),
            "demands": {str(key): demands[key] for key in sorted(demands)},
        })
    else:
        ammo_demand.update({
            "empty": True,
            "reason": ("no reached type_tag 10 aircraft row carries a nonzero weapon "
                       "with a nonzero Ammo row; an empty demand is emitted"),
            "demand_ids": [],
            "demands": {},
        })
    return ammo_demand


def build_document(*, source_exe: Path, host_exe: Path,
                   closure_document: Dict[str, Any],
                   name_namespace: Optional[Dict[str, Any]],
                   ammo_crosswalk: Optional[Dict[str, Any]],
                   closure_path: Optional[str] = None) -> Dict[str, Any]:
    discovery = discover_tag10_needs(closure_document)
    ids = discovery["ids"]
    source_pe = MiniPE(str(source_exe))
    host_pe = MiniPE(str(host_exe))
    host_native = _read_host_native_rows(host_pe)
    name_lookup = _PreparedNames(name_namespace) if name_namespace is not None else None
    ammo_lookup = _AmmoLookup(ammo_crosswalk) if ammo_crosswalk is not None else None

    scope = read_source_scope(source_pe, ids)
    source_rows = scope["source_rows"]
    source_row_errors = scope["source_row_errors"]
    windows = scope["windows"]
    window_errors = scope["window_errors"]
    weapons = scope["weapons"]
    weapon_errors = scope["weapon_errors"]
    weapon_ammo: Dict[int, Dict[str, Any]] = {}
    for weapon_id in sorted(weapons):
        source_ammo = weapons[weapon_id]["ammo_index"]
        if source_ammo == 0:
            weapon_ammo[weapon_id] = {
                "source_ammo_id": 0, "host_ammo_id": 0,
                "status": "SOURCE_AMMO_ZERO", "resolved": False}
            continue
        if ammo_lookup is None:
            host_ammo_id, status = 0, "AMMO_CROSSWALK_NOT_SUPPLIED"
        else:
            host_ammo_id, status = ammo_lookup(source_ammo)
        weapon_ammo[weapon_id] = {
            "source_ammo_id": source_ammo,
            "host_ammo_id": host_ammo_id or 0,
            "status": status,
            "resolved": bool(host_ammo_id),
        }

    # Probe the parameter windows first; a window row exists only when every
    # Name ordinal resolves.
    window_probe: Dict[int, Dict[str, Any]] = {}
    for window_id, window in sorted(windows.items()):
        if name_lookup is None:
            window_probe[window_id] = {
                "error": "no name namespace was supplied; the window Name ordinals "
                         "cannot be projected"}
            continue
        try:
            row, relocations = build_host_window_row(
                window, union_row=0, name_lookup=name_lookup.lookup)
        except ValueError as exc:
            window_probe[window_id] = {"error": str(exc)}
        else:
            window_probe[window_id] = {"row_hex": row.hex(),
                                       "relocations": relocations,
                                       "name_texts": {
                                           f"0x{offset:02X}": name_lookup.text(
                                               window["name_indices"][f"0x{offset:02X}"])
                                           for offset in HOST_WINDOW_NAME_OFFSETS}}
    installable_windows = sorted(wid for wid, probe in window_probe.items()
                                 if "row_hex" in probe)
    window_union = {wid: HOST_WINDOW_NATIVE_ROWS + rank
                    for rank, wid in enumerate(installable_windows)}

    weapon_probe: Dict[int, Dict[str, Any]] = {}
    for weapon_id, weapon in sorted(weapons.items()):
        dependency = weapon_ammo[weapon_id]
        if not dependency["resolved"]:
            weapon_probe[weapon_id] = {
                "error": (f"source weapon {weapon_id} names source Ammo row "
                          f"{dependency['source_ammo_id']} but the supplied crosswalk "
                          f"resolves no host row ({dependency['status']})")}
            continue
        row, relocations = build_host_weapon_row(
            weapon, union_row=0, host_ammo_id=dependency["host_ammo_id"])
        weapon_probe[weapon_id] = {"row_hex": row.hex(),
                                   "relocations": relocations}
    installable_weapons = sorted(wid for wid, probe in weapon_probe.items()
                                 if "row_hex" in probe)
    weapon_union = {wid: HOST_WEAPON_NATIVE_ROWS + rank
                    for rank, wid in enumerate(installable_weapons)}

    emitted_ids: List[int] = []
    records: List[Dict[str, Any]] = []
    blocked: List[Dict[str, Any]] = []
    for source_id in ids:
        owners = discovery["owners"].get(source_id) or []
        reach_kinds = discovery["reach_kinds"].get(source_id) or []
        row = source_rows.get(source_id)
        problems: List[Dict[str, Any]] = []
        if row is None:
            problems.append({
                "code": BLOCKER_SOURCE_ROW,
                "reason": source_row_errors.get(
                    source_id, "the source id is not positive or was not read"),
                "source_id": source_id})
        else:
            window_id = row["window_index"]
            if window_id not in window_union:
                problems.append({
                    "code": BLOCKER_WINDOW_ROW,
                    "reason": (window_probe.get(window_id) or {}).get(
                        "error") or window_errors.get(
                        window_id, f"window {window_id} is not installable"),
                    "window_index": window_id})
            for entry in row["entries"]:
                if entry.get("terminator"):
                    continue
                weapon_id = entry["weapon_id"]
                if weapon_id not in weapon_union:
                    probe = weapon_probe.get(weapon_id) or {}
                    problems.append({
                        "code": BLOCKER_WEAPON_ROW,
                        "reason": probe.get("error") or weapon_errors.get(
                            weapon_id, f"weapon {weapon_id} is not installable"),
                        "slot_index": entry["slot_index"],
                        "source_weapon_id": weapon_id})
        if problems:
            blocked.append({
                "source_id": source_id,
                "emittable": False,
                "owners": owners,
                "reach_kinds": reach_kinds,
                "blockers": problems,
            })
            records.append({
                "type_tag": 10,
                "kind": "tag10_air_support_row",
                "source_id": source_id,
                "source_title": SOURCE_TITLE,
                "identity_domain": support.TAG10_IDENTITY_DOMAIN,
                "emittable": False,
                "host_target_slot": None,
                "target_identity_domain": "host_aircraft_table_union_row",
                "owners": owners,
                "reach_kinds": reach_kinds,
                "row_ref": None,
                "blocker": problems[0],
                "blockers": problems,
            })
        else:
            emitted_ids.append(source_id)

    aircraft_ids = _allocate_private_aircraft_ids(emitted_ids,
                                                  host_native["aircraft_ids"])
    aircraft_union = {sid: HOST_AIRCRAFT_NATIVE_ROWS + rank
                      for rank, sid in enumerate(emitted_ids)}
    emitted_aircraft_rows: List[Dict[str, Any]] = []
    for source_id in emitted_ids:
        row = source_rows[source_id]
        window_id = row["window_index"]
        weapon_rows = {
            entry["weapon_id"]: weapon_union[entry["weapon_id"]]
            for entry in row["entries"]
            if not entry.get("terminator") and entry["weapon_id"] != 0}
        built, relocations = build_host_aircraft_row(
            row, union_row=aircraft_union[source_id],
            aircraft_id=aircraft_ids[source_id],
            window_union_row=window_union[window_id],
            weapon_union_rows=weapon_rows)
        emitted_aircraft_rows.append({
            "source_id": source_id,
            "union_row": aircraft_union[source_id],
            "row_ordinal": aircraft_union[source_id],
            "aircraft_id": aircraft_ids[source_id],
            "stream_id": aircraft_ids[source_id],
            "window_union_row": window_union[window_id],
            "source_window_index": window_id,
            "purpose": row["purpose"],
            "entries": [
                {"slot_index": entry["slot_index"],
                 "source_weapon_id": entry["weapon_id"],
                 "weapon_union_row": weapon_union[entry["weapon_id"]],
                 "count_i16": entry["count_i16"]}
                for entry in row["entries"] if not entry.get("terminator")],
            "row_hex": built.hex(),
            "row_bytes": len(built),
            "relocations": relocations,
            "source_row_sha256": hashlib.sha256(
                bytes.fromhex(row["row_window_hex"])).hexdigest(),
            "row_sha256": hashlib.sha256(built).hexdigest(),
        })
        owners = discovery["owners"].get(source_id) or []
        reach_kinds = discovery["reach_kinds"].get(source_id) or []
        records.append({
            "type_tag": 10,
            "kind": "tag10_air_support_row",
            "source_id": source_id,
            "source_title": SOURCE_TITLE,
            "identity_domain": support.TAG10_IDENTITY_DOMAIN,
            "emittable": True,
            "host_target_slot": aircraft_union[source_id],
            "target_identity_domain": "host_aircraft_table_union_row",
            "stream_id": aircraft_ids[source_id],
            "stream_identity_domain": "host_aircraft_private_16bit_id_row_plus_04",
            "owners": owners,
            "reach_kinds": reach_kinds,
            "row_ref": ("air_support_union_rows.json#/aircraft_table/appended_rows/"
                        f"{emitted_ids.index(source_id)}"),
            "blocker": None,
            "blockers": [],
            "window": {
                "source_window_index": window_id,
                "union_row": window_union[window_id],
                "token": windows[window_id]["token"],
                "name_texts": {
                    f"0x{offset:02X}": name_lookup.text(
                        windows[window_id]["name_indices"][f"0x{offset:02X}"])
                    for offset in HOST_WINDOW_NAME_OFFSETS},
            },
            "weapons": [
                {
                    "slot_index": entry["slot_index"],
                    "source_weapon_id": entry["weapon_id"],
                    "weapon_union_row": weapon_union[entry["weapon_id"]],
                    "count_i16": entry["count_i16"],
                    "ammo": weapon_ammo.get(entry["weapon_id"]),
                }
                for entry in row["entries"] if not entry.get("terminator")],
        })

    # Dense windows and weapons, rebuilt with their final union row.
    emitted_window_rows: List[Dict[str, Any]] = []
    for window_id in installable_windows:
        window = windows[window_id]
        row, relocations = build_host_window_row(
            window, union_row=window_union[window_id],
            name_lookup=name_lookup.lookup)
        emitted_window_rows.append({
            "source_window_index": window_id,
            "union_row": window_union[window_id],
            "token": window["token"],
            "name_texts": window_probe[window_id]["name_texts"],
            "row_hex": row.hex(),
            "relocations": relocations,
        })
    blocked_window_rows = [
        {"source_window_index": wid, "error": probe["error"]}
        for wid, probe in sorted(window_probe.items()) if "row_hex" not in probe]

    emitted_weapon_rows: List[Dict[str, Any]] = []
    for weapon_id in installable_weapons:
        row, relocations = build_host_weapon_row(
            weapons[weapon_id], union_row=weapon_union[weapon_id],
            host_ammo_id=weapon_ammo[weapon_id]["host_ammo_id"])
        emitted_weapon_rows.append({
            "source_weapon_id": weapon_id,
            "union_row": weapon_union[weapon_id],
            "ammo": weapon_ammo[weapon_id],
            "row_hex": row.hex(),
            "relocations": relocations,
        })
    blocked_weapon_rows = [
        {"source_weapon_id": wid, "ammo": weapon_ammo.get(wid),
         "error": probe["error"]}
        for wid, probe in sorted(weapon_probe.items()) if "row_hex" not in probe]

    # Ammo demand: every nonzero Ammo row a reached aircraft weapon points at,
    # whether or not its host row is already resolved.  The document uses the
    # shared support-demand schema so the existing Ammo producer can consume it
    # as one more --support_demand input (the wiring is the public importer's).
    ammo_demand = build_ammo_demand(
        discovery=discovery, source_rows=source_rows, weapons=weapons,
        closure_document=closure_document, closure_path=closure_path,
        source_exe=source_exe)

    source_document = {
        "schema": SOURCE_SCHEMA,
        "producer": PRODUCER,
        "source_title": SOURCE_TITLE,
        "target_title": TARGET_TITLE,
        "source_program": str(source_exe),
        "host_program": str(host_exe),
        "closure": closure_path,
        "source_geometry": {
            "aircraft_row": {
                "base_va": f"0x{support.TAG10_ROW_BASE_VA:08X}",
                "stride": support.TAG10_ROW_STRIDE,
                "rows": support.TAG10_ROW_COUNT,
                "end_va": f"0x{support.TAG10_ROW_END_VA:08X}",
                "end_evidence": ("the 32 * 0x158 table ends exactly at 0xB81ED8, "
                                 "the type_tag 9 selector base"),
            },
            "window_row": {
                "base_va": f"0x{support.TAG10_WINDOW_RECORD_BASE_VA:08X}",
                "field_base_va": f"0x{support.TAG10_WINDOW_FIELD_BASE_VA:08X}",
                "stride": support.TAG10_WINDOW_ROW_STRIDE,
                "rows": support.TAG10_WINDOW_ROW_COUNT,
                "end_va": f"0x{support.TAG10_WINDOW_ROW_END_VA:08X}",
                "record_ordinal_offset": support.TAG10_WINDOW_RECORD_ORDINAL_OFFSET,
                "field_offset": support.TAG10_WINDOW_FIELD_OFFSET,
                "field_bytes": support.TAG10_WINDOW_FIELD_BYTES,
                "row_layout": ("physical record: +0x00 row ordinal, +0x04..+0x3B "
                               "window fields; the consumer field base is record "
                               "+0x04, so a field-base row's +0x38 is the next "
                               "record's +0x00 ordinal, not a field"),
            },
            "weapon_row": {
                "base_va": f"0x{support.TAG10_WEAPON_ROW_BASE_VA:08X}",
                "stride": support.TAG10_WEAPON_ROW_STRIDE,
                "window_bytes": support.TAG10_WEAPON_ROW_BYTES,
            },
        },
        "host_geometry": {
            "aircraft_row": {
                "base_va": f"0x{HOST_AIRCRAFT_BASE_VA:08X}",
                "id_column_va": f"0x{HOST_AIRCRAFT_ID_COLUMN_VA:08X}",
                "stride": HOST_AIRCRAFT_ROW_STRIDE,
                "native_rows": HOST_AIRCRAFT_NATIVE_ROWS,
                "row_end_va": f"0x{HOST_AIRCRAFT_ROW_END_VA:08X}",
                "id_scan_bound_va": f"0x{HOST_AIRCRAFT_ID_SCAN_BOUND_VA:08X}",
                "field_offsets": {
                    "ordinal": f"0x{HOST_AIRCRAFT_ORDINAL_OFFSET:02X}",
                    "id": f"0x{HOST_AIRCRAFT_ID_OFFSET:02X}",
                    "window": f"0x{HOST_AIRCRAFT_WINDOW_OFFSET:02X}",
                    "purpose": f"0x{HOST_AIRCRAFT_PURPOSE_OFFSET:02X}",
                    "entries": f"0x{HOST_AIRCRAFT_ENTRY_OFFSET:02X}",
                    "purpose_structure":
                        f"0x{HOST_AIRCRAFT_PURPOSE_STRUCTURE_OFFSET:02X}",
                },
            },
            "window_row": {
                "base_va": f"0x{HOST_WINDOW_RECORD_BASE_VA:08X}",
                "field_base_va": f"0x{HOST_WINDOW_FIELD_BASE_VA:08X}",
                "stride": HOST_WINDOW_ROW_STRIDE,
                "native_rows": HOST_WINDOW_NATIVE_ROWS,
                "record_ordinal_offset": HOST_WINDOW_RECORD_ORDINAL_OFFSET,
                "field_offset": HOST_WINDOW_FIELD_OFFSET,
                "field_bytes": HOST_WINDOW_FIELD_BYTES,
                "native_ordinals": host_native["window_ordinals"],
                "native_ordinal_mismatches": host_native["window_ordinal_mismatches"],
                "row_layout": HOST_WINDOW_RECORD_PREFIX,
            },
            "weapon_row": {
                "base_va": f"0x{HOST_WEAPON_BASE_VA:08X}",
                "stride": HOST_WEAPON_ROW_STRIDE,
                "native_rows": HOST_WEAPON_NATIVE_ROWS,
            },
            "native_prefix_sha256": {
                "aircraft": host_native["aircraft_prefix_sha256"],
                "window": host_native["window_prefix_sha256"],
                "weapon": host_native["weapon_prefix_sha256"],
            },
        },
        "discovery": discovery,
        "source_rows": [source_rows[sid] for sid in sorted(source_rows)],
        "source_row_errors": {str(key): value
                              for key, value in sorted(source_row_errors.items())},
        "source_windows": [windows[wid] for wid in sorted(windows)],
        "source_window_errors": {str(key): value
                                 for key, value in sorted(window_errors.items())},
        "source_weapons": [weapons[wid] for wid in sorted(weapons)],
        "source_weapon_errors": {str(key): value
                                 for key, value in sorted(weapon_errors.items())},
        "weapon_ammo": {str(key): value
                        for key, value in sorted(weapon_ammo.items())},
    }

    installable = bool(emitted_aircraft_rows) and not blocked
    document = {
        "schema": ROWS_SCHEMA,
        "producer": PRODUCER,
        "source_title": SOURCE_TITLE,
        "target_title": TARGET_TITLE,
        "source_program": str(source_exe),
        "host_program": str(host_exe),
        "closure": closure_path,
        "installable": installable,
        "install_blocker": None if installable else BLOCKER_AIRCRAFT_ENTRY,
        "why_not_installable": None if installable else (
            "at least one reached type_tag 10 aircraft row has an unresolved "
            "window/weapon/Ammo dependency; blocked rows are listed, never "
            "zero-filled"),
        "identity_rule": (
            "source: the CMBS formation type_tag 10 leaf value is the source "
            "aircraft row index (FUN_0072D260 case 10 does IMUL id,0x158 and "
            "FUN_006F70F0 addresses the row directly; no scan), so source id == "
            "source row index.  host: each private physical row carries its union "
            "row index at +0x00 and a dense private 16-bit id at +0x04; the "
            "runtime node/leaf field and FUN_006EE2B0/FUN_0057C040 case 10 consume "
            "the union row index, while the save/stream token consumed by "
            "FUN_00728160 is the +0x04 id and is resolved back to the row index by "
            "FUN_006E7AB0.  The private stream id is deterministic: 0x4000 + "
            "source aircraft row index, never a per-scope rank, so the same source "
            "row carries the same token in every pack and the loader refuses a "
            "mismatch or a collision.  aircraft/window/weapon union rows are "
            "assigned densely as host native row count + rank over the sorted "
            "source identity; the loader re-assigns the global union rows across "
            "loaded packs, so the numbers here are a same-pack plan"),
        "discovery": discovery,
        "host_geometry": {
            "aircraft_table": {
                "host_base_va": f"0x{HOST_AIRCRAFT_BASE_VA:08X}",
                "id_column_va": f"0x{HOST_AIRCRAFT_ID_COLUMN_VA:08X}",
                "host_native_rows": HOST_AIRCRAFT_NATIVE_ROWS,
                "stride": HOST_AIRCRAFT_ROW_STRIDE,
                "row_end_va": f"0x{HOST_AIRCRAFT_ROW_END_VA:08X}",
                "id_scan_bound_va": f"0x{HOST_AIRCRAFT_ID_SCAN_BOUND_VA:08X}",
                "native_ordinals": host_native["aircraft_ordinals"],
                "native_ordinal_mismatches": host_native["aircraft_ordinal_mismatches"],
                "native_ids": host_native["aircraft_ids"],
            },
            "window_table": {
                "host_base_va": f"0x{HOST_WINDOW_RECORD_BASE_VA:08X}",
                "host_field_base_va": f"0x{HOST_WINDOW_FIELD_BASE_VA:08X}",
                "host_native_rows": HOST_WINDOW_NATIVE_ROWS,
                "stride": HOST_WINDOW_ROW_STRIDE,
                "record_ordinal_offset": HOST_WINDOW_RECORD_ORDINAL_OFFSET,
                "field_offset": HOST_WINDOW_FIELD_OFFSET,
                "field_bytes": HOST_WINDOW_FIELD_BYTES,
                "native_ordinals": host_native["window_ordinals"],
                "native_ordinal_mismatches": host_native["window_ordinal_mismatches"],
                "native_tokens": host_native["window_tokens"],
            },
            "weapon_table": {
                "host_base_va": f"0x{HOST_WEAPON_BASE_VA:08X}",
                "host_native_rows": HOST_WEAPON_NATIVE_ROWS,
                "stride": HOST_WEAPON_ROW_STRIDE,
                "record_ordinal_offset": HOST_WEAPON_RECORD_ORDINAL_OFFSET,
                "field_offset": HOST_WEAPON_FIELD_OFFSET,
                "native_ordinals": host_native["weapon_ordinals"],
                "native_ordinal_mismatches": host_native["weapon_ordinal_mismatches"],
                "native_discriminators": host_native["weapon_discriminators"],
            },
            "native_prefix_sha256": {
                "aircraft": host_native["aircraft_prefix_sha256"],
                "window": host_native["window_prefix_sha256"],
                "weapon": host_native["weapon_prefix_sha256"],
            },
        },
        "records": records,
        "aircraft_table": {
            "host_base_va": f"0x{HOST_AIRCRAFT_BASE_VA:08X}",
            "host_native_rows": HOST_AIRCRAFT_NATIVE_ROWS,
            "stride": HOST_AIRCRAFT_ROW_STRIDE,
            "appended_rows": emitted_aircraft_rows,
            "blocked_rows": blocked,
        },
        "window_table": {
            "host_base_va": f"0x{HOST_WINDOW_RECORD_BASE_VA:08X}",
            "host_field_base_va": f"0x{HOST_WINDOW_FIELD_BASE_VA:08X}",
            "host_native_rows": HOST_WINDOW_NATIVE_ROWS,
            "stride": HOST_WINDOW_ROW_STRIDE,
            "record_ordinal_offset": HOST_WINDOW_RECORD_ORDINAL_OFFSET,
            "field_offset": HOST_WINDOW_FIELD_OFFSET,
            "field_bytes": HOST_WINDOW_FIELD_BYTES,
            "row_layout": HOST_WINDOW_RECORD_PREFIX,
            "appended_rows": emitted_window_rows,
            "blocked_rows": blocked_window_rows,
        },
        "weapon_table": {
            "host_base_va": f"0x{HOST_WEAPON_BASE_VA:08X}",
            "host_native_rows": HOST_WEAPON_NATIVE_ROWS,
            "stride": HOST_WEAPON_ROW_STRIDE,
            "record_ordinal_offset": HOST_WEAPON_RECORD_ORDINAL_OFFSET,
            "field_offset": HOST_WEAPON_FIELD_OFFSET,
            "row_layout": HOST_WEAPON_RECORD_PREFIX,
            "appended_rows": emitted_weapon_rows,
            "blocked_rows": blocked_weapon_rows,
        },
        "ammo_demand_document": ammo_demand,
        "required_consumer": {
            "owner": ("the public pack/group/import owner wires the loader; the "
                      "class-specific native module is "
                      "aio/middleware/src/air_support_union.{h,cpp}"),
            "native_installers": [
                "InstallAirSupportAircraftTableUnion",
                "InstallAirSupportWindowTableUnion",
                "InstallAirSupportWeaponTableUnion",
            ],
            "native_module_contract": (
                "each installer copies the host native prefix from the image "
                "(aircraft: 102*0x80 bytes from the physical row base 0x00B74A70 "
                "to 0x00B77D70; it never copies 0x00B77D70..0x00B77D73, which is "
                "the adjacent type_tag 9 selector row's first dword; window: "
                "24*0x3C bytes from the physical record base 0x00B74350 to "
                "0x00B748F0, including each record's +0x00 ordinal and never the "
                "following table's 0x00B748F0 ordinal), appends these rows "
                "densely, retargets the generated operand whitelist including "
                "the 0x00B74A70 row-base operand at 0x006EB15D, and raises the "
                "FUN_006EE730 ballistic writer bound immediate 0x2B (CMP EAX,0x2B "
                "after MOV EAX,[0x00E3FFA0]; the loop body then covers rows "
                "0..0x2A = the 43 native rows) to the union weapon row count, so "
                "private weapon rows receive their +0x4C runtime chart pointer.  "
                "Window operand sites are field-base relative (0x00B74354 = "
                "record+0x04), so their generated deltas already include the +4 "
                "record prefix and the union allocation starts at the record base"),
            "loader_side": (
                "ShadowTable assigns the aircraft/window/weapon union rows globally "
                "by (source_title, source id).  Two different type_tag 10 fields "
                "must not be conflated: (1) the runtime formation leaf / TOE node "
                "field at node+0x0C is the aircraft UNION ROW index (102+rank) - "
                "FUN_0057C040/FUN_0057B660 case 10 pass it to FUN_006EE2B0, which "
                "multiplies by 0x80; writing the private id here would read far "
                "past every table.  (2) the saved-game/stream token is the private "
                "16-bit aircraft id stored at row+0x04 (0x4000 + source aircraft "
                "row index, the same value in every scope); FUN_00728160 case 10 "
                "reads it and resolves it with FUN_006E7AB0 to the union row index, "
                "and FUN_006E7AB0 returns 1 on a miss, so an unknown or row-index "
                "token silently selects row 1 - which is why the loader refuses a "
                "non-deterministic or colliding token.  Window and weapon private "
                "rows carry their installed physical row index at +0x00 (the same "
                "invariant as every native row); if the loader renumbers union rows "
                "across packs, it must rewrite those +0x00 ordinals to the merged "
                "physical row index before installation"),
            "pack_builder_side": (
                "read_personnel_group_rows must admit type_tag 10 in the new "
                "air_support_unit_records collection (the flat routes list stays "
                "5/6 and support_unit_records stays 9), and pack_builder must "
                "carry data/air_support_union_rows.json"),
            "ammo_producer_side": (
                "append this document's ammo_demand_document to the same run's "
                "--ammo-demand-inputs 'support_demand' list before the final Ammo "
                "pass; it uses the shared aio.cmx2.tag9-support-ammo-demands.v1 "
                "schema so the existing validator consumes it unchanged"),
        },
        "summary": {
            "tag10_record_count": len(ids),
            "tag10_emittable": len(emitted_aircraft_rows),
            "tag10_blocked": len(blocked),
            "window_rows_planned": len(emitted_window_rows),
            "window_rows_blocked": len(blocked_window_rows),
            "weapon_rows_planned": len(emitted_weapon_rows),
            "weapon_rows_blocked": len(blocked_weapon_rows),
            "ammo_dependency_count": sum(
                demand["reference_count"]
                for demand in ammo_demand["demands"].values()),
            "ammo_demand_ids": list(ammo_demand["demand_ids"]),
            "aircraft_union_row_range": (
                [HOST_AIRCRAFT_NATIVE_ROWS,
                 HOST_AIRCRAFT_NATIVE_ROWS + len(emitted_aircraft_rows) - 1]
                if emitted_aircraft_rows else None),
            "window_union_row_range": (
                [HOST_WINDOW_NATIVE_ROWS,
                 HOST_WINDOW_NATIVE_ROWS + len(emitted_window_rows) - 1]
                if emitted_window_rows else None),
            "weapon_union_row_range": (
                [HOST_WEAPON_NATIVE_ROWS,
                 HOST_WEAPON_NATIVE_ROWS + len(emitted_weapon_rows) - 1]
                if emitted_weapon_rows else None),
        },
    }
    return {"rows_document": document,
            "ammo_demand_document": ammo_demand,
            "source_document": source_document}


def _write(path: Path, document: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(document, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
        encoding="utf-8", newline="\n")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=("Convert the closure's type_tag 10 air-support (aircraft) rows "
                     "into host aircraft/window/weapon union rows"))
    parser.add_argument("--source-exe", type=Path, required=True,
                        help="CMBS executable read statically")
    parser.add_argument("--host-exe", type=Path,
                        help=("CMSF2 executable read statically; required unless "
                              "--demand-only"))
    parser.add_argument("--closure", type=Path, required=True,
                        help=("aio.cmx2.root-closure.v1 or a personnel graph carrying "
                              "report.tag10_records; the source id set is read from it"))
    parser.add_argument("--name-namespace", type=Path,
                        help=("aio.cmbs.name-namespace.v1 prepared Name namespace; "
                              "required unless --demand-only"))
    parser.add_argument("--ammo-crosswalk", type=Path,
                        help=("aio.ammo-crosswalk.v1 (must include the tag-10 demand); "
                              "required unless --demand-only"))
    parser.add_argument("--rows-out", type=Path,
                        help=("aio.cmx2.tag10-air-support-union-rows.v1 plan document; "
                              "required unless --demand-only"))
    parser.add_argument("--ammo-demand-out", type=Path, required=True,
                        help="shared support Ammo demand document for the Ammo pass")
    parser.add_argument("--source-records-out", type=Path, default=None,
                        help="source rows/windows/weapons and the host geometry evidence")
    parser.add_argument("--demand-only", action="store_true",
                        help=("emit only the source Ammo demand of the reached type_tag 10 "
                              "aircraft, before any host/Name/crosswalk input exists; the "
                              "same demand document feeds every Ammo pass"))
    args = parser.parse_args(argv)
    if not args.demand_only:
        missing = [name for name, value in (
            ("--host-exe", args.host_exe),
            ("--name-namespace", args.name_namespace),
            ("--ammo-crosswalk", args.ammo_crosswalk),
            ("--rows-out", args.rows_out)) if value is None]
        if missing:
            parser.error("the following arguments are required: " + ", ".join(missing))
    try:
        closure = _load_json(args.closure, "closure")
        if args.demand_only:
            discovery = discover_tag10_needs(closure)
            scope = read_source_scope(MiniPE(str(args.source_exe)), discovery["ids"])
            ammo_demand = build_ammo_demand(
                discovery=discovery, source_rows=scope["source_rows"],
                weapons=scope["weapons"], closure_document=closure,
                closure_path=str(args.closure), source_exe=args.source_exe)
            _write(args.ammo_demand_out, ammo_demand)
            print(json.dumps({key: ammo_demand[key] for key in (
                "empty", "demand_ids", "typed_tag10_ids")}, ensure_ascii=False))
            return 0
        name_namespace = _load_json(args.name_namespace, "name namespace")
        ammo_crosswalk = _load_json(args.ammo_crosswalk, "ammo crosswalk")
        result = build_document(
            source_exe=args.source_exe, host_exe=args.host_exe,
            closure_document=closure, name_namespace=name_namespace,
            ammo_crosswalk=ammo_crosswalk, closure_path=str(args.closure))
    except (OSError, ValueError) as exc:
        parser.exit(2, f"refused: {exc}\n")
    _write(args.rows_out, result["rows_document"])
    _write(args.ammo_demand_out, result["ammo_demand_document"])
    if args.source_records_out is not None:
        _write(args.source_records_out, result["source_document"])
    print(json.dumps(result["rows_document"]["summary"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
