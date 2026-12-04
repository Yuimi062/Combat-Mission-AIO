#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Static source rows for the CMBS type-5 squad and type-6 team families.

The same 0x54 team family is also the row a converted vehicle pool slot names
through ``FUN_0072C990``/``FUN_0072E7F0`` case 4 (the typed pool-crew source
document, ``aio.cmx2.pool-crew-source-rows.v1``).  Those rows are read with the
same reader/geometry here and stay a *reach*, not a second family: the source
identity is the team-row index in both cases.

The two families exist in both titles with the same physical geometry, so this
module reads only the recorded fields and never invents a host index:

===========================  ==========  ======  ==================================
family                       base VA     stride  rows / window
===========================  ==========  ======  ==================================
CMBS type-5 squad row        0x00B7D840  0x28    80 (documented 1..79)
CMBS type-6 team row         0x00B88890  0x54    475 crew windows (5..474)
CMSF2 type-5 squad row       0x00B729D0  0x28    125
CMSF2 type-6 team row        0x00B7C724  0x54    749
===========================  ==========  ======  ==================================

Evidence: ``aio/analysis/cross_title_unit_mapping.md`` sections 2 and 3 (squad
``FUN_006d4ce0`` token scan 0x00B729D4..0x00B73D5C, constructor
``FUN_006d4d00`` ``0x00B729D0 + id*0x28``; team ``FUN_00702d70`` token scan
0x00B7C724..0x00B8BCE8, constructor ``FUN_00703110``) and
``aio/tools/source_crew_records.py`` (the crew view is a type-6 team row's
``+0x04`` consumer window; the ``+0x18`` slot array there is the team row's
``+0x1C``).

Squad row (0x28)::

    +0x00 u32 row key (= row index in the source table)
    +0x04 u32 persisted token (16-bit domain checked by the host token scan)
    +0x08 u32 title-local Name index (native host rows hold 2076 "Rifle")
    +0x0C u32 title-local Name index (native host rows hold 2305 "Squad")
    +0x10 u32 zero in every analyzed row
    +0x14 u32 zero in every analyzed row
    +0x18 u8  formation-type flag, +0x19..+0x1B padding
    +0x1C u32 team slot 0 -> type-6 team row
    +0x20 u32 team slot 1
    +0x24 u32 team slot 2

Team row (0x54), crew view = row + 0x04 (0x50 bytes)::

    row +0x00 u32 row key (= row index)
    crew +0x00 u16 persisted token
    crew +0x04 u32 header dword (carried verbatim; host crew rows hold 0x13)
    crew +0x08 u32 title-local Name index (the crew header)
    crew +0x0C u32 title-local Name index (the crew header; "Team" in CMSF2)
    crew +0x10 u32 zero in every analyzed row
    crew +0x14 u32 zero in every analyzed row
    crew +0x18 7 x {u32 crew-definition row, u32 seat value}
    crew +0x50 NOT a field: the next row's +0x00 identity prefix

Every read goes through ``MiniPE.read_bytes_at_va`` so a row is only used when
every byte is file-backed PE data; a non-file-backed range is an error, never
zero fill.

This module emits static source facts plus the payload builder that applies the
caller's typed relocations (Name index -> prepared host Name index, source team
id -> pack-local team reference tag, source crew-definition row -> allocated
private crew-definition reference). It never writes a source id into a host
field and never decides a host union row on its own.
"""

from __future__ import annotations

import struct
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from parser_cmbs import MiniPE  # noqa: E402

SCHEMA = "aio.cmx2.group-source-records.v1"
SUPPORT_AMMO_DEMAND_SCHEMA = "aio.cmx2.tag9-support-ammo-demands.v1"
HELPER = "source_group_records.py"

SOURCE_TITLE = "CMBS"
TARGET_TITLE = "CMSF2"

# ---------------------------------------------------------------------------
# Source geometry.
# ---------------------------------------------------------------------------

SQUAD_BASE_VA = 0x00B7D840
SQUAD_STRIDE = 0x28
SQUAD_READER_ROWS = 80
SQUAD_ROW_KEY_OFFSET = 0x00
SQUAD_TOKEN_OFFSET = 0x04
SQUAD_NAME_HEADER_OFFSETS = (0x08, 0x0C)
SQUAD_ZERO_OFFSETS = (0x10, 0x14)
SQUAD_FORMATION_TYPE_OFFSET = 0x18
SQUAD_TEAM_OFFSET = 0x1C
SQUAD_TEAM_COUNT = 3

TEAM_BASE_VA = 0x00B88890
TEAM_STRIDE = 0x54
TEAM_ROW_KEY_OFFSET = 0x00
CREW_VIEW_OFFSET_FROM_TEAM_ROW = 0x04
CREW_VIEW_FIELD_BYTES = 0x50
CREW_TOKEN_OFFSET = 0x00
CREW_HEADER_OFFSETS = (0x04, 0x08, 0x0C, 0x10, 0x14)
# crew +0x08 / +0x0C are the two title-local Name indices; the analyzed host
# crew-template rows carry prepared Name indices at the same two positions
# (0x41E/0x99D in every analyzed native row), so they are the only header
# dwords a converter must relocate.
CREW_NAME_HEADER_SLOTS = (1, 2)
CREW_SLOT_OFFSET = 0x18
CREW_SLOT_STRIDE = 0x08
CREW_SLOT_COUNT = 7
CREW_SELF_INDEX_OFFSET = 0x50

# ---------------------------------------------------------------------------
# Host geometry (read for native token sets and for the union padding rules).
# ---------------------------------------------------------------------------

HOST_SQUAD_BASE_VA = 0x00B729D0
HOST_SQUAD_STRIDE = 0x28
HOST_SQUAD_ROWS = 125
HOST_SQUAD_TOKEN_OFFSET = 0x04
HOST_CREW_TEMPLATE_BASE_VA = 0x00B7C724
HOST_CREW_TEMPLATE_STRIDE = 0x54
HOST_CREW_TEMPLATE_ROWS = 749
HOST_CREW_TEMPLATE_TOKEN_OFFSET = 0x00

# Pack-local reference tags (must match shadow_table.h).
SQUAD_TEAM_REFERENCE_BASE = 0x4A000000
PRIVATE_CREW_DEFINITION_REFERENCE_BASE = 0x43000000

# Host native crew-definition row count: a slot dword0 below this bound is a
# native row index, everything above it must be a pack-local reference tag.
NATIVE_CREW_DEFINITION_ROWS = 815

# The typed pool-crew source document (``export_pool_crew_source_rows.py``).
# Its rows are the same 0x54 team rows, reached through a converted vehicle
# pool slot (source ``FUN_0072C990`` preserves a positive ``node+0x18`` and
# ``FUN_0072E7F0`` case 4 reads it through ``FUN_0070B500``) instead of a
# type-tag 6 team leaf.  The reach decides the route tag, never the row bytes.
POOL_CREW_SOURCE_SCHEMA = "aio.cmx2.pool-crew-source-rows.v1"
POOL_CREW_REACH = "formation_type_tag_3_pool_slot"
POOL_CREW_REFERENCE_KIND = "formation_tag3_pool_crew_view"

GEOMETRY = {
    "source_squad": {
        "base_va": f"0x{SQUAD_BASE_VA:08X}",
        "stride": SQUAD_STRIDE,
        "reader_rows": SQUAD_READER_ROWS,
        "identity_domain": "CMBS type_tag_5 squad table index",
        "evidence": "analysis/cross_title_unit_mapping.md sections 2.1-2.3",
    },
    "source_team": {
        "base_va": f"0x{TEAM_BASE_VA:08X}",
        "stride": TEAM_STRIDE,
        "crew_view_offset": CREW_VIEW_OFFSET_FROM_TEAM_ROW,
        "crew_view_bytes": CREW_VIEW_FIELD_BYTES,
        "identity_domain": "CMBS type_tag_6 team table index",
        "evidence": ("analysis/cross_title_unit_mapping.md sections 3.1-3.3; "
                     "tools/source_crew_records.py crew-view geometry"),
    },
    "host_squad": {
        "base_va": f"0x{HOST_SQUAD_BASE_VA:08X}",
        "stride": HOST_SQUAD_STRIDE,
        "rows": HOST_SQUAD_ROWS,
        "token_offset": HOST_SQUAD_TOKEN_OFFSET,
        "evidence": "analysis/cross_title_unit_mapping.md section 2",
    },
    "host_crew_template": {
        "base_va": f"0x{HOST_CREW_TEMPLATE_BASE_VA:08X}",
        "stride": HOST_CREW_TEMPLATE_STRIDE,
        "rows": HOST_CREW_TEMPLATE_ROWS,
        "token_offset": HOST_CREW_TEMPLATE_TOKEN_OFFSET,
        "self_index_offset": CREW_SELF_INDEX_OFFSET,
        "evidence": "analysis/cross_title_unit_mapping.md section 3",
    },
}


class GroupSourceError(Exception):
    """A source row is not readable, not file-backed, or self-inconsistent."""


def open_pe(path: Any) -> MiniPE:
    return MiniPE(str(path))


def _read_row(pe: MiniPE, base_va: int, stride: int, index: int, label: str) -> Dict[str, Any]:
    va = base_va + index * stride
    try:
        if hasattr(pe, "read_bytes_at_va"):
            raw = pe.read_bytes_at_va(va, stride)
            offset = pe.va_to_file_offset(va)
        else:  # pragma: no cover - older MiniPE without the strict reader
            offset = pe.va_to_file_offset(va)
            raw = pe.data[offset:offset + stride]
    except ValueError as exc:
        raise GroupSourceError(
            f"{label} row {index} at 0x{va:08X} is not a file-backed PE range: {exc}") from exc
    if raw is None or len(raw) != stride:
        raise GroupSourceError(
            f"{label} row {index} at 0x{va:08X} read {len(raw or b'')} of {stride} bytes")
    return {"va": va, "file_offset": offset, "raw": raw}


def _u32(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<I", raw, offset)[0]


def _u16(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<H", raw, offset)[0]


def read_squad_row(pe: MiniPE, squad_id: int) -> Dict[str, Any]:
    """Read one CMBS type-5 squad row and decode its recorded fields."""
    if squad_id <= 0:
        raise GroupSourceError(f"squad id {squad_id} is not a positive row index")
    read = _read_row(pe, SQUAD_BASE_VA, SQUAD_STRIDE, squad_id, "squad")
    raw = read["raw"]
    row_key = _u32(raw, SQUAD_ROW_KEY_OFFSET)
    if row_key != squad_id:
        raise GroupSourceError(
            f"squad row {squad_id} at 0x{read['va']:08X} carries row key {row_key}; the "
            "table index and the row key disagree")
    team_ids = [_u32(raw, SQUAD_TEAM_OFFSET + i * 4) for i in range(SQUAD_TEAM_COUNT)]
    slots = [{"slot_index": i, "team_id": team_ids[i]} for i in range(SQUAD_TEAM_COUNT)]
    return {
        "source_squad_id": squad_id,
        "identity_domain": "CMBS type_tag_5 squad table index",
        "row_va": f"0x{read['va']:08X}",
        "row_file_offset": read["file_offset"],
        "raw_hex": raw.hex(),
        "row_key": row_key,
        "token": _u16(raw, SQUAD_TOKEN_OFFSET),
        "token_source": "source squad row +0x04 (16-bit persisted token)",
        "name_header_indices": {
            f"0x{offset:02X}": _u32(raw, offset) for offset in SQUAD_NAME_HEADER_OFFSETS},
        "reserved_zero_words": {
            f"0x{offset:02X}": _u32(raw, offset) for offset in SQUAD_ZERO_OFFSETS},
        "formation_type": raw[SQUAD_FORMATION_TYPE_OFFSET],
        "formation_type_padding_hex": raw[
            SQUAD_FORMATION_TYPE_OFFSET + 1:SQUAD_FORMATION_TYPE_OFFSET + 4].hex(),
        "team_ids": team_ids,
        "team_slots": slots,
    }


def read_team_row(pe: MiniPE, team_id: int) -> Dict[str, Any]:
    """Read one CMBS type-6 team row and its +0x04 crew view."""
    if team_id <= 0:
        raise GroupSourceError(f"team id {team_id} is not a positive row index")
    read = _read_row(pe, TEAM_BASE_VA, TEAM_STRIDE, team_id, "team")
    raw = read["raw"]
    row_key = _u32(raw, TEAM_ROW_KEY_OFFSET)
    if row_key != team_id:
        raise GroupSourceError(
            f"team row {team_id} at 0x{read['va']:08X} carries row key {row_key}; the "
            "table index and the row key disagree")
    crew = raw[CREW_VIEW_OFFSET_FROM_TEAM_ROW:CREW_VIEW_OFFSET_FROM_TEAM_ROW + CREW_VIEW_FIELD_BYTES]
    token = _u16(crew, CREW_TOKEN_OFFSET)
    headers = [_u32(crew, offset) for offset in CREW_HEADER_OFFSETS]
    slots = []
    for index in range(CREW_SLOT_COUNT):
        offset = CREW_SLOT_OFFSET + index * CREW_SLOT_STRIDE
        slots.append({
            "slot_index": index,
            "crew_definition_row": _u32(crew, offset),
            "seat_value": _u32(crew, offset + 4),
        })
    # A zero crew-definition row terminates the occupied seat list; a later
    # nonzero seat after a zero would mean the row does not follow the
    # analyzed contiguous-seat rule, so it is reported instead of dropped.
    occupied = [slot for slot in slots if slot["crew_definition_row"] != 0]
    first_zero = next((slot["slot_index"] for slot in slots
                       if slot["crew_definition_row"] == 0), CREW_SLOT_COUNT)
    trailing = [slot["slot_index"] for slot in slots[first_zero:]
                if slot["crew_definition_row"] != 0]
    return {
        "source_team_id": team_id,
        "identity_domain": "CMBS type_tag_6 team table index",
        "row_va": f"0x{read['va']:08X}",
        "row_file_offset": read["file_offset"],
        "row_raw_hex": raw.hex(),
        "crew_view_va": f"0x{read['va'] + CREW_VIEW_OFFSET_FROM_TEAM_ROW:08X}",
        "crew_view_raw_hex": crew.hex(),
        "row_key": row_key,
        "token": token,
        "token_source": "crew view +0x00 = team row +0x04 (16-bit persisted token)",
        "headers": [{"offset": f"0x{offset:02X}", "value": headers[i]}
                    for i, offset in enumerate(CREW_HEADER_OFFSETS)],
        "name_header_values": {
            f"0x{CREW_HEADER_OFFSETS[slot]:02X}": headers[slot] for slot in CREW_NAME_HEADER_SLOTS},
        "slots": slots,
        "occupied_slot_count": len(occupied),
        "slots_after_first_zero": trailing,
        "crew_self_index_offset_note": (
            "crew +0x50 is the next team row's +0x00 identity prefix, never a field"),
    }


def team_row_va(team_id: int) -> int:
    """The source team-row address of one team-row / crew-view index."""
    return TEAM_BASE_VA + team_id * TEAM_STRIDE


def _u32_field(entry: Any, key: str, label: str) -> int:
    value = entry.get(key) if isinstance(entry, dict) else None
    if type(value) is not int or value < 0:
        raise GroupSourceError(f"{label} carries no non-negative integer {key}: {entry!r}")
    return value


def read_pool_crew_source(document: Dict[str, Any],
                          graph_crew_template_ids: Optional[Sequence[int]] = None
                          ) -> Dict[str, Any]:
    """Read the typed pool-crew source document (no executable access).

    Every row of the document names a source team-row index and one owning
    ``(formation, pool slot, slot, count)`` reference.  The captured crew view
    is carried here for the byte cross-check
    (:func:`cross_check_pool_crew_rows`); the row content itself is always read
    from the source executable, so the document can never act as the bytes.

    ``graph_crew_template_ids`` is the personnel graph's own declaration of the
    crew templates its requested roots reach.  A pool row outside that set is
    an out-of-scope row and is refused instead of widened into the closure.
    """
    if not isinstance(document, dict):
        raise GroupSourceError("pool crew source rows must be a JSON object")
    schema = document.get("schema")
    if schema != POOL_CREW_SOURCE_SCHEMA:
        raise GroupSourceError(
            f"pool crew source rows schema must be {POOL_CREW_SOURCE_SCHEMA!r}, got {schema!r}")
    rows = document.get("rows")
    if not isinstance(rows, list):
        raise GroupSourceError("pool crew source rows carry no rows list")
    views = {
        view.get("source_crew_template_id"): view
        for view in document.get("crew_views") or []
        if isinstance(view, dict)}

    declared: Dict[int, Dict[str, Any]] = {}
    owners: Dict[int, List[Dict[str, Any]]] = {}
    order: List[int] = []
    for row in rows:
        if not isinstance(row, dict):
            raise GroupSourceError("pool crew rows must be objects")
        crew_id = row.get("crew_template_id")
        if type(crew_id) is not int or crew_id <= 0:
            raise GroupSourceError(f"pool crew row has no positive crew_template_id: {row!r}")
        view = views.get(crew_id)
        if view is None:
            # The crew view is the row's authority: a pool reference without the
            # read view cannot be expanded, so it is refused, never guessed.
            raise GroupSourceError(
                f"pool crew row {crew_id} has no crew view in the document; the team's slots "
                "were not read")
        raw_hex = view.get("crew_view_raw_hex")
        if not isinstance(raw_hex, str) or len(raw_hex) != CREW_VIEW_FIELD_BYTES * 2:
            raise GroupSourceError(
                f"pool crew view {crew_id} carries no {CREW_VIEW_FIELD_BYTES}-byte "
                "crew_view_raw_hex")
        token = view.get("token")
        if type(token) is not int or token <= 0 or token > 0xFFFF:
            raise GroupSourceError(f"pool crew view {crew_id} carries no 16-bit nonzero token")
        owner = {
            "owner_formation_id": row.get("owner_formation_id"),
            "pool_slot": row.get("pool_slot"),
            "slot_index": (row.get("slot_index")
                           if row.get("slot_index") is not None
                           else (row.get("evidence") or {}).get("slot_index")),
            "count": (row.get("count")
                      if row.get("count") is not None
                      else (row.get("evidence") or {}).get("count")),
            "vehicle_id": row.get("vehicle_id"),
            "reference_kind": (view.get("source_reference_kinds") or [POOL_CREW_REFERENCE_KIND])[0],
            "target_team_row_va": view.get("team_row_va"),
            "target_crew_view_va": view.get("crew_view_va"),
            "source_ref": row.get("source_ref"),
            "runtime_crew_approved": bool(row.get("runtime_crew_approved")),
        }
        existing = declared.get(crew_id)
        if existing is None:
            order.append(crew_id)
            declared[crew_id] = {
                "source_crew_template_id": crew_id,
                "token": token,
                "crew_view_raw_hex": raw_hex,
                "crew_view_va": view.get("crew_view_va"),
                "team_row_va": view.get("team_row_va"),
                "conditional_pool_reference": bool(view.get("conditional_pool_reference")),
                "crew_binding_status": view.get("crew_binding_status"),
                "host_mapping_status": view.get("host_mapping_status"),
                "declared_slots": [
                    {
                        "slot_index": _u32_field(slot, "slot_index", f"pool crew view {crew_id} slot"),
                        "crew_definition_row": _u32_field(
                            slot, "crew_definition_row", f"pool crew view {crew_id} slot"),
                        "seat_value": _u32_field(
                            slot, "seat_value", f"pool crew view {crew_id} slot"),
                    }
                    for slot in view.get("slots") or [] if isinstance(slot, dict)],
            }
        else:
            if (existing["token"] != token
                    or existing["crew_view_raw_hex"] != raw_hex):
                raise GroupSourceError(
                    f"pool crew rows declare two different crew views for source crew template "
                    f"{crew_id}")
        owners.setdefault(crew_id, []).append(owner)

    declared_ids = sorted(declared)
    if graph_crew_template_ids is not None:
        allowed = set(int(value) for value in graph_crew_template_ids)
        outside = [crew_id for crew_id in declared_ids if crew_id not in allowed]
        if outside:
            raise GroupSourceError(
                f"pool crew rows name source crew templates {outside} that the personnel graph "
                f"does not declare reachable (declared: {sorted(allowed)}); the row would enlarge "
                "the closure instead of converting it")

    findings: List[Dict[str, Any]] = []
    for crew_id in declared_ids:
        view = declared[crew_id]
        expected_va = team_row_va(crew_id)
        if view["team_row_va"] is not None:
            try:
                declared_va = int(str(view["team_row_va"]), 16)
            except ValueError:
                findings.append({
                    "kind": "pool_crew_view_address_not_hex",
                    "source_crew_template_id": crew_id,
                    "declared": view["team_row_va"],
                })
            else:
                if declared_va != expected_va:
                    findings.append({
                        "kind": "pool_crew_view_address_disagreement",
                        "source_crew_template_id": crew_id,
                        "declared_team_row_va": f"0x{declared_va:08X}",
                        "source_bytes_team_row_va": f"0x{expected_va:08X}",
                    })
    return {
        "schema": POOL_CREW_SOURCE_SCHEMA,
        "source": "pool_crew_rows.rows",
        "source_file": document.get("source_file"),
        "source_file_sha256": document.get("source_file_sha256"),
        "requested_formations": [int(value) for value in document.get("requested_formations") or []
                                 if type(value) is int],
        "crew_template_ids": declared_ids,
        "declared": declared,
        "owners": owners,
        "findings": findings,
    }


def cross_check_pool_crew_rows(pool: Dict[str, Any],
                               team_rows: Dict[int, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Compare every declared pool crew view with the source row bytes.

    The pool document is a *capture*; the executable is the row.  A token, a
    view byte, a slot or a seat that differs means the capture and the row are
    not the same record, so the row is refused instead of converted.
    """
    findings: List[Dict[str, Any]] = list(pool.get("findings") or [])
    for crew_id in pool["crew_template_ids"]:
        declared = pool["declared"][crew_id]
        row = team_rows.get(crew_id)
        if row is None:
            findings.append({
                "kind": "pool_crew_row_not_read",
                "source_crew_template_id": crew_id,
            })
            continue
        if declared["token"] != row["token"]:
            findings.append({
                "kind": "pool_crew_token_disagreement",
                "source_crew_template_id": crew_id,
                "declared": declared["token"],
                "source_bytes": row["token"],
            })
        if declared["crew_view_raw_hex"] != row["crew_view_raw_hex"]:
            findings.append({
                "kind": "pool_crew_view_bytes_disagreement",
                "source_crew_template_id": crew_id,
                "declared_sha256": _sha256_hex(declared["crew_view_raw_hex"]),
                "source_bytes_sha256": _sha256_hex(row["crew_view_raw_hex"]),
            })
        declared_slots = [(slot["slot_index"], slot["crew_definition_row"], slot["seat_value"])
                          for slot in declared["declared_slots"]]
        bytes_slots = [(slot["slot_index"], slot["crew_definition_row"], slot["seat_value"])
                       for slot in row["slots"] if slot["crew_definition_row"] != 0]
        if declared_slots != bytes_slots:
            findings.append({
                "kind": "pool_crew_slot_disagreement",
                "source_crew_template_id": crew_id,
                "declared": declared_slots,
                "source_bytes": bytes_slots,
            })
    return findings


def _sha256_hex(raw_hex: str) -> str:
    import hashlib
    return hashlib.sha256(bytes.fromhex(raw_hex)).hexdigest()


def native_squad_tokens(pe: MiniPE) -> List[int]:
    tokens = []
    for index in range(HOST_SQUAD_ROWS):
        read = _read_row(pe, HOST_SQUAD_BASE_VA, HOST_SQUAD_STRIDE, index, "host squad")
        tokens.append(_u16(read["raw"], HOST_SQUAD_TOKEN_OFFSET))
    return tokens


def native_crew_template_tokens(pe: MiniPE) -> List[int]:
    tokens = []
    for index in range(HOST_CREW_TEMPLATE_ROWS):
        read = _read_row(pe, HOST_CREW_TEMPLATE_BASE_VA, HOST_CREW_TEMPLATE_STRIDE, index,
                         "host crew template")
        tokens.append(_u16(read["raw"], HOST_CREW_TEMPLATE_TOKEN_OFFSET))
    return tokens


# ---------------------------------------------------------------------------
# Need discovery: the caller supplies the accepted closure document; the group
# id sets, nested team references and slot lists are read from it, never
# hardcoded.
# ---------------------------------------------------------------------------


def discover_group_needs(document: Dict[str, Any],
                         pool_crew_document: Optional[Dict[str, Any]] = None
                         ) -> Dict[str, Any]:
    """Extract the squad/team/pool-crew need set from a closure document.

    Accepted shapes:

    * ``aio.cmx2.personnel-source-graph.v1`` (``personnel_source_graph.py``):
      ``report.squad_ids`` / ``report.team_ids`` plus ``report.squad_reports``
      (``team_refs``) and ``report.team_reports`` (``template_slots``).  The
      same report declares ``crew_template_ids`` — every source crew template
      its roots reach, including the pool-reached rows when
      ``report.pool_crew_source.provided`` is true.
    * ``aio.cmx2.personnel-source-catalog.v1``-style ``infantry_source.json``:
      ``memory_layout.squads.referenced_records`` /
      ``memory_layout.teams.referenced_records`` with ``team_refs`` /
      ``soldier_templates``.

    ``pool_crew_document`` is the typed pool-crew source document.  A graph that
    declares pool crew rows without it cannot supply their slots, and pool rows
    outside the graph's own ``crew_template_ids`` would enlarge the closure, so
    both are refused here.

    Both shapes are cross-checked against the source PE by the caller; a
    document that disagrees with the bytes is refused, not merged.
    """
    if not isinstance(document, dict):
        raise GroupSourceError("personnel group input must be a JSON object")
    squads: Dict[int, Dict[str, Any]] = {}
    teams: Dict[int, Dict[str, Any]] = {}
    roots: List[int] = []
    source = None

    report = document.get("report") if isinstance(document.get("report"), dict) else None
    if document.get("schema") == "aio.cmx2.personnel-source-graph.v1" and report is not None:
        source = "personnel_source_graph.report"
        for value in report.get("closure_roots") or []:
            roots.append(int(value))
        for value in report.get("squad_ids") or []:
            squads.setdefault(int(value), {"team_refs": []})
        for value in report.get("team_ids") or []:
            teams.setdefault(int(value), {"template_slots": []})
        for squad_id, entry in (report.get("squad_reports") or {}).items():
            record = squads.setdefault(int(squad_id), {"team_refs": []})
            record["team_refs"] = [
                {"slot_index": int(ref.get("slot_index", 0)), "team_id": int(ref["team_id"])}
                for ref in (entry or {}).get("team_refs") or []]
            record["owners"] = (entry or {}).get("owners")
        for team_id, entry in (report.get("team_reports") or {}).items():
            record = teams.setdefault(int(team_id), {"template_slots": []})
            record["template_slots"] = [
                {"slot_index": int(slot.get("slot_index", 0)),
                 "soldier_template_id": int(slot["soldier_template_id"]),
                 "seat_value": int(slot.get("second_dword_raw", 0))}
                for slot in (entry or {}).get("template_slots") or []]
            record["owners"] = (entry or {}).get("owners")
    else:
        layout = document.get("memory_layout")
        if not isinstance(layout, dict):
            raise GroupSourceError(
                "personnel group input carries neither a personnel-source-graph report nor a "
                "memory_layout; the squad/team need set cannot be read")
        source = "infantry_source.memory_layout"
        scope = document.get("scope") or {}
        for value in scope.get("roots") or scope.get("closure_roots") or []:
            roots.append(int(value))
        for key, entry in ((layout.get("squads") or {}).get("referenced_records") or {}).items():
            squads[int(key)] = {
                "team_refs": [
                    {"slot_index": int(ref.get("slot_index", 0)), "team_id": int(ref["team_id"])}
                    for ref in (entry or {}).get("team_refs") or []],
            }
        for key, entry in ((layout.get("teams") or {}).get("referenced_records") or {}).items():
            teams[int(key)] = {
                "template_slots": [
                    {"slot_index": int(slot.get("slot_index", 0)),
                     "soldier_template_id": int(slot["soldier_template_id"]),
                     "seat_value": int(slot.get("second_dword_raw", 0))}
                    for slot in (entry or {}).get("soldier_templates") or []],
            }

    template_ids = sorted({slot["soldier_template_id"]
                           for record in teams.values()
                           for slot in record.get("template_slots") or []})
    graph_crew_template_ids: Optional[List[int]] = None
    pool_declared = False
    if report is not None and source == "personnel_source_graph.report":
        graph_crew_template_ids = sorted(
            {int(value) for value in report.get("crew_template_ids") or []})
        pool_declared = bool((report.get("pool_crew_source") or {}).get("provided"))
    pool: Optional[Dict[str, Any]] = None
    if pool_crew_document is not None:
        pool = read_pool_crew_source(pool_crew_document, graph_crew_template_ids)
    elif pool_declared:
        raise GroupSourceError(
            "the personnel graph declares pool crew rows "
            f"{(report or {}).get('crew_template_ids')} but no pool crew source document was "
            "supplied; the rows' slots cannot be read from the graph alone")
    return {
        "source": source,
        "roots": sorted(set(roots)),
        "squad_ids": sorted(squads),
        "team_ids": sorted(teams),
        "squads": squads,
        "teams": teams,
        "soldier_template_ids": template_ids,
        "graph_crew_template_ids": graph_crew_template_ids,
        "pool_crew_source_declared": pool_declared,
        "pool": pool,
        "pool_crew_ids": (pool or {}).get("crew_template_ids") or [],
        "pool_crew_owners": (pool or {}).get("owners") or {},
    }


def cross_check_needs(needs: Dict[str, Any], squad_rows: Dict[int, Dict[str, Any]],
                      team_rows: Dict[int, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Compare the document's declared refs with the source bytes.

    A declared nested reference that the bytes do not carry (or a byte-level
    seat the document does not declare) is a hard disagreement: the caller must
    fix its closure input instead of converting a guessed row.
    """
    findings: List[Dict[str, Any]] = []
    for squad_id, row in sorted(squad_rows.items()):
        declared = needs["squads"].get(squad_id, {}).get("team_refs")
        if declared is None:
            continue
        declared_pairs = [(int(ref["slot_index"]), int(ref["team_id"])) for ref in declared]
        bytes_pairs = [(slot["slot_index"], slot["team_id"])
                       for slot in row["team_slots"] if slot["team_id"] != 0]
        if declared_pairs != bytes_pairs:
            findings.append({
                "kind": "squad_team_reference_disagreement",
                "source_squad_id": squad_id,
                "declared": declared_pairs,
                "source_bytes": bytes_pairs,
            })
    for team_id, row in sorted(team_rows.items()):
        declared = needs["teams"].get(team_id, {}).get("template_slots")
        if declared is None:
            continue
        declared_pairs = [(int(slot["slot_index"]), int(slot["soldier_template_id"]))
                          for slot in declared if int(slot["soldier_template_id"]) != 0]
        bytes_pairs = [(slot["slot_index"], slot["crew_definition_row"])
                       for slot in row["slots"] if slot["crew_definition_row"] != 0]
        if declared_pairs != bytes_pairs:
            findings.append({
                "kind": "team_slot_reference_disagreement",
                "source_team_id": team_id,
                "declared": declared_pairs,
                "source_bytes": bytes_pairs,
            })
    pool = needs.get("pool")
    if pool:
        findings.extend(cross_check_pool_crew_rows(pool, team_rows))
    return findings


# ---------------------------------------------------------------------------
# Payload builders: apply the caller's typed relocations to the source bytes.
# ---------------------------------------------------------------------------

NameLookup = Callable[[int], Tuple[int, str]]


def project_name(lookup: Optional[NameLookup], source_index: int, field: str) -> Tuple[int, str]:
    """Relocate one title-local Name index through the caller's namespace.

    Zero is the proven empty encoding and stays zero. A nonzero index with no
    namespace entry is an error: a source Name index is never written as a host
    Name index.
    """
    if source_index == 0:
        return 0, "ZERO_SENTINEL_PRESERVED"
    if lookup is None:
        raise GroupSourceError(
            f"{field} carries title-local Name index {source_index} but no prepared Name "
            "namespace was supplied; the raw source index is never written as a host index")
    return lookup(source_index)


def build_squad_payload(row: Dict[str, Any], name_lookup: Optional[NameLookup],
                        expected_union_row: int,
                        *,
                        token_override: Optional[int] = None) -> Tuple[bytes, Dict[str, Any]]:
    """Build the 0x28 host squad payload from the source row.

    Relocated fields: ``+0x04`` wire token when ``token_override`` is provided,
    ``+0x08``/``+0x0C`` Name indices through the prepared
    namespace and ``+0x1C``/``+0x20``/``+0x24`` team references to the pack-local
    ``0x4A000000|source_team_id`` tag the loader resolves against the
    crew-template union. ``+0x00`` mirrors the native invariant (every native
    row carries its own row index there; the loader does not rewrite it), so it
    holds the union row this producer expects the loader to assign.
    """
    payload = bytearray(bytes.fromhex(row["raw_hex"]))
    if len(payload) != SQUAD_STRIDE:
        raise GroupSourceError(
            f"squad {row['source_squad_id']} source row is {len(payload)} bytes, not {SQUAD_STRIDE}")
    relocations: List[Dict[str, Any]] = []

    struct.pack_into("<I", payload, SQUAD_ROW_KEY_OFFSET, expected_union_row & 0xFFFFFFFF)
    relocations.append({
        "offset": f"0x{SQUAD_ROW_KEY_OFFSET:02X}",
        "source_value": row["row_key"],
        "host_value": expected_union_row,
        "rule": "host native rows carry their own row index at +0x00; the producer writes the "
                "expected union row and the loader keeps the payload byte-for-byte",
    })

    if token_override is not None:
        tok = int(token_override)
        if tok <= 0 or tok > 0xFFFF:
            raise GroupSourceError(
                f"squad {row['source_squad_id']} override token {tok} is outside 16-bit range"
            )
        source_tok = _u32(payload, SQUAD_TOKEN_OFFSET)
        struct.pack_into("<I", payload, SQUAD_TOKEN_OFFSET, tok & 0xFFFF)
        relocations.append({
            "offset": f"0x{SQUAD_TOKEN_OFFSET:02X}",
            "source_value": source_tok,
            "host_value": tok,
            "rule": "source wire token -> pack permanent wire identity ledger token",
        })

    for offset in SQUAD_NAME_HEADER_OFFSETS:
        source_value = _u32(payload, offset)
        host_value, mode = project_name(name_lookup, source_value, f"squad +0x{offset:02X}")
        struct.pack_into("<I", payload, offset, host_value)
        relocations.append({
            "offset": f"0x{offset:02X}",
            "source_value": source_value,
            "host_value": host_value,
            "rule": f"title-local Name index -> prepared host Name index ({mode})",
        })

    team_refs = []
    for slot in row["team_slots"]:
        offset = SQUAD_TEAM_OFFSET + slot["slot_index"] * 4
        source_value = slot["team_id"]
        host_value = (SQUAD_TEAM_REFERENCE_BASE | source_value) if source_value else 0
        struct.pack_into("<I", payload, offset, host_value)
        team_refs.append({
            "slot_index": slot["slot_index"],
            "source_team_id": source_value,
            "host_reference": f"0x{host_value:08X}" if host_value else None,
            "host_reference_rule": (
                "pack-local team reference tag resolved by the loader against the "
                "crew-template union row of this source team id"),
        })
        relocations.append({
            "offset": f"0x{offset:02X}",
            "source_value": source_value,
            "host_value": host_value,
            "rule": "source team id -> pack-local team reference tag (0 is the proven empty slot)",
        })

    return bytes(payload), {"relocations": relocations, "team_references": team_refs}


def build_team_payload(row: Dict[str, Any], name_lookup: Optional[NameLookup],
                       crew_definition_values: Sequence[Tuple[int, str]],
                       *,
                       token_override: Optional[int] = None) -> Tuple[bytes, Dict[str, Any]]:
    """Build the 0x54 crew-template payload from the source team row.

    ``crew_definition_values`` supplies one already-resolved host value per
    source slot (a native row index or the caller's private reference tag); this
    function never derives one from the source dword.
    """
    crew = bytearray(bytes.fromhex(row["crew_view_raw_hex"]))
    if len(crew) != CREW_VIEW_FIELD_BYTES:
        raise GroupSourceError(
            f"team {row['source_team_id']} crew view is {len(crew)} bytes, not "
            f"{CREW_VIEW_FIELD_BYTES}")
    # The shipped row is the full 0x54 team-row window: the 0x50-byte crew view
    # plus the +0x50 self index the loader rewrites. In the source the +0x50
    # position is the next row's +0x00 prefix, so it is never copied.
    payload = bytearray(CREW_VIEW_FIELD_BYTES + 4)
    payload[0:CREW_VIEW_FIELD_BYTES] = crew
    relocations: List[Dict[str, Any]] = []

    if token_override is not None:
        tok = int(token_override)
        if tok <= 0 or tok > 0xFFFF:
            raise GroupSourceError(
                f"team {row['source_team_id']} override token {tok} is outside 16-bit range"
            )
        source_tok = struct.unpack_from("<H", payload, 0x00)[0]
        struct.pack_into("<I", payload, 0x00, tok & 0xFFFF)
        relocations.append({
            "offset": "0x00",
            "source_value": source_tok,
            "host_value": tok,
            "rule": "source crew token -> pack permanent wire identity ledger token",
        })

    for slot in CREW_NAME_HEADER_SLOTS:
        offset = CREW_HEADER_OFFSETS[slot]
        source_value = _u32(payload, offset)
        host_value, mode = project_name(name_lookup, source_value, f"crew header +0x{offset:02X}")
        struct.pack_into("<I", payload, offset, host_value)
        relocations.append({
            "offset": f"0x{offset:02X}",
            "source_value": source_value,
            "host_value": host_value,
            "rule": f"title-local Name index -> prepared host Name index ({mode})",
        })

    slot_report = []
    for slot, (host_value, status) in zip(row["slots"], crew_definition_values):
        offset = CREW_SLOT_OFFSET + slot["slot_index"] * CREW_SLOT_STRIDE
        if slot["crew_definition_row"] != 0 and host_value == 0:
            raise GroupSourceError(
                f"team {row['source_team_id']} slot {slot['slot_index']} carries source "
                f"crew-definition row {slot['crew_definition_row']} but no host value was "
                "resolved for it")
        struct.pack_into("<I", payload, offset, host_value)
        slot_report.append({
            "slot_index": slot["slot_index"],
            "source_crew_definition_row": slot["crew_definition_row"],
            "source_seat_value": slot["seat_value"],
            "host_crew_definition_value": host_value,
            "host_crew_definition_reference": (f"0x{host_value:08X}"
                                               if host_value >= NATIVE_CREW_DEFINITION_ROWS else None),
            "host_crew_definition_native_row": (host_value
                                                if 0 < host_value < NATIVE_CREW_DEFINITION_ROWS
                                                else None),
            "resolution": status,
        })
        relocations.append({
            "offset": f"0x{offset:02X}",
            "source_value": slot["crew_definition_row"],
            "host_value": host_value,
            "rule": "source crew-definition row -> allocated host crew-definition row or "
                    "pack-local private reference tag (0 keeps the empty seat)",
        })

    # +0x50 is written by the loader (union_row + 1) and is not a source field.
    struct.pack_into("<I", payload, CREW_SELF_INDEX_OFFSET, 0)
    return bytes(payload), {"relocations": relocations, "slots": slot_report}


# ---------------------------------------------------------------------------
# Source type_tag 9 family: crew-served artillery / mortar weapon systems.
#
# A type_tag 9 formation child is not a personnel row and not a vehicle: it is
# one on-map crew-served weapon system.  The host and the source carry the
# *same* two-table family, with a different field order inside the 0x14 row:
#
#   source selector row 0x14             host selector row 0x14
#   +0x00 payload index                  +0x00 row index (own id)
#   +0x04 count scale                    +0x04 no captured reader (unknown)
#   +0x08 count floor (min 8)            +0x08 payload index
#   +0x0C no captured reader             +0x0C count scale
#   +0x10 no captured reader             +0x10 count floor (min 8)
#
#   source payload row stride 0x188 (bytes > 0xB0 have no captured reader)
#   host   payload row stride 0xB0
#   the first 0xB0 bytes use the same offsets in both titles
#
# Consumer evidence (see aio/analysis/porting_support_tag9_*.json):
# * source selector, FUN_006ED240: this+0x108 = row+0x00, this+0x10C =
#   max(row+0x08, 8), this+0x110 = trunc(row+0x04 * XMM3);
#   FUN_00730AC0 bounds the selector scan at 0x00B81ED4 .. < 0x00B8221C, i.e.
#   exactly 42 records, and the payload scan FUN_006ED5A0 tests rows 0..22.
# * host selector, FUN_006e4d50 (+0x08 payload / +0x0C scale / +0x10 floor) is
#   the only constructor call reachable from a formation slot (FUN_007265d0
#   case 9, 0x00727049) and it is indexed by the child slot's fid
#   (0x00727044 PUSH [EDI+0xc]); FUN_006e7500 prints scale and the payload
#   name indices.  0x00B78044 (payload +0x04) is the 16-bit stream self key
#   scanned by FUN_006e50b0 up to the 25-row bound 0x00B79174.
# * payload +0x08/+0x0C/+0x10 are Name ordinals: for all 22 source payload
#   rows the prepared Name namespace resolves them to the system name, the
#   nickname and the weapon class (M224A1 / -- / Mortar, M109A7 / Paladin /
#   Howitzer, MT-12 / Rapira / Gun, ...), and the host's own rows carry the
#   identical class/nickname indices (Howitzer 1110, Mortar 1738, Gun 1039,
#   Paladin 1866).  The instruction-level closure records the container
#   identity as UNKNOWN; the text identity is a data cross-check, so the
#   producer emits the observed source text beside every relocation.
#
# This module only reads rows and builds the two host-shaped buffers.  It
# never decides that the host can install them: the host has 36 selector rows
# and 25 payload rows and no union installer for either table, so every route
# the group converter publishes for this family is a plan, not a row.
# ---------------------------------------------------------------------------

TAG9_SELECTOR_BASE_VA = 0x00B81ED8
TAG9_SELECTOR_STRIDE = 0x14
TAG9_SELECTOR_ROWS = 42
TAG9_SELECTOR_PAYLOAD_OFFSET = 0x00
TAG9_SELECTOR_SCALE_OFFSET = 0x04
TAG9_SELECTOR_FLOOR_OFFSET = 0x08
TAG9_SELECTOR_UNREAD_OFFSETS = (0x0C, 0x10)
TAG9_SELECTOR_FLOOR_MIN = 8

TAG9_PAYLOAD_BASE_VA = 0x00B82220
TAG9_PAYLOAD_STRIDE = 0x188
TAG9_PAYLOAD_ROWS = 23
TAG9_PAYLOAD_HOST_WINDOW = 0xB0
TAG9_PAYLOAD_ID_OFFSET = 0x00
TAG9_PAYLOAD_KEY_OFFSET = 0x04
TAG9_PAYLOAD_NAME_OFFSETS = (0x08, 0x0C, 0x10)
TAG9_PAYLOAD_PARAMETER_OFFSET = 0x14
TAG9_PAYLOAD_AMMO_PAIRS_OFFSET = 0x34
TAG9_PAYLOAD_AMMO_PAIR_STRIDE = 0x08
TAG9_PAYLOAD_AMMO_PAIR_COUNT = 5
TAG9_PAYLOAD_TOKEN_OFFSET = 0x5C
TAG9_PARAMETER_TABLE_BASE_VA = 0x00B7EBA0
TAG9_PARAMETER_TABLE_STRIDE = 0x20
# The captured consumers never read a byte at or above this offset inside the
# 0x188 row (aio/analysis/porting_support_tag9_absolute_read_set.json
# field_groups), so the host's 0xB0 stride can carry every read field.

HOST_TAG9_SELECTOR_BASE_VA = 0x00B77D70
HOST_TAG9_SELECTOR_STRIDE = 0x14
HOST_TAG9_SELECTOR_ROWS = 36
HOST_TAG9_SELECTOR_ID_OFFSET = 0x00
HOST_TAG9_SELECTOR_UNKNOWN_OFFSET = 0x04
HOST_TAG9_SELECTOR_PAYLOAD_OFFSET = 0x08
HOST_TAG9_SELECTOR_SCALE_OFFSET = 0x0C
HOST_TAG9_SELECTOR_FLOOR_OFFSET = 0x10
HOST_TAG9_PAYLOAD_BASE_VA = 0x00B78040
HOST_TAG9_PAYLOAD_STRIDE = 0xB0
HOST_TAG9_PAYLOAD_ROWS = 25
HOST_TAG9_PAYLOAD_END_BOUND_VA = 0x00B79174
HOST_TAG9_PARAMETER_TABLE_BASE_VA = 0x00B74908

TAG9_REACH_TAG_LEAF = "formation_type_tag_9_leaf"
TAG9_REACH_POOL_CANDIDATE = "formation_type_tag_9_pool_candidate"

GEOMETRY["source_tag9_selector"] = {
    "base_va": f"0x{TAG9_SELECTOR_BASE_VA:08X}",
    "stride": TAG9_SELECTOR_STRIDE,
    "rows": TAG9_SELECTOR_ROWS,
    "row_identity": "table index referenced by the formation child fid",
    "read_fields": {"payload_index": 0x00, "count_scale": 0x04, "count_floor": 0x08},
    "unread_fields": [f"0x{offset:02X}" for offset in TAG9_SELECTOR_UNREAD_OFFSETS],
    "evidence": ("analysis/porting_support_tag9_payload_reader_closure.json base_map; "
                 "FUN_00730AC0 scan bound 0x00B81ED4 .. <0x00B8221C = 42 records"),
}
GEOMETRY["source_tag9_payload"] = {
    "base_va": f"0x{TAG9_PAYLOAD_BASE_VA:08X}",
    "stride": TAG9_PAYLOAD_STRIDE,
    "rows": TAG9_PAYLOAD_ROWS,
    "host_window_bytes": TAG9_PAYLOAD_HOST_WINDOW,
    "read_fields": {
        "id": 0x00, "stream_self_key": 0x04, "name_indices": [0x08, 0x0C, 0x10],
        "parameter_index": 0x14,
        "ammo_pairs": {"offset": 0x34, "stride": 0x08, "count": 5},
        "token": 0x5C},
    "evidence": ("analysis/porting_support_tag9_absolute_read_set.json field_groups; "
                 "FUN_006ED5A0 payload scan rows 0..22"),
}
GEOMETRY["host_tag9_selector"] = {
    "base_va": f"0x{HOST_TAG9_SELECTOR_BASE_VA:08X}",
    "stride": HOST_TAG9_SELECTOR_STRIDE,
    "rows": HOST_TAG9_SELECTOR_ROWS,
    "read_fields": {"id": 0x00, "payload_index": 0x08, "count_scale": 0x0C,
                    "count_floor": 0x10},
    "unread_fields": [f"0x{HOST_TAG9_SELECTOR_UNKNOWN_OFFSET:02X}"],
    "evidence": ("FUN_006e4d50 0x006E4DB2/0x006E4DC1/0x006E4DE5, FUN_006e7500, "
                 "FUN_00724850, FUN_0057c040, 0x005CA409"),
}
GEOMETRY["host_tag9_payload"] = {
    "base_va": f"0x{HOST_TAG9_PAYLOAD_BASE_VA:08X}",
    "stride": HOST_TAG9_PAYLOAD_STRIDE,
    "rows": HOST_TAG9_PAYLOAD_ROWS,
    "end_bound_va": f"0x{HOST_TAG9_PAYLOAD_END_BOUND_VA:08X}",
    "row_identity": ("+0x04 is a 16-bit stream self key matched by FUN_006e50b0; +0x00 is the "
                     "row index every native row carries and no captured consumer reads"),
    "evidence": "FUN_006e50b0 scan 0x00B78044 + 0x2C dwords < 0x00B79174 = 25 rows",
}


def tag9_selector_row_va(selector_id: int) -> int:
    """The source selector-row address of one type_tag 9 child id."""
    return TAG9_SELECTOR_BASE_VA + selector_id * TAG9_SELECTOR_STRIDE


def tag9_payload_row_va(payload_id: int) -> int:
    """The source payload-row address of one payload index."""
    return TAG9_PAYLOAD_BASE_VA + payload_id * TAG9_PAYLOAD_STRIDE


def read_tag9_selector_row(pe: MiniPE, selector_id: int) -> Dict[str, Any]:
    """Read one CMBS type_tag 9 selector row.

    The row index is the identity (the formation child's fid); the row itself
    carries no id.  Only the three fields a captured consumer reads are named.
    """
    if selector_id < 0 or selector_id >= TAG9_SELECTOR_ROWS:
        raise GroupSourceError(
            f"type_tag 9 selector id {selector_id} is outside the 42-record source window "
            f"0..{TAG9_SELECTOR_ROWS - 1}")
    read = _read_row(pe, TAG9_SELECTOR_BASE_VA, TAG9_SELECTOR_STRIDE, selector_id,
                     "tag9 selector")
    raw = read["raw"]
    payload_id = _u32(raw, TAG9_SELECTOR_PAYLOAD_OFFSET)
    scale = _u32(raw, TAG9_SELECTOR_SCALE_OFFSET)
    floor = _u32(raw, TAG9_SELECTOR_FLOOR_OFFSET)
    if selector_id > 0 and not 0 < payload_id < TAG9_PAYLOAD_ROWS:
        raise GroupSourceError(
            f"type_tag 9 selector {selector_id} carries payload index {payload_id}; the payload "
            f"table's consumed window is 1..{TAG9_PAYLOAD_ROWS - 1}")
    return {
        "source_selector_id": selector_id,
        "identity_domain": "CMBS type_tag_9 selector table index (formation child fid)",
        "row_va": f"0x{read['va']:08X}",
        "row_file_offset": read["file_offset"],
        "raw_hex": raw.hex(),
        "payload_index": payload_id,
        "count_scale": scale,
        "count_floor": floor,
        "count_floor_clamp_min": TAG9_SELECTOR_FLOOR_MIN,
        "unread_words": {f"0x{offset:02X}": _u32(raw, offset)
                         for offset in TAG9_SELECTOR_UNREAD_OFFSETS},
        "field_sources": {
            "payload_index": "selector +0x00 -> constructor this+0x108",
            "count_scale": "selector +0x04 -> trunc(scale * XMM3) at this+0x110",
            "count_floor": "selector +0x08 -> max(value, 8) at this+0x10C",
        },
    }


def read_tag9_payload_row(pe: MiniPE, payload_id: int) -> Dict[str, Any]:
    """Read one CMBS type_tag 9 payload row and its read fields."""
    if payload_id < 0 or payload_id >= TAG9_PAYLOAD_ROWS:
        raise GroupSourceError(
            f"type_tag 9 payload id {payload_id} is outside the 23-row source window "
            f"0..{TAG9_PAYLOAD_ROWS - 1}")
    read = _read_row(pe, TAG9_PAYLOAD_BASE_VA, TAG9_PAYLOAD_STRIDE, payload_id,
                     "tag9 payload")
    raw = read["raw"]
    row_id = _u32(raw, TAG9_PAYLOAD_ID_OFFSET)
    if payload_id > 0 and row_id != payload_id:
        raise GroupSourceError(
            f"tag9 payload row {payload_id} at 0x{read['va']:08X} carries id {row_id}; the "
            "table index and the stored id disagree")
    window = raw[:TAG9_PAYLOAD_HOST_WINDOW]
    token = window[TAG9_PAYLOAD_TOKEN_OFFSET:].split(b"\x00")[0]
    if not token:
        raise GroupSourceError(f"tag9 payload row {payload_id} carries no token string")
    pairs = []
    for index in range(TAG9_PAYLOAD_AMMO_PAIR_COUNT):
        offset = TAG9_PAYLOAD_AMMO_PAIRS_OFFSET + index * TAG9_PAYLOAD_AMMO_PAIR_STRIDE
        pairs.append({
            "slot_index": index,
            "source_ammo_id": _u32(window, offset),
            "count_factor_i32": _u32(window, offset + 4),
        })
    tail = {f"0x{offset:03X}": _u32(raw, offset)
            for offset in range(TAG9_PAYLOAD_HOST_WINDOW, TAG9_PAYLOAD_STRIDE, 4)
            if _u32(raw, offset)}
    return {
        "source_payload_id": payload_id,
        "identity_domain": "CMBS type_tag_9 payload table index",
        "row_va": f"0x{read['va']:08X}",
        "row_file_offset": read["file_offset"],
        "row_raw_hex": raw.hex(),
        "window_hex": window.hex(),
        "window_bytes": TAG9_PAYLOAD_HOST_WINDOW,
        "row_id": row_id,
        "stream_self_key": _u32(window, TAG9_PAYLOAD_KEY_OFFSET),
        "stream_self_key_note": (
            "16-bit value FUN_006ED5A0 matches against the stream; the host matches the same "
            "coordinate with FUN_006e50b0, so an appended row needs a key no native row carries"),
        "name_indices": {f"0x{offset:02X}": _u32(window, offset)
                         for offset in TAG9_PAYLOAD_NAME_OFFSETS},
        "parameter_index": _u32(window, TAG9_PAYLOAD_PARAMETER_OFFSET),
        "source_ammo_pairs": pairs,
        "token": token.decode("latin-1"),
        "token_encoding": "NUL-terminated bytes at payload +0x5C inside the 0xB0 window",
        "fields_beyond_host_window": tail,
        "fields_beyond_host_window_note": (
            f"payload +0x{TAG9_PAYLOAD_HOST_WINDOW:02X}..+0x{TAG9_PAYLOAD_STRIDE - 1:02X} has no "
            "captured consumer and no position in the host's 0xB0 row; the values are recorded "
            "and never emitted"),
    }


def native_tag9_selector_rows(pe: MiniPE) -> List[Dict[str, Any]]:
    """Read the 36 host selector rows and check their self-consistency."""
    rows = []
    for row_index in range(HOST_TAG9_SELECTOR_ROWS):
        read = _read_row(pe, HOST_TAG9_SELECTOR_BASE_VA, HOST_TAG9_SELECTOR_STRIDE, row_index,
                         "host tag9 selector")
        raw = read["raw"]
        values = {"row_id": _u32(raw, HOST_TAG9_SELECTOR_ID_OFFSET),
                  "unknown_0x04": _u32(raw, HOST_TAG9_SELECTOR_UNKNOWN_OFFSET),
                  "payload_index": _u32(raw, HOST_TAG9_SELECTOR_PAYLOAD_OFFSET),
                  "count_scale": _u32(raw, HOST_TAG9_SELECTOR_SCALE_OFFSET),
                  "count_floor": _u32(raw, HOST_TAG9_SELECTOR_FLOOR_OFFSET)}
        if row_index > 0:
            if values["row_id"] != row_index:
                raise GroupSourceError(
                    f"host tag9 selector {row_index} carries id {values['row_id']}; the host "
                    "rows are id-first")
            if not 0 < values["payload_index"] < HOST_TAG9_PAYLOAD_ROWS:
                raise GroupSourceError(
                    f"host tag9 selector {row_index} names payload {values['payload_index']} "
                    f"outside 1..{HOST_TAG9_PAYLOAD_ROWS - 1}")
        rows.append({"row_index": row_index, "row_va": f"0x{read['va']:08X}",
                     "raw_hex": raw.hex(), **values})
    return rows


def native_tag9_payload_rows(pe: MiniPE) -> List[Dict[str, Any]]:
    """Read the 25 host payload rows; their +0x04 keys are the collision set."""
    rows = []
    seen: Dict[int, int] = {}
    for row_index in range(HOST_TAG9_PAYLOAD_ROWS):
        read = _read_row(pe, HOST_TAG9_PAYLOAD_BASE_VA, HOST_TAG9_PAYLOAD_STRIDE, row_index,
                         "host tag9 payload")
        raw = read["raw"]
        row_id = _u32(raw, TAG9_PAYLOAD_ID_OFFSET)
        key = _u32(raw, TAG9_PAYLOAD_KEY_OFFSET)
        if row_index > 0:
            if row_id != row_index:
                raise GroupSourceError(
                    f"host tag9 payload {row_index} carries id {row_id}; the host rows are "
                    "id-first")
            if key == 0:
                raise GroupSourceError(
                    f"host tag9 payload {row_index} carries the empty stream key")
            if key in seen:
                raise GroupSourceError(
                    f"host tag9 payloads {seen[key]} and {row_index} share stream key {key}")
            seen[key] = row_index
        rows.append({
            "row_index": row_index,
            "row_va": f"0x{read['va']:08X}",
            "row_id": row_id,
            "stream_self_key": key,
            "name_indices": {f"0x{offset:02X}": _u32(raw, offset)
                             for offset in TAG9_PAYLOAD_NAME_OFFSETS},
            "parameter_index": _u32(raw, TAG9_PAYLOAD_PARAMETER_OFFSET),
            "token": raw[TAG9_PAYLOAD_TOKEN_OFFSET:].split(b"\x00")[0].decode("latin-1"),
            "raw_hex": raw.hex(),
        })
    return rows


def tag9_parameter_window(pe: MiniPE, base_va: int, index: int) -> bytes:
    """Read one 0x20-byte element of the 0x20-stride parameter table."""
    va = base_va + index * TAG9_PARAMETER_TABLE_STRIDE
    try:
        raw = pe.read_bytes_at_va(va, TAG9_PARAMETER_TABLE_STRIDE)
    except ValueError as exc:
        raise GroupSourceError(
            f"parameter-table element {index} at 0x{va:08X} is not file-backed: {exc}") from exc
    if raw is None or len(raw) != TAG9_PARAMETER_TABLE_STRIDE:
        raise GroupSourceError(
            f"parameter-table element {index} at 0x{va:08X} read "
            f"{len(raw or b'')} of {TAG9_PARAMETER_TABLE_STRIDE} bytes")
    return raw


def tag9_parameter_identity(source_pe: MiniPE, host_pe: MiniPE, index: int) -> Dict[str, Any]:
    """Compare one source parameter element with the host element at the same index.

    The source reads ``[source_base + index*0x20]`` and the host reads
    ``[host_base + index*0x20]`` with the same 32-bit load and the same
    ``SHL 0x5`` scaling.  Equal bytes at the same index are the only evidence
    that the index survives the title change; nothing is assumed.
    """
    source_raw = tag9_parameter_window(source_pe, TAG9_PARAMETER_TABLE_BASE_VA, index)
    host_raw = tag9_parameter_window(host_pe, HOST_TAG9_PARAMETER_TABLE_BASE_VA, index)
    return {
        "index": index,
        "source_va": f"0x{TAG9_PARAMETER_TABLE_BASE_VA + index * TAG9_PARAMETER_TABLE_STRIDE:08X}",
        "host_va": f"0x{HOST_TAG9_PARAMETER_TABLE_BASE_VA + index * TAG9_PARAMETER_TABLE_STRIDE:08X}",
        "source_hex": source_raw.hex(),
        "host_hex": host_raw.hex(),
        "bytes_equal": source_raw == host_raw,
        "index_carried_verbatim": source_raw == host_raw,
    }


def discover_tag9_needs(document: Dict[str, Any]) -> Dict[str, Any]:
    """Extract the typed ``(type_tag 9, target_id)`` needs of a graph or closure.

    A closure indexes its ``support`` needs by id alone, and one id can appear
    under several type tags, so the identity here is always the pair
    ``(9, target_id)`` from ``source_targets`` (cross-checked against the
    closure's typed ``needed_support_ids`` list).  A graph document publishes
    the same pairs in ``report.tag9_records``.
    """
    if not isinstance(document, dict):
        raise GroupSourceError("the personnel document must be a JSON object")
    owners: Dict[int, List[Dict[str, Any]]] = {}
    reach_kinds: Dict[int, List[str]] = {}
    declared: set = set()
    findings: List[Dict[str, Any]] = []
    source = None
    schema = document.get("schema")
    report = document.get("report") if isinstance(document.get("report"), dict) else None

    if report is not None and isinstance(report.get("tag9_records"), dict):
        source = "personnel_graph.report.tag9_records"
        for key, record in sorted(report["tag9_records"].items()):
            try:
                target_id = int(record.get("source_id", key))
            except (TypeError, ValueError):
                raise GroupSourceError(f"tag9 record {key!r} has no integer source_id")
            declared.add(target_id)
            owners.setdefault(target_id, [])
            for owner in record.get("owners") or []:
                if isinstance(owner, dict) and owner not in owners[target_id]:
                    owners[target_id].append(owner)
            reach_kinds[target_id] = sorted(
                {reach for reach in (record.get("reach_kinds") or []) if isinstance(reach, str)})
    else:
        needs = document.get("needs")
        if not isinstance(needs, list):
            return {"ids": [], "owners": {}, "reach_kinds": {}, "source": None,
                    "findings": [], "declared_typed_ids": []}
        source = "closure.needs[source_targets.type_tag==9]"
        typed: set = set()
        for entry in document.get("needed_support_ids") or []:
            if isinstance(entry, dict) and entry.get("type_tag") == 9:
                value = entry.get("id")
                if type(value) is int:
                    typed.add(value)
        for entry in needs:
            if not isinstance(entry, dict) or entry.get("kind") != "support":
                continue
            for target in entry.get("source_targets") or []:
                if not isinstance(target, dict) or target.get("type_tag") != 9:
                    continue
                target_id = target.get("target_id")
                if type(target_id) is not int:
                    findings.append({
                        "kind": "tag9_need_without_target_id",
                        "need_id": entry.get("id"),
                    })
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
                "kind": "tag9_typed_need_set_disagreement",
                "needed_support_ids": sorted(typed),
                "source_targets": sorted(declared),
                "only_in_needed_support_ids": sorted(typed - declared),
                "only_in_source_targets": sorted(declared - typed),
            })
        for target_id, items in owners.items():
            unique: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}
            for owner in items:
                key = (str(owner.get("root_formation_id")), str(owner.get("owner_formation_id")),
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


def build_tag9_support_ammo_demands(pe: MiniPE, document: Dict[str, Any], *,
                                   document_path: Optional[str] = None,
                                   source_exe: Optional[str] = None) -> Dict[str, Any]:
    """The real Ammo demand of the type_tag 9 records a root closure reaches.

    The demand is read from the source executable, not from a list: every
    typed ``(9, selector_id)`` need the graph/closure declares is followed
    ``selector +0x00 -> payload table`` and the payload's five
    ``(Ammo row, count factor)`` pairs are carried with all their owners.  An
    Ammo row is de-duplicated across selectors/payloads/slots but each
    reference keeps the selector, payload, slot and count that produced it.

    An empty typed need set is a legitimate empty demand (the produced document
    says so).  A needed selector or payload whose bytes are not readable, or a
    selector that names a payload outside the table, raises instead of emitting
    a shorter demand.
    """
    discovery = discover_tag9_needs(document)
    selector_ids = discovery["ids"]
    base = {
        "schema": SUPPORT_AMMO_DEMAND_SCHEMA,
        "producer": HELPER,
        "source_title": SOURCE_TITLE,
        "target_title": TARGET_TITLE,
        "document": document_path,
        "source_exe": source_exe,
        "document_schema": document.get("schema") if isinstance(document, dict) else None,
        "discovery_source": discovery.get("source"),
        "typed_tag9_ids": list(selector_ids),
        "findings": discovery.get("findings") or [],
        "identity_domains": {
            "selector": "CMBS type_tag_9 selector table index (formation child fid)",
            "payload": "CMBS type_tag_9 payload table index (selector +0x00)",
            "ammo": "CMBS Ammo row index (source Ammo table)",
            "owners": "root/owner formation slot + reach kind from the personnel graph",
        },
        "rule": (
            "the selector is read from the source executable, its +0x00 payload index selects "
            "the payload row, and every nonzero pair of the five (Ammo, count factor) slots is "
            "a demanded source Ammo row; identical Ammo rows are one demand id with one entry "
            "per producing selector/payload/slot"),
    }
    if not selector_ids:
        base.update({
            "empty": True,
            "reason": ("no type_tag 9 support need is in scope for this closure/graph; an "
                       "empty demand is emitted, never a fabricated id"),
            "selector_rows": [],
            "payload_rows": [],
            "dependency_count": 0,
            "demand_ids": [],
            "demands": {},
        })
        return base

    owners = discovery["owners"]
    reach_kinds = discovery["reach_kinds"]
    selector_rows: List[Dict[str, Any]] = []
    payload_by_id: Dict[int, Dict[str, Any]] = {}
    payload_rows: List[Dict[str, Any]] = []
    demands: Dict[int, Dict[str, Any]] = {}
    dependency_count = 0
    for selector_id in selector_ids:
        selector = read_tag9_selector_row(pe, selector_id)
        payload_id = selector["payload_index"]
        payload = payload_by_id.get(payload_id)
        if payload is None:
            payload = read_tag9_payload_row(pe, payload_id)
            payload_by_id[payload_id] = payload
            payload_rows.append(payload)
        selector_owners = list(owners.get(selector_id) or [])
        reference_kinds = list(reach_kinds.get(selector_id) or [])
        selector_rows.append({
            "source_selector_id": selector_id,
            "row_va": selector["row_va"],
            "payload_index": payload_id,
            "count_scale": selector["count_scale"],
            "count_floor": selector["count_floor"],
            "owners": selector_owners,
            "reach_kinds": reference_kinds,
            "source_ammo_pairs": [
                dict(pair) for pair in payload["source_ammo_pairs"]],
        })
        for pair in payload["source_ammo_pairs"]:
            source_ammo_id = pair["source_ammo_id"]
            if source_ammo_id == 0:
                continue
            dependency_count += 1
            entry = demands.setdefault(source_ammo_id, {
                "source_ammo_id": source_ammo_id,
                "identity_domain": "CMBS Ammo row index",
                "reference_count": 0,
                "selector_ids": [],
                "payload_ids": [],
                "count_factors": [],
                "owners": [],
                "references": [],
            })
            entry["reference_count"] += 1
            if selector_id not in entry["selector_ids"]:
                entry["selector_ids"].append(selector_id)
            if payload_id not in entry["payload_ids"]:
                entry["payload_ids"].append(payload_id)
            if pair["count_factor_i32"] not in entry["count_factors"]:
                entry["count_factors"].append(pair["count_factor_i32"])
            for owner in selector_owners:
                if owner not in entry["owners"]:
                    entry["owners"].append(owner)
            entry["references"].append({
                "source_selector_id": selector_id,
                "source_payload_id": payload_id,
                "slot_index": pair["slot_index"],
                "count_factor_i32": pair["count_factor_i32"],
                "reach_kinds": reference_kinds,
                "owners": selector_owners,
            })
    for entry in demands.values():
        entry["selector_ids"] = sorted(entry["selector_ids"])
        entry["payload_ids"] = sorted(entry["payload_ids"])
        entry["count_factors"] = sorted(entry["count_factors"])
    base.update({
        "empty": False,
        "selector_rows": selector_rows,
        "payload_rows": payload_rows,
        "dependency_count": dependency_count,
        "demand_ids": sorted(demands),
        "demands": {str(source_ammo_id): demands[source_ammo_id]
                    for source_ammo_id in sorted(demands)},
    })
    return base


def build_tag9_selector_payload(row: Dict[str, Any], *, union_row: int,
                                payload_union_row: int) -> Tuple[bytes, Dict[str, Any]]:
    """Build the host-shaped 0x14 selector row for one source selector.

    The source field order differs from the host's, so this is a field remap,
    not a byte copy.  ``+0x04`` has no captured reader in either title and is
    written zero; ``+0x00`` follows the host's own invariant (every host row
    carries its index there).
    """
    payload = bytearray(HOST_TAG9_SELECTOR_STRIDE)
    struct.pack_into("<I", payload, HOST_TAG9_SELECTOR_ID_OFFSET, union_row & 0xFFFFFFFF)
    struct.pack_into("<I", payload, HOST_TAG9_SELECTOR_UNKNOWN_OFFSET, 0)
    struct.pack_into("<I", payload, HOST_TAG9_SELECTOR_PAYLOAD_OFFSET,
                     payload_union_row & 0xFFFFFFFF)
    struct.pack_into("<I", payload, HOST_TAG9_SELECTOR_SCALE_OFFSET,
                     row["count_scale"] & 0xFFFFFFFF)
    struct.pack_into("<I", payload, HOST_TAG9_SELECTOR_FLOOR_OFFSET,
                     row["count_floor"] & 0xFFFFFFFF)
    relocations = [
        {"host_offset": "0x00", "source_field": "none",
         "host_value": union_row,
         "rule": ("host rows are id-first; the union index is written here and the pack leaf's "
                  "fid is rewritten to the same value")},
        {"host_offset": "0x04", "source_field": "none", "host_value": 0,
         "rule": ("0x00B77D74 has no captured field reader (the only xrefs are the tag-10 scan "
                  "bounds), so nothing is invented")},
        {"host_offset": "0x08", "source_field": "0x00", "source_value": row["payload_index"],
         "host_value": payload_union_row,
         "rule": "source payload index -> payload union row of the same source payload"},
        {"host_offset": "0x0C", "source_field": "0x04", "source_value": row["count_scale"],
         "host_value": row["count_scale"],
         "rule": "carried verbatim (count scale, trunc(scale * caller float))"},
        {"host_offset": "0x10", "source_field": "0x08", "source_value": row["count_floor"],
         "host_value": row["count_floor"],
         "rule": "carried verbatim (count floor, max(value, 8) on the host too)"},
    ]
    return bytes(payload), {"relocations": relocations}


def build_tag9_payload_payload(row: Dict[str, Any], *, union_row: int, self_key: int,
                               name_lookup: Optional[NameLookup],
                               ammo_lookup: Optional[Callable[[int], Tuple[int, str]]],
                               parameter_identity: bool) -> Tuple[bytes, Dict[str, Any]]:
    """Build the host-shaped 0xB0 payload row for one source payload.

    ``self_key`` must be supplied by the caller (it is the 16-bit value the
    host's own stream scan matches, so it may not collide with a native key).
    A pair whose source Ammo id has no resolved host row raises: a zero is
    never written in place of a real dependency.
    """
    window = bytearray(bytes.fromhex(row["window_hex"]))
    if len(window) != HOST_TAG9_PAYLOAD_STRIDE:
        raise GroupSourceError(
            f"tag9 payload {row['source_payload_id']} window is {len(window)} bytes, not "
            f"{HOST_TAG9_PAYLOAD_STRIDE}")
    if not 0 < self_key < 0x10000:
        raise GroupSourceError(
            f"tag9 payload {row['source_payload_id']} needs a 16-bit stream key, got {self_key}")
    relocations: List[Dict[str, Any]] = []

    struct.pack_into("<I", window, TAG9_PAYLOAD_ID_OFFSET, union_row & 0xFFFFFFFF)
    relocations.append({
        "offset": "0x00", "source_value": row["row_id"], "host_value": union_row,
        "rule": "host payload rows carry their own row index at +0x00; no captured reader"})

    struct.pack_into("<I", window, TAG9_PAYLOAD_KEY_OFFSET, self_key & 0xFFFFFFFF)
    relocations.append({
        "offset": "0x04", "source_value": row["stream_self_key"], "host_value": self_key,
        "rule": ("16-bit stream self key: the host scan FUN_006e50b0 matches this value from "
                 "the stream, so it must not repeat a native key")})

    for offset in TAG9_PAYLOAD_NAME_OFFSETS:
        source_value = _u32(window, offset)
        try:
            host_value, mode = project_name(name_lookup, source_value,
                                            f"tag9 payload +0x{offset:02X}")
        except GroupSourceError as exc:
            raise GroupSourceError(
                f"tag9 payload {row['source_payload_id']} +0x{offset:02X}: {exc}") from exc
        struct.pack_into("<I", window, offset, host_value)
        relocations.append({
            "offset": f"0x{offset:02X}", "source_value": source_value,
            "host_value": host_value,
            "rule": f"title-local Name ordinal -> prepared host Name index ({mode})"})

    if not parameter_identity:
        raise GroupSourceError(
            f"tag9 payload {row['source_payload_id']} parameter index "
            f"{row['parameter_index']} does not select byte-identical source and host elements")
    relocations.append({
        "offset": "0x14", "source_value": row["parameter_index"],
        "host_value": row["parameter_index"],
        "rule": ("carried verbatim; the source and host 0x20-stride elements at this index are "
                 "byte-identical (verified per index)")})

    for pair in row["source_ammo_pairs"]:
        offset = TAG9_PAYLOAD_AMMO_PAIRS_OFFSET + pair["slot_index"] * TAG9_PAYLOAD_AMMO_PAIR_STRIDE
        source_value = pair["source_ammo_id"]
        if source_value == 0:
            continue
        if ammo_lookup is None:
            raise GroupSourceError(
                f"tag9 payload {row['source_payload_id']} pair {pair['slot_index']} names source "
                f"Ammo row {source_value} but no ammo crosswalk was supplied")
        host_value, status = ammo_lookup(source_value)
        if host_value <= 0:
            raise GroupSourceError(
                f"tag9 payload {row['source_payload_id']} pair {pair['slot_index']} names source "
                f"Ammo row {source_value} with no host row ({status})")
        struct.pack_into("<I", window, offset, host_value)
        relocations.append({
            "offset": f"0x{offset:02X}", "source_value": source_value,
            "host_value": host_value,
            "rule": f"source Ammo row index -> host Ammo union row ({status}); count carried "
                    f"verbatim ({pair['count_factor_i32']})"})

    return bytes(window), {"relocations": relocations,
                           "stream_self_key": self_key,
                           "pending_note": ("the buffer is a plan: no host installer exists for "
                                            "the selector/payload pair yet")}
