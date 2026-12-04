#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Canonical CMBS source reachability for the crew **view** of the team family.

The formation row holds 17 sub-unit slots of five DWORDs each (``count``,
``type_tag``, ``target_id``, ``param1``, ``param2``). The source constructor
``FUN_00588400`` copies the slot words verbatim into a deployment node
(``node+0x08 = type_tag``, ``node+0x0C = target_id``, ``node+0x18 = param1``,
``node+0x1C = param1``, ``node+0x24 = param2``). The source leaf path
``FUN_0072E7F0`` case 4 then reads ``node+0x18`` and, only when it is
non-zero, expands a crew template with ``FUN_0070B500``
(``0x00B888AC + index*0x54``). The host twin is the same rule
(``FUN_00725DF0`` case 4 / ``FUN_00702D90``);

``node+0x18 == 0`` makes the leaf path skip the crew-template expansion
entirely. This module does **not** claim what a zero-indexed vehicle does on
its own beyond that listing: the only proven fact is that
``FUN_0072E7F0``/``FUN_0070B500`` are not called for that node.

``type_tag == 3`` pool slots follow the same construction rule, and the
source option selector ``FUN_0072C990`` preserves a positive ``node+0x18``:
at ``0x0072CF65`` it loads ``[node+0x18]``, at ``0x0072CF6A`` it jumps to the
preserve path when the value is positive, and at ``0x0072CF81/0x0072CF86`` it
leaves the value untouched while it is below ``0x1DB`` (475). Only when
``node+0x18 <= 0`` does ``0x0072CF6C..0x0072CF7C`` fill it from the selected
candidate's ``+0x10`` word, clamped to ``0..0x1DA``. A positive value at or
above ``0x1DB`` on a final type-4 leaf is routed through ``FUN_0072D020`` and
may be cleared (that special table is not a crew-index domain). Therefore a
type-tag 3 slot's own ``param1`` is a **conditional crew reference**, not a
zero-means-none rule and not a value to zero out: this module emits it with
its condition and leaves host mapping to the consumer.

The crew template is **not a second physical record family**. Its consumer
window starts four bytes after the team row:

===========================  ===================================
team row (0x00B88890, 0x54)  crew view (team row + 0x04)
===========================  ===================================
``+0x00`` row lookup key      ``+0x00`` 16-bit token
``+0x04`` team lookup key     ``+0x04`` header DWORD
``+0x08``                   ``+0x08`` header DWORD
``+0x0C``                   ``+0x0C`` header DWORD
``+0x10``                   ``+0x10`` header DWORD
``+0x14``                   ``+0x14`` header DWORD
``+0x18``                   ``+0x18`` 7 x {crew-definition row, seat value}
``+0x1C`` team template rows  (same bytes as the crew slots)
===========================  ===================================

The 0x54-byte crew window therefore ends at team ``+0x54``, the first DWORD of
the **next** team row. That last DWORD (crew ``+0x50``) is the neighbour's
identity prefix, never a field of row ``i``; this module does not read,
model or synthesize it.

Consequences implemented here:

* Crew reachability **extends the existing team family**: every reachable crew
  index is a team row index, and ``team_parents`` is the reachability
  extension handed to ``parser_cmbs._extract_personnel_source_records``.
* The crew-definition rows are the existing ``personnel_soldier_template``
  consumer slices (reader base ``0x00C41D14``, stride ``0x18``, 433-entry
  scan). This module only reads the slice's ``+0x04`` role key so the role
  table can be reached; it does not emit those rows.
* The role table (``0x00B7C16C``, stride ``0x6C``, 32 analyzed rows) is a
  separate physical table, so its referenced rows are emitted here with their
  own identity (``crew_role_definition``).
* Formation ``type_tag 3`` option pools **are followed** as conditional crew
  references. ``FUN_00588400`` writes the slot ``param1`` into ``node+0x18``
  for every leaf node, and the source selector ``FUN_0072C990`` preserves a
  positive value below the ``0x1DB`` (475-row) crew bound; it only fills a
  non-positive value from the selected candidate's ``+0x10`` word. The
  candidate ``+0x14`` word belongs to the selector's 8-byte special block and
  is not a crew index. A type-tag 3 slot therefore contributes a crew view
  with an explicit condition, never "no crew because the candidate words are
  zero", and it never has its outer ``param1`` zeroed here.

Raw versus effective
--------------------
Only raw static PE bytes are read. No host mapping, no materialized row and no
runtime state is produced here; the converter owns every cross-title decision.

Parser wiring (owner: ``parser_cmbs.py``)
-----------------------------------------
``parse_cmbs_sources`` calls ``extract_records(pe, raw_formations,
norm_formations)`` before the personnel pass, passes
``crew_result["team_parents"]`` into ``_extract_personnel_source_records``,
extends ``field_records`` with ``crew_result["records"]`` (role rows only) and
publishes ``crew_result["metadata"]``/``references`` under
``source_fields_document["crew_view_source"]``.
"""

from __future__ import annotations

import struct
from typing import Any, Dict, List, Optional, Tuple

SCHEMA = "aio.crew-view-source-records/v1"
POOL_CREW_SCHEMA = "aio.cmx2.pool-crew-source-rows.v1"
EXTRACTOR = "source_crew_records.py"

ROLE_ENTITY_TYPE = "crew_role_definition"
ROLE_IDENTITY_DOMAIN = "CMBS.crew_role_table_index"
TEAM_VIEW_IDENTITY_DOMAIN = "CMBS team-row / crew-view index"
CREW_DEFINITION_IDENTITY_DOMAIN = "CMBS soldier-template consumer-slice index"

# ---------------------------------------------------------------------------
# Source team row and its +0x04 crew consumer window (analyzed geometry).
# ---------------------------------------------------------------------------

TEAM_BASE_VA = 0x00B88890
TEAM_STRIDE = 0x54
CREW_VIEW_OFFSET_FROM_TEAM_ROW = 0x04
CREW_VIEW_FIELD_BYTES = 0x50
CREW_VIEW_TOKEN_OFFSET = 0x00
CREW_VIEW_HEADER_OFFSETS = (0x04, 0x08, 0x0C, 0x10, 0x14)
CREW_VIEW_SLOT_ARRAY_OFFSET = 0x18
CREW_VIEW_SLOT_STRIDE = 0x08
CREW_VIEW_SLOT_LIMIT = 7
# (0xB92470 - (0xB88890 + 4)) / 0x54 = 475 crew windows (0..474); the bound is
# the analyzed reader interval of the crew consumer, not a native capacity.
CREW_READER_SCAN_ROWS = 475

# Crew-definition rows are the existing personnel_soldier_template slices.
CREW_DEFINITION_READER_BASE_VA = 0x00C41D14
CREW_DEFINITION_READER_STRIDE = 0x18
CREW_DEFINITION_READER_SCAN_ENTRIES = 433
CREW_DEFINITION_ROLE_OFFSET = 0x04
CREW_DEFINITION_PROFILE_OFFSET = 0x08
CREW_DEFINITION_WEAPON_SET_OFFSET = 0x0C
CREW_DEFINITION_EQUIPMENT_OFFSET = 0x10
CREW_DEFINITION_BORROWED_OFFSET = 0x14

# Role table the crew-definition rows address.
ROLE_TABLE_BASE_VA = 0x00B7C16C
ROLE_TABLE_STRIDE = 0x6C
ROLE_TABLE_ROWS = 32
ROLE_NAME_OFFSET = 0x1B
ROLE_COMPARABLE_PREFIX_BYTES = 0x64

# Formation geometry; the parser's own constants are imported at call time and
# these copies only document the offsets used to read the raw slot words.
FORMATION_BASE_VA = 0x00C13870
FORMATION_SLOT_ARRAY_OFFSET = 0x24
FORMATION_SLOT_WORDS = 5
FORMATION_SLOT_LIMIT = 17
FORMATION_RAW_MIN_SIZE = 0x178
# FUN_00588400 0x00588580/0x0058885E returns as soon as a slot's count is < 1.
# Slot 0x24..0x37 is count/type/target/param1/param2 and slot i starts at
# 0x24 + i*0x14.
FORMATION_SLOT_COUNT_TERMINATES_CONSTRUCTION = True

# ---------------------------------------------------------------------------
# Source type_tag 3 option pools and the source option selector.
#
# FUN_00588400 computes the node fields from the normalized block:
#   piVar8 = fid*0x15C + 0xC + param_11            (0x00588555..0x00588575)
#   node+0x08 = slot type_tag                      (0x005886D9)
#   node+0x0C = slot target_id                     (0x005886DF)
#   node+0x18 = slot param1                        (0x005886EC/0x005886EF)
#   node+0x1C = same param1                        (0x005886F8/0x005886FF)
#   node+0x24 = slot param2                        (0x005886F2/0x005886F5)
# The normalized block is filled by FUN_00588060 (call 0x005894E3) which copies
# formation +0x24..+0x34 verbatim with 0x00588214..0x00588221.
#
# FUN_0072C990 is the source option selector. Positive node+0x18 is preserved
# while below the 0x1DB bound (0x0072CF65..0x0072CF86); only <= 0 is filled
# from candidate +0x10 clamped to 0..0x1DA (0x0072CF6C..0x0072CF7C). The leaf
# consumer FUN_0072E7F0 case 4 (0x0072E8A4..0x0072E8B5) calls FUN_0070B500,
# which indexes the team table at 0x00B888AC + index*0x54.
# ---------------------------------------------------------------------------

POOL_BASE_VA = 0x00AF4090
POOL_STRIDE = 0xD0
POOL_HEADER_WORDS = 4
POOL_CANDIDATE_OFFSET = 0x10
POOL_CANDIDATE_STRIDE = 0x18
POOL_CANDIDATE_LIMIT = 8
POOL_EXPANSION_MAX_DEPTH = 32

# FUN_0072C990 compares node+0x18 against 0x1DB before preserving it, and the
# same comparison clamps the candidate fallback. 0x1DB = 475 matches the team
# table reader interval 0x00B88894..0x00B92470 with stride 0x54.
CREW_INDEX_READER_BOUND = 0x1DB

SOURCE_CONSTRUCTION_EVIDENCE = {
    "node_field_writeback": {
        "function": "FUN_00588400",
        "slot_block": "0x00588555..0x00588575 (piVar8 = fid*0x15C + 0xC + param_11)",
        "node_type": "0x005886D9 MOV [ESI+0x8],EDX",
        "node_target": "0x005886DF MOV [ESI+0xC],ECX",
        "node_index_0x18": "0x005886EC MOV EAX,[EBP+0x8]; 0x005886EF MOV [ESI+0x18],EAX",
        "node_index_0x1C": "0x005886F8 MOV EAX,[EBP+0x8]; 0x005886FF MOV [ESI+0x1C],EAX",
        "node_param2_0x24": "0x005886F2 MOV EAX,[EBP+0xC]; 0x005886F5 MOV [ESI+0x24],EAX",
        "scope": ("every non-type-2 slot, including a type_tag 3 slot; the pool "
                  "descent only writes node+0x28 and never rewrites +0x08/0x0C/+0x18"),
    },
    "normalized_slot_block": {
        "filler": "FUN_00588060, called from FUN_00589370 at 0x005894E3",
        "copy": ("0x00588214 MOVUPS XMM0,[EDI-0x4]; 0x00588218 MOVUPS [ECX],XMM0; "
                 "0x0058821B MOV EAX,[EDI+0xC]; 0x0058821E MOV [ECX+0x10],EAX; "
                 "ECX+=0x14; EDI+=0x14"),
        "source_offsets": "formation +0x24/+0x28/+0x2C/+0x30/+0x34 (count/type/target/param1/param2)",
        "block_stride": "0x15C = 0x1E3 formation rows * 0x15C = 0x29094 normalized bytes",
    },
    "source_option_selector": {
        "function": "FUN_0072C990",
        "preserve_positive": ("0x0072CF65 MOV EAX,[EDX+0x18]; 0x0072CF68 TEST EAX,EAX; "
                              "0x0072CF6A JG 0x0072CF81; 0x0072CF81 CMP EAX,0x1DB; "
                              "0x0072CF86 JL leave_unchanged"),
        "fill_non_positive": ("0x0072CF6C MOV EAX,[EBP-0x18] (candidate +0x10); "
                              "0x0072CF71 JS -> 0; 0x0072CF73 CMP EAX,0x1DB; "
                              "0x0072CF78 JL store; 0x0072CF7C MOV [EDX+0x18],EAX"),
        "high_value_branch": ("0x0072CF88 CMP [EDX+0x8],4; 0x0072CF95 CALL FUN_0072D020; "
                              "0x0072CFA1 MOV [ECX+0x18],0 on failure (special table, "
                              "not a crew-index domain)"),
        "type2_clear": "0x0072CED9/0x0072CEE0/0x0072CEE7 clear node+0x1C/+0x18/+0x20",
        "writes": ("0x0072CCD7 MOVUPS XMM1,[EAX+ECX*8] (option entry stride 0x18); "
                   "0x0072CCF3 MOV [EDX+0x8],ECX (candidate child_type); "
                   "0x0072CCF6 MOVD [EDX+0xC],XMM1 (candidate child_token); "
                   "0x0072CDB3 MOV [EDX+0x110],EAX only when the final type is 5/6"),
        "entry_stride": "0x18 (six DWORDs; candidate +0x10/+0x14 at entry offsets 0x10/0x14)",
    },
    "deployment_consumer": {
        "function": "FUN_0072E7F0 case 4",
        "crew_guard": "0x0072E8A4 MOV EDX,[EDI+0x18]; 0x0072E8A7 TEST EDX,EDX; 0x0072E8A9 JZ skip",
        "crew_reader": "FUN_0070B500: 0x0070B542 IMUL ESI,ESI,0x54; 0x0070B555 ADD ESI,0xB888AC",
        "crew_slots": "0x0070B560 dword0 -> crew definition; 0x0070B5C4 ADD ESI,8; 0x0070B5C7 CMP EBX,7",
    },
}


NATIVE_EVIDENCE = {
    "team_row_and_crew_view": {
        "team_base_va": f"0x{TEAM_BASE_VA:08X}",
        "team_stride": TEAM_STRIDE,
        "crew_view_offset_from_team_row": CREW_VIEW_OFFSET_FROM_TEAM_ROW,
        "crew_view_field_bytes": CREW_VIEW_FIELD_BYTES,
        "crew_token_offset": CREW_VIEW_TOKEN_OFFSET,
        "crew_header_offsets": list(CREW_VIEW_HEADER_OFFSETS),
        "crew_slot_array_offset": CREW_VIEW_SLOT_ARRAY_OFFSET,
        "crew_slot_stride": CREW_VIEW_SLOT_STRIDE,
        "crew_slot_limit": CREW_VIEW_SLOT_LIMIT,
        "reader_scan_rows": CREW_READER_SCAN_ROWS,
        "scan_bound_note": (
            "(0xB92470 - 0x00B88894) / 0x54 = 475 crew windows; the bound is the "
            "analyzed crew consumer interval, not a native table capacity"),
        "self_window_note": (
            "crew view +0x50 is team row i+1 +0x00 (the neighbour's identity "
            "prefix); it is not a field of row i and is never read here"),
        "evidence_refs": [
            "aio/analysis/crew_template_mapping_20261106.md sections 1, 3, 4",
            "aio/analysis/cmbs_unit_mapping_plan.md lines 34-36",
            "aio/analysis/category_table_mapping.md section 5.2",
        ],
    },
    "tag4_param1_rule": (
        "FUN_00588400 writes the type_tag 4 slot param1 into node+0x18 and "
        "node+0x1C (0x005886EC..0x005886FF). FUN_0072E7F0 case 4 calls "
        "FUN_0070B500 only when node+0x18 != 0 (0x0072E8A4..0x0072E8B5); the "
        "listing proves the skip, not an alternative crew source for zero"),
    "crew_definition_rows": (
        "crew-definition rows are the existing personnel_soldier_template "
        "consumer slices: reader base 0x00C41D14, stride 0x18, 433-entry scan; "
        "this module reads only the +0x04 role key"),
    "role_table": {
        "base_va": f"0x{ROLE_TABLE_BASE_VA:08X}",
        "stride": ROLE_TABLE_STRIDE,
        "rows": ROLE_TABLE_ROWS,
        "comparable_prefix_bytes": ROLE_COMPARABLE_PREFIX_BYTES,
        "name_offset": ROLE_NAME_OFFSET,
        "evidence": (
            "aio/analysis/crew_template_mapping_20261106.md section 5.1: the "
            "source/host rows agree over 0x00..0x63 on every consumer-read field; "
            "+0x64/+0x68 are title-local name-record ids and stay UNKNOWN"),
    },
    "pool_slot_param1_is_conditional_crew_reference": (
        "FUN_00588400 writes the type_tag 3 slot param1 into node+0x18 and "
        "node+0x1C exactly like a type-4 slot (0x005886EC..0x005886FF). The pool "
        "descent at 0x005886C0..0x005886D3 only resolves a candidate type/token "
        "for node+0x28 and never rewrites +0x18. The source selector FUN_0072C990 "
        "preserves a positive node+0x18 while it is below 0x1DB "
        "(0x0072CF65..0x0072CF86) and only fills a non-positive value from the "
        "selected candidate's +0x10 word, clamped to 0..0x1DA "
        "(0x0072CF6C..0x0072CF7C). Candidate +0x14 is the second word of the "
        "selector's 8-byte special block, not a crew index. The crew index is a "
        "source team-row/crew-view index; no host index is implied."),
    "crew_index_reader_bound": {
        "value": CREW_INDEX_READER_BOUND,
        "value_meaning": ("0x1DB = 475 rows; the same bound as the team-table "
                          "reader interval 0x00B88894..0x00B92470 with stride 0x54"),
        "selector_listing": ("FUN_0072C990 0x0072CF73 CMP EAX,0x1DB (candidate "
                             "fallback clamp) and 0x0072CF81 CMP EAX,0x1DB "
                             "(positive preserve bound)"),
        "note": ("the selector's 0x1DB comparison bounds the crew index domain; "
                 "the 0x1DC comparison in FUN_0072D020 belongs to a separate "
                 "special table and is not the crew bound"),
    },
}

SCOPE_LIMITS = [
    "crew indices are read only when the native construction/selection path "
    "reaches them: the leading type-4 slots and the conditional type-3 pool "
    "slots of the raw formation rows; unreferenced team rows, rows after the "
    "0x1DB reader bound and the table capacity stay UNKNOWN",
    "a positive type-tag 3 slot param1 below 0x1DB is a preserved source crew "
    "reference; it is not a host crew id and is never emitted as an approved "
    "runtime binding",
    "only role indices the reachable crew-definition slices reference are "
    "emitted; the role table is not claimed as a complete inventory",
    "the crew window's +0x50 is the next team row's identity prefix and is not "
    "modelled as a field",
    "no cross-title identity, host crew-definition mapping, host slot binding, "
    "runtime readiness or asset existence is claimed here; the converter owns "
    "those decisions, and source team-row indices need the unified "
    "source-team -> shared host-table mapping before any host slot write",
    "the crew header name indices are title-local display keys; this module "
    "does not project them",
]


def _hex32(value: int) -> str:
    return f"0x{value:08X}"


def _u16(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<H", raw, offset)[0]


def _u32(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<I", raw, offset)[0]


def _f32(raw: bytes, offset: int) -> float:
    return struct.unpack_from("<f", raw, offset)[0]


def _read_row(pe: Any, base_va: int, stride: int, index: int,
              domain: str) -> Dict[str, Any]:
    """Reads one indexed row through MiniPE's strict file-backed range check."""
    va = base_va + index * stride
    try:
        file_offset = pe.va_to_file_offset(va)
        raw_bytes = pe.read_bytes_at_va(va, stride)
    except ValueError as exc:
        return {
            "va": va,
            "file_offset": None,
            "raw_bytes": None,
            "reason": f"{domain} row {index} at 0x{va:08X} is not a file-backed "
                      f"PE range: {exc}",
        }
    return {"va": va, "file_offset": file_offset, "raw_bytes": raw_bytes,
            "reason": None}


def _normalise_formation_rows(raw_formations: Any) -> List[Dict[str, Any]]:
    """Validates the parser's raw formation rows before any slot is read."""
    from parser_cmbs import (FORMATION_BASE_VA, FORMATION_STRIDE,
                             FORMATION_VALID_COUNT, SOURCE_TITLE,
                             SOURCE_SPEC_VERSION)

    if not isinstance(raw_formations, list) or not raw_formations:
        raise ValueError("raw_formations must be the parser's non-empty raw row list")
    rows: List[Dict[str, Any]] = []
    seen = set()
    for position, record in enumerate(raw_formations):
        if not isinstance(record, dict):
            raise ValueError(f"raw formation row #{position} is not an object")
        if record.get("source_title") != SOURCE_TITLE:
            raise ValueError(
                f"raw formation row #{position} declares source_title "
                f"{record.get('source_title')!r}, expected {SOURCE_TITLE!r}")
        source_index = record.get("source_index")
        if type(source_index) is not int or not 1 <= source_index <= FORMATION_VALID_COUNT:
            raise ValueError(
                f"raw formation row #{position} has out-of-range source_index "
                f"{source_index!r}")
        if source_index in seen:
            raise ValueError(f"raw formation row {source_index} is supplied twice")
        seen.add(source_index)
        raw_hex = record.get("raw_bytes")
        if not isinstance(raw_hex, str):
            raise ValueError(f"raw formation row {source_index} has no hex raw_bytes")
        try:
            raw = bytes.fromhex(raw_hex)
        except ValueError as exc:
            raise ValueError(
                f"raw formation row {source_index} has malformed raw_bytes: {exc}")
        expected_va = FORMATION_BASE_VA + source_index * FORMATION_STRIDE
        if record.get("raw_va") != _hex32(expected_va):
            raise ValueError(
                f"raw formation row {source_index} declares raw_va "
                f"{record.get('raw_va')!r}, expected {_hex32(expected_va)}")
        if record.get("raw_size") != FORMATION_STRIDE or len(raw) != FORMATION_STRIDE:
            raise ValueError(
                f"raw formation row {source_index} carries "
                f"{record.get('raw_size')!r}/{len(raw)} bytes, expected "
                f"{FORMATION_STRIDE}")
        rows.append({"source_index": source_index, "raw": raw,
                     "raw_va": record.get("raw_va"),
                     "raw_offset": record.get("raw_offset")})
    rows.sort(key=lambda item: item["source_index"])
    return rows


def _s32(value: int) -> int:
    return value - 0x100000000 if value & 0x80000000 else value


def _read_pool_row(pe: Any, pool_id: int) -> Dict[str, Any]:
    """Reads one type_tag 3 option-pool row and its candidates.

    The geometry is the native loader geometry the existing pool capture
    validates: row base 0x00AF4090, stride 0xD0, candidates at +0x10 with a
    0x18 stride and an eight-candidate row bound. The row's own first DWORD
    must equal ``pool_id``; a mismatch is reported, never silently trusted.
    """
    va = POOL_BASE_VA + pool_id * POOL_STRIDE
    try:
        file_offset = pe.va_to_file_offset(va)
        raw = pe.read_bytes_at_va(va, POOL_STRIDE)
    except ValueError as exc:
        return {"pool_id": pool_id, "row_va": va, "file_offset": None,
                "raw": None, "header": None, "candidates": [],
                "reason": (f"pool {pool_id} at 0x{va:08X} is not a file-backed "
                           f"PE range: {exc}")}
    header = _u32(raw, 0)
    if header != pool_id:
        return {"pool_id": pool_id, "row_va": va, "file_offset": file_offset,
                "raw": raw, "header": header, "candidates": [],
                "reason": (f"pool row at 0x{va:08X} carries header {header}, not "
                           f"the requested pool id {pool_id}; the row is not read "
                           "as that pool")}
    candidates: List[Dict[str, Any]] = []
    for index in range(POOL_CANDIDATE_LIMIT):
        offset = POOL_CANDIDATE_OFFSET + index * POOL_CANDIDATE_STRIDE
        words = struct.unpack_from("<6I", raw, offset)
        if words[0] == 0:
            break
        candidates.append({
            "candidate_index": index,
            "row_offset": offset,
            "raw_va": va + offset,
            "raw_hex": raw[offset:offset + POOL_CANDIDATE_STRIDE].hex(),
            "child_type": words[0],
            "child_token": words[1],
            "str_id": words[2],
            "tier": words[3],
            "param1_u32": words[4],
            "param1_signed": _s32(words[4]),
            "param2_u32": words[5],
            "param2_signed": _s32(words[5]),
        })
    return {"pool_id": pool_id, "row_va": va, "file_offset": file_offset,
            "raw": raw, "raw_hex": raw.hex(), "header": header,
            "candidates": candidates, "reason": None}


def _expand_pool(pe: Any, pool_id: int, *,
                 seen: Tuple[int, ...] = (),
                 pool_path: Tuple[int, ...] = (),
                 candidate_path: Tuple[int, ...] = (),
                 depth: int = 0) -> Dict[str, Any]:
    """Depth-first expansion of one type_tag 3 pool to its non-pool leaves.

    Nested type_tag 3 candidates recurse, exactly like the source selector
    recurses at FUN_0072C990 0x0072CF18. A repeated pool on the same path and
    an unreadable row become explicit unresolved entries instead of invented
    leaves. A candidate's ``+0x10`` is carried as the selector's conditional
    fallback; ``+0x14`` is carried raw because it is the second word of the
    selector's 8-byte special block, not a crew index.
    """
    node: Dict[str, Any] = {
        "pool_id": pool_id,
        "pool_path": list(pool_path + (pool_id,)),
        "depth": depth,
        "candidates": [],
        "leaves": [],
        "unresolved": [],
        "candidate_count": 0,
        "row_va": POOL_BASE_VA + pool_id * POOL_STRIDE,
        "file_offset": None,
        "header": None,
        "row_error": None,
    }
    if pool_id in seen:
        node["unresolved"].append({
            "kind": "pool_cycle",
            "pool_id": pool_id,
            "pool_path": list(pool_path + (pool_id,)),
            "reason": ("this pool already appears on the selection path; the "
                       "recursive selector would repeat, so no leaf is claimed"),
        })
        return node
    if depth > POOL_EXPANSION_MAX_DEPTH:
        node["unresolved"].append({
            "kind": "pool_depth_limit",
            "pool_id": pool_id,
            "pool_path": list(pool_path + (pool_id,)),
            "reason": (f"expansion stopped at depth {depth}; deeper pools are "
                       "not claimed"),
        })
        return node
    row = _read_pool_row(pe, pool_id)
    node["file_offset"] = row.get("file_offset")
    node["header"] = row.get("header")
    node["row_error"] = row.get("reason")
    if row.get("raw") is None or row.get("header") != pool_id:
        node["unresolved"].append({
            "kind": "pool_row_unreadable",
            "pool_id": pool_id,
            "reason": row.get("reason"),
        })
        return node
    if not row["candidates"]:
        node["unresolved"].append({
            "kind": "pool_without_candidates",
            "pool_id": pool_id,
            "reason": ("candidate 0 carries child_type 0, the native candidate "
                       "terminator; no leaf exists in this row"),
        })
    node["candidate_count"] = len(row["candidates"])
    for candidate in row["candidates"]:
        index = candidate["candidate_index"]
        entry = dict(candidate)
        entry["pool_id"] = pool_id
        entry["pool_path"] = list(pool_path + (pool_id,))
        entry["candidate_path"] = list(candidate_path + (index,))
        if candidate["child_type"] == 3:
            nested = _expand_pool(
                pe, candidate["child_token"], seen=seen + (pool_id,),
                pool_path=pool_path + (pool_id,),
                candidate_path=candidate_path + (index,), depth=depth + 1)
            entry["nested_pool"] = nested
            node["leaves"].extend(nested["leaves"])
            node["unresolved"].extend(nested["unresolved"])
            node["candidate_count"] += nested["candidate_count"]
        else:
            fallback_signed = candidate["param1_signed"]
            fallback_valid = 0 <= fallback_signed < CREW_INDEX_READER_BOUND
            leaf = {
                "pool_id": pool_id,
                "pool_path": list(pool_path + (pool_id,)),
                "candidate_index": index,
                "candidate_path": list(candidate_path + (index,)),
                "child_type": candidate["child_type"],
                "child_token": candidate["child_token"],
                "str_id": candidate["str_id"],
                "tier": candidate["tier"],
                "candidate_param1_u32": candidate["param1_u32"],
                "candidate_param1_signed": fallback_signed,
                "candidate_param2_u32": candidate["param2_u32"],
                "candidate_param2_signed": candidate["param2_signed"],
                "candidate_crew_fallback_index": (
                    fallback_signed if fallback_valid else 0),
                "candidate_crew_fallback_raw": fallback_signed,
                "candidate_crew_fallback_condition": (
                    "used only when node+0x18 <= 0; FUN_0072C990 clamps it to "
                    "0..0x1DA (0x0072CF6C..0x0072CF7C)"),
                "raw_va": candidate["raw_va"],
                "raw_hex": candidate["raw_hex"],
                "identity_domain": "CMBS type_tag_3_pool_candidate",
            }
            entry["leaf"] = leaf
            node["leaves"].append(leaf)
        node["candidates"].append(entry)
    return node


def _pool_crew_condition(param1_u32: int,
                         expansion: Dict[str, Any]) -> Dict[str, Any]:
    """Derives the conditional crew index of one type_tag 3 slot.

    The source selector preserves a positive slot param1 below 0x1DB and only
    fills a non-positive value from the selected leaf candidate's clamped
    ``+0x10``. Only a final type-4 leaf has an analyzed consumer for
    ``node+0x18`` (FUN_0072E7F0 case 4); other leaf types keep the word without
    an analyzed crew consumer. Nothing here maps a source index to a host row.
    """
    signed = _s32(param1_u32)
    leaves = expansion.get("leaves") or []
    leaf_types = sorted({leaf["child_type"] for leaf in leaves})
    condition: Dict[str, Any] = {
        "outer_param1_u32": param1_u32,
        "outer_param1_signed": signed,
        "reader_bound": CREW_INDEX_READER_BOUND,
        "leaf_child_types": leaf_types,
        "leaf_count": len(leaves),
        "preserved_positive": False,
        "candidate_fallback_rows": [],
        "effective": [],
        "rule": None,
        "identity_domain": TEAM_VIEW_IDENTITY_DOMAIN,
        "host_mapping_status": "requires_source_team_to_shared_host_table_map",
        "runtime_crew_approved": False,
        "selector_evidence": SOURCE_CONSTRUCTION_EVIDENCE["source_option_selector"],
    }
    if signed > 0:
        if signed < CREW_INDEX_READER_BOUND:
            condition["preserved_positive"] = True
            condition["rule"] = "outer_param1_positive_preserved_below_reader_bound"
            for leaf_type in leaf_types or [None]:
                condition["effective"].append({
                    "crew_index": signed,
                    "via": "outer_param1",
                    "leaf_child_type": leaf_type,
                    "consumed_as_crew": leaf_type == 4,
                    "condition": (
                        "FUN_0072C990 leaves a positive node+0x18 below 0x1DB "
                        "unchanged (0x0072CF65..0x0072CF86)"),
                    "consumer": (
                        "FUN_0072E7F0 case 4 0x0072E8A4..0x0072E8B5 -> "
                        "FUN_0070B500 0x0070B552..0x0070B5CA"
                        if leaf_type == 4 else
                        "no analyzed consumer reads node+0x18 for this leaf type"),
                })
        else:
            condition["rule"] = "outer_param1_at_or_above_reader_bound_special_validation"
            condition["effective"].append({
                "crew_index": None,
                "via": "outer_param1",
                "leaf_child_type": None,
                "consumed_as_crew": False,
                "condition": (
                    "a positive node+0x18 at or above 0x1DB on a final type-4 "
                    "leaf is routed through FUN_0072D020 (0x0072CF88..0x0072CFA1) "
                    "and can be cleared; that special table is not a proven crew "
                    "index domain"),
            })
    else:
        condition["rule"] = "outer_param1_not_positive_candidate_fallback"
        for leaf in leaves:
            fallback = leaf["candidate_crew_fallback_index"]
            condition["candidate_fallback_rows"].append({
                "pool_id": leaf["pool_id"],
                "candidate_index": leaf["candidate_index"],
                "candidate_path": list(leaf["candidate_path"]),
                "leaf_child_type": leaf["child_type"],
                "leaf_child_token": leaf["child_token"],
                "candidate_param1_signed": leaf["candidate_param1_signed"],
                "clamped_crew_index": fallback,
                "consumed_as_crew": leaf["child_type"] == 4 and fallback > 0,
                "condition": (
                    "node+0x18 <= 0, so FUN_0072C990 fills it from this leaf's "
                    "+0x10 clamped to 0..0x1DA"),
            })
            if fallback > 0:
                condition["effective"].append({
                    "crew_index": fallback,
                    "via": "candidate_param1_fallback",
                    "leaf_child_type": leaf["child_type"],
                    "leaf_child_token": leaf["child_token"],
                    "consumed_as_crew": leaf["child_type"] == 4,
                    "condition": (
                        "filled only when the selector chooses this leaf "
                        "(FUN_0072C990 0x0072CF6C..0x0072CF7C)"),
                })
        if not condition["effective"]:
            condition["effective"].append({
                "crew_index": None,
                "via": "candidate_param1_fallback",
                "leaf_child_type": None,
                "consumed_as_crew": False,
                "condition": (
                    "node+0x18 <= 0 and every reachable candidate +0x10 clamps "
                    "to 0; FUN_0072E7F0 case 4 then skips the crew expansion "
                    "(0x0072E8A9 JZ)"),
            })
    return condition


def _construction_slots(words: Tuple[int, ...]) -> List[Dict[str, Any]]:
    """Returns the slots the native constructor actually reaches.

    FUN_00588400 returns as soon as a slot count is below 1
    (0x00588580 CMP [EBP-0x4],0 / 0x00588584 JLE epilogue), so a later active
    slot after a zero count is not constructed by this path.
    """
    slots: List[Dict[str, Any]] = []
    for slot_index in range(FORMATION_SLOT_LIMIT):
        base = (FORMATION_SLOT_ARRAY_OFFSET // 4) + slot_index * FORMATION_SLOT_WORDS
        count, type_tag, target_id, param1, param2 = words[base:base + 5]
        slot_offset = (FORMATION_SLOT_ARRAY_OFFSET
                       + slot_index * FORMATION_SLOT_WORDS * 4)
        slots.append({
            "slot_index": slot_index,
            "count": count,
            "type_tag": type_tag,
            "target_id": target_id,
            "param1": param1,
            "param2": param2,
            "slot_row_offset": slot_offset,
        })
        if count < 1:
            break
    return slots


def _formation_slot_edges(rows: List[Dict[str, Any]], pe: Any) -> Tuple[
        Dict[int, List[Dict[str, Any]]], List[Dict[str, Any]],
        List[Dict[str, Any]], Dict[str, int]]:
    """Collects every native-reached crew reference of the formation rows.

    Type-tag 4 slots contribute their nonzero param1 directly. Type-tag 3
    slots expand their option pool and contribute the selector's conditional
    crew index: the preserved positive slot param1, or the selected leaf
    candidate's clamped ``+0x10`` when the slot param1 is not positive. Every
    edge keeps the source team-row identity domain and the explicit host
    mapping requirement; no edge is a claimed host binding.
    """
    referenced: Dict[int, List[Dict[str, Any]]] = {}
    zero_key_slots: List[Dict[str, Any]] = []
    pool_slots: List[Dict[str, Any]] = []
    counts = {
        "formations_scanned": len(rows),
        "constructed_slots": 0,
        "active_tag4_slots": 0,
        "nonzero_tag4_param1_slots": 0,
        "zero_tag4_param1_slots": 0,
        "active_tag3_slots": 0,
        "tag3_slots_with_preserved_param1": 0,
        "tag3_slots_with_candidate_fallback": 0,
        "tag3_slots_without_crew_consumer": 0,
        "pool_slots_unresolved": 0,
        "pool_candidates_followed": 0,
    }
    for row in rows:
        raw = row["raw"]
        words = struct.unpack_from("<%dI" % (FORMATION_RAW_MIN_SIZE // 4), raw)
        for slot in _construction_slots(words):
            counts["constructed_slots"] += 1
            slot_index = slot["slot_index"]
            type_tag = slot["type_tag"]
            count = slot["count"]
            target_id = slot["target_id"]
            param1 = slot["param1"]
            slot_offset = slot["slot_row_offset"]
            slot_va = _hex32(int(row["raw_va"], 16) + slot_offset)
            if type_tag == 4 and count > 0:
                counts["active_tag4_slots"] += 1
                entry = {
                    "reference_kind": "formation_tag4_crew_view",
                    "formation_id": row["source_index"],
                    "slot_index": slot_index,
                    "count": count,
                    "target_vehicle_id": target_id,
                    "param1": param1,
                    "param1_signed": _s32(param1),
                    "slot_row_offset": slot_offset,
                    "slot_raw_va": slot_va,
                    "identity_domain": TEAM_VIEW_IDENTITY_DOMAIN,
                    "host_mapping_status":
                        "requires_source_team_to_shared_host_table_map",
                    "runtime_crew_approved": False,
                }
                if param1 == 0:
                    counts["zero_tag4_param1_slots"] += 1
                    entry["resolution"] = "zero_param1_leaf_path_skips_crew_expansion"
                    entry["note"] = NATIVE_EVIDENCE["tag4_param1_rule"]
                    entry["consumer_listing"] = (
                        "FUN_0072E7F0 0x0072E8A4 MOV EDX,[EDI+0x18]; "
                        "0x0072E8A7 TEST EDX,EDX; 0x0072E8A9 JZ skip")
                    zero_key_slots.append(entry)
                    continue
                counts["nonzero_tag4_param1_slots"] += 1
                entry["resolution"] = "requested_crew_view"
                referenced.setdefault(_s32(param1) if _s32(param1) > 0 else param1,
                                      []).append(entry)
            elif type_tag == 3 and count > 0:
                counts["active_tag3_slots"] += 1
                expansion = _expand_pool(pe, target_id)
                condition = _pool_crew_condition(param1, expansion)
                counts["pool_candidates_followed"] += expansion["candidate_count"]
                if condition["preserved_positive"]:
                    counts["tag3_slots_with_preserved_param1"] += 1
                if condition["candidate_fallback_rows"]:
                    counts["tag3_slots_with_candidate_fallback"] += 1
                entry = {
                    "reference_kind": "formation_tag3_pool_slot",
                    "formation_id": row["source_index"],
                    "slot_index": slot_index,
                    "count": count,
                    "pool_id": target_id,
                    "param1": param1,
                    "param1_signed": _s32(param1),
                    "param2": slot["param2"],
                    "slot_row_offset": slot_offset,
                    "slot_raw_va": slot_va,
                    "identity_domain": TEAM_VIEW_IDENTITY_DOMAIN,
                    "pool_geometry": {
                        "base_va": _hex32(POOL_BASE_VA),
                        "stride": POOL_STRIDE,
                        "candidate_offset": POOL_CANDIDATE_OFFSET,
                        "candidate_stride": POOL_CANDIDATE_STRIDE,
                        "candidate_limit": POOL_CANDIDATE_LIMIT,
                    },
                    "pool_expansion": {
                        "candidates": expansion["candidates"],
                        "leaves": expansion["leaves"],
                        "unresolved": expansion["unresolved"],
                        "candidate_count": expansion["candidate_count"],
                    },
                    "crew_condition": condition,
                    "host_mapping_status":
                        "requires_source_team_to_shared_host_table_map",
                    "runtime_crew_approved": False,
                }
                pool_slots.append(entry)
                if expansion["unresolved"]:
                    counts["pool_slots_unresolved"] += 1
                consumed = [eff for eff in condition["effective"]
                            if eff["consumed_as_crew"] and eff["crew_index"]]
                if not consumed:
                    counts["tag3_slots_without_crew_consumer"] += 1
                for eff in consumed:
                    edge = {
                        "reference_kind": "formation_tag3_pool_crew_view",
                        "formation_id": row["source_index"],
                        "slot_index": slot_index,
                        "count": count,
                        "pool_id": target_id,
                        "pool_candidate_path": (
                            eff.get("candidate_path")
                            or [leaf["candidate_path"]
                                for leaf in expansion["leaves"]
                                if leaf["child_type"] == 4]),
                        "param1": param1,
                        "param1_signed": _s32(param1),
                        "slot_row_offset": slot_offset,
                        "slot_raw_va": slot_va,
                        "crew_index": eff["crew_index"],
                        "via": eff["via"],
                        "leaf_child_type": eff.get("leaf_child_type"),
                        "leaf_child_token": eff.get("leaf_child_token"),
                        "condition": eff["condition"],
                        "selector_evidence": condition["selector_evidence"],
                        "identity_domain": TEAM_VIEW_IDENTITY_DOMAIN,
                        "host_mapping_status":
                            "requires_source_team_to_shared_host_table_map",
                        "runtime_crew_approved": False,
                    }
                    referenced.setdefault(eff["crew_index"], []).append(edge)
    return referenced, zero_key_slots, pool_slots, counts


def _crosscheck_normalized_slots(norm_formations: Any,
                                 rows: List[Dict[str, Any]]) -> int:
    """Proves the raw bytes and the normalized children17 slots are the same data."""
    if norm_formations is None:
        return 0
    if not isinstance(norm_formations, list):
        raise ValueError("norm_formations must be the parser's normalized row list")
    by_id = {}
    for record in norm_formations:
        if not isinstance(record, dict):
            raise ValueError("normalized formation rows must be objects")
        by_id[record.get("id")] = record
    checked = 0
    for row in rows:
        record = by_id.get(row["source_index"])
        if record is None:
            raise ValueError(
                f"normalized formations have no row {row['source_index']} for the "
                "raw row supplied")
        slots = ((record.get("children17") or {}).get("slots")) or []
        words = struct.unpack_from("<%dI" % (FORMATION_RAW_MIN_SIZE // 4), row["raw"])
        for slot_index in range(FORMATION_SLOT_LIMIT):
            base = (FORMATION_SLOT_ARRAY_OFFSET // 4) + slot_index * FORMATION_SLOT_WORDS
            expected = (words[base], words[base + 1], words[base + 2],
                        words[base + 3])
            slot = slots[slot_index]
            actual = (slot.get("count"), slot.get("type_tag"),
                      slot.get("target_id"), slot.get("param1"))
            if actual != expected:
                raise ValueError(
                    f"formation {row['source_index']} slot {slot_index} disagrees "
                    f"between raw bytes {expected} and normalized children17 "
                    f"{actual}")
            checked += 1
    return checked


def _crew_view_slots(view: bytes) -> Tuple[List[Dict[str, Any]],
                                           Optional[Dict[str, Any]]]:
    """Decodes the seven crew slots of one +0x04 view window."""
    slots: List[Dict[str, Any]] = []
    termination: Optional[Dict[str, Any]] = None
    for slot_index in range(CREW_VIEW_SLOT_LIMIT):
        offset = CREW_VIEW_SLOT_ARRAY_OFFSET + slot_index * CREW_VIEW_SLOT_STRIDE
        crew_row = _u32(view, offset)
        if crew_row == 0:
            termination = {
                "slot_index": slot_index,
                "view_offset": offset,
                "kind": "zero_crew_definition_row",
                "note": (
                    "slot dword0 == 0 terminates the native slot scan; slots at "
                    "and after this index are never active references"),
            }
            break
        slots.append({
            "slot_index": slot_index,
            "view_offset": offset,
            "team_row_offset": offset + CREW_VIEW_OFFSET_FROM_TEAM_ROW,
            "crew_definition_row": crew_row,
            "seat_value": _u32(view, offset + 4),
        })
    return slots, termination


def _read_crew_view(pe: Any, template_id: int) -> Dict[str, Any]:
    """Reads the +0x04 crew window of team row ``template_id``.

    The window is field-complete inside the team row: view ``+0x18..+0x4F`` is
    team ``+0x1C..+0x53``. The following DWORD (view ``+0x50``) belongs to the
    next team row and is never read.
    """
    team_va = TEAM_BASE_VA + template_id * TEAM_STRIDE
    try:
        file_offset = pe.va_to_file_offset(team_va)
        team_raw = pe.read_bytes_at_va(team_va, TEAM_STRIDE)
    except ValueError as exc:
        return {
            "template_id": template_id,
            "team_va": team_va,
            "view_va": team_va + CREW_VIEW_OFFSET_FROM_TEAM_ROW,
            "team_file_offset": None,
            "team_raw": None,
            "view": None,
            "reason": (f"team row {template_id} at 0x{team_va:08X} is not a "
                       f"file-backed PE range: {exc}"),
        }
    view = team_raw[CREW_VIEW_OFFSET_FROM_TEAM_ROW:
                    CREW_VIEW_OFFSET_FROM_TEAM_ROW + CREW_VIEW_FIELD_BYTES]
    return {
        "template_id": template_id,
        "team_va": team_va,
        "view_va": team_va + CREW_VIEW_OFFSET_FROM_TEAM_ROW,
        "team_file_offset": file_offset,
        "team_raw": team_raw,
        "view": view,
        "reason": None,
    }


def _read_role_rows(pe: Any, role_indices: List[int]) -> Tuple[
        Dict[int, Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Reads each referenced role row and builds its lossless source record."""
    from parser_cmbs import (_build_field_accounting, _field_entry,
                             _finite_float, _source_field_record)

    records: Dict[int, Dict[str, Any]] = {}
    failures: List[Dict[str, Any]] = []
    for role_index in role_indices:
        if not 0 <= role_index < ROLE_TABLE_ROWS:
            failures.append({
                "stage": "role_row_read",
                "entity_type": ROLE_ENTITY_TYPE,
                "identity_domain": ROLE_IDENTITY_DOMAIN,
                "role_index": role_index,
                "reason": (
                    f"role index {role_index} is outside the analyzed 32-row role "
                    "table domain; the native capacity is UNKNOWN, so no row is "
                    "read or synthesized"),
            })
            continue
        read = _read_row(pe, ROLE_TABLE_BASE_VA, ROLE_TABLE_STRIDE, role_index,
                         "crew role")
        if read["raw_bytes"] is None:
            failures.append({
                "stage": "role_row_read",
                "entity_type": ROLE_ENTITY_TYPE,
                "identity_domain": ROLE_IDENTITY_DOMAIN,
                "role_index": role_index,
                "row_va": _hex32(read["va"]),
                "reason": read["reason"],
            })
            continue
        raw = read["raw_bytes"]
        name_start = ROLE_NAME_OFFSET
        name_end = raw.find(b"\x00", name_start)
        if name_end < 0:
            name_end = len(raw)
        name_width = max(1, name_end - name_start)
        name_text = raw[name_start:name_start + name_width].split(b"\x00", 1)[0]
        decoded = [
            _field_entry(
                raw, 0x00, 4, "u32", "kind", _u32(raw, 0x00), "VERIFIED",
                "role row kind DWORD; every consumer-read field of the source/host "
                "rows is equal over 0x00..0x63"),
            _field_entry(
                raw, 0x04, 4, "f32", "value_0x04", _finite_float(_f32(raw, 0x04)),
                "VERIFIED",
                "role row float; part of the equal comparable prefix"),
            _field_entry(
                raw, 0x08, 4, "u32", "compare_word_0x08", _u32(raw, 0x08),
                "VERIFIED",
                "role word compared against 4 by the host twin FUN_00702FC0; "
                "part of the equal comparable prefix"),
            _field_entry(
                raw, 0x0C, 4, "u32", "compare_word_0x0C", _u32(raw, 0x0C),
                "VERIFIED",
                "role word compared against 4 by the host twin FUN_00702FC0; "
                "part of the equal comparable prefix"),
            _field_entry(
                raw, 0x14, 4, "u32", "station_0x14", _u32(raw, 0x14), "VERIFIED",
                "role station word; part of the equal comparable prefix"),
            _field_entry(
                raw, ROLE_NAME_OFFSET, name_width, "bytes", "role_name",
                name_text.decode("latin1"), "VERIFIED",
                "inline role name text; every consumer-read field of the "
                "source/host rows is equal over 0x00..0x63"),
        ]
        accounting = _build_field_accounting(raw, decoded)
        record = _source_field_record(
            ROLE_ENTITY_TYPE, role_index, read["va"], read["file_offset"], raw,
            accounting,
            f"CMBS role-table row {role_index} read from the source PE at "
            f"0x{ROLE_TABLE_BASE_VA:08X} + {role_index}*0x{ROLE_TABLE_STRIDE:X}; "
            f"the 0x00..0x{ROLE_COMPARABLE_PREFIX_BYTES - 1:X} prefix agrees on "
            f"every consumer-read field between the analyzed source and host role "
            f"tables, while +0x64/+0x68 are title-local name-record ids and stay "
            f"UNKNOWN")
        record["source_geometry"] = {
            "role_table_base_va": _hex32(ROLE_TABLE_BASE_VA),
            "row_stride_bytes": ROLE_TABLE_STRIDE,
            "row_domain": ROLE_TABLE_ROWS,
            "row_domain_scope": "analyzed 32-row table; native capacity not claimed",
            "comparable_prefix_bytes": ROLE_COMPARABLE_PREFIX_BYTES,
            "name_offset": ROLE_NAME_OFFSET,
            "physical_allocation_origin": (
                "static image address; the runtime allocator origin stays UNKNOWN"),
        }
        record["source_references"] = {
            "referenced_by": [],
            "identity_domain": ROLE_IDENTITY_DOMAIN,
            "target_rows": [],
        }
        records[role_index] = record
    return records, failures, [records[i] for i in sorted(records)]


def extract_records(pe: Any, raw_formations: Any,
                    norm_formations: Any = None) -> Dict[str, Any]:
    """Reads every crew view the native formation slots reach.

    A type-tag 4 slot contributes its nonzero ``param1`` directly. A type-tag 3
    slot expands its option pool and contributes the source selector's
    conditional index: the preserved positive ``param1`` below the 0x1DB
    reader bound, or the selected leaf candidate's clamped ``+0x10`` when the
    slot ``param1`` is not positive. A slot reaches a crew view only when a
    final type-4 leaf has an analyzed consumer for ``node+0x18``.

    Parameters
    ----------
    pe:
        A ``parser_cmbs.MiniPE`` over the CMBS executable, used only for the
        reachable team rows (the crew view is their +0x04 window), the
        crew-definition role keys and the referenced role rows.
    raw_formations:
        The parser's raw (pre-normalizer) formation records. Every slot key is
        read from those exact bytes; a supplied ``raw_va``/``raw_size``/hex
        mismatch is rejected.
    norm_formations:
        Optional normalized formation rows; when supplied, the raw slot words
        are cross-checked against ``children17``.

    Returns
    -------
    dict with ``records`` (canonical ``cmx2-aio-source-fields/v1`` rows for the
    referenced role rows only), ``row_layouts``, ``metadata``, ``references``
    (one edge set per reachable crew index, type-tag 4 and conditional
    type-tag 3 alike), ``crew_templates`` (the decoded crew windows),
    ``crew_definition_rows`` (role key per reached slice), ``team_parents``
    (the personnel pass's reachability extension), ``reachable_template_ids``,
    ``unresolved_template_ids``, ``pool_slots`` (every constructed type-tag 3
    slot with its expansion and condition), ``pool_crew_rows`` and
    ``pool_crew_document`` (the ``aio.cmx2.pool-crew-source-rows.v1`` explicit
    source-team rows; no host mapping is claimed).
    """
    from parser_cmbs import SOURCE_SPEC_VERSION, SOURCE_TITLE

    rows = _normalise_formation_rows(raw_formations)
    if not rows:
        raise ValueError("raw_formations carries no formation row")
    checked_slots = _crosscheck_normalized_slots(norm_formations, rows)
    referenced, zero_key_slots, pool_slots, slot_counts = _formation_slot_edges(
        rows, pe)

    crew_templates: List[Dict[str, Any]] = []
    slot_edges: List[Dict[str, Any]] = []
    unresolved_source_references: List[Dict[str, Any]] = []
    read_failures: List[Dict[str, Any]] = []
    reachable_ids: List[int] = []
    unresolved_ids: List[int] = []
    team_parents: Dict[int, List[Dict[str, Any]]] = {}
    crew_definition_rows: Dict[int, Dict[str, Any]] = {}
    role_edges: Dict[int, List[Dict[str, Any]]] = {}

    for template_id in sorted(referenced):
        referrers = referenced[template_id]
        reference_kinds = sorted({edge.get("reference_kind")
                                  for edge in referrers})
        if not 0 <= template_id < CREW_READER_SCAN_ROWS:
            unresolved_ids.append(template_id)
            reason = (
                f"crew index {template_id} is outside the analyzed "
                f"{CREW_READER_SCAN_ROWS}-row crew reader interval; the reader "
                "bound is not a native capacity, so no row beyond it is read")
            unresolved_source_references.append({
                "reference_kind": (reference_kinds[0] if len(reference_kinds) == 1
                                   else "formation_crew_view"),
                "reference_kinds": reference_kinds,
                "target_index": template_id,
                "target_identity_domain": TEAM_VIEW_IDENTITY_DOMAIN,
                "unresolved_reason": reason,
                "referrer_count": len(referrers),
            })
            for edge in referrers:
                edge["resolution"] = "unresolved_crew_index_outside_reader_scan"
                edge["unresolved_reason"] = reason
            slot_edges.extend(referrers)
            continue
        read = _read_crew_view(pe, template_id)
        if read["view"] is None:
            unresolved_ids.append(template_id)
            read_failures.append({
                "stage": "team_row_read",
                "entity_type": "personnel_team",
                "identity_domain": TEAM_VIEW_IDENTITY_DOMAIN,
                "source_index": template_id,
                "row_va": _hex32(read["team_va"]),
                "reason": read["reason"],
                "referrer_count": len(referrers),
            })
            unresolved_source_references.append({
                "reference_kind": (reference_kinds[0] if len(reference_kinds) == 1
                                   else "formation_crew_view"),
                "reference_kinds": reference_kinds,
                "target_index": template_id,
                "target_identity_domain": TEAM_VIEW_IDENTITY_DOMAIN,
                "unresolved_reason": read["reason"],
                "referrer_count": len(referrers),
            })
            for edge in referrers:
                edge["resolution"] = "unresolved_team_row_read_failure"
                edge["unresolved_reason"] = read["reason"]
            slot_edges.extend(referrers)
            continue

        view = read["view"]
        slots, termination = _crew_view_slots(view)
        token = _u16(view, CREW_VIEW_TOKEN_OFFSET)
        headers = [_u32(view, offset) for offset in CREW_VIEW_HEADER_OFFSETS]
        template = {
            "source_crew_template_id": template_id,
            "identity_domain": TEAM_VIEW_IDENTITY_DOMAIN,
            "team_row_va": _hex32(read["team_va"]),
            "team_row_file_offset": read["team_file_offset"],
            "crew_view_va": _hex32(read["view_va"]),
            "crew_view_offset_from_team_row": CREW_VIEW_OFFSET_FROM_TEAM_ROW,
            "crew_view_field_bytes": CREW_VIEW_FIELD_BYTES,
            "crew_view_raw_hex": view.hex(),
            "team_row_raw_hex": read["team_raw"].hex(),
            "token": token,
            "token_width_bits": 16,
            "token_upper_word": _u16(view, 2),
            "header_0x04": headers[0],
            "header_0x08": headers[1],
            "header_0x0C": headers[2],
            "header_0x10": headers[3],
            "header_0x14": headers[4],
            "slot_count": len(slots),
            "slots": [dict(slot) for slot in slots],
            "termination": termination,
            "slot_limit_reached_without_terminator": termination is None,
            "self_window": {
                "view_offset": CREW_VIEW_FIELD_BYTES,
                "team_row_offset": CREW_VIEW_FIELD_BYTES
                + CREW_VIEW_OFFSET_FROM_TEAM_ROW,
                "owner": (
                    "team row i+1 +0x00: the next physical team row's identity "
                    "prefix"),
                "modeled_as_field": False,
                "note": (
                    "the crew window's +0x50 is the neighbour's identity prefix; "
                    "this module never reads it and the runtime assigns the union "
                    "row's own +0x50"),
            },
            "referenced_by": [dict(edge) for edge in referrers],
            "source_reference_kinds": reference_kinds,
            "conditional_pool_reference": any(
                edge.get("reference_kind") == "formation_tag3_pool_crew_view"
                for edge in referrers),
            "crew_binding_status": (
                "source_crew_index_conditional"
                if any(edge.get("reference_kind") == "formation_tag3_pool_crew_view"
                       for edge in referrers)
                else "source_crew_index_direct_tag4"),
            "host_mapping_status":
                "requires_source_team_to_shared_host_table_map",
            "runtime_crew_approved": False,
        }
        crew_templates.append(template)
        reachable_ids.append(template_id)
        for edge in referrers:
            edge["resolution"] = "requested_crew_view"
            edge["target_team_row_va"] = _hex32(read["team_va"])
            edge["target_crew_view_va"] = _hex32(read["view_va"])
            edge["target_raw_size"] = CREW_VIEW_FIELD_BYTES
            edge["unresolved_reason"] = None
        slot_edges.extend(referrers)

        team_parents.setdefault(template_id, []).extend(
            {**dict(edge), "identity_domain": TEAM_VIEW_IDENTITY_DOMAIN}
            for edge in referrers)

        for slot in slots:
            crew_row = slot["crew_definition_row"]
            role_index: Optional[int] = None
            role_reason: Optional[str] = None
            if not 0 <= crew_row < CREW_DEFINITION_READER_SCAN_ENTRIES:
                role_reason = (
                    f"crew-definition slice {crew_row} is outside the analyzed "
                    f"{CREW_DEFINITION_READER_SCAN_ENTRIES}-entry reader scan; no "
                    "role key is read")
            else:
                role_read = _read_row(
                    pe, CREW_DEFINITION_READER_BASE_VA,
                    CREW_DEFINITION_READER_STRIDE, crew_row, "crew definition")
                if role_read["raw_bytes"] is None:
                    role_reason = role_read["reason"]
                    read_failures.append({
                        "stage": "crew_definition_role_read",
                        "entity_type": "personnel_soldier_template",
                        "identity_domain": CREW_DEFINITION_IDENTITY_DOMAIN,
                        "source_index": crew_row,
                        "row_va": _hex32(role_read["va"]),
                        "reason": role_read["reason"],
                        "referrer_count": 1,
                    })
                else:
                    role_index = _u32(role_read["raw_bytes"],
                                      CREW_DEFINITION_ROLE_OFFSET)
            edge = {
                "reference_kind": "crew_view_slot_crew_definition",
                "parent_entity_type": "personnel_team",
                "parent_source_index": template_id,
                "parent_identity_domain": TEAM_VIEW_IDENTITY_DOMAIN,
                "parent_crew_view_va": _hex32(read["view_va"]),
                "parent_crew_view_offset_from_team_row": (
                    CREW_VIEW_OFFSET_FROM_TEAM_ROW),
                "slot_index": slot["slot_index"],
                "slot_view_offset": slot["view_offset"],
                "slot_team_row_offset": slot["team_row_offset"],
                "seat_value": slot["seat_value"],
                "target_entity_type": "personnel_soldier_template",
                "target_id": crew_row,
                "target_identity_domain": CREW_DEFINITION_IDENTITY_DOMAIN,
                "target_slice_va": _hex32(
                    CREW_DEFINITION_READER_BASE_VA
                    + crew_row * CREW_DEFINITION_READER_STRIDE),
                "role_index": role_index,
                "role_reason": role_reason,
                "resolution": ("requested_from_personnel_soldier_template_family"
                               if role_reason is None
                               else "unresolved_crew_definition_role_key"),
            }
            template.setdefault("crew_definition_edges", []).append(edge)
            info = crew_definition_rows.setdefault(crew_row, {
                "crew_definition_slice_index": crew_row,
                "identity_domain": CREW_DEFINITION_IDENTITY_DOMAIN,
                "slice_base_va": _hex32(CREW_DEFINITION_READER_BASE_VA),
                "slice_stride": CREW_DEFINITION_READER_STRIDE,
                "role_key_offset": CREW_DEFINITION_ROLE_OFFSET,
                "role_index": role_index,
                "role_reason": role_reason,
                "referenced_by": [],
            })
            info["referenced_by"].append({
                "parent_entity_type": "personnel_team",
                "parent_source_index": template_id,
                "slot_index": slot["slot_index"],
                "seat_value": slot["seat_value"],
            })
            if role_index is not None:
                role_edges.setdefault(role_index, []).append(edge)

    role_records, role_failures, role_record_list = _read_role_rows(
        pe, sorted(role_edges))
    for record in role_record_list:
        role_index = record.get("source_index")
        record["source_references"]["referenced_by"] = [
            {
                "parent_entity_type": "personnel_team",
                "parent_source_index": edge["parent_source_index"],
                "parent_crew_view_va": edge["parent_crew_view_va"],
                "slot_index": edge["slot_index"],
                "crew_definition_slice": edge["target_id"],
                "identity_domain": ROLE_IDENTITY_DOMAIN,
            }
            for edge in role_edges.get(role_index) or []]

    unresolved_role_ids = sorted(
        int(failure["role_index"]) for failure in role_failures
        if failure.get("role_index") is not None)
    for edge_list in role_edges.values():
        for edge in edge_list:
            if edge["role_index"] in unresolved_role_ids:
                edge["role_resolution"] = "unresolved_role_row"
                edge["role_unresolved_reason"] = next(
                    failure["reason"] for failure in role_failures
                    if failure.get("role_index") == edge["role_index"])
            else:
                edge["role_resolution"] = "role_row_emitted_in_source_fields"
                edge["role_unresolved_reason"] = None

    emitted_template_bytes = sum(len(bytes.fromhex(t["crew_view_raw_hex"]))
                                 for t in crew_templates)
    emitted_role_bytes = sum(record["raw_size"] for record in role_record_list)
    role_decoded = sum(record["byte_accounting"]["decoded_bytes"]
                       for record in role_record_list)
    role_unknown = sum(record["byte_accounting"]["unknown_bytes"]
                       for record in role_record_list)
    role_overlap = sum(record["byte_accounting"]["overlap_bytes"]
                       for record in role_record_list)

    # ------------------------------------------------------------------
    # Explicit pool -> crew source rows.  A row exists only when the source
    # construction/selector/consumer chain proves a crew index for a final
    # type-4 leaf.  The row's crew_template_id stays a source team-row index:
    # it is never silently written as a host index, and a slot without a proven
    # consumer is reported as such instead of being called "no crew".
    # ------------------------------------------------------------------
    pool_crew_rows: List[Dict[str, Any]] = []
    pool_crew_unresolved: List[Dict[str, Any]] = []
    pool_rows_seen = set()
    for slot in pool_slots:
        expansion = slot["pool_expansion"]
        condition = slot["crew_condition"]
        for unresolved in expansion["unresolved"]:
            pool_crew_unresolved.append({
                "kind": unresolved["kind"],
                "owner_formation_id": slot["formation_id"],
                "slot_index": slot["slot_index"],
                "pool_slot": slot["pool_id"],
                "reason": unresolved["reason"],
                "identity_domain": TEAM_VIEW_IDENTITY_DOMAIN,
                "host_mapping_status":
                    "requires_source_team_to_shared_host_table_map",
                "runtime_crew_approved": False,
            })
        candidate_vehicle_ids = sorted({
            leaf["child_token"] for leaf in expansion["leaves"]
            if leaf["child_type"] == 4})
        consumed = [eff for eff in condition["effective"]
                    if eff["consumed_as_crew"] and eff["crew_index"]]
        if not consumed:
            pool_crew_unresolved.append({
                "kind": "no_consumed_crew_index",
                "owner_formation_id": slot["formation_id"],
                "slot_index": slot["slot_index"],
                "pool_slot": slot["pool_id"],
                "reason": condition["rule"],
                "detail": condition["effective"][0]["condition"]
                if condition["effective"] else None,
                "identity_domain": TEAM_VIEW_IDENTITY_DOMAIN,
                "host_mapping_status":
                    "requires_source_team_to_shared_host_table_map",
                "runtime_crew_approved": False,
            })
            continue
        for eff in consumed:
            key = (slot["formation_id"], slot["slot_index"], slot["pool_id"],
                   eff["crew_index"], eff["via"], eff.get("leaf_child_token"))
            if key in pool_rows_seen:
                continue
            pool_rows_seen.add(key)
            source_ref = (
                "cmbs_unpacked.exe FUN_00588400 "
                "0x005886D9/0x005886DF/0x005886EC..0x005886FF (node+0x18 <- "
                "slot param1; FUN_00588060 0x00588214..0x00588221 copies the "
                "slot block) + FUN_0072C990 0x0072CF65..0x0072CF86 (positive "
                "preserved) / 0x0072CF6C..0x0072CF7C (non-positive candidate "
                "fallback) + FUN_0072E7F0 case 4 0x0072E8A4..0x0072E8B5 "
                "(FUN_0070B500 0x0070B542..0x0070B5CA); "
                f"formation {slot['formation_id']} slot {slot['slot_index']} "
                f"pool {slot['pool_id']} param1={slot['param1']} "
                f"via={eff['via']}")
            pool_crew_rows.append({
                "pool_slot": slot["pool_id"],
                "vehicle_id": None,
                "crew_template_id": eff["crew_index"],
                "source_ref": source_ref,
                "owner_formation_id": slot["formation_id"],
                "evidence": {
                    "slot_index": slot["slot_index"],
                    "count": slot["count"],
                    "slot_raw_va": slot["slot_raw_va"],
                    "slot_param1_u32": slot["param1"],
                    "slot_param1_signed": slot["param1_signed"],
                    "via": eff["via"],
                    "condition": eff["condition"],
                    "leaf_child_type": eff.get("leaf_child_type"),
                    "leaf_child_token": eff.get("leaf_child_token"),
                    "candidate_vehicle_ids": candidate_vehicle_ids,
                    "reader_bound": CREW_INDEX_READER_BOUND,
                    "identity_domain": TEAM_VIEW_IDENTITY_DOMAIN,
                    "host_mapping_status":
                        "requires_source_team_to_shared_host_table_map",
                    "runtime_crew_approved": False,
                    "listing": {
                        "node_writeback":
                            SOURCE_CONSTRUCTION_EVIDENCE["node_field_writeback"],
                        "slot_copy":
                            SOURCE_CONSTRUCTION_EVIDENCE["normalized_slot_block"],
                        "selector":
                            SOURCE_CONSTRUCTION_EVIDENCE["source_option_selector"],
                        "consumer":
                            SOURCE_CONSTRUCTION_EVIDENCE["deployment_consumer"],
                    },
                },
            })

    pool_crew_document: Dict[str, Any] = {
        "schema": POOL_CREW_SCHEMA,
        "source_title": SOURCE_TITLE,
        "source_version": SOURCE_SPEC_VERSION,
        "extractor": EXTRACTOR,
        "runtime_ready": False,
        "identity_domains": {
            "crew_template_id": {
                "domain": TEAM_VIEW_IDENTITY_DOMAIN,
                "key": "source team-row / crew-view index",
                "scope": ("0x00B88890 + index*0x54; the selector's 0x1DB bound "
                          "and the team-table reader interval cover 475 rows"),
                "mapping_status":
                    "requires_source_team_to_shared_host_table_map",
            },
            "pool_slot": {
                "domain": "CMBS type_tag_3_pool_index",
                "key": "formation type_tag 3 slot target_id",
            },
            "vehicle_id": {
                "domain": "CMBS vehicle table index",
                "key": "final type_tag 4 leaf child_token",
                "note": "informational only; rows are scoped by pool_slot",
            },
        },
        "geometry": {
            "formation": {
                "base_va": _hex32(FORMATION_BASE_VA),
                "stride": 0x178,
                "slot_array_offset": FORMATION_SLOT_ARRAY_OFFSET,
                "slot_words": FORMATION_SLOT_WORDS,
                "slot_limit": FORMATION_SLOT_LIMIT,
                "count_terminates_construction": True,
            },
            "pool": {
                "base_va": _hex32(POOL_BASE_VA),
                "stride": POOL_STRIDE,
                "candidate_offset": POOL_CANDIDATE_OFFSET,
                "candidate_stride": POOL_CANDIDATE_STRIDE,
                "candidate_limit": POOL_CANDIDATE_LIMIT,
            },
            "team_row": {
                "base_va": _hex32(TEAM_BASE_VA),
                "stride": TEAM_STRIDE,
                "reader_bound": CREW_INDEX_READER_BOUND,
            },
        },
        "selection_rule": {
            "construction": SOURCE_CONSTRUCTION_EVIDENCE["node_field_writeback"],
            "normalized_slot_block":
                SOURCE_CONSTRUCTION_EVIDENCE["normalized_slot_block"],
            "selector": SOURCE_CONSTRUCTION_EVIDENCE["source_option_selector"],
            "consumer": SOURCE_CONSTRUCTION_EVIDENCE["deployment_consumer"],
            "summary": (
                "the constructor writes the slot param1 into node+0x18; "
                "FUN_0072C990 preserves a positive value below 0x1DB and only "
                "fills a non-positive value from the selected leaf candidate's "
                "clamped +0x10; FUN_0072E7F0 case 4 reads node+0x18 only for a "
                "final type-4 leaf"),
        },
        "host_mapping": {
            "required": True,
            "status": "requires_source_team_to_shared_host_table_map",
            "runtime_crew_approved": False,
            "note": (
                "crew_template_id is a source team-row/crew-view index. Writing it "
                "unchanged as a host crew/team index would resolve the wrong row; "
                "the unified sourceTeam -> shared host-table map is owned by "
                "PersonnelRootResolveFresh/SourceGroupsProduceFresh"),
        },
        "rows": pool_crew_rows,
        "unresolved": pool_crew_unresolved,
        "summary": {
            "row_count": len(pool_crew_rows),
            "unresolved_count": len(pool_crew_unresolved),
            "pool_slot_count": len(pool_slots),
            "distinct_crew_template_ids": sorted({row["crew_template_id"]
                                                  for row in pool_crew_rows}),
            "distinct_pool_slots": sorted({row["pool_slot"]
                                           for row in pool_crew_rows}),
            "preserved_outer_param1_rows": sum(
                1 for row in pool_crew_rows
                if row["evidence"]["via"] == "outer_param1"),
            "candidate_fallback_rows": sum(
                1 for row in pool_crew_rows
                if row["evidence"]["via"] == "candidate_param1_fallback"),
        },
    }

    metadata: Dict[str, Any] = {
        "schema": SCHEMA,
        "source_title": SOURCE_TITLE,
        "source_version": SOURCE_SPEC_VERSION,
        "extractor": EXTRACTOR,
        "runtime_ready": False,
        "input_contract": {
            "function": "extract_records",
            "signature": ("(pe: MiniPE, raw_formations: list[dict], "
                          "norm_formations: list[dict] | None) -> dict"),
            "raw_formations": (
                "the parser's raw pre-normalizer formation rows; every slot key is "
                "read from those exact bytes and the supplied raw_va/raw_size/hex "
                "are validated"),
            "norm_formations": (
                "optional normalized rows; when supplied, every raw slot word is "
                "cross-checked against children17 (checked slots reported below)"),
            "table_rows": (
                "reachable team rows (the crew view is their +0x04 window), "
                "crew-definition role keys and referenced role rows are read from "
                "the CMBS PE through MiniPE's file-backed range check"),
            "crew_definition_rows": (
                "NOT emitted here; the existing personnel_soldier_template family "
                "emits them and this module only supplies team reachability and the "
                "role-table reference"),
            "crew_template_records": (
                "NOT emitted as a second source-field family: the crew view is the "
                "+0x04 window of the same physical team row"),
            "host_mapping": (
                "NOT_PERFORMED; crew_template_id stays a title-local team-row / "
                "crew-view index and requires the unified sourceTeam->shared host "
                "table map"),
        },
        "identity_domains": {
            "crew_view": {
                "domain": TEAM_VIEW_IDENTITY_DOMAIN,
                "entity_type": "personnel_team",
                "key": ("the type_tag-4 formation slot param1, or the type_tag-3 "
                        "slot param1 / selected-candidate fallback the source "
                        "selector proves"),
                "mapping_status": (
                    "title-local team-row index; the crew view is that row's "
                    "+0x04 consumer window and no host row is claimed"),
            },
            ROLE_ENTITY_TYPE: {
                "domain": ROLE_IDENTITY_DOMAIN,
                "entity_type": ROLE_ENTITY_TYPE,
                "key": (
                    "the crew-definition slice's +0x04 role index, read as a "
                    "reference key"),
                "mapping_status": "title-local table whose consumer-read fields "
                                  "agree with the analyzed host table",
            },
            "crew_definition": {
                "domain": CREW_DEFINITION_IDENTITY_DOMAIN,
                "entity_type": "personnel_soldier_template",
                "key": "crew view slot dword0",
                "mapping_status": "emitted by the personnel family",
            },
        },
        "crew_view": {
            "team_row_base_va": _hex32(TEAM_BASE_VA),
            "team_row_stride": TEAM_STRIDE,
            "view_offset_from_team_row": CREW_VIEW_OFFSET_FROM_TEAM_ROW,
            "view_field_bytes": CREW_VIEW_FIELD_BYTES,
            "token": {"offset": CREW_VIEW_TOKEN_OFFSET, "width_bits": 16},
            "header_offsets": list(CREW_VIEW_HEADER_OFFSETS),
            "slot_array_offset": CREW_VIEW_SLOT_ARRAY_OFFSET,
            "slot_stride": CREW_VIEW_SLOT_STRIDE,
            "slot_limit": CREW_VIEW_SLOT_LIMIT,
            "slot_termination": "slot dword0 == 0",
            "reader_scan_rows": CREW_READER_SCAN_ROWS,
            "reader_scan_scope": "analyzed crew consumer interval, not a native capacity",
            "self_window": {
                "view_offset": CREW_VIEW_FIELD_BYTES,
                "owner": "the next physical team row's +0x00 identity prefix",
                "modeled_as_field": False,
            },
            "derived_from": "personnel_team source-field rows (raw_bytes)",
        },
        "crew_definition_slice": {
            "reader_base_va": _hex32(CREW_DEFINITION_READER_BASE_VA),
            "stride": CREW_DEFINITION_READER_STRIDE,
            "reader_scan_entries": CREW_DEFINITION_READER_SCAN_ENTRIES,
            "role_key_offset": CREW_DEFINITION_ROLE_OFFSET,
            "profile_key_offset": CREW_DEFINITION_PROFILE_OFFSET,
            "weapon_set_key_offset": CREW_DEFINITION_WEAPON_SET_OFFSET,
            "equipment_key_offset": CREW_DEFINITION_EQUIPMENT_OFFSET,
            "borrowed_offset": CREW_DEFINITION_BORROWED_OFFSET,
            "note": (
                "slice +0x14 is the next slice's leading key; the converter must "
                "not treat it as a field of this row"),
        },
        "reference_index": {
            "crew_view": {
                "identity_domain": TEAM_VIEW_IDENTITY_DOMAIN,
                "target_base_va": _hex32(TEAM_BASE_VA),
                "target_stride": TEAM_STRIDE,
                "referenced_indices": sorted(referenced),
                "referenced_index_count": len(referenced),
                "referrer_count_total": sum(len(edges)
                                            for edges in referenced.values()),
                "zero_key_slots": zero_key_slots,
                "zero_key_slot_count": len(zero_key_slots),
                "unresolved_indices": sorted(unresolved_ids),
            },
            ROLE_ENTITY_TYPE: {
                "identity_domain": ROLE_IDENTITY_DOMAIN,
                "target_base_va": _hex32(ROLE_TABLE_BASE_VA),
                "target_stride": ROLE_TABLE_STRIDE,
                "row_domain": ROLE_TABLE_ROWS,
                "referenced_indices": sorted(role_edges),
                "referenced_index_count": len(role_edges),
                "referrer_count_total": sum(len(edges)
                                            for edges in role_edges.values()),
                "unresolved_indices": unresolved_role_ids,
            },
            "crew_definition": {
                "identity_domain": CREW_DEFINITION_IDENTITY_DOMAIN,
                "target_base_va": _hex32(CREW_DEFINITION_READER_BASE_VA),
                "target_stride": CREW_DEFINITION_READER_STRIDE,
                "reader_scan_entries": CREW_DEFINITION_READER_SCAN_ENTRIES,
                "referenced_indices": sorted(crew_definition_rows),
                "referenced_index_count": len(crew_definition_rows),
                "referrer_count_total": sum(
                    len(info["referenced_by"])
                    for info in crew_definition_rows.values()),
            },
        },
        "slot_scan": {
            "formation_slot_array_offset": FORMATION_SLOT_ARRAY_OFFSET,
            "formation_slot_words": FORMATION_SLOT_WORDS,
            "formation_slot_limit": FORMATION_SLOT_LIMIT,
            "type_tags": [3, 4],
            "count_terminates_construction": True,
            "construction_listing": (
                "FUN_00588400 0x00588580 CMP [EBP-0x4],0 / 0x00588584 JLE "
                "epilogue; slots 0x24..0x37 are count/type/target/param1/param2"),
            "param1_rule": NATIVE_EVIDENCE["tag4_param1_rule"],
            "pool_param1_rule":
                NATIVE_EVIDENCE["pool_slot_param1_is_conditional_crew_reference"],
            "counts": slot_counts,
            "checked_normalized_slots": checked_slots,
            "zero_param1_slot_count_by_formation": _zero_key_counts(
                zero_key_slots),
            "pool_slots": pool_slots,
            "pool_candidate_geometry": {
                "base_va": _hex32(POOL_BASE_VA),
                "stride": POOL_STRIDE,
                "candidate_offset": POOL_CANDIDATE_OFFSET,
                "candidate_stride": POOL_CANDIDATE_STRIDE,
                "candidate_limit": POOL_CANDIDATE_LIMIT,
            },
        },
        "pool_crew_source": {
            "schema": POOL_CREW_SCHEMA,
            "row_count": len(pool_crew_rows),
            "unresolved_count": len(pool_crew_unresolved),
            "host_mapping_status":
                "requires_source_team_to_shared_host_table_map",
            "runtime_crew_approved": False,
            "document": pool_crew_document,
        },
        "native_evidence": NATIVE_EVIDENCE,
        "scope_limits": list(SCOPE_LIMITS),
        "read_failures": read_failures + role_failures,
        "unresolved_source_references": unresolved_source_references,
        "byte_accounting": {
            "crew_view_count": len(crew_templates),
            "crew_view_field_bytes": emitted_template_bytes,
            "crew_view_note": (
                "crew windows are decoded from the emitted personnel_team rows; "
                "they are not a second source-field ledger"),
            "role_record_count": len(role_record_list),
            "role_record_bytes": emitted_role_bytes,
            "role_decoded_bytes": role_decoded,
            "role_unknown_bytes": role_unknown,
            "role_overlap_bytes": role_overlap,
            "role_record_accounting": (
                "the parser's _build_field_accounting is the only per-record "
                "ledger; every role record satisfies decoded + unknown == raw_size"),
        },
        "summary": {
            "referenced_template_count": len(referenced),
            "emitted_template_count": len(crew_templates),
            "unresolved_template_count": len(unresolved_ids),
            "distinct_crew_definition_row_count": len(crew_definition_rows),
            "role_row_count": len(role_record_list),
            "unresolved_role_count": len(unresolved_role_ids),
            "zero_key_slot_count": len(zero_key_slots),
            "pool_slot_count": len(pool_slots),
            "pool_crew_row_count": len(pool_crew_rows),
            "pool_crew_unresolved_count": len(pool_crew_unresolved),
            "pool_crew_distinct_template_count": len({
                row["crew_template_id"] for row in pool_crew_rows}),
            "team_parent_extension_count": len(team_parents),
            "templates_with_slot_limit_reached": sorted(
                template["source_crew_template_id"] for template in crew_templates
                if template["slot_limit_reached_without_terminator"]),
        },
    }

    return {
        "records": role_record_list,
        "row_layouts": _row_layouts(role_record_list),
        "metadata": metadata,
        "references": slot_edges,
        "crew_templates": crew_templates,
        "crew_definition_rows": crew_definition_rows,
        "team_parents": team_parents,
        "crew_slot_roles": {
            f"{template['source_crew_template_id']}:{edge['slot_index']}":
                edge["role_index"]
            for template in crew_templates
            for edge in template.get("crew_definition_edges") or []
        },
        "reachable_template_ids": sorted(reachable_ids),
        "unresolved_template_ids": sorted(unresolved_ids),
        "pool_slots": pool_slots,
        "pool_crew_rows": pool_crew_rows,
        "pool_crew_document": pool_crew_document,
    }


def _zero_key_counts(zero_key_slots: List[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for edge in zero_key_slots:
        key = str(edge["formation_id"])
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items(), key=lambda item: int(item[0])))


def _row_layouts(role_records: List[Dict[str, Any]]) -> Dict[str, Any]:
    layouts: Dict[str, Any] = {}
    if role_records:
        layouts[ROLE_ENTITY_TYPE] = {
            "base_va": _hex32(ROLE_TABLE_BASE_VA),
            "stride": ROLE_TABLE_STRIDE,
            "count": len(role_records),
            "count_scope": "referenced_indices",
            "count_note": (
                "only role indices the reachable crew-definition slices reference "
                "are emitted; the analyzed 32-row domain is not claimed as the "
                "native capacity"),
            "referenced_by": (
                "crew-definition slice +0x04 role index reached from the crew view "
                "slots of the reachable team rows"),
            "native_capacity_status": "UNKNOWN",
            "source_index_base": 0,
            "name_offset": ROLE_NAME_OFFSET,
            "comparable_prefix_bytes": ROLE_COMPARABLE_PREFIX_BYTES,
            "comparable_prefix_note": (
                "0x00..0x63 agrees on every consumer-read field between the "
                "analyzed source and host role tables; +0x64/+0x68 are title-local "
                "name-record ids and stay UNKNOWN"),
        }
    return layouts

