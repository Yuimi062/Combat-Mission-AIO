#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Export CMSF2 infantry definitions reached from normalized formation leaves.

The memory snapshot is collected with Ghidra MCP ``read_memory`` against the
explicit CMSF2 program. This script only interprets those exact slices; it does
not scan a binary or infer array capacity.
"""

import argparse
import json
import struct
import sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlencode
from urllib.request import urlopen

# The field entries and byte accounting reuse parser_cmbs' canonical helpers so
# this artifact follows one accounting convention instead of a second one.
_TOOLS_DIR = Path(__file__).resolve().parent
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))

from parser_cmbs import _build_field_accounting, _field_entry, _finite_float


NATIVE_LAYOUTS = {
    "CMSF2": {
        "program": "/CM Shock Force 2.exe",
        "program_name": "CM Shock Force 2.exe",
        "squad_base": 0x00B729EC, "squad_stride": 0x28, "squad_child_offset": 0,
        "team_base": 0x00B7C73C, "team_stride": 0x54, "team_template_offset": 0,
        "team_template_count": 7,
        "template_base": 0x00C52D88, "template_stride": 0x18,
        "template_profile_offset": 4, "template_definition_38_offset": 8,
        "template_definition_40_offset": 12,
        "profile_base": 0x00B6CE50, "profile_stride": 0x3C4,
        "definition_38_consumer_slice_base": 0x00B272C8, "definition_38_stride": 0x38,
        "definition_40_consumer_slice_base": 0x00B23EC4, "definition_40_stride": 0x40,
        "smallarm_base": 0x00C12390, "smallarm_stride": 0x1CC,
        "native_consumers": {
            "formation_dispatcher": "FUN_007265d0 cases 5 and 6",
            "type_tag_5": "FUN_006d4d00 reads B729EC + squadID*0x28; up to three team IDs",
            "type_tag_6": "FUN_00703110 reads B7C73C + teamID*0x54; up to seven 8-byte rows, stopping at template ID 0",
            "soldier_template": "FUN_0069e4d0/FUN_0069e780 read C52D88 + templateID*0x18",
            "profile_definition_index": "+0x04 indexes B6CE50 at stride 0x3C4 and is passed to FUN_0069d470",
            "weapon_definition_38_id": "+0x08 indexes a 0x38-stride consumer slice beginning at B272C8 in FUN_006a2c10; the domain's full row base and semantic name are unverified",
            "weapon_definition_40_id": "+0x0C indexes the 0x40 consumer slice at B23EC4; FUN_006a2c10 consumes ammo packet ID/count pairs at slice +0..+0x17; class DWORD is separately at slice +0x18; remaining fields opaque",
        },
    },
    "CMBS": {
        "program": "/cmbs_unpacked.exe",
        "program_name": "cmbs_unpacked.exe",
        "formation_base": 0x00C13870, "formation_stride": 0x178,
        "formation_count": 483,
        "pool_base": 0x00AF4090, "pool_stride": 0xD0,
        "pool_count": 125, "pool_candidate_offset": 0x10,
        "pool_candidate_stride": 0x18, "pool_candidate_count": 8,
        "squad_base": 0x00B7D840, "squad_stride": 0x28, "squad_child_offset": 0x1C,
        "team_base": 0x00B88890, "team_stride": 0x54, "team_template_offset": 0x1C,
        "team_template_count": 7,
        "template_base": 0x00C41D18, "template_stride": 0x18,
        "template_profile_offset": 4, "template_definition_38_offset": 8,
        "template_definition_40_offset": 12,
        "profile_base": 0x00B62870, "profile_stride": 0x3C4,
        "definition_38_consumer_slice_base": 0x00B66CB4, "definition_38_stride": 0x38,
        "definition_40_consumer_slice_base": 0x00B63B54, "definition_40_stride": 0x40,
        "smallarm_base": 0x00BF6180, "smallarm_stride": 0x2A4,
        "native_consumers": {
            "type_tag_2": "FUN_0072d260 reads C13894 + formation_id*0x178 and follows up to 17 children",
            "type_tag_3": "FUN_0072d260 case 3 reads AF40A0 + pool_id*0xD0, up to eight 0x18-byte candidates; child_type 0 terminates, child_type 3 recurses",
            "type_tag_5_lookup": "FUN_006dd170 reverse-looks up B7D844 + index*0x28; FUN_006dd190 consumes B7D85C + squadID*0x28",
            "type_tag_6_lookup": "FUN_0070b4e0 reverse-looks up B88894 + index*0x54; FUN_0070b880/FUN_006dd9d0 consume B888AC + teamID*0x54",
            "team_templates": "FUN_006dd9d0 follows up to seven 8-byte rows, calling FUN_006bd100 for each nonzero first DWORD",
            "soldier_template": "consumer formulas index rows from C41D18 at stride 0x18; +0x00 classification, +0x04 profile index, +0x08/+0x0C feed the 0x38/0x40 consumer paths; native table capacity is unknown",
            "profile_definition_index": "+0x04 indexes B62870 at stride 0x3C4; FUN_006a6070 at 006A60FF..006A6138 passes the row-start address to selector FUN_006a5460. FUN_006a7410 is Soldier deserialization, not the host FUN_0069d470 counterpart (Wave55 correction)",
            "weapon_definition_38_id": "+0x08 indexes a 0x38-stride consumer slice beginning at B66CB4 in FUN_006aa820; the domain's full row base and semantic name are unverified",
            "weapon_definition_40_id": "+0x0C indexes the 0x40 consumer slice at B63B54; FUN_006aa820 consumes ammo packet ID/count pairs at slice +0..+0x17; FUN_006bd100 reads class DWORD at slice +0x18 and the selector DWORD at slice +0x34 through FUN_005BCB40; fields beyond those consumer-observed offsets are opaque",
            "smallarm_lookup": "FUN_006bd100 reads DWORD at B63B6C + template[+0x0C]*0x40; for 1..26 checks byte at BF62DC + class*0x2A4 and emits (kind=1,class) when nonzero. FUN_0070b5e0 reads float at BF6180 + class*0x2A4; FUN_005c2480/FUN_006bd420 also consume the table.",
        },
    },
}


def native_layout(title: str) -> Dict[str, Any]:
    key = title.upper()
    if key not in NATIVE_LAYOUTS:
        raise ValueError(f"no independently verified infantry native layout for {title!r}")
    return NATIVE_LAYOUTS[key]


def u32(data: List[int], offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise ValueError(f"DWORD offset {offset:#x} outside captured slice ({len(data)} bytes)")
    return int.from_bytes(bytes(data[offset:offset + 4]), "little", signed=False)


def i32(data: List[int], offset: int) -> int:
    if offset < 0 or offset + 4 > len(data):
        raise ValueError(f"signed DWORD offset {offset:#x} outside captured slice ({len(data)} bytes)")
    return int.from_bytes(bytes(data[offset:offset + 4]), "little", signed=True)


def native_ammo_packet_requests(raw: List[int]) -> List[Dict[str, Any]]:
    """Decode the pairs of a count-first loader; a signed count below 1 stops it.

    This is the single count-first rule used by CMSF2 FUN_006A2C10 and by the
    CMBS source loader FUN_006AA820, so a terminating slot keeps its count and
    leaves its packet id unread. It is not the id-first inventory rule (CMBS
    FUN_006BD420, which stops on a zero packet id); that rule only exists in the
    CMBS-only consumer union of ``_definition_40_source_fields``.
    """
    if len(raw) != 0x40:
        raise ValueError(f"ammo-packet consumer slice must be exactly 0x40 bytes, got {len(raw):#x}")
    pairs = []
    for slot in range(3):
        offset = slot * 8
        count = i32(raw, offset + 4)
        if count < 1:
            break
        pairs.append({
            "request_slot": slot,
            "packet_id": u32(raw, offset),
            "base_count": count,
            "packet_id_offset_bytes": offset,
            "base_count_offset_bytes": offset + 4,
        })
    return pairs


def load_json(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as stream:
        return json.load(stream)


def read_memory(base_url: str, address: int, length: int, program: str, program_name: str) -> List[int]:
    query = urlencode({"program": program, "address": hex(address), "length": str(length)})
    with urlopen(f"{base_url.rstrip('/')}/read_memory?{query}", timeout=20) as response:
        result = json.loads(response.read().decode("utf-8"))
    data = result.get("data")
    if not isinstance(data, list) or len(data) != length:
        raise ValueError(f"Ghidra returned an incomplete slice at {address:#x}: expected {length} bytes")
    if result.get("program") != program_name:
        raise ValueError(f"Ghidra response targeted unexpected program: {result.get('program')!r}")
    return data


def _read_many(base_url: str, ids: List[int], base: int, stride: int, program: str,
               program_name: str) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = {
            pool.submit(read_memory, base_url, base + record_id * stride, stride, program, program_name): record_id
            for record_id in ids
        }
        for future in as_completed(futures):
            record_id = futures[future]
            try:
                result[str(record_id)] = future.result()
            except Exception as exc:
                result[str(record_id)] = {"error": str(exc)}
    return result


def _active_pool_candidates(data: List[int], layout: Dict[str, Any]) -> List[Dict[str, int]]:
    candidates = []
    for index in range(layout["pool_candidate_count"]):
        offset = layout["pool_candidate_offset"] + index * layout["pool_candidate_stride"]
        child_type = u32(data, offset)
        if child_type == 0:
            break
        candidates.append({"candidate_index": index, "child_type_tag": child_type,
                           "child_target_id": u32(data, offset + 4)})
    return candidates


# ==============================================================================
# Per-captured-record source-field inventory (G05/G06)
# ==============================================================================

MEMORY_SOURCE_FIELDS_SCHEMA = "cmx2-aio-memory-source-fields/v1"

SOURCE_FIELD_EVIDENCE_NOTE = (
    "`evidence` grades the statement written in each decoded field's `semantics` string "
    "(VERIFIED / INFERRED / HYPOTHESIS / UNKNOWN). `unknown_spans` list every byte no "
    "decoded field covers and never assign semantics to those bytes; `overlap_spans` "
    "report double-covered bytes instead of silently counting them twice."
)

SQUAD_TEAM_SLOT_COUNT = 3
SQUAD_KEY_OFFSET = 0x04
TEAM_KEY_OFFSET = 0x04
PROFILE_ROW_PREFIX_BYTES = 4
PROFILE_SELECTOR_STRIDE = 0x14
PROFILE_SELECTOR_LIMIT = 0x30
DEF38_SELECTOR_OFFSET = 0x00
DEF38_GATE_WORD_OFFSET = 0x04
DEF38_AMMO_PAIR_OFFSET = 0x18
DEF38_AMMO_PAIR_COUNT = 2
DEF38_SUPPORT_ID_OFFSET = 0x30
DEF40_AMMO_PAIR_COUNT = 3
DEF40_CLASS_OFFSET = 0x18
DEF40_PAYLOAD_FLAGS_OFFSET = 0x1C
DEF40_PAYLOAD_COPY_OFFSET = 0x20
DEF40_PAYLOAD_COPY_BYTES = 0x10
DEF40_PAYLOAD_BOOL_OFFSET = 0x26
DEF40_SOLDIER_SECONDARY_OFFSET = 0x30
DEF40_SELECTOR_OFFSET = 0x34
DEF40_RESOLVER_ARG3_OFFSET = 0x38
SMALLARM_SCALAR_OFFSET = 0x00
SMALLARM_NESTED_KEY_OFFSET = 0x14
SMALLARM_COUNTER_KEY_OFFSET = 0x154
SMALLARM_KIND1_GATE_OFFSET = 0x15C

# The captured smallarm bytes start at the consumers' view base, which sits
# SMALLARM_VIEW_OFFSET_FROM_INDEXED_RECORD bytes into the native indexed record
# (Wave36: source read 0x00BF6160 + id*0x2A4, captured view 0x00BF6180).
SMALLARM_VIEW_OFFSET_FROM_INDEXED_RECORD = 0x20

# The captured soldier-template bytes start four bytes after the native reader
# row (Wave55: source reader base 0x00C41D14, host 0x00C52D84, stride 0x18).
TEMPLATE_VIEW_OFFSET_FROM_READER_ROW = 0x04
TEMPLATE_READER_PAYLOAD_BYTES = 0x14


def u16(data: List[int], offset: int) -> int:
    if offset < 0 or offset + 2 > len(data):
        raise ValueError(f"WORD offset {offset:#x} outside captured slice ({len(data)} bytes)")
    return int.from_bytes(bytes(data[offset:offset + 2]), "little", signed=False)


def f32(data: List[int], offset: int) -> float:
    if offset < 0 or offset + 4 > len(data):
        raise ValueError(f"float offset {offset:#x} outside captured slice ({len(data)} bytes)")
    return struct.unpack("<f", bytes(data[offset:offset + 4]))[0]


def _source_fields_record(raw: List[int], *, record_kind: str, title: str,
                          layout: Dict[str, Any], identity_domain: str,
                          base_expression: str, stride_bytes: int,
                          consumer_keys: Tuple[str, ...], geometry_note: str,
                          completeness: str,
                          decoded_fields: List[Dict[str, Any]],
                          span_notes: List[Tuple[int, int, str]],
                          consumer_notes: Tuple[str, ...] = ()) -> Dict[str, Any]:
    """Wrap one captured record's decoded fields with exact slice accounting.

    Field entries and the byte accounting are built by parser_cmbs' canonical
    helpers (read-only reuse); this module adds no second accounting rule.
    """
    raw_bytes = bytes(raw)
    accounting = _build_field_accounting(raw_bytes, decoded_fields, span_notes)
    return {
        "schema": MEMORY_SOURCE_FIELDS_SCHEMA,
        "record_kind": record_kind,
        "source_title": title,
        "program": layout["program"],
        "identity_domain": identity_domain,
        "native_geometry": {
            "slice_base_expression": base_expression,
            "row_stride_bytes": stride_bytes,
            "captured_slice_bytes": len(raw_bytes),
            "slice_origin": (
                "exact memory slice supplied by the capture snapshot; every decoded "
                "offset/width below is relative to this slice start"),
            "file_offset": None,
            "file_offset_note": (
                "a live memory capture has no PE file offset; only the virtual-address "
                "expression and the captured bytes are known"),
            "geometry_note": geometry_note,
        },
        "provenance": {
            "capture_source": "Ghidra read_memory slice recorded in the memory snapshot",
            "native_consumer_evidence": {
                key: layout["native_consumers"][key] for key in consumer_keys
                if key in layout["native_consumers"]},
            "additional_consumer_evidence": list(consumer_notes),
            "completeness": completeness,
        },
        "evidence_grade_note": SOURCE_FIELD_EVIDENCE_NOTE,
        **accounting,
    }


def _squad_source_fields(raw: List[int], title: str, layout: Dict[str, Any]) -> Dict[str, Any]:
    """Inventory the child team DWORDs and (CMBS) the row lookup key."""
    raw_bytes = bytes(raw)
    child_offset = layout["squad_child_offset"]
    # The +0x04 reverse-lookup key is established for the CMBS squad consumer
    # (FUN_006dd170 reads 0x00B7D844). The CMSF2 layout places its child slots at
    # offset 0, so no separate key field is claimed there.
    decoded: List[Dict[str, Any]] = []
    if title == "CMBS":
        decoded.append(_field_entry(
            raw_bytes, SQUAD_KEY_OFFSET, 4, "u32", "row_key_dword",
            u32(raw, SQUAD_KEY_OFFSET), "INFERRED",
            "the CMBS squad reverse-lookup consumer scans this DWORD at row +0x04 to find a "
            "row by key; the value is this row's own lookup key and is never a child team "
            "index, while its business identity stays source-local"))
    terminator_offset = None
    for index in range(SQUAD_TEAM_SLOT_COUNT):
        offset = child_offset + index * 4
        team_id = u32(raw, offset)
        if team_id == 0:
            decoded.append(_field_entry(
                raw_bytes, offset, 4, "u32", f"team_slot[{index}].team_id", 0, "VERIFIED",
                "zero team id terminates the native squad child scan; this slot is read as "
                "the terminator and later slots are not read"))
            terminator_offset = offset
            break
        decoded.append(_field_entry(
            raw_bytes, offset, 4, "u32", f"team_slot[{index}].team_id", team_id, "VERIFIED",
            "type_tag_5 child team index consumed by the squad consumer; the target is the "
            "team table row at team_base + team_id * team_stride"))
    span_notes: List[Tuple[int, int, str]] = []
    if terminator_offset is not None:
        span_notes.append((terminator_offset + 4, len(raw_bytes),
                           "squad child slots at and after the zero terminator are not read "
                           "by the native scan; semantics UNKNOWN"))
    if title == "CMBS":
        span_notes.append((0, SQUAD_KEY_OFFSET,
                           "row-leading bytes before the +0x04 lookup key are not decoded by "
                           "this tool; no consumer semantics are established for them, so the "
                           "region stays UNKNOWN"))
        span_notes.append((SQUAD_KEY_OFFSET + 4, child_offset,
                           "bytes between the row lookup key and the child team slots are not "
                           "decoded by this tool; semantics UNKNOWN"))
    else:
        span_notes.append((0, child_offset,
                           "bytes before the child team slots are not decoded by this tool; "
                           "semantics UNKNOWN"))
    return _source_fields_record(
        raw, record_kind="squad", title=title, layout=layout,
        identity_domain=f"{title} type_tag_5 squad table index",
        base_expression=f"{hex(layout['squad_base'])} + squad_id * {hex(layout['squad_stride'])}",
        stride_bytes=layout["squad_stride"],
        consumer_keys=("type_tag_5", "type_tag_5_lookup"),
        geometry_note=(
            f"row stride {layout['squad_stride']:#x}; "
            + (f"row lookup key at +0x{SQUAD_KEY_OFFSET:02X}; " if title == "CMBS" else "")
            + f"child team DWORDs start at slot offset "
            f"{child_offset:#x} and cover 0x{SQUAD_TEAM_SLOT_COUNT * 4:x} bytes "
            f"({SQUAD_TEAM_SLOT_COUNT} slots); a zero DWORD terminates the scan"),
        completeness=(
            "only reachable squad rows captured for this export are inventoried; native table "
            "capacity, unreferenced squad rows and slots after a terminator remain "
            "out-of-capture/UNKNOWN"),
        decoded_fields=decoded, span_notes=span_notes)


def _team_source_fields(raw: List[int], title: str, layout: Dict[str, Any]) -> Dict[str, Any]:
    """Inventory the eight-byte template rows and (CMBS) the row lookup key."""
    raw_bytes = bytes(raw)
    template_offset = layout["team_template_offset"]
    row_count = layout["team_template_count"]
    # The +0x04 reverse-lookup key is established for the CMBS team consumer
    # (FUN_0070b4e0 reads 0x00B88894). The CMSF2 layout starts its template rows
    # at offset 0, so no separate key field is claimed there.
    decoded: List[Dict[str, Any]] = []
    if title == "CMBS":
        decoded.append(_field_entry(
            raw_bytes, TEAM_KEY_OFFSET, 4, "u32", "row_key_dword",
            u32(raw, TEAM_KEY_OFFSET), "INFERRED",
            "the CMBS team reverse-lookup consumer scans this DWORD at row +0x04 to find a "
            "row by key; the value is this row's own lookup key and is never a template index, "
            "while its business identity stays source-local"))
    terminator_offset = None
    for index in range(row_count):
        offset = template_offset + index * 8
        template_id = u32(raw, offset)
        if template_id == 0:
            decoded.append(_field_entry(
                raw_bytes, offset, 4, "u32", f"template_row[{index}].soldier_template_id", 0,
                "VERIFIED",
                "zero first DWORD terminates the native team template-row scan; later rows "
                "are not read"))
            terminator_offset = offset
            break
        decoded.append(_field_entry(
            raw_bytes, offset, 4, "u32", f"template_row[{index}].soldier_template_id",
            template_id, "VERIFIED",
            "soldier-template index consumed for this row: each nonzero first DWORD is passed "
            "to the template consumer"))
        decoded.append(_field_entry(
            raw_bytes, offset + 4, 4, "u32", f"template_row[{index}].payload_dword",
            u32(raw, offset + 4), "UNKNOWN",
            "second DWORD of the consumed 8-byte row; decoded exactly, but no consumer "
            "semantics are established for it"))
    span_notes: List[Tuple[int, int, str]] = []
    if terminator_offset is not None:
        span_notes.append((terminator_offset + 4, len(raw_bytes),
                           "rows at and after the zero terminator are not consumed; the "
                           "terminator row's second DWORD and every later byte stay UNKNOWN"))
    if title == "CMBS":
        span_notes.append((0, TEAM_KEY_OFFSET,
                           "row-leading bytes before the +0x04 lookup key are not decoded by "
                           "this tool; no consumer semantics are established for them, so the "
                           "region stays UNKNOWN"))
        span_notes.append((TEAM_KEY_OFFSET + 4, template_offset,
                           "bytes between the row lookup key and the template rows are not "
                           "decoded by this tool; semantics UNKNOWN"))
    else:
        span_notes.append((0, template_offset,
                           "bytes before the template rows are not decoded by this tool; "
                           "semantics UNKNOWN"))
    return _source_fields_record(
        raw, record_kind="team", title=title, layout=layout,
        identity_domain=f"{title} type_tag_6 team table index",
        base_expression=f"{hex(layout['team_base'])} + team_id * {hex(layout['team_stride'])}",
        stride_bytes=layout["team_stride"],
        consumer_keys=("type_tag_6", "type_tag_6_lookup", "team_templates"),
        geometry_note=(
            f"row stride {layout['team_stride']:#x}; "
            + (f"row lookup key at +0x{TEAM_KEY_OFFSET:02X}; " if title == "CMBS" else "")
            + f"{row_count} 8-byte template rows start at "
            f"{template_offset:#x}; only each row's first DWORD is passed to a consumer and a "
            f"zero first DWORD terminates the scan"),
        completeness=(
            "only reachable team rows captured for this export are inventoried; native table "
            "capacity, unreferenced team rows and rows after a terminator remain "
            "out-of-capture/UNKNOWN"),
        decoded_fields=decoded, span_notes=span_notes)


def _soldier_template_source_fields(raw: List[int], title: str,
                                    layout: Dict[str, Any]) -> Dict[str, Any]:
    """Inventory the soldier-template view the native reader row exposes.

    The captured bytes begin TEMPLATE_VIEW_OFFSET_FROM_READER_ROW bytes after the
    native reader row, so only the leading payload bytes are this row's and the
    trailing bytes are borrowed from the serialized neighbours.
    """
    raw_bytes = bytes(raw)
    profile_offset = layout["template_profile_offset"]
    definition_38_offset = layout["template_definition_38_offset"]
    definition_40_offset = layout["template_definition_40_offset"]
    consumed_end = max(profile_offset, definition_38_offset, definition_40_offset) + 4
    stride = layout["template_stride"]
    reader_offset = TEMPLATE_VIEW_OFFSET_FROM_READER_ROW
    reader_base = layout["template_base"] - reader_offset
    payload_bytes = consumed_end
    borrowed_width = len(raw_bytes) - payload_bytes
    decoded = [
        _field_entry(
            raw_bytes, 0x00, 4, "u32", "record_leading_dword", u32(raw, 0), "INFERRED",
            "leading DWORD of the captured 0x18-byte template consumer slice; the layout records "
            "it as classification and separate template-reader evidence reads a role/class index "
            "at this coordinate (that reader row starts four bytes before this captured slice); "
            "this tool does not use the value as an identity"),
        _field_entry(
            raw_bytes, profile_offset, 4, "u32", "profile_definition_index",
            u32(raw, profile_offset), "VERIFIED",
            "profile row index consumed by the profile selector path; it multiplies the "
            "0x3C4-byte profile row stride"),
        _field_entry(
            raw_bytes, definition_38_offset, 4, "u32", "weapon_definition_38_id",
            u32(raw, definition_38_offset), "VERIFIED",
            "index of the 0x38-byte weapon-definition consumer slice"),
        _field_entry(
            raw_bytes, definition_40_offset, 4, "u32", "weapon_definition_40_id",
            u32(raw, definition_40_offset), "VERIFIED",
            "index of the 0x40-byte weapon-definition consumer slice"),
    ]
    span_notes = [
        (payload_bytes, payload_bytes + 4,
         f"slice +0x{payload_bytes:X} is this reader row's own final DWORD (reader row "
         f"+0x{reader_offset + payload_bytes:02X}), recorded as the next indexed record's self "
         "index; it is outside this row's payload and no data-read consumer is established for "
         "it here"),
        (payload_bytes + 4, len(raw_bytes),
         f"borrowed suffix: slice +0x{payload_bytes + 4:02X}..+0x{len(raw_bytes) - 1:02X} is the "
         f"leading wire key of the next reader row (next row +0x00) and lies beyond this "
         f"0x{stride:X}-byte reader row; it is captured neighbour data and no field semantics are "
         "established for it here"),
    ]
    record = _source_fields_record(
        raw, record_kind="soldier_template_consumer_slice", title=title, layout=layout,
        identity_domain=f"{title} soldier-template consumer-slice index",
        base_expression=(f"{hex(layout['template_base'])} + template_id * "
                         f"{hex(layout['template_stride'])}"),
        stride_bytes=layout["template_stride"],
        consumer_keys=("soldier_template",),
        geometry_note=(
            f"reader-row stride {stride:#x}; the view starts 0x{reader_offset:X} bytes after the "
            f"native reader row (reader row = {hex(reader_base)} + template_id * {hex(stride)}), "
            f"so view +0x00..+0x{payload_bytes:02X} is the part of this row's payload that follows "
            f"its wire key (role/class leading DWORD at +0x00, +0x{profile_offset:x} profile, "
            f"+0x{definition_38_offset:x} definition 38, "
            f"+0x{definition_40_offset:x} definition 40); the trailing 0x{borrowed_width:X} bytes "
            "are borrowed neighbour bytes, not fields of this row"),
        completeness=(
            "source-indexed consumer view, not a complete native row: it is neither the "
            f"0x{TEMPLATE_READER_PAYLOAD_BYTES:X}-byte reader payload (whose leading wire key is "
            "outside the view) nor a physical record; bytes outside the four decoded DWORDs stay "
            "UNKNOWN, and the row's native allocation origin and table capacity are not proven"),
        consumer_notes=(
            "captured-slice-to-reader-row relation and the excluded final DWORD are established "
            "by aio/tools/convert_cmbs_soldier_template.py (reader row starts four bytes before "
            "the captured slice; only a 0x14-byte consumer payload is constructed)",
            "the reader-row bases (source 0x00C41D14, host 0x00C52D84), the 0x18 stride and the "
            "0x14-byte reader payload are established by "
            "aio/analysis/porting_wave55_native_notes.md and "
            "aio/analysis/porting_wave59_template_relocation.md; the view's trailing DWORDs are "
            "neighbour bytes and the physical allocation origin stays UNKNOWN",),
        decoded_fields=decoded, span_notes=span_notes)
    record["native_geometry"]["view_geometry"] = {
        "view_base_expression": (
            f"{hex(layout['template_base'])} + template_id * {hex(stride)}"),
        "reader_window_base_expression": (
            f"{hex(reader_base)} + template_id * {hex(stride)}"),
        "slice_offset_from_reader_window": reader_offset,
        "reader_window_stride_bytes": stride,
        "reader_payload_bytes": TEMPLATE_READER_PAYLOAD_BYTES,
        "this_row_payload_bytes_before_view": reader_offset,
        "view_bytes_of_this_row_payload": payload_bytes,
        "view_range_of_this_row_payload": [0, payload_bytes],
        "decoded_field_coordinates": [
            {"name": "record_leading_dword",
             "view_offset": 0x00,
             "reader_window_offset": reader_offset,
             "disposition": "this row's payload; the reader consumes it as the role/class "
                            "coordinate"},
            {"name": "profile_definition_index",
             "view_offset": profile_offset,
             "reader_window_offset": reader_offset + profile_offset,
             "disposition": "this row's payload"},
            {"name": "weapon_definition_38_id",
             "view_offset": definition_38_offset,
             "reader_window_offset": reader_offset + definition_38_offset,
             "disposition": "this row's payload"},
            {"name": "weapon_definition_40_id",
             "view_offset": definition_40_offset,
             "reader_window_offset": reader_offset + definition_40_offset,
             "disposition": "this row's payload"},
        ],
        "borrowed_suffix": [
            {"name": "next_self_index",
             "view_offset": payload_bytes,
             "width_bytes": 4,
             "origin": ("this reader row's own final DWORD (reader row "
                        f"+0x{reader_offset + payload_bytes:02X}), recorded as the next indexed "
                        "record's self index; outside this row's payload"),
             "decoded_as_field": False,
             "evidence_grade": "UNKNOWN"},
            {"name": "next_wirekey",
             "view_offset": payload_bytes + 4,
             "width_bytes": 4,
             "origin": ("leading wire key of the next reader row (next row +0x00), one stride past "
                        "this reader row; not this row's payload"),
             "decoded_as_field": False,
             "evidence_grade": "UNKNOWN"},
        ],
        "record_extent_status": (
            "capture window, not a physical record: the reader row base is address arithmetic on "
            "the table base, the four decoded DWORDs are the only established fields, and the "
            "allocator origin, native capacity and the remaining bytes stay UNKNOWN"),
        "physical_allocation_origin": "UNKNOWN",
    }
    return record


def _profile_definition_source_fields(raw: List[int], title: str,
                                      layout: Dict[str, Any]) -> Dict[str, Any]:
    """Inventory the selector entries the profile selector resolvers read."""
    raw_bytes = bytes(raw)
    decoded = [_field_entry(
        raw_bytes, 0x00, PROFILE_ROW_PREFIX_BYTES, "u32", "row_prefix_dword", u32(raw, 0),
        "UNKNOWN",
        "decoded exactly; the reviewed profile selector resolvers do not read this prefix DWORD, "
        "and no other consumer semantics are established for it here")]
    terminator_index: Optional[int] = None
    for index in range(PROFILE_SELECTOR_LIMIT):
        offset = PROFILE_ROW_PREFIX_BYTES + index * PROFILE_SELECTOR_STRIDE
        result = u32(raw, offset)
        if terminator_index is None and result == 0:
            terminator_index = index
        if terminator_index is None or index < terminator_index:
            result_grade = "VERIFIED"
            result_note = (
                "selector result DWORD chosen by this entry (appearance/branch result id); a "
                "source-domain value, not a cross-title identity")
            predicate_grade = "VERIFIED"
            predicate_suffix = ""
        elif index == terminator_index:
            result_grade = "VERIFIED"
            result_note = (
                "zero result DWORD terminates the native selector loop; this entry is read and "
                "stops the scan")
            predicate_grade = "INFERRED"
            predicate_suffix = (
                " -- this terminating entry's predicate DWORDs are not read by the selector "
                "loop; they are decoded only because the 0x3C4-byte row geometry places them "
                "at this offset")
        else:
            result_grade = "INFERRED"
            result_note = (
                "post-terminator entry decoded from the proven 0x3C4-byte row geometry; the "
                "native selector loop has already stopped, so no native consumption of this "
                "entry is claimed")
            predicate_grade = "INFERRED"
            predicate_suffix = (
                " -- post-terminator entry; inactive in the native selector loop and not counted "
                "as consumed")
        decoded.extend([
            _field_entry(
                raw_bytes, offset, 4, "u32", f"selector[{index}].result", result,
                result_grade, result_note),
            _field_entry(
                raw_bytes, offset + 4, 4, "u32", f"selector[{index}].predicate_first",
                u32(raw, offset + 4), predicate_grade,
                "first selector predicate DWORD; exact-match score weight 8" + predicate_suffix),
            _field_entry(
                raw_bytes, offset + 8, 4, "u32", f"selector[{index}].predicate_second",
                u32(raw, offset + 8), predicate_grade,
                "second selector predicate DWORD; exact-match score weight 4" + predicate_suffix),
            _field_entry(
                raw_bytes, offset + 12, 4, "u32", f"selector[{index}].predicate_fourth",
                u32(raw, offset + 12), predicate_grade,
                "fourth selector predicate DWORD; exact-match score weight 1" + predicate_suffix),
            _field_entry(
                raw_bytes, offset + 16, 4, "u32", f"selector[{index}].predicate_third",
                u32(raw, offset + 16), predicate_grade,
                "third selector predicate DWORD; exact-match score weight 2" + predicate_suffix),
        ])
    record = _source_fields_record(
        raw, record_kind="profile_definition_row", title=title, layout=layout,
        identity_domain=f"{title} profile_definition_index",
        base_expression=(f"{hex(layout['profile_base'])} + profile_definition_index * "
                         f"{hex(layout['profile_stride'])}"),
        stride_bytes=layout["profile_stride"],
        consumer_keys=("profile_definition_index",),
        geometry_note=(
            f"row stride {layout['profile_stride']:#x}; {PROFILE_ROW_PREFIX_BYTES:#x}-byte prefix "
            f"then exactly {PROFILE_SELECTOR_LIMIT:#x} selector entries of 4 predicate DWORDs plus "
            f"a result DWORD at stride {PROFILE_SELECTOR_STRIDE:#x}, which tiles the 0x3C4-byte "
            f"row exactly"),
        completeness=(
            "the full 0x3C4-byte row is decoded because the prefix plus 48 * 0x14 entry geometry "
            "accounts for every byte; entries at and after the zero-result terminator stay "
            "INFERRED/inactive rather than claimed as natively consumed, and the native table "
            "capacity and unreferenced rows remain UNKNOWN"),
        consumer_notes=(
            "profile row prefix, 0x14-byte selector entry stride, 0x30-entry limit, four "
            "predicate DWORDs and zero-result termination are established by "
            "aio/tools/convert_cmbs_personnel_profile.py for both titles' selector resolvers",
            "the CMBS selector resolver FUN_006A5460 recurses over profile rows 0..4 through "
            "0x006A554C; a row whose direct selector loop finds no match returns that row's "
            "entry 0 result DWORD, so a row-level entry 0 is a real result and not an absent "
            "reference (aio/tools/convert_cmbs_personnel_profile.py, "
            "_resolver_evidence.recursive_fallback)"),
        decoded_fields=decoded, span_notes=[])
    record["selector_termination"] = {
        "first_zero_result_index": terminator_index,
        "entries_after_terminator": (
            PROFILE_SELECTOR_LIMIT - terminator_index - 1
            if terminator_index is not None else 0),
        "post_terminator_evidence": (
            "INFERRED inactive: entries at and after the zero-result terminator are decoded only "
            "because the 4-byte prefix plus 48 * 0x14 entries tiles the 0x3C4-byte row; the "
            "native selector loop stops and does not consume them"),
        "no_match_result": (
            "the reviewed source resolver returns the original row's selector entry 0 result "
            "DWORD when no selector matches; a row-level entry 0 is a real result, never "
            "'no reference'"),
        "row_capacity_status": "UNKNOWN",
    }
    return record


def _definition_38_source_fields(raw: List[int], title: str,
                                 layout: Dict[str, Any]) -> Dict[str, Any]:
    """Inventory the equipment-consumer fields of one 0x38-byte definition slice."""
    raw_bytes = bytes(raw)
    completeness = (
        "consumer-address slice, not a proven complete row base: the domain's real row origin, "
        "capacity and any fields outside this 0x38-byte consumer window stay UNKNOWN; only the "
        "listed consumer-observed offsets are established")
    if title != "CMBS":
        return _source_fields_record(
            raw, record_kind="weapon_definition_38_consumer_slice", title=title, layout=layout,
            identity_domain=(f"{title} weapon_definition_38_id (consumer-slice index; the "
                             "semantic domain name is unverified)"),
            base_expression=(f"{hex(layout['definition_38_consumer_slice_base'])} + "
                             f"weapon_definition_38_id * {hex(layout['definition_38_stride'])}"),
            stride_bytes=layout["definition_38_stride"],
            consumer_keys=("weapon_definition_38_id",),
            geometry_note=(
                f"0x{layout['definition_38_stride']:x}-byte consumer-address slice; no per-offset "
                "field decode is established for this title"),
            completeness=completeness,
            decoded_fields=[],
            span_notes=[(0, len(raw_bytes),
                         "no per-offset field decode is established for this title's 0x38-byte "
                         "consumer slice; every byte stays UNKNOWN")])
    decoded = [
        _field_entry(
            raw_bytes, DEF38_SELECTOR_OFFSET, 4, "u32", "heavy_weapon_selector",
            u32(raw, DEF38_SELECTOR_OFFSET), "VERIFIED",
            "selector DWORD consumed by the title's equipment consumer through "
            "FUN_005BCB40(selector, 0, 0); values <= 0x38 are direct, 0x39..0x3E pass through "
            "the observed remap table and larger values need further alias resolution"),
        _field_entry(
            raw_bytes, DEF38_GATE_WORD_OFFSET, 2, "u16", "selector_gate_word",
            u16(raw, DEF38_GATE_WORD_OFFSET), "VERIFIED",
            "unsigned 16-bit gate consumed by the inventory consumer; when zero it gates out "
            "this slice's own +0x00 heavy-weapon candidate"),
    ]
    stop_offset = None
    for slot in range(DEF38_AMMO_PAIR_COUNT):
        offset = DEF38_AMMO_PAIR_OFFSET + slot * 8
        packet_id = u32(raw, offset)
        if packet_id == 0:
            decoded.append(_field_entry(
                raw_bytes, offset, 4, "u32", f"ammo_request[{slot}].packet_id", 0, "VERIFIED",
                "zero packet id terminates the inventory consumer's pair loop; the paired count "
                "is not read"))
            stop_offset = offset
            break
        decoded.append(_field_entry(
            raw_bytes, offset, 4, "u32", f"ammo_request[{slot}].packet_id", packet_id,
            "VERIFIED",
            "source ammo packet id requested by the inventory consumer; title-local packet "
            "identity domain"))
        decoded.append(_field_entry(
            raw_bytes, offset + 4, 4, "i32", f"ammo_request[{slot}].count",
            i32(raw, offset + 4), "VERIFIED",
            "signed count paired with the requested packet id"))
    decoded.append(_field_entry(
        raw_bytes, DEF38_SUPPORT_ID_OFFSET, 4, "u32", "support_record_id",
        u32(raw, DEF38_SUPPORT_ID_OFFSET), "VERIFIED",
        "nonzero value makes the equipment consumer emit a kind=2 support pair and indexes the "
        "title-local Support table"))
    span_notes: List[Tuple[int, int, str]] = []
    if stop_offset is not None:
        span_notes.append((stop_offset, stop_offset + 8,
                           "this pair slot terminated the inventory consumer's loop on a zero "
                           "packet id; its count is not read"))
        span_notes.append((stop_offset + 8, DEF38_AMMO_PAIR_OFFSET + DEF38_AMMO_PAIR_COUNT * 8,
                           "pair slots after the packet-id-zero sentinel are not consumed by the "
                           "inventory consumer; semantics UNKNOWN"))
    span_notes.extend([
        (DEF38_GATE_WORD_OFFSET + 2, DEF38_AMMO_PAIR_OFFSET,
         "bytes between the +0x04 gate word and the ammo-pair slots are not decoded; "
         "semantics UNKNOWN"),
        (DEF38_AMMO_PAIR_OFFSET + DEF38_AMMO_PAIR_COUNT * 8, DEF38_SUPPORT_ID_OFFSET,
         "bytes between the ammo-pair slots and the +0x30 support id are not decoded; "
         "semantics UNKNOWN"),
        (DEF38_SUPPORT_ID_OFFSET + 4, len(raw_bytes),
         "trailing bytes after the +0x30 support id are not decoded; semantics UNKNOWN"),
    ])
    return _source_fields_record(
        raw, record_kind="weapon_definition_38_consumer_slice", title=title, layout=layout,
        identity_domain=(f"{title} weapon_definition_38_id (consumer-slice index; the semantic "
                         "domain name is unverified)"),
        base_expression=(f"{hex(layout['definition_38_consumer_slice_base'])} + "
                         f"weapon_definition_38_id * {hex(layout['definition_38_stride'])}"),
        stride_bytes=layout["definition_38_stride"],
        consumer_keys=("weapon_definition_38_id",),
        geometry_note=(
            f"0x{layout['definition_38_stride']:x}-byte consumer-address slice; selector at "
            f"+0x{DEF38_SELECTOR_OFFSET:02X}, gate word at +0x{DEF38_GATE_WORD_OFFSET:02X}, at most "
            f"{DEF38_AMMO_PAIR_COUNT} (packet id, count) pairs from +0x{DEF38_AMMO_PAIR_OFFSET:02X}, "
            f"support id at +0x{DEF38_SUPPORT_ID_OFFSET:02X}"),
        completeness=completeness,
        consumer_notes=(
            "the +0x00 selector, +0x04 gate word, +0x18/+0x20 ammo pairs and +0x30 support id "
            "are established by aio/tools/convert_cmbs_infantry_equipment.py from the CMBS "
            "FUN_006BD100 / FUN_005BCB40 and FUN_006BD420 equipment consumers; the export path's "
            "own slice use remains the index at the layout consumer-slice base",),
        decoded_fields=decoded, span_notes=span_notes)


def _definition_40_source_fields(raw: List[int], title: str,
                                 layout: Dict[str, Any]) -> Dict[str, Any]:
    """Inventory the ammo-request and class fields of one 0x40-byte definition slice."""
    raw_bytes = bytes(raw)
    decoded: List[Dict[str, Any]] = []
    stop_offset = None
    consumer_views: Dict[str, Any] = {}
    if title == "CMBS":
        # Both native consumers read the same three (packet id, count) pairs with
        # different guard words. The canonical field set is their read union, so
        # every byte a consumer addresses is decoded once and no accounting is
        # duplicated:
        #   count-first loader FUN_006AA820  -> guard = signed count; stops when
        #     that count < 1, so the terminating slot's packet id is not read;
        #   id-first inventory FUN_006BD420  -> guard = packet id; stops when
        #     that id == 0, so the terminating slot's count is not read by it.
        # Either way the guard word itself is decoded (it was read), but a guard
        # read is not an active request.
        count_first_active = True
        id_first_active = True
        count_first_stop: Optional[int] = None
        id_first_stop: Optional[int] = None
        count_first_slots: List[int] = []
        id_first_slots: List[int] = []
        count_first_count_slots: List[int] = []
        count_first_packet_id_slots: List[int] = []
        id_first_packet_id_slots: List[int] = []
        id_first_count_slots: List[int] = []
        union_unread_start: Optional[int] = None
        for slot in range(DEF40_AMMO_PAIR_COUNT):
            if not count_first_active and not id_first_active:
                if union_unread_start is None:
                    union_unread_start = slot
                break
            offset = slot * 8
            packet_id = u32(raw, offset)
            count = i32(raw, offset + 4)
            # count-first loader FUN_006AA820: the signed count is its guard
            # word, so the packet id is read only for an admitted request.
            a_reads_count = count_first_active
            a_reads_packet_id = count_first_active and count >= 1
            # id-first inventory FUN_006BD420: the packet id is its guard word,
            # so the paired count is read only for a nonzero id. A zero id
            # terminates the loop and its count is not read by this consumer.
            b_reads_packet_id = id_first_active
            b_reads_count = id_first_active and packet_id != 0
            packet_id_readers = []
            if a_reads_packet_id:
                packet_id_readers.append("count-first loader FUN_006AA820")
            if b_reads_packet_id:
                packet_id_readers.append("id-first inventory FUN_006BD420")
            count_readers = []
            if a_reads_count:
                count_readers.append("count-first loader FUN_006AA820")
            if b_reads_count:
                count_readers.append("id-first inventory FUN_006BD420")
            if packet_id_readers:
                decoded.append(_field_entry(
                    raw_bytes, offset, 4, "u32", f"ammo_request[{slot}].packet_id", packet_id,
                    "VERIFIED",
                    "source ammo packet id read by "
                    + " and ".join(packet_id_readers)
                    + "; title-local packet identity domain. This DWORD is the id-first "
                      "inventory's guard word (it stops here on zero); the loader's guard word is "
                      "the paired count, so a verified read is not by itself an active request"))
            if count_readers:
                decoded.append(_field_entry(
                    raw_bytes, offset + 4, 4, "i32", f"ammo_request[{slot}].count", count,
                    "VERIFIED",
                    "signed count read by "
                    + " and ".join(count_readers)
                    + "; the count-first loader stops when this value is below 1 and the "
                      "id-first inventory reads it only when the paired packet id is nonzero"))
            if count_first_active:
                count_first_slots.append(slot)
            if id_first_active:
                id_first_slots.append(slot)
            if a_reads_count:
                count_first_count_slots.append(slot)
            if a_reads_packet_id:
                count_first_packet_id_slots.append(slot)
            if b_reads_packet_id:
                id_first_packet_id_slots.append(slot)
            if b_reads_count:
                id_first_count_slots.append(slot)
            if count_first_active and count < 1:
                count_first_active = False
                count_first_stop = slot
            if id_first_active and packet_id == 0:
                id_first_active = False
                id_first_stop = slot
        consumer_views = {
            "count_first_loader": {
                "consumer": "FUN_006AA820",
                "rule": (
                    "reads the signed count as its guard word and stops when it is below 1; the "
                    "packet id is read only for an admitted request"),
                "stop_slot": count_first_stop,
                "slots_entered": count_first_slots,
                "count_read_slots": count_first_count_slots,
                "packet_id_read_slots": count_first_packet_id_slots,
                "terminating_word": "count" if count_first_stop is not None else None,
            },
            "id_first_inventory": {
                "consumer": "FUN_006BD420",
                "rule": (
                    "reads the packet id as its guard word and stops when it is zero; the paired "
                    "count is read only when that id is nonzero"),
                "stop_slot": id_first_stop,
                "slots_entered": id_first_slots,
                "packet_id_read_slots": id_first_packet_id_slots,
                "count_read_slots": id_first_count_slots,
                "terminating_word": "packet_id" if id_first_stop is not None else None,
            },
            "union_unread_pair_start_slot": union_unread_start,
            "union_policy": (
                "canonical decoded_fields are the union of both consumers' addressed DWORDs, so "
                "each word a consumer reads is decoded once and _build_field_accounting stays "
                "the single byte accounting; a word no consumer reads (including the companion "
                "word of a guard stop whose peer already stopped) is left to that accounting as "
                "an UNKNOWN span. A guard read (a terminating count or packet id) is decoded "
                "because a consumer read it, but it is not an active request"),
        }
    else:
        for slot in range(DEF40_AMMO_PAIR_COUNT):
            offset = slot * 8
            count = i32(raw, offset + 4)
            if count < 1:
                decoded.append(_field_entry(
                    raw_bytes, offset + 4, 4, "i32", f"ammo_request[{slot}].count", count,
                    "VERIFIED",
                    "signed count below 1 terminates the native three-pair request loop; this "
                    "slot is not an active request and its packet id is left undecoded"))
                stop_offset = offset
                break
            decoded.append(_field_entry(
                raw_bytes, offset, 4, "u32", f"ammo_request[{slot}].packet_id", u32(raw, offset),
                "VERIFIED",
                "source ammo packet id requested by the native ammo packet loader; title-local "
                "packet identity domain"))
            decoded.append(_field_entry(
                raw_bytes, offset + 4, 4, "i32", f"ammo_request[{slot}].count", count, "VERIFIED",
                "signed base count paired with the requested packet id; the loop stops when a "
                "count is below 1"))
    decoded.append(_field_entry(
        raw_bytes, DEF40_CLASS_OFFSET, 4, "u32", "smallarm_class_index",
        u32(raw, DEF40_CLASS_OFFSET), "VERIFIED",
        "smallarm class index consumed by the equipment path; the existing capture already "
        "derives reachable smallarm rows from this DWORD" if title == "CMBS" else
        "class index consumed by the equipment consumer path; no smallarm rows are derived "
        "from this DWORD in this capture"))
    if title == "CMBS":
        decoded.append(_field_entry(
            raw_bytes, DEF40_PAYLOAD_FLAGS_OFFSET, 4, "u32", "soldier_payload_flags_dword",
            u32(raw, DEF40_PAYLOAD_FLAGS_OFFSET), "VERIFIED",
            "DWORD copied to Soldier +0x570 by the source FUN_006A6330; the paired FUN_006BD830 "
            "additionally tests this DWORD's four bytes individually, so that byte view is "
            "reported as a consumer subview and is not counted as decoded bytes again"))
        decoded.append(_field_entry(
            raw_bytes, DEF40_PAYLOAD_COPY_OFFSET, DEF40_PAYLOAD_COPY_BYTES, "bytes",
            "soldier_payload_copy",
            raw_bytes[DEF40_PAYLOAD_COPY_OFFSET:
                      DEF40_PAYLOAD_COPY_OFFSET + DEF40_PAYLOAD_COPY_BYTES].hex(),
            "VERIFIED",
            "0x10 source bytes copied verbatim to Soldier +0x574..+0x583 by both paired "
            "callers; the copy is established, while the copied bytes' own semantics are UNKNOWN"))
        decoded.append(_field_entry(
            raw_bytes, DEF40_SOLDIER_SECONDARY_OFFSET, 4, "u32", "soldier_secondary_dword",
            u32(raw, DEF40_SOLDIER_SECONDARY_OFFSET), "VERIFIED",
            "DWORD copied to Soldier +0x584; the +0x26 boolean normalization overwrites that "
            "same target afterwards"))
        decoded.append(_field_entry(
            raw_bytes, DEF40_SELECTOR_OFFSET, 4, "u32", "heavy_weapon_selector",
            u32(raw, DEF40_SELECTOR_OFFSET), "VERIFIED",
            "DWORD with two established consumers: FUN_005BCB40(selector, 0, 0) in the "
            "FUN_006BD100 inventory path, and param2 of the second resolver call "
            "(source FUN_006AB080); values <= 0x38 are direct and 0x39..0x3E pass through the "
            "observed remap table"))
        decoded.append(_field_entry(
            raw_bytes, DEF40_RESOLVER_ARG3_OFFSET, 4, "u32", "second_resolver_arg3",
            u32(raw, DEF40_RESOLVER_ARG3_OFFSET), "VERIFIED",
            "param3 of the second resolver call; it is consumed only on a path the resolver "
            "reaches, and no nonzero companion mapping is established"))
    span_notes: List[Tuple[int, int, str]] = []
    if title == "CMBS":
        # union_unread_pair_start marks the first pair slot that no consumer
        # enters; only those wholly unread slots are described here. Entered
        # slots are not necessarily fully decoded: when the loader already
        # stopped on an earlier slot and the inventory later stops on a zero
        # packet id, that slot's count is read by neither consumer. Such a word
        # stays uncovered in decoded_fields and _build_field_accounting reports
        # it as an UNKNOWN span exactly like any other unread byte.
        union_unread_start = consumer_views.get("union_unread_pair_start_slot")
        if union_unread_start is not None:
            span_notes.append((
                union_unread_start * 8, DEF40_AMMO_PAIR_COUNT * 8,
                "pair slots at and after this index are not entered by either consumer, so "
                "neither guard word is read; semantics UNKNOWN"))
        span_notes.append((
            DEF40_RESOLVER_ARG3_OFFSET + 4, len(raw_bytes),
            "bytes after the +0x38 resolver argument are not decoded; the +0x3C DWORD is "
            "deliberately excluded because it lies outside every field established here, so "
            "it stays UNKNOWN"))
    else:
        if stop_offset is not None:
            span_notes.append((stop_offset, stop_offset + 4,
                               "this request slot terminated the native pair loop on a signed "
                               "count below 1; its packet id is not an active request and is "
                               "undecoded"))
            span_notes.append((stop_offset + 8, DEF40_AMMO_PAIR_COUNT * 8,
                               "request slots after the loop-terminating slot are not consumed "
                               "by the native request loop; semantics UNKNOWN"))
        span_notes.extend([
            (DEF40_AMMO_PAIR_COUNT * 8, DEF40_CLASS_OFFSET,
             "bytes between the ammo-request pairs and the +0x18 class DWORD are not decoded; "
             "semantics UNKNOWN"),
            (DEF40_CLASS_OFFSET + 4, len(raw_bytes),
             "bytes after the +0x18 class DWORD have no established field decode for this "
             "title; semantics UNKNOWN"),
        ])
    if title == "CMBS":
        geometry_note = (
            f"0x{layout['definition_40_stride']:x}-byte consumer-address slice; three "
            f"(u32 packet id, i32 count) pairs at +0x00/+0x04, +0x08/+0x0C, +0x10/+0x14 read by "
            f"two CMBS consumers with different guard words (count-first FUN_006AA820: stops when "
            f"the signed count is below 1; id-first FUN_006BD420: stops when the packet id is "
            f"zero); the canonical decoded fields are the union of both read sets, and the "
            f"remaining established fields are the class DWORD at "
            f"+0x{DEF40_CLASS_OFFSET:02X}, the Soldier payload DWORD at "
            f"+0x{DEF40_PAYLOAD_FLAGS_OFFSET:02X}, the "
            f"0x{DEF40_PAYLOAD_COPY_BYTES:X}-byte copy range at "
            f"+0x{DEF40_PAYLOAD_COPY_OFFSET:02X}, the "
            f"+0x{DEF40_SOLDIER_SECONDARY_OFFSET:02X} DWORD, and the "
            f"+0x{DEF40_SELECTOR_OFFSET:02X}/+0x{DEF40_RESOLVER_ARG3_OFFSET:02X} resolver "
            f"arguments")
        consumer_notes: Tuple[str, ...] = (
            "the three (packet id, count) pairs are established by this tool's consumer notes "
            "and by aio/tools/convert_cmbs_infantry_equipment.py for both the count-first loader "
            "FUN_006AA820 and the id-first inventory FUN_006BD420; the +0x34 selector is "
            "established for CMBS by that converter's FUN_006BD100 inventory path",
            "CMBS +0x1C/+0x20..+0x2F/+0x30/+0x34/+0x38 consumer uses are established by "
            "aio/analysis/porting_wave56_d40_at4c.md (FUN_006AA820: +0x20..+0x2F copied to "
            "Soldier +0x574, +0x30 copied to +0x584, byte +0x26 normalized to a bool that "
            "overwrites +0x584, +0x34/+0x38 passed to the second resolver) and by "
            "aio/analysis/porting_wave55_native_cmbs.json's d40_reference_functions",
            "the id-first packet-id-zero inventory stop belongs to CMBS FUN_006BD420 only; it is "
            "not applied to CMSF2, whose captured loader keeps the signed-count rule",
        )
    else:
        geometry_note = (
            f"0x{layout['definition_40_stride']:x}-byte consumer-address slice; three "
            f"(u32 packet id, i32 count) pairs at +0x00/+0x04, +0x08/+0x0C, +0x10/+0x14 read by "
            f"this title's count-first loader (stops when the signed count is below 1, so the "
            f"terminating slot's packet id is not read), and the class DWORD at "
            f"+0x{DEF40_CLASS_OFFSET:02X}; the CMBS id-first inventory rule and the CMBS "
            f"+0x1C/+0x20/+0x30/+0x34/+0x38 consumer uses are not claimed for this title")
        consumer_notes = (
            "the three (packet id, count) pairs and the class DWORD at +0x18 are established by "
            "this title's own count-first ammo loader and equipment consumer path; the CMBS "
            "id-first inventory stop and the CMBS +0x1C..+0x38 consumer uses are separate "
            "source-title evidence and are not asserted here",)
    record = _source_fields_record(
        raw, record_kind="weapon_definition_40_consumer_slice", title=title, layout=layout,
        identity_domain=f"{title} weapon_definition_40_id (consumer-slice index)",
        base_expression=(f"{hex(layout['definition_40_consumer_slice_base'])} + "
                         f"weapon_definition_40_id * {hex(layout['definition_40_stride'])}"),
        stride_bytes=layout["definition_40_stride"],
        consumer_keys=("weapon_definition_40_id",),
        geometry_note=geometry_note,
        completeness=(
            "consumer-address slice, not a proven complete row base: the domain's real row "
            "origin, capacity and any fields outside this 0x40-byte consumer window stay UNKNOWN; "
            "only the listed consumer-observed offsets are established"),
        consumer_notes=consumer_notes,
        decoded_fields=decoded, span_notes=span_notes)
    if title == "CMBS":
        record["ammo_pair_consumer_views"] = consumer_views
        # Consumer-only views over bytes already covered by decoded fields: kept
        # outside decoded_fields so the byte accounting never counts them twice.
        record["consumer_subviews"] = [
            {
                "name": "soldier_payload_predicate_bytes",
                "row_offset": DEF40_PAYLOAD_FLAGS_OFFSET,
                "width": 4,
                "kind": "byte_predicate_view",
                "bytes": [
                    {"offset": DEF40_PAYLOAD_FLAGS_OFFSET + index,
                     "width": 1,
                     "value": raw[DEF40_PAYLOAD_FLAGS_OFFSET + index],
                     "raw_hex": raw_bytes[DEF40_PAYLOAD_FLAGS_OFFSET + index:
                                         DEF40_PAYLOAD_FLAGS_OFFSET + index + 1].hex()}
                    for index in range(4)],
                "consumer": (
                    "the paired byte test (source FUN_006BD830) treats any of the first three "
                    "nonzero bytes as a 4 contribution and otherwise byte +0x1F nonzero as 3"),
                "accounting": (
                    "inside the decoded +0x1C DWORD; listed only as a consumer view and never "
                    "counted as decoded bytes again"),
            },
            {
                "name": "soldier_payload_bool",
                "row_offset": DEF40_PAYLOAD_BOOL_OFFSET,
                "width": 1,
                "kind": "bool_normalization",
                "raw_value": raw[DEF40_PAYLOAD_BOOL_OFFSET],
                "normalized_bool": raw[DEF40_PAYLOAD_BOOL_OFFSET] != 0,
                "consumer": (
                    "normalized to a boolean and written over Soldier +0x584 after the +0x30 "
                    "DWORD copy"),
                "accounting": (
                    "inside the decoded 0x10-byte copy range at +0x20; listed only as a "
                    "consumer view and never counted as decoded bytes again"),
            },
        ]
    return record


def _smallarm_source_fields(raw: List[int], title: str, layout: Dict[str, Any]) -> Dict[str, Any]:
    """Inventory the consumer-observed fields of one captured smallarm view.

    The captured bytes begin at the consumers' view base, which is
    SMALLARM_VIEW_OFFSET_FROM_INDEXED_RECORD bytes into the indexed record; the
    view is not a complete physical record and its final bytes belong to the next
    indexed record.
    """
    raw_bytes = bytes(raw)
    scalar = f32(raw, SMALLARM_SCALAR_OFFSET)
    stride = layout["smallarm_stride"]
    view_offset = SMALLARM_VIEW_OFFSET_FROM_INDEXED_RECORD
    this_row_bytes = stride - view_offset
    borrowed_width = len(raw_bytes) - this_row_bytes
    decoded = [
        _field_entry(
            raw_bytes, SMALLARM_SCALAR_OFFSET, 4, "f32", "native_consumed_float",
            _finite_float(scalar), "VERIFIED",
            "f32 read by the kind=1 aggregate consumer (CVTTSS2SI, then only integers above "
            "100.0 kept); the numeric value is preserved exactly, but its business "
            "meaning/units are UNKNOWN; non-finite values are emitted as null while raw_hex "
            "keeps the exact bit pattern"),
        _field_entry(
            raw_bytes, SMALLARM_NESTED_KEY_OFFSET, 4, "u32", "nested_lookup_key",
            u32(raw, SMALLARM_NESTED_KEY_OFFSET), "INFERRED",
            "title-local nested lookup key observed by the paired equipment lookup chain; "
            "consumer scope only, with no cross-title mapping"),
        _field_entry(
            raw_bytes, SMALLARM_COUNTER_KEY_OFFSET, 4, "u32", "ammo_counter_category_key",
            u32(raw, SMALLARM_COUNTER_KEY_OFFSET), "VERIFIED",
            "shared per-title Ammo counter-category vector index consumed alongside the counter "
            "view; it is not an Ammo row id"),
        _field_entry(
            raw_bytes, SMALLARM_KIND1_GATE_OFFSET, 1, "u8", "kind1_emission_gate",
            raw[SMALLARM_KIND1_GATE_OFFSET], "VERIFIED",
            "kind=1 equipment pair is emitted only when this byte is nonzero"),
    ]
    span_notes: List[Tuple[int, int, str]] = [
        (SMALLARM_SCALAR_OFFSET + 4, SMALLARM_NESTED_KEY_OFFSET,
         "bytes between the +0x00 scalar and the +0x14 lookup key are not decoded; "
         "semantics UNKNOWN"),
        (SMALLARM_NESTED_KEY_OFFSET + 4, SMALLARM_COUNTER_KEY_OFFSET,
         "row body between the +0x14 lookup key and the +0x154 counter key is not decoded by the "
         "reviewed consumers; semantics UNKNOWN"),
        (SMALLARM_COUNTER_KEY_OFFSET + 4, SMALLARM_KIND1_GATE_OFFSET,
         "bytes between the +0x154 counter key and the +0x15C gate are not decoded; "
         "semantics UNKNOWN"),
        (SMALLARM_KIND1_GATE_OFFSET + 1, this_row_bytes,
         f"bytes of this indexed record from view +0x{SMALLARM_KIND1_GATE_OFFSET + 1:02X} to its "
         f"end (view +0x{this_row_bytes:X} = indexed-record +0x{stride:X}) are not decoded by the "
         "reviewed consumers; semantics UNKNOWN"),
        (this_row_bytes, len(raw_bytes),
         f"borrowed suffix, not bytes of this record: the capture reads 0x{len(raw_bytes):X} bytes "
         f"from a view that starts 0x{view_offset:X} bytes into a 0x{stride:X}-byte indexed "
         f"record, so its final 0x{borrowed_width:X} bytes are the first 0x{borrowed_width:X} "
         "bytes of the next indexed record (next record +0x00); they are captured neighbour data "
         "and stay UNKNOWN"),
    ]
    record = _source_fields_record(
        raw, record_kind="source_smallarm_record", title=title, layout=layout,
        identity_domain=f"{title} smallarm table index",
        base_expression=(f"{hex(layout['smallarm_base'])} + smallarm_class_index * "
                         f"{hex(layout['smallarm_stride'])}"),
        stride_bytes=layout["smallarm_stride"],
        consumer_keys=("smallarm_lookup",),
        geometry_note=(
            f"indexed-record stride {stride:#x}; the captured view starts 0x{view_offset:X} bytes "
            f"into the indexed record (indexed record = "
            f"{hex(layout['smallarm_base'] - view_offset)} + smallarm_class_index * {hex(stride)}), "
            f"so the decoded view-relative +0x{SMALLARM_SCALAR_OFFSET:02X} f32, "
            f"+0x{SMALLARM_NESTED_KEY_OFFSET:02X} lookup key, "
            f"+0x{SMALLARM_COUNTER_KEY_OFFSET:02X} counter key and "
            f"+0x{SMALLARM_KIND1_GATE_OFFSET:02X} gate are indexed-record "
            f"+0x{view_offset + SMALLARM_SCALAR_OFFSET:02X}, "
            f"+0x{view_offset + SMALLARM_NESTED_KEY_OFFSET:02X}, "
            f"+0x{view_offset + SMALLARM_COUNTER_KEY_OFFSET:02X} and "
            f"+0x{view_offset + SMALLARM_KIND1_GATE_OFFSET:02X}; only these four fields are "
            f"decoded, and the view's final 0x{borrowed_width:X} bytes belong to the next record"),
        completeness=(
            "reachable captured views only, and a view is not a complete physical record: four "
            f"fields are decoded, the other bytes of the 0x{this_row_bytes:X}-byte this-record "
            f"portion and the borrowed 0x{borrowed_width:X} next-record bytes stay UNKNOWN, and "
            "the table's native capacity, allocator origin and unreferenced rows remain "
            "out-of-capture/UNKNOWN"),
        consumer_notes=(
            "the +0x00 aggregate scalar, +0x14 nested lookup key, +0x154 Ammo counter-category "
            "key and +0x15C kind=1 gate are established by "
            "aio/tools/convert_cmbs_infantry_equipment.py (_smallarm_native_fields and "
            "project_smallarm_kind1_fields)",
            "the 0x20 view offset and the indexed-record coordinates "
            "+0x20/+0x34/+0x174/+0x17C are established by "
            "aio/analysis/porting_wave36_smallarm_record_scope.md (source 0x00BF6160 + id*0x2A4, "
            "host comparison 0x00C12370 + id*0x1CC, old consumer view at +0x20) and "
            "aio/analysis/porting_wave35_smallarm_inventory.md; the host coordinate is that "
            "report's comparison anchor only, this exporter emits no host smallarm source_fields, "
            "and the view base stays a consumer view rather than a physical record base",),
        decoded_fields=decoded, span_notes=span_notes)
    record["native_geometry"]["view_geometry"] = {
        "view_base_expression": (
            f"{hex(layout['smallarm_base'])} + smallarm_class_index * {hex(stride)}"),
        "indexed_record_base_expression": (
            f"{hex(layout['smallarm_base'] - view_offset)} + smallarm_class_index * {hex(stride)}"),
        "indexed_record_stride_bytes": stride,
        "slice_offset_from_indexed_record": view_offset,
        "this_record_bytes_in_view": this_row_bytes,
        "this_record_range_in_indexed_record": [view_offset, stride],
        "decoded_field_coordinates": [
            {"name": "native_consumed_float",
             "view_offset": SMALLARM_SCALAR_OFFSET,
             "indexed_record_offset": view_offset + SMALLARM_SCALAR_OFFSET},
            {"name": "nested_lookup_key",
             "view_offset": SMALLARM_NESTED_KEY_OFFSET,
             "indexed_record_offset": view_offset + SMALLARM_NESTED_KEY_OFFSET},
            {"name": "ammo_counter_category_key",
             "view_offset": SMALLARM_COUNTER_KEY_OFFSET,
             "indexed_record_offset": view_offset + SMALLARM_COUNTER_KEY_OFFSET},
            {"name": "kind1_emission_gate",
             "view_offset": SMALLARM_KIND1_GATE_OFFSET,
             "indexed_record_offset": view_offset + SMALLARM_KIND1_GATE_OFFSET},
        ],
        "borrowed_suffix": {
            "view_offset": this_row_bytes,
            "width_bytes": borrowed_width,
            "origin": (
                f"the view starts 0x{view_offset:X} bytes into a 0x{stride:X}-byte indexed record, "
                "so the capture's last bytes are the next indexed record's leading bytes "
                f"(next record +0x00..+0x{borrowed_width:X}); they are not this record's fields"),
            "decoded_as_fields": False,
            "evidence_grade": "UNKNOWN",
        },
        "record_extent_status": (
            "offset view, not a complete physical record: the indexed-record base is address "
            "arithmetic on the table base, the four decoded fields are the only established ones, "
            "and the allocator origin, native capacity and every other field remain UNKNOWN"),
        "physical_allocation_origin": "UNKNOWN",
    }
    return record


def _pool_source_fields(raw: List[int], title: str, layout: Dict[str, Any]) -> Dict[str, Any]:
    """Inventory the candidate DWORDs the type_tag_3 pool walker reads."""
    raw_bytes = bytes(raw)
    candidate_offset = layout["pool_candidate_offset"]
    candidate_stride = layout["pool_candidate_stride"]
    decoded: List[Dict[str, Any]] = []
    candidates = _active_pool_candidates(raw, layout)
    for candidate in candidates:
        index = candidate["candidate_index"]
        offset = candidate_offset + index * candidate_stride
        decoded.append(_field_entry(
            raw_bytes, offset, 4, "u32", f"candidate[{index}].child_type_tag",
            candidate["child_type_tag"], "VERIFIED",
            "child type tag consumed by the pool walker; it selects the target identity domain "
            "(2 formation, 3 pool, 4 vehicle, 5 squad, 6 team)"))
        decoded.append(_field_entry(
            raw_bytes, offset + 4, 4, "u32", f"candidate[{index}].child_target_id",
            candidate["child_target_id"], "VERIFIED",
            "target index inside the child_type-selected identity domain"))
    stop_index = len(candidates)
    stop_offset = candidate_offset + stop_index * candidate_stride
    if stop_index < layout["pool_candidate_count"]:
        decoded.append(_field_entry(
            raw_bytes, stop_offset, 4, "u32", f"candidate[{stop_index}].child_type_tag", 0,
            "VERIFIED",
            "child type tag 0 terminates the native candidate scan; this candidate's target id "
            "and every later candidate are not consumed"))
    span_notes: List[Tuple[int, int, str]] = []
    if stop_index < layout["pool_candidate_count"]:
        span_notes.append((stop_offset + 4, len(raw_bytes),
                           "bytes at and after the zero child type tag (the rest of this "
                           "candidate and every later candidate) are not consumed; "
                           "semantics UNKNOWN"))
    span_notes.append((candidate_offset, len(raw_bytes),
                       "bytes of each 0x18 candidate beyond its two leading DWORDs are not "
                       "consumed by the pool walker; semantics UNKNOWN"))
    span_notes.append((0, candidate_offset,
                       "these bytes are not decoded as fields by this tool; no consumer semantics "
                       "are established for them here, so they stay UNKNOWN"))
    return _source_fields_record(
        raw, record_kind="type_tag_3_variant_pool", title=title, layout=layout,
        identity_domain=f"{title} type_tag_3_pool_index",
        base_expression=f"{hex(layout['pool_base'])} + pool_id * {hex(layout['pool_stride'])}",
        stride_bytes=layout["pool_stride"],
        consumer_keys=("type_tag_3",),
        geometry_note=(
            f"row stride {layout['pool_stride']:#x}; candidate array at +0x{candidate_offset:X} "
            f"with stride {candidate_stride:#x} and at most {layout['pool_candidate_count']} "
            f"candidates; a zero child type tag terminates the scan"),
        completeness=(
            "only reachable captured pool rows are inventoried; the observed pool_count bound is "
            "not a proven native capacity and unreferenced pool rows remain out-of-capture"),
        decoded_fields=decoded, span_notes=span_notes)


SOURCE_REFERENCE_CLOSURE_SCHEMA = "aio.cmx2.source-reference-closure.v1"


def _canonical_cycle(cycle: List[int]) -> List[int]:
    """Return one deterministic rotation of a directed cycle (smallest id first)."""
    core = cycle[:-1]
    if not core:
        return []
    start = core.index(min(core))
    rotated = core[start:] + core[:start]
    return rotated + [rotated[0]]


def _directed_cycle_witnesses(graph: Dict[int, List[int]]) -> List[List[int]]:
    """Return distinct directed DFS back-edge cycle witnesses.

    Every returned list is a real closed walk with no repeated node except the
    closing node.  Detection is finite on cyclic graphs; the result is not an
    exhaustive simple-cycle enumeration.
    """
    color: Dict[int, int] = {}
    cycles: List[List[int]] = []
    cycle_keys = set()
    for start in sorted(graph):
        if color.get(start):
            continue
        color[start] = 1
        path = [start]
        position = {start: 0}
        stack = [start]
        next_index: Dict[int, int] = {}
        while stack:
            node = stack[-1]
            index = next_index.get(node, 0)
            children = graph[node]
            if index < len(children):
                child = children[index]
                next_index[node] = index + 1
                state = color.get(child, 0)
                if state == 0:
                    color[child] = 1
                    position[child] = len(path)
                    path.append(child)
                    stack.append(child)
                elif state == 1:
                    cycle = _canonical_cycle(path[position[child]:] + [child])
                    key = tuple(cycle)
                    if key not in cycle_keys:
                        cycle_keys.add(key)
                        cycles.append(cycle)
            else:
                color[node] = 2
                stack.pop()
                path.pop()
                position.pop(node, None)
    return cycles


def _source_reference_closure(formations: List[Dict[str, Any]], title: str) -> Dict[str, Any]:
    """Enumerate every active normalized formation slot as an explicit reference.

    The walk is a source-normalized graph walk: every formation row in the input is
    a root, type_tag 2 rows reference other normalized formation rows, and each
    type_tag is resolved only where this tool has an evidenced consumer table.
    Slots whose target domain has no verified capture path stay unresolved with
    their exact owner/slot coordinates; their target rows are never synthesized.
    """
    title = title.upper()
    if not isinstance(formations, list):
        raise ValueError("normalized formations input must be a JSON array")

    formations_by_id: Dict[int, Dict[str, Any]] = {}
    for formation in formations:
        if not isinstance(formation, dict):
            raise ValueError("normalized formations input contains a non-object row")
        formation_id = formation.get("id")
        if isinstance(formation_id, bool) or not isinstance(formation_id, int) or formation_id <= 0:
            raise ValueError(f"normalized formation row lacks a positive integer id: {formation_id!r}")
        if formation_id in formations_by_id:
            raise ValueError(f"normalized formation id {formation_id} occurs more than once")
        formations_by_id[formation_id] = formation

    edges: List[Dict[str, Any]] = []
    nodes: Dict[int, Dict[str, Any]] = {
        formation_id: {
            "formation_id": formation_id,
            "root": True,
            "children17_active_count": None,
            "active_reference_count": 0,
            "sub_formation_ids": [],
            "referenced_by_sub_formations": [],
        }
        for formation_id in sorted(formations_by_id)
    }

    for formation in formations:
        formation_id = formation["id"]
        children = formation.get("children17")
        if not isinstance(children, dict):
            raise ValueError(f"formation {formation_id}: children17 is missing or not an object")
        declared_active = children.get("active_count")
        if isinstance(declared_active, bool) or not isinstance(declared_active, int):
            raise ValueError(f"formation {formation_id}: children17.active_count is missing or not an integer")
        slots = children.get("slots")
        if not isinstance(slots, list):
            raise ValueError(f"formation {formation_id}: children17.slots is missing or not an array")
        if len(slots) != 17:
            raise ValueError(
                f"formation {formation_id}: children17.slots must contain exactly 17 slots, got {len(slots)}")
        nodes[formation_id]["children17_active_count"] = declared_active
        seen_slot_indexes = set()
        for slot in slots:
            if not isinstance(slot, dict):
                raise ValueError(f"formation {formation_id}: sub-unit slot is not an object")
            slot_index = slot.get("slot_index")
            if isinstance(slot_index, bool) or not isinstance(slot_index, int) or not 0 <= slot_index < 17:
                raise ValueError(
                    f"formation {formation_id}: sub-unit slot_index is not an integer in 0..16: {slot_index!r}")
            if slot_index in seen_slot_indexes:
                raise ValueError(f"formation {formation_id}: duplicate sub-unit slot_index {slot_index}")
            seen_slot_indexes.add(slot_index)
            count = slot.get("count")
            type_tag = slot.get("type_tag")
            target_id = slot.get("target_id")
            param1 = slot.get("param1")
            param2 = slot.get("param2")
            if isinstance(count, bool) or not isinstance(count, int):
                raise ValueError(f"formation {formation_id}: slot count is missing or not an integer")
            if isinstance(type_tag, bool) or not isinstance(type_tag, int):
                raise ValueError(f"formation {formation_id}: slot type_tag is missing or not an integer")
            if isinstance(target_id, bool) or not isinstance(target_id, int):
                raise ValueError(f"formation {formation_id}: slot target_id is missing or not an integer")
            if isinstance(param1, bool) or not isinstance(param1, int):
                raise ValueError(f"formation {formation_id}: slot param1 is missing or not an integer")
            if isinstance(param2, bool) or not isinstance(param2, int):
                raise ValueError(f"formation {formation_id}: slot param2 is missing or not an integer")
            if count <= 0:
                continue
            nodes[formation_id]["active_reference_count"] += 1
            type_name = slot.get("type_name") or f"Type_{type_tag}"
            edge: Dict[str, Any] = {
                "owner_formation_id": formation_id,
                "owner_formation_token": (formation.get("token") or {}).get("value"),
                "owner_source_ref": formation.get("source_ref"),
                "slot_index": slot_index,
                "slot_source_ref": slot.get("source_ref"),
                "count": count,
                "type_tag": type_tag,
                "type_name": type_name,
                "target_id": target_id,
                "param1": param1,
                "param2": param2,
                "normalized_slot_dwords": [count, type_tag, target_id, param1, param2],
                "evidence": slot.get("evidence"),
                "necessity": slot.get("necessity"),
            }
            if type_tag in (2, 3, 5, 6) and target_id <= 0:
                raise ValueError(
                    f"formation {formation_id} slot {slot.get('slot_index')}: "
                    f"active type_tag {type_tag} has non-positive target id {target_id}")
            if type_tag == 2:
                edge["reference_kind"] = "sub_formation"
                edge["target_identity_domain"] = (
                    f"{title} normalized formation id (same formation-row domain as the owner)")
                if target_id in formations_by_id:
                    edge["resolution"] = "formation_row_resolved"
                    edge["unresolved_reason"] = None
                    nodes[formation_id]["sub_formation_ids"].append(target_id)
                    nodes[target_id]["referenced_by_sub_formations"].append({
                        "owner_formation_id": formation_id,
                        "slot_index": slot.get("slot_index"),
                        "count": count,
                    })
                else:
                    edge["resolution"] = "unresolved"
                    edge["unresolved_reason"] = (
                        f"type_tag 2 target {target_id} is absent from the normalized formations input; "
                        "the sub-formation row and its own references cannot be enumerated")
            elif type_tag == 5:
                edge["reference_kind"] = "squad_leaf"
                edge["target_identity_domain"] = f"{title} type_tag_5 squad table index"
                edge["resolution"] = "capture_required_source_squad_table"
                edge["unresolved_reason"] = None
            elif type_tag == 6:
                edge["reference_kind"] = "team_leaf"
                edge["target_identity_domain"] = f"{title} type_tag_6 team table index"
                edge["resolution"] = "capture_required_source_team_table"
                edge["unresolved_reason"] = None
            elif type_tag == 3 and title == "CMBS":
                edge["reference_kind"] = "type_tag_3_pool"
                edge["target_identity_domain"] = "CMBS type_tag_3_pool_index"
                edge["resolution"] = "capture_required_source_pool_table"
                edge["unresolved_reason"] = None
            else:
                edge["reference_kind"] = "unresolved"
                edge["resolution"] = "unresolved"
                if type_tag == 3:
                    edge["target_identity_domain"] = (
                        f"UNKNOWN ({title} type_tag 3 is title-local and is not the CMBS source pool domain)")
                    edge["unresolved_reason"] = (
                        f"{title} type_tag 3 is labeled {type_name!r} by the normalized parser, not the CMBS "
                        "type_tag_3 source pool; this tool has no verified capture path for that target table, "
                        "so no target row is read or inferred")
                else:
                    edge["target_identity_domain"] = (
                        f"UNKNOWN ({title} type_tag {type_tag} target domain is not verified by this tool)")
                    edge["unresolved_reason"] = (
                        f"no verified capture path in this tool for {title} type_tag {type_tag} "
                        f"({type_name}); target row, downstream fields and host identity are not read or inferred")
            edges.append(edge)
        if nodes[formation_id]["active_reference_count"] != declared_active:
            raise ValueError(
                f"formation {formation_id}: children17.active_count declares {declared_active} but "
                f"{nodes[formation_id]['active_reference_count']} slots have count > 0")

    graph = {formation_id: list(node["sub_formation_ids"]) for formation_id, node in nodes.items()}
    for edge in edges:
        owner_node = nodes[edge["owner_formation_id"]]
        edge["owner_is_input_root"] = owner_node["root"]
        edge["owner_sub_formation_parents"] = owner_node["referenced_by_sub_formations"]
    cycle_witnesses = _directed_cycle_witnesses(graph)

    unresolved_edges = [edge for edge in edges if edge["resolution"] == "unresolved"]
    dangling = [edge for edge in unresolved_edges if edge["type_tag"] == 2]
    unresolved_by_tag: Dict[str, int] = {}
    for edge in unresolved_edges:
        key = str(edge["type_tag"])
        unresolved_by_tag[key] = unresolved_by_tag.get(key, 0) + 1
    shared = [
        {"formation_id": formation_id,
         "referenced_by": node["referenced_by_sub_formations"]}
        for formation_id, node in sorted(nodes.items())
        if len(node["referenced_by_sub_formations"]) > 1
    ]
    return {
        "schema": SOURCE_REFERENCE_CLOSURE_SCHEMA,
        "source_title": title,
        "root_policy": (
            "every normalized formation row supplied in the input is treated as a conservative flat "
            "root: all active slots of all supplied rows are enumerated directly, type_tag 2 targets "
            "are validated against that same row domain, and directed DFS back-edge cycle witnesses "
            "are reported. No recursive owner-path expansion from an arbitrary root is performed or "
            "claimed."),
        "slot_dword_semantics": (
            "normalized_slot_dwords lists [count, type_tag, target_id, param1, param2] from the "
            "normalized parser fields; it is not a byte-level verification of the original row"),
        "roots": sorted(formations_by_id),
        "formation_ids": sorted(formations_by_id),
        "formation_rows": len(formations_by_id),
        "edges": edges,
        "edge_count": len(edges),
        "resolved_formation_edges": sum(1 for edge in edges if edge["resolution"] == "formation_row_resolved"),
        "capture_required_edges": sum(
            1 for edge in edges if edge["resolution"].startswith("capture_required_")),
        "unresolved_edges": unresolved_edges,
        "unresolved_counts_by_type_tag": unresolved_by_tag,
        "dangling_formation_references": dangling,
        "formation_nodes": {str(formation_id): node for formation_id, node in sorted(nodes.items())},
        "cycle_witnesses": cycle_witnesses,
        "cycle_witness_semantics": "directed DFS back-edge witnesses; a cycle-free graph yields none, and the list is not an exhaustive simple-cycle enumeration",
        "shared_sub_formation_references": shared,
        "status": (
            "complete_for_supported_domains"
            if not unresolved_edges else "unresolved_references_present"),
    }


def capture_reachable_memory(formations: List[Dict[str, Any]], base_url: str, title: str,
                             include_template_pools: bool = False,
                             host_infantry_catalog: Path = None) -> Dict[str, Any]:
    layout = native_layout(title)
    program = layout["program"]
    program_name = layout["program_name"]
    closure = _source_reference_closure(formations, title)
    if closure["dangling_formation_references"]:
        details = [{"formation": edge["owner_formation_id"], "slot": edge["slot_index"],
                    "target": edge["target_id"]}
                   for edge in closure["dangling_formation_references"][:16]]
        raise ValueError(f"normalized formations input is not closed over type_tag 2: {details}")
    pool_references = [edge for edge in closure["edges"]
                       if edge["resolution"] == "capture_required_source_pool_table"]
    if title.upper() == "CMBS" and pool_references and not include_template_pools:
        raise ValueError(
            "CMBS capture has active type_tag 3 formation pool references "
            f"({len(pool_references)} edges, for example formation "
            f"{pool_references[0]['owner_formation_id']} slot {pool_references[0]['slot_index']} "
            f"-> pool {pool_references[0]['target_id']}) but --include-template-pools is not set. "
            "Refusing before any Ghidra read or snapshot write: export requires every referenced "
            "pool slice, and this command never silently partial-captures or auto-enables pool capture.")
    squad_ids = {edge["target_id"] for edge in closure["edges"]
                 if edge["resolution"] == "capture_required_source_squad_table"}
    team_ids = {edge["target_id"] for edge in closure["edges"]
                if edge["resolution"] == "capture_required_source_team_table"}
    pool_ids = ({edge["target_id"] for edge in pool_references}
                if include_template_pools else set())
    formation_ids = {int(formation_id) for formation_id in closure["formation_ids"]}

    pool_memory: Dict[str, Any] = {}
    if include_template_pools:
        if title.upper() != "CMBS" or not all(key in layout for key in (
            "pool_base", "pool_stride", "pool_count", "pool_candidate_offset",
            "pool_candidate_stride", "pool_candidate_count",
        )):
            raise ValueError("template-pool capture is only verified for CMBS")
        while pool_ids - {int(key) for key in pool_memory}:
            pending = sorted(pool_ids - {int(key) for key in pool_memory})
            invalid = [pool_id for pool_id in pending if pool_id >= layout["pool_count"]]
            if invalid:
                raise ValueError(f"CMBS type_tag 3 pool indexes exceed the observed table: {invalid[:16]}")
            captured = _read_many(base_url, pending, layout["pool_base"], layout["pool_stride"], program, program_name)
            errors = [{"kind": "template_pools", "id": int(key), "error": value["error"]}
                      for key, value in captured.items() if isinstance(value, dict)]
            if errors:
                raise ValueError(f"Ghidra template-pool reads failed: {errors[:8]}")
            for pool_id, data in captured.items():
                if not isinstance(data, list) or len(data) != layout["pool_stride"]:
                    raise ValueError(f"template pool {pool_id} is not an exact {layout['pool_stride']:#x}-byte slice")
                pool_memory[pool_id] = data
                for candidate in _active_pool_candidates(data, layout):
                    child_type = candidate["child_type_tag"]
                    child_id = candidate["child_target_id"]
                    if child_type == 2 and child_id not in formation_ids:
                        # Keep the foreign/dangling source reference in the export; no memory read is inferred.
                        continue
                    if child_type == 3 and child_id > 0:
                        pool_ids.add(child_id)
                    elif child_type == 5 and child_id > 0:
                        squad_ids.add(child_id)
                    elif child_type == 6 and child_id > 0:
                        team_ids.add(child_id)

    # Pool candidates can themselves name squads/teams, so collect these before
    # reading either table.  Pool records are source options, not host units.
    squad_memory = _read_many(base_url, sorted(squad_ids), layout["squad_base"], layout["squad_stride"], program, program_name)
    errors = [{"kind": "squads", "id": int(key), "error": value["error"]}
              for key, value in squad_memory.items() if isinstance(value, dict)]
    if errors:
        raise ValueError(f"Ghidra squad reads failed: {errors[:8]}")
    for squad_id, data in squad_memory.items():
        for index in range(3):
            team_id = u32(data, layout["squad_child_offset"] + index * 4)
            if team_id == 0:
                break
            team_ids.add(team_id)

    team_memory = _read_many(base_url, sorted(team_ids), layout["team_base"], layout["team_stride"], program, program_name)
    errors = [{"kind": "teams", "id": int(key), "error": value["error"]}
              for key, value in team_memory.items() if isinstance(value, dict)]
    if errors:
        raise ValueError(f"Ghidra team reads failed: {errors[:8]}")
    template_ids = set()
    for data in team_memory.values():
        for index in range(layout["team_template_count"]):
            template_id = u32(data, layout["team_template_offset"] + index * 8)
            if template_id == 0:
                break
            template_ids.add(template_id)

    template_memory = _read_many(base_url, sorted(template_ids), layout["template_base"], layout["template_stride"], program, program_name)
    errors = [{"kind": "templates", "id": int(key), "error": value["error"]}
              for key, value in template_memory.items() if isinstance(value, dict)]
    if errors:
        raise ValueError(f"Ghidra soldier-template reads failed: {errors[:8]}")
    profile_ids = set()
    definition_38_ids = set()
    definition_40_ids = set()
    for data in template_memory.values():
        profile_ids.add(u32(data, layout["template_profile_offset"]))
        definition_38_ids.add(u32(data, layout["template_definition_38_offset"]))
        definition_40_ids.add(u32(data, layout["template_definition_40_offset"]))

    profile_memory = _read_many(base_url, sorted(profile_ids), layout["profile_base"], layout["profile_stride"], program, program_name)
    definition_38_memory = _read_many(base_url, sorted(definition_38_ids), layout["definition_38_consumer_slice_base"], layout["definition_38_stride"], program, program_name)
    definition_40_memory = _read_many(base_url, sorted(definition_40_ids), layout["definition_40_consumer_slice_base"], layout["definition_40_stride"], program, program_name)
    for kind, captured in (("profiles", profile_memory), ("weapon definition 38 consumer slices", definition_38_memory),
                           ("weapon definition 40 consumer slices", definition_40_memory)):
        errors = [{"kind": kind, "id": int(key), "error": value["error"]}
                  for key, value in captured.items() if isinstance(value, dict)]
        if errors:
            raise ValueError(f"Ghidra {kind} reads failed: {errors[:8]}")
    smallarm_memory: Dict[str, Any] = {}
    if title.upper() == "CMBS":
        smallarm_ids = set()
        for data in definition_40_memory.values():
            # FUN_006bd100 consumes the DWORD at B63B6C, i.e. slice + 0x18.
            class_id = u32(data, 0x18)
            if 0 < class_id < 0x1B:
                smallarm_ids.add(class_id)
            elif class_id == 0x1C:
                # FUN_006bd420's weather branch resolves class 0x1C to 0x0F.
                smallarm_ids.add(0x0F)
        smallarm_memory = _read_many(base_url, sorted(smallarm_ids), layout["smallarm_base"],
                                     layout["smallarm_stride"], program, program_name)
        errors = [{"kind": "smallarm records", "id": int(key), "error": value["error"]}
                  for key, value in smallarm_memory.items() if isinstance(value, dict)]
        if errors:
            raise ValueError(f"Ghidra smallarm reads failed: {errors[:8]}")
    host_capture = None
    host_equipment_capture = None
    if host_infantry_catalog is not None:
        host_catalog = load_json(host_infantry_catalog)
        if host_catalog.get("source_title") != "CMSF2":
            raise ValueError("--host-infantry-catalog must be a CMSF2 reachable infantry catalog")
        host_layout = native_layout("CMSF2")
        host_memory_layout = host_catalog.get("memory_layout", {})
        host_templates = host_memory_layout.get("soldier_template_consumer_slices", {}).get("referenced_slices", {})
        host_definitions = host_memory_layout.get("weapon_definition_40_consumer_slices", {}).get("referenced_slices", {})
        host_smallarm_ids = set()
        for template in host_templates.values():
            definition_id = template.get("weapon_definition_40_id")
            definition = host_definitions.get(str(definition_id))
            if not isinstance(definition, dict) or not isinstance(definition.get("raw_bytes"), list):
                raise ValueError(f"host catalog lacks 0x40 slice for template domain index {definition_id}")
            class_id = u32(definition["raw_bytes"], 0x18)
            if 0 < class_id < 0x20:
                host_smallarm_ids.add(class_id)
        host_smallarm_memory = _read_many(base_url, sorted(host_smallarm_ids), host_layout["smallarm_base"],
                                          host_layout["smallarm_stride"], host_layout["program"],
                                          host_layout["program_name"])
        errors = [{"kind": "host smallarm records", "id": int(key), "error": value["error"]}
                  for key, value in host_smallarm_memory.items() if isinstance(value, dict)]
        if errors:
            raise ValueError(f"Ghidra host smallarm reads failed: {errors[:8]}")
        host_capture = {"program": host_layout["program"], "program_name": host_layout["program_name"],
                        "table_base": hex(host_layout["smallarm_base"]),
                        "row_stride": host_layout["smallarm_stride"],
                        "reachable_ids_from_catalog": sorted(host_smallarm_ids), "records": host_smallarm_memory}
        host_equipment_capture = {
            "program": host_layout["program"],
            "program_name": host_layout["program_name"],
            "capture_source": "previous exact CMSF2 reachable infantry catalog; not inferred from CMBS indices",
            "weapon_definition_40_consumer_slice_base": hex(host_layout["definition_40_consumer_slice_base"]),
            "weapon_definition_40_index_stride": host_layout["definition_40_stride"],
            "consumer_function": "FUN_006a2c10",
            "template_weapon_definition_40_ids": {
                str(template_id): template["weapon_definition_40_id"]
                for template_id, template in host_templates.items()
            },
            "referenced_slices": host_definitions,
        }
    return {
        "capture_source": "Ghidra read_memory bridge; only referenced slices",
        "program": program,
        "source_title": title.upper(),
        **({"host_equipment": host_equipment_capture} if host_equipment_capture is not None else {}),
        "table_bases": {"squads": hex(layout["squad_base"]), "teams": hex(layout["team_base"]),
                        "soldier_template_consumer_slice": hex(layout["template_base"]),
                        "profile_definition_rows": hex(layout["profile_base"]),
                        "weapon_definition_38_consumer_slice": hex(layout["definition_38_consumer_slice_base"]),
                        "weapon_definition_40_consumer_slice": hex(layout["definition_40_consumer_slice_base"]),
                        **({"smallarms": hex(layout["smallarm_base"])} if smallarm_memory or title.upper() == "CMBS" else {}),
                        **({"formation_rows": hex(layout["formation_base"]),
                           "type_tag_3_variant_pools": hex(layout["pool_base"])} if include_template_pools else {})},
        "strides_bytes": {"squad": layout["squad_stride"], "team": layout["team_stride"],
                          "soldier_template_consumer_slice": layout["template_stride"], "profile_definition_row": layout["profile_stride"],
                          "weapon_definition_38_consumer_slice": layout["definition_38_stride"],
                          "weapon_definition_40_consumer_slice": layout["definition_40_stride"],
                          **({"smallarm": layout["smallarm_stride"]} if smallarm_memory or title.upper() == "CMBS" else {}),
                          **({"formation": layout["formation_stride"], "type_tag_3_variant_pool": layout["pool_stride"]}
                             if include_template_pools else {})},
        "records": {"squads": squad_memory, "teams": team_memory,
                    "templates": template_memory, "profile_definitions": profile_memory,
                    "weapon_definition_38_consumer_slices": definition_38_memory,
                    "weapon_definition_40_consumer_slices": definition_40_memory,
                    **({"smallarms": smallarm_memory} if title.upper() == "CMBS" else {}),
                    **({"host_smallarms": host_capture} if host_capture is not None else {}),
                    **({"template_pools": pool_memory} if include_template_pools else {}), "errors": []},
        "read_errors": [],
    }


def export(source_path: Path, memory_path: Path, title: str) -> Dict[str, Any]:
    layout = native_layout(title)
    title = title.upper()
    formations = load_json(source_path)
    snapshot = load_json(memory_path)
    if snapshot.get("program") != layout["program"] or snapshot.get("source_title") not in (None, title):
        raise ValueError(f"memory snapshot must target {title} / {layout['program']}")
    records = snapshot.get("records", {})
    if snapshot.get("read_errors") or records.get("errors"):
        raise ValueError(f"memory snapshot contains read errors: {snapshot.get('read_errors') or records.get('errors')}")

    closure = _source_reference_closure(formations, title)
    if closure["dangling_formation_references"]:
        details = [{"formation": edge["owner_formation_id"], "slot": edge["slot_index"],
                    "target": edge["target_id"]}
                   for edge in closure["dangling_formation_references"][:16]]
        raise ValueError(
            "normalized formations input is not closed over type_tag 2 source references: "
            f"{details}")
    formation_id_set = {int(formation_id) for formation_id in closure["formation_ids"]}

    source_refs: List[Dict[str, Any]] = []
    pool_refs: List[Dict[str, Any]] = []
    squad_ids = set()
    team_ids = set()
    for edge in closure["edges"]:
        if edge["type_tag"] == 3 and title == "CMBS":
            pool_refs.append({"source_formation_id": edge["owner_formation_id"],
                              "slot_index": edge["slot_index"],
                              "count": edge["count"], "type_tag": 3, "target_id": edge["target_id"],
                              "identity_domain": "CMBS type_tag_3_pool_index",
                              "status": "source_pool_reference"})
            continue
        if edge["type_tag"] not in (5, 6):
            continue
        target_id = edge["target_id"]
        if edge["type_tag"] == 5:
            squad_ids.add(target_id)
        else:
            team_ids.add(target_id)
        source_refs.append({
            "source_formation_id": edge["owner_formation_id"],
            "source_token": edge["owner_formation_token"],
            "slot_index": edge["slot_index"],
            "count": edge["count"],
            "type_tag": edge["type_tag"],
            "target_id": target_id,
            "param1": edge["param1"],
            "param2": edge["param2"],
            "evidence": edge["evidence"],
            "necessity": edge["necessity"],
            "source_ref": edge["slot_source_ref"],
        })

    squad_bytes = records.get("squads", {})
    team_bytes = records.get("teams", {})
    template_bytes = records.get("templates", {})
    profile_bytes = records.get("profile_definitions", {})
    definition_38_bytes = records.get("weapon_definition_38_consumer_slices", records.get("light_weapon_definitions", {}))
    definition_40_bytes = records.get("weapon_definition_40_consumer_slices", records.get("support_weapon_definitions", {}))
    smallarm_bytes = records.get("smallarms", {}) if title == "CMBS" else {}
    host_smallarm_snapshot = records.get("host_smallarms")
    host_equipment_snapshot = snapshot.get("host_equipment")
    pool_bytes = records.get("template_pools", {}) if title == "CMBS" else {}
    pool_edges: List[Dict[str, int]] = []
    pool_candidate_edges: List[Dict[str, Any]] = []
    reachable_pool_ids = set()
    pending_pool_ids = [int(ref["target_id"]) for ref in pool_refs]
    while pending_pool_ids:
        pool_id = pending_pool_ids.pop()
        if pool_id in reachable_pool_ids:
            continue
        if pool_id <= 0 or pool_id >= layout["pool_count"]:
            raise ValueError(f"invalid CMBS type_tag 3 pool index {pool_id}")
        reachable_pool_ids.add(pool_id)
        if str(pool_id) not in pool_bytes:
            raise ValueError(f"snapshot lacks reachable CMBS type_tag 3 pool {pool_id}")
        pool_data = pool_bytes[str(pool_id)]
        if not isinstance(pool_data, list) or len(pool_data) != layout["pool_stride"]:
            raise ValueError(f"CMBS type_tag 3 pool {pool_id} is not an exact {layout['pool_stride']:#x}-byte slice")
        for candidate in _active_pool_candidates(pool_data, layout):
            child_type = candidate["child_type_tag"]
            child_id = candidate["child_target_id"]
            candidate_offset = (layout["pool_candidate_offset"]
                                + candidate["candidate_index"] * layout["pool_candidate_stride"])
            pool_candidate_edges.append({
                "parent_pool_id": pool_id,
                "candidate_index": candidate["candidate_index"],
                "candidate_offset_bytes": candidate_offset,
                "candidate_raw_bytes": pool_data[candidate_offset:
                                                  candidate_offset + layout["pool_candidate_stride"]],
                "child_type_tag": child_type,
                "child_target_id": child_id,
                "target_identity_domain": None,
                "resolution": None,
                "unresolved_reason": None,
            })
            if child_type == 5 and child_id > 0:
                squad_ids.add(child_id)
            elif child_type == 6 and child_id > 0:
                team_ids.add(child_id)
            elif child_type == 3 and child_id > 0:
                pool_edges.append({"parent_pool_id": pool_id, "candidate_index": candidate["candidate_index"],
                                   "target_pool_id": child_id})
                pending_pool_ids.append(child_id)
    pool_graph = {pool_id: [] for pool_id in reachable_pool_ids}
    for edge in pool_edges:
        pool_graph.setdefault(edge["parent_pool_id"], []).append(edge["target_pool_id"])
    pool_cycle_witnesses = _directed_cycle_witnesses(pool_graph)
    pool_parents: Dict[int, List[Dict[str, int]]] = {}
    for edge in pool_edges:
        pool_parents.setdefault(edge["target_pool_id"], []).append(
            {"parent_pool_id": edge["parent_pool_id"],
             "candidate_index": edge["candidate_index"]})
    missing_squads = sorted(squad_ids - {int(key) for key in squad_bytes})
    missing_teams = sorted(team_ids - {int(key) for key in team_bytes})
    if missing_squads or missing_teams:
        raise ValueError(f"snapshot lacks direct source slices: squads={missing_squads}, teams={missing_teams}")

    squads: Dict[str, Any] = {}
    team_parents: Dict[int, List[Dict[str, int]]] = {}
    for squad_id in sorted(squad_ids):
        data = squad_bytes[str(squad_id)]
        if not isinstance(data, list) or len(data) != layout["squad_stride"]:
            raise ValueError(f"squad {squad_id} does not have an exact {layout['squad_stride']:#x}-byte slice")
        team_refs = []
        termination = None
        for index in range(3):
            offset = layout["squad_child_offset"] + index * 4
            team_id = u32(data, offset)
            if team_id == 0:
                termination = {
                    "slot_index": index,
                    "team_id_offset_bytes": offset,
                    "raw_bytes": data[offset:offset + 4],
                    "semantics": "a zero team id terminates the native squad scan; later slots are not consumed",
                }
                break
            team_ids.add(team_id)
            team_refs.append({
                "slot_index": index,
                "team_id": team_id,
                "team_id_offset_bytes": offset,
                "team_id_raw_bytes": data[offset:offset + 4],
            })
            team_parents.setdefault(team_id, []).append(
                {"squad_id": squad_id, "slot_index": index})
        squads[str(squad_id)] = {
            "raw_bytes": data,
            "raw_words": [u32(data, offset) for offset in range(0, len(data) - 3, 4)],
            "team_refs": team_refs,
            "scan_termination": termination,
            "source_fields": _squad_source_fields(data, title, layout),
            "referenced_by_formation_refs": [
                {"source_formation_id": ref["source_formation_id"],
                 "slot_index": ref["slot_index"], "count": ref["count"]}
                for ref in source_refs
                if ref["type_tag"] == 5 and ref["target_id"] == squad_id],
        }

    missing_teams = sorted(team_ids - {int(key) for key in team_bytes})
    if missing_teams:
        raise ValueError(f"snapshot lacks team slices reached through squads: {missing_teams}")

    teams: Dict[str, Any] = {}
    reachable_template_ids = set()
    template_refs = []
    template_parents: Dict[int, List[Dict[str, int]]] = {}
    for team_id in sorted(team_ids):
        data = team_bytes[str(team_id)]
        if not isinstance(data, list) or len(data) != layout["team_stride"]:
            raise ValueError(f"team {team_id} does not have an exact {layout['team_stride']:#x}-byte slice")
        rows = []
        termination = None
        for index in range(layout["team_template_count"]):
            offset = layout["team_template_offset"] + index * 8
            template_id = u32(data, offset)
            if template_id == 0:
                termination = {
                    "slot_index": index,
                    "row_offset_bytes": offset,
                    "row_raw_bytes": data[offset:offset + 8],
                    "semantics": "a zero first DWORD terminates the native seven-slot team scan; "
                                 "later slots are not consumed",
                }
                break
            opaque = u32(data, offset + 4)
            reachable_template_ids.add(template_id)
            rows.append({
                "slot_index": index,
                "soldier_template_id": template_id,
                "second_dword_raw": opaque,
                "second_dword_semantics": "UNKNOWN",
                "row_offset_bytes": offset,
                "row_raw_bytes": data[offset:offset + 8],
            })
            template_refs.append({"team_id": team_id, **rows[-1]})
            template_parents.setdefault(template_id, []).append(
                {"team_id": team_id, "slot_index": index})
        teams[str(team_id)] = {
            "raw_bytes": data,
            "raw_words": [u32(data, offset) for offset in range(0, len(data) - 3, 4)],
            "soldier_templates": rows,
            "scan_termination": termination,
            "source_fields": _team_source_fields(data, title, layout),
            "referenced_by_squads": team_parents.get(team_id, []),
            "referenced_by_formation_refs": [
                {"source_formation_id": ref["source_formation_id"],
                 "slot_index": ref["slot_index"], "count": ref["count"]}
                for ref in source_refs
                if ref["type_tag"] == 6 and ref["target_id"] == team_id],
        }

    missing_templates = sorted(reachable_template_ids - {int(key) for key in template_bytes})
    if missing_templates:
        raise ValueError(f"snapshot lacks reachable soldier-template slices: {missing_templates}")

    for candidate_edge in pool_candidate_edges:
        child_type = candidate_edge["child_type_tag"]
        child_id = candidate_edge["child_target_id"]
        candidate_edge["capture_status"] = (
            "pool_row_and_candidate_bytes_present_in_snapshot"
            if child_type == 3 and child_id in reachable_pool_ids
            else "candidate_bytes_present_in_snapshot")
        if child_type == 3:
            candidate_edge["target_identity_domain"] = "CMBS type_tag_3_pool_index"
            if child_id in reachable_pool_ids:
                candidate_edge["resolution"] = "pool_row_captured"
            else:
                candidate_edge["resolution"] = "unresolved"
                candidate_edge["unresolved_reason"] = (
                    f"child_type 3 target {child_id} was not captured as a reachable pool row; "
                    "no target row is inferred")
        elif child_type == 2:
            candidate_edge["target_identity_domain"] = (
                "CMBS normalized formation id (pool child_type 2 token compared against the "
                "normalized formation row ids)")
            if child_id in formation_id_set:
                candidate_edge["resolution"] = "formation_row_present_in_source_input"
            else:
                candidate_edge["resolution"] = "unresolved"
                candidate_edge["unresolved_reason"] = (
                    f"child_type 2 target {child_id} is absent from the normalized formations input; "
                    "the referenced sub-formation row and its own references cannot be enumerated")
        elif child_type == 5:
            candidate_edge["target_identity_domain"] = "CMBS type_tag_5 squad table index"
            if child_id in squad_ids:
                candidate_edge["resolution"] = "squad_leaf_row_captured"
            else:
                candidate_edge["resolution"] = "unresolved"
                candidate_edge["unresolved_reason"] = (
                    f"child_type 5 target {child_id} was not resolved to a captured squad row")
        elif child_type == 6:
            candidate_edge["target_identity_domain"] = "CMBS type_tag_6 team table index"
            if child_id in team_ids:
                candidate_edge["resolution"] = "team_leaf_row_captured"
            else:
                candidate_edge["resolution"] = "unresolved"
                candidate_edge["unresolved_reason"] = (
                    f"child_type 6 target {child_id} was not resolved to a captured team row")
        elif child_type == 4:
            candidate_edge["target_identity_domain"] = (
                "CMBS vehicle id (pool child_type 4 leaf; the vehicle row/table is outside this tool)")
            candidate_edge["resolution"] = "unresolved"
            candidate_edge["unresolved_reason"] = (
                "no vehicle-row capture path exists in export_infantry_reachable.py; the candidate token "
                "is preserved raw and no vehicle identity or host mapping is inferred")
        else:
            candidate_edge["target_identity_domain"] = (
                f"UNKNOWN (CMBS pool child_type {child_type} consumer path is not established)")
            candidate_edge["resolution"] = "unresolved"
            candidate_edge["unresolved_reason"] = (
                f"no verified consumer path in this tool for pool child_type {child_type}; the candidate "
                "token is preserved raw and no target row is read or inferred")

    templates: Dict[str, Any] = {}
    profile_ids = set()
    definition_38_ids = set()
    definition_40_ids = set()
    for template_id in sorted(reachable_template_ids):
        data = template_bytes[str(template_id)]
        if not isinstance(data, list) or len(data) != layout["template_stride"]:
            raise ValueError(f"soldier template {template_id} does not have an exact {layout['template_stride']:#x}-byte slice")
        words = [u32(data, offset) for offset in range(0, layout["template_stride"], 4)]
        profile_ids.add(u32(data, layout["template_profile_offset"]))
        definition_38_ids.add(u32(data, layout["template_definition_38_offset"]))
        definition_40_ids.add(u32(data, layout["template_definition_40_offset"]))
        templates[str(template_id)] = {
            "raw_bytes": data,
            "raw_words": words,
            "source_fields": _soldier_template_source_fields(data, title, layout),
            "profile_definition_index": u32(data, layout["template_profile_offset"]),
            "weapon_definition_38_id": u32(data, layout["template_definition_38_offset"]),
            "weapon_definition_40_id": u32(data, layout["template_definition_40_offset"]),
            "opaque_words": [word for index, word in enumerate(words)
                             if index not in {layout["template_profile_offset"] // 4,
                                              layout["template_definition_38_offset"] // 4,
                                              layout["template_definition_40_offset"] // 4}],
            "referenced_by_team_slots": template_parents.get(int(template_id), []),
        }

    template_ids_by_profile: Dict[int, List[int]] = {}
    template_ids_by_definition_38: Dict[int, List[int]] = {}
    for template_id, template in templates.items():
        template_ids_by_profile.setdefault(template["profile_definition_index"], []).append(int(template_id))
        template_ids_by_definition_38.setdefault(template["weapon_definition_38_id"], []).append(int(template_id))

    for label, ids, raw, stride in (
        ("profile definition rows", profile_ids, profile_bytes, layout["profile_stride"]),
        ("weapon definition 38 consumer slices", definition_38_ids, definition_38_bytes, layout["definition_38_stride"]),
        ("weapon definition 40 consumer slices", definition_40_ids, definition_40_bytes, layout["definition_40_stride"]),
    ):
        missing = sorted(ids - {int(key) for key in raw})
        if missing:
            raise ValueError(f"snapshot lacks reachable {label}: {missing[:16]}")
        malformed = [record_id for record_id in sorted(ids)
                     if not isinstance(raw[str(record_id)], list) or len(raw[str(record_id)]) != stride]
        if malformed:
            raise ValueError(f"snapshot has malformed {label} records: {malformed[:16]}")

    smallarm_refs: Dict[str, Any] = {}
    if title == "CMBS":
        reached_smallarm_ids = set()
        class_by_template: Dict[str, int] = {}
        for template_id, template in templates.items():
            definition_id = template["weapon_definition_40_id"]
            class_id = u32(definition_40_bytes[str(definition_id)], 0x18)
            class_by_template[template_id] = class_id
            if 0 < class_id < 0x1B:
                reached_smallarm_ids.add(class_id)
            elif class_id == 0x1C:
                # FUN_006bd420 maps this special class through runtime weather logic to class 0x0F.
                reached_smallarm_ids.add(0x0F)
        missing = sorted(reached_smallarm_ids - {int(key) for key in smallarm_bytes})
        if missing:
            raise ValueError(f"snapshot lacks source smallarm records reached from templates: {missing}")
        bad = [record_id for record_id in sorted(reached_smallarm_ids)
               if not isinstance(smallarm_bytes[str(record_id)], list)
               or len(smallarm_bytes[str(record_id)]) != layout["smallarm_stride"]]
        if bad:
            raise ValueError(f"snapshot has malformed source smallarm rows: {bad}")
        smallarm_template_ids: Dict[int, List[int]] = {}
        for template_id, class_id in class_by_template.items():
            effective_id = 0x0F if class_id == 0x1C else class_id
            if effective_id in reached_smallarm_ids:
                smallarm_template_ids.setdefault(effective_id, []).append(int(template_id))
        for record_id in sorted(reached_smallarm_ids):
            raw = smallarm_bytes[str(record_id)]
            smallarm_refs[str(record_id)] = {
                "source_record_index": record_id,
                "source_identity_domain": "CMBS smallarm table index",
                "native_record_base": hex(layout["smallarm_base"] + record_id * layout["smallarm_stride"]),
                "stride_bytes": layout["smallarm_stride"],
                "raw_bytes": raw,
                "referenced_by_template_ids": sorted(smallarm_template_ids.get(record_id, [])),
                "source_fields": _smallarm_source_fields(raw, title, layout),
                "native_consumed_fields": {
                    "float_at_plus_0": "FUN_0070b5e0 reads this value when summing kind=1 loadout pairs",
                    "byte_at_plus_0x15c": {"value": raw[0x15C], "use": "FUN_006bd100 gate for emitting kind=1,class pair"},
                    "other_fields": "fields beyond the offsets listed in source_fields are not decoded by this tool; FUN_005c2480 and FUN_006bd420 also reference the 0x2A4 table",
                },
                "host_mapping": "UNMAPPED",
                "status": "source_captured_not_host_mapped",
            }
        for template_id, class_id in class_by_template.items():
            effective_id = 0x0F if class_id == 0x1C else class_id
            if effective_id in reached_smallarm_ids:
                template = templates[template_id]
                if smallarm_refs[str(effective_id)]["native_consumed_fields"]["byte_at_plus_0x15c"]["value"] != 0:
                    template["source_smallarm_ref"] = {
                        "source_record_index": effective_id,
                        "source_identity_domain": "CMBS smallarm table index",
                        "derivation": "template +0x0C -> 0x40 consumer slice +0x18 class DWORD -> BF6180 + class*0x2A4",
                        "guard_status": "native_kind1_pair_gate_passes",
                    }
                else:
                    template["source_smallarm_ref"] = {
                        "source_record_index": effective_id,
                        "source_identity_domain": "CMBS smallarm table index",
                        "derivation": "template +0x0C -> 0x40 consumer slice +0x18 class DWORD -> BF6180 + class*0x2A4",
                        "guard_status": "native_kind1_pair_gate_fails",
                    }
                if class_id == 0x1C:
                    template["source_smallarm_ref"]["condition"] = "FUN_006bd420 weather-dependent 0x1C -> 0x0F path; not guaranteed active"
            elif class_id == 0:
                template = templates[template_id]
                template["source_smallarm_ref"] = {
                    "source_record_index": None,
                    "source_identity_domain": "CMBS smallarm table index",
                    "derivation": "template +0x0C -> 0x40 consumer slice +0x18 class DWORD",
                    "guard_status": "native_kind1_pair_gate_fails",
                    "resolution": "native_gate_excludes_class_0",
                    "note": ("FUN_006bd100 accepts only class 1..26; class 0 emits no kind-1 pair. "
                             "This is a consumer-gate outcome, not a missing source row."),
                }
            else:
                template = templates[template_id]
                template["source_smallarm_ref"] = {
                    "source_record_index": None,
                    "source_identity_domain": "CMBS smallarm table index",
                    "derivation": "template +0x0C -> 0x40 consumer slice +0x18 class DWORD",
                    "guard_status": "unresolved",
                    "resolution": "unresolved",
                    "unresolved_reason": (
                        f"class DWORD {class_id} is outside the verified FUN_006bd100 gate (1..26) and is "
                        "not the 0x1C weather alias; the smallarm row and consumer branch are not established"),
                }

    def raw_records(ids: set, raw: Dict[str, Any],
                    referenced_by_template_ids: Dict[int, List[int]] = None,
                    field_builder=None) -> Dict[str, Any]:
        records: Dict[str, Any] = {}
        for record_id in sorted(ids):
            entry = {"raw_bytes": raw[str(record_id)],
                     "raw_words": [u32(raw[str(record_id)], offset)
                                   for offset in range(0, len(raw[str(record_id)]) - 3, 4)]}
            if field_builder is not None:
                entry["source_fields"] = field_builder(raw[str(record_id)])
            if referenced_by_template_ids is not None:
                entry["referenced_by_template_ids"] = sorted(
                    referenced_by_template_ids.get(record_id, []))
            records[str(record_id)] = entry
        return records

    pool_catalog: Dict[str, Any] = {}
    if pool_refs:
        candidate_edge_by_key = {(edge["parent_pool_id"], edge["candidate_index"]): edge
                                 for edge in pool_candidate_edges}
        for pool_id in sorted(reachable_pool_ids):
            raw = pool_bytes[str(pool_id)]
            candidates = []
            for candidate in _active_pool_candidates(raw, layout):
                offset = layout["pool_candidate_offset"] + candidate["candidate_index"] * layout["pool_candidate_stride"]
                edge = candidate_edge_by_key.get((pool_id, candidate["candidate_index"]))
                candidates.append({**candidate,
                                   "candidate_offset_bytes": offset,
                                   "raw_bytes": raw[offset:offset + layout["pool_candidate_stride"]],
                                   "reference_resolution": edge["resolution"] if edge else None,
                                   "reference_unresolved_reason": edge["unresolved_reason"] if edge else None,
                                   "remaining_fields_status": "opaque"})
            termination = None
            stop_index = len(candidates)
            if stop_index < layout["pool_candidate_count"]:
                offset = (layout["pool_candidate_offset"]
                          + stop_index * layout["pool_candidate_stride"])
                termination = {
                    "candidate_index": stop_index,
                    "candidate_offset_bytes": offset,
                    "raw_bytes": raw[offset:offset + layout["pool_candidate_stride"]],
                    "semantics": "child_type 0 terminates the native candidate scan; later "
                                 "candidates are not consumed and are not emitted as references",
                }
            pool_catalog[str(pool_id)] = {"raw_bytes": raw, "active_candidates": candidates,
                                          "candidate_scan_termination": termination,
                                          "record_identity_domain": "CMBS type_tag_3_pool_index",
                                          "source_fields": _pool_source_fields(raw, title, layout),
                                          "status": "source_captured_not_host_mapped"}

    source_weapon40_catalog = raw_records(
        definition_40_ids, definition_40_bytes,
        field_builder=lambda raw: _definition_40_source_fields(raw, title, layout))
    source_ammo_packet_requests: List[Dict[str, Any]] = []
    template_ids_by_definition40: Dict[int, List[int]] = {}
    for template_id, template in templates.items():
        template_ids_by_definition40.setdefault(template["weapon_definition_40_id"], []).append(int(template_id))
    for definition_id, entry in source_weapon40_catalog.items():
        raw = entry["raw_bytes"]
        request_pairs = native_ammo_packet_requests(raw)
        entry["native_ammo_packet_requests"] = request_pairs
        entry["native_consumer"] = {
            "program": layout["program"],
            "function": "FUN_006a2c10" if title == "CMSF2" else "FUN_006aa820",
            "slice_base_expression": (
                f"0x{layout['definition_40_consumer_slice_base']:08X} + {definition_id} * "
                f"0x{layout['definition_40_stride']:02X}"),
            "pair_offsets": "(0,4), (8,12), (16,20); at most three, stop when signed count < 1",
            "callee": ("FUN_006b3fa0 -> Packet_SoldierAmmo path" if title == "CMSF2"
                       else "FUN_006bc010 -> Packet_SoldierAmmo path"),
            "runtime_scaling": ("count * faction_scale + 0.25, then integer conversion; faction "
                                "context required" if title == "CMSF2" else
                                "count * faction_scale + DAT_00BAEA18, then integer conversion; "
                                "faction context required"),
        }
        entry["source_template_ids"] = sorted(template_ids_by_definition40.get(int(definition_id), []))
        for template_id in entry["source_template_ids"]:
            for request in request_pairs:
                source_ammo_packet_requests.append({
                    "source_template_id": template_id,
                    "source_weapon_definition_40_id": int(definition_id),
                    "source_slice_address": hex(layout["definition_40_consumer_slice_base"] + int(definition_id) * 0x40),
                    **request,
                    "source_packet_identity_domain": f"{title} Packet_SoldierAmmo packet_id",
                    "host_packet_id_mapping": "UNMAPPED",
                    "status": "native_packet_request_captured",
                })

    host_ammo_packet_requests: List[Dict[str, Any]] = []
    host_weapon40_catalog: Dict[str, Any] = {}
    if host_equipment_snapshot is not None:
        if host_equipment_snapshot.get("program") != "/CM Shock Force 2.exe":
            raise ValueError("host equipment snapshot targets the wrong program")
        host_definitions = host_equipment_snapshot.get("referenced_slices", {})
        host_template_refs = host_equipment_snapshot.get("template_weapon_definition_40_ids", {})
        host_template_ids_by_definition: Dict[int, List[int]] = {}
        for template_id, definition_id in host_template_refs.items():
            host_template_ids_by_definition.setdefault(int(definition_id), []).append(int(template_id))
        for definition_id, raw_entry in host_definitions.items():
            raw = raw_entry.get("raw_bytes") if isinstance(raw_entry, dict) else raw_entry
            if not isinstance(raw, list) or len(raw) != 0x40:
                raise ValueError(f"host 0x40 consumer slice {definition_id} is not exact")
            request_pairs = native_ammo_packet_requests(raw)
            host_weapon40_catalog[str(definition_id)] = {
                "host_weapon_definition_40_id": int(definition_id),
                "host_slice_address": hex(int(host_equipment_snapshot["weapon_definition_40_consumer_slice_base"], 16)
                                           + int(definition_id) * 0x40),
                "host_template_ids": sorted(host_template_ids_by_definition.get(int(definition_id), [])),
                "native_ammo_packet_requests": request_pairs,
                "native_consumer": {
                    "program": "/CM Shock Force 2.exe",
                    "function": "FUN_006a2c10",
                    "pair_offsets": "(0,4), (8,12), (16,20); at most three, stop when signed count < 1",
                    "callee": "FUN_006b3fa0 -> Packet_SoldierAmmo path",
                    "runtime_scaling": "count * faction_scale + 0.25, then integer conversion; faction context required",
                },
                "source_packet_mapping": "UNMAPPED; numeric index equality is not a cross-title identity",
            }
            for template_id in host_weapon40_catalog[str(definition_id)]["host_template_ids"]:
                for request in request_pairs:
                    host_ammo_packet_requests.append({
                        "host_template_id": template_id,
                        "host_weapon_definition_40_id": int(definition_id),
                        "host_slice_address": host_weapon40_catalog[str(definition_id)]["host_slice_address"],
                        **request,
                        "host_packet_identity_domain": "CMSF2 Packet_SoldierAmmo packet_id",
                        "source_packet_mapping": "UNMAPPED",
                        "status": "host_native_packet_request_captured",
                    })

    host_smallarm_catalog: Dict[str, Any] = {}
    if title == "CMBS" and host_smallarm_snapshot is not None:
        if host_smallarm_snapshot.get("program") != "/CM Shock Force 2.exe":
            raise ValueError("host smallarm snapshot targets the wrong program")
        host_rows = host_smallarm_snapshot.get("records", {})
        for record_id in host_smallarm_snapshot.get("reachable_ids_from_catalog", []):
            raw = host_rows.get(str(record_id))
            if not isinstance(raw, list) or len(raw) != 0x1CC:
                raise ValueError(f"host smallarm row {record_id} is not an exact 0x1CC-byte slice")
            host_smallarm_catalog[str(record_id)] = {
                "host_record_index": record_id,
                "host_identity_domain": "CMSF2 smallarm table index",
                "native_record_base": hex(int(host_smallarm_snapshot["table_base"], 16) + record_id * 0x1CC),
                "stride_bytes": 0x1CC,
                "raw_bytes": raw,
                "native_consumed_fields": {
                    "float_at_plus_0": "FUN_006338B0/FUN_00633C60 threshold check; FUN_00702E70/FUN_006D5540 kind=1 aggregation",
                    "other_fields": "FUN_005BC190 consumes further row fields; not field-mapped to CMBS",
                },
                "source_mapping": "UNMAPPED; numeric index is not a cross-title identity",
                "status": "host_native_capture_only",
            }

    for edge in closure["edges"]:
        resolution = edge["resolution"]
        if resolution == "formation_row_resolved":
            edge["capture_status"] = "source_formation_row_present_in_input"
        elif resolution.startswith("capture_required_"):
            edge["capture_status"] = "exact_source_slice_present_in_snapshot"
        else:
            edge["capture_status"] = "not_captured_no_verified_source_path"
    closure["capture_validation"] = (
        "every capture_required edge was resolved to an exact-length source slice in the supplied "
        "snapshot before this document was produced; unresolved edges carry no source row")

    return {
        "schema": "cmx2-aio-infantry-reachable/v4" if title == "CMBS" and pool_refs else "cmx2-aio-infantry-reachable/v3",
        "source_title": title,
        "source_version": next((f.get("source_version") for f in formations if f.get("source_version")), "unknown"),
        "scope": {
            "source_formations": len(formations),
            "formation_references": len(source_refs),
            "type_tag_5_squad_ids": len(squad_ids),
            "type_tag_6_direct_team_ids": len({int(ref["target_id"]) for ref in source_refs if ref["type_tag"] == 6}),
            "type_tag_3_pool_references": len(pool_refs),
            "reachable_type_tag_3_pool_ids": len(pool_catalog),
            "reachable_team_ids": len(team_ids),
            "team_template_links": len(template_refs),
            "reachable_soldier_template_ids": len(reachable_template_ids),
            "reachable_profile_definition_ids": len(profile_ids),
            "reachable_weapon_definition_38_ids": len(definition_38_ids),
            "reachable_weapon_definition_40_ids": len(definition_40_ids),
            "source_reference_edges": closure["edge_count"],
            "resolved_sub_formation_references": closure["resolved_formation_edges"],
            "unresolved_source_references": len(closure["unresolved_edges"]),
            "unresolved_source_references_by_type_tag": closure["unresolved_counts_by_type_tag"],
            "shared_sub_formation_targets": len(closure["shared_sub_formation_references"]),
            "sub_formation_cycle_witnesses": len(closure["cycle_witnesses"]),
            "type_tag_3_pool_candidate_edges": len(pool_candidate_edges),
            "type_tag_3_pool_unresolved_candidate_edges": sum(
                1 for edge in pool_candidate_edges if edge["resolution"] == "unresolved"),
            "type_tag_3_pool_cycle_witnesses": len(pool_cycle_witnesses),
            **({"reachable_source_smallarm_ids": len(smallarm_refs)} if title == "CMBS" else {}),
            **({"reachable_host_smallarm_ids": len(host_smallarm_catalog)} if title == "CMBS" and host_smallarm_snapshot is not None else {}),
            "coverage": (
                "Source-reference closure enumerates every active normalized formation sub-unit slot "
                "from every supplied row as a conservative flat root set; type_tag 2 edges are validated "
                "within that same formation-row domain, with shared owners and DFS cycle witnesses "
                "reported (no recursive owner path is claimed). type_tag 3 CMBS pools are followed "
                "recursively with every pool candidate preserved; type_tag 5/6 leaves continue through "
                "squad/team/template/profile/definition/smallarm capture. Tags without a verified capture "
                "path stay in source_reference_closure.unresolved_edges with owner/slot coordinates. "
                "Candidate payload fields, native table capacities, unreferenced rows and host identity "
                "mapping remain unknown; no host unit mapping is claimed."
                if pool_refs else
                "Source-reference closure enumerates every active normalized formation sub-unit slot "
                "from every supplied row as a conservative flat root set; type_tag 2 edges are validated "
                "within that same formation-row domain, with shared owners and DFS cycle witnesses "
                "reported (no recursive owner path is claimed). type_tag 5/6 leaves continue through the "
                "captured squad/team/template chain. Tags without a verified capture path stay in "
                "source_reference_closure.unresolved_edges; native table capacities, unreferenced rows "
                "and host identity mapping remain unknown."),
        },
        "native_consumers": {**layout["native_consumers"],
                             "index_bounds": "observed reachable IDs only; native table capacities and maximum valid indices are not established"},
        "source_field_inventory": {
            "schema": MEMORY_SOURCE_FIELDS_SCHEMA,
            "extractor": ("export_infantry_reachable.py; field entries and byte accounting are built "
                          "with parser_cmbs._field_entry/_build_field_accounting"),
            "scope": (
                "Every captured source record listed under memory_layout carries its own "
                "`source_fields` inventory: slice-relative decoded fields plus explicit "
                "unknown/overlap spans and byte accounting. Offsets name a live memory slice, never "
                "a PE file offset. Definition-38 and definition-40 entries are consumer-address "
                "slices, not proven complete row bases or capacities. Only reachable captured "
                "source records are inventoried (host captures are excluded and untouched); native "
                "table capacities, unreferenced rows and bytes outside any captured consumer slice "
                "remain UNKNOWN/out-of-capture."),
            "record_counts": {
                "squads": len(squads),
                "teams": len(teams),
                "soldier_template_consumer_slices": len(templates),
                "profile_definition_rows": len(profile_ids),
                "weapon_definition_38_consumer_slices": len(definition_38_ids),
                "weapon_definition_40_consumer_slices": len(definition_40_ids),
                **({"type_tag_3_variant_pools": len(pool_catalog)} if pool_refs else {}),
                **({"source_smallarm_records": len(smallarm_refs)} if title == "CMBS" else {}),
            },
            "host_capture_scope": (
                "host_smallarm_records and host_weapon_definition_40_consumer_slices are host captures "
                "and carry no source_fields inventory; numeric index equality is not a cross-title "
                "identity and no source-host field equality is asserted"),
        },
        "memory_layout": {
            "program": layout["program"],
            "squads": {"base": hex(layout["squad_base"]), "stride": layout["squad_stride"], "referenced_records": squads},
            "teams": {"base": hex(layout["team_base"]), "stride": layout["team_stride"], "referenced_records": teams},
            "soldier_template_consumer_slices": {"consumer_slice_base": hex(layout["template_base"]),
                                                   "template_index_stride": layout["template_stride"],
                                                   "slice_semantics": "0x18-byte source-indexed slice; completeness as a native structure is not proven",
                                                   "referenced_slices": templates},
            "profile_definition_rows": {"row_base": hex(layout["profile_base"]), "row_stride": layout["profile_stride"],
                                        "row_start_evidence": "native consumer computes base + profile_index * 0x3C4 and passes that address to the profile consumer",
                                        "index_domain": "profile_definition_index",
                                        "referenced_rows": raw_records(
                                            profile_ids, profile_bytes, template_ids_by_profile,
                                            field_builder=lambda raw: _profile_definition_source_fields(
                                                raw, title, layout))},
            "weapon_definition_38_consumer_slices": {"consumer_slice_base": hex(layout["definition_38_consumer_slice_base"]),
                                                       "index_stride": layout["definition_38_stride"],
                                                       "slice_semantics": "raw consumer-address slice only; row-start/completeness and semantic domain name are unverified; the per-record `source_fields` block records which consumer-observed offsets this tool decodes (none are claimed for titles without that evidence)",
                                                       "index_domain": "weapon_definition_38_id",
                                                       "referenced_slices": raw_records(
                                                           definition_38_ids, definition_38_bytes,
                                                           template_ids_by_definition_38,
                                                           field_builder=lambda raw: _definition_38_source_fields(
                                                               raw, title, layout))},
            "weapon_definition_40_consumer_slices": {"consumer_slice_base": hex(layout["definition_40_consumer_slice_base"]),
                                                       "index_stride": layout["definition_40_stride"],
                                                       "slice_semantics": "raw consumer-address slice; the per-record `source_fields` block records the title-scoped decode (ammo packet ID/count pairs at offsets 0/4, 8/12, 16/20 with the signed-count stop, the separate class DWORD at +0x18, and for CMBS the selector DWORD at +0x34); bytes not listed there are UNKNOWN",
                                                       "index_domain": "weapon_definition_40_id",
                                                        "referenced_slices": source_weapon40_catalog},
            **({"source_smallarm_records": {"table_base": hex(layout["smallarm_base"]),
                                               "row_stride": layout["smallarm_stride"],
                                               "index_derivation": "only class DWORDs reached through current templates' +0x0C -> 0x40 slice +0x18; special 0x1C may resolve to 0x0F in FUN_006bd420",
                                               "records": smallarm_refs}} if title == "CMBS" else {}),
            **({"host_smallarm_records": {"table_base": host_smallarm_snapshot["table_base"],
                                             "row_stride": 0x1CC,
                                             "consumer_scope": "CMSF2 ids reached from current cmsf2 reachable infantry catalog; no source mapping inferred",
                                             "records": host_smallarm_catalog}}
               if title == "CMBS" and host_smallarm_snapshot is not None else {}),
            **({"host_weapon_definition_40_consumer_slices": {
                    "program": host_equipment_snapshot["program"],
                    "consumer_slice_base": host_equipment_snapshot["weapon_definition_40_consumer_slice_base"],
                    "index_stride": host_equipment_snapshot["weapon_definition_40_index_stride"],
                    "index_domain": "CMSF2 weapon_definition_40_id",
                    "referenced_slices": host_weapon40_catalog,
                }} if host_equipment_snapshot is not None else {}),
            **({"type_tag_3_variant_pools": {"base": hex(layout["pool_base"]), "stride": layout["pool_stride"],
                                               "candidate_stride": layout["pool_candidate_stride"],
                                               "candidate_count_max": layout["pool_candidate_count"],
                                               "cycle_witnesses": pool_cycle_witnesses,
                                               "cycle_witness_semantics": "directed DFS back-edge witnesses; not an exhaustive simple-cycle enumeration",
                                               "candidate_scan_coordinates": {
                                                   "pool_table_base": hex(layout["pool_base"]),
                                                   "pool_row_stride_bytes": layout["pool_stride"],
                                                   "candidate_offset_bytes": layout["pool_candidate_offset"],
                                                   "candidate_stride_bytes": layout["pool_candidate_stride"],
                                                   "candidate_scan_bound": layout["pool_candidate_count"],
                                                   "stop_condition": "child_type 0 terminates; later candidates are not consumed",
                                               },
                                               "shared_nested_parents": [
                                                   {"target_pool_id": target_pool_id,
                                                    "parent_references": parents}
                                                   for target_pool_id, parents in sorted(pool_parents.items())
                                                   if len(parents) > 1],
                                               "records": pool_catalog}} if pool_refs else {}),
        },
        "formation_references": source_refs,
        "source_reference_closure": closure,
        "type_tag_3_pool_references": pool_refs,
        "type_tag_3_pool_candidate_references": pool_candidate_edges,
        "type_tag_3_pool_edges": pool_edges,
        "team_template_references": template_refs,
        **({"equipment_dependencies": {
                "source_ammo_packet_requests": source_ammo_packet_requests,
                "host_ammo_packet_requests": host_ammo_packet_requests,
                "cross_title_packet_id_mapping": "UNMAPPED",
                "evidence": {
                    "source_program": "/cmbs_unpacked.exe",
                    "source_loader": "FUN_006aa820 -> FUN_006bc010",
                    "host_program": "/CM Shock Force 2.exe",
                    "host_loader": "FUN_006a2c10 -> FUN_006b3fa0",
                    "interpretation": "both loaders consume three (packet_id, base_count) pairs at byte offsets 0/4, 8/12, 16/20; scaling differs and packet IDs remain title-local",
                },
            }} if title == "CMBS" else {}),
    }


def main() -> None:
    default_db = Path(__file__).resolve().parent.parent / "db"
    default_analysis = Path(__file__).resolve().parent.parent / "analysis"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--title", choices=sorted(NATIVE_LAYOUTS), default="CMSF2")
    parser.add_argument("--formations", type=Path)
    parser.add_argument("--memory-snapshot", type=Path)
    parser.add_argument("--live-ghidra", action="store_true",
                        help="Read only currently reachable records from the local Ghidra read_memory bridge")
    parser.add_argument("--include-template-pools", action="store_true",
                        help="Required for CMBS live capture when any supplied formation has an active "
                             "type_tag 3 pool reference: capture then includes the referenced pool rows "
                             "and pool-reachable infantry slices. Without it the command refuses before "
                             "any read or snapshot write; it does not auto-enable pool capture and never "
                             "writes a partial snapshot. Offline export still requires the referenced pool "
                             "slices to exist in the snapshot.")
    parser.add_argument("--host-infantry-catalog", type=Path,
                        help="For CMBS exports, also capture only host smallarm rows reachable through this CMSF2 catalog")
    parser.add_argument("--ghidra-url", default="http://127.0.0.1:8089",
                        help="Local Ghidra bridge URL (default: http://127.0.0.1:8089)")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    title = args.title.upper()
    formations_path = args.formations or (default_db / "formations" / f"{title.lower()}.json")
    snapshot_path = args.memory_snapshot or (default_analysis / f"porting_wave3_{title.lower()}_memory.json")
    output_path = args.output or (default_analysis / f"porting_wave3_{title.lower()}_reachable_neutral.json")
    if args.live_ghidra:
        source_formations = load_json(formations_path)
        snapshot = capture_reachable_memory(source_formations, args.ghidra_url, title,
                                            include_template_pools=args.include_template_pools,
                                            host_infantry_catalog=args.host_infantry_catalog)
        snapshot_path.parent.mkdir(parents=True, exist_ok=True)
        with snapshot_path.open("w", encoding="utf-8") as stream:
            json.dump(snapshot, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
    result = export(formations_path, snapshot_path, title)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as stream:
        json.dump(result, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    print(f"Exported reachable {title} infantry definitions: {output_path}")
    print(json.dumps(result["scope"], ensure_ascii=False))


if __name__ == "__main__":
    main()
