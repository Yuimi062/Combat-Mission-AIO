#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Canonical CMBS source records for the static tables referenced by vehicles.

Three title-local tables are reached from proven vehicle-row fields:

* ``CMBS.vehicle_class_record`` -- base 0x00B92F24, stride 0x2C, indexed by
  vehicle ``+0x0204``.  Only ``record+0x00`` is consumer-proven (source
  FUN_00784E20: ``IMUL EAX,dword ptr [EAX + 0x204],0x2C`` at 0x00785039, then
  ``CMP dword ptr [EAX + 0x00B92F24],0x2`` at 0x00785040; the other captured
  source sites read the same dword with MOV or compare it against a small
  constant (0 or 2)).
* ``CMBS.vehicle_fx_factor`` -- base 0x00B94B44, stride 0x0C, indexed by
  vehicle ``+0x023C``.  ``record+0x00`` (view A for FUN_00786AD0 at
  0x0078772A) and ``record+0x04`` (view B for FUN_0077DBF0 at 0x0077DC75) are
  consumer-read as f32.
* ``CMBS.vehicle_fx_record`` -- base 0x00B7D4AC, stride 0x3C, indexed by
  vehicle ``+0x024C`` (idle) and ``+0x0250`` (move).  ``record+0x00`` is
  consumer-read as f32 by FUN_0078EF90 (0x0078F0BB) and compared against a
  squared distance; ``record+0x0C`` is the NUL-terminated printable label.

Only the *referenced* row indices found in the supplied raw vehicle rows are
read, each at its full stride, and each row is emitted once with every
referencing vehicle field preserved.  A reference value of 0 is a legal row
member and is emitted: no zero value is treated as missing.  Unreferenced
rows, table tails and a table "capacity" are never inferred; the earlier
46-record class-table read and the 15-name FX capture window are capture
extents, not bounds.

This module reads only those rows from the PE through ``MiniPE``'s
section-backed range check.  It does not read the whole image, does not read
a process, and produces no host row, host index, host name mapping or other
host-side value.  Fields without a captured consumer (the class-record tail,
the FX-factor third dword, the FX-record ``+0x04``/``+0x08`` dwords and every
byte after a label's terminator) stay UNKNOWN in the canonical byte
accounting.

Each emitted row publishes the canonical reference envelope the other CMBS
source domains use::

    {"identity_domain": ..., "target_rows": [], "target_rows_note": ...,
     "referenced_by": [<vehicle-field referrer edge>, ...]}

The real inbound edges stay in ``referenced_by`` (each keeps its producer
keys and the shared ``parent_kind`` / ``field`` / ``field_offset`` aliases).
No captured consumer reads a reference out of these rows, so ``target_rows``
is empty because the evidence probes none, not because the row has no
dependents.  ``identity_domain`` is the same title-local domain string the
vehicle field references already use, so one generic walker joins the
vehicle ``target_rows`` to these rows without a second identity label.

Parser wiring (owner: ``parser_cmbs.py``)
-----------------------------------------
``parse_cmbs_sources`` already::

    from source_vehicle_tables import extract_records as extract_vehicle_table_records
    vehicle_tables = extract_vehicle_table_records(pe, raw_vehicles)
    field_records.extend(vehicle_tables["records"])
    _attach_vehicle_table_references(
        field_records, vehicle_tables["records"], vehicle_tables["metadata"])

and, after ``source_fields_document`` is built, updates its ``row_layouts``
with ``vehicle_tables["row_layouts"]`` and stores ``vehicle_tables["metadata"]``.
The linkage layer only completes missing envelope keys and resolves the
vehicle side; it never re-shapes ``referenced_by``.  The three entity types
are declared in ``SOURCE_FIELD_DOMAIN_ORDER`` directly after ``"vehicle"``.
"""

from __future__ import annotations

import struct
from typing import Any, Dict, List, Optional, Tuple

SCHEMA = "aio.vehicle-table-source-records/v1"
EXTRACTOR = "source_vehicle_tables.py"

# ---------------------------------------------------------------------------
# Vehicle row fields that reference the tables
# ---------------------------------------------------------------------------

VEHICLE_CLASS_INDEX_OFFSET = 0x0204
VEHICLE_FX_FACTOR_INDEX_OFFSET = 0x023C
VEHICLE_FX_IDLE_INDEX_OFFSET = 0x024C
VEHICLE_FX_MOVE_INDEX_OFFSET = 0x0250

# Smallest row image that carries all four referenced dwords.
VEHICLE_MIN_REFERENCE_SIZE = VEHICLE_FX_MOVE_INDEX_OFFSET + 4

VEHICLE_CLASS_INDEX_FIELD = f"class_record_index[+0x{VEHICLE_CLASS_INDEX_OFFSET:04X}]"
VEHICLE_FX_FACTOR_INDEX_FIELD = f"fx_factor_index[+0x{VEHICLE_FX_FACTOR_INDEX_OFFSET:04X}]"
VEHICLE_FX_IDLE_INDEX_FIELD = f"fx_loop_idle_index[+0x{VEHICLE_FX_IDLE_INDEX_OFFSET:04X}]"
VEHICLE_FX_MOVE_INDEX_FIELD = f"fx_loop_move_index[+0x{VEHICLE_FX_MOVE_INDEX_OFFSET:04X}]"

# ---------------------------------------------------------------------------
# Table geometry proven by the consumers
# ---------------------------------------------------------------------------

CLASS_ENTITY_TYPE = "vehicle_class_record"
CLASS_TABLE_VA = 0x00B92F24
CLASS_STRIDE = 0x2C
CLASS_CONSUMED_OFFSET = 0x00
CLASS_MEASURED_TAIL_NOTE = (
    "record+0x04 u32, record+0x08 u32, record+0x0C 24-byte inline printable "
    "label and record+0x24/+0x28 u32 are measured positions in the captured "
    "read; no captured consumer reads them, so they stay UNKNOWN and no "
    "business name is assigned")
CLASS_LEGACY_READ_EXTENT_RECORDS = 46

FX_FACTOR_ENTITY_TYPE = "vehicle_fx_factor"
FX_FACTOR_TABLE_VA = 0x00B94B44
FX_FACTOR_STRIDE = 0x0C
FX_FACTOR_VIEW_A_OFFSET = 0x00
FX_FACTOR_VIEW_B_OFFSET = 0x04

FX_RECORD_ENTITY_TYPE = "vehicle_fx_record"
FX_RECORD_TABLE_VA = 0x00B7D4AC
FX_RECORD_STRIDE = 0x3C
FX_RECORD_CONSUMED_OFFSET = 0x00
FX_RECORD_NAME_OFFSET = 0x0C

ENTITY_TYPES = (CLASS_ENTITY_TYPE, FX_FACTOR_ENTITY_TYPE, FX_RECORD_ENTITY_TYPE)

TARGET_DOMAINS = {
    CLASS_ENTITY_TYPE: "CMBS.vehicle_class_record",
    FX_FACTOR_ENTITY_TYPE: "CMBS.vehicle_fx_factor",
    FX_RECORD_ENTITY_TYPE: "CMBS.vehicle_fx_record",
}

MAPPING_STATUS = "TITLE_LOCAL_INDEX_NO_HOST_CROSSWALK"

# ---------------------------------------------------------------------------
# Consumer evidence
# ---------------------------------------------------------------------------

CLASS_CONSUMER_NOTE = (
    "source FUN_00784E20 reads vehicle+0x0204 at 0x00785039 "
    "(IMUL EAX,dword ptr [EAX + 0x204],0x2C) and consumes record+0x00 at "
    "0x00785040 (CMP dword ptr [EAX + 0x00B92F24],0x2). The other captured "
    "source sites read the same dword with MOV or compare it against 0 or 2 "
    "(005bba70/007cc55f/007e239d/00509baa/00509bba/005098a4 "
    "MOV, 005098b2/007cc507 CMP 0/2). Only +0x00 is consumer-proven; the "
    "cross-title value is a plain numeric copy in vehicle_row_crosswalk and "
    "that host conversion is not performed or emitted here.")

FX_FACTOR_CONSUMER_NOTE = (
    "view A (record+0x00): FUN_00786AD0 at 0x0078772A "
    "MOVSS XMM0,dword ptr [EAX*0x4 + 0x00B94B44] after the vehicle+0x023C "
    "index and LEA EAX,[EAX + EAX*0x2], multiplied into the product at "
    "0x00787726/0x00787736. View B (record+0x04): FUN_0077DBF0 at 0x0077DC75 "
    "MULSS XMM1,dword ptr [EAX*0x4 + 0x00B94B48] after the same index form, "
    "multiplied with the row float at +0x0234 (0x0077DC6D) and added to the "
    "accumulator at obj+0x01F4 (0x0077DC7E). The factor's physical label is "
    "not established. The 0..3 value domain measured over the 89 source rows "
    "is not a table capacity, and index 4+ is not claimed.")

FX_RECORD_CONSUMER_NOTE = (
    "FUN_0078EF90 selects the record index from vehicle+0x024C for mode 0 "
    "(0x0078F090) and vehicle+0x0250 for mode 1 (0x0078F0A3), forms "
    "index*0x3C (SHL EAX,0x4 at 0x0078F0B6, SUB EAX,EDX at 0x0078F0B9) and "
    "reads record+0x00 as f32 at 0x0078F0BB "
    "(MOVSS XMM0,dword ptr [EAX*0x4 + 0x00B7D4AC]); the captured consumer "
    "compares it against a squared distance. The physical quantity beyond "
    "that comparison is not established. The label at record+0x0C is used "
    "only as cross-title identity evidence: the two titles order the records "
    "differently, so a correspondence must be keyed by the label and never "
    "by the same numeric id.")

NATIVE_EVIDENCE = {
    CLASS_ENTITY_TYPE: {
        "reference_field": f"vehicle +0x{VEHICLE_CLASS_INDEX_OFFSET:04X}",
        "index_instruction": (
            "0x00785039 IMUL EAX,dword ptr [EAX + 0x204],0x2C (FUN_00784E20)"),
        "table_read_instruction": (
            "0x00785040 CMP dword ptr [EAX + 0x00B92F24],0x2 (FUN_00784E20)"),
        "other_source_consumer_sites": [
            "005bba70 MOV EAX,[rec+0]",
            "007cc507 CMP [rec+0],2",
            "007cc55f MOV EAX,[rec+0]",
            "007e239d MOV EAX,[rec+0]",
            "00509baa MOV ESI,[rec+0]",
            "00509bba MOV EDI,[rec+0]",
            "005098a4 MOV ESI,[rec+0]",
            "005098b2 CMP [rec+0],0",
        ],
        "consumed_offsets": ["+0x00"],
        "host_conversion_note": (
            "host 0x00B8BED4 with the same stride holds identical record+0x00 "
            "bytes over the captured extent; the conversion belongs to "
            "vehicle_row_crosswalk and is not written into any source record"),
    },
    FX_FACTOR_ENTITY_TYPE: {
        "reference_field": f"vehicle +0x{VEHICLE_FX_FACTOR_INDEX_OFFSET:04X}",
        "view_a_site": (
            "0x0078772A MOVSS XMM0,dword ptr [EAX*0x4 + 0x00B94B44] "
            "(FUN_00786AD0)"),
        "view_b_site": (
            "0x0077DC75 MULSS XMM1,dword ptr [EAX*0x4 + 0x00B94B48] "
            "(FUN_0077DBF0)"),
        "index_form": (
            "MOV EAX,dword ptr [row+0x23C]; LEA EAX,[EAX + EAX*0x2]; "
            "scale 4 => offset index*0x0C"),
        "consumed_offsets": ["+0x00", "+0x04"],
        "capacity_note": (
            "indices 0..3 are the measured value domain over the 89 source "
            "rows; they are not a proven table bound"),
    },
    FX_RECORD_ENTITY_TYPE: {
        "reference_fields": [
            f"vehicle +0x{VEHICLE_FX_IDLE_INDEX_OFFSET:04X} (idle)",
            f"vehicle +0x{VEHICLE_FX_MOVE_INDEX_OFFSET:04X} (move)",
        ],
        "selector_sites": [
            "0x0078F090 MOV EDX,dword ptr [EAX + 0x24C] (mode 0)",
            "0x0078F0A3 MOV EDX,dword ptr [EAX + 0x250] (mode 1)",
        ],
        "record_read_site": (
            "0x0078F0B6 SHL EAX,0x4 / 0x0078F0B9 SUB EAX,EDX / "
            "0x0078F0BB MOVSS XMM0,dword ptr [EAX*0x4 + 0x00B7D4AC]"),
        "consumed_offsets": ["+0x00"],
        "name_offset": FX_RECORD_NAME_OFFSET,
        "cross_title_note": (
            "host 0x00B2CE5C holds the same table with a different record "
            "order; the host side inserts records the source table does not "
            "have (host-only indices 3, 4, 16..23). No host index is emitted "
            "and no host name mapping is written into the source record"),
    },
    "evidence_files": [
        "aio/.tmp/Wave30-20261106/mobility-gaps/table_2c_full.json",
        "aio/.tmp/Wave30-20261106/mobility-gaps/raw_instruction_windows.json",
        "aio/.tmp/Wave30-20261106/adjacent-fields/REPORT.md",
        "aio/.tmp/Wave30-20261106/adjacent-fields/raw_disasm_src_786ad0_tbl.json",
        "aio/.tmp/Wave30-20261106/adjacent-fields/raw_disasm_src_77dbf0_tbl.json",
        "aio/.tmp/Wave30-20261106/adjacent-fields/raw_disasm_src_78ef90_selector.json",
        "aio/.tmp/Wave30-20261106/adjacent-fields/raw_mem_src_fx_tbl_full.json",
        "aio/.tmp/Wave30-20261106/adjacent-fields/raw_mem_src_tbl_B94B48_180.json",
    ],
}

SCOPE_LIMITS = [
    "No host row, host table, host index, host name mapping or other host-side "
    "value is read or written into a source record.",
    "Only the table indices actually referenced by the supplied raw vehicle "
    "rows are read; unreferenced rows and any table tail are neither read nor "
    "emitted.",
    "A reference value of 0 is a legal row index and is emitted; no zero value "
    "is treated as a missing field.",
    "The 46-record class-table read and the 15-name FX capture window are "
    "capture extents, not capacities; no native table capacity is claimed.",
    "The FX record label is emitted with its observed NUL terminator as its "
    "width; no fixed 36-byte or 48-byte field width is claimed.",
    "Class record bytes +0x04..+0x2B, the FX factor dword at +0x08 and the FX "
    "record dwords at +0x04/+0x08 have no captured consumer and stay UNKNOWN.",
    "No byte outside an emitted stride is attributed to a record, and every "
    "emitted record keeps the full stride in raw_bytes.",
    "Read-only offline PE access through MiniPE; no running process, no "
    "Ghidra capture, no deployment and no network access.",
]

# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _require_int(value: Any, name: str, *, minimum: Optional[int] = None,
                 maximum: Optional[int] = None) -> int:
    if type(value) is not int:
        raise ValueError(f"{name} must be an int, got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}, got {value}")
    return value


def _parse_va(value: Any, name: str) -> Tuple[int, str]:
    if type(value) is int:
        va = value
    elif isinstance(value, str):
        text = value.strip()
        try:
            va = int(text, 16) if text.lower().startswith("0x") else int(text, 10)
        except ValueError as exc:
            raise ValueError(f"{name} is not an integer address: {value!r}") from exc
    else:
        raise ValueError(
            f"{name} must be an int or address string, got {type(value).__name__}")
    if va < 0:
        raise ValueError(f"{name} must be non-negative, got {value!r}")
    return va, f"0x{va:08X}"


def _normalise_vehicle_rows(raw_vehicles: Any) -> List[Dict[str, Any]]:
    """Validates the supplied raw vehicle rows and keeps their exact bytes.

    Each row must carry ``source_index``, ``raw_va``, ``raw_size`` and the
    hex ``raw_bytes`` of the parser's static image row.  ``raw_offset`` is
    kept when present so a reference edge can point back at the same file
    position the row record uses.
    """
    if isinstance(raw_vehicles, (str, bytes, dict)) or raw_vehicles is None:
        raise ValueError("raw_vehicles must be a list of raw CMBS vehicle records")
    try:
        items = list(raw_vehicles)
    except TypeError as exc:
        raise ValueError(
            "raw_vehicles must be a list of raw CMBS vehicle records") from exc

    rows: List[Dict[str, Any]] = []
    seen = set()
    for position, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValueError(f"raw_vehicles[{position}] must be a dict")
        entity_type = item.get("entity_type")
        if entity_type is not None and entity_type != "vehicle":
            raise ValueError(
                f"raw_vehicles[{position}].entity_type must be 'vehicle', "
                f"got {entity_type!r}")
        source_index = _require_int(
            item.get("source_index"), f"raw_vehicles[{position}].source_index",
            minimum=0)
        if source_index in seen:
            raise ValueError(
                f"raw_vehicles[{position}] repeats source_index {source_index}")
        seen.add(source_index)
        raw_size = _require_int(
            item.get("raw_size"), f"raw_vehicles[{position}].raw_size",
            minimum=VEHICLE_MIN_REFERENCE_SIZE)
        raw_hex = item.get("raw_bytes")
        if not isinstance(raw_hex, str):
            raise ValueError(
                f"raw_vehicles[{position}].raw_bytes must be a hex string")
        try:
            raw_bytes = bytes.fromhex(raw_hex)
        except ValueError as exc:
            raise ValueError(
                f"raw_vehicles[{position}].raw_bytes is not valid hex") from exc
        if len(raw_bytes) != raw_size:
            raise ValueError(
                f"raw_vehicles[{position}].raw_bytes has {len(raw_bytes)} bytes "
                f"but raw_size is {raw_size}")
        if (entity_type == "vehicle"
                and item.get("source_title") is not None
                and item.get("source_title") != "CMBS"):
            raise ValueError(
                f"raw_vehicles[{position}].source_title must be 'CMBS', "
                f"got {item.get('source_title')!r}")
        va, va_hex = _parse_va(
            item.get("raw_va"), f"raw_vehicles[{position}].raw_va")
        raw_offset = item.get("raw_offset")
        if raw_offset is not None:
            raw_offset = _require_int(
                raw_offset, f"raw_vehicles[{position}].raw_offset", minimum=0)
        rows.append({
            "source_index": source_index,
            "raw_va": va,
            "raw_va_hex": va_hex,
            "raw_offset": raw_offset,
            "raw_size": raw_size,
            "raw_bytes": raw_bytes,
        })
    return rows


# ---------------------------------------------------------------------------
# Reference collection
# ---------------------------------------------------------------------------

_REFERENCE_SPECS = (
    {
        "entity_type": CLASS_ENTITY_TYPE,
        "offset": VEHICLE_CLASS_INDEX_OFFSET,
        "field_name": VEHICLE_CLASS_INDEX_FIELD,
        "target_field_offset": CLASS_CONSUMED_OFFSET,
        "role": None,
    },
    {
        "entity_type": FX_FACTOR_ENTITY_TYPE,
        "offset": VEHICLE_FX_FACTOR_INDEX_OFFSET,
        "field_name": VEHICLE_FX_FACTOR_INDEX_FIELD,
        "target_field_offset": FX_FACTOR_VIEW_A_OFFSET,
        "role": None,
    },
    {
        "entity_type": FX_RECORD_ENTITY_TYPE,
        "offset": VEHICLE_FX_IDLE_INDEX_OFFSET,
        "field_name": VEHICLE_FX_IDLE_INDEX_FIELD,
        "target_field_offset": FX_RECORD_CONSUMED_OFFSET,
        "role": "idle",
    },
    {
        "entity_type": FX_RECORD_ENTITY_TYPE,
        "offset": VEHICLE_FX_MOVE_INDEX_OFFSET,
        "field_name": VEHICLE_FX_MOVE_INDEX_FIELD,
        "target_field_offset": FX_RECORD_CONSUMED_OFFSET,
        "role": "move",
    },
)


def _collect_references(
        rows: List[Dict[str, Any]]) -> Dict[str, Dict[int, List[Dict[str, Any]]]]:
    """Collects every vehicle-field edge, keyed by target row index.

    The same target index reached through the idle and move fields stays one
    row with two referrers; nothing is merged by value alone and no index is
    dropped.
    """
    references: Dict[str, Dict[int, List[Dict[str, Any]]]] = {
        entity_type: {} for entity_type in ENTITY_TYPES}
    for row in rows:
        for spec in _REFERENCE_SPECS:
            entity_type = spec["entity_type"]
            value = struct.unpack_from("<I", row["raw_bytes"], spec["offset"])[0]
            edge = {
                # Shared referrer aliases: one generic walker reads a vehicle
                # referrer the same way it reads the ammo/pool families.
                "parent_kind": "vehicle_field",
                "parent_vehicle_index": row["source_index"],
                "field": spec["field_name"],
                "field_offset": spec["offset"],
                "identity_domain": TARGET_DOMAINS[entity_type],
                "vehicle_source_index": row["source_index"],
                "vehicle_raw_va": row["raw_va_hex"],
                "vehicle_raw_offset": row["raw_offset"],
                "source_field": spec["field_name"],
                "source_offset": spec["offset"],
                "source_width": 4,
                "source_raw_hex": row["raw_bytes"][
                    spec["offset"]:spec["offset"] + 4].hex(),
                "source_value": value,
                "target_domain": TARGET_DOMAINS[entity_type],
                "target_field_offset": spec["target_field_offset"],
                "mapping_status": MAPPING_STATUS,
            }
            if spec["role"] is not None:
                edge["selection_mode"] = spec["role"]
            references[entity_type].setdefault(value, []).append(edge)
    for per_index in references.values():
        for edges in per_index.values():
            edges.sort(key=lambda edge: (
                edge["vehicle_source_index"], edge["source_offset"]))
    return references


def _reference_envelope(entity_type: str,
                        referrers: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Builds the canonical reference envelope of one emitted table row.

    ``referenced_by`` keeps the real inbound vehicle-field edges verbatim
    (each already carries the shared ``parent_kind``/``field``/``field_offset``
    aliases).  No captured consumer reads a reference out of this table row,
    so ``target_rows`` is empty because the evidence probes none, not because
    the row has no dependents.
    """
    return {
        "identity_domain": TARGET_DOMAINS[entity_type],
        "target_rows": [],
        "target_rows_note": _DOMAIN_SPECS[entity_type]["outbound_note"],
        "referenced_by": [dict(edge) for edge in referrers],
    }


# ---------------------------------------------------------------------------
# Row reads
# ---------------------------------------------------------------------------


def _read_table_row(pe: Any, base_va: int, index: int,
                    stride: int) -> Dict[str, Any]:
    """Reads one full-stride row only when the range is file-backed."""
    va = base_va + index * stride
    file_offset = pe.va_to_file_offset(va)
    if file_offset is None:
        return {
            "va": va,
            "file_offset": None,
            "raw_bytes": None,
            "reason": "row_not_file_backed",
        }
    try:
        raw_bytes = pe.read_bytes_at_va(va, stride)
    except ValueError as exc:
        return {
            "va": va,
            "file_offset": None,
            "raw_bytes": None,
            "reason": str(exc),
        }
    return {
        "va": va,
        "file_offset": file_offset,
        "raw_bytes": raw_bytes,
        "reason": None,
    }


# ---------------------------------------------------------------------------
# Record builders
# ---------------------------------------------------------------------------


def _build_class_record(read: Dict[str, Any], index: int,
                        referrers: List[Dict[str, Any]]) -> Dict[str, Any]:
    from parser_cmbs import (
        _build_field_accounting,
        _field_entry,
        _source_field_record,
    )

    raw_bytes = read["raw_bytes"]
    value = struct.unpack_from("<I", raw_bytes, CLASS_CONSUMED_OFFSET)[0]
    fields = [
        _field_entry(
            raw_bytes,
            CLASS_CONSUMED_OFFSET,
            4,
            "u32",
            "class_record_u32[+0x00]",
            value,
            "VERIFIED",
            "u32 at record+0x00, the only consumed field. CMBS FUN_00784E20 "
            "computes the row index as vehicle+0x0204 (IMUL EAX,dword ptr "
            "[EAX + 0x204],0x2C at 0x00785039) and reads this dword as CMP "
            "dword ptr [EAX + 0x00B92F24],0x2 at 0x00785040; the other "
            "captured source sites read the same dword with MOV or compare it "
            "against a small constant (0 or 2). The value 0 is a regular "
            "member, not a missing value, "
            "and no business label beyond those comparisons is established",
        )
    ]
    accounting = _build_field_accounting(
        raw_bytes,
        fields,
        span_notes=[
            (0x04, 0x0C,
             "class record +0x04..+0x0B: two measured dwords at +0x04/+0x08; "
             "no captured consumer reads them, so their semantics stay UNKNOWN"),
            (0x0C, 0x24,
             "class record +0x0C..+0x23: 24-byte inline printable label "
             "observed in the captured rows; no captured consumer reads this "
             "string, so it is not decoded and stays UNKNOWN"),
            (0x24, CLASS_STRIDE,
             "class record +0x24..+0x2B: measured tail dwords; no captured "
             "consumer reads them, so their semantics stay UNKNOWN"),
        ],
    )
    note = (
        f"canonical source record for CMBS class-table row {index} at VA "
        f"0x{read['va']:08X} (file offset 0x{read['file_offset']:X}), read at "
        f"the full 0x{CLASS_STRIDE:X} stride; only record+0x00 is "
        f"consumer-proven, every other byte is preserved raw and UNKNOWN; the "
        f"row is emitted once and keeps all {len(referrers)} referencing "
        f"vehicle field(s)")
    record = _source_field_record(
        CLASS_ENTITY_TYPE, index, read["va"], read["file_offset"], raw_bytes,
        accounting, note)
    record["source_references"] = _reference_envelope(
        CLASS_ENTITY_TYPE, referrers)
    return record


def _build_fx_factor_record(read: Dict[str, Any], index: int,
                            referrers: List[Dict[str, Any]]) -> Dict[str, Any]:
    from parser_cmbs import (
        _build_field_accounting,
        _field_entry,
        _finite_float,
        _source_field_record,
    )

    raw_bytes = read["raw_bytes"]
    view_a = struct.unpack_from("<f", raw_bytes, FX_FACTOR_VIEW_A_OFFSET)[0]
    view_b = struct.unpack_from("<f", raw_bytes, FX_FACTOR_VIEW_B_OFFSET)[0]
    fields = [
        _field_entry(
            raw_bytes,
            FX_FACTOR_VIEW_A_OFFSET,
            4,
            "f32",
            "fx_factor_f32[+0x00]",
            _finite_float(view_a),
            "VERIFIED",
            "f32 at record+0x00 (view A). CMBS FUN_00786AD0 reads it at "
            "0x0078772A as MOVSS XMM0,dword ptr [EAX*0x4 + 0x00B94B44] after "
            "the vehicle+0x023C index and LEA EAX,[EAX + EAX*0x2], and "
            "multiplies it into the double-precision product at 0x00787726 / "
            "0x00787736. The factor's physical label is not established; only "
            "this read and multiplication are proven",
        ),
        _field_entry(
            raw_bytes,
            FX_FACTOR_VIEW_B_OFFSET,
            4,
            "f32",
            "fx_factor_f32[+0x04]",
            _finite_float(view_b),
            "VERIFIED",
            "f32 at record+0x04 (view B). CMBS FUN_0077DBF0 reads it at "
            "0x0077DC75 as MULSS XMM1,dword ptr [EAX*0x4 + 0x00B94B48] after "
            "the vehicle+0x023C index and LEA EAX,[EAX + EAX*0x2]; it is "
            "multiplied with the row float at +0x0234 (0x0077DC6D) and the "
            "result is added to the accumulator at obj+0x01F4 (0x0077DC7E). "
            "The factor's physical label is not established",
        ),
    ]
    accounting = _build_field_accounting(
        raw_bytes,
        fields,
        span_notes=[
            (FX_FACTOR_VIEW_B_OFFSET + 4, FX_FACTOR_STRIDE,
             "fx factor record +0x08..+0x0B: measured dword with no captured "
             "consumer; its integer type and meaning stay UNKNOWN"),
        ],
    )
    note = (
        f"canonical source record for CMBS FX-factor row {index} at VA "
        f"0x{read['va']:08X} (file offset 0x{read['file_offset']:X}), read at "
        f"the full 0x{FX_FACTOR_STRIDE:X} stride; record+0x00 and record+0x04 "
        f"are the two consumer-read f32 views, the third dword is raw/UNKNOWN; "
        f"the row is emitted once and keeps all {len(referrers)} referencing "
        f"vehicle field(s)")
    record = _source_field_record(
        FX_FACTOR_ENTITY_TYPE, index, read["va"], read["file_offset"],
        raw_bytes, accounting, note)
    record["source_references"] = _reference_envelope(
        FX_FACTOR_ENTITY_TYPE, referrers)
    return record


def _fx_record_name(raw_bytes: bytes) -> Tuple[Optional[str], int, str]:
    """Returns (value, width, note) for the label at record+0x0C.

    The width is the observed NUL terminator plus its byte, never a fixed
    capacity.  A non-printable or unterminated region is not decoded.
    """
    nul = raw_bytes.find(b"\x00", FX_RECORD_NAME_OFFSET)
    if nul < 0:
        return None, 0, (
            "no NUL terminator inside the 0x3C record; the label boundary is "
            "unknown, so the region is not decoded")
    payload = raw_bytes[FX_RECORD_NAME_OFFSET:nul]
    width = nul - FX_RECORD_NAME_OFFSET + 1
    if not payload:
        return "", 1, (
            "empty label: the first name byte is an immediate NUL, emitted as "
            "a real empty value rather than a missing field")
    if not all(0x20 <= byte <= 0x7E for byte in payload):
        return None, 0, (
            "no printable ASCII label before the first NUL; the region is not "
            "decoded")
    return payload.decode("ascii"), width, ""


def _build_fx_record(read: Dict[str, Any], index: int,
                     referrers: List[Dict[str, Any]]) -> Dict[str, Any]:
    from parser_cmbs import (
        _build_field_accounting,
        _field_entry,
        _finite_float,
        _source_field_record,
    )

    raw_bytes = read["raw_bytes"]
    value = struct.unpack_from("<f", raw_bytes, FX_RECORD_CONSUMED_OFFSET)[0]
    fields = [
        _field_entry(
            raw_bytes,
            FX_RECORD_CONSUMED_OFFSET,
            4,
            "f32",
            "fx_record_f32[+0x00]",
            _finite_float(value),
            "VERIFIED",
            "f32 at record+0x00, the only consumed component. CMBS "
            "FUN_0078EF90 selects the record index from vehicle+0x024C (mode "
            "0, 0x0078F090) or vehicle+0x0250 (mode 1, 0x0078F0A3), forms "
            "index*0x3C (SHL EAX,0x4 at 0x0078F0B6, SUB EAX,EDX at "
            "0x0078F0B9) and reads this f32 at 0x0078F0BB as MOVSS XMM0,dword "
            "ptr [EAX*0x4 + 0x00B7D4AC]; the captured consumer compares it "
            "against a squared distance. The physical quantity is not named "
            "beyond that comparison, and a stored 0.0 is data, not a missing "
            "field",
        )
    ]
    name_value, name_width, name_note = _fx_record_name(raw_bytes)
    if name_value is not None:
        fields.append(
            _field_entry(
                raw_bytes,
                FX_RECORD_NAME_OFFSET,
                name_width,
                "cstring",
                "fx_record_name[+0x0C]",
                name_value,
                "INFERRED",
                "NUL-terminated printable ASCII label at record+0x0C, emitted "
                "with the observed terminator as its width. No captured "
                "consumer reads this string and the field capacity is not "
                "established, so no fixed 36-byte or 48-byte width is claimed. "
                "The label is cross-title identity evidence only: no host "
                "record is selected by number, and a correspondence must be "
                "keyed by this label"
                + (("; " + name_note) if name_note else ""),
            )
        )
    span_notes = [
        (FX_RECORD_CONSUMED_OFFSET + 4, FX_RECORD_NAME_OFFSET,
         "fx record +0x04..+0x0B: two measured dwords with no captured "
         "consumer; they keep no business meaning and no numeric identity "
         "relationship to the row index is asserted"),
    ]
    if name_value is None:
        span_notes.append(
            (FX_RECORD_NAME_OFFSET, FX_RECORD_STRIDE,
             "fx record +0x0C..+0x3B: " + (
                 name_note or "label region not decoded") + "; it stays raw/UNKNOWN"))
    elif FX_RECORD_NAME_OFFSET + name_width < FX_RECORD_STRIDE:
        span_notes.append(
            (FX_RECORD_NAME_OFFSET + name_width, FX_RECORD_STRIDE,
             "fx record bytes after the observed NUL terminator up to the end "
             "of the 0x3C stride: label capacity is unproven, so these bytes "
             "stay raw/UNKNOWN and are not part of a fixed-width name"))
    accounting = _build_field_accounting(raw_bytes, fields, span_notes=span_notes)
    note = (
        f"canonical source record for CMBS FX-record row {index} at VA "
        f"0x{read['va']:08X} (file offset 0x{read['file_offset']:X}), read at "
        f"the full 0x{FX_RECORD_STRIDE:X} stride; record+0x00 is the consumed "
        f"f32 and record+0x0C is the NUL-terminated label, every other byte is "
        f"raw/UNKNOWN; the row is emitted once and keeps all "
        f"{len(referrers)} referencing vehicle field(s)")
    record = _source_field_record(
        FX_RECORD_ENTITY_TYPE, index, read["va"], read["file_offset"],
        raw_bytes, accounting, note)
    record["source_references"] = _reference_envelope(
        FX_RECORD_ENTITY_TYPE, referrers)
    return record


_DOMAIN_SPECS = {
    CLASS_ENTITY_TYPE: {
        "base_va": CLASS_TABLE_VA,
        "stride": CLASS_STRIDE,
        "builder": _build_class_record,
        "referenced_by": f"vehicle field +0x{VEHICLE_CLASS_INDEX_OFFSET:04X} "
                         f"(class_record_index)",
        "consumed_offsets": [f"+0x{CLASS_CONSUMED_OFFSET:02X}"],
        "consumer_note": CLASS_CONSUMER_NOTE,
        "count_note": (
            "only class indices referenced by CMBS vehicle rows (+0x0204) are "
            "emitted; the earlier 46-record read extent is not a table "
            "capacity and unreferenced rows are neither read nor emitted"),
        "measured_layout_note": CLASS_MEASURED_TAIL_NOTE,
        "outbound_note": (
            "record+0x04..+0x2B are measured but no captured consumer reads "
            "them, so no outbound reference is proven; the empty list states "
            "that the evidence probes none, not that the row has no "
            "dependents"),
        "read_window": {"kind": "full_stride", "bytes": CLASS_STRIDE},
    },
    FX_FACTOR_ENTITY_TYPE: {
        "base_va": FX_FACTOR_TABLE_VA,
        "stride": FX_FACTOR_STRIDE,
        "builder": _build_fx_factor_record,
        "referenced_by": f"vehicle field +0x{VEHICLE_FX_FACTOR_INDEX_OFFSET:04X} "
                         f"(fx_factor_index)",
        "consumed_offsets": ["+0x00", "+0x04"],
        "consumer_note": FX_FACTOR_CONSUMER_NOTE,
        "count_note": (
            "only indices referenced by vehicle +0x023C are emitted; the 0..3 "
            "value domain measured over the 89 source rows is not a table "
            "capacity and index 4+ is not claimed"),
        "measured_layout_note": (
            "record+0x00 f32 (view A) and record+0x04 f32 (view B) are "
            "consumer-read; record+0x08 is a measured dword with no captured "
            "consumer and stays UNKNOWN"),
        "outbound_note": (
            "record+0x08 is measured but no captured consumer reads it, so no "
            "outbound reference is proven; the empty list states that the "
            "evidence probes none, not that the row has no dependents"),
        "read_window": {"kind": "full_stride", "bytes": FX_FACTOR_STRIDE},
    },
    FX_RECORD_ENTITY_TYPE: {
        "base_va": FX_RECORD_TABLE_VA,
        "stride": FX_RECORD_STRIDE,
        "builder": _build_fx_record,
        "referenced_by": (
            f"vehicle fields +0x{VEHICLE_FX_IDLE_INDEX_OFFSET:04X} (idle) and "
            f"+0x{VEHICLE_FX_MOVE_INDEX_OFFSET:04X} (move)"),
        "consumed_offsets": [f"+0x{FX_RECORD_CONSUMED_OFFSET:02X}"],
        "consumer_note": FX_RECORD_CONSUMER_NOTE,
        "count_note": (
            "only indices referenced by vehicle +0x024C/+0x0250 are emitted; "
            "the captured 15-name window and the 0x3C stride are not a table "
            "capacity"),
        "measured_layout_note": (
            "record+0x00 f32 is consumer-read; record+0x0C carries the "
            "NUL-terminated printable label; record+0x04 and record+0x08 are "
            "measured dwords with no captured consumer and stay UNKNOWN"),
        "outbound_note": (
            "record+0x04/+0x08 and the label bytes are measured but no "
            "captured consumer reads them as references, so no outbound "
            "reference is proven; the empty list states that the evidence "
            "probes none, not that the row has no dependents"),
        "name_offset": FX_RECORD_NAME_OFFSET,
        "name_note": (
            "the label width is the observed NUL terminator plus its byte; the "
            "field capacity is unproven, so no fixed width is claimed"),
        "cross_title_note": (
            "the source and host tables order their records differently; "
            "identity has to be keyed by the label, never by the same number, "
            "and no host index or host label is emitted here"),
        "read_window": {"kind": "full_stride", "bytes": FX_RECORD_STRIDE},
    },
}


def _row_layouts(emitted_counts: Dict[str, int]) -> Dict[str, Any]:
    layouts: Dict[str, Any] = {}
    for entity_type in ENTITY_TYPES:
        spec = _DOMAIN_SPECS[entity_type]
        layout: Dict[str, Any] = {
            "base_va": f"0x{spec['base_va']:08X}",
            "stride": spec["stride"],
            "count": emitted_counts[entity_type],
            "count_scope": "referenced_indices",
            "count_note": spec["count_note"],
            "native_capacity_status": "UNKNOWN",
            "source_index_base": 0,
            "referenced_by": spec["referenced_by"],
            "consumed_offsets": list(spec["consumed_offsets"]),
            "consumer_note": spec["consumer_note"],
            "measured_layout_note": spec["measured_layout_note"],
            "read_window": dict(spec["read_window"]),
            "source_module": EXTRACTOR,
        }
        if "name_offset" in spec:
            layout["name_offset"] = spec["name_offset"]
            layout["name_note"] = spec["name_note"]
            layout["cross_title_note"] = spec["cross_title_note"]
        layouts[entity_type] = layout
    return layouts


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def extract_records(pe: Any, raw_vehicles: Any) -> Dict[str, Any]:
    """Reads every table row referenced by the supplied raw vehicle rows.

    Parameters
    ----------
    pe:
        A ``parser_cmbs.MiniPE`` over the CMBS executable.
    raw_vehicles:
        The parser's raw vehicle records: one dict per row with
        ``source_index``, ``raw_va``, ``raw_size`` and hex ``raw_bytes``
        (``raw_offset`` is preserved when present).

    Returns
    -------
    dict with ``records`` (canonical ``cmx2-aio-source-fields/v1`` rows in
    referenced-index order), ``row_layouts`` (geometry for the source-fields
    document) and ``metadata`` (references, read failures, native evidence,
    scope limits and totals).  No host-side value is produced.
    """
    from parser_cmbs import SOURCE_SPEC_VERSION, SOURCE_TITLE

    rows = _normalise_vehicle_rows(raw_vehicles)
    references = _collect_references(rows)

    records: List[Dict[str, Any]] = []
    emitted_counts = {entity_type: 0 for entity_type in ENTITY_TYPES}
    domain_targets: Dict[str, List[Dict[str, Any]]] = {
        entity_type: [] for entity_type in ENTITY_TYPES}
    read_failures: List[Dict[str, Any]] = []
    unresolved_source_references: List[Dict[str, Any]] = []

    for entity_type in ENTITY_TYPES:
        spec = _DOMAIN_SPECS[entity_type]
        per_index = references[entity_type]
        for index in sorted(per_index):
            referrers = per_index[index]
            read = _read_table_row(
                pe, spec["base_va"], index, spec["stride"])
            target_domain = TARGET_DOMAINS[entity_type]
            if read["raw_bytes"] is None:
                failure = {
                    "stage": "table_row_read",
                    "entity_type": entity_type,
                    "identity_domain": target_domain,
                    "source_index": index,
                    "row_va": f"0x{read['va']:08X}",
                    "reason": read["reason"],
                    "referrers": [dict(edge) for edge in referrers],
                }
                read_failures.append(failure)
                unresolved_source_references.append({
                    "reference_kind": "vehicle_table_index",
                    "entity_type": entity_type,
                    "target_domain": target_domain,
                    "target_index": index,
                    "target_row_va": f"0x{read['va']:08X}",
                    "unresolved_reason": read["reason"],
                })
                domain_targets[entity_type].append({
                    "source_index": index,
                    "record_ref": None,
                    "raw_va": f"0x{read['va']:08X}",
                    "file_offset": None,
                    "referrer_count": len(referrers),
                    "status": "row_not_file_backed",
                })
                continue
            record = spec["builder"](read, index, referrers)
            records.append(record)
            emitted_counts[entity_type] += 1
            domain_targets[entity_type].append({
                "source_index": index,
                "record_ref": f"{entity_type}[{index}]",
                "raw_va": f"0x{read['va']:08X}",
                "file_offset": read["file_offset"],
                "referrer_count": len(referrers),
                "status": "emitted_source_record",
            })

    reference_index: Dict[str, Any] = {}
    for entity_type in ENTITY_TYPES:
        per_index = references[entity_type]
        reference_index[entity_type] = {
            "identity_domain": TARGET_DOMAINS[entity_type],
            "target_base_va": f"0x{_DOMAIN_SPECS[entity_type]['base_va']:08X}",
            "target_stride": _DOMAIN_SPECS[entity_type]["stride"],
            "referenced_indices": sorted(per_index),
            "referenced_index_count": len(per_index),
            "referrer_count_total": sum(
                len(edges) for edges in per_index.values()),
            "targets": domain_targets[entity_type],
        }

    emitted_record_bytes = sum(
        record["raw_size"] for record in records)
    decoded_bytes_total = sum(
        record["byte_accounting"]["decoded_bytes"] for record in records)
    unknown_bytes_total = sum(
        record["byte_accounting"]["unknown_bytes"] for record in records)
    reference_edge_count_by_entity_type = {
        entity_type: reference_index[entity_type]["referrer_count_total"]
        for entity_type in ENTITY_TYPES
    }

    metadata: Dict[str, Any] = {
        "schema": SCHEMA,
        "source_title": SOURCE_TITLE,
        "source_version": SOURCE_SPEC_VERSION,
        "extractor": EXTRACTOR,
        "input_contract": {
            "function": "extract_records",
            "signature": "(pe: MiniPE, raw_vehicles: list[dict]) -> dict",
            "raw_vehicles": (
                "the parser's raw vehicle rows with source_index, raw_va, "
                "raw_size and hex raw_bytes; the four referenced dwords are "
                "read from those exact bytes, not from a second parse"),
            "table_rows": (
                "read from the CMBS PE through MiniPE's file-backed range "
                "check; only the referenced indices at their full stride"),
            "host_mapping": "OUT_OF_SCOPE",
        },
        "input_summary": {
            "vehicle_row_count": len(rows),
            "vehicle_source_indices": [row["source_index"] for row in rows],
        },
        "reference_index": reference_index,
        "reference_edges_total": sum(
            reference_edge_count_by_entity_type.values()),
        "read_failures": read_failures,
        "unresolved_source_references": unresolved_source_references,
        "native_evidence": NATIVE_EVIDENCE,
        "scope_limits": list(SCOPE_LIMITS),
        "notes": {
            "zero_is_a_member": (
                "a referenced index of 0 resolves to row 0 of its table and is "
                "emitted with its real bytes; no zero value is read as an "
                "absent reference"),
            "single_emission": (
                "an index referenced by several vehicle fields or several "
                "vehicles is emitted once and every referrer is kept in the "
                "record's source_references.referenced_by"),
            "legacy_class_read_extent": (
                f"the earlier {CLASS_LEGACY_READ_EXTENT_RECORDS}-record class "
                "table read is a capture extent only; it is never used as a "
                "bound, and unreferenced tail rows are not read"),
            "fx_label_identity": (
                "the FX label is emitted per record and is not mapped to a "
                "host label or index"),
        },
        "summary": {
            "emitted_record_count": len(records),
            "emitted_record_count_by_entity_type": dict(emitted_counts),
            "referenced_index_count_by_entity_type": {
                entity_type: reference_index[entity_type]["referenced_index_count"]
                for entity_type in ENTITY_TYPES},
            "reference_edge_count_by_entity_type":
                reference_edge_count_by_entity_type,
            "reference_edge_count_total": sum(
                reference_edge_count_by_entity_type.values()),
            "read_failure_count": len(read_failures),
            "emitted_table_record_bytes_total": emitted_record_bytes,
            "decoded_bytes_total": decoded_bytes_total,
            "unknown_bytes_total": unknown_bytes_total,
        },
    }

    return {
        "records": records,
        "row_layouts": _row_layouts(emitted_counts),
        "metadata": metadata,
    }
