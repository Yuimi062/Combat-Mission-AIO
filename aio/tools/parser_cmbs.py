#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CMX2 All-in-One Mod - Forensic Parser for CMBS (Combat Mission Black Sea)
Extracts raw forensic records and normalized data structures from cmbs_unpacked.exe (PE32)
and CMBS_strings.txt into the CMX2 intermediate database formats.

Conforms to PLAN.md §2.6, §2.7, and reports W_CMBS_first_recon.md.
Evidence grading: VERIFIED / INFERRED / HYPOTHESIS / UNKNOWN.

Source reads only accept VA ranges that are fully file-backed in their PE
section. Module-level extraction also supports the lossless source-field
representation (schema cmx2-aio-source-fields/v1): exact decoded field
offset/width/value plus explicit UNKNOWN spans for bytes the extractor does
not decode, emitted as cmbs_source_fields.json by the CLI.

The source-field records cover the established formation/vehicle/nation rows,
the observed type_tag_3 option-pool window, the captured physical primary rows,
the Ammo-domain rows (Ammo, its descriptors, and the class38/secondary rows
they reference) and the G06 personnel chain (squad, team, soldier-template
reader row, profile definition, weapon-definition 38/40 consumer windows,
smallarm indexed records, plus the appearance/body-name and type_tag 7..11
support rows read by their own source modules). Every Ammo-domain row is
emitted only for the indices the captured data actually references, so each
domain's count is an index domain or a referenced-index envelope, never a
proven native capacity. Personnel rows are read straight from the same PE and
are likewise emitted only for the indices the normalized formation slots, the
type_tag_3 pool candidates and the native reference chain actually reach; their
reference closure is attached to the artifact instead of a memory snapshot.

`parse_cmbs_sources` is the single parse core: the parser CLI, the database
importer and the unified generator (`source_generator_cmbs.py`) all call it, so
one PE read and one strings parse produce the raw/normalized records and the
source-field document in a single invocation. Its source shape guards are
structural (contiguous index runs, file-backed offsets, decoded+unknown ==
raw_size); no sample row values are asserted.
"""

import argparse
import datetime
import json
import math
import os
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# ==============================================================================
# PE32 Lightweight Parser (Zero External Dependencies)
# ==============================================================================

class PESection:
    def __init__(self, name: str, virtual_address: int, virtual_size: int,
                 pointer_to_raw_data: int, size_of_raw_data: int, characteristics: int):
        self.name = name
        self.virtual_address = virtual_address
        self.virtual_size = virtual_size
        self.pointer_to_raw_data = pointer_to_raw_data
        self.size_of_raw_data = size_of_raw_data
        self.characteristics = characteristics

    def __repr__(self) -> str:
        return (f"<PESection {self.name} VA=0x{self.virtual_address:X} "
                f"VSize=0x{self.virtual_size:X} RawOff=0x{self.pointer_to_raw_data:X} "
                f"RawSize=0x{self.size_of_raw_data:X}>")


class MiniPE:
    """Lightweight 32-bit PE parser with RVA/VA to file offset translation."""

    def __init__(self, filepath: str):
        self.filepath = filepath
        with open(filepath, "rb") as f:
            self.data = f.read()

        if len(self.data) < 64 or self.data[:2] != b"MZ":
            raise ValueError(f"Invalid DOS executable: {filepath}")

        self.e_lfanew = struct.unpack_from("<I", self.data, 0x3C)[0]
        if self.data[self.e_lfanew:self.e_lfanew + 4] != b"PE\x00\x00":
            raise ValueError(f"Invalid PE signature in {filepath}")

        coff_offset = self.e_lfanew + 4
        (self.machine, self.num_sections, self.time_date_stamp,
         _, _, self.size_of_optional_header, self.characteristics) = struct.unpack_from(
            "<HHIIIHH", self.data, coff_offset
        )

        opt_offset = coff_offset + 20
        self.opt_magic = struct.unpack_from("<H", self.data, opt_offset)[0]
        if self.opt_magic == 0x10B:
            # PE32 (32-bit)
            self.image_base = struct.unpack_from("<I", self.data, opt_offset + 28)[0]
        elif self.opt_magic == 0x20B:
            # PE32+ (64-bit)
            self.image_base = struct.unpack_from("<Q", self.data, opt_offset + 24)[0]
        else:
            raise ValueError(f"Unknown optional header magic: 0x{self.opt_magic:X}")

        sec_offset = opt_offset + self.size_of_optional_header
        self.sections: List[PESection] = []
        for i in range(self.num_sections):
            sec_data = self.data[sec_offset + i * 40: sec_offset + (i + 1) * 40]
            name_raw, v_size, v_addr, r_size, r_addr, _, _, _, _, chars = struct.unpack(
                "<8sIIIIIIHHI", sec_data
            )
            name = name_raw.rstrip(b"\x00").decode("latin1", errors="replace")
            self.sections.append(PESection(name, v_addr, v_size, r_addr, r_size, chars))

    @staticmethod
    def _file_backed_extent(section: PESection) -> int:
        """Number of leading section bytes that are backed by file data.

        SizeOfRawData is the on-disk size; VirtualSize is the mapped size
        (falling back to SizeOfRawData when the linker left it zero). A byte
        beyond either is loader zero-fill or file padding, not record data.
        """
        loaded = section.virtual_size if section.virtual_size else section.size_of_raw_data
        return min(loaded, section.size_of_raw_data)

    def section_for_rva(self, rva: int) -> Optional[PESection]:
        """Returns the section whose mapped span contains the RVA, if any."""
        for sec in self.sections:
            span = max(sec.virtual_size, sec.size_of_raw_data)
            if sec.virtual_address <= rva < sec.virtual_address + span:
                return sec
        return None

    def va_to_file_offset(self, va: int) -> Optional[int]:
        """Converts an absolute VA to a raw file offset only when file-backed.

        Returns None for addresses in a section's zero-filled tail, in file
        padding, or outside every section, instead of attributing bytes that
        are not part of the mapped record data.
        """
        rva = va - self.image_base
        sec = self.section_for_rva(rva)
        if sec is None:
            return None
        delta = rva - sec.virtual_address
        if delta < 0 or delta >= self._file_backed_extent(sec):
            return None
        offset = sec.pointer_to_raw_data + delta
        if offset >= len(self.data):
            return None
        return offset

    def read_bytes_at_va(self, va: int, size: int) -> bytes:
        """Reads a VA range only when the entire range is file-backed.

        The range must stay inside one section's file-backed extent; otherwise
        the bytes would come from zero-fill, padding, or an unrelated section.
        """
        if size < 0:
            raise ValueError(f"Negative read size {size}")
        rva = va - self.image_base
        sec = self.section_for_rva(rva)
        if sec is None:
            raise ValueError(f"VA 0x{va:08X} is outside every PE section")
        delta = rva - sec.virtual_address
        extent = self._file_backed_extent(sec)
        if delta + size > extent:
            raise ValueError(
                f"VA 0x{va:08X}+0x{size:X} is not fully file-backed in section "
                f"{sec.name!r}: delta 0x{delta:X}, file-backed extent 0x{extent:X} "
                f"(VirtualSize=0x{sec.virtual_size:X}, SizeOfRawData=0x{sec.size_of_raw_data:X})"
            )
        offset = sec.pointer_to_raw_data + delta
        if offset + size > len(self.data):
            raise ValueError(f"Read past EOF at file offset 0x{offset:X} for size {size}")
        return self.data[offset:offset + size]


# ==============================================================================
# CMBS Specific Constants & Enums (VERIFIED in W_CMBS_first_recon.md)
# ==============================================================================

FORMATION_BASE_VA = 0x00C13870   # Slot 0 VA (Null slot)
FORMATION_STRIDE = 0x178         # 376 bytes = 94 DWORDs (17 child slots)
FORMATION_VALID_COUNT = 482      # Valid formations: Slots 1..482

VEHICLE_BASE_VA = 0x00C4F020     # Slot 0 VA (Null vehicle)
VEHICLE_STRIDE = 0x26A8          # 9,896 bytes (WWII/Modern unified standard)
VEHICLE_COUNT = 89               # 1 Null + 88 combat/supply vehicles (0..88)

# CMBS type_tag 3 option-pool table. The legacy TEMPLATE_* names belong to
# this table only: it is the variant-pool geometry, not the 0x18-stride soldier
# template table. FUN_0072d260 case 3 reads candidates at base+0x10, stride
# 0x18, max 8 and stops at the first candidate whose child type tag is 0.
# TEMPLATE_COUNT rows are the observed capture window only; the pool's native
# capacity is not proven, and row 0 is parsed like every other row (no
# null/buy-root guess).
TEMPLATE_BASE_VA = 0x00AF4090
TEMPLATE_STRIDE = 0xD0
TEMPLATE_COUNT = 125

# Pool candidate geometry inside one 0xD0 row: 8 * 0x18 candidates at +0x10
# tile the row exactly with the 0x10 header.
POOL_ENTITY_TYPE = "type_tag_3_variant_pool"
POOL_CANDIDATE_OFFSET = 0x10
POOL_CANDIDATE_STRIDE = 0x18
POOL_CANDIDATE_COUNT = 8

NATION_BASE_VA = 0x00C4E998      # Nation table VA
NATION_STRIDE = 0x22C            # 556 bytes = 139 DWORDs
NATION_COUNT = 3                 # 2 Allied (U.S., Ukraine) + 1 Axis (Russia)

ECHELON_NAMES = {
    0: "Fortification / Obstacle",
    4: "Specialist / Battery / Flight",
    5: "Section / Team",
    6: "Platoon / Troop",
    7: "Company / Squadron",
    8: "Battalion / Regiment"
}

SUBUNIT_TYPE_NAMES = {
    0: "Unused / Terminator",
    1: "Direct Target Reference",
    2: "Sub-Formation",
    3: "Source Option Pool",
    4: "Combat Vehicle",
    5: "Squad Record",
    6: "Team Record",
    7: "Minefield / Obstacle",
    8: "Heavy Weapon Team",
    9: "Artillery / Mortar",
    10: "Air Support Flight",
    11: "Fortification / Bunker"
}

VEHICLE_MOBILITY_CLASSES = {
    0: "Static / Bunker",
    1: "Tracked / Armored",
    7: "Wheeled Utility",
    8: "Wheeled Armored",
    12: "Wheeled Scout / APC",
    13: "Wheeled Transport / Soft",
    14: "Wheeled Heavy Transport"
}

CMBS_NATION_DEFINITIONS = [
    {"index": 0, "side": 0, "string_id": 2401, "default_name": "U.S. Army", "resource_code": "usa"},
    {"index": 1, "side": 1, "string_id": 2012, "default_name": "Russian Army", "resource_code": "russian"},
    {"index": 2, "side": 0, "string_id": 2396, "default_name": "Ukrainian Army", "resource_code": "ukrainian"},
]

FACTION_NAMES = {
    0: "Null / Unassigned",
    2: "Shared Utility",
    9: "Russian / Ukrainian Ground Forces",
    10: "U.S. Army"
}


# ==============================================================================
# Source Field Accounting (lossless per-record source representation)
# ==============================================================================

SOURCE_FIELDS_SCHEMA = "cmx2-aio-source-fields/v1"
SOURCE_TEXT_SECTION_SCHEMA = "cmx2-aio-source-text-section/v1"

# Source identity declared by this extractor. The title is a real identity this
# module reads (it targets CMBS tables); the release label is NOT established:
# the shipped exe is not version-detected, so records carry the explicit
# "unknown" label and no consumer is allowed to gate on it. Layout is verified
# structurally (PE identity, table geometry, row/stride sizes), never by a
# release string.
SOURCE_TITLE = "CMBS"
SOURCE_SPEC_VERSION = "unknown"

# Canonical order of source-field domains in the emitted record list. It is the
# extraction order of the domains this module and its source modules emit; the
# sort below makes the order explicit and reproducible instead of an incidental
# consequence of call order. Domains outside this tuple keep their records and
# sort after the declared ones, lexicographically by entity type, so an added
# domain never silently displaces or drops another domain's records.
SOURCE_FIELD_DOMAIN_ORDER = (
    "formation",
    "vehicle",
    "vehicle_class_record",
    "vehicle_fx_factor",
    "vehicle_fx_record",
    "vehicle_station_descriptor",
    "nation",
    "type_tag_3_variant_pool",
    "primary",
    "ammo",
    "ammo_descriptor",
    "ammo_descriptor_subview",
    "ammo_descriptor_effect_view",
    "ammo_class38",
    "ammo_class38_secondary",
    "ammo_model_view",
    "ammo_counter_category",
    "personnel_squad",
    "personnel_team",
    "personnel_soldier_template",
    "personnel_profile_definition",
    "personnel_weapon_definition_38",
    "personnel_weapon_definition_40",
    "personnel_smallarm",
    "personnel_support_table_row",
    "personnel_appearance",
    "personnel_body_name",
    "personnel_appearance_variant",
    "personnel_appearance_option_item",
    "personnel_appearance_option_control",
    "personnel_appearance_override_label",
    "support_type_tag_7_row",
    "support_type_tag_9_selector",
    "support_type_tag_9_payload",
    "support_type_tag_9_parameter_window",
    "support_type_tag_10_row",
    "support_type_tag_10_index_window",
    "support_type_tag_10_weapon_image_row",
    "support_type_tag_11_row",
    "crew_role_definition",
)
SOURCE_FIELD_DOMAIN_ORDER_FALLBACK = (
    "domains absent from SOURCE_FIELD_DOMAIN_ORDER sort after every declared "
    "domain, lexicographically by entity_type, with the same source_index/"
    "raw_offset/raw_size tie-break; no record is dropped or merged"
)


def order_source_field_records(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Returns the records in the declared canonical order.

    The key is total over the emitted record identity, so the sort is stable,
    reproduces the extraction order for the declared domains, and keeps every
    record (unknown domains included) instead of filtering to known ones.
    """
    rank = {name: index for index, name in enumerate(SOURCE_FIELD_DOMAIN_ORDER)}
    fallback = len(rank)

    def key(record: Dict[str, Any]) -> Tuple[int, str, int, int, int]:
        entity_type = record.get("entity_type")
        known = entity_type in rank
        source_index = record.get("source_index")
        raw_offset = record.get("raw_offset")
        raw_size = record.get("raw_size")
        return (
            rank[entity_type] if known else fallback,
            "" if known else str(entity_type),
            source_index if type(source_index) is int else -1,
            raw_offset if type(raw_offset) is int else -1,
            raw_size if type(raw_size) is int else -1,
        )

    return sorted(records, key=key)

FIELD_EVIDENCE_LEVELS = ("VERIFIED", "INFERRED", "HYPOTHESIS", "UNKNOWN")


def _field_entry(raw_bytes: bytes, offset: int, width: int, encoding: str,
                 name: str, value: Any, evidence: str,
                 semantics: str) -> Dict[str, Any]:
    """Builds one decoded-field entry with exact offset/width/value/bytes."""
    if offset < 0 or width <= 0 or offset + width > len(raw_bytes):
        raise ValueError(
            f"field {name!r} range +0x{offset:X}/0x{width:X} exceeds record size "
            f"0x{len(raw_bytes):X}"
        )
    if evidence not in FIELD_EVIDENCE_LEVELS:
        raise ValueError(f"field {name!r} has unsupported evidence grade {evidence!r}")
    return {
        "offset": offset,
        "width": width,
        "encoding": encoding,
        "name": name,
        "value": value,
        "raw_hex": raw_bytes[offset:offset + width].hex(),
        "evidence": evidence,
        "semantics": semantics,
    }


def _round_or_none(value: float, raw: bytes, offset: int) -> Optional[float]:
    """A decoded f32 kept as a number only when it is a real measurement.

    A non-finite or out-of-band value is not zero: returning 0.0 would claim a
    measurement the row never carried.  The exact source bits stay available in
    the record's own bytes, so the value travels as ``None`` plus an explicit
    status instead of a fabricated number.
    """
    if isinstance(value, float) and math.isfinite(value) and abs(value) < 1e6:
        return round(value, 2)
    return None


def _unresolved_float_fields(raw: bytes, fields) -> List[Dict[str, Any]]:
    """Every f32 that could not be kept as a number, with its exact source bits.

    A value that is non-finite or outside the proven band travels as ``None`` in
    its field, so this list is what keeps the record honest: it names the field,
    the byte offset, the raw bit pattern and the reason.  Nothing is emitted when
    every value is a real measurement.
    """
    out: List[Dict[str, Any]] = []
    for name, offset, value in fields:
        if isinstance(value, float) and math.isfinite(value) and abs(value) < 1e6:
            continue
        out.append({
            "field": name,
            "offset": offset,
            "width": 4,
            "raw_hex": raw[offset:offset + 4].hex(),
            "value_f32": (value if isinstance(value, float)
                          and math.isfinite(value) else None),
            "reason": "NONFINITE_OR_OUT_OF_BAND_SOURCE_BITS_PRESERVED",
        })
    return out


def _value_status(value: Optional[float]) -> Optional[str]:
    return None if value is not None else "NONFINITE_OR_OUT_OF_BAND_SOURCE_BITS_PRESERVED"


def _finite_float(value: float) -> Optional[float]:
    """Makes a decoded f32 JSON-safe; raw_hex keeps the exact bit pattern."""
    return value if isinstance(value, float) and math.isfinite(value) else None


def _build_field_accounting(raw_bytes: bytes,
                            decoded_fields: List[Dict[str, Any]],
                            span_notes: Optional[List[Tuple[int, int, str]]] = None
                            ) -> Dict[str, Any]:
    """Accounts for every byte of a proven record row without inventing fields.

    decoded_fields carry the exact offset/width/value of fields the extractor
    actually reads. Every byte no decoded field covers is reported as an
    UNKNOWN span that references this record's raw_bytes. Overlapping decoded
    ranges (for example a fixed-width string read window over following scalar
    fields) are reported instead of being silently double-counted.
    """
    size = len(raw_bytes)
    coverage = [0] * size
    for field in decoded_fields:
        for pos in range(field["offset"], field["offset"] + field["width"]):
            coverage[pos] += 1

    unknown_spans: List[Dict[str, Any]] = []
    start: Optional[int] = None
    notes = span_notes or []
    for pos in range(size + 1):
        uncovered = pos < size and coverage[pos] == 0
        if uncovered and start is None:
            start = pos
        elif not uncovered and start is not None:
            # Split at noted table boundaries so each span can cite the exact
            # structural range it falls in instead of absorbing a neighbour.
            cuts = sorted({edge for note_start, note_end, _ in notes
                           for edge in (note_start, note_end)
                           if start < edge < pos})
            run_start = start
            for run_end in cuts + [pos]:
                note = "no decoded field covers this range; semantics UNKNOWN"
                for note_start, note_end, note_text in notes:
                    if note_start <= run_start and run_end <= note_end:
                        note = note_text
                        break
                unknown_spans.append({
                    "offset": run_start,
                    "width": run_end - run_start,
                    "evidence": "UNKNOWN",
                    "note": note,
                })
                run_start = run_end
            start = None

    boundaries = {0, size}
    for field in decoded_fields:
        boundaries.add(field["offset"])
        boundaries.add(field["offset"] + field["width"])
    ordered = sorted(boundaries)
    overlap_spans: List[Dict[str, Any]] = []
    overlap_bytes = 0
    for left, right in zip(ordered, ordered[1:]):
        covering = [field["name"] for field in decoded_fields
                    if field["offset"] <= left and right <= field["offset"] + field["width"]]
        if len(covering) > 1:
            overlap_spans.append({"offset": left, "width": right - left, "fields": covering})
            overlap_bytes += (right - left) * (len(covering) - 1)

    decoded_bytes = sum(1 for count in coverage if count > 0)
    unknown_bytes = size - decoded_bytes
    return {
        "decoded_fields": decoded_fields,
        "unknown_spans": unknown_spans,
        "overlap_spans": overlap_spans,
        "byte_accounting": {
            "record_bytes": size,
            "decoded_bytes": decoded_bytes,
            "unknown_bytes": unknown_bytes,
            "overlap_bytes": overlap_bytes,
            "fully_covered_by_decoded_fields": unknown_bytes == 0,
            "unknown_spans_reference": (
                "offsets into this record's raw_bytes; no byte is dropped, and "
                "unknown bytes are not assigned semantics"
            ),
        },
    }


def _source_field_record(entity_type: str, source_index: int, va: int,
                         file_offset: Optional[int], raw_bytes: bytes,
                         accounting: Dict[str, Any], note: str) -> Dict[str, Any]:
    """Builds one lossless source-field record for the derived artifact."""
    if file_offset is None:
        raise ValueError(
            f"{entity_type} record {source_index} at VA 0x{va:08X} has no "
            f"file-backed offset"
        )
    record = {
        "source_title": SOURCE_TITLE,
        "source_version": SOURCE_SPEC_VERSION,
        "entity_type": entity_type,
        "source_index": source_index,
        "raw_va": f"0x{va:08X}",
        "raw_offset": file_offset,
        "raw_size": len(raw_bytes),
        "raw_bytes": raw_bytes.hex(),
        "extractor": "parser_cmbs.py",
        "note": note,
    }
    record.update(accounting)
    return record


_APPEARANCE_CONTROL_ALIAS_NOTE = (
    "the option-control window and the preceding option-item window's "
    "+0x34..+0x3B tail are the same eight source bytes; both emitted records "
    "carry identical bytes and their file offsets differ by exactly the tail "
    "offset, so neither domain is exclusive over this range. The control row "
    "stays its own record and its physical origin stays UNKNOWN")


def _declare_appearance_control_alias_ranges(
        row_layouts: Dict[str, Any], records: List[Dict[str, Any]]) -> None:
    """Declares each control-window/option-tail byte alias this run proved.

    A declaration is built only from bytes the run actually emitted: the
    canonical eight bytes of an emitted
    ``personnel_appearance_option_control`` row must be identical to the
    ``+0x34..+0x3B`` tail of the emitted
    ``personnel_appearance_option_item`` row at index - 1, and the two emitted
    file offsets must differ by exactly that tail offset. A control row whose
    predecessor was not emitted is a non-comparable gap, not an implied alias:
    it publishes no declaration and its own record is left untouched. The
    declaration count is whatever the verified pairs are; no expected count,
    capacity or physical origin is asserted.
    """
    from source_appearance_records import (
        APPEARANCE_CONTROL_ALIAS_TAIL_OFFSET,
        APPEARANCE_CONTROL_BYTES,
        CONTROL_ENTITY_TYPE,
        OPTION_ITEM_ENTITY_TYPE,
    )
    layout = row_layouts.get(CONTROL_ENTITY_TYPE)
    if layout is None:
        return
    option_rows: Dict[int, Dict[str, Any]] = {}
    for record in records:
        if record.get("entity_type") != OPTION_ITEM_ENTITY_TYPE:
            continue
        index = record.get("source_index")
        if type(index) is int:
            option_rows[index] = record
    tail_end = APPEARANCE_CONTROL_ALIAS_TAIL_OFFSET + APPEARANCE_CONTROL_BYTES
    control_rows = [
        record for record in records
        if record.get("entity_type") == CONTROL_ENTITY_TYPE
        and type(record.get("source_index")) is int]
    shared: List[Dict[str, Any]] = []
    for control in sorted(control_rows, key=lambda row: row["source_index"]):
        index = control["source_index"]
        previous = option_rows.get(index - 1)
        if previous is None:
            continue
        control_raw_hex = control.get("raw_bytes")
        previous_raw_hex = previous.get("raw_bytes")
        if (not isinstance(control_raw_hex, str)
                or not isinstance(previous_raw_hex, str)):
            continue
        control_raw = bytes.fromhex(control_raw_hex)
        previous_raw = bytes.fromhex(previous_raw_hex)
        if len(control_raw) != APPEARANCE_CONTROL_BYTES:
            continue
        if len(previous_raw) < tail_end:
            continue
        if control_raw != previous_raw[
                APPEARANCE_CONTROL_ALIAS_TAIL_OFFSET:tail_end]:
            continue
        control_offset = control.get("raw_offset")
        previous_offset = previous.get("raw_offset")
        if (type(control_offset) is not int
                or type(previous_offset) is not int):
            continue
        if control_offset != previous_offset + APPEARANCE_CONTROL_ALIAS_TAIL_OFFSET:
            continue
        shared.append({
            "control_source_index": index,
            "control_offset": 0,
            "control_raw_va": control.get("raw_va"),
            "control_raw_offset": control_offset,
            "control_raw_hex": control_raw_hex,
            "previous_option_source_index": index - 1,
            "previous_option_offset": APPEARANCE_CONTROL_ALIAS_TAIL_OFFSET,
            "previous_option_raw_va": previous.get("raw_va"),
            "previous_option_raw_offset": previous_offset,
            "previous_option_slice_hex": previous_raw[
                APPEARANCE_CONTROL_ALIAS_TAIL_OFFSET:tail_end].hex(),
            "width": APPEARANCE_CONTROL_BYTES,
            "address": control.get("raw_va"),
            "note": _APPEARANCE_CONTROL_ALIAS_NOTE,
        })
    if shared:
        layout["shared_source_byte_ranges"] = shared


def build_source_fields_document(pe: MiniPE,
                                 records: List[Dict[str, Any]],
                                 personnel_reference_closure: Optional[Dict[str, Any]] = None
                                 ) -> Dict[str, Any]:
    """Wraps the per-record field accounting with exact source-binary geometry.

    The established formation/vehicle/nation row layouts are always present.
    The type_tag_3 option-pool layout is additive: it is declared only when the
    record list actually carries pool rows, and it labels its count as the
    observed capture window with an UNKNOWN native capacity. The primary and
    Ammo-domain layouts (Ammo rows, Ammo descriptors, class38 rows and their
    secondary rows) are additive in the same way: each layout is declared only
    when the record list actually carries rows of that entity type, every count
    is labelled as an index domain or a referenced-index envelope rather than a
    native capacity, and a shared source byte range is declared when two emitted
    domains cover the same bytes. The appearance option-control window and the
    preceding option-item window's tail are the same eight bytes, so each pair
    whose two rows this run emitted with identical bytes and the expected
    offset difference declares that shared range.
    """
    iso_now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    row_layouts: Dict[str, Any] = {
        "formation": {
            "base_va": f"0x{FORMATION_BASE_VA:08X}",
            "stride": FORMATION_STRIDE,
            "count": FORMATION_VALID_COUNT,
            "source_index_base": 1,
        },
        "vehicle": {
            "base_va": f"0x{VEHICLE_BASE_VA:08X}",
            "stride": VEHICLE_STRIDE,
            "count": VEHICLE_COUNT,
            "source_index_base": 0,
        },
        "nation": {
            "base_va": f"0x{NATION_BASE_VA:08X}",
            "stride": NATION_STRIDE,
            "count": NATION_COUNT,
            "source_index_base": 0,
        },
    }
    # The pool layout is declared only when the record list actually carries
    # pool rows, so a caller that emits just the established domains never
    # claims a pool output it did not produce.
    if any(record.get("entity_type") == POOL_ENTITY_TYPE for record in records):
        row_layouts[POOL_ENTITY_TYPE] = {
            "base_va": f"0x{TEMPLATE_BASE_VA:08X}",
            "stride": TEMPLATE_STRIDE,
            "count": TEMPLATE_COUNT,
            "count_scope": "observed_capture_window",
            "native_capacity_status": "UNKNOWN",
            "source_index_base": 0,
            "candidate_offset": POOL_CANDIDATE_OFFSET,
            "candidate_stride": POOL_CANDIDATE_STRIDE,
            "candidate_count_max": POOL_CANDIDATE_COUNT,
        }
    entity_types = {record.get("entity_type") for record in records}
    # Descriptor 39 +0x48 and secondary row 0 +0x00 are the same four source
    # bytes, so a run that emits both records must report the shared range
    # instead of claiming exclusive per-domain coverage.
    shared_descriptor_secondary = (
        AMMO_DESCRIPTOR_ENTITY_TYPE in entity_types
        and AMMO_SECONDARY_ENTITY_TYPE in entity_types
        and any(record.get("entity_type") == AMMO_DESCRIPTOR_ENTITY_TYPE
                and record.get("source_index") == AMMO_DESCRIPTOR_SHARED_INDEX
                for record in records)
        and any(record.get("entity_type") == AMMO_SECONDARY_ENTITY_TYPE
                and record.get("source_index") == AMMO_SECONDARY_SHARED_INDEX
                for record in records))
    if PRIMARY_ENTITY_TYPE in entity_types:
        row_layouts[PRIMARY_ENTITY_TYPE] = {
            "base_va": f"0x{PRIMARY_BASE_VA:08X}",
            "stride": PRIMARY_STRIDE,
            "count": PRIMARY_COUNT,
            "count_scope": "native_key_reader_index_domain",
            "count_note": (
                "the captured native key reader supplies rows 0..55 only; the "
                "reader stop condition is not an array bound, so this is the "
                "reader's index domain and not a native capacity"),
            "native_capacity_status": "UNKNOWN",
            "source_index_base": 0,
            "ammo_slot_offset": PRIMARY_AMMO_SLOT_OFFSET,
            "ammo_slot_stride": PRIMARY_AMMO_SLOT_STRIDE,
            "ammo_slot_count": PRIMARY_AMMO_SLOT_COUNT,
            "step_profile_offset": PRIMARY_PROFILE_OFFSET,
            "step_profile_entry_count": PRIMARY_PROFILE_ENTRY_COUNT,
            "step_profile_entry_stride": PRIMARY_PROFILE_ENTRY_STRIDE,
            "step_profile_qualifier_offset": PRIMARY_PROFILE_QUALIFIER_OFFSET,
            "step_profile_alternate_offset": PRIMARY_PROFILE_ALTERNATE_OFFSET,
        }
    if AMMO_ENTITY_TYPE in entity_types:
        row_layouts[AMMO_ENTITY_TYPE] = {
            "base_va": f"0x{AMMO_BASE_VA:08X}",
            "stride": AMMO_STRIDE,
            "count": AMMO_COUNT,
            "count_scope": "replacement_helper_index_domain",
            "count_note": (
                "row 0..569 is the literal iteration domain of the replacement "
                "helper FUN_005C50F0 (while index < 0x23A); the getter "
                "FUN_005BB1E0 exposes no general upper bound, so the bound is a "
                "helper index domain and not a proven native capacity"),
            "native_capacity_status": "UNKNOWN",
            "source_index_base": 0,
            "initialization_stage": "static_image_pre_constructor",
            "initialization_note": (
                "these rows are the analyzed static image; the +0x68 word is "
                "preserved exactly as stored and is never recomputed from "
                "+0x1C/+0x28/+0x30, and no post-initializer runtime state is "
                "inferred"),
        }
    if AMMO_DESCRIPTOR_ENTITY_TYPE in entity_types:
        descriptor_layout: Dict[str, Any] = {
            "base_va": f"0x{AMMO_DESCRIPTOR_BASE_VA:08X}",
            "stride": AMMO_DESCRIPTOR_STRIDE,
            "count": sum(1 for record in records
                         if record.get("entity_type") == AMMO_DESCRIPTOR_ENTITY_TYPE),
            "count_scope": "referenced_indices",
            "count_note": (
                "only descriptor indices referenced by the captured Ammo rows "
                "(field +0x14) are emitted; unreferenced rows and the descriptor "
                "table capacity are not established"),
            "referenced_by": "ammo field +0x14",
            "window_kind": "consumer_window",
            "window_note": (
                "each emitted descriptor window starts at 0x00AF1894 + "
                "index*0x4C and is read only at the offsets the captured "
                "consumers address; the reference capture describes its own "
                "0x00AF1890 base through physical_origin/physical_origin_delta, "
                "and that delta is not applied here, so a complete physical "
                "record is not claimed"),
            "native_capacity_status": "UNKNOWN",
            "source_index_base": 0,
        }
        if shared_descriptor_secondary:
            shared_va = (AMMO_DESCRIPTOR_BASE_VA
                         + AMMO_DESCRIPTOR_SHARED_INDEX * AMMO_DESCRIPTOR_STRIDE
                         + AMMO_DESCRIPTOR_SHARED_OFFSET)
            descriptor_layout["shared_source_byte_ranges"] = [{
                "descriptor_index": AMMO_DESCRIPTOR_SHARED_INDEX,
                "descriptor_offset": AMMO_DESCRIPTOR_SHARED_OFFSET,
                "secondary_index": AMMO_SECONDARY_SHARED_INDEX,
                "secondary_offset": 0,
                "width": 4,
                "address": f"0x{shared_va:08X}",
                "note": (
                    "descriptor 39 +0x48 and secondary row 0 +0x00 are the same "
                    "four bytes; neither domain is exclusive over this range and "
                    "the descriptor tail word has no established consumer"),
            }]
        row_layouts[AMMO_DESCRIPTOR_ENTITY_TYPE] = descriptor_layout
    if AMMO_SUBVIEW_ENTITY_TYPE in entity_types:
        row_layouts[AMMO_SUBVIEW_ENTITY_TYPE] = {
            "base_va": f"0x{AMMO_SUBVIEW_BASE_VA:08X}",
            "stride": AMMO_SUBVIEW_STRIDE,
            "count": sum(1 for record in records
                         if record.get("entity_type") == AMMO_SUBVIEW_ENTITY_TYPE),
            "count_scope": "referenced_indices",
            "count_note": (
                "only subview indices referenced by the emitted descriptor rows "
                "(field +0x00) are emitted; unreferenced rows and the subview "
                "table capacity are not established"),
            "referenced_by": "ammo_descriptor field +0x00",
            "window_kind": "consumer_window",
            "window_note": (
                "each emitted subview window starts at 0x00B5FF44 + index*0x18 "
                "and is read only at the offsets FUN_00671920 addresses; a "
                "complete physical record is not claimed"),
            "native_capacity_status": "UNKNOWN",
            "source_index_base": 0,
        }
    if AMMO_EFFECT_ENTITY_TYPE in entity_types:
        row_layouts[AMMO_EFFECT_ENTITY_TYPE] = {
            "base_va": f"0x{AMMO_EFFECT_BASE_VA:08X}",
            "stride": AMMO_EFFECT_STRIDE,
            "count": sum(1 for record in records
                         if record.get("entity_type") == AMMO_EFFECT_ENTITY_TYPE),
            "count_scope": "referenced_indices",
            "count_note": (
                "only effect-view indices referenced by the emitted subview rows "
                "(field +0x08) are emitted; unreferenced rows and the effect "
                "table capacity are not established"),
            "referenced_by": "ammo_descriptor_subview field +0x08",
            "window_kind": "consumer_window",
            "window_note": (
                "each emitted effect window starts at 0x00B5FD6C + index*0x20; "
                "only the offsets FUN_00671920 reads are decoded and the rest of "
                "the window keeps UNKNOWN semantics"),
            "consumed_offsets": [f"+0x{offset:02X}"
                                 for offset in AMMO_EFFECT_CONSUMED_OFFSETS],
            "consumer_note": AMMO_EFFECT_CONSUMER_NOTE,
            "native_capacity_status": "UNKNOWN",
            "source_index_base": 0,
        }
    if AMMO_CLASS38_ENTITY_TYPE in entity_types:
        row_layouts[AMMO_CLASS38_ENTITY_TYPE] = {
            "base_va": f"0x{AMMO_CLASS38_BASE_VA:08X}",
            "stride": AMMO_CLASS38_STRIDE,
            "count": sum(1 for record in records
                         if record.get("entity_type") == AMMO_CLASS38_ENTITY_TYPE),
            "count_scope": "referenced_indices",
            "count_note": (
                "only class38 indices referenced by the captured Ammo rows "
                "(field +0x38) are emitted; the class table capacity is not "
                "established"),
            "referenced_by": "ammo field +0x38",
            "native_capacity_status": "UNKNOWN",
            "source_index_base": 0,
        }
    if AMMO_SECONDARY_ENTITY_TYPE in entity_types:
        secondary_layout: Dict[str, Any] = {
            "base_va": f"0x{AMMO_SECONDARY_BASE_VA:08X}",
            "stride": AMMO_SECONDARY_STRIDE,
            "count": sum(1 for record in records
                         if record.get("entity_type") == AMMO_SECONDARY_ENTITY_TYPE),
            "count_scope": "referenced_indices",
            "count_note": (
                "only secondary indices referenced by the emitted class38 rows "
                "(field +0x04) are emitted; the secondary table capacity is not "
                "established"),
            "referenced_by": "ammo_class38 field +0x04",
            "native_capacity_status": "UNKNOWN",
            "source_index_base": 0,
        }
        if shared_descriptor_secondary:
            secondary_layout["shared_source_byte_ranges"] = [{
                "descriptor_index": AMMO_DESCRIPTOR_SHARED_INDEX,
                "descriptor_offset": AMMO_DESCRIPTOR_SHARED_OFFSET,
                "secondary_index": AMMO_SECONDARY_SHARED_INDEX,
                "secondary_offset": 0,
                "width": 4,
                "address": f"0x{AMMO_SECONDARY_BASE_VA:08X}",
                "note": (
                    "secondary row 0 +0x00..+0x03 is descriptor 39 +0x48..+0x4B; "
                    "the two emitted records cover the same four source bytes and "
                    "this is reported instead of a cross-record exclusivity claim"),
            }]
        row_layouts[AMMO_SECONDARY_ENTITY_TYPE] = secondary_layout
    if AMMO_MODEL_VIEW_ENTITY_TYPE in entity_types:
        row_layouts[AMMO_MODEL_VIEW_ENTITY_TYPE] = {
            "base_va": f"0x{AMMO_MODEL_VIEW_BASE_VA:08X}",
            "stride": AMMO_MODEL_VIEW_STRIDE,
            "count": sum(1 for record in records
                         if record.get("entity_type")
                         == AMMO_MODEL_VIEW_ENTITY_TYPE),
            "count_scope": "non_zero_referenced_indices_plus_null_row",
            "count_note": (
                "every non-zero model selector referenced by an emitted Ammo row "
                "(field +0x54) is emitted as one record, plus the null row 0 that "
                "keeps the catalog hole-free; a zero selector is the no-model "
                "sentinel so the null row is not a reference target, and "
                "unreferenced views and the model table capacity are not "
                "established"),
            "referenced_by": "ammo field +0x54",
            "window_kind": "consumer_window",
            "window_note": (
                "each emitted window starts at 0x00AF052C + selector*0x28, the "
                "address the non-zero-selector path of FUN_005BB320 computes and "
                "FUN_005B8CF0 reads once it receives that window; the window is "
                "one stride wide and its last four bytes are the next selector's "
                "cell at 0x00AF0528 + (selector+1)*0x28, kept as an UNKNOWN span "
                "because the paired CMSF2 view holds a different value at the "
                "same index"),
            "kind_offset": AMMO_MODEL_VIEW_KIND_OFFSET,
            "token_offset": AMMO_MODEL_VIEW_TOKEN_OFFSET,
            "native_capacity_status": "UNKNOWN",
            "source_index_base": 0,
        }
    if AMMO_COUNTER_VIEW_ENTITY_TYPE in entity_types:
        row_layouts[AMMO_COUNTER_VIEW_ENTITY_TYPE] = {
            "base_va": f"0x{AMMO_COUNTER_VIEW_BASE_VA:08X}",
            "stride": AMMO_COUNTER_VIEW_STRIDE,
            "count": sum(1 for record in records
                         if record.get("entity_type")
                         == AMMO_COUNTER_VIEW_ENTITY_TYPE),
            "count_scope": "referenced_indices",
            "count_note": (
                "only counter categories referenced by the emitted Ammo rows "
                "(field +0x58) or by the emitted smallarm indexed records "
                "(field +0x174, source FUN_005C204C) are emitted; the native "
                "20-iteration walk 0x0073ABA1..0x0073ABBC over categories 1..20 "
                "ending at 0x00AF173D shows the consumer's own iteration domain "
                "covers categories 0..20, which is an observed index domain and "
                "not a table capacity"),
            "referenced_by": "ammo field +0x58; smallarm indexed-record +0x174",
            "window_kind": "consumer_window",
            "window_note": (
                "each emitted window starts at 0x00AF1444 + category*0x24, which "
                "is the base the three native address computations at "
                "0x0073A873 / 0x0073ABA6 / 0x0073AC19 index; the last four bytes "
                "are the next category's cell at 0x00AF1440 + (category+1)*0x24 "
                "and stay UNKNOWN"),
            "name_offset": AMMO_COUNTER_VIEW_NAME_OFFSET,
            "flag_offsets": list(AMMO_COUNTER_VIEW_FLAG_OFFSETS),
            "icon_offset": AMMO_COUNTER_VIEW_ICON_OFFSET,
            "native_capacity_status": "UNKNOWN",
            "source_index_base": 0,
        }
    if PERSONNEL_SQUAD_ENTITY_TYPE in entity_types:
        row_layouts[PERSONNEL_SQUAD_ENTITY_TYPE] = {
            "base_va": f"0x{PERSONNEL_SQUAD_BASE_VA:08X}",
            "stride": PERSONNEL_SQUAD_STRIDE,
            "count": sum(1 for record in records
                         if record.get("entity_type") == PERSONNEL_SQUAD_ENTITY_TYPE),
            "count_scope": "reachable_referenced_indices",
            "count_note": (
                "only squad indices reached from active normalized formation sub-unit slots or "
                "from type_tag_3 pool candidates are emitted; the native squad table capacity "
                "and unreferenced rows are not established"),
            "referenced_by": (
                "formation children17 slot type_tag 5; type_tag_3 pool candidate child_type 5"),
            "native_capacity_status": "UNKNOWN",
            "source_index_base": 0,
            "key_offset": PERSONNEL_SQUAD_KEY_OFFSET,
            "child_slot_offset": PERSONNEL_SQUAD_CHILD_OFFSET,
            "child_slot_stride": 4,
            "child_slot_count_max": PERSONNEL_SQUAD_CHILD_COUNT,
            "termination": "a zero child team DWORD terminates the native scan",
            "row_prefix_note": (
                "the +0x04 DWORD is the row's own reverse-lookup key (the lookup consumer scans "
                "it); it is decoded separately from the child team index domain"),
        }
    if PERSONNEL_TEAM_ENTITY_TYPE in entity_types:
        row_layouts[PERSONNEL_TEAM_ENTITY_TYPE] = {
            "base_va": f"0x{PERSONNEL_TEAM_BASE_VA:08X}",
            "stride": PERSONNEL_TEAM_STRIDE,
            "count": sum(1 for record in records
                         if record.get("entity_type") == PERSONNEL_TEAM_ENTITY_TYPE),
            "count_scope": "reachable_referenced_indices",
            "count_note": (
                "only team indices reached from formation type_tag 6 slots, from reachable squad "
                "child slots or from type_tag_3 pool candidates are emitted; the native team "
                "table capacity and unreferenced rows are not established"),
            "referenced_by": (
                "formation children17 slot type_tag 6; squad child slot; type_tag_3 pool "
                "candidate child_type 6"),
            "native_capacity_status": "UNKNOWN",
            "source_index_base": 0,
            "key_offset": PERSONNEL_TEAM_KEY_OFFSET,
            "template_row_offset": PERSONNEL_TEAM_TEMPLATE_OFFSET,
            "template_row_bytes": PERSONNEL_TEAM_TEMPLATE_ROW_BYTES,
            "template_row_count_max": PERSONNEL_TEAM_TEMPLATE_COUNT,
            "termination": (
                "a zero first DWORD in a template row terminates the native scan"),
            "row_prefix_note": (
                "the +0x04 DWORD is the row's own reverse-lookup key; the second DWORD of each "
                "8-byte template row has no established consumer semantics and stays UNKNOWN"),
        }
    if PERSONNEL_TEMPLATE_ENTITY_TYPE in entity_types:
        row_layouts[PERSONNEL_TEMPLATE_ENTITY_TYPE] = {
            "base_va": f"0x{PERSONNEL_TEMPLATE_READER_BASE_VA:08X}",
            "stride": PERSONNEL_TEMPLATE_READER_STRIDE,
            "count": sum(1 for record in records
                         if record.get("entity_type") == PERSONNEL_TEMPLATE_ENTITY_TYPE),
            "count_scope": "reachable_referenced_indices",
            "count_note": (
                "only template indices reached from reachable team template rows or from "
                "crew-template slots are emitted; the reader scan bound is not a native "
                "capacity, and unreferenced rows stay unread"),
            "referenced_by": (
                "reachable team template rows (first DWORD of each 8-byte row); crew-template "
                "slot dword0 (active tag-4 crew templates)"),
            "native_capacity_status": "UNKNOWN",
            "source_index_base": 0,
            "reader_payload_bytes": PERSONNEL_TEMPLATE_READER_PAYLOAD_BYTES,
            "consumer_view_offset": PERSONNEL_TEMPLATE_READER_VIEW_OFFSET,
            "reader_scan_bound": {
                "start_va": f"0x{PERSONNEL_TEMPLATE_READER_BASE_VA:08X}",
                "end_exclusive_va": (
                    f"0x{PERSONNEL_TEMPLATE_READER_BASE_VA + PERSONNEL_TEMPLATE_READER_SCAN_ENTRIES * PERSONNEL_TEMPLATE_READER_STRIDE:08X}"),
                "entry_count": PERSONNEL_TEMPLATE_READER_SCAN_ENTRIES,
                "scope": (
                    "observed reader scan bound (not an array bound and not a native capacity)"),
            },
            "payload_note": (
                "0x14-byte payload: leading wire key at +0x00, role/class DWORD at +0x04, "
                "profile index at +0x08, weapon-definition indices at +0x0C and +0x10; the "
                "trailing +0x14 DWORD lies outside the payload (next indexed record's self "
                "index) and stays UNKNOWN"),
        }
    if PERSONNEL_PROFILE_ENTITY_TYPE in entity_types:
        row_layouts[PERSONNEL_PROFILE_ENTITY_TYPE] = {
            "base_va": f"0x{PERSONNEL_PROFILE_BASE_VA:08X}",
            "stride": PERSONNEL_PROFILE_STRIDE,
            "count": sum(1 for record in records
                         if record.get("entity_type") == PERSONNEL_PROFILE_ENTITY_TYPE),
            "count_scope": "referenced_indices_plus_native_fallback_domain",
            "count_note": (
                "rows directly referenced by reachable soldier templates plus the native "
                "selector fallback rows 0..4 are emitted; the table capacity and unreferenced "
                "rows are not established"),
            "referenced_by": (
                "soldier template +0x08 profile index; FUN_006A5460 recursive selector fallback "
                "over rows 0..4"),
            "native_capacity_status": "UNKNOWN",
            "source_index_base": 0,
            "prefix_bytes": 4,
            "selector_entry_stride": 0x14,
            "selector_entry_count": 0x30,
            "selector_entry_layout": (
                "result DWORD at entry +0x00, predicate DWORDs at +0x04/+0x08/+0x0C/+0x10; a "
                "zero result terminates the native loop"),
            "fallback_domain": {
                "indices": list(PERSONNEL_PROFILE_FALLBACK_INDICES),
                "end_exclusive_va": f"0x{PERSONNEL_PROFILE_FALLBACK_END_VA:08X}",
                "consumer": PERSONNEL_PROFILE_FALLBACK_RESOLVER,
                "execution": "conditional (recursive fallback, not every call)",
                "note": (
                    "a row with no matching selector returns its own entry 0 result DWORD, so a "
                    "row-level entry 0 is a real result rather than an absent reference"),
            },
            "geometry_note": (
                "the 4-byte prefix plus 48 * 0x14 selector entries tiles the 0x3C4-byte row "
                "exactly; entries at and after the zero-result terminator are decoded only as "
                "INFERRED/inactive"),
        }
    if PERSONNEL_DEF38_ENTITY_TYPE in entity_types:
        row_layouts[PERSONNEL_DEF38_ENTITY_TYPE] = {
            "base_va": f"0x{PERSONNEL_DEF38_BASE_VA:08X}",
            "stride": PERSONNEL_DEF38_STRIDE,
            "count": sum(1 for record in records
                         if record.get("entity_type") == PERSONNEL_DEF38_ENTITY_TYPE),
            "count_scope": "referenced_indices",
            "count_note": (
                "only definition-38 indices referenced by reachable soldier templates "
                "(template +0x0C) are emitted; the domain's real row origin and capacity are not "
                "established"),
            "referenced_by": "soldier template +0x0C weapon_definition_38_id",
            "window_kind": "consumer_window",
            "window_note": (
                "each emitted record starts at 0x00B66CB4 + index*0x38 and is the "
                "consumer-address slice; a complete physical row is not claimed"),
            "native_capacity_status": "UNKNOWN",
            "source_index_base": 0,
            "ammo_pair_consumer_policy": (
                "the two +0x18/+0x1C and +0x20/+0x24 (packet id, count) pairs are decoded for "
                "the one CMBS consumer that reads this slice's pairs, the id-first inventory "
                "FUN_006BD420; it stops when the packet id is zero and does not read the paired "
                "count of that slot, so the count-first FUN_006AA820 rule is not applied here"),
        }
    if PERSONNEL_DEF40_ENTITY_TYPE in entity_types:
        row_layouts[PERSONNEL_DEF40_ENTITY_TYPE] = {
            "base_va": f"0x{PERSONNEL_DEF40_BASE_VA:08X}",
            "stride": PERSONNEL_DEF40_STRIDE,
            "count": sum(1 for record in records
                         if record.get("entity_type") == PERSONNEL_DEF40_ENTITY_TYPE),
            "count_scope": "referenced_indices",
            "count_note": (
                "only definition-40 indices referenced by reachable soldier templates "
                "(template +0x10) are emitted; the domain's real row origin and capacity are not "
                "established"),
            "referenced_by": "soldier template +0x10 weapon_definition_40_id",
            "window_kind": "consumer_window",
            "window_note": (
                "each emitted record starts at 0x00B63B54 + index*0x40 and is the "
                "consumer-address slice; the +0x3C DWORD is excluded and stays UNKNOWN"),
            "native_capacity_status": "UNKNOWN",
            "source_index_base": 0,
            "consumer_subviews_policy": (
                "the +0x1C byte-predicate view and the +0x26 boolean normalization are reported "
                "as consumer_subviews over already-decoded bytes and are never counted a second "
                "time in decoded_fields"),
            "ammo_pair_consumer_policy": (
                "the three +0x00/+0x04, +0x08/+0x0C, +0x10/+0x14 (packet id, count) pairs are "
                "decoded once as the union of the two CMBS consumers' reads: count-first "
                "FUN_006AA820 stops when the signed count is below 1 (so that slot's packet id "
                "is not read by it) and id-first FUN_006BD420 stops when the packet id is zero "
                "(so that slot's count is not read by it). The builder's read sets are carried "
                "as ammo_pair_consumer_views; a guard read is decoded but is not an active "
                "request, and no undecoded-terminator placeholder exists"),
        }
    if PERSONNEL_SMALLARM_ENTITY_TYPE in entity_types:
        row_layouts[PERSONNEL_SMALLARM_ENTITY_TYPE] = {
            "base_va": f"0x{PERSONNEL_SMALLARM_BASE_VA:08X}",
            "stride": PERSONNEL_SMALLARM_STRIDE,
            "count": sum(1 for record in records
                         if record.get("entity_type") == PERSONNEL_SMALLARM_ENTITY_TYPE),
            "count_scope": "referenced_indices",
            "count_note": (
                "only smallarm indices reached through the definition-40 +0x18 class DWORD "
                "(consumer gate 1..26, plus the conditional 0x1C weather alias) are emitted; the "
                "table capacity and unreferenced rows are not established"),
            "referenced_by": "weapon definition 40 field +0x18 smallarm_class_index",
            "native_capacity_status": "UNKNOWN",
            "source_index_base": 0,
            "indexed_record_note": (
                "records start at the indexed record base 0x00BF6160 + index*0x2A4; the legacy "
                "0x00BF6180 consumer view is indexed record +0x20 and is no longer used as a "
                "slice origin"),
            "quantity_bound_offset": PERSONNEL_SMALLARM_QUANTITY_BOUND_OFFSET,
            "ammo_list": {
                "offset": PERSONNEL_SMALLARM_LIST_OFFSET,
                "slot_stride": PERSONNEL_SMALLARM_LIST_SLOT_BYTES,
                "slot_count_max": PERSONNEL_SMALLARM_LIST_SLOT_COUNT,
                "slot_layout": "u32 Ammo id, f32 quantity, f32 clamp-compare value",
                "termination": (
                    "a zero Ammo id stops the source FUN_005C0DD0 factory list scan "
                    "(005C0EA9 JZ 005C0F30)"),
                "identity_domain": "CMBS.Ammo",
                "consumer_scope": (
                    "source smallarm cache/factory path FUN_005C0DD0; the fixed 24-entry "
                    "enumeration in convert_cmbs_smallarm_inventory is a conservative "
                    "enumerator, not a second native consumer"),
            },
        }
    # Appearance and support rows come from their own source modules; their
    # geometry is taken verbatim from those modules' identity metadata so this
    # document never re-derives a base/stride or equates a consumer window with
    # a physical allocation. Only entity types that actually carry records get a
    # layout.
    if personnel_reference_closure is not None:
        # Each source module publishes its own identity domains; the loop only
        # adds a layout for an entity type this run actually emitted. An entity
        # type the document already describes (ammo, D38, D40) is never
        # rewritten, so a module's identity statement cannot overwrite the
        # established field accounting or geometry of an existing domain.
        for source_key, source_module in (
                ("appearance_source", "source_appearance_records.py"),
                ("support_source", "source_support_records.py"),
                ("personnel_dependency_source",
                 "source_personnel_dependency_records.py")):
            section = (personnel_reference_closure or {}).get(source_key) or {}
            domains = section.get("identity_domains") or {}
            for entity_type, geometry in domains.items():
                if entity_type not in entity_types or entity_type in row_layouts:
                    continue
                row_layouts[entity_type] = {
                    "base_va": (geometry.get("row_base_va")
                                or geometry.get("window_base_va")),
                    "stride": geometry.get("row_stride_bytes",
                                           geometry.get("stride_bytes")),
                    "count": sum(1 for record in records
                                 if record.get("entity_type") == entity_type),
                    "count_scope": geometry.get("count_scope", "referenced_indices"),
                    "count_note": geometry.get(
                        "count_semantics",
                        "only referenced indices are emitted; the native table capacity is "
                        "not established"),
                    "native_capacity_status": "UNKNOWN",
                    "source_index_base": 0,
                    "source_geometry": geometry,
                    "source_module": source_module,
                    "window_scope_note": (
                        "a consumer window is not a physical allocation; bytes outside the "
                        "canonical raw window were never read and are not part of raw_bytes or "
                        "unknown_spans"),
                }
                if geometry.get("canonical_raw_bytes") is not None:
                    row_layouts[entity_type]["canonical_raw_bytes"] = geometry[
                        "canonical_raw_bytes"]
                if geometry.get("unread_ranges_outside_canonical_raw") is not None:
                    row_layouts[entity_type][
                        "unread_ranges_outside_canonical_raw"] = geometry[
                            "unread_ranges_outside_canonical_raw"]
        # The option-control layout is the alias view whose canonical window is
        # exactly the eight bytes it shares with the preceding option-item
        # window, so the declaration is owned by that layout and lists the
        # option record that covers the same bytes.
        _declare_appearance_control_alias_ranges(row_layouts, records)
    document = {
        "schema": SOURCE_FIELDS_SCHEMA,
        "source_title": SOURCE_TITLE,
        "source_version": SOURCE_SPEC_VERSION,
        "generated_at": iso_now,
        "extractor": "parser_cmbs.py",
        "field_semantics_scope": (
            "Per-field evidence grades are inside each record's decoded_fields; "
            "bytes without a decoded field are listed in unknown_spans and are "
            "marked UNKNOWN. This artifact makes no whole-record semantic claim."
        ),
        "source_binary": {
            "file_name": os.path.basename(pe.filepath),
            "file_size": len(pe.data),
            "image_base": f"0x{pe.image_base:08X}",
            "sections": [
                {
                    "name": sec.name,
                    "virtual_address": f"0x{sec.virtual_address:08X}",
                    "virtual_size": sec.virtual_size,
                    "pointer_to_raw_data": sec.pointer_to_raw_data,
                    "size_of_raw_data": sec.size_of_raw_data,
                    "file_backed_extent": MiniPE._file_backed_extent(sec),
                }
                for sec in pe.sections
            ],
        },
        "row_layouts": row_layouts,
        "records": records,
    }
    if personnel_reference_closure is not None:
        document["source_reference_closure"] = personnel_reference_closure
    return document


def build_source_fields_document_with_text(
        pe: MiniPE, records: List[Dict[str, Any]],
        source_text_sections: List[Dict[str, Any]],
        personnel_reference_closure: Optional[Dict[str, Any]] = None
        ) -> Dict[str, Any]:
    """Adds the additive top-level source_text_sections evidence.

    The base document builder and its EXE record list stay unchanged; the
    text-section evidence and the optional personnel reference closure are
    attached as separate top-level keys.
    """
    document = build_source_fields_document(
        pe, records, personnel_reference_closure=personnel_reference_closure)
    document["source_text_sections"] = list(source_text_sections)
    return document


# ==============================================================================
# 1. Dictionary Extractor (strings.txt -> Name Dictionary)
# ==============================================================================

_NAME_SECTION_TITLE = "Name"
_NAME_ENTRY_TAG = "E"
_NAME_TRANSLATION_TAGS: Tuple[Tuple[str, str], ...] = (
    ("G", "de"),
    ("F", "fr"),
    ("S", "es"),
    ("I", "it"),
    ("P", "pl"),
)
_NAME_TRANSLATION_CODES = dict(_NAME_TRANSLATION_TAGS)


def _split_source_text_lines(data: bytes) -> List[Dict[str, Any]]:
    """Splits raw source bytes into universal-newline lines with exact offsets.

    The existing extractor reads the file in Python text mode with encoding
    "latin1" and newline=None: CRLF, CR and LF are all line terminators, and
    latin1 maps one byte to one code point. Splitting the bytes directly keeps
    file-byte offsets exact while reproducing that line numbering.
    """
    lines: List[Dict[str, Any]] = []
    size = len(data)
    pos = 0
    line_number = 0
    while pos < size:
        line_number += 1
        start = pos
        scan = pos
        while scan < size and data[scan] not in (0x0A, 0x0D):
            scan += 1
        content_end = scan
        if scan >= size:
            terminator = "NONE"
            pos = size
        elif data[scan] == 0x0D and scan + 1 < size and data[scan + 1] == 0x0A:
            terminator = "CRLF"
            pos = scan + 2
        elif data[scan] == 0x0D:
            terminator = "CR"
            pos = scan + 1
        else:
            terminator = "LF"
            pos = scan + 1
        lines.append({
            "line_index": line_number - 1,
            "line_number": line_number,
            "byte_offset": start,
            "content_end": content_end,
            "byte_end": pos,
            "content_length": content_end - start,
            "byte_length": pos - start,
            "terminator": terminator,
            "text": data[start:content_end].decode("latin1"),
        })
    return lines


def _source_line_role_note(role: str, tag: Optional[str] = None,
                           text: Optional[str] = None) -> str:
    """Explains why a preserved line contributes no normalized dictionary field."""
    if role == "unknown_tag" and tag is not None:
        return (
            f"unrecognized tag <{tag}> preserved verbatim; the normalized "
            "extractor skips it and assigns it no translation semantics"
        )
    if role == "malformed_tag" and text:
        return (
            f"malformed tag-like line {text[:80]!r} preserved verbatim; it is "
            "explicitly not an entry or a translation"
        )
    notes = {
        "blank": "blank line preserved verbatim; the normalized extractor skips it",
        "comment": (
            "comment line preserved verbatim; the normalized extractor skips it"
        ),
        "unknown_tag": (
            "unrecognized tag preserved verbatim; the normalized extractor skips "
            "it and assigns it no translation semantics"
        ),
        "malformed_tag": (
            "malformed tag-like line without a closing '>' preserved verbatim; it "
            "is explicitly not an entry or a translation"
        ),
        "orphan_translation": (
            "translation tag before the first <E> entry preserved verbatim; the "
            "normalized extractor does not attach it to any entry"
        ),
        "other_text": "non-tag text line preserved verbatim",
    }
    return notes.get(role, f"line with role {role!r} preserved verbatim")


def _parse_name_section_source(strings_path: str) -> Dict[str, Any]:
    """Single internal parser for normalized Name entries and raw evidence.

    Normalized entry construction matches the historical extractor exactly;
    the same pass also records every source line, its byte/line bounds, tag
    role and entry block so the artifact does not need a second scanner.
    """
    with open(strings_path, "rb") as handle:
        data = handle.read()
    lines = _split_source_text_lines(data)

    header_index: Optional[int] = None
    for index, line in enumerate(lines):
        if line["text"].strip() == _NAME_SECTION_TITLE:
            header_index = index
            break

    parsed: Dict[str, Any] = {
        "strings_path": str(strings_path),
        "data": data,
        "lines": lines,
        "header_index": header_index,
        "section_end_index": None,
        "section_end_byte": None,
        "termination": {},
        "normalized_entries": [],
        "entry_line_indices": [],
        "entry_spans": [],
        "line_roles": {},
        "status": "missing",
    }
    if header_index is None:
        parsed["termination"] = {
            "kind": "header_not_found",
            "searched_line_count": len(lines),
            "byte_offset": len(data),
            "note": (
                "no line matched line.strip() == 'Name'; a missing Name section "
                "is recorded explicitly instead of claiming a parsed empty section"
            ),
        }
        return parsed

    normalized_entries: List[Dict[str, Any]] = []
    entry_line_indices: List[int] = []
    line_roles: Dict[int, Dict[str, Any]] = {}
    current: Optional[Dict[str, Any]] = None
    current_index: Optional[int] = None
    section_end_index = len(lines)
    boundary_line: Optional[Dict[str, Any]] = None

    for index in range(header_index + 1, len(lines)):
        line = lines[index]
        text = line["text"]
        stripped = text.strip()
        if not stripped.startswith("<") and stripped and not stripped.startswith("/"):
            section_end_index = index
            boundary_line = line
            break

        tag: Optional[str] = None
        role = "blank"
        role_text: Optional[str] = None
        language: Optional[str] = None
        if stripped == "":
            role = "blank"
        elif stripped.startswith("/"):
            role = "comment"
            role_text = stripped
        elif stripped.startswith("<"):
            close = stripped.find(">")
            if close < 0:
                role = "malformed_tag"
                role_text = stripped
            else:
                tag = stripped[1:close]
                if tag == _NAME_ENTRY_TAG:
                    if current is not None:
                        normalized_entries.append(current)
                    current_index = len(normalized_entries)
                    entry_line_indices.append(index)
                    role_text = stripped[3:].strip()
                    current = {
                        "source_title": SOURCE_TITLE,
                        "source_section": "Name",
                        "source_index": current_index,
                        "text": role_text,
                        "translations": {},
                        "semantic": (
                            "Formation / Unit / Vehicle name string entry in UI "
                            "dictionary"
                        ),
                        "target_ref": None,
                        "evidence": "VERIFIED",
                        "necessity": "REQUIRED",
                        "source_ref": (
                            f"CMBS_strings.txt:Line {line['line_number']}"
                        ),
                        "override": None,
                        "note": "",
                    }
                    role = "entry"
                elif tag in _NAME_TRANSLATION_CODES:
                    role_text = stripped[3:].strip()
                    language = _NAME_TRANSLATION_CODES[tag]
                    if current is None:
                        role = "orphan_translation"
                    else:
                        role = "translation"
                        current["translations"][language] = role_text
                else:
                    role = "unknown_tag"
                    role_text = stripped
        else:
            # The branch above terminated the loop for this shape; keep the
            # classification explicit so a future rule change cannot drop it.
            role = "other_text"
            role_text = stripped

        line_roles[index] = {
            "role": role,
            "tag": tag,
            "text": role_text,
            "language": language,
            "entry_index": current_index,
        }

    if current is not None:
        normalized_entries.append(current)

    if section_end_index < len(lines):
        section_end_byte = lines[section_end_index]["byte_offset"]
    else:
        section_end_byte = len(data)

    if boundary_line is not None:
        termination: Dict[str, Any] = {
            "kind": "non_entry_content",
            "byte_offset": section_end_byte,
            "boundary_line_index": section_end_index,
            "boundary_line_number": boundary_line["line_number"],
            "content_length": boundary_line["content_length"],
            "terminator": boundary_line["terminator"],
            "raw_hex": data[
                boundary_line["byte_offset"]:boundary_line["byte_end"]
            ].hex(),
            "decoded_preview_latin1": boundary_line["text"][:160],
            "note": (
                "first non-empty line after the header that starts with neither "
                "'<' nor '/' terminates the section; it is outside the selected "
                "section and the normalized extractor stops before it"
            ),
        }
    else:
        termination = {
            "kind": "eof",
            "byte_offset": len(data),
            "note": "section text continues to EOF; EOF is the observed boundary",
        }
    if section_end_index > header_index:
        last_line = lines[section_end_index - 1]
        termination.update({
            "section_last_line_index": last_line["line_index"],
            "section_last_line_number": last_line["line_number"],
            "section_last_terminator": last_line["terminator"],
            "section_last_line_has_terminator": (
                last_line["terminator"] != "NONE"
            ),
        })

    entry_spans: List[Dict[str, Any]] = []
    for entry_index, start_index in enumerate(entry_line_indices):
        if entry_index + 1 < len(entry_line_indices):
            end_index = entry_line_indices[entry_index + 1]
        else:
            end_index = section_end_index
        if end_index < len(lines):
            end_byte = lines[end_index]["byte_offset"]
        else:
            end_byte = section_end_byte
        entry_spans.append({
            "source_index": entry_index,
            "start_line_index": start_index,
            "end_line_index": end_index,
            "start_byte": lines[start_index]["byte_offset"],
            "end_byte": end_byte,
        })

    parsed.update({
        "section_end_index": section_end_index,
        "section_end_byte": section_end_byte,
        "termination": termination,
        "normalized_entries": normalized_entries,
        "entry_line_indices": entry_line_indices,
        "entry_spans": entry_spans,
        "line_roles": line_roles,
        "status": "present" if normalized_entries else "present_no_entries",
    })
    return parsed


def _source_text_line_evidence(data: bytes, line: Dict[str, Any], role: str,
                               tag: Optional[str], text: Optional[str],
                               language: Optional[str],
                               entry_index: Optional[int]) -> Dict[str, Any]:
    """Builds one byte-exact line record for the selected source section."""
    indent_length = len(line["text"]) - len(line["text"].lstrip())
    start = line["byte_offset"]
    return {
        "line_index": line["line_index"],
        "line_number": line["line_number"],
        "byte_offset": start,
        "byte_length": line["byte_length"],
        "content_length": line["content_length"],
        "terminator": line["terminator"],
        "terminator_hex": data[line["content_end"]:line["byte_end"]].hex(),
        "raw_hex": data[start:line["byte_end"]].hex(),
        "decoded_content_latin1": line["text"],
        "leading_whitespace_length": indent_length,
        "leading_whitespace_hex": data[start:start + indent_length].hex(),
        "role": role,
        "tag": tag,
        "text": text,
        "language": language,
        "entry_index": entry_index,
    }


def _name_line_decoded_fields(
        raw_bytes: bytes, relative_offset: int, line: Dict[str, Any],
        tag_field_name: str, payload_field_name: str
        ) -> Tuple[List[Dict[str, Any]], List[Tuple[int, int, str]]]:
    """Builds exact tag/payload spans and syntax-whitespace notes for one line.

    The 3-byte tag marker, the trimmed latin1 payload and the physical line
    terminator each get their own span. Whitespace before the tag, between the
    tag and the payload, and after the payload is reported as syntax-only
    UNKNOWN bytes, never absorbed into the payload span. An empty payload
    produces no positive-width payload field.
    """
    content = line["text"]
    content_length = line["content_length"]
    leading_ws = len(content) - len(content.lstrip())
    trailing_ws = len(content) - len(content.rstrip())
    fields: List[Dict[str, Any]] = []
    notes: List[Tuple[int, int, str]] = []

    tag_start = leading_ws
    tag_end = tag_start + 3
    fields.append(_field_entry(
        raw_bytes, relative_offset + tag_start, 3, "ascii",
        tag_field_name, content[tag_start:tag_end], "VERIFIED",
        "exact 3-byte recognized tag marker; its value is the original "
        "marker text"))

    payload_region_start = tag_end
    payload_region_end = content_length - trailing_ws
    payload_region = content[payload_region_start:payload_region_end]
    payload_lead = len(payload_region) - len(payload_region.lstrip())
    payload_trail = len(payload_region) - len(payload_region.rstrip())
    payload_start = payload_region_start + payload_lead
    payload_end = payload_region_end - payload_trail

    if tag_start > 0:
        notes.append((
            relative_offset, relative_offset + tag_start,
            "leading whitespace before the tag marker; syntax spacing only, "
            "not dictionary text",
        ))
    if payload_start > payload_region_start:
        notes.append((
            relative_offset + payload_region_start,
            relative_offset + payload_start,
            "whitespace between the tag marker and the payload; syntax "
            "separator only, not dictionary text",
        ))
    if payload_end > payload_start:
        fields.append(_field_entry(
            raw_bytes, relative_offset + payload_start,
            payload_end - payload_start, "latin1-policy",
            payload_field_name, content[payload_start:payload_end],
            "VERIFIED",
            "trimmed latin1 dictionary payload bytes only; offset and width "
            "locate the value bytes exactly"))
    if content_length > payload_end:
        notes.append((
            relative_offset + payload_end,
            relative_offset + content_length,
            "trailing whitespace after the tag marker or payload; syntax "
            "spacing only, not dictionary text",
        ))

    terminator_width = line["byte_length"] - content_length
    if terminator_width > 0:
        fields.append(_field_entry(
            raw_bytes, relative_offset + content_length,
            terminator_width, "raw-bytes", "line_terminator",
            line["terminator"], "VERIFIED",
            "physical line terminator bytes; independent of the payload span"))
    return fields, notes


def _name_entry_evidence(data: bytes, lines: List[Dict[str, Any]],
                         parsed: Dict[str, Any],
                         span: Dict[str, Any]) -> Dict[str, Any]:
    """Builds one entry block: interval, raw bytes, fields and UNKNOWN spans."""
    start = span["start_byte"]
    end = span["end_byte"]
    raw_bytes = data[start:end]
    start_index = span["start_line_index"]
    end_index = span["end_line_index"]
    source_index = span["source_index"]
    normalized = parsed["normalized_entries"][source_index]

    decoded_fields: List[Dict[str, Any]] = []
    span_notes: List[Tuple[int, int, str]] = []
    occurrences: List[Dict[str, Any]] = []
    occurrence_counts: Dict[str, int] = {}

    for index in range(start_index, end_index):
        line = lines[index]
        info = parsed["line_roles"][index]
        offset = line["byte_offset"] - start
        role = info["role"]
        if role == "entry":
            line_fields, line_notes = _name_line_decoded_fields(
                raw_bytes, offset, line, "name_entry_tag", "name_entry_text")
            decoded_fields.extend(line_fields)
            span_notes.extend(line_notes)
        elif role == "translation":
            language = info["language"]
            line_fields, line_notes = _name_line_decoded_fields(
                raw_bytes, offset, line,
                f"translation_{language}_tag",
                f"translation_{language}_text")
            decoded_fields.extend(line_fields)
            span_notes.extend(line_notes)
            occurrence_index = occurrence_counts.get(language, 0)
            occurrence_counts[language] = occurrence_index + 1
            occurrences.append({
                "language": language,
                "tag": info["tag"],
                "line_number": line["line_number"],
                "text": info["text"],
                "occurrence_index": occurrence_index,
                "duplicate_occurrence": occurrence_index > 0,
            })
        else:
            span_notes.append((
                offset, offset + line["byte_length"],
                _source_line_role_note(role, info["tag"], info["text"]),
            ))

    accounting = _build_field_accounting(raw_bytes, decoded_fields, span_notes)
    entry_line = lines[start_index]
    return {
        "source_index": source_index,
        "normalized_source_index": source_index,
        "status": "ok",
        "text_empty": normalized["text"] == "",
        "tag": _NAME_ENTRY_TAG,
        "line_index_start": start_index,
        "line_index_end_exclusive": end_index,
        "line_number_start": entry_line["line_number"],
        "line_number_end_inclusive": lines[end_index - 1]["line_number"],
        "byte_offset": start,
        "byte_length": end - start,
        "raw_hex": raw_bytes.hex(),
        "offsets_relative_to": "byte_offset",
        "decoded_latin1_text": entry_line["text"],
        "terminator": entry_line["terminator"],
        "normalized_text": normalized["text"],
        "normalized_translations": dict(normalized["translations"]),
        "source_ref": normalized["source_ref"],
        "translation_tag_occurrences": occurrences,
        "decoded_fields": accounting["decoded_fields"],
        "unknown_spans": accounting["unknown_spans"],
        "overlap_spans": accounting["overlap_spans"],
        "byte_accounting": accounting["byte_accounting"],
    }


def _name_section_header_piece(data: bytes,
                               header_line: Dict[str, Any]) -> Dict[str, Any]:
    """Accounts for the header line with exact marker and whitespace spans."""
    raw_bytes = data[header_line["byte_offset"]:header_line["byte_end"]]
    content = header_line["text"]
    content_length = header_line["content_length"]
    leading_ws = len(content) - len(content.lstrip())
    marker_width = len(content.strip())
    decoded_fields: List[Dict[str, Any]] = []
    span_notes: List[Tuple[int, int, str]] = []
    if leading_ws > 0:
        span_notes.append((
            0, leading_ws,
            "leading whitespace before the section header marker; syntax "
            "spacing only, not marker text",
        ))
    if marker_width > 0:
        decoded_fields.append(_field_entry(
            raw_bytes, leading_ws, marker_width, "ascii",
            "section_header_text",
            content[leading_ws:leading_ws + marker_width], "VERIFIED",
            "exact section header marker bytes; the extractor matches "
            "line.strip() == 'Name' and this field covers only the marker, "
            "not surrounding whitespace"))
    if content_length > leading_ws + marker_width:
        span_notes.append((
            leading_ws + marker_width, content_length,
            "trailing whitespace after the section header marker; syntax "
            "spacing only, not marker text",
        ))
    terminator_width = (
        header_line["byte_length"] - header_line["content_length"]
    )
    if terminator_width > 0:
        decoded_fields.append(_field_entry(
            raw_bytes, header_line["content_length"], terminator_width,
            "raw-bytes", "line_terminator", header_line["terminator"],
            "VERIFIED",
            "physical line terminator bytes; independent of the header marker"))
    accounting = _build_field_accounting(raw_bytes, decoded_fields, span_notes)
    return {
        "kind": "header",
        "byte_offset": header_line["byte_offset"],
        "byte_length": header_line["byte_length"],
        "line_index_start": header_line["line_index"],
        "line_index_end_exclusive": header_line["line_index"] + 1,
        "line_number_start": header_line["line_number"],
        "line_number_end_inclusive": header_line["line_number"],
        "line_count": 1,
        "raw_hex": raw_bytes.hex(),
        "decoded_fields": accounting["decoded_fields"],
        "unknown_spans": accounting["unknown_spans"],
        "overlap_spans": accounting["overlap_spans"],
        "byte_accounting": accounting["byte_accounting"],
    }


def _name_section_region_piece(data: bytes, lines: List[Dict[str, Any]],
                               parsed: Dict[str, Any],
                               start_index: int, end_index: int,
                               start_byte: int, end_byte: int,
                               kind: str) -> Dict[str, Any]:
    """Accounts for a non-entry region (pre-entry or post-entry) losslessly."""
    raw_bytes = data[start_byte:end_byte]
    span_notes: List[Tuple[int, int, str]] = []
    for index in range(start_index, end_index):
        line = lines[index]
        info = parsed["line_roles"][index]
        offset = line["byte_offset"] - start_byte
        span_notes.append((
            offset, offset + line["byte_length"],
            _source_line_role_note(info["role"], info["tag"], info["text"]),
        ))
    accounting = _build_field_accounting(raw_bytes, [], span_notes)
    line_count = end_index - start_index
    return {
        "kind": kind,
        "byte_offset": start_byte,
        "byte_length": end_byte - start_byte,
        "line_index_start": start_index,
        "line_index_end_exclusive": end_index,
        "line_number_start": (
            lines[start_index]["line_number"] if line_count else None
        ),
        "line_number_end_inclusive": (
            lines[end_index - 1]["line_number"] if line_count else None
        ),
        "line_count": line_count,
        "raw_hex": raw_bytes.hex(),
        "decoded_fields": accounting["decoded_fields"],
        "unknown_spans": accounting["unknown_spans"],
        "overlap_spans": accounting["overlap_spans"],
        "byte_accounting": accounting["byte_accounting"],
    }


def _name_section_layout(intervals: List[Tuple[str, int, int]],
                         section_start: int,
                         section_end: int) -> Dict[str, Any]:
    """Checks that the section partition is contiguous and non-overlapping."""
    ordered = sorted(intervals, key=lambda item: (item[1], item[2]))
    gaps: List[Dict[str, Any]] = []
    overlaps: List[Dict[str, Any]] = []
    assigned_bytes = 0
    cursor = section_start
    for label, start, end in ordered:
        clipped_start = max(start, section_start)
        clipped_end = min(end, section_end)
        if clipped_end <= clipped_start:
            continue
        assigned_bytes += clipped_end - clipped_start
        if clipped_start > cursor:
            gaps.append({
                "before_piece": label,
                "byte_offset": cursor,
                "byte_length": clipped_start - cursor,
            })
        elif clipped_start < cursor:
            overlaps.append({
                "at_piece": label,
                "byte_offset": clipped_start,
                "byte_length": min(cursor, clipped_end) - clipped_start,
            })
        cursor = max(cursor, clipped_end)
    if cursor < section_end:
        gaps.append({
            "before_piece": "unaccounted_tail",
            "byte_offset": cursor,
            "byte_length": section_end - cursor,
        })
    return {
        "section_bytes": section_end - section_start,
        "assigned_bytes": assigned_bytes,
        "unaccounted_bytes": sum(item["byte_length"] for item in gaps),
        "overlap_bytes": sum(item["byte_length"] for item in overlaps),
        "contiguous": not gaps and not overlaps,
        "gaps": gaps,
        "overlaps": overlaps,
    }


def _name_section_evidence(parsed: Dict[str, Any]) -> Dict[str, Any]:
    """Builds the byte-exact Name section object for source_text_sections."""
    data = parsed["data"]
    lines = parsed["lines"]
    header_index = parsed["header_index"]
    section: Dict[str, Any] = {
        "section": _NAME_SECTION_TITLE,
        "schema": SOURCE_TEXT_SECTION_SCHEMA,
        "source_title": SOURCE_TITLE,
        "source_kind": "text",
        "source_file": {
            "file_name": os.path.basename(parsed["strings_path"]),
            "file_size": len(data),
            "line_count": len(lines),
        },
        "text_decoding": {
            "decode_policy": "latin1",
            "policy_source": (
                "existing extract_name_dictionary contract (Python text mode, "
                "encoding='latin1')"
            ),
            "byte_to_codepoint": (
                "one byte -> one Unicode code point in U+0000..U+00FF"
            ),
            "reversible": True,
            "codepage_claim": None,
            "note": (
                "latin1 is used as a reversible byte-preserving decode policy; "
                "it is not proof that the file's original localization codepage "
                "is Windows-1252, ISO-8859-1 or any other codepage"
            ),
        },
        "extractor_rule": {
            "header": (
                "the first line whose line.strip() == 'Name' starts the section"
            ),
            "entries": (
                "line.strip().startswith('<E>') starts a normalized entry; its "
                "text is line.strip()[3:].strip()"
            ),
            "translations": (
                "line.strip().startswith('<G>'/'<F>'/'<S>'/'<I>'/'<P>') attaches "
                "that language to the current entry; a later duplicate tag "
                "overwrites the normalized value while every occurrence stays in "
                "the raw evidence"
            ),
            "section_end": (
                "the first non-empty line after the header that starts with "
                "neither '<' nor '/' terminates the section; EOF also terminates "
                "it"
            ),
            "ignored_but_preserved": (
                "blank, comment ('/' prefix), unrecognized-tag and "
                "malformed-tag lines are recorded verbatim and never treated as "
                "entry or translation fields"
            ),
        },
    }

    if header_index is None:
        section.update({
            "status": "missing",
            "present": False,
            "entry_count": 0,
            "entries": [],
            "lines": [],
            "header": {
                "status": "not_found",
                "match_rule": "line.strip() == 'Name'",
            },
            "termination": parsed["termination"],
            "note": (
                "No Name section exists in this file. Missing is recorded "
                "explicitly; this is not a successfully parsed empty section."
            ),
        })
        return section

    header_line = lines[header_index]
    section_end_index = parsed["section_end_index"]
    section_end_byte = parsed["section_end_byte"]
    section_start_byte = header_line["byte_offset"]

    entries = [
        _name_entry_evidence(data, lines, parsed, span)
        for span in parsed["entry_spans"]
    ]
    if parsed["entry_line_indices"]:
        first_entry_index = parsed["entry_line_indices"][0]
    else:
        first_entry_index = section_end_index
    pre_end_byte = (
        lines[first_entry_index]["byte_offset"]
        if first_entry_index < len(lines) else section_end_byte
    )
    header_piece = _name_section_header_piece(data, header_line)
    pre_piece = _name_section_region_piece(
        data, lines, parsed, header_index + 1, first_entry_index,
        header_line["byte_end"], pre_end_byte, "pre_entry")
    post_piece = _name_section_region_piece(
        data, lines, parsed, section_end_index, section_end_index,
        section_end_byte, section_end_byte, "post_entry")
    pre_piece["note"] = (
        "lines between the header and the first <E> entry; none of them is a "
        "normalized entry or translation field"
    )
    post_piece["note"] = (
        "the final entry interval ends at the observed section boundary, so no "
        "post-entry bytes remain; trailing blank/comment lines stay inside that "
        "entry block as explicit UNKNOWN spans"
    )

    intervals: List[Tuple[str, int, int]] = [
        ("header", header_line["byte_offset"], header_line["byte_end"]),
        ("pre_entry", pre_piece["byte_offset"],
         pre_piece["byte_offset"] + pre_piece["byte_length"]),
    ]
    for entry in entries:
        intervals.append((
            f"entry[{entry['source_index']}]", entry["byte_offset"],
            entry["byte_offset"] + entry["byte_length"],
        ))
    intervals.append(("post_entry", section_end_byte, section_end_byte))
    layout = _name_section_layout(intervals, section_start_byte,
                                  section_end_byte)

    line_evidence: List[Dict[str, Any]] = []
    for index in range(header_index, section_end_index):
        line = lines[index]
        if index == header_index:
            line_evidence.append(_source_text_line_evidence(
                data, line, "header", None, line["text"].strip(), None, None))
        else:
            info = parsed["line_roles"][index]
            line_evidence.append(_source_text_line_evidence(
                data, line, info["role"], info["tag"], info["text"],
                info["language"], info["entry_index"]))

    anomaly_counts = {
        "blank": 0,
        "comment": 0,
        "unknown_tag": 0,
        "malformed_tag": 0,
        "orphan_translation": 0,
        "other_text": 0,
    }
    for index in range(header_index + 1, section_end_index):
        role = parsed["line_roles"][index]["role"]
        if role in anomaly_counts:
            anomaly_counts[role] += 1

    line_endings: Dict[str, int] = {}
    for index in range(header_index, section_end_index):
        terminator = lines[index]["terminator"]
        line_endings[terminator] = line_endings.get(terminator, 0) + 1

    ambiguous_line_count = (
        anomaly_counts["unknown_tag"]
        + anomaly_counts["malformed_tag"]
        + anomaly_counts["orphan_translation"]
    )
    entry_bytes = sum(entry["byte_length"] for entry in entries)
    section.update({
        "status": "present" if entries else "present_no_entries",
        "present": True,
        "byte_bounds": {
            "byte_offset_start": section_start_byte,
            "byte_offset_end_exclusive": section_end_byte,
            "byte_length": section_end_byte - section_start_byte,
            "line_index_start": header_index,
            "line_index_end_exclusive": section_end_index,
            "line_number_start": header_line["line_number"],
            "line_number_end_inclusive": lines[
                section_end_index - 1
            ]["line_number"],
        },
        "range_convention": {
            "byte_ranges": (
                "half-open; section byte_bounds use byte_offset_start and "
                "byte_offset_end_exclusive, and every other byte record uses "
                "byte_offset plus byte_length"
            ),
            "line_index_ranges": (
                "half-open [line_index_start, line_index_end_exclusive)"
            ),
            "line_number_ranges": (
                "inclusive [line_number_start, line_number_end_inclusive]"
            ),
            "single_line_points": (
                "line_index and line_number identify exactly one line (each "
                "line record and the section header); ranges always use the "
                "start/end keys"
            ),
        },
        "field_contract": {
            "section_header_text": (
                "exact section header marker bytes only (the matched 'Name' "
                "text); surrounding whitespace is an UNKNOWN span"
            ),
            "name_entry_tag": "exact 3-byte '<E>' tag marker",
            "name_entry_text": (
                "trimmed latin1 payload bytes only; absent when the payload is "
                "empty so no positive-width payload field is fabricated"
            ),
            "translation_<lang>_tag": (
                "exact 3-byte '<G>'/'<F>'/'<S>'/'<I>'/'<P>' tag marker"
            ),
            "translation_<lang>_text": (
                "trimmed latin1 payload bytes only; absent when empty"
            ),
            "line_terminator": (
                "physical CRLF/LF/CR bytes; always independent of the payload"
            ),
            "unknown_syntax_whitespace": (
                "leading, post-tag and trailing whitespace bytes are UNKNOWN "
                "spans with syntax-only notes"
            ),
        },
        "section_raw_hex": data[section_start_byte:section_end_byte].hex(),
        "header": {
            "status": "matched",
            "match_rule": "line.strip() == 'Name'",
            "line_index": header_line["line_index"],
            "line_number": header_line["line_number"],
            "byte_offset": header_line["byte_offset"],
            "byte_length": header_line["byte_length"],
            "content_length": header_line["content_length"],
            "terminator": header_line["terminator"],
            "raw_hex": data[
                header_line["byte_offset"]:header_line["byte_end"]
            ].hex(),
            "decoded_content_latin1": header_line["text"],
        },
        "termination": parsed["termination"],
        "entry_count": len(entries),
        "entry_index_base": 0,
        "entry_index_correlation": {
            "normalized_dictionary_size": len(parsed["normalized_entries"]),
            "entry_count": len(entries),
            "index_base": 0,
            "exact": len(entries) == len(parsed["normalized_entries"]),
        },
        "entries": entries,
        "pieces": {
            "header": header_piece,
            "pre_entry": pre_piece,
            "post_entry": post_piece,
        },
        "lines": line_evidence,
        "line_endings_observed": line_endings,
        "anomaly_counts": anomaly_counts,
        "ambiguous_line_count": ambiguous_line_count,
        "ambiguous_content_preserved": ambiguous_line_count > 0,
        "content_status": (
            "parsed_with_preserved_anomalies" if ambiguous_line_count
            else "parsed"
        ),
        "empty_entry_text_count": sum(
            1 for entry in entries if entry["text_empty"]),
        "section_accounting": {
            "section_bytes": layout["section_bytes"],
            "header_bytes": header_piece["byte_length"],
            "pre_entry_bytes": pre_piece["byte_length"],
            "entry_bytes": entry_bytes,
            "post_entry_bytes": post_piece["byte_length"],
            "assigned_bytes": layout["assigned_bytes"],
            "unaccounted_bytes": layout["unaccounted_bytes"],
            "overlap_bytes": layout["overlap_bytes"],
            "contiguous": layout["contiguous"],
            "gaps": layout["gaps"],
            "overlaps": layout["overlaps"],
            "source": (
                "header + pre_entry + each entry interval + post_entry in file "
                "order"
            ),
            "note": (
                "every selected-section byte is assigned exactly once; gaps and "
                "overlaps are reported and never hidden"
            ),
        },
        "field_semantics_scope": (
            "decoded_fields contain only the exact section header marker, "
            "3-byte recognized tag markers and trimmed latin1 payload spans; "
            "surrounding whitespace and every other selected-section byte are "
            "explicit UNKNOWN spans with line-role/syntax notes. Empty "
            "payloads have no positive-width payload field. No text VA or "
            "codepage semantics are claimed."
        ),
    })
    return section


def _extract_name_dictionary_and_section(
        strings_path: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Parses the strings file once and returns both outputs from that parse.

    Public extract_name_dictionary keeps its own signature and behavior; the
    import pipeline uses this helper so the normalized dictionary and the
    source_text_sections evidence cannot come from different file states.
    """
    parsed = _parse_name_section_source(strings_path)
    return parsed["normalized_entries"], _name_section_evidence(parsed)


def extract_name_dictionary(strings_path: str) -> List[Dict[str, Any]]:
    """Extracts Name section strings from CMBS_strings.txt into DictionaryEntry objects."""
    return _parse_name_section_source(strings_path)["normalized_entries"]


# ==============================================================================
# 2. Formation Extractor & Normalizer (482 Valid Formations, 17 Sub-unit Slots)
# ==============================================================================

def extract_formations(pe: MiniPE, names_dict: List[Dict[str, Any]],
                       field_records: Optional[List[Dict[str, Any]]] = None
                       ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Extracts raw sourcerecords and normalized formation records from CMBS PE.
    Returns (raw_sourcerecords, normalized_formations).

    When field_records is supplied, one lossless source-field record per row
    (exact decoded fields, UNKNOWN spans, byte accounting) is appended to it.
    """
    iso_now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    raw_records = []
    normalized_records = []

    def get_name(idx: int) -> str:
        if 0 <= idx < len(names_dict):
            return names_dict[idx]["text"]
        return f"unk_{idx}"

    for i in range(FORMATION_VALID_COUNT):
        fid = i + 1  # 1-based formation ID (Slot 1..482)
        va = FORMATION_BASE_VA + fid * FORMATION_STRIDE
        file_offset = pe.va_to_file_offset(va)
        raw_bytes = pe.read_bytes_at_va(va, FORMATION_STRIDE)

        words = struct.unpack("<94I", raw_bytes)
        slot_fid = words[0]
        token = words[1]
        ech = words[2]
        p_id = words[3]
        s_id = words[4]
        raw_w5 = words[5]
        raw_w6 = words[6]
        raw_w7 = words[7]
        base_points = words[8]

        variant_tag = (raw_w5 >> 16) & 0xFFFF

        prefix_text = get_name(p_id) if p_id else ""
        suffix_text = get_name(s_id) if s_id else ""
        full_name = f"{prefix_text} {suffix_text}".strip()
        if not full_name:
            full_name = f"Formation_{fid}"

        # 1. SourceRecord (Forensic raw audit record)
        raw_sr = {
            "source_title": SOURCE_TITLE,
            "source_version": SOURCE_SPEC_VERSION,
            "entity_type": "formation",
            "source_index": fid,
            "raw_va": f"0x{va:08X}",
            "raw_offset": file_offset,
            "raw_size": FORMATION_STRIDE,
            "raw_bytes": raw_bytes.hex(),
            "evidence": "VERIFIED",
            "extracted_at": iso_now,
            "extractor": "parser_cmbs.py",
            "note": f"Slot {fid} of 482 (fid={slot_fid}, token={token}, ech={ech}, name='{full_name}', raw_w5=0x{raw_w5:08X})"
        }
        raw_records.append(raw_sr)

        # 2. 17 Sub-unit slots (words 9..93, 5 DWORDs per group)
        child_slots = []
        active_count = 0
        for slot_idx in range(17):
            w_base = 9 + slot_idx * 5
            cnt = words[w_base]
            ttag = words[w_base + 1]
            tid = words[w_base + 2]
            p1 = words[w_base + 3]
            p2 = words[w_base + 4]

            if cnt > 0:
                active_count += 1

            slot_obj = {
                "slot_index": slot_idx,
                "count": cnt,
                "type_tag": ttag,
                "type_name": SUBUNIT_TYPE_NAMES.get(ttag, f"Type_{ttag}"),
                "target_id": tid,
                "param1": p1,
                "param2": p2,
                "evidence": "VERIFIED",
                "necessity": "REQUIRED" if cnt > 0 else "OPTIONAL",
                "source_ref": f"Offset +0x{0x24 + slot_idx * 20:02X} / words[{w_base}..{w_base+4}] (VA 0x{va + 0x24 + slot_idx * 20:08X})",
                "note": (f"Sub-unit slot {slot_idx} of 17 (count={cnt}, tag={ttag}, target={tid}). "
                         f"tag=2: Sub-formation (0xC13870, 0x178); tag=3: source option pool (0xAF4090, 0xD0); "
                         f"tag=4: Combat Vehicle (0xC4F020, 0x26A8); tag=5..11: Branch Unit Tables.")
            }
            child_slots.append(slot_obj)

        # 3. Lossless source-field accounting (exact decoded fields + UNKNOWN spans)
        if field_records is not None:
            formation_fields = [
                _field_entry(
                    raw_bytes, 0x00, 4, "u32", "slot_id", slot_fid, "UNKNOWN",
                    "record-leading u32 read as words[0]; no consumer evidence "
                    "establishes its identity role"),
                _field_entry(
                    raw_bytes, 0x04, 4, "u32", "token", token, "VERIFIED",
                    "persistent formation token, serialized as u16 in .btt/.bts/saves"),
                _field_entry(
                    raw_bytes, 0x08, 4, "u32", "echelon", ech, "VERIFIED",
                    "military echelon tier"),
                _field_entry(
                    raw_bytes, 0x0C, 4, "u32", "name_prefix_index", p_id, "VERIFIED",
                    "index into the strings.txt Name dictionary"),
                _field_entry(
                    raw_bytes, 0x10, 4, "u32", "name_suffix_index", s_id, "VERIFIED",
                    "index into the strings.txt Name dictionary"),
                _field_entry(
                    raw_bytes, 0x14, 4, "u32", "year_variant_word", raw_w5, "INFERRED",
                    "packed year/variant word; the normalized filter code renders "
                    "the whole DWORD as Y{raw_w5} and its high 16 bits as "
                    "V{variant}; the year-window decoding is not established"),
                _field_entry(
                    raw_bytes, 0x18, 4, "u32", "raw_word_6", raw_w6, "UNKNOWN",
                    "decoded exactly; existing record calls this a dynamic "
                    "filter/branch mask without established bit semantics"),
                _field_entry(
                    raw_bytes, 0x1C, 4, "u32", "raw_word_7", raw_w7, "UNKNOWN",
                    "decoded exactly; existing record calls this a dynamic "
                    "filter/branch mask without established bit semantics"),
                _field_entry(
                    raw_bytes, 0x20, 4, "u32", "native_ratio", base_points, "VERIFIED",
                    "raw ratio DWORD; FUN_00725140 reads row+0x20, multiplies the "
                    "caller's result by this DWORD and divides by 100, clamping a "
                    "positive result to at least 1. The normalized record carries "
                    "this exact value; the field is named ratio, not a date or an "
                    "availability window"),
            ]
            for slot_idx in range(17):
                slot_offset = 0x24 + slot_idx * 20
                slot = child_slots[slot_idx]
                formation_fields.append(_field_entry(
                    raw_bytes, slot_offset, 20, "u32[5]",
                    f"subunit_slot[{slot_idx}]",
                    [slot["count"], slot["type_tag"], slot["target_id"],
                     slot["param1"], slot["param2"]],
                    slot["evidence"],
                    "five u32 words: count, type_tag, target_id, param1, param2; "
                    "type_tag selects the target table (2 formation, 3 source "
                    "option pool, 4 vehicle, 5..11 branch unit tables)"))
            accounting = _build_field_accounting(raw_bytes, formation_fields)
            field_records.append(_source_field_record(
                "formation", fid, va, file_offset, raw_bytes, accounting,
                "known fields follow the existing normalized record; per-field "
                "evidence is listed in decoded_fields"))

        # 4. Normalized Formation Record
        norm_form = {
            "id": fid,
            "source_title": SOURCE_TITLE,
            "source_version": SOURCE_SPEC_VERSION,
            "token": {
                "value": token,
                "evidence": "VERIFIED",
                "necessity": "REQUIRED",
                "source_ref": f"Offset +0x04 / words[1] (VA 0x{va + 0x04:08X})",
                "override": None,
                "note": "Persistent Formation Token serialized as u16 in .btt/.bts/saves and deserialized via FUN_005cf7e0"
            },
            "echelon": {
                "value": ech,
                "echelon_name": ECHELON_NAMES.get(ech, f"Echelon_{ech}"),
                "evidence": "VERIFIED",
                "necessity": "REQUIRED",
                "source_ref": f"Offset +0x08 / words[2] (VA 0x{va + 0x08:08X})",
                "override": None,
                "note": "Military echelon tier (8=Battalion, 7=Company, 6=Platoon, 5=Section, 4=Specialist/Battery/Flight, 0=TRP/Fortification). Validated by FUN_00583c30"
            },
            "name_ref": {
                "prefix_idx": p_id,
                "suffix_idx": s_id,
                "prefix_text": prefix_text,
                "suffix_text": suffix_text,
                "full_name": full_name,
                "evidence": "VERIFIED",
                "necessity": "REQUIRED",
                "source_ref": f"Offset +0x0C..+0x10 / words[3..4] (VA 0x{va + 0x0C:08X})",
                "override": None,
                "note": "String indices into strings.txt Name dictionary"
            },
            "side_code": {
                "value": None,
                "raw_words": [raw_w6, raw_w7],
                "evidence": "UNKNOWN",
                "necessity": "UNUSED",
                "source_ref": f"Offset +0x18..+0x1C / words[6..7] (VA 0x{va + 0x18:08X})",
                "override": None,
                "note": "words[6..7] represent dynamic filter masks, branch variants and weapon categories. Side is established via TOE parent hierarchy or nation purchase context."
            },
            # These four values are the documented cross-title service_period
            # relaxation (pack_contract.md §4.1), not a decoded source date
            # window. The words they would have to be decoded from are carried
            # verbatim under source_words. No native reader of this row consumes
            # +0x14/+0x18 as a date (readers use +0x08, +0x0C..+0x10, +0x1C,
            # +0x20 and the slot array), so the evidence level is UNKNOWN
            # instead of claiming an inferred window.
            "year": {
                "start_month": 0,
                "start_year": 0,
                "end_month": 1,
                "end_year": 100,
                "f271_filter_code": f"Y{raw_w5}-V{variant_tag}",
                "source_words": {
                    "offset_0x14": raw_w5,
                    "offset_0x18": raw_w6,
                    "offset_0x1C": raw_w7,
                    "offset_0x20": base_points,
                },
                "source_word_semantics": "UNDECODED",
                "adaptation": {
                    "policy": ("pack_contract.md §4.1 cross-title "
                               "service_period relaxation"),
                    "start_year": 0,
                    "end_year": 100,
                    "applies_to": "runtime/pack projection only",
                    "basis": ("no native reader of the formation row consumes "
                              "+0x14/+0x18 as a date; purchase availability is "
                              "decided from the roster records, not this row"),
                },
                "evidence": "UNKNOWN",
                "necessity": "REQUIRED",
                "source_ref": (f"Offset +0x14..+0x20 / words[5..8] "
                               f"(VA 0x{va + 0x14:08X}..0x{va + 0x20:08X})"),
                "override": None,
                "note": ("The four values are the documented cross-title "
                         "relaxation, not a decoded service window: the raw "
                         "+0x14/+0x18/+0x1C/+0x20 words are carried verbatim "
                         "under source_words (semantics UNDECODED), and "
                         "f271_filter_code keeps the whole +0x14 DWORD and its "
                         "high 16 bits as the raw filter code."),
            },
            "native_ratio": {
                "value": base_points,
                "evidence": "VERIFIED",
                "necessity": "REQUIRED",
                "source_ref": f"Offset +0x20 / words[8] (VA 0x{va + 0x20:08X})",
                "override": None,
                "note": ("Raw DWORD read by FUN_00725140 as the ratio multiplier "
                         "(row+0x20 * result / 100, positive results clamped to 1). "
                         "The value is carried verbatim; it is not the year window "
                         "and no date/availability semantics are asserted here.")
            },
            "children17": {
                "active_count": active_count,
                "slots": child_slots,
                "evidence": "VERIFIED",
                "necessity": "REQUIRED",
                "source_ref": f"Offset +0x24..+0x177 / words[9..93] (VA 0x{va + 0x24:08X})",
                "override": None,
                "note": "17 sub-unit slots of 5 DWORDs each. count=0 indicates unused slot. tag=2: sub-formation, tag=3: CMBS source option pool (table 0x00AF4090, stride 0xD0), tag=4: combat vehicle (table 0x00C4F020, stride 0x26A8)."
            },
            "evidence": "VERIFIED",
            "necessity": "REQUIRED",
            "source_ref": f"cmbs_unpacked.exe: 0x00C13870 + {fid} * 0x178 (File offset 0x{file_offset:X})",
            "override": None,
            "note": "CMBS Native Formation Record extracted directly from PE32 .data section"
        }
        normalized_records.append(norm_form)

    return raw_records, normalized_records


# ==============================================================================
# 3. Vehicle Extractor & Normalizer (89 Total Slots: 1 Null + 88 Vehicles)
# ==============================================================================

def _resolve_name(idx: int, names_dict: List[Dict[str, Any]]) -> Tuple[str, bool, Optional[str]]:
    """A Name index resolved to text, with an explicit resolution status.

    An index outside the dictionary has no text in this title's Name table.  The
    caller keeps its historical ``unk_<idx>`` display fallback, but the status
    says the string is synthesised so a consumer never treats it as real
    dictionary content.
    """
    if isinstance(idx, int) and 0 <= idx < len(names_dict):
        entry = names_dict[idx]
        text = entry.get("text") if isinstance(entry, dict) else None
        if isinstance(text, str):
            return text, True, None
    return f"unk_{idx}", False, "NAME_INDEX_OUTSIDE_RESOLVED_DICTIONARY"


def extract_vehicles(pe: MiniPE, names_dict: List[Dict[str, Any]],
                     field_records: Optional[List[Dict[str, Any]]] = None
                     ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """
    Extracts raw sourcerecords and normalized vehicle records from CMBS PE.
    Returns (raw_sourcerecords, normalized_vehicles).

    When field_records is supplied, one lossless source-field record per row
    (exact decoded fields, UNKNOWN spans, byte accounting) is appended to it.
    """
    iso_now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    raw_records = []
    normalized_records = []

    def get_name(idx: int) -> str:
        if 0 <= idx < len(names_dict):
            return names_dict[idx]["text"]
        return f"unk_{idx}"

    for i in range(VEHICLE_COUNT):
        va = VEHICLE_BASE_VA + i * VEHICLE_STRIDE
        file_offset = pe.va_to_file_offset(va)
        raw_bytes = pe.read_bytes_at_va(va, VEHICLE_STRIDE)

        # Unpack fixed header fields (stride 0x26A8, with +0xD8 offset shifting per W_CMBS_first_recon.md)
        vid, persistent_token = struct.unpack_from("<II", raw_bytes, 0x0000)
        status_mask = struct.unpack_from("<I", raw_bytes, 0x01C8)[0]
        model_id, family_id, qual_id, cat_full_id, cat_short_id = struct.unpack_from("<5I", raw_bytes, 0x01CC)
        faction_id = struct.unpack_from("<I", raw_bytes, 0x01E0)[0]

        weight_t, len_m, wid_m, hgt_m = struct.unpack_from("<4f", raw_bytes, 0x01E4)
        ground_clr, turn_rad = struct.unpack_from("<2f", raw_bytes, 0x01F4)
        crew_cnt = struct.unpack_from("<I", raw_bytes, 0x0200)[0]
        pass_cap = struct.unpack_from("<I", raw_bytes, 0x0228)[0]
        fwd_spd, rev_spd = struct.unpack_from("<2f", raw_bytes, 0x0230)
        base_pts = struct.unpack_from("<I", raw_bytes, 0x0254)[0]

        combat_ready = struct.unpack_from("<I", raw_bytes, 0x1FFE)[0]
        token_bytes = raw_bytes[0x255A:0x255A + 64]
        token_str = token_bytes.split(b"\x00")[0].decode("latin1", errors="replace").strip()
        source_token_bytes = raw_bytes[0x255A:0x256E]
        token_nul = source_token_bytes.find(b"\x00")
        token_payload = (
            source_token_bytes[:token_nul].decode("latin1", errors="replace")
            if token_nul >= 0 else ""
        )

        start_m, start_y, rarity_tier = struct.unpack_from("<3I", raw_bytes, 0x2594)
        damage_thresh = struct.unpack_from("<f", raw_bytes, 0x2590)[0]

        # Resolve strings
        model_name = get_name(model_id) if model_id else ""
        family_name = get_name(family_id) if family_id else ""
        qualifier = get_name(qual_id) if qual_id else ""
        cat_full = get_name(cat_full_id) if cat_full_id else ""
        cat_short = get_name(cat_short_id) if cat_short_id else ""

        disp_parts = []
        if model_name:
            disp_parts.append(model_name)
        if family_name and family_name != model_name:
            disp_parts.append(family_name)
        if qualifier:
            disp_parts.append(f"({qualifier})")
        display_name = " ".join(disp_parts) if disp_parts else (token_str or f"Vehicle_{i}")

        # 1. SourceRecord
        raw_sr = {
            "source_title": SOURCE_TITLE,
            "source_version": SOURCE_SPEC_VERSION,
            "entity_type": "vehicle",
            "source_index": i,
            "raw_va": f"0x{va:08X}",
            "raw_offset": file_offset,
            "raw_size": VEHICLE_STRIDE,
            "raw_bytes": raw_bytes.hex(),
            "evidence": "VERIFIED",
            "extracted_at": iso_now,
            "extractor": "parser_cmbs.py",
            "note": f"Vehicle slot {i} of 89" + (" (Null Vehicle)" if i == 0 else f" (token='{token_str}')")
        }
        raw_records.append(raw_sr)

        # 2. Subsystems Armor (14 items x 68 bytes at +0x0258)
        subsystems = []
        for s_idx in range(14):
            s_off = 0x0258 + s_idx * 68
            s_cat, s_mat = struct.unpack_from("<II", raw_bytes, s_off)
            s_preview = raw_bytes[s_off:s_off + 16].hex()
            subsystems.append({
                "subsystem_index": s_idx,
                "category_code": s_cat,
                "material_code": s_mat,
                "raw_preview_hex": s_preview,
                "evidence": "VERIFIED" if s_idx < 2 else "HYPOTHESIS",
                "necessity": "OPTIONAL",
                "source_ref": f"Offset +0x{s_off:04X} (VA 0x{va + s_off:08X})"
            })

        # 3. Crew Stations (31 items x 110 bytes at +0x0610)
        crew_stations = []
        for c_idx in range(31):
            c_off = 0x0610 + c_idx * 110
            c_role, c_optic = struct.unpack_from("<II", raw_bytes, c_off)
            c_preview = raw_bytes[c_off:c_off + 16].hex()
            crew_stations.append({
                "station_index": c_idx,
                "role_code": c_role,
                "optic_code": c_optic,
                "raw_preview_hex": c_preview,
                "evidence": "INFERRED",
                "necessity": "OPTIONAL",
                "source_ref": f"Offset +0x{c_off:04X} (VA 0x{va + c_off:08X})"
            })

        # 4. Weapon Mounts (20 items x 118 bytes at +0x16C6)
        weapon_mounts = []
        for w_idx in range(20):
            w_off = 0x16C6 + w_idx * 118
            w_id, w_type = struct.unpack_from("<II", raw_bytes, w_off)
            el_min, el_max = struct.unpack_from("<ff", raw_bytes, w_off + 8)
            w_preview = raw_bytes[w_off:w_off + 16].hex()
            weapon_mounts.append({
                "mount_index": w_idx,
                "weapon_id": w_id,
                "mount_type": w_type,
                "elevation_min": _round_or_none(el_min, raw_bytes, w_off + 8),
                "elevation_max": _round_or_none(el_max, raw_bytes, w_off + 12),
                "unresolved_float_fields": _unresolved_float_fields(
                    raw_bytes,
                    (("elevation_min", w_off + 8, el_min),
                     ("elevation_max", w_off + 12, el_max))),
                "raw_preview_hex": w_preview,
                "evidence": "VERIFIED" if w_id > 0 else "HYPOTHESIS",
                "necessity": "OPTIONAL",
                "source_ref": f"Offset +0x{w_off:04X} (VA 0x{va + w_off:08X})"
            })

        # 5. Lossless source-field accounting (exact decoded fields + UNKNOWN spans)
        if field_records is not None:
            vehicle_fields = [
                _field_entry(
                    raw_bytes, 0x0000, 4, "u32", "u32[+0x0000]", vid, "UNKNOWN",
                    "record-leading u32; the extractor local name 'vid' has no "
                    "consumer-established meaning and the normalized record does "
                    "not emit it"),
                _field_entry(
                    raw_bytes, 0x0004, 4, "u32", "persistent_token", persistent_token,
                    "VERIFIED",
                    "vehicle definition identity resolved to a row index by the "
                    "native TOE reader"),
                _field_entry(
                    raw_bytes, 0x01CC, 4, "u32", "model_name_id", model_id, "VERIFIED",
                    "index into the strings.txt Name dictionary"),
                _field_entry(
                    raw_bytes, 0x01D0, 4, "u32", "family_name_id", family_id, "VERIFIED",
                    "index into the strings.txt Name dictionary"),
                _field_entry(
                    raw_bytes, 0x01D4, 4, "u32", "qualifier_id", qual_id, "VERIFIED",
                    "index into the strings.txt Name dictionary"),
                _field_entry(
                    raw_bytes, 0x01D8, 4, "u32", "category_full_id", cat_full_id,
                    "VERIFIED", "index into the strings.txt Name dictionary"),
                _field_entry(
                    raw_bytes, 0x01DC, 4, "u32", "category_short_id", cat_short_id,
                    "VERIFIED", "index into the strings.txt Name dictionary"),
            ]
            # Exact offsets/widths/values are kept, but the legacy normalized
            # labels are not asserted as business semantics or units.
            for offset, encoding, value, legacy_label in [
                (0x01C8, "u32", status_mask, "status_mask"),
                (0x01E0, "u32", faction_id, "faction_id"),
                (0x01E4, "f32", _finite_float(weight_t), "weight_tonnes"),
                (0x01E8, "f32", _finite_float(len_m), "length_m"),
                (0x01EC, "f32", _finite_float(wid_m), "width_m"),
                (0x01F0, "f32", _finite_float(hgt_m), "height_m"),
                (0x01F4, "f32", _finite_float(ground_clr), "ground_clearance_m"),
                (0x01F8, "f32", _finite_float(turn_rad), "turning_radius_param"),
                (0x0200, "u32", crew_cnt, "crew_count"),
                (0x0228, "u32", pass_cap, "passenger_capacity"),
                (0x0230, "f32", _finite_float(fwd_spd), "max_forward_speed"),
                (0x0234, "f32", _finite_float(rev_spd), "max_reverse_speed"),
                (0x0254, "u32", base_pts, "base_points"),
            ]:
                vehicle_fields.append(_field_entry(
                    raw_bytes, offset, 4, encoding, f"{encoding}[+0x{offset:04X}]",
                    value, "UNKNOWN",
                    f"decoded {encoding} at +0x{offset:04X}; the legacy "
                    f"normalized label {legacy_label!r} and its unit/business "
                    f"meaning are not established"))
            for sub in subsystems:
                s_off = 0x0258 + sub["subsystem_index"] * 68
                vehicle_fields.append(_field_entry(
                    raw_bytes, s_off, 4, "u32",
                    f"subsystem_category[{sub['subsystem_index']}]",
                    sub["category_code"], "VERIFIED",
                    "first DWORD of each 0x44-byte subsystem entry; category "
                    "identity is established, the remaining 0x40 bytes are not "
                    "decoded"))
            for crew in crew_stations:
                c_off = 0x0610 + crew["station_index"] * 110
                vehicle_fields.append(_field_entry(
                    raw_bytes, c_off, 8, "u32[2]",
                    f"crew_station_u32[2][{crew['station_index']}]",
                    [crew["role_code"], crew["optic_code"]], "UNKNOWN",
                    "two u32 at +0x00/+0x04 of each 0x6E-byte station entry; the "
                    "legacy labels role_code/optic_code are not established, the "
                    "remaining 0x66 bytes are not decoded"))
            for mount in weapon_mounts:
                w_off = 0x16C6 + mount["mount_index"] * 118
                vehicle_fields.append(_field_entry(
                    raw_bytes, w_off, 4, "u32",
                    f"station_descriptor[{mount['mount_index']}]",
                    mount["weapon_id"], "VERIFIED",
                    "leading u32 station descriptor of each 0x76-byte station "
                    "entry; the remaining 0x72 bytes are not decoded"))
            vehicle_fields.append(_field_entry(
                raw_bytes, 0x1FFE, 4, "u32", "keyed_record_key[0]", combat_ready,
                "VERIFIED",
                "leading u32 key of the first record in the 29 x 0x26 keyed "
                "region at +0x1FFE; key identity is established, further meaning "
                "is not asserted"))
            if token_nul >= 0:
                token_width = token_nul + 1
                vehicle_fields.append(_field_entry(
                    raw_bytes, 0x255A, token_width, "cstring", "model_token",
                    token_payload, "VERIFIED",
                    "NUL-terminated model/asset token; the field width ends at "
                    "the observed terminator byte inside the proven 0x14-byte "
                    "source token region at +0x255A..+0x256E"))
                post_token_start = 0x255A + token_width
                post_token_note = (
                    "bytes after the decoded model token (including its NUL "
                    "terminator) up to record end; no decoded field; "
                    "service/rarity/damage semantics are not established")
            else:
                post_token_start = 0x255A
                post_token_note = (
                    "no NUL terminator inside the proven 0x14-byte model-token "
                    "source region at +0x255A..+0x256E; the token boundary is "
                    "unknown/unterminated, no field is decoded, and the region "
                    "and later tail remain raw/UNKNOWN")
            # Consumer-evidenced augmentation on the same static row bytes.
            # The module returns the superseded-generic-removed field set plus
            # consumer subviews, source references and its evidence scope; the
            # canonical accounting below is still the only byte accounting.
            from source_vehicle_fields import augment_vehicle_source_fields
            vehicle_augmentation = augment_vehicle_source_fields(
                raw_bytes, vehicle_fields)
            vehicle_fields = vehicle_augmentation["decoded_fields"]
            accounting = _build_field_accounting(
                raw_bytes, vehicle_fields,
                span_notes=[
                    (0x0008, 0x01C8,
                     "header block +0x0008..+0x01C8: these bytes are not covered by a "
                     "decoded field, so their semantics stay UNKNOWN; see decoded_fields "
                     "and consumer_subviews for every offset the consumers establish"),
                    (0x0258, 0x0610,
                     "14 subsystem entries of 0x44 bytes; bytes without a decoded field "
                     "keep UNKNOWN semantics -- the established fields of this region are "
                     "listed in decoded_fields/consumer_subviews"),
                    (0x0610, 0x1362,
                     "31 station entries of 0x6E bytes; remaining bytes without a decoded "
                     "field keep UNKNOWN semantics, and no legacy role/optic label is "
                     "asserted -- established offsets are in decoded_fields/"
                     "consumer_subviews"),
                    (0x1362, 0x16C6,
                     "31 x 0x1C side-map region; bytes not covered by a decoded field keep "
                     "UNKNOWN semantics"),
                    (0x16C6, 0x1FFE,
                     "20 station entries of 0x76 bytes; remaining bytes without a decoded "
                     "field keep UNKNOWN semantics -- established offsets are in "
                     "decoded_fields/consumer_subviews"),
                    (0x1FFE, 0x244C,
                     "29 x 0x26 keyed record region; bytes not covered by a decoded field "
                     "keep UNKNOWN semantics -- established offsets are in "
                     "decoded_fields/consumer_subviews"),
                    (0x244C, 0x255A,
                     "bytes between the keyed region end (+0x244C) and the proven "
                     "model-token source region start (+0x255A); any byte here without a "
                     "decoded field keeps UNKNOWN semantics, boundaries included"),
                    (post_token_start, VEHICLE_STRIDE, post_token_note),
                ])
            vehicle_record = _source_field_record(
                "vehicle", i, va, file_offset, raw_bytes, accounting,
                "source-field accounting for the full static 0x26A8 row: decoded_fields "
                "and consumer_subviews carry every consumer-established offset, "
                "source_references carry title-local index targets, and evidence_scope "
                "records the input stage. Bytes without a decoded field stay UNKNOWN; "
                "legacy normalized labels are not asserted and this is not a runtime-ready "
                "or host-mapped record")
            vehicle_record["consumer_subviews"] = vehicle_augmentation["consumer_subviews"]
            vehicle_record["source_references"] = vehicle_augmentation["source_references"]
            vehicle_record["evidence_scope"] = vehicle_augmentation["evidence_scope"]
            field_records.append(vehicle_record)

        # 6. Normalized Vehicle Record
        norm_veh = {
            "id": i,
            "source_title": SOURCE_TITLE,
            "source_version": SOURCE_SPEC_VERSION,
            "token": {
                "value": token_str,
                "evidence": "VERIFIED",
                "necessity": "REQUIRED",
                "source_ref": f"Offset +0x255A (VA 0x{va + 0x255A:08X})",
                "override": None,
                "note": "3D model and asset token (.mdr filename reference)"
            },
            "persistent_token": {
                "value": persistent_token,
                "evidence": "VERIFIED",
                "necessity": "REQUIRED",
                "source_ref": f"Offset +0x0004 (VA 0x{va + 0x0004:08X})",
                "override": None,
                "serialized_bits": 16,
                "native_consumers": ["FUN_00730AC0", "FUN_00731B60"],
                "note": "Vehicle definition identity; native TOE reader resolves this key to a row index. Not a mobility class or an asset filename."
            },
            "header_reserved": {
                "byte_length": 444,
                "raw_hex_preview": raw_bytes[0x0008:0x0018].hex(),
                "evidence": "HYPOTHESIS",
                "necessity": "UNUSED",
                "source_ref": f"Offset +0x0008..+0x01C4 (VA 0x{va + 0x0008:08X})",
                "note": "Header reserved block expanded by +0xD8 (216B) compared to CMSF2"
            },
            "status_mask": {
                "value": status_mask,
                "evidence": "INFERRED",
                "necessity": "REQUIRED",
                "source_ref": f"Offset +0x01C8 (VA 0x{va + 0x01C8:08X})",
                "note": "Vehicle loading condition and display mask"
            },
            "name_strings": {
                "model_name_id": model_id,
                "family_name_id": family_id,
                "qualifier_id": qual_id,
                "category_full_id": cat_full_id,
                "category_short_id": cat_short_id,
                "model_name": model_name,
                "family_name": family_name,
                "qualifier": qualifier,
                "category_full": cat_full,
                "category_short": cat_short,
                "display_name": display_name,
                "evidence": "VERIFIED",
                "necessity": "REQUIRED",
                "source_ref": f"Offset +0x01CC..+0x01DC (VA 0x{va + 0x01CC:08X})",
                "note": "Indices into strings.txt Name dictionary"
            },
            "faction_id": {
                "value": faction_id,
                "faction_name": FACTION_NAMES.get(faction_id, f"Faction_{faction_id}"),
                "evidence": "INFERRED",
                "necessity": "REQUIRED",
                "source_ref": f"Offset +0x01E0 (VA 0x{va + 0x01E0:08X})",
                "note": f"Nation/faction identifier code (faction_id={faction_id})"
            },
            "physical": {
                "weight_tonnes": _round_or_none(weight_t, raw_bytes, 0x01E4),
                "length_m": _round_or_none(len_m, raw_bytes, 0x01E8),
                "width_m": _round_or_none(wid_m, raw_bytes, 0x01EC),
                "height_m": _round_or_none(hgt_m, raw_bytes, 0x01F0),
                "ground_clearance_m": _round_or_none(ground_clr, raw_bytes, 0x01F4),
                "turning_radius_param": _round_or_none(turn_rad, raw_bytes, 0x01F8),
                "crew_count": crew_cnt,
                "passenger_capacity": pass_cap,
                "max_forward_speed": _round_or_none(fwd_spd, raw_bytes, 0x0230),
                "max_reverse_speed": _round_or_none(rev_spd, raw_bytes, 0x0234),
                "base_points": base_pts,
                "unresolved_float_fields": _unresolved_float_fields(
                    raw_bytes,
                    (("weight_tonnes", 0x01E4, weight_t),
                     ("length_m", 0x01E8, len_m),
                     ("width_m", 0x01EC, wid_m),
                     ("height_m", 0x01F0, hgt_m),
                     ("ground_clearance_m", 0x01F4, ground_clr),
                     ("turning_radius_param", 0x01F8, turn_rad),
                     ("max_forward_speed", 0x0230, fwd_spd),
                     ("max_reverse_speed", 0x0234, rev_spd))),
                "evidence": "VERIFIED",
                "necessity": "REQUIRED",
                "source_ref": f"Offset +0x01E4..+0x0257 (VA 0x{va + 0x01E4:08X})",
                "note": "Vehicle dimensions, weights and speed limits"
            },
            "subsystems_armor": {
                "count": 14,
                "stride": 68,
                "entries": subsystems,
                "evidence": "VERIFIED",
                "necessity": "REQUIRED",
                "source_ref": f"Offset +0x0258..+0x060F (VA 0x{va + 0x0258:08X})",
                "note": "14-element subsystem and armor array"
            },
            "crew_stations": {
                "count": 31,
                "stride": 110,
                "entries": crew_stations,
                "evidence": "VERIFIED",
                "necessity": "REQUIRED",
                "source_ref": f"Offset +0x0610..+0x1361 (VA 0x{va + 0x0610:08X})",
                "note": "31-element crew seating and optic stations array"
            },
            "avionics_comm": {
                "byte_length": 868,
                "evidence": "HYPOTHESIS",
                "necessity": "OPTIONAL",
                "source_ref": f"Offset +0x1362..+0x16C5 (VA 0x{va + 0x1362:08X})",
                "note": "Avionics, comms, smoke discharger parameters (868 bytes)"
            },
            "weapon_mounts": {
                "count": 20,
                "stride": 118,
                "entries": weapon_mounts,
                "evidence": "VERIFIED",
                "necessity": "REQUIRED",
                "source_ref": f"Offset +0x16C6..+0x1FFD (VA 0x{va + 0x16C6:08X})",
                "note": "20-element weapon mount array"
            },
            "combat_ready_flag": {
                "value": combat_ready,
                "evidence": "VERIFIED",
                "necessity": "REQUIRED",
                "source_ref": f"Offset +0x1FFE (VA 0x{va + 0x1FFE:08X})",
                "note": "Combat readiness flag verified by FUN_0051f040"
            },
            "ammo_storage": {
                "byte_length": 1364,
                "evidence": "HYPOTHESIS",
                "necessity": "OPTIONAL",
                "source_ref": f"Offset +0x2004..+0x2557 (VA 0x{va + 0x2004:08X})",
                "note": "Ammunition capacity and stowage table (1364 bytes)"
            },
            "dates_and_rarity": {
                "start_month": start_m,
                "start_year": start_y,
                "rarity_tier": rarity_tier,
                "damage_threshold": _round_or_none(damage_thresh, raw_bytes, 0x2590),
                "unresolved_float_fields": _unresolved_float_fields(
                    raw_bytes, (("damage_threshold", 0x2590, damage_thresh),)),
                "evidence": "VERIFIED",
                "necessity": "REQUIRED",
                "source_ref": f"Offset +0x2590..+0x259F (VA 0x{va + 0x2590:08X})",
                "note": "Service window, rarity tier and damage threshold"
            },
            "evidence": "VERIFIED",
            "necessity": "REQUIRED",
            "source_ref": f"cmbs_unpacked.exe: 0x00C4F020 + {i} * 0x26A8 (File offset 0x{file_offset:X})",
            "override": None,
            "note": "CMBS Native Vehicle Record extracted directly from PE32 .data section"
        }
        normalized_records.append(norm_veh)

    return raw_records, normalized_records


# ==============================================================================
# 4. Nation Metadata Extractor (3 Nations: 2 Allied + 1 Axis)
# ==============================================================================

def extract_nations(pe: MiniPE, names_dict: List[Dict[str, Any]],
                    field_records: Optional[List[Dict[str, Any]]] = None
                    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Extracts the 3 Nation metadata records from CMBS PE.

    Returns (raw_sourcerecords, normalized_nations). The raw records keep the
    full 556-byte row because the normalized record only exposes words[0] and
    words[3]. When field_records is supplied, one lossless source-field record
    per row is appended to it.
    """
    iso_now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    raw_records = []
    nations = []
    def get_name(idx: int) -> str:
        if 0 <= idx < len(names_dict):
            return names_dict[idx]["text"]
        return f"unk_{idx}"

    for defn in CMBS_NATION_DEFINITIONS:
        idx = defn["index"]
        va = NATION_BASE_VA + idx * NATION_STRIDE
        file_offset = pe.va_to_file_offset(va)
        raw_bytes = pe.read_bytes_at_va(va, NATION_STRIDE)

        words = struct.unpack("<139I", raw_bytes)
        str_id = words[0]
        side = words[3]
        display_name = get_name(str_id) if str_id else defn["default_name"]

        raw_records.append({
            "source_title": SOURCE_TITLE,
            "source_version": SOURCE_SPEC_VERSION,
            "entity_type": "nation",
            "source_index": idx,
            "raw_va": f"0x{va:08X}",
            "raw_offset": file_offset,
            "raw_size": NATION_STRIDE,
            "raw_bytes": raw_bytes.hex(),
            "evidence": "VERIFIED",
            "extracted_at": iso_now,
            "extractor": "parser_cmbs.py",
            "note": (f"Nation slot {idx} of {NATION_COUNT} "
                     f"(string_id={str_id}, side={side}, name='{display_name}')")
        })

        if field_records is not None:
            nation_fields = [
                _field_entry(
                    raw_bytes, 0x0000, 4, "u32", "string_id", str_id, "VERIFIED",
                    "index into the strings.txt Name dictionary"),
                _field_entry(
                    raw_bytes, 0x000C, 4, "u32", "side", side, "VERIFIED",
                    "table side code (0 observed as Allied)"),
            ]
            accounting = _build_field_accounting(
                raw_bytes, nation_fields,
                span_notes=[
                    (0x0004, 0x000C,
                     "nation row words[1..2] are not decoded by the current extractor"),
                    (0x0010, 0x022C,
                     "nation row words[4..138] are not decoded by the current extractor"),
                ])
            field_records.append(_source_field_record(
                "nation", idx, va, file_offset, raw_bytes, accounting,
                "the normalized record exposes only words[0] and words[3]; the "
                "full 556-byte row is retained here"))

        nations.append({
            "nation_index": idx,
            "side": side,
            "side_name": "Allied" if side == 0 else "Axis",
            "string_id": str_id,
            "name": display_name,
            "resource_code": defn["resource_code"],
            "raw_va": f"0x{va:08X}",
            "raw_offset": file_offset,
            "evidence": "VERIFIED",
            "source_ref": f"cmbs_unpacked.exe: 0x00C4E998 + {idx} * 0x22C (VA 0x{va:08X})"
        })

    return raw_records, nations


# ==============================================================================
# 5. type_tag_3 Option-Pool Extractor (observed PE pool rows, 0xD0 each)
# ==============================================================================

def _extract_type_tag_3_variant_pools(
        pe: MiniPE,
        field_records: Optional[List[Dict[str, Any]]] = None
        ) -> List[Dict[str, Any]]:
    """Accounts for the observed type_tag_3 option-pool rows as PE records.

    FUN_0072d260 case 3 walks candidates at pool row +0x10, stride 0x18, at
    most eight, stopping at the first zero child type tag. Only the observed
    capture window (TEMPLATE_COUNT rows, indices 0..TEMPLATE_COUNT-1) exists as
    evidence; the pool's native capacity is UNKNOWN. Every row is read through
    MiniPE's strict file-backed range check. The 0x10 header, each candidate's
    unconsumed tail, and every candidate byte after the terminating zero child
    type tag (from that candidate's target id onward, excluding the decoded
    zero tag itself) stay explicit UNKNOWN spans, and no host identity, weight
    or flag is derived from a child type tag.

    Returns the pool source-field records; when field_records is supplied they
    are appended to it as well.
    """
    records: List[Dict[str, Any]] = []
    for pool_index in range(TEMPLATE_COUNT):
        va = TEMPLATE_BASE_VA + pool_index * TEMPLATE_STRIDE
        file_offset = pe.va_to_file_offset(va)
        raw_bytes = pe.read_bytes_at_va(va, TEMPLATE_STRIDE)

        decoded_fields: List[Dict[str, Any]] = []
        span_notes: List[Tuple[int, int, str]] = [(
            0, POOL_CANDIDATE_OFFSET,
            "pool row header bytes are not decoded by this extractor; no "
            "consumer semantics are established for them here, so they stay "
            "UNKNOWN",
        )]
        stop_index: Optional[int] = None
        for candidate_index in range(POOL_CANDIDATE_COUNT):
            offset = (POOL_CANDIDATE_OFFSET
                      + candidate_index * POOL_CANDIDATE_STRIDE)
            child_type_tag, child_target_id = struct.unpack_from(
                "<II", raw_bytes, offset)
            if child_type_tag == 0:
                decoded_fields.append(_field_entry(
                    raw_bytes, offset, 4, "u32",
                    f"candidate[{candidate_index}].child_type_tag", 0,
                    "VERIFIED",
                    "child type tag 0 terminates the native candidate scan; "
                    "this candidate's target id and every later candidate are "
                    "not consumed"))
                stop_index = candidate_index
                break
            decoded_fields.append(_field_entry(
                raw_bytes, offset, 4, "u32",
                f"candidate[{candidate_index}].child_type_tag",
                child_type_tag, "VERIFIED",
                "child type tag consumed by the pool walker; it selects the "
                "target identity domain (2 formation, 3 pool, 4 vehicle, "
                "5 squad, 6 team)"))
            decoded_fields.append(_field_entry(
                raw_bytes, offset + 4, 4, "u32",
                f"candidate[{candidate_index}].child_target_id",
                child_target_id, "VERIFIED",
                "target index inside the child_type-selected identity domain"))
            span_notes.append((
                offset + 8, offset + POOL_CANDIDATE_STRIDE,
                f"candidate[{candidate_index}]: the 0x10 bytes after its two "
                f"leading DWORDs are not consumed by the pool walker; "
                f"semantics UNKNOWN"))
        if stop_index is not None:
            stop_offset = (POOL_CANDIDATE_OFFSET
                           + stop_index * POOL_CANDIDATE_STRIDE)
            span_notes.append((
                stop_offset + 4, len(raw_bytes),
                "bytes at and after the zero child type tag (the rest of this "
                "candidate and every later candidate) are not consumed; "
                "semantics UNKNOWN"))
        accounting = _build_field_accounting(
            raw_bytes, decoded_fields, span_notes)
        records.append(_source_field_record(
            POOL_ENTITY_TYPE, pool_index, va, file_offset, raw_bytes,
            accounting,
            f"type_tag_3 option pool row {pool_index} of the observed capture "
            f"window 0..{TEMPLATE_COUNT - 1}; the candidate scan stops at the "
            f"first zero child type tag; the window is an observed capture "
            f"bound and the pool's native capacity is UNKNOWN"))
    if field_records is not None:
        field_records.extend(records)
    return records


# ==============================================================================
# 6. PE primary / Ammo-domain source records
# ==============================================================================

# Captured physical primary table. The 56 rows are the native key reader's
# index domain; the reader stop condition is not an array bound, so the row
# count is not a native capacity.
PRIMARY_BASE_VA = 0x00BFA8B0
PRIMARY_STRIDE = 0x2D8
PRIMARY_COUNT = 56
PRIMARY_ENTITY_TYPE = "primary"

# Ammo slot array and step-profile tail of one primary row.
PRIMARY_AMMO_SLOT_OFFSET = 0x24
PRIMARY_AMMO_SLOT_STRIDE = 0x0C
PRIMARY_AMMO_SLOT_COUNT = 24
PRIMARY_AMMO_SLOT_END = (PRIMARY_AMMO_SLOT_OFFSET
                         + PRIMARY_AMMO_SLOT_COUNT * PRIMARY_AMMO_SLOT_STRIDE)
PRIMARY_PROFILE_OFFSET = 0x1CC
PRIMARY_PROFILE_ENTRY_COUNT = 11
PRIMARY_PROFILE_ENTRY_STRIDE = 0x0C
PRIMARY_PROFILE_QUALIFIER_OFFSET = 0x250
PRIMARY_PROFILE_ALTERNATE_OFFSET = 0x254

# One consumed Ammo slot is exactly `ammo_id` (u32 at +0x00), two f32
# parameters (+0x04/+0x08) and ends at 0x0C. The slot word is an Ammo row index
# read by the captured primary lookup initializer
# (aio/tools/convert_cmbs_primary_ammo_slots.py CALLER_WITNESSES: source sites
# 0x005BCA99/0x005BCA9B/0x005BCAAC/0x005BCAAE/0x005BCAC2), and FUN_005C5640
# bounds the same walk with `piVar3 < 0xC04814` == Ammo base + 0x24.
PRIMARY_AMMO_SLOT_CONSUMER_NOTE = (
    "the slot word is the Ammo row index the captured primary lookup "
    "initializer walks (`row + 0x24 + slot*0x0C`), with the slot's +0x04/+0x08 "
    "floats as its parameters; 0xC04814 == Ammo base + 0x24 is the exclusive end "
    "bound FUN_005C5640 compares its cursor against, so the walk never leaves "
    "the 24-slot list")

# A step profile tail is exactly 11*12 + 4 + 11*12 = 268 bytes and ends at the
# primary row end (0x254 + 11*12 == 0x2D8). In the paired native helpers the
# first entry's zero second word takes a default-result shortcut (result 7,
# maximum 7, no step list, no third-word maximum); otherwise the helper compares
# the second, then first signed word and takes min(7, max(0, every third word))
# over the block. Witnesses: convert_cmbs_primary_profiles.py WITNESSES source
# 0063AB70 family (CMP EDX,0xB) and receiver site 005BCCA8 ADD ECX,0xBFAA7C.
# The structure is decoded whole and never truncated.

# Ammo rows. Row 0..569 is the replacement helper's literal iteration domain
# (FUN_005C50F0: while index < 0x23A); the getter FUN_005BB1E0 exposes no
# general upper bound, so this is a helper index domain, not a proven capacity.
AMMO_BASE_VA = 0x00C047F0
AMMO_STRIDE = 0x6C
AMMO_COUNT = 570
AMMO_ENTITY_TYPE = "ammo"

AMMO_DESCRIPTOR_BASE_VA = 0x00AF1894
AMMO_DESCRIPTOR_STRIDE = 0x4C
AMMO_DESCRIPTOR_ENTITY_TYPE = "ammo_descriptor"

AMMO_CLASS38_BASE_VA = 0x00A9C078
AMMO_CLASS38_STRIDE = 0x78
AMMO_CLASS38_ENTITY_TYPE = "ammo_class38"

AMMO_SECONDARY_BASE_VA = 0x00AF2470
AMMO_SECONDARY_STRIDE = 0x20
AMMO_SECONDARY_ENTITY_TYPE = "ammo_class38_secondary"

# The descriptor's +0x00 word indexes a 0x18-byte subview table and the
# subview's +0x08 word indexes a 0x20-byte effect view. Both are consumer
# address bases from FUN_00671920 (0x00671B*), not proven physical row origins:
# only referenced indices are emitted and neither capacity is claimed.
AMMO_SUBVIEW_ENTITY_TYPE = "ammo_descriptor_subview"
AMMO_SUBVIEW_BASE_VA = 0x00B5FF44
AMMO_SUBVIEW_STRIDE = 0x18
AMMO_EFFECT_ENTITY_TYPE = "ammo_descriptor_effect_view"
AMMO_EFFECT_BASE_VA = 0x00B5FD6C
AMMO_EFFECT_STRIDE = 0x20
# Every offset below is read on the reviewed FUN_00671920 path with the effect
# index scaled by `SHL ESI,0x5` off base 0x00B5FD6C:
#   0x00671B97 DIVSS [ESI+0xb5fd6c]  +0x00
#   0x00671C2A MULSS [ESI+0xb5fd70]  +0x04
#   0x00671BB3 MULSS [ESI+0xb5fd74]  +0x08
#   0x00671BD5 DIVSS [ESI+0xb5fd78]  +0x0C
#   0x00671B83 MOVSS [ESI+0xb5fd7c]  +0x10
#   0x00671BC1 MOVSS [ESI+0xb5fd80]  +0x14
#   0x00671BF9 MOVSS [ESI+0xb5fd84]  +0x18
# The 1-byte tail +0x1C..+0x1F is not read on that path and stays UNKNOWN.
AMMO_EFFECT_CONSUMED_OFFSETS = (0x00, 0x04, 0x08, 0x0C, 0x10, 0x14, 0x18)
AMMO_EFFECT_CONSUMER_NOTE = (
    "FUN_00671920 (0x00671920): `iVar10 = *(0x00af1894 + descriptor*0x4C) * 0x18` "
    "(subview index*0x18), `iVar12 = *(0x00b5ff4c + iVar10) * 0x20` (the subview's "
    "+0x08 field, i.e. 0x00B5FF44 + subview*0x18 + 0x08, scaled by the effect "
    "stride), then the effect row at 0x00B5FD6C + effect*0x20 is read at +0x00, "
    "+0x04, +0x08 and +0x0C as f32 (listing 0x00671B97/0x00671C2A/0x00671BB3/"
    "0x00671BD5) and +0x10/+0x14/+0x18 as 4-byte arguments of FUN_00504000")


# Ammo +0x54 model selector -> 0x28-stride model view at 0x00AF052C. The
# selector is read as `*(int *)(&DAT_00c04844 + ammo * 0x6C)` and used as
# `*(&DAT_00af052c + selector * 0x28)` (kind) and
# `&DAT_0af0530 + selector * 0x28` (token) by FUN_005BB320; FUN_005B8CF0 reads
# the same kind word through the receiver path
# `*(&DAT_00af052c + *(int *)(&DAT_00c04844 + *(int *)(param_1 + 0x1C) * 0x6C) * 0x28)`
# and compares it with 1 and 2. Evidence:
# analysis/porting_wave27_ammo_model_consumers.json (source FUN_005BB320 /
# host FUN_005B5190 paired at 389 bytes, both indexing 0x28 against the view
# base) and db/derived/equipment/native_ammo_table_reference_inventory.json
# (row offset 0x54, read sites 005B8CF0 / 005BA440 / 005BB320).
# The window is one stride wide: kind (4) + a 32-byte token buffer (0x24). The
# dword at +0x24 is the next index's cell at 0x00AF0528 + (index+1) * 0x28 and
# stays UNKNOWN: in CMBS it equals index+1 for the emitted run, while the
# paired CMSF2 view at the same index holds index+3
# (analysis/porting_wave27_ammo_model_consumers.json anchors), so the value is
# never used as a cross-title row identity.
AMMO_MODEL_VIEW_ENTITY_TYPE = "ammo_model_view"
AMMO_MODEL_VIEW_BASE_VA = 0x00AF052C
AMMO_MODEL_VIEW_STRIDE = 0x28
AMMO_MODEL_VIEW_BYTES = 0x28
AMMO_MODEL_VIEW_KIND_OFFSET = 0x00
AMMO_MODEL_VIEW_TOKEN_OFFSET = 0x04
# Ammo +0x54 == 0 is the no-model sentinel, not an access to view 0: the
# Ammo-domain owner's native evidence has FUN_005B5190 index this view only
# after the selector is non-zero. The null row is still emitted so the catalog
# has no hole, but no Ammo row is recorded as referencing it.
AMMO_MODEL_VIEW_NULL_INDEX = 0
AMMO_MODEL_VIEW_CONSUMER_NOTE = (
    "FUN_005BB320 (0x005BB320): `iVar2 = *(int *)(&DAT_00c04844 + ammo * 0x6C)`; "
    "when `iVar2 != 0` it compares `*(&DAT_00af052c + iVar2 * 0x28)` with 3 and "
    "then passes `&DAT_0af0530 + iVar2 * 0x28` (= view + 0x04) as a NUL-terminated "
    "string; FUN_005B8CF0 (0x005B8CF0) compares the kind word with 1 and 2. "
    "The view indexing is guarded by a non-zero selector (FUN_005B5190, Ammo-domain "
    "owner evidence), so a zero selector is the no-model sentinel and never an "
    "access edge to view 0")

# Ammo +0x58 counter category -> 0x24-stride category view at 0x00AF1444.
# Three independent native address computations pin the window base, the stride
# and three offsets (analysis/porting_wave31_ammo_counter_native.json):
#   0x0073A860..0x0073A873  LEA ECX,[EAX+0x10]; IMUL EAX,[ECX],0x6C;
#                           MOV EAX,[EAX+0xc04848]; TEST EAX,EAX; JZ;
#                           LEA EAX,[EAX+EAX*0x8]; CMP byte ptr
#                           [EAX*0x4+0xaf144a],0x0
#                           (category*9*4 == category*0x24, byte at view+0x06)
#   0x0073ABA1..0x0073ABBC  MOV EAX,0xaf146d; CMP byte ptr [EAX],0x0; ...
#                           ADD EAX,0x24; CMP EAX,0xaf173d; JL
#                           (view(1)+0x05, 20 probes over categories 1..20)
#   0x0073AC19              MOV EAX,0xaf146f  (view(1)+0x07 used as a char*)
# 0x00AF173D == 0x00AF1444 + 21 * 0x24 + 0x05 is the native loop bound of that
# 20-iteration walk, so the consumer's own iteration domain covers categories
# 0..20; that is an observed index domain, not a capacity claim.
# The window is one stride wide: name index (4) + three flag bytes + a
# NUL-terminated label (0x0B..0x1F). The dword at +0x20 is the next index's
# ordinal cell and stays UNKNOWN.
AMMO_COUNTER_VIEW_ENTITY_TYPE = "ammo_counter_category"
AMMO_COUNTER_VIEW_BASE_VA = 0x00AF1444
AMMO_COUNTER_VIEW_STRIDE = 0x24
AMMO_COUNTER_VIEW_BYTES = 0x24
AMMO_COUNTER_VIEW_NAME_OFFSET = 0x00
AMMO_COUNTER_VIEW_FLAG_OFFSETS = (0x04, 0x05, 0x06)
AMMO_COUNTER_VIEW_ICON_OFFSET = 0x07
AMMO_COUNTER_VIEW_CONSUMER_NOTE = (
    "FUN_00738F90 / FUN_006BA240 read Ammo +0x58 as "
    "`*(int *)(&DAT_00c04848 + ammo * 0x6C)` and index the 0x24-stride view at "
    "0x00AF1444: 0x0073A873 tests the byte at view+0x06 and 0x0073A873's guard "
    "skips the record when it is zero; 0x0073ABA1..0x0073ABBC walks the byte at "
    "view+0x05 for categories 1..20 and ends at 0x00AF173D; 0x0073AC19 loads "
    "view(1)+0x07 as a char* label")

# Consumer notes for the Ammo row's own reference fields. Read counts and
# containing functions come from
# db/derived/equipment/native_ammo_table_reference_inventory.json
# (sides.source.groups.physical_table.references, grouped by row_offset_bytes);
# the descriptor chain also has a captured call form in
# aio/tools/convert_cmbs_primary_ammo_slots.py PRIMARY_EFFECT_READS.
AMMO_DESCRIPTOR_CONSUMER_NOTE = (
    "row offset 0x14 (0x00C04804) has 94 references in the native Ammo-table "
    "reference inventory (e.g. FUN_005BA440, FUN_005BF8F0, FUN_00671920); the "
    "captured cache flow is "
    "`iVar2 = *(int *)(&DAT_00af1898 + *(int *)(&DAT_00c04804 + param_1*0x6c) * 0x4c)` "
    "in FUN_00671920, which is the same descriptor window this parser emits at "
    "0x00AF1894 + index*0x4C")
AMMO_CLASS38_CONSUMER_NOTE = (
    "row offset 0x38 (0x00C04828) has 57 references in the native Ammo-table "
    "reference inventory (e.g. FUN_005B7D50, FUN_005BB6A0, FUN_005BF8F0); the "
    "captured class consumers scale the referenced index by 0x78, and the "
    "class38 rows are emitted at 0x00A9C078 + index*0x78")
AMMO_LINKED_CONSUMER_NOTE = (
    "row offset 0x48 (0x00C04838) has 10 references in the native Ammo-table "
    "reference inventory (FUN_005BFD10, FUN_005C0DD0, FUN_005C2480, "
    "FUN_005C4560, FUN_006EFDC0, FUN_006F70F0, FUN_007A7760); those consumers "
    "also read the word on branches that are not the descriptor selector-17 "
    "payload, which is why the linked-row edge is emitted only for selector 17")
AMMO_REPLACEMENT_CONSUMER_NOTE = (
    "row offset 0x64 (0x00C04854) has exactly one reference in the native "
    "Ammo-table reference inventory, FUN_005C50F0, the replacement helper "
    "whose literal index domain 0x23A the Ammo rows are emitted for; that "
    "helper terminates the walk when the signed link is below 1")
AMMO_SECONDARY_CONSUMER_NOTE = (
    "FUN_005BF8F0 reads the class38 row's +0x04 word "
    "(`*(int *)(&DAT_00a9c07c + class38*0x78)`) and scales it by 0x20 against "
    "the secondary table: `*(float *)(&DAT_00af2480 + idx*0x20)` (secondary "
    "+0x10) and `(&DAT_00af2474)[idx*0x20]` (secondary +0x04); evidence "
    "analysis/porting_wave35_ammo_class38_evidence.json")

# Descriptor 39 +0x48 and secondary row 0 +0x00 are the same four bytes:
# 0x00AF1894 + 39 * 0x4C + 0x48 == 0x00AF2470.
AMMO_DESCRIPTOR_SHARED_INDEX = 39
AMMO_DESCRIPTOR_SHARED_OFFSET = 0x48
AMMO_SECONDARY_SHARED_INDEX = 0


def _read_source_row(pe: MiniPE, base_va: int, stride: int,
                     index: int) -> Tuple[int, Optional[int], bytes]:
    """Reads one indexed source row/window through MiniPE's strict range check."""
    va = base_va + index * stride
    return va, pe.va_to_file_offset(va), pe.read_bytes_at_va(va, stride)


def _f32_field_value(raw_bytes: bytes, offset: int) -> Optional[float]:
    """Decodes an f32 for JSON, keeping exact bits in the field's raw_hex."""
    return _finite_float(struct.unpack_from("<f", raw_bytes, offset)[0])


def _primary_row_fields(raw_bytes: bytes
                        ) -> Tuple[List[Dict[str, Any]], List[Tuple[int, int, str]]]:
    """Decodes one physical primary row from consumer-backed evidence only.

    Every decoded field cites the native consumer that reads its offset and
    width. Bytes with no established consumer stay UNKNOWN spans; they are not
    filled from the host row shape, from sparse host holes, or from the
    same-number field of another domain. The 268-byte step-profile tail is
    decoded structurally even when its qualifier or later entries would not be
    projected to the host, because the source row keeps its own bytes.
    """
    decoded: List[Dict[str, Any]] = []
    notes: List[Tuple[int, int, str]] = [(
        0x00, 0x04,
        "physical slot ordinal word: the captured reader addresses rows by "
        "stride and index and no field consumer is established for these four "
        "bytes, so they stay UNKNOWN",
    )]

    def add(offset: int, width: int, encoding: str, name: str, value: Any,
            evidence: str, semantics: str) -> None:
        decoded.append(_field_entry(raw_bytes, offset, width, encoding, name,
                                    value, evidence, semantics))

    add(0x04, 4, "u32", "reader_key",
        struct.unpack_from("<I", raw_bytes, 0x04)[0], "VERIFIED",
        "title-local key-reader key at the 0x00BFA8B4 key base, which the capture "
        "document records as the row origin plus 4 "
        "(analysis/porting_wave55_native_cmbs.json "
        "primary_native_key_reader_rows: row_base 0x00BFA8B0, "
        "reader_key_base 0x00BFA8B4, range_kind "
        "native_key_reader_index_domain_not_capacity); the captured read forms "
        "are MOVZX EAX,word ptr [EAX + 0xbfa8b4] and MOV EAX,dword ptr "
        "[EAX + 0xbfa8b4], so only the u32 storage plus a WORD-sized read and a "
        "DWORD read are claimed, with no extension or key-miss rule asserted")
    add(0x08, 4, "u32", "zero_gate_dword",
        struct.unpack_from("<I", raw_bytes, 0x08)[0], "VERIFIED",
        "DWORD compared to zero by FUN_006A5EC0; only zero is observed in the "
        "captured reader window, so the nonzero behaviour is not established")
    add(0x0C, 4, "u32", "name_ordinal",
        struct.unpack_from("<I", raw_bytes, 0x0C)[0], "VERIFIED",
        "Name-section ordinal resolved through the native name registry; a value "
        "with the high bit set is preserved unchanged as a native negative-Name "
        "fallback and is never remapped")
    add(0x10, 4, "i32", "decimal_display_prefix",
        struct.unpack_from("<i", raw_bytes, 0x10)[0], "VERIFIED",
        "signed decimal display prefix consumed by the paired native formatter; "
        "values below 1 omit the prefix and positive values are rendered with "
        "_itoa base 10, so this is not a Name index")
    add(0x14, 4, "u32", "name_ordinal_secondary",
        struct.unpack_from("<I", raw_bytes, 0x14)[0], "VERIFIED",
        "second Name-section ordinal resolved through the same native registry; "
        "the same negative-Name fallback rule applies")
    add(0x18, 4, "u32", "consumer_view_index_32",
        struct.unpack_from("<I", raw_bytes, 0x18)[0], "VERIFIED",
        "row-relative index into a 32-byte title-local consumer view based at "
        "0x00AF0A88 (row offset << 5); the view's physical origin and capacity "
        "are unproven, and this is not the receiver-instance +0x18 field")
    add(0x1C, 4, "i32", "signed_count",
        struct.unpack_from("<i", raw_bytes, 0x1C)[0], "VERIFIED",
        "signed32 count proxy passed as the second stack argument to the "
        "Ammo-count helper; a nonpositive value returns without updating the "
        "counter tree")
    add(0x20, 4, "i32", "signed_override",
        struct.unpack_from("<i", raw_bytes, 0x20)[0], "VERIFIED",
        "signed32 override returned only when the receiver instance (object "
        "+0x18) is nonzero and this DWORD is nonzero; otherwise the +0x1C value "
        "is returned")

    consumed_slots = 0
    terminated = False
    for slot in range(PRIMARY_AMMO_SLOT_COUNT):
        offset = PRIMARY_AMMO_SLOT_OFFSET + slot * PRIMARY_AMMO_SLOT_STRIDE
        ammo_id = struct.unpack_from("<I", raw_bytes, offset)[0]
        consumed_slots = slot + 1
        if ammo_id == 0:
            add(offset, 4, "u32", f"ammo_slot[{slot}].ammo_id", 0, "VERIFIED",
                "zero Ammo row index stopping the captured initializer walk; the "
                "terminating zero word itself is retained")
            terminated = True
            break
        add(offset, 4, "u32", f"ammo_slot[{slot}].ammo_id", ammo_id, "VERIFIED",
            "title-local Ammo row index consumed by the captured primary "
            "initializer")
        add(offset + 4, 4, "f32", f"ammo_slot[{slot}].float_parameter_a",
            _f32_field_value(raw_bytes, offset + 4), "VERIFIED",
            "slot float parameter copied by the captured initializer/factory "
            "path")
        add(offset + 8, 4, "f32", f"ammo_slot[{slot}].float_parameter_b",
            _f32_field_value(raw_bytes, offset + 8), "VERIFIED",
            "slot float parameter copied by the captured initializer/factory "
            "path")
    if terminated:
        notes.append((
            PRIMARY_AMMO_SLOT_OFFSET
            + consumed_slots * PRIMARY_AMMO_SLOT_STRIDE, PRIMARY_AMMO_SLOT_END,
            "slot bytes after the zero Ammo-ID terminator are not consumed by "
            "the captured initializer walk; no field is decoded here and their "
            "semantics stay UNKNOWN"))

    add(0x144, 4, "i32", "numeric_guard_2000",
        struct.unpack_from("<i", raw_bytes, 0x144)[0], "VERIFIED",
        "signed32 numeric field read by FUN_005BD750 against a 2000 guard")
    add(0x148, 4, "i32", "numeric_override",
        struct.unpack_from("<i", raw_bytes, 0x148)[0], "VERIFIED",
        "signed32 numeric override; when zero the captured getter falls back to "
        "the DWORD at the +0x18-indexed local view +0xC")
    add(0x14C, 1, "u8", "zero_gate_byte", raw_bytes[0x14C], "VERIFIED",
        "raw byte tested directly as a zero/nonzero gate")
    add(0x150, 4, "u32", "side_table_selector",
        struct.unpack_from("<I", raw_bytes, 0x150)[0], "VERIFIED",
        "DWORD index into a separate 12-byte title-local side table "
        "(005BE2E1 MOV EAX,[EAX+0xBFAA00]); the side table's own +0/+1/+2 read "
        "widths of 1/1/4 belong to that consumer view and are not primary "
        "fields")
    add(0x154, 4, "u32", "resource_name_index",
        struct.unpack_from("<I", raw_bytes, 0x154)[0], "VERIFIED",
        "native resource-name table index returned by the captured getter's "
        "first output; wrapper-argument variants require commutation")
    add(0x158, 4, "u32", "resource_name_index_state",
        struct.unpack_from("<I", raw_bytes, 0x158)[0], "VERIFIED",
        "native resource-name table index used by the getter's state/second-"
        "output path; the source-side containing function is narrower than the "
        "host getter")
    add(0x15C, 4, "f32", "float_0x15c",
        _f32_field_value(raw_bytes, 0x15C), "VERIFIED",
        "float32 read when the +0x181 byte is zero; otherwise a title-local "
        "constant is selected")
    add(0x160, 4, "i32", "selector_0x160",
        struct.unpack_from("<i", raw_bytes, 0x160)[0], "VERIFIED",
        "signed32 selector; the captured window observes the values 0, 1, 2, 3, "
        "5, 8, 9, 10, 12, 13, 14, 15, 17 and 21")
    add(0x164, 4, "f32", "shared_float_parameter",
        _f32_field_value(raw_bytes, 0x164), "VERIFIED",
        "shared float32 parameter combined with the same formula as the slot "
        "+8 floats")
    add(0x168, 4, "u32", "class_lookup_id",
        struct.unpack_from("<I", raw_bytes, 0x168)[0], "VERIFIED",
        "native class lookup id; only the observed id set {0, 42, 70, 71, 72, "
        "74, 75, 76, 78, 79, 80} has matched consumer signatures, so unobserved "
        "values stay unmapped")
    add(0x16C, 4, "u32", "lookup_window_index",
        struct.unpack_from("<I", raw_bytes, 0x16C)[0], "VERIFIED",
        "primary lookup-window index; the captured getter path requires an "
        "empty gun receiver or a single-entry indexed table")
    add(0x170, 4, "f32", "float_multiplier",
        _f32_field_value(raw_bytes, 0x170), "VERIFIED",
        "float32 multiplier; the raw return is bypassed when the receiver +0x18 "
        "is zero or the indexed local table count is at most one, and the "
        "interpolation case multiplies with this value")
    add(0x174, 1, "u8", "flag_0x174", raw_bytes[0x174], "VERIFIED",
        "raw byte returned through getter slot 63; only zero is observed in the "
        "captured rows")
    add(0x178, 4, "u32", "model_name_index_guard_zero",
        struct.unpack_from("<I", raw_bytes, 0x178)[0], "VERIFIED",
        "Name-string index selected when the object guard is zero; it indexes "
        "the 0x30-stride title-local model table at 0x00AEC644 and both model "
        "fields are mutually exclusive, so neither value wins by itself")
    add(0x17C, 4, "u32", "model_name_index_guard_nonzero",
        struct.unpack_from("<I", raw_bytes, 0x17C)[0], "VERIFIED",
        "Name-string index selected when the object guard is nonzero, from the "
        "same 0x30-stride table; the branch is a separate return path and is "
        "never concatenated with +0x178")
    add(0x180, 1, "u8", "paired_gate_byte", raw_bytes[0x180], "VERIFIED",
        "raw byte used as a paired zero/nonzero gate")
    add(0x181, 1, "u8", "float_branch_gate", raw_bytes[0x181], "VERIFIED",
        "raw byte that selects the +0x15C float read when zero and a "
        "title-local constant when nonzero")
    add(0x184, 4, "u32", "profile_view_selector",
        struct.unpack_from("<I", raw_bytes, 0x184)[0], "VERIFIED",
        "index into the 0x7C-stride profile view at 0x00AF0C04; the captured "
        "host projection admits a unique five-record match only for the "
        "observed selectors")
    add(0x188, 4, "u32", "lookup_first_entry",
        struct.unpack_from("<I", raw_bytes, 0x188)[0], "VERIFIED",
        "first DWORD of a two-entry title-local lookup loop (getter FUN_005BDD70 "
        "scales the row by 0x2D8 and adds 0x00BFAA38); the loop stops at the "
        "first zero entry")
    add(0x18C, 4, "u32", "lookup_second_entry",
        struct.unpack_from("<I", raw_bytes, 0x18C)[0], "VERIFIED",
        "second DWORD of the same two-entry lookup loop, reached only when the "
        "first entry is nonzero; only a zero value is established as the "
        "terminator")
    add(0x190, 4, "u32", "gun_consumer_selector",
        struct.unpack_from("<I", raw_bytes, 0x190)[0], "VERIFIED",
        "gun consumer selector; the captured window observes the value 2")
    for word_index in range(6):
        offset = 0x194 + word_index * 4
        add(offset, 4, "i32", f"category_code[{word_index}]",
            struct.unpack_from("<i", raw_bytes, offset)[0], "VERIFIED",
            "stored signed DWORD category code read by the +0x194 getter as "
            "0x194 + 4*(bank_word_index + argument); the observed codes are "
            "identical between titles, while the native bank selection stays "
            "title-native")
    for float_index in range(4):
        offset = 0x1AC + float_index * 4
        add(offset, 4, "f32", f"formula_float_input[{float_index}]",
            _f32_field_value(raw_bytes, offset), "VERIFIED",
            "float32 input loaded with MOVSS by the captured formula consumer")
    add(0x1BC, 1, "u8", "gate_0x1bc", raw_bytes[0x1BC], "VERIFIED",
        "raw 0/1 byte returned through the SETNZ getter at slot 0xE4")
    add(0x1C0, 4, "u32", "lut_selector_0x1c0",
        struct.unpack_from("<I", raw_bytes, 0x1C0)[0], "VERIFIED",
        "selector into the 0x00B5E2F0 lookup table; the captured window observes "
        "0 and 2")
    add(0x1C4, 4, "i32", "numeric_guard_1",
        struct.unpack_from("<i", raw_bytes, 0x1C4)[0], "VERIFIED",
        "signed32 numeric field read by FUN_005BD750 against a 1 guard")
    add(0x1C8, 1, "u8", "zero_gate_byte_0x1c8", raw_bytes[0x1C8], "VERIFIED",
        "raw byte gate in FUN_005BC9C0: after computing the row address "
        "(IMUL EAX,dword ptr [ESI + 0x64],0x2d8 at 005BF551) the function runs "
        "CMP byte ptr [EAX + 0xbfaa78],0x0 at 005BF558 and returns AL=1 at "
        "005BF561 when the byte is nonzero (0xBFAA78 == row base + 0x1C8; "
        "analysis/porting_wave55_native_cmbs.json)")

    for block_index, block_start in enumerate((PRIMARY_PROFILE_OFFSET,
                                               PRIMARY_PROFILE_ALTERNATE_OFFSET)):
        for entry_index in range(PRIMARY_PROFILE_ENTRY_COUNT):
            offset = block_start + entry_index * PRIMARY_PROFILE_ENTRY_STRIDE
            first, second, third = struct.unpack_from("<iii", raw_bytes, offset)
            base_name = f"step_profile.block[{block_index}].entry[{entry_index}]"
            if entry_index == 0:
                second_semantics = (
                    "second signed word of the first entry; zero takes the "
                    "captured default-result shortcut (result 7, maximum 7, no "
                    "step list and no third-word maximum), while nonzero keeps "
                    "the step/maximum path")
            else:
                second_semantics = (
                    "second signed word; zero ends the active step list in the "
                    "captured helper, but every third word still participates "
                    "in the maximum scan")
            add(offset, 4, "i32", f"{base_name}.first_i32", first, "VERIFIED",
                "first signed word of one 11-entry step-profile record; the "
                "captured helper compares the second word first and this word "
                "second")
            add(offset + 4, 4, "i32", f"{base_name}.second_i32", second,
                "VERIFIED", second_semantics)
            add(offset + 8, 4, "i32", f"{base_name}.third_i32", third,
                "VERIFIED",
                "third signed word; on the non-shortcut path, i.e. when the "
                "first entry's second word is nonzero, every entry's third word "
                "participates in the captured maximum_output = min(7, max(0, "
                "all third words)); the first-entry shortcut returns 7 without "
                "consulting them")
    add(PRIMARY_PROFILE_QUALIFIER_OFFSET, 4, "u32", "step_profile.qualifier",
        struct.unpack_from("<I", raw_bytes, PRIMARY_PROFILE_QUALIFIER_OFFSET)[0],
        "VERIFIED",
        "profile qualifier word; zero disables the alternate-profile selector "
        "in the captured helpers, and a nonzero value is an unmapped ID domain "
        "that is preserved unchanged rather than rejected")
    return decoded, notes


def _extract_primary_source_records(
        pe: MiniPE,
        field_records: Optional[List[Dict[str, Any]]] = None,
        ammo_slot_parents: Optional[Dict[int, List[Dict[str, Any]]]] = None
        ) -> List[Dict[str, Any]]:
    """Accounts for the captured physical primary rows as PE records.

    The row count is the native key reader's index domain, not a native
    capacity. Every row is read through MiniPE's strict file-backed check and
    no constructor or host projection is applied to these source bytes.

    Each row's consumed Ammo-slot list becomes outbound ``target_rows`` edges
    into the Ammo row family, and the same edges are appended to
    ``ammo_slot_parents`` so the Ammo records can carry their inbound side.
    A zero slot word is the captured walk terminator and never becomes an edge:
    it stops the initializer instead of referencing Ammo row 0.
    """
    records: List[Dict[str, Any]] = []
    for index in range(PRIMARY_COUNT):
        va, file_offset, raw_bytes = _read_source_row(
            pe, PRIMARY_BASE_VA, PRIMARY_STRIDE, index)
        decoded, notes = _primary_row_fields(raw_bytes)
        accounting = _build_field_accounting(raw_bytes, decoded, notes)
        target_rows: List[Dict[str, Any]] = []
        for field in decoded:
            name = field.get("name")
            if not isinstance(name, str) or not name.endswith(".ammo_id"):
                continue
            ammo_id = field.get("value")
            if type(ammo_id) is not int or ammo_id == 0:
                continue
            edge = {
                "field": name,
                "field_offset": field.get("offset"),
                "target_id": ammo_id,
                "identity_domain": "CMBS ammo row index",
                "target_base_va": f"0x{AMMO_BASE_VA:08X}",
                "target_stride_bytes": AMMO_STRIDE,
                "consumer": {
                    "function": "captured primary lookup initializer",
                    "sites": ["0x005BCA99", "0x005BCA9B", "0x005BCAAC",
                              "0x005BCAAE", "0x005BCAC2"],
                    "expression": (
                        "the captured initializer walks `row + 0x24 + slot*0x0C`, "
                        "reads the leading DWORD as the Ammo row index and the "
                        "slot's +0x04/+0x08 floats as its parameters; "
                        "FUN_005C5640 bounds the same walk with "
                        "`piVar3 < 0xC04814` (Ammo base + 0x24)"),
                    "evidence": PRIMARY_AMMO_SLOT_CONSUMER_NOTE,
                },
                "edge_semantics": (
                    "the primary row names Ammo row `target_id` as one of the "
                    "slots its ballistic lookup walks; the slot is a source "
                    "index and no host row is implied"),
            }
            target_rows.append(edge)
            if ammo_slot_parents is not None:
                ammo_slot_parents.setdefault(ammo_id, []).append({
                    "parent_kind": "primary_field",
                    "parent_primary_index": index,
                    "field": name,
                    "field_offset": field.get("offset"),
                    "identity_domain": "CMBS ammo row index",
                })
        record = _source_field_record(
            PRIMARY_ENTITY_TYPE, index, va, file_offset, raw_bytes, accounting,
            f"physical primary row {index} of the captured native key-reader "
            f"index domain 0..{PRIMARY_COUNT - 1}; the reader row count is an "
            f"index domain and the native capacity stays UNKNOWN")
        record["source_references"] = {
            "referenced_by": [],
            "identity_domain": "CMBS primary physical row index",
            "target_rows": target_rows,
        }
        records.append(record)
    if field_records is not None:
        field_records.extend(records)
    return records


# ---------------------------------------------------------------------------
# def38/def40 heavy_weapon_selector -> primary physical row
# ---------------------------------------------------------------------------
# Resolved in FUN_005BCB40 and used as the primary row ordinal by the callers
# that read the resolved value with `IMUL reg,value,0x2d8` off 0x00BFA8B0.
# Both established emitters pass EDX=2 as the resolver mode.
HW_SELECTOR_IDENTITY_LIMIT = 0x3F
HW_SELECTOR_REMAP_THRESHOLD = 0x38
HW_SELECTOR_REMAP_BASE_VA = 0x00A9B60C
HW_SELECTOR_REMAP_STRIDE = 0x0C
HW_PRIMARY_GATE_FIELD_OFFSET = 0x180
HW_GROUP_TABLE_BASE_VA = 0x00AE674C
HW_GROUP_TABLE_STRIDE = 0x278
HW_GROUP_ENTRY_COUNT = 13
HW_GROUP_ENTRY_BYTES = 0x30
HW_SELECTOR_RULE_EVIDENCE = (
    "cmbs_unpacked.exe FUN_005BCB40 (0x005BCB40): a selector below 0x3F is returned unchanged "
    "(`CMP param_1,0x3F; JGE` opens the candidate-group branch); FUN_006BD100 then remaps any "
    "resolved value above 0x38 with dword0 of [0x00A9B60C + value*0x0C] and uses the result as "
    "the primary row ordinal through `0x006BD1EB IMUL EAX,EBX,0x2d8` and "
    "`0x006BD1F1 CMP byte ptr [EAX+0xbfaa30],0x0`; FUN_005BD100 (0x005BD239) and "
    "FUN_006BD420 (0x006BD4F6 / 0x006BD57B) apply the same 0x38 threshold"
)


def _selector_group_candidates(pe: MiniPE, selector: int) -> Dict[str, Any]:
    """Reads the >=0x3F candidate group as static source data, without a winner.

    FUN_005BCB40 walks up to 13 entries of 0x30 bytes at 0x00AE674C +
    selector*0x278 and stops at the first entry whose weight is not positive.
    Whether an entry is accumulated also depends on runtime context
    (local_20[0..2] and FUN_0063AB70), so only the candidate set is published.
    """
    base_va = HW_GROUP_TABLE_BASE_VA + selector * HW_GROUP_TABLE_STRIDE
    raw = pe.read_bytes_at_va(base_va, HW_GROUP_ENTRY_COUNT * HW_GROUP_ENTRY_BYTES)
    group: Dict[str, Any] = {
        "table_base_va": f"0x{HW_GROUP_TABLE_BASE_VA:08X}",
        "row_va": f"0x{base_va:08X}",
        "row_stride_bytes": HW_GROUP_TABLE_STRIDE,
        "entry_bytes": HW_GROUP_ENTRY_BYTES,
        "max_entries": HW_GROUP_ENTRY_COUNT,
        "selection_status": "CONDITIONAL_CONTEXT_DEPENDENT",
        "selection_note": (
            "FUN_005BCB40 accumulates an entry only when its weight is positive and its computed "
            "maximum (FUN_0063AB70 over the runtime context dwords local_20[0..2]) is above zero; "
            "the deterministic call mode returns the first accumulated candidate and a rejected "
            "entry's id otherwise, so no single winning id is derivable from static bytes"),
        "candidates": [],
        "domains": {
            "candidate_id": "CMBS heavy-weapon candidate id (not proven to be a primary row index)",
            "weight": "i32 at entry+0x04; a non-positive weight ends the group scan",
        },
    }
    if not raw:
        group["read_status"] = "unreadable_not_file_backed"
        group["read_failure_reason"] = (
            f"the candidate group for selector {selector} at 0x{base_va:08X} is outside the "
            "file-backed image extent")
        return group
    group["read_status"] = "read"
    for slot in range(HW_GROUP_ENTRY_COUNT):
        entry = raw[slot * HW_GROUP_ENTRY_BYTES:(slot + 1) * HW_GROUP_ENTRY_BYTES]
        entry_va = base_va + slot * HW_GROUP_ENTRY_BYTES
        candidate_id, weight, gate_byte = struct.unpack_from("<iiB", entry, 0x00)
        if weight <= 0:
            group["terminator"] = {
                "slot": slot,
                "entry_va": f"0x{entry_va:08X}",
                "weight": weight,
                "rule": "a non-positive weight breaks the FUN_005BCB40 group scan",
            }
            break
        max_value = struct.unpack_from("<i", entry, 0x0C)[0]
        candidate_count = struct.unpack_from("<i", entry, 0x10)[0]
        ctx_ids = list(struct.unpack_from("<iii", entry, 0x14))
        context_dwords = list(struct.unpack_from("<IIII", entry, 0x20))
        group["candidates"].append({
            "slot": slot,
            "entry_va": f"0x{entry_va:08X}",
            "candidate_id": candidate_id,
            "weight": weight,
            "scaling_flag_byte": gate_byte,
            "maximum": max_value,
            "accepted_count": candidate_count,
            "context_ids": ctx_ids,
            "context_check_dwords": context_dwords,
        })
    return group


def _resolve_heavy_weapon_selector(
        pe: MiniPE, selector: int, field_offset: int,
        consumers: List[Dict[str, Any]],
        def38_gate_word: Optional[int] = None) -> Dict[str, Any]:
    """Applies the FUN_005BCB40 + caller remap rule to one def38/def40 selector.

    Returns the rule record plus, when the resolved value is a primary row
    ordinal inside the 56-row reader domain, one reference edge. Selector 0,
    out-of-domain results and the >=0x3F context-dependent group carry no edge.
    """
    resolution: Dict[str, Any] = {
        "source_field": "heavy_weapon_selector",
        "field_offset": field_offset,
        "field_width": 4,
        "selector": selector,
        "selector_rule_evidence": HW_SELECTOR_RULE_EVIDENCE,
        "resolver": {
            "function": "FUN_005BCB40",
            "entry_va": "0x005BCB40",
            "mode_argument": "EDX=2 at every established call site",
            "identity_condition": (
                "a selector below 0x3F is returned unchanged and the out-parameter receives 0"),
        },
        "remap": {
            "threshold": "resolved value > 0x38",
            "table_base_va": f"0x{HW_SELECTOR_REMAP_BASE_VA:08X}",
            "row_stride_bytes": HW_SELECTOR_REMAP_STRIDE,
            "applied": False,
        },
        "row_domain": {
            "identity_domain": "CMBS primary physical row index",
            "base_va": f"0x{PRIMARY_BASE_VA:08X}",
            "stride_bytes": PRIMARY_STRIDE,
            "index_domain": f"0..{PRIMARY_COUNT - 1}",
            "index_domain_scope": "native key-reader index domain, not a native capacity",
        },
        "consumers": consumers,
        "edges": [],
    }
    if def38_gate_word is not None:
        resolution["def38_selector_gate_word"] = {
            "field_offset": PERSONNEL_DEF38_GATE_WORD_OFFSET,
            "field_width": 2,
            "signed_value": def38_gate_word,
            "rule": (
                "FUN_006BD420 tests `CMP word ptr [EDX+0xb66cb8],0x0; JLE` at 0x006BD4B3/"
                "0x006BD4BB, so only a positive signed 16-bit value lets the d38+0x00 selector "
                "reach the candidate path; the FUN_006BD100 emitter does not read this word"),
            "open": def38_gate_word > 0,
            "applies_to_consumer": "FUN_006BD420",
        }

    if selector >= HW_SELECTOR_IDENTITY_LIMIT:
        resolution["branch"] = "candidate_group"
        resolution["resolution"] = "conditional_group_selection"
        resolution["resolved_primary_row_index"] = None
        resolution["reason"] = (
            f"selector {selector} is at or above 0x{HW_SELECTOR_IDENTITY_LIMIT:X}, so "
            "FUN_005BCB40 selects among the static candidate group instead of returning the "
            "selector; the selected id depends on the runtime context and FUN_0063AB70, so no "
            "primary row is asserted here")
        resolution["candidate_group"] = _selector_group_candidates(pe, selector)
        return resolution

    resolved = selector
    if resolved > HW_SELECTOR_REMAP_THRESHOLD:
        row_va = HW_SELECTOR_REMAP_BASE_VA + resolved * HW_SELECTOR_REMAP_STRIDE
        raw = pe.read_bytes_at_va(row_va, HW_SELECTOR_REMAP_STRIDE)
        resolution["branch"] = "remap_table"
        resolution["remap"]["applied"] = True
        resolution["remap"]["row_va"] = f"0x{row_va:08X}"
        resolution["remap"]["source_value"] = resolved
        if len(raw) != HW_SELECTOR_REMAP_STRIDE:
            resolution["resolution"] = "remap_row_unreadable"
            resolution["resolved_primary_row_index"] = None
            resolution["reason"] = (
                f"the remap row for resolved value {resolved} at 0x{row_va:08X} is not "
                "file-backed, so the primary row index cannot be read")
            return resolution
        first, second = struct.unpack_from("<II", raw, 0x00)
        resolution["remap"]["remapped_value"] = first
        resolution["remap"]["second_dword"] = second
        resolution["remap"]["second_dword_consumers"] = [
            {"function": "FUN_006BD420", "site": "0x006BD505 / 0x006BD58A",
             "use": "pushed into the inventory candidate vector after the row id"},
            {"function": "FUN_005BD100", "site": "0x005BD24F",
             "use": "stored at object +0x68 after the row id at +0x64"},
        ]
        resolution["remap"]["second_dword_note"] = (
            "FUN_006BD100 reads only dword0; the two DWORDs are kept separate here so the "
            "consumers are not conflated")
        resolved = first
    else:
        resolution["branch"] = "identity"

    resolution["resolved_primary_row_index"] = resolved
    if resolved == 0:
        resolution["resolution"] = "no_candidate"
        resolution["reason"] = (
            "the resolved value is 0 and FUN_006BD100 emits a kind-0 candidate only when "
            "`0 < resolved` (`0x006BD1E7 TEST EBX,EBX; JLE`), so no primary row reference "
            "exists; the value path FUN_005BD100 -> FUN_005BF0E0/FUN_005BF170 does still read "
            "primary row 0 (+0x15C) for a zero selector, which is recorded here and never "
            "turned into a reference edge")
        return resolution
    if resolved >= PRIMARY_COUNT:
        resolution["resolution"] = "resolved_value_outside_primary_domain"
        resolution["reason"] = (
            f"the resolved value {resolved} is outside the 56-row primary reader domain "
            f"0..{PRIMARY_COUNT - 1}; 0x38 resolves to 56, whose row base "
            f"0x{PRIMARY_BASE_VA + PRIMARY_COUNT * PRIMARY_STRIDE:08X} is the Ammo table base "
            "0x00C047F0 (convert_cmbs_ammo_descriptors.py LAYOUTS ammo_base), so the native read "
            "lands in another domain and no primary row is claimed")
        return resolution

    row_va = PRIMARY_BASE_VA + resolved * PRIMARY_STRIDE
    gate_va = row_va + HW_PRIMARY_GATE_FIELD_OFFSET
    gate_raw = pe.read_bytes_at_va(gate_va, 1)
    gate = {
        "field_offset": HW_PRIMARY_GATE_FIELD_OFFSET,
        "field_va": f"0x{gate_va:08X}",
        "rule": (
            "FUN_006BD100 `0x006BD1F1 CMP byte ptr [EAX+0xbfaa30],0x0` (EAX = resolved*0x2D8); "
            "only the read path is established, the byte's meaning is not"),
        "consumers": ["FUN_006BD100"],
        "not_consumed_by": [
            "FUN_006BD420 (reads row +0x1C at 0x006BD5F9 and +0x24 at 0x006BD5FF without this gate)",
            "FUN_005BF0E0 / FUN_005BF170 (read row +0x15C without this gate)",
        ],
    }
    if len(gate_raw) == 1:
        gate["value"] = gate_raw[0]
        gate["emission"] = ("emitted" if gate_raw[0] != 0
                            else "suppressed_by_primary_gate_byte")
    else:
        gate["value"] = None
        gate["emission"] = "gate_byte_unreadable"
    resolution["primary_gate"] = gate
    resolution["resolution"] = gate["emission"]
    resolution["edges"].append({
        "field": "heavy_weapon_selector",
        "field_offset": field_offset,
        "source_selector": selector,
        "resolved_primary_row_index": resolved,
        "target_id": resolved,
        "identity_domain": "CMBS primary physical row index",
        "target_row_va": f"0x{row_va:08X}",
        "resolution": gate["emission"],
        "rule_source": {
            "resolver": "FUN_005BCB40",
            "resolver_entry_va": "0x005BCB40",
            "identity_condition": "selector < 0x3F is returned unchanged",
            "remap_condition": (
                "a resolved value above 0x38 is replaced by dword0 of "
                "[0x00A9B60C + value*0x0C]"),
            "remap_applied": resolution["remap"]["applied"],
            "row_index_use": (
                "0x006BD1EB IMUL EAX,EBX,0x2d8 with 0x006BD1F1 CMP byte ptr [EAX+0xbfaa30]"),
            "selector_evidence": HW_SELECTOR_RULE_EVIDENCE,
        },
        "gate": {
            "index_positive": {
                "rule": "0 < resolved",
                "site": "0x006BD1E7 TEST EBX,EBX; JLE",
            },
            "primary_row_gate_byte": gate,
            "def38_selector_gate_word": resolution.get("def38_selector_gate_word"),
        },
        "edge_semantics": (
            "the def38/def40 record names primary row `resolved` as a heavy-weapon candidate; "
            "`resolution` reports whether FUN_006BD100 actually emits it under the row gate"),
    })
    return resolution


def _ammo_row_fields(raw_bytes: bytes, descriptor_selector: int
                     ) -> Tuple[List[Dict[str, Any]], List[Tuple[int, int, str]]]:
    """Decodes one Ammo row; linked-payload names apply only on selector 17."""
    decoded: List[Dict[str, Any]] = []
    notes: List[Tuple[int, int, str]] = [
        (0x04, 0x08,
         "the three absolute references to this word come from the primary "
         "reader's row end (005BD31A/005BD34B) and FUN_005D7360; they do not "
         "decode an Ammo field, so the word stays UNKNOWN"),
        (0x08, 0x0C,
         "no consumer is established for this word; it stays UNKNOWN"),
        (0x0C, 0x10,
         "no consumer is established for this word; it stays UNKNOWN"),
        (0x20, 0x24,
         "no consumer is established for this word; it stays UNKNOWN"),
        (0x24, 0x28,
         "0x00C04814 (Ammo base + 0x24) is not read as an Ammo field: the "
         "decompiled FUN_005C5640 walks primary rows with "
         "piVar3 = &DAT_00BFABAC advanced by one 0xB6-DWORD (0x2D8-byte) "
         "primary row while piVar3 < 0xC04814, so this address is the exclusive "
         "end bound of the primary Ammo-slot cursor, not an Ammo[+0x24] load "
         "(analysis/porting_wave36_ammo_identity_native.json note and "
         "source_identity FUN_005C5640); the word stays UNKNOWN"),
        (0x51, 0x54,
         "the three bytes after the +0x50 gate byte and before +0x54 are not "
         "covered by any decoded field; semantics UNKNOWN"),
    ]

    def add(offset: int, width: int, encoding: str, name: str, value: Any,
            evidence: str, semantics: str) -> None:
        decoded.append(_field_entry(raw_bytes, offset, width, encoding, name,
                                    value, evidence, semantics))

    add(0x00, 4, "u32", "row_ordinal",
        struct.unpack_from("<I", raw_bytes, 0x00)[0], "INFERRED",
        "table position under the captured 0x6C stride walk; the exact-byte "
        "comparison excludes it as the row ordinal rather than as payload")
    add(0x10, 4, "u32", "persistent_token",
        struct.unpack_from("<I", raw_bytes, 0x10)[0], "VERIFIED",
        "persistent token stored as a DWORD at table offset +0x10 (0x00C04800); "
        "the captured read forms are MOVZX EAX,word ptr [EAX + 0xc04800] and "
        "PUSH dword ptr [EAX + 0xc04800] in "
        "db/derived/equipment/native_ammo_table_reference_inventory.json, so the "
        "WORD load is a zero-extending MOVZX at a WORD-sized access; this value "
        "is not an Ammo row id and no wider comparison rule is claimed")
    add(0x14, 4, "u32", "descriptor_index",
        struct.unpack_from("<I", raw_bytes, 0x14)[0], "VERIFIED",
        "Ammo descriptor index, scaled by 0x4C by the captured consumers")
    add(0x18, 4, "f32", "float_0x18",
        _f32_field_value(raw_bytes, 0x18), "VERIFIED",
        "float32 compared with COMISS and multiplied by the captured "
        "threshold/formula consumer")
    add(0x1C, 4, "f32", "constructor_square_input",
        _f32_field_value(raw_bytes, 0x1C), "VERIFIED",
        "float32 constructor input that the inlined loop squares")
    add(0x28, 4, "f32", "constructor_divisor",
        _f32_field_value(raw_bytes, 0x28), "VERIFIED",
        "float32 divisor of the inlined constructor loop and the pow input of "
        "the captured ballistic path")
    add(0x2C, 4, "f32", "float_0x2c",
        _f32_field_value(raw_bytes, 0x2C), "INFERRED",
        "float32 read by the captured non-type-17 direct branch and by the "
        "linked path's count x child calculation; the wider role is not closed")
    add(0x30, 4, "u32", "kind",
        struct.unpack_from("<I", raw_bytes, 0x30)[0], "VERIFIED",
        "kind DWORD of the constructor and ballistic dispatch; kind 11 adds "
        "100.0 before the square/divide step")
    add(0x34, 4, "u32", "opaque_0x34_u32",
        struct.unpack_from("<I", raw_bytes, 0x34)[0], "UNKNOWN",
        "one captured site compares this DWORD with 2; the role is not "
        "established")
    add(0x38, 4, "u32", "class38_index",
        struct.unpack_from("<I", raw_bytes, 0x38)[0], "VERIFIED",
        "Ammo class38 index, scaled by 0x78 by the captured class consumers")
    add(0x3C, 4, "f32", "opaque_0x3c_f32",
        _f32_field_value(raw_bytes, 0x3C), "UNKNOWN",
        "one captured read at table offset +0x3C converts the DWORD as single "
        "precision (CVTTSS2SI ESI,dword ptr [ECX + 0xc0482c], "
        "containing_function_entry 005BA440 in "
        "db/derived/equipment/native_ammo_table_reference_inventory.json); the "
        "role is not established")
    add(0x40, 4, "f32", "float_input_0x40",
        _f32_field_value(raw_bytes, 0x40), "INFERRED",
        "float32 loaded with MOVSS (MOVSS XMM5,dword ptr [EDI + 0xc04830] in "
        "005B7D50, also 005C3240 and 006EEFD0, "
        "db/derived/equipment/native_ammo_table_reference_inventory.json) and "
        "forwarded into the captured factory/ballistic input chain; the wider "
        "role is not established")
    add(0x44, 4, "f32", "float_input_0x44",
        _f32_field_value(raw_bytes, 0x44), "INFERRED",
        "float32 loaded with MOVSS by the captured initializer (MOVSS XMM3,dword "
        "ptr [EAX + 0xc04834] in 005C0DD0, "
        "db/derived/equipment/native_ammo_table_reference_inventory.json) and "
        "passed to the factory as its second float input; the wider role is not "
        "established")
    linked_ammo_id = struct.unpack_from("<I", raw_bytes, 0x48)[0]
    linked_count = struct.unpack_from("<i", raw_bytes, 0x4C)[0]
    if descriptor_selector == 17:
        add(0x48, 4, "u32", "linked_ammo_id", linked_ammo_id, "VERIFIED",
            "linked Ammo row index consumed only on the descriptor selector-17 "
            "branch (scaled by 0x6C by the captured consumers)")
        add(0x4C, 4, "i32", "linked_ammo_count", linked_count, "VERIFIED",
            "signed linked count on the same selector-17 branch; a positive "
            "value recursively creates the selected child Ammo row")
    else:
        add(0x48, 4, "u32", "opaque_0x48_u32", linked_ammo_id, "UNKNOWN",
            f"the referenced descriptor selector is {descriptor_selector}, not "
            "17, so the linked-payload semantics do not apply; the initializer "
            "still forwards this DWORD to the factory as a generic input and its "
            "role stays UNKNOWN")
        add(0x4C, 4, "i32", "opaque_0x4c_i32", linked_count, "UNKNOWN",
            f"the referenced descriptor selector is {descriptor_selector}, not "
            "17, so the linked-count semantics do not apply; the word is "
            "preserved with UNKNOWN role")
    add(0x50, 1, "u8", "opaque_0x50_u8", raw_bytes[0x50], "UNKNOWN",
        "byte-width reads only: CMP byte ptr [.. +0xc04840],0x0 at 005C3F60, "
        "005BB220 and 005BECD0, plus MOV CL,byte ptr [EAX + 0xc04840] "
        "(db/derived/equipment/native_ammo_table_reference_inventory.json); the "
        "role is not established")
    add(0x54, 4, "u32", "model_selector",
        struct.unpack_from("<I", raw_bytes, 0x54)[0], "VERIFIED",
        "model selector indexing the 0x28-stride ammo_model_view family at "
        "0x00AF052C; every non-zero referenced selector is emitted as its own "
        "record and produces one access edge, while 0 is the no-model sentinel "
        "that the native consumer never indexes")
    add(0x58, 4, "u32", "counter_category",
        struct.unpack_from("<I", raw_bytes, 0x58)[0], "VERIFIED",
        "counter category indexing the 0x24-stride ammo_counter_category family "
        "at 0x00AF1444; every referenced category is emitted as its own record "
        "and the native walk bound 0x00AF173D covers categories 0..20; it is "
        "not an Ammo row id")
    add(0x5C, 4, "i32", "replacement_threshold_a",
        struct.unpack_from("<i", raw_bytes, 0x5C)[0], "VERIFIED",
        "signed replacement threshold A compared with the caller's first "
        "context value")
    add(0x60, 4, "i32", "replacement_threshold_b",
        struct.unpack_from("<i", raw_bytes, 0x60)[0], "VERIFIED",
        "signed replacement threshold B compared with the caller's second "
        "context value")
    add(0x64, 4, "i32", "next_ammo_id",
        struct.unpack_from("<i", raw_bytes, 0x64)[0], "VERIFIED",
        "signed next Ammo row id; a value below 1 terminates, and a positive "
        "value replaces when B < +0x60 or when B == +0x60 and A < +0x5C")
    add(0x68, 4, "f32", "constructor_output_static",
        _f32_field_value(raw_bytes, 0x68), "VERIFIED",
        "static pre-constructor value at the constructor output offset; the "
        "inlined loop derives it from +0x1C/+0x28/+0x30 at runtime, so this "
        "record preserves the raw static f32 and never recomputes it")
    return decoded, notes


def _ammo_descriptor_row_fields(raw_bytes: bytes, index: int
                               ) -> Tuple[List[Dict[str, Any]],
                                          List[Tuple[int, int, str]]]:
    """Decodes one referenced Ammo descriptor consumer window from direct
    consumer reads."""
    decoded: List[Dict[str, Any]] = []
    tail_note = (
        "no consumer is established for this descriptor tail word; its role "
        "stays UNKNOWN")
    if index == AMMO_DESCRIPTOR_SHARED_INDEX:
        tail_note = (
            "no consumer is established for this descriptor tail word; for "
            "descriptor 39 these four bytes are the first DWORD of secondary "
            "row 0 at 0x00AF2470, so the two emitted records share this source "
            "byte range")
    notes: List[Tuple[int, int, str]] = [
        (0x48, 0x4C, tail_note),
    ]

    def add(offset: int, width: int, encoding: str, name: str, value: Any,
            evidence: str, semantics: str) -> None:
        decoded.append(_field_entry(raw_bytes, offset, width, encoding, name,
                                    value, evidence, semantics))

    add(0x00, 4, "u32", "subview_index",
        struct.unpack_from("<I", raw_bytes, 0x00)[0], "VERIFIED",
        "descriptor base DWORD: captured sites load it and compare it with 1 "
        "(MOV EAX,dword ptr [EAX + 0xaf1894] in 005BC040, CMP dword ptr "
        "[EAX + 0xaf1894],0x1 in 00668480, 0066E180, 00707610 and 0070C610; "
        "db/derived/equipment/native_ammo_descriptor_reference_routes.json), and "
        "the converter uses it as the index of the 0x18-byte subview table at "
        "0x00B5FF44 (convert_cmbs_ammo_descriptors.py)")
    add(0x04, 4, "u32", "selector",
        struct.unpack_from("<I", raw_bytes, 0x04)[0], "VERIFIED",
        "descriptor selector compared against 0x11 (17) at 005BF810, 005BFD10, "
        "005C2480, 005C5480 and 006EAC70, and against 0xa/0xb/0xc/0xf at "
        "005BA440, 00664960, 006655A0 and 006EA480 "
        "(db/derived/equipment/native_ammo_descriptor_reference_routes.json); "
        "selector 17 alone enables the Ammo linked-payload branch")
    add(0x08, 1, "u8", "opaque_0x08_u8", raw_bytes[0x08], "UNKNOWN",
        "byte-width reads only: CMP byte ptr [EDI + 0xaf189c],DL at 0066E350, "
        "CMP byte ptr [ECX + 0xaf189c],0x0 at 00781E70 and CMP byte ptr "
        "[EDX + 0xaf189c],0x0 at 0078A010 "
        "(db/derived/equipment/native_ammo_descriptor_reference_routes.json); "
        "the role is not established")
    add(0x2C, 4, "u32", "opaque_0x2c_u32",
        struct.unpack_from("<I", raw_bytes, 0x2C)[0], "UNKNOWN",
        "captured DWORD loads: MOV EAX,dword ptr [EAX + 0xaf18c0] at 006EE2E0 "
        "and MOV EAX,dword ptr [EBP + 0xaf18c0] at 006E8030 "
        "(db/derived/equipment/native_ammo_descriptor_reference_routes.json); "
        "the role is not established")
    add(0x34, 4, "u32", "opaque_0x34_u32",
        struct.unpack_from("<I", raw_bytes, 0x34)[0], "UNKNOWN",
        "captured DWORD loads: MOV EAX,dword ptr [EAX + 0xaf18c8] at 006C2480 "
        "and 00707610 "
        "(db/derived/equipment/native_ammo_descriptor_reference_routes.json); "
        "the role is not established")
    add(0x38, 1, "u8", "opaque_0x38_u8", raw_bytes[0x38], "UNKNOWN",
        "byte-width load only: MOV AL,byte ptr [EAX + 0xaf18cc] at 00786240 "
        "(db/derived/equipment/native_ammo_descriptor_reference_routes.json); "
        "the role is not established")
    add(0x3C, 4, "u32", "opaque_0x3c_u32",
        struct.unpack_from("<I", raw_bytes, 0x3C)[0], "UNKNOWN",
        "captured DWORD loads: MOV EAX,dword ptr [EDX + 0xaf18d0] at 005BC040 "
        "and MOV EAX,dword ptr [EAX + 0xaf18d0] at 00709330 "
        "(db/derived/equipment/native_ammo_descriptor_reference_routes.json); "
        "the role is not established")
    add(0x40, 4, "u32", "name_index",
        struct.unpack_from("<I", raw_bytes, 0x40)[0], "VERIFIED",
        "index handed to the title-local Name getter: MOV ECX,dword ptr "
        "[ECX + 0xaf18d4] and the EDX/ESI forms at 005C5880 "
        "(db/derived/equipment/native_ammo_descriptor_reference_routes.json); "
        "numeric equality with a host index is not namespace equivalence")
    add(0x44, 4, "u32", "opaque_0x44_u32",
        struct.unpack_from("<I", raw_bytes, 0x44)[0], "UNKNOWN",
        "captured DWORD comparisons: CMP EDI,dword ptr [ECX + 0xaf18d8] at "
        "006EB030 and 006EB9E0 "
        "(db/derived/equipment/native_ammo_descriptor_reference_routes.json); "
        "the role is not established")
    return decoded, notes


def _ammo_subview_row_fields(raw_bytes: bytes
                             ) -> Tuple[List[Dict[str, Any]],
                                        List[Tuple[int, int, str]]]:
    """Decodes one referenced 0x18-byte descriptor subview.

    Only the two DWORDs the captured consumer addresses are decoded; the rest
    of the window stays an explicit UNKNOWN span because no consumer reading
    those bytes is established.
    """
    decoded: List[Dict[str, Any]] = []
    notes: List[Tuple[int, int, str]] = [
        (0x04, 0x08,
         "subview +0x04 has no established consumer; semantics UNKNOWN"),
        (0x0C, AMMO_SUBVIEW_STRIDE,
         "subview +0x0C..+0x17 has no established consumer; semantics UNKNOWN"),
    ]

    def add(offset: int, width: int, encoding: str, name: str, value: Any,
            evidence: str, semantics: str) -> None:
        decoded.append(_field_entry(raw_bytes, offset, width, encoding, name,
                                    value, evidence, semantics))

    add(0x00, 4, "i32", "branch_level",
        struct.unpack_from("<i", raw_bytes, 0x00)[0], "VERIFIED",
        "signed DWORD read by FUN_00671920 as "
        "`iVar8 = *(int *)(&DAT_00b5ff44 + subview_index*0x18)`; a value below "
        "1 returns before any effect read, and the captured path compares it "
        "with 2, 5 and 6 to choose the effect branch. The business meaning of "
        "the level is not established")
    add(0x08, 4, "u32", "effect_index",
        struct.unpack_from("<I", raw_bytes, 0x08)[0], "VERIFIED",
        "index of the 0x20-byte effect view: FUN_00671920 reads "
        "`*(int *)(&DAT_00b5ff4c + subview_index*0x18) * 0x20` and addresses "
        "0x00B5FD6C + effect_index*0x20; convert_cmbs_ammo_descriptors.py uses "
        "the same nested index")
    return decoded, notes


def _ammo_effect_row_fields(raw_bytes: bytes
                            ) -> Tuple[List[Dict[str, Any]],
                                       List[Tuple[int, int, str]]]:
    """Decodes one referenced 0x20-byte effect view at FUN_00671920's offsets.

    Every DWORD the reviewed path reads is decoded: +0x00, +0x04, +0x08 and
    +0x0C as f32 scales/divisors and +0x10, +0x14, +0x18 as 4-byte values
    handed to FUN_00504000. Only the 1-byte tail keeps no established consumer
    here and stays UNKNOWN.
    """
    decoded: List[Dict[str, Any]] = []
    notes: List[Tuple[int, int, str]] = [
        (0x1C, AMMO_EFFECT_STRIDE,
         "effect +0x1C..+0x1F has no established consumer; semantics UNKNOWN"),
    ]

    def add(offset: int, width: int, encoding: str, name: str, value: Any,
            evidence: str, semantics: str) -> None:
        decoded.append(_field_entry(raw_bytes, offset, width, encoding, name,
                                    value, evidence, semantics))

    add(0x00, 4, "f32", "effect_f32_0x00",
        _f32_field_value(raw_bytes, 0x00), "VERIFIED",
        "f32 divisor on the FUN_00671920 path: `FUN_00504000(param_5 / "
        "*(float *)(&DAT_00b5fd6c + effect*0x20), ...)`; the quantity it scales "
        "is not established")
    add(0x04, 4, "f32", "effect_f32_0x04",
        _f32_field_value(raw_bytes, 0x04), "VERIFIED",
        "f32 read at `&DAT_00b5fd70 + effect*0x20` and multiplied into the "
        "third FUN_00504000 expression of the same path")
    add(0x08, 4, "f32", "effect_f32_0x08",
        _f32_field_value(raw_bytes, 0x08), "VERIFIED",
        "f32 multiplier read at `&DAT_00b5fd74 + effect*0x20`: the reviewed "
        "FUN_00671920 listing loads it with `MULSS XMM0,dword ptr [ESI + "
        "0xb5fd74]` at 0x00671BB3, right after FUN_00504000 returns and before "
        "the value is stored back to the call argument slot")
    add(0x0C, 4, "f32", "effect_f32_0x0c",
        _f32_field_value(raw_bytes, 0x0C), "VERIFIED",
        "f32 read at `&DAT_00b5fd78 + effect*0x20` and reused cubed in the "
        "third FUN_00504000 expression")
    add(0x10, 4, "u32", "effect_arg_0x10",
        struct.unpack_from("<I", raw_bytes, 0x10)[0], "VERIFIED",
        "4-byte value passed as the second argument of the first FUN_00504000 "
        "call (`&DAT_00b5fd7c + effect*0x20`, loaded by `MOVSS XMM0,dword "
        "ptr [ESI + 0xb5fd7c]` at 0x00671B83); the argument's type is not "
        "established, so the raw DWORD is preserved")
    add(0x14, 4, "u32", "effect_arg_0x14",
        struct.unpack_from("<I", raw_bytes, 0x14)[0], "VERIFIED",
        "4-byte value passed as the second argument of the second "
        "FUN_00504000 call (`&DAT_00b5fd80 + effect*0x20`, loaded by `MOVSS "
        "XMM0,dword ptr [ESI + 0xb5fd80]` at 0x00671BC1); the argument's "
        "type is not established")
    add(0x18, 4, "u32", "effect_arg_0x18",
        struct.unpack_from("<I", raw_bytes, 0x18)[0], "VERIFIED",
        "4-byte value passed as the second argument of the third "
        "FUN_00504000 call (`&DAT_00b5fd84 + effect*0x20`, loaded by `MOVSS "
        "XMM0,dword ptr [ESI + 0xb5fd84]` at 0x00671BF9); the argument's "
        "type is not established")
    return decoded, notes



def _ammo_class38_row_fields(raw_bytes: bytes
                             ) -> Tuple[List[Dict[str, Any]],
                                        List[Tuple[int, int, str]]]:
    """Decodes one referenced class38 row from the paired-consumer field spec
    plus the source-only +0x70/+0x74 reads."""
    decoded: List[Dict[str, Any]] = []
    notes: List[Tuple[int, int, str]] = [
        (0x64, 0x68,
         "class +0x64 is referenced but its source read width is not "
         "established, so it stays UNKNOWN"),
    ]

    def add(offset: int, width: int, encoding: str, name: str, value: Any,
            evidence: str, semantics: str) -> None:
        decoded.append(_field_entry(raw_bytes, offset, width, encoding, name,
                                    value, evidence, semantics))

    add(0x00, 4, "u32", "class_index",
        struct.unpack_from("<I", raw_bytes, 0x00)[0], "INFERRED",
        "class-row identity word: rows are addressed by Ammo +0x38 and the "
        "converter check in convert_cmbs_primary_ammo_slots.py "
        "(`_u32(class_raw, 0) != class_index`) compares this DWORD with that "
        "index; no native consumer reading this DWORD is established in the "
        "reviewed evidence, so the equality is a captured-row observation, not "
        "a native validation")
    add(0x04, 4, "u32", "secondary_index",
        struct.unpack_from("<I", raw_bytes, 0x04)[0], "VERIFIED",
        "source-local secondary-row index, scaled by 0x20 against the table at "
        "0x00AF2470; it is not a host secondary index")
    add(0x08, 1, "u8", "consumer_gate_byte", raw_bytes[0x08], "VERIFIED",
        "raw byte read by FUN_005BF8F0 / FUN_005B9640; it gates the paired "
        "secondary +0x04/+0x10 path")
    add(0x10, 4, "u32", "consumer_dword",
        struct.unpack_from("<I", raw_bytes, 0x10)[0], "VERIFIED",
        "raw DWORD constructor parameter read by FUN_005B7D50 / FUN_005B2070")
    add(0x14, 4, "f32", "consumer_float",
        _f32_field_value(raw_bytes, 0x14), "VERIFIED",
        "float32 compared against a title-local threshold by FUN_005C1B00 / "
        "FUN_005BB820")
    add(0x18, 1, "u8", "constructor_gate_byte", raw_bytes[0x18], "VERIFIED",
        "raw byte constructor gate read by FUN_006A3450 / FUN_0069B400")
    add(0x1C, 4, "u32", "allocation_branch_dword",
        struct.unpack_from("<I", raw_bytes, 0x1C)[0], "VERIFIED",
        "raw DWORD driving a nonzero allocation branch in FUN_006655A0 / "
        "FUN_0065DDB0")
    add(0x68, 4, "f32", "motion_scalar",
        _f32_field_value(raw_bytes, 0x68), "VERIFIED",
        "float32 paired class-row scalar in the bounded motion calculation "
        "FUN_0066B020 / FUN_00663810")
    add(0x6C, 4, "u32", "motion_threshold",
        struct.unpack_from("<I", raw_bytes, 0x6C)[0], "VERIFIED",
        "uint32 paired class-row threshold/count input in the same bounded "
        "motion calculation")
    add(0x70, 4, "f32", "motion_float_0x70",
        _f32_field_value(raw_bytes, 0x70), "INFERRED",
        "float32 read by the source consumer FUN_0066B2D0 at 0066B483-0066B49D "
        "and used as XMM3 when its third parameter is above 500 "
        "(analysis/porting_wave36_ammo_class38_identity.md); the surrounding "
        "formula, title-local literals and host correspondence are not closed")
    add(0x74, 4, "f32", "motion_float_0x74",
        _f32_field_value(raw_bytes, 0x74), "INFERRED",
        "float32 read at 0066B788 into XMM2 and passed to FUN_0066B150 at "
        "0066B7AA on the alternate geometry branch of FUN_0066B2D0 "
        "(analysis/porting_wave36_ammo_class38_identity.md); the helper's "
        "constants and the wider behaviour are not closed")
    return decoded, notes


def _ammo_secondary_row_fields(raw_bytes: bytes
                              ) -> Tuple[List[Dict[str, Any]],
                                         List[Tuple[int, int, str]]]:
    """Decodes one referenced class38 secondary row from paired consumers."""
    decoded: List[Dict[str, Any]] = []
    notes: List[Tuple[int, int, str]] = [
        (0x00, 0x04,
         "a 16-byte MOVUPS vector load at +0x00 covers these bytes; no "
         "field-level consumer separates them, and the converter's identity "
         "check against the row index is not a field semantic"),
        (0x07, 0x08,
         "the +0x00 16-byte MOVUPS vector load already covers this byte "
         "(analysis/porting_wave36_ammo_class38_identity.md), so the open "
         "question is not whether a source read exists but whether an "
         "independent byte-width predicate exists: no independent source "
         "byte-width predicate is established, so the byte stays UNKNOWN"),
        (0x08, 0x09,
         "a direct source read at this offset is referenced (FUN_006C23A0, "
         "analysis/porting_wave35_ammo_class38.md), but the reviewed evidence "
         "does not establish its access width or meaning; it stays UNKNOWN "
         "pending that width, not because a host consumer is missing"),
        (0x0B, 0x0C,
         "byte +0x0B is not classified by the reviewed consumers"),
    ]

    def add(offset: int, width: int, encoding: str, name: str, value: Any,
            evidence: str, semantics: str) -> None:
        decoded.append(_field_entry(raw_bytes, offset, width, encoding, name,
                                    value, evidence, semantics))

    add(0x04, 1, "u8", "consumer_gate_byte", raw_bytes[0x04], "VERIFIED",
        "raw byte read by the paired FUN_005BF8F0 / FUN_005B9640 branch")
    add(0x05, 1, "u8", "count_zero_branch_byte", raw_bytes[0x05], "VERIFIED",
        "raw byte read by FUN_006C40D0 / FUN_006BBE60 in the count-zero branch")
    add(0x06, 1, "u8", "branch_byte_0x06", raw_bytes[0x06], "VERIFIED",
        "raw byte read by FUN_0066C160 / FUN_00664950 as a branch condition")
    add(0x09, 1, "u8", "mode2_branch_byte", raw_bytes[0x09], "VERIFIED",
        "raw byte read by FUN_006C40D0 / FUN_006BBE60 in the mode-2 branch")
    add(0x0A, 1, "u8", "branch_byte_0x0a", raw_bytes[0x0A], "VERIFIED",
        "raw byte read by FUN_0066C160 / FUN_00664950 as a branch condition")
    add(0x0C, 4, "f32", "calculation_state_float",
        _f32_field_value(raw_bytes, 0x0C), "VERIFIED",
        "float32 copied into the calculation state by FUN_006655A0 / "
        "FUN_0065DDB0")
    for word_index, offset in enumerate((0x10, 0x14, 0x18, 0x1C)):
        add(offset, 4, "u32", f"copied_dword[{word_index}]",
            struct.unpack_from("<I", raw_bytes, offset)[0], "VERIFIED",
            "raw DWORD copied and consumed at the same relative offset by "
            "FUN_005BFD10 / FUN_005B9A60 and FUN_006655A0 / FUN_0065DDB0")
    return decoded, notes


_MODEL_VIEW_TRAILING_NOTE = (
    "the last four bytes of this 0x28-stride window are the next index's cell "
    "at 0x00AF0528 + (index+1) * 0x28, not this window's payload: in CMBS it "
    "equals index+1 for every emitted index and is 0 after the last one, while "
    "the paired CMSF2 view at the same index holds index+3 "
    "(analysis/porting_wave27_ammo_model_consumers.json anchors), so the value "
    "carries no cross-title row identity and stays UNKNOWN")

_COUNTER_VIEW_TRAILING_NOTE = (
    "the last four bytes of this 0x24-stride window are the next category's "
    "cell at 0x00AF1440 + (category+1) * 0x24, which holds category+1 for the "
    "emitted run and 0 at the native loop bound 0x00AF173D; they are not this "
    "window's payload and stay UNKNOWN")


def _ammo_model_view_row_fields(raw_bytes: bytes
                               ) -> Tuple[List[Dict[str, Any]],
                                          List[Tuple[int, int, str]]]:
    """Decodes one referenced Ammo model view row from the paired consumers."""
    decoded: List[Dict[str, Any]] = []
    notes: List[Tuple[int, int, str]] = []

    def add(offset: int, width: int, encoding: str, name: str, value: Any,
            evidence: str, semantics: str) -> None:
        decoded.append(_field_entry(raw_bytes, offset, width, encoding, name,
                                    value, evidence, semantics))

    tail_end = AMMO_MODEL_VIEW_BYTES - 0x04
    add(AMMO_MODEL_VIEW_KIND_OFFSET, 4, "u32", "model_kind",
        struct.unpack_from("<I", raw_bytes, AMMO_MODEL_VIEW_KIND_OFFSET)[0],
        "VERIFIED",
        "kind DWORD at the view base: FUN_005B8CF0 compares it with 1 and 2 and "
        "FUN_005BB320 compares it with 3 before passing the +0x04 token; the "
        "discriminated behaviours behind those values are not asserted")
    token_start = AMMO_MODEL_VIEW_TOKEN_OFFSET
    nul = raw_bytes.find(b"\x00", token_start, tail_end)
    if nul > token_start:
        token_text = raw_bytes[token_start:nul].decode("ascii", "replace")
        add(token_start, nul - token_start + 1, "cstring", "model_token",
            token_text, "VERIFIED",
            "NUL-terminated model token passed as `&DAT_0af0530 + selector*0x28` "
            "(view + 0x04) to FUN_004605B0 by FUN_005BB320; the field width ends "
            "at the observed terminator inside the 0x20-byte token buffer")
        if nul + 1 < tail_end:
            notes.append((
                nul + 1, tail_end,
                "buffer bytes after the model token and its NUL terminator; no "
                "consumer separates them and they stay UNKNOWN"))
    elif nul == token_start:
        notes.append((
            token_start, tail_end,
            "the token buffer is empty at this index: the first byte is already "
            "the NUL terminator, so no token field is decoded and the buffer "
            "stays UNKNOWN"))
    else:
        notes.append((
            token_start, tail_end,
            "no NUL terminator inside the 0x20-byte token buffer; the token "
            "boundary is unknown, no field is decoded and the buffer stays raw"))
    notes.append((tail_end, AMMO_MODEL_VIEW_BYTES, _MODEL_VIEW_TRAILING_NOTE))
    return decoded, notes


def _ammo_counter_view_row_fields(
        raw_bytes: bytes,
        names: Optional[List[Dict[str, Any]]] = None
        ) -> Tuple[List[Dict[str, Any]], List[Tuple[int, int, str]]]:
    """Decodes one referenced Ammo counter category view row.

    The name word is a Name-section ordinal. ``names`` is the already parsed
    same-title dictionary; when it is supplied the ordinal is resolved locally
    so a reviewer can read the category identity without a second lookup. An
    ordinal outside the dictionary is recorded as unresolved instead of being
    dropped or relabelled.
    """
    decoded: List[Dict[str, Any]] = []
    notes: List[Tuple[int, int, str]] = []
    def add(offset: int, width: int, encoding: str, name: str, value: Any,
            evidence: str, semantics: str) -> None:
        decoded.append(_field_entry(raw_bytes, offset, width, encoding, name,
                                    value, evidence, semantics))

    name_index = struct.unpack_from(
        "<I", raw_bytes, AMMO_COUNTER_VIEW_NAME_OFFSET)[0]
    if names is not None and 0 <= name_index < len(names):
        resolved = names[name_index].get("text")
        name_semantics = (
            f"Name-section ordinal; resolves to Name entry {name_index} "
            f"({resolved!r}) in the same-title dictionary parsed from this "
            f"input. The resolution is same-title only and is not a claim that "
            f"the host title uses the same ordinal")
    elif names is not None:
        name_semantics = (
            f"Name-section ordinal outside the {len(names)} parsed Name "
            f"entries, so the category name stays unresolved; the raw ordinal "
            f"is preserved")
    else:
        name_semantics = (
            "Name-section ordinal; the caller supplied no parsed Name "
            "dictionary, so the ordinal is preserved without resolution")
    add(AMMO_COUNTER_VIEW_NAME_OFFSET, 4, "u32", "name_index", name_index,
        "VERIFIED", name_semantics)

    flag_evidence = {
        0x04: (
            "INFERRED",
            "first byte of the three-byte flag tuple the accepted wave31 "
            "counter-view contract matched against the host record identity; no "
            "independent native read site is established for this byte here"),
        0x05: (
            "VERIFIED",
            "raw byte read by the native loop at 0x0073ABA6 over "
            "0x00AF146D + k*0x24 (view(category)+0x05) for categories 1..20; the "
            "loop stores 0/1 from this byte and ends at the 0x00AF173D bound"),
        0x06: (
            "VERIFIED",
            "raw byte tested by 0x0073A873 (`CMP byte ptr [category*0x24 + "
            "0xafx144a],0x0` = view+0x06); a nonzero value skips the category "
            "on the FUN_00738F90 path"),
    }
    for offset in AMMO_COUNTER_VIEW_FLAG_OFFSETS:
        evidence, semantics = flag_evidence[offset]
        add(offset, 1, "u8", f"flag_byte_0x{offset:02x}", raw_bytes[offset],
            evidence, semantics)

    tail_end = AMMO_COUNTER_VIEW_BYTES - 0x04
    icon_start = AMMO_COUNTER_VIEW_ICON_OFFSET
    nul = raw_bytes.find(b"\x00", icon_start, tail_end)
    if nul > icon_start:
        icon_text = raw_bytes[icon_start:nul].decode("ascii", "replace")
        add(icon_start, nul - icon_start + 1, "cstring", "icon_text", icon_text,
            "VERIFIED",
            "NUL-terminated title-local label loaded as a char* by 0x0073AC19 "
            "(`MOV EAX,0xaf146f` = view(category 1)+0x07); the field width ends "
            "at the observed terminator inside the 0x19-byte label region")
        if nul + 1 < tail_end:
            notes.append((
                nul + 1, tail_end,
                "label-region bytes after the terminator; no consumer "
                "separates them and they stay UNKNOWN"))
    elif nul == icon_start:
        notes.append((
            icon_start, tail_end,
            "the label region is empty at this category: the first byte is "
            "already the NUL terminator, so no label field is decoded"))
    else:
        notes.append((
            icon_start, tail_end,
            "no NUL terminator inside the 0x19-byte label region; the label "
            "boundary is unknown, no field is decoded and the region stays raw"))
    notes.append((tail_end, AMMO_COUNTER_VIEW_BYTES,
                  _COUNTER_VIEW_TRAILING_NOTE))
    return decoded, notes


def _extract_ammo_domain_source_records(
        pe: MiniPE,
        field_records: Optional[List[Dict[str, Any]]] = None,
        names: Optional[List[Dict[str, Any]]] = None,
        primary_ammo_slot_parents: Optional[Dict[int, List[Dict[str, Any]]]] = None
        ) -> Dict[str, int]:
    """Accounts for the Ammo rows and the seven referenced-row domains.

    Ammo rows 0..569 are the replacement helper's index domain. Descriptor,
    class38, secondary, model-view and counter-category rows are emitted only
    for the indices the captured Ammo rows actually reference (Ammo +0x14,
    Ammo +0x38, class38 +0x04, Ammo +0x54, Ammo +0x58), and the descriptor's
    nested subview (+0x00) / effect (+0x08) windows are emitted only for the
    indices those emitted parents reference, so every count is a
    referenced-index envelope and no table capacity is claimed. All reads go
    through MiniPE's strict file-backed range check.

    A zero value is only a sentinel where a consumer was shown to gate on it:
    Ammo +0x54 == 0 is the no-model path, so it produces no model-view edge
    while the null view row is still emitted to keep the catalog hole-free. A
    zero in +0x58, +0x38, +0x14 or the descriptor's nested fields stays a real
    reference, because those consumers index their table unconditionally.

    Every Ammo row carries the outbound edges its own fields establish
    (descriptor, class38, model view, counter category, plus the selector-17
    linked row and the +0x64 replacement chain) so a consumer can walk the
    family from the row bytes instead of re-deriving the offsets.
    ``primary_ammo_slot_parents`` is the primary extractor's inbound edge list
    for the Ammo rows a primary row's slot list walks.
    """
    ammo_records: List[Dict[str, Any]] = []
    descriptor_cache: Dict[int, Tuple[int, Optional[int], bytes]] = {}
    descriptor_indices: List[int] = []
    descriptor_parents: Dict[int, List[Dict[str, Any]]] = {}
    class38_indices = set()
    class38_parents: Dict[int, List[Dict[str, Any]]] = {}
    model_parents: Dict[int, List[Dict[str, Any]]] = {}
    counter_parents: Dict[int, List[Dict[str, Any]]] = {}
    ammo_chain_parents: Dict[int, List[Dict[str, Any]]] = {}
    ammo_record_by_index: Dict[int, Dict[str, Any]] = {}
    for index in range(AMMO_COUNT):
        va, file_offset, raw_bytes = _read_source_row(
            pe, AMMO_BASE_VA, AMMO_STRIDE, index)
        descriptor_index = struct.unpack_from("<I", raw_bytes, 0x14)[0]
        if descriptor_index not in descriptor_cache:
            descriptor_cache[descriptor_index] = _read_source_row(
                pe, AMMO_DESCRIPTOR_BASE_VA, AMMO_DESCRIPTOR_STRIDE,
                descriptor_index)
            descriptor_indices.append(descriptor_index)
        descriptor_parent = {
            "parent_kind": "ammo_field",
            "parent_ammo_id": index,
            "field": "descriptor_index",
            "field_offset": 0x14,
            "identity_domain": "CMBS ammo_descriptor_index",
        }
        descriptor_parents.setdefault(descriptor_index, []).append(
            descriptor_parent)
        descriptor_selector = struct.unpack_from(
            "<I", descriptor_cache[descriptor_index][2], 0x04)[0]
        branch_label = ("the linked-payload branch"
                        if descriptor_selector == 17
                        else "no linked-payload branch")
        decoded, notes = _ammo_row_fields(raw_bytes, descriptor_selector)
        accounting = _build_field_accounting(raw_bytes, decoded, notes)
        class38_index = struct.unpack_from("<I", raw_bytes, 0x38)[0]
        model_selector = struct.unpack_from("<I", raw_bytes, 0x54)[0]
        counter_category = struct.unpack_from("<I", raw_bytes, 0x58)[0]
        linked_ammo_id = struct.unpack_from("<I", raw_bytes, 0x48)[0]
        next_ammo_id = struct.unpack_from("<i", raw_bytes, 0x64)[0]

        target_rows: List[Dict[str, Any]] = [{
            "field": "descriptor_index",
            "field_offset": 0x14,
            "target_id": descriptor_index,
            "identity_domain": "CMBS ammo_descriptor_index",
            "target_base_va": f"0x{AMMO_DESCRIPTOR_BASE_VA:08X}",
            "target_stride_bytes": AMMO_DESCRIPTOR_STRIDE,
            "consumer": {
                "function": "FUN_00671920",
                "expression": (
                    "`*(int *)(&DAT_00af1894 + descriptor*0x4C)` after "
                    "`*(&DAT_00c04804 + ammo*0x6C)`"),
                "evidence": AMMO_DESCRIPTOR_CONSUMER_NOTE,
            },
        }, {
            "field": "class38_index",
            "field_offset": 0x38,
            "target_id": class38_index,
            "identity_domain": "CMBS ammo_class38_index",
            "target_base_va": f"0x{AMMO_CLASS38_BASE_VA:08X}",
            "target_stride_bytes": AMMO_CLASS38_STRIDE,
            "consumer": {
                "function": "captured class38 consumers",
                "expression": (
                    "`*(&DAT_00a9c078 + class38*0x78)` from "
                    "`*(&DAT_00c04828 + ammo*0x6C)`"),
                "evidence": AMMO_CLASS38_CONSUMER_NOTE,
            },
        }, {
            "field": "counter_category",
            "field_offset": 0x58,
            "target_id": counter_category,
            "identity_domain": "CMBS ammo_counter_category_index",
            "target_base_va": f"0x{AMMO_COUNTER_VIEW_BASE_VA:08X}",
            "target_stride_bytes": AMMO_COUNTER_VIEW_STRIDE,
            "consumer": {
                "function": "FUN_00738F90",
                "expression": (
                    "`*(int *)(&DAT_00c04848 + ammo*0x6C)` then "
                    "`byte ptr [category*0x24 + 0x00af144a]` and "
                    "`0x00af146d + k*0x24`"),
                "evidence": AMMO_COUNTER_VIEW_CONSUMER_NOTE,
            },
        }]
        # Ammo +0x54 == 0 is the no-model sentinel: the native consumer
        # indexes the model view only after the selector is non-zero, so a zero
        # value is a decoded source value but not an access edge. The value
        # itself stays in decoded_fields and the null view row stays in the
        # catalog; no reference to view 0 is claimed for it.
        if model_selector != 0:
            target_rows.append({
                "field": "model_selector",
                "field_offset": 0x54,
                "target_id": model_selector,
                "identity_domain": "CMBS ammo_model_view_index",
                "target_base_va": f"0x{AMMO_MODEL_VIEW_BASE_VA:08X}",
                "target_stride_bytes": AMMO_MODEL_VIEW_STRIDE,
                "consumer": {
                    "function": "FUN_005BB320",
                    "expression": (
                        "`*(int *)(&DAT_00c04844 + ammo*0x6C)` then "
                        "`*(&DAT_00af052c + selector*0x28)` and "
                        "`&DAT_0af0530 + selector*0x28`"),
                    "evidence": AMMO_MODEL_VIEW_CONSUMER_NOTE,
                },
                "edge_semantics": (
                    "the consumer indexes the view only when the selector is "
                    "non-zero, so this edge exists only for a non-zero value"),
            })
        if descriptor_selector == 17:
            target_rows.append({
                "field": "linked_ammo_id",
                "field_offset": 0x48,
                "target_id": linked_ammo_id,
                "identity_domain": "CMBS ammo row index",
                "target_base_va": f"0x{AMMO_BASE_VA:08X}",
                "target_stride_bytes": AMMO_STRIDE,
                "consumer": {
                    "function": "captured selector-17 linked-payload branch",
                    "expression": (
                        "`*(&DAT_00c04844 + )` read/scaled by 0x6C only when the "
                        "referenced descriptor's +0x04 selector is 17"),
                    "evidence": AMMO_LINKED_CONSUMER_NOTE,
                },
                "edge_semantics": (
                    "conditional edge: the field only carries linked-row "
                    "semantics while the referenced descriptor selector is 17"),
            })
            ammo_chain_parents.setdefault(linked_ammo_id, []).append({
                "parent_kind": "ammo_field",
                "parent_ammo_id": index,
                "field": "linked_ammo_id",
                "field_offset": 0x48,
                "identity_domain": "CMBS ammo row index",
                "condition": f"descriptor {descriptor_index} selector 17",
            })
        if next_ammo_id > 0:
            target_rows.append({
                "field": "next_ammo_id",
                "field_offset": 0x64,
                "target_id": next_ammo_id,
                "identity_domain": "CMBS ammo row index",
                "target_base_va": f"0x{AMMO_BASE_VA:08X}",
                "target_stride_bytes": AMMO_STRIDE,
                "consumer": {
                    "function": "FUN_005C50F0",
                    "expression": (
                        "the replacement helper walks `*(&DAT_00c04854 + "
                        "ammo*0x6C)` (row +0x64) and terminates on values "
                        "below 1"),
                    "evidence": AMMO_REPLACEMENT_CONSUMER_NOTE,
                },
                "edge_semantics": (
                    "signed replacement-chain link; a value below 1 terminates "
                    "and is not an edge"),
            })
            ammo_chain_parents.setdefault(next_ammo_id, []).append({
                "parent_kind": "ammo_field",
                "parent_ammo_id": index,
                "field": "next_ammo_id",
                "field_offset": 0x64,
                "identity_domain": "CMBS ammo row index",
            })

        class38_parents.setdefault(class38_index, []).append({
            "parent_kind": "ammo_field",
            "parent_ammo_id": index,
            "field": "class38_index",
            "field_offset": 0x38,
            "identity_domain": "CMBS ammo_class38_index",
        })
        if model_selector != 0:
            model_parents.setdefault(model_selector, []).append({
                "parent_kind": "ammo_field",
                "parent_ammo_id": index,
                "field": "model_selector",
                "field_offset": 0x54,
                "identity_domain": "CMBS ammo_model_view_index",
            })
        counter_parents.setdefault(counter_category, []).append({
            "parent_kind": "ammo_field",
            "parent_ammo_id": index,
            "field": "counter_category",
            "field_offset": 0x58,
            "identity_domain": "CMBS ammo_counter_category_index",
        })

        record = _source_field_record(
            AMMO_ENTITY_TYPE, index, va, file_offset, raw_bytes, accounting,
            f"Ammo row {index} of the replacement helper's index domain "
            f"0..{AMMO_COUNT - 1}; descriptor {descriptor_index} selects "
            f"{branch_label} (selector {descriptor_selector}), and the static "
            f"+0x68 value is the pre-constructor f32")
        record["source_references"] = {
            "referenced_by": list(
                (primary_ammo_slot_parents or {}).get(index, [])),
            "identity_domain": "CMBS ammo row index",
            "target_rows": target_rows,
        }
        ammo_records.append(record)
        ammo_record_by_index[index] = record
        class38_indices.add(class38_index)

    for target_index in sorted(ammo_chain_parents):
        target_record = ammo_record_by_index.get(target_index)
        if target_record is None:
            continue
        target_record["source_references"]["referenced_by"].extend(
            ammo_chain_parents[target_index])

    descriptor_records: List[Dict[str, Any]] = []
    descriptor_record_by_index: Dict[int, Dict[str, Any]] = {}
    for descriptor_index in sorted(set(descriptor_indices)):
        d_va, d_file_offset, d_raw = descriptor_cache[descriptor_index]
        decoded, notes = _ammo_descriptor_row_fields(d_raw, descriptor_index)
        accounting = _build_field_accounting(d_raw, decoded, notes)
        record = _source_field_record(
            AMMO_DESCRIPTOR_ENTITY_TYPE, descriptor_index, d_va, d_file_offset,
            d_raw, accounting,
            f"Ammo descriptor {descriptor_index} referenced by Ammo field "
            f"+0x14; this record is a 0x4C-byte consumer window starting at "
            f"0x00AF1894 + index*0x4C, not a proven complete physical record, "
            f"and only referenced descriptor indices are captured while the "
            f"descriptor table capacity is UNKNOWN")
        des_referenced_by = descriptor_parents.get(descriptor_index, [])
        record["source_references"] = {
            "referenced_by": des_referenced_by,
            "identity_domain": "CMBS ammo_descriptor_index",
            "target_rows": [],
        }
        descriptor_records.append(record)
        descriptor_record_by_index[descriptor_index] = record

    # ------------------------------------------------------------------
    # descriptor -> subview (0x18) -> effect view (0x20)
    # ------------------------------------------------------------------
    subview_parents: Dict[int, List[Dict[str, Any]]] = {}
    for descriptor_index in sorted(descriptor_record_by_index):
        d_raw = descriptor_cache[descriptor_index][2]
        subview_index = struct.unpack_from("<I", d_raw, 0x00)[0]
        subview_parents.setdefault(subview_index, []).append({
            "parent_kind": "ammo_descriptor_field",
            "parent_descriptor_index": descriptor_index,
            "field": "subview_index",
            "field_offset": 0x00,
            "identity_domain": "CMBS ammo_subview_index",
        })
        descriptor_record_by_index[descriptor_index]["source_references"][
            "target_rows"] = [{
                "field": "subview_index",
                "field_offset": 0x00,
                "target_id": subview_index,
                "identity_domain": "CMBS ammo_subview_index",
                "target_base_va": f"0x{AMMO_SUBVIEW_BASE_VA:08X}",
                "target_stride_bytes": AMMO_SUBVIEW_STRIDE,
                "consumer": {
                    "function": "FUN_00671920",
                    "expression": (
                        "`iVar10 = *(int *)(&DAT_00af1894 + descriptor*0x4C) * 0x18`"),
                    "evidence": AMMO_EFFECT_CONSUMER_NOTE,
                },
            }]

    subview_records: List[Dict[str, Any]] = []
    effect_parents: Dict[int, List[Dict[str, Any]]] = {}
    for subview_index in sorted(subview_parents):
        sv_va, sv_file_offset, sv_raw = _read_source_row(
            pe, AMMO_SUBVIEW_BASE_VA, AMMO_SUBVIEW_STRIDE, subview_index)
        if not sv_raw:
            for parent in subview_parents[subview_index]:
                descriptor_record_by_index[
                    parent["parent_descriptor_index"]]["source_references"][
                    "target_rows"][0]["resolution"] = "unresolved_not_file_backed"
                descriptor_record_by_index[
                    parent["parent_descriptor_index"]]["source_references"][
                    "target_rows"][0]["unresolved_reason"] = (
                        f"subview row {subview_index} at 0x{sv_va:08X} is outside the "
                        "file-backed image extent")
            continue
        decoded, notes = _ammo_subview_row_fields(sv_raw)
        accounting = _build_field_accounting(sv_raw, decoded, notes)
        record = _source_field_record(
            AMMO_SUBVIEW_ENTITY_TYPE, subview_index, sv_va, sv_file_offset,
            sv_raw, accounting,
            f"Ammo descriptor subview {subview_index} referenced by descriptor "
            f"field +0x00; emitted as a 0x18-byte consumer window at "
            f"0x00B5FF44 + index*0x18 for referenced indices only, so the "
            f"table capacity and any unreferenced row stay UNKNOWN")
        effect_index = struct.unpack_from("<I", sv_raw, 0x08)[0]
        record["source_references"] = {
            "referenced_by": subview_parents[subview_index],
            "identity_domain": "CMBS ammo_subview_index",
            "target_rows": [{
                "field": "effect_index",
                "field_offset": 0x08,
                "target_id": effect_index,
                "identity_domain": "CMBS ammo_effect_view_index",
                "target_base_va": f"0x{AMMO_EFFECT_BASE_VA:08X}",
                "target_stride_bytes": AMMO_EFFECT_STRIDE,
                "consumer": {
                    "function": "FUN_00671920",
                    "expression": (
                        "`iVar12 = *(int *)(&DAT_00b5ff4c + subview*0x18) * 0x20`"),
                    "evidence": AMMO_EFFECT_CONSUMER_NOTE,
                },
            }],
        }
        effect_parents.setdefault(effect_index, []).append({
            "parent_kind": "ammo_subview_field",
            "parent_subview_index": subview_index,
            "field": "effect_index",
            "field_offset": 0x08,
            "identity_domain": "CMBS ammo_effect_view_index",
        })
        subview_records.append(record)

    effect_records: List[Dict[str, Any]] = []
    for effect_index in sorted(effect_parents):
        ev_va, ev_file_offset, ev_raw = _read_source_row(
            pe, AMMO_EFFECT_BASE_VA, AMMO_EFFECT_STRIDE, effect_index)
        if not ev_raw:
            for parent in effect_parents[effect_index]:
                parent["resolution"] = "unresolved_not_file_backed"
                parent["unresolved_reason"] = (
                    f"effect view {effect_index} at 0x{ev_va:08X} is outside the "
                    "file-backed image extent")
            continue
        decoded, notes = _ammo_effect_row_fields(ev_raw)
        accounting = _build_field_accounting(ev_raw, decoded, notes)
        record = _source_field_record(
            AMMO_EFFECT_ENTITY_TYPE, effect_index, ev_va, ev_file_offset,
            ev_raw, accounting,
            f"Ammo descriptor effect view {effect_index} referenced by subview "
            f"field +0x08; emitted as a 0x20-byte consumer window at "
            f"0x00B5FD6C + index*0x20 for referenced indices only, and only the "
            f"offsets FUN_00671920 reads are decoded")
        record["source_references"] = {
            "referenced_by": effect_parents[effect_index],
            "identity_domain": "CMBS ammo_effect_view_index",
            "target_rows": [],
            "consumed_offsets": [f"+0x{offset:02X}"
                                 for offset in AMMO_EFFECT_CONSUMED_OFFSETS],
            "consumer_note": AMMO_EFFECT_CONSUMER_NOTE,
        }
        effect_records.append(record)


    class38_records: List[Dict[str, Any]] = []
    class38_record_by_index: Dict[int, Dict[str, Any]] = {}
    secondary_indices = set()
    secondary_parents: Dict[int, List[Dict[str, Any]]] = {}
    for class38_index in sorted(class38_indices):
        c_va, c_file_offset, c_raw = _read_source_row(
            pe, AMMO_CLASS38_BASE_VA, AMMO_CLASS38_STRIDE, class38_index)
        decoded, notes = _ammo_class38_row_fields(c_raw)
        accounting = _build_field_accounting(c_raw, decoded, notes)
        secondary_index = struct.unpack_from("<I", c_raw, 0x04)[0]
        record = _source_field_record(
            AMMO_CLASS38_ENTITY_TYPE, class38_index, c_va, c_file_offset,
            c_raw, accounting,
            f"Ammo class38 row {class38_index} referenced by Ammo field +0x38; "
            f"only referenced class38 indices are captured and the class table "
            f"capacity is UNKNOWN")
        record["source_references"] = {
            "referenced_by": class38_parents.get(class38_index, []),
            "identity_domain": "CMBS ammo_class38_index",
            "target_rows": [{
                "field": "secondary_index",
                "field_offset": 0x04,
                "target_id": secondary_index,
                "identity_domain": "CMBS ammo_class38_secondary_index",
                "target_base_va": f"0x{AMMO_SECONDARY_BASE_VA:08X}",
                "target_stride_bytes": AMMO_SECONDARY_STRIDE,
                "consumer": {
                    "function": "captured class38 secondary consumers",
                    "expression": (
                        "the class38 row's +0x04 word selects the 0x20-byte "
                        "secondary row the captured class consumers read"),
                    "evidence": AMMO_SECONDARY_CONSUMER_NOTE,
                },
            }],
        }
        class38_records.append(record)
        class38_record_by_index[class38_index] = record
        secondary_indices.add(secondary_index)
        secondary_parents.setdefault(secondary_index, []).append({
            "parent_kind": "ammo_class38_field",
            "parent_class38_index": class38_index,
            "field": "secondary_index",
            "field_offset": 0x04,
            "identity_domain": "CMBS ammo_class38_secondary_index",
        })

    secondary_records: List[Dict[str, Any]] = []
    for secondary_index in sorted(secondary_indices):
        s_va, s_file_offset, s_raw = _read_source_row(
            pe, AMMO_SECONDARY_BASE_VA, AMMO_SECONDARY_STRIDE,
            secondary_index)
        decoded, notes = _ammo_secondary_row_fields(s_raw)
        accounting = _build_field_accounting(s_raw, decoded, notes)
        note = (f"class38 secondary row {secondary_index} referenced by class38 "
                f"field +0x04; only referenced secondary indices are captured "
                f"and the secondary table capacity is UNKNOWN")
        if secondary_index == AMMO_SECONDARY_SHARED_INDEX:
            note += (
                " -- this row's +0x00..+0x03 are the same source bytes as "
                "descriptor 39 +0x48..+0x4B, so the two records share that "
                "range")
        record = _source_field_record(
            AMMO_SECONDARY_ENTITY_TYPE, secondary_index, s_va, s_file_offset,
            s_raw, accounting, note)
        record["source_references"] = {
            "referenced_by": secondary_parents.get(secondary_index, []),
            "identity_domain": "CMBS ammo_class38_secondary_index",
            "target_rows": [],
        }
        secondary_records.append(record)

    model_records: List[Dict[str, Any]] = []
    for model_selector in sorted(set(model_parents) | {AMMO_MODEL_VIEW_NULL_INDEX}):
        m_va, m_file_offset, m_raw = _read_source_row(
            pe, AMMO_MODEL_VIEW_BASE_VA, AMMO_MODEL_VIEW_STRIDE, model_selector)
        if not m_raw:
            for parent in model_parents.get(model_selector, []):
                parent["resolution"] = "unresolved_not_file_backed"
                parent["unresolved_reason"] = (
                    f"model view {model_selector} at 0x{m_va:08X} is outside the "
                    "file-backed image extent")
            continue
        decoded, notes = _ammo_model_view_row_fields(m_raw)
        accounting = _build_field_accounting(m_raw, decoded, notes)
        model_note = (
            f"Ammo model view {model_selector} reached from Ammo field +0x54; "
            f"emitted as one 0x28-stride window at 0x00AF052C + index*0x28 for "
            f"referenced selectors only, so unreferenced views and the table "
            f"capacity stay UNKNOWN")
        if model_selector == AMMO_MODEL_VIEW_NULL_INDEX:
            model_note = (
                "Ammo model view 0 is the catalog null row: Ammo field +0x54 == 0 "
                "is the no-model sentinel and the native consumer indexes this "
                "table only after the selector is non-zero, so no Ammo row "
                "accesses this view. Its raw 0x28 bytes are kept so the catalog "
                "has no hole; the record is not claimed as referenced")
        record = _source_field_record(
            AMMO_MODEL_VIEW_ENTITY_TYPE, model_selector, m_va, m_file_offset,
            m_raw, accounting, model_note)
        record["source_references"] = {
            "referenced_by": model_parents.get(model_selector, []),
            "identity_domain": "CMBS ammo_model_view_index",
            "target_rows": [],
            "consumer_note": AMMO_MODEL_VIEW_CONSUMER_NOTE,
        }
        if model_selector == AMMO_MODEL_VIEW_NULL_INDEX:
            record["catalog_role"] = "null_no_model_row"
            record["catalog_role_note"] = (
                "kept for byte completeness only: a zero selector is the "
                "no-model sentinel, so this row carries no referencing Ammo field "
                "and no emitted edge points at it")
        model_records.append(record)

    counter_records: List[Dict[str, Any]] = []
    for counter_category in sorted(counter_parents):
        cv_va, cv_file_offset, cv_raw = _read_source_row(
            pe, AMMO_COUNTER_VIEW_BASE_VA, AMMO_COUNTER_VIEW_STRIDE,
            counter_category)
        if not cv_raw:
            for parent in counter_parents[counter_category]:
                parent["resolution"] = "unresolved_not_file_backed"
                parent["unresolved_reason"] = (
                    f"counter view {counter_category} at 0x{cv_va:08X} is outside "
                    "the file-backed image extent")
            continue
        decoded, notes = _ammo_counter_view_row_fields(cv_raw, names)
        accounting = _build_field_accounting(cv_raw, decoded, notes)
        record = _source_field_record(
            AMMO_COUNTER_VIEW_ENTITY_TYPE, counter_category, cv_va,
            cv_file_offset, cv_raw, accounting,
            f"Ammo counter category {counter_category} referenced by Ammo field "
            f"+0x58; emitted as one 0x24-stride window at 0x00AF1444 + "
            f"index*0x24 for referenced categories only. The native 20-iteration "
            f"walk ends at 0x00AF173D, so the consumer's own iteration domain "
            f"covers categories 0..20; that is an observed index domain and not "
            f"a table capacity")
        record["source_references"] = {
            "referenced_by": counter_parents[counter_category],
            "identity_domain": "CMBS ammo_counter_category_index",
            "target_rows": [],
            "consumer_note": AMMO_COUNTER_VIEW_CONSUMER_NOTE,
        }
        counter_records.append(record)

    emitted = (ammo_records + descriptor_records + subview_records
               + effect_records + class38_records + secondary_records
               + model_records + counter_records)
    if field_records is not None:
        field_records.extend(emitted)
    return {
        AMMO_ENTITY_TYPE: len(ammo_records),
        AMMO_DESCRIPTOR_ENTITY_TYPE: len(descriptor_records),
        AMMO_SUBVIEW_ENTITY_TYPE: len(subview_records),
        AMMO_EFFECT_ENTITY_TYPE: len(effect_records),
        AMMO_CLASS38_ENTITY_TYPE: len(class38_records),
        AMMO_SECONDARY_ENTITY_TYPE: len(secondary_records),
        AMMO_MODEL_VIEW_ENTITY_TYPE: len(model_records),
        AMMO_COUNTER_VIEW_ENTITY_TYPE: len(counter_records),
    }


# ==============================================================================
# 7. G06 personnel chain: PE reads (no memory snapshot)
# ==============================================================================

# Every coordinate below is a source-table address proven by the analyzed CMBS
# consumers. Counts emitted for these domains are reachable-index envelopes
# (or the observed reader window), never native capacities. Source identity
# domains are title-local and never cross-title host identities.
PERSONNEL_SQUAD_ENTITY_TYPE = "personnel_squad"
PERSONNEL_TEAM_ENTITY_TYPE = "personnel_team"
PERSONNEL_TEMPLATE_ENTITY_TYPE = "personnel_soldier_template"
PERSONNEL_PROFILE_ENTITY_TYPE = "personnel_profile_definition"
PERSONNEL_DEF38_ENTITY_TYPE = "personnel_weapon_definition_38"
PERSONNEL_DEF40_ENTITY_TYPE = "personnel_weapon_definition_40"
PERSONNEL_SMALLARM_ENTITY_TYPE = "personnel_smallarm"

PERSONNEL_SQUAD_BASE_VA = 0x00B7D840
PERSONNEL_SQUAD_STRIDE = 0x28
PERSONNEL_SQUAD_KEY_OFFSET = 0x04
PERSONNEL_SQUAD_CHILD_OFFSET = 0x1C
PERSONNEL_SQUAD_CHILD_COUNT = 3

PERSONNEL_TEAM_BASE_VA = 0x00B88890
PERSONNEL_TEAM_STRIDE = 0x54
PERSONNEL_TEAM_KEY_OFFSET = 0x04
PERSONNEL_TEAM_TEMPLATE_OFFSET = 0x1C
PERSONNEL_TEAM_TEMPLATE_COUNT = 7
PERSONNEL_TEAM_TEMPLATE_ROW_BYTES = 0x08

PERSONNEL_TEMPLATE_READER_BASE_VA = 0x00C41D14
PERSONNEL_TEMPLATE_READER_STRIDE = 0x18
PERSONNEL_TEMPLATE_READER_PAYLOAD_BYTES = 0x14
PERSONNEL_TEMPLATE_READER_VIEW_OFFSET = 0x04
PERSONNEL_TEMPLATE_READER_SCAN_ENTRIES = 433

PERSONNEL_PROFILE_BASE_VA = 0x00B62870
PERSONNEL_PROFILE_STRIDE = 0x3C4
PERSONNEL_PROFILE_FALLBACK_INDICES = (0, 1, 2, 3, 4)
PERSONNEL_PROFILE_FALLBACK_END_VA = 0x00B63B44
PERSONNEL_PROFILE_FALLBACK_RESOLVER = "FUN_006A5460 @ 0x006A554C"

PERSONNEL_DEF38_BASE_VA = 0x00B66CB4
PERSONNEL_DEF38_STRIDE = 0x38
PERSONNEL_DEF38_SELECTOR_OFFSET = 0x00
PERSONNEL_DEF38_GATE_WORD_OFFSET = 0x04
PERSONNEL_DEF40_BASE_VA = 0x00B63B54
PERSONNEL_DEF40_STRIDE = 0x40
PERSONNEL_DEF40_SELECTOR_OFFSET = 0x34
PERSONNEL_DEF40_CLASS_OFFSET = 0x18

PERSONNEL_SMALLARM_BASE_VA = 0x00BF6160
PERSONNEL_SMALLARM_STRIDE = 0x2A4
# The legacy 0x00BF6180 consumer view is indexed record +0x20; the PE path reads
# the full indexed record and keeps the shared builder's view offsets rebased.
PERSONNEL_SMALLARM_VIEW_OFFSET = 0x20
PERSONNEL_SMALLARM_QUANTITY_BOUND_OFFSET = 0x1C
PERSONNEL_SMALLARM_LIST_OFFSET = 0x54
# The smallarm indexed record's +0x174 DWORD is the ammo counter-category key
# (source FUN_005C204C reads [base + id*0x2A4 + 0x174] = [EAX+0xbf62d4]; wave31
# porting_wave31_ammo_unowned_listing.json). The shared infantry builder decodes
# the same field at its view-relative +0x154 (SMALLARM_COUNTER_KEY_OFFSET);
# this parser reads whole indexed records, so the indexed offset is declared
# once here and checked against the shared builder below.
PERSONNEL_SMALLARM_COUNTER_KEY_OFFSET = 0x174
PERSONNEL_SMALLARM_LIST_SLOT_BYTES = 0x0C
PERSONNEL_SMALLARM_LIST_SLOT_COUNT = 24


def _personnel_read_row(pe: MiniPE, base_va: int, stride: int, index: int,
                        domain: str) -> Dict[str, Any]:
    """Reads one indexed personnel row, preserving a read failure as unresolved.

    The read goes through MiniPE's strict section-backed range check, so a row
    is only used when every byte is file data of the source PE. A range that is
    not file-backed is reported with its exact address and reason instead of
    being read from zero-fill or from a neighbouring section.
    """
    va = base_va + index * stride
    try:
        file_offset = pe.va_to_file_offset(va)
        raw_bytes = pe.read_bytes_at_va(va, stride)
    except ValueError as exc:
        return {
            "va": va,
            "file_offset": None,
            "raw_bytes": None,
            "unresolved_reason": (
                f"{domain} row {index} at 0x{va:08X} is not a file-backed PE range: {exc}"),
        }
    return {"va": va, "file_offset": file_offset, "raw_bytes": raw_bytes,
            "unresolved_reason": None}


def _personnel_builder_accounting(builder_record: Dict[str, Any]) -> Dict[str, Any]:
    """Takes only the canonical accounting produced by a shared field builder."""
    return {key: builder_record[key] for key in
            ("decoded_fields", "unknown_spans", "overlap_spans", "byte_accounting")}


def _personnel_ammo_request_references(
        record: Dict[str, Any],
        consumers: Tuple[str, ...]) -> Dict[str, Any]:
    """Collects one definition record's ammo-request pairs per native consumer.

    The pairs are read back from the canonical decoded_fields produced by the
    shared field builder instead of being decoded a second time, so these views
    can never disagree with the byte accounting. Two native consumers read the
    same three (packet id, count) pairs and each treats a different DWORD as its
    guard word:

    * ``count_lt_1`` — FUN_006AA820 (source ammo loader): reads the signed count
      at +0x04, stops when it is below 1, and reads the packet id at +0x00 only
      for an admitted request; walks +0x00/+0x04, +0x08/+0x0C, +0x10/+0x14;
    * ``packet_id_zero`` — FUN_006BD420 (inventory consumer): reads the packet id
      at +0x00 first, stops when it is zero, and reads the paired count at +0x04
      only for a nonzero id.

    The builder decodes the union of both read sets, so every slot either rule
    enters carries the words that rule reads. A missing canonical field is an
    implementation invariant failure and raises here instead of fabricating a
    terminator or an active request. A guard read (a zero packet id or a count
    below 1) is decoded because a consumer read it, but it is never reported as
    an active request.
    """
    supported = ("count_lt_1", "packet_id_zero")
    unknown = [name for name in consumers if name not in supported]
    if unknown:
        raise ValueError(f"unknown ammo-request consumer rules: {unknown}")

    slots: Dict[int, Dict[str, Any]] = {}
    for field in record.get("decoded_fields", []):
        name = field["name"]
        if not name.startswith("ammo_request["):
            continue
        index_text, _, part = name[len("ammo_request["):].partition("].")
        if not index_text.isdigit() or part not in ("packet_id", "count"):
            continue
        slot = slots.setdefault(int(index_text), {"slot_index": int(index_text)})
        slot[part] = field["value"]
        slot[f"{part}_offset"] = field["offset"]
        slot[f"{part}_evidence"] = field["evidence"]

    def _require(slot_index: int, part: str, rule: str) -> Any:
        """Returns one canonical pair word or fails the union invariant."""
        value = slots[slot_index].get(part)
        if value is None:
            raise ValueError(
                f"{rule} cannot evaluate ammo_request[{slot_index}].{part}: this definition "
                f"record's canonical decoded_fields carry no such field, so the shared field "
                f"builder did not decode the union of the native consumers' reads")
        return value

    views: Dict[str, Any] = {}
    for rule in consumers:
        entries: List[Dict[str, Any]] = []
        termination: Optional[Dict[str, Any]] = None
        for slot_index in sorted(slots):
            slot = slots[slot_index]
            packet_id = slot.get("packet_id")
            count = slot.get("count")
            if rule == "count_lt_1":
                # Guard word first: the count-first loader stops on the count
                # before it reads this slot's packet id.
                guard_count = _require(slot_index, "count", rule)
                if int(guard_count) < 1:
                    termination = {
                        "slot_index": slot_index,
                        "rule": "count_lt_1",
                        "kind": "signed_count_below_1",
                        "count": guard_count,
                        "count_offset": slot["count_offset"],
                        "packet_id_decoded_by_other_consumer": packet_id is not None,
                        "note": (
                            "signed count below 1 terminates FUN_006AA820's request loop; the "
                            "count is that consumer's guard read and this slot is not an active "
                            "request. The packet id at this slot is outside the count-first read "
                            "set and is decoded only when the id-first inventory enters the "
                            "same slot"),
                    }
                    break
                packet_id = _require(slot_index, "packet_id", rule)
            else:  # packet_id_zero
                # Guard word first: the id-first inventory stops on the packet
                # id before it reads this slot's count.
                guard_packet_id = _require(slot_index, "packet_id", rule)
                if int(guard_packet_id) == 0:
                    termination = {
                        "slot_index": slot_index,
                        "rule": "packet_id_zero",
                        "kind": "packet_id_zero",
                        "packet_id_offset": slot["packet_id_offset"],
                        "count_decoded_by_other_consumer": count is not None,
                        "note": (
                            "zero packet id terminates FUN_006BD420's pair loop; the id is that "
                            "consumer's guard read and it does not read the paired count. This "
                            "termination is inactive for the inventory only: a count decoded at "
                            "this slot comes from the count-first loader FUN_006AA820, which "
                            "remains active here under its own rule whenever that count is 1 or "
                            "more, so the loader's own view lists the slot as a request"),
                    }
                    if count is not None:
                        termination["count"] = count
                        termination["count_offset"] = slot["count_offset"]
                    break
                packet_id = guard_packet_id
                count = _require(slot_index, "count", rule)
            # Only the owner coordinates and the two words the consumer read are
            # published here. Source identity and final selection are attached by
            # the personnel-dependency pass once the Ammo rows are available, so
            # this entry never carries a placeholder domain claim.
            entries.append({
                "slot_index": slot_index,
                "packet_id": packet_id,
                "count": count,
                "packet_id_offset": slot.get("packet_id_offset"),
                "count_offset": slot.get("count_offset"),
            })
        views[rule] = {
            "entries": entries,
            "active_request_count": len(entries),
            "termination": termination,
        }
    return {
        "consumers": views,
        "consumer_evidence": {
            "count_lt_1": (
                "FUN_006AA820 source ammo loader: pairs at +0x00/+0x04, +0x08/+0x0C, "
                "+0x10/+0x14; stops when the signed count is below 1"),
            "packet_id_zero": (
                "FUN_006BD420 source inventory consumer: the same pairs stop when the packet "
                "id is zero (convert_cmbs_infantry_equipment._inventory_ammo_pairs)"),
        },
    }


def _personnel_dependency_packet_requests(
        records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Collects one (owner, consumer rule, slot) request per emitted active pair.

    The words and record-relative offsets are read back from the canonical
    decoded fields already published on the D38/D40 records, and the owner
    coordinates are those records' own raw window; nothing is decoded or read
    again from the PE. A guard slot never appears because
    ``_personnel_ammo_request_references`` does not enter it.
    """
    requests: List[Dict[str, Any]] = []
    for record in records:
        entity_type = record.get("entity_type")
        if entity_type not in (PERSONNEL_DEF38_ENTITY_TYPE,
                               PERSONNEL_DEF40_ENTITY_TYPE):
            continue
        consumers = (((record.get("source_references") or {})
                      .get("ammo_packet_requests") or {})
                     .get("consumers") or {})
        for rule, view in consumers.items():
            for entry in view.get("entries") or []:
                requests.append({
                    "owner_entity_type": entity_type,
                    "source_index": record["source_index"],
                    "consumer_rule": rule,
                    "slot_index": entry["slot_index"],
                    "packet_id": entry["packet_id"],
                    "count": entry["count"],
                    "packet_id_offset": entry["packet_id_offset"],
                    "count_offset": entry["count_offset"],
                    "owner_raw_va": record["raw_va"],
                    "owner_raw_offset": record["raw_offset"],
                    "owner_raw_size": record["raw_size"],
                })
    return requests


def _personnel_ammo_reference_resolution(
        reference: Dict[str, Any],
        ammo_records_by_id: Dict[int, Dict[str, Any]]) -> Dict[str, Any]:
    """Cross-checks a published Ammo index edge against the emitted source row.

    The support module publishes ``target_index``, ``target_record`` and
    ``target_va``. This check requires all three to agree with a row the parser
    actually emitted: the reference id must equal ``target_index``, that Ammo
    row must exist, and the published target VA must equal the row's own
    ``raw_va``. No byte is read again and no field is re-decoded, so the
    existing source-field accounting stays authoritative. A disagreement is not
    closed and is reported with its exact mismatch.
    """
    target_index = reference.get("target_index")
    target_record = reference.get("target_record")
    target_va = reference.get("target_va")
    is_index = type(target_index) is int
    expected_record_ref = (f"{AMMO_ENTITY_TYPE}[{target_index}]"
                           if is_index else None)
    record = ammo_records_by_id.get(target_index) if is_index else None
    record_va = record.get("raw_va") if record is not None else None
    record_ref_matches = (
        isinstance(target_record, str)
        and expected_record_ref is not None
        and target_record == expected_record_ref)
    va_matches = (
        isinstance(target_va, str) and isinstance(record_va, str)
        and target_va.upper() == record_va.upper())
    return {
        "closed": record is not None and record_ref_matches and va_matches,
        "target_index": target_index,
        "target_record": target_record,
        "published_target_va": target_va,
        "source_record_available": record is not None,
        "source_record_raw_va": record_va,
        "record_ref_matches_target_index": record_ref_matches,
        "target_va_matches_source_record_raw_va": va_matches,
    }


def _apply_personnel_dependency_packet_resolution(
        records: List[Dict[str, Any]],
        metadata: Dict[str, Any]) -> Dict[str, int]:
    """Attaches the module's source identity and final selection to every entry.

    The module reports exactly one edge per active request; this function
    requires the published entries and that edge set to be the same set, so a
    consumer slot can never silently keep an unresolved or invented state.
    """
    packet = metadata["packet_resolution"]
    resolved = {
        (edge["owner_entity_type"], edge["owner_source_index"],
         edge["consumer_rule"], edge["slot_index"]): edge
        for edge in packet["resolved_edges"]}
    unresolved = {
        (edge["owner_entity_type"], edge["owner_source_index"],
         edge["consumer_rule"], edge["slot_index"]): edge
        for edge in packet["unresolved_edges"]}
    total = packet["total_request_references"]
    if len(resolved) + len(unresolved) != total:
        raise ValueError(
            "personnel dependency edges do not cover the reported request "
            f"total: {len(resolved)}+{len(unresolved)} != {total}")
    ammo_identity = (metadata["identity_domains"][AMMO_ENTITY_TYPE]
                     ["identity_domain"])
    applied = 0
    for record in records:
        entity_type = record.get("entity_type")
        if entity_type not in (PERSONNEL_DEF38_ENTITY_TYPE,
                               PERSONNEL_DEF40_ENTITY_TYPE):
            continue
        consumers = (((record.get("source_references") or {})
                      .get("ammo_packet_requests") or {})
                     .get("consumers") or {})
        for rule, view in consumers.items():
            for entry in view.get("entries") or []:
                key = (entity_type, record["source_index"], rule,
                       entry["slot_index"])
                edge = resolved.get(key)
                condition = unresolved.get(key)
                if edge is None and condition is None:
                    raise ValueError(
                        "personnel dependency module reported no edge for "
                        f"{key}")
                applied += 1
                entry["source_identity"] = {
                    "identity_domain": ammo_identity,
                    "identity_status": (edge or condition)["identity_status"],
                    "basis": (
                        "the pair id is passed by pointer to FUN_005C50F0, "
                        "which indexes 0x00C047F0 + id*0x6C; no distinct "
                        "Packet_SoldierAmmo source table is used"),
                }
                entry["dependency_edge_index"] = (edge or condition)[
                    "edge_index"]
                if edge is not None:
                    entry["resolution"] = (
                        "resolved_to_emitted_source_ammo_record")
                    entry["final_source_ammo_id"] = edge[
                        "final_source_ammo_id"]
                    entry["target_record"] = edge["target_record"]
                    entry["target_raw_va"] = edge["target_raw_va"]
                    continue
                state = condition.get("state")
                entry["state"] = state
                entry["unresolved_reason"] = condition.get(
                    "unresolved_reason")
                if state == "SOURCE_FINAL_CONDITIONAL_CONTEXT_UNKNOWN":
                    entry["resolution"] = (
                        "conditional_source_final_selection_pending_native_"
                        "context")
                    entry["required_context_values"] = condition.get(
                        "required_context_values") or []
                elif entry["source_identity"]["identity_status"] != (
                        "RESOLVED_AMMO_ROW_INDEX"):
                    entry["resolution"] = "unresolved_source_ammo_identity"
                else:
                    entry["resolution"] = "unresolved_source_final_selection"
    if applied != total:
        raise ValueError(
            "personnel dependency requests published on records do not match "
            f"the module total: {applied} != {total}")
    return {"applied": applied, "total": total}


def _apply_personnel_dependency_support_references(
        records: List[Dict[str, Any]],
        metadata: Dict[str, Any]) -> Dict[str, int]:
    """Resolves each D38 +0x30 owner edge to an emitted Support source row.

    An edge resolves only for an id the module actually read and emitted; a
    non-file-backed row keeps the owner coordinates and an explicit reason.
    """
    resolution = metadata["support_reference_resolution"]
    targets = {target["source_index"]: target
               for target in resolution["referenced_ids"]}
    support_domain = metadata["identity_domains"][
        "personnel_support_table_row"]
    applied = 0
    resolved = 0
    unresolved = 0
    for record in records:
        if record.get("entity_type") != PERSONNEL_DEF38_ENTITY_TYPE:
            continue
        reference = (record.get("source_references") or {}).get(
            "support_reference")
        if not reference:
            continue
        target = targets.get(reference["record_id"])
        if target is None:
            raise ValueError(
                "the personnel dependency module did not report the D38 "
                f"support target {reference['record_id']}")
        reference.pop("note", None)
        reference["source_identity_domain"] = support_domain[
            "identity_domain"]
        reference["target_row_va_expression"] = support_domain.get(
            "row_va_expression")
        reference["field_va"] = (
            f"0x{int(record['raw_va'], 16) + reference['field_offset']:08X}")
        reference["field_width"] = 4
        applied += 1
        if target["status"] == "emitted_source_record":
            resolved += 1
            reference["resolution"] = "support_row_emitted_in_source_fields"
            reference["target_record"] = target["record_ref"]
            reference["target_raw_va"] = target["row_va"]
            reference.pop("unresolved_reason", None)
        else:
            unresolved += 1
            reference["resolution"] = "unresolved"
            reference["unresolved_reason"] = target["read_failure"]
    return {"applied": applied, "resolved": resolved,
            "unresolved": unresolved}


def _personnel_consumer_evidence(builder_record: Dict[str, Any]) -> Dict[str, Any]:
    """Keeps the builder's native-consumer notes, never its capture provenance."""
    provenance = builder_record.get("provenance") or {}
    return {
        "native_consumers": dict(provenance.get("native_consumer_evidence") or {}),
        "additional_notes": list(provenance.get("additional_consumer_evidence") or []),
        "source": (
            "consumer evidence recorded by export_infantry_reachable's shared field builders; "
            "only the consumer notes are reused, not the Ghidra capture provenance"),
    }


def _profile_selector_seed_fields(
        record: Dict[str, Any]
        ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Optional[int]]:
    """Splits one profile row's decoded selector results into returned vs guard.

    Single production rule shared by the owner map, the appearance seed set and
    the profile reference output:

    * returned (seed) entries = entry 0, which is the native no-match result and
      may legitimately be 0, plus every entry whose index is below
      ``first_zero_result_index``;
    * when the row has no zero-result terminator, every decoded result entry is
      returned;
    * the zero-result entry at an index above 0 is the selector loop guard: its
      read remains VERIFIED, but it is not a possible return value and therefore
      never becomes a return edge.

    Returns (returned_fields, guard_fields, terminator_index).
    """
    termination = record.get("selector_termination") or {}
    terminator_index = termination.get("first_zero_result_index")
    returned: List[Dict[str, Any]] = []
    guards: List[Dict[str, Any]] = []
    for field in record.get("decoded_fields", []):
        if not field["name"].endswith("].result") or field["evidence"] != "VERIFIED":
            continue
        selector_index = int(field["name"][len("selector["):].split("]")[0])
        is_returned = (
            selector_index == 0
            or not isinstance(terminator_index, int)
            or selector_index < terminator_index)
        if not is_returned and selector_index == terminator_index:
            guards.append(field)
            continue
        if is_returned:
            returned.append(field)
    return returned, guards, terminator_index if isinstance(terminator_index, int) else None


def _personnel_unresolved_stage_counts(
        metadata: Optional[Dict[str, Any]]) -> Tuple[int, int, Dict[str, int]]:
    """Splits a source module's unresolved list into read failures vs metadata.

    The module stages are row-read stages (``appearance_row_read``,
    ``appearance_index_hop_read``, ``body_name_row_read``,
    ``type_tag_9_payload_read``, ``referenced_ids_not_emitted``), so the stage
    name does not carry the failure class. The entry's ``reason`` does: a real
    read failure is a per-row reason containing ``not_file_backed``
    (``row_not_file_backed``, ``hop_row_not_file_backed``,
    ``body_name_window_not_file_backed``, ``payload_row_not_file_backed``).

    ``all_referenced_rows_unreadable`` is the module's aggregate of those same
    per-row failures for one type tag, so counting it again would double-count
    the failure class; it stays in the stage/unread-metadata summary only. Any
    other reason (a selector clamp, a domain the module never reads, bytes outside
    a canonical consumer window) describes something that was never a read, so it
    is metadata, not an error. The returned counts are
    (read_failures, unread_metadata, by_stage) and the stage keeps its own
    grouping for callers that report per-stage detail.
    """
    by_stage: Dict[str, int] = {}
    read_failures = 0
    for entry in (metadata or {}).get("unresolved") or []:
        stage = str(entry.get("stage"))
        by_stage[stage] = by_stage.get(stage, 0) + 1
        if "not_file_backed" in str(entry.get("reason") or ""):
            read_failures += 1
    unread_metadata = sum(by_stage.values()) - read_failures
    return read_failures, unread_metadata, by_stage


def _extract_personnel_source_records(
        pe: MiniPE,
        norm_formations: List[Dict[str, Any]],
        field_records: Optional[List[Dict[str, Any]]] = None,
        crew_team_parents: Optional[Dict[int, List[Dict[str, Any]]]] = None,
        names: Optional[List[Dict[str, Any]]] = None,
        station_parameter_demand: Optional[Dict[str, List[int]]] = None,
        ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Reads the G06 personnel chain from the source PE and accounts for it.

    ``crew_team_parents`` is the crew-view reachability extension (owner:
    ``source_crew_records.py``): formation tag-4 leaves whose crew index is a
    team-row index. Each entry is merged into the team parent map so the same
    physical team row (and through its own template scan, the same
    soldier-template rows) is emitted once.

    The walk reuses ``export_infantry_reachable``'s strict slot closure, the
    type_tag_3 candidate walker and the per-domain field builders through local
    imports (so this module keeps its existing import graph). Only the canonical
    decoded fields, UNKNOWN/overlap spans, byte accounting and geometry are
    reused: the row origin here is the PE VA plus its file offset, never a live
    memory slice and never a Ghidra capture provenance.

    Every emitted row is a referenced row of its domain; each record carries its
    exact parent references and every edge that cannot be closed keeps an
    explicit unresolved reason.
    """
    from export_infantry_reachable import (
        SMALLARM_COUNTER_KEY_OFFSET,
        SMALLARM_VIEW_OFFSET_FROM_INDEXED_RECORD,
        TEMPLATE_VIEW_OFFSET_FROM_READER_ROW,
        _active_pool_candidates,
        _definition_38_source_fields,
        _definition_40_source_fields,
        _directed_cycle_witnesses,
        _profile_definition_source_fields,
        _smallarm_source_fields,
        _soldier_template_source_fields,
        _source_reference_closure,
        _squad_source_fields,
        _team_source_fields,
        native_layout,
    )

    if PERSONNEL_TEMPLATE_READER_VIEW_OFFSET != TEMPLATE_VIEW_OFFSET_FROM_READER_ROW:
        raise ValueError(
            "template reader view offset disagrees with the shared builder: "
            f"{PERSONNEL_TEMPLATE_READER_VIEW_OFFSET:#x} != "
            f"{TEMPLATE_VIEW_OFFSET_FROM_READER_ROW:#x}")
    if PERSONNEL_SMALLARM_VIEW_OFFSET != SMALLARM_VIEW_OFFSET_FROM_INDEXED_RECORD:
        raise ValueError(
            "smallarm view offset disagrees with the shared builder: "
            f"{PERSONNEL_SMALLARM_VIEW_OFFSET:#x} != "
            f"{SMALLARM_VIEW_OFFSET_FROM_INDEXED_RECORD:#x}")
    if (PERSONNEL_SMALLARM_COUNTER_KEY_OFFSET
            != SMALLARM_VIEW_OFFSET_FROM_INDEXED_RECORD + SMALLARM_COUNTER_KEY_OFFSET):
        raise ValueError(
            "smallarm counter-key offset disagrees with the shared builder: "
            f"{PERSONNEL_SMALLARM_COUNTER_KEY_OFFSET:#x} != "
            f"{SMALLARM_VIEW_OFFSET_FROM_INDEXED_RECORD + SMALLARM_COUNTER_KEY_OFFSET:#x}")

    title = SOURCE_TITLE
    layout = native_layout(title)
    records: List[Dict[str, Any]] = []
    unresolved_references: List[Dict[str, Any]] = []

    closure = _source_reference_closure(norm_formations, title)
    if closure["dangling_formation_references"]:
        details = [{"formation": edge["owner_formation_id"],
                    "slot": edge["slot_index"],
                    "target": edge["target_id"]}
                   for edge in closure["dangling_formation_references"][:16]]
        raise ValueError(
            "normalized formations are not closed over type_tag 2 source references: "
            f"{details}")
    formation_id_set = {int(formation_id) for formation_id in closure["formation_ids"]}

    squad_parents: Dict[int, List[Dict[str, Any]]] = {}
    team_parents: Dict[int, List[Dict[str, Any]]] = {}
    pool_parents: Dict[int, List[Dict[str, Any]]] = {}
    for edge in closure["edges"]:
        if edge["type_tag"] == 5:
            squad_parents.setdefault(edge["target_id"], []).append({
                "parent_kind": "formation_slot",
                "parent_formation_id": edge["owner_formation_id"],
                "slot_index": edge["slot_index"],
                "count": edge["count"],
                "identity_domain": "CMBS type_tag_5 squad table index",
            })
        elif edge["type_tag"] == 6:
            team_parents.setdefault(edge["target_id"], []).append({
                "parent_kind": "formation_slot",
                "parent_formation_id": edge["owner_formation_id"],
                "slot_index": edge["slot_index"],
                "count": edge["count"],
                "identity_domain": "CMBS type_tag_6 team table index",
            })
        elif edge["type_tag"] == 3:
            pool_parents.setdefault(edge["target_id"], []).append({
                "parent_kind": "formation_slot",
                "parent_formation_id": edge["owner_formation_id"],
                "slot_index": edge["slot_index"],
                "count": edge["count"],
                "identity_domain": "CMBS type_tag_3_pool_index",
            })
    # Crew views are the +0x04 consumer window of these same team rows, so the
    # crew reachability extension is a team-parent extension, not a separate
    # family. The parent kind keeps the crew reference visible.
    for crew_team_id, parents in (crew_team_parents or {}).items():
        team_parents.setdefault(crew_team_id, []).extend(
            dict(parent) for parent in parents)

    # ------------------------------------------------------------------
    # type_tag_3 pool candidates (the pool rows themselves are already
    # emitted by _extract_type_tag_3_variant_pools; only the walk and its
    # candidate references are produced here).
    # ------------------------------------------------------------------
    pool_candidate_edges: List[Dict[str, Any]] = []
    pool_edges: List[Dict[str, int]] = []
    reachable_pool_ids: List[int] = []
    pool_support_refs: Dict[int, set] = {}
    pool_queue = sorted(pool_parents)
    pool_seen = set()
    while pool_queue:
        pool_id = pool_queue.pop(0)
        if pool_id in pool_seen:
            continue
        pool_seen.add(pool_id)
        if pool_id < 0 or pool_id >= TEMPLATE_COUNT:
            unresolved_references.append({
                "reference_kind": "type_tag_3_pool",
                "target_id": pool_id,
                "target_identity_domain": "CMBS type_tag_3_pool_index",
                "unresolved_reason": (
                    f"pool index {pool_id} is outside the observed pool capture window "
                    f"0..{TEMPLATE_COUNT - 1}; the pool's native capacity is UNKNOWN, so no "
                    "row is read or synthesized"),
            })
            continue
        read = _personnel_read_row(pe, TEMPLATE_BASE_VA, TEMPLATE_STRIDE, pool_id,
                                   "type_tag_3 pool")
        if read["raw_bytes"] is None:
            unresolved_references.append({
                "reference_kind": "type_tag_3_pool",
                "target_id": pool_id,
                "target_identity_domain": "CMBS type_tag_3_pool_index",
                "unresolved_reason": read["unresolved_reason"],
            })
            continue
        reachable_pool_ids.append(pool_id)
        for candidate in _active_pool_candidates(list(read["raw_bytes"]), layout):
            child_type = candidate["child_type_tag"]
            child_id = candidate["child_target_id"]
            offset = (layout["pool_candidate_offset"]
                      + candidate["candidate_index"] * layout["pool_candidate_stride"])
            candidate_edge: Dict[str, Any] = {
                "parent_pool_id": pool_id,
                "candidate_index": candidate["candidate_index"],
                "candidate_offset_bytes": offset,
                "candidate_raw_bytes": list(read["raw_bytes"][offset:
                                                               offset + layout["pool_candidate_stride"]]),
                "child_type_tag": child_type,
                "child_target_id": child_id,
                "target_identity_domain": None,
                "resolution": None,
                "unresolved_reason": None,
            }
            if child_type == 2:
                candidate_edge["target_identity_domain"] = (
                    "CMBS normalized formation id (pool child_type 2 token compared against "
                    "the normalized formation row ids)")
                if child_id in formation_id_set:
                    candidate_edge["resolution"] = "formation_row_present_in_pe_parse"
                else:
                    candidate_edge["resolution"] = "unresolved"
                    candidate_edge["unresolved_reason"] = (
                        f"child_type 2 target {child_id} is absent from the normalized "
                        "formation rows parsed from this PE; the referenced sub-formation and "
                        "its own references cannot be enumerated")
            elif child_type == 3 and child_id > 0:
                candidate_edge["target_identity_domain"] = "CMBS type_tag_3_pool_index"
                candidate_edge["resolution"] = "pool_row_reachable"
                pool_edges.append({"parent_pool_id": pool_id,
                                   "candidate_index": candidate["candidate_index"],
                                   "target_pool_id": child_id})
                pool_queue.append(child_id)
            elif child_type == 4 and child_id > 0:
                candidate_edge["target_identity_domain"] = "CMBS vehicle table index"
                if 0 <= child_id < VEHICLE_COUNT:
                    candidate_edge["resolution"] = "vehicle_row_emitted_in_source_fields"
                    candidate_edge["note"] = (
                        "the vehicle source rows 0..88 are already emitted by extract_vehicles; "
                        "this candidate resolves to that source row only, and no host vehicle "
                        "mapping is claimed")
                else:
                    candidate_edge["resolution"] = "unresolved"
                    candidate_edge["unresolved_reason"] = (
                        f"child_type 4 target {child_id} is outside the emitted vehicle source "
                        f"domain 0..{VEHICLE_COUNT - 1}; the vehicle table capacity is UNKNOWN")
            elif child_type == 5 and child_id > 0:
                candidate_edge["target_identity_domain"] = "CMBS type_tag_5 squad table index"
                candidate_edge["resolution"] = "squad_row_reachable"
                squad_parents.setdefault(child_id, []).append({
                    "parent_kind": "pool_candidate",
                    "parent_pool_id": pool_id,
                    "candidate_index": candidate["candidate_index"],
                    "identity_domain": "CMBS type_tag_5 squad table index",
                })
            elif child_type == 6 and child_id > 0:
                candidate_edge["target_identity_domain"] = "CMBS type_tag_6 team table index"
                candidate_edge["resolution"] = "team_row_reachable"
                team_parents.setdefault(child_id, []).append({
                    "parent_kind": "pool_candidate",
                    "parent_pool_id": pool_id,
                    "candidate_index": candidate["candidate_index"],
                    "identity_domain": "CMBS type_tag_6 team table index",
                })
            elif child_type in (7, 8, 9, 10, 11) and child_id > 0:
                candidate_edge["target_identity_domain"] = (
                    f"CMBS type_tag_{child_type} support source id")
                candidate_edge["resolution"] = "support_row_requested"
                pool_support_refs.setdefault(child_type, set()).add(child_id)
            else:
                candidate_edge["target_identity_domain"] = (
                    f"UNKNOWN (CMBS pool child_type {child_type} consumer path is not "
                    "established)")
                candidate_edge["resolution"] = "unresolved"
                candidate_edge["unresolved_reason"] = (
                    f"no verified consumer path in this tool for pool child_type {child_type}; "
                    "the candidate token is preserved raw and no target row is read or inferred")
            if candidate_edge["resolution"] == "unresolved":
                unresolved_references.append({
                    "reference_kind": "type_tag_3_pool_candidate",
                    "parent_pool_id": pool_id,
                    "candidate_index": candidate["candidate_index"],
                    "target_id": child_id,
                    "target_identity_domain": candidate_edge["target_identity_domain"],
                    "unresolved_reason": candidate_edge["unresolved_reason"],
                })
            pool_candidate_edges.append(candidate_edge)

    pool_graph = {pool_id: [] for pool_id in reachable_pool_ids}
    for edge in pool_edges:
        pool_graph.setdefault(edge["parent_pool_id"], []).append(edge["target_pool_id"])
    pool_cycle_witnesses = _directed_cycle_witnesses(pool_graph)

    squad_read_failures = set()
    team_read_failures = set()
    template_read_failures = set()

    # ------------------------------------------------------------------
    # squads -> teams
    # ------------------------------------------------------------------
    for squad_id in sorted(squad_parents):
        read = _personnel_read_row(pe, PERSONNEL_SQUAD_BASE_VA, PERSONNEL_SQUAD_STRIDE,
                                   squad_id, "squad")
        if read["raw_bytes"] is None:
            squad_read_failures.add(squad_id)
            unresolved_references.append({
                "reference_kind": "type_tag_5_squad",
                "target_id": squad_id,
                "target_identity_domain": "CMBS type_tag_5 squad table index",
                "unresolved_reason": read["unresolved_reason"],
            })
            continue
        raw = read["raw_bytes"]
        builder = _squad_source_fields(list(raw), title, layout)
        record = _source_field_record(
            PERSONNEL_SQUAD_ENTITY_TYPE, squad_id, read["va"], read["file_offset"], raw,
            _personnel_builder_accounting(builder),
            f"CMBS type_tag_5 squad row {squad_id} read from the source PE at "
            f"0x{PERSONNEL_SQUAD_BASE_VA:08X} + {squad_id}*0x{PERSONNEL_SQUAD_STRIDE:X}; only "
            f"the child team DWORDs at +0x{PERSONNEL_SQUAD_CHILD_OFFSET:02X} "
            f"(up to {PERSONNEL_SQUAD_CHILD_COUNT}) are consumed and a zero team id stops the "
            f"scan; the +0x{PERSONNEL_SQUAD_KEY_OFFSET:02X} lookup key is decoded separately "
            f"from the child index domain")
        record["consumer_evidence"] = _personnel_consumer_evidence(builder)
        record["source_references"] = {
            "referenced_by": squad_parents[squad_id],
            "identity_domain": "CMBS type_tag_5 squad table index",
            "target_rows": [],
        }
        records.append(record)
        squad_targets: List[Dict[str, Any]] = []
        for index in range(PERSONNEL_SQUAD_CHILD_COUNT):
            team_id = struct.unpack_from(
                "<I", raw, PERSONNEL_SQUAD_CHILD_OFFSET + index * 4)[0]
            if team_id == 0:
                break
            team_parents.setdefault(team_id, []).append({
                "parent_kind": "squad_slot",
                "parent_squad_id": squad_id,
                "slot_index": index,
                "identity_domain": "CMBS type_tag_6 team table index",
            })
            squad_targets.append({
                "slot_index": index,
                "target_id": team_id,
                "identity_domain": "CMBS type_tag_6 team table index",
            })
        record["source_references"]["target_rows"] = squad_targets

    # ------------------------------------------------------------------
    # teams -> soldier templates
    # ------------------------------------------------------------------
    # The team rows carry their own 8-byte template scan from +0x1C; those are
    # the same bytes as the crew view's slots, so crew reachability only has to
    # add the team ids above (done in `team_parents`) and the template rows are
    # discovered by this pass's existing scan with the team parent provenance.
    template_parents: Dict[int, List[Dict[str, Any]]] = {}
    for team_id in sorted(team_parents):
        read = _personnel_read_row(pe, PERSONNEL_TEAM_BASE_VA, PERSONNEL_TEAM_STRIDE,
                                   team_id, "team")
        if read["raw_bytes"] is None:
            team_read_failures.add(team_id)
            unresolved_references.append({
                "reference_kind": "type_tag_6_team",
                "target_id": team_id,
                "target_identity_domain": "CMBS type_tag_6 team table index",
                "unresolved_reason": read["unresolved_reason"],
            })
            continue
        raw = read["raw_bytes"]
        builder = _team_source_fields(list(raw), title, layout)
        record = _source_field_record(
            PERSONNEL_TEAM_ENTITY_TYPE, team_id, read["va"], read["file_offset"], raw,
            _personnel_builder_accounting(builder),
            f"CMBS type_tag_6 team row {team_id} read from the source PE at "
            f"0x{PERSONNEL_TEAM_BASE_VA:08X} + {team_id}*0x{PERSONNEL_TEAM_STRIDE:X}; up to "
            f"{PERSONNEL_TEAM_TEMPLATE_COUNT} eight-byte template rows start at "
            f"+0x{PERSONNEL_TEAM_TEMPLATE_OFFSET:02X} and a zero template id stops the scan; the "
            f"second DWORD of each row stays UNKNOWN and the +0x{PERSONNEL_TEAM_KEY_OFFSET:02X} "
            f"lookup key is a separate row-local key")
        record["consumer_evidence"] = _personnel_consumer_evidence(builder)
        record["source_references"] = {
            "referenced_by": team_parents[team_id],
            "identity_domain": "CMBS type_tag_6 team table index",
            "target_rows": [],
        }
        records.append(record)
        team_targets: List[Dict[str, Any]] = []
        for index in range(PERSONNEL_TEAM_TEMPLATE_COUNT):
            offset = PERSONNEL_TEAM_TEMPLATE_OFFSET + index * PERSONNEL_TEAM_TEMPLATE_ROW_BYTES
            template_id = struct.unpack_from("<I", raw, offset)[0]
            if template_id == 0:
                break
            template_parents.setdefault(template_id, []).append({
                "parent_kind": "team_template_row",
                "parent_team_id": team_id,
                "slot_index": index,
                "row_offset": offset,
                "identity_domain": "CMBS soldier-template reader-row index",
            })
            team_targets.append({
                "slot_index": index,
                "row_offset": offset,
                "target_id": template_id,
                "identity_domain": "CMBS soldier-template reader-row index",
            })
        record["source_references"]["target_rows"] = team_targets

    # ------------------------------------------------------------------
    # soldier templates -> profile / D38 / D40
    # ------------------------------------------------------------------
    profile_parents: Dict[int, List[Dict[str, Any]]] = {}
    def38_parents: Dict[int, List[Dict[str, Any]]] = {}
    def40_parents: Dict[int, List[Dict[str, Any]]] = {}
    for template_id in sorted(template_parents):
        if template_id < 0 or template_id >= PERSONNEL_TEMPLATE_READER_SCAN_ENTRIES:
            template_read_failures.add(template_id)
            unresolved_references.append({
                "reference_kind": "soldier_template",
                "target_id": template_id,
                "target_identity_domain": "CMBS soldier-template reader-row index",
                "unresolved_reason": (
                    f"template index {template_id} is outside the analyzed reader scan interval "
                    f"[0x{PERSONNEL_TEMPLATE_READER_BASE_VA:08X}, "
                    f"0x{PERSONNEL_TEMPLATE_READER_BASE_VA + PERSONNEL_TEMPLATE_READER_SCAN_ENTRIES * PERSONNEL_TEMPLATE_READER_STRIDE:08X}) "
                    f"of {PERSONNEL_TEMPLATE_READER_SCAN_ENTRIES} entries; the reader bound is "
                    "not a native capacity, so no row beyond it is read"),
            })
            continue
        read = _personnel_read_row(pe, PERSONNEL_TEMPLATE_READER_BASE_VA,
                                   PERSONNEL_TEMPLATE_READER_STRIDE, template_id,
                                   "soldier template")
        if read["raw_bytes"] is None:
            template_read_failures.add(template_id)
            unresolved_references.append({
                "reference_kind": "soldier_template",
                "target_id": template_id,
                "target_identity_domain": "CMBS soldier-template reader-row index",
                "unresolved_reason": read["unresolved_reason"],
            })
            continue
        raw = read["raw_bytes"]
        view_bytes = raw[PERSONNEL_TEMPLATE_READER_VIEW_OFFSET:]
        builder = _soldier_template_source_fields(list(view_bytes), title, layout)
        decoded: List[Dict[str, Any]] = []
        for field in builder["decoded_fields"]:
            shifted = dict(field)
            shifted["offset"] = field["offset"] + PERSONNEL_TEMPLATE_READER_VIEW_OFFSET
            decoded.append(shifted)
        decoded.insert(0, _field_entry(
            raw, 0x00, 4, "u32", "wire_key_dword",
            struct.unpack_from("<I", raw, 0)[0], "UNKNOWN",
            "leading DWORD of the 0x18-byte reader row; the reader zero-extends a saved WORD "
            "key and compares it with this DWORD, so only its low 16 bits serve as key material "
            "while the high half and any further meaning stay UNKNOWN; the consumer fields "
            "begin at +0x04"))
        decoded.append(_field_entry(
            raw, PERSONNEL_TEMPLATE_READER_PAYLOAD_BYTES, 4, "u32",
            "next_record_self_index_dword",
            struct.unpack_from("<I", raw, PERSONNEL_TEMPLATE_READER_PAYLOAD_BYTES)[0],
            "UNKNOWN",
            "final DWORD of the 0x18-byte reader row, outside the 0x14-byte consumer payload; "
            "the source reader records it as the next indexed record's self index, and no "
            "data-read consumer is established for it here"))
        accounting = _build_field_accounting(raw, decoded)
        record = _source_field_record(
            PERSONNEL_TEMPLATE_ENTITY_TYPE, template_id, read["va"], read["file_offset"], raw,
            accounting,
            f"CMBS soldier-template reader row {template_id} read from the source PE at "
            f"0x{PERSONNEL_TEMPLATE_READER_BASE_VA:08X} + {template_id}*"
            f"0x{PERSONNEL_TEMPLATE_READER_STRIDE:X}; the 0x14-byte payload holds the wire key "
            f"at +0x00, the role/class DWORD at +0x04, the profile index at +0x08 and the two "
            f"weapon-definition indices at +0x0C/+0x10; the trailing +0x14 DWORD lies outside "
            f"that payload (next record's self index) and the row's 0x18-byte extent is "
            f"file-backed")
        record["consumer_evidence"] = _personnel_consumer_evidence(builder)
        record["source_geometry"] = {
            "reader_window_base_va": f"0x{PERSONNEL_TEMPLATE_READER_BASE_VA:08X}",
            "reader_window_stride_bytes": PERSONNEL_TEMPLATE_READER_STRIDE,
            "reader_payload_bytes": PERSONNEL_TEMPLATE_READER_PAYLOAD_BYTES,
            "consumer_view_offset_from_row": PERSONNEL_TEMPLATE_READER_VIEW_OFFSET,
            "decoded_field_offsets": "reader-row-relative (the shared builder's consumer-view "
                                     "offsets are rebased by +0x04)",
            "reader_scan_bound": {
                "start_va": f"0x{PERSONNEL_TEMPLATE_READER_BASE_VA:08X}",
                "end_exclusive_va": f"0x{PERSONNEL_TEMPLATE_READER_BASE_VA + PERSONNEL_TEMPLATE_READER_SCAN_ENTRIES * PERSONNEL_TEMPLATE_READER_STRIDE:08X}",
                "entry_count": PERSONNEL_TEMPLATE_READER_SCAN_ENTRIES,
                "scope": "observed reader scan bound, not a native table capacity",
            },
            "physical_allocation_origin": (
                "the table base is a static image address; the runtime allocator origin and the "
                "native capacity stay UNKNOWN"),
        }
        record["source_references"] = {
            "referenced_by": template_parents[template_id],
            "identity_domain": "CMBS soldier-template reader-row index",
            "target_rows": [],
        }
        records.append(record)
        profile_id = struct.unpack_from("<I", raw, 0x08)[0]
        def38_id = struct.unpack_from("<I", raw, 0x0C)[0]
        def40_id = struct.unpack_from("<I", raw, 0x10)[0]
        profile_parents.setdefault(profile_id, []).append({
            "parent_kind": "soldier_template_field",
            "parent_template_id": template_id,
            "field": "profile_definition_index",
            "field_offset": 0x08,
            "identity_domain": "CMBS profile_definition_index",
        })
        def38_parents.setdefault(def38_id, []).append({
            "parent_kind": "soldier_template_field",
            "parent_template_id": template_id,
            "field": "weapon_definition_38_id",
            "field_offset": 0x0C,
            "identity_domain": "CMBS weapon_definition_38_id",
        })
        def40_parents.setdefault(def40_id, []).append({
            "parent_kind": "soldier_template_field",
            "parent_template_id": template_id,
            "field": "weapon_definition_40_id",
            "field_offset": 0x10,
            "identity_domain": "CMBS weapon_definition_40_id",
        })
        record["source_references"]["target_rows"] = [
            {"field": "profile_definition_index", "field_offset": 0x08,
             "target_id": profile_id, "identity_domain": "CMBS profile_definition_index"},
            {"field": "weapon_definition_38_id", "field_offset": 0x0C,
             "target_id": def38_id, "identity_domain": "CMBS weapon_definition_38_id"},
            {"field": "weapon_definition_40_id", "field_offset": 0x10,
             "target_id": def40_id, "identity_domain": "CMBS weapon_definition_40_id"},
        ]

    # ------------------------------------------------------------------
    # profiles (direct template references plus the native fallback domain)
    # ------------------------------------------------------------------
    profile_fallback_records: List[Dict[str, Any]] = []
    profile_ids = set(profile_parents) | set(PERSONNEL_PROFILE_FALLBACK_INDICES)
    for profile_id in sorted(profile_ids):
        if (profile_id < 0 or profile_id >= 5
                or profile_id * PERSONNEL_PROFILE_STRIDE >= (
                    PERSONNEL_PROFILE_FALLBACK_END_VA - PERSONNEL_PROFILE_BASE_VA)):
            unresolved_references.append({
                "reference_kind": "profile_definition",
                "target_id": profile_id,
                "target_identity_domain": "CMBS profile_definition_index",
                "unresolved_reason": (
                    f"profile index {profile_id} is outside the analyzed five-row domain "
                    f"0..4 (0x{PERSONNEL_PROFILE_BASE_VA:08X}..0x{PERSONNEL_PROFILE_FALLBACK_END_VA:08X}); "
                    "the next analyzed table (the 0x40 consumer window base "
                    "0x00B63B54) begins 0x10 bytes later, so a row at or beyond index 5 would "
                    "read across that boundary and is left unresolved"),
            })
            continue
        read = _personnel_read_row(pe, PERSONNEL_PROFILE_BASE_VA, PERSONNEL_PROFILE_STRIDE,
                                   profile_id, "profile")
        if read["raw_bytes"] is None:
            unresolved_references.append({
                "reference_kind": "profile_definition",
                "target_id": profile_id,
                "target_identity_domain": "CMBS profile_definition_index",
                "unresolved_reason": read["unresolved_reason"],
            })
            continue
        raw = read["raw_bytes"]
        builder = _profile_definition_source_fields(list(raw), title, layout)
        record = _source_field_record(
            PERSONNEL_PROFILE_ENTITY_TYPE, profile_id, read["va"], read["file_offset"], raw,
            _personnel_builder_accounting(builder),
            f"CMBS profile row {profile_id} read from the source PE at "
            f"0x{PERSONNEL_PROFILE_BASE_VA:08X} + {profile_id}*0x{PERSONNEL_PROFILE_STRIDE:X}; "
            f"the 4-byte prefix plus 48 selector entries of 0x14 bytes tiles the row exactly, "
            f"and the selector loop stops at the first zero result DWORD")
        record["consumer_evidence"] = _personnel_consumer_evidence(builder)
        record["selector_termination"] = builder.get("selector_termination")
        references = list(profile_parents.get(profile_id, []))
        if profile_id in PERSONNEL_PROFILE_FALLBACK_INDICES:
            references.append({
                "parent_kind": "native_selector_fallback_domain",
                "consumer": PERSONNEL_PROFILE_FALLBACK_RESOLVER,
                "identity_domain": "CMBS profile_definition_index",
                "execution": "conditional",
                "evidence": "INFERRED",
                "note": (
                    "FUN_006A5460 recursively falls back across profile rows 0..4 ending before "
                    f"0x{PERSONNEL_PROFILE_FALLBACK_END_VA:08X}; the fallback is used only when "
                    "the direct selector path does not settle the result, so it is a reachable "
                    "source domain and not a per-call execution claim"),
            })
            profile_fallback_records.append({
                "profile_definition_index": profile_id,
                "row_va": f"0x{read['va']:08X}",
                "directly_referenced_by_templates": len(profile_parents.get(profile_id, [])),
                "reachable_via": "native selector fallback domain (conditional)",
            })
        record["source_references"] = {
            "referenced_by": references,
            "identity_domain": "CMBS profile_definition_index",
            "target_rows": [],
        }
        records.append(record)

    # ------------------------------------------------------------------
    # weapon definition 38 / 40 consumer windows
    # ------------------------------------------------------------------
    def40_raw_by_id: Dict[int, bytes] = {}
    def40_record_by_id: Dict[int, Dict[str, Any]] = {}
    for def38_id in sorted(def38_parents):
        read = _personnel_read_row(pe, PERSONNEL_DEF38_BASE_VA, PERSONNEL_DEF38_STRIDE,
                                   def38_id, "weapon definition 38")
        if read["raw_bytes"] is None:
            unresolved_references.append({
                "reference_kind": "weapon_definition_38",
                "target_id": def38_id,
                "target_identity_domain": "CMBS weapon_definition_38_id",
                "unresolved_reason": read["unresolved_reason"],
            })
            continue
        raw = read["raw_bytes"]
        builder = _definition_38_source_fields(list(raw), title, layout)
        record = _source_field_record(
            PERSONNEL_DEF38_ENTITY_TYPE, def38_id, read["va"], read["file_offset"], raw,
            _personnel_builder_accounting(builder),
            f"CMBS weapon-definition-38 consumer window {def38_id} read from the source PE at "
            f"0x{PERSONNEL_DEF38_BASE_VA:08X} + {def38_id}*0x{PERSONNEL_DEF38_STRIDE:X}; the "
            f"0x38-byte window is the consumer-address slice, so the domain's real row origin, "
            f"capacity and any bytes outside the consumer-observed offsets stay UNKNOWN")
        record["consumer_evidence"] = _personnel_consumer_evidence(builder)
        record["source_geometry"] = {
            "consumer_window_base_va": f"0x{PERSONNEL_DEF38_BASE_VA:08X}",
            "consumer_window_stride_bytes": PERSONNEL_DEF38_STRIDE,
            "decoded_field_offsets": "consumer-window-relative",
            "physical_row_origin": "UNKNOWN (consumer-address window only)",
            "native_capacity_status": "UNKNOWN",
        }
        record["source_references"] = {
            "referenced_by": def38_parents[def38_id],
            "identity_domain": "CMBS weapon_definition_38_id",
            "target_rows": [],
            "ammo_packet_requests": _personnel_ammo_request_references(
                record, consumers=("packet_id_zero",)),
        }
        # The +0x00 selector is resolved by FUN_005BCB40 and consumed as a
        # primary row ordinal by FUN_006BD100 / FUN_006BD420; the +0x04 word
        # gates only the inventory consumer, so both consumers are published.
        def38_selector_resolution = _resolve_heavy_weapon_selector(
            pe,
            struct.unpack_from("<I", raw, PERSONNEL_DEF38_SELECTOR_OFFSET)[0],
            PERSONNEL_DEF38_SELECTOR_OFFSET,
            consumers=[
                {
                    "function": "FUN_006BD100",
                    "call_site": "0x006BD198",
                    "selector_expression": (
                        "`MOV ECX,[ECX+0xb66cb4]` with ECX = def38_id*0x38 (slice +0x00)"),
                    "gates": ["0 < resolved", "byte[row+0x180] != 0"],
                },
                {
                    "function": "FUN_006BD420",
                    "call_site": "0x006BD4EB",
                    "selector_expression": (
                        "`MOV EAX,[EDX+0xb66cb4]` with EDX = def38_id*0x38 (slice +0x00)"),
                    "gates": [
                        "selector != 0 (0x006BD4DD)",
                        "signed16 slice+0x04 > 0 (0x006BD4B3/JLE)",
                    ],
                    "row_fields": "row +0x1C (0x006BD5F9) and +0x24 (0x006BD5FF)",
                    "primary_gate_byte": "not read by this consumer",
                },
            ],
            def38_gate_word=struct.unpack_from("<h", raw, PERSONNEL_DEF38_GATE_WORD_OFFSET)[0])
        record["source_references"]["heavy_weapon_primary"] = def38_selector_resolution
        record["source_references"]["target_rows"] = list(
            def38_selector_resolution["edges"])
        support_field = next((field for field in record["decoded_fields"]
                              if field["name"] == "support_record_id"), None)
        if support_field is not None and support_field["value"]:
            # The owner edge keeps its exact field coordinates. Its target is
            # the title-local Support table row at 0x00A9D494 + id*0x228, which
            # source_personnel_dependency_records reads; the resolution is
            # attached by the dependency pass, never assumed here.
            record["source_references"]["support_reference"] = {
                "record_id": support_field["value"],
                "field_offset": support_field["offset"],
                "field_width": support_field["width"],
                "target_identity_domain": "CMBS_support_table_index",
            }
        records.append(record)

    for def40_id in sorted(def40_parents):
        read = _personnel_read_row(pe, PERSONNEL_DEF40_BASE_VA, PERSONNEL_DEF40_STRIDE,
                                   def40_id, "weapon definition 40")
        if read["raw_bytes"] is None:
            unresolved_references.append({
                "reference_kind": "weapon_definition_40",
                "target_id": def40_id,
                "target_identity_domain": "CMBS weapon_definition_40_id",
                "unresolved_reason": read["unresolved_reason"],
            })
            continue
        raw = read["raw_bytes"]
        def40_raw_by_id[def40_id] = raw
        builder = _definition_40_source_fields(list(raw), title, layout)
        record = _source_field_record(
            PERSONNEL_DEF40_ENTITY_TYPE, def40_id, read["va"], read["file_offset"], raw,
            _personnel_builder_accounting(builder),
            f"CMBS weapon-definition-40 consumer window {def40_id} read from the source PE at "
            f"0x{PERSONNEL_DEF40_BASE_VA:08X} + {def40_id}*0x{PERSONNEL_DEF40_STRIDE:X}; the "
            f"0x40-byte window is the consumer-address slice, so the domain's real row origin, "
            f"capacity and the +0x3C DWORD stay UNKNOWN")
        record["consumer_evidence"] = _personnel_consumer_evidence(builder)
        consumer_subviews = builder.get("consumer_subviews")
        if consumer_subviews:
            record["consumer_subviews"] = consumer_subviews
        ammo_pair_consumer_views = builder.get("ammo_pair_consumer_views")
        if ammo_pair_consumer_views:
            # Read-set evidence recorded by the shared builder while it decoded
            # the canonical union; reused as-is so no slot is decoded or
            # accounted a second time here.
            record["ammo_pair_consumer_views"] = ammo_pair_consumer_views
        record["source_geometry"] = {
            "consumer_window_base_va": f"0x{PERSONNEL_DEF40_BASE_VA:08X}",
            "consumer_window_stride_bytes": PERSONNEL_DEF40_STRIDE,
            "decoded_field_offsets": "consumer-window-relative",
            "physical_row_origin": "UNKNOWN (consumer-address window only)",
            "native_capacity_status": "UNKNOWN",
            "excluded_tail": (
                "the +0x3C DWORD is outside every field established by the reviewed consumers "
                "and is intentionally left in unknown_spans"),
        }
        record["source_references"] = {
            "referenced_by": def40_parents[def40_id],
            "identity_domain": "CMBS weapon_definition_40_id",
            "target_rows": [],
            "ammo_packet_requests": _personnel_ammo_request_references(
                record, consumers=("count_lt_1", "packet_id_zero")),
        }
        # The +0x34 selector goes through the same FUN_005BCB40 resolution; the
        # inventory consumer also resolves it (0x006BD552 reads ESI+0xb63b88
        # with ESI = def40_id*0x40) and keeps the remap row's second DWORD, so
        # both consumers are published and neither value is merged.
        def40_selector_resolution = _resolve_heavy_weapon_selector(
            pe,
            struct.unpack_from("<I", raw, PERSONNEL_DEF40_SELECTOR_OFFSET)[0],
            PERSONNEL_DEF40_SELECTOR_OFFSET,
            consumers=[
                {
                    "function": "FUN_006BD100",
                    "call_site": "0x006BD1C5",
                    "selector_expression": (
                        "`MOV ECX,[ECX+0xb63b88]` with ECX = def40_id*0x40 (slice +0x34)"),
                    "gates": ["0 < resolved", "byte[row+0x180] != 0"],
                },
                {
                    "function": "FUN_006BD420",
                    "call_site": "0x006BD56E",
                    "selector_expression": (
                        "`MOV EAX,[ESI+0xb63b88]` with ESI = def40_id*0x40 (slice +0x34)"),
                    "gates": [
                        "selector != 0 (0x006BD558)",
                        "no def38 +0x04 word gate on this consumer",
                    ],
                    "keeps_remap_second_dword": True,
                    "primary_gate_byte": "not read by this consumer",
                },
            ])
        record["source_references"]["heavy_weapon_primary"] = def40_selector_resolution
        record["source_references"]["target_rows"] = list(
            def40_selector_resolution["edges"])

        def40_record_by_id[def40_id] = record
        records.append(record)

    # ------------------------------------------------------------------
    # smallarm rows reached through the D40 class DWORD
    # ------------------------------------------------------------------
    smallarm_parents: Dict[int, List[Dict[str, Any]]] = {}
    smallarm_counter_parents: Dict[int, List[Dict[str, Any]]] = {}
    smallarm_class_resolutions: List[Dict[str, Any]] = []
    # Station class-2 payloads the descriptor export proved read a smallarm row
    # (source_station_records.parameter_demand). Each becomes one station-side
    # parent of the same canonical row the D40 class DWORD path emits; the
    # (entity_type, source_index) identity is shared, never a second record.
    # Every edge carries the concrete descriptor owner (source_index, raw_va,
    # raw_offset) and the payload field's exact in-row coordinates.
    for station_smallarm_id, descriptor_edges in (
            ((station_parameter_demand or {}).get("personnel_smallarm")
             or {}).items()):
        for descriptor_edge in descriptor_edges:
            smallarm_parents.setdefault(station_smallarm_id, []).append({
                "parent_kind": "vehicle_station_descriptor_class2_payload",
                "parent_source_index": descriptor_edge[
                    "descriptor_source_index"],
                "parent_raw_va": descriptor_edge["descriptor_raw_va"],
                "parent_raw_offset": descriptor_edge["descriptor_raw_offset"],
                "parent_raw_size": descriptor_edge["descriptor_raw_size"],
                "field": "category_local_payload_index",
                "field_offset": descriptor_edge["field_offset"],
                "field_width": descriptor_edge["field_width"],
                "payload_u32": descriptor_edge["payload_u32"],
                "identity_domain": "CMBS smallarm table index",
                "resolution": "source_constructor_payload_read",
                "evidence": "VERIFIED",
                "station_consumer": (
                    "descriptor case-4 construction chain FUN_005C4D40 -> "
                    "FUN_005C0F70 stores the payload at object+0x64; the smallarm "
                    "name getter 0x005C14C0 reads 0x00BF6160 + id*0x2A4 through "
                    "that id"),
            })
    for def40_id in sorted(def40_raw_by_id):
        raw = def40_raw_by_id[def40_id]
        class_id = struct.unpack_from("<I", raw, PERSONNEL_DEF40_CLASS_OFFSET)[0]
        if 1 <= class_id <= 26:
            smallarm_parents.setdefault(class_id, []).append({
                "parent_kind": "weapon_definition_40_class",
                "parent_weapon_definition_40_id": def40_id,
                "field": "smallarm_class_index",
                "field_offset": PERSONNEL_DEF40_CLASS_OFFSET,
                "identity_domain": "CMBS smallarm table index",
                "resolution": "consumer_gate_1_26_consumed",
                "evidence": "VERIFIED",
            })
            smallarm_class_resolutions.append({
                "weapon_definition_40_id": def40_id,
                "class_index": class_id,
                "resolution": "consumer_gate_1_26_consumed",
                "smallarm_index": class_id,
            })
        elif class_id == 0x1C:
            # FUN_006BD420 has a weather-dependent 0x1C -> 0x0F path. The alias is
            # conditional: no immediate evidence binds it as always-0x0F here.
            smallarm_parents.setdefault(0x0F, []).append({
                "parent_kind": "weapon_definition_40_class",
                "parent_weapon_definition_40_id": def40_id,
                "field": "smallarm_class_index",
                "field_offset": PERSONNEL_DEF40_CLASS_OFFSET,
                "identity_domain": "CMBS smallarm table index",
                "resolution": "weather_conditional_alias_0x1C_to_0x0F",
                "evidence": "INFERRED",
                "condition": (
                    "FUN_006BD420 resolves class 0x1C through runtime weather state to 0x0F; the "
                    "row is emitted as a conditional candidate and is never treated as an "
                    "unconditional class-15 reference"),
            })
            smallarm_class_resolutions.append({
                "weapon_definition_40_id": def40_id,
                "class_index": class_id,
                "resolution": "weather_conditional_alias",
                "conditional_smallarm_index": 0x0F,
                "evidence": "INFERRED",
                "unresolved_part": (
                    "no immediate evidence at this site binds the 0x1C -> 0x0F redirection "
                    "unconditionally; the runtime weather selector is not resolved offline"),
            })
        elif class_id == 0:
            smallarm_class_resolutions.append({
                "weapon_definition_40_id": def40_id,
                "class_index": class_id,
                "resolution": "consumer_gate_excludes_class_0",
                "smallarm_index": None,
                "note": (
                    "the 1..26 consumer guard admits no row for class 0; this is a consumer-gate "
                    "outcome, not a missing source row"),
            })
        else:
            smallarm_class_resolutions.append({
                "weapon_definition_40_id": def40_id,
                "class_index": class_id,
                "resolution": "unresolved",
                "smallarm_index": None,
                "unresolved_reason": (
                    f"class DWORD {class_id} is outside the verified 1..26 consumer gate and is "
                    "not the 0x1C weather alias, so no smallarm row or consumer branch is "
                    "established"),
            })
            unresolved_references.append({
                "reference_kind": "smallarm_class",
                "parent_weapon_definition_40_id": def40_id,
                "class_index": class_id,
                "target_identity_domain": "CMBS smallarm table index",
                "unresolved_reason": (
                    f"class DWORD {class_id} is outside the verified 1..26 consumer gate and is "
                    "not the 0x1C weather alias"),
            })

    for resolution in smallarm_class_resolutions:
        parent_record = def40_record_by_id.get(resolution["weapon_definition_40_id"])
        if parent_record is None:
            continue
        parent_record["source_references"]["target_rows"].append({
            "field": "smallarm_class_index",
            "field_offset": PERSONNEL_DEF40_CLASS_OFFSET,
            "class_index": resolution["class_index"],
            "resolution": resolution["resolution"],
            "smallarm_index": resolution.get(
                "smallarm_index", resolution.get("conditional_smallarm_index")),
            "identity_domain": "CMBS smallarm table index",
        })

    for smallarm_id in sorted(smallarm_parents):
        read = _personnel_read_row(pe, PERSONNEL_SMALLARM_BASE_VA, PERSONNEL_SMALLARM_STRIDE,
                                   smallarm_id, "smallarm")
        if read["raw_bytes"] is None:
            unresolved_references.append({
                "reference_kind": "smallarm",
                "target_id": smallarm_id,
                "target_identity_domain": "CMBS smallarm table index",
                "unresolved_reason": read["unresolved_reason"],
            })
            continue
        raw = read["raw_bytes"]
        view_bytes = raw[PERSONNEL_SMALLARM_VIEW_OFFSET:]
        builder = _smallarm_source_fields(list(view_bytes), title, layout)
        decoded: List[Dict[str, Any]] = []
        for field in builder["decoded_fields"]:
            shifted = dict(field)
            shifted["offset"] = field["offset"] + PERSONNEL_SMALLARM_VIEW_OFFSET
            if shifted["name"] == "kind1_emission_gate":
                # Same byte, second family-proven consumer: the launcher
                # constructor FUN_005C4D40 compares this byte at 0x00BF62DC
                # (row +0x17C) on the class-2 descriptor construction chain
                # (source_station_records.LAUNCHER_PARAMETER_TABLE). One field,
                # both consumers, no duplicate entry.
                shifted["semantics"] = (
                    "kind=1 equipment pair is emitted only when this byte is nonzero; "
                    "the launcher constructor FUN_005C4D40 also compares it at "
                    "0x00BF62DC (row +0x17C, construction guard byte, "
                    "0x005C4DB7) after the IMUL id*0x2A4 -- one byte, two "
                    "proven consumers, no second field")
                shifted["semantics_consumers"] = [
                    "kind=1 aggregate consumer (gate)",
                    "FUN_005C4D40 construction guard 0x005C4DB7",
                ]
            decoded.append(shifted)
        # Family-proven construction fields (source_station_records
        # LAUNCHER_PARAMETER_TABLE getter evidence): the model-name tag the
        # getter 0x005C14C0 multiplies by 0x30 into 0x00AEC644, and the
        # construction guard dword FUN_005C4D40 compares at row +0x24.
        model_name_tag = struct.unpack_from("<I", raw, 0x178)[0]
        decoded.append(_field_entry(
            raw, 0x178, 4, "u32", "model_name_tag", model_name_tag, "VERIFIED",
            "tag the family name getter 0x005C14C0 (smallarm vtable "
            "0x00B9C484 +0x18) multiplies by 0x30 into the 0x00AEC644 model/"
            "Name consumer table for this row's modelName; proven on the same "
            "family as source_station_records.LAUNCHER_PARAMETER_TABLE, not a "
            "host crosswalk"))
        decoded.append(_field_entry(
            raw, 0x24, 4, "u32", "construction_guard_dword",
            struct.unpack_from("<I", raw, 0x24)[0], "VERIFIED",
            "dword the launcher constructor FUN_005C4D40 compares at "
            "0x00BF6184 (row +0x24) after the IMUL id*0x2A4 (0x005C4DCA/"
            "0x005C4DE5); the branch semantics are in the descriptor's "
            "construction_dependencies.pool_guards, the dword's wider meaning "
            "is UNKNOWN"))
        decoded.append(_field_entry(
            raw, PERSONNEL_SMALLARM_QUANTITY_BOUND_OFFSET, 4, "f32",
            "entry_quantity_upper_bound",
            _f32_field_value(raw, PERSONNEL_SMALLARM_QUANTITY_BOUND_OFFSET), "VERIFIED",
            "f32 upper bound read by the paired smallarm factory (source FUN_005C0DD0, host "
            "FUN_005BAB00) from the indexed record +0x1C; when a list entry's third DWORD is "
            "positive it is MINSS'd with this bound before being passed on"))
        ammo_list_items: List[Dict[str, Any]] = []
        list_stop_index: Optional[int] = None
        for index in range(PERSONNEL_SMALLARM_LIST_SLOT_COUNT):
            offset = (PERSONNEL_SMALLARM_LIST_OFFSET
                      + index * PERSONNEL_SMALLARM_LIST_SLOT_BYTES)
            ammo_id = struct.unpack_from("<I", raw, offset)[0]
            if ammo_id == 0:
                decoded.append(_field_entry(
                    raw, offset, 4, "u32", f"ammo_slot[{index}].ammo_id", 0, "VERIFIED",
                    "zero leading DWORD terminates the smallarm list scan in the source factory "
                    "FUN_005C0DD0 (Listing 005C0EA3 MOV ECX,[EBX+ESI*4+0x54]; 005C0EA7 TEST "
                    "ECX; 005C0EA9 JZ 005C0F30), so later slots are not consumed by that "
                    "consumer"))
                list_stop_index = index
                break
            decoded.append(_field_entry(
                raw, offset, 4, "u32", f"ammo_slot[{index}].ammo_id", ammo_id, "VERIFIED",
                "Ammo row index in this list entry's leading DWORD (source FUN_005C0DD0: "
                "005C0ECF IMUL EAX,ECX,0x6C then reads [EAX+0xC0483C]/[C04838]/[C04834] = Ammo "
                "base 0x00C047F0 + id*0x6C + 0x4C/0x48/0x44); title-local CMBS Ammo identity "
                "domain, not a cross-title identity"))
            decoded.append(_field_entry(
                raw, offset + 4, 4, "f32", f"ammo_slot[{index}].quantity",
                _f32_field_value(raw, offset + 4), "VERIFIED",
                "first f32 after the Ammo id (record +0x58); the source factory passes it as "
                "the quantity argument and the quantity accessor returns this value"))
            decoded.append(_field_entry(
                raw, offset + 8, 4, "f32", f"ammo_slot[{index}].clamp_compare_value",
                _f32_field_value(raw, offset + 8), "VERIFIED",
                "second f32 after the Ammo id (record +0x5C); when positive it is MINSS'd with "
                "the record +0x1C bound before being passed to the factory"))
            ammo_resolution = ("ammo_row_emitted_in_source_fields"
                               if ammo_id < AMMO_COUNT else "unresolved")
            ammo_list_items.append({
                "slot_index": index,
                "row_offset": offset,
                "ammo_id": ammo_id,
                "ammo_identity_domain": "CMBS.Ammo",
                "ammo_row_resolution": ammo_resolution,
                "ammo_row_unresolved_reason": None if ammo_id < AMMO_COUNT else (
                    f"Ammo id {ammo_id} is outside the emitted replacement-helper index domain "
                    f"0..{AMMO_COUNT - 1}; the Ammo table capacity is UNKNOWN and no row is "
                    "synthesized"),
                "consumer_scope": (
                    "source smallarm cache/factory path FUN_005C0DD0 (host FUN_005BAB00); the "
                    "rule is scoped to that consumer and is not a claim about every candidate "
                    "enumeration"),
                "consumer_evidence": (
                    "aio/analysis/porting_wave35_smallarm_inventory_listing.json "
                    "source_listing.content[0].text: 005C0E87 IMUL EBX,id,0x2A4; 005C0E91 ADD "
                    "EBX,0xBF6160; 005C0E97 CMP ESI,0x18; 005C0EA3 MOV ECX,[EBX+ESI*4+0x54]; "
                    "005C0EA7 TEST ECX; 005C0EA9 JZ 005C0F30; 005C0ECF IMUL EAX,ECX,0x6C; "
                    "005C0ED2/005C0ED8/005C0EDE push [EAX+0xC0483C]/[C04838]/[C04834]; EBX+0x58 "
                    "and +0x5C floats plus the +0x1C MINSS are in the same listing"),
            })
            if ammo_id >= AMMO_COUNT:
                unresolved_references.append({
                    "reference_kind": "smallarm_ammo_slot",
                    "parent_smallarm_id": smallarm_id,
                    "slot_index": index,
                    "target_id": ammo_id,
                    "target_identity_domain": "CMBS.Ammo",
                    "unresolved_reason": ammo_list_items[-1]["ammo_row_unresolved_reason"],
                })
        span_notes: List[Tuple[int, int, str]] = [
            (0x00, PERSONNEL_SMALLARM_QUANTITY_BOUND_OFFSET,
             "row-leading bytes before the +0x1C quantity bound are not decoded; the sample's "
             "+0x18 is a float32 bit pattern whose semantics are not confirmed, so the region "
             "stays UNKNOWN"),
            (0x28, 0x34,
             "bytes between the +0x24 construction guard dword and the +0x34 lookup key are "
             "not decoded; semantics UNKNOWN"),
            (0x38, PERSONNEL_SMALLARM_LIST_OFFSET,
             "bytes between the +0x34 lookup key and the +0x54 list are not decoded; "
             "semantics UNKNOWN"),
            (0x17D, len(raw),
             "bytes after the +0x17C gate are not decoded; the source row is 0x2A4 bytes "
             "and this tail has no established consumer, so it stays UNKNOWN (the "
             "+0x178 model-name tag and the +0x17C gate byte are decoded above)"),
        ]
        if list_stop_index is not None:
            stop_offset = (PERSONNEL_SMALLARM_LIST_OFFSET
                           + list_stop_index * PERSONNEL_SMALLARM_LIST_SLOT_BYTES)
            span_notes.append((
                stop_offset + 4,
                PERSONNEL_SMALLARM_LIST_OFFSET
                + PERSONNEL_SMALLARM_LIST_SLOT_COUNT * PERSONNEL_SMALLARM_LIST_SLOT_BYTES,
                "list slots after the zero Ammo id are not consumed by the source factory "
                "FUN_005C0DD0 (005C0EA9 JZ 005C0F30); their semantics stay UNKNOWN"))
        # The +0x178 tag's 0x30-stride model/Name consumer window: the same read
        # the station module proves for the class-2 payload rows (getter
        # 0x005C14C0). This is a reference edge into a different table, never a
        # decoded field of this record; tag 0 keeps its legal empty window.
        model_name_tag_window: Optional[Dict[str, Any]] = None
        name_va = 0x00AEC644 + model_name_tag * 0x30
        try:
            name_raw = pe.read_bytes_at_va(name_va, 0x30)
            name_file_offset = pe.va_to_file_offset(name_va)
            nul = name_raw.find(b"\x00")
            if nul < 0:
                model_name_tag_window = {
                    "target_va": f"0x{name_va:08X}",
                    "target_file_offset": name_file_offset,
                    "window_bytes": 0x30,
                    "raw_hex": name_raw.hex(),
                    "terminated": False,
                    "value_ascii": None,
                    "resolution": "unresolved_no_nul_in_window",
                }
            else:
                model_name_tag_window = {
                    "target_va": f"0x{name_va:08X}",
                    "target_file_offset": name_file_offset,
                    "window_bytes": nul + 1,
                    "raw_hex": name_raw[:nul + 1].hex(),
                    "terminated": True,
                    "value_ascii": name_raw[:nul].decode("ascii", "replace"),
                    "resolution": "source_string_read",
                    "index_domain": (
                        "0x00AEC644 + tag*0x30 model/Name consumer table; "
                        "title-local, not the global Name dictionary and not a "
                        "host crosswalk"),
                }
        except ValueError as exc:
            model_name_tag_window = {
                "target_va": f"0x{name_va:08X}",
                "target_file_offset": None,
                "window_bytes": None,
                "raw_hex": None,
                "terminated": None,
                "value_ascii": None,
                "resolution": "unresolved_read_failed",
                "reason": str(exc),
            }
        accounting = _build_field_accounting(raw, decoded, span_notes)
        record = _source_field_record(
            PERSONNEL_SMALLARM_ENTITY_TYPE, smallarm_id, read["va"], read["file_offset"], raw,
            accounting,
            f"CMBS smallarm indexed record {smallarm_id} read from the source PE at "
            f"0x{PERSONNEL_SMALLARM_BASE_VA:08X} + {smallarm_id}*0x{PERSONNEL_SMALLARM_STRIDE:X}; "
            f"this reads the whole 0x2A4-byte indexed record, so the legacy 0x00BF6180 "
            f"consumer view (indexed record +0x20) is no longer a partial window borrowing the "
            f"next record's leading bytes; the +0x54 list rule is scoped to the source "
            f"cache/factory consumer FUN_005C0DD0")
        record["consumer_evidence"] = {
            **_personnel_consumer_evidence(builder),
            "smallarm_list_consumer": {
                "scope": (
                    "source smallarm cache/factory path FUN_005C0DD0 (host comparison "
                    "FUN_005BAB00); not asserted for every candidate enumeration"),
                "rule": (
                    "at most 24 entries of 0x0C bytes from record +0x54; the leading DWORD is "
                    "an Ammo row index and a zero id stops the scan"),
                "evidence": (
                    "aio/analysis/porting_wave35_smallarm_inventory_listing.json "
                    "source_listing.content[0].text: 005C0EA3 MOV ECX,[EBX+ESI*4+0x54]; "
                    "005C0EA7 TEST ECX; 005C0EA9 JZ 005C0F30; 005C0ECF IMUL EAX,ECX,0x6C; "
                    "005C0ED2/005C0ED8/005C0EDE push [EAX+0xC0483C]/[C04838]/[C04834]"),
                "wave36_semantics": (
                    "aio/analysis/porting_wave36_smallarm_record_scope.md: +0x54 0x0C-byte "
                    "list, at most 0x18 entries, first DWORD zero stops, Ammo row index plus "
                    "two floats passed to the Ammo factory"),
                "not_claimed": (
                    "the fixed 24-entry enumeration in convert_cmbs_smallarm_inventory is a "
                    "conservative enumerator, not a different native consumer, and it is not "
                    "used here to override the source rule"),
            },
        }
        record["source_geometry"] = {
            "indexed_record_base_va": f"0x{PERSONNEL_SMALLARM_BASE_VA:08X}",
            "row_stride_bytes": PERSONNEL_SMALLARM_STRIDE,
            "decoded_field_offsets": "indexed-record-relative",
            "legacy_consumer_view_relation": (
                "the legacy 0x00BF6180 view is indexed record +0x20; this record starts at the "
                "indexed record base and covers the full stride"),
            "physical_allocation_origin": (
                "the table base is a static image address; the runtime allocator origin, native "
                "capacity and unreferenced rows stay UNKNOWN"),
        }
        record["source_references"] = {
            "referenced_by": smallarm_parents[smallarm_id],
            "identity_domain": "CMBS smallarm table index",
            "model_name_view": (
                None if model_name_tag_window is None
                else dict(model_name_tag_window)),
            "ammo_list_items": ammo_list_items,
            "ammo_list_termination": (
                None if list_stop_index is None else {
                    "slot_index": list_stop_index,
                    "row_offset": (PERSONNEL_SMALLARM_LIST_OFFSET
                                   + list_stop_index * PERSONNEL_SMALLARM_LIST_SLOT_BYTES),
                    "consumer_scope": "source FUN_005C0DD0 cache/factory path only",
                    "semantics": (
                        "zero Ammo id stops the FUN_005C0DD0 list scan (005C0EA9 JZ 005C0F30); "
                        "the remaining slots are not consumed by that consumer"),
                }),
            "candidate_enumeration_note": (
                "convert_cmbs_smallarm_inventory enumerates a fixed 24 slots; that is a "
                "conservative enumerator and is not evidence of a second native consumer or of "
                "a different stop rule"),
        }
        records.append(record)
        # The smallarm row's own +0x174 key is a real ammo_counter_category reference
        # (source FUN_005C204C reads the indexed-record +0x174 DWORD; wave31
        # porting_wave31_ammo_unowned_listing.json). Collect the demand so the counter-view
        # rows the Ammo +0x58 walk does not reach are still emitted below.
        counter_key = struct.unpack_from(
            "<I", raw, PERSONNEL_SMALLARM_COUNTER_KEY_OFFSET)[0]
        smallarm_counter_parents.setdefault(counter_key, []).append({
            "parent_kind": "smallarm_counter_key",
            "parent_smallarm_id": smallarm_id,
            "field": "ammo_counter_category_key",
            "field_offset": PERSONNEL_SMALLARM_COUNTER_KEY_OFFSET,
            "identity_domain": "CMBS ammo_counter_category_index",
            "evidence": "VERIFIED",
        })

    # ------------------------------------------------------------------
    # smallarm counter-category demand: emit the counter-view rows the
    # smallarm +0x174 keys reference and the Ammo +0x58 walk did not reach.
    # The ammo_counter_category family keeps one owner (the Ammo-domain
    # extractor's canonical row builder); this pass only adds the demand its
    # own collection cannot see, reuses already-emitted rows, and never
    # renames or remaps anything.
    # ------------------------------------------------------------------
    emitted_counter_ids = {
        record.get("source_index") for record in field_records
        if record.get("entity_type") == AMMO_COUNTER_VIEW_ENTITY_TYPE}
    smallarm_counter_records: List[Dict[str, Any]] = []
    for counter_category in sorted(smallarm_counter_parents):
        parents = smallarm_counter_parents[counter_category]
        if counter_category in emitted_counter_ids:
            # Same physical view row already emitted for an Ammo +0x58 parent:
            # extend its referenced_by instead of emitting a second record.
            for existing in field_records:
                if (existing.get("entity_type") == AMMO_COUNTER_VIEW_ENTITY_TYPE
                        and existing.get("source_index") == counter_category):
                    referenced_by = (
                        (existing.get("source_references") or {}).get("referenced_by"))
                    if isinstance(referenced_by, list):
                        referenced_by.extend(parents)
                    break
            continue
        try:
            cv_va, cv_file_offset, cv_raw = _read_source_row(
                pe, AMMO_COUNTER_VIEW_BASE_VA, AMMO_COUNTER_VIEW_STRIDE,
                counter_category)
        except ValueError as exc:
            for parent in parents:
                parent["resolution"] = "unresolved_not_file_backed"
                parent["unresolved_reason"] = (
                    f"counter view {counter_category} at "
                    f"0x{AMMO_COUNTER_VIEW_BASE_VA + counter_category * AMMO_COUNTER_VIEW_STRIDE:08X} "
                    f"is outside the file-backed image extent: {exc}")
            unresolved_references.append({
                "reference_kind": "smallarm_counter_category",
                "parent_smallarm_id": parents[0]["parent_smallarm_id"],
                "target_id": counter_category,
                "target_identity_domain": "CMBS ammo_counter_category_index",
                "unresolved_reason": parents[0]["unresolved_reason"],
            })
            continue
        if not cv_raw:
            for parent in parents:
                parent["resolution"] = "unresolved_not_file_backed"
                parent["unresolved_reason"] = (
                    f"counter view {counter_category} at "
                    f"0x{AMMO_COUNTER_VIEW_BASE_VA + counter_category * AMMO_COUNTER_VIEW_STRIDE:08X} "
                    "is outside the file-backed image extent")
            unresolved_references.append({
                "reference_kind": "smallarm_counter_category",
                "parent_smallarm_id": parents[0]["parent_smallarm_id"],
                "target_id": counter_category,
                "target_identity_domain": "CMBS ammo_counter_category_index",
                "unresolved_reason": parents[0]["unresolved_reason"],
            })
            continue
        decoded, notes = _ammo_counter_view_row_fields(cv_raw, names)
        accounting = _build_field_accounting(cv_raw, decoded, notes)
        record = _source_field_record(
            AMMO_COUNTER_VIEW_ENTITY_TYPE, counter_category, cv_va,
            cv_file_offset, cv_raw, accounting,
            f"Ammo counter category {counter_category} referenced by smallarm "
            f"indexed-record +{PERSONNEL_SMALLARM_COUNTER_KEY_OFFSET:#x} "
            f"(source FUN_005C204C); emitted as one 0x24-stride window at "
            f"0x00AF1444 + index*0x24 for referenced categories only. The "
            f"native 20-iteration walk ends at 0x00AF173D, so the consumer's "
            f"own iteration domain covers categories 0..20; that is an "
            f"observed index domain and not a table capacity")
        record["source_references"] = {
            "referenced_by": parents,
            "identity_domain": "CMBS ammo_counter_category_index",
            "target_rows": [],
            "consumer_note": AMMO_COUNTER_VIEW_CONSUMER_NOTE,
        }
        smallarm_counter_records.append(record)
    records.extend(smallarm_counter_records)

    # ------------------------------------------------------------------
    # personnel dependency source domains
    #
    # The Ammo source rows were already emitted into ``field_records`` by
    # _extract_ammo_domain_source_records; they are passed by reference and are
    # never re-read or re-emitted here. Every owner edge carries the D38/D40
    # record's own raw window plus the record-relative packet-id/count offsets,
    # so the module can validate the coordinates before resolving anything.
    # ------------------------------------------------------------------
    ammo_source_records: Optional[List[Dict[str, Any]]] = (
        [record for record in field_records
         if record.get("entity_type") == AMMO_ENTITY_TYPE]
        if field_records is not None else None)
    dependency_packet_requests = _personnel_dependency_packet_requests(records)
    dependency_support_ids: List[int] = []
    for record in records:
        if record.get("entity_type") != PERSONNEL_DEF38_ENTITY_TYPE:
            continue
        reference = (record.get("source_references") or {}).get(
            "support_reference")
        if (reference and reference.get("record_id")
                and reference["record_id"] not in dependency_support_ids):
            dependency_support_ids.append(reference["record_id"])
    # Station class-3 payloads the descriptor export proved read the same
    # support-table rows (source_station_records.parameter_demand): one demand
    # set, one canonical row per id, the station parent edge is attached to the
    # emitted record below instead of a second read. Edges carry the concrete
    # descriptor owner and the payload field's exact in-row coordinates.
    station_support_edges: Dict[int, List[Dict[str, Any]]] = dict(
        (station_parameter_demand or {}).get("personnel_support_table_row")
        or {})
    station_support_ids = [
        support_id for support_id in sorted(station_support_edges)
        if support_id not in dependency_support_ids]
    dependency_support_ids.extend(station_support_ids)
    dependency_support_ids.sort()

    dependency_records: List[Dict[str, Any]] = []
    dependency_metadata: Optional[Dict[str, Any]] = None
    dependency_error: Optional[Dict[str, Any]] = None
    dependency_application: Dict[str, Any] = {
        "packet_entries_applied": 0,
        "packet_request_total": 0,
        "support_reference_entries_applied": 0,
        "support_reference_resolved": 0,
        "support_reference_unresolved": 0,
    }
    if ammo_source_records is None:
        dependency_error = {
            "stage": "personnel_dependency_integration",
            "reason": "ammo_source_records_not_supplied",
            "detail": (
                "the caller passed no field_records, so the parser-emitted Ammo "
                "rows cannot be validated; no packet identity or final selection "
                "is claimed"),
        }
    elif dependency_packet_requests or dependency_support_ids:
        from source_personnel_dependency_records import (
            extract_personnel_dependency_source_records,
        )
        try:
            dependency_records, dependency_metadata = (
                extract_personnel_dependency_source_records(
                    pe, dependency_support_ids, dependency_packet_requests,
                    ammo_source_records))
        except ValueError as exc:
            dependency_error = {
                "stage": "personnel_dependency_integration",
                "reason": "invalid_source_input_contract",
                "detail": str(exc),
            }
        if dependency_metadata is not None:
            packet_application = _apply_personnel_dependency_packet_resolution(
                records, dependency_metadata)
            support_application = (
                _apply_personnel_dependency_support_references(
                    records, dependency_metadata))
            dependency_application = {
                "packet_entries_applied": packet_application["applied"],
                "packet_request_total": packet_application["total"],
                "support_reference_entries_applied":
                    support_application["applied"],
                "support_reference_resolved": support_application["resolved"],
                "support_reference_unresolved":
                    support_application["unresolved"],
            }
            records.extend(dependency_records)
            # The station class-3 payload ids joined this demand set above;
            # attach the station-side parent edge to the emitted canonical row
            # so both owner sets stay on the one (entity_type, source_index).
            # Each edge carries the descriptor owner's source_index, raw_va and
            # the payload field's exact in-row coordinates.
            station_support_demand = station_support_edges
            for support_record in dependency_records:
                if (support_record.get("entity_type")
                        != "personnel_support_table_row"):
                    continue
                descriptor_edges = station_support_demand.get(
                    support_record["source_index"])
                if not descriptor_edges:
                    continue
                edge_list = (support_record["source_references"].setdefault(
                    "target_rows", []))
                for descriptor_edge in descriptor_edges:
                    edge_list.append({
                        "field": "category_local_payload_index",
                        "parent_kind":
                            "vehicle_station_descriptor_class3_payload",
                        "parent_source_index": descriptor_edge[
                            "descriptor_source_index"],
                        "parent_raw_va": descriptor_edge["descriptor_raw_va"],
                        "parent_raw_offset": descriptor_edge[
                            "descriptor_raw_offset"],
                        "parent_raw_size": descriptor_edge[
                            "descriptor_raw_size"],
                        "parent_entity_type": "vehicle_station_descriptor",
                        "field_offset": descriptor_edge["field_offset"],
                        "field_width": descriptor_edge["field_width"],
                        "payload_u32": descriptor_edge["payload_u32"],
                        "identity_domain": "CMBS support-table row index",
                        "resolution": "source_constructor_payload_read",
                        "evidence": "VERIFIED",
                        "station_consumer": (
                            "descriptor case-5 construction chain: the payload "
                            "is stored as the parameter row id and the "
                            "support-table byte (+0x1C) and name (+0x1D) getter "
                            "windows read 0x00A9D494 + payload*0x228 through it"),
                    })

    # ------------------------------------------------------------------
    # appearance and support source modules (explicit interface wiring)
    #
    # appearance: the caller supplies every appearance index the profile
    # selector rows can produce. The module has no profile owner raw, so the
    # real profile result-field coordinates are attached here to its selector
    # edges; the module's own selected-row coordinates are never used as a
    # substitute for the profile owner.
    #
    # support: the caller supplies the reachable type_tag 7..11 ids from
    # formation direct slots plus recursive type_tag_3 pool candidates.
    # ------------------------------------------------------------------
    appearance_records: List[Dict[str, Any]] = []
    appearance_metadata: Optional[Dict[str, Any]] = None
    appearance_error: Optional[Dict[str, Any]] = None
    support_records: List[Dict[str, Any]] = []
    support_metadata: Optional[Dict[str, Any]] = None
    support_error: Optional[Dict[str, Any]] = None
    emitted_support_ids: Dict[int, set] = {}

    profile_owner_fields: Dict[int, List[Dict[str, Any]]] = {}
    profile_seed_exclusions: List[Dict[str, Any]] = []
    for record in records:
        if record["entity_type"] != PERSONNEL_PROFILE_ENTITY_TYPE:
            continue
        row_va = int(record["raw_va"], 16)
        returned_fields, guard_fields, terminator_index = _profile_selector_seed_fields(record)
        for field in returned_fields:
            selector_index = int(field["name"][len("selector["):].split("]")[0])
            profile_owner_fields.setdefault(field["value"], []).append({
                "source_identity_domain": "CMBS profile_definition_index",
                "profile_definition_index": record["source_index"],
                "profile_row_va": record["raw_va"],
                "profile_row_file_offset": record["raw_offset"],
                "profile_row_size": record["raw_size"],
                "selector_index": selector_index,
                "selector_result_u32": field["value"],
                "profile_field_offset": field["offset"],
                "profile_field_va": f"0x{row_va + field['offset']:08X}",
                "profile_field_width": field["width"],
                "profile_field_raw_hex": field["raw_hex"],
                "profile_field_evidence": field["evidence"],
                "profile_field_semantics": field["semantics"],
                "selector_role": (
                    "entry_0_no_match_result" if selector_index == 0
                    else "matching_entry_result"),
                "referenced_by": record["source_references"]["referenced_by"],
            })
        for field in guard_fields:
            selector_index = int(field["name"][len("selector["):].split("]")[0])
            profile_seed_exclusions.append({
                "source_identity_domain": "CMBS profile_definition_index",
                "profile_definition_index": record["source_index"],
                "profile_row_va": record["raw_va"],
                "profile_row_file_offset": record["raw_offset"],
                "selector_index": selector_index,
                "selector_result_u32": field["value"],
                "profile_field_offset": field["offset"],
                "profile_field_va": f"0x{row_va + field['offset']:08X}",
                "profile_field_raw_hex": field["raw_hex"],
                "profile_field_evidence": field["evidence"],
                "selector_role": "loop_guard_read_not_returned",
                "first_zero_result_index": terminator_index,
                "reason": "zero_result_loop_terminator_not_a_return_value",
                "note": (
                    "the native selector loop stops on this entry, so its result DWORD is a "
                    "guard read; only the row's entry 0 (no-match result) and entries before "
                    "the terminator can be returned"),
            })

    if profile_owner_fields:
        from source_appearance_records import (
            SourceRangeNotFileBacked as _AppearanceRangeError,
            extract_appearance_source_records,
        )
        try:
            appearance_records, appearance_metadata = extract_appearance_source_records(
                pe, set(profile_owner_fields))
        except _AppearanceRangeError as exc:
            appearance_error = {
                "stage": "appearance_source_read",
                "reason": "row_not_file_backed",
                "detail": str(exc),
            }
        if appearance_metadata is not None:
            appearance_metadata["profile_selector_owner_fields"] = [
                owner for value in sorted(profile_owner_fields)
                for owner in profile_owner_fields[value]]
            appearance_metadata["profile_seed_exclusions"] = profile_seed_exclusions
            appearance_metadata["profile_seed_policy"] = (
                "seeded selector results are the row's entry 0 (native no-match result) plus "
                "entries before the zero-result loop terminator; a terminator entry with index "
                "> 0 is a guard read and is excluded (listed in profile_seed_exclusions)")
            for edge in appearance_metadata.get("selector_edges") or []:
                result = edge.get("selector_result_u32")
                owners = (profile_owner_fields.get(result, [])
                          if isinstance(result, int) else [])
                edge["profile_selector_owner_fields"] = owners
                edge["profile_owner_status"] = (
                    "profile_result_field_coordinates_attached" if owners
                    else "no_verified_profile_owner")
            records.extend(appearance_records)

    support_refs: Dict[int, set] = {}
    for edge in closure["edges"]:
        if edge["type_tag"] in (7, 8, 9, 10, 11) and edge["target_id"] > 0:
            support_refs.setdefault(edge["type_tag"], set()).add(edge["target_id"])
    for tag, ids in pool_support_refs.items():
        support_refs.setdefault(tag, set()).update(ids)

    if support_refs:
        from source_support_records import (
            SourceRangeNotFileBacked as _SupportRangeError,
            extract_support_source_records,
        )
        try:
            support_records, support_metadata = extract_support_source_records(
                pe, {tag: set(ids) for tag, ids in support_refs.items()},
                ammo_records=ammo_source_records)
        except _SupportRangeError as exc:
            support_error = {
                "stage": "support_source_read",
                "reason": "row_not_file_backed",
                "detail": str(exc),
            }
        # Exact entity-type mapping: a tag_9 selector id and a tag_9 payload
        # index are different identity domains. Only the selector row may
        # resolve a type_tag 9 closure edge; payloads are closed through the
        # selector -> payload edge that the module reports separately.
        support_entity_tag = {
            "support_type_tag_7_row": 7,
            "support_type_tag_8_row": 8,
            "support_type_tag_9_selector": 9,
            "support_type_tag_10_row": 10,
            "support_type_tag_11_row": 11,
        }
        for record in support_records:
            tag = support_entity_tag.get(record["entity_type"])
            if tag is None:
                continue
            emitted_support_ids.setdefault(tag, set()).add(record["source_index"])
        records.extend(support_records)
        for candidate_edge in pool_candidate_edges:
            tag = candidate_edge["child_type_tag"]
            if tag not in (7, 8, 9, 10, 11):
                continue
            child_id = candidate_edge["child_target_id"]
            emitted = child_id in emitted_support_ids.get(tag, set())
            candidate_edge["resolution"] = (
                "support_row_emitted_in_source_fields" if emitted else "unresolved")
            candidate_edge["unresolved_reason"] = None if emitted else (
                f"child_type {tag} target {child_id} produced no support source record in "
                "this PE")
            if not emitted:
                unresolved_references.append({
                    "reference_kind": f"type_tag_{tag}_support",
                    "parent_pool_id": candidate_edge["parent_pool_id"],
                    "candidate_index": candidate_edge["candidate_index"],
                    "target_id": child_id,
                    "target_identity_domain": candidate_edge["target_identity_domain"],
                    "unresolved_reason": candidate_edge["unresolved_reason"],
                })

    # ------------------------------------------------------------------
    # closure annotation: exact PE outcome per reference without erasing
    # the exporter closure's own source-scope statement
    # ------------------------------------------------------------------
    for edge in closure["edges"]:
        tag = edge["type_tag"]
        target_id = edge["target_id"]
        if tag == 2:
            resolved = target_id in formation_id_set
            edge["pe_source_resolution"] = (
                "formation_row_present_in_pe_parse" if resolved else "unresolved")
            edge["pe_unresolved_reason"] = None if resolved else (
                f"type_tag 2 target {target_id} is absent from the normalized formation rows "
                "parsed from this PE")
        elif tag == 3:
            resolved = target_id in reachable_pool_ids
            edge["pe_source_resolution"] = (
                "pool_row_read_from_pe" if resolved else "unresolved")
            edge["pe_unresolved_reason"] = None if resolved else (
                f"type_tag 3 target {target_id} was not read as a reachable pool row "
                f"(observed window 0..{TEMPLATE_COUNT - 1}; native capacity UNKNOWN)")
        elif tag == 5:
            resolved = target_id not in squad_read_failures
            edge["pe_source_resolution"] = (
                "squad_row_read_from_pe" if resolved else "unresolved")
            edge["pe_unresolved_reason"] = None if resolved else (
                f"type_tag 5 target {target_id} could not be read as a file-backed squad row")
        elif tag == 6:
            resolved = target_id not in team_read_failures
            edge["pe_source_resolution"] = (
                "team_row_read_from_pe" if resolved else "unresolved")
            edge["pe_unresolved_reason"] = None if resolved else (
                f"type_tag 6 target {target_id} could not be read as a file-backed team row")
        elif tag == 4:
            resolved = 0 <= target_id < VEHICLE_COUNT
            edge["pe_source_resolution"] = (
                "vehicle_row_emitted_in_source_fields" if resolved else "unresolved")
            edge["pe_target_identity_domain"] = "CMBS vehicle table index"
            edge["pe_unresolved_reason"] = None if resolved else (
                f"type_tag 4 target {target_id} is outside the emitted vehicle source domain "
                f"0..{VEHICLE_COUNT - 1}; the vehicle table capacity is UNKNOWN")
            if resolved:
                edge["pe_note"] = (
                    "extract_vehicles already emits the vehicle source rows 0..88; this edge "
                    "resolves to that source row only, and no host vehicle mapping is claimed")
        elif tag in (7, 8, 9, 10, 11):
            emitted = target_id in emitted_support_ids.get(tag, set())
            edge["pe_target_identity_domain"] = f"CMBS type_tag_{tag} support source id"
            edge["pe_source_resolution"] = (
                "support_row_emitted_in_source_fields" if emitted else "unresolved")
            edge["pe_unresolved_reason"] = None if emitted else (
                f"type_tag {tag} target {target_id} produced no support source record in this "
                "PE (row not file-backed, not parsed, or outside the module's read set)")
        else:
            edge["pe_source_resolution"] = "unresolved"
            edge["pe_unresolved_reason"] = (
                f"no source domain is integrated in this slice for type_tag {tag} "
                f"({edge.get('type_name')}); the reference keeps its owner/slot coordinates "
                "and no target row is read or synthesized")

    unresolved_formation_edges = [
        edge for edge in closure["edges"]
        if edge["pe_source_resolution"] == "unresolved"]
    packet_reference_records = 0
    packet_entry_total = 0
    packet_consumers_seen: Dict[str, int] = {}
    support_reference_records = 0
    for record in records:
        source_references = record.get("source_references") or {}
        packet_views = source_references.get("ammo_packet_requests") or {}
        consumers = packet_views.get("consumers") or {}
        if consumers:
            packet_reference_records += 1
        for rule, view in consumers.items():
            packet_consumers_seen[rule] = packet_consumers_seen.get(rule, 0) + 1
            packet_entry_total += len(view.get("entries") or [])
        if source_references.get("support_reference"):
            support_reference_records += 1

    # The dependency axes stay separate: a request can have a proven source
    # identity while its final selection is conditional on a native caller
    # context that is not statically known. Neither axis is inferred from the
    # other, and an active request total never means "all unresolved".
    dependency_packet = ((dependency_metadata or {}).get("packet_resolution")
                         or {})
    dependency_identity = dependency_packet.get("identity_accounting") or {}
    dependency_final = dependency_packet.get("final_selection_accounting") or {}
    if dependency_metadata is not None:
        packet_total = dependency_packet.get("total_request_references", 0)
        if packet_total != packet_entry_total:
            raise ValueError(
                "personnel dependency request total disagrees with the "
                f"published entries: {packet_total} != {packet_entry_total}")
        packet_identity_unresolved = dependency_identity.get(
            "source_target_identity_unresolved", 0)
        packet_identity_status_counts = dependency_identity.get(
            "identity_status_counts") or {}
        packet_conditional = dependency_final.get(
            "conditional_context_unknown", 0)
        packet_unresolved_excluding_conditional = dependency_final.get(
            "unresolved_excluding_conditional", 0)
    else:
        packet_total = packet_entry_total
        packet_identity_unresolved = packet_entry_total
        packet_identity_status_counts = {}
        packet_conditional = 0
        packet_unresolved_excluding_conditional = packet_entry_total
    dependency_support = ((dependency_metadata or {}).get(
        "support_reference_resolution") or {})
    if dependency_metadata is not None:
        dependency_support_unresolved = dependency_support.get(
            "unresolved_source_reference_count", 0)
    else:
        dependency_support_unresolved = len(dependency_support_ids)
    dependency_read_failures, dependency_unread_meta, dependency_stages = (
        _personnel_unresolved_stage_counts(dependency_metadata))
    ammo_records_by_id = {
        record["source_index"]: record for record in (ammo_source_records or [])
        if record.get("entity_type") == AMMO_ENTITY_TYPE}
    support_references = (support_metadata or {}).get("source_references") or []
    # Only the type_tag 9 payload pair fields are the tag9 Ammo relation. The
    # type_tag 10 weapon-image row also publishes a CMBS.Ammo edge at +0x18, so
    # the owner entity type must match as well, or tag9's count would absorb
    # those image references.
    tag9_ammo_reference_checks = [
        (reference,
         _personnel_ammo_reference_resolution(reference, ammo_records_by_id))
        for reference in support_references
        if reference.get("target_domain") == "CMBS.Ammo"
        and (reference.get("owner") or {}).get("entity_type")
        == "support_type_tag_9_payload"]
    tag9_ammo_fk_closed = [
        (reference, check) for reference, check in tag9_ammo_reference_checks
        if check["closed"]]
    tag9_ammo_fk_unconfirmed = [
        (reference, check) for reference, check in tag9_ammo_reference_checks
        if not check["closed"]]

    support_reference_seeds: Dict[str, List[int]] = {}
    for tag in (7, 8, 9, 10, 11):
        targets = sorted({edge["target_id"] for edge in closure["edges"]
                          if edge["type_tag"] == tag})
        if targets:
            support_reference_seeds[str(tag)] = targets
    appearance_selector_results: Dict[str, List[int]] = {}
    for value in sorted(profile_owner_fields):
        for owner in profile_owner_fields[value]:
            bucket = appearance_selector_results.setdefault(
                str(owner["profile_definition_index"]), [])
            if value not in bucket:
                bucket.append(value)
    appearance_selector_results = {
        key: sorted(values) for key, values in appearance_selector_results.items()}

    appearance_entity_types = list(((appearance_metadata or {}).get("identity_domains") or {}))
    support_entity_types = list(((support_metadata or {}).get("identity_domains") or {}))
    appearance_read_failures, appearance_unread_meta, appearance_stages = (
        _personnel_unresolved_stage_counts(appearance_metadata))
    support_read_failures, support_unread_meta, support_stages = (
        _personnel_unresolved_stage_counts(support_metadata))
    appearance_unresolved_references = len(
        ((appearance_metadata or {}).get("unresolved_source_references") or []))
    support_unresolved_references = len(
        ((support_metadata or {}).get("unresolved_source_references") or []))

    closure_document = dict(closure)
    closure_document.update({
        "schema": "aio.cmx2.source-reference-closure.v1",
        "extension_schema": "cmx2-aio-personnel-source-closure/v1",
        "source_title": title,
        "source_provenance": (
            "read directly from the CMBS PE image through MiniPE's section-backed range check; "
            "no memory snapshot and no Ghidra capture provenance is used"),
        "pe_source_scope": (
            "roots, edges and per-edge pe_source_resolution describe the personnel chain this "
            "PE read actually covered; the additive extension keys below carry the personnel "
            "domain detail and every edge that could not be closed"),
        "unresolved_source_references": unresolved_references,
        "unresolved_formation_edge_count": len(unresolved_formation_edges),
        "unresolved_formation_edges": [
            {
                "owner_formation_id": edge["owner_formation_id"],
                "slot_index": edge["slot_index"],
                "type_tag": edge["type_tag"],
                "type_name": edge.get("type_name"),
                "target_id": edge["target_id"],
                "pe_source_resolution": edge["pe_source_resolution"],
                "pe_unresolved_reason": edge.get("pe_unresolved_reason"),
            }
            for edge in unresolved_formation_edges],
        "read_failures": {
            "squad_indices": sorted(squad_read_failures),
            "team_indices": sorted(team_read_failures),
            "soldier_template_indices": sorted(template_read_failures),
        },
        "type_tag_3_pool_edges": pool_edges,
        "type_tag_3_pool_candidate_references": pool_candidate_edges,
        "type_tag_3_pool_cycle_witnesses": pool_cycle_witnesses,
        "type_tag_3_pool_cycle_witness_semantics": (
            "directed DFS back-edge witnesses; not an exhaustive simple-cycle enumeration"),
        "profile_fallback_domain": {
            "rows": list(PERSONNEL_PROFILE_FALLBACK_INDICES),
            "row_base_va": f"0x{PERSONNEL_PROFILE_BASE_VA:08X}",
            "row_stride_bytes": PERSONNEL_PROFILE_STRIDE,
            "end_exclusive_va": f"0x{PERSONNEL_PROFILE_FALLBACK_END_VA:08X}",
            "consumer": PERSONNEL_PROFILE_FALLBACK_RESOLVER,
            "execution": "conditional (recursive fallback, not executed on every call)",
            "evidence": "INFERRED",
            "emitted_rows": profile_fallback_records,
            "capacity_status": "UNKNOWN",
            "note": (
                "the five fallback rows are a reachable source domain even when no template "
                "directly references them; a row whose direct selector loop finds no match "
                "returns its own entry 0 result, so a row-level entry 0 is never read as "
                "'no reference'"),
        },
        "smallarm_class_resolutions": smallarm_class_resolutions,
        **({"appearance_source": appearance_metadata}
           if appearance_metadata is not None else {}),
        **({"appearance_source_error": appearance_error}
           if appearance_error is not None else {}),
        **({"support_source": support_metadata}
           if support_metadata is not None else {}),
        **({"support_source_error": support_error}
           if support_error is not None else {}),
        **({"personnel_dependency_source": dependency_metadata}
           if dependency_metadata is not None else {}),
        **({"personnel_dependency_source_error": dependency_error}
           if dependency_error is not None else {}),
        "personnel_dependency_application": dependency_application,
        "support_payload_closure": {
            "shared_payloads": (support_metadata or {}).get("shared_payloads"),
            "payload_records_emitted": sum(
                1 for record in records
                if record.get("entity_type") == "support_type_tag_9_payload"),
            "tag9_pair_ammo_identity": (
                support_metadata or {}).get("tag9_pair_ammo_identity"),
            "tag9_pair_ammo_fk": {
                "identity_domain": "CMBS.Ammo row index (0x00C047F0 + id*0x6C)",
                "owner_entity_type": "support_type_tag_9_payload",
                "owner_scope_note": (
                    "only the type_tag 9 payload source_ammo_pair fields are counted here; "
                    "the type_tag 10 weapon-image +0x18 Ammo edge is a different owner and "
                    "is not part of this count"),
                "references_observed": len(tag9_ammo_fk_closed)
                + len(tag9_ammo_fk_unconfirmed),
                "closed_to_emitted_ammo_row": len(tag9_ammo_fk_closed),
                "unconfirmed_against_emitted_ammo_rows": len(
                    tag9_ammo_fk_unconfirmed),
                "closed_source_ammo_ids": sorted({
                    check["target_index"]
                    for _, check in tag9_ammo_fk_closed}),
                "unconfirmed_checks": [
                    {
                        "target_index": check["target_index"],
                        "target_record": check["target_record"],
                        "published_target_va": check["published_target_va"],
                        "source_record_available": check[
                            "source_record_available"],
                        "source_record_raw_va": check[
                            "source_record_raw_va"],
                        "record_ref_matches_target_index": check[
                            "record_ref_matches_target_index"],
                        "target_va_matches_source_record_raw_va": check[
                            "target_va_matches_source_record_raw_va"],
                    }
                    for _, check in tag9_ammo_fk_unconfirmed],
                "validation": (
                    "a reference counts as closed only when its target_index names an "
                    "Ammo row the parser actually emitted, its target_record id equals "
                    "that index, and its published target_va equals that record's own "
                    "raw_va. The module's referenced_source_record_index label alone is "
                    "never accepted, no byte is re-read or re-decoded, and a coordinate "
                    "mismatch stays explicitly unresolved"),
            },
            "identity_note": (
                "type_tag 9 payload indices are a separate shared domain: a payload index never "
                "resolves a type_tag 9 selector closure edge, and payload rows are closed only "
                "through the selector +0x00 -> payload edge reported in shared_payloads. The "
                "tag9 pair ids are CMBS.Ammo row indices; their runtime insertion and quantity "
                "remain conditional and are not a runtime-readiness claim"),
        },
        "appearance_support_boundary": {
            "appearance_entity_types": appearance_entity_types,
            "support_entity_types": support_entity_types,
            "appearance_requested_selector_results": len(profile_owner_fields),
            "appearance_seed_exclusion_count": len(profile_seed_exclusions),
            "appearance_read_failure_count": appearance_read_failures,
            "appearance_unread_metadata_count": appearance_unread_meta,
            "appearance_unresolved_reference_count": appearance_unresolved_references,
            "appearance_resolved_reference_count": (
                ((appearance_metadata or {}).get("summary") or {}).get(
                    "resolved_source_reference_count")),
            "appearance_resolved_reference_count_by_target_domain": (
                ((appearance_metadata or {}).get("summary") or {}).get(
                    "resolved_source_reference_count_by_target_domain")),
            "appearance_unresolved_stages": appearance_stages,
            "support_read_failure_count": support_read_failures,
            "support_unread_metadata_count": support_unread_meta,
            "support_unresolved_reference_count": support_unresolved_references,
            "support_unresolved_stages": support_stages,
            "personnel_dependency_read_failure_count": dependency_read_failures,
            "personnel_dependency_unread_metadata_count": dependency_unread_meta,
            "personnel_dependency_unresolved_stages": dependency_stages,
            "personnel_dependency_support_unresolved_reference_count": (
                dependency_support_unresolved),
            "personnel_dependency_packet_entry_total": packet_total,
            "personnel_dependency_packet_identity_unresolved": (
                packet_identity_unresolved),
            "personnel_dependency_packet_final_conditional": packet_conditional,
            "personnel_dependency_packet_unresolved_excluding_conditional": (
                packet_unresolved_excluding_conditional),
            "unresolved_axes_note": (
                "read failures are the per-row entries whose reason contains not_file_backed "
                "(row_not_file_backed, hop_row_not_file_backed, "
                "body_name_window_not_file_backed, payload_row_not_file_backed); the stage name "
                "only groups them. The aggregate reason all_referenced_rows_unreadable is the "
                "same class already counted per row, so it is kept in the stage summary and not "
                "counted again. Unread metadata and any other unresolved reason (a selector "
                "clamp, a domain the module never reads, bytes outside a canonical consumer "
                "window) are NOT errors; unresolved reference counts are decoded index fields "
                "whose target tables the module does not read"),
            "resolution_rules": {
                "read_failure": "unresolved entry reason contains not_file_backed",
                "not_a_failure": (
                    "all other unresolved reasons, including all_referenced_rows_unreadable "
                    "and unread-window metadata"),
            },
            "support_emitted_ids_by_tag": {
                str(tag): sorted(ids) for tag, ids in sorted(emitted_support_ids.items())},
            "source_resolution_note": (
                "appearance and support records come from their own source modules; the "
                "type_tag 7..11 formation and pool-candidate edges carry "
                "pe_source_resolution=support_row_emitted_in_source_fields only for ids whose "
                "source record was actually emitted, and no host mapping is claimed"),
        },
        "ammo_packet_reference_boundary": {
            "records_with_requests": packet_reference_records,
            "records_by_consumer_rule": packet_consumers_seen,
            "active_packet_requests": packet_total,
            "active_packet_request_count_scope": (
                "one entry per active (consumer rule, slot) pair; a slot admitted by both "
                "consumers is counted once per consumer, and a guard read is never counted"),
            "consumer_rules": {
                "count_lt_1": (
                    "FUN_006AA820 source ammo loader: reads the signed count first and stops "
                    "when it is below 1, so the terminating slot's packet id is not read"),
                "packet_id_zero": (
                    "FUN_006BD420 source inventory consumer: reads the packet id first and stops "
                    "when it is zero, so the terminating slot's count is not read by it"),
            },
            "dependency_status": (
                "resolved" if dependency_metadata is not None else "unavailable"),
            "source_identity": {
                "identity_domain": "CMBS.Ammo row index (0x00C047F0 + id*0x6C)",
                "resolved": (
                    packet_total - packet_identity_unresolved
                    if dependency_metadata is not None else 0),
                "unresolved": packet_identity_unresolved,
                "identity_status_counts": packet_identity_status_counts,
                "basis": (
                    "every active pair id is passed by pointer to FUN_005C50F0, the "
                    "CMBS Ammo replacement helper, which indexes 0x00C047F0 + id*0x6C; "
                    "the requested id is therefore a CMBS.Ammo row index and there is "
                    "no separate emitted Packet_SoldierAmmo record table in this chain"),
            },
            "final_selection": {
                "resolved_final_source_row": dependency_final.get(
                    "resolved_final_source_row", 0),
                "conditional_context_unknown": packet_conditional,
                "unresolved_excluding_conditional": (
                    packet_unresolved_excluding_conditional),
                "outside_native_iteration_domain": dependency_final.get(
                    "outside_native_iteration_domain", 0),
                "replacement_nonterminating": dependency_final.get(
                    "replacement_nonterminating", 0),
                "target_record_missing": dependency_final.get(
                    "target_record_missing", 0),
                "source_row_missing": dependency_final.get(
                    "source_row_missing", 0),
                "unclassified": dependency_final.get("unclassified", 0),
                "selection_policy": (
                    "identity and selection are separate axes. A conditional edge keeps "
                    "both immediate native outcomes (keep/replace) together with their "
                    "helper-range and emitted-row availability; no context value, branch "
                    "or final Ammo id is guessed"),
            },
            "per_entry_resolution": (
                "each D38/D40 source_references.ammo_packet_requests entry carries its "
                "coordinates, packet_id/count, source_identity, dependency_edge_index and "
                "one of resolved_to_emitted_source_ammo_record, "
                "conditional_source_final_selection_pending_native_context, "
                "unresolved_source_ammo_identity or unresolved_source_final_selection; the "
                "full edges, thresholds and context sources are under "
                "personnel_dependency_source.packet_resolution"),
            "resolution": (
                "definition-38 reports only the packet-id-zero consumer; definition-40 "
                "reports both consumers from the shared builder's canonical union, so each "
                "rule contributes real entries and its own guard termination. A guard read (a "
                "zero packet id or a count below 1) is decoded but is never reported as an "
                "active request"),
        },
        "support_reference_boundary": {
            "records_with_nonzero_support_id": support_reference_records,
            "referenced_ids": list(dependency_support_ids),
            "resolved_reference_count": sum(
                1 for record in records
                if record.get("entity_type") == PERSONNEL_DEF38_ENTITY_TYPE
                and ((record.get("source_references") or {}).get(
                    "support_reference") or {}).get("resolution")
                == "support_row_emitted_in_source_fields"),
            "unresolved_reference_count": dependency_support_unresolved,
            "resolution": (
                "the D38 +0x30 id is the title-local Support table index at "
                "0x00A9D494 + id*0x228. source_personnel_dependency_records reads the "
                "four-byte +0x00 consumer window of each referenced row and emits one "
                "personnel_support_table_row per file-backed id; an owner edge resolves "
                "only to an emitted row and keeps its field coordinates otherwise. This "
                "domain is distinct from the formation type_tag 7..11 support tables and "
                "is never merged with them"),
        },
        "support_reference_seeds": {
            "target_ids_by_type_tag": support_reference_seeds,
            "scope": (
                "conservative seeds actually passed to source_support_records: active "
                "normalized formation slots plus recursive type_tag_3 pool candidates; the "
                "module's own metadata is under support_source and its unresolved conditions "
                "are preserved there"),
        },
        "appearance_selector_result_seeds": {
            "selector_results_by_profile_index": appearance_selector_results,
            "scope": (
                "each emitted profile row's entry 0 (native no-match result) plus every VERIFIED "
                "result entry before the zero-result loop terminator; a terminator entry with "
                "index > 0 is a guard read and is listed in "
                "appearance_source.profile_seed_exclusions instead of being seeded, and no "
                "single selector result is chosen"),
        },
        "identity_domains": {
            "squad": "CMBS type_tag_5 squad table index (0x00B7D840 + index*0x28)",
            "team": "CMBS type_tag_6 team table index (0x00B88890 + index*0x54)",
            "soldier_template": "CMBS soldier-template reader-row index (0x00C41D14 + index*0x18)",
            "profile_definition": "CMBS profile_definition_index (0x00B62870 + index*0x3C4)",
            "weapon_definition_38": "CMBS weapon_definition_38_id (0x00B66CB4 + index*0x38)",
            "weapon_definition_40": "CMBS weapon_definition_40_id (0x00B63B54 + index*0x40)",
            "smallarm": "CMBS smallarm table index (0x00BF6160 + index*0x2A4)",
            "ammo": "CMBS.Ammo row index (0x00C047F0 + index*0x6C)",
            "vehicle": "CMBS vehicle table index (0x00C4F020 + index*0x26A8)",
            "type_tag_3_pool": "CMBS type_tag_3_pool_index (0x00AF4090 + index*0xD0)",
        },
        "cross_title_mapping": (
            "NOT_CLAIMED: every identity above is title-local; numeric index equality is not a "
            "cross-title identity and no host mapping is derived here"),
        "domain_counts": {
            "type_tag_5_squad_rows": sum(
                1 for record in records
                if record["entity_type"] == PERSONNEL_SQUAD_ENTITY_TYPE),
            "type_tag_6_team_rows": sum(
                1 for record in records
                if record["entity_type"] == PERSONNEL_TEAM_ENTITY_TYPE),
            "soldier_template_rows": sum(
                1 for record in records
                if record["entity_type"] == PERSONNEL_TEMPLATE_ENTITY_TYPE),
            "profile_definition_rows": sum(
                1 for record in records
                if record["entity_type"] == PERSONNEL_PROFILE_ENTITY_TYPE),
            "weapon_definition_38_windows": sum(
                1 for record in records
                if record["entity_type"] == PERSONNEL_DEF38_ENTITY_TYPE),
            "weapon_definition_40_windows": sum(
                1 for record in records
                if record["entity_type"] == PERSONNEL_DEF40_ENTITY_TYPE),
            "smallarm_rows": sum(
                1 for record in records
                if record["entity_type"] == PERSONNEL_SMALLARM_ENTITY_TYPE),
            "type_tag_3_pool_rows_walked": len(reachable_pool_ids),
            "appearance_records_by_entity_type": {
                entity_type: sum(1 for record in records
                                 if record.get("entity_type") == entity_type)
                for entity_type in appearance_entity_types},
            "support_records_by_entity_type": {
                entity_type: sum(1 for record in records
                                 if record.get("entity_type") == entity_type)
                for entity_type in support_entity_types},
            "personnel_dependency_records_by_entity_type": {
                entity_type: sum(1 for record in records
                                 if record.get("entity_type") == entity_type)
                for entity_type in ((dependency_metadata or {}).get(
                    "identity_domains") or {})},
            "personnel_dependency_support_rows": sum(
                1 for record in records
                if record.get("entity_type") == "personnel_support_table_row"),
        },
        "status": (
            "complete_for_integrated_domains"
            if (not unresolved_references and not unresolved_formation_edges
                and not appearance_read_failures and not support_read_failures
                and not dependency_read_failures
                and not appearance_unresolved_references
                and not support_unresolved_references
                and not packet_identity_unresolved
                and not packet_conditional
                and not packet_unresolved_excluding_conditional
                and not dependency_support_unresolved
                and not tag9_ammo_fk_unconfirmed
                and dependency_error is None
                and appearance_error is None and support_error is None)
            else "unresolved_references_present"),
        "status_inputs": {
            "closure_unresolved_source_references": len(unresolved_references),
            "unresolved_formation_edges": len(unresolved_formation_edges),
            "appearance_read_failures": appearance_read_failures,
            "support_read_failures": support_read_failures,
            "personnel_dependency_read_failures": dependency_read_failures,
            "appearance_unresolved_source_references": appearance_unresolved_references,
            "support_unresolved_source_references": support_unresolved_references,
            "packet_reference_total": packet_total,
            "packet_source_identity_unresolved": packet_identity_unresolved,
            "packet_final_selection_conditional": packet_conditional,
            "packet_unresolved_excluding_conditional": (
                packet_unresolved_excluding_conditional),
            "d38_support_reference_unresolved": dependency_support_unresolved,
            "tag9_ammo_reference_unconfirmed": len(tag9_ammo_fk_unconfirmed),
            "tag9_ammo_reference_closed": len(tag9_ammo_fk_closed),
            "appearance_source_error": appearance_error is not None,
            "support_source_error": support_error is not None,
            "personnel_dependency_source_error": dependency_error is not None,
            "note": (
                "every entry counts a reference whose target table this slice does not read "
                "or whose native final selection needs a value that is not statically known. "
                "An active request total is never itself an unresolved count: identity, "
                "final selection and read failures are separate axes. Unread metadata and "
                "unknown bytes inside decoded rows are excluded because they are accounting, "
                "not unresolved references"),
        },
    })

    if field_records is not None:
        # The type_tag_3 pool rows themselves were emitted earlier by
        # _extract_type_tag_3_variant_pools; this walk only adds their exact
        # parent/candidate references, so no second pool record is produced.
        candidate_parents: Dict[int, List[Dict[str, Any]]] = {}
        candidate_targets: Dict[int, List[Dict[str, Any]]] = {}
        for candidate_edge in pool_candidate_edges:
            parent_pool_id = candidate_edge["parent_pool_id"]
            candidate_targets.setdefault(parent_pool_id, []).append({
                "candidate_index": candidate_edge["candidate_index"],
                "child_type_tag": candidate_edge["child_type_tag"],
                "child_target_id": candidate_edge["child_target_id"],
                "target_identity_domain": candidate_edge["target_identity_domain"],
                "resolution": candidate_edge["resolution"],
                "unresolved_reason": candidate_edge["unresolved_reason"],
            })
            if candidate_edge["child_type_tag"] == 3 and (
                    candidate_edge["resolution"] == "pool_row_reachable"):
                candidate_parents.setdefault(
                    candidate_edge["child_target_id"], []).append({
                        "parent_kind": "pool_candidate",
                        "parent_pool_id": parent_pool_id,
                        "candidate_index": candidate_edge["candidate_index"],
                        "identity_domain": "CMBS type_tag_3_pool_index",
                    })
        for record in field_records:
            if record.get("entity_type") != POOL_ENTITY_TYPE:
                continue
            pool_id = record.get("source_index")
            if not isinstance(pool_id, int) or pool_id not in reachable_pool_ids:
                continue
            record["source_references"] = {
                "identity_domain": "CMBS type_tag_3_pool_index",
                "referenced_by": list(pool_parents.get(pool_id, [])),
                "referenced_by_pool_candidates": candidate_parents.get(pool_id, []),
                "target_rows": candidate_targets.get(pool_id, []),
            }
        field_records.extend(records)
    return records, closure_document


# ==============================================================================
# 8. Vehicle-referenced table records (source_vehicle_tables integration)
# ==============================================================================
# The three tables are read by source_vehicle_tables.py from the same PE and
# indexed by proven vehicle fields. This section only wires their records into
# the shared export: it declares the reference envelope of those records and
# resolves the vehicle-side edges to the rows that were actually emitted. It
# performs no read of its own and asserts no host identity.
VEHICLE_TABLE_REFERENCE_FIELDS = (
    ("class_record_index[+0x0204]", "vehicle_class_record",
     "CMBS.vehicle_class_record"),
    ("fx_factor_index[+0x023C]", "vehicle_fx_factor",
     "CMBS.vehicle_fx_factor"),
    ("fx_loop_idle_index[+0x024C]", "vehicle_fx_record",
     "CMBS.vehicle_fx_record"),
    ("fx_loop_move_index[+0x0250]", "vehicle_fx_record",
     "CMBS.vehicle_fx_record"),
)

VEHICLE_TABLE_REFERENCE_NOTE = (
    "the target identity domain is the emitted source-table family, so a "
    "target id is a row index of that table in this export and never a host "
    "index; an index whose row was not emitted keeps no target id")


def _vehicle_table_referrer_edge(edge: Dict[str, Any],
                                identity_domain: str) -> Dict[str, Any]:
    """Adds the shared referrer keys to one producer edge, keeping its own.

    The producer's keys stay intact (``source_field``, ``source_value``,
    ``target_domain``, ``mapping_status`` and so on); the aliases let one
    generic walker read a vehicle referrer the same way it reads a primary or
    Ammo referrer.
    """
    canonical = dict(edge)
    canonical.setdefault("parent_kind", "vehicle_field")
    if "vehicle_source_index" in canonical:
        canonical.setdefault("parent_vehicle_index",
                             canonical["vehicle_source_index"])
    if "source_field" in canonical:
        canonical.setdefault("field", canonical["source_field"])
    if "source_offset" in canonical:
        canonical.setdefault("field_offset", canonical["source_offset"])
    canonical.setdefault("identity_domain", identity_domain)
    return canonical


def _reference_domain_resolution(
        field_references: List[Dict[str, Any]],
        target_rows: List[Dict[str, Any]]) -> Tuple[List[str], List[str]]:
    """Classifies the referenced domains from their edges and linked targets.

    A domain counts resolved only when at least one edge of it reached an
    emitted row and none of its edges is marked unresolved; every other
    referenced domain stays unresolved. Edges without a resolution mark keep
    the ``target_rows`` evidence as their only proof, so a producer that links
    a domain by publishing its own targets needs no extra bookkeeping here.
    """
    linked = {target.get("identity_domain") for target in target_rows
              if target.get("identity_domain")}
    failed = set()
    for edge in field_references:
        domain = edge.get("target_domain")
        if not domain:
            continue
        state = edge.get("resolution")
        if state == "resolved_emitted_row":
            linked.add(domain)
        elif state == "unresolved_row_not_emitted":
            failed.add(domain)
    referenced = {edge.get("target_domain") for edge in field_references
                  if edge.get("target_domain")}
    resolved = {domain for domain in referenced
                if domain in linked and domain not in failed}
    return sorted(resolved), sorted(referenced - resolved)


def _attach_vehicle_table_references(
        field_records: List[Dict[str, Any]],
        vehicle_table_records: List[Dict[str, Any]],
        vehicle_table_metadata: Dict[str, Any]) -> Dict[str, Any]:
    """Declares the table-record envelope and resolves vehicle-level edges.

    ``source_vehicle_tables`` publishes each reference edge on the target row,
    which is the same direction the shared ``referenced_by`` list uses; its
    rows prove no outbound reference, so their ``target_rows`` stay empty by
    evidence. Vehicle rows then get the inverse edges, but only for indices
    whose row was really emitted: an index whose row read failed stays in
    ``field_references`` as an unresolved title-local target.
    """
    reference_index = (vehicle_table_metadata.get("reference_index") or {})
    identity_domain = {
        entity_type: (entry.get("identity_domain")
                      or f"CMBS.{entity_type}")
        for entity_type, entry in reference_index.items()}
    for _, entity_type, fallback in VEHICLE_TABLE_REFERENCE_FIELDS:
        identity_domain.setdefault(entity_type, fallback)

    emitted: Dict[str, set] = {}
    for record in vehicle_table_records:
        entity_type = record.get("entity_type")
        domain = identity_domain.get(entity_type, "UNKNOWN")
        emitted.setdefault(entity_type, set()).add(record.get("source_index"))
        references = record.get("source_references")
        if isinstance(references, dict):
            # The producer's canonical envelope is kept; only the missing keys
            # are completed so one walker reads every family the same way.
            references.setdefault("identity_domain", domain)
            references.setdefault("target_rows", [])
            references.setdefault("target_rows_note", (
                "no proven outbound reference from this table row is "
                "established, so the list is empty because the evidence "
                "probes none, not because the row has no dependents"))
            references.setdefault("referenced_by", [])
            continue
        if not isinstance(references, list):
            raise SourceParseError(
                f"{entity_type} row {record.get('source_index')} must publish "
                f"its referrer edges, got {type(references).__name__}")
        record["source_references"] = {
            "identity_domain": domain,
            "target_rows": [],
            "target_rows_note": (
                "no proven outbound reference from this table row is "
                "established, so the list is empty because the evidence "
                "probes none, not because the row has no dependents"),
            "referenced_by": [_vehicle_table_referrer_edge(edge, domain)
                              for edge in references],
        }

    linked = 0
    unlinked = 0
    ammo_rows = {record.get("source_index"): record
                 for record in field_records
                 if record.get("entity_type") == AMMO_ENTITY_TYPE}
    ammo_identity_domain = "CMBS ammo row index"
    inventory_linked = 0
    inventory_unlinked = 0
    for record in field_records:
        if record.get("entity_type") != "vehicle":
            continue
        references = record.get("source_references")
        if not isinstance(references, dict):
            continue
        by_name = {field.get("name"): field
                   for field in record.get("decoded_fields") or []}
        targets: List[Dict[str, Any]] = []
        for field_name, entity_type, _ in VEHICLE_TABLE_REFERENCE_FIELDS:
            field = by_name.get(field_name)
            if field is None:
                continue
            index = field.get("value")
            if not isinstance(index, int) or isinstance(index, bool):
                continue
            if index not in emitted.get(entity_type, set()):
                unlinked += 1
                continue
            targets.append({
                "field": field_name,
                "field_offset": field.get("offset"),
                "identity_domain": identity_domain[entity_type],
                "target_entity_type": entity_type,
                "target_id": index,
                "mapping_status": "TITLE_LOCAL_INDEX_NO_HOST_CROSSWALK",
                "note": "the target row is emitted in this export",
            })
            linked += 1
        # The same three families are also published as producer edges. Each
        # edge is marked with what happened to its own target, so a domain with
        # one resolved and one missing target (the FX idle/move pair) is not
        # reported resolved just because the other edge found its row.
        domain_entity = {identity_domain[entity_type]: entity_type
                         for _, entity_type, _ in VEHICLE_TABLE_REFERENCE_FIELDS}
        for edge in references.get("field_references") or []:
            entity_type = domain_entity.get(edge.get("target_domain"))
            if entity_type is None:
                continue
            index = edge.get("source_value")
            if index in emitted.get(entity_type, set()):
                edge["resolution"] = "resolved_emitted_row"
                continue
            edge["resolution"] = "unresolved_row_not_emitted"
            edge["unresolved_reason"] = (
                f"{entity_type} row {index} was not emitted in this export, so "
                f"this vehicle reference stays a title-local index")
        # Vehicle inventory id/count pairs reach source Ammo rows: the augment
        # publishes one title-local ``CMBS.Ammo`` edge only where the source
        # consumer acts on it (count > 0 and id != 0). Those edges are linked
        # here to the Ammo rows this export emits, and the Ammo row gets the
        # inverse ``referenced_by`` entry. An id with no emitted row keeps its
        # edge in ``field_references`` unchanged and is marked unresolved with
        # the concrete reason; no host availability is consulted.
        for edge in references.get("field_references") or []:
            if edge.get("target_domain") != "CMBS.Ammo":
                continue
            index = edge.get("source_value")
            ammo_row = ammo_rows.get(index)
            if ammo_row is None:
                inventory_unlinked += 1
                edge["resolution"] = "unresolved_row_not_emitted"
                edge["unresolved_reason"] = (
                    f"source Ammo id {index} is not an emitted Ammo "
                    f"source_index in this export (index domain "
                    f"0..{AMMO_COUNT - 1})")
                continue
            edge["resolution"] = "resolved_emitted_row"
            targets.append({
                "field": edge.get("source_field"),
                "field_offset": edge.get("source_offset"),
                "identity_domain": ammo_identity_domain,
                "target_entity_type": AMMO_ENTITY_TYPE,
                "target_id": index,
                "mapping_status": edge.get("mapping_status"),
                "conditional": edge.get("conditional"),
                "note": (
                    "the target Ammo row is emitted in this export at "
                    f"0x{AMMO_BASE_VA:08X} + index*0x{AMMO_STRIDE:X}"),
            })
            ammo_row["source_references"]["referenced_by"].append(
                _vehicle_table_referrer_edge(
                    dict(edge,
                         parent_kind="vehicle_inventory_field",
                         vehicle_source_index=record.get("source_index")),
                    ammo_identity_domain))
            inventory_linked += 1
        references["target_rows"] = targets
        field_references = references.get("field_references") or []
        resolved_domains, unresolved_domains = _reference_domain_resolution(
            field_references, targets)
        references["field_reference_resolution"] = {
            "resolved_domains": resolved_domains,
            "unresolved_domains": unresolved_domains,
            "note": VEHICLE_TABLE_REFERENCE_NOTE,
        }

    return {
        "emitted_table_records": {entity_type: len(indices)
                                  for entity_type, indices in emitted.items()},
        "vehicle_table_edges_resolved": linked,
        "vehicle_table_edges_unresolved": unlinked,
        "vehicle_inventory_ammo_edges_resolved": inventory_linked,
        "vehicle_inventory_ammo_edges_unresolved": inventory_unlinked,
    }


# ==============================================================================
# 9. Station descriptor records (source_station_records integration)
# ==============================================================================
# The descriptor rows reached from the active station slots of the raw vehicle
# rows are read by source_station_records.py. This wiring declares their
# reference envelope and adds the vehicle-side edges the module proved; it reads
# nothing itself and never applies the recorded stage-1 parent copy.
STATION_ENTITY_TYPE = "vehicle_station_descriptor"
STATION_IDENTITY_DOMAIN = "CMBS vehicle station descriptor id"


def _station_referrer_edge(edge: Dict[str, Any],
                           identity_domain: str) -> Dict[str, Any]:
    """Adds the shared referrer keys to one station-slot edge."""
    canonical = dict(edge)
    canonical.setdefault("parent_kind", "vehicle_station_slot")
    if "source_index" in canonical:
        canonical.setdefault("parent_vehicle_index", canonical["source_index"])
    if "source_field" in canonical:
        canonical.setdefault("field", canonical["source_field"])
    if "source_offset" in canonical:
        canonical.setdefault("field_offset", canonical["source_offset"])
    canonical.setdefault("identity_domain", identity_domain)
    return canonical


def _attach_station_descriptor_references(
        field_records: List[Dict[str, Any]],
        station_result: Dict[str, Any]) -> Dict[str, Any]:
    """Declares the descriptor-record envelope and the vehicle station edges.

    Every emitted descriptor keeps the referrers the module proved (owning
    vehicle row, station slot, entry offset and exact key bytes). The inverse
    edges are added only for slots that resolved to an emitted record, so an
    unresolved descriptor id stays a visible title-local key rather than a
    claimed target.
    """
    identity_domain = ((station_result.get("metadata") or {})
                       .get("identity_domains", {})
                       .get("descriptor", {})
                       .get("domain")) or STATION_IDENTITY_DOMAIN
    for record in station_result.get("records") or []:
        referrers = record.get("source_references") or {}
        owner_edges = (referrers.get("owner_edges")
                       if isinstance(referrers, dict) else None)
        record["source_references"] = {
            "identity_domain": identity_domain,
            "target_rows": [],
            "target_rows_note": (
                "no proven outbound reference from this descriptor row is "
                "established; the category-local payload stays a separate "
                "dispatch-dependent reference"),
            "referenced_by": [
                _station_referrer_edge(edge, identity_domain)
                for edge in record.get("referrers") or []],
            "owner_edges": owner_edges,
            "host_crosswalk": "UNRESOLVED",
            "mapping_status": "TITLE_LOCAL_INDEX_NO_HOST_CROSSWALK",
        }

    vehicle_by_index = {
        record.get("source_index"): record for record in field_records
        if record.get("entity_type") == "vehicle"}
    linked = 0
    unresolved = 0
    for reference in station_result.get("references") or []:
        resolution = reference.get("target_resolution")
        if resolution != "emitted_source_record":
            unresolved += 1
            continue
        record = vehicle_by_index.get(reference.get("source_index"))
        if record is None:
            unresolved += 1
            continue
        references = record.get("source_references")
        if not isinstance(references, dict):
            unresolved += 1
            continue
        references.setdefault("target_rows", []).append({
            "field": reference.get("source_field"),
            "field_offset": reference.get("source_offset"),
            "identity_domain": identity_domain,
            "target_entity_type": STATION_ENTITY_TYPE,
            "target_id": reference.get("source_value"),
            "station_slot": reference.get("station_slot"),
            "mapping_status": reference.get("mapping_status"),
            "note": (
                "the active station slot resolved to an emitted descriptor "
                "record; the recorded stage-1 parent copy is not applied to "
                "this raw row"),
        })
        linked += 1

    return {
        "emitted_descriptor_records": len(station_result.get("records") or []),
        "station_edges_resolved": linked,
        "station_edges_unresolved": unresolved,
    }


def _attach_crew_view_references(
        field_records: List[Dict[str, Any]],
        crew_result: Dict[str, Any]) -> Dict[str, Any]:
    """Resolves each crew-view edge against the emitted personnel rows.

    The crew view is the ``+0x04`` consumer window of the same physical team
    row, so the parser is the only layer that knows which personnel rows were
    emitted. For every reachable crew index this pass:

    * marks the view edge resolved exactly when the ``personnel_team`` record
      was emitted, and cross-checks that record's own ``+0x1C`` slot words
      against the slot values the crew module read from the same bytes;
    * marks the crew-definition slice resolved only when the personnel pass
      emitted that ``personnel_soldier_template`` row, and cross-checks its
      ``+0x04`` role key against the key the crew module read;
    * attaches the role-table target of the reached role key.

    It never invents a target row for an unresolved index.
    """
    from source_crew_records import (CREW_DEFINITION_ROLE_OFFSET,
                                     CREW_VIEW_OFFSET_FROM_TEAM_ROW,
                                     CREW_VIEW_SLOT_ARRAY_OFFSET,
                                     CREW_VIEW_SLOT_STRIDE,
                                     ROLE_ENTITY_TYPE as CREW_ROLE_ENTITY_TYPE,
                                     TEAM_VIEW_IDENTITY_DOMAIN)

    role_identity = (((crew_result.get("metadata") or {})
                      .get("identity_domains") or {})
                     .get(CREW_ROLE_ENTITY_TYPE) or {}).get("domain")

    team_by_index = {
        record.get("source_index"): record for record in field_records
        if record.get("entity_type") == PERSONNEL_TEAM_ENTITY_TYPE}
    template_by_index = {
        record.get("source_index"): record for record in field_records
        if record.get("entity_type") == PERSONNEL_TEMPLATE_ENTITY_TYPE}
    role_by_index = {
        record.get("source_index"): record for record in field_records
        if record.get("entity_type") == CREW_ROLE_ENTITY_TYPE}

    crew_templates = 0
    slot_edges = 0
    views_resolved = 0
    views_unresolved = 0
    slot_edges_resolved = 0
    slot_edges_unresolved = 0
    slot_word_mismatches: List[Dict[str, Any]] = []
    role_edges_resolved = 0
    role_edges_unresolved = 0
    role_key_mismatches: List[Dict[str, Any]] = []
    for template in crew_result.get("crew_templates") or []:
        crew_templates += 1
        template_id = template.get("source_crew_template_id")
        team_record = team_by_index.get(template_id)
        if team_record is None:
            views_unresolved += 1
            for edge in template.get("crew_definition_edges") or []:
                slot_edges += 1
                edge["parent_resolution"] = "unresolved_team_row_not_emitted"
                edge["parent_unresolved_reason"] = (
                    "the personnel pass emitted no personnel_team row "
                    f"{template_id}; the crew view stays a visible title-local "
                    "index instead of a claimed target")
        else:
            views_resolved += 1
            try:
                team_raw = bytes.fromhex(team_record.get("raw_bytes") or "")
            except ValueError:
                team_raw = b""
            for edge in template.get("crew_definition_edges") or []:
                slot_edges += 1
                edge["parent_resolution"] = "emitted_source_record"
                edge["target_record"] = f"{PERSONNEL_TEAM_ENTITY_TYPE}[{template_id}]"
                edge["target_raw_va"] = team_record.get("raw_va")
                edge["target_raw_offset"] = team_record.get("raw_offset")
                edge["target_raw_size"] = team_record.get("raw_size")
                edge["parent_unresolved_reason"] = None
                expected = (edge.get("target_id"), edge.get("seat_value"))
                actual = None
                team_offset = (CREW_VIEW_SLOT_ARRAY_OFFSET
                               + edge["slot_index"] * CREW_VIEW_SLOT_STRIDE
                               + CREW_VIEW_OFFSET_FROM_TEAM_ROW)
                try:
                    actual = struct.unpack_from("<2I", team_raw, team_offset)
                except (ValueError, struct.error):
                    actual = None
                if actual != expected:
                    slot_word_mismatches.append({
                        "crew_template_id": template_id,
                        "slot_index": edge.get("slot_index"),
                        "team_row_offset": team_offset,
                        "crew_view_read": list(expected),
                        "emitted_team_row_read": (
                            list(actual) if actual is not None else None),
                    })

        for edge in template.get("crew_definition_edges") or []:
            if edge.get("parent_resolution") != "emitted_source_record":
                continue
            target = template_by_index.get(edge.get("target_id"))
            if target is None:
                edge["resolution"] = "unresolved_crew_definition_row_not_emitted"
                edge["unresolved_reason"] = (
                    "the personnel pass emitted no personnel_soldier_template row "
                    f"{edge.get('target_id')}; the slot stays a visible title-local "
                    "index instead of a claimed target")
                slot_edges_unresolved += 1
            else:
                edge["resolution"] = "emitted_source_record"
                edge["target_record"] = (
                    f"{PERSONNEL_TEMPLATE_ENTITY_TYPE}[{edge['target_id']}]")
                edge["target_slice_va"] = target.get("raw_va")
                edge["target_raw_offset"] = target.get("raw_offset")
                edge["target_raw_size"] = target.get("raw_size")
                edge["unresolved_reason"] = None
                slot_edges_resolved += 1
                if edge.get("role_index") is not None:
                    try:
                        raw = bytes.fromhex(target.get("raw_bytes") or "")
                        actual_role = struct.unpack_from(
                            "<I", raw, CREW_DEFINITION_ROLE_OFFSET)[0]
                    except (ValueError, struct.error):
                        actual_role = None
                    if actual_role != edge["role_index"]:
                        role_key_mismatches.append({
                            "crew_template_id": template_id,
                            "slot_index": edge.get("slot_index"),
                            "crew_definition_row": edge.get("target_id"),
                            "crew_view_role_index": edge["role_index"],
                            "emitted_row_role_index": actual_role,
                        })
        for edge in template.get("crew_definition_edges") or []:
            if edge.get("parent_resolution") != "emitted_source_record":
                continue
            role_index = edge.get("role_index")
            if role_index is None:
                edge["role_target"] = {
                    "resolution": "unresolved_role_key",
                    "unresolved_reason": edge.get("role_reason"),
                }
                role_edges_unresolved += 1
                continue
            role_record = role_by_index.get(role_index)
            if role_record is None:
                edge["role_target"] = {
                    "target_entity_type": CREW_ROLE_ENTITY_TYPE,
                    "identity_domain": role_identity,
                    "target_id": role_index,
                    "resolution": "unresolved_role_row_not_emitted",
                    "unresolved_reason": (
                        "the crew source pass emitted no crew_role_definition row "
                        f"{role_index}; the role key stays title-local"),
                }
                role_edges_unresolved += 1
                continue
            edge["role_target"] = {
                "target_entity_type": CREW_ROLE_ENTITY_TYPE,
                "identity_domain": role_identity,
                "target_id": role_index,
                "resolution": "emitted_source_record",
                "target_record": f"{CREW_ROLE_ENTITY_TYPE}[{role_index}]",
                "target_raw_va": role_record.get("raw_va"),
                "target_raw_offset": role_record.get("raw_offset"),
                "target_raw_size": role_record.get("raw_size"),
                "unresolved_reason": None,
            }
            role_edges_resolved += 1

    return {
        "identity_domain": TEAM_VIEW_IDENTITY_DOMAIN,
        "crew_view_records": crew_templates,
        "crew_view_references_resolved": views_resolved,
        "crew_view_references_unresolved": views_unresolved,
        "crew_slot_edges": slot_edges,
        "crew_slot_edges_resolved": slot_edges_resolved,
        "crew_slot_edges_unresolved": slot_edges_unresolved,
        "slot_word_mismatches": slot_word_mismatches,
        "slot_word_mismatch_count": len(slot_word_mismatches),
        "role_edges_resolved": role_edges_resolved,
        "role_edges_unresolved": role_edges_unresolved,
        "role_key_mismatches": role_key_mismatches,
        "role_key_mismatch_count": len(role_key_mismatches),
    }


def _refresh_vehicle_reference_resolution(
        field_records: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Recomputes each vehicle row's resolution summary from its real edges.

    The vehicle source-field augment publishes its unresolved title-local
    targets before any table row exists. The parser is the only layer that
    knows which rows were emitted, so ``field_reference_resolution`` is
    recomputed here from the edges that were actually linked: a domain is
    reported resolved exactly when a ``target_rows`` entry names it, never
    because a value happens to look resolvable. No separate closure state is
    kept -- ``target_rows`` and ``referenced_by`` are the state.
    """
    rows = 0
    resolved_seen: set = set()
    pending_seen: set = set()
    for record in field_records:
        if record.get("entity_type") != "vehicle":
            continue
        references = record.get("source_references")
        if not isinstance(references, dict):
            continue
        field_references = references.get("field_references") or []
        referenced_domains = {edge.get("target_domain")
                              for edge in field_references
                              if edge.get("target_domain")}
        resolved, unresolved = _reference_domain_resolution(
            field_references, references.get("target_rows") or [])
        references["field_reference_resolution"] = {
            "resolved_domains": resolved,
            "unresolved_domains": unresolved,
            "referenced_domains": sorted(referenced_domains),
            "note": VEHICLE_TABLE_REFERENCE_NOTE,
        }
        resolved_seen |= set(resolved)
        pending_seen |= set(unresolved)
        rows += 1

    return {
        "vehicle_rows": rows,
        "resolved_domains_seen": sorted(resolved_seen),
        "unresolved_domains_seen": sorted(pending_seen),
    }


# ==============================================================================
# Main Pipeline & CLI
# ==============================================================================

class SourceParseError(Exception):
    """The source inputs do not satisfy the extractor's declared contract."""


def _validate_source_shape(names_dict: List[Dict[str, Any]],
                           norm_formations: List[Dict[str, Any]],
                           norm_vehicles: List[Dict[str, Any]],
                           nations: List[Dict[str, Any]],
                           field_records: List[Dict[str, Any]]
                           ) -> Dict[str, Any]:
    """Applies general input-range and per-record byte-accounting guards.

    These are structural checks over the entire input (contiguous source-index
    runs, file-backed records, decoded+unknown == raw_size), not sample values:
    a run is never accepted or rejected because a particular row happens to hold
    a memorized token or name.
    """
    errors: List[str] = []

    def check_index_run(label: str, values: List[Any],
                        expected_count: int, first: int) -> None:
        if len(values) != expected_count:
            errors.append(
                f"{label}: {len(values)} records, expected {expected_count}")
        expected = list(range(first, first + len(values)))
        if values != expected:
            errors.append(
                f"{label}: source indices are not the contiguous range "
                f"{first}..{first + len(values) - 1}")

    check_index_run("formation", [r.get("id") for r in norm_formations],
                    FORMATION_VALID_COUNT, 1)
    check_index_run("vehicle", [r.get("id") for r in norm_vehicles],
                    VEHICLE_COUNT, 0)
    check_index_run("nation", [r.get("nation_index") for r in nations],
                    NATION_COUNT, 0)
    check_index_run("Name dictionary",
                    [r.get("source_index") for r in names_dict],
                    len(names_dict), 0)

    record_bytes = 0
    decoded_bytes = 0
    unknown_bytes = 0
    overlap_bytes = 0
    entity_type_counts: Dict[str, int] = {}
    identity: Dict[str, set] = {"source_title": set(), "source_version": set()}
    for position, record in enumerate(field_records):
        entity_type = record.get("entity_type")
        source_index = record.get("source_index")
        label = f"source-field record {position} ({entity_type}[{source_index}])"
        identity["source_title"].add(record.get("source_title"))
        identity["source_version"].add(record.get("source_version"))
        if not isinstance(entity_type, str) or type(source_index) is not int:
            errors.append(f"{label}: entity_type/source_index are not a typed identity")
            continue
        raw_size = record.get("raw_size")
        raw_hex = record.get("raw_bytes")
        if (type(raw_size) is not int or not isinstance(raw_hex, str)
                or raw_size * 2 != len(raw_hex)):
            errors.append(f"{label}: raw_size does not match the raw_bytes payload")
            continue
        if type(record.get("raw_offset")) is not int:
            errors.append(f"{label}: raw_offset is not a file-backed offset")
        accounting = record.get("byte_accounting") or {}
        if accounting.get("record_bytes") != raw_size:
            errors.append(f"{label}: byte_accounting.record_bytes != raw_size")
        decoded = accounting.get("decoded_bytes")
        unknown = accounting.get("unknown_bytes")
        if (type(decoded) is not int or type(unknown) is not int
                or decoded + unknown != raw_size):
            errors.append(f"{label}: decoded_bytes + unknown_bytes != raw_size")
        record_bytes += raw_size
        decoded_bytes += decoded if type(decoded) is int else 0
        unknown_bytes += unknown if type(unknown) is int else 0
        overlap = accounting.get("overlap_bytes")
        overlap_bytes += overlap if type(overlap) is int else 0
        entity_type_counts[entity_type] = entity_type_counts.get(entity_type, 0) + 1

    if identity["source_title"] != {SOURCE_TITLE}:
        errors.append(
            f"source-field records declare source_title {sorted(map(str, identity['source_title']))}, "
            f"expected {SOURCE_TITLE!r}")
    # A release string is never an acceptance criterion: the records may carry
    # any historical label, and their layout was already checked above.

    if errors:
        raise SourceParseError(
            "source shape validation failed: " + "; ".join(errors[:8]))
    return {
        "formation_records": len(norm_formations),
        "vehicle_records": len(norm_vehicles),
        "nation_records": len(nations),
        "dictionary_records": len(names_dict),
        "source_field_records": len(field_records),
        "source_field_entity_type_counts": dict(sorted(entity_type_counts.items())),
        "raw_bytes_total": record_bytes,
        "decoded_bytes_total": decoded_bytes,
        "unknown_bytes_total": unknown_bytes,
        "overlap_bytes_total": overlap_bytes,
    }


def parse_cmbs_sources(exe_path: Any, strings_path: Any, *,
                       skip_personnel: bool = False,
                       validate: bool = True) -> Dict[str, Any]:
    """Single source parse shared by the parser CLI, the importer and the generator.

    One MiniPE read and one strings-file parse feed the raw/normalized records
    and the lossless source-field document (with the PE personnel reference
    closure embedded), so a caller never runs a second extractor or stitches
    separate CLIs together. ``validate`` applies the general shape/accounting
    guards; it is not a version check and does not assert sample values.
    """
    pe = MiniPE(str(exe_path))
    names_dict, name_source_section = _extract_name_dictionary_and_section(
        str(strings_path))

    field_records: List[Dict[str, Any]] = []
    raw_formations, norm_formations = extract_formations(pe, names_dict, field_records)
    raw_vehicles, norm_vehicles = extract_vehicles(pe, names_dict, field_records)
    raw_nations, nations = extract_nations(pe, names_dict, field_records)
    pool_records = _extract_type_tag_3_variant_pools(pe, field_records)
    ammo_slot_parents: Dict[int, List[Dict[str, Any]]] = {}
    primary_records = _extract_primary_source_records(
        pe, field_records, ammo_slot_parents)
    ammo_counts = _extract_ammo_domain_source_records(
        pe, field_records, names=names_dict,
        primary_ammo_slot_parents=ammo_slot_parents)

    personnel_records: List[Dict[str, Any]] = []
    personnel_closure: Optional[Dict[str, Any]] = None
    # Station descriptors reached from the active station slots of the same raw
    # vehicle rows: same owner, same read discipline, referenced ids only.
    # This runs BEFORE the personnel pass so the class-2/3 payload demands the
    # station module proves (smallarm/support table ids) can be merged into the
    # same canonical personnel_smallarm / personnel_support_table_row rows the
    # D40/D38 paths emit -- one row per (entity_type, source_index), both
    # parent sets kept, no second read.
    from source_station_records import (
        extract_records as extract_station_records,
        parameter_demand as station_parameter_demand,
    )
    station_result = extract_station_records(pe, raw_vehicles)
    station_demand = station_parameter_demand(station_result)

    crew_result: Optional[Dict[str, Any]] = None
    crew_link: Optional[Dict[str, Any]] = None
    if not skip_personnel:
        # Crew views are the +0x04 consumer windows of the team rows the active
        # tag-4 formation leaves name. The module reads those same team rows and
        # the crew-definition role keys, and hands the team reachability
        # extension to the personnel pass below; it emits role rows only, never
        # a second 0x54 family.
        from source_crew_records import extract_records as extract_crew_records
        crew_result = extract_crew_records(pe, raw_formations, norm_formations)
        personnel_records, personnel_closure = _extract_personnel_source_records(
            pe, norm_formations, field_records,
            crew_team_parents=crew_result["team_parents"],
            names=names_dict,
            station_parameter_demand=station_demand)
        field_records.extend(crew_result["records"])
        crew_link = _attach_crew_view_references(field_records, crew_result)

    # Vehicle-referenced source tables: the module reads only the indices the
    # raw vehicle rows name, and the shared envelope/edge wiring below is the
    # only place those records meet the rest of the export.
    from source_vehicle_tables import extract_records as extract_vehicle_tables
    vehicle_tables = extract_vehicle_tables(pe, raw_vehicles)
    field_records.extend(vehicle_tables["records"])
    vehicle_table_link = _attach_vehicle_table_references(
        field_records, vehicle_tables["records"], vehicle_tables["metadata"])

    field_records.extend(station_result["records"])
    station_link = _attach_station_descriptor_references(
        field_records, station_result)
    vehicle_reference_state = _refresh_vehicle_reference_resolution(field_records)

    shape: Optional[Dict[str, Any]] = None
    if validate:
        shape = _validate_source_shape(
            names_dict, norm_formations, norm_vehicles, nations, field_records)
        shape["vehicle_table_link"] = vehicle_table_link
        shape["station_descriptor_link"] = station_link
        shape["vehicle_reference_state"] = vehicle_reference_state
        shape["crew_view_link"] = crew_link

    # The canonical order is applied once, here: callers receive records that
    # are already in the declared domain/source-index order.
    field_records[:] = order_source_field_records(field_records)
    source_fields_document = build_source_fields_document_with_text(
        pe, field_records, [name_source_section],
        personnel_reference_closure=personnel_closure)
    source_fields_document["row_layouts"].update(vehicle_tables["row_layouts"])
    source_fields_document["row_layouts"].update(station_result["row_layouts"])
    if crew_result is not None:
        source_fields_document["row_layouts"].update(crew_result["row_layouts"])
        source_fields_document["crew_view_source"] = {
            "metadata": crew_result["metadata"],
            "references": crew_result["references"],
            "crew_templates": crew_result["crew_templates"],
            "crew_definition_rows": crew_result["crew_definition_rows"],
            "crew_slot_roles": crew_result["crew_slot_roles"],
            "reachable_template_ids": crew_result["reachable_template_ids"],
            "unresolved_template_ids": crew_result["unresolved_template_ids"],
            "link": crew_link,
        }
    source_fields_document["vehicle_table_source"] = vehicle_tables["metadata"]
    source_fields_document["vehicle_station_source"] = {
        "metadata": station_result["metadata"],
        "references": station_result["references"],
        "reachable_descriptor_ids": station_result["reachable_descriptor_ids"],
        "unresolved_descriptor_ids": station_result["unresolved_descriptor_ids"],
        "station_private_descriptors":
            station_result.get("station_private_descriptors"),
        "station_private_descriptor_refs":
            station_result.get("station_private_descriptor_refs"),
    }

    return {
        "pe": pe,
        "exe_path": str(exe_path),
        "strings_path": str(strings_path),
        "source_title": SOURCE_TITLE,
        "source_version": SOURCE_SPEC_VERSION,
        "names": names_dict,
        "name_source_section": name_source_section,
        "raw_formations": raw_formations,
        "formations": norm_formations,
        "raw_vehicles": raw_vehicles,
        "vehicles": norm_vehicles,
        "raw_nations": raw_nations,
        "nations": nations,
        "pool_records": pool_records,
        "primary_records": primary_records,
        "ammo_counts": ammo_counts,
        "vehicle_table_records": vehicle_tables["records"],
        "vehicle_table_source": vehicle_tables["metadata"],
        "vehicle_table_link": vehicle_table_link,
        "station_descriptor_records": station_result["records"],
        "vehicle_station_source": station_result["metadata"],
        "vehicle_station_references": station_result["references"],
        "station_private_descriptors": station_result.get(
            "station_private_descriptors"),
        "station_private_descriptor_refs": station_result.get(
            "station_private_descriptor_refs"),
        "station_descriptor_link": station_link,
        "personnel_records": personnel_records,
        "personnel_closure": personnel_closure,
        "crew_role_records": (crew_result["records"]
                              if crew_result is not None else []),
        "crew_view_source": (crew_result["metadata"]
                             if crew_result is not None else None),
        "crew_view_references": (crew_result["references"]
                                 if crew_result is not None else []),
        "crew_view_link": crew_link,
        "crew_reachable_template_ids": (
            crew_result["reachable_template_ids"] if crew_result is not None else []),
        "crew_unresolved_template_ids": (
            crew_result["unresolved_template_ids"] if crew_result is not None else []),
        "field_records": field_records,
        "source_fields_document": source_fields_document,
        "validation": shape,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="CMX2 All-in-One Mod Forensic Parser for CMBS",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter
    )
    parser.add_argument("--title", type=str, default="cmbs",
                        help="Target title (default: cmbs)")
    parser.add_argument("--exe", type=str, default=None,
                        help="Path to cmbs_unpacked.exe or CM Black Sea.exe")
    parser.add_argument("--strings", type=str, default=None,
                        help="Path to CMBS_strings.txt")
    parser.add_argument("--output-dir", type=str, default=None,
                        help="Optional directory to write parsed raw/normalized JSON")
    parser.add_argument("--dry-run", action="store_true",
                        help="Analyze and print statistics without writing files to disk")
    parser.add_argument("--skip-personnel", action="store_true",
                        help=("Skip the G06 personnel-chain source records (squad/team/"
                              "soldier-template/profile/definition/smallarm PE reads)"))
    parser.add_argument("--verbose", action="store_true",
                        help="Enable verbose extraction logging")

    args = parser.parse_args()

    script_path = Path(__file__).resolve()
    aio_dir = script_path.parent.parent
    workspace_dir = aio_dir.parent

    # Resolve EXE
    exe_candidates = [
        Path(args.exe) if args.exe else None,
        workspace_dir / "cmbs_unpacked.exe",
        aio_dir / "cmbs_unpacked.exe",
        Path("cmbs_unpacked.exe")
    ]
    exe_path = next((c for c in exe_candidates if c and c.exists()), None)
    if not exe_path:
        print("ERROR: Could not locate cmbs_unpacked.exe", file=sys.stderr)
        return 1

    # Resolve Strings
    strings_candidates = [
        Path(args.strings) if args.strings else None,
        workspace_dir / "analysis" / "extracted_strings" / "CMBS_strings.txt",
        aio_dir / "analysis" / "extracted_strings" / "CMBS_strings.txt",
        workspace_dir / "analysis" / "cmbs_strings.txt",
        Path("analysis/extracted_strings/CMBS_strings.txt")
    ]
    strings_path = next((c for c in strings_candidates if c and c.exists()), None)
    if not strings_path:
        print("ERROR: Could not locate CMBS_strings.txt", file=sys.stderr)
        return 1

    print(f"=== CMX2 CMBS Forensic Parser ===")
    print(f"Source identity: {SOURCE_TITLE} (declared title; release label "
          f"{SOURCE_SPEC_VERSION!r} is a placeholder, binary version detection NOT performed)")
    print(f"EXE target:     {exe_path}")
    print(f"Strings target: {strings_path}")
    print(f"Dry run mode:   {args.dry_run}")
    print("=" * 36)

    try:
        result = parse_cmbs_sources(
            exe_path, strings_path, skip_personnel=args.skip_personnel)
    except (SourceParseError, ValueError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    pe = result["pe"]
    field_records = result["field_records"]
    ammo_counts = result["ammo_counts"]
    personnel_closure = result["personnel_closure"]
    print(f"\n[1/4] Parsed PE executable: ImageBase 0x{pe.image_base:08X}, "
          f"sections {len(pe.sections)}")
    for sec in pe.sections:
        if args.verbose:
            print(f"    {sec}")
    print(f"\n[2/4] Extracted {len(result['names'])} Name dictionary entries "
          f"(indices 0..{len(result['names']) - 1})")
    print(f"\n[3/4] Extracted {len(result['raw_formations'])} raw formation "
          f"sourcerecords / {len(result['formations'])} normalized records "
          f"(VA 0x{FORMATION_BASE_VA:08X}, stride 0x{FORMATION_STRIDE:X}, "
          f"count {FORMATION_VALID_COUNT})")
    print(f"\n[4/4] Extracted {len(result['raw_vehicles'])} raw vehicle "
          f"sourcerecords / {len(result['vehicles'])} normalized records "
          f"(VA 0x{VEHICLE_BASE_VA:08X}, stride 0x{VEHICLE_STRIDE:X}, "
          f"count {VEHICLE_COUNT})")
    print(f"\n[Extracted] {len(result['nations'])} Nations:")
    for n in result["nations"]:
        print(f"  [{n['nation_index']}] {n['side_name']} - {n['name']} "
              f"(code: {n['resource_code']}, VA: {n['raw_va']})")
    print(f"  Retained {len(result['raw_nations'])} full nation raw records")
    print(f"\n[Extracted] {len(result['pool_records'])} {POOL_ENTITY_TYPE} "
          f"source-field records (VA 0x{TEMPLATE_BASE_VA:08X}, "
          f"stride 0x{TEMPLATE_STRIDE:X}, observed window "
          f"0..{TEMPLATE_COUNT - 1}, native capacity UNKNOWN)")
    print(f"\n[Extracted] {len(result['primary_records'])} "
          f"{PRIMARY_ENTITY_TYPE} source-field records (VA "
          f"0x{PRIMARY_BASE_VA:08X}, stride 0x{PRIMARY_STRIDE:X}, native "
          f"key-reader index domain 0..{PRIMARY_COUNT - 1}, capacity UNKNOWN)")
    print(f"  Ammo domain (VA 0x{AMMO_BASE_VA:08X}, stride 0x{AMMO_STRIDE:X}, "
          f"replacement-helper index domain 0..{AMMO_COUNT - 1}): "
          f"{ammo_counts[AMMO_ENTITY_TYPE]} ammo, "
          f"{ammo_counts[AMMO_DESCRIPTOR_ENTITY_TYPE]} descriptor, "
          f"{ammo_counts[AMMO_SUBVIEW_ENTITY_TYPE]} descriptor subview, "
          f"{ammo_counts[AMMO_EFFECT_ENTITY_TYPE]} effect view, "
          f"{ammo_counts[AMMO_CLASS38_ENTITY_TYPE]} class38, "
          f"{ammo_counts[AMMO_SECONDARY_ENTITY_TYPE]} secondary "
          f"referenced-index records")
    if args.skip_personnel:
        print("\n[Extracted] G06 personnel chain skipped (--skip-personnel)")
    else:
        counts = personnel_closure["domain_counts"]
        boundary = personnel_closure["appearance_support_boundary"]
        print(f"\n[Extracted] G06 personnel chain from PE reads: "
              f"{len(result['personnel_records'])} source-field records "
              f"(squads={counts['type_tag_5_squad_rows']}, "
              f"teams={counts['type_tag_6_team_rows']}, "
              f"soldier_templates={counts['soldier_template_rows']}, "
              f"profiles={counts['profile_definition_rows']}, "
              f"def38={counts['weapon_definition_38_windows']}, "
              f"def40={counts['weapon_definition_40_windows']}, "
              f"smallarms={counts['smallarm_rows']}, "
              f"pools_walked={counts['type_tag_3_pool_rows_walked']})")
        print(f"  Appearance/support modules: "
              f"appearance={sum(counts['appearance_records_by_entity_type'].values())} "
              f"{counts['appearance_records_by_entity_type']}, "
              f"support={sum(counts['support_records_by_entity_type'].values())} "
              f"{counts['support_records_by_entity_type']}; "
              f"read_failures appearance={boundary['appearance_read_failure_count']} "
              f"support={boundary['support_read_failure_count']}, "
              f"unread/metadata appearance={boundary['appearance_unread_metadata_count']} "
              f"support={boundary['support_unread_metadata_count']}, "
              f"unresolved refs appearance="
              f"{boundary['appearance_unresolved_reference_count']} "
              f"support={boundary['support_unresolved_reference_count']}, "
              f"dependency read_failures="
              f"{boundary['personnel_dependency_read_failure_count']}, "
              f"packet requests="
              f"{boundary['personnel_dependency_packet_entry_total']} "
              f"(identity_unresolved="
              f"{boundary['personnel_dependency_packet_identity_unresolved']}, "
              f"final_conditional="
              f"{boundary['personnel_dependency_packet_final_conditional']}, "
              f"unresolved_nonconditional="
              f"{boundary['personnel_dependency_packet_unresolved_excluding_conditional']}), "
              f"d38 support unresolved="
              f"{boundary['personnel_dependency_support_unresolved_reference_count']}")
        print(f"  Personnel reference closure: {personnel_closure['edge_count']} "
              f"formation edges, "
              f"{len(personnel_closure['unresolved_source_references'])} unresolved "
              f"references -> {personnel_closure['status']}")
    print(f"  Accounted {len(field_records)} source-field records in total")

    if args.output_dir and not args.dry_run:
        out_dir = Path(args.output_dir).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        for name, document in (
                ("cmbs_formations.json", result["formations"]),
                ("cmbs_vehicles.json", result["vehicles"]),
                ("cmbs_names.json", result["names"]),
                ("cmbs_nations.json", result["nations"]),
                ("cmbs_source_fields.json", result["source_fields_document"])):
            with open(out_dir / name, "w", encoding="utf-8") as f:
                json.dump(document, f, indent=2, ensure_ascii=False)
        print(f"\nSaved JSON outputs to {out_dir}")
        print(f"  Source-field artifact: {out_dir / 'cmbs_source_fields.json'} "
              f"({len(field_records)} records; "
              f"{result['validation']['source_field_entity_type_counts']})")

    print("\n=== CMBS Parse Completed Successfully ===")
    return 0


if __name__ == "__main__":
    sys.exit(main())
