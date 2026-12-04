#!/usr/bin/env python3
"""Inspect or construct an explicit CMSF2 0x18 SoldierTemplate record.

Wave55 captures establish the reader-relative layout as a leading indexed
DWORD followed by the 20-byte consumer payload. This does not establish a
physical allocation origin or make this a host table allocator/runtime-ready
conversion. Target-domain values are explicit except for reviewed native role
reuse bindings; no other source identifier is silently reused as a host ID.
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SOURCE_CAPTURE = ROOT / "analysis/porting_wave55_native_cmbs.json"
DEFAULT_HOST_CAPTURE = ROOT / "analysis/porting_wave55_native_cmsf2.json"
DEFAULT_PERSONNEL = ROOT / "db/derived/infantry/cmbs_personnel_equipment_wave55.json"
DEFAULT_OUTPUT = ROOT / "db/derived/infantry/cmbs_soldier_template259_wave59.json"
DEFAULT_NATIVE_ROLE_BINDINGS = ROOT / "db/identity/cmbs_common_personnel_roles.json"

SOURCE_INDEX = 259
SOURCE_ROW_BASE = 0x00C41D14
HOST_ROW_BASE = 0x00C52D84
ROW_STRIDE = 0x18
CONSUMED_PAYLOAD_BYTES = 0x14
ROW_FIELDS = {
    "wirekey_dword": 0x00,
    "index_0x6c_domain": 0x04,
    "profile_definition_index": 0x08,
    "d38_index": 0x0C,
    "d40_index": 0x10,
}


def _load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected a JSON object: {path}")
    return value


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _captured_role_row(capture: dict[str, Any], index: int, *, source: bool) -> dict[str, Any]:
    table = capture.get("template_index_0x6c_domain_consumer_rows")
    entries = table.get("entries", []) if isinstance(table, dict) else []
    matches = [(ordinal, row) for ordinal, row in enumerate(entries)
               if isinstance(row, dict) and row.get("index_unsigned", row.get("index")) == index]
    if len(matches) != 1:
        raise ValueError(f"role index {index} is not uniquely present in the captured 0x6C consumer rows")
    ordinal, row = matches[0]
    if row.get("status") != "captured" or row.get("index") != index:
        raise ValueError(f"role index {index} capture identity is incomplete or inconsistent")
    raw = bytes.fromhex(row.get("raw_hex", ""))
    if len(raw) != 108:
        raise ValueError(f"role index {index} consumer view is not the captured 108-byte window")
    if source and SOURCE_INDEX not in row.get("referenced_by_template_reader_indices", []):
        raise ValueError(f"source role index {index} is not referenced by SoldierTemplate 259")
    return {**row, "_capture_entry_ordinal": ordinal}


def _resolve_native_role_binding(
    source_capture: dict[str, Any],
    host_capture: dict[str, Any],
    source_role_index: int,
    native_role_bindings: dict[str, Any] | None,
) -> dict[str, Any] | None:
    if native_role_bindings is None:
        native_role_bindings = _load(DEFAULT_NATIVE_ROLE_BINDINGS)
    if (native_role_bindings.get("schema") != "aio.cmx2.common-personnel-roles.v1"
            or native_role_bindings.get("source_title") != "CMBS"
            or native_role_bindings.get("target_title") != "CMSF2"):
        raise ValueError("native personnel role bindings are not the reviewed CMBS-to-CMSF2 catalog")
    bindings = native_role_bindings.get("bindings", {}).get("soldier_class_0x6c", [])
    matches = [row for row in bindings if isinstance(row, dict)
               and row.get("source_index") == source_role_index]
    if not matches:
        return None
    if len(matches) != 1:
        raise ValueError(f"source role index {source_role_index} has multiple native target bindings")
    binding = matches[0]
    host_index = binding.get("host_index")
    if (binding.get("binding_kind") != "native_host_reuse"
            or type(host_index) is not int or not 0 <= host_index <= 0xFFFFFFFF):
        raise ValueError("native role binding is not a single explicit host-row reuse")

    source_row = _captured_role_row(source_capture, source_role_index, source=True)
    host_row = _captured_role_row(host_capture, host_index, source=False)
    source_raw = bytes.fromhex(source_row["raw_hex"])
    host_raw = bytes.fromhex(host_row["raw_hex"])
    source_name_index = binding.get("source_name_index")
    host_name_index = binding.get("host_name_index")
    if (type(source_name_index) is not int or type(host_name_index) is not int
            or _u32(source_raw, 0) != source_name_index
            or _u32(host_raw, 0) != host_name_index):
        raise ValueError("native role binding Name fields disagree with the captured source/host rows")
    return {
        "field": "index_0x6c_domain",
        "offset_bytes": ROW_FIELDS["index_0x6c_domain"],
        "source_value": source_role_index,
        "target_value": host_index,
        "binding_kind": binding["binding_kind"],
        "binding_ref": "db/identity/cmbs_common_personnel_roles.json#/bindings/soldier_class_0x6c/0",
        "source_capture_ref": f"analysis/porting_wave55_native_cmbs.json#/template_index_0x6c_domain_consumer_rows/entries/{source_row['_capture_entry_ordinal']}",
        "host_capture_ref": f"analysis/porting_wave55_native_cmsf2.json#/template_index_0x6c_domain_consumer_rows/entries/{host_row['_capture_entry_ordinal']}",
        "source_name_index": source_name_index,
        "host_name_index": host_name_index,
        "status": "VERIFIED_SINGLE_FIELD_NATIVE_HOST_REUSE",
    }


def _indexed_record(scan: dict[str, Any], *, base: int, index: int) -> tuple[bytes, bytes, int]:
    """Return (record24, consumer_window24, address) from contiguous reader captures."""
    if (scan.get("base", "").lower().removeprefix("0x") != f"{base:08x}"
            or scan.get("row_stride_bytes") != ROW_STRIDE
            or scan.get("indexed_window_read_bytes") != ROW_STRIDE):
        raise ValueError("template reader scan geometry changed")
    end = int(scan.get("scan_end_exclusive", "0"), 16)
    entries = scan.get("entries", [])
    count = (end - base) // ROW_STRIDE if end >= base else -1
    if (end - base) % ROW_STRIDE or count != len(entries) or not 0 <= index < count:
        raise ValueError("template reader scan count does not match its native span")

    previous_tail: bytes | None = None
    selected: tuple[bytes, bytes, int] | None = None
    for expected_index, row in enumerate(entries):
        if not isinstance(row, dict) or row.get("native_index") != expected_index:
            raise ValueError("template reader indices are not contiguous")
        address = base + expected_index * ROW_STRIDE
        if int(row.get("row_address", "0"), 16) != address:
            raise ValueError("template reader row address is not contiguous")
        window = bytes.fromhex(row.get("indexed_window_hex", ""))
        if len(window) != ROW_STRIDE:
            raise ValueError("template reader indexed window is not 24 bytes")
        if expected_index == 0:
            preceding = scan.get("_preceding_dword")
        else:
            preceding = previous_tail
        if not isinstance(preceding, bytes) or len(preceding) != 4:
            raise ValueError("template reader preceding indexed DWORD is unavailable")
        if _u32(preceding, 0) != expected_index:
            raise ValueError("captured preceding DWORD disagrees with the reader index")
        if expected_index == index:
            record = preceding + window[:CONSUMED_PAYLOAD_BYTES]
            selected = (record, window, address)
        previous_tail = window[CONSUMED_PAYLOAD_BYTES:]
    if selected is None:
        raise ValueError("requested template index is outside the captured reader span")
    return selected


def _capture_indexed_record(capture: dict[str, Any], *, base: int, index: int) -> tuple[bytes, bytes, int]:
    scan = capture.get("native_template_wirekey_reader_scan", {})
    if not isinstance(scan, dict):
        raise ValueError("template reader scan is unavailable")
    scan = dict(scan)
    preceding_capture = capture.get("template_index0_preceding_dword_read", {})
    preceding_rows = preceding_capture.get("entries", []) if isinstance(preceding_capture, dict) else []
    preceding_matches = [row for row in preceding_rows if isinstance(row, dict)
                         and int(row.get("address", "0"), 16) == base - 4]
    if len(preceding_matches) != 1:
        raise ValueError("template index0 preceding DWORD is not uniquely captured")
    preceding = bytes.fromhex(preceding_matches[0].get("raw_hex", ""))
    if len(preceding) != 4:
        raise ValueError("template index0 preceding DWORD is not four bytes")
    scan["_preceding_dword"] = preceding
    return _indexed_record(scan, base=base, index=index)


def build_host_indexed_template_record(
    host_capture: dict[str, Any], *, target_index: int, target_payload: bytes,
) -> bytes:
    """Serialize an explicit index and payload; this does not allocate a host row."""
    if host_capture.get("program") != "CM Shock Force 2.exe":
        raise ValueError("target capture is not the CMSF2 host program")
    if type(target_index) is not int or not 0 <= target_index <= 0xFFFFFFFF:
        raise ValueError("target_index must be an explicit unsigned 32-bit integer")
    if not isinstance(target_payload, bytes) or len(target_payload) != CONSUMED_PAYLOAD_BYTES:
        raise ValueError("target_payload must contain exactly 20 bytes")
    # Validate the captured host reader-domain prefix/payload layout before
    # serializing a candidate. This does not establish availability of a slot.
    _capture_indexed_record(host_capture, base=HOST_ROW_BASE, index=0)
    return struct.pack("<I", target_index) + target_payload


def _source_template_inputs(source_capture: dict[str, Any], personnel: dict[str, Any]) -> dict[str, Any]:
    if source_capture.get("program") != "cmbs_unpacked.exe":
        raise ValueError("source capture is not the analyzed CMBS program")
    if personnel.get("source_title") != "CMBS":
        raise ValueError("personnel projection is not CMBS")

    projection_rows = [row for row in personnel.get("rows", [])
                       if isinstance(row, dict) and row.get("source_template_id") == SOURCE_INDEX]
    if len(projection_rows) != 1:
        raise ValueError("expected one source template 259 projection row")
    projection = projection_rows[0]
    if projection.get("source_template_address") != "0x00C43560":
        raise ValueError("template 259 normalized address changed; re-check the +4 coordinate")

    expected_address = SOURCE_ROW_BASE + SOURCE_INDEX * ROW_STRIDE
    record, raw, row_address = _capture_indexed_record(
        source_capture, base=SOURCE_ROW_BASE, index=SOURCE_INDEX)
    if row_address != expected_address:
        raise ValueError("source template index-to-row address changed")
    entry = source_capture["native_template_wirekey_reader_scan"]["entries"][SOURCE_INDEX]
    if (entry.get("d38_index_u32") != projection.get("source_d38_id")
            or entry.get("d40_index_u32") != projection.get("source_d40_id")):
        raise ValueError("source reader row and normalized template projection disagree")

    # The projection's source address is the row's +4 coordinate, not row start.
    if int(projection["source_template_address"], 16) != expected_address + 4:
        raise ValueError("normalized template pointer no longer equals indexed row +4")

    source_profile_index = _u32(raw, ROW_FIELDS["profile_definition_index"])
    profile_capture = source_capture.get("source_profile_definition_fallback_rows", {})
    profile_rows = profile_capture.get("entries", [])
    profile_matches = [row for row in profile_rows if isinstance(row, dict)
                       and row.get("index") == source_profile_index]
    if len(profile_matches) != 1:
        raise ValueError("source profile definition row is not captured in fallback rows 0..4")
    profile_row = profile_matches[0]
    profile_raw = bytes.fromhex(profile_row.get("raw_hex", ""))
    if (int(profile_row.get("address", "0"), 16) != 0x00B62870 + source_profile_index * 0x3C4
            or profile_capture.get("stride_bytes") != 0x3C4
            or len(profile_raw) != 0x3C4):
        raise ValueError("source profile row geometry changed")

    return {
        "projection": projection,
        "native_index": SOURCE_INDEX,
        "row_address": expected_address,
        "row_bytes": raw,
        "record_address": expected_address - 4,
        "record_bytes": record,
        "record_prefix_dword": _u32(record, 0),
        "profile_index": source_profile_index,
        "role_index": _u32(raw, ROW_FIELDS["index_0x6c_domain"]),
        "profile_row_address": int(profile_row["address"], 16),
        "profile_row_bytes": profile_raw,
    }


def build_target_template_payload(
    source_capture: dict[str, Any],
    host_capture: dict[str, Any],
    personnel: dict[str, Any],
    *,
    target_wirekey_u16: int,
    target_index_0x6c_domain: int | None = None,
    target_profile_definition_index: int,
    target_d38_index: int,
    target_d40_index: int,
    target_native_indexed_window_index: int | None = None,
    native_role_bindings: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Construct the 20-byte payload covered by the five observed field reads.

    The captured 24-byte indexed window remains provenance; its final DWORD at
    +0x14 is excluded because no data-read consumer is established for it.
    The +0x04 role field may use its exact native-reuse binding; a conflicting
    explicit value is rejected. An optional explicit host index may be
    serialized as the leading DWORD after validating the captured host reader
    layout. No table slot is allocated or written.
    """
    if host_capture.get("program") != "CM Shock Force 2.exe":
        raise ValueError("target capture is not the CMSF2 host program")
    source = _source_template_inputs(source_capture, personnel)
    role_binding = _resolve_native_role_binding(
        source_capture, host_capture, source["role_index"], native_role_bindings)
    if target_index_0x6c_domain is None:
        if role_binding is None:
            raise ValueError("target_index_0x6c_domain is required without an explicit native role binding")
        target_index_0x6c_domain = role_binding["target_value"]
    elif role_binding is not None and target_index_0x6c_domain != role_binding["target_value"]:
        raise ValueError("explicit target_index_0x6c_domain conflicts with the verified native role binding")

    target_values = {
        "wirekey_dword": target_wirekey_u16,
        "index_0x6c_domain": target_index_0x6c_domain,
        "profile_definition_index": target_profile_definition_index,
        "d38_index": target_d38_index,
        "d40_index": target_d40_index,
    }
    for name, value in target_values.items():
        if type(value) is not int or not 0 <= value <= 0xFFFFFFFF:
            raise ValueError(f"{name} must be an explicit unsigned 32-bit value")
    if not 0 <= target_wirekey_u16 <= 0xFFFF:
        raise ValueError("target_wirekey_u16 must fit the native unsigned 16-bit reader key")
    if target_wirekey_u16 == 0:
        raise ValueError("wirekey 0 is the captured native sentinel")
    if target_d38_index != 0:
        raise ValueError("template 259 only has a proven target D38 reuse at index 0")

    host_scan = host_capture.get("native_template_wirekey_reader_scan", {})
    if (host_scan.get("base", "").lower().removeprefix("0x") != f"{HOST_ROW_BASE:08x}"
            or host_scan.get("row_stride_bytes") != ROW_STRIDE):
        raise ValueError("host template reader-scan geometry changed")
    observed_keys = set()
    for row in host_scan.get("entries", []):
        if not isinstance(row, dict):
            continue
        key_bytes = bytes.fromhex(row.get("reader_wirekey_dword_hex", ""))
        if len(key_bytes) >= 2:
            observed_keys.add(int.from_bytes(key_bytes[:2], "little", signed=False))
    if target_wirekey_u16 in observed_keys:
        raise ValueError("target wirekey collides with a currently captured host template key")
    if target_native_indexed_window_index is not None and (
            type(target_native_indexed_window_index) is not int
            or not 0 <= target_native_indexed_window_index <= 0xFFFFFFFF):
        raise ValueError("target_native_indexed_window_index must be an unsigned 32-bit integer")

    source_raw = source["row_bytes"]
    target_raw = bytearray(source_raw[:CONSUMED_PAYLOAD_BYTES])
    for field, offset in ROW_FIELDS.items():
        struct.pack_into("<I", target_raw, offset, target_values[field])
    target_indexed_record = None
    if target_native_indexed_window_index is not None:
        target_indexed_record = build_host_indexed_template_record(
            host_capture,
            target_index=target_native_indexed_window_index,
            target_payload=bytes(target_raw),
        )

    field_rows = []
    identity_domains = {
        "wirekey_dword": "CMSF2 SoldierTemplate key compared as unsigned 16-bit",
        "index_0x6c_domain": "CMSF2 Soldier role/class descriptor index consumed with stride 0x6C",
        "profile_definition_index": "CMSF2 profile-definition row index",
        "d38_index": "CMSF2 D38 selector row index",
        "d40_index": "CMSF2 D40 consumer row index",
    }
    source_fields = {
        "wirekey_dword": _u32(source_raw, ROW_FIELDS["wirekey_dword"]),
        "index_0x6c_domain": _u32(source_raw, ROW_FIELDS["index_0x6c_domain"]),
        "profile_definition_index": _u32(source_raw, ROW_FIELDS["profile_definition_index"]),
        "d38_index": _u32(source_raw, ROW_FIELDS["d38_index"]),
        "d40_index": _u32(source_raw, ROW_FIELDS["d40_index"]),
    }
    for field, offset in ROW_FIELDS.items():
        field_rows.append({
            "field": field,
            "offset_bytes": offset,
            "stored_width_bytes": 4,
            "native_consumer_width_bytes": 2 if field == "wirekey_dword" else 4,
            "source_value": source_fields[field],
            "target_value": target_values[field],
            "target_identity_domain": identity_domains[field],
        })

    return {
        "schema": "aio.cmx2.soldier-template-consumed-payload-construction.wave59.v3",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "source_template_id": SOURCE_INDEX,
        "source_identity_domain": "CMBS Team/SoldierTemplate native row index",
        "source_native_indexed_window_index": source["native_index"],
        "source_native_indexed_window_address": f"0x{source['row_address']:08X}",
        "source_reader_indexed_record_start_address": f"0x{source['record_address']:08X}",
        "source_reader_indexed_record_prefix_dword": source["record_prefix_dword"],
        "source_reader_indexed_record_hex": source["record_bytes"].hex(),
        "source_normalized_template_address": source["projection"]["source_template_address"],
        "view_kind": "reader_indexed_record_prefix_u32_plus_0x14_consumer_payload",
        "physical_record_start": "UNKNOWN",
        "reader_relative_record_layout": "captured preceding DWORD plus 20-byte consumer payload; source record start is reader base -4",
        "source_address_coordinate_note": "normalized pointer is native indexed window +0x04; reader-relative record geometry does not establish allocator origin",
        "source_native_indexed_window_hex": source_raw.hex(),
        "source_consumed_payload_hex": source_raw[:CONSUMED_PAYLOAD_BYTES].hex(),
        "consumed_payload_bytes": CONSUMED_PAYLOAD_BYTES,
        "excluded_window_bytes": {
            "offset_bytes": CONSUMED_PAYLOAD_BYTES,
            "length_bytes": ROW_STRIDE - CONSUMED_PAYLOAD_BYTES,
            "raw_hex": source_raw[CONSUMED_PAYLOAD_BYTES:].hex(),
            "reason": "no data-read consumer among the captured full 0x18 first-window references",
        },
        "source_profile_definition": {
            "index": source["profile_index"],
            "identity_domain": "CMBS profile-definition index",
            "address": f"0x{source['profile_row_address']:08X}",
            "stride_bytes": 0x3C4,
            "raw_bytes_hex": source["profile_row_bytes"].hex(),
            "host_profile_mapping": "UNBOUND; caller must supply target_profile_definition_index",
        },
        "target_native_indexed_window_index": target_native_indexed_window_index,
        "target_reader_indexed_record_hex": target_indexed_record.hex() if target_indexed_record else None,
        "target_consumed_payload_hex": bytes(target_raw).hex(),
        "target_consumed_payload_bytes": len(target_raw),
        "target_indexed_window_allocated": False,
        "physical_row_origin_established": False,
        "target_table_written": False,
        "runtime_ready": False,
        "field_writes": field_rows,
        "partial_native_role_binding": role_binding,
        "consumer_scope": {
            "indexed_window_stride_bytes": ROW_STRIDE,
            "consumed_payload_bytes": CONSUMED_PAYLOAD_BYTES,
            "physical_row_start": "UNKNOWN; current view is indexed at table base",
            "source_scan_scope": "reader-indexed rows only; not a native table capacity claim",
            "target_index_scope": "caller-supplied prefix for candidate bytes only; no host slot allocation or write is performed",
            "name_mapping": "no Name-table index is present among the five consumed DWORD fields",
            "index_0x6c_domain": {
                "source_consumer_field_base": "0x00B7C16C",
                "host_consumer_field_base": "0x00B6BE2C",
                "source_capture_span_base": "0x00B7C164",
                "host_capture_span_base": "0x00B6BE24",
                "stride_bytes": 0x6C,
            "source_index_259_value": source_fields["index_0x6c_domain"],
            "source_index_259_capture": (role_binding["source_capture_ref"]
                                          if role_binding else None),
                "host_capture": "analysis/porting_wave55_native_cmsf2.json#/template_index_0x6c_domain_consumer_rows",
            "status": (f"template {SOURCE_INDEX} source role index {source_fields['index_0x6c_domain']} "
                       f"resolves to host index {role_binding['target_value']} by verified native reuse; "
                       "other source role indices are outside this binding"
                       if role_binding else
                       f"template {SOURCE_INDEX} source role index {source_fields['index_0x6c_domain']} "
                       "has no reviewed native reuse binding; an explicit host target is required"),
                "native_reuse_binding": "db/identity/cmbs_common_personnel_roles.json",
            },
        },
        "evidence": {
            "source_table_scan": "analysis/porting_wave55_native_cmbs.json#/native_template_wirekey_reader_scan",
            "host_table_scan": "analysis/porting_wave55_native_cmsf2.json#/native_template_wirekey_reader_scan",
            "source_template_field_refs": "analysis/porting_wave55_native_cmbs.json#/template_row0_0x18_references",
            "host_template_field_refs": "analysis/porting_wave55_native_cmsf2.json#/template_row0_0x18_references",
            "source_template_consumer_functions": "analysis/porting_wave55_native_cmbs.json#/template_row0_reference_functions",
            "host_template_consumer_functions": "analysis/porting_wave55_native_cmsf2.json#/template_row0_reference_functions",
            "source_table_base_minus_4": "analysis/porting_wave55_native_cmbs.json#/template_index0_preceding_dword_read",
            "host_table_base_minus_4": "analysis/porting_wave55_native_cmsf2.json#/template_index0_preceding_dword_read",
            "source_tail_word_reference_scope": "analysis/porting_wave55_native_cmbs.json#/template_row0_0x18_references",
            "host_tail_word_reference_scope": "analysis/porting_wave55_native_cmsf2.json#/template_row0_0x18_references",
            "source_profile_definition": "analysis/porting_wave55_native_cmbs.json#/source_profile_definition_fallback_rows",
            "d40_payload_projection": "db/derived/infantry/cmbs_personnel_template259_d40_wave58.json",
        },
        "unresolved": [
            (f"source template {SOURCE_INDEX} role value {source_fields['index_0x6c_domain']} is bound only "
             "for this native role view; this does not establish a mapping for other source role indices"
             if role_binding else
             f"source template {SOURCE_INDEX} role value {source_fields['index_0x6c_domain']} has no reviewed "
             "native reuse binding; this template requires an explicit CMSF2 role index"),
            "source profile-definition index 1 needs an explicit CMSF2 profile row mapping",
            "host indexed-window allocation, serialization key registration, and runtime/restore binding are not performed",
        ],
    }


def build_source_inspection(
    source_capture: dict[str, Any],
    personnel: dict[str, Any],
    *,
    host_capture: dict[str, Any] | None = None,
    native_role_bindings: dict[str, Any] | None = None,
) -> dict[str, Any]:
    source = _source_template_inputs(source_capture, personnel)
    raw = source["row_bytes"]
    role_binding = _resolve_native_role_binding(
        source_capture, host_capture or _load(DEFAULT_HOST_CAPTURE),
        source["role_index"], native_role_bindings)
    unresolved_fields = [field for field in ROW_FIELDS
                         if role_binding is None or field != "index_0x6c_domain"]
    return {
        "schema": "aio.cmx2.soldier-template-consumer-window-inspection.wave59.v3",
        "source_title": "CMBS",
        "source_template_id": SOURCE_INDEX,
        "source_native_indexed_window_index": source["native_index"],
        "source_native_indexed_window_address": f"0x{source['row_address']:08X}",
        "source_reader_indexed_record_start_address": f"0x{source['record_address']:08X}",
        "source_reader_indexed_record_prefix_dword": source["record_prefix_dword"],
        "source_reader_indexed_record_hex": source["record_bytes"].hex(),
        "source_normalized_template_address": source["projection"]["source_template_address"],
        "view_kind": "reader_indexed_record_prefix_u32_plus_0x14_consumer_payload",
        "source_native_indexed_window_hex": raw.hex(),
        "source_consumed_payload_hex": raw[:CONSUMED_PAYLOAD_BYTES].hex(),
        "consumed_payload_bytes": CONSUMED_PAYLOAD_BYTES,
        "excluded_window_bytes": {
            "offset_bytes": CONSUMED_PAYLOAD_BYTES,
            "length_bytes": ROW_STRIDE - CONSUMED_PAYLOAD_BYTES,
            "raw_hex": raw[CONSUMED_PAYLOAD_BYTES:].hex(),
            "reason": "no data-read consumer among the captured full 0x18 first-window references",
        },
        "source_values": {field: _u32(raw, offset) for field, offset in ROW_FIELDS.items()},
        "source_profile_definition_index": source["profile_index"],
        "source_profile_definition_address": f"0x{source['profile_row_address']:08X}",
        "source_profile_definition_bytes": len(source["profile_row_bytes"]),
        "target_consumed_payload_hex": None,
        "target_consumed_payload_bytes": CONSUMED_PAYLOAD_BYTES,
        "target_indexed_window_allocated": False,
        "reader_relative_record_layout_established": True,
        "physical_row_origin_established": False,
        "runtime_ready": False,
        "partial_target_field_plan": {
            "status": "PARTIAL_FIELD_BINDING_ONLY" if role_binding else "NO_NATIVE_ROLE_BINDING",
            "resolved_fields": [role_binding] if role_binding else [],
            "unresolved_fields": unresolved_fields,
            "target_payload_emitted": False,
        },
        "required_explicit_target_values": unresolved_fields,
        "note": "Inspection only. Call build_target_template_payload with explicit CMSF2-domain values to construct the 20-byte consumed payload.",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-capture", type=Path, default=DEFAULT_SOURCE_CAPTURE)
    parser.add_argument("--host-capture", type=Path, default=DEFAULT_HOST_CAPTURE)
    parser.add_argument("--personnel", type=Path, default=DEFAULT_PERSONNEL)
    parser.add_argument("--native-role-bindings", type=Path, default=DEFAULT_NATIVE_ROLE_BINDINGS)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--target-wirekey-u16", type=lambda value: int(value, 0))
    parser.add_argument("--target-index-0x6c", type=lambda value: int(value, 0))
    parser.add_argument("--target-profile-definition-index", type=lambda value: int(value, 0))
    parser.add_argument("--target-d38-index", type=lambda value: int(value, 0))
    parser.add_argument("--target-d40-index", type=lambda value: int(value, 0))
    parser.add_argument("--target-native-indexed-window-index", type=lambda value: int(value, 0))
    args = parser.parse_args()

    source_capture = _load(args.source_capture)
    host_capture = _load(args.host_capture)
    personnel = _load(args.personnel)
    native_role_bindings = _load(args.native_role_bindings)
    target_arguments = {
        "wirekey_dword": args.target_wirekey_u16,
        "index_0x6c_domain": args.target_index_0x6c,
        "profile_definition_index": args.target_profile_definition_index,
        "d38_index": args.target_d38_index,
        "d40_index": args.target_d40_index,
    }
    if all(value is None for value in target_arguments.values()):
        if args.target_native_indexed_window_index is not None:
            raise SystemExit("a target index requires all five explicit target payload values")
        result = build_source_inspection(
            source_capture, personnel, host_capture=host_capture,
            native_role_bindings=native_role_bindings)
    else:
        missing = [name for name in ("wirekey_dword", "profile_definition_index", "d38_index", "d40_index")
                   if target_arguments[name] is None]
        if missing:
            raise SystemExit("target payload construction still requires explicit values for: " + ", ".join(missing))
        result = build_target_template_payload(
            source_capture, host_capture, personnel,
            target_wirekey_u16=args.target_wirekey_u16,
            target_index_0x6c_domain=args.target_index_0x6c,
            target_profile_definition_index=args.target_profile_definition_index,
            target_d38_index=args.target_d38_index,
            target_d40_index=args.target_d40_index,
            target_native_indexed_window_index=args.target_native_indexed_window_index,
            native_role_bindings=native_role_bindings,
        )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {args.output}")
    target_hex = result.get("target_consumed_payload_hex")
    emitted_bytes = len(bytes.fromhex(target_hex)) if isinstance(target_hex, str) else 0
    print(f"target_payload_bytes_emitted={emitted_bytes} target_window_allocated=False runtime_ready=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
