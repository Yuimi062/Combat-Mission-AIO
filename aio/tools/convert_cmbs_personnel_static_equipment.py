#!/usr/bin/env python3
"""Decode captured CMBS personnel static-equipment variant rows.

This projects only source-side data consumed by the captured appearance/static
equipment path. It does not select a variant or synthesize a CMSF2 appearance
row, descriptor ID, or complete personnel profile.
"""

from __future__ import annotations

import argparse
import json
import math
import struct
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_NATIVE = ROOT / "analysis/porting_wave55_native_cmbs.json"
DEFAULT_OUTPUT = ROOT / "db/derived/infantry/cmbs_personnel_static_equipment_wave55.json"

APPEARANCE_BASE = 0x00B6830C
APPEARANCE_STRIDE = 0xFF0
APPEARANCE_BYTES = 0xFF0
APPEARANCE_IDS = (2, 7, 12, 15)
ROW_PREFIX_BYTES = 4
EQUIPMENT_RECORD_BYTES = 0x68
EQUIPMENT_RECORD_LIMIT = 36
CONDITION_COUNT = 20
PREREQUISITE_COUNT = 4
DESCRIPTOR_BASE = 0x00B61A44  # persistent-key consumer-window base; physical record start unknown
DESCRIPTOR_NAME_OFFSET = 0x08
HOST_DESCRIPTOR_BASE = 0x00B69E04
SOURCE_PREFIX_LOOKUP_BASE = 0x00B66B10
HOST_PREFIX_LOOKUP_BASE = 0x00B68500
PREFIX_LOOKUP_STRIDE = 0x20
DESCRIPTOR_STRIDE = 0x3C
DESCRIPTOR_BYTES = 0x3C
SOURCE_MDR_SUFFIX_LITERAL = "00baa6b8"
HOST_MDR_SUFFIX_LITERAL = "00ba8084"
MDR_SUFFIX_RAW = "2e6d6472"
SOURCE_TXT_SUFFIX_LITERAL = "00b99f5c"
HOST_TXT_SUFFIX_LITERAL = "00b97898"
TXT_SUFFIX_RAW = "2e747874"


def _load(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"expected JSON object: {path}")
    return data


def _root(path: Path) -> Path:
    path = path.resolve()
    if (path / "analysis").is_dir() and (path / "db").is_dir():
        return path
    if (path / "aio" / "analysis").is_dir() and (path / "aio" / "db").is_dir():
        return path / "aio"
    raise ValueError(f"cannot locate aio/analysis and aio/db below {path}")


def _address(value: str) -> int:
    return int(value, 16)


def _u32(raw: bytes, offset: int) -> int:
    return int.from_bytes(raw[offset:offset + 4], "little", signed=False)


def _i32(raw: bytes, offset: int) -> int:
    return int.from_bytes(raw[offset:offset + 4], "little", signed=True)


def _source_capture(native: dict[str, Any]) -> None:
    if native.get("program") != "cmbs_unpacked.exe":
        raise ValueError("expected native capture for cmbs_unpacked.exe")
    if native.get("mode") != "existing-project-readonly-noanalysis":
        raise ValueError("native capture must be from the existing read-only Ghidra analysis")
    consumer = next((fn for fn in native.get("functions", [])
                     if fn.get("entry") == "006aac60"), None)
    if consumer is None or consumer.get("status") != "captured" or consumer.get("listing_truncated"):
        raise ValueError("missing complete source FUN_006AAC60 listing")


def _filename_rule(capture: dict[str, Any], *, program: str, loader_entry: str,
                   helper_entry: str, literal_address: str, suffix_raw: str,
                   suffix_ascii: str, role: str) -> dict[str, Any]:
    if capture.get("program") != program or capture.get("mode") != "existing-project-readonly-noanalysis":
        raise ValueError(f"expected existing-project read-only capture for {program}")
    functions = {fn.get("entry"): fn for fn in capture.get("functions", [])}
    loader = functions.get(loader_entry)
    helper = functions.get(helper_entry)
    for entry, fn in ((loader_entry, loader), (helper_entry, helper)):
        if fn is None or fn.get("status") != "captured" or fn.get("listing_truncated"):
            raise ValueError(f"missing complete native filename function {program}:{entry}")
    literals = capture.get("exact_literal_reads", {}).get("entries", [])
    literal = next((item for item in literals
                    if item.get("address", "").lower() == literal_address
                    and item.get("raw_hex", "").lower() == suffix_raw), None)
    if literal is None:
        raise ValueError(f"missing exact {suffix_ascii} literal capture at {program}:{literal_address}")
    loader_text = str(loader.get("decompiled_code", ""))
    helper_text = " ".join(str(helper.get("decompiled_code", "")).split())
    loader_listing = "\n".join(str(ins.get("text", "")) for ins in loader.get("listing", []))
    literal_push = f"PUSH 0x{int(literal_address, 16):x}"
    if literal_push not in loader_listing or "PUSH 0x4" not in loader_listing:
        raise ValueError(f"native filename loader {program}:{loader_entry} does not pass the exact 4-byte suffix literal")
    if f"CALL 0x{helper_entry}" not in loader_listing:
        raise ValueError(f"native filename loader {program}:{loader_entry} does not call helper {helper_entry}")
    if "memcpy(_Dst,param_4,param_5)" not in helper_text:
        raise ValueError(f"native filename helper {program}:{helper_entry} lacks stem copy")
    if "memcpy((void *)((int)_Dst + param_5),param_6,param_7)" not in helper_text:
        raise ValueError(f"native filename helper {program}:{helper_entry} lacks suffix append")
    if loader_text == "":
        raise ValueError(f"native filename loader {program}:{loader_entry} lacks decompilation")
    return {
        "program": program,
        "loader_function": f"FUN_{loader_entry.upper()}",
        "loader_entry": f"0x{loader_entry}",
        "helper_function": f"FUN_{helper_entry.upper()}",
        "helper_entry": f"0x{helper_entry}",
        "loader_listing_instruction_count": loader.get("listing_instruction_count"),
        "helper_listing_instruction_count": helper.get("listing_instruction_count"),
        "suffix_literal_address": f"0x{literal_address.upper()}",
        "suffix_literal_raw_hex": literal["raw_hex"],
        "suffix_literal_ascii": suffix_ascii,
        "suffix_bytes": 4,
        "native_rule": f"copy resource stem bytes, append the exact 4-byte {suffix_ascii} literal, then NUL-terminate",
        "lookup_role": role,
        "status": "NATIVE_LOOKUP_KEY_RULE_VERIFIED",
    }


def _native_filename_rules(root: Path, source_native: dict[str, Any]) -> dict[str, Any]:
    host_native = _load(root / "analysis/porting_wave55_native_cmsf2.json")
    source_rule = _filename_rule(
        source_native, program="cmbs_unpacked.exe", loader_entry="00696640",
        helper_entry="00470d70", literal_address=SOURCE_MDR_SUFFIX_LITERAL,
        suffix_raw=MDR_SUFFIX_RAW, suffix_ascii=".mdr", role="primary")
    host_rule = _filename_rule(
        host_native, program="CM Shock Force 2.exe", loader_entry="0068e9d0",
        helper_entry="00471cb0", literal_address=HOST_MDR_SUFFIX_LITERAL,
        suffix_raw=MDR_SUFFIX_RAW, suffix_ascii=".mdr", role="primary")
    source_fallback_rule = _filename_rule(
        source_native, program="cmbs_unpacked.exe", loader_entry="00696c90",
        helper_entry="00470d70", literal_address=SOURCE_TXT_SUFFIX_LITERAL,
        suffix_raw=TXT_SUFFIX_RAW, suffix_ascii=".txt", role="fallback")
    host_fallback_rule = _filename_rule(
        host_native, program="CM Shock Force 2.exe", loader_entry="0068f020",
        helper_entry="00471cb0", literal_address=HOST_TXT_SUFFIX_LITERAL,
        suffix_raw=TXT_SUFFIX_RAW, suffix_ascii=".txt", role="fallback")
    return {
        "primary_source_lookup_key_rule": source_rule,
        "host_primary_lookup_key_rule": host_rule,
        "fallback_source_lookup_key": source_fallback_rule,
        "host_fallback_lookup_key_rule": host_fallback_rule,
        "lookup_key_boundary": "native lookup keys only; this does not prove a matching file exists in any archive or on disk",
        "cross_title_identity": "not established; matching stems/suffixes do not map descriptor IDs or resource behavior",
    }


def _decode_equipment_record(raw: bytes, *, appearance_id: int, row_address: int,
                             slot: int) -> dict[str, Any]:
    offset = ROW_PREFIX_BYTES + slot * EQUIPMENT_RECORD_BYTES
    record = raw[offset:offset + EQUIPMENT_RECORD_BYTES]
    if len(record) != EQUIPMENT_RECORD_BYTES:
        raise ValueError(f"appearance row {appearance_id} slot {slot} is truncated")

    descriptor_id = _u32(record, 0)
    probability_raw = record[4:8]
    probability_bits = int.from_bytes(probability_raw, "little", signed=False)
    probability = struct.unpack("<f", probability_raw)[0]
    conditions = []
    for index in range(CONDITION_COUNT):
        field_offset = 8 + index * 4
        conditions.append({
            "condition_index": index,
            "source_record_offset_bytes": field_offset,
            "width_bytes": 4,
            "raw_hex": record[field_offset:field_offset + 4].hex(),
            "value_i32": _i32(record, field_offset),
            "identity_domain": "CMBS weapon-class condition value; target mapping unknown",
        })

    prerequisites = []
    for index in range(PREREQUISITE_COUNT):
        field_offset = 0x58 + index * 4
        prerequisites.append({
            "prerequisite_index": index,
            "source_record_offset_bytes": field_offset,
            "width_bytes": 4,
            "raw_hex": record[field_offset:field_offset + 4].hex(),
            "source_model_id_i32": _i32(record, field_offset),
            "identity_domain": "CMBS source model ID; target mapping unknown",
        })

    if not math.isfinite(probability):
        probability_value: float | None = None
    else:
        probability_value = probability
    probability_path = (
        "ZERO_BYPASSES_RANDOM_BRANCH" if probability_bits == 0
        else "NONZERO_TAKES_RANDOM_BRANCH; outcome semantics not expanded"
    )
    return {
        "slot_index": slot,
        "source_row_offset_bytes": offset,
        "source_address": f"0x{row_address + offset:08X}",
        "raw_hex": record.hex(),
        "source_static_equipment_descriptor_id": descriptor_id,
        "source_descriptor_ref": f"#/source_descriptors/entries/{descriptor_id}",
        "probability": {
            "source_record_offset_bytes": 4,
            "width_bytes": 4,
            "raw_hex": probability_raw.hex(),
            "raw_u32_bits": probability_bits,
            "value_f32": probability_value,
            "native_branch_scope": probability_path,
        },
        "weapon_class_conditions": conditions,
        "prerequisite_model_ids": prerequisites,
        "host_static_equipment_descriptor_id": None,
        "host_variant_status": "UNMAPPED",
    }


def _decode_appearance_rows(native: dict[str, Any]) -> tuple[list[dict[str, Any]], set[int]]:
    span = native.get("appearance_row_spans")
    if not isinstance(span, dict):
        raise ValueError("missing exact appearance_row_spans capture")
    if _address(span.get("base", "0")) != APPEARANCE_BASE:
        raise ValueError("appearance table base does not match the captured native table")
    if span.get("stride_bytes") != APPEARANCE_STRIDE or span.get("read_length_bytes") != APPEARANCE_BYTES:
        raise ValueError("appearance table stride/read width does not match 0xFF0")
    entries = {int(entry["index"]): entry for entry in span.get("entries", [])}
    if set(entries) != set(APPEARANCE_IDS):
        raise ValueError(f"expected exact appearance rows {APPEARANCE_IDS}, got {sorted(entries)}")

    scalar_span = native.get("appearance_index_word_reads")
    if not isinstance(scalar_span, dict):
        raise ValueError("missing exact appearance_index_word_reads capture")
    if (_address(scalar_span.get("base", "0")) != APPEARANCE_BASE
            or scalar_span.get("stride_bytes") != APPEARANCE_STRIDE
            or scalar_span.get("read_length_bytes") != 4):
        raise ValueError("appearance scalar reads do not match the indexed leading-DWORD table")
    scalar_entries = {int(entry["index"]): entry for entry in scalar_span.get("entries", [])}
    if set(scalar_entries) != set(APPEARANCE_IDS):
        raise ValueError("appearance scalar capture must cover the same four result IDs")

    rows: list[dict[str, Any]] = []
    all_descriptor_ids: set[int] = set()
    for appearance_id in APPEARANCE_IDS:
        entry = entries[appearance_id]
        raw = bytes.fromhex(entry["raw_hex"])
        if len(raw) != APPEARANCE_BYTES:
            raise ValueError(f"appearance row {appearance_id} has {len(raw)} bytes, expected 0xFF0")
        address = APPEARANCE_BASE + appearance_id * APPEARANCE_STRIDE
        if _address(entry["address"]) != address:
            raise ValueError(f"appearance row {appearance_id} address does not match base+index*stride")
        scalar_entry = scalar_entries[appearance_id]
        if _address(scalar_entry["address"]) != address or len(bytes.fromhex(scalar_entry["raw_hex"])) != 4:
            raise ValueError(f"appearance scalar {appearance_id} is not an exact leading-DWORD read")
        if bytes.fromhex(scalar_entry["raw_hex"]) != raw[:4]:
            raise ValueError(f"appearance scalar and full row disagree for result ID {appearance_id}")

        records: list[dict[str, Any]] = []
        terminator_slot: int | None = None
        for slot in range(EQUIPMENT_RECORD_LIMIT):
            offset = ROW_PREFIX_BYTES + slot * EQUIPMENT_RECORD_BYTES
            descriptor_id = _u32(raw, offset)
            if descriptor_id == 0:
                terminator_slot = slot
                break
            record = _decode_equipment_record(raw, appearance_id=appearance_id,
                                              row_address=address, slot=slot)
            records.append(record)
            all_descriptor_ids.add(descriptor_id)
        if terminator_slot is None:
            raise ValueError(f"appearance row {appearance_id} has no zero descriptor sentinel in 36 records")

        suffix_offset = ROW_PREFIX_BYTES + EQUIPMENT_RECORD_LIMIT * EQUIPMENT_RECORD_BYTES
        # This capture starts 0x14C into an FF0 appearance row. Its last
        # 0x14C bytes cross the next row boundary; they are not this row's tail.
        next_prefix_address = address + suffix_offset
        rows.append({
            "source_appearance_result_id": appearance_id,
            "source_identity_domain": "CMBS appearance result ID",
            "source_row_address": f"0x{address:08X}",
            "source_row_bytes": APPEARANCE_BYTES,
            "source_raw_hex": raw.hex(),
            "prefix": {
                "offset_bytes": 0,
                "width_bytes": ROW_PREFIX_BYTES,
                "raw_hex": raw[:ROW_PREFIX_BYTES].hex(),
                "raw_u32": _u32(raw, 0),
                "semantics": "separate captured appearance scalar; not the static-equipment row selector",
                "target_value": None,
                "status": "SOURCE_VALUE_CAPTURED_TARGET_MAPPING_UNKNOWN",
            },
            "payload_selection": {
                "source_appearance_result_id": appearance_id,
                "source_selector_result_identity_domain": "CMBS appearance result ID",
                "source_payload_row_index": appearance_id,
                "source_payload_row_selection_field": "Soldier +0x348",
                "evidence_boundary": "paired source caller/Listing chain; payload row index is the selected profile result, not this row's leading DWORD",
                "host_payload_row_index": None,
                "status": "SOURCE_SELECTION_CONFIRMED_HOST_MAPPING_UNKNOWN",
            },
            "record_start_offset_bytes": ROW_PREFIX_BYTES,
            "record_stride_bytes": EQUIPMENT_RECORD_BYTES,
            "record_limit": EQUIPMENT_RECORD_LIMIT,
            "active_record_count": len(records),
            "zero_descriptor_terminator_slot": terminator_slot,
            "equipment_records": records,
            "bytes_after_terminator_hex": raw[ROW_PREFIX_BYTES + terminator_slot * EQUIPMENT_RECORD_BYTES:].hex(),
            "opaque_suffix_after_36_slots_hex": raw[suffix_offset:].hex(),
            "capture_window_boundary": {
                "current_appearance_prefix_address": f"0x{address - 0x14C:08X}",
                "equipment_window_offset_in_appearance": 0x14C,
                "equipment_window_bytes_before_next_appearance": suffix_offset,
                "next_appearance_prefix_address": f"0x{next_prefix_address:08X}",
                "crossed_boundary_bytes": len(raw) - suffix_offset,
                "legacy_opaque_suffix_scope": "next appearance prefix window; excluded from current-row conversion",
                "next_prefix_independently_compared": False,
            },
            "host_appearance_result_id": None,
            "host_mapping_status": "UNMAPPED",
        })
    return rows, all_descriptor_ids


def _decode_prefix_lookup_rows(section: dict[str, Any], needed: set[int], *, base: int,
                               label: str) -> tuple[list[dict[str, Any]], dict[int, int]]:
    captured_rows = section.get("prefix_lookup_rows")
    if not isinstance(captured_rows, list):
        raise ValueError(f"{label} key-window capture has no prefix_lookup_rows")
    by_index: dict[int, tuple[int, dict[str, Any]]] = {}
    decoded: list[dict[str, Any]] = []
    for array_index, entry in enumerate(captured_rows):
        index = entry.get("index")
        if type(index) is not int or index <= 0 or index in by_index:
            raise ValueError(f"{label} prefix lookup row has an invalid or duplicate index")
        raw = bytes.fromhex(entry["raw_hex"])
        if len(raw) != PREFIX_LOOKUP_STRIDE:
            raise ValueError(f"{label} prefix lookup row {index} is not 0x20 bytes")
        address = base + index * PREFIX_LOOKUP_STRIDE
        if _address(entry["address"]) != address:
            raise ValueError(f"{label} prefix lookup row {index} address disagrees with base+index*0x20")
        nul = raw.find(b"\x00")
        if nul < 0:
            raise ValueError(f"{label} prefix lookup row {index} has no NUL within 0x20 bytes")
        value = raw[:nul].decode("utf-8", errors="strict")
        if entry.get("string_to_nul_within_stride") != value:
            raise ValueError(f"{label} prefix lookup row {index} text disagrees with exact bytes")
        if entry.get("lookup_table_scope") != "attachment_lookup_label_branch_not_model_asset_name":
            raise ValueError(f"{label} prefix lookup row {index} lacks the bounded attachment-label scope")
        by_index[index] = (array_index, entry)
        decoded.append({
            "index": index,
            "address": f"0x{address:08X}",
            "stride_bytes": PREFIX_LOOKUP_STRIDE,
            "raw_hex": raw.hex(),
            "label": value,
            "scope": "attachment_lookup_label_branch_not_model_asset_name",
            "referenced_by_descriptor_ids": entry.get("referenced_by_descriptor_ids", []),
        })
    missing = sorted(needed - by_index.keys())
    if missing:
        raise ValueError(f"{label} prefix lookup capture is missing referenced indices: {missing}")
    return decoded, {index: by_index[index][0] for index in by_index}


def _decode_descriptor_windows(native: dict[str, Any], *, section_key: str, base: int,
                               title: str, needed_ids: set[int] | None = None
                               ) -> tuple[dict[str, Any], list[int], list[dict[str, Any]], str]:
    section = native.get(section_key)
    if not isinstance(section, dict):
        raise ValueError(f"native capture has no {section_key} consumer-window section")
    if section.get("view_kind") != "persistent_key_consumer_window":
        raise ValueError(f"{title} descriptor view is not identified as a persistent-key consumer window")
    if _address(section.get("base", "0")) != base:
        raise ValueError(f"{title} key-window base does not match 0x{base:08X}")
    if section.get("stride_bytes") != DESCRIPTOR_STRIDE or section.get("read_length_bytes") != DESCRIPTOR_BYTES:
        raise ValueError(f"{title} key-consumer windows must be exact 0x3C-byte reads")
    if (section.get("persistent_key_dword_offset_bytes") != 0
            or section.get("prefix_lookup_index_offset_bytes") != 4
            or section.get("resource_name_offset_bytes") != DESCRIPTOR_NAME_OFFSET):
        raise ValueError(f"{title} key-window field offsets do not match native consumers")

    captured: dict[int, dict[str, Any]] = {}
    captured_array_indexes: dict[int, int] = {}
    for array_index, entry in enumerate(section.get("entries", [])):
        idx = entry.get("index")
        if type(idx) is not int or idx <= 0 or idx in captured:
            raise ValueError(f"{title} key window has an invalid or duplicate index")
        captured[idx] = entry
        captured_array_indexes[idx] = array_index
    selected_ids = set(captured) if needed_ids is None else needed_ids
    missing = sorted(selected_ids - captured.keys())
    if missing:
        raise ValueError(f"{title} key-window capture is missing reached IDs: {missing}")

    decoded_rows: dict[int, tuple[dict[str, Any], bytes, str, int]] = {}
    needed_prefixes: set[int] = set()
    for descriptor_id in sorted(selected_ids):
        entry = captured[descriptor_id]
        raw = bytes.fromhex(entry["raw_hex"])
        if len(raw) != DESCRIPTOR_BYTES:
            raise ValueError(f"{title} key window {descriptor_id} is not 0x3C bytes")
        address = base + descriptor_id * DESCRIPTOR_STRIDE
        if _address(entry["address"]) != address:
            raise ValueError(f"{title} key-window {descriptor_id} address disagrees with base+index*0x3C")
        key = _u32(raw, 0)
        prefix_raw = _u32(raw, 4)
        prefix_index = prefix_raw or None
        nul = raw.find(b"\x00", DESCRIPTOR_NAME_OFFSET)
        if nul < 0:
            raise ValueError(f"{title} name view {descriptor_id} has no NUL after window +0x08")
        name = raw[DESCRIPTOR_NAME_OFFSET:nul].decode("utf-8", errors="strict")
        if entry.get("persistent_key_dword") != key:
            raise ValueError(f"{title} key window {descriptor_id} key disagrees with exact bytes")
        if entry.get("prefix_lookup_index") not in (None, 0, prefix_index):
            raise ValueError(f"{title} key window {descriptor_id} prefix index disagrees with exact bytes")
        if entry.get("resource_name_offset_bytes") != DESCRIPTOR_NAME_OFFSET or entry.get("resource_name") != name:
            raise ValueError(f"{title} name view {descriptor_id} disagrees with exact bytes")
        if prefix_index is not None:
            needed_prefixes.add(prefix_index)
        decoded_rows[descriptor_id] = (entry, raw, name, prefix_index or 0)

    prefix_base = SOURCE_PREFIX_LOOKUP_BASE if title == "CMBS" else HOST_PREFIX_LOOKUP_BASE
    prefix_rows, prefix_positions = _decode_prefix_lookup_rows(
        section, needed_prefixes, base=prefix_base, label=title)
    prefix_by_index = {row["index"]: row for row in prefix_rows}
    output: dict[str, Any] = {}
    for descriptor_id in sorted(selected_ids):
        entry, raw, native_name, prefix_index_value = decoded_rows[descriptor_id]
        window_address = base + descriptor_id * DESCRIPTOR_STRIDE
        prefix_index = prefix_index_value or None
        prefix_record = prefix_by_index.get(prefix_index) if prefix_index is not None else None
        descriptor_root = "source_descriptors" if title == "CMBS" else "host_descriptor_candidates"
        prefix_ref = f"#/{descriptor_root}/prefix_lookup_rows/{prefix_positions[prefix_index]}" if prefix_index is not None else None
        attachment_label = prefix_record["label"] if prefix_record else native_name
        attachment_label_source = (
            "source_prefix_lookup_table" if prefix_record
            else "descriptor_resource_name_view_selected_when_prefix_index_zero"
        )
        attachment_label_ref = (
            prefix_ref if prefix_record
            else f"#/{descriptor_root}/entries/{descriptor_id}/resource_name"
        )
        if title == "CMBS":
            attachment_evidence = {
                "program": "cmbs_unpacked.exe",
                "constructor": "FUN_006A5670",
                "constructor_entry": "0x006A5670",
                "prefix_index_load": "0x006A56B6",
                "zero_prefix_branch": "0x006A56BF",
                "descriptor_name_expression": "0x00B61A4C + descriptor_index*0x3C (consumer-window +0x08)",
                "prefix_table_expression": "0x00B66B10 + prefix_index*0x20",
                "resolver_and_store": "FUN_006948E0 @ 0x006A571A; result stored at object +0x0C @ 0x006A5727",
                "independent_mdr_name_reload": "0x006A5858 reads descriptor name view at 0x00B61A4C + descriptor_index*0x3C for the model-resource path",
            }
        else:
            attachment_evidence = {
                "program": "CM Shock Force 2.exe",
                "constructor": "FUN_0069D760",
                "constructor_entry": "0x0069D760",
                "prefix_index_load": "0x0069D7A6",
                "zero_prefix_branch": "0x0069D7AF",
                "descriptor_name_expression": "0x00B69E0C + descriptor_index*0x3C (consumer-window +0x08)",
                "prefix_table_expression": "0x00B68500 + prefix_index*0x20",
                "resolver_and_store": "FUN_0068CC70 @ 0x0069D80A; result stored at object +0x0C @ 0x0069D817",
                "independent_mdr_name_reload": "0x0069D948 reads descriptor name view at 0x00B69E0C + descriptor_index*0x3C for the model-resource path",
            }
        common = {
            "persistent_key_dword": _u32(raw, 0),
            "persistent_key_dword_offset_bytes": 0,
            "source_prefix_lookup_index": prefix_index,
            "source_prefix_lookup_ref": prefix_ref,
            "source_prefix_lookup_label": prefix_record["label"] if prefix_record else None,
            "prefix_lookup_semantics": "attachment lookup label only; not part of the MDR filename" if prefix_record else None,
            "source_attachment_lookup_index": prefix_index or 0,
            "source_attachment_lookup_label": attachment_label,
            "source_attachment_lookup_label_source": attachment_label_source,
            "source_attachment_lookup_label_ref": attachment_label_ref,
            "source_attachment_lookup_label_semantics": "The constructor selects descriptor name +0x08 when prefix index is zero; otherwise it selects the indexed 0x20 prefix-table string. This label feeds the attachment/name resolver and is separate from the MDR resource lookup key.",
            "attachment_lookup_evidence": attachment_evidence,
            "resource_name": native_name,
            "resource_name_offset_bytes": DESCRIPTOR_NAME_OFFSET,
            "resource_name_view_base": f"0x{window_address + DESCRIPTOR_NAME_OFFSET:08X}",
            "resource_name_encoding": "UTF-8 decoded from NUL-terminated bytes at consumer-window +0x08",
            "raw_window_hex": raw.hex(),
            "window_bytes": DESCRIPTOR_BYTES,
            "window_kind": "persistent_key_consumer_window",
            "window_base": f"0x{base:08X}",
            "window_address": f"0x{window_address:08X}",
            "physical_record_start": None,
            "physical_record_start_status": "UNKNOWN_CONSUMER_WINDOW_ORIGIN_ONLY",
            "window_capture_ref": f"analysis/porting_wave55_native_{'cmbs' if title == 'CMBS' else 'cmsf2'}.json#/{section_key}/entries/{captured_array_indexes[descriptor_id]}",
        }
        if title == "CMBS":
            output[str(descriptor_id)] = {
                "source_static_equipment_descriptor_id": descriptor_id,
                "source_address": f"0x{window_address:08X}",
                **common,
                "primary_source_filename": native_name + ".mdr",
                "primary_source_filename_semantics": "native model lookup uses the name view at consumer-window +0x08; prefix table is not an alternative MDR name",
                "primary_native_lookup_key": native_name + ".mdr",
                "primary_native_lookup_key_status": "NATIVE_PRIMARY_LOOKUP_KEY_VERIFIED",
                "fallback_native_lookup_key": native_name + ".txt",
                "fallback_native_lookup_key_status": "NATIVE_FALLBACK_LOOKUP_KEY_VERIFIED",
                "host_static_equipment_descriptor_id": None,
                "host_resource_name": None,
                "host_mapping_status": "UNMAPPED",
            }
        else:
            output[str(descriptor_id)] = {
                "host_static_equipment_descriptor_id": descriptor_id,
                "host_address": f"0x{window_address:08X}",
                "host_persistent_key_dword": _u32(raw, 0),
                "host_prefix_lookup_index": prefix_index,
                "host_prefix_lookup_label": prefix_record["label"] if prefix_record else None,
                "host_attachment_lookup_index": prefix_index or 0,
                "host_attachment_lookup_label": attachment_label,
                "host_attachment_lookup_label_source": attachment_label_source,
                "host_attachment_lookup_label_ref": attachment_label_ref,
                "host_attachment_lookup_evidence": attachment_evidence,
                "resource_name": native_name,
                "resource_name_offset_bytes": DESCRIPTOR_NAME_OFFSET,
                "resource_name_view_base": f"0x{window_address + DESCRIPTOR_NAME_OFFSET:08X}",
                "raw_window_hex": raw.hex(),
                "window_bytes": DESCRIPTOR_BYTES,
                "window_kind": "persistent_key_consumer_window",
                "window_base": f"0x{base:08X}",
                "window_address": f"0x{window_address:08X}",
                "physical_record_start": None,
                "physical_record_start_status": "UNKNOWN_CONSUMER_WINDOW_ORIGIN_ONLY",
                "window_capture_ref": common["window_capture_ref"],
            }
    return output, section.get("component_row_indices", []), prefix_rows, "CAPTURED_EXACT_KEY_CONSUMER_WINDOWS"


def _decode_descriptors(native: dict[str, Any], descriptor_ids: set[int]
                         ) -> tuple[dict[str, Any], str, list[dict[str, Any]]]:
    section = native.get("static_equipment_key_windows")
    if not isinstance(section, dict):
        raise ValueError("native capture has no static_equipment_key_windows section")
    descriptors, _, prefix_rows, status = _decode_descriptor_windows(
        native, section_key="static_equipment_key_windows", base=DESCRIPTOR_BASE,
        title="CMBS", needed_ids=descriptor_ids)
    return descriptors, status, prefix_rows


def _decode_host_descriptors(native: dict[str, Any]
                             ) -> tuple[dict[str, Any], list[int], list[dict[str, Any]]]:
    if native.get("program") != "CM Shock Force 2.exe" or native.get("mode") != "existing-project-readonly-noanalysis":
        raise ValueError("expected existing-project read-only CMSF2 key-window capture")
    descriptors, component_rows, prefix_rows, _ = _decode_descriptor_windows(
        native, section_key="host_static_equipment_key_windows", base=HOST_DESCRIPTOR_BASE,
        title="CMSF2")
    if not descriptors:
        raise ValueError("host key-window capture is empty")
    return descriptors, component_rows, prefix_rows


def _attach_host_name_candidates(source_descriptors: dict[str, Any],
                                 host_descriptors: dict[str, Any]) -> dict[str, Any]:
    by_name: dict[str, list[dict[str, Any]]] = {}
    for descriptor in host_descriptors.values():
        by_name.setdefault(descriptor["resource_name"], []).append(descriptor)
    counts = {"source_descriptors_with_exact_name_candidate": 0,
              "exact_name_candidate_pairs": 0,
              "source_descriptors_with_key_window_equal_candidate": 0,
              "key_consumer_window_equal_candidate_pairs": 0,
              "host_descriptor_identity_reuses_emitted": 0}
    for descriptor in source_descriptors.values():
        candidates = by_name.get(descriptor["resource_name"], [])
        if candidates:
            counts["source_descriptors_with_exact_name_candidate"] += 1
            counts["exact_name_candidate_pairs"] += len(candidates)
        candidate_rows = []
        source_has_window_equal_candidate = False
        for candidate in sorted(candidates, key=lambda item: item["host_static_equipment_descriptor_id"]):
            equal_window = descriptor["raw_window_hex"] == candidate["raw_window_hex"]
            if equal_window:
                source_has_window_equal_candidate = True
                counts["key_consumer_window_equal_candidate_pairs"] += 1
            candidate_rows.append({
                "host_static_equipment_descriptor_id": candidate["host_static_equipment_descriptor_id"],
                "host_window_address": candidate["window_address"],
                "same_exact_resource_name": True,
                "key_consumer_window_bytes_equal": equal_window,
                "status": "KEY_CONSUMER_WINDOW_EQUAL_CANDIDATE" if equal_window
                          else "SAME_NAME_KEY_CONSUMER_WINDOW_DIFFERS",
                "identity_reuse_emitted": False,
                "full_record_equality": "UNKNOWN",
                "unresolved_technical_dependencies": [
                    "physical descriptor record boundaries and remaining consumers",
                    "host weapon-class condition crosswalk",
                    "source prerequisite-model to host model crosswalk",
                    "source resource lookup resolution to an actual archive entry",
                ],
            })
        descriptor["host_same_name_candidates"] = candidate_rows
        descriptor["host_candidate_status"] = (
            "NO_SAME_NAME_CANDIDATE_IN_CAPTURED_SET" if not candidates
            else "WINDOW_CANDIDATES_ONLY_NO_IDENTITY_REUSE"
        )
        if source_has_window_equal_candidate:
            counts["source_descriptors_with_key_window_equal_candidate"] += 1
    return counts


def build_static_equipment_projection(root: Path) -> dict[str, Any]:
    """Decode the captured four CMBS appearance rows and exact resource descriptors."""
    root = _root(root)
    native_path = root / "analysis/porting_wave55_native_cmbs.json"
    native = _load(native_path)
    _source_capture(native)
    filename_rules = _native_filename_rules(root, native)
    host_native = _load(root / "analysis/porting_wave55_native_cmsf2.json")
    rows, descriptor_ids = _decode_appearance_rows(native)
    descriptors, descriptor_status, source_prefix_rows = _decode_descriptors(native, descriptor_ids)
    host_descriptors, host_component_rows, host_prefix_rows = _decode_host_descriptors(host_native)
    host_candidate_summary = _attach_host_name_candidates(descriptors, host_descriptors)
    for row in rows:
        for record in row["equipment_records"]:
            descriptor = descriptors[str(record["source_static_equipment_descriptor_id"])]
            record["source_resource_name"] = descriptor["resource_name"]
            record["source_attachment_lookup_index"] = descriptor["source_attachment_lookup_index"]
            record["source_attachment_lookup_label"] = descriptor["source_attachment_lookup_label"]
            record["source_attachment_lookup_label_source"] = descriptor["source_attachment_lookup_label_source"]
            record["source_attachment_lookup_label_ref"] = descriptor["source_attachment_lookup_label_ref"]
            record["source_attachment_lookup_label_semantics"] = descriptor["source_attachment_lookup_label_semantics"]
            record["primary_source_filename"] = descriptor["primary_source_filename"]
            record["primary_source_filename_semantics"] = descriptor["primary_source_filename_semantics"]
            record["primary_native_lookup_key"] = descriptor["primary_native_lookup_key"]
            record["primary_native_lookup_key_status"] = descriptor["primary_native_lookup_key_status"]
            record["fallback_native_lookup_key"] = descriptor["fallback_native_lookup_key"]
            record["fallback_native_lookup_key_status"] = descriptor["fallback_native_lookup_key_status"]
            record["source_resource_status"] = (
                "RESOURCE_NAME_CAPTURED" if descriptor["resource_name"] else "EMPTY_NATIVE_RESOURCE_NAME"
            )
            record["source_resource_ref"] = record["source_descriptor_ref"]
            record["variant_selection_status"] = "CONDITIONAL_OR_PROBABILISTIC_VARIANT_NOT_SELECTED"

    active_records = sum(row["active_record_count"] for row in rows)
    zero_probability_records = sum(
        1 for row in rows for record in row["equipment_records"]
        if record["probability"]["raw_u32_bits"] == 0
    )
    conditional_records = sum(
        1 for row in rows for record in row["equipment_records"]
        if any(item["value_i32"] != 0 for item in record["weapon_class_conditions"])
    )
    prerequisite_records = sum(
        1 for row in rows for record in row["equipment_records"]
        if any(item["source_model_id_i32"] != 0 for item in record["prerequisite_model_ids"])
    )
    function = next(fn for fn in native["functions"] if fn.get("entry") == "006aac60")

    return {
        "schema": "aio.cmx2.personnel-static-equipment-source-projection.wave55.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "complete_host_appearance_rows_emitted": 0,
        "source_capture_ref": "analysis/porting_wave55_native_cmbs.json#/appearance_row_spans",
        "descriptor_capture_ref": "analysis/porting_wave55_native_cmbs.json#/static_equipment_key_windows",
        "native_evidence": {
            "program": native["program"],
            "mode": native["mode"],
            "source_consumer": "FUN_006AAC60",
            "source_consumer_entry": function["entry"],
            "source_consumer_listing_instruction_count": function.get("listing_instruction_count"),
            "appearance_result_to_soldier_348_evidence": {
                "source_functions": ["FUN_006A6070", "FUN_006A6330", "FUN_006AAC60"],
                "source_capture": "analysis/porting_wave55_native_cmbs.json",
                "note": "profile result selects the 0xFF0 payload row through Soldier+0x348; the indexed row leading DWORD is a separate scalar path",
            },
            "source_appearance_table_base": f"0x{APPEARANCE_BASE:08X}",
            "source_descriptor_key_window_base": f"0x{DESCRIPTOR_BASE:08X}",
            "source_name_view_offset_bytes": DESCRIPTOR_NAME_OFFSET,
            "host_descriptor_key_window_base": f"0x{HOST_DESCRIPTOR_BASE:08X}",
            "host_name_view_offset_bytes": DESCRIPTOR_NAME_OFFSET,
            "physical_descriptor_record_start": "UNKNOWN",
            "filename_rules": filename_rules,
            "record_layout": {
                "appearance_row_bytes": APPEARANCE_BYTES,
                "prefix_bytes": ROW_PREFIX_BYTES,
                "equipment_record_offset_bytes": ROW_PREFIX_BYTES,
                "equipment_record_stride_bytes": EQUIPMENT_RECORD_BYTES,
                "equipment_record_limit": EQUIPMENT_RECORD_LIMIT,
                "descriptor_id_offset_bytes": 0,
                "zero_descriptor_terminates": True,
                "probability_offset_bytes": 4,
                "probability_width_bytes": 4,
                "weapon_class_conditions_offset_bytes": 8,
                "weapon_class_conditions_count": CONDITION_COUNT,
                "weapon_class_condition_width_bytes": 4,
                "prerequisite_model_ids_offset_bytes": 0x58,
                "prerequisite_model_ids_count": PREREQUISITE_COUNT,
                "prerequisite_model_id_width_bytes": 4,
                "descriptor_key_window_stride_bytes": DESCRIPTOR_STRIDE,
                "persistent_key_dword_offset_bytes": 0,
                "prefix_lookup_index_offset_bytes": 4,
                "resource_name_offset_bytes": DESCRIPTOR_NAME_OFFSET,
                "physical_record_start": "UNKNOWN; captured bytes are consumer windows",
                "resource_name_termination": "NUL within the captured 0x3C-byte name view",
            },
        },
        "source_appearance_rows": rows,
        "source_descriptors": {
            "base": f"0x{DESCRIPTOR_BASE:08X}",
            "view_kind": "persistent_key_consumer_window",
            "stride_bytes": DESCRIPTOR_STRIDE,
            "name_view_offset_bytes": DESCRIPTOR_NAME_OFFSET,
            "capture_status": descriptor_status,
            "prefix_lookup_rows": source_prefix_rows,
            "entries": descriptors,
        },
        "host_descriptor_candidates": {
            "capture_ref": "analysis/porting_wave55_native_cmsf2.json#/host_static_equipment_key_windows",
            "captured_component_row_indices": host_component_rows,
            "captured_descriptor_row_count": len(host_descriptors),
            "candidate_rule": "exact resource_name equality; exact 0x3C persistent-key consumer windows compared; not a full-record comparison",
            "identity_reuse_reason": "the host weapon-class and prerequisite-model crosswalks plus actual source resource resolution are not implemented",
            "view_kind": "persistent_key_consumer_window",
            "physical_record_start": "UNKNOWN",
            "prefix_lookup_rows": host_prefix_rows,
            "entries": host_descriptors,
        },
        "summary": {
            "source_appearance_rows": len(rows),
            "source_active_static_equipment_records": active_records,
            "source_descriptor_ids_referenced": len(descriptor_ids),
            "source_descriptor_key_windows_captured": len(descriptors),
            "zero_probability_records": zero_probability_records,
            "records_with_nonzero_weapon_class_conditions": conditional_records,
            "records_with_nonzero_prerequisite_model_ids": prerequisite_records,
            "source_resource_names_captured": sum(bool(item["resource_name"]) for item in descriptors.values()),
            "record_resource_name_refs": sum(
                1 for row in rows for record in row["equipment_records"]
                if record["source_resource_status"] == "RESOURCE_NAME_CAPTURED"
            ),
            "host_descriptor_ids_mapped": 0,
            "host_resource_names_mapped": 0,
            **host_candidate_summary,
            "host_appearance_rows_emitted": 0,
        },
        "limits": [
            "Only the four source appearance-result rows 2, 7, 12, and 15 and their reached nonzero descriptor IDs are included.",
            "Descriptor bytes are persistent-key consumer windows at B61A44/B69E04, not proven physical row starts; resource names are read at window +0x08. Full record boundaries remain unknown.",
            "Nonzero prefix lookup indexes resolve attachment labels only. They do not alter the native MDR model lookup name; other descriptor consumers remain incomplete.",
            "The row prefix and bytes after the first zero descriptor sentinel are preserved as raw bytes and not assigned semantics.",
            "Probability values preserve raw float bits; zero bypasses the native random branch, while the exact nonzero outcome interpretation is not expanded here.",
            "Twenty condition DWORDs and four signed prerequisite model IDs are retained in the CMBS source domain; no CMSF2 condition/model mapping is inferred.",
            "Descriptor strings are source resource names. Variant selection, host descriptor identities, host appearance results, and complete personnel profiles remain unmapped.",
            "The native primary and fallback lookup keys are resource_name+'.mdr' and resource_name+'.txt'. These are lookup keys, not proof that matching disk/archive files exist.",
            "No assets are resolved or copied by this exporter; a later materializer must verify exact source archive entries and preserve native selection context.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    result = build_static_equipment_projection(args.root)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result["summary"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
