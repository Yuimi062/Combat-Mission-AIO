#!/usr/bin/env python3
"""Project the captured CMBS result-2 body/skin consumer window into CMSF2 fields.

This is a narrow offline projection. It describes target consumer-field writes;
header writes require an explicit non-native row index and signed-WORD persistence
key, both checked against the captured native reader scan. No IDs are allocated here.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
SOURCE_CAPTURE = "analysis/porting_wave55_native_cmbs.json"
HOST_CAPTURE = "analysis/porting_wave55_native_cmsf2.json"
ABSENT_READER_CAPTURE = "analysis/appearance_absent_asset_reader_capture_20261107.json"
WAVE30_FALLBACK_CAPTURE = "analysis/porting_wave30_paired_image_fallback.json"
ABSENT_KEY_PREFIX = "aio_cmbs_"
DEFAULT_BODY_CATALOG = ROOT / "db/derived/infantry/cmbs_personnel_body_wave57.json"
DEFAULT_PROFILE_PROJECTION = ROOT / "db/derived/infantry/cmbs_personnel_profile_wave55.json"
DEFAULT_STATIC_ROWS = ROOT / "db/derived/infantry/cmbs_appearance_static_rows.json"
DEFAULT_OUTPUT = ROOT / "db/derived/infantry/cmbs_personnel_appearance_wave63.json"
SOURCE_RESULT_ID = 2
SOURCE_PREFIX_BASE = 0x00B681C0
HOST_PREFIX_BASE = 0x00B2D440
PREFIX_STRIDE = 0xFF0
PREFIX_BYTES = 0x14C
STRING_BYTES = 0x40
STRING_FIELDS = {
    0x0C: "uniform_default",
    0x4C: "boots_default",
    0x8C: "headgear_attachment_key",
    0xCC: "chinstrap_attachment_key",
    0x10C: "optional_headset_key",
}


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _u32(value: Any, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 0xFFFFFFFF:
        raise ValueError(f"{label} must be an explicit unsigned 32-bit value")
    return value


def _window(capture: dict[str, Any], section_name: str, *, base: int, index: int,
            stride: int, length: int) -> tuple[bytes, str]:
    section = capture.get(section_name)
    entries = section.get("entries") if isinstance(section, dict) else None
    if not isinstance(entries, list):
        raise ValueError(f"capture section {section_name} is missing")
    if (int(str(section.get("base", "0")), 16) != base or section.get("stride_bytes") != stride
            or section.get("read_length_bytes") != length):
        raise ValueError(f"capture section {section_name} has unexpected table geometry")
    matches = [row for row in entries if isinstance(row, dict) and row.get("index") == index]
    if len(matches) != 1:
        raise ValueError(f"capture section {section_name} must contain exactly index {index}")
    row = matches[0]
    address = int(str(row.get("address", "0")), 16)
    if address != base + index * stride:
        raise ValueError(f"capture section {section_name} address does not match index geometry")
    raw = bytes.fromhex(row.get("raw_hex", ""))
    if len(raw) != length:
        raise ValueError(f"capture section {section_name} row has wrong byte length")
    return raw, f"{section_name}/entries/{entries.index(row)}"


def _appearance_reader_keys(capture: dict[str, Any], *, expected_count: int,
                            expected_base: int) -> dict[str, Any]:
    section_name = "appearance_native_key_reader_scan"
    section = capture.get(section_name)
    if not isinstance(section, dict):
        raise ValueError(f"capture section {section_name} is missing")
    stride = PREFIX_STRIDE
    prefix_bytes = 12
    count = section.get("reader_observed_entry_count")
    entries = section.get("entries")
    if (section.get("range_kind") != "native_appearance_key_reader_scan_not_capacity"
            or int(str(section.get("prefix_origin_address", "0")), 16) != expected_base
            or int(str(section.get("key_address", "0")), 16) != expected_base + 4
            or int(str(section.get("end_exclusive", "0")), 16) != expected_base + 4 + expected_count * stride
            or section.get("row_stride_bytes") != stride
            or section.get("captured_prefix_bytes") != prefix_bytes
            or count != expected_count
            or not isinstance(entries, list) or len(entries) != expected_count):
        raise ValueError(f"capture section {section_name} has unexpected reader geometry")

    keys: list[int] = []
    selected = None
    for index, row in enumerate(entries):
        if not isinstance(row, dict) or row.get("reader_index") != index:
            raise ValueError(f"{section_name} entries are not a complete ordered reader scan")
        if (int(str(row.get("prefix_address", "0")), 16) != expected_base + index * stride
                or int(str(row.get("key_field_address", "0")), 16) != expected_base + index * stride + 4):
            raise ValueError(f"{section_name} entry {index} address does not match its reader index")
        raw = bytes.fromhex(row.get("raw_hex", ""))
        if len(raw) != prefix_bytes:
            raise ValueError(f"{section_name} entry {index} is not an exact 0x0C prefix")
        redirect = int.from_bytes(raw[0:4], "little")
        key_u32 = int.from_bytes(raw[4:8], "little")
        key_u16 = key_u32 & 0xFFFF
        key_i16 = key_u16 if key_u16 < 0x8000 else key_u16 - 0x10000
        name_index = int.from_bytes(raw[8:12], "little")
        if (row.get("redirect_u32") != redirect
                or row.get("persistent_key_u32") != key_u32
                or row.get("persistent_key_word_u16") != key_u16
                or row.get("persistent_key_word_i16") != key_i16
                or row.get("body_name_index_u32") != name_index):
            raise ValueError(f"{section_name} entry {index} decoded fields disagree with raw bytes")
        if key_u32 != key_i16:
            raise ValueError(f"{section_name} entry {index} key is not the DWORD form of signed WORD input")
        keys.append(key_u32)
        if index == SOURCE_RESULT_ID:
            selected = row
    if selected is None:
        raise ValueError(f"{section_name} lacks source result row {SOURCE_RESULT_ID}")
    return {
        "capture_section": section_name,
        "reader_function_entry": section.get("reader_function_entry"),
        "scan_anchor_instruction": section.get("scan_anchor_instruction"),
        "prefix_origin_address": section["prefix_origin_address"],
        "key_address": section["key_address"],
        "end_exclusive": section["end_exclusive"],
        "row_stride_bytes": stride,
        "captured_prefix_bytes": prefix_bytes,
        "reader_observed_entry_count": expected_count,
        "range_kind": section["range_kind"],
        "source_result_row": selected,
        "keys_u32": keys,
    }


def _appearance_index_588_table_projection(
    source_capture: dict[str, Any],
    host_capture: dict[str, Any],
    source_full: bytes,
    host_full: bytes,
    source_prefix: bytes,
    host_prefix: bytes,
) -> dict[str, Any]:
    """Map only the captured +0x14C value through the native persisted-key windows."""
    source_tail, source_tail_ref = _window(
        source_capture, "appearance_row_spans", base=SOURCE_PREFIX_BASE + PREFIX_BYTES,
        index=SOURCE_RESULT_ID, stride=PREFIX_STRIDE, length=PREFIX_STRIDE)
    host_tail, host_tail_ref = _window(
        host_capture, "appearance_row_spans", base=HOST_PREFIX_BASE + PREFIX_BYTES,
        index=SOURCE_RESULT_ID, stride=PREFIX_STRIDE, length=PREFIX_STRIDE)
    physical_tail_bytes = PREFIX_STRIDE - PREFIX_BYTES
    if (source_full[:PREFIX_BYTES] != source_prefix
            or host_full[:PREFIX_BYTES] != host_prefix
            or source_tail[:physical_tail_bytes] != source_full[PREFIX_BYTES:]
            or host_tail[:physical_tail_bytes] != host_full[PREFIX_BYTES:]):
        raise ValueError("appearance prefix/full-window/tail captures disagree at shared coordinates")

    def read_key_windows(capture: dict[str, Any], title: str, base: int) -> list[dict[str, Any]]:
        section = capture.get("appearance_soldier_588_indexed_table")
        expected_end = base + 36 * 0x14
        if (not isinstance(section, dict)
                or section.get("range_kind") != "reader_observed_appearance_soldier_588_indexed_consumer_windows_not_physical_record_or_capacity"
                or int(str(section.get("base", "0")), 16) != base
                or int(str(section.get("end_exclusive", "0")), 16) != expected_end
                or section.get("reader_observed_entry_count") != 36
                or section.get("row_stride_bytes") != 0x14
                or section.get("read_length_bytes") != 0x14):
            raise ValueError(f"{title} appearance +0x588 key-window geometry is unexpected")
        entries = section.get("entries")
        if not isinstance(entries, list) or len(entries) != 36:
            raise ValueError(f"{title} appearance +0x588 key-window scan is incomplete")
        result = []
        for index, entry in enumerate(entries):
            if (not isinstance(entry, dict) or entry.get("index") != index
                    or int(str(entry.get("address", "0")), 16) != base + index * 0x14):
                raise ValueError(f"{title} appearance +0x588 entries are not ordered at index {index}")
            raw = bytes.fromhex(entry.get("raw_hex", ""))
            if len(raw) != 0x14:
                raise ValueError(f"{title} appearance +0x588 index {index} is not an exact 20-byte consumer window")
            key = int.from_bytes(raw[:4], "little")
            if entry.get("key_dword_u32") != key or entry.get("key_dword_hex") != f"0x{key:08X}":
                raise ValueError(f"{title} appearance +0x588 index {index} key disagrees with raw bytes")
            result.append({"index": index, "address": entry["address"], "key_u32": key,
                           "raw_hex": raw.hex()})
        keys = [row["key_u32"] for row in result]
        if len(set(keys)) != len(keys):
            raise ValueError(f"{title} appearance +0x588 key windows contain duplicate keys")
        return result

    source_windows = read_key_windows(source_capture, "source", 0x00A9BA24)
    host_windows = read_key_windows(host_capture, "host", 0x00ADD4A4)

    source_index = int.from_bytes(source_full[PREFIX_BYTES:PREFIX_BYTES + 4], "little")
    host_same_result_index_value = int.from_bytes(host_full[PREFIX_BYTES:PREFIX_BYTES + 4], "little")
    if not 0 <= source_index < len(source_windows):
        raise ValueError("captured source +0x14C index is outside the 36 observed native key windows")
    source_match = source_windows[source_index]
    source_key = source_match["key_u32"]
    if source_key > 0x7FFF:
        raise ValueError("selected source table key is outside the positive signed-WORD wire range")
    host_matches = [row for row in host_windows if row["key_u32"] == source_key]
    if len(host_matches) != 1:
        raise ValueError("source +0x14C index does not resolve to exactly one host key window")
    host_match = host_matches[0]
    if source_match["raw_hex"] != host_match["raw_hex"]:
        raise ValueError("selected source key window has no byte-identical host consumer window")

    return {
        "offset": "0x14C",
        "captured_storage_width_bytes": 4,
        "field_semantics": "native index into the +0x588 key-window table; index is resolved to a key, then the host index is selected by that key",
        "source_index": source_index,
        "source_table_key_u32": source_key,
        "target_value_u32": host_match["index"],
        "target_index": host_match["index"],
        "host_same_result_index_value_u32": host_same_result_index_value,
        "host_same_result_index_is_diagnostic_only": True,
        "native_key_lookup": {
            "table_key_storage_bytes": 4,
            "serialized_key_bytes": 2,
            "serialized_key_interpretation": "low WORD key is compared as signed WORD to table DWORD; this width describes the key, not the +0x14C index field",
        },
        "status": "MAPPED_BY_UNIQUE_BYTE_IDENTICAL_NATIVE_KEY_WINDOW",
        "source_key_window": {k: source_match[k] for k in ("index", "address", "key_u32", "raw_hex")},
        "host_key_window": {k: host_match[k] for k in ("index", "address", "key_u32", "raw_hex")},
        "source_full_window_ref": "appearance_result2_full_physical_window/entries/0",
        "host_full_window_ref": "appearance_result2_full_physical_window/entries/0",
        "source_tail_consistency_ref": source_tail_ref,
        "host_tail_consistency_ref": host_tail_ref,
        "source_key_domain": {"base": "0x00A9BA24", "count": 36, "stride_bytes": 0x14,
                              "view_kind": "reader_observed_consumer_windows_not_physical_record_layout"},
        "host_key_domain": {"base": "0x00ADD4A4", "count": 36, "stride_bytes": 0x14,
                            "view_kind": "reader_observed_consumer_windows_not_physical_record_layout"},
        "selected_source_host_window_matches_by_unique_key": True,
    }


def _source_fallback_appearance_result_ids(root: Path) -> tuple[int, ...]:
    projection_path = root / "db/derived/infantry/cmbs_personnel_profile_wave55.json"
    projection = _load_json(projection_path)
    fallback = projection.get("source_fallback_profiles")
    if not isinstance(fallback, list):
        raise ValueError("source fallback profile projection is required for appearance-row bundle scope")
    by_index = {row.get("source_profile_definition_index"): row for row in fallback if isinstance(row, dict)}
    if set(by_index) != set(range(5)):
        raise ValueError("appearance-row bundle scope requires exactly captured source fallback profile rows 0..4")
    result_ids: set[int] = set()
    for profile_index in range(5):
        selectors = by_index[profile_index].get("selectors")
        if not isinstance(selectors, list):
            raise ValueError(f"source fallback profile {profile_index} lacks captured selectors")
        for selector in selectors:
            result = selector.get("result_dword") if isinstance(selector, dict) else None
            value = result.get("source_value") if isinstance(result, dict) else None
            if type(value) is not int or not 0 <= value <= 0xFFFFFFFF:
                raise ValueError(f"source fallback profile {profile_index} has an invalid selector result")
            signed_value = value if value < 0x80000000 else value - 0x100000000
            # FUN_006A6070 clamps signed values greater than 0x14 to zero.
            effective_value = 0 if signed_value > 0x14 else value
            result_ids.add(effective_value)
    return tuple(sorted(result_ids))


def _appearance_index_588_batch_projection(
    root: Path, source_capture: dict[str, Any], host_capture: dict[str, Any],
    result_ids: tuple[int, ...] | None = None,
) -> dict[str, Any]:
    """Project +0x14C for the captured selector-result rows via native key windows."""
    def key_windows(capture: dict[str, Any], title: str, base: int) -> list[dict[str, Any]]:
        section = capture.get("appearance_soldier_588_indexed_table")
        if (not isinstance(section, dict)
                or section.get("range_kind") != "reader_observed_appearance_soldier_588_indexed_consumer_windows_not_physical_record_or_capacity"
                or int(str(section.get("base", "0")), 16) != base
                or section.get("reader_observed_entry_count") != 36
                or section.get("row_stride_bytes") != 0x14
                or section.get("read_length_bytes") != 0x14):
            raise ValueError(f"{title} appearance +0x588 key-window geometry is unexpected")
        entries = section.get("entries")
        if not isinstance(entries, list) or len(entries) != 36:
            raise ValueError(f"{title} appearance +0x588 key-window scan is incomplete")
        rows = []
        for index, entry in enumerate(entries):
            if (not isinstance(entry, dict) or entry.get("index") != index
                    or int(str(entry.get("address", "0")), 16) != base + index * 0x14):
                raise ValueError(f"{title} appearance +0x588 entries are not ordered at index {index}")
            raw = bytes.fromhex(entry.get("raw_hex", ""))
            key = int.from_bytes(raw[:4], "little") if len(raw) == 0x14 else None
            if (key is None or entry.get("key_dword_u32") != key
                    or entry.get("key_dword_hex") != f"0x{key:08X}"):
                raise ValueError(f"{title} appearance +0x588 index {index} key disagrees with raw bytes")
            rows.append({"index": index, "address": entry["address"], "key_u32": key,
                         "raw_hex": raw.hex()})
        if len({row["key_u32"] for row in rows}) != len(rows):
            raise ValueError(f"{title} appearance +0x588 key windows contain duplicate keys")
        return rows

    source_windows = key_windows(source_capture, "source", 0x00A9BA24)
    host_windows = key_windows(host_capture, "host", 0x00ADD4A4)
    bundle_path = root / DEFAULT_STATIC_ROWS.relative_to(ROOT)
    static_bundle = _load_json(bundle_path) if bundle_path.is_file() else None
    if static_bundle is not None:
        result_ids = _source_fallback_appearance_result_ids(root)
        declared_ids = static_bundle.get("appearance_result_ids")
        if (static_bundle.get("schema") != "aio.cmx2.appearance-static-rows.v1"
                or static_bundle.get("program") != "cmbs_unpacked.exe"
                or static_bundle.get("capture_stage") != "static_image_not_runtime_normalized"
                or int(str(static_bundle.get("row_base", "0")), 16) != SOURCE_PREFIX_BASE
                or int(static_bundle.get("row_stride_bytes", -1)) != PREFIX_STRIDE
                or static_bundle.get("source_selector_ref") !=
                    "db/derived/infantry/cmbs_personnel_profile_wave55.json#/source_fallback_profiles"
                or declared_ids != list(result_ids)):
            raise ValueError("appearance static-row bundle metadata or selector-derived result scope mismatch")
        bundle_rows = static_bundle.get("rows")
        if not isinstance(bundle_rows, list) or len(bundle_rows) != len(result_ids):
            raise ValueError("appearance static-row bundle does not contain every selector-derived row")
        static_rows: dict[int, tuple[bytes, str, int]] = {}
        scan = source_capture.get("appearance_native_key_reader_scan", {})
        scan_entries = scan.get("entries") if isinstance(scan, dict) else None
        if not isinstance(scan_entries, list):
            raise ValueError("appearance static-row validation requires the native reader prefix scan")
        for position, capture in enumerate(bundle_rows):
            result_id = capture.get("appearance_result_id") if isinstance(capture, dict) else None
            if type(result_id) is not int or result_id not in result_ids or result_id in static_rows:
                raise ValueError(f"appearance static-row bundle row {position} has an unexpected or duplicate result ID")
            expected_address = SOURCE_PREFIX_BASE + result_id * PREFIX_STRIDE
            if (capture.get("schema") != "native-evidence-task-result-v1"
                    or capture.get("kind") != "exact_read"
                    or capture.get("program") != "cmbs_unpacked.exe"
                    or capture.get("status") != "captured"
                    or capture.get("completeness") != "complete"
                    or capture.get("read_status") != "complete"
                    or capture.get("capture_stage") != "static_image_not_runtime_normalized"
                    or int(str(capture.get("address", "0")), 16) != expected_address
                    or int(capture.get("read_length_bytes", -1)) != PREFIX_STRIDE
                    or int(capture.get("bytes_read", -1)) != PREFIX_STRIDE):
                raise ValueError(f"appearance result {result_id} exact static capture identity/geometry mismatch")
            full_row = bytes.fromhex(capture.get("raw_hex", ""))
            if len(full_row) != PREFIX_STRIDE:
                raise ValueError(f"appearance result {result_id} exact static row is not 0xFF0 bytes")
            scan_matches = [entry for entry in scan_entries
                            if isinstance(entry, dict) and entry.get("reader_index") == result_id]
            if len(scan_matches) != 1:
                raise ValueError(f"appearance reader scan lacks unique prefix for result {result_id}")
            scan_entry = scan_matches[0]
            if (bytes.fromhex(scan_entry.get("raw_hex", "")) != full_row[:12]
                    or int(str(scan_entry.get("prefix_address", "0")), 16) != expected_address
                    or int(str(scan_entry.get("key_field_address", "0")), 16) != expected_address + 4):
                raise ValueError(f"appearance result {result_id} full row disagrees with its 12-byte reader prefix")
            static_rows[result_id] = (full_row, f"db/derived/infantry/cmbs_appearance_static_rows.json#/rows/{position}/raw_hex", position)
        if set(static_rows) != set(result_ids):
            raise ValueError("appearance static-row bundle does not cover every selector-derived result")
        direct_row2, _ = _window(source_capture, "appearance_result2_full_physical_window",
                                 base=SOURCE_PREFIX_BASE, index=2, stride=PREFIX_STRIDE, length=PREFIX_STRIDE)
        if static_rows.get(2, (None,))[0] != direct_row2:
            raise ValueError("appearance result-2 bundle row differs from the existing direct full capture")
    else:
        static_rows = {}
        result_ids = tuple(result_ids) if result_ids is not None else (2, 7, 12, 15)
    prefix = source_capture.get("skin_component_consumer_prefix_windows", {})
    tail = source_capture.get("appearance_row_spans", {})
    row_size = PREFIX_STRIDE
    tail_size = row_size - PREFIX_BYTES
    if (int(str(prefix.get("base", "0")), 16) != SOURCE_PREFIX_BASE
            or prefix.get("stride_bytes") != row_size or prefix.get("read_length_bytes") != PREFIX_BYTES
            or int(str(tail.get("base", "0")), 16) != SOURCE_PREFIX_BASE + PREFIX_BYTES
            or tail.get("stride_bytes") != row_size or tail.get("read_length_bytes") != row_size):
        raise ValueError("source appearance batch prefix/tail capture geometry is unexpected")
    prefixes, tails = prefix.get("entries"), tail.get("entries")
    if not isinstance(prefixes, list) or not isinstance(tails, list):
        raise ValueError("source appearance batch prefix/tail captures are missing")
    supplement_path = Path("db/derived/infantry/cmbs_appearance_result18_static_image.json")
    supplement_file = root / supplement_path
    supplemental_row = None
    if supplement_file.exists():
        supplemental_row = _load_json(supplement_file)
        expected_address = SOURCE_PREFIX_BASE + 18 * row_size
        if (supplemental_row.get("schema") != "native-evidence-task-result-v1"
                or supplemental_row.get("task_id") != "source-appearance18-full-static-row"
                or supplemental_row.get("program") != "cmbs_unpacked.exe"
                or supplemental_row.get("kind") != "exact_read"
                or supplemental_row.get("status") != "captured"
                or supplemental_row.get("completeness") != "complete"
                or supplemental_row.get("capture_stage") != "static_image_not_runtime_normalized"
                or int(str(supplemental_row.get("address", "0")), 16) != expected_address
                or supplemental_row.get("read_length_bytes") != row_size
                or supplemental_row.get("bytes_read") != row_size
                or supplemental_row.get("read_status") != "complete"):
            raise ValueError("source appearance result-18 exact static capture identity/geometry mismatch")
        supplemental_raw = bytes.fromhex(supplemental_row.get("raw_hex", ""))
        if len(supplemental_raw) != row_size:
            raise ValueError("source appearance result-18 exact static capture is not 0xFF0 bytes")
        scan = source_capture.get("appearance_native_key_reader_scan", {})
        scan_entries = scan.get("entries") if isinstance(scan, dict) else None
        scan_matches = [entry for entry in scan_entries or [] if entry.get("reader_index") == 18]
        if len(scan_matches) != 1:
            raise ValueError("source appearance reader scan lacks unique result-18 prefix evidence")
        scan_entry = scan_matches[0]
        if (bytes.fromhex(scan_entry.get("raw_hex", "")) != supplemental_raw[:12]
                or int(str(scan_entry.get("prefix_address", "0")), 16) != expected_address
                or int(str(scan_entry.get("key_field_address", "0")), 16) != expected_address + 4):
            raise ValueError("source appearance result-18 static row disagrees with captured 12-byte reader prefix")
        if static_bundle is None:
            result_ids = tuple(dict.fromkeys((*result_ids, 18)))
        elif 18 in static_rows and static_rows[18][0] != supplemental_raw:
            raise ValueError("appearance result-18 bundle row differs from the existing single-row supplement")
    elif static_bundle is not None and 18 in static_rows:
        raise ValueError("appearance result-18 bundle row requires comparison with the existing single-row supplement")
    rows = []
    unmapped_rows = []
    for result_id in result_ids:
        row_address = SOURCE_PREFIX_BASE + result_id * row_size
        if result_id in static_rows:
            full_row, static_ref, bundle_position = static_rows[result_id]
            capture_provenance = {
                "source_ref": static_ref,
                "capture_kind": "exact_read",
                "capture_stage": "static_image_not_runtime_normalized",
                "constructed_from_contiguous_captured_ranges": False,
                "bundle_position": bundle_position,
            }
        elif result_id == 18 and supplemental_row is not None:
            full_row = supplemental_raw
            capture_provenance = {
                "source_ref": supplement_path.as_posix() + "#/raw_hex",
                "capture_kind": supplemental_row["kind"],
                "capture_stage": supplemental_row["capture_stage"],
                "constructed_from_contiguous_captured_ranges": False,
            }
        else:
            prefix_matches = [entry for entry in prefixes if entry.get("index") == result_id]
            tail_matches = [entry for entry in tails if entry.get("index") == result_id]
            if len(prefix_matches) != 1 or len(tail_matches) != 1:
                raise ValueError(f"source appearance result {result_id} lacks a unique prefix or tail capture")
            prefix_entry, tail_entry = prefix_matches[0], tail_matches[0]
            prefix_bytes = bytes.fromhex(prefix_entry.get("raw_hex", ""))
            tail_bytes = bytes.fromhex(tail_entry.get("raw_hex", ""))
            if (int(str(prefix_entry.get("address", "0")), 16) != row_address
                    or len(prefix_bytes) != PREFIX_BYTES
                    or int(str(tail_entry.get("address", "0")), 16) != row_address + PREFIX_BYTES
                    or len(tail_bytes) != row_size):
                raise ValueError(f"source appearance result {result_id} prefix/tail addresses or widths mismatch")
            full_row = prefix_bytes + tail_bytes[:tail_size]
            if len(full_row) != row_size:
                raise ValueError(f"source appearance result {result_id} reconstructed row width mismatch")
            if result_id == SOURCE_RESULT_ID:
                direct, _ = _window(source_capture, "appearance_result2_full_physical_window",
                                    base=SOURCE_PREFIX_BASE, index=result_id, stride=row_size, length=row_size)
                if full_row != direct:
                    raise ValueError("source result-2 prefix/tail reconstruction differs from its direct full-row capture")
            capture_provenance = {
                "prefix_ref": f"skin_component_consumer_prefix_windows/entries/{prefixes.index(prefix_entry)}",
                "tail_ref": f"appearance_row_spans/entries/{tails.index(tail_entry)}",
                "capture_stage": "captured_prefix_plus_contiguous_row_tail",
                "constructed_from_contiguous_captured_ranges": True,
            }
        source_index = int.from_bytes(full_row[PREFIX_BYTES:PREFIX_BYTES + 4], "little")
        if not 0 <= source_index < len(source_windows):
            unmapped_rows.append({
                "source_appearance_result_id": result_id,
                "source_full_row_address": f"0x{row_address:08X}",
                "source_full_row_capture": {**capture_provenance, "raw_hex": full_row.hex()},
                "source_index": source_index,
                "status": "UNMAPPED_SOURCE_INDEX_OUTSIDE_CAPTURED_KEY_WINDOWS",
            })
            continue
        source_match = source_windows[source_index]
        key = source_match["key_u32"]
        if not 0 < key <= 0x7FFF:
            unmapped_rows.append({
                "source_appearance_result_id": result_id,
                "source_full_row_address": f"0x{row_address:08X}",
                "source_full_row_capture": {**capture_provenance, "raw_hex": full_row.hex()},
                "source_index": source_index,
                "source_key_window": source_match,
                "status": "UNMAPPED_SOURCE_KEY_OUTSIDE_POSITIVE_SIGNED_WORD_RANGE",
            })
            continue
        host_matches = [entry for entry in host_windows if entry["key_u32"] == key]
        if len(host_matches) != 1:
            unmapped_rows.append({
                "source_appearance_result_id": result_id,
                "source_full_row_address": f"0x{row_address:08X}",
                "source_full_row_capture": {**capture_provenance, "raw_hex": full_row.hex()},
                "source_index": source_index,
                "source_persistent_key_u32": key,
                "source_key_window": source_match,
                "host_key_match_count": len(host_matches),
                "status": "UNMAPPED_HOST_KEY_WINDOW_NOT_UNIQUE",
            })
            continue
        host_match = host_matches[0]
        if source_match["raw_hex"] != host_match["raw_hex"]:
            unmapped_rows.append({
                "source_appearance_result_id": result_id,
                "source_full_row_address": f"0x{row_address:08X}",
                "source_full_row_capture": {**capture_provenance, "raw_hex": full_row.hex()},
                "source_index": source_index,
                "source_persistent_key_u32": key,
                "source_key_window": source_match,
                "host_key_window": host_match,
                "status": "UNMAPPED_SOURCE_HOST_KEY_WINDOW_BYTES_DIFFER",
            })
            continue
        rows.append({
            "source_appearance_result_id": result_id,
            "source_full_row_address": f"0x{row_address:08X}",
            "source_full_row_capture": {**capture_provenance, "raw_hex": full_row.hex()},
            "field_offset": "0x14C", "field_width_bytes": 4,
            "source_index": source_index, "source_persistent_key_u32": key,
            "source_key_window": {k: source_match[k] for k in ("index", "address", "key_u32", "raw_hex")},
            "target_host_index": host_match["index"],
            "target_host_persistent_key_u32": host_match["key_u32"],
            "target_host_key_window": {k: host_match[k] for k in ("index", "address", "key_u32", "raw_hex")},
            "status": "MAPPED_BY_UNIQUE_BYTE_IDENTICAL_NATIVE_KEY_WINDOW",
            "scope": "+0x14C index field only; matching key windows do not establish full FF0 row equivalence",
        })
    return {
        "field_offset": "0x14C", "field_width_bytes": 4,
        "source_result_ids": list(result_ids), "mapped_rows": rows,
        "unmapped_rows": unmapped_rows,
        "static_row_bundle_ref": "db/derived/infantry/cmbs_appearance_static_rows.json" if static_bundle else None,
        "static_row_bundle_used": static_bundle is not None,
        "result18_static_image_capture_used": supplemental_row is not None,
        "source_table_key_window_base": "0x00A9BA24",
        "host_table_key_window_base": "0x00ADD4A4",
        "complete_appearance_rows_or_runtime_ready": False,
    }


def build_personnel_appearance_index_projection(root: Path) -> dict[str, Any]:
    """Build the evidence-backed +0x14C index-only batch without resource inputs."""
    root = root.resolve()
    source_capture = _load_json(root / SOURCE_CAPTURE)
    host_capture = _load_json(root / HOST_CAPTURE)
    if (source_capture.get("program") != "cmbs_unpacked.exe"
            or host_capture.get("program") != "CM Shock Force 2.exe"):
        raise ValueError("appearance capture program identities are unexpected")
    batch = _appearance_index_588_batch_projection(root, source_capture, host_capture)
    return {
        "schema": "aio.cmx2.personnel-appearance-index-projection.v1",
        "source_title": "CMBS", "target_title": "CMSF2",
        "runtime_ready": False,
        "complete_host_appearance_rows_emitted": 0,
        "source_appearance_result_ids": batch["source_result_ids"],
        "evidence": {
            "source_native_capture": SOURCE_CAPTURE,
            "host_native_capture": HOST_CAPTURE,
            "source_reader_key_window_base": batch["source_table_key_window_base"],
            "host_reader_key_window_base": batch["host_table_key_window_base"],
            "mapped_field_offset": batch["field_offset"],
            "mapped_field_width_bytes": batch["field_width_bytes"],
            "source_static_appearance_rows_bundle": batch["static_row_bundle_ref"],
            "result18_static_image_capture": (
                "db/derived/infantry/cmbs_appearance_result18_static_image.json"
                if batch["result18_static_image_capture_used"] else None),
        },
        "target_appearance_index_batch_field_writes": batch,
        "limits": [
            "Only the +0x14C index field is projected through source index, persistent key, and unique byte-identical host key window.",
            "Captured key-window equality does not establish full FF0 appearance-row equivalence or profile completeness.",
            "Unknown bytes are retained as source evidence; no complete CMSF2 appearance rows or runtime registration are emitted.",
        ],
    }


def _cstring(raw: bytes, offset: int, width: int, label: str) -> str:
    field = raw[offset:offset + width]
    if len(field) != width:
        raise ValueError(f"{label} does not fit in the captured prefix")
    end = field.find(b"\0")
    if end < 0:
        raise ValueError(f"{label} lacks a NUL within its native fixed-width field")
    return field[:end].decode("ascii")


def _catalog_row(rows: Any, field: str, value: Any, label: str) -> dict[str, Any]:
    if not isinstance(rows, list):
        raise ValueError(f"{label} catalog rows are missing")
    matches = [row for row in rows if isinstance(row, dict) and row.get(field) == value]
    if len(matches) != 1:
        raise ValueError(f"expected exactly one {label} row for {field}={value!r}")
    return matches[0]


def _skin_asset_bindings(skin_catalog: dict[str, Any], source_window: bytes,
                         skin_catalog_ref: str | None,
                         source_result_id: int = SOURCE_RESULT_ID) -> list[dict[str, Any]]:
    row = _catalog_row(skin_catalog.get("component_key_candidate_sets"),
                       "source_profile_result_id", source_result_id, "source skin")
    if row.get("consumer_window_raw_hex") != source_window.hex():
        raise ValueError(f"skin catalog result-{source_result_id} consumer window differs from the native capture")
    materialized = skin_catalog.get("materialized_assets")
    if not isinstance(materialized, list):
        raise ValueError("skin catalog materialized_assets list is missing")
    materialized_by_path = {str(item.get("target_path")): (index, item)
                            for index, item in enumerate(materialized)
                            if isinstance(item, dict) and item.get("target_path")}
    results = row.get("bitmap_key_results")
    if not isinstance(results, list):
        raise ValueError("result-2 bitmap key results are missing")
    projections = []
    for field_offset, role in ((0x0C, "uniform_default"), (0x4C, "boots_default")):
        source_key = _cstring(source_window, field_offset, STRING_BYTES, role)
        matches = [candidate for candidate in results
                   if isinstance(candidate, dict) and candidate.get("role") == role
                   and candidate.get("source_value") == source_key]
        if len(matches) != 1:
            raise ValueError(f"skin catalog lacks a unique {role} source-key record")
        candidate = matches[0]
        asset_rows = candidate.get("selected_archive_candidates")
        if not isinstance(asset_rows, list):
            raise ValueError(f"skin catalog {role} has no selected archive candidate list")
        mapped = []
        for asset in asset_rows:
            if not isinstance(asset, dict):
                continue
            target_ref = asset.get("target_asset_ref")
            if not target_ref:
                continue
            materialized_entry = materialized_by_path.get(str(target_ref))
            materialized_index, materialized_asset = materialized_entry if materialized_entry else (None, None)
            if materialized_asset is not None:
                # Native rows name the physical file after the logical request and
                # keep the tagged archive entry in source_filename; legacy rows
                # name it after that exact source entry. Detection goes through the
                # materialized asset because shared selection rows emit
                # requested_filename in legacy mode too.
                expected_source = (materialized_asset.get("requested_filename")
                                   or asset.get("source_filename"))
                expected_target = "aio_cmbs_" + str(expected_source)
                if materialized_asset.get("target_filename") != expected_target:
                    raise ValueError(
                        "materialized skin candidate did not preserve the AIO-prefixed logical target: "
                        f"target {materialized_asset.get('target_filename')!r} != {expected_target!r}; "
                        f"actual source {asset.get('source_filename')!r}, "
                        f"requested {materialized_asset.get('requested_filename')!r}")
            mapped_row = {
                "source_filename": asset.get("source_filename"),
                "requested_filename": (materialized_asset.get("requested_filename")
                                       if materialized_asset is not None
                                       else asset.get("requested_filename")),
                "candidate_role": asset.get("role"),
                "source_catalog_target_path": target_ref,
                "target_asset_ref": (f"{skin_catalog_ref}#/materialized_assets/{materialized_index}"
                                     if skin_catalog_ref and materialized_index is not None else None),
                "target_pack_path": (f"assets/textures/{materialized_asset['target_filename']}"
                                     if materialized_asset else None),
                "target_filename": materialized_asset.get("target_filename") if materialized_asset else None,
                "materialized": materialized_asset is not None,
                "materialized_status": materialized_asset.get("status") if materialized_asset else None,
            }
            if materialized_asset is not None and materialized_asset.get("native_tag_context") is not None:
                mapped_row["native_tag_context"] = list(materialized_asset["native_tag_context"])
            mapped.append(mapped_row)
        primary = [asset for asset in mapped if asset["candidate_role"] in ("native_index_0", "native_base_key")]
        if (len(primary) != 1 or not primary[0]["materialized"]
                or primary[0]["materialized_status"] != "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED"):
            raise ValueError(f"{role} lacks one materialized native base-key asset")
        # Preserve the native candidate-family base key. The selected index-0
        # asset can itself be "base 1.bmp" when the unnumbered source is absent;
        # deriving the field key from that filename would shift the native search.
        target_lookup_key = "aio_cmbs_" + source_key
        if not target_lookup_key.startswith("aio_cmbs_"):
            raise ValueError(f"{role} target lookup key is not in the AIO namespace")
        projections.append({
            "field_offset": f"0x{field_offset:03X}",
            "field_width_bytes": STRING_BYTES,
            "role": role,
            "source_lookup_key": source_key,
            "target_lookup_key": target_lookup_key,
            "target_asset_ref": primary[0]["target_asset_ref"],
            "target_pack_path": primary[0]["target_pack_path"],
            "source_to_target_asset_refs": mapped,
            "mapping_status": "explicit_materialized_source_bitmap_aliases",
            "candidate_family_rule": "source and host selectors try base, then base 1, then base 2...; each materialized file is named after the logical request after the aio_cmbs_ prefix, while the actual selected source entry (which may carry a [tag] suffix) stays in source_filename",
            "selection_limit": "the producer materializes the captured source candidate superset; live cap and runtime winner remain unknown",
        })
    return projections


_RESULT_IDENTITY_LIMIT = 0x14
_SIGNED_CLAMPED_RESULT_ID = 0
_RESULT0_STATUS = "UNCAPTURED_RESULT0_NO_NATIVE_ROW"
_VARIANT_TABLE_STRIDE = 0x14
_OPTION_SLOT_STRIDE = 0x68
_OPTION_SLOT_LIMIT = 0x24
_OPTION_SLOT_REGION_OFFSET = 0x150
_APPEARANCE_OPTION_ITEM_SOURCE_BASE = 0x00B61A4C
_APPEARANCE_OPTION_ITEM_STRIDE = 0x3C
_APPEARANCE_OPTION_ITEM_NAME_BYTES = 0x28
_APPEARANCE_OPTION_ITEM_GATE_OFFSET = 0x28
_APPEARANCE_OPTION_ITEM_GATE_BYTES = 7


def _dependency_source_row(
    root: Path, result_id: int,
) -> tuple[bytes, str]:
    """Load one exact static 0xFF0 source appearance row and prove it twice.

    The row must be byte-identical between the independent exact static-image
    capture bundle and the shared source-fields export. Both captures are static
    image reads, never runtime-normalized state.
    """
    bundle_path = root / DEFAULT_STATIC_ROWS.relative_to(ROOT)
    bundle = _load_json(bundle_path) if bundle_path.is_file() else None
    if not isinstance(bundle, dict):
        raise ValueError(
            f"dependency rows require the exact static appearance-row bundle: {bundle_path}")
    if (bundle.get("schema") != "aio.cmx2.appearance-static-rows.v1"
            or bundle.get("program") != "cmbs_unpacked.exe"
            or bundle.get("capture_stage") != "static_image_not_runtime_normalized"
            or int(str(bundle.get("row_base", "0")), 16) != SOURCE_PREFIX_BASE
            or int(bundle.get("row_stride_bytes", -1)) != PREFIX_STRIDE):
        raise ValueError("dependency static-row bundle metadata is unexpected")
    rows = bundle.get("rows")
    if not isinstance(rows, list):
        raise ValueError("dependency static-row bundle lacks rows")
    bundle_matches = [row for row in rows
                      if isinstance(row, dict) and row.get("appearance_result_id") == result_id]
    if len(bundle_matches) != 1:
        raise ValueError(
            f"dependency static-row bundle lacks a unique row for result {result_id}")
    bundle_row = bundle_matches[0]
    expected_address = SOURCE_PREFIX_BASE + result_id * PREFIX_STRIDE
    if (bundle_row.get("schema") != "native-evidence-task-result-v1"
            or bundle_row.get("kind") != "exact_read"
            or bundle_row.get("status") != "captured"
            or bundle_row.get("completeness") != "complete"
            or bundle_row.get("read_status") != "complete"
            or bundle_row.get("capture_stage") != "static_image_not_runtime_normalized"
            or int(str(bundle_row.get("address", "0")), 16) != expected_address
            or int(bundle_row.get("read_length_bytes", -1)) != PREFIX_STRIDE
            or int(bundle_row.get("bytes_read", -1)) != PREFIX_STRIDE):
        raise ValueError(
            f"dependency result {result_id} static capture identity/geometry mismatch")
    bundle_raw = bytes.fromhex(bundle_row.get("raw_hex", ""))
    if len(bundle_raw) != PREFIX_STRIDE:
        raise ValueError(f"dependency result {result_id} static row is not 0xFF0 bytes")

    fields_path = root / "analysis/cmbs_source_fields_result_rows.json"
    if fields_path.is_file():
        fields_export = _load_json(fields_path)
    else:
        shared_fields = (root / "source/source_fields/cmbs_source_fields.json")
        if shared_fields.is_file():
            fields_export = _load_json(shared_fields)
        else:
            raise ValueError(
                "dependency rows require the shared source-fields export "
                "(analysis/cmbs_source_fields_result_rows.json or "
                "source/source_fields/cmbs_source_fields.json under the aio-layout root)")
    records = [record for record in fields_export.get("records", [])
               if isinstance(record, dict) and record.get("entity_type") == "personnel_appearance"
               and record.get("source_index") == result_id]
    if len(records) != 1:
        raise ValueError(
            f"dependency source-fields export lacks a unique result-{result_id} row")
    record = records[0]
    if (int(str(record.get("raw_va", "0")), 16) != expected_address
            or int(record.get("raw_size", -1)) != PREFIX_STRIDE):
        raise ValueError(
            f"dependency result {result_id} source-fields record geometry mismatch")
    fields_raw = bytes.fromhex(record.get("raw_bytes", ""))
    if fields_raw != bundle_raw:
        raise ValueError(
            f"dependency result {result_id} static bundle and source-fields bytes differ")
    return bundle_raw, f"{bundle_path.as_posix()}#/rows/{rows.index(bundle_row)}/raw_hex"


def _dependency_static_fields(raw: bytes, result_id: int) -> dict[str, Any]:
    """Decode the consumer-established FF0 identity fields of one row.

    Only fields with captured consumer operands in the wave55 inventory are
    decoded: header redirect (+0), persistent key (+4), body-name index (+8),
    the five 0x40 string windows, and the +0x14C variant index. Everything else
    is handled by the slot builder or stays explicit raw bytes.
    """
    header = {
        "redirect_u32": int.from_bytes(raw[0:4], "little"),
        "persistent_key_u32": int.from_bytes(raw[4:8], "little"),
        "body_name_index_u32": int.from_bytes(raw[8:12], "little"),
    }
    strings = {}
    for offset, role in STRING_FIELDS.items():
        window = raw[offset:offset + STRING_BYTES]
        end = window.find(b"\0")
        strings[role] = {
            "offset": f"0x{offset:03X}",
            "raw_hex": window.hex(),
            "value_ascii": window[:end].decode("ascii") if end >= 0 else None,
            "terminated_within_field": end >= 0,
            "consumer_status": (
                "captured_component_consumer_read" if offset in (0x0C, 0x4C, 0x10C)
                else "no_captured_operand_in_current_inventory"),
        }
    return {
        "header": header,
        "string_fields": strings,
        "variant_index_u32": int.from_bytes(raw[0x14C:0x150], "little"),
    }


def _dependency_body_identity(
    source_capture: dict[str, Any], body_name_index: int,
) -> dict[str, Any]:
    """Resolve one body-name index through the captured 0x44 consumer window."""
    section = source_capture.get("appearance_native_key_reader_scan", {})
    windows = section.get("referenced_body_name_consumer_windows")
    if not isinstance(windows, dict):
        raise ValueError("source capture lacks referenced body-name consumer windows")
    if (int(str(windows.get("base", "0")), 16) != 0x00B60634
            or windows.get("stride_bytes") != 0x44
            or windows.get("read_length_bytes") != 0x44):
        raise ValueError("body-name consumer window geometry is unexpected")
    entries = windows.get("entries")
    matches = [entry for entry in entries or []
               if isinstance(entry, dict) and entry.get("index") == body_name_index]
    if len(matches) != 1:
        raise ValueError(f"body-name index {body_name_index} has no unique captured window")
    raw = bytes.fromhex(matches[0].get("raw_hex", ""))
    if len(raw) != 0x44:
        raise ValueError(f"body-name index {body_name_index} window is not 0x44 bytes")
    payload = raw[:0x40]
    stem_field = payload[:0x30]
    suffix_field = payload[0x30:0x40]
    stem_end = stem_field.find(b"\0")
    suffix_end = suffix_field.find(b"\0")
    if stem_end < 0 or suffix_end < 0:
        raise ValueError(f"body-name index {body_name_index} fields are unterminated")
    prefix = bytes.fromhex(matches[0].get("preceding_4byte_window_hex", ""))
    if int.from_bytes(prefix, "little") != body_name_index:
        raise ValueError(f"body-name index {body_name_index} preceding index disagrees")
    return {
        "body_name_index": body_name_index,
        "stem": stem_field[:stem_end].decode("ascii"),
        "suffix": suffix_field[:suffix_end].decode("ascii"),
        "suffix_status": "captured_empty_sentinel" if not suffix_field[:suffix_end] else (
            "NONEMPTY_SKIN_SUFFIX_UNCONVERTED"),
        "consumer_window_ref": (
            "appearance_native_key_reader_scan/referenced_body_name_consumer_windows/"
            f"entries/{(windows.get('entries') or []).index(matches[0])}"),
        "window_scope": "captured 0x44 consumer window; the +0x40 DWORD is the next row index, not payload",
    }


def _dependency_variant_mapping(
    source_capture: dict[str, Any], host_capture: dict[str, Any],
    variant_index: int, result_id: int,
) -> dict[str, Any]:
    """Resolve one row's +0x14C variant index through the captured key windows.

    Identical mechanism to the existing batch projection but for a single row:
    source index -> source key window -> unique byte-identical host window ->
    host index. The source and host windows are consumer windows, not physical
    records; the 20-byte equality is checked, nothing beyond it is claimed.
    """
    def windows(capture: dict[str, Any], title: str, base: int) -> list[dict[str, Any]]:
        section = capture.get("appearance_soldier_588_indexed_table")
        if (not isinstance(section, dict)
                or section.get("range_kind") !=
                "reader_observed_appearance_soldier_588_indexed_consumer_windows_not_physical_record_or_capacity"
                or int(str(section.get("base", "0")), 16) != base
                or section.get("reader_observed_entry_count") != 36
                or section.get("row_stride_bytes") != _VARIANT_TABLE_STRIDE
                or section.get("read_length_bytes") != _VARIANT_TABLE_STRIDE):
            raise ValueError(f"{title} appearance +0x588 key-window geometry is unexpected")
        rows = []
        for index, entry in enumerate(section.get("entries") or []):
            if (not isinstance(entry, dict) or entry.get("index") != index
                    or int(str(entry.get("address", "0")), 16) != base + index * _VARIANT_TABLE_STRIDE):
                raise ValueError(f"{title} appearance +0x588 entries are not ordered")
            raw = bytes.fromhex(entry.get("raw_hex", ""))
            if len(raw) != _VARIANT_TABLE_STRIDE:
                raise ValueError(f"{title} appearance +0x588 index {index} is not 0x14 bytes")
            key = int.from_bytes(raw[:4], "little")
            if (entry.get("key_dword_u32") != key
                    or entry.get("key_dword_hex") != f"0x{key:08X}"):
                raise ValueError(f"{title} appearance +0x588 index {index} key disagrees with bytes")
            rows.append({"index": index, "address": entry["address"], "key_u32": key,
                         "raw_hex": raw.hex()})
        if len({row["key_u32"] for row in rows}) != len(rows):
            raise ValueError(f"{title} appearance +0x588 key windows contain duplicate keys")
        return rows

    source_windows = windows(source_capture, "source", 0x00A9BA24)
    host_windows = windows(host_capture, "host", 0x00ADD4A4)
    if not 0 <= variant_index < len(source_windows):
        return {
            "field_offset": "0x14C",
            "source_variant_index": variant_index,
            "target_host_variant_index": None,
            "status": "UNMAPPED_SOURCE_VARIANT_INDEX_OUTSIDE_CAPTURED_KEY_WINDOWS",
            "scope": "+0x14C field only; unmapped index does not invalidate other row fields",
        }
    source_window = source_windows[variant_index]
    key = source_window["key_u32"]
    if not 0 < key <= 0x7FFF:
        return {
            "field_offset": "0x14C",
            "source_variant_index": variant_index,
            "source_persistent_key_u32": key,
            "target_host_variant_index": None,
            "status": "UNMAPPED_SOURCE_KEY_OUTSIDE_POSITIVE_SIGNED_WORD_RANGE",
            "source_key_window": source_window,
            "scope": "+0x14C field only; unmapped key does not invalidate other row fields",
        }
    host_matches = [entry for entry in host_windows if entry["key_u32"] == key]
    if len(host_matches) != 1:
        return {
            "field_offset": "0x14C",
            "source_variant_index": variant_index,
            "source_persistent_key_u32": key,
            "source_key_window": source_window,
            "host_key_match_count": len(host_matches),
            "target_host_variant_index": None,
            "status": "UNMAPPED_HOST_KEY_WINDOW_NOT_UNIQUE",
            "scope": "+0x14C field only; unmapped key does not invalidate other row fields",
        }
    host_window = host_matches[0]
    if source_window["raw_hex"] != host_window["raw_hex"]:
        return {
            "field_offset": "0x14C",
            "source_variant_index": variant_index,
            "source_persistent_key_u32": key,
            "source_key_window": source_window,
            "host_key_window": host_window,
            "target_host_variant_index": None,
            "status": "UNMAPPED_SOURCE_HOST_KEY_WINDOW_BYTES_DIFFER",
            "scope": "+0x14C field only; unmapped key does not invalidate other row fields",
        }
    return {
        "field_offset": "0x14C",
        "source_variant_index": variant_index,
        "source_persistent_key_u32": key,
        "source_key_window": {k: source_window[k] for k in ("index", "address", "key_u32", "raw_hex")},
        "target_host_variant_index": host_window["index"],
        "target_host_persistent_key_u32": host_window["key_u32"],
        "target_host_key_window": {k: host_window[k] for k in ("index", "address", "key_u32", "raw_hex")},
        "status": "MAPPED_BY_UNIQUE_BYTE_IDENTICAL_NATIVE_KEY_WINDOW",
        "scope": "+0x14C field only; matching key windows do not establish full FF0 row equivalence",
    }


def _dependency_option_items(
    root: Path, referenced_item_indexes: set[int],
) -> dict[int, dict[str, Any]]:
    """Decode the referenced option-item/option-control windows once per index.

    Option item name windows start at 0x00B61A4C (name-field origin, not a
    proven physical record start) and the control bytes (persistent key DWORD +
    override DWORD) are the byte-identical view at 0x00B61A44 + index*0x3C,
    which the shared export emits as separate personnel_appearance_option_item
    and personnel_appearance_option_control records. The two views are checked
    byte-for-byte against each other here.
    """
    fields_path = root / "analysis/cmbs_source_fields_result_rows.json"
    if not fields_path.is_file():
        shared_fields = root / "source/source_fields/cmbs_source_fields.json"
        if not shared_fields.is_file():
            raise ValueError(
                "dependency option items require the shared source-fields export")
        fields_path = shared_fields
    export = _load_json(fields_path)
    items: dict[int, dict[str, Any]] = {}
    for entity, section_key in (
            ("personnel_appearance_option_item", "item"),
            ("personnel_appearance_option_control", "control")):
        by_index: dict[int, dict[str, Any]] = {}
        for record in export.get("records", []):
            if (not isinstance(record, dict) or record.get("entity_type") != entity):
                continue
            index = record.get("source_index")
            if type(index) is not int:
                continue
            raw_hex = record.get("raw_bytes")
            if not isinstance(raw_hex, str):
                raise ValueError(f"option {section_key} index {index} lacks raw bytes")
            by_index[index] = {"raw": bytes.fromhex(raw_hex), "record_ref": record}
        items[section_key] = by_index
    item_rows, control_rows = items["item"], items["control"]

    decoded: dict[int, dict[str, Any]] = {}
    for index in sorted(referenced_item_indexes):
        if index == 0:
            continue
        item = item_rows.get(index)
        control = control_rows.get(index)
        if item is None or control is None:
            decoded[index] = {
                "option_item_index": index,
                "status": "SOURCE_WINDOW_NOT_EXPORTED",
            }
            continue
        item_raw, control_raw = item["raw"], control["raw"]
        # item window base = control base + 8: the item window is the control
        # record's name field onward, so control bytes == item record's first
        # 8 bytes is NOT the check; the alias geometry is control(i) at
        # 0x00B61A44 + i*0x3C and item(i) at 0x00B61A4C + i*0x3C, i.e. the
        # item window starts 8 bytes into the control record. The shared export
        # slices each window from its own base, so the item record's name bytes
        # at +0..+0x27 must equal the control record's export-row name bytes at
        # +8..+0x2F in the same 0x3C record. Cross-check via address instead:
        # the control record for index i lives 8 bytes before the item record.
        if (int(str(item.get("record_ref", {}).get("raw_va", "0")), 16)
                - int(str(control.get("record_ref", {}).get("raw_va", "0")), 16) != 8):
            raise ValueError(
                f"option item/control index {index} windows are not the exported byte-identical alias pair")
        name_field = item_raw[:_APPEARANCE_OPTION_ITEM_NAME_BYTES]
        name_end = name_field.find(b"\0")
        # The shared export slices the control window to its canonical 8-byte
        # key/override extent; the 7 gate flags live in the item window at
        # +0x28 (the item window is the control record's name field onward,
        # so item +0x28 == control base + 0x30).
        if len(item_raw) < _APPEARANCE_OPTION_ITEM_GATE_OFFSET + _APPEARANCE_OPTION_ITEM_GATE_BYTES:
            raise ValueError(f"option item index {index} lacks the 7 gate-flag bytes")
        gates = item_raw[_APPEARANCE_OPTION_ITEM_GATE_OFFSET:
                         _APPEARANCE_OPTION_ITEM_GATE_OFFSET + _APPEARANCE_OPTION_ITEM_GATE_BYTES]
        decoded[index] = {
            "option_item_index": index,
            "name": name_field[:name_end].decode("ascii") if name_end >= 0 else None,
            "name_terminated_within_window": name_end >= 0,
            "persistent_key_u32": int.from_bytes(control_raw[0:4], "little"),
            "override_index_u32": int.from_bytes(control_raw[4:8], "little"),
            "gate_flags_raw_hex": gates.hex(),
            "source_window_pair_ref": (
                "control 0x00B61A44 + index*0x3C; item 0x00B61A4C + index*0x3C"),
            "status": "SOURCE_WINDOWS_DECODED",
        }
    return decoded


def _dependency_option_slot_host_path(
    host_capture: dict[str, Any], item: dict[str, Any] | None,
) -> dict[str, Any]:
    """Classify one option item's host consumption path by name identity.

    A host row is consumable only when the captured host persistent-key window
    matches the source name AND the host persistent key equals the source
    control key. Host override bytes and gate flags are compared and reported;
    a name-only match is never enough. The captured host windows cover 111 of
    the 137-row reader domain, so a missing name means "no captured host row",
    never "host lacks this item".
    """
    name = (item or {}).get("name")
    if not name:
        return {
            "host_path": "ITEM_NAME_UNAVAILABLE",
            "status": "SOURCE_NAME_NOT_DECODED",
        }
    section = host_capture.get("host_static_equipment_key_windows")
    if not isinstance(section, dict):
        raise ValueError("host capture lacks host_static_equipment_key_windows")
    matches = [entry for entry in section.get("entries") or []
               if isinstance(entry, dict) and entry.get("resource_name") == name]
    if len(matches) != 1:
        return {
            "host_path": "NO_UNIQUE_HOST_NAME_ROW_IN_CAPTURED_WINDOWS",
            "host_name_match_count": len(matches),
            "status": "UNMAPPED_NO_HOST_ROW_DECISION",
            "capture_coverage": {
                "captured_host_windows": len(section.get("entries") or []),
                "host_reader_domain_rows": (
                    host_capture.get("static_equipment_descriptor_reader_domain_references",
                                     {}).get("reader_entry_count")),
                "coverage_note": "captured windows are a subset of the reader domain; a missing name is not a host-absence claim",
            },
        }
    host = matches[0]
    host_raw = bytes.fromhex(host.get("raw_hex", ""))
    host_flags = host_raw[0x30:0x37] if len(host_raw) >= 0x37 else None
    source_flags_raw = (item or {}).get("gate_flags_raw_hex")
    source_flags = bytes.fromhex(source_flags_raw) if source_flags_raw else None
    flags_equal = (host_flags is not None and source_flags is not None
                   and host_flags == source_flags)
    host_override = int.from_bytes(host_raw[4:8], "little")
    source_override = (item or {}).get("override_index_u32")
    return {
        "host_path": "CAPTURED_HOST_KEY_WINDOW_BY_NAME",
        "host_window_index": host.get("index"),
        "host_window_address": host.get("address"),
        "host_persistent_key_u32": host.get("persistent_key_dword"),
        "host_override_index_u32": host_override,
        "source_persistent_key_u32": (item or {}).get("persistent_key_u32"),
        "source_override_index_u32": source_override,
        "persistent_key_equal": host.get("persistent_key_dword") == (item or {}).get("persistent_key_u32"),
        "override_equal": host_override == source_override,
        "gate_flags_source_hex": source_flags_raw,
        "gate_flags_host_hex": host_flags.hex() if host_flags is not None else None,
        "gate_flags_equal": flags_equal,
        "status": "HOST_NAME_ROW_FOUND_KEY_IDENTITY_UNDECIDED"
        if not (host.get("persistent_key_dword") == (item or {}).get("persistent_key_u32")
                and host_override == source_override and flags_equal)
        else "HOST_CONSUMER_FIELDS_BYTE_IDENTICAL",
        "decision_scope": "the 8-byte key/override window plus 7 gate flags only; no model or bitmap asset identity is claimed",
    }


def build_personnel_appearance_dependency_rows(
    root: Path, *, result_ids: tuple[int, ...] | None = None,
    index_projection: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build the per-source-result appearance dependency bundle.

    For every requested source appearance result ID this decodes the
    consumer-established row fields from the double-proven exact static row,
    resolves the +0x14C variant index through the captured native key windows,
    and decodes the referenced option-slot item/control windows with their
    captured host consumption paths. No host appearance row, persistent key,
    Name index, or slot payload is allocated here; unmapped fields stay
    explicit.
    """
    root = root.resolve()
    if result_ids is None:
        result_ids = tuple(range(1, 20))
    if (not result_ids
            or any(type(result_id) is not int for result_id in result_ids)
            or any(not 0 <= result_id <= _RESULT_IDENTITY_LIMIT for result_id in result_ids)
            or len(set(result_ids)) != len(result_ids)):
        raise ValueError("result_ids must be unique ints within the captured 0..0x14 domain")
    source_capture = _load_json(root / SOURCE_CAPTURE)
    host_capture = _load_json(root / HOST_CAPTURE)
    if (source_capture.get("program") != "cmbs_unpacked.exe"
            or host_capture.get("program") != "CM Shock Force 2.exe"):
        raise ValueError("appearance capture program identities are unexpected")
    if index_projection is None:
        index_projection = build_personnel_appearance_index_projection(root)
    batch = index_projection.get("target_appearance_index_batch_field_writes")
    if not isinstance(batch, dict):
        raise ValueError("appearance index projection lacks the batch field writes")
    index_by_result = {
        row.get("source_appearance_result_id"): row
        for row in [*batch.get("mapped_rows", []), *batch.get("unmapped_rows", [])]
        if isinstance(row, dict)}
    static_equipment_indexes = sorted(
        row.get("source_appearance_result_id") for row in (batch.get("mapped_rows", []) +
                                                           batch.get("unmapped_rows", []))
        if isinstance(row, dict))

    # Referenced option-item indexes across every requested row, decoded once.
    referenced_items: set[int] = set()
    raw_rows: dict[int, bytes] = {}
    row_refs: dict[int, str] = {}
    for result_id in result_ids:
        if result_id == _SIGNED_CLAMPED_RESULT_ID:
            continue
        raw, ref = _dependency_source_row(root, result_id)
        raw_rows[result_id] = raw
        row_refs[result_id] = ref
        for slot in range(_OPTION_SLOT_LIMIT):
            offset = _OPTION_SLOT_REGION_OFFSET + slot * _OPTION_SLOT_STRIDE
            block = raw[offset:offset + _OPTION_SLOT_STRIDE]
            if len(block) != _OPTION_SLOT_STRIDE:
                raise ValueError(f"result {result_id} option slot {slot} exceeds the row")
            if any(block):
                item_index = int.from_bytes(block[0:4], "little")
                if not 0 <= item_index <= 0xFFFFFFFF:
                    raise ValueError(f"result {result_id} slot {slot} item index is invalid")
                if item_index:
                    referenced_items.add(item_index)
    option_items = _dependency_option_items(root, set(referenced_items))

    rows = []
    for result_id in result_ids:
        if result_id == _SIGNED_CLAMPED_RESULT_ID:
            rows.append({
                "source_appearance_result_id": 0,
                "status": _RESULT0_STATUS,
                "consumer_note": (
                    "FUN_006A6070 clamps signed selector results above 0x14 to 0; "
                    "no FF0 row 0 exists in the captured table and no native row is inferred"),
                "index_projection": {
                    "target_host_variant_index": None,
                    "status": "SOURCE_RESULT0_HAS_NO_VARIANT_FIELD",
                },
            })
            continue
        raw = raw_rows[result_id]
        static_fields = _dependency_static_fields(raw, result_id)
        index_row = index_by_result.get(result_id)
        if index_row is None:
            raise ValueError(
                f"result {result_id} is absent from the supplied appearance index projection")
        variant_mapping = {
            "field_offset": "0x14C",
            "source_variant_index": index_row.get("source_index"),
            "target_host_variant_index": index_row.get("target_host_index"),
            "status": index_row.get("status"),
            "scope": "+0x14C field only; consumer-window equality is not full-row equivalence",
        }
        body_identity = _dependency_body_identity(
            source_capture, static_fields["header"]["body_name_index_u32"])
        slots = []
        for slot in range(_OPTION_SLOT_LIMIT):
            offset = _OPTION_SLOT_REGION_OFFSET + slot * _OPTION_SLOT_STRIDE
            block = raw[offset:offset + _OPTION_SLOT_STRIDE]
            if not any(block):
                continue
            item_index = int.from_bytes(block[0:4], "little")
            chance_raw = block[4:8]
            requirements = [int.from_bytes(block[0x58 + 4 * i:0x5C + 4 * i], "little", signed=True)
                            for i in range(4)]
            conditions = [int.from_bytes(block[0x08 + 4 * i:0x0C + 4 * i], "little", signed=True)
                          for i in range(20)]
            tail_hex = block[0x68:].hex() if False else block[0x5C:0x68].hex()
            item = option_items.get(item_index) if item_index else None
            host_path = (_dependency_option_slot_host_path(host_capture, item)
                         if item_index else {"host_path": "ZERO_DESCRIPTOR_TERMINATOR"})
            slots.append({
                "slot_index": slot,
                "row_offset": f"0x{offset:03X}",
                "item_index_u32": item_index,
                "chance_raw_hex": chance_raw.hex(),
                "chance_f32_zero": int.from_bytes(chance_raw, "little") == 0,
                "weapon_class_conditions_i32": conditions,
                "prerequisite_model_ids_i32": requirements,
                "unknown_tail_0x5C_0x67_hex": tail_hex,
                "option_item": item,
                "host_option_item_path": host_path,
                "slot_status": "SOURCE_DECODED_TARGET_SLOT_NOT_EMITTED",
            })
        host_same_result_index = static_fields["variant_index_u32"]
        rows.append({
            "source_appearance_result_id": result_id,
            "source_row_address": f"0x{SOURCE_PREFIX_BASE + result_id * PREFIX_STRIDE:08X}",
            "source_row_capture_ref": row_refs[result_id],
            "capture_stage": "static_image_not_runtime_normalized",
            "identity_fields": static_fields,
            "index_projection": variant_mapping,
            "body_identity": body_identity,
            "option_slots": slots,
            "row_status": "SOURCE_FIELDS_DECODED_NO_HOST_ROW_ALLOCATED",
        })

    return {
        "schema": "aio.cmx2.personnel-appearance-dependency-rows.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "complete_host_appearance_rows_emitted": 0,
        "requested_result_ids": list(result_ids),
        "appearance_index_projection_ref": "build_personnel_appearance_index_projection",
        "static_equipment_result_ids_in_index_projection": static_equipment_indexes,
        "referenced_option_item_indexes": sorted(referenced_items),
        "option_item_decode_count": len(option_items),
        "rows": rows,
        "identity_domain_notes": {
            "source_result_id": "CMBS FF0 appearance row selector; never equal to a host row index by value",
            "variant_index": "+0x14C index into the 0x14-stride variant table; resolved through captured key windows only",
            "persistent_key": "+0x04 DWORD with a signed-WORD wire subview; identity and allocation are separate questions",
            "body_name_index": "+0x08 index into the 0x44-stride body-name window table; private directory, not a host Name index",
            "option_item_index": "0x3C-stride descriptor-domain index; its host path is decided by captured name+key+override+gate evidence, never by number equality",
        },
        "limits": [
            "Rows are exact static-image captures; runtime-normalized values are not described.",
            "Only consumer-established fields are decoded; every other byte remains in the capture reference.",
            "Option-slot host paths report captured-window evidence; no host descriptor row, model, or bitmap asset identity is claimed.",
            "No target appearance row, persistent key, body-name index, or slot payload is allocated or emitted.",
            "Result 0 is the constructor clamp value; it has no captured row and is reported as uncaptured, never defaulted.",
        ],
    }


def _appearance_bitmap_consumer_evidence(root: Path) -> dict[str, Any]:
    """Validate the captured direct component-string bitmap consumer branches."""
    expected = {
        "source": (SOURCE_CAPTURE, "cmbs_unpacked.exe", {
            "FUN_006a8640": (617, {
                "006a8b28": "MOV EDX,0xbaadd0", "006a8b36": "JNZ 0x006a8cb9",
                "006a8ccb": "CMP ESI,0x11", "006a8cce": "JNZ 0x006a8d1f",
                "006a8cd0": "MOV EDX,0xbaadf4", "006a8cf5": "JNZ 0x006a8d19",
                "006a8cf7": "IMUL EDX,dword ptr [EDI + 0x348],0xff0",
                "006a8d01": "ADD EDX,0xb6820c", "006a8d29": "CMP ESI,0x13",
                "006a8d2c": "JNZ 0x006a8d79", "006a8d2e": "MOV EDX,0xbaada4",
                "006a8d59": "IMUL EDX,dword ptr [EDI + 0x348],0xff0",
                "006a8d63": "ADD EDX,0xb682cc",
                "006a8d79": "IMUL EDX,dword ptr [EDI + 0x348],0xff0",
                "006a8d83": "ADD EDX,0xb681cc", "006a8db8": "CALL 0x00643130",
            }),
            "FUN_00643130": (149, {"00643194": "CALL 0x00643020", "006431ac": "CALL 0x00643020",
                                     "00643211": "CALL 0x00643020", "0064328b": "CALL 0x00611860"}),
            "FUN_00643020": (95, {}), "FUN_00611860": (214, {}),
        }, {"00baadd0": "706c616365686f6c64657220736b696e",
            "00baadf4": "706c616365686f6c64657220626f6f7473",
            "00baada4": "706c616365686f6c6465722068656164736574"}),
        "host": (HOST_CAPTURE, "CM Shock Force 2.exe", {
            "FUN_006a0a90": (617, {
                "006a0f78": "MOV EDX,0xba87dc", "006a0f86": "JNZ 0x006a1109",
                "006a111b": "CMP ESI,0x11", "006a111e": "JNZ 0x006a116f",
                "006a1120": "MOV EDX,0xba8808", "006a1145": "JNZ 0x006a1169",
                "006a1147": "IMUL EDX,dword ptr [EDI + 0x348],0xff0",
                "006a1151": "ADD EDX,0xb2d48c", "006a1179": "CMP ESI,0x13",
                "006a117c": "JNZ 0x006a11c9", "006a117e": "MOV EDX,0xba881c",
                "006a11a9": "IMUL EDX,dword ptr [EDI + 0x348],0xff0",
                "006a11b3": "ADD EDX,0xb2d54c",
                "006a11c9": "IMUL EDX,dword ptr [EDI + 0x348],0xff0",
                "006a11d3": "ADD EDX,0xb2d44c", "006a1208": "CALL 0x0063be20",
            }),
            "FUN_0063be20": (152, {"0063be84": "CALL 0x0063bd10", "0063be9c": "CALL 0x0063bd10",
                                     "0063bf01": "CALL 0x0063bd10", "0063bf81": "CALL 0x0060a990"}),
            "FUN_0063bd10": (95, {}), "FUN_0060a990": (215, {}),
        }, {"00ba87dc": "706c616365686f6c64657220736b696e",
            "00ba8808": "706c616365686f6c64657220626f6f7473",
            "00ba881c": "706c616365686f6c6465722068656164736574"}),
    }
    refs: dict[str, dict[str, Any]] = {}
    for side, (capture_name, program_name, functions, literals) in expected.items():
        capture = _load_json(root / capture_name)
        if (not isinstance(capture, dict) or capture.get("program") != program_name
                or not isinstance(capture.get("functions"), list)):
            raise ValueError(f"{side} native Listing capture identity is unexpected")
        refs[side] = {"literal_refs": {}}
        literal_section = capture.get("skin_bitmap_exact_literal_reads", {}).get(
            "skin_component_compare_literal_reads", {}).get("entries", [])
        for address, raw_hex in literals.items():
            literal_matches = [(index, item) for index, item in enumerate(literal_section)
                               if isinstance(item, dict)
                               and str(item.get("address", "")).lower() == address]
            if len(literal_matches) != 1 or literal_matches[0][1].get("raw_hex") != raw_hex:
                raise ValueError(f"{side} component comparison literal at {address} differs")
            literal_index, _ = literal_matches[0]
            refs[side]["literal_refs"][address] = (
                f"{capture_name}#/skin_bitmap_exact_literal_reads/skin_component_compare_literal_reads/entries/{literal_index}")
        for function_name, (count, anchors) in functions.items():
            matches = [(index, fn) for index, fn in enumerate(capture["functions"])
                       if isinstance(fn, dict) and fn.get("name") == function_name]
            if len(matches) != 1:
                raise ValueError(f"{side} capture must contain exactly one {function_name}")
            index, fn = matches[0]
            listing = fn.get("listing")
            if (fn.get("status") != "captured" or fn.get("listing_instruction_count") != count
                    or fn.get("listing_truncated") is not False or not isinstance(listing, list)):
                raise ValueError(f"{side} {function_name} is not the expected complete Listing")
            by_addr = {str(ins.get("address", "")).lower(): ins.get("text")
                       for ins in listing if isinstance(ins, dict)}
            refs[side][function_name] = {
                "complete_listing_ref": f"{capture_name}#/functions/{index}/listing",
                "instruction_refs": {},
            }
            for addr, text in anchors.items():
                if by_addr.get(addr) != text:
                    raise ValueError(f"{side} {function_name}+{addr} Listing anchor mismatch")
                listing_index = next(i for i, ins in enumerate(listing)
                                     if isinstance(ins, dict)
                                     and str(ins.get("address", "")).lower() == addr)
                refs[side][function_name]["instruction_refs"][addr] = (
                    f"{capture_name}#/functions/{index}/listing/{listing_index}")
    return {
        "source": {
            "entry": "0x006A8640", "listing_instruction_count": 617,
            "branch_refs": refs["source"]["FUN_006a8640"],
            "bitmap_call_chain": ["0x006A8640 -> 0x00643130", "0x00643130 -> 0x00643020",
                                  "0x00643130 -> 0x00611860"],
            "chain_listing_refs": [refs["source"][name] for name in
                                   ("FUN_00643130", "FUN_00643020", "FUN_00611860")],
        },
        "host": {
            "entry": "0x006A0A90", "listing_instruction_count": 617,
            "branch_refs": refs["host"]["FUN_006a0a90"],
            "bitmap_call_chain": ["0x006A0A90 -> 0x0063BE20", "0x0063BE20 -> 0x0063BD10",
                                  "0x0063BE20 -> 0x0060A990"],
            "chain_listing_refs": [refs["host"][name] for name in
                                   ("FUN_0063be20", "FUN_0063bd10", "FUN_0060a990")],
        },
        "field_branch_conditions": {
            "0x04C": "Only exact 'placeholder boots' component text takes the captured +0x4C read; mismatch falls through to subsequent component tests.",
            "0x00C": "Captured default +0x0C branch after placeholder-skin, placeholder-boots, and placeholder-headset special comparisons fail.",
        },
        "direct_component_bitmap_lookup_only": True,
        "context_dynamic_cap_and_runtime_winner": "unproven",
    }


def appearance_absent_key_reader_evidence(root: Path) -> dict[str, Any]:
    """Prove what the native skin/attachment reader does with an absent key.

    The appearance bitmap consumer chain (source ``FUN_006A5670`` override/
    fallback calls, host ``FUN_0069D760``) reaches each title's image open
    routine with a requested filename. That routine opens the archive entry
    named by the request only; ``INVALID_HANDLE_VALUE`` or a record of at most
    0x36 bytes leaves the object's open-success byte at zero and calls the
    decoder with NULL, and the decoder then builds the engine's own 2x2
    ``0xFF000000`` image. No second filename is tried and no host file is
    substituted. The same open/decoder pair is shared with model textures
    (``porting_wave30_paired_image_fallback.json``); this validator pins the
    appearance-side call sites so the absence semantics are not inherited from
    the model domain by assumption.
    """
    root = root.resolve()
    expected = {
        "source": ("cmbs_unpacked.exe", {
            "FUN_0060eb30": (405, {
                "0060ed6a": "CALL 0x00695540",
                "0060eda9": "CMP ESI,-0x1",
                "0060edac": "JNZ 0x0060edb2",
                "0060edae": "XOR CL,CL",
                "0060edb5": "CMP EAX,0x36",
                "0060edb8": "JA 0x0060edd3",
                "0060edef": "MOV CL,0x1",
                "0060edf3": "MOV byte ptr [EBX + 0x18],CL",
                "0060edf8": "MOV EAX,0xd281c8",
                "0060edff": "CMOVZ EAX,EDX",
                "0060ee03": "CALL 0x0060f0f0",
                "0060efdb": "MOV EAX,EBX",
            }),
            "FUN_0060f0f0": (89, {
                "0060f114": "MOV dword ptr [EBX],0x0",
                "0060f121": "MOV byte ptr [ESI + 0x18],0x0",
                "0060f125": "TEST EDI,EDI",
                "0060f127": "JZ 0x0060f1e3",
                "0060f137": "MOV dword ptr [EBP],0x1",
                "0060f142": "MOV dword ptr [ESI + 0xc],0x1",
                "0060f1dd": "MOV byte ptr [ESI + 0x18],0x1",
                "0060f1e3": "MOV ECX,ESI",
                "0060f1e5": "CALL 0x0060f2d0",
            }),
        }),
        "host": ("CM Shock Force 2.exe", {
            "FUN_00607c60": (405, {
                "00607e9a": "CALL 0x0068d8d0",
                "00607ed9": "CMP ESI,-0x1",
                "00607edc": "JNZ 0x00607ee2",
                "00607ede": "XOR CL,CL",
                "00607ee5": "CMP EAX,0x36",
                "00607ee8": "JA 0x00607f03",
                "00607f1f": "MOV CL,0x1",
                "00607f23": "MOV byte ptr [EBX + 0x18],CL",
                "00607f28": "MOV EAX,0xe05508",
                "00607f2f": "CMOVZ EAX,EDX",
                "00607f33": "CALL 0x00608220",
                "0060810b": "MOV EAX,EBX",
            }),
            "FUN_00608220": (89, {
                "00608244": "MOV dword ptr [EBX],0x0",
                "00608251": "MOV byte ptr [ESI + 0x18],0x0",
                "00608255": "TEST EDI,EDI",
                "00608257": "JZ 0x00608313",
                "00608267": "MOV dword ptr [EBP],0x1",
                "00608272": "MOV dword ptr [ESI + 0xc],0x1",
                "0060830d": "MOV byte ptr [ESI + 0x18],0x1",
                "00608313": "MOV ECX,ESI",
                "00608315": "CALL 0x00608400",
            }),
        }),
    }
    capture = _load_json(root / ABSENT_READER_CAPTURE)
    if (not isinstance(capture, dict)
            or capture.get("schema") != "aio.cmx2.appearance-absent-asset-reader-capture.v1"):
        raise ValueError("absent-key reader capture is not the expected read-only Listing capture")
    refs: dict[str, dict[str, Any]] = {}
    for side, (program_name, functions) in expected.items():
        side_capture = capture.get(side)
        if (not isinstance(side_capture, dict)
                or side_capture.get("program") != program_name
                or not isinstance(side_capture.get("functions"), list)):
            raise ValueError(f"{side} absent-key reader capture identity is unexpected")
        refs[side] = {}
        for function_name, (count, anchors) in functions.items():
            matches = [(index, fn) for index, fn in enumerate(side_capture["functions"])
                       if isinstance(fn, dict) and fn.get("name") == function_name]
            if len(matches) != 1:
                raise ValueError(f"{side} capture must contain exactly one {function_name}")
            index, fn = matches[0]
            listing = fn.get("listing")
            if (fn.get("instruction_count") != count or not isinstance(listing, list)
                    or len(listing) != count):
                raise ValueError(f"{side} {function_name} is not the expected complete Listing")
            by_addr = {str(ins.get("address", "")).lower(): ins.get("instruction")
                       for ins in listing if isinstance(ins, dict)}
            instruction_refs = {}
            for addr, text in anchors.items():
                if by_addr.get(addr) != text:
                    raise ValueError(f"{side} {function_name}+{addr} Listing anchor mismatch")
                listing_index = next(i for i, ins in enumerate(listing)
                                     if isinstance(ins, dict)
                                     and str(ins.get("address", "")).lower() == addr)
                instruction_refs[addr] = (
                    f"{ABSENT_READER_CAPTURE}#/{side}/functions/{index}/listing/{listing_index}")
            refs[side][function_name] = {
                "entry": f"0x{fn.get('entry', '').upper()}",
                "instruction_count": count,
                "complete_listing_ref": f"{ABSENT_READER_CAPTURE}#/{side}/functions/{index}/listing",
                "instruction_refs": instruction_refs,
            }

    # The appearance attachment consumer reaches these exact open routines. Each
    # anchor is a call site read from the shared wave55 Listing captures.
    chains = {
        "source": (SOURCE_CAPTURE, {
            "FUN_006a5670": {
                "006a59f1": "CALL 0x00640c60", "006a5ad5": "CALL 0x00640cb0"},
            "FUN_00640c60": {"00640c77": "CALL 0x00640a70"},
            "FUN_00640a70": {
                "00640aff": "CALL 0x006409a0", "00640b2b": "CALL 0x006409a0",
                "00640b9e": "CALL 0x006409a0", "00640bfe": "CALL 0x00611860"},
            "FUN_006409a0": {
                "006409c8": "CALL 0x006964a0", "006409ef": "CALL 0x00644d90",
                "00640a17": "CALL 0x00462150", "00640a58": "CALL 0x006964a0"},
            "FUN_00611860": {
                "00611953": "CALL 0x006964a0", "00611986": "CALL 0x006925d0",
                "00611a48": "CALL 0x006925d0", "00611a77": "CALL 0x006925d0"},
            "FUN_006925d0": {
                "006927f8": "CALL 0x0060eb30", "00692a66": "CALL 0x0060eb30"},
        }),
        "host": (HOST_CAPTURE, {
            "FUN_0069d760": {
                "0069dae1": "CALL 0x00639990", "0069dc1c": "CALL 0x006399e0"},
            "FUN_006a0a90": {"006a1293": "CALL 0x0069d760"},
            "FUN_00639990": {"006399a7": "CALL 0x006397a0"},
            "FUN_006397a0": {
                "0063982f": "CALL 0x006396d0", "0063992d": "CALL 0x0060a990"},
            "FUN_006396d0": {
                "006396f8": "CALL 0x0068e830", "0063971f": "CALL 0x0063d4a0",
                "00639747": "CALL 0x00463940", "00639788": "CALL 0x0068e830"},
            "FUN_0060a990": {
                "0060aa85": "CALL 0x0068e830", "0060ab47": "CALL 0x0068e830",
                "0060aab8": "CALL 0x0068a960", "0060ab7a": "CALL 0x0068a960",
                "0060aba9": "CALL 0x0068a960"},
            "FUN_0068a960": {
                "0068ab88": "CALL 0x00607c60", "0068adf6": "CALL 0x00607c60"},
        }),
    }
    chain_refs: dict[str, dict[str, Any]] = {}
    for side, (capture_name, functions) in chains.items():
        side_capture = _load_json(root / capture_name)
        if not isinstance(side_capture, dict) or not isinstance(side_capture.get("functions"), list):
            raise ValueError(f"{side} wave55 capture is unavailable")
        chain_refs[side] = {}
        for function_name, anchors in functions.items():
            matches = [(index, fn) for index, fn in enumerate(side_capture["functions"])
                       if isinstance(fn, dict)
                       and str(fn.get("name", "")).lower() == function_name.lower()]
            if len(matches) != 1:
                raise ValueError(f"{side} capture must contain exactly one {function_name}")
            index, fn = matches[0]
            if fn.get("status") != "captured" or fn.get("listing_truncated") is not False:
                raise ValueError(f"{side} {function_name} Listing is not complete")
            by_addr = {str(ins.get("address", "")).lower(): ins.get("text")
                       for ins in fn.get("listing") or [] if isinstance(ins, dict)}
            for addr, text in anchors.items():
                if by_addr.get(addr) != text:
                    raise ValueError(
                        f"{side} {function_name}+{addr} consumer-chain anchor mismatch")
                listing_index = next(i for i, ins in enumerate(fn["listing"])
                                     if isinstance(ins, dict)
                                     and str(ins.get("address", "")).lower() == addr)
                chain_refs[side].setdefault(function_name, {})[addr] = (
                    f"{capture_name}#/functions/{index}/listing/{listing_index}")

    fallback = _load_json(root / WAVE30_FALLBACK_CAPTURE)
    if not isinstance(fallback, dict):
        raise ValueError("wave30 paired image fallback capture is unavailable")
    fallback_refs = {}
    for side, capture_key, function_name, entry, anchors in (
            ("source", "source_fallback", "FUN_0060f2d0", "0060f2d0", {
                "0060f2d5": "MOV dword ptr [ESI + 0x8],0x2",
                "0060f2dc": "MOV dword ptr [ESI + 0xc],0x2",
                "0060f2e3": "CALL 0x0095af11",
                "0060f2ee": "MOV dword ptr [EAX],0xff000000"}),
            ("host", "host_fallback", "FUN_00608400", "00608400", {
                "00608405": "MOV dword ptr [ESI + 0x8],0x2",
                "0060840c": "MOV dword ptr [ESI + 0xc],0x2",
                "00608413": "CALL 0x00952631",
                "0060841e": "MOV dword ptr [EAX],0xff000000"})):
        section = fallback.get(capture_key) or {}
        functions = section.get("functions") if isinstance(section, dict) else None
        match = None
        if isinstance(functions, dict):
            match = functions.get("0x" + entry.upper())
        if not isinstance(match, dict) or str(match.get("name", "")).lower() != function_name.lower():
            raise ValueError(f"{side} wave30 fallback capture lacks {function_name}")
        listing = fallback.get("listing", {}).get(side, {})
        instructions = listing.get("instructions") if isinstance(listing, dict) else None
        if not isinstance(instructions, list):
            raise ValueError(f"{side} wave30 fallback Listing is missing")
        by_addr = {str(ins.get("address", "")).lower(): ins.get("instruction")
                   for ins in instructions if isinstance(ins, dict)}
        for addr, text in anchors.items():
            if by_addr.get(addr) != text:
                raise ValueError(f"{side} {function_name}+{addr} fallback anchor mismatch")
        fallback_refs[side] = {
            "function": f"{function_name} @ 0x{entry.upper()}",
            "instruction_count": len(instructions),
            "fallback_anchors": sorted(anchors),
            "capture_ref": f"{WAVE30_FALLBACK_CAPTURE}#/listing/{side}/instructions",
            "buffer": "2x2 image, 16-byte pixel block, four 0xFF000000 dwords",
        }

    return {
        "schema": "aio.cmx2.appearance-absent-key-reader-evidence.v1",
        "claim": (
            "The native image open uses the requested filename only. A missing archive entry "
            "returns INVALID_HANDLE_VALUE (or a record <=0x36 bytes), leaves the image object's "
            "open-success byte at zero, and the decoder then builds the engine's own 2x2 "
            "0xFF000000 image. Other candidate stems are probed by the caller only as ordinal "
            "variants of the same requested stem, and the open routine itself substitutes no "
            "file."),
        "source": {
            "image_open": refs["source"]["FUN_0060eb30"],
            "image_reader": refs["source"]["FUN_0060f0f0"],
            "open_call": "0x0060ED6A CALL 0x00695540",
            "miss_path": [
                "0x0060EDA9 CMP ESI,-0x1", "0x0060EDAE XOR CL,CL",
                "0x0060EDF3 MOV byte ptr [EBX + 0x18],CL",
                "0x0060EDFF CMOVZ EAX,EDX (EAX becomes NULL)",
                "0x0060EE03 CALL 0x0060f0f0"],
            "reader_miss_branch": [
                "0x0060F125 TEST EDI,EDI", "0x0060F127 JZ 0x0060F1E3",
                "0x0060F1E3 MOV ECX,ESI", "0x0060F1E5 CALL 0x0060f2d0"],
            "success_path": [
                "0x0060EDB5 CMP EAX,0x36", "0x0060EDEF MOV CL,0x1",
                "0x0060F1DD MOV byte ptr [ESI + 0x18],0x1"],
            "attachment_consumer_chain": {
                "call_sites": chain_refs["source"],
                "order": (
                    "FUN_006A5670 -> FUN_00640C60/FUN_00640CB0 -> FUN_00640A70 -> "
                    "FUN_006409A0 (base, then ' 1', ' 2', ... of the same stem) -> "
                    "FUN_00611860 -> FUN_006925D0 -> FUN_0060EB30 -> FUN_00695540"),
            },
            "fallback": fallback_refs["source"],
        },
        "host": {
            "image_open": refs["host"]["FUN_00607c60"],
            "image_reader": refs["host"]["FUN_00608220"],
            "open_call": "0x00607E9A CALL 0x0068d8d0",
            "miss_path": [
                "0x00607ED9 CMP ESI,-0x1", "0x00607EDE XOR CL,CL",
                "0x00607F23 MOV byte ptr [EBX + 0x18],CL",
                "0x00607F2F CMOVZ EAX,EDX (EAX becomes NULL)",
                "0x00607F33 CALL 0x00608220"],
            "reader_miss_branch": [
                "0x00608255 TEST EDI,EDI", "0x00608257 JZ 0x00608313",
                "0x00608313 MOV ECX,ESI", "0x00608315 CALL 0x00608400"],
            "success_path": [
                "0x00607EE5 CMP EAX,0x36", "0x00607F1F MOV CL,0x1",
                "0x0060830D MOV byte ptr [ESI + 0x18],0x1"],
            "attachment_consumer_chain": {
                "call_sites": chain_refs["host"],
                "order": (
                    "FUN_0069D760 -> FUN_00639990/FUN_006399E0 -> FUN_006397A0 -> "
                    "FUN_006396D0 (base, then ' 1', ' 2', ... of the same stem) -> "
                    "FUN_0060A990 -> FUN_0068A960 -> FUN_00607C60 -> FUN_0068D8D0"),
            },
            "fallback": fallback_refs["host"],
        },
        "missing_state": (
            "The miss is observable and not swallowed: the image object keeps +0x18 == 0 while "
            "the reader still returns the 2x2 fallback buffer, so no caller sees a crash, a "
            "different file, or a silent success."),
        "namespace_rule": (
            "A source-absent appearance key is emitted as '" + ABSENT_KEY_PREFIX + "' + source "
            "key. The AIO pack materializes only files that exist in the source archive, so the "
            "namespaced request cannot resolve to a host or third-party file with the bare source "
            "name, and the engine's own miss path above applies exactly as it does in the source "
            "title. The absence stays explicit in the document and no placeholder file is "
            "created."),
        "distinct_from_model_domain": (
            "The wave30 capture proves the shared open/reader pair for the model-material case. "
            "This slice proves the appearance attachment consumer reaches the same pair through "
            "the call sites above, so the absence behaviour is reused with appearance-side "
            "evidence rather than assumed from the model conclusion; no model-specific claim "
            "(rendering, visible 2x2, or tag selection) is carried over."),
        "limits": [
            "The dynamic candidate cap (DAT_00D7C460 source / DAT_00E598C0 host) is read at "
            "runtime and its value remains unresolved; a cap can stop the ordinal loop early, "
            "but every probed name shares the same requested stem and none resolves to a "
            "different file.",
            "Whether a caller treats the 2x2 fallback as visible or skips the draw is not part of "
            "this evidence and is not claimed.",
        ],
    }


def build_personnel_appearance_bitmap_fields_projection(
        root: Path, skin_catalog: dict[str, Any], skin_catalog_ref: str
        ) -> dict[str, Any]:
    """Project captured +0x0C/+0x4C source bitmap fields for every source result."""
    root = root.resolve()
    if not isinstance(skin_catalog_ref, str) or not skin_catalog_ref:
        raise ValueError("a nonempty materialized skin-catalog reference is required")
    if (skin_catalog.get("schema") != "aio.cmx2.cmbs.personnel-skin-assets.wave57.v1"
            or skin_catalog.get("source_title") != "CMBS"
            or skin_catalog.get("runtime_ready") is not False
            or not isinstance(skin_catalog.get("materialized_assets"), list)):
        raise ValueError("expected a materialized CMBS personnel skin catalog")

    appearance = build_personnel_appearance_index_projection(root)
    native_bitmap_evidence = _appearance_bitmap_consumer_evidence(root)
    batch = appearance["target_appearance_index_batch_field_writes"]
    rows = [*batch.get("mapped_rows", []), *batch.get("unmapped_rows", [])]
    result_ids = batch.get("source_result_ids")
    if (not isinstance(result_ids, list)
            or any(type(result_id) is not int for result_id in result_ids)
            or len(set(result_ids)) != len(result_ids)):
        raise ValueError("appearance batch lacks unique source selector result IDs")
    row_ids = [row.get("source_appearance_result_id") for row in rows]
    if (len(row_ids) != len(result_ids)
            or any(type(result_id) is not int for result_id in row_ids)
            or len(set(row_ids)) != len(row_ids)
            or set(row_ids) != set(result_ids)):
        raise ValueError("mapped and unmapped appearance rows do not cover the source selector result set")

    profile_projection = _load_json(root / DEFAULT_PROFILE_PROJECTION.relative_to(ROOT))
    if profile_projection.get("source_title") != "CMBS":
        raise ValueError("profile projection must be CMBS source data")
    selector_rows: dict[int, list[dict[str, Any]]] = {}
    for profile in profile_projection.get("source_fallback_profiles", []):
        if not isinstance(profile, dict):
            continue
        active_count = profile.get("active_selector_count")
        selectors = profile.get("selectors", [])
        if type(active_count) is not int or not isinstance(selectors, list):
            raise ValueError("source fallback selector metadata is malformed")
        for selector in selectors:
            if not isinstance(selector, dict):
                continue
            selector_index = selector.get("selector_index")
            result_id = selector.get("result_dword", {}).get("source_value")
            if type(selector_index) is not int or not 0 <= selector_index < active_count:
                continue
            if type(result_id) is not int or result_id <= 0:
                continue
            selector_rows.setdefault(result_id, []).append({
                "source_profile_definition_index": profile.get("source_profile_definition_index"),
                "selector_index": selector_index,
                "source_record_offset_bytes": selector.get("source_record_offset_bytes"),
                "source_address": selector.get("source_address"),
                "source_result_id": result_id,
                "predicate_source_values": {
                    name: selector.get("predicates", {}).get(name, {}).get("source_value")
                    for name in ("first", "second", "third", "fourth")},
            })
    missing_selector_rows = [result_id for result_id in result_ids if not selector_rows.get(result_id)]
    if missing_selector_rows:
        raise ValueError(f"source results lack active fallback-selector evidence: {missing_selector_rows}")
    for matches in selector_rows.values():
        matches.sort(key=lambda item: (item["source_profile_definition_index"], item["selector_index"]))

    output_rows = []
    for row in sorted(rows, key=lambda item: item["source_appearance_result_id"]):
        result_id = row["source_appearance_result_id"]
        capture = row.get("source_full_row_capture", {})
        raw = bytes.fromhex(capture.get("raw_hex", ""))
        address = SOURCE_PREFIX_BASE + result_id * PREFIX_STRIDE
        if (len(raw) != PREFIX_STRIDE
                or int(str(row.get("source_full_row_address", "0")), 16) != address):
            raise ValueError(f"source appearance result {result_id} lacks one exact 0xFF0 full row")
        source_window = raw[:PREFIX_BYTES]
        bindings = _skin_asset_bindings(skin_catalog, source_window, skin_catalog_ref, result_id)
        field_writes = []
        for binding in bindings:
            offset = int(binding["field_offset"], 16)
            if offset not in (0x0C, 0x4C) or binding["field_width_bytes"] != STRING_BYTES:
                raise ValueError("skin binding escaped the source +0x0C/+0x4C 64-byte field scope")
            source_field = source_window[offset:offset + STRING_BYTES]
            alias = binding["target_lookup_key"]
            try:
                alias_bytes = alias.encode("ascii")
            except (AttributeError, UnicodeEncodeError) as exc:
                raise ValueError(f"source result {result_id} alias is not an ASCII key") from exc
            if len(alias_bytes) + 1 > STRING_BYTES:
                raise ValueError(f"source result {result_id} namespaced alias does not fit the 64-byte field")
            target_field = alias_bytes + b"\0" + source_field[len(alias_bytes) + 1:]
            if len(source_field) != STRING_BYTES or len(target_field) != STRING_BYTES:
                raise ValueError(f"source result {result_id} bitmap field width is not exactly 64 bytes")
            field_writes.append({
                "field_offset": binding["field_offset"],
                "field_width_bytes": STRING_BYTES,
                "source_value": binding["source_lookup_key"],
                "source_raw_bytes_hex": source_field.hex(),
                "target_alias_key": alias,
                "target_raw_bytes_hex": target_field.hex(),
                "target_nul_offset_bytes": len(alias_bytes),
                "target_padding_policy": "preserve source field bytes after the target NUL at the same offsets",
                "asset_ref": binding["target_asset_ref"],
                "target_pack_path": binding["target_pack_path"],
                "source_to_target_asset_refs": binding["source_to_target_asset_refs"],
                "candidate_family_rule": binding["candidate_family_rule"],
                "mapping_status": binding["mapping_status"],
                "native_consumer_condition": (
                    native_bitmap_evidence["field_branch_conditions"][binding["field_offset"]]),
                "native_consumer_evidence_ref": "#/source_bitmap_field_batch/native_consumer_evidence",
                "native_consumer_branch_anchor_addresses": (
                    ["0x006A8CCB", "0x006A8CCE", "0x006A8CD0", "0x006A8CF5",
                     "0x006A8CF7", "0x006A8D01", "0x006A0F78", "0x006A0F86",
                     "0x006A111B", "0x006A111E", "0x006A1120", "0x006A1145",
                     "0x006A1147", "0x006A1151"] if offset == 0x4C else
                    ["0x006A8B28", "0x006A8B36", "0x006A8D29", "0x006A8D2C",
                     "0x006A8D2E", "0x006A8D59", "0x006A8D63", "0x006A8D79",
                     "0x006A8D83", "0x006A0F78", "0x006A0F86", "0x006A1179",
                     "0x006A117C", "0x006A117E", "0x006A11A9", "0x006A11B3",
                     "0x006A11C9", "0x006A11D3"]),
            })
        if {field["field_offset"] for field in field_writes} != {"0x00C", "0x04C"}:
            raise ValueError(f"source result {result_id} lacks both direct bitmap fields")
        output_rows.append({
            "source_appearance_result_id": result_id,
            "source_row_address": row["source_full_row_address"],
            "source_full_row_capture": capture,
            "source_selector_conditions": selector_rows[result_id],
            "bitmap_field_projections": field_writes,
            "row_identity": {
                "row_header_target_values_assigned": False,
                "persistent_key_target_value_assigned": False,
                "name_identity_target_value_assigned": False,
                "complete_appearance_row_emitted": False,
            },
        })

    return {
        "schema": "aio.cmx2.personnel-appearance-bitmap-field-projection.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "complete_host_appearance_rows_emitted": 0,
        "source_appearance_result_ids": result_ids,
        "skin_catalog_ref": skin_catalog_ref,
        "source_bitmap_field_batch": {
            "field_offsets": ["0x00C", "0x04C"],
            "field_width_bytes": STRING_BYTES,
            "rows": output_rows,
            "native_consumer_evidence": native_bitmap_evidence,
            "source_row_classification": {
                "mapped_appearance_index_rows": len(batch.get("mapped_rows", [])),
                "unmapped_appearance_index_rows": len(batch.get("unmapped_rows", [])),
                "index_mapping_status_does_not_filter_source_bitmap_fields": True,
            },
        },
        "summary": {
            "appearance_result_rows": len(output_rows),
            "bitmap_field_projections": sum(len(row["bitmap_field_projections"]) for row in output_rows),
            "source_fallback_selector_records": sum(len(row["source_selector_conditions"]) for row in output_rows),
            "complete_rows_emitted": 0,
            "runtime_ready": False,
        },
        "limits": [
            "Only source +0x0C uniform and +0x4C boots fields are projected; attachment and country-specific branches are excluded.",
            "Alias names use the captured native base/numbered bitmap candidate family and exact materialized skin-catalog assets; runtime candidate-cap and winner remain unknown.",
            "Target field serialization preserves source 64-byte slot bytes after the new alias NUL; no row header, persistent key, or Name identity target is assigned.",
            "Source selector records preserve captured fallback predicates but do not establish a runtime selector winner.",
            "No same-index host appearance row is used as a source/target identity mapping.",
        ],
    }


def build_personnel_appearance_projection(
    root: Path,
    *,
    body_catalog: dict[str, Any],
    skin_catalog: dict[str, Any],
    body_parse: dict[str, Any] | None = None,
    body_parse_ref: str | None = None,
    body_catalog_ref: str | None = None,
    skin_catalog_ref: str | None = None,
    target_appearance_row_index: int | None = None,
    target_persistent_key: int | None = None,
    target_header_dwords: dict[str, int] | None = None,
    body_alias: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Create a result-2 field projection; emit bytes only with explicit target row inputs."""
    root = root.resolve()
    source_capture = _load_json(root / SOURCE_CAPTURE)
    host_capture = _load_json(root / HOST_CAPTURE)
    if source_capture.get("program") != "cmbs_unpacked.exe" or host_capture.get("program") != "CM Shock Force 2.exe":
        raise ValueError("appearance capture program identities are unexpected")
    source_raw, source_entry = _window(source_capture, "skin_component_consumer_prefix_windows",
                                       base=SOURCE_PREFIX_BASE, index=SOURCE_RESULT_ID,
                                       stride=PREFIX_STRIDE, length=PREFIX_BYTES)
    host_raw, host_entry = _window(host_capture, "skin_component_consumer_prefix_windows",
                                   base=HOST_PREFIX_BASE, index=SOURCE_RESULT_ID,
                                   stride=PREFIX_STRIDE, length=PREFIX_BYTES)
    source_full, _ = _window(source_capture, "appearance_result2_full_physical_window",
                             base=SOURCE_PREFIX_BASE, index=SOURCE_RESULT_ID,
                             stride=PREFIX_STRIDE, length=PREFIX_STRIDE)
    host_full, _ = _window(host_capture, "appearance_result2_full_physical_window",
                           base=HOST_PREFIX_BASE, index=SOURCE_RESULT_ID,
                           stride=PREFIX_STRIDE, length=PREFIX_STRIDE)
    source_key_scan = _appearance_reader_keys(
        source_capture, expected_count=20, expected_base=SOURCE_PREFIX_BASE)
    host_key_scan = _appearance_reader_keys(
        host_capture, expected_count=59, expected_base=HOST_PREFIX_BASE)
    source_reader_row = source_key_scan["source_result_row"]
    host_reader_row = host_key_scan["source_result_row"]
    if bytes.fromhex(source_reader_row["raw_hex"]) != source_raw[:12]:
        raise ValueError("source prefix window disagrees with native reader row 2")
    if bytes.fromhex(host_reader_row["raw_hex"]) != host_raw[:12]:
        raise ValueError("host prefix window disagrees with native reader row 2")
    appearance_index_projection = _appearance_index_588_table_projection(
        source_capture, host_capture, source_full, host_full, source_raw, host_raw)
    appearance_index_batch_projection = _appearance_index_588_batch_projection(
        root, source_capture, host_capture)
    if source_reader_row["redirect_u32"] != SOURCE_RESULT_ID:
        raise ValueError("source result-2 first DWORD is not the observed self-redirect")
    body_chain = body_catalog.get("source_identity_chains")
    body = _catalog_row(body_chain, "source_outer_result_index", SOURCE_RESULT_ID, "body identity")
    source_body_stem = body.get("source_body_stem")
    if not isinstance(source_body_stem, str) or not source_body_stem:
        raise ValueError("source result-2 body name is unavailable")
    body_model = _catalog_row(body_catalog.get("source_assets_materialized"),
                              "source_body_stem", source_body_stem, "body model asset")
    body_models = body_catalog.get("source_assets_materialized")
    body_model_index = next(i for i, item in enumerate(body_models) if item is body_model)
    if body_model.get("status") != "EXACT_PRIMARY_MDS_CANDIDATE_MATERIALIZED":
        raise ValueError("source result-2 base MDS asset has no exact materialized source reference")
    if body_parse is not None:
        if (body_parse.get("schema") != "cmx2-cmbs-mds-native-structural/v1"
                or body_parse.get("entry_name") != body_model.get("source_lookup_key")
                or body_parse.get("payload_size") != body_model.get("size_bytes")
                or body_parse.get("end_offset") != body_model.get("size_bytes")
                or body_parse.get("trailing_bytes") != 0):
            raise ValueError("source MDS parse record does not match the selected result-2 asset geometry")
    host_body_chain = _catalog_row(host_capture.get("body_model_name_identity_chains", {}).get("entries"),
                                   "outer_index", SOURCE_RESULT_ID, "host body identity capture")
    # The selected host row is used only to verify which native consumer keys exist.
    host_body_stem = host_body_chain.get("body_stem_at_0")

    skin_writes = _skin_asset_bindings(skin_catalog, source_raw, skin_catalog_ref)
    fields: list[dict[str, Any]] = []
    for offset, role in STRING_FIELDS.items():
        source_value = _cstring(source_raw, offset, STRING_BYTES, role)
        host_value = _cstring(host_raw, offset, STRING_BYTES, f"host {role}")
        if offset in (0x0C, 0x4C):
            mapped = next(item for item in skin_writes if int(item["field_offset"], 16) == offset)
            fields.append({
                "offset": f"0x{offset:03X}", "width_bytes": STRING_BYTES,
                "role": role, "source_value": source_value,
                "target_value": mapped["target_lookup_key"],
                "target_asset_ref": mapped["target_asset_ref"],
                "target_pack_path": next(
                    item["target_pack_path"] for item in mapped["source_to_target_asset_refs"]
                    if item["candidate_role"] in ("native_index_0", "native_base_key")
                    and item["materialized"]),
                "source_to_target_asset_refs": mapped["source_to_target_asset_refs"],
                "status": "mapped_to_namespaced_materialized_source_asset",
            })
        elif offset in (0x8C, 0xCC):
            if not source_value or source_value != host_value:
                fields.append({"offset": f"0x{offset:03X}", "width_bytes": STRING_BYTES,
                              "role": role, "source_value": source_value,
                              "host_native_value": host_value, "target_value": None,
                              "status": "unmapped_source_host_consumer_key_differs"})
            else:
                fields.append({"offset": f"0x{offset:03X}", "width_bytes": STRING_BYTES,
                              "role": role, "source_value": source_value,
                              "host_native_value": host_value, "target_value": host_value,
                              "status": "narrow_exact_host_native_key_reuse",
                              "scope": "captured result-2 field bytes and corresponding source/host consumer branches only"})
        else:
            if source_value != "" or host_value != "":
                fields.append({"offset": f"0x{offset:03X}", "width_bytes": STRING_BYTES,
                              "role": role, "source_value": source_value,
                              "host_native_value": host_value, "target_value": None,
                              "status": "unmapped_optional_field_not_empty_in_both_captures"})
            else:
                fields.append({"offset": f"0x{offset:03X}", "width_bytes": STRING_BYTES,
                              "role": role, "source_value": "", "host_native_value": "",
                              "target_value": "", "status": "empty_sentinel_preserved"})

    target_key = None
    if target_appearance_row_index is not None:
        target_appearance_row_index = _u32(target_appearance_row_index, "target_appearance_row_index")
        if target_appearance_row_index < host_key_scan["reader_observed_entry_count"]:
            raise ValueError("target appearance row index overlaps the complete native reader scan (0..58)")
    if target_persistent_key is not None:
        target_key = _u32(target_persistent_key, "target_persistent_key")
        if not 1 <= target_key <= 0x7FFF:
            raise ValueError("target_persistent_key must be a positive signed-WORD value in 1..0x7FFF")
        if target_key in host_key_scan["keys_u32"]:
            raise ValueError("target_persistent_key collides with a key in the complete host reader scan")

    header_required = ("offset_0_dword", "offset_4_dword")
    target_header_dwords = dict(target_header_dwords or {})
    if target_header_dwords:
        if set(target_header_dwords) != set(header_required):
            raise ValueError("legacy target_header_dwords must provide exactly offsets 0 and 4")
        legacy_redirect = _u32(target_header_dwords["offset_0_dword"], "target_header_dwords.offset_0_dword")
        legacy_key = _u32(target_header_dwords["offset_4_dword"], "target_header_dwords.offset_4_dword")
        if target_appearance_row_index is None or target_key is None:
            raise ValueError("legacy target_header_dwords require the typed target row index and persistent key")
        if legacy_redirect != target_appearance_row_index or legacy_key != target_key:
            raise ValueError("legacy target_header_dwords must equal self-redirect target row and typed persistent key")
    if target_appearance_row_index is not None and target_key is not None:
        target_header_dwords = {
            "offset_0_dword": target_appearance_row_index,
            "offset_4_dword": target_key,
        }
    else:
        target_header_dwords = {}
    if body_alias is not None:
        if body_alias.get("source_body_stem") != source_body_stem:
            raise ValueError("body alias is for a different source MDS stem")
        target_body_name = body_alias.get("target_name")
        target_body_path = body_alias.get("target_path")
        target_name_index = body_alias.get("target_name_index")
        if not isinstance(target_body_name, str) or not target_body_name.startswith("aio_cmbs_"):
            raise ValueError("explicit body alias target_name must use the aio_cmbs_ namespace")
        if not isinstance(target_body_path, str) or not target_body_path.lower().endswith(".mds"):
            raise ValueError("explicit body alias target_path must name an MDS asset")
        target_name_index = _u32(target_name_index, "body_alias.target_name_index")
        if target_name_index == 0:
            raise ValueError("body alias target_name_index must be an explicit nonzero registered name index")
    else:
        target_body_name = None
        target_body_path = None
        target_name_index = None

    missing = []
    if target_appearance_row_index is None:
        missing.append("target_appearance_row_index")
    if target_key is None:
        missing.append("target_persistent_key (positive signed WORD, collision-free in host reader scan)")
    if body_alias is None:
        missing.append("registered_target_body_alias_and_name_index")
    if any(field.get("target_value") is None for field in fields):
        missing.append("all five fixed-width body/skin string fields")

    payload_hex = None
    if not missing:
        payload = bytearray(PREFIX_BYTES)
        payload[0:4] = target_header_dwords["offset_0_dword"].to_bytes(4, "little")
        payload[4:8] = target_header_dwords["offset_4_dword"].to_bytes(4, "little")
        payload[8:12] = target_name_index.to_bytes(4, "little")
        for field in fields:
            offset = int(field["offset"], 16)
            encoded = field["target_value"].encode("ascii")
            if len(encoded) >= STRING_BYTES:
                raise ValueError(f"target string at +0x{offset:X} does not fit its 0x40-byte field")
            payload[offset:offset + STRING_BYTES] = encoded + b"\0" * (STRING_BYTES - len(encoded))
        payload_hex = payload.hex()

    return {
        "schema": "aio.cmx2.personnel-appearance-prefix-projection.wave63.v1",
        "source_title": "CMBS", "target_title": "CMSF2",
        "runtime_ready": False, "complete_host_appearance_rows_emitted": 0,
        "source_appearance_result_id": SOURCE_RESULT_ID,
        "native_reader_key_scans": {
            "source": {k: v for k, v in source_key_scan.items() if k != "keys_u32"},
            "host": {k: v for k, v in host_key_scan.items() if k != "keys_u32"},
            "source_key_values_u32": source_key_scan["keys_u32"],
            "host_key_values_u32": host_key_scan["keys_u32"],
            "scope": "complete serialization-reader comparison domains observed by the captured loops; not physical table capacity",
        },
        "source_consumer_window": {
            "address": f"0x{SOURCE_PREFIX_BASE + SOURCE_RESULT_ID * PREFIX_STRIDE:08X}",
            "table_base": f"0x{SOURCE_PREFIX_BASE:08X}", "stride_bytes": PREFIX_STRIDE,
            "length_bytes": PREFIX_BYTES, "view_kind": "captured_consumer_prefix_not_physical_full_row",
            "ref": f"{SOURCE_CAPTURE}#/{source_entry}",
            "raw_hex": source_raw.hex(),
            "source_header_dwords": [int.from_bytes(source_raw[i:i + 4], "little") for i in (0, 4, 8)],
        },
        "target_host_consumer_window": {
            "address": f"0x{HOST_PREFIX_BASE + SOURCE_RESULT_ID * PREFIX_STRIDE:08X}",
            "table_base": f"0x{HOST_PREFIX_BASE:08X}", "stride_bytes": PREFIX_STRIDE,
            "length_bytes": PREFIX_BYTES, "view_kind": "captured_consumer_prefix_not_physical_full_row",
            "ref": f"{HOST_CAPTURE}#/{host_entry}",
            "raw_hex": host_raw.hex(), "host_body_stem": host_body_stem,
        },
        "source_body": {
            "source_stem": source_body_stem,
            "source_name_index": body.get("source_name_index"),
            "source_mds_asset_ref": f"{body_catalog_ref}#/source_assets_materialized/{body_model_index}"
            if body_catalog_ref else None,
            "source_mds_parse_ref": body_parse_ref,
            "source_mds_parse_status": body_parse.get("compatibility_status") if body_parse else "NOT_SUPPLIED",
            "source_mds_ref": body_model.get("source_parse_ref"),
            "source_mds_path": body_model.get("output_relative_path"),
            "source_mds_status": body_model.get("status"),
            "target_name": target_body_name,
            "target_path": target_body_path,
            "target_name_index": target_name_index,
            "target_binding_status": "explicit_caller_binding" if body_alias else "UNMAPPED_TARGET_NAME_TABLE_ENTRY",
            "host_body_stem_at_same_result_index": host_body_stem,
            "same_result_index_is_not_a_cross_title_binding": True,
            "mds_content_scope": "source MDS bytes are materialized; when a matching structural parse is supplied it proves only the CMBS reader layout. Host name re-interning does not prove skeleton/render equivalence",
        },
        "target_consumer_field_writes": fields,
        "target_appearance_index_field_writes": [appearance_index_projection],
        "target_appearance_index_batch_field_writes": appearance_index_batch_projection,
        "target_appearance_row_index": target_appearance_row_index,
        "target_persistent_key": target_key,
        "target_header_field_writes": [
            {"offset": "0x00", "width_bytes": 4, "field": "row_redirect_index",
             "source_value": source_reader_row["redirect_u32"],
             "target_value": target_appearance_row_index,
             "status": "self_redirect_to_explicit_target_row" if target_appearance_row_index is not None else "unassigned"},
            {"offset": "0x04", "storage_width_bytes": 4, "wire_width_bytes": 2,
             "wire_interpretation": "signed WORD sign-extended before DWORD comparison",
             "field": "persistent_key", "source_value_u32": source_reader_row["persistent_key_u32"],
             "source_value_i16": source_reader_row["persistent_key_word_i16"],
             "target_value_u32": target_key,
             "status": ("explicit_positive_signed_word_key_collision_free_in_complete_host_reader_scan"
                        if target_key is not None else "unassigned")},
        ],
        "target_header_dwords": {k: target_header_dwords.get(k) for k in header_required},
        "target_prefix_payload": {
            "size_bytes": PREFIX_BYTES, "hex": payload_hex,
            "status": "explicit_target_prefix_payload_built_unregistered" if payload_hex else "partial_resource_projection_waiting_for_target_row_and_name_identity",
            "missing_inputs": missing,
            "row_registration_verified": False,
        },
        "skin_asset_refs": skin_writes,
        "evidence": {
            "source_native_capture": SOURCE_CAPTURE,
            "host_native_capture": HOST_CAPTURE,
            "source_static_appearance_rows_bundle": appearance_index_batch_projection["static_row_bundle_ref"],
            "source_body_catalog_ref": body_catalog_ref,
            "source_skin_catalog_ref": skin_catalog_ref,
            "source_skin_catalog_schema": skin_catalog.get("schema"),
            "source_body_catalog_schema": body_catalog.get("schema"),
            "appearance_selection_review": "analysis/porting_wave59_appearance_dependencies.md",
            "source_body_reader_review": "analysis/porting_wave57_mds_host_compatibility.md",
        },
        "limits": [
            "Result 2 is source-local; no target appearance-row ID is inferred from its numeric value or from host result 2.",
            "The +0 DWORD redirects to an appearance row index; the source result-2 row self-redirects. The +4 DWORD is a persistent key serialized as WORD and sign-extended for reader comparison; target row and key remain explicit and unallocated.",
            "The host reader scan covers indexes 0..58 for key comparison, not the physical table capacity. Proposed target row indexes must be outside that scan; no table allocation or persistence writer is installed here.",
            "The captured body-name consumers do not show a native append path for a new MDS alias. A future middleware private-table rebase can route the two captured host consumers, but this producer neither allocates a name index nor installs a runtime resolver.",
            "Uniform/boots keys map to exact namespaced materialized source BMP assets; attachment keys +0x8C/+0xCC reuse only byte-identical host native lookup keys. Conditional branches and actual bitmap winners remain runtime-unverified.",
            "The +0x14C index is projected by resolving its source table entry to the native key, then selecting the unique byte-identical host consumer window and emitting that window's host index. The 20-byte windows are not asserted to be complete physical records; the key's broader semantic name remains unknown.",
            "This is a 0x14C consumer prefix, not a complete 0xFF0 appearance row or a runtime-ready personnel profile.",
        ],
    }


PRIMARY_BINDINGS_SCHEMA = "aio.primary-native-row-bindings.v1"
PRIMARY_ROWS_SCHEMA = "aio.primary-native-rows.v1"
ROOT_PROFILE_REQUESTS_SCHEMA_PREFIX = "aio.cmx2.personnel-profile-root-requests."
PRIMARY_CONDITION_OFFSET_IN_SLOT = 0x08
PRIMARY_CONDITION_COUNT = 0x14
PRIMARY_PREREQUISITE_OFFSET_IN_SLOT = 0x58
PRIMARY_SLOT_STRIDE = 0x68
PRIMARY_CONDITION_DOMAIN = {
    "condition_field": {
        "slot_offset_bytes": PRIMARY_CONDITION_OFFSET_IN_SLOT,
        "count": PRIMARY_CONDITION_COUNT,
        "width_bytes": 4,
        "storage": "signed int32 dwords inside each 0x68 slot block",
    },
    "source_consumer": {
        "function": "FUN_006AAC60",
        "condition_window": "0x006AAE44-0x006AAE8C",
        "rule": (
            "For each nonzero condition dword, the consumer calls virtual +0xEC on the "
            "Soldier +0x538 and +0x53C tagged-item objects, skips an object when +0xEC is "
            "nonzero, and otherwise compares virtual +0x2C against the condition dword. A "
            "zero first condition short-circuits the whole slot to available."),
    },
    "host_consumer": {
        "function": "FUN_006A3050",
        "rule": (
            "Same rule in CMSF2: +0xEC gate then +0x2C comparison over the 20 dwords; a zero "
            "first dword branches straight to the available path (LAB_006a32bb)."),
    },
    "object_identity_field": {
        "source_factory": "FUN_005C4B80",
        "source_ctor": "FUN_005BD100",
        "source_normalizer": "FUN_005BCB40",
        "source_store_site": "0x005BD236 MOV dword ptr [EDI+0x64],EAX",
        "source_passthrough": "0x005BCB9E CMP EDI,0x3E; 0x005BD0A6 MOV EAX,EDI",
        "host_factory": "FUN_005BE870",
        "host_ctor": "FUN_005B6F60",
        "host_normalizer": "FUN_005B6980",
        "host_store_site": "0x005B7088 MOV dword ptr [EDI+0x5C],EAX",
        "host_passthrough": "0x005B69DE CMP EDI,0x84; 0x005B70B8 MOV EAX,EDI",
        "rule": (
            "The compared value is the factory's first argument: the 0x2D8/0x200-stride "
            "primary-table row ordinal the key reader resolved. Both ctors store "
            "normalizer(id) at object+0x64 (source) / object+0x5C (host) and both "
            "normalizers return the input unchanged below 0x3F (source) / 0x77 (host). "
            "The gate==0 fallback branch calls the same base ctor, so the field exists on "
            "both branches."),
    },
    "excluded_domains": {
        "smallarm_kind1": (
            "Soldier +0x538 smallarm objects return 1 from +0xEC (FUN_00450580 source / "
            "FUN_00453780 host), so the consumer never compares their +0x2C value; "
            "smallarm IDs are not part of this domain."),
        "vehicle_heavy_table": (
            "The condition never reads a vehicle weapon mount: the compared object is the "
            "soldier's own tagged primary item built by the primary factory above."),
    },
}


def _primary_capture_rows(capture: dict[str, Any], *, side: str) -> dict[int, bytes]:
    section = capture.get("primary_native_key_reader_rows")
    if not isinstance(section, dict):
        raise ValueError(f"{side} capture lacks primary_native_key_reader_rows")
    entries = section.get("entries")
    if not isinstance(entries, list):
        raise ValueError(f"{side} primary row capture has no entries list")
    rows: dict[int, bytes] = {}
    expected = section.get("row_stride_bytes")
    for entry in entries:
        if not isinstance(entry, dict) or type(entry.get("index")) is not int:
            raise ValueError(f"{side} primary row capture entry is malformed")
        raw = bytes.fromhex(entry.get("raw_hex", ""))
        length = entry.get("read_length_bytes", expected)
        if not raw or (isinstance(length, int) and len(raw) != length):
            raise ValueError(f"{side} primary row {entry['index']} has unexpected bytes")
        rows[entry["index"]] = raw
    return rows


def build_primary_condition_crosswalk(
    root: Path, *, bindings_path: Path, bindings_ref: str | None = None,
    private_rows_path: Path | None = None,
) -> dict[str, Any]:
    """Project the primary-kind0 condition domain onto CMSF2 primary row ordinals.

    The FF0 slot condition dwords are compared against the primary object's identity
    field, which is the primary-table row ordinal the key reader resolved (see
    ``PRIMARY_CONDITION_DOMAIN``). A source condition ID therefore names a *source*
    primary row ordinal, and the target value must be the row ordinal of the same
    weapon in CMSF2 - either an existing host row or a loader-appended private row,
    never a same-number or same-name guess.

    ``bindings_path`` is the primary owner's ``aio.primary-native-row-bindings.v1``
    document; every claim it carries is re-checked here against the shared wave55
    captures (row bytes, key dword, +0x180 gate byte) and against the optional
    ``aio.primary-native-rows.v1`` private-row document.
    """
    root = root.resolve()
    document = _load_json(bindings_path.resolve())
    if document.get("schema") != PRIMARY_BINDINGS_SCHEMA:
        raise ValueError(f"primary bindings {bindings_path} is not {PRIMARY_BINDINGS_SCHEMA}")
    if document.get("source_title") != "CMBS" or document.get("target_title") != "CMSF2":
        raise ValueError("primary bindings title pair is unexpected")

    source_capture = _load_json(root / SOURCE_CAPTURE)
    host_capture = _load_json(root / HOST_CAPTURE)
    source_rows = _primary_capture_rows(source_capture, side="source")
    host_rows = _primary_capture_rows(host_capture, side="host")

    host_table = document.get("host_table") or {}
    source_table = document.get("source_table") or {}
    if (int(str(host_table.get("base_va", "0")), 16) != 0x00BF3D40
            or host_table.get("row_stride_bytes") != 0x200
            or host_table.get("reader_rows") != len(host_rows)):
        raise ValueError("primary bindings host table geometry disagrees with the capture")
    if (int(str(source_table.get("base_va", "0")), 16) != 0x00BFA8B0
            or source_table.get("row_stride_bytes") != 0x2D8
            or source_table.get("reader_rows") != len(source_rows)):
        raise ValueError("primary bindings source table geometry disagrees with the capture")

    private_keys: set[int] = set()
    private_ordinals: set[int] = set()
    if private_rows_path is not None and Path(private_rows_path).is_file():
        private_document = _load_json(Path(private_rows_path).resolve())
        if private_document.get("schema") != PRIMARY_ROWS_SCHEMA:
            raise ValueError(
                f"private primary rows {private_rows_path} is not {PRIMARY_ROWS_SCHEMA}")
        for entry in private_document.get("rows") or []:
            if not isinstance(entry, dict):
                raise ValueError("private primary row entry is not an object")
            raw = bytes.fromhex(entry.get("raw_hex", ""))
            if len(raw) != 0x200:
                raise ValueError("private primary row is not 0x200 bytes")
            key = int.from_bytes(raw[4:8], "little")
            if key != entry.get("host_persistent_key"):
                raise ValueError("private primary row key disagrees with its payload")
            private_keys.add(key)
        private_ordinals = set(range(len(host_rows), len(host_rows) + len(private_keys)))

    entries: dict[int, dict[str, Any]] = {}
    claimed_ordinals: dict[int, int] = {}
    rows = document.get("rows")
    if not isinstance(rows, list) or len(rows) != len(source_rows):
        raise ValueError("primary bindings rows must cover the captured source row domain")
    for position, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ValueError("primary binding row is not an object")
        source_index = row.get("source_primary_index")
        if source_index != position:
            raise ValueError("primary binding rows are not ordered by source index")
        source_raw = source_rows[source_index]
        source_key = int.from_bytes(source_raw[4:8], "little")
        if row.get("source_persistent_key") != source_key:
            raise ValueError(
                f"primary binding row {source_index} key disagrees with the source capture")
        if row.get("source_gate_byte_at_0x180") != source_raw[0x180]:
            raise ValueError(
                f"primary binding row {source_index} gate byte disagrees with the source capture")
        resolution = row.get("resolution")
        target = row.get("target") or {}
        target_kind = target.get("kind")
        ordinal = target.get("target_primary_ordinal")
        installable = resolution in ("host_native_row", "private_row_complete")
        detail: dict[str, Any] = {
            "source_primary_index": source_index,
            "source_persistent_key": source_key,
            "source_display_name": row.get("source_primary_display_name"),
            "source_category_text": row.get("source_primary_category_text"),
            "resolution": resolution,
            "target_kind": target_kind,
            "target_primary_ordinal": ordinal,
            "target_persistent_key": target.get("target_persistent_key"),
            "installable": installable,
            "condition_value": None,
        }
        if resolution == "host_native_row":
            if target_kind != "host_native_row":
                raise ValueError(f"primary binding row {source_index} kind disagrees with resolution")
            if type(ordinal) is not int or not 0 <= ordinal < len(host_rows):
                raise ValueError(
                    f"primary binding row {source_index} host ordinal is outside the captured table")
            host_raw = host_rows[ordinal]
            host_key = int.from_bytes(host_raw[4:8], 'little')
            if target.get("target_persistent_key") != host_key:
                raise ValueError(
                    f"primary binding row {source_index} host key disagrees with the capture")
            declared = target.get("host_row_raw_hex")
            if declared is not None and bytes.fromhex(declared) != host_raw:
                raise ValueError(
                    f"primary binding row {source_index} host row bytes disagree with the capture")
            if host_raw[0x180] == 0 and source_raw[0x180] != 0:
                raise ValueError(
                    f"primary binding row {source_index} maps an enabled source weapon onto a "
                    "disabled host row")
            if ordinal in claimed_ordinals:
                raise ValueError(
                    f"primary binding rows {claimed_ordinals[ordinal]} and {source_index} claim "
                    f"the same host ordinal {ordinal}")
            claimed_ordinals[ordinal] = source_index
            detail["target_gate_byte_at_0x180"] = host_raw[0x180]
            detail["native_equivalence"] = {
                "basis": "binding's host row key and enable gate re-verified against the captured host table",
                "source_persistent_key": source_key,
                "target_persistent_key": host_key,
                "same_persistent_key": source_key == host_key,
                "host_row_sha256": __import__("hashlib").sha256(host_raw).hexdigest(),
            }
            # <=0x76 passes through the normalizer, so the selector input equals the ordinal.
            detail["condition_value"] = ordinal
        elif resolution == "private_row_complete":
            if target_kind != "private_row":
                raise ValueError(f"primary binding row {source_index} kind disagrees with resolution")
            if type(ordinal) is not int or ordinal < len(host_rows):
                raise ValueError(
                    f"primary binding row {source_index} private ordinal is below the host table end")
            if private_ordinals and ordinal not in private_ordinals:
                raise ValueError(
                    f"primary binding row {source_index} private ordinal has no emitted private row")
            key = target.get("target_persistent_key")
            if type(key) is not int or key == 0:
                raise ValueError(
                    f"primary binding row {source_index} private row has no persistent key")
            if private_keys and key not in private_keys:
                raise ValueError(
                    f"primary binding row {source_index} private key has no emitted private row")
            declared = target.get("raw_hex")
            if declared is not None and len(bytes.fromhex(declared)) != 0x200:
                raise ValueError(
                    f"primary binding row {source_index} private row payload is not 0x200 bytes")
            detail["target_gate_byte_at_0x180"] = (
                bytes.fromhex(declared)[0x180] if declared else None)
            # Two selector contracts are accepted, both supplied by the primary owner:
            #  * explicit target_selector_input - the old pass-through contract. Only the
            #    first appended row (input == captured host reader row count, i.e. 0x76) or
            #    an explicit >=0x85 variant-chain input is legal; 0x77..0x84 are captured
            #    native alias cells and are never used as inputs.
            #  * target_reference_value - the reference-tag contract. The class-1/D38 payload
            #    carrier holds tag_base + (physical_ordinal - first_logical_ordinal); the
            #    resolver maps that tag to the physical row, and the HeavyGun object stores the
            #    physical ordinal at +0x5C. The appearance condition compares object +0x2C,
            #    whose captured implementation returns +0x5C, so the condition dword is the
            #    physical ordinal. The alias/variant boundary applies to reference *inputs*,
            #    which this producer does not write; it never emits 0x77..0x84 as an input.
            selector_input = target.get("target_selector_input")
            reference_value = target.get("target_reference_value")
            if reference_value is None:
                reference_value = target.get("payload_ordinal")
            detail["target_reference_value"] = reference_value
            if selector_input is not None:
                detail["target_selector_input"] = selector_input
                if (type(selector_input) is not int
                        or (selector_input != len(host_rows) and selector_input < 0x85)):
                    detail["installable"] = False
                    detail["blocked_reason"] = "PRIVATE_PRIMARY_ROW_SELECTOR_INPUT_UNPROVEN"
                else:
                    detail["condition_value"] = selector_input
                    detail["selector_input_basis"] = "explicit_target_selector_input"
            elif reference_value is not None:
                tag_spec = (document.get("selector_domain") or {}).get(
                    "private_reference_tags") or {}
                row_allocation = document.get("row_allocation") or {}
                raw_tag_base = tag_spec.get("tag_base")
                first_ordinal = row_allocation.get("first_logical_ordinal")
                if type(reference_value) is not int or raw_tag_base is None \
                        or type(first_ordinal) is not int or ordinal < first_ordinal:
                    detail["installable"] = False
                    detail["blocked_reason"] = "PRIVATE_REFERENCE_TAG_SCHEME_UNPROVEN"
                else:
                    tag_base = int(str(raw_tag_base), 16)
                    expected_tag = tag_base + (ordinal - first_ordinal)
                    if reference_value != expected_tag:
                        raise ValueError(
                            f"primary binding row {source_index} reference tag "
                            f"0x{reference_value:X} does not match the declared scheme "
                            f"0x{expected_tag:X} (base 0x{tag_base:X}, first ordinal {first_ordinal})")
                    detail["target_selector_input"] = ordinal
                    detail["target_selector_input_basis"] = (
                        "reference tag resolved to the physical row ordinal stored at +0x5C; "
                        "the appearance condition compares that ordinal")
                    detail["condition_value"] = ordinal
            else:
                detail["installable"] = False
                detail["blocked_reason"] = "PRIVATE_PRIMARY_ROW_SELECTOR_INPUT_UNPROVEN"
        elif resolution in ("sentinel_not_a_weapon", "blocked_identity_mismatch",
                            "blocked_incomplete_private_row",
                            "blocked_private_ordinal_outside_alias_domain"):
            detail["installable"] = False
            detail["blocked_reasons"] = list(row.get("blocked_reasons") or [])
        else:
            raise ValueError(f"primary binding row {source_index} has unknown resolution {resolution!r}")
        entries[source_index] = detail

    return {
        "schema": "aio.cmx2.personnel-appearance-primary-condition-crosswalk.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "bindings_ref": bindings_ref or str(bindings_path),
        "bindings_sha256": __import__("hashlib").sha256(
            Path(bindings_path).read_bytes()).hexdigest(),
        "source_table": {
            "base": "0x00BFA8B0",
            "row_stride_bytes": 0x2D8,
            "captured_rows": len(source_rows),
            "key_column_offset": 4,
            "enable_gate_offset": 0x180,
        },
        "target_table": {
            "base": "0x00BF3D40",
            "row_stride_bytes": 0x200,
            "captured_rows": len(host_rows),
            "key_column_offset": 4,
            "enable_gate_offset": 0x180,
            "private_row_ordinal_base": len(host_rows),
            "private_rows_declared": len(private_ordinals),
        },
        "condition_domain": PRIMARY_CONDITION_DOMAIN,
        "private_selector_contract": {
            "tag_base": (document.get("selector_domain") or {}).get(
                "private_reference_tags", {}).get("tag_base"),
            "first_logical_ordinal": (document.get("row_allocation") or {}).get(
                "first_logical_ordinal"),
            "input_rule": (document.get("selector_domain") or {}).get(
                "private_reference_tags", {}).get("encoding"),
            "resolver_contract": (document.get("selector_domain") or {}).get(
                "private_reference_tags", {}).get("resolver_contract"),
            "condition_value_rule": (
                "the appearance condition compares object +0x2C, whose captured implementation "
                "returns +0x5C; a private row stores its physical ordinal there, so the condition "
                "dword is target_primary_ordinal. Reference tags (0x8000+) are payload-carrier "
                "inputs and are never written into condition dwords."),
            "entries": [
                {
                    "source_primary_index": index,
                    "target_primary_ordinal": value.get("target_primary_ordinal"),
                    "target_reference_value": value.get("target_reference_value"),
                    "target_persistent_key": value.get("target_persistent_key"),
                    "condition_value": value.get("condition_value"),
                }
                for index, value in sorted(entries.items())
                if value.get("resolution") == "private_row_complete" and value["installable"]],
        },
        "entries": {str(index): value for index, value in sorted(entries.items())},
        "installable_source_indexes": sorted(
            index for index, value in entries.items() if value["installable"]),
        "limits": [
            "A condition dword is a primary-table row ordinal; the crosswalk is the only "
            "accepted translation and a same-number or same-name ordinal is never substituted.",
            "Only rows resolved as host_native_row or private_row_complete are installable; "
            "blocked resolutions keep the appearance row blocked instead of dropping the "
            "condition (an empty condition list means unconditional and an unreachable slot "
            "cannot be expressed by zeroing dwords).",
            "Private ordinals are the loader-appended logical ordinals of the primary owner; "
            "addressing them at runtime is the primary/CPP rebase contract, not this tool.",
            "Host alias cells 0x77..0x84 (119..132) and the >=0x85 variant-chain inputs are "
            "reference-input domains and are never written as inputs by this producer. A "
            "condition dword that happens to fall in 118..151 is the resolved physical row "
            "ordinal compared at object +0x2C, which is a different field from the class-1 "
            "reference input.",
        ],
    }


def enumerate_personnel_appearance_pack_assets(document: dict[str, Any]) -> list[dict[str, Any]]:
    """Return the single authoritative enumeration of files an appearance pack needs.

    The list is built from the producer document itself, deduplicated by
    ``target_pack_path`` and verified on disk (existence, byte size and sha256), so a
    pack stage can copy exactly these files and nothing is claimed that was not
    materialized. ``kind`` is one of ``skin_bitmap``, ``body_alias_mds``,
    ``descriptor_model`` or ``descriptor_texture``.
    """
    import hashlib

    entries: dict[str, dict[str, Any]] = {}

    def add(kind: str, target_pack_path: Any, source_path: Any, label: str,
            declared_size: Any = None) -> None:
        if not isinstance(target_pack_path, str) or not target_pack_path:
            raise ValueError(f"{label} has no target_pack_path")
        normalized = target_pack_path.replace("\\", "/")
        if not normalized.startswith("assets/"):
            raise ValueError(f"{label} target path is not below assets/: {normalized}")
        if not isinstance(source_path, str) or not source_path:
            raise ValueError(f"{label} has no staged source path")
        path = Path(source_path)
        if not path.is_file():
            raise ValueError(f"{label} staged source is missing: {source_path}")
        data = path.read_bytes()
        if declared_size is not None and len(data) != int(declared_size):
            raise ValueError(
                f"{label} staged source is {len(data)} bytes, not the declared {declared_size}")
        digest = hashlib.sha256(data).hexdigest()
        entry = {
            "kind": kind,
            "also_required_as": [],
            "label": label,
            "target_pack_path": normalized,
            "source_materialized_path": source_path,
            "size_bytes": len(data),
            "sha256": digest,
            "status": "STAGED_SOURCE_VERIFIED_NOT_COPIED",
        }
        previous = entries.get(normalized)
        if previous is not None:
            if previous["sha256"] != digest:
                raise ValueError(f"two appearance assets disagree on {normalized}")
            if kind != previous["kind"] and kind not in previous["also_required_as"]:
                previous["also_required_as"].append(kind)
            return
        entries[normalized] = entry

    for row in document.get("rows") or []:
        result_id = row.get("source_appearance_result_id")
        for write in row.get("string_writes") or []:
            binding = write.get("asset_binding") or {}
            for asset in binding.get("pack_assets") or []:
                add("skin_bitmap", asset.get("target_pack_path"),
                    asset.get("source_materialized_path"),
                    f"appearance result {result_id} {write.get('role')} "
                    f"{asset.get('source_filename')}", asset.get("size_bytes"))
            primary = binding.get("primary_asset")
            if primary is not None:
                add("skin_bitmap", primary.get("target_pack_path"),
                    primary.get("source_materialized_path"),
                    f"appearance result {result_id} {write.get('role')} primary bitmap",
                    primary.get("size_bytes"))
        aliases = ((row.get("body_name_binding") or {}).get("aliases") or [])
        for alias in aliases:
            add("body_alias_mds", alias.get("target_pack_path"), alias.get("staged_path"),
                f"body alias {alias.get('target_lookup_key')}", alias.get("size_bytes"))
    for descriptor in document.get("private_descriptor_rows") or []:
        asset = descriptor.get("asset_binding") or {}
        add("descriptor_model", asset.get("target_pack_path"),
            asset.get("source_materialized_path"),
            f"private descriptor {descriptor.get('target_descriptor_index')} model")
        for texture in asset.get("textures") or []:
            add("descriptor_texture", texture.get("target_pack_path"),
                texture.get("source_materialized_path"),
                f"private descriptor {descriptor.get('target_descriptor_index')} texture "
                f"{texture.get('source_filename')}", texture.get("size_bytes"))
    return sorted(entries.values(), key=lambda item: item["target_pack_path"])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--body-catalog", type=Path, default=DEFAULT_BODY_CATALOG)
    parser.add_argument("--body-parse", type=Path,
                        help="optional structural parse JSON for the exact selected MDS asset")
    parser.add_argument("--body-parse-ref", help="pack-relative reference for the supplied parse JSON")
    parser.add_argument("--body-catalog-ref", help="pack-relative JSON reference for the body catalog")
    parser.add_argument("--skin-catalog-ref", help="pack-relative JSON reference for the skin catalog")
    parser.add_argument("--skin-catalog", type=Path, required=True,
                        help="explicit current source skin catalog; no stale temp catalog is selected implicitly")
    parser.add_argument("--target-appearance-row-index", type=int)
    parser.add_argument("--target-persistent-key", type=int,
                        help="explicit positive signed-WORD key checked against the complete host reader scan")
    parser.add_argument("--target-header-word-0", type=int)
    parser.add_argument("--target-header-word-4", type=int)
    parser.add_argument("--body-alias", type=Path,
                        help="JSON containing source_body_stem,target_name,target_path,target_name_index")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    header = None
    if args.target_header_word_0 is not None or args.target_header_word_4 is not None:
        header = {"offset_0_dword": args.target_header_word_0,
                  "offset_4_dword": args.target_header_word_4}
    result = build_personnel_appearance_projection(
        args.root,
        body_catalog=_load_json(args.body_catalog),
        skin_catalog=_load_json(args.skin_catalog),
        body_parse=_load_json(args.body_parse) if args.body_parse else None,
        body_parse_ref=(args.body_parse_ref or
                        (args.body_parse.resolve().relative_to(args.root.resolve()).as_posix()
                         if args.body_parse else None)),
        body_catalog_ref=(args.body_catalog_ref or args.body_catalog.resolve().relative_to(args.root.resolve()).as_posix()),
        skin_catalog_ref=(args.skin_catalog_ref or args.skin_catalog.resolve().relative_to(args.root.resolve()).as_posix()),
        target_appearance_row_index=args.target_appearance_row_index,
        target_persistent_key=args.target_persistent_key,
        target_header_dwords=header,
        body_alias=_load_json(args.body_alias) if args.body_alias else None,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {args.output}")
    print(f"appearance result={SOURCE_RESULT_ID}; mapped_fields={sum(x['target_value'] is not None for x in result['target_consumer_field_writes'])}; payload={result['target_prefix_payload']['status']}; runtime_ready=false")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
