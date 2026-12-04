#!/usr/bin/env python3
"""Collect and structurally parse exact CMBS personnel body-model MDS candidates.

The parser follows the captured CMBS MasterModelSkinned reads only. It does not
rewrite assets, select a runtime body variant, or claim CMSF2 compatibility.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIR))

from materialize_cmbs_personnel_assets import _archive_entries, _select  # noqa: E402
from materialize_cmbs_bmp2m_slice import copy_entry_to  # noqa: E402
from convert_cmbs_personnel_appearance import _source_fallback_appearance_result_ids  # noqa: E402
from parse_mds_native import load_channel_counts, parse_mds  # noqa: E402
from parse_mdr_native_strings import NativeReadError  # noqa: E402


DEFAULT_CAPTURE = ROOT / "analysis/porting_wave55_native_cmbs.json"
DEFAULT_MANIFEST = ROOT / "db/derived/resource_manifests/cmbs_to_cmsf2.json"
DEFAULT_RESULT18_CAPTURE = ROOT / "db/derived/infantry/cmbs_appearance_result18_static_image.json"
DEFAULT_APPEARANCE_ROWS = ROOT / "db/derived/infantry/cmbs_appearance_static_rows.json"
DEFAULT_OUTPUT = ROOT / "db/derived/infantry/cmbs_personnel_body_wave58.json"
DEFAULT_OUTPUT_DIR = ROOT / ".tmp/personnel-body-wave58"
EXPECTED_OUTER_INDICES = {2, 7, 12, 15}
BODY_MDS_SUFFIX = ".mds"
BODY_FALLBACK_SUFFIX = ".txt"
LOD_LITERAL = "-lod-"
PRIMARY_SUFFIX_LITERAL = "0x00BAA688"
PRIMARY_SUFFIX_RAW = "2e6d6473"
FALLBACK_SUFFIX_LITERAL = "0x00B99F5C"
FALLBACK_SUFFIX_RAW = "2e747874"
ROOT_PROFILE_REQUESTS_SCHEMA_PREFIX = "aio.cmx2.personnel-profile-root-requests."


def request_result_ids(batch: Any, label: str) -> list[int]:
    """Return the appearance result ids a resolved root-request batch asks for."""
    if not isinstance(batch, dict):
        raise ValueError(f"{label} must be a JSON object")
    schema = batch.get("schema")
    if not isinstance(schema, str) or not schema.startswith(ROOT_PROFILE_REQUESTS_SCHEMA_PREFIX):
        raise ValueError(f"{label} is not an {ROOT_PROFILE_REQUESTS_SCHEMA_PREFIX}* document")
    records = batch.get("records")
    if not isinstance(records, list):
        raise ValueError(f"{label} carries no request records")
    selected = sorted({record["source_appearance_result_id"]
                       for record in records
                       if isinstance(record, dict)
                       and record.get("status") == "RESOLVED"
                       and type(record.get("source_appearance_result_id")) is int})
    if not selected:
        raise ValueError(f"{label} resolved no appearance result ids")
    return selected


def _load_object(path: Path, label: str) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a JSON object: {path}")
    return value


def _decode_ascii_field(raw: bytes, offset: int, width: int) -> str:
    field = raw[offset:offset + width]
    if len(field) != width or b"\0" not in field:
        raise ValueError("captured fixed-width body-name field is missing or unterminated")
    return field.split(b"\0", 1)[0].decode("ascii")


def _capture_static_row_body_identities(capture: dict[str, Any],
                                        appearance_rows: dict[str, Any]) -> list[dict[str, Any]]:
    if (capture.get("program") != "cmbs_unpacked.exe"
            or capture.get("mode") != "existing-project-readonly-noanalysis"):
        raise ValueError("expected the saved read-only CMBS Ghidra capture")
    expected_ids = _source_fallback_appearance_result_ids(ROOT)
    if (appearance_rows.get("schema") != "aio.cmx2.appearance-static-rows.v1"
            or appearance_rows.get("program") != "cmbs_unpacked.exe"
            or appearance_rows.get("capture_stage") != "static_image_not_runtime_normalized"
            or appearance_rows.get("row_base", "").casefold().removeprefix("0x") != "00b681c0"
            or appearance_rows.get("row_stride_bytes") != 4080
            or appearance_rows.get("source_selector_ref") !=
                "db/derived/infantry/cmbs_personnel_profile_wave55.json#/source_fallback_profiles"
            or appearance_rows.get("appearance_result_ids") != list(expected_ids)):
        raise ValueError("appearance static-row bundle provenance or geometry changed")
    rows = appearance_rows.get("rows")
    if not isinstance(rows, list) or len(rows) != len(expected_ids):
        raise ValueError("appearance static-row bundle does not cover selector-derived result IDs")
    scan = capture.get("appearance_native_key_reader_scan")
    if not isinstance(scan, dict):
        raise ValueError("capture lacks the native appearance-key reader scan")
    reader_rows = scan.get("entries")
    windows = scan.get("referenced_body_name_consumer_windows")
    if (not isinstance(reader_rows, list) or not isinstance(windows, dict)
            or windows.get("base", "").casefold() != "00b60634"
            or windows.get("stride_bytes") != 0x44
            or windows.get("read_length_bytes") != 0x44
            or not isinstance(windows.get("entries"), list)):
        raise ValueError("native appearance reader/body-name consumer geometry changed")
    indexed_rows: dict[int, tuple[int, dict[str, Any]]] = {}
    for position, row in enumerate(rows):
        result_id = row.get("appearance_result_id") if isinstance(row, dict) else None
        if (type(result_id) is not int or result_id not in expected_ids
                or result_id in indexed_rows
                or row.get("program") != "cmbs_unpacked.exe"
                or row.get("schema") != "native-evidence-task-result-v1"
                or row.get("kind") != "exact_read"
                or row.get("status") != "captured"
                or row.get("completeness") != "complete"
                or row.get("capture_stage") != "static_image_not_runtime_normalized"
                or row.get("read_status") != "complete"
                or row.get("read_length_bytes") != 4080 or row.get("bytes_read") != 4080):
            raise ValueError(f"appearance static bundle row {position} is not a unique exact selector-derived row")
        indexed_rows[result_id] = (position, row)
    if set(indexed_rows) != set(expected_ids):
        raise ValueError("appearance static-row bundle does not cover selector-derived result IDs")

    output: list[dict[str, Any]] = []
    for result_id in expected_ids:
        position, row = indexed_rows[result_id]
        raw = bytes.fromhex(row.get("raw_hex", ""))
        address = int(row.get("address", "0"), 16)
        if (len(raw) != 4080 or address != 0x00B681C0 + result_id * 4080):
            raise ValueError(f"appearance result {result_id} raw extent/address changed")
        redirect, persistent_key, body_index = struct.unpack_from("<III", raw)
        if redirect != result_id:
            raise ValueError(f"appearance result {result_id} requires an unresolved indirect body row")
        reader_matches = [
            (reader_position, reader) for reader_position, reader in enumerate(reader_rows)
            if isinstance(reader, dict)
            and reader.get("reader_index") == result_id
        ]
        if len(reader_matches) != 1:
            raise ValueError(f"appearance result {result_id} lacks one exact native reader row")
        reader_position, reader = reader_matches[0]
        reader_prefix_address = int(reader.get("prefix_address", "0"), 16)
        reader_key_address = int(reader.get("key_field_address", "0"), 16)
        reader_raw = bytes.fromhex(reader.get("raw_hex", ""))
        if (reader_prefix_address != address or reader_key_address != address + 4
                or reader_raw != raw[:12]
                or reader.get("redirect_u32") != redirect
                or reader.get("persistent_key_u32") != persistent_key
                or reader.get("body_name_index_u32") != body_index):
            raise ValueError(f"appearance result {result_id} full-row prefix disagrees with indexed reader row")
        body_matches = [
            (body_position, body) for body_position, body in enumerate(windows["entries"])
            if isinstance(body, dict) and body.get("index") == body_index
        ]
        if len(body_matches) != 1:
            raise ValueError(f"body-name index {body_index} lacks one exact consumer window")
        body_position, body = body_matches[0]
        body_raw = bytes.fromhex(body.get("raw_hex", ""))
        body_address = int(body.get("address", "0"), 16)
        if (body.get("status") != "captured" or body.get("read_length_bytes") != 0x44
                or len(body_raw) != 0x44
                or body_address != 0x00B60634 + body_index * 0x44):
            raise ValueError(f"body-name index {body_index} consumer window extent/address changed")
        stem = _decode_ascii_field(body_raw, 0, 0x30)
        suffix = _decode_ascii_field(body_raw, 0x30, 0x10)
        output.append({
            "source_outer_result_index": result_id,
            "source_static_result_address": f"0x{address:08X}",
            "source_static_result_bytes": len(raw),
            "source_static_result_prefix_hex": raw[:12].hex(),
            "source_capture_stage": row["capture_stage"],
            "source_redirect_index": redirect,
            "source_persistent_key": persistent_key,
            "source_body_name_index": body_index,
            "source_native_reader_index": reader.get("reader_index"),
            "source_name_consumer_window_address": f"0x{body_address:08X}",
            "source_name_consumer_window_bytes": len(body_raw),
            "source_name_consumer_window_raw_hex": body_raw.hex(),
            "source_body_stem": stem,
            "source_skin_suffix_at_plus_0x30": suffix,
            "source_identity_evidence_refs": [
                f"db/derived/infantry/cmbs_appearance_static_rows.json#/rows/{position}",
                "analysis/porting_wave55_native_cmbs.json#/appearance_native_key_reader_scan/entries/"
                f"{reader_position}",
                "analysis/porting_wave55_native_cmbs.json#/appearance_native_key_reader_scan/"
                f"referenced_body_name_consumer_windows/entries/{body_position}",
            ],
            "physical_row_start_status": "UNKNOWN_CONSUMER_WINDOW_ONLY",
        })
    return output


def _capture_body_identities(capture: dict[str, Any],
                             result18_capture: dict[str, Any] | None = None,
                             appearance_rows: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    if appearance_rows is not None:
        return _capture_static_row_body_identities(capture, appearance_rows)
    if (capture.get("program") != "cmbs_unpacked.exe"
            or capture.get("mode") != "existing-project-readonly-noanalysis"):
        raise ValueError("expected the saved read-only CMBS Ghidra capture")
    chains = capture.get("body_model_name_identity_chains")
    if not isinstance(chains, dict):
        raise ValueError("missing body_model_name_identity_chains capture")
    expected_geometry = {
        "outer_row_base": "00b681c0",
        "outer_row_stride_bytes": 0xFF0,
        "outer_index_read_offset_bytes": 0,
        "indirect_row_base": "00b681c8",
        "indirect_row_stride_bytes": 0xFF0,
        "indirect_name_index_read_offset_bytes": 0,
        "name_consumer_window_base": "00b60634",
        "name_consumer_window_stride_bytes": 0x44,
        "name_consumer_window_bytes": 0x44,
        "body_stem_offset_bytes": 0,
        "skin_suffix_offset_bytes": 0x30,
        "view_kind": "consumer_window_not_physical_row_claim",
    }
    for key, expected in expected_geometry.items():
        if chains.get(key) != expected:
            raise ValueError(f"body identity capture geometry changed at {key}")
    rows = chains.get("entries")
    if not isinstance(rows, list):
        raise ValueError("body name chain entries are missing")
    selected = [row for row in rows if isinstance(row, dict)
                and row.get("outer_index") in EXPECTED_OUTER_INDICES]
    if {row["outer_index"] for row in selected} != EXPECTED_OUTER_INDICES:
        raise ValueError("capture does not contain the four expected outer result rows")

    expected_stems = {
        2: "smod_american_acs-acu",
        7: "smod_russian-ratnik",
        12: "smod_ukrainian_soldier",
        15: "smod_ukrainian_soldier",
    }
    output: list[dict[str, Any]] = []
    for row in sorted(selected, key=lambda item: item["outer_index"]):
        outer = row["outer_index"]
        if row.get("status") != "captured" or row.get("body_stem_at_0") != expected_stems[outer]:
            raise ValueError(f"unexpected captured body name for outer index {outer}")
        name_raw = bytes.fromhex(row.get("name_window_raw_hex", ""))
        if len(name_raw) != 0x44:
            raise ValueError(f"body name consumer window for outer index {outer} is not 0x44 bytes")
        nul = name_raw.find(b"\0")
        if nul <= 0:
            raise ValueError(f"body name consumer window for outer index {outer} lacks a bounded NUL string")
        decoded = name_raw[:nul].decode("ascii")
        if decoded != expected_stems[outer]:
            raise ValueError(f"captured body name bytes disagree for outer index {outer}")
        outer_address = int(row["outer_row_address"], 16)
        indirect_index = int(row["indirect_index"])
        indirect_address = int(row["indirect_row_address"], 16)
        name_index = int(row["name_index"])
        name_address = int(row["name_window_address"], 16)
        if outer_address != 0x00B681C0 + outer * 0xFF0:
            raise ValueError(f"outer-row address mismatch for result {outer}")
        if indirect_address != 0x00B681C8 + indirect_index * 0xFF0:
            raise ValueError(f"indirect-row address mismatch for result {outer}")
        if name_address != 0x00B60634 + name_index * 0x44:
            raise ValueError(f"body name-window address mismatch for result {outer}")
        if int.from_bytes(bytes.fromhex(row["outer_index_word_raw_hex"]), "little") != indirect_index:
            raise ValueError(f"outer DWORD and captured indirect index disagree for result {outer}")
        if int.from_bytes(bytes.fromhex(row["name_index_word_raw_hex"]), "little") != name_index:
            raise ValueError(f"name-index DWORD and captured index disagree for result {outer}")
        output.append({
            "source_outer_result_index": outer,
            "source_outer_row_address": f"0x{outer_address:08X}",
            "source_outer_row_value_raw_hex": row["outer_index_word_raw_hex"],
            "source_indirect_index": indirect_index,
            "source_indirect_row_address": f"0x{indirect_address:08X}",
            "source_name_index_raw_hex": row["name_index_word_raw_hex"],
            "source_name_index": name_index,
            "source_name_consumer_window_address": f"0x{name_address:08X}",
            "source_name_consumer_window_bytes": len(name_raw),
            "source_name_consumer_window_raw_hex": name_raw.hex(),
            "source_body_stem": decoded,
            "source_skin_suffix_at_plus_0x30": row.get("skin_suffix_at_48"),
            "source_variant_word_semantics": "opaque; suffix variants are generated by the chooser, not derived from this window",
            "identity_evidence_ref": "analysis/porting_wave55_native_cmbs.json#/body_model_name_identity_chains",
            "physical_row_start_status": "UNKNOWN_CONSUMER_WINDOW_ONLY",
        })
    if result18_capture is not None:
        if (result18_capture.get("schema") != "native-evidence-task-result-v1"
                or result18_capture.get("task_id") != "source-appearance18-full-static-row"
                or result18_capture.get("program") != "cmbs_unpacked.exe"
                or result18_capture.get("status") != "captured"
                or result18_capture.get("completeness") != "complete"
                or result18_capture.get("read_status") != "complete"
                or result18_capture.get("capture_stage") != "static_image_not_runtime_normalized"
                or result18_capture.get("address", "").casefold() != "00b7a0a0"
                or result18_capture.get("read_length_bytes") != 4080
                or result18_capture.get("bytes_read") != 4080):
            raise ValueError("result-18 full static-image capture provenance or extent changed")
        static_raw = bytes.fromhex(result18_capture.get("raw_hex", ""))
        if len(static_raw) != 4080 or static_raw[:12] != struct.pack("<III", 18, 18, 4):
            raise ValueError("result-18 static prefix is not redirect 18, key 18, body-name index 4")
        provenance = result18_capture.get("provenance")
        if (not isinstance(provenance, dict)
                or provenance.get("reader_prefix_ref") !=
                "analysis/porting_wave55_native_cmbs.json#/appearance_native_key_reader_scan/entries/18"
                or provenance.get("row2_full_raw_match_ref") !=
                "analysis/porting_wave55_native_cmbs.json#/appearance_result2_full_physical_window/entries/0"):
            raise ValueError("result-18 static-image alignment references changed")
        scan = capture.get("appearance_native_key_reader_scan", {})
        reader_rows = [row for row in scan.get("entries", [])
                       if isinstance(row, dict) and row.get("reader_index") == 18]
        windows = scan.get("referenced_body_name_consumer_windows", {})
        if (len(reader_rows) != 1 or reader_rows[0].get("redirect_u32") != 18
                or reader_rows[0].get("persistent_key_u32") != 18
                or reader_rows[0].get("body_name_index_u32") != 4
                or windows.get("base", "").casefold() != "00b60634"
                or windows.get("stride_bytes") != 0x44
                or windows.get("read_length_bytes") != 0x44):
            raise ValueError("result-18 reader identity or body-name window geometry changed")
        body_rows = [(position, row) for position, row in enumerate(windows.get("entries", []))
                     if isinstance(row, dict) and row.get("index") == 4]
        if len(body_rows) != 1:
            raise ValueError("source body-name index 4 lacks one exact captured consumer window")
        body_position, body_row = body_rows[0]
        body_raw = bytes.fromhex(body_row.get("raw_hex", ""))
        preceding = bytes.fromhex(body_row.get("preceding_4byte_window_hex", ""))
        if (body_row.get("status") != "captured"
                or int(body_row.get("address", "0"), 16) != 0x00B60744
                or body_row.get("read_length_bytes") != 0x44 or len(body_raw) != 0x44
                or int(body_row.get("preceding_4byte_window_address", "0"), 16) != 0x00B60740
                or len(preceding) != 4 or preceding != struct.pack("<I", 4)
                or body_raw[0x40:0x44] != struct.pack("<I", 5)):
            raise ValueError("source body-name index 4 window or adjacent prefix evidence changed")
        stem = _decode_ascii_field(body_raw, 0, 0x30)
        suffix = _decode_ascii_field(body_raw, 0x30, 0x10)
        if stem != "smod_ukrainian_soldier" or suffix:
            raise ValueError("result-18 body-name stem or captured skin suffix changed")
        output.append({
            "source_outer_result_index": 18,
            "source_static_result_address": "0x00B7A0A0",
            "source_static_result_bytes": 4080,
            "source_static_result_prefix_hex": static_raw[:12].hex(),
            "source_capture_stage": result18_capture["capture_stage"],
            "source_redirect_index": 18,
            "source_persistent_key": 18,
            "source_body_name_index": 4,
            "source_name_consumer_window_address": "0x00B60744",
            "source_name_consumer_window_bytes": 0x44,
            "source_name_consumer_window_raw_hex": body_raw.hex(),
            "source_body_stem": stem,
            "source_skin_suffix_at_plus_0x30": suffix,
            "identity_evidence_refs": [
                "db/derived/infantry/cmbs_appearance_result18_static_image.json",
                "analysis/porting_wave55_native_cmbs.json#/appearance_native_key_reader_scan/entries/18",
                "analysis/porting_wave55_native_cmbs.json#/appearance_native_key_reader_scan/referenced_body_name_consumer_windows/entries/"
                f"{body_position}",
            ],
            "physical_row_start_status": "UNKNOWN_CONSUMER_WINDOW_ONLY",
        })
    return output


def _canonical_decimal(text: str) -> bool:
    return bool(text) and text.isdecimal() and str(int(text)) == text


def _verify_native_suffix_literals(capture: dict[str, Any]) -> dict[str, dict[str, str]]:
    """Require exact source literal bytes for the body primary and fallback keys."""
    literal_doc = capture.get("exact_literal_reads")
    if not isinstance(literal_doc, dict) or literal_doc.get("read_length_bytes") != 4:
        raise ValueError("capture lacks exact four-byte body suffix reads")
    entries = literal_doc.get("entries")
    if not isinstance(entries, list):
        raise ValueError("exact literal entries are missing")
    found = {str(row.get("address", "")).casefold(): row
             for row in entries if isinstance(row, dict)}
    rules = {
        PRIMARY_SUFFIX_LITERAL.casefold().removeprefix("0x"): PRIMARY_SUFFIX_RAW,
        FALLBACK_SUFFIX_LITERAL.casefold().removeprefix("0x"): FALLBACK_SUFFIX_RAW,
    }
    result: dict[str, dict[str, str]] = {}
    for address, expected_hex in rules.items():
        row = found.get(address)
        if not isinstance(row, dict) or str(row.get("raw_hex", "")).casefold() != expected_hex:
            raise ValueError(f"body suffix literal at 0x{address.upper()} does not match the saved capture")
        suffix = bytes.fromhex(expected_hex).decode("ascii")
        if not re.fullmatch(r"\.[a-z0-9]{3}", suffix):
            raise ValueError(f"unsupported four-byte body suffix literal at 0x{address.upper()}")
        result[address] = {"address": f"0x{address.upper()}", "raw_hex": expected_hex, "suffix": suffix}
    if result["00baa688"]["suffix"] != BODY_MDS_SUFFIX:
        raise ValueError("body primary suffix is not the expected MDS suffix")
    if result["00b99f5c"]["suffix"] != BODY_FALLBACK_SUFFIX:
        raise ValueError("body fallback suffix is not the expected TXT suffix")
    return result


def _basename_candidates(stems: list[str], entries: dict[str, list[dict[str, Any]]],
                         mds_suffix: str, fallback_suffix: str) -> dict[str, set[str]]:
    """Filter archive TOC basenames using exact suffix bytes captured from native code."""
    by_stem: dict[str, set[str]] = {stem: set() for stem in stems}
    for lowered in entries:
        for stem in stems:
            stem_lower = stem.casefold()
            if lowered == (stem + mds_suffix).casefold() or lowered == (stem + fallback_suffix).casefold():
                by_stem[stem].add(lowered)
                continue
            for suffix in (mds_suffix, fallback_suffix):
                tail = lowered[len(stem_lower):] if lowered.startswith(stem_lower) else ""
                if not tail.endswith(suffix):
                    continue
                ordinal = tail[:-len(suffix)]
                if ordinal.startswith(" ") and _canonical_decimal(ordinal[1:]):
                    by_stem[stem].add(lowered)
    return by_stem


def _split_variant(stem: str, filename: str, mds_suffix: str,
                   fallback_suffix: str) -> tuple[str, int | None, str] | None:
    lowered = filename.casefold()
    if lowered.endswith(mds_suffix.casefold()):
        ext = mds_suffix
    elif lowered.endswith(fallback_suffix.casefold()):
        ext = fallback_suffix
    else:
        return None
    tail = filename[:-len(ext)]
    if tail.casefold() == stem.casefold():
        return stem, None, ext
    prefix = stem + " "
    if tail.casefold().startswith(prefix.casefold()):
        number_text = tail[len(prefix):]
        if _canonical_decimal(number_text):
            return stem, int(number_text), ext
    return None


def _lookup(filename: str, entries: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    return _select(filename, entries)


def _materialize_selected(match: dict[str, Any], output_dir: Path,
                          toc_cache: dict[str, list[dict[str, Any]]]) -> tuple[str, int]:
    target = output_dir / "models" / str(match["filename"])
    target.parent.mkdir(parents=True, exist_ok=True)
    size = copy_entry_to(match, target, toc_cache)
    return target.relative_to(output_dir).as_posix(), size


def _parse_failure_offset(message: str) -> str | None:
    match = re.search(r"\bat (0x[0-9a-fA-F]+)", message)
    if match:
        return match.group(1).lower()
    return None


def _parse_materialized_asset(relative_path: str, output_dir: Path, parse_dir: Path,
                              channel_counts: dict[int, int], channel_evidence: dict[str, Any],
                              parse_cache: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Parse one already-materialized MDS; preserve a precise failure record."""
    key = relative_path.casefold()
    if key in parse_cache:
        return parse_cache[key]
    source_path = output_dir / relative_path
    payload = source_path.read_bytes()
    parse_filename = Path(source_path.name + ".parse.json")
    parse_path = parse_dir / parse_filename
    try:
        report = parse_mds(payload, channel_counts, source_path.name)
        report["evidence"]["channel_table"] = channel_evidence
        report["source_asset_relative_path"] = relative_path
        report["source_parse_status"] = "PARSED_SOURCE_STRUCTURE_ONLY"
        report["target_conversion_status"] = "NOT_CONVERTED_TO_CMSF2"
        record = {
            "status": "PARSED_SOURCE_STRUCTURE_ONLY",
            "payload_size": len(payload),
            "consumed_bytes": report["end_offset"],
            "read_event_count": len(report["read_trace"]),
            "native_string_count": len(report["native_string_fields"]),
            "parse_json_relative_path": parse_path.relative_to(output_dir).as_posix(),
            "parse_json": report,
        }
    except (NativeReadError, ValueError, struct.error) as exc:
        message = str(exc)
        failure = {
            "schema": "aio.cmx2-cmbs-mds-native-parse-failure/v1",
            "source_title": "CMBS",
            "runtime_ready": False,
            "source_parse_status": "PARSE_FAILED_BOUNDARY_RECORDED",
            "target_conversion_status": "NOT_CONVERTED_TO_CMSF2",
            "entry_name": source_path.name,
            "source_asset_relative_path": relative_path,
            "payload_size": len(payload),
            "failure_type": type(exc).__name__,
            "failure_message": message,
            "failure_boundary": {
                "offset_hex": _parse_failure_offset(message),
                "semantics": "first reported failing or unconsumed cursor boundary; no bytes were skipped",
            },
            "partial_read_trace_available": False,
            "evidence": {
                "parser": "tools/parse_mds_native.py",
                "capture": "analysis/porting_wave55_native_cmbs.json#/channel_table_consumer_window_16_dwords",
            },
        }
        record = {
            "status": "PARSE_FAILED_BOUNDARY_RECORDED",
            "payload_size": len(payload),
            "failure_message": message,
            "failure_offset_hex": _parse_failure_offset(message),
            "parse_json_relative_path": parse_path.relative_to(output_dir).as_posix(),
            "parse_json": failure,
        }
    parse_path.parent.mkdir(parents=True, exist_ok=True)
    parse_path.write_text(json.dumps(record.pop("parse_json"), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    parse_cache[key] = record
    return record


def _attach_parse_refs(rows: list[dict[str, Any]], catalog_path: Path,
                       output_dir: Path) -> list[dict[str, Any]]:
    """Add refs relative to the specific JSON catalog being serialized."""
    adjusted: list[dict[str, Any]] = []
    for original in rows:
        row = dict(original)
        parse_relative = row.get("_parse_json_relative_path")
        if parse_relative:
            parse_absolute = output_dir / parse_relative
            relative = Path(os.path.relpath(parse_absolute, catalog_path.parent)).as_posix()
            row["source_parse_ref"] = relative
            row["source_parse_strings_ref"] = relative + "#/native_string_fields"
            row["source_parse_read_trace_ref"] = relative + "#/read_trace"
            row["source_parse_ref_base"] = catalog_path.name
        row.pop("_parse_json_relative_path", None)
        adjusted.append(row)
    return adjusted


def build_personnel_body_catalog(capture_path: Path, manifest_path: Path,
                                 output_path: Path, output_dir: Path,
                                 result18_capture_path: Path = DEFAULT_RESULT18_CAPTURE,
                                 appearance_rows_path: Path = DEFAULT_APPEARANCE_ROWS,
                                 result_ids: list[int] | None = None) -> dict[str, Any]:
    capture = _load_object(capture_path, "native capture")
    manifest = _load_object(manifest_path, "resource manifest")
    if appearance_rows_path.is_file():
        appearance_rows = _load_object(appearance_rows_path, "appearance static-row bundle")
        identities = _capture_body_identities(capture, appearance_rows=appearance_rows)
    else:
        result18_capture = _load_object(result18_capture_path, "result-18 static-image capture")
        identities = _capture_body_identities(capture, result18_capture)
    requested_outer_indices: list[int] | None = None
    if result_ids is not None:
        if (not isinstance(result_ids, (list, tuple)) or not result_ids
                or any(type(value) is not int or value <= 0 for value in result_ids)
                or len(set(result_ids)) != len(result_ids)):
            raise ValueError("result_ids must be unique positive integers")
        requested_outer_indices = sorted(result_ids)
        covered = {row["source_outer_result_index"] for row in identities}
        missing = [value for value in requested_outer_indices if value not in covered]
        if missing:
            raise ValueError(f"requested appearance result ids lack captured body-name chains: {missing}")
        wanted = set(requested_outer_indices)
        identities = [row for row in identities
                      if row["source_outer_result_index"] in wanted]
    suffix_literals = _verify_native_suffix_literals(capture)
    mds_suffix = suffix_literals["00baa688"]["suffix"]
    fallback_suffix = suffix_literals["00b99f5c"]["suffix"]
    entries, indexed_archives = _archive_entries(manifest)
    stems = sorted({row["source_body_stem"] for row in identities}, key=str.casefold)
    identity_results_by_stem: dict[str, list[int]] = {}
    for identity in identities:
        identity_results_by_stem.setdefault(identity["source_body_stem"], []).append(
            identity["source_outer_result_index"])
    for result_ids in identity_results_by_stem.values():
        result_ids.sort()
    observed = _basename_candidates(stems, entries, mds_suffix, fallback_suffix)
    output_resolved = output_dir.resolve()
    if not output_resolved.is_relative_to((ROOT / ".tmp").resolve()):
        raise ValueError("body model candidates must be written under aio/.tmp")
    output_dir.mkdir(parents=True, exist_ok=True)
    channel_counts, channel_evidence = load_channel_counts(capture_path)
    parse_dir = output_dir / "mds_parse"
    parse_dir.mkdir(parents=True, exist_ok=True)

    toc_cache: dict[str, list[dict[str, Any]]] = {}
    assets: list[dict[str, Any]] = []
    fallback_candidates: list[dict[str, Any]] = []
    observed_mds_by_base: dict[str, set[int | None]] = {stem: set() for stem in stems}
    variant_lookup_rows: list[dict[str, Any]] = []

    # The chooser tests base stem + " " + decimal ordinal; exact TOC hits are
    # recorded, but are not equated to runtime resolver results.
    for stem in stems:
        filenames = sorted(observed[stem], key=str.casefold)
        for filename_lower in filenames:
            split = _split_variant(stem, filename_lower, mds_suffix, fallback_suffix)
            if split is None:
                continue
            _, ordinal, extension = split
            actual_filenames = sorted({item["filename"] for item in entries[filename_lower]}, key=str.casefold)
            for actual_filename in actual_filenames:
                selection = _lookup(actual_filename, entries)
                row: dict[str, Any] = {
                    "source_body_stem": stem,
                    "source_identity_result_indices": identity_results_by_stem[stem],
                    "native_generated_suffix": "" if ordinal is None else f" {ordinal}",
                    "variant_ordinal": ordinal,
                    "source_lookup_key": actual_filename,
                    "lookup_extension": extension,
                    "selection_status": selection.get("archive_selection", selection.get("status")),
                    "all_exact_source_matches": selection.get("source_matches", []),
                    "selected_source_match": selection.get("selected_source_match"),
                    "runtime_variant_winner": False,
                }
                if extension == mds_suffix:
                    if ordinal not in observed_mds_by_base[stem]:
                        observed_mds_by_base[stem].add(ordinal)
                    match = selection.get("selected_source_match")
                    if match:
                        relative, size = _materialize_selected(match, output_dir, toc_cache)
                        row.update(
                            status="EXACT_PRIMARY_MDS_CANDIDATE_MATERIALIZED",
                            output_relative_path=relative,
                            size_bytes=size,
                            mds_payload_semantics="CMBS source structure parsed when source_parse_status is PARSED_SOURCE_STRUCTURE_ONLY; CMSF2 host conversion remains unknown",
                        )
                    else:
                        row["status"] = "EXACT_MDS_MATCH_PRESENT_BUT_PRECEDENCE_UNRESOLVED"
                    assets.append(row)
                else:
                    row["status"] = "CONDITIONAL_TXT_LOOKUP_CANDIDATE_NOT_MATERIALIZED"
                    row["native_branch_note"] = "FUN_006967D0 fallback is gated by owner/object state; archive presence alone does not prove the branch wins"
                    fallback_candidates.append(row)
                variant_lookup_rows.append(row)

    # LOD names are generated as current selected base + "-lod-" + decimal,
    # and the captured reader asks for the captured primary suffix. Query exact TOC
    # basenames in that native spelling; do not infer missing assets.
    lod_candidates: list[dict[str, Any]] = []
    lod_stems: list[str] = []
    lod_identity_results: dict[str, list[int]] = {}
    for stem in stems:
        for ordinal in sorted(observed_mds_by_base[stem], key=lambda x: -1 if x is None else x):
            base = stem if ordinal is None else f"{stem} {ordinal}"
            lod_stems.append(base)
            lod_identity_results[base.casefold()] = identity_results_by_stem[stem]
    lod_seen: set[str] = set()
    for base in lod_stems:
        prefix = (base + LOD_LITERAL).casefold()
        for lowered in entries:
            if not lowered.startswith(prefix) or not lowered.endswith(mds_suffix.casefold()):
                continue
            ordinal_text = lowered[len(prefix):-len(mds_suffix)]
            if not _canonical_decimal(ordinal_text):
                continue
            for actual_filename in sorted({item["filename"] for item in entries[lowered]}, key=str.casefold):
                key = actual_filename.casefold()
                if key in lod_seen:
                    continue
                lod_seen.add(key)
                selection = _lookup(actual_filename, entries)
                match = selection.get("selected_source_match")
                candidate = {
                    "selected_base_candidate": base,
                    "source_identity_result_indices": lod_identity_results[base.casefold()],
                    "native_generated_suffix": f"-lod-{int(ordinal_text)}",
                    "lod_ordinal": int(ordinal_text),
                    "source_lookup_key": actual_filename,
                    "selection_status": selection.get("archive_selection", selection.get("status")),
                    "all_exact_source_matches": selection.get("source_matches", []),
                    "selected_source_match": match,
                    "runtime_lod_selection": False,
                }
                if match:
                    relative, size = _materialize_selected(match, output_dir, toc_cache)
                    candidate.update(
                        status="EXACT_LOD_MDS_CANDIDATE_MATERIALIZED",
                        output_relative_path=relative,
                        size_bytes=size,
                        mds_payload_semantics="CMBS source structure parsed when source_parse_status is PARSED_SOURCE_STRUCTURE_ONLY; CMSF2 host conversion remains unknown",
                    )
                else:
                    candidate["status"] = "EXACT_LOD_MDS_MATCH_PRESENT_BUT_PRECEDENCE_UNRESOLVED"
                lod_candidates.append(candidate)

    # Parse every exact MDS candidate independently. Failed files keep a parse
    # artifact with the parser's first failing/unconsumed boundary; they are not
    # represented as parsed and no tail bytes are skipped.
    parse_cache: dict[str, dict[str, Any]] = {}
    for row in assets + lod_candidates:
        if not row.get("output_relative_path"):
            continue
        parsed = _parse_materialized_asset(
            row["output_relative_path"], output_dir, parse_dir,
            channel_counts, channel_evidence, parse_cache,
        )
        row["source_parse_status"] = parsed["status"]
        row["source_parse_payload_size"] = parsed["payload_size"]
        row["_parse_json_relative_path"] = parsed["parse_json_relative_path"]
        if parsed["status"] == "PARSED_SOURCE_STRUCTURE_ONLY":
            row["source_parse_consumed_bytes"] = parsed["consumed_bytes"]
            row["source_parse_read_event_count"] = parsed["read_event_count"]
            row["source_parse_native_string_count"] = parsed["native_string_count"]
            row["target_conversion_status"] = "NOT_CONVERTED_TO_CMSF2"
        else:
            row["source_parse_failure_message"] = parsed["failure_message"]
            row["source_parse_failure_offset_hex"] = parsed["failure_offset_hex"]
            row["target_conversion_status"] = "NOT_CONVERTED_TO_CMSF2"

    # Record the first-absent primary-suffix ordinal in the indexed TOC view only. The
    # actual 6A5B40 lookup uses FUN_006967D0 and conditional .txt/object state,
    # so this is not the runtime variant count.
    chooser_sequences: list[dict[str, Any]] = []
    for stem in stems:
        ordinals = observed_mds_by_base[stem]
        contiguous = 0
        while contiguous + 1 in ordinals:
            contiguous += 1
        chooser_sequences.append({
            "source_body_stem": stem,
            "exact_primary_mds_variant_ordinals_in_indexed_archives": sorted(
                value for value in ordinals if value is not None),
            "indexed_mds_contiguous_prefix_from_one": contiguous,
            "native_chooser_tests_start_at_ordinal": 1,
            "native_chooser_stops_at_first_false_resolver_result": True,
            "native_runtime_variant_count": None,
            "status": "ARCHIVE_TOC_CANDIDATES_ONLY_RESOLVER_OUTCOME_UNKNOWN",
        })

    result = {
        "schema": "aio.cmx2.personnel-body-asset-candidates.wave58.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "complete_host_personnel_profiles_emitted": 0,
        "requested_outer_result_indices": requested_outer_indices,
        "request_selection": {
            "mode": "explicit_result_ids" if requested_outer_indices is not None
                    else "captured_static_row_domain",
            "result_indices": list(requested_outer_indices) if requested_outer_indices is not None
                              else sorted(row["source_outer_result_index"] for row in identities),
        },
        "source_identity_chains": identities,
        "native_name_rules": {
            "capture": str(capture_path),
            "body_variant_chooser": {
                "function": "FUN_006A5B40",
                "entry_va": "0x006A5B40",
                "source_index_expression": "0x00B681C8 + chooser_input_index*0xFF0 -> DWORD name_index",
                "name_view_expression": "0x00B60634 + name_index*0x44",
                "candidate_sequence": "stem + ASCII space + decimal 1, then 2, ... until FUN_006967D0 returns false",
                "selection": "if any numbered candidate is present, random ordinal in the captured 1..N range; otherwise the unnumbered stem",
                "existence_resolver": "FUN_006967D0 @ 0x006967D0",
                "existence_key_rules": [
                    {"suffix": mds_suffix, "exact_literal_va": suffix_literals["00baa688"]["address"], "literal_raw_hex": suffix_literals["00baa688"]["raw_hex"], "status": "VERIFIED_PRIMARY"},
                    {"suffix": fallback_suffix, "exact_literal_va": suffix_literals["00b99f5c"]["address"], "literal_raw_hex": suffix_literals["00b99f5c"]["raw_hex"], "status": "CONDITIONAL_FALLBACK"},
                ],
                "runtime_candidate_winner": False,
                "evidence_functions": [
                    "analysis/porting_wave55_native_cmbs.json#/functions/FUN_006A5B40",
                    "analysis/porting_wave55_native_cmbs.json#/functions/FUN_006967D0",
                    "analysis/porting_wave55_native_cmbs.json#/functions/FUN_00696C90",
                ],
            },
            "lod_loader": {
                "function": "FUN_00642DF0",
                "entry_va": "0x00642DF0",
                "base_load_call": "FUN_00693C70 @ 0x00642E2F, mode=0",
                "lod_key_construction": "selected base + ASCII '-lod-' + decimal 1, 2, ...",
                "lod_load_call": "FUN_00693C70 @ 0x00642F56, mode=1; loop stops when return is zero",
                "exact_primary_key_function": f"FUN_00693C70 @ 0x00693C70 appends {mds_suffix} literal {suffix_literals['00baa688']['address']} ({suffix_literals['00baa688']['raw_hex']}) before resource lookup",
                "candidate_winner": False,
                "evidence_functions": [
                    "analysis/porting_wave55_native_cmbs.json#/functions/FUN_00642DF0",
                    "analysis/porting_wave55_native_cmbs.json#/functions/FUN_00693C70",
                ],
            },
            "archive_selection": "Reuses materialize_cmbs_personnel_assets._archive_entries/_select, which index exact BRZ TOC basenames and apply build_resource_manifest.apply_cmbs_archive_selection; zero-offset or non-ASCII-path ties stay unresolved.",
            "archive_search_scope": "only the 14 source archives listed by the supplied CMBS resource manifest; this is not a complete disk search",
        },
        "indexed_source_archives": indexed_archives,
        "chooser_archive_view": chooser_sequences,
        "body_lookup_candidates": variant_lookup_rows,
        "lod_mds_candidates": lod_candidates,
        "conditional_txt_candidates": fallback_candidates,
        "source_assets_materialized": assets,
        "target_body_binding": {
            "target_name_identity": None,
            "target_resource_alias": None,
            "status": "UNKNOWN_NOT_MAPPED",
            "runtime_descriptor_binding_emitted": False,
        },
        "limits": [
            "Identity coverage combines the four captured native reader chains with the exact static-image result-18 prefix; duplicate stems retain separate result identities while exact source resource keys are queried once.",
            "The captured 0x44 Name consumer window is not asserted to be a physical Name row; source body-name record identity remains the captured index chain only.",
            "6A5B40's variant existence calls use FUN_006967D0, whose .txt fallback depends on resolver owner/object state. Archive TOC candidates cannot reproduce that runtime state or prove the selected numeric variant.",
            f"642DF0's LOD loop uses exact '-lod-N{mds_suffix}' keys and stops on a zero resolver result. Indexed archive matches are candidate evidence only, not proof of runtime loading or winner.",
            "MDS assets have a source-native structural parse when marked PARSED_SOURCE_STRUCTURE_ONLY; failed parses retain a failure artifact and exact reported boundary. No host conversion, material rewriting, host binding, or render compatibility claim is made.",
        ],
        "summary": {
            "captured_outer_result_rows": len(identities),
            "unique_source_body_stems": len(stems),
            "indexed_source_archive_count": len(indexed_archives),
            "body_lookup_candidate_keys": len(variant_lookup_rows),
            "conditional_txt_candidate_keys": len(fallback_candidates),
            "lod_candidate_keys": len(lod_candidates),
            "selected_mds_assets_materialized": sum(item.get("status") == "EXACT_PRIMARY_MDS_CANDIDATE_MATERIALIZED" for item in assets),
            "selected_lod_mds_assets_materialized": sum(item.get("status") == "EXACT_LOD_MDS_CANDIDATE_MATERIALIZED" for item in lod_candidates),
            "source_mds_structure_parsed": sum(item.get("source_parse_status") == "PARSED_SOURCE_STRUCTURE_ONLY" for item in assets + lod_candidates),
            "source_mds_parse_failed": sum(item.get("source_parse_status") == "PARSE_FAILED_BOUNDARY_RECORDED" for item in assets + lod_candidates),
            "complete_host_personnel_profiles_emitted": 0,
            "runtime_ready": False,
        },
    }
    # The same data is serialized into three catalogs. Each reference is
    # relative to the JSON file that contains it, so consumers can resolve the
    # parse JSON regardless of which catalog they open.
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_catalog = dict(result)
    output_catalog["source_assets_materialized"] = _attach_parse_refs(assets, output_path, output_dir)
    output_catalog["lod_mds_candidates"] = _attach_parse_refs(lod_candidates, output_path, output_dir)
    output_path.write_text(json.dumps(output_catalog, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    # A separate catalog keeps asset bytes and target bindings distinct from
    # the source-key evidence JSON.
    body_catalog = dict(result)
    body_catalog["source_assets_materialized"] = _attach_parse_refs(assets, output_dir / "body_assets.json", output_dir)
    body_catalog["lod_mds_candidates"] = _attach_parse_refs(lod_candidates, output_dir / "body_assets.json", output_dir)
    (output_dir / "body_assets.json").write_text(json.dumps(body_catalog, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    mapping_catalog = {
        "schema": "aio.cmbs.personnel-body-source-target-assets.wave58.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "source_body_candidates": (
            _attach_parse_refs(assets, output_dir / "source_target_mapping.json", output_dir)
            + _attach_parse_refs(lod_candidates, output_dir / "source_target_mapping.json", output_dir)
        ),
        "target_body_binding": result["target_body_binding"],
        "summary": result["summary"],
    }
    (output_dir / "source_target_mapping.json").write_text(json.dumps(mapping_catalog, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    result["source_assets_materialized"] = output_catalog["source_assets_materialized"]
    result["lod_mds_candidates"] = output_catalog["lod_mds_candidates"]
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, default=DEFAULT_CAPTURE)
    parser.add_argument("--result18-capture", type=Path, default=DEFAULT_RESULT18_CAPTURE)
    parser.add_argument("--appearance-rows", type=Path, default=DEFAULT_APPEARANCE_ROWS)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--root-profile-requests", type=Path, metavar="JSON_PATH",
                       help="this run's resolved root profile-request batch; only the body-name "
                            "chains of its appearance result ids are materialized")
    scope.add_argument("--result-ids", metavar="CSV",
                       help="comma-separated source appearance result ids to materialize")
    args = parser.parse_args()
    result_ids = None
    if args.result_ids:
        try:
            result_ids = [int(value) for value in args.result_ids.split(",") if value.strip()]
        except ValueError as exc:
            parser.error(f"--result-ids must be comma-separated integers: {exc}")
    if args.root_profile_requests:
        try:
            result_ids = request_result_ids(_load_object(args.root_profile_requests,
                                                         "root profile requests"),
                                            str(args.root_profile_requests))
        except (OSError, ValueError) as exc:
            parser.error(f"refused: {exc}")
    try:
        result = build_personnel_body_catalog(
            args.capture, args.manifest, args.output, args.output_dir,
            args.result18_capture, args.appearance_rows, result_ids=result_ids)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(2, f"refused: {exc}\n")
    print(json.dumps({"output": str(args.output), "output_dir": str(args.output_dir), **result["summary"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
