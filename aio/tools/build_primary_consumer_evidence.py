#!/usr/bin/env python3
"""Build a bounded source/host observation of the primary-pair getter fields.

The input getter summary supplies the two structured P-code STORE facts and
physical row geometry. Native captures supply complete reader-observed rows.
This tool only extracts raw +0x154/+0x158 values; it does not infer an identity
crosswalk, propose target writes, or mark the receiver/runtime as resolved.
"""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any


SCHEMA = "aio.native_primary_consumer_evidence.v1"
SIDES = {
    "source": {
        "title": "CMBS",
        "program": "cmbs_unpacked.exe",
        "getter_task_id": "source-getter-effects",
        "getter_entry": 0x005BF5C0,
        "expected_stride": 0x2D8,
    },
    "target": {
        "title": "CMSF2",
        "program": "CM Shock Force 2.exe",
        "getter_task_id": "host-getter-effects",
        "getter_entry": 0x005B9320,
        "expected_stride": 0x200,
    },
}
EXPECTED_FIELDS = {
    0x154: {"out_pointer_stack_argument_offset": 4, "name": "primary_pair_value_1"},
    0x158: {"out_pointer_stack_argument_offset": 8, "name": "primary_pair_value_2"},
}
HEX_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]+$")


def _fail(message: str) -> None:
    raise ValueError(message)


def _parse_hex(value: Any, label: str) -> int:
    if not isinstance(value, str) or not HEX_RE.fullmatch(value):
        _fail(f"{label} must be a hexadecimal string")
    return int(value, 16)


def _read_u32_hex(value: Any, label: str) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-fA-F]{8}", value):
        _fail(f"{label} must contain exactly four raw bytes as eight hex digits")
    return int.from_bytes(bytes.fromhex(value), "little", signed=False)


def _load_json(path: Path, label: str) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        _fail(f"cannot read {label} JSON at {path}: {exc}")
    if not isinstance(data, dict):
        _fail(f"{label} JSON root must be an object")
    return data


def _input_ref(path: Path) -> str:
    """Preserve the caller-supplied reference without inventing a repository path."""
    return path.as_posix()


def _getter_record(summary: dict[str, Any], side: str, native: dict[str, Any]) -> dict[str, Any]:
    spec = SIDES[side]
    if summary.get("schema") != "aio.native_getter_effect_summary.v1":
        _fail("getter summary schema must be aio.native_getter_effect_summary.v1")
    if native.get("program") != spec["program"]:
        _fail(f"{side} native capture program does not match {spec['program']!r}")

    matches = [item for item in summary.get("getters", [])
               if isinstance(item, dict) and item.get("task_id") == spec["getter_task_id"]]
    if len(matches) != 1:
        _fail(f"expected exactly one getter summary record {spec['getter_task_id']!r}")
    getter = matches[0]
    if getter.get("program") != spec["program"]:
        _fail(f"{side} getter program does not match native capture")
    if _parse_hex(getter.get("getter_entry"), f"{side} getter entry") != spec["getter_entry"]:
        _fail(f"{side} getter entry does not match the configured native getter")
    if getter.get("status") != "captured_effects":
        _fail(f"{side} getter effects are not complete: {getter.get('status')!r}")

    reader = native.get("primary_native_key_reader_rows")
    if not isinstance(reader, dict):
        _fail(f"{side} native capture lacks primary_native_key_reader_rows")
    row_base = _parse_hex(reader.get("row_base"), f"{side} native row base")
    stride = reader.get("row_stride_bytes")
    if type(stride) is not int or stride != spec["expected_stride"]:
        _fail(f"{side} native row stride is not the expected 0x{spec['expected_stride']:X}")
    if reader.get("key_offset_bytes") != 4 or reader.get("key_read_width_bytes") != 4:
        _fail(f"{side} primary reader key geometry is not DWORD at row +4")
    if reader.get("native_table_index_domain_only") is not True:
        _fail(f"{side} reader scan is not explicitly scoped to the native table index domain")
    if reader.get("range_kind") != "native_reader_loop_range":
        # The exact capture label is part of the evidence boundary. Permit the
        # current reader-scan naming while refusing unrelated view fragments.
        if not isinstance(reader.get("range_kind"), str) or "reader" not in reader["range_kind"].lower():
            _fail(f"{side} rows are not marked as a reader-derived range")
    count_hint = reader.get("reader_entry_count")
    if type(count_hint) is not int or count_hint <= 0:
        _fail(f"{side} reader range lacks a positive entry count")
    if _parse_hex(reader.get("reader_key_base"), f"{side} reader key base") != row_base + 4:
        _fail(f"{side} reader key base does not equal physical row base +4")
    expected_end = row_base + 4 + count_hint * stride
    if _parse_hex(reader.get("reader_end_exclusive"), f"{side} reader end") != expected_end:
        _fail(f"{side} reader end does not match its key-base/count/stride geometry")

    geometry = getter.get("geometry")
    if not isinstance(geometry, dict):
        _fail(f"{side} getter summary lacks geometry")
    if _parse_hex(geometry.get("physical_row_origin_va"), f"{side} getter row origin") != row_base:
        _fail(f"{side} getter physical origin disagrees with native reader row base")
    if geometry.get("stride_bytes") != stride or geometry.get("stride_status") != "verified_match":
        _fail(f"{side} getter stride is not verified against native row geometry")
    observed_scales = geometry.get("observed_row_scale_bytes_per_store")
    if observed_scales != [stride, stride]:
        _fail(f"{side} getter P-code row scales disagree with native stride")

    stores = getter.get("stores")
    if not isinstance(stores, list):
        _fail(f"{side} getter stores must be a list")
    fields: dict[int, dict[str, Any]] = {}
    for store in stores:
        if not isinstance(store, dict):
            continue
        source_value = store.get("source_value")
        if not isinstance(source_value, dict):
            continue
        offset = source_value.get("physical_row_offset_bytes")
        if offset not in EXPECTED_FIELDS:
            continue
        if offset in fields:
            _fail(f"{side} getter repeats row field +0x{offset:X}")
        expected = EXPECTED_FIELDS[offset]
        if (store.get("width_bytes") != 4 or source_value.get("width_bytes") != 4 or
                store.get("callee_out_pointer_stack_argument_offset") != expected["out_pointer_stack_argument_offset"] or
                source_value.get("status") != "physical_origin_relative"):
            _fail(f"{side} getter field +0x{offset:X} does not match its captured DWORD out-store")
        absolute = _parse_hex(source_value.get("absolute_displacement_va"),
                              f"{side} field +0x{offset:X} absolute displacement")
        if absolute != row_base + offset:
            _fail(f"{side} getter field +0x{offset:X} address disagrees with row origin")
        fields[offset] = {
            "name": expected["name"],
            "row_offset_bytes": offset,
            "width_bytes": 4,
            "getter_store_instruction_address": store.get("store_instruction_address"),
            "absolute_displacement_va": f"0x{absolute:08X}",
            "out_pointer_stack_argument_offset": expected["out_pointer_stack_argument_offset"],
        }
    if set(fields) != set(EXPECTED_FIELDS):
        _fail(f"{side} getter summary does not prove both +0x154 and +0x158 stores")

    entries = reader.get("entries")
    count = reader.get("reader_entry_count")
    if not isinstance(entries, list) or type(count) is not int or count != len(entries):
        _fail(f"{side} reader entry count does not match its captured rows")
    if not entries:
        _fail(f"{side} native reader capture has no rows")
    rows = []
    seen_indices: set[int] = set()
    for row in entries:
        if not isinstance(row, dict) or row.get("status") != "captured":
            _fail(f"{side} native reader contains an uncaptured row")
        index = row.get("index")
        if type(index) is not int or index < 0 or index in seen_indices:
            _fail(f"{side} reader row index is invalid or duplicated")
        seen_indices.add(index)
        expected_address = row_base + index * stride
        address = _parse_hex(row.get("address"), f"{side} row {index} address")
        if address != expected_address:
            _fail(f"{side} row {index} physical address disagrees with base/index/stride")
        if row.get("read_length_bytes") != stride:
            _fail(f"{side} row {index} capture length does not equal stride")
        raw_hex = row.get("raw_hex")
        if not isinstance(raw_hex, str) or len(raw_hex) != stride * 2 or not re.fullmatch(r"[0-9a-fA-F]+", raw_hex):
            _fail(f"{side} row {index} raw bytes do not cover the complete native row")
        raw = bytes.fromhex(raw_hex)
        key_offset = reader["key_offset_bytes"]
        key = int.from_bytes(raw[key_offset:key_offset + 4], "little", signed=False)
        if row.get("reader_key_address") != f"{expected_address + key_offset:08x}":
            # Addresses may be uppercase, prefixed, or zero-padded in future
            # exports; compare numerically after the exact field geometry.
            if _parse_hex(row.get("reader_key_address"), f"{side} row {index} key address") != expected_address + key_offset:
                _fail(f"{side} row {index} reader key address disagrees with row +4")
        if row.get("reader_key_dword_u32") != key:
            _fail(f"{side} row {index} summary key disagrees with its raw bytes")
        key_raw = row.get("reader_key_raw_hex")
        if key_raw is not None and key_raw.lower() != raw[key_offset:key_offset + 4].hex():
            _fail(f"{side} row {index} key raw bytes disagree with the row")

        projections = {}
        for offset, field in fields.items():
            value_raw = raw[offset:offset + field["width_bytes"]]
            projections[field["name"]] = {
                "row_offset_bytes": offset,
                "width_bytes": 4,
                "raw_hex": value_raw.hex(),
                "value_u32": int.from_bytes(value_raw, "little", signed=False),
                "absolute_physical_address": f"0x{expected_address + offset:08X}",
                "getter_store_instruction_address": field["getter_store_instruction_address"],
                "stage": "reader_observed_native_primary_row",
            }
        rows.append({
            "native_row_index": index,
            "native_row_index_domain": "ordinal within this title's captured primary native reader range",
            "physical_row_address": f"0x{expected_address:08X}",
            "physical_row_stride_bytes": stride,
            "reader_key": {
                "row_offset_bytes": key_offset,
                "width_bytes": 4,
                "raw_hex": raw[key_offset:key_offset + 4].hex(),
                "value_u32": key,
                "domain": "title-local primary reader key; not cross-title mapped",
            },
            "field_projection": projections,
        })
    if seen_indices != set(range(count)):
        _fail(f"{side} reader rows are not the complete contiguous index range 0..{count - 1}")

    return {
        "title": spec["title"],
        "program": native.get("program"),
        "native_reader_range": {
            "range_kind": reader.get("range_kind"),
            "row_base_va": f"0x{row_base:08X}",
            "row_stride_bytes": stride,
            "row_count_captured": count,
            "reader_key_offset_bytes": reader["key_offset_bytes"],
            "reader_key_width_bytes": reader["key_read_width_bytes"],
            "key_reader_function_entry": reader.get("key_reader_function_entry"),
            "reader_end_exclusive": reader.get("reader_end_exclusive"),
            "scope": "captured native reader comparison range; not a runtime allocator/capacity claim",
        },
        "getter": {
            "task_id": getter.get("task_id"),
            "entry": getter.get("getter_entry"),
            "status": getter.get("status"),
            "geometry": geometry,
            "fields": [fields[offset] for offset in sorted(fields)],
            "effect_scope": getter.get("effect_scope"),
            "source_task_ref_from_summary": getter.get("source_task_ref"),
            "return_instruction": getter.get("return_instruction"),
            "unsupported_pcode_operations": getter.get("unsupported_pcode_operations", []),
        },
        "rows": rows,
    }


def _carrier_observations(carrier_summary: dict[str, Any] | None) -> dict[str, Any]:
    if carrier_summary is None:
        return {"status": "not_provided", "source_calls": [], "target_calls": []}
    if carrier_summary.get("schema") != "native-call-carrier-observations-v1":
        _fail("carrier summary schema must be native-call-carrier-observations-v1")
    grouped: dict[str, list[dict[str, Any]]] = {"source": [], "target": []}
    for call in carrier_summary.get("calls", []):
        if not isinstance(call, dict):
            continue
        side = "source" if call.get("callee_entry", "").lower().removeprefix("0x") == "006d31f0" else (
            "target" if call.get("callee_entry", "").lower().removeprefix("0x") == "006cae60" else None)
        if side is None or call.get("program") != SIDES[side]["program"]:
            continue
        grouped[side].append({
            "caller_entry": call.get("caller_entry"),
            "call_site": call.get("site_address"),
            "window_status": call.get("window_status"),
            "path_condition": call.get("path_condition"),
            "carrier_status": call.get("status"),
            "callee_entry": call.get("callee_entry"),
            "formal_storage_observations": call.get("carriers", []),
            "source_task_ref": call.get("source_task_ref"),
        })
    return {
        "status": "bounded_native_storage_observations",
        "scope_note": "Register expressions and stack constants are preserved as captured; no caller value is assigned a semantic ID domain.",
        "source_calls": grouped["source"],
        "target_calls": grouped["target"],
    }


def build_primary_consumer_evidence(
    getter_summary: dict[str, Any],
    carrier_summary: dict[str, Any] | None,
    source_native: dict[str, Any],
    target_native: dict[str, Any],
    input_refs: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Build the source/host field observation after strict geometry checks."""
    refs = input_refs or {}
    source = _getter_record(getter_summary, "source", source_native)
    target = _getter_record(getter_summary, "target", target_native)
    for side in (source, target):
        side["conditional_call_setup_observations"] = [
            {key: setup.get(key) for key in (
                "task_id", "program", "source_task_ref", "indirect_call_site",
                "callee_ret_cleanup_bytes", "callee_ret_cleanup_evidence",
                "getter_stack_arguments_in_native_push_order", "post_call_stack_loads",
                "getter_effect_task_id", "receiver_vtable_is_known", "effect_scope")}
            for setup in getter_summary.get("caller_setups", [])
            if setup.get("program") == side["program"] and setup.get("status") == "captured_setup"
        ]
    rule = {
        "rule_id": "primary_pair_getter",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "status": "native_row_observations_only",
        "source": source,
        "target": target,
        "receiver_resolution": "conditional_unresolved",
        "identity_mapping_status": "unmapped",
        "target_writes": [],
        "runtime_ready": False,
        "evidence_refs": {
            "getter_summary_input": refs.get("getter_summary"),
            "carrier_summary_input": refs.get("carrier_summary"),
            "source_native_capture_input": refs.get("source_native"),
            "target_native_capture_input": refs.get("target_native"),
            "source_primary_reader_geometry": (
                refs["source_native"] + "#/primary_native_key_reader_rows" if refs.get("source_native") else None),
            "target_primary_reader_geometry": (
                refs["target_native"] + "#/primary_native_key_reader_rows" if refs.get("target_native") else None),
        },
        "carrier_observations": _carrier_observations(carrier_summary),
        "getter_summary_limitations": getter_summary.get("limitations", []),
        "limitations": [
            "The getter effect is conditional on the runtime receiver resolving to the captured getter; this evidence does not resolve that receiver.",
            "Rows are observations in each title's native reader/index range. Row ordinals and reader keys are title-local and are not cross-title identity mappings.",
            "The extracted DWORD values are raw field observations; zero does not mean mapped, absent, or semantically equivalent.",
            "No target row is written or synthesized, and this output does not claim a complete personnel profile, save/load path, or runtime-ready port.",
        ],
    }
    return {"schema": SCHEMA, "rules": [rule]}


def _resource_registry(path: Path, program: str, base: int, count: int) -> dict[int, dict[str, Any]]:
    capture = _load_json(path, "native resource registry")
    geometry = capture.get("geometry", {})
    if (capture.get("program") != program or capture.get("kind") != "table_rows"
            or capture.get("completeness") != "complete" or capture.get("rows_truncated") is not False
            or _parse_hex(geometry.get("physical_origin_va"), "resource origin") != base
            or geometry.get("stride_bytes") != 84 or geometry.get("count_basis", {}).get("count") != count):
        _fail(f"resource registry does not match its captured consumer geometry: {path}")
    rows = {}
    for row in capture.get("rows", []):
        index = row.get("index")
        windows = row.get("windows", [])
        if type(index) is not int or index in rows or not 0 <= index < count or len(windows) != 1:
            _fail(f"invalid resource row index/windows: {path}")
        window = windows[0]
        if (window.get("status") != "captured" or window.get("consumer_offset_bytes") != 0
                or window.get("read_length_bytes") != 84 or window.get("bytes_read") != 84
                or _parse_hex(window.get("address"), "resource row address") != base + index * 84):
            _fail(f"incomplete or misaddressed resource row {index}: {path}")
        raw = bytes.fromhex(window["raw_hex"])
        if len(raw) != 84:
            _fail(f"resource row {index} is not 84 bytes: {path}")
        name_end = raw[:60].find(b"\0")
        name = raw[:name_end] if name_end >= 0 else None
        rows[index] = {
            "resource_id": index,
            "resource_row_address": f"0x{base + index * 84:08X}",
            "address_coordinate_kind": "native_name_consumer_address_not_verified_physical_record_start",
            "name_key_hex": name.hex() if name is not None else None,
            "name_key_display": (name.decode("ascii") if name is not None and name.isascii() else None),
            "name_termination_status": "within_name_window" if name is not None else "not_proven_before_parameters",
            "name_window_raw_hex": raw[:60].hex(),
            "consumed_parameters_3c_43_raw_hex": raw[60:68].hex(),
            "opaque_suffix_44_53_raw_hex": raw[68:].hex(),
            "capture_ref": f"{_input_ref(path)}#/rows/{len(rows)}/windows/0",
        }
    if set(rows) != set(range(count)):
        _fail(f"resource registry is missing accepted reader indices: {path}")
    return rows


def attach_resource_observations(evidence: dict[str, Any], results_root: Path) -> None:
    """Join raw getter values to captured resource rows; suggest no approved IDs."""
    rule = evidence["rules"][0]
    registries = {}
    for side, folder, task, base, count in (
        ("source", "cmbs", "source", 0xD47AE4, 1258),
        ("target", "cmsf2", "host", 0xE24E24, 1264),
    ):
        path = results_root / folder / "tasks" / f"{task}-packet-resource-registry.json"
        registries[side] = _resource_registry(path, rule[side]["program"], base, count)
        rule[side]["resource_reader_view"] = {
            "capture_ref": _input_ref(path), "origin_va": f"0x{base:08X}",
            "stride_bytes": 84, "accepted_index_count": count, "count_is_capacity": False,
            "origin_coordinate_kind": "native_name_consumer_base",
            "physical_row_origin": "unknown",
            "captured_window_bytes": 84,
            "geometry_correction": "The original capture supplied the consumer name base as physical origin; that physical-origin claim is not established.",
        }
        for row in rule[side]["rows"]:
            for field in row["field_projection"].values():
                resource = registries[side].get(field["value_u32"])
                field["downstream_resource_lookup"] = {
                    "status": "raw_value_lookup_only" if resource is not None else "outside_native_reader_bound",
                    "identity_domain": f"{rule[side]['title']} native resource-name table index",
                    "scope": "raw getter value before branch-specific wrapper remapping; receiver conditional",
                    "row": resource,
                }
    host_by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for resource in registries["target"].values():
        if resource["name_key_hex"]:
            key = (resource["name_key_hex"], resource["consumed_parameters_3c_43_raw_hex"])
            host_by_key.setdefault(key, []).append(resource)
    source_ids = sorted({field["value_u32"] for row in rule["source"]["rows"]
                         for field in row["field_projection"].values()})
    candidates = []
    for resource_id in source_ids:
        resource = registries["source"].get(resource_id)
        matches = (host_by_key.get((resource["name_key_hex"], resource["consumed_parameters_3c_43_raw_hex"]), [])
                   if resource and resource["name_key_hex"] else [])
        candidates.append({
            "source_resource_id": resource_id, "source_resource_row": resource,
            "host_resource_candidates": matches, "status": "candidate_only",
            "match_basis": "exact nonempty native name-key bytes and exact +3C..+43 consumed parameter bytes",
            "approved": False,
        })
    rule["resource_key_candidates"] = candidates
    rule["limitations"].append(
        "Resource candidates compare only the captured name key and two consumed parameters; "
        "opaque suffix equality, assets/variants, other consumers and wrapper remaps are not approved. "
        "An empty name or zero field value is not a resolved mapping.")


def build_from_paths(getter_path: Path, carrier_path: Path, source_path: Path,
                     target_path: Path, resource_results_root: Path | None = None) -> dict[str, Any]:
    getter = _load_json(getter_path, "getter summary")
    carrier = _load_json(carrier_path, "carrier summary")
    source = _load_json(source_path, "source native capture")
    target = _load_json(target_path, "target native capture")
    evidence = build_primary_consumer_evidence(
        getter, carrier, source, target,
        input_refs={
            "getter_summary": _input_ref(getter_path),
            "carrier_summary": _input_ref(carrier_path),
            "source_native": _input_ref(source_path),
            "target_native": _input_ref(target_path),
        },
    )
    if resource_results_root is not None:
        attach_resource_observations(evidence, resource_results_root)
    return evidence


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--getter-summary", type=Path, required=True)
    parser.add_argument("--carrier-summary", type=Path, required=True)
    parser.add_argument("--source-native", type=Path, required=True)
    parser.add_argument("--host-native", type=Path, required=True)
    parser.add_argument("--resource-results-root", type=Path,
                        help="optional structured native resource-registry results; candidates only")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    output = build_from_paths(args.getter_summary, args.carrier_summary,
                              args.source_native, args.host_native, args.resource_results_root)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
