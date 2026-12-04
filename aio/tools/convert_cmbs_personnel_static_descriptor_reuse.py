#!/usr/bin/env python3
"""Validate narrow CMBS-to-CMSF2 native static-descriptor payload reuse.

This binds descriptor IDs only where captured indexed rows establish the same
0x38-byte payload and bounded consumers agree on its fields. It does not map
appearance selection/condition semantics or emit descriptor row bytes.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BINDINGS = ROOT / "db/identity/cmbs_personnel_static_descriptor_reuse.json"
DEFAULT_PROJECTION = ROOT / "db/derived/infantry/cmbs_personnel_static_equipment_wave57.json"
DEFAULT_OUTPUT = ROOT / "db/derived/infantry/cmbs_personnel_static_descriptor_reuse_wave59.json"
PERSONNEL_PROJECTION_REF = "data/personnel_static_equipment_projection.json"
SOURCE_CAPTURE = "analysis/porting_wave55_native_cmbs.json"
HOST_CAPTURE = "analysis/porting_wave55_native_cmsf2.json"
SOURCE_BASE = 0x00B61A44
HOST_BASE = 0x00B69E04
STRIDE = 0x3C
PAYLOAD_BYTES = 0x38


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _hex_bytes(value: Any, expected_size: int, label: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{label}: missing raw hex")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"{label}: malformed raw hex") from exc
    if len(raw) != expected_size:
        raise ValueError(f"{label}: expected {expected_size} bytes, got {len(raw)}")
    return raw


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _capture_entries(capture: dict[str, Any], section: str, *, base: int, title: str) -> dict[int, dict[str, Any]]:
    table = capture.get(section)
    if not isinstance(table, dict):
        raise ValueError(f"{title}: missing {section}")
    if (table.get("stride_bytes") != STRIDE or table.get("read_length_bytes") != STRIDE
            or int(str(table.get("base", "0")), 16) != base):
        raise ValueError(f"{title}: unexpected consumer-window geometry")
    rows = table.get("entries")
    if not isinstance(rows, list):
        raise ValueError(f"{title}: malformed entries")
    result: dict[int, dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("index"), int):
            continue
        index = row["index"]
        if index in result:
            raise ValueError(f"{title}: duplicate captured descriptor index {index}")
        expected_address = base + index * STRIDE
        try:
            actual_address = int(str(row.get("address", "")), 16)
        except ValueError as exc:
            raise ValueError(f"{title}: invalid address for descriptor {index}") from exc
        if actual_address != expected_address:
            raise ValueError(f"{title}: descriptor {index} address does not match base/stride")
        _hex_bytes(row.get("raw_hex"), STRIDE, f"{title} descriptor {index}")
        _hex_bytes(row.get("preceding_4byte_window_hex"), 4, f"{title} descriptor {index} leading index")
        result[index] = row
    return result


def _prefix_rows(capture: dict[str, Any], section: str, title: str) -> dict[int, bytes]:
    table = capture.get(section)
    rows = table.get("prefix_lookup_rows") if isinstance(table, dict) else None
    if not isinstance(rows, list):
        raise ValueError(f"{title}: prefix lookup windows are missing")
    result: dict[int, bytes] = {}
    for row in rows:
        if not isinstance(row, dict) or not _is_int(row.get("index")):
            continue
        if row["index"] in result:
            raise ValueError(f"{title}: duplicate prefix label index {row['index']}")
        result[row["index"]] = _hex_bytes(row.get("raw_hex"), 0x20, f"{title} prefix {row['index']}")
    return result


def _layout_stats(entries: dict[int, dict[str, Any]], *, title: str) -> dict[str, int]:
    leading_matches = 0
    adjacent_checked = 0
    adjacent_matches = 0
    for index, row in entries.items():
        leading = int.from_bytes(bytes.fromhex(row["preceding_4byte_window_hex"]), "little")
        if leading == index:
            leading_matches += 1
        next_row = entries.get(index + 1)
        if next_row is not None:
            adjacent_checked += 1
            trailing = _hex_bytes(row.get("raw_hex"), STRIDE, f"{title} descriptor {index}")[0x38:0x3C]
            next_leading = bytes.fromhex(next_row["preceding_4byte_window_hex"])
            if trailing == next_leading:
                adjacent_matches += 1
    return {
        "captured_rows": len(entries),
        "leading_index_matches": leading_matches,
        "adjacent_next_index_checks": adjacent_checked,
        "adjacent_next_index_matches": adjacent_matches,
    }


def _descriptor(row: dict[str, Any], *, index: int, title: str) -> tuple[str, bytes]:
    if row.get("index") != index or not isinstance(row.get("resource_name"), str):
        raise ValueError(f"{title} descriptor {index}: invalid identity fields")
    return row["resource_name"], _hex_bytes(row.get("raw_hex"), STRIDE, f"{title} descriptor {index}")


def build_personnel_static_descriptor_reuse(
    root: Path,
    bindings_path: Path | None = None,
    personnel_projection: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return explicit native descriptor payload bindings scoped to result 2."""
    binding_file = bindings_path or (root / "db/identity/cmbs_personnel_static_descriptor_reuse.json")
    binding_doc = _load_json(binding_file)
    if binding_doc.get("schema") != "aio.cmx2.personnel-static-descriptor-reuse.v1":
        raise ValueError("unexpected descriptor reuse schema")
    if (binding_doc.get("source_title"), binding_doc.get("target_title")) != ("CMBS", "CMSF2"):
        raise ValueError("descriptor reuse must explicitly map CMBS to CMSF2")
    if binding_doc.get("source_appearance_result_id") != 2:
        raise ValueError("only source appearance result 2 is supported")

    projection = personnel_projection or _load_json(
        root / "db/derived/infantry/cmbs_personnel_static_equipment_wave57.json"
    )
    if projection.get("source_title") != "CMBS" or projection.get("target_title") != "CMSF2":
        raise ValueError("unexpected personnel projection titles")
    appearance_rows = projection.get("source_appearance_rows")
    if not isinstance(appearance_rows, list):
        raise ValueError("personnel projection is missing source appearance rows")
    appearance_positions = [i for i, row in enumerate(appearance_rows)
                            if isinstance(row, dict) and row.get("source_appearance_result_id") == 2]
    if len(appearance_positions) != 1:
        raise ValueError("expected one source appearance result 2 row")
    appearance_position = appearance_positions[0]
    appearance = appearance_rows[appearance_position]
    if not isinstance(appearance.get("equipment_records"), list):
        raise ValueError("expected one source appearance result 2 row")
    records = appearance["equipment_records"]
    source_ids = {row.get("source_static_equipment_descriptor_id") for row in records
                  if isinstance(row, dict)}
    if None in source_ids or any(not _is_int(value) for value in source_ids):
        raise ValueError("result 2 contains an invalid descriptor ID")

    source_capture = _load_json(root / SOURCE_CAPTURE)
    host_capture = _load_json(root / HOST_CAPTURE)
    if source_capture.get("program") != "cmbs_unpacked.exe" or host_capture.get("program") != "CM Shock Force 2.exe":
        raise ValueError("descriptor captures belong to unexpected programs")
    source_entries = _capture_entries(
        source_capture, "static_equipment_key_windows", base=SOURCE_BASE, title="CMBS"
    )
    host_entries = _capture_entries(
        host_capture, "host_static_equipment_key_windows", base=HOST_BASE, title="CMSF2"
    )
    source_prefixes = _prefix_rows(source_capture, "static_equipment_key_windows", "CMBS")
    host_prefixes = _prefix_rows(host_capture, "host_static_equipment_key_windows", "CMSF2")
    source_layout = _layout_stats(source_entries, title="CMBS")
    host_layout = _layout_stats(host_entries, title="CMSF2")

    explicit_rows = binding_doc.get("bindings")
    if not isinstance(explicit_rows, list):
        raise ValueError("explicit descriptor candidate pairs are missing")
    source_to_host: dict[int, int] = {}
    host_to_source: dict[int, int] = {}
    validated: list[dict[str, Any]] = []
    for binding in explicit_rows:
        if not isinstance(binding, dict):
            raise ValueError("malformed explicit descriptor candidate")
        source_id, host_id = binding.get("source_descriptor_id"), binding.get("host_descriptor_id")
        if not _is_int(source_id) or not _is_int(host_id):
            raise ValueError("descriptor IDs must be integers")
        if source_id not in source_ids:
            raise ValueError(f"source descriptor {source_id} is outside result 2")
        if source_id in source_to_host or host_id in host_to_source:
            raise ValueError("descriptor bindings must be one-to-one")
        if source_id not in source_entries or host_id not in host_entries:
            raise ValueError(f"descriptor binding {source_id}->{host_id} lacks a captured window")
        source_name, source_raw = _descriptor(source_entries[source_id], index=source_id, title="CMBS")
        host_name, host_raw = _descriptor(host_entries[host_id], index=host_id, title="CMSF2")
        source_preceding_index = int.from_bytes(
            bytes.fromhex(source_entries[source_id]["preceding_4byte_window_hex"]), "little"
        )
        host_preceding_index = int.from_bytes(
            bytes.fromhex(host_entries[host_id]["preceding_4byte_window_hex"]), "little"
        )
        if source_preceding_index != source_id or host_preceding_index != host_id:
            raise ValueError(f"descriptor candidate {source_id}->{host_id} has no matching leading index")
        if source_name != host_name:
            raise ValueError(f"descriptor binding {source_id}->{host_id} has different resource names")
        if source_raw[:PAYLOAD_BYTES] != host_raw[:PAYLOAD_BYTES]:
            raise ValueError(f"descriptor binding {source_id}->{host_id} differs in the 0x38-byte payload")
        source_prefix_index = int.from_bytes(source_raw[4:8], "little")
        host_prefix_index = int.from_bytes(host_raw[4:8], "little")
        if source_prefix_index != host_prefix_index:
            raise ValueError(f"descriptor candidate {source_id}->{host_id} has different prefix indices")
        source_prefix_raw = source_prefixes.get(source_prefix_index, bytes(0x20)) if source_prefix_index == 0 else source_prefixes.get(source_prefix_index)
        host_prefix_raw = host_prefixes.get(host_prefix_index, bytes(0x20)) if host_prefix_index == 0 else host_prefixes.get(host_prefix_index)
        if source_prefix_raw is None or host_prefix_raw is None or source_prefix_raw != host_prefix_raw:
            raise ValueError(f"descriptor candidate {source_id}->{host_id} has unmatched prefix label data")
        host_entry_position = next(
            i for i, row in enumerate(host_capture["host_static_equipment_key_windows"]["entries"])
            if isinstance(row, dict) and row.get("index") == host_id
        )
        source_entry_position = next(
            i for i, row in enumerate(source_capture["static_equipment_key_windows"]["entries"])
            if isinstance(row, dict) and row.get("index") == source_id
        )
        source_to_host[source_id] = host_id
        host_to_source[host_id] = source_id
        validated.append({
            "source_descriptor_id": source_id,
            "host_native_descriptor_id": host_id,
            "source_resource_name": source_name,
            "target_resource_name": host_name,
            "binding_kind": "native_host_descriptor_payload_reuse",
            "status": "validated_native_payload_reuse",
            "reuse_basis": {
                "same_resource_name": True,
                "matching_payload_bytes": PAYLOAD_BYTES,
                "captured_window_bytes": STRIDE,
                "source_leading_index": source_preceding_index,
                "host_leading_index": host_preceding_index,
                "leading_indices_match_rows": True,
                "source_payload_equal_host_payload": True,
                "payload_layout": "u32 row index followed by 0x38-byte payload",
                "payload_offset_in_captured_window": "0x00",
                "prefix_lookup_index": source_prefix_index,
                "prefix_label_bytes_equal": True,
                "prefix_label_evidence": "zero_index_sentinel_on_both_sides" if source_prefix_index == 0 else "captured_0x20_byte_labels_equal",
                "source_prefix_label": source_prefix_raw.split(b"\0", 1)[0].decode("utf-8", errors="replace"),
                "host_prefix_label": host_prefix_raw.split(b"\0", 1)[0].decode("utf-8", errors="replace"),
            },
            "next_index_offset_after_payload": "0x38",
            "source_next_index_dword": int.from_bytes(source_raw[0x38:0x3C], "little"),
            "host_next_index_dword": int.from_bytes(host_raw[0x38:0x3C], "little"),
            "next_index_semantics": "adjacent row index when that successor is present in the bounded capture; not part of the 0x38-byte payload",
            "source_window_ref": f"{SOURCE_CAPTURE}#/static_equipment_key_windows/entries/{source_entry_position}",
            "host_window_ref": f"{HOST_CAPTURE}#/host_static_equipment_key_windows/entries/{host_entry_position}",
        })

    unmapped = binding_doc.get("unmapped", [])
    if not isinstance(unmapped, list):
        raise ValueError("unmapped descriptor list is malformed")
    unmapped_ids_list = [row.get("source_descriptor_id") for row in unmapped if isinstance(row, dict)]
    if len(unmapped_ids_list) != len(unmapped) or any(not _is_int(value) for value in unmapped_ids_list):
        raise ValueError("unmapped descriptor IDs must be explicit integers")
    if len(unmapped_ids_list) != len(set(unmapped_ids_list)):
        raise ValueError("duplicate unmapped descriptor IDs")
    unmapped_ids = set(unmapped_ids_list)
    if set(source_to_host) & unmapped_ids:
        raise ValueError("a descriptor cannot be both a candidate binding and unmapped")
    if source_ids != set(source_to_host) | unmapped_ids:
        missing = sorted(source_ids - set(source_to_host) - unmapped_ids)
        extra = sorted((set(source_to_host) | unmapped_ids) - source_ids)
        raise ValueError(f"result 2 descriptor coverage mismatch; missing={missing}, extra={sorted(extra)}")

    slot_projection = []
    source_descriptor_map = {str(source_id): host_id for source_id, host_id in source_to_host.items()}
    for record_position, row in enumerate(records):
        source_id = row["source_static_equipment_descriptor_id"]
        slot_projection.append({
            "source_native_slot_index": row.get("slot_index"),
            "source_descriptor_id": source_id,
            "host_native_descriptor_id": source_to_host.get(source_id),
            "binding_status": "native_host_payload_reuse" if source_id in source_to_host else "unmapped",
            "source_record_ref": (
                f"{PERSONNEL_PROJECTION_REF}#/source_appearance_rows/{appearance_position}/"
                f"equipment_records/{record_position}"
            ),
        })

    return {
        "schema": "aio.cmx2.personnel-static-descriptor-reuse-projection.wave59.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "complete_host_appearance_row_emitted": False,
        "source_appearance_result_id": 2,
        "source_descriptor_map": source_descriptor_map,
        "validated_bindings": validated,
        "unmapped_source_descriptors": unmapped,
        "source_result2_slot_projection": slot_projection,
        "observed_native_consumer_ranges": [
            {
                "program": "CMBS",
                "function": "0x006A7410",
                "observations": [
                    {"table_expression": "0x00B61A44 + descriptor_id * 0x3c", "use": "reads payload DWORD +0 while comparing the captured descriptor key"},
                ],
            },
            {
                "program": "CMBS",
                "function": "0x006AAC60",
                "observations": [
                    {"table_expression": "0x00B61A4C + descriptor_id * 0x3c", "use": "resource name string begins at descriptor view +0x08"},
                    {"table_expression": "0x00B61A74 + descriptor_id * 0x3c", "offsets": ["0x30", "0x31", "0x32", "0x33", "0x34", "0x35", "0x36", "0x37"], "use": "condition bytes checked by the appearance constructor"},
                ],
            },
            {
                "program": "CMBS",
                "function": "0x006A5670",
                "observations": [
                    {"table_expression": "0x00B61A48 + descriptor_id * 0x3c", "use": "prefix lookup index"},
                    {"table_expression": "0x00B61A4C + descriptor_id * 0x3c", "use": "name passed to the resource resolver"},
                ],
            },
            {
                "program": "CMSF2",
                "function": "0x0069F860",
                "observations": [
                    {"table_expression": "0x00B69E04 + descriptor_id * 0x3c", "use": "reads payload DWORD +0 while comparing the captured descriptor key"},
                ],
            },
            {
                "program": "CMSF2",
                "function": "0x006A3050",
                "observations": [
                    {"table_expression": "0x00B69E0C + descriptor_id * 0x3c", "use": "resource name string begins at descriptor view +0x08"},
                    {"table_expression": "0x00B69E34 + descriptor_id * 0x3c", "offsets": ["0x30", "0x31", "0x32", "0x33", "0x34", "0x35", "0x36", "0x37"], "use": "condition bytes checked by the appearance constructor"},
                ],
            },
            {
                "program": "CMSF2",
                "function": "0x0069D760",
                "observations": [
                    {"table_expression": "0x00B69E08 + descriptor_id * 0x3c", "use": "prefix lookup index"},
                    {"table_expression": "0x00B69E0C + descriptor_id * 0x3c", "use": "name passed to the resource resolver"},
                ],
            },
        ],
        "indexed_window_geometry_checks": {
            "source": source_layout,
            "host": host_layout,
            "interpretation": "Captured windows are consistent with [u32 row index][0x38-byte payload] at 0x3c stride; each captured leading index and available successor boundary was checked. Coverage is bounded to captured rows.",
        },
        "resolved_indexed_consumer_expressions": [
            {"program": "CMBS", "function": "0x006A92D0", "sites": ["0x006A9FA6", "0x006A9FA9", "0x006A9FAC", "0x006A9FB1"], "expression": "word[0x00B61A44 + ((index*16-index)*4)] = word[0x00B61A44 + index*0x3c]", "field_offset": "0x00", "use": "descriptor-key lookup"},
            {"program": "CMSF2", "function": "0x006A1720", "sites": ["0x006A23F6", "0x006A23F9", "0x006A23FC", "0x006A2401"], "expression": "word[0x00B69E04 + ((index*16-index)*4)] = word[0x00B69E04 + index*0x3c]", "field_offset": "0x00", "use": "descriptor-key lookup"},
            {"program": "CMBS", "function": "0x006B5E70", "sites": ["0x006B630E", "0x006B6318", "0x006B631B", "0x006B6332"], "expression": "dword[0x00B61A48 + ((index*16-index)*4)] = dword[0x00B61A48 + index*0x3c]", "field_offset": "0x04", "use": "descriptor prefix field comparison"},
            {"program": "CMSF2", "function": "0x006ADFC0", "sites": ["0x006AE49E", "0x006AE4A8", "0x006AE4AB", "0x006AE4C2"], "expression": "dword[0x00B69E08 + ((index*16-index)*4)] = dword[0x00B69E08 + index*0x3c]", "field_offset": "0x04", "use": "descriptor prefix field comparison"},
        ],
        "summary": {
            "source_active_slots": len(records),
            "unique_source_descriptors": len(source_ids),
            "validated_native_payload_reuse_bindings": len(validated),
            "unmapped_source_descriptors": len(unmapped_ids),
            "appearance_selector_or_condition_mapping": "unmapped",
            "descriptor_identity_status": "native 0x38-byte payload reuse validated for explicit bindings; appearance/profile semantics remain unmapped",
        },
        "evidence": [
            SOURCE_CAPTURE,
            HOST_CAPTURE,
            "analysis/porting_wave55_native_cmsf2.json#/functions",
            "db/derived/infantry/cmbs_personnel_static_equipment_wave57.json",
        ],
        "limits": binding_doc.get("limits", []),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--bindings", type=Path)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    result = build_personnel_static_descriptor_reuse(args.root, args.bindings)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {args.output}")
    print("result 2 descriptor bindings:", json.dumps(result["summary"], ensure_ascii=False))
    print("runtime_ready=false; descriptor payload reuse does not map appearance selection or a complete personnel profile")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
