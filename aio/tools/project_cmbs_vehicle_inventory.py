#!/usr/bin/env python3
"""Project two approved CMBS vehicle inventory references into host row fields.

The projection is limited to source vehicle 50's first inventory at +0x249C,
slots 0 and 1. It emits field-level references only, never a complete vehicle
row or a global Ammo-ID map.
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any

from ammo_context import resolve_source_request
from export_ammo_records import load_table, write_json


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_STAGE1 = ROOT / "db/derived/materialized_vehicles/cmbs_stage1.json"
DEFAULT_STAGE2 = ROOT / "db/derived/materialized_vehicles/cmbs_stage2.json"
DEFAULT_BINDINGS = ROOT / "db/identity/cmbs_common_ammo.json"
DEFAULT_HOST_LAYOUT_ROW = ROOT / "db/derived/materialized_vehicles/cmbs_bmp2m_runtime_row.json"
DEFAULT_SOURCE_AMMO = ROOT / "db/derived/equipment/cmbs_ammo_ghidra.json"
DEFAULT_HOST_AMMO = ROOT / "db/derived/equipment/cmsf2_ammo_ghidra.json"
DEFAULT_OUTPUT = ROOT / "db/derived/materialized_vehicles/cmbs_vehicle50_inventory_projection.json"

SOURCE_VEHICLE_ID = 50
SOURCE_LIST_OFFSET = 0x249C
SOURCE_SLOT_STRIDE = 8
HOST_FIRST_INVENTORY_OFFSET = 0x23C4
HOST_SECOND_INVENTORY_OFFSET = 0x243A
HOST_NATIVE_CONSUMER_EVIDENCE = {
    "program": "CMSF2 host",
    "function": "FUN_00765080",
    "row_base_expression": "local_f4 = &DAT_00C63610 + param_1 * 0x24F8",
    "first_inventory_expression": "piVar16 = local_f4 + 0x8F1; piVar16[1] is count; *piVar16 is Ammo ID",
    "first_inventory_byte_offset": HOST_FIRST_INVENTORY_OFFSET,
    "pair_stride_bytes": SOURCE_SLOT_STRIDE,
    "second_inventory_expression": "piVar16 = (int *)((int)local_f4 + 0x243A)",
    "second_inventory_byte_offset": HOST_SECOND_INVENTORY_OFFSET,
    "capture": "analysis/porting_wave27_vehicle_inventory_consumers.json",
    "capture_address": "00765080",
    "decompiled_code_lines_1based": [125, 278, 282, 284, 301],
    "note": "Ghidra decompile evidence directly expresses the row-relative DWORD* arithmetic and dereferences; not inferred from a host-layout summary alone.",
}
SOURCE_NATIVE_CONSUMER_EVIDENCE = {
    "program": "CMBS source",
    "function": "FUN_0076CCF0",
    "row_base_expression": "local_f4 = &DAT_00C4F020 + param_1 * 0x26A8",
    "first_inventory_expression": "piVar17 = local_f4 + 0x927; piVar17[1] is count; *piVar17 is Ammo ID",
    "first_inventory_byte_offset": SOURCE_LIST_OFFSET,
    "pair_stride_bytes": SOURCE_SLOT_STRIDE,
    "second_inventory_expression": "piVar17 = (int *)((int)local_f4 + 0x2512)",
    "second_inventory_byte_offset": 0x2512,
    "capture": "analysis/porting_wave27_vehicle_inventory_consumers.json",
    "capture_address": "0076CCF0",
    "decompiled_code_lines_1based": [156, 311, 315, 335],
}
EXPECTED_BINDINGS = {
    0: {"source_id": 64, "target_id": 65, "count": 340},
    1: {"source_id": 70, "target_id": 71, "count": 160},
}


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _hex_offset(value: Any, label: str) -> int:
    if not isinstance(value, str):
        raise ValueError(f"{label}: expected hexadecimal string")
    try:
        return int(value, 0)
    except ValueError as exc:
        raise ValueError(f"{label}: invalid hexadecimal offset") from exc


def _source_row(doc: dict[str, Any], label: str) -> tuple[dict[str, Any], bytes]:
    rows = doc.get("rows")
    if not isinstance(rows, list):
        raise ValueError(f"{label}: rows are not an array")
    matches = [row for row in rows if isinstance(row, dict) and row.get("id") == SOURCE_VEHICLE_ID]
    if len(matches) != 1:
        raise ValueError(f"{label}: expected one source vehicle {SOURCE_VEHICLE_ID}")
    row = matches[0]
    raw_hex = row.get("effective_hex")
    if not isinstance(raw_hex, str):
        raw_hex = row.get("raw_hex")
    if not isinstance(raw_hex, str):
        raise ValueError(f"{label}: source row bytes are unavailable")
    raw = bytes.fromhex(raw_hex)
    if len(raw) != 0x26A8:
        raise ValueError(f"{label}: source vehicle row is not 0x26A8 bytes")
    if _u32(raw, 0) != SOURCE_VEHICLE_ID:
        raise ValueError(f"{label}: source vehicle row self-ID mismatch")
    return row, raw


def _approved_bindings(doc: dict[str, Any]) -> list[dict[str, Any]]:
    if (doc.get("schema") != "aio.cmx2.common-ammo.v1"
            or doc.get("source_title") != "CMBS" or doc.get("target_title") != "CMSF2"):
        raise ValueError("common Ammo bindings have unexpected schema or title pair")
    bindings = doc.get("bindings")
    if not isinstance(bindings, list) or len(bindings) != 2:
        raise ValueError("expected exactly two explicit vehicle inventory bindings")
    by_slot: dict[int, dict[str, Any]] = {}
    for binding in bindings:
        if not isinstance(binding, dict):
            raise ValueError("malformed common Ammo binding")
        slot = binding.get("source_inventory_slot")
        if type(slot) is not int or slot in by_slot:
            raise ValueError("duplicate or malformed source inventory slot binding")
        by_slot[slot] = binding
    if set(by_slot) != set(EXPECTED_BINDINGS):
        raise ValueError("bindings must be limited to source inventory slots 0 and 1")
    for slot, expected in EXPECTED_BINDINGS.items():
        binding = by_slot[slot]
        if (binding.get("source_vehicle_id") != SOURCE_VEHICLE_ID
                or _hex_offset(binding.get("source_inventory_offset"), "source inventory offset") != SOURCE_LIST_OFFSET
                or binding.get("source_id") != expected["source_id"]
                or binding.get("target_id") != expected["target_id"]
                or binding.get("source_count") != expected["count"]):
            raise ValueError(f"source vehicle 50 slot {slot}: binding differs from the approved context")
    return [by_slot[slot] for slot in sorted(by_slot)]


def _host_inventory_entries(doc: dict[str, Any]) -> dict[int, dict[str, Any]]:
    if doc.get("runtime_ready") is not True:
        raise ValueError("host layout row must be the captured BMP-2M materialization input")
    metadata = doc.get("vehicle_metadata", {})
    if (metadata.get("source_vehicle_id") != SOURCE_VEHICLE_ID
            or metadata.get("host_title") != "CMSF2"):
        raise ValueError("host layout row is not the source-50 CMSF2 projection")
    summary = doc.get("summary")
    inventories = summary.get("ammo_inventories_summary") if isinstance(summary, dict) else None
    if not isinstance(inventories, list) or len(inventories) != 2:
        raise ValueError("host inventory layout summary must contain both native inventory slices")
    inventory = inventories[0]
    summary_base = _hex_offset(inventory.get("host_offset"), "host inventory base")
    if summary_base != HOST_FIRST_INVENTORY_OFFSET:
        raise ValueError(
            "host layout summary disagrees with native FUN_00765080 first-inventory offset "
            f"0x{HOST_FIRST_INVENTORY_OFFSET:X}"
        )
    second_base = _hex_offset(inventories[1].get("host_offset"), "host second inventory base")
    if second_base != HOST_SECOND_INVENTORY_OFFSET:
        raise ValueError("host layout summary disagrees with native FUN_00765080 second-inventory offset")
    entries = inventory.get("entries")
    if not isinstance(entries, list):
        raise ValueError("host inventory entries are malformed")
    by_slot = {entry.get("slot"): entry for entry in entries if isinstance(entry, dict)}
    return by_slot


def build_vehicle_inventory_projection(root: Path, *, stage1_path: Path | None = None,
                                       stage2_path: Path | None = None,
                                       bindings_path: Path | None = None,
                                       host_layout_row_path: Path | None = None,
                                       source_ammo_path: Path | None = None,
                                       host_ammo_path: Path | None = None) -> dict[str, Any]:
    stage1_path = stage1_path or root / "db/derived/materialized_vehicles/cmbs_stage1.json"
    stage2_path = stage2_path or root / "db/derived/materialized_vehicles/cmbs_stage2.json"
    bindings_path = bindings_path or root / "db/identity/cmbs_common_ammo.json"
    host_layout_row_path = host_layout_row_path or root / "db/derived/materialized_vehicles/cmbs_bmp2m_runtime_row.json"
    source_ammo_path = source_ammo_path or root / "db/derived/equipment/cmbs_ammo_ghidra.json"
    host_ammo_path = host_ammo_path or root / "db/derived/equipment/cmsf2_ammo_ghidra.json"

    stage1, stage2 = _load_json(stage1_path), _load_json(stage2_path)
    if (stage1.get("schema") != "cmx2-aio-cmbs-materialized-vehicles/v1"
            or stage1.get("title") != "CMBS"
            or stage2.get("schema") != "aio.cmbs_source_vehicle_normalizer.v1"
            or stage2.get("title") != "CMBS"):
        raise ValueError("source vehicle stages have unexpected schemas or titles")
    stage1_row, stage1_raw = _source_row(stage1, "source stage 1")
    stage2_row, source_raw = _source_row(stage2, "source normalized stage")
    if stage1_row.get("ghidra_address") != stage2_row.get("source_address"):
        raise ValueError("source vehicle 50 row address differs across normalization stages")
    if stage1_raw[SOURCE_LIST_OFFSET:SOURCE_LIST_OFFSET + 2 * SOURCE_SLOT_STRIDE] != \
            source_raw[SOURCE_LIST_OFFSET:SOURCE_LIST_OFFSET + 2 * SOURCE_SLOT_STRIDE]:
        raise ValueError("normalizer changed the two approved source inventory entries")

    bindings_doc = _load_json(bindings_path)
    bindings = _approved_bindings(bindings_doc)
    source_ammo_rows = load_table(source_ammo_path, "CMBS")
    host_ammo_rows = load_table(host_ammo_path, "CMSF2")
    host_entries = _host_inventory_entries(_load_json(host_layout_row_path))

    rows = []
    for binding in bindings:
        slot = binding["source_inventory_slot"]
        source_offset = SOURCE_LIST_OFFSET + slot * SOURCE_SLOT_STRIDE
        source_id = _u32(source_raw, source_offset)
        source_count = _u32(source_raw, source_offset + 4)
        if source_id != binding["source_id"] or source_count != binding["source_count"]:
            raise ValueError(f"source vehicle 50 inventory slot {slot}: source row bytes mismatch binding")

        source_resolution = resolve_source_request(source_ammo_rows, source_id)
        if (source_resolution.get("status") != "SOURCE_RESOLVED"
                or source_resolution.get("final_source_ammo_id") != source_id):
            raise ValueError(f"source Ammo {source_id}: expected exact terminal request without context")
        target_id = binding["target_id"]
        if target_id not in host_ammo_rows:
            raise ValueError(f"host Ammo target {target_id}: exact row is missing")
        source_ammo_raw, host_ammo_raw = source_ammo_rows[source_id], host_ammo_rows[target_id]
        if (_u32(source_ammo_raw, 0) != source_id or _u32(host_ammo_raw, 0) != target_id
                or _u32(source_ammo_raw, 4) != binding.get("source_plus04_raw")
                or _u32(host_ammo_raw, 4) != binding.get("target_plus04_raw")
                or _u32(source_ammo_raw, 0x10) != binding.get("source_token")
                or _u32(host_ammo_raw, 0x10) != binding.get("target_token")):
            raise ValueError(f"Ammo binding {source_id}->{target_id}: exact row identities or tokens disagree")

        host_entry = host_entries.get(slot)
        if (not isinstance(host_entry, dict)
                or host_entry.get("source_ammo_id") != source_id
                or host_entry.get("host_ammo_id") != target_id
                or host_entry.get("count") != source_count):
            raise ValueError(f"host layout slot {slot}: current target entry disagrees with explicit binding")
        host_offset = HOST_FIRST_INVENTORY_OFFSET + slot * SOURCE_SLOT_STRIDE
        if _hex_offset(host_entry.get("offset"), "host inventory slot offset") != host_offset:
            raise ValueError(f"host layout slot {slot}: target offset does not match indexed pair geometry")

        rows.append({
            "source_vehicle_id": SOURCE_VEHICLE_ID,
            "source_vehicle_identity_domain": "CMBS vehicle table index",
            "source_persistent_token": 1343,
            "source_inventory_list_offset_bytes": SOURCE_LIST_OFFSET,
            "source_inventory_slot": slot,
            "source_inventory_entry_offset_bytes": source_offset,
            "source_ammo_id": source_id,
            "source_ammo_identity_domain": "CMBS Ammo table ID",
            "source_count": source_count,
            "source_resolution": source_resolution,
            "source_offset_evidence": SOURCE_NATIVE_CONSUMER_EVIDENCE,
            "target_inventory_list_offset_bytes": HOST_FIRST_INVENTORY_OFFSET,
            "target_inventory_slot": slot,
            "target_ammo_id": target_id,
            "target_ammo_identity_domain": "CMSF2 Ammo table ID",
            "target_consumer_field_writes": [
                {
                    "offset_bytes": host_offset,
                    "width_bytes": 4,
                    "value_type": "u32",
                    "field": "vehicle inventory Ammo ID",
                    "source_value": source_id,
                    "source_identity_domain": "CMBS Ammo table ID",
                    "target_value": target_id,
                    "target_identity_domain": "CMSF2 Ammo table ID",
                },
                {
                    "offset_bytes": host_offset + 4,
                    "width_bytes": 4,
                    "value_type": "u32",
                    "field": "vehicle inventory count",
                    "source_value": source_count,
                    "target_value": source_count,
                    "note": "count preserved unchanged",
                },
            ],
            "mapping_kind": "typed_vehicle_inventory_context_native_host_reuse",
            "mapping_scope": "source vehicle 50, first inventory at +0x249C, exact slot only",
            "target_offset_evidence": HOST_NATIVE_CONSUMER_EVIDENCE,
            "full_source_vehicle_row_emitted": False,
            "full_host_vehicle_row_emitted": False,
        })

    return {
        "schema": "aio.cmx2.vehicle-inventory-typed-projection.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "complete_vehicle_rows_emitted": 0,
        "source_vehicle_row_reference": str(stage2_path),
        "ammo_binding_reference": str(bindings_path),
        "source_ammo_capture_reference": str(source_ammo_path),
        "host_ammo_capture_reference": str(host_ammo_path),
        "host_inventory_layout_reference": str(host_layout_row_path),
        "host_native_consumer_evidence": HOST_NATIVE_CONSUMER_EVIDENCE,
        "rows": rows,
        "summary": {
            "source_vehicle_id": SOURCE_VEHICLE_ID,
            "source_inventory_offset_bytes": SOURCE_LIST_OFFSET,
            "mapped_inventory_slots": len(rows),
            "target_consumer_field_writes": sum(len(row["target_consumer_field_writes"]) for row in rows),
            "global_ammo_id_alias_emitted": False,
            "complete_host_vehicle_rows_emitted": 0,
        },
        "limits": [
            "Only source vehicle 50 inventory slots 0/1 at +0x249C are mapped: 64->65 with count 340 and 70->71 with count 160.",
            "Both source Ammo requests were independently resolved as exact terminal IDs; no replacement context or conditional replacement was used.",
            "Only these explicit inventory contexts use the two existing-row Ammo bindings; no global Ammo map is emitted.",
            "All other slots, inventories, vehicles, payload fields, and complete vehicle-row semantics remain unconverted.",
            "This is an offline field projection, not runtime validation or a complete host vehicle row.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage1", type=Path, default=DEFAULT_STAGE1)
    parser.add_argument("--stage2", type=Path, default=DEFAULT_STAGE2)
    parser.add_argument("--bindings", type=Path, default=DEFAULT_BINDINGS)
    parser.add_argument("--host-layout-row", type=Path, default=DEFAULT_HOST_LAYOUT_ROW)
    parser.add_argument("--source-ammo", type=Path, default=DEFAULT_SOURCE_AMMO)
    parser.add_argument("--host-ammo", type=Path, default=DEFAULT_HOST_AMMO)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    result = build_vehicle_inventory_projection(
        ROOT, stage1_path=args.stage1, stage2_path=args.stage2,
        bindings_path=args.bindings, host_layout_row_path=args.host_layout_row,
        source_ammo_path=args.source_ammo, host_ammo_path=args.host_ammo,
    )
    write_json(args.output, result)
    print(f"wrote {args.output}")
    print(f"projected {result['summary']['mapped_inventory_slots']} typed inventory slots; no complete vehicle row emitted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
