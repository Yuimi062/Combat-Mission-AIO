#!/usr/bin/env python3
"""Export source-reachable keyed-result dependencies without inventing host IDs.

The CMBS keyed record +0x0E value selects a source result row, which in turn
references a second source table.  This tool preserves that dependency chain
for downstream pack consumers.  The available native evidence does not close
the full second-table semantics, so every host result ID deliberately remains
unbound.
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_STAGE1 = ROOT / "aio/db/derived/materialized_vehicles/cmbs_stage1.json"
DEFAULT_STAGE2 = ROOT / "aio/db/derived/materialized_vehicles/cmbs_stage2.json"
DEFAULT_CAPTURE = ROOT / "aio/analysis/porting_wave33_keyed_native.json"
DEFAULT_OUTPUT = ROOT / "aio/db/derived/vehicle_wave33/cmbs_keyed_result_reachability.json"

SOURCE_ROW_STRIDE = 0x26A8
KEYED_ARRAY_OFFSET = 0x1FFE
KEYED_RECORD_STRIDE = 0x26
KEYED_RECORD_COUNT = 29
KEYED_ACTIVE_KEY_OFFSET = 0x00
KEYED_RESULT_ID_OFFSET = 0x0E


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _decode_table(capture: dict[str, Any], expected_stride: int) -> list[bytes]:
    stride = int(capture["row_stride_bytes"])
    count = int(capture["captured_row_count"])
    raw = bytes.fromhex(capture["raw_hex"])
    if stride != expected_stride or len(raw) != stride * count:
        raise ValueError("native table capture geometry does not match its raw bytes")
    return [raw[i * stride:(i + 1) * stride] for i in range(count)]


def _validate_capture_identity(captures: dict[str, Any]) -> None:
    expected = {
        "source_result_table": ("/cmbs_unpacked.exe", "0x00B94274", 0x1C),
        "source_nested_table": ("/cmbs_unpacked.exe", "0x00B94004", 0x14),
        "host_result_table": ("/CM Shock Force 2.exe", "0x00B900B4", 0x1C),
        "host_nested_table": ("/CM Shock Force 2.exe", "0x00B8F814", 0x14),
    }
    for name, (program, address, stride) in expected.items():
        capture = captures["static_table_captures"][name]
        if capture.get("program_name") != program or capture.get("program_address", "").upper() != address.upper():
            raise ValueError(f"{name} capture came from an unexpected program or address")
        if int(capture["row_stride_bytes"]) != stride or int(capture["byte_length"]) != int(capture["captured_row_count"]) * stride:
            raise ValueError(f"{name} capture geometry is inconsistent")


def _load_effective_rows(doc: dict[str, Any], expected_schema: str, expected_stage: str) -> dict[int, bytes]:
    if doc.get("schema") != expected_schema or doc.get("source_stage") != expected_stage:
        raise ValueError("unexpected materialized vehicle stage/schema")
    rows: dict[int, bytes] = {}
    for row in doc.get("rows", []):
        row_id = int(row["id"])
        if row_id in rows:
            raise ValueError(f"duplicate source vehicle row {row_id}")
        raw = bytes.fromhex(row["effective_hex"])
        if len(raw) != SOURCE_ROW_STRIDE:
            raise ValueError(f"source vehicle row {row_id} has an unexpected stride")
        rows[row_id] = raw
    return rows


def build_keyed_result_reachability(
    stage1: dict[str, Any], stage2: dict[str, Any], captures: dict[str, Any]
) -> dict[str, Any]:
    """Build a source-only dependency catalog for active keyed result IDs.

    `captures` is the exact Ghidra memory snapshot in
    ``analysis/porting_wave33_keyed_native.json``.  Source and host tables are
    both retained, but their shared numeric indices are shown only as a raw
    comparison; no cross-title identity is inferred.
    """
    before = _load_effective_rows(stage1, "cmx2-aio-cmbs-materialized-vehicles/v1", "FUN_0073CF70")
    after = _load_effective_rows(stage2, "aio.cmbs_source_vehicle_normalizer.v1", "FUN_0077FD90")
    if set(before) != set(after) or set(before) != set(range(89)):
        raise ValueError("expected the same unique CMBS vehicle rows 0..88 at both stages")

    tables = captures["static_table_captures"]
    _validate_capture_identity(captures)
    src_result_rows = _decode_table(tables["source_result_table"], 0x1C)
    host_result_rows = _decode_table(tables["host_result_table"], 0x1C)
    src_nested_rows = _decode_table(tables["source_nested_table"], 0x14)
    host_nested_rows = _decode_table(tables["host_nested_table"], 0x14)

    reachable: dict[int, dict[str, Any]] = {}
    active_slot_count = 0
    unchanged_result_field_count = 0
    for vehicle_id in sorted(after):
        source_row_before = before[vehicle_id]
        source_row_after = after[vehicle_id]
        for slot in range(KEYED_RECORD_COUNT):
            record_offset = KEYED_ARRAY_OFFSET + slot * KEYED_RECORD_STRIDE
            if _u32(source_row_after, record_offset + KEYED_ACTIVE_KEY_OFFSET) == 0:
                continue
            active_slot_count += 1
            source_id_raw = _u32(source_row_after, record_offset + KEYED_RESULT_ID_OFFSET)
            source_id_signed = struct.unpack_from("<i", source_row_after, record_offset + KEYED_RESULT_ID_OFFSET)[0]
            if _u32(source_row_before, record_offset + KEYED_RESULT_ID_OFFSET) == source_id_raw:
                unchanged_result_field_count += 1
            if source_id_signed < 0 or source_id_signed >= len(src_result_rows):
                raise ValueError(f"vehicle {vehicle_id} keyed slot {slot} has uncaptured source result ID {source_id_signed}")

            result_row = src_result_rows[source_id_signed]
            nested_id = _u32(result_row, 0)
            if nested_id >= len(src_nested_rows):
                raise ValueError(f"source result ID {source_id_signed} references uncaptured nested row {nested_id}")
            nested_row = src_nested_rows[nested_id]
            item = reachable.setdefault(source_id_signed, {
                "source_result_id": source_id_signed,
                "source_result_row_address": f"0x{int(tables['source_result_table']['program_address'], 16) + source_id_signed * 0x1C:08X}",
                "source_result_row_raw_hex": result_row.hex(),
                "source_nested_id": nested_id,
                "source_nested_row_address": f"0x{int(tables['source_nested_table']['program_address'], 16) + nested_id * 0x14:08X}",
                "source_nested_row_raw_hex": nested_row.hex(),
                "source_nested_consumed_slices": {
                    "+0x00/4": nested_row[0:4].hex(),
                    "+0x08/1": nested_row[8:9].hex(),
                    "+0x0C/4": nested_row[0x0C:0x10].hex(),
                },
                "source_vehicle_uses": [],
                "host_result_id": None,
                "host_nested_id": None,
                "mapping_status": "SOURCE_REACHABLE_HOST_UNMAPPED",
            })
            item["source_vehicle_uses"].append({
                "source_vehicle_id": vehicle_id,
                "keyed_slot_index": slot,
                "keyed_record_offset": f"+0x{record_offset:X}",
                "keyed_result_id_offset": f"+0x{record_offset + KEYED_RESULT_ID_OFFSET:X}",
                "result_id_raw_u32": source_id_raw,
                "result_id_native_i32": source_id_signed,
            })

    host_shared_index_comparisons: dict[str, Any] = {}
    for source_id, entry in sorted(reachable.items()):
        if source_id >= len(host_result_rows):
            host_shared_index_comparisons[str(source_id)] = {"same_numeric_index_captured": False}
            continue
        host_result = host_result_rows[source_id]
        host_nested_id = _u32(host_result, 0)
        host_nested = host_nested_rows[host_nested_id] if host_nested_id < len(host_nested_rows) else None
        host_shared_index_comparisons[str(source_id)] = {
            "same_numeric_index_captured": True,
            "raw_result_row_equal_at_same_index": entry["source_result_row_raw_hex"] == host_result.hex(),
            "host_result_row_raw_hex": host_result.hex(),
            "host_nested_id_raw_value": host_nested_id,
            "host_nested_row_raw_hex": host_nested.hex() if host_nested is not None else None,
            "raw_nested_row_equal_at_same_index": entry["source_nested_row_raw_hex"] == (host_nested.hex() if host_nested is not None else None),
            "comparison_only_not_identity_mapping": True,
        }

    return {
        "schema": "aio.cmbs_keyed_result_reachability.v1",
        "status": "SOURCE_REACHABILITY_ONLY_HOST_MAPPING_BLOCKED",
        "runtime_ready": False,
        "source_program": "/cmbs_unpacked.exe",
        "host_program": "/CM Shock Force 2.exe",
        "source_stage_inputs": {
            "raw_materialized": "FUN_0073CF70",
            "normalized_effective": "FUN_0077FD90",
            "keyed_result_field_unchanged_active_slots": unchanged_result_field_count,
        },
        "keyed_record_layout": {
            "source_vehicle_row_stride": f"0x{SOURCE_ROW_STRIDE:X}",
            "keyed_array_offset": f"+0x{KEYED_ARRAY_OFFSET:X}",
            "keyed_record_stride": f"0x{KEYED_RECORD_STRIDE:X}",
            "slots_checked_per_vehicle": KEYED_RECORD_COUNT,
            "active_key_offset": f"+0x{KEYED_ACTIVE_KEY_OFFSET:X}",
            "result_id_offset_within_record": f"+0x{KEYED_RESULT_ID_OFFSET:X}",
            "result_id_width_bytes": 4,
            "result_id_interpretation": "native signed 32-bit value; raw unsigned bits also retained per use",
            "active_slot_count": active_slot_count,
        },
        "native_dependency_chain": {
            "source_result_table": {
                "base": "0x00B94274",
                "row_stride": "0x1C",
                "source_consumers": ["FUN_0076CCF0", "FUN_00671920", "FUN_00786240", "FUN_007868A0", "FUN_0077FCC0", "FUN_00783380", "FUN_007A1870"],
            },
            "source_nested_table": {
                "base": "0x00B94004",
                "row_stride": "0x14",
                "source_consumers": ["FUN_0076CCF0", "FUN_00671920", "FUN_00668330", "FUN_00564830", "FUN_006BC440", "FUN_0076B0C0", "FUN_00756455", "FUN_00756870", "FUN_007668D0", "FUN_0078B0E0", "FUN_0078C0F0", "FUN_0078C6E0", "FUN_0078D3A0", "FUN_00791120", "FUN_00791410", "FUN_00791E90", "FUN_007954F0", "FUN_00795880", "FUN_00783380", "FUN_0077FD90"],
            },
            "host_result_table": {
                "base": "0x00B900B4",
                "row_stride": "0x1C",
                "host_consumers": ["FUN_00765080", "FUN_00669DA0", "FUN_0077E970", "FUN_0077EFD0", "FUN_00778430", "FUN_0077BAC0", "FUN_00799D30", "FUN_00778500"],
            },
            "host_nested_table": {
                "base": "0x00B8F814",
                "row_stride": "0x14",
                "host_consumers": ["FUN_00765080", "FUN_00669DA0", "FUN_00660B20", "FUN_005B7EB0", "FUN_005B9250", "FUN_005B9A60", "FUN_005BBD50", "FUN_006B0270", "FUN_006B0390", "FUN_006B8470", "FUN_0074DCE0", "FUN_0077BAC0", "FUN_0077DD70", "FUN_00778500"],
            },
        },
        "consumer_bounds": {
            "source_FUN_00671920_result_id": {"accepted_signed_range": [0, 18], "out_of_range_fallback": 10},
            "host_FUN_00669DA0_result_id": {"accepted_signed_range": [0, 18], "out_of_range_fallback": 10},
            "meaning": "bounds observed in these functions only; not a declaration of complete table capacity",
        },
        "cross_title_policy": {
            "host_result_id": None,
            "host_nested_id": None,
            "same_numeric_index_comparisons": host_shared_index_comparisons,
            "mapping_reason": "A result ID fans into a second title-local table and that table has additional direct consumers outside the keyed initializer path. The retained Listing/xref scope does not establish a complete semantic crosswalk for those nested records.",
        },
        "reachable_source_results": [reachable[k] for k in sorted(reachable)],
        "reachable_source_nested_ids": sorted({entry["source_nested_id"] for entry in reachable.values()}),
        "host_captured_domain_rows": len(host_result_rows),
        "host_captured_nested_rows": len(host_nested_rows),
        "table_capacity": "UNKNOWN; primary captures cover indices 0..18, a local bound observed in two primary consumers. Nested captures also cover 0..18 and include currently reachable nested IDs 7 and 8; this is capture coverage, not a native nested-table bound.",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage1", type=Path, default=DEFAULT_STAGE1)
    parser.add_argument("--stage2", type=Path, default=DEFAULT_STAGE2)
    parser.add_argument("--captures", type=Path, default=DEFAULT_CAPTURE)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    stage1 = json.loads(args.stage1.read_text(encoding="utf-8-sig"))
    stage2 = json.loads(args.stage2.read_text(encoding="utf-8-sig"))
    captures = json.loads(args.captures.read_text(encoding="utf-8-sig"))
    result = build_keyed_result_reachability(stage1, stage2, captures)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), "status": result["status"], "active_slots": result["keyed_record_layout"]["active_slot_count"], "reachable_result_ids": [x["source_result_id"] for x in result["reachable_source_results"]]}))


if __name__ == "__main__":
    main()
