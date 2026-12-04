#!/usr/bin/env python3
"""Apply the evidenced CMBS normalizer to all captured source vehicle rows.

Uses exact Ghidra inputs and Listing, never a PE parser or binary scan. This
produces source-layout bytes, not CMSF2 runtime profiles. Unsupported control
paths are rejected rather than approximated.
"""

from __future__ import annotations

import argparse
import json
import math
import struct
from pathlib import Path

from normalize_cmbs_vehicle_bmp2m import _case9_value, _sse_f32

BASE = 0xC4F020
STRIDE = 0x26A8
SCALE_A = 0xC4F218 - BASE
SCALE_B = 0xC4F21C - BASE
CLASS_HEAD = 0xC4F290 - BASE
PROPERTY_HEAD = 0xC4F658 - BASE
MAP_HEAD = 0xC50382 - BASE
KEY_HEAD = 0xC51040 - BASE
SELECTOR = 0xC4F200 - BASE


def u32(row, offset):
    return struct.unpack_from("<I", row, offset)[0]


def i32(row, offset):
    return struct.unpack_from("<i", row, offset)[0]


def f32(row, offset):
    value = struct.unpack_from("<f", row, offset)[0]
    if not math.isfinite(value):
        raise ValueError(f"Nonfinite source float at +0x{offset:X}")
    return value


def normalize_records(stage1: dict, inputs: dict) -> dict:
    if (stage1.get("title") != "CMBS" or stage1.get("source_program") != "/cmbs_unpacked.exe"
            or stage1.get("source_stage") != "FUN_0073CF70"
            or inputs.get("program") != "/cmbs_unpacked.exe"):
        raise ValueError("Expected CMBS source-stage catalog and exact normalizer inputs")
    rows = stage1["rows"]
    if len(rows) != 89 or [r["id"] for r in rows] != list(range(89)):
        raise ValueError("Expected the captured native rows 0..88")
    constants = {item["name"]: item for item in inputs["constants"]}
    lookup_values = {item["name"]: item for item in inputs["lookup_values"]}

    def scalar(name):
        item = constants[name]
        raw = bytes.fromhex(item["raw_hex"])
        return struct.unpack("<d" if len(raw) == 8 else "<f", raw)[0]

    scale = scalar("scale")
    bias = scalar("rounding_bias")
    limit = scalar("angle_limit")
    radians = scalar("radians_factor")
    tau = scalar("tau")
    negative_tau = scalar("negative_tau")
    degrees = scalar("degrees_factor")
    threshold = scalar("keyed_threshold")
    output = []
    statistics = {"visited_rows": 88, "scale_writes": 0, "angle_writes": 0,
                  "mapping_a_created": 0, "mapping_b_created": 0,
                  "mapping_full_skips": 0, "property_zero_markers": 0,
                  "keyed_threshold_writes": 0, "keyed_selector_writes": 0}

    for source in rows:
        original = bytes.fromhex(source["effective_hex"])
        if len(original) != STRIDE:
            raise ValueError(f"Source row {source['id']} has an invalid size")
        row = bytearray(original)
        writes = []

        def write(offset, raw, kind):
            if offset < 0 or offset + len(raw) > STRIDE:
                raise ValueError("Native write exceeds the captured row")
            before = row[offset:offset + len(raw)]
            row[offset:offset + len(raw)] = raw
            writes.append({"offset": offset, "kind": kind,
                           "before_hex": before.hex(), "after_hex": raw.hex()})

        def put32(offset, value, kind):
            write(offset, struct.pack("<I", value & 0xFFFFFFFF), kind)

        def append_mapping(record, flag_offset, type_a):
            # Two independent native branches each rescan the 31-entry map.
            for index in range(31):
                target = MAP_HEAD + index * 0x1C
                if u32(row, target) != 0:
                    continue
                put32(target, 2, "mapping_kind")
                put32(target + 4, u32(row, record), "mapping_source_key")
                write(target + 8, bytes(row[record + 4:record + 6]), "mapping_source_word")
                put32(target + 0xA, 9 if type_a else 10, "mapping_type_a")
                put32(target + 0xE, 11 if type_a else 12, "mapping_type_b")
                write(flag_offset, bytes([index]), "property_mapping_index")
                statistics["mapping_a_created" if type_a else "mapping_b_created"] += 1
                return
            # Native control flow leaves the property flag untouched if full.
            statistics["mapping_full_skips"] += 1

        if source["id"] != 0:
            if f32(row, SCALE_A) == 0.0:
                write(SCALE_A, struct.pack("<f", f32(row, SCALE_A - 4) * scale), "scale_a")
                statistics["scale_writes"] += 1
            if f32(row, SCALE_B) == 0.0:
                write(SCALE_B, struct.pack("<f", f32(row, SCALE_A) * scale), "scale_b")
                statistics["scale_writes"] += 1

            for index in range(14):
                for member in (-8, 0):
                    offset = CLASS_HEAD + index * 0x44 + member
                    angle = f32(row, offset)
                    if angle >= limit or angle < 0.0:
                        angle = _sse_f32(angle * radians)
                        if angle >= tau or angle <= negative_tau:
                            raise ValueError(f"Row {source['id']} requires the unimplemented _CIfmod path")
                        if angle < 0.0:
                            angle = _sse_f32(angle + tau)
                        if angle >= tau:
                            angle = 0.0
                        write(offset, struct.pack("<f", _sse_f32(angle * degrees)), "class_angle")
                        statistics["angle_writes"] += 1

            for index in range(31):
                record = PROPERTY_HEAD - 0x28 + index * 0x6E
                if u32(row, record) == 0:
                    break
                if row[record + 0x1C] == 0xFF and u32(row, record + 0x20) == 0:
                    append_mapping(record, record + 0x1C, True)
                if row[record + 0x28] == 0:
                    write(record + 0x28, b"\xFF", "property_zero_marker")
                    statistics["property_zero_markers"] += 1
                else:
                    append_mapping(record, record + 0x28, False)

            selector = u32(row, SELECTOR)
            if selector not in (2, 9, 10):
                raise ValueError(f"Row {source['id']} has unsupported selector {selector}")
            for index in range(29):
                result_offset = KEY_HEAD + index * 0x26
                if u32(row, result_offset - 0x22) == 0:
                    break
                amount = f32(row, result_offset - 0x10)
                if i32(row, result_offset) > 0 or amount <= 0.0:
                    continue
                key = u32(row, result_offset - 0x14)
                lookup = constants.get(f"lookup_key_{key}")
                if lookup is None:
                    raise ValueError(f"No exact lookup capture for source key {key}")
                payload = int.from_bytes(bytes.fromhex(lookup["raw_hex"]), "little")
                value_row = lookup_values.get(f"threshold_{payload}")
                if value_row is None:
                    raise ValueError(f"No exact threshold capture for source index {payload}")
                value_threshold = struct.unpack("<f", bytes.fromhex(value_row["raw_hex"]))[0]
                if threshold < value_threshold:
                    value = 250
                    statistics["keyed_threshold_writes"] += 1
                else:
                    rounded = int(amount + bias)
                    if not -(1 << 31) <= rounded < (1 << 31):
                        raise ValueError("Unsupported CVTTSD2SI overflow")
                    if selector == 2:
                        value = 430 if rounded < 61 else 340 if rounded < 81 else 300
                    else:
                        value = _case9_value(rounded)
                    statistics["keyed_selector_writes"] += 1
                put32(result_offset, value, "keyed_result")

        output.append({"id": source["id"], "source_address": source["ghidra_address"],
                       "effective_hex": row.hex(), "writes": writes,
                       "changed_bytes": sum(a != b for a, b in zip(original, row)),
                       "host_profile_status": "not_converted"})

    return {"schema": "aio.cmbs_source_vehicle_normalizer.v1", "title": "CMBS",
            "source_program": "/cmbs_unpacked.exe", "input_stage": "FUN_0073CF70",
            "source_stage": "FUN_0077FD90", "source_table": stage1["source_table"],
            "statistics": statistics, "rows": output,
            "boundary": {"kind": "static_application_to_captured_stage1_inputs",
                         "live_runtime_verified": False, "host_conversion_complete": False,
                         "later_runtime_stages": "UNKNOWN",
                         "unsupported_paths": ["selectors other than 2/9/10", "_CIfmod angle branch",
                                               "uncaptured keyed lookup inputs", "nonfinite floats/int overflow"]},
            "evidence": ["analysis/porting_wave20_normalizer_inputs.json",
                         "analysis/porting_wave18_parent_normalizer_listing.json",
                         "analysis/porting_wave18_parent_case9_reads.json"]}


def main():
    root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage1", type=Path, default=root / "db/derived/materialized_vehicles/cmbs_stage1.json")
    parser.add_argument("--inputs", type=Path, default=root / "analysis/porting_wave20_normalizer_inputs.json")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = normalize_records(json.loads(args.stage1.read_text(encoding="utf-8-sig")),
                               json.loads(args.inputs.read_text(encoding="utf-8-sig")))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, separators=(",", ":")) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), "rows": len(result["rows"]),
                      "statistics": result["statistics"]}))


if __name__ == "__main__":
    main()
