#!/usr/bin/env python3
"""Derive the statically evidenced CMBS startup-normalized BMP-2M row.

This is deliberately restricted to source row 50 from the captured CMBS
stage-1 catalog. It does not normalize the other 88 rows or claim to reproduce
later runtime state. Unsupported branches fail closed instead of being guessed.
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any


PROGRAM = "/cmbs_unpacked.exe"
TABLE_BASE = 0x00C4F020
ROW_SIZE = 0x26A8
ROW_INDEX = 50
ROW_ADDRESS = TABLE_BASE + ROW_INDEX * ROW_SIZE
NORMALIZER = "FUN_0077FD90"
SOURCE_CATALOG = Path("aio/db/derived/materialized_vehicles/cmbs_stage1.json")
DEFAULT_OUTPUT = Path("aio/db/derived/materialized_vehicles/cmbs_bmp2m_stage2.json")
SELECTOR_ADDRESS = 0x00C4F200
SELECTOR_OFFSET = SELECTOR_ADDRESS - TABLE_BASE
CASE9_POLYNOMIAL_CONSTANTS = {
    "a": "19a9f73c",
    "b": "6f7cbd38",
    "c": "a52c6340",
    "d": "0060b743",
}


def _u32(row: bytes | bytearray, offset: int) -> int:
    return struct.unpack_from("<I", row, offset)[0]


def _i32(row: bytes | bytearray, offset: int) -> int:
    return struct.unpack_from("<i", row, offset)[0]


def _f32(row: bytes | bytearray, offset: int) -> float:
    return struct.unpack_from("<f", row, offset)[0]


def _put_u32(row: bytearray, offset: int, value: int) -> None:
    struct.pack_into("<I", row, offset, value & 0xFFFFFFFF)


def _put_f32(row: bytearray, offset: int, value: float) -> None:
    struct.pack_into("<f", row, offset, value)


def _sse_f32(value: float) -> float:
    """Round one scalar single-precision SSE arithmetic result to f32."""
    return struct.unpack("<f", struct.pack("<f", value))[0]


def _constant_f32(name: str) -> float:
    return struct.unpack("<f", bytes.fromhex(CASE9_POLYNOMIAL_CONSTANTS[name]))[0]


def _case9_value(rounded: int) -> int:
    """Evaluate the selector-9 branch with per-instruction f32 rounding."""
    if rounded < 0x10:
        return 0x140
    if rounded >= 0x78:
        return 0xDC
    x = _sse_f32(float(rounded))
    # 0x00780087..0x007800BD: MULSS, SUBSS, MULSS, SUBSS, MULSS,
    # ADDSS, CVTTSS2SI. Round each scalar operation as hardware does.
    value = _sse_f32(_constant_f32("a") - _sse_f32(x * _constant_f32("b")))
    value = _sse_f32(value * x)
    value = _sse_f32(value - _constant_f32("c"))
    value = _sse_f32(value * x)
    value = _sse_f32(value + _constant_f32("d"))
    return int(value)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def normalize_source50(stage1_catalog: dict[str, Any]) -> dict[str, Any]:
    """Return the bounded post-FUN_0077FD90 view for the captured row 50."""
    _require(stage1_catalog.get("title") == "CMBS", "catalog title is not CMBS")
    _require(stage1_catalog.get("source_program") == PROGRAM, "catalog program differs")
    table = stage1_catalog.get("source_table", {})
    _require(table.get("base") == f"0x{TABLE_BASE:08X}", "catalog table base differs")
    _require(int(table.get("row_size", -1)) == ROW_SIZE, "catalog row size differs")
    _require(int(table.get("row_count", -1)) == 89, "catalog row count differs")
    _require(stage1_catalog.get("source_stage") == "FUN_0073CF70", "catalog is not stage 1")

    rows = stage1_catalog.get("rows")
    _require(isinstance(rows, list) and len(rows) == 89, "catalog must contain 89 rows")
    source = rows[ROW_INDEX]
    _require(source.get("id") == ROW_INDEX, "row slot 50 is not record 50")
    _require(int(source.get("ghidra_address", "0"), 16) == ROW_ADDRESS, "row 50 address differs")
    _require(source.get("runtime_profile_status") == "UNKNOWN", "unexpected stage-1 status")
    _require(source.get("materialization") == [], "row 50 stage-1 materialization is not empty")
    _require(source.get("raw_hex") == source.get("effective_hex"), "row 50 is not raw/effective identical")

    raw_hex = source.get("effective_hex")
    _require(isinstance(raw_hex, str), "row 50 effective_hex is missing")
    original = bytes.fromhex(raw_hex)
    _require(len(original) == ROW_SIZE, "row 50 byte length differs")
    _require(_u32(original, 0x04) == 0x53F and _u32(original, 0x08) == 0,
             "row 50 token/parent no longer matches the observed sample")

    row = bytearray(original)
    changes: list[dict[str, Any]] = []

    # The observed row takes only the second scale write in this family.
    _require(_u32(row, SELECTOR_OFFSET) == 9, "row 50 native selector at +0x1E0 is not case 9")
    if _f32(row, 0x1F8) == 0.0:
        _require(False, "row 50 would enter the unimplemented +0x1F8 first-scale branch")
    if _f32(row, 0x1FC) == 0.0:
        before = _f32(row, 0x1FC)
        after = _f32(row, 0x1F8) * 0.9  # DAT_00BAF5B8, read-only static value.
        _put_f32(row, 0x1FC, after)
        changes.append({"offset": "+0x1FC", "before_f32": before, "after_f32": _f32(row, 0x1FC),
                        "rule": "+0x1F8 * 0.9", "constant_address": "0x00BAF5B8"})

    # Row 50's 14 class records are all in the native no-op angle range.
    class_offsets: list[int] = []
    for index in range(14):
        for member in (0x10, 0x18):
            offset = 0x258 + index * 0x44 + member
            value = _f32(row, offset)
            _require(0.0 <= value < 360.0,
                     f"class entry {index} member +0x{member:X} enters an unimplemented angle branch")
            class_offsets.append(offset)

    # Crew/property records: observed row has no map-row creation guards set.
    station_count = 0
    for index in range(31):
        offset = 0x610 + index * 0x6E
        if _u32(row, offset) == 0:
            break
        station_count += 1
        type_a = row[offset + 0x1C] == 0xFF and _u32(row, offset + 0x20) == 0
        _require(not type_a, f"crew/property entry {index} enters unsupported mapping-A creation")
        slot_byte = row[offset + 0x28]
        _require(slot_byte == 0,
                 f"crew/property entry {index} enters unsupported mapping-B creation")
        row[offset + 0x28] = 0xFF
        changes.append({"offset": f"+0x{offset + 0x28:X}", "before_u8": 0, "after_u8": 255,
                        "rule": "zero slot byte becomes 0xFF"})
    _require(station_count == 10, "row 50 crew/property count differs from observed sample")
    _require(_u32(row, 0x610 + station_count * 0x6E) == 0, "crew/property terminator differs")

    # The row-50 records use key 10, whose exact observed lookup resolves to
    # threshold 1.0; the normalizer's global threshold is also 1.0.
    # The equality makes its '<' threshold branch false.
    keyed_count = 0
    keyed_changes: list[dict[str, int]] = []
    for index in range(29):
        offset = 0x1FFE + index * 0x26
        if _u32(row, offset) == 0:
            break
        keyed_count += 1
        current = _i32(row, offset + 0x22)
        amount = _f32(row, offset + 0x12)
        if current > 0 or amount <= 0.0:
            continue
        key = _u32(row, offset + 0x0E)
        _require(key == 10, f"keyed entry {index} uses unverified lookup key {key}")
        lookup_index = 8  # B94274[10], exact read at 0x00B9438C.
        lookup_threshold = 1.0  # B94004[8].first_f32, exact read at 0x00B940A4.
        normalizer_threshold = 1.0  # DAT_00BAEE1C.
        _require(lookup_threshold == normalizer_threshold,
                 "row-50 observed keyed threshold no longer matches equality case")
        if normalizer_threshold < lookup_threshold:
            _put_u32(row, offset + 0x22, 250)
            keyed_changes.append({"index": index, "offset": offset + 0x22, "value": 250})
            continue

        rounded = int(amount + 0.5)  # BAF3A8 is a double bias before CVTTSD2SI.
        value = _case9_value(rounded)
        _put_u32(row, offset + 0x22, value)
        keyed_changes.append({"index": index, "offset": offset + 0x22, "value": value,
                              "rounded_input": rounded,
                              "code_after": _u32(row, offset + 0x0E)})
    _require(keyed_count == 19, "row 50 keyed-record count differs from observed sample")
    changes.append({"offset": "+0x1FFE keyed records", "record_count": keyed_count,
                    "records": keyed_changes, "lookup_index": 8,
                    "lookup_value_address": "0x00B9438C", "lookup_threshold_address": "0x00B940A4",
                    "selector_address": f"0x{SELECTOR_ADDRESS:08X}",
                    "selector_offset": f"+0x{SELECTOR_OFFSET:X}", "selector_value": 9,
                    "unrelated_plus_0x200_value": _u32(row, 0x200)})

    return {
        "schema": "cmx2-aio-cmbs-source50-post-normalizer/v2",
        "source_program": PROGRAM,
        "normalizer": NORMALIZER,
        "normalizer_callsite": "0x0073D95D",
        "source_stage1_catalog": str(SOURCE_CATALOG),
        "row": {
            "id": ROW_INDEX,
            "address": f"0x{ROW_ADDRESS:08X}",
            "size": ROW_SIZE,
            "token_u32_at_plus_0x04": "0x0000053F",
            "parent_u32_at_plus_0x08": 0,
            "stage1_hex": original.hex(),
            "post_normalizer_hex": row.hex(),
            "changes": changes,
            "class_float_offsets_unchanged": [f"0x{x:X}" for x in class_offsets],
            "crew_property_record_count": station_count,
            "keyed_record_count": keyed_count,
        },
        "coverage": {
            "normalized_source_rows": [ROW_INDEX],
            "other_rows": "UNKNOWN; this tool intentionally does not emit a complete 89-row stage-2 catalog",
            "live_runtime_verified": False,
            "host_conversion_complete": False,
        },
        "case9_listing_evidence": {
            "program": PROGRAM,
            "listing_file": "aio/analysis/porting_wave18_parent_normalizer_listing.json",
            "selector_read": "0x00780050 MOV EAX,[EBP+0x00C4F200]",
            "selector_address": f"0x{SELECTOR_ADDRESS:08X}",
            "selector_offset": f"+0x{SELECTOR_OFFSET:X}",
            "row50_selector": 9,
            "jump_table_slot": "0x00780310",
            "jump_table_slot_raw_le": "73007800",
            "jump_table_target": "0x00780073",
            "rounding": ["0x00780056 CVTPS2PD", "0x00780059 ADDSD bias", "0x0078005F CVTTSD2SI"],
            "shared_cases": [9, 10],
            "buckets": ["rounded<16: 0x140", "16<=rounded<120: SSE32 polynomial", "rounded>=120: 0x0DC"],
            "code_update": "No +0x0E code update on the shared case-9/10 target.",
            "polynomial_constants": {
                "0x00BAE874": {"raw_le": "19a9f73c", "f32": 0.03023199923336506},
                "0x00BAE65C": {"raw_le": "6f7cbd38", "f32": 9.035399853019044e-05},
                "0x00BAFE00": {"raw_le": "a52c6340", "f32": 3.5495998859405518},
                "0x00BB049C": {"raw_le": "0060b743", "f32": 366.75},
            },
        },
    }


def normalize_file(input_path: Path, output_path: Path) -> dict[str, Any]:
    catalog = json.loads(input_path.read_text(encoding="utf-8-sig"))
    result = normalize_source50(catalog)
    result["source_stage1_catalog"] = str(input_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=SOURCE_CATALOG)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    result = normalize_file(args.input, args.output)
    print(f"wrote {args.output}: source row {result['row']['id']}, "
          f"{len(result['row']['changes'])} change groups; other rows UNKNOWN")


if __name__ == "__main__":
    main()
