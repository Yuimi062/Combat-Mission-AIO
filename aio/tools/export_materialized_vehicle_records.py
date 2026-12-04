#!/usr/bin/env python3
"""Export the statically evidenced CMBS vehicle-parent materialization stage.

Input rows are the canonical unified source export's raw CMBS vehicle records
(``db/sourcerecords/cmbs_vehicles.json``, written by ``db_import_cmbs.py`` from
the unified export) and are checked against the native table geometry
(0x00C4F020, 89 rows of 0x26A8) before anything is materialized. This tool does
not parse a PE, read a Ghidra capture, inspect binary bytes heuristically, or
write to the source database or game files.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


PROGRAM = "/cmbs_unpacked.exe"
TABLE_BASE = 0x00C4F020
ROW_SIZE = 0x26A8
ROW_COUNT = 89
MATERIALIZER = "FUN_0073CF70"
TABLE_END = TABLE_BASE + ROW_COUNT * ROW_SIZE


def _i16(row: bytes | bytearray, offset: int) -> int:
    return int.from_bytes(row[offset : offset + 2], "little", signed=True)


def _u32(row: bytes | bytearray, offset: int) -> int:
    return int.from_bytes(row[offset : offset + 4], "little", signed=False)


def _i32(row: bytes | bytearray, offset: int) -> int:
    return int.from_bytes(row[offset : offset + 4], "little", signed=True)


def _put_bytes(target: bytearray, target_offset: int, source: bytes, start: int, end: int) -> None:
    target[target_offset : target_offset + (end - start)] = source[start:end]


def _append_dword_pairs(
    target: bytearray,
    child: bytes,
    *,
    target_start: int,
    scan_value_offset: int,
    source_start: int,
    source_limit: int,
    source_stride: int,
    scan_until_zero: bool = False,
) -> list[dict[str, int]]:
    """Apply one native list-append loop while preserving its byte boundaries."""
    count = 0
    while count < 7:
        scan_offset = scan_value_offset + count * 8
        if scan_until_zero:
            if _u32(target, scan_offset) == 0:
                break
        elif _i32(target, scan_offset) <= 0:
            break
        count += 1

    appended: list[dict[str, int]] = []
    source_slot = 0
    while source_slot < source_limit and count < 7:
        source_offset = source_start + source_slot * source_stride
        value = _i32(child, source_offset + 4)
        if value <= 0:
            break
        target_offset = target_start + count * 8
        target[target_offset : target_offset + 8] = child[source_offset : source_offset + 8]
        appended.append({"source_offset": source_offset, "target_offset": target_offset})
        source_slot += 1
        count += 1
    return appended


def _append_short_pairs(target: bytearray, child: bytes) -> list[dict[str, int]]:
    count = 0
    while count < 2 and _i16(target, 0x2550 + count * 8) > 0:
        count += 1

    appended: list[dict[str, int]] = []
    source_slot = 0
    while source_slot < 2 and count < 2:
        source_offset = 0x6E + source_slot * 8
        if _i16(child, 0x74 + source_slot * 8) <= 0:
            break
        target_offset = 0x254A + count * 8
        target[target_offset : target_offset + 8] = child[source_offset : source_offset + 8]
        appended.append({"source_offset": source_offset, "target_offset": target_offset})
        source_slot += 1
        count += 1
    return appended


def _materialize_row(rows: list[bytearray], row_index: int) -> dict[str, Any] | None:
    child = bytes(rows[row_index])
    parent_index = _u32(child, 0x08)
    if parent_index == 0 or _u32(child, 0x204) != 0:
        return None
    if parent_index >= len(rows):
        raise ValueError(f"row {row_index} parent index {parent_index} is outside the captured table")

    parent = bytes(rows[parent_index])
    if _u32(parent, 0x08) != 0:
        return None

    target = rows[row_index]
    target[:] = parent

    # Native code copies the full 0x26A8 row, then restores these child fields.
    preserved_ranges = [(0x00, 0x08), (0x1C8, 0x1D8)]
    for start, end in preserved_ranges:
        _put_bytes(target, start, child, start, end)

    changes: dict[str, Any] = {
        "parent_index_before": parent_index,
        "parent_index_after": _u32(target, 0x08),
        "child_guard_0x204_before": _u32(child, 0x204),
        "parent_guard_0x204": _u32(parent, 0x204),
        "preserved_child_ranges": [[start, end] for start, end in preserved_ranges],
        "opaque_overrides": [],
    }

    # CMP [child+0x0C], 0; then three MOVUPS operations copy 0x30 bytes.
    if child[0x0C] != 0:
        target[0x255A : 0x258A] = child[0x0C : 0x3C]
        changes["opaque_overrides"].append({"condition_offset": 0x0C, "source": [0x0C, 0x3C], "target": [0x255A, 0x258A]})

    # The native function clears selected DWORD slots when child+0x3C is set.
    cleared_a: list[int] = []
    if child[0x3C] != 0:
        cleared_a.extend(0x2512 + 4 * slot for slot in range(14))
        cleared_a.extend((0x254E, 0x2556))
        for offset in cleared_a:
            target[offset : offset + 4] = b"\0" * 4
    changes["list_a_clear_condition_offset"] = 0x3C
    changes["list_a_cleared_dword_offsets"] = cleared_a
    changes["list_a_appended_pairs"] = _append_dword_pairs(
        target,
        child,
        target_start=0x2512,
        scan_value_offset=0x2516,
        source_start=0x3E,
        source_limit=6,
        source_stride=8,
    )

    # The second native list uses a separate child flag and seven pair slots.
    cleared_b: list[int] = []
    if child[0x7E] != 0:
        cleared_b.extend(0x249C + 4 * slot for slot in range(14))
        for offset in cleared_b:
            target[offset : offset + 4] = b"\0" * 4
    changes["list_b_clear_condition_offset"] = 0x7E
    changes["list_b_cleared_dword_offsets"] = cleared_b
    changes["list_b_appended_pairs"] = _append_dword_pairs(
        target,
        child,
        target_start=0x249C,
        scan_value_offset=0x249C,
        source_start=0x80,
        source_limit=6,
        source_stride=8,
        scan_until_zero=True,
    )

    changes["list_c_appended_pairs"] = _append_short_pairs(target, child)

    if child[0xB0] != 0:
        target[0x2594:0x26A0] = child[0xB2:0x1BE]
        changes["opaque_overrides"].append({"condition_offset": 0xB0, "source": [0xB2, 0x1BE], "target": [0x2594, 0x26A0]})

    if child[0x1BE] != 0:
        target[0x1D8:0x1E0] = child[0x1C0:0x1C8]
        changes["opaque_overrides"].append({"condition_offset": 0x1BE, "source": [0x1C0, 0x1C8], "target": [0x1D8, 0x1E0]})

    return changes


def _load_canonical_rows(
        path: Path) -> tuple[list[bytearray], list[dict[str, Any]]]:
    """Rows and provenance from the canonical unified-source vehicle records.

    The retired Ghidra snapshot's checks are all kept, applied to the canonical
    export records: source title/entity identity, row index, row size, per-row
    address against the native table geometry, raw byte length, and exact
    coverage of rows 0..ROW_COUNT-1 across the native table boundaries.
    """
    document = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(document, list) or len(document) != ROW_COUNT:
        count = len(document) if isinstance(document, list) else "no list"
        raise ValueError(
            f"canonical CMBS vehicle records must contain {ROW_COUNT} rows, got {count}")
    rows: list[bytearray] = []
    records: list[dict[str, Any]] = []
    for index, source in enumerate(document):
        if not isinstance(source, dict):
            raise ValueError(f"canonical row {index} is not a JSON object")
        if source.get("source_title") != "CMBS" or source.get("entity_type") != "vehicle":
            raise ValueError(f"source row {index} is not a CMBS vehicle record")
        if source.get("source_index") != index or source.get("raw_size") != ROW_SIZE:
            raise ValueError(f"source row {index} index/size differs from the native table")
        try:
            address = int(source.get("raw_va", "0"), 16)
            row = bytes.fromhex(source.get("raw_bytes", ""))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"source row {index} has no usable address or raw bytes") from exc
        expected_address = TABLE_BASE + index * ROW_SIZE
        if address != expected_address or len(row) != ROW_SIZE:
            raise ValueError(f"source row {index} address/length does not match the native table")
        if address + ROW_SIZE > TABLE_END:
            raise ValueError(f"source row {index} extends past the native table end")
        rows.append(bytearray(row))
        records.append({"row_index": index, "address": f"0x{address:08X}", "raw_hex": row.hex()})

    last_address = TABLE_BASE + (ROW_COUNT - 1) * ROW_SIZE
    if records[-1]["address"] != f"0x{last_address:08X}" or last_address + ROW_SIZE != TABLE_END:
        raise ValueError("canonical rows do not cover the exact native table boundaries")
    return rows, records


def materialize_vehicle_records(source_records_path: Path) -> dict[str, Any]:
    rows, raw_records = _load_canonical_rows(source_records_path)
    effective_rows = [bytearray(row) for row in rows]
    per_row: dict[int, list[dict[str, Any]]] = {index: [] for index in range(ROW_COUNT)}

    pass_count = 0
    while True:
        pass_count += 1
        changed = False
        for row_index in range(1, ROW_COUNT):
            result = _materialize_row(effective_rows, row_index)
            if result is not None:
                per_row[row_index].append({"pass": pass_count, **result})
                changed = True
        if not changed:
            break
        if pass_count > ROW_COUNT:
            raise ValueError("native materialization did not reach a fixed point within the captured table")

    rows_out: list[dict[str, Any]] = []
    for index, raw_record in enumerate(raw_records):
        rows_out.append({
            "id": index,
            "ghidra_address": raw_record["address"],
            "raw_hex": raw_record["raw_hex"],
            "effective_hex": bytes(effective_rows[index]).hex(),
            "materialization": per_row[index],
            "runtime_profile_status": "UNKNOWN",
        })

    return {
        "schema": "cmx2-aio-cmbs-materialized-vehicles/v1",
        "title": "CMBS",
        "source_program": PROGRAM,
        "source_program_role": (
            "identity of the analyzed native binary whose FUN_0073CF70 is "
            "reproduced; this tool reads no binary or Ghidra capture"),
        "source_input": {
            "records_file": str(source_records_path),
            "kind": "canonical unified source export raw vehicle records",
            "record_form": "raw vehicle records list (no schema tag; one object per row)",
            "byte_source": "raw_bytes copied verbatim from the source export",
            "row_count": ROW_COUNT,
            "row_size": ROW_SIZE,
            "address_base": f"0x{TABLE_BASE:08X}",
            "address_end_exclusive": f"0x{TABLE_END:08X}",
        },
        "source_records_file": str(source_records_path),
        "source_stage": MATERIALIZER,
        "source_table": {"base": f"0x{TABLE_BASE:08X}", "end_exclusive": f"0x{TABLE_END:08X}", "row_count": ROW_COUNT, "row_size": ROW_SIZE},
        "algorithm": {
            "guard": ["child+0x08 != 0", "child+0x204 == 0", "parent[child+0x08]+0x08 == 0"],
            "copy_size": ROW_SIZE,
            "preserved_child_ranges": [[0x00, 0x08], [0x1C8, 0x1D8]],
            "opaque_override_ranges": [
                {"condition_offset": 0x0C, "source": [0x0C, 0x3C], "target": [0x255A, 0x258A]},
                {"condition_offset": 0xB0, "source": [0xB2, 0x1BE], "target": [0x2594, 0x26A0]},
                {"condition_offset": 0x1BE, "source": [0x1C0, 0x1C8], "target": [0x1D8, 0x1E0]},
            ],
            "repeat_until_no_eligible_rows": True,
            "offset_semantics": "opaque byte ranges unless directly named by the native guard",
        },
        "normalization_boundary": {
            "completed_stage": MATERIALIZER,
            "known_following_stage_not_applied": "FUN_0077FD90",
            "known_following_stage_call_site": "0x0073D95D",
            "following_runtime_normalizers": "UNKNOWN",
            "live_runtime_verified": False,
            "host_db_modified": False,
        },
        "pass_count": pass_count,
        "rows": rows_out,
    }


def station_bindings(row: dict[str, Any]) -> list[dict[str, Any]]:
    """Read the station IDs consumed by the native CMBS class-query loop.

    The row layout and first-zero termination are evidenced by FUN_00796460
    and FUN_007583F0. IDs index B94E44, not a global weapon-definition pool.
    """
    effective = bytes.fromhex(row["effective_hex"])
    if len(effective) != ROW_SIZE:
        raise ValueError("CMBS effective vehicle row has the wrong byte size")
    bindings = []
    for index in range(20):
        offset = 0x16C6 + index * 0x76
        descriptor_id = _u32(effective, offset)
        if descriptor_id == 0:
            break
        bindings.append({
            "station_index": index,
            "source_descriptor_id": descriptor_id,
            "identity_domain": "CMBS.station_descriptor",
            "source_offset": offset,
            "raw_hex": effective[offset:offset + 0x76].hex(),
        })
    return bindings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-records", type=Path, default=Path("aio/db/sourcerecords/cmbs_vehicles.json"))
    parser.add_argument("--output", type=Path, default=Path("aio/db/derived/materialized_vehicles/cmbs_stage1.json"))
    parser.add_argument("--report", type=Path, default=Path("aio/analysis/porting_wave13_vehicle_materialization_evidence.json"))
    args = parser.parse_args()

    result = materialize_vehicle_records(args.source_records)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
    report = {
        "schema": "cmx2-aio-cmbs-materialization-evidence/v1",
        "program": PROGRAM,
        "function": MATERIALIZER,
        "listing_evidence": {
            "function_start": "0x0073CF70",
            "guard_and_copy": ["0x0073CFA0-0x0073D01F"],
            "child_preservation_and_token_override": ["0x0073D024-0x0073D084"],
            "list_a": ["0x0073D084-0x0073D163"],
            "list_b": ["0x0073D163-0x0073D21E"],
            "list_c": ["0x0073D21E-0x0073D27D"],
            "equipment_and_tail_overrides": ["0x0073D27D-0x0073D2BF"],
            "iteration": ["0x0073D2BF-0x0073D2F3"],
        },
        "native_call_order": {
            "constructor": "FUN_0073D300",
            "materializer_call": "FUN_0073CF70",
            "following_calls": ["FUN_0073DF80", "FUN_0073FCF0"],
            "following_vehicle_row_normalizer": "UNKNOWN",
            "basis": "queried constructor/decompilation sequence; the two following calls did not show accesses to the 0xC4F020 row table in the inspected decompilation",
        },
        "source_input": {
            "records_file": str(args.source_records),
            "kind": "canonical unified source export raw vehicle records",
            "record_form": "raw vehicle records list (no schema tag; one object per row)",
            "program_identity": PROGRAM,
            "start": f"0x{TABLE_BASE:08X}",
            "end_exclusive": f"0x{TABLE_END:08X}",
            "row_count": ROW_COUNT,
            "row_size": ROW_SIZE,
            "checked": [
                "source_title == CMBS",
                "entity_type == vehicle",
                "source_index == row position",
                "raw_size == row size",
                "raw_va == base + index * row size",
                "rows cover the whole native table",
            ],
        },
        "verified_branch_ranges": {
            "bigblock": {"condition_offset": "0xB0", "source": ["0xB2", "0x1BE"], "target": ["0x2594", "0x26A0"], "length": "0x10C", "listing": "0x0073D27D-0x0073D29B"},
            "tail": {"condition_offset": "0x1BE", "source": ["0x1C0", "0x1C8"], "target": ["0x1D8", "0x1E0"], "length": "0x8", "listing": "0x0073D29B-0x0073D2BF"},
        },
        "output": str(args.output),
        "pass_count": result["pass_count"],
        "materialized_rows": sum(bool(row["materialization"]) for row in result["rows"]),
        "rows_with_changes": [row["id"] for row in result["rows"] if row["materialization"]],
        "bigblock_branch_rows": [
            row["id"]
            for row in result["rows"]
            if any(
                change.get("condition_offset") == 0xB0
                for stage in row["materialization"]
                for change in stage["opaque_overrides"]
            )
        ],
        "runtime_profile_status": "UNKNOWN",
        "live_runtime_verified": False,
    }
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), "report": str(args.report), "rows": ROW_COUNT, "pass_count": result["pass_count"], "materialized_rows": report["materialized_rows"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
