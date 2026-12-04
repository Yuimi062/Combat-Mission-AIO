"""Project a bounded set of CMBS Ammo +0x38 views through paired consumers.

This is a narrow consumer-field projection, not a complete Ammo/class-table map.
It uses the existing Wave33 exact captures and emits only unique matches within
the captured host envelope. Native table capacity and unreferenced rows remain
unknown.
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any


CLASS_STRIDE = 0x78
SECONDARY_STRIDE = 0x20
SOURCE_CLASS_BASE = 0x00A9C078
HOST_CLASS_BASE = 0x00ADBB10
SOURCE_SECONDARY_BASE = 0x00AF2470
HOST_SECONDARY_BASE = 0x00ADCFB0
SOURCE_PROGRAM = "cmbs_unpacked.exe"
HOST_PROGRAM = "CM Shock Force 2.exe"


def _load(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _rows_from_capture(captures: dict[str, Any], key: str, program: str,
                       address: int, stride: int) -> list[bytes]:
    try:
        item = captures["captures"][key]
        raw = bytes.fromhex(item["hex"])
        actual_address = int(item["address"], 16)
        actual_program = str(item.get("program", "")).lstrip("/")
        length = int(item["length"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"invalid capture {key}: {exc}") from exc
    if actual_program != program or actual_address != address:
        raise ValueError(f"{key}: unexpected program/address identity")
    if len(raw) != length or not raw or len(raw) % stride:
        raise ValueError(f"{key}: capture length is not a bounded whole-row span")
    return [raw[i:i + stride] for i in range(0, len(raw), stride)]


def build_ammo_class38_field_projection(catalog: dict[str, Any],
                                        captures: dict[str, Any]) -> dict[str, Any]:
    if catalog.get("schema") != "aio.ammo.class38.consumer_views.v1":
        raise ValueError("unexpected Wave33 consumer-view catalog")
    src_classes = _rows_from_capture(captures, "source_class_rows", SOURCE_PROGRAM,
                                    SOURCE_CLASS_BASE, CLASS_STRIDE)
    src_secondary = _rows_from_capture(captures, "source_secondary_views", SOURCE_PROGRAM,
                                      SOURCE_SECONDARY_BASE, SECONDARY_STRIDE)
    host_classes = _rows_from_capture(captures, "host_class_rows", HOST_PROGRAM,
                                     HOST_CLASS_BASE, CLASS_STRIDE)
    host_secondary = _rows_from_capture(captures, "host_secondary_views", HOST_PROGRAM,
                                       HOST_SECONDARY_BASE, SECONDARY_STRIDE)
    if len(src_classes) != 41 or len(host_classes) != 44 or len(src_secondary) != 14 or len(host_secondary) != 14:
        raise ValueError("unexpected Wave33 bounded capture envelope")
    source_class_views = {int(v["class_view_index"]): v for v in catalog["source"]["referenced_class_views"]}
    source_secondary_views = {int(v["secondary_view_index"]): v for v in catalog["source"]["referenced_secondary_views"]}
    src_ammo_by_class: dict[int, list[int]] = {}
    for row in catalog["source"]["ammo_rows"]:
        src_ammo_by_class.setdefault(int(row["class38_index"]), []).append(int(row["ammo_id"]))
    class_projection: list[dict[str, Any]] = []
    for source_index, view in sorted(source_class_views.items()):
        row = src_classes[source_index]
        if row.hex() != view["raw_hex"]:
            raise ValueError(f"source class view {source_index}: catalog/capture mismatch")
        class_projection.append({
            "source_class38_index": source_index,
            "source_ammo_ids": sorted(src_ammo_by_class.get(source_index, [])),
            "source_address": view["address"],
            "target_record_identity": "UNASSIGNED",
            "write_intents": [{
                "source_offset": "0x18", "target_record_offset": "0x18", "width": 1,
                "raw_hex": row[0x18:0x19].hex(),
                "value": row[0x18],
                "consumer": "FUN_006A3450 ↔ FUN_0069B400 constructor byte gate",
            }],
            "full_row_conversion": False,
        })

    secondary_projection: list[dict[str, Any]] = []
    for source_index, view in sorted(source_secondary_views.items()):
        row = src_secondary[source_index]
        if row.hex() != view["raw_hex"]:
            raise ValueError(f"source secondary view {source_index}: catalog/capture mismatch")
        secondary_projection.append({
            "source_secondary_index": source_index,
            "referencing_class_view_indices": sorted(map(int, view["referencing_class_view_indices"])),
            "source_address": view["address"],
            "target_record_identity": "UNASSIGNED",
            "write_intents": [
                {
                    "source_offset": "0x05", "target_record_offset": "0x05", "width": 1,
                    "raw_hex": row[0x05:0x06].hex(), "value": row[0x05],
                    "consumer": "FUN_006C40D0 ↔ FUN_006BBE60; count-zero branch",
                },
                {
                    "source_offset": "0x09", "target_record_offset": "0x09", "width": 1,
                    "raw_hex": row[0x09:0x0A].hex(), "value": row[0x09],
                    "consumer": "FUN_006C40D0 ↔ FUN_006BBE60; mode-2 branch",
                },
            ],
            "full_row_conversion": False,
        })

    class_nonzero = sum(item["write_intents"][0]["value"] != 0 for item in class_projection)
    secondary_05_nonzero = sum(item["write_intents"][0]["value"] != 0 for item in secondary_projection)
    secondary_09_nonzero = sum(item["write_intents"][1]["value"] != 0 for item in secondary_projection)
    return {
        "schema": "aio.ammo.class38.consumer_field_projection.v1",
        "status": "BOUNDED_CONSUMER_FIELD_WRITE_INTENTS",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "source_program": SOURCE_PROGRAM,
        "target_program": HOST_PROGRAM,
        "runtime_ready": False,
        "complete_class38_map": False,
        "approved_global_class38_id_map": False,
        "scope": "Raw values for same-offset fields directly consumed by paired source/host functions; target row identities remain unassigned.",
        "summary": {
            "class_view_entries": len(class_projection),
            "secondary_view_entries": len(secondary_projection),
            "field_write_count": len(class_projection) + 2 * len(secondary_projection),
            "nonzero_write_counts": {
                "class_0x18": class_nonzero,
                "secondary_0x05": secondary_05_nonzero,
                "secondary_0x09": secondary_09_nonzero,
            },
        },
        "consumer_pairs": [
            {"source": "FUN_006C40D0", "target": "FUN_006BBE60",
             "fields": ["secondary +0x05 byte (count-zero branch)", "secondary +0x09 byte (mode-2 branch)"],
             "note": "Corresponding state/reload branch and Ammo+0x38→class+0x04→secondary path; title-local globals and other behavior are not projected."},
            {"source": "FUN_006A3450", "target": "FUN_0069B400",
             "fields": ["class +0x18 constructor gate"]},
        ],
        "class_view_write_intents": class_projection,
        "secondary_view_write_intents": secondary_projection,
        "limits": [
            "Source and target class/secondary row identities are not assigned; callers must bind these fields to separately established target rows.",
            "Only class +0x18 and secondary +0x05/+0x09 are written; class +0x04, all other fields, table capacity, and title-local links remain unresolved.",
            "Ammo rows and their other linked domains are not mapped; this output is not runtime-ready content.",
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, default=Path("aio/db/derived/equipment/cmbs_ammo_class38_wave33.json"))
    parser.add_argument("--memory-capture", type=Path, default=Path("aio/analysis/porting_wave33_ammo_class38_memory.json"))
    parser.add_argument("--output", type=Path, default=Path("aio/db/derived/equipment/cmbs_ammo_class38_fields_wave34.json"))
    args = parser.parse_args()
    result = build_ammo_class38_field_projection(_load(args.catalog), _load(args.memory_capture))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": result["status"],
        **result["summary"],
        "runtime_ready": result["runtime_ready"],
        "output": str(args.output),
    }, sort_keys=True))


if __name__ == "__main__":
    main()
