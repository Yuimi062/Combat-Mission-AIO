"""Project exact Ammo+0x38 class-view references for CMBS and CMSF2.

This exports bounded native consumer views. It does not assign cross-title IDs.
The memory captures are exact Ghidra reads of explicitly bounded table spans.
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any


CLASS_STRIDE = 0x78
SECONDARY_STRIDE = 0x20
AMMO_STRIDE = 0x6C


def _read_json(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _bytes_from_hex(value: str, expected: int, label: str) -> bytes:
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise ValueError(f"{label}: invalid hex capture") from exc
    if len(raw) != expected:
        raise ValueError(f"{label}: expected {expected:#x} bytes, got {len(raw):#x}")
    return raw


def _capture_span(captures: dict[str, Any], key: str, expected_program: str,
                  expected_base: int, expected_length: int) -> tuple[int, bytes]:
    try:
        item = captures["captures"][key]
        base = int(item["address"], 16)
        length = int(item["length"])
        raw = _bytes_from_hex(item["hex"], length, key)
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"invalid exact-memory capture {key}: {exc}") from exc
    program = str(item.get("program", "")).lstrip("/")
    if program != expected_program:
        raise ValueError(f"{key}: expected program {expected_program!r}, got {program!r}")
    if base != expected_base:
        raise ValueError(f"{key}: expected base 0x{expected_base:08X}, got 0x{base:08X}")
    if length != expected_length:
        raise ValueError(f"{key}: expected bounded span {expected_length:#x}, got {length:#x}")
    return base, raw


def _validate_ammo_doc(ammo_doc: dict[str, Any], title: str) -> None:
    expected = {
        "CMBS": ("cmbs_unpacked.exe", 0x00C047F0, 569),
        "CMSF2": ("CM Shock Force 2.exe", 0x00C02940, 592),
    }[title]
    program, base, max_id = expected
    if ammo_doc.get("title") != title or str(ammo_doc.get("program", "")).lstrip("/") != program:
        raise ValueError(f"{title}: unexpected Ammo title/program identity")
    if ammo_doc.get("stride") != AMMO_STRIDE or int(str(ammo_doc.get("base", "0")), 0) != base:
        raise ValueError(f"{title}: unexpected Ammo base/stride")
    if ammo_doc.get("max_id") != max_id:
        raise ValueError(f"{title}: expected max Ammo ID {max_id}")
    rows = ammo_doc.get("rows")
    if not isinstance(rows, list) or len(rows) != max_id + 1:
        raise ValueError(f"{title}: expected contiguous Ammo rows 0..{max_id}")
    for expected_id, row in enumerate(rows):
        if row.get("id") != expected_id:
            raise ValueError(f"{title}: missing/duplicate/out-of-order Ammo ID at row {expected_id}")
        expected_address = base + expected_id * AMMO_STRIDE
        if int(str(row.get("address", "0")), 0) != expected_address:
            raise ValueError(f"{title} Ammo {expected_id}: unexpected capture address")


def _project_title(ammo_doc: dict[str, Any], captures: dict[str, Any],
                   title: str, prefix: str) -> dict[str, Any]:
    _validate_ammo_doc(ammo_doc, title)
    expected_program, _, max_ammo_id = {
        "CMBS": ("cmbs_unpacked.exe", 0x00C047F0, 569),
        "CMSF2": ("CM Shock Force 2.exe", 0x00C02940, 592),
    }[title]
    expected_class_base = 0x00A9C078 if title == "CMBS" else 0x00ADBB10
    expected_class_length = (41 if title == "CMBS" else 44) * CLASS_STRIDE
    expected_secondary_base = 0x00AF2470 if title == "CMBS" else 0x00ADCFB0
    class_base, class_bytes = _capture_span(
        captures, f"{prefix}_class_rows", expected_program,
        expected_class_base, expected_class_length)
    secondary_base, secondary_bytes = _capture_span(
        captures, f"{prefix}_secondary_views", expected_program,
        expected_secondary_base, 14 * SECONDARY_STRIDE)
    ammo_rows: list[dict[str, Any]] = []
    class_views: dict[int, dict[str, Any]] = {}
    secondary_views: dict[int, dict[str, Any]] = {}

    for ammo in sorted(ammo_doc.get("rows", []), key=lambda item: item["id"]):
        ammo_id = int(ammo["id"])
        raw = _bytes_from_hex(ammo["raw_hex"], AMMO_STRIDE, f"{title} Ammo {ammo_id}")
        class_index = struct.unpack_from("<I", raw, 0x38)[0]
        class_offset = class_index * CLASS_STRIDE
        if class_offset + CLASS_STRIDE > len(class_bytes):
            raise ValueError(f"{title} Ammo {ammo_id}: class index {class_index} outside captured span")
        class_raw = class_bytes[class_offset:class_offset + CLASS_STRIDE]
        nested_index = struct.unpack_from("<I", class_raw, 4)[0]
        nested_offset = nested_index * SECONDARY_STRIDE
        if nested_offset + SECONDARY_STRIDE > len(secondary_bytes):
            raise ValueError(f"{title} class index {class_index}: nested index {nested_index} outside captured span")
        secondary_raw = secondary_bytes[nested_offset:nested_offset + SECONDARY_STRIDE]

        class_views.setdefault(class_index, {
            "class_view_index": class_index,
            "address": f"0x{class_base + class_offset:08X}",
            "stride": CLASS_STRIDE,
            "nested_secondary_index": nested_index,
            "raw_hex": class_raw.hex(),
            "source_ammo_ids": [],
        })["source_ammo_ids"].append(ammo_id)
        secondary_views.setdefault(nested_index, {
            "secondary_view_index": nested_index,
            "address": f"0x{secondary_base + nested_offset:08X}",
            "stride": SECONDARY_STRIDE,
            "raw_hex": secondary_raw.hex(),
            "referencing_class_view_indices": [],
        })
        refs = secondary_views[nested_index]["referencing_class_view_indices"]
        if class_index not in refs:
            refs.append(class_index)
        ammo_rows.append({
            "ammo_id": ammo_id,
            "class38_index": class_index,
            "class_view_index": class_index,
            "secondary_view_index": nested_index,
            "source_ammo_address": ammo.get("address"),
        })

    return {
        "title": title,
        "ammo_row_count": len(ammo_rows),
        "class_view_stride": CLASS_STRIDE,
        "class_view_capture_base": f"0x{class_base:08X}",
        "class_view_capture_bytes": len(class_bytes),
        "secondary_view_stride": SECONDARY_STRIDE,
        "secondary_view_capture_base": f"0x{secondary_base:08X}",
        "secondary_view_capture_bytes": len(secondary_bytes),
        "ammo_rows": ammo_rows,
        "referenced_class_views": [class_views[i] for i in sorted(class_views)],
        "referenced_secondary_views": [secondary_views[i] for i in sorted(secondary_views)],
    }


def build_ammo_class38_catalog(source_ammo: dict[str, Any], host_ammo: dict[str, Any],
                               memory: dict[str, Any]) -> dict[str, Any]:
    """Build source and host exact consumer-view inventories; no ID mapping."""
    if memory.get("schema") != "aio.ghidra.ammo.class38.capture.v1":
        raise ValueError("unexpected Wave33 exact-memory capture schema")
    return {
        "schema": "aio.ammo.class38.consumer_views.v1",
        "status": "RAW_CONSUMER_VIEWS_ONLY",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "approved_class38_id_map": False,
        "class38_id_map": {},
        "complete_runtime_rows": False,
        "runtime_ready": False,
        "scope": "Ammo+0x38 indices and the bounded 0x78 class / 0x20 secondary views read through those indices; no full table capacity or whole-domain equivalence claim",
        "source": _project_title(source_ammo, memory, "CMBS", "source"),
        "target": _project_title(host_ammo, memory, "CMSF2", "host"),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-ammo", type=Path, default=Path("aio/db/derived/equipment/cmbs_ammo_ghidra.json"))
    parser.add_argument("--host-ammo", type=Path, default=Path("aio/db/derived/equipment/cmsf2_ammo_ghidra.json"))
    parser.add_argument("--memory-capture", type=Path, default=Path("aio/analysis/porting_wave33_ammo_class38_memory.json"))
    parser.add_argument("--output", type=Path, default=Path("aio/db/derived/equipment/cmbs_ammo_class38_wave33.json"))
    args = parser.parse_args()
    result = build_ammo_class38_catalog(
        _read_json(args.source_ammo), _read_json(args.host_ammo), _read_json(args.memory_capture))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "status": result["status"],
        "source_ammo_rows": result["source"]["ammo_row_count"],
        "source_class_views": len(result["source"]["referenced_class_views"]),
        "source_secondary_views": len(result["source"]["referenced_secondary_views"]),
        "host_ammo_rows": result["target"]["ammo_row_count"],
        "host_class_views": len(result["target"]["referenced_class_views"]),
        "host_secondary_views": len(result["target"]["referenced_secondary_views"]),
        "approved_map_entries": 0,
        "output": str(args.output),
    }, sort_keys=True))


if __name__ == "__main__":
    main()
