#!/usr/bin/env python3
"""Convert the evidenced Ammo+0x58 counter-category domain, without Ammo IDs.

Exact UI descriptor identities are compared in the paired native consumers.
No same-number, icon-only, fuzzy-name or full-Ammo equivalence is inferred.
"""
from __future__ import annotations

import argparse
import json
import struct
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from export_ammo_records import load_table

AIO_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = AIO_ROOT / "analysis/porting_wave31_ammo_counter_native.json"
DEFAULT_OUTPUT = AIO_ROOT / "db/derived/equipment/cmbs_ammo_counters_wave31.json"


def _read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _views(capture: dict[str, Any], names: list[dict[str, Any]], title: str) -> list[dict[str, Any]]:
    program, base, count = {
        "CMBS": ("cmbs_unpacked.exe", 0xAF1444, 21),
        "CMSF2": ("CM Shock Force 2.exe", 0xADA804, 38),
    }[title]
    if capture.get("program") != program or int(capture["address"], 16) != base:
        raise ValueError(f"wrong native {title} counter view capture")
    raw = bytes(capture["data"])
    if len(raw) != count * 0x24 or raw != bytes.fromhex(capture["hex"]):
        raise ValueError(f"incomplete native {title} counter view capture")
    dictionary = {row["source_index"]: row for row in names if row.get("source_title") == title}
    result = []
    for category in range(count):
        # Indexed Name view starts four bytes after the logical ordinal. Its
        # last four bytes are the next ordinal, not this descriptor's payload.
        view = raw[category * 0x24:category * 0x24 + 0x20]
        name_id = struct.unpack_from("<I", view)[0]
        name = dictionary.get(name_id)
        if name is None:
            raise ValueError(f"{title} category {category}: missing Name {name_id}")
        end = view.find(b"\0", 7)
        if end < 0:
            raise ValueError(f"{title} category {category}: icon exceeds evidenced view")
        icon = view[7:end]
        result.append({
            "category": category, "view_address": f"0x{base + category * 0x24:08X}",
            "name_index": name_id, "name_text": name["text"],
            "name_source_ref": name.get("source_ref"), "flags_hex": view[4:7].hex(),
            "icon_hex": icon.hex(), "icon": icon.decode("ascii"),
            "view_payload_hex": view.hex(), "view_is_full_logical_record": False,
        })
    return result


def build_counter_mapping(native: dict[str, Any], source_names: list[dict[str, Any]],
                          host_names: list[dict[str, Any]]) -> dict[str, Any]:
    source = _views(native["source_views"], source_names, "CMBS")
    host = _views(native["host_views"], host_names, "CMSF2")

    def identity(view: dict[str, Any]) -> tuple[str, str, str]:
        return view["name_text"], view["flags_hex"], view["icon_hex"]

    candidates: dict[tuple[str, str, str], list[int]] = defaultdict(list)
    for view in host:
        candidates[identity(view)].append(view["category"])
    mappings, decisions = {}, []
    for view in source:
        matches = candidates.get(identity(view), [])
        target = matches[0] if len(matches) == 1 else None
        if target is not None:
            mappings[str(view["category"])] = target
        decisions.append({"source_category": view["category"], "host_category": target,
                          "exact_host_candidates": matches,
                          "status": "EXACT_COUNTER_VIEW" if target is not None else "UNRESOLVED_COUNTER_VIEW"})
    return {
        "source_views": source, "host_views": host, "mappings": mappings, "decisions": decisions,
        "mapping_basis": "exact primary Name text + three flag bytes + complete native icon bytes; unique host tuple only",
        "scope": "counter category and checked zero/nonzero, aggregate and UI consumers; not Ammo identity, ballistics or full localized-name equivalence",
        "native_evidence": "analysis/porting_wave31_ammo_counter_native.json",
        "unowned_source_consumer": "analysis/porting_wave31_ammo_unowned_listing.json",
    }


def project_ammo_counter(raw: bytes, mapping: dict[str, Any]) -> dict[str, Any]:
    if len(raw) != 0x6C:
        raise ValueError("expected one exact 0x6C-byte source Ammo record")
    category = struct.unpack_from("<I", raw, 0x58)[0]
    target = mapping["mappings"].get(str(category))
    return {
        "source_category": category, "host_category": target, "host_ammo_id": None,
        "status": "COUNTER_FIELD_PROJECTED" if target is not None else "COUNTER_FIELD_UNRESOLVED",
        "source_offset": "0x58", "target_offset": "0x58", "width": 4,
        "source_hex": raw[0x58:0x5C].hex(),
        "target_hex": struct.pack("<I", target).hex() if target is not None else None,
        "runtime_ready": False,
    }


def build_catalog(aio_root: Path = AIO_ROOT) -> dict[str, Any]:
    mapping = build_counter_mapping(
        _read(aio_root / "analysis/porting_wave31_ammo_counter_native.json"),
        _read(aio_root / "db/dictionaries/cmbs_names.json"),
        _read(aio_root / "db/dictionaries/cmsf2_names.json"))
    rows = load_table(aio_root / "db/derived/equipment/cmbs_ammo_ghidra.json", "CMBS")
    projections = [{"source_ammo_id": row_id, "sentinel": row_id == 0,
                    **project_ammo_counter(raw, mapping)} for row_id, raw in sorted(rows.items())]
    return {
        "schema": "aio.cmbs.ammo-counter-projection.v1", "source_title": "CMBS", "target_title": "CMSF2",
        "counter_domain": mapping, "rows": projections,
        "summary": {"source_ammo_rows_excluding_sentinel": len(rows) - 1,
                    "status_counts_excluding_sentinel": dict(Counter(r["status"] for r in projections if not r["sentinel"])),
                    "zero_categories_preserved_excluding_sentinel": sum(r["source_category"] == 0 for r in projections if not r["sentinel"]),
                    "nonzero_categories_projected": sum(r["source_category"] != 0 and r["host_category"] is not None for r in projections if not r["sentinel"]),
                    "counter_views_mapped_including_zero": len(mapping["mappings"])},
        "runtime_ready": False, "complete_host_ammo_records": 0,
        "remaining": ["Ammo identities and other class/link/model/replacement domains",
                      "unmatched counter categories require source-preserving descriptors, not a similar host category"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    result = build_catalog()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), **result["summary"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
