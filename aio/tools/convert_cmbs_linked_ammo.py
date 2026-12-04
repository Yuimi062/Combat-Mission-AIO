#!/usr/bin/env python3
"""Prepare Ammo linked-payload fields only under the proved selector-17 branch.

No Ammo identity is assigned. The same bytes outside that branch are opaque.
"""
from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any

from export_ammo_records import load_table

ROOT = Path(__file__).resolve().parents[1]


def build_linked_payload_view(rows: dict[int, bytes], descriptor_capture: dict[str, Any],
                              title: str) -> dict[str, Any]:
    program, base, max_id = {
        "CMBS": ("/cmbs_unpacked.exe", 0xAF1894, 569),
        "CMSF2": ("/CM Shock Force 2.exe", 0xADAE04, 592),
    }[title]
    if (descriptor_capture.get("schema") != "aio.ammo.descriptor-consumer-capture.wave32.v1"
            or descriptor_capture.get("program") != program
            or int(descriptor_capture.get("descriptor_base", "0"), 16) != base
            or descriptor_capture.get("descriptor_stride") != 0x4C):
        raise ValueError("wrong title or descriptor geometry")
    if set(rows) != set(range(max_id + 1)) or any(len(raw) != 0x6C for raw in rows.values()):
        raise ValueError("expected the exact bounded native Ammo capture including row zero")
    descriptors = {}
    for entry in descriptor_capture["rows"]:
        index = entry["id"]
        raw = bytes.fromhex(entry["raw_hex"])
        if (type(index) is not int or index < 0 or index in descriptors or len(raw) != 0x4C
                or int(entry["address"], 16) != base + index * 0x4C):
            raise ValueError("invalid captured descriptor row")
        descriptors[index] = raw
    result, active, opaque = [], {}, []
    for ammo_id, raw in sorted(rows.items()):
        descriptor_id = struct.unpack_from("<I", raw, 0x14)[0]
        if descriptor_id not in descriptors:
            raise ValueError(f"Ammo {ammo_id}: missing descriptor {descriptor_id}")
        selector = struct.unpack_from("<I", descriptors[descriptor_id], 4)[0]
        linked_id, count = struct.unpack_from("<Ii", raw, 0x48)
        enabled = ammo_id != 0 and selector == 17
        if enabled and (linked_id not in rows or count < 0):
            raise ValueError(f"Ammo {ammo_id}: unsupported active linked-payload values")
        projection = None
        if enabled:
            if count > 0:
                active[ammo_id] = linked_id
            projection = {
                "linked_source_ammo_id": linked_id,
                "linked_ammo_field": {"source_offset": "0x48", "target_offset": "0x48",
                                      "target_ammo_id": None, "status": "AMMO_ID_UNMAPPED"},
                "count_field": {"source_offset": "0x4C", "target_offset": "0x4C",
                                "native_type": "int32", "raw_hex": raw[0x4C:0x50].hex(),
                                "value": count, "status": "SAME_FIELD_CANDIDATE_UNBOUND_HOST_ROW"},
                "precondition": "the converted target descriptor must select branch 17; host Ammo identity is separately required",
                "native_recursive_creation_enabled": count > 0,
                "source_link_ref": f"data/source_ammo_records.json#/rows/{linked_id}" if title == "CMBS" else None,
            }
        elif ammo_id != 0 and linked_id != 0:
            opaque.append(ammo_id)
        result.append({"source_ammo_id": ammo_id, "source_descriptor_id": descriptor_id,
                       "source_selector": selector, "source_bytes_48_to_4F": raw[0x48:0x50].hex(),
                       "selector17_payload": projection,
                       "status": "SOURCE_SELECTOR17_PAYLOAD" if enabled else "OUTSIDE_REVIEWED_BRANCH_OPAQUE",
                       "host_ammo_id": None, "runtime_ready": False})
    # The native projectile consumer recursively creates the selected child.
    # Follow only proved selector-17 edges; no other nonzero +48 is an edge.
    chains = []
    for parent in active:
        path, seen, current = [], set(), parent
        while current in active:
            if current in seen:
                raise ValueError(f"selector17 linked Ammo cycle from {parent}: {path}")
            seen.add(current)
            child = active[current]
            path.append({"source_ammo_id": current, "linked_source_ammo_id": child,
                         "count": result[current]["selector17_payload"]["count_field"]["value"]})
            current = child
        chains.append({"source_ammo_id": parent, "edges": path,
                       "terminal_source_ammo_id": current,
                       "replacement_applied": False,
                       "scope": "direct linked-payload traversal; conditional replacement belongs to its own caller context"})
    return {"schema": "aio.ammo.selector17-linked-view.v1", "title": title,
            "identity_domain": f"{title}.Ammo", "rows": result,
            "source_link_chains": chains, "summary": {"rows_excluding_sentinel": len(rows) - 1,
                "selector17_payload_rows": sum(row["selector17_payload"] is not None for row in result),
                "positive_count_recursive_rows": len(active),
                "distinct_linked_source_ammo_ids": len(set(active.values())),
                "non17_rows_with_nonzero_48_kept_opaque": len(opaque),
                "max_selector17_link_depth": max((len(chain["edges"]) for chain in chains), default=0)},
            "non17_nonzero_48_source_ids": opaque,
            "scope": "paired selector17 linked-child ID and signed count consumers only; no full Ammo/descriptor equivalence",
            "complete_host_ammo_records": 0, "runtime_ready": False}


def build_catalog(aio_root: Path = ROOT) -> dict[str, Any]:
    directory = aio_root / "db/derived/equipment"
    views = {}
    for title in ("CMBS", "CMSF2"):
        token = title.lower()
        capture = json.loads((directory / f"{token}_ammo_descriptor_views_wave32.json").read_text(encoding="utf-8-sig"))
        views[title] = build_linked_payload_view(
            load_table(directory / f"{token}_ammo_ghidra.json", title), capture, title)
    return {"schema": "aio.cmbs.linked-ammo-projection.v1", "source_title": "CMBS", "target_title": "CMSF2",
            "source": views["CMBS"], "host_reference_view": views["CMSF2"],
            "native_evidence": "analysis/porting_wave33_linked_ammo_native.json",
            "summary": views["CMBS"]["summary"],
            "host_summary": views["CMSF2"]["summary"],
            "runtime_ready": False, "approved_ammo_identity_map": {},
            "remaining": ["host Ammo and descriptor identities", "remaining active field domains",
                          "uses of +48/+4C outside the reviewed selector17 paths"]}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "db/derived/equipment/cmbs_linked_ammo_wave33.json")
    args = parser.parse_args()
    catalog = build_catalog()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(catalog, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), "source": catalog["summary"], "host": catalog["host_summary"]}))


if __name__ == "__main__":
    main()
