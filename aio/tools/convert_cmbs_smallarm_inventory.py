#!/usr/bin/env python3
"""Project the produced smallarm rows and their typed Ammo/model/counter bindings.

This is the inventory view of the *new* producer output, not an independent
conversion:

* the smallarm rows and the D40 class targets come from
  ``convert_cmbs_smallarm_records.py`` (``aio.cmx2.smallarm-records.v1``);
* every Ammo slot is resolved by the unified Ammo crosswalk's final
  ``ammo_id_map`` and carries that record's model-selector and counter
  domains;
* a private row's model tag is the shared name-view union's allocated (or
  producer-declared, installer-assigned) index and namespaced stem, never
  232/233 as a final host write and never a bare source stem.

The tool does not approve native aliases, does not copy source Ammo ids and
does not read a pack.  ``runtime_ready`` remains false: these are the static
rows and bindings the pack must install.
"""
from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
RECORDS_SCHEMA = "aio.cmx2.smallarm-records.v1"
CROSSWALK_SCHEMA = "aio.ammo-crosswalk.v1"
OUTPUT_SCHEMA = "aio.cmx2.smallarm.ammo-inventory-projection.v1"
AMMO_LIST_OFFSET = 0x54
AMMO_SLOT_STRIDE = 0x0C
AMMO_SLOT_LIMIT = 0x18
TAG_OFFSET = 0x178
COUNTER_OFFSET = 0x174


def _u32(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<I", raw, offset)[0]


def _f32(raw: bytes, offset: int) -> float:
    return struct.unpack_from("<f", raw, offset)[0]


def _load_json(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def _hex_row(value: Any, length: int, label: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{label}: missing row hex")
    raw = bytes.fromhex(value)
    if len(raw) != length:
        raise ValueError(f"{label}: {len(raw)} bytes, expected {length}")
    return raw


def _load_crosswalk(path: Path) -> dict[str, Any]:
    doc = _load_json(path)
    if doc.get("schema") != CROSSWALK_SCHEMA:
        raise ValueError(f"Ammo crosswalk {path} declares {doc.get('schema')!r}")
    return doc


def _ammo_entry(source_id: int, crosswalk: dict[str, Any]) -> dict[str, Any]:
    id_map = crosswalk.get("ammo_id_map") or {}
    records = {record.get("source_id"): record for record in crosswalk.get("records") or []
               if isinstance(record, dict)}
    entry = id_map.get(str(source_id))
    if entry is None:
        return {"source_ammo_id": source_id, "target_ammo_id": None,
                "status": "NOT_IN_CROSSWALK", "crosswalk_status": None}
    status = entry.get("status")
    target = entry.get("host_ammo_id")
    record = records.get(source_id) or {}
    details = record.get("details") or {}
    result = {
        "source_ammo_id": source_id,
        "target_ammo_id": (target if status in ("shadow_row_assigned", "native_row_reused")
                           else None),
        "status": ("RESOLVED_" + str(status).upper()
                   if status in ("shadow_row_assigned", "native_row_reused")
                   else "CROSSWALK_" + str(status).upper()),
        "crosswalk_status": status,
        "shadow_row": bool(entry.get("shadow_row")),
        "emitted_private_row": record.get("emitted_private_row"),
        "model_selector": details.get("model_selector"),
        "counter": details.get("counter"),
        "class38": details.get("class38"),
        "descriptor": details.get("descriptor"),
        "edits": record.get("edits"),
        "reasons": record.get("reasons") or [],
    }
    return result


def _union_tags(union: dict[str, Any]) -> dict[str, dict[str, Any]]:
    if union.get("schema") == "aio.cmx2.primary-model-view-union.v1":
        union = union.get("name_view_union") or {}
    if union.get("schema") == "aio.cmx2.launcher-tag-view-mapping.v1":
        # The launcher producer's mapping carries the allocated shared-union
        # index and the legacy declared identity for every launcher tag.
        result: dict[str, dict[str, Any]] = {}
        for tag in union.get("tags") or []:
            if not isinstance(tag, dict):
                continue
            source_tag = tag.get("source_tag")
            assigned = tag.get("union_index")
            declared = tag.get("previous_index")
            if (not isinstance(source_tag, str) or not isinstance(assigned, int)
                    or not isinstance(tag.get("target_stem"), str)):
                continue
            result[source_tag] = {
                "index": assigned,
                "declared_index": declared if isinstance(declared, int) else None,
                "union_index": assigned,
                "index_basis": "launcher_tag_view_mapping.v1",
                "target_stem": tag.get("target_stem"),
                "metadata_dwords": tag.get("metadata_dwords"),
                "target_model_filename": tag.get("target_model_filename"),
            }
        return result
    entries = union.get("declared_private_rows") or union.get("entries") or union.get("rows") or []
    result: dict[str, dict[str, Any]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        declared = entry.get("declared_index", entry.get("index", entry.get("target_view_index")))
        assigned = entry.get("union_index")
        index = assigned if isinstance(assigned, int) else declared
        if not isinstance(index, int):
            continue
        name = entry.get("source_name") or entry.get("source_tag")
        if isinstance(name, str):
            result[name] = {
                "index": index,
                "declared_index": declared if isinstance(declared, int) else None,
                "union_index": assigned if isinstance(assigned, int) else None,
                "index_basis": ("union_index" if isinstance(assigned, int)
                                else "declared_index_pipeline_assigns_union"),
                "target_stem": entry.get("target_stem"),
                "metadata_dwords": entry.get("metadata_dwords"),
                "target_model_filename": entry.get("target_model_filename"),
            }
    return result


def build_inventory(records: dict[str, Any], crosswalk: dict[str, Any],
                    union: dict[str, Any], records_ref: str | None,
                    crosswalk_ref: str | None, union_ref: str | None) -> dict[str, Any]:
    if records.get("schema") != RECORDS_SCHEMA:
        raise ValueError(f"smallarm records declare {records.get('schema')!r}")
    tags = _union_tags(union)
    source_rows = []
    host_rows = []
    for row in records.get("rows") or []:
        if not isinstance(row, dict) or "source_smallarm_id" not in row:
            continue
        source_id = row["source_smallarm_id"]
        source_head = row.get("source_head") or {}
        source_raw = _hex_row(source_head.get("row_hex"), 0x2A4,
                              f"source smallarm {source_id}")
        private = row.get("private_row")
        target = row.get("target_row_identity") or {}
        target_raw = None
        if private is not None:
            target_raw = _hex_row(private.get("target_row_hex"), 0x1CC,
                                  f"private smallarm {source_id}")
        elif target.get("row_hex"):
            target_raw = _hex_row(target.get("row_hex"), 0x1CC,
                                  f"host smallarm {target.get('host_smallarm_id')}")
        tag_binding = None
        if private is not None:
            requirement = private.get("tag_requirement") or {}
            tag_binding = {
                "source_tag_index": requirement.get("source_tag_entry_index"),
                "source_tag": requirement.get("source_tag"),
                "target_tag_index": requirement.get("target_tag_entry_index"),
                "declared_index": requirement.get("declared_index"),
                "union_index": requirement.get("union_index"),
                "index_basis": requirement.get("index_basis"),
                "target_stem": requirement.get("target_stem"),
                "status": requirement.get("status"),
                "allocation": tags.get(requirement.get("source_tag")),
            }
        elif target_raw is not None:
            tag_binding = {
                "source_tag_index": _u32(source_raw, TAG_OFFSET),
                "target_tag_index": _u32(target_raw, TAG_OFFSET),
                "target_stem": None,
                "status": "NATIVE_ROW_TAG_INDEX",
                "note": "the reused native row keeps its own native model-name row",
            }
        counter_binding = _ammo_counter(source_raw, crosswalk)
        entries = []
        for slot in range(AMMO_SLOT_LIMIT):
            offset = AMMO_LIST_OFFSET + slot * AMMO_SLOT_STRIDE
            source_ammo = _u32(source_raw, offset)
            if source_ammo == 0:
                continue
            entry = {
                "slot_index": slot,
                "offset": f"0x{offset:03X}",
                "source_ammo_id": source_ammo,
                "quantity_f32": _f32(source_raw, offset + 4),
                "second_scalar_f32": _f32(source_raw, offset + 8),
                **_ammo_entry(source_ammo, crosswalk),
            }
            entries.append(entry)
        source_rows.append({
            "smallarm_id": source_id,
            "source_record_hex": source_raw.hex(),
            "source_decoded": {
                "persist_token": _u32(source_raw, 0x004),
                "sound_event_id": _u32(source_raw, 0x040),
                "shared_enum_0x4c": _u32(source_raw, 0x04C),
                "counter_category_raw": _u32(source_raw, COUNTER_OFFSET),
                "tag_index_raw": _u32(source_raw, TAG_OFFSET),
            },
            "decision": row.get("decision"),
            "identity_equal": row.get("identity_equal"),
            "target_smallarm_id": (row.get("approved_native_smallarm_id")
                                   if row.get("approved_native_smallarm_id") is not None
                                   else row.get("private_row_id")),
            "target_kind": ("native" if row.get("approved_native_smallarm_id") is not None
                            else "union"),
            "union_row_index": row.get("private_row_index"),
            "private_row_id": row.get("private_row_id"),
            "target_row_hex": target_raw.hex() if target_raw is not None else None,
            "tag_binding": tag_binding,
            "counter_binding": counter_binding,
            "active_entries": entries,
            "unresolved_fields": (private or {}).get("unresolved_fields") or [],
            "runtime_ready": bool((private or {}).get("runtime_ready", False)),
        })
        if target_raw is not None:
            host_entries = []
            for slot in range(AMMO_SLOT_LIMIT):
                offset = AMMO_LIST_OFFSET + slot * AMMO_SLOT_STRIDE
                host_ammo = _u32(target_raw, offset)
                if host_ammo == 0:
                    continue
                host_entries.append({"slot_index": slot, "offset": f"0x{offset:03X}",
                                     "host_ammo_id": host_ammo,
                                     "quantity_f32": _f32(target_raw, offset + 4),
                                     "second_scalar_f32": _f32(target_raw, offset + 8)})
            host_rows.append({
                "smallarm_id": target.get("host_smallarm_id"),
                "row_hex": target_raw.hex(),
                "tag_index": _u32(target_raw, TAG_OFFSET),
                "counter_category": _u32(target_raw, COUNTER_OFFSET),
                "active_entries": host_entries,
            })

    return {
        "schema": OUTPUT_SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "records_ref": records_ref,
        "crosswalk_ref": crosswalk_ref,
        "name_view_union_ref": union_ref,
        "coordinate_scope": ("physical row offsets; the native scalar consumer view is row+0x20, "
                             "so the legacy view offsets are 0x20 lower"),
        "list_layout": {
            "physical_offset": AMMO_LIST_OFFSET,
            "consumer_view_offset": AMMO_LIST_OFFSET - 0x20,
            "slot_stride": AMMO_SLOT_STRIDE,
            "slot_limit": AMMO_SLOT_LIMIT,
            "stop_rule": "first zero Ammo ID, otherwise 24 entries",
        },
        "source_rows": source_rows,
        "host_comparison_rows": host_rows,
        "d40_class_targets": records.get("d40_class_targets") or {},
        "private_row_map": records.get("private_row_map") or {},
        "summary": {
            "source_smallarm_rows": len(source_rows),
            "native_target_rows": sum(1 for row in source_rows if row["target_kind"] == "native"),
            "union_target_rows": sum(1 for row in source_rows if row["target_kind"] == "union"),
            "active_ammo_references": sum(len(row["active_entries"]) for row in source_rows),
            "ammo_references_resolved": sum(
                1 for row in source_rows for entry in row["active_entries"]
                if entry.get("target_ammo_id") is not None),
            "ammo_references_unresolved": sum(
                1 for row in source_rows for entry in row["active_entries"]
                if entry.get("target_ammo_id") is None),
            "rows_with_union_tag_binding": sum(
                1 for row in source_rows if (row.get("tag_binding") or {}).get("target_stem")),
            "rows_runtime_ready": sum(1 for row in source_rows if row["runtime_ready"]),
        },
        "limits": [
            "The rows and class targets are the produced smallarm records artifact; this view "
            "does not re-convert or approve them.",
            "Every Ammo id is the unified crosswalk's final ammo_id_map value (private shadow "
            "row ids included); blocked or absent ids are not substituted.",
            "The model selector and counter domains are the crosswalk record's per-field "
            "translation evidence, not just numeric values.",
            "A private row's tag is the shared name-view union's index/stem; 232/233 are "
            "declared identities and the installer remaps them to the assigned union row.",
            "runtime_ready stays false until the union installers and the pack loader are run.",
        ],
    }


def _ammo_counter(source_raw: bytes, crosswalk: dict[str, Any]) -> dict[str, Any]:
    source_category = _u32(source_raw, COUNTER_OFFSET)
    if source_category == 0:
        return {"source_category": 0, "target_category": 0,
                "status": "ZERO_COUNTER_CATEGORY"}
    unique = (crosswalk.get("counter_domain") or {}).get("unique") or {}
    status = ((crosswalk.get("counter_domain") or {}).get("status") or {}).get(
        str(source_category)) or {}
    target = unique.get(str(source_category))
    if type(target) is not int or target < 0 or target >= 0x26 or status.get("status") != "unique":
        return {"source_category": source_category, "target_category": None,
                "status": "COUNTER_CATEGORY_UNMAPPED",
                "crosswalk_status": status.get("status"),
                "crosswalk_value": target}
    return {"source_category": source_category, "target_category": target,
            "status": "RESOLVED_COUNTER_CATEGORY",
            "crosswalk_status": status.get("status")}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--records", type=Path, required=True,
                        help="aio.cmx2.smallarm-records.v1 produced from the explicit closures")
    parser.add_argument("--crosswalk", type=Path, required=True,
                        help="aio.ammo-crosswalk.v1 from the same Ammo producer run")
    parser.add_argument("--name-view-union", type=Path, required=True,
                        help="shared 0x30 name-view union document")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    records = _load_json(args.records)
    crosswalk = _load_crosswalk(args.crosswalk)
    union = _load_json(args.name_view_union)
    result = build_inventory(records, crosswalk, union,
                             str(args.records), str(args.crosswalk),
                             str(args.name_view_union))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
    print(json.dumps(result["summary"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
