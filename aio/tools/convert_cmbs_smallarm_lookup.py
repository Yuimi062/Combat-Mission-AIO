#!/usr/bin/env python3
"""Build a bounded, evidence-backed view of the captured smallarm lookup chains.

The four chains (K=70/71/76/79) are captured evidence, not a host identity
allocation.  This projection now also binds each involved source smallarm to
the produced records artifact:

* the produced smallarm row target (native or dense union tail),
* the shared name-view union tag index/stem, and
* the unified Ammo crosswalk entries for its initializer literal slots,
  including the crosswalk record's model-selector and counter domains.

The captured primary/secondary/third-level bytes are never rewritten, and the
tool emits no host smallarm patch.
"""
from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SOURCE = ROOT / "db/derived/infantry/cmbs_smallarm_kind1_wave34.json"
DEFAULT_EVIDENCE = ROOT / "analysis/porting_wave35_smallarm_lookup_table_reads.json"
DEFAULT_OUTPUT = ROOT / "db/derived/infantry/cmbs_smallarm_lookup_wave35.json"
RECORDS_SCHEMA = "aio.cmx2.smallarm-records.v1"
CROSSWALK_SCHEMA = "aio.ammo-crosswalk.v1"
OUTPUT_SCHEMA = "aio.cmx2.smallarm.lookup-captured-view.v1"
AMMO_LIST_OFFSET = 0x54
AMMO_SLOT_STRIDE = 0x0C
AMMO_SLOT_LIMIT = 0x18

EXPECTED_CHAIN = {
    70: (0, 0),
    71: (4, 0),
    76: (17, 2),
    79: (20, 5),
}

PRIMARY_FIELDS = (
    (0x00, 4, "float32", "value"),
    (0x04, 4, "float32", "value"),
    (0x08, 4, "u32 primary-to-secondary index P", "value"),
)
SECONDARY_FIELDS = (
    (0x00, 4, "u32 helper arithmetic input", "value"),
    (0x04, 4, "float32 helper blend input", "value"),
    (0x08, 4, "float32 helper blend input", "value"),
    (0x0C, 4, "u32 helper condition", "value"),
    (0x10, 4, "u32 helper condition / title-local scale selector", "value"),
    (0x14, 4, "float32 conditional helper input", "value"),
    (0x18, 4, "u32 secondary-to-third-level index N", "value"),
    (0x1C, 4, "float32 copied by paired consumer", "value"),
)


def _hex_bytes(capture: dict[str, Any], expected_length: int) -> bytes:
    raw = bytes.fromhex(capture["hex"])
    if capture.get("length") != expected_length or len(raw) != expected_length:
        raise ValueError(f"capture length mismatch at {capture.get('address')}")
    return raw


def _decode(raw: bytes, field_type: str) -> int | float:
    if field_type == "float32":
        return struct.unpack("<f", raw)[0]
    return int.from_bytes(raw, "little", signed=False)


def _fields(source_raw: bytes, host_raw: bytes,
            fields: tuple[tuple[int, int, str, str], ...]) -> list[dict[str, Any]]:
    result = []
    for offset, width, field_type, role in fields:
        source_value = _decode(source_raw[offset:offset + width], field_type)
        host_value = _decode(host_raw[offset:offset + width], field_type)
        result.append({
            "offset_bytes": offset,
            "width_bytes": width,
            "type": field_type,
            "role": role,
            "source_hex": source_raw[offset:offset + width].hex(),
            "host_hex": host_raw[offset:offset + width].hex(),
            "source_value": source_value,
            "host_value": host_value,
            "captured_value_equal": source_raw[offset:offset + width] == host_raw[offset:offset + width],
        })
    return result


def project_lookup_view(lookup_key: int, evidence: dict[str, Any]) -> dict[str, Any]:
    """Return the captured same-key chain for K in {70,71,76,79}."""
    if type(lookup_key) is not int or lookup_key not in EXPECTED_CHAIN:
        raise ValueError("only captured lookup keys 70, 71, 76, and 79 are supported")
    sample = next((row for row in evidence["sampled_rows"] if row["key"] == lookup_key), None)
    if sample is None:
        raise ValueError(f"missing captured chain for lookup key {lookup_key}")

    expected_p, expected_n = EXPECTED_CHAIN[lookup_key]
    if (sample["primary_index"], sample["secondary_index"]) != (expected_p, expected_n):
        raise ValueError(f"captured P/N chain changed for key {lookup_key}")
    primary_source = _hex_bytes(sample["source_primary"], 0x10)
    primary_host = _hex_bytes(sample["host_primary"], 0x10)
    secondary_source = _hex_bytes(sample["source_secondary"], 0x24)
    secondary_host = _hex_bytes(sample["host_secondary"], 0x24)

    third = next((row for row in evidence["third_level_consumed_reads"]["entries"]
                  if row["N"] == expected_n), None)
    if third is None:
        raise ValueError(f"missing third-level captured fields for N={expected_n}")
    third_fields = []
    for name, width, role in (("count", 4, "u32 count consumed by FUN_006B82B0/FUN_006B0390"),
                              ("flag", 1, "u8 gate consumed by FUN_005BFD10/FUN_005B9A60"),
                              ("scalar", 4, "float32 consumed by FUN_006B8190/FUN_006B0270")):
        source_cap, host_cap = third[f"source_{name}"], third[f"host_{name}"]
        source_value = _hex_bytes(source_cap, width)
        host_value = _hex_bytes(host_cap, width)
        third_fields.append({
            "field": name,
            "source_address": source_cap["address"],
            "host_address": host_cap["address"],
            "width_bytes": width,
            "type": "u8" if width == 1 else ("float32" if name == "scalar" else "u32"),
            "role": role,
            "source_hex": source_value.hex(),
            "host_hex": host_value.hex(),
            "captured_value_equal": source_value == host_value,
        })

    return {
        "lookup_key": lookup_key,
        "captured_chain": {
            "source_primary_index_P": expected_p,
            "host_primary_index_P": expected_p,
            "source_secondary_index_N": expected_n,
            "host_secondary_index_N": expected_n,
        },
        "source_primary_address": sample["source_primary"]["address"],
        "host_primary_address": sample["host_primary"]["address"],
        "primary_fields": _fields(primary_source, primary_host, PRIMARY_FIELDS),
        "primary_opaque_tail": {
            "offset_bytes": 0x0C,
            "source_hex": primary_source[0x0C:0x10].hex(),
            "host_hex": primary_host[0x0C:0x10].hex(),
            "semantic_projection": "UNKNOWN; preserved as capture only",
        },
        "source_secondary_address": sample["source_secondary"]["address"],
        "host_secondary_address": sample["host_secondary"]["address"],
        "secondary_fields": _fields(secondary_source, secondary_host, SECONDARY_FIELDS),
        "secondary_opaque_tail": {
            "offset_bytes": 0x20,
            "source_hex": secondary_source[0x20:0x24].hex(),
            "host_hex": secondary_host[0x20:0x24].hex(),
            "semantic_projection": "UNKNOWN; preserved as capture only",
        },
        "third_level_index_N_fields": third_fields,
        "third_level_unobserved_bytes": {
            "record_stride_bytes": 0x1C,
            "consumed_offsets": [0x00, 0x04, 0x0C],
            "other_offsets_semantics": "UNKNOWN; not projected",
        },
        "captured_chain_status": "SAME_KEY_VIEW_BYTES_MATCH_FOR_CAPTURED_FIELDS",
        "runtime_behavior_equivalence": False,
        "host_record_write_authorized": False,
    }


def _u32(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<I", raw, offset)[0]


def _f32(raw: bytes, offset: int) -> float:
    return struct.unpack_from("<f", raw, offset)[0]


def _union_tags(union: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    if not isinstance(union, dict):
        return {}
    if union.get("schema") == "aio.cmx2.primary-model-view-union.v1":
        union = union.get("name_view_union") or {}
    if union.get("schema") == "aio.cmx2.launcher-tag-view-mapping.v1":
        # The launcher producer's mapping names each row's allocated union
        # index and its legacy declared identity; the shared name-view union
        # installer owns the payload.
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
            }
    return result


def _ammo_binding(source_ammo_id: int, crosswalk: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(crosswalk, dict):
        return {"source_ammo_id": source_ammo_id, "target_ammo_id": None,
                "status": "NO_CROSSWALK"}
    id_map = crosswalk.get("ammo_id_map") or {}
    entry = id_map.get(str(source_ammo_id))
    if entry is None:
        return {"source_ammo_id": source_ammo_id, "target_ammo_id": None,
                "status": "NOT_IN_CROSSWALK"}
    status = entry.get("status")
    record = next((item for item in crosswalk.get("records") or []
                   if isinstance(item, dict) and item.get("source_id") == source_ammo_id), None)
    details = (record or {}).get("details") or {}
    return {
        "source_ammo_id": source_ammo_id,
        "target_ammo_id": (entry.get("host_ammo_id")
                           if status in ("shadow_row_assigned", "native_row_reused")
                           else None),
        "status": ("RESOLVED_" + str(status).upper()
                   if status in ("shadow_row_assigned", "native_row_reused")
                   else "CROSSWALK_" + str(status).upper()),
        "crosswalk_status": status,
        "model_selector": details.get("model_selector"),
        "counter": details.get("counter"),
        "class38": details.get("class38"),
    }


def _produced_binding(source_id: int, records: dict[str, Any] | None,
                      crosswalk: dict[str, Any] | None,
                      tags: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    if not isinstance(records, dict):
        return None
    row = next((item for item in records.get("rows") or []
                if isinstance(item, dict) and item.get("source_smallarm_id") == source_id), None)
    if row is None:
        return {"source_smallarm_id": source_id, "status": "NOT_IN_PRODUCED_REQUEST"}
    private = row.get("private_row") or {}
    requirement = private.get("tag_requirement") or {}
    rejection = row.get("private_row_rejection")
    approved_native = row.get("approved_native_smallarm_id")
    if rejection is not None:
        target_kind = None
    elif approved_native is not None:
        target_kind = "native"
    elif row.get("private_row_id") is not None:
        target_kind = "union"
    else:
        target_kind = None
    binding: dict[str, Any] = {
        "source_smallarm_id": source_id,
        "decision": row.get("decision"),
        "target_smallarm_id": (None if rejection is not None else
                               (approved_native if approved_native is not None
                                else row.get("private_row_id"))),
        "target_kind": target_kind,
        "rejection_reason": (rejection.get("reason") if rejection else None),
        "union_row_index": row.get("private_row_index"),
        "tag_binding": ({
            "source_tag_index": requirement.get("source_tag_entry_index"),
            "source_tag": requirement.get("source_tag"),
            "target_tag_index": requirement.get("target_tag_entry_index"),
            "declared_index": requirement.get("declared_index"),
            "union_index": requirement.get("union_index"),
            "index_basis": requirement.get("index_basis"),
            "target_stem": requirement.get("target_stem"),
            "allocation": tags.get(requirement.get("source_tag")),
        } if requirement else None),
        "ammo_bindings": [],
        "runtime_ready": bool(private.get("runtime_ready", False)),
    }
    source_raw = bytes.fromhex((row.get("source_head") or {}).get("row_hex") or "")
    if len(source_raw) == 0x2A4:
        for slot in range(AMMO_SLOT_LIMIT):
            offset = AMMO_LIST_OFFSET + slot * AMMO_SLOT_STRIDE
            source_ammo = _u32(source_raw, offset)
            if source_ammo == 0:
                continue
            binding["ammo_bindings"].append({
                "slot_index": slot,
                "offset": f"0x{offset:03X}",
                "source_ammo_id": source_ammo,
                "quantity_f32": _f32(source_raw, offset + 4),
                **_ammo_binding(source_ammo, crosswalk),
            })
    return binding


def build_projection(source_capture: dict[str, Any], evidence: dict[str, Any],
                     records: dict[str, Any] | None = None,
                     crosswalk: dict[str, Any] | None = None,
                     union: dict[str, Any] | None = None,
                     records_ref: str | None = None,
                     crosswalk_ref: str | None = None,
                     union_ref: str | None = None) -> dict[str, Any]:
    if source_capture.get("source_title") != "CMBS" or source_capture.get("target_title") != "CMSF2":
        raise ValueError("expected the CMBS-to-CMSF2 Wave34 smallarm source capture")
    if records is not None and records.get("schema") != RECORDS_SCHEMA:
        raise ValueError(f"smallarm records declare {records.get('schema')!r}")
    if crosswalk is not None and crosswalk.get("schema") != CROSSWALK_SCHEMA:
        raise ValueError(f"Ammo crosswalk declares {crosswalk.get('schema')!r}")
    tags = _union_tags(union)
    keyed_rows: dict[int, list[int]] = {}
    for row in source_capture["rows"]:
        key = row.get("source_smallarm_plus_0x14_lookup_key")
        if type(key) is not int:
            continue
        keyed_rows.setdefault(key, []).append(row["source_smallarm_id"])
    captured_keys = [key for key in sorted(keyed_rows) if key in EXPECTED_CHAIN]
    views = [project_lookup_view(key, evidence) for key in captured_keys]
    view_indexes = {key: index for index, key in enumerate(captured_keys)}
    for key, view in zip(captured_keys, views):
        view["source_smallarm_ids"] = sorted(keyed_rows[key])
        view["produced_smallarm_bindings"] = [
            binding for binding in (_produced_binding(source_id, records, crosswalk, tags)
                                    for source_id in sorted(keyed_rows[key]))
            if binding is not None]
    bindings = [binding for key in captured_keys for binding in
                views[view_indexes[key]]["produced_smallarm_bindings"]]
    return {
        "schema": OUTPUT_SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "host_smallarm_identity_allocated": bool(records and records.get("rows")),
        "host_record_patch_emitted": False,
        "records_ref": records_ref,
        "crosswalk_ref": crosswalk_ref,
        "name_view_union_ref": union_ref,
        "source_capture_ref": "db/derived/infantry/cmbs_smallarm_kind1_wave34.json",
        "evidence_ref": "analysis/porting_wave35_smallarm_lookup_table_reads.json",
        "listing_ref": "analysis/porting_wave35_smallarm_lookup_native.json;analysis/porting_wave35_smallarm_lookup_third_level_listing.json",
        "address_derivation": {
            "primary_source": "0x00B94494 + K*0x10; FUN_006C06C0 reads primary fields by smallarm lookup key K, and primary +0x08 stores P",
            "primary_host": "0x00B8F8F4 + K*0x10; paired FUN_006B8470 reads primary fields by the same smallarm lookup key K, and primary +0x08 stores P",
            "secondary_source": "0x00A9BCF4 + P*0x24; FUN_005C61C0 computes P*9 then scales by 4; third-level N is read from secondary +0x18",
            "secondary_host": "0x00ADD774 + P*0x24; FUN_005BFE30 computes P*9 then scales by 4; third-level N is read from secondary +0x18",
            "third_level": "N*0x1C byte stride follows LEA index*8 then SUB index then scale*4 in paired consumer listings",
        },
        "source_smallarms_by_captured_key": [
            {"source_smallarm_id": source_id, "source_lookup_key": key,
             "view_ref": (f"#/lookup_views/{view_indexes[key]}" if key in view_indexes else None),
             "produced_binding": _produced_binding(source_id, records, crosswalk, tags),
             "status": ("CAPTURED_KEY_CHAIN_VIEW_ONLY" if key in view_indexes else "UNCAPTURED_KEY_CHAIN")}
            for key, ids in sorted(keyed_rows.items())
            for source_id in ids
        ],
        "lookup_views": views,
        "summary": {
            "captured_lookup_keys": len(views),
            "source_smallarms_referenced": sum(len(ids) for key, ids in keyed_rows.items()
                                               if key in EXPECTED_CHAIN),
            "host_ids_assigned": 0,
            "host_patches_emitted": 0,
            "uncaptured_lookup_keys": sorted(key for key in keyed_rows if key not in EXPECTED_CHAIN),
            "produced_smallarm_bindings": len(bindings),
            "produced_rows_with_union_tag": sum(
                1 for binding in bindings
                if (binding.get("tag_binding") or {}).get("target_stem")),
            "produced_ammo_references_resolved": sum(
                1 for binding in bindings for entry in binding.get("ammo_bindings") or []
                if entry.get("target_ammo_id") is not None),
            "produced_ammo_references_unresolved": sum(
                1 for binding in bindings for entry in binding.get("ammo_bindings") or []
                if entry.get("target_ammo_id") is None),
        },
        "limits": [
            "Primary/secondary exact spans and selected third-level count/flag/scalar values are captured equal for these four key chains only.",
            "Source A9BD00 is secondary row +0x0C, not a row base; the corrected source and host row starts are A9BCF4 and ADD774.",
            "Primary +0x0C and secondary +0x20 remain opaque; their capture bytes are not a semantic projection.",
            "Third-level records are only projected at consumed offsets +0, +4, and +0x0C; other bytes are unknown.",
            "The produced bindings point at the smallarm records artifact and the unified Ammo crosswalk; they do not turn the captured lookup chain into a host patch.",
            "Matching captured table bytes alone does not prove the helpers' title-local constants/global state; runtime behavior is not claimed.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=DEFAULT_SOURCE)
    parser.add_argument("--evidence", type=Path, default=DEFAULT_EVIDENCE)
    parser.add_argument("--records", type=Path, default=None,
                        help="produced smallarm records; binds target ids and union tags")
    parser.add_argument("--crosswalk", type=Path, default=None,
                        help="unified Ammo crosswalk; binds the smallarm literal slots")
    parser.add_argument("--name-view-union", type=Path, default=None,
                        help="shared 0x30 name-view union document")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    source_capture = json.loads(args.source.read_text(encoding="utf-8"))
    evidence = json.loads(args.evidence.read_text(encoding="utf-8"))
    records = json.loads(args.records.read_text(encoding="utf-8-sig")) if args.records else None
    crosswalk = (json.loads(args.crosswalk.read_text(encoding="utf-8-sig"))
                 if args.crosswalk else None)
    union = (json.loads(args.name_view_union.read_text(encoding="utf-8-sig"))
             if args.name_view_union else None)
    result = build_projection(
        source_capture, evidence, records, crosswalk, union,
        str(args.records) if args.records else None,
        str(args.crosswalk) if args.crosswalk else None,
        str(args.name_view_union) if args.name_view_union else None)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result["summary"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
