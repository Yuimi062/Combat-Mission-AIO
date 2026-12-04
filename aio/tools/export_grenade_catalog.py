#!/usr/bin/env python3
"""Export the bounded native Grenade catalogs, the exact record crosswalk and asset demand.

Reads only the fixed row ranges already established by title-specific reverse
lookup consumers. It does not scan the executable or infer table capacity.

Besides the catalogs and the crosswalk this run writes
``cmbs_grenade_asset_demand.json`` (schema ``aio.grenade_asset_demand.v1``): for
every demanded source row (``--demand`` typed D38 document, or the whole
non-sentinel catalog when no demand is supplied) it states the resolved row
Name text as the native model stem, the LOD/material request rules and the CLI
that materializes them. It publishes **no** host row index, save key or Name
index: append allocation belongs to the runtime installer, and the former fixed
``2 -> row 15/key 26`` / ``4 -> row 16/key 27`` template is withdrawn because it
is not a global identity across packs. The namespaced asset files and the final
``(source_title, source_grenade_id)`` bindings come from
``materialize_cmbs_grenade_assets.py``.
"""

import argparse
import hashlib
import json
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import ProxyHandler, build_opener


ROW_STRIDE = 0x2C
ROW_PREFIX_SIZE = 4
PAYLOAD_OFFSET = 8
PAYLOAD_SIZE = 0x24
NAME_INDEX_OFFSET = 0x1C  # Row-relative; payload-relative +0x14.
NAME_ENTRY_STRIDE = 0x18
PROFILES = {
    "CMBS": {
        "program": "/cmbs_unpacked.exe",
        "row_base": 0x00A9B6D0,
        "row_count": 11,
        "name_base": 0x00A9B9AC,
        "class_table_base": 0x00B5F6D8,
        "grenade_vtable": 0x00B9C678,
        "name_accessor": 0x005C49C0,
        "native_consumers": {
            "constructor": "FUN_005C4810",
            "spawn_equipment": "FUN_006AA820",
            "save_key_resolver": "FUN_005B7240",
            "name_accessor": "FUN_005C49C0",
        },
    },
    "CMSF2": {
        "program": "/CM Shock Force 2.exe",
        "row_base": 0x00ADD190,
        "row_count": 15,
        "name_base": 0x00ADDB1C,
        "class_table_base": 0x00B224D8,
        "grenade_vtable": 0x00B9989C,
        "name_accessor": 0x005BE6B0,
        "source_version": "v2.13",
        "native_consumers": {
            "constructor": "FUN_005BE500",
            "spawn_equipment": "FUN_006A2C10",
            "save_key_resolver": "FUN_005B1560",
            "name_accessor": "FUN_005BE6B0",
        },
    },
}


def u32(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 4], "little")


def read_exact(opener, bridge: str, program: str, address: int, length: int) -> bytes:
    query = urlencode({"program": program, "address": hex(address), "length": length})
    with opener.open(bridge.rstrip("/") + "/read_memory?" + query, timeout=30) as stream:
        response = json.load(stream)
    raw = response.get("data")
    returned_address = str(response.get("address", "")).lower().removeprefix("0x")
    if (response.get("program") != program.lstrip("/") or
            returned_address not in (f"{address:x}", f"{address:08x}") or
            response.get("length") != length or not isinstance(raw, list) or len(raw) != length or
            any(type(value) is not int or not 0 <= value <= 255 for value in raw)):
        raise ValueError(f"Incomplete or unexpected Ghidra read at {address:#010x}")
    return bytes(raw)


def decode_name(raw: bytes) -> str:
    text_bytes = raw[:20].split(b"\0", 1)[0]
    return text_bytes.decode("utf-8", errors="strict")


def export_title(title: str, bridge: str) -> dict:
    profile = PROFILES[title]
    opener = build_opener(ProxyHandler({}))
    table_length = profile["row_count"] * ROW_STRIDE
    table = read_exact(opener, bridge, profile["program"], profile["row_base"], table_length)
    name_indices = set()
    rows = []
    for index in range(profile["row_count"]):
        start = index * ROW_STRIDE
        row = table[start:start + ROW_STRIDE]
        if len(row) != ROW_STRIDE:
            raise ValueError(f"Short native row {index} for {title}")
        prefix_index = u32(row, 0)
        if prefix_index != index:
            raise ValueError(f"Unexpected native row prefix at {title} row {index}: {prefix_index}")
        name_index = u32(row, NAME_INDEX_OFFSET)
        name_indices.add(name_index)
        rows.append({
            "source_id": index,
            "row_address": hex(profile["row_base"] + start),
            "row_raw_hex": row.hex(),
            "row_prefix_index": prefix_index,
            "save_key": {"value": u32(row, 4), "row_offset": 4, "serialized_bits": 16,
                         "raw_hex": row[4:8].hex()},
            "payload_address": hex(profile["row_base"] + start + PAYLOAD_OFFSET),
            "payload_raw_hex": row[PAYLOAD_OFFSET:].hex(),
            "payload_words_u32": [u32(row, PAYLOAD_OFFSET + offset) for offset in range(0, PAYLOAD_SIZE, 4)],
            "known_fields": {
                "spawn_class_value": {"payload_offset": 0, "value": u32(row, PAYLOAD_OFFSET),
                                      "meaning": "two-list spawn/equipment classification; finer semantics unknown"},
                "float_accessor_raw_bits": {"payload_offset": 4, "value": u32(row, PAYLOAD_OFFSET + 4),
                                             "meaning": "returned by title Grenade float accessor; semantic meaning unknown"},
                "update_tick_scale_raw": {"payload_offset": 0x10, "value": u32(row, PAYLOAD_OFFSET + 0x10),
                                           "meaning": "used as scale in randomized future update-tick calculation; tick units unknown"},
                "name_index": {"payload_offset": 0x14, "value": name_index,
                               "meaning": "title-local string-table index"},
            },
        })

    names = {}
    for index in sorted(name_indices):
        address = profile["name_base"] + index * NAME_ENTRY_STRIDE
        raw = read_exact(opener, bridge, profile["program"], address, NAME_ENTRY_STRIDE)
        names[str(index)] = {
            "source_index": index,
            "address": hex(address),
            "raw_hex": raw.hex(),
            "text": decode_name(raw),
        }
    for row in rows:
        name_index = row["known_fields"]["name_index"]["value"]
        row["name"] = names[str(name_index)]["text"]

    class_values = sorted({row["known_fields"]["spawn_class_value"]["value"] for row in rows})
    class_table_raw = read_exact(
        opener, bridge, profile["program"], profile["class_table_base"],
        (max(class_values) + 1) * 0x0C,
    )
    class_entries = []
    for class_id in class_values:
        raw = class_table_raw[class_id * 0x0C:(class_id + 1) * 0x0C]
        class_entries.append({
            "class_id": class_id,
            "address": hex(profile["class_table_base"] + class_id * 0x0C),
            "raw_hex": raw.hex(),
            "raw_words_u32": [u32(raw, offset) for offset in range(0, 0x0C, 4)],
            "interpretation": "class 0 takes the native fallback branch; nonzero classes index this 0x0C-stride table",
        })

    return {
        "schema": "aio.grenade_catalog.v1",
        "source_title": title,
        "source_version": profile.get("source_version"),
        "program": profile["program"],
        "capture": "Ghidra read_memory exact fixed slices; no executable scanning",
        "table": {"row_base": hex(profile["row_base"]), "row_count": profile["row_count"],
                  "row_stride": ROW_STRIDE, "row_prefix_offset": 0,
                  "save_key_offset": 4, "payload_offset": PAYLOAD_OFFSET,
                  "payload_size": PAYLOAD_SIZE, "name_index_row_offset": NAME_INDEX_OFFSET,
                  "name_table_base": hex(profile["name_base"]), "name_entry_stride": NAME_ENTRY_STRIDE,
                  "capacity_scope": "Current reverse-lookup range only; no spare capacity is inferred."},
        "native_consumers": profile["native_consumers"],
        "name_identity_path": {
            "row_name_index_offset": NAME_INDEX_OFFSET,
            "name_table_base": hex(profile["name_base"]),
            "name_entry_stride": NAME_ENTRY_STRIDE,
            "getter_address": hex(profile["name_accessor"]),
            "getter_vtable_address": hex(profile["grenade_vtable"]),
            "getter_vtable_slot_offset": 0x18,
            "getter_vtable_slot_address": hex(profile["grenade_vtable"] + 0x18),
            "getter_call_target_xrefs": "only the Grenade vtable slot DATA reference was found; no static direct callers",
            "getter_name_flow": "object+0x18 row index -> row+0x1C title-local name index -> title name table entry -> string-object assignment helper",
            "string_assignment_helper": "FUN_00462270" if title == "CMBS" else "FUN_00451570",
            "other_static_name_table_consumers": ("FUN_00673F30", "FUN_00674E30") if title == "CMBS" else ("FUN_0066C3B0", "FUN_0066D2B0"),
            "downstream_display_or_asset_flow": "not closed; preserve source label and do not treat it as a host model/texture mapping",
        },
        "runtime_content_status": "source_reference_catalog_only",
        "rows": rows,
        "names": list(names.values()),
        "class_table": {
            "base": hex(profile["class_table_base"]),
            "stride": 0x0C,
            "captured_indices": class_values,
            "scope": "Only class indices referenced by the bounded Grenade rows are read.",
            "consumer": "FUN_00674BD0" if title == "CMBS" else "FUN_0066D050",
            "entries": class_entries,
        },
    }


def build_crosswalk(source: dict, host: dict) -> dict:
    """Match complete records, excluding only per-title row ordinal/name index."""
    host_rows = host["rows"]
    source_classes = {row["class_id"]: row["raw_hex"] for row in source.get("class_table", {}).get("entries", [])}
    host_classes = {row["class_id"]: row["raw_hex"] for row in host.get("class_table", {}).get("entries", [])}
    entries = []
    for source_row in source["rows"]:
        if source_row["source_id"] == 0:
            entries.append({
                "source_id": 0, "source_save_key": source_row["save_key"]["value"],
                "source_name": source_row["name"], "host_candidate_ids": [],
                "mapping_status": "sentinel", "host_id": None,
                "comparison": "row 0 is retained as the zero/sentinel record and is not an equipment mapping",
            })
            continue
        source_raw = bytes.fromhex(source_row["row_raw_hex"])
        # Native row prefix is excluded from identity; local string index is
        # excluded only after requiring equal resolved names.
        source_identity = source_raw[4:NAME_INDEX_OFFSET] + source_raw[NAME_INDEX_OFFSET + 4:]
        candidates = []
        for host_row in host_rows:
            host_raw = bytes.fromhex(host_row["row_raw_hex"])
            host_identity = host_raw[4:NAME_INDEX_OFFSET] + host_raw[NAME_INDEX_OFFSET + 4:]
            if source_identity == host_identity:
                candidates.append(host_row["source_id"])
        host_row = next((row for row in host_rows if row["source_id"] == candidates[0]), None) if len(candidates) == 1 else None
        class_id = source_row["known_fields"]["spawn_class_value"]["value"]
        class_dependency = "native_class0_fallback"
        class_dependency_match = True
        if class_id != 0 and host_row is not None:
            host_class_id = host_row["known_fields"]["spawn_class_value"]["value"]
            class_dependency = "native_class_table_entry"
            class_dependency_match = (
                class_id == host_class_id and
                class_id in source_classes and class_id in host_classes and
                source_classes[class_id] == host_classes[class_id]
            )
        elif host_row is not None:
            class_dependency_match = host_row["known_fields"]["spawn_class_value"]["value"] == 0
        name_equal = host_row["name"] == source_row["name"] if host_row else None
        if len(candidates) > 1:
            status = "ambiguous"
        elif not candidates:
            status = "unsupported"
        elif not class_dependency_match and not name_equal:
            status = "candidate_name_and_class_dependency_mismatch"
        elif not class_dependency_match:
            status = "candidate_class_dependency_mismatch"
        elif not name_equal:
            status = "candidate_name_mismatch"
        else:
            status = "mapped"
        entries.append({
            "source_id": source_row["source_id"],
            "source_save_key": source_row["save_key"]["value"],
            "source_name": source_row["name"],
            "source_class_id": class_id,
            "host_candidate_ids": candidates,
            "record_match_status": "exact_unique" if len(candidates) == 1 else "ambiguous" if candidates else "none",
            "mapping_status": status,
            "host_id": candidates[0] if status == "mapped" else None,
            "name_comparison": {
                "source": source_row["name"],
                "host": host_row["name"] if host_row else None,
                "equal": name_equal,
                "note": "Name mismatches remain unresolved source/host display and asset identity; byte similarity alone does not promote them to mapped.",
            },
            "class_dependency": {
                "kind": class_dependency,
                "class_id": class_id,
                "raw_equal": class_dependency_match,
                "source_raw_hex": source_classes.get(class_id) if class_id != 0 else None,
                "host_raw_hex": host_classes.get(class_id) if class_id != 0 else None,
            },
            "comparison": "exact 0x2C row bytes excluding only row ordinal (+0) and title-local name index (+0x1C); save key and all other fields retained",
            "evidence": "The native constructor stores each title-local row index on the object; spawn consumers index the title-local table. The selected class dependency must also match.",
        })
    return {
        "schema": "aio.grenade_crosswalk.v1",
        "source_title": source["source_title"],
        "target_host": host["source_title"],
        "source_version": source.get("source_version"),
        "target_version": host.get("source_version"),
        "mapping_scope": "Static native catalog-row crosswalk only; it does not append records or prove runtime hook integration.",
        "entries": entries,
    }


def build_asset_demand(source: dict, host: dict, crosswalk: dict,
                       demand_entries: list[dict] | None = None) -> dict:
    """List the source rows that still need model/texture assets, with no fake identity.

    The captured catalogs and the exact-row crosswalk are the evidence. A row
    whose crosswalk status is ``mapped`` already resolves to a native host row;
    every other row needs a runtime-allocated host row, which this exporter does
    not own. Earlier revisions published a fixed ``2 -> row 15/key 26`` and
    ``4 -> row 16/key 27`` assignment; that is not a global identity across
    packs and is deliberately not emitted any more. No host row index, save key
    or Name index is allocated here, and nothing in this document is installable.

    The asset side is stated as a real request, not as a copy of the source row:
    the resolved row Name text is the native model stem, so the consumer asks
    for ``<stem>.mdr``, then ``<stem>-lod-N.mdr`` until the first miss, and the
    exported MDR's serialized ``record[*].rigid.string_1`` token names the
    material bitmap. ``materialize_cmbs_grenade_assets.py`` fulfils exactly this
    demand from the indexed CMBS archives and writes the namespaced files.
    """
    if source.get("schema") != "aio.grenade_catalog.v1" or host.get("schema") != "aio.grenade_catalog.v1":
        raise ValueError("unsupported Grenade catalog schema")
    if crosswalk.get("schema") != "aio.grenade_crosswalk.v1":
        raise ValueError("unsupported Grenade crosswalk schema")
    source_rows = {int(row["source_id"]): row for row in source.get("rows", [])}
    crosswalk_rows = {int(entry["source_id"]): entry for entry in crosswalk.get("entries", [])}
    demand_by_id: dict[int, dict] = {}
    requested_ids: list[int] = []
    requirement_source = "all non-sentinel catalog rows"
    for item in demand_entries or []:
        source_id = item["source_grenade_id"]
        if source_id not in source_rows:
            raise ValueError(f"demanded Grenade source row {source_id} is absent from the CMBS catalog")
        bucket = demand_by_id.setdefault(source_id, {"request_ids": [], "template_ids": [],
                                                     "d38_ids": [], "slot_indices": [],
                                                     "nominal_counts": []})
        if item.get("request_id") is not None:
            bucket["request_ids"].append(item["request_id"])
            bucket["template_ids"].append(item.get("template_id"))
            bucket["d38_ids"].append(item.get("d38_id"))
            bucket["slot_indices"].append(item.get("slot_index"))
            bucket["nominal_counts"].append(item.get("nominal_count_i16"))
        if source_id not in requested_ids:
            requested_ids.append(source_id)
    if demand_entries is not None:
        requirement_source = "typed D38 requirements document"
    rows = []
    for source_id in sorted(source_rows):
        if demand_entries is not None and source_id not in demand_by_id:
            continue
        row = source_rows[source_id]
        record = crosswalk_rows.get(source_id) or {}
        name = str(row.get("name") or "")
        name_index = int(row["known_fields"]["name_index"]["value"])
        bucket = demand_by_id.get(source_id) or {}
        sentinel = (source_id == 0 and not bytes.fromhex(row["row_raw_hex"]).strip(b"\0")
                    and int(row["save_key"]["value"]) == 0
                    and record.get("mapping_status") == "sentinel")
        if sentinel:
            rows.append({
                "source_id": source_id,
                "source_name": name,
                "source_save_key": int(row["save_key"]["value"]),
                "source_name_index": name_index,
                "source_row_address": row["row_address"],
                "source_row_sha256": hashlib.sha256(
                    bytes.fromhex(row["row_raw_hex"])).hexdigest(),
                "record_binding": {"mapping_status": record.get("mapping_status"),
                                   "host_id": record.get("host_id"),
                                   "record_match_status": record.get("record_match_status"),
                                   "class_dependency_kind": None,
                                   "host_record_status": "SENTINEL_ROW",
                                   "host_row_index": None,
                                   "host_save_key": None,
                                   "host_record_note": ("row 0 is the native pair-loop sentinel; it "
                                                        "is never allocated a host row or assets")},
                "asset_plan": None,
                "asset_status": "SENTINEL_NO_ASSETS",
                "asset_failure": None,
                "asset_evidence": {
                    "row_raw_all_zero": True,
                    "save_key": 0,
                    "note": ("the zero row is the native pair-loop sentinel: the scaled count is "
                             "tested first, so a positive count keeps the id as a reference to this "
                             "sentinel and never selects a real grenade"),
                },
                "materializer_cli": None,
                "demand": ({
                    "request_count": len([value for value in bucket.get("request_ids", [])
                                          if value is not None]),
                    "request_ids": [value for value in bucket.get("request_ids", [])
                                    if value is not None],
                    "template_ids": sorted({value for value in bucket.get("template_ids", [])
                                            if value is not None}),
                    "d38_ids": sorted({value for value in bucket.get("d38_ids", [])
                                       if value is not None}),
                    "slot_indices": sorted({value for value in bucket.get("slot_indices", [])
                                            if value is not None}),
                    "nominal_counts_i16": sorted({value for value in bucket.get("nominal_counts", [])
                                                  if value is not None}),
                } if bucket else None),
                "runtime_ready": False,
            })
            continue
        status = record.get("mapping_status")
        host_record_status = ("MAPPED_NATIVE_HOST_ROW" if status == "mapped"
                              else "REQUIRES_HOST_ROW_ALLOCATION")
        asset_plan = {
            "model_stem": name,
            "base_model_request": name + ".mdr",
            "lod_request_rule": "probe <stem>-lod-1.mdr, -lod-2, ... and stop at the first miss",
            "material_token_rule": ("parse the exported MDR; each record[*].rigid.string_1 token is "
                                     "the material bitmap request stem"),
            "namespaced_targets": {
                "models": ["aio_cmbs_" + name + ".mdr", "aio_cmbs_" + name + "-lod-N.mdr"],
                "textures": ["aio_cmbs_<material token>.bmp and its _specular map/_normal map companions"],
            },
        }
        rows.append({
            "source_id": source_id,
            "source_name": name,
            "source_save_key": int(row["save_key"]["value"]),
            "source_name_index": name_index,
            "source_row_address": row["row_address"],
            "source_row_sha256": hashlib.sha256(
                bytes.fromhex(row["row_raw_hex"])).hexdigest(),
            "record_binding": {
                "mapping_status": status,
                "host_id": record.get("host_id"),
                "record_match_status": record.get("record_match_status"),
                "class_dependency_kind": (record.get("class_dependency") or {}).get("kind"),
                "host_record_status": host_record_status,
                "host_row_index": None,
                "host_save_key": None,
                "host_record_note": (
                    "the existing host row resolves to this same row name, so the host package "
                    "already requests <stem>.mdr for it and no appended row is needed; the "
                    "materializer still exports the namespaced copy as source evidence"
                    if status == "mapped" else
                    "no host row exists; the runtime installer owns append allocation, so no index "
                    "or 16-bit key is published here"),
            },
            "asset_plan": asset_plan,
            "asset_status": "NOT_YET_MATERIALIZED_BY_THIS_EXPORTER",
            "asset_failure": None,
            "asset_binding_source": "materialize_cmbs_grenade_assets.py",
            "materializer_cli": (
                "python -B aio/tools/materialize_cmbs_grenade_assets.py "
                f"--source-id {source_id} --output-dir <new isolated output directory>"),
            "demand": ({
                "request_count": len([value for value in bucket.get("request_ids", [])
                                      if value is not None]),
                "request_ids": [value for value in bucket.get("request_ids", [])
                                if value is not None],
                "template_ids": sorted({value for value in bucket.get("template_ids", [])
                                        if value is not None}),
                "d38_ids": sorted({value for value in bucket.get("d38_ids", [])
                                   if value is not None}),
                "slot_indices": sorted({value for value in bucket.get("slot_indices", [])
                                        if value is not None}),
                "nominal_counts_i16": sorted({value for value in bucket.get("nominal_counts", [])
                                              if value is not None}),
            } if bucket else None),
            "runtime_ready": False,
        })
    demand_state = ("ALL_NON_SENTINEL_ROWS" if demand_entries is None
                    else "VALID_EMPTY_DEMAND" if not demand_entries
                    else "ACTIVE_DEMAND")
    return {
        "schema": "aio.grenade_asset_demand.v1",
        "source_title": source.get("source_title"),
        "target_host": host.get("source_title"),
        "producer": "export_grenade_catalog.py",
        "requirement_source": requirement_source,
        "demand_state": demand_state,
        "empty_demand_is_valid": True,
        "requested_source_ids": (None if demand_entries is None else requested_ids),
        "host_identity_policy": {
            "status": "RUNTIME_ALLOCATION_OWNED_ELSEWHERE",
            "host_row_index": None,
            "host_save_key": None,
            "note": ("append row index and 16-bit save key belong to the runtime installer that "
                     "extends the host table; a fixed per-row assignment is not a global identity "
                     "across packs and is not published by this exporter"),
            "not_published": ["host_row_index", "host_save_key", "host_name_index",
                              "installable 0x2C row"],
            "not_implemented": ["host table extension", "name resolver hooks",
                                "save-key scan bound", "dispatcher bound", "save/load routing"],
        },
        "native_asset_chain": {
            "model_stem": ("the resolved row Name text is passed to the model loader, which appends "
                           "'.mdr'; the same text is the material token after MDR parse"),
        },
        "rows": rows,
        "scope": ("demand-side request rows only; this document neither allocates host identity nor "
                  "contains asset bytes. The bindings with real file names come from "
                  "materialize_cmbs_grenade_assets.py"),
        "runtime_ready": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--bridge", default="http://127.0.0.1:8089")
    parser.add_argument("--demand", type=Path, default=None,
                        help="typed D38 document; restrict the asset-demand rows to its active grenade requests")
    args = parser.parse_args()
    # The demand document is validated before anything is read or written. A
    # document that parses but carries no active Grenade request is a valid
    # empty demand: a slot is inactive when its stored count is below 1, and a
    # set of only inactive slots asks for zero assets. It must not be confused
    # with a missing or corrupt document, which still raises before any write.
    demand_entries = None
    if args.demand is not None:
        from materialize_cmbs_grenade_assets import read_requirement_entries
        _, demand_entries = read_requirement_entries(args.demand)
    catalogs = {title: export_title(title, args.bridge) for title in PROFILES}
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for title, catalog in catalogs.items():
        path = args.output_dir / f"{title.lower()}_grenades.json"
        path.write_text(json.dumps(catalog, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    crosswalk = build_crosswalk(catalogs["CMBS"], catalogs["CMSF2"])
    path = args.output_dir / "cmbs_to_cmsf2_grenade_crosswalk.json"
    path.write_text(json.dumps(crosswalk, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    asset_demand = build_asset_demand(catalogs["CMBS"], catalogs["CMSF2"], crosswalk, demand_entries)
    demand_path = args.output_dir / "cmbs_grenade_asset_demand.json"
    demand_path.write_text(json.dumps(asset_demand, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    statuses = {}
    for row in crosswalk["entries"]:
        status = row["mapping_status"]
        statuses[status] = statuses.get(status, 0) + 1
    print(json.dumps({"catalogs": {k: len(v["rows"]) for k, v in catalogs.items()},
                      "crosswalk": statuses, "asset_demand_rows": len(asset_demand["rows"]),
                      "asset_demand_host_identity": asset_demand["host_identity_policy"]["status"],
                      "output_dir": str(args.output_dir)}))


if __name__ == "__main__":
    main()
