#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Convert demanded CMBS Grenade rows into host-layout private rows and D38 references.

This is the demand-driven identity step between the captured catalogs and the
runtime union:

* a row whose static crosswalk status is ``mapped`` keeps its native host row
  (no private row);
* every other demanded row becomes a private host-layout row. Its 0x24 consumer
  payload is the source payload (the same field offsets are read by the source
  and host Grenade consumers); the class selector is translated only when the
  source class table entry is byte-identical to the host entry in use, otherwise
  the source 0x0C class row is appended and takes a runtime-assigned class id;
* the row name becomes the namespaced resolver text ``aio_cmbs_<source name>``,
  which is the model/LOD stem and material token that the exported AIO assets
  already carry. The text must fit the native 20-byte Name text field; a longer
  name fails instead of being truncated or aliased;
* the D38 carrier writes the pack-independent tag ``0x48000000 | source_id``;
  the runtime resolves it to the global union row after every pack is
  registered. No host row index, save key or Name index is allocated here.

Every demanded row either converts or the run fails. Nothing is sampled and no
unknown is zero-filled.

Outputs (``--output-dir``):

* ``grenade_private_rows.json`` -- schema ``aio.cmx2.grenade-private-rows.v1``;
  the loader registers these rows and the runtime allocates their union rows,
  save keys and Name/class identities.
* ``grenade_row_references.json`` -- schema
  ``aio.cmx2.grenade-row-references.v1``; consumed by
  ``allocate_private_d40_crew_rows.py --grenade-row-references`` so the D38
  +0x08/+0x10 slots carry either a native host row or the runtime tag.
* ``grenade_conversion_report.json`` -- per-row evidence and the real input
  hashes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

TOOLS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIR))

from materialize_cmbs_grenade_assets import (  # noqa: E402
    AIO_ROOT, PREFIX, read_requirement_entries,
)

PRIVATE_ROWS_SCHEMA = "aio.cmx2.grenade-private-rows.v1"
REFERENCES_SCHEMA = "aio.cmx2.grenade-row-references.v1"
REPORT_SCHEMA = "aio.cmx2.grenade-row-conversion.v1"
GRENADE_REFERENCE_BASE = 0x48000000
ROW_PAYLOAD_BYTES = 0x24
NAME_INDEX_PAYLOAD_OFFSET = 0x14
NAME_TEXT_BYTES = 20
NATIVE_NAME_ROW_BASE = 0x00ADD190
NATIVE_NAME_ROW_COUNT = 15
DEFAULT_CATALOG = AIO_ROOT / "db/derived/equipment/cmbs_grenades.json"
DEFAULT_HOST_CATALOG = AIO_ROOT / "db/derived/equipment/cmsf2_grenades.json"
DEFAULT_CROSSWALK = AIO_ROOT / "db/derived/equipment/cmbs_to_cmsf2_grenade_crosswalk.json"



def _load(path: Path, label: str) -> dict[str, Any]:
    if not path.is_file():
        raise ValueError(f"{label} is missing: {path}")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"{label} cannot be read: {path}: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError(f"{label} is not a JSON object: {path}")
    return document


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _class_entries(catalog: dict[str, Any], title: str) -> dict[int, bytes]:
    table = catalog.get("class_table") or {}
    entries = table.get("entries") or []
    result: dict[int, bytes] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError(f"{title} class table entry is not an object")
        class_id = entry.get("class_id")
        raw_hex = entry.get("raw_hex")
        if type(class_id) is not int or not isinstance(raw_hex, str):
            raise ValueError(f"{title} class table entry is incomplete")
        raw = bytes.fromhex(raw_hex)
        if len(raw) != 0x0C:
            raise ValueError(
                f"{title} class {class_id} row is {len(raw)} bytes, expected 0x0C")
        result[class_id] = raw
    return result


def _row_index(catalog: dict[str, Any], title: str) -> dict[int, dict[str, Any]]:
    rows = catalog.get("rows") or []
    result: dict[int, dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError(f"{title} row is not an object")
        source_id = row.get("source_id")
        if type(source_id) is not int:
            raise ValueError(f"{title} row has no integer source_id")
        raw_hex = row.get("row_raw_hex")
        if not isinstance(raw_hex, str):
            raise ValueError(f"{title} row {source_id} has no raw bytes")
        raw = bytes.fromhex(raw_hex)
        if len(raw) != 0x2C:
            raise ValueError(
                f"{title} row {source_id} is {len(raw)} bytes, expected 0x2C")
        result[source_id] = row
    return result


def _namespaced_name(name: str) -> str:
    if not isinstance(name, str) or not name:
        raise ValueError("source row has no resolved Name text")
    if "\x00" in name:
        raise ValueError(f"source row name contains a NUL: {name!r}")
    text = PREFIX + name
    encoded = text.encode("utf-8")
    if len(encoded) > NAME_TEXT_BYTES - 1:
        raise ValueError(
            f"namespaced resolver text {text!r} is {len(encoded)} bytes; the native "
            f"Name text field stores at most {NAME_TEXT_BYTES - 1} bytes plus NUL")
    return text


def _asset_files(bindings_dir: Path, binding: dict[str, Any],
                 resolver_text: str, source_id: int) -> dict[str, Any]:
    models = binding.get("model_files") or []
    if not models:
        raise ValueError(f"binding for source row {source_id} carries no model files")
    base = [row for row in models if row.get("role") == "base"]
    if len(base) != 1:
        raise ValueError(
            f"binding for source row {source_id} must carry exactly one base model")
    expected = resolver_text + ".mdr"
    if base[0].get("target_filename") != expected:
        raise ValueError(
            f"binding base model {base[0].get('target_filename')!r} does not match the "
            f"namespaced resolver text {expected!r}")
    checked = []
    for row in models:
        relative = row.get("target_path")
        if not isinstance(relative, str):
            raise ValueError(f"binding model row for source {source_id} has no target_path")
        path = bindings_dir / relative
        if not path.is_file():
            raise ValueError(
                f"binding model {relative!r} for source row {source_id} is missing from "
                f"{bindings_dir}")
        checked.append({"role": row.get("role"), "lod_index": row.get("lod_index"),
                        "target_path": relative, "size_bytes": path.stat().st_size})
    textures = binding.get("textures") or []
    checked_textures = []
    for relative in textures:
        if not isinstance(relative, str):
            raise ValueError(f"binding texture entry for source {source_id} is not a string")
        path = bindings_dir / "textures" / relative
        if not path.is_file():
            raise ValueError(
                f"binding texture {relative!r} for source row {source_id} is missing from "
                f"{bindings_dir / 'textures'}")
        checked_textures.append({"target_path": "textures/" + relative,
                                 "size_bytes": path.stat().st_size})
    return {"models": checked, "textures": checked_textures}


def build(requirements_path: Path | None, catalog_path: Path, host_catalog_path: Path,
          crosswalk_path: Path, bindings_path: Path, output_dir: Path,
          source_ids: list[int] | None = None,
          demand_origin: str = "personnel_d38",
          requirements_paths: list[Path] | None = None) -> dict[str, Any]:
    catalog = _load(catalog_path, "CMBS Grenade catalog")
    host_catalog = _load(host_catalog_path, "CMSF2 Grenade catalog")
    crosswalk = _load(crosswalk_path, "Grenade crosswalk")
    bindings_document = _load(bindings_path, "Grenade asset bindings")
    for document, title, schema in (
            (catalog, "CMBS", "aio.grenade_catalog.v1"),
            (host_catalog, "CMSF2", "aio.grenade_catalog.v1")):
        if document.get("schema") != schema or document.get("source_title") != title:
            raise ValueError(f"expected the captured {title} Grenade catalog")
    if (crosswalk.get("schema") != "aio.grenade_crosswalk.v1"
            or crosswalk.get("source_title") != "CMBS"
            or crosswalk.get("target_host") != "CMSF2"):
        raise ValueError("expected the CMBS -> CMSF2 Grenade crosswalk")
    if bindings_document.get("schema") != "aio.cmbs.grenade-asset-bindings.v1":
        raise ValueError("expected aio.cmbs.grenade-asset-bindings.v1")

    demand_rows: list[dict[str, Any]] = []
    requirements_kind = None
    empty_demand = False
    # Several demand documents are one demand: the personnel D38 slots and the
    # vehicle class-5 pool rows name different source rows of the same Grenade
    # table.  Each is parsed and validated on its own; one document's empty
    # result never clears another's demand, and a document with no active slot
    # contributes nothing without failing the run.
    documents: list[Path] = []
    for candidate in ([requirements_path] if requirements_path is not None else []) + \
            list(requirements_paths or []):
        if candidate is None:
            continue
        if candidate not in documents:
            documents.append(Path(candidate))
    empty_demand = bool(documents)
    requirement_kinds: list[str] = []
    for document_path in documents:
        kind, rows = read_requirement_entries(document_path)
        if requirements_kind is None:
            requirements_kind = kind
        if kind not in requirement_kinds:
            requirement_kinds.append(kind)
        demand_rows.extend(rows)
        if rows:
            empty_demand = False
    if requirements_path is None and documents:
        requirements_path = documents[0]
    for source_id in source_ids or []:
        demand_rows.append({"source_grenade_id": source_id, "source": "cli"})
        empty_demand = False
    if not demand_rows and not empty_demand:
        raise ValueError(
            "no demanded Grenade row: provide --requirements or at least one --source-id; a "
            "document whose every slot is inactive is a valid empty result, an absent demand "
            "is not")

    demand_ids = sorted({row["source_grenade_id"] for row in demand_rows})
    source_rows = _row_index(catalog, "CMBS")
    host_rows = _row_index(host_catalog, "CMSF2")
    if [value for value in demand_ids if value not in source_rows]:
        raise ValueError(
            "demanded Grenade rows are absent from the captured CMBS catalog: "
            + ", ".join(str(value) for value in demand_ids if value not in source_rows))
    source_classes = _class_entries(catalog, "CMBS")
    host_classes = _class_entries(host_catalog, "CMSF2")
    crosswalk_by_id = {int(entry["source_id"]): entry
                       for entry in crosswalk.get("entries") or []}
    bindings_by_id = {int(row["source_grenade_id"]): row
                      for row in bindings_document.get("bindings") or []}
    bindings_dir = bindings_path.resolve().parent

    private_rows: list[dict[str, Any]] = []
    reference_entries: list[dict[str, Any]] = []
    native_bindings: list[dict[str, Any]] = []
    per_row_report: list[dict[str, Any]] = []

    for source_id in demand_ids:
        row = source_rows[source_id]
        crosswalk_entry = crosswalk_by_id.get(source_id)
        if crosswalk_entry is None:
            raise ValueError(f"Grenade source row {source_id} has no crosswalk entry")
        raw = bytes.fromhex(row["row_raw_hex"])
        payload = raw[8:]
        if len(payload) != ROW_PAYLOAD_BYTES:
            raise ValueError(
                f"Grenade source row {source_id} payload is {len(payload)} bytes")
        source_name = str(row.get("name") or "")
        source_class_id = int(row["known_fields"]["spawn_class_value"]["value"])
        source_name_index = int(row["known_fields"]["name_index"]["value"])
        status = crosswalk_entry.get("mapping_status")
        if status == "mapped" and type(crosswalk_entry.get("host_id")) is int:
            host_id = int(crosswalk_entry["host_id"])
            if host_id not in host_rows:
                raise ValueError(
                    f"mapped Grenade row {source_id} names host row {host_id}, absent from "
                    "the captured CMSF2 catalog")
            native_bindings.append({
                "source_title": catalog["source_title"],
                "source_grenade_id": source_id,
                "host_id": host_id,
                "source_name": source_name,
                "host_name": host_rows[host_id].get("name"),
                "class_id": source_class_id,
                "host_class_id": int(
                    host_rows[host_id]["known_fields"]["spawn_class_value"]["value"]),
                "evidence": "aio.grenade_crosswalk.v1 mapping_status=mapped",
            })
            reference_entries.append({
                "source_title": crosswalk.get("source_title"),
                "source_grenade_id": source_id,
                "mode": "native",
                "host_row": host_id,
                "reference": None,
                "evidence": "exact static row crosswalk",
            })
            per_row_report.append({
                "source_grenade_id": source_id, "mode": "native", "host_row": host_id,
                "source_name": source_name,
            })
            continue

        binding = bindings_by_id.get(source_id)
        if binding is None:
            raise ValueError(
                f"Grenade source row {source_id} needs an appended host row but has no "
                "materialized asset binding")
        resolver_text = _namespaced_name(source_name)
        consumption = binding.get("host_consumption") or {}
        if consumption.get("status") != "REQUIRES_APPENDED_HOST_ROW":
            raise ValueError(
                f"binding for source row {source_id} does not declare an appended host row "
                f"(status {consumption.get('status')!r})")
        if consumption.get("resolver_text") != resolver_text:
            raise ValueError(
                f"binding resolver text {consumption.get('resolver_text')!r} does not match "
                f"the namespaced row name {resolver_text!r}")
        if binding.get("source_title") not in (None, "CMBS"):
            raise ValueError(
                f"binding for source row {source_id} belongs to {binding.get('source_title')!r}")
        files = _asset_files(bindings_dir, binding, resolver_text, source_id)

        source_class = source_classes.get(source_class_id)
        if source_class is None:
            raise ValueError(
                f"source class {source_class_id} for Grenade row {source_id} was not "
                "captured; the class dependency cannot be translated")
        host_class = host_classes.get(source_class_id)
        if host_class is not None and host_class == source_class:
            class_binding = {
                "mode": "NATIVE_EQUIVALENT",
                "source_class_id": source_class_id,
                "native_class_id": source_class_id,
                "class_row_hex": source_class.hex(),
                "host_class_row_hex": host_class.hex(),
                "comparison": "source 0x0C class row is byte-identical to the host row",
            }
        else:
            class_binding = {
                "mode": "APPEND_SOURCE_ROW",
                "source_class_id": source_class_id,
                "native_class_id": None,
                "class_row_hex": source_class.hex(),
                "host_class_row_hex": host_class.hex() if host_class is not None else None,
                "comparison": (
                    "no byte-identical host class row exists; the source 0x0C row is appended "
                    "and receives a runtime-assigned class id"),
            }

        reference = GRENADE_REFERENCE_BASE | source_id
        private_rows.append({
            "source_title": "CMBS",
            "source_grenade_id": source_id,
            "reference_tag": reference,
            "source_name": source_name,
            "source_name_index": source_name_index,
            "source_save_key": int(row["save_key"]["value"]),
            "source_row_address": row.get("row_address"),
            "source_row_sha256": _sha256(raw),
            "payload_hex": payload.hex(),
            "payload_bytes": ROW_PAYLOAD_BYTES,
            "payload_layout": {
                "class_selector": 0x00,
                "name_index": NAME_INDEX_PAYLOAD_OFFSET,
                "name_index_status": "SOURCE_LOCAL_INDEX_REPLACED_BY_RUNTIME",
                "remaining_bytes": "identity copy of the source consumer payload",
            },
            "class_binding": class_binding,
            "name_binding": {
                "source_name": source_name,
                "resolver_text": resolver_text,
                "namespaced": True,
                "text_bytes": len(resolver_text.encode("utf-8")),
                "native_text_field_bytes": NAME_TEXT_BYTES,
                "model_request": resolver_text + ".mdr",
                "lod_rule": "probe <resolver_text>-lod-N.mdr and stop at the first miss",
                "material_token_rule": (
                    "the exported MDR's rigid.string_1 token is aio_cmbs_<source token>"),
            },
            "asset_binding": {
                "status": consumption.get("status"),
                "source_binding_sha256": _sha256(
                    bindings_path.read_bytes()),
                **files,
            },
            "record_binding": {
                "mapping_status": status,
                "host_id": None,
                "runtime_identity": ("(source_title, source_grenade_id) sorted into the "
                                     "global Grenade union"),
            },
            "runtime_ready": False,
        })
        reference_entries.append({
            "source_title": "CMBS",
            "source_grenade_id": source_id,
            "mode": "appended",
            "host_row": None,
            "reference": reference,
            "resolver_text": resolver_text,
            "class_mode": class_binding["mode"],
        })
        per_row_report.append({
            "source_grenade_id": source_id, "mode": "appended",
            "reference": reference,
            "resolver_text": resolver_text,
            "class_mode": class_binding["mode"],
            "models": [row["target_path"] for row in files["models"]],
            "textures": [row["target_path"] for row in files["textures"]],
        })

    output_dir.mkdir(parents=True, exist_ok=True)
    rows_document = {
        "schema": PRIVATE_ROWS_SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "producer": "convert_cmbs_grenade_runtime_rows.py",
        "requirements": {
            "kind": ("+".join(requirement_kinds) if requirement_kinds
                     else requirements_kind),
            "kinds": requirement_kinds,
            "origin": demand_origin,
            "path": str(requirements_path) if requirements_path is not None else None,
            "sha256": (_sha256(requirements_path.read_bytes())
                       if requirements_path is not None else None),
            "demanded_source_ids": demand_ids,
            "empty_demand": empty_demand,
        },
        "identity_policy": {
            "status": "GLOBAL_SORTED_ALLOCATION",
            "order": "(source_title, source_grenade_id)",
            "native_rows": NATIVE_NAME_ROW_COUNT,
            "reference_base": GRENADE_REFERENCE_BASE,
            "tag_rule": ("a D38 +0x08/+0x10 slot carries 0x48000000|source_id until the "
                         "loader resolves it to the union row; a tag is never a row index"),
            "native_bound_rows": native_bindings,
        },
        "rows": private_rows,
        "scope": ("demand-driven host-layout row payloads and namespaced asset references; "
                  "the runtime allocates union row, save key, Name index and any appended "
                  "class row"),
        "runtime_ready": False,
    }
    references_document = {
        "schema": REFERENCES_SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "producer": "convert_cmbs_grenade_runtime_rows.py",
        "entries": sorted(reference_entries, key=lambda row: row["source_grenade_id"]),
        "scope": ("D38 +0x08/+0x10 translation: native host row, or a runtime tag resolved "
                  "after the global Grenade union is prepared"),
        "runtime_ready": False,
    }
    report = {
        "schema": REPORT_SCHEMA,
        "producer": "convert_cmbs_grenade_runtime_rows.py",
        "inputs": {
            "requirements": ({"path": str(requirements_path),
                              "sha256": _sha256(requirements_path.read_bytes())}
                             if requirements_path is not None else None),
            "catalog": {"path": str(catalog_path),
                        "sha256": _sha256(catalog_path.read_bytes())},
            "host_catalog": {"path": str(host_catalog_path),
                             "sha256": _sha256(host_catalog_path.read_bytes())},
            "crosswalk": {"path": str(crosswalk_path),
                          "sha256": _sha256(crosswalk_path.read_bytes())},
            "bindings": {"path": str(bindings_path),
                         "sha256": _sha256(bindings_path.read_bytes())},
        },
        "demanded_source_ids": demand_ids,
        "native_rows": native_bindings,
        "private_rows": per_row_report,
        "empty_demand": empty_demand,
        "runtime_ready": False,
        "remaining": [
            "No union row, save key, Name index or appended class id is allocated here.",
            "Host rendering, throwing, equipment assembly and save/load are not asserted.",
        ],
    }
    for name, document in (("grenade_private_rows.json", rows_document),
                           ("grenade_row_references.json", references_document),
                           ("grenade_conversion_report.json", report)):
        with (output_dir / name).open("w", encoding="utf-8") as stream:
            json.dump(document, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
    return {
        "schema": REPORT_SCHEMA,
        "output_dir": str(output_dir),
        "demanded_source_ids": demand_ids,
        "private_row_count": len(private_rows),
        "native_row_count": len(native_bindings),
        "empty_demand": empty_demand,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--requirements", type=Path, action="append", default=None,
                        help=("typed Grenade demand: d38-typed-bindings/-dependencies, the "
                              "exporter's aio.grenade_asset_demand.v1, or any document the D38 "
                              "reader accepts; omit only when --source-id lists the demand.  "
                              "Repeatable: every consumer of the same Grenade table is one "
                              "merged demand, and one document's empty result never clears "
                              "another's rows"))
    parser.add_argument("--demand-origin", default="personnel_d38",
                        help=("label recorded with the rows: personnel_d38, vehicle_class5 or "
                              "another consumer that names the same 0x2C Grenade table"))
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG)
    parser.add_argument("--host-catalog", type=Path, default=DEFAULT_HOST_CATALOG)
    parser.add_argument("--crosswalk", type=Path, default=DEFAULT_CROSSWALK)
    parser.add_argument("--bindings", type=Path, required=True,
                        help="materialize_cmbs_grenade_assets.py grenade_asset_bindings.json")
    parser.add_argument("--source-id", type=int, action="append", default=None)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = build(args.requirements[0] if args.requirements else None,
                       args.catalog, args.host_catalog,
                       args.crosswalk, args.bindings, args.output_dir,
                       source_ids=args.source_id, demand_origin=args.demand_origin,
                       requirements_paths=args.requirements)
    except (OSError, ValueError) as exc:
        print(json.dumps({"status": "REFUSED", "reason": str(exc)},
                         ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
