#!/usr/bin/env python3
"""Materialize the CMBS Grenade models, LODs and material bitmaps named by real demand.

The Grenade name a row resolves to is also the model stem: the verified native
chain passes the name-getter text to ``FUN_0068B720`` (which appends ``.mdr``
from ``0x00BA8084``) and to ``FUN_006393E0`` (which appends ``-lod-N`` for
successive LOD probes until the first miss); the same text becomes the material
token whose bitmap requests the material constructor resolves.  This tool takes
an explicit source-demand set -- never a sample -- resolves ``<name>.mdr``,
``<name>-lod-N.mdr`` and every consumed material bitmap from the CMBS BRZ
archives already indexed by the shared resource manifest, and writes them under
AIO-owned names.

Namespacing is complete: the exported model file is ``aio_cmbs_<name>.mdr``,
each LOD is ``aio_cmbs_<name>-lod-<n>.mdr`` (one family, one prefix), and every
serialized ``record[*].rigid.string_1`` material token is rewritten to
``aio_cmbs_<token>`` by the existing verified rewrite helper.  The texture files
are written as ``aio_cmbs_<logical request>`` so the rewritten token's own
candidate chain (``<token>.bmp``, ``<token> 1.bmp``, numbered probes and the
``_specular map``/``_normal map`` companions) finds them.  No bare ``<name>.mdr``
or bare texture name is produced.

Output:

* ``grenade_asset_bindings.json`` -- one row per ``(source_title,
  source_grenade_id)``: the source row evidence, the source stem, the target
  model token, the exact exported model/LOD/texture files, the material token
  map and the existing crosswalk record identity.  This is the join a resolver
  or pack consumer reads; source ids that share a stem stay separate rows.
* ``grenade_assets.json`` -- the per-model parse/material/probe detail plus the
  post-write verification report.
* ``source_target_mapping.json`` -- the flat pack-facing file list (same shape
  family as the vehicle materializer's mapping) carrying the owning source
  Grenade ids.

The required base MDR and every material token that exists in the source must
resolve; a missing base MDR, an unsafe token or a present-but-unselected
required material refuses the run before any file is written.  A required
index-0 material absent from every indexed archive keeps the verified native
absence policy: the model is still loaded and the engine builds its 2x2
opaque-black default image, so the gap is published with ``pack_blocking:
false`` and no substitute file is invented.  LOD probing stops at the first
missing index because that is what the native loader does; the terminating
probe is recorded instead of treating a later LOD as available.

Usage::

    python -B aio/tools/materialize_cmbs_grenade_assets.py \
      --requirements <d38_typed_bindings.json> \
      --output-dir aio/.tmp/<run>/export
    python -B aio/tools/materialize_cmbs_grenade_assets.py \
      --source-id 2 --source-id 4 --output-dir aio/.tmp/<run>/export
    python -B aio/tools/materialize_cmbs_grenade_assets.py \
      --verify-bindings aio/.tmp/<run>/export

Nothing here proves host rendering, equipment, throwing or save/load; every
document says so.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

TOOLS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIR))

from build_resource_manifest import index_archive  # noqa: E402
from export_cmbs_material_contexts import analyze_material_contexts  # noqa: E402
from materialize_cmbs_bmp2m_slice import (  # noqa: E402
    PREFIX, STRING_FIELD, copy_entry_to, exact_entry_bytes, read_json,
    rewrite_material_strings, safe_material_target, toc_entries_from_index)
from materialize_cmbs_vehicle_assets import (  # noqa: E402
    NATIVE_MATERIAL_ABSENCE_POLICY, TextureTargetCollision, _bitmap_candidates,
    _gap_consumption, _gap_source_asset_state, _material_gap_row,
    _model_native_selection, _package_provenance, _selection)
from parse_mdr_native_strings import (  # noqa: E402
    CMBS_RIGID_PROFILE, NativeReadError, parse)

AIO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CATALOG = AIO_ROOT / "db/derived/equipment/cmbs_grenades.json"
DEFAULT_CROSSWALK = AIO_ROOT / "db/derived/equipment/cmbs_to_cmsf2_grenade_crosswalk.json"
DEFAULT_MANIFEST = AIO_ROOT / "db/derived/resource_manifests/cmbs_to_cmsf2.json"

BINDING_SCHEMA = "aio.cmbs.grenade-asset-bindings.v1"
BINDING_FILENAME = "grenade_asset_bindings.json"
ASSETS_SCHEMA = "aio.cmbs.grenade-assets.v1"
ASSETS_FILENAME = "grenade_assets.json"
MAPPING_SCHEMA = "aio.cmbs.grenade-source-target-mapping.v1"
MAPPING_FILENAME = "source_target_mapping.json"
VERIFICATION_SCHEMA = "aio.cmbs.grenade-assets-verification/v1"

MATERIALIZED_STATUS = "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED"
SENTINEL_STATUS = "SENTINEL_NO_ASSETS"
ROW_STRIDE = 0x2C
MODEL_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ -]*\.mdr")
NATIVE_CHAIN_EVIDENCE = {
    "name_getter": ("CMBS FUN_005C49C0 / CMSF2 FUN_005BE6B0 resolve the row's +0x1C Name entry; the "
                    "constructor's helper passes that text to the model loader"),
    "model_request": ("FUN_0068B720 appends the literal at 0x00BA8084 (currently '.mdr'), so the "
                      "resolver text is the model stem, not a display-only label"),
    "lod_request": ("FUN_006393E0 appends '-lod-N' for successive N and stops at the first miss; a "
                    "later LOD is never probed after a gap"),
    "material_request": ("FUN_006409A0 probes <token>.bmp, then <token> 1.bmp, then numbered "
                         "candidates; FUN_00611860 additionally probes the '_specular map' and "
                         "'_normal map' companions"),
    "evidence_documents": ["analysis/porting_wave20_grenade_name_resolver.md",
                           "analysis/porting_wave6_grenade_catalog_integration.md"],
}
NAMESPACING = {
    "prefix": PREFIX,
    "model_rule": "models/" + PREFIX + "<source filename stem><.mdr|-lod-N.mdr>",
    "material_token_rule": "record[*].rigid.string_1 token -> " + PREFIX + "<token>",
    "texture_rule": "textures/" + PREFIX + "<logical native request>",
    "collision_rule": ("every exported file name starts with the AIO prefix, so no bare <name>.mdr "
                       "or bare texture name is written; a target reached from two different "
                       "archive entries is refused instead of merged"),
    "resolver_requirement": ("an appended host Grenade row's name resolver must return the target "
                             "model token (" + PREFIX + "<stem>), not the bare source stem, so the "
                             "host model/LOD/texture requests land on these files"),
}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _input_record(path: Path) -> dict[str, Any]:
    return {"path": str(path), "sha256": _sha256_file(path),
            "size_bytes": path.stat().st_size}


def _index_manifest_archives(manifest: dict[str, Any]) -> tuple[dict[str, list[dict[str, Any]]],
                                                                dict[str, list[dict[str, Any]]]]:
    """Index every source archive already declared by the shared manifest."""
    entries: dict[str, list[dict[str, Any]]] = {}
    toc_cache: dict[str, list[dict[str, Any]]] = {}
    for info in manifest.get("archives_indexed", []):
        archive = index_archive(Path(info["archive_path"]))
        toc_cache[str(Path(archive["archive_path"]).resolve()).casefold()] = toc_entries_from_index(archive)
        for entry in archive["entries"]:
            entries.setdefault(entry["filename"].casefold(), []).append({
                **entry, "archive": archive["archive"],
                "archive_path": archive["archive_path"],
                "archive_version": archive["format_version"]})
    if not entries:
        raise ValueError("source archive set is empty")
    return entries, toc_cache


def read_requirement_entries(path: Path) -> tuple[str, list[dict[str, Any]]]:
    """Read a demand document and keep every active Grenade request row.

    Both typed D38 documents and the exporter's own
    ``aio.grenade_asset_demand.v1`` are accepted; the latter is already the
    demand-filtered subset (its ``demand_state`` records whether it is empty).
    """
    document = read_json(path)
    schema = document.get("schema")
    if schema == "aio.cmx2.d38-typed-bindings.v1":
        rows = (document.get("requirements") or {}).get("grenade") or []
        kind = "d38_typed_bindings"
    elif schema == "aio.cmx2.d38-typed-dependencies.v1":
        rows = document.get("grenade_requests") or []
        kind = "d38_typed_dependencies"
    elif schema == "aio.grenade_asset_demand.v1":
        rows = document.get("rows") or []
        kind = "grenade_asset_demand"
    else:
        raise ValueError(
            "requirements document must be aio.cmx2.d38-typed-bindings.v1, "
            "aio.cmx2.d38-typed-dependencies.v1 or aio.grenade_asset_demand.v1, "
            f"got {schema!r}")
    entries = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ValueError(f"requirements grenade row {index} is not an object")
        if kind == "grenade_asset_demand":
            if row.get("asset_status") == SENTINEL_STATUS:
                continue
            source_id = row.get("source_id")
            if type(source_id) is not int:
                raise ValueError(
                    f"asset-demand Grenade row {index} has no integer source_id")
            demand = row.get("demand") or {}
            entries.append({
                "source_grenade_id": source_id,
                "request_id": None,
                "template_id": None,
                "d38_id": None,
                "slot_index": None,
                "nominal_count_i16": None,
                "demand_request_ids": list(demand.get("request_ids") or []),
                "demand_template_ids": list(demand.get("template_ids") or []),
                "demand_d38_ids": list(demand.get("d38_ids") or []),
            })
            continue
        source_id = row.get("source_grenade_row_id")
        if type(source_id) is not int:
            raise ValueError(f"requirements grenade row {index} has no integer source_grenade_row_id")
        nominal = row.get("source_nominal_count_i16")
        if type(nominal) is int and nominal < 1:
            # The native consumer tests the scaled count before it reads the row
            # id, so a below-1 slot is inactive and is not a demand for assets.
            continue
        owner = row.get("owner") or {}
        entries.append({
            "source_grenade_id": source_id,
            "request_id": row.get("request_id"),
            "template_id": owner.get("template_id"),
            "d38_id": owner.get("d38_id"),
            "slot_index": row.get("slot_index"),
            "nominal_count_i16": row.get("source_nominal_count_i16"),
        })
    return kind, entries


def _sentinel_evidence(row: dict[str, Any], crosswalk_entry: dict[str, Any] | None) -> dict[str, Any] | None:
    """Row 0 is the zero/sentinel record only when the bytes themselves say so."""
    raw_hex = row.get("row_raw_hex")
    if not isinstance(raw_hex, str):
        return None
    raw = bytes.fromhex(raw_hex)
    all_zero = len(raw) == ROW_STRIDE and not any(raw)
    prefix = row.get("row_prefix_index")
    save_key = (row.get("save_key") or {}).get("value")
    status = (crosswalk_entry or {}).get("mapping_status")
    if all_zero and prefix == 0 and save_key == 0 and status == "sentinel":
        return {
            "row_raw_all_zero": True,
            "row_prefix_index": prefix,
            "save_key": save_key,
            "crosswalk_mapping_status": status,
            "native_rule": ("the native consumer tests the scaled count first; a below-1 value "
                            "breaks the pair loop before the row id is read, and a positive count "
                            "keeps the id as a reference to this sentinel row, never a real grenade "
                            "(source_d38_typed_dependencies GRENADE_COUNT_SCALE_EVIDENCE)"),
        }
    return None


def materialize(manifest_path: Path, catalog_path: Path, crosswalk_path: Path,
                output_dir: Path, *, requirements_path: Path | None = None,
                requirements_paths: list[Path] | None = None,
                source_ids: list[int] | None = None,
                tag_context: Path | None = None, force: bool = False) -> dict[str, Any]:
    """Export the demanded Grenade source assets and their binding document."""
    catalog = read_json(catalog_path)
    if catalog.get("schema") != "aio.grenade_catalog.v1" or catalog.get("source_title") != "CMBS":
        raise ValueError("expected the captured CMBS Grenade catalog")
    crosswalk = read_json(crosswalk_path)
    if (crosswalk.get("schema") != "aio.grenade_crosswalk.v1"
            or crosswalk.get("source_title") != "CMBS"
            or crosswalk.get("target_host") != "CMSF2"):
        raise ValueError("expected the CMBS -> CMSF2 Grenade crosswalk")
    manifest = read_json(manifest_path)
    if manifest.get("schema") != "cmx2-aio-resource-manifest/v1" or manifest.get("source_title") != "CMBS":
        raise ValueError("expected the native-source CMBS resource manifest")

    demand_rows: list[dict[str, Any]] = []
    requirements_record = None
    requirements_kind = None
    empty_demand = False
    # Every demand document of this run is one demand: the personnel D38 slots
    # and the vehicle class-5 pool rows name different source Grenade rows of
    # the same table, so neither may replace the other.  Each document is
    # parsed and validated on its own; a document that parses but carries no
    # active slot contributes nothing instead of clearing another document's
    # demand.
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
        record = {**_input_record(document_path), "schema": kind}
        if requirements_record is None:
            requirements_record = record
        else:
            requirements_record = {
                **requirements_record,
                "additional_documents": list(requirements_record.get(
                    "additional_documents") or []) + [record],
            }
    for source_id in source_ids or []:
        if type(source_id) is not int:
            raise ValueError(f"source id must be an integer, got {source_id!r}")
        demand_rows.append({"source_grenade_id": source_id, "source": "cli"})
        empty_demand = False
    if not demand_rows and not empty_demand:
        raise ValueError(
            "no Grenade demand: pass --source-id or a typed D38 requirements document with active "
            "grenade row requests; refusing to export samples")
    demand_by_id: dict[int, dict[str, Any]] = {}
    for item in demand_rows:
        source_id = item["source_grenade_id"]
        bucket = demand_by_id.setdefault(source_id, {"request_ids": [], "template_ids": [],
                                                     "d38_ids": [], "slot_indices": [],
                                                     "nominal_counts": []})
        if item.get("request_id") is not None:
            bucket["request_ids"].append(item["request_id"])
            bucket["template_ids"].append(item.get("template_id"))
            bucket["d38_ids"].append(item.get("d38_id"))
            bucket["slot_indices"].append(item.get("slot_index"))
            bucket["nominal_counts"].append(item.get("nominal_count_i16"))
    demand_ids = sorted(demand_by_id)

    rows_by_id = {int(row["source_id"]): row for row in catalog.get("rows", [])}
    crosswalk_by_id = {int(entry["source_id"]): entry for entry in crosswalk.get("entries", [])}
    unknown = [source_id for source_id in demand_ids if source_id not in rows_by_id]
    if unknown:
        raise ValueError(
            "demanded Grenade source rows are absent from the captured catalog: "
            + ", ".join(str(value) for value in unknown))

    if empty_demand:
        # No row is demanded, so no source archive is opened and no file is
        # selected; the documents below state the valid empty result.
        entries: dict[str, list[dict[str, Any]]] = {}
        toc_cache: dict[str, list[dict[str, Any]]] = {}
    else:
        entries, toc_cache = _index_manifest_archives(manifest)
    native_mode = tag_context is not None
    native_tags = None
    selection_catalog: dict[str, dict[str, Any]] = {}
    if native_mode:
        from resolve_cmbs_asset_variants import load_tag_context, resolve_native_asset_variant
        native_tags = load_tag_context(tag_context)
        flat_entries = [entry for matches in entries.values() for entry in matches]

        def native_lookup(request: str) -> dict[str, Any]:
            cached = selection_catalog.get(request)
            if cached is not None:
                return cached
            try:
                resolution = resolve_native_asset_variant(request, flat_entries, native_tags)
            except (TypeError, ValueError) as exc:
                resolution = {
                    "requested_filename": request, "resolved_filename": request,
                    "status": "NATIVE_SELECTION_ERROR", "evidence": "UNKNOWN",
                    "source_matches": [],
                    "native_filename_selection": {"used_default": None,
                                                  "reason": f"native selection error: {exc}",
                                                  "candidate_keys": []},
                }
            selection_catalog[request] = resolution
            return resolution
    else:
        def native_lookup(request: str) -> dict[str, Any]:
            return _selection(request, entries)

    if output_dir.exists() and not force:
        raise ValueError(f"choose a new isolated output directory (or use --force): {output_dir}")

    models: dict[str, dict[str, Any]] = {}
    stem_plans: dict[str, dict[str, Any]] = {}
    bindings: list[dict[str, Any]] = []
    sentinel_bindings: list[dict[str, Any]] = []
    failures: list[str] = []
    plan_users: dict[str, set[int]] = {}

    def plan_model(source_filename: str, role: str, lod_index: int | None) -> dict[str, Any]:
        key = source_filename.casefold()
        existing = models.get(key)
        if existing is not None:
            return existing
        selection = native_lookup(source_filename)
        match = selection.get("selected_source_match")
        if not match:
            raise ValueError(
                f"required Grenade model {source_filename!r} has no selected source archive entry "
                f"(status {selection.get('status')}, exact TOC matches "
                f"{len(entries.get(source_filename.casefold(), []))})")
        if not MODEL_NAME.fullmatch(source_filename):
            raise ValueError(f"unsafe Grenade model filename: {source_filename!r}")
        payload = exact_entry_bytes(match, toc_cache)
        report = parse(payload, "CMBS", CMBS_RIGID_PROFILE, match)
        contexts = analyze_material_contexts(payload, match, report)
        component_fields: dict[str, dict[str, Any]] = {}
        for component in contexts["components"]:
            for field in component["material_fields"]:
                component_fields[field["field_path"]] = {
                    "record_index": component["record_index"],
                    "component_tag": component.get("component_tag"),
                    "serialized_base_label": component.get("serialized_base_label"),
                    "geometry": component.get("geometry"),
                    "incoming_selector": "UNKNOWN",
                    "active_component_claimed": False,
                }
        fields = [item for item in report["native_string_fields"]
                  if STRING_FIELD.fullmatch(str(item.get("field_path", ""))) and item.get("native_value_display")]
        materials = sorted({item["native_value_display"] for item in fields}, key=str.casefold)
        field_refs_by_material: dict[str, list[dict[str, Any]]] = {}
        for item in fields:
            provenance = component_fields.get(item["field_path"]) or {
                "record_index": None, "component_tag": None, "serialized_base_label": None,
                "geometry": None, "incoming_selector": "UNKNOWN",
                "active_component_claimed": False}
            field_refs_by_material.setdefault(item["native_value_display"], []).append({
                "field_path": item["field_path"],
                "length_prefix_offset": item["length_prefix_offset"],
                "stream_bytes_offset": item["stream_bytes_offset"],
                "declared_byte_length": item["declared_byte_length"],
                **provenance})
        material_rows: list[dict[str, Any]] = []
        dependency_rows: list[dict[str, Any]] = []
        gap_rows: list[dict[str, Any]] = []
        texture_requests: set[str] = set()
        # The projected dependency rows never carry the archive match; keep the
        # exact selected entries beside the record so the copy step uses the
        # same selection the parse and the report describe.
        texture_selections: dict[str, dict[str, Any]] = {}
        for material in materials:
            try:
                safe_material_target(material)
            except ValueError as exc:
                raise ValueError(
                    f"material token {material!r} in {source_filename} cannot be namespaced: {exc}; "
                    "refusing to export an unnamespaced token") from exc
            field_refs = field_refs_by_material[material]
            probed_roles: dict[str, str] = {}

            def record_role(request: str, role: str, _sink=probed_roles) -> None:
                _sink.setdefault(request, role)

            dependencies, missing = _bitmap_candidates(
                material, entries, lambda name: None,
                selection_lookup=native_lookup, role_sink=record_role)
            selected_requests = {row["requested_filename"] for row in dependencies}
            probes = []
            for request, native_role in probed_roles.items():
                selected = request in selected_requests
                probe = {
                    "requested_filename": request,
                    "native_role": native_role,
                    "exact_toc_name_matches": len(entries.get(request.casefold(), [])),
                    "selected": selected,
                }
                if not selected:
                    probe["selection_status"] = native_lookup(request).get("status")
                probes.append(probe)
            status = MATERIALIZED_STATUS
            native_gap_class = None
            pack_blocking = False
            target_bitmap = PREFIX + material + ".bmp"
            if missing:
                requests = [material + ".bmp", material + " 1.bmp"]
                counts = {request: len(entries.get(request.casefold(), [])) for request in requests}
                gap = {
                    "material": material,
                    "component_consumption": _gap_consumption(field_refs),
                    "source_asset_state": _gap_source_asset_state({"exact_toc_name_matches": counts}),
                    "absence_probe": ("NATIVE_SELECTOR_EXPLICIT_TAG_CONTEXT"
                                      if native_mode else "EXACT_TOC_NAMES_ONLY"),
                    "requests_tried": requests,
                    "exact_toc_name_matches": counts,
                    "native_candidate_chain": (
                        "FUN_006409A0 @0x006409A0 tests base.bmp at index 0 and base 1.bmp only "
                        "when base.bmp is absent; higher numbered probes are not reached after an "
                        "index-0 miss"),
                    "native_absence_effect": (
                        "FUN_00640A70 reaches FUN_00611860 without an existence test; a failed "
                        "bitmap open becomes the engine's 2x2 opaque-black default image, so the "
                        "model and material continue and no substitute is written"),
                    "source_mdr_fields": field_refs,
                }
                gap_row = _material_gap_row(gap, materialized=True)
                gap_rows.append(gap_row)
                status = gap_row["native_gap_class"]
                native_gap_class = gap_row["native_gap_class"]
                pack_blocking = bool(gap_row["pack_blocking"])
                if pack_blocking:
                    failures.append(
                        f"source Grenade row stem {source_filename}: required material {material!r} is "
                        f"{gap_row['source_asset_state']} and cannot be resolved")
            material_rows.append({
                "source_token": material,
                "target_token": PREFIX + material,
                "target_bitmap": target_bitmap,
                "target_bitmap_present": not missing,
                "status": status,
                "native_gap_class": native_gap_class,
                "pack_blocking": pack_blocking,
                "bitmap_files": sorted(PREFIX + row["requested_filename"] for row in dependencies),
                "probes": probes,
                "source_fields": field_refs,
            })
            for dependency in dependencies:
                texture_requests.add(dependency["requested_filename"])
                texture_selections[dependency["requested_filename"]] = dependency["selected_source_match"]
                dependency_rows.append({
                    "material": material,
                    "role": dependency["role"],
                    "requested_filename": dependency["requested_filename"],
                    "source_filename": dependency["source_filename"],
                    "selection_status": dependency.get("status"),
                    "archive_selection": dependency.get("archive_selection"),
                    "source_package": _package_provenance(dependency.get("selected_source_match")),
                })
        preserved: list[dict[str, Any]] = []
        if fields:
            rewritten, mappings, summary = rewrite_material_strings(
                payload, source_filename, match, CMBS_RIGID_PROFILE,
                report=report, preserved=preserved)
        else:
            rewritten, mappings = payload, []
            summary = {"target_size": len(payload), "record_count": report["outer_record_count"],
                       "rigid_string_1_fields_rewritten": 0,
                       "rigid_string_1_fields_preserved": 0}
        if preserved:
            raise ValueError(f"preserved material tokens are not permitted for {source_filename}: {preserved!r}")
        reparsed = parse(rewritten, "CMBS", CMBS_RIGID_PROFILE, match)
        actual_tokens = sorted({
            item["native_value_display"] for item in reparsed["native_string_fields"]
            if STRING_FIELD.fullmatch(str(item.get("field_path", "")))
            and item.get("native_value_display")})
        expected_tokens = sorted({PREFIX + material for material in materials})
        if actual_tokens != expected_tokens:
            raise ValueError(
                f"rewritten material tokens do not match the namespaced set for {source_filename}: "
                f"{actual_tokens!r} != {expected_tokens!r}")
        target_filename = PREFIX + source_filename
        record = {
            "source_filename": source_filename,
            "role": role,
            "lod_index": lod_index,
            "target_filename": target_filename,
            "target_path": "models/" + target_filename,
            "source_size": len(payload),
            "source_sha256": _sha256_bytes(payload),
            "target_size": len(rewritten),
            "target_sha256": _sha256_bytes(rewritten),
            "source_package": _package_provenance(match),
            "native_model_selection": (_model_native_selection(selection) if native_mode else None),
            "outer_record_count": report["outer_record_count"],
            "consumed_through_offset": report["read_trace"][-1]["end_offset"],
            "profile": CMBS_RIGID_PROFILE,
            "native_rigid_parse_complete": True,
            "source_materials": materials,
            "materials": material_rows,
            "bitmap_dependencies": dependency_rows,
            "missing_material_rows": gap_rows,
            "string_mappings": mappings,
            "parse_and_rewrite": summary,
            "texture_requests": sorted(texture_requests),
            "_texture_selections": texture_selections,
            "rewritten": rewritten,
        }
        models[key] = record
        return record

    for source_id in demand_ids:
        row = rows_by_id[source_id]
        crosswalk_entry = crosswalk_by_id.get(source_id)
        sentinel = _sentinel_evidence(row, crosswalk_entry)
        if sentinel is not None:
            sentinel_bindings.append({
                "source_title": "CMBS",
                "source_grenade_id": source_id,
                "asset_status": SENTINEL_STATUS,
                "source_model_stem": None,
                "target_model_token": None,
                "model_files": [],
                "materials": [],
                "textures": [],
                "crosswalk": {
                    "mapping_status": (crosswalk_entry or {}).get("mapping_status"),
                    "host_id": (crosswalk_entry or {}).get("host_id"),
                },
                "demand": _demand_summary(demand_by_id[source_id]),
                "evidence": sentinel,
                "runtime_ready": False,
            })
            continue
        stem = str(row.get("name") or "")
        if not stem:
            failures.append(f"source Grenade row {source_id} has no resolved name")
            continue
        stem_key = stem.casefold()
        plan = stem_plans.get(stem_key)
        if plan is None:
            plan = {"stem": stem, "base_key": None, "lod_keys": [], "lod_termination": None}
            try:
                base_name = stem + ".mdr"
                base_record = plan_model(base_name, "base", None)
                plan["base_key"] = base_name.casefold()
                probe_index = 1
                while True:
                    lod_name = f"{stem}-lod-{probe_index}.mdr"
                    selection = native_lookup(lod_name)
                    if not selection.get("selected_source_match"):
                        plan["lod_termination"] = {
                            "probed_filename": lod_name,
                            "exact_toc_name_matches": len(entries.get(lod_name.casefold(), [])),
                            "selection_status": selection.get("status"),
                            "rule": ("FUN_006393E0 probes successive -lod-N names and stops at the "
                                     "first miss; a later index is never reached"),
                        }
                        break
                    plan_model(lod_name, f"lod_{probe_index}", probe_index)
                    plan["lod_keys"].append(lod_name.casefold())
                    probe_index += 1
            except (NativeReadError, ValueError) as exc:
                failures.append(f"source Grenade row {source_id} stem {stem!r}: {exc}")
                continue
            stem_plans[stem_key] = plan
        base_record = models[plan["base_key"]]
        lod_records = [models[key] for key in plan["lod_keys"]]
        model_records = [base_record, *lod_records]
        for record in model_records:
            plan_users.setdefault(record["source_filename"].casefold(), set()).add(source_id)
        textures = set()
        for record in model_records:
            for dependency in record["bitmap_dependencies"]:
                textures.add(PREFIX + dependency["requested_filename"])
        binding = {
            "source_title": "CMBS",
            "source_grenade_id": source_id,
            "source_save_key": row["save_key"]["value"],
            "source_class_id": row["known_fields"]["spawn_class_value"]["value"],
            "source_row_address": row["row_address"],
            "source_row_sha256": _sha256_bytes(bytes.fromhex(row["row_raw_hex"])),
            "source_name_index": row["known_fields"]["name_index"]["value"],
            "source_model_stem": stem,
            "stem_resolution": {
                "rule": "the resolved row Name text is the native model stem; <stem>.mdr and <stem>-lod-N.mdr",
                "exact_toc_base_matches": len(entries.get((stem + ".mdr").casefold(), [])),
                "alias_or_dehyphenation_used": False,
                "evidence": "analysis/porting_wave20_grenade_name_resolver.md",
            },
            "target_model_token": PREFIX + stem,
            "model_files": [{
                "role": record["role"],
                "lod_index": record["lod_index"],
                "source_filename": record["source_filename"],
                "target_filename": record["target_filename"],
                "target_path": record["target_path"],
                "target_size": record["target_size"],
                "source_package": record["source_package"],
            } for record in model_records],
            "runtime_lod_count": len(lod_records),
            "lod_probe_termination": plan["lod_termination"],
            "materials": [{
                "source_token": material["source_token"],
                "target_token": material["target_token"],
                "target_bitmap": material["target_bitmap"],
                "target_bitmap_present": material["target_bitmap_present"],
                "status": material["status"],
                "pack_blocking": material["pack_blocking"],
            } for material in base_record["materials"]],
            "textures": sorted(textures),
            "crosswalk": {
                "mapping_status": (crosswalk_entry or {}).get("mapping_status"),
                "host_id": (crosswalk_entry or {}).get("host_id"),
                "record_match_status": (crosswalk_entry or {}).get("record_match_status"),
                "class_dependency_kind": ((crosswalk_entry or {}).get("class_dependency") or {}).get("kind"),
                "scope": "existing record crosswalk identity only; it does not allocate a host row",
            },
            "host_consumption": ({
                "status": "HOST_NATIVE_ROW_UNCHANGED",
                "host_row_index": (crosswalk_entry or {}).get("host_id"),
                "resolver_text": stem,
                "note": ("the existing host row already names this stem, so its own native assets are "
                         "used; the namespaced copy is source evidence and is not wired to that row"),
            } if (crosswalk_entry or {}).get("mapping_status") == "mapped" else {
                "status": "REQUIRES_APPENDED_HOST_ROW",
                "host_row_index": None,
                "resolver_text": PREFIX + stem,
                "note": ("no host row exists yet; the appended-row name resolver must return the "
                         "namespaced token above for the model/LOD/texture requests to reach these files"),
            }),
            "demand": _demand_summary(demand_by_id[source_id]),
            "asset_status": MATERIALIZED_STATUS,
            "runtime_ready": False,
            "host_resolver_requirement": NAMESPACING["resolver_requirement"],
        }
        bindings.append(binding)

    if failures:
        raise ValueError("refusing to write: " + " | ".join(failures))

    # Texture collection happens once per target name; several source rows can
    # share one stem, so owners are aggregated instead of duplicating files.
    output_dir.mkdir(parents=True, exist_ok=True)
    textures: dict[str, dict[str, Any]] = {}

    def collect_texture(request_name: str, selected: dict[str, Any], role: str) -> dict[str, Any]:
        target_name = PREFIX + request_name
        key = target_name.casefold()
        existing = textures.get(key)
        if existing is not None:
            identity = ("archive_path", "offset", "size", "virtual_path", "filename")
            if any(existing["source_package"].get(field) != selected.get(field) for field in identity):
                raise TextureTargetCollision(
                    f"texture target collision for {target_name!r}: "
                    f"{existing['source_package'].get('archive_path')}::"
                    f"{existing['source_package'].get('virtual_path')} vs "
                    f"{selected.get('archive_path')}::{selected.get('virtual_path')}")
            return existing
        relative = "textures/" + target_name
        target = output_dir / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        written = copy_entry_to(selected, target, toc_cache)
        row = {
            "requested_filename": request_name,
            "source_filename": str(selected.get("filename", "")),
            "source_role": role,
            "target_filename": target_name,
            "target_path": relative,
            "size_bytes": written,
            "source_package": _package_provenance(selected),
            "source_grenade_ids": [],
        }
        if native_mode:
            row["native_tag_context"] = list(native_tags or [])
        textures[key] = row
        return row

    model_list = sorted(models.values(), key=lambda record: record["source_filename"].casefold())
    for record in model_list:
        target = output_dir / record["target_path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(record["rewritten"])
        for dependency in record["bitmap_dependencies"]:
            selected = record["_texture_selections"][dependency["requested_filename"]]
            texture = collect_texture(dependency["requested_filename"], selected, dependency["role"])
            texture["source_grenade_ids"] = sorted(
                set(texture["source_grenade_ids"]) | plan_users.get(record["source_filename"].casefold(), set()))

    # Verification: re-read every written file and re-parse the MDR from disk.
    verification_models = []
    verification_failures: list[str] = []
    for record in model_list:
        target = output_dir / record["target_path"]
        data = target.read_bytes()
        if data != record["rewritten"] or _sha256_bytes(data) != record["target_sha256"]:
            verification_failures.append(f"{record['target_path']}: written bytes differ from the planned export")
        report = parse(data, "CMBS", CMBS_RIGID_PROFILE, record["source_package"])
        tokens = sorted({
            item["native_value_display"] for item in report["native_string_fields"]
            if STRING_FIELD.fullmatch(str(item.get("field_path", ""))) and item.get("native_value_display")})
        material_by_token = {material["target_token"]: material for material in record["materials"]}
        resolved = []
        for token in tokens:
            material = material_by_token.get(token)
            if material is None:
                verification_failures.append(
                    f"{record['target_path']}: token {token!r} has no material row")
                continue
            bitmap = output_dir / "textures" / (token + ".bmp")
            if material["status"] == MATERIALIZED_STATUS:
                if not bitmap.is_file():
                    verification_failures.append(
                        f"{record['target_path']}: token {token!r} has no exported texture {bitmap.name}")
                    resolved.append({"token": token, "texture": bitmap.name, "exists": False})
                else:
                    resolved.append({"token": token, "texture": bitmap.name, "exists": True})
            else:
                resolved.append({"token": token, "texture": None,
                                 "native_gap_class": material["native_gap_class"],
                                 "native_default_image": True})
        verification_models.append({
            "target_path": record["target_path"],
            "tokens": tokens,
            "resolved": resolved,
            "status": "VERIFIED" if not any(item.get("exists") is False for item in resolved) else "FAILED",
        })
    verification_textures = []
    for row in textures.values():
        path = output_dir / row["target_path"]
        source_size = int(row["source_package"]["size"])
        exists = path.is_file()
        written = path.stat().st_size if exists else None
        if not exists or written != source_size:
            verification_failures.append(
                f"{row['target_path']}: size {written} does not match source size {source_size}")
        verification_textures.append({
            "target_path": row["target_path"],
            "size_bytes": written,
            "source_size": source_size,
            "sha256": _sha256_file(path) if exists else None,
            "exists": exists,
        })
    verification = {
        "schema": VERIFICATION_SCHEMA,
        "method": ("every written MDR is re-read from disk, re-parsed with the CMBS rigid profile and "
                   "its rigid.string_1 tokens are matched to the material rows; a MATERIALIZED token "
                   "must have its texture file in this run's output, while a published "
                   "SOURCE_ABSENT_NATIVE_DEFAULT_IMAGE token keeps the verified native default-image "
                   "state and has no file by design"),
        "models": verification_models,
        "textures": verification_textures,
        "failures": verification_failures,
        "status": ("FAILED" if verification_failures else
                   "VERIFIED_EMPTY_DEMAND" if empty_demand else
                   "VERIFIED_EXPORTED_FILES"),
        "empty_demand": empty_demand,
    }
    if verification_failures:
        raise ValueError("export verification failed: " + " | ".join(verification_failures))

    inputs = {
        "catalog": {**_input_record(catalog_path), "schema": catalog.get("schema"),
                    "source_version": catalog.get("source_version")},
        "crosswalk": {**_input_record(crosswalk_path), "schema": crosswalk.get("schema")},
        "manifest": {**_input_record(manifest_path), "schema": manifest.get("schema")},
        "requirements": requirements_record,
    }
    demand_block = {
        "source": ("typed D38 requirements" if requirements_record else "explicit --source-id"),
        "requirements_kind": ("+".join(requirement_kinds) if requirement_kinds
                              else requirements_kind),
        "requirements_kinds": requirement_kinds,
        "source_grenade_ids": demand_ids,
        "request_counts": {str(source_id): len(demand_by_id[source_id]["request_ids"])
                           for source_id in demand_ids},
        "scope": ("exactly the caller-supplied ids; a parsable demand document with zero active "
                  "slots is a valid empty result, while an absent demand is still refused instead "
                  "of falling back to samples"),
        "empty_demand": empty_demand,
    }
    material_gap_summary = {
        "models_with_source_absent_materials": sorted(
            record["source_filename"] for record in model_list
            if (record.get("missing_material_rows") or [])),
        "models_with_blocking_material_gaps": [],
        "scope": ("required index-0 misses; present-but-unselected or unknown material states "
                  "refuse the run before any file is written"),
    }
    assets_document = {
        "schema": ASSETS_SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "producer": "materialize_cmbs_grenade_assets.py",
        "inputs": inputs,
        "demand": demand_block,
        "namespacing": NAMESPACING,
        "native_asset_chain": NATIVE_CHAIN_EVIDENCE,
        "models": [{key: value for key, value in record.items()
                    if key not in ("rewritten", "_texture_selections")}
                   for record in model_list],
        "textures": list(textures.values()),
        "material_gap_summary": material_gap_summary,
        "native_material_absence_policy": NATIVE_MATERIAL_ABSENCE_POLICY,
        "verification": verification,
        "runtime_ready": False,
        "host_rendering_verified": False,
        "scope": ("CMBS Grenade source models/LODs/material bitmaps for the demanded source rows "
                  "only; files are namespaced offline source copies, not host-adapted geometry, "
                  "and no equipment, throwing, rendering or save/load state is asserted"),
        "remaining": [
            "host Grenade row allocation, save key and name-resolver hooks are not implemented here "
            "(they are the CPP owner's scope); this run allocates no host identity",
            "pack wiring must consume source_target_mapping.json; the pack builder is not modified here",
            "host rendering, equipment assembly, throwing and save/load remain unverified",
        ],
    }
    mapping_models = []
    for record in model_list:
        source_ids = sorted(plan_users.get(record["source_filename"].casefold(), set()))
        mapping_models.append({
            "source_filename": record["source_filename"],
            "target_filename": record["target_filename"],
            "target_path": record["target_path"],
            "source_archive_path": record["source_package"]["archive_path"],
            "source_virtual_path": record["source_package"]["virtual_path"],
            "source_offset": record["source_package"]["offset"],
            "source_size": record["source_package"]["size"],
            "source_grenade_ids": source_ids,
            "runtime_lod_index": record["lod_index"],
            "string_mappings": record["string_mappings"],
            "target_size": record["target_size"],
            "target_sha256": record["target_sha256"],
        })
    mapping_textures = []
    for row in textures.values():
        mapping_textures.append({
            "source_filename": row["source_filename"],
            "requested_filename": row["requested_filename"],
            "source_role": row["source_role"],
            "target_filename": row["target_filename"],
            "target_path": row["target_path"],
            "source_archive_path": row["source_package"]["archive_path"],
            "source_virtual_path": row["source_package"]["virtual_path"],
            "source_offset": row["source_package"]["offset"],
            "source_size": row["source_package"]["size"],
            "source_grenade_ids": row["source_grenade_ids"],
        })
    mapping_document = {
        "schema": MAPPING_SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "producer": "materialize_cmbs_grenade_assets.py",
        "models": mapping_models,
        "textures": sorted(mapping_textures, key=lambda row: row["target_filename"].casefold()),
        "bindings_ref": BINDING_FILENAME,
        "runtime_ready": False,
    }
    all_bindings = sorted(bindings + sentinel_bindings, key=lambda row: row["source_grenade_id"])
    bindings_document = {
        "schema": BINDING_SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "producer": "materialize_cmbs_grenade_assets.py",
        "inputs": inputs,
        "demand": demand_block,
        "namespacing": NAMESPACING,
        "native_asset_chain": NATIVE_CHAIN_EVIDENCE,
        "bindings": all_bindings,
        "model_index": {record["target_filename"]: {
            "target_path": record["target_path"],
            "role": record["role"],
            "lod_index": record["lod_index"],
            "source_package": record["source_package"],
            "target_size": record["target_size"],
            "target_sha256": record["target_sha256"],
            "materials": [{
                "source_token": material["source_token"],
                "target_token": material["target_token"],
                "target_bitmap": material["target_bitmap"],
                "status": material["status"],
            } for material in record["materials"]],
        } for record in model_list},
        "texture_index": {row["target_filename"]: {
            "target_path": row["target_path"],
            "size_bytes": row["size_bytes"],
            "source_grenade_ids": row["source_grenade_ids"],
            "source_package": row["source_package"],
        } for row in textures.values()},
        "verification": {
            "schema": verification["schema"],
            "status": verification["status"],
            "model_count": len(verification["models"]),
            "texture_count": len(verification["textures"]),
            "detail": ASSETS_FILENAME + "#verification",
        },
        "runtime_ready": False,
        "host_rendering_verified": False,
        "scope": assets_document["scope"],
        "remaining": assets_document["remaining"],
    }
    for name, document in ((BINDING_FILENAME, bindings_document),
                            (ASSETS_FILENAME, assets_document),
                            (MAPPING_FILENAME, mapping_document)):
        with (output_dir / name).open("w", encoding="utf-8") as stream:
            json.dump(document, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
    return {
        "schema": BINDING_SCHEMA,
        "output_dir": str(output_dir),
        "source_grenade_ids": demand_ids,
        "sentinel_ids": [row["source_grenade_id"] for row in sentinel_bindings],
        "model_count": len(model_list),
        "texture_count": len(textures),
        "binding_count": len(all_bindings),
        "verification_status": verification["status"],
        "asset_status_counts": dict(Counter(row["asset_status"] for row in all_bindings)),
    }


def _demand_summary(bucket: dict[str, Any]) -> dict[str, Any]:
    request_ids = [value for value in bucket["request_ids"] if value is not None]
    return {
        "request_count": len(request_ids),
        "request_ids": request_ids,
        "template_ids": sorted({value for value in bucket["template_ids"] if value is not None}),
        "d38_ids": sorted({value for value in bucket["d38_ids"] if value is not None}),
        "slot_indices": sorted({value for value in bucket["slot_indices"] if value is not None}),
        "nominal_counts_i16": sorted({value for value in bucket["nominal_counts"] if value is not None}),
    }


def verify_export(export_dir: Path) -> dict[str, Any]:
    """Re-check a finished export from its own files, without any archive access."""
    bindings_path = export_dir / BINDING_FILENAME
    document = read_json(bindings_path)
    if document.get("schema") != BINDING_SCHEMA:
        raise ValueError(f"unexpected bindings schema in {bindings_path}")
    failures: list[str] = []
    model_rows = []
    for row in document.get("bindings", []):
        for model in row.get("model_files") or []:
            path = export_dir / model["target_path"]
            if not path.is_file():
                failures.append(f"binding {row['source_grenade_id']}: missing {model['target_path']}")
                continue
            data = path.read_bytes()
            if len(data) != model["target_size"]:
                failures.append(f"{model['target_path']}: size {len(data)} != {model['target_size']}")
                continue
            try:
                report = parse(data, "CMBS", CMBS_RIGID_PROFILE, model["source_package"])
            except (NativeReadError, ValueError) as exc:
                failures.append(f"{model['target_path']}: re-parse failed: {exc}")
                continue
            tokens = sorted({
                item["native_value_display"] for item in report["native_string_fields"]
                if STRING_FIELD.fullmatch(str(item.get("field_path", "")))
                and item.get("native_value_display")})
            index = document.get("model_index", {}).get(model["target_filename"], {})
            expected = {material["target_token"] for material in index.get("materials", [])}
            if set(tokens) != expected:
                failures.append(f"{model['target_path']}: tokens {tokens!r} != {sorted(expected)!r}")
                continue
            for material in index.get("materials", []):
                if material["status"] == MATERIALIZED_STATUS:
                    bitmap = export_dir / "textures" / (material["target_token"] + ".bmp")
                    if not bitmap.is_file():
                        failures.append(
                            f"{model['target_path']}: missing texture {bitmap.name}")
            model_rows.append({"source_grenade_id": row["source_grenade_id"],
                               "target_path": model["target_path"],
                               "tokens": tokens})
    texture_rows = []
    for filename, row in (document.get("texture_index") or {}).items():
        path = export_dir / row["target_path"]
        exists = path.is_file()
        size = path.stat().st_size if exists else None
        if not exists or (row.get("size_bytes") is not None and size != row["size_bytes"]):
            failures.append(f"{row['target_path']}: missing or size {size} != {row.get('size_bytes')}")
        texture_rows.append({"target_filename": filename, "exists": exists, "size_bytes": size})
    empty_export = not document.get("bindings") and not document.get("texture_index")
    return {
        "schema": VERIFICATION_SCHEMA,
        "export_dir": str(export_dir),
        "bindings": len(document.get("bindings", [])),
        "models": model_rows,
        "textures": texture_rows,
        "failures": failures,
        "status": ("FAILED" if failures else
                   "VERIFIED_EMPTY_DEMAND" if empty_export else
                   "VERIFIED_EXPORTED_FILES"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG)
    parser.add_argument("--crosswalk", type=Path, default=DEFAULT_CROSSWALK)
    parser.add_argument("--requirements", type=Path, action="append", default=None,
                        help="typed D38 document; every active grenade request row is a "
                             "demand.  Repeatable: multiple consumers of the same Grenade "
                             "table (personnel D38 slots and vehicle class-5 pool rows) are "
                             "one merged demand, never one replacing the other")
    parser.add_argument("--source-id", type=int, action="append", default=None,
                        help="explicit source Grenade row id (repeatable)")
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--tag-context", type=Path, default=None,
                        help="explicit ordered active-tag snapshot for the native filename selector")
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--verify-bindings", type=Path, default=None,
                        help="re-check an existing export directory from its own files")
    args = parser.parse_args()

    if args.verify_bindings is not None:
        try:
            report = verify_export(args.verify_bindings)
        except (OSError, ValueError, NativeReadError) as exc:
            print(json.dumps({"status": "REFUSED", "export_dir": str(args.verify_bindings),
                              "reason": str(exc)}, ensure_ascii=False))
            return 2
        print(json.dumps(report, ensure_ascii=False))
        return 0 if report["status"] in ("VERIFIED_EXPORTED_FILES",
                                         "VERIFIED_EMPTY_DEMAND") else 1
    if args.output_dir is None:
        parser.error("--output-dir is required unless --verify-bindings is used")
    if args.requirements is None and not args.source_id:
        parser.error("provide --requirements or at least one --source-id; an absent demand is refused")
    try:
        result = materialize(args.manifest, args.catalog, args.crosswalk, args.output_dir,
                             requirements_paths=args.requirements,
                             source_ids=args.source_id,
                             tag_context=args.tag_context, force=args.force)
    except (OSError, ValueError, NativeReadError) as exc:
        print(json.dumps({"status": "REFUSED", "output_dir": str(args.output_dir),
                          "reason": str(exc)}, ensure_ascii=False))
        return 2
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
