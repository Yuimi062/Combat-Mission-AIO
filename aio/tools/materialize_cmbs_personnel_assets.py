#!/usr/bin/env python3
"""Materialize projection-backed CMBS personnel static-equipment assets.

Inputs are the exact descriptor resource names emitted by the Wave55 native
projection. The native loader's primary key is resource_name + ".mdr". MDR
material dependencies are read with the existing native MDR parser and the
existing bitmap candidate/archive-selection logic. Output is isolated under
aio/.tmp and remains runtime-unverified.

The descriptor/.mdr/.txt source rules are unaffected by ``--tag-context``: that
explicit ordered tag snapshot selects only the .bmp dependencies of each parsed
MDR. With a context the target file carries the logical MDR material request
name while the selected archive entry may be a differently named tagged
variant, and two different selected entries under one target are refused.
Without a context the previous behavior is kept: the target is named after the
selected archive entry. Neither mode selects a personnel profile, appearance
branch, numbered-variant winner or host identity.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIR))

from build_resource_manifest import index_archive  # noqa: E402
from materialize_cmbs_bmp2m_slice import (  # noqa: E402
    copy_entry_to,
    exact_entry_bytes,
    read_json,
    rewrite_material_strings,
    safe_material_target,
)
from materialize_cmbs_vehicle_assets import (  # noqa: E402
    TextureTargetCollision,
    _bitmap_candidates,
    _selection,
    _selection_summary,
)
from parse_mdr_native_strings import (  # noqa: E402
    CMBS_RIGID_PROFILE,
    NativeReadError,
    parse as parse_mdr,
)
from resolve_cmbs_asset_variants import (  # noqa: E402
    load_tag_context,
    resolve_native_asset_variant,
)


DEFAULT_PROJECTION = ROOT / "db/derived/infantry/cmbs_personnel_static_equipment_wave55.json"
DEFAULT_MANIFEST = ROOT / "db/derived/resource_manifests/cmbs_to_cmsf2.json"
PREFIX = "aio_cmbs_"
PRIMARY_SUFFIX = ".mdr"
FALLBACK_SUFFIX = ".txt"
ASSET_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ -]*\.(?:mdr|txt|bmp)\Z", re.IGNORECASE)

NATIVE_NAME_EVIDENCE = {
    "source_program": "/cmbs_unpacked.exe",
    "descriptor_loader": "FUN_00696640 @ 0x00696640",
    "primary_concat_helper": "FUN_00470D70 @ 0x00470D70",
    "primary_suffix_va": "0x00BAA6B8",
    "primary_suffix_hex": "2e6d6472",
    "primary_suffix": ".mdr",
    "fallback_loader": "FUN_00696C90 @ 0x00696C90",
    "fallback_concat_helper": "FUN_00470D70 @ 0x00470D70",
    "fallback_suffix_va": "0x00B99F5C",
    "fallback_suffix_hex": "2e747874",
    "fallback_suffix": ".txt",
    "capture": "analysis/porting_wave55_native_cmbs.json",
    "limits": [
        "FUN_00696640 constructs the primary name from the descriptor stem and .mdr.",
        "The .txt key is a conditional fallback candidate; native object/owner conditions choose the path, so this tool records it without claiming a runtime winner.",
        "The capture does not prove archive-file reads at the name-lookup helper; archive matches below are exact offline resource candidates.",
    ],
}


NATIVE_TAG_CONTEXT_SCOPE = (
    "explicit caller-supplied ordered tag context for personnel MDR .bmp filename "
    "selection only; not a personnel profile/appearance selector, not a live scene "
    "snapshot, not a runtime environment and not a host-ready asset claim"
)


def _load_object(path: Path, label: str) -> dict[str, Any]:
    value = read_json(path)
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a JSON object")
    return value


def _projection_resources(projection: dict[str, Any]) -> list[dict[str, Any]]:
    if (projection.get("schema") != "aio.cmx2.personnel-static-equipment-source-projection.wave55.v1"
            or projection.get("source_title") != "CMBS"
            or projection.get("runtime_ready") is not False):
        raise ValueError("expected the Wave55 CMBS source-only personnel equipment projection")
    descriptor_doc = projection.get("source_descriptors")
    if not isinstance(descriptor_doc, dict) or not isinstance(descriptor_doc.get("entries"), dict):
        raise ValueError("source descriptor capture is missing")
    descriptors = descriptor_doc["entries"]
    resources: dict[int, dict[str, Any]] = {}
    appearances = projection.get("source_appearance_rows")
    if not isinstance(appearances, list):
        raise ValueError("source appearance rows are missing")
    for appearance in appearances:
        if not isinstance(appearance, dict):
            raise ValueError("malformed source appearance row")
        for record in appearance.get("equipment_records", []):
            if not isinstance(record, dict):
                raise ValueError("malformed static-equipment record")
            if record.get("source_resource_status") != "RESOURCE_NAME_CAPTURED":
                continue
            descriptor_id = record.get("source_static_equipment_descriptor_id")
            if type(descriptor_id) is not int or descriptor_id <= 0:
                raise ValueError("captured resource has an invalid source descriptor ID")
            descriptor = descriptors.get(str(descriptor_id))
            if not isinstance(descriptor, dict):
                raise ValueError(f"source descriptor {descriptor_id} is not captured")
            stem = record.get("source_resource_name")
            if not isinstance(stem, str) or not stem or descriptor.get("resource_name") != stem:
                raise ValueError(f"descriptor {descriptor_id}: resource name disagrees with captured row")
            attachment_index = record.get("source_attachment_lookup_index")
            attachment_label = record.get("source_attachment_lookup_label")
            if type(attachment_index) is not int or attachment_index < 0:
                raise ValueError(f"descriptor {descriptor_id}: missing source attachment lookup index")
            if not isinstance(attachment_label, str) or not attachment_label:
                raise ValueError(f"descriptor {descriptor_id}: missing source attachment lookup label")
            if (descriptor.get("source_attachment_lookup_index") != attachment_index
                    or descriptor.get("source_attachment_lookup_label") != attachment_label):
                raise ValueError(f"descriptor {descriptor_id}: attachment label disagrees with descriptor projection")
            if attachment_index == 0 and attachment_label != stem:
                raise ValueError(f"descriptor {descriptor_id}: zero-prefix branch must retain descriptor name as attachment label")
            if attachment_index > 0 and not record.get("source_attachment_lookup_label_ref"):
                raise ValueError(f"descriptor {descriptor_id}: nonzero attachment label lacks lookup-table provenance")
            filename = record.get("primary_native_lookup_key")
            if filename is None:
                filename = record.get("primary_source_filename")
            if filename != stem + PRIMARY_SUFFIX:
                raise ValueError(f"descriptor {descriptor_id}: primary lookup key disagrees with native suffix evidence")
            fallback_key = record.get("fallback_native_lookup_key")
            if fallback_key is not None and fallback_key != stem + FALLBACK_SUFFIX:
                raise ValueError(f"descriptor {descriptor_id}: fallback lookup key disagrees with native suffix evidence")
            current = resources.get(descriptor_id)
            usage = {
                "source_appearance_result_id": appearance.get("source_appearance_result_id"),
                "source_equipment_slot": record.get("slot_index"),
                "source_record_address": record.get("source_address"),
                "source_record_ref": record.get("source_resource_ref"),
            }
            if current is None:
                resources[descriptor_id] = {
                    "source_static_equipment_descriptor_id": descriptor_id,
                    "source_resource_name": stem,
                    "source_attachment_lookup_index": attachment_index,
                    "source_attachment_lookup_label": attachment_label,
                    "source_attachment_lookup_label_source": record.get("source_attachment_lookup_label_source"),
                    "source_attachment_lookup_label_ref": record.get("source_attachment_lookup_label_ref"),
                    "source_attachment_lookup_label_semantics": record.get("source_attachment_lookup_label_semantics"),
                    "attachment_lookup_evidence": descriptor.get("attachment_lookup_evidence"),
                    "primary_source_filename": filename,
                    "fallback_native_lookup_key": fallback_key or stem + FALLBACK_SUFFIX,
                    "source_descriptor_ref": record.get("source_descriptor_ref"),
                    "source_resource_ref": record.get("source_resource_ref"),
                    "usages": [usage],
                }
            else:
                if (current["source_resource_name"] != stem
                        or current["source_attachment_lookup_index"] != attachment_index
                        or current["source_attachment_lookup_label"] != attachment_label):
                    raise ValueError(f"descriptor {descriptor_id}: inconsistent source name/attachment label")
                if current["primary_source_filename"] != filename:
                    raise ValueError(f"descriptor {descriptor_id}: inconsistent primary lookup keys")
                current["usages"].append(usage)
    return [resources[key] for key in sorted(resources)]


def _archive_entries(manifest: dict[str, Any]) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
    if manifest.get("schema") != "cmx2-aio-resource-manifest/v1" or manifest.get("source_title") != "CMBS":
        raise ValueError("expected the indexed CMBS source resource manifest")
    entries: dict[str, list[dict[str, Any]]] = defaultdict(list)
    indexed: list[dict[str, Any]] = []
    seen: set[str] = set()
    for archive_info in manifest.get("archives_indexed", []):
        if not isinstance(archive_info, dict):
            raise ValueError("malformed source archive manifest entry")
        archive_path = Path(str(archive_info.get("archive_path", "")))
        if not archive_path.is_file():
            raise ValueError(f"manifest source archive is unavailable: {archive_path}")
        key = str(archive_path.resolve()).casefold()
        if key in seen:
            continue
        seen.add(key)
        archive = index_archive(archive_path)
        indexed.append({k: archive[k] for k in ("archive", "archive_path", "format_version", "entry_count", "toc_size")})
        for entry in archive["entries"]:
            entries[entry["filename"].casefold()].append({
                **entry,
                "archive": archive["archive"],
                "archive_path": archive["archive_path"],
                "archive_version": archive["format_version"],
            })
    if not indexed:
        raise ValueError("resource manifest contains no source archives")
    return dict(entries), indexed


def _select(filename: str, entries: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    return _selection(filename, entries)


def _target_basename(source_filename: str) -> str:
    if not ASSET_NAME.fullmatch(source_filename):
        raise ValueError(f"unsupported source asset filename: {source_filename!r}")
    target = PREFIX + source_filename
    if not ASSET_NAME.fullmatch(target):
        raise ValueError(f"unsafe target asset filename: {target!r}")
    return target


def _personnel_model_alias(descriptor_id: int) -> str:
    if type(descriptor_id) is not int or descriptor_id <= 0:
        raise ValueError(f"invalid personnel descriptor ID: {descriptor_id!r}")
    alias = f"{PREFIX}ps_{descriptor_id:04d}"
    if len(alias.encode("ascii")) > 32:
        raise ValueError(f"personnel model alias exceeds the 3Ch descriptor-name region: {alias!r}")
    return alias + PRIMARY_SUFFIX


def materialize_personnel_assets(projection_path: Path, manifest_path: Path,
                                 output_dir: Path,
                                 descriptor_ids: set[int] | None = None, *,
                                 tag_context: Path | None = None) -> dict[str, Any]:
    """Materialize personnel static-equipment MDRs and their bitmap dependencies.

    ``tag_context`` selects real tagged BMP variants for every logical material
    request of each parsed MDR. An explicit JSON array, including ``[]``, is a
    known tag snapshot and stays on the native path; only an absent
    ``tag_context`` keeps the previous exact-filename candidate behavior. The
    descriptor/.mdr/.txt source rules are the same in both modes.
    """
    projection = _load_object(projection_path, "projection")
    manifest = _load_object(manifest_path, "resource manifest")
    resources = _projection_resources(projection)
    if descriptor_ids is not None:
        available_ids = {row["source_static_equipment_descriptor_id"] for row in resources}
        missing_ids = sorted(descriptor_ids - available_ids)
        if missing_ids:
            raise ValueError(f"requested source descriptor IDs are not in the captured projection: {missing_ids}")
        resources = [row for row in resources if row["source_static_equipment_descriptor_id"] in descriptor_ids]
        if not resources:
            raise ValueError("descriptor selection produced no source assets")
    if output_dir.exists():
        raise ValueError(f"choose a new isolated output directory: {output_dir}")
    resolved_output = output_dir.resolve()
    if not resolved_output.is_relative_to((ROOT / ".tmp").resolve()):
        raise ValueError("personnel assets must be written under aio/.tmp")

    entries, indexed_archives = _archive_entries(manifest)
    available_entries = [entry for group in entries.values() for entry in group]
    native_mode = tag_context is not None
    native_tags = load_tag_context(tag_context) if native_mode else None
    selection_catalog: dict[str, dict[str, Any]] = {}

    if native_mode:
        def native_lookup(request: str) -> dict[str, Any]:
            """Resolve one logical BMP request in the explicit tag context.

            The exact request string is the cache key and is never case folded:
            the native lookup key is case-sensitive while only the physical
            Windows target name is not, so two requests differing in case must
            not collapse onto one cached selection. A resolver refusal stays a
            diagnosable unresolved request; it never falls back to the previous
            case-folded candidate collection.
            """
            cached = selection_catalog.get(request)
            if cached is not None:
                return cached
            try:
                resolution = resolve_native_asset_variant(
                    request, available_entries, native_tags)
            except (TypeError, ValueError) as exc:
                resolution = {
                    "requested_filename": request, "resolved_filename": request,
                    "status": "NATIVE_SELECTION_ERROR", "evidence": "UNKNOWN",
                    "source_matches": [],
                    "native_filename_selection": {
                        "used_default": None,
                        "reason": f"native selection error: {exc}",
                        "candidate_keys": [],
                    },
                }
            selection_catalog[request] = resolution
            return resolution

    output_dir.mkdir(parents=True)
    toc_cache: dict[str, list[dict[str, Any]]] = {}
    models: dict[str, dict[str, Any]] = {}
    textures: dict[str, dict[str, Any]] = {}
    unresolved: list[dict[str, Any]] = []
    fallback_candidates: list[dict[str, Any]] = []

    for resource in resources:
        descriptor_id = resource["source_static_equipment_descriptor_id"]
        filename = resource["primary_source_filename"]
        selection = _select(filename, entries)
        match = selection.get("selected_source_match")
        if not match:
            unresolved.append({
                **resource,
                "status": "PRIMARY_MDR_ARCHIVE_SELECTION_UNRESOLVED",
                "selection": selection,
            })
            continue

        # The .txt form is a separately captured native fallback key. It is
        # retained only as a conditional candidate; native owner/object state
        # decides whether that branch is taken.
        fallback_filename = resource["fallback_native_lookup_key"]
        fallback_selection = _select(fallback_filename, entries)
        fallback_match = fallback_selection.get("selected_source_match")
        if fallback_match:
            fallback_candidates.append({
                **resource,
                "source_filename": fallback_filename,
                "selection_status": "CONDITIONAL_NATIVE_FALLBACK_CANDIDATE",
                "selection": fallback_selection,
                "runtime_winner": False,
                "content_parse_status": "OPAQUE_NOT_PARSED",
            })
            relative = Path("fallback_txt") / _target_basename(fallback_filename)
            target_path = output_dir / relative
            target_path.parent.mkdir(parents=True, exist_ok=True)
            fallback_size = copy_entry_to(fallback_match, target_path, toc_cache)
            fallback_candidates[-1].update(target_path=relative.as_posix(), size_bytes=fallback_size,
                                           source_entry=fallback_match)

        payload = exact_entry_bytes(match, toc_cache)
        model_row: dict[str, Any] = {
            **resource,
            "source_entry": match,
            "source_size_bytes": len(payload),
            "target_resource_name": _personnel_model_alias(descriptor_id)[:-len(PRIMARY_SUFFIX)],
            "target_filename": _personnel_model_alias(descriptor_id),
            "target_resource_name_role": "short MDR asset alias only; never an attachment lookup label",
            "target_attachment_lookup_label": None,
            "target_attachment_lookup_binding_status": "UNKNOWN_NOT_EMITTED",
            "runtime_ready": False,
            "fallback_candidate_status": "CONDITIONAL_SELECTION_UNRESOLVED",
            "variant_selection_status": "STATIC_EQUIPMENT_VARIANT_NOT_SELECTED",
        }
        try:
            report = parse_mdr(payload, "CMBS", CMBS_RIGID_PROFILE, match)
            if (report.get("format_profile") != CMBS_RIGID_PROFILE
                    or not report.get("read_trace")
                    or int(report["read_trace"][-1]["end_offset"]) != len(payload)):
                raise NativeReadError("selected MDR did not satisfy the existing complete CMBS parser profile")
            fields = [item for item in report.get("native_string_fields", [])
                      if item.get("field_path", "").endswith(".rigid.string_1")
                      and item.get("native_value_display")]
            material_names = sorted({str(item["native_value_display"]) for item in fields}, key=str.casefold)
            model_row.update(
                native_mdr_parse_status="COMPLETE_EXISTING_CMBS_RIGID_PROFILE",
                native_record_count=report.get("outer_record_count"),
                native_consumed_offset=report["read_trace"][-1]["end_offset"],
                native_material_fields=[{
                    "field_path": item["field_path"],
                    "length_prefix_offset": item["length_prefix_offset"],
                    "stream_bytes_offset": item["stream_bytes_offset"],
                    "declared_byte_length": item["declared_byte_length"],
                    "material_name": item["native_value_display"],
                } for item in fields],
                native_material_names=material_names,
            )

            dependency_rows: list[dict[str, Any]] = []
            missing: list[str] = []
            model_requests: list[str] = []

            def record_variant(filename: str) -> None:
                # Only logical BMP requests reach this callback; the MDR name
                # itself is never a bitmap request.
                if filename not in model_requests:
                    model_requests.append(filename)

            for material in material_names:
                safe_material_target(material)
                candidates, absent = _bitmap_candidates(
                    material, entries, record_variant,
                    selection_lookup=native_lookup if native_mode else None)
                missing.extend(absent)
                dependency_rows.extend({"material": material, **candidate} for candidate in candidates)
            model_row["bitmap_dependencies"] = dependency_rows
            model_row["missing_native_bitmap_candidates"] = missing
            model_row["bitmap_selection_mode"] = (
                "native_tag_context" if native_mode
                else "collect_native_candidates_without_tag_context")
            if native_mode:
                model_row["native_bitmap_selections"] = [
                    _selection_summary(request, selection_catalog[request])
                    for request in model_requests if request in selection_catalog]
                unresolved_requests = [
                    _selection_summary(request, selection_catalog[request])
                    for request in model_requests
                    if not selection_catalog.get(request, {}).get("selected_source_match")]
                if unresolved_requests:
                    model_row["unresolved_bitmap_requests"] = unresolved_requests
            model_row["resource_variant_selection"] = (
                "EXPLICIT_TAG_CONTEXT_BMP_SELECTION" if native_mode
                else "BASE_NUMBERED_AND_COMPANION_RULE_ONLY; TAGGED_VARIANTS_NOT_SELECTED")
            if missing:
                model_row["status"] = "MDR_PARSED_BUT_REQUIRED_BITMAP_BASE_UNRESOLVED"
                unresolved.append({
                    "source_static_equipment_descriptor_id": descriptor_id,
                    "source_resource_name": resource["source_resource_name"],
                    "status": model_row["status"],
                    "missing_native_bitmap_candidates": missing,
                })
            else:
                if fields:
                    rewritten, string_mappings, rewrite_summary = rewrite_material_strings(
                        payload, filename, match, CMBS_RIGID_PROFILE)
                else:
                    rewritten, string_mappings = payload, []
                    rewrite_summary = {
                        "source_size": len(payload), "target_size": len(payload),
                        "record_count": report["outer_record_count"],
                        "rigid_string_1_fields_rewritten": 0,
                        "consumed_through_offset": report["read_trace"][-1]["end_offset"],
                    }
                model_target = output_dir / "models" / model_row["target_filename"]
                model_target.parent.mkdir(parents=True, exist_ok=True)
                model_target.write_bytes(rewritten)
                model_row.update(
                    status="SOURCE_ASSET_MATERIALIZED_RUNTIME_UNVERIFIED",
                    target_path=model_target.relative_to(output_dir).as_posix(),
                    target_size_bytes=len(rewritten),
                    material_rewrite=string_mappings,
                    material_rewrite_summary=rewrite_summary,
                )
                for dependency in dependency_rows:
                    selected = dependency.get("selected_source_match")
                    if not selected:
                        continue
                    # With an explicit tag context the rewritten MDR references
                    # the logical material request, so the target file is named
                    # after that request even when the selected archive entry is
                    # a differently named tagged variant. Without a context the
                    # previous behavior is kept: the target is named after the
                    # selected archive entry and a repeated target keeps the
                    # first writer's owners.
                    request_name = dependency.get("requested_filename") or dependency["source_filename"]
                    source_bitmap = str(selected.get("filename") or dependency["source_filename"])
                    bitmap_name = _target_basename(request_name if native_mode else source_bitmap)
                    key = bitmap_name.casefold()
                    if key in textures:
                        if native_mode:
                            # The target key is case-folded for the Windows
                            # filesystem, but the source identity is not: two
                            # different actual entries must never be silently
                            # merged into one file. This escapes as a refusal.
                            existing = textures[key]["source_entry"]
                            identity = ("archive_path", "offset", "size", "virtual_path", "filename")
                            if any(existing.get(field) != selected.get(field) for field in identity):
                                raise TextureTargetCollision(
                                    f"texture target collision for {bitmap_name!r}: "
                                    f"{existing.get('archive_path')}::{existing.get('virtual_path')} "
                                    f"offset {existing.get('offset')} size {existing.get('size')} vs "
                                    f"{selected.get('archive_path')}::{selected.get('virtual_path')} "
                                    f"offset {selected.get('offset')} size {selected.get('size')}")
                        if descriptor_id not in textures[key]["source_static_equipment_descriptor_ids"]:
                            textures[key]["source_static_equipment_descriptor_ids"].append(descriptor_id)
                        continue
                    relative = Path("textures") / bitmap_name
                    bitmap_target = output_dir / relative
                    bitmap_target.parent.mkdir(parents=True, exist_ok=True)
                    bitmap_size = copy_entry_to(selected, bitmap_target, toc_cache)
                    textures[key] = {
                        "requested_filename": request_name,
                        "source_filename": source_bitmap,
                        "source_entry": selected,
                        "target_filename": bitmap_name,
                        "target_path": relative.as_posix(),
                        "size_bytes": bitmap_size,
                        "status": "SOURCE_ASSET_MATERIALIZED_RUNTIME_UNVERIFIED",
                        "native_tag_context": list(native_tags) if native_mode else None,
                        "source_static_equipment_descriptor_ids": [descriptor_id],
                    }
        except TextureTargetCollision:
            raise
        except (NativeReadError, ValueError, KeyError, TypeError) as exc:
            model_row.update(status="MDR_OR_MATERIAL_RESOLUTION_UNRESOLVED", reason=str(exc))
            unresolved.append({
                "source_static_equipment_descriptor_id": descriptor_id,
                "source_resource_name": resource["source_resource_name"],
                "status": model_row["status"],
                "reason": str(exc),
            })
        models[str(descriptor_id)] = model_row

    native_selections = (
        [_selection_summary(request, resolution)
         for request, resolution in selection_catalog.items()]
        if native_mode else [])
    unresolved_native_requests = [
        item for item in native_selections if not item.get("selected_source_filename")]
    if native_mode:
        variant_scope = {
            "mode": "native_tag_context",
            "catalog_entries": len(available_entries),
            "archives": len(indexed_archives),
            "active_tags": list(native_tags),
            "filename_candidates_only": False,
            "native_key_and_ranking_reproduced": True,
            "tagged_candidates_materialized": False,
            "selection_scope": NATIVE_TAG_CONTEXT_SCOPE,
            "selection": ("every logical MDR .bmp dependency request went through the native "
                          "filename selector for the supplied ordered tag context; the selected "
                          "archive entry is materialized under the logical target name"),
            "mdr_and_fallback_source_rule": ("descriptor primary .mdr and conditional fallback .txt "
                                             "lookup keys keep their captured native rules; the tag "
                                             "context selects only MDR .bmp dependencies"),
        }
        remaining_scope = [
            "personnel profile/appearance branch and numbered-variant runtime winner "
            "(an explicit tag context does not resolve them)",
            "live runtime active-tag snapshot acquisition (this run uses an explicit context)",
            "host static-equipment descriptor binding, skin/equipment consumption and rendering",
        ]
    else:
        variant_scope = {
            "mode": "no_tag_context",
            "catalog_entries": len(available_entries),
            "archives": len(indexed_archives),
            "active_tags": None,
            "filename_candidates_only": True,
            "native_key_and_ranking_reproduced": False,
            "tagged_candidates_materialized": False,
            "selection_scope": ("no explicit tag context supplied; .bmp dependencies keep the "
                                "previous exact-filename candidate selection and no tagged "
                                "variant is selected"),
            "mdr_and_fallback_source_rule": ("descriptor primary .mdr and conditional fallback .txt "
                                             "lookup keys keep their captured native rules"),
        }
        remaining_scope = [
            "native tag/skin selection and the dynamic numbered bitmap cap",
            "personnel profile/appearance branch and host descriptor binding",
            "host rendering and runtime compatibility",
        ]

    output = {
        "schema": "aio.cmbs.personnel-static-equipment-assets.wave55.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "source_projection": str(projection_path),
        "source_resource_manifest": str(manifest_path),
        "native_name_evidence": NATIVE_NAME_EVIDENCE,
        "archive_selection_rule": "CMBS_NATIVE_CASEFOLD_LEXICOGRAPHIC_MAX_FULL_ARCHIVE_PATH",
        "indexed_archives": indexed_archives,
        "models": list(models.values()),
        "textures": list(textures.values()),
        "conditional_fallback_candidates": fallback_candidates,
        "unresolved": unresolved,
        "native_tag_context": list(native_tags) if native_mode else None,
        "native_tag_context_path": str(tag_context) if native_mode else None,
        "native_filename_selections": native_selections,
        "resource_variant_scope": variant_scope,
        "summary": {
            "source_descriptors_with_captured_names": len(resources),
            "primary_exact_mdr_entries_selected": sum(bool(model.get("source_entry")) for model in models.values()),
            "models_materialized": sum(model.get("status") == "SOURCE_ASSET_MATERIALIZED_RUNTIME_UNVERIFIED" for model in models.values()),
            "textures_materialized": len(textures),
            "logical_texture_targets": len(textures),
            "native_bitmap_requests": len(native_selections),
            "unresolved_native_bitmap_requests": len(unresolved_native_requests),
            "fallback_txt_candidates_selected": len(fallback_candidates),
            "unresolved_records": len(unresolved),
            "host_descriptor_mapping_emitted": False,
            "complete_host_personnel_profiles_emitted": 0,
        },
        "limits": [
            "Only descriptor resource names present in the Wave55 projection were used; no filename stem normalization or binary string scanning was performed.",
            "The .mdr and .txt keys are from source native literal concatenation. The .txt path is conditional on native object/owner state and is not declared the runtime winner.",
            ("MDR bytes were parsed by the existing CMBS rigid reader; each .bmp dependency was resolved "
             "through the native filename selector for the explicit ordered tag context and the selected "
             "archive entry was written under the logical target name. This does not select a personnel "
             "profile, appearance branch or numbered-variant winner."
             if native_mode else
             "MDR bytes were parsed by the existing CMBS rigid reader; BMP candidates follow the existing native base/numbered/companion lookup routine. Tagged variant winners and personnel appearance selection remain unknown."),
            ("Logical target names are de-duplicated with case folding only for the physical Windows "
             "file; two different selected archive entries under one logical target are refused "
             "instead of merged."
             if native_mode else
             "Without a tag context the target file keeps its previous name, taken from the selected "
             "archive entry, and a repeated target keeps the first writer's owner list."),
            "Outputs are copied/rewritten only under aio/.tmp. This does not map host static-equipment descriptors, produce complete host appearance rows, or establish runtime compatibility.",
        ],
        "remaining": remaining_scope,
    }
    (output_dir / "personnel_assets.json").write_text(
        json.dumps(output, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    mapping = {
        "schema": "aio.cmbs.personnel-static-equipment-source-target-asset-map.wave55.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "source_projection": str(projection_path),
        "assets_catalog": "personnel_assets.json",
        "native_tag_context": output["native_tag_context"],
        "native_tag_context_path": output["native_tag_context_path"],
        "native_filename_selections": native_selections,
        "resource_variant_scope": variant_scope,
        "descriptor_assets": [
            {
                "source_static_equipment_descriptor_id": model["source_static_equipment_descriptor_id"],
                "source_resource_name": model["source_resource_name"],
                "source_attachment_lookup_index": model["source_attachment_lookup_index"],
                "source_attachment_lookup_label": model["source_attachment_lookup_label"],
                "source_attachment_lookup_label_source": model["source_attachment_lookup_label_source"],
                "source_attachment_lookup_label_ref": model["source_attachment_lookup_label_ref"],
                "attachment_lookup_evidence": model["attachment_lookup_evidence"],
                "source_lookup_key": model["primary_source_filename"],
                "source_entry": model.get("source_entry"),
                "target_resource_name": model["target_resource_name"],
                "target_filename": model["target_filename"],
                "target_resource_name_role": model["target_resource_name_role"],
                "target_attachment_lookup_label": None,
                "target_attachment_lookup_binding_status": "UNKNOWN_NOT_EMITTED",
                "target_path": model.get("target_path"),
                "status": model.get("status", "PRIMARY_MDR_ARCHIVE_SELECTION_UNRESOLVED"),
                "bitmap_selection_mode": model.get("bitmap_selection_mode"),
                "native_bitmap_selections": model.get("native_bitmap_selections"),
                "unresolved_bitmap_requests": model.get("unresolved_bitmap_requests"),
                "source_descriptor_ref": model.get("source_descriptor_ref"),
                "source_usages": model.get("usages", []),
                "runtime_descriptor_binding_emitted": False,
            }
            for model in models.values()
        ],
        "textures": [
            {
                "requested_filename": texture["requested_filename"],
                "source_filename": texture["source_filename"],
                "source_entry": texture["source_entry"],
                "source_archive_path": texture["source_entry"].get("archive_path"),
                "source_virtual_path": texture["source_entry"].get("virtual_path"),
                "source_offset": texture["source_entry"].get("offset"),
                "source_size": texture["source_entry"].get("size"),
                "target_filename": texture["target_filename"],
                "target_path": texture["target_path"],
                "native_tag_context": texture["native_tag_context"],
                "source_static_equipment_descriptor_ids": texture["source_static_equipment_descriptor_ids"],
                "status": texture["status"],
            }
            for texture in textures.values()
        ],
        "conditional_fallback_lookup_candidates": [
            {
                "source_static_equipment_descriptor_id": item["source_static_equipment_descriptor_id"],
                "source_lookup_key": item["source_filename"],
                "source_entry": item.get("source_entry"),
                "target_path": item.get("target_path"),
                "runtime_winner": False,
                "status": item["selection_status"],
            }
            for item in fallback_candidates
        ],
        "summary": {
            "source_descriptor_assets": len(models),
            "exact_primary_lookup_entries": sum(bool(model.get("source_entry")) for model in models.values()),
            "materialized_descriptor_assets": sum(model.get("status") == "SOURCE_ASSET_MATERIALIZED_RUNTIME_UNVERIFIED" for model in models.values()),
            "logical_texture_targets": len(textures),
            "native_bitmap_requests": len(native_selections),
            "unresolved_native_bitmap_requests": len(unresolved_native_requests),
            "conditional_fallback_candidates": len(fallback_candidates),
            "complete_host_personnel_profiles_emitted": 0,
        },
    }
    (output_dir / "source_target_mapping.json").write_text(
        json.dumps(mapping, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--projection", type=Path, default=DEFAULT_PROJECTION)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--descriptor-id", type=int, action="append", dest="descriptor_ids",
                        help="materialize only the requested source descriptor(s)")
    parser.add_argument("--tag-context", type=Path, default=None,
                        help="JSON array of explicit ordered active tags for MDR .bmp selection; "
                             "an empty array is a real empty context")
    args = parser.parse_args()
    try:
        result = materialize_personnel_assets(
            args.projection, args.manifest, args.output,
            descriptor_ids=set(args.descriptor_ids) if args.descriptor_ids else None,
            tag_context=args.tag_context)
    except (OSError, ValueError, KeyError, TypeError, NativeReadError) as exc:
        parser.exit(2, f"refused: {exc}\n")
    print(json.dumps({"output": str(args.output), **result["summary"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
