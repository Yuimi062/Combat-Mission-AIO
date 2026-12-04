#!/usr/bin/env python3
"""Materialize CMBS primary-model source assets, or dispatch to the shared view-row producer.

Without --shared-view-assets this keeps the legacy evidence-driven candidate
collection (isolated source snapshots only; no host rows or compatibility
claim). With --shared-view-assets it delegates to
materialize_cmbs_shared_model_views.py, which produces the authoritative 0x30
view union, primary/launcher extension rows, namespaced source assets and the
pack asset index for the current root demands.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIR))

from build_resource_manifest import apply_cmbs_archive_selection, index_archive, resource_source  # noqa: E402
from materialize_cmbs_bmp2m_slice import (  # noqa: E402
    PREFIX,
    STRING_FIELD,
    copy_entry_to,
    exact_entry_bytes,
    read_json,
    rewrite_material_strings,
    safe_material_target,
)
from parse_mdr_native_strings import CMBS_RIGID_PROFILE, NativeReadError, parse as parse_mdr  # noqa: E402
from export_cmbs_material_contexts import analyze_material_contexts  # noqa: E402
from materialize_cmbs_vehicle_assets import _bitmap_candidates, _selection as _vehicle_selection  # noqa: E402
from resolve_cmbs_asset_variants import (  # noqa: E402
    load_tag_context,
    resolve_asset_variant,
    resolve_native_asset_variant,
)


DEFAULT_DEPENDENCIES = ROOT / "db/derived/equipment/primary_model_dependencies.json"
DEFAULT_SOURCE_MANIFEST = ROOT / "db/derived/resource_manifests/cmbs_to_cmsf2.json"
DEFAULT_HOST_MANIFEST = ROOT / "db/derived/resource_manifests/cmsf2_to_cmsf2.json"
DEFAULT_OUTPUT = ROOT / ".tmp/primary-model-assets"
DEFAULT_REPORT = ROOT / "db/derived/materialized_primary_models/primary_model_assets.json"
DEFAULT_MATERIAL_INPUT_REPORT = DEFAULT_REPORT
DEFAULT_MATERIAL_OUTPUT = ROOT / ".tmp/primary-model-assets-wave2"
DEFAULT_MATERIAL_REPORT = ROOT / "db/derived/materialized_primary_models/primary_model_material_dependencies.json"
SAFE_STEM = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ -]*\Z")
SAFE_BITMAP_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ \[\]-]*\.bmp\Z", re.IGNORECASE)
TXT_FALLBACK_SUFFIX = ".txt"

PRIMARY_MATERIAL_EVIDENCE = {
    "source_program": "/cmbs_unpacked.exe",
    "host_program": "/CM Shock Force 2.exe",
    "source_constructor": {
        "function": "FUN_005b76c0",
        "rigid_allocation_bytes": 0xd4,
        "calls": [
            {"site": "0x005b77ab", "target": "FUN_006406b0", "args_evidence": "captured source stem and constant loader flag 1"},
            {"site": "0x005b77be", "target": "FUN_00640cb0", "args_evidence": "captured primary component enumeration call includes selector -2"},
        ],
        "capture": ".tmp/toolchain-batch16-equipment-model-initializers/results/cmbs/functions/005b76c0_full-v1.json",
    },
    "source_rigid_material_chain": [
        {"function": "FUN_00640cb0", "role": "reads rigid object +0x14 then +0x2d0; enumerates nested child objects", "capture": "analysis/porting_wave55_native_cmbs.json#/functions/16"},
        {"function": "FUN_00640a70", "role": "checks selector against current object +0x314, then invokes source bitmap candidate and loader paths", "capture": "analysis/porting_wave55_native_cmbs.json#/functions/17"},
        {"function": "FUN_006409a0", "role": "base/numbered bitmap candidate lookup; exact .bmp resolver path", "capture": "analysis/porting_wave55_native_cmbs.json#/functions/18"},
        {"function": "FUN_00611860", "role": "loads candidate bitmap and optional spaced specular/normal companions", "capture": "analysis/porting_wave55_native_cmbs.json#/functions/47"},
    ],
    "host_rigid_material_chain": [
        {"function": "FUN_006399e0", "role": "reads rigid object +0x14 then +0x2d0; enumerates nested child objects", "capture": "analysis/porting_wave55_native_cmsf2.json#/functions/12"},
        {"function": "FUN_006397a0", "role": "checks selector against current object +0x314 and dispatches host bitmap requests", "capture": "analysis/porting_wave55_native_cmsf2.json#/functions/13"},
        {"function": "FUN_006396d0", "role": "host base/numbered bitmap candidate lookup", "capture": "analysis/porting_wave55_native_cmsf2.json#/functions/14"},
        {"function": "FUN_0060a990", "role": "host candidate bitmap and companion loader", "capture": "analysis/porting_wave55_native_cmsf2.json#/functions/49"},
    ],
    "native_scope": [
        "The source and host paths share the analyzed rigid +0x2d0 string consumer and base/numbered/companion request shape.",
        "The selector is object/context dependent; this collection enumerates parsed strings and candidates, not the active component or a native winner.",
        "The captured primary setup passes selector -2 to the source component enumeration path; per-instance component selection remains unknown.",
        "A copied/rewritten CMBS model or matching filename does not establish CMSF2 model compatibility or rendering.",
    ],
}

MDL_REQUEST_EVIDENCE = {
    "source_program": "/cmbs_unpacked.exe",
    "stem_supplier": "FUN_005BDC20 vtable slot +0x18; exact consumer strings are the captured row +0x178/+0x17C fields selected by the +0x68 branch",
    "requester": "FUN_005B89A0 @ 0x005B8B90 calls FUN_00696640 after appending the captured -limbered suffix to a getter result; this proves the loader path for that conditional request, not runtime selection of every static candidate",
    "extension_loader": "FUN_00696640 @ 0x00696640 calls FUN_00470D70 with the exact suffix literal at 0x00BAA6B8",
    "suffix_hex": "2e6d6472",
    "suffix_ascii": ".mdr",
    "capture_refs": [
        "analysis/porting_wave55_native_cmbs.json#/functions/10/listing/32",
        "analysis/porting_wave55_native_cmbs.json#/functions/10/listing/33",
        "analysis/porting_wave55_native_cmbs.json#/functions/10/listing/39",
        "analysis/porting_wave55_native_cmbs.json#/exact_literal_reads/entries/0",
    ],
    "source_getter_cfg_ref": "db/derived/equipment/primary_model_dependencies.json#/source_and_host/source/getter/native_capture",
    "model_request_cfg_ref": "db/derived/equipment/primary_model_dependencies.json#/limbered_branch/native_listing_witnesses",
    "limits": [
        "The native getter branches select one stem; guard-zero and guard-nonzero names are alternatives, not concatenated strings.",
        "The .mdr suffix is supported by the captured literal and call path, not by a filename convention.",
        "Source rigid-parser success does not establish CMSF2 compatibility or a host model identity.",
    ],
}

TXT_FALLBACK_EVIDENCE = {
    "source_program": "/cmbs_unpacked.exe",
    "primary_loader": "FUN_00696640 @ 0x00696640",
    "fallback_loader": "FUN_00696C90 @ 0x00696C90",
    "fallback_helper": "FUN_00470D70 @ 0x00470D70",
    "suffix_va": "0x00B99F5C",
    "suffix_hex": "2e747874",
    "suffix_ascii": ".txt",
    "capture_refs": [
        "analysis/porting_wave55_native_cmbs.json#/functions/10/listing/57",
        "analysis/porting_wave55_native_cmbs.json#/functions/10/listing/71",
        "analysis/porting_wave55_native_cmbs.json#/functions/10/listing/74",
        "analysis/porting_wave55_native_cmbs.json#/functions/10/listing/77",
        "analysis/porting_wave55_native_cmbs.json#/functions/19/listing/32",
        "analysis/porting_wave55_native_cmbs.json#/functions/19/listing/33",
        "analysis/porting_wave55_native_cmbs.json#/functions/19/listing/39",
        "analysis/porting_wave55_native_cmbs.json#/exact_literal_reads/entries/1",
    ],
    "branch_condition": "FUN_00696640: file-info byte +0xD nonzero enters fallback; otherwise FUN_0046D1D0 result < 0 or file-info == owner+0x94 enters fallback; the other branch returns success without calling FUN_00696C90",
    "limits": [
        "This describes the native conditional lookup path; an exact TOC candidate does not prove the runtime branch is selected.",
        "The fallback payload format is not parsed here; exact matches are copied as opaque source bytes.",
    ],
}


def _read_object(path: Path, description: str) -> dict[str, Any]:
    value = read_json(path)
    if not isinstance(value, dict):
        raise ValueError(f"{description} must be a JSON object: {path}")
    return value


def _validate_inputs(dependencies: dict[str, Any], source_manifest: dict[str, Any],
                     host_manifest: dict[str, Any]) -> list[dict[str, Any]]:
    if dependencies.get("schema") != "aio.primary-model-dependencies.v1":
        raise ValueError("expected aio.primary-model-dependencies.v1")
    if dependencies.get("source_title") != "CMBS" or dependencies.get("target_title") != "CMSF2":
        raise ValueError("primary model projection must be CMBS -> CMSF2")
    if dependencies.get("runtime_ready") is not False:
        raise ValueError("primary model projection must remain runtime_ready=false")
    if source_manifest.get("schema") != "cmx2-aio-resource-manifest/v1" or source_manifest.get("source_title") != "CMBS":
        raise ValueError("expected the indexed CMBS source manifest")
    if host_manifest.get("schema") != "cmx2-aio-resource-manifest/v1" or host_manifest.get("source_title") != "CMSF2":
        raise ValueError("expected the indexed CMSF2 host manifest")
    source = dependencies.get("source_and_host", {}).get("source")
    if not isinstance(source, dict) or source.get("source_title") != "CMBS":
        raise ValueError("CMBS primary source rows are missing")
    rows = source.get("rows")
    if not isinstance(rows, list) or not rows:
        raise ValueError("CMBS primary source row list is empty or malformed")
    for title, manifest in (("source", source_manifest), ("host", host_manifest)):
        archives = manifest.get("archives_indexed")
        if not isinstance(archives, list) or not archives:
            raise ValueError(f"{title} resource manifest has no indexed archives")
        for archive in archives:
            path = Path(str(archive.get("archive_path", "")))
            if not path.is_file():
                raise FileNotFoundError(f"{title} manifest archive is unavailable: {path}")
    return rows


def _index_manifest_archives(manifest: dict[str, Any]) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
    by_filename: dict[str, list[dict[str, Any]]] = defaultdict(list)
    archive_rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in manifest["archives_indexed"]:
        archive_path = Path(str(item["archive_path"]))
        key = str(archive_path.resolve()).casefold()
        if key in seen:
            continue
        seen.add(key)
        indexed = index_archive(archive_path)
        archive_rows.append({name: indexed[name] for name in ("archive", "archive_path", "format_version", "entry_count", "toc_size")})
        for entry in indexed["entries"]:
            by_filename[entry["filename"].casefold()].append({
                **entry,
                "archive": indexed["archive"],
                "archive_path": indexed["archive_path"],
                "archive_version": indexed["format_version"],
            })
    if not archive_rows:
        raise ValueError("manifest archive list did not produce an index")
    return dict(by_filename), archive_rows


def _candidate_rows(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    requests: dict[str, dict[str, Any]] = {}
    rejected: list[dict[str, Any]] = []
    for row in rows:
        row_index = row.get("reader_index")
        source_key = row.get("source_persistent_key")
        if type(row_index) is not int or row_index < 0 or type(source_key) is not int or source_key < 0:
            raise ValueError("source primary row has invalid reader index or persistent key")
        stems = row.get("stem_candidates")
        if not isinstance(stems, dict):
            raise ValueError(f"source primary row {row_index} has no stem-candidate object")
        fields_by_offset = {field.get("field_offset_bytes"): field
                            for field in row.get("model_name_fields", []) if isinstance(field, dict)}
        branch_inputs = (
            ("guard_zero_or_false", "guard_zero", 0x178, False),
            ("guard_nonzero", "guard_nonzero", 0x17C, False),
        )
        limbered = row.get("limbered_model_candidate")
        for stem_field, guard, getter_offset, is_limbered in branch_inputs:
            stem = stems.get(stem_field)
            if not isinstance(stem, str) or not stem:
                continue
            _add_candidate(requests, rejected, stem, row, guard, getter_offset, is_limbered,
                           fields_by_offset.get(getter_offset))
        if isinstance(limbered, dict):
            for guard, branch in (("guard_zero", "guard_zero"), ("guard_nonzero", "guard_nonzero")):
                stem = limbered.get(guard)
                if not isinstance(stem, str) or not stem:
                    continue
                getter_offset = 0x178 if guard == "guard_zero" else 0x17C
                _add_candidate(requests, rejected, stem, row, branch, getter_offset, True,
                               fields_by_offset.get(getter_offset))
    ordered = [requests[key] for key in sorted(requests)]
    for index, item in enumerate(ordered, 1):
        item["candidate_id"] = f"primary-model-{index:04d}"
        item["requested_filename"] = item["stem"] + ".mdr"
    for index, item in enumerate(rejected, 1):
        item["candidate_id"] = f"unresolved-name-{index:04d}"
    return ordered, rejected


def _add_candidate(requests: dict[str, dict[str, Any]], rejected: list[dict[str, Any]],
                   stem: str, row: dict[str, Any], guard: str, getter_offset: int,
                   is_limbered: bool, field: dict[str, Any] | None) -> None:
    usage = {
        "source_reader_index": row["reader_index"],
        "source_persistent_key": row["source_persistent_key"],
        "source_constructor_route_annotations": row.get("source_constructor_route_annotations", []),
        "getter_guard_state": guard,
        "getter_selected_field_offset_bytes": getter_offset,
        "limbered_request": is_limbered,
        "static_route_is_runtime_observation": False,
        "native_name_field": field,
    }
    if not SAFE_STEM.fullmatch(stem):
        rejected.append({"stem": stem, "reason": "candidate stem contains unsupported filename characters; no normalization attempted",
                         "usages": [usage]})
        return
    key = stem.casefold()
    item = requests.setdefault(key, {"stem": stem, "stem_casefold": key, "usages": []})
    if item["stem"] != stem:
        item.setdefault("case_variants", []).append(stem)
    if usage not in item["usages"]:
        item["usages"].append(usage)


def _source_selection(filename: str, entries: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    matches = entries.get(filename.casefold(), [])
    return apply_cmbs_archive_selection(resource_source(filename, entries, {})) if matches else {
        "status": "NOT_FOUND_IN_INDEXED_SOURCE",
        "source_matches": [],
        "selected_source_match": None,
    }


def _host_observation(filename: str, entries: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    matches = list(entries.get(filename.casefold(), []))
    exact_spelling = [entry for entry in matches if entry.get("filename") == filename]
    return {
        "status": "CASEFOLD_FILENAME_PRESENT" if matches else "NOT_FOUND_IN_INDEXED_HOST_TOCS",
        "filename_matches": matches,
        "exact_spelling_matches": exact_spelling,
        "payload_read": False,
        "compatibility_or_identity_claim": False,
    }


def _attach_txt_fallbacks(candidates: list[dict[str, Any]], entries: dict[str, list[dict[str, Any]]],
                          output_dir: Path, toc_cache: dict[str, list[dict[str, Any]]]) -> None:
    for candidate in candidates:
        stem = candidate.get("stem")
        fallback_name = stem + TXT_FALLBACK_SUFFIX
        selection = _source_selection(fallback_name, entries)
        selected = selection.get("selected_source_match")
        fallback: dict[str, Any] = {
            "requested_filename": fallback_name,
            "status": "NOT_FOUND_IN_INDEXED_SOURCE" if not selection.get("source_matches") else
                     selection.get("archive_selection", "SOURCE_SELECTION_UNRESOLVED"),
            "source_archive_selection": selection,
            "source_payload_materialized": False,
            "native_runtime_branch_selected": False,
            "content_parse_status": "OPAQUE_NOT_PARSED",
        }
        if selected:
            try:
                relative = Path("fallback_txt") / f"{candidate['candidate_id']}.txt"
                target = output_dir / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                payload_size = copy_entry_to(selected, target, toc_cache)
                fallback.update(
                    status="EXACT_CONDITIONAL_TXT_SOURCE_ENTRY_CANDIDATE",
                    source_payload_materialized=True,
                    source_payload={
                        "relative_path": relative.as_posix(),
                        "filename": selected["filename"],
                        "virtual_path": selected["virtual_path"],
                        "archive_path": selected["archive_path"],
                        "archive_offset": selected["offset"],
                        "size_bytes": payload_size,
                        "exact_read": True,
                    },
                )
            except (OSError, ValueError, KeyError, TypeError) as exc:
                fallback.update(status="EXACT_TXT_ENTRY_READ_UNRESOLVED", source_payload_read_error=str(exc))
        candidate["conditional_txt_fallback"] = fallback


def materialize(dependencies_path: Path, source_manifest_path: Path, host_manifest_path: Path,
                output_dir: Path, report_path: Path) -> dict[str, Any]:
    dependencies = _read_object(dependencies_path, "primary model dependencies")
    source_manifest = _read_object(source_manifest_path, "CMBS resource manifest")
    host_manifest = _read_object(host_manifest_path, "CMSF2 resource manifest")
    source_rows = _validate_inputs(dependencies, source_manifest, host_manifest)
    source_entries, source_archives = _index_manifest_archives(source_manifest)
    host_entries, host_archives = _index_manifest_archives(host_manifest)
    candidates, rejected = _candidate_rows(source_rows)
    if output_dir.exists():
        raise ValueError(f"choose a new isolated output directory: {output_dir}")
    resolved_output = output_dir.resolve()
    if not resolved_output.is_relative_to((ROOT / ".tmp").resolve()):
        raise ValueError("primary model payloads must be written under aio/.tmp")
    output_dir.mkdir(parents=True)

    toc_cache: dict[str, list[dict[str, Any]]] = {}
    results: list[dict[str, Any]] = []
    for candidate in candidates:
        filename = candidate["requested_filename"]
        source_selection = _source_selection(filename, source_entries)
        selected = source_selection.get("selected_source_match")
        row: dict[str, Any] = {
            **candidate,
            "source_archive_selection": source_selection,
            "host_exact_filename_observation": _host_observation(filename, host_entries),
            "native_source_parse_profile": CMBS_RIGID_PROFILE,
            "native_source_parse_status": "NOT_ATTEMPTED_NO_SELECTED_SOURCE_ENTRY",
            "source_payload_materialized": False,
            "host_asset_identity_or_compatibility_established": False,
            "runtime_ready": False,
        }
        if not selected:
            row["source_status"] = source_selection.get("status", source_selection.get("archive_selection", "SOURCE_SELECTION_UNRESOLVED"))
            results.append(row)
            continue
        try:
            payload = exact_entry_bytes(selected, toc_cache)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            row.update(source_status="EXACT_SOURCE_ENTRY_READ_UNRESOLVED", source_payload_read_error=str(exc))
            results.append(row)
            continue
        relative = Path("models") / f"{candidate['candidate_id']}.mdr"
        payload_path = output_dir / relative
        payload_path.parent.mkdir(parents=True, exist_ok=True)
        payload_path.write_bytes(payload)
        row.update(
            source_status="EXACT_SOURCE_ARCHIVE_ENTRY_SELECTED",
            source_payload_materialized=True,
            source_payload={
                "relative_path": relative.as_posix(),
                "filename": selected["filename"],
                "virtual_path": selected["virtual_path"],
                "archive_path": selected["archive_path"],
                "archive_offset": selected["offset"],
                "size_bytes": len(payload),
                "exact_read": True,
            },
            native_source_parse_status="PENDING",
        )
        try:
            parsed = parse_mdr(payload, "CMBS", CMBS_RIGID_PROFILE, selected)
            consumed = int(parsed.get("read_trace", [])[-1]["end_offset"]) if parsed.get("read_trace") else None
            if parsed.get("format_profile") != CMBS_RIGID_PROFILE or consumed != len(payload):
                raise NativeReadError("native rigid structural parser did not consume this selected payload to EOF")
            row.update(
                native_source_parse_status="COMPLETE_CMBS_NATIVE_RIGID_STRUCTURAL_PARSE",
                native_parse={
                    "format_profile": parsed.get("format_profile"),
                    "record_count": parsed.get("outer_record_count"),
                    "payload_size_bytes": parsed.get("payload_size"),
                    "consumed_through_offset": consumed,
                    "native_string_fields": parsed.get("native_string_fields", []),
                    "native_string_fields_are_not_primary_dependency_edges": True,
                },
            )
        except (NativeReadError, ValueError, KeyError, TypeError) as exc:
            row.update(native_source_parse_status="STRUCTURAL_PARSE_UNRESOLVED", native_parse_error=str(exc))
        results.append(row)

    _attach_txt_fallbacks(results, source_entries, output_dir, toc_cache)

    output = {
        "schema": "aio.cmbs.primary-model-candidates.wave1.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "host_primary_index_assignments": False,
        "host_compatibility_established": False,
        "source_payload_root": output_dir.resolve().relative_to(ROOT.resolve()).as_posix(),
        "source_payload_root_kind": "repository_relative_path",
        "dependency_projection": str(dependencies_path),
        "source_resource_manifest": str(source_manifest_path),
        "host_resource_manifest": str(host_manifest_path),
        "native_mdr_request_evidence": MDL_REQUEST_EVIDENCE,
        "native_txt_fallback_evidence": TXT_FALLBACK_EVIDENCE,
        "archive_selection": {
            "source": "native CMBS filename-key selection via existing apply_cmbs_archive_selection; exact case-folded filename candidates only",
            "host": "exact/case-folded filename availability across indexed CMSF2 TOCs; no host winner or payload selected",
        },
        "indexed_archives": {"source": source_archives, "host": host_archives},
        "unresolved_candidate_names": rejected,
        "candidate_assets": results,
        "summary": {
            "source_primary_rows": len(source_rows),
            "unique_exact_stem_requests": len(candidates),
            "source_entries_selected": sum(bool(item.get("source_payload_materialized")) for item in results),
            "source_entry_read_unresolved": sum(item.get("source_status") == "EXACT_SOURCE_ENTRY_READ_UNRESOLVED" for item in results),
            "conditional_txt_fallback_entries_selected": sum(bool(item.get("conditional_txt_fallback", {}).get("source_payload_materialized")) for item in results),
            "conditional_txt_fallback_read_unresolved": sum(item.get("conditional_txt_fallback", {}).get("status") == "EXACT_TXT_ENTRY_READ_UNRESOLVED" for item in results),
            "source_rigid_parses_complete": sum(item.get("native_source_parse_status") == "COMPLETE_CMBS_NATIVE_RIGID_STRUCTURAL_PARSE" for item in results),
            "source_parse_unresolved": sum(item.get("native_source_parse_status") == "STRUCTURAL_PARSE_UNRESOLVED" for item in results),
            "host_same_filename_present": sum(bool(item.get("host_exact_filename_observation", {}).get("filename_matches")) for item in results),
            "conditional_limbered_requests": sum(any(use.get("limbered_request") for use in item.get("usages", [])) for item in results),
            "host_assets_emitted": 0,
        },
        "limits": [
            "Only source getter-name candidates and the evidence-backed conditional -limbered suffix were queried; no approximate/fuzzy filename matching was used.",
            "Source route annotations are static index routes, not observations of per-instance getter guard state.",
            "The .mdr key is grounded in the native FUN_00696640 call and exact .mdr literal; source exact-entry parsing is limited to CMBS_RIGID_PROFILE structural evidence.",
            "Parsed MDR string fields are preserved as parser output but are not promoted to primary model dependency edges by this collector.",
            "A matching filename in CMSF2 TOCs establishes availability only. Host bytes, host row identity, renderer compatibility, attachment behavior, and runtime selection are not established.",
            "Payload copies and the report remain offline research output; nothing is installed in mods or the game directory.",
        ],
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(output, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return output


def _native_selection_row(selection: dict[str, Any]) -> dict[str, Any]:
    """Project one native filename-selection result into JSON-safe report fields."""
    selected = selection.get("selected_source_match")
    source_matches = selection.get("source_matches")
    if not isinstance(source_matches, list):
        source_matches = []
    native = selection.get("native_filename_selection")
    if not isinstance(native, dict):
        native = {}
    return {
        "requested_filename": selection.get("requested_filename"),
        "resolved_filename": selection.get("resolved_filename"),
        "resolved": isinstance(selected, dict),
        "used_default": selection.get("used_default", native.get("used_default")),
        "reason": selection.get("reason", native.get("reason")),
        "candidate_keys": selection.get("candidate_keys", native.get("candidate_keys")),
        "archive_selection": selection.get("archive_selection"),
        "source_match_count": len(source_matches),
        "selected_source": (
            {name: selected.get(name)
             for name in ("filename", "archive", "archive_path", "virtual_path", "offset", "size")}
            if isinstance(selected, dict) else None),
        "native_filename_selection": native or None,
    }


def materialize_material_dependencies(input_report_path: Path, dependencies_path: Path,
                                      source_manifest_path: Path, host_manifest_path: Path,
                                      output_dir: Path, report_path: Path, *,
                                      tag_context: Path | None = None) -> dict[str, Any]:
    """Build a primary rigid material slice from the already captured MDR files.

    No model BRZ payload is re-extracted. Bitmap rows use the existing native
    filename/archive-selection helpers. With ``tag_context`` the ordered tag
    gate/prune/erase/first-empty selection runs for every logical BMP request
    and only the selected archive entry is copied, under the logical target
    name. Without it every exact/tagged candidate is copied as before.
    """
    input_report = _read_object(input_report_path, "existing primary model candidate report")
    if input_report.get("schema") != "aio.cmbs.primary-model-candidates.wave1.v1":
        raise ValueError("expected the existing primary model wave1 candidate report")
    if input_report.get("source_title") != "CMBS" or input_report.get("target_title") != "CMSF2":
        raise ValueError("wave1 report must describe CMBS -> CMSF2")
    dependencies = _read_object(dependencies_path, "primary model dependencies")
    source_manifest = _read_object(source_manifest_path, "CMBS resource manifest")
    host_manifest = _read_object(host_manifest_path, "CMSF2 resource manifest")
    _validate_inputs(dependencies, source_manifest, host_manifest)
    native_tags = load_tag_context(tag_context) if tag_context is not None else None
    source_entries, source_archives = _index_manifest_archives(source_manifest)
    host_entries, host_archives = _index_manifest_archives(host_manifest)

    input_root_value = input_report.get("source_payload_root")
    if not isinstance(input_root_value, str) or not input_root_value:
        raise ValueError("wave1 report does not identify its source payload root")
    input_root = Path(input_root_value)
    if not input_root.is_absolute():
        input_root = ROOT / input_root
    input_root = input_root.resolve()
    if not input_root.is_relative_to((ROOT / ".tmp").resolve()) or not input_root.is_dir():
        raise ValueError("wave1 source MDR root must be an existing directory under aio/.tmp")
    candidates = [row for row in input_report.get("candidate_assets", [])
                  if isinstance(row, dict) and row.get("source_payload_materialized")]
    expected_count = input_report.get("summary", {}).get("source_entries_selected")
    if type(expected_count) is not int or expected_count != len(candidates) or not candidates:
        raise ValueError("wave1 selected-source count does not match its materialized candidate rows")
    if output_dir.exists():
        raise ValueError(f"choose a new isolated output directory: {output_dir}")
    resolved_output = output_dir.resolve()
    if not resolved_output.is_relative_to((ROOT / ".tmp").resolve()):
        raise ValueError("primary material outputs must be written under aio/.tmp")
    output_dir.mkdir(parents=True)

    toc_cache: dict[str, list[dict[str, Any]]] = {}
    available_entries = [entry for matches in source_entries.values() for entry in matches]
    variant_catalog: dict[str, dict[str, Any]] = {}
    variant_requests: dict[str, str] = {}
    native_selections: dict[str, dict[str, Any]] = {}
    textures: dict[str, dict[str, Any]] = {}
    model_results: list[dict[str, Any]] = []

    def record_variant(filename: str) -> None:
        if native_tags is not None:
            return
        key = filename.casefold()
        variant_requests.setdefault(key, filename)
        if key not in variant_catalog:
            variant_catalog[key] = resolve_asset_variant(
                filename,
                available_entries,
                source_context="primary CMBS rigid material request; selector/tag context and active winner UNKNOWN",
            )

    def native_lookup(filename: str) -> dict[str, Any]:
        cached = native_selections.get(filename)
        if cached is not None:
            return cached
        resolved = resolve_native_asset_variant(filename, available_entries, native_tags)
        resolved = {**resolved, "requested_filename": filename}
        native_selections[filename] = resolved
        return resolved

    def materialize_bitmap(request_name: str, selected: dict[str, Any], role: str,
                           model_id: str, material: str, *,
                           target_basename: str | None = None) -> dict[str, Any]:
        source_name = str(selected.get("filename") or request_name)
        logical_name = target_basename if target_basename is not None else source_name
        if not SAFE_BITMAP_NAME.fullmatch(logical_name):
            return {"requested_filename": request_name, "source_filename": source_name, "role": role,
                    "status": "UNSAFE_BITMAP_FILENAME_NOT_COPIED", "source_material_request": material}
        target_name = PREFIX + logical_name
        target_key = target_name.casefold()
        source_identity = (str(selected.get("archive_path", "")).casefold(),
                           str(selected.get("virtual_path", "")).casefold(),
                           int(selected.get("offset", -1)), int(selected.get("size", -1)))
        if target_key in textures:
            known = textures[target_key]
            known_identity = (str(known.get("source_archive_path", "")).casefold(),
                              str(known.get("source_virtual_path", "")).casefold(),
                              int(known.get("source_offset", -1)), int(known.get("source_size", -1)))
            if source_identity != known_identity:
                return {"requested_filename": request_name, "source_filename": source_name, "role": role,
                        "status": "TARGET_FILENAME_COLLISION_NOT_COPIED", "source_material_request": material}
            known.setdefault("roles", []).append(role)
            if model_id not in known.setdefault("source_model_ids", []):
                known["source_model_ids"].append(model_id)
            if request_name not in known.setdefault("requested_filenames", []):
                known["requested_filenames"].append(request_name)
            return {"requested_filename": request_name, "source_filename": source_name,
                    "target_filename": target_name, "target_path": known["target_path"], "role": role,
                    "status": "EXACT_SOURCE_BITMAP_ALREADY_MATERIALIZED", "source_material_request": material}
        relative = Path("textures") / target_name
        target = output_dir / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            bitmap_size = copy_entry_to(selected, target, toc_cache)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            target.unlink(missing_ok=True)
            return {"requested_filename": request_name, "source_filename": source_name, "role": role,
                    "status": "EXACT_SOURCE_BITMAP_READ_UNRESOLVED", "source_material_request": material,
                    "read_error": str(exc)}
        textures[target_key] = {
            "requested_filename": request_name,
            "requested_filenames": [request_name],
            "source_filename": source_name,
            "source_archive": selected.get("archive"),
            "source_archive_path": selected.get("archive_path"),
            "source_virtual_path": selected.get("virtual_path"),
            "source_offset": selected.get("offset"),
            "source_size": bitmap_size,
            "target_filename": target_name,
            "target_path": relative.as_posix(),
            "roles": [role],
            "source_model_ids": [model_id],
            "status": "EXACT_SOURCE_BITMAP_MATERIALIZED_RUNTIME_UNVERIFIED",
            "host_asset_identity_or_compatibility_established": False,
        }
        return {"requested_filename": request_name, "source_filename": source_name,
                "target_filename": target_name,
                "target_path": relative.as_posix(), "role": role,
                "status": "EXACT_SOURCE_BITMAP_MATERIALIZED_RUNTIME_UNVERIFIED",
                "source_material_request": material}

    for candidate in candidates:
        candidate_id = str(candidate.get("candidate_id", ""))
        source_payload_meta = candidate.get("source_payload")
        if not candidate_id or not isinstance(source_payload_meta, dict):
            raise ValueError("wave1 candidate is missing its stable ID or payload metadata")
        relative_input = Path(str(source_payload_meta.get("relative_path", "")))
        if relative_input.is_absolute():
            raise ValueError(f"wave1 payload path must be relative: {relative_input}")
        source_path = (input_root / relative_input).resolve()
        if not source_path.is_relative_to(input_root) or not source_path.is_file():
            raise ValueError(f"wave1 source payload is missing or escapes its root: {relative_input}")
        stat = source_path.stat()
        if stat.st_size != source_payload_meta.get("size_bytes"):
            raise ValueError(f"wave1 source payload size changed: {relative_input}")
        payload = source_path.read_bytes()
        selected = candidate.get("source_archive_selection", {}).get("selected_source_match")
        if not isinstance(selected, dict):
            raise ValueError(f"wave1 candidate lacks exact archive provenance: {candidate_id}")
        if (str(selected.get("filename")) != str(source_payload_meta.get("filename"))
                or str(selected.get("virtual_path")) != str(source_payload_meta.get("virtual_path"))
                or int(selected.get("offset", -1)) != int(source_payload_meta.get("archive_offset", -2))
                or len(payload) != int(source_payload_meta.get("size_bytes", -1))):
            raise ValueError(f"wave1 source payload provenance disagrees with its report: {candidate_id}")

        source_name = str(source_payload_meta["filename"])
        source_copy_rel = Path("source_mdr") / f"{candidate_id}_{source_name}"
        source_copy = output_dir / source_copy_rel
        source_copy.parent.mkdir(parents=True, exist_ok=True)
        source_copy.write_bytes(payload)
        result: dict[str, Any] = {
            "candidate_id": candidate_id,
            "source_filename": source_name,
            "source_primary_routes": candidate.get("usages", []),
            "host_exact_filename_observation": candidate.get("host_exact_filename_observation"),
            "source_model_request_context": {
                "rigid_loader_flag": 1,
                "component_selector_call_input": -2,
                "component_selector_semantics": "wildcard/mismatch-bypass branch in FUN_00640a70",
                "runtime_selected_component": "UNKNOWN",
            },
            "source_archive_path": selected.get("archive_path"),
            "source_virtual_path": selected.get("virtual_path"),
            "source_offset": selected.get("offset"),
            "source_size_bytes": len(payload),
            "original_payload_reference": {
                "root": input_root.relative_to(ROOT).as_posix(),
                "relative_path": relative_input.as_posix(),
                "status": "REUSED_EXISTING_WAVE1_SOURCE_PAYLOAD",
            },
            "source_payload_copy": {"relative_path": source_copy_rel.as_posix(),
                                    "status": "EXACT_SOURCE_BYTES_COPIED"},
            "rewritten_model": None,
            "native_parse_status": "NOT_ATTEMPTED",
            "material_context": {
                "active_component_claimed": False,
                "selected_component_context": "UNKNOWN",
                "selector_behavior": {
                    "source_constructor_capture": "FUN_005b76c0 calls FUN_00640cb0 at 0x005b77be with captured selector argument -2",
                    "consumer_rule": "FUN_00640a70 compares selector with current rigid object +0x314; -1 derives/defaults selector and -2 bypasses the mismatch return",
                    "runtime_component_winner": "UNKNOWN",
                },
                "native_material_consumer_refs": PRIMARY_MATERIAL_EVIDENCE,
            },
            "material_fields": [],
            "bitmap_dependencies": [],
            "missing_bitmap_dependencies": [],
            "unresolved_materials": [],
            "native_tagged_candidates": [],
            "runtime_ready": False,
            "host_asset_identity_or_compatibility_established": False,
        }
        try:
            parsed = parse_mdr(payload, "CMBS", CMBS_RIGID_PROFILE, selected)
            consumed = int(parsed.get("read_trace", [])[-1]["end_offset"]) if parsed.get("read_trace") else None
            if parsed.get("format_profile") != CMBS_RIGID_PROFILE or consumed != len(payload):
                raise NativeReadError("the existing source rigid parser did not consume the reused payload to EOF")
            contexts = analyze_material_contexts(payload, selected, parsed)
            component_fields: dict[str, dict[str, Any]] = {}
            for component in contexts.get("components", []):
                for field in component.get("material_fields", []):
                    component_fields[str(field.get("field_path"))] = {
                        "component_tag": component.get("component_tag"),
                        "record_index": component.get("record_index"),
                        "active_component_claimed": False,
                    }
            fields = [field for field in parsed.get("native_string_fields", [])
                      if STRING_FIELD.fullmatch(str(field.get("field_path", "")))
                      and field.get("native_value_display")]
            result["native_parse_status"] = "COMPLETE_CMBS_NATIVE_RIGID_STRUCTURAL_PARSE"
            result["native_parse"] = {
                "profile": parsed.get("format_profile"),
                "record_count": parsed.get("outer_record_count"),
                "payload_size_bytes": len(payload),
                "consumed_through_offset": consumed,
                "material_context_component_count": len(contexts.get("components", [])),
                "active_component_selection_known": False,
            }
            materials: dict[str, list[dict[str, Any]]] = {}
            for field in fields:
                field_path = str(field["field_path"])
                material = str(field["native_value_display"])
                ref = {
                    "field_path": field_path,
                    "source_value": material,
                    "length_prefix_offset": field.get("length_prefix_offset"),
                    "stream_bytes_offset": field.get("stream_bytes_offset"),
                    "declared_byte_length": field.get("declared_byte_length"),
                    **component_fields.get(field_path, {"component_tag": None, "record_index": None,
                                                       "active_component_claimed": False}),
                }
                materials.setdefault(material, []).append(ref)
            for material, refs in sorted(materials.items(), key=lambda pair: pair[0].casefold()):
                try:
                    safe_material_target(material)
                except ValueError as exc:
                    result["unresolved_materials"].append({"material": material, "reason": str(exc),
                                                           "source_mdr_fields": refs})
                    continue
                candidates_found, missing = _bitmap_candidates(
                    material, source_entries, record_variant,
                    selection_lookup=native_lookup if native_tags is not None else None)
                result["missing_bitmap_dependencies"].extend(
                    {"material": material, "requested": missing_name, "source_mdr_fields": refs,
                     "status": "NO_EXACT_NATIVE_FILENAME_CANDIDATE"} for missing_name in missing)
                dependency_rows = []
                for item in candidates_found:
                    exact_match = item.get("selected_source_match")
                    if not isinstance(exact_match, dict):
                        dependency_rows.append({"material": material, "source_mdr_fields": refs,
                                                "role": item.get("role"),
                                                "status": item.get("archive_selection", "SOURCE_SELECTION_UNRESOLVED")})
                        continue
                    requested = str(item.get("requested_filename") or item.get("source_filename")
                                    or exact_match.get("filename", ""))
                    copied = materialize_bitmap(
                        requested, exact_match, str(item.get("role", "bitmap_candidate")),
                        candidate_id, material,
                        target_basename=requested if native_tags is not None else None)
                    dependency_rows.append({"material": material, "source_mdr_fields": refs, **copied,
                                            "source_archive_selection": item})
                result["bitmap_dependencies"].extend(dependency_rows)
                result["material_fields"].extend(refs)

            # Candidate mode: materialize every exact tagged BMP candidate
            # reported by the filename catalog. Native-context mode already
            # copied the selected entry per logical request, so unselected
            # tagged variants are deliberately not collected there.
            if native_tags is None:
                for request_key, request_name in sorted(variant_requests.items()):
                    variant = variant_catalog[request_key]
                    for item in variant.get("tagged_candidates", []):
                        source_record = item.get("source_record") or {}
                        tagged_name = str(source_record.get("filename", ""))
                        if not tagged_name.lower().endswith(".bmp") or not SAFE_BITMAP_NAME.fullmatch(tagged_name):
                            continue
                        selection = _vehicle_selection(tagged_name, source_entries)
                        tagged_match = selection.get("selected_source_match")
                        if not tagged_match:
                            result["native_tagged_candidates"].append({
                                "request": request_name, "source_filename": tagged_name,
                                "status": "TAGGED_CANDIDATE_ARCHIVE_SELECTION_UNRESOLVED",
                                "native_active_tag_winner": "UNKNOWN"})
                            continue
                        copied = materialize_bitmap(tagged_name, tagged_match, "conditional_tagged_variant_candidate",
                                                    candidate_id, request_name)
                        result["native_tagged_candidates"].append({
                            "request": request_name, "source_filename": tagged_name,
                            "tag_groups": item.get("tag_groups"), "tag_tokens": item.get("tag_tokens"),
                            "native_active_tag_winner": "UNKNOWN", **copied})

            rewrite_error = None
            if fields and not result["unresolved_materials"]:
                try:
                    rewritten, mappings, rewrite_summary = rewrite_material_strings(
                        payload, source_name, selected, CMBS_RIGID_PROFILE)
                    # Slot +0x20 reads a DWORD at string-view +0x20. Keep
                    # a proposed stem and its NUL before that native metadata.
                    # The candidate id remains provenance, not a filename part.
                    target_filename = f"{PREFIX}{source_name}"
                    proposed_stem = Path(target_filename).stem
                    if len(proposed_stem.encode("ascii")) >= 0x20:
                        raise ValueError("Prefixed model stem reaches the native string-view metadata at +0x20")
                    rewrite_rel = Path("rewritten_mdr") / target_filename
                    rewrite_path = output_dir / rewrite_rel
                    rewrite_path.parent.mkdir(parents=True, exist_ok=True)
                    rewrite_path.write_bytes(rewritten)
                    result["rewritten_model"] = {
                        "relative_path": rewrite_rel.as_posix(),
                        "filename": target_filename,
                        "proposed_native_stem": proposed_stem,
                        "proposed_native_stem_length_bytes": len(proposed_stem.encode("ascii")),
                        "native_name_identity_binding_status": "unmapped",
                        "size_bytes": len(rewritten),
                        "string_mappings": mappings,
                        "parse_and_rewrite": rewrite_summary,
                        "status": "SOURCE_RIGID_STRING_FIELDS_PREFIXED",
                        "host_compatibility_established": False,
                    }
                except (NativeReadError, ValueError, KeyError, TypeError) as exc:
                    rewrite_error = str(exc)
            else:
                rewrite_error = "no nonempty rigid.string_1 fields or one or more material names are unresolved"
            result["rewritten_model_error"] = rewrite_error
            has_missing = bool(result["missing_bitmap_dependencies"])
            if rewrite_error:
                result["status"] = "SOURCE_MATERIAL_REWRITE_UNRESOLVED"
            elif has_missing:
                result["status"] = "SOURCE_MODEL_REWRITTEN_WITH_MISSING_OR_UNRESOLVED_BITMAPS"
            else:
                result["status"] = "SOURCE_MODEL_AND_EXACT_BITMAPS_MATERIALIZED_RUNTIME_UNVERIFIED"
        except (NativeReadError, ValueError, KeyError, TypeError) as exc:
            result["native_parse_status"] = "SOURCE_RIGID_PARSE_OR_CONTEXT_UNRESOLVED"
            result["native_parse_error"] = str(exc)
            result["status"] = "SOURCE_RIGID_PARSE_OR_CONTEXT_UNRESOLVED"
        model_results.append(result)

    native_context_row = None
    native_selection_rows: list[dict[str, Any]] = []
    if native_tags is None:
        resource_variant_scope = {
            "catalog_entries": len(available_entries),
            "filename_candidates_only": True,
            "native_key_and_tag_ranking_reproduced": False,
            "tagged_candidates_materialized": True,
            "runtime_active_tag_winner": "UNKNOWN",
        }
        limits = [
            "36 or fewer existing exact CMBS source MDR payloads were reused from the wave1 isolation directory; MDR archives were not rescanned or reread for model bytes.",
            "Material fields are only dependency requests through the paired native rigid +0x2d0 consumer path; serialized record tags do not identify the active component.",
            "Native base/numbered and spaced companion requests are enumerated. The dynamic numbered cap and per-instance selector winner remain unknown.",
            "Tagged filenames are collected as conditional candidates; active-tag key construction/ranking is not reproduced and no winner is selected.",
            "Source rigid structural parse and prefix rewrite do not establish CMSF2 parsing, model identity, runtime rendering, or compatibility.",
            "Nothing is installed into mods or the game directory.",
        ]
    else:
        native_context_row = {
            "path": str(tag_context),
            "active_tags": native_tags,
            "active_tag_count": len(native_tags),
            "tag_order": "supplied order; native ordered gate/prune/erase/first-empty",
            "empty_tag_list": "EXPLICIT_DEFAULT_SELECTION_CONTEXT",
            "selection_rule": "FUN_00695A20 over +0x94 registry keys with the strict FUN_00696E20 candidate filter",
            "mode": 0,
            "applies_to": "complete BMP filename keys only",
            "runtime_environment": False,
            "scene_tag_inference": "NONE",
        }
        native_selection_rows = [_native_selection_row(selection)
                                 for _, selection in sorted(native_selections.items())]
        resource_variant_scope = {
            "catalog_entries": len(available_entries),
            "filename_candidates_only": False,
            "native_key_and_tag_ranking_reproduced": True,
            "native_selection_scope": "supplied ordered tag context only; runtime scene tags and host selection are not established",
            "unselected_tagged_variants_collected": False,
            "tagged_candidates_materialized": False,
            "runtime_active_tag_winner": "SELECTED_FOR_SUPPLIED_CONTEXT_ONLY",
        }
        limits = [
            "36 or fewer existing exact CMBS source MDR payloads were reused from the wave1 isolation directory; MDR archives were not rescanned or reread for model bytes.",
            "Material fields are only dependency requests through the paired native rigid +0x2d0 consumer path; serialized record tags do not identify the active component.",
            "Native base/numbered and spaced companion requests are enumerated. The dynamic numbered cap and per-instance selector winner remain unknown.",
            "Each logical BMP request was resolved once by the native ordered tag gate/prune/erase/first-empty rule over the +0x94 registry keys for the supplied context; only the selected archive entry was copied, under the logical target name, and unselected tagged variants were not collected.",
            "The supplied tag list is an explicit input snapshot, not an observed runtime scene state; the same request can resolve differently under another context, and host selection/rendering is not established.",
            "Source rigid structural parse and prefix rewrite do not establish CMSF2 parsing, model identity, runtime rendering, or compatibility.",
            "Nothing is installed into mods or the game directory.",
        ]

    summary = {
        "wave1_selected_source_models_reused": len(candidates),
        "source_rigid_parses_complete": sum(m.get("native_parse_status") == "COMPLETE_CMBS_NATIVE_RIGID_STRUCTURAL_PARSE" for m in model_results),
        "rewritten_source_models": sum(bool(m.get("rewritten_model")) for m in model_results),
        "models_with_missing_bitmaps": sum(bool(m.get("missing_bitmap_dependencies")) for m in model_results),
        "models_with_unresolved_material_names": sum(bool(m.get("unresolved_materials")) for m in model_results),
        "exact_source_texture_files": sum(not any("tagged_variant_candidate" in role for role in t.get("roles", [])) for t in textures.values()),
        "tagged_texture_candidate_files": sum("conditional_tagged_variant_candidate" in t.get("roles", []) for t in textures.values()),
        "native_filename_selection_requests": len(native_selections),
        "native_filename_selection_selected_requests": sum(
            isinstance(selection.get("selected_source_match"), dict) for selection in native_selections.values()),
        "host_assets_emitted": 0,
        "host_runtime_rendering_verified": False,
    }
    if native_tags is not None:
        # Distinguish native-selected copies from the conditional tagged
        # candidate files counted above; the counters above stay role-based.
        summary["native_selected_texture_files"] = len(textures)
        summary["native_selected_textures_with_tagged_source"] = sum(
            str(t.get("requested_filename", "")).casefold() != str(t.get("source_filename", "")).casefold()
            for t in textures.values())

    output = {
        "schema": "aio.cmbs.primary-model-materialization.wave2.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "host_compatibility_established": False,
        "host_primary_index_assignments": False,
        "source_payload_root": resolved_output.relative_to(ROOT.resolve()).as_posix(),
        "source_payload_root_kind": "repository_relative_path",
        "reused_wave1_report": str(input_report_path),
        "reused_wave1_payload_root": input_root.relative_to(ROOT.resolve()).as_posix(),
        "dependency_projection": str(dependencies_path),
        "source_resource_manifest": str(source_manifest_path),
        "host_resource_manifest": str(host_manifest_path),
        "native_material_consumer_evidence": PRIMARY_MATERIAL_EVIDENCE,
        "source_archive_selection": source_archives,
        "host_filename_observations": host_archives,
        "models": model_results,
        "textures": list(textures.values()),
        "native_tag_context": native_context_row,
        "resource_variant_catalog": variant_catalog,
        "resource_variant_scope": resource_variant_scope,
        "native_filename_selections": native_selection_rows,
        "summary": summary,
        "limits": limits,
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(output, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (output_dir / "primary_model_material_dependencies.json").write_text(
        json.dumps(output, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return output


def package_material_dependencies(report_path: Path, pack_root: Path) -> dict[str, Any]:
    """Copy an existing primary materialization report's source snapshots into a pack.

    The report is consumed read-only. Its payload paths are resolved against this
    module's aio root (``ROOT``), never against the caller's database directory,
    and every copied file is re-read from that isolated source root. The packaged
    copy under ``source_snapshots/primary_model_materials`` keeps the report's
    native tag context, variant scope, per-item actual source and logical target
    metadata, and adds ``package_ref`` per copied payload. Explicitly selected
    tagged variants stay selections for the supplied context only: the packaged
    component keeps ``runtime_ready=false`` and does not become a host/runtime
    asset or runtime component/tag winner.
    """
    component = _read_object(report_path, "primary model materialization report")
    if (component.get("schema") != "aio.cmbs.primary-model-materialization.wave2.v1"
            or component.get("source_title") != "CMBS" or component.get("target_title") != "CMSF2"
            or component.get("runtime_ready") is not False
            or component.get("host_compatibility_established") is not False
            or component.get("source_payload_root_kind") != "repository_relative_path"):
        raise ValueError("Primary model material candidates must retain their inactive source scope")
    source_root = (ROOT / component["source_payload_root"]).resolve()
    if not source_root.is_relative_to((ROOT / ".tmp").resolve()):
        raise ValueError("Primary material candidates must come from the isolated research directory")
    pack_root = pack_root.resolve()
    destination_root = pack_root / "source_snapshots/primary_model_materials"
    copied: dict[str, int] = {}

    def copy_payload(holder: dict, path_key: str, size: int) -> None:
        relative = Path(holder[path_key])
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("Primary material candidate path escapes its source root")
        source = (source_root / relative).resolve()
        if not source.is_relative_to(source_root) or source.stat().st_size != size:
            raise ValueError(f"Primary material candidate missing or size changed: {source}")
        destination = destination_root / relative
        if relative.as_posix() not in copied:
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, destination)
            copied[relative.as_posix()] = size
        holder["package_ref"] = destination.relative_to(pack_root).as_posix()

    for model in component["models"]:
        copy_payload(model["source_payload_copy"], "relative_path", model["source_size_bytes"])
        rewritten = model.get("rewritten_model")
        if rewritten:
            copy_payload(rewritten, "relative_path", rewritten["size_bytes"])
    for texture in component["textures"]:
        copy_payload(texture, "target_path", texture["source_size"])
    component["source_capture_root_provenance"] = component["source_payload_root"]
    component["source_payload_root"] = destination_root.relative_to(pack_root).as_posix()
    component["source_payload_root_kind"] = "package_relative_path"
    component["summary"].update(source_candidate_files_packaged=len(copied),
                                source_candidate_bytes_packaged=sum(copied.values()))
    data_dir = pack_root / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    output = data_dir / "native_primary_model_material_dependencies.json"
    with output.open("w", encoding="utf-8") as stream:
        json.dump(component, stream, ensure_ascii=False, separators=(",", ":"))
        stream.write("\n")
    return {"ref": "data/" + output.name, **component["summary"], "runtime_ready": False,
            "scope": "source research candidates only; no active host assets or runtime component/tag winner"}


def main() -> int:
    if "--shared-view-assets" in sys.argv[1:]:
        from materialize_cmbs_shared_model_views import main as shared_view_main
        argv = [argument for argument in sys.argv[1:] if argument != "--shared-view-assets"]
        return shared_view_main(argv)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dependencies", type=Path, default=DEFAULT_DEPENDENCIES)
    parser.add_argument("--source-manifest", type=Path, default=DEFAULT_SOURCE_MANIFEST)
    parser.add_argument("--host-manifest", type=Path, default=DEFAULT_HOST_MANIFEST)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--materialize-material-dependencies", action="store_true",
                        help="reuse the existing wave1 primary MDR payloads and materialize rigid bitmap dependencies; "
                             "--tag-context selects one archive entry per logical request")
    parser.add_argument("--input-report", type=Path, default=DEFAULT_MATERIAL_INPUT_REPORT,
                        help="existing wave1 primary candidate report used by material dependency mode")
    parser.add_argument("--augment-existing-report", action="store_true",
                        help="add conditional .txt fallback observations/copies to an existing report without reparsing MDR payloads")
    parser.add_argument("--tag-context", type=Path, default=None,
                        help="ordered JSON tag list for native BMP filename selection; only valid with "
                             "--materialize-material-dependencies")
    args = parser.parse_args()
    if args.tag_context is not None and not args.materialize_material_dependencies:
        print("error: --tag-context is only supported with --materialize-material-dependencies", file=sys.stderr)
        return 2
    try:
        if args.materialize_material_dependencies:
            result = materialize_material_dependencies(
                args.input_report, args.dependencies, args.source_manifest, args.host_manifest,
                args.output_dir, args.report, tag_context=args.tag_context)
        elif args.augment_existing_report:
            result = augment_existing_report(args.source_manifest, args.output_dir, args.report)
        else:
            result = materialize(args.dependencies, args.source_manifest, args.host_manifest,
                                 args.output_dir, args.report)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result["summary"], sort_keys=True))
    print(f"report: {args.report}")
    print(f"payloads: {args.output_dir}")
    return 0


def augment_existing_report(source_manifest_path: Path, output_dir: Path, report_path: Path) -> dict[str, Any]:
    output = _read_object(report_path, "existing primary model asset report")
    if output.get("schema") != "aio.cmbs.primary-model-candidates.wave1.v1" or output.get("source_title") != "CMBS":
        raise ValueError("existing report is not a CMBS primary-model candidate report")
    expected_root = output.get("source_payload_root")
    if not expected_root:
        expected_root = output_dir.resolve().relative_to(ROOT.resolve()).as_posix()
        output["source_payload_root"] = expected_root
        output["source_payload_root_kind"] = "repository_relative_path"
    resolved_root = (ROOT / expected_root).resolve() if not Path(expected_root).is_absolute() else Path(expected_root).resolve()
    if resolved_root != output_dir.resolve():
        raise ValueError(f"payload root disagrees with existing report: {resolved_root} != {output_dir.resolve()}")
    if not resolved_root.is_relative_to((ROOT / ".tmp").resolve()) or not resolved_root.is_dir():
        raise ValueError("existing payload root must be an existing aio/.tmp directory")
    manifest = _read_object(source_manifest_path, "CMBS source manifest")
    if manifest.get("schema") != "cmx2-aio-resource-manifest/v1" or manifest.get("source_title") != "CMBS":
        raise ValueError("expected the indexed CMBS source resource manifest")
    entries, archive_rows = _index_manifest_archives(manifest)
    payload_rows = [item.get("source_payload") for item in output.get("candidate_assets", []) if item.get("source_payload_materialized")]
    stat_rows = []
    for payload in payload_rows:
        relative = payload.get("relative_path")
        target = (resolved_root / str(relative)).resolve()
        if not target.is_relative_to(resolved_root) or not target.is_file():
            raise ValueError(f"recorded source payload is missing or escapes payload root: {relative}")
        stat = target.stat()
        if stat.st_size != payload.get("size_bytes"):
            raise ValueError(f"recorded source payload size changed: {relative}")
        stat_rows.append({"relative_path": relative, "size_bytes": stat.st_size, "status": "PRESENT_SIZE_MATCH"})
    expected_count = output.get("summary", {}).get("source_entries_selected")
    if type(expected_count) is not int or len(stat_rows) != expected_count:
        raise ValueError(f"existing MDR payload count disagrees with report summary: expected {expected_count!r}, found {len(stat_rows)}")
    toc_cache: dict[str, list[dict[str, Any]]] = {}
    _attach_txt_fallbacks(output.get("candidate_assets", []), entries, resolved_root, toc_cache)
    output["source_resource_manifest"] = str(source_manifest_path)
    output["indexed_archives"]["source"] = archive_rows
    output["native_txt_fallback_evidence"] = TXT_FALLBACK_EVIDENCE
    output["existing_source_payload_stat_check"] = {
        "expected_file_count": expected_count,
        "checked_file_count": len(stat_rows),
        "status": "ALL_PRESENT_SIZE_MATCH",
        "files": stat_rows,
    }
    summary = output.setdefault("summary", {})
    summary["conditional_txt_fallback_entries_selected"] = sum(bool(item.get("conditional_txt_fallback", {}).get("source_payload_materialized")) for item in output.get("candidate_assets", []))
    summary["conditional_txt_fallback_read_unresolved"] = sum(item.get("conditional_txt_fallback", {}).get("status") == "EXACT_TXT_ENTRY_READ_UNRESOLVED" for item in output.get("candidate_assets", []))
    summary["conditional_txt_fallback_lookup_count"] = len(output.get("candidate_assets", []))
    report_path.write_text(json.dumps(output, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return output


if __name__ == "__main__":
    raise SystemExit(main())
