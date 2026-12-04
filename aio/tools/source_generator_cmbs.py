#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Single reusable CMBS source generator: parse + closure + assets + coverage.

One invocation of this module (library API ``generate`` or the CLI) performs the
whole offline source-side pipeline for one explicitly identified input set:

  parse          raw sourcerecords + normalized records + the lossless
                 ``cmx2-aio-source-fields/v1`` document (one PE read and one
                 strings parse through ``parser_cmbs.parse_cmbs_sources``)
  PE closure     the personnel source-reference closure embedded in that
                 document (PE reads only; no capture provenance). Its
                 ``pe_source`` extension axis and its ``exporter_legacy`` base
                 axis are reported separately; the capture closure is the
                 ``exporter_legacy`` axis and is never summed with the
                 PE-source count. A missing failure list is ``UNKNOWN``, not 0.
  asset refs     the source-side asset-reference inventory built by
                 ``build_source_asset_references.build_document``
  coverage       the cross-source coverage/unknown-interval report built by
                 ``build_source_coverage_report.build_document``

The old parser CLI remains callable and is a thin wrapper around the same
``parse_cmbs_sources`` core, and the two builders are imported here as
libraries rather than invoked as subprocesses. ``db_import_cmbs.py`` no longer
extracts anything: it imports this run's export directory into the database
layout through ``aio/tools/source_record_input.py``, without opening the
executable again.

Input manifest
--------------
``--manifest`` names a JSON document with schema
``aio.cmx2.source-generator-inputs/v1``::

  {
    "schema": "aio.cmx2.source-generator-inputs/v1",
    "title": "CMBS",
    "root": "../..",
    "inputs": {
      "executable": {"path": "...", "provenance": "..."},
      "strings":    {"path": "...", "provenance": "..."},
      "capture":    {"path": "...", "provenance": "...", "optional": true}
    }
  }

No CMBS release version is declared or required. The actual release of a local
exe is not established anywhere in this pipeline (``binary_version_detection``
in the run index is always ``NOT_PERFORMED``), so a manifest input never has to
state one and no producer refuses an input for it. What is checked is structure:
the title must be ``CMBS``, the PE identity/table geometry/row sizes must match
the layout this extractor reads, and the records must be internally consistent.
A ``source_version`` string may still be supplied for the human record and is
copied through as-is; it is never compared.

Relative input ``path`` values resolve against the manifest's ``root`` (itself
relative to the manifest file); absolute paths are used as given. ``capture`` is
optional: when absent, capture-derived coverage domains and capture closure are
reported as ``not_provided`` (a legal empty input), not as a failure.

Inputs are read-only. Before the first write, every fixed output target (and its
``.tmp`` sibling) is checked against the manifest and every provided input with
the coverage report's ``_guard_output`` convention (resolved path plus
``samefile``); a conflict fails with exit 2 and nothing is written.

Outputs (under ``--output-dir``, written in this fixed order)
-------------------------------------------------------------
 1. raw/cmbs_formations.json                raw formation sourcerecords
 2. raw/cmbs_vehicles.json                  raw vehicle sourcerecords
 3. raw/cmbs_nations.json                   raw nation sourcerecords
 4. normalized/cmbs_formations.json         normalized formation records
 5. normalized/cmbs_vehicles.json           normalized vehicle records
 6. normalized/cmbs_nations.json            normalized nation records
 7. normalized/cmbs_names.json              Name dictionary entries
 8. source_fields/cmbs_source_fields.json   lossless source-fields document
 9. closure/cmbs_pe_closure.json            PE-embedded personnel closure
10. assets/cmbs_source_asset_references.json  source asset-reference inventory
11. coverage/cmbs_source_coverage.json     cross-source coverage report
12. run_index.json                         input/output index and checks

Record ordering is declared and implemented, not incidental: source-field
records use ``parser_cmbs.order_source_field_records`` (domain rank from
``SOURCE_FIELD_DOMAIN_ORDER``, then entity_type fallback, source_index,
raw_offset, raw_size); raw/normalized lists are ascending by record id/index;
file order is the list above. ``run_index.json.ordering`` records the rule and
the verified booleans. No record is dropped, merged or replaced to obtain the
order.

Exit codes: 0 success; 2 invalid manifest/input or parse failure; 3 artifacts
produced but the coverage audit reported errors; 4 identity conflict.
"""

import argparse
import datetime
import gc
import hashlib
import json
import os
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import build_source_asset_references as asset_references  # noqa: E402
import build_source_coverage_report as coverage_report  # noqa: E402
from parser_cmbs import (  # noqa: E402
    PERSONNEL_TEMPLATE_READER_BASE_VA,
    PERSONNEL_TEMPLATE_READER_STRIDE,
    SOURCE_FIELD_DOMAIN_ORDER,
    SOURCE_FIELD_DOMAIN_ORDER_FALLBACK,
    SOURCE_SPEC_VERSION,
    SOURCE_TITLE,
    MiniPE,
    SourceParseError,
    order_source_field_records,
    parse_cmbs_sources,
)

MANIFEST_SCHEMA = "aio.cmx2.source-generator-inputs/v1"
RUN_INDEX_SCHEMA = "aio.cmx2.source-generator-run/v1"
RUN_INDEX_NAME = "run_index.json"

# Full-table read of the 0x18-stride soldier-template array. It is kept beside
# the reachability-limited ``source_fields`` extract so the two axes can be
# compared without either pretending to be the other.
TEMPLATE_TABLE_SCHEMA = "aio.cmx2.source-soldier-template-table/v1"
TEMPLATE_TABLE_IDENTITY_DOMAIN = "CMBS soldier-template reader-row index"

# Extended read at each source record's DECLARED GEOMETRY extent (layout base +
# index * stride), not a physical row claim. One document per entity type, under
# ``source_fields/full_rows/<entity_type>.json``.
SOURCE_ROW_SCHEMA = "aio.cmx2.source-row-window-completion/v1"
SOURCE_ROW_ROLE_PREFIX = "source_row_full"

REQUIRED_INPUTS = ("executable", "strings")
OPTIONAL_INPUTS = ("capture",)

OUTPUT_LAYOUT: Tuple[Tuple[str, str], ...] = (
    ("raw_formations", "raw/cmbs_formations.json"),
    ("raw_vehicles", "raw/cmbs_vehicles.json"),
    ("raw_nations", "raw/cmbs_nations.json"),
    ("source_image", "raw/cmbs_source_image.bin"),
    ("normalized_formations", "normalized/cmbs_formations.json"),
    ("normalized_vehicles", "normalized/cmbs_vehicles.json"),
    ("normalized_nations", "normalized/cmbs_nations.json"),
    ("normalized_names", "normalized/cmbs_names.json"),
    ("source_fields", "source_fields/cmbs_source_fields.json"),
    ("template_table", "source_fields/cmbs_soldier_template_table.json"),
    ("pe_closure", "closure/cmbs_pe_closure.json"),
    ("asset_references", "assets/cmbs_source_asset_references.json"),
    ("coverage", "coverage/cmbs_source_coverage.json"),
)

EXIT_OK = 0
EXIT_INPUT = 2
EXIT_AUDIT = 3
EXIT_IDENTITY = 4

EXIT_CODE_SEMANTICS = {
    "0": "success: every artifact written and the coverage audit is clean",
    "2": "invalid manifest/input file or the source parse failed; no claim of success",
    "3": "artifacts were written but the coverage audit reported errors",
    "4": "declared identity conflict (manifest vs extractor declaration vs capture)",
}


class GeneratorError(Exception):
    """Invalid manifest or input; carries the exit code the CLI must return."""

    def __init__(self, message: str, exit_code: int = EXIT_INPUT):
        super().__init__(message)
        self.exit_code = exit_code


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _read_json(path: Path, role: str) -> Dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise GeneratorError(f"cannot read {role} at {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise GeneratorError(f"invalid JSON in {role} at {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise GeneratorError(f"{role} JSON root at {path} must be an object")
    return data


def _require_string(container: Dict[str, Any], key: str, label: str) -> str:
    value = container.get(key)
    if not isinstance(value, str) or not value.strip():
        raise GeneratorError(f"{label}.{key} must be a non-empty string")
    return value


def _resolve_path(raw: str, root: Path) -> Path:
    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = root / candidate
    return candidate.expanduser().resolve()


def _file_digest(path: Path) -> Dict[str, Any]:
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
            size += len(chunk)
    return {"size_bytes": size, "sha256": digest.hexdigest()}


def _write_json(path: Path, document: Any) -> None:
    """Writes one artifact atomically with the repository's LF convention."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    with open(temporary, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(document, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    os.replace(temporary, path)


def _write_binary_copy(path: Path, source: Path) -> Dict[str, Any]:
    """Copies a source-image byte range verbatim, streaming, one copy only.

    The whole source image is archived so no reader-visible byte is ever
    discarded by an unbounded table-capacity question. The copy is byte-exact
    and is verified against the source digest before it is published; nothing
    is decoded, embedded, or duplicated into JSON. Returns the size/digest the
    run index records for this output.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    digest = hashlib.sha256()
    size = 0
    with open(source, "rb") as reader, open(temporary, "wb") as writer:
        for chunk in iter(lambda: reader.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
            writer.write(chunk)
            size += len(chunk)
    copied = digest.hexdigest()
    if copied != _file_digest(source)["sha256"]:
        temporary.unlink(missing_ok=True)
        raise GeneratorError(
            f"source-image archive copy does not match {source}: "
            f"{copied} != the recorded digest")
    os.replace(temporary, path)
    return {"size_bytes": size, "sha256": copied}


def _guard_output_targets(targets: List[Path],
                          inputs: List[Tuple[str, Optional[Path]]]) -> None:
    """Refuses any target (or its .tmp sibling) that is one of the inputs.

    Uses the same conflict convention as
    ``build_source_coverage_report._guard_output``: resolved-path equality,
    same-file identity for existing paths, and a directory target is refused.
    Nothing has been written when this raises.
    """
    for target in targets:
        try:
            coverage_report._guard_output(target, inputs)
        except coverage_report.InputError as exc:
            raise GeneratorError(f"refusing output conflict: {exc}") from exc


def load_manifest(manifest_path: Path) -> Dict[str, Any]:
    """Loads and validates the explicit input manifest.

    Every input carries its own ``path``, ``source_version`` and ``provenance``;
    nothing is inferred or defaulted.
    """
    manifest_path = manifest_path.resolve()
    document = _read_json(manifest_path, "input manifest")
    schema = document.get("schema")
    if schema != MANIFEST_SCHEMA:
        raise GeneratorError(
            f"manifest schema must be {MANIFEST_SCHEMA!r}, got {schema!r}")

    title = _require_string(document, "title", "manifest")
    # A release label is optional free text for the human record; nothing is
    # gated on it because the local exe's release is never established.
    source_version = document.get("source_version")
    if source_version is not None and not isinstance(source_version, str):
        raise GeneratorError("manifest source_version must be a string when given")
    basis = document.get("source_version_basis")
    if basis is not None and not isinstance(basis, str):
        raise GeneratorError("manifest source_version_basis must be a string when given")

    root_value = document.get("root", ".")
    if not isinstance(root_value, str) or not root_value.strip():
        raise GeneratorError("manifest.root must be a non-empty string")
    root = _resolve_path(root_value, manifest_path.parent)

    inputs_raw = document.get("inputs")
    if not isinstance(inputs_raw, dict):
        raise GeneratorError("manifest.inputs must be an object")

    inputs: List[Dict[str, Any]] = []
    for role in REQUIRED_INPUTS + OPTIONAL_INPUTS:
        entry = inputs_raw.get(role)
        if entry is None:
            if role in REQUIRED_INPUTS:
                raise GeneratorError(f"manifest.inputs.{role} is required")
            inputs.append({
                "role": role,
                "provided": False,
                "optional": True,
                "reason": "input not provided in the manifest (legal empty input)",
            })
            continue
        if not isinstance(entry, dict):
            raise GeneratorError(f"manifest.inputs.{role} must be an object")
        raw_path = _require_string(entry, "path", f"inputs.{role}")
        provenance = _require_string(entry, "provenance", f"inputs.{role}")
        declared = entry.get("source_version")
        if declared is not None and not isinstance(declared, str):
            raise GeneratorError(f"inputs.{role}.source_version must be a string when given")
        path = _resolve_path(raw_path, root)
        if not path.is_file():
            raise GeneratorError(f"inputs.{role} path does not exist: {path}")
        optional = bool(entry.get("optional", role in OPTIONAL_INPUTS))
        record = {
            "role": role,
            "provided": True,
            "optional": optional,
            "path": str(path),
            "declared_path": raw_path,
            "declared_source_version": declared,
            "provenance": provenance,
        }
        if "schema" in entry:
            record["declared_schema"] = _require_string(
                entry, "schema", f"inputs.{role}")
        inputs.append(record)

    return {
        "manifest_path": str(manifest_path),
        "title": title,
        "source_version": source_version,
        "source_version_basis": basis,
        "root": str(root),
        "inputs": inputs,
        "document": document,
    }


def _input_by_role(manifest: Dict[str, Any], role: str) -> Optional[Dict[str, Any]]:
    for entry in manifest["inputs"]:
        if entry["role"] == role:
            return entry if entry["provided"] else None
    return None


def _check_identity(manifest: Dict[str, Any],
                    capture_document: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Binds the declared identity to the extractor and the capture input.

    The manifest value is a user declaration; the binary is never version
    detected. A disagreement fails instead of relabelling another layout's rows.
    """
    if manifest["title"] != SOURCE_TITLE:
        raise GeneratorError(
            f"manifest title {manifest['title']!r} does not match the extractor's "
            f"declared source title {SOURCE_TITLE!r}", EXIT_IDENTITY)
    # No release comparison: the declared label (if any) is recorded verbatim and
    # never used to accept or reject an input.
    identity: Dict[str, Any] = {
        "source_title": manifest["title"],
        "source_version": manifest["source_version"],
        "source_version_basis": (
            "user_declared_manifest" if manifest["source_version"] is not None
            else "not_declared"),
        "source_version_declaration_note": manifest["source_version_basis"],
        "binary_version_detection": "NOT_PERFORMED",
        "extractor_declared_source_title": SOURCE_TITLE,
        "capture_present": capture_document is not None,
    }
    if capture_document is not None:
        capture_title = capture_document.get("source_title")
        capture_version = capture_document.get("source_version")
        identity["capture_source_title"] = capture_title
        identity["capture_source_version"] = capture_version
        if capture_title != manifest["title"]:
            raise GeneratorError(
                f"capture source_title {capture_title!r} does not match manifest "
                f"title {manifest['title']!r}", EXIT_IDENTITY)
    else:
        identity["capture_source_title"] = None
        identity["capture_source_version"] = None
    return identity


def _ordered_index(values: List[Any]) -> bool:
    return values == sorted(values)


def _ordering_report(records: List[Dict[str, Any]],
                     raw_formations: List[Dict[str, Any]],
                     raw_vehicles: List[Dict[str, Any]],
                     raw_nations: List[Dict[str, Any]],
                     formations: List[Dict[str, Any]],
                     vehicles: List[Dict[str, Any]],
                     nations: List[Dict[str, Any]],
                     names: List[Dict[str, Any]]) -> Dict[str, Any]:
    canonical = order_source_field_records(records)
    return {
        "source_field_records": {
            "key": ["domain_rank", "entity_type", "source_index",
                    "raw_offset", "raw_size"],
            "domain_order": list(SOURCE_FIELD_DOMAIN_ORDER),
            "unknown_domain_fallback": SOURCE_FIELD_DOMAIN_ORDER_FALLBACK,
            "records_in_declared_order": canonical == records,
            "record_count": len(records),
        },
        "raw_and_normalized": {
            "rule": ("raw sourcerecords and normalized records are ascending by "
                     "record id/source index; the Name dictionary is ascending "
                     "by source_index"),
            "raw_formations_ascending": _ordered_index(
                [r.get("source_index") for r in raw_formations]),
            "raw_vehicles_ascending": _ordered_index(
                [r.get("source_index") for r in raw_vehicles]),
            "raw_nations_ascending": _ordered_index(
                [r.get("source_index") for r in raw_nations]),
            "normalized_formations_ascending": _ordered_index(
                [r.get("id") for r in formations]),
            "normalized_vehicles_ascending": _ordered_index(
                [r.get("id") for r in vehicles]),
            "normalized_nations_ascending": _ordered_index(
                [r.get("nation_index") for r in nations]),
            "names_ascending": _ordered_index(
                [r.get("source_index") for r in names]),
        },
        "output_write_order": {
            "declared_layout": [role for role, _ in OUTPUT_LAYOUT] + ["run_index"],
            "actual": None,  # filled by generate() from the written list
        },
        "rerun_comparison": (
            "NOT_PERFORMED: ordering is defined and checked at generation time; "
            "no second run was executed to compare bytes"),
    }


def _list_len(value: Any) -> Any:
    """Returns a list's length, or explicit ``UNKNOWN`` when it is not a list.

    A missing or mistyped failure list is never reported as zero.
    """
    return len(value) if isinstance(value, list) else "UNKNOWN"


def _read_failure_summary(value: Any) -> Dict[str, Any]:
    """Summarizes a closure read-failure mapping by kind.

    The producer stores a mapping of per-domain index lists (an empty list means
    no read failure for that kind), so the mapping's key count is not a failure
    count. A non-mapping value is reported as an explicit UNKNOWN container.
    """
    if not isinstance(value, dict):
        return {
            "container": type(value).__name__,
            "by_kind": "UNKNOWN",
            "total": "UNKNOWN",
        }
    by_kind = {
        key: (len(item) if isinstance(item, list) else "UNKNOWN")
        for key, item in sorted(value.items())
    }
    counts = [count for count in by_kind.values() if isinstance(count, int)]
    return {
        "container": "mapping",
        "by_kind": by_kind,
        "total": sum(counts) if len(counts) == len(by_kind) else "UNKNOWN",
    }


def _closure_summary(closure: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if closure is None:
        return {
            "available": False,
            "reason": ("personnel chain not produced for this run "
                       "(legal omission, not a failure)"),
            "pe_source_unresolved_reference_count": None,
            "exporter_legacy_unresolved_edge_count": None,
        }
    unresolved_source_references = closure.get("unresolved_source_references")
    unresolved_edges = closure.get("unresolved_edges")
    read_failures = closure.get("read_failures")
    return {
        "available": True,
        "schema": closure.get("schema"),
        "status": closure.get("status"),
        "edge_count": closure.get("edge_count"),
        "formation_rows": closure.get("formation_rows"),
        "resolved_formation_edges": closure.get("resolved_formation_edges"),
        "capture_required_edges": closure.get("capture_required_edges"),
        "axes": {
            "pe_source": {
                "resolution_axis": "pe_source",
                "status": closure.get("status"),
                "unresolved_source_references_is_list": isinstance(
                    unresolved_source_references, list),
                "unresolved_source_reference_count": _list_len(
                    unresolved_source_references),
                "declared_unresolved_formation_edge_count": closure.get(
                    "unresolved_formation_edge_count"),
                "unresolved_formation_edges_count": _list_len(
                    closure.get("unresolved_formation_edges")),
                "note": ("PE-source axis from the personnel closure extension; "
                         "the coverage report selects this axis for the "
                         "PE-embedded closure"),
            },
            "exporter_legacy": {
                "resolution_axis": "exporter_legacy",
                "document_status": closure.get("status"),
                "document_status_note": (
                    "inherited from the closure document's root status, which "
                    "describes the PE-source extension axis; it is provenance "
                    "only and is not a completeness statement for this axis, "
                    "whose unresolved_edges list is reported verbatim"),
                "unresolved_edge_count": _list_len(unresolved_edges),
                "unresolved_counts_by_type_tag": closure.get(
                    "unresolved_counts_by_type_tag"),
                "note": ("exporter-legacy axis present in the same closure "
                         "document's unresolved_edges list; it is a different "
                         "axis and is never added to the PE-source count"),
            },
        },
        "pe_source_unresolved_reference_count": _list_len(
            unresolved_source_references),
        "exporter_legacy_unresolved_edge_count": _list_len(unresolved_edges),
        "read_failures": _read_failure_summary(read_failures),
        "source_provenance": closure.get("source_provenance"),
        "scope_note": (
            "this closure is the source_fields document's PE-embedded closure; "
            "it is derived from PE reads only and carries no capture, host, "
            "final-asset or runtime identity"),
    }


def _capture_closure_summary(capture_document: Optional[Dict[str, Any]]
                             ) -> Dict[str, Any]:
    if capture_document is None:
        return {
            "available": False,
            "resolution_axis": None,
            "reason": "capture input not provided (legal empty input)",
            "exporter_legacy_unresolved_edge_count": None,
        }
    closure = capture_document.get("source_reference_closure")
    if not isinstance(closure, dict):
        return {
            "available": False,
            "resolution_axis": None,
            "reason": "capture input has no source_reference_closure",
            "exporter_legacy_unresolved_edge_count": None,
        }
    unresolved_edges = closure.get("unresolved_edges")
    if not isinstance(unresolved_edges, list):
        raise GeneratorError(
            "capture source_reference_closure has no unresolved_edges list; "
            "the capture closure schema (exporter_legacy axis) cannot be "
            "summarized without fabricating a count")
    return {
        "available": True,
        "schema": closure.get("schema"),
        "status": closure.get("status"),
        "resolution_axis": "exporter_legacy",
        "edge_count": closure.get("edge_count"),
        "formation_rows": closure.get("formation_rows"),
        "resolved_formation_edges": closure.get("resolved_formation_edges"),
        "capture_required_edges": closure.get("capture_required_edges"),
        "exporter_legacy_unresolved_edge_count": len(unresolved_edges),
        "unresolved_counts_by_type_tag": closure.get(
            "unresolved_counts_by_type_tag"),
        "capture_validation": closure.get("capture_validation"),
        "axis_note": (
            "capture closure is the exporter_legacy axis (`unresolved_edges`); "
            "it is reported separately from the PE-source axis and the two "
            "counts are never summed"),
        "host_fields_note": (
            "capture-derived fields include cross-title host entries; they are "
            "kept verbatim and are not used as source identity or byte evidence"),
    }


def _asset_summary(asset_document: Dict[str, Any]) -> Dict[str, Any]:
    summary = asset_document.get("summary") or {}
    g11_status = asset_document.get("g11_status") or {}
    return {
        "schema": asset_document.get("schema"),
        "g11_status": g11_status.get("status"),
        "g11_domain_total": g11_status.get("domain_total"),
        "references_total": summary.get("references_total"),
        "references_by_domain": summary.get("references_by_domain"),
        "references_by_status": summary.get("references_by_status"),
        "source_records_in_input": summary.get("source_records_in_input"),
        "source_records_byte_verified": summary.get("source_records_byte_verified"),
        "source_record_byte_mismatches": summary.get("source_record_byte_mismatches"),
        "target_windows_read": summary.get("target_windows_read"),
        "runtime_ready": asset_document.get("runtime_ready"),
        "host_mapping_emitted": asset_document.get("host_mapping_emitted"),
        "asset_existence_checked": asset_document.get("asset_existence_checked"),
        "file_extension_or_path_appended": asset_document.get(
            "file_extension_or_path_appended"),
        "winner_selected": asset_document.get("winner_selected"),
    }


def _crew_view_summary(parse_result: Dict[str, Any]) -> Dict[str, Any]:
    """Summarizes the crew view of the team family from one parse result.

    The crew view is not a second source-field family: its rows are the
    ``+0x04`` windows of the emitted ``personnel_team`` rows. The summary keeps
    the reachability counts, the resolved/unresolved edges and the view
    geometry so a run can check the crew closure without re-reading records.
    """
    metadata = parse_result.get("crew_view_source")
    if not isinstance(metadata, dict):
        return {
            "status": "not_present",
            "reason": (
                "the parse ran without the personnel chain (--skip-personnel); "
                "no crew view was read"),
        }
    reference_index = metadata.get("reference_index") or {}
    return {
        "status": "parsed",
        "schema": metadata.get("schema"),
        "entity_family": "personnel_team",
        "crew_view": metadata.get("crew_view"),
        "identity_domains": metadata.get("identity_domains"),
        "crew_reference_index": reference_index.get("crew_view"),
        "crew_definition_reference_index": reference_index.get("crew_definition"),
        "role_reference_index": reference_index.get(
            "crew_role_definition"),
        "counts": metadata.get("summary"),
        "slot_scan": metadata.get("slot_scan"),
        "link": parse_result.get("crew_view_link"),
        "read_failure_count": len(metadata.get("read_failures") or []),
        "unresolved_source_reference_count": len(
            metadata.get("unresolved_source_references") or []),
        "scope_limits": metadata.get("scope_limits"),
    }


def _coverage_summary(coverage_document: Dict[str, Any]) -> Dict[str, Any]:
    summary = coverage_document.get("summary") or {}
    audit = coverage_document.get("audit") or {}
    return {
        "schema": coverage_document.get("schema"),
        "audit_status": audit.get("status"),
        "audit_error_count": audit.get("error_count"),
        "audit_warning_count": audit.get("warning_count"),
        "domain_count": summary.get("domain_count"),
        "pe_record_count": summary.get("pe_record_count"),
        "pe_record_bytes_total": summary.get("pe_record_bytes_total"),
        "pe_unique_bytes_covered": summary.get("pe_unique_bytes_covered"),
        "pe_repeated_coverage_bytes": summary.get("pe_repeated_coverage_bytes"),
        "capture_record_count": summary.get("capture_record_count"),
        "capture_record_bytes_total": summary.get("capture_record_bytes_total"),
        "closure_available": summary.get("closure_available"),
        "closure_primary_origin": summary.get("closure_primary_origin"),
        "closure_unresolved_reference_axis": summary.get(
            "closure_unresolved_reference_axis"),
        "closure_unresolved_reference_count": summary.get(
            "closure_unresolved_reference_count"),
        "crew_view_available": summary.get("crew_view_available"),
        "crew_view_published": summary.get("crew_view_published"),
        "crew_view_rows_resolved": summary.get("crew_view_rows_resolved"),
        "crew_view_rows_unresolved": summary.get("crew_view_rows_unresolved"),
        "crew_view_slot_edges": summary.get("crew_view_slot_edges"),
        "crew_view_slot_edges_resolved": summary.get(
            "crew_view_slot_edges_resolved"),
    }


def _soldier_template_table_document(exe_path: Any) -> Dict[str, Any]:
    """Reads the whole 0x18-stride soldier-template table from the source PE.

    The extraction that feeds ``source_fields`` is reachability-limited: only
    template indices named by reachable team rows / crew slots are emitted. The
    table itself is a static, file-backed array, so the complete original bytes
    can be read offline. This document is that read, and it keeps the two axes
    apart on every row:

    * ``source_index`` is the table's own identity (``base + index * stride``);
    * ``reachable`` records whether the consumer-reachability pass emitted the
      row, and why not when it did not.

    Two coordinates describe this data and they are kept apart:

    * the PHYSICAL row base, ``0x00C41D10``: a 24-byte row whose leading dword
      is its own index. The live run is measured, not assumed - row ``i`` leads
      with ``i`` and the run stops at the first index whose leading dword is not
      itself. This is ``measured_nonzero_id_run``, NOT a proven native capacity.
    * the READER base, ``0x00C41D14`` (= physical + 4): the 20-byte payload the
      consumer reads, followed by four bytes that are the NEXT physical row's
      leading id, not this row's data.

    Both are emitted per index so neither can be mistaken for the other, and a
    row is never synthesised from the byte pattern alone: the index, the leading
    dword and the payload all have to agree before the row is recorded.
    """
    from parser_cmbs import (
        MiniPE,
        PERSONNEL_TEMPLATE_READER_BASE_VA,
        PERSONNEL_TEMPLATE_READER_PAYLOAD_BYTES,
        PERSONNEL_TEMPLATE_READER_STRIDE,
    )

    pe = MiniPE(str(exe_path))
    reader_base = PERSONNEL_TEMPLATE_READER_BASE_VA
    stride = PERSONNEL_TEMPLATE_READER_STRIDE
    payload_bytes = PERSONNEL_TEMPLATE_READER_PAYLOAD_BYTES
    physical_base = reader_base - (stride - payload_bytes)

    rows: List[Dict[str, Any]] = []
    failures: List[Dict[str, Any]] = []
    stop_reason = "scan bound reached without a break"
    index = 0
    while True:
        physical_va = physical_base + index * stride
        reader_va = reader_base + index * stride
        try:
            physical_offset = pe.va_to_file_offset(physical_va)
            physical = pe.read_bytes_at_va(physical_va, stride)
            reader = pe.read_bytes_at_va(reader_va, stride)
        except ValueError as exc:
            failures.append({"source_index": index,
                             "physical_va": f"0x{physical_va:08X}",
                             "reader_va": f"0x{reader_va:08X}",
                             "reason": str(exc)})
            stop_reason = f"index {index} is not file-backed"
            break
        physical_id = struct.unpack_from("<I", physical, 0)[0]
        if physical_id != index:
            stop_reason = (
                f"index {index} leads with {physical_id}, not {index}; the live "
                f"id run ends at index {index - 1}")
            break
        rows.append({
            "source_index": index,
            "physical_va": f"0x{physical_va:08X}",
            "physical_file_offset": physical_offset,
            "physical_row_bytes": stride,
            "physical_raw_bytes": physical.hex(),
            "reader_va": f"0x{reader_va:08X}",
            "reader_payload_bytes": payload_bytes,
            "reader_payload_hex": reader[:payload_bytes].hex(),
            "reader_window_trailing_hex": reader[payload_bytes:].hex(),
            "reader_window_trailing_is": "next physical row's leading id",
            "identity_domain": TEMPLATE_TABLE_IDENTITY_DOMAIN,
        })
        index += 1
        if index > 1 << 16:
            stop_reason = "safety stop after 65536 indices"
            break

    return {
        "schema": TEMPLATE_TABLE_SCHEMA,
        "source_title": SOURCE_TITLE,
        "source_version": SOURCE_SPEC_VERSION,
        "entity_type": "personnel_soldier_template",
        "identity_domain": TEMPLATE_TABLE_IDENTITY_DOMAIN,
        "read_geometry": {
            "physical_base_va": f"0x{physical_base:08X}",
            "reader_base_va": f"0x{reader_base:08X}",
            "base_relationship": (
                "reader_base = physical_base + 4; the reader's last four bytes "
                "of a 24-byte window are the NEXT physical row's leading id"),
            "stride_bytes": stride,
            "payload_bytes": payload_bytes,
            "row_extent_bytes": stride,
            "id_rule": (
                "the physical row's leading dword equals its own index; the live "
                "run is the prefix where that holds"),
            "file_backed_only": (
                "every row is read through MiniPE's strict section-extent check; "
                "a range that would come from zero-fill or another section is "
                "reported in read_failures instead of being emitted"),
        },
        "identity_note": (
            "source_index is this table's own index at the physical base. "
            "Team-table rows (0x00B88890 + index*0x54, and the +0x04 crew view of "
            "the same rows) are a different identity domain and are never emitted "
            "here, retired template indices included."),
        "read_failures": failures,
        "capacity": {
            "rows": len(rows),
            "first_index": rows[0]["source_index"] if rows else None,
            "last_index": rows[-1]["source_index"] if rows else None,
            "measurement": (
                "measured_nonzero_id_run - the contiguous prefix whose physical "
                "leading dword equals the index"),
            "stop_reason": stop_reason,
            "not_proven": (
                "this is NOT a native table capacity. The rows after the id run "
                "belong to other structures and are not read as template rows; "
                "the runtime allocator origin stays UNKNOWN."),
        },
        "rows": rows,
    }


def _full_rows_for_short_records(source_fields_path: Path,
                                 exe_path: Any) -> Dict[str, Any]:
    """Reads the row at each shortened source record's declared geometry extent.

    ``source_fields`` publishes a consumer window for several entity types: the
    record's ``raw_bytes`` is the slice the native reader touches (8 of 60, 4 of
    552, 12 of 20, ...). Those windows are correct and stay untouched - this
    document adds the remaining bytes of the DECLARED GEOMETRY WINDOW
    (``layout base_va + source_index * stride``) and never reinterprets any
    field.

    The declared base is NOT proven to be the physical row base: an index times
    a stride is an address expression, not a proof of row identity. The extent
    is therefore recorded as ``read_origin`` + ``consumer_window_extent`` and
    must not be read as a physical full row.

    Eligibility is checked, not assumed: a record qualifies only when its own
    ``raw_va`` equals the layout's ``base_va + source_index * stride`` and its
    published bytes are the exact prefix of the extent at that address. A record
    that is a deduplicated window over another entity's table (or that does not
    sit at its declared base) is reported as ineligible instead of being read,
    because its index is not an address of the row it names.

    The read goes through MiniPE's strict file-backed check, so a range that the
    image does not fully back is reported as unresolved rather than read from
    zero-fill.
    """
    from parser_cmbs import MiniPE

    source_fields = json.loads(source_fields_path.read_text(encoding="utf-8"))
    layouts = source_fields.get("row_layouts") or {}
    pe = MiniPE(str(exe_path))

    documents: Dict[str, Any] = {}
    for record in source_fields.get("records") or []:
        entity_type = record.get("entity_type")
        layout = layouts.get(entity_type) or {}
        stride = layout.get("stride")
        base_va = layout.get("base_va")
        if not stride or not base_va:
            continue
        raw_size = record.get("raw_size")
        if raw_size is None or raw_size >= stride:
            continue

        entry = documents.setdefault(entity_type, {
            "schema": SOURCE_ROW_SCHEMA,
            "source_title": SOURCE_TITLE,
            "source_version": SOURCE_SPEC_VERSION,
            "entity_type": entity_type,
            "identity_domain": (layout.get("source_geometry") or {}).get(
                "identity_domain") or layout.get("count_scope"),
            "read_geometry": {
                "base_va": base_va,
                "stride_bytes": stride,
                "published_window_bytes": raw_size,
                "consumer_window_extent_bytes": stride,
                "rule": (
                    "raw_va == base_va + source_index * stride and the published "
                    "bytes are a prefix; both are checked per record. The base is "
                    "the layout's declared base, not a proven physical origin."),
            },
            "naming": "declared_geometry_window (not 'physical full row')",
            "coordinates": (
                "declared layout base_va + source_index * stride, i.e. the "
                "DECLARED GEOMETRY WINDOW. This is NOT proven to be the physical "
                "row base; the row id/identity is not established merely from the "
                "stride. Recorded as read_origin + consumer_window_extent only."),
            "read_origin": (
                "layout-declared base_va plus source_index * stride; no other "
                "origin is claimed"),
            "unproven": [
                "the declared base is the physical row base",
                "native table capacity",
                "that the unread tail belongs to this record rather than to a "
                "neighbouring structure",
            ],
            "rows": [],
            "ineligible": [],
            "read_failures": [],
            "consumer_views_untouched": (
                "source_fields keeps its consumer windows unchanged; this document "
                "is additional bytes, not a replacement and not a re-decode"),
            "native_capacity_status": layout.get("native_capacity_status") or "UNKNOWN",
        })

        source_index = record.get("source_index")
        row_va = int(base_va, 16) + source_index * stride
        declared_va = int(record.get("raw_va"), 16)
        if declared_va != row_va:
            entry["ineligible"].append({
                "source_index": source_index,
                "declared_va": record.get("raw_va"),
                "layout_row_va": f"0x{row_va:08X}",
                "reason": (
                    "the record is a window over another entity's table, or its "
                    "index is not an address of this layout; reading a full row "
                    "here would invent a coordinate"),
            })
            continue
        try:
            file_offset = pe.va_to_file_offset(row_va)
            full_row = pe.read_bytes_at_va(row_va, stride)
        except ValueError as exc:
            entry["read_failures"].append({
                "source_index": source_index,
                "row_va": f"0x{row_va:08X}",
                "reason": str(exc),
            })
            continue
        published = record.get("raw_bytes") or ""
        if not full_row.hex().startswith(published):
            entry["ineligible"].append({
                "source_index": source_index,
                "declared_va": record.get("raw_va"),
                "layout_row_va": f"0x{row_va:08X}",
                "reason": (
                    "the published bytes are not a prefix of the row at the "
                    "declared coordinate; the layout cannot be confirmed"),
            })
            continue
        entry["rows"].append({
            "source_index": source_index,
            "row_va": f"0x{row_va:08X}",
            "file_offset": file_offset,
            "full_row_bytes": stride,
            "full_row_hex": full_row.hex(),
            "published_window_bytes": raw_size,
            "published_window_hex": published,
            "unread_tail_hex": full_row[raw_size:].hex(),
        })

    return documents


def generate(manifest_path: Path, output_dir: Path, *,
             skip_personnel: bool = False, force: bool = False) -> Dict[str, Any]:
    """Runs the single-source pipeline and returns the run index document."""
    manifest = load_manifest(manifest_path)
    output_dir = output_dir.resolve()
    index_path = output_dir / RUN_INDEX_NAME
    if index_path.exists() and not force:
        raise GeneratorError(
            f"{index_path} already exists; pass --force to overwrite a previous "
            f"run's index")

    # Inputs are read-only: refuse any fixed output target (or its temporary
    # sibling) that resolves to the manifest or a provided input. This runs
    # before the first write, so a conflict leaves the filesystem untouched.
    guard_inputs: List[Tuple[str, Optional[Path]]] = [
        ("manifest", Path(manifest["manifest_path"]))
    ]
    for entry in manifest["inputs"]:
        if entry["provided"]:
            guard_inputs.append((entry["role"], Path(entry["path"])))
    guard_targets: List[Path] = []
    for _role, relative in OUTPUT_LAYOUT:
        target = output_dir / relative
        guard_targets.append(target)
        guard_targets.append(target.with_name(target.name + ".tmp"))
    guard_targets.append(index_path)
    guard_targets.append(index_path.with_name(index_path.name + ".tmp"))
    _guard_output_targets(guard_targets, guard_inputs)

    executable = _input_by_role(manifest, "executable")
    strings = _input_by_role(manifest, "strings")
    capture_entry = _input_by_role(manifest, "capture")
    if executable is None or strings is None:
        raise GeneratorError("manifest is missing a required executable/strings input")

    capture_document: Optional[Dict[str, Any]] = None
    capture_path: Optional[Path] = None
    if capture_entry is not None:
        capture_path = Path(capture_entry["path"])
        capture_document = _read_json(capture_path, "capture")
        declared_schema = capture_entry.get("declared_schema")
        actual_schema = capture_document.get("schema")
        if declared_schema is not None and actual_schema != declared_schema:
            raise GeneratorError(
                f"capture schema {actual_schema!r} does not match the manifest's "
                f"declared {declared_schema!r}")

    identity = _check_identity(manifest, capture_document)
    capture_meta = None
    if capture_document is not None:
        capture_meta = {
            "schema": capture_document.get("schema"),
            "source_title": capture_document.get("source_title"),
            "source_version": capture_document.get("source_version"),
        }
    # Summarize the capture closure now, before any write: a capture closure
    # that cannot be summarized (missing unresolved_edges) fails without
    # leaving partial artifacts.
    capture_summary = _capture_closure_summary(capture_document)
    if capture_document is not None:
        capture_document = None
        gc.collect()

    started_at = _utc_now()
    try:
        result = parse_cmbs_sources(
            executable["path"], strings["path"],
            skip_personnel=skip_personnel)
    except (SourceParseError, ValueError, OSError) as exc:
        raise GeneratorError(f"source parse failed: {exc}") from exc

    validation = result["validation"]
    source_fields_document = result["source_fields_document"]
    if source_fields_document.get("source_title") != manifest["title"]:
        raise GeneratorError(
            f"source-fields document title "
            f"{source_fields_document.get('source_title')!r} does not match the "
            f"manifest title {manifest['title']!r}", EXIT_IDENTITY)
    # The release label carried by the extractor's own document is recorded, not
    # compared: no CMBS release is established for the local exe.

    records = result["field_records"]
    ordering = _ordering_report(
        records,
        result["raw_formations"], result["raw_vehicles"], result["raw_nations"],
        result["formations"], result["vehicles"], result["nations"],
        result["names"],
    )

    pe_closure = source_fields_document.get("source_reference_closure")
    pe_closure_summary = _closure_summary(pe_closure)
    crew_view_summary = _crew_view_summary(result)

    written: List[Dict[str, Any]] = []

    def emit(role: str, relative: str, document: Any,
             counts: Optional[Dict[str, Any]] = None) -> None:
        target = output_dir / relative
        _write_json(target, document)
        entry = {
            "index": len(written) + 1,
            "role": role,
            "path": str(target),
            "path_from_output_dir": relative,
            "schema": document.get("schema") if isinstance(document, dict) else None,
            "record_counts": counts or {},
        }
        entry.update(_file_digest(target))
        written.append(entry)

    emit("raw_formations", "raw/cmbs_formations.json", result["raw_formations"],
         {"records": len(result["raw_formations"])})
    emit("raw_vehicles", "raw/cmbs_vehicles.json", result["raw_vehicles"],
         {"records": len(result["raw_vehicles"])})
    emit("raw_nations", "raw/cmbs_nations.json", result["raw_nations"],
         {"records": len(result["raw_nations"])})

    # Byte-exact archive of the source image itself. This is the lossless
    # holding of every source byte: it is a streaming copy verified against the
    # manifest executable's digest, never decoded, never embedded in JSON and
    # never duplicated. It does not stand in for any parsed output and makes no
    # runtime-consumption claim - the parse stays inside its proven ranges while
    # this archive keeps the rest of the image available for later work.
    source_image_target = output_dir / "raw/cmbs_source_image.bin"
    source_image_record = _write_binary_copy(
        source_image_target, Path(executable["path"]))
    written.append({
        "index": len(written) + 1,
        "role": "source_image",
        "path": str(source_image_target),
        "path_from_output_dir": "raw/cmbs_source_image.bin",
        "schema": None,
        "record_counts": {"files": 1},
        "source_identity": {
            "role": "executable",
            "path": str(Path(executable["path"])),
            "declared_source_version": executable.get(
                "declared_source_version"),
            "source_version": manifest["source_version"],
            "copy_is_byte_exact": True,
            "note": ("verbatim copy of the manifest executable; the parse does "
                     "not read this archive and no runtime claim is made about "
                     "any byte it holds"),
        },
        **source_image_record,
    })

    # Every remaining declared input is archived the same way, so a byte the
    # parser never interprets is still traceable to its origin without relying
    # on a digest or on a document that embeds a derived copy of it. Each file
    # is copied once, under raw/input/, and skipped when it would duplicate the
    # executable archive above.
    archived_paths = {Path(executable["path"]).resolve()}
    for entry in manifest["inputs"]:
        if not entry["provided"] or entry["role"] == "executable":
            continue
        input_path = Path(entry["path"])
        if not input_path.is_file():
            raise GeneratorError(
                f"manifest input {entry['role']} is not a file: {input_path}")
        if input_path.resolve() in archived_paths:
            continue
        archived_paths.add(input_path.resolve())
        relative = Path("raw/input") / input_path.name
        target = output_dir / relative
        record = _write_binary_copy(target, input_path)
        written.append({
            "index": len(written) + 1,
            "role": f"source_input:{entry['role']}",
            "path": str(target),
            "path_from_output_dir": relative.as_posix(),
            "schema": None,
            "record_counts": {"files": 1},
            "source_identity": {
                "role": entry["role"],
                "path": str(input_path),
                "declared_path": entry.get("declared_path"),
                "declared_source_version": entry.get(
                    "declared_source_version"),
                "declared_schema": entry.get("declared_schema"),
                "source_version": manifest["source_version"],
                "copy_is_byte_exact": True,
                "note": ("verbatim copy of this manifest input; no document in "
                         "this run embeds it, and nothing here asserts that the "
                         "parser read every byte of it"),
            },
            **record,
        })

    manifest_target = output_dir / "raw/input" / Path(
        manifest["manifest_path"]).name
    manifest_record = _write_binary_copy(
        manifest_target, Path(manifest["manifest_path"]))
    written.append({
        "index": len(written) + 1,
        "role": "source_input:manifest",
        "path": str(manifest_target),
        "path_from_output_dir": manifest_target.relative_to(
            output_dir).as_posix(),
        "schema": None,
        "record_counts": {"files": 1},
        "source_identity": {
            "role": "manifest",
            "path": manifest["manifest_path"],
            "declared_source_version": manifest["source_version"],
            "copy_is_byte_exact": True,
            "note": ("verbatim copy of the input manifest that produced this "
                     "run; the run index still records its own resolved view"),
        },
        **manifest_record,
    })
    emit("normalized_formations", "normalized/cmbs_formations.json",
         result["formations"], {"records": len(result["formations"])})
    emit("normalized_vehicles", "normalized/cmbs_vehicles.json",
         result["vehicles"], {"records": len(result["vehicles"])})
    emit("normalized_nations", "normalized/cmbs_nations.json",
         result["nations"], {"records": len(result["nations"])})
    emit("normalized_names", "normalized/cmbs_names.json", result["names"],
         {"records": len(result["names"])})
    emit("source_fields", "source_fields/cmbs_source_fields.json",
         source_fields_document,
         {"records": validation["source_field_records"],
          "entity_type_counts": validation["source_field_entity_type_counts"],
          "raw_bytes_total": validation["raw_bytes_total"],
          "decoded_bytes_total": validation["decoded_bytes_total"],
          "unknown_bytes_total": validation["unknown_bytes_total"],
          "overlap_bytes_total": validation["overlap_bytes_total"]})

    # The full 0x18-stride table read, annotated with the reachability axis the
    # source_fields document uses. Reachability is copied, never recomputed: a
    # row the consumer pass did not reach keeps reachable=false and carries the
    # reason that pass recorded, so the two outputs can never disagree.
    template_table = _soldier_template_table_document(executable["path"])
    reached_templates = {
        record.get("source_index"): record for record in records
        if record.get("entity_type") == "personnel_soldier_template"}
    reachable_rows = 0
    for row in template_table["rows"]:
        record = reached_templates.get(row["source_index"])
        if record is None:
            row["reachable"] = False
            row["reachability_source"] = "not_referenced_by_reachable_consumers"
        else:
            row["reachable"] = True
            reachable_rows += 1
            row["reachability_source"] = "source_fields"
            # source_fields publishes the whole 24-byte reader window (20-byte
            # payload + the next row's leading id), so the cross-check is
            # window-to-window, not payload-to-window.
            window_hex = (row["reader_payload_hex"]
                          + row["reader_window_trailing_hex"])
            if record.get("raw_bytes") != window_hex:
                raise GeneratorError(
                    "soldier-template row "
                    f"{row['source_index']} differs between the reader-window read "
                    "and the reachability-limited source_fields extract")
    template_table["reachability"] = {
        "reached_rows": reachable_rows,
        "unreached_rows": len(template_table["rows"]) - reachable_rows,
        "axis_note": (
            "reachable means the consumer pass emitted a source_fields row for "
            "this index; it is not a capacity and not a validity claim"),
        "cross_check": (
            "every row reached by the consumer pass was compared byte-for-byte "
            "against this full-table read and the run fails on any difference"),
    }
    emit("template_table", "source_fields/cmbs_soldier_template_table.json",
         template_table,
         {"rows": len(template_table["rows"]),
          "reachable_rows": reachable_rows,
          "last_index": template_table["capacity"]["last_index"]})

    # Extended reads at each source record's declared geometry extent. The
    # consumer windows source_fields publishes stay exactly as they are; this
    # only adds the remaining bytes of the layout-declared base + index * stride
    # window, which is not a proven physical row.
    full_rows = _full_rows_for_short_records(
        output_dir / "source_fields/cmbs_source_fields.json",
        executable["path"])
    full_row_totals = {"types": 0, "rows": 0, "ineligible": 0,
                       "read_failures": 0}
    for entity_type in sorted(full_rows):
        document = full_rows[entity_type]
        emit(f"{SOURCE_ROW_ROLE_PREFIX}:{entity_type}",
             f"source_fields/full_rows/{entity_type}.json", document,
             {"rows": len(document["rows"]),
              "ineligible": len(document["ineligible"]),
              "read_failures": len(document["read_failures"])})
        full_row_totals["types"] += 1
        full_row_totals["rows"] += len(document["rows"])
        full_row_totals["ineligible"] += len(document["ineligible"])
        full_row_totals["read_failures"] += len(document["read_failures"])
    if pe_closure is not None:
        emit("pe_closure", "closure/cmbs_pe_closure.json", pe_closure,
             {"edges": pe_closure.get("edge_count"),
              "pe_source_unresolved_reference_count":
                  pe_closure_summary.get("pe_source_unresolved_reference_count"),
              "exporter_legacy_unresolved_edge_count":
                  pe_closure_summary.get("exporter_legacy_unresolved_edge_count"),
              "axis_note": ("the PE closure document carries a pe_source "
                            "extension axis and an exporter_legacy base axis; "
                            "the two counts are reported separately")})

    # The parse result is no longer needed for generation; release it before the
    # builders re-read the source-fields artifact so peak memory stays bounded.
    result["source_fields_document"] = None
    result["field_records"] = None
    source_fields_document = None
    records = None
    del result
    gc.collect()

    source_fields_path = output_dir / "source_fields/cmbs_source_fields.json"
    try:
        asset_document = asset_references.build_document(
            source_fields_path, Path(executable["path"]))
    except ValueError as exc:
        raise GeneratorError(f"asset-reference build failed: {exc}") from exc
    emit("asset_references", "assets/cmbs_source_asset_references.json",
         asset_document, {"references_total": (
             asset_document.get("summary") or {}).get("references_total")})
    asset_summary = _asset_summary(asset_document)

    coverage_document = coverage_report.build_document(
        source_fields_path, capture_path, None)
    emit("coverage", "coverage/cmbs_source_coverage.json", coverage_document,
         {"pe_records": (coverage_document.get("summary") or {}).get(
             "pe_record_count")})
    coverage_summary = _coverage_summary(coverage_document)

    inputs: List[Dict[str, Any]] = []
    for entry in manifest["inputs"]:
        if not entry["provided"]:
            inputs.append({
                "role": entry["role"],
                "provided": False,
                "optional": entry["optional"],
                "reason": entry["reason"],
            })
            continue
        path = Path(entry["path"])
        record = {
            "role": entry["role"],
            "provided": True,
            "optional": entry["optional"],
            "path": str(path),
            "declared_path": entry["declared_path"],
            "declared_source_version": entry["declared_source_version"],
            "provenance": entry["provenance"],
        }
        if "declared_schema" in entry:
            record["declared_schema"] = entry["declared_schema"]
        record.update(_file_digest(path))
        if entry["role"] == "capture" and capture_meta is not None:
            record["schema"] = capture_meta["schema"]
            record["source_title"] = capture_meta["source_title"]
            record["source_version"] = capture_meta["source_version"]
        if entry["role"] == "executable":
            record["role_detail"] = (
                "read-only PE32 source parse; image base and section geometry are "
                "recorded in the source-fields document")
        if entry["role"] == "strings":
            record["role_detail"] = (
                "single strings parse shared by the Name dictionary and the "
                "source_text_sections evidence")
        inputs.append(record)

    audit_errors = coverage_summary.get("audit_error_count") or 0
    byte_mismatches = asset_summary.get("source_record_byte_mismatches") or 0
    failures = {
        "coverage_audit_error_count": audit_errors,
        "coverage_audit_warning_count": coverage_summary.get("audit_warning_count"),
        "source_record_byte_mismatches": byte_mismatches,
        "parse_validation": "PASSED",
    }
    if audit_errors or byte_mismatches:
        status = "FAILED_CHECKS"
        exit_code = EXIT_AUDIT
    else:
        status = "OK"
        exit_code = EXIT_OK

    run_index = {
        "schema": RUN_INDEX_SCHEMA,
        "generated_at_utc": _utc_now(),
        "started_at_utc": started_at,
        "status": status,
        "exit_code": exit_code,
        "exit_code_semantics": EXIT_CODE_SEMANTICS,
        "run": {
            "generator": "aio/tools/source_generator_cmbs.py",
            "library_entry": "source_generator_cmbs.generate",
            "argv": list(sys.argv),
            "cwd": str(Path.cwd()),
            "python": sys.version.split()[0],
            "manifest_path": manifest["manifest_path"],
            "root": manifest["root"],
            "output_dir": str(output_dir),
            "skip_personnel": skip_personnel,
        },
        "identity": identity,
        "inputs": inputs,
        "ordering": ordering,
        "states": {
            "legal_empty": {
                "capture_provided": capture_meta is not None,
                "capture_closure_available": capture_summary.get("available"),
                "asset_reference_empty_string": (
                    asset_summary.get("references_by_status") or {}
                ).get("empty_string"),
                "asset_reference_zero_no_model": (
                    asset_summary.get("references_by_status") or {}
                ).get("zero_no_model"),
                "note": ("an absent optional capture input is a legal empty "
                         "input, not a failure; empty_string and zero_no_model "
                         "are legal source states, not unresolved references"),
            },
            "unresolved": {
                "note": ("closure axes are reported separately and are never "
                         "summed; a missing list is UNKNOWN, not zero"),
                "pe_source": {
                    "origin": "pe_embedded",
                    "status": pe_closure_summary.get("status"),
                    "unresolved_source_reference_count": pe_closure_summary.get(
                        "pe_source_unresolved_reference_count"),
                },
                "exporter_legacy": {
                    "origin": "pe_embedded base closure",
                    "unresolved_edge_count": pe_closure_summary.get(
                        "exporter_legacy_unresolved_edge_count"),
                    "capture_embedded_unresolved_edge_count": capture_summary.get(
                        "exporter_legacy_unresolved_edge_count"),
                },
                "coverage_selected_axis": coverage_summary.get(
                    "closure_unresolved_reference_axis"),
                "coverage_selected_unresolved_count": coverage_summary.get(
                    "closure_unresolved_reference_count"),
            },
            "failures": failures,
            "asset_reference_statuses": asset_summary.get("references_by_status"),
        },
        "checks": {
            "source_fields": {
                "records": validation["source_field_records"],
                "entity_type_counts": validation["source_field_entity_type_counts"],
                "raw_bytes_total": validation["raw_bytes_total"],
                "decoded_bytes_total": validation["decoded_bytes_total"],
                "unknown_bytes_total": validation["unknown_bytes_total"],
                "overlap_bytes_total": validation["overlap_bytes_total"],
                "accounting_consistent": (
                    validation["decoded_bytes_total"]
                    + validation["unknown_bytes_total"]
                    == validation["raw_bytes_total"]),
            },
            "pe_closure": pe_closure_summary,
            "capture_closure": capture_summary,
            "crew_view": crew_view_summary,
            "asset_references": asset_summary,
            "coverage": coverage_summary,
            "template_table": {
                "rows": len(template_table["rows"]),
                "reachable_rows": reachable_rows,
                "last_index": template_table["capacity"]["last_index"],
                "capacity_measurement": template_table["capacity"]["measurement"],
            },
            "source_row_completion": full_row_totals,
            "source_image": {
                "role": "verbatim archive of the manifest executable",
                "size_bytes": source_image_record["size_bytes"],
                "sha256": source_image_record["sha256"],
            },
        },
        "outputs": written,
        "limitations": [
            "source-side only: no game process, attach, injection, driver, "
            "network access, host pack or runtime claim",
            "G11 asset identity, final asset name, host mapping and winner "
            "selection stay unproven; runtime_ready and host_mapping_emitted "
            "remain false when the asset inventory reports them",
            "capture-derived host/cross-title fields are preserved verbatim and "
            "are not promoted to source evidence",
            "generated_at timestamps make byte-identical reruns unverified; the "
            "declared ordering is checked at generation time only",
        ],
    }
    ordering["output_write_order"]["actual"] = (
        [entry["role"] for entry in written] + ["run_index"])

    _write_json(index_path, run_index)
    return run_index


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Single CMBS source generator: parse, PE closure, asset-reference "
            "inventory and coverage from one explicit input manifest."
        )
    )
    parser.add_argument("--manifest", type=Path, required=True,
                        help="aio.cmx2.source-generator-inputs/v1 input manifest")
    parser.add_argument("--output-dir", type=Path, required=True,
                        help="directory for every run output (created if absent)")
    parser.add_argument("--skip-personnel", action="store_true",
                        help="skip the G06 personnel chain and its PE closure")
    parser.add_argument("--force", action="store_true",
                        help="overwrite a previous run_index.json in --output-dir")
    args = parser.parse_args(argv)

    try:
        index = generate(args.manifest, args.output_dir,
                         skip_personnel=args.skip_personnel, force=args.force)
    except GeneratorError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return exc.exit_code

    print(json.dumps({
        "output": str((args.output_dir / RUN_INDEX_NAME).resolve()),
        "status": index["status"],
        "exit_code": index["exit_code"],
        "source_title": index["identity"]["source_title"],
        "source_version": index["identity"]["source_version"],
        "source_version_basis": index["identity"]["source_version_basis"],
        "binary_version_detection": index["identity"][
            "binary_version_detection"],
        "outputs_written": len(index["outputs"]),
        "source_field_records": index["checks"]["source_fields"]["records"],
        "source_field_entity_types": len(index["checks"]["source_fields"][
            "entity_type_counts"]),
        "pe_closure_edges": index["checks"]["pe_closure"].get("edge_count"),
        "pe_source_unresolved_references": index["checks"]["pe_closure"].get(
            "pe_source_unresolved_reference_count"),
        "exporter_legacy_unresolved_edges": index["checks"]["pe_closure"].get(
            "exporter_legacy_unresolved_edge_count"),
        "capture_exporter_legacy_unresolved_edges": index["checks"][
            "capture_closure"].get("exporter_legacy_unresolved_edge_count"),
        "capture_closure_axis": index["checks"]["capture_closure"].get(
            "resolution_axis"),
        "asset_references_total": index["checks"]["asset_references"].get(
            "references_total"),
        "asset_g11_status": index["checks"]["asset_references"].get("g11_status"),
        "coverage_audit_status": index["checks"]["coverage"].get("audit_status"),
        "coverage_audit_error_count": index["checks"]["coverage"].get(
            "audit_error_count"),
    }, ensure_ascii=False))
    return index["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
