#!/usr/bin/env python3
"""Materialize the shared CMBS->CMSF2 model-name-view union and its source assets.

This is the permanent demand-driven producer for the 0x30 table at 0xA86F64
(primary model names, metadata and smallarm launcher tags) plus the namespaced
CMBS source assets those rows request, and the typed asset registry for the
separate 0x28 Ammo model-view table.  It replaces the hand-built wave artifacts:
no fixed 400..402 layout, no zero gap, no unprefixed view stem, no hand-edited
row JSON.

Inputs are the real root products:

* ``--primary-demand``: the primary producer's ``aio.primary-producer-demand.v1``
  document (one ``model_views[]`` entry per demanded source view).  This is
  required for a production run and is the exact entry set and order; every
  entry is verified against the captured source 0x30 records before a row is
  built.
* ``--primary-requests`` / ``--primary-consumption`` / ``--class1-bindings`` /
  ``--appearance-rows``: root closure documents used only with the explicit
  ``--derive-primary-demand`` development escape.  Without an explicit demand
  the scope rows are derived from their ``required_source_primary_rows`` /
  resolved rows / class-1 payload rows / appearance condition requirements, and
  every nonzero +0x178/+0x17C view of those rows becomes a demand entry.  A
  derived set is not proof that it equals the current producer demand, so the
  production path refuses it unless that escape is requested.
* ``--launcher-demand``: a typed tag demand document (``tag_entries`` /
  ``tag_requirements``).  A source-only demand document -- ``source_tag`` + the three
  metadata dwords + the source ``legacy_index``, no host allocation -- is accepted as
  is: only the two proven native launcher rows (232/233) are host aliases, and any
  other ``legacy_index`` is recorded as source bookkeeping instead of being taken as a
  host row.  This keeps the producer independent of the full smallarm union while all
  consumers still share the one allocation below.
* ``--ammo-private-model-views``: the Ammo producer's 0x28 private-view rows;
  only the asset side is produced here, never a second 0x28 table row set.

Outputs (under an isolated ``aio/.tmp`` root):

* ``data/name_view_union.json`` -- the flat loadable shared-union rows document
  (``aio.cmx2.name-view-union.v1``) consumed by the runtime loader.
* ``data/primary_model_view_extension.json`` -- ``aio.primary-model-view-extension.v2``
  with contiguous target indices starting at 328 in entry order.
* ``data/launcher_tag_view_mapping.json`` -- source tag -> union index mapping
  for the launcher producer.
* ``data/ammo_model_view_asset_registry.json`` -- source token -> namespaced
  model/texture registry for the Ammo producer.
* ``data/pack_asset_index.json`` -- the pack consumer index (``aio.cmx2.pack-asset-index.v1``).
* ``assets/models`` / ``assets/textures`` -- staged namespaced MDR/BMP files.
* ``report.json`` -- provenance, allocation, explicit source gaps and limits.

Nothing here installs, launches, edits an executable, writes a generated header
or claims runtime rendering.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import struct
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable, Optional

import pefile

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIR))

from build_resource_manifest import apply_cmbs_archive_selection, index_archive  # noqa: E402
from export_cmbs_material_contexts import analyze_material_contexts  # noqa: E402
from materialize_cmbs_bmp2m_slice import (  # noqa: E402
    PREFIX,
    STRING_FIELD,
    exact_entry_bytes,
    rewrite_material_strings,
)
# One native bitmap request shape for every material-dependent producer: the
# verified SOURCE FUN_006409A0 / HOST FUN_006396D0 sequence (index-0 base, the
# `<name> 1.bmp` alternative, numbered candidates, spaced companions).  Reusing
# the vehicle/material producer's implementation keeps a single rule instead of
# a second, narrower request list here.  The same producer owns the verified
# missing-bitmap policy: a required index-0 name absent from the complete
# indexed universe is the source title's own state, and both titles build the
# engine's 2x2 opaque-black default image instead of failing the model.
from materialize_cmbs_vehicle_assets import (  # noqa: E402
    NATIVE_MATERIAL_ABSENCE_POLICY,
    _bitmap_candidates as _native_bitmap_candidates,
    _gap_consumption,
    _gap_source_asset_state,
    _material_gap_row,
)
from parse_mdr_native_strings import CMBS_RIGID_PROFILE, NativeReadError, parse as parse_mdr  # noqa: E402
from resolve_cmbs_asset_variants import load_tag_context, resolve_native_asset_variant  # noqa: E402

# Shared 0x30 view table geometry (host image identity; native rows preserved).
NAME_BASE_VA = 0x00A86F64
NAME_PHYSICAL_BASE_VA = 0x00A86F60
NAME_STRIDE = 0x30
NAME_STEM_BYTES = 0x20
NAME_LOGICAL_BYTES = 0x2C
NAME_METADATA_OFFSET = 0x20
NAME_METADATA_DWORDS = 3
NATIVE_NAME_ROWS = 328
APPEND_START_INDEX = 328
PROTECTED_NATIVE_ROWS = (232, 233)
PRIVATE_ROW_LIMIT = 0x10000

# Exact consumer kinds proven to pass the vehicle as owner and never build the
# independent model rig.  Not a substring test and not a source-id test: an
# unknown/dismounted/unproven *_mounted_* consumer stays required.
PROVEN_MOUNTED_ONLY_CONSUMERS = frozenset({"station_class2_mounted"})

UNION_SCHEMA = "aio.cmx2.name-view-union.v1"
EXTENSION_SCHEMA = "aio.primary-model-view-extension.v2"
DEMAND_SCHEMA = "aio.primary-producer-demand.v1"
PACK_INDEX_SCHEMA = "aio.cmx2.pack-asset-index.v1"
LAUNCHER_MAP_SCHEMA = "aio.cmx2.launcher-tag-view-mapping.v1"
AMMO_REGISTRY_SCHEMA = "aio.cmx2.ammo-model-view-asset-registry.v1"
REPORT_SCHEMA = "aio.cmbs.shared-model-view-production.v1"

SAFE_STEM = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ -]*\Z")
SAFE_BITMAP = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ \[\]-]*\.bmp\Z", re.IGNORECASE)

# Verified native material -> bitmap request sequence.  Every material token an
# MDR record stores (base, LOD and limbered/variant records alike) is resolved
# through this exact order; the producer never derives a texture name from the
# model stem.
NATIVE_BITMAP_CANDIDATE_RULE = (
    "SOURCE FUN_006409A0 / HOST FUN_006396D0: index 0 requests <material>.bmp and, "
    "when that exact entry is absent, <material> 1.bmp; numbered candidates "
    "<material> N.bmp follow in order only after index 0 resolves; every selected "
    "bitmap then probes its spaced _specular map / _normal map companions "
    "(FUN_00611860). An unresolved index-0 pair is a source absence, never a "
    "renamed or copied substitute.")
# The verified draw-path material application (read from the analyzed Listings,
# not inferred from the serialized strings).  This is what makes a parsed
# rigid.string_1 a real bitmap request rather than an opaque internal name.
NATIVE_MATERIAL_DRAW_PATH = {
    "application": (
        "SOURCE FUN_00640CB0 @0x00640CB0: PUSH *(this+0x14)+0x2d0 as the material "
        "argument and &arg1 as the selector cell; CALL FUN_00640A70 "
        "(0x00640CC5/0x00640CC8); walk child vector this+0x60..0x64 and recurse "
        "with arg1 (the selector) unchanged (0x00640CE4/0x00640CE5); the PUSH 0 "
        "at 0x00640CE2 is the unused third stack argument, not a selector. HOST "
        "counterpart FUN_006399E0 reads rigid +0x14 then +0x2d0 and enumerates "
        "nested child objects."),
    "selector": (
        "SOURCE FUN_00640A70 @0x00640A70 reads the selector from *param_3, which "
        "is FUN_00640CB0's first stack argument. Incoming -1 rewrites it to "
        "owner+0x314 and continues; -2 is a wildcard; any other value returns "
        "before the bitmap lookup unless it equals owner+0x314 (LAB_00640C39). "
        "The captured primary constructor FUN_005B76C0 passes -2, so every nested "
        "node on that path is requested. HOST FUN_006397A0 applies the same guard "
        "before its bitmap dispatch."),
    "loader_independence": (
        "FUN_006938B0 -> FUN_0061BA80 is the MDR record reader and has no edge to "
        "FUN_00640CB0/FUN_00640A70, so the request is a draw-path material "
        "application, not a load-time dependency. LOD models are loaded through "
        "the param_3=1 LOD call."),
    "scope": (
        "reads this object's serialized material token and applies the selector "
        "guard; it does not establish which top-level selector a particular frame "
        "passes or the exact root/child placement of each record"),
    "evidence": [
        "analysis/porting_wave55_native_cmbs.json#/functions/16",
        "analysis/porting_wave55_native_cmbs.json#/functions/17",
        "analysis/porting_wave55_native_cmsf2.json#/functions/12",
        "analysis/porting_wave55_native_cmsf2.json#/functions/13",
        "analysis/porting_wave30_material_contexts_evidence.json#/selector_consumer",
    ],
}


DEFAULT_DEPENDENCIES = ROOT / "db/derived/equipment/primary_model_dependencies.json"
DEFAULT_SOURCE_MANIFEST = ROOT / "db/derived/resource_manifests/cmbs_to_cmsf2.json"
DEFAULT_HOST_EXE = ROOT.parent / "CM Shock Force 2.exe"
# Optional scope/asset inputs have no defaults: an omitted option is None and
# never falls back to an earlier CompleteFormation run's work products.


def _load_json(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _as_int(value: Any, what: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"{what} must be a non-negative integer, got {value!r}")
    return value


def _metadata_list(value: Any, what: str) -> list[int]:
    if (not isinstance(value, list) or len(value) != NAME_METADATA_DWORDS
            or any(type(item) is not int or not 0 <= item <= 0xFFFFFFFF for item in value)):
        raise ValueError(f"{what} must carry exactly three unsigned dwords, got {value!r}")
    return list(value)


def _stem_text(raw: bytes) -> str:
    return raw[:NAME_STEM_BYTES].split(b"\0", 1)[0].decode("latin-1")


# ---------------------------------------------------------------------------
# Host native table (read-only image access, no launch)
# ---------------------------------------------------------------------------

def _read_host_name_table(host_exe: Path) -> dict[str, Any]:
    pe = pefile.PE(str(host_exe), fast_load=True)
    image = pe.get_memory_mapped_image()
    base = int(pe.OPTIONAL_HEADER.ImageBase)

    def read_va(va: int, size: int) -> bytes:
        offset = va - base
        if offset < 0 or offset + size > len(image):
            raise ValueError(f"host VA 0x{va:08X} lies outside the mapped image")
        return bytes(image[offset:offset + size])

    prefixes: list[int] = []
    rows: list[bytes] = []
    for index in range(NATIVE_NAME_ROWS):
        prefixes.append(struct.unpack("<I", read_va(NAME_PHYSICAL_BASE_VA + index * NAME_STRIDE, 4))[0])
        rows.append(read_va(NAME_BASE_VA + index * NAME_STRIDE, NAME_STRIDE))
    for index, prefix in enumerate(prefixes):
        if prefix != index:
            raise ValueError(f"host name-view physical prefix at row {index} is {prefix}, not {index}")
    if struct.unpack_from("<I", rows[-1], NAME_LOGICAL_BYTES)[0] != 0:
        raise ValueError("host name-view row 327 +0x2C is not the row-328 zero prefix sentinel")
    stems = [_stem_text(row) for row in rows]
    protected = {index: stems[index] for index in PROTECTED_NATIVE_ROWS}
    if not all(protected.values()):
        raise ValueError(f"host protected rows {PROTECTED_NATIVE_ROWS} are not populated: {protected}")
    return {
        "program": str(host_exe),
        "base_va": f"0x{NAME_BASE_VA:08X}",
        "physical_base_va": f"0x{NAME_PHYSICAL_BASE_VA:08X}",
        "stride_bytes": NAME_STRIDE,
        "native_rows": NATIVE_NAME_ROWS,
        "prefix_chain": "physical prefix equals row index for rows 0..327",
        "row_327_tail_dword": 0,
        "protected_rows": {str(key): value for key, value in protected.items()},
        "stems": stems,
        "payload_read": True,
        "runtime_environment": False,
    }


def _read_host_name_view_document(path: Path) -> dict[str, Any]:
    document = _load_json(path)
    entries = ((document.get("target") or {}).get("entries") if isinstance(document, dict) else None)
    if not isinstance(entries, list) or len(entries) < NATIVE_NAME_ROWS:
        raise ValueError(f"{path}: target name-view document has fewer than {NATIVE_NAME_ROWS} entries")
    rows: list[bytes] = []
    for index in range(NATIVE_NAME_ROWS):
        entry = entries[index]
        if entry.get("index") != index:
            raise ValueError(f"{path}: target name-view entry {index} has index {entry.get('index')!r}")
        raw = bytes.fromhex(str(entry.get("raw_hex", "")))
        if len(raw) != NAME_STRIDE:
            raise ValueError(f"{path}: target name-view entry {index} is not 0x30 bytes")
        rows.append(raw)
    stems = [_stem_text(row) for row in rows]
    protected = {index: stems[index] for index in PROTECTED_NATIVE_ROWS}
    if not all(protected.values()):
        raise ValueError(f"{path}: protected rows {PROTECTED_NATIVE_ROWS} are not populated: {protected}")
    return {
        "program": str(path),
        "base_va": f"0x{NAME_BASE_VA:08X}",
        "stride_bytes": NAME_STRIDE,
        "native_rows": NATIVE_NAME_ROWS,
        "protected_rows": {str(key): value for key, value in protected.items()},
        "stems": stems,
        "payload_read": True,
        "source": "captured target name-view document (host executable unavailable)",
        "runtime_environment": False,
    }


# ---------------------------------------------------------------------------
# Source archive selection
# ---------------------------------------------------------------------------

def _index_source_archives(manifest_path: Path) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
    manifest = _load_json(manifest_path)
    if manifest.get("schema") != "cmx2-aio-resource-manifest/v1" or manifest.get("source_title") != "CMBS":
        raise ValueError("expected the indexed CMBS source resource manifest")
    by_filename: dict[str, list[dict[str, Any]]] = defaultdict(list)
    archives: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in manifest.get("archives_indexed") or []:
        path = Path(str(item.get("archive_path", "")))
        key = str(path.resolve()).casefold()
        if key in seen:
            continue
        seen.add(key)
        if not path.is_file():
            raise FileNotFoundError(f"CMBS source archive is unavailable: {path}")
        indexed = index_archive(path)
        archives.append({name: indexed[name] for name in
                         ("archive", "archive_path", "format_version", "entry_count", "toc_size")})
        for entry in indexed["entries"]:
            by_filename[entry["filename"].casefold()].append({
                **entry,
                "archive": indexed["archive"],
                "archive_path": indexed["archive_path"],
                "archive_version": indexed["format_version"],
            })
    if not archives:
        raise ValueError("source manifest has no archives")
    return dict(by_filename), archives


def _select_exact(by_filename: dict[str, list[dict[str, Any]]], filename: str) -> dict[str, Any]:
    matches = list(by_filename.get(filename.casefold(), []))
    if not matches:
        return {"status": "NOT_FOUND_IN_INDEXED_SOURCE", "source_matches": [],
                "selected_source_match": None}
    return apply_cmbs_archive_selection({
        "status": "SOURCE_ARCHIVE_ENTRY",
        "evidence": "VERIFIED",
        "source_matches": matches,
    })


def _require_selected(selection: dict[str, Any], filename: str) -> dict[str, Any]:
    selected = selection.get("selected_source_match")
    if not isinstance(selected, dict):
        raise ValueError(f"source archive selection for {filename!r} is unresolved: "
                         f"{selection.get('archive_selection', selection.get('status'))}")
    return selected


# ---------------------------------------------------------------------------
# Demand loading
# ---------------------------------------------------------------------------

def _source_view_record(document: dict[str, Any], index: int) -> tuple[str, bytes] | None:
    source = document.get("source") if isinstance(document, dict) else None
    entries = source.get("entries") if isinstance(source, dict) else None
    if not isinstance(entries, list):
        return None
    for entry in entries:
        if entry.get("index") == index:
            raw = bytes.fromhex(str(entry.get("raw_hex", "")))
            if len(raw) != NAME_STRIDE:
                raise ValueError(f"source name-view entry {index} is not 0x30 bytes")
            return _stem_text(raw), raw
    return None


def _validate_view_record(index: int, stem: str, raw: bytes) -> list[int]:
    if len(raw) != NAME_STRIDE:
        raise ValueError(f"source view {index} record must be 0x30 bytes")
    recorded = _stem_text(raw)
    if recorded != stem:
        raise ValueError(f"source view {index} stem is {recorded!r}, demand says {stem!r}")
    metadata = list(struct.unpack_from("<III", raw, NAME_METADATA_OFFSET))
    next_prefix = struct.unpack_from("<I", raw, NAME_LOGICAL_BYTES)[0]
    if next_prefix not in (0, index + 1):
        raise ValueError(f"source view {index} +0x2C is {next_prefix}, expected 0 or {index + 1}")
    return metadata


def _demand_entries_from_scope_rows(dependencies: dict[str, Any], scope_rows: Iterable[int],
                                    name_views: dict[str, Any] | None) -> list[dict[str, Any]]:
    source = ((dependencies.get("source_and_host") or {}).get("source") or {})
    rows = source.get("rows")
    if not isinstance(rows, list):
        raise ValueError("primary model dependency document has no source rows")
    by_index = {row.get("reader_index"): row for row in rows if isinstance(row, dict)}
    demands: dict[int, dict[str, Any]] = {}
    for row_index in sorted(set(scope_rows)):
        row = by_index.get(row_index)
        if row is None:
            raise ValueError(f"scope row {row_index} is not in the primary model dependency document")
        for field in row.get("model_name_fields") or []:
            if not isinstance(field, dict):
                continue
            view_index = _as_int(field.get("name_index"), f"row {row_index} name_index")
            if view_index == 0:
                continue
            capture = field.get("exact_consumer_capture") or {}
            raw = bytes.fromhex(str(capture.get("raw_hex", "")))
            if len(raw) != NAME_STRIDE:
                raise ValueError(f"row {row_index} view {view_index} capture is not 0x30 bytes")
            stem = _stem_text(raw)
            if not stem:
                raise ValueError(f"row {row_index} view {view_index} capture names an empty stem")
            _validate_view_record(view_index, stem, raw)
            if name_views is not None:
                recorded = _source_view_record(name_views, view_index)
                if recorded is None:
                    raise ValueError(f"name-view table has no source entry {view_index}")
                if recorded[0] != stem or recorded[1] != raw:
                    raise ValueError(f"row {row_index} capture disagrees with source name-view {view_index}")
            entry = demands.setdefault(view_index, {
                "source_view_index": view_index,
                "source_stem": stem,
                "source_record_hex": raw.hex(),
                "requested_by_primary_rows": [],
                "fields": [],
            })
            if entry["source_stem"] != stem or entry["source_record_hex"] != raw.hex():
                raise ValueError(f"view {view_index} has conflicting captured records")
            if row_index not in entry["requested_by_primary_rows"]:
                entry["requested_by_primary_rows"].append(row_index)
            field_name = f"0x{int(field.get('field_offset_bytes', 0)):03X}"
            if field_name not in entry["fields"]:
                entry["fields"].append(field_name)
    for entry in demands.values():
        entry["requested_by_primary_rows"].sort()
        entry["fields"].sort()
    return [demands[index] for index in sorted(demands)]


def _load_primary_demand(path: Path,
                         name_views: dict[str, Any] | None) -> list[dict[str, Any]]:
    document = _load_json(path)
    if document.get("schema") != DEMAND_SCHEMA:
        raise ValueError(f"{path}: expected {DEMAND_SCHEMA}")
    model_views = document.get("model_views")
    if not isinstance(model_views, list) or not model_views:
        raise ValueError(f"{path}: model_views is empty")
    by_index: dict[int, dict[str, Any]] = {}
    for item in model_views:
        if not isinstance(item, dict):
            raise ValueError(f"{path}: model_views entry is not an object")
        index = _as_int(item.get("source_view_index"), f"{path} source_view_index")
        if index in by_index:
            raise ValueError(f"{path}: duplicate source_view_index {index}")
        stem = str(item.get("source_stem", ""))
        declared_raw = item.get("source_record_hex")
        if declared_raw is not None:
            raw = bytes.fromhex(str(declared_raw))
        elif name_views is not None:
            recorded = _source_view_record(name_views, index)
            if recorded is None:
                raise ValueError(f"{path}: demand {index} has no record and the name-view table has no entry")
            raw = recorded[1]
        else:
            raise ValueError(f"{path}: demand {index} has no source_record_hex")
        _validate_view_record(index, stem, raw)
        if name_views is not None:
            recorded = _source_view_record(name_views, index)
            if recorded is None:
                raise ValueError(f"{path}: name-view table has no source entry {index}")
            if recorded[0] != stem or recorded[1] != raw:
                raise ValueError(f"{path}: demand {index} disagrees with the captured source record")
        by_index[index] = {
            "source_view_index": index,
            "source_stem": stem,
            "source_record_hex": raw.hex(),
            "requested_by_primary_rows": sorted(set(
                _as_int(value, f"{path} requested_by_primary_rows")
                for value in item.get("requested_by_primary_rows") or [])),
            "fields": sorted({str(value) for value in item.get("fields") or []}),
            # Demand role travels with the entry: the primary producer annotates
            # which rows requested this view and with what consumer role.  An
            # absent role keeps the conservative equipment demand.
            "demand_role": str(item.get("demand_role") or "equipment"),
        }
    return [by_index[index] for index in sorted(by_index)]


def _read_scope_documents(args: argparse.Namespace) -> tuple[set[int], dict[str, Any]]:
    scope: set[int] = set(args.scope_source_primary_index or [])
    provenance: dict[str, Any] = {"explicit_scope_indices": sorted(scope)}
    if args.primary_requests is not None:
        document = _load_json(args.primary_requests)
        required = [_as_int(value, f"{args.primary_requests} required row")
                    for value in document.get("required_source_primary_rows") or []]
        scope.update(required)
        provenance["primary_requests"] = {
            "path": str(args.primary_requests),
            "required_source_primary_rows": sorted(required),
        }
    if args.primary_consumption is not None:
        document = _load_json(args.primary_consumption)
        consumption = document.get("consumption") or {}
        resolved = [_as_int(row.get("source_primary_index"), f"{args.primary_consumption} resolved row")
                    for row in consumption.get("rows") or [] if row.get("accepted")]
        scope.update(resolved)
        provenance["primary_consumption"] = {
            "path": str(args.primary_consumption),
            "resolved_source_primary_rows": sorted(resolved),
        }
    if args.class1_bindings is not None:
        document = _load_json(args.class1_bindings)
        bindings = document.get("class1_station_payload_bindings") or []
        indices = sorted({_as_int(row.get("source_primary_index"), f"{args.class1_bindings} payload row")
                          for row in bindings if row.get("source_primary_index") is not None})
        scope.update(indices)
        provenance["class1_bindings"] = {
            "path": str(args.class1_bindings),
            "payload_source_primary_rows": indices,
        }
    if args.appearance_rows is not None:
        document = _load_json(args.appearance_rows)
        gap = document.get("primary_condition_gap") or {}
        requirements = [_as_int(item.get("source_primary_ordinal"), f"{args.appearance_rows} condition row")
                        for item in gap.get("requirements") or []]
        scope.update(requirements)
        provenance["appearance_rows"] = {
            "path": str(args.appearance_rows),
            "blocked_source_primary_ordinals": sorted(set(requirements)),
        }
    return scope, provenance


def _int_id_list(value: Any, what: str) -> list[int]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{what} must be a list, not {type(value).__name__}")
    return sorted({_as_int(item, what) for item in value})


def _usage_records(value: Any, what: str) -> list[dict[str, Any]]:
    """Validate and preserve the typed consumer usages a demand carries.

    A usage is the demand's own statement about why it names a view: who
    consumes it and whether that consumer constructs the referenced model.
    The producer never infers a usage from a missing D40 list; an absent or
    malformed usage set keeps the view required.
    """
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{what} must be a list, not {type(value).__name__}")
    records: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict):
            raise ValueError(f"{what} entry is not an object")
        consumer = item.get("consumer")
        if not isinstance(consumer, str) or not consumer:
            raise ValueError(f"{what} entry has no consumer")
        required = item.get("required")
        if not isinstance(required, bool):
            raise ValueError(f"{what} entry {consumer!r} must state required=true/false")
        records.append({
            **item,
            "consumer": consumer,
            "required": required,
            "source_smallarm_ids": _int_id_list(
                item.get("source_smallarm_ids"), f"{what} source_smallarm_ids"),
            "d40_ids": _int_id_list(item.get("d40_ids"), f"{what} d40_ids"),
            "source_vehicle_ids": _int_id_list(
                item.get("source_vehicle_ids"), f"{what} source_vehicle_ids"),
        })
    return records


def _merge_usage_lists(*groups: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: dict[str, dict[str, Any]] = {}
    for group in groups:
        for usage in group:
            key = json.dumps(usage, sort_keys=True, ensure_ascii=False)
            seen.setdefault(key, usage)
    return [seen[key] for key in sorted(seen)]


def _is_sourced_mounted_usage(usage: dict[str, Any]) -> bool:
    """A proven mounted consumer that does not construct the referenced model.

    Only the exact consumer kinds in ``PROVEN_MOUNTED_ONLY_CONSUMERS`` qualify;
    a substring match would also accept ``dismounted`` or an unproven
    ``xxx_mounted_xxx`` consumer.  The usage must state ``required: false`` and
    carry both its source smallarm ids and source vehicle ids: an absent list is
    not evidence and is never filled from the class id.
    """
    if usage.get("required") is not False:
        return False
    if usage.get("consumer") not in PROVEN_MOUNTED_ONLY_CONSUMERS:
        return False
    return bool(usage.get("source_smallarm_ids")) and bool(
        usage.get("source_vehicle_ids"))


def _merged_demand_role(model_required: bool,
                        usages: Iterable[dict[str, Any]]) -> str:
    """The merged demand role label, without unproven mounted claims."""
    if not model_required:
        return "mounted_only"
    optional = [usage for usage in usages if usage.get("required") is False]
    if optional and all(_is_sourced_mounted_usage(usage) for usage in optional):
        return "mixed_required_and_mounted"
    return "personnel_or_owner0"


def _launcher_usage_state(item: dict[str, Any], path: Path, label: str
                          ) -> tuple[bool, str, list[dict[str, Any]], list[int], list[int]]:
    """Resolve one tag demand's model requirement from its own usage evidence.

    Rules:
    * an explicit ``model_required`` wins, but ``false`` requires every usage
      to be an exact proven mounted-only consumer with real source context and
      no D40 consumer;
    * without ``model_required`` a ``mounted_only`` role is accepted only with
      the same positive evidence;
    * everything else (missing usage, unknown consumer, D40 ids, a conflicting
      required usage, or a mix of a proven usage with any other usage) stays
      required.  A demand never downgrades itself just because its D40 list is
      empty, and one legal mounted usage never masks another usage.

    A downgrade claim that lacks that evidence is refused instead of silently
    kept required: the document and this producer disagree about the model
    contract.
    """
    d40_ids = _int_id_list(
        item.get("requested_by_d40_ids")
        if item.get("requested_by_d40_ids") is not None
        else item.get("d40_ids"),
        f"{path} {label} requested_by_d40_ids")
    source_ids = _int_id_list(
        item.get("requested_by_source_smallarm_ids")
        if item.get("requested_by_source_smallarm_ids") is not None
        else item.get("source_smallarm_ids"),
        f"{path} {label} requested_by_source_smallarm_ids")
    usages = _usage_records(item.get("usages"), f"{path} {label} usages")
    explicit = item.get("model_required")
    if explicit is not None and not isinstance(explicit, bool):
        raise ValueError(f"{path}: {label} model_required must be a boolean, not "
                         f"{type(explicit).__name__}")
    role = item.get("demand_role")
    if role is not None and not isinstance(role, str):
        raise ValueError(f"{path}: {label} demand_role must be a string")
    wants_downgrade = explicit is False or (explicit is None and role == "mounted_only")
    if wants_downgrade:
        if d40_ids:
            raise ValueError(
                f"{path}: {label} asks for a mounted-only downgrade but carries "
                f"D40 consumers {d40_ids}")
        if any(usage["required"] for usage in usages):
            raise ValueError(
                f"{path}: {label} asks for a mounted-only downgrade but a usage is "
                "required=true")
        if not usages or not all(_is_sourced_mounted_usage(usage) for usage in usages):
            raise ValueError(
                f"{path}: {label} asks for a mounted-only downgrade without every "
                "usage being an exact proven mounted-only consumer with real source "
                "smallarm and vehicle ids")
        return False, "mounted_only", usages, d40_ids, source_ids
    model_required = True
    merged_role = _merged_demand_role(model_required, usages)
    return model_required, merged_role, usages, d40_ids, source_ids


def _load_launcher_demands(paths: Iterable[Path]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    demands: dict[str, dict[str, Any]] = {}
    tag_zero: dict[tuple[int, ...], dict[str, Any]] = {}
    for path in paths:
        document = _load_json(path)
        if not isinstance(document, dict):
            raise ValueError(f"{path}: launcher demand is not a JSON object")
        # Presence of a tag list is the demand's declaration.  The launcher
        # producer writes ``tag_entries: []`` when the closure demands no
        # launcher tag: that explicit empty list is a zero demand, while an
        # absent key is a document that was never produced or was truncated.
        # A present non-list value is damaged input, never an empty demand.
        candidates: list[Any] = []
        zero_candidates: list[Any] = []
        declared_lists: list[list[Any]] = []
        for container, prefix in ((document, ""),
                                   (document.get("pack_contract"), "pack_contract.")):
            if container is None:
                continue
            if not isinstance(container, dict):
                raise ValueError(f"{path}: pack_contract must be an object, not "
                                 f"{type(container).__name__}")
            for key in ("tag_entries", "tag_requirements", "tag_zero_entries"):
                if key not in container:
                    continue
                value = container[key]
                if not isinstance(value, list):
                    raise ValueError(f"{path}: {prefix}{key} must be a list, not "
                                     f"{type(value).__name__}")
                declared_lists.append(value)
                if key == "tag_zero_entries":
                    zero_candidates.extend(value)
                else:
                    candidates.extend(value)
        if not declared_lists:
            raise ValueError(f"{path}: launcher demand carries no tag_entries/tag_requirements")
        rejected = document.get("rejected_tags")
        if "rejected_tags" in document and not isinstance(rejected, list):
            raise ValueError(f"{path}: rejected_tags must be a list, not "
                             f"{type(rejected).__name__}")
        if not candidates and not zero_candidates:
            # Rejected demands are real demands the producer could not publish;
            # they must not be mistaken for a closure that demands nothing.
            if rejected:
                raise ValueError(
                    f"{path}: launcher demand rejects {len(rejected)} demanded tag(s) and "
                    "publishes none; a rejected demand is not an empty demand")
            summary = document.get("summary")
            if "summary" in document and not isinstance(summary, dict):
                raise ValueError(f"{path}: summary must be an object")
            if isinstance(summary, dict):
                for key in ("tag_entries", "rejected_tags", "tag_zero_entries"):
                    if key not in summary:
                        continue
                    count = summary[key]
                    if type(count) is not int:
                        raise ValueError(f"{path}: summary.{key} must be an integer, not "
                                         f"{type(count).__name__}")
                    if count != 0:
                        raise ValueError(
                            f"{path}: an empty launcher tag list contradicts "
                            f"summary.{key}={count}")
            # Explicit zero demand: it allocates no union row, stages no asset
            # and contributes nothing downstream.  It is a real producer answer,
            # not a missing input, and it never becomes a default/fake row.
            continue
        for item in candidates:
            if not isinstance(item, dict):
                raise ValueError(f"{path}: launcher tag entry is not an object")
            raw_name = item.get("source_name") or item.get("source_tag") or item.get("name")
            if not isinstance(raw_name, str) or not raw_name:
                raise ValueError(f"{path}: launcher tag entry has no source name: {item!r}")
            source = raw_name[len(PREFIX):] if raw_name.startswith(PREFIX) else raw_name
            if not SAFE_STEM.fullmatch(source):
                raise ValueError(f"{path}: unsafe launcher tag {raw_name!r}")
            metadata_value = item.get("metadata_dwords")
            if metadata_value is None:
                metadata_value = item.get("metadata")
            metadata = _metadata_list(metadata_value, f"{path} tag {source!r} metadata")
            legacy_raw = item.get("legacy_index")
            if legacy_raw is None:
                index_value = item.get("index")
                if type(index_value) is int and index_value < NATIVE_NAME_ROWS:
                    legacy_raw = index_value
            legacy: Optional[int] = None
            source_legacy: Optional[int] = None
            if legacy_raw is not None:
                legacy_value = _as_int(legacy_raw, f"{path} tag {source!r} legacy index")
                if legacy_value in PROTECTED_NATIVE_ROWS:
                    legacy = legacy_value
                else:
                    # Only the two proven native launcher rows are host aliases.  A
                    # source-demand document keeps the source tag's own index, which is
                    # bookkeeping for the 0x30 row order, not a host alias; recording it
                    # separately lets a source-only demand document feed this producer
                    # without the full smallarm union.
                    source_legacy = legacy_value
            model_required, demand_role, usages, d40_ids, source_ids = _launcher_usage_state(
                item, path, f"launcher tag {source!r}")
            entry = {
                "source_tag": source,
                "source_stem": source,
                "source_record_hex": None,
                "metadata_dwords": metadata,
                "metadata_evidence": item.get("metadata_evidence"),
                "legacy_index": legacy,
                "source_legacy_index": source_legacy,
                "source_tag_entry_index": item.get("source_tag_entry_index"),
                "requested_by_launcher_documents": [str(path)],
                "requested_by_d40_ids": d40_ids,
                "requested_by_source_smallarm_ids": source_ids,
                "model_required": model_required,
                "demand_role": demand_role,
                "usages": usages,
            }
            key = source.casefold()
            known = demands.get(key)
            if known is not None:
                if (known["metadata_dwords"] != metadata
                        or known["legacy_index"] != legacy
                        or known.get("source_legacy_index") != source_legacy):
                    raise ValueError(f"{path}: launcher tag {source!r} disagrees with an earlier demand")
                # One tag can be named by several consumers.  Required is the
                # logical OR over every usage: a mounted-only request never
                # downgrades a D40/personnel request for the same tag.
                known["model_required"] = known["model_required"] or model_required
                known["requested_by_d40_ids"] = sorted(
                    set(known["requested_by_d40_ids"]) | set(d40_ids))
                known["requested_by_source_smallarm_ids"] = sorted(
                    set(known["requested_by_source_smallarm_ids"]) | set(source_ids))
                known["usages"] = _merge_usage_lists(known["usages"], usages)
                known["demand_role"] = _merged_demand_role(
                    known["model_required"], known["usages"])
                if str(path) not in known["requested_by_launcher_documents"]:
                    known["requested_by_launcher_documents"].append(str(path))
            else:
                demands[key] = entry
        for item in zero_candidates:
            if not isinstance(item, dict):
                raise ValueError(f"{path}: tag-zero entry is not an object")
            source_ids = _int_id_list(
                item.get("source_smallarm_ids") or item.get("requested_by_source_smallarm_ids"),
                f"{path} tag-zero source_smallarm_ids")
            if not source_ids:
                raise ValueError(
                    f"{path}: tag-zero entry carries no source smallarm ids; an "
                    "un-sourced tag-zero row is not a mounted-only demand")
            model_required, demand_role, usages, d40_ids, source_ids = _launcher_usage_state(
                item, path, f"tag-zero entry {source_ids}")
            if model_required:
                raise ValueError(
                    f"{path}: tag-zero entry {source_ids} requires a model but names no "
                    "tag view row; a required tag-zero class is a rejection, not an "
                    "identity-only demand")
            entry = {
                "source_smallarm_ids": source_ids,
                "requested_by_d40_ids": d40_ids,
                "model_required": False,
                "demand_role": demand_role,
                "usages": usages,
                "reason": item.get("reason") or "MOUNTED_ONLY_TAG_ZERO",
                "requested_by_launcher_documents": [str(path)],
            }
            key = tuple(source_ids)
            known = tag_zero.get(key)
            if known is not None:
                known["requested_by_d40_ids"] = sorted(
                    set(known["requested_by_d40_ids"]) | set(d40_ids))
                known["usages"] = _merge_usage_lists(known["usages"], usages)
                if str(path) not in known["requested_by_launcher_documents"]:
                    known["requested_by_launcher_documents"].append(str(path))
            else:
                tag_zero[key] = entry
    return ([demands[key] for key in sorted(demands)],
            [tag_zero[key] for key in sorted(tag_zero)])


def _load_ammo_demands(path: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    document = _load_json(path)
    if document.get("schema") != "aio.ammo-private-model-views.v1":
        raise ValueError(f"{path}: expected aio.ammo-private-model-views.v1")
    rows = document.get("rows")
    if not isinstance(rows, list):
        raise ValueError(f"{path}: rows must be a list")
    # An empty list is the legitimate "this closure demands no private 0x28
    # Ammo view" document the Ammo producer writes; it is not a missing input.
    # The geometry below is still the document's own, so callers can tell an
    # empty demand from a document that was never produced.
    result: list[dict[str, Any]] = []
    for row in rows:
        token = row.get("token")
        if not isinstance(token, str) or not SAFE_STEM.fullmatch(token):
            raise ValueError(f"{path}: unsafe Ammo token {token!r}")
        view_token = row.get("view_token")
        if view_token is not None:
            # The Ammo row writes +0x54 = base+ordinal and +0x04 = the registry token.
            # A document whose row token was produced by a different allocator would stage
            # one file while the row names another.
            expected = PREFIX + token
            if view_token != expected:
                raise ValueError(
                    f"{path}: row {token!r} view_token {view_token!r} is not {expected!r}")
        result.append({
            "source_token": token,
            "ordinal": _as_int(row.get("ordinal"), f"{path} ordinal"),
            "source_view_id": _as_int(row.get("source_view_id"), f"{path} source_view_id"),
            "union_index_hint": _as_int(row.get("union_index_hint"), f"{path} union_index_hint"),
            "kind_u32": _as_int(row.get("kind_u32", 0), f"{path} kind_u32"),
            "token_status": row.get("token_status"),
        })
    ordinals = sorted(row["ordinal"] for row in result)
    if ordinals != list(range(len(result))):
        raise ValueError(
            f"{path}: private view ordinals are {ordinals}, not a contiguous 0..{len(result) - 1} "
            "allocation; the Ammo rows carry 0x42000000+ordinal, so a hole or duplicate would "
            "make them index another row")
    first_union = document.get("first_union_index")
    if isinstance(first_union, int):
        for row in result:
            expected = first_union + row["ordinal"]
            if row["union_index_hint"] != expected:
                raise ValueError(
                    f"{path}: row {row['source_token']!r} carries union_index_hint "
                    f"{row['union_index_hint']} but first_union_index+ordinal is {expected}")
    geometry = {
        "table_base": document.get("table_base"),
        "row_stride_bytes": document.get("row_stride_bytes"),
        "native_row_count": document.get("native_row_count"),
        "first_union_index": first_union,
    }
    return result, geometry


# ---------------------------------------------------------------------------
# Row construction
# ---------------------------------------------------------------------------

def _target_record(stem: str, metadata: list[int], union_index: int) -> bytes:
    encoded = stem.encode("latin-1")
    if not encoded or len(encoded) >= NAME_STEM_BYTES or b"\0" in encoded:
        raise ValueError(f"target stem {stem!r} does not fit the 0x20-byte view field")
    return encoded.ljust(NAME_STEM_BYTES, b"\0") + struct.pack("<III", *metadata)


def _allocate(primary: list[dict[str, Any]], launchers: list[dict[str, Any]]) -> dict[str, Any]:
    next_index = APPEND_START_INDEX
    rows: list[dict[str, Any]] = []
    by_target_stem: dict[str, dict[str, Any]] = {}

    for demand in primary:
        source_stem = demand["source_stem"]
        target_stem = PREFIX + source_stem
        raw = bytes.fromhex(demand["source_record_hex"])
        metadata = list(struct.unpack_from("<III", raw, NAME_METADATA_OFFSET))
        payload = _target_record(target_stem, metadata, next_index)
        if target_stem.casefold() in by_target_stem:
            raise ValueError(f"duplicate primary target stem {target_stem!r}")
        model_required = demand.get("model_required")
        if model_required is None:
            model_required = demand.get("demand_role") != "appearance_condition"
        row = {
            "index": next_index,
            "union_index": next_index,
            "kind": "primary_model_view",
            "source_view_index": demand["source_view_index"],
            "source_stem": source_stem,
            "target_stem": target_stem,
            "metadata_dwords": metadata,
            "payload_hex": payload.hex(),
            "source_record_hex": demand["source_record_hex"],
            "requested_by_primary_rows": list(demand["requested_by_primary_rows"]),
            "fields": list(demand["fields"]),
            "target_model_filename": target_stem + ".mdr",
            "model_required": bool(model_required),
            "demand_role": demand.get("demand_role") or (
                "personnel_or_owner0" if model_required else "identity_only"),
            "usages": list(demand.get("usages") or []),
        }
        rows.append(row)
        by_target_stem[target_stem.casefold()] = row
        next_index += 1

    for demand in launchers:
        source = demand["source_tag"]
        target_stem = PREFIX + source
        metadata = list(demand["metadata_dwords"])
        payload = _target_record(target_stem, metadata, next_index)
        known = by_target_stem.get(target_stem.casefold())
        if known is not None:
            if known["payload_hex"] != payload.hex():
                raise ValueError(f"launcher tag {source!r} collides with a different primary view row")
            known.setdefault("launcher_source_tags", []).append(source)
            if demand["legacy_index"] is not None:
                known.setdefault("launcher_previous_indices", []).append(demand["legacy_index"])
                if known.get("previous_index") is None:
                    known["previous_index"] = demand["legacy_index"]
            # A shared row can be demanded by several consumers.  Required is
            # the logical OR over every usage: a mounted-only launcher request
            # never downgrades a D40/personnel requirement for the same row.
            known["model_required"] = bool(known.get("model_required")) or demand["model_required"]
            known["usages"] = _merge_usage_lists(
                known.get("usages") or [], demand.get("usages") or [])
            known["requested_by_d40_ids"] = sorted(
                set(known.get("requested_by_d40_ids") or [])
                | set(demand.get("requested_by_d40_ids") or []))
            known["requested_by_source_smallarm_ids"] = sorted(
                set(known.get("requested_by_source_smallarm_ids") or [])
                | set(demand.get("requested_by_source_smallarm_ids") or []))
            known["demand_role"] = _merged_demand_role(
                known["model_required"], known["usages"])
            continue
        row = {
            "index": next_index,
            "union_index": next_index,
            "kind": "launcher_tag",
            "source_name": source,
            "source_stem": source,
            "target_stem": target_stem,
            "metadata_dwords": metadata,
            "metadata_evidence": demand["metadata_evidence"],
            "payload_hex": payload.hex(),
            "previous_index": demand["legacy_index"],
            "target_model_filename": target_stem + ".mdr",
            "requested_by_launcher_documents": list(demand["requested_by_launcher_documents"]),
            "launcher_source_tags": [source],
            "launcher_previous_indices": ([demand["legacy_index"]]
                                           if demand["legacy_index"] is not None else []),
            "model_required": demand["model_required"],
            "demand_role": demand["demand_role"],
            "usages": list(demand.get("usages") or []),
            "requested_by_d40_ids": list(demand.get("requested_by_d40_ids") or []),
            "requested_by_source_smallarm_ids": list(
                demand.get("requested_by_source_smallarm_ids") or []),
        }
        rows.append(row)
        by_target_stem[target_stem.casefold()] = row
        next_index += 1

    if next_index - 1 >= PRIVATE_ROW_LIMIT:
        raise ValueError("allocated union rows exceed the loader private-row limit")
    # Prefix map: every private row's physical prefix is its own union index;
    # the tail slot after the last row is zero.  No gap rows 328..start-1 exist.
    allocation = {
        "append_start_index": APPEND_START_INDEX,
        "first_union_index": APPEND_START_INDEX,
        "last_union_index": next_index - 1,
        "row_count": len(rows),
        "consumer_base_expression": "alloc_base + 4",
        "allocation_bytes": 4 + next_index * NAME_STRIDE,
        "prefix_rule": "row i physical prefix at alloc_base + i*0x30 equals i",
        "tail_slot": f"alloc_base + {next_index}*0x30; final dword zero",
        "tail_dword": 0,
        "gap": "none; rows are allocated contiguously from 328",
        "protected_native_rows": {str(index): {"index": index, "preserved": True}
                                  for index in PROTECTED_NATIVE_ROWS},
        "row_stride_bytes": NAME_STRIDE,
        "logical_row_bytes": NAME_LOGICAL_BYTES,
        "physical_prefix_bytes": 4,
    }
    return {"rows": rows, "allocation": allocation, "next_index": next_index}


# ---------------------------------------------------------------------------
# Asset staging
# ---------------------------------------------------------------------------

def _bitmap_graph_status(source_absent_rows: Iterable[dict[str, Any]]) -> str:
    """Classify a model/family bitmap graph by what the source actually ships.

    ``COMPLETE``: every parsed material token resolved to a staged bitmap.
    ``COMPLETE_WITH_NATIVE_DEFAULT_TEXTURE``: one or more required index-0
    names are absent from the complete indexed universe, which is the source
    title's own state; both titles build the engine's 2x2 opaque-black default
    image and keep the component's material, so nothing is left to transport.
    ``COMPLETE_WITH_ABSENT_OPTIONAL_COMPANIONS``: only existence-gated
    ``_specular map`` / ``_normal map`` companions are absent.
    ``WITH_BLOCKING_BITMAP_GAPS``: a required index-0 name exists in an indexed
    archive but this export selected no entry for it, or its source state is
    unknown.  That is a real unresolved dependency, never a source default.
    """
    rows = list(source_absent_rows or [])
    if any(bool(row.get("pack_blocking")) for row in rows):
        return "WITH_BLOCKING_BITMAP_GAPS"
    if any(row.get("texture_role") == "native_index_0" for row in rows):
        return "COMPLETE_WITH_NATIVE_DEFAULT_TEXTURE"
    if rows:
        return "COMPLETE_WITH_ABSENT_OPTIONAL_COMPANIONS"
    return "COMPLETE"


def _material_record_fields(payload: bytes, parsed: dict[str, Any],
                            selected: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Map each parsed material token to the exact rigid records that carry it.

    The returned component rows are the ones the vehicle/grenade producers use
    for a material-gap decision: record index, serialized base label, selector
    tag, triangle/vertex counts and ``faces_reference_this_record``.  They come
    from the same native rigid parse as the material token, so a gap names the
    component instead of a bare file stem.
    """
    contexts = analyze_material_contexts(payload, selected, parsed)
    fields: dict[str, list[dict[str, Any]]] = {}
    for component in contexts.get("components", []):
        for field in component.get("material_fields", []):
            material = field.get("native_value_display")
            if material:
                fields.setdefault(str(material), []).append(
                    {**component, "field_path": field.get("field_path")})
    return fields


class AssetStager:
    def __init__(self, output: Path, by_filename: dict[str, list[dict[str, Any]]],
                 all_entries: list[dict[str, Any]], tag_context: list[str] | None):
        self.output = output
        self.models_dir = output / "assets/models"
        self.textures_dir = output / "assets/textures"
        self.models_dir.mkdir(parents=True, exist_ok=True)
        self.textures_dir.mkdir(parents=True, exist_ok=True)
        self.by_filename = by_filename
        self.all_entries = all_entries
        self.tag_context = tag_context
        self.toc_cache: dict[str, list[dict[str, Any]]] = {}
        self.index: dict[str, dict[str, Any]] = {}
        self.missing: list[dict[str, Any]] = []
        self.unresolved: list[dict[str, Any]] = []
        # Required primary BASE misses whose consumption is backed by the verified
        # native missing-file branch (see _is_proven_source_native_fallback).  These
        # stay in ``missing`` as full diagnostics and are reported as a separate,
        # non-blocking class; every other required miss keeps blocking.
        self.source_native_fallback: list[dict[str, Any]] = []
        self.universe_probe: dict[str, Any] = {
            "method": "not described yet (assigned by the run before staging)",
        }
        self.model_cache: dict[str, dict[str, Any]] = {}
        self.texture_cache: dict[str, dict[str, Any]] = {}
        self.target_casefold: dict[str, str] = {}

    # -- paths -----------------------------------------------------------
    def _repo_relative(self, path: Path) -> str:
        try:
            return path.resolve().relative_to(ROOT.resolve()).as_posix()
        except ValueError:
            return str(path.resolve())

    def _register(self, entry: dict[str, Any]) -> None:
        target = entry["target_pack_path"]
        folded = target.replace("\\", "/").casefold()
        known_target = self.target_casefold.get(folded)
        if known_target is not None and known_target != target:
            raise ValueError(f"pack targets {known_target!r} and {target!r} collide on a "
                             "case-insensitive filesystem")
        self.target_casefold[folded] = target
        if target in self.index:
            known = self.index[target]
            if known["sha256"] != entry["sha256"]:
                raise ValueError(f"pack target {target} has two different payloads")
            for key in ("view_indices", "ammo_view_indices"):
                merged = sorted(set(known.get(key, [])) | set(entry.get(key, [])))
                known[key] = merged
            tables = set(known.get("view_tables", [known.get("view_table")]))
            tables.add(entry.get("view_table"))
            known["view_tables"] = sorted(value for value in tables if value)
            return
        if entry.get("view_table"):
            entry["view_tables"] = [entry["view_table"]]
        self.index[target] = entry

    # -- textures --------------------------------------------------------
    def _resolve_texture(self, request: str) -> dict[str, Any]:
        if self.tag_context is not None:
            resolved = resolve_native_asset_variant(request, self.all_entries, self.tag_context)
            reference = resolved.get("selected_source_match")
            if isinstance(reference, dict):
                filename_key = str(reference.get("filename", "")).casefold()
                virtual_path = reference.get("virtual_path")
                matches = [entry for entry in self.by_filename.get(filename_key, [])
                           if entry.get("virtual_path") == virtual_path]
                if not matches:
                    matches = list(self.by_filename.get(filename_key, []))
                if matches:
                    selection = apply_cmbs_archive_selection({
                        "status": "SOURCE_ARCHIVE_ENTRY",
                        "evidence": "VERIFIED",
                        "source_matches": matches,
                    })
                    resolved = {
                        **resolved,
                        "selected_source_match": selection.get("selected_source_match"),
                        "archive_selection": selection.get("archive_selection"),
                        "archive_selection_evidence": selection.get("archive_selection_evidence"),
                    }
                else:
                    resolved = {**resolved, "selected_source_match": None}
        else:
            resolved = _select_exact(self.by_filename, request)
        selected = resolved.get("selected_source_match")
        return {**resolved, "requested_filename": request, "selected_source_match": selected}

    def stage_bitmap_request(self, material: str, request: str, resolution: dict[str, Any],
                             role: str, context: dict[str, Any]) -> dict[str, Any] | None:
        """Stage one resolved native bitmap request under its namespaced name.

        ``request`` is the exact logical filename the native consumer asks for
        (``<material>.bmp``, the index-0 alternative ``<material> 1.bmp``, a
        numbered candidate, or a spaced companion).  The selected archive entry's
        bytes are copied unchanged and the target keeps that same name with the
        ``aio_cmbs_`` prefix, so the rewritten model's internal material token
        resolves to it.  A request with no selected source entry stages nothing
        and is reported by the caller.
        """
        if not SAFE_BITMAP.fullmatch(PREFIX + request):
            self.unresolved.append({
                "kind": "texture_request",
                "requested": request,
                "material": material,
                "texture_role": role,
                "reason": "logical namespaced target is not a safe BMP filename",
                **context,
            })
            return None
        target_name = PREFIX + request
        selected = resolution.get("selected_source_match")
        if not isinstance(selected, dict):
            return None
        identity = (str(selected.get("archive_path", "")).casefold(),
                    str(selected.get("virtual_path", "")).casefold(),
                    int(selected.get("offset", -1)), int(selected.get("size", -1)))
        known = self.texture_cache.get(target_name)
        if known is not None:
            if known["source_identity"] != identity:
                raise ValueError(f"texture target {target_name} would combine two source entries")
            known["contexts"].append(context)
            for key in ("view_indices", "ammo_view_indices"):
                known[key] = sorted(set(known.get(key, [])) | set(context.get(key) or []))
            tables = set(known.get("view_tables", [known.get("view_table")]))
            tables.add(context.get("view_table", "name_view_0x30"))
            known["view_tables"] = sorted(value for value in tables if value)
            roles = set(known.get("request_roles") or [])
            roles.add(role)
            known["request_roles"] = sorted(roles)
            return known
        payload = exact_entry_bytes(selected, self.toc_cache)
        target = self.textures_dir / target_name
        target.write_bytes(payload)
        relative = target.relative_to(self.output).as_posix()
        entry = {
            "kind": "texture",
            "target_pack_path": relative,
            "filename": target_name,
            "size_bytes": len(payload),
            "sha256": _sha256(payload),
            "source": {
                "archive": selected.get("archive"),
                "member": selected.get("virtual_path"),
                "offset": selected.get("offset"),
                "size": selected.get("size"),
            },
            "source_materialized_path": self._repo_relative(target),
            "source_identity": identity,
            "logical_request": request,
            "material_textures": [material],
            "request_roles": [role],
            "view_indices": sorted(set(context.get("view_indices") or [])),
            "ammo_view_indices": sorted(set(context.get("ammo_view_indices") or [])),
            "view_table": context.get("view_table", "name_view_0x30"),
            "contexts": [context],
            "status": "EXACT_SOURCE_TEXTURE_MATERIALIZED_RUNTIME_UNVERIFIED",
        }
        self.texture_cache[target_name] = entry
        self._register(entry)
        return entry

    def stage_material(self, material: str, context: dict[str, Any],
                       record_fields: Optional[list[dict[str, Any]]] = None) -> dict[str, Any]:
        """Collect every real bitmap dependency of one parsed material token.

        The request sequence is the verified native one: index 0 is
        ``<material>.bmp`` and, only when that exact entry is absent,
        ``<material> 1.bmp``; numbered candidates follow while they exist, and
        each selected bitmap then probes its spaced ``_specular map`` /
        ``_normal map`` companions.  The same rule is applied to every parsed
        record of the model family (base, LOD and limbered/variant), so a texture
        only a LOD names is still transported under its own name.

        An unresolved index-0 pair is classified with the verified native
        absent-material policy, not merely labelled.  When both names are absent
        from the complete indexed universe (the source title's own state) the
        row is ``SOURCE_ABSENT_NATIVE_DEFAULT_IMAGE`` with
        ``pack_blocking: false``: source FUN_00640A70 still reaches the
        unconditional FUN_00611860 base-bitmap call, and a failed open becomes
        the engine's 2x2 opaque-black default image while the component keeps
        its material.  A name that exists in an indexed archive but was not
        selected is ``SOURCE_MATERIAL_PRESENT_BUT_UNSELECTED`` and blocking,
        so the same label never hides a real export leak.  No bytes are
        renamed, copied from another material or borrowed from a third-party
        directory.  A missing ``_normal map`` companion is recorded as an
        existence-gated optional absence; an absent ``_specular map`` is not
        reported because the indexed source ships no specular companion at all.
        """
        result: dict[str, Any] = {"material": material, "textures": [], "missing": [],
                                  "dependencies": [], "source_absent": []}
        probes: list[dict[str, Any]] = []
        probe_role: dict[str, str] = {}
        resolutions: dict[str, dict[str, Any]] = {}

        def lookup(name: str) -> dict[str, Any]:
            resolution = self._resolve_texture(name)
            resolutions.setdefault(name, resolution)
            return resolution

        def record_probe(name: str, role: str) -> None:
            probes.append({"requested_filename": name, "role": role})
            probe_role.setdefault(name, role)

        selected_items, index0_missing = _native_bitmap_candidates(
            material, self.by_filename, lambda name: None,
            selection_lookup=lookup, role_sink=record_probe)
        matched = {str(item.get("requested_filename") or "") for item in selected_items}
        if index0_missing:
            requested = [material + ".bmp", material + " 1.bmp"]
            target_names = [PREFIX + name for name in requested]
            # Exact TOC counts decide the state.  ``by_filename`` is the complete
            # indexed universe, so two zero counts mean the source itself ships
            # no such bitmap; a nonzero count means this export failed to select
            # an existing entry and must stay blocking.
            exact_counts = {name: len(self.by_filename.get(name.casefold(), []))
                            for name in requested}
            gap_row = _material_gap_row({
                "material": material,
                "component_consumption": _gap_consumption(record_fields or []),
                "source_asset_state": _gap_source_asset_state(
                    {"exact_toc_name_matches": exact_counts}),
                "absence_probe": "EXACT_TOC_NAMES_ONLY",
                "requests_tried": requested,
                "exact_toc_name_matches": exact_counts,
                "native_candidate_chain": NATIVE_BITMAP_CANDIDATE_RULE,
                "native_absence_effect": NATIVE_MATERIAL_ABSENCE_POLICY["source"]["result"],
                "source_mdr_fields": list(record_fields or []),
            }, materialized=True)
            source_selection_status = (
                "NOT_FOUND_IN_INDEXED_SOURCE" if not any(exact_counts.values())
                else "EXACT_NAME_PRESENT_BUT_UNSELECTED")
            self.missing.append({
                "kind": "texture",
                "material": material,
                "requested_filename": requested[0],
                "requested_filenames": requested,
                "target_filenames": target_names,
                "texture_role": "native_index_0",
                "source_selection_status": source_selection_status,
                "native_candidate_rule": NATIVE_BITMAP_CANDIDATE_RULE,
                "native_gap_class": gap_row["native_gap_class"],
                "pack_blocking": gap_row["pack_blocking"],
                "universe_probe": self.universe_probe,
                **context,
            })
            result["missing"].append(requested[0])
            result["source_absent"].append({
                "material": material,
                "texture_role": "native_index_0",
                "requested_filenames": requested,
                "target_filenames": target_names,
                "probed_requests": [probe for probe in probes
                                    if probe["role"] in ("required_base_index_0",
                                                         "required_base_index_0_alternative")],
                "status": gap_row["native_gap_class"],
                "source_selection_status": source_selection_status,
                "native_candidate_rule": NATIVE_BITMAP_CANDIDATE_RULE,
                "native_absence_policy": NATIVE_MATERIAL_ABSENCE_POLICY["schema"],
                "native_absence_effect": NATIVE_MATERIAL_ABSENCE_POLICY["source"]["result"],
                "component_consumption": gap_row["component_consumption"],
                "source_asset_state": gap_row["source_asset_state"],
                "pack_blocking": gap_row["pack_blocking"],
                "pack_blocking_reason": gap_row["pack_blocking_reason"],
                "target_material_token": gap_row["target_material_token"],
                "target_bitmap_request": gap_row["target_bitmap_request"],
                "exact_toc_name_matches": exact_counts,
                "source_fields": gap_row["source_fields"],
                "universe_probe": self.universe_probe,
            })
        else:
            for item in selected_items:
                request = str(item.get("requested_filename") or "")
                role = probe_role.get(request) or str(item.get("role") or "native_index_0")
                staged = self.stage_bitmap_request(material, request, item, role, context)
                if staged is None:
                    continue
                result["textures"].append(staged["filename"])
                result["dependencies"].append({
                    "material": material,
                    "texture_role": role,
                    "requested_filename": request,
                    "target_filename": staged["filename"],
                    "target_pack_path": staged["target_pack_path"],
                    "size_bytes": staged["size_bytes"],
                    "sha256": staged["sha256"],
                    "source": dict(staged["source"]),
                    "status": "EXACT_SOURCE_TEXTURE_STAGED",
                })
        # The documented spaced companions are requested for every material,
        # including one whose base bitmap is absent: the indexed source decides
        # which files exist, so a companion that IS present is transported under
        # its own name and never dropped because its base is missing.  An absent
        # optional `_specular map` is not reported (CMBS ships none); an absent
        # `_normal map` is recorded, never filled.
        for suffix in ("_normal map.bmp", "_specular map.bmp"):
            request = material + suffix
            if request in matched:
                continue
            staged = self.stage_bitmap_request(
                material, request, resolutions.get(request) or lookup(request),
                "optional_companion", context)
            if staged is not None:
                result["textures"].append(staged["filename"])
                result["dependencies"].append({
                    "material": material,
                    "texture_role": "optional_companion",
                    "requested_filename": request,
                    "target_filename": staged["filename"],
                    "target_pack_path": staged["target_pack_path"],
                    "size_bytes": staged["size_bytes"],
                    "sha256": staged["sha256"],
                    "source": dict(staged["source"]),
                    "status": "EXACT_SOURCE_TEXTURE_STAGED",
                })
                continue
            if suffix != "_normal map.bmp":
                continue
            target_names = [PREFIX + request]
            for known in result["source_absent"]:
                if request in known["requested_filenames"]:
                    break
            else:
                exact_count = len(self.by_filename.get(request.casefold(), []))
                companion_blocking = exact_count > 0
                companion_state = _gap_source_asset_state({
                    "exact_toc_name_matches": {request: exact_count}})
                self.missing.append({
                    "kind": "texture",
                    "material": material,
                    "requested_filename": request,
                    "requested_filenames": [request],
                    "target_filenames": target_names,
                    "texture_role": "optional_companion",
                    "source_selection_status": (
                        "NOT_FOUND_IN_INDEXED_SOURCE" if not companion_blocking
                        else "EXACT_NAME_PRESENT_BUT_UNSELECTED"),
                    "native_candidate_rule": NATIVE_BITMAP_CANDIDATE_RULE,
                    "native_gap_class": ("SOURCE_MATERIAL_PRESENT_BUT_UNSELECTED"
                                         if companion_blocking
                                         else "SOURCE_ABSENT_OPTIONAL_COMPANION"),
                    "pack_blocking": companion_blocking,
                    "exact_toc_name_matches": {request: exact_count},
                    "universe_probe": self.universe_probe,
                    **context,
                })
                result["missing"].append(request)
                result["source_absent"].append({
                    "material": material,
                    "texture_role": "optional_companion",
                    "requested_filenames": [request],
                    "target_filenames": target_names,
                    "probed_requests": [{"requested_filename": request,
                                         "role": "optional_companion"}],
                    "status": ("SOURCE_MATERIAL_PRESENT_BUT_UNSELECTED"
                               if companion_blocking
                               else "SOURCE_ABSENT_OPTIONAL_COMPANION"),
                    "source_selection_status": (
                        "NOT_FOUND_IN_INDEXED_SOURCE" if not companion_blocking
                        else "EXACT_NAME_PRESENT_BUT_UNSELECTED"),
                    "native_candidate_rule": NATIVE_BITMAP_CANDIDATE_RULE,
                    "native_absence_policy": NATIVE_MATERIAL_ABSENCE_POLICY["schema"],
                    "native_absence_effect": (
                        "the spaced companion is existence-gated before load "
                        "(FUN_00611860 0x00611953 / 0x00611A15); its absence does not "
                        "change the base bitmap or the component material"),
                    "source_asset_state": companion_state,
                    "pack_blocking": companion_blocking,
                    "exact_toc_name_matches": {request: exact_count},
                    "universe_probe": self.universe_probe,
                })
        return result

    # -- models ----------------------------------------------------------
    def _is_proven_source_native_fallback(self, request_kind: str,
                                          record: dict[str, Any]) -> bool:
        """Positive-evidence test for the verified source-native missing-file branch.

        Every clause is a positive fact about THIS request, never an inference
        from missing keys:
        - the actual resolve_model call site kind is the required primary BASE
          ("primary_model"); LOD/limbered/ammo/launcher requests use other kinds
          (or _lod/_limbered suffixed kinds) and never match;
        - the record carries a non-empty list of real requesting primary rows
          (requested_by_primary_rows) — a request nobody made is not a BASE
          request;
        - the request went through the primary name-view table (the proven
          +0x94/6393e0 path consumes name_view_0x30);
        - the selection status is the typed not-found over the indexed
          universe;
        - the universe probe was verified against an actual enumeration of the
          declared archive set (universe_probe["coverage_verified"]).
        Coverage that cannot be verified keeps every required miss blocking.
        """
        if request_kind != "primary_model":
            return False
        if str(record.get("source_selection_status")) != "NOT_FOUND_IN_INDEXED_SOURCE":
            return False
        requested_rows = record.get("requested_by_primary_rows")
        if not isinstance(requested_rows, list) or not requested_rows:
            return False
        if not all(isinstance(v, int) and not isinstance(v, bool) and v >= 0
                   for v in requested_rows):
            return False
        table = record.get("view_table")
        if table != "name_view_0x30":
            # The call site must state the table explicitly (the primary BASE
            # context does); a defaulted/absent table is not evidence.
            return False
        probe = self.universe_probe if isinstance(self.universe_probe, dict) else {}
        if probe.get("coverage_verified") is not True:
            return False
        # A conditional marker on THIS record (a limbered/conditional sub-request)
        # is not the BASE request path.
        if record.get("conditional_suffix") or record.get("limbered_of"):
            return False
        return True

    def resolve_model(self, source_stem: str, kind: str, required: bool,
                      context: dict[str, Any]) -> dict[str, Any] | None:
        source_filename = source_stem + ".mdr"
        selection = _select_exact(self.by_filename, source_filename)
        selected = selection.get("selected_source_match")
        if not isinstance(selected, dict):
            record = {
                "kind": "model",
                "source_stem": source_stem,
                "requested_filename": source_filename,
                "target_stem": PREFIX + source_stem,
                "reason": "NO_EXACT_SOURCE_MDR_IN_INDEXED_ARCHIVES",
                "source_selection_status": selection.get("status"),
                "required": required,
                "universe_probe": self.universe_probe,
                **context,
            }
            if required and self._is_proven_source_native_fallback(kind, record):
                # Bounded classification, not a global waiver.  A required primary
                # rigid BASE request (name_view_0x30, no LOD/limbered/conditional
                # context) whose exact filename is absent from the COMPLETE indexed
                # CMBS model universe matches the verified native missing-file
                # branch: in SOURCE FUN_00693390 and HOST FUN_0068b720, when the
                # cache read and the archive read both fail, param_3 == 0 (the
                # BASE call) creates a 0x3B0-byte model object, initializes it,
                # appends it to the list and returns its first entry.  param_3 != 0
                # (the LOD call) instead frees the list and returns 0, which is why
                # the first missing LOD stops the chain.  Source and host callers
                # pass 0 for BASE and 1 for LOD.
                #
                # What this proves is the object-construction branch on a missing
                # file, not rendering: the drawing of that generated object and the
                # limbered/conditional behaviour are unverified.  The demand is
                # consumed as real (the view row and its identity remain); only the
                # blocking classification is narrowed.  The record keeps every
                # diagnostic, and this classification must not extend to other
                # kinds, unverified coverage or conditional sub-requests.
                record["source_runtime_semantics"] = "SOURCE_NATIVE_GENERATED_FALLBACK"
                record["source_native_fallback_consumed"] = True
                record["fallback_evidence"] = {
                    "native_pair": {
                        "source": "cmbs_unpacked.exe FUN_00693390",
                        "host": "CM Shock Force 2.exe FUN_0068b720",
                    },
                    "branch": ("cache read and archive read both fail for the requested "
                               "filename"),
                    "param_3": ("0 = BASE request, nonzero = LOD request; the source and "
                                "host callers pass 0 for BASE and 1 for LOD"),
                    "param_3_zero_effect": ("create a 0x3B0-byte model object, initialize it, "
                                            "append it to the list and return its first entry"),
                    "param_3_nonzero_effect": ("free the list and return 0; the BASE caller's "
                                               "LOD chain stops at the first missing LOD"),
                    "request_kind": "primary rigid BASE",
                    "rendering_verified": False,
                    "limbered_behavior_verified": False,
                    "coverage": self.universe_probe,
                }
                self.source_native_fallback.append(record)
            # Every other required request with no exact source MDR stays a
            # required miss: the empty match set is evidence about the index, and
            # only the exact BASE branch above is backed by the verified native
            # fallback construction.  The record keeps the full diagnostic (probe
            # method, context, selection status) and blocks like every other
            # required miss.
            self.missing.append(record)
            return None
        identity = (str(selected.get("archive_path", "")).casefold(),
                    str(selected.get("virtual_path", "")).casefold(),
                    int(selected.get("offset", -1)), int(selected.get("size", -1)))
        target_stem = PREFIX + source_stem
        target_name = target_stem + ".mdr"
        known = self.model_cache.get(target_name)
        if known is not None:
            if known["source_identity"] != identity:
                raise ValueError(f"model target {target_name} would combine two source entries")
            known["contexts"].append(context)
            for key in ("view_indices", "ammo_view_indices"):
                known[key] = sorted(set(known.get(key, [])) | set(context.get(key) or []))
            tables = set(known.get("view_tables", [known.get("view_table")]))
            tables.add(context.get("view_table", "name_view_0x30"))
            known["view_tables"] = sorted(value for value in tables if value)
            return known
        payload = exact_entry_bytes(selected, self.toc_cache)
        try:
            parsed = parse_mdr(payload, "CMBS", CMBS_RIGID_PROFILE, selected)
            consumed = int(parsed.get("read_trace", [])[-1]["end_offset"]) if parsed.get("read_trace") else None
            if parsed.get("format_profile") != CMBS_RIGID_PROFILE or consumed != len(payload):
                raise NativeReadError("native rigid parser did not consume the selected payload to EOF")
            preserved: list[dict[str, Any]] = []
            fields = [item for item in parsed.get("native_string_fields", [])
                      if STRING_FIELD.fullmatch(str(item.get("field_path", "")))
                      and item.get("native_value_display")]
            if fields:
                target_bytes, mappings, rewrite = rewrite_material_strings(
                    payload, source_filename, selected, CMBS_RIGID_PROFILE,
                    report=parsed, preserved=preserved)
            else:
                target_bytes = payload
                mappings = []
                rewrite = {
                    "profile": parsed.get("format_profile"),
                    "source_size": len(payload),
                    "target_size": len(payload),
                    "record_count": parsed.get("outer_record_count"),
                    "rigid_string_1_fields_rewritten": 0,
                    "rigid_string_1_fields_preserved": 0,
                    "consumed_through_offset": consumed,
                    "note": "no rigid.string_1 material tokens; payload copied unchanged",
                }
            materials = sorted({item["source_value"] for item in mappings})
            materials.extend(item["source_value"] for item in preserved
                             if item["source_value"] not in materials)
            # Same-record context per material: a source-absent index-0 row must
            # name the component that carries it (record index, label, selector
            # tag, face counts), not just a stem.
            material_records = _material_record_fields(payload, parsed, selected)
        except (NativeReadError, ValueError, KeyError, TypeError) as exc:
            self.unresolved.append({
                "kind": "model",
                "source_stem": source_stem,
                "requested_filename": source_filename,
                "target_stem": target_stem,
                "error": str(exc),
                "required": required,
                **context,
            })
            return None
        target = self.models_dir / target_name
        target.write_bytes(target_bytes)
        entry = {
            "kind": kind,
            "target_pack_path": target.relative_to(self.output).as_posix(),
            "filename": target_name,
            "size_bytes": len(target_bytes),
            "sha256": _sha256(target_bytes),
            "source": {
                "archive": selected.get("archive"),
                "member": selected.get("virtual_path"),
                "offset": selected.get("offset"),
                "size": selected.get("size"),
            },
            "source_materialized_path": self._repo_relative(target),
            "source_identity": identity,
            "target_stem": target_stem,
            "source_stem": source_stem,
            "view_indices": sorted(set(context.get("view_indices") or [])),
            "ammo_view_indices": sorted(set(context.get("ammo_view_indices") or [])),
            "view_table": context.get("view_table", "name_view_0x30"),
            "material_textures": materials,
            "conditional_suffix": bool(context.get("conditional_suffix")),
            "parse": {
                "profile": parsed.get("format_profile"),
                "record_count": parsed.get("outer_record_count"),
                "source_size_bytes": len(payload),
                "target_size_bytes": len(target_bytes),
                "internal_token_rewrite": rewrite,
                "preserved_source_tokens": preserved,
            },
            "contexts": [context],
            "status": ("SOURCE_MODEL_INTERNAL_TOKENS_NAMESPACED_RUNTIME_UNVERIFIED"
                       if not preserved else
                       "SOURCE_MODEL_WITH_PRESERVED_INTERNAL_TOKENS_RUNTIME_UNVERIFIED"),
        }
        if materials:
            texture_rows = []
            dependency_rows: list[dict[str, Any]] = []
            source_absent_rows: list[dict[str, Any]] = []
            for material in materials:
                if not SAFE_STEM.fullmatch(material):
                    self.unresolved.append({
                        "kind": "material",
                        "material": material,
                        "source_stem": source_stem,
                        "reason": "unsafe material token",
                        **context,
                    })
                    continue
                staged = self.stage_material(material, context, material_records.get(material))
                entry.setdefault("staged_materials", []).append({
                    "material": staged["material"],
                    "textures": staged["textures"],
                    "missing": staged["missing"],
                })
                texture_rows.extend(staged["textures"])
                dependency_rows.extend(staged["dependencies"])
                source_absent_rows.extend(staged["source_absent"])
            entry["texture_filenames"] = sorted(set(texture_rows))
            entry["bitmap_dependencies"] = dependency_rows
            entry["source_absent_bitmap_dependencies"] = source_absent_rows
            entry["bitmap_graph_status"] = _bitmap_graph_status(source_absent_rows)
        else:
            entry["texture_filenames"] = []
            entry["bitmap_dependencies"] = []
            entry["source_absent_bitmap_dependencies"] = []
            entry["bitmap_graph_status"] = "NO_MATERIAL_TOKENS"
        self.model_cache[target_name] = entry
        self._register(entry)
        return entry

    def stage_model_family(self, source_stem: str, kind: str, required: bool,
                           context: dict[str, Any]) -> dict[str, Any]:
        result = {
            "source_stem": source_stem,
            "target_stem": PREFIX + source_stem,
            "base": None,
            "lods": [],
            "limbered": [],
            "limbered_lods": [],
            "missing": [],
        }
        base = self.resolve_model(source_stem, kind, required, context)
        result["base"] = None if base is None else base["filename"]
        if base is None:
            result["missing"].append(source_stem + ".mdr")
        for lod in range(1, 6):
            lod_stem = f"{source_stem}-lod-{lod}"
            record = self.resolve_model(lod_stem, kind + "_lod", False,
                                        {**context, "lod_ordinal": lod})
            if record is not None:
                result["lods"].append(record["filename"])
        limbered_stems = context.get("limbered_stems") or []
        for limbered_stem in sorted(set(limbered_stems)):
            record = self.resolve_model(limbered_stem, kind + "_limbered", False,
                                        {**context, "conditional_suffix": True,
                                         "limbered_of": source_stem})
            if record is None:
                result["missing"].append(limbered_stem + ".mdr")
            else:
                result["limbered"].append(record["filename"])
            for lod in range(1, 6):
                lod_stem = f"{limbered_stem}-lod-{lod}"
                lod_record = self.resolve_model(lod_stem, kind + "_limbered_lod", False,
                                                {**context, "conditional_suffix": True,
                                                 "limbered_of": source_stem, "lod_ordinal": lod})
                if lod_record is not None:
                    result["limbered_lods"].append(lod_record["filename"])
        result.update(self.family_bitmap_graph(
            [result["base"]] + result["lods"] + result["limbered"] + result["limbered_lods"]))
        return result

    def family_bitmap_graph(self, model_filenames: Iterable[Any]) -> dict[str, Any]:
        """Aggregate the bitmap graph of every model the family actually ships.

        A family is the base model plus each LOD and limbered variant that was
        materialized.  The declared texture list and dependency rows are the union
        over those models, so a texture that only a LOD record names is declared
        with the same source identity as the file the pack receives; it is never
        reduced to the base model's list and never padded with a name that has no
        staged file.
        """
        models: list[str] = []
        textures: set[str] = set()
        dependencies: list[dict[str, Any]] = []
        source_absent: list[dict[str, Any]] = []
        for filename in model_filenames:
            if not filename:
                continue
            entry = self.model_cache.get(str(filename))
            if entry is None:
                continue
            models.append(str(filename))
            textures.update(entry.get("texture_filenames") or [])
            for row in entry.get("bitmap_dependencies") or []:
                dependencies.append({"model": str(filename), **row})
            for row in entry.get("source_absent_bitmap_dependencies") or []:
                source_absent.append({"model": str(filename), **row})
        if not models:
            status = "NO_MODEL"
        else:
            status = _bitmap_graph_status(source_absent)
        return {
            "models": models,
            "texture_filenames": sorted(textures),
            "bitmap_dependencies": dependencies,
            "source_absent_bitmap_dependencies": source_absent,
            "bitmap_graph_status": status,
        }


# ---------------------------------------------------------------------------
# Main pipeline
# ---------------------------------------------------------------------------

def run(args: argparse.Namespace) -> dict[str, Any]:
    dependencies = _load_json(args.dependencies)
    if dependencies.get("schema") != "aio.primary-model-dependencies.v1":
        raise ValueError("expected aio.primary-model-dependencies.v1")
    if dependencies.get("source_title") != "CMBS" or dependencies.get("target_title") != "CMSF2":
        raise ValueError("dependency projection must be CMBS -> CMSF2")
    name_views = _load_json(args.primary_model_name_views) if args.primary_model_name_views else None
    if name_views is not None and name_views.get("schema") != "aio.primary-model-name-views.v1":
        raise ValueError("expected aio.primary-model-name-views.v1")

    scope_rows, scope_provenance = _read_scope_documents(args)
    if args.primary_demand is not None:
        primary_demands = _load_primary_demand(args.primary_demand, name_views)
        demand_source = {"mode": "explicit_primary_demand", "path": str(args.primary_demand),
                         "entry_order": "document model_views order"}
    else:
        if not scope_rows:
            raise ValueError("no primary demand and no scope rows: pass --primary-demand or a root scope document")
        primary_demands = _demand_entries_from_scope_rows(dependencies, scope_rows, name_views)
        demand_source = {"mode": "derived_scope_rows",
                         "scope_source_primary_rows": sorted(scope_rows),
                         "entry_order": "ascending source_view_index"}

    launcher_demands, launcher_tag_zero_demands = _load_launcher_demands(
        args.launcher_demand or [])
    if args.ammo_private_model_views is not None:
        ammo_demands, ammo_geometry = _load_ammo_demands(args.ammo_private_model_views)
    else:
        ammo_demands, ammo_geometry = [], {
            "table_base": None, "row_stride_bytes": None,
            "native_row_count": None, "first_union_index": None,
        }

    output = args.output_dir
    if not output.resolve().is_relative_to((ROOT / ".tmp").resolve()):
        raise ValueError("shared model-view output must stay under aio/.tmp")
    if output.exists() and any(output.iterdir()):
        if not args.overwrite:
            raise ValueError(f"output directory already exists and is not empty: {output} "
                             "(pass --overwrite to regenerate)")
        for sub in ("assets/models", "assets/textures", "data"):
            target = output / sub
            if target.exists():
                shutil.rmtree(target)
    output.mkdir(parents=True, exist_ok=True)

    host_table = (_read_host_name_table(args.host_exe) if args.host_exe is not None
                  else _read_host_name_view_document(args.host_name_view))
    native_stems = set(host_table["stems"])

    allocation = _allocate(primary_demands, launcher_demands)
    rows = allocation["rows"]
    by_view = {row["source_view_index"]: row for row in rows if row["kind"] == "primary_model_view"}
    if len(by_view) != len(primary_demands):
        raise ValueError("primary demand entry count does not match allocated primary rows")

    by_filename, source_archives = _index_source_archives(args.source_manifest)
    all_entries = [entry for matches in by_filename.values() for entry in matches]
    tag_context = load_tag_context(args.tag_context) if args.tag_context is not None else None
    stager = AssetStager(output, by_filename, all_entries, tag_context)
    # Coverage is a measured fact, not a gate: the manifest's declared archive set is
    # compared (casefolded names) against an actual enumeration of *.brz in the archives'
    # common parent directory.  A mismatch or an unenumerable parent directory only means
    # the SOURCE_NATIVE_GENERATED_FALLBACK classification cannot be backed — every
    # required miss then blocks through the normal required-missing path, and assets
    # that ARE found in the index materialize exactly as before.  _index_source_archives
    # already raises on an unreadable/missing archive file; nothing here swallows that.
    manifest = _load_json(args.source_manifest)
    declared_archives = {a["archive_path"] for a in (manifest.get("archives_indexed") or [])
                         if isinstance(a, dict) and a.get("archive_path")}
    indexed_paths = {a["archive_path"] for a in source_archives}
    data_root = None
    for path in declared_archives:
        parent = Path(path).parent
        if data_root is None:
            data_root = parent
        elif parent != data_root:
            data_root = None
            break
    archive_set_matches = False
    coverage_reason = None
    norm = lambda paths: {str(Path(p).resolve()).casefold() for p in paths}
    if not declared_archives:
        coverage_reason = "manifest declares no archives"
    elif norm(declared_archives) != norm(indexed_paths):
        coverage_reason = (f"manifest declares {len(declared_archives)} archives but "
                           f"{len(indexed_paths)} were indexed")
    elif data_root is None:
        coverage_reason = "declared archives span multiple parent directories"
    else:
        # Optional coverage probe: an unenumerable parent directory must only disable
        # the fallback classification (coverage=False + reason), never fail the run;
        # real archive-read failures keep propagating from _index_source_archives.
        try:
            if not data_root.is_dir():
                coverage_reason = f"archive parent directory is not enumerable: {data_root}"
            else:
                root_archives = sorted(name.name.casefold() for name in data_root.iterdir()
                                       if name.suffix.casefold() == ".brz")
                archive_set_matches = (
                    sorted(Path(p).name.casefold() for p in declared_archives) == root_archives)
                if not archive_set_matches:
                    coverage_reason = (f"declared archive set differs from the actual *.brz "
                                       f"enumeration of {data_root}")
        except OSError as exc:
            coverage_reason = f"archive parent directory enumeration failed: {exc}"
    stager.universe_probe = {
        "method": ("exact case-folded filename lookup over every entry of every archive the "
                   "manifest declares; the declared set is compared against the actual "
                   "*.brz enumeration of the archives' common parent Data root.  Scope is "
                   "the vanilla root archives; loose third-party directories under Data "
                   "(Z/, HQS/) are outside the manifest's scope by policy "
                   "(third_party_mod_data_excluded)"),
        "coverage_verified": bool(archive_set_matches),
        "coverage_reason": coverage_reason,
        "archives_declared": len(declared_archives),
        "archives_indexed": len(source_archives),
        "declared_entry_total": sum(int(a.get("entry_count", 0))
                                    for a in source_archives),
        "unique_source_entries": len(all_entries),
        "third_party_mod_data_excluded": True,
    }

    dependencies_rows = {row.get("reader_index"): row
                         for row in ((dependencies.get("source_and_host") or {}).get("source") or {}).get("rows", [])
                         if isinstance(row, dict)}

    primary_assets: dict[int, dict[str, Any]] = {}
    for demand in primary_demands:
        view_index = demand["source_view_index"]
        row = by_view[view_index]
        limbered: set[str] = set()
        source_row = None
        for row_index in demand["requested_by_primary_rows"]:
            candidate = dependencies_rows.get(row_index)
            if candidate is None:
                continue
            source_row = candidate
            limbered_candidate = candidate.get("limbered_model_candidate") or {}
            for key in ("guard_zero", "guard_nonzero"):
                value = limbered_candidate.get(key)
                if isinstance(value, str) and value:
                    limbered.add(value)
        context = {
            "view_indices": [row["index"]],
            "source_view_index": view_index,
            "requested_by_primary_rows": demand["requested_by_primary_rows"],
            "limbered_stems": sorted(limbered),
            # Positive evidence for the fallback classification: this request is
            # made through the primary name-view table (the proven BASE path),
            # stated by the call site, never inferred from an absent key.
            "view_table": "name_view_0x30",
        }
        # Demand-role split (native consumer evidence: the appearance-condition
        # readers only compare the bound view identity; they never construct the
        # referenced model).  A condition-only demand keeps its union row and
        # identity mapping but stages no model assets and never counts a missing
        # MDR as a required miss.  A real equipment row requesting the same view
        # later upgrades the whole entry to a full required demand.  The row's
        # merged ``model_required`` is authoritative: a launcher consumer of the
        # same row upgrades it even when the primary demand is condition-only.
        condition_only = (demand.get("demand_role") == "appearance_condition"
                          and not row["model_required"])
        if not row["model_required"]:
            row["asset_status"] = ("PRIMARY_CONDITION_IDENTITY_ONLY" if condition_only
                                   else "PRIMARY_MODEL_NOT_REQUIRED")
            family = {
                "source_stem": demand["source_stem"],
                "target_stem": row["target_stem"],
                "base": None,
                "lods": [],
                "limbered": [],
                "limbered_lods": [],
                "missing": [],
                "asset_role": ("appearance_condition_identity_only" if condition_only
                               else "model_not_required_identity_only"),
                "model_required": False,
                "usages": row.get("usages") or [],
                "reason": ("appearance-condition readers only compare the bound view "
                           "identity" if condition_only
                           else "the demand carries no required model consumer"),
                **stager.family_bitmap_graph([]),
            }
            primary_assets[view_index] = family
            continue
        family = stager.stage_model_family(demand["source_stem"], "primary_model", True, context)
        primary_assets[view_index] = family

    launcher_assets: list[dict[str, Any]] = []
    for demand in launcher_demands:
        target_stem = PREFIX + demand["source_tag"]
        row = next((item for item in rows if item["target_stem"].casefold() == target_stem.casefold()), None)
        if row is None:
            raise ValueError(f"launcher tag {demand['source_tag']!r} has no allocated union row")
        context = {
            "view_indices": [row["index"]],
            "launcher_source_tag": demand["source_tag"],
            "legacy_index": demand["legacy_index"],
            "limbered_stems": [],
        }
        if row["model_required"]:
            family = stager.stage_model_family(demand["source_tag"], "launcher_tag",
                                               True, context)
            asset_status = ("EXACT_SOURCE_MODEL_AND_TEXTURE_GRAPH_MATERIALIZED"
                            if family["base"] is not None
                            else "NO_EXACT_SOURCE_MDR_IN_INDEXED_ARCHIVES")
        else:
            # Explicit, sourced mounted-only usage: the native class-2
            # construction passes the vehicle as owner, so no model rig is
            # built and +0x178 is never read.  The union row and its identity
            # stay; the source MDR is probed for the report but neither staged
            # nor counted as a required miss.
            selection = _select_exact(by_filename, demand["source_tag"] + ".mdr")
            family = {
                "source_stem": demand["source_tag"],
                "target_stem": target_stem,
                "base": None,
                "lods": [],
                "limbered": [],
                "limbered_lods": [],
                "missing": [],
                "asset_role": "mounted_only_model_not_required",
                "model_required": False,
                "source_selection_status": selection.get("status"),
                "model_asset_policy": "NOT_REQUIRED_MOUNTED_ONLY",
                "reason": ("an explicit sourced mounted-only consumer never constructs "
                           "the referenced model rig"),
                "usages": list(demand.get("usages") or []),
                **stager.family_bitmap_graph([]),
            }
            asset_status = "MOUNTED_ONLY_MODEL_NOT_REQUIRED"
        launcher_assets.append({
            "source_tag": demand["source_tag"],
            "target_stem": target_stem,
            "union_index": row["index"],
            "previous_index": demand["legacy_index"],
            "metadata_dwords": demand["metadata_dwords"],
            "target_model_filename": target_stem + ".mdr",
            "model_required": row["model_required"],
            "demand_model_required": demand["model_required"],
            "demand_role": row["demand_role"],
            "usages": list(row.get("usages") or []),
            "requested_by_d40_ids": list(row.get("requested_by_d40_ids") or []),
            "requested_by_source_smallarm_ids": list(
                row.get("requested_by_source_smallarm_ids") or []),
            "asset_status": asset_status,
            "asset": family,
        })

    launcher_tag_zero_assets: list[dict[str, Any]] = []
    for demand in launcher_tag_zero_demands:
        # A tag-zero row has no 0x30 view identity at all: the source row's
        # +0x178 is zero and the mounted class-2 consumer never reads it.  The
        # full smallarm row is emitted by the converter with the real zero; this
        # producer allocates no union row and stages no asset.
        launcher_tag_zero_assets.append({
            "source_smallarm_ids": list(demand["source_smallarm_ids"]),
            "requested_by_d40_ids": list(demand.get("requested_by_d40_ids") or []),
            "model_required": False,
            "demand_role": demand["demand_role"],
            "usages": list(demand.get("usages") or []),
            "tag_index": 0,
            "target_stem": None,
            "union_index": None,
            "asset_status": "MOUNTED_ONLY_TAG_ZERO",
            "reason": ("source +0x178 is zero and the mounted class-2 consumer never "
                       "constructs a model rig; the smallarm row keeps the real zero"),
        })

    ammo_assets: list[dict[str, Any]] = []
    for demand in ammo_demands:
        target_stem = PREFIX + demand["source_token"]
        context = {
            "view_table": "ammo_view_0x28",
            "ammo_view_indices": [demand["union_index_hint"]],
            "ammo_source_view_id": demand["source_view_id"],
            "ammo_ordinal": demand["ordinal"],
            "limbered_stems": [],
        }
        family = stager.stage_model_family(demand["source_token"], "ammo_model", True, context)
        # No unprefixed ``<source_token>.mdr`` alias is staged: a bare-name file in the pack
        # would take search priority over the host/other-mod model a native row expects, so
        # it is neither isolation nor a proven lookup path.  Only the namespaced
        # aio_cmbs_<stem> asset exists, and the Ammo producer writes that token into the
        # private 0x28 row.
        ammo_assets.append({
            "ordinal": demand["ordinal"],
            "source_view_id": demand["source_view_id"],
            "union_index_hint": demand["union_index_hint"],
            "kind_u32": demand["kind_u32"],
            "source_token": demand["source_token"],
            "target_token": target_stem,
            "target_model_filename": target_stem + ".mdr",
            "asset": family,
            "token_status": demand.get("token_status"),
            "status": ("EXACT_SOURCE_MODEL_AND_TEXTURE_GRAPH_MATERIALIZED"
                       if family["base"] else "SOURCE_MODEL_NOT_FOUND"),
        })

    # ---- union rows document ------------------------------------------
    union_rows = []
    for row in rows:
        payload = bytes.fromhex(row["payload_hex"])
        if len(payload) != NAME_LOGICAL_BYTES:
            raise ValueError(f"row {row['index']} payload is not 0x2C bytes")
        if _stem_text(payload) != row["target_stem"]:
            raise ValueError(f"row {row['index']} payload stem disagrees with its target stem")
        row_document = {
            "index": row["index"],
            "union_index": row["union_index"],
            "declared_index": row["index"],
            "kind": row["kind"],
            "target_stem": row["target_stem"],
            "payload_hex": payload.hex(),
            "logical_row_hex": payload.hex(),
            "metadata_dwords": row["metadata_dwords"],
            "target_id_plus_one": row["index"] + 1,
            "physical_prefix_u32": row["index"],
            "next_physical_prefix_u32": row["index"] + 1,
            "target_model_filename": row["target_model_filename"],
            "physical_prefix_note": "the dword at consumer-4 is the row index; +0x2C is the next prefix slot",
            "model_required": row["model_required"],
            "demand_role": row["demand_role"],
            "usages": row.get("usages") or [],
        }
        if row["kind"] == "primary_model_view":
            row_document.update({
                "source_view_index": row["source_view_index"],
                "source_stem": row["source_stem"],
                "requested_by_primary_rows": row["requested_by_primary_rows"],
                "fields": row["fields"],
            })
            if row.get("previous_index") is not None:
                row_document.update({
                    "previous_index": row["previous_index"],
                    "launcher_source_tags": row.get("launcher_source_tags"),
                    "launcher_previous_indices": row.get("launcher_previous_indices"),
                })
        else:
            row_document.update({
                "source_name": row["source_name"],
                "source_stem": row["source_stem"],
                "metadata_evidence": row.get("metadata_evidence"),
                "launcher_source_tags": row.get("launcher_source_tags"),
                "launcher_previous_indices": row.get("launcher_previous_indices"),
            })
            if row.get("previous_index") is not None:
                row_document["previous_index"] = row["previous_index"]
        union_rows.append(row_document)

    union_document = {
        "schema": UNION_SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "target_base_va": f"0x{NAME_BASE_VA:08X}",
        "stride_bytes": NAME_STRIDE,
        "native_rows": NATIVE_NAME_ROWS,
        "private_indices_start": APPEND_START_INDEX,
        "do_not_write_native_rows": list(PROTECTED_NATIVE_ROWS),
        "protected_native_stems": host_table["protected_rows"],
        "allocation": allocation["allocation"],
        "rows": union_rows,
        "aliases": {
            "primary": [{"source_view_index": row["source_view_index"], "union_index": row["index"]}
                        for row in rows if row["kind"] == "primary_model_view"],
            "launcher": [{"source_tag": row["source_name"], "previous_index": row.get("previous_index"),
                          "union_index": row["index"]}
                         for row in rows if row["kind"] == "launcher_tag"],
        },
        "runtime_ready": False,
        "limits": [
            "The row payload is the shared 0x2C logical row: 32-byte target stem + three metadata dwords.",
            "Rows are allocated contiguously from 328; there is no 328..399 zero gap and no 400-based layout.",
            "Native rows 0..327, including protected rows 232/233, are never overwritten by this producer.",
            "The dword at consumer-4 is the row prefix; +0x2C addresses the next row's prefix slot, not a field.",
            "Runtime table installation and rendering remain owned by NativeConsumerTablesFresh and RuntimeLoadersFinishFresh.",
        ],
    }

    # ---- extension v2 -------------------------------------------------
    consumed_fallback_stems = {item["source_stem"] for item in stager.source_native_fallback}
    extension_entries = []
    for demand in primary_demands:
        view_index = demand["source_view_index"]
        row = by_view[view_index]
        family = primary_assets[view_index]
        base_asset = None
        if family["base"]:
            base_entry = stager.model_cache.get(family["base"])
            if base_entry is None:
                raise ValueError(f"primary view {view_index} lost its base asset entry")
            base_asset = {
                "filename": base_entry["filename"],
                "target_pack_path": base_entry["target_pack_path"],
                "size_bytes": base_entry["size_bytes"],
                "sha256": base_entry["sha256"],
            }
        record_bytes = bytes.fromhex(demand["source_record_hex"])
        if len(record_bytes) != NAME_STRIDE:
            raise ValueError(f"primary view {view_index} source record is not 0x30 bytes")
        target_record = _target_record(row["target_stem"], row["metadata_dwords"], row["index"]) + struct.pack(
            "<I", row["index"] + 1)
        extension_entries.append({
            "source_view_index": view_index,
            "source_stem": demand["source_stem"],
            "source_record_hex": demand["source_record_hex"],
            "target_view_index": row["index"],
            "target_stem": row["target_stem"],
            "target_record_hex": target_record.hex(),
            "metadata_dwords": row["metadata_dwords"],
            "requested_by_primary_rows": demand["requested_by_primary_rows"],
            "fields": demand["fields"],
            "demand_role": row["demand_role"],
            "model_required": row["model_required"],
            "usages": list(row.get("usages") or []),
            "requested_by_d40_ids": list(row.get("requested_by_d40_ids") or []),
            "requested_by_source_smallarm_ids": list(
                row.get("requested_by_source_smallarm_ids") or []),
            "pack_asset": base_asset,
            "pack_asset_status": ("EXACT_SOURCE_MODEL_MATERIALIZED" if base_asset is not None
                                  else "PRIMARY_CONDITION_IDENTITY_ONLY"
                                  if (not row["model_required"]
                                      and demand.get("demand_role") == "appearance_condition")
                                  else "MODEL_NOT_REQUIRED_IDENTITY_ONLY"
                                  if not row["model_required"]
                                  else "NO_EXACT_SOURCE_MDR_IN_INDEXED_ARCHIVES"),
            "source_native_fallback": (base_asset is None
                                        and row["model_required"]
                                        and demand["source_stem"] in consumed_fallback_stems),
            "lods": family["lods"],
            "limbered_models": family["limbered"],
            "limbered_lods": family["limbered_lods"],
            "missing_models": family["missing"],
        })
    expected_indices = list(range(APPEND_START_INDEX, APPEND_START_INDEX + len(extension_entries)))
    actual_indices = [entry["target_view_index"] for entry in extension_entries]
    if actual_indices != expected_indices:
        raise ValueError(f"primary extension indices are not contiguous from {APPEND_START_INDEX}: "
                         f"{actual_indices}")

    index_document_path = output / "data/pack_asset_index.json"
    extension = {
        "schema": EXTENSION_SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "target_base_va": f"0x{NAME_BASE_VA:08X}",
        "stride_bytes": NAME_STRIDE,
        "native_row_count": NATIVE_NAME_ROWS,
        "append_start_index": APPEND_START_INDEX,
        "entries": extension_entries,
        "shared_union": {
            "document": "data/name_view_union.json",
            "schema": UNION_SCHEMA,
            "first_union_index": APPEND_START_INDEX,
            "last_union_index": allocation["allocation"]["last_union_index"],
            "rule": "primary rows occupy 328..328+N-1; launcher tag rows follow and share the same table",
        },
        "pack_asset_index": {
            "path": index_document_path.resolve().as_posix(),
            "path_relative_to_extension": "pack_asset_index.json",
            "sha256": None,  # filled after the index is written
        },
        "source_native_fallback_evidence": {
            "method": ("exact filename lookup over every archive in the indexed CMBS source manifest; "
                       "the native filename selection rule was applied to each match set. The empty "
                       "match set only proves the indexed archives carry no exact MDR; by itself it "
                       "is not a waiver and does not prove anything about rendering"),
            "rule": ("consumed only for a required primary rigid BASE request through "
                     "name_view_0x30 with real requesting primary rows and a typed "
                     "NOT_FOUND_IN_INDEXED_SOURCE selection over COMPLETE verified archive "
                     "coverage. LOD/limbered/conditional sub-requests, launcher and Ammo "
                     "requests, unverified coverage, archive-conflict selections and "
                     "parse/rewrite failures keep their original required/gap handling"),
            "native_branch": {
                "source": "cmbs_unpacked.exe FUN_00693390",
                "host": "CM Shock Force 2.exe FUN_0068b720",
                "condition": "cache read and archive read both fail for the requested filename",
                "param_3_zero": ("BASE: create a 0x3B0-byte model object, initialize it, append "
                                 "it to the list and return its first entry"),
                "param_3_nonzero": ("LOD: free the list and return 0; the BASE caller's LOD "
                                    "chain stops at the first missing LOD"),
                "callers": "source and host callers pass 0 for BASE and 1 for LOD",
                "rendering_verified": False,
                "limbered_behavior_verified": False,
            },
            "archives_indexed": len(source_archives),
            "coverage": stager.universe_probe,
            "status": "NO_EXACT_SOURCE_MDR_IN_INDEXED_ARCHIVES",
            "entries": [
                {"source_view_index": entry["source_view_index"],
                 "source_stem": entry["source_stem"],
                 "searched_filename": entry["source_stem"] + ".mdr",
                 "pack_asset_status": entry["pack_asset_status"],
                 "consumed": entry["source_native_fallback"]}
                for entry in extension_entries if entry["pack_asset"] is None
                and entry.get("model_required", True)
            ],
        },
        "source_native_fallback_models": [
            {"source_view_index": entry["source_view_index"],
             "source_stem": entry["source_stem"],
             "searched_filename": entry["source_stem"] + ".mdr",
             "requested_by_primary_rows": entry["requested_by_primary_rows"],
             "pack_asset_status": entry["pack_asset_status"],
             "fallback_evidence": ("the verified missing-file branch constructs a generated "
                                   "0x3B0-byte model object for the BASE call; drawing of that "
                                   "object and limbered/conditional behaviour are unverified"),
             "universe_probe": stager.universe_probe}
            for entry in extension_entries if entry.get("source_native_fallback")
        ],
        "runtime_ready": False,
        "limits": [
            "One entry per demanded source view; target indices are contiguous 328.. in entry order.",
            "target_stem is exactly 'aio_cmbs_' + the captured source stem; no alias or normalization.",
            "pack_asset is null with an explicit status when the indexed CMBS archives carry no exact MDR.",
            "A null pack_asset with source_native_fallback=true names a BASE request consumed under "
            "the verified native missing-file branch; the source object's drawing is unverified.",
            "The row alone is not a host compatibility, rendering or runtime-readiness claim.",
        ],
    }

    # ---- launcher mapping ---------------------------------------------
    launcher_mapping_tags = []
    for tag in launcher_assets:
        family = tag["asset"]
        launcher_mapping_tags.append({
            "source_tag": tag["source_tag"],
            "target_stem": tag["target_stem"],
            "union_index": tag["union_index"],
            "previous_index": tag["previous_index"],
            "metadata_dwords": tag["metadata_dwords"],
            "target_model_filename": tag["target_model_filename"],
            "model_required": tag["model_required"],
            "demand_model_required": tag["demand_model_required"],
            "demand_role": tag["demand_role"],
            "usages": tag["usages"],
            "requested_by_d40_ids": tag["requested_by_d40_ids"],
            "requested_by_source_smallarm_ids": tag["requested_by_source_smallarm_ids"],
            "asset_status": tag["asset_status"],
            "model_asset_policy": family.get("model_asset_policy"),
            "source_selection_status": family.get("source_selection_status"),
            "base_model": family["base"],
            "lods": family["lods"],
            "limbered_models": family["limbered"],
            "limbered_lods": family["limbered_lods"],
            "texture_filenames": list(family.get("texture_filenames") or []),
            "bitmap_graph_status": family.get("bitmap_graph_status"),
            "bitmap_dependencies": list(family.get("bitmap_dependencies") or []),
            "source_absent_bitmap_dependencies": list(
                family.get("source_absent_bitmap_dependencies") or []),
            "missing_conditional_models": family["missing"],
        })
    launcher_mapping = {
        "schema": LAUNCHER_MAP_SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "target_base_va": f"0x{NAME_BASE_VA:08X}",
        "stride_bytes": NAME_STRIDE,
        "native_rows": NATIVE_NAME_ROWS,
        "shared_union_document": "data/name_view_union.json",
        "tags": launcher_mapping_tags,
        "tag_zero_entries": launcher_tag_zero_assets,
        "mapping_rule": ("the launcher producer writes each +0x178 tag index as the union_index below; "
                         "legacy 232/233 are aliases only and are never overwritten"),
        "model_requirement_rule": (
            "a tag's model is required when any consumer constructs the model rig (D40/personnel "
            "or an owner0 station path); only an explicit, sourced mounted-only usage may keep the "
            "identity row without staging an MDR.  A tag-zero mounted-only row has no union entry "
            "and the smallarm producer writes the real zero."),
        "runtime_ready": False,
    }

    # ---- Ammo registry -------------------------------------------------
    ammo_registry_rows = []
    for row in ammo_assets:
        family = row["asset"]
        ammo_registry_rows.append({
            "ordinal": row["ordinal"],
            "source_view_id": row["source_view_id"],
            "union_index_hint": row["union_index_hint"],
            "kind_u32": row["kind_u32"],
            "source_token": row["source_token"],
            "target_token": row["target_token"],
            "target_model_filename": row["target_model_filename"],
            "base_model": family["base"],
            "lods": family["lods"],
            "limbered_models": family["limbered"],
            "limbered_lods": family["limbered_lods"],
            "texture_filenames": list(family.get("texture_filenames") or []),
            "bitmap_graph_status": family.get("bitmap_graph_status"),
            "bitmap_dependencies": list(family.get("bitmap_dependencies") or []),
            "source_absent_bitmap_dependencies": list(
                family.get("source_absent_bitmap_dependencies") or []),
            "missing_conditional_models": family["missing"],
            "status": row["status"],
            "token_status": row.get("token_status"),
        })
    ammo_registry = {
        "schema": AMMO_REGISTRY_SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "table": ammo_geometry,
        "note": ("the 0x28 Ammo view table is a separate domain; this registry provides only the "
                 "namespaced model/texture assets and their source rows. Union installation belongs "
                 "to the Ammo producer and NativeConsumerTablesFresh. If a 0x28 consumer uses the "
                 "view token as the model filename, write target_token, never source_token."),
        "rows": ammo_registry_rows,
        "runtime_ready": False,
    }

    # ---- pack asset index ---------------------------------------------
    entries = sorted(stager.index.values(), key=lambda item: item["target_pack_path"])
    for entry in entries:
        entry.setdefault("also_required_as", [])
        entry.setdefault("label", entry["kind"])
    kinds: dict[str, int] = {}
    for entry in entries:
        kinds[entry["kind"]] = kinds.get(entry["kind"], 0) + 1
    pack_index = {
        "schema": PACK_INDEX_SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "entries": entries,
        "contract": {
            "consumer_key": "pack_asset_index",
            "target_paths_below": "assets/",
            "entry_fields": ["kind", "target_pack_path", "filename", "size_bytes", "sha256",
                             "source", "source_materialized_path", "view_indices"],
            "copy_rule": ("the pack stage copies each entry from source_materialized_path to "
                          "target_pack_path after verifying size_bytes and sha256; a null "
                          "source_materialized_path is never fabricated"),
        },
        "summary": {
            "files": len(entries),
            "bytes": sum(entry["size_bytes"] for entry in entries),
            "kinds": kinds,
            "missing_source_models": len([item for item in stager.missing if item["kind"] == "model"]),
            "missing_source_textures": len([item for item in stager.missing if item["kind"] == "texture"]),
        },
    }

    # ---- write documents ----------------------------------------------
    _write_json(output / "data/name_view_union.json", union_document)
    _write_json(index_document_path, pack_index)
    extension["pack_asset_index"]["sha256"] = _sha256(index_document_path.read_bytes())
    _write_json(output / "data/primary_model_view_extension.json", extension)
    _write_json(output / "data/launcher_tag_view_mapping.json", launcher_mapping)
    _write_json(output / "data/ammo_model_view_asset_registry.json", ammo_registry)

    def document_hash(name: str) -> str:
        return _sha256((output / "data" / name).read_bytes())

    shared_pack = {
        "schema": "aio.cmx2.shared-model-view-pack-assets.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "pack_asset_index": entries,
        "pack_asset_contract": {
            "consumer_key": "pack_asset_index",
            "copy_rule": ("the pack stage copies each entry from source_materialized_path to "
                          "target_pack_path after verifying size_bytes and sha256"),
            "entry_fields": ["kind", "also_required_as", "label", "target_pack_path",
                             "source_materialized_path", "size_bytes", "sha256"],
        },
        "documents": {
            "name_view_union": {"path": "data/name_view_union.json",
                                "sha256": document_hash("name_view_union.json")},
            "primary_model_view_extension": {
                "path": "data/primary_model_view_extension.json",
                "sha256": document_hash("primary_model_view_extension.json")},
            "launcher_tag_view_mapping": {
                "path": "data/launcher_tag_view_mapping.json",
                "sha256": document_hash("launcher_tag_view_mapping.json")},
            "ammo_model_view_asset_registry": {
                "path": "data/ammo_model_view_asset_registry.json",
                "sha256": document_hash("ammo_model_view_asset_registry.json")},
            "pack_asset_index": {"path": "data/pack_asset_index.json",
                                 "sha256": document_hash("pack_asset_index.json")},
        },
        "allocation": allocation["allocation"],
        "runtime_ready": False,
        "limits": [
            "Entries are staged source files with exact CMBS archive provenance; no host/Z asset is substituted.",
            "The pack stage must verify size and sha256 before copying.",
            "This document is not a deployment or runtime-rendering claim.",
        ],
    }
    _write_json(output / "data/shared_model_view_pack_assets.json", shared_pack)

    # ---- verify every staged request resolves to a real file ----------
    engine_bindings = []
    for view in extension_entries:
        target_file = output / "assets/models" / (view["target_stem"] + ".mdr")
        if view["pack_asset"] is not None:
            if not target_file.is_file():
                raise ValueError(f"engine request {view['target_stem']}.mdr has no staged file")
            engine_bindings.append({
                "request": view["target_stem"] + ".mdr",
                "union_index": view["target_view_index"],
                "staged_file": target_file.relative_to(output).as_posix(),
                "verified": True,
            })
    for tag in launcher_assets:
        target_file = output / "assets/models" / (tag["target_stem"] + ".mdr")
        if tag["asset"]["base"] is None:
            continue
        if not target_file.is_file():
            raise ValueError(f"launcher request {tag['target_stem']}.mdr has no staged file")
        engine_bindings.append({
            "request": tag["target_stem"] + ".mdr",
            "union_index": tag["union_index"],
            "staged_file": target_file.relative_to(output).as_posix(),
            "verified": True,
        })
    for ammo in ammo_assets:
        target_file = output / "assets/models" / ammo["target_model_filename"]
        if ammo["asset"]["base"] is None:
            continue
        if not target_file.is_file():
            raise ValueError(f"Ammo request {ammo['target_model_filename']} has no staged file")
        engine_bindings.append({
            "request": ammo["target_model_filename"],
            "ammo_union_index": ammo["union_index_hint"],
            "staged_file": target_file.relative_to(output).as_posix(),
            "verified": True,
        })

    for entry in entries:
        staged = output / entry["target_pack_path"]
        if not staged.is_file():
            raise ValueError(f"pack asset entry is not staged: {entry['target_pack_path']}")
        if staged.stat().st_size != entry["size_bytes"] or _sha256(staged.read_bytes()) != entry["sha256"]:
            raise ValueError(f"pack asset entry disagrees with its staged bytes: {entry['target_pack_path']}")

    token_audit = {"models_scanned": 0, "internal_tokens": 0,
                   "unprefixed_internal_tokens": 0,
                   "preserved_tokens": 0, "missing_texture_requests": [],
                   "undeclared_texture_requests": [], "staged_bitmap_rows": 0}
    missing_texture_requests: set[str] = set()
    undeclared_texture_requests: set[str] = set()
    absent_materials: dict[str, dict[str, Any]] = {}
    for entry in entries:
        if not entry["target_pack_path"].startswith("assets/models/"):
            continue
        payload = (output / entry["target_pack_path"]).read_bytes()
        parsed = parse_mdr(payload, "CMBS", CMBS_RIGID_PROFILE, {
            "filename": entry["filename"], "archive_path": "staged-pack",
            "offset": 1, "size": len(payload),
        })
        token_audit["models_scanned"] += 1
        token_audit["preserved_tokens"] += len(entry.get("parse", {}).get("preserved_source_tokens", []))
        covered = {row["requested_filename"]
                   for row in entry.get("bitmap_dependencies") or []}
        absent = {name for row in entry.get("source_absent_bitmap_dependencies") or []
                  for name in row["requested_filenames"]}
        for field in parsed.get("native_string_fields", []):
            if not STRING_FIELD.fullmatch(str(field.get("field_path", ""))):
                continue
            value = str(field.get("native_value_display", ""))
            if not value:
                continue
            token_audit["internal_tokens"] += 1
            if not value.startswith(PREFIX):
                token_audit["unprefixed_internal_tokens"] += 1
                continue
            material = value[len(PREFIX):]
            for suffix in (".bmp", "_normal map.bmp"):
                request = material + suffix
                target_name = PREFIX + request
                if not (output / "assets/textures" / target_name).is_file():
                    missing_texture_requests.add(target_name)
                if request in covered or request in absent:
                    continue
                if suffix == "_normal map.bmp" and (material + ".bmp") in absent:
                    # The native loader probes a companion only after the base
                    # bitmap resolved, so a base-absent material has no
                    # companion request to declare.
                    continue
                undeclared_texture_requests.add(request)
        for row in entry.get("bitmap_dependencies") or []:
            token_audit["staged_bitmap_rows"] += 1
            staged_bitmap = output / row["target_pack_path"]
            if (not staged_bitmap.is_file()
                    or staged_bitmap.stat().st_size != row["size_bytes"]
                    or _sha256(staged_bitmap.read_bytes()) != row["sha256"]):
                raise ValueError(
                    f"model {entry['filename']} declares a bitmap dependency that does not "
                    f"match its staged bytes: {row['target_pack_path']}")
        for row in entry.get("source_absent_bitmap_dependencies") or []:
            known = absent_materials.setdefault(row["material"], {
                "material": row["material"],
                "texture_roles": [],
                "requested_filenames": set(),
                "target_filenames": set(),
                "models": set(),
                "status": row["status"],
                "native_gap_classes": set(),
                "pack_blocking": False,
                "pack_blocking_reasons": set(),
                "native_candidate_rule": row["native_candidate_rule"],
                "native_absence_policy": row.get("native_absence_policy"),
                "native_absence_effect": row.get("native_absence_effect"),
                "source_selection_statuses": set(),
                "exact_toc_name_matches": {},
                "component_consumption": set(),
                "source_fields": [],
                "universe_probe": row["universe_probe"],
            })
            known["texture_roles"] = sorted(set(known["texture_roles"]) | {row["texture_role"]})
            known["requested_filenames"].update(row["requested_filenames"])
            known["target_filenames"].update(row["target_filenames"])
            known["models"].add(entry["filename"])
            known["native_gap_classes"].add(str(row["status"]))
            known["pack_blocking"] = bool(known["pack_blocking"] or row.get("pack_blocking"))
            if row.get("pack_blocking_reason"):
                known["pack_blocking_reasons"].add(str(row["pack_blocking_reason"]))
            known["source_selection_statuses"].add(str(row["source_selection_status"]))
            for name, count in (row.get("exact_toc_name_matches") or {}).items():
                known["exact_toc_name_matches"][name] = max(
                    int(count), int(known["exact_toc_name_matches"].get(name, 0)))
            if row.get("component_consumption"):
                known["component_consumption"].add(str(row["component_consumption"]))
            known["source_fields"].extend(row.get("source_fields") or [])
    token_audit["missing_texture_requests"] = sorted(missing_texture_requests)
    if undeclared_texture_requests:
        raise ValueError(
            "staged models reference bitmap dependencies that are neither staged nor "
            f"declared source-absent: {sorted(undeclared_texture_requests)}")
    token_audit["undeclared_texture_requests"] = []
    source_absent_bitmap_dependencies: list[dict[str, Any]] = []
    for item in sorted(absent_materials.values(), key=lambda item: item["material"].casefold()):
        statuses = sorted(item["native_gap_classes"])
        selections = sorted(item["source_selection_statuses"])
        consumptions = sorted(item["component_consumption"])
        source_absent_bitmap_dependencies.append({
            "material": item["material"],
            "texture_roles": list(item["texture_roles"]),
            "requested_filenames": sorted(item["requested_filenames"]),
            "target_filenames": sorted(item["target_filenames"]),
            "models": sorted(item["models"]),
            "status": statuses[0] if len(statuses) == 1 else statuses,
            "native_gap_classes": statuses,
            "pack_blocking": bool(item["pack_blocking"]),
            "pack_blocking_reason": "; ".join(sorted(item["pack_blocking_reasons"])) or None,
            "native_candidate_rule": item["native_candidate_rule"],
            "native_absence_policy": item["native_absence_policy"],
            "native_absence_effect": item["native_absence_effect"],
            "source_selection_status": selections[0] if len(selections) == 1 else selections,
            "exact_toc_name_matches": item["exact_toc_name_matches"],
            "component_consumption": (consumptions[0] if len(consumptions) == 1
                                      else consumptions or None),
            "source_fields": item["source_fields"],
            "universe_probe": item["universe_probe"],
        })
    blocking_bitmap_materials = sorted(
        {row["material"] for row in source_absent_bitmap_dependencies if row["pack_blocking"]})
    bitmap_graph_statuses: dict[str, int] = {}
    for entry in entries:
        if not entry["target_pack_path"].startswith("assets/models/"):
            continue
        status = str(entry.get("bitmap_graph_status"))
        bitmap_graph_statuses[status] = bitmap_graph_statuses.get(status, 0) + 1


    # A required model miss blocks exactly like every other required miss, with
    # one bounded exception: a required primary rigid BASE request that matches
    # the verified native missing-file branch (positive evidence in
    # _is_proven_source_native_fallback) is consumed as a source-native generated
    # fallback.  The records stay in ``missing_source_assets`` with their full
    # diagnostics and fallback_evidence; only their blocking classification is
    # narrowed.  Every other required miss — other request kinds, unverified
    # coverage, conditional sub-requests, archive-conflict selections and
    # parse/rewrite failures — still blocks.
    fallback_consumed = [item for item in stager.missing
                         if item["kind"] == "model"
                         and item.get("source_native_fallback_consumed")]
    required_missing_models = [
        item for item in stager.missing
        if item["kind"] == "model" and item.get("required")
        and not item.get("source_native_fallback_consumed")]
    required_unresolved = [item for item in stager.unresolved if item.get("required")]
    report = {
        "schema": REPORT_SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "host_compatibility_established": False,
        "host_rendering_verified": False,
        "output_root": output.resolve().relative_to(ROOT.resolve()).as_posix(),
        "inputs": {
            "dependencies": str(args.dependencies),
            "primary_model_name_views": str(args.primary_model_name_views) if args.primary_model_name_views else None,
            "primary_demand": demand_source,
            "scope_documents": scope_provenance,
            "launcher_demands": [str(path) for path in args.launcher_demand or []],
            "ammo_private_model_views": str(args.ammo_private_model_views),
            "source_manifest": str(args.source_manifest),
            "host_name_table": {key: value for key, value in host_table.items() if key != "stems"},
            "tag_context": str(args.tag_context) if args.tag_context is not None else None,
        },
        "native_table": {
            "base_va": f"0x{NAME_BASE_VA:08X}",
            "stride_bytes": NAME_STRIDE,
            "native_rows": NATIVE_NAME_ROWS,
            "protected_rows": host_table["protected_rows"],
            "native_stems_matched_by_primary_requests": [
                {"source_view_index": entry["source_view_index"],
                 "source_stem": entry["source_stem"],
                 "native_exact_stem_present": entry["source_stem"].casefold() in native_stems}
                for entry in extension_entries
            ],
        },
        "allocation": allocation["allocation"],
        "primary_extension": {
            "document": "data/primary_model_view_extension.json",
            "schema": EXTENSION_SCHEMA,
            "entry_count": len(extension_entries),
            "target_indices": [entry["target_view_index"] for entry in extension_entries],
            "entries_without_source_model": [entry["source_stem"] for entry in extension_entries
                                             if entry["pack_asset"] is None
                                             and entry.get("model_required", True)],
            "entries_condition_identity_only": [entry["source_stem"] for entry in extension_entries
                                                if entry.get("demand_role") == "appearance_condition"
                                                and entry["pack_asset"] is None],
            "entries_model_not_required": [
                {"source_stem": entry["source_stem"],
                 "demand_role": entry.get("demand_role"),
                 "usages": entry.get("usages") or []}
                for entry in extension_entries
                if entry.get("model_required") is False
                and entry.get("demand_role") != "appearance_condition"],
        },
        "union_rows": {
            "document": "data/name_view_union.json",
            "schema": UNION_SCHEMA,
            "row_count": len(union_rows),
            "primary_rows": len([row for row in rows if row["kind"] == "primary_model_view"]),
            "launcher_rows": len([row for row in rows if row["kind"] == "launcher_tag"]),
        },
        "launcher": {
            "document": "data/launcher_tag_view_mapping.json",
            "tags": [{"source_tag": tag["source_tag"], "union_index": tag["union_index"],
                      "previous_index": tag["previous_index"],
                      "model_required": tag["model_required"],
                      "demand_role": tag["demand_role"],
                      "usages": tag["usages"],
                      "asset_status": tag["asset_status"],
                      "bitmap_graph_status": tag["asset"].get("bitmap_graph_status"),
                      "texture_filenames": tag["asset"].get("texture_filenames") or [],
                      "source_absent_bitmap_materials": sorted({
                          row["material"]
                          for row in tag["asset"].get("source_absent_bitmap_dependencies") or []})}
                     for tag in launcher_assets],
            "mounted_only_tags": [
                {"source_tag": tag["source_tag"], "union_index": tag["union_index"],
                 "source_selection_status": tag["asset"].get("source_selection_status"),
                 "usages": tag["usages"]}
                for tag in launcher_assets if not tag["model_required"]],
            "tag_zero_entries": launcher_tag_zero_assets,
            "model_requirement_rule": (
                "required = logical OR over every usage.  D40/personnel and owner0 station "
                "consumers require the model; only a usage whose consumer is the exact "
                "proven mounted-only kind (station_class2_mounted) and that states "
                "required=false with both source smallarm and source vehicle ids may keep "
                "the union identity without staging an MDR.  A tag-zero mounted-only row "
                "has no union entry and no asset.  Missing usage, an unknown/dismounted "
                "consumer, an unsourced usage, or a mix with any other usage defaults to "
                "required."),
        },
        "ammo": {
            "document": "data/ammo_model_view_asset_registry.json",
            "row_count": len(ammo_assets),
            "pending_token_rows": sorted(
                row["source_token"] for row in ammo_assets if row.get("token_status")),
            "table": ammo_geometry,
            "bare_source_name_aliases": 0,
            "alias_policy": ("no <source_stem>.mdr alias is staged: a bare-name file would take "
                             "search priority over the native/other-mod model and is not "
                             "isolation. The Ammo producer binds the namespaced target_token "
                             "into its private 0x28 row instead."),
            "domain_owner": "AmmoScopedDemandFresh; this producer supplies assets only",
        },
        "pack_asset_index": {
            "document": "data/pack_asset_index.json",
            "shared_pack_document": "data/shared_model_view_pack_assets.json",
            "entries": len(entries),
            "bytes": pack_index["summary"]["bytes"],
            "kinds": kinds,
        },
        "engine_request_bindings": engine_bindings,
        "engine_request_binding_verified": len(engine_bindings),
        "internal_token_audit": token_audit,
        "missing_source_assets": stager.missing,
        "missing_source_asset_summary": {
            "models": len([item for item in stager.missing if item["kind"] == "model"]),
            "textures": len([item for item in stager.missing if item["kind"] == "texture"]),
            "blocking_textures": sorted({
                str(item.get("material") or item.get("requested_filename"))
                for item in stager.missing
                if item["kind"] == "texture" and item.get("pack_blocking")}),
            "unique_model_filenames": sorted({item["requested_filename"] for item in stager.missing
                                              if item["kind"] == "model"}),
            "unique_texture_filenames": sorted({item["requested_filename"] for item in stager.missing
                                                if item["kind"] == "texture"}),
        },
        "bitmap_dependency_summary": {
            "rule": NATIVE_BITMAP_CANDIDATE_RULE,
            "native_material_draw_path": NATIVE_MATERIAL_DRAW_PATH,
            "native_absence_policy": NATIVE_MATERIAL_ABSENCE_POLICY,
            "models_scanned": token_audit["models_scanned"],
            "staged_bitmap_rows": token_audit["staged_bitmap_rows"],
            "staged_texture_files": len([entry for entry in entries
                                         if entry["kind"] == "texture"]),
            "bitmap_graph_status_counts": bitmap_graph_statuses,
            "source_absent_materials": [item["material"]
                                        for item in source_absent_bitmap_dependencies],
            "source_absent_native_default_materials": [
                item["material"] for item in source_absent_bitmap_dependencies
                if not item["pack_blocking"]
                and "native_index_0" in (item.get("texture_roles") or [])],
            "blocking_bitmap_materials": blocking_bitmap_materials,
            "undeclared_texture_requests": token_audit["undeclared_texture_requests"],
        },
        "source_absent_bitmap_dependencies": source_absent_bitmap_dependencies,
        "material_gap_summary": {
            "rule": NATIVE_MATERIAL_ABSENCE_POLICY,
            "materials": [
                {"material": item["material"],
                 "statuses": item.get("native_gap_classes") or [item["status"]],
                 "component_consumption": item.get("component_consumption"),
                 "models": item["models"],
                 "pack_blocking": item["pack_blocking"],
                 "pack_blocking_reason": item.get("pack_blocking_reason")}
                for item in source_absent_bitmap_dependencies],
            "blocking_materials": blocking_bitmap_materials,
            "scope": ("required native index-0 names absent from every indexed CMBS archive are the "
                      "source title's own state; both titles build the 2x2 opaque-black default image "
                      "and keep the material, so the row is not a port blocker. A name present in an "
                      "indexed archive but not selected stays blocking. The selector/component winner "
                      "and rendering of any particular frame remain unverified."),
        },
        "model_requirement_policy": {
            "rule": (
                "Every view carries its real consumer usages.  A model is required when any "
                "usage constructs the model rig (D40/personnel, owner0 station, or any "
                "unknown/unspecified usage).  Same-tag usages merge with logical OR, so a "
                "mounted-only request never downgrades a required consumer.  Only an exact "
                "proven mounted-only consumer (station_class2_mounted) that states "
                "required=false with both source smallarm and source vehicle ids keeps the "
                "identity row without staging an MDR; such a row is recorded as not-required, "
                "never as a missing required model.  A downgrade claim without that evidence "
                "is refused, not silently accepted."),
            "launcher_mounted_only_tags": [
                tag["source_tag"] for tag in launcher_assets if not tag["model_required"]],
            "launcher_tag_zero_entries": [
                entry["source_smallarm_ids"] for entry in launcher_tag_zero_assets],
            "default_when_usage_absent": "required",
        },
        "required_missing_source_models": [item["source_stem"] for item in required_missing_models],
        "source_native_fallback_source_models": sorted({item["source_stem"]
                                                        for item in fallback_consumed}),
        "source_native_fallback_models": [
            {**item, "universe_probe": stager.universe_probe}
            for item in fallback_consumed
        ],
        "source_native_fallback_summary": {
            "models": len(fallback_consumed),
            "unique_model_filenames": sorted({item["requested_filename"]
                                              for item in fallback_consumed}),
            "coverage": stager.universe_probe,
        },
        "unresolved_source_assets": stager.unresolved,
        "required_unresolved": required_unresolved,
        "files_written": len(entries),
        "files_bytes": pack_index["summary"]["bytes"],
        "limits": [
            "Only exact source archive entries selected by the existing native filename rule are used; "
            "no host/Z asset substitutes for a missing source asset.",
            "Missing source models and textures are recorded explicitly; they are not silently replaced.",
            "Every parsed material token of every materialized record — base, LOD and limbered/variant "
            "alike — is resolved with the verified native bitmap request sequence "
            "(index 0 = <material>.bmp else <material> 1.bmp, then numbered candidates <material> N.bmp, "
            "then the spaced _specular map / _normal map companions). The staged target keeps the same "
            "name with the aio_cmbs_ prefix, so the rewritten model's internal token resolves to it. "
            "A required index-0 pair absent from every indexed source archive is classified by the "
            "verified native absent-material policy: SOURCE_ABSENT_NATIVE_DEFAULT_IMAGE, "
            "pack_blocking=false, because FUN_00640A70 still reaches the unconditional FUN_00611860 "
            "base-bitmap call and a failed open becomes the engine's 2x2 opaque-black default image; "
            "the component keeps its material.  No rename, no copy from another material, no "
            "third-party directory.  A name that exists in an indexed archive but was not selected is "
            "SOURCE_MATERIAL_PRESENT_BUT_UNSELECTED and blocking, so the same row cannot hide a real "
            "export leak.  A spaced companion is existence-gated before load, so its absence is "
            "SOURCE_ABSENT_OPTIONAL_COMPANION and does not affect the base material.  The native "
            "selector/component winner for a particular draw and actual rendering remain unverified.",
            "A required primary rigid BASE model request through name_view_0x30 whose exact filename "
            "is absent from the COMPLETE verified indexed source universe is consumed as "
            "SOURCE_NATIVE_GENERATED_FALLBACK: the verified native missing-file branch (SOURCE "
            "FUN_00693390 / HOST FUN_0068b720, cache and archive reads failed, param_3 == 0) "
            "constructs a 0x3B0-byte model object; param_3 != 0 (LOD) frees the list and returns 0, "
            "so the first missing LOD stops the chain. Drawing of that generated object and "
            "limbered/conditional behaviour are unverified. Every other required miss (other "
            "request kinds, unverified coverage, conditional sub-requests, archive-conflict "
            "selections, parse/rewrite failures) still blocks and keeps its full diagnostic.",
            "Conditional -limbered and -lod-N requests are materialized only when the exact source entries exist.",
            "A mounted-only view keeps its union identity but stages no MDR only when the demand "
            "usage is the exact proven mounted-only consumer (station_class2_mounted), states "
            "required=false and carries both source smallarm and source vehicle ids; same-tag "
            "usages merge with logical OR, and a missing, unknown, unsourced or mixed usage "
            "defaults to required.  A tag-zero mounted-only row allocates no union row; the "
            "smallarm producer writes the real zero into the full weapon row.",
            "No generated header, native code, pack deployment, game launch or runtime rendering is performed.",
            "The extension v2 document is the contract consumed by the primary producer; the launcher and "
            "Ammo producers consume the same union/asset index rather than writing their own installer.",
        ],
    }
    _write_json(output / "report.json", report)
    return {
        "report": report,
        "output": output,
        "exit_code": 2 if (required_missing_models or required_unresolved) and args.fail_on_missing else 0,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--dependencies", type=Path, default=DEFAULT_DEPENDENCIES)
    parser.add_argument("--primary-model-name-views", type=Path, default=None)
    parser.add_argument("--primary-demand", type=Path, default=None,
                        help="primary producer demand (aio.primary-producer-demand.v1); "
                             "required for production, exact entry set")
    parser.add_argument("--derive-primary-demand", action="store_true",
                        help="development escape: derive the primary demand from the scope documents "
                             "when --primary-demand is omitted (not a substitute for the producer demand)")
    parser.add_argument("--primary-requests", type=Path, default=None)
    parser.add_argument("--primary-consumption", type=Path, default=None)
    parser.add_argument("--class1-bindings", type=Path, default=None)
    parser.add_argument("--appearance-rows", type=Path, default=None)
    parser.add_argument("--scope-source-primary-index", type=int, action="append", default=None,
                        help="extra source primary row index for fallback demand derivation")
    parser.add_argument("--launcher-demand", type=Path, action="append", default=None,
                        help="launcher typed tag document; repeatable")
    parser.add_argument("--without-launcher", action="store_true",
                        help="skip launcher tag rows/assets (staged validation only)")
    parser.add_argument("--without-ammo", action="store_true",
                        help="skip Ammo model assets (staged validation only)")
    parser.add_argument("--ammo-private-model-views", type=Path, default=None)
    parser.add_argument("--source-manifest", type=Path, default=DEFAULT_SOURCE_MANIFEST)
    parser.add_argument("--host-exe", type=Path, default=DEFAULT_HOST_EXE)
    parser.add_argument("--host-name-view", type=Path, default=None,
                        help="captured target name-view document used when --host-exe is absent")
    parser.add_argument("--tag-context", type=Path, default=None,
                        help="ordered native tag snapshot for BMP variant selection")
    parser.add_argument("--output-dir", type=Path, default=None)
    parser.add_argument("--overwrite", action="store_true",
                        help="regenerate an existing non-empty isolated output directory")
    parser.add_argument("--fail-on-missing", action="store_true",
                        help="exit 2 when a demanded source model or row cannot be materialized")
    args = parser.parse_args(argv)
    if args.primary_demand is None and not args.derive_primary_demand:
        parser.error("--primary-demand is required for a production run; pass the current "
                     "aio.primary-producer-demand.v1 or use --derive-primary-demand for a "
                     "development-only derived scope")
    if args.primary_model_name_views is not None and not args.primary_model_name_views.is_file():
        parser.error(f"primary model name views are unavailable: {args.primary_model_name_views}")
    for attribute, label in (
            ("primary_requests", "primary requests"),
            ("primary_consumption", "primary consumption"),
            ("class1_bindings", "class-1 bindings"),
            ("appearance_rows", "appearance rows")):
        path = getattr(args, attribute)
        if path is not None and not path.is_file():
            parser.error(f"{label} document is unavailable: {path}")
    if args.ammo_private_model_views is not None and not args.ammo_private_model_views.is_file():
        parser.error(f"Ammo private model views are unavailable: {args.ammo_private_model_views}")
    if args.output_dir is None:
        parser.error("--output-dir is required for a shared model-view production run")
    if args.host_exe is not None and not args.host_exe.is_file():
        if args.host_name_view is None:
            parser.error(f"host executable is unavailable: {args.host_exe}; pass --host-name-view")
        args.host_exe = None
    if args.launcher_demand is None:
        args.launcher_demand = []
    if args.without_launcher:
        args.launcher_demand = []
    for path in args.launcher_demand:
        if not path.is_file():
            parser.error(f"launcher demand document is unavailable: {path}")
    if args.without_ammo:
        args.ammo_private_model_views = None
    try:
        result = run(args)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    report = result["report"]
    summary = {
        "primary_entries": report["primary_extension"]["entry_count"],
        "union_rows": report["union_rows"]["row_count"],
        "launcher_tags": len(report["launcher"]["tags"]),
        "ammo_rows": report["ammo"]["row_count"],
        "pack_files": report["pack_asset_index"]["entries"],
        "pack_bytes": report["pack_asset_index"]["bytes"],
        "engine_bindings_verified": report["engine_request_binding_verified"],
        "missing_source_assets": len(report["missing_source_assets"]),
        "source_native_fallback_source_models": report["source_native_fallback_source_models"],
        "required_missing_source_models": report["required_missing_source_models"],
    }
    print(json.dumps(summary, sort_keys=True, ensure_ascii=False))
    print(f"report: {result['output'] / 'report.json'}")
    print(f"pack assets: {result['output'] / 'assets'}")
    return result["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
