#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build and publish a complete title pack from current source inputs.

The production entry selects every deployable source formation, runs the
required converters, prepares an atomic publication transaction and installs it
only after required data and runtime dependencies are satisfied.

Intermediate converter files stay under the working directory. They are not a
standalone deliverable, and this entry has no partial-pack or early-stop mode.


Current producer-side constraints (wired to their real interfaces, never guessed):

* ``convert_cmbs_smallarm_records.py`` closes the launcher/union cycle with its
  demand-only mode (``--launcher-demand-only --launcher-demand-out``): the entry
  runs it from the current D40 scope and hands the ``aio.cmx2.launcher-tag-demand.v1``
  document to the shared-view producer, then runs the full smallarm producer
  against the allocated ``launcher_tag_view_mapping.json``.  An explicit
  ``--launcher-demand`` is accepted only as a real, already-generated override.
* Ammo uses the root-driven
  ``materialize_primary_and_ammo_pack.py --ammo-demand-out-dir D
  --ammo-demand-inputs I.json`` mode: one demand set yields the native rows,
  crosswalk, private descriptors, counters and private 0x28 views.  After the
  shared views exist, the same demand re-runs with ``--shared-view-dir`` so
  model tokens are backfilled and verified; a pending shared-view row is never
  installed.  The demand set includes the type_tag 9 support payload Ammo
  pairs: ``export_tag9_support_ammo_demands.py`` reads them from the same run's
  personnel graph and the source executable, and the group converter binds the
  payload rows against that same run's crosswalk.
* ``materialize_cmbs_primary_records.py --sparse-plans`` needs the composed
  source evidence.  The composition rule lives in
  ``pack_documents.attach_primary_consumer_evidence``; this entry calls that
  existing implementation against ``--db-dir`` source evidence, so no older
  pack's ``data/native_primary_sparse_record_plans.json`` is ever required.
* The private sound scope has two reference sites, both read by
  ``convert_cmbs_primary_resources``: the scoped primary rows'
  +0x154/+0x158 cells, and this run's demanded smallarm rows' +0x040 cell.
  The smallarm side joins only when ``<work>/smallarm/smallarm_records.json``
  exists, so the pre-plan export (which runs before ``stage_smallarm``) keeps
  its pre-smallarm requirement and the close checkpoint
  (``close_sound_export``) extends the same export with the smallarm
  definitions.  The rows are the run's demand by construction -- one row per
  required class -- and each row's ``d40_ids``/``requirement_basis`` are the
  provenance the scope document records.

Run only on a workstation with the real source export and executables present;
this entry never launches or attaches to a game.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import importlib
import json
import re
import shutil
import struct
import subprocess
import sys
import traceback
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
AIO_ROOT = TOOLS_DIR.parent
REPO_ROOT = AIO_ROOT.parent
sys.path.insert(0, str(TOOLS_DIR))

# The private sound id domain and its derivation live in the sound producer;
# this entry reuses them instead of restating the range.  (The producer has no
# import-time side effects; it only defines its constants and functions.)
from build_resource_manifest import (  # noqa: E402
    AIO_SOUND_PRIVATE_ID_BASE,
    AIO_SOUND_PRIVATE_SOURCE_ID_MAX,
)

from title_adapters import (  # noqa: E402
    SUPPORTED_TITLES,
    TitleAdapter,
    TitleAdapterGateError,
    VersionLayoutGateError,
    get_title_adapter,
    require_implemented_adapter,
    verify_reached_row_layouts,
    verify_title_version_layout,
)

RUN_SCHEMA = "aio.cmx2.import-title-content.v1"
REGISTRY_VERSION = "1.0"
NATIVE_TOKEN_MIN = 632
NATIVE_TOKEN_MAX = 65535


class ImportFailure(RuntimeError):
    """A stage could not produce real content; the message names the cause."""


def _load_json(path: Path) -> Any:
    with open(path, "r", encoding="utf-8-sig") as stream:
        return json.load(stream)


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, ensure_ascii=False)
        stream.write("\n")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


VIEW_SILHOUETTE_SCHEMA = "aio.primary-model-view-extension.v2"
VIEW_SILHOUETTE_ROLE = "primary_view_silhouette"


def _declared_view_pairs(extension: Path) -> List[Tuple[str, str]]:
    """The (source_stem, target_filename) pairs this run must serve.

    The pair is read from the document the shared model-view producer writes,
    never derived from a stem spelling: that declaration is what the name-view
    union is built from, so it is also what the request key is built from.
    """
    document = _load_json(extension)
    if document.get("schema") != VIEW_SILHOUETTE_SCHEMA:
        raise ImportFailure(
            f"{extension}: expected {VIEW_SILHOUETTE_SCHEMA}, got {document.get('schema')!r}")
    entries = document.get("entries") or []
    if not entries:
        raise ImportFailure(f"{extension} declares no view entry")
    pairs: List[Tuple[str, str]] = []
    for entry in entries:
        source_stem = entry.get("source_stem")
        target_stem = entry.get("target_stem")
        if not isinstance(source_stem, str) or not source_stem:
            raise ImportFailure(f"{extension}: a view entry declares no source_stem: {entry!r}")
        if not isinstance(target_stem, str) or not target_stem:
            raise ImportFailure(f"{extension}: a view entry declares no target_stem: {entry!r}")
        pairs.append((source_stem, f"silhouette {target_stem}.bmp"))
    return pairs


def _view_pair_coverage(export: Path, declared: List[Tuple[str, str]]) -> Dict[str, Any]:
    """Which declared pairs this export actually serves, pair by pair.

    A pair is *materialized* when the export's own catalog has a
    ``primary_view_silhouette`` row for that target name with the file on disk
    and the recorded size matching, and its mapping names the same file. A pair
    the export's own summary already records as source-absent stays
    *unresolved*; a pair neither layer mentions is *uncovered*, which is the
    only verdict a caller-supplied cache can fail.
    """
    catalog_path = export / "vehicle_assets.json"
    mapping_path = export / "source_target_mapping.json"
    catalog = _load_json(catalog_path) if catalog_path.is_file() else {}
    mapping = _load_json(mapping_path) if mapping_path.is_file() else {}
    catalog_rows = {row.get("target_filename"): row
                    for row in catalog.get("textures") or []
                    if isinstance(row, dict) and row.get("source_role") == VIEW_SILHOUETTE_ROLE}
    mapping_rows = {row.get("target_filename"): row
                    for row in mapping.get("textures") or []
                    if isinstance(row, dict) and row.get("source_role") == VIEW_SILHOUETTE_ROLE}
    summary = catalog.get("primary_view_silhouette_summary") or {}
    declared_absent = {
        row.get("target_filename") for row in summary.get("unresolved") or []
        if isinstance(row, dict)}
    materialized: List[str] = []
    unresolved: List[Dict[str, Any]] = []
    for source_stem, target_name in declared:
        row = catalog_rows.get(target_name)
        mapped = mapping_rows.get(target_name)
        if row is not None and mapped is not None:
            target_path = export / str(row.get("target_path") or mapped.get("target_path") or "")
            size = row.get("size_bytes")
            if (target_path.is_file()
                    and isinstance(size, int) and target_path.stat().st_size == size):
                materialized.append(target_name)
                continue
            # A row that is present but whose file is absent or short is not a
            # served pair, and it is not a source absence either.
            continue
        if target_name in declared_absent:
            unresolved.append({"source_request": f"silhouette {source_stem}.bmp",
                               "target_filename": target_name})
    return {"pairs": len(declared), "materialized": len(materialized),
            "materialized_targets": materialized, "unresolved": unresolved}



def _private_crosswalk_ids(crosswalk_path: Optional[Path]) -> Set[int]:
    """The support rows this crosswalk marks as still needing a private profile.

    This is the crosswalk's own ``private_profile_demand`` status -- the rows
    the producer must convert next -- not a title-wide list and not every
    non-native row (a bound private row is already converted).
    """
    if crosswalk_path is None or not Path(crosswalk_path).is_file():
        return set()
    document = _load_json(Path(crosswalk_path))
    ids: Set[int] = set()
    for entry in (document.get("entries") if isinstance(document, dict) else None) or []:
        if not isinstance(entry, dict):
            continue
        value = entry.get("source_support_id")
        if (isinstance(value, int) and not isinstance(value, bool)
                and entry.get("status") == "private_profile_demand"):
            ids.add(int(value))
    return ids


def _bound_private_ids(crosswalk_path: Optional[Path]) -> Set[int]:
    """The support rows this crosswalk bound to a converted private profile.

    This reads the producer's published ``private_support_map`` keys.  It is a
    different axis from ``_private_crosswalk_ids``: that one reports the rows
    recorded with status ``private_profile_demand`` -- still waiting for a
    profile -- while this one names the rows whose private profile already
    exists and whose D38 payload carries the runtime reference tag.
    """
    if crosswalk_path is None or not Path(crosswalk_path).is_file():
        return set()
    document = _load_json(Path(crosswalk_path))
    mapped = document.get("private_support_map") if isinstance(document, dict) else None
    if not isinstance(mapped, dict):
        return set()
    ids: Set[int] = set()
    for key in mapped:
        try:
            ids.add(int(key))
        except (TypeError, ValueError):
            continue
    return ids


def _profile_binding_payload(document_path: Optional[Path],
                             profile_ids: Iterable[int]) -> Dict[int, Any]:
    """The runtime payload of the profiles the personnel crosswalk consumed.

    The document is rewritten in place by every later profile run, so a caller
    that wants to prove equivalence must take this value snapshot immediately
    after the personnel pass and compare values, never paths.  Only the fields
    a consumer can read are compared -- the converted rows and the host Ammo
    each slot binds -- for the named profiles only; provenance is ignored
    because it changes on every emit.
    """
    wanted = {int(value) for value in profile_ids}
    payload: Dict[int, Any] = {}
    if document_path is None or not Path(document_path).is_file():
        return payload
    document = _load_json(Path(document_path))
    for profile in (document.get("profiles") if isinstance(document, dict) else None) or []:
        if not isinstance(profile, dict):
            continue
        profile_id = profile.get("source_profile_id")
        if not isinstance(profile_id, int) or profile_id not in wanted:
            continue
        bindings = []
        for binding in profile.get("ammo_bindings") or []:
            if not isinstance(binding, dict):
                continue
            bindings.append((binding.get("slot"), binding.get("source_ammo_id"),
                             binding.get("host_ammo_id"),
                             binding.get("host_row_domain")))
        payload[int(profile_id)] = (
            profile.get("host_row_hex"),
            profile.get("source_row_hex"),
            profile.get("prepared_union_row"),
            profile.get("prepared_stream_key"),
            tuple(sorted(bindings,
                         key=lambda item: (str(item[0]), str(item[1]),
                                           str(item[2]), str(item[3])))),
        )
    return payload


def _demand_profile_slots(documents: Iterable[Optional[Path]]) -> Set[Any]:
    """The (profile, slot, source Ammo id) triples a demand set really carries.

    A finalized re-screen only counts when it adds a triple: the demand-time
    screen says a row *could* be native, the final crosswalk decides, and a
    profile slot the first export never named is the actual new requirement.
    Re-emitted documents with the same triples add nothing and are dropped.
    """
    slots: Set[Any] = set()
    for document in documents:
        if document is None or not Path(document).is_file():
            continue
        payload = _load_json(Path(document))
        if not isinstance(payload, dict):
            continue
        for profile in payload.get("profiles") or []:
            if not isinstance(profile, dict):
                continue
            profile_id = profile.get("source_profile_id")
            if not isinstance(profile_id, int) or isinstance(profile_id, bool):
                continue
            for slot in profile.get("ammo_slots") or []:
                if not isinstance(slot, dict):
                    continue
                slot_index = slot.get("slot")
                source_ammo_id = slot.get("source_ammo_id")
                if (isinstance(slot_index, int) and not isinstance(slot_index, bool)
                        and isinstance(source_ammo_id, int)
                        and not isinstance(source_ammo_id, bool)):
                    slots.add((int(profile_id), int(slot_index), int(source_ammo_id)))
    return slots


def _consumed_ammo_mapping(crosswalk_path: Path) -> Dict[str, Any]:
    """The mapping crosswalk consumers actually read: Ammo ids and counter categories.

    Only unblocked rows carry a host Ammo id a consumer may reference, so the
    Ammo half is exactly that mapping.  Counter categories are consumed too:
    the smallarm producer writes +0x174 from ``counter_domain.unique`` and a
    counter-only change (a private category assigned from this run's smallarm
    records) must re-run the smallarm stage instead of letting the loop stop
    early.  Provenance paths, closure documents and per-run metadata change
    between passes without changing what anyone consumes; hashing the whole
    file would fake non-convergence.
    """
    document = _load_json(crosswalk_path)
    mapping: Dict[str, Any] = {}
    entries = document.get("ammo_id_map")
    # An empty map is a legal result: a closure whose reached Ammo ids are all
    # outside the packable domain produces a crosswalk with no host mapping, and
    # there is then no consumed mapping whose change could signal a new pass.
    # The key must still be present and be a mapping — a missing or malformed
    # field is a producer defect, not an empty demand.
    if not isinstance(entries, dict):
        raise ImportFailure(
            f"the Ammo crosswalk carries no ammo_id_map to compare: {crosswalk_path}")
    for raw_id, entry in entries.items():
        if not isinstance(entry, dict) or entry.get("blocked"):
            continue
        host_id = entry.get("host_ammo_id")
        if isinstance(host_id, int) and not isinstance(host_id, bool):
            mapping[str(raw_id)] = int(host_id)
    counter: Dict[str, int] = {}
    unique = ((document.get("counter_domain") or {}).get("unique") or {})
    if isinstance(unique, dict):
        for raw_category, value in unique.items():
            if isinstance(value, int) and not isinstance(value, bool):
                counter[str(raw_category)] = int(value)
    return {"ammo": mapping, "counter": counter}


def _consumed_ammo_view_demand(views_path: Path) -> List[Any]:
    """The 0x28 model demand the shared view producer consumes from this run.

    A private view row is a real resource request: the shared producer stages the
    named asset and the pack ships it.  The demand the producer acts on is the
    (source_view_id, source token) sequence, so that pair is the refresh key —
    not the emitted row's bind state or any output path.  A changed sequence
    (a new selector entering the root's demand, or a token changing) means the
    shared model views must be re-staged before the pack consumes them, even
    when the crosswalk's numeric mapping is unchanged.
    """
    document = _load_json(views_path)
    rows = document.get("rows")
    if not isinstance(rows, list):
        raise ImportFailure(
            f"Ammo private model views carry no rows list: {views_path}")
    return [(row.get("source_view_id"), row.get("token"))
            for row in rows if isinstance(row, dict)]


def _deferred_pending_view_bindings(report_path: Path,
                                    views_path: Path) -> List[int]:
    """Source views this Ammo pass demanded but the shared producer has not allocated.

    The Ammo producer emits a demand-only private 0x28 row for every selector
    the closure reaches, and its own verification records those rows as errors
    (``pending_asset_binding``) until the shared view producer allocates the
    named asset and the refreshed registry binds it.  When the demand itself
    grew in this pass, that is a convergence signal — the caller re-stages the
    shared views against the document written here — not a decided failure.

    Returns the sorted pending source-view ids only when EVERY verification
    error is such a pending row AND every one of them is a row written by this
    same pass.  Any other mismatch (registry token/kind disagreement, a missing
    registry entry for a row that was already bindable, a pending id this pass
    did not demand) returns an empty list, so the caller keeps the failure.
    """
    if not report_path.is_file() or not views_path.is_file():
        return []
    try:
        report = _load_json(report_path)
        document = _load_json(views_path)
    except (OSError, ValueError):
        return []
    root = report.get("ammo_root") if isinstance(report, dict) else None
    if not isinstance(root, dict) or root.get("missing_documents"):
        return []
    verification = report.get("ammo_model_view_asset_verification") or {}
    errors = verification.get("errors") or []
    if not errors:
        return []
    demanded: Set[int] = set()
    for row in document.get("rows") or []:
        if isinstance(row, dict) and type(row.get("source_view_id")) is int:
            demanded.add(int(row["source_view_id"]))
    pending: Set[int] = set()
    for error in errors:
        if not isinstance(error, dict):
            return []
        if error.get("status") != "pending_asset_binding":
            return []
        view_id = error.get("source_view_id")
        if type(view_id) is not int or int(view_id) not in demanded:
            return []
        pending.add(int(view_id))
    return sorted(pending)


def _csv_ints(values: Iterable[int]) -> str:
    return ",".join(str(int(value)) for value in values)


def _unique_ints(values: Iterable[Any]) -> List[int]:
    result: Set[int] = set()
    for value in values:
        if isinstance(value, bool):
            continue
        if isinstance(value, int):
            result.add(value)
    return sorted(result)


def _required_pack_data_files(manifest: Any) -> List[str]:
    """Loader-input files a pack must ship, per its own declared closure.

    ``pools.json`` is required only when the pack is a full build or its declared
    subset actually references a tag-3 pool: a declared subset with no pool slot
    ships no pool remap at all (the loader treats a missing pool document as
    "this pack declares no pool"), and the missing domain is a legal empty, not
    a failed artifact.
    """
    runtime = (manifest or {}).get("runtime_tables") if isinstance(manifest, dict) else None
    if isinstance(runtime, dict) and isinstance(runtime.get("path"), str):
        relative = runtime["path"]
        if not relative.startswith("data/") or relative.endswith("/"):
            raise ImportFailure(f"runtime_tables.path is not a data file: {relative}")
        return [relative[len("data/"):]]
    names = ["formations.json", "vehicles.json", "weapons.json",
             "vehicle_single_vehicle_membership.json"]
    subset = (manifest or {}).get("declared_subset") if isinstance(manifest, dict) else None
    if not isinstance(subset, dict) or subset.get("closure_pool_slots"):
        names.append("pools.json")
    # A pack that declares private Grenade rows must ship the document the
    # loader registers and the D38 slots were tagged against; the loader treats
    # an absent document as "this pack appended no row", so a missing file here
    # would silently install untagged slots.
    grenade = (((manifest or {}).get("content_domains") or {})
               .get("grenade_definitions") or {}) if isinstance(manifest, dict) else {}
    table = grenade.get("private_rows_table")
    if isinstance(table, str) and table.startswith("data/"):
        names.append(table[len("data/"):])
    # The class-5 pool table is registered by the loader the same way; a pack
    # that ships class-5 station rows without it would install an unresolved
    # 0x4E000000|pool tag.
    class5 = grenade.get("class5_pool") if isinstance(grenade, dict) else None
    if isinstance(class5, dict):
        pool_table = class5.get("table")
        if isinstance(pool_table, str) and pool_table.startswith("data/"):
            names.append(pool_table[len("data/"):])
    # A pack that declares type_tag 10 air-support rows must ship the document
    # the loader registers and every tag-10 formation slot was written against.
    air = (((manifest or {}).get("content_domains") or {})
           .get("air_support_definitions") or {}) if isinstance(manifest, dict) else {}
    air_table = air.get("table") if isinstance(air, dict) else None
    if isinstance(air_table, str) and air_table.startswith("data/"):
        names.append(air_table[len("data/"):])
    soft_factors = (((manifest or {}).get("content_domains") or {})
                    .get("nation_soft_factors") or {}) if isinstance(manifest, dict) else {}
    sf_table = soft_factors.get("table") if isinstance(soft_factors, dict) else None
    if isinstance(sf_table, str) and sf_table.startswith("data/"):
        names.append(sf_table[len("data/"):])
    infantry = (((manifest or {}).get("content_domains") or {})
                .get("infantry_templates") or {}) if isinstance(manifest, dict) else {}
    spec_mem = infantry.get("specialist_teams_membership") if isinstance(infantry, dict) else None
    if isinstance(spec_mem, dict):
        spec_path = spec_mem.get("path")
        if isinstance(spec_path, str) and spec_path.startswith("data/"):
            names.append(spec_path[len("data/"):])
    for wave_key in ("wave1_map_assets", "wave2_foliage_assets", "wave3_building_assets", "weather_climate"):
        wave_dom = (((manifest or {}).get("content_domains") or {})
                    .get(wave_key) or {}) if isinstance(manifest, dict) else {}
        if isinstance(wave_dom, dict) and wave_dom.get("status") == "declared_and_shipped":
            wdoc = wave_dom.get("document")
            if isinstance(wdoc, str) and wdoc.startswith("data/"):
                names.append(wdoc[len("data/"):])
    return names


def _evidence(db_dir: Path, relative: str, aio_dir: Path = AIO_ROOT) -> Optional[Path]:
    """A read-only evidence document, preferring the caller's imported DB."""
    candidates = [db_dir / relative, aio_dir / "db" / relative]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


# Station classes whose separate mount-list path constructs a smallarm with
# owner=0 (host FUN_00757F60 case1 -> FUN_005BEA30, source FUN_0075FC10 case1
# -> FUN_005C4D40).  The current host pack converts only classes 1/2/11/14, so
# these are source-side latent usages: recorded in the demand, never merged
# into the host class_usages; enabling class-4/5 conversion makes them required.
# This station-class disposition does not cover the vehicle row's separate
# +0x2472/+0x247A fallback array, which vehicle_row_crosswalk now converts.
MOUNT_LIST_OWNER0_STATION_CLASSES = (4, 5)


def _station_class_consumer_disposition(category: int) -> Dict[str, Any]:
    """The captured dispatch/payload rule for one non-class-2 station class.

    Uses the station producer's own captured dispatch cross-check
    (``CAPTURED_DISPATCH_CASE_BY_CLASS`` + ``CASE_RULES``); this adds no new
    engine audit.  A category outside the captured index domain has no rule and
    is reported as unknown, never as supported or unsupported.  The separate
    class-4/5 mount-list path is not in that dispatch table and is named from
    its own audited instructions.
    """
    if category in MOUNT_LIST_OWNER0_STATION_CLASSES:
        return {
            "dispatch_case": None,
            "payload_disposition": "owner0_mount_list_smallarm",
            "payload_evidence_grade": "SOURCE_INSTRUCTION",
            "payload_target_domain": "CMBS smallarm table id",
            "payload_note": (
                "the class-4/5 mount-list path (host FUN_00757F60 case1 -> "
                "FUN_005BEA30, source FUN_0075FC10 case1 -> FUN_005C4D40) passes "
                "owner=0 and builds the model rig that reads +0x178; the current "
                "host pack does not convert class 4/5 station rows, so this stays "
                "a latent source dependency, not a current host consumer"),
            "host_converted": False,
        }
    import source_station_records as station

    cases = station.CAPTURED_DISPATCH_CASE_BY_CLASS
    case = cases[category] if 0 <= category < len(cases) else None
    rule = station.CASE_RULES.get(case) if case is not None else None
    if rule is None:
        return {
            "dispatch_case": case,
            "payload_disposition": "unresolved_no_captured_rule",
            "payload_evidence_grade": "UNRESOLVED",
            "payload_target_domain": None,
            "payload_note": (
                "no captured dispatch case/payload rule names this category; its "
                "consumer semantics stay unknown"),
        }
    return {
        "dispatch_case": case,
        "payload_disposition": rule.get("payload_disposition"),
        "payload_evidence_grade": rule.get("payload_evidence_grade"),
        "payload_target_domain": rule.get("payload_target_domain"),
        "payload_note": rule.get("payload_note"),
    }


class ImportRun:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.started = time.strftime("%Y-%m-%dT%H:%M:%S")
        self.title = str(getattr(args, "title", "cmbs") or "cmbs").strip().lower()
        self.adapter: TitleAdapter = get_title_adapter(self.title)
        self.source_export = args.source_export_dir.resolve()
        self.db_dir = args.db_dir.resolve()
        self.host_exe = args.host_exe.resolve()
        self.source_exe = args.source_exe.resolve()
        work_or_out = getattr(args, "work_root", None) or args.out_root
        if work_or_out is None:
            raise ImportFailure("one of --work-root or --out-root is required")
        self.out_root = Path(work_or_out).resolve()
        self.pack_id = args.pack_id or f"aio_{self.title}_runtime"
        self.work = self.out_root / "work"
        self.cache_dir = (
            Path(args.cache_dir).resolve()
            if getattr(args, "cache_dir", None) is not None
            else (self.work / "cache")
        )
        self.logs = self.out_root / "logs"
        self.reports = self.out_root / "reports"
        explicit_pub_root = getattr(args, "publish_root", None)
        self.stage_only = bool(getattr(args, "stage_only", False))
        self.isolate_root = (
            Path(args.isolate_root).resolve()
            if getattr(args, "isolate_root", None) is not None else None)
        if self.stage_only and explicit_pub_root is not None:
            raise ImportFailure("--stage-only does not publish; do not pass --publish-root")
        if self.stage_only and self.isolate_root is None:
            raise ImportFailure("--stage-only requires --isolate-root")
        self.publish_enabled = not self.stage_only
        if self.stage_only:
            self.publish_root = self.isolate_root
        elif explicit_pub_root is not None:
            self.publish_root = Path(explicit_pub_root).resolve()
        else:
            self.publish_root = REPO_ROOT
        self.mods_dir = self.publish_root / "mods"
        self.data_dir = self.publish_root / "Data"
        self.stage_records: List[Dict[str, Any]] = []
        self.roots: List[int] = []
        self.roots_source = ""
        self.roots_selection: Optional[Dict[str, Any]] = None
        self.roots_selection_schema: Optional[str] = None
        self.closure: Dict[str, Any] = {}
        # The closure document as first resolved, before any vehicle/Ammo/primary
        # producer can convert its unready items.  It is reported as its own
        # section so the pre-vehicle host-readiness state is never confused with
        # the final post-pack gaps, and the run status never depends on it.
        self.closure_snapshot: Optional[Dict[str, Any]] = None
        self.needs: Dict[str, Any] = {}
        self.artifacts: Dict[str, str] = {}
        self.gaps: List[Dict[str, Any]] = []
        # Final-artifact re-evaluation is a one-shot pass: stages append their
        # observations while they run, and the report must describe the final
        # data once, whether the pack later succeeds or fails.
        self.closure_gaps_reported = False
        self.gaps_reevaluated = False
        # True until an Ammo convergence loop starts; only a completed
        # convergence has a "final" Ammo pass to judge earlier gaps against.
        # ``None`` means this run has not even selected its roots yet, so no
        # final data can exist.
        self.ammo_converged: Optional[bool] = None
        self.pack_dir: Optional[Path] = None
        self.registry_path = self.mods_dir / "aio_packs.json"
        self._isolate_registry_before_admit = None
        self.identity_registry_work = self.work / "wire_identity_registry.json"
        # Crosswalk currently consumed by the personnel/vehicle stages.
        self.ammo_crosswalk: Optional[Path] = None
        self.ammo_dir: Optional[Path] = None
        self.primary_bindings: Optional[Path] = None
        self.primary_rows: Optional[Path] = None
        self.primary_demand_path: Optional[Path] = None
        self.primary_sparse_plans: Optional[Path] = None
        self.smallarm_dir: Optional[Path] = None
        self.smallarm_records: Optional[Path] = None
        self.smallarm_union: Optional[Path] = None
        # Launcher silhouette export: the exact "silhouette <token>.bmp" basenames
        # the host detail request resolves by basename; consumed by the pack.
        self.smallarm_silhouettes: Optional[Path] = None
        # D38 combination identities: published once from the final private D38
        # document and the primary bindings, then merged into that same document.
        self.d38_combination_pairs: Optional[Path] = None
        self._combination_pairs_done = False
        # Same-run Grenade production: the typed D38 demand becomes the pack's
        # private row document and the allocator's row-reference document.
        self.grenade_dir: Optional[Path] = None
        self.grenade_assets_dir: Optional[Path] = None
        self.grenade_private_rows: Optional[Path] = None
        self.grenade_references: Optional[Path] = None
        # Same-run class-5 vehicle smoke/loadout pool conversion and the demand
        # it contributes to the one Grenade production (personnel D38 slots and
        # vehicle pool rows are two consumers of the same table, never two runs).
        self.class5_pool_dir: Optional[Path] = None
        self.class5_pool_rows: Optional[Path] = None
        self.class5_pool_demand: Optional[Path] = None
        # The exact catalog document the early class-5 producer consumed.  The
        # final conversion must read the same one (a bridge run materializes it
        # into the work tree), so it is recorded instead of re-derived.
        self.class5_catalog: Optional[Path] = None
        self.station_class2_classes: Optional[List[int]] = None
        # The vehicle converter's own station-descriptor gate, built from this
        # run's crosswalk and the same host/source executables.  A non-class-2
        # station reference is a native reuse only when this gate resolves it;
        # the demand pass never substitutes a class-name or same-number guess.
        self._station_descriptor_gate: Any = None
        self._station_descriptor_gate_error: Optional[str] = None
        self.station_smallarm_ammo_demand: Optional[Path] = None
        self.shared_dir: Optional[Path] = None
        self.personnel_doc: Optional[Path] = None
        self.personnel_packdata: Optional[Path] = None
        self.appearance_rows: Optional[Path] = None
        self.appearance_summary: Dict[str, Any] = {}
        # Appearance asset domains: an explicit CLI value wins per domain; a
        # domain left entirely empty is produced from this run's own profile
        # request batch instead of pointing at an earlier capture directory.
        self.appearance_skin_catalog: Optional[Path] = args.appearance_skin_catalog
        self.appearance_skin_output_dir: Optional[Path] = args.appearance_skin_output_dir
        self.appearance_body_catalog: Optional[Path] = args.appearance_body_catalog
        self.appearance_body_source_dir: Optional[Path] = args.appearance_body_source_dir
        self._appearance_inputs_resolved = False
        self.class1_descriptors: Optional[Path] = None
        self.class1_primary_ordinals: List[int] = []
        self.vehicle_assets: Optional[Path] = None
        self.vehicle_asset_mapping: Optional[Path] = None
        # Verification document for the export this run materialized; a reused
        # cache keeps the operator-supplied one because that export's own
        # verification is not regenerated here.
        self.vehicle_asset_verification: Optional[Path] = None
        # Result of the primary-view silhouette pass (stage_view_silhouettes):
        # the declared pairs, how many the source archives carried, and the
        # ones they did not. Filled only after the shared model views exist.
        self.view_silhouette_summary: Optional[Dict[str, Any]] = None
        self.weapon_slices: Optional[Path] = None
        self.vehicle_rows: Optional[Path] = None
        self.vehicle_rows_index: Optional[Path] = None
        self.station_source: Optional[Path] = None
        self.station_rows: Optional[Path] = None
        # Same-run class-3 mortar profile pack document
        # (data/station_mortar_profiles.json) and the station source document
        # merged with its private class-3 descriptor rows.
        self.mortar_profiles_document: Optional[Path] = None
        # Pre-crosswalk class-3 mortar Ammo demand of this run's real vehicle
        # scope (aio.cmx2.mortar-ammo-demands.v1); merged into every Ammo pass
        # so the final crosswalk carries the profile slots.
        self.mortar_demand_document: Optional[Path] = None
        # Every demand document the Ammo producer merges: the early export plus
        # each finalized re-screen that actually added profile slots.  The
        # producer accumulates them (produce_root_ammo_records.py:773-848), so a
        # slot the first screen could not prove is still demanded.
        self.mortar_demand_documents: List[Path] = []
        # The latest successful re-screen against a final crosswalk.  Every
        # successful re-screen replaces it, whether or not it adds slots, so a
        # shrinking or zero-slot screen still becomes the required authority;
        # the Ammo accumulation list above only grows.
        self.mortar_finalized_demand_document: Optional[Path] = None
        # Same-run type_tag 10 air-support conversion: the pre-Ammo source
        # demand every Ammo pass consumes, and the aircraft/window/weapon rows
        # the pack ships for PakLoader::LoadAirSupportUnionRows.
        self.air_demand_document: Optional[Path] = None
        self.air_rows: Optional[Path] = None
        self.air_source_records: Optional[Path] = None
        # Same-run private sound export: build_resource_manifest.py --sound-export-dir
        # output whose files and definition document the pack ships and the
        # loader registers. An explicit --sound-export-dir is used verbatim;
        # without it this run builds its own export from its own primary
        # resource requirements and the confirmed CMBS source archives, never
        # from an older export directory.
        self.sound_export_explicit: bool = args.sound_export_dir is not None
        self.sound_export_dir: Optional[Path] = (
            args.sound_export_dir.resolve()
            if getattr(args, "sound_export_dir", None) is not None else None)
        self.wave1_map_assets_dir: Optional[Path] = (
            args.wave1_map_assets_dir.resolve()
            if getattr(args, "wave1_map_assets_dir", None) is not None else None)
        self.wave2_foliage_assets_dir: Optional[Path] = (
            args.wave2_foliage_assets_dir.resolve()
            if getattr(args, "wave2_foliage_assets_dir", None) is not None else None)
        self.wave3_building_assets_dir: Optional[Path] = (
            args.wave3_building_assets_dir.resolve()
            if getattr(args, "wave3_building_assets_dir", None) is not None else None)
        self.wave3_indep_buildings_brz: Optional[Path] = (
            args.wave3_indep_buildings_brz.resolve()
            if getattr(args, "wave3_indep_buildings_brz", None) is not None else None)
        self.visual_theme_brz: Optional[Path] = (
            args.visual_theme_brz.resolve()
            if getattr(args, "visual_theme_brz", None) is not None else None)
        self.weather_climate_dir: Optional[Path] = (
            args.weather_climate_dir.resolve()
            if getattr(args, "weather_climate_dir", None) is not None else None)
        # Confirmed CMBS source archives for the automatic export:
        # --source-archive when the operator names them, otherwise the
        # archives_indexed of the run's own CMBS resource manifest (the same
        # verified TOC set every other source materializer indexes).
        self.sound_source_archives: List[Path] = [
            Path(item).resolve() for item in (getattr(args, "source_archive", None) or [])]
        self.sound_scope: Optional[Dict[str, Any]] = None
        self.sound_requirements: Optional[Path] = None
        self.sound_manifest: Optional[Path] = None
        self.sound_summary: Dict[str, Any] = {}
        # The last primary producer invocation, so a sound-identity extension
        # can re-materialize the exact same pass instead of guessing arguments.
        self._primary_last_call: Optional[Dict[str, Any]] = None
        # Same-run type_tag 7 / 11 identity conversion: the native-row route
        # document the pack carries.  It installs nothing; each formation leaf
        # keeps the native CMSF2 row index the converter proved.
        self.fortification_minefield_rows: Optional[Path] = None
        self.fortification_minefield_document: Optional[Path] = None
        self.group_routes: Optional[Path] = None
        self.tag9_rows: Optional[Path] = None
        # Same-run tag3 pool candidate rows: the loader-facing projection that
        # ships as data/pools.json. It keeps the captured candidate slots and
        # defers formation/support/nested identities to the loader.
        self.pool_rows: Optional[Path] = None
        self.squad_rows: Optional[Path] = None
        self.crew_rows: Optional[Path] = None
        self.personnel_graph: Optional[Path] = None
        self.support_ammo_demand: Optional[Path] = None
        # D38 +0x30 support crosswalk.  An explicit --support-crosswalk wins;
        # otherwise this run produces it from its own source/host binaries and
        # the Ammo crosswalk each personnel stage is about to consume. The
        # document is content-static, so it is regenerated only when the Ammo
        # crosswalk it was proved against changes (pass1 has no profile Ammo
        # bindings; the final passes do).
        self.support_crosswalk: Optional[Path] = (
            args.support_crosswalk.resolve()
            if getattr(args, "support_crosswalk", None) is not None else None)
        self.support_crosswalk_explicit: bool = (
            getattr(args, "support_crosswalk", None) is not None)
        self.support_crosswalk_ammo: Optional[str] = None
        # The profiles document the crosswalk was proved against.  A document
        # produced after this one (private class-3 profiles) changes which rows
        # can be native-equivalent, so the Ammo digest alone cannot key the
        # cache: the pair is the cache key.
        self.support_crosswalk_profiles: Optional[str] = None
        self.support_crosswalk_summary: Dict[str, Any] = {}
        self.name_namespace: Optional[Path] = None
        self.name_namespace_dir: Optional[Path] = None
        self.role_bindings: Optional[Path] = None
        self.pack_manifest: Dict[str, Any] = {}
        self.pack_plan_path: Optional[Path] = None
        self.pack_plan_document: Dict[str, Any] = {}
        self.launcher_demand: Optional[Path] = (
            args.launcher_demand.resolve() if args.launcher_demand else None)
        self.equipment_capture: Optional[Path] = None
        self.purchase_roots_document: Optional[Path] = None
        self.can_write = False

    # ------------------------------------------------------------------
    # process helpers
    # ------------------------------------------------------------------
    def _script(self, name: str) -> Path:
        path = TOOLS_DIR / name
        if not path.is_file():
            raise ImportFailure(f"producer script is missing: {path}")
        return path

    def invoke(self, stage: str, script: str,
               argv: Sequence[Any], *, ok: Sequence[int] = (0,),
               note: str = "", operation=None) -> subprocess.CompletedProcess:
        command = [sys.executable, "-B", str(self._script(script))]
        command.extend(str(item) for item in argv)
        self.logs.mkdir(parents=True, exist_ok=True)
        log_path = self.logs / f"{stage}.log"
        started = time.monotonic()
        with open(log_path, "w", encoding="utf-8", errors="replace") as stream:
            stream.write("# " + " ".join(command) + "\n\n")
            if operation is None:
                process = subprocess.run(
                    command, cwd=str(REPO_ROOT), stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, text=True, errors="replace")
            else:
                import contextlib
                import io
                import traceback
                output = io.StringIO()
                returncode = 0
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                    try:
                        operation()
                    except Exception:
                        traceback.print_exc()
                        returncode = 1
                process = subprocess.CompletedProcess(
                    ["python-api", script, *map(str, argv)], returncode, output.getvalue())
            stream.write(process.stdout or "")
        duration = round(time.monotonic() - started, 2)
        record = {
            "stage": stage,
            "producer": script,
            "argv": command[1:],
            "exit_code": process.returncode,
            "seconds": duration,
            "log": str(log_path),
            "note": note,
            "execution": "python_api" if operation is not None else "subprocess",
        }
        self.stage_records.append(record)
        if process.returncode not in ok:
            tail = "\n".join((process.stdout or "").strip().splitlines()[-25:])
            raise ImportFailure(
                f"stage '{stage}' failed with exit code {process.returncode} "
                f"({script}); log: {log_path}\n{tail}")
        return process

    def _record_artifact(self, key: str, path: Path) -> Path:
        self.artifacts[key] = str(path)
        return path

    def _cache_context(self):
        from pack_runtime_context import DerivedCacheContext

        return DerivedCacheContext(
            db_dir=self.db_dir,
            cache_dir=self.cache_dir,
            persist_to_db=False,
        )

    def _require_file(self, path: Optional[Path], label: str,
                      hint: str = "") -> Path:
        if path is None or not Path(path).is_file():
            suffix = f" ({hint})" if hint else ""
            raise ImportFailure(f"{label} is missing: {path}{suffix}")
        return Path(path)

    def _require_dir(self, path: Optional[Path], label: str) -> Path:
        if path is None or not Path(path).is_dir():
            raise ImportFailure(f"{label} is missing: {path}")
        return Path(path)


    # ------------------------------------------------------------------
    # preflight
    # ------------------------------------------------------------------
    def preflight(self) -> None:
        # Stages run with cwd=REPO_ROOT while the entry itself is usually invoked
        # from the repository root or from aio/.  Resolve every caller path this
        # run forwards to a stage now, so the same command works from either cwd
        # instead of a relative path resolving against two different roots.
        for name in ("asset_verification", "evidence_dir", "vehicle_assets_dir",
                     "vehicle_asset_manifest", "source_manifest", "template_grades",
                     "desc_crosswalk", "ref_map", "role_bindings", "name_namespace",
                     "single_vehicle_membership_capture",
                     "single_vehicle_membership_decoded", "specialist_teams_capture"):
            value = getattr(self.args, name, None)
            if value is not None:
                setattr(self.args, name, Path(value).resolve())
        try:
            self.out_root.relative_to((AIO_ROOT / ".tmp").resolve())
        except ValueError:
            raise ImportFailure(
                "the isolated output/work root must stay below aio/.tmp so no producer writes "
                f"near installed content: {self.out_root}")
        forbidden = [REPO_ROOT / "mods", REPO_ROOT / "Data", AIO_ROOT / "packs"]
        for path in forbidden:
            try:
                self.out_root.relative_to(path.resolve())
            except ValueError:
                continue
            raise ImportFailure(f"refusing an output root under installed content: {path}")
        if self.stage_only:
            try:
                self.isolate_root.relative_to((AIO_ROOT / ".tmp").resolve())
            except ValueError:
                raise ImportFailure(
                    "--isolate-root must stay below aio/.tmp: "
                    f"{self.isolate_root}") from None
            for path in forbidden:
                try:
                    self.isolate_root.relative_to(path.resolve())
                except ValueError:
                    continue
                raise ImportFailure(f"--isolate-root is under installed content: {path}")
        if self.out_root.exists() and any(self.out_root.iterdir()):
            if not self.args.resume:
                raise ImportFailure(
                    f"output root is not empty: {self.out_root}; choose a new isolated root "
                    "or pass --resume for a partially completed run (an existing pack "
                    "directory is still refused)")
        for path in (self.work, self.logs, self.reports):
            path.mkdir(parents=True, exist_ok=True)
        if self.publish_enabled:
            self.mods_dir.mkdir(parents=True, exist_ok=True)
        self.can_write = True

        # Enforce title adapter implementation and B03 PE/version/layout gates before touching inputs.
        try:
            self.adapter = require_implemented_adapter(self.title, purpose="title content import")
        except TitleAdapterGateError as exc:
            raise ImportFailure(str(exc)) from exc

        for label, path in (("source export", self.source_export),
                            ("normalized db", self.db_dir),
                            ("host executable", self.host_exe),
                            ("source executable", self.source_exe)):
            if path is None or not path.exists():
                raise ImportFailure(f"{label} does not exist: {path}")
        if not self.source_export.is_dir():
            raise ImportFailure(f"--source-export-dir is not a directory: {self.source_export}")
        if not self.db_dir.is_dir():
            raise ImportFailure(f"--db-dir is not a directory: {self.db_dir}")
        try:
            verify_title_version_layout(
                self.adapter,
                db_dir=self.db_dir,
                source_export_dir=self.source_export,
                source_exe=self.source_exe,
                host_exe=self.host_exe,
                # Preflight proves version/PE only; the post-closure gate names
                # the domains this root selection actually reaches.
                required_row_domains=[],
            )
        except (TitleAdapterGateError, VersionLayoutGateError) as exc:
            raise ImportFailure(str(exc)) from exc
        self._require_file(
            self.adapter.source_fields_path(self.source_export),
            "canonical source export source_fields")
        self._require_file(
            self._cache_context().runtime_read_path(self.title),
            "normalized runtime records (run pack_builder/host_converter once)",
            f"runtime_{self.title}_to_cmsf2.json under --cache-dir or --db-dir/derived")
        self._require_file(
            self.adapter.stage2_vehicles_path(self.db_dir),
            "normalized source-effective stage2 rows")
        # The pack classifies purchase fields from the two executables by default.
        # An explicit captured-table run is a different, complete evidence input and
        # is never half-forwarded or mixed with the PE pair.
        if (self.args.roster_capture is None) != (self.args.category_tables_capture is None):
            raise ImportFailure(
                "--roster-capture and --category-tables-capture are a pair: the captured "
                "source ownership table and the captured category tables are needed "
                "together, and neither replaces --source-exe/--host-exe silently")
        if self.args.roster_capture is None and (
                self.args.source_branch_flags is not None
                or self.args.host_branch_flags is not None):
            raise ImportFailure(
                "--source-branch-flags/--host-branch-flags belong to the explicit captured-"
                "table mode; with --source-exe/--host-exe the masks are read from the "
                "executables")
        if self.args.roster_capture is not None:
            for label, path in (("roster capture", self.args.roster_capture),
                                ("category tables capture",
                                 self.args.category_tables_capture)):
                if not Path(path).is_file():
                    raise ImportFailure(f"{label} is missing: {path}")
        # The CMBS single-vehicle build emits loader vehicle rows and therefore
        # ships the native Single Vehicles membership.  Its category routes are
        # derived from the same category-table capture the purchase classifier
        # consumes, so both inputs are required: a run that would produce vehicle
        # rows without them is refused instead of reporting success with no
        # membership carrier.
        membership_capture = getattr(
            self.args, "single_vehicle_membership_capture", None)
        membership_decoded = getattr(
            self.args, "single_vehicle_membership_decoded", None)
        if membership_capture is None:
            raise ImportFailure(
                "the CMBS single-vehicle build ships the native Single Vehicles "
                "membership; pass --single-vehicle-membership-capture with the "
                "saved companion capture that carries the verbatim 0x00AF3AA0 "
                "table hex (no default path is assumed)")
        if not Path(membership_capture).is_file():
            raise ImportFailure(
                f"single-vehicle membership capture is missing: {membership_capture}")
        if membership_decoded is not None and not Path(membership_decoded).is_file():
            raise ImportFailure(
                f"single-vehicle membership decoded capture is missing: {membership_decoded}")
        specialist_capture = getattr(self.args, "specialist_teams_capture", None)
        if specialist_capture is not None and not Path(specialist_capture).is_file():
            raise ImportFailure(
                f"specialist teams capture is missing: {specialist_capture}")
        # Category routes come from whatever the purchase classifier resolves:
        # the captured tables in capture mode, or the tables it reads out of
        # --source-exe/--host-exe in the default PE mode.  Both are real inputs,
        # so PE mode stays available; only a run with neither is refused.
        if self.args.category_tables_capture is None and (
                self.args.source_exe is None or self.args.host_exe is None):
            raise ImportFailure(
                "the single-vehicle membership's category routes need the resolved "
                "category tables: pass --category-tables-capture (with "
                "--roster-capture) or keep the --source-exe/--host-exe pair")
        # Category routes are prepared in the later conversion stages.

    def _classify_deployable_roots(self) -> Dict[str, Any]:
        """Select the complete source-context closure, including inherited roots."""
        from purchase_roots import SELECTION_CONTEXT, classify_roots, resolve_purchase_inputs
        formations_path = self.db_dir / "formations" / f"{self.title}.json"
        formations = _load_json(formations_path)
        if not isinstance(formations, list) or not formations:
            raise ImportFailure(
                f"normalized formation rows are missing or not a list: {formations_path}")
        source_mode = getattr(self.args, "source_mode", None) or "current"
        inputs = resolve_purchase_inputs(
            formations=formations,
            source_exe=self.source_exe,
            host_exe=self.host_exe,
            roster_capture=getattr(self.args, "roster_capture", None),
            category_tables=getattr(self.args, "category_tables_capture", None),
            source_branch_flags=getattr(self.args, "source_branch_flags", None),
            host_branch_flags=getattr(self.args, "host_branch_flags", None),
            side_branch_map=getattr(self.args, "side_branch_map", None),
            source_mode=source_mode,
            category_tables_option="--category-tables-capture")
        return classify_roots(
            formations=formations,
            roster=inputs["roster"],
            source_rows=inputs["source_rows"],
            source_row_count=inputs["source_row_count"],
            host_rows=inputs["host_rows"],
            host_row_count=inputs["host_row_count"],
            source_mode=source_mode,
            source_flags=inputs["source_flags"],
            side_branch_map=inputs["side_branch_map"],
            host_flags=inputs["host_flags"],
            month=0,
            year=1,
            declared_ids=None,
            source_contexts=None,
            selection=SELECTION_CONTEXT,
            inputs_provenance=inputs["inputs_provenance"])

    def select_roots(self) -> None:
        classified = self._classify_deployable_roots()
        path = self.work / "closure" / "purchase_roots_axis.json"
        _write_json(path, classified)
        selected = classified.get("selected_root_ids")
        if not isinstance(selected, list) or any(
                isinstance(value, bool) or not isinstance(value, int)
                for value in selected):
            raise ImportFailure("purchase classifier returned no integer selected_root_ids")
        self.roots = sorted(set(selected))
        if not self.roots:
            raise ImportFailure("the complete deployable source selection is empty")
        self.roots_source = "complete deployable source selection"
        policy = classified.get("selection_policy")
        self.roots_selection = policy if isinstance(policy, dict) else None
        self.roots_selection_schema = classified.get("schema")
        self.purchase_roots_document = self._record_artifact("purchase_roots_axis", path)

    # ------------------------------------------------------------------
    # closure and needs
    # ------------------------------------------------------------------
    def _crew_view_source(self) -> Path:
        """The one canonical source-field export every consumer of it reads.

        The closure resolver and both personnel graph invocations build the same
        ``ClosureSourceCatalog``, so they must name the same document: a graph
        built without it cannot answer the D40 windows the closure already
        resolved, nor the D38 slices this export carries beyond the
        template-referenced capture.  The path is derived, never configured a
        second time.
        """
        return self.source_export / "source_fields" / f"{self.title}_source_fields.json"

    def stage_closure(self) -> None:
        from deps_resolver import resolve_root_closure
        closure_path = self.work / "closure" / "root_closure.json"
        closure = resolve_root_closure(
            self.title, self.db_dir, self.roots,
            crew_view_source=self._crew_view_source(),
            cache_dir=self.cache_dir)
        _write_json(closure_path, closure)
        self.closure = closure
        # Freeze the pre-producer state: the items below are the closure's own
        # host-readiness observations and later stages may convert or merge into
        # them (the class-2 smallarm Ammo supplement mutates this same dict), so
        # the snapshot is a deep copy taken before any producer runs.  Only the
        # final gaps decide the run status.
        self.closure_snapshot = copy.deepcopy({
            "schema": closure.get("schema"),
            "closure_revision": closure.get("closure_revision"),
            "path": str(closure_path),
            "roots": list(closure.get("roots") or []),
            "summary": closure.get("summary"),
            "blockers": closure.get("blockers") or [],
            "unready": closure.get("unready") or [],
            "unready_count": len(closure.get("unready") or []),
            "stage": "pre_vehicle_closure",
            "scope_note": (
                "resolved before any vehicle/personnel/primary/Ammo producer ran; an item "
                "here is not a final gap and does not decide the run status"),
        })
        self._record_artifact("closure", closure_path)
        present_roots = [root for root in self.roots
                         if not any(blocker.get("code") == "FORMATION_MISSING"
                                    and blocker.get("root_formation_id") == root
                                    for blocker in closure.get("blockers") or [])]
        absent = sorted(set(self.roots) - set(present_roots))
        if absent:
            raise ImportFailure(
                "selected root formation(s) have no normalized runtime record: "
                f"{absent}; the source formation was never imported into {self.db_dir}")
        self.needs = {
            "vehicles": _unique_ints(
                list(closure.get("vehicle_ids") or [])
                + list(closure.get("pool_candidate_vehicle_ids") or [])),
            "crew_templates": _unique_ints(closure.get("needed_crew_template_ids") or []),
            "crew_definitions": _unique_ints(closure.get("needed_crew_definition_ids") or []),
            "soldier_templates": _unique_ints(closure.get("needed_soldier_template_ids") or []),
            "squads": _unique_ints(closure.get("needed_squad_ids") or []),
            "teams": _unique_ints(closure.get("needed_team_ids") or []),
            "profiles": _unique_ints(closure.get("needed_profile_definition_ids") or []),
            "support": closure.get("needed_support_ids") or [],
            "ammo_packets": _unique_ints(closure.get("needed_ammo_packet_ids") or []),
            "d40": _unique_ints(closure.get("needed_weapon_definition_40_ids") or []),
            "d38": _unique_ints(closure.get("needed_weapon_definition_38_ids") or []),
            "station_descriptors": _unique_ints(
                closure.get("needed_station_descriptor_ids") or []),
            "pools": _unique_ints(closure.get("pool_slots") or []),
        }
        self.needs["personnel"] = bool(
            self.needs["crew_templates"] or self.needs["crew_definitions"]
            or self.needs["soldier_templates"] or self.needs["squads"]
            or self.needs["teams"] or self.needs["profiles"] or self.needs["support"])
        self.needs["smallarm"] = bool(self.needs["d40"])
        self.needs["primary"] = bool(
            self.needs["d38"] or closure.get("summary", {}).get("heavy_weapon_selector_count")
            or self.needs["station_descriptors"])
        self.needs["ammo"] = bool(
            self.needs["ammo_packets"] or self.needs["vehicles"] or self.needs["smallarm"]
            or self.needs["primary"] or self.needs["personnel"])
        # A closure that demands no Ammo row has no Ammo convergence to wait
        # for, so its final artifacts already exist.  Any other closure stays
        # ``None`` until the convergence loop actually finishes.
        self.ammo_converged = True if not self.needs["ammo"] else None
        self.needs["appearance"] = bool(
            self.needs["soldier_templates"] or self.needs["crew_definitions"])

        root_blockers = [
            blocker for blocker in closure.get("blockers") or []
            if blocker.get("code") in ("FORMATION_MISSING", "SUB_FORMATION_UNRESOLVED")]
        if root_blockers:
            raise ImportFailure(
                "the closure cannot reach every selected root/child formation: "
                + "; ".join(
                    f"{blocker['code']} root {blocker.get('root_formation_id')} "
                    f"owner {blocker.get('owner_formation_id')} slot "
                    f"{blocker.get('slot_index')}" for blocker in root_blockers))

    # ------------------------------------------------------------------
    # shared preparations
    # ------------------------------------------------------------------
    def _name_namespace(self) -> Path:
        if self.args.name_namespace is not None:
            provided = self.args.name_namespace.resolve()
            if provided.is_dir():
                catalog = provided / "name_namespace.json"
                resource = provided / "text" / "strings.txt"
            else:
                catalog = provided
                resource = provided.parent / "text" / "strings.txt"
            if catalog.is_file() and resource.is_file():
                self.name_namespace_dir = catalog.parent
                return self._require_file(catalog, "name namespace catalog")
            raise ImportFailure(
                "--name-namespace must be a prepared directory holding name_namespace.json and "
                f"text/strings.txt (pack_builder requires both): {provided}; omit it to build one "
                "under <out>/work/name_namespace")
        target = self.work / "name_namespace"
        self.invoke("names", self.adapter.producer("names"),
                    ["--output-dir", target])
        path = self._require_file(target / "name_namespace.json", "name namespace catalog")
        self.name_namespace_dir = target
        return self._record_artifact("name_namespace", path)

    def _role_bindings(self) -> Path:
        if self.args.role_bindings:
            return self._require_file(self.args.role_bindings, "personnel role bindings")
        # The private-crew allocator consumes the validated host role catalog
        # schema (wave62).  ``convert_cmbs_common_personnel_roles.py`` writes a
        # different alias document (wave59) that the allocator refuses, so the
        # default is the captured native catalog, not a re-derived alias list.
        role_path = self.adapter.role_bindings_path(AIO_ROOT)
        target = self._require_file(
            role_path,
            "validated native personnel role catalog",
            str(role_path.relative_to(AIO_ROOT)))
        document = _load_json(target)
        schema = document.get("schema") if isinstance(document, dict) else None
        if not isinstance(schema, str) or not schema.startswith(
                "aio.cmx2.personnel-role-catalog."):
            raise ImportFailure(
                f"native personnel role catalog has unexpected schema {schema!r}: {target}")
        return self._record_artifact("role_bindings", target)

    # ------------------------------------------------------------------
    # vehicles: effective rows, structural map, assets
    # ------------------------------------------------------------------
    def stage_vehicle_inputs(self) -> None:
        stage1 = self.work / "stage1" / f"{self.title}_stage1.json"
        # ``export_materialized_vehicle_records.py`` consumes the canonical
        # 89-row raw vehicle table (a JSON list of source_title/entity_type=
        # vehicle records), not the unified source-fields document.  The export
        # root's own raw table is the authority; the repo's sourcerecords copy
        # is only the fallback for an export that predates that directory.
        vehicle_records = self.adapter.raw_vehicles_path(self.source_export)
        if not vehicle_records.is_file():
            vehicle_records = self.adapter.sourcerecords_vehicles_path(AIO_ROOT)
        self.invoke("stage1", self.adapter.producer("vehicle_materialized"), [
            "--source-records", self._require_file(
                vehicle_records,
                f"canonical {self.adapter.upper_title} raw vehicle records",
                f"source export raw/{self.title}_vehicles.json"),
            "--output", stage1,
            "--report", self.work / "stage1" / "report.json",
        ])
        self._require_file(stage1, "source-effective vehicle rows")
        self._record_artifact("stage1", stage1)

        structural = self.work / "vehicle_templates" / "structural_map.json"
        self.invoke("vehicle_templates", self.adapter.producer("vehicle_structural_map"), [
            "--source-effective", stage1,
            "--host-exe", self.host_exe,
            "--grades", self._require_file(self.args.template_grades, "vehicle template grades"),
            "--output", structural,
            "--report", self.logs / "vehicle_template_structural_report.json",
        ])
        self._record_artifact("structural_templates", structural)

        manifest = self._vehicle_asset_manifest()
        prepared: Optional[Path] = None
        if self.args.vehicle_assets_dir is not None:
            prepared = self._require_dir(
                self.args.vehicle_assets_dir,
                "prepared vehicle asset export (a reusable cache, not a required final input)")
        if prepared is not None and self._vehicle_export_covers(prepared, manifest):
            self.vehicle_assets = prepared
            self._record_artifact("vehicle_assets_cache", prepared)
        else:
            target = self.work / "vehicle_assets"
            verification = self.work / "vehicle_assets" / "vehicle_assets_verification.json"
            argv: List[Any] = ["--manifest", manifest, "--output", target]
            if target.exists():
                argv.append("--force")
            if self.args.vehicle_tag_context is not None:
                argv += ["--tag-context", self.args.vehicle_tag_context.resolve()]
            # Materialize exactly the vehicles this closure reaches: the source
            # archives are read offline, no full export is taken, and an older
            # cache is never stretched by hand to cover a selected vehicle.
            for source_id in self.needs["vehicles"]:
                argv += ["--vehicle", source_id]
            # The verification travels with the export this run just wrote, so
            # the row conversion reads this export's own owner/model status
            # instead of an older run's diagnostics.
            argv += ["--verification-out", verification]
            self.invoke("vehicle_assets", self.adapter.producer("vehicle_assets"), argv)
            self.vehicle_assets = self._require_dir(target, "materialized vehicle asset export")
            self.vehicle_asset_verification = self._record_artifact(
                "vehicle_asset_verification",
                self._require_file(verification, "vehicle asset verification"))
        self.vehicle_asset_mapping = self.vehicle_assets / "source_target_mapping.json"
        self._require_file(self.vehicle_asset_mapping,
                           "vehicle asset source_target_mapping.json",
                           "the crosswalk writes the packed model token from it")
        # The row conversion reads the export's owner/model status.  A run that
        # materialized its own export already has that document; a reused cache
        # must name one, either on the command line or inside the export.  The
        # absence is a real input gap and is not filled with an older run's
        # status file.
        if self.vehicle_asset_verification is None:
            supplied = self.args.asset_verification
            if supplied is not None:
                self.vehicle_asset_verification = self._record_artifact(
                    "vehicle_asset_verification",
                    self._require_file(supplied, "vehicle asset verification"))
            else:
                inside = self.vehicle_assets / "vehicle_assets_verification.json"
                if not inside.is_file():
                    raise ImportFailure(
                        "the reused vehicle asset export carries no "
                        f"vehicle_assets_verification.json ({inside}); pass "
                        "--asset-verification with that export's verification "
                        "document, or omit --vehicle-assets-dir so this run "
                        "materializes its own export and verification")
                self.vehicle_asset_verification = self._record_artifact(
                    "vehicle_asset_verification", inside)

    def stage_view_silhouettes(self, extension: Path) -> None:
        """Add the primary-view silhouettes to this run's vehicle export.

        The vehicle export is materialized before the shared model views exist:
        the extension document that names each view's source/target stem is a
        product of the primary demand pass, which runs later.  A weapon detail
        view asks the host getter for ``silhouette <view stem>.bmp``, so the
        export only carries those entries when the materializer is given the
        extension.  This pass re-runs the same selection with the document in
        hand, into the same export directory, so the pack consumes one export
        that already holds both the vehicle silhouettes and the view ones.

        The document is required: a run that cannot read it must fail instead of
        shipping an export whose view silhouettes silently stay absent.  A view
        whose source archive carries no such entry stays unresolved and is
        reported; it is never substituted.
        """
        if self.vehicle_assets is None:
            raise ImportFailure(
                "cannot add the primary-view silhouettes: this run has no vehicle asset export")
        extension = self._require_file(
            extension, "primary model view extension",
            "the shared model-view stage writes data/primary_model_view_extension.json")
        if self.args.vehicle_assets_dir is not None:
            # A caller-supplied export is an input, not this run's output: it is
            # never rewritten here. What it must carry is exactly what THIS
            # extension demands, so the check is per declared pair rather than a
            # role probe: a stem the source title cannot supply is a declared
            # absence and is reported as a gap, not as a failure to cover.
            declared = _declared_view_pairs(extension)
            coverage = _view_pair_coverage(self.vehicle_assets, declared)
            uncovered = [pair for pair in declared
                         if pair[1] not in coverage["materialized_targets"]
                         and pair[1] not in {row.get("target_filename")
                                             for row in coverage["unresolved"]}]
            if uncovered:
                raise ImportFailure(
                    "the supplied vehicle asset export does not cover the primary-view "
                    f"silhouettes this extension declares ({len(uncovered)} of {len(declared)} "
                    f"pairs absent: {[name for _, name in uncovered[:5]]}); {self.vehicle_assets} "
                    "is an input to this run and is not rewritten — materialize a fresh export "
                    "(omit --vehicle-assets-dir) or regenerate that export with --view-silhouettes")
            self._record_view_silhouette_summary(extension, coverage)
            return
        manifest = self._vehicle_asset_manifest()
        target = self.vehicle_assets
        verification = target / "vehicle_assets_verification.json"
        argv: List[Any] = ["--manifest", manifest, "--output", target,
                           "--view-silhouettes", extension]
        if target.exists():
            argv.append("--force")
        if self.args.vehicle_tag_context is not None:
            argv += ["--tag-context", self.args.vehicle_tag_context.resolve()]
        for source_id in self.needs["vehicles"]:
            argv += ["--vehicle", source_id]
        argv += ["--verification-out", verification]
        self.invoke("view_silhouettes", self.adapter.producer("vehicle_assets"), argv)
        coverage = _view_pair_coverage(target, _declared_view_pairs(extension))
        self._record_view_silhouette_summary(extension, coverage)

    def _record_view_silhouette_summary(self, extension: Path,
                                        coverage: Dict[str, Any]) -> None:
        """Publish one view-silhouette verdict and its reported gaps.

        Both branches reach here: the export this run materialized and the one a
        caller supplied. The declared pairs, the served ones and the source-absent
        ones are accounted for the same way, and a legitimate absence of source
        bytes is a gap (never a substitution and never a hard failure).
        """
        pairs = coverage["pairs"]
        materialized = coverage["materialized"]
        unresolved = coverage["unresolved"]
        if materialized + len(unresolved) != pairs:
            raise ImportFailure(
                f"the view silhouette accounting covers {materialized + len(unresolved)} of "
                f"{pairs} declared pairs ({self.vehicle_assets})")
        self.view_silhouette_summary = {
            "source_document": str(extension),
            "pairs": pairs,
            "materialized": materialized,
            "unresolved": unresolved,
        }
        self._record_artifact("view_silhouettes", self.vehicle_assets)
        if unresolved:
            self.gaps.append({
                "stage": "vehicle_assets",
                "code": "PRIMARY_VIEW_SILHOUETTE_SOURCE_ABSENT",
                "reason": ("the source title carries no silhouette entry for these view stems; "
                           "no host bitmap was substituted"),
                "unresolved": unresolved,
                "document": str(extension),
            })

    def _vehicle_export_covers(self, export: Path, manifest: Path) -> bool:
        """Whether a reusable export cache holds every dependency this closure needs.

        The check reads the manifest's own model/model_lod dependencies for the
        selected source vehicles and requires the export's mapping to carry each
        of those source filenames with its packed file present.  It also requires
        that every mapping row owned by a selected vehicle (models and textures)
        has its packed file on disk, and that a vehicle the manifest declares
        model dependencies for is named by a mapping model row.  A cache that
        predates a selected vehicle (or lacks one of its models/textures) is
        reported as covering nothing extra; the caller then materializes the
        selection from the source archives instead of demanding a caller-built
        export.
        """
        mapping_path = export / "source_target_mapping.json"
        if not mapping_path.is_file():
            return False
        needed = {f"vehicle:{self.title}:{source_id}" for source_id in self.needs["vehicles"]}
        selected = set(self.needs["vehicles"])
        required: Set[str] = set()
        declared_model_owners: Set[int] = set()
        for dependency in _load_json(manifest).get("asset_dependencies") or []:
            if not isinstance(dependency, dict):
                continue
            if dependency.get("owner") not in needed:
                continue
            if dependency.get("kind") not in ("model", "model_lod"):
                continue
            name = dependency.get("source_filename")
            if not isinstance(name, str) or not name:
                continue
            required.add(name.casefold())
            owner = str(dependency["owner"]).rsplit(":", 1)[-1]
            if owner.isdigit():
                declared_model_owners.add(int(owner))
        if not required:
            return False
        mapping = _load_json(mapping_path)
        rows: Dict[str, Dict[str, Any]] = {}
        model_owners: Set[int] = set()
        for row in mapping.get("models") or []:
            if not isinstance(row, dict):
                continue
            owners = {int(value) for value in row.get("source_vehicle_ids") or []
                      if isinstance(value, int) and not isinstance(value, bool)}
            if not owners & selected:
                continue
            name = row.get("source_filename")
            if isinstance(name, str):
                rows[name.casefold()] = row
            model_owners |= owners & selected
            target = row.get("target_path")
            if not isinstance(target, str) or not target or not (export / target).is_file():
                return False
        if required - set(rows):
            return False
        for name in required:
            target = rows[name].get("target_path")
            if not isinstance(target, str) or not target:
                return False
            if not (export / target).is_file():
                return False
        for row in mapping.get("textures") or []:
            if not isinstance(row, dict):
                continue
            owners = {int(value) for value in row.get("source_vehicle_ids") or []
                      if isinstance(value, int) and not isinstance(value, bool)}
            if not owners & selected:
                continue
            target = row.get("target_path")
            if not isinstance(target, str) or not target or not (export / target).is_file():
                return False
        if self._stale_vehicle_material_bindings(export, manifest, selected):
            return False
        return not (declared_model_owners & selected - model_owners)

    def _stale_vehicle_material_bindings(self, export: Path, manifest: Path,
                                         selected: Set[int]) -> List[str]:
        """Models in a reusable export whose material bindings predate the document.

        The materializer resolves ``cmbs_vehicle_material_compatibility.json`` by
        the same helper a fresh export uses (beside the manifest, then the
        tool-relative repository copy), so a copied manifest still binds the same
        document.  A caller-supplied export cache is never re-derived, so this
        compares the cache's catalog with that document under the identity rule
        the materializer applies: a bound model is judged against the document's
        ``source_identity`` for the identity the cache actually selected.  Where
        that identity still matches, the cache must have exported ``MATCHED`` and
        exactly the document's bindings for the materials the row carries; where
        it no longer matches, the cache must have exported
        ``BINDING_NOT_APPLICABLE`` and applied no binding (a winner change is not
        forced back to ``MATCHED``).  A manifest of another title never inherits
        the tool-relative CMBS document, and an export that cannot show a selected
        identity is reported stale instead of being silently accepted.
        """
        from materialize_cmbs_vehicle_assets import (
            _default_vehicle_material_compatibility_path,
            _vehicle_material_binding_identity_matches,
            load_vehicle_material_compatibility,
        )

        document_path = _default_vehicle_material_compatibility_path(manifest)
        if document_path is None:
            return []
        manifest_title = _load_json(manifest).get("source_title")
        if not isinstance(manifest_title, str) or not manifest_title:
            raise ImportFailure(f"the manifest {manifest} declares no source_title")
        document = _load_json(document_path)
        if document.get("source_title") != manifest_title:
            # the tool-relative fallback names the CMBS document; a manifest of
            # another title must never inherit its bindings
            return []
        foreign_identities: Dict[str, Dict[str, Dict[str, Any]]] = {}
        for model in document.get("models") or []:
            if not isinstance(model, dict):
                continue
            stem = Path(str(model.get("source_model") or "")).stem.casefold()
            for material_row in model.get("materials") or []:
                if not isinstance(material_row, dict):
                    continue
                identity = material_row.get("source_texture_identity")
                if isinstance(identity, dict):
                    foreign_identities.setdefault(stem, {})[
                        str(material_row.get("source_material"))] = identity
        bindings = load_vehicle_material_compatibility(document_path, manifest_title)
        wanted = {stem: entry for stem, entry in bindings.items()
                  if set(entry["source_vehicle_ids"]) & selected}
        if not wanted:
            return []
        catalog_path = export / "vehicle_assets.json"
        if not catalog_path.is_file():
            return sorted(wanted)
        rows: Dict[str, Dict[str, Any]] = {}
        for row in _load_json(catalog_path).get("models") or []:
            if isinstance(row, dict) and isinstance(row.get("source_filename"), str):
                rows[Path(row["source_filename"]).stem.casefold()] = row
        mapping_textures: List[Dict[str, Any]] = []
        if any(stem in foreign_identities for stem in wanted):
            mapping_path = export / "source_target_mapping.json"
            if not mapping_path.is_file():
                return sorted(wanted)
            mapping_textures = [row for row in _load_json(mapping_path).get("textures") or []
                                if isinstance(row, dict)]
        stale: List[str] = []
        for stem, entry in sorted(wanted.items()):
            row = rows.get(stem)
            if row is None:
                stale.append(stem)
                continue
            identity_field = row.get("material_compatibility_identity") or {}
            cache_selected = identity_field.get("selected")
            if not isinstance(cache_selected, dict):
                cache_selected = row.get("source_entry")
            if not isinstance(cache_selected, dict) or not all(
                    str(cache_selected.get(field) or "").strip()
                    for field in ("archive", "virtual_path", "filename")):
                # no provable selected identity: never an implicit pass
                stale.append(stem)
                continue
            applied = row.get("material_compatibility_bindings") or {}
            materials = {str(name) for name in row.get("source_materials") or []}
            expected = {material: texture for material, texture in entry["materials"].items()
                        if material in materials}
            if _vehicle_material_binding_identity_matches(entry["source_identity"], cache_selected):
                if identity_field.get("status") != "MATCHED" or applied != expected:
                    stale.append(stem)
                elif not self._cache_texture_identity_matches(
                        export, mapping_textures, row,
                        foreign_identities.get(stem) or {}, materials):
                    stale.append(stem)
            elif identity_field.get("status") != "BINDING_NOT_APPLICABLE" or applied:
                stale.append(stem)
        return stale

    @staticmethod
    def _normalized_identity(value: Any) -> str:
        return str(value or "").replace("\\", "/").casefold()

    def _cache_texture_identity_matches(self, export: Path,
                                        mapping_textures: List[Dict[str, Any]],
                                        model_row: Dict[str, Any],
                                        foreign_identities: Dict[str, Dict[str, Any]],
                                        materials: Set[str]) -> bool:
        """Whether the cached export proves each declared foreign texture source.

        Only a material binding that carries an ``source_texture_identity`` is
        constrained here; a material without one keeps the ordinary direct-name
        resolution and is not examined.  Every constrained material the row
        carries must have a ``SOURCE_ARCHIVE_ENTRY`` bitmap dependency, a mapping
        texture row whose real provenance (archive basename, virtual path and
        source filename) equals the declared identity, and a present payload file
        of the recorded size.  A missing row, file, or any disagreement is never
        accepted, so a texture whose source identity changed while the
        material-to-stem map stayed the same still invalidates an old cache.
        """
        dependencies = [item for item in model_row.get("bitmap_dependencies") or []
                        if isinstance(item, dict)]
        for material, identity in sorted(foreign_identities.items()):
            if material not in materials or not isinstance(identity, dict):
                continue
            archive = self._normalized_identity(identity.get("archive_basename"))
            virtual_path = self._normalized_identity(identity.get("source_virtual_path"))
            filename = self._normalized_identity(identity.get("source_filename"))
            if not archive or not virtual_path or not filename:
                return False
            if not any(self._normalized_identity(item.get("source_filename")) == filename
                       and item.get("status") == "SOURCE_ARCHIVE_ENTRY"
                       for item in dependencies):
                return False
            matched = False
            for row in mapping_textures or []:
                if self._normalized_identity(row.get("source_filename")) != filename:
                    continue
                row_archive = self._normalized_identity(
                    row.get("source_archive_path")).rsplit("/", 1)[-1]
                if row_archive != archive or \
                        self._normalized_identity(row.get("source_virtual_path")) != virtual_path:
                    continue
                target = row.get("target_path")
                if not isinstance(target, str) or not target:
                    continue
                payload = export / target
                if not payload.is_file():
                    continue
                declared_size = row.get("source_size")
                if not isinstance(declared_size, int) or isinstance(declared_size, bool):
                    # a candidate with no trustworthy size is not proof
                    continue
                if payload.stat().st_size != declared_size:
                    continue
                matched = True
                break
            if not matched:
                return False
        return True

    def _vehicle_asset_manifest(self) -> Path:
        """The shared manifest of the export being packed.

        The crosswalk joins the export's token identity in memory from this
        manifest plus the export's own mapping rows
        (``resolve_cmbs_asset_variants.join_export_model_token_identity``), so
        no prepared identity document is ever written beside the pipeline.
        """
        return self._require_file(
            self.args.vehicle_asset_manifest or self.args.source_manifest
            or self.adapter.source_manifest_path(AIO_ROOT),
            "vehicle asset resource manifest",
            "--vehicle-asset-manifest (the manifest the export was materialized from) "
            "or --source-manifest")

    # ------------------------------------------------------------------
    # personnel source demand: pool crew rows, graph, primary requests
    # ------------------------------------------------------------------
    def stage_personnel_demand(self) -> None:
        pool_rows: Optional[Path] = None
        if self.needs["pools"] or self.needs["personnel"]:
            pool_rows = self.work / "closure" / "pool_crew_source_rows.json"
            argv: List[Any] = ["--exe", self.source_exe,
                               "--root-closure", self.work / "closure" / "root_closure.json",
                               "--out", pool_rows]
            self.invoke("pool_crew_rows", self.adapter.producer("pool_crew_rows"), argv)
            self._record_artifact("pool_crew_rows", pool_rows)

        graph1 = self.work / "closure" / "personnel_graph_source.json"
        argv = ["--title", self.title,
                "--db-dir", self.db_dir,
                "--closure", self.work / "closure" / "root_closure.json",
                "--roots", _csv_ints(self.roots),
                "--crew-view-source", self._crew_view_source(),
                "--cache-dir", self.cache_dir,
                "--output", graph1]
        if pool_rows is not None:
            argv += ["--pool-crew-source", pool_rows]
        if getattr(self.args, "specialist_teams_capture", None) is not None:
            argv += ["--specialist-teams-capture", self.args.specialist_teams_capture,
                     "--source-exe", self.source_exe]
        self.invoke("personnel_graph_source", self.adapter.producer("personnel_graph"), argv)
        self._require_file(graph1, "personnel source graph")
        self._record_artifact("personnel_graph_source", graph1)

        requests = self.work / "closure" / "primary_weapon_requests.json"
        # The producer's own reachability rule decides whether this graph has a
        # real D38 request: it exits on an owners document with no reachable
        # scoped_d38_request node.  Reuse that rule here instead of treating
        # every failure as "no D38": an error while the graph does carry owners
        # is a producer/input failure and must propagate.
        from source_primary_weapon_requests import _owners_from_document
        owners = _owners_from_document(_load_json(graph1))
        if not owners:
            if requests.is_file():
                raise ImportFailure(
                    "the personnel graph for this closure carries no reachable "
                    "scoped_d38_request node, but a primary request document already exists "
                    f"at {requests} from an earlier stage; it would be consumed as this run's "
                    "primary scope. Use a fresh --out-root (or remove that document) instead "
                    "of keeping a request root this graph does not have")
            self.gaps.append({
                "stage": "primary_requests",
                "code": "NO_TYPED_D38_PRIMARY_REQUEST",
                "reason": ("the personnel source graph carries no reachable "
                           "scoped_d38_request node; no request document is written "
                           "(an empty document is never fabricated)"),
                "personnel_graph": str(graph1),
            })
            self.personnel_graph = graph1
            return
        grenade_rel = self.adapter.grenade_crosswalk_path(self.db_dir)
        grenade = grenade_rel if grenade_rel.is_file() else None
        if grenade is None:
            raise ImportFailure(
                "the personnel graph carries scoped_d38_request owners, but the grenade "
                f"crosswalk evidence is missing: {grenade_rel}; --target-exe and "
                "--grenade-crosswalk are one pair and the typed bindings/field mappings "
                "this entry consumes need both")
        argv = ["--source-exe", self.source_exe,
                "--owners", graph1,
                "--output", requests,
                "--target-exe", self._require_file(self.host_exe, "CMSF2 executable for D38 typing"),
                "--grenade-crosswalk", grenade,
                "--producer-args-out", self.work / "closure" / "primary_producer_args.json",
                "--typed-bindings-out", self.work / "closure" / "d38_typed_bindings.json",
                "--field-mappings-out", self.work / "closure" / "personnel_field_mappings.json"]
        self.invoke("primary_requests", self.adapter.producer("primary_requests"), argv)
        self._record_artifact("primary_requests",
                              self._require_file(requests, "typed D38 primary requests"))
        graph2 = self.work / "closure" / "personnel_graph.json"
        argv2 = ["--title", self.title,
                 "--db-dir", self.db_dir,
                 "--closure", self.work / "closure" / "root_closure.json",
                 "--roots", _csv_ints(self.roots),
                 "--crew-view-source", self._crew_view_source(),
                 "--primary-requests", requests,
                 "--cache-dir", self.cache_dir,
                 "--output", graph2]
        if pool_rows is not None:
            argv2 += ["--pool-crew-source", pool_rows]
        if getattr(self.args, "specialist_teams_capture", None) is not None:
            argv2 += ["--specialist-teams-capture", self.args.specialist_teams_capture,
                      "--source-exe", self.source_exe]
        self.invoke("personnel_graph", self.adapter.producer("personnel_graph"), argv2)
        self._require_file(graph2, "personnel source graph with primary requests")
        self.personnel_graph = self._record_artifact("personnel_graph", graph2)

    # ------------------------------------------------------------------
    # Grenade rows, assets and D38 references (same-run typed D38 demand)
    # ------------------------------------------------------------------
    def _grenade_evidence(self, relative: str, label: str) -> Path:
        return self._require_file(
            _evidence(self.db_dir, relative), label,
            "--db-dir must carry the captured equipment documents")

    def stage_grenade(self) -> None:
        """Produce the demanded source Grenade rows from this run's own demand.

        The demand is the typed D38 document ``stage_personnel_demand`` wrote:
        every active Grenade slot in it names a real source row, so no id is
        hand-listed and the native/appended split comes from the captured
        crosswalk.  Producer order is the declared dependency chain:

        1. catalog export, only when ``--grenade-catalog-bridge`` names a live
           Ghidra capture bridge (the captured ``db/derived/equipment`` catalogs
           are the canonical offline input; they are never regenerated silently);
        2. source BRZ -> namespaced model/texture materialization and bindings;
        3. host-layout private rows plus the D38 row-reference document the
           personnel allocator writes into +0x08/+0x10.

        An empty demand is a legal result: the producers emit their empty
        documents and this run ships no private Grenade row. A missing/corrupt
        document or a demanded row without an asset binding is a failure.
        """
        typed = self.work / "closure" / "d38_typed_bindings.json"
        has_d38_demand = typed.is_file()
        has_class5_demand = bool(self.needs["vehicles"])
        if not has_d38_demand and not has_class5_demand:
            # Neither consumer reached a Grenade row in this run: the personnel
            # graph has no scoped D38 request and the closure has no vehicle
            # whose class-5 station names a pool row. Nothing is fabricated.
            self.grenade_dir = None
            self.grenade_private_rows = None
            self.grenade_references = None
            return
        requirements: List[Path] = []
        if has_d38_demand:
            requirements.append(typed)
        target = self.work / "grenade"
        catalog_dir = target / "catalog"
        if self.args.grenade_catalog_bridge:
            catalog_argv: List[Any] = [
                "--output-dir", catalog_dir,
                "--bridge", self.args.grenade_catalog_bridge,
            ]
            if has_d38_demand:
                catalog_argv += ["--demand", typed]
            self.invoke("grenade_catalog", self.adapter.producer("grenade_catalog"), catalog_argv)
            catalog = self._require_file(catalog_dir / f"{self.title}_grenades.json",
                                         f"exported {self.adapter.upper_title} Grenade catalog")
            host_catalog = self._require_file(catalog_dir / "cmsf2_grenades.json",
                                              "exported CMSF2 Grenade catalog")
            crosswalk = self._require_file(
                catalog_dir / f"{self.title}_to_cmsf2_grenade_crosswalk.json",
                "exported Grenade crosswalk")
        else:
            catalog = self._require_file(
                self.adapter.grenade_catalog_path(self.db_dir),
                f"{self.adapter.upper_title} Grenade catalog",
                "--db-dir must carry the captured equipment documents")
            host_catalog = self._grenade_evidence("derived/equipment/cmsf2_grenades.json",
                                                  "CMSF2 Grenade catalog")
            crosswalk = self._require_file(
                self.adapter.grenade_crosswalk_path(self.db_dir),
                "Grenade crosswalk",
                "--db-dir must carry the captured equipment documents")
        # The class-5 vehicle smoke/loadout pool rows this run's vehicles
        # reference are a second real consumer of the same Grenade table.  The
        # producer reads the source pool rows and the host sound-definition
        # tables from the two executables and emits its own demand document;
        # both demands are handed to the one materializer/converter run below,
        # so neither consumer replaces the other.
        class5_dir = target / "class5"
        class5_demand: Optional[Path] = None
        if has_class5_demand:
            # Only a non-empty vehicle scope names class-5 station descriptors.
            # Passing an empty list would make the producer fall back to the
            # whole 0..88 table, which is not this run's demand.
            self.invoke("class5_pool", self.adapter.producer("grenade_class5_pool"), [
                "--source-exe", self.source_exe,
                "--host-exe", self.host_exe,
                "--catalog", catalog,
                "--output-dir", class5_dir,
                "--vehicles", _csv_ints(self.needs["vehicles"]),
                "--demand-only",
            ])
            class5_demand = self._require_file(
                class5_dir / "grenade_class5_demand.json",
                "class-5 pool Grenade demand")
            class5_document = _load_json(class5_demand)
            # ``aio.grenade_asset_demand.v1`` carries no ``ok`` flag: a refused
            # run exits non-zero through the CLI, so a legal document is proven
            # by its own schema, scope and arrays rather than by an absent key.
            if class5_document.get("schema") != "aio.grenade_asset_demand.v1":
                raise ImportFailure(
                    "the class-5 pool demand is not aio.grenade_asset_demand.v1: "
                    f"{class5_demand}")
            if class5_document.get("demand_only") is not True:
                raise ImportFailure(
                    "the class-5 early producer did not run in demand-only mode: "
                    f"{class5_demand}")
            if class5_document.get("source_title") not in (None, self.adapter.upper_title):
                raise ImportFailure(
                    "the class-5 pool demand source_title "
                    f"{class5_document.get('source_title')!r} is not this run's "
                    f"{self.adapter.upper_title}: {class5_demand}")
            if not isinstance(class5_document.get("class5_sound_references"), list):
                raise ImportFailure(
                    "the class-5 pool demand carries no class5_sound_references array; "
                    f"a document without it would name no sound requirement: {class5_demand}")
            if not isinstance(class5_document.get("requested_source_ids"), list):
                raise ImportFailure(
                    "the class-5 pool demand carries no requested_source_ids array: "
                    f"{class5_demand}")
            self.class5_pool_dir = self._record_artifact("class5_pool_dir", class5_dir)
            self.class5_pool_demand = self._record_artifact(
                "class5_pool_demand", class5_demand)
            self.class5_catalog = catalog
        requirements = list(requirements)
        if class5_demand is not None:
            requirements.append(class5_demand)
        assets = target / "assets"
        materializer_argv: List[Any] = [
            "--manifest", self._source_manifest(),
            "--catalog", catalog,
            "--crosswalk", crosswalk,
        ]
        for requirement in requirements:
            materializer_argv += ["--requirements", requirement]
        materializer_argv += ["--output-dir", assets]
        if assets.exists():
            # A resumed run re-derives its own isolated output; every byte is
            # regenerated from the same demand and the source archives.
            materializer_argv.append("--force")
        self.invoke("grenade_assets", self.adapter.producer("grenade_assets"),
                    materializer_argv)
        self.invoke("grenade_assets_verify", self.adapter.producer("grenade_assets"),
                    ["--verify-bindings", assets])
        bindings = self._require_file(assets / "grenade_asset_bindings.json",
                                      "Grenade asset bindings")
        rows_argv: List[Any] = []
        for requirement in requirements:
            rows_argv += ["--requirements", requirement]
        rows_argv += [
            "--catalog", catalog,
            "--host-catalog", host_catalog,
            "--crosswalk", crosswalk,
            "--bindings", bindings,
            "--demand-origin", ("personnel_d38+vehicle_class5" if class5_demand is not None
                                else "personnel_d38"),
            "--output-dir", target,
        ]
        self.invoke("grenade_rows", self.adapter.producer("grenade_rows"), rows_argv)
        rows_document = self._require_file(target / "grenade_private_rows.json",
                                           "Grenade private rows")
        references = self._require_file(target / "grenade_row_references.json",
                                        "Grenade D38 row references")
        document = _load_json(rows_document)
        row_count = len(document.get("rows") or [])
        # The allocator reads the reference document beside the closure; both
        # passes of stage_personnel run after this stage.
        closure_references = self.work / "closure" / "grenade_row_references.json"
        shutil.copyfile(references, closure_references)
        self.grenade_dir = self._record_artifact("grenade_dir", target)
        self.grenade_assets_dir = assets
        self.grenade_references = self._record_artifact("grenade_references",
                                                        closure_references)
        self._record_artifact("grenade_report", target / "grenade_conversion_report.json")
        # The document itself is real evidence even when every demanded row
        # resolved to a native host row: the pack records that demand and ships
        # no private row (the loader call stays a no-op).
        self.grenade_private_rows = self._record_artifact("grenade_private_rows",
                                                          rows_document)
        if not row_count:
            self.grenade_assets_dir = None

    # ------------------------------------------------------------------
    # station identity descriptors (source PE)
    # ------------------------------------------------------------------
    def stage_class1_descriptors(self) -> None:
        target = self.work / "station" / "class1_descriptors.json"
        self.invoke("station_class1", self.adapter.producer("ammo_and_primary"), [
            "--station-class1-descriptors-out", target,
            "--station-source-exe", self.source_exe,
        ])
        self._require_file(target, "class-1 station descriptor identity document")
        self.class1_descriptors = self._record_artifact("station_class1_descriptors", target)
        document = _load_json(target)
        # The class-1 export is the family-wide station table; its category-1
        # rows are not this root's reach.  The closure's own typed
        # ``needed_station_descriptor_ids`` names the station descriptors the
        # packed vehicles actually reference, so only those descriptors' direct
        # payload ordinals become this run's explicit primary scope/priority.
        # The primary producer applies the same intersection, and a family-wide
        # table is never promoted into a root demand.
        needed = self.closure.get("needed_station_descriptor_ids")
        if not isinstance(needed, list):
            raise ImportFailure(
                "the root closure carries no needed_station_descriptor_ids; the class-1 "
                "station descriptor reach cannot be derived from the family-wide class-1 "
                "table alone")
        needed_ids = {value for value in needed
                      if type(value) is int and not isinstance(value, bool)}
        descriptors = [descriptor for descriptor in document.get("descriptors") or []
                       if isinstance(descriptor, dict) and descriptor.get("category") == 1]
        reached = sorted({
            int(descriptor["source_descriptor_id"]) for descriptor in descriptors
            if type(descriptor.get("source_descriptor_id")) is int
            and descriptor["source_descriptor_id"] in needed_ids})
        payloads = sorted({
            int(descriptor["category_local_payload_index"]) for descriptor in descriptors
            if type(descriptor.get("source_descriptor_id")) is int
            and descriptor["source_descriptor_id"] in needed_ids
            and isinstance(descriptor.get("category_local_payload_index"), int)
            and not isinstance(descriptor.get("category_local_payload_index"), bool)
            and 0 <= int(descriptor["category_local_payload_index"]) <= 0x38})
        self.class1_primary_ordinals = payloads
        scope_path = target.parent / "class1_primary_scope.json"
        _write_json(scope_path, {
            "needed_station_descriptor_ids": sorted(needed_ids),
            "class1_descriptor_ids": sorted(
                int(descriptor["source_descriptor_id"]) for descriptor in descriptors
                if type(descriptor.get("source_descriptor_id")) is int),
            "reached_class1_descriptor_ids": reached,
            "source_primary_ordinals": payloads,
            "rule": ("only class-1 station descriptors named by the root closure's "
                     "needed_station_descriptor_ids contribute a primary ordinal; the "
                     "family-wide class-1 descriptor table is never a root scope by itself"),
        })
        self._record_artifact("class1_primary_scope", scope_path)

    # ------------------------------------------------------------------
    # Ammo
    # ------------------------------------------------------------------
    def _support_ammo_demand(self) -> Optional[Path]:
        """The same-run Ammo demand of the typed type_tag 9 support records.

        The personnel graph is the typed reach (``report.tag9_records`` carries
        one ``(9, selector_id)`` pair per reached support record and its
        owners); the demand itself is read from the source executable through
        ``selector +0x00 -> payload`` and the payload's five
        ``(Ammo row, count factor)`` pairs.  The document is produced once per
        run because the graph does not change between Ammo passes.  A closure
        with no type_tag 9 record yields a legitimate empty demand document.
        """
        if self.support_ammo_demand is not None:
            return self.support_ammo_demand
        if self.personnel_graph is None:
            return None
        target = self.work / "personnel" / "tag9_support_ammo_demands.json"
        self.invoke("tag9_support_ammo_demand", self.adapter.producer("tag9_support_ammo"), [
            "--source-exe", self.source_exe,
            "--document", self.personnel_graph,
            "--out", target,
        ])
        document = _load_json(target)
        if document.get("schema") != "aio.cmx2.tag9-support-ammo-demands.v1":
            raise ImportFailure(
                f"the type_tag 9 support Ammo demand document is not the declared schema: "
                f"{target}")
        self.support_ammo_demand = self._record_artifact(
            "tag9_support_ammo_demands", target)
        return self.support_ammo_demand

    def stage_ammo(self, stage: str, *, allow_unresolved: bool,
                   personnel_doc: Optional[Path],
                   appearance: Optional[Path]) -> Path:
        target = self.work / "ammo" / stage
        target.mkdir(parents=True, exist_ok=True)
        # Class-2 station smallarm rows can carry Ammo list ids that no D40
        # template reaches; merge them into this run's root closure before the
        # producer's existing request collection runs.
        self._station_smallarm_ammo_demand()
        inputs_path = target / "ammo_demand_inputs.json"
        shared_registry = (self.shared_dir / "data" /
                           "ammo_model_view_asset_registry.json"
                           if self.shared_dir is not None else None)
        payload: Dict[str, Any] = {
            "source_export_dir": str(self.source_export),
            "stage2": str(self.adapter.stage2_vehicles_path(self.db_dir)),
            "closure": [str(self.work / "closure" / "root_closure.json")],
            "name_namespace": str(self.name_namespace),
        }
        capture = _evidence(self.db_dir, "derived/equipment/cmsf2_ammo_ghidra.json")
        if capture is not None:
            payload["host_capture"] = str(capture)
        primary_requests = self.work / "closure" / "primary_weapon_requests.json"
        if primary_requests.is_file():
            payload["primary_request"] = [str(primary_requests)]
        # The primary producer's demand document is the typed root scope; passing
        # it lets the Ammo producer select slot projections by exactly the rows
        # the primary producer reached instead of a family-wide union.
        if self.primary_demand_path is not None and self.primary_demand_path.is_file():
            payload["primary_scope_demand"] = [str(self.primary_demand_path)]
        if self.class1_descriptors is not None and self.class1_descriptors.is_file():
            payload["class1_descriptors"] = [str(self.class1_descriptors)]
        if appearance is not None and appearance.is_file():
            payload["appearance_conditions"] = [str(appearance)]
        if personnel_doc is not None:
            payload["personnel_bindings"] = [str(personnel_doc)]
        # Type_tag 9 support payloads carry five (Ammo row, count) pairs the
        # group converter reads; the same-run demand document lists exactly the
        # selectors this closure reached, so those Ammo rows enter the unified
        # request set.  An empty document is still recorded (no type_tag 9
        # scope), never replaced by a title-wide or explicit id list.  The
        # type_tag 10 aircraft demand uses the same schema and joins the same
        # list: both families' weapon slots must bind in one crosswalk.
        support_demand = self._support_ammo_demand()
        support_demands: List[str] = []
        if support_demand is not None:
            support_demands.append(str(support_demand))
        if (self.air_demand_document is not None
                and self.air_demand_document.is_file()):
            support_demands.append(str(self.air_demand_document))
        if support_demands:
            payload["support_demand"] = support_demands
        # The class-3 mortar producer's pre-crosswalk demand: every (source Ammo
        # row, slot) pair of the profiles the root's real vehicle scope reaches.
        # It is exported before the first pass and merged into every pass, so the
        # final crosswalk is the authority for the profile Ammo slots.
        documents = [path for path in self.mortar_demand_documents
                     if path is not None and path.is_file()]
        if documents:
            payload["mortar_demand"] = [str(path) for path in documents]
        # The Ammo producer collects the real +0x174 category of every demanded
        # smallarm row (including rejected classes) so a blocked nonzero
        # category can be emitted as a private 0x44000000|ordinal row and the
        # next smallarm pass can resolve it.  Pass1 runs before any smallarm
        # document exists: the key is omitted, not sent as an empty path.
        if self.smallarm_records is not None and self.smallarm_records.is_file():
            payload["smallarm_records"] = [str(self.smallarm_records)]
        if shared_registry is not None and shared_registry.is_file():
            payload["model_asset_registry"] = str(shared_registry)
        if allow_unresolved:
            payload["allow_unresolved"] = True
        _write_json(inputs_path, payload)

        argv: List[Any] = [
            "--ammo-demand-out-dir", target,
            "--ammo-demand-inputs", inputs_path,
            "--report-out", target / "ammo_wrapper_report.json",
        ]
        if self.shared_dir is not None:
            argv += ["--shared-view-dir", self.shared_dir]
        deferred_views: List[int] = []
        try:
            self.invoke(stage, self.adapter.producer("ammo_and_primary"), argv)
        except ImportFailure:
            # A new 0x28 selector can enter the demand in exactly this pass (a
            # previously blocked primary/appearance condition binds).  The Ammo
            # producer still writes all seven documents and marks the demanded
            # views pending; the shared producer has to allocate them before
            # this pass can bind.  Adopt those documents so the caller's
            # convergence loop can re-stage the shared views for this run's own
            # demand; any other failure (or a pending view this pass did not
            # demand) stays the stage failure.
            deferred_views = _deferred_pending_view_bindings(
                target / "ammo_wrapper_report.json",
                target / "ammo_private_model_views.json")
            if not deferred_views:
                raise
        crosswalk = self._require_file(target / "ammo_crosswalk.json", "Ammo crosswalk")
        self._require_file(target / "ammo_native_rows.json", "Ammo native rows")
        self._require_file(target / "ammo_request_selection.json", "Ammo request selection")
        self._require_file(target / "ammo_private_model_views.json",
                           "Ammo private 0x28 model views")
        self.ammo_dir = target
        self.ammo_crosswalk = self._record_artifact(f"{stage}_crosswalk", crosswalk)
        self._record_artifact(f"{stage}_native_rows", target / "ammo_native_rows.json")
        self._record_artifact(f"{stage}_demand_inputs", inputs_path)
        report = _load_json(target / "ammo_producer_report.json")
        unresolved = {
            key: report.get(key)
            for key in ("missing_source_rows", "unresolved_closure_ids",
                        "unresolved_after_model_binding", "pending_model_binding_rows",
                        "unresolved_closure_packet_ids")
        }
        for key, value in unresolved.items():
            if value:
                self.gaps.append({
                    "stage": stage,
                    "code": key,
                    "ids": value,
                    "report": str(target / "ammo_producer_report.json"),
                })
        verification = target / "ammo_model_view_asset_verification.json"
        if verification.is_file():
            checked = _load_json(verification)
            if checked.get("errors"):
                still_pending = _deferred_pending_view_bindings(
                    target / "ammo_wrapper_report.json",
                    target / "ammo_private_model_views.json")
                if not still_pending:
                    raise ImportFailure(
                        "the Ammo private 0x28 views do not verify against the shared view "
                        f"assets: {verification}")
                self.gaps.append({
                    "stage": stage,
                    "code": "AMMO_VIEW_ASSET_BINDING_PENDING",
                    "ids": still_pending,
                    "report": str(verification),
                })
            self._record_artifact(f"{stage}_model_view_verification", verification)
        self.artifacts[f"{stage}_report"] = str(target / "ammo_producer_report.json")
        self.artifacts[f"{stage}_summary"] = json.dumps(
            {"closure": report.get("closure_count"),
             "unresolved": {key: value for key, value in unresolved.items() if value}},
            ensure_ascii=False)
        return crosswalk

    # ------------------------------------------------------------------
    # primary rows: same-run private sound identity, then sparse plans
    # ------------------------------------------------------------------
    def _primary_evidence_document(self) -> tuple[Path, Path]:
        """This run's primary consumer evidence and the DB root it reads from."""
        evidence = self.db_dir / "derived/equipment/primary_pair_consumer_evidence.json"
        base = self.db_dir
        if not evidence.is_file():
            evidence = AIO_ROOT / "db/derived/equipment/primary_pair_consumer_evidence.json"
            base = AIO_ROOT / "db"
        return (self._require_file(
            evidence, "primary consumer evidence",
            "db/derived/equipment/primary_pair_consumer_evidence.json"), base)

    def _confirmed_source_archives(self) -> List[Path]:
        """The CMBS source archives the automatic sound export may read.

        An explicit ``--source-archive`` wins.  Otherwise the run's own CMBS
        resource manifest ``archives_indexed`` set is used: that is the verified
        TOC list every other source materializer indexes, so no directory beside
        the source executable is guessed and no other title's Data is used.
        """
        if self.sound_source_archives:
            archives = list(self.sound_source_archives)
            declared = "--source-archive"
        else:
            manifest = self._source_manifest()
            document = _load_json(manifest)
            rows = document.get("archives_indexed")
            if not isinstance(rows, list) or not rows:
                raise ImportFailure(
                    "the CMBS resource manifest declares no archives_indexed source "
                    f"archive: {manifest}; the private sound export needs the confirmed "
                    "source BRZ set (or an explicit --source-archive)")
            archives = []
            for row in rows:
                if not isinstance(row, dict) or not row.get("archive_path"):
                    raise ImportFailure(
                        f"the CMBS resource manifest has an archive row without archive_path: {manifest}")
                archives.append(Path(str(row["archive_path"])).resolve())
            declared = f"{manifest} archives_indexed"
        missing = [path for path in archives if not path.is_file()]
        if missing:
            raise ImportFailure(
                "the private sound export needs every confirmed CMBS source archive; "
                f"missing ({declared}): " + "; ".join(str(path) for path in missing))
        return archives

    def _run_primary_scope(self) -> Dict[str, Any]:
        """The run's own source primary row reach, decided by the primary producer.

        The scope is the same typed reach ``materialize_cmbs_primary_records.py``
        uses: personnel weapon requests, class-1 station descriptors reached by
        the closure, and appearance conditions of this run's profiles.  Reusing
        the producer's collector keeps the sound scope and the primary row scope
        one decision instead of a second convention.
        """
        primary_records_mod = importlib.import_module(
            Path(self.adapter.producer("primary_records")).stem
        )
        _collect_scope_rows = primary_records_mod._collect_scope_rows
        requests = self.work / "closure" / "primary_weapon_requests.json"
        closure = self.work / "closure" / "root_closure.json"
        personnel = self.personnel_doc
        appearance = self.appearance_rows
        try:
            scope = _collect_scope_rows(
                self.class1_descriptors,
                [requests] if requests.is_file() else None,
                [appearance] if appearance is not None and personnel is not None else None,
                list(self.class1_primary_ordinals) or None,
                [closure] if closure.is_file() else None,
                [personnel] if personnel is not None else None)
        except SystemExit as exc:
            raise ImportFailure(
                f"the primary scope producer refused this run's scope: {exc}")
        return {"source_primary_rows": sorted(int(value) for value in scope["rows"]),
                "sources": scope["sources"]}

    def _class5_sound_demand_present(self) -> bool:
        """Does this run's class-5 pool demand name a nonzero sound definition?

        Read from the early ``--demand-only`` document (``class5_sound_references``),
        never from converted pool rows: the row converter refuses a source id it
        cannot resolve to a native host row, so a requirement derived from its
        output would only exist after that refusal.
        """
        document = self.class5_pool_demand
        if document is None or not Path(document).is_file():
            return False
        payload = _load_json(Path(document))
        for reference in payload.get("class5_sound_references") or []:
            if not isinstance(reference, dict):
                continue
            value = reference.get("source_sound_id")
            if isinstance(value, int) and not isinstance(value, bool) and value > 0:
                return True
        return False

    def _sound_scope(self) -> Dict[str, Any]:
        """Scope document: the run's primary rows and the sound ids they name.

        The row set is the primary producer's own reach.  The id set is produced
        by ``convert_cmbs_primary_resources._scoped_source_closure`` -- the same
        function ``build_sound_requirements`` uses -- so the scope written here
        and the requirement the converter later derives cannot disagree.  A row
        the captured primary consumer evidence does not carry is a failure, not a
        row to filter away: an unknown +0x154/+0x158 is not the captured zero
        gate literal, and no primary row has a cross-title ordinal identity that
        could answer it from the host table (see
        ``db/derived/equipment/primary_identity_dependencies.json``:
        ``primary_ordinal_cross_title_pairs_authorized`` is 0).  Dropping such a
        row would report a run as legally soundless while the row ships.

        The run's demanded smallarm rows are the second reference site: each
        ``source_head`` row names its own +0x040 Packet_Sound definition, read
        by the same ``_smallarm_sound_references`` the requirement producer uses,
        and only when this run's smallarm records document exists.
        """
        primary_resources_mod = importlib.import_module(
            Path(self.adapter.producer("primary_resources")).stem
        )
        _scoped_source_closure = primary_resources_mod._scoped_source_closure
        _smallarm_sound_references = primary_resources_mod._smallarm_sound_references
        evidence_path, _ = self._primary_evidence_document()
        evidence = _load_json(evidence_path)
        rule_path = self._require_file(
            AIO_ROOT / "analysis/native_tasks/primary-resource-consumer-rule.json",
            "primary resource consumer rule")
        rule = _load_json(rule_path)
        reach = self._run_primary_scope()
        rows = {int(row["native_row_index"]): row
                for row in evidence["rules"][0]["source"]["rows"]}
        scoped = sorted(int(index) for index in reach["source_primary_rows"])
        uncaptured = [index for index in scoped if index not in rows]
        if uncaptured:
            raise ImportFailure(
                "the run's primary scope reaches source primary rows the captured primary "
                f"consumer evidence does not carry: {uncaptured}; evidence: {evidence_path}; "
                f"captured rows: {min(rows) if rows else None}..{max(rows) if rows else None}. "
                "Those rows have no captured +0x154/+0x158 value, so their sound demand "
                "cannot be closed, and a primary row has no cross-title ordinal identity "
                "(db/derived/equipment/primary_identity_dependencies.json: "
                "primary_ordinal_cross_title_pairs_authorized = 0) that would let the host "
                "row answer it. Fix the scope producer input or re-capture the primary "
                "table; dropping the rows would ship them with no sound binding")
        try:
            _, needed = _scoped_source_closure(evidence["rules"][0], rule, set(scoped))
        except ValueError as exc:
            raise ImportFailure(
                f"the primary scope producer refused this run's sound scope: {exc}")
        references: Dict[int, List[Dict[str, Any]]] = {}
        zero: List[Dict[str, Any]] = []
        for index in scoped:
            for field_name, field in rows[index]["field_projection"].items():
                offset = field["row_offset_bytes"]
                if offset not in (0x154, 0x158):
                    continue
                value = int(field["value_u32"])
                if value == 0:
                    zero.append({"source_primary_index": index, "field": field_name,
                                 "row_offset_bytes": offset, "value_u32": 0})
                else:
                    references.setdefault(value, []).append(
                        {"source_primary_index": index, "field": field_name,
                         "row_offset_bytes": offset})
        # Same-run smallarm demand.  ``stage_smallarm`` runs after the pre-plan
        # export and rewrites its document on every shared-view/Ammo re-run, so
        # this contributes only when the current document exists: the pre-plan
        # scope stays exactly the primary scope, and the close checkpoint picks
        # the smallarm rows up.  Each row names its own +0x040 Packet_Sound
        # definition, and the reader is ``_smallarm_sound_references`` -- the
        # function ``build_sound_requirements`` uses -- so the scope written
        # here and the requirement the converter derives cannot disagree about
        # which ids the rows name.  The rows themselves are already the run's
        # demand: ``convert_cmbs_smallarm_records`` emits one row per required
        # class (D40 ids, class-2 station classes and their conditional
        # branches), never the title's whole table.
        smallarm_references: Dict[int, List[Dict[str, Any]]] = {}
        smallarm_rows: List[int] = []
        if self.smallarm_records is not None and self.smallarm_records.is_file():
            smallarm_document = _load_json(self.smallarm_records)
            try:
                row_references = _smallarm_sound_references(smallarm_document)
            except ValueError as exc:
                raise ImportFailure(
                    "the smallarm sound scope producer refused this run's records: "
                    f"{exc}; records: {self.smallarm_records}")
            demand: Dict[int, Dict[str, Any]] = {}
            for row in smallarm_document.get("rows") or []:
                if not isinstance(row, dict):
                    continue
                source_id = row.get("source_smallarm_id")
                if not isinstance(source_id, int) or isinstance(source_id, bool):
                    continue
                demand[int(source_id)] = {
                    "d40_ids": sorted(int(value) for value in row.get("d40_ids") or []
                                      if isinstance(value, int)
                                      and not isinstance(value, bool)),
                    "requirement_basis": row.get("requirement_basis"),
                    "usages": row.get("usages") or [],
                }
            for reference in row_references:
                value = int(reference["value_u32"])
                source_id = reference.get("source_smallarm_id")
                owner = demand.get(int(source_id)) if isinstance(source_id, int) else None
                owner = owner or {"d40_ids": [], "requirement_basis": None, "usages": []}
                smallarm_references.setdefault(value, []).append({
                    "kind": "smallarm",
                    "source_smallarm_id": source_id,
                    "source_name": reference.get("source_name"),
                    "field": reference.get("field"),
                    "row_offset_bytes": reference.get("row_offset_bytes"),
                    "d40_ids": owner["d40_ids"],
                    "requirement_basis": owner["requirement_basis"],
                    "usages": owner["usages"],
                })
                needed.add(value)
            smallarm_rows = sorted(demand)
        # Same-run class-3 mortar demand.  The producer's finalized demand
        # document names, per profile, the source +0xE8 definition id that
        # profile's row will carry once it is converted.  Only the profiles the
        # document actually requires contribute: a profile the screen never
        # demanded is not material this run ships, and a zero stays the captured
        # gate literal with no definition allocated.  The ids come from the
        # demand document (the exact source row's +0xE8), never from a converted
        # profile, so this requirement exists before any profile entity is
        # produced and cannot depend on the export it feeds.
        mortar_references: Dict[int, List[Dict[str, Any]]] = {}
        mortar_profiles: List[int] = []
        mortar_demand_path = (self.mortar_finalized_demand_document
                              or self.mortar_demand_document)
        if mortar_demand_path is not None and Path(mortar_demand_path).is_file():
            mortar_demand = _load_json(Path(mortar_demand_path))
            required_profiles = {
                int(value) for value in mortar_demand.get("required_profile_ids") or []
                if isinstance(value, int) and not isinstance(value, bool)}
            for profile in mortar_demand.get("profiles") or []:
                if not isinstance(profile, dict):
                    continue
                profile_id = profile.get("source_profile_id")
                if not isinstance(profile_id, int) or isinstance(profile_id, bool):
                    continue
                if required_profiles and int(profile_id) not in required_profiles:
                    continue
                value = profile.get("source_sound_id")
                if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                    continue
                mortar_references.setdefault(int(value), []).append({
                    "kind": "mortar_profile",
                    "source_profile_id": int(profile_id),
                    "field": "source_sound_id",
                    "row_offset_bytes": 0xE8,
                })
                needed.add(int(value))
            mortar_profiles = sorted(required_profiles)
        # Same-run class-5 pool demand.  ``class5_sound_references`` comes from
        # the early ``--demand-only`` producer run and carries one entry per
        # unique source pool row with its exact source +0x28; a zero is skipped
        # there.  The requirement therefore exists before any pool row is
        # converted and cannot depend on a native host match.
        class5_references: Dict[int, List[Dict[str, Any]]] = {}
        class5_pools: List[int] = []
        if self.class5_pool_demand is not None and Path(self.class5_pool_demand).is_file():
            class5_demand_document = _load_json(Path(self.class5_pool_demand))
            for reference in class5_demand_document.get("class5_sound_references") or []:
                if not isinstance(reference, dict):
                    raise ImportFailure(
                        "the class-5 demand carries a non-object class5_sound_references "
                        f"entry: {self.class5_pool_demand}")
                pool_index = reference.get("source_pool_index")
                value = reference.get("source_sound_id")
                if (not isinstance(pool_index, int) or isinstance(pool_index, bool)
                        or pool_index < 0):
                    raise ImportFailure(
                        f"the class-5 demand has no valid source_pool_index in {reference!r}")
                if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                    raise ImportFailure(
                        f"the class-5 demand pool {pool_index} has no non-negative integer "
                        f"source_sound_id (got {value!r}); only zero is the silent sentinel")
                if value == 0:
                    continue
                class5_references.setdefault(int(value), []).append({
                    "kind": "class5_pool",
                    "source_pool_index": int(pool_index),
                    "field": "source_sound_id",
                    "row_offset_bytes": 0x28,
                })
                needed.add(int(value))
                class5_pools.append(int(pool_index))
        scope_document: Dict[str, Any] = {
            "schema": "aio.sound-run-scope.v1",
            "source_title": self.adapter.upper_title,
            "target_host": "CMSF2",
            "rule": ("the run's primary row reach (personnel weapon requests, class-1 station "
                     "descriptors, appearance conditions) selects the source primary rows; "
                     "their captured +0x154/+0x158 values and the native wrapper branches "
                     "reachable from those values are the only sound requirements; the ids are "
                     "produced by convert_cmbs_primary_resources._scoped_source_closure, the "
                     "same function build_sound_requirements uses"),
            "primary_evidence": str(evidence_path),
            "consumer_rule": str(rule_path),
            "source_primary_rows": scoped,
            "uncaptured_source_primary_rows": uncaptured,
            "scope_sources": reach["sources"],
            "source_resource_ids": sorted(int(value) for value in needed),
            "references": {str(key): value for key, value in sorted(references.items())},
            "zero_gate_literals": zero,
            "summary": {
                "source_primary_rows": len(scoped),
                "uncaptured_source_primary_rows": len(uncaptured),
                "referenced_source_resource_ids": len(needed),
                "zero_gate_literals": len(zero),
            },
        }
        if smallarm_references:
            # Additive only: a run with no smallarm row referencing a sound keeps
            # the exact scope document it wrote before.  The smallarm entries
            # join the same ``references`` map the primary rows populate, keyed
            # by the same source definition id, so one id shows both its primary
            # cells and the smallarm rows that name it.  Primary entries keep
            # their structure unchanged.
            for value, entries in sorted(smallarm_references.items()):
                references.setdefault(value, []).extend(entries)
            scope_document["references"] = {
                str(key): value for key, value in sorted(references.items())}
            scope_document["rule"] += (
                "; the run's demanded smallarm rows name their own +0x040 Packet_Sound "
                "definition through their raw row bytes, and those values join the same "
                "requirement")
            scope_document["smallarm_records"] = str(self.smallarm_records)
            scope_document["source_smallarm_rows"] = smallarm_rows
            scope_document["smallarm_references"] = {
                str(key): value for key, value in sorted(smallarm_references.items())}
            scope_document["summary"]["referenced_smallarm_source_ids"] = len(smallarm_rows)
            scope_document["summary"]["referenced_source_ids_from_smallarm"] = sorted(
                smallarm_references)
        if mortar_references:
            for value, entries in sorted(mortar_references.items()):
                references.setdefault(value, []).extend(entries)
            scope_document["references"] = {
                str(key): value for key, value in sorted(references.items())}
            scope_document["rule"] += (
                "; the run's required class-3 mortar profiles name their own +0xE8 "
                "sound-definition id from the exact source row, and those values join the "
                "same requirement")
            scope_document["mortar_ammo_demand"] = str(mortar_demand_path)
            scope_document["source_mortar_profiles"] = mortar_profiles
            scope_document["mortar_references"] = {
                str(key): value for key, value in sorted(mortar_references.items())}
            scope_document["summary"]["referenced_mortar_profiles"] = len(mortar_profiles)
            scope_document["summary"]["referenced_source_ids_from_mortar"] = sorted(
                mortar_references)
        if class5_references:
            for value, entries in sorted(class5_references.items()):
                references.setdefault(value, []).extend(entries)
            scope_document["references"] = {
                str(key): value for key, value in sorted(references.items())}
            scope_document["rule"] += (
                "; the run's demanded class-5 pool rows name their own +0x28 "
                "sound-definition id from the source demand document, and those values "
                "join the same requirement")
            scope_document["class5_pool_demand"] = str(self.class5_pool_demand)
            scope_document["source_class5_pools"] = sorted(set(class5_pools))
            scope_document["class5_references"] = {
                str(key): value for key, value in sorted(class5_references.items())}
            scope_document["summary"]["referenced_class5_pools"] = len(set(class5_pools))
            scope_document["summary"]["referenced_source_ids_from_class5"] = sorted(
                class5_references)
        return scope_document

    def _record_sound_zero_demand(self, scope: Dict[str, Any], reason: str) -> None:
        """Legal empty: the run's rows reference no sound definition at all."""
        document = {
            "schema": "aio.sound-zero-demand.v1",
            "source_title": self.adapter.upper_title,
            "target_host": "CMSF2",
            "reason": reason,
            "scope": scope,
            "rule": ("a zero +0x154/+0x158 value is the captured verified gate literal; it is "
                     "preserved in the planned row and no private definition is allocated"),
            "summary": dict(scope.get("summary") or {}),
            "runtime_ready": False,
        }
        path = self.work / "sound" / "sound_zero_demand.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        _write_json(path, document)
        self._record_artifact("sound_zero_demand", path)
        self.sound_summary = {"status": "zero_demand", "reason": reason,
                              **document["summary"]}

    def _supersede_sound_zero_demand(self, *, extended: bool) -> None:
        """Mark the earlier legal empty as superseded by the real export.

        The document stays as the record of what the pre-plan scope decided; a
        reader must not take it for the run's final sound state once a later
        appearance/personnel consumer added a row that names a definition.
        """
        path = self.work / "sound" / "sound_zero_demand.json"
        if not path.is_file():
            return
        document = _load_json(path)
        document["superseded_by"] = "sound_export_summary.json"
        document["superseded_reason"] = (
            "a later consumer of the same scope producer (appearance rows or the personnel "
            "document) added a source primary row whose +0x154/+0x158 names a sound "
            "definition, so this run exported definitions after this legal empty")
        document["superseded_extended_existing_export"] = extended
        _write_json(path, document)

    def _verify_sound_export(self, export_dir: Path, requirements: Dict[str, Any]) -> Dict[str, Any]:
        """Independently verify the export against the requirement and the archives.

        Every requirement that resolved to a definition must ship at least one
        file, every file's bytes must equal the exact source archive entry named
        in the export (re-read here, not trusted from the producer's own read
        back), and the definition document must name the same ids as
        ``sound_export.json``.
        """
        export_file = export_dir / "sound_export.json"
        self._require_file(export_file, "private sound export document")
        export = _load_json(export_file)
        if export.get("schema") != "aio.sound-private-identity.v1":
            raise ImportFailure(f"sound export has an unexpected schema: {export_file}")
        definitions = export.get("definitions") or []
        if not definitions:
            raise ImportFailure(f"sound export declares no definition: {export_file}")
        by_source = {int(item["source_resource_id"]): item for item in definitions}
        resolved = {int(item["source_resource_id"]) for item in requirements["definitions"]
                    if item["status"] == "SOUND_DEFINITION_NAME_RESOLVED"}
        missing = sorted(resolved - set(by_source))
        if missing:
            raise ImportFailure(
                "the sound export did not bind these required source definitions: "
                f"{missing}; requirement document: {self.sound_requirements}")
        from build_resource_manifest import aio_sound_private_name

        expected_prefix = self.adapter.resource_key("")
        files_by_definition: Dict[int, int] = {}
        verified = 0
        reuse_claims = 0
        for row in export.get("files") or []:
            private_id = int(row["private_definition_id"])
            if not row.get("pack_file_required"):
                # The loader serves a definition only from a .wav inside the
                # pack, so no reuse claim can omit the file.  An export that asks
                # for that predates this rule; the file is still verified below
                # and the claim is only recorded.
                reuse_claims += 1
            target = export_dir / str(row["target_path"])
            self._require_file(target, "exported private sound file")
            if not target.name.startswith(expected_prefix):
                raise ImportFailure(
                    f"exported private sound filename {target.name!r} does not carry "
                    f"adapter resource_key prefix {expected_prefix!r}: {target}"
                )
            payload = target.read_bytes()
            entry = row["source_entry"]
            archive_path = Path(str(entry.get("archive_path", "")))
            if not archive_path.is_file():
                raise ImportFailure(f"the exported sound names a missing source archive: {archive_path}")
            offset, size = int(entry.get("offset", -1)), int(entry.get("size", 0))
            if offset < 0 or size <= 0:
                raise ImportFailure(f"the exported sound names an unusable source entry: {entry}")
            with archive_path.open("rb") as stream:
                stream.seek(offset)
                source_bytes = stream.read(size)
            if source_bytes != payload:
                raise ImportFailure(
                    f"exported sound bytes differ from the source archive entry: {target}")
            files_by_definition[private_id] = files_by_definition.get(private_id, 0) + 1
            verified += 1
        for definition in definitions:
            private_id = int(definition["private_definition_id"])
            priv_name = str(definition.get("private_definition_name") or "")
            if not priv_name.startswith(expected_prefix):
                raise ImportFailure(
                    f"sound definition {private_id} name {priv_name!r} does not carry "
                    f"adapter resource_key prefix {expected_prefix!r}: {export_file}"
                )
            if (
                definition.get("variant_mode") == "BARE_NAME_ONLY"
                and isinstance(definition.get("definition_name"), str)
            ):
                expected_name = aio_sound_private_name(
                    definition["definition_name"],
                    int(definition["source_resource_id"]),
                    requirements.get("definition_name_conflicts") or {},
                    title=self.title,
                )
                if priv_name != expected_name:
                    raise ImportFailure(
                        f"sound definition {private_id} name {priv_name!r} != expected "
                        f"{expected_name!r}: {export_file}"
                    )
            if not files_by_definition.get(private_id):
                raise ImportFailure(
                    f"sound definition {private_id} "
                    f"({definition.get('private_definition_name')!r}) ships no .wav")
        return {
            "definitions": len(definitions),
            "files": verified,
            "reuse_claim_files": reuse_claims,
            "reuse_claim_rule": ("no reuse claim omits a file; the loader serves a definition "
                                 "only from a .wav shipped inside the pack"),
            "definitions_with_files": len(files_by_definition),
            "source_resource_ids": sorted(by_source),
            "bytes": sum((export_dir / str(row["target_path"])).stat().st_size
                         for row in export.get("files") or []),
        }

    def _sound_export_identities(self) -> Dict[int, Dict[str, Any]]:
        """The private definitions this run's export currently ships, by source id."""
        if self.sound_export_dir is None:
            return {}
        export_file = self.sound_export_dir / "sound_export.json"
        if not export_file.is_file():
            return {}
        document = _load_json(export_file)
        if document.get("schema") != "aio.sound-private-identity.v1":
            raise ImportFailure(
                f"this run's sound export has an unexpected schema: {export_file}")
        return {int(item["source_resource_id"]): item
                for item in document.get("definitions") or []
                if item.get("source_resource_id") is not None}

    def _write_sound_scope(self, scope: Dict[str, Any]) -> None:
        path = self.work / "sound" / "sound_scope.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        _write_json(path, scope)
        self.sound_scope = scope
        self._record_artifact("sound_scope", path)

    def _produce_sound_export(self, scope: Dict[str, Any],
                              names: tuple[str, str], *, extend: bool) -> None:
        """Requirement -> private identity/files -> independent verification.

        One producer path serves the pre-plan export, a late first demand and a
        widened demand: the requirement is always the run's current scope, and
        ``extend`` only decides whether the existing export directory is reused
        (the private id is a pure function of the source id, so nothing is
        renumbered).  A scope that names ids but resolves no definition name is a
        failure, never a legal empty.
        """
        requirements_stage, export_stage = names
        scope_path = self.work / "sound" / "sound_scope.json"
        archives = self._confirmed_source_archives()
        evidence_path, _ = self._primary_evidence_document()
        rule_path = self._require_file(
            AIO_ROOT / "analysis/native_tasks/primary-resource-consumer-rule.json",
            "primary resource consumer rule")
        requirements = self.work / "sound" / "sound_definition_requirements.json"
        requirement_argv: List[Any] = [
            "--primary-evidence", evidence_path,
            "--consumer-rule", rule_path,
            "--scope-source-primary-rows", scope_path,
            "--sound-requirements-only",
            "--sound-requirements-out", requirements]
        if scope.get("smallarm_references"):
            # The same document ``_sound_scope`` read, and only when that scope
            # actually carries smallarm references: each demanded row names its
            # own +0x040 definition, and the producer merges exactly those ids
            # into the scope's requirement.  Absent before the smallarm stage
            # and present at the close checkpoint, so the pre-plan export keeps
            # its pre-smallarm requirement.
            requirement_argv += ["--smallarm-records", self.smallarm_records]
        if scope.get("mortar_references"):
            # The same demand document ``_sound_scope`` read; only present when
            # the final scope actually requires a class-3 profile with a nonzero
            # +0xE8, so a run without mortar audio writes the document it wrote
            # before.
            requirement_argv += ["--mortar-ammo-demand", scope["mortar_ammo_demand"]]
        if scope.get("class5_references"):
            # The same demand document ``_sound_scope`` read (the early
            # ``--demand-only`` output), so the requirement names exactly the
            # pool rows this run's vehicle scope reaches.
            requirement_argv += ["--class5-pool-demand", scope["class5_pool_demand"]]
        self.invoke(requirements_stage, self.adapter.producer("primary_resources"), requirement_argv)
        self.sound_requirements = self._record_artifact(
            "sound_requirements", self._require_file(
                requirements, "scoped sound definition requirements"))
        document = _load_json(requirements)
        if not document["summary"]["definitions"]:
            raise ImportFailure(
                "the scoped sound requirement resolved no definition while the scope names "
                f"{len(scope['source_resource_ids'])} source id(s): {requirements}")
        export_dir = self.sound_export_dir if extend else self.work / "sounds"
        manifest = self.work / "sound" / "resource_manifest.json"
        argv: List[Any] = [
            "--title", self.title,
            "--primary-resource-bindings", requirements,
            "--sound-export-dir", export_dir,
            "--sound-export-only",
            "--output", manifest,
        ]
        for archive in archives:
            argv += ["--source-archive", archive]
        self.invoke(export_stage, self.adapter.producer("resource_manifest"), argv)
        self.sound_manifest = self._record_artifact(
            "sound_resource_manifest", self._require_file(manifest, "sound resource manifest"))
        verification = self._verify_sound_export(export_dir, document)
        self.sound_export_dir = export_dir
        self._record_artifact("sound_export_dir", export_dir)
        self.sound_summary = {
            "status": "definitions_and_files_exported",
            "scope_source_primary_rows": scope["summary"]["source_primary_rows"],
            "referenced_source_resource_ids": scope["summary"]["referenced_source_resource_ids"],
            "zero_gate_literals": scope["summary"]["zero_gate_literals"],
            "source_archives": [str(path) for path in archives],
            **verification,
        }
        self._record_artifact(
            "sound_export_summary",
            self._write_sound_summary(scope, document, verification))

    def _verify_smallarm_sound_binding(self) -> None:
        """Every smallarm sound cell the pack ships is zero or a shipped private id.

        The union rows are the pack's own ``data/smallarm_union.json`` (written
        verbatim by ``pack_builder``), so this decides on the real consumer
        input.  With ``--aio-private-sound`` a nonzero +0x040 is the source id's
        private identity and this run's export must ship that definition; a zero
        is the source's own "no event" value and stays legal.  A host/source
        event index here would play the host's own sound, so it fails like a
        missing definition.  An operator ``--sound-export-dir`` is the run's
        export exactly as an automatic one is (``stage_pack`` passes it to the
        same consumer and ``_compose_primary_plans`` already retargets the
        primary rows through it), so it is checked by the same rule: a definition
        the operator's export does not carry fails closed, and this stage never
        falls back to the host index.
        """
        union_path = self.smallarm_union
        if union_path is None or not Path(union_path).is_file():
            return
        shipped = {int(item["private_definition_id"])
                   for item in self._sound_export_identities().values()
                   if item.get("private_definition_id") is not None}
        document = _load_json(union_path)
        cells: Dict[int, List[Dict[str, Any]]] = {}
        for position, row in enumerate(document.get("rows") or []):
            raw_text = row.get("row_hex")
            if not isinstance(raw_text, str):
                continue
            raw = bytes.fromhex(raw_text)
            if len(raw) < 0x44:
                continue
            value = int.from_bytes(raw[0x40:0x44], "little")
            if value == 0 or value in shipped:
                continue
            cells.setdefault(value, []).append({
                "row_position": position,
                "row_index": row.get("index"),
                "source_smallarm_id": row.get("source_smallarm_id"),
                "row_offset_bytes": 0x040,
                "private_range": (AIO_SOUND_PRIVATE_ID_BASE <= value
                                  <= AIO_SOUND_PRIVATE_ID_BASE
                                  + AIO_SOUND_PRIVATE_SOURCE_ID_MAX),
            })
        if cells:
            raise ImportFailure(
                "the smallarm union rows this pack ships reference sound value(s) this run's "
                f"export does not ship: { {value: rows for value, rows in sorted(cells.items())} }; "
                f"union document: {union_path}; export: {self.sound_export_dir}. A private-range "
                "id here has no definition, and a host/source-range id here plays the host's "
                "own sound; neither may ship")

    def _verify_mortar_sound_binding(self) -> None:
        """Every class-3 profile row the pack ships names a sound it can play.

        A converted profile carries its sound id at +0xE8 of ``host_row_hex``.
        A private-range id there must be a definition this run's export ships,
        or the row would ask the module for a private definition no pack
        registers.  A value below the private band is a host definition index:
        that is the legacy standalone state (no ``--sound-private-identity``
        was passed to the converter) and is not refused here -- it is the
        operator's own export that decides, and ``pack_builder`` only refuses a
        missing *private* definition.  Zero stays the captured gate literal.
        """
        profiles_path = self.mortar_profiles_document
        if profiles_path is None or not Path(profiles_path).is_file():
            return
        shipped = {int(item["private_definition_id"])
                   for item in self._sound_export_identities().values()
                   if item.get("private_definition_id") is not None}
        document = _load_json(Path(profiles_path))
        cells: Dict[int, List[Dict[str, Any]]] = {}
        for position, profile in enumerate(document.get("profiles") or []):
            if not isinstance(profile, dict):
                continue
            raw_text = profile.get("host_row_hex")
            if not isinstance(raw_text, str):
                continue
            raw = bytes.fromhex(raw_text)
            if len(raw) < 0xEC:
                continue
            value = int.from_bytes(raw[0xE8:0xEC], "little")
            if value == 0 or value in shipped:
                continue
            if not (AIO_SOUND_PRIVATE_ID_BASE <= value
                    <= AIO_SOUND_PRIVATE_ID_BASE + AIO_SOUND_PRIVATE_SOURCE_ID_MAX):
                continue
            cells.setdefault(value, []).append({
                "profile_position": position,
                "source_profile_id": profile.get("source_profile_id"),
                "row_offset_bytes": 0xE8,
            })
        if cells:
            raise ImportFailure(
                "the class-3 mortar profiles this pack ships reference private sound "
                f"id(s) this run's export does not ship: "
                f"{ {value: rows for value, rows in sorted(cells.items())} }; profile "
                f"document: {profiles_path}; export: {self.sound_export_dir}. A private-range "
                "id here has no definition, so the profile row would play nothing; the "
                "export must carry every required profile's sound before the conversion runs")

    def _verify_primary_sound_binding(self) -> None:
        """Every sound cell the pack ships is a captured zero, a shipped id, or
        a host index the reopened source row justifies.

        ``pack_builder`` raises on a private-range id with no shipped definition,
        but a raw source id (below the private base) in a shipped row passes
        silently -- exactly the state a clipped late demand produced.  A native
        host index is different: the producer keeps it for a source resource
        with no private definition and both ``pack_builder`` and the loader read
        it as a host definition index.  This reads the rows document the pack
        consumes and the producer's own ``scoped_native_resource_reuse``
        projection, so it decides on the real last consumer input: an
        unjustified native value still fails, and a justified one ships.
        """
        shipped = {int(item["private_definition_id"])
                   for item in self._sound_export_identities().values()
                   if item.get("private_definition_id") is not None}
        rows_path = self.primary_rows
        if rows_path is None or not Path(rows_path).is_file():
            return
        document = _load_json(rows_path)
        # A source resource id with no private definition keeps its captured
        # native host index (``scoped_native_resource_reuse``).  ``pack_builder``
        # accepts that native-range value as a host definition index and the
        # loader reads it the same way, so this check refuses one only when the
        # producer never justified it: the reopened source row must carry
        # exactly that host index at the same offset, and its +0x154 wrapper
        # branches must all agree.  Rows are matched through the allocation's
        # logical ordinal (row +0), never by value alone.
        ordinal_source: Dict[int, int] = {}
        native_reuse: Dict[int, Dict[int, Any]] = {}
        bindings_path = self.primary_bindings
        resources_path = None
        if self.primary_sparse_plans is not None:
            resources_path = (Path(self.primary_sparse_plans).parent / "data"
                              / "native_primary_resource_field_bindings.json")
        if (bindings_path is not None and Path(bindings_path).is_file()
                and resources_path is not None and resources_path.is_file()):
            allocation = _load_json(Path(bindings_path)).get("row_allocation") or {}
            for entry in allocation.get("rows") or []:
                ordinal = entry.get("logical_ordinal")
                source_index = entry.get("source_primary_index")
                if type(ordinal) is int and type(source_index) is int:
                    ordinal_source[ordinal] = source_index
            projections = (_load_json(resources_path).get("primary_field_projections")
                           or [])
            for projection in projections:
                source_index = projection.get("source_primary_index")
                if type(source_index) is not int:
                    continue
                allowed = native_reuse.setdefault(source_index, {})
                for field in projection.get("fields") or []:
                    offset = field.get("source_offset_bytes")
                    if offset not in (0x154, 0x158):
                        continue
                    if field.get("status") != "scoped_native_resource_reuse":
                        continue
                    host_index = field.get("target_value_u32")
                    if (type(host_index) is not int
                            or not 0 < host_index < AIO_SOUND_PRIVATE_ID_BASE):
                        continue
                    if offset == 0x154:
                        branches = field.get("wrapper_commutation") or []
                        if not branches or not all(
                                branch.get("agrees") is True for branch in branches):
                            continue
                    allowed.setdefault(offset, set()).add(host_index)
        cells: Dict[int, List[Dict[str, Any]]] = {}
        for position, row in enumerate(document.get("rows") or []):
            raw_text = row.get("raw_hex")
            if not isinstance(raw_text, str):
                continue
            raw = bytes.fromhex(raw_text)
            source_index = (ordinal_source.get(int.from_bytes(raw[0:4], "little"))
                            if len(raw) >= 4 else None)
            for offset in (0x154, 0x158):
                if len(raw) < offset + 4:
                    continue
                value = int.from_bytes(raw[offset:offset + 4], "little")
                if value == 0 or value in shipped:
                    continue
                allowed = ((native_reuse.get(source_index) or {}).get(offset)
                           if source_index is not None else None)
                if allowed and value in allowed:
                    continue
                cells.setdefault(value, []).append({
                    "row_position": position,
                    "host_persistent_key": row.get("host_persistent_key"),
                    "row_offset_bytes": offset,
                })
        if cells:
            raise ImportFailure(
                "the primary rows this pack ships reference sound value(s) this run's export "
                f"does not ship: { {value: rows for value, rows in sorted(cells.items())} }; "
                f"rows document: {rows_path}; export: {self.sound_export_dir}. A private-range "
                "id here would have no definition; a native-range id is accepted only when "
                "the reopened source row carries exactly that host index "
                "(scoped_native_resource_reuse with agreeing +0x154 wrapper branches), so "
                "neither an unexported private id nor an unjustified native index may ship")

    def _mortar_profiles_with_converted_rows(self) -> Optional[Path]:
        """The class-3 profile document only when it converted a profile.

        An empty ``profiles`` array is a legal run outcome when the scope
        demanded no class-3 profile, but a consumer that re-derives union
        identities from the document cannot read an empty set as authority: it
        refuses the document outright.  Such consumers must see no document
        instead, so every command line that forwards it goes through here.
        """
        path = self.mortar_profiles_document
        if path is None or not Path(path).is_file():
            return None
        if not (_load_json(Path(path)).get("profiles") or []):
            return None
        return path

    def stage_sound_export(self) -> None:
        """Build this run's private sound export without an operator directory.

        Ordering: the requirement comes from the run's own primary scope, the
        export turns each required source definition into its AIO private id and
        file, and only then does the primary plan carry +0x154/+0x158.  An
        explicit ``--sound-export-dir`` is used verbatim and this stage does
        nothing.  A scope with no sound demand is a legal empty here, but that is
        not a final state: ``close_sound_export`` reconciles the same producer
        once the appearance/personnel documents exist, so a late demand still
        becomes a real export.
        """
        if self.sound_export_explicit or self.sound_export_dir is not None:
            return
        self._reconcile_sound_export(("sound_requirements", "sound_export"), final=False)

    def stage_class5_final_pool(self) -> None:
        """Convert the class-5 pool rows once, with this run's sound authority.

        The early ``stage_grenade`` run is demand-only: it names the source pool
        rows and their ``+0x28`` ids without converting a row, because the row
        converter refuses a source id it cannot resolve to a native host row.
        Once the export exists, this single call rewrites the same rows with the
        private definition id and re-emits the demand document.  Nothing else is
        repeated: the Grenade materialization and runtime rows keep the early
        demand, so no asset is copied twice.

        The final document's scope must equal the early demand's: a pool row or
        Grenade id the early scope named can never disappear here.
        """
        early = self.class5_pool_demand
        if early is None:
            return
        early_document = _load_json(self._require_file(
            early, "early class-5 pool demand"))
        early_pairs: Dict[int, int] = {}
        for entry in early_document.get("class5_sound_references") or []:
            if not isinstance(entry, dict):
                raise ImportFailure(
                    "the early class-5 demand carries a non-object class5_sound_references "
                    f"entry: {early}")
            pool_index = entry.get("source_pool_index")
            value = entry.get("source_sound_id")
            if (not isinstance(pool_index, int) or isinstance(pool_index, bool)
                    or pool_index < 0):
                raise ImportFailure(
                    f"the early class-5 demand has no valid source_pool_index in {entry!r}")
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ImportFailure(
                    f"the early class-5 demand pool {pool_index} has no non-negative "
                    f"integer source_sound_id (got {value!r})")
            if int(pool_index) in early_pairs:
                raise ImportFailure(
                    f"the early class-5 demand names pool row {pool_index} twice; the "
                    "requirement would be ambiguous")
            early_pairs[int(pool_index)] = int(value)
        early_grenades = {
            int(value) for value in early_document.get("requested_source_ids") or []
            if isinstance(value, int) and not isinstance(value, bool)}
        if any(value > 0 for value in early_pairs.values()) and self.sound_export_dir is None:
            # A nonzero source +0x28 must play a real definition; without an
            # export the conversion would fall back to a host definition index
            # that a same-named installed file can answer, so the run refuses
            # instead of writing one.
            raise ImportFailure(
                "the class-5 pool scope names a nonzero source +0x28 sound definition "
                f"({sorted(index for index, value in early_pairs.items() if value > 0)}) "
                "but this run has no private sound export; converting the rows would bind "
                "a host definition index")
        if self.class5_catalog is None:
            raise ImportFailure(
                "the final class-5 conversion has no recorded catalog; the early "
                "demand-only run must record the document it consumed")
        target = self.work / "grenade" / "class5_final"
        argv: List[Any] = [
            "--source-exe", self.source_exe,
            "--host-exe", self.host_exe,
            "--catalog", self.class5_catalog,
            "--output-dir", target,
            "--vehicles", _csv_ints(self.needs["vehicles"]),
        ]
        if self.sound_export_dir is not None:
            argv += ["--sound-private-identity",
                     self._require_file(
                         Path(self.sound_export_dir) / "sound_export.json",
                         "same-run private sound identity")]
        self.invoke("class5_pool_final", self.adapter.producer("grenade_class5_pool"), argv)
        rows = self._require_file(target / "grenade_class5_pool_rows.json",
                                  "class-5 pool rows (final conversion)")
        document = _load_json(rows)
        final_pairs: Dict[int, int] = {}
        for row in document.get("pool_rows") or []:
            if not isinstance(row, dict):
                raise ImportFailure(
                    f"the final class-5 pool document carries a non-object row: {rows}")
            pool_index = row.get("source_pool_index")
            if (not isinstance(pool_index, int) or isinstance(pool_index, bool)
                    or pool_index < 0):
                raise ImportFailure(
                    f"the final class-5 pool document has no valid source_pool_index: {rows}")
            source_hex = row.get("source_row_hex")
            if not isinstance(source_hex, str):
                raise ImportFailure(
                    f"the final class-5 pool row {pool_index} carries no source_row_hex, so "
                    f"its source +0x28 cannot be compared: {rows}")
            try:
                source_bytes = bytes.fromhex(source_hex)
            except ValueError as exc:
                raise ImportFailure(
                    f"the final class-5 pool row {pool_index} source_row_hex is not hex: "
                    f"{exc}") from exc
            if len(source_bytes) != 0x2C:
                raise ImportFailure(
                    f"the final class-5 pool row {pool_index} source_row_hex is not a "
                    f"0x2C-byte row: {rows}")
            value = int.from_bytes(source_bytes[0x28:0x2C], "little")
            if int(pool_index) in final_pairs:
                raise ImportFailure(
                    f"the final class-5 pool document names pool row {pool_index} twice; "
                    "the early demand names it once")
            final_pairs[int(pool_index)] = value
        if final_pairs != early_pairs:
            raise ImportFailure(
                "the final class-5 pool conversion does not cover the early demand exactly: "
                f"pairs { {index: (early_pairs.get(index), final_pairs.get(index)) for index in sorted(set(early_pairs) | set(final_pairs)) if early_pairs.get(index) != final_pairs.get(index)} }; "
                "the early materialization already ran, so a dropped or changed row cannot "
                "be recovered")
        final_grenades = {
            int(value) for value in document.get("demanded_source_grenade_ids") or []
            if isinstance(value, int) and not isinstance(value, bool)}
        if final_grenades != early_grenades:
            raise ImportFailure(
                "the final class-5 pool conversion does not name the early Grenade demand "
                f"exactly: {sorted(early_grenades ^ final_grenades)}")
        self.class5_pool_rows = self._record_artifact("class5_pool_rows_final", rows)

    def stage_mortar_sound_export(self) -> None:
        """Put every required class-3 profile's sound definition in the export.

        The profile row carries its sound id at +0xE8, and the converter must
        resolve it to the AIO private definition before it writes the row.  The
        ids come from the demand document's own ``profiles[].source_sound_id``
        (the exact source row's +0xE8), so this requirement exists before any
        profile entity is produced and cannot depend on the export it feeds.

        The merge runs at ``final=True`` on purpose.  ``_produce_sound_export``
        writes the *whole* current scope, which by this point may also carry
        primary ids that arrived during the Ammo convergence; if this stage
        consumed them, the later ``close_sound_export`` would see
        ``not missing`` and skip ``_compose_primary_plans``/
        ``_replay_last_primary``, silently dropping the lazy replay the primary
        rows still owe.  Running the checkpoint as final keeps that replay where
        the growth happened; an unchanged scope is still a no-op, so the original
        close afterwards only re-verifies.

        An explicit ``--sound-export-dir`` is read-only: it is verified to carry
        every required definition and is never produced into or extended.
        """
        references = self._sound_scope().get("mortar_references") or {}
        if not references:
            return
        if self.sound_export_explicit:
            shipped = self._sound_export_identities()
            missing = sorted(int(value) for value in references
                             if int(value) not in shipped)
            if missing:
                raise ImportFailure(
                    "the required class-3 mortar profiles name sound definition(s) the "
                    f"explicit --sound-export-dir does not carry: {missing}; export: "
                    f"{self.sound_export_dir}. Those profile rows would play nothing, so "
                    "the run refuses instead of falling back to a host definition index")
            return
        self._reconcile_sound_export(
            ("sound_requirements_mortar", "sound_export_mortar"), final=True)

    def _write_sound_summary(self, scope: Dict[str, Any], requirements: Dict[str, Any],
                             verification: Dict[str, Any]) -> Path:
        path = self.work / "sound" / "sound_export_summary.json"
        _write_json(path, {
            "schema": "aio.sound-run-export.v1",
            "source_title": self.adapter.upper_title,
            "target_host": "CMSF2",
            "scope": scope,
            "requirements": {
                "document": str(self.sound_requirements),
                "summary": requirements["summary"],
            },
            "export": {"directory": str(self.sound_export_dir), **verification},
            "sound_archive": self.adapter.archive_name("sounds"),
            "identity_rule": ("private_definition_id = 0x800 + source definition index; "
                              f"private file name = '{self.adapter.resource_key('')}' + source definition name "
                              "[+ ' <n>'] + '.wav'"),
            "ordering": ("sound requirement -> private identity/export -> primary plan "
                         "+0x154/+0x158 -> definitions/wav -> pack asset declaration"),
            "runtime_ready": False,
        })
        return path

    def close_sound_export(self) -> None:
        """Close the ordering at the run's last real consumer input.

        The primary scope is a function of documents that later stages rewrite:
        the appearance rows are regenerated after the first primary bindings
        exist, and the personnel/Ammo convergence re-runs the primary pass with
        those later documents.  Both widenings matter:

        * a run whose pre-plan scope was a legal empty (no row, or only verified
          zero gate literals) can acquire a first sound demand here;
        * a run that already exported can acquire new source ids here.

        Either way the demand enters the same export (the private id is a pure
        function of the source id, so nothing is renumbered), the plan is
        recomposed with that identity and the last primary pass is replayed, so
        the rows the pack ships reference the definitions it ships.  The scope
        producer and the export producers are the same ones the pre-plan stage
        uses; an unchanged scope is a no-op, so this is one producer path at a
        second ordering checkpoint, not a retry layer.

        An explicit ``--sound-export-dir`` is the operator's final answer: this
        entry never rewrites it.  It is still the run's identity source (the
        primary plan and the pack consume it), so the shipped rows are checked
        against it at this same checkpoint: a definition it does not carry fails
        here instead of shipping a host sound, and nothing is added to it.
        """
        if self.sound_export_explicit:
            shipped = set(self._sound_export_identities())
            self._verify_primary_sound_binding()
            self._verify_smallarm_sound_binding()
            self._verify_mortar_sound_binding()
            self._record_final_consumer_check(shipped, rebuilt=False)
            return
        self._reconcile_sound_export(
            ("sound_requirements_extended", "sound_export_extended"), final=True)

    def _reconcile_sound_export(self, names: tuple[str, str], *, final: bool) -> None:
        """Bring the export, the primary plan and the shipped rows to one demand."""
        scope = self._sound_scope()
        scope_path = self.work / "sound" / "sound_scope.json"
        previous = _load_json(scope_path) if scope_path.is_file() else None
        needed = set(int(value) for value in scope["source_resource_ids"])
        known = set(self._sound_export_identities())
        missing = sorted(needed - known)
        if not needed:
            if previous != scope:
                self._write_sound_scope(scope)
            if self.sound_export_dir is None:
                # Legal empty: no source archive is opened, no definition is
                # produced.  Reached again at the close checkpoint only when the
                # run's own rows name no sound at all; an unchanged decision is
                # not re-recorded.
                if self.sound_summary.get("status") != "zero_demand" or previous != scope:
                    self._record_sound_zero_demand(
                        scope,
                        ("the run's primary scope names no source primary row"
                         if not scope["source_primary_rows"]
                         else "every scoped primary row carries the verified zero gate literal"))
            if final:
                self._verify_primary_sound_binding()
                self._verify_smallarm_sound_binding()
                self._verify_mortar_sound_binding()
                self._record_final_consumer_check(set(), rebuilt=False)
            return
        extend = self.sound_export_dir is not None
        if not missing:
            # The export already answers this exact demand; nothing is rebuilt.
            if previous != scope:
                self._write_sound_scope(scope)
            if final:
                self._verify_primary_sound_binding()
                self._verify_smallarm_sound_binding()
                self._verify_mortar_sound_binding()
                self._record_final_consumer_check(needed, rebuilt=False)
            return
        if previous != scope:
            self._write_sound_scope(scope)
        if not extend:
            names = ("sound_requirements_late", "sound_export_late") if final else names
        before = dict(self.sound_summary)
        self._produce_sound_export(scope, names, extend=extend)
        if before.get("status") == "zero_demand":
            self._supersede_sound_zero_demand(extended=extend)
        self.sound_summary.update({
            "status": ("definitions_and_files_exported_extended" if extend
                       else ("definitions_and_files_exported_after_zero_demand"
                             if before.get("status") == "zero_demand"
                             else "definitions_and_files_exported")),
            **({"extended_source_resource_ids": missing} if extend else {}),
        })
        if final:
            self.sound_summary["closed_after_last_consumer"] = True
            # The plan is what the pack ships, so it must be composed with the
            # final identity and the last primary pass re-materialized from it.
            self._compose_primary_plans()
            self._replay_last_primary()
            self._verify_primary_sound_binding()
            self._verify_smallarm_sound_binding()
            self._verify_mortar_sound_binding()
            self._record_final_consumer_check(needed, rebuilt=True)

    def _record_final_consumer_check(self, needed: set[int], *, rebuilt: bool) -> None:
        """State what the last reconciliation decided, in the run report.

        ``rebuilt_export=false`` means the appearance rows, the personnel
        document and the Ammo convergence loop rewrote their inputs and the
        shipped rows still referenced exactly the definitions already exported;
        ``true`` means the late consumer input carried a definition the pre-plan
        export never saw.
        """
        self.sound_summary["final_consumer_check"] = {
            "scope_source_resource_ids": sorted(int(value) for value in needed),
            "rebuilt_export": rebuilt,
            "rule": ("the scope is recomputed from the same producer after the appearance/"
                     "personnel/Ammo stages rewrite their inputs; this is the last real "
                     "consumer input before the pack"),
        }

    def _replay_last_primary(self) -> None:
        call = self._primary_last_call
        if not call:
            return
        self.stage_primary(call["stage"] + "_sound", extension=call["extension"],
                           pack_asset_index=call["pack_asset_index"],
                           appearance=call["appearance"], personnel_doc=call["personnel_doc"])

    # ------------------------------------------------------------------
    def stage_primary_plans(self) -> None:
        """Compose sparse primary plans from the source DB evidence.

        The composition rule is owned by ``pack_builder`` (the pack producer);
        calling it here is reuse, and it reads only ``--db-dir`` evidence.  No
        older pack's ``data/native_primary_sparse_record_plans.json`` is used.
        """
        self._compose_primary_plans()

    def _compose_primary_plans(self) -> None:
        from pack_documents import (
            attach_primary_consumer_evidence,
            sound_private_identity,
        )
        data_dir = self.work / "primary" / "data"
        data_dir.mkdir(parents=True, exist_ok=True)
        evidence, evidence_base = self._primary_evidence_document()
        sound_identity = None
        if self.sound_export_dir is not None:
            # The same-run sound export owns the source->private identity map;
            # the +0x154/+0x158 fields of the planned primary rows carry it, so
            # the materialized rows reference the definitions the pack ships.
            sound_identity = sound_private_identity(Path(self.sound_export_dir))
        attach_primary_consumer_evidence(
            evidence_base, data_dir, None, sound_identity=sound_identity)
        sparse = data_dir / "native_primary_sparse_record_plans.json"
        self._require_file(sparse, "composed primary sparse record plans")
        # ``materialize_cmbs_primary_records.py`` derives its ancillary-data
        # directory as ``sparse_plans.parent / "data"``.  The pack owner's
        # helper writes every ancillary document (including the plan) into one
        # data directory, so present the plan one level above that directory;
        # otherwise the producer would look under ``data/data``.  Both copies
        # are this run's own output and stay inside the isolated work root.
        producer_sparse = data_dir.parent / "native_primary_sparse_record_plans.json"
        producer_sparse.write_bytes(sparse.read_bytes())
        self.primary_sparse_plans = self._record_artifact(
            "primary_sparse_plans", producer_sparse)

    def stage_primary(self, stage: str, *, extension: Optional[Path],
                      pack_asset_index: Optional[Path],
                      appearance: Optional[Path],
                      personnel_doc: Optional[Path]) -> None:
        target = self.work / "primary" / stage
        argv: List[Any] = [
            "--repo-root", AIO_ROOT,
            "--sparse-plans", self.primary_sparse_plans,
            "--ammo-id-map", self._require_file(self.ammo_crosswalk, "Ammo crosswalk"),
            "--scope-closure", self.work / "closure" / "root_closure.json",
            "--rows-out", target / "primary_native_rows.json",
            "--bindings-out", target / "primary_native_row_bindings.json",
            "--demand-out", target / "primary_producer_demand.json",
        ]
        if self.class1_descriptors is not None:
            argv += ["--station-descriptors", self.class1_descriptors]
        requests = self.work / "closure" / "primary_weapon_requests.json"
        if requests.is_file():
            argv += ["--scope-primary-requests", requests]
        name_views = self.adapter.primary_model_name_views_path(AIO_ROOT)
        if name_views.is_file():
            argv += ["--name-views", name_views]
        if extension is not None and extension.is_file():
            argv += ["--model-view-extension", extension]
        if pack_asset_index is not None and pack_asset_index.is_file():
            argv += ["--pack-asset-index", pack_asset_index]
        if appearance is not None and appearance.is_file():
            argv += ["--scope-appearance-conditions", appearance]
        if personnel_doc is not None and personnel_doc.is_file():
            argv += ["--scope-personnel-rows", personnel_doc]
        for ordinal in self.class1_primary_ordinals:
            argv += ["--scope-source-primary-index", ordinal,
                     "--priority-source-index", ordinal]
        self._primary_last_call = {
            "stage": stage, "extension": extension,
            "pack_asset_index": pack_asset_index, "appearance": appearance,
            "personnel_doc": personnel_doc}
        self.invoke(stage, self.adapter.producer("primary_records"), argv)
        target.mkdir(parents=True, exist_ok=True)
        bindings = self._require_file(
            target / "primary_native_row_bindings.json", "primary row bindings")
        demand = self._require_file(
            target / "primary_producer_demand.json", "primary producer demand")
        self.primary_bindings = self._record_artifact(f"{stage}_bindings", bindings)
        self._record_artifact(f"{stage}_demand", demand)
        self.primary_demand_path = demand
        rows = target / "primary_native_rows.json"
        if rows.is_file():
            self.primary_rows = self._record_artifact(f"{stage}_rows", rows)

    # ------------------------------------------------------------------
    # shared 0x30 views and smallarm
    # ------------------------------------------------------------------
    def _station_native_descriptor_gate(self) -> Any:
        """Build the vehicle converter's own station-descriptor gate for this run.

        ``vehicle_row_crosswalk.Gates.descriptor`` is the single authority that
        decides whether a source station descriptor is rewritten to a host
        native descriptor id or blocks the vehicle row's station field.  The
        demand pass must read that decision instead of treating "not in the
        private class set" as "unconverted": a class-3/5/6..16 descriptor with
        an EXACT crosswalk entry whose 24-byte consumer payload equals the host
        row (except the title-local low 16 payload ordinal) is remapped to the
        host id and the host engine reads its own row.  The gate is built from
        this run's ``--desc-crosswalk`` and the same host/source executables the
        vehicle stage receives, so both stages share one resolution path.
        """
        if self._station_descriptor_gate is not None:
            return self._station_descriptor_gate
        if self._station_descriptor_gate_error is not None:
            return None
        try:
            import vehicle_row_crosswalk as vehicle_crosswalk
            self._station_descriptor_gate = vehicle_crosswalk.Gates(
                vehicle_crosswalk.Image(self.host_exe),
                vehicle_crosswalk.Image(self.source_exe),
                self.args.desc_crosswalk)
        except (OSError, ValueError, KeyError) as exc:
            self._station_descriptor_gate_error = f"{type(exc).__name__}: {exc}"
            return None
        return self._station_descriptor_gate

    def _station_native_descriptor_resolution(
            self, gate: Any, descriptor_id: int,
            source_row: bytes) -> tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Resolve one non-class-2 descriptor through the converter gate.

        The vehicle converter's descriptor gate is necessary but not
        sufficient: it excludes the title-local low 16 bits of the payload
        DWORD.  A native reuse is recorded only when *all* 24 consumer-payload
        bytes are identical AND the captured dispatch case constructs no
        runtime weapon object (case 0).  Cases 1..5 route the payload into a
        title-local table or constructor, so equal numbers there are not
        cross-title identities and the reference stays an explicit gap naming
        the differing field.  This is what keeps a case-0 class from being
        released merely because it builds no object.
        """
        import source_station_records as station
        import vehicle_row_crosswalk as vehicle_crosswalk

        source_class = int.from_bytes(source_row[4:8], "little")
        source_payload = int.from_bytes(source_row[18:22], "little")
        source_case = int.from_bytes(
            gate.source.read(station.DISPATCH_TABLE_VA
                             + source_class * station.DISPATCH_STRIDE, 4), "little")

        def failure(reason: str, detail: str,
                    host_row_bytes: Optional[bytes] = None) -> tuple[None, Dict[str, Any]]:
            candidate: Dict[str, Any] = {
                "reason": reason,
                "detail": detail,
                "source_descriptor_id": descriptor_id,
                "source_class_u32": source_class,
                "source_payload_u32": source_payload,
                "source_dispatch_case": source_case,
                "source_row_hex": source_row.hex(),
            }
            crosswalk_entry = gate.descriptor_crosswalk.get(descriptor_id)
            if crosswalk_entry is not None:
                candidate["crosswalk"] = {
                    key: crosswalk_entry.get(key)
                    for key in ("host_desc_id", "confidence", "cmbs_payload",
                                "host_payload", "notes")}
            if host_row_bytes is not None:
                candidate.update({
                    "host_descriptor_id": int(struct.unpack_from(
                        "<I", host_row_bytes, 0)[0]),
                    "host_row_hex": host_row_bytes.hex(),
                    "host_class_u32": int.from_bytes(host_row_bytes[4:8], "little"),
                    "host_payload_u32": int.from_bytes(
                        host_row_bytes[18:22], "little"),
                })
            return None, candidate

        ok, gate_note, host_id = gate.descriptor(descriptor_id)
        if not ok or host_id is None:
            return failure(
                gate_note or "unresolved",
                "vehicle_row_crosswalk.Gates.descriptor did not resolve this "
                "source descriptor to a host native row")
        host_row = gate.host_descriptor_rows[int(host_id)]
        host_class = int.from_bytes(host_row[4:8], "little")
        host_payload = int.from_bytes(host_row[18:22], "little")
        # Classes 3/5/12 resolve through the captured consumer domain rather
        # than the 22-byte payload heuristic: the low half of the +0x12 dword
        # is a title-local table/effect index there, so byte equality is not
        # the identity.  ``station_payload_domain`` compares the values the
        # captured consumers actually read; when it proves a single equal host
        # profile the gate names that host row and the resolution travels with
        # its compared values instead of the dispatch-case blanket below.
        domain_detail = (getattr(gate, "descriptor_detail", None) or {}).get(
            descriptor_id) or {}
        consumer_domain = domain_detail.get("consumer_domain") or {}
        if consumer_domain.get("native_reuse_ok") is True:
            resolved_host = consumer_domain.get("host_descriptor_id")
            if (isinstance(resolved_host, bool) or not isinstance(resolved_host, int)
                    or resolved_host != int(host_id)):
                return failure(
                    "consumer_domain_host_row_mismatch",
                    f"the captured consumer domain names host descriptor "
                    f"{resolved_host!r} but the gate returned {host_id}",
                    host_row)
            return {
                "source_descriptor_id": descriptor_id,
                "source_class_u32": source_class,
                "source_payload_u32": source_payload,
                "host_descriptor_id": int(host_id),
                "host_class_u32": host_class,
                "host_payload_u32": host_payload,
                "gate_status": gate_note,
                "source_dispatch_case": source_case,
                "host_dispatch_case": None,
                "source_row_hex": source_row.hex(),
                "host_row_hex": host_row.hex(),
                "source_consumer": {
                    "dispatch_case": source_case,
                    "payload_disposition": consumer_domain.get("route"),
                    "payload_bytes_identical": bool(consumer_domain.get(
                        "payload_bytes_identical")),
                },
                "consumer_domain": consumer_domain,
                "consumer_note": consumer_domain.get("note") or (
                    "the host descriptor was chosen by the values the captured "
                    "class-3/5/12 consumer reads, not by same-number payload "
                    "equality"),
                "source_vehicle_ids": [],
                "source_offsets": [],
                "evidence": (
                    f"vehicle_row_crosswalk.Gates.descriptor: {gate_note}; "
                    "station_payload_domain compared the captured consumer "
                    "values of the source and host rows"),
            }, None
        host_case = int.from_bytes(
            gate.host.read(vehicle_crosswalk.HOST_CLASS_DISPATCH_VA
                           + host_class * station.DISPATCH_STRIDE, 4), "little")
        if source_case != host_case:
            return failure(
                "dispatch_case_mismatch",
                f"source case {source_case} != host case {host_case}",
                host_row)
        # The converter's descriptor equality deliberately excludes the low 16
        # bits of the +0x12 payload DWORD because the ordinal is title-local.
        # That is enough to rewrite the station key, but not enough to call the
        # station's *consumed fields* done.  Native reuse is recorded only when
        # every consumer-payload byte is identical AND the captured dispatch
        # case constructs no runtime object (case 0).  For cases 1..5 the
        # payload routes into a title-local table or constructor, so equal
        # numbers are not cross-title identities and the reference stays a gap
        # with the differing field named.
        payload_differences = [
            f"+0x{offset:02X}: source {source_row[offset]:02X} host "
            f"{host_row[offset]:02X}"
            for offset in range(0x04, 0x1C)
            if source_row[offset] != host_row[offset]]
        if source_case != 0:
            rule_name = station.CASE_RULES.get(source_case, {}).get(
                "payload_disposition", "unknown_case")
            return failure(
                f"payload_routes_to_consumer_case_{source_case}",
                f"class {source_class} ({rule_name}) consumes this payload on "
                f"the captured construction/title-local-table path: host "
                f"payload {host_payload} is not the source payload "
                f"{source_payload}, and equal numbers are not a cross-title "
                f"identity",
                host_row)
        if payload_differences:
            return failure(
                "full_payload_bytes_differ",
                "case 0 builds no runtime weapon object, but descriptor bytes "
                "read by other consumers are not identical: "
                + "; ".join(payload_differences),
                host_row)
        consumer_note = (
            "host class-0 dispatch builds no runtime weapon object; unlike a "
            "bare 'no object' claim, every one of the 24 consumer-payload bytes "
            "(class, family, weight, gates, payload, secondary fields and "
            "trailing byte) is identical to the source row, so any field a "
            "consumer reads has the same value in the host row")
        return {
            "source_descriptor_id": descriptor_id,
            "source_class_u32": source_class,
            "source_payload_u32": source_payload,
            "host_descriptor_id": int(host_id),
            "host_class_u32": host_class,
            "host_payload_u32": host_payload,
            "gate_status": gate_note,
            "source_dispatch_case": source_case,
            "host_dispatch_case": host_case,
            "source_row_hex": source_row.hex(),
            "host_row_hex": host_row.hex(),
            "source_consumer": {
                "dispatch_case": source_case,
                "payload_disposition": "no_runtime_object_constructed",
                "payload_bytes_identical": True,
            },
            "consumer_note": consumer_note,
            "source_vehicle_ids": [],
            "source_offsets": [],
            "evidence": (
                "vehicle_row_crosswalk.Gates.descriptor with this run's "
                "--desc-crosswalk resolved the source row to the host id, and "
                "all 24 consumer-payload bytes are byte-identical.  Both "
                "dispatch tables carry case 0, which constructs no runtime "
                "weapon object; the converted station key carries the host "
                "descriptor id, so every field a consumer reads has the host "
                "row's identical value"),
        }, None

    def _station_class2_required_classes(self) -> List[int]:
        """Source SmallArm classes demanded by stations and vehicle carried weapons.

        The native vehicle row carries a 20-slot station descriptor list
        (source base 0x16C6, stride 0x76).  A referenced descriptor's class and
        payload come from the source PE's proven 79-row id-first extent, and a
        class-2 payload is the source smallarm table id the launcher constructor
        stores (source_station_records.parameter_demand's
        ``source_row_read``).  Those rows are real smallarm demands even when no
        D40 row names the class, so they must reach the smallarm producer's
        ``--require-class``.  Only vehicles in this run's closure are walked;
        no descriptor or class outside the run's own rows is added.  Payloads
        the native entry clamp turns into a no-weapon state (0 and >28) and the
        unresolved 28 context selection contribute no class and are carried as
        explicit gaps, never guessed.

        The row's separate +0x254A/+0x2552 kind-1 records also demand SmallArm
        rows, with required owner=0 model rigs; they are not mounted-only usages.

        The same document carries the explicit per-class usages the converter
        reads: every class-2 descriptor is a mounted consumer (the constructor
        passes the vehicle as owner), which is the only evidence that can make
        its model optional.  A non-class-2 station reference is attributed by
        the same vehicle-converter descriptor gate this run will apply to the
        station key, never by its class name or number:

        * a descriptor the gate resolves to a host native row with all 24
          consumer-payload bytes identical and captured dispatch case 0 is a
          real native reuse.  Case 0 builds no runtime weapon object, and every
          byte another consumer reads is identical, so the converted vehicle
          row's host descriptor id loses nothing; this is recorded per
          descriptor and contributes no unconverted class.  A resolved host row
          whose payload is consumed by case 1..5 (mortar, owner0 mount-list,
          ammo-type pool) or a case-0 row with any differing payload byte is
          NOT a complete disposition and stays a gap with the rejected host
          candidate recorded;
        * classes 1/2/11/14 belong to the pack's private station row producer;
          their per-row gaps are reported by that producer and the vehicle
          converter, not by this demand pass;
        * anything else stays a typed gap.  A case-0 class alone is not a
          release: its captured branch builds no runtime weapon object, but
          that does not dispose the descriptor's other 20 payload bytes, and
          without a host native row this run installs no station row for the
          descriptor.  A consumed-but-unmapped payload (class-3 mortar,
          class-4/5 owner0 mount-list) or an unresolved rule is carried with
          its concrete gate status, so a class-2-only conversion is never
          reported as a complete vehicle.
        """
        if self.station_class2_classes is not None:
            return self.station_class2_classes
        if not self.needs.get("vehicles"):
            self.station_class2_classes = []
            return self.station_class2_classes
        stage1 = self.work / "stage1" / f"{self.title}_stage1.json"
        closure_path = self.work / "closure" / "root_closure.json"
        if not stage1.is_file() or not closure_path.is_file():
            raise ImportFailure(
                "smallarm class-2 station demand needs this run's stage1 rows and closure: "
                f"{stage1}, {closure_path}")
        closure = _load_json(closure_path)
        vehicle_ids = {
            int(value) for value in closure.get("vehicle_ids") or []
            if isinstance(value, int) and not isinstance(value, bool)}
        if not vehicle_ids:
            self.station_class2_classes = []
            return self.station_class2_classes
        from export_materialized_vehicle_records import station_bindings
        from materialize_primary_and_ammo_pack import STATION_PACK_PRIVATE_CLASSES
        source_parser_mod = importlib.import_module(
            Path(self.adapter.producer("source_parser")).stem
        )
        import source_station_records as station
        extent = station.read_source_descriptor_extent(source_parser_mod.MiniPE(str(self.source_exe)))
        descriptor_rows = extent["rows"]
        stage1_document = _load_json(stage1)
        converted_classes = set(STATION_PACK_PRIVATE_CLASSES)
        owners: Dict[int, List[int]] = {}
        carried_by_class: Dict[int, Dict[str, Any]] = {}
        unresolved: List[Dict[str, Any]] = []
        descriptor_evidence: List[Dict[str, Any]] = []
        unconverted: Dict[int, List[Dict[str, Any]]] = {}
        case0_unresolved: Dict[int, List[Dict[str, Any]]] = {}
        dispositions: Dict[int, Dict[str, Any]] = {}
        source_side: Dict[tuple[int, int], Dict[str, Any]] = {}
        native_descriptors: Dict[int, Dict[str, Any]] = {}
        native_failures: Dict[int, Dict[str, Any]] = {}
        native_gate = self._station_native_descriptor_gate()
        native_gate_error = self._station_descriptor_gate_error
        for row in stage1_document.get("rows") or []:
            source_vehicle_id = row.get("id")
            if (isinstance(source_vehicle_id, bool)
                    or not isinstance(source_vehicle_id, int)
                    or source_vehicle_id not in vehicle_ids):
                continue
            effective = bytes.fromhex(row["effective_hex"])
            for offset in (0x254A, 0x2552):
                kind, weapon_id, count = struct.unpack_from("<Ihh", effective, offset)
                if weapon_id == 0 or count == 0:
                    break
                if kind != 1 or weapon_id < 0:
                    continue  # the row converter refuses unsupported active identities
                usage = carried_by_class.setdefault(weapon_id, {
                    "consumer": "vehicle_carried_weapon_owner0",
                    "required": True,
                    "source_smallarm_ids": [weapon_id],
                    "source_vehicle_ids": [],
                    "source_offsets": [],
                    "evidence": (
                        "source FUN_0075FC10 row+0x254A/+0x2552 kind 1 -> "
                        "FUN_005C4D40(...,0,4); host FUN_00757F60 "
                        "row+0x2472/+0x247A -> FUN_005BEA30(...,0,4). "
                        "The owner=0 path requires the independent model rig."),
                })
                if source_vehicle_id not in usage["source_vehicle_ids"]:
                    usage["source_vehicle_ids"].append(source_vehicle_id)
                cell = f"+0x{offset:04X}"
                if cell not in usage["source_offsets"]:
                    usage["source_offsets"].append(cell)
            for binding in station_bindings(row):
                descriptor_id = int(binding["source_descriptor_id"])
                raw = descriptor_rows.get(descriptor_id)
                if raw is None:
                    # Outside the producer's proven extent: the vehicle
                    # converter's own descriptor gate reports the row; this
                    # demand pass never invents a class for it.
                    continue
                category = int.from_bytes(raw[4:8], "little")
                payload = int.from_bytes(raw[18:22], "little")
                if category != station.STATION_CLASS2_DESCRIPTOR_CLASS:
                    if category in converted_classes:
                        # Another private station class this pack converts; it
                        # contributes no smallarm demand.
                        continue
                    if descriptor_id in native_descriptors:
                        record = native_descriptors[descriptor_id]
                        if source_vehicle_id not in record["source_vehicle_ids"]:
                            record["source_vehicle_ids"].append(source_vehicle_id)
                        if binding["source_offset"] not in record["source_offsets"]:
                            record["source_offsets"].append(binding["source_offset"])
                        continue
                    if descriptor_id not in native_failures:
                        if native_gate is None:
                            native_failures[descriptor_id] = {
                                "reason": "native_descriptor_gate_unavailable",
                                "detail": native_gate_error or "no gate",
                                "source_descriptor_id": descriptor_id,
                                "source_row_hex": raw.hex(),
                            }
                        else:
                            record, failure = self._station_native_descriptor_resolution(
                                native_gate, descriptor_id, raw)
                            if record is not None:
                                record["source_vehicle_ids"].append(source_vehicle_id)
                                record["source_offsets"].append(binding["source_offset"])
                                native_descriptors[descriptor_id] = record
                                continue
                            native_failures[descriptor_id] = failure or {
                                "reason": "unresolved",
                                "source_descriptor_id": descriptor_id}
                    failure = native_failures[descriptor_id]
                    # The vehicle converter's gate does not resolve this
                    # descriptor to a host native row.  "Not in the private
                    # set" is not a conversion, and a case-0 class alone is
                    # not a release: its captured branch builds no runtime
                    # weapon object, but that does not dispose the other 20
                    # payload bytes.  The reference stays a concrete gap with
                    # the gate status, the captured consumer disposition and,
                    # for class 4/5, the source-side owner0 smallarm demand.
                    disposition = _station_class_consumer_disposition(category)
                    dispositions[category] = disposition
                    gate_note = failure.get("reason") or "unresolved"
                    entry = {
                        "source_vehicle_id": source_vehicle_id,
                        "source_descriptor_id": descriptor_id,
                        "source_offset": binding["source_offset"],
                        "class": category,
                        "payload_u32": payload,
                        "native_resolution": "none",
                        "native_gate_status": gate_note,
                        "native_gate_detail": failure.get("detail"),
                        "native_host_candidate": {
                            key: failure[key] for key in (
                                "host_descriptor_id", "host_class_u32",
                                "host_payload_u32", "host_row_hex", "crosswalk")
                            if key in failure},
                        "payload_disposition": disposition["payload_disposition"],
                        "payload_evidence_grade": disposition["payload_evidence_grade"],
                        "payload_target_domain": disposition["payload_target_domain"],
                        "payload_note": disposition["payload_note"],
                    }
                    if category in MOUNT_LIST_OWNER0_STATION_CLASSES and payload:
                        # Latent source-side owner0 dependency: this descriptor's
                        # payload is the smallarm id the mount-list path would
                        # construct with owner=0.  Keyed by the smallarm class so
                        # the smallarm producer can report it next to that class,
                        # but never merged into class_usages (the current host
                        # pack does not convert class 4/5).
                        record = source_side.setdefault((category, payload), {
                            "consumer": f"station_class{category}_mount_owner0",
                            "required": True,
                            "host_converted": False,
                            "source_smallarm_ids": [payload],
                            "source_vehicle_ids": [],
                            "source_descriptor_ids": [],
                            "evidence": (f"{disposition['payload_note']}; "
                                         f"native descriptor gate: {gate_note}"),
                        })
                        if source_vehicle_id not in record["source_vehicle_ids"]:
                            record["source_vehicle_ids"].append(source_vehicle_id)
                        if descriptor_id not in record["source_descriptor_ids"]:
                            record["source_descriptor_ids"].append(descriptor_id)
                    if disposition["payload_disposition"] == (
                            "no_runtime_object_constructed"):
                        entry["case0_scope_note"] = (
                            "the captured case-0 branch builds no runtime weapon "
                            "object and no captured consumer reads record+0x0E; "
                            "that does not dispose the other 20 payload bytes, and "
                            "without a host native row this run installs no station "
                            "row for the descriptor, so the reference stays blocked")
                        bucket = case0_unresolved.setdefault(category, [])
                        if entry not in bucket:
                            bucket.append(entry)
                    bucket = unconverted.setdefault(category, [])
                    if entry not in bucket:
                        bucket.append(entry)
                    continue
                if payload == 0 or payload > 28:
                    continue  # native no-weapon-object state; no row is read
                if payload == 28:
                    unresolved.append({
                        "source_descriptor_id": descriptor_id,
                        "payload_u32": payload,
                        "resolution": "unresolved_context_selection",
                        "source_vehicle_id": source_vehicle_id,
                    })
                    continue
                owners.setdefault(payload, [])
                if source_vehicle_id not in owners[payload]:
                    owners[payload].append(source_vehicle_id)
                descriptor_evidence.append({
                    "source_vehicle_id": source_vehicle_id,
                    "source_descriptor_id": descriptor_id,
                    "source_offset": binding["source_offset"],
                    "class": category,
                    "payload_u32": payload,
                })
        classes = sorted(set(owners) | set(carried_by_class))
        class_usages: Dict[str, List[Dict[str, Any]]] = {}
        for class_id in classes:
            edges_for = [edge for edge in descriptor_evidence
                         if edge["payload_u32"] == class_id]
            class_usages[str(class_id)] = [{
                "consumer": "station_class2_mounted",
                "required": False,
                "source_smallarm_ids": [class_id],
                "source_vehicle_ids": sorted({edge["source_vehicle_id"]
                                              for edge in edges_for}),
                "source_descriptor_ids": sorted({edge["source_descriptor_id"]
                                                 for edge in edges_for}),
                "source_offsets": sorted({edge["source_offset"]
                                          for edge in edges_for}),
                "evidence": (
                    "class-2 construction passes the vehicle as owner; the mounted "
                    "object does not build the model rig or read +0x178 (host "
                    "FUN_00757B80 case4 -> FUN_005BACA0; source FUN_0075F8A0 case4 "
                    "-> FUN_005C4D40)"),
            }] if edges_for else []
            if class_id in carried_by_class:
                usage = carried_by_class[class_id]
                usage["source_vehicle_ids"].sort()
                usage["source_offsets"].sort()
                class_usages[str(class_id)].append(usage)
        source_side_by_smallarm: Dict[int, List[Dict[str, Any]]] = {}
        for (_category, payload), record in sorted(source_side.items()):
            clean = dict(record)
            clean["source_vehicle_ids"] = sorted(clean["source_vehicle_ids"])
            clean["source_descriptor_ids"] = sorted(clean["source_descriptor_ids"])
            source_side_by_smallarm.setdefault(payload, []).append(clean)
        native_descriptor_document: Dict[str, Dict[str, Any]] = {}
        for descriptor_id, record in sorted(native_descriptors.items()):
            clean = dict(record)
            clean["source_vehicle_ids"] = sorted(clean["source_vehicle_ids"])
            clean["source_offsets"] = sorted(clean["source_offsets"])
            native_descriptor_document[str(descriptor_id)] = clean
        target = self.work / "smallarm" / "station_class2_demand.json"
        _write_json(target, {
            "schema": "aio.cmx2.station-class2-demand.v1",
            "source_exe": str(self.source_exe),
            "stage1": str(stage1),
            "closure": str(closure_path),
            "descriptor_table": {
                "physical_base_va": "0x%08X" % station.DESCRIPTOR_PHYSICAL_TABLE_VA,
                "row_count_proven": station.DESCRIPTOR_ROW_COUNT_PROVEN,
            },
            "native_descriptor_gate": {
                "crosswalk": str(self.args.desc_crosswalk),
                "host_exe": str(self.host_exe),
                "source_exe": str(self.source_exe),
                "function": "vehicle_row_crosswalk.Gates.descriptor",
                "status": ("available" if native_gate is not None
                           else "unavailable: " + (native_gate_error or "no gate")),
                "rule": (
                    "the same descriptor gate the vehicle converter applies to "
                    "station[i].descriptor_id and the cross-station reference "
                    "lists, plus a stricter field test: a native reuse needs an "
                    "EXACT crosswalk row, all 24 consumer-payload bytes identical, "
                    "and a captured dispatch case 0 (no runtime object).  A "
                    "resolved host row whose payload is consumed by case 1..5 "
                    "stays a gap naming the differing payload field, and a case-0 "
                    "row with any differing payload byte stays a gap too"),
            },
            "required_classes": classes,
            "owners_by_class": {str(key): value for key, value in sorted(owners.items())},
            "class_usages": class_usages,
            "edges": descriptor_evidence,
            "unresolved_context_selections": unresolved,
            "native_station_descriptors": native_descriptor_document,
            "unconverted_station_classes": {
                str(key): value for key, value in sorted(unconverted.items())},
            "case0_unresolved_station_classes": {
                str(key): value for key, value in sorted(case0_unresolved.items())},
            "station_class_dispositions": {
                str(key): value for key, value in sorted(dispositions.items())},
            "source_side_owner0_usages": {
                str(key): value for key, value in sorted(source_side_by_smallarm.items())},
            "rule": (
                "class-2 station descriptors and active kind-1 carried-weapon slots "
                "in this run's stage1 vehicle rows contribute required SmallArm classes; "
                "the SmallArm producer keeps "
                "its own per-class rejection as a typed gap.  The class_usages block is "
                "the explicit, sourced mounted-only evidence: no class is downgraded "
                "from an empty D40 list, and an owner0/D40/unknown usage stays required. "
                "A non-class-2 descriptor is resolved through the same vehicle-converter "
                "descriptor gate this run applies to the station key, but the demand "
                "pass is stricter: native reuse needs all 24 consumer-payload bytes "
                "identical and a captured dispatch case 0.  Case 1..5 payloads route "
                "into a title-local table or constructor, so equal numbers are not a "
                "cross-title identity; those references keep the concrete gate reason "
                "and the host candidate that was rejected.  Classes 1/2/11/14 stay with "
                "the private station row producer, and a case-0 class alone is never a "
                "release: a single differing payload byte keeps it a typed gap"),
        })
        if unresolved:
            self.gaps.append({
                "stage": "smallarm_launcher_demand",
                "code": "STATION_CLASS2_PAYLOAD_CONTEXT_UNRESOLVED",
                "rows": unresolved,
                "document": str(target),
            })
        if unconverted:
            self.gaps.append({
                "stage": "smallarm_launcher_demand",
                "code": "STATION_SOURCE_CLASSES_NOT_CONVERTED",
                "classes": {str(key): value for key, value in sorted(unconverted.items())},
                "class_dispositions": {
                    str(key): dispositions[key] for key in sorted(unconverted)
                    if key in dispositions},
                "native_reused_descriptors": {
                    str(key): {
                        "host_descriptor_id": value["host_descriptor_id"],
                        "class": value["source_class_u32"],
                        "gate_status": value["gate_status"],
                        "source_vehicle_ids": sorted(value["source_vehicle_ids"]),
                    } for key, value in sorted(native_descriptors.items())},
                "case0_unresolved_classes": {
                    str(key): value for key, value in sorted(case0_unresolved.items())},
                "converted_classes": sorted(converted_classes),
                "reason": (
                    "these station descriptors are referenced by this run's vehicle "
                    "rows and do not satisfy the demand pass's native-reuse test "
                    "(all 24 consumer-payload bytes identical to a host row reached "
                    "through the same vehicle-converter gate, with captured dispatch "
                    "case 0), nor do they belong to the pack's private station class "
                    "set.  Each entry keeps the concrete reason: class 3/5 payloads "
                    "route into a title-local mortar/ammo or owner0 construction, and "
                    "a case-0 descriptor (class 12 here) has a differing payload byte "
                    "that no 'no weapon object' argument disposes.  Their vehicle "
                    "station field stays blocked with the rejected host candidate and "
                    "the source-side owner0/dependency fields recorded.  Classes "
                    "1/2/11/14 are handled by the private station row producer; their "
                    "per-row gaps are reported there and by the vehicle converter, "
                    "not by this demand pass"),
                "document": str(target),
            })
        self._record_artifact("station_class2_demand", target)
        self.station_class2_classes = classes
        return classes

    def _station_smallarm_ammo_demand(self) -> Optional[Path]:
        """Put the class-2 stations' smallarm Ammo ids into this run's root closure.

        A class-2 station payload names a source smallarm row that no D40
        template necessarily reaches, so the root closure's
        ``needed_smallarm_ammo_ids`` can omit that row's +0x54 Ammo list.  The
        smallarm consumer still reads those Ammo ids, so the same root closure
        the Ammo producer already consumes must carry them before the pass
        runs.  The references are decoded by the existing typed smallarm parser
        (``closure_source_catalog._smallarm_ammo_list_needs``: zero id stops,
        one full owned row, two provenance floats) from the same wave-71
        capture the smallarm producer reads; this method adds no second slot
        parser and no id allowlist.  The typed document is kept as run
        evidence, and its ids are merged into the closure's existing
        ``needed_smallarm_ammo_ids`` (template refs stay untouched).
        """
        if self.station_smallarm_ammo_demand is not None:
            return self.station_smallarm_ammo_demand
        classes = self._station_class2_required_classes()
        if not classes:
            return None
        target = self.work / "smallarm" / "station_class2_ammo_demand.json"
        smallarm_converter = importlib.import_module(
            Path(self.adapter.producer("smallarm")).stem
        )
        from closure_source_catalog import (
            SMALLARM_VIEW_OFFSET_IN_CAPTURE, _smallarm_ammo_list_needs)
        capture_path = self._smallarm_capture()
        _capture, source_rows = smallarm_converter.load_capture_source_rows(capture_path)
        references: List[Dict[str, Any]] = []
        classes_document: List[Dict[str, Any]] = []
        missing_rows: List[int] = []
        for class_id in classes:
            raw = source_rows.get(class_id)
            if raw is None:
                missing_rows.append(class_id)
                continue
            # The capture rows start at the indexed record base; the typed
            # parser takes the consumers' view, which starts 0x20 bytes into
            # that record (the same view the equipment capture stores).
            view = raw[SMALLARM_VIEW_OFFSET_IN_CAPTURE:]
            record = {"raw_bytes": list(view), "stride_bytes": len(view)}
            found = _smallarm_ammo_list_needs(
                class_id, record,
                f"station class-2 demand source smallarm {class_id}")
            for reference in found:
                references.append({
                    "source_smallarm_id": class_id,
                    "slot_index": reference["slot_index"],
                    "ammo_id": reference["ammo_id"],
                    "ammo_identity_domain": reference["ammo_identity_domain"],
                    "quantity_f32": reference["quantity_f32"],
                    "clamp_compare_value_f32": reference["clamp_compare_value_f32"],
                    "source_ref": reference["source_ref"],
                    "consumer": reference["consumer"],
                })
            classes_document.append({
                "source_smallarm_id": class_id,
                "ammo_ids": sorted({int(reference["ammo_id"]) for reference in found}),
            })
        if missing_rows:
            self.gaps.append({
                "stage": "ammo",
                "code": "STATION_CLASS2_SMALLARM_SOURCE_ROW_MISSING",
                "source_smallarm_ids": missing_rows,
                "reason": (
                    "the wave-71 smallarm capture has no row for a class-2 station's "
                    "stored smallarm id; its +0x54 Ammo list cannot be requested and "
                    "the smallarm producer reports the missing row independently"),
                "capture": str(capture_path),
            })
        if not references:
            # Classes with no Ammo list add no Ammo demand; the closure's own
            # Ammo demand stays untouched.
            return None
        _write_json(target, {
            "schema": "aio.cmx2.smallarm-ammo-demand.v1",
            "source_title": self.adapter.upper_title,
            "target_title": "CMSF2",
            "demand_kind": "station_class2_smallarm",
            "source_capture": str(capture_path),
            "classes": classes_document,
            "demanded_source_smallarm_ids": classes,
            "references": references,
            "rule": (
                "these are the +0x54 Ammo list references of the smallarm rows this "
                "run's class-2 station descriptors select; the ids are "
                f"{self.adapter.upper_title}.Ammo row "
                "indices read by the same smallarm consumer and are merged into this "
                "run's root closure needed_smallarm_ammo_ids, never an id allowlist"),
        })
        # The producer reads the closure, so the same run's closure is the one
        # place the new demand must land.  Existing template-derived ids are
        # preserved; the summary count and a typed provenance block record the
        # supplement instead of pretending the templates carried it.
        closure_path = self.work / "closure" / "root_closure.json"
        closure = _load_json(closure_path)
        existing = sorted({int(value) for value
                           in closure.get("needed_smallarm_ammo_ids") or []
                           if isinstance(value, int) and not isinstance(value, bool)})
        added = sorted({int(reference["ammo_id"]) for reference in references})
        merged = sorted(set(existing) | set(added))
        closure["needed_smallarm_ammo_ids"] = merged
        summary = closure.get("summary")
        if not isinstance(summary, dict):
            summary = {}
            closure["summary"] = summary
        summary["smallarm_ammo_reference_count"] = len(merged)
        supplement = closure.get("supplemental_needs")
        if not isinstance(supplement, dict):
            supplement = {}
            closure["supplemental_needs"] = supplement
        supplement["station_class2_smallarm_ammo"] = {
            "demand_document": str(target),
            "source_smallarm_ids": classes,
            "ammo_ids": added,
            "references": len(references),
            "closure_ids_before": existing,
            "closure_ids_after": merged,
            "rule": (
                "class-2 station descriptors select these smallarm rows; their "
                "+0x54 Ammo ids are read by the same smallarm consumer as the "
                "template-derived ids and join the root Ammo request set"),
        }
        _write_json(closure_path, closure)
        self.closure = closure
        self._record_artifact("station_class2_ammo_demand", target)
        self.station_smallarm_ammo_demand = target
        return target

    def _ensure_launcher_demand(self) -> Path:
        if self.launcher_demand is not None:
            return self._require_file(self.launcher_demand, "explicit launcher demand")
        target = self.work / "smallarm" / "launcher_demand.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        argv: List[Any] = [
            "--launcher-demand-only",
            "--launcher-demand-out", target,
            "--capture", self._smallarm_capture(),
            "--source-exe", self.source_exe,
            "--host-exe", self.host_exe,
            "--closure", self.work / "closure" / "root_closure.json",
            "--source-record-input", self.source_export,
        ]
        if self.equipment_capture is not None:
            argv += ["--equipment-capture", self.equipment_capture]
        for d40_id in self.needs["d40"]:
            argv += ["--d40-id", d40_id]
        # Class-2 station descriptors referenced by this run's own vehicle rows
        # demand their stored smallarm class even when no D40 row names it; the
        # classes come from the source table via this run's stage1 rows, never
        # from a descriptor/class allowlist.  The same document carries the
        # explicit sourced mounted-only usages the converter reads.
        station_classes = self._station_class2_required_classes()
        for class_id in station_classes:
            argv += ["--require-class", class_id]
        station_usage = self.work / "smallarm" / "station_class2_demand.json"
        if station_usage.is_file():
            argv += ["--station-class2-demand", station_usage]
        # The demand-only mode returns 2 when a demanded launcher tag is
        # rejected; that is its typed answer (the document is written first),
        # not a stage crash.  The rejected tags stay a typed gap and the full
        # smallarm run reports the affected classes again.
        self.invoke("smallarm_launcher_demand", self.adapter.producer("smallarm"), argv,
                    ok=(0, 2),
                    note="exit 2 = demanded launcher tag(s) rejected; the typed document is written")
        document = _load_json(self._require_file(target, "launcher tag demand"))
        if document.get("schema") != "aio.cmx2.launcher-tag-demand.v1":
            raise ImportFailure(
                f"launcher demand declares {document.get('schema')!r}, expected "
                "aio.cmx2.launcher-tag-demand.v1")
        rejected = document.get("rejected_tags") or []
        if rejected:
            self.gaps.append({
                "stage": "smallarm_launcher_demand",
                "code": "LAUNCHER_TAGS_REJECTED",
                "rejected_tags": rejected,
                "document": str(target),
            })
        self.launcher_demand = self._record_artifact("launcher_demand", target)
        return self.launcher_demand

    def stage_weapon_slices(self) -> None:
        d38 = self.needs["d38"]
        d40 = self.needs["d40"]
        if not d38 and not d40:
            return
        equip_rel = self.adapter.equipment_capture_path(self.db_dir)
        capture = self._require_file(
            equip_rel,
            f"{self.adapter.upper_title} equipment capture for the weapon slice producer",
            str(equip_rel.relative_to(self.db_dir)))
        target = self.work / "weapons"
        merged = target / f"{self.title}_equipment_with_weapon_slices.json"
        argv: List[Any] = [
            "--source-exe", self.source_exe,
            "--source-fields", self.adapter.source_fields_path(self.source_export),
            "--equipment-capture", capture,
            "--out", target / "weapons.json",
            "--slices-out", target / "weapon_consumer_slices.json",
            "--merged-capture-out", merged,
            "--report-out", target / "report.json",
        ]
        for source_id in d38:
            argv += ["--require-slice", f"d38:{source_id}"]
        for source_id in d40:
            argv += ["--require-slice", f"d40:{source_id}"]
        self.invoke("weapon_slices", self.adapter.producer("weapons"), argv)
        self.weapon_slices = self._record_artifact(
            "weapon_consumer_slices",
            self._require_file(target / "weapon_consumer_slices.json",
                               "weapon consumer slices for the pack's equipment projections"))
        self.equipment_capture = self._record_artifact(
            "weapon_slice_equipment_capture",
            self._require_file(merged, "merged equipment capture with weapon slices"))

    def _smallarm_capture(self) -> Path:
        wave71 = AIO_ROOT / "analysis/porting_wave71_smallarm_rows.json"
        if wave71.is_file():
            return wave71
        sa_path = self.adapter.smallarm_capture_path(self.db_dir)
        return self._require_file(
            sa_path,
            "smallarm kind-1 capture",
            str(sa_path.relative_to(self.db_dir)))

    def _ammo_private_views(self) -> Path:
        """This run's Ammo private 0x28 demand, including a legitimate empty rows list.

        The shared-view producer needs the document itself: a missing path is
        refused, while ``rows: []`` is the real "no private Ammo view was
        demanded" result the Ammo producer writes for this closure.  Passing a
        default or stale document instead would stage views this run does not
        own, and ``--without-ammo`` would hide a genuinely missing input.
        """
        path = self._require_file(
            (self.ammo_dir / "ammo_private_model_views.json") if self.ammo_dir else None,
            "Ammo private model views from this run's Ammo producer",
            "stage_ammo writes it beside the crosswalk")
        rows = _load_json(path).get("rows")
        if not isinstance(rows, list):
            raise ImportFailure(
                f"Ammo private model views carry no rows list: {path}")
        return path

    def stage_shared_views(self, demand: Path, *, overwrite: bool) -> None:
        stage = "shared_model_views" + ("_rerun" if overwrite else "")
        target = self.shared_dir or (self.work / "shared_model_views")
        argv: List[Any] = [
            "--shared-view-assets",
            "--primary-demand", demand,
            "--ammo-private-model-views", self._ammo_private_views(),
            "--output-dir", target,
            "--host-exe", self.host_exe,
            "--source-manifest", self._source_manifest(),
        ]
        # The shared-view producer has no CompleteFormation-era input defaults.
        # Feed this run's own documents; omit optional documents this run does
        # not produce instead of passing a sentinel path.
        name_views = self.adapter.primary_model_name_views_path(AIO_ROOT)
        if name_views.is_file():
            argv += ["--primary-model-name-views", name_views]
        requests = self.work / "closure" / "primary_weapon_requests.json"
        if requests.is_file():
            argv += ["--primary-requests", requests]
        if self.primary_bindings is not None:
            argv += ["--class1-bindings", self.primary_bindings]
        appearance_rows = self.appearance_rows
        if appearance_rows is not None and appearance_rows.is_file():
            argv += ["--appearance-rows", appearance_rows]
        if self.needs["smallarm"]:
            argv += ["--launcher-demand", self._ensure_launcher_demand()]
        else:
            argv.append("--without-launcher")
        if self.args.vehicle_tag_context is not None:
            argv += ["--tag-context", self.args.vehicle_tag_context.resolve()]
        if overwrite or (target.exists() and any(target.iterdir())):
            argv.append("--overwrite")
        self.invoke(stage, self.adapter.producer("primary_models"), argv)
        self.shared_dir = target
        for name in ("name_view_union.json", "primary_model_view_extension.json",
                     "launcher_tag_view_mapping.json", "ammo_model_view_asset_registry.json",
                     "pack_asset_index.json"):
            self._require_file(target / "data" / name, f"shared view output {name}")
        report_path = target / "report.json"
        if report_path.is_file():
            self._record_artifact(f"{stage}_report", report_path)
            report = _load_json(report_path)
            missing = report.get("required_missing_source_models") or []
            unresolved = report.get("required_unresolved") or []
            if missing or unresolved:
                self.gaps.append({
                    "stage": stage,
                    "code": "SHARED_VIEW_REQUIRED_ASSET_MISSING",
                    "missing_source_models": missing,
                    "required_unresolved": unresolved,
                    "document": str(report_path),
                })
        self._record_artifact("shared_views", target)

    def _source_manifest(self) -> Path:
        return self._require_file(
            self.args.source_manifest or self.adapter.source_manifest_path(AIO_ROOT),
            f"{self.adapter.upper_title} resource manifest for shared model views",
            "--source-manifest")

    def stage_smallarm(self) -> None:
        if self.shared_dir is None:
            raise ImportFailure(
                "smallarm rows need a shared name-view union, but no shared model-view run "
                "produced one (the closure has launcher tags without a primary demand)")
        target = self.work / "smallarm"
        union_path = target / "data" / "smallarm_union.json"
        argv: List[Any] = [
            "--capture", self._smallarm_capture(),
            "--source-record-input", self.source_export,
            "--closure", self.work / "closure" / "root_closure.json",
            "--ammo-crosswalk", self._require_file(self.ammo_crosswalk, "Ammo crosswalk"),
            "--name-view-union", self.shared_dir / "data" / "launcher_tag_view_mapping.json",
            "--name-namespace", self.name_namespace,
            "--source-exe", self.source_exe,
            "--host-exe", self.host_exe,
            "--output", target / "smallarm_records.json",
            "--pack-data", union_path,
            "--asset-index", self._require_file(
                self.shared_dir / "data" / "pack_asset_index.json",
                "shared pack asset index for the smallarm asset verification"),
            "--asset-root", self._require_dir(
                self.shared_dir / "assets",
                "shared model-view asset root (assets/models and assets/textures)"),
        ]
        if self.equipment_capture is not None:
            argv += ["--equipment-capture", self.equipment_capture]
        for d40_id in self.needs["d40"]:
            argv += ["--d40-id", d40_id]
        # Same-run class-2 station demand: these classes are real smallarm
        # requirements even when no D40 row names them, and the producer keeps
        # every per-class rejection as its own typed gap.  The same document
        # carries the explicit sourced mounted-only usages: a mounted-only
        # class needs no independent MDR, while a required class whose model is
        # absent keeps the shared-view required gap and fails hard.
        station_classes = self._station_class2_required_classes()
        for class_id in station_classes:
            argv += ["--require-class", class_id]
        station_usage = self.work / "smallarm" / "station_class2_demand.json"
        if station_usage.is_file():
            argv += ["--station-class2-demand", station_usage]
        # ``--aio-private-sound`` is unconditional here, not tied to who produced
        # the export: ``stage_pack`` hands ``--sound-export-dir`` (automatic or
        # operator) to the same consumer, and ``_compose_primary_plans`` already
        # retargets the primary rows through that export's identity map.  The
        # smallarm rows therefore use the same private identity.  Reaching this
        # stage means the sound domain exists (``needs["primary"]`` plus a
        # non-empty pass-A view demand is enforced above), and a definition the
        # export does not carry fails closed in ``close_sound_export`` or in the
        # pack stage -- never a silent host-index fallback.
        argv += ["--aio-private-sound"]
        self.invoke("smallarm", self.adapter.producer("smallarm"), argv)
        self.smallarm_records = self._record_artifact(
            "smallarm_records", self._require_file(target / "smallarm_records.json",
                                                   "smallarm records"))
        self.smallarm_union = self._record_artifact(
            "smallarm_union", self._require_file(union_path, "smallarm union"))
        self.smallarm_dir = target
        document = _load_json(self.smallarm_records)
        # The smallarm stage re-runs after every shared-view/Ammo reallocation;
        # the latest document is the one the pack consumes, so its gaps replace
        # the previous observation instead of accumulating stale duplicates.
        self.gaps = [gap for gap in self.gaps
                     if gap.get("code") not in (
                         "SMALLARM_CLASS_TARGET_MISSING",
                         "SMALLARM_CLASS_REJECTED",
                         "SMALLARM_PRIVATE_ROW_UNRESOLVED_FIELDS")]
        demanded = set(self.needs["d40"])
        for class_key, entry in sorted(
                (document.get("d40_class_targets") or {}).items()):
            if not isinstance(entry, dict):
                continue
            covered = {int(value) for value in entry.get("d40_ids") or []
                       if isinstance(value, int) and not isinstance(value, bool)}
            hit = sorted(covered & demanded)
            if not hit:
                continue
            if entry.get("target_smallarm_id") is None:
                self.gaps.append({
                    "stage": "smallarm",
                    "code": "SMALLARM_CLASS_TARGET_MISSING",
                    "d40_ids": hit,
                    "class_id": class_key,
                    "status": entry.get("status") or entry.get("candidate_status"),
                    "native_smallarm_id": entry.get("native_smallarm_id"),
                    "candidate_native_smallarm_id": entry.get("candidate_native_smallarm_id"),
                    "document": str(self.smallarm_records),
                })
        for rejected in document.get("rejected_classes") or []:
            if isinstance(rejected, dict):
                ids = {int(value) for value in rejected.get("d40_ids") or []
                       if isinstance(value, int) and not isinstance(value, bool)}
                if ids & demanded or not ids:
                    self.gaps.append({
                        "stage": "smallarm",
                        "code": "SMALLARM_CLASS_REJECTED",
                        "class_id": rejected.get("class_id"),
                        "source_smallarm_id": rejected.get("source_smallarm_id"),
                        "d40_ids": sorted(ids),
                        "reason": rejected.get("reason"),
                        "message": rejected.get("message"),
                        "document": str(self.smallarm_records),
                    })
            elif isinstance(rejected, (int, str)):
                self.gaps.append({
                    "stage": "smallarm",
                    "code": "SMALLARM_CLASS_REJECTED",
                    "class_id": rejected,
                    "document": str(self.smallarm_records),
                })
        unresolved_rows = []
        for row in document.get("rows") or []:
            if not isinstance(row, dict):
                continue
            private = row.get("private_row")
            if not isinstance(private, dict):
                continue
            unresolved = [field for field in private.get("unresolved_fields") or []
                          if isinstance(field, dict)]
            if not unresolved:
                continue
            unresolved_rows.append({
                "source_smallarm_id": row.get("source_smallarm_id"),
                "union_row_index": private.get("target_private_row_index"),
                "union_row_id": private.get("target_private_token"),
                "row_status": row.get("status"),
                "runtime_ready": private.get("runtime_ready"),
                "unresolved_fields": unresolved,
            })
        if unresolved_rows:
            self.gaps.append({
                "stage": "smallarm",
                "code": "SMALLARM_PRIVATE_ROW_UNRESOLVED_FIELDS",
                "ids": sorted({
                    int(row["source_smallarm_id"]) for row in unresolved_rows
                    if isinstance(row.get("source_smallarm_id"), int)
                    and not isinstance(row.get("source_smallarm_id"), bool)}),
                "rows": unresolved_rows,
                "reason": (
                    "private smallarm rows carry fields the producer could not resolve; "
                    "the emitted union row stays runtime_ready=false with the explicit "
                    "typed unresolved entries"),
                "document": str(self.smallarm_records),
            })

    def stage_smallarm_silhouettes(self) -> None:
        """Materialize the launcher silhouettes the union rows' tokens demand.

        The host detail request is ``"silhouette " + <row engine token> + ".bmp"``
        (0x007BBEA0 / 0x00607C60), resolved by exact basename from the Data
        index.  The union's tag entries are the tokens, the shared name-view
        asset index names the source model each namespaced launcher came from,
        and ``smallarm_union["rows"]`` supplies a tag's own exact normalized
        ``source_name_text`` fallback when linked unambiguously by
        ``u178 == tag_entry["index"]``.  Tags proven consumer-unreachable by the
        host (mounted-only ``FUN_006cce20`` clearing ``+0x50=0`` or
        ``Launcher::vtable+0x34`` requiring ``byte +0x28 != 0``) are recorded in
        ``consumer_unreachable_source_absent`` and ``row_coverage`` without
        emitting ``SMALLARM_SILHOUETTE_SOURCE_ABSENT``; only consumer-reachable
        unresolved tags emit that gap, and no blank or other-weapon image is
        ever substituted.
        """
        if self.smallarm_union is None:
            raise ImportFailure(
                "launcher silhouettes need the same run's smallarm union; the union stage "
                "must run before this one")
        pack_assets = None
        if self.shared_dir is not None:
            candidate = self.shared_dir / "data" / "shared_model_view_pack_assets.json"
            if candidate.is_file():
                pack_assets = candidate
        target = self.work / "smallarm_silhouettes"
        argv: List[Any] = [
            "--union", self.smallarm_union,
            "--source-manifest", self._source_manifest(),
            "--output", target,
        ]
        if pack_assets is not None:
            argv += ["--pack-asset-index", pack_assets]
        self.invoke("smallarm_silhouettes",
                    self.adapter.producer("smallarm_silhouettes"), argv)
        catalog_path = self._require_file(
            target / "smallarm_silhouettes.json", "smallarm silhouette catalog")
        self.smallarm_silhouettes = target
        catalog = _load_json(catalog_path)
        self._record_artifact("smallarm_silhouettes", target)
        self.gaps = [gap for gap in self.gaps
                     if gap.get("code") != "SMALLARM_SILHOUETTE_SOURCE_ABSENT"]
        unresolved = [
            row for row in (catalog.get("unresolved") or [])
            if isinstance(row, dict)
        ]
        if unresolved:
            self.gaps.append({
                "stage": "smallarm_silhouettes",
                "code": "SMALLARM_SILHOUETTE_SOURCE_ABSENT",
                "reason": (
                    "the source title carries no exact silhouette entry for these "
                    "consumer-reachable launcher tags; no host or other-weapon bitmap "
                    "was substituted"),
                "unresolved": [
                    {key: row.get(key) for key in
                     ("target_stem", "source_tag", "status", "candidates")}
                    for row in unresolved],
                "document": str(catalog_path),
            })

    def stage_d38_combination_pairs(self) -> None:
        """Publish each private D38 row's two-row combination identity.

        The native Gun constructor stores a primary row at ``+0x5C`` and a
        secondary at ``+0x60``, where the secondary is non-zero only when the
        resolved selector sits in the combination region of the alias table.  A
        converted launcher row carries its own selector and therefore its
        primary row, but nothing for the secondary: the pair has to be published
        from this run's own private D38 document and primary bindings.  The
        publisher rewrites the combination rows' payload ``+0x00`` to the
        independent combination identity, so an ordinary row that points at the
        same primary row is never re-read as a combination.
        """
        if self._combination_pairs_done:
            return
        if self.personnel_packdata is None or self.primary_bindings is None:
            raise ImportFailure(
                "combination identities need the same run's private D38 row document and "
                "primary native row bindings; both stages must run before this one")
        d38 = self._require_file(
            self.personnel_packdata / "private_personnel_d40_crew_rows.json",
            "private D38 rows for combination identities")
        routes = (self.args.primary_constructor_routes
                  or (AIO_ROOT / "db" / "derived" / "equipment" /
                      "primary_constructor_routes.json"))
        self._require_file(routes, "source primary constructor routes",
                           "--primary-constructor-routes")
        codec = Path(self.args.combination_codec) if self.args.combination_codec else (
            AIO_ROOT / "db" / "derived" / "equipment" /
            "cmsf2_combination_selector_codec.json")
        if not codec.is_file():
            raise ImportFailure(
                f"combination identity codec does not exist: {codec}; without it the "
                "publisher cannot tell a combination selector from an ordinary selector "
                "that points at the same primary row, and a global primary->secondary "
                "pair would arm every row sharing that primary, so the run refuses to "
                "publish instead of guessing")
        output = self.work / "personnel" / "private_d38_combination_pairs.json"
        # Publishing is deliberately not re-entrant: the publisher rewrites each
        # combination row's payload +0x00 to the independent combination identity,
        # so re-running it against the already-rewritten document would compare a
        # new "before" against a value that is no longer the plain selector.  A
        # document that already carries the key means the personnel pass did not
        # rewrite it in this run, so fail here and regenerate it instead of
        # publishing over one that only looks complete.
        if _load_json(d38).get("private_d38_combination_pairs") is not None:
            raise ImportFailure(
                f"{d38} already carries published combination pairs; publishing again would "
                "rewrite payload +0x00 from a value that is no longer the plain selector. "
                "Re-run the personnel stage to regenerate the plain document instead of "
                "reusing this one")
        self.invoke(
            "d38_combination_pairs", self.adapter.producer("d38_combination_pairs"),
            ["--d38-rows", d38,
             "--bindings", self.primary_bindings,
             "--routes", routes,
             "--codec", codec,
             "--output", output,
             "--merge-into", d38],
            note="writes the pair document and merges the published identity into the D38 "
                 "document the pack ships verbatim")
        self.d38_combination_pairs = self._record_artifact(
            "d38_combination_pairs",
            self._require_file(output, "D38 combination pairs"))
        self._combination_pairs_done = True

    # ------------------------------------------------------------------
    # personnel / appearance / groups
    # ------------------------------------------------------------------
    def _mortar_profiles_digest(self) -> str:
        """Content key of the profile document the crosswalk is proved against.

        Empty when this run has produced no profile document yet: a crosswalk
        built before any profile existed is not reusable once one arrives,
        because the same set of D38 +0x30 rows can switch from native-equivalent
        to private once the profiles decide it.
        """
        document = self.mortar_profiles_document
        if document is None or not Path(document).is_file():
            return ""
        try:
            return hashlib.sha256(Path(document).read_bytes()).hexdigest()
        except OSError as exc:
            raise ImportFailure(
                f"the mortar profile document this pass consumes is unreadable: {exc}")

    def _ensure_support_crosswalk(self, crosswalk: Optional[Path]) -> Optional[Path]:
        """Provide the D38 +0x30 support crosswalk this personnel stage consumes.

        An explicit ``--support-crosswalk`` document is used verbatim.  Without
        one the typed crosswalk is produced here from the run's own source/host
        binaries and the Ammo crosswalk the stage is about to consume: a source
        support row is resolved only when every value the captured consumers
        read is equal after that crosswalk, so a pass whose Ammo map cannot
        translate the profile's Ammo list produces blocked entries (the value
        stays unresolved, never same-numbered), and the next pass that carries
        the final crosswalk regenerates and resolves them.
        """
        if self.support_crosswalk_explicit:
            return self.support_crosswalk
        if crosswalk is None:
            return self.support_crosswalk
        # The document is proved *against* one Ammo crosswalk's content, and the
        # convergence loop rewrites that same path between passes.  A path-only
        # key would hand the later pass a document built from the earlier
        # crosswalk, so the key is the file's own digest.
        crosswalk = Path(crosswalk).resolve()
        try:
            digest = hashlib.sha256(crosswalk.read_bytes()).hexdigest()
        except OSError as exc:
            raise ImportFailure(
                f"the Ammo crosswalk this pass consumes is unreadable: {exc}")
        if (self.support_crosswalk is not None
                and self.support_crosswalk_ammo == digest
                and self.support_crosswalk_profiles == self._mortar_profiles_digest()
                and self.support_crosswalk.is_file()):
            return self.support_crosswalk
        target = self.work / "personnel" / "support_crosswalk.json"
        argv = [
            "--source-exe", self.source_exe,
            "--host-exe", self.host_exe,
            "--ammo-crosswalk", crosswalk,
            "--out", target,
        ]
        # A source D38 +0x30 row with no native-equal host row resolves through
        # the same-run station mortar profile union when that document exists:
        # the crosswalk then carries a private_profile_binding tag instead of an
        # unresolved demand, and the allocator refuses an unbound nonzero id.
        crosswalk_mortar = self._mortar_profiles_with_converted_rows()
        if crosswalk_mortar is not None:
            argv += ["--mortar-profiles", crosswalk_mortar]
        process = self.invoke("support_crosswalk", self.adapter.producer("support_crosswalk"),
                              argv, note=f"against {crosswalk}")
        try:
            summary = json.loads((process.stdout or "").strip() or "{}")
        except ValueError:
            summary = {}
        document = _load_json(target)
        self.support_crosswalk_summary = (document.get("summary")
                                          or summary.get("summary") or {})
        if self.support_crosswalk_summary.get("mapped") is None:
            raise ImportFailure(
                "the support crosswalk document carries no mapping summary; "
                f"log: {self.logs / 'support_crosswalk.log'}")
        self.support_crosswalk = self._record_artifact("support_crosswalk", target)
        self.support_crosswalk_ammo = digest
        self.support_crosswalk_profiles = self._mortar_profiles_digest()
        # One gap per run, describing the latest document this run produced:
        # a later pass whose Ammo crosswalk resolves the rows drops the earlier
        # gap instead of stacking a stale copy.
        self.gaps = [gap for gap in self.gaps
                     if gap.get("code") != "D38_SUPPORT_ROWS_NOT_NATIVE_EQUIVALENT"]
        if self.support_crosswalk_summary.get("blocked"):
            # The producer's own ``mapped`` is ``support_map | private_support_map``,
            # so binding is decided by exactly those two published key sets rather
            # than by restating a status: a row either map carries is bound, and
            # everything else is the unresolved remainder the summary counts.
            mapped_ids = {str(key) for key in document.get("support_map") or {}} | {
                str(key) for key in document.get("private_support_map") or {}}
            blocked_ids = [entry.get("source_support_id")
                           for entry in document.get("entries") or []
                           if isinstance(entry, dict)
                           and str(entry.get("source_support_id")) not in mapped_ids]
            self.gaps.append({
                "stage": "support_crosswalk",
                "code": "D38_SUPPORT_ROWS_NOT_NATIVE_EQUIVALENT",
                "reason": (
                    "source support rows with neither a native host row equal on every "
                    "captured consumer value nor a same-run private profile binding stay "
                    "unresolved in the D38 +0x30 slot"),
                "source_support_ids": blocked_ids,
                "entries": {
                    "mapped": self.support_crosswalk_summary.get("mapped"),
                    "blocked": self.support_crosswalk_summary.get("blocked"),
                    "by_status": self.support_crosswalk_summary.get("by_status"),
                },
                "document": str(target),
            })
        return self.support_crosswalk

    def _ensure_identity_registry(self) -> Path:
        if not self.identity_registry_work.is_file():
            from pack_wire_identity import WireIdentityLedger  # noqa: E402
            ledger = WireIdentityLedger.load(self.registry_path)
            ledger.seed_from_installed_packs()
            ledger.save(self.identity_registry_work)
        return self.identity_registry_work

    def _personnel_argv(self, stage: str, *, crosswalk: Path,
                        appearance: Optional[Path],
                        support_crosswalk: Optional[Path] = None) -> List[Any]:
        target = self.work / "personnel" / stage
        argv: List[Any] = [
            "--root", AIO_ROOT,
            "--closure", self.work / "closure" / "root_closure.json",
            "--roots", _csv_ints(self.roots),
            "--source-export-dir", self.source_export,
            "--host-exe", self.host_exe,
            "--role-bindings", self.role_bindings,
            "--name-namespace", self.name_namespace,
            "--ammo-capture", self._require_file(
                self.adapter.ammo_capture_path(self.db_dir),
                f"{self.adapter.upper_title} Ammo capture"),
            "--ammo-crosswalk", crosswalk,
            "--source-sub-variant", self.args.source_sub_variant,
            "--source-exe", self.source_exe,
            "--identity-registry", self._ensure_identity_registry(),
            "--pack-id", self.pack_id,
            "--output", target / "root_personnel_rows.json",
            "--ammo-demands-out", target / "ammo_demands.json",
            "--pack-data-dir", target / "data",
        ]
        # An explicitly declared country is the fallback/declaration for templates
        # the real per-root contexts do not name; when it is absent every template
        # takes its own root's source nation and an unnamed template is refused by
        # the builder, never defaulted here.
        if self.args.source_country is not None:
            argv += ["--source-country", self.args.source_country]
        if appearance is not None and appearance.is_file():
            argv += ["--appearance-private-rows", appearance]
        # The root-selection document is the same aio.purchase-roots.v2 the run
        # already loaded (roots[].contexts[].side).  The personnel builder uses
        # it for each template's real source nation; without it the builder
        # derives the nation from the static roster table behind --source-exe.
        # It is one document, not a new producer or schema.
        if self.purchase_roots_document is not None:
            argv += ["--purchase-roots", self.purchase_roots_document]
        requests = self.work / "closure" / "primary_weapon_requests.json"
        if requests.is_file():
            argv += ["--primary-requests", requests]
        if self.primary_bindings is not None:
            argv += ["--primary-bindings", self.primary_bindings]
        grenade_path = self.adapter.grenade_crosswalk_path(self.db_dir)
        grenade = grenade_path if grenade_path.is_file() else None
        if grenade is not None:
            argv += ["--grenade-crosswalk", grenade]
        # The Grenade producer publishes its resolved row references beside the
        # closure inputs.  Without the document a nonzero D38 Grenade slot stays
        # an unresolved source value; it is never passed through by number.
        grenade_references = self.work / "closure" / "grenade_row_references.json"
        if grenade_references.is_file():
            argv += ["--grenade-row-references", grenade_references]
        field_mappings = self.work / "closure" / "personnel_field_mappings.json"
        if field_mappings.is_file():
            argv += ["--field-mappings", field_mappings]
        if self.smallarm_records is not None:
            argv += ["--smallarm-records", self.smallarm_records]
        if self.smallarm_union is not None:
            argv += ["--smallarm-union", self.smallarm_union]
        pool_rows = self.work / "closure" / "pool_crew_source_rows.json"
        if pool_rows.is_file():
            argv += ["--pool-crew-rows", pool_rows]
        if getattr(self.args, "specialist_teams_capture", None) is not None:
            argv += ["--specialist-teams-capture", self.args.specialist_teams_capture]
        if getattr(self.args, "profile_projection", None) is not None:
            argv += ["--profile-projection", self.args.profile_projection]
        resolved_support_crosswalk = support_crosswalk or self.support_crosswalk
        if (resolved_support_crosswalk is not None
                and Path(resolved_support_crosswalk).is_file()):
            argv += ["--support-map", resolved_support_crosswalk]
        return argv

    def _personnel_nation_basis(self) -> Optional[str]:
        """Name the actual per-root source nation input."""
        if self.args.source_country is not None:
            return "declared --source-country"
        if self.purchase_roots_document is not None:
            return f"purchase roots contexts of {self.purchase_roots_document}"
        if self.source_exe is not None:
            return "source ownership table of --source-exe"
        return None

    def stage_personnel(self, stage: str, *, crosswalk: Path,
                        appearance: Optional[Path]) -> None:
        if self._personnel_nation_basis() is None:
            raise ImportFailure(
                "the closure reaches personnel and no source nation is available for any "
                "template: the full deployable-root purchase contexts or --source-exe ownership "
                "table must identify its nation; the production entry does not permit "
                "hand-picked roots or a silent default (0=American, 1=Russian, 2=Ukrainian)")
        target = self.work / "personnel" / stage
        # The personnel builder's ``--support-map`` is the D38 ``+0x30`` document
        # this stage consumes.  The helper records the document it produced on
        # ``self.support_crosswalk``; reading the return value here keeps the two
        # in step even if a future refactor stops assigning the attribute, so a
        # pass can never silently fall back to the previous native-only map.
        #
        # No readiness assertion is made here.  The crew-template set converges
        # over the pass sequence (pass1 emits 0 of the reachable templates,
        # pass2 a partial set, the final pass the whole set) and the support
        # crosswalk is re-derived from the class-3 profiles this loop converts,
        # so a private binding simply does not exist yet on an early pass.  The
        # binding is verified once, after the loop, against the documents the
        # final pass actually consumed.
        produced_support_crosswalk = self._ensure_support_crosswalk(crosswalk)
        self.invoke(stage, self.adapter.producer("personnel_rows"),
                    self._personnel_argv(stage, crosswalk=crosswalk,
                                         appearance=appearance,
                                         support_crosswalk=produced_support_crosswalk))
        document = self._require_file(target / "root_personnel_rows.json",
                                      f"root personnel rows ({stage})")
        self._require_file(target / "data" / "private_personnel_d40_crew_rows.json",
                           f"private personnel rows ({stage})")
        self.personnel_doc = self._record_artifact(f"{stage}_document", document)
        self.personnel_packdata = target / "data"
        self._report_support_private_row_gaps()

    def _report_support_private_row_gaps(self) -> None:
        """Name every installed D38 row whose +0x30 Support id is still source-domain.

        The pack installs the allocator's private D38 payload verbatim, so a row
        whose ``support_record_id`` stayed unresolved would hand the host
        consumer a source support index (another weapon, or no row at all).
        The gap is replaced on every personnel pass so a later pass that resolves
        the field drops the earlier entry.
        """
        if self.personnel_packdata is None:
            return
        path = self.personnel_packdata / "private_personnel_d40_crew_rows.json"
        self.gaps = [gap for gap in self.gaps
                     if gap.get("code") != "SUPPORT_PRIVATE_ROW_UNRESOLVED_FIELDS"]
        if not path.is_file():
            return
        document = _load_json(path)
        blocked = []
        for row in document.get("private_d38_rows") or []:
            if not isinstance(row, dict):
                continue
            unresolved = [field for field in row.get("unresolved_fields") or []
                          if isinstance(field, dict)
                          and field.get("field") == "support_record_id"]
            if not unresolved:
                continue
            blocked.append({
                "reference": row.get("reference"),
                "source_d38_id": row.get("source_d38_id"),
                "source_support_id": row.get("source_support_id"),
                "source_templates": sorted({
                    context.get("source_template_id")
                    for context in row.get("source_contexts") or []
                    if isinstance(context, dict)}),
            })
        if blocked:
            self.gaps.append({
                "stage": "personnel",
                "code": "SUPPORT_PRIVATE_ROW_UNRESOLVED_FIELDS",
                "reason": (
                    "these installed private D38 rows still carry a source-domain "
                    "+0x30 support index; the host consumer would read another "
                    "support row or none"),
                "rows": blocked,
                "document": str(path),
            })

    def _resolve_appearance_inputs(self, profile_requests: Path) -> None:
        """Produce the appearance asset domains this run did not receive explicitly.

        Both producers are scoped by the same ``root_profile_requests`` batch the
        appearance producer consumes, so their catalogs cover exactly the
        appearance result ids this closure resolved.  An explicit skin or body
        input is never replaced, and the two domains resolve independently: a
        caller may pass one and let the other come from this run's own demand.
        """
        if self._appearance_inputs_resolved:
            return
        self._appearance_inputs_resolved = True
        if self.appearance_skin_catalog is None and self.appearance_skin_output_dir is None:
            target = self.work / "appearance" / "personnel_assets" / "skins"
            self.invoke("appearance_skins", self.adapter.producer("personnel_skins"), [
                "--root-profile-requests", profile_requests,
                "--output", target,
            ])
            self.appearance_skin_catalog = self._record_artifact(
                "appearance_skin_catalog",
                self._require_file(target / "personnel_skin_assets.json",
                                   "appearance skin catalog"))
            # The catalog's own textures/ tree is written beside it by the same
            # invocation; the appearance producer resolves asset target_path
            # entries against this directory.
            self.appearance_skin_output_dir = target
        if self.appearance_body_catalog is None and self.appearance_body_source_dir is None:
            target = self.work / "appearance" / "personnel_assets" / "body"
            catalog = target / "personnel_body_assets.json"
            self.invoke("appearance_body", self.adapter.producer("personnel_body"), [
                "--root-profile-requests", profile_requests,
                "--output", catalog,
                "--output-dir", target,
            ])
            self.appearance_body_catalog = self._record_artifact(
                "appearance_body_catalog",
                self._require_file(catalog, "appearance body catalog"))
            self.appearance_body_source_dir = target

    def stage_appearance(self, stage: str = "appearance") -> None:
        """Run the appearance producer; the import calls it again after primary."""
        if stage == "appearance":
            output = self.work / "appearance" / "appearance_private_rows.json"
            descriptor_dir = self.work / "appearance" / "descriptors"
        else:
            output = self.work / "appearance" / f"appearance_private_rows_{stage}.json"
            descriptor_dir = self.work / "appearance" / f"descriptors_{stage}"
        body_alias_dir = self.work / "appearance" / (
            "body_aliases" if stage == "appearance" else f"body_aliases_{stage}")
        profile_requests = None
        if self.personnel_doc is not None:
            document = _load_json(self.personnel_doc)
            batch = ((document.get("profile_stage") or {}).get("root_profile_requests"))
            if isinstance(batch, dict) and batch.get("records"):
                profile_requests = self.work / "personnel" / "root_profile_requests.json"
                _write_json(profile_requests, batch)
        if profile_requests is None:
            raise ImportFailure(
                "the personnel stage resolved no root profile request; appearance rows would "
                "be fabricated from a fixed sample instead of the selected roots")
        self._resolve_appearance_inputs(profile_requests)
        # The producer materializes this run's descriptor set into the given
        # directory, and materialize_cmbs_personnel_assets refuses an existing
        # output directory (the catalog it writes carries a private identity).
        # A resumed run re-enters the same stage path, so this run's own earlier
        # descriptor/alias output is cleared first; only paths under the run's
        # own work/appearance are removed.
        for stale in (descriptor_dir, body_alias_dir):
            if stale.exists():
                shutil.rmtree(stale)
        argv: List[Any] = [
            "--root", AIO_ROOT,
            "--root-profile-requests", profile_requests,
            "--output", output,
            # Materialize the descriptors this run's rows demand from the source
            # archives; an earlier finished descriptor catalog is optional only.
            "--materialize-descriptors", descriptor_dir,
            # The pack consumes the emitted rows' namespaced MDS aliases through
            # the document's own staged_path entries.  Stage them next to the
            # rows so a second (post-primary) appearance document is as complete
            # as the first; no old alias directory is reused or assumed.
            "--body-alias-output", body_alias_dir,
            "--identity-registry", self._ensure_identity_registry(),
            "--pack-id", self.pack_id,
        ]
        if self.primary_bindings is not None:
            argv += ["--primary-bindings", self.primary_bindings]
        if self.primary_rows is not None:
            argv += ["--private-primary-rows", self.primary_rows]
        if self.appearance_skin_catalog is not None:
            argv += ["--skin-catalog", self.appearance_skin_catalog.resolve()]
        if self.appearance_skin_output_dir is not None:
            argv += ["--skin-output-dir", self.appearance_skin_output_dir.resolve()]
        if self.appearance_body_catalog is not None:
            argv += ["--body-catalog", self.appearance_body_catalog.resolve()]
        if self.appearance_body_source_dir is not None:
            argv += ["--body-source-dir", self.appearance_body_source_dir.resolve()]
        if self.args.appearance_descriptor_catalog is not None:
            argv += ["--descriptor-catalog", self.args.appearance_descriptor_catalog.resolve()]
        if self.args.appearance_descriptor_assets is not None:
            argv += ["--descriptor-assets", self.args.appearance_descriptor_assets.resolve()]
        if self.args.appearance_descriptor_manifest is not None:
            argv += ["--descriptor-manifest",
                     self.args.appearance_descriptor_manifest.resolve()]
        if self.args.appearance_descriptor_tag_context is not None:
            argv += ["--descriptor-tag-context",
                     self.args.appearance_descriptor_tag_context.resolve()]
        self.invoke(stage, self.adapter.producer("personnel_appearance"), argv)
        appearance_path = self._require_file(output, "appearance private rows")
        summary = (_load_json(appearance_path).get("summary") or {})
        # The later round replaces the earlier document as the consumed one; the
        # earlier file stays on disk as evidence only.  A later blocked result
        # keeps its own blocked gap instead of falling back to an older success.
        self.appearance_rows = appearance_path
        self.appearance_summary = summary
        self._record_artifact("appearance_rows", appearance_path)
        self.gaps = [gap for gap in self.gaps
                     if gap.get("code") != "APPEARANCE_ROWS_BLOCKED"]
        if summary.get("blocked_rows"):
            self.gaps.append({
                "stage": stage,
                "code": "APPEARANCE_ROWS_BLOCKED",
                "blocked_rows": summary.get("blocked_rows"),
                "complete_private_rows": summary.get("complete_private_rows"),
                "document": str(appearance_path),
            })

    def _closure_reaches_group_rows(self) -> bool:
        """Whether the personnel-group converter has anything to convert.

        The converter refuses an input with no reachable squad, team or
        pool-crew row (exit 2).  A closure whose only unit leaves are
        air-support aircraft (type_tag 10) or other non-personnel tags has
        nothing for it; those families have their own producers, so the stage is
        skipped instead of turning a legitimate empty into a failed run.
        """
        if self.needs.get("squads") or self.needs.get("teams"):
            return True
        pool_rows = self.work / "closure" / "pool_crew_source_rows.json"
        if not pool_rows.is_file():
            return False
        document = _load_json(pool_rows)
        return any(document.get(key) for key in
                   ("rows", "crew_views", "references", "role_rows"))

    def stage_groups(self) -> None:
        if not self._closure_reaches_group_rows():
            # No squad/team/pool-crew row exists in this closure: the converter
            # would refuse the input, and every family it would have routed is
            # absent.  Air-support routes are produced by the type_tag 10
            # producer, so an air-only root still reaches the pack.
            self.group_routes = None
            self.tag9_rows = None
            self.squad_rows = None
            self.crew_rows = None
            return
        target = self.work / "personnel"
        argv: List[Any] = [
            "--source-exe", self.source_exe,
            "--host-exe", self.host_exe,
            "--personnel-graph", self.personnel_graph,
            "--private-crew-rows", self._require_file(
                self.personnel_packdata / "private_personnel_d40_crew_rows.json",
                "private crew rows for the group converter"),
            "--name-namespace", self.name_namespace,
            "--routes-out", target / "group_routes.json",
            "--squad-rows-out", target / "squad_rows.json",
            "--crew-template-rows-out", target / "crew_template_rows.json",
            "--source-records-out", target / "group_source_records.json",
            "--tag9-rows-out", target / "tag9_support_union_rows.json",
            "--identity-registry", self._ensure_identity_registry(),
            "--pack-id", self.pack_id,
        ]
        # The type_tag 9 payload rows bind their five (Ammo, count) pairs to the
        # host Ammo rows through this same run's crosswalk; without it every
        # pair would be reported as AMMO_CROSSWALK_NOT_SUPPLIED.  The demand
        # document that fed the Ammo producer is derived from the same graph, so
        # the crosswalk and the demanded ids describe the same closure.
        if self.ammo_crosswalk is not None:
            argv += ["--ammo-crosswalk", self.ammo_crosswalk]
        existing = self.personnel_packdata / "crew_template_rows.json"
        if existing.is_file():
            argv += ["--existing-crew-template-rows", existing]
        pool_rows = self.work / "closure" / "pool_crew_source_rows.json"
        if pool_rows.is_file():
            argv += ["--pool-crew-rows", pool_rows]
        if getattr(self.args, "specialist_teams_capture", None) is not None:
            argv += ["--specialist-teams-capture", self.args.specialist_teams_capture]
        self.invoke("personnel_groups", self.adapter.producer("personnel_groups"), argv)
        self.group_routes = self._record_artifact(
            "group_routes", self._require_file(target / "group_routes.json",
                                               "personnel group routes"))
        tag9_rows_document = target / "tag9_support_union_rows.json"
        tag9_demand = (_load_json(self.support_ammo_demand)
                       if self.support_ammo_demand is not None else None)
        if tag9_demand is not None and not tag9_demand.get("empty"):
            # The same-run demand document names typed type_tag 9 selectors, so
            # the selector/payload plan is a real requirement: a missing
            # document means the converter never reached the table and the
            # pack would silently omit the supported unit.
            self.tag9_rows = self._record_artifact(
                "tag9_support_union_rows",
                self._require_file(tag9_rows_document, "type_tag 9 selector/payload rows"))
        elif tag9_rows_document.is_file():
            self.tag9_rows = self._record_artifact(
                "tag9_support_union_rows", tag9_rows_document)
        else:
            self.tag9_rows = None
        squad_document = target / "squad_rows.json"
        if self.needs.get("squads"):
            # The closure routed real type-5 squad leaves, so the union table is
            # a real requirement: a missing or partial document must fail here.
            self.squad_rows = self._record_artifact(
                "squad_rows", self._require_file(squad_document, "squad union rows"))
        elif squad_document.is_file():
            # The producer emits the union document only when a row is
            # emittable; an extra document is still real evidence and is kept.
            self.squad_rows = self._record_artifact("squad_rows", squad_document)
        else:
            # Zero squad demand: the producer reports "skipped_outputs" with the
            # routes document carrying the reason, and pack_builder omits
            # data/squad_rows.json for a closure that needs no squad row.
            self.squad_rows = None
        self.crew_rows = self._record_artifact(
            "crew_template_rows",
            self._require_file(target / "crew_template_rows.json",
                               "merged crew template rows"))

    # ------------------------------------------------------------------
    # station pack rows and vehicle loader rows
    # ------------------------------------------------------------------
    def _station_union_argv(self) -> List[Any]:
        """Pass the same-run smallarm union to the station producer.

        The station document's class-2 rows are resolved against the union this
        run produced (the shipped payload's +0x0E DWORD is the union's dense
        index), so the producer that emits them must read the same document the
        pack ships.  ``materialize_primary_and_ammo_pack.py`` declares that one
        interface (``--station-smallarm-union``); there is no older producer
        path and no help-text probe.  A closure with no class-2 demand simply
        produces no class-2 row and is not marked with an unrelated gap.
        """
        if self.smallarm_union is None:
            return []
        return ["--station-smallarm-union", self.smallarm_union]

    def _station_class5_argv(self) -> List[Any]:
        """Pass the same-run class-5 pool document to the station producer.

        A class-5 station descriptor's payload +0x0E is a source pool index that
        only the same-run pool conversion turns into an installable union pool
        row, so the station producer reads that document.  A run with no pool
        document leaves every class-5 descriptor a typed gap; nothing is
        guessed.
        """
        if self.class5_pool_rows is None:
            return []
        return ["--station-class5-pool", self.class5_pool_rows]

    def stage_station_source(self) -> None:
        target = self.work / "station" / "station_source_records.json"
        argv: List[Any] = [
            "--station-source-exe", self.source_exe,
            "--station-host-exe", self.host_exe,
            "--station-source-records-out", target,
        ]
        if self.primary_bindings is not None:
            argv += ["--primary-row-bindings", self.primary_bindings]
        argv += self._station_union_argv()
        argv += self._station_class5_argv()
        self.invoke("station_source_records", self.adapter.producer("ammo_and_primary"), argv)
        self.station_source = self._record_artifact(
            "station_source_records",
            self._require_file(target, "station private source records"))

    def _scope_d38_ids(self) -> List[int]:
        """The class-3 mortar weapon-definition ids this run's closure reaches.

        The closure is the one explicit scope every stage reads; an id absent
        here is neither demanded nor converted (the pack would not install it).
        """
        closure_path = self.work / "closure" / "root_closure.json"
        if not closure_path.is_file():
            return []
        closure = _load_json(closure_path)
        values = closure.get("needed_weapon_definition_38_ids") or []
        return sorted({
            int(value) for value in values
            if isinstance(value, int) and not isinstance(value, bool)})

    def stage_mortar_demand(self) -> None:
        """Export the class-3 mortar Ammo demand of this run's vehicle scope.

        The producer's demand-only mode needs no crosswalk, station document or
        Name namespace: it walks the same-run source vehicle rows of the root
        closure, reads every referenced source station descriptor and class-3
        profile, and names each (source Ammo row, slot) pair.  The host image is
        passed because its D38 screen compares the referenced profile against
        real host rows; without it a D38-only-referenced non-native profile is
        reported as host_unavailable instead of entering the demand.  Merging
        that document into the Ammo demand before the final pass is what makes
        the final crosswalk carry the profile slots; the document's preview host
        ids are never consumed.
        """
        # The scope is this run's closure, not "has vehicles": a D38-only
        # closure (needed_vehicle_ids empty, needed_weapon_definition_38_ids
        # non-empty) still carries class-3 profiles whose Ammo slots the final
        # crosswalk must contain.  The closure is passed either way so the
        # producer sees the same explicit scope the pack does.
        if not self.needs["vehicles"] and not self._scope_d38_ids():
            return
        target = self.work / "mortar" / "mortar_ammo_demand.json"
        argv: List[Any] = [
            "--demand-only",
            "--source-exe", self.source_exe,
            # The producer's D38 screen compares the referenced profile against
            # real host rows: without the host image it adds no D38-referenced
            # profile to the Ammo demand and only reports host_unavailable_ids.
            "--host-exe", self.host_exe,
            "--closure", self.work / "closure" / "root_closure.json",
            "--ammo-demand-out", target,
            "--source-title", self.adapter.upper_title,
        ]
        source_effective = self.work / "stage1" / f"{self.title}_stage1.json"
        if source_effective.is_file():
            argv += ["--source-effective", source_effective]
        self.invoke("mortar_demand", self.adapter.producer("mortar_profiles"), argv)
        document = _load_json(target)
        if document.get("schema") != "aio.cmx2.mortar-ammo-demands.v1":
            raise ImportFailure(
                f"the class-3 mortar demand document is not the declared schema: {target}")
        scope = document.get("scope") or {}
        vehicles = document.get("vehicle_ids") or []
        closure = _load_json(self.work / "closure" / "root_closure.json")
        closure_vehicles = {
            int(value) for value in closure.get("needed_vehicle_ids") or []
            if isinstance(value, int) and not isinstance(value, bool)}
        if vehicles and closure_vehicles and not set(vehicles) <= closure_vehicles:
            raise ImportFailure(
                f"{target}: vehicle scope {sorted(set(vehicles))} is not a subset of this "
                f"run's closure vehicles {sorted(closure_vehicles)}")
        empty = bool(document.get("empty"))
        ids = document.get("source_ammo_ids") or []
        if empty and ids:
            raise ImportFailure(
                f"{target}: the document is marked empty but carries Ammo ids {ids}")
        if not empty and not ids:
            raise ImportFailure(
                f"{target}: a non-empty class-3 scope names no Ammo id; the profile slots "
                "were not exported")
        self.mortar_demand_document = self._record_artifact("mortar_ammo_demand", target)
        self.mortar_demand_documents = [self.mortar_demand_document]
        self.artifacts["mortar_ammo_demand_summary"] = json.dumps(
            {"vehicles": len(vehicles), "scope": scope.get("basis"),
             "profiles": len(document.get("descriptor_profile_ids") or []),
             "ammo_ids": len(ids), "empty": empty}, ensure_ascii=False)

    def stage_finalized_mortar_demand(self, attempt: int) -> Optional[Path]:
        """Re-screen the D38 scope against this round's Ammo crosswalk.

        The demand-time screen can call a row native that the final crosswalk
        proves is not.  Only then does a profile slot exist that the first
        export never demanded, so the same producer is asked again with the
        current crosswalk and writes an independent finalized document.  The
        caller merges it into the Ammo passes (the producer accumulates the
        list) only when it actually adds profile slots; an unchanged re-screen
        is dropped, never used as convergence evidence.
        """
        if self.ammo_crosswalk is None:
            return None
        early = self.mortar_demand_document
        if early is None or not Path(early).is_file():
            return None
        early_document = _load_json(Path(early))
        if not (early_document.get("d38_support") or {}).get("referenced_support_ids"):
            # The scope reaches no class-3 support row this run, so a re-screen
            # could not prove anything the first export did not: it would only
            # buy an empty round.
            return None
        target = self.work / "mortar" / f"mortar_ammo_demand_finalized{attempt}.json"
        argv: List[Any] = [
            "--demand-only",
            "--source-exe", self.source_exe,
            "--host-exe", self.host_exe,
            "--closure", self.work / "closure" / "root_closure.json",
            "--ammo-crosswalk", self.ammo_crosswalk,
            "--ammo-demand-out", target,
            "--source-title", self.adapter.upper_title,
        ]
        source_effective = self.work / "stage1" / f"{self.title}_stage1.json"
        if source_effective.is_file():
            argv += ["--source-effective", source_effective]
        self.invoke("mortar_demand_finalized", self.adapter.producer("mortar_profiles"), argv)
        document = _load_json(target)
        if document.get("schema") != "aio.cmx2.mortar-ammo-demands.v1":
            raise ImportFailure(
                f"the finalized class-3 mortar demand is not the declared schema: {target}")
        self.mortar_finalized_demand_document = self._record_artifact(
            "mortar_ammo_demand_finalized", target)
        return self.mortar_finalized_demand_document

    def stage_mortar_profiles(self, require_station: bool = True) -> None:
        """Convert the same-run class-3 mortar profiles and merge their rows.

        The producer derives the referenced source descriptors from this run's
        materialized source vehicle rows, binds every profile Ammo slot through
        the final same-run Ammo crosswalk (never the profile document's preview
        ids), and writes the runtime document the standalone union installs.
        Its merged station source document is what the vehicle converter reads,
        so a class-3 station slot resolves to the private descriptor row of this
        run. A closure with no referenced class-3 descriptor still produces an
        empty (schema-valid) document, which the union treats as a no-op.

        ``require_station`` is False only for the D38-only handoff, which runs
        before the station source exists: the producer then has no station rows
        to convert and must not be asked for a merged document.  A mixed
        vehicle+D38 root always passes True, because a class-3 descriptor that
        drops its station row cannot be converted at all.
        """
        if getattr(self, "ammo_crosswalk", None) is None:
            return
        if self.sound_export_dir is None:
            # A profile whose source +0xE8 is nonzero must play a real
            # definition.  Without an export the converter would fall back to a
            # host definition index, which a same-named installed file can
            # answer with different bytes, so the run fails closed instead of
            # shipping a binding it cannot verify.
            demand_path = (self.mortar_finalized_demand_document
                           or self.mortar_demand_document)
            if demand_path is not None and Path(demand_path).is_file():
                demand_document = _load_json(Path(demand_path))
                required = {
                    int(value) for value in demand_document.get("required_profile_ids") or []
                    if isinstance(value, int) and not isinstance(value, bool)}
                pending = sorted({
                    int(profile["source_profile_id"])
                    for profile in demand_document.get("profiles") or []
                    if isinstance(profile, dict)
                    and isinstance(profile.get("source_profile_id"), int)
                    and (not required
                         or int(profile["source_profile_id"]) in required)
                    and isinstance(profile.get("source_sound_id"), int)
                    and not isinstance(profile.get("source_sound_id"), bool)
                    and profile.get("source_sound_id") > 0})
                if pending:
                    raise ImportFailure(
                        "the required class-3 mortar profiles name a nonzero source +0xE8 "
                        f"sound definition ({pending}) but this run has no private sound "
                        "export: converting them would bind a host definition index that a "
                        "same-named installed file can answer. Provide "
                        "--sound-export-dir or let the run export its own definitions")
        target = self.work / "mortar"
        argv: List[Any] = [
            "--source-exe", self.source_exe,
            "--host-exe", self.host_exe,
            "--ammo-crosswalk", self.ammo_crosswalk,
            "--closure", self.work / "closure" / "root_closure.json",
            "--out-dir", target,
            "--source-title", self.adapter.upper_title,
        ]
        source_effective = self.work / "stage1" / f"{self.title}_stage1.json"
        if source_effective.is_file():
            argv += ["--source-effective", source_effective]
        if require_station:
            argv += ["--station-records", self.station_source]
        if self.ammo_dir is not None:
            native_rows = self.ammo_dir / "ammo_native_rows.json"
            if native_rows.is_file():
                argv += ["--ammo-native-rows", native_rows]
            private_descriptors = self.ammo_dir / "ammo_private_descriptor_rows.json"
            if private_descriptors.is_file():
                argv += ["--ammo-private-descriptors", private_descriptors]
        # The sound identity is authoritative when this run has an export: the
        # converter then writes the AIO private definition id at +0xE8 instead
        # of a host definition index that a same-named installed file answers.
        # Without an export the documented standalone behaviour is unchanged
        # (the old native resolution), and zero stays the captured gate literal
        # either way.
        if self.sound_export_dir is not None:
            argv += ["--sound-private-identity",
                     self._require_file(
                         Path(self.sound_export_dir) / "sound_export.json",
                         "same-run private sound identity")]
        self.invoke("mortar_profiles", self.adapter.producer("mortar_profiles"), argv)
        report_path = target / "producer_report.json"
        report = _load_json(report_path) if report_path.is_file() else {}
        status = report.get("status")
        if isinstance(status, str) and status.startswith("failed"):
            raise ImportFailure(
                "the class-3 mortar conversion left a required profile without a same-run "
                f"crosswalk mapping ({status}); report: {report_path}")
        pack_document = self._require_file(
            target / "mortar_pack" / "data" / "station_mortar_profiles.json",
            "class-3 mortar profile pack document")
        merged_station: Optional[Path] = None
        if require_station:
            merged_station = self._require_file(
                target / "station_source_records.json",
                "class-3 merged station source records")
        document = _load_json(pack_document)
        if document.get("schema") != "aio.cmx2.station-mortar-profiles.v1":
            raise ImportFailure(
                f"{pack_document}: the class-3 mortar document schema changed")
        converted = {
            int(profile["source_profile_id"]) for profile in document.get("profiles") or []
            if isinstance(profile, dict) and isinstance(profile.get("source_profile_id"), int)}
        # The finalized demand is the only required authority: the early export
        # was screened without a same-run crosswalk, so a profile it never
        # demanded can still be required here, and a profile it demanded that
        # the final screen proved native must not be.  Ammo coverage is the
        # union of the slots every fed demand document carries.
        required: set = set()
        demand_ids: set = set()
        finalized = (self.mortar_finalized_demand_document
                     or self.mortar_demand_document)
        if finalized is not None and Path(finalized).is_file():
            demand = _load_json(Path(finalized))
            required = {
                int(value) for value in demand.get("required_profile_ids") or []
                if isinstance(value, int) and not isinstance(value, bool)}
        for fed in self.mortar_demand_documents:
            if fed is None or not Path(fed).is_file():
                continue
            fed_document = _load_json(Path(fed))
            demand_ids |= {
                int(value) for value in fed_document.get("source_ammo_ids") or []
                if isinstance(value, int) and not isinstance(value, bool)}
        if required - converted:
            raise ImportFailure(
                "the class-3 mortar conversion dropped required source profiles "
                f"{sorted(required - converted)}; the pack would install a station row "
                "without its profile")
        if converted - required:
            raise ImportFailure(
                "the class-3 mortar conversion produced profiles this run's vehicle scope "
                f"never demanded: {sorted(converted - required)}")
        for profile in document.get("profiles") or []:
            for binding in profile.get("ammo_bindings") or []:
                source_ammo_id = binding.get("source_ammo_id")
                if (isinstance(source_ammo_id, int)
                        and binding.get("host_row_domain") != "native"
                        and source_ammo_id not in demand_ids):
                    raise ImportFailure(
                        f"mortar profile {profile.get('source_profile_id')} names source Ammo "
                        f"{source_ammo_id}, which the merged Ammo demand does not carry; the "
                        "final crosswalk cannot be its authority")
        self.mortar_profiles_document = self._record_artifact(
            "mortar_profiles", pack_document)
        if merged_station is not None:
            self.station_source = self._record_artifact(
                "station_source_records_merged", merged_station)

    def _closure_tag10_ids(self) -> List[int]:
        """The type_tag 10 source ids this run's closure actually reaches.

        ``needed_support_ids`` carries one ``{type_tag, id}`` entry per reached
        support record; the air family is the type_tag 10 subset.  Nothing is
        widened: an id absent here is not converted and not demanded.
        """
        ids = {
            int(entry["id"])
            for entry in self.needs.get("support") or []
            if isinstance(entry, dict) and entry.get("type_tag") == 10
            and type(entry.get("id")) is int}
        return sorted(ids)

    def _closure_tag_7_11_pairs(self) -> List[Dict[str, int]]:
        """The typed ``(type_tag, id)`` pairs this run's closure reaches for 7/11.

        Only the same-run typed need list is read: one source id reached as both
        tag 7 and tag 11 is two different native rows and both stay separate.
        Nothing is widened and no historical report is consulted.
        """
        pairs = {
            (int(entry["type_tag"]), int(entry["id"]))
            for entry in self.needs.get("support") or []
            if isinstance(entry, dict)
            and entry.get("type_tag") in (7, 11)
            and type(entry.get("id")) is int
            and int(entry["id"]) > 0}
        return [{"type_tag": tag, "source_id": source_id}
                for tag, source_id in sorted(pairs)]

    def stage_air_demand(self) -> None:
        """Export the type_tag 10 aircraft Ammo demand before the first Ammo pass.

        The producer's demand-only mode needs no host image, Name namespace or
        crosswalk: it walks the reached source aircraft rows and their weapon
        slots and names every source Ammo row.  The document uses the shared
        ``aio.cmx2.tag9-support-ammo-demands.v1`` schema, so it joins the same
        ``support_demand`` list every Ammo pass consumes.  A closure with no
        type_tag 10 record produces no document at all (not an empty one).
        """
        ids = self._closure_tag10_ids()
        if not ids:
            self.air_demand_document = None
            return
        target = self.work / "air" / "air_ammo_demand.json"
        self.invoke("air_demand", self.adapter.producer("air_support"), [
            "--demand-only",
            "--source-exe", self.source_exe,
            "--closure", self.work / "closure" / "root_closure.json",
            "--ammo-demand-out", target,
        ])
        document = _load_json(target)
        if document.get("schema") != "aio.cmx2.tag9-support-ammo-demands.v1":
            raise ImportFailure(
                f"the type_tag 10 air-support demand document is not the declared "
                f"schema: {target}")
        typed = {
            int(value) for value in document.get("typed_tag10_ids") or []
            if isinstance(value, int) and not isinstance(value, bool)}
        if not set(ids) <= typed:
            raise ImportFailure(
                f"{target}: the demand document does not cover the closure's reached "
                f"type_tag 10 records {sorted(set(ids) - typed)}; the run would convert a "
                "source aircraft row with no Ammo demand")
        declared = document.get("demand_ids") or []
        demands = document.get("demands") or {}
        if document.get("empty") is True and declared:
            raise ImportFailure(
                f"{target}: the document is marked empty but carries Ammo ids {declared}")
        if document.get("empty") is not True and not declared:
            raise ImportFailure(
                f"{target}: a non-empty type_tag 10 scope names no Ammo id; the aircraft "
                "weapon slots were not exported")
        self.air_demand_document = self._record_artifact("air_ammo_demand", target)
        self.artifacts["air_ammo_demand_summary"] = json.dumps(
            {"type_tag_10_ids": len(ids), "ammo_ids": len(demands),
             "empty": bool(document.get("empty"))}, ensure_ascii=False)

    def stage_air_support(self) -> None:
        """Convert the same-run type_tag 10 aircraft/window/weapon rows.

        The producer binds every weapon slot through the final same-run Ammo
        crosswalk (never a preview id), assigns its same-pack union rows and
        writes the three physical tables the native module installs.  Every
        reached source id must appear in the producer document: an emittable
        record ships a row, a blocked record keeps the producer's typed reason
        so the pack gate refuses that leaf instead of silently dropping it.
        """
        ids = self._closure_tag10_ids()
        if not ids:
            self.air_rows = None
            self.air_source_records = None
            return
        if self.ammo_crosswalk is None:
            raise ImportFailure(
                "the closure reaches type_tag 10 air support, but no Ammo crosswalk "
                "exists in this run; the aircraft weapon slots cannot bind a host Ammo row")
        target = self.work / "air" / "air_support_union_rows.json"
        source_records = self.work / "air" / "air_source_records.json"
        self.invoke("air_support", self.adapter.producer("air_support"), [
            "--source-exe", self.source_exe,
            "--host-exe", self.host_exe,
            "--closure", self.work / "closure" / "root_closure.json",
            "--name-namespace", self.name_namespace,
            "--ammo-crosswalk", self.ammo_crosswalk,
            "--rows-out", target,
            "--ammo-demand-out", self.work / "air" / "air_ammo_demand_final.json",
            "--source-records-out", source_records,
        ])
        document = _load_json(target)
        if document.get("schema") != "aio.cmx2.tag10-air-support-union-rows.v1":
            raise ImportFailure(
                f"the type_tag 10 air-support rows document is not the declared schema: "
                f"{target}")
        records = document.get("records")
        if not isinstance(records, list):
            raise ImportFailure(f"{target} carries no records list")
        by_id = {}
        for record in records:
            if not isinstance(record, dict):
                raise ImportFailure(f"{target} carries a non-object record")
            source_id = record.get("source_id")
            if type(source_id) is not int:
                raise ImportFailure(f"{target} carries a record without an integer source_id")
            if source_id in by_id:
                raise ImportFailure(f"{target} repeats type_tag 10 source {source_id}")
            by_id[source_id] = record
        missing = sorted(set(ids) - set(by_id))
        if missing:
            raise ImportFailure(
                f"{target} does not carry the closure's reached type_tag 10 records "
                f"{missing}; the pack would report them as absent from the producer")
        blocked = [source_id for source_id in ids
                   if by_id[source_id].get("emittable") is not True]
        installed = [source_id for source_id in ids if source_id not in blocked]
        self.air_rows = self._record_artifact("air_support_union_rows", target)
        self.air_source_records = self._record_artifact(
            "air_support_source_records", source_records)
        summary = document.get("summary") or {}
        self.artifacts["air_support_summary"] = json.dumps(
            {"records": len(ids), "emittable": len(installed),
             "blocked": len(blocked),
             "window_rows": summary.get("window_rows_planned"),
             "weapon_rows": summary.get("weapon_rows_planned"),
             "ammo_demand_ids": summary.get("ammo_demand_ids")}, ensure_ascii=False)
        if blocked:
            # A blocked source aircraft row is a real, typed gap: its dependencies
            # are named by the producer and the pack gate refuses that exact leaf.
            self.gaps.append({
                "stage": "air_support",
                "code": "AIR_SUPPORT_ROWS_BLOCKED",
                "ids": blocked,
                "document": str(target),
                "note": ("these reached type_tag 10 records have no installable aircraft "
                         "row in this run; the formulation leaf stays an explicit gap and "
                         "is never zero-filled"),
            })

    def stage_fortification_minefield(self) -> None:
        """Convert the same-run type_tag 7 / 11 identity routes.

        The converter reads this run's own ``work/closure/root_closure.json``
        typed needs; it never reads a historical import report and never takes a
        hand-written pair list.  Each emittable record proves the source and host
        physical records equal (except the title-local Name ordinal) and names
        the existing native CMSF2 row the formation leaf keeps.  Nothing is
        installed: the host table already carries the payload.  A closure with
        no tag-7/11 need produces no document at all.
        """
        pairs = self._closure_tag_7_11_pairs()
        if not pairs:
            self.fortification_minefield_rows = None
            self.fortification_minefield_document = None
            return
        closure_path = self.work / "closure" / "root_closure.json"
        target = self.work / "fortification_minefield" / "fortification_minefield_identity.json"
        self.invoke("fortification_minefield",
                    self.adapter.producer("fortification_minefield"), [
                        "--source-exe", self.source_exe,
                        "--host-exe", self.host_exe,
                        "--root-closure", closure_path,
                        "--source-names", self.adapter.source_names_path(AIO_ROOT),
                        "--host-names", AIO_ROOT / "db" / "dictionaries"
                                        / "cmsf2_names.json",
                        "--source-strings", self.adapter.source_strings_path(REPO_ROOT),
                        "--host-strings", REPO_ROOT / "analysis" / "cmsf2_strings.txt",
                        "--out", target,
                    ])
        document = _load_json(target)
        if document.get("schema") != "aio.cmx2.fortification-minefield-identity.v2":
            raise ImportFailure(
                f"the type_tag 7/11 identity document is not the declared schema: {target}")
        records = document.get("records")
        if not isinstance(records, list):
            raise ImportFailure(f"{target} carries no records list")
        by_key = {}
        for record in records:
            if not isinstance(record, dict):
                raise ImportFailure(f"{target} carries a non-object record")
            tag = record.get("type_tag")
            source_id = record.get("source_id")
            if type(tag) is not int or type(source_id) is not int:
                raise ImportFailure(
                    f"{target} carries a record without an integer (type_tag, source_id)")
            if (tag, source_id) in by_key:
                raise ImportFailure(
                    f"{target} repeats type_tag {tag} source {source_id}")
            by_key[(tag, source_id)] = record
        expected = {(pair["type_tag"], pair["source_id"]) for pair in pairs}
        missing = sorted(expected - set(by_key))
        if missing:
            raise ImportFailure(
                f"{target} does not carry the closure's reached type_tag 7/11 records "
                f"{missing}; the pack would report them as absent from the producer")
        blocked = sorted(
            [tag, source_id] for (tag, source_id) in expected
            if by_key[(tag, source_id)].get("emittable") is not True)
        self.fortification_minefield_rows = self._record_artifact(
            "fortification_minefield_identity", target)
        self.fortification_minefield_document = document
        typed = document.get("typed_needs") or {}
        self.artifacts["fortification_minefield_summary"] = json.dumps(
            {"requested": document.get("requested_records"),
             "routable": document.get("routable_records"),
             "blocked": document.get("blocked_records"),
             "typed_needs_agree": typed.get("agreement"),
             "block_comparison_name_only": (
                 (document.get("geometry") or {}).get("tag11") or {})
             .get("block_comparison", {}).get("differences_are_name_ordinals_only")},
            ensure_ascii=False)
        if blocked:
            self.gaps.append({
                "stage": "fortification_minefield",
                "code": "FORTIFICATION_MINFIELD_ROUTES_BLOCKED",
                "pairs": blocked,
                "document": str(target),
                "note": ("these reached type_tag 7/11 records have no proven native "
                         "identity row in this run; the formation leaf stays an explicit "
                         "gap and is never zero-filled or renumbered"),
            })

    def stage_vehicle_rows(self, stage: str) -> None:
        target = self.work / "vehicles" / stage
        argv: List[Any] = [
            "--out-dir", target,
            "--token-base", self.args.vehicle_token_base,
            "--vehicles", _csv_ints(self.needs["vehicles"]),
            "--exe", self.host_exe,
            "--source-exe", self.source_exe,
            "--source-effective", self.work / "stage1" / f"{self.title}_stage1.json",
            "--source-export-dir", self.source_export,
            "--template-grades", self._require_file(
                self.args.template_grades, "vehicle template grades"),
            "--desc-crosswalk", self._require_file(
                self.args.desc_crosswalk, "station descriptor crosswalk"),
            "--asset-verification", self.vehicle_asset_verification or self._require_file(
                self.args.asset_verification, "vehicle asset verification"),
            "--vehicle-asset-mapping", self.vehicle_asset_mapping,
            "--ref-map", self._require_file(self.args.ref_map, "vehicle reference map"),
            "--structural-templates", self.work / "vehicle_templates" / "structural_map.json",
            "--ammo-crosswalk", self._require_file(self.ammo_crosswalk, "Ammo crosswalk"),
            "--station-source-records", self.station_source,
            "--identity-registry", self._ensure_identity_registry(),
            "--pack-id", self.pack_id,
        ]
        if self.smallarm_union is not None:
            argv += ["--smallarm-union", self.smallarm_union]
        if self.needs["vehicles"]:
            argv += ["--vehicle-asset-manifest", self._vehicle_asset_manifest()]
        if self.primary_bindings is not None:
            argv += ["--primary-row-bindings", self.primary_bindings]
        if self.class5_pool_rows is not None:
            argv += ["--class5-pool-rows", self.class5_pool_rows]
        if self.grenade_references is not None:
            argv += ["--grenade-row-references", self.grenade_references]
        if self.grenade_private_rows is not None:
            argv += ["--grenade-private-rows", self.grenade_private_rows]
        # The same-run class-3 mortar union's identity set.  The converter
        # assigns a profile's union row from its position in an identity-sorted
        # sequence, so it has to sort over the profiles the producer converted,
        # not only the ones a station descriptor happens to name; otherwise a
        # D38-only profile shifts every row and the two documents disagree.
        vehicle_mortar = self._mortar_profiles_with_converted_rows()
        if vehicle_mortar is not None:
            argv += ["--mortar-profiles", vehicle_mortar]
        # This run's own private sound authority, when it has one.  The crosswalk
        # re-derives the class-3/class-5 rows it validates, so without the
        # identity it would compare them against host sound ids and refuse rows
        # that carry a private definition.  A run with no class-3/class-5 sound
        # demand, or with no export (zero/native only), passes nothing and keeps
        # exactly its previous behaviour.
        if (self.sound_export_dir is not None
                and (vehicle_mortar is not None
                     or self.class5_pool_demand is not None)):
            argv += ["--sound-private-identity",
                     self._require_file(
                         Path(self.sound_export_dir) / "sound_export.json",
                         "same-run private sound identity")]
        self.invoke(stage, self.adapter.producer("vehicle_rows"), argv)
        index = self._require_file(target / "rows_index.json", "vehicle rows index")
        self.vehicle_rows = self._record_artifact(f"{stage}_rows", target)
        self.vehicle_rows_index = self._record_artifact(f"{stage}_rows_index", index)
        summary = _load_json(index)
        blocked = summary.get("blocked_count", summary.get("blocked"))
        if blocked:
            self.gaps.append({
                "stage": stage,
                "code": "VEHICLE_ROWS_BLOCKED",
                "blocked_rows": blocked,
                "reason": f"{blocked} source vehicle row(s) remain blocked",
                "report": str(index),
            })

    def stage_station_pack(self) -> None:
        target = self.work / "station" / "station_descriptor_rows.json"
        argv: List[Any] = [
            "--station-source-exe", self.source_exe,
            "--station-host-exe", self.host_exe,
            "--station-private-descriptors-out", target,
            "--station-vehicle-sites", self.vehicle_rows_index,
        ]
        if self.primary_bindings is not None:
            argv += ["--primary-row-bindings", self.primary_bindings]
        argv += self._station_union_argv()
        argv += self._station_class5_argv()
        station_mortar = self._mortar_profiles_with_converted_rows()
        if station_mortar is not None:
            argv += ["--station-mortar-profiles", station_mortar]
        self.invoke("station_pack_rows", self.adapter.producer("ammo_and_primary"), argv)
        self.station_rows = self._record_artifact(
            "station_descriptor_rows",
            self._require_file(target, "station descriptor pack rows"))

    # ------------------------------------------------------------------
    # same-run tag3 pool candidate rows
    # ------------------------------------------------------------------
    def stage_pool_rows(self) -> None:
        """Convert the closure's source pools against this run's real rows.

        The producer keeps every captured direct candidate at its original
        candidate_slot and defers type-2 formation tokens, type-9 support ids
        and type-3 nested pool targets to the loader. Its loader_projection is
        the document pack_builder ships as data/pools.json, so the CLI never
        emits a pool artifact no loader path reads.
        """
        target = self.work / "pools" / "pool_candidate_rows.json"
        argv: List[Any] = [
            "--db-dir", self.db_dir,
            "--root-closure", self.work / "closure" / "root_closure.json",
            "--host-exe", self.host_exe,
            "--identity-registry", self._ensure_identity_registry(),
            "--pack-id", self.pack_id,
            "--cache-dir", self.cache_dir,
            "--out", target,
        ]
        if self.group_routes is not None:
            argv += ["--personnel-groups", self.group_routes]
        if self.vehicle_rows is not None:
            argv += ["--vehicle-rows-dir", self.vehicle_rows]
        if self.tag9_rows is not None:
            argv += ["--support-union-rows", self.tag9_rows]
        if self.name_namespace_dir is not None:
            argv += ["--names-resource-dir", self.name_namespace_dir]
        self.invoke("pool_rows", self.adapter.producer("pool_rows"), argv)
        document = _load_json(self._require_file(target, "pool candidate rows"))
        projection = document.get("loader_projection") or {}
        if projection.get("status") == "UNAVAILABLE_NO_NAME_NAMESPACE":
            raise ImportFailure(
                "pool candidate rows carry no loader projection: "
                + str(projection.get("reason")))
        summary = document.get("summary") or {}
        if summary.get("blocked"):
            self.gaps.append({
                "stage": "pool_rows",
                "code": "POOL_CANDIDATES_BLOCKED",
                "blocked_pools": summary.get("blocked"),
                "blocked_reason_counts": summary.get("blocked_reason_counts"),
                "document": str(target),
                "note": ("the blocked pools are not registered and are not replaced by a "
                         "host-equivalent candidate; formations that reference them carry "
                         "their own closure blocker"),
            })
        self.pool_rows = self._record_artifact("pool_rows", target)

    # ------------------------------------------------------------------
    # pack + registration
    # ------------------------------------------------------------------
    def stage_pack(self) -> None:
        argv: List[Any] = [
            "--title", self.title,
            "--db-dir", self.db_dir,
            "--packs-dir", self.mods_dir,
            "--work-root", self.work / "pack_staging",
            "--publish-root", self.publish_root,
            "--cache-dir", self.cache_dir,
            "--formations", _csv_ints(self.roots),
            "--pack-id", self.pack_id,
            "--formation-token-base", self.args.formation_token_base,
            "--installed-registry", self.registry_path,
            "--source-export-dir", self.source_export,
        ]
        # pack_builder derives its default host capture from ``db_dir.parent``,
        # which is not the repository ``aio`` directory for a nested imported
        # DB snapshot.  Pass the same resolved capture every Ammo stage uses so
        # the pack reads the evidence it actually validated against.
        ammo_host_capture = _evidence(self.db_dir,
                                      "derived/equipment/cmsf2_ammo_ghidra.json")
        if ammo_host_capture is not None:
            argv += ["--ammo-host-capture", ammo_host_capture]
        if self.vehicle_rows is not None:
            argv += ["--vehicle-rows-dir", self.vehicle_rows, "--materialize-vehicles",
                     "--vehicle-assets-dir", self.vehicle_assets]
        argv += ["--names-resource-dir", self.name_namespace_dir]
        if self.ammo_dir is not None:
            argv += ["--ammo-root-dir", self.ammo_dir]
        # Purchase classification inputs: the two analyzed executables this run
        # already validates, or the explicit captured tables the operator supplied
        # (pairing was checked in preflight). Both are real evidence inputs to the
        # same classifier; no capture file is forwarded on the operator's behalf.
        if self.args.roster_capture is not None:
            argv += ["--roster-capture", self.args.roster_capture,
                     "--category-tables-capture", self.args.category_tables_capture]
            if self.args.source_branch_flags is not None:
                argv += ["--source-branch-flags", self.args.source_branch_flags]
            if self.args.host_branch_flags is not None:
                argv += ["--host-branch-flags", self.args.host_branch_flags]
        else:
            argv += ["--source-exe", self.source_exe, "--host-exe", self.host_exe]
        # Native Single Vehicles membership: preflight refuses a run without the
        # companion capture, so this is always forwarded on the real build path.
        argv += ["--single-vehicle-membership-capture",
                 self.args.single_vehicle_membership_capture]
        if self.args.single_vehicle_membership_decoded is not None:
            argv += ["--single-vehicle-membership-decoded",
                     self.args.single_vehicle_membership_decoded]
        if getattr(self.args, "specialist_teams_capture", None) is not None:
            argv += ["--specialist-teams-capture", self.args.specialist_teams_capture]
        if self.args.side_branch_map:
            argv += ["--side-branch-map", self.args.side_branch_map]
        if self.args.source_mode:
            argv += ["--source-mode", self.args.source_mode]
        if self.personnel_packdata is not None:
            private_rows = self.personnel_packdata / "private_personnel_d40_crew_rows.json"
            if private_rows.is_file():
                argv += ["--personnel-private-rows", private_rows]
        # The same-run root personnel document is the pack stage's root-driven
        # profile context source: its /profile_stage/contexts container carries
        # the per-template contexts this run resolved, including the templates
        # whose resolution ended in a typed error.  Passing the recorded
        # document means no second load and no new pack file.
        if self.personnel_doc is not None:
            argv += ["--personnel-contexts", self.personnel_doc]
        # The same-run typed primary requests are recorded by the closure stage;
        # passing the recorded path keeps the pack on this run's own document
        # instead of rediscovering one.
        recorded_primary_requests = self.artifacts.get("primary_requests")
        if recorded_primary_requests:
            argv += ["--primary-requests", recorded_primary_requests]
        if self.appearance_rows is not None:
            argv += ["--personnel-appearance-private-rows", self.appearance_rows]
        if self.station_rows is not None:
            argv += ["--station-private-descriptors", self.station_rows]
        if self.smallarm_records is not None:
            argv += ["--smallarm-records", self.smallarm_records,
                     "--smallarm-union", self.smallarm_union]
            capture = self.adapter.smallarm_capture_path(self.db_dir)
            if capture.is_file():
                argv += ["--smallarm-source-capture", capture]
            lookup = AIO_ROOT / "analysis/porting_wave35_smallarm_lookup_table_reads.json"
            if lookup.is_file():
                argv += ["--smallarm-evidence", lookup]
            if self.smallarm_silhouettes is not None:
                argv += ["--smallarm-silhouettes", self.smallarm_silhouettes]
        if self.group_routes is not None:
            argv += ["--personnel-groups", self.group_routes]
        if self.squad_rows is not None:
            argv += ["--squad-rows", self.squad_rows]
        # The same-run group converter's merged crew-template rows are the pack's
        # data/crew_template_rows.json input; without this path every tag-4 leaf
        # and pool/squad team reference would be reported CREW_TEMPLATE_ROWS_NOT_PROVIDED.
        if self.crew_rows is not None:
            argv += ["--crew-source-rows", self.crew_rows]
        if self.ammo_dir is not None:
            argv += ["--ammo-root-requests", self.ammo_dir / "ammo_request_selection.json"]
        if self.primary_rows is not None:
            argv += ["--primary-native-rows", self.primary_rows]
        pool_rows = self.work / "closure" / "pool_crew_source_rows.json"
        if pool_rows.is_file():
            argv += ["--pool-crew-source", pool_rows]
        if self.shared_dir is not None:
            argv += ["--shared-view-dir", self.shared_dir]
        if self.weapon_slices is not None:
            argv += ["--weapon-consumer-slices", self.weapon_slices]
        if self.grenade_private_rows is not None:
            argv += ["--grenade-private-rows", self.grenade_private_rows,
                     "--grenade-assets-dir", self.grenade_assets_dir]
        if self.class5_pool_rows is not None:
            argv += ["--grenade-class5-pool", self.class5_pool_rows]
        pack_mortar = self._mortar_profiles_with_converted_rows()
        if pack_mortar is not None:
            argv += ["--station-mortar-profiles", pack_mortar]
        if self.air_rows is not None:
            argv += ["--air-support-rows", self.air_rows]
        if self.fortification_minefield_rows is not None:
            argv += ["--fortification-minefield-rows",
                     self.fortification_minefield_rows]
        if self.pool_rows is not None:
            argv += ["--pool-rows", self.pool_rows]
        if self.sound_export_dir is not None:
            argv += ["--sound-export-dir", self.sound_export_dir]
        source_data_dir = self.source_exe.parent / "Data"
        host_data_dir = self.host_exe.parent / "Data"
        if not host_data_dir.is_dir():
            host_data_dir = REPO_ROOT / "Data"
        if self.wave1_map_assets_dir is None and self.adapter.has_producer("wave1_map_assets"):
            auto_wave1_dir = self.work / "wave1_map_assets"
            self.invoke(
                "wave1_map_assets",
                self.adapter.producer("wave1_map_assets"),
                [
                    "--source-data-dir", source_data_dir,
                    "--host-data-dir", host_data_dir,
                    "--output-dir", auto_wave1_dir,
                ],
            )
            self.wave1_map_assets_dir = auto_wave1_dir
        if self.wave1_map_assets_dir is not None:
            argv += ["--wave1-map-assets-dir", self.wave1_map_assets_dir]

        if self.wave2_foliage_assets_dir is None and self.adapter.has_producer("wave2_foliage_assets"):
            auto_wave2_dir = self.work / "wave2_foliage_assets"
            w2_argv: List[Any] = [
                "--source-data-dir", source_data_dir,
                "--host-data-dir", host_data_dir,
                "--output-dir", auto_wave2_dir,
            ]
            if self.wave1_map_assets_dir is not None:
                for brz in sorted(self.wave1_map_assets_dir.glob("*.brz")):
                    w2_argv += ["--extra-archive", brz]
            self.invoke(
                "wave2_foliage_assets",
                self.adapter.producer("wave2_foliage_assets"),
                w2_argv,
            )
            self.wave2_foliage_assets_dir = auto_wave2_dir
        if self.wave2_foliage_assets_dir is not None:
            argv += ["--wave2-foliage-assets-dir", self.wave2_foliage_assets_dir]

        if self.wave3_building_assets_dir is None and self.adapter.has_producer("wave3_building_assets"):
            auto_wave3_dir = self.work / "wave3_building_assets"
            w3_argv: List[Any] = [
                "--output-dir", auto_wave3_dir,
                "--host-exe", self.host_exe,
                "--source-exe", self.source_exe,
                "--host-data-dir", host_data_dir,
            ]
            self.invoke(
                "wave3_building_assets",
                self.adapter.producer("wave3_building_assets"),
                w3_argv,
            )
            self.wave3_building_assets_dir = auto_wave3_dir
        if self.wave3_building_assets_dir is not None:
            argv += ["--wave3-building-assets-dir", self.wave3_building_assets_dir]
        if (
            self.wave3_indep_buildings_brz is None
            and self.adapter.has_producer("wave3_indep_building_assets")
            and source_data_dir.is_dir()
            and host_data_dir.is_dir()
        ):
            auto_indep_dir = self.work / "wave3_indep_building_assets"
            auto_indep_brz = auto_indep_dir / self.adapter.archive_name("indep_buildings")
            self.invoke(
                "wave3_indep_building_assets",
                self.adapter.producer("wave3_indep_building_assets"),
                [
                    "--source-data-dir", source_data_dir,
                    "--host-data-dir", host_data_dir,
                    "--output-brz", auto_indep_brz,
                    "--manifest-out", auto_indep_dir / "wave3_indep_building_manifest.json",
                    "--capabilities-out", auto_indep_dir / "wave3_indep_capabilities.json",
                ],
            )
            self.wave3_indep_buildings_brz = auto_indep_brz
        if self.wave3_indep_buildings_brz is not None:
            argv += ["--wave3-indep-buildings-brz", self.wave3_indep_buildings_brz]
        if (
            self.visual_theme_brz is None
            and self.adapter.has_producer("visual_theme_tagged_assets")
            and source_data_dir.is_dir()
            and host_data_dir.is_dir()
        ):
            auto_theme_dir = self.work / "visual_theme_tagged_assets"
            auto_theme_brz = auto_theme_dir / self.adapter.archive_name("visual_theme_tagged")
            self.invoke(
                "visual_theme_tagged_assets",
                self.adapter.producer("visual_theme_tagged_assets"),
                [
                    "--source-data-dir", source_data_dir,
                    "--host-data-dir", host_data_dir,
                    "--mod-tag", self.adapter.title,
                    "--output-brz", auto_theme_brz,
                    "--manifest-out", auto_theme_dir / "visual_theme_tagged_manifest.json",
                ],
            )
            self.visual_theme_brz = auto_theme_brz
        if self.visual_theme_brz is not None:
            argv += [
                "--visual-theme-brz", self.visual_theme_brz,
                "--visual-theme-mod-tag", self.adapter.title,
            ]
        if self.weather_climate_dir is None and self.adapter.has_producer("weather_climate"):
            auto_wc_dir = self.work / "weather_climate"
            self.invoke(
                "weather_climate",
                self.adapter.producer("weather_climate"),
                [
                    "--source-exe", self.source_exe,
                    "--host-exe", self.host_exe,
                    "--output-dir", auto_wc_dir,
                ],
            )
            self.weather_climate_dir = auto_wc_dir
        if self.weather_climate_dir is not None:
            argv += ["--weather-climate-dir", self.weather_climate_dir]
        pack_plan_path = self.work / "pack_plan.json"
        from pack_builder import build_parser as pack_parser, prepare_pack
        pack_args = pack_parser().parse_args(list(map(str, argv)))
        self.invoke(
            "pack", self.adapter.producer("pack_builder"), argv,
            operation=lambda: _write_json(
                pack_plan_path, prepare_pack(pack_args).to_json_dict()))
        plan_file = self._require_file(pack_plan_path, "staged pack plan")
        plan_doc = _load_json(plan_file)
        pack_dir = self._require_dir(Path(plan_doc["stage_pack_dir"]), "staged pack directory")
        manifest = self._require_file(pack_dir / "manifest.json", "staged pack manifest")
        manifest_document = _load_json(manifest)
        self._verify_pack_archive_names(manifest_document)
        for name in _required_pack_data_files(manifest_document):
            self._require_file(pack_dir / "data" / name, f"staged pack data/{name}")
        self.pack_plan_path = self._record_artifact("pack_plan", plan_file)
        self.pack_plan_document = plan_doc
        self.pack_dir = pack_dir
        self.pack_manifest = manifest_document
        self._record_artifact("pack_dir", pack_dir)
        self._record_artifact("pack_manifest", manifest)
        if self.stage_only:
            from pack_builder import PackPlan, stage_isolated
            isolated = stage_isolated(PackPlan.from_json_dict(plan_doc), self.isolate_root)
            self.pack_dir = isolated
            self._record_artifact("isolated_pack_dir", isolated)

    def _verify_pack_archive_names(self, manifest_document: Dict[str, Any]) -> None:
        for dep in manifest_document.get("dependencies") or []:
            if not isinstance(dep, dict):
                continue
            if dep.get("kind") == "prepared_name_namespace":
                expected_names_archive = self.adapter.archive_name("names")
                if dep.get("resource") != expected_names_archive:
                    raise ImportFailure(
                        f"pack manifest name-namespace dependency {dep.get('resource')!r} "
                        f"!= expected {expected_names_archive!r}"
                    )
        archives = (
            ((manifest_document.get("content_domains") or manifest_document.get("domains") or {})
             .get("assets") or {}).get("archives") or {}
        )
        if isinstance(archives, dict):
            for kind in (
                "counter_textures",
                "air_support_textures",
                "ground_support_textures",
                "smallarm_textures",
                "portraits",
                "soldier_names",
                "personnel_body",
                "personnel_appearance",
            ):
                entry = archives.get(kind)
                if isinstance(entry, dict) and entry.get("pack_path"):
                    expected_archive = self.adapter.archive_name(kind)
                    observed_archive = Path(str(entry["pack_path"])).name
                    if observed_archive != expected_archive:
                        raise ImportFailure(
                            f"pack manifest archive {kind!r} path {observed_archive!r} "
                            f"!= expected {expected_archive!r}"
                        )

    def publish_staged_pack(self) -> Path:
        if self.pack_plan_path is None or not self.pack_plan_path.is_file():
            raise ImportFailure(f"staged pack_plan.json is missing: {self.pack_plan_path}")
        from pack_builder import PackPlan, publish_pack
        self.invoke(
            "pack_publish", self.adapter.producer("pack_builder"), [],
            operation=lambda: publish_pack(
                PackPlan.from_json_dict(_load_json(self.pack_plan_path))))
        pack_dir_name = str(self.pack_plan_document.get("pack_dir_name") or f"{self.title}_runtime")
        pack_dir = self._require_dir(self.mods_dir / pack_dir_name, "published pack directory")
        manifest = self._require_file(pack_dir / "manifest.json", "published pack manifest")
        manifest_document = _load_json(manifest)
        self._verify_pack_archive_names(manifest_document)
        build_report_path = pack_dir / "reports" / "build_report.json"
        if build_report_path.is_file():
            build_report_doc = _load_json(build_report_path)
            expected_reqs = list(
                (build_report_doc.get("consumer_boundary") or {}).get("runtime_support_requirements") or []
            )
            if "runtime_support_requirements" in manifest_document and not isinstance(
                manifest_document.get("runtime_support_requirements"), list
            ):
                raise ImportFailure("published manifest runtime_support_requirements must be a list")
            if list(manifest_document.get("runtime_support_requirements") or []) != expected_reqs:
                raise ImportFailure(
                    "published manifest runtime_support_requirements drifted from build_report.json consumer_boundary"
                )
        for name in _required_pack_data_files(manifest_document):
            self._require_file(pack_dir / "data" / name, f"published pack data/{name}")
        self.pack_dir = pack_dir
        self.pack_manifest = manifest_document
        self._record_artifact("pack_dir", pack_dir)
        self._record_artifact("pack_manifest", manifest)
        return pack_dir

    def write_registration(self) -> Dict[str, Any]:
        self._require_dir(self.pack_dir, "built pack directory")
        manifest = self.pack_manifest
        token_range = ((manifest.get("token_allocations") or {})
                       .get("formation_token_range") or {})
        start = token_range.get("start")
        end = token_range.get("end")
        if (not isinstance(start, int) or isinstance(start, bool)
                or not isinstance(end, int) or isinstance(end, bool)
                or start < NATIVE_TOKEN_MIN or end > NATIVE_TOKEN_MAX or start > end):
            raise ImportFailure(
                f"pack manifest declares an unusable formation token range: {token_range!r}")
        install_path = self.pack_dir.relative_to(self.publish_root).as_posix()
        entry = {
            "pack_id": manifest.get("pack_id"),
            "pack_version": manifest.get("pack_version"),
            "install_path": install_path,
            "asset_path": "Data",
            "token_range": [start, end],
            "enabled": True,
        }
        if entry["pack_id"] != self.pack_id:
            raise ImportFailure(
                f"pack manifest id {entry['pack_id']!r} != requested {self.pack_id!r}")
        if not isinstance(entry["pack_version"], str) or not entry["pack_version"]:
            raise ImportFailure("pack manifest carries no pack_version")
        registry = _load_json(self.registry_path)
        if entry not in registry.get("installed_packs", []):
            raise ImportFailure("pack_builder did not publish the expected production registration")
        self._record_artifact("registration", self.registry_path)
        return entry

    def admit_isolated_registration(self) -> Dict[str, Any]:
        """Write the enabled isolate registry only after the blocking gate has passed."""
        if not self.stage_only:
            raise ImportFailure("isolated admission is only for --stage-only")
        self._require_dir(self.pack_dir, "staged pack directory")
        manifest = self.pack_manifest
        token_range = ((manifest.get("token_allocations") or {})
                       .get("formation_token_range") or {})
        start = token_range.get("start")
        end = token_range.get("end")
        if (not isinstance(start, int) or isinstance(start, bool)
                or not isinstance(end, int) or isinstance(end, bool)
                or start < NATIVE_TOKEN_MIN or end > NATIVE_TOKEN_MAX or start > end):
            raise ImportFailure(
                f"pack manifest declares an unusable formation token range: {token_range!r}")
        install_path = self.pack_dir.relative_to(self.publish_root).as_posix()
        entry = {
            "pack_id": manifest.get("pack_id"),
            "pack_version": manifest.get("pack_version"),
            "install_path": install_path,
            "asset_path": "Data",
            "token_range": [start, end],
            "enabled": True,
        }
        if entry["pack_id"] != self.pack_id:
            raise ImportFailure(
                f"pack manifest id {entry['pack_id']!r} != requested {self.pack_id!r}")
        if not isinstance(entry["pack_version"], str) or not entry["pack_version"]:
            raise ImportFailure("pack manifest carries no pack_version")
        production_mods = (REPO_ROOT / "mods").resolve()
        registry_resolved = self.registry_path.resolve()
        if registry_resolved == production_mods or production_mods in registry_resolved.parents:
            raise ImportFailure(
                f"refusing to enable a registry inside production mods/: {self.registry_path}")
        if self.registry_path.is_file():
            registry = _load_json(self.registry_path)
            if not isinstance(registry, dict):
                raise ImportFailure(f"isolate registry is not an object: {self.registry_path}")
        else:
            registry = {"registry_version": "1.0", "installed_packs": []}
        installed = registry.get("installed_packs")
        if not isinstance(installed, list):
            raise ImportFailure(f"isolate registry installed_packs is not a list: {self.registry_path}")
        registry["registry_version"] = registry.get("registry_version") or "1.0"
        registry["installed_packs"] = [
            row for row in installed
            if not (isinstance(row, dict) and row.get("pack_id") == entry["pack_id"])
        ] + [entry]
        self.registry_path.parent.mkdir(parents=True, exist_ok=True)
        prior_existed = self.registry_path.is_file()
        prior_bytes = self.registry_path.read_bytes() if prior_existed else None
        temporary = self.registry_path.with_suffix(".json.tmp")
        _write_json(temporary, registry)
        temporary.replace(self.registry_path)
        self._isolate_registry_before_admit = (prior_existed, prior_bytes)
        self._record_artifact("registration", self.registry_path)
        return entry

    def withdraw_enabled_registration(self) -> None:
        """Restore the isolate registry to the bytes from before this admit write."""
        owned = self._isolate_registry_before_admit
        if owned is None:
            return
        if not self.stage_only:
            raise ImportFailure(
                f"refusing to withdraw a registry outside stage-only: {self.registry_path}")
        production_mods = (REPO_ROOT / "mods").resolve()
        registry_resolved = self.registry_path.resolve()
        if registry_resolved == production_mods or production_mods in registry_resolved.parents:
            raise ImportFailure(
                f"refusing to withdraw a production registry: {self.registry_path}")
        prior_existed, prior_bytes = owned
        try:
            if not prior_existed:
                self.registry_path.unlink(missing_ok=True)
            else:
                temporary = self.registry_path.with_suffix(".json.tmp")
                temporary.write_bytes(prior_bytes)
                temporary.replace(self.registry_path)
        except OSError as exc:
            raise ImportFailure(
                f"failed to restore isolate registry {self.registry_path}; "
                f"left the file in place: {exc}") from exc
        self._isolate_registry_before_admit = None

    def validate_registration(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        """Read the registry back with the loader's own field rules."""
        document = _load_json(self.registry_path)
        installed = [row for row in document.get("installed_packs", [])
                     if row.get("pack_id") == self.pack_id]
        if len(installed) != 1:
            raise ImportFailure(f"registry must contain one entry for {self.pack_id}")
        row = installed[0]
        for field in ("pack_id", "pack_version", "install_path", "asset_path"):
            if not isinstance(row.get(field), str) or not row[field]:
                raise ImportFailure(f"registry field {field} is empty: {self.registry_path}")
        token_range = row.get("token_range")
        if (not isinstance(token_range, list) or len(token_range) != 2
                or any(isinstance(value, bool) or not isinstance(value, int)
                       for value in token_range)
                or token_range[0] < NATIVE_TOKEN_MIN
                or token_range[1] > NATIVE_TOKEN_MAX
                or token_range[0] > token_range[1]):
            raise ImportFailure(f"registry token_range is invalid: {token_range!r}")
        if row.get("enabled") is not True:
            raise ImportFailure("the isolated registry entry must be enabled for the offline loader")
        pack_dir = (self.publish_root / row["install_path"]).resolve()
        manifest_path = pack_dir / "manifest.json"
        if not manifest_path.is_file():
            raise ImportFailure(f"registered install_path has no manifest: {manifest_path}")
        manifest = _load_json(manifest_path)
        if manifest.get("pack_id") != row["pack_id"]:
            raise ImportFailure("registry pack_id disagrees with the manifest")
        if manifest.get("pack_version") != row["pack_version"]:
            raise ImportFailure("registry pack_version disagrees with the manifest")
        declared = ((manifest.get("token_allocations") or {})
                    .get("formation_token_range") or {})
        if (declared.get("start") != token_range[0]
                or declared.get("end") != token_range[1]):
            raise ImportFailure(
                "registry token_range must equal the manifest formation_token_range: "
                f"{token_range} vs {declared}")
        declared_roots = ((manifest.get("declared_subset") or {})
                          .get("declared_formation_ids") or [])
        missing_roots = [root for root in self.roots if root not in declared_roots]
        if missing_roots:
            raise ImportFailure(
                f"the pack manifest does not declare selected roots {missing_roots}; "
                "a selected root must never be dropped")
        report_path = pack_dir / "reports" / "build_report.json"
        if report_path.is_file():
            report_doc = _load_json(report_path)
            expected_reqs = list(
                (report_doc.get("consumer_boundary") or {}).get("runtime_support_requirements") or []
            )
            if list(manifest.get("runtime_support_requirements") or []) != expected_reqs:
                raise ImportFailure(
                    "registered manifest runtime_support_requirements does not match build_report.json consumer_boundary"
                )
        required = ["manifest.json"] + [
            f"data/{name}" for name in _required_pack_data_files(manifest)]
        present = {name: (pack_dir / name).is_file() for name in required}
        missing = [name for name, ok in present.items() if not ok]
        if missing:
            raise ImportFailure(f"the registered pack is missing loader inputs: {missing}")
        validation = {
            "schema": "aio.cmx2.pack-registration-validation.v1",
            "registry": str(self.registry_path),
            "base_dir": str(REPO_ROOT),
            "entry": entry,
            "manifest": str(manifest_path),
            "install_path_resolves_to": str(pack_dir),
            "loader_inputs_present": present,
            "declared_formation_ids": declared_roots,
            "token_range_matches_manifest": True,
            "checked_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "note": ("field/range checks mirror PakLoader::LoadRegistryFile and "
                     "LoadSinglePack; this is not a game launch or an in-game load"),
        }
        _write_json(self.reports / "registration_validation.json", validation)
        return validation

    # ------------------------------------------------------------------
    # report
    # ------------------------------------------------------------------
    def _sound_report(self) -> Dict[str, Any]:
        """The private sound state this run reached, stated without fabrication.

        Exactly one of these is true: an explicit operator directory, an
        automatic export of this run's own scope, a proven zero-demand run, or
        no primary demand at all (the pack then ships no sound domain).
        """
        if self.sound_export_explicit:
            return {"mode": "explicit_operator_directory",
                    "export_dir": str(self.sound_export_dir),
                    "scope": None, "summary": self.sound_summary}
        if self.sound_export_dir is not None:
            return {"mode": "automatic_run_scope",
                    "export_dir": str(self.sound_export_dir),
                    "requirements": (str(self.sound_requirements)
                                     if self.sound_requirements else None),
                    "scope": ({key: self.sound_scope.get(key) for key in
                               ("source_primary_rows", "source_resource_ids", "summary")}
                              if self.sound_scope else None),
                    "summary": self.sound_summary}
        if self.sound_summary.get("status") == "zero_demand":
            return {"mode": "zero_demand", "export_dir": None,
                    "scope": ({key: self.sound_scope.get(key) for key in
                               ("source_primary_rows", "uncaptured_source_primary_rows",
                                "source_resource_ids", "summary")}
                              if self.sound_scope else None),
                    "summary": self.sound_summary}
        return {"mode": ("no_primary_demand" if not self.needs.get("primary")
                         else "not_staged"),
                "export_dir": None, "scope": None, "summary": self.sound_summary}

    def _personnel_nation_report(self) -> Optional[Dict[str, Any]]:
        """Per-root/per-template source nations the personnel stage actually used.

        The builder's run document carries ``root_nations`` (one source nation per
        requested root, its source and any declared substitution) and
        ``template_source_countries`` (one per source template, from the roots that
        reach it).  The report repeats them verbatim so the run states which real
        nation each template compiled for instead of a single global selector.
        """
        document = self.personnel_doc
        if isinstance(document, Path):
            document = (_load_json(document) if document.is_file() else None)
        if not isinstance(document, dict):
            return None
        return {
            "basis": self._personnel_nation_basis(),
            "declared_source_country": self.args.source_country,
            "source_country_scope": document.get("source_country_scope"),
            "host_slot_placement": document.get("host_slot_placement"),
            "root_nations": document.get("root_nations"),
            "template_source_countries": document.get("template_source_countries"),
        }

    def write_report(self, status: str, error: Optional[str] = None) -> Optional[Path]:
        """Write the run report with the pre-vehicle snapshot and final gaps apart.

        ``closure_snapshot`` is the closure as first resolved: blockers and the
        host-readiness items the source-first resolver observed before any
        producer ran.  ``gaps`` is the post-pack, re-evaluated set.  ``status``
        describes the final state only — a snapshot item that a later stage
        converted is still listed there with its original coordinates and does
        not affect the status.
        """
        if not self.can_write:
            return None
        final_gaps = list(self.gaps)
        document = {
            "schema": RUN_SCHEMA,
            "status": status,
            "status_scope": "final_pack_and_gaps; closure_snapshot is informational",
            "started": self.started,
            "finished": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "title": self.title,
            "mode": "stage-only" if self.stage_only else "publish",
            "publish_enabled": self.publish_enabled,
            "out_root": str(self.out_root),
            "work_root": str(self.out_root),
            "publish_root": None if self.stage_only else str(self.publish_root),
            "isolate_root": str(self.isolate_root) if self.isolate_root else None,
            "roots": self.roots,
            "roots_source": self.roots_source,
            "roots_selection": self.roots_selection,
            "roots_selection_schema": self.roots_selection_schema,
            "source_export_dir": str(self.source_export),
            "db_dir": str(self.db_dir),
            "host_exe": str(self.host_exe),
            "source_exe": str(self.source_exe),
            "pack_id": self.pack_id,
            "needs": self.needs,
            "closure_snapshot": self._closure_snapshot_report(),
            "personnel_nations": self._personnel_nation_report(),
            "stages": self.stage_records,
            "artifacts": self.artifacts,
            "sound": self._sound_report(),
            "gaps": final_gaps,
            "gaps_summary": {
                "final_gap_count": len(final_gaps),
                "blocking_gap_count": len([gap for gap in final_gaps
                                           if _gap_is_blocking(gap)]),
                "by_stage": dict(sorted(Counter(
                    str(gap.get("stage") or "unknown") for gap in final_gaps).items())),
                "scope": ("the pack this run produced and the final producer artifacts; "
                          "closure_snapshot items are not counted here"),
            },
            "pack_dir": str(self.pack_dir) if self.pack_dir else None,
            "registration": str(self.registry_path) if self.registry_path.is_file() else None,
            "error": error,
        }
        path = self.reports / "import_report.json"
        _write_json(path, document)
        return path

    def _closure_snapshot_report(self) -> Optional[Dict[str, Any]]:
        """The pre-vehicle closure state, with every unready item kept verbatim."""
        if self.closure_snapshot is None:
            if not self.closure:
                return None
            return {
                "stage": "pre_vehicle_closure",
                "summary": self.closure.get("summary"),
                "blockers": self.closure.get("blockers") or [],
                "unready": self.closure.get("unready") or [],
                "scope_note": "captured without a recorded snapshot time",
            }
        return self.closure_snapshot


def _report_closure_gaps(run: ImportRun) -> None:
    """Record typed blockers with their real source record coordinates."""
    if run.closure_gaps_reported:
        return
    run.closure_gaps_reported = True
    for blocker in (run.closure or {}).get("blockers") or []:
        run.gaps.append({
            "stage": "closure",
            "code": blocker.get("code"),
            "root_formation_id": blocker.get("root_formation_id"),
            "owner_formation_id": blocker.get("owner_formation_id"),
            "slot_index": blocker.get("slot_index"),
            "type_tag": blocker.get("type_tag"),
            "target_id": blocker.get("target_id"),
            "reason": blocker.get("reason"),
        })
    for entry in (run.closure or {}).get("unready") or []:
        run.gaps.append({
            "stage": "closure",
            "kind": entry.get("kind"),
            "id": entry.get("id"),
            "root_formation_ids": entry.get("root_formation_ids"),
            "host_status": entry.get("host_status"),
            "unresolved": entry.get("unresolved"),
        })


# Ammo producer report keys ``stage_ammo`` turns into run gaps.  Every pass
# (pass1/final/final2/...) appends the keys its own report still names; the
# authoritative answer is the report of the pass whose ``ammo_dir`` the pack
# consumes.  ``unresolved_closure_packet_ids`` is handled separately because it
# needs the per-packet final resolution, not just this list.
AMMO_REPORT_GAP_CODES = frozenset({
    "missing_source_rows",
    "unresolved_closure_ids",
    "unresolved_after_model_binding",
    "pending_model_binding_rows",
})
# These report keys name source Ammo ids; the final report's ``ammo_id_map``
# carries the per-id positive evidence (blocked/pending flags) that the earlier
# observation is stale.  ``missing_source_rows`` names structural inputs, not
# Ammo ids, so it is judged by the final key value alone.
AMMO_ID_GAP_CODES = frozenset({
    "unresolved_closure_ids",
    "unresolved_after_model_binding",
    "pending_model_binding_rows",
})


def _reevaluate_gaps(run: ImportRun) -> None:
    """Re-evaluate accumulated stage gaps against the run's FINAL authoritative
    artifacts.

    Stages append their gaps when they observe them (pass1/early-closure state);
    later stages may resolve exactly those items.  The final report must carry
    the gaps the FINAL artifacts still have, not the union of every stage's
    observations — stage history stays in each stage's own report document.
    Only previously emitted gap entries are rewritten or dropped; a real
    failure visible in the final artifacts stays verbatim.
    """
    if run.gaps_reevaluated:
        return
    run.gaps_reevaluated = True
    final_ammo_report: Dict[str, Any] = {}
    if run.ammo_dir is not None:
        report_path = run.ammo_dir / "ammo_producer_report.json"
        if report_path.is_file():
            final_ammo_report = _load_json(report_path)
    final_packets = final_ammo_report.get("unresolved_closure_packet_ids")
    packet_resolution = ((final_ammo_report.get("requests") or {})
                         .get("closure_ammo_packets") or {})
    resolved_packet_ids: Dict[int, Any] = {
        int(packet_id): terminals
        for packet_id, terminals in (packet_resolution.get("resolved_terminals") or {}).items()
        if terminals
    }
    unresolved_packet_ids = set(
        packet_resolution.get("unresolved_packet_ids")
        if isinstance(packet_resolution.get("unresolved_packet_ids"), list)
        else final_packets or [])

    # Per-view positive evidence for AMMO_VIEW_ASSET_BINDING_PENDING: the FINAL
    # Ammo pass must carry one verification row for the exact source view id
    # with the verified status, and that id must not appear in its error list.
    verified_view_ids: set = set()
    view_error_ids: set = set()
    view_verification_path: Optional[Path] = None
    if run.ammo_dir is not None:
        view_verification_path = (run.ammo_dir /
                                  "ammo_model_view_asset_verification.json")
        if view_verification_path.is_file():
            verification = _load_json(view_verification_path)
            for row in verification.get("rows") or []:
                if (isinstance(row, dict)
                        and type(row.get("source_view_id")) is int
                        and row.get("status") == "asset_indexed_and_verified"):
                    verified_view_ids.add(row["source_view_id"])
            for error in verification.get("errors") or []:
                if (isinstance(error, dict)
                        and type(error.get("source_view_id")) is int):
                    view_error_ids.add(error["source_view_id"])
    verified_view_ids -= view_error_ids

    captured_d38: set = set()
    captured_d40: set = set()
    if run.weapon_slices is not None and run.weapon_slices.is_file():
        slices = _load_json(run.weapon_slices)
        referenced = (((slices.get("slices") or {}).get("weapon_definition_38")
                       or {}).get("referenced_slices") or {})
        captured_d38 = {int(key) for key in referenced if str(key).isdigit()}
        merged = run.work / "weapons" / f"{run.title}_equipment_with_weapon_slices.json"
        if merged.is_file():
            layout = (_load_json(merged).get("memory_layout") or {})
            captured_d40 = {
                int(key) for key in
                ((layout.get("weapon_definition_40_consumer_slices") or {})
                 .get("referenced_slices") or {})
                if str(key).isdigit()}
            captured_d38 |= {
                int(key) for key in
                ((layout.get("weapon_definition_38_consumer_slices") or {})
                 .get("referenced_slices") or {})
                if str(key).isdigit()}

    vehicle_rows_index: Optional[Dict[str, Any]] = None
    candidate = run.work / "vehicles" / "final" / "rows_index.json"
    if candidate.is_file():
        vehicle_rows_index = _load_json(candidate)
    runnable_vehicle_ids = {
        int(row.get("source_vehicle_id"))
        for row in (vehicle_rows_index or {}).get("rows") or []
        if row.get("status") == "runnable"
        and isinstance(row.get("source_vehicle_id"), int)}

    reevaluated: List[Dict[str, Any]] = []
    support_gaps_present = any(
        gap.get("stage") == "closure" and gap.get("kind") == "support"
        for gap in run.gaps)
    supported_support_ids: set = set()
    if support_gaps_present:
        # Tag-9 selector/payload rows, type_tag 10 aircraft rows and the
        # type_tag 7/11 native identity routes are three separate same-run
        # proofs; each item is judged by its own typed pair.
        supported_support_ids = _support_conversion_evidence(run)
        supported_support_ids |= _air_support_conversion_evidence(run)
        supported_support_ids |= _fortification_minefield_conversion_evidence(run)
    for gap in run.gaps:
        if gap.get("stage") == "closure" and gap.get("kind") is not None:
            unresolved = [
                item for item in gap.get("unresolved") or []
                if not (
                    item.get("code") == "SUPPORT_HOST_CONVERSION_UNRESOLVED"
                    and gap.get("kind") == "support"
                    and isinstance(gap.get("id"), int)
                    and _support_item_converted(item, gap["id"],
                                                supported_support_ids))
                and not _unresolved_item_resolved(item, resolved_packet_ids,
                                                  unresolved_packet_ids,
                                                  captured_d38, captured_d40,
                                                  runnable_vehicle_ids,
                                                  gap_id=gap.get("id")
                                                  if isinstance(gap.get("id"), int) else None)]
            if not unresolved:
                continue
            gap = {**gap, "unresolved": unresolved}
        elif gap.get("stage") == "closure" \
                and gap.get("code") == "VEHICLE_ROW_SOURCE_NOT_PROVIDED" \
                and isinstance(gap.get("target_id"), int):
            if gap["target_id"] in runnable_vehicle_ids:
                continue
        elif gap.get("code") == "unresolved_closure_packet_ids":
            # Same per-item standard as the closure 'unresolved' items: EVERY id
            # this gap originally named must carry its own final non-empty
            # resolved_terminals entry and sit outside the final unresolved
            # set.  A missing report, a missing original id list, or a missing
            # per-packet record keeps the gap; other packets' success never
            # covers this gap's ids, and an empty final unresolved set alone
            # implies nothing.
            original_ids = [value for value in gap.get("ids") or []
                            if isinstance(value, int) and not isinstance(value, bool)]
            if not original_ids:
                # A gap with no original id list cannot be cleared: there is no
                # per-item evidence to contradict what the earlier pass named.
                reevaluated.append(gap)
                continue
            still_unresolved = [
                packet_id for packet_id in original_ids
                if not resolved_packet_ids.get(packet_id)
                or packet_id in unresolved_packet_ids]
            if not still_unresolved:
                continue
            if run.ammo_dir is not None and final_ammo_report and packet_resolution:
                gap = {**gap, "ids": sorted(still_unresolved),
                       "report": str(run.ammo_dir / "ammo_producer_report.json")}
        elif (gap.get("code") in AMMO_REPORT_GAP_CODES
              and str(gap.get("report") or "").replace("\\", "/").endswith(
                  "/ammo_producer_report.json")):
            # Every Ammo pass records the keys its own report still names.  The
            # FINAL consumed pass is the authority: a non-empty value carries
            # the still-unresolved ids, and a missing final report/key resolves
            # nothing (the earlier gap stays verbatim).  An empty value resolves
            # only with per-id positive evidence from the final ``ammo_id_map``:
            # the id exists there and is not blocked/pending.  An id the final
            # report cannot vouch for keeps the gap, even when the list is empty.
            if not final_ammo_report or gap["code"] not in final_ammo_report:
                reevaluated.append(gap)
                continue
            remaining = final_ammo_report.get(gap["code"])
            if gap["code"] not in AMMO_ID_GAP_CODES:
                # ``missing_source_rows`` is a structural input list: the final
                # report's own value is the authority, not a per-id map.
                if remaining and not isinstance(remaining, list):
                    reevaluated.append(gap)
                    continue
                if remaining:
                    gap = {**gap, "ids": remaining,
                           "report": str(run.ammo_dir / "ammo_producer_report.json")}
                    reevaluated.append(gap)
                    continue
                continue
            # Id-type keys: every original id needs its own final positive
            # record.  A non-empty final list never replaces this gap's ids —
            # remaining ids are no evidence about ids this gap did not name.
            original_ids = [value for value in gap.get("ids") or []
                            if isinstance(value, int) and not isinstance(value, bool)]
            if not original_ids:
                reevaluated.append(gap)
                continue
            if remaining and not isinstance(remaining, list):
                reevaluated.append(gap)
                continue
            remaining_ids = {value for value in (remaining or [])
                             if isinstance(value, int) and not isinstance(value, bool)}
            final_id_map = final_ammo_report.get("ammo_id_map")
            if not isinstance(final_id_map, dict) or not final_id_map:
                reevaluated.append(gap)
                continue
            missing_evidence = []
            for source_id in original_ids:
                if source_id in remaining_ids:
                    missing_evidence.append(source_id)
                    continue
                entry = final_id_map.get(str(source_id), final_id_map.get(source_id))
                if not isinstance(entry, dict):
                    missing_evidence.append(source_id)
                    continue
                if entry.get("blocked") or entry.get("pending_model_binding"):
                    missing_evidence.append(source_id)
            if missing_evidence:
                gap = {**gap, "ids": missing_evidence,
                       "report": str(run.ammo_dir / "ammo_producer_report.json")}
                reevaluated.append(gap)
                continue
            continue
        elif gap.get("code") == "AMMO_VIEW_ASSET_BINDING_PENDING":
            # Per-id positive evidence from the FINAL verification document:
            # each original view id must carry its own verified row and sit
            # outside the error list.  Another view's success, a non-empty
            # "checked" count, or a globally empty error list resolves nothing.
            original_ids = [value for value in gap.get("ids") or []
                            if isinstance(value, int) and not isinstance(value, bool)]
            if (not original_ids or view_verification_path is None
                    or not view_verification_path.is_file()):
                reevaluated.append(gap)
                continue
            still_pending = [view_id for view_id in original_ids
                             if view_id not in verified_view_ids]
            if not still_pending:
                continue
            gap = {**gap, "ids": still_pending,
                   "report": str(view_verification_path)}
            reevaluated.append(gap)
            continue
        reevaluated.append(gap)
    run.gaps[:] = reevaluated


def _unresolved_item_resolved(item: Dict[str, Any], resolved_packet_ids: Dict[int, Any],
                              unresolved_packet_ids: set, captured_d38: set,
                              captured_d40: set, runnable_vehicle_ids: set,
                              gap_id: Optional[int] = None) -> bool:
    """Return True when this closure 'unready' item is contradicted by a final
    produced artifact of this same run.  Every verdict is positive evidence for
    THIS item: an absent artifact never resolves an item, an empty
    "unresolved" set never implies resolution, and another row's success never
    covers this id."""
    code = item.get("code")
    reason = str(item.get("reason") or "")
    if code == "AMMO_PACKET_HOST_MAPPING_UNRESOLVED":
        import re
        match = re.search(r"source Ammo packet (\d+)", reason)
        if match is None:
            return False
        packet_id = int(match.group(1))
        # Positive evidence only: this exact packet must appear in the final
        # report's per-packet resolved terminals.  An absent/unreadable report
        # resolves nothing, and the packet must not sit in the final unresolved
        # set — an empty unresolved set with no resolved entry for THIS packet
        # is not a resolution.
        resolved = resolved_packet_ids.get(packet_id)
        if not resolved:
            return False
        return packet_id not in unresolved_packet_ids
    if code == "VEHICLE_ROW_SOURCE_NOT_PROVIDED":
        import re
        match = re.search(r"source vehicle (\d+)", reason)
        if match is not None:
            return int(match.group(1)) in runnable_vehicle_ids
        # The reason text may predate the id being embedded in the item; the
        # carrying gap's own ``id`` is the same source vehicle in that case.
        if gap_id is not None:
            return gap_id in runnable_vehicle_ids
        return False
    if code == "WEAPON_DEFINITION_38_SLICE_NOT_CAPTURED":
        import re
        match = re.search(r"weapon_definition_38_id (\d+)", reason)
        return match is not None and int(match.group(1)) in captured_d38
    if code == "WEAPON_DEFINITION_40_SLICE_NOT_CAPTURED":
        import re
        match = re.search(r"weapon_definition_40_id (\d+)", reason)
        return match is not None and int(match.group(1)) in captured_d40
    return False


def _support_conversion_evidence(run: "ImportRun") -> set:
    """Same-run positive evidence for tag-9 support records.

    The static support capture records every tag-9 source id with a blanket
    ``host_conversion_status = not_converted`` because that document was written
    before any host table existed.  A record is only counted as converted here
    when this run produced an installable selector/payload union row pair whose
    numeric relocations prove the record's own dependencies:

    * selector +0x00 -> payload index, +0x04/+0x08 carried verbatim;
    * payload +0x08/+0x0C/+0x10 Name ordinals mapped to prepared host indices
      (a zero source ordinal stays zero);
    * every nonzero source Ammo id of this record's five pairs remapped to a
      positive host Ammo row;
    * the parameter-table row the payload references is byte-identical;
    * the pack ships the identical rows the loader reads
      (``data/support_union_rows.json``).

    Returns the set of source ids with complete evidence.  A missing artifact,
    a missing pack row set (no completed pack stage or no
    ``data/support_union_rows.json``), a blocked row, a missing relocation or a
    pack mismatch contributes nothing: status strings, non-empty totals and
    work-stage candidates are never evidence.
    """
    result: set = set()
    artifact = run.work / "personnel" / "tag9_support_union_rows.json"
    if not artifact.is_file():
        return result
    try:
        document = _load_json(artifact)
    except (OSError, ValueError):
        return result
    if (document.get("installable") is not True
            or document.get("install_blocker") is not None
            or str(document.get("source_title") or "").upper() != run.adapter.upper_title):
        return result
    selector_table = document.get("selector_table") or {}
    payload_table = document.get("payload_table") or {}
    if selector_table.get("blocked_rows") or payload_table.get("blocked_rows"):
        return result
    checks = document.get("parameter_table_checks") or []
    if not checks or any(check.get("bytes_equal") is not True for check in checks):
        return result
    check_indices = {
        int(check["index"]) for check in checks
        if isinstance(check.get("index"), int) and not isinstance(check.get("index"), bool)}
    payload_rows = {}
    for row in payload_table.get("appended_rows") or []:
        payload_id = row.get("source_payload_id")
        if (row.get("installable") is not True
                or not isinstance(payload_id, int) or isinstance(payload_id, bool)):
            continue
        payload_rows[payload_id] = row

    capture_path = run.adapter.support_capture_path(run.db_dir)
    if not capture_path.is_file():
        return result
    try:
        capture = _load_json(capture_path)
    except (OSError, ValueError):
        return result
    capture_records = capture.get("records") or {}

    # The claim this function licenses is that the *shipped* pack carries the
    # identical rows the loader reads, so a run without a completed pack stage
    # has nothing to compare against.  A work-stage document is only a
    # production candidate; without the pack's own row set it contributes no
    # positive evidence (it must not shrink a real tag-9 gap).
    if run.pack_dir is None:
        return result
    pack_path = run.pack_dir / "data" / "support_union_rows.json"
    try:
        if pack_path.is_file():
            pack_document = _load_json(pack_path)
        else:
            from binary_pack_codec import CompileError, open_pack_runtime_tables
            rt = open_pack_runtime_tables(run.pack_dir)
            pack_document = rt.read_support_union_rows() if rt is not None else None
    except (OSError, ValueError, CompileError):
        return result
    if not isinstance(pack_document, dict):
        return result
    if (pack_document.get("schema") not in ("aio.cmx2.support-union-rows.v2",
                                            "aio.cmx2.support-union-rows.v1")
            or str(pack_document.get("source_title") or "").upper() != run.adapter.upper_title):
        return result
    blocked = pack_document.get("blocked") or {}
    if blocked.get("selector_rows") or blocked.get("payload_rows"):
        return result
    pack_selectors = {
        int(row["source_id"]): row for row in pack_document.get("selector_rows") or []
        if isinstance(row.get("source_id"), int)}
    pack_payloads = {
        int(row["source_payload_id"]): row
        for row in pack_document.get("payload_rows") or []
        if isinstance(row.get("source_payload_id"), int)}

    for selector in selector_table.get("appended_rows") or []:
        if selector.get("installable") is not True:
            continue
        source_id = selector.get("source_id")
        payload_index = selector.get("source_payload_index")
        if (not isinstance(source_id, int) or isinstance(source_id, bool)
                or not isinstance(payload_index, int) or isinstance(payload_index, bool)):
            continue
        record = capture_records.get(f"9:{source_id}")
        payload = payload_rows.get(payload_index)
        if not isinstance(record, dict) or payload is None:
            continue
        if record.get("type_tag") != 9 or record.get("source_id") != source_id:
            continue
        if record.get("payload_id") != payload_index:
            continue

        def relocations(row):
            entries = {}
            for relocation in row.get("relocations") or []:
                # Selector rows name the field `host_offset`; payload rows use
                # `offset`. Both are the same byte offset in the union row.
                raw_offset = relocation.get("offset", relocation.get("host_offset"))
                try:
                    entries[int(str(raw_offset), 0)] = relocation
                except (TypeError, ValueError):
                    continue
            return entries

        try:
            selector_view = bytes.fromhex(record.get("selector_view", {}).get("raw_hex") or "")
            payload_view = bytes.fromhex(record.get("payload_view", {}).get("raw_hex") or "")
            union_selector = bytes.fromhex(selector.get("row_hex") or "")
            union_payload = bytes.fromhex(payload.get("row_hex") or "")
        except (TypeError, ValueError):
            continue
        if len(selector_view) < 12 or len(payload_view) < 0x14 or not union_selector or not union_payload:
            continue
        if int.from_bytes(union_selector[0:4], "little") != selector.get("union_row"):
            continue
        if int.from_bytes(union_payload[0:4], "little") != payload.get("union_row"):
            continue

        selector_relocations = relocations(selector)
        payload_relocations = relocations(payload)
        carried = selector_relocations.get(0x08)
        if carried is None or carried.get("host_value") != payload.get("union_row"):
            continue
        if carried.get("source_value") != payload_index:
            continue
        if selector_relocations.get(0x0C, {}).get("host_value") != int.from_bytes(
                selector_view[4:8], "little"):
            continue
        if selector_relocations.get(0x10, {}).get("host_value") != int.from_bytes(
                selector_view[8:12], "little"):
            continue

        # Name dependencies: +0x08/+0x0C/+0x10 source ordinals must be covered
        # by their own relocation, and a zero ordinal keeps a zero host index.
        names_ok = True
        for offset in (0x08, 0x0C, 0x10):
            relocation = payload_relocations.get(offset)
            if relocation is None:
                names_ok = False
                break
            source_value = int.from_bytes(payload_view[offset:offset + 4], "little")
            if relocation.get("source_value") != source_value:
                names_ok = False
                break
            if source_value == 0 and relocation.get("host_value") != 0:
                names_ok = False
                break
            if source_value != 0 and relocation.get("host_value") in (None, 0):
                names_ok = False
                break
        if not names_ok:
            continue

        # Ammo dependencies: every nonzero pair id of this record must have its
        # own slot relocation to a positive host Ammo row.
        ammo_ok = True
        pairs = [pair for pair in record.get("source_ammo_pairs") or []
                 if isinstance(pair.get("slot_index"), int)]
        for pair in pairs:
            source_ammo_id = pair.get("source_ammo_id")
            if not isinstance(source_ammo_id, int) or source_ammo_id == 0:
                continue
            offset = 0x34 + int(pair["slot_index"]) * 8
            relocation = payload_relocations.get(offset)
            if relocation is None:
                ammo_ok = False
                break
            if relocation.get("source_value") != source_ammo_id:
                ammo_ok = False
                break
            if not isinstance(relocation.get("host_value"), int) or relocation["host_value"] <= 0:
                ammo_ok = False
                break
            if not str(relocation.get("rule") or "").startswith(
                    "source Ammo row index -> host Ammo union row"):
                ammo_ok = False
                break
        if not ammo_ok:
            continue

        parameter_index = int.from_bytes(payload_view[0x14:0x18], "little")
        if parameter_index not in check_indices:
            continue
        if int.from_bytes(union_payload[0x14:0x18], "little") != parameter_index:
            continue

        packed_selector = pack_selectors.get(source_id)
        packed_payload = pack_payloads.get(payload_index)
        if (packed_selector is None or packed_payload is None
                or packed_selector.get("row_hex") != selector.get("row_hex")
                or packed_payload.get("row_hex") != payload.get("row_hex")
                or packed_selector.get("payload_union_row") != payload.get("union_row")):
            continue
        result.add((9, source_id))
    return result


def _air_support_conversion_evidence(run: "ImportRun") -> set:
    """Same-run positive evidence for type_tag 10 air-support records.

    The static support capture records every type_tag 10 source id with the
    blanket ``host_conversion_status = not_converted`` because it was written
    before the aircraft/window/weapon union existed.  A record only counts as
    converted here when this run's producer emitted an installable aircraft row
    and the completed pack ships the identical three-table document the loader
    reads (``data/air_support_union_rows.json``):

    * the record is emittable and carries its union row plus private stream id;
    * its aircraft row, window row and every weapon row it names appear in the
      shipped pack document with the same union rows and the same bytes;
    * the pack document declares the native prefix sizes.

    Returns the set of source ids with complete evidence.  A missing artifact,
    a missing pack row set, a blocked record, a union-row/stream-id mismatch or
    a byte mismatch contributes nothing: status strings and work-stage
    candidates are never evidence.
    """
    result: set = set()
    if run.air_rows is None or not Path(run.air_rows).is_file() or run.pack_dir is None:
        return result
    try:
        document = _load_json(Path(run.air_rows))
    except (OSError, ValueError):
        return result
    if (document.get("schema") != "aio.cmx2.tag10-air-support-union-rows.v1"
            or str(document.get("source_title") or "").upper() != run.adapter.upper_title):
        return result
    pack_path = run.pack_dir / "data" / "air_support_union_rows.json"
    try:
        if pack_path.is_file():
            pack_document = _load_json(pack_path)
        else:
            from binary_pack_codec import CompileError, open_pack_runtime_tables
            rt = open_pack_runtime_tables(run.pack_dir)
            pack_document = rt.read_air_support_union_rows() if rt is not None else None
    except (OSError, ValueError, CompileError):
        return result
    if not isinstance(pack_document, dict):
        return result
    if (pack_document.get("schema") != "aio.cmx2.air-support-union-rows.v1"
            or str(pack_document.get("source_title") or "").upper() != run.adapter.upper_title
            or pack_document.get("native_aircraft_rows") != 102
            or pack_document.get("native_window_rows") != 24
            or pack_document.get("native_weapon_rows") != 43):
        return result
    pack_aircraft = {
        int(row["source_id"]): row for row in pack_document.get("aircraft_rows") or []
        if isinstance(row.get("source_id"), int)}
    pack_windows = {
        int(row["source_window_index"]): row
        for row in pack_document.get("window_rows") or []
        if isinstance(row.get("source_window_index"), int)}
    pack_weapons = {
        int(row["source_weapon_id"]): row
        for row in pack_document.get("weapon_rows") or []
        if isinstance(row.get("source_weapon_id"), int)}
    work_aircraft = {
        int(row["source_id"]): row
        for row in (document.get("aircraft_table") or {}).get("appended_rows") or []
        if isinstance(row.get("source_id"), int)}
    work_windows = {
        int(row["source_window_index"]): row
        for row in (document.get("window_table") or {}).get("appended_rows") or []
        if isinstance(row.get("source_window_index"), int)}
    work_weapons = {
        int(row["source_weapon_id"]): row
        for row in (document.get("weapon_table") or {}).get("appended_rows") or []
        if isinstance(row.get("source_weapon_id"), int)}

    for record in document.get("records") or []:
        if not isinstance(record, dict) or record.get("emittable") is not True:
            continue
        if record.get("blocker") is not None or record.get("blockers"):
            continue
        source_id = record.get("source_id")
        slot = record.get("host_target_slot")
        stream_id = record.get("stream_id")
        if (type(source_id) is not int or type(slot) is not int or slot <= 0
                or type(stream_id) is not int or not 0 < stream_id <= 0x7FFF):
            continue
        work_row = work_aircraft.get(source_id)
        pack_row = pack_aircraft.get(source_id)
        if (work_row is None or pack_row is None
                or work_row.get("union_row") != slot
                or pack_row.get("union_row") != slot
                or pack_row.get("stream_id") != stream_id
                or pack_row.get("row_hex") != work_row.get("row_hex")):
            continue
        window_index = (record.get("window") or {}).get("source_window_index")
        work_window = work_windows.get(window_index)
        pack_window = pack_windows.get(window_index)
        if (work_window is None or pack_window is None
                or work_window.get("union_row") != pack_window.get("union_row")
                or work_window.get("row_hex") != pack_window.get("row_hex")):
            continue
        weapons_ok = True
        for entry in record.get("weapons") or []:
            weapon_id = entry.get("source_weapon_id")
            work_weapon = work_weapons.get(weapon_id)
            pack_weapon = pack_weapons.get(weapon_id)
            if (work_weapon is None or pack_weapon is None
                    or work_weapon.get("union_row") != pack_weapon.get("union_row")
                    or work_weapon.get("row_hex") != pack_weapon.get("row_hex")):
                weapons_ok = False
                break
        if not weapons_ok:
            continue
        result.add((10, source_id))
    return result


def _fortification_minefield_conversion_evidence(run: "ImportRun") -> set:
    """Same-run positive evidence for type_tag 7 / 11 identity records.

    The static CMBS support capture records those rows with the blanket
    ``host_conversion_status = not_converted`` because it predates the identity
    proof.  A record only counts as converted here when this run's converter
    proved the physical records and the completed pack carries the same identity
    route:

    * the work record is emittable, carries no blocker, and names a positive
      ``host_target_slot`` plus the exact title-local Name text on both sides;
    * the pack report's ``fortification_minefield_identity_routes`` names the
      same ``(type_tag, source_id)`` with the same host slot, ``kind`` and
      ``row_ref``;
    * the converter's own table-block comparison says the only differences are
      the title-local Name ordinals and that the +0x00 row ordinal matches in
      both images.

    Returns the set of ``(type_tag, source_id)`` pairs with complete evidence.
    Status strings and work-stage candidates are never evidence.
    """
    result: set = set()
    document = getattr(run, "fortification_minefield_document", None)
    if not isinstance(document, dict) or run.pack_dir is None:
        return result
    if (document.get("schema") != "aio.cmx2.fortification-minefield-identity.v2"
            or str(document.get("source_title") or "").upper() != run.adapter.upper_title):
        return result
    block = (((document.get("geometry") or {}).get("tag11") or {})
             .get("block_comparison") or {})
    if not (block.get("differences_are_name_ordinals_only") is True
            and block.get("row_ordinals_equal_index_in_both_images") is True):
        return result
    pack_report_path = run.pack_dir / "reports" / "root_closure.json"
    if not pack_report_path.is_file():
        return result
    try:
        pack_report = _load_json(pack_report_path)
    except (OSError, ValueError):
        return result
    pack_routes = {
        (int(row["type_tag"]), int(row["source_id"])): row
        for row in (pack_report.get("fortification_minefield_identity_routes") or {})
        .get("routes") or []
        if isinstance(row, dict) and type(row.get("type_tag")) is int
        and type(row.get("source_id")) is int}
    for record in document.get("records") or []:
        if not isinstance(record, dict) or record.get("emittable") is not True:
            continue
        tag = record.get("type_tag")
        source_id = record.get("source_id")
        slot = record.get("host_target_slot")
        if type(tag) is not int or tag not in (7, 11) \
                or type(source_id) is not int or source_id <= 0 \
                or type(slot) is not int or slot != source_id:
            continue
        name = (record.get("identity_evidence") or {}).get("display_name") or {}
        if name.get("equal") is not True:
            continue
        pack_row = pack_routes.get((tag, source_id))
        if (pack_row is None
                or pack_row.get("emittable") is not True
                or pack_row.get("host_target_slot") != slot
                or pack_row.get("kind") != record.get("kind")
                or pack_row.get("row_ref") != record.get("row_ref")):
            continue
        result.add((tag, source_id))
    return result


def _support_item_type_tag(item: Dict[str, Any]) -> Optional[int]:
    """The type_tag a closure support item names, from its structured identity.

    The closure writes one item per reached ``(type_tag, id)`` pair and carries
    ``type_tag`` (plus the pair's own ``source_id``) as an explicit field.  The
    text is never parsed: a tag 9 record and a tag 10 record can share an id, and
    a reason-string heuristic is exactly how one family's conversion would clear
    the other family's gap.  An item that carries no typed field is not cleared.
    """
    tag = item.get("type_tag")
    if isinstance(tag, bool) or not isinstance(tag, int):
        return None
    return tag


def _support_item_converted(item: Dict[str, Any], source_id: int,
                            evidence: set) -> bool:
    """Whether this run's own rows convert exactly the pair the item names."""
    tag = _support_item_type_tag(item)
    if tag is None:
        return False
    item_id = item.get("source_id")
    if isinstance(item_id, int) and not isinstance(item_id, bool) \
            and item_id != source_id:
        # The item names another pair; never let it clear this gap.
        return False
    return (tag, source_id) in evidence


def _pack_report_gaps(run: ImportRun) -> None:
    report = run.pack_dir / "reports" / "build_report.json"
    if not report.is_file():
        run.gaps.append({
            "stage": "pack",
            "code": "PACK_BUILD_REPORT_MISSING",
            "severity": "BLOCK",
            "reason": f"the pack build wrote no report, so no dependency can be checked: {report}",
        })
        return
    document = _load_json(report)
    status = document.get("status")
    if status != "SUCCESS":
        run.gaps.append({
            "stage": "pack",
            "code": "PACK_STATUS_NOT_SUCCESS",
            "severity": "BLOCK",
            "status": status,
            "reason": document.get("status_scope"),
        })
    for missing in document.get("missing_dependencies") or []:
        run.gaps.append({
            "stage": "pack",
            "code": "PACK_MISSING_DEPENDENCY",
            "dep_id": missing.get("dep_id"),
            "severity": missing.get("severity"),
            "reason": missing.get("reason"),
        })
    for blocker in (document.get("consumer_boundary") or {}).get("blockers") or []:
        if isinstance(blocker, dict):
            run.gaps.append({
                "stage": blocker.get("stage") or "consumer_boundary",
                "code": blocker.get("code") or "AMMO_CONSUMER_BRANCH_UNSUPPORTED",
                "severity": blocker.get("severity") or "BLOCK",
                "domain": blocker.get("domain"),
                "dispatch_index": blocker.get("dispatch_index"),
                "branch_name": blocker.get("branch_name"),
                "source_ammo_ids": blocker.get("source_ammo_ids"),
                "reason": blocker.get("reason"),
            })
    for warning in (document.get("consumer_boundary") or {}).get("warnings") or []:
        if isinstance(warning, dict):
            run.gaps.append({**warning, "severity": "WARN"})
            print(f"[import_title_content] WARNING: {warning.get('reason')}")


# A gap blocks the enabled registration only when a row the pack must install
# cannot be produced as demanded.  Conditional/optional diagnostics (a missing
# "-limbered" model, the pre-pack vehicle/crew host-readiness probes of the
# source-first closure) stay visible in the report without blocking, and a
# producer stage that failed never reaches this list at all because it raises.
BLOCKING_GAP_CODES = frozenset({
    # A demanded primary/launcher/Ammo view was allocated but its real source
    # model is absent; the row would name a model the pack does not ship.
    "SHARED_VIEW_REQUIRED_ASSET_MISSING",
    # A demanded smallarm class has no allocated union row/target, so the
    # runtime would keep the host smallarm row for that D40 consumer.
    "LAUNCHER_TAGS_REJECTED",
    "SMALLARM_CLASS_TARGET_MISSING",
    "SMALLARM_CLASS_REJECTED",
    # Source-side station classes this pack does not convert remain a real
    # dependency gap; a class-2-only conversion is not a complete vehicle.
    "STATION_SOURCE_CLASSES_NOT_CONVERTED",
    # A private union row the pack would install still carries a field the
    # producer could not resolve (explicit zero/typed status).  The row is
    # emitted, but the conversion is not complete.
    "SMALLARM_PRIVATE_ROW_UNRESOLVED_FIELDS",
    # A requested appearance row the profile stage points at could not be
    # emitted, and a selected vehicle row is blocked.
    "APPEARANCE_ROWS_BLOCKED",
    "VEHICLE_ROWS_BLOCKED",
    # A D38 row the pack would install still carries a source-domain +0x30
    # support index: the host consumer would index the host support table with
    # a value that names another weapon (or no row at all).
    "SUPPORT_PRIVATE_ROW_UNRESOLVED_FIELDS",
    # B03/B04 title adapter, version/layout, and consumer-boundary gates.
    "AMMO_CONSUMER_BRANCH_UNSUPPORTED",
    "AMMO_DESCRIPTOR_CONSUMER_UNSUPPORTED",
    "AMMO_TOW2B_WEAPON_COVERAGE_UNSUPPORTED",
    "AMMO_RUNTIME_SUPPORT_UNSUPPORTED",
    "TITLE_ADAPTER_UNIMPLEMENTED",
    "VERSION_LAYOUT_MISMATCH",
})


def _gap_is_blocking(gap: Dict[str, Any]) -> bool:
    if gap.get("stage") == "pack":
        return str(gap.get("severity") or "").upper() == "BLOCK"
    return gap.get("code") in BLOCKING_GAP_CODES


def _blocking_gaps(run: ImportRun) -> List[Dict[str, Any]]:
    return [gap for gap in run.gaps if _gap_is_blocking(gap)]


def _describe_gap(gap: Dict[str, Any]) -> str:
    label = gap.get("code") or gap.get("stage") or "gap"
    detail = (gap.get("dep_id")
              or (f"c{gap['dispatch_index']}:{gap.get('source_ammo_ids')}"
                  if gap.get("dispatch_index") is not None else None)
              or ",".join(str(value) for value in (
                  gap.get("d40_ids") or gap.get("missing_source_models")
                  or gap.get("ids") or []))
              or gap.get("blocked_rows"))
    return f"{label}" + (f" [{detail}]" if detail else "")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Complete title -> CMSF2 production import: source closure -> "
            "current producer outputs -> full pack publication"),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--title", default="cmbs", choices=SUPPORTED_TITLES,
                        help=f"source title ({', '.join(SUPPORTED_TITLES)})")
    parser.add_argument("--source-export-dir", type=Path, required=True,
                        help="canonical cmx2-aio-source-fields/v1 export root")
    parser.add_argument("--db-dir", type=Path, required=True,
                        help="normalized db root carrying derived/runtime_<title>_to_cmsf2.json "
                             "and derived/materialized_vehicles/<title>_stage2.json")
    parser.add_argument("--host-exe", type=Path, required=True,
                        help="CMSF2 executable, read statically")
    parser.add_argument("--source-exe", type=Path, required=True,
                        help="source title executable, read statically")
    parser.add_argument("--sound-export-dir", type=Path,
                        help="private sound export for the pack. Without it the export is built "
                             "automatically from this run's own primary resource requirements "
                             "and the confirmed CMBS source archives (--source-archive, else the "
                             "archives_indexed of --source-manifest); an explicit directory is "
                             "used verbatim")
    parser.add_argument("--wave1-map-assets-dir", type=Path,
                        help="optional build_cmbs_wave1_map_assets.py output directory to stage "
                             "and publish with the pack")
    parser.add_argument("--wave2-foliage-assets-dir", type=Path,
                        help="optional build_cmbs_wave2_foliage_assets.py output directory to stage "
                             "and publish with the pack")
    parser.add_argument("--wave3-building-assets-dir", type=Path,
                        help="optional build_cmbs_wave3_building_assets.py output directory to stage "
                             "and publish with the pack (auto-produced for CMBS when omitted)")
    parser.add_argument("--wave3-indep-buildings-brz", type=Path,
                        help="optional build_cmbs_indep_buildings_brz.py output .brz archive to stage "
                             "and publish with the pack (auto-produced for CMBS when omitted)")
    parser.add_argument("--visual-theme-brz", type=Path,
                        help="optional [mod_tag]-isolated visual theme .brz archive to stage "
                             "and publish with the pack (auto-produced for CMBS when omitted)")
    parser.add_argument("--weather-climate-dir", type=Path,
                        help="optional build_cmbs_weather_climate.py output directory to stage "
                             "and publish with the pack (auto-produced for CMBS when omitted)")
    parser.add_argument("--source-archive", type=Path, action="append", default=[],
                        help="confirmed CMBS source BRZ archive for the automatic private sound "
                             "export; repeat as needed. Default: every archives_indexed archive "
                             "of the run's CMBS resource manifest")
    parser.add_argument("--work-root", type=Path, default=None,
                        help="clean working root below aio/.tmp; receives work/, logs/, reports/")
    parser.add_argument("--out-root", type=Path, default=None,
                        help="alias for --work-root (isolated working root below aio/.tmp)")
    parser.add_argument("--publish-root", type=Path, default=None,
                        help="target root carrying mods/, Data/, and mods/aio_packs.json; "
                             "default: repository game root. Refused with --stage-only")
    parser.add_argument("--stage-only", action="store_true",
                        help="regenerate rows and copy one isolated pack; do not publish. "
                             "An enabled registry is written only after the registration gate passes")
    parser.add_argument("--isolate-root", type=Path, default=None,
                        help="isolated game root for --stage-only, below aio/.tmp and "
                             "outside production mods/")
    parser.add_argument("--cache-dir", type=Path, default=None,
                        help="working cache directory (default: <work-root>/work/cache)")
    parser.add_argument("--resume", action="store_true",
                        help="allow a partially populated output root (never an existing pack dir)")
    parser.add_argument("--pack-id", default=None,
                        help="explicit pack id (default: aio_<title>_runtime)")
    parser.add_argument("--formation-token-base", type=int, default=40000)
    parser.add_argument("--vehicle-token-base", type=int, default=16384,
                        help="first persistent +0x04 vehicle token; ledger assignments are reused")
    parser.add_argument("--source-country", type=int, default=None,
                        help="declared external source country descriptor index "
                             "(0=American, 1=Russian, 2=Ukrainian). Optional: each template "
                             "takes its real source nation from the roots that reach it "
                             "(the complete deployable-root contexts, else --source-exe ownership). "
                             "When supplied it is only the "
                             "fallback/declaration for templates those sources do not name; "
                             "a template with no real nation and no declared value is "
                             "refused, never defaulted")
    parser.add_argument("--source-sub-variant", type=int, default=10)
    parser.add_argument("--name-namespace", type=Path,
                        help="prepared namespace directory holding name_namespace.json and "
                             "text/strings.txt; otherwise materialize_cmbs_names.py writes one "
                             "under <out>/work/name_namespace")
    parser.add_argument("--role-bindings", type=Path,
                        help="existing native_personnel_role_bindings.json; otherwise it is "
                             "validated from aio/db/identity")
    parser.add_argument("--profile-projection", type=Path,
                        help="optional prebuilt personnel profile projection document consumed by "
                             "build_root_personnel_rows.py --profile-projection; the personnel "
                             "producer builds its own projection when this is omitted")
    parser.add_argument("--vehicle-assets-dir", type=Path,
                        help="completed vehicle asset export (source_target_mapping.json); "
                             "otherwise --vehicle-asset-manifest materializes one")
    parser.add_argument("--vehicle-asset-manifest", type=Path,
                        help="cmx2-aio-resource-manifest/v1 for CMBS vehicle models/bitmaps")
    parser.add_argument("--vehicle-tag-context", type=Path)
    parser.add_argument("--source-manifest", type=Path,
                        help="CMBS resource manifest for shared model views "
                             "(default aio/db/derived/resource_manifests/cmbs_to_cmsf2.json)")
    parser.add_argument("--combination-codec", type=Path,
                        help="published combination selector codec "
                             "(aio.cmsf2.combination-selector-codec.v1); default "
                             "aio/db/derived/equipment/cmsf2_combination_selector_codec.json. "
                             "A run whose codec is absent refuses to publish D38 combination "
                             "identities rather than binding a launcher pair to every row "
                             "sharing the same primary row")
    parser.add_argument("--primary-constructor-routes", type=Path,
                        help="source primary constructor route capture "
                             "(default aio/db/derived/equipment/primary_constructor_routes.json)")
    parser.add_argument("--template-grades", type=Path,
                        default=AIO_ROOT / "analysis/porting_wave25_vehicle_template_grades.json")
    parser.add_argument("--desc-crosswalk", type=Path,
                        default=AIO_ROOT / "analysis/porting_wave25_station_desc_crosswalk.json")
    parser.add_argument("--ref-map", type=Path,
                        default=AIO_ROOT / "analysis/porting_wave4_host_vehicle_fields.json")
    parser.add_argument("--asset-verification", type=Path,
                        help="vehicle asset verification JSON (staged model tokens)")
    parser.add_argument("--evidence-dir", type=Path,
                        help="directory with vehicle_verification.json when that pack input "
                             "exists (purchase classification reads --source-exe/--host-exe "
                             "by default; captured purchase tables must be named explicitly)")
    parser.add_argument("--roster-capture", type=Path,
                        help="explicit purchase evidence mode: captured source ownership table, "
                             "paired with --category-tables-capture; without both the pack "
                             "classifies from --source-exe/--host-exe")
    parser.add_argument("--category-tables-capture", type=Path,
                        help="explicit purchase evidence mode: captured source/host category "
                             "tables (aio.cmx2.category-table-capture.v1); its inline "
                             "tables.host.branch_category_flags is the host mask evidence. "
                             "Also the source of the single-vehicle membership's per-cell "
                             "category routes")
    parser.add_argument("--single-vehicle-membership-capture", type=Path,
                        help="required: saved companion capture carrying the verbatim CMBS "
                             "Single Vehicles table hex at 0x00AF3AA0 "
                             "(aio.cmx2.single-vehicle-raw-mcp-capture.v1). The build emits "
                             "data/vehicle_single_vehicle_membership.json from it; without "
                             "this file the run fails instead of reporting success with no "
                             "membership carrier. Category routes take the same tables the "
                             "purchase classifier resolved: the capture given by "
                             "--category-tables-capture, or the PE pair's tables")
    parser.add_argument("--single-vehicle-membership-decoded", type=Path,
                        help="optional decoded capture (single_vehicle_records_raw_capture.json) "
                             "cross-checked record by record against the membership hex")
    _default_specialist_capture = AIO_ROOT / "analysis/specialist_teams_source_catalog_20261126.json"
    parser.add_argument("--specialist-teams-capture", type=Path,
                        default=(_default_specialist_capture
                                 if _default_specialist_capture.is_file() else None),
                        help="companion capture carrying the verbatim CMBS Specialist Teams "
                             "table hex at 0x00AFA620 (aio.cmx2.teams-source-catalog-capture.v1)")
    parser.add_argument("--source-branch-flags", type=Path,
                        help="capture mode only: source DAT_00C4EA54 masks, required by "
                             "--source-mode legacy")
    parser.add_argument("--host-branch-flags", type=Path,
                        help="capture mode only: host DAT_00C61EB4 masks when the category "
                             "capture carries no inline branch flags")
    parser.add_argument("--side-branch-map", type=str,
                        help="explicit evidence-backed source side -> host branch pairs "
                             "('0=0,1=1') for the pack's host listing claim; without it that "
                             "claim stays blocked and is reported")
    parser.add_argument("--source-mode", choices=("current", "legacy"), default="current",
                        help="native FUN_005CF5D0 mode for the pack's source purchase "
                             "classification (default current)")
    parser.add_argument("--source-context", type=str, default=None,
                        help="explicit evidence-backed narrowing when a selected formation "
                             "has multiple source purchase contexts")
    parser.add_argument("--launcher-demand", type=Path,
                        help="explicit aio.cmx2.launcher-tag-demand.v1 override; the normal "
                             "path runs the smallarm producer's --launcher-demand-only mode "
                             "from this closure")
    parser.add_argument("--grenade-catalog-bridge", type=str, default=None,
                        help="live Ghidra read_memory bridge (e.g. http://127.0.0.1:8089) "
                             "used to re-export the Grenade catalogs/crosswalk into this run "
                             "before materializing assets; without it the captured "
                             "db/derived/equipment catalogs are the canonical offline input")
    parser.add_argument("--appearance-skin-catalog", type=Path)
    parser.add_argument("--appearance-skin-output-dir", type=Path)
    parser.add_argument("--appearance-body-catalog", type=Path)
    parser.add_argument("--appearance-body-source-dir", type=Path)
    parser.add_argument("--appearance-descriptor-catalog", type=Path)
    parser.add_argument("--appearance-descriptor-assets", type=Path)
    parser.add_argument("--appearance-descriptor-manifest", type=Path)
    parser.add_argument("--appearance-descriptor-tag-context", type=Path)
    parser.add_argument("--support-crosswalk", type=Path,
                        help="explicit D38 +0x30 support crosswalk "
                             "(aio.cmx2.support-record-crosswalk.v1) from "
                             "convert_cmbs_support_crosswalk.py; without it this run "
                             "produces the document from its own source/host binaries "
                             "and the Ammo crosswalk each personnel pass consumes")
    return parser


def execute(args: argparse.Namespace) -> int:
    run = ImportRun(args)
    status = "ok"
    error: Optional[str] = None
    report_path: Optional[Path] = None
    try:
        run.preflight()
        run.select_roots()
        run.stage_closure()
        # B03 row-layout gate for the domains this root closure actually reaches
        # (preflight only checked version/PE; it must not demand unrelated tables).
        reached_row_domains: List[str] = []
        if run.needs["vehicles"]:
            reached_row_domains.append("vehicle")
        if run.needs["ammo"]:
            reached_row_domains.append("ammo")
        if reached_row_domains:
            try:
                verify_reached_row_layouts(
                    run.adapter,
                    db_dir=run.db_dir,
                    source_export_dir=run.source_export,
                    required_row_domains=reached_row_domains,
                )
            except VersionLayoutGateError as exc:
                raise ImportFailure(str(exc)) from exc
        if run.needs["personnel"] and run._personnel_nation_basis() is None:
            raise ImportFailure(
                "the closure reaches personnel and no source nation is available for any "
                "template: the full deployable-root purchase contexts or --source-exe ownership "
                "table must identify its nation; the production entry does not permit "
                "hand-picked roots or a silent default (0=American, 1=Russian, 2=Ukrainian)")
        if run.needs["vehicles"] and not args.asset_verification:
            # An explicitly supplied verification wins.  Without one the run is
            # not refused here: stage_vehicle_inputs either materializes this
            # closure's own export (whose verification document it writes and
            # consumes) or reuses a prepared export and resolves that export's
            # verification.  Only a reused export with no verification at all
            # fails, and it fails there where the decision is made.
            evidence = (args.evidence_dir / "vehicle_verification.json"
                        if args.evidence_dir else None)
            if evidence is not None and evidence.is_file():
                args.asset_verification = evidence
        run.name_namespace = run._name_namespace()
        run.role_bindings = run._role_bindings() if run.needs["personnel"] else None

        if run.needs["vehicles"]:
            run.stage_vehicle_inputs()
        if run.needs["personnel"] or run.needs["pools"]:
            run.stage_personnel_demand()
        # The closure's weapon_definition_40 needs come from the crew-view capture
        # the catalog reads (source_fields). The pool-crew capture this run just
        # produced reaches crew templates the catalog marks CREW_VIEW_ROW_NOT_CAPTURED,
        # and its graph carries the real scoped D40 requests (e.g. a crew chain
        # whose template row is absent from the export). Union the graph's typed
        # D40 ids into the run needs BEFORE weapon slices / launcher demand / Ammo
        # pass1, so the smallarm producer sees the crew chain's real classes and
        # every missing smallarm target becomes a typed gap instead of a row the
        # pipeline never noticed. No id is hand-added: only the graph's own nodes.
        if run.personnel_graph is not None:
            graph_d38 = _graph_scoped_d38_ids(run.personnel_graph)
            missing_d38 = sorted(set(graph_d38) - set(run.needs["d38"]))
            if missing_d38:
                run.needs["d38"] = _unique_ints(
                    list(run.needs["d38"]) + graph_d38)
                if run.needs["d38"]:
                    run.needs["primary"] = True
                    run.needs["ammo"] = True
                    run.needs["personnel"] = True
                run.gaps.append({
                    "stage": "personnel_graph",
                    "code": "D38_NEEDS_SUPPLEMENTED_FROM_GRAPH",
                    "ids": missing_d38,
                    "reason": ("the personnel graph reaches scoped D38 requests beyond "
                               "the formation closure; the weapon-slice, grenade, primary "
                               "and ammo stages now cover them"),
                })
            graph_d40 = _graph_scoped_d40_ids(run.personnel_graph)
            missing_d40 = sorted(set(graph_d40) - set(run.needs["d40"]))
            if missing_d40:
                run.needs["d40"] = _unique_ints(
                    list(run.needs["d40"]) + graph_d40)
                # The smallarm flag was derived from the closure's d40 list at
                # closure time; the supplemented ids are real smallarm demands too.
                if run.needs["d40"]:
                    run.needs["smallarm"] = True
                    run.needs["ammo"] = True
                    run.needs["personnel"] = True
                run.gaps.append({
                    "stage": "personnel_graph",
                    "code": "D40_NEEDS_SUPPLEMENTED_FROM_GRAPH",
                    "ids": missing_d40,
                    "reason": ("the pool-crew graph reaches scoped D40 requests the "
                               "closure's crew-view capture could not expand; the "
                               "weapon-slice, launcher-demand and smallarm stages now "
                               "cover them"),
                })
        # The same-run typed D38 demand now becomes real Grenade rows, assets
        # and the D38 +0x08/+0x10 references before the personnel allocator
        # writes those slots (stage_personnel runs later in this entry).
        run.stage_grenade()
        run.stage_weapon_slices()
        if run.needs["vehicles"] or run.needs["primary"]:
            run.stage_class1_descriptors()
        if run.needs["ammo"]:
            # The class-3 mortar profile demand is a source-side dependency of
            # this run's vehicle scope, not a title-wide list: export it before
            # the first Ammo pass so every pass (and the final crosswalk) carries
            # the profile Ammo slots.
            run.stage_mortar_demand()
            # The type_tag 10 aircraft Ammo demand is exported from the same
            # closure before the first pass; every pass (and the final
            # crosswalk) then carries the aircraft weapon slots.
            run.stage_air_demand()
            run.stage_ammo("pass1", allow_unresolved=True,
                           personnel_doc=None, appearance=None)
        pass_a_demand: Optional[Path] = None
        if run.needs["primary"]:
            # The private sound identity is produced before the primary plan is
            # composed: the plan's +0x154/+0x158 fragments must already carry the
            # ids of the definitions this run exports and packs.
            run.stage_sound_export()
            run.stage_primary_plans()
            run.stage_primary("passA", extension=None, pack_asset_index=None,
                              appearance=None, personnel_doc=None)
            pass_a_demand = run.work / "primary" / "passA" / "primary_producer_demand.json"
        elif run._class5_sound_demand_present():
            # A run whose only sound consumer is a class-5 pool row still needs
            # the same initial export before that pool row is converted; it has
            # no primary plan, so nothing else in this block runs.
            run.stage_sound_export()

        shared_sequence: List[Any] = []
        if run.needs["primary"] and pass_a_demand is not None \
                and _demand_view_sequence(_load_json(pass_a_demand)):
            run.stage_shared_views(pass_a_demand, overwrite=False)
            shared_sequence = _demand_view_sequence(_load_json(pass_a_demand))
        elif run.needs["smallarm"]:
            raise ImportFailure(
                "the closure reaches smallarm/launcher tag rows, but the primary scope pass "
                "produced no model view demand; the shared-view producer accepts only a "
                "non-empty demand, so launcher union rows cannot be allocated for this root")
        if run.needs["smallarm"]:
            run.stage_smallarm()
        if run.needs["personnel"]:
            run.stage_personnel("pass1", crosswalk=run.ammo_crosswalk, appearance=None)
            if run.needs["appearance"]:
                run.stage_appearance()
            if run.needs["primary"]:
                run.stage_primary("passB0", extension=None, pack_asset_index=None,
                                  appearance=run.appearance_rows,
                                  personnel_doc=run.personnel_doc)

        scope_demand = pass_a_demand
        if run.needs["personnel"] and run.needs["primary"]:
            scope_demand = run.work / "primary" / "passB0" / "primary_producer_demand.json"
        if run.needs["primary"] and scope_demand is not None:
            scope_sequence = _demand_view_sequence(_load_json(scope_demand))
            if scope_sequence and scope_sequence != shared_sequence:
                run.stage_shared_views(scope_demand, overwrite=True)
                shared_sequence = scope_sequence
                if run.needs["smallarm"]:
                    run.stage_smallarm()
            if shared_sequence:
                extension = run.shared_dir / "data" / "primary_model_view_extension.json"
                index = run.shared_dir / "data" / "pack_asset_index.json"
                run.stage_primary("final", extension=extension, pack_asset_index=index,
                                  appearance=run.appearance_rows,
                                  personnel_doc=run.personnel_doc)
                final_demand = run.work / "primary" / "final" / \
                    "primary_producer_demand.json"
                final_sequence = _demand_view_sequence(_load_json(final_demand))
                if final_sequence != scope_sequence:
                    # The producer demand grew while binding the extension; allocate the
                    # new entries once, then bind again.
                    run.stage_shared_views(final_demand, overwrite=True)
                    if run.needs["smallarm"]:
                        run.stage_smallarm()
                    run.stage_primary("final2", extension=extension,
                                      pack_asset_index=index,
                                      appearance=run.appearance_rows,
                                      personnel_doc=run.personnel_doc)
                    final2 = _load_json(run.work / "primary" / "final2" /
                                        "primary_producer_demand.json")
                    if _demand_view_sequence(final2) != final_sequence:
                        raise ImportFailure(
                            "the shared model-view allocation does not stabilise against the "
                            "primary producer demand (two iterations); the demand still "
                            "changed after allocation")
                # The vehicle export was materialized before this document existed, so
                # its weapon-detail silhouettes are still missing. Re-run the same
                # materializer into the same export directory now that the declared
                # source/target pairs exist: one export, one selector, one copy path.
                run.stage_view_silhouettes(extension)
        if run.needs["primary"]:
            # The appearance/personnel documents widen the primary row reach
            # after the pre-plan scope.  Recompute it against the same producer
            # rule; if a definition the widened rows reference is missing, extend
            # the export, recompose the plan and re-run the last primary pass so
            # the shipped rows reference the shipped definitions.
            run.close_sound_export()

        # Pass B0/final publish the primary rows that the appearance condition
        # dwords resolve against.  Regenerate the same run's appearance against
        # those bindings before personnel/groups/pack consume it.  The later
        # document becomes the consumed one whether it is complete or blocked;
        # a producer failure propagates as the run's failure, never as a
        # fallback to the earlier document.
        if (run.needs["appearance"] and run.needs["primary"]
                and run.primary_bindings is not None):
            run.stage_appearance("after_primary")

        if run.needs["personnel"]:
            run.stage_personnel("pass2", crosswalk=run.ammo_crosswalk,
                                appearance=run.appearance_rows)
            run.stage_groups()
        if run.needs["ammo"]:
            # Convergence is judged on what consumers actually read, not on file
            # bytes: (1) the crosswalk's consumed mapping (source id -> unblocked
            # host Ammo id) and (2) the 0x28 private-view demand the shared
            # producer consumes (source_view_id, token) pairs.  Provenance paths
            # and closure documents differ between passes without changing what
            # anyone consumes; whole-file hashes would fake non-convergence.
            consumed_before = (_consumed_ammo_mapping(run.ammo_crosswalk)
                               if run.ammo_crosswalk is not None else None)
            views_before = (_consumed_ammo_view_demand(run._ammo_private_views())
                            if run.ammo_dir is not None else [])
            fed_slots = _demand_profile_slots(run.mortar_demand_documents)
            run.ammo_converged = False
            attempts = 0
            while True:
                attempts += 1
                if attempts > 3:
                    raise ImportFailure(
                        "the Ammo crosswalk and the root personnel demands do not converge "
                        "after three passes")
                run.stage_ammo("final" if attempts == 1 else f"final{attempts}",
                               allow_unresolved=False,
                               personnel_doc=run.personnel_doc,
                               appearance=run.appearance_rows)
                consumed_after = _consumed_ammo_mapping(run.ammo_crosswalk)
                views_after = _consumed_ammo_view_demand(run._ammo_private_views())
                mapping_changed = consumed_after != consumed_before
                views_changed = views_after != views_before
                # The demand-time screen can call a row native that this round's
                # final crosswalk proves is not.  Ask the same producer again
                # with the current crosswalk; only a document that actually adds
                # profile slots is retained and fed to the next Ammo pass.
                finalized = run.stage_finalized_mortar_demand(attempts)
                grown = False
                if finalized is not None:
                    slots = _demand_profile_slots([finalized])
                    if slots - fed_slots:
                        run.mortar_demand_documents.append(finalized)
                        fed_slots |= slots
                        grown = True
                if not mapping_changed and not views_changed and not grown:
                    # The demand is stable.  If its own views are still pending,
                    # the shared producer has already been re-staged for this
                    # exact demand and still did not allocate them: that is a
                    # decided failure, not another round.
                    still_pending = _deferred_pending_view_bindings(
                        run.ammo_dir / "ammo_wrapper_report.json",
                        run.ammo_dir / "ammo_private_model_views.json")
                    if still_pending:
                        raise ImportFailure(
                            "the shared view producer did not allocate the Ammo private "
                            f"0x28 views this run demands: {still_pending}; the demand "
                            "did not change after re-staging, so the referencing Ammo "
                            "rows cannot bind: "
                            f"{run.ammo_dir / 'ammo_model_view_asset_verification.json'}")
                    run.ammo_converged = True
                    break
                consumed_before = consumed_after
                views_before = views_after
                if grown and not mapping_changed and not views_changed:
                    # The new slots ride the producer's demand accumulation, so
                    # only the next Ammo pass has to consume them: no smallarm,
                    # primary, appearance or personnel input changed.
                    continue
                # The consumed mapping or the 0x28 demand changed (new ids
                # resolved, a shared source id re-assigned, or a new/changed
                # private view entering the root's demand): every reader of the
                # old documents must re-consume before the pack stage.  Smallarm
                # still holds the previous crosswalk (its stage ran earlier);
                # primary rows/bindings reference the slot host ids; the
                # appearance condition dwords resolve against those bindings;
                # personnel/groups embed the crosswalk terminals.  The smallarm
                # re-consumption below is unconditional on either change because
                # it embeds the crosswalk.
                # A changed 0x28 demand must reach the shared producer before the
                # pack consumes the registry: re-stage the shared views against
                # the current primary demand (the same document the pre-final
                # block converges on) BEFORE smallarm re-reads the union, then
                # the primary rebind and the next Ammo pass re-run with the
                # refreshed registry and can resolve the previously blocked
                # selector rows (same pattern as the pre-final block, no new
                # retry layer).
                if views_changed:
                    resync_demand = run.primary_demand_path or pass_a_demand
                    run.stage_shared_views(resync_demand, overwrite=True)
                if run.needs["smallarm"]:
                    run.stage_smallarm()
                if run.needs["primary"]:
                    run.stage_primary(f"final_ammo_round{attempts}",
                                      extension=extension if shared_sequence else None,
                                      pack_asset_index=index if shared_sequence else None,
                                      appearance=run.appearance_rows,
                                      personnel_doc=run.personnel_doc)
                    # The re-run can grow the producer demand with new model
                    # views (a previously blocked condition now binds); allocate
                    # the growth once and bind again, same stabilization as the
                    # pre-final block.
                    if shared_sequence:
                        round_demand = run.work / "primary" / \
                            f"final_ammo_round{attempts}" / "primary_producer_demand.json"
                        round_sequence = _demand_view_sequence(_load_json(round_demand))
                        if round_sequence and round_sequence != shared_sequence:
                            run.stage_shared_views(round_demand, overwrite=True)
                            shared_sequence = round_sequence
                            extension = run.shared_dir / "data" / \
                                "primary_model_view_extension.json"
                            index = run.shared_dir / "data" / "pack_asset_index.json"
                            if run.needs["smallarm"]:
                                run.stage_smallarm()
                            run.stage_primary(f"final_ammo_round{attempts}_bind",
                                              extension=extension,
                                              pack_asset_index=index,
                                              appearance=run.appearance_rows,
                                              personnel_doc=run.personnel_doc)
                if (run.needs["appearance"] and run.needs["primary"]
                        and run.primary_bindings is not None):
                    run.stage_appearance(f"after_primary_ammo_round{attempts}")
                if run.needs["personnel"]:
                    run.stage_personnel(f"pass{2 + attempts}",
                                        crosswalk=run.ammo_crosswalk,
                                        appearance=run.appearance_rows)
                    run.stage_groups()
        # A D38 row the final crosswalk proves non-native is a personnel
        # requirement the demand-time screen could not see (it only says a row
        # *could* be native).  Such a root needs its converted profiles before
        # the personnel/groups pass that closes the run, so they are produced
        # here exactly once.  The demand is the intersection of what the
        # crosswalk still blocks, what this closure actually references, and
        # what the latest finalized demand requires -- never a non-empty D38
        # scope alone.
        latest_demand: Optional[Path] = (run.mortar_finalized_demand_document
                                         or run.mortar_demand_document)
        required_profile_ids: Set[int] = set()
        scoped_support_ids: Set[int] = set()
        screened_native_ids: Set[int] = set()
        if latest_demand is not None and Path(latest_demand).is_file():
            latest = _load_json(Path(latest_demand))
            screened_native_ids = {
                int(value) for value in (latest.get("d38_support") or {}).get(
                    "native_screened_ids") or []
                if isinstance(value, int) and not isinstance(value, bool)}
            required_profile_ids = {
                int(value) for value in latest.get("required_profile_ids") or []
                if isinstance(value, int) and not isinstance(value, bool)}
            scoped_support_ids = {
                int(value)
                for value in (latest.get("d38_support") or {}).get(
                    "referenced_support_ids") or []
                if isinstance(value, int) and not isinstance(value, bool)}
        # Initialised empty: an explicit crosswalk keeps its existing behaviour,
        # so no automatic re-derivation and no automatic personnel replay can be
        # driven by a document this run did not produce.
        private_profile_demand: Set[int] = set()
        if (scoped_support_ids and run.needs["personnel"]
                and not run.support_crosswalk_explicit):
            run._ensure_support_crosswalk(run.ammo_crosswalk)
            private_profile_demand = (
                _private_crosswalk_ids(run.support_crosswalk)
                & scoped_support_ids & required_profile_ids)
            # A crosswalk written before this run converted any class-3 profile
            # can only carry native rows, so the intersection above is empty on
            # the first pass and the conversion loop below would never run.  The
            # finalized demand is the run's own screen: it names the support
            # rows the captured consumers proved are NOT native-equivalent, and
            # those are exactly the rows a profile has to be converted for.
            if not private_profile_demand:
                private_profile_demand = (
                    (scoped_support_ids - screened_native_ids)
                    & required_profile_ids)
        station_source_bindings: Optional[Path] = None
        consumed_profile_ids: Set[int] = set()
        consumed_profile_payload: Optional[Dict[int, Any]] = None
        # One final class-5 pool conversion, after the export exists and before
        # any station source or vehicle row consumes the pool rows.  It is a
        # no-op when this run has no class-5 demand.
        run.stage_class5_final_pool()
        if private_profile_demand and run.needs["personnel"]:
            # The profile rows this handoff converts carry their sound id at
            # +0xE8; every definition they need must already exist, because the
            # converter resolves it while writing the row.
            run.stage_mortar_sound_export()
            if run.needs["vehicles"]:
                # A mixed root cannot convert a class-3 descriptor without its
                # station row, so the station source is built first and the
                # merge is part of this same profile run.
                run.stage_station_source()
                run.stage_mortar_profiles()
                station_source_bindings = run.primary_bindings
            else:
                run.stage_mortar_profiles(require_station=False)
            # Taken before the personnel pass runs (that pass consumes this
            # document as it stands now) and kept as values, because the
            # producer rewrites this same path in place on any later re-emit.
            consumed_profile_ids = set(private_profile_demand)
            consumed_profile_payload = _profile_binding_payload(
                run.mortar_profiles_document, consumed_profile_ids)
            # ``private_profile_demand`` above was read from the crosswalk that
            # existed *before* this run converted any class-3 profile, so that
            # document can only ever report the native-equivalent rows: the
            # helper proves a private binding against the converted profiles,
            # and none existed at that point.  The profile document now does,
            # so the crosswalk the final personnel pass reads is re-derived
            # against it; otherwise every row keeps its native binding and the
            # D38 ``+0x30`` installs the host's own profile.  Nothing is
            # re-derived for an explicit --support-crosswalk.
            if (run.mortar_profiles_document is not None
                    and not run.support_crosswalk_explicit):
                run.support_crosswalk = None
                run.support_crosswalk_ammo = None
                run.support_crosswalk_profiles = None
                run._ensure_support_crosswalk(run.ammo_crosswalk)
                rebuilt_summary = run.support_crosswalk_summary or {}
                # The ids this crosswalk actually bound to a private profile are
                # its published ``private_support_map`` keys.  That is a
                # different set from ``private_profile_demand``, which the
                # producer's own status means "still needs a profile" -- using
                # the demand set here would call a completed binding missing.
                rebuilt_bound = _bound_private_ids(run.support_crosswalk)
                # Which rows the converter itself decided are private, from the
                # profile document this run produced: a converted profile keeps
                # the source identity only when its Ammo slots bind private
                # shadow rows.  A profile whose Ammo is all native leaves its
                # D38 row legitimately native, so it must not be required here.
                converted_profiles = {
                    int(profile["source_profile_id"]): profile
                    for profile in (_load_json(Path(
                        run.mortar_profiles_document)).get("profiles") or [])
                    if isinstance(profile, dict)
                    and isinstance(profile.get("source_profile_id"), int)}
                demanded_private = {
                    profile_id for profile_id, profile in converted_profiles.items()
                    if any(isinstance(binding, dict)
                           and binding.get("host_row_domain") != "native"
                           for binding in (profile.get("ammo_bindings") or []))}
                unbound = sorted(
                    (demanded_private & scoped_support_ids) - rebuilt_bound)
                if unbound:
                    raise ImportFailure(
                        "this run converted class-3 profiles with private Ammo "
                        f"bindings {sorted(demanded_private & scoped_support_ids)} "
                        "but the D38 support crosswalk rebuilt against them "
                        f"leaves {unbound} on a native row; crosswalk summary: "
                        f"{rebuilt_summary}")
                # The demand axis keeps its own producer status: a row that is
                # bound privately is not a demand, and ``consumed_profile_ids``
                # (already snapshotted above) is what the payload snapshot uses.
                private_profile_demand = _private_crosswalk_ids(
                    run.support_crosswalk)
            run.stage_personnel("final_d38",
                                crosswalk=run.ammo_crosswalk,
                                appearance=run.appearance_rows)
            run.stage_groups()
        if run.needs["primary"]:
            # The appearance rows and the personnel/Ammo convergence loop rewrite
            # the inputs of the primary scope producer, so the last primary pass
            # can carry +0x154/+0x158 values the pre-plan export never saw.  Close
            # the sound ordering once against that final consumer input: the same
            # producer path, a no-op when the scope did not change.
            run.close_sound_export()
        # The type_tag 10 rows bind their weapon slots through the final Ammo
        # crosswalk, so they are converted only after the convergence loop has
        # settled.  Every reached source id must appear (emittable or explicitly
        # blocked) or the stage fails.
        run.stage_air_support()
        # Same-run type_tag 7/11 identity routes: the closure's typed pairs are
        # converted to native-row identities, and the pack carries them so each
        # minefield/fortification formation leaf keeps its native table index.
        run.stage_fortification_minefield()
        if run.needs["smallarm"]:
            # The union settles by the last shared-view/smallarm pass, so the
            # silhouette export is derived here from that final union and the
            # same run's shared asset index, then shipped inside the pack.
            run.stage_smallarm_silhouettes()
        if run.needs["vehicles"]:
            # ``close_sound_export`` may have replayed the last primary pass, so
            # a station source merged before it can describe older bindings.
            # Re-emit both from the final bindings only when they actually
            # changed; otherwise the handoff documents are already final.
            if station_source_bindings is None or station_source_bindings != run.primary_bindings:
                # Every definition the converted rows reference must exist
                # before the converter resolves +0xE8; a run whose handoff did
                # not run still needs this one.
                run.stage_mortar_sound_export()
                run.stage_station_source()
                # Convert the same-run class-3 mortar profiles before the vehicle
                # converter reads the station source document, so a class-3 station
                # slot resolves to this run's private descriptor row. A closure with
                # no class-3 descriptor still writes an empty (valid) document.
                run.stage_mortar_profiles()
                # The personnel rows above were written from the profile
                # document as it stood then; re-emitting with different
                # consumer fields for a profile they already consumed would
                # silently desynchronize them.  The snapshot below was taken
                # immediately after that pass, because the producer rewrites
                # this same path in place.
                if consumed_profile_payload is not None:
                    after = _profile_binding_payload(run.mortar_profiles_document,
                                                     consumed_profile_ids)
                    if consumed_profile_payload != after:
                        raise ImportFailure(
                            "the station re-emit changed the consumer payload of profiles "
                            "the personnel pass already consumed: "
                            f"{sorted(set(consumed_profile_payload) | set(after))}; those "
                            "rows would reference a different host row than the pack "
                            "installs")
            run.stage_vehicle_rows("final")
            run.stage_station_pack()
        # The tag3 pool candidate producer runs after vehicle/station/group
        # rows exist and before the pack: its loader projection is the pack's
        # data/pools.json, so no unread pool artifact is produced.
        if run.needs["pools"]:
            run.stage_pool_rows()
        # The D38 combination identity is published from this pass's own freshly
        # written private rows plus the latest primary bindings, exactly once,
        # immediately before the pack that ships the merged document.
        if run.personnel_packdata is not None and run.primary_bindings is not None:
            run.stage_d38_combination_pairs()
        run.stage_pack()
        # Collect every gap before the registration decision: the loader entry
        # is enabled only when no necessary dependency is still blocked,
        # rejected, pending or null.  The pack directory and its reports stay
        # as the investigation artifacts either way.
        _report_closure_gaps(run)
        _pack_report_gaps(run)
        _reevaluate_gaps(run)
        blocking = _blocking_gaps(run)
        if blocking:
            blocked_path = run.reports / "registration_blocked.json"
            _write_json(blocked_path, {
                "schema": "aio.cmx2.registration-blocked.v1",
                "pack_dir": str(run.pack_dir),
                "registry": str(run.registry_path),
                "blocking_gaps": blocking,
                "note": ("the built pack stays on disk for investigation; no enabled "
                         "loader registration is written while a necessary dependency "
                         "is blocked, rejected, pending or null"),
            })
            run._record_artifact("registration_blocked", blocked_path)
            raise ImportFailure(
                "the pack was built, but " + str(len(blocking)) + " necessary dependency "
                + ("is" if len(blocking) == 1 else "are") + " still blocked/rejected/"
                "pending/null, so no enabled registration is written at "
                + str(run.registry_path) + ": "
                + "; ".join(_describe_gap(gap) for gap in blocking[:10])
                + ("" if len(blocking) <= 10 else f"; (+{len(blocking) - 10} more)")
                + f" — details: {run.pack_dir / 'reports' / 'build_report.json'}")
        if not run.stage_only:
            run.publish_staged_pack()
            entry = run.write_registration()
            run.validate_registration(entry)
        elif run.pack_dir is None:
            raise ImportFailure("stage-only finished without an isolated pack")
        else:
            entry = run.admit_isolated_registration()
            try:
                run.validate_registration(entry)
            except BaseException as original:
                try:
                    run.withdraw_enabled_registration()
                except Exception as withdraw_exc:
                    raise ImportFailure(
                        f"{original}; isolate registry restore failed, left "
                        f"{run.registry_path} in place: {withdraw_exc}") from original
                raise
        if run.gaps:
            status = "ok_with_typed_gaps"
    except (ImportFailure, OSError, ValueError, KeyError, TypeError) as exc:
        status = "failed"
        error = str(exc)
        # A TypeError from a producer defect is indistinguishable from a real
        # input error in the message alone, so the report keeps the frame that
        # raised it. The text is recorded, never printed, and costs nothing on
        # a clean run.
        _failure_trace = traceback.format_exc()
    finally:
        # An exception outside the handled input-error set (a producer defect
        # such as a syntax error in a shared module) must still leave a failure
        # report: the finally block runs on the way out, and calling
        # write_report() with the untouched "ok" status would publish a false
        # success for a run that produced nothing after the failing stage.
        pending = sys.exc_info()[0]
        if pending is not None and status != "failed":
            status = "failed"
            error = f"{pending.__name__}: {sys.exc_info()[1]}"
        if status == "failed":
            # A failure after the final Ammo convergence still has final data
            # to judge earlier observations against, so the failure report
            # carries the same per-id positive-evidence re-evaluation as a
            # successful pack.  Without a completed convergence there is no
            # final authority and the stage gaps stay as observed.
            try:
                _report_closure_gaps(run)
                if run.ammo_converged:
                    _reevaluate_gaps(run)
            except (OSError, ValueError, KeyError, TypeError) as exc:
                run.gaps.append({
                    "stage": "report",
                    "code": "GAP_REEVALUATION_FAILED",
                    "reason": str(exc),
                })
        report_path = run.write_report(status, error)
        if status == "failed" and report_path is not None:
            # Keep the raising frame beside the report so a producer defect is
            # diagnosable offline; the message alone cannot name it.
            try:
                (report_path.parent / "failure_trace.txt").write_text(
                    _failure_trace, encoding="utf-8")
            except (OSError, NameError):
                pass
    if status == "failed":
        print(f"[import_title_content] FAILED: {error}", file=sys.stderr)
        print(f"[import_title_content] report: {report_path}", file=sys.stderr)
        return 2
    if status == "ok_with_typed_gaps":
        print("[import_title_content] staged with warnings; did not publish"
              if run.stage_only else
              "[import_title_content] published with warnings; see the import report")
    print(json.dumps({
        "status": status,
        "title": run.title,
        "mode": "stage-only" if run.stage_only else "publish",
        "publish_enabled": run.publish_enabled,
        "work_root": str(run.out_root),
        "out_root": str(run.out_root),
        "roots": run.roots,
        "pack_dir": str(run.pack_dir) if run.pack_dir else None,
        "registration": str(run.registry_path) if run.registry_path.is_file() else None,
        "report": str(report_path) if report_path else None,
        "gaps": len(run.gaps),
    }, ensure_ascii=False))
    return 0


def _demand_view_sequence(document: Dict[str, Any]) -> List[Any]:
    views = document.get("model_views")
    if not isinstance(views, list):
        return []
    # The demand role rides with the sequence: a view that changes from a
    # condition-compare identity to an equipment demand (a real weapon row now
    # requests it) must restage the shared views and rebind, even though the
    # view id set is unchanged.
    return [(item.get("source_view_index"), item.get("source_stem"),
             item.get("demand_role") or "equipment")
            for item in views if isinstance(item, dict)]


def _graph_scoped_d38_ids(graph_path: Path) -> List[int]:
    """Typed D38 ids the personnel source graph actually reaches."""
    document = _load_json(graph_path)
    ids: Set[int] = set()
    for node in document.get("nodes") or []:
        if not isinstance(node, dict) or node.get("type") != "scoped_d38_request":
            continue
        data = node.get("data") or {}
        value = data.get("source_id")
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            ids.add(value)
    return sorted(ids)


def _graph_scoped_d40_ids(graph_path: Path) -> List[int]:
    """Typed D40 ids the personnel source graph actually reaches.

    A ``scoped_d40_payload_request`` node is the graph's own record that a source
    template (soldier or crew-definition row) demands one weapon_definition_40
    consumer window. Its ``data.source_id`` is that D40 id. The closure's
    ``needed_weapon_definition_40_ids`` can miss ids when the crew-view capture
    could not expand a crew template (the pool-crew capture still reaches the
    same row through the graph), so this is the real requirement surface, not a
    hand list.
    """
    document = _load_json(graph_path)
    ids: Set[int] = set()
    for node in document.get("nodes") or []:
        if not isinstance(node, dict) or node.get("type") != "scoped_d40_payload_request":
            continue
        data = node.get("data") or {}
        value = data.get("source_id")
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            ids.add(value)
    return sorted(ids)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.work_root is None and args.out_root is None:
        parser.error("one of --work-root or --out-root is required")
    if args.work_root is not None and args.out_root is not None and args.work_root.resolve() != args.out_root.resolve():
        parser.error("--work-root and --out-root name different paths; pass only one or keep them equal")
    return execute(args)


if __name__ == "__main__":
    raise SystemExit(main())
