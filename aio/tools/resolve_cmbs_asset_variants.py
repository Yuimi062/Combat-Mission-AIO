#!/usr/bin/env python3
"""CMBS asset variant tooling: candidate discovery and offline native selection.

Without ``--native-request`` this keeps the Wave29 basename/tag candidate
probes; candidate discovery stays case-insensitive and is not native selection.
With ``--native-request`` and an explicit ordered ``--tag-context`` it replays
the offline filename-selection rule of ``FUN_00695A20`` over the ``+0x94``
registry keys (strict ``FUN_00696E20`` candidate filter and the surviving-token
loop). The result is scoped to the supplied tag context only: it is not a
runtime scene/host verification and it does not rank physical archive
duplicates.

The shared ``load_tag_context`` and ``resolve_native_asset_variant`` helpers
expose the same S1 key decoding, ``select_native_filename`` core and native
archive selection rule to the materializers. Their tag context is always an
explicit ordered input; it is never a live scene snapshot.

``--vehicle`` is the sample-selection mode. It resolves one or more exact
vehicle selectors (owner id, source id, source token or display name) against
the same resource manifest and the same exact CMBS archive set, and reports
each sample's manifest-declared model requests with the package entry they
resolve to. Selector matching is exact at every stage (owner id, source id,
source token, display name), and a selector that matches several vehicles is
reported as ambiguous instead of picking one; the same rule covers the naming
provenance, which resolves the entity's recorded name indices to their
``dictionary_namespaces`` rows (``source_key``/``source_ref``) and only claims
a composition rule when the composed text equals the recorded display name.
``resolve_vehicle_samples`` and ``filter_manifest_for_samples`` are imported by
``materialize_cmbs_vehicle_assets.py`` so the sample identity and ownership
filter are computed once, not re-implemented per tool. This mode is a
preflight: it reads no model or bitmap payload, so exported per-item package
provenance still comes from the materializer's own ``sample_export.json``.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Iterable


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MANIFEST = ROOT / "db" / "derived" / "resource_manifests" / "cmbs_to_cmsf2.json"
DEFAULT_MISSING_EVIDENCE = ROOT / "analysis" / "porting_wave29_missing_bitmaps_evidence.json"
DEFAULT_QUOTE_EVIDENCE = ROOT / "analysis" / "porting_wave29_quote_materials.json"
IDENTIFIER_CHARS = frozenset("_-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
NATIVE_BYTE_VIEW = "latin1"
NATIVE_S1_CHUNK = 255
NATIVE_SELECTION_SCHEMA = "aio.cmx2_native_asset_selection/v1"
# The manifest relation that marks a texture row as a bitmap request serialized
# by the model's own rigid.string_1 material field.  The same literal is the
# material relation in materialize_cmbs_bmp2m_slice.py; it is repeated here so
# this reader classifies the row by its declared provenance, not by kind alone.
CMBS_MATERIAL_RELATION = "MDR_STRING_1_TO_NATIVE_BASE_BITMAP_LOOKUP"
sys.path.insert(0, str(Path(__file__).resolve().parent))
from build_resource_manifest import apply_cmbs_archive_selection, index_archive  # noqa: E402
from native_asset_selection import select_native_filename  # noqa: E402


def _basename(value: str) -> str:
    return value.replace("\\", "/").rsplit("/", 1)[-1]


def _entry_name(entry: Any) -> str:
    if isinstance(entry, str):
        return entry
    if isinstance(entry, dict):
        return str(entry.get("virtual_path") or entry.get("entry") or entry.get("filename") or "")
    return ""


def _tag_suffix(suffix: str) -> dict[str, Any]:
    """Parse a stem tail containing only spaces and nonempty bracket groups."""
    if not suffix:
        return {"valid": True, "groups": [], "tokens": [], "reason": None}
    pos = 0
    groups: list[str] = []
    while pos < len(suffix):
        while pos < len(suffix) and suffix[pos] == " ":
            pos += 1
        if pos == len(suffix):
            break
        if suffix[pos] != "[":
            return {"valid": False, "groups": groups, "tokens": [], "reason": "non-space text outside square brackets"}
        end = suffix.find("]", pos + 1)
        if end < 0:
            return {"valid": False, "groups": groups, "tokens": [], "reason": "unclosed square-bracket group"}
        body = suffix[pos + 1:end]
        if not body:
            return {"valid": False, "groups": groups, "tokens": [], "reason": "empty square-bracket group"}
        groups.append(body)
        pos = end + 1
    if not groups:
        return {"valid": False, "groups": [], "tokens": [], "reason": "suffix has no nonempty square-bracket group"}
    tokens: list[str] = []
    for body in groups:
        run = ""
        for char in body:
            if char in IDENTIFIER_CHARS:
                run += char
            elif run:
                tokens.append(run)
                run = ""
        if run:
            tokens.append(run)
    return {"valid": True, "groups": groups, "tokens": tokens, "reason": None}


def _tagged_filename_tail(requested: str, candidate: str) -> dict[str, Any] | None:
    """Match tags inserted before a filename extension, as present in BRZ TOCs.

    The native code parses bracket tags from the full input and separately
    recognizes an extension at the final four bytes. This helper only finds
    catalog candidates that extend the requested stem with bracket groups;
    it does not claim to reproduce native key construction or ranking.
    """
    req_stem, dot, req_ext = requested.rpartition(".")
    cand_stem, cand_dot, cand_ext = candidate.rpartition(".")
    if not dot or not cand_dot or req_ext.casefold() != cand_ext.casefold():
        return None
    if not cand_stem.casefold().startswith(req_stem.casefold()):
        return None
    tail = cand_stem[len(req_stem):]
    parsed = _tag_suffix(tail)
    return parsed if parsed["valid"] else None


def resolve_asset_variant(
    base_filename: str,
    available_entries: Iterable[Any],
    active_tags: Iterable[str] | None = None,
    *,
    source_context: str | None = None,
) -> dict[str, Any]:
    """Return exact/tagged basename candidates without inventing a winner.

    Candidate matching is case-insensitive on the basename. For tags, the
    catalog spelling is expected to place bracket groups in the stem before
    the extension (e.g. ``name [night].bmp``). This is candidate discovery
    only: native key construction and tag ranking are not fully reproduced.
    """
    request = _basename(str(base_filename))
    if not request or "." not in request:
        return {
            "requested_filename": request,
            "selected": None,
            "source_candidates": [],
            "context_required": True,
            "unsupported": True,
            "status": "UNSUPPORTED_FILENAME_WITHOUT_EXTENSION",
            "active_tags_supplied": active_tags is not None,
            "source_context": source_context,
        }

    request_key = request.casefold()
    exact: list[dict[str, Any]] = []
    tagged: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []
    for index, entry in enumerate(available_entries):
        raw = _entry_name(entry)
        if not raw:
            continue
        candidate = _basename(raw)
        key = candidate.casefold()
        item = {
            "input_order": index,
            "entry": raw,
            "basename": candidate,
            "source_record": dict(entry) if isinstance(entry, dict) else None,
        }
        if key == request_key:
            exact.append(item)
        else:
            parsed = _tagged_filename_tail(request, candidate)
            if parsed:
                tagged.append({**item, "tag_groups": parsed["groups"], "tag_tokens": parsed["tokens"],
                               "stem_tail": candidate.rpartition(".")[0][len(request.rpartition('.')[0]):]})

    # A leading quote is preserved as part of the requested basename. Do not
    # normalize it away even when an unquoted lookalike exists in the catalog.
    selected = None
    if tagged:
        status = "TAGGED_CANDIDATES_PRIORITY_UNKNOWN"
    elif len(exact) > 1:
        status = "DUPLICATE_EXACT_BASENAME_SELECTION_EXTERNAL"
    elif exact:
        status = "EXACT_BASENAME_CANDIDATE_PRIORITY_UNKNOWN"
    elif request.startswith('"'):
        status = "UNSUPPORTED_LEADING_QUOTE_NO_NATIVE_RULE"
    else:
        status = "NO_CANDIDATE_IN_SUPPLIED_ENTRIES"

    return {
        "requested_filename": request,
        "selected": selected,
        "source_candidates": exact + tagged,
        "exact_candidates": exact,
        "tagged_candidates": tagged,
        "rejected_prefix_candidates": rejected,
        "context_required": active_tags is None,
        "active_tags_supplied": active_tags is not None,
        "active_tags": list(active_tags) if active_tags is not None else None,
        "selection_status": status,
        "unsupported": request.startswith('"'),
        "selection_order": "input_order_is_reported_only; it is not asserted to be native variant priority",
        "variant_ranking": "UNKNOWN_NATIVE_ACTIVE_TAG_COMPARISON_NOT_REPRODUCED",
        "source_context": source_context,
        "quote_normalization": "NONE; leading quote remains part of the basename",
    }


def index_manifest_archives(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    """Re-index every exact archive path recorded in the source manifest.

    Only the BRZ table of contents is read; no payload is loaded, so the full
    archive set never becomes resident. Each entry keeps its archive identity
    so every later selection can name the exact package a row came from.
    """
    entries: list[dict[str, Any]] = []
    for archive_info in manifest.get("archives_indexed", []):
        archive_path = Path(str(archive_info.get("archive_path", "")))
        if not archive_path.is_file():
            raise FileNotFoundError(f"manifest archive path is unavailable: {archive_path}")
        archive = index_archive(archive_path)
        for entry in archive["entries"]:
            entries.append({
                **entry,
                "archive": archive["archive"],
                "archive_path": archive["archive_path"],
                "archive_version": archive["format_version"],
            })
    return entries


def _manifest_entries(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    """Backwards-compatible alias for :func:`index_manifest_archives`."""
    return index_manifest_archives(manifest)


VEHICLE_OWNER_PREFIX = "vehicle:cmbs:"
VEHICLE_SAMPLE_SCHEMA = "aio.cmbs.vehicle-sample-selection/v1"
VEHICLE_MODEL_DEPENDENCY_KINDS = ("model", "model_lod")
SAMPLE_SELECTION_SCOPE = (
    "manifest-declared vehicle identity (owner id, source id, source token, display name) "
    "and the rows the manifest declares for it; this is not runtime availability, "
    "not host mapping and not an asset-existence or rendering claim"
)
# The two token fields a vehicle model binding joins. Both were read from the
# analyzed listings; the source field is the token the source row carries, the
# host field is the token CMSF2 writes into the packed row and then derives the
# model filename from. They are separate values: the export namespaces only the
# target, never the source token.
SOURCE_MODEL_TOKEN_OFFSET = "+0x255A"
SOURCE_MODEL_TOKEN_WINDOW_BYTES = 0x14
HOST_MODEL_TOKEN_OFFSET = "+0x2482"
HOST_MODEL_TOKEN_WINDOW_BYTES = 0x30
MODEL_TOKEN_SCOPE = (
    "static source-row capture and manifest-declared initialization only; not a runtime "
    "identity, not a host mapping claim and not an asset-existence claim"
)


def _vehicle_entities(manifest: dict[str, Any]) -> list[dict[str, Any]]:
    return [entity for entity in manifest.get("entities", [])
            if isinstance(entity, dict) and entity.get("kind") == "vehicle"]


def _match_vehicle_selector(selector: str,
                           entities: list[dict[str, Any]]) -> tuple[str | None, list[dict[str, Any]]]:
    """Match one selector by exact owner id, numeric source id, token or name.

    Every stage is an exact comparison (case-insensitive only for text keys);
    there is no prefix, substring or fuzzy fallback, so a sample can never be
    silently resolved to a different vehicle. Stage order is the documented
    precedence; a selector that matches several distinct entities in the same
    stage is reported as ambiguous instead of picking one.
    """
    text = selector.strip()
    lowered = text.casefold()
    numeric = int(text) if text.isdigit() else None
    stages: tuple[tuple[str, list[dict[str, Any]]], ...] = (
        ("owner_id", [entity for entity in entities
                      if str(entity.get("id", "")).casefold() == lowered]),
        ("source_id", [entity for entity in entities
                       if numeric is not None and entity.get("source_id") == numeric]),
        ("source_token", [entity for entity in entities
                          if isinstance(entity.get("source_token"), str)
                          and entity["source_token"].casefold() == lowered]),
        ("display_name", [entity for entity in entities
                          if isinstance(entity.get("display_name"), str)
                          and entity["display_name"].casefold() == lowered]),
    )
    for kind, matches in stages:
        if matches:
            unique = {str(entity.get("id")): entity for entity in matches}
            return kind, list(unique.values())
    return None, []


def _declared_models(manifest: dict[str, Any], owner: str) -> list[dict[str, Any]]:
    rows = [item for item in manifest.get("asset_dependencies", [])
            if item.get("owner") == owner and item.get("kind") in VEHICLE_MODEL_DEPENDENCY_KINDS]
    return [{"kind": item.get("kind"),
             "source_filename": item.get("source_filename"),
             "logical_token": item.get("logical_token"),
             "runtime_lod_index": item.get("runtime_lod_index"),
             "required": item.get("required"),
             "manifest_status": item.get("status"),
             "manifest_evidence": item.get("evidence"),
             "target_path": item.get("target_path")}
            for item in rows]


def vehicle_model_token_binding(manifest: dict[str, Any],
                                entity: dict[str, Any]) -> dict[str, Any]:
    """Return one vehicle's source model token and the mechanism that set it.

    The source row's ``+0x255A`` window is the token the model request is built
    from, and the manifest records it as ``source_token`` for every row that
    carries it. Four source rows (60, 71, 73, 76) carry an empty window and
    receive their token from the row they are initialized from
    (``model_binding.status == INFERRED_STATIC_INITIALIZATION``); for those the
    raw field and the effective token are published separately, so a consumer
    never has to guess which one a vehicle uses. Nothing is derived from a
    display name or a filename here: ``effective_token`` is the value the
    manifest records from the source, or ``None`` when no token exists.

    ``agrees_with_declared_source_token`` compares the effective token with the
    entity's own declared token; a disagreement is reported rather than
    resolved, and no model name is substituted for it.
    """
    owner = str(entity.get("id"))
    declared = entity.get("source_token")
    declared = declared if isinstance(declared, str) and declared else None
    binding = entity.get("model_binding")
    if isinstance(binding, dict):
        raw = binding.get("raw_token")
        raw = raw if isinstance(raw, str) else None
        effective = binding.get("effective_token")
        effective = effective if isinstance(effective, str) and effective else None
        parent = binding.get("parent_id")
        parent = parent if isinstance(parent, int) and not isinstance(parent, bool) else None
        scope = binding.get("guard_validation_scope")
        scope = scope if isinstance(scope, dict) else {}
        # The effective token comes from the parent row only when this row's own
        # window is empty; a local override keeps the child's own value.
        effective_source = "source_row_token"
        if raw == "" and effective is not None:
            effective_source = ("local_override" if binding.get("local_override_applies")
                                else "parent_row_token")
        return {
            "owner": owner,
            "declared_source_token": declared,
            "row_token": raw,
            "row_token_status": "EMPTY_IN_SOURCE_ROW" if not raw else "PRESENT_IN_SOURCE_ROW",
            "effective_token": effective,
            "effective_token_source": effective_source if effective is not None else None,
            "mechanism": binding.get("status") or "UNKNOWN",
            "inherited_from_source_id": parent,
            "inherited_from_owner": (f"{VEHICLE_OWNER_PREFIX}{parent}"
                                     if parent is not None else None),
            "local_override_applies": bool(binding.get("local_override_applies")),
            "source_refs": {
                "source_row_token": SOURCE_MODEL_TOKEN_OFFSET,
                "child_row": binding.get("child_source_ref"),
                "parent_row": binding.get("parent_source_ref"),
                "parent_token": binding.get("parent_token_source_ref"),
                "effective_token": binding.get("effective_token_source_ref"),
            },
            "evidence_status": scope.get("status"),
            "evidence_file": scope.get("evidence_file"),
            "agrees_with_declared_source_token": (effective == declared),
            "scope": MODEL_TOKEN_SCOPE,
        }
    return {
        "owner": owner,
        "declared_source_token": declared,
        "row_token": declared,
        "row_token_status": "PRESENT_IN_SOURCE_ROW" if declared else "NO_DECLARED_TOKEN",
        "effective_token": declared,
        "effective_token_source": "source_row_token" if declared else None,
        "mechanism": "SOURCE_ROW_TOKEN" if declared else "NO_SOURCE_MODEL_TOKEN",
        "inherited_from_source_id": None,
        "inherited_from_owner": None,
        "local_override_applies": False,
        "source_refs": {"source_row_token": SOURCE_MODEL_TOKEN_OFFSET},
        "evidence_status": None,
        "evidence_file": None,
        "agrees_with_declared_source_token": True,
        "scope": MODEL_TOKEN_SCOPE,
    }


def vehicle_model_token_owners(manifest: dict[str, Any]) -> dict[str, list[str]]:
    """Index every effective vehicle model token by the owners that carry it.

    Several source vehicles can share one token (for example ``m1152a1-flatbed``
    on 29..32). The index keeps all of them, so a consumer can see the sharing
    instead of reading one owner as the exclusive one. Tokens are exact source
    strings; this is the same key the source row holds, never a case-folded or
    host-normalized form.
    """
    index: dict[str, list[str]] = {}
    for entity in _vehicle_entities(manifest):
        token = vehicle_model_token_binding(manifest, entity)["effective_token"]
        if not token:
            continue
        owners = index.setdefault(token, [])
        owner = str(entity.get("id"))
        if owner not in owners:
            owners.append(owner)
    return {token: sorted(owners, key=lambda owner: int(owner.rsplit(":", 1)[1]))
            for token, owners in index.items()}


# The identity document contract shared by the join below, the rebuild wrapper in
# materialize_cmbs_vehicle_assets.py and the reader in vehicle_row_crosswalk.py
# (``MODEL_IDENTITY_SCHEMA`` there).  One document shape, one join.
EXPORT_IDENTITY_SCHEMA = "aio.cmbs.vehicle-model-token-identity/v1"
EXPORT_MODEL_PREFIX = "aio_cmbs_"
IDENTITY_JOIN_SCOPE = (
    "identity join only: the source model token comes from the manifest's static capture "
    "(including the rows that inherit it), the target name from the export's own mapping row; "
    "no source archive is opened and no model or texture byte is read or copied")


def _export_file_state(export_dir: Path | None, target_path: Any) -> dict[str, Any]:
    """Existence of one exported file, without reading its bytes.

    ``export_dir`` is optional: a join run over a mapping alone reports
    ``file_present: None`` instead of claiming either state.
    """
    if export_dir is None or not isinstance(target_path, str) or not target_path:
        return {"file_present": None, "file_size": None}
    path = Path(export_dir) / target_path
    if not path.is_file():
        return {"file_present": False, "file_size": None}
    return {"file_present": True, "file_size": path.stat().st_size}


def join_export_model_token_identity(manifest: dict[str, Any], mapping: dict[str, Any],
                                     *, export_dir: Path | None = None,
                                     owner_ids: Iterable[str] | None = None,
                                     mapping_origin: str = "source_target_mapping.json",
                                     ) -> dict[str, Any]:
    """Join the manifest's model-token capture to an export's own model rows.

    This is the one place the identity of an existing export is reconstructed;
    ``materialize_cmbs_vehicle_assets.py --rebuild-token-identity`` writes the
    returned document, and ``vehicle_row_crosswalk.py`` calls it in memory when
    it is given the shared manifest, so no hand-written identity file is needed
    for an export whose ``models[]`` rows predate the token fields.

    The two inputs are the authorities that already exist:

    * the manifest -- each vehicle's static source-token capture
      (``source_row_token``, the inherited value the source initialization
      installs, or the local override) and every model/LOD row it declares;
    * the export mapping -- the target file each declared source model was
      materialized as, plus the owners the pack selects by.

    ``token_index`` publishes every proven carrier of a token
    (``vehicle_model_token_owners``), which can include vehicles outside
    ``owner_ids``: a selected vehicle that genuinely shares a materialized
    token must not be refused because the model's primary owner was not part of
    the same selection.  ``selected_owners`` narrows that to this call's
    selection.  Nothing is derived from a filename and no target is derived
    from a token; a vehicle without a token, without an export row, or with a
    target the export did not name by its own ``PREFIX + source stem`` rule is
    published as blocked.
    """
    entities = {str(entity.get("id")): entity
                for entity in manifest.get("entities") or []
                if isinstance(entity, dict) and entity.get("kind") == "vehicle"}
    if owner_ids is None:
        owners = sorted(entities, key=lambda owner: int(owner.rsplit(":", 1)[1]))
    else:
        owners = sorted({str(owner) for owner in owner_ids},
                        key=lambda owner: int(owner.rsplit(":", 1)[1]))
    all_token_owners = vehicle_model_token_owners(manifest)
    models = [row for row in mapping.get("models") or [] if isinstance(row, dict)]
    models_by_source = {str(row.get("source_filename")).casefold(): row for row in models
                        if isinstance(row.get("source_filename"), str)}
    token_index: dict[str, dict[str, Any]] = {}
    token_conflicts: list[dict[str, Any]] = []
    vehicles: list[dict[str, Any]] = []
    missing_files: list[dict[str, Any]] = []

    def model_block(dep: dict[str, Any] | None, role: str,
                    runtime_lod_index: int | None) -> dict[str, Any] | None:
        if dep is None:
            return None
        source_name = dep.get("source_filename")
        block: dict[str, Any] = {
            "role": role,
            "runtime_lod_index": runtime_lod_index,
            "source_filename": source_name,
            "declared_logical_token": dep.get("logical_token"),
            "manifest_status": dep.get("status"),
            "manifest_evidence": dep.get("evidence"),
            "manifest_required": dep.get("required"),
            "target_token": None,
            "target_filename": None,
            "target_path": None,
            "file_present": False,
            "file_size": None,
        }
        row = models_by_source.get(str(source_name).casefold()) \
            if isinstance(source_name, str) else None
        target_path = (row or {}).get("target_path")
        target_name = (row or {}).get("target_filename")
        if row is None or not isinstance(target_path, str) or not isinstance(target_name, str):
            block["status"] = "NO_EXPORT_ROW"
            return block
        block["status"] = "MATERIALIZED_IN_EXPORT"
        block["target_filename"] = target_name
        block["target_path"] = target_path
        block["target_token"] = Path(target_name).stem
        block.update(_export_file_state(export_dir, target_path))
        if block["file_present"] is False:
            missing_files.append({"source_filename": source_name,
                                  "target_filename": target_name,
                                  "target_path": target_path})
        return block

    for owner in owners:
        entity = entities.get(owner) or {}
        owner_id = int(owner.rsplit(":", 1)[1])
        token = vehicle_model_token_binding(manifest, entity)
        effective_token = token["effective_token"]
        deps = [item for item in manifest.get("asset_dependencies") or []
                if isinstance(item, dict) and str(item.get("owner")) == owner
                and item.get("kind") in VEHICLE_MODEL_DEPENDENCY_KINDS]
        base_dep = next((item for item in deps if item.get("kind") == "model"), None)
        lod_deps = sorted((item for item in deps if item.get("kind") == "model_lod"),
                          key=lambda item: (item.get("runtime_lod_index") is None,
                                            item.get("runtime_lod_index") or 0,
                                            str(item.get("source_filename"))))
        blockers: list[dict[str, Any]] = []
        if not effective_token:
            blockers.append({"code": "SOURCE_MODEL_TOKEN_ABSENT",
                             "blocks": ["conversion"],
                             "detail": f"{token['mechanism']}: no source model token is recorded "
                                       "for this row; no alias is invented"})
        if base_dep is None:
            blockers.append({"code": "MODEL_DEPENDENCY_MISSING",
                             "blocks": ["conversion", "pack"],
                             "detail": "the manifest declares no base model row for this vehicle"})
        base = model_block(base_dep, "base", None)
        lods = [model_block(dep, "lod", dep.get("runtime_lod_index")) for dep in lod_deps]
        capsule: dict[str, Any] = {
            "owner": owner,
            "source_vehicle_id": owner_id,
            "display_name": entity.get("display_name"),
            "source_model_token": effective_token,
            "token": token,
            "shared_token_owners": [other for other
                                    in all_token_owners.get(effective_token or "", [])
                                    if other != owner],
            "model": base,
            "lod_models": lods,
            "blockers": blockers,
            "status": None,
            "runtime_ready": False,
        }
        if base is not None:
            if base["status"] != "MATERIALIZED_IN_EXPORT":
                blockers.append({"code": "MODEL_NOT_IN_EXPORT", "blocks": ["conversion", "pack"],
                                 "detail": f"the export holds no row for "
                                           f"{base.get('source_filename')}"})
            elif base.get("file_present") is False:
                blockers.append({"code": "MODEL_FILE_MISSING", "blocks": ["conversion", "pack"],
                                 "detail": f"{base.get('target_path')} is mapped but absent from "
                                           "the export"})
            stem = Path(str(base.get("source_filename") or "")).stem
            if effective_token and stem and stem != effective_token:
                blockers.append({"code": "SOURCE_TOKEN_MODEL_STEM_MISMATCH",
                                 "blocks": ["conversion"],
                                 "detail": (f"the declared model {base.get('source_filename')!r} "
                                            f"does not share the source row token "
                                            f"{effective_token!r}")})
            if base.get("target_token") and stem \
                    and base["target_token"] != EXPORT_MODEL_PREFIX + stem:
                blockers.append({"code": "TARGET_NAME_NOT_NAMESPACED",
                                 "blocks": ["conversion", "pack"],
                                 "detail": (f"exported model {base['target_filename']!r} is not "
                                            f"{EXPORT_MODEL_PREFIX + stem!r}; the export's own "
                                            "naming rule is the only target authority")})
            if base.get("target_token") and isinstance(effective_token, str) and effective_token:
                carriers = all_token_owners.get(effective_token) or [owner]
                entry = token_index.setdefault(effective_token, {
                    "target_token": base["target_token"],
                    "target_filename": base["target_filename"],
                    "target_path": base["target_path"],
                    "source_vehicle_ids": [],
                    "selected_owners": [],
                    "display_names": [],
                    "runtime_lod_indexes_bound": [],
                    "carrier_owners": [],
                })
                if (entry["target_token"] != base["target_token"]
                        or entry["target_filename"] != base["target_filename"]):
                    token_conflicts.append({
                        "source_model_token": effective_token,
                        "owner": owner,
                        "existing": {"target_token": entry["target_token"],
                                     "target_filename": entry["target_filename"]},
                        "incoming": {"target_token": base["target_token"],
                                     "target_filename": base["target_filename"]},
                    })
                else:
                    entry["source_vehicle_ids"] = sorted(
                        set(entry["source_vehicle_ids"])
                        | {int(value.rsplit(":", 1)[1]) for value in carriers})
                    entry["carrier_owners"] = sorted(
                        set(entry["carrier_owners"]) | set(carriers))
                    if owner_id not in entry["selected_owners"]:
                        entry["selected_owners"].append(owner_id)
                    name = entity.get("display_name")
                    if isinstance(name, str) and name not in entry["display_names"]:
                        entry["display_names"].append(name)
        for lod in lods:
            if lod is None:
                continue
            index = lod.get("runtime_lod_index")
            if not isinstance(index, int) or isinstance(index, bool):
                blockers.append({"code": "LOD_ROW_WITHOUT_RUNTIME_INDEX",
                                 "blocks": ["conversion"],
                                 "detail": f"declared LOD {lod.get('source_filename')!r} carries "
                                           "no runtime index"})
                continue
            if lod["status"] != "MATERIALIZED_IN_EXPORT":
                if lod.get("manifest_required") is True:
                    blockers.append({"code": "LOD_NOT_IN_EXPORT",
                                     "blocks": ["conversion", "pack"],
                                     "detail": (f"required LOD {lod.get('source_filename')} has no "
                                                "export row")})
                continue
            if lod.get("file_present") is False:
                blockers.append({"code": "LOD_FILE_MISSING", "blocks": ["pack"],
                                 "detail": f"{lod.get('target_path')} is mapped but absent"})
            stem = Path(str(lod.get("source_filename") or "")).stem
            base_target = (base or {}).get("target_filename")
            if base_target:
                expected = f"{Path(base_target).stem}-lod-{index}"
                if lod["target_token"] != expected:
                    blockers.append({"code": "LOD_TARGET_NOT_DERIVED_FROM_TOKEN",
                                     "blocks": ["conversion", "pack"],
                                     "detail": (f"exported LOD {lod['target_filename']!r} is not "
                                                f"{expected!r}; the host derives "
                                                "'<token>-lod-<n>' from the row token")})
            if lod.get("target_token") and stem \
                    and lod["target_token"] != EXPORT_MODEL_PREFIX + stem:
                blockers.append({"code": "LOD_TARGET_NAME_NOT_NAMESPACED",
                                 "blocks": ["conversion", "pack"],
                                 "detail": f"exported LOD {lod['target_filename']!r} is not "
                                           f"{EXPORT_MODEL_PREFIX + stem!r}"})
            if isinstance(effective_token, str) and effective_token:
                entry = token_index.get(effective_token)
                if entry is not None:
                    entry["runtime_lod_indexes_bound"].append(index)
        capsule["status"] = ("BOUND" if not blockers and base is not None
                             and base.get("status") == "MATERIALIZED_IN_EXPORT" else "BLOCKED")
        vehicles.append(capsule)

    for entry in token_index.values():
        entry["source_vehicle_ids"] = sorted(set(entry["source_vehicle_ids"]))
        entry["carrier_owners"] = sorted(set(entry["carrier_owners"]))
        entry["selected_owners"] = sorted(set(entry["selected_owners"]))
        entry["runtime_lod_indexes_bound"] = sorted(set(entry["runtime_lod_indexes_bound"]))
    summary = {
        "declared_vehicle_count": len(vehicles),
        "bound_vehicle_count": sum(1 for row in vehicles if row["status"] == "BOUND"),
        "blocked_vehicle_count": sum(1 for row in vehicles if row["status"] != "BOUND"),
        "blocked_vehicle_ids": [row["source_vehicle_id"] for row in vehicles
                                if row["status"] != "BOUND"],
        "bound_model_file_count": sum(1 for row in vehicles
                                      if (row.get("model") or {}).get("file_present") is True),
        "bound_lod_file_count": sum(1 for row in vehicles for lod in row["lod_models"]
                                    if lod and lod.get("file_present") is True),
        "token_index_entries": len(token_index),
        "source_shared_token_count": sum(1 for carriers in all_token_owners.values()
                                         if len(carriers) > 1),
        "selected_shared_token_count": sum(1 for row in vehicles if row["shared_token_owners"]),
        "missing_referenced_file_count": len(missing_files),
        "token_target_conflict_count": len(token_conflicts),
        "gate": ("BOUND" if not token_conflicts and not missing_files
                 and all(row["status"] == "BOUND" for row in vehicles) else "BLOCKED"),
    }
    return {
        "schema": EXPORT_IDENTITY_SCHEMA,
        "mapping_origin": mapping_origin,
        "source_export_dir": None if export_dir is None else str(export_dir),
        "token_fields": {
            "source_row_token": {
                "offset": SOURCE_MODEL_TOKEN_OFFSET,
                "window_bytes": SOURCE_MODEL_TOKEN_WINDOW_BYTES,
                "meaning": ("the token the source vehicle row carries; a row whose window is empty "
                            "receives it from the row recorded in token.inherited_from_owner"),
            },
            "host_row_model_token": {
                "offset": HOST_MODEL_TOKEN_OFFSET,
                "window_bytes": HOST_MODEL_TOKEN_WINDOW_BYTES,
                "consumer": ("CMSF2 FUN_00766D30 scans the row token to NUL at row+0x2482, forms "
                             "'<token>' and '<token>-lod-<n>' and appends '.mdr'"),
            },
            "lod_derivation": "<source token>-lod-<n>.mdr, resolved by the same row token",
        },
        "token_index": token_index,
        "vehicles": vehicles,
        "summary": summary,
        "consistency": {
            "mapping_model_rows": len(models_by_source),
            "missing_files": missing_files,
            "token_target_conflicts": token_conflicts,
            "scope": IDENTITY_JOIN_SCOPE,
        },
        "runtime_ready": False,
    }


def _other_declared_dependencies(manifest: dict[str, Any], owner: str) -> list[dict[str, Any]]:
    """Non-model rows the manifest declares for this owner, classified.

    Most of these rows are not parsed references at all. The manifest builds
    ``skin``/``animation``/``texture``/``sound`` as ``SAME_STEM_CANDIDATE_ONLY`` guesses
    (``required: false``) and inserts ``texture_set``/``icon``/``audio_set`` as
    ``UNKNOWN_NO_VERIFIED_MDR_OR_UI_REFERENCE_PARSER`` placeholders with no
    filename. An absent guess is therefore not a missing asset and never a
    completion gate: only a row the manifest marks ``required`` and fails to
    resolve is counted as unresolved.

    A required texture row whose relation is
    :data:`CMBS_MATERIAL_RELATION` and whose exact index-0 request resolved no
    source entry (``index_0_resolved is False``) is reported as
    ``EXACT_MATERIAL_REQUEST_ABSENT`` instead of the generic
    ``DECLARED_REQUIRED_UNRESOLVED``: the request name came from the model's own
    serialized material field, so it is a missing exact key, not an
    unresolved guess. Both classes still count toward completion, and no new
    manifest status is introduced -- the row keeps the status the manifest
    already wrote.
    """
    rows: list[dict[str, Any]] = []
    for item in manifest.get("asset_dependencies", []):
        if item.get("owner") != owner or item.get("kind") in VEHICLE_MODEL_DEPENDENCY_KINDS:
            continue
        status = item.get("status")
        evidence = item.get("evidence")
        required = item.get("required")
        if status == "SOURCE_ARCHIVE_ENTRY":
            candidate_class = "PROVEN_SOURCE_ENTRY"
        elif not item.get("source_filename"):
            candidate_class = "UNPARSED_REFERENCE_PLACEHOLDER"
        elif required is True:
            if (item.get("relation") == CMBS_MATERIAL_RELATION
                    and item.get("index_0_resolved") is False):
                candidate_class = "EXACT_MATERIAL_REQUEST_ABSENT"
            else:
                candidate_class = "DECLARED_REQUIRED_UNRESOLVED"
        elif evidence in ("UNKNOWN", "INFERRED"):
            candidate_class = "SPECULATIVE_TOKEN_CANDIDATE"
        else:
            candidate_class = "DECLARED_OPTIONAL_ABSENT"
        row = {
            "kind": item.get("kind"),
            "source_filename": item.get("source_filename"),
            "possible_extension": item.get("possible_extension"),
            "required": required,
            "manifest_status": status,
            "manifest_evidence": evidence,
            "declared_relation": item.get("relation"),
            "target_path": item.get("target_path"),
            "candidate_class": candidate_class,
            # Only a required row that the source package did not provide can
            # hold a sample open. A speculative same-stem guess cannot.
            "counts_toward_completion": required is True and status != "SOURCE_ARCHIVE_ENTRY",
        }
        if item.get("relation") == CMBS_MATERIAL_RELATION:
            # The manifest already publishes these for a serialized material
            # request; carry them through instead of re-deriving the decision.
            row["index_0_resolved"] = item.get("index_0_resolved")
            row["native_index_0_requests"] = list(item.get("native_index_0_requests") or [])
            row["owner_closure_status"] = item.get("owner_closure_status")
        rows.append(row)
    return rows


def _vehicle_naming(manifest: dict[str, Any], entity: dict[str, Any]) -> dict[str, Any]:
    """Resolve the entity's recorded name indices to their source strings.

    Each row keeps its own ``source_key``/``source_ref`` so a sample names the
    exact dictionary entry it came from. The composed text is only reported
    when it equals the manifest's recorded display name; otherwise the
    composition stays unclaimed.
    """
    owner = str(entity.get("id"))
    roles: dict[str, dict[str, Any]] = {}
    for row in manifest.get("dictionary_namespaces", []):
        if not isinstance(row, dict) or str(row.get("owner")) != owner:
            continue
        role = str(row.get("role"))
        roles.setdefault(role, {
            "source_index": row.get("source_index"),
            "source_key": row.get("source_key"),
            "source_text": row.get("source_text"),
            "source_ref": row.get("source_ref"),
            "host_index": row.get("host_index"),
            "status": row.get("status"),
            "evidence": row.get("evidence"),
        })
    model_name = (roles.get("model_name") or {}).get("source_text") or ""
    family = (roles.get("family_name") or {}).get("source_text") or ""
    qualifier = (roles.get("qualifier") or {}).get("source_text") or ""
    candidates = [
        ("MODEL_QUALIFIER", f"{model_name} ({qualifier})" if qualifier else model_name),
        ("MODEL_FAMILY", f"{model_name} {family}".strip()),
        ("MODEL_FAMILY_QUALIFIER",
         f"{model_name} {family} ({qualifier})".strip() if qualifier
         else f"{model_name} {family}".strip()),
    ]
    recorded = entity.get("display_name")
    matched = next(((rule, text) for rule, text in candidates if recorded and text == recorded), None)
    return {
        "roles": roles,
        "composed_display_name": matched[1] if matched else None,
        "composition_rule": matched[0] if matched else None,
        "composition_evidence": ("RECORDED_DISPLAY_NAME_MATCH" if matched else "UNCLAIMED"),
        "recorded_display_name": recorded,
        "host_string_mapping": "UNKNOWN; source indices are not reused by this manifest",
    }


def _sample_row(manifest: dict[str, Any], entity: dict[str, Any], selector: str,
                matched_by: str) -> dict[str, Any]:
    owner = str(entity.get("id"))
    models = _declared_models(manifest, owner)
    other = _other_declared_dependencies(manifest, owner)
    status_counts: dict[str, int] = {}
    for row in models:
        status = str(row.get("manifest_status"))
        status_counts[status] = status_counts.get(status, 0) + 1
    other_counts: dict[str, int] = {}
    for row in other:
        status = str(row.get("manifest_status"))
        other_counts[status] = other_counts.get(status, 0) + 1
    return {
        "owner": owner,
        "selector": selector,
        "matched_by": matched_by,
        "source_id": entity.get("source_id"),
        "source_token": entity.get("source_token"),
        "display_name": entity.get("display_name"),
        # Naming provenance travels with the sample: the display name is built
        # from the source string-table ids the manifest records, so a sample
        # row names its own source dictionary entries and never a host label.
        "name_indices": entity.get("name_indices"),
        "naming": _vehicle_naming(manifest, entity),
        "declared_model_count": len(models),
        "declared_model_status_counts": dict(sorted(status_counts.items())),
        "declared_models": models,
        "declared_other_dependency_count": len(other),
        "declared_other_dependency_status_counts": dict(sorted(other_counts.items())),
        "declared_other_dependencies": other,
        "status": ("SAMPLE_DECLARES_MODEL_DEPENDENCIES" if models
                   else "SAMPLE_DECLARES_NO_MODEL_DEPENDENCY"),
    }


def resolve_vehicle_samples(manifest: dict[str, Any],
                            selectors: Iterable[str]) -> dict[str, Any]:
    """Resolve caller-supplied vehicle samples against the manifest entities.

    ``selectors`` are exact owner ids (``vehicle:cmbs:34`` or ``34``), source
    tokens (``lmtv``) or display names (``LMTV (Armored)``). Nothing is
    guessed: an unmatched or ambiguous selector stays in its own list and the
    overall ``status`` is reported, so a caller can refuse the run instead of
    exporting a different vehicle. Sample rows carry the manifest's own
    declared model rows, which is the only ownership input the materializer
    and the pack step use.
    """
    entities = _vehicle_entities(manifest)
    samples: list[dict[str, Any]] = []
    unmatched: list[dict[str, Any]] = []
    ambiguous: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in selectors:
        selector = str(raw)
        if not selector.strip():
            unmatched.append({"selector": selector, "reason": "empty selector"})
            continue
        matched_by, matches = _match_vehicle_selector(selector, entities)
        if matched_by is None:
            unmatched.append({
                "selector": selector,
                "reason": ("no vehicle entity matches an exact owner id, source id, "
                           "source token or display name"),
            })
            continue
        if len(matches) > 1:
            ambiguous.append({
                "selector": selector,
                "matched_by": matched_by,
                "candidates": [{"owner": str(entity.get("id")),
                                "source_token": entity.get("source_token"),
                                "display_name": entity.get("display_name")}
                               for entity in matches],
            })
            continue
        entity = matches[0]
        owner = str(entity.get("id"))
        if owner in seen:
            continue
        seen.add(owner)
        samples.append(_sample_row(manifest, entity, selector, matched_by))
    if samples and not unmatched and not ambiguous:
        status = "RESOLVED"
    elif samples:
        status = "PARTIAL"
    else:
        status = "UNRESOLVED"
    return {
        "schema": VEHICLE_SAMPLE_SCHEMA,
        "requested": [str(selector) for selector in selectors],
        "samples": samples,
        "unmatched": unmatched,
        "ambiguous": ambiguous,
        "resolved_owner_ids": [sample["owner"] for sample in samples],
        "status": status,
        "scope": SAMPLE_SELECTION_SCOPE,
        "runtime_ready": False,
    }


def filter_manifest_for_samples(manifest: dict[str, Any],
                                owner_ids: Iterable[str]) -> dict[str, Any]:
    """Return the manifest restricted to the declared rows of these owners.

    Entity, dictionary and archive metadata are kept because they describe the
    same source package set; only dependency/unresolved rows are narrowed, so
    the filtered manifest is the identical input shape the unfiltered run
    consumes. Row order is preserved: it is the order the export and pack steps
    publish coverage in.
    """
    owners = {str(owner) for owner in owner_ids}
    filtered = dict(manifest)
    filtered["asset_dependencies"] = [
        item for item in manifest.get("asset_dependencies", [])
        if str(item.get("owner")) in owners]
    # ``unresolved`` is manifest-wide prose (nation section, MDR references,
    # host mapping), so it describes the same source package and is kept.
    return filtered


def _native_arg_bytes(text: str, label: str) -> bytes:
    """View an 8-bit CLI/JSON string as the native byte string it denotes.

    ``parse_brz_toc`` (brz_tool.py line 57) decodes TOC name bytes with
    latin-1, which is a reversible one-to-one byte-to-code-point view. The
    same view applies to the native request and tag strings: they are bytes,
    not Unicode text, so no case folding or other Unicode transformation is
    applied.
    """
    try:
        return text.encode(NATIVE_BYTE_VIEW)
    except UnicodeEncodeError as exc:
        raise ValueError(f"{label} is not an 8-bit latin-1 byte view: {exc}") from exc


def _s1_key_from_toc_field(field: bytes) -> bytes:
    """Rebuild the native S1 key produced by FUN_006E3D70 from a TOC name field.

    The decoder reads the u16-length-prefixed name in chunks of at most 0xFF
    bytes, appends each chunk only up to its first NUL (006E3E00..006E3E11),
    and continues with the remaining declared length (006E3E16..006E3E1D).
    A field without NUL bytes is unchanged; bytes after an embedded NUL inside
    a chunk must not be treated as key material.
    """
    out = bytearray()
    pos = 0
    while pos < len(field):
        end = min(pos + NATIVE_S1_CHUNK, len(field))
        chunk = field[pos:end]
        nul = chunk.find(b"\x00")
        out += chunk if nul < 0 else chunk[:nul]
        pos = end
    return bytes(out)


def _native_registry_key(entry: dict[str, Any]) -> bytes:
    filename = entry.get("filename")
    if not isinstance(filename, str):
        raise ValueError(f"manifest entry has no filename string: {entry!r}")
    return _s1_key_from_toc_field(_native_arg_bytes(filename, "manifest entry filename"))


def _physical_entry_ref(entry: dict[str, Any], key: bytes) -> dict[str, Any]:
    """Describe one physical TOC entry without ranking archive duplicates."""
    return {
        "archive": entry.get("archive"),
        "archive_path": entry.get("archive_path"),
        "archive_version": entry.get("archive_version"),
        "offset": entry.get("offset"),
        "size": entry.get("size"),
        "filename": entry.get("filename"),
        "virtual_path": entry.get("virtual_path"),
        "registry_key": key.decode(NATIVE_BYTE_VIEW),
    }


def load_tag_context(path: Path) -> list[str]:
    """Read an explicit ordered active-tag snapshot from a JSON string array.

    The file is required: an absent tag context is not an empty snapshot, so a
    missing path raises instead of yielding ``[]``. An empty JSON array stays a
    valid, known-empty snapshot. Every entry must be encodable in the latin-1
    8-bit byte view used by the native byte strings; no case folding or other
    Unicode transformation is applied.
    """
    loaded = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(loaded, list) or not all(isinstance(item, str) for item in loaded):
        raise ValueError(f"tag context must be a JSON array of strings: {path}")
    for index, item in enumerate(loaded):
        _native_arg_bytes(item, f"tag context entry {index} in {path}")
    return list(loaded)


def _entry_sequence(entries: Iterable[dict[str, Any]] | dict[str, Iterable[dict[str, Any]]]) -> list[dict[str, Any]]:
    """Flatten a flat entry iterable, or a by-filename mapping of entry lists."""
    if isinstance(entries, dict):
        flattened: list[dict[str, Any]] = []
        for matches in entries.values():
            flattened.extend(matches)
        return flattened
    return list(entries)


def _registry_key_index(entries: Iterable[dict[str, Any]]) -> dict[bytes, list[dict[str, Any]]]:
    """Group physical TOC entries by their native S1-decoded registry key."""
    key_entries: dict[bytes, list[dict[str, Any]]] = {}
    for entry in entries:
        key = _native_registry_key(entry)
        key_entries.setdefault(key, []).append(entry)
    return key_entries


EXPLICIT_TAG_CONTEXT_SCOPE = (
    "explicit caller-supplied ordered tag context; it is not a live scene snapshot, "
    "not a runtime environment, and not a host-rendering verification"
)


def resolve_native_asset_variant(
    request: str,
    entries: Iterable[dict[str, Any]] | dict[str, Iterable[dict[str, Any]]],
    active_tags: Iterable[str],
) -> dict[str, Any]:
    """Resolve one full BMP archive filename for a logical native request.

    ``request`` and each active tag are latin-1 8-bit strings, i.e. native
    byte strings. ``entries`` are physical TOC entries whose
    ``filename`` field is the ``+0x94`` registry-key source; a by-filename
    mapping is accepted and flattened in mapping order.

    Mode 0 only: the returned name keeps its extension and is a full file key.
    Selection is exactly ``select_native_filename(..., mode=0)``. On the tagged
    winner path the winning registry key supplies ``source_matches``. On the
    native default path the default output name (mode 0 copies the request) is
    looked up as an exact registry key, so ``source_matches`` are the physical
    entries for that exact key rather than every tag candidate; no exact key
    means an empty ``source_matches`` while ``candidate_keys`` still reports
    the syntactic candidates.

    Duplicate physical entries are ranked only by the existing native archive
    rule in ``apply_cmbs_archive_selection``. A zero-offset or non-ASCII-path
    ambiguity therefore stays ``UNKNOWN_*`` and no first match is forced.
    ``selected_source_match``, ``archive_selection`` and its evidence are
    present only when that rule produced them.
    """
    if not isinstance(request, str):
        raise TypeError(f"request must be a latin-1 string: {request!r}")
    request_bytes = _native_arg_bytes(request, "native asset request")
    tag_list = list(active_tags)
    tags: list[bytes] = []
    for index, tag in enumerate(tag_list):
        if not isinstance(tag, str):
            raise TypeError(f"active tag {index} must be a latin-1 string: {tag!r}")
        tags.append(_native_arg_bytes(tag, f"active tag {index}"))

    key_entries = _registry_key_index(_entry_sequence(entries))
    selection = select_native_filename(request_bytes, key_entries, tags, mode=0)
    selected_key = selection["selected_key"]
    lookup_key = selection["output_name"] if selected_key is None else selected_key
    matches = [_physical_entry_ref(entry, lookup_key) for entry in key_entries.get(lookup_key, [])]
    resolved = apply_cmbs_archive_selection({
        "status": "SOURCE_ARCHIVE_ENTRY" if matches else "NOT_FOUND_IN_INDEXED_SOURCE",
        "evidence": "VERIFIED" if matches else "UNKNOWN",
        "source_matches": matches,
    })

    result: dict[str, Any] = {
        "requested_filename": request,
        "resolved_filename": lookup_key.decode(NATIVE_BYTE_VIEW),
        "status": resolved["status"],
        "evidence": resolved["evidence"],
        "source_matches": resolved["source_matches"],
        "native_filename_selection": {
            "mode": 0,
            "requested_filename": request,
            "active_tags": tag_list,
            "byte_view": NATIVE_BYTE_VIEW,
            "output_name": selection["output_name"].decode(NATIVE_BYTE_VIEW),
            "selected_key": None if selected_key is None else selected_key.decode(NATIVE_BYTE_VIEW),
            "used_default": selection["used_default"],
            "reason": selection["reason"],
            "candidate_keys": [key.decode(NATIVE_BYTE_VIEW) for key in selection["candidate_keys"]],
            "resolved_key_is_exact_registry_key": bool(matches),
            "active_tag_scope": EXPLICIT_TAG_CONTEXT_SCOPE,
            "runtime_environment": False,
            "host_rendering_verified": False,
        },
    }
    if "archive_selection" in resolved:
        result["archive_selection"] = resolved["archive_selection"]
        result["archive_selection_evidence"] = resolved["archive_selection_evidence"]
    if "selected_source_match" in resolved:
        result["selected_source_match"] = resolved["selected_source_match"]
    return result


def _run_native_selection(
    manifest_path: Path,
    request_text: str,
    tag_context_path: Path,
    mode: int,
    *,
    output: Path | None = None,
) -> dict[str, Any]:
    request = _native_arg_bytes(request_text, "--native-request")
    tag_context_text = load_tag_context(tag_context_path)
    tags = [
        _native_arg_bytes(item, f"--tag-context[{index}]")
        for index, item in enumerate(tag_context_text)
    ]

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    _guard_output_path(output, [
        ("the resource manifest input", manifest_path),
        ("the tag context input", tag_context_path),
        *[
            (f"manifest archive input {info.get('archive') or info.get('archive_path')}", Path(str(info.get("archive_path", ""))))
            for info in manifest.get("archives_indexed", [])
        ],
    ])
    entries = _manifest_entries(manifest)
    key_entries = _registry_key_index(entries)

    selection = select_native_filename(request, key_entries, tags, mode=mode)
    selected_key = selection["selected_key"]
    selected_entries: list[dict[str, Any]] = []
    if selected_key is not None:
        selected_entries = [
            _physical_entry_ref(entry, selected_key) for entry in key_entries[selected_key]
        ]
    return {
        "schema": NATIVE_SELECTION_SCHEMA,
        "mode": mode,
        "request": request_text,
        "tag_context": tag_context_text,
        "byte_view": NATIVE_BYTE_VIEW,
        "output_name": selection["output_name"].decode(NATIVE_BYTE_VIEW),
        "selected_key": None if selected_key is None else selected_key.decode(NATIVE_BYTE_VIEW),
        "used_default": selection["used_default"],
        "reason": selection["reason"],
        "candidate_keys": [key.decode(NATIVE_BYTE_VIEW) for key in selection["candidate_keys"]],
        "selected_entries": selected_entries,
        "registry": {
            "resource_manifest": str(manifest_path),
            "physical_entry_count": len(entries),
            "distinct_key_count": len(key_entries),
            "key_source": "entry['filename'] S1-decoded from the TOC name field; the directory field is not key material",
        },
        "native_scope": {
            "selector": "FUN_00695A20",
            "extension_map": "FUN_00696E20 strict=1 over this+0x94",
            "active_tags": "explicit caller-supplied ordered context; not extracted from a live scene",
            "physical_duplicate_priority": "NOT_INFERRED; every entry sharing the winning key is listed in manifest order",
        },
        "result_scope": "offline selection for exactly the supplied ordered tag context",
        "runtime_ready": False,
        "host_rendering_verified": False,
    }


def _run_wave29_probes(manifest_path: Path, missing_path: Path, quote_path: Path) -> dict[str, Any]:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest_entries = _manifest_entries(manifest)
    missing_evidence = json.loads(missing_path.read_text(encoding="utf-8"))
    quote_evidence = json.loads(quote_path.read_text(encoding="utf-8"))

    missing_probes = []
    missing_names = set()
    for name in missing_evidence.get("toc_search", {}).get("probes", {}):
        if name.endswith(" 1.bmp"):
            missing_names.add(name[:-6] + ".bmp")
        elif name.endswith(".bmp"):
            missing_names.add(name)
    missing_names = sorted(missing_names)
    for filename in missing_names:
        base_result = resolve_asset_variant(filename, manifest_entries, source_context="Complete manifest-listed CMBS TOCs; base bitmap")
        numbered_result = resolve_asset_variant(filename[:-4] + " 1.bmp", manifest_entries, source_context="Complete manifest-listed CMBS TOCs; native index-1 fallback candidate")
        missing_probes.append({"material_base": filename[:-4], "base_filename": filename, "base_resolver": base_result,
                               "numbered_fallback_filename": filename[:-4] + " 1.bmp", "numbered_fallback_resolver": numbered_result})

    quote_probe_results = []
    exact_query = quote_evidence.get("exact_toc_query", {})
    query_names = exact_query.get("query_names", [])
    quote_tokens = quote_evidence.get("quote_tokens", [])
    observed_matches = manifest_entries
    for token in quote_tokens:
        quoted_name = token + ".bmp"
        unquoted_name = token[1:] + ".bmp" if token.startswith('"') else None
        quoted_result = resolve_asset_variant(quoted_name, observed_matches, source_context="Wave29 exact TOC basename query")
        unquoted_result = resolve_asset_variant(unquoted_name, observed_matches, source_context="Wave29 exact unquoted comparison") if unquoted_name else None
        quote_probe_results.append({
            "source_token": token,
            "quoted_filename": quoted_name,
            "quoted_exact_queries_present": quoted_name in query_names,
            "quoted_resolver": quoted_result,
            "unquoted_comparison_filename": unquoted_name,
            "unquoted_comparison_resolver": unquoted_result,
        })

    tagged_catalog_examples = []
    for request in ("russian-soldier-skin 1.bmp", "ukrainian_ammo-rifle_normal map.bmp"):
        resolution = resolve_asset_variant(request, manifest_entries, source_context="TOC candidate-shape example; not a captured native request")
        tagged_catalog_examples.append({"requested_filename": request, "resolution": resolution})
    bracketed_entries = [
        _entry_name(entry) for entry in manifest_entries
        if "[" in _entry_name(entry) or "]" in _entry_name(entry)
    ]

    return {
        "schema": "aio.cmx2_asset_variant_resolution/v1",
        "catalog_scope": "all entries re-indexed from the 14 exact archives listed by the resource manifest",
        "inputs": {
            "resource_manifest": str(manifest_path),
            "missing_bitmap_evidence": str(missing_path),
            "quote_material_evidence": str(quote_path),
            "full_reindexed_toc_entry_count": len(manifest_entries),
            "archive_metadata_count": len(manifest.get("archives_indexed", [])),
        },
        "catalog_tag_observations": {
            "bracketed_entry_count": len(bracketed_entries),
            "examples": bracketed_entries[:12],
            "observed_position": "bracket groups occur in the filename stem before the final extension in the sampled entries",
            "native_relation": "catalog spelling is observed directly; resolver does not claim to reconstruct the native archive lookup key",
        },
        "native_scope": {
            "program": "/cmbs_unpacked.exe",
            "selector": "FUN_00695A20",
            "callers": ["FUN_006925D0", "FUN_00693390", "FUN_00693C70", "FUN_006944B0", "FUN_00695540", "FUN_006964A0"],
            "mode_branch": {
                "listing": ["00695A69 CMP byte ptr [EBX+0x10],0", "00695A80 JZ 00695E4A"],
                "zero": "copies the complete input string",
                "nonzero": "copies max(input length - 4, 0) bytes (00695A86..00695AA0); then, when context gates pass, reads a four-byte suffix starting at input length - 4 and requires its first byte to be '.'",
            },
            "context_gates": {
                "this_plus_0x34": "must be nonzero",
                "tag_vector": "FUN_005D99D0(this+0x24); begin/end must differ",
                "input_length": "must exceed four",
                "scope": "object-local state; the exact high-level meaning of the vector entries is not inferred",
            },
            "extension_lookup": {
                "function": "FUN_00696E20",
                "map": "this+0x94",
                "strict_argument": 1,
                "observed_keys": [
                    {"extension": ".bmp", "caller": "FUN_006970F0", "initialized_from": "FUN_005435A0"},
                    {"extension": ".mdr", "caller": "FUN_006971A0", "initialized_from": "FUN_005435A0"},
                    {"extension": ".txt", "caller": "FUN_006971A0", "initialized_from": "FUN_005435A0"}
                ],
                "prefix_rule": "iterated +0x94 keys are compared against the request stem (the key prefix) with the byte comparator; the four-byte extension suffix is compared separately",
                "strict_tail_rule": "the strict matcher over key[stem_len:key_len-4] accepts spaces outside groups, arbitrary bytes inside '['..']', empty bodies and an unterminated '[' tail (no final closure check); requiring a nonempty first bracket-group with tokens is the separate T9 token-filter stage, not this matcher",
            },
            "tag_body_parser": {
                "bracket_listing": ["00695C32 PUSH 0x5B; CALL memchr", "00695C71 PUSH 0x5D; CALL memchr"],
                "token_scanners": ["FUN_00698A60", "FUN_006989B0"],
                "identifier_character_set_address": "0x00BAA550",
                "identifier_character_set_ascii": "_-0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
                "set_insert": "FUN_00698230 receives each extracted identifier run; it inserts/finds string keys in a tree",
                "at_syntax": "No dedicated @ operator handling was observed. Inside brackets it is outside the identifier set and separates runs; outside brackets strict mode rejects non-space text.",
            },
            "winner_selection": "UNKNOWN for this Wave29 probe path; the separate --native-request mode replays the recovered offline tag loop. The probe path returns exact/syntactic candidates only and does not select a tagged winner.",
            "filename_key_boundary": "TOC entries demonstrate bracket groups before the final extension. FUN_00695A20 receives and parses the full name while separately identifying the final four-byte extension; --native-request applies the recovered +0x94 key/selection rule for the supplied tag context.",
            "numeric_candidate_search_separate": "FUN_006409A0 queries base.bmp then base 1.bmp and continues numbered probes under a cap; that path is not the square-bracket tag ranking rule.",
        },
        "missing_bitmap_probes": missing_probes,
        "quote_material_probes": quote_probe_results,
        "tagged_catalog_examples": tagged_catalog_examples,
        "status_note": "Resolver observations do not change source asset missing status. Candidate discovery covers the complete re-indexed 14-archive TOC input; this probe path does not select tagged winners. Native selection is available only through --native-request with an explicit tag context.",
    }


def _package_row(entry: dict[str, Any]) -> dict[str, Any]:
    """Name the exact CMBS package a row came from, without ranking it."""
    return {
        "archive": entry.get("archive"),
        "archive_path": entry.get("archive_path"),
        "archive_version": entry.get("archive_version"),
        "virtual_path": entry.get("virtual_path"),
        "filename": entry.get("filename"),
        "offset": entry.get("offset"),
        "size": entry.get("size"),
    }


def resolve_declared_model_request(request: str,
                                   entries: list[dict[str, Any]],
                                   active_tags: list[str] | None) -> dict[str, Any]:
    """Resolve one manifest-declared model request against the source package.

    With an explicit ordered ``active_tags`` the request goes through the same
    native selector used for bitmaps, so a tagged model variant would be
    selected by the native rule rather than by a filename guess. Without a tag
    context the exact registry keys are listed and no selection is claimed:
    an absent context is not an empty snapshot.
    """
    key_entries = _registry_key_index(entries)
    if active_tags is not None:
        resolution = resolve_native_asset_variant(request, entries, active_tags)
        return {
            "request": request,
            "selection": "NATIVE_SELECTOR",
            "resolved_filename": resolution.get("resolved_filename"),
            "status": resolution.get("status"),
            "used_default": (resolution.get("native_filename_selection") or {}).get("used_default"),
            "candidate_keys": (resolution.get("native_filename_selection") or {}).get("candidate_keys", []),
            "selected_entries": [dict(entry) for entry in resolution.get("source_matches", [])],
            "tag_context": list(active_tags),
        }
    try:
        request_bytes = _native_arg_bytes(request, "declared model request")
    except ValueError as exc:
        return {"request": request, "selection": "TAG_CONTEXT_NOT_SUPPLIED",
                "status": "REQUEST_NOT_AN_8BIT_BYTE_STRING", "reason": str(exc),
                "selected_entries": [], "candidate_keys": []}
    exact = key_entries.get(request_bytes, [])
    stem = request_bytes[:-4]
    extension = request_bytes[-4:]
    candidate_keys = sorted(
        key for key in key_entries
        if len(key) > 4 and key[:len(stem)] == stem and key[-4:] == extension)
    return {
        "request": request,
        "selection": "TAG_CONTEXT_NOT_SUPPLIED",
        "status": "EXACT_REGISTRY_KEYS_ONLY" if exact else "NOT_FOUND_IN_INDEXED_SOURCE",
        "selected_entries": [_package_row(entry) for entry in exact],
        "exact_entries": [_package_row(entry) for entry in exact],
        "candidate_keys": [key.decode(NATIVE_BYTE_VIEW) for key in candidate_keys],
        "tagged_winner": "UNKNOWN; supply an explicit --tag-context to run the native selector",
    }


def _run_vehicle_samples(manifest_path: Path, selectors: list[str],
                         tag_context_path: Path | None, *,
                         output: Path | None = None) -> dict[str, Any]:
    """Preflight the declared rows of one or more vehicle samples.

    This resolves the sample's identity and its manifest-declared model
    requests against the same exact CMBS archive set and the same native
    selector the materializer uses. It does not read a model or bitmap payload
    and therefore cannot stand in for export evidence: per-item package
    provenance for the exported bytes comes from
    ``materialize_cmbs_vehicle_assets.py`` (``sample_export.json``).
    """
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    selection = resolve_vehicle_samples(manifest, selectors)
    _guard_output_path(output, [
        ("the resource manifest input", manifest_path),
        ("the tag context input", tag_context_path),
        *[(f"manifest archive input {info.get('archive') or info.get('archive_path')}",
           Path(str(info.get("archive_path", ""))))
          for info in manifest.get("archives_indexed", [])],
    ])
    tags = load_tag_context(tag_context_path) if tag_context_path is not None else None
    entries = index_manifest_archives(manifest)
    resolution_scope = ("native FUN_00695A20 selector for the supplied ordered tag context"
                        if tags is not None else
                        "exact registry keys only; no tag context supplied, so no tagged winner is claimed")
    samples = []
    for sample in selection["samples"]:
        models = []
        for declared in sample["declared_models"]:
            request = declared.get("source_filename")
            if not isinstance(request, str) or not request:
                models.append({**declared, "resolution": {
                    "request": request, "selection": "NO_REQUEST",
                    "status": "MODEL_FILENAME_UNRESOLVED", "selected_entries": []}})
                continue
            models.append({**declared,
                           "resolution": resolve_declared_model_request(request, entries, tags)})
        exported = [model for model in models
                    if model["resolution"].get("selected_entries")]
        samples.append({
            **sample,
            "resolved_models": models,
            "resolved_model_count": len(exported),
            "status": ("SAMPLE_MODELS_RESOLVED_IN_SOURCE_PACKAGE"
                       if len(exported) == len(models) and models
                       else "SAMPLE_MODELS_PARTIALLY_RESOLVED_IN_SOURCE_PACKAGE"),
        })
    return {
        "schema": VEHICLE_SAMPLE_SCHEMA,
        "mode": "vehicle_sample_preflight",
        "resource_manifest": str(manifest_path),
        "tag_context": None if tags is None else list(tags),
        "tag_context_path": None if tag_context_path is None else str(tag_context_path),
        "selection": {key: value for key, value in selection.items() if key != "samples"},
        "samples": samples,
        "catalog": {
            "archive_count": len(manifest.get("archives_indexed", [])),
            "entry_count": len(entries),
            "key_source": "entry['filename'] S1-decoded from the TOC name field",
        },
        "resolution_scope": resolution_scope,
        "package_provenance_scope": (
            "archive, virtual path, exact offset and size of the catalog entry; "
            "no bytes were read and duplicate physical entries are all listed"),
        "export_evidence": (
            "not produced by this mode; run materialize_cmbs_vehicle_assets.py with the same "
            "selectors for per-item exported model/texture provenance"),
        "runtime_ready": False,
        "host_rendering_verified": False,
    }


def _guard_output_path(output: Path | None, inputs: list[tuple[str, Path | None]]) -> None:
    if output is None:
        return
    resolved_output = output.resolve()
    output_exists = output.exists()
    for label, value in inputs:
        if value is None:
            continue
        if value.resolve() == resolved_output:
            raise ValueError(f"--output must not overwrite {label}: {value}")
        if output_exists and Path(value).exists() and output.samefile(value):
            raise ValueError(f"--output must not alias {label} (hardlink/same file): {value}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=DEFAULT_MANIFEST)
    parser.add_argument("--missing-evidence", type=Path, default=DEFAULT_MISSING_EVIDENCE)
    parser.add_argument("--quote-evidence", type=Path, default=DEFAULT_QUOTE_EVIDENCE)
    parser.add_argument("--native-request", metavar="KEY", help="offline native request in the latin-1 8-bit byte view; enables the FUN_00695A20 selection mode")
    parser.add_argument("--vehicle", action="append", metavar="SELECTOR",
                        help="vehicle sample selector (owner id such as vehicle:cmbs:34 or 34, source token, "
                             "or display name) resolved through the same manifest and archive set; "
                             "repeatable and comma-separated values are accepted")
    parser.add_argument("--tag-context", type=Path, metavar="JSON_PATH", help="ordered JSON array of tag strings, possibly []; required with --native-request, optional with --vehicle")
    parser.add_argument("--mode", type=int, choices=(0, 1), default=None, help="0 copies the whole request (default); 1 strips the last four request bytes; only with --native-request")
    parser.add_argument("--output", type=Path, help="write results to this JSON path; defaults to stdout")
    args = parser.parse_args()

    selectors = [item.strip() for entry in (args.vehicle or []) for item in entry.split(",")]
    selectors = [item for item in selectors if item]
    if args.native_request is not None and selectors:
        parser.error("--vehicle and --native-request are separate modes")

    if selectors:
        if args.mode is not None:
            parser.error("--mode is only valid together with --native-request")
        try:
            result = _run_vehicle_samples(args.manifest, selectors, args.tag_context,
                                          output=args.output)
        except (ValueError, FileNotFoundError) as exc:
            parser.error(str(exc))
    elif args.native_request is None:
        if args.tag_context is not None or args.mode is not None:
            parser.error("--tag-context and --mode are only valid together with --native-request")
        try:
            _guard_output_path(args.output, [
                ("the resource manifest input", args.manifest),
                ("the missing-bitmap evidence input", args.missing_evidence),
                ("the quote-material evidence input", args.quote_evidence),
            ])
        except ValueError as exc:
            parser.error(str(exc))
        result = _run_wave29_probes(args.manifest, args.missing_evidence, args.quote_evidence)
    else:
        if args.tag_context is None:
            parser.error("--native-request requires an explicit --tag-context (an absent context is not an empty context)")
        mode = 0 if args.mode is None else args.mode
        try:
            result = _run_native_selection(
                args.manifest, args.native_request, args.tag_context, mode, output=args.output
            )
        except (ValueError, FileNotFoundError) as exc:
            parser.error(str(exc))

    rendered = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
