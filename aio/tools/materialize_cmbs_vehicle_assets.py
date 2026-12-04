#!/usr/bin/env python3
"""Collect vehicle rigid models and their native bitmap dependencies offline.

Models originate in the vehicle token/LOD path, not a string scan. Exact BRZ
entries are parsed to EOF using the paired native rigid reader layout. Only
the consumed material strings are renamed; other model bytes are preserved.
A serialized material token that cannot become a safe target name stays
byte-identical in the exported model and is listed per model (with its source
field provenance) instead of withholding the whole model: ``FUN_00640A70``
keeps loading a model whose candidate bitmap is absent. Textures are copied
from the archive in bounded chunks, so no payload is held resident.
With ``--tag-context`` every logical bitmap request is resolved through the
native filename selector for that explicit ordered tag snapshot and the
selected archive entry is written under the logical target name. Without it,
all discovered tagged BMP candidates are collected. Neither successful
parsing nor collection establishes host rendering/animation.

Each base model also gets its native 2D silhouette, when the source archive
has one. The host vehicle-detail view requests that image as the literal
``"silhouette "`` plus the vehicle row's model token, so the exported file is
``silhouette <target model token>.bmp`` -- the same token the row's +0x2482
field carries, not ``PREFIX + material``. Source bytes are copied unchanged
and the row is listed with its owner ids, so the existing pack/batch pipeline
ships it in the vehicle texture archive by that exact entry name.

``--vehicle`` narrows one run to caller-named samples (owner id, source id,
source token or exact display name). The manifest, the archive index and the
selector stay the shared ones -- only the declared rows are restricted -- so a
two-sample run and the full batch walk the same path and can be compared item
by item. An unmatched or ambiguous selector refuses the run before any file is
written. Such a run also writes ``sample_export.json``: per sample, every
exported model and texture row with the archive, virtual path, offset and size
of the CMBS package entry its bytes came from, and the naming roles resolved to
their source dictionary refs. Declared non-model rows are published in three
separate groups -- ``proven_required_unresolved`` (a required row the source
package did not provide, the only one that can hold a sample open),
``speculative_unverified_candidates`` (the manifest's ``SAME_STEM_CANDIDATE_ONLY``
same-stem guesses, ``required: false``) and
``unparsed_reference_placeholders`` (kinds with no verified parser and no
filename) -- so a guessed filename is never reported as a missing asset and
nothing here is claimed as runtime-ready.

A required index-0 material miss is published per model (and projected into
``sample_export.json``) with the serialized ``base.string_0`` label of the
record that carries the material and that record's exact triangle/vertex
counts. The gap therefore names the component it belongs to without inventing
a replacement: an absent material is traced to its component record and stays
absent, never mapped to a similar-looking source bitmap. Each gap also states
whether that component carries drawable faces, whether any indexed source
archive holds either index-0 name, and -- for an exported model -- the exact
target token written into the model bytes, so a namespaced miss is
distinguishable from a verbatim-preserved token.

Each gap is then classified by the verified native absence policy. An exact
index-0 name absent from every indexed source archive is the source title's
own state: both titles call their base-bitmap constructor unconditionally and
turn a failed image open into a 2x2 opaque-black default texture, so the model
and its component material continue to exist. Such a gap is published with
``pack_blocking: false`` (class ``SOURCE_ABSENT_NATIVE_DEFAULT_IMAGE``) and
never gates the vehicle; a name the source does provide but this export did not
select, and any state without exact TOC counts, stay blocking. Per-model and
per-sample ``material_gap_policy`` rows carry that decision, and the export
publishes the exact source/host branch list as
``native_material_absence_policy`` so the pack consumes evidence instead of a
status string.

The same run also writes ``vehicle_model_token_bindings.json``: the join between a
source vehicle's model token and the exported namespaced model plus the bitmap
files that model's material fields refer to. The token is the source row's
field (or the row the source initializes it from, which the manifest records),
never a name derived from a file; the target token is the exported file's stem.
The join is also written into the rows the conversion and the pack already read:
``source_target_mapping.json`` ``models[]`` gains ``source_model_token``,
``source_model_tokens``, ``target_model_token``, ``source_row_token``,
``source_model_token_mechanism``, ``model_role`` and ``runtime_lod_index``, the
catalog model rows gain ``token_binding``, and the owner coverage rows gain the
source and target token. ``token_index`` is keyed by the exact source token and
carries every owner of a shared token. ``--verify-bindings`` prints a report
joining an existing export's binding, its model rows and the files they name
without reading an archive or the catalog; it is a report, not a second gate.
``--verification-out`` writes ``vehicle_assets_verification.json`` for the
completed export: an existence/size check for every materialized model,
binding material target and exported texture, plus the ``owner_model_status``
block the vehicle row conversion reads, so a fresh export and its verification
travel together instead of a consumer reusing an older run's status file.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Callable

from build_resource_manifest import apply_cmbs_archive_selection, index_archive, resource_source
from materialize_cmbs_bmp2m_slice import (PREFIX, STRING_FIELD, copy_entry_to,
                                        exact_entry_bytes, read_json, rewrite_material_strings,
                                        safe_material_target, toc_entries_from_index)
from parse_mdr_native_strings import CMBS_RIGID_PROFILE, NativeReadError, parse
from export_cmbs_material_contexts import analyze_material_contexts
from resolve_cmbs_asset_variants import (EXPORT_IDENTITY_SCHEMA, HOST_MODEL_TOKEN_OFFSET,
                                        SOURCE_MODEL_TOKEN_OFFSET,
                                        SOURCE_MODEL_TOKEN_WINDOW_BYTES,
                                        HOST_MODEL_TOKEN_WINDOW_BYTES,
                                        filter_manifest_for_samples, load_tag_context,
                                        join_export_model_token_identity,
                                        resolve_asset_variant, resolve_native_asset_variant,
                                        resolve_vehicle_samples, vehicle_model_token_binding,
                                        vehicle_model_token_owners)

NATIVE_TAG_CONTEXT_SCOPE = (
    "explicit caller-supplied ordered tag context for BMP filename selection only; "
    "not a live scene snapshot, not a runtime environment and not host rendering"
)
# FUN_006409A0 index 0: the base name and its ' 1' alternative are the only
# requests whose absence ends the native candidate chain for that material
# (no higher numbered probe is tested afterwards). An index-0 miss does not
# withhold the model: FUN_00640A70 still reaches FUN_00611860, so the model is
# written with the serialized token unchanged and the material keeps its gap.
REQUIRED_BITMAP_ROLES = frozenset({"required_base_index_0", "required_base_index_0_alternative"})
# Verified absence policy for a required index-0 material whose exact name is
# absent from every indexed source archive. Every address below was read from
# the analyzed Listing of the named program (no heuristic decoding):
#  * CMBS FUN_00640A70 @0x00640A70: the selector guard at 0x00640ADF is the only
#    early exit; the candidate loop ends at 0x00640B32 and its no-candidate
#    path (0x00640B37..0x00640B56) still reaches the unconditional
#    FUN_00611860 call at 0x00640BE9..0x00640BFE. The routine returns void.
#  * CMBS FUN_00611860 @0x00611860: `_specular map`/`_normal map` companions are
#    existence-tested (0x00611953, 0x00611A15); the base bitmap request is
#    unconditional at 0x00611A50..0x00611A77 and its result is stored at
#    [material+4]. No bitmap-dependent skip or error return exists.
#  * CMBS FUN_0060EB30 @0x0060EB30 (image open): a failed or empty open sets
#    has_data=0 at 0x0060EDF3 and passes NULL at 0x0060EDFF..0x0060EE03;
#    FUN_0060F0F0 @0x0060F0F0 takes its NULL branch at 0x0060F1E3 and calls
#    FUN_0060F2D0 @0x0060F2D0, which writes width=2 (0x0060F2D5), height=2
#    (0x0060F2DC), a 16-byte pixel buffer (0x0060F2E3) and four 0xFF000000
#    pixels (0x0060F2EE..0x0060F30C). The routine returns that image object,
#    never NULL.
#  * CMSF2 FUN_006397A0 @0x006397A0: same selector guard; FUN_0060A990 is called
#    unconditionally at 0x00639919..0x0063992D.
#  * CMSF2 FUN_0060A990 @0x0060A990: companions gated; the base bitmap call
#    FUN_0068A960 is unconditional and stored at [material+4].
#  * CMSF2 FUN_0068A960 @0x0068A960 -> FUN_00607C60 @0x00607C60: a failed or
#    empty open passes NULL at 0x00607F21..0x00607F33 to FUN_00608220, whose
#    NULL branch calls FUN_00608400 @0x00608400: width=2 (0x00608405),
#    height=2 (0x0060840C), 16-byte buffer (0x00608413), four 0xFF000000
#    pixels (0x0060841E..0x0060843C).
# Both titles therefore continue with the engine's opaque-black 2x2 default
# texture and keep the component's material. The exported model keeps the
# namespaced token and the host resolves it through the same selector, so the
# port reproduces exactly the state the source title itself ships. Only a name
# that IS present in the source but was not selected by this export, or a state
# without exact TOC counts, remains an open dependency; no substitute, host
# fallback or alias is introduced for either.
NATIVE_MATERIAL_ABSENCE_POLICY = {
    "schema": "aio.cmbs.native-material-absence-policy/v1",
    "trigger": ("required native index-0 request (base.bmp, then base 1.bmp) has no "
                "exact entry in any indexed source archive"),
    "source": {
        "material_call_site": "FUN_00640A70 @0x00640A70: no-candidate path 0x00640B37..0x00640B56 -> 0x00640BC4; unconditional FUN_00611860 call 0x00640BE9..0x00640BFE; the routine returns void and only the selector guard at 0x00640ADF returns early",
        "material_constructor": "FUN_00611860 @0x00611860: companions gated at 0x00611953/0x00611A15; base bitmap call 0x00611A50..0x00611A77 stores the texture object at [material+4]",
        "image_open": "FUN_0060EB30 @0x0060EB30: failed/empty open sets has_data=0 at 0x0060EDF3 and passes NULL at 0x0060EDFF..0x0060EE03",
        "default_image": "FUN_0060F0F0 @0x0060F0F0 NULL branch 0x0060F1E3 -> FUN_0060F2D0 @0x0060F2D0: 2x2 (0x0060F2D5/0x0060F2DC), 16-byte buffer (0x0060F2E3), four 0xFF000000 pixels (0x0060F2EE..0x0060F30C)",
        "model_load_independence": "material application is FUN_00640CB0 @0x00640CB0 (void; recursive per rigid node; 19 direct call sites, none in the MDR reader) and FUN_00640A70 is only reached from FUN_00640CB0/FUN_00640C60; the MDR load path FUN_006938B0 -> FUN_0061BA80 has no edge to either routine, so no bitmap result reaches the loader",
        "result": "image object returned, never NULL; model construction and material construction are not failed or skipped",
    },
    "host": {
        "material_call_site": "FUN_006397A0 @0x006397A0: unconditional FUN_0060A990 call 0x00639919..0x0063992D; only the selector guard returns early",
        "material_constructor": "FUN_0060A990 @0x0060A990: companions gated; base bitmap call FUN_0068A960 unconditional and stored at [material+4]",
        "image_open": "FUN_0068A960 @0x0068A960 -> FUN_00607C60 @0x00607C60: failed/empty open passes NULL at 0x00607F21..0x00607F33",
        "default_image": "FUN_00608220 @0x00608220 NULL branch -> FUN_00608400 @0x00608400: 2x2 (0x00608405/0x0060840C), 16-byte buffer (0x00608413), four 0xFF000000 pixels (0x0060841E..0x0060843C)",
        "result": "host semantics match the source: a missing requested bitmap becomes the same opaque-black 2x2 default texture",
    },
    "scope": ("read from the CMBS and CMSF2 Listings for this chain only; no claim about draw-time color, "
              "animation or runtime rendering, and no substitute asset is produced"),
}
MATERIAL_GAP_SOURCE_ABSENT = "SOURCE_ABSENT_NATIVE_DEFAULT_IMAGE"
MATERIAL_GAP_PRESENT_UNSELECTED = "SOURCE_MATERIAL_PRESENT_BUT_UNSELECTED"
MATERIAL_GAP_STATE_UNKNOWN = "SOURCE_STATE_UNKNOWN"
# Host 2D vehicle image request. FUN_007bbea0 builds the literal "silhouette "
# (0x00babaf8, copied at 0x007bbf66..0x007bbf8d) plus the caller's token string
# (append at 0x007bbfa6) and hands it to the bitmap loader FUN_00607c60, which
# appends ".bmp" (0x00ba61fc, used at 0x00607e6e). Its caller assigns that token
# from host vehicle row +0x2482 (0x006cda40..0x006cda5a: base 0x00C63610 +
# uniform row index * 0x24F8 + 0x2482). The bitmap key is therefore the row's
# model token, never PREFIX + material name.
SILHOUETTE_REQUEST_PREFIX = "silhouette "


class TextureTargetCollision(ValueError):
    """Two different actual archive entries would share one case-folded target."""


VEHICLE_MATERIAL_COMPATIBILITY_SCHEMA = "aio.cmbs.vehicle-material-compatibility/v1"
DEFAULT_VEHICLE_MATERIAL_COMPATIBILITY_FILENAME = "cmbs_vehicle_material_compatibility.json"


def _default_vehicle_material_compatibility_path(manifest_path: Path) -> Path | None:
    """Find the repository compatibility document for a manifest copy.

    The primary location is beside the manifest. A work or pack copy of the
    manifest may live in a temporary derived directory with no sidecar; in that
    case the tool-relative repository path keeps the explicit binding attached
    instead of silently falling back to the old direct-name rule.
    """
    candidates = [
        manifest_path.with_name(DEFAULT_VEHICLE_MATERIAL_COMPATIBILITY_FILENAME),
        Path(__file__).resolve().parents[1] / "db" / "derived" / "resource_manifests"
        / DEFAULT_VEHICLE_MATERIAL_COMPATIBILITY_FILENAME,
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _vehicle_material_binding_identity_matches(expected: dict[str, Any] | None,
                                               selected: dict[str, Any] | None) -> bool:
    """Check an explicit binding against the selected model's real TOC identity."""
    if not isinstance(expected, dict) or not isinstance(selected, dict):
        return False

    def normalized(value: Any) -> str:
        return str(value or "").replace("\\", "/").casefold()

    return (normalized(expected.get("archive_basename")) == normalized(selected.get("archive"))
            and normalized(expected.get("source_virtual_path")) == normalized(selected.get("virtual_path"))
            and normalized(expected.get("source_filename")) == normalized(selected.get("filename")))


def _host_native_data_root(host_root: Path | None) -> Path:
    """Resolve the directory that holds the host ``*.brz`` archives.

    An explicit caller path wins; otherwise the tool-relative install layout
    (``<repo>/Data``) is used. Nothing here reads a published or isolated
    output tree, and no drive letter is hard-coded.
    """
    if host_root is not None:
        return host_root
    return Path(__file__).resolve().parents[2] / "Data"


def _host_native_texture_entry(identity: dict[str, str], data_root: Path,
                               archive_cache: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Read one explicit host-native texture identity from its own archive TOC.

    The entry is matched on the declared archive basename, virtual path and
    filename. A missing archive, an absent entry or more than one exact match
    refuses the run; there is no fallback to another title, another archive or a
    same-name loose file.
    """
    archive_basename = identity["archive_basename"]
    key = archive_basename.casefold()
    archive = archive_cache.get(key)
    if archive is None:
        archive_path = data_root / archive_basename
        if not archive_path.is_file():
            raise ValueError(
                f"host-native texture archive is unavailable: {archive_path} "
                f"(declared by material compatibility source_texture_identity)")
        archive = index_archive(archive_path)
        archive_cache[key] = archive
    wanted_path = identity["source_virtual_path"].replace("\\", "/").casefold()
    wanted_name = identity["source_filename"].casefold()
    matches = [entry for entry in archive["entries"]
               if str(entry.get("filename", "")).casefold() == wanted_name
               and str(entry.get("virtual_path", "")).replace("\\", "/").casefold() == wanted_path]
    if len(matches) != 1:
        raise ValueError(
            f"host-native texture identity does not resolve to exactly one entry in "
            f"{archive['archive_path']}: {identity['source_virtual_path']} ({len(matches)} matches)")
    entry = matches[0]
    return {
        **entry,
        "archive": archive["archive"],
        "archive_path": archive["archive_path"],
        "archive_version": archive.get("format_version"),
    }


def _host_native_companion_entry(entry: dict[str, Any], archive_cache: dict[str, dict[str, Any]],
                                 suffix: str) -> dict[str, Any] | None:
    """Find one companion bitmap inside the same host archive and directory.

    A host-bound material never falls back to the source title for its
    companions: the exact ``<stem><suffix>.bmp`` name must exist in the same
    archive the base texture came from, otherwise the companion is simply
    absent.
    """
    stem = Path(str(entry["filename"])).stem
    wanted_name = (stem + suffix + ".bmp").casefold()
    directory = str(entry.get("virtual_path", "")).replace("\\", "/").rpartition("/")[0]
    key = str(entry["archive"]).casefold()
    archive = archive_cache.get(key)
    if archive is None:
        archive = index_archive(Path(str(entry["archive_path"])))
        archive_cache[key] = archive
    matches = [item for item in archive["entries"]
               if str(item.get("filename", "")).casefold() == wanted_name
               and str(item.get("virtual_path", "")).replace("\\", "/").casefold()
               == (directory + "/" + wanted_name if directory else wanted_name)]
    if not matches:
        return None
    if len(matches) > 1:
        raise ValueError(
            f"host-native companion {wanted_name!r} is not unique in {archive['archive_path']} "
            f"({len(matches)} exact matches); the declared texture source is ambiguous")
    return {**matches[0], "archive": archive["archive"],
            "archive_path": archive["archive_path"],
            "archive_version": archive.get("format_version")}


def load_vehicle_material_compatibility(path: Path, source_title: str
                                        ) -> dict[str, dict[str, Any]]:
    """Load the explicit, evidence-backed material-to-texture compatibility map.

    A binding is accepted only when the source material, the real source
    texture stem and three geometry proof flags are present: UV, indices and
    vertex positions. The normal map flag is recorded but not required because
    a differing normal does not invalidate UV/index alignment. No spelling
    normalization, quote stripping or same-stem guess is performed here; an
    unlisted material follows the ordinary namespaced source-token path.

    Each model entry also carries the exact selected-source identity
    (``source_model_identity``) and its ``source_vehicle_ids``. The materializer
    compares that identity with the actual selected model TOC row; a future
    v217/v218 or other archive winner is therefore reported as
    ``BINDING_NOT_APPLICABLE`` instead of inheriting this v213 UV evidence.
    """
    document = read_json(path)
    if document.get("schema") != VEHICLE_MATERIAL_COMPATIBILITY_SCHEMA:
        raise ValueError(f"unexpected material compatibility schema in {path}")
    if document.get("source_title") != source_title:
        raise ValueError(
            f"material compatibility document {path} is for {document.get('source_title')!r}, "
            f"not {source_title!r}")
    bindings: dict[str, dict[str, Any]] = {}
    for model in document.get("models") or []:
        source_model = str(model.get("source_model") or "").strip()
        if not source_model:
            raise ValueError(f"material compatibility model has no source_model in {path}")
        identity = model.get("source_model_identity")
        if not isinstance(identity, dict):
            raise ValueError(f"material compatibility model {source_model!r} has no source_model_identity in {path}")
        for field in ("archive_basename", "source_virtual_path", "source_filename"):
            if not str(identity.get(field) or "").strip():
                raise ValueError(
                    f"material compatibility model {source_model!r} identity lacks {field} in {path}")
        vehicle_ids = model.get("source_vehicle_ids")
        if not isinstance(vehicle_ids, list) or not vehicle_ids:
            raise ValueError(
                f"material compatibility model {source_model!r} has no source_vehicle_ids in {path}")
        try:
            vehicle_ids = sorted({int(value) for value in vehicle_ids})
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"material compatibility model {source_model!r} has invalid source_vehicle_ids in {path}") from exc
        model_key = Path(source_model).stem.casefold()
        model_bindings = bindings.setdefault(model_key, {
            "source_vehicle_ids": vehicle_ids,
            "source_identity": {
                "archive_basename": str(identity["archive_basename"]),
                "source_virtual_path": str(identity["source_virtual_path"]),
                "source_filename": str(identity["source_filename"]),
            },
            "materials": {},
            "textures": {},
        })
        if model_bindings["source_vehicle_ids"] != vehicle_ids or \
                model_bindings["source_identity"] != {
                    "archive_basename": str(identity["archive_basename"]),
                    "source_virtual_path": str(identity["source_virtual_path"]),
                    "source_filename": str(identity["source_filename"]),
                }:
            raise ValueError(f"material compatibility identity conflict for {source_model!r} in {path}")
        for row in model.get("materials") or []:
            source_material = str(row.get("source_material") or "")
            source_texture = str(row.get("source_texture") or "")
            if not source_material or not source_texture:
                raise ValueError(f"incomplete material compatibility row in {path}: {row!r}")
            for flag in ("uv_equivalent", "indices_equivalent"):
                if row.get(flag) is not True:
                    raise ValueError(
                        f"material compatibility row {source_material!r} lacks {flag} in {path}")
            positions = row.get("positions_equivalent")
            if positions is not True:
                if row.get("source_texture_identity") is None:
                    raise ValueError(
                        f"material compatibility row {source_material!r} lacks "
                        f"positions_equivalent in {path}")
                if not isinstance(positions, bool):
                    raise ValueError(
                        f"material compatibility row {source_material!r} must state "
                        f"positions_equivalent explicitly in {path}")
            if not str(row.get("evidence") or "").strip():
                raise ValueError(
                    f"material compatibility row {source_material!r} has no evidence in {path}")
            texture_identity = row.get("source_texture_identity")
            if texture_identity is not None:
                if not isinstance(texture_identity, dict):
                    raise ValueError(
                        f"material compatibility row {source_material!r} has a non-object "
                        f"source_texture_identity in {path}")
                for field in ("archive_basename", "source_virtual_path", "source_filename"):
                    if not str(texture_identity.get(field) or "").strip():
                        raise ValueError(
                            f"material compatibility row {source_material!r} texture identity "
                            f"lacks {field} in {path}")
                texture_identity = {
                    "archive_basename": str(texture_identity["archive_basename"]),
                    "source_virtual_path": str(texture_identity["source_virtual_path"]),
                    "source_filename": str(texture_identity["source_filename"]),
                }
                if any(separator in texture_identity["archive_basename"]
                       for separator in ("/", "\\", ":")):
                    raise ValueError(
                        f"material compatibility row {source_material!r} texture archive must be a "
                        f"basename, not a path: {texture_identity['archive_basename']!r}")
            # A quoted source token is not a filename; it stays the exact dict
            # key the parsed field carries. It is accepted only for a row that
            # names its real source texture identity, and only the target has to
            # be a safe stem. No general quote stripping is introduced.
            if '"' in source_material and texture_identity is None:
                raise ValueError(
                    f"quoted material compatibility key {source_material!r} requires an explicit "
                    f"source_texture_identity in {path}")
            try:
                safe_material_target(source_texture)
            except ValueError as exc:
                raise ValueError(f"unsafe material compatibility row in {path}: {exc}") from exc
            if texture_identity is None:
                try:
                    safe_material_target(source_material)
                except ValueError as exc:
                    raise ValueError(f"unsafe material compatibility row in {path}: {exc}") from exc
            if source_texture.casefold().endswith(".bmp"):
                raise ValueError(
                    f"material compatibility row {source_material!r} stores a filename, "
                    f"not a source texture stem: {source_texture!r}")
            previous = model_bindings["textures"].get(source_material)
            if previous is not None and (
                    previous["source_texture"] != source_texture
                    or previous["source_texture_identity"] != texture_identity):
                raise ValueError(
                    f"material compatibility conflict for {source_model!r}/{source_material!r}: "
                    f"{previous!r} vs {(source_texture, texture_identity)!r}")
            model_bindings["textures"][source_material] = {
                "source_texture": source_texture,
                "source_texture_identity": texture_identity,
            }
            model_bindings["materials"][source_material] = source_texture
    return bindings


def _package_provenance(entry: dict[str, Any] | None) -> dict[str, Any] | None:
    """Name the exact CMBS package row an exported file was copied from."""
    if not entry:
        return None
    return {
        "archive": entry.get("archive"),
        "archive_path": entry.get("archive_path"),
        "archive_version": entry.get("archive_version"),
        "virtual_path": entry.get("virtual_path"),
        "filename": entry.get("filename"),
        "offset": entry.get("offset"),
        "size": entry.get("size"),
    }


def _model_native_selection(resolution: dict[str, Any] | None) -> dict[str, Any] | None:
    """Keep the model request's native selector outcome, without a winner claim."""
    if not resolution:
        return None
    native = resolution.get("native_filename_selection") or {}
    return {
        "requested_filename": resolution.get("requested_filename"),
        "resolved_filename": resolution.get("resolved_filename"),
        "status": resolution.get("status"),
        "evidence": resolution.get("evidence"),
        "used_default": native.get("used_default"),
        "selected_key": native.get("selected_key"),
        "candidate_keys": list(native.get("candidate_keys") or []),
        "reason": native.get("reason"),
        "active_tags": list(native.get("active_tags") or []),
        "runtime_environment": False,
    }


def _faces_referenced(field: dict[str, Any]) -> bool:
    """Read the face flag from a projected or raw parser field."""
    if "faces_reference_this_record" in field:
        return bool(field["faces_reference_this_record"])
    return bool((field.get("geometry") or {}).get("faces_reference_this_record"))


def _gap_consumption(fields: list[dict[str, Any]]) -> str:
    """Classify a gap by whether the records carrying the material have faces.

    ``faces_reference_this_record`` is the existing serialized-count check: a
    nonempty index buffer whose indices stay inside the vertex array. A
    ``FACE_REFERENCED_COMPONENT`` gap is geometry the loader must resolve, so
    this label never removes the material from the required set. A record with
    no drawable faces keeps its own label instead of being reported as if it
    were a rendered component.
    """
    if any(_faces_referenced(field) for field in fields):
        return "FACE_REFERENCED_COMPONENT"
    return "NO_FACE_REFERENCE_IN_RECORD" if fields else "UNKNOWN_NO_PARSED_FIELD"


def _gap_source_asset_state(row: dict[str, Any]) -> str:
    """Classify the exact TOC counts already recorded for the index-0 names."""
    counts = row.get("exact_toc_name_matches") or {}
    if not counts:
        return "UNKNOWN_NO_TOC_COUNTS"
    if all(int(value) == 0 for value in counts.values()):
        return "ABSENT_FROM_INDEXED_SOURCE_ARCHIVES"
    return "EXACT_NAME_PRESENT_BUT_UNSELECTED"


def material_gap_decision(gap: dict[str, Any]) -> dict[str, Any]:
    """Classify one required index-0 material miss and its pack effect.

    ``blocking`` is False only for the state the source title itself ships:
    both index-0 names absent from every indexed source archive, where the
    verified native chain builds the opaque-black 2x2 default image and the
    component keeps its material. A name the source does provide but this
    export did not select, and any state without exact TOC counts, stay
    blocking: no substitute or fallback is introduced for them.
    """
    state = gap.get("source_asset_state") or _gap_source_asset_state(gap)
    if state == "ABSENT_FROM_INDEXED_SOURCE_ARCHIVES":
        return {
            "class": MATERIAL_GAP_SOURCE_ABSENT,
            "blocking": False,
            "reason": (
                "both native index-0 names are absent from every indexed source archive, which is "
                "the source title's own state; both titles call the base-bitmap constructor "
                "unconditionally and a failed open becomes the engine's 2x2 opaque-black default "
                "texture, so nothing is left to materialize"),
        }
    if state == "EXACT_NAME_PRESENT_BUT_UNSELECTED":
        return {
            "class": MATERIAL_GAP_PRESENT_UNSELECTED,
            "blocking": True,
            "reason": (
                "the exact index-0 name exists in an indexed source archive but this export "
                "selected no entry for it; no substitution is attempted"),
        }
    return {
        "class": MATERIAL_GAP_STATE_UNKNOWN,
        "blocking": True,
        "reason": f"source state {state!r} does not establish an absent source material",
    }


def model_material_gap_policy(model: dict[str, Any]) -> dict[str, Any]:
    """Publish the per-model pack decision for its required index-0 misses.

    Only the recorded gap rows decide; unresolved material tokens and
    preserved tokens stay in their own fields and are not folded in here.
    """
    gaps = list(model.get("missing_material_rows") or [])
    decisions = [(str(gap.get("material")), material_gap_decision(gap)) for gap in gaps]

    def materials(*classes: str) -> list[str]:
        return [material for material, decision in decisions if decision["class"] in classes]

    blocking = materials(MATERIAL_GAP_PRESENT_UNSELECTED, MATERIAL_GAP_STATE_UNKNOWN)
    return {
        "required_index_0_miss_count": len(gaps),
        "source_absent": materials(MATERIAL_GAP_SOURCE_ABSENT),
        "present_but_unselected": materials(MATERIAL_GAP_PRESENT_UNSELECTED),
        "state_unknown": materials(MATERIAL_GAP_STATE_UNKNOWN),
        "blocking": bool(blocking),
        "blocking_materials": blocking,
        "native_policy": NATIVE_MATERIAL_ABSENCE_POLICY["schema"],
        "runtime_ready": False,
        "scope": ("pack-side decision for required index-0 material misses only; the gap rows and "
                  "the namespaced target token stay published, and no substitute asset is produced"),
    }


def _material_gap_row(row: dict[str, Any], *, materialized: bool) -> dict[str, Any]:
    """Project one required index-0 material miss with its component evidence.

    The serialized base label and the face counts come from the same parsed
    record as the material field. They are carried so a gap names the component
    it belongs to instead of only a bare file token; no substitute is created.
    ``target_material_token`` is the token actually written to an exported
    model (only when the model reached the materialized status): a safe source
    token is namespaced, while an unsafe one is preserved verbatim by the
    existing rewrite rule. ``native_gap_class``/``pack_blocking`` carry the
    verified native absence decision: a name absent from the source archives
    stays published with ``pack_blocking: false`` because both titles build the
    default 2x2 texture for it, while a present-but-unselected name stays
    blocking.
    """
    fields = []
    for field in row.get("source_mdr_fields") or []:
        label = field.get("serialized_base_label") or {}
        geometry = field.get("geometry") or {}
        fields.append({
            "field_path": field.get("field_path"),
            "record_index": field.get("record_index"),
            "serialized_base_label": label.get("native_value_display"),
            "component_tag_value": (field.get("component_tag") or {}).get("decoded_signed_i32"),
            "triangle_index_count": geometry.get("triangle_index_count"),
            "triangle_count": geometry.get("triangle_count"),
            "vertex_count": geometry.get("vertex_count"),
            "faces_reference_this_record": geometry.get("faces_reference_this_record"),
        })
    material = row.get("material")
    target_material = row.get("resolved_texture_request") or material
    target_token = None
    target_mode = "MODEL_NOT_MATERIALIZED"
    if materialized and isinstance(target_material, str):
        try:
            safe_material_target(target_material)
        except ValueError:
            target_token = target_material
            target_mode = "SOURCE_TOKEN_PRESERVED_VERBATIM"
        else:
            target_token = PREFIX + target_material
            target_mode = "NAMESPACED_TARGET_TOKEN"
    decision = material_gap_decision(row)
    return {
        "material": material,
        "component_consumption": _gap_consumption(fields),
        "source_asset_state": _gap_source_asset_state(row),
        "native_gap_class": decision["class"],
        "pack_blocking": decision["blocking"],
        "pack_blocking_reason": decision["reason"],
        "absence_probe": row.get("absence_probe"),
        "target_material_token": target_token,
        "target_material_token_mode": target_mode,
        "target_bitmap_request": (target_token + ".bmp") if target_token is not None else None,
        "requests_tried": list(row.get("requests_tried") or []),
        "exact_toc_name_matches": dict(row.get("exact_toc_name_matches") or {}),
        "native_candidate_chain": row.get("native_candidate_chain"),
        "native_absence_effect": row.get("native_absence_effect"),
        "source_fields": fields,
        "scope": (
            "required native index-0 candidate (base.bmp, then base 1.bmp) absent from the "
            "indexed CMBS source archives; component label and face counts come from the same "
            "parsed record, and no substitute file is written"),
    }


def _sample_model_row(model: dict[str, Any]) -> dict[str, Any]:
    dependencies = list(model.get("bitmap_dependencies") or [])
    materialized = model.get("status") == "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED"
    row = {
        "source_filename": model.get("source_filename"),
        "status": model.get("status"),
        "owners": list(model.get("owners") or []),
        # Only a materialized row names a file that exists in the output; a
        # blocked row keeps its intended name apart instead of implying it.
        "target_path": model.get("target_path") if materialized else None,
        "target_size": model.get("target_size"),
        "source_package": _package_provenance(model.get("source_entry")),
        "bitmap_dependency_count": len(dependencies),
        "materialized_bitmap_count": sum(
            1 for dependency in dependencies if dependency.get("status") == "SOURCE_ARCHIVE_ENTRY"),
        "missing_native_index_0": list(model.get("missing_native_index_0") or []),
        "missing_material_rows": [_material_gap_row(gap, materialized=materialized)
                                  for gap in model.get("missing_material_rows") or []],
        "material_gap_policy": (model.get("material_gap_policy")
                                or model_material_gap_policy(model)),
        "unresolved_materials": [item.get("material")
                                 for item in model.get("unresolved_materials") or []],
        "preserved_material_tokens": [item.get("source_value")
                                      for item in model.get("preserved_material_tokens") or []],
        "runtime_ready": False,
    }
    if model.get("reason"):
        row["reason"] = model["reason"]
    native = model.get("native_model_selection")
    if native:
        row["native_model_selection"] = native
    silhouette = model.get("silhouette_asset") or {}
    if silhouette:
        row["silhouette"] = {
            "status": silhouette.get("status"),
            "source_request": silhouette.get("source_request"),
            "target_filename": silhouette.get("target_filename"),
            "source_package": silhouette.get("source_package"),
        }
    return row


def _sample_texture_row(texture: dict[str, Any], owners: set[int]) -> dict[str, Any]:
    row = {
        "target_filename": texture.get("target_filename"),
        "target_path": texture.get("target_path"),
        "source_filename": texture.get("source_filename"),
        "source_package": _package_provenance(texture.get("source_entry")),
        "size_bytes": texture.get("size_bytes"),
        "status": texture.get("status"),
        "source_vehicle_ids": sorted(owners),
        "runtime_ready": False,
    }
    for key in ("requested_filename", "source_role"):
        if key in texture:
            row[key] = texture[key]
    return row


def _selection(name: str, entries: dict[str, list[dict[str, Any]]]) -> dict[str, Any]:
    return apply_cmbs_archive_selection(resource_source(name, entries, {}))


def _selection_item(request: str, role: str, resolution: dict[str, Any]) -> dict[str, Any]:
    """Keep the logical request separate from the actual archive entry chosen.

    ``requested_filename`` is the logical native request (no ``[tag]`` text);
    ``source_filename`` is the physical entry the selector returned, when one
    was selected. The rest of the resolver result passes through untouched.
    """
    match = resolution.get("selected_source_match") or {}
    item = {"role": role, **resolution}
    item["requested_filename"] = request
    item["source_filename"] = (match.get("filename")
                               or resolution.get("resolved_filename") or request)
    return item


def _selection_summary(request: str, resolution: dict[str, Any]) -> dict[str, Any]:
    """Summarize one native resolution without promoting a default to a winner."""
    native = resolution.get("native_filename_selection") or {}
    match = resolution.get("selected_source_match") or {}
    return {
        "requested_filename": resolution.get("requested_filename", request),
        "resolved_filename": resolution.get("resolved_filename"),
        "request_kind": resolution.get("request_kind", "bitmap"),
        "selected_source_filename": match.get("filename"),
        "selected_archive_path": match.get("archive_path"),
        "selected_offset": match.get("offset"),
        "selected_size": match.get("size"),
        "status": resolution.get("status"),
        "archive_selection": resolution.get("archive_selection"),
        "used_default": native.get("used_default"),
        "reason": native.get("reason"),
        "candidate_keys": native.get("candidate_keys", []),
        "runtime_environment": native.get("runtime_environment", False),
    }


def _bitmap_candidates(material: str, entries: dict[str, list[dict[str, Any]]],
                       record_variant: Callable[[str], None], *,
                       selection_lookup: Callable[[str], dict[str, Any]] | None = None,
                       role_sink: Callable[[str, str], None] | None = None
                       ) -> tuple[list[dict[str, Any]], list[str]]:
    """FUN_006409A0: base else 'base 1' at index 0; then 'base 2',... .

    With ``selection_lookup`` every logical BMP request goes through the
    supplied native filename resolver and only its actually selected archive
    entry becomes a dependency. Without it the previous behavior is kept: exact
    filename candidates are collected without claiming a native winner.

    ``role_sink`` receives ``(request, role)`` for every probed request so a
    caller can keep the required index-0 requests apart from the optional
    numbered/companion probes in its own report.
    """
    def lookup(name: str, role: str) -> dict[str, Any]:
        record_variant(name)
        if role_sink is not None:
            role_sink(name, role)
        if selection_lookup is None:
            return _selection(name, entries)
        return selection_lookup(name)

    selected, missing = [], []
    base_request = material + ".bmp"
    base = lookup(base_request, "required_base_index_0")
    first_request = base_request
    first = base
    if not first.get("selected_source_match"):
        first_request = material + " 1.bmp"
        first = lookup(first_request, "required_base_index_0_alternative")
    if not first.get("selected_source_match"):
        missing.append(material + ".bmp OR " + material + " 1.bmp")
        return selected, missing
    selected.append(_selection_item(first_request, "native_index_0", first))
    index = 2
    while True:
        name = f"{material} {index}.bmp"
        candidate = lookup(name, "optional_numbered_candidate")
        if not candidate.get("selected_source_match"):
            break
        selected.append(_selection_item(name, "native_numbered_candidate", candidate))
        index += 1
    # Texture loading checks companions of each selected numbered/base candidate.
    for bitmap in list(selected):
        # Logical request stem, never the tagged name of the selected entry.
        stem = Path(bitmap["requested_filename"]).stem
        # Literal bytes, not Ghidra's underscore-normalized symbol names:
        # CMBS BA87E0/BA87EC; CMSF2 BA6240/BA6230.
        for suffix in ("_specular map", "_normal map"):
            name = stem + suffix + ".bmp"
            candidate = lookup(name, "optional_companion")
            if candidate.get("selected_source_match"):
                selected.append(_selection_item(name, "optional_companion", candidate))
    return selected, missing


def _build_sample_export(selection: dict[str, Any],
                         model_results: list[dict[str, Any]],
                         textures: dict[str, dict[str, Any]],
                         texture_owners: dict[str, set[int]],
                         unresolved: list[dict[str, Any]],
                         manifest_path: Path) -> dict[str, Any]:
    """Project the export onto each selected sample, item by item.

    Every model and texture row names the exact CMBS package entry its bytes
    came from, so a sample is auditable without trusting a bare token list.
    Unresolved rows stay explicit and are never folded into a resolved count;
    nothing here claims runtime availability.
    """
    samples: list[dict[str, Any]] = []
    for sample in selection["samples"]:
        owner = sample["owner"]
        owner_id = int(owner.rsplit(":", 1)[1])
        model_rows = [_sample_model_row(model) for model in model_results
                      if owner in (model.get("owners") or [])]
        texture_rows = [_sample_texture_row(texture, set(texture_owners.get(
                            texture["target_filename"].casefold(), set())))
                        for texture in textures.values()
                        if owner_id in texture_owners.get(texture["target_filename"].casefold(), set())]
        materialized = [row for row in model_rows
                        if row["status"] == "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED"]
        blocked = [{"source_filename": row["source_filename"], "status": row["status"],
                    "reason": row.get("reason")} for row in model_rows
                   if row["status"] != "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED"]
        sample_bindings = [row for row in unresolved if row.get("owner") == owner]
        # A materialized model can still carry an open material gap (required
        # index-0 miss, an unconvertible token kept byte-identical). Those gaps
        # are listed per model and never cleared by the export succeeding.
        degraded = [{"source_filename": row["source_filename"],
                     "missing_native_index_0": row["missing_native_index_0"],
                     "missing_material_rows": row["missing_material_rows"],
                     "material_gap_policy": row["material_gap_policy"],
                     "unresolved_materials": row["unresolved_materials"],
                     "preserved_material_tokens": row["preserved_material_tokens"]}
                    for row in materialized
                    if row["missing_native_index_0"] or row["unresolved_materials"]
                    or row["preserved_material_tokens"]]
        # The pack decision is the classified subset, not the presence of any
        # gap: source-absent materials are the source title's own state, while
        # a present-but-unselected name (or an uncounted one) stays blocking.
        tolerated_models = [row["source_filename"] for row in materialized
                            if row["material_gap_policy"]["source_absent"]]
        blocking_models = [row["source_filename"] for row in materialized
                           if row["material_gap_policy"]["blocking"]]
        # Declared non-model rows are split by what the manifest actually
        # proves. Only a required row the source package did not provide is a
        # gap; the same-stem guesses and the no-parser placeholders are source
        # notes about the manifest, not missing files and not completion gates.
        declared = sample["declared_other_dependencies"]
        proven_required = [row for row in declared if row["counts_toward_completion"]]
        speculative = [row for row in declared if row["candidate_class"] == "SPECULATIVE_TOKEN_CANDIDATE"]
        placeholders = [row for row in declared
                        if row["candidate_class"] == "UNPARSED_REFERENCE_PLACEHOLDER"]
        status = ("SAMPLE_MODEL_ROWS_ALL_MATERIALIZED_RUNTIME_UNVERIFIED"
                  if model_rows and not blocked else "SAMPLE_MODEL_ROWS_PARTIAL")
        if degraded:
            status += "__MATERIAL_GAPS_OPEN"
        if tolerated_models:
            status += "__SOURCE_ABSENT_MATERIAL_PRESERVED"
        if blocking_models:
            status += "__REQUIRED_MATERIAL_GAP_BLOCKING"
        if proven_required:
            status += "__PROVEN_REQUIRED_DEPENDENCY_UNRESOLVED"
        samples.append({
            **{key: value for key, value in sample.items() if key != "declared_models"},
            "declared_models": sample["declared_models"],
            "models": model_rows,
            "textures": texture_rows,
            "unresolved_model_bindings": sample_bindings,
            "model_count": len(model_rows),
            "materialized_model_count": len(materialized),
            "blocked_model_count": len(blocked),
            "blocked_models": blocked,
            "material_gap_model_count": len(degraded),
            "material_gap_models": degraded,
            "material_gap_policy": {
                "tolerated_model_count": len(tolerated_models),
                "blocking_model_count": len(blocking_models),
                "tolerated_models": tolerated_models,
                "blocking_models": blocking_models,
                "blocking": bool(blocking_models),
                "native_policy": NATIVE_MATERIAL_ABSENCE_POLICY["schema"],
                "runtime_ready": False,
                "scope": ("models whose required index-0 material is absent from the source "
                          "archives keep the gap and are not gate-able; only a present-but-"
                          "unselected or uncounted required name blocks"),
            },
            "texture_count": len(texture_rows),
            "texture_source_vehicle_ids": [owner_id],
            # Three separate facts, never one "open count":
            "proven_required_unresolved": proven_required,
            "speculative_unverified_candidates": speculative,
            "unparsed_reference_placeholders": placeholders,
            "declared_non_model_note": (
                "speculative_unverified_candidates are the manifest's own same-stem guesses "
                "(relation SAME_STEM_CANDIDATE_ONLY, required false, evidence UNKNOWN) and "
                "unparsed_reference_placeholders are kinds with no verified parser; neither is a "
                "missing file, a requirement or a completion gate. The material/bitmap references "
                "this export actually resolved come from the MDR material fields listed in "
                "models[].bitmap_dependency_count"),
            "status": status,
            "runtime_ready": False,
        })
    return {
        "schema": "aio.cmbs.vehicle-sample-export/v1",
        "source_manifest": str(manifest_path),
        "selection": {key: value for key, value in selection.items() if key != "samples"},
        "samples": samples,
        "sample_count": len(samples),
        "package_provenance_scope": (
            "archive, virtual path, exact offset and size of the CMBS package entry each exported "
            "file was copied from"),
        "unresolved_scope": (
            "model bindings, required index-0 bitmap requests and preserved material tokens stay "
            "listed per sample; each required material miss also carries the serialized component "
            "label, its triangle/vertex counts, its face-consumption and source-archive state, "
            "the target token written to an exported model, and the verified native absence class "
            "with its pack decision, so the gap is auditable at the component level; none of them "
            "is reported as materialized and no substitute file is written"),
        "native_material_absence_policy": NATIVE_MATERIAL_ABSENCE_POLICY,
        "runtime_ready": False,
        "host_rendering_verified": False,
        "scope": ("offline source-package export for the selected samples only; the same manifest, "
                  "TOC index and native selector serve a sample run and a full run"),
    }


BINDING_SCHEMA = "aio.cmbs.vehicle-model-token-bindings.v1"
BINDING_FILENAME = "vehicle_model_token_bindings.json"
MATERIALIZED_STATUS = "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED"

# The declaration an explicit primary-view silhouette pair must come from. The
# producer that builds the name-view union writes this document, so the pair is
# read, never derived from a stem spelling.
PRIMARY_VIEW_EXTENSION_SCHEMA = "aio.primary-model-view-extension.v2"


def _binding_file_state(output_dir: Path, target_path: Any,
                        expected_size: Any) -> dict[str, Any]:
    """Check one referenced export file without reading its bytes.

    The check is existence plus the exact size already recorded by the run that
    wrote the row. A file that is absent or a different size is reported as
    such; nothing is treated as present because the catalog says so.
    """
    if not isinstance(target_path, str) or not target_path:
        return {"file_present": False, "file_size": None, "size_matches_record": False}
    path = output_dir / target_path
    if not path.is_file():
        return {"file_present": False, "file_size": None, "size_matches_record": False}
    size = path.stat().st_size
    return {
        "file_present": True,
        "file_size": size,
        "size_matches_record": (expected_size is None
                                if not isinstance(expected_size, int)
                                else size == expected_size),
    }


def _binding_material_row(dependency: dict[str, Any], texture: dict[str, Any] | None,
                          output_dir: Path, owners: set[int]) -> dict[str, Any]:
    """One model material request and the exported bitmap that satisfies it.

    ``requested_filename`` is the logical native request and ``source_filename``
    the physical archive entry the selector returned; ``target_filename`` is
    the namespaced file the rewritten model asks for. A request without an
    exported texture row stays a row with ``file_present: false`` and no
    invented substitute.
    """
    request = dependency.get("requested_filename") or dependency.get("source_filename")
    target_name = PREFIX + str(request) if request else None
    row: dict[str, Any] = {
        "material": dependency.get("material"),
        "requested_filename": request,
        "role": dependency.get("role"),
        "selection_status": dependency.get("status"),
        "source_filename": dependency.get("source_filename"),
        "target_filename": target_name,
        "target_path": None,
        "source_package": _package_provenance(dependency.get("selected_source_match")),
        "source_vehicle_ids": sorted(owners),
    }
    if texture is not None:
        row["target_path"] = texture.get("target_path")
        row["size_bytes"] = texture.get("size_bytes")
        row["export_status"] = texture.get("status")
        row.update(_binding_file_state(output_dir, texture.get("target_path"),
                                       texture.get("size_bytes")))
        if "requested_filename" in texture:
            row["materialized_request"] = texture["requested_filename"]
        if "source_role" in texture:
            row["source_role"] = texture["source_role"]
    else:
        row["export_status"] = None
        row["file_present"] = False
        row["file_size"] = None
        row["size_matches_record"] = False
        row["detail"] = "no exported texture row for this bitmap request"
    return row


def build_vehicle_model_token_bindings(manifest: dict[str, Any],
                                       model_results: list[dict[str, Any]],
                                       textures: dict[str, dict[str, Any]],
                                       texture_owners: dict[str, set[int]],
                                       mapping: dict[str, Any],
                                       output_dir: Path,
                                       *,
                                       manifest_path: Path,
                                       unresolved: list[dict[str, Any]],
                                       tag_context: Path | None,
                                       native_tags: list[str] | None,
                                       sample_selection: dict[str, Any] | None,
                                       owner_coverage: list[dict[str, Any]]) -> dict[str, Any]:
    """Join each source vehicle's model token to its exported namespaced model.

    The input is this run's own selection: the manifest declares which model
    request each vehicle carries, and ``model_results`` / ``textures`` are the
    files this run actually exported. Nothing is copied from a hand-written
    vehicle table: the source token comes from ``vehicle_model_token_binding``
    (the row field, or the row the source initializes it from), the target token
    from the exported file name, and every material row from the parsed MDR
    field it belongs to.

    The document is the conversion and pack input for token identity:

    * ``token_index`` is keyed by the exact source token and names the target
      token, the file and every owner that carries the token, so a shared stem
      is visible instead of being attributed to one vehicle;
    * each ``vehicles[]`` row lists the base model, its LODs, the silhouette and
      every material bitmap with the export file that satisfies it;
    * ``consistency`` cross-checks the binding against ``source_target_mapping``
      and the files on disk, and reports (never hides) a reference that does
      not resolve.

    A vehicle whose model did not materialize stays ``BLOCKED`` with the exact
    export status; no token, file or owner is substituted for it.
    """
    entities = {str(entity.get("id")): entity for entity in manifest.get("entities", [])
                if isinstance(entity, dict) and entity.get("kind") == "vehicle"}
    token_owners = vehicle_model_token_owners(manifest)
    results_by_source = {str(row.get("source_filename")).casefold(): row
                         for row in model_results if isinstance(row.get("source_filename"), str)}
    rows_by_target = {str(row.get("target_filename")): row for row in mapping.get("models", [])
                      if isinstance(row.get("target_filename"), str)}
    mapping_textures = {str(row.get("target_filename")): row
                        for row in mapping.get("textures", [])
                        if isinstance(row.get("target_filename"), str)}
    coverage_by_owner = {str(row.get("owner")): row for row in owner_coverage}
    unresolved_by_source: dict[str, list[dict[str, Any]]] = {}
    for row in unresolved:
        name = row.get("filename")
        if isinstance(name, str):
            unresolved_by_source.setdefault(name.casefold(), []).append(row)
    declared_owners = sorted({str(item.get("owner")) for item in manifest.get("asset_dependencies", [])
                              if item.get("kind") in ("model", "model_lod") and item.get("owner")},
                             key=lambda owner: int(owner.rsplit(":", 1)[1]))

    referenced_models: set[str] = set()
    referenced_textures: set[str] = set()
    token_index: dict[str, dict[str, Any]] = {}
    token_conflicts: list[dict[str, Any]] = []
    vehicles: list[dict[str, Any]] = []
    missing_files: list[dict[str, Any]] = []
    size_mismatches: list[dict[str, Any]] = []
    stem_disagreements: list[dict[str, Any]] = []
    counts = Counter()

    def note_model(owner: str, block: dict[str, Any]) -> None:
        target = block.get("target_filename")
        if not isinstance(target, str):
            return
        referenced_models.add(target)
        if not block.get("file_present"):
            missing_files.append({"owner": owner, "kind": block.get("role"),
                                  "target_filename": target,
                                  "target_path": block.get("target_path")})
        elif block.get("size_matches_record") is False:
            size_mismatches.append({"owner": owner, "kind": block.get("role"),
                                    "target_filename": target,
                                    "target_path": block.get("target_path"),
                                    "recorded_size": block.get("target_size"),
                                    "actual_size": block.get("file_size")})

    def model_block(dep: dict[str, Any], role: str, runtime_lod_index: int | None,
                    owner: str, owner_id: int) -> dict[str, Any]:
        name = dep.get("source_filename")
        result = results_by_source.get(str(name).casefold()) if isinstance(name, str) else None
        block: dict[str, Any] = {
            "role": role,
            "runtime_lod_index": runtime_lod_index,
            "source_filename": name,
            "declared_logical_token": dep.get("logical_token"),
            "manifest_status": dep.get("status"),
            "manifest_evidence": dep.get("evidence"),
            "manifest_required": dep.get("required"),
            "export_status": None,
            "target_token": None,
            "target_filename": None,
            "target_path": None,
            "file_present": False,
            "file_size": None,
            "size_matches_record": False,
        }
        if result is None:
            block["status"] = "NO_EXPORT_ROW"
            block["detail_rows"] = unresolved_by_source.get(
                str(name).casefold() if isinstance(name, str) else "", [])
            return block
        block["export_status"] = result.get("status")
        block["status"] = result.get("status")
        if result.get("reason"):
            block["reason"] = result["reason"]
        target_path = result.get("target_path")
        if result.get("status") == MATERIALIZED_STATUS and isinstance(target_path, str):
            block["target_token"] = Path(target_path).stem
            block["target_filename"] = Path(target_path).name
            block["target_path"] = target_path
            block["target_size"] = result.get("target_size")
            block.update(_binding_file_state(output_dir, target_path, result.get("target_size")))
            block["source_package"] = _package_provenance(result.get("source_entry"))
            block["source_size"] = result.get("source_size")
            block["string_mapping_count"] = len(result.get("string_mappings") or [])
            block["native_rigid_parse_complete"] = bool(result.get("native_rigid_parse_complete"))
            block["material_context"] = result.get("material_context")
            # LOD models parse their own material fields, so their bitmaps are
            # part of the same vehicle's dependency closure and are collected
            # here rather than from the base model only. The rows are aggregated
            # once at the vehicle level, so the block keeps them under a
            # private key instead of publishing a second copy.
            block["_closure"] = _binding_material_closure(
                owner, owner_id, result, textures, texture_owners, output_dir,
                role, runtime_lod_index, referenced_textures, missing_files,
                size_mismatches)
            block["material_dependency_count"] = len(block["_closure"]["material_dependencies"])
            block["source_absent_material_gap_count"] = len(
                block["_closure"]["source_absent_material_gaps"])
            block["blocking_material_gap_count"] = len(
                block["_closure"]["blocking_material_gaps"])
            block["preserved_material_token_count"] = len(
                block["_closure"]["preserved_material_tokens"])
        return block

    for owner in declared_owners:
        entity = entities.get(owner) or {}
        token = vehicle_model_token_binding(manifest, entity)
        owner_id = int(owner.rsplit(":", 1)[1])
        deps = [item for item in manifest.get("asset_dependencies", [])
                if item.get("owner") == owner
                and item.get("kind") in ("model", "model_lod")]
        base_dep = next((item for item in deps if item.get("kind") == "model"), None)
        lod_deps = sorted((item for item in deps if item.get("kind") == "model_lod"),
                          key=lambda item: (item.get("runtime_lod_index") is None,
                                            item.get("runtime_lod_index") or 0,
                                            str(item.get("source_filename"))))
        effective_token = token["effective_token"]
        blockers: list[dict[str, Any]] = []
        if not effective_token:
            blockers.append({
                "code": "SOURCE_MODEL_TOKEN_ABSENT",
                "blocks": ["conversion"],
                "detail": f"{token['mechanism']}: the source row carries no model token and no "
                          "initialization source is recorded; no alias is invented",
            })
        if base_dep is None:
            blockers.append({
                "code": "MODEL_DEPENDENCY_MISSING",
                "blocks": ["conversion", "pack"],
                "detail": "the manifest declares no base model row for this vehicle",
            })
        base = (model_block(base_dep, "base", None, owner, owner_id)
                if base_dep else None)
        lods = [model_block(dep, "lod", dep.get("runtime_lod_index"), owner, owner_id)
                for dep in lod_deps]
        capsule: dict[str, Any] = {
            "owner": owner,
            "source_vehicle_id": owner_id,
            "display_name": entity.get("display_name"),
            "source_model_token": effective_token,
            "token": token,
            "shared_token_owners": [other for other in token_owners.get(effective_token or "", [])
                                    if other != owner],
            "declared_model_rows": [
                {"kind": dep.get("kind"),
                 "source_filename": dep.get("source_filename"),
                 "runtime_lod_index": dep.get("runtime_lod_index"),
                 "manifest_status": dep.get("status"),
                 "manifest_evidence": dep.get("evidence"),
                 "required": dep.get("required")}
                for dep in deps],
            "model": base,
            "lod_models": lods,
            "lod_indexes_not_declared": [],
            "silhouette": None,
            "material_dependencies": [],
            "source_absent_material_gaps": [],
            "blocking_material_gaps": [],
            "preserved_material_tokens": [],
            "unresolved_material_tokens": [],
            "model_binding_status": None,
            "pack_input": {"models": [], "textures": []},
            "blockers": blockers,
            "status": None,
            "runtime_ready": False,
        }
        if base is not None:
            note_model(owner, base)
            if base["status"] != MATERIALIZED_STATUS:
                blockers.append({
                    "code": "MODEL_NOT_MATERIALIZED",
                    "blocks": ["conversion", "pack"],
                    "detail": f"{base.get('source_filename')} export status is "
                              f"{base.get('status')!r}",
                })
            elif not base.get("file_present"):
                blockers.append({
                    "code": "MODEL_FILE_MISSING",
                    "blocks": ["conversion", "pack"],
                    "detail": f"{base.get('target_path')} is mapped but absent from the export",
                })
            elif base.get("size_matches_record") is False:
                blockers.append({
                    "code": "MODEL_FILE_SIZE_MISMATCH",
                    "blocks": ["pack"],
                    "detail": f"{base.get('target_filename')} is {base.get('file_size')} bytes, "
                              f"the run recorded {base.get('target_size')}",
                })
            stem = Path(str(base.get("source_filename") or "")).stem
            if effective_token and stem and stem != effective_token:
                stem_disagreements.append({
                    "owner": owner,
                    "source_model_token": effective_token,
                    "source_filename_stem": stem,
                })
                blockers.append({
                    "code": "SOURCE_TOKEN_MODEL_STEM_MISMATCH",
                    "blocks": ["conversion"],
                    "detail": f"the declared model {base.get('source_filename')!r} does not share "
                              f"the source row token {effective_token!r}",
                })
            if base.get("target_filename"):
                capsule["pack_input"]["models"].append(base["target_filename"])
            for block in [base] + lods:
                if not block or not block.get("target_filename"):
                    continue
                closure = block.pop("_closure", None) or {}
                for key in ("material_dependencies", "source_absent_material_gaps",
                            "blocking_material_gaps", "preserved_material_tokens",
                            "unresolved_material_tokens"):
                    capsule[key].extend(closure.get(key) or [])
                capsule["pack_input"]["textures"].extend(
                    material["target_filename"] for material in
                    (closure.get("material_dependencies") or [])
                    if material.get("target_filename"))
            blocking_gaps = capsule["blocking_material_gaps"]
            if blocking_gaps:
                # The gap is a required index-0 request that produced no
                # dependency row, so the pack's own dependency-status check
                # never sees it; the conversion/export input is what decides.
                blockers.append({
                    "code": "REQUIRED_MATERIAL_GAP_BLOCKING",
                    "blocks": ["conversion"],
                    "detail": f"{len(blocking_gaps)} required index-0 material gap(s) the source "
                              "does provide but this export did not select: "
                              f"{[gap['material'] for gap in blocking_gaps]}",
                })
            capsule["silhouette"] = _binding_silhouette(
                output_dir, results_by_source.get(str(base.get("source_filename") or "").casefold())
                or {}, base, owner, referenced_textures, missing_files, size_mismatches)
            row = results_by_source.get(str(base.get("source_filename") or "").casefold())
            if row is not None and base.get("target_token"):
                capsule["material_context"] = row.get("material_context")
                row["token_binding"] = {
                    "source_model_token": effective_token,
                    "row_token": token["row_token"],
                    "effective_token_source": token["effective_token_source"],
                    "target_token": base.get("target_token"),
                    "target_filename": base.get("target_filename"),
                    "target_path": base.get("target_path"),
                    "role": "base",
                }
            if base.get("target_token") and isinstance(effective_token, str) and effective_token:
                entry = token_index.setdefault(effective_token, {
                    "target_token": base["target_token"],
                    "target_filename": base.get("target_filename"),
                    "target_path": base.get("target_path"),
                    "source_vehicle_ids": [],
                    "display_names": [],
                    "runtime_lod_indexes_bound": [],
                })
                if (entry["target_token"] != base["target_token"]
                        or entry["target_filename"] != base.get("target_filename")):
                    token_conflicts.append({
                        "source_model_token": effective_token,
                        "owner": owner,
                        "existing": {"target_token": entry["target_token"],
                                     "target_filename": entry["target_filename"]},
                        "incoming": {"target_token": base["target_token"],
                                     "target_filename": base.get("target_filename")},
                    })
                else:
                    if owner_id not in entry["source_vehicle_ids"]:
                        entry["source_vehicle_ids"].append(owner_id)
                    if entity.get("display_name") and \
                            entity["display_name"] not in entry["display_names"]:
                        entry["display_names"].append(entity["display_name"])
        for lod in lods:
            note_model(owner, lod)
            if lod.get("target_filename"):
                capsule["pack_input"]["models"].append(lod["target_filename"])
            index = lod.get("runtime_lod_index")
            row = results_by_source.get(str(lod.get("source_filename") or "").casefold())
            if row is not None and lod.get("target_token"):
                row["token_binding"] = {
                    "source_model_token": effective_token,
                    "row_token": token["row_token"],
                    "effective_token_source": token["effective_token_source"],
                    "target_token": lod["target_token"],
                    "target_filename": lod["target_filename"],
                    "target_path": lod["target_path"],
                    "role": "lod",
                    "runtime_lod_index": index,
                    "source_filename_stem": Path(str(lod["source_filename"])).stem,
                }
            if lod.get("status") != MATERIALIZED_STATUS:
                # LOD rows are declared optional in the manifest; an absent one
                # is published, and only a manifest-required row blocks.
                if lod.get("manifest_required") is True:
                    blockers.append({
                        "code": "LOD_NOT_MATERIALIZED",
                        "blocks": ["conversion", "pack"],
                        "detail": f"{lod.get('source_filename')} is required by the manifest but "
                                  f"its export status is {lod.get('status')!r}",
                    })
                continue
            if isinstance(effective_token, str) and effective_token:
                entry = token_index.get(effective_token)
                if entry is not None and index is not None:
                    entry["runtime_lod_indexes_bound"].append(index)
        declared_indexes = {lod.get("runtime_lod_index") for lod in lods
                            if isinstance(lod.get("runtime_lod_index"), int)}
        widest = max([4] + [index for index in declared_indexes
                            if isinstance(index, int) and index > 0])
        for index in range(1, widest + 1):
            if index in declared_indexes:
                continue
            capsule["lod_indexes_not_declared"].append({
                "runtime_lod_index": index,
                "status": "NOT_DECLARED_IN_MANIFEST",
                "detail": ("the manifest declares no LOD request for this index; its presence in "
                           "the source package is not asserted and its absence is not asserted"),
        })
        if capsule["silhouette"] and capsule["silhouette"].get("target_filename") and \
                capsule["silhouette"].get("file_present"):
            capsule["pack_input"]["textures"].append(capsule["silhouette"]["target_filename"])
        for block in [base] + lods:
            if block:
                block.pop("_closure", None)
        capsule["pack_input"]["models"] = sorted(set(capsule["pack_input"]["models"]))
        capsule["pack_input"]["textures"] = sorted(set(capsule["pack_input"]["textures"]))
        capsule["model_binding_status"] = ("EXPORTED_AND_REFERENCED"
                                           if base is not None
                                           and base.get("status") == MATERIALIZED_STATUS
                                           else "NOT_EXPORTED")
        capsule["status"] = ("BOUND" if not blockers and base is not None
                             and base.get("status") == MATERIALIZED_STATUS
                             else "BLOCKED")
        counts[capsule["status"]] += 1
        for key, count_key in (("source_absent_material_gaps", "source_absent_material_gaps"),
                               ("blocking_material_gaps", "blocking_material_gaps")):
            counts[count_key] += len(capsule[key])
        counts["preserved_material_tokens"] += len(capsule["preserved_material_tokens"])
        coverage = coverage_by_owner.get(owner)
        if coverage is not None:
            coverage.update({
                "source_model_token": effective_token,
                "row_token": token["row_token"],
                "token_mechanism": token["mechanism"],
                "target_model_token": (base or {}).get("target_token"),
                "target_model_filename": (base or {}).get("target_filename"),
                "binding_status": capsule["status"],
                "binding_blocker_codes": [blocker["code"] for blocker in blockers],
            })
        vehicles.append(capsule)

    for entry in token_index.values():
        entry["source_vehicle_ids"] = sorted(entry["source_vehicle_ids"])
        entry["runtime_lod_indexes_bound"] = sorted(set(entry["runtime_lod_indexes_bound"]))
    mapping_models_without_binding = sorted(
        target for target in rows_by_target if target not in referenced_models)
    mapping_textures_without_binding = sorted(
        ({"target_filename": target,
          "source_role": (mapping_textures.get(target) or {}).get("source_role"),
          "source_vehicle_ids": (mapping_textures.get(target) or {}).get("source_vehicle_ids")}
         for target in mapping_textures if target not in referenced_textures),
        key=lambda row: row["target_filename"])
    unbound_textures = [row for row in mapping_textures_without_binding
                        if row["source_role"] != "tagged_variant_candidate"]
    for row in missing_files:
        if row.get("target_filename"):
            counts["missing_referenced_files"] += 1
    for row in size_mismatches:
        counts["size_mismatch_files"] += 1
    summary = {
        "declared_vehicle_count": len(vehicles),
        "bound_vehicle_count": counts["BOUND"],
        "blocked_vehicle_count": counts["BLOCKED"],
        "blocked_vehicle_ids": [row["source_vehicle_id"] for row in vehicles
                                if row.get("status") != "BOUND"],
        "bound_model_file_count": len([row for row in vehicles
                                       if (row.get("model") or {}).get("file_present")]),
        "bound_lod_file_count": sum(1 for row in vehicles for lod in row["lod_models"]
                                    if lod.get("file_present")),
        "bound_texture_file_count": len(referenced_textures),
        "lod_indexes_not_declared": sum(len(row["lod_indexes_not_declared"])
                                        for row in vehicles),
        "silhouette_materialized_count": sum(1 for row in vehicles
                                             if (row.get("silhouette") or {}).get("file_present")),
        "silhouette_unresolved_count": sum(
            1 for row in vehicles
            if row.get("silhouette")
            and row["silhouette"].get("status") != MATERIALIZED_STATUS),
        "source_absent_material_gap_count": counts["source_absent_material_gaps"],
        "blocking_material_gap_count": counts["blocking_material_gaps"],
        "preserved_material_token_count": counts["preserved_material_tokens"],
        "token_index_entries": len(token_index),
        "source_shared_token_count": sum(1 for owners in token_owners.values()
                                         if len(owners) > 1),
        "selected_shared_token_count": sum(1 for row in vehicles
                                           if row.get("shared_token_owners")),
        "missing_referenced_file_count": counts["missing_referenced_files"],
        "size_mismatch_file_count": counts["size_mismatch_files"],
        "token_target_conflict_count": len(token_conflicts),
        "mapping_model_rows_without_binding": len(mapping_models_without_binding),
        "unbound_texture_count": len(unbound_textures),
        "tagged_variant_texture_count": (len(mapping_textures_without_binding)
                                         - len(unbound_textures)),
        "gate": ("BOUND" if not counts["BLOCKED"] and not token_conflicts
                 and not missing_files and not size_mismatches
                 and not mapping_models_without_binding and not unbound_textures
                 else "BLOCKED"),
    }
    return {
        "schema": BINDING_SCHEMA,
        "source_manifest": str(manifest_path),
        "source_export_dir": str(output_dir),
        "selection": {
            "sample_selection": (None if sample_selection is None
                                 else sample_selection.get("resolved_owner_ids")),
            "tag_context": str(tag_context) if tag_context is not None else None,
            "active_tags": list(native_tags or []) if tag_context is not None else None,
            "scope": ("the same manifest selection, TOC index and native selector the export run "
                      "used; a non-native run records no tag winner and no active tag snapshot"),
        },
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
            "silhouette_derivation": "'silhouette ' + <target token> + '.bmp'",
            "shared_token_owners_scope": ("vehicles[].shared_token_owners and "
                                          "token_index[].source_vehicle_ids name every source "
                                          "vehicle that carries the token, which can include "
                                          "vehicles outside this run's selection"),
            "namespace": {"model_prefix": PREFIX, "texture_prefix": PREFIX,
                          "lookup": "exact source token; case-fold only if the consumer requires it"},
        },
        "token_index": token_index,
        "vehicles": vehicles,
        "summary": summary,
        "consistency": {
            "mapping_model_rows": len(rows_by_target),
            "mapping_texture_rows": len(mapping_textures),
            "referenced_model_files": len(referenced_models),
            "referenced_texture_files": len(referenced_textures),
            "mapping_models_without_binding": mapping_models_without_binding,
            "mapping_textures_without_binding": mapping_textures_without_binding,
            "missing_files": missing_files,
            "size_mismatches": size_mismatches,
            "token_target_conflicts": token_conflicts,
            "source_token_model_stem_disagreements": stem_disagreements,
            "scope": ("existence and size of every referenced export file, gathered from this "
                      "run's own output directory; mapping rows without a binding stay listed "
                      "instead of being treated as unused"),
        },
        "pack_input": {
            "mapping": "source_target_mapping.json",
            "catalog": "vehicle_assets.json",
            "bindings": BINDING_FILENAME,
            "model_archive": "z_aio_cmbs_vehicles_models.brz",
            "texture_archive": "z_aio_cmbs_vehicles_textures.brz",
            "selection_rule": ("pack_builder._select_closure_vehicle_assets selects a declared "
                               "subset by models[].source_vehicle_ids and a texture by the "
                               "selected models' bitmap dependency source_filename, then by "
                               "ownership; the binding's pack_input lists exactly the files those "
                               "two rules require"),
        },
        "scope": ("offline source-package token join for the vehicles this run selected; it names "
                  "the exported bytes, the material dependency set and the source package entry "
                  "each file came from. It is not a runtime identity, not host rendering and not "
                  "an installation claim"),
        "runtime_ready": False,
    }


def _binding_material_closure(owner: str, owner_id: int, model: dict[str, Any],
                              textures: dict[str, dict[str, Any]],
                              texture_owners: dict[str, set[int]],
                              output_dir: Path, model_role: str,
                              runtime_lod_index: int | None,
                              referenced_textures: set[str],
                              missing_files: list[dict[str, Any]],
                              size_mismatches: list[dict[str, Any]]) -> dict[str, Any]:
    """Project one exported model's bitmap requests into binding rows.

    The rows come from the same parsed material fields the export used, so a
    material that the source requests but this run did not select stays a
    published gap instead of vanishing. Texture ownership is aggregated by the
    logical target name, which is also the name the rewritten model refers to.
    Each row is stamped with the model role and LOD index it came from, because
    a LOD parses its own material fields and can reference bitmaps the base
    model does not.
    """
    materials = []
    for dependency in model.get("bitmap_dependencies") or []:
        request = dependency.get("requested_filename") or dependency.get("source_filename")
        target_name = PREFIX + str(request) if request else None
        key = target_name.casefold() if isinstance(target_name, str) else None
        owners = set(texture_owners.get(key, set())) if key else set()
        owners.add(owner_id)
        material = _binding_material_row(dependency, textures.get(key) if key else None,
                                         output_dir, owners)
        material["model_role"] = model_role
        material["runtime_lod_index"] = runtime_lod_index
        if isinstance(material.get("target_filename"), str):
            referenced_textures.add(material["target_filename"])
        if isinstance(target_name, str):
            if not material.get("file_present"):
                missing_files.append({"owner": owner, "kind": "texture",
                                      "target_filename": material["target_filename"],
                                      "target_path": material.get("target_path")})
            elif material.get("size_matches_record") is False:
                size_mismatches.append({"owner": owner, "kind": "texture",
                                        "target_filename": material["target_filename"],
                                        "target_path": material.get("target_path"),
                                        "recorded_size": material.get("size_bytes"),
                                        "actual_size": material.get("file_size")})
        materials.append(material)
    materialized = model.get("status") == MATERIALIZED_STATUS
    gaps = []
    for gap in model.get("missing_material_rows") or []:
        row = _material_gap_row(gap, materialized=materialized)
        row["model_role"] = model_role
        row["runtime_lod_index"] = runtime_lod_index
        gaps.append(row)
    tolerated = [gap for gap in gaps if not gap.get("pack_blocking")]
    blocking = [gap for gap in gaps if gap.get("pack_blocking")]
    preserved = [{**{key: item.get(key) for key in
                     ("field_path", "source_value", "reason", "source_bytes_offset",
                      "source_byte_length", "target_status")},
                  "model_role": model_role, "runtime_lod_index": runtime_lod_index}
                 for item in model.get("preserved_material_tokens") or []]
    unresolved = [{**{key: item.get(key) for key in
                      ("material", "reason", "quote_prefixed", "exact_toc_name_matches")},
                   "model_role": model_role, "runtime_lod_index": runtime_lod_index}
                  for item in model.get("unresolved_materials") or []]
    return {
        "material_dependencies": materials,
        "source_absent_material_gaps": tolerated,
        "blocking_material_gaps": blocking,
        "preserved_material_tokens": preserved,
        "unresolved_material_tokens": unresolved,
        "material_gap_policy": (model.get("material_gap_policy")
                                or model_material_gap_policy(model)),
    }


def _binding_silhouette(output_dir: Path, model: dict[str, Any],
                        base: dict[str, Any] | None, owner: str,
                        referenced_textures: set[str],
                        missing_files: list[dict[str, Any]],
                        size_mismatches: list[dict[str, Any]]) -> dict[str, Any] | None:
    """Project the host's 2D silhouette request for one base model.

    The host asks for ``"silhouette " + row token`` and the loader appends
    ``.bmp``, so the file is named from the namespaced target token. A source
    that does not provide the image keeps the exact TOC counts the export
    recorded; its absence is never turned into a substitute file.
    """
    if base is None or not base.get("target_token"):
        return None
    asset = model.get("silhouette_asset") or {}
    target_name = (asset.get("target_filename")
                   or SILHOUETTE_REQUEST_PREFIX + base["target_token"] + ".bmp")
    row: dict[str, Any] = {
        "request": (asset.get("source_request")
                    or SILHOUETTE_REQUEST_PREFIX
                    + Path(str(base.get("source_filename") or "")).stem + ".bmp"),
        "target_filename": target_name,
        "target_path": asset.get("target_path"),
        "status": asset.get("status") or "NOT_REQUESTED",
        "exact_toc_name_matches": asset.get("exact_toc_name_matches"),
        "source_package": asset.get("source_package"),
        "size_bytes": asset.get("size_bytes"),
        "file_present": False,
        "file_size": None,
        "size_matches_record": False,
    }
    if asset.get("status") == MATERIALIZED_STATUS and asset.get("target_path"):
        row.update(_binding_file_state(output_dir, asset["target_path"],
                                       asset.get("size_bytes")))
        referenced_textures.add(target_name)
        if not row["file_present"]:
            missing_files.append({"owner": owner, "kind": "silhouette",
                                  "target_filename": target_name,
                                  "target_path": asset.get("target_path")})
        elif row["size_matches_record"] is False:
            size_mismatches.append({"owner": owner, "kind": "silhouette",
                                    "target_filename": target_name,
                                    "target_path": asset.get("target_path"),
                                    "recorded_size": asset.get("size_bytes"),
                                    "actual_size": row["file_size"]})
    return row


def materialize(manifest_path: Path, output_dir: Path, force: bool = False, *,
                tag_context: Path | None = None,
                vehicles: list[str] | None = None,
                view_silhouette_extension: Path | None = None,
                material_compatibility: Path | None = None,
                host_native_root: Path | None = None) -> dict[str, Any]:
    """Materialize vehicle models and bitmap bindings.

    ``material_compatibility`` names the explicit source-material compatibility
    document for this source title. When omitted, a sibling of the source
    manifest named ``cmbs_vehicle_material_compatibility.json`` is used when it
    exists; a sidecar-less manifest copy falls back to the same repository
    document under ``aio/db/derived/resource_manifests``. An absent document
    means no compatibility binding is applied. A listed material resolves to
    the real source texture stem in the
    document and both the MDR rewrite and the selected texture use that same
    namespaced target. No unlisted name is guessed, quote-stripped or folded.

    ``host_native_root`` names the directory that holds the host ``*.brz``
    archives (the install ``Data`` directory). It is used only by compatibility
    rows that declare their own ``source_texture_identity``; a row without one
    keeps the original source-title resolution. When omitted the tool-relative
    install layout is used, so no drive letter or isolated output tree becomes a
    material source.

    ``tag_context`` selects real tagged BMP variants for every logical bitmap
    request. An explicit JSON array, including ``[]``, is a known tag snapshot
    and stays on the native path; only an absent ``tag_context`` keeps the
    previous collect-all-candidates behavior.

    ``vehicles`` narrows the run to caller-named samples (owner id, source id,
    source token or display name). The manifest, archive index and selector are
    unchanged, only the declared rows are restricted, so a two-sample run walks
    exactly the same path as the full batch. An unresolved or ambiguous
    selector refuses the run before any file is written, and the per-item
    package provenance is published in ``sample_export.json``.

    ``view_silhouette_extension`` adds the primary-model-view silhouettes: the
    document's own ``source_stem``/``target_stem`` pairs are fed to the same
    collector the vehicle rows use, so a weapon detail view gets the
    ``silhouette <stem>.bmp`` entry the host's getter asks for. The pair is
    read from the declaration, never derived from a stem spelling; a pair whose
    source entry cannot be selected is recorded unresolved and no host image is
    substituted. Vehicle rows and their silhouettes are unaffected.

    Besides the model and texture files, the run writes
    ``vehicle_model_token_bindings.json`` and embeds its compact token index in
    ``vehicle_assets.json`` and ``source_target_mapping.json`` under
    ``vehicle_model_token_bindings``. The per-model catalog rows gain
    ``token_binding`` and the owner coverage rows gain the source token, target
    token and binding status, so the row conversion and the pack read one
    identity instead of re-deriving it from a file name.
    """
    manifest = read_json(manifest_path)
    if manifest.get("schema") != "cmx2-aio-resource-manifest/v1" or manifest.get("source_title") != "CMBS":
        raise ValueError("expected the native-source CMBS resource manifest")
    if output_dir.exists() and not force:
        raise ValueError(f"choose a new isolated output directory (or use --force): {output_dir}")
    compatibility_path = (material_compatibility if material_compatibility is not None
                          else _default_vehicle_material_compatibility_path(manifest_path))
    material_compatibility_bindings = (
        load_vehicle_material_compatibility(compatibility_path, manifest["source_title"])
        if compatibility_path is not None else {})
    host_data_root = _host_native_data_root(host_native_root)
    host_archive_cache: dict[str, dict[str, Any]] = {}
    host_texture_cache: dict[tuple[str, str, str], dict[str, Any]] = {}
    # Sample selection narrows the declared rows, not the archive set: the same
    # manifest, the same TOC index and the same native selector serve one sample
    # and the whole batch, so a two-sample run cannot diverge from a full run.
    sample_selection = None
    if vehicles:
        sample_selection = resolve_vehicle_samples(manifest, vehicles)
        if sample_selection["status"] != "RESOLVED":
            raise ValueError(
                "vehicle sample selection did not resolve exactly; nothing was exported: "
                + json.dumps({key: sample_selection[key]
                              for key in ("unmatched", "ambiguous")}, ensure_ascii=False))
        manifest = filter_manifest_for_samples(manifest, sample_selection["resolved_owner_ids"])
    # The manifest already selects models. Re-index its source archive set for
    # bitmap lookup and recheck each model against the actual TOC before reading.
    # The same parse also seeds the exact-read TOC cache, so no archive table is
    # parsed twice and no second copy of it is kept.
    entries: dict[str, list[dict[str, Any]]] = {}
    toc_cache: dict[str, list[dict[str, Any]]] = {}
    for archive_info in manifest.get("archives_indexed", []):
        archive = index_archive(Path(archive_info["archive_path"]))
        toc_cache[str(Path(archive["archive_path"]).resolve()).casefold()] = toc_entries_from_index(archive)
        for entry in archive["entries"]:
            entries.setdefault(entry["filename"].casefold(), []).append({
                **entry, "archive": archive["archive"], "archive_path": archive["archive_path"],
                "archive_version": archive["format_version"]})
    if not entries:
        raise ValueError("source archive set is empty")
    available_entries = [entry for matches in entries.values() for entry in matches]
    native_mode = tag_context is not None
    native_tags = load_tag_context(tag_context) if native_mode else None
    selection_catalog: dict[str, dict[str, Any]] = {}
    # Native probe role per logical request, reset for every model: the required
    # index-0 request uses a different native branch than the optional
    # numbered/companion probes, and only the former can block an export.
    model_request_roles: dict[str, str] = {}

    def record_request_role(request: str, role: str) -> None:
        model_request_roles.setdefault(request, role)

    if native_mode:

        def native_lookup(request: str) -> dict[str, Any]:
            """Resolve one logical request in the explicit tag context.

            The same exact request string in the same context always yields the
            same selection, so the catalog doubles as a cache; there is no
            case folding of the native key. A resolver refusal stays a
            diagnosable unresolved request; it never falls back to case-folded
            candidate collection. Model (.mdr) and bitmap (.bmp) requests share
            this one selector, as the native loader does.
            """
            cached = selection_catalog.get(request)
            if cached is not None:
                return cached
            try:
                resolution = resolve_native_asset_variant(request, available_entries, native_tags)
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

    models: dict[str, dict[str, Any]] = {}
    unresolved = []

    def unresolved_binding(item: dict[str, Any], status: str, detail: str) -> dict[str, Any]:
        """Keep the manifest's own diagnosis so each owner stays traceable."""
        name = item.get("source_filename")
        row = {"owner": item.get("owner"), "status": status, "filename": name,
               "required": item.get("required"), "logical_token": item.get("logical_token"),
               "manifest_status": item.get("status"),
               "manifest_evidence": item.get("evidence"),
               "target_path": item.get("target_path"), "detail": detail}
        if isinstance(name, str) and name:
            row["exact_toc_name_matches"] = len(entries.get(name.casefold(), []))
        return row

    for item in manifest.get("asset_dependencies", []):
        if item.get("kind") not in ("model", "model_lod"):
            continue
        name = item.get("source_filename")
        if not name or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ -]*\.mdr", name):
            unresolved.append(unresolved_binding(
                item, "MODEL_FILENAME_UNRESOLVED",
                "manifest model dependency carries no usable .mdr source_filename"))
            continue
        # A model request is a registry-key request of the same native loader
        # (FUN_00696640 over the this+0x94 .mdr keys), so it follows the same
        # selector as a bitmap request when an explicit tag context is supplied.
        current = native_lookup(name) if native_mode else _selection(name, entries)
        match = current.get("selected_source_match")
        if not match:
            unresolved.append(unresolved_binding(
                item, "MODEL_ARCHIVE_SELECTION_UNRESOLVED",
                "exact manifest filename has no source archive entry; no substitution attempted"))
            continue
        key = name.casefold()
        model = models.setdefault(key, {"source_filename": name, "source_entry": match, "owners": []})
        if native_mode:
            # The catalog mixes model and bitmap requests; label each entry so
            # a report never reads a .mdr selection as a bitmap selection.
            current["request_kind"] = "model"
            model["native_model_selection"] = _model_native_selection(current)
        if item.get("kind") == "model":
            # Only the base model names a vehicle image; a -lod-<n> entry is a
            # separate manifest row and has no silhouette of its own.
            model["base"] = True
        if item.get("owner") not in model["owners"]:
            model["owners"].append(item.get("owner"))

    output_dir.mkdir(parents=True, exist_ok=True)
    model_results, textures = [], {}
    variant_catalog: dict[str, dict[str, Any]] = {}

    def collect_bitmap(request_name: str, selected: dict[str, Any]) -> dict[str, Any]:
        # The MDR material prefix references the logical request name, so the
        # target is PREFIX+request even when the selected archive entry is a
        # tagged variant with a different filename.
        target_name = PREFIX + request_name
        key = target_name.casefold()
        if key in textures:
            # The target key is case-folded for the filesystem, but a native
            # request key is not: two different actual entries must never be
            # silently merged into one Windows file.
            existing = textures[key]["source_entry"]
            identity = ("archive_path", "offset", "size", "virtual_path", "filename")
            if any(existing.get(field) != selected.get(field) for field in identity):
                raise TextureTargetCollision(
                    "texture target collision for "
                    f"{target_name!r}: {existing.get('archive_path')}::{existing.get('virtual_path')} "
                    f"offset {existing.get('offset')} vs {selected.get('archive_path')}::"
                    f"{selected.get('virtual_path')} offset {selected.get('offset')}")
            return textures[key]
        relative = "textures/" + target_name
        texture_target = output_dir / relative
        texture_target.parent.mkdir(parents=True, exist_ok=True)
        # Bounded copy: the texture never becomes resident, and the TOC check
        # inside the copy is the same unique-entry check exact_entry_bytes uses.
        size_bytes = copy_entry_to(selected, texture_target, toc_cache)
        row = {"source_filename": str(selected.get("filename", "")), "source_entry": selected,
            "target_filename": target_name, "target_path": relative, "size_bytes": size_bytes,
            "status": "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED"}
        if native_mode:
            row["requested_filename"] = request_name
            row["native_tag_context"] = list(native_tags or [])
        textures[key] = row
        return textures[key]

    silhouette_summary: dict[str, Any] = {"materialized": 0, "unresolved": []}
    # Explicit source/target pairs from a primary_model_view_extension document.
    # The host's primary-model getter (FUN_005B7A80) answers the weapon detail
    # panel with a *view stem* whose silhouette request is
    # ``silhouette <stem>.bmp``. The vehicle collector above is keyed on the
    # vehicle row's +0x2482 token, so a view row never reaches it; these pairs
    # let the same selector and the same copy path serve them. Only pairs the
    # document declares and the source archives really carry are served; a pair
    # whose source entry cannot be selected is recorded as unresolved and never
    # substituted.
    view_silhouette_summary: dict[str, Any] = {
        "source_document": None, "pairs": 0, "materialized": 0, "unresolved": [],
        "scope": ("primary_model_view_extension source_stem/target_stem pairs only; the model "
                  "assets themselves are unchanged"),
    }

    def collect_view_silhouette(source_stem: str, target_stem: str,
                                record: dict[str, Any]) -> dict[str, Any]:
        """Copy one declared view's silhouette under the host's request name.

        ``source_stem``/``target_stem`` come from the extension document, never
        from a stem derivation: the same declaration the name-view union is
        built from is the one that names the request. Collisions follow the
        vehicle rule below and the file is copied unchanged, so an existing
        byte-identical row is reused and a differing one refuses the run.
        """
        request = SILHOUETTE_REQUEST_PREFIX + source_stem + ".bmp"
        target_name = SILHOUETTE_REQUEST_PREFIX + target_stem + ".bmp"
        selection = native_lookup(request) if native_mode else _selection(request, entries)
        selected = selection.get("selected_source_match")
        if not selected:
            return {"status": "SOURCE_SILHOUETTE_NOT_FOUND", "source_request": request,
                    "target_filename": target_name, "record": record,
                    "exact_toc_name_matches": len(entries.get(request.casefold(), []))}
        key = target_name.casefold()
        existing = textures.get(key)
        if existing is not None:
            identity = ("archive_path", "offset", "size", "virtual_path", "filename")
            if any(existing["source_entry"].get(field) != selected.get(field) for field in identity):
                raise TextureTargetCollision(
                    f"view silhouette target collision for {target_name!r}: "
                    f"{existing['source_entry'].get('archive_path')}::"
                    f"{existing['source_entry'].get('virtual_path')} vs "
                    f"{selected.get('archive_path')}::{selected.get('virtual_path')}")
            return {"status": existing["status"], "source_request": request,
                    "target_filename": target_name, "target_path": existing["target_path"],
                    "size_bytes": existing["size_bytes"], "record": record,
                    "source_package": _package_provenance(existing["source_entry"])}
        relative = "textures/" + target_name
        silhouette_target = output_dir / relative
        silhouette_target.parent.mkdir(parents=True, exist_ok=True)
        size_bytes = copy_entry_to(selected, silhouette_target, toc_cache)
        textures[key] = {"source_filename": str(selected.get("filename", "")), "source_entry": selected,
                         "target_filename": target_name, "target_path": relative,
                         "size_bytes": size_bytes, "requested_filename": request,
                         "source_role": "primary_view_silhouette",
                         "status": "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED"}
        return {"status": "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED", "source_request": request,
                "target_filename": target_name, "target_path": relative, "size_bytes": size_bytes,
                "record": record, "source_package": _package_provenance(selected)}

    def collect_silhouette(source_token: str, target_token: str) -> dict[str, Any]:
        """Copy the native 2D vehicle image under the host's request name.

        The host requests ``"silhouette " + row model token`` and the bitmap
        loader appends ``.bmp``, so the target name is built from the same
        token and never from a material name or a title prefix. The request is
        a bitmap request and therefore uses the same selector as every other
        bitmap request in the run. A source without that entry stays
        unresolved; nothing is substituted.
        """
        request = SILHOUETTE_REQUEST_PREFIX + source_token + ".bmp"
        target_name = SILHOUETTE_REQUEST_PREFIX + target_token + ".bmp"
        selection = native_lookup(request) if native_mode else _selection(request, entries)
        selected = selection.get("selected_source_match")
        if not selected:
            return {"status": "SOURCE_SILHOUETTE_NOT_FOUND", "source_request": request,
                    "target_filename": target_name,
                    "exact_toc_name_matches": len(entries.get(request.casefold(), []))}
        key = target_name.casefold()
        existing = textures.get(key)
        if existing is not None:
            identity = ("archive_path", "offset", "size", "virtual_path", "filename")
            if any(existing["source_entry"].get(field) != selected.get(field) for field in identity):
                raise TextureTargetCollision(
                    f"silhouette target collision for {target_name!r}: "
                    f"{existing['source_entry'].get('archive_path')}::"
                    f"{existing['source_entry'].get('virtual_path')} vs "
                    f"{selected.get('archive_path')}::{selected.get('virtual_path')}")
            return {"status": existing["status"], "source_request": request,
                    "target_filename": target_name, "target_path": existing["target_path"],
                    "size_bytes": existing["size_bytes"],
                    "source_package": _package_provenance(existing["source_entry"])}
        relative = "textures/" + target_name
        silhouette_target = output_dir / relative
        silhouette_target.parent.mkdir(parents=True, exist_ok=True)
        size_bytes = copy_entry_to(selected, silhouette_target, toc_cache)
        textures[key] = {"source_filename": str(selected.get("filename", "")), "source_entry": selected,
                         "target_filename": target_name, "target_path": relative,
                         "size_bytes": size_bytes, "requested_filename": request,
                         "source_role": "vehicle_silhouette",
                         "status": "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED"}
        return {"status": "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED", "source_request": request,
                "target_filename": target_name, "target_path": relative, "size_bytes": size_bytes,
                "source_package": _package_provenance(selected)}

    for model in models.values():
        name, match = model["source_filename"], model["source_entry"]
        result = {**model, "target_path": "models/" + PREFIX + name, "runtime_ready": False}
        # The base/LOD marker is a selection input, not a catalog field.
        is_base_model = bool(result.pop("base", False))
        variant_requests: set[str] = set()
        model_requests: list[str] = []
        model_request_roles = {}

        def record_variant(filename: str) -> None:
            variant_requests.add(filename.casefold())
            if native_mode:
                # Only BMP requests are resolved through the native selector;
                # the model .mdr name is not a bitmap request.
                if filename.lower().endswith(".bmp") and filename not in model_requests:
                    model_requests.append(filename)
                return
            key = filename.casefold()
            if key not in variant_catalog:
                variant_catalog[key] = resolve_asset_variant(
                    filename, available_entries,
                    source_context="vehicle rigid dependency; actual active resource tags UNKNOWN")

        record_variant(name)
        try:
            payload = exact_entry_bytes(match, toc_cache)
            report = parse(payload, "CMBS", CMBS_RIGID_PROFILE, match)
            result.update(source_size=len(payload), outer_record_count=report["outer_record_count"],
                          consumed_through_offset=report["read_trace"][-1]["end_offset"],
                          profile=CMBS_RIGID_PROFILE, native_rigid_parse_complete=True)
            contexts = analyze_material_contexts(payload, match, report)
            # Keep exact component/field provenance in the production graph.
            # Serialized tags alone do not establish the caller's selector or
            # whether a missing material is reached during rendering.
            component_fields = {}
            for component in contexts["components"]:
                for field in component["material_fields"]:
                    component_fields[field["field_path"]] = {
                        "record_index": component["record_index"],
                        "component_tag": component["component_tag"],
                        "serialized_base_label": component.get("serialized_base_label"),
                        "geometry": component.get("geometry"),
                        "incoming_selector": "UNKNOWN",
                        "active_component_claimed": False,
                    }
            result["material_context"] = {
                "component_count": len(contexts["components"]),
                "active_components_claimed": False,
                "guard_evidence": "analysis/porting_wave30_material_contexts_evidence.json",
            }
            fields = [item for item in report["native_string_fields"]
                      if STRING_FIELD.fullmatch(item["field_path"]) and item["native_value_display"]]
            materials = sorted({item["native_value_display"] for item in fields}, key=str.casefold)
            binding_record = material_compatibility_bindings.get(Path(name).stem.casefold())
            model_material_bindings: dict[str, str] = {}
            model_texture_bindings: dict[str, dict[str, Any]] = {}
            if binding_record is not None:
                model_owner_ids = {
                    int(owner.rsplit(":", 1)[1]) for owner in model.get("owners", [])
                    if isinstance(owner, str) and owner.rsplit(":", 1)[-1].isdigit()}
                binding_vehicle_ids = set(binding_record["source_vehicle_ids"])
                identity = binding_record["source_identity"]
                selected_identity = {
                    "archive": match.get("archive"),
                    "virtual_path": match.get("virtual_path"),
                    "filename": match.get("filename"),
                }
                if not binding_vehicle_ids.intersection(model_owner_ids):
                    result["material_compatibility_identity"] = {
                        "status": "BINDING_NOT_APPLICABLE",
                        "reason": "selected model owner is outside the binding source_vehicle_ids",
                        "binding_vehicle_ids": sorted(binding_vehicle_ids),
                        "selected_vehicle_ids": sorted(model_owner_ids),
                    }
                elif not _vehicle_material_binding_identity_matches(identity, selected_identity):
                    result["material_compatibility_identity"] = {
                        "status": "BINDING_NOT_APPLICABLE",
                        "reason": "selected model archive/entry differs from the bound source identity",
                        "binding": identity,
                        "selected": selected_identity,
                    }
                else:
                    model_material_bindings = binding_record["materials"]
                    model_texture_bindings = binding_record["textures"]
                    result["material_compatibility_identity"] = {
                        "status": "MATCHED",
                        "binding": identity,
                        "selected": selected_identity,
                    }
            applied_material_bindings = {
                material: model_material_bindings[material]
                for material in materials if material in model_material_bindings}
            if applied_material_bindings:
                result["material_compatibility_bindings"] = applied_material_bindings
            # One field list per material instead of rescanning every field for
            # every material; the same dicts are reused by the dependency and
            # gap rows that reference them.
            field_refs_by_material: dict[str, list[dict[str, Any]]] = {}
            for item in fields:
                field_refs_by_material.setdefault(item["native_value_display"], []).append({
                    "field_path": item["field_path"],
                    "length_prefix_offset": item["length_prefix_offset"],
                    "stream_bytes_offset": item["stream_bytes_offset"],
                    "declared_byte_length": item["declared_byte_length"],
                    **component_fields[item["field_path"]]})
            dependency_rows, missing, unresolved_materials = [], [], []
            missing_material_rows: list[dict[str, Any]] = []

            def host_dependency(request_label: str, role: str,
                                entry: dict[str, Any]) -> dict[str, Any]:
                """One dependency row served by a declared host-native entry."""
                return {
                    "role": role,
                    "requested_filename": request_label,
                    "source_filename": entry["filename"],
                    "status": "SOURCE_ARCHIVE_ENTRY",
                    "evidence": "VERIFIED",
                    "source_matches": [entry],
                    "selected_source_match": entry,
                    "selection_source": "explicit_host_native_texture_identity",
                }

            for material in materials:
                field_refs = field_refs_by_material[material]
                target_material = model_material_bindings.get(material, material)
                texture_binding = model_texture_bindings.get(material)
                if texture_binding is not None and texture_binding.get("source_texture_identity"):
                    identity = texture_binding["source_texture_identity"]
                    cache_key = (identity["archive_basename"].casefold(),
                                 identity["source_virtual_path"].casefold(),
                                 identity["source_filename"].casefold())
                    base_entry = host_texture_cache.get(cache_key)
                    if base_entry is None:
                        base_entry = _host_native_texture_entry(identity, host_data_root,
                                                                host_archive_cache)
                        host_texture_cache[cache_key] = base_entry
                    host_archive = host_archive_cache[identity["archive_basename"].casefold()]
                    host_toc_key = str(Path(host_archive["archive_path"]).resolve()).casefold()
                    if host_toc_key not in toc_cache:
                        toc_cache[host_toc_key] = toc_entries_from_index(host_archive)
                    base_request = target_material + ".bmp"
                    dependency_rows.append({
                        "material": material, "resolved_texture_request": target_material,
                        "source_mdr_fields": field_refs,
                        **host_dependency(base_request, "native_index_0", base_entry)})
                    for suffix in ("_specular map", "_normal map"):
                        companion = _host_native_companion_entry(
                            base_entry, host_archive_cache, suffix)
                        if companion is None:
                            continue
                        dependency_rows.append({
                            "material": material,
                            "resolved_texture_request": target_material,
                            "source_mdr_fields": field_refs,
                            **host_dependency(Path(base_request).stem + suffix + ".bmp",
                                              "optional_companion", companion)})
                    continue
                try:
                    safe_material_target(target_material)
                except ValueError as exc:
                    # Capture every unresolved material in this parsed model;
                    # the first bad name must not hide the rest of its graph.
                    unresolved_materials.append({
                        "material": material, "reason": str(exc),
                        "quote_prefixed": material.startswith('"'),
                        "resolved_texture_request": target_material,
                        "exact_toc_name_matches": {
                            request: len(entries.get(request.casefold(), []))
                            for request in (target_material + ".bmp", target_material + " 1.bmp")},
                        "source_mdr_fields": field_refs,
                    })
                candidates, absent = _bitmap_candidates(
                    target_material, entries, record_variant,
                    selection_lookup=native_lookup if native_mode else None,
                    role_sink=record_request_role)
                if absent:
                    # Required index-0 miss with exact per-request TOC counts;
                    # optional numbered/companion probes stay in
                    # unresolved_bitmap_requests and never reach this list.
                    # The native chain and its absence behavior are stated so a
                    # miss is not read as an export gate.
                    requests = [target_material + ".bmp", target_material + " 1.bmp"]
                    counts = {request: len(entries.get(request.casefold(), []))
                              for request in requests}
                    missing_material_rows.append({
                        "material": material,
                        "resolved_texture_request": target_material,
                        "component_consumption": _gap_consumption(field_refs),
                        "source_asset_state": _gap_source_asset_state(
                            {"exact_toc_name_matches": counts}),
                        # How the absence was established: the native selector
                        # also probes bracketed tag variants for this explicit
                        # ordered tag snapshot; without a tag context only the
                        # exact TOC names were counted.
                        "absence_probe": ("NATIVE_SELECTOR_EXPLICIT_TAG_CONTEXT"
                                          if native_mode else "EXACT_TOC_NAMES_ONLY"),
                        "requests_tried": requests,
                        "exact_toc_name_matches": counts,
                        "native_candidate_chain": (
                            "FUN_006409A0 @0x006409A0 tests base.bmp at index 0 and base 1.bmp "
                            "only when base.bmp is absent; higher numbered probes are not reached "
                            "after an index-0 miss"),
                        "native_absence_effect": (
                            "FUN_00640A70 @0x00640A70: the candidate loop ends at 0x00640B32 and "
                            "its no-candidate path (0x00640B37..0x00640B56) still reaches the "
                            "unconditional FUN_00611860 call at 0x00640BE9..0x00640BFE; "
                            "FUN_00611860 calls the base texture constructor without an existence "
                            "test (0x00611A50..0x00611A77); a failed image open passes NULL at "
                            "0x0060EDFF..0x0060EE03 and FUN_0060F0F0 takes its NULL branch at "
                            "0x0060F1E3 -> FUN_0060F2D0 builds a 2x2 opaque-black default image "
                            "(four 0xFF000000 pixels, 0x0060F2EE..0x0060F30C). The constructor "
                            "returns that image, so model and material construction continue and "
                            "no source substitute is written"),
                        "source_mdr_fields": field_refs,
                    })
                missing.extend(absent)
                dependency_rows.extend({"material": material, "resolved_texture_request": target_material,
                                        "source_mdr_fields": field_refs,
                                        **candidate} for candidate in candidates)
            if native_mode:
                result["bitmap_selection_mode"] = "native_tag_context"
                for request in model_requests:
                    if request in selection_catalog:
                        selection_catalog[request]["request_kind"] = "bitmap"
                result["native_bitmap_selections"] = [
                    _selection_summary(request, selection_catalog[request])
                    for request in model_requests if request in selection_catalog]
                unresolved_requests = [
                    {**_selection_summary(request, selection_catalog[request]),
                     "native_request_role": model_request_roles.get(request),
                     "required_for_export": model_request_roles.get(request) in REQUIRED_BITMAP_ROLES}
                    for request in model_requests
                    if not selection_catalog.get(request, {}).get("selected_source_match")]
                if unresolved_requests:
                    result["unresolved_bitmap_requests"] = unresolved_requests
                    result["required_unresolved_bitmap_requests"] = [
                        request for request in unresolved_requests if request["required_for_export"]]
            else:
                result["bitmap_selection_mode"] = "collect_all_candidates"
            result.update(source_size=len(payload), outer_record_count=report["outer_record_count"],
                          source_materials=materials, bitmap_dependencies=dependency_rows,
                          consumed_through_offset=report["read_trace"][-1]["end_offset"],
                          profile=CMBS_RIGID_PROFILE, unresolved_materials=unresolved_materials,
                          missing_material_rows=missing_material_rows)
            # The pack consumes this per-model decision instead of inferring a
            # gate from the status string: a required index-0 name absent from
            # every indexed source archive is the state the source title itself
            # ships and does not block the model (see
            # NATIVE_MATERIAL_ABSENCE_POLICY); a present-but-unselected name does.
            result["material_gap_policy"] = model_material_gap_policy(result)
            if missing:
                result["missing_native_index_0"] = missing
            # A structurally complete MDR is exported even when a material has no
            # selectable source bitmap or a token cannot become a target name:
            # FUN_00640A70 keeps loading the model when candidate index 0 misses
            # (the candidate loop ends at 0x00640B32; its no-candidate path
            # 0x00640B37..0x00640B56 still reaches the unconditional
            # FUN_00611860 call at 0x00640BE9..0x00640BFE), and the MDR reader
            # stores the serialized token verbatim. Those tokens stay
            # byte-identical and every gap is listed and classified per model.
            preserved_tokens: list[dict[str, Any]] = []
            if fields:
                rewritten, mappings, summary = rewrite_material_strings(
                    payload, name, match, CMBS_RIGID_PROFILE,
                    report=report, preserved=preserved_tokens,
                    material_texture_sources=model_material_bindings)
            else:
                rewritten, mappings = payload, []
                summary = {"target_size": len(payload), "record_count": report["outer_record_count"],
                           "rigid_string_1_fields_rewritten": 0}
            target = output_dir / result["target_path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(rewritten)
            result.update(status="SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED", target_size=len(rewritten),
                          string_mappings=mappings, parse_and_rewrite=summary)
            if model_texture_bindings:
                result["material_texture_bindings"] = {
                    material: {
                        "source_texture": record["source_texture"],
                        "source_texture_identity": record["source_texture_identity"],
                        "target_filename": (PREFIX + record["source_texture"] + ".bmp"
                                            if record["source_texture_identity"] else None),
                    }
                    for material, record in sorted(model_texture_bindings.items())
                    if record.get("source_texture_identity")}
            if preserved_tokens:
                result["preserved_material_tokens"] = preserved_tokens
            for dependency in dependency_rows:
                request_name = dependency.get("requested_filename") or dependency["source_filename"]
                collect_bitmap(request_name, dependency["selected_source_match"])
            # Without an explicit tag context the previous behavior stays:
            # preserve every discovered tagged BMP for this rewritten
            # model without selecting a native active-tag winner.
            if not native_mode:
                seen_variants = set()
                for request in sorted(variant_requests):
                    for candidate in variant_catalog[request].get("tagged_candidates", []):
                        source_name = candidate["source_record"]["filename"]
                        if source_name.casefold() in seen_variants or not source_name.lower().endswith(".bmp"):
                            continue
                        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._ \[\]-]*\.bmp", source_name):
                            raise ValueError(f"unsafe tagged bitmap filename: {source_name!r}")
                        selection = _selection(source_name, entries)
                        selected = selection.get("selected_source_match")
                        if not selected:
                            raise ValueError(f"tagged bitmap archive selection unresolved: {source_name!r}")
                        seen_variants.add(source_name.casefold())
                        texture = collect_bitmap(source_name, selected)
                        texture.update(source_role="tagged_variant_candidate", native_active_variant_selection="UNKNOWN")
                        dependency_rows.append({"source_filename": source_name,
                            "requested_filename": source_name,
                            "role": "conditional_tagged_variant_candidate", "source_variant_request": request,
                            "native_active_variant_selection": "UNKNOWN", **selection})
        except TextureTargetCollision:
            raise
        except (NativeReadError, ValueError) as exc:
            result.update(status="NATIVE_RIGID_PARSE_OR_MATERIAL_UNRESOLVED", reason=str(exc))
        if (is_base_model
                and result.get("status") == "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED"):
            silhouette = collect_silhouette(Path(name).stem, Path(result["target_path"]).stem)
            result["silhouette_asset"] = silhouette
            if silhouette["status"] == "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED":
                silhouette_summary["materialized"] += 1
            else:
                silhouette_summary["unresolved"].append(
                    {"owner_models": list(model["owners"]), **silhouette})
        result["variant_lookup_keys"] = sorted(variant_requests)
        model_results.append(result)
    if native_mode:
        variant_scope = {
            "catalog_entries": len(available_entries), "archives": len(manifest["archives_indexed"]),
            "filename_candidates_only": False, "native_key_and_ranking_reproduced": True,
            "tagged_candidates_materialized": False,
            "active_tags": list(native_tags or []),
            "selection_scope": ("provided ordered BMP context only; not a runtime scene snapshot "
                                "and not a runtime winner"),
            "selection": ("every logical BMP request went through the native filename selector for the "
                          "supplied ordered tag context; the selected archive entry is materialized under "
                          "the logical target name"),
        }
        remaining = ["dynamic numbered bitmap cap and per-instance selector winner "
                     "(an explicit tag context does not resolve them)",
                     "live runtime active-tag snapshot acquisition (this run uses an explicit context)",
                     "host geometry/material/animation behavior", "audio event-to-file consumption"]
    else:
        variant_scope = {
            "catalog_entries": len(available_entries), "archives": len(manifest["archives_indexed"]),
            "filename_candidates_only": True, "native_key_and_ranking_reproduced": False,
            "tagged_candidates_materialized": True,
            "tagged_collection": "all discovered BMP candidates for materialized MDRs; no active-tag winner selected",
        }
        remaining = ["native runtime tag/skin selection and dynamic bitmap cap",
                     "host geometry/material/animation behavior", "audio event-to-file consumption"]
    owner_entities = {entity.get("id"): entity for entity in manifest.get("entities", [])
                      if isinstance(entity, dict)}
    declared_owners = sorted({item["owner"] for item in manifest.get("asset_dependencies", [])
                              if item.get("kind") in ("model", "model_lod") and item.get("owner")},
                             key=lambda owner: int(owner.rsplit(":", 1)[1]))
    owner_models: dict[str, list[dict[str, Any]]] = {owner: [] for owner in declared_owners}
    for model in model_results:
        for owner in model["owners"]:
            row = {"source_filename": model["source_filename"], "status": model["status"]}
            if model.get("reason"):
                row["reason"] = model["reason"]
            owner_models.setdefault(owner, []).append(row)
    owner_coverage = []
    for owner in declared_owners:
        entity = owner_entities.get(owner) or {}
        rows = owner_models.get(owner, [])
        materialized = [row for row in rows if row["status"] == "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED"]
        owner_coverage.append({
            "owner": owner,
            "display_name": entity.get("display_name"),
            "source_token": entity.get("source_token"),
            "model_count": len(rows),
            "materialized_model_count": len(materialized),
            "blocked_models": [row for row in rows if row["status"] != "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED"],
        })
    sample_block = None
    if sample_selection is not None:
        sample_block = {
            "schema": sample_selection["schema"],
            "requested": sample_selection["requested"],
            "status": sample_selection["status"],
            "resolved_owner_ids": sample_selection["resolved_owner_ids"],
            "scope": sample_selection["scope"],
            # Per-item exported provenance is published in sample_export.json;
            # this block keeps the identity the full catalog is about.
            "samples": [{key: value for key, value in sample.items()
                         if key != "declared_models"}
                        for sample in sample_selection["samples"]],
            "detail": "sample_export.json carries the per-item exported CMBS package provenance",
            "runtime_ready": False,
        }
    if view_silhouette_extension is not None:
        document = read_json(view_silhouette_extension)
        if document.get("schema") != PRIMARY_VIEW_EXTENSION_SCHEMA:
            raise ValueError(
                f"{view_silhouette_extension}: expected {PRIMARY_VIEW_EXTENSION_SCHEMA}, got "
                f"{document.get('schema')!r}")
        entries_declared = document.get("entries") or []
        if not entries_declared:
            raise ValueError(f"{view_silhouette_extension} declares no view entry")
        view_silhouette_summary["source_document"] = str(view_silhouette_extension)
        for entry in entries_declared:
            source_stem = entry.get("source_stem")
            target_stem = entry.get("target_stem")
            if not isinstance(source_stem, str) or not source_stem:
                raise ValueError(f"view entry declares no source_stem: {entry!r}")
            if not isinstance(target_stem, str) or not target_stem:
                raise ValueError(f"view entry declares no target_stem: {entry!r}")
            record = {
                "source_view_index": entry.get("source_view_index"),
                "source_stem": source_stem,
                "target_stem": target_stem,
                "requested_by_primary_rows": entry.get("requested_by_primary_rows"),
            }
            view_silhouette_summary["pairs"] += 1
            row = collect_view_silhouette(source_stem, target_stem, record)
            if row["status"] == MATERIALIZED_STATUS:
                view_silhouette_summary["materialized"] += 1
            else:
                view_silhouette_summary["unresolved"].append(row)

    result = {
        "schema": "aio.cmbs.vehicle-assets.v1", "source_manifest": str(manifest_path),
        "material_compatibility": {
            "path": str(compatibility_path) if compatibility_path is not None else None,
            "schema": VEHICLE_MATERIAL_COMPATIBILITY_SCHEMA if compatibility_path is not None else None,
            "binding_count": sum(len(record.get("materials", {}))
                                 for record in material_compatibility_bindings.values()),
            "scope": ("explicit per-material compatibility; UV and index equality is required, "
                      "position and normal equality is recorded per row, and unlisted tokens "
                      "including unlisted quoted tokens stay unchanged and fail closed"),
        },
        "models": model_results, "textures": list(textures.values()), "unresolved_model_bindings": unresolved,
        "model_status_counts": dict(Counter(model["status"] for model in model_results)),
        "declared_model_dependency_count": sum(
            1 for item in manifest.get("asset_dependencies", [])
            if item.get("kind") in ("model", "model_lod")),
        "unique_model_count": len(models),
        "owner_coverage": owner_coverage,
        "owners_without_materialized_models": [
            row["owner"] for row in owner_coverage if not row["materialized_model_count"]],
        "sample_selection": sample_block,
        "unresolved_binding_owners": sorted({row["owner"] for row in unresolved}),
        "resource_variant_catalog": variant_catalog,
        "resource_variant_scope": variant_scope,
        "native_bitmap_selection": {
            "tag_context_path": str(tag_context) if native_mode else None,
            "active_tags": list(native_tags) if native_mode else None,
            "scope": NATIVE_TAG_CONTEXT_SCOPE if native_mode else "not used; collect-all candidates only",
            "request_kinds": {
                "bitmap": "FUN_006409A0 material requests; each row carries request_kind",
                "model": "the .mdr registry-key request; resolved by the same selector, labelled request_kind=model",
            } if native_mode else {},
            "requests": selection_catalog if native_mode else {},
        },
        "source_vehicle_owners": sorted({owner for model in model_results for owner in model["owners"]}),
        "vehicle_silhouette_summary": {
            **silhouette_summary,
            "request_convention": (
                "host FUN_007bbea0 requests the literal \"silhouette \" + vehicle row model token "
                "(row +0x2482) and FUN_00607c60 appends .bmp; the exported file keeps that name"),
            "scope": ("source silhouette bytes only; the host vehicle-detail panel was not rendered "
                      "and no host image was substituted"),
        },
        "primary_view_silhouette_summary": view_silhouette_summary,
        "runtime_ready": False, "host_rendering_verified": False,
        # Pack-facing decision for required index-0 material misses. The pack
        # consumes ``models[].material_gap_policy.blocking`` instead of treating
        # the presence of a gap (or the sample status suffix) as a gate; the
        # branch list below is the verified evidence behind that decision.
        "native_material_absence_policy": NATIVE_MATERIAL_ABSENCE_POLICY,
        "material_gap_summary": {
            "models_with_source_absent_materials": sorted(
                model["source_filename"] for model in model_results
                if (model.get("material_gap_policy") or {}).get("source_absent")),
            "models_with_blocking_material_gaps": sorted(
                model["source_filename"] for model in model_results
                if (model.get("material_gap_policy") or {}).get("blocking")),
            "scope": ("required index-0 misses only; source-absent names keep their gap and their "
                      "namespaced target token, and no substitute asset is produced"),
        },
        "native_evidence": ["analysis/porting_wave28_mdr_native_source.json", "analysis/cmbs_host_mdr_reader_comparison.md",
                            "analysis/porting_wave30_material_contexts_evidence.json"],
        "scope": ("vehicle rigid token/base/LOD path only; no inferred infantry skins, animations or audio. "
                  "Per-model material rows keep required index-0 misses apart from optional numbered/companion "
                  "probes, and owner_coverage reports every manifest model owner with its materialized and "
                  "blocked models; all of it is offline source data, not runtime state"),
        "remaining": remaining,
    }
    # Reuse the existing pack asset mapping shape while retaining per-model
    # owners; no single BMP-2M owner is applied to this complete vehicle batch.
    mapping: dict[str, Any] = {"source_vehicle_token": None, "models": [], "textures": [],
                               "runtime_ready": False, "detail_catalog": "vehicle_assets.json"}
    texture_owners: dict[str, set[int]] = {}
    for model in model_results:
        if model["status"] != "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED":
            continue
        owner_ids = sorted(int(owner.rsplit(":", 1)[1]) for owner in model["owners"])
        selected = model["source_entry"]
        mapping["models"].append({"source_filename": model["source_filename"],
            "target_filename": Path(model["target_path"]).name, "target_path": model["target_path"],
            "source_archive_path": selected["archive_path"], "source_virtual_path": selected["virtual_path"],
            "source_offset": selected["offset"], "source_size": selected["size"],
            "source_vehicle_ids": owner_ids, "string_mappings": model["string_mappings"]})
        for bitmap in model["bitmap_dependencies"]:
            # Aggregate by the logical materialized target, not by the physical
            # archive name: several logical requests can share one selected
            # tagged entry, and each still has its own exported file.
            request_name = bitmap.get("requested_filename") or bitmap["source_filename"]
            texture_owners.setdefault((PREFIX + request_name).casefold(), set()).update(owner_ids)
        silhouette = model.get("silhouette_asset") or {}
        if (silhouette.get("status") == "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED"
                and silhouette.get("target_filename")):
            # The silhouette target is the host request name, not PREFIX+material;
            # it still needs the owning vehicle ids so a declared subset ships it.
            texture_owners.setdefault(
                silhouette["target_filename"].casefold(), set()).update(owner_ids)
    for texture in textures.values():
        selected = texture["source_entry"]
        row = {"source_filename": texture["source_filename"],
            "target_filename": texture["target_filename"], "target_path": texture["target_path"],
            "source_archive_path": selected["archive_path"], "source_virtual_path": selected["virtual_path"],
            "source_offset": selected["offset"], "source_size": selected["size"],
            "source_vehicle_ids": sorted(texture_owners.get(texture["target_filename"].casefold(), set()))}
        if "requested_filename" in texture:
            row["requested_filename"] = texture["requested_filename"]
        if "source_role" in texture:
            # Keep the collector's role on the flattened mapping row, so a
            # silhouette is identifiable there and not only in the catalog.
            row["source_role"] = texture["source_role"]
        mapping["textures"].append(row)
    # Token identity travels with the export: this same run writes the binding
    # that names each source vehicle token, the exported target model and the
    # material files that model refers to. The catalog and the mapping carry the
    # compact index, so the conversion step and the pack step read one identity
    # instead of re-deriving it from file names.
    binding_document = build_vehicle_model_token_bindings(
        manifest, model_results, textures, texture_owners, mapping, output_dir,
        manifest_path=manifest_path, unresolved=unresolved,
        tag_context=tag_context, native_tags=native_tags,
        sample_selection=sample_selection, owner_coverage=owner_coverage)
    binding_index = vehicle_model_binding_index(binding_document)
    mapping["vehicle_model_token_bindings"] = binding_index
    result["vehicle_model_token_bindings"] = binding_index
    attach_vehicle_model_token_fields(mapping, binding_document)
    # A run restricted to one vehicle can name its token in the field the pack
    # subset copies; a multi-vehicle mapping keeps it null because no single
    # token describes the whole document.
    single = binding_document["vehicles"]
    if len(single) == 1 and single[0].get("source_model_token"):
        mapping["source_vehicle_token"] = single[0]["source_model_token"]
    with (output_dir / BINDING_FILENAME).open("w", encoding="utf-8") as stream:
        json.dump(binding_document, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    sample_export = None
    if sample_selection is not None:
        sample_export = _build_sample_export(sample_selection, model_results, textures,
                                             texture_owners, unresolved, manifest_path)
        with (output_dir / "sample_export.json").open("w", encoding="utf-8") as stream:
            json.dump(sample_export, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
    with (output_dir / "vehicle_assets.json").open("w", encoding="utf-8") as stream:
        # Streamed: the same encoder text as json.dumps(indent=2), one chunk at
        # a time, so the ~95 MB document is never built as one string (and never
        # copied again for the "\n" and the file encoding). Default newline keeps
        # the existing CRLF output bytes.
        json.dump(result, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    with (output_dir / "source_target_mapping.json").open("w", encoding="utf-8") as stream:
        json.dump(mapping, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    if sample_export is not None:
        result["sample_export"] = {
            "path": "sample_export.json",
            "sample_count": sample_export["sample_count"],
            "samples": [{"owner": sample["owner"],
                         "source_token": sample["source_token"],
                         "model_count": sample["model_count"],
                         "materialized_model_count": sample["materialized_model_count"],
                         "blocked_model_count": sample["blocked_model_count"],
                         "material_gap_model_count": sample["material_gap_model_count"],
                         "texture_count": sample["texture_count"],
                         "status": sample["status"]}
                        for sample in sample_export["samples"]],
        }
    return result


VERIFICATION_SCHEMA = "aio.cmbs.vehicle-model-token-bindings-verification/v1"


def vehicle_model_binding_index(document: dict[str, Any]) -> dict[str, Any]:
    """Build the compact token index embedded in the catalog and the mapping.

    Both pack-side documents carry this same object, so a consumer that reads
    ``source_target_mapping.json`` (the conversion/pack input) sees the token
    identity without loading the full binding document. The lookup key is the
    exact source token; the host row target is ``target_token``.
    """
    return {
        "schema": BINDING_SCHEMA,
        "path": BINDING_FILENAME,
        "lookup": ("exact source model token: the vehicle row's token at "
                   f"{SOURCE_MODEL_TOKEN_OFFSET}, or the row the source initializes it from "
                   "(vehicles[].token states which); the host row target is target_token"),
        "tokens": document["token_index"],
        "summary": document["summary"],
        "runtime_ready": False,
    }


def attach_vehicle_model_token_fields(mapping: dict[str, Any],
                                      binding_document: dict[str, Any]) -> dict[str, int]:
    """Write the token join into the ``models[]`` rows the conversion reads.

    ``source_target_mapping.json`` is the document the row conversion and the
    pack consume, so the join belongs in its rows rather than only in a separate
    report. For a base row ``source_model_token`` is the exact source token and
    equals the ``source_filename`` stem the existing alias index keys on; a LOD
    row names the base token, the LOD index the host derives, and its own
    ``target_model_token``. A file reached by more than one token keeps every
    token in ``source_model_tokens`` instead of one winner.

    Only rows the binding names are touched; a row the export did not materialize
    keeps its existing shape.
    """
    tokens_by_target: dict[str, set[str]] = {}
    metadata_by_target: dict[str, dict[str, Any]] = {}
    for vehicle in binding_document.get("vehicles") or []:
        token = vehicle.get("source_model_token")
        if not isinstance(token, str) or not token:
            continue
        blocks = ([vehicle.get("model")] if vehicle.get("model") else []) \
            + list(vehicle.get("lod_models") or [])
        for block in blocks:
            name = block.get("target_filename")
            if not isinstance(name, str):
                continue
            tokens_by_target.setdefault(name, set()).add(token)
            metadata_by_target.setdefault(name, {
                "role": block.get("role"),
                "runtime_lod_index": block.get("runtime_lod_index"),
                "effective_token_source": (vehicle.get("token") or {}).get(
                    "effective_token_source"),
                "row_token": (vehicle.get("token") or {}).get("row_token"),
            })
    updated = Counter()
    for row in mapping.get("models") or []:
        name = str(row.get("target_filename"))
        tokens = sorted(tokens_by_target.get(name) or ())
        if not tokens:
            continue
        metadata = metadata_by_target.get(name) or {}
        row["source_model_token"] = tokens[0] if len(tokens) == 1 else None
        row["source_model_tokens"] = tokens
        row["target_model_token"] = Path(name).stem
        row["source_row_token"] = metadata.get("row_token")
        row["source_model_token_mechanism"] = metadata.get("effective_token_source")
        row["model_role"] = metadata.get("role")
        if metadata.get("role") == "lod":
            row["runtime_lod_index"] = metadata.get("runtime_lod_index")
        updated[str(metadata.get("role"))] += 1
    return dict(sorted(updated.items()))


def verify_vehicle_model_token_bindings(export_dir: Path) -> dict[str, Any]:
    """Recheck a written binding document against the export and the pack input.

    The check reads only the two small documents a consumer reads --
    ``vehicle_model_token_bindings.json`` and ``source_target_mapping.json`` -- and
    the files they name. It never loads the catalog, never opens a source
    archive and writes nothing, so it can be run on any completed export.

    Three joins are checked, and each failure is reported instead of folded
    into a count:

    * token: the vehicle's effective token agrees with the token row and names
      ``PREFIX + <source model stem>`` as its target token;
    * file: every referenced model, LOD, texture and silhouette exists at its
      recorded size;
    * pack input: every referenced file is a row of ``source_target_mapping``,
      and no pack model row is left without a binding.

    A texture the run exported as a conditional tagged candidate is reported as
    informational: it is not referenced by a model's material fields, so the
    absence of a binding for it is the recorded state, not a defect.
    """
    bindings_path = export_dir / BINDING_FILENAME
    mapping_path = export_dir / "source_target_mapping.json"
    bindings = read_json(bindings_path)
    if bindings.get("schema") != BINDING_SCHEMA:
        raise ValueError(f"{bindings_path} does not declare the {BINDING_SCHEMA} schema")
    mapping = read_json(mapping_path)
    mapping_models = {str(row.get("target_filename")): row
                      for row in mapping.get("models") or []
                      if isinstance(row, dict) and row.get("target_filename")}
    mapping_textures = {str(row.get("target_filename")): row
                        for row in mapping.get("textures") or []
                        if isinstance(row, dict) and row.get("target_filename")}
    problems: list[dict[str, Any]] = []
    counts = Counter()
    referenced_models: set[str] = set()
    referenced_textures: set[str] = set()

    def check_file(owner: Any, kind: str, target: Any, target_path: Any,
                   recorded_size: Any) -> None:
        if not isinstance(target, str) or not target:
            problems.append({"kind": "BINDING_ROW_WITHOUT_TARGET", "owner": owner,
                             "asset_kind": kind})
            return
        state = _binding_file_state(export_dir, target_path, recorded_size)
        counts[f"{kind}_files_checked"] += 1
        if not state["file_present"]:
            problems.append({"kind": "REFERENCED_FILE_MISSING", "owner": owner,
                             "asset_kind": kind, "target_filename": target,
                             "target_path": target_path})
        elif state["size_matches_record"] is False:
            problems.append({"kind": "REFERENCED_FILE_SIZE_MISMATCH", "owner": owner,
                             "asset_kind": kind, "target_filename": target,
                             "target_path": target_path, "recorded_size": recorded_size,
                             "actual_size": state["file_size"]})

    for vehicle in bindings.get("vehicles") or []:
        owner = vehicle.get("owner")
        token = vehicle.get("token") or {}
        effective = vehicle.get("source_model_token")
        counts["vehicles_checked"] += 1
        if token.get("effective_token") != effective:
            problems.append({"kind": "TOKEN_ROW_DISAGREES_WITH_VEHICLE", "owner": owner,
                             "row_effective_token": token.get("effective_token"),
                             "vehicle_source_model_token": effective})
        blocks = [block for block in
                  ([vehicle.get("model")] if vehicle.get("model") else [])
                  + list(vehicle.get("lod_models") or [])
                  if isinstance(block, dict) and block.get("target_filename")]
        for block in blocks:
            source = block.get("source_filename")
            target = block.get("target_filename")
            expected_token = (PREFIX + Path(str(source)).stem
                              if isinstance(source, str) and source else None)
            if expected_token is not None and block.get("target_token") != expected_token:
                problems.append({"kind": "TARGET_TOKEN_NAMESPACE_MISMATCH", "owner": owner,
                                 "source_filename": source,
                                 "target_token": block.get("target_token"),
                                 "expected_target_token": expected_token})
            referenced_models.add(str(target))
            if str(target) not in mapping_models:
                problems.append({"kind": "MODEL_NOT_IN_PACK_INPUT", "owner": owner,
                                 "target_filename": target,
                                 "target_path": block.get("target_path")})
            check_file(owner, block.get("role") or "model", target,
                       block.get("target_path"),
                       block.get("target_size")
                       if block.get("target_size") is not None else block.get("file_size"))
        for material in vehicle.get("material_dependencies") or []:
            target = material.get("target_filename")
            if not isinstance(target, str):
                continue
            referenced_textures.add(target)
            if target not in mapping_textures:
                problems.append({"kind": "TEXTURE_NOT_IN_PACK_INPUT", "owner": owner,
                                 "target_filename": target,
                                 "target_path": material.get("target_path")})
            check_file(owner, "texture", target, material.get("target_path"),
                       material.get("size_bytes"))
        silhouette = vehicle.get("silhouette") or {}
        if silhouette.get("file_present"):
            target = silhouette.get("target_filename")
            referenced_textures.add(str(target))
            if str(target) not in mapping_textures:
                problems.append({"kind": "TEXTURE_NOT_IN_PACK_INPUT", "owner": owner,
                                 "target_filename": target,
                                 "target_path": silhouette.get("target_path")})
            check_file(owner, "silhouette", target, silhouette.get("target_path"),
                       silhouette.get("size_bytes"))
        if vehicle.get("status") not in ("BOUND", "BLOCKED"):
            problems.append({"kind": "UNKNOWN_VEHICLE_STATUS", "owner": owner,
                            "status": vehicle.get("status")})
        counts[f"vehicles_{vehicle.get('status')}"] += 1

    for token, entry in (bindings.get("token_index") or {}).items():
        target = entry.get("target_filename") if isinstance(entry, dict) else None
        if not isinstance(target, str):
            problems.append({"kind": "TOKEN_INDEX_ROW_WITHOUT_TARGET", "token": token})
            continue
        if target not in referenced_models:
            problems.append({"kind": "TOKEN_INDEX_TARGET_NOT_BOUND", "token": token,
                             "target_filename": target})

    # The pack input must carry the same identity as the binding document: the
    # catalog and the mapping embed this compact index, so a consumer reading
    # only source_target_mapping.json sees the token join the files rely on.
    embedded = mapping.get("vehicle_model_token_bindings")
    embedded_tokens = None
    if isinstance(embedded, dict):
        embedded_tokens = embedded.get("tokens") or {}
        if embedded.get("path") != BINDING_FILENAME:
            problems.append({"kind": "PACK_INPUT_BINDING_PATH_DIFFERS",
                             "pack_input_path": embedded.get("path"),
                             "binding_filename": BINDING_FILENAME})
        for token, entry in (bindings.get("token_index") or {}).items():
            mirror = embedded_tokens.get(token)
            if not isinstance(mirror, dict):
                problems.append({"kind": "PACK_INPUT_TOKEN_MISSING", "token": token})
            elif mirror.get("target_filename") != entry.get("target_filename"):
                problems.append({"kind": "PACK_INPUT_TOKEN_TARGET_DIFFERS", "token": token,
                                 "binding_target": entry.get("target_filename"),
                                 "pack_input_target": mirror.get("target_filename")})
        for token in sorted(set(embedded_tokens) - set(bindings.get("token_index") or {})):
            problems.append({"kind": "PACK_INPUT_TOKEN_WITHOUT_BINDING", "token": token})

    unreferenced_models = sorted(target for target in mapping_models
                                 if target not in referenced_models)
    for target in unreferenced_models:
        problems.append({"kind": "PACK_MODEL_WITHOUT_BINDING", "target_filename": target,
                         "target_path": mapping_models[target].get("target_path")})
    # The token join must be present in the model rows themselves; a row that
    # only has a file name would force the next reader back to stem guessing.
    consumed = Counter()
    for target, row in sorted(mapping_models.items()):
        tokens = row.get("source_model_tokens")
        role = row.get("model_role")
        if not isinstance(tokens, list) or not tokens:
            problems.append({"kind": "PACK_MODEL_ROW_WITHOUT_SOURCE_TOKEN",
                             "target_filename": target})
            continue
        consumed["rows_with_token_fields"] += 1
        if row.get("source_model_token") != (tokens[0] if len(tokens) == 1 else None):
            problems.append({"kind": "PACK_MODEL_TOKEN_FIELD_DIFFERS",
                             "target_filename": target,
                             "source_model_token": row.get("source_model_token"),
                             "source_model_tokens": tokens})
        source = row.get("source_filename")
        if (role == "base" and len(tokens) == 1 and isinstance(source, str)
                and Path(source).stem != tokens[0]):
            problems.append({"kind": "PACK_MODEL_SOURCE_TOKEN_STEM_DIFFERS",
                             "target_filename": target, "source_filename": source,
                             "source_model_token": tokens[0]})
        if row.get("target_model_token") != Path(target).stem:
            problems.append({"kind": "PACK_MODEL_TARGET_TOKEN_DIFFERS",
                             "target_filename": target,
                             "target_model_token": row.get("target_model_token"),
                             "expected": Path(target).stem})
        for token in tokens:
            entry = (bindings.get("token_index") or {}).get(token)
            if not isinstance(entry, dict):
                problems.append({"kind": "PACK_MODEL_TOKEN_NOT_IN_BINDING",
                                 "target_filename": target, "token": token})
            elif role == "base" and entry.get("target_filename") != target:
                problems.append({"kind": "PACK_MODEL_TOKEN_TARGET_DIFFERS",
                                 "target_filename": target, "token": token,
                                 "binding_target": entry.get("target_filename")})
        if role == "lod" and not isinstance(row.get("runtime_lod_index"), int):
            problems.append({"kind": "PACK_LOD_ROW_WITHOUT_INDEX",
                             "target_filename": target})
    informational_textures = []
    for target in sorted(mapping_textures):
        if target in referenced_textures:
            continue
        row = mapping_textures[target]
        record = {"target_filename": target,
                  "source_role": row.get("source_role"),
                  "source_vehicle_ids": row.get("source_vehicle_ids")}
        if row.get("source_role") == "tagged_variant_candidate":
            informational_textures.append(record)
        else:
            problems.append({"kind": "PACK_TEXTURE_WITHOUT_BINDING",
                             **record, "target_path": row.get("target_path")})
    by_kind = Counter(problem["kind"] for problem in problems)
    return {
        "schema": VERIFICATION_SCHEMA,
        "bindings": str(bindings_path),
        "mapping": str(mapping_path),
        "export_dir": str(export_dir),
        "summary": bindings.get("summary"),
        "checked": dict(sorted(counts.items())),
        "consumed_model_rows": dict(sorted(consumed.items())),
        "problem_count": len(problems),
        "problems_by_kind": dict(sorted(by_kind.items())),
        "problems": problems[:60],
        "problems_truncated": max(0, len(problems) - 60),
        "informational_textures_without_binding": informational_textures,
        "pack_input_binding_index_present": isinstance(embedded, dict),
        "status": "VERIFIED" if not problems else "MISMATCH",
        "runtime_ready": False,
        "scope": ("document, file and pack-input agreement only; no source archive is read and no "
                  "runtime behavior is claimed"),
    }


ASSET_VERIFICATION_SCHEMA = "aio.cmbs.vehicle-assets-verification/v1"


def build_vehicle_asset_verification(result: dict[str, Any], output_dir: Path,
                                     binding_document: dict[str, Any]) -> dict[str, Any]:
    """Summarize one completed export for the row conversion's asset input.

    Every value is derived from this run's own catalog, its written binding
    document and an existence/size check on the files the rows name.  Nothing
    is re-read from a source archive and no runtime state is claimed; the
    ``owner_model_status`` block is the part the vehicle row conversion reads
    (``vehicle_row_crosswalk.load_asset_tokens``), so a regenerated export and
    its verification travel together instead of an older run's status file.
    """
    model_bad: list[dict[str, Any]] = []
    material_missing: list[dict[str, Any]] = []
    model_checked = material_checked = 0
    texture_bad: list[dict[str, Any]] = []
    texture_checked = 0
    for texture in result.get("textures") or []:
        texture_checked += 1
        state = _binding_file_state(output_dir, texture.get("target_path"),
                                    texture.get("size_bytes"))
        if not (state["file_present"] and state["size_matches_record"]):
            texture_bad.append({"target_filename": texture.get("target_filename"),
                                "target_path": texture.get("target_path"),
                                "recorded_size": texture.get("size_bytes"), **state})
    for vehicle in binding_document.get("vehicles") or []:
        owner = vehicle.get("owner")
        blocks = ([vehicle.get("model")] if vehicle.get("model") else []) + list(
            vehicle.get("lod_models") or [])
        for block in blocks:
            if not isinstance(block, dict) or not isinstance(block.get("target_path"), str):
                continue
            if block.get("status") != MATERIALIZED_STATUS:
                continue
            model_checked += 1
            state = _binding_file_state(output_dir, block["target_path"],
                                        block.get("target_size", block.get("file_size")))
            if not (state["file_present"] and state["size_matches_record"]):
                model_bad.append({"owner": owner,
                                  "target_filename": block.get("target_filename"),
                                  "target_path": block.get("target_path"),
                                  "recorded_size": block.get("target_size", block.get("file_size")),
                                  **state})
        for material in vehicle.get("material_dependencies") or []:
            if not isinstance(material, dict) or not isinstance(material.get("target_path"), str):
                continue
            material_checked += 1
            state = _binding_file_state(output_dir, material["target_path"],
                                        material.get("size_bytes"))
            if not (state["file_present"] and state["size_matches_record"]):
                material_missing.append({"owner": owner,
                                         "target_filename": material.get("target_filename"),
                                         "target_path": material.get("target_path"),
                                         "recorded_size": material.get("size_bytes"), **state})
    owner_model_status = {}
    for row in result.get("owner_coverage") or []:
        owner = row.get("owner")
        if not isinstance(owner, str):
            continue
        owner_model_status[owner] = {
            "materialized": row.get("materialized_model_count", 0),
            "blocked": len(row.get("blocked_models") or []),
            "token": row.get("source_token"),
            "name": row.get("display_name"),
        }
    missing_rows = [
        {"source_filename": model.get("source_filename"),
         "count": len(model.get("missing_material_rows") or [])}
        for model in result.get("models") or []
        if model.get("missing_material_rows")]
    unresolved_rows = [
        {"source_filename": model.get("source_filename"),
         "count": len(model.get("unresolved_materials") or [])}
        for model in result.get("models") or []
        if model.get("unresolved_materials")]
    return {
        "schema": ASSET_VERIFICATION_SCHEMA,
        "source_export_dir": str(output_dir),
        "mapping_path": "source_target_mapping.json",
        "binding_path": BINDING_FILENAME,
        "model_files_ok": not model_bad,
        "model_files_bad": model_bad,
        "models_checked": model_checked,
        "texture_files_ok": not texture_bad,
        "texture_files_bad": texture_bad,
        "textures_checked": texture_checked,
        "material_targets_ok": not material_missing,
        "material_targets_missing": material_missing,
        "material_targets_checked": material_checked,
        "owner_rows": len(owner_model_status),
        "owners_without_materialized_models": list(
            result.get("owners_without_materialized_models") or []),
        "unresolved_binding_owners": list(result.get("unresolved_binding_owners") or []),
        "owner_model_status": owner_model_status,
        "missing_material_rows": missing_rows,
        "unresolved_material_rows": unresolved_rows,
        "mapping_rows": {"models": sum(1 for model in result.get("models") or []
                                       if model.get("status") == MATERIALIZED_STATUS),
                         "textures": texture_checked},
        "status_counts": dict(result.get("model_status_counts") or {}),
        "runtime_ready": False,
        "scope": ("existence and recorded size for every materialized model, binding material "
                  "target and exported texture; the source archive is not re-read and no host "
                  "load or rendering is claimed"),
    }


IDENTITY_REBUILD_SCHEMA = EXPORT_IDENTITY_SCHEMA
IDENTITY_REBUILD_FILENAME = "vehicle_model_token_identity.json"
IDENTITY_REBUILD_SCOPE = (
    "identity join only: the source model token comes from the shared manifest's static capture "
    "(including the rows that inherit it), the target name from the export's own mapping row; no "
    "source archive is opened, no model or texture byte is copied or re-read, and the export's "
    "source_target_mapping.json is not modified")


def rebuild_vehicle_token_identity(export_dir: Path, manifest_path: Path,
                                   selectors: list[str] | None = None,
                                   dry_run: bool = False) -> dict[str, Any]:
    """Rebuild one existing export's model-token identity from the shared manifest.

    The join itself is ``resolve_cmbs_asset_variants.join_export_model_token_identity``
    -- the same implementation the row conversion calls in memory -- so a rebuilt
    identity document and a live conversion cannot disagree.  This wrapper adds
    this run's selection, the file-state check against the export directory and
    the rebuild provenance, and writes the document to
    ``export_dir/vehicle_model_token_identity.json``.  The export's
    ``source_target_mapping.json`` is never modified, no source archive is opened
    and no model or texture byte is copied or re-read.
    """
    manifest = read_json(manifest_path)
    mapping_path = export_dir / "source_target_mapping.json"
    mapping = read_json(mapping_path)
    selection: dict[str, Any] | None = None
    owner_ids: list[str] | None = None
    if selectors:
        selection = resolve_vehicle_samples(manifest, selectors)
        if selection["status"] != "RESOLVED":
            raise ValueError(
                "vehicle selection is not exactly resolvable: "
                f"unmatched={selection['unmatched']} ambiguous={selection['ambiguous']}")
        owner_ids = [sample["owner"] for sample in selection["samples"]]
    document = join_export_model_token_identity(
        manifest, mapping, export_dir=export_dir, owner_ids=owner_ids,
        mapping_origin=str(mapping_path))
    document["source_manifest"] = str(manifest_path)
    document["rebuild"] = {
        "source_export_dir": str(export_dir),
        "source_manifest": str(manifest_path),
        "selection": (None if selection is None
                      else selection.get("resolved_owner_ids")),
        "selection_status": (None if selection is None else selection.get("status")),
        "token_source": "vehicle_model_token_owners(shared manifest)",
        "models_copied": 0,
        "archive_reads": 0,
        "mapping_rewritten": False,
        "written": not dry_run,
        "scope": IDENTITY_REBUILD_SCOPE,
    }
    if not dry_run:
        target = export_dir / IDENTITY_REBUILD_FILENAME
        with target.open("w", encoding="utf-8") as stream:
            json.dump(document, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
    return document



def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, default=Path("aio/db/derived/resource_manifests/cmbs_to_cmsf2.json"))
    parser.add_argument("--output", type=Path, default=None,
                        help="export directory to create (a materialize run)")
    parser.add_argument("--rebuild-token-identity", action="store_true",
                        help="do not export: reconstruct the model-token identity of an existing "
                             "--export-dir from the shared manifest and its own mapping rows, and "
                             "write vehicle_model_token_identity.json there. Reads no archive and "
                             "copies no file; the export's source_target_mapping.json is untouched")
    parser.add_argument("--export-dir", type=Path, default=None,
                        help="existing vehicle asset export whose identity is rebuilt "
                             "(with --rebuild-token-identity)")
    parser.add_argument("--identity-out", type=Path, default=None,
                        help="identity document path for --rebuild-token-identity "
                             "(default: <export-dir>/vehicle_model_token_identity.json)")
    parser.add_argument("--dry-run", action="store_true",
                        help="with --rebuild-token-identity: print the rebuilt document without "
                             "writing it")
    parser.add_argument("--force", action="store_true", help="Allow deploying to existing directory")
    parser.add_argument("--tag-context", type=Path, metavar="JSON_PATH",
                        help="ordered JSON array of active tag strings, possibly []; selects the real "
                             "tagged BMP variant per logical request instead of collecting all candidates")
    parser.add_argument("--view-silhouettes", type=Path, metavar="EXTENSION_JSON",
                        help="primary_model_view_extension document (aio.primary-model-view-extension.v2) "
                             "whose declared source_stem/target_stem pairs are materialized as "
                             "silhouette <target_stem>.bmp through the same collector and selector the "
                             "vehicle rows use; pairs whose source entry is absent stay unresolved")
    parser.add_argument("--material-compatibility", type=Path, metavar="JSON_PATH",
                        help="explicit source material compatibility document; default is the sibling "
                             "cmbs_vehicle_material_compatibility.json of --manifest, with the "
                             "aio/db/derived/resource_manifests copy as fallback")
    parser.add_argument("--host-native-root", type=Path, metavar="DATA_DIR",
                        help="install Data directory holding the host *.brz archives, used only by "
                             "compatibility rows that declare their own source_texture_identity; "
                             "default is the tool-relative install Data directory")
    parser.add_argument("--vehicle", action="append", metavar="SELECTOR",
                        help="vehicle sample selector: owner id (vehicle:cmbs:34 or 34), source token "
                             "(lmtv) or display name. Repeatable; comma-separated values are accepted. "
                             "Selection narrows the manifest rows only, so a sample run and the full "
                             "batch use the same manifest, TOC index and native selector")
    parser.add_argument("--verify-bindings", action="store_true",
                        help="do not export: print a report joining an existing --output export's "
                             "vehicle_model_token_bindings.json, its source_target_mapping.json rows "
                             "and the files they name. Report only; the export run itself is the gate")
    parser.add_argument("--verification-out", type=Path, default=None,
                        help="with a materialize run: write a verification summary for the completed "
                             "export (file existence/size for its models, material targets and "
                             "textures, plus the owner_model_status block the vehicle row conversion "
                             "reads). Derived from this run's own rows; no source archive is re-read")
    args = parser.parse_args()
    if args.verify_bindings:
        if args.output is None:
            parser.error("--verify-bindings needs the existing export as --output")
        try:
            report = verify_vehicle_model_token_bindings(args.output)
        except (OSError, ValueError, KeyError, TypeError) as exc:
            parser.exit(2, f"verification refused: {exc}\n")
        print(json.dumps(report, ensure_ascii=False))
        return 0
    selectors = [item.strip() for value in (args.vehicle or []) for item in value.split(",")]
    selectors = [item for item in selectors if item]
    if args.rebuild_token_identity:
        if args.export_dir is None:
            parser.error("--rebuild-token-identity needs --export-dir")
        if args.output is not None:
            parser.error("--rebuild-token-identity and --output are two different runs")
        export_dir = args.export_dir.resolve()
        if not export_dir.is_dir():
            parser.error(f"--export-dir is not a directory: {export_dir}")
        try:
            document = rebuild_vehicle_token_identity(
                export_dir, args.manifest, selectors=selectors or None,
                dry_run=args.dry_run)
            if args.identity_out is not None and not args.dry_run:
                target = args.identity_out.resolve()
                target.parent.mkdir(parents=True, exist_ok=True)
                with target.open("w", encoding="utf-8") as stream:
                    json.dump(document, stream, indent=2, ensure_ascii=False)
                    stream.write("\n")
        except (OSError, ValueError, KeyError, TypeError) as exc:
            parser.exit(2, f"identity rebuild refused: {exc}\n")
        print(json.dumps({
            "schema": document["schema"],
            "source_export_dir": document["source_export_dir"],
            "identity_path": (None if args.dry_run else str(
                args.identity_out.resolve() if args.identity_out is not None
                else export_dir / IDENTITY_REBUILD_FILENAME)),
            "dry_run": bool(args.dry_run),
            "summary": document["summary"],
            "token_index_entries": len(document["token_index"]),
            "vehicles": [{"owner": row["owner"],
                          "source_model_token": row["source_model_token"],
                          "status": row["status"],
                          "target_model_token": (row.get("model") or {}).get("target_token"),
                          "blocker_codes": [blocker["code"] for blocker in row["blockers"]]}
                         for row in document["vehicles"]],
        }, indent=2))
        return 0
    if args.output is None:
        parser.error("--output is required for a materialize run "
                     "(use --rebuild-token-identity with --export-dir to rebuild identity only)")
    try:
        result = materialize(args.manifest, args.output, force=args.force,
                             tag_context=args.tag_context,
                             vehicles=selectors or None,
                             view_silhouette_extension=args.view_silhouettes,
                             material_compatibility=args.material_compatibility,
                             host_native_root=args.host_native_root)
        summary = {"output": str(args.output), "models": len(result["models"]),
                   "textures": len(result["textures"]), "model_status_counts": result["model_status_counts"],
                   "unresolved_bindings": len(result["unresolved_model_bindings"]),
                   "owners": len(result["owner_coverage"]),
                   "owners_without_materialized_models": result["owners_without_materialized_models"],
                   "vehicle_silhouettes": len(result["vehicle_silhouette_summary"]["unresolved"])
                                         + result["vehicle_silhouette_summary"]["materialized"],
                   "vehicle_silhouettes_materialized":
                       result["vehicle_silhouette_summary"]["materialized"],
                   "vehicle_silhouettes_unresolved":
                       len(result["vehicle_silhouette_summary"]["unresolved"]),
                   "vehicle_model_token_bindings": result["vehicle_model_token_bindings"]["summary"],
                   "primary_view_silhouettes": {
                       "pairs": result["primary_view_silhouette_summary"]["pairs"],
                       "materialized":
                           result["primary_view_silhouette_summary"]["materialized"],
                       "unresolved":
                           len(result["primary_view_silhouette_summary"]["unresolved"]),
                       "source_document":
                           result["primary_view_silhouette_summary"]["source_document"]},
                   "tag_context": None if args.tag_context is None else str(args.tag_context)}
        if result.get("sample_export"):
            summary["sample_export"] = result["sample_export"]
        if args.verification_out is not None:
            output = Path(args.output)
            verification = build_vehicle_asset_verification(
                result, output.resolve(), read_json(output / BINDING_FILENAME))
            target = args.verification_out.resolve()
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(json.dumps(verification, indent=2, ensure_ascii=False) + "\n",
                              encoding="utf-8")
            summary["verification_out"] = str(target)
        print(json.dumps(summary))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(2, f"refused: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
