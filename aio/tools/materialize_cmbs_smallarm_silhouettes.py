#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Materialize the launcher/smallarm silhouette bitmaps a produced union row demands.

The host builds a weapon-detail image request through the same literal builder the
vehicle panel uses:

    0x006CE295  FUN_006cd770 -> FUN_005bb1e0 (vtable+0x18) reads SmallArm[row*0x1cc + 0x178]
    0x007BBEA0  "silhouette " + token   ; literal 0x00BABAF8, copied at 0x007BBF66..0x007BBF8D
    0x00607C60  archive/loose bitmap loader; appends ".bmp" (0x00BA61FC at 0x00607E6E)

The request string carries no directory and no namespace, so the archive entry name
must be exactly ``silhouette <engine token>.bmp``.  The engine token is the row's
own model tag text, which for an appended AIO row is the namespaced stem
``aio_cmbs_<tag>`` (see ``launcher_tag_view_mapping.v1`` / ``name_view_union.json``).

A token is served only when the source title carries an entry whose stem equals,
exactly and case-folded, one of the declared candidates for that launcher tag:

  * the source model stem the shared name-view producer namespaced for this tag
    (``shared_model_view_pack_assets.json`` ``pack_asset_index`` -> ``source.member``),
  * the ``source_tag`` the union tag entry declares,
  * fallback: the tag's own exact normalized ``source_name_text`` stem from
    ``smallarm_union["rows"]`` linked by ``u178 == tag_entry["index"]`` (for example
    ``"RPO-A"`` -> ``"rpo-a"``), applied only when all linked rows carry one
    unambiguous normalized ASCII stem.

A tag whose source carries no such entry is classified against the native
consumer paths verified in ``CM Shock Force 2.exe`` (and ``cmbs_unpacked.exe``):

  * ``CONSUMER_UNREACHABLE_MOUNTED_ONLY``: ``FUN_006cce20`` clears
    ``*(SpecialTeamView+0x50)=0`` whenever vehicle-mounted
    (``(team->vtable+0xe0)(0) != 0 && *(veh+0x110) == team``), rendering only the
    vehicle silhouette ``+0x4c`` via ``0x006cda5a``;
  * ``CONSUMER_UNREACHABLE_U28_ZERO``: when unmounted, ``FUN_006cce20`` populates
    ``+0x50`` via ``FUN_0070e540(0)`` or ``*(*(squad+0x29c)+0xe4)``, both gated on
    ``Launcher/HeavyLauncher::vtable+0x34`` (``0x005b37f0`` -> ``0x005bbc70``),
    which requires ``byte[SmallArm[row*0x1cc + 0x28]] != 0`` (``0x00C12398``).

Consumer-unreachable source-absent tags are recorded under
``consumer_unreachable_source_absent``; only consumer-reachable missing tags stay
in ``unresolved``.  Every row of ``smallarm_union["rows"]`` (including tag-zero
rows) is accounted for in ``row_coverage``.  Nothing is substituted: no blank
bitmap, no other weapon's silhouette, no near-miss stem.  A BMP that fails
header/self-size checks blocks the run instead of being shipped.

Outputs (under ``--output``):

  ``textures/silhouette aio_cmbs_<tag>.bmp``   verbatim source bytes
  ``smallarm_silhouettes.json``                aio.cmbs.smallarm-silhouettes.v1 catalog
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIR))

from materialize_cmbs_counter_icons import (  # noqa: E402
    Blocked,
    _archive_index,
    _bmp_summary,
    _select_exact,
    load_json,
    write_json,
)
from materialize_cmbs_bmp2m_slice import exact_entry_bytes  # noqa: E402

CATALOG_SCHEMA = "aio.cmbs.smallarm-silhouettes.v1"
UNION_SCHEMA = "aio.cmx2.smallarm-union.v1"
TAG_MAPPING_SCHEMA = "aio.cmx2.launcher-tag-view-mapping.v1"
PACK_ASSETS_SCHEMA = "aio.cmx2.shared-model-view-pack-assets.v1"

NATIVE_REQUEST_PREFIX = "silhouette "
NATIVE_EXTENSION = ".bmp"
AIO_TOKEN_PREFIX = "aio_cmbs_"

SMALLARM_ROW_STRIDE = 0x1CC
SMALLARM_U24_OFFSET = 0x24
SMALLARM_U28_OFFSET = 0x28
SMALLARM_TAG_OFFSET = 0x178

# The native request sites and consumer gates verified in Ghidra against
# /CM Shock Force 2.exe and /cmbs_unpacked.exe.
REQUEST_SITES = (
    "0x007BBEA0 builds \"silhouette \" + token (literal 0x00BABAF8, copied "
    "0x007BBF66..0x007BBF8D, append 0x007BBFA6)",
    "0x00607C60 appends \".bmp\" (0x00BA61FC used at 0x00607E6E); returns an empty "
    "non-crashing Image via 0x00608220(0)/0x00608340 when 0x0068D8D0 returns -1",
)

CONSUMER_EVIDENCE = {
    "cmsf2_silhouette_builder": (
        "FUN_007bbea0 (0x007BBEA0) prepends \"silhouette \" (0x00BABAF8) and calls "
        "FUN_00607c60 (0x00607C60), which appends \".bmp\" (0x00BA61FC at 0x00607E6E)"
    ),
    "cmsf2_callers": (
        "0x006cda5a (FUN_006cd770 vehicle +0x4c)",
        "0x006ce295 (FUN_006cd770 SpecialTeamView+0x50 via Launcher::vtable+0x18 FUN_005bb1e0)",
        "0x006e3299 (FUN_006e3200 OnMapSupport)",
        "0x006e5a26 (FUN_006e59a0 Artillery/Ground Support)",
        "0x006e8a5d (FUN_006e89d0 Air Support)",
    ),
    "cmbs_callers": (
        "0x006d5e88 (FUN_006d5b70 -> FUN_007c4370)",
        "0x006d66cf (FUN_006d5b70 -> FUN_007c4370)",
        "0x006eb799 (FUN_006eb700 -> FUN_007c4370)",
        "0x006edf16 (FUN_006ede90 -> FUN_007c4370)",
        "0x006f0f9e (FUN_006f0f10 -> FUN_007c4370)",
    ),
    "mounted_only_gate": (
        "FUN_006cce20 (SpecialTeamView::Update) clears *(SpecialTeamView+0x50)=0 at "
        "0x006ccf48 whenever (team->vtable+0xe0)(0) != 0 (0x006ccee0) and "
        "*(veh+0x110) == team (0x006cceed), rendering vehicle silhouette +0x4c only "
        "at 0x006cda5a; class-2 mounted launchers (FUN_00757B80 case 4 -> FUN_005BACA0) "
        "never pass a smallarm stem to FUN_007bbea0"
    ),
    "u28_zero_gate": (
        "When unmounted (+0x4c==0 and team[0x56]==0), FUN_006cce20 populates +0x50 via "
        "FUN_0070e540(0) (0x006ccf16, testing soldier+0x538/+0x53c/+0x540 at "
        "0x0070e56a/0x0070e587/0x0070e5a4) or *(*(squad+0x29c)+0xe4) "
        "(0x006ccf22..0x006ccf43), BOTH gated on Launcher/HeavyLauncher::vtable+0x34 "
        "(0x005b37f0, vtable 0x00B99654/0x00B99AB4) -> vtable+0x84 (0x005bbc70), which "
        "tests byte[SmallArm[row*0x1cc + 0x28]] != 0 (0x00C12398 == 0x00C12370 + 0x28); "
        "rows with +0x28 == 0 (u28 == 0) always return 0 (false) from vtable+0x34"
    ),
    "token_reader": (
        "FUN_006cd770 @0x006ce28b..0x006ce295 calls (SpecialTeamView+0x50)->vtable+0x18 "
        "(FUN_005bb1e0 @0x005BB1E0), indexing SmallArm[row*0x1cc + 0x178] (0x00C124E8) "
        "into name-view table 0x00A86F64 (stride 0x30) and passing the stem to FUN_007bbea0"
    ),
}


def _normalize_source_name_stem(name: Any) -> Optional[str]:
    """Normalize a row's own ``source_name_text`` into an exact ASCII stem."""
    if not isinstance(name, str):
        return None
    collapsed = " ".join(name.strip().split()).lower()
    if not collapsed or "/" in collapsed or "\\" in collapsed:
        return None
    try:
        collapsed.encode("ascii")
    except UnicodeEncodeError:
        return None
    return collapsed


def _tag_entries(union: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The union's launcher tags in their shipped order."""
    entries = union.get("tag_entries")
    if not isinstance(entries, list) or not entries:
        raise Blocked("UNION_TAG_ENTRIES_MISSING",
                      "the smallarm union carries no tag_entries array")
    result: List[Dict[str, Any]] = []
    for position, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise Blocked("UNION_TAG_ENTRY_INVALID",
                          f"tag_entries[{position}] is not an object")
        target = entry.get("target_stem") or entry.get("name")
        if not isinstance(target, str) or not target:
            raise Blocked("UNION_TAG_ENTRY_INVALID",
                          f"tag_entries[{position}] names no target_stem")
        result.append({
            "position": position,
            "target_stem": target,
            "source_tag": entry.get("source_tag"),
            "index": entry.get("index"),
            "status": entry.get("status"),
            "model_required": (entry.get("model_required")
                               if "model_required" in entry else None),
            "requirement_basis": entry.get("requirement_basis"),
            "demand_role": entry.get("demand_role"),
            "usages": entry.get("usages"),
            "target_model_filename": entry.get("target_model_filename"),
        })
    return result


def _union_rows(union: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Decode every row of ``smallarm_union["rows"]`` with consumer-gate fields."""
    raw_rows = union.get("rows")
    if raw_rows is None:
        return []
    if not isinstance(raw_rows, list):
        raise Blocked("UNION_ROWS_INVALID",
                      "the smallarm union's rows field is not an array")
    d40_targets = union.get("d40_class_targets")
    if not isinstance(d40_targets, dict):
        d40_targets = {}
    tag_zero_by_sid: Dict[int, Dict[str, Any]] = {}
    for entry in union.get("tag_zero_rows") or []:
        if isinstance(entry, dict) and type(entry.get("source_smallarm_id")) is int:
            tag_zero_by_sid[entry["source_smallarm_id"]] = entry

    decoded: List[Dict[str, Any]] = []
    for position, row in enumerate(raw_rows):
        if not isinstance(row, dict):
            raise Blocked("UNION_ROW_INVALID",
                          f"rows[{position}] is not an object")
        row_hex = row.get("row_hex")
        if not isinstance(row_hex, str):
            raise Blocked("UNION_ROW_INVALID",
                          f"rows[{position}] carries no row_hex")
        try:
            payload = bytes.fromhex(row_hex)
        except ValueError as exc:
            raise Blocked("UNION_ROW_INVALID",
                          f"rows[{position}] row_hex is invalid: {exc}") from None
        if len(payload) < SMALLARM_ROW_STRIDE:
            raise Blocked("UNION_ROW_INVALID",
                          f"rows[{position}] is {len(payload)} bytes; expected at least "
                          f"{SMALLARM_ROW_STRIDE}")
        u24 = struct.unpack_from("<I", payload, SMALLARM_U24_OFFSET)[0]
        u28 = struct.unpack_from("<I", payload, SMALLARM_U28_OFFSET)[0]
        u28_byte = payload[SMALLARM_U28_OFFSET]
        u178 = struct.unpack_from("<I", payload, SMALLARM_TAG_OFFSET)[0]
        sid = row.get("source_smallarm_id")
        target_meta = d40_targets.get(str(sid)) if sid is not None else None
        if not isinstance(target_meta, dict):
            target_meta = {}
        tz_meta = tag_zero_by_sid.get(sid) if type(sid) is int else None
        if tz_meta is None:
            tz_meta = {}
        d40_ids = target_meta.get("d40_ids")
        if not isinstance(d40_ids, list):
            d40_ids = tz_meta.get("d40_ids") if isinstance(tz_meta.get("d40_ids"), list) else []
        model_required = (
            target_meta.get("model_required")
            if "model_required" in target_meta
            else tz_meta.get("model_required")
        )
        requirement_basis = (
            target_meta.get("requirement_basis")
            or tz_meta.get("requirement_basis")
        )
        decoded.append({
            "position": position,
            "union_row_index": row.get("index"),
            "row_id": row.get("row_id"),
            "source_smallarm_id": sid,
            "source_name_text": row.get("source_name_text"),
            "normalized_source_name_stem": _normalize_source_name_stem(
                row.get("source_name_text")),
            "u24": u24,
            "u28": u28,
            "byte_plus_0x28": u28_byte,
            "u178": u178,
            "d40_ids": list(d40_ids),
            "row_model_required": model_required,
            "row_requirement_basis": requirement_basis,
            "tag_zero_mounted_only": bool(
                target_meta.get("tag_zero_mounted_only") or tz_meta),
        })
    return decoded


def _model_source_stems(pack_assets: Optional[Dict[str, Any]]) -> Dict[str, List[str]]:
    """Map ``aio_cmbs_<tag>.mdr`` -> the source member stem it was staged from."""
    stems: Dict[str, List[str]] = {}
    if not isinstance(pack_assets, dict):
        return stems
    for row in pack_assets.get("pack_asset_index") or []:
        if not isinstance(row, dict) or row.get("kind") != "launcher_tag":
            continue
        filename = row.get("filename")
        source = row.get("source") or {}
        member = source.get("member")
        if not isinstance(filename, str) or not isinstance(member, str):
            continue
        if not filename.casefold().endswith(".mdr"):
            continue
        stem = Path(member.replace("\\", "/")).name
        if stem.casefold().endswith(".mdr"):
            stem = stem[:-4]
        stems.setdefault(filename.casefold(), []).append(stem)
    return stems


def _candidate_records(
    tag: Dict[str, Any],
    source_stems: Dict[str, List[str]],
    linked_rows: Sequence[Dict[str, Any]],
) -> List[Dict[str, str]]:
    """The ordered candidate stems and resolution bases for one launcher tag.

    Order:
      1. ``source_model_member_stem`` from ``shared_model_view_pack_assets.json``;
      2. ``source_tag`` from ``smallarm_union["tag_entries"]``;
      3. ``linked_row_source_name_text`` fallback from ``smallarm_union["rows"]``
         linked by ``u178 == tag_entry["index"]`` (applied only when all linked
         rows share one unambiguous normalized ASCII stem).
    """
    target = tag["target_stem"]
    ordered: List[Dict[str, str]] = []
    seen_casefold: set = set()

    def _add(stem: Any, basis: str) -> None:
        if not isinstance(stem, str) or not stem:
            return
        key = stem.casefold()
        if key in seen_casefold:
            return
        seen_casefold.add(key)
        ordered.append({"candidate": stem, "basis": basis})

    for stem in source_stems.get((target + ".mdr").casefold(), []):
        _add(stem, "source_model_member_stem")
    _add(tag.get("source_tag"), "source_tag")

    distinct_name_stems: List[str] = []
    for row in linked_rows:
        norm = row.get("normalized_source_name_stem")
        if isinstance(norm, str) and norm and norm not in distinct_name_stems:
            distinct_name_stems.append(norm)
    if len(distinct_name_stems) == 1:
        _add(distinct_name_stems[0], "linked_row_source_name_text")
    return ordered


def _classify_row(
    row: Dict[str, Any],
    *,
    tags_by_index: Dict[int, Dict[str, Any]],
    materialized_by_tag_index: Dict[int, Dict[str, Any]],
    demanded_stems: Optional[set],
) -> Dict[str, Any]:
    """Classify one ``smallarm_union["rows"]`` entry across all coverage states."""
    u178 = row["u178"]
    u28_byte = row["byte_plus_0x28"]
    tag = tags_by_index.get(u178) if u178 != 0 else None
    asset = materialized_by_tag_index.get(u178) if u178 != 0 else None
    target_stem = tag["target_stem"] if tag is not None else None
    source_tag = tag.get("source_tag") if tag is not None else None

    if u178 == 0:
        if row["row_model_required"] is False or row["tag_zero_mounted_only"]:
            classification = "CONSUMER_UNREACHABLE_MOUNTED_ONLY"
            consumer_reachable: Optional[bool] = False
            consumer_gate = "TAG_ZERO_MOUNTED_ONLY_CLEARS_PLUS_0X50"
            evidence = [
                "u178 == 0 (tag_zero_rows; station_class2_mounted only, d40_ids=[])",
                CONSUMER_EVIDENCE["mounted_only_gate"],
            ]
        else:
            classification = "UNRESOLVED_TAG_ZERO"
            consumer_reachable = True
            consumer_gate = "TAG_ZERO_WITH_REQUIRED_OR_UNKNOWN_CONSUMER"
            evidence = ["u178 == 0 without mounted-only provenance"]
    elif asset is not None:
        classification = "MATERIALIZED"
        if row["row_model_required"] is False:
            consumer_reachable = False
            consumer_gate = "MOUNTED_ONLY_ROW_SHARES_MATERIALIZED_TAG"
            evidence = [
                f"tag {target_stem} materialized via {asset['resolution_basis']}",
                CONSUMER_EVIDENCE["mounted_only_gate"],
            ]
        elif u28_byte == 0:
            consumer_reachable = False
            consumer_gate = "U28_ZERO_VTABLE_0X34_RETURNS_FALSE"
            evidence = [
                f"tag {target_stem} materialized via {asset['resolution_basis']}",
                CONSUMER_EVIDENCE["u28_zero_gate"],
            ]
        else:
            consumer_reachable = True
            consumer_gate = "REACHABLE_UNMOUNTED_U28_NONZERO"
            evidence = [
                f"tag {target_stem} materialized via {asset['resolution_basis']}",
                CONSUMER_EVIDENCE["token_reader"],
                CONSUMER_EVIDENCE["cmsf2_silhouette_builder"],
            ]
    elif demanded_stems is not None and target_stem not in demanded_stems:
        classification = "NOT_DEMANDED"
        consumer_reachable = None
        consumer_gate = "EXCLUDED_BY_TARGET_STEM_FILTER"
        evidence = []
    elif (row["row_model_required"] is False
          or (tag is not None and tag.get("model_required") is False)):
        classification = "CONSUMER_UNREACHABLE_MOUNTED_ONLY"
        consumer_reachable = False
        consumer_gate = "MOUNTED_ONLY_CLEARS_PLUS_0X50"
        evidence = [CONSUMER_EVIDENCE["mounted_only_gate"]]
    elif u28_byte == 0:
        classification = "CONSUMER_UNREACHABLE_U28_ZERO"
        consumer_reachable = False
        consumer_gate = "U28_ZERO_VTABLE_0X34_RETURNS_FALSE"
        evidence = [CONSUMER_EVIDENCE["u28_zero_gate"]]
    else:
        classification = "UNRESOLVED_SOURCE_ABSENT"
        consumer_reachable = True
        consumer_gate = "REACHABLE_UNMOUNTED_U28_NONZERO"
        evidence = [
            CONSUMER_EVIDENCE["token_reader"],
            CONSUMER_EVIDENCE["cmsf2_silhouette_builder"],
        ]

    return {
        "union_row_index": row["union_row_index"],
        "row_id": row["row_id"],
        "source_smallarm_id": row["source_smallarm_id"],
        "source_name_text": row["source_name_text"],
        "normalized_source_name_stem": row["normalized_source_name_stem"],
        "u24": row["u24"],
        "u28": row["u28"],
        "byte_plus_0x28": u28_byte,
        "u178": u178,
        "target_stem": target_stem,
        "source_tag": source_tag,
        "tag_zero_mounted_only": row["tag_zero_mounted_only"],
        "d40_ids": row["d40_ids"],
        "row_model_required": row["row_model_required"],
        "row_requirement_basis": row["row_requirement_basis"],
        "classification": classification,
        "consumer_reachable": consumer_reachable,
        "consumer_gate": consumer_gate,
        "materialized_target_filename": (
            asset["target_filename"] if asset is not None else None),
        "resolution_basis": (
            asset["resolution_basis"] if asset is not None else None),
        "source_archive_path": (
            asset["source_archive_path"] if asset is not None else None),
        "source_virtual_path": (
            asset["source_virtual_path"] if asset is not None else None),
        "materialized_with_u28_zero_gate": bool(
            asset is not None and u28_byte == 0),
        "ghidra_evidence": evidence,
    }


def materialize(union_path: Path,
                source_manifest_path: Path,
                output_dir: Path,
                pack_assets_path: Optional[Path] = None,
                demanded: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """Produce the launcher silhouettes the union's tags demand.

    ``demanded`` narrows the run to those target stems (``aio_cmbs_<tag>`` form);
    a demanded stem the union does not declare is reported, and a declared tag the
    source cannot serve is classified as consumer-unreachable (when proven
    unreachable by native consumer gates) or left in ``unresolved``.
    """
    union_path = Path(union_path)
    source_manifest_path = Path(source_manifest_path)
    union = load_json(union_path)
    if not isinstance(union, dict):
        raise Blocked("UNION_DOCUMENT_INVALID", f"{union_path} is not a JSON object")
    if union.get("schema") != UNION_SCHEMA:
        raise Blocked("UNION_DOCUMENT_INVALID",
                      f"{union_path} declares schema {union.get('schema')!r}, not {UNION_SCHEMA}")

    tags = _tag_entries(union)
    tags_by_index: Dict[int, Dict[str, Any]] = {}
    for tag in tags:
        idx = tag.get("index")
        if type(idx) is int:
            tags_by_index[idx] = tag

    union_rows = _union_rows(union)
    rows_by_tag_index: Dict[int, List[Dict[str, Any]]] = {}
    for row in union_rows:
        u178 = row["u178"]
        if u178 != 0:
            if u178 not in tags_by_index:
                raise Blocked(
                    "UNION_ROW_TAG_MISSING",
                    f"smallarm_union row source_smallarm_id={row['source_smallarm_id']} "
                    f"({row['source_name_text']!r}) references +0x178={u178}, which is "
                    "absent from tag_entries")
            rows_by_tag_index.setdefault(u178, []).append(row)

    wanted: Optional[set] = None
    if demanded is not None:
        wanted = {str(value) for value in demanded}
        selected = [tag for tag in tags if tag["target_stem"] in wanted]
        absent_from_union = sorted(wanted - {tag["target_stem"] for tag in selected})
    else:
        selected = list(tags)
        absent_from_union = []

    pack_assets = load_json(Path(pack_assets_path)) if pack_assets_path else None
    if pack_assets is not None and not isinstance(pack_assets, dict):
        raise Blocked("PACK_ASSETS_INVALID",
                      f"{pack_assets_path} is not a JSON object")
    if pack_assets is not None and pack_assets.get("schema") != PACK_ASSETS_SCHEMA:
        raise Blocked("PACK_ASSETS_INVALID",
                      f"{pack_assets_path} declares schema {pack_assets.get('schema')!r}, "
                      f"not {PACK_ASSETS_SCHEMA}")
    source_stems = _model_source_stems(pack_assets)

    source_manifest = load_json(source_manifest_path)
    if not isinstance(source_manifest, dict):
        raise Blocked("SOURCE_MANIFEST_INVALID",
                      f"{source_manifest_path} is not a JSON object")
    entries, toc_cache, _indexed = _archive_index(source_manifest)

    assets: List[Dict[str, Any]] = []
    unresolved: List[Dict[str, Any]] = []
    consumer_unreachable_source_absent: List[Dict[str, Any]] = []
    materialized_by_tag_index: Dict[int, Dict[str, Any]] = {}

    for tag in selected:
        target_stem = tag["target_stem"]
        tag_index = tag.get("index")
        linked_rows = (
            rows_by_tag_index.get(tag_index, []) if type(tag_index) is int else [])
        candidate_records = _candidate_records(tag, source_stems, linked_rows)
        candidates = [item["candidate"] for item in candidate_records]
        linked_sids = [
            row["source_smallarm_id"] for row in linked_rows
            if row.get("source_smallarm_id") is not None
        ]
        linked_names = [
            row["source_name_text"] for row in linked_rows
            if isinstance(row.get("source_name_text"), str)
        ]

        if not candidate_records:
            failure_status = "NO_DECLARED_SOURCE_STEM"
            tried: List[Dict[str, Any]] = []
            selection = None
            matched_candidate = None
            matched_basis = None
        else:
            failure_status = "SOURCE_SILHOUETTE_NOT_FOUND"
            selection = None
            tried = []
            matched_candidate = None
            matched_basis = None
            for item in candidate_records:
                candidate = item["candidate"]
                lookup = f"{NATIVE_REQUEST_PREFIX}{candidate}{NATIVE_EXTENSION}"
                exact = entries.get(lookup.casefold())
                tried.append({
                    "candidate": candidate,
                    "basis": item["basis"],
                    "request": lookup,
                    "exact_toc_matches": len(exact or []),
                })
                if not exact:
                    continue
                try:
                    found = _select_exact(entries, lookup)
                except Blocked as exc:
                    tried[-1]["selection_status"] = exc.status
                    continue
                selection = found
                matched_candidate = candidate
                matched_basis = item["basis"]
                break

        if selection is None:
            is_mounted_only = (
                tag.get("model_required") is False
                or (bool(linked_rows)
                    and all(row.get("row_model_required") is False for row in linked_rows))
            )
            is_u28_zero = (
                bool(linked_rows)
                and all(row.get("byte_plus_0x28") == 0 for row in linked_rows)
            )
            base_record = {
                "position": tag["position"],
                "target_stem": target_stem,
                "source_tag": tag.get("source_tag"),
                "index": tag_index,
                "status": failure_status,
                "model_required": tag.get("model_required"),
                "target_model_filename": tag.get("target_model_filename"),
                "candidates": candidates,
                "candidate_sources": candidate_records,
                "attempts": tried,
                "linked_source_smallarm_ids": linked_sids,
                "linked_source_name_texts": linked_names,
            }
            if is_mounted_only:
                consumer_unreachable_source_absent.append({
                    **base_record,
                    "classification": "CONSUMER_UNREACHABLE_MOUNTED_ONLY",
                    "consumer_reachable": False,
                    "consumer_gate": "MOUNTED_ONLY_CLEARS_PLUS_0X50",
                    "ghidra_evidence": [CONSUMER_EVIDENCE["mounted_only_gate"]],
                    "detail": (
                        "the source title carries no exact silhouette entry for any "
                        "declared stem of this tag, and all usages are vehicle-mounted "
                        "only so FUN_006cce20 clears SpecialTeamView+0x50=0 and never "
                        "passes a smallarm stem to FUN_007bbea0"),
                })
            elif is_u28_zero:
                consumer_unreachable_source_absent.append({
                    **base_record,
                    "classification": "CONSUMER_UNREACHABLE_U28_ZERO",
                    "consumer_reachable": False,
                    "consumer_gate": "U28_ZERO_VTABLE_0X34_RETURNS_FALSE",
                    "linked_rows_gate_values": [
                        {
                            "source_smallarm_id": row["source_smallarm_id"],
                            "source_name_text": row["source_name_text"],
                            "u24": row["u24"],
                            "u28": row["u28"],
                            "byte_plus_0x28": row["byte_plus_0x28"],
                        }
                        for row in linked_rows
                    ],
                    "ghidra_evidence": [CONSUMER_EVIDENCE["u28_zero_gate"]],
                    "detail": (
                        "the source title carries no exact silhouette entry for any "
                        "declared stem of this tag, and every linked row has "
                        "byte +0x28 == 0 (u28 == 0) so Launcher/HeavyLauncher::vtable+0x34 "
                        "(0x005b37f0 -> 0x005bbc70) always returns false and "
                        "SpecialTeamView+0x50 can never select it"),
                })
            else:
                unresolved.append({
                    **base_record,
                    "consumer_reachable": True,
                    "detail": (
                        "the union tag and the shared pack asset index declare no source "
                        "stem for this tag, so no silhouette request can be named"
                        if failure_status == "NO_DECLARED_SOURCE_STEM"
                        else "the source title carries no exact silhouette entry for any "
                             "declared stem of this tag; nothing was substituted"),
                })
            continue

        target_name = (
            f"{NATIVE_REQUEST_PREFIX}"
            f"{AIO_TOKEN_PREFIX}"
            f"{target_stem[len(AIO_TOKEN_PREFIX):] if target_stem.startswith(AIO_TOKEN_PREFIX) else target_stem}"
            f"{NATIVE_EXTENSION}"
        )
        payload = exact_entry_bytes(selection["selected"], toc_cache)
        summary = _bmp_summary(payload, target_name)
        digest = hashlib.sha256(payload).hexdigest()
        target = Path(output_dir) / "textures" / target_name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(payload)
        asset_entry = {
            "filename": f"{NATIVE_REQUEST_PREFIX}{matched_candidate}{NATIVE_EXTENSION}",
            "target_filename": target_name,
            "target_stem": target_stem,
            "source_tag": tag.get("source_tag"),
            "source_stem": matched_candidate,
            "resolution_basis": matched_basis,
            "candidates": candidates,
            "candidate_sources": candidate_records,
            "union_index": tag_index,
            "linked_source_smallarm_ids": linked_sids,
            "linked_source_name_texts": linked_names,
            "type": "smallarm_silhouette",
            "status": "SOURCE_MATERIALIZED_RUNTIME_UNVERIFIED",
            "size_bytes": len(payload),
            "sha256": digest,
            "bmp": summary,
            "source_archive_path": selection["selected"].get("archive_path"),
            "source_virtual_path": selection["selected"].get("virtual_path"),
            "source_offset": selection["selected"].get("offset"),
            "source_size": selection["selected"].get("size"),
            "source_matches": len(selection.get("source_matches") or []),
            "archive_selection": selection.get("archive_selection"),
        }
        assets.append(asset_entry)
        if type(tag_index) is int:
            materialized_by_tag_index[tag_index] = asset_entry

    row_coverage = [
        _classify_row(
            row,
            tags_by_index=tags_by_index,
            materialized_by_tag_index=materialized_by_tag_index,
            demanded_stems=wanted,
        )
        for row in union_rows
    ]
    row_counts = {
        "total_rows": len(row_coverage),
        "nonzero_tag_rows": sum(1 for row in row_coverage if row["u178"] != 0),
        "tag_zero_rows": sum(1 for row in row_coverage if row["u178"] == 0),
        "materialized_rows": sum(
            1 for row in row_coverage if row["classification"] == "MATERIALIZED"),
        "materialized_tags": len(assets),
        "materialized_with_u28_zero_gate_rows": sum(
            1 for row in row_coverage if row["materialized_with_u28_zero_gate"]),
        "consumer_unreachable_rows": sum(
            1 for row in row_coverage
            if row["classification"] in (
                "CONSUMER_UNREACHABLE_MOUNTED_ONLY",
                "CONSUMER_UNREACHABLE_U28_ZERO",
            )),
        "consumer_unreachable_mounted_only_rows": sum(
            1 for row in row_coverage
            if row["classification"] == "CONSUMER_UNREACHABLE_MOUNTED_ONLY"),
        "consumer_unreachable_u28_zero_rows": sum(
            1 for row in row_coverage
            if row["classification"] == "CONSUMER_UNREACHABLE_U28_ZERO"),
        "consumer_unreachable_source_absent_tags": len(
            consumer_unreachable_source_absent),
        "consumer_reachable_unresolved_tags": len(unresolved),
        "unresolved_rows": sum(
            1 for row in row_coverage
            if row["classification"] in (
                "UNRESOLVED_SOURCE_ABSENT",
                "UNRESOLVED_TAG_ZERO",
            )),
    }

    runtime_ready = (
        len(unresolved) == 0
        and len(absent_from_union) == 0
        and row_counts["unresolved_rows"] == 0
    )

    catalog = {
        "schema": CATALOG_SCHEMA,
        "source_title": union.get("source_title"),
        "target_title": union.get("target_title"),
        "union_document": union_path.name,
        "union_document_path": str(union_path),
        "pack_asset_index_path": str(pack_assets_path) if pack_assets_path else None,
        "native_request_prefix": NATIVE_REQUEST_PREFIX,
        "native_extension": NATIVE_EXTENSION,
        "aio_token_prefix": AIO_TOKEN_PREFIX,
        "request_sites": list(REQUEST_SITES),
        "consumer_evidence": CONSUMER_EVIDENCE,
        "resolution_rule": (
            "exact case-folded source entry \"silhouette <stem>.bmp\" where <stem> is a "
            "declared identity of the tag in priority order: (1) source model member stem "
            "from shared_model_view_pack_assets.json, (2) union tag_entries[].source_tag, "
            "(3) exact normalized source_name_text from smallarm_union['rows'] linked by "
            "u178 == tag_entry['index'] when all linked rows carry one unambiguous ASCII "
            "stem; no near-miss, no cross-weapon substitution, no fake host bitmap"),
        "demanded_target_stems": [tag["target_stem"] for tag in selected],
        "demanded_absent_from_union": absent_from_union,
        "declared_tags": len(tags),
        "materialized": len(assets),
        "unresolved": unresolved,
        "consumer_unreachable_source_absent": consumer_unreachable_source_absent,
        "row_coverage_summary": row_counts,
        "row_coverage": row_coverage,
        "assets": assets,
        "note": (
            "each entry name is the exact basename the native consumer assembles from the "
            "row's engine token; the pack declares the archive as its only route (no loose "
            "copy). Static/offline materialization: unresolved holds only consumer-reachable "
            "missing tags (runtime_ready is True when unresolved is empty); tags proven "
            "unreachable by FUN_006cce20 mounted-only +0x50=0 or vtable+0x34 (0x005b37f0 -> "
            "0x005bbc70) byte +0x28==0 live in consumer_unreachable_source_absent, and all "
            "smallarm_union rows (including tag-zero rows) are classified in row_coverage"),
        "runtime_ready": runtime_ready,
    }
    write_json(Path(output_dir) / "smallarm_silhouettes.json", catalog)
    return catalog


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--union", type=Path, required=True,
                        help="aio.cmx2.smallarm-union.v1 the pack ships as data/smallarm_union.json")
    parser.add_argument("--source-manifest", type=Path, required=True,
                        help="cmx2-aio-resource-manifest/v1 with the source title's archives")
    parser.add_argument("--pack-asset-index", type=Path, default=None,
                        help="aio.cmx2.shared-model-view-pack-assets.v1; its pack_asset_index "
                             "names the source member each namespaced launcher model came from")
    parser.add_argument("--output", type=Path, required=True,
                        help="isolated export directory for textures/ and the catalog")
    parser.add_argument("--target-stem", action="append", default=None,
                        help="narrow the run to one aio_cmbs_<tag> target stem (repeatable)")
    args = parser.parse_args(argv)
    try:
        catalog = materialize(
            union_path=args.union, source_manifest_path=args.source_manifest,
            output_dir=args.output, pack_assets_path=args.pack_asset_index,
            demanded=args.target_stem)
    except Blocked as exc:
        print(f"BLOCKED {exc.status}: {exc.detail}", file=sys.stderr)
        return 2
    summary = catalog["row_coverage_summary"]
    print(
        f"materialized {catalog['materialized']} of {catalog['declared_tags']} launcher tags "
        f"({summary['materialized_rows']}/{summary['total_rows']} union rows); "
        f"consumer_unreachable_source_absent {len(catalog['consumer_unreachable_source_absent'])} "
        f"tags ({summary['consumer_unreachable_rows']} rows including tag-zero); "
        f"unresolved {len(catalog['unresolved'])}; runtime_ready={catalog['runtime_ready']}"
    )
    for row in catalog["consumer_unreachable_source_absent"]:
        print(f"  CONSUMER_UNREACHABLE {row['target_stem']} ({row['classification']})")
    for row in catalog["unresolved"]:
        print(f"  UNRESOLVED {row['target_stem']} ({row['status']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())