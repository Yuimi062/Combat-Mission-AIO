#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Materialize the CMBS list icons the personnel-primary GetName consumer asks for.

The host asks for a unit's list icon as ``<GetName> green.bmp`` / ``<GetName>
yellow.bmp`` (``FUN_006c7580`` -> vtable ``+0x18`` -> ``" green"``/``" yellow"``
-> ``".bmp"``), and ``FUN_0068D8D0`` resolves that basename exactly through the
Data index with no same-name fallback.  A converted primary row's view stem is
namespaced (``aio_cmbs_<stem>``), so the only key that can answer the request is
the namespaced one: falling back to the host GetName would break the model
namespace those same rows carry (``aio_cmbs_<stem>.mdr``).

This producer writes one namespaced BMP per (row, suffix) from the source
archive bytes and never substitutes another file: a missing source icon is a
hard failure, not a skipped row.

Inputs are the rows actually installed by the runtime pack
(``data/name_view_union.json``) and the source resource manifest.  Offsets and
sha256 are resolved per run from that manifest, never hardcoded.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
AIO_ROOT = TOOLS_DIR.parent
DEFAULT_MANIFEST_DIR = AIO_ROOT / "db" / "derived" / "resource_manifests"
NAMESPACE_PREFIX = "aio_cmbs_"
SUFFIXES = ("green", "yellow")
CATALOG_SCHEMA = "aio.cmbs.primary-list-icons.v1"

from materialize_cmbs_counter_icons import (  # noqa: E402  (shared source rules)
    Blocked,
    _archive_index,
    _bmp_summary,
    _repo_relative,
    _select_exact,
    load_json,
    write_json,
)
from materialize_cmbs_bmp2m_slice import exact_entry_bytes  # noqa: E402


def _read_entry_bytes(entry: Dict[str, Any], toc_cache: Dict[str, List[Dict[str, Any]]]) -> bytes:
    """Read one resolved source entry through the shared archive reader.

    ``exact_entry_bytes`` is what the other producers use, so index-based
    archives (where the payload lives behind an index file rather than the main
    archive) resolve the same way here.
    """
    try:
        payload = exact_entry_bytes(entry, toc_cache)
    except (OSError, ValueError) as exc:
        raise Blocked("SOURCE_ICON_READ_ERROR", str(exc)) from None
    if len(payload) != int(entry["size"]):
        raise Blocked(
            "SOURCE_ICON_TRUNCATED",
            f"{entry.get('filename')} resolved to {len(payload)} of {entry['size']} bytes")
    return payload


def materialize(*, name_view_union: Path, source_manifests: Dict[str, Path],
                output_dir: Path) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Write every namespaced list icon and return (catalog, asset rows)."""
    document = load_json(name_view_union)
    rows = document.get("rows") or []
    if not rows:
        raise Blocked("NAME_VIEW_UNION_EMPTY", f"{name_view_union} declares no view row")

    targets: List[Tuple[str, str]] = []
    seen_stems: Dict[str, str] = {}
    skipped_non_namespaced: List[str] = []
    for row in rows:
        stem = str(row.get("target_stem") or "").strip()
        if not stem:
            raise Blocked("VIEW_ROW_STEM_MISSING",
                          f"view row {row.get('row_index')!r} declares no target_stem")
        if not stem.startswith(NAMESPACE_PREFIX):
            # Only namespaced rows carry a request key the host cannot already
            # answer; the rest keep the host's own icon and are recorded, never
            # silently dropped.
            skipped_non_namespaced.append(stem)
            continue
        source_stem = stem[len(NAMESPACE_PREFIX):]
        if not source_stem:
            raise Blocked("STEM_NOT_NAMESPACED", f"view row stem {stem!r} has no source stem")
        key = stem.casefold()
        if key in seen_stems:
            raise Blocked(
                "DUPLICATE_NAMESPACED_STEM",
                f"{seen_stems[key]!r} and {stem!r} differ only by case; the host index is "
                "case-insensitive, so one icon would shadow the other")
        seen_stems[key] = stem
        targets.append((stem, source_stem))
    if not targets:
        raise Blocked("NO_NAMESPACED_VIEW_ROW",
                      f"{name_view_union} declares no {NAMESPACE_PREFIX}* view row")

    title = str(document.get("source_title") or "cmbs").casefold()
    manifest_path = source_manifests.get(title)
    if manifest_path is None:
        raise Blocked("SOURCE_MANIFEST_MISSING",
                      f"no source resource manifest was supplied for title {title!r}")
    manifest = load_json(manifest_path)
    entries, toc_cache, indexed = _archive_index(manifest)

    textures_dir = output_dir / "assets" / "textures"
    textures_dir.mkdir(parents=True, exist_ok=True)

    assets: List[Dict[str, Any]] = []
    for target_stem, source_stem in targets:
        for suffix in SUFFIXES:
            lookup = f"{source_stem} {suffix}.bmp"
            resolution = _select_exact(entries, lookup)
            selected = resolution["selected"]
            payload = _read_entry_bytes(selected, toc_cache)
            summary = _bmp_summary(payload, f"{lookup} ({selected['archive']})")
            target_filename = f"{target_stem} {suffix}.bmp"
            target_path = textures_dir / target_filename
            target_path.write_bytes(payload)
            assets.append({
                "target_stem": target_stem,
                "source_stem": source_stem,
                "suffix": suffix,
                "target_filename": target_filename,
                "source_lookup": lookup,
                "source_archive": selected["archive"],
                "source_virtual_path": selected.get("virtual_path"),
                "source_offset": int(selected["offset"]),
                "source_size": int(selected["size"]),
                "size_bytes": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "archive_selection": resolution.get("archive_selection"),
                "bmp": summary,
            })

    expected_assets = len(targets) * len(SUFFIXES)
    if len(assets) != expected_assets:
        raise Blocked(
            "PRODUCED_ASSET_COUNT_MISMATCH",
            f"{len(targets)} namespaced stem(s) require {expected_assets} icon(s) but "
            f"{len(assets)} were produced")

    catalog = {
        "schema": CATALOG_SCHEMA,
        "source_title": document.get("source_title") or "cmbs",
        "name_view_union": _repo_relative(name_view_union),
        "source_manifest": _repo_relative(manifest_path),
        "source_archives_indexed": len(indexed),
        "request_template": "{namespaced_stem} green.bmp | {namespaced_stem} yellow.bmp",
        "stems": len(targets),
        "assets": len(assets),
        "skipped_non_namespaced_stems": skipped_non_namespaced,
        "suffixes": list(SUFFIXES),
        "rows": assets,
        "pack_integration": {
            "assets_subdir": "assets/textures",
            "archive": "the pack's canonical textures archive (single archive)",
            "requirements": [
                "every asset ships in the canonical textures archive; nothing reads "
                "assets/textures by path",
                "the archive entry name must equal the native request basename",
                "a same-name entry the export payload already carries may be reused only "
                "when its bytes are identical",
            ],
        },
    }
    return catalog, assets


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Materialize the namespaced CMBS list icons demanded by the "
                    "personnel-primary GetName consumer.")
    parser.add_argument("--name-view-union", type=Path,
                        default=AIO_ROOT.parent / "mods/cmbs_runtime/data/name_view_union.json")
    parser.add_argument("--source-manifest", type=Path, action="append", default=None,
                        help="TITLE=path to a source resource manifest; defaults to "
                             "aio/db/derived/resource_manifests/<title>_to_cmsf2.json")
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)

    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    manifests: Dict[str, Path] = {}
    for raw in args.source_manifest or []:
        text = str(raw)
        if "=" not in text:
            parser.error(f"--source-manifest must be TITLE=PATH, got {text!r}")
        title, path = text.split("=", 1)
        manifests[title.strip().casefold()] = Path(path).resolve()
    if not manifests:
        default = DEFAULT_MANIFEST_DIR / "cmbs_to_cmsf2.json"
        if not default.is_file():
            parser.error(f"no source manifest supplied and {default} does not exist")
        manifests["cmbs"] = default

    try:
        catalog, assets = materialize(name_view_union=args.name_view_union.resolve(),
                                      source_manifests=manifests,
                                      output_dir=output_dir)
    except Blocked as blocked:
        print(f"BLOCKED|{blocked.status}|{blocked.detail}")
        return 1

    write_json(output_dir / "primary_list_icons.json", catalog)
    sizes = {asset["size_bytes"] for asset in assets}
    print(f"OK|stems={catalog['stems']}|assets={catalog['assets']}|"
          f"sizes={sorted(sizes)}|archives={catalog['source_archives_indexed']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
