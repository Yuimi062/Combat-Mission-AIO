#!/usr/bin/env python3
"""Build a bracket-[tag]-isolated visual theme .brz archive from a source CMx2 Data/ dir.

Scans host Data/*.brz (excluding z_aio_*.brz) for native .bmp basenames, selects
colliding visual-environment .bmp textures from source Data/*.brz (latest patch
wins by sorted archive path order), renames each entry to `<stem> [<tag>].bmp`
(merging cleanly inside existing `[...]` tags when present), and packs them via
brz_tool without touching non-visual files (.txt, .mdr, .mds, .wav, UI).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import brz_tool  # noqa: E402
from parse_mdr_native_strings import CMBS_RIGID_PROFILE, parse as parse_mdr  # noqa: E402

MOD_TAG_RE = re.compile(r"^[A-Za-z0-9_-]+$")
EXISTING_TAG_BLOCK_RE = re.compile(r"^(.*?)\s*\[([^\[\]]+)\]$")
STRING_FIELD_RE = re.compile(r"record\[(\d+)\]\.rigid\.string_1\Z")

SHARED_FLAVOR_STEMS_1_TO_24: tuple[str, ...] = (
    "aircon",
    "atm",
    "barrel",
    "bench",
    "bin",
    "crate",
    "drum",
    "fountain",
    "junk",
    "log",
    "manhole",
    "pallet",
    "pole",
    "pond",
    "roadsign",
    "rock",
    "sack",
    "shelter",
    "streetlight",
    "streetlightb",
    "stump",
    "telephonepole",
    "tire",
    "trafficlight",
)

VISUAL_ENV_PREFIXES: tuple[str, ...] = (
    "ground ",
    "tree",
    "bush",
    "facade",
    "roof",
    "sky",
    "horizon",
    "water",
    "wall",
    "hedge",
    "bocage",
    "road",
    "rail",
    "bridge",
    "balcony",
    "door",
    "window",
    "detail",
    "rubble",
    "dirt",
    "grass",
    "mud",
    "sand",
    "snow",
    "pavement",
    "cobble",
    "cliff",
    "rock",
    "marsh",
    "swamp",
    "crop",
    "plowed",
    "brush",
    "forest",
    "woods",
    "foliage",
    "bark",
    "leaf",
    "leaves",
    "branch",
    "trunk",
)


def normalize_mod_tag(raw_tag: str) -> str:
    tag = raw_tag.strip()
    if not tag or not MOD_TAG_RE.fullmatch(tag):
        raise ValueError(
            f"Invalid --mod-tag {raw_tag!r}; expected [A-Za-z0-9_-]+"
        )
    return tag.lower()


def _iter_brz_files(data_dir: Path, *, exclude_aio: bool) -> list[Path]:
    if not data_dir.is_dir():
        raise FileNotFoundError(f"Data directory not found: {data_dir}")
    # Official top-level Data/*.brz only: never recurse into Data/Z/ or mod subdirs.
    out: list[Path] = []
    for p in sorted(data_dir.glob("*.brz"), key=lambda item: item.name.lower()):
        if not p.is_file():
            continue
        if exclude_aio and p.name.lower().startswith("z_aio_"):
            continue
        out.append(p)
    return out


def collect_host_native_index(
    host_data_dir: Path,
) -> tuple[dict[str, str], set[str]]:
    """Return (bmp_lower -> sha256, mdr_lower_set) from top-level official host BRZs."""
    bmp_sha: dict[str, str] = {}
    native_mdrs: set[str] = set()
    for brz_path in _iter_brz_files(host_data_dir, exclude_aio=True):
        with brz_path.open("rb") as f:
            _, _, _, entries = brz_tool.parse_brz_toc(f)
            for entry in entries:
                name_l = entry["name"].lower()
                if name_l.endswith(".bmp"):
                    f.seek(int(entry["offset"]))
                    payload = f.read(int(entry["size"]))
                    bmp_sha[name_l] = hashlib.sha256(payload).hexdigest()
                elif name_l.endswith(".mdr"):
                    native_mdrs.add(name_l)
    return bmp_sha, native_mdrs


def collect_host_native_bmps(host_data_dir: Path) -> set[str]:
    bmp_sha, _ = collect_host_native_index(host_data_dir)
    return set(bmp_sha.keys())


def _collect_shared_flavor_material_stems(
    source_brzs: list[Path],
    host_mdrs: set[str],
) -> set[str]:
    """Extract rigid.string_1 material stems from overlapping 1..24 shared flavor MDRs."""
    overlap_pat = re.compile(
        r"^(?:" + "|".join(re.escape(s) for s in SHARED_FLAVOR_STEMS_1_TO_24) + r")\d+\.mdr$"
    )
    latest_mdr_by_key: dict[str, tuple[Path, dict[str, Any]]] = {}
    for brz_path in source_brzs:
        with brz_path.open("rb") as f:
            _, _, _, entries = brz_tool.parse_brz_toc(f)
        for entry in entries:
            key = entry["name"].lower()
            if overlap_pat.match(key) and key in host_mdrs:
                latest_mdr_by_key[key] = (brz_path, entry)

    mat_stems: set[str] = set()
    for key in sorted(latest_mdr_by_key):
        brz_path, entry = latest_mdr_by_key[key]
        with brz_path.open("rb") as f:
            f.seek(int(entry["offset"]))
            payload = f.read(int(entry["size"]))
        rep = parse_mdr(
            payload,
            "CMBS",
            CMBS_RIGID_PROFILE,
            {
                "filename": entry["name"],
                "archive_path": str(brz_path),
                "offset": int(entry["offset"]),
                "size": int(entry["size"]),
            },
        )
        for item in rep["native_string_fields"]:
            if STRING_FIELD_RE.fullmatch(str(item.get("field_path", ""))):
                val = str(item.get("native_value_display", ""))
                if val:
                    mat_stems.add(val.lower())
    return mat_stems


def is_visual_env_bmp(name_lower: str) -> bool:
    if not name_lower.endswith(".bmp"):
        return False
    return name_lower.startswith(VISUAL_ENV_PREFIXES)


def apply_mod_tag_to_bmp_name(filename: str, mod_tag: str) -> str:
    """Rename `<stem>.bmp` -> `<stem> [<tag>].bmp`, merging if `<stem>` already has `[...]`."""
    if not filename.lower().endswith(".bmp"):
        raise ValueError(f"Expected .bmp filename, got {filename!r}")
    stem = filename[:-4]
    ext = filename[-4:]
    m = EXISTING_TAG_BLOCK_RE.fullmatch(stem)
    if m:
        base = m.group(1).rstrip()
        existing_tokens = m.group(2).split()
        if mod_tag not in {t.lower() for t in existing_tokens}:
            existing_tokens.append(mod_tag)
        merged = " ".join(existing_tokens)
        return f"{base} [{merged}]{ext}"
    return f"{stem} [{mod_tag}]{ext}"


def build_mod_tag_theme_brz(
    *,
    source_data_dir: Path,
    host_data_dir: Path,
    mod_tag: str,
    output_brz: Path,
    manifest_out: Path | None = None,
    verbose: bool = False,
) -> dict[str, Any]:
    norm_tag = normalize_mod_tag(mod_tag)
    host_bmp_sha, host_mdrs = collect_host_native_index(host_data_dir)
    source_brzs = _iter_brz_files(source_data_dir, exclude_aio=True)
    shared_flavor_mat_stems = _collect_shared_flavor_material_stems(source_brzs, host_mdrs)
    shared_flavor_bmp_pat = (
        re.compile(
            r"^(?:"
            + "|".join(re.escape(s) for s in sorted(shared_flavor_mat_stems))
            + r")(?: \d+)?(?: \[[^\]]+\])?(?:_(?:normal|specular) map)?\.bmp$"
        )
        if shared_flavor_mat_stems
        else None
    )

    # First resolve latest official BRZ entry per source BMP (patch order wins).
    latest_source_bmps: dict[str, tuple[Path, str, dict[str, Any]]] = {}
    for brz_path in source_brzs:
        rel_brz = str(brz_path.relative_to(source_data_dir))
        with brz_path.open("rb") as f:
            _, _, _, entries = brz_tool.parse_brz_toc(f)
        for entry in entries:
            name_l = entry["name"].lower()
            if name_l.endswith(".bmp"):
                latest_source_bmps[name_l] = (brz_path, rel_brz, entry)

    # Select:
    # (a) existing VISUAL_ENV_PREFIXES colliding BMPs in host_bmp_sha; AND
    # (b) official 1..24 shared-flavor dependency BMPs (colliding-differing + host-absent).
    selected_by_target: dict[str, dict[str, Any]] = {}
    matched_source_names: set[str] = set()
    visual_env_colliding_keys: set[str] = set()
    shared_flavor_colliding_diff_keys: set[str] = set()
    shared_flavor_host_absent_keys: set[str] = set()

    for name_l in sorted(latest_source_bmps):
        brz_path, rel_brz, entry = latest_source_bmps[name_l]
        orig_name = entry["name"]
        in_visual_env = is_visual_env_bmp(name_l) and (name_l in host_bmp_sha)
        in_shared_flavor = bool(shared_flavor_bmp_pat and shared_flavor_bmp_pat.match(name_l))
        if not in_visual_env and not in_shared_flavor:
            continue

        include_entry = in_visual_env
        if in_visual_env:
            visual_env_colliding_keys.add(name_l)
        if in_shared_flavor:
            if name_l not in host_bmp_sha:
                shared_flavor_host_absent_keys.add(name_l)
                include_entry = True
            else:
                with brz_path.open("rb") as f:
                    f.seek(int(entry["offset"]))
                    src_sha = hashlib.sha256(f.read(int(entry["size"]))).hexdigest()
                if src_sha != host_bmp_sha[name_l]:
                    shared_flavor_colliding_diff_keys.add(name_l)
                    include_entry = True
        if not include_entry:
            continue

        matched_source_names.add(name_l)
        tagged_name = apply_mod_tag_to_bmp_name(orig_name, norm_tag)
        selected_by_target[tagged_name.casefold()] = {
            "source_archive": str(brz_path),
            "source_archive_rel": rel_brz,
            "virtual_path": (
                f"{entry['dir']}\\{orig_name}" if entry["dir"] else orig_name
            ),
            "original_name": orig_name,
            "tagged_name": tagged_name,
            "offset": int(entry["offset"]),
            "size": int(entry["size"]),
        }

    ordered_records = sorted(
        selected_by_target.values(), key=lambda r: r["tagged_name"].casefold()
    )
    if not ordered_records:
        raise RuntimeError(
            f"No colliding visual-environment or shared-flavor .bmp entries found between "
            f"{source_data_dir} and {host_data_dir}"
        )

    output_brz.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="aio_mod_tag_brz_") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        # Group reads by source archive for fast sequential extraction.
        by_archive: dict[str, list[tuple[int, dict[str, Any]]]] = {}
        for idx, rec in enumerate(ordered_records):
            by_archive.setdefault(rec["source_archive"], []).append((idx, rec))

        payload_pairs: list[tuple[str, str]] = []
        disk_by_idx: dict[int, Path] = {}
        for src_archive, items in by_archive.items():
            with open(src_archive, "rb") as af:
                for idx, rec in items:
                    af.seek(rec["offset"])
                    data = af.read(rec["size"])
                    if len(data) != rec["size"]:
                        raise IOError(
                            f"Short read for {rec['original_name']} in {src_archive}: "
                            f"{len(data)} != {rec['size']}"
                        )
                    tmp_path = tmp_dir / f"item_{idx:05d}.bmp"
                    tmp_path.write_bytes(data)
                    disk_by_idx[idx] = tmp_path

        for idx, rec in enumerate(ordered_records):
            payload_pairs.append((str(disk_by_idx[idx]), rec["tagged_name"]))

        count, toc_size, total_bytes, packed_entries = brz_tool.create_brz_from_files(
            payload_pairs,
            str(output_brz),
            version=0,
            verbose=verbose,
        )

    packed_by_name = {e["name"].casefold(): e for e in packed_entries}
    manifest_entries: list[dict[str, Any]] = []
    for rec in ordered_records:
        pe = packed_by_name[rec["tagged_name"].casefold()]
        manifest_entries.append({
            "name": pe["name"],
            "original_name": rec["original_name"],
            "source_archive_rel": rec["source_archive_rel"],
            "size": int(pe["size"]),
            "offset": int(pe["offset"]),
            "sha256": pe["sha256"],
        })

    summary = {
        "schema": "aio.mod-tag-visual-theme-brz.v1",
        "mod_tag": norm_tag,
        "source_data_dir": str(source_data_dir),
        "host_data_dir": str(host_data_dir),
        "output_brz": str(output_brz),
        "host_native_bmp_count": len(host_bmp_sha),
        "source_colliding_bmp_count": len(matched_source_names),
        "visual_env_colliding_count": len(visual_env_colliding_keys),
        "shared_flavor_colliding_diff_count": len(shared_flavor_colliding_diff_keys),
        "shared_flavor_host_absent_count": len(shared_flavor_host_absent_keys),
        "entry_count": int(count),
        "toc_size": int(toc_size),
        "size_bytes": int(total_bytes),
        "entries": manifest_entries,
    }
    if manifest_out is not None:
        manifest_out.parent.mkdir(parents=True, exist_ok=True)
        manifest_out.write_text(
            json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build a [mod_tag]-isolated visual theme .brz archive from colliding source BMPs"
    )
    parser.add_argument("--source-data-dir", required=True, help="Source CMx2 Data/ directory")
    parser.add_argument("--host-data-dir", required=True, help="Host CMSF2 Data/ directory")
    parser.add_argument("--mod-tag", required=True, help="Mod tag ([A-Za-z0-9_-]+, lowercased)")
    parser.add_argument("--output-brz", required=True, help="Output .brz path")
    parser.add_argument("--manifest-out", help="Optional JSON manifest output path")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose packing output")
    args = parser.parse_args(argv)

    summary = build_mod_tag_theme_brz(
        source_data_dir=Path(args.source_data_dir),
        host_data_dir=Path(args.host_data_dir),
        mod_tag=args.mod_tag,
        output_brz=Path(args.output_brz),
        manifest_out=Path(args.manifest_out) if args.manifest_out else None,
        verbose=args.verbose,
    )
    compact = {k: v for k, v in summary.items() if k != "entries"}
    compact["sample_entries"] = [e["name"] for e in summary["entries"][:10]]
    print(json.dumps(compact, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
