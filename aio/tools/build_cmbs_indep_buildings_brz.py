#!/usr/bin/env python3
"""Offline CMBS -> CMSF2 Wave 3 independent building & remapped roof BRZ builder.

Extracts all 40 CMBS independent building assets (0..15, 100..108, 200..205,
300..308 + optional -lod-1.mdr + shared damage textures) AND non-colliding CMBS
modular roof MDRs (1..8 remapped to 61..68) & roof BMPs (roof1/2 non-facade,
roof3..7 remapped to roof63..67, roof22..24, roof53..54) from CMBS Data/*.brz.

Verifies zero filename collisions with CMSF2 host Data/*.brz, validates .mdr
material texture stems (ignoring node-name stem placeholder building<NNN>),
computes per-ID independent building capability specs into
wave3_indep_capabilities.json, and writes an uncompressed format_version=0 BRZ.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOLS_DIR.parent.parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from brz_tool import _write_brz, parse_brz_toc  # noqa: E402
from parse_mdr_native_strings import CMBS_RIGID_PROFILE, parse as parse_mdr  # noqa: E402

SCHEMA_REPORT = "aio.wave3-indep-building-assets.v1"
SCHEMA_CAPABILITIES = "aio.wave3-indep-capabilities.v1"
SUPPORTED_INDEP_IDS: Tuple[int, ...] = tuple(
    list(range(0, 16))
    + list(range(100, 109))
    + list(range(200, 206))
    + list(range(300, 309))
)
SUPPORTED_PREFIXES: Tuple[str, ...] = tuple(f"building{bid:03d}" for bid in SUPPORTED_INDEP_IDS)
DEFAULT_CMBS_DATA = Path("Data")
DEFAULT_CMSF2_DATA = REPO_ROOT / "Data"
DEFAULT_ARCHIVE_NAME = "z_aio_cmbs_indep_buildings.brz"

STRING_FIELD_RE = re.compile(r"record\[(\d+)\]\.rigid\.string_1\Z")
VARIANT_BMP_RE = re.compile(r"^(.+?)\s*\((\d{2})\)\s*\.bmp$", re.IGNORECASE)
NODE_PLACEHOLDER_STEM_RE = re.compile(r"^building\d{3}$", re.IGNORECASE)
ROOF_MDR_RE = re.compile(r"^(.+-roof(?:damaged)?)-([1-8])\.mdr$", re.IGNORECASE)
ROOF_TEX_REMAP_RE = re.compile(r"^roof([3-7])(?!\d)(.*)$", re.IGNORECASE)
WALL_DIR_LEVEL_RE = re.compile(r"^wall-(left|front|right|rear)-level (\d+)$")

REQUIRED_DAMAGE_FILES: Tuple[str, ...] = (
    "roof-damage.bmp",
    "church-interior.bmp",
    "small-church-interior.bmp",
    "building-damage-a.bmp",
    "building-damage-a-alpha.bmp",
    "building-damage-b.bmp",
    "building-damage-b-alpha.bmp",
    "building-damage-roof-alpha.bmp",
    "building-damage-stub.bmp",
    "building-damage-stub-outer.bmp",
)


def _remap_roof_asset_name(name: str, host_index: Mapping[str, Any]) -> Optional[str]:
    """Return destination filename for non-colliding CMBS roof MDR/BMP assets, or None."""
    nl = name.lower()
    if nl == "roof-damage.bmp":
        return None if nl in host_index else name
    m_mdr = ROOF_MDR_RE.match(name)
    if m_mdr:
        mdl_num = int(m_mdr.group(2))
        return f"{m_mdr.group(1)}-{60 + mdl_num}.mdr"
    if not nl.endswith(".bmp"):
        return None
    if "[easterneurope]" in nl or "-facade" in nl:
        return None
    m_tex = ROOF_TEX_REMAP_RE.match(name)
    if m_tex:
        tex_num = int(m_tex.group(1))
        return f"roof{60 + tex_num}{m_tex.group(2)}"
    if nl in (
        "roof1.bmp",
        "roof1-damage.bmp",
        "roof1_normal map.bmp",
        "roof1-damage_normal map.bmp",
        "roof2.bmp",
        "roof2-damage.bmp",
        "roof2_normal map.bmp",
        "roof2-damage_normal map.bmp",
        "roof22.bmp",
        "roof22-damage.bmp",
        "roof23.bmp",
        "roof23-damage.bmp",
        "roof24.bmp",
        "roof24-damage.bmp",
        "roof53.bmp",
        "roof54.bmp",
    ):
        return None if nl in host_index else name
    return None


def _is_whitelisted_indep_asset(name_lower: str) -> bool:
    for pfx in SUPPORTED_PREFIXES:
        if name_lower.startswith(pfx) and name_lower[len(pfx) : len(pfx) + 1] in (".", "-", " ", "("):
            return name_lower.endswith((".mdr", ".bmp"))
    if name_lower in ("church-interior.bmp", "small-church-interior.bmp"):
        return True
    if name_lower.startswith("building-damage-") and name_lower.endswith(".bmp"):
        return True
    return False


def _index_brz_directory(
    data_dir: Path, *, exclude_prefix: Optional[str] = None
) -> Dict[str, Dict[str, Any]]:
    if not data_dir.is_dir():
        raise FileNotFoundError(f"BRZ data directory not found: {data_dir}")
    index: Dict[str, Dict[str, Any]] = {}
    for brz_path in sorted(data_dir.glob("*.brz"), key=lambda p: p.name.lower()):
        if exclude_prefix and brz_path.name.lower().startswith(exclude_prefix.lower()):
            continue
        with brz_path.open("rb") as f:
            _ver, _count, _toc_size, entries = parse_brz_toc(f)
        for entry in entries:
            index[entry["name"].lower()] = {
                "brz_path": brz_path,
                "archive_name": brz_path.name,
                "name": entry["name"],
                "dir": entry["dir"],
                "offset": int(entry["offset"]),
                "size": int(entry["size"]),
            }
    return index


def _read_brz_entry(rec: Mapping[str, Any]) -> bytes:
    with Path(rec["brz_path"]).open("rb") as f:
        f.seek(int(rec["offset"]))
        data = f.read(int(rec["size"]))
    if len(data) != int(rec["size"]):
        raise RuntimeError(f"Short read for {rec['name']} from {rec['archive_name']}")
    return data


def _normalize_variant_bmp_name(name: str) -> str:
    return re.sub(r"\s+\.bmp$", ".bmp", name, flags=re.IGNORECASE)


def _collect_bmp_stems_and_variants(names: Sequence[str]) -> Tuple[Set[str], Dict[str, Set[int]]]:
    stems: Set[str] = set()
    stem_variants: Dict[str, Set[int]] = {}
    for n in names:
        nl = n.lower()
        if not nl.endswith(".bmp"):
            continue
        stems.add(nl[:-4])
        m = VARIANT_BMP_RE.match(nl)
        if m:
            stem = m.group(1).strip().lower()
            stems.add(stem)
            stem_variants.setdefault(stem, set()).add(int(m.group(2)))
    return stems, stem_variants


def build_indep_buildings_brz(
    *,
    source_data_dir: Path,
    host_data_dir: Path,
    output_brz: Path,
    manifest_out: Optional[Path] = None,
    capabilities_out: Optional[Path] = None,
) -> Dict[str, Any]:
    cmbs_index = _index_brz_directory(source_data_dir)
    host_index = _index_brz_directory(host_data_dir, exclude_prefix="z_aio")

    for req_id in SUPPORTED_INDEP_IDS:
        req_mdr = f"building{req_id:03d}.mdr"
        if req_mdr not in cmbs_index:
            raise FileNotFoundError(
                f"Required independent building MDR {req_mdr!r} missing in {source_data_dir}"
            )
    for req_dmg in REQUIRED_DAMAGE_FILES:
        if req_dmg.lower() not in cmbs_index:
            raise FileNotFoundError(
                f"Required building damage texture {req_dmg!r} missing in {source_data_dir}"
            )

    # Collect (target_name, source_rec) across indep buildings + non-colliding roof assets.
    selected_targets: Dict[str, Dict[str, Any]] = {}
    remapped_roof_count = 0
    for key in sorted(cmbs_index.keys()):
        rec = cmbs_index[key]
        target_name: Optional[str] = None
        if _is_whitelisted_indep_asset(key):
            target_name = _normalize_variant_bmp_name(rec["name"])
        else:
            remapped = _remap_roof_asset_name(rec["name"], host_index)
            if remapped is not None:
                target_name = remapped
                remapped_roof_count += 1
        if target_name is None:
            continue
        tkey = target_name.lower()
        if tkey in host_index:
            raise RuntimeError(
                f"Asset collision with native CMSF2 host BRZ: {target_name!r} vs {host_index[tkey]['archive_name']}"
            )
        if tkey in selected_targets:
            raise RuntimeError(f"Duplicate target archive entry {target_name!r}")
        selected_targets[tkey] = {
            "target_name": target_name,
            "rec": rec,
        }

    records: List[Tuple[str, bytes, str]] = []
    mdr_texture_stems: Dict[str, List[str]] = {}
    per_id_mdr_strings: Dict[int, List[str]] = {}
    per_id_variants_own: Dict[int, Set[int]] = {}
    emitted_lower: Set[str] = set(selected_targets.keys())

    for tkey in sorted(selected_targets.keys()):
        target_name = selected_targets[tkey]["target_name"]
        rec = selected_targets[tkey]["rec"]
        payload = _read_brz_entry(rec)
        if tkey.endswith(".mdr"):
            parsed = parse_mdr(
                payload,
                "CMBS",
                CMBS_RIGID_PROFILE,
                {
                    "filename": rec["name"],
                    "archive_path": str(rec["brz_path"]),
                    "offset": rec["offset"],
                    "size": rec["size"],
                },
            )
            if int(parsed["read_trace"][-1]["end_offset"]) != len(payload):
                raise ValueError(f"MDR did not parse cleanly to EOF: {rec['name']}")
            all_str_fields = [
                str(item.get("native_value_display", "")).strip()
                for item in parsed["native_string_fields"]
            ]
            # Validate building<NNN>.mdr and building<NNN>-lod-1.mdr texture stems;
            # roof MDR textures are assigned at runtime by RoofStyleTableUnion + FUN_00530FA0.
            if tkey.startswith("building"):
                bid = int(tkey[8:11])
                if tkey == f"building{bid:03d}.mdr":
                    per_id_mdr_strings[bid] = all_str_fields
                stems: List[str] = []
                for item in parsed["native_string_fields"]:
                    if STRING_FIELD_RE.fullmatch(str(item.get("field_path", ""))):
                        val = str(item.get("native_value_display", "")).strip()
                        if val and val not in stems:
                            stems.append(val)
                mdr_texture_stems[target_name] = stems
        elif tkey.startswith("building"):
            m_var = VARIANT_BMP_RE.match(tkey)
            if m_var:
                bid = int(tkey[8:11])
                per_id_variants_own.setdefault(bid, set()).add(int(m_var.group(2)))
        records.append((target_name, payload, rec["archive_name"]))

    pack_stems, pack_stem_variants = _collect_bmp_stems_and_variants([r[0] for r in records])
    host_stems, _ = _collect_bmp_stems_and_variants([v["name"] for v in host_index.values()])
    available_stems = pack_stems | host_stems

    unresolved_textures: Dict[str, List[str]] = {}
    for mdr_name, stems in sorted(mdr_texture_stems.items()):
        missing = [
            s
            for s in stems
            if not NODE_PLACEHOLDER_STEM_RE.fullmatch(s)
            and s.lower() not in available_stems
        ]
        if missing:
            unresolved_textures[mdr_name] = missing
    if unresolved_textures:
        raise RuntimeError(
            f"Unresolved .mdr material texture stems: {unresolved_textures}"
        )

    # Compute accurate per-ID capabilities from parsed base MDRs & packed variant BMPs.
    per_id_caps: Dict[str, Dict[str, Any]] = {}
    for bid in SUPPORTED_INDEP_IDS:
        all_strs = set(per_id_mdr_strings.get(bid, ()))
        max_levels = 0
        while f"level {max_levels}" in all_strs:
            max_levels += 1
        max_wall_levels = 0
        while all(
            f"wall-{d}-level {max_wall_levels}" in all_strs
            for d in ("left", "front", "right", "rear")
        ):
            max_wall_levels += 1
        stems_for_id = mdr_texture_stems.get(f"building{bid:03d}.mdr", [])
        variant_sets: List[Set[int]] = []
        for s in stems_for_id:
            sl = s.lower()
            if NODE_PLACEHOLDER_STEM_RE.fullmatch(sl) or sl.startswith("building-damage-"):
                continue
            if sl in pack_stem_variants:
                variant_sets.append(pack_stem_variants[sl])
        if variant_sets:
            common_vars = set.intersection(*variant_sets)
            valid_vars = sorted(common_vars) if common_vars else sorted(per_id_variants_own.get(bid, {0}))
        else:
            valid_vars = sorted(per_id_variants_own.get(bid, {0}))
        if not valid_vars:
            valid_vars = [0]
        per_id_caps[str(bid)] = {
            "id": int(bid),
            "has_lod1": f"building{bid:03d}-lod-1.mdr" in emitted_lower,
            "has_roof_submesh": "roof" in all_strs,
            "max_levels": int(max_levels),
            "max_wall_levels": int(max_wall_levels),
            "valid_variants": valid_vars,
        }

    caps_doc: Dict[str, Any] = {
        "schema": SCHEMA_CAPABILITIES,
        "data_version": 1,
        "source_title": "CMBS",
        "supported_indep_ids": [int(b) for b in SUPPORTED_INDEP_IDS],
        "per_id": per_id_caps,
    }

    output_brz.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        file_list: List[Dict[str, Any]] = []
        for idx, (arc_name, payload, _src_arc) in enumerate(records):
            tmp_file = tmp_dir / f"{idx:04d}.bin"
            tmp_file.write_bytes(payload)
            file_list.append(
                {
                    "disk_path": str(tmp_file),
                    "name": arc_name,
                    "dir": "",
                    "size": len(payload),
                }
            )
        packed_count, toc_size, sentinel_offset = _write_brz(
            file_list, str(output_brz), version=0, verbose=False, digests=True
        )

    with output_brz.open("rb") as f:
        ver, cnt, verified_toc_size, entries = parse_brz_toc(f)
    disk_size = output_brz.stat().st_size
    if (
        ver != 0
        or packed_count != len(records)
        or cnt != len(records)
        or verified_toc_size != toc_size
        or len(entries) != len(records)
        or disk_size != sentinel_offset
    ):
        raise RuntimeError(f"BRZ self-verification failed for {output_brz}")

    effective_caps_out = capabilities_out
    if effective_caps_out is None and manifest_out is not None:
        effective_caps_out = manifest_out.parent / "wave3_indep_capabilities.json"
    if effective_caps_out is not None:
        effective_caps_out.parent.mkdir(parents=True, exist_ok=True)
        effective_caps_out.write_text(
            json.dumps(caps_doc, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    sha256_hex = hashlib.sha256(output_brz.read_bytes()).hexdigest()
    summary: Dict[str, Any] = {
        "schema": SCHEMA_REPORT,
        "data_version": 2,
        "source_title": "CMBS",
        "supported_indep_ids": list(SUPPORTED_INDEP_IDS),
        "capabilities_document": (
            str(effective_caps_out) if effective_caps_out is not None else None
        ),
        "archive_name": output_brz.name,
        "output_brz": str(output_brz),
        "format_version": 0,
        "entry_count": cnt,
        "remapped_roof_asset_count": remapped_roof_count,
        "toc_size": toc_size,
        "size_bytes": disk_size,
        "sha256": sha256_hex,
        "host_collision_count": 0,
        "mdr_count": sum(1 for r in records if r[0].lower().endswith(".mdr")),
        "bmp_count": sum(1 for r in records if r[0].lower().endswith(".bmp")),
        "mdr_texture_stems": mdr_texture_stems,
        "entries": [name for name, _, _ in records],
    }

    if manifest_out is not None:
        manifest_out.parent.mkdir(parents=True, exist_ok=True)
        manifest_out.write_text(
            json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
    return summary


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build z_aio_cmbs_indep_buildings.brz for Wave 3 independent buildings (40 CMBS IDs) & remapped roof assets."
    )
    parser.add_argument("--source-data-dir", type=Path, default=DEFAULT_CMBS_DATA)
    parser.add_argument("--host-data-dir", type=Path, default=DEFAULT_CMSF2_DATA)
    parser.add_argument(
        "--output-brz",
        type=Path,
        default=None,
        help="Explicit output .brz path (overrides --output-dir archive path)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Optional output directory (writes z_aio_cmbs_indep_buildings.brz + manifest + capabilities)",
    )
    parser.add_argument("--manifest-out", type=Path, default=None)
    parser.add_argument("--capabilities-out", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.output_brz is not None:
        output_brz = args.output_brz
        manifest_out = args.manifest_out
        caps_out = args.capabilities_out
    elif args.output_dir is not None:
        output_brz = args.output_dir / DEFAULT_ARCHIVE_NAME
        manifest_out = args.manifest_out or (args.output_dir / "wave3_indep_building_manifest.json")
        caps_out = args.capabilities_out or (args.output_dir / "wave3_indep_capabilities.json")
    else:
        output_brz = REPO_ROOT / "aio" / ".tmp" / DEFAULT_ARCHIVE_NAME
        manifest_out = args.manifest_out
        caps_out = args.capabilities_out

    summary = build_indep_buildings_brz(
        source_data_dir=args.source_data_dir.resolve(),
        host_data_dir=args.host_data_dir.resolve(),
        output_brz=output_brz.resolve(),
        manifest_out=manifest_out.resolve() if manifest_out is not None else None,
        capabilities_out=caps_out.resolve() if caps_out is not None else None,
    )
    print(
        f"[build_cmbs_indep_buildings_brz] OK: entries={summary['entry_count']} "
        f"(mdr={summary['mdr_count']}, bmp={summary['bmp_count']}, remapped_roof={summary['remapped_roof_asset_count']}), "
        f"ids={len(summary['supported_indep_ids'])}, collisions={summary['host_collision_count']}, "
        f"size={summary['size_bytes']} B -> {output_brz}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
