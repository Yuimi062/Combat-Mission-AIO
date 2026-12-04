#!/usr/bin/env python3
"""Offline CMBS -> CMSF2 Wave 2 foliage asset producer (10 MDR + 7 BMP = 17 files).

Builds:
  - <output-dir>/z_aio_cmbs_foliage_wave2.brz
  - <output-dir>/wave2_foliage_union.json  (schema: aio.wave2-foliage-union.v1)
  - <output-dir>/wave2_foliage_assets_report.json

Explicitly converts CMBS 0x34 species records (tree7, tree8) into CMSF2 0x94
semantic field records with fixed host species IDs (9, 10) and fixed host
foliage placement codes (37..44). Never writes directly to Game Data/.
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
sys.path.insert(0, str(TOOLS_DIR))

from brz_tool import _write_brz, parse_brz_toc  # noqa: E402
from parse_mdr_native_strings import CMBS_RIGID_PROFILE, parse as parse_mdr  # noqa: E402

SCHEMA_UNION = "aio.wave2-foliage-union.v1"
SCHEMA_REPORT = "aio.wave2-foliage-assets-report.v1"
STRING_FIELD_RE = re.compile(r"record\[(\d+)\]\.rigid\.string_1\Z")

WAVE2_MDR_FILES: Tuple[str, ...] = (
    "tree7.mdr",
    "tree7-lod-1.mdr",
    "tree7-lod-2.mdr",
    "tree7-lod-3.mdr",
    "tree7-lod-4.mdr",
    "tree8.mdr",
    "tree8-lod-1.mdr",
    "tree8-lod-2.mdr",
    "tree8-lod-3.mdr",
    "tree8-lod-4.mdr",
)

WAVE2_BMP_FILES: Tuple[str, ...] = (
    "tree-7-bark.bmp",
    "tree-7-bark .bmp",
    "tree-7-bb.bmp",
    "tree-7-leaves.bmp",
    "tree-8-bark.bmp",
    "tree-8-bb.bmp",
    "tree-8-leaves.bmp",
)

# Explicit CMBS 0x34 -> CMSF2 0x94 semantic field conversion for fixed host species 9 & 10.
WAVE2_SPECIES_SPECS: Tuple[Dict[str, Any], ...] = (
    {
        "host_species_id": 9,
        "source_species_id": 6,
        "model_stem": "tree7",
        "physics_floats": [1500.0, 0.5, 0.42, 0.31, 0.94, 0.04],
        "legacy_leaf_floats": [300.0, 500.0, 4.1],
        "flag_plus3c": 1,
        "class_plus40": 2,
        "legacy_texture_overrides": ["", "", "", ""],
    },
    {
        "host_species_id": 10,
        "source_species_id": 7,
        "model_stem": "tree8",
        "physics_floats": [3000.0, 1.1, 0.9, 0.46, 0.9, 0.1],
        "legacy_leaf_floats": [300.0, 500.0, 4.1],
        "flag_plus3c": 1,
        "class_plus40": 2,
        "legacy_texture_overrides": ["", "", "", ""],
    },
)

# Fixed host map foliage codes 37..44 (append-only after CMSF2 0..36).
WAVE2_PLACEMENT_SPECS: Tuple[Dict[str, Any], ...] = (
    {"foliage_code": 37, "host_species_id": 9, "density": 1, "canopy_flag": 13, "center_flag": 0},
    {"foliage_code": 38, "host_species_id": 9, "density": 2, "canopy_flag": 13, "center_flag": 0},
    {"foliage_code": 39, "host_species_id": 9, "density": 3, "canopy_flag": 13, "center_flag": 0},
    {"foliage_code": 40, "host_species_id": 9, "density": 1, "canopy_flag": 13, "center_flag": 1},
    {"foliage_code": 41, "host_species_id": 10, "density": 1, "canopy_flag": 13, "center_flag": 0},
    {"foliage_code": 42, "host_species_id": 10, "density": 2, "canopy_flag": 13, "center_flag": 0},
    {"foliage_code": 43, "host_species_id": 10, "density": 3, "canopy_flag": 13, "center_flag": 0},
    {"foliage_code": 44, "host_species_id": 10, "density": 1, "canopy_flag": 13, "center_flag": 1},
)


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


def _index_extra_archives(extra_archives: Sequence[Path]) -> Dict[str, str]:
    """Index entry names across extra BRZ archives for cross-pack collision checks."""
    found: Dict[str, str] = {}
    for brz_path in extra_archives:
        p = Path(brz_path)
        if not p.is_file():
            raise FileNotFoundError(f"Extra archive not found: {p}")
        with p.open("rb") as f:
            _ver, _count, _toc_size, entries = parse_brz_toc(f)
        for entry in entries:
            found[entry["name"].lower()] = p.name
    return found


def _read_brz_entry(rec: Mapping[str, Any]) -> bytes:
    with Path(rec["brz_path"]).open("rb") as f:
        f.seek(int(rec["offset"]))
        data = f.read(int(rec["size"]))
    if len(data) != int(rec["size"]):
        raise RuntimeError(f"short read for {rec['name']} from {rec['archive_name']}")
    return data


def build_wave2_foliage_assets(
    *,
    cmbs_data_dir: Path,
    cmsf2_data_dir: Path,
    output_dir: Path,
    extra_archives: Sequence[Path] = (),
) -> Dict[str, Any]:
    cmbs_index = _index_brz_directory(cmbs_data_dir)
    cmsf2_index = _index_brz_directory(cmsf2_data_dir, exclude_prefix="z_aio")
    extra_index = _index_extra_archives(extra_archives)

    output_dir.mkdir(parents=True, exist_ok=True)
    mdr_records: List[Tuple[str, bytes]] = []
    material_stems: Set[str] = set()

    for mdr_name in WAVE2_MDR_FILES:
        key = mdr_name.lower()
        if key not in cmbs_index:
            raise FileNotFoundError(f"missing {mdr_name} in CMBS Data/")
        if key in cmsf2_index:
            raise RuntimeError(
                f"MDR collision with CMSF2 native BRZ ({cmsf2_index[key]['archive_name']}): {mdr_name}"
            )
        if key in extra_index:
            raise RuntimeError(
                f"MDR collision with extra AIO archive ({extra_index[key]}): {mdr_name}"
            )
        rec = cmbs_index[key]
        raw_mdr = _read_brz_entry(rec)
        parsed = parse_mdr(
            raw_mdr,
            "CMBS",
            CMBS_RIGID_PROFILE,
            {
                "filename": mdr_name,
                "archive_path": str(rec["brz_path"]),
                "offset": rec["offset"],
                "size": rec["size"],
            },
        )
        if int(parsed["read_trace"][-1]["end_offset"]) != len(raw_mdr):
            raise ValueError(f"MDR did not parse to EOF: {mdr_name}")
        for item in parsed["native_string_fields"]:
            if STRING_FIELD_RE.fullmatch(str(item.get("field_path", ""))):
                val = str(item.get("native_value_display", ""))
                if val:
                    material_stems.add(val)
        mdr_records.append((rec["name"], raw_mdr))

    bmp_records: List[Tuple[str, bytes]] = []
    bmp_lower_set: Set[str] = set()
    for bmp_name in WAVE2_BMP_FILES:
        key = bmp_name.lower()
        if key not in cmbs_index:
            raise FileNotFoundError(f"missing {bmp_name} in CMBS Data/")
        if key in cmsf2_index:
            raise RuntimeError(
                f"BMP collision with CMSF2 native BRZ ({cmsf2_index[key]['archive_name']}): {bmp_name}"
            )
        if key in extra_index:
            raise RuntimeError(
                f"BMP collision with extra AIO archive ({extra_index[key]}): {bmp_name}"
            )
        rec = cmbs_index[key]
        bmp_records.append((rec["name"], _read_brz_entry(rec)))
        bmp_lower_set.add(key)

    # Verify every material stem referenced by tree7/tree8 MDRs is present in our 7 BMPs
    # (note 'tree-7-bark' satisfies both 'tree-7-bark.bmp' and 'tree-7-bark .bmp').
    for stem in sorted(material_stems):
        if f"{stem.lower()}.bmp" not in bmp_lower_set:
            raise RuntimeError(f"material stem {stem!r} has no matching BMP in WAVE2_BMP_FILES")

    all_records = mdr_records + bmp_records
    if len(all_records) != 17:
        raise RuntimeError(f"expected 17 Wave 2 files (10 MDR + 7 BMP), got {len(all_records)}")

    brz_path = output_dir / "z_aio_cmbs_foliage_wave2.brz"
    with tempfile.TemporaryDirectory() as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        file_list: List[Dict[str, Any]] = []
        for idx, (arc_name, payload) in enumerate(all_records):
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
            file_list, str(brz_path), version=0, verbose=False, digests=True
        )

    with brz_path.open("rb") as f:
        ver, cnt, verified_toc_size, entries = parse_brz_toc(f)
    if (
        ver != 0
        or packed_count != 17
        or cnt != 17
        or verified_toc_size != toc_size
        or len(entries) != 17
        or brz_path.stat().st_size != sentinel_offset
    ):
        raise RuntimeError(f"BRZ verification failed for {brz_path}")

    union_doc = {
        "schema": SCHEMA_UNION,
        "data_version": 1,
        "source_title": "CMBS",
        "species": list(WAVE2_SPECIES_SPECS),
        "placements": list(WAVE2_PLACEMENT_SPECS),
    }
    union_path = output_dir / "wave2_foliage_union.json"
    union_path.write_text(
        json.dumps(union_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    report_doc = {
        "schema": SCHEMA_REPORT,
        "archive": {
            "filename": brz_path.name,
            "entry_count": cnt,
            "toc_size": verified_toc_size,
            "size_bytes": brz_path.stat().st_size,
            "sha256": hashlib.sha256(brz_path.read_bytes()).hexdigest(),
        },
        "counts": {
            "mdr_files": len(mdr_records),
            "bmp_files": len(bmp_records),
            "total_files": len(all_records),
        },
        "material_stems_verified": sorted(material_stems),
        "extra_archives_checked": [str(Path(p)) for p in extra_archives],
        "entries": [
            {
                "name": item["name"],
                "size": item["size"],
                "offset": item["offset"],
                "sha256": item["sha256"],
            }
            for item in file_list
        ],
    }
    report_path = output_dir / "wave2_foliage_assets_report.json"
    report_path.write_text(
        json.dumps(report_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return report_doc


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Build CMBS -> CMSF2 Wave 2 foliage BRZ & union config")
    parser.add_argument("--cmbs-data-dir", "--source-data-dir", dest="cmbs_data_dir", type=Path, required=True, help="Source title Data/ directory")
    parser.add_argument("--cmsf2-data-dir", "--host-data-dir", dest="cmsf2_data_dir", type=Path, required=True, help="Host CMSF2 Data/ directory")
    parser.add_argument("--output-dir", type=Path, required=True, help="Working output directory")
    parser.add_argument(
        "--extra-archive", type=Path, action="append", default=[],
        help="Optional additional AIO BRZ archive(s) to check for entry-name collisions",
    )
    args = parser.parse_args(argv)
    report = build_wave2_foliage_assets(
        cmbs_data_dir=args.cmbs_data_dir.resolve(),
        cmsf2_data_dir=args.cmsf2_data_dir.resolve(),
        output_dir=args.output_dir.resolve(),
        extra_archives=args.extra_archive,
    )
    print(
        f"[wave2_foliage_assets] built {report['archive']['filename']}: "
        f"{report['counts']['mdr_files']} MDR + {report['counts']['bmp_files']} BMP = "
        f"{report['counts']['total_files']} files ({report['archive']['size_bytes']} B)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
