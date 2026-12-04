#!/usr/bin/env python3
"""Offline CMBS -> CMSF2 Wave 1 map asset producer.

Exports:
- All 21 CMBS-exclusive Wave 1 flavor categories (34..50, 52..55 -> 95 MDRs)
- Official CMBS shared flavor category (1..24) model set-differences (CMBS - CMSF2)
- All dependent material BMP families with data-driven selective material-family
  renaming on differing host collisions (never altering runtime category unlock
  lists, which remain strictly the 21 exclusive Wave 1 categories).

Builds:
  - <output-dir>/z_aio_cmbs_map_wave1.brz
  - <output-dir>/wave1_map_terrain_unlock.json  (schema: aio.wave1-map-terrain-unlock.v1)
  - <output-dir>/wave1_map_assets_report.json

Never scans Data/Z/ or writes directly to Game Data/; pack_builder stages and
publishes into mods/.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIR))

from brz_tool import _write_brz, parse_brz_toc  # noqa: E402
from parse_mdr_native_strings import CMBS_RIGID_PROFILE, parse as parse_mdr  # noqa: E402

SCHEMA_UNLOCK = "aio.wave1-map-terrain-unlock.v1"
SCHEMA_REPORT = "aio.wave1-map-assets-report.v1"
STRING_FIELD_RE = re.compile(r"record\[(\d+)\]\.rigid\.string_1\Z")

WAVE1_GROUND_KEYS: Tuple[int, ...] = (9, 10, 14, 29, 46)

# (flavor_id, stem) for all 24 shared native-active flavor categories (1..24).
SHARED_FLAVOR_SPECS: Tuple[Tuple[int, str], ...] = (
    (1, "aircon"),
    (2, "atm"),
    (3, "barrel"),
    (4, "bench"),
    (5, "bin"),
    (6, "crate"),
    (7, "drum"),
    (8, "fountain"),
    (9, "junk"),
    (10, "log"),
    (11, "manhole"),
    (12, "pallet"),
    (13, "pole"),
    (14, "pond"),
    (15, "roadsign"),
    (16, "rock"),
    (17, "sack"),
    (18, "shelter"),
    (19, "streetlight"),
    (20, "streetlightb"),
    (21, "stump"),
    (22, "telephonepole"),
    (23, "tire"),
    (24, "trafficlight"),
)

# (flavor_id, stem) for all 21 CMBS-only active Wave 1 flavor categories.
WAVE1_FLAVOR_SPECS: Tuple[Tuple[int, str], ...] = (
    (34, "gravestone"),
    (35, "handcart"),
    (36, "haystack"),
    (37, "roadside"),
    (38, "shed"),
    (39, "wood-pile"),
    (40, "milestone"),
    (41, "streetlamp"),
    (42, "streetsign"),
    (43, "cart"),
    (44, "monument"),
    (45, "plant"),
    (46, "poster"),
    (47, "garden"),
    (48, "fountain large"),
    (49, "farm"),
    (50, "stove"),
    (52, "farmb"),
    (53, "roadsideb"),
    (54, "barrier"),
    (55, "vehicle"),
)

# Pre-cumulative delta weights extracted from CMBS 0x00BF53F4 for CMSF2 .data 0x00BF33F0
# rows 19, 20, 22, 32 (+0x04..+0x47: 6 delta pairs + rocky_slope_flag + crater CellProps).
WAVE1_DOODAD_GROUPS: Tuple[Dict[str, Any], ...] = (
    {
        "group_id": 19,
        "ground_key": 9,
        "ground_name": "clover",
        "pairs": [
            {"sprite_id": 1, "delta_prob": 0.25},
            {"sprite_id": 24, "delta_prob": 0.25},
            {"sprite_id": 11, "delta_prob": 0.005},
            {"sprite_id": 8, "delta_prob": 0.0005},
            {"sprite_id": 9, "delta_prob": 0.0015},
            {"sprite_id": 10, "delta_prob": 0.0007},
        ],
        "rocky_slope_flag": 0,
        "crater_cell_prop_a": 82,
        "crater_cell_prop_b": 83,
    },
    {
        "group_id": 20,
        "ground_key": 10,
        "ground_name": "flowers",
        "pairs": [
            {"sprite_id": 1, "delta_prob": 0.25},
            {"sprite_id": 25, "delta_prob": 0.0625},
            {"sprite_id": 26, "delta_prob": 0.0625},
            {"sprite_id": 27, "delta_prob": 0.0625},
            {"sprite_id": 28, "delta_prob": 0.0625},
            {"sprite_id": 11, "delta_prob": 0.005},
        ],
        "rocky_slope_flag": 0,
        "crater_cell_prop_a": 82,
        "crater_cell_prop_b": 83,
    },
    {
        "group_id": 22,
        "ground_key": 14,
        "ground_name": "grass extra tall",
        "pairs": [
            {"sprite_id": 32, "delta_prob": 0.2},
            {"sprite_id": 33, "delta_prob": 0.2},
            {"sprite_id": 12, "delta_prob": 0.001},
            {"sprite_id": 8, "delta_prob": 0.003},
            {"sprite_id": 9, "delta_prob": 0.003},
            {"sprite_id": 10, "delta_prob": 0.003},
        ],
        "rocky_slope_flag": 0,
        "crater_cell_prop_a": 82,
        "crater_cell_prop_b": 83,
    },
    {
        "group_id": 32,
        "ground_key": 46,
        "ground_name": "grass extra tall yellow",
        "pairs": [
            {"sprite_id": 34, "delta_prob": 0.2},
            {"sprite_id": 35, "delta_prob": 0.2},
            {"sprite_id": 12, "delta_prob": 0.001},
            {"sprite_id": 8, "delta_prob": 0.003},
            {"sprite_id": 9, "delta_prob": 0.003},
            {"sprite_id": 10, "delta_prob": 0.003},
        ],
        "rocky_slope_flag": 0,
        "crater_cell_prop_a": 82,
        "crater_cell_prop_b": 83,
    },
)

def _compute_official_sequential_counts(
    specs: Sequence[Tuple[int, str]],
    available_keys: Set[str],
) -> Dict[str, int]:
    """Count sequential 1..N `<stem><N>.mdr` models per category in combined BRZs."""
    counts: Dict[str, int] = {}
    for fid, stem in specs:
        stem_l = stem.lower()
        idx = 1
        while f"{stem_l}{idx}.mdr" in available_keys:
            idx += 1
        counts[str(fid)] = idx - 1
    return counts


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
            key = entry["name"].lower()
            index[key] = {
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
        raise RuntimeError(f"short read for {rec['name']} from {rec['archive_name']}")
    return data


def _selective_rewrite_mdr_materials(
    payload: bytes,
    source_filename: str,
    sample_entry: Dict[str, Any],
    rename_map: Mapping[str, str],
) -> Tuple[bytes, List[Dict[str, Any]]]:
    """Selectively rewrite only exact material tokens in ``rename_map``.

    All other ``rigid.string_1`` tokens and all non-string MDR bytes stay
    byte-identical. Re-parses the rebuilt stream to EOF to verify structure.
    """
    report = parse_mdr(payload, "CMBS", CMBS_RIGID_PROFILE, sample_entry)
    if int(report["read_trace"][-1]["end_offset"]) != len(payload):
        raise ValueError(f"source MDR did not parse to EOF: {source_filename}")

    edits: List[Dict[str, Any]] = []
    for item in report["native_string_fields"]:
        match = STRING_FIELD_RE.fullmatch(str(item.get("field_path", "")))
        if not match:
            continue
        old_value = str(item.get("native_value_display", ""))
        if not old_value or old_value not in rename_map:
            continue
        if item.get("native_truncated_by_embedded_nul"):
            raise ValueError(f"embedded NUL in {source_filename}:{item['field_path']}")
        new_value = rename_map[old_value]
        length_offset = int(item["length_prefix_offset"])
        bytes_offset = int(item["stream_bytes_offset"])
        old_length = int(item["declared_byte_length"])
        if (
            bytes_offset != length_offset + 2
            or length_offset < 0
            or bytes_offset + old_length > len(payload)
        ):
            raise ValueError(f"invalid offsets in {source_filename}:{item['field_path']}")
        stored_len = struct.unpack_from("<H", payload, length_offset)[0]
        if stored_len != old_length:
            raise ValueError(f"u16 length mismatch in {source_filename}:{item['field_path']}")
        old_bytes = payload[bytes_offset : bytes_offset + old_length]
        if old_bytes.decode("ascii") != old_value:
            raise ValueError(f"bytes mismatch in {source_filename}:{item['field_path']}")
        new_bytes = new_value.encode("ascii")
        edits.append(
            {
                "field_path": item["field_path"],
                "old_value": old_value,
                "new_value": new_value,
                "length_offset": length_offset,
                "bytes_offset": bytes_offset,
                "old_length": old_length,
                "new_bytes": new_bytes,
            }
        )

    if not edits:
        return payload, []

    edits.sort(key=lambda e: e["length_offset"])
    out = bytearray()
    cursor = 0
    for e in edits:
        out.extend(payload[cursor : e["length_offset"]])
        out.extend(struct.pack("<H", len(e["new_bytes"])))
        out.extend(e["new_bytes"])
        cursor = e["bytes_offset"] + e["old_length"]
    out.extend(payload[cursor:])
    rebuilt = bytes(out)

    reparsed = parse_mdr(
        rebuilt,
        "CMBS",
        CMBS_RIGID_PROFILE,
        {"filename": source_filename, "archive_path": "rewritten", "offset": 0, "size": len(rebuilt)},
    )
    if int(reparsed["read_trace"][-1]["end_offset"]) != len(rebuilt):
        raise ValueError(f"rewritten MDR did not parse to EOF: {source_filename}")
    return rebuilt, [
        {
            "field_path": e["field_path"],
            "old_value": e["old_value"],
            "new_value": e["new_value"],
        }
        for e in edits
    ]


def _collect_material_bmps_for_stem(
    stem: str, cmbs_index: Mapping[str, Mapping[str, Any]]
) -> List[str]:
    """Collect CMBS BMP filenames matching FUN_006396d0 / FUN_0068ddb0 rules."""
    lower_stem = stem.lower()
    # Map stem_base (without [tag], _normal map, _specular map) -> list of actual keys
    base_tag_re = re.compile(
        r"^" + re.escape(lower_stem) + r"(?: (\d+))?(?: \[[^\]]+\])?(?:_(?:normal|specular) map)?\.bmp$"
    )
    diffuse_re = re.compile(
        r"^" + re.escape(lower_stem) + r"(?: (\d+))?(?: \[[^\]]+\])?\.bmp$"
    )

    by_num: Dict[int, List[str]] = {}
    all_matches: List[str] = []
    for key in cmbs_index:
        if not base_tag_re.match(key):
            continue
        all_matches.append(key)
        dm = diffuse_re.match(key)
        if dm:
            num = int(dm.group(1)) if dm.group(1) else 0
            by_num.setdefault(num, []).append(key)

    selected_nums: Set[int] = set()
    if 0 not in by_num and 1 not in by_num:
        raise FileNotFoundError(f"missing index-0/1 diffuse BMP for material stem {stem!r} in CMBS")
    if 0 in by_num:
        selected_nums.add(0)
    if 1 in by_num:
        selected_nums.add(1)

    idx = 2
    while idx in by_num:
        selected_nums.add(idx)
        idx += 1

    collected: List[str] = []
    for key in sorted(all_matches):
        m = base_tag_re.match(key)
        assert m is not None
        num = int(m.group(1)) if m.group(1) else 0
        if num in selected_nums:
            collected.append(key)
    return collected


def build_wave1_map_assets(
    *,
    cmbs_data_dir: Path,
    cmsf2_data_dir: Path,
    output_dir: Path,
) -> Dict[str, Any]:
    cmbs_index = _index_brz_directory(cmbs_data_dir)
    cmsf2_index = _index_brz_directory(cmsf2_data_dir, exclude_prefix="z_aio")

    output_dir.mkdir(parents=True, exist_ok=True)
    # Candidate records: (source_key, fid, stem, is_shared_delta, raw_mdr, sample_entry, mat_values)
    candidate_mdrs: List[Dict[str, Any]] = []
    exclusive_counts: List[Dict[str, Any]] = []
    shared_delta_counts: List[Dict[str, Any]] = []
    # mat_lower -> set of exact rigid.string_1 raw values seen
    raw_stems_by_lower: Dict[str, Set[str]] = {}

    def register_mdr(fid: int, stem: str, key: str, is_shared_delta: bool) -> None:
        rec = cmbs_index[key]
        raw_mdr = _read_brz_entry(rec)
        sample_entry = {
            "filename": rec["name"],
            "archive_path": str(rec["brz_path"]),
            "offset": rec["offset"],
            "size": rec["size"],
        }
        parsed = parse_mdr(raw_mdr, "CMBS", CMBS_RIGID_PROFILE, sample_entry)
        mats: Set[str] = set()
        for item in parsed["native_string_fields"]:
            if STRING_FIELD_RE.fullmatch(str(item.get("field_path", ""))):
                val = str(item.get("native_value_display", ""))
                if val:
                    mats.add(val)
                    raw_stems_by_lower.setdefault(val.lower(), set()).add(val)
        candidate_mdrs.append(
            {
                "key": key,
                "name": rec["name"],
                "fid": fid,
                "stem": stem,
                "is_shared_delta": is_shared_delta,
                "raw_mdr": raw_mdr,
                "sample_entry": sample_entry,
                "mats": sorted(mats),
            }
        )

    # 1. 21 CMBS-exclusive categories (unlocked at runtime in Wave1TerrainUnlock)
    exclusive_mdr_count = 0
    for fid, stem in WAVE1_FLAVOR_SPECS:
        count = 0
        idx = 1
        while True:
            mdr_name = f"{stem}{idx}.mdr"
            key = mdr_name.lower()
            if key not in cmbs_index:
                break
            if key in cmsf2_index:
                raise RuntimeError(
                    f"MDR collision with CMSF2 native BRZ ({cmsf2_index[key]['archive_name']}): {mdr_name}"
                )
            register_mdr(fid, stem, key, False)
            count += 1
            exclusive_mdr_count += 1
            idx += 1

        if count == 0:
            raise FileNotFoundError(f"no MDRs found in CMBS for flavor {fid}:{stem}")
        exclusive_counts.append({"flavor_id": fid, "stem": stem, "mdr_count": count})

    if exclusive_mdr_count != 95:
        raise RuntimeError(f"expected 95 exclusive Wave 1 MDRs, got {exclusive_mdr_count}")

    # 2. 24 shared native-active categories (1..24): exact official CMBS - CMSF2 set difference
    shared_delta_mdr_count = 0
    for fid, stem in SHARED_FLAVOR_SPECS:
        stem_pat = re.compile(
            r"^" + re.escape(stem.lower()) + r"(\d+)(?:-lod-\d+)?\.mdr$"
        )
        matched: List[Tuple[int, str]] = []
        for key in cmbs_index:
            m = stem_pat.match(key)
            if m and key not in cmsf2_index:
                matched.append((int(m.group(1)), key))
        matched.sort()
        if not matched:
            continue
        for _num, key in matched:
            register_mdr(fid, stem, key, True)
            shared_delta_mdr_count += 1
        shared_delta_counts.append(
            {
                "flavor_id": fid,
                "stem": stem,
                "delta_mdr_count": len(matched),
                "delta_mdrs": [cmbs_index[k]["name"] for _n, k in matched],
            }
        )

    if shared_delta_mdr_count != 58 or len(shared_delta_counts) != 18:
        raise RuntimeError(
            f"expected 58 shared-category delta MDRs across 18 categories, "
            f"got {shared_delta_mdr_count} across {len(shared_delta_counts)}"
        )

    # 3. Collect material BMP families directly from MDR rigid.string_1 dependencies
    # and determine family-wide selective renames when any BMP collides with differing bytes.
    family_keys_by_mat: Dict[str, List[str]] = {}
    rename_map: Dict[str, str] = {}
    renamed_mat_lowers: Set[str] = set()
    skipped_identical_map: Dict[str, Dict[str, str]] = {}

    for mat_lower in sorted(raw_stems_by_lower):
        fam_keys = _collect_material_bmps_for_stem(mat_lower, cmbs_index)
        family_keys_by_mat[mat_lower] = fam_keys
        has_diff_collision = False
        for key in fam_keys:
            if key in cmsf2_index:
                cmbs_sha = hashlib.sha256(_read_brz_entry(cmbs_index[key])).hexdigest()
                cmsf2_sha = hashlib.sha256(_read_brz_entry(cmsf2_index[key])).hexdigest()
                if cmbs_sha != cmsf2_sha:
                    has_diff_collision = True
                    break
        if has_diff_collision:
            renamed_mat_lowers.add(mat_lower)
            for raw_val in sorted(raw_stems_by_lower[mat_lower]):
                rename_map[raw_val] = "aio_cmbs_" + raw_val

    # Apply selective material string rewrites across ALL exported MDRs referencing renamed stems
    mdr_records: List[Tuple[str, bytes]] = []
    rewrites: List[Dict[str, Any]] = []
    exported_mdr_keys: Set[str] = set()
    for item in candidate_mdrs:
        exported_mdr_keys.add(item["key"])
        needs_rewrite = any(m in rename_map for m in item["mats"])
        if needs_rewrite:
            final_mdr, edit_log = _selective_rewrite_mdr_materials(
                item["raw_mdr"], item["name"], item["sample_entry"], rename_map
            )
            if not edit_log:
                raise RuntimeError(
                    f"expected selective material rewrite in {item['name']} for {item['mats']}"
                )
            rewrites.append({"file": item["name"], "edits": edit_log})
        else:
            final_mdr = item["raw_mdr"]
        mdr_records.append((item["name"], final_mdr))

    # Materialize BMPs across all families (renaming entire family when mat_lower in renamed_mat_lowers)
    bmp_by_target_lower: Dict[str, Tuple[str, bytes]] = {}
    renamed_bmps: List[Dict[str, str]] = []
    renamed_source_seen: Set[str] = set()

    for mat_lower in sorted(family_keys_by_mat):
        is_renamed = mat_lower in renamed_mat_lowers
        for key in family_keys_by_mat[mat_lower]:
            rec = cmbs_index[key]
            raw_bmp = _read_brz_entry(rec)
            cmbs_sha = hashlib.sha256(raw_bmp).hexdigest()
            orig_name = rec["name"]

            if not is_renamed and key in cmsf2_index:
                cmsf2_sha = hashlib.sha256(_read_brz_entry(cmsf2_index[key])).hexdigest()
                if cmsf2_sha != cmbs_sha:
                    raise RuntimeError(
                        f"unexpected BMP mismatch without family rename for {orig_name}"
                    )
                skipped_identical_map[orig_name.lower()] = {
                    "name": orig_name,
                    "sha256": cmbs_sha,
                }
                continue

            target_name = ("aio_cmbs_" + orig_name) if is_renamed else orig_name
            target_lower = target_name.lower()
            if is_renamed and orig_name.lower() not in renamed_source_seen:
                renamed_source_seen.add(orig_name.lower())
                renamed_bmps.append(
                    {
                        "material_stem": mat_lower,
                        "source_name": orig_name,
                        "target_name": target_name,
                    }
                )
            if target_lower in cmsf2_index:
                raise RuntimeError(
                    f"BMP collision with CMSF2 native BRZ ({cmsf2_index[target_lower]['archive_name']}): "
                    f"{target_name}"
                )
            if target_lower in bmp_by_target_lower:
                if bmp_by_target_lower[target_lower][1] != raw_bmp:
                    raise RuntimeError(f"conflicting duplicate BMP target {target_name}")
            else:
                bmp_by_target_lower[target_lower] = (target_name, raw_bmp)

    bmp_records = [bmp_by_target_lower[k] for k in sorted(bmp_by_target_lower)]
    skipped_identical = [skipped_identical_map[k] for k in sorted(skipped_identical_map)]
    all_records = mdr_records + bmp_records
    total_count = len(all_records)

    brz_path = output_dir / "z_aio_cmbs_map_wave1.brz"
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
        or packed_count != total_count
        or cnt != total_count
        or verified_toc_size != toc_size
        or len(entries) != total_count
        or brz_path.stat().st_size != sentinel_offset
    ):
        raise RuntimeError(f"BRZ verification failed for {brz_path}")

    combined_mdr_keys = set(cmsf2_index) | exported_mdr_keys
    official_variant_counts = _compute_official_sequential_counts(
        list(SHARED_FLAVOR_SPECS) + list(WAVE1_FLAVOR_SPECS),
        combined_mdr_keys,
    )

    unlock_doc = {
        "schema": SCHEMA_UNLOCK,
        "data_version": 1,
        "source_title": "CMBS",
        "ground_keys": list(WAVE1_GROUND_KEYS),
        # Strictly the 21 exclusive Wave 1 unlocked categories; 1..24 stay natively active.
        "flavor_ids": [fid for fid, _ in WAVE1_FLAVOR_SPECS],
        "official_flavor_variant_counts": official_variant_counts,
        "doodad_groups": list(WAVE1_DOODAD_GROUPS),
    }
    unlock_path = output_dir / "wave1_map_terrain_unlock.json"
    unlock_path.write_text(
        json.dumps(unlock_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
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
            "exclusive_mdr_files": exclusive_mdr_count,
            "shared_delta_mdr_files": shared_delta_mdr_count,
            "mdr_files": len(mdr_records),
            "bmp_files": len(bmp_records),
            "total_files": total_count,
            "skipped_identical_host_bmps": len(skipped_identical),
            "ground_bmps_shipped": 0,
            "ui_button_bmps_shipped": 0,
        },
        "per_flavor_counts": exclusive_counts,
        "shared_delta_flavor_counts": shared_delta_counts,
        "official_flavor_variant_counts": official_variant_counts,
        "selective_mdr_rewrites": rewrites,
        "renamed_bmps": renamed_bmps,
        "skipped_identical_host_bmps": skipped_identical,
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
    report_path = output_dir / "wave1_map_assets_report.json"
    report_path.write_text(
        json.dumps(report_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return report_doc


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Build CMBS -> CMSF2 Wave 1 map assets BRZ & unlock config")
    parser.add_argument("--cmbs-data-dir", "--source-data-dir", dest="cmbs_data_dir", type=Path, required=True, help="Source title Data/ directory")
    parser.add_argument("--cmsf2-data-dir", "--host-data-dir", dest="cmsf2_data_dir", type=Path, required=True, help="Host CMSF2 Data/ directory")
    parser.add_argument("--output-dir", type=Path, required=True, help="Working output directory")
    args = parser.parse_args(argv)
    report = build_wave1_map_assets(
        cmbs_data_dir=args.cmbs_data_dir.resolve(),
        cmsf2_data_dir=args.cmsf2_data_dir.resolve(),
        output_dir=args.output_dir.resolve(),
    )
    print(
        f"[wave1_map_assets] built {report['archive']['filename']}: "
        f"{report['counts']['mdr_files']} MDR + {report['counts']['bmp_files']} BMP = "
        f"{report['counts']['total_files']} files ({report['archive']['size_bytes']} B)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
