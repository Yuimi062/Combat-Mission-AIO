#!/usr/bin/env python3
"""Offline CMBS -> CMSF2 Wave 3 facade & roof style union building asset builder.

Produces into --output-dir:
  - wave3_facade_style_union.json (schema: aio.wave3-facade-style-union.v1)
  - wave3_roof_style_union.json   (schema: aio.wave3-roof-style-union.v1, v2)
  - wave3_building_manifest.json  (provenance & host BRZ reuse summary)

Never writes directly to Game Data/; pack_builder stages into data/.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from brz_tool import parse_brz_toc  # noqa: E402

SCHEMA_ID = "aio.wave3-facade-style-union.v1"
CROSSWALK_ID = "cmbs_to_cmsf2_facade_style_v1"

ROOF_SCHEMA_ID = "aio.wave3-roof-style-union.v1"
ROOF_CROSSWALK_ID = "cmbs_to_cmsf2_roof_style_v2"
CMSF2_ROOF_TABLE_VA = 0x00A82D20
CMSF2_ROOF_ROW_COUNT = 8
CMBS_ROOF_TABLE_VA = 0x00A98920
CMBS_ROOF_ROW_COUNT = 44
ROOF_ROW_STRIDE = 0x5C
ROOF_UNION_ROW_COUNT = CMSF2_ROOF_ROW_COUNT + CMBS_ROOF_ROW_COUNT  # 52
# Remap colliding roof MDR models 1..8 -> 61..68 and roof3..7 textures -> 63..67
ROOF_MDL_REMAP: Dict[int, int] = {m: 60 + m for m in range(1, 9)}
ROOF_TEX_REMAP: Dict[int, int] = {t: 60 + t for t in range(3, 8)}

CMSF2_FACADE_TABLE_VA = 0x00A83A00
CMSF2_FACADE_ROW_COUNT = 32
CMBS_FACADE_TABLE_VA = 0x00A961C0
CMBS_FACADE_ROW_COUNT = 70
FACADE_ROW_STRIDE = 0x90
UNION_ROW_COUNT = 71
MAX_HOST_ID = 70

DEFAULT_CMSF2_EXE = REPO_ROOT / "CM Shock Force 2.exe"
DEFAULT_CMSF2_DATA = REPO_ROOT / "Data"
DEFAULT_CMBS_EXE = Path("cmbs_unpacked.exe")


def _build_fixed_crosswalk() -> Dict[int, int]:
    cw: Dict[int, int] = {0: 0}
    for i in range(1, 28):
        cw[i] = i
    for i in range(28, 34):
        cw[i] = i + 4  # 28..33 -> 32..37
    cw[34] = 28
    cw[35] = 29
    cw[36] = 30
    cw[37] = 38  # host 31 preserved
    for i in range(38, 70):
        cw[i] = i + 1  # 38..69 -> 39..70
    return cw


FIXED_CROSSWALK: Dict[int, int] = _build_fixed_crosswalk()


def _va_to_file_offset(pe_bytes: bytes, va: int) -> int:
    pe_off = struct.unpack_from("<I", pe_bytes, 0x3C)[0]
    num_sec = struct.unpack_from("<H", pe_bytes, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", pe_bytes, pe_off + 20)[0]
    img_base = struct.unpack_from("<I", pe_bytes, pe_off + 24 + 28)[0]
    sec_off = pe_off + 24 + opt_sz
    rva = va - img_base
    for i in range(num_sec):
        s = pe_bytes[sec_off + i * 40 : sec_off + (i + 1) * 40]
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", s, 8)
        if vaddr <= rva < vaddr + max(vsize, rsize):
            return rptr + (rva - vaddr)
    raise ValueError(f"VA 0x{va:08X} not mapped in PE sections")


def _read_facade_rows(exe_path: Path, table_va: int, row_count: int) -> List[bytes]:
    pe = exe_path.read_bytes()
    off = _va_to_file_offset(pe, table_va)
    total = row_count * FACADE_ROW_STRIDE
    raw = pe[off : off + total]
    if len(raw) != total:
        raise ValueError(f"Short read at 0x{table_va:08X} in {exe_path}: {len(raw)} != {total}")
    rows: List[bytes] = []
    for idx in range(row_count):
        chunk = raw[idx * FACADE_ROW_STRIDE : (idx + 1) * FACADE_ROW_STRIDE]
        rid = struct.unpack_from("<i", chunk, 0)[0]
        if rid != idx:
            raise ValueError(f"{exe_path.name} row {idx} has unexpected id={rid}")
        rows.append(chunk)
    return rows


def _decode_row_fields(chunk: bytes, host_id: int, source_id: int) -> Dict[str, Any]:
    name_raw = chunk[4:0x44]
    name = name_raw.split(b"\x00", 1)[0].decode("ascii", errors="strict")
    slots: List[Dict[str, Any]] = []
    for s in range(6):
        soff = 0x44 + s * 12
        kind = struct.unpack_from("<i", chunk, soff)[0]
        x, y = struct.unpack_from("<ff", chunk, soff + 4)
        slots.append({"kind": kind, "x": float(x), "y": float(y)})
    is_longwindow, is_blank_or_destroyed, is_rubble_hole, pad = chunk[0x8C:0x90]
    return {
        "host_id": host_id,
        "source_id": source_id,
        "name": name,
        "slots": slots,
        "is_longwindow": int(is_longwindow),
        "is_blank_or_destroyed": int(is_blank_or_destroyed),
        "is_rubble_hole": int(is_rubble_hole),
        "pad": int(pad),
    }


def _read_roof_rows(exe_path: Path, table_va: int, row_count: int) -> List[bytes]:
    pe = exe_path.read_bytes()
    off = _va_to_file_offset(pe, table_va)
    total = row_count * ROOF_ROW_STRIDE
    raw = pe[off : off + total]
    if len(raw) != total:
        raise ValueError(f"Short roof read at 0x{table_va:08X} in {exe_path}: {len(raw)} != {total}")
    rows: List[bytes] = []
    for idx in range(row_count):
        chunk = raw[idx * ROOF_ROW_STRIDE : (idx + 1) * ROOF_ROW_STRIDE]
        rid = struct.unpack_from("<I", chunk, 0)[0]
        if rid != idx:
            raise ValueError(f"{exe_path.name} roof row {idx} has unexpected id={rid}")
        rows.append(chunk)
    return rows


def _decode_roof_row_fields(chunk: bytes, host_id: int, source_id: int) -> Dict[str, Any]:
    raw_mdl, raw_tex, extra_fl, f7 = struct.unpack_from("<BBBB", chunk, 4)
    f8 = struct.unpack_from("<B", chunk, 8)[0]
    field_0c = struct.unpack_from("<I", chunk, 0x0C)[0]
    height = struct.unpack_from("<f", chunk, 0x10)[0]
    raw_fps = list(struct.unpack_from("<13I", chunk, 0x14))
    # Trim trailing zeros while preserving non-zero entries cleanly
    fp_count = len(raw_fps)
    while fp_count > 0 and raw_fps[fp_count - 1] == 0:
        fp_count -= 1
    return {
        "host_id": host_id,
        "source_id": source_id,
        "mdl": int(ROOF_MDL_REMAP.get(raw_mdl, raw_mdl)),
        "tex": int(ROOF_TEX_REMAP.get(raw_tex, raw_tex)),
        "raw_mdl": int(raw_mdl),
        "raw_tex": int(raw_tex),
        "extra_fl": int(extra_fl),
        "f7": int(f7),
        "f8": int(f8),
        "field_0c": int(field_0c),
        "height": float(height),
        "fps": [int(v) for v in raw_fps[:fp_count]],
    }


def _verify_host_brz_facade_sets(data_dir: Path) -> Dict[str, Any]:
    if not data_dir.is_dir():
        raise FileNotFoundError(f"CMSF2 Data directory not found: {data_dir}")
    found: set[str] = set()
    for brz_path in sorted(data_dir.glob("*.brz"), key=lambda p: p.name.lower()):
        if brz_path.name.lower().startswith("z_aio"):
            continue
        with brz_path.open("rb") as f:
            _, _, _, ents = parse_brz_toc(f)
        for e in ents:
            name = e["name"].lower()
            if name.startswith(("facade", "window", "longwindow", "balcony")):
                found.add(name)
    required_suffixes = (
        "interior",
        "exterior-single",
        "exterior-bottom",
        "exterior-middle",
        "exterior-top",
    )
    missing: List[str] = []
    for n in range(1, 9):
        for suf in required_suffixes:
            stem = f"facade{n}-{suf}.bmp"
            if stem not in found:
                missing.append(stem)
    if missing:
        raise RuntimeError(f"CMSF2 Data/ missing required host facade BMPs: {missing}")
    return {
        "host_facade_sets": list(range(1, 9)),
        "host_matching_bmp_count": len(found),
        "missing_required_stems": [],
    }


def build_wave3_building_assets(
    *,
    output_dir: Path,
    cmsf2_exe: Path = DEFAULT_CMSF2_EXE,
    cmbs_exe: Path = DEFAULT_CMBS_EXE,
    cmsf2_data_dir: Path = DEFAULT_CMSF2_DATA,
) -> Tuple[Path, Path]:
    cmsf2_rows = _read_facade_rows(cmsf2_exe, CMSF2_FACADE_TABLE_VA, CMSF2_FACADE_ROW_COUNT)
    cmbs_rows = _read_facade_rows(cmbs_exe, CMBS_FACADE_TABLE_VA, CMBS_FACADE_ROW_COUNT)

    # Verify exact payload equivalence [0x04..0x90] for identity & reuse mappings.
    for src_id, dst_id in FIXED_CROSSWALK.items():
        if dst_id < CMSF2_FACADE_ROW_COUNT:
            if cmsf2_rows[dst_id][4:] != cmbs_rows[src_id][4:]:
                raise ValueError(
                    f"Crosswalk payload mismatch for src={src_id} -> host={dst_id}"
                )

    append_by_host: Dict[int, Dict[str, Any]] = {}
    for src_id, dst_id in sorted(FIXED_CROSSWALK.items(), key=lambda kv: kv[1]):
        if dst_id >= CMSF2_FACADE_ROW_COUNT:
            if dst_id in append_by_host:
                raise ValueError(f"Duplicate append host_id {dst_id}")
            append_by_host[dst_id] = _decode_row_fields(cmbs_rows[src_id], dst_id, src_id)

    expected_append_ids = list(range(CMSF2_FACADE_ROW_COUNT, UNION_ROW_COUNT))
    if sorted(append_by_host.keys()) != expected_append_ids:
        raise ValueError(
            f"Append host IDs {sorted(append_by_host.keys())} != expected {expected_append_ids}"
        )

    brz_summary = _verify_host_brz_facade_sets(cmsf2_data_dir)

    union_doc: Dict[str, Any] = {
        "schema": SCHEMA_ID,
        "data_version": 1,
        "source_title": "CMBS",
        "crosswalk_id": CROSSWALK_ID,
        "native_row_count": CMSF2_FACADE_ROW_COUNT,
        "union_row_count": UNION_ROW_COUNT,
        "max_host_id": MAX_HOST_ID,
        "row_stride": FACADE_ROW_STRIDE,
        "crosswalk": {str(k): v for k, v in sorted(FIXED_CROSSWALK.items())},
        "append_rows": [append_by_host[hid] for hid in expected_append_ids],
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    union_path = output_dir / "wave3_facade_style_union.json"
    union_bytes = (json.dumps(union_doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    union_path.write_bytes(union_bytes)
    union_sha256 = hashlib.sha256(union_bytes).hexdigest()

    # Build Wave 3 roof style union v2 (52 rows: 0..7 native CMSF2 preserved, 8..51 CMBS 0..43)
    _read_roof_rows(cmsf2_exe, CMSF2_ROOF_TABLE_VA, CMSF2_ROOF_ROW_COUNT)
    cmbs_roof_rows = _read_roof_rows(cmbs_exe, CMBS_ROOF_TABLE_VA, CMBS_ROOF_ROW_COUNT)
    roof_crosswalk = {s: CMSF2_ROOF_ROW_COUNT + s for s in range(CMBS_ROOF_ROW_COUNT)}
    roof_append_rows = [
        _decode_roof_row_fields(cmbs_roof_rows[s], roof_crosswalk[s], s)
        for s in range(CMBS_ROOF_ROW_COUNT)
    ]
    roof_doc: Dict[str, Any] = {
        "schema": ROOF_SCHEMA_ID,
        "data_version": 2,
        "source_title": "CMBS",
        "crosswalk_id": ROOF_CROSSWALK_ID,
        "native_row_count": CMSF2_ROOF_ROW_COUNT,
        "union_row_count": ROOF_UNION_ROW_COUNT,
        "max_host_id": ROOF_UNION_ROW_COUNT - 1,
        "row_stride": ROOF_ROW_STRIDE,
        "mdl_collision_remap": {str(k): v for k, v in sorted(ROOF_MDL_REMAP.items())},
        "tex_collision_remap": {str(k): v for k, v in sorted(ROOF_TEX_REMAP.items())},
        "crosswalk": {str(k): v for k, v in sorted(roof_crosswalk.items())},
        "append_rows": roof_append_rows,
    }
    roof_path = output_dir / "wave3_roof_style_union.json"
    roof_bytes = (json.dumps(roof_doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    roof_path.write_bytes(roof_bytes)
    roof_sha256 = hashlib.sha256(roof_bytes).hexdigest()

    manifest_doc: Dict[str, Any] = {
        "schema": "aio.wave3-building-manifest.v1",
        "source_title": "CMBS",
        "crosswalk_id": CROSSWALK_ID,
        "union_document": "wave3_facade_style_union.json",
        "union_sha256": union_sha256,
        "native_row_count": CMSF2_FACADE_ROW_COUNT,
        "union_row_count": UNION_ROW_COUNT,
        "append_row_count": len(expected_append_ids),
        "roof_crosswalk_id": ROOF_CROSSWALK_ID,
        "roof_union_document": "wave3_roof_style_union.json",
        "roof_union_sha256": roof_sha256,
        "roof_native_row_count": CMSF2_ROOF_ROW_COUNT,
        "roof_union_row_count": ROOF_UNION_ROW_COUNT,
        "roof_append_row_count": len(roof_append_rows),
        "host_brz_reuse": brz_summary,
    }
    manifest_path = output_dir / "wave3_building_manifest.json"
    manifest_path.write_text(
        json.dumps(manifest_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return union_path, manifest_path


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build CMBS -> CMSF2 Wave 3 facade style union JSON."
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--cmsf2-exe", "--host-exe", dest="cmsf2_exe", type=Path, default=DEFAULT_CMSF2_EXE)
    parser.add_argument("--cmbs-exe", "--source-exe", dest="cmbs_exe", type=Path, default=DEFAULT_CMBS_EXE)
    parser.add_argument("--cmsf2-data-dir", "--host-data-dir", dest="cmsf2_data_dir", type=Path, default=DEFAULT_CMSF2_DATA)
    args = parser.parse_args(argv)

    union_path, manifest_path = build_wave3_building_assets(
        output_dir=args.output_dir.resolve(),
        cmsf2_exe=args.cmsf2_exe.resolve(),
        cmbs_exe=args.cmbs_exe.resolve(),
        cmsf2_data_dir=args.cmsf2_data_dir.resolve(),
    )
    print(f"[wave3] wrote {union_path}")
    print(f"[wave3] wrote {manifest_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
