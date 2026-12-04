#!/usr/bin/env python3
"""Read-only exporter for CMBS nation Typical soft-factor tables.

Extracts the nation Typical soft-factor rows from ``cmbs_unpacked.exe``
(table base ``0x00C4E990``, stride ``0x22C``, branch rows ``br=0..9`` at
``+0xC4 + br * 0x24`` as ``<7I`` where ``words[2:7]`` are
``lead, exp, mot, fit, sup``) and writes ``nation_soft_factors.json`` keyed by
``aio_bs_nation`` (``0=US, 1=RUS, 2=UKR``) with full coverage for CMSF2
``host_category`` ``1..15``.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
AIO_ROOT = SCRIPT_DIR.parent
REPO_ROOT = AIO_ROOT.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from parser_cmbs import MiniPE  # noqa: E402

DEFAULT_CMBS_EXE = Path("cmbs_unpacked.exe")
DEFAULT_OUT_JSON = REPO_ROOT / "mods" / "cmbs_runtime" / "data" / "nation_soft_factors.json"
DEFAULT_MANIFEST_JSON = REPO_ROOT / "mods" / "cmbs_runtime" / "manifest.json"

SCHEMA_ID = "aio.cmx2.nation-soft-factors/v1"
CMBS_NATION_TABLE_VA = 0x00C4E990
CMBS_NATION_STRIDE = 0x22C
CMBS_BRANCH_OFFSET = 0xC4
CMBS_BRANCH_STRIDE = 0x24
CMBS_BRANCH_COUNT = 10  # br=0..9 fits cleanly inside 0x22C (0xC4 + 10*0x24 = 0x22C)

# Verified against cmbs_unpacked.exe (0x00C4E990, stride 0x22C) and parser_cmbs.py:
#   cmbs_nat=0: side=0, string_id=2401 -> U.S. Army    (aio_bs_nation=0, host_nation=0)
#   cmbs_nat=1: side=1, string_id=2012 -> Russian Army (aio_bs_nation=1, host_nation=1)
#   cmbs_nat=2: side=0, string_id=2396 -> Ukrainian Army (aio_bs_nation=2, host_nation=3)
NATION_SPECS = (
    {
        "cmbs_nat": 0,
        "aio_bs_nation": 0,
        "host_nation": 0,
        "code": "US",
        "name": "U.S. Army",
        "expected_side": 0,
        "expected_string_id": 2401,
        "host_to_source_branch": {1: 1, 2: 2, 4: 4, 13: 7, 14: 8, 15: 9},
    },
    {
        "cmbs_nat": 1,
        "aio_bs_nation": 1,
        "host_nation": 1,
        "code": "RUS",
        "name": "Russian Army",
        "expected_side": 1,
        "expected_string_id": 2012,
        "host_to_source_branch": {1: 1, 7: 5, 13: 7, 14: 8, 15: 9},
    },
    {
        "cmbs_nat": 2,
        "aio_bs_nation": 2,
        "host_nation": 3,
        "code": "UKR",
        "name": "Ukrainian Army",
        "expected_side": 0,
        "expected_string_id": 2396,
        "host_to_source_branch": {2: 2, 7: 5, 13: 7, 14: 8, 15: 9},
    },
)


def _tuple_dict(vals: Tuple[int, int, int, int, int]) -> Dict[str, int]:
    return {
        "lead": vals[0],
        "exp": vals[1],
        "mot": vals[2],
        "fit": vals[3],
        "sup": vals[4],
    }


def extract_nation_soft_factors(cmbs_exe: Path) -> Dict[str, Any]:
    if not cmbs_exe.is_file():
        raise FileNotFoundError(f"CMBS executable not found: {cmbs_exe}")

    pe = MiniPE(str(cmbs_exe))
    if pe.image_base != 0x00400000:
        raise ValueError(f"Unexpected CMBS ImageBase 0x{pe.image_base:08X} (expected 0x00400000)")

    nations_out: List[Dict[str, Any]] = []
    for spec in NATION_SPECS:
        cmbs_nat = spec["cmbs_nat"]
        row_va = CMBS_NATION_TABLE_VA + cmbs_nat * CMBS_NATION_STRIDE
        header_words = struct.unpack_from("<8I", pe.read_bytes_at_va(row_va, 32))
        nat_id, side, str_id = header_words[0], header_words[5], header_words[2]
        if nat_id != cmbs_nat or side != spec["expected_side"] or str_id != spec["expected_string_id"]:
            raise ValueError(
                f"CMBS nation header mismatch at 0x{row_va:08X}: "
                f"got nat_id={nat_id}, side={side}, string_id={str_id}; "
                f"expected nat_id={cmbs_nat}, side={spec['expected_side']}, string_id={spec['expected_string_id']}"
            )

        raw_branches: Dict[str, Dict[str, Any]] = {}
        non_zero_tuples: List[Tuple[int, int, int, int, int]] = []
        for br in range(CMBS_BRANCH_COUNT):
            br_va = row_va + CMBS_BRANCH_OFFSET + br * CMBS_BRANCH_STRIDE
            w = struct.unpack_from("<7I", pe.read_bytes_at_va(br_va, 28))
            vals = (int(w[2]), int(w[3]), int(w[4]), int(w[5]), int(w[6]))
            is_non_zero = any(vals)
            if br >= 1 and is_non_zero:
                non_zero_tuples.append(vals)
            raw_branches[str(br)] = {
                "header0": int(w[0]),
                "header1": int(w[1]),
                **_tuple_dict(vals),
                "non_zero": is_non_zero,
            }

        unique_defaults = sorted(set(non_zero_tuples))
        if len(unique_defaults) != 1:
            raise ValueError(
                f"Nation {spec['code']} (cmbs_nat={cmbs_nat}) expected exactly 1 canonical "
                f"non-zero Typical tuple across br=1..9, found {unique_defaults}"
            )
        default_tuple = unique_defaults[0]

        host_to_src: Dict[int, int] = spec["host_to_source_branch"]
        host_categories: Dict[str, Dict[str, Any]] = {}
        for host_cat in range(1, 16):
            src_br: Optional[int] = host_to_src.get(host_cat)
            chosen: Tuple[int, int, int, int, int] = default_tuple
            origin = "nation_default_fallback"
            if src_br is not None:
                br_entry = raw_branches[str(src_br)]
                br_vals = (
                    br_entry["lead"],
                    br_entry["exp"],
                    br_entry["mot"],
                    br_entry["fit"],
                    br_entry["sup"],
                )
                if any(br_vals):
                    chosen = br_vals
                    origin = "cmbs_source_branch"
            if not any(chosen):
                raise ValueError(
                    f"Nation {spec['code']} host_category={host_cat} resolved to all-zero soft factors"
                )
            host_categories[str(host_cat)] = {
                **_tuple_dict(chosen),
                "source_branch": src_br,
                "source_origin": origin,
            }

        nations_out.append(
            {
                "aio_bs_nation": spec["aio_bs_nation"],
                "cmbs_nat": cmbs_nat,
                "host_nation": spec["host_nation"],
                "code": spec["code"],
                "name": spec["name"],
                "source_table_va": f"0x{row_va:08X}",
                "source_side": side,
                "source_string_id": str_id,
                "nation_default": _tuple_dict(default_tuple),
                "raw_source_branches": raw_branches,
                "host_categories": host_categories,
            }
        )

    return {
        "schema": SCHEMA_ID,
        "source_executable": cmbs_exe.name,
        "source_table_base_va": f"0x{CMBS_NATION_TABLE_VA:08X}",
        "source_table_stride": f"0x{CMBS_NATION_STRIDE:X}",
        "source_branch_offset": f"0x{CMBS_BRANCH_OFFSET:X}",
        "source_branch_stride": f"0x{CMBS_BRANCH_STRIDE:X}",
        "host_nation_table_stride": "0x304",
        "value_fields": ["lead", "exp", "mot", "fit", "sup"],
        "aio_bs_nation_order": {"0": "US", "1": "RUS", "2": "UKR"},
        "nations": nations_out,
    }


def build_manifest_domain_summary(document: Dict[str, Any], table_rel_path: str = "data/nation_soft_factors.json") -> Dict[str, Any]:
    return {
        "status": "exported_runtime_ready",
        "table": table_rel_path,
        "schema": document["schema"],
        "source_table_base_va": document["source_table_base_va"],
        "nation_count": len(document["nations"]),
        "nations": [
            {
                "aio_bs_nation": n["aio_bs_nation"],
                "cmbs_nat": n["cmbs_nat"],
                "host_nation": n["host_nation"],
                "code": n["code"],
                "nation_default": n["nation_default"],
                "host_category_count": len(n["host_categories"]),
            }
            for n in document["nations"]
        ],
    }


def update_manifest_file(manifest_path: Path, document: Dict[str, Any]) -> None:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    domains = manifest.setdefault("content_domains", {})
    domains["nation_soft_factors"] = build_manifest_domain_summary(document)
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Export CMBS nation Typical soft-factor table to JSON.")
    parser.add_argument("--cmbs-exe", type=Path, default=DEFAULT_CMBS_EXE, help="Path to cmbs_unpacked.exe")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUT_JSON, help="Output nation_soft_factors.json path")
    parser.add_argument(
        "--manifest",
        type=Path,
        default=None,
        help="Optional pack manifest.json to register content_domains.nation_soft_factors",
    )
    args = parser.parse_args(argv)

    document = extract_nation_soft_factors(args.cmbs_exe)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if args.manifest is not None:
        update_manifest_file(args.manifest, document)

    for n in document["nations"]:
        d = n["nation_default"]
        print(
            f"Exported {n['code']} (aio_bs_nation={n['aio_bs_nation']}, cmbs_nat={n['cmbs_nat']}, "
            f"host_nation={n['host_nation']}): default=({d['lead']},{d['exp']},{d['mot']},{d['fit']},{d['sup']}) "
            f"host_categories={len(n['host_categories'])}"
        )
    print(f"Wrote {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
