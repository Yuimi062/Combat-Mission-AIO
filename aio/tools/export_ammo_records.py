#!/usr/bin/env python3
"""Capture exact Ghidra Ammo rows and compare complete payload bytes.

Byte-equal candidates are evidence, not runtime mappings. No PE scanning,
table-end guesses, float tolerances, similarity scores or nearest matches.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlencode
from urllib.request import ProxyHandler, build_opener

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ammo_row_crosswalk import constructor_scalar  # noqa: E402  (sibling module in aio/tools)


STRIDE = 0x6C
CAPTURE_SCHEMA = "aio.ghidra.ammo.capture.v1"
LAYOUTS = {
    "CMBS": {"program": "/cmbs_unpacked.exe", "base": 0xC047F0, "max_id": 0x239,
             "getter": "FUN_005BB1E0", "replacement_helper": "FUN_005C50F0"},
    "CMSF2": {"program": "/CM Shock Force 2.exe", "base": 0xC02940, "max_id": 0x250,
              "getter": "FUN_005B5050", "replacement_helper": "FUN_005BED70"},
}
MODEL_VIEW_BASES = {"CMBS": 0xAF052C, "CMSF2": 0xAD9854}


def load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def write_json(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                    encoding="utf-8")


def capture_table(title: str, base_url: str) -> dict[str, Any]:
    """Read the native getter/helper bounded range, including sentinel row zero."""
    layout = LAYOUTS[title]
    opener = build_opener(ProxyHandler({}))
    rows, chunks = [], []
    for first in range(0, layout["max_id"] + 1, 96):
        count = min(96, layout["max_id"] + 1 - first)
        address, length = layout["base"] + first * STRIDE, count * STRIDE
        query = urlencode({"program": layout["program"], "address": hex(address), "length": length})
        with opener.open(f"{base_url.rstrip('/')}/read_memory?{query}", timeout=30) as stream:
            response = json.load(stream)
        if response.get("program") != layout["program"].lstrip("/"):
            raise ValueError(f"Ghidra program mismatch while reading {title}")
        if int(response.get("address", "-1"), 16) != address:
            raise ValueError(f"Ghidra address mismatch at {address:#x}")
        data = response.get("data")
        if (not isinstance(data, list) or len(data) != length or
                any(type(byte) is not int or not 0 <= byte <= 255 for byte in data)):
            raise ValueError(f"incomplete Ghidra bytes at {address:#x}")
        raw = bytes(data)
        if "hex" in response and bytes.fromhex(response["hex"]) != raw:
            raise ValueError(f"Ghidra hex/data disagreement at {address:#x}")
        chunks.append({"address": f"0x{address:08X}", "first_id": first, "rows": count,
                       "length": length})
        for index in range(count):
            row_id = first + index
            rows.append({"id": row_id, "address": f"0x{layout['base'] + row_id * STRIDE:08X}",
                         "raw_hex": raw[index * STRIDE:(index + 1) * STRIDE].hex()})
    return {"schema": CAPTURE_SCHEMA, "title": title, "program": layout["program"],
            "base": f"0x{layout['base']:08X}", "stride": STRIDE,
            "max_id": layout["max_id"], "row_zero": "captured sentinel; not an imported unit",
            "capture_method": "Ghidra analyzed-program exact read_memory; no PE or end probing",
            "geometry_evidence": {"getter": layout["getter"],
                                  "replacement_helper": layout["replacement_helper"],
                                  "file": "analysis/porting_wave27_ammo_native.json"},
            "initialization_stage": "static analyzed image; post-initializer state not inferred",
            "chunks": chunks, "rows": rows}


def load_table(path: Path, title: str) -> dict[int, bytes]:
    capture, layout = load_json(path), LAYOUTS[title]
    if (capture.get("schema") != CAPTURE_SCHEMA or capture.get("title") != title or
            capture.get("program") != layout["program"] or capture.get("stride") != STRIDE or
            int(capture.get("base", "0"), 16) != layout["base"] or
            capture.get("max_id") != layout["max_id"]):
        raise ValueError(f"not the supported exact {title} capture: {path}")
    rows = {}
    for entry in capture.get("rows", []):
        row_id = entry.get("id")
        if type(row_id) is not int or row_id in rows or not 0 <= row_id <= layout["max_id"]:
            raise ValueError(f"invalid/duplicate {title} row ID: {row_id}")
        raw = bytes.fromhex(entry["raw_hex"])
        if len(raw) != STRIDE or int(entry["address"], 16) != layout["base"] + row_id * STRIDE:
            raise ValueError(f"wrong row geometry for {title} {row_id}")
        rows[row_id] = raw
    if set(rows) != set(range(layout["max_id"] + 1)):
        raise ValueError(f"{title} capture does not contain the exact bounded row range")
    return rows


def capture_model_views(rows: dict[int, bytes], title: str, base_url: str) -> dict[str, Any]:
    """Capture only model indices actually selected at Ammo+0x54, not a guessed table extent."""
    layout = LAYOUTS[title]
    opener = build_opener(ProxyHandler({}))
    indices = sorted({struct.unpack_from("<I", row, 0x54)[0] for row in rows.values()} - {0})
    views = []
    for index in indices:
        address = MODEL_VIEW_BASES[title] + index * 0x28
        query = urlencode({"program": layout["program"], "address": hex(address), "length": 0x28})
        with opener.open(f"{base_url.rstrip('/')}/read_memory?{query}", timeout=30) as stream:
            response = json.load(stream)
        data = response.get("data")
        if (response.get("program") != layout["program"].lstrip("/") or
                int(response.get("address", "-1"), 16) != address or
                not isinstance(data, list) or len(data) != 0x28):
            raise ValueError(f"incomplete/wrong model view {title}:{index}")
        raw = bytes(data)
        zero = raw.find(b"\0", 4)
        if zero < 0:
            raise ValueError(f"model token exceeds captured indexed view {title}:{index}")
        views.append({"id": index, "address": f"0x{address:08X}", "raw_hex": raw.hex(),
                      "kind_u32": struct.unpack_from("<I", raw)[0],
                      "model_token_bytes_hex": raw[4:zero].hex(),
                      "model_token": raw[4:zero].decode("ascii"),
                      "view_is_full_logical_row": False})
    return {"schema": "aio.ammo.model-consumer-views.v1", "title": title,
            "program": layout["program"], "indexed_view_base": f"0x{MODEL_VIEW_BASES[title]:08X}",
            "index_stride": 0x28, "index_origin": "distinct nonzero IDs actually read from captured Ammo+0x54",
            "scope": "flag DWORD at indexed view +0 and NUL-terminated model token at +4 only; other view bytes unreviewed",
            "zero_selector": "native model constructor returns no model before table lookup",
            "views": views}


def model_selector_mapping(source: dict[str, Any], host: dict[str, Any]) -> dict[str, Any]:
    """Map exact consumed model kind/token in the paired native model readers."""
    host_index: dict[tuple[int, str], list[int]] = defaultdict(list)
    for view in host["views"]:
        host_index[(view["kind_u32"], view["model_token_bytes_hex"])].append(view["id"])
    mappings, unresolved = {"0": 0}, []
    for view in source["views"]:
        candidates = host_index.get((view["kind_u32"], view["model_token_bytes_hex"]), [])
        if len(candidates) == 1:
            mappings[str(view["id"])] = candidates[0]
        else:
            unresolved.append({"source_model_id": view["id"], "model_token": view["model_token"],
                               "exact_host_candidates": candidates})
    return {"schema": "aio.ammo.model-selector-map.v1", "mapping": mappings,
            "unresolved": unresolved,
            "consumer_scope": ["CMBS FUN_005BB320/FUN_005B8CF0", "CMSF2 FUN_005B5190/FUN_005B2E40"],
            "equality": "consumed kind DWORD and complete NUL-terminated token bytes only",
            "table_capacity": "UNKNOWN; only Ammo-referenced views captured",
            "full_ammo_mapping": False, "runtime_ready": False}


def normalize_ammo_rows(rows: dict[int, bytes], title: str) -> dict[str, Any]:
    """Apply only the evidenced inlined +0x68 constructor loop, preserving all other bytes."""
    layout = LAYOUTS[title]

    output = []
    for row_id, raw in sorted(rows.items()):
        row = bytearray(raw)
        writes = []
        if row_id:
            try:
                value = constructor_scalar(raw)
            except ValueError as exc:
                raise ValueError(f"{exc} {title}:{row_id}") from None
            struct.pack_into("<f", row, 0x68, value)
            writes.append({"offset": "+0x68", "before_hex": raw[0x68:0x6C].hex(),
                           "after_hex": row[0x68:0x6C].hex(), "value_f32": value,
                           "kind_at_30": struct.unpack_from("<I", raw, 0x30)[0]})
        output.append({"id": row_id, "source_address": f"0x{layout['base'] + row_id * STRIDE:08X}",
                       "raw_hex": raw.hex(), "normalized_hex": row.hex(), "writes": writes})
    return {"schema": "aio.ammo.constructor-derived.v1", "title": title,
            "program": layout["program"], "stride": STRIDE, "rows": output,
            "source_stage": "static analyzed image",
            "applied_stage": "inlined constructor loop +0x1C/+0x28/+0x30 -> +0x68 only",
            "native_function": "FUN_0073D300" if title == "CMBS" else "FUN_007355B0",
            "rounding_model": "IEEE float32 after CVTPD2PS/MULSS/DIVSS, round-to-nearest; runtime MXCSR unobserved",
            "full_startup_reconstructed": False, "host_conversion_complete": False,
            "runtime_ready": False, "evidence": "analysis/porting_wave27_ammo_initialization.json"}


def compare_tables(source: dict[int, bytes], host: dict[int, bytes],
                   ids: list[int] | None = None,
                   historical: dict[str, Any] | None = None) -> dict[str, Any]:
    """All bytes after ordinal must match; references still need consumer closure."""
    index: dict[bytes, list[int]] = defaultdict(list)
    for row_id, raw in host.items():
        if row_id:
            index[raw[4:]].append(row_id)
    selected = sorted(set(ids)) if ids is not None else list(range(1, LAYOUTS["CMBS"]["max_id"] + 1))
    if any(type(row_id) is not int or row_id <= 0 or row_id not in source for row_id in selected):
        raise ValueError("requested source ID outside the native nonzero range")
    details, counts = {}, Counter()
    for row_id in selected:
        raw = source[row_id]
        candidates = index.get(raw[4:], [])
        status = ("EXACT_BYTES_UNIQUE_CANDIDATE" if len(candidates) == 1 else
                  "EXACT_BYTES_AMBIGUOUS_CANDIDATES" if candidates else "NO_EXACT_BYTES_CANDIDATE")
        entry: dict[str, Any] = {
            "source_id": row_id, "candidate_host_ids": candidates, "status": status,
            "host_id": None, "runtime_ready": False,
            "comparison": "all 104 bytes +0x04..+0x6B bit-exact; only ordinal +0 omitted",
            "source_replacement_id_at_64": struct.unpack_from("<I", raw, 0x64)[0],
            "unclosed": "title-local references, native initialization and other consumers",
        }
        if historical is not None:
            old_id = historical.get("crosswalk", {}).get(str(row_id))
            if old_id is not None:
                if type(old_id) is not int or old_id <= 0 or old_id not in host:
                    raise ValueError(f"historical candidate out of host range: {old_id}")
                entry["historical_candidate_host_id"] = old_id
                entry["historical_differing_dword_offsets"] = [
                    f"+0x{offset:02X}" for offset in range(4, STRIDE, 4)
                    if raw[offset:offset + 4] != host[old_id][offset:offset + 4]]
        details[str(row_id)] = entry
        counts[status] += 1
    return {
        "schema": "aio.ammo.exact-candidates.v2", "source_title": "CMBS", "target_host": "CMSF2",
        "crosswalk": {}, "detail": details, "counts": dict(counts), "runtime_ready": False,
        "boundary": "Exact captured bytes establish equality only; no automatically approved host mappings",
        "retired_method": "oversized PE reads, self-index end guessing, tolerant float scoring, 80-percent threshold, nearest-mass tie breaking and direct same-ID linked fallback",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--src", type=Path, default=Path("aio/db/derived/equipment/cmbs_ammo_ghidra.json"))
    parser.add_argument("--host", type=Path, default=Path("aio/db/derived/equipment/cmsf2_ammo_ghidra.json"))
    parser.add_argument("--capture", action="store_true", help="capture both native ranges through Ghidra")
    parser.add_argument("--model-views", type=Path, help="capture reached model views and emit their scoped selector mapping")
    parser.add_argument("--normalize-dir", type=Path, help="emit title-local +0x68 constructor-derived rows")
    parser.add_argument("--base-url", default="http://127.0.0.1:8089")
    parser.add_argument("--ids", type=int, nargs="+")
    parser.add_argument("--compare-crosswalk", type=Path, help="historical candidates for exact byte differences only")
    parser.add_argument("--json", dest="json_out", type=Path, required=True)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    try:
        paths = [args.src.resolve(), args.host.resolve(), args.json_out.resolve()]
        if len(set(paths)) != len(paths) or any(path.suffix.lower() != ".json" for path in paths):
            raise ValueError("source, host and result must be distinct JSON paths; raw binaries are unsupported")
        if args.compare_crosswalk and args.compare_crosswalk.resolve() in paths:
            raise ValueError("historical input must not be overwritten")
        if args.out and args.out.resolve() in paths:
            raise ValueError("Markdown output must differ from captures and JSON output")
        if args.capture:
            write_json(args.src, capture_table("CMBS", args.base_url))
            write_json(args.host, capture_table("CMSF2", args.base_url))
        result = compare_tables(load_table(args.src, "CMBS"), load_table(args.host, "CMSF2"),
                                args.ids, load_json(args.compare_crosswalk) if args.compare_crosswalk else None)
        if args.normalize_dir:
            result["normalized_captures"] = {}
            for title, path in (("CMBS", args.src), ("CMSF2", args.host)):
                target = args.normalize_dir / (title.lower() + "_ammo_normalized.json")
                if target.resolve() in paths or (args.compare_crosswalk and target.resolve() == args.compare_crosswalk.resolve()):
                    raise ValueError("normalized output must differ from raw/result/historical JSON")
                write_json(target, normalize_ammo_rows(load_table(path, title), title))
                result["normalized_captures"][title] = str(target)
        result["captures"] = {"source": str(args.src), "host": str(args.host)}
        if args.model_views:
            if args.model_views.resolve() in paths:
                raise ValueError("model-view output must differ from all Ammo paths")
            source_views = capture_model_views(load_table(args.src, "CMBS"), "CMBS", args.base_url)
            host_views = capture_model_views(load_table(args.host, "CMSF2"), "CMSF2", args.base_url)
            models = {"source": source_views, "host": host_views,
                      "selector_map": model_selector_mapping(source_views, host_views)}
            write_json(args.model_views, models)
            result["model_selector_mapping_file"] = str(args.model_views)
        write_json(args.json_out, result)
        if args.out:
            args.out.parent.mkdir(parents=True, exist_ok=True)
            lines = ["# CMBS Ammo exact-capture candidates\n\n",
                     "Ghidra exact rows; no approximate host mapping or runtime equivalence claimed.\n\n",
                     "| Comparison result | Rows |\n| --- | ---: |\n"]
            lines.extend(f"| {key} | {count} |\n" for key, count in result["counts"].items())
            lines.append("\nCrosswalk remains empty until title-local dependencies are resolved.\n")
            args.out.write_text("".join(lines), encoding="utf-8")
        print(json.dumps({"output": str(args.json_out), "rows": len(result["detail"]),
                          "counts": result["counts"], "approved_host_mappings": 0, "runtime_ready": False}))
    except (OSError, ValueError, KeyError, TypeError, OverflowError) as exc:
        parser.exit(2, f"refused: {exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
