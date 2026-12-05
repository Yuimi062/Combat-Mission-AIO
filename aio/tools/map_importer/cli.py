#!/usr/bin/env python3
"""CLI for AIO offline cross-title map importer (CMSF2 v0x9B codec, parser, CMBS converter)."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path

from . import aio_bridge, cmsf2_v9b, codec, source_cmbs

# The clean CMSF2 v0x9B template .btt lives in the user's own game install; it is not
# shipped here, so the default is an obvious placeholder that fails closed instead of a
# machine-specific path.
DEFAULT_TEMPLATE_PATH = Path("compare_SF2.btt")


def _cmd_inspect(args: argparse.Namespace) -> int:
    path = Path(args.btt_path)
    m = cmsf2_v9b.parse_btt_bytes(path.read_bytes())
    summary = m.summary()
    summary["file"] = str(path)
    summary["file_size_bytes"] = path.stat().st_size
    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print(f"File: {path.name} ({summary['file_size_bytes']} B)")
        print(f"  Version: {summary['version']} (compat {summary['compat_version']}, inner {summary['inner_version']})")
        print(f"  Grid: {summary['grid_cells'][0]}x{summary['grid_cells'][1]} cells ({summary['grid_meters'][0]}x{summary['grid_meters'][1]} m)")
        print(
            f"  Pre-grid: buildings={summary['buildings_count']}, "
            f"extra={summary['extra_records_count']}, compact_objects={summary['compact_objects_count']}"
        )
        print(f"  Cell strings: {summary['cell_strings_count']}, unique tile codes: {summary['unique_cell_codes']}")
        print(f"  Post-map tail: {summary['post_map_tail_bytes']} B")
    return 0


def _cmd_roundtrip(args: argparse.Namespace) -> int:
    path = Path(args.btt_path)
    orig = path.read_bytes()
    t0 = time.perf_counter()
    hdr_orig, inner_orig, _ = codec.split_btt_container(orig)
    m = cmsf2_v9b.parse_btt_bytes(orig)
    rebuilt_inner = m.serialize_inner_stream()
    if rebuilt_inner != inner_orig:
        print(
            f"FAIL: inner stream mismatch ({len(rebuilt_inner)} B vs {len(inner_orig)} B)",
            file=sys.stderr,
        )
        return 1
    repacked = m.serialize_btt_bytes()
    hdr2, inner2, _ = codec.split_btt_container(repacked)
    if hdr2 != hdr_orig or inner2 != inner_orig:
        print("FAIL: repacked container decode mismatch", file=sys.stderr)
        return 1
    dt = (time.perf_counter() - t0) * 1000.0
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(repacked)
        print(f"Wrote repacked .btt: {out_path} ({len(repacked)} B)")
    print(
        f"OK roundtrip {path.name}: orig={len(orig)} B, repacked={len(repacked)} B, "
        f"inner={len(inner_orig)} B, grid={m.width}x{m.height}, elapsed={dt:.1f} ms"
    )
    return 0


def _cmd_verify_corpus(args: argparse.Namespace) -> int:
    root = Path(args.directory)
    files = sorted(root.rglob("*.btt"))
    total = v9b = ok = failed = 0
    t0 = time.perf_counter()
    for p in files:
        total += 1
        data = p.read_bytes()
        try:
            info = codec.parse_outer_header(data)
        except Exception as exc:
            print(f"HEADER ERR {p.name}: {exc}", file=sys.stderr)
            failed += 1
            continue
        if info.title_id != 0 or info.version != cmsf2_v9b.SUPPORTED_VERSION:
            continue
        v9b += 1
        try:
            hdr_orig, inner_orig, _ = codec.split_btt_container(data)
            m = cmsf2_v9b.parse_btt_bytes(data)
            rebuilt_inner = m.serialize_inner_stream()
            assert rebuilt_inner == inner_orig, "inner stream mismatch"
            if args.repack:
                repacked = m.serialize_btt_bytes()
                hdr2, inner2, _ = codec.split_btt_container(repacked)
                assert hdr2 == hdr_orig and inner2 == inner_orig, "repack mismatch"
            ok += 1
        except Exception as exc:
            print(f"V9B ERR {p.name}: {type(exc).__name__}: {exc}", file=sys.stderr)
            failed += 1
    dt = time.perf_counter() - t0
    print(
        f"CMSF2 corpus verified ({dt:.2f}s): total_btt={total}, v0x9B={v9b}, ok={ok}, failed={failed}, "
        f"repack_checked={args.repack}"
    )
    return 0 if failed == 0 else 1


def _cmd_verify_cmbs_corpus(args: argparse.Namespace) -> int:
    root = Path(args.directory)
    files = sorted(root.rglob("*.btt"))
    ok = failed = skipped = 0
    ver_ok: Counter[str] = Counter()
    t0 = time.perf_counter()
    for p in files:
        data = p.read_bytes()
        try:
            info = codec.parse_outer_header(data)
        except Exception as exc:
            print(f"HEADER ERR {p.name}: {exc}", file=sys.stderr)
            failed += 1
            continue
        if info.title_id != source_cmbs.CMBS_TITLE_ID:
            skipped += 1
            continue
        try:
            m = source_cmbs.parse_cmbs_btt_bytes(data)
            ok += 1
            ver_ok[f"0x{m.outer_info.version:X}"] += 1
        except Exception as exc:
            print(f"CMBS ERR {p.name} (ver=0x{info.version:X}): {type(exc).__name__}: {exc}", file=sys.stderr)
            failed += 1
    dt = time.perf_counter() - t0
    print(
        f"CMBS corpus verified ({dt:.2f}s): total_btt={len(files)}, cmbs_ok={ok}, "
        f"non_cmbs_skipped={skipped}, failed={failed}, by_version={dict(sorted(ver_ok.items()))}"
    )
    return 0 if failed == 0 else 1


def _cmd_convert_cmbs(args: argparse.Namespace) -> int:
    src_path = Path(args.cmbs_btt)
    tmpl_path = Path(args.template)
    out_path = Path(args.output)
    t0 = time.perf_counter()
    cmbs_map = source_cmbs.parse_cmbs_btt_bytes(src_path.read_bytes())
    out_map, report = source_cmbs.convert_cmbs_to_cmsf2(
        cmbs_map,
        tmpl_path.read_bytes(),
        preserve_scenario_layers=not args.map_only,
        remap_inactive_flavors=not args.keep_inactive_flavors,
        drop_independent_buildings=args.drop_independent_buildings,
        aio_profile=args.aio_profile,
        lossy_wall_bool=args.lossy_wall_bool,
        preserve_wall_damage=args.preserve_wall_damage,
        preserve_units=args.preserve_units,
        pack_dir=Path(args.pack_dir) if args.pack_dir else None,
        source_exe=Path(args.source_exe) if args.source_exe else None,
        drop_unmapped_units=args.drop_unmapped_units,
        mod_tags=args.mod_tag,
    )
    inner_bytes = out_map.serialize_inner_stream()
    map_body_bytes = out_map.serialize_map_body_bytes()
    out_bytes = out_map.serialize_btt_bytes(compressed=True)
    # Fail-closed self-check: re-parse the generated CMSF2 .btt bytes!
    check_map = cmsf2_v9b.parse_btt_bytes(out_bytes)
    assert check_map.width == cmbs_map.width and check_map.height == cmbs_map.height
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(out_bytes)

    sidecar_path = None
    if args.preserve_wall_damage and args.aio_profile == "cmbs":
        entries = report.get("wall_damage_entries", [])
        sidecar_path = aio_bridge.write_wall_damage_sidecar(
            out_path,
            inner_bytes,
            len(out_map.buildings),
            entries,
            map_body_bytes=map_body_bytes,
        )
        report["wall_damage_sidecar"] = str(sidecar_path)
        report["wall_damage_entries_count"] = len(entries)

    manifest_path = None
    if not args.no_manifest:
        manifest_path = aio_bridge.write_aio_manifest(
            src_path,
            out_path,
            report,
            Path(args.manifest) if args.manifest else None,
        )

    dt = (time.perf_counter() - t0) * 1000.0
    report["output_file"] = str(out_path)
    report["output_size_bytes"] = len(out_bytes)
    report["manifest_file"] = str(manifest_path) if manifest_path else None
    report["elapsed_ms"] = round(dt, 1)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AIO offline cross-title map importer CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_ins = sub.add_parser("inspect", help="Inspect a CMSF2 v0x9B .btt map")
    p_ins.add_argument("btt_path", help="Path to .btt file")
    p_ins.add_argument("--json", action="store_true", help="Output JSON")
    p_ins.set_defaults(func=_cmd_inspect)

    p_rt = sub.add_parser("roundtrip", help="Verify lossless structured roundtrip of a CMSF2 v0x9B .btt map")
    p_rt.add_argument("btt_path", help="Path to .btt file")
    p_rt.add_argument("-o", "--output", help="Optional output path for repacked .btt")
    p_rt.set_defaults(func=_cmd_roundtrip)

    p_corp = sub.add_parser("verify-corpus", help="Verify all CMSF2 v0x9B .btt files in a directory")
    p_corp.add_argument("directory", help="Directory containing .btt files")
    p_corp.add_argument("--repack", action="store_true", help="Also verify full LZSS/RLE re-compression roundtrip")
    p_corp.set_defaults(func=_cmd_verify_corpus)

    p_cmbs = sub.add_parser("verify-cmbs-corpus", help="Verify all CMBS (v0x8B..v0x9B) .btt files in a directory")
    p_cmbs.add_argument("directory", help="Directory containing CMBS .btt files")
    p_cmbs.set_defaults(func=_cmd_verify_cmbs_corpus)

    p_conv = sub.add_parser("convert-cmbs", help="Convert a CMBS (v0x8B..v0x9B) .btt map into a CMSF2 v0x9B map")
    p_conv.add_argument("cmbs_btt", help="Source CMBS .btt path")
    p_conv.add_argument(
        "-t", "--template", default=str(DEFAULT_TEMPLATE_PATH),
        help="Clean CMSF2 v0x9B template .btt from your own game install "
             "(default placeholder: ./compare_SF2.btt; pass -t explicitly)",
    )
    p_conv.add_argument("-o", "--output", required=True, help="Output CMSF2 .btt path")
    p_conv.add_argument("--map-only", action="store_true",
                        help="Use the template's clean meta1/meta2/CEBA0/objectives instead of the source scenario layers")
    p_conv.add_argument(
        "--keep-inactive-flavors", action="store_true",
        help="Preserve CMSF2-inactive CMBS flavor category IDs (34..55) instead of remapping to 1..24",
    )
    p_conv.add_argument(
        "--drop-independent-buildings", action="store_true",
        help="Drop CMBS independent buildings (version_i16 >= 0) instead of falling back to modular buildings",
    )
    p_conv.add_argument(
        "--mod-tag", action="append", default=[], metavar="TAG",
        help="Inject scenario-scoped Mod Tag into meta1 + 0x5C for zero-pollution [tag] resource isolation (repeatable, e.g. --mod-tag cmbs)",
    )
    p_conv.add_argument(
        "--aio-profile", choices=("native", "cmbs"), default="native",
        help="Target AIO runtime asset profile (default: native compatible remap; "
             "cmbs enables full CMBS->CMSF2 Wave 1/2/3 terrain, foliage, facade, roof, "
             "and whitelisted independent buildings)",
    )
    p_conv.add_argument(
        "--lossy-wall-bool", action="store_true",
        help="Allow lossy conversion when CMBS wall[2] bool is non-zero (records per-wall loss)",
    )
    p_conv.add_argument(
        "--preserve-wall-damage", action="store_true",
        help="Export non-zero CMBS wall[2] pre-damage flags into <output>.aio_wall_damage.json instead of dropping as lossy",
    )
    p_conv.add_argument(
        "--preserve-units", action="store_true",
        help="Translate TOENode forces, meta1 nation keys, and reinforcements using --pack-dir "
             "(CMBS v0x9B sources only; older sources refuse this option)",
    )
    p_conv.add_argument(
        "--pack-dir",
        help="Installed AIO pack directory (e.g. mods/cmbs_runtime) for --preserve-units",
    )
    p_conv.add_argument(
        "--source-exe",
        help="Source title executable (e.g. cmbs_unpacked.exe) when pack lacks embedded source tokens",
    )
    p_conv.add_argument(
        "--drop-unmapped-units", action="store_true",
        help="Drop unmapped TOENode subtrees and scrub embarkation references instead of failing",
    )
    p_conv.add_argument("--manifest", help="Explicit output path for .aio_manifest.json")
    p_conv.add_argument("--no-manifest", action="store_true", help="Skip writing .aio_manifest.json")
    p_conv.set_defaults(func=_cmd_convert_cmbs)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
