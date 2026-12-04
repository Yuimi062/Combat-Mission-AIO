#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Exports the source pool -> crew rows the native CMBS path actually reaches.

The native chain proved by the analyzed Listing is:

* ``FUN_00588400`` copies a formation slot verbatim into the deployment node
  (``node+0x08 = type_tag``, ``node+0x0C = target_id``, ``node+0x18 = param1``,
  ``node+0x1C = param1``, ``node+0x24 = param2``).  The slot block it reads is
  filled by ``FUN_00588060`` from formation ``+0x24..+0x34``.
* ``FUN_0072C990`` is the source option selector.  A positive ``node+0x18``
  below ``0x1DB`` is preserved (``0x0072CF65..0x0072CF86``); a non-positive
  value is filled from the selected leaf candidate's ``+0x10`` clamped to
  ``0..0x1DA`` (``0x0072CF6C..0x0072CF7C``).
* ``FUN_0072E7F0`` case 4 reads ``node+0x18`` and calls ``FUN_0070B500`` only
  when it is non-zero; the crew reader indexes
  ``0x00B888AC + index*0x54`` (seven 8-byte crew slots).

This CLI reads the raw formation rows and the type-tag 3 pools directly from
the source PE and emits ``aio.cmx2.pool-crew-source-rows.v1``: one row per
proven ``(owner formation, slot, pool, source crew index)`` binding.  The
``crew_template_id`` is a **source team-row / crew-view index**.  Rows carry
``host_mapping_status = requires_source_team_to_shared_host_table_map`` and
``runtime_crew_approved = false``; the artifact never writes that index as a
host crew/team index and never zeroes the outer slot ``param1`` to hide the
mapping gap.

Usage::

    python tools/export_pool_crew_source_rows.py \
        --formation 201 --out .tmp/.../pool_crew_201.json

    python tools/export_pool_crew_source_rows.py \
        --root-closure .tmp/.../root_closure.json --out pool_crew_roots.json

    python tools/export_pool_crew_source_rows.py --all-formations --out all.json

The output keeps the ``rows`` shape ``personnel_source_graph.pool_crew_source_rows``
already consumes (``pool_slot``/``vehicle_id``, ``crew_template_id``,
``source_ref``, ``owner_formation_id``, ``evidence``) and adds the decoded crew
views, crew-definition slices and role rows reached by the same pass.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from parser_cmbs import (FORMATION_BASE_VA, FORMATION_STRIDE,  # noqa: E402
                         FORMATION_VALID_COUNT, MiniPE, SOURCE_SPEC_VERSION,
                         SOURCE_TITLE)
import source_crew_records  # noqa: E402

DEFAULT_EXE = Path("cmbs_unpacked.exe")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _formation_row(pe: MiniPE, formation_id: int) -> Dict[str, Any]:
    va = FORMATION_BASE_VA + formation_id * FORMATION_STRIDE
    try:
        file_offset = pe.va_to_file_offset(va)
        raw = pe.read_bytes_at_va(va, FORMATION_STRIDE)
    except ValueError as exc:
        raise SystemExit(
            f"formation {formation_id} at 0x{va:08X} is not a file-backed PE "
            f"range: {exc}")
    return {
        "source_title": SOURCE_TITLE,
        "source_version": SOURCE_SPEC_VERSION,
        "entity_type": "formation",
        "source_index": formation_id,
        "raw_va": f"0x{va:08X}",
        "raw_offset": file_offset,
        "raw_size": FORMATION_STRIDE,
        "raw_bytes": raw.hex(),
    }


def _closure_roots(document: Dict[str, Any]) -> List[int]:
    roots: List[int] = []
    candidates: Iterable[Any] = (
        document.get("roots")
        or document.get("root_formation_ids")
        or ())
    if isinstance(candidates, dict):
        candidates = candidates.keys()
    for value in candidates:
        if isinstance(value, bool):
            continue
        try:
            roots.append(int(value))
        except (TypeError, ValueError):
            continue
    if not roots:
        for need in document.get("needs") or []:
            if not isinstance(need, dict):
                continue
            for value in need.get("root_formation_ids") or []:
                try:
                    roots.append(int(value))
                except (TypeError, ValueError):
                    continue
    return sorted(set(roots))


def _requested_formations(args: argparse.Namespace) -> List[int]:
    ids: List[int] = []
    for value in args.formation or []:
        ids.append(int(value))
    if args.root_closure is not None:
        try:
            with open(args.root_closure, "r", encoding="utf-8") as stream:
                document = json.load(stream)
        except (OSError, ValueError) as exc:
            raise SystemExit(f"cannot read --root-closure {args.root_closure}: {exc}")
        if not isinstance(document, dict):
            raise SystemExit("--root-closure must contain a JSON object")
        roots = _closure_roots(document)
        if not roots:
            raise SystemExit(
                f"--root-closure {args.root_closure} carries no root formation ids")
        ids.extend(roots)
    if args.all_formations:
        ids.extend(range(1, FORMATION_VALID_COUNT + 1))
    if not ids and args.pool:
        ids.extend(range(1, FORMATION_VALID_COUNT + 1))
    ids = sorted(set(ids))
    if not ids:
        raise SystemExit(
            "supply --formation, --root-closure or --all-formations")
    bad = [value for value in ids
           if not 1 <= value <= FORMATION_VALID_COUNT]
    if bad:
        raise SystemExit(
            f"formation ids outside 1..{FORMATION_VALID_COUNT}: {bad}")
    return ids


def _crew_views(result: Dict[str, Any]) -> List[Dict[str, Any]]:
    views: List[Dict[str, Any]] = []
    for template in result.get("crew_templates") or []:
        views.append({
            "source_crew_template_id": template["source_crew_template_id"],
            "identity_domain": template["identity_domain"],
            "team_row_va": template["team_row_va"],
            "crew_view_va": template["crew_view_va"],
            "crew_view_raw_hex": template["crew_view_raw_hex"],
            "team_row_raw_hex": template["team_row_raw_hex"],
            "token": template["token"],
            "slots": template["slots"],
            "termination": template["termination"],
            "conditional_pool_reference": template.get(
                "conditional_pool_reference", False),
            "source_reference_kinds": template.get("source_reference_kinds"),
            "crew_binding_status": template.get("crew_binding_status"),
            "host_mapping_status": template.get("host_mapping_status"),
            "runtime_crew_approved": False,
        })
    return views


def build_document(exe: Path, formation_ids: Sequence[int],
                   pool_filter: Optional[Sequence[int]] = None) -> Dict[str, Any]:
    pe = MiniPE(str(exe))
    rows = [_formation_row(pe, formation_id) for formation_id in formation_ids]
    result = source_crew_records.extract_records(pe, rows, None)
    document = dict(result["pool_crew_document"])
    crew_views = _crew_views(result)
    references = result["references"]
    if pool_filter is not None:
        wanted = set(int(value) for value in pool_filter)
        document["pool_slots"] = [
            slot for slot in result["pool_slots"]
            if slot["pool_id"] in wanted]
        document["rows"] = [row for row in document["rows"]
                            if row["pool_slot"] in wanted]
        document["unresolved"] = [
            entry for entry in document["unresolved"]
            if entry.get("pool_slot") in wanted]
        references = [
            edge for edge in references
            if edge.get("pool_id") in wanted]
        allowed_crew = {row["crew_template_id"] for row in document["rows"]}
        crew_views = [view for view in crew_views
                      if view["source_crew_template_id"] in allowed_crew]
        document["requested_pool_slots"] = sorted(wanted)
        document["summary"] = {
            "row_count": len(document["rows"]),
            "unresolved_count": len(document["unresolved"]),
            "pool_slot_count": len(document["pool_slots"]),
            "distinct_crew_template_ids": sorted(allowed_crew),
            "distinct_pool_slots": sorted({row["pool_slot"]
                                           for row in document["rows"]}),
            "preserved_outer_param1_rows": sum(
                1 for row in document["rows"]
                if row["evidence"]["via"] == "outer_param1"),
            "candidate_fallback_rows": sum(
                1 for row in document["rows"]
                if row["evidence"]["via"] == "candidate_param1_fallback"),
        }
    document["source_file"] = str(exe)
    document["source_file_sha256"] = _sha256(exe)
    document["requested_formations"] = list(formation_ids)
    document["scanned_formation_count"] = len(rows)
    document["crew_views"] = crew_views
    document["crew_definition_rows"] = result["crew_definition_rows"]
    document["role_rows"] = result["records"]
    document["source_extract_summary"] = result["metadata"]["summary"]
    document["source_extract_slot_scan"] = {
        "counts": result["metadata"]["slot_scan"]["counts"],
        "checked_normalized_slots":
            result["metadata"]["slot_scan"]["checked_normalized_slots"],
    }
    document["references"] = references
    return document


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=("Export the source pool -> crew rows the native CMBS "
                     "construction/selector/consumer chain proves."))
    parser.add_argument("--exe", type=Path, default=DEFAULT_EXE,
                        help="source CMBS executable (default: %(default)s)")
    parser.add_argument("--formation", type=int, action="append",
                        help="formation id to scan (repeatable)")
    parser.add_argument("--root-closure", type=Path,
                        help="root-closure JSON whose roots are scanned")
    parser.add_argument("--all-formations", action="store_true",
                        help=f"scan all 1..{FORMATION_VALID_COUNT} formations")
    parser.add_argument("--pool", type=int, action="append",
                        help=("emit only this pool slot (repeatable); without "
                              "another selector every formation is scanned to "
                              "find its owners"))
    parser.add_argument("--out", type=Path, required=True,
                        help="output aio.cmx2.pool-crew-source-rows.v1 JSON")
    parser.add_argument("--indent", type=int, default=2,
                        help="JSON indentation (default: 2)")
    args = parser.parse_args(argv)

    if not args.exe.is_file():
        raise SystemExit(f"--exe is not a file: {args.exe}")
    formation_ids = _requested_formations(args)
    document = build_document(args.exe, formation_ids,
                              pool_filter=args.pool)

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as stream:
        json.dump(document, stream, indent=args.indent, sort_keys=True)
        stream.write("\n")

    summary = {
        "schema": document["schema"],
        "out": str(args.out),
        "requested_formation_count": len(formation_ids),
        "requested_formations": (formation_ids if len(formation_ids) <= 32
                                 else [formation_ids[0], formation_ids[-1]]),
        "requested_pool_slots": args.pool,
        "row_count": document["summary"]["row_count"],
        "distinct_crew_template_ids": len(
            document["summary"]["distinct_crew_template_ids"]),
        "unresolved_count": document["summary"]["unresolved_count"],
        "crew_view_count": len(document["crew_views"]),
        "host_mapping_status": document["host_mapping"]["status"],
        "runtime_crew_approved": document["host_mapping"][
            "runtime_crew_approved"],
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
