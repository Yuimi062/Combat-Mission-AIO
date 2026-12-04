#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CMBS Specialist Teams static membership -- ``aio.cmx2.specialist-teams-membership.v1``.

Exports the 140-record static catalog at ``0x00AFA620`` (stride 24 bytes,
``node_type == 6``, plus the ordinal-140 terminator at ``0x00AFB340`` kept as
metadata) in original table order, projecting nonzero ``+0x00`` label words
through ``mappings/name_namespace.json`` and deriving ``category_routes`` with
the native Specialist Teams matching predicate:

    record.source_side == 3
    || (record.source_side == side
        && (record.source_category == row || record.source_category == 11))

Category ``10`` and ``11`` are never folded, records are never sorted or
deduplicated, and wildcard ``side == 3`` is never treated as personnel
nationality.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

SCHEMA = "aio.cmx2.specialist-teams-membership.v1"
DOCUMENT_NAME = "specialist_teams_membership.json"
CAPTURE_SCHEMA = "aio.cmx2.teams-source-catalog-capture.v1"

SOURCE_TITLE = "CMBS"
SOURCE_TABLE_BASE = 0x00AFA620
RECORD_SIZE_BYTES = 24
EXPECTED_RECORD_COUNT = 140
TERMINATOR_ORDINAL = 140
TERMINATOR_ADDRESS = SOURCE_TABLE_BASE + TERMINATOR_ORDINAL * RECORD_SIZE_BYTES

SOURCE_SIDE_COUNT = 3
SOURCE_SIDE_WILDCARD = 3
SOURCE_CATEGORY_WILDCARD = 10
SOURCE_CATEGORY_DIRECT_ALL = 11
EXPECTED_NODE_TYPE = 6

SPECIALIST_TEAM_REFERENCE_KIND = "specialist_teams_catalog_row"
NAME_NAMESPACE_REF = "mappings/name_namespace.json"

TERMINATOR_RULE = (
    "a 24-byte record whose +0x14 source_team_row field is zero ends the table; "
    "that record (ordinal 140) is metadata and is never emitted inside records"
)

PROHIBITED_FIELDS = [
    "union_row",
    "any union row index",
    "host branch",
    "host category",
]


def _address(value: Any) -> int:
    if isinstance(value, int):
        return value
    text = str(value or "").strip()
    if not text:
        return 0
    return int(text, 16) if text.lower().startswith("0x") else int(text)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_and_verify_capture(capture_path: Path) -> Dict[str, Any]:
    """Load and byte-verify ``specialist_teams_source_catalog_20261126.json``."""
    capture_path = Path(capture_path)
    document = json.loads(capture_path.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise ValueError(f"specialist teams capture {capture_path} is not a JSON object")
    schema = document.get("schema")
    if schema != CAPTURE_SCHEMA:
        raise ValueError(
            f"specialist teams capture {capture_path} declares schema {schema!r}, "
            f"expected {CAPTURE_SCHEMA!r}")
    directory = document.get("directory")
    if not isinstance(directory, dict):
        raise ValueError(f"specialist teams capture {capture_path} carries no 'directory'")
    base = _address(directory.get("base"))
    if base != SOURCE_TABLE_BASE:
        raise ValueError(
            f"specialist teams directory base 0x{base:08X} != expected 0x{SOURCE_TABLE_BASE:08X}")
    stride = int(directory.get("stride") or 0)
    if stride != RECORD_SIZE_BYTES:
        raise ValueError(
            f"specialist teams directory stride {stride} != expected {RECORD_SIZE_BYTES}")
    hex_text = str(directory.get("raw_hex") or "").strip()
    table_bytes = bytes.fromhex(hex_text)
    min_bytes = (EXPECTED_RECORD_COUNT + 1) * RECORD_SIZE_BYTES
    declared_read_bytes = int(directory.get("raw_read_bytes") or 0)
    if len(table_bytes) < min_bytes or (declared_read_bytes and len(table_bytes) != declared_read_bytes):
        raise ValueError(
            f"specialist teams raw_hex holds {len(table_bytes)} bytes, expected "
            f"{declared_read_bytes or min_bytes} (>= {min_bytes})")
    actual_sha256 = _sha256_bytes(table_bytes)
    declared_sha256 = str(directory.get("sha256") or "").strip().lower()
    if declared_sha256 != actual_sha256:
        raise ValueError(
            f"specialist teams table bytes sha256 mismatch: declared {declared_sha256}, "
            f"computed {actual_sha256}")

    raw_records = directory.get("records")
    if not isinstance(raw_records, list) or len(raw_records) != EXPECTED_RECORD_COUNT:
        raise ValueError(
            f"specialist teams capture declares {len(raw_records or [])} records, "
            f"expected {EXPECTED_RECORD_COUNT}")

    decoded_records: List[Dict[str, int]] = []
    for ordinal in range(EXPECTED_RECORD_COUNT):
        offset = ordinal * RECORD_SIZE_BYTES
        label_word, side, category, initial_tier, node_type, row = struct.unpack_from(
            "<6I", table_bytes, offset)
        raw_entry = raw_records[ordinal]
        expected_tuple = (
            int(raw_entry["label_word"]),
            int(raw_entry["side"]),
            int(raw_entry["category"]),
            int(raw_entry["initial_tier"]),
            int(raw_entry["type"]),
            int(raw_entry["row"]),
        )
        if (label_word, side, category, initial_tier, node_type, row) != expected_tuple:
            raise ValueError(
                f"specialist teams record {ordinal} decoded {(label_word, side, category, initial_tier, node_type, row)} "
                f"disagrees with capture entry {expected_tuple}")
        if node_type != EXPECTED_NODE_TYPE:
            raise ValueError(
                f"specialist teams record {ordinal} has node_type={node_type}, expected {EXPECTED_NODE_TYPE}")
        if row <= 0:
            raise ValueError(
                f"specialist teams record {ordinal} carries non-positive row={row}")
        if side not in (0, 1, 2, SOURCE_SIDE_WILDCARD):
            raise ValueError(
                f"specialist teams record {ordinal} carries invalid side={side}")
        decoded_records.append({
            "record_ordinal": ordinal,
            "source_label_name_index": label_word,
            "source_side": side,
            "source_category": category,
            "initial_tier": initial_tier,
            "node_type": node_type,
            "source_team_row": row,
            "raw_record_hex": table_bytes[offset:offset + RECORD_SIZE_BYTES].hex(),
        })

    term_offset = TERMINATOR_ORDINAL * RECORD_SIZE_BYTES
    term_values = list(struct.unpack_from("<6I", table_bytes, term_offset))
    term_hex = table_bytes[term_offset:term_offset + RECORD_SIZE_BYTES].hex()
    if term_values[5] != 0:
        raise ValueError(
            f"specialist teams terminator at ordinal {TERMINATOR_ORDINAL} has nonzero row={term_values[5]}")
    decl_term = directory.get("terminator") or {}
    if int(decl_term.get("ordinal", -1)) != TERMINATOR_ORDINAL or list(decl_term.get("values") or []) != term_values:
        raise ValueError(
            f"specialist teams terminator metadata disagrees with table bytes at ordinal {TERMINATOR_ORDINAL}")

    return {
        "capture_document": document,
        "capture_path": str(capture_path),
        "table_bytes_sha256": actual_sha256,
        "records": decoded_records,
        "terminator": {
            "record_ordinal": TERMINATOR_ORDINAL,
            "address": f"0x{TERMINATOR_ADDRESS:08X}",
            "values": term_values,
            "raw_record_hex": term_hex,
            "emitted": False,
            "rule": TERMINATOR_RULE,
        },
    }


def scoped_specialist_crew_views(
    views: Sequence[Dict[str, Any]], *,
    team_ids: Sequence[int], crew_template_ids: Sequence[int],
    crew_definition_ids: Sequence[int],
) -> List[Dict[str, Any]]:
    """Use the same specialist identity scope for demand and personnel emission."""
    templates = set(team_ids) | set(crew_template_ids)
    definitions = set(crew_definition_ids)
    return [
        view for view in views
        if int(view["source_crew_template_id"]) in templates
        or any(int(slot.get("crew_definition_row") or 0) in definitions
               for slot in view.get("slots") or [])
    ]


def distinct_source_team_rows(capture_doc: Dict[str, Any]) -> List[int]:
    """Return sorted distinct positive ``source_team_row`` IDs from verified records."""
    if capture_doc.get("schema") == CAPTURE_SCHEMA:
        records = (capture_doc.get("directory") or {}).get("records") or []
        return sorted({int(rec["row"]) for rec in records if int(rec.get("row", 0)) > 0})
    if capture_doc.get("schema") == SCHEMA:
        records = capture_doc.get("records") or []
        return sorted({int(rec["source_team_row"]) for rec in records if int(rec.get("source_team_row", 0)) > 0})
    raise ValueError(f"unsupported specialist teams document schema: {capture_doc.get('schema')!r}")


def specialist_team_source_nations(capture_doc: Dict[str, Any]) -> Dict[int, int]:
    """Non-wildcard ``source_side`` (0..2) per specialist ``source_team_row``.

    Wildcard ``side == 3`` is NEVER treated as a personnel nationality. Teams
    that appear only with ``side == 3`` are omitted here so callers use their
    formation-root nation (or fail if neither source names one). Any team with
    conflicting non-wildcard sides is refused immediately.
    """
    if capture_doc.get("schema") == CAPTURE_SCHEMA:
        records = (capture_doc.get("directory") or {}).get("records") or []
        side_key, row_key = "side", "row"
    elif capture_doc.get("schema") == SCHEMA:
        records = capture_doc.get("records") or []
        side_key, row_key = "source_side", "source_team_row"
    else:
        raise ValueError(f"unsupported specialist teams document schema: {capture_doc.get('schema')!r}")

    sides_by_team: Dict[int, set] = {}
    for rec in records:
        team_row = int(rec[row_key])
        side = int(rec[side_key])
        if side in (0, 1, 2):
            sides_by_team.setdefault(team_row, set()).add(side)
    result: Dict[int, int] = {}
    for team_row, sides in sorted(sides_by_team.items()):
        if len(sides) > 1:
            raise ValueError(
                f"specialist team {team_row} carries conflicting non-wildcard source_sides "
                f"{sorted(sides)} in 0x{SOURCE_TABLE_BASE:08X}")
        result[team_row] = next(iter(sides))
    return result


def specialist_team_crew_views(capture_doc: Dict[str, Any], source_exe: Path) -> Dict[str, Any]:
    """Read every distinct specialist ``source_team_row`` from ``source_exe``."""
    from parser_cmbs import MiniPE
    import source_group_records as sgr

    team_ids = distinct_source_team_rows(capture_doc)
    pe = MiniPE(str(source_exe))
    team_rows: Dict[int, Dict[str, Any]] = {}
    crew_views: List[Dict[str, Any]] = []
    for team_id in team_ids:
        row = sgr.read_team_row(pe, team_id)
        if row.get("slots_after_first_zero"):
            raise ValueError(
                f"specialist team {team_id} has non-contiguous occupied crew slots: "
                f"{row['slots_after_first_zero']}")
        if int(row.get("occupied_slot_count") or 0) <= 0:
            raise ValueError(f"specialist team {team_id} declares 0 occupied crew slots")
        team_rows[team_id] = row
        crew_views.append({
            "source_crew_template_id": team_id,
            "identity_domain": "CMBS team-row / crew-view index",
            "team_row_va": row["row_va"],
            "crew_view_va": row["crew_view_va"],
            "crew_view_raw_hex": row["crew_view_raw_hex"],
            "team_row_raw_hex": row["row_raw_hex"],
            "token": row["token"],
            "slots": row["slots"],
            "conditional_pool_reference": False,
            "source_reference_kinds": [SPECIALIST_TEAM_REFERENCE_KIND],
            "crew_binding_status": "specialist_teams_catalog_row",
            "host_mapping_status": "requires_source_team_to_shared_host_table_map",
            "runtime_crew_approved": False,
        })
    return {
        "team_ids": team_ids,
        "team_rows": team_rows,
        "crew_views": crew_views,
    }


def _matches_specialist_cell(record: Dict[str, Any], side: int, row: int) -> bool:
    """Native Specialist Teams matching predicate (without folding 10 and 11).

    ``record.source_side == 3`` matches every ``(side, row)``. Otherwise
    ``record.source_side == side`` AND (``record.source_category == row`` OR
    ``record.source_category == 11``).
    """
    rec_side = int(record["source_side"])
    if rec_side == SOURCE_SIDE_WILDCARD:
        return True
    if rec_side != side:
        return False
    rec_cat = int(record["source_category"])
    return rec_cat == row or rec_cat == SOURCE_CATEGORY_DIRECT_ALL


def _category_routes(category_rows: Dict[str, Any],
                     members: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Per-cell category routes isomorphic to ``vehicle_single_vehicle_membership.json``."""
    from purchase_catalog import aio_category_id_for_row
    from purchase_roots import (AIO_PURCHASE_NATION_BY_SOURCE_SIDE,
                                _map_host_row, _rows_by_row)

    source_rows = [dict(row, row=int(row["row"]),
                        name=str(row.get("name") or "").strip())
                   for row in category_rows["source_rows"]]
    host_rows = [dict(row, row=int(row["row"]),
                      name=str(row.get("name") or "").strip())
                 for row in category_rows["host_rows"]]
    source_count = int(category_rows.get("source_row_count") or len(source_rows))
    host_count = int(category_rows.get("host_row_count") or len(host_rows))
    for label, rows, count in (("source", source_rows, source_count),
                               ("host", host_rows, host_count)):
        missing = [row for row in range(1, count + 1)
                   if row not in {int(item["row"]) for item in rows}]
        if missing:
            raise ValueError(
                f"{label} category table lacks the declared row(s) {missing}; a "
                "position is never inferred")

    source_by_row = {int(row["row"]): row for row in source_rows}
    host_by_row = _rows_by_row(host_rows)

    claimed_pairs = {(int(rec["source_side"]), int(rec["source_category"]))
                     for rec in members}
    cells: List[Dict[str, Any]] = []
    unresolved: List[Dict[str, Any]] = []
    for side in range(SOURCE_SIDE_COUNT):
        for row in range(1, source_count + 1):
            name = str(source_by_row[row]["name"])
            if not name:
                raise ValueError(
                    f"source category row {row} carries no name text; its host "
                    "route cannot be derived from text")
            host_row, reason = _map_host_row(name, host_by_row)
            if host_row is not None:
                route = "host_row"
                category_id = None
            elif reason == "no_host_category_name":
                route = "aio_category"
                category_id = aio_category_id_for_row(row, side)
            else:
                route = "host_context_unresolved"
                category_id = None
                unresolved.append({"source_side": side,
                                   "source_category_row": row,
                                   "source_category_name": name,
                                   "reason_code": reason})
            cells.append({
                "source_side": side,
                "source_category_row": row,
                "source_category_name": name,
                "aio_nation": AIO_PURCHASE_NATION_BY_SOURCE_SIDE.get(side),
                "route": route,
                "host_category_row": host_row,
                "aio_category_id": category_id,
                "reason_code": reason,
                "claimed_by_membership": any(
                    _matches_specialist_cell(rec, side, row) for rec in members),
            })
    if unresolved:
        raise ValueError(
            "specialist teams category routes are ambiguous or unresolved: "
            f"{unresolved}")

    route_counts: Dict[str, int] = {}
    for cell in cells:
        route_counts[cell["route"]] = route_counts.get(cell["route"], 0) + 1

    return {
        "source": (
            "derived at export time by the pack's existing mapping: host row from "
            "purchase_roots._map_host_row, AIO category id from "
            "purchase_catalog.aio_category_id_for_row, editor nation from "
            "purchase_roots.AIO_PURCHASE_NATION_BY_SOURCE_SIDE"),
        "category_tables_capture": category_rows.get("provenance"),
        "category_tables_schema": category_rows.get("schema"),
        "source_row_count": source_count,
        "host_row_count": host_count,
        "cells": cells,
        "route_counts": route_counts,
        "coverage": {
            "source_sides_in_records": sorted({s for s, _ in claimed_pairs}),
            "source_categories_in_records": sorted({c for _, c in claimed_pairs}),
            "records_with_side_wildcard": sum(
                1 for rec in members if int(rec["source_side"]) == SOURCE_SIDE_WILDCARD),
            "records_with_category_10_formation_reach": sum(
                1 for rec in members if int(rec["source_category"]) == SOURCE_CATEGORY_WILDCARD),
            "records_with_category_11_direct_all": sum(
                1 for rec in members if int(rec["source_category"]) == SOURCE_CATEGORY_DIRECT_ALL),
            "matching_rule": (
                "record.source_side == 3 || (record.source_side == side && "
                "(record.source_category == row || record.source_category == 11)); "
                "categories 10 and 11 are never collapsed"),
        },
    }


def build_document(capture_path: Path,
                   name_namespace_path: Optional[Path] = None,
                   category_tables_path: Optional[Path] = None,
                   category_rows: Optional[Dict[str, Any]] = None,
                   *,
                   name_namespace_doc: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Build ``data/specialist_teams_membership.json`` from the verified capture."""
    from convert_cmbs_crew_templates import NameNamespace
    from single_vehicle_membership import category_rows_from_capture

    verified = load_and_verify_capture(capture_path)
    if name_namespace_doc is not None:
        ns_doc = name_namespace_doc
    elif name_namespace_path is not None:
        ns_doc = json.loads(Path(name_namespace_path).read_text(encoding="utf-8"))
    else:
        raise ValueError("specialist teams membership requires name_namespace_path or name_namespace_doc")
    namespace = NameNamespace(ns_doc)

    emitted_records: List[Dict[str, Any]] = []
    nonzero_label_count = 0
    for rec in verified["records"]:
        src_label = int(rec["source_label_name_index"])
        if src_label == 0:
            host_label = 0
        else:
            projected = namespace.project(src_label)
            host_label = int(projected["prepared_host_name_index"])
            if host_label <= 0:
                raise ValueError(
                    f"specialist teams record {rec['record_ordinal']} source_label_name_index "
                    f"{src_label} projected to invalid host_label_name_index {host_label}")
            nonzero_label_count += 1
        emitted_records.append({
            "record_ordinal": int(rec["record_ordinal"]),
            "source_label_name_index": src_label,
            "host_label_name_index": host_label,
            "source_side": int(rec["source_side"]),
            "source_category": int(rec["source_category"]),
            "initial_tier": int(rec["initial_tier"]),
            "node_type": int(rec["node_type"]),
            "source_team_row": int(rec["source_team_row"]),
        })

    resolved_category_rows = (
        category_rows if category_rows is not None
        else (category_rows_from_capture(category_tables_path)
              if category_tables_path is not None else None))

    distinct_teams = sorted({int(rec["source_team_row"]) for rec in emitted_records})
    return {
        "schema": SCHEMA,
        "source_title": SOURCE_TITLE,
        "source_table": {
            "address": f"0x{SOURCE_TABLE_BASE:08X}",
            "stride_bytes": RECORD_SIZE_BYTES,
            "record_count": len(emitted_records),
            "sha256_of_table_bytes": verified["table_bytes_sha256"],
        },
        "terminator": verified["terminator"],
        "name_namespace_ref": NAME_NAMESPACE_REF,
        "record_count": len(emitted_records),
        "distinct_source_team_rows": distinct_teams,
        "distinct_source_team_row_count": len(distinct_teams),
        "nonzero_label_word_record_count": nonzero_label_count,
        "records": emitted_records,
        "prohibited_fields": PROHIBITED_FIELDS,
        "category_routes": (
            _category_routes(resolved_category_rows, emitted_records)
            if resolved_category_rows is not None else None),
        "capture": {
            "path": str(capture_path),
            "schema": CAPTURE_SCHEMA,
        },
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export the CMBS Specialist Teams static membership.")
    parser.add_argument("--capture", type=Path, required=True,
                        help="companion capture carrying the 0x00AFA620 table hex")
    parser.add_argument("--name-namespace", type=Path, required=True,
                        help="pack mappings/name_namespace.json for +0x00 label projection")
    parser.add_argument("--category-tables", type=Path, default=None,
                        help="category-table capture for category_routes")
    parser.add_argument("--out", type=Path, default=None,
                        help=f"output path (default: ./{DOCUMENT_NAME})")
    parser.add_argument("--check", action="store_true",
                        help="validate and print summary without writing")
    parser.add_argument("--require-category-routes", action="store_true",
                        help="fail when no category source is supplied")
    args = parser.parse_args(argv)

    document = build_document(
        args.capture, args.name_namespace, args.category_tables)
    if args.require_category_routes and document.get("category_routes") is None:
        print("specialist teams membership refused: --require-category-routes set without --category-tables",
              file=sys.stderr)
        return 2
    if args.check:
        routes = document.get("category_routes") or {}
        print(
            f"specialist teams membership OK: {document['record_count']} records, "
            f"{document['distinct_source_team_row_count']} distinct source team rows, "
            f"{document['nonzero_label_word_record_count']} nonzero label projections, "
            f"table sha256 {document['source_table']['sha256_of_table_bytes']}, "
            f"category routes {routes.get('route_counts')}")
        return 0
    out = args.out or Path(DOCUMENT_NAME)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {out} ({document['record_count']} records)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
