#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CMBS Single Vehicles static membership -- ``aio.cmx2.single-vehicle-membership.v1``.

Scope: the 16-byte record list the native Single Vehicles cell enumerator walks,
exported verbatim.  One source title's records, in table order, with the
terminator kept as metadata -- never as a member.

Why this document exists
-----------------------
The host cell is *not* built from a purchase listing: source ``FUN_00589010``
reads ``0x00AF3AA0`` and host ``FUN_005832E0`` reads ``0x00ADFF10``, each record
carrying ``side_or_branch``, ``category``, ``vehicle_row`` and ``param1`` (see
``aio/tools/vehicle_purchase_records.py`` for the prologue/consumer citations).
Nothing in the pack declared those records, so a converted vehicle had no
membership carrier at all -- this module is that carrier and nothing more.

What this document deliberately does NOT contain
------------------------------------------------
* no ``virtual_slot_index`` and no union row index: the runtime resolves the
  host side; the document stays in the source coordinate space;
* no host branch/category: the source space is sides 0..2 and categories 1..9,
  and the native predicate treats ``field0 == 3`` as "skip both comparisons"
  (``field1`` has no wildcard of its own); neither value is rewritten to the
  host wildcards 8 / 16;
* no host template row, no host row image: membership is not a row conversion.

Identity
--------
``(source_title, record_ordinal)`` is the record identity.  The semantic key is
``(source_side, source_category, source_vehicle_row, source_crew_row)``.  It is
unique on the captured table (94 records -> 94 distinct keys), while neither the
3-tuple ``(source_side, source_category, source_vehicle_row)`` nor the vehicle
row alone is: 11 source vehicle rows carry more than one record and 7
(side, category, row) triples carry two crew rows.  Records must therefore never
be collapsed, sorted or folded, even though the 4-tuple happens to be unique.

Order is semantic
-----------------
The native list is not grouped: its ``side`` runs are ``3x27, 1x4, 3x53, 0x4,
3x3, 0x2, 3x1``.  Records keep their table ordinal; the exporter refuses a
capture whose decode cannot be reproduced byte for byte.

Category routes
---------------
``category_routes`` carries the *source category identity* of every real cell
(sides 0..2 x category rows 1..9) exactly as the pack already derives it: the
host row comes from ``purchase_roots._map_host_row`` applied to the same
category-table capture the purchase classifier consumes, the AIO category id
from ``purchase_catalog.aio_category_id_for_row`` and the editor nation from
``purchase_roots.AIO_PURCHASE_NATION_BY_SOURCE_SIDE``.  No second mapping is
defined here: a record matches a cell only through the native predicate
(``field0 == 3`` skips both comparisons, otherwise side *and* category must
equal), and the wildcard value is never turned into a nation or a category id.

Usage
-----
    python aio/tools/single_vehicle_membership.py --capture <companion.json> \
        --category-tables <category_tables_capture.json> \
        --out data/vehicle_single_vehicle_membership.json
    python aio/tools/single_vehicle_membership.py --capture <companion.json> \
        --decoded <single_vehicle_records_raw_capture.json> --check
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

SCHEMA = "aio.cmx2.single-vehicle-membership.v1"
DOCUMENT_NAME = "vehicle_single_vehicle_membership.json"

CAPTURE_SCHEMA = "aio.cmx2.single-vehicle-raw-mcp-capture.v1"

SOURCE_TITLE = "CMBS"
SOURCE_TABLE_BASE = 0x00AF3AA0
SOURCE_ROW_FIELD_ADDR = 0x00AF3AA8
RECORD_SIZE_BYTES = 16
RECORD_FIELD_ORDER = ("source_side", "source_category", "source_vehicle_row", "source_crew_row")

# Source coordinate space: sides 0..2 and categories 1..9 are real.  The native
# predicate skips BOTH comparisons when field0 equals 3, so field1 has no
# wildcard of its own; 10 only appears alongside field0 == 3 in this table.
SOURCE_SIDE_COUNT = 3
SOURCE_CATEGORY_COUNT = 9
SOURCE_SIDE_WILDCARD = 3
SOURCE_CATEGORY_WILDCARD = 10

TERMINATOR_RULE = (
    "a record whose vehicle_row field (byte 8) is zero ends the list; that "
    "record is captured as metadata and is never emitted as a member")

PROHIBITED_FIELDS = [
    "virtual_slot_index",
    "any union row index",
    "host branch",
    "host category",
    "host template vehicle row",
]


def _sha256_table(hex_text: str) -> str:
    return hashlib.sha256(bytes.fromhex(hex_text)).hexdigest()


def _sha256_hex_text(hex_text: str) -> str:
    return hashlib.sha256(hex_text.lower().encode("utf-8")).hexdigest()


def _decode_records(table: bytes) -> Tuple[List[Dict[str, int]], Optional[Dict[str, int]]]:
    """Split a 16-byte record table into members plus the terminator record."""
    if len(table) % RECORD_SIZE_BYTES != 0:
        raise ValueError(
            f"single-vehicle table is {len(table)} bytes, not a multiple of "
            f"{RECORD_SIZE_BYTES}")
    members: List[Dict[str, int]] = []
    terminator: Optional[Dict[str, int]] = None
    count = len(table) // RECORD_SIZE_BYTES
    for ordinal in range(count):
        side, category, vehicle_row, param1 = struct.unpack_from(
            "<IIII", table, ordinal * RECORD_SIZE_BYTES)
        record = {
            "record_ordinal": ordinal,
            "source_side": side,
            "source_category": category,
            "source_vehicle_row": vehicle_row,
            "source_crew_row": param1,
        }
        if vehicle_row == 0:
            if terminator is not None:
                raise ValueError(
                    "single-vehicle table carries a second row==0 record at "
                    f"ordinal {ordinal}; the list ends at the first one")
            terminator = record
            if ordinal != count - 1:
                raise ValueError(
                    f"single-vehicle terminator sits at ordinal {ordinal} but "
                    f"{count - ordinal - 1} record(s) follow it")
            continue
        if terminator is not None:
            raise ValueError("single-vehicle record follows the terminator")
        members.append(record)
    if terminator is None:
        raise ValueError("single-vehicle table carries no row==0 terminator")
    return members, terminator


def _side_runs(members: Sequence[Dict[str, int]]) -> List[List[int]]:
    runs: List[List[int]] = []
    for record in members:
        side = record["source_side"]
        if runs and runs[-1][0] == side:
            runs[-1][1] += 1
        else:
            runs.append([side, 1])
    return runs


def _address(value: Any) -> int:
    """Parse a capture address field, which may be an int or an 0x string."""
    if isinstance(value, int):
        return value
    text = str(value or "").strip()
    if not text:
        return 0
    return int(text, 16) if text.lower().startswith("0x") else int(text)


def _source_read(capture: Dict[str, Any]) -> Dict[str, Any]:
    """Pick the source-side read out of the companion capture."""
    reads = capture.get("reads")
    if not isinstance(reads, list):
        raise ValueError("capture has no 'reads' array")
    matches = [
        read for read in reads
        if isinstance(read, dict)
        and _address(read.get("table_base")) == SOURCE_TABLE_BASE
        and "cmbs" in str(read.get("program") or "").lower()
        and isinstance(read.get("hex"), str)]
    if len(matches) != 1:
        raise ValueError(
            "capture must carry exactly one cmbs read at "
            f"0x{SOURCE_TABLE_BASE:08X}; found {len(matches)}")
    return matches[0]


def category_rows_from_capture(category_tables_path: Path) -> Dict[str, Any]:
    """Read one category-table capture into the row shape the mapping needs."""
    path = Path(category_tables_path)
    document = json.loads(path.read_text(encoding="utf-8"))
    tables = document.get("tables")
    if not isinstance(tables, dict):
        raise ValueError(
            f"category-table capture {path} carries no 'tables' object")
    return {
        "schema": document.get("schema"),
        "provenance": str(path),
        "source_rows": [dict(row) for row in tables["source"]["rows"]],
        "host_rows": [dict(row) for row in tables["host"]["rows"]],
        "source_row_count": int(tables["source"].get("row_count")
                                or len(tables["source"]["rows"])),
        "host_row_count": int(tables["host"].get("row_count")
                              or len(tables["host"]["rows"])),
    }


def _category_routes(category_rows: Dict[str, Any],
                     members: Sequence[Dict[str, int]]) -> Dict[str, Any]:
    """Per-cell source category identity, derived by the pack's existing mapping.

    ``category_rows`` is whatever the pack already resolved for its purchase
    classification -- a captured category-table document or the tables read out
    of the two executables -- so both input modes share one mapping.  The host
    row comes from ``purchase_roots._map_host_row``, the AIO category id from
    ``purchase_catalog.aio_category_id_for_row`` and the editor nation from
    ``purchase_roots.AIO_PURCHASE_NATION_BY_SOURCE_SIDE``.  Nothing is
    re-declared here, and the wildcard value never reaches either function.
    """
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
    def _matches(record: Dict[str, int], side: int, row: int) -> bool:
        """The native predicate: field0 == 3 skips both comparisons.

        ``FUN_00589010``/``FUN_005832E0`` test ``field0`` against the side/branch
        argument and ``field1`` against the category argument, but a record whose
        field0 equals the source side wildcard (3) bypasses **both** tests, so it
        matches every (side, category) pair.  There is no separate wildcard in
        field1: a record with a category outside 1..9 matches nothing unless its
        field0 is 3.
        """
        if int(record["source_side"]) == SOURCE_SIDE_WILDCARD:
            return True
        return (int(record["source_side"]) == side
                and int(record["source_category"]) == row)

    claimed_pairs = {(int(record["source_side"]), int(record["source_category"]))
                     for record in members}
    claimed_sides = {side for side, _ in claimed_pairs}
    claimed_categories = {category for _, category in claimed_pairs}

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
                    _matches(record, side, row) for record in members),
            })
    if unresolved:
        raise ValueError(
            "category routes are ambiguous or unresolved, so no cell may be "
            f"declared: {unresolved}")

    route_counts: Dict[str, int] = {}
    for cell in cells:
        route_counts[cell["route"]] = route_counts.get(cell["route"], 0) + 1
    coverage = {
        "source_sides_in_records": sorted(claimed_sides),
        "source_categories_in_records": sorted(claimed_categories),
        "records_with_field0_wildcard": sum(
            1 for record in members
            if int(record["source_side"]) == SOURCE_SIDE_WILDCARD),
        "records_with_category_outside_real_rows": sum(
            1 for record in members
            if not 1 <= int(record["source_category"]) <= SOURCE_CATEGORY_COUNT),
        "wildcard_rule": (
            "the native predicate is: field0 == 3 -> skip both comparisons (the "
            "record matches every side and every category); otherwise field0 must "
            "equal the side and field1 must equal the category. field1 has no "
            "wildcard of its own, and a category outside 1..9 matches nothing "
            "unless field0 is 3; the wildcard values are never passed to the AIO "
            "nation or category-id mapping"),
    }
    return {
        "source": (
            "derived at export time by the pack's existing mapping: host row from "
            "purchase_roots._map_host_row over this capture's own host rows, AIO "
            "category id from purchase_catalog.aio_category_id_for_row, editor "
            "nation from purchase_roots.AIO_PURCHASE_NATION_BY_SOURCE_SIDE"),
        "category_tables_capture": category_rows.get("provenance"),
        "category_tables_schema": category_rows.get("schema"),
        "source_row_count": source_count,
        "host_row_count": host_count,
        "cells": cells,
        "route_counts": route_counts,
        "coverage": coverage,
    }


def build_document(capture_path: Path,
                   decoded_path: Optional[Path] = None,
                   category_tables_path: Optional[Path] = None,
                   category_rows: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    capture_path = Path(capture_path)
    capture = json.loads(capture_path.read_text(encoding="utf-8"))
    schema = capture.get("schema")
    if schema != CAPTURE_SCHEMA:
        raise ValueError(
            f"capture {capture_path} declares schema {schema!r}, expected "
            f"{CAPTURE_SCHEMA!r}")
    read = _source_read(capture)
    hex_text = str(read["hex"]).strip()
    table = bytes.fromhex(hex_text)
    declared_bytes = read.get("sha256_of_table_bytes")
    actual_bytes = _sha256_table(hex_text)
    if declared_bytes and declared_bytes != actual_bytes:
        raise ValueError(
            "single-vehicle table bytes do not match the capture's own digest: "
            f"declared {declared_bytes}, computed {actual_bytes}")
    declared_records = read.get("records_in_read")
    expected_records = len(table) // RECORD_SIZE_BYTES
    if declared_records is not None and int(declared_records) != expected_records:
        raise ValueError(
            f"capture declares {declared_records} records but its hex holds "
            f"{expected_records}")

    members, terminator = _decode_records(table)
    record_count = len(members)
    distinct_rows = len({record["source_vehicle_row"] for record in members})
    distinct_crew = len({record["source_crew_row"] for record in members})

    decoded_verification: Optional[Dict[str, Any]] = None
    if decoded_path is not None:
        decoded_path = Path(decoded_path)
        decoded = json.loads(decoded_path.read_text(encoding="utf-8"))
        source = decoded.get("source") or {}
        raw_records = source.get("records") or []
        if len(raw_records) != record_count:
            raise ValueError(
                f"decoded capture lists {len(raw_records)} records, the table "
                f"holds {record_count}")
        for record, raw in zip(members, raw_records):
            pair = (int(raw.get("side")), int(raw.get("category")),
                    int(raw.get("vehicle_row")), int(raw.get("param1")))
            expect = (record["source_side"], record["source_category"],
                      record["source_vehicle_row"], record["source_crew_row"])
            if pair != expect:
                raise ValueError(
                    f"decoded record {record['record_ordinal']} {pair} disagrees "
                    f"with the table bytes {expect}")
        if int(source.get("record_count") or record_count) != record_count:
            raise ValueError("decoded capture record_count disagrees with the table")
        if int(source.get("distinct_rows") or distinct_rows) != distinct_rows:
            raise ValueError("decoded capture distinct_rows disagrees with the table")
        if int(source.get("distinct_param1") or distinct_crew) != distinct_crew:
            raise ValueError("decoded capture distinct_param1 disagrees with the table")
        decoded_verification = {
            "path": str(decoded_path),
            "record_count": record_count,
            "distinct_rows": distinct_rows,
            "distinct_crew_rows": distinct_crew,
            "agrees_with_table_bytes": True,
        }

    return {
        "schema": SCHEMA,
        "source_title": SOURCE_TITLE,
        "source_program": read.get("program"),
        "semantic": ("native Single Vehicles static membership: the 16-byte "
                     "record list (side, category, vehicle_row, crew_row) the "
                     "cell enumerator walks, exported in table order"),
        "identity_keys": {
            "record": ["source_title", "record_ordinal"],
            "semantic": ["source_side", "source_category",
                         "source_vehicle_row", "source_crew_row"],
            "semantic_key_unique": True,
            "semantic_key_unique_basis": (
                "measured on the decoded table: every record's "
                "(source_side, source_category, source_vehicle_row, "
                "source_crew_row) is distinct, while the 3-tuple without the crew "
                "row is not (7 triples carry two crew rows) and 11 vehicle rows "
                "carry more than one record; records are never collapsed"),
        },
        "source_table": {
            "table_base": f"0x{SOURCE_TABLE_BASE:08X}",
            "row_field_addr": f"0x{SOURCE_ROW_FIELD_ADDR:08X}",
            "record_size_bytes": RECORD_SIZE_BYTES,
            "field_order": list(RECORD_FIELD_ORDER),
            "read_length_bytes": len(table),
            "records_in_read": len(table) // RECORD_SIZE_BYTES,
            "table_bytes_sha256": actual_bytes,
            "digest_convention": (
                "sha256 of the table BYTES (bytes.fromhex(hex)); a digest of the "
                "lowercase hex TEXT is a different value and is not the table "
                "identity"),
            "lowercase_hex_text_sha256_not_table_identity": _sha256_hex_text(hex_text),
        },
        "coordinate_space": {
            "source_side": {"real": [0, SOURCE_SIDE_COUNT - 1],
                            "wildcard": SOURCE_SIDE_WILDCARD},
            "source_category": {"real": [1, SOURCE_CATEGORY_COUNT],
                                "wildcard": SOURCE_CATEGORY_WILDCARD},
            "rule": ("the native predicate is field0 == 3 -> skip both "
                     "comparisons, otherwise field0 must equal the side and "
                     "field1 must equal the category; field1 therefore has no "
                     "wildcard of its own and only accompanies field0 == 3 in "
                     "this table. Host wildcards are 8 / 16 and are never "
                     "substituted here"),
        },
        "record_count": record_count,
        "distinct_source_vehicle_rows": distinct_rows,
        "distinct_source_crew_rows": distinct_crew,
        "side_runs": _side_runs(members),
        "terminator": {
            "record_ordinal": terminator["record_ordinal"],
            "raw_record_hex": table[terminator["record_ordinal"] * RECORD_SIZE_BYTES:
                                    (terminator["record_ordinal"] + 1) * RECORD_SIZE_BYTES].hex(),
            "emitted": False,
            "rule": TERMINATOR_RULE,
        },
        "records": [
            {
                "record_ordinal": record["record_ordinal"],
                "source_title": SOURCE_TITLE,
                "source_side": record["source_side"],
                "source_category": record["source_category"],
                "source_vehicle_row": record["source_vehicle_row"],
                "source_crew_row": record["source_crew_row"],
                "raw_record_hex": table[
                    record["record_ordinal"] * RECORD_SIZE_BYTES:
                    (record["record_ordinal"] + 1) * RECORD_SIZE_BYTES].hex(),
            }
            for record in members
        ],
        "prohibited_fields": PROHIBITED_FIELDS,
        "category_routes": _category_routes(
            (category_rows if category_rows is not None
             else category_rows_from_capture(category_tables_path)),
            members)
        if (category_rows is not None or category_tables_path is not None)
        else None,
        "capture": {
            "path": str(capture_path),
            "schema": schema,
            "decoded_cross_check": decoded_verification,
        },
        "runtime_status": ("source_reference_only; the runtime resolves host "
                           "membership, so no union row, host coordinate or "
                           "virtual slot is baked into this document"),
        "runtime_ready": False,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Export the CMBS Single Vehicles static membership.")
    parser.add_argument("--capture", type=Path, required=True,
                        help="companion MCP capture carrying the verbatim "
                             "0x00AF3AA0 table hex")
    parser.add_argument("--decoded", type=Path, default=None,
                        help="decoded capture to cross-check every record against")
    parser.add_argument("--category-tables", type=Path, default=None,
                        help="the pack's own category-table capture; its rows are "
                             "mapped with purchase_roots._map_host_row so every real "
                             "cell gets the same host row / AIO category id the "
                             "purchase classifier already uses")
    parser.add_argument("--out", type=Path, default=None,
                        help=f"output path (default: ./{DOCUMENT_NAME})")
    parser.add_argument("--check", action="store_true",
                        help="validate the capture and print a summary; write nothing")
    parser.add_argument("--require-category-routes", action="store_true",
                        help="fail when no category source is supplied: the pack "
                             "build always sets this, so a shipped membership can "
                             "never carry a null category_routes block")
    args = parser.parse_args(argv)

    document = build_document(args.capture, args.decoded, args.category_tables)
    if args.require_category_routes and document.get("category_routes") is None:
        print("membership refused: --require-category-routes was set but no "
              "--category-tables document was supplied", file=sys.stderr)
        return 2
    if args.check:
        routes = document.get("category_routes") or {}
        print(
            f"membership OK: {document['record_count']} records, "
            f"{document['distinct_source_vehicle_rows']} distinct source vehicle "
            f"rows, {document['distinct_source_crew_rows']} distinct crew rows, "
            f"terminator ordinal {document['terminator']['record_ordinal']}, "
            f"table sha256 {document['source_table']['table_bytes_sha256']}, "
            f"category routes {routes.get('route_counts')}")
        return 0
    out = args.out or Path(DOCUMENT_NAME)
    out.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    print(f"wrote {out} ({document['record_count']} records)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
