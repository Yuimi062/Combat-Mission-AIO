#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Export the real Ammo demand of the type_tag 9 support records in scope.

The demand is not a list of ids: it is read from the CMBS executable through
the typed ``(type_tag 9, selector_id)`` needs of the personnel graph (or a
closure document that carries the same ``source_targets``).  For every needed
selector the exporter follows ``selector +0x00`` to the payload table and
carries the payload's five ``(Ammo row, count factor)`` pairs.  The produced
``aio.cmx2.tag9-support-ammo-demands.v1`` document de-duplicates the Ammo rows
(one demand id per source Ammo row) while keeping every producing selector,
payload, slot and owner.

An empty typed need set is an empty demand document, not an error.  A needed
record whose bytes are not file-backed, or a selector that names a payload
outside the source table, raises: a damaged record never shrinks the demand.

Example::

    python -B export_tag9_support_ammo_demands.py \
        --source-exe "<path to cmbs_unpacked.exe>" \
        --document aio/.tmp/<run>/work/closure/personnel_graph.json \
        --out aio/.tmp/<run>/work/personnel/tag9_support_ammo_demands.json
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, Sequence

import parser_cmbs
import source_group_records as groups

TOOLS_DIR = Path(__file__).resolve().parent
AIO_ROOT = TOOLS_DIR.parent
REPO_ROOT = AIO_ROOT.parent

GRAPH_SCHEMA = "aio.cmx2.personnel-source-graph.v1"
CLOSURE_SCHEMA = "aio.cmx2.root-closure.v1"


def _load_json(path: Path) -> Any:
    with open(path, "r", encoding="utf-8-sig") as stream:
        return json.load(stream)


def build_demand(source_exe: Path, document_path: Path) -> Dict[str, Any]:
    document = _load_json(document_path)
    if not isinstance(document, dict):
        raise SystemExit(f"{document_path} is not a JSON object")
    schema = document.get("schema")
    report = document.get("report")
    has_typed_records = (isinstance(report, dict)
                         and isinstance(report.get("tag9_records"), dict))
    has_needs = isinstance(document.get("needs"), list)
    if schema not in (GRAPH_SCHEMA, CLOSURE_SCHEMA) or not (has_typed_records or has_needs):
        raise SystemExit(
            f"{document_path}: expected a {GRAPH_SCHEMA} document with report.tag9_records "
            f"or a {CLOSURE_SCHEMA} document with typed source_targets, got schema "
            f"{schema!r} (typed records: {has_typed_records}, needs: {has_needs})")
    pe = parser_cmbs.MiniPE(str(source_exe))
    return groups.build_tag9_support_ammo_demands(
        pe, document,
        document_path=str(document_path.resolve()),
        source_exe=str(source_exe.resolve()))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-exe", type=Path, required=True,
                        help="CMBS executable carrying the type_tag 9 selector/payload tables")
    parser.add_argument("--document", type=Path, required=True,
                        help=(f"{GRAPH_SCHEMA} personnel graph (report.tag9_records) or "
                              f"{CLOSURE_SCHEMA} root closure carrying the typed support needs"))
    parser.add_argument("--out", type=Path, required=True,
                        help="output aio.cmx2.tag9-support-ammo-demands.v1 document")
    args = parser.parse_args(argv)

    try:
        document = build_demand(args.source_exe, args.document)
    except (groups.GroupSourceError, ValueError, OSError) as exc:
        raise SystemExit(f"refused: {exc}") from exc
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as stream:
        json.dump(document, stream, indent=2, ensure_ascii=False)
        stream.write("\n")
    print(json.dumps({
        "schema": document["schema"],
        "out": str(args.out),
        "empty": document["empty"],
        "typed_tag9_ids": len(document["typed_tag9_ids"]),
        "selector_rows": len(document["selector_rows"]),
        "payload_rows": len(document["payload_rows"]),
        "dependency_count": document["dependency_count"],
        "demand_ids": document["demand_ids"],
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
