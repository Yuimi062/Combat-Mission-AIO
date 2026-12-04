#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CMBS per-vehicle purchase records -- ``aio.cmx2.vehicle-purchase-records.v1``.

Scope: one source title's real *vehicle* purchase record, produced from pack
inputs only and checked against the emitted loader row.  This is the vehicle
axis of the purchase data, never a formation listing: the entries in
``data/purchase_entries.json`` are roster (kind-1) formations and the loader
joins them to a runtime formation row, so a vehicle can never be expressed
there and is not expressed here either.

Where the record lives (established, not re-derived here)
---------------------------------------------------------
``cmbs_unpacked.exe`` vehicle table row ``0x00C4F020 + id * 0x26A8`` carries the
per-vehicle availability block at ``+0x2594``:

* ``parser_cmbs.py`` decodes ``+0x2590..+0x259F`` as ``dates_and_rarity``
  (``start_month``, ``start_year``, ``rarity_tier``, ``damage_threshold``) with
  ``evidence: VERIFIED``; the three dwords this module reads are
  ``start_month @ +0x2594``, ``start_year @ +0x2598``, ``rarity_tier @ +0x259C``.
* ``vehicle_row_crosswalk.py`` (``keyed_table.source``) records the same block
  as the native consumer input: ``FUN_00589010`` @0x589154 and ``FUN_00589370``
  @0x5893D9 use source base ``0xC515B4 = 0xC4F020 + 0x2594`` with record stride
  ``0xC`` and up to 11 entries.
* the host twin is the emitted row's ``+0x24BC`` block (``keyed_table.host``:
  ``FUN_005832E0`` @0x583426 passes ``row+0x24BC`` to ``FUN_006335F0``), which
  is the block ``hooks.cpp`` reads for a vehicle leaf's rarity
  (``kVehicleRarityBlockOffset``).

This module therefore reads *pack data*, not a PE image: the source rows are the
ones the pack already captured (``data/source_vehicle_records_stage2.json``, one
``0x26A8`` row per source vehicle, ``effective_hex``).  No byte is re-read from
the executable and nothing is inferred from a scan.

Rule (identical on both sides)
------------------------------
Record block: ``{month, year, tier}``, stride ``0xC``, at most 11 records; a
record whose ``year == 0`` ends the list.  An empty block (first record
``year == 0``) is the native "unrestricted" value and resolves to tier ``7``.
Otherwise the last record reached is the verdict, scanning in order and stopping
when the query context is earlier than the record (``year < record.year``, or
``year == record.year and month < record.month``).  ``tier == 0`` means the
source title does not offer the vehicle at that context; any other tier means it
is offered at that rarity.  The host consumer caps the scan at 2 records
(``hooks.cpp`` ``LookupAvailabilityTier``); the native source consumer reads up
to 11, so both verdicts are reported and a divergence is surfaced instead of
silently truncating.

Blocking points this document does NOT paper over
-------------------------------------------------
* **the host Single Vehicles cell is a static record table, not a listing built
  from the purchase document.** The producer enumerates an independent 16-byte
  records list (``side_or_branch``, ``category``, ``vehicle_row``, ``param1``)
  that is not the roster the formation tree walks: source ``FUN_00589010`` reads
  ``0x00AF3AA0`` and host ``FUN_005832E0`` reads ``0x00ADFF10``; both prologues
  store arg1/arg2 to ``[EBP-0x18]``/``[EBP-0x14]`` (source ``0x00589038``/
  ``0x0058903B``, host ``0x00583308``/``0x0058330B``), which is why the
  comparisons test ``field0`` against the side/branch argument and ``field1``
  against the category argument.  The ``CMP ESI,0xB4`` row bound at
  ``0x00183362`` is a rebase site (``vehicle_table_sites.generated.h``
  ``kVehicleRowBoundSites``), so after a union is installed it compares against
  the merged table's entry count and appended rows pass it — **the bound is not
  the blocker**.  What blocks is that ``0x00ADFF10`` holds **no record that
  references an appended union row** (no pack-private row membership), and that
  no existing consumer takes a record set from a purchase document;
  consequently nothing here places a converted vehicle in that cell, and no
  number in this document is a cell index.  Whether a new carrier for that
  record set should exist is a schema decision that needs explicit approval, not
  an implicit field added here;
* **the wildcard is an out-of-range value of each coordinate space, not a shared
  code**: source side ``0..2`` ⇒ wildcard ``3``, source category ``1..9`` ⇒
  wildcard ``10``, host branch ``0..7`` ⇒ wildcard ``8``, host category
  ``1..15`` ⇒ wildcard ``16``.  So ``10``/``16`` never take part in a
  comparison, while ``3``/``8`` equal their own space's element count; the two
  titles' sentinels differ precisely because these are separate coordinate
  spaces.  A carrier must therefore not store a source wildcard and compare it
  in host space — in host space ``3`` is the real branch ``3``, so every
  "all sides" record (84 of the source table's 94) would be silently narrowed to
  "branch 3 only".  Any carrier has to keep the two domains apart (source
  coordinate values including its ``3``/``10`` sentinels versus host values
  including ``8``/``16``) or store wildcard-ness explicitly as a flag;
* ``purchase_entries.json`` and ``PurchaseEntryRecord`` are formation-scoped, and
  ``editor_selector.cpp`` has no vehicle arm at all, so no existing loader
  consumer lists a vehicle.

Neither blocker depends on the vehicle row's ``+0x1E0`` selector: that field's
relation to a *purchase* nation mapping is unproven, which is stated as a
not-claimed boundary rather than used as the reason for either blocker.
Earlier revisions of this module called ``+0x1E0`` a source nation/branch
selector, made its "missing host crosswalk" a fatal blocker, and described the
static table as bounded at native row 180; both readings are retracted (the
bound is rebased, see above, and the selector's purchase meaning is unproven —
see ``NOT_CLAIMED``).

Usage
-----
    python aio/tools/vehicle_purchase_records.py --pack-data-dir <data dir>
    python aio/tools/vehicle_purchase_records.py --pack-data-dir <dir> \
        --month 0 --year 1 --out records.json
    python aio/tools/vehicle_purchase_records.py --pack-data-dir <dir> --check
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from binary_pack_codec import CompileError, open_data_dir_runtime_tables

SCHEMA = "aio.cmx2.vehicle-purchase-records.v1"

# Source row geometry (parser_cmbs.py / vehicle_row_crosswalk.py).
SOURCE_ROW_STRIDE = 0x26A8
SOURCE_RECORD_OFFSET = 0x2594
SOURCE_SELECTOR_OFFSET = 0x01E0
RECORD_STRIDE = 0x0C
RECORD_LIMIT = 11
FIELD_ORDER = ("month", "year", "tier")

# Host row geometry (keyed_table.host, hooks.cpp kVehicleRarityBlockOffset).
HOST_ROW_STRIDE = 0x24F8
HOST_RECORD_OFFSET = 0x24BC
HOST_RECORD_LIMIT = 2

EMPTY_BLOCK_TIER = 7

EVIDENCE = {
    "source_row": {
        "table_base": "0x00C4F020",
        "row_stride": "0x26A8",
        "record_offset": "+0x2594",
        "record_stride": "0xC",
        "field_order": list(FIELD_ORDER),
        "record_limit": RECORD_LIMIT,
        "terminator": "record year == 0",
        "fields_established_by": (
            "parser_cmbs.py dates_and_rarity +0x2590..+0x259F "
            "(start_month/start_year/rarity_tier), evidence VERIFIED"),
        "native_consumer": (
            "vehicle_row_crosswalk.py keyed_table.source: FUN_00589010 @0x589154 and "
            "FUN_00589370 @0x5893D9 read source base 0xC515B4 = 0xC4F020 + 0x2594 with "
            "0xC record stride and up to 11 entries"),
    },
    "host_row": {
        "row_stride": "0x24F8",
        "record_offset": "+0x24BC",
        "record_limit": HOST_RECORD_LIMIT,
        "native_consumer": (
            "vehicle_row_crosswalk.py keyed_table.host: FUN_005832E0 @0x583426 passes "
            "row+0x24BC to FUN_006335F0; hooks.cpp ResolveVehicleLeafRarity reads the "
            "same block for a vehicle leaf"),
    },
    "resolution_rule": {
        "empty_block": f"first record year == 0 -> tier {EMPTY_BLOCK_TIER} (native unrestricted)",
        "scan": (
            "in order, stop at a record whose year == 0 or when the context is earlier than "
            "the record (year < record.year, or year == record.year and month < record.month); "
            "the last reached tier is the verdict"),
        "verdict": "tier == 0 is not offered at that context; any other tier is offered",
        "source_cap": RECORD_LIMIT,
        "host_cap": HOST_RECORD_LIMIT,
    },
}

NOT_CLAIMED = [
    "that the source vehicle selector +0x1E0 carries a purchase identity (nation, "
    "branch or cell) mapping: only that it indexes a parameter block was established, "
    "no purchase-identity mapping was proven, and neither blocker in this document "
    "depends on that mapping",
    "that +0x1E0 is not a nation field anywhere: unproven either way, so no global "
    "exclusion is asserted here",
    "that a tier value is a price or an order of battle weight; only the "
    "availability/rarity decision of the two native consumers is modeled",
    "that any loader or editor consumer lists these vehicles: the purchase entry "
    "schema is formation-scoped, the editor purchase catalog has no vehicle arm, and "
    "the host Single Vehicles cell is a static 16-byte record table whose native row "
    "bound is rebased to the merged entry count but which holds no record referencing "
    "an appended union row",
    "any runtime behaviour (deployment, spawn, editor rendering)",
]


class PurchaseRecordError(Exception):
    """A pack input cannot be read as the documented row geometry."""


def _load_json(path: Path) -> Any:
    if not path.is_file():
        raise PurchaseRecordError(f"missing input: {path}")
    with open(path, "r", encoding="utf-8") as stream:
        return json.load(stream)


def _read_records(row: bytes, offset: int, limit: int,
                  stride: int = RECORD_STRIDE) -> List[Dict[str, int]]:
    """Read ``{month, year, tier}`` records until the year-0 terminator.

    A row shorter than the record area is refused instead of being read as an
    empty block: an unreadable block and an unrestricted block are different
    verdicts and must never collapse into one.
    """
    end = offset + limit * stride
    if len(row) < end:
        raise PurchaseRecordError(
            f"row of {len(row)} bytes cannot hold {limit} records at +0x{offset:04X}")
    records: List[Dict[str, int]] = []
    for index in range(limit):
        month, year, tier = struct.unpack_from("<III", row, offset + index * stride)
        if year == 0:
            break
        records.append({"month": month, "year": year, "tier": tier})
    return records


def resolve_tier(records: Sequence[Dict[str, int]], month: int, year: int,
                 cap: int) -> Tuple[int, str]:
    """Native availability verdict for one record block under one context."""
    if not records:
        return EMPTY_BLOCK_TIER, "empty_block_unrestricted"
    tier = 0
    scanned = 0
    for record in records[:cap]:
        if int(record["year"]) == 0:
            break
        if year < int(record["year"]):
            break
        if year == int(record["year"]) and month < int(record["month"]):
            break
        tier = int(record["tier"])
        scanned += 1
    if scanned == 0:
        return 0, "context_before_first_record"
    return tier, ("tier_nonzero" if tier != 0 else "tier_zero")


def _loader_rows(document: Any) -> Dict[int, Dict[str, Any]]:
    if isinstance(document, dict):
        rows = document.get("vehicles")
    else:
        rows = document
    if not isinstance(rows, list):
        raise PurchaseRecordError("loader vehicles document has no 'vehicles' array")
    by_id: Dict[int, Dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        source_vehicle_id = row.get("source_vehicle_id")
        if isinstance(source_vehicle_id, bool) or not isinstance(source_vehicle_id, int):
            continue
        by_id[source_vehicle_id] = row
    return by_id


def build(*, pack_data_dir: Path, month: int, year: int) -> Dict[str, Any]:
    """Produce the per-vehicle purchase record document for one pack data dir."""
    pack_data_dir = Path(pack_data_dir)
    source_document = _load_json(pack_data_dir / "source_vehicle_records_stage2.json")
    source_rows = source_document.get("rows")
    if not isinstance(source_rows, list) or not source_rows:
        raise PurchaseRecordError("source vehicle capture has no 'rows' array")
    vehicles_json = pack_data_dir / "vehicles.json"
    if vehicles_json.is_file():
        loader_by_id = _loader_rows(_load_json(vehicles_json))
    else:
        try:
            rt = open_data_dir_runtime_tables(pack_data_dir)
        except (CompileError, FileNotFoundError) as exc:
            raise PurchaseRecordError(str(exc)) from exc
        if rt is None:
            raise PurchaseRecordError(f"missing input: {vehicles_json}")
        vehicles_doc = rt.read_vehicles(include_bytes=True)
        if not vehicles_doc:
            raise PurchaseRecordError(f"{rt.path} lacks section 16 vehicle rows")
        loader_by_id = _loader_rows(vehicles_doc)

    rows: List[Dict[str, Any]] = []
    blocking: List[Dict[str, Any]] = []
    disagreements: List[Dict[str, Any]] = []
    missing_rows: List[Dict[str, Any]] = []

    for source_row in source_rows:
        source_vehicle_id = source_row.get("id")
        if isinstance(source_vehicle_id, bool) or not isinstance(source_vehicle_id, int):
            raise PurchaseRecordError("source vehicle row has no integer id")
        raw = bytes.fromhex(source_row["effective_hex"])
        if len(raw) != SOURCE_ROW_STRIDE:
            raise PurchaseRecordError(
                f"source vehicle {source_vehicle_id} row is {len(raw)} bytes, "
                f"not {SOURCE_ROW_STRIDE}")
        records = _read_records(raw, SOURCE_RECORD_OFFSET, RECORD_LIMIT)
        selector = struct.unpack_from("<i", raw, SOURCE_SELECTOR_OFFSET)[0]
        source_tier, source_reason = resolve_tier(records, month, year, RECORD_LIMIT)
        host_tier, host_reason = resolve_tier(records, month, year, HOST_RECORD_LIMIT)

        loader_row = loader_by_id.get(source_vehicle_id)
        host_block: Dict[str, Any] = {
            "offset": f"+0x{HOST_RECORD_OFFSET:04X}",
            "present": False,
            "agrees": None,
            "records": [],
            "row_ref": None,
        }
        if loader_row is None:
            missing_rows.append({
                "source_vehicle_id": source_vehicle_id,
                "has_availability_records": bool(records),
                "reason": "the pack emits no loader row for this source vehicle",
            })
        else:
            embedded_bytes = loader_row.get("row_bytes")
            if isinstance(embedded_bytes, (bytes, bytearray)):
                emitted = bytes(embedded_bytes)
                row_ref = f"runtime_tables.aio.bin#sec16[source_vehicle_id={source_vehicle_id}]"
                host_block["row_ref"] = row_ref
            else:
                row_ref = loader_row.get("runtime_row_file")
                host_block["row_ref"] = row_ref
                row_path = pack_data_dir / str(row_ref) if isinstance(row_ref, str) else None
                emitted = row_path.read_bytes() if (row_path is not None and row_path.is_file()) else None
            if emitted is not None:
                if len(emitted) != HOST_ROW_STRIDE:
                    raise PurchaseRecordError(
                        f"{row_ref} is {len(emitted)} bytes, not {HOST_ROW_STRIDE}")
                host_records = _read_records(emitted, HOST_RECORD_OFFSET, HOST_RECORD_LIMIT)
                host_block["present"] = True
                host_block["records"] = host_records
                host_block["agrees"] = host_records == records[:HOST_RECORD_LIMIT]
                if not host_block["agrees"]:
                    disagreements.append({
                        "source_vehicle_id": source_vehicle_id,
                        "source": records[:HOST_RECORD_LIMIT],
                        "host": host_records,
                        "reason": "the emitted row's availability block is not the source block",
                    })
            else:
                host_block["agrees"] = False
                disagreements.append({
                    "source_vehicle_id": source_vehicle_id,
                    "row_ref": row_ref,
                    "reason": "the loader row binary named by the pack is missing",
                })

        if source_tier != host_tier:
            disagreements.append({
                "source_vehicle_id": source_vehicle_id,
                "source_tier": source_tier,
                "host_tier": host_tier,
                "reason": (
                    f"record set holds more than {HOST_RECORD_LIMIT} usable records, so the "
                    "host consumer's 2-record cap changes the verdict"),
            })

        rows.append({
            "source_vehicle_id": source_vehicle_id,
            "name": (loader_row or {}).get("name"),
            "virtual_slot_index": (loader_row or {}).get("virtual_slot_index"),
            "persistent_token": (loader_row or {}).get("persistent_token"),
            "source_selector": selector,
            "availability_records": records,
            "source_verdict": {
                "offered": source_tier != 0,
                "tier": source_tier,
                "reason_code": source_reason,
                "cap": RECORD_LIMIT,
            },
            "host_capped_verdict": {
                "offered": host_tier != 0,
                "tier": host_tier,
                "reason_code": host_reason,
                "cap": HOST_RECORD_LIMIT,
            },
            "host_block": host_block,
            "emitted": loader_row is not None,
        })

    offered = [row for row in rows if row["source_verdict"]["offered"]]
    tiers: Dict[str, int] = {}
    for row in rows:
        key = str(row["source_verdict"]["tier"])
        tiers[key] = tiers.get(key, 0) + 1
    summary = {
        "source_vehicle_rows": len(rows),
        "emitted_loader_rows": len(rows) - len(missing_rows),
        "offered_at_context": len(offered),
        "not_offered_at_context": len(rows) - len(offered),
        "tier_histogram": dict(sorted(tiers.items(), key=lambda item: int(item[0]))),
        "empty_block_rows": sum(1 for row in rows if not row["availability_records"]),
        "multi_record_rows": sum(1 for row in rows if len(row["availability_records"]) > 1),
        "host_block_checked": sum(1 for row in rows if row["host_block"]["present"]),
        "host_block_agrees": sum(1 for row in rows if row["host_block"]["agrees"] is True),
        "disagreements": len(disagreements),
    }

    blocking.append({
        "code": "HOST_SINGLE_VEHICLE_CELL_IS_STATIC_TABLE",
        "fatal": True,
        "detail": (
            "the host's Single Vehicles cell is enumerated from a static 16-byte record "
            "list, not from a purchase listing this document could feed: the source "
            "producer FUN_00589010 reads 0x00AF3AA0 and the host producer FUN_005832E0 "
            "reads 0x00ADFF10, each record carrying side_or_branch/category/vehicle_row/"
            "param1 (both prologues store arg1/arg2 to [EBP-0x18]/[EBP-0x14], so field0 is "
            "compared against the side/branch argument and field1 against category). The "
            "native row bound (CMP ESI,0xB4 at 0x00183362) is a rebase site rewritten to "
            "the merged table's entry count at install time, so the bound is elevated and "
            "the blocker is not a row-count limit: the static table holds no record that "
            "references an appended union row (no pack-private row membership). A converted "
            "vehicle therefore has no consumer that reaches that table, and no value in "
            "this document is a cell index. The wildcard is an out-of-range value per "
            "coordinate space (source side 0..2 -> 3, source category 1..9 -> 10, host "
            "branch 0..7 -> 8, host category 1..15 -> 16), so a source wildcard must never "
            "be compared in host space: there 3 is the real branch 3 and every all-sides "
            "record would be silently narrowed. This blocker does not depend on the "
            "vehicle row's +0x1E0 selector."),
        "evidence_refs": [
            "local://b6-single-vehicle-grid.md rev3b §2/§3a/§3b/§4 (source "
            "FUN_00589010 @0x00AF3AA0; host FUN_005832E0 @0x00ADFF10; prologue stores at "
            "0x00589038/0x0058903B and 0x00583308/0x0058330B; per-space wildcards)",
            "aio/middleware/src/vehicle_table_sites.generated.h: kVehicleRowBoundSites "
            "0x00183362 CMP ESI,0xB4 (rewritten to union entry_count at install)",
        ],
    })
    blocking.append({
        "code": "NO_LOADER_CONSUMER_FOR_VEHICLE_PURCHASE",
        "fatal": True,
        "detail": (
            "data/purchase_entries.json (aio.cmx2.purchase-entries.v1) is formation-scoped: "
            "LoadPurchaseEntries refuses an entry without a formation source_token and the "
            "editor catalog joins (pack_scope, source_token) to a runtime formation row, so a "
            "vehicle cannot be listed through it; editor_selector.cpp contains no vehicle code"),
        "evidence_refs": [
            "aio/middleware/src/pak_loader.h: PurchaseEntryRecord",
            "aio/middleware/src/pak_loader.cpp: LoadPurchaseEntries (pack_scope, source_token) join",
            "aio/middleware/src/editor_selector.cpp: purchase catalog (no vehicle path)",
        ],
    })
    if missing_rows:
        orphaned = [item["source_vehicle_id"] for item in missing_rows
                    if item["has_availability_records"]]
        blocking.append({
            "code": "SOURCE_VEHICLES_WITHOUT_LOADER_ROW",
            "fatal": False,
            "detail": (
                "the pack emits no loader row for these source vehicles. A row that carries a "
                "real availability record still has no runtime carrier, so its purchase record "
                "can be produced but never reaches the host; a row with an empty block is the "
                "native unrestricted/placeholder row and carries no purchase decision to lose"),
            "source_vehicle_ids": [item["source_vehicle_id"] for item in missing_rows],
            "with_availability_records": orphaned,
            "without_availability_records": [
                item["source_vehicle_id"] for item in missing_rows
                if not item["has_availability_records"]],
        })

    return {
        "schema": SCHEMA,
        "source_title": source_document.get("title") or "CMBS",
        "axis": "vehicle",
        "context": {"month": month, "year": year},
        "evidence": EVIDENCE,
        "rows": rows,
        "summary": summary,
        "disagreements": disagreements,
        "missing_loader_rows": missing_rows,
        "blocking": blocking,
        "not_claimed": NOT_CLAIMED,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Produce and check CMBS per-vehicle purchase records")
    parser.add_argument("--pack-data-dir", type=Path, required=True,
                        help="a pack's data/ directory (source_vehicle_records_stage2.json + "
                             "vehicles.json + the emitted *_row.bin files)")
    parser.add_argument("--month", type=int, default=0,
                        help="purchase context month handed to the availability rule (default 0)")
    parser.add_argument("--year", type=int, default=1,
                        help="purchase context year handed to the availability rule (default 1)")
    parser.add_argument("--out", type=Path,
                        help="write the document here instead of stdout")
    parser.add_argument("--check", action="store_true",
                        help="exit non-zero when a row disagrees with its emitted block or with "
                             "the host-capped verdict")
    args = parser.parse_args(argv)

    try:
        document = build(pack_data_dir=args.pack_data_dir,
                         month=args.month, year=args.year)
    except PurchaseRecordError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    text = json.dumps(document, indent=2, ensure_ascii=False)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)

    summary = document["summary"]
    print(
        f"vehicle purchase records: {summary['source_vehicle_rows']} source rows, "
        f"{summary['emitted_loader_rows']} emitted, "
        f"{summary['offered_at_context']} offered at {document['context']['month']}/"
        f"{document['context']['year']}, "
        f"{summary['host_block_agrees']}/{summary['host_block_checked']} emitted blocks agree, "
        f"{summary['disagreements']} disagreement(s)",
        file=sys.stderr)

    if args.check and summary["disagreements"]:
        for item in document["disagreements"]:
            print(f"disagreement: {item}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
