#!/usr/bin/env python3
"""Build the loop-FX merged-table document the middleware installs.

A converted vehicle row addresses a loop-FX record through two title-local
dwords: source ``vehicle+0x024C`` (mode 0) / ``+0x0250`` (mode 1) become host
``row+0x174`` / ``row+0x178``.  The records themselves are a separate
0x3C-stride table, so a pack that ships only converted vehicle rows still plays
the host title's own record definitions.

Proven consumer layout (host image, verified instruction by instruction):

* ``FUN_007874F0`` @0x0078761B ``MOVSS XMM0,[EAX*4+0x00B2CE5C]`` with
  ``EAX = index*0x3C``  ->  record ``+0x00`` as f32 (squared-distance compare).
* ``FUN_00786E70`` reads the same array around row 0: ``0x00786F56``
  ``LEA EDX,[ECX+0x00B2CE2C]`` (row0 - 0x30), ``0x00787085`` ``[ESI+0x00B2CE54]``
  (row0 - 8), ``0x00786FDC`` ``[ESI+0x00B2CE58]`` (row0 - 4), ``0x00786FFC``
  ``[ESI+0x00B2CE5C]`` (row0), ``0x00786FB2``/``0x00786FC3`` the bytes at
  row0 + 4 / + 5.

A full decoded-instruction pass over .text finds exactly those seven absolute
displacements and no other reference to the array or its neighbours, so no
row-count compare limits a private index.

Source layout (CMBS 0x00B7D4AC, same 0x3C stride): the consumed f32 is at
record ``+0x00`` and the NUL-terminated name at ``+0x0C``.

Contract of this document:

* ``prefix_rows``: the host name-bearing rows 0..24, read from the host PE
  image, one ``row_hex`` each, never rewritten (row 24 is ``flames``).
* ``appended_rows``: a CMBS record whose consumed ``+0x00`` differs from the
  host record the converter selects for the same name, copied at the full 0x3C
  stride.  Only the consumed field decides; the record's own ordinal and the
  unconsumed tail are not comparison inputs and never force a duplicate.
* ``vehicle_bindings``: for every packed vehicle, the host index already in its
  packed row and the private index the loader must write instead.

The one case an export must not lose: CMBS tank move loops name their source
record ``flames`` (index 14, f32 300.0).  The result is an append, not a
host-record reuse, because the host has its own unrelated ``flames`` row (index
24, f32 260.0) and the captured consumer at 0x0078761B feeds the f32 straight
into a squared-distance compare.  Only the four CMBS tank vehicles
(M1A2 SEP, M1A2 SEP (APS), BM Oplot, BM Oplot (APS)) point at it; every other
vehicle's host index already names a host record with the source's value.

Nothing here is a runtime observation: both tables are read from the shipped PE
images at fixed VAs.

Usage:
    python aio/tools/build_vehicle_fx_union_rows.py \
        --out mods/cmbs_runtime/data/vehicle_fx_union_rows.json \
        --vehicles mods/cmbs_runtime/data/vehicles.json \
        --host-exe "CM Shock Force 2.exe" \
        --source-exe "<path to cmbs_unpacked.exe>"
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "aio" / "tools"))

from vehicle_row_crosswalk import (  # noqa: E402
    FX_RECORD_HOST_COUNT,
    FX_RECORD_NAME_OFF,
    FX_RECORD_SOURCE_COUNT,
    FX_RECORD_STRIDE,
    FX_RECORD_TABLE_HOST,
    FX_RECORD_TABLE_SOURCE,
    Image,
)

SCHEMA = "aio.cmx2.vehicle-fx-union-rows.v1"

# The only component with a captured consumer: record +0x00 as f32.  The
# remaining dwords are copied with the record but never compared.
CONSUMED_OFFSET = 0x00
CONSUMED_WIDTH = 4
# Source records are 0x3C with the name at +0x0C (cross-title key only).
SOURCE_NAME_OFFSET = FX_RECORD_NAME_OFF
HOST_DWORDS = (0x04, 0x08)
PACKED_ROW_SIZE = 0x24F8
FX_IDLE_OFFSET = 0x174
FX_MOVE_OFFSET = 0x178


def _host_name(record: bytes) -> bytes | None:
    head, terminator, _rest = record[FX_RECORD_NAME_OFF:].partition(b"\x00")
    return head if terminator else None


def _source_name(record: bytes) -> bytes | None:
    head, terminator, _rest = record[SOURCE_NAME_OFFSET:].partition(b"\x00")
    return head if terminator else None


def _f32(record: bytes) -> float:
    return struct.unpack_from("<f", record, CONSUMED_OFFSET)[0]


def _host_rows(image: Image) -> list[dict[str, Any]]:
    rows = []
    for index in range(FX_RECORD_HOST_COUNT):
        va = FX_RECORD_TABLE_HOST + index * FX_RECORD_STRIDE
        raw = image.read(va, FX_RECORD_STRIDE)
        name = _host_name(raw)
        if name is None:
            raise ValueError(
                f"host loop-FX row {index} at 0x{va:08X} has no NUL-terminated name; "
                f"the table layout is not the one this builder was written against")
        rows.append({"index": index, "va": va, "raw": raw, "name": name})
    return rows


def _source_rows(image: Image) -> list[dict[str, Any]]:
    rows = []
    for index in range(FX_RECORD_SOURCE_COUNT):
        va = FX_RECORD_TABLE_SOURCE + index * FX_RECORD_STRIDE
        raw = image.read(va, FX_RECORD_STRIDE)
        rows.append({"index": index, "va": va, "raw": raw, "name": _source_name(raw)})
    return rows


def _vehicles(path: Path) -> dict[int, dict[str, Any]]:
    root = json.loads(path.read_text(encoding="utf-8"))
    entries = root["vehicles"] if isinstance(root, dict) else root
    out: dict[int, dict[str, Any]] = {}
    for item in entries:
        source_id = item["source_vehicle_id"]
        if source_id in out:
            raise ValueError(f"vehicle {source_id} appears twice in {path}")
        row_path = path.parent / item["runtime_row_file"]
        raw = row_path.read_bytes()
        if len(raw) != PACKED_ROW_SIZE:
            raise ValueError(
                f"packed row {row_path} is {len(raw)} bytes, not 0x{PACKED_ROW_SIZE:X}")
        out[source_id] = {
            "name": item.get("name") or item.get("display_name"),
            "packed_idle": struct.unpack_from("<I", raw, FX_IDLE_OFFSET)[0],
            "packed_move": struct.unpack_from("<I", raw, FX_MOVE_OFFSET)[0],
        }
    return out


def build(host: Image, source: Image, vehicles: dict[int, dict[str, Any]]) -> dict[str, Any]:
    host_rows = _host_rows(host)
    source_rows = _source_rows(source)

    host_by_name: dict[bytes, dict[str, Any]] = {}
    for row in host_rows:
        if row["name"] in host_by_name:
            raise ValueError(
                f"host loop-FX name {row['name']!r} appears at indices "
                f"{host_by_name[row['name']]['index']} and {row['index']}; it is not a key")
        host_by_name[row["name"]] = row

    appended: list[dict[str, Any]] = []
    appended_by_host: dict[int, dict[str, Any]] = {}
    private_base = len(host_rows)
    for row in source_rows:
        if row["name"] is None:
            continue
        host_row = host_by_name.get(row["name"])
        if host_row is None:
            continue
        if host_row["raw"][CONSUMED_OFFSET:CONSUMED_OFFSET + CONSUMED_WIDTH] == \
                row["raw"][CONSUMED_OFFSET:CONSUMED_OFFSET + CONSUMED_WIDTH]:
            continue
        entry = {
            "private_index": private_base + len(appended),
            "source_index": row["index"],
            "source_va": f"0x{row['va']:08X}",
            "host_index_replaced": host_row["index"],
            "name": row["name"].decode("ascii"),
            "source_f32": _f32(row["raw"]),
            "host_f32": _f32(host_row["raw"]),
            "row_hex": row["raw"].hex(),
            "sha256": hashlib.sha256(row["raw"]).hexdigest(),
        }
        appended.append(entry)
        appended_by_host[host_row["index"]] = entry

    bindings = []
    repointed = 0
    for source_id in sorted(vehicles):
        vehicle = vehicles[source_id]
        fields = {}
        for field, stored in (("fx_loop_idle_index", vehicle["packed_idle"]),
                              ("fx_loop_move_index", vehicle["packed_move"])):
            if not 0 <= stored < len(host_rows):
                raise ValueError(
                    f"vehicle {source_id} {field} stores host index {stored}, outside "
                    f"the {len(host_rows)}-row host table")
            replacement = appended_by_host.get(stored)
            if replacement is not None:
                fields[field] = {"host_index": stored,
                                 "private_index": replacement["private_index"],
                                 "route": "appended_record"}
                repointed += 1
            else:
                fields[field] = {"host_index": stored, "private_index": stored,
                                 "route": "host_record"}
        bindings.append({"source_vehicle_id": source_id,
                         "source_title": vehicle.get("source_title") or "CMBS",
                         "name": vehicle["name"], "fields": fields})

    loader_bindings = []
    for binding in bindings:
        loader_bindings.append({
            "source_title": binding["source_title"],
            "source_vehicle_id": binding["source_vehicle_id"],
            "fx_loop_idle_index": binding["fields"]["fx_loop_idle_index"]["private_index"],
            "fx_loop_move_index": binding["fields"]["fx_loop_move_index"]["private_index"],
        })

    return {
        "schema": SCHEMA,
        # Loader-facing fields: PakLoader::LoadVehicleFxUnionRows reads exactly
        # these four members. ``rows`` is the allocation in row order (host prefix
        # then appended), so the loader never derives one from the other.
        "host_row_count": len(host_rows),
        "rows": [row["raw"].hex() for row in host_rows] +
                [entry["row_hex"] for entry in appended],
        "vehicle_bindings": loader_bindings,
        "description": (
            "Loop-FX record array as one allocation: host rows 0..24 copied "
            "byte-for-byte from the host image, then each CMBS record whose consumed "
            "f32 differs from its same-named host record, copied at the full 0x3C "
            "stride. Only the CMBS `flames` record (300.0) is appended, because the "
            "host `flames` row at index 24 holds 260.0 and the consumer at 0x0078761B "
            "compares that f32. The loader writes every packed vehicle's private_index "
            "into row+0x174/+0x178; the installer relocates the array as a unit by "
            "retargeting seven absolute displacements."),
        "host": {
            "table_va": f"0x{FX_RECORD_TABLE_HOST:08X}",
            "stride": FX_RECORD_STRIDE,
            "row_count": len(host_rows),
            "image_path": str(host.path),
            "image_sha256": hashlib.sha256(host.data).hexdigest(),
        },
        "source": {
            "table_va": f"0x{FX_RECORD_TABLE_SOURCE:08X}",
            "stride": FX_RECORD_STRIDE,
            "name_bearing_count": sum(1 for row in source_rows if row["name"] is not None),
            "image_path": str(source.path),
            "image_sha256": hashlib.sha256(source.data).hexdigest(),
        },
        "consumed_component": (
            "record +0x00 f32, read at FUN_007874F0 0x0078761B and FUN_00786E70 "
            "0x00786FFC; host dwords +0x04/+0x08 are copied, never compared"),
        "provenance": {
            "prefix_rows": [
                {"index": row["index"], "name": row["name"].decode("ascii"),
                 "va": f"0x{row['va']:08X}", "sha256": hashlib.sha256(row["raw"]).hexdigest()}
                for row in host_rows
            ],
            "appended_rows": appended,
            "vehicle_bindings": bindings,
        },
        "summary": {
            "prefix_rows": len(host_rows),
            "appended_rows": len(appended),
            "vehicles": len(bindings),
            "repointed_fields": repointed,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--vehicles", type=Path, required=True)
    parser.add_argument("--host-exe", type=Path, required=True)
    parser.add_argument("--source-exe", type=Path, required=True)
    args = parser.parse_args()

    document = build(Image(args.host_exe), Image(args.source_exe), _vehicles(args.vehicles))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"out": str(args.out), **document["summary"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
