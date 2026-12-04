#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Convert the CMBS class-5 (vehicle smoke/loadout) pool rows a vehicle set demands.

The class-5 station descriptor's payload is the index of a 0x30-stride pool row
(``0x00B94C34`` CMBS / ``0x00B8F454`` CMSF2).  The captured consumers read the
pool row's ``+0x00`` as a Grenade row index (multiplied by ``0x2C`` and used
against the Grenade payload base), ``+0x04``/``+0x08`` as effect/rate scalars,
``+0x0C``/``+0x10`` as count factors, ``+0x14``/``+0x18`` as multiplier/duration,
``+0x1C`` as a gate byte, ``+0x20``/``+0x24`` as spread values and ``+0x28`` as a
sound-definition index.  A host native row is not reusable when its consumer
signature differs (desc 67/68/71/73 are the proven gaps), so those rows are
private.  The source ``+0x28`` is title-local: this producer resolves it by the
NUL-terminated definition name in the per-title 0x54-byte sound table
(``0x00D47AE4`` CMBS / ``0x00E24E24`` CMSF2) and writes the HOST id; zero is the
legal no-sound sentinel (the packet wrapper returns before constructing
anything).  An id with no unique host definition refuses the row.

This producer reads the source PE directly (no Ghidra bridge, no pack, no
runtime) and emits two real documents:

``grenade_class5_pool_rows.json`` -- schema ``aio.cmx2.grenade-class5-pool.v1``,
the pack artifact ``GrenadeClass5PoolUnion`` registers: one 0x2C row per demanded
source pool index with ``+0x00`` replaced by ``0x48000000|source_grenade_id``,
``+0x28`` replaced by the host sound-definition id resolved through the host
0x54-byte sound table by definition name, and every other consumer field copied
bit-for-bit, plus the class-5 station descriptor bindings
(``0x4E000000|pool_index`` payload tag -> assigned union row).  Each row carries
its ``sound_identity`` block (status, source/host ids, definition name, both
consumer sites); the runtime module refuses a row whose bytes disagree.

``grenade_class5_demand.json`` -- schema ``aio.grenade_asset_demand.v1``-compatible
demand for exactly the Grenade rows the pool rows name, so
``materialize_cmbs_grenade_assets.py``/``convert_cmbs_grenade_runtime_rows.py``
export those projectile identities (ids 5..9 here) instead of only the D38
slots' 1..4.

``--demand-only`` writes that demand document alone from the real descriptors and
the raw pool rows: no host image, no conversion.  Its ``class5_sound_references``
names the raw ``+0x28`` of every unique pool index (zero included), so a sound
export can be scoped before any pool row exists.

``--sound-private-identity`` switches ``+0x28`` to the same run's private
definition id (``0x800 + source index``); the host table is then not read and a
nonzero source id the export does not cover blocks the row.

Nothing is allocated into the host image here: the union pool row, the Grenade
union row and the private station descriptor index are all assigned by the
runtime modules.  The document's ``union_pool_row`` is the deterministic
preview (native 20 + sorted index) both sides recompute.

Usage::

    python -B aio/tools/convert_cmbs_grenade_class5_pool.py \
      --source-exe "<path to cmbs_unpacked.exe>" \
      --catalog aio/db/derived/equipment/cmbs_grenades.json \
      --output-dir aio/.tmp/<run>/grenade-class5
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

TOOLS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS_DIR))

import station_payload_domain as domain  # noqa: E402
from parser_cmbs import MiniPE  # noqa: E402

AIO_ROOT = Path(__file__).resolve().parents[1]
GAME_ROOT = AIO_ROOT.parent
DEFAULT_CATALOG = AIO_ROOT / "db/derived/equipment/cmbs_grenades.json"
DEFAULT_HOST_EXE = GAME_ROOT / "CM Shock Force 2.exe"

POOL_SCHEMA = "aio.cmx2.grenade-class5-pool.v1"
DEMAND_SCHEMA = "aio.grenade_asset_demand.v1"
POOL_FILENAME = "grenade_class5_pool_rows.json"
DEMAND_FILENAME = "grenade_class5_demand.json"

# Source geometry (verified in analysis/porting_wave25_station_desc_crosswalk.md
# and tools/source_station_records.py).
VEHICLE_BASE_VA = 0x00C4F020
VEHICLE_STRIDE = 0x26A8
STATION_LIST_OFFSET = 0x16C6
STATION_ENTRY_STRIDE = 0x76
STATION_SLOT_LIMIT = 20
DESCRIPTOR_PHYSICAL_TABLE_VA = 0x00B94E40
DESCRIPTOR_STRIDE = 0x1C
DESCRIPTOR_ROW_COUNT = 79
CLASS5 = 5


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _u32(raw: bytes, offset: int) -> int:
    return int.from_bytes(raw[offset:offset + 4], "little")


def _read_descriptor(pe: MiniPE, descriptor_id: int) -> bytes:
    row = pe.read_bytes_at_va(
        DESCRIPTOR_PHYSICAL_TABLE_VA + descriptor_id * DESCRIPTOR_STRIDE,
        DESCRIPTOR_STRIDE)
    if len(row) != DESCRIPTOR_STRIDE:
        raise ValueError(f"source descriptor {descriptor_id} is {len(row)} bytes")
    if _u32(row, 0) != descriptor_id:
        raise ValueError(
            f"source descriptor row at id {descriptor_id} carries "
            f"{_u32(row, 0)}; the id-first extent does not hold")
    return row


class _PeImage:
    """Expose ``read(va, size)`` over parser_cmbs.MiniPE for the domain module.

    ``station_payload_domain`` reads through ``image.read``; MiniPE names the same
    file-backed operation ``read_bytes_at_va``.  This is the one adapter so the
    converter reads the live PE bytes, not a document.
    """

    def __init__(self, pe: MiniPE) -> None:
        self._pe = pe

    def read(self, va: int, size: int) -> bytes:
        return self._pe.read_bytes_at_va(va, size)


def _referenced_descriptors(pe: MiniPE, vehicle_ids: list[int]) -> dict[int, set[int]]:
    """Map source descriptor id -> vehicle ids whose station list names it.

    The native active-station query stops at the first zero slot, exactly like
    ``source_station_records``; the same walk is used here so the pool demand is
    the real one and not a catalog census.
    """
    result: dict[int, set[int]] = {}
    for vehicle_id in vehicle_ids:
        raw = pe.read_bytes_at_va(
            VEHICLE_BASE_VA + vehicle_id * VEHICLE_STRIDE,
            STATION_LIST_OFFSET + STATION_ENTRY_STRIDE * STATION_SLOT_LIMIT)
        if len(raw) < STATION_LIST_OFFSET + 4:
            raise ValueError(f"source vehicle {vehicle_id} is short")
        for slot in range(STATION_SLOT_LIMIT):
            offset = STATION_LIST_OFFSET + slot * STATION_ENTRY_STRIDE
            descriptor_id = _u32(raw, offset)
            if descriptor_id == 0:
                break
            result.setdefault(descriptor_id, set()).add(vehicle_id)
    return result


def build(source_exe: Path, catalog_path: Path, output_dir: Path,
          vehicle_ids: list[int] | None = None,
          host_exe: Path | None = None,
          private_sound_authority: dict[int, dict[str, Any]] | None = None
          ) -> dict[str, Any]:
    """Convert the demanded class-5 pool rows.

    ``vehicle_ids is None`` means the whole supplied title (ids 0..88);
    ``[]`` is an explicit empty scope and reads no vehicle row at all, so an
    empty ``--vehicles`` is never the same request as omitting it.

    ``private_sound_authority`` is this run's parsed private sound export.  When
    it is given, every nonzero pool ``+0x28`` must be covered by it and the row
    carries that private definition id; the host sound table is then not read.
    Without it the standalone native name resolution is unchanged.
    """
    catalog = json.loads(catalog_path.read_text(encoding="utf-8-sig"))
    if catalog.get("schema") != "aio.grenade_catalog.v1" or catalog.get(
            "source_title") != "CMBS":
        raise ValueError("expected the captured CMBS Grenade catalog")
    catalog_rows = {int(row["source_id"]): row for row in catalog["rows"]}
    pe = MiniPE(str(source_exe))
    host_path = Path(host_exe) if host_exe is not None else DEFAULT_HOST_EXE
    host_image = None
    host_sha256 = None
    if private_sound_authority is None:
        if not host_path.is_file():
            raise ValueError(
                f"host executable {host_path} is required to resolve the class-5 "
                f"pool sound-definition ids by name")
        host_image = _PeImage(MiniPE(str(host_path)))
        # The hash is evidence for the native screen only.  An authority-driven
        # run reads no host row, so it neither hashes nor probes the binary and
        # reports the field as null.
        host_sha256 = _sha256_file(host_path)
    requested_vehicles = list(range(89)) if vehicle_ids is None else list(vehicle_ids)
    requests = _referenced_descriptors(pe, requested_vehicles)
    descriptor_rows: dict[int, bytes] = {}
    class5_descriptor_vehicles: dict[int, set[int]] = {}
    for descriptor_id in sorted(requests):
        if descriptor_id >= DESCRIPTOR_ROW_COUNT:
            continue
        raw = _read_descriptor(pe, descriptor_id)
        descriptor_rows[descriptor_id] = raw
        if _u32(raw, 4) == CLASS5:
            class5_descriptor_vehicles[descriptor_id] = requests[descriptor_id]
    image = _PeImage(pe)
    if not class5_descriptor_vehicles:
        document = domain.build_class5_pool_document(
            image, "CMBS", [], {}, host=host_image,
            private_sound_authority=private_sound_authority)
        document.update({
            "source_exe": str(source_exe),
            "source_exe_sha256": _sha256_file(source_exe),
            "host_exe": str(host_path),
            "host_exe_sha256": host_sha256,
            "vehicle_ids": requested_vehicles,
            "empty_demand": True,
        })
        _write_documents(document, output_dir, source_exe, catalog_path)
        return {
            "schema": POOL_SCHEMA,
            "status": "VALID_EMPTY_DEMAND",
            "class5_descriptor_ids": [],
            "pool_rows": 0,
            "demanded_source_grenade_ids": [],
            "output_dir": str(output_dir),
        }

    document = domain.build_class5_pool_document(
        image, "CMBS", sorted(class5_descriptor_vehicles), descriptor_rows,
        host=host_image, private_sound_authority=private_sound_authority)
    document.update({
        "source_exe": str(source_exe),
        "source_exe_sha256": _sha256_file(source_exe),
        "host_exe": str(host_path),
        "host_exe_sha256": host_sha256,
        "class5_descriptor_references": {
            str(descriptor_id): sorted(vehicle_ids_for)
            for descriptor_id, vehicle_ids_for in sorted(
                class5_descriptor_vehicles.items())},
        "empty_demand": False,
    })
    if not document["ok"]:
        raise ValueError(
            "class-5 pool conversion refused: "
            + "; ".join(document.get("refusal_reasons") or []))
    # Every named Grenade identity must exist in the captured catalog; the
    # producer never invents a row.
    missing = [value for value in document["demanded_source_grenade_ids"]
               if value not in catalog_rows]
    if missing:
        raise ValueError(
            "class-5 pool rows name Grenade ids absent from the captured catalog: "
            + ", ".join(str(value) for value in missing))
    for row in document["pool_rows"]:
        catalog_row = catalog_rows[row["source_grenade_id"]]
        row["source_grenade_name"] = catalog_row.get("name")
        row["source_grenade_save_key"] = int(catalog_row["save_key"]["value"])
        if int.from_bytes(bytes.fromhex(row["source_row_hex"])[0:4], "little") != \
                row["source_grenade_id"]:
            raise ValueError(
                f"pool row {row['source_pool_index']}: source +0x00 is not the "
                f"catalog Grenade id {row['source_grenade_id']}")
    _write_documents(document, output_dir, source_exe, catalog_path)
    sound_counts: dict[str, int] = {}
    for row in document["pool_rows"]:
        status = (row.get("sound_identity") or {}).get("status", "missing")
        sound_counts[status] = sound_counts.get(status, 0) + 1
    return {
        "schema": POOL_SCHEMA,
        "status": "CONVERTED",
        "class5_descriptor_ids": sorted(class5_descriptor_vehicles),
        "pool_rows": len(document["pool_rows"]),
        "descriptor_bindings": len(document["descriptor_bindings"]),
        "demanded_source_grenade_ids": document["demanded_source_grenade_ids"],
        "sound_identity_counts": sound_counts,
        "output_dir": str(output_dir),
    }


def _demand_document(document: dict[str, Any], source_exe: Path,
                     catalog_path: Path, catalog_rows: dict[int, Any]) -> dict[str, Any]:
    rows = []
    for source_id in document["demanded_source_grenade_ids"]:
        row = catalog_rows[source_id]
        pool_rows = [entry for entry in document["pool_rows"]
                     if entry["source_grenade_id"] == source_id]
        rows.append({
            "source_id": source_id,
            "source_name": row.get("name"),
            "source_save_key": int(row["save_key"]["value"]),
            "source_name_index": int(row["known_fields"]["name_index"]["value"]),
            "source_row_address": row.get("row_address"),
            "source_row_sha256": hashlib.sha256(
                bytes.fromhex(row["row_raw_hex"])).hexdigest(),
            "record_binding": {
                "mapping_status": (row.get("mapping_status")
                                   or "class5_pool_demand"),
                "host_id": None,
                "record_match_status": None,
                "class_dependency_kind": None,
                "host_record_status": "REQUIRES_HOST_ROW_ALLOCATION",
                "host_row_index": None,
                "host_save_key": None,
                "host_record_note": (
                    "named by a vehicle class-5 pool row; the runtime Grenade "
                    "union allocates the row this pool row points at"),
            },
            "asset_plan": None,
            "asset_status": "CLASS5_POOL_DEMAND",
            "asset_failure": None,
            "asset_binding_source": "convert_cmbs_grenade_class5_pool.py",
            "demand": {
                "request_count": len(pool_rows),
                "request_ids": [],
                "template_ids": [],
                "d38_ids": [],
                "slot_indices": [],
                "nominal_counts_i16": [],
                "class5_pool_indices": [entry["source_pool_index"]
                                        for entry in pool_rows],
                "class5_descriptor_ids": sorted({
                    binding["source_descriptor_id"]
                    for binding in document["descriptor_bindings"]
                    if binding["source_pool_index"] in
                    {entry["source_pool_index"] for entry in pool_rows}}),
            },
            "runtime_ready": False,
        })
    return {
        "schema": DEMAND_SCHEMA,
        "source_title": "CMBS",
        "target_host": "CMSF2",
        "producer": "convert_cmbs_grenade_class5_pool.py",
        "requirement_source": "vehicle class-5 smoke/loadout pool rows",
        "demand_state": "ACTIVE_DEMAND",
        "empty_demand_is_valid": True,
        "requested_source_ids": list(document["demanded_source_grenade_ids"]),
        "source_inputs": {
            "source_exe": str(source_exe),
            "source_exe_sha256": _sha256_file(source_exe),
            "catalog": str(catalog_path),
            "catalog_sha256": _sha256_file(catalog_path),
            "pool_document": POOL_FILENAME,
        },
        "host_identity_policy": {
            "status": "RUNTIME_ALLOCATION_OWNED_ELSEWHERE",
            "host_row_index": None,
            "host_save_key": None,
            "note": (
                "the runtime Grenade table union assigns row, 16-bit save key "
                "and Name index; a pool row only names the source identity"),
            "not_published": ["host_row_index", "host_save_key", "host_name_index",
                              "installable 0x2C row"],
        },
        "rows": rows,
        "scope": (
            "demand for the Grenade rows the converted class-5 pool rows point "
            "at; this document contains no asset bytes and no host identity"),
        "runtime_ready": False,
    }


def build_demand(source_exe: Path, catalog_path: Path, output_dir: Path,
                 vehicle_ids: list[int] | None = None) -> dict[str, Any]:
    """Write only this scope's class-5 Grenade and sound demand.

    No host image is read and no converted pool row is produced: the Grenade ids
    and the sound-definition ids come straight from the source descriptors and
    the raw pool rows they name (``+0x00`` and ``+0x28``).  The output is the
    existing ``aio.grenade_asset_demand.v1`` document, so the early material is
    available before any pool row exists, and ``class5_sound_references`` adds
    one entry per unique ``source_pool_index`` with the raw ``source_sound_id``
    (the legal zero sentinel is kept as 0).
    """
    catalog = json.loads(catalog_path.read_text(encoding="utf-8-sig"))
    if catalog.get("schema") != "aio.grenade_catalog.v1" or catalog.get(
            "source_title") != "CMBS":
        raise ValueError("expected the captured CMBS Grenade catalog")
    catalog_rows = {int(row["source_id"]): row for row in catalog["rows"]}
    pe = MiniPE(str(source_exe))
    requested_vehicles = list(range(89)) if vehicle_ids is None else list(vehicle_ids)
    requests = _referenced_descriptors(pe, requested_vehicles)
    descriptor_rows: dict[int, bytes] = {}
    class5_descriptor_ids: list[int] = []
    for descriptor_id in sorted(requests):
        if descriptor_id >= DESCRIPTOR_ROW_COUNT:
            continue
        raw = _read_descriptor(pe, descriptor_id)
        descriptor_rows[descriptor_id] = raw
        if _u32(raw, 4) == CLASS5:
            class5_descriptor_ids.append(descriptor_id)
    image = _PeImage(pe)
    candidates, reasons = domain.class5_pool_indices_from_descriptor_rows(
        class5_descriptor_ids, descriptor_rows)
    if reasons:
        raise ValueError("class-5 descriptor refused: " + "; ".join(reasons))
    references = domain.class5_pool_references(
        image, [pool_index for _, pool_index in candidates])
    unnamed = [entry["source_pool_index"] for entry in references
               if not entry["source_grenade_id"]]
    if unnamed:
        raise ValueError(
            "class-5 pool row +0x00 is zero for pool index(es) "
            + ", ".join(str(value) for value in unnamed)
            + ": the native sentinel names no projectile row")
    demanded = sorted({entry["source_grenade_id"] for entry in references})
    # The Grenade demand document reads catalog metadata per id, so an id the
    # captured catalog does not carry is refused with the same readable reason
    # the conversion pass gives instead of escaping as a KeyError.
    missing = [value for value in demanded if value not in catalog_rows]
    if missing:
        raise ValueError(
            "class-5 pool rows name Grenade ids absent from the captured catalog: "
            + ", ".join(str(value) for value in missing))
    demand = _demand_document({
        "pool_rows": [{"source_grenade_id": entry["source_grenade_id"],
                       "source_pool_index": entry["source_pool_index"]}
                      for entry in references],
        "demanded_source_grenade_ids": demanded,
        "descriptor_bindings": [{"source_descriptor_id": descriptor_id,
                                 "source_pool_index": pool_index}
                                for descriptor_id, pool_index in candidates],
    }, source_exe, catalog_path, catalog_rows)
    demand["class5_sound_references"] = [
        {"source_pool_index": entry["source_pool_index"],
         "source_sound_id": entry["source_sound_id"]}
        for entry in references]
    demand["source_inputs"]["pool_document"] = None
    demand["demand_only"] = True
    demand["scope"] = (
        "demand-only pass: the Grenade ids and the raw pool +0x28 sound ids this "
        "scope's class-5 descriptors name; no converted pool row, no host sound "
        "identity and no asset bytes are produced here")
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / DEMAND_FILENAME).write_text(
        json.dumps(demand, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {
        "schema": DEMAND_SCHEMA,
        "status": "DEMAND_ONLY",
        "class5_descriptor_ids": sorted(class5_descriptor_ids),
        "requested_source_ids": demand["requested_source_ids"],
        "class5_sound_references": demand["class5_sound_references"],
        "vehicle_ids": requested_vehicles,
        "empty_demand": not references,
        "demand_document": str(output_dir / DEMAND_FILENAME),
    }


def _write_documents(document: dict[str, Any], output_dir: Path, source_exe: Path,
                     catalog_path: Path) -> None:
    catalog = json.loads(catalog_path.read_text(encoding="utf-8-sig"))
    catalog_rows = {int(row["source_id"]): row for row in catalog["rows"]}
    demand = _demand_document(document, source_exe, catalog_path, catalog_rows)
    document = dict(document)
    document["demand_document"] = DEMAND_FILENAME
    document["demand_source_ids"] = demand["requested_source_ids"]
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / POOL_FILENAME).write_text(
        json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (output_dir / DEMAND_FILENAME).write_text(
        json.dumps(demand, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source-exe", type=Path, required=True,
                        help="CMBS executable (cmbs_unpacked.exe)")
    parser.add_argument("--host-exe", type=Path, default=DEFAULT_HOST_EXE,
                        help="CMSF2 executable whose sound-definition table the "
                             "pool +0x28 ids are converted into")
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG,
                        help="captured aio.grenade_catalog.v1 CMBS catalog")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--vehicles", default=None,
                        help="comma list or a..b range of source vehicle ids "
                             "(omitted: ids 0..88; an explicitly empty value is "
                             "an empty scope, not the whole title)")
    parser.add_argument("--demand-only", action="store_true",
                        help="write only grenade_class5_demand.json "
                             "(aio.grenade_asset_demand.v1): no host image, no "
                             "converted pool row, no asset bytes")
    parser.add_argument("--sound-private-identity", type=Path, default=None,
                        help="this run's aio.sound-private-identity.v1 export; every "
                             "nonzero pool +0x28 then carries that private definition "
                             "id and the host sound table is not read")
    args = parser.parse_args()

    vehicle_ids: list[int] | None = None
    if args.vehicles is not None:
        values: set[int] = set()
        for part in args.vehicles.split(","):
            part = part.strip()
            if not part:
                continue
            if ".." in part:
                start, end = part.split("..", 1)
                values.update(range(int(start), int(end) + 1))
            else:
                values.add(int(part))
        vehicle_ids = sorted(values)
    authority = None
    if args.sound_private_identity is not None:
        try:
            authority = domain.load_private_sound_authority(json.loads(
                args.sound_private_identity.read_text(encoding="utf-8-sig")))
        except (OSError, ValueError) as exc:
            print(json.dumps({"status": "REFUSED",
                              "reason": f"--sound-private-identity is not usable: {exc}"},
                             ensure_ascii=False), file=sys.stderr)
            return 2
    try:
        if args.demand_only:
            result = build_demand(args.source_exe, args.catalog,
                                  args.output_dir, vehicle_ids)
        else:
            result = build(args.source_exe, args.catalog, args.output_dir,
                           vehicle_ids, args.host_exe, authority)
    except (OSError, ValueError) as exc:
        print(json.dumps({"status": "REFUSED", "reason": str(exc)},
                         ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
