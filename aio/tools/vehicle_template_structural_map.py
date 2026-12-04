#!/usr/bin/env python3
"""Resolve CMBS vehicle rows that wave-25 graded NONE to a host-template index
only when the host row is structurally equivalent on the operands the one
verified consumer of a row's own ``+0x000`` actually reads.

Why this exists
---------------
``vehicle_row_crosswalk.py`` writes a pre-install value into row ``+0x000``
where evidence gives one; the merged-table installer overwrites it with the
union row, so this value never gates a row.  Wave 25 graded 34 CMBS vehicles
NONE because it compared *vehicles* (name, chassis, crew semantics).  That grade
is a statement about the vehicle family, not about the engine structure a
converted row needs.  This tool is the surviving evidence: it answers which
existing host row would be equivalent, with a native fact:

    host FUN_00765080 @0x007658AE   IMUL EAX, dword ptr [EDI], 0x24F8
    host FUN_00765080 @0x007658B6   ADD  EAX, 0x00C63790        ; = table + 0x180
    host FUN_00765080 @0x007658C0   MOV  ECX, dword ptr [EAX]   ; category[i].class_key
    host FUN_00765080 @0x007658C7   CMP  byte ptr [EAX+0x4], 0  ; class_subkey, only under class==2
    host FUN_00765080 @0x00765907   CMP  EDX, 0xE / JL 0x7658C0 ; 14 records

``[EDI]`` is the passed row's ``+0x000`` and ``0x00C63790`` is the category
block (``0x00C63610 + 0x180``) of the *static* row named by that index, while
the per-record init scalar at ``+0x01C`` is read from the passed row itself
(``0x007658E3  MOVSS XMM0,[EDI+EAX*4+0x19C]``).  So a row whose ``+0x000``
names no static row loses the category classification; a row whose ``+0x000``
names a row with a different class/subkey walk silently borrows that row's
classification.

The same function also walks the crew-seat array of the row it is called with,
and a pool candidate reaches it with the host-template id:

    host FUN_00765080 @0x00765160   IMUL EAX, EAX, 0x24F8        ; param_1 = row id
    host FUN_00765080 @0x00765178   ADD  EAX, 0x00C63610
    host FUN_00765080 @0x00765197   LEA  ESI, [EAX+0x566]        ; row+0x538 seat 0
    host FUN_00765080 @0x007651A0   CMP  dword ptr [ESI-0x2E],0  ; role_code
                                                          ... loop to 0x1F entries

Equivalence is therefore defined on both structures the named row supplies to
that one function:

    (class_key[0..13], class_subkey==0 on class==2 records,
     31 x 0x6E crew seats as (role_code, optic_code) up to the first zero role)

Two rows are interchangeable for the checked consumer when both tuples are
equal.  This is not a name, token, numeric-proximity or byte-similarity
comparison: only the fields the listed instructions read participate.

Outcome tiers (per source vehicle)
----------------------------------
``mapped``
    Exactly one host row is equal on both structures.  ``structural_host_template``
    is that row; the row conversion can write ``+0x000`` and the pack contract's
    ``host_template_vehicle_id`` bound ``[1,179]`` is satisfied.
``ambiguous``
    Several host rows are equal on both structures and nothing in the checked
    evidence distinguishes them.  No template is emitted - picking the
    lowest/nearest id would be an invented choice, not a mapping.
``no_equivalent``
    No single host row is equal on both structures.  Each entry records the
    per-structure candidate lists, so the missing structure is named.  The
    converted row still carries its own category block and seat array, and the
    merged table self-indexes payload rows - what is missing is a
    contract-valid host id, i.e. an explicitly declared private definition, not
    a host *mechanism*.

Usage:
    python -B aio/tools/vehicle_template_structural_map.py \
        --source-effective aio/db/derived/materialized_vehicles/cmbs_stage1.json \
        --host-exe "CM Shock Force 2.exe" \
        --grades aio/analysis/porting_wave25_vehicle_template_grades.json \
        --output aio/analysis/porting_wave25_vehicle_template_structural_map.json \
        --report aio/.tmp/vehicle-template-structural/report.json

    # additive write of ``structural_host_template`` into the grade document
    python -B aio/tools/vehicle_template_structural_map.py ... --update-grades

The tool never parses a PE by hand, never reads a capture, never runs the game,
and never writes outside ``--output``/``--report``/``--update-grades``.
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any

from vehicle_row_crosswalk import (
    DEFAULT_HOST_EXE,
    DEFAULT_SOURCE_EFFECTIVE,
    DEFAULT_TEMPLATE_GRADES,
    HOST_ROW_COUNT,
    HOST_ROW_SIZE,
    HOST_TABLE_BASE_VA,
    Image,
)

SCHEMA = "aio.vehicle_template_structural_map.v1"

# Category block geometry (verified: 14 x 0x44 in both images; the host block is
# read at 0x00C63610+0x180, the CMBS block at 0x00C4F020+0x258 and copied
# verbatim by vehicle_row_crosswalk._categories()).
CATEGORY_STRIDE = 0x44
CATEGORY_COUNT = 14
CATEGORY_HOST = 0x180
CATEGORY_SOURCE = 0x258
CATEGORY_CLASS_OFF = 0x00
CATEGORY_SUBKEY_OFF = 0x04
CATEGORY_INIT_SCALAR_OFF = 0x1C

# Crew seat array (price/availability path): 31 entries x 0x6E, role and optic
# dwords at +0x00/+0x04; host rows hold it at +0x538, the CMBS effective row at
# +0x610 (the same 0xD8 shift as every other row field).
SEAT_HOST = 0x538
SEAT_SOURCE = 0x610
SEAT_COUNT = 31
SEAT_STRIDE = 0x6E

# Weapon mount array and inventory lists, used only to decide whether a source
# record describes a vehicle at all.
MOUNT_HOST = 0x15EE
MOUNT_SOURCE = 0x16C6
MOUNT_COUNT = 20
MOUNT_STRIDE = 0x76
INVENTORY_SOURCE_A = 0x249C
INVENTORY_SOURCE_B = 0x2512
INVENTORY_SLOTS = 7

# The consumer that dereferences a row's own +0x000.
CONSUMER = {
    "function": "FUN_00765080",
    "instruction_sites": [
        "0x007658AE IMUL EAX,dword ptr [EDI],0x24F8",
        "0x007658B6 ADD EAX,0x00C63790",
        "0x007658C0 MOV ECX,dword ptr [EAX]",
        "0x007658C2 CMP ECX,0x2",
        "0x007658C7 CMP byte ptr [EAX+0x4],0x0",
        "0x00765907 CMP EDX,0xE (14 records)",
        "0x007658E3 MOVSS XMM0,dword ptr [EDI+EAX*4+0x19C] (init scalar from the passed row)",
    ],
    "reads": "category[i].class_key u32 @+0x00 and class_subkey byte @+0x04 of the row named by "
             "the passed row's +0x000, i over 14 records; the +0x01C init scalar comes from the "
             "passed row, never from the named row",
}

# Contract facts kept in the document so a consumer cannot read the emitted id
# as a runtime identity.
RUNTIME_NOTES = {
    "union_row_projection": (
        "native_table_rebase.cpp VehicleUnion spec sets write_row_index=true, so when the merged "
        "vehicle table is installed the middleware overwrites every appended payload row's +0x000 "
        "with its union row (180+i); HK-VEH-09 additionally remaps the id passed to FUN_00765080 "
        "when the row is inside the merged table. The emitted template id is therefore the "
        "static-path value, not a runtime identity, and the mapping claims no runtime effect."),
    "claim_scope": (
        "A structural mapping asserts only that the +0x000 dereference in FUN_00765080 selects a "
        "static row whose classification walk is equal to the converted row's own. It does not "
        "assert that the two vehicles are the same, that any other field is compatible, or that "
        "the row is runnable."),
    "pack_contract": (
        "pak_loader.cpp requires host_template_vehicle_id in [1,179] for an explicit runtime row "
        "and pool candidates bind by the same value; the grade document's host_template field is "
        "the pack-side source, so a structural mapping is recorded separately and never rewrites "
        "the wave-25 grade. pack_builder rejects a NONE grade before it looks at any template, so "
        "a structural mapping cannot admit a NONE vehicle into a pool."),
}


def category_block(row: bytes, base: int) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for index in range(CATEGORY_COUNT):
        off = base + index * CATEGORY_STRIDE
        out.append({
            "class_key": struct.unpack_from("<I", row, off + CATEGORY_CLASS_OFF)[0],
            "class_subkey": row[off + CATEGORY_SUBKEY_OFF],
            "init_scalar_raw": struct.unpack_from("<f", row, off + CATEGORY_INIT_SCALAR_OFF)[0],
        })
    return out


def walk_operands(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Return the tuple this consumer's branch chain actually tests."""
    classes = [record["class_key"] for record in records]
    subkey_zero = [record["class_subkey"] == 0 for record in records if record["class_key"] == 2]
    return {
        "class_keys": classes,
        "class2_subkey_is_zero": subkey_zero,
        "key": (tuple(classes), tuple(subkey_zero)),
    }


def seat_structure(row: bytes, base: int) -> tuple[tuple[int, int], ...]:
    """The crew-seat array the price/availability path reads from the named row.

    FUN_00765080 walks the seat array of the row it is called with (the id
    reaches ``0x00765160 IMUL EAX,EAX,0x24F8`` and ``0x00765197 LEA ESI,[EAX+0x566]``,
    i.e. row+0x538, stopping at the first zero role).  pool candidates pass the
    host-template id, so the named row's seat layout is what that path uses;
    role_code and optic_code are the two dwords of each 0x6E entry.
    """
    seats: list[tuple[int, int]] = []
    for index in range(SEAT_COUNT):
        offset = base + index * SEAT_STRIDE
        seats.append((struct.unpack_from("<I", row, offset)[0],
                      struct.unpack_from("<I", row, offset + 4)[0]))
    while seats and seats[-1] == (0, 0):
        seats.pop()
    return tuple(seats)


def load_source_rows(path: Path) -> dict[int, bytes]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if data.get("schema") != "cmx2-aio-cmbs-materialized-vehicles/v1":
        raise ValueError(f"{path}: unexpected schema {data.get('schema')!r}")
    rows: dict[int, bytes] = {}
    for record in data["rows"]:
        rows[int(record["id"])] = bytes.fromhex(record["effective_hex"])
    return rows


def load_grades(path: Path) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if data.get("schema") != "aio.vehicle_template_grades.v1":
        raise ValueError(f"{path}: unexpected schema {data.get('schema')!r}")
    return data


def build_map(source_rows: dict[int, bytes], host_rows: list[bytes],
              grades: dict[str, Any]) -> dict[str, Any]:
    # (docstring below documents the two statuses on the vehicle path)
    walk_index: dict[Any, list[int]] = {}
    seat_index: dict[Any, list[int]] = {}
    host_blocks: list[list[dict[str, Any]]] = []
    host_seats: list[tuple[tuple[int, int], ...]] = []
    for host_id, row in enumerate(host_rows):
        block = category_block(row, CATEGORY_HOST)
        host_blocks.append(block)
        host_seats.append(seat_structure(row, SEAT_HOST))
        walk_index.setdefault(walk_operands(block)["key"], []).append(host_id)
        seat_index.setdefault(host_seats[-1], []).append(host_id)

    entries: dict[str, Any] = {}
    for key, grade in grades["vehicles"].items():
        source_id = int(key)
        if grade.get("grade") != "NONE":
            continue
        if source_id not in source_rows:
            raise ValueError(f"grade document names source vehicle {source_id} that the "
                             "effective stage does not carry")
        row = source_rows[source_id]
        block = category_block(row, CATEGORY_SOURCE)
        ops = walk_operands(block)
        seats = seat_structure(row, SEAT_SOURCE)
        walk_candidates = walk_index.get(ops["key"], [])
        seat_candidates = seat_index.get(seats, [])
        both = [host_id for host_id in walk_candidates if host_id in set(seat_candidates)]
        if len(both) == 1:
            status = "mapped"
            template = both[0]
        elif both:
            status = "ambiguous"
            template = None
        else:
            status = "no_equivalent"
            template = None
        entry: dict[str, Any] = {
            "source_vehicle_id": source_id,
            "source_display_name": grade.get("source_display_name"),
            "wave25_grade": grade.get("grade"),
            "status": status,
            "structural_host_template": template,
            "host_template_claim": "checked_consumer_structure_equivalence_only",
            "host_row_token": (host_rows[template][0x2482:0x2482 + 48].split(b"\x00")[0]
                               .decode("ascii", "replace") if template is not None else None),
            "equivalent_host_templates": both,
            "walk_equivalent_host_templates": walk_candidates,
            "seat_equivalent_host_templates": seat_candidates,
            "equivalence_basis": "category_walk_and_crew_seat_structure",
            "source_class_keys": block,
            "source_seat_structure": [list(pair) for pair in seats],
            "host_category_block": host_blocks[template] if template is not None else None,
            "host_seat_structure": ([list(pair) for pair in host_seats[template]]
                                    if template is not None else None),
            "consumer": CONSUMER,
        }
        if status == "ambiguous":
            entry["blocked_reason"] = "host_template_structural_equivalence_ambiguous"
            entry["blocked_detail"] = (
                f"{len(both)} host rows are equal on both checked structures and nothing in the "
                "checked evidence separates them; no template is chosen")
        elif status == "no_equivalent":
            missing = []
            if not walk_candidates:
                missing.append("classification walk (category class_key/class_subkey)")
            if not seat_candidates:
                missing.append("crew seat layout (31 x 0x6E role/optic)")
            # Evidence only. +0x000 is installer-populated (InstallUnionTable
            # write_row_index writes prefix_rows+i) and the sole consumer,
            # FUN_00765080, indexes through an operand that the union install
            # retargets, so no host row has to stand in for this vehicle at
            # runtime. These labels describe why a pre-install index could not be
            # picked from the existing table; they are not blockers.
            if not seat_candidates:
                entry["no_index_reason"] = "no_host_row_matches_crew_layout"
                entry["no_index_detail"] = (
                    "no host vehicle row carries this crew-seat layout (31 x 0x6E role/optic "
                    "sequence compared element-wise), so the pre-install index cannot be picked "
                    "by crew structure; the row supplies its own seat array and the installer "
                    "rewrites +0x000 to the union row, so this is not a host capability gap")
            else:
                entry["no_index_reason"] = "no_single_host_row_holds_both_structures"
                entry["no_index_detail"] = (
                    "each checked structure exists in the host table, but no single host row holds "
                    "both, so no existing row can be named as the pre-install index")
            if missing:
                entry["missing_structures"] = missing
        entries[str(source_id)] = entry

    summary = {
        "none_rows": len(entries),
        "mapped": sum(1 for e in entries.values() if e["status"] == "mapped"),
        "ambiguous": sum(1 for e in entries.values() if e["status"] == "ambiguous"),
        "no_equivalent": sum(1 for e in entries.values() if e["status"] == "no_equivalent"),
        "no_host_row_matches_crew_layout": sum(
            1 for e in entries.values()
            if e.get("no_index_reason") == "no_host_row_matches_crew_layout"),
        "no_single_host_row_holds_both_structures": sum(
            1 for e in entries.values()
            if e.get("no_index_reason") == "no_single_host_row_holds_both_structures"),
    }
    return {
        "schema": SCHEMA,
        "grade_source": "aio/analysis/porting_wave25_vehicle_template_grades.json",
        "rule": ("map a NONE-graded source vehicle only when exactly one host row is equal on "
                 "both structures the checked consumer reads from the named row - the category "
                 "classification walk (class_key[0..13] plus class_subkey==0 on class==2 "
                 "records) and the 31-entry crew seat layout - and report an ambiguous "
                 "equivalence instead of resolving it by id order or name"),
        "consumer_evidence": CONSUMER,
        "runtime_notes": RUNTIME_NOTES,
        "summary": summary,
        "vehicles": entries,
    }


def update_grades(grades: dict[str, Any], document: dict[str, Any]) -> int:
    """Add the structural fields additively; wave-25 grades stay untouched."""
    changed = 0
    for key, entry in document["vehicles"].items():
        target = grades["vehicles"].get(key)
        if target is None:
            raise ValueError(f"grade document lost vehicle {key}")
        record = {
            "status": entry["status"],
            "structural_host_template": entry["structural_host_template"],
            "equivalent_host_templates": entry["equivalent_host_templates"],
            "equivalence_basis": entry["equivalence_basis"],
            "blocked_reason": entry.get("blocked_reason"),
            "evidence_ref": (
                "aio/analysis/porting_wave25_vehicle_template_structural_map.json#/vehicles/" + key),
        }
        if target.get("structural_template") != record:
            target["structural_template"] = record
            changed += 1
    grades.setdefault("structural_template_policy", {
        "document": "aio/analysis/porting_wave25_vehicle_template_structural_map.json",
        "scope": ("applies only to vehicles whose wave-25 grade is NONE; it supplies the host "
                  "template index a converted row's +0x000 needs, and never changes the grade"),
        "rule": ("one equivalent host row -> structural_host_template; several -> ambiguous; none "
                 "-> private definition required (contract-valid id absent, not a host mechanism)"),
    })
    return changed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-effective", type=Path, default=DEFAULT_SOURCE_EFFECTIVE)
    parser.add_argument("--host-exe", type=Path, default=DEFAULT_HOST_EXE)
    parser.add_argument("--grades", type=Path, default=DEFAULT_TEMPLATE_GRADES)
    parser.add_argument("--output", type=Path,
                        default=Path("aio/analysis/porting_wave25_vehicle_template_structural_map.json"))
    parser.add_argument("--report", type=Path,
                        default=Path("aio/.tmp/vehicle-template-structural/report.json"))
    parser.add_argument("--update-grades", action="store_true",
                        help="additively write structural_template into the grade document")
    args = parser.parse_args()

    source_rows = load_source_rows(args.source_effective)
    grades = load_grades(args.grades)
    if not args.host_exe.is_file():
        raise FileNotFoundError(args.host_exe)
    host = Image(args.host_exe)
    host_rows = [host.read(HOST_TABLE_BASE_VA + index * HOST_ROW_SIZE, HOST_ROW_SIZE)
                 for index in range(HOST_ROW_COUNT)]

    document = build_map(source_rows, host_rows, grades)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n",
                           encoding="utf-8")

    report = {
        "schema": SCHEMA + "/report",
        "output": str(args.output),
        "summary": document["summary"],
        "mapped": {key: entry["structural_host_template"]
                   for key, entry in document["vehicles"].items()
                   if entry["status"] == "mapped"},
        "ambiguous": {key: entry["equivalent_host_templates"]
                      for key, entry in document["vehicles"].items()
                      if entry["status"] == "ambiguous"},
        "no_equivalent": [key for key, entry in document["vehicles"].items()
                          if entry["status"] == "no_equivalent"],
    }
    if args.update_grades:
        report["grade_rows_updated"] = update_grades(grades, document)
        args.grades.write_text(json.dumps(grades, indent=2, ensure_ascii=False) + "\n",
                               encoding="utf-8")
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                           encoding="utf-8")
    print(json.dumps({"summary": report["summary"], "mapped": report["mapped"],
                      "output": str(args.output)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
