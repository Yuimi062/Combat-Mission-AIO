#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Identity-domain conversion for CMBS type_tag 7 / 11 units into CMSF2.

Scope
-----
This module owns the non-air support unit domain that the 168-root closure still
reports as ``UNIT_HOST_ROUTE_MISSING``:

* ``type_tag 7``  — minefield / obstacle rows
* ``type_tag 11`` — fortification / bunker rows
* ``type_tag 9``  — artillery/mortar rows (owned by the tag-9 producer)
* ``type_tag 10`` — air-support rows (owned by the air producer)

It produces, for every ``(type_tag, source_id)`` pair the selected closure
roots actually request (the same-run closure's typed ``needed_support_ids``,
never a historical report), a *host route* that names an existing native CMSF2
row, together with the instruction-level evidence that the source row and the
host row are the same record.  It never invents a row, never renumbers by
coincidence and never falls back to 0.

What was proven (all statements are instruction- and image-backed, see EVIDENCE)
-------------------------------------------------------------------------------
1. CMBS ``type_tag 7`` rows live at ``0x00B5E140`` with stride ``0x18``; the
   table has five slots (``id 0..4``) and is followed by eight bytes of padding
   before the ``type_tag 8`` table at ``0x00B5E1C0``.
   * ``FUN_00631980`` (Minefield constructor, call site ``0x00631B4B``) reads
     ``+0x00``, ``+0x04`` and ``+0x08`` and scales the first two.
   * ``FUN_0072D260`` case 7 (site ``0x0072D95C``, operand base ``0x00B5E14C``)
     reads ``+0x0C`` as the purchase cost.
   * ``+0x10``/``+0x14`` have no xref in either image.
2. CMSF2 ``type_tag 7`` rows live at ``0x00B21910`` with stride ``0x18``, the
   same five slots, the same eight bytes of padding and the ``type_tag 8``
   table at ``0x00B21990``.
   * ``FUN_0062a5f0`` (``Minefield`` constructor, sole caller
     ``FUN_007265d0`` case 7) reads ``0x00B21910``/``14``/``18``.
   * ``FUN_00724850`` case 7 (site ``0x00724F2E``, operand base ``0x00B2191C``)
     reads the purchase cost.
   * ``FUN_0062cb30`` (called with the child target id in ECX at
     ``0x0057C2CB``) resolves the display name from the ``Minefield Name``
     string section at index ``id - 1``.
   The two tables are **byte-identical for all five rows**, so the conversion is
   an identity route to the native CMSF2 row.
3. CMBS ``type_tag 11`` rows are **0x30-byte physical records at
   ``0x00B60090``** (``id 0..7``, block end ``0x00B60210``).  The captured
   consumers index a *field view* at ``0x00B60094`` because the compiler folded
   the ``+0x04`` Name field into the constant:
   * ``FUN_00685b70`` 0x00685B8F reads ``[id*0x30 + 0x00B60094]`` = physical
     ``+0x04``, the CMBS ``Name`` ordinal.
   * ``FUN_0072efb0`` case 11 0x0072F9E8 and ``FUN_0058cae0`` 0x0058D0B4 test
     ``(&DAT_00b600a4)[id*0x30]`` = physical ``+0x14``, a byte flag.
   * ``FUN_0072D260`` case 0xb 0x0072D95C loads ``[id*0x30 + 0x00B600BC]`` =
     physical ``+0x2C``, the purchase cost.
   Physical ``+0x00`` is the row ordinal 0..7 in both images and has no
   captured reader; the other record bytes are equally unread.
4. CMSF2 ``type_tag 11`` rows are **0x30-byte physical records at
   ``0x00B23920``** (same eight slots, block end ``0x00B23AA0``, where the
   ``worldbox sky`` table begins; ``FUN_00693420`` uses ``0x00B23AA0`` as that
   table's base).  ``FUN_0067df40`` 0x0067DF5F reads physical ``+0x04`` as a
   CMSF2 ``Name`` ordinal, ``FUN_007265d0`` case 0xb reads the ``+0x14`` byte
   and ``FUN_00724850`` case 0xb reads ``+0x2C``.
   Comparing the two full 0x180-byte blocks aligned at their physical bases
   shows **seven differing dwords, all at ``+0x04`` of rows 1..7** (the two
   titles' Name ordinals, which resolve to the same English text); every other
   byte is identical.  The earlier "slot 7 +0x2C" contradiction came from
   reading 0x30 bytes at the ``0x00B60094`` field view: its trailing dword is
   the next record's ``+0x00`` ordinal, and for row 7 it is the following
   ``.rdata`` block (``worl`` on the host).  That window is not used here.

Consequences for the pipeline
-----------------------------
* No native byte is changed, appended or relocated for these two types: every
  requested source id already exists natively with the identical payload.
* The only thing the host needs is the ``(type_tag, source_id)`` -> native row
  index route, which is what this module emits.
* A route is emitted only when every check below passes; otherwise the record
  carries an explicit blocker code and ``emittable`` stays false.

Inputs
------
``--root-closure`` is required: it is this run's own
``work/closure/root_closure.json``.  The requested pairs are its typed
``needed_support_ids`` (cross-checked against the ``source_targets`` of every
``kind == "support"`` need entry); no historical import report, no hand-written
list and no formation export is read.

Outputs
-------
``--out`` (default ``aio/.tmp/WholeImportFinish28-20261111/
fortification_minefield_identity.json``) holds schema
``aio.cmx2.fortification-minefield-identity.v2`` and contains, besides the
per-record evidence, a ``fortification_minefield_unit_records`` collection split
into ``minefield_unit_records`` (tag 7) and ``fortification_unit_records``
(tag 11), each entry in the route shape ``pack_builder.read_personnel_group_rows``
consumes.

Exit codes: 0 every requested record is proven and routable; 1 at least one
requested record has a blocker; 2 an input could not be read.

Nothing here writes to the analysed images, and no runtime state is claimed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from parser_cmbs import MiniPE  # noqa: E402  (generic PE32/PE32+ reader)
import source_support_records as support  # noqa: E402  (source-side extractor)


SCHEMA = "aio.cmx2.fortification-minefield-identity.v2"
COLLECTION = "fortification_minefield_unit_records"

SOURCE_TITLE = "CMBS"
HOST_TITLE = "CMSF2"
# The source exe's release label is not established (no binary version detection);
# only the host's own profile is a real target fact and is declared.
HOST_VERSION = "v2.13"

DEFAULT_SOURCE_EXE = r"cmbs_unpacked.exe"
DEFAULT_HOST_EXE = r"CM Shock Force 2.exe"
DEFAULT_SOURCE_NAMES = r"aio\db\dictionaries\cmbs_names.json"
DEFAULT_HOST_NAMES = r"aio\db\dictionaries\cmsf2_names.json"
DEFAULT_SOURCE_STRINGS = r"analysis\cmbs_strings.txt"
DEFAULT_HOST_STRINGS = r"analysis\cmsf2_strings.txt"
DEFAULT_OUT = (
    r"aio\.tmp\WholeImportFinish28-20261111"
    r"\fortification_minefield_identity.json")

# ---------------------------------------------------------------------------
# Table geometry.  Every base is the exact operand base of a captured consumer,
# so ``base + index * stride`` below is the native address calculation.
#
# type_tag 11 needs two coordinates because the captured consumers index a FIELD
# view, not the record: the compiler folded the +0x04 Name field into the base
# constant, so 0x00B60094 is the physical record base + 0x04.  Reading 0x30
# bytes from the field view would end one dword inside the following record and
# report its +0x00 row ordinal as an unexplained field.  The physical record is
# what this module reads and compares.
# ---------------------------------------------------------------------------

TAG7_SOURCE_BASE = 0x00B5E140
TAG7_SOURCE_STRIDE = 0x18
TAG7_SOURCE_ROWS = 5          # 0..4; tag-8 table follows at 0x00B5E1C0 (+8 pad)
TAG7_HOST_BASE = 0x00B21910
TAG7_HOST_STRIDE = 0x18
TAG7_HOST_ROWS = 5            # 0..4; tag-8 table follows at 0x00B21990 (+8 pad)
TAG7_SOURCE_TAG8_BASE = 0x00B5E1C0
TAG7_HOST_TAG8_BASE = 0x00B21990

TAG11_SOURCE_BASE = 0x00B60090
TAG11_SOURCE_STRIDE = 0x30
TAG11_SOURCE_ROWS = 8         # 0..7
TAG11_SOURCE_END = 0x00B60210 # first byte of the following static block
TAG11_SOURCE_FIELD_VIEW = 0x00B60094  # physical + 0x04 (Name field constant)
TAG11_HOST_BASE = 0x00B23920
TAG11_HOST_STRIDE = 0x30
TAG11_HOST_ROWS = 8           # 0..7
TAG11_HOST_END = 0x00B23AA0   # first byte of the "worldbox sky" table
TAG11_HOST_FIELD_VIEW = 0x00B23924  # physical + 0x04 (Name field constant)
TAG11_HOST_NEXT_BLOCK_PREFIX = b"worldbox sky"

# Row offsets consumed by a captured reader, per title.  The type_tag 11
# offsets are physical-record offsets; the consumers' operand constants
# (0x00B60094 / 0x00B600A4 / 0x00B600BC) are the +0x04 / +0x14 / +0x2C fields.
# Anything else is reported as unread, never as decoded.
TAG7_SOURCE_READ_OFFSETS = (0x00, 0x04, 0x08, 0x0C)
TAG7_HOST_READ_OFFSETS = (0x00, 0x04, 0x08, 0x0C)
TAG11_SOURCE_READ_OFFSETS = (0x04, 0x14, 0x2C)
TAG11_HOST_READ_OFFSETS = (0x04, 0x14, 0x2C)
TAG11_NAME_ORDINAL_OFFSET = 0x04
TAG11_SPAWN_FLAG_OFFSET = 0x14
TAG11_PURCHASE_VALUE_OFFSET = 0x2C

TAG7_DISPLAY = "minefield_name_section"      # indexed by id - 1
TAG11_DISPLAY = "name_section"               # indexed by the +0x04 Name ordinal

# Instruction sites.  Every string was read from the live IDB in this pass.
EVIDENCE: Dict[str, Any] = {
    "programs": {
        "source": {"path": DEFAULT_SOURCE_EXE, "title": SOURCE_TITLE,
                   "program_label": "/cmbs_unpacked.exe"},
        "host": {"path": DEFAULT_HOST_EXE, "title": HOST_TITLE,
                 "version": HOST_VERSION,
                 "program_label": "/CM Shock Force 2.exe"},
    },
    "source": {
        "tag7_row_geometry": {
            "base_va": "0x00B5E140", "stride": TAG7_SOURCE_STRIDE,
            "slots": TAG7_SOURCE_ROWS,
            "next_table_va": "0x00B5E1C0",
            "next_table": "type_tag 8 (0x14 stride)",
            "evidence": [
                "FUN_00631980 0x00631B4B DATA xref to 0x00B5E140; the same "
                "function loads +0x04/+0x08 at 0x00631BC0/0x00631BD2",
                "FUN_0072D260 case 7 0x0072D938/0x0072D93B operand base "
                "0x00B5E14C (= 0x00B5E140 + 0x0C)",
                "FUN_0072D260 case 8 0x0072D94A operand base 0x00B5E1C0 "
                "bounds the tag-7 table to 0x00B5E1B8",
            ],
        },
        "tag7_consumers": {
            "spawn": {"function": "FUN_00631980", "site": "0x00631B4B",
                      "reads": ["+0x00", "+0x04", "+0x08"],
                      "site_detail": [
                          "0x00631B5C/0x00631BC0 convert the +0x00/+0x04 dwords "
                          "to float and multiply by a random factor",
                          "0x00631BD2 loads +0x08 and stores it unchanged into "
                          "consumer +0xC8",
                      ],
                      "semantics": ("+0x00 and +0x04 are the two scaled field "
                                    "extents; +0x08 is copied unchanged. The "
                                    "stored consumer fields are not named by any "
                                    "captured code")},
            "purchase_cost": {"function": "FUN_0072D260", "case": 7,
                              "site": "0x0072D95C", "reads": ["+0x0C"]},
            "display_name": {"function": None, "note": (
                "no source-side minefield-name builder was captured; the row "
                "carries no name field and the display name is resolved from the "
                "Minefield Name section, which is textually identical in both "
                "titles")},
        },
        "tag11_row_geometry": {
            "base_va": "0x00B60094", "stride": TAG11_SOURCE_STRIDE,
            "slots": TAG11_SOURCE_ROWS,
            "evidence": [
                "FUN_00685B70 0x00685B8F DATA xref to 0x00B60094; the function "
                "reads *(uint*)(0x00B60094 + id*0x30) as a Name ordinal",
                "FUN_0072EFB0 case 11 reads (&DAT_00b600a4)[id*0x30] = record "
                "+0x10",
                "FUN_0072D260 case 0xb 0x0072D95C operand base 0x00B600BC = "
                "record +0x28",
            ],
        },
        "tag11_consumers": {
            "display_name": {"function": "FUN_00685b70", "site": "0x00685B8F",
                             "key": "name", "reads": ["+0x00"]},
            "spawn": {"function": "FUN_0072efb0", "case": 11,
                      "site": "0x0072EFB0 case 11",
                      "reads": ["+0x10 (byte)"],
                      "note": ("a non-zero byte randomises object fields 0x2e/"
                               "0x2f from the caller value; a zero byte takes "
                               "the deterministic branch")},
            "purchase_cost": {"function": "FUN_0072D260", "case": 0xB,
                              "site": "0x0072D95C", "reads": ["+0x28"]},
        },
    },
    "host": {
        "tag7_row_geometry": {
            "base_va": "0x00B21910", "stride": TAG7_HOST_STRIDE,
            "slots": TAG7_HOST_ROWS,
            "next_table_va": "0x00B21990",
            "next_table": "type_tag 8 (0x14 stride)",
            "evidence": [
                "FUN_0062A5F0 loads 0x00B21910/0x00B21914/0x00B21918 by "
                "id*0x18 (sole caller FUN_007265D0 case 7)",
                "FUN_00724850 case 7 0x00724F2E operand base 0x00B2191C "
                "(= 0x00B21910 + 0x0C)",
                "FUN_00724850 case 8 0x00724F3D operand base 0x00B21990 bounds "
                "the tag-7 table to 0x00B21988",
                "get_xrefs_to 0x00B21920 and 0x00B21924 return no reference",
            ],
        },
        "tag7_consumers": {
            "spawn": {"function": "FUN_0062a5f0", "site": "FUN_007265D0 case 7",
                      "wrapper": "FUN_007265d0", "reads": ["+0x00", "+0x04",
                                                          "+0x08"],
                      "site_detail": [
                          "0x007265D0 case 7 allocates 0x1b8 and calls "
                          "FUN_0062a5f0(id, ...)",
                          "FUN_0062a5f0 multiplies +0x00/+0x04 by a random "
                          "factor in [0.7,1.3) and copies +0x08 unchanged",
                      ]},
            "purchase_cost": {"function": "FUN_00724850", "case": 7,
                              "site": "0x00724F2E", "reads": ["+0x0C"]},
            "display_name": {"function": "FUN_0062cb30",
                             "call_site": "0x0057C2CB",
                             "reads": ["Minefield Name section index id-1"],
                             "site_detail": [
                                 "0x0057C2C0 MOV ECX,[EDI+0xC] loads the child "
                                 "target id, 0x0057C2CB calls FUN_0062cb30",
                                 "FUN_0062cb30 computes (id-1) and indexes the "
                                 "'minefield name' string section",
                             ]},
        },
        "tag11_row_geometry": {
            "base_va": "0x00B23924", "stride": TAG11_HOST_STRIDE,
            "slots": TAG11_HOST_ROWS,
            "evidence": [
                "FUN_0067DF40 0x0067DF5F MOV EBX,dword ptr [EAX + 0xb23924] "
                "with EAX = id*0x30",
                "FUN_007265D0 case 0xb reads (&DAT_00b23934)[id*0x30] = record "
                "+0x10",
                "FUN_00724850 case 0xb 0x00724F4F operand base 0x00B2394C = "
                "record +0x28",
                "rows 0..7 are followed by the 'worldbox sky' block at "
                "0x00B23AA0, which overlaps slot 7 +0x2C",
            ],
            "boundary": ("slot 7 +0x2C is shared with the following .rdata block "
                         "and is read by no captured consumer; every consumed "
                         "field of slot 7 (+0x00/+0x10/+0x28) lies inside "
                         "the record"),
        },
        "tag11_consumers": {
            "display_name": {"function": "FUN_0067df40", "call_site":
                             "0x0057C304", "site": "0x0067DF5F",
                             "key": "name", "reads": ["+0x00"]},
            "spawn": {"function": "FUN_007265d0", "case": 0xB,
                      "wrapper": "FUN_007265d0",
                      "site": "0x007265D0 case 0xb",
                      "reads": ["+0x10 (byte)"],
                      "site_detail": [
                          "case 0xb allocates 0xddc, writes the id to object "
                          "+0x90 and reads the +0x10 flag of the row",
                      ]},
            "setup_placement_flag": {
                "function": "FUN_00586d90", "site": "0x00587364",
                "reads": ["+0x10 (byte)"],
                "site_detail": [
                    "the scenario-setup pass indexes (&DAT_00b23934)[id*0x30] "
                    "with the placement record's +0xa8 fortification id",
                    "a zero byte calls FUN_005afe10(); a non-zero byte computes "
                    "the elevation as (id_record_+0xbc * 0x10 + +0xb8) + 0.01 "
                    "and stores it to object +0x94",
                ]},
            "overlapping_block": {
                "va": "0x00B23AA0",
                "evidence": [
                    "FUN_00693420 (sky/worldbox constructor) uses 0x00B23AA0 as "
                    "the base of the 0x44-stride sky-name table: "
                    "pcVar2 = \"worldbox sky\" + ((int)param_1[5]*0x10 + "
                    "(int)param_1[5])*4",
                    "get_xrefs_to 0x00B23AA0 = {0x0069398D, 0x006939A0} in "
                    "FUN_00693420, not a tag-11 consumer",
                ],
                "consequence": ("host tag-11 slot 7 is 0x2C bytes long in the "
                                "image: its +0x2C dword is the first dword of the "
                                "sky-name table and cannot be a tag-11 field"),
            },
            "purchase_cost": {"function": "FUN_00724850", "case": 0xB,
                              "site": "0x00724F4F", "reads": ["+0x28"],
                              "site_detail": [
                                  "CVTDQ2PS converts the dword as a signed "
                                  "integer to float before the case value is "
                                  "assigned",
                              ]},
        },
    },
    "identity": {
        "tag7": ("the five source rows and the five host rows are byte-identical "
                 "over 0x78 bytes, both tables are followed by eight bytes of "
                 "padding and the type_tag 8 table, and both titles bind the "
                 "same ids to the same echelon-0 formation names "
                 "(Antipersonnel Mines 1, Antivehicle Mines 2, Mixed Mines 3, "
                 "host-only IED Mine 4)"),
        "tag11": ("the two eight-slot tables are dword-identical except +0x00, "
                  "which holds each title's own Name ordinal; both ordinals "
                  "resolve to the same English text through "
                  "db/dictionaries/cmbs_names.json and "
                  "db/dictionaries/cmsf2_names.json"),
    },
}


# ---------------------------------------------------------------------------
# Small readers
# ---------------------------------------------------------------------------

def _read(pe: MiniPE, va: int, size: int) -> bytes:
    raw = pe.read_bytes_at_va(va, size)
    if len(raw) != size:
        raise ValueError(
            f"read at VA 0x{va:08X} returned {len(raw)} bytes, expected {size}")
    return raw


def _u32(raw: bytes, off: int) -> int:
    return struct.unpack_from("<I", raw, off)[0]


def _i32(raw: bytes, off: int) -> int:
    return struct.unpack_from("<i", raw, off)[0]


def _f32(raw: bytes, off: int) -> float:
    return struct.unpack_from("<f", raw, off)[0]


def _hex(raw: bytes) -> str:
    return raw.hex()


def _sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _parse_string_sections(path: Path) -> Dict[str, List[str]]:
    """Splits a CMX2 strings.txt into ``{section: [english entries]}``.

    The file is Latin-1 (the header says so) and uses a bare header line
    followed by ``<E>``/``<G>``/... language lines; a section's entries are its
    ``<E>`` lines in file order.
    """
    text = path.read_bytes().decode("cp1252", errors="replace")
    sections: Dict[str, List[str]] = {}
    current: Optional[str] = None
    for line in text.split("\n"):
        line = line.rstrip("\r")
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("/*") or stripped.startswith("*") \
                or stripped.startswith("//"):
            continue
        if line.startswith("\t"):
            continue
        if stripped.startswith("<"):
            if current is not None and stripped.startswith("<E>"):
                sections[current].append(stripped[3:])
            continue
        current = stripped
        sections.setdefault(current, [])
    return sections


def _load_names(path: Path) -> Dict[int, str]:
    rows = json.loads(path.read_text(encoding="utf-8"))
    return {row["source_index"]: row.get("text") or "" for row in rows}


def _needed_pairs_from_closure(
        closure: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Reads this run's typed tag-7/11 needs from its own root closure.

    The closure publishes ``needed_support_ids`` (one entry per reached typed
    ``(type_tag, id)`` pair) and the same pairs again under every
    ``kind == "support"`` need's ``source_targets``.  Both are read: the union is
    the real reach, and a disagreement is reported instead of being hidden.  An
    id reached as tag 7 and tag 11 is two different native rows.
    """
    declared: List[Tuple[int, int]] = []
    for entry in closure.get("needed_support_ids") or []:
        if not isinstance(entry, dict):
            continue
        tag = entry.get("type_tag")
        sid = entry.get("id")
        if isinstance(tag, int) and not isinstance(tag, bool) and tag in (7, 11) \
                and isinstance(sid, int) and not isinstance(sid, bool) and sid > 0:
            declared.append((int(tag), int(sid)))
    targeted: List[Tuple[int, int]] = []
    for need in closure.get("needs") or []:
        if not isinstance(need, dict) or need.get("kind") != "support":
            continue
        for target in need.get("source_targets") or []:
            if not isinstance(target, dict):
                continue
            tag = target.get("type_tag")
            sid = target.get("target_id")
            if isinstance(tag, int) and not isinstance(tag, bool) and tag in (7, 11) \
                    and isinstance(sid, int) and not isinstance(sid, bool) and sid > 0:
                targeted.append((int(tag), int(sid)))
    declared_set = set(declared)
    targeted_set = set(targeted)
    report = {
        "source": "same_run_root_closure",
        "declared_needed_support_ids": [
            {"type_tag": tag, "source_id": sid} for tag, sid in sorted(declared_set)],
        "reached_by_support_needs": [
            {"type_tag": tag, "source_id": sid} for tag, sid in sorted(targeted_set)],
        "only_in_needed_support_ids": [
            {"type_tag": tag, "source_id": sid}
            for tag, sid in sorted(declared_set - targeted_set)],
        "only_in_support_need_targets": [
            {"type_tag": tag, "source_id": sid}
            for tag, sid in sorted(targeted_set - declared_set)],
        "agreement": declared_set == targeted_set,
    }
    pairs = [{"type_tag": tag, "source_id": sid}
             for tag, sid in sorted(declared_set | targeted_set)]
    return pairs, report


def _owners_by_pair(
        closure: Dict[str, Any]) -> Dict[Tuple[int, int], List[Dict[str, Any]]]:
    """Maps (type_tag, source_id) -> the need targets that reference it.

    Every owner comes from this run's own closure ``source_targets``; no
    formation export is read and no owner is inferred.
    """
    owners: Dict[Tuple[int, int], List[Dict[str, Any]]] = {}
    for need in closure.get("needs") or []:
        if not isinstance(need, dict) or need.get("kind") != "support":
            continue
        for target in need.get("source_targets") or []:
            if not isinstance(target, dict):
                continue
            tag = target.get("type_tag")
            sid = target.get("target_id")
            if not (isinstance(tag, int) and not isinstance(tag, bool)
                    and tag in (7, 11)
                    and isinstance(sid, int) and not isinstance(sid, bool)
                    and sid > 0):
                continue
            owner = {
                "root_formation_id": target.get("root_formation_id"),
                "owner_formation_id": target.get("owner_formation_id"),
                "slot_index": target.get("slot_index"),
                "via": target.get("via") or "support_need_target",
            }
            if isinstance(target.get("count"), int):
                owner["count"] = int(target["count"])
            bucket = owners.setdefault((int(tag), int(sid)), [])
            if owner not in bucket:
                bucket.append(owner)
    for bucket in owners.values():
        bucket.sort(key=lambda item: (
            item.get("root_formation_id") or 0,
            item.get("owner_formation_id") or 0,
            item.get("slot_index") if isinstance(item.get("slot_index"), int) else -1,
            str(item.get("via"))))
    return owners


# ---------------------------------------------------------------------------
# Row models
# ---------------------------------------------------------------------------

def _tag7_fields(raw: bytes) -> Dict[str, Any]:
    return {
        "0x00": {"value": _i32(raw, 0x00), "kind": "i32",
                 "consumed_as": "scaled field extent A"},
        "0x04": {"value": _i32(raw, 0x04), "kind": "i32",
                 "consumed_as": "scaled field extent B"},
        "0x08": {"value": _i32(raw, 0x08), "kind": "i32",
                 "consumed_as": "copied unchanged"},
        "0x0C": {"value": _i32(raw, 0x0C), "kind": "i32",
                 "consumed_as": "purchase cost"},
        "0x10": {"value": _u32(raw, 0x10), "kind": "u32",
                 "consumed_as": "unread (no xref in either image)"},
        "0x14": {"value": _u32(raw, 0x14), "kind": "u32",
                 "consumed_as": "unread (no xref in either image)"},
    }


def _tag11_fields(raw: bytes) -> Dict[str, Any]:
    """Physical-record fields of a CMSF2 tag-11 row (0x30 bytes).

    The captured consumers index the +0x04 field view, so the operand
    constants 0x00B60094 / 0x00B600A4 / 0x00B600BC are the +0x04 / +0x14 /
    +0x2C fields of this record.  Everything else is unread; +0x00 holds the
    row ordinal in both images but has no captured reader, so no role is
    claimed for it.
    """
    return {
        "0x00": {"value": _u32(raw, 0x00), "kind": "u32",
                 "consumed_as": "unread row ordinal (equals the row index in "
                                "both images); semantics UNKNOWN"},
        "0x04": {"value": _u32(raw, 0x04), "kind": "u32",
                 "consumed_as": "title-local Name ordinal"},
        "0x08": {"value": _u32(raw, 0x08), "kind": "u32",
                 "consumed_as": "unread (no xref); semantics UNKNOWN"},
        "0x0C": {"value": _u32(raw, 0x0C), "kind": "u32",
                 "consumed_as": "unread (no xref); semantics UNKNOWN"},
        "0x10": {"value": _u32(raw, 0x10), "kind": "u32",
                 "consumed_as": "unread (no xref); semantics UNKNOWN"},
        "0x14": {"value": raw[0x14], "kind": "u8",
                 "consumed_as": "spawn/setup branch flag byte"},
        "0x18": {"value": _f32(raw, 0x18), "kind": "f32",
                 "consumed_as": "unread (no xref); semantics UNKNOWN"},
        "0x1C": {"value": _i32(raw, 0x1C), "kind": "i32",
                 "consumed_as": "unread (no xref); semantics UNKNOWN"},
        "0x20": {"value": _i32(raw, 0x20), "kind": "i32",
                 "consumed_as": "unread (no xref); semantics UNKNOWN"},
        "0x24": {"value": _i32(raw, 0x24), "kind": "i32",
                 "consumed_as": "unread (no xref); semantics UNKNOWN"},
        "0x28": {"value": _i32(raw, 0x28), "kind": "i32",
                 "consumed_as": "unread (no xref); semantics UNKNOWN"},
        "0x2C": {"value": _i32(raw, 0x2C), "kind": "i32",
                 "consumed_as": "purchase cost"},
    }


def _source_record(ctx: Dict[str, Any], entity_type: str,
                   source_id: int) -> Optional[Dict[str, Any]]:
    """Returns the extractor record for one source row, if it emitted one."""
    return ctx["source_records"].get((entity_type, source_id))


def _row_states(source: bytes, host: bytes,
                exclude: Iterable[int] = ()) -> Dict[str, Any]:
    """Compares two rows dword by dword and reports the differing offsets.

    ``exclude`` names row offsets that are proven *outside* the record (shared
    with a following static object); they are reported separately instead of
    being folded into the payload comparison.
    """
    if len(source) != len(host):
        return {"comparable": False, "reason": "row lengths differ"}
    skip = set(exclude)
    equal: List[str] = []
    differ: List[str] = []
    outside: List[str] = []
    for off in range(0, len(source), 4):
        hexoff = f"0x{off:02X}"
        if off in skip:
            outside.append(hexoff)
            continue
        if source[off:off + 4] == host[off:off + 4]:
            equal.append(hexoff)
        else:
            differ.append({
                "offset": hexoff,
                "source": _u32(source, off),
                "host": _u32(host, off),
            })
    return {"comparable": True, "equal_offsets": equal,
            "differing_offsets": differ,
            "outside_record_offsets": outside}


# ---------------------------------------------------------------------------
# Record construction
# ---------------------------------------------------------------------------

def _record_tag7(ctx: Dict[str, Any], source_id: int,
                 owners: List[Dict[str, Any]]) -> Dict[str, Any]:
    blockers: List[Dict[str, str]] = []
    if source_id >= TAG7_SOURCE_ROWS:
        blockers.append({
            "code": "SOURCE_TAG7_ROW_OUT_OF_TABLE",
            "reason": (f"type_tag 7 source {source_id} is outside the five-slot "
                       f"table at 0x{TAG7_SOURCE_BASE:08X} (stride 0x18); the "
                       "type_tag 8 table starts at "
                       f"0x{TAG7_SOURCE_TAG8_BASE:08X}")})
    if source_id >= TAG7_HOST_ROWS:
        blockers.append({
            "code": "HOST_TAG7_ROW_OUT_OF_TABLE",
            "reason": (f"type_tag 7 host row {source_id} is outside the five-slot "
                       f"table at 0x{TAG7_HOST_BASE:08X} (stride 0x18); the "
                       "type_tag 8 table starts at "
                       f"0x{TAG7_HOST_TAG8_BASE:08X}")})
    if blockers:
        return _blocked_record(7, source_id, "tag7_minefield_row", blockers,
                               owners)

    extractor = _source_record(ctx, "support_type_tag_7_row", source_id)
    if extractor is None:
        return _blocked_record(7, source_id, "tag7_minefield_row", [{
            "code": "SOURCE_TAG7_ROW_NOT_EMITTED",
            "reason": ("the source extractor emitted no tag-7 row for this id "
                       "(row not file-backed in the CMBS image)")}], owners)
    srow_full = _read(ctx["source_pe"],
                      TAG7_SOURCE_BASE + source_id * TAG7_SOURCE_STRIDE,
                      TAG7_SOURCE_STRIDE)
    srow_win = bytes.fromhex(extractor["raw_bytes"])
    hrow = _read(ctx["host_pe"], TAG7_HOST_BASE + source_id * TAG7_HOST_STRIDE,
                 TAG7_HOST_STRIDE)
    if srow_full[:len(srow_win)] != srow_win:
        return _blocked_record(7, source_id, "tag7_minefield_row", [{
            "code": "EXTRACTOR_WINDOW_MISMATCH",
            "reason": ("the extractor window and the direct read of the same row "
                       "disagree")}], owners)
    # Consumed-window comparison (the extractor's own 0x10 window) plus a
    # full-stride comparison that also covers the unread +0x10/+0x14 tail.
    states = _row_states(srow_win, hrow[:len(srow_win)])
    full_states = _row_states(srow_full, hrow)
    srow = srow_full

    names = ctx["source_minefield_names"]
    hnames = ctx["host_minefield_names"]
    name_index = source_id - 1
    source_name = names[name_index] if 0 <= name_index < len(names) else None
    host_name = hnames[name_index] if 0 <= name_index < len(hnames) else None
    name_ok = source_name is not None and source_name == host_name

    # Offline replay of the host consumers against the real host bytes.
    host_cost = _i32(hrow, 0x0C)
    source_cost = _i32(srow, 0x0C)
    host_spawn = (_i32(hrow, 0x00), _i32(hrow, 0x04), _i32(hrow, 0x08))
    source_spawn = (_i32(srow, 0x00), _i32(srow, 0x04), _i32(srow, 0x08))

    if not states["comparable"]:
        blockers.append({"code": "ROW_LENGTH_MISMATCH",
                         "reason": states.get("reason", "row lengths differ")})
    elif states["differing_offsets"]:
        blockers.append({
            "code": "TAG7_ROW_PAYLOAD_MISMATCH",
            "reason": ("source and host tag-7 rows differ at "
                       + ", ".join(d["offset"] for d in states["differing_offsets"])
                       + "; the identity route would not reproduce the source "
                         "values")})
    if host_cost != source_cost:
        blockers.append({
            "code": "TAG7_PURCHASE_COST_MISMATCH",
            "reason": (f"source cost {source_cost} != host cost {host_cost} at "
                       "+0x0C")})
    if host_spawn != source_spawn:
        blockers.append({
            "code": "TAG7_SPAWN_FIELD_MISMATCH",
            "reason": (f"source spawn fields {source_spawn} != host "
                       f"{host_spawn} at +0x00/+0x04/+0x08")})
    if not name_ok:
        blockers.append({
            "code": "TAG7_DISPLAY_NAME_MISMATCH",
            "reason": (f"Minefield Name entry {name_index} is {source_name!r} in "
                       f"CMBS and {host_name!r} in CMSF2")})

    record = {
        "type_tag": 7,
        "kind": "tag7_minefield_row",
        "source_id": source_id,
        "source_title": SOURCE_TITLE,
        "target_title": HOST_TITLE,
        "identity_domain": "CMBS_type_tag_7_index",
        "target_identity_domain": "host_native_minefield_table_row",
        "host_target_slot": source_id,
        "planned_host_target_slot": source_id,
        "emittable": not blockers,
        "installable": not blockers,
        "appends_host_row": False,
        "native_row_preserved": True,
        "row_ref": (f"host:0x{TAG7_HOST_BASE + source_id * TAG7_HOST_STRIDE:08X}"),
        "source_row": {
            "va": f"0x{TAG7_SOURCE_BASE + source_id * TAG7_SOURCE_STRIDE:08X}",
            "raw_hex": _hex(srow),
            "fields": _tag7_fields(srow),
        },
        "host_row": {
            "va": f"0x{TAG7_HOST_BASE + source_id * TAG7_HOST_STRIDE:08X}",
            "raw_hex": _hex(hrow),
            "fields": _tag7_fields(hrow),
        },
        "identity_evidence": {
            "row_comparison": states,
            "full_stride_comparison": full_states,
            "payload_identical": not (states.get("differing_offsets")
                                      or full_states.get("differing_offsets")),
            "extractor_fields": extractor.get("decoded_fields"),
            "extractor_unknown_spans": extractor.get("unknown_spans"),
            "display_name": {
                "section": "Minefield Name",
                "index": name_index,
                "source_text": source_name,
                "host_text": host_name,
                "equal": name_ok,
            },
            "purchase_cost": {"source": source_cost, "host": host_cost,
                              "equal": source_cost == host_cost},
            "spawn_fields": {"source": list(source_spawn),
                             "host": list(host_spawn),
                             "equal": host_spawn == source_spawn},
        },
        "host_consumers": [
            {"role": "purchase_cost", "function": "FUN_00724850", "case": 7,
             "site": "0x00724F2E", "value": host_cost},
            {"role": "spawn", "function": "FUN_0062a5f0",
             "wrapper": "FUN_007265d0 case 7",
             "fields": {"+0x00": host_spawn[0], "+0x04": host_spawn[1],
                        "+0x08": host_spawn[2]}},
            {"role": "display_name", "function": "FUN_0062cb30",
             "call_site": "0x0057C2CB", "resolved_text": host_name},
        ],
        "source_consumers": [
            {"role": "purchase_cost", "function": "FUN_0072D260", "case": 7,
             "site": "0x0072D95C", "value": source_cost},
            {"role": "spawn", "function": "FUN_00631980",
             "wrapper": "FUN_0072EFB0 case 7",
             "fields": {"+0x00": source_spawn[0], "+0x04": source_spawn[1],
                        "+0x08": source_spawn[2]}},
        ],
        "owners": owners,
        "unproven": [
            "+0x10/+0x14 have no xref in either image; their meaning and any "
            "consumer stay UNKNOWN",
            "the stored consumer fields +0xC0/+0xC4/+0xC8 of the Minefield "
            "object are not named by any captured code",
        ],
        "blockers": blockers,
    }
    return record


def _record_tag11(ctx: Dict[str, Any], source_id: int,
                  owners: List[Dict[str, Any]]) -> Dict[str, Any]:
    blockers: List[Dict[str, str]] = []
    if source_id >= TAG11_SOURCE_ROWS:
        blockers.append({
            "code": "SOURCE_TAG11_ROW_OUT_OF_TABLE",
            "reason": (f"type_tag 11 source {source_id} is outside the "
                       f"eight-record table at 0x{TAG11_SOURCE_BASE:08X} "
                       f"(stride 0x{TAG11_SOURCE_STRIDE:X}, end "
                       f"0x{TAG11_SOURCE_END:08X})")})
    if source_id >= TAG11_HOST_ROWS:
        blockers.append({
            "code": "HOST_TAG11_ROW_OUT_OF_TABLE",
            "reason": (f"type_tag 11 host row {source_id} is outside the "
                       f"eight-record table at 0x{TAG11_HOST_BASE:08X} "
                       f"(stride 0x{TAG11_HOST_STRIDE:X}, end "
                       f"0x{TAG11_HOST_END:08X})")})
    if blockers:
        return _blocked_record(11, source_id, "tag11_fortification_row",
                               blockers, owners)

    extractor = _source_record(ctx, "support_type_tag_11_row", source_id)
    if extractor is None:
        return _blocked_record(11, source_id, "tag11_fortification_row", [{
            "code": "SOURCE_TAG11_ROW_NOT_EMITTED",
            "reason": ("the source extractor emitted no tag-11 row for this id "
                       "(row not file-backed in the CMBS image)")}], owners)
    srow = bytes.fromhex(extractor["raw_bytes"])
    hrow = _read(ctx["host_pe"],
                 TAG11_HOST_BASE + source_id * TAG11_HOST_STRIDE,
                 TAG11_HOST_STRIDE)
    if len(srow) != TAG11_SOURCE_STRIDE or len(hrow) != TAG11_HOST_STRIDE:
        return _blocked_record(11, source_id, "tag11_fortification_row", [{
            "code": "TAG11_ROW_LENGTH_MISMATCH",
            "reason": (f"source record is {len(srow)} bytes and host record is "
                       f"{len(hrow)} bytes; both must be the full "
                       f"0x{TAG11_SOURCE_STRIDE:X}-byte physical record")}], owners)
    # Both windows are full physical records, so no byte of the following block
    # is compared.  The only permitted difference is the +0x04 Name ordinal.
    states = _row_states(srow, hrow)

    source_ordinal = _u32(srow, TAG11_NAME_ORDINAL_OFFSET)
    host_ordinal = _u32(hrow, TAG11_NAME_ORDINAL_OFFSET)
    source_name = ctx["source_names"].get(source_ordinal)
    host_name = ctx["host_names"].get(host_ordinal)
    name_ok = (source_name is not None and host_name is not None
               and source_name == host_name)

    host_cost = _i32(hrow, TAG11_PURCHASE_VALUE_OFFSET)
    source_cost = _i32(srow, TAG11_PURCHASE_VALUE_OFFSET)
    host_flag = hrow[TAG11_SPAWN_FLAG_OFFSET]
    source_flag = srow[TAG11_SPAWN_FLAG_OFFSET]
    source_ordinal_row = _u32(srow, 0x00)
    host_ordinal_row = _u32(hrow, 0x00)

    if source_ordinal_row != source_id or host_ordinal_row != source_id:
        blockers.append({
            "code": "TAG11_ROW_ORDINAL_MISMATCH",
            "reason": (f"source +0x00 is {source_ordinal_row} and host +0x00 is "
                       f"{host_ordinal_row} for requested row {source_id}; the "
                       "physical row identity would not align")})

    if not states["comparable"]:
        blockers.append({"code": "ROW_LENGTH_MISMATCH",
                         "reason": states.get("reason", "row lengths differ")})
    else:
        unexpected = [d for d in states["differing_offsets"]
                      if d["offset"] != f"0x{TAG11_NAME_ORDINAL_OFFSET:02X}"]
        if unexpected:
            blockers.append({
                "code": "TAG11_ROW_PAYLOAD_MISMATCH",
                "reason": ("source and host tag-11 physical records differ "
                           "outside the +0x04 Name ordinal at "
                           + ", ".join(d["offset"] for d in unexpected))})
    if host_cost != source_cost:
        blockers.append({
            "code": "TAG11_PURCHASE_COST_MISMATCH",
            "reason": (f"source cost {source_cost} != host cost {host_cost} at "
                       f"+0x{TAG11_PURCHASE_VALUE_OFFSET:02X}")})
    if host_flag != source_flag:
        blockers.append({
            "code": "TAG11_SPAWN_FLAG_MISMATCH",
            "reason": (f"source +0x{TAG11_SPAWN_FLAG_OFFSET:02X} byte "
                       f"{source_flag} != host {host_flag}")})
    if not name_ok:
        blockers.append({
            "code": "TAG11_DISPLAY_NAME_MISMATCH",
            "reason": (f"source Name ordinal {source_ordinal} -> "
                       f"{source_name!r} but host ordinal {host_ordinal} -> "
                       f"{host_name!r}")})

    row_diff_offsets = [d["offset"] for d in states.get("differing_offsets") or []]
    record = {
        "type_tag": 11,
        "kind": "tag11_fortification_row",
        "source_id": source_id,
        "source_title": SOURCE_TITLE,
        "target_title": HOST_TITLE,
        "identity_domain": "CMBS_type_tag_11_index",
        "target_identity_domain": "host_native_fortification_table_row",
        "host_target_slot": source_id,
        "planned_host_target_slot": source_id,
        "emittable": not blockers,
        "installable": not blockers,
        "appends_host_row": False,
        "native_row_preserved": True,
        "row_ref": (f"host:0x{TAG11_HOST_BASE + source_id * TAG11_HOST_STRIDE:08X}"),
        "row_coordinates": {
            "window_kind": "full_physical_record",
            "physical_stride_bytes": TAG11_HOST_STRIDE,
            "source_physical_va": (
                f"0x{TAG11_SOURCE_BASE + source_id * TAG11_SOURCE_STRIDE:08X}"),
            "host_physical_va": (
                f"0x{TAG11_HOST_BASE + source_id * TAG11_HOST_STRIDE:08X}"),
            "source_field_view_va": (
                f"0x{TAG11_SOURCE_FIELD_VIEW + source_id * TAG11_SOURCE_STRIDE:08X}"),
            "host_field_view_va": (
                f"0x{TAG11_HOST_FIELD_VIEW + source_id * TAG11_HOST_STRIDE:08X}"),
            "field_view_offset": TAG11_NAME_ORDINAL_OFFSET,
        },
        "source_row": {
            "va": f"0x{TAG11_SOURCE_BASE + source_id * TAG11_SOURCE_STRIDE:08X}",
            "raw_hex": _hex(srow),
            "fields": _tag11_fields(srow),
        },
        "host_row": {
            "va": f"0x{TAG11_HOST_BASE + source_id * TAG11_HOST_STRIDE:08X}",
            "raw_hex": _hex(hrow),
            "fields": _tag11_fields(hrow),
        },
        "identity_evidence": {
            "row_comparison": states,
            "differing_offsets_are_name_ordinal_only": (
                row_diff_offsets == [f"0x{TAG11_NAME_ORDINAL_OFFSET:02X}"]
                or not row_diff_offsets),
            "row_ordinal": {"source": source_ordinal_row,
                            "host": host_ordinal_row,
                            "requested": source_id,
                            "equal": source_ordinal_row == host_ordinal_row
                                     == source_id,
                            "consumer": ("no captured reader addresses +0x00; "
                                         "the value is an observed row ordinal, "
                                         "not a decoded field")},
            "block_comparison": ctx["tag11_block_comparison"],
            "extractor_fields": extractor.get("decoded_fields"),
            "extractor_unknown_spans": extractor.get("unknown_spans"),
            "display_name": {
                "section": "Name",
                "source_ordinal": source_ordinal,
                "source_text": source_name,
                "host_ordinal": host_ordinal,
                "host_text": host_name,
                "equal": name_ok,
                "ordinal_retarget_required": source_ordinal != host_ordinal,
                "ordinal_retarget_performed": False,
                "ordinal_retarget_reason": (
                    "the host row already carries the host ordinal for the same "
                    "text, so nothing is rewritten"),
            },
            "purchase_cost": {"source": source_cost, "host": host_cost,
                              "equal": source_cost == host_cost},
            "spawn_flag": {"source": source_flag, "host": host_flag,
                           "equal": host_flag == source_flag},
        },
        "host_consumers": [
            {"role": "purchase_cost", "function": "FUN_00724850", "case": "0xB",
             "site": "0x00724F4F", "value": host_cost},
            {"role": "spawn", "function": "FUN_007265d0", "case": "0xB",
             "field": f"+0x{TAG11_SPAWN_FLAG_OFFSET:02X}", "value": host_flag},
            {"role": "setup_flag", "function": "FUN_00586d90",
             "site": "0x00587364",
             "field": f"+0x{TAG11_SPAWN_FLAG_OFFSET:02X}", "value": host_flag},
            {"role": "display_name", "function": "FUN_0067df40",
             "call_site": "0x0057C304", "ordinal": host_ordinal,
             "resolved_text": host_name},
        ],
        "source_consumers": [
            {"role": "purchase_cost", "function": "FUN_0072D260", "case": "0xB",
             "site": "0x0072D95C", "value": source_cost},
            {"role": "spawn", "function": "FUN_0072efb0", "case": 11,
             "site": "0x0072F9E8",
             "field": f"+0x{TAG11_SPAWN_FLAG_OFFSET:02X}", "value": source_flag},
            {"role": "setup_flag", "function": "FUN_0058cae0",
             "site": "0x0058D0B4",
             "field": f"+0x{TAG11_SPAWN_FLAG_OFFSET:02X}", "value": source_flag},
            {"role": "display_name", "function": "FUN_00685b70",
             "site": "0x00685B8F", "ordinal": source_ordinal,
             "resolved_text": source_name},
        ],
        "owners": owners,
        "unproven": [
            "physical +0x00 (row ordinal), +0x08/+0x0C/+0x10, +0x15..+0x1B, "
            "+0x1D..+0x2B have no captured reader in either image; their "
            "equality is proven byte-for-byte but their meaning stays UNKNOWN",
            "no runtime World state was created; the proof is the static "
            "physical-record comparison plus an offline replay of the captured "
            "consumers' read coordinates",
        ],
        "blockers": blockers,
    }
    return record


def _blocked_record(type_tag: int, source_id: int, kind: str,
                    blockers: List[Dict[str, str]],
                    owners: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "type_tag": type_tag,
        "kind": kind,
        "source_id": source_id,
        "source_title": SOURCE_TITLE,
        "target_title": HOST_TITLE,
        "identity_domain": (f"CMBS_type_tag_{type_tag}_index"),
        "target_identity_domain": None,
        "host_target_slot": None,
        "planned_host_target_slot": None,
        "emittable": False,
        "installable": False,
        "appends_host_row": False,
        "native_row_preserved": True,
        "row_ref": None,
        "owners": owners,
        "blockers": blockers,
    }


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def _tag11_block_comparison(source_pe: MiniPE,
                            host_pe: MiniPE) -> Dict[str, Any]:
    """Compares the two complete type_tag 11 physical tables.

    This is the table-level identity proof: 8 records x 0x30 bytes aligned at
    the physical bases.  The host table ends exactly where the ``worldbox sky``
    table begins, which is verified against the host image's own bytes instead
    of being assumed; only the per-title Name ordinals (+0x04) may differ.
    """
    span = TAG11_SOURCE_ROWS * TAG11_SOURCE_STRIDE
    source_block = _read(source_pe, TAG11_SOURCE_BASE, span)
    host_block = _read(host_pe, TAG11_HOST_BASE, span)
    next_block = _read(host_pe, TAG11_HOST_END,
                       len(TAG11_HOST_NEXT_BLOCK_PREFIX))
    differing: List[Dict[str, Any]] = []
    for offset in range(0, span, 4):
        if source_block[offset:offset + 4] == host_block[offset:offset + 4]:
            continue
        differing.append({
            "offset": f"0x{offset:03X}",
            "row": offset // TAG11_HOST_STRIDE,
            "row_field": f"0x{offset % TAG11_HOST_STRIDE:02X}",
            "source": _u32(source_block, offset),
            "host": _u32(host_block, offset),
        })
    non_name = [entry for entry in differing
                if entry["row_field"] != f"0x{TAG11_NAME_ORDINAL_OFFSET:02X}"]
    row_ordinals = [
        {
            "row": row,
            "source": _u32(source_block, row * TAG11_SOURCE_STRIDE),
            "host": _u32(host_block, row * TAG11_HOST_STRIDE),
            "equals_row_index": (
                _u32(source_block, row * TAG11_SOURCE_STRIDE) == row
                and _u32(host_block, row * TAG11_HOST_STRIDE) == row),
        }
        for row in range(TAG11_SOURCE_ROWS)
    ]
    return {
        "window_kind": "full_physical_table",
        "source": {
            "base_va": f"0x{TAG11_SOURCE_BASE:08X}",
            "end_va": f"0x{TAG11_SOURCE_END:08X}",
            "bytes": span,
            "raw_sha256": _sha256_hex(source_block),
        },
        "host": {
            "base_va": f"0x{TAG11_HOST_BASE:08X}",
            "end_va": f"0x{TAG11_HOST_END:08X}",
            "bytes": span,
            "raw_sha256": _sha256_hex(host_block),
            "next_block_prefix_hex": next_block.hex(),
            "next_block_prefix_text": next_block.decode("latin-1"),
            "next_block_is_worldbox_sky": next_block == TAG11_HOST_NEXT_BLOCK_PREFIX,
        },
        "differing_dwords": differing,
        "differing_offsets": [entry["offset"] for entry in differing],
        "differing_dwords_outside_name_ordinal": non_name,
        "differences_are_name_ordinals_only": not non_name,
        "row_ordinals": row_ordinals,
        "row_ordinals_equal_index_in_both_images": all(
            entry["equals_row_index"] for entry in row_ordinals),
        "reading_rule": (
            "both windows are complete 0x30-byte physical records; the captured "
            "consumers' 0x00B60094/0x00B600A4/0x00B600BC constants are the "
            "+0x04/+0x14/+0x2C fields of these records, so no byte of the "
            "following block is inside any comparison"),
    }


def build(args: argparse.Namespace) -> Tuple[Dict[str, Any], int]:
    source_exe = Path(args.source_exe)
    host_exe = Path(args.host_exe)
    root_closure = Path(args.root_closure)
    for label, path in (("source executable", source_exe),
                        ("host executable", host_exe),
                        ("root closure", root_closure),
                        ("source name dictionary", Path(args.source_names)),
                        ("host name dictionary", Path(args.host_names)),
                        ("source strings", Path(args.source_strings)),
                        ("host strings", Path(args.host_strings))):
        if not path.exists():
            print(f"error: {label} not found: {path}", file=sys.stderr)
            return {}, 2

    source_pe = MiniPE(str(source_exe))
    host_pe = MiniPE(str(host_exe))

    closure = json.loads(root_closure.read_text(encoding="utf-8"))
    roots = [int(r) for r in (closure.get("roots") or [])
             if isinstance(r, int) and not isinstance(r, bool)]
    requested, needs_report = _needed_pairs_from_closure(closure)
    owners = _owners_by_pair(closure)

    try:
        block_comparison = _tag11_block_comparison(source_pe, host_pe)
    except ValueError as exc:
        print(f"error: type_tag 11 table geometry cannot be read: {exc}",
              file=sys.stderr)
        return {}, 2
    if not block_comparison["host"]["next_block_is_worldbox_sky"]:
        print("error: host type_tag 11 table does not end at the 'worldbox sky' "
              f"block (0x{TAG11_HOST_END:08X}); the physical row geometry is "
              "not the one this conversion proves", file=sys.stderr)
        return {}, 2

    source_strings = _parse_string_sections(Path(args.source_strings))
    host_strings = _parse_string_sections(Path(args.host_strings))
    # The source rows come from the shared extractor, so this artifact and the
    # producer's source records use one schema and one geometry.  Only the ids
    # the closure requests are read.
    refs: Dict[int, set] = {7: set(), 11: set()}
    for pair in requested:
        refs[pair["type_tag"]].add(pair["source_id"])
    source_records, source_metadata = support.extract_support_source_records(
        source_pe, {tag: ids for tag, ids in refs.items() if ids})
    by_key = {(rec["entity_type"], rec["source_index"]): rec
              for rec in source_records}

    context = {
        "source_pe": source_pe,
        "host_pe": host_pe,
        "source_records": by_key,
        "source_metadata": source_metadata,
        "source_names": _load_names(Path(args.source_names)),
        "host_names": _load_names(Path(args.host_names)),
        "source_minefield_names": source_strings.get("Minefield Name") or [],
        "host_minefield_names": host_strings.get("Minefield Name") or [],
        "tag11_block_comparison": block_comparison,
    }

    records: List[Dict[str, Any]] = []
    for pair in sorted(requested, key=lambda p: (p["type_tag"], p["source_id"])):
        tag = pair["type_tag"]
        sid = pair["source_id"]
        pair_owners = owners.get((tag, sid), [])
        if tag == 7:
            records.append(_record_tag7(context, sid, pair_owners))
        else:
            records.append(_record_tag11(context, sid, pair_owners))

    routable = [r for r in records if r["emittable"]]
    blocked = [r for r in records if not r["emittable"]]

    collection = [{
        "type_tag": r["type_tag"],
        "kind": r["kind"],
        "source_id": r["source_id"],
        "source_title": r["source_title"],
        "identity_domain": r["identity_domain"],
        "emittable": r["emittable"],
        "runtime_ready": r["emittable"],
        "host_target_slot": r["host_target_slot"],
        "planned_host_target_slot": r["planned_host_target_slot"],
        "target_identity_domain": r["target_identity_domain"],
        "installable": r["installable"],
        "appends_host_row": r["appends_host_row"],
        "row_ref": r["row_ref"],
        "owners": r["owners"],
        # ``pack_builder.read_personnel_group_rows`` reads a single ``blocker``
        # dict; the full list stays beside it so no reason is lost.
        "blocker": (r["blockers"][0] if r["blockers"] else None),
        "blockers": r["blockers"],
    } for r in records]

    # pack_builder.read_personnel_group_rows derives the type tag from the
    # collection name, so the two tags are also published in one collection
    # each.  ``fortification_minefield_unit_records`` stays the whole-domain
    # view for readers that do not need that split.
    by_tag = {
        7: [entry for entry in collection if entry["type_tag"] == 7],
        11: [entry for entry in collection if entry["type_tag"] == 11],
    }

    document = {
        "schema": SCHEMA,
        "producer": "convert_cmbs_fortification_minefield_rows.py",
        "source_title": SOURCE_TITLE,
        "target_title": HOST_TITLE,
        "source_program": str(source_exe),
        "host_program": str(host_exe),
        "inputs": {
            "root_closure": str(root_closure),
            "source_names": str(Path(args.source_names)),
            "host_names": str(Path(args.host_names)),
            "source_strings": str(Path(args.source_strings)),
            "host_strings": str(Path(args.host_strings)),
            "roots_selected": len(roots),
        },
        "evidence": EVIDENCE,
        "typed_needs": needs_report,
        "source_extractor": {
            "module": "aio/tools/source_support_records.py",
            "function": "extract_support_source_records",
            "schema": source_metadata.get("schema"),
            "records_emitted": len(source_records),
            "input_reference_set": [
                {"type_tag": entry.get("type_tag"),
                 "status": entry.get("status"),
                 "requested_ids": entry.get("requested_ids"),
                 "parsed_ids": entry.get("parsed_ids"),
                 "not_parsed_ids": entry.get("not_parsed_ids")}
                for entry in ((source_metadata.get("input_reference_set") or {})
                              .get("tags") or [])
                if entry.get("type_tag") in (7, 11)
            ],
        },
        "requested_records": len(records),
        "routable_records": len(routable),
        "blocked_records": len(blocked),
        "requested_by_type": {
            "7": sorted({r["source_id"] for r in records if r["type_tag"] == 7}),
            "11": sorted({r["source_id"] for r in records if r["type_tag"] == 11}),
        },
        "geometry": {
            "tag7": {
                "source_base_va": f"0x{TAG7_SOURCE_BASE:08X}",
                "host_base_va": f"0x{TAG7_HOST_BASE:08X}",
                "stride": TAG7_SOURCE_STRIDE,
                "rows": TAG7_SOURCE_ROWS,
                "window_kind": "consumer_window_0x10_of_0x18_row",
            },
            "tag11": {
                "source_base_va": f"0x{TAG11_SOURCE_BASE:08X}",
                "source_end_va": f"0x{TAG11_SOURCE_END:08X}",
                "host_base_va": f"0x{TAG11_HOST_BASE:08X}",
                "host_end_va": f"0x{TAG11_HOST_END:08X}",
                "stride": TAG11_HOST_STRIDE,
                "rows": TAG11_HOST_ROWS,
                "window_kind": "full_physical_record_0x30",
                "field_view_offset": TAG11_NAME_ORDINAL_OFFSET,
                "name_offset": TAG11_NAME_ORDINAL_OFFSET,
                "flag_offset": TAG11_SPAWN_FLAG_OFFSET,
                "purchase_value_offset": TAG11_PURCHASE_VALUE_OFFSET,
                "block_comparison": block_comparison,
            },
        },
        "contract": {
            "identity_key": "(type_tag, source_id); type_tag 7/9/10/11 may share a "
                            "source id",
            "host_row_policy": ("route to the existing native row; no row is "
                                "appended, no native byte is rewritten"),
            "layer_tag_preserved": True,
            "fallback_used": False,
        },
        COLLECTION: collection,
        "minefield_unit_records": by_tag[7],
        "fortification_unit_records": by_tag[11],
        "pack_route_contract": {
            "reader": "aio/tools/pack_builder.py:read_personnel_group_rows",
            "collections": {
                "minefield_unit_records": 7,
                "fortification_unit_records": 11,
            },
            "why_not_support_unit_records": (
                "the reader forces entry_tag to the collection's fixed tag, so a "
                "tag-7 entry placed there would be re-labelled as type_tag 9; the "
                "identity must stay (7, id) / (11, id)"),
            "emittable_rule": (
                "emittable is true only when the source and host physical records "
                "are dword-identical except the +0x04 Name ordinal, that ordinal "
                "resolves to the same text in both titles, the +0x14 flag and "
                "+0x2C purchase value are equal, and the +0x00 row ordinal equals "
                "the requested row in both images"),
            "host_target_slot_meaning": (
                "the index of the existing native CMSF2 row; the loader installs "
                "nothing for this domain, it consumes the identity route"),
        },
        "records": records,
        "blockers": [
            {"type_tag": r["type_tag"], "source_id": r["source_id"],
             "blockers": r["blockers"]} for r in blocked],
        "unproven_boundaries": [
            "type_tag 7 +0x10/+0x14: no xref in either image",
            "type_tag 11 physical +0x00 (row ordinal), +0x08/+0x0C/+0x10, "
            "+0x15..+0x1B and +0x1D..+0x2B: no captured reader; equality proven, "
            "meaning UNKNOWN",
            "no runtime World state was created; the proof is the static "
            "physical-record and table-block comparison plus the captured "
            "consumers' read coordinates",
        ],
    }
    return document, (0 if not blocked else 1)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Prove and route CMBS tag-7/11 units onto native CMSF2 rows.")
    parser.add_argument("--source-exe", default=DEFAULT_SOURCE_EXE)
    parser.add_argument("--host-exe", default=DEFAULT_HOST_EXE)
    parser.add_argument("--root-closure", required=True,
                        help="this run's own work/closure/root_closure.json; its "
                             "typed needed_support_ids are the demand")
    parser.add_argument("--source-names", default=DEFAULT_SOURCE_NAMES)
    parser.add_argument("--host-names", default=DEFAULT_HOST_NAMES)
    parser.add_argument("--source-strings", default=DEFAULT_SOURCE_STRINGS)
    parser.add_argument("--host-strings", default=DEFAULT_HOST_STRINGS)
    parser.add_argument("--out", default=DEFAULT_OUT)
    args = parser.parse_args(argv)

    document, code = build(args)
    if not document:
        return code
    document["run"] = {
        "argv": [Path(sys.argv[0]).name] + list(argv if argv is not None
                                                else sys.argv[1:]),
        "exit_code": code,
        "host_exit_code_meaning": (
            "0 = every requested tag-7/11 record is proven and routable, "
            "1 = at least one record has a blocker, 2 = an input was unreadable"),
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(document, indent=1, ensure_ascii=False) + "\n",
                   encoding="utf-8")
    print(f"wrote {out}")
    print(f"requested {document['requested_records']} "
          f"routable {document['routable_records']} "
          f"blocked {document['blocked_records']}")
    for entry in document["blockers"]:
        for blocker in entry["blockers"]:
            print(f"  BLOCKER tag{entry['type_tag']}:{entry['source_id']} "
                  f"{blocker['code']}: {blocker['reason']}")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
