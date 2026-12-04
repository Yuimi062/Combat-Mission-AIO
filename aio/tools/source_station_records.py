#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Canonical CMBS source records for the station descriptors vehicles reference.

The vehicle source row carries a 20-slot station list at ``+0x16C6`` (stride
``0x76``).  The leading DWORD of each station entry is an id into the
title-local descriptor table at ``0x00B94E44`` (stride ``0x1C``).
``source_vehicle_fields`` reports those keys as source references but leaves the
referenced rows unread, so the source-record set stops at a bare foreign key;
this module closes that gap for exactly the ids the supplied raw vehicle rows
actually reference.

Station list (``CMBS.vehicle_station_descriptor`` consumer)
----------------------------------------------------------
* ``FUN_00796460`` at 0x00796480 reads the first DWORD of
  ``row+0x16C6 + n*0x76``, stops at the first zero, and indexes
  ``0x00B94E44 + descriptorID*0x1C``.  ``FUN_0075F8A0`` reads the same row and
  dispatches it through ``0x00B93EF4 + category*0x10``.
* The loop examines at most 20 slots (``0x938`` bytes, ending exactly at
  ``+0x1FFE``, the first byte of the keyed-record region).  That is the native
  loop bound, not a descriptor-table capacity and not a table end check.
* A zero at slot 0 is a legitimate empty station list.  A zero at a later slot
  terminates the native active query: the slots after the first zero are
  recorded as inactive evidence and are never active references.  A slot limit
  reached without a terminator is reported, not silently accepted.

Descriptor row
--------------
Only referenced ids are read, each at its full 28-byte stride, and each row is
emitted once with every referencing vehicle, station slot and the exact station
key bytes preserved.  Id 0 is the terminator and is never read or emitted.
Unreferenced rows, the table tail, a "capacity" and any terminating row are
never inferred; the wave25 crosswalk's 79/109 counts, terminating row and
EXACT/HIGH/FAMILY grades are not used as capacity or identity arguments.

Only two descriptor offsets have captured source-side consumers: ``+0x00``
category and ``+0x0E`` category-local payload index (proof of the unaligned
4-byte width is the source 32-bit read at ``0x0075FA86..0x0075FAA4`` and
``FUN_007964E0``'s ``*0x30`` on the same DWORD for class 11).  The other 20
bytes stay UNKNOWN spans, and the values observed at offsets the paired host
table references are listed separately as observations, never as source field
ownership.

Category dispatch
-----------------
The category selects a 16-byte row at ``0x00B93EF4 + category*0x10`` whose
first DWORD is the case.  The case is read from the source PE for the captured
class rows 0..16; a category outside that index domain, a non-file-backed row
and a case without a captured rule all keep the raw payload value with an
explicit unresolved reason.  Proven per-case routing is reported as
``category_dispatch`` on each record; no primary/Ammo/HeavyWeapon equivalence
and no host descriptor mapping is claimed anywhere.

Private descriptor rows
-----------------------
A referenced descriptor whose host table carries no usable row (or whose value
is title-independent) converts to a private 28-byte row under
``aio.station-private-descriptors.v2``: the 24 source bytes after the id are
published and the id stays unassigned until the runtime union installer appends
the row.  Three classes have a proven mechanism and are emitted, in one ordinal
sequence keyed by ``0x41000000 + ordinal``:

* class 11 (APS parameter row) -- payload is a 0..4 index into a byte-identical
  host parameter window;
* class 1 (primary selector) -- payload low 16 bits become the primary
  producer's reference tag, and the row is emitted only for a complete private
  primary row the binding document names;
* class 14 (scalar magnitude) -- payload is a magnitude, so the 24 bytes are
  carried verbatim (see the CLASS14_* evidence block).

Class 2 (launcher) is emitted when the same run's smallarm union ships the
source smallarm id the descriptor payload names; its installed payload DWORD is
that union row's dense index, so the title-local id is never reused as a host
index.  A class-2 row whose union target is an explicit sourced mounted-only
demand needs no independent MDR: the mounted constructor passes the vehicle as
owner, so the row keeps its identity/tag binding (or the real tag zero) without
a model asset.  Required/D40 targets keep the strict model-stem/asset check.
Class 3 (mortar) is emitted only when the caller supplies a complete same-run
profile conversion: its descriptor payload becomes
``0x4D000000|source_profile_id`` and the standalone mortar union binds that tag
to the installed 0x150-byte host profile row.  The raw source profile index is
never emitted as a host profile index, and a same-number profile is never
substituted.  Everything else stays blocked with an explicit gap.

Raw versus effective
--------------------
The recorded stage-1 parent-copy rule (``FUN_0073CF70``) has the guard
``child+0x08 != 0``, ``child+0x204 == 0``, ``parent[child+0x08]+0x08 == 0`` and
copies the whole 0x26A8-byte parent row into the child while preserving child
ranges ``[0x00,0x08)`` and ``[0x1C8,0x1D8)``; the copied range includes the
station list.  This module never applies that copy: the raw list stays
authoritative and each edge is recorded as an explicit source definition rule
edge with the inherited list it would produce.  No descriptor row is pulled in
through an inheritance edge, so the descriptor set stays exactly the set the
raw rows reference.

Parser wiring (owner: ``parser_cmbs.py``)
-----------------------------------------
``parse_cmbs_sources`` calls ``extract_records(pe, raw_vehicles)`` with the
pre-normalizer vehicle rows and consumes five keys::

    station_result = extract_station_records(pe, raw_vehicles)
    field_records.extend(station_result["records"])
    station_link = _attach_station_descriptor_references(field_records,
                                                         station_result)

    source_fields_document["row_layouts"].update(station_result["row_layouts"])
    source_fields_document["vehicle_station_source"] = {
        "metadata": station_result["metadata"],
        "references": station_result["references"],
        "reachable_descriptor_ids": station_result["reachable_descriptor_ids"],
        "unresolved_descriptor_ids": station_result["unresolved_descriptor_ids"],
    }

so the parser is the only place a descriptor record meets the rest of the
export.  Each descriptor record publishes its own edges under ``referrers``
(shared, unmoved dicts) and the parser turns them into the canonical
``source_references`` envelope; the module never writes that envelope itself.

``"vehicle_station_descriptor"`` is in ``SOURCE_FIELD_DOMAIN_ORDER`` directly
after ``"vehicle"`` so the canonical order is declared instead of falling back
to a lexical tail.
"""

from __future__ import annotations

import hashlib
import math
import struct
from typing import Any, Dict, List, Optional, Sequence, Tuple

import station_payload_domain

SCHEMA = "aio.station-descriptor-source-records/v1"
EXTRACTOR = "source_station_records.py"

ENTITY_TYPE = "vehicle_station_descriptor"
IDENTITY_DOMAIN = "CMBS.vehicle_station_descriptor"

# ---------------------------------------------------------------------------
# Vehicle-row / station-list geometry proven by the station consumers
# ---------------------------------------------------------------------------

VEHICLE_ENTITY_TYPE = "vehicle"
VEHICLE_BASE_VA = 0x00C4F020
VEHICLE_STRIDE = 0x26A8
VEHICLE_MIN_REFERENCE_SIZE = 0x1FFE  # station list ends exactly at +0x1FFE

# Raw guard fields of the recorded stage-1 parent-copy rule.
VEHICLE_PARENT_INDEX_OFFSET = 0x08
VEHICLE_CLASS_RECORD_INDEX_OFFSET = 0x204

STATION_LIST_OFFSET = 0x16C6
STATION_ENTRY_STRIDE = 0x76
STATION_SLOT_LIMIT = 20
STATION_LIST_BYTES = STATION_ENTRY_STRIDE * STATION_SLOT_LIMIT  # 0x938
STATION_LIST_END_OFFSET = STATION_LIST_OFFSET + STATION_LIST_BYTES  # 0x1FFE
STATION_DESCRIPTOR_OFFSET = 0x00
STATION_DESCRIPTOR_WIDTH = 4

# The vehicle row's own field name for the slot key, as ``source_vehicle_fields``
# publishes it; the address formula stays in STATION_KEY_GEOMETRY so an edge and
# the field it points at use one name.
STATION_KEY_FIELD = "station_descriptor"
STATION_KEY_GEOMETRY = (
    f"row+0x{STATION_LIST_OFFSET:04X} + slot*0x{0x76:02X}, leading DWORD")

# Stage-1 copy preserved child ranges (half-open, from the recorded algorithm).
STAGE1_GUARD = ("child+0x08 != 0", "child+0x204 == 0", "parent[child+0x08]+0x08 == 0")
STAGE1_PRESERVED_CHILD_RANGES = ((0x00, 0x08), (0x1C8, 0x1D8))

# ---------------------------------------------------------------------------
# Descriptor-table geometry proven by the consumers
# ---------------------------------------------------------------------------
# The table is id-first.  The running row base is 0x00B94E40; 0x00B94E44 is the
# class field the consumers index, four bytes into the same row.  Reading 28
# bytes at the class base therefore returns 24 real payload bytes plus the NEXT
# row's id at +0x18: that window is a consumer projection, never a physical row,
# and it must not be shipped as one.
#
# Row extent: 79 id-first rows (ids 0..78; id == row index for every row of both
# title tables).  Row 78 carries class 9 and 0x00B956E4 begins the next domain
# with a zero sentinel; that sentinel is not row 79.  No station consumer has a
# captured bounds check, so this is the byte extent between the two structures,
# not a code-proven capacity.
DESCRIPTOR_PHYSICAL_TABLE_VA = 0x00B94E40
DESCRIPTOR_TABLE_VA = 0x00B94E44  # class-field base (consumer projection)
DESCRIPTOR_STRIDE = 0x1C
DESCRIPTOR_ROW_COUNT_PROVEN = 79
DESCRIPTOR_NEXT_DOMAIN_VA = 0x00B956E4

DESCRIPTOR_ROW_ID_OFFSET = 0x00
DESCRIPTOR_ROW_ID_WIDTH = 4
DESCRIPTOR_CATEGORY_OFFSET = 0x04
DESCRIPTOR_CATEGORY_WIDTH = 4
# The payload is one unaligned DWORD at physical +0x12 (class base +0x0E):
# source MOV [0x00B94E52 + key*0x1C] at 28 sites, host
# MOV [0xB8E782 + id*0x1C] in the station consumers.  Its low 16 bits carry the
# parameter/payload index; the high half is opaque row data and is never
# truncated or zeroed here.
DESCRIPTOR_PAYLOAD_OFFSET = 0x12
DESCRIPTOR_PAYLOAD_WIDTH = 4
DESCRIPTOR_D12_OFFSET = 0x16
DESCRIPTOR_D12_WIDTH = 4
DESCRIPTOR_C16_OFFSET = 0x1A
DESCRIPTOR_C16_WIDTH = 1
DESCRIPTOR_TRAILING_OFFSET = 0x1B
DESCRIPTOR_TRAILING_WIDTH = 1

# The 24 bytes a host row consumer sees after the id (class..c16).
DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET = 0x04
DESCRIPTOR_CONSUMER_PAYLOAD_BYTES = (
    DESCRIPTOR_STRIDE - DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET)

DISPATCH_TABLE_VA = 0x00B93EF4
DISPATCH_STRIDE = 0x10
DISPATCH_CASE_OFFSET = 0x00
DISPATCH_CASE_WIDTH = 4
DISPATCH_CAPTURED_CLASS_ROWS = 17
# First DWORD of the captured 0x10-stride dispatch rows 0..16.  Cross-check
# only: the case written into a record is always the value read from the PE,
# and no dispatch row beyond this captured index domain is claimed.
CAPTURED_DISPATCH_CASE_BY_CLASS = (0, 3, 4, 5, 0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0)

ADDRESS_SPACE_LIMIT = 1 << 32

MAPPING_STATUS = "TITLE_LOCAL_INDEX_NO_HOST_CROSSWALK"

# ---------------------------------------------------------------------------
# Consumer evidence
# ---------------------------------------------------------------------------

STATION_SCAN_NOTE = (
    "FUN_00796460 @0x00796480 reads the first DWORD of row+0x16C6+n*0x76, "
    "stops at the first zero, and indexes 0x00B94E44 + descriptorID*0x1C "
    "(the class field, four bytes into the id-first row at 0x00B94E40); "
    "FUN_0075F8A0 @0x0075F999..0x0075F9B3 reads the same class base and "
    "dispatches it through 0x00B93EF4 + category*0x10. The 20-slot loop bound "
    "is the native query extent, not a descriptor-table capacity and not a "
    "table end check.")

DESCRIPTOR_CONSUMER_NOTE = (
    "every station consumer indexes class_base 0x00B94E44 + descriptorID*0x1C, "
    "which is physical +0x04 of the row at 0x00B94E40 + id*0x1C; no captured "
    "bounds check exists, so the 79-row extent is the byte range between the "
    "table and the next domain, not a code-proven capacity.  The id field "
    "(physical +0x00) is read by FUN_0076CCF0 @0x0076DD85, the class field "
    "(+0x04) by 28 station sites, and the unaligned payload DWORD (+0x12) by "
    "28 sites.  The wave25 crosswalk's 79/109 counts, terminating_row and "
    "EXACT/HIGH/FAMILY grades are not capacity or identity evidence.")

CATEGORY_NOTE = (
    "source FUN_00796460 @0x00796480 compares the DWORD at the class base "
    "(physical +0x04) as the class/category selector; FUN_0075F8A0 passes that "
    "value to 0x00B93EF4 + category*0x10.  It is a title-local category code, "
    "not a host class value.")

PAYLOAD_WIDTH_NOTE = (
    "the 4-byte width at the unaligned physical +0x12 (class base +0x0E) is "
    "established by source 32-bit reads: the class-1 case-3 branch loads "
    "[0x00B94E52 + key*0x1C] into ECX at 0x0075FA86..0x0075FAA4, FUN_007964E0 "
    "multiplies the same DWORD by 0x30 for class 11, and 28 sites read it.  The "
    "low 16 bits are the parameter/payload index; a nonzero high half is row "
    "data and is never truncated.  The former export_vehicle_stations.py u32 "
    "read is not used as width evidence.")

# Per-case payload routing, captured evidence only.  A missing case is
# unresolved; nothing is inherited from a neighbouring case.
CASE_RULES: Dict[int, Dict[str, Any]] = {
    0: {
        "payload_disposition": "no_runtime_object_constructed",
        "payload_target_domain": None,
        "payload_target_base_va": None,
        "payload_target_stride": None,
        "payload_resolution": "payload_not_consumed_by_captured_constructor_path",
        "payload_evidence_grade": "PAIRED_STRUCTURE",
        "payload_note": (
            "classes 0, 6..10 and 12..16 take the case-0 branch, which builds no "
            "runtime weapon object; no captured consumer reads record+0x0E on that "
            "branch, so the raw payload value is kept without a domain"),
    },
    1: {
        "payload_disposition": "title_local_ammo_type_pool_index",
        "payload_target_domain": "CMBS ammo-type pool index",
        "payload_target_base_va": None,
        "payload_target_stride": 0x30,
        "payload_resolution": "paired_host_rule_source_table_base_unresolved",
        "payload_evidence_grade": "HOST_INSTRUCTION_ONLY",
        "payload_note": (
            "the case-1 branch indexes a 0x30-stride title-local ammo-type pool with "
            "this payload and builds no weapon object.  The captured instruction is "
            "on the paired host table (B8E782 payload -> B8F454 + payload*0x30); the "
            "source-side pool base is not in the saved evidence, so it stays "
            "UNRESOLVED and no host base is substituted"),
    },
    2: {
        "payload_disposition": "aps_parameter_index",
        "payload_target_domain": "CMBS APS parameter window",
        "payload_target_base_va": "0x00AF1354",
        "payload_target_stride": 0x30,
        "payload_resolution": "source_pool_base_proven",
        "payload_evidence_grade": "SOURCE_INSTRUCTION",
        "payload_note": (
            "FUN_007964E0 multiplies this DWORD by 0x30 and reads the class-11 APS "
            "configuration at 0x00AF1354 + payload*0x30.  All five 48-byte parameter "
            "rows (payload 0..4, 240 bytes) are byte-identical between the host "
            "table at 0x00ADA714 and the source table at 0x00AF1354; see "
            "APS_PARAMETER_ROW_EQUALITY for the exact read.  A parameter row's "
            "byte equality is not a descriptor-row identity claim"),
    },
    3: {
        "payload_disposition": "heavygun_constructor_argument",
        "payload_target_domain": "CMBS HeavyGun construction argument (FUN_005C4B80)",
        "payload_target_base_va": "0x00BFAA0C",
        "payload_target_stride": 0x2D8,
        "payload_resolution": (
            "source_constructor_argument_proven; pool_row_selection_"
            "constructor_internal"),
        "payload_evidence_grade": "SOURCE_INSTRUCTION",
        "payload_note": (
            "the class-1 case-3 branch loads record+0x0E into ECX immediately before "
            "the FUN_005C4B80 call (0x0075FA86..0x0075FAA4); the saved review records "
            "it as the construction's first parameter.  FUN_005C4B80 resolves its id "
            "argument through AF02B4 (0x278) and A9B60C (0xC) before reading "
            "BFAA0C/BFAA30 at id*0x2D8.  The exact register/parameter binding and any "
            "cross-title or primary/Ammo row equivalence are not established"),
    },
    4: {
        "payload_disposition": "class_local_launcher_id",
        "payload_target_domain": "CMBS class-2 launcher construction argument",
        "payload_target_base_va": None,
        "payload_target_stride": None,
        "payload_resolution": (
            "source_constructor_chain_proven_pool_guards_dword_stride_0x2A4"),
        "payload_evidence_grade": "SOURCE_INSTRUCTION",
        "payload_note": (
            "FUN_0075F8A0's switch jump table at 0x0075FBFC sends case 4 to "
            "0x0075FB39, where 0x0075FB48 MOV ECX,[EDI*0x4+0x00B94E52] loads this "
            "payload DWORD (physical +0x12) into ECX and 0x0075FB59 CALL "
            "FUN_005C4D40 runs the launcher construction: pushes are [ESI+0x5C], "
            "[ESI+0x60], [EBP+0xC], EAX=[ESI+0x64], ECX=[ESI+0x18], ESI, 4 "
            "(0x0075FB44..0x0075FB59, 0x1C bytes).  FUN_005C4D40 (instruction "
            "EAs 0x005C4D70..0x005C4E1C): the payload enters ECX/param_1; a "
            "payload above 27 maps to 0 except payload 28, which becomes "
            "15 or 16 from the param_5/random context (0x005C4D75..0x005C4D99); "
            "payload 0 returns null (0x005C4DD7 TEST/JZ).  Both construction-pool "
            "guards are indexed with the SAME IMUL stride 0x2A4 (sites "
            "0x005C4DB1/0x005C4DC4/0x005C4DDF, IMUL reg,reg,0x2A4): 0x00BF62DC is "
            "a BYTE element (CMP byte,[reg+0xBF62DC]) and 0x00BF6184 is a DWORD "
            "element (CMP dword,[reg+0xBF6184]) -- the decompiler's 0xA9 on "
            "0x00BF6184 is a type artifact, not the byte stride.  Branch wiring: "
            "0x00BF62DC[payload*0x2A4]==0 or param_8!=0 takes the 0x68-byte "
            "small path (0x005C4F1B alloc, FUN_005C0F70); the 0x22C-byte large "
            "path (0x005C4E1C alloc, FUN_005C0F70 then FUN_00603290, vtable "
            "0x00B9C8E4) requires 0x00BF62DC[payload*0x2A4]!=0 and param_8==0, "
            "with the 0x00BF6184[payload*0x2A4] dword deciding whether the "
            "extra context gate at 0x00A9E320[payload*4] (0x005C4DF3..0x005C4DFE) "
            "runs first.  FUN_005C0F70 stores the id at object+0x64 "
            "(param_1[0x19]) and registers the object in the runtime hash "
            "registry FUN_005C64D0 (map at 0x00D62DE8); it reads no further "
            "static table with the id, and whether any later consumer re-reads "
            "a table through the stored id is NOT established.  No host "
            "crosswalk exists"),
    },
    5: {
        "payload_disposition": "class_local_mortar_id",
        "payload_target_domain": "CMBS class-3 mortar construction argument",
        "payload_target_base_va": None,
        "payload_target_stride": None,
        "payload_resolution": "source_constructor_chain_proven_no_pool_guard_in_path",
        "payload_evidence_grade": "SOURCE_INSTRUCTION",
        "payload_note": (
            "the same switch sends case 5 to 0x0075FB75, where 0x0075FB78 MOV "
            "EDI,[EDI*0x4+0x00B94E52] loads this payload DWORD (physical +0x12), "
            "0x0075FB7F..0x0075FB81 allocates 0x68 bytes through FUN_0095A8D4 and "
            "0x0075FB9B CALL FUN_005C3550 builds the mortar object with pushes "
            "EDI (the payload id), ESI (the vehicle) and ESI=[ESI+0x5C].  "
            "FUN_005C3550 is body-identical to the launcher base constructor "
            "FUN_005C0F70 except for its vtable pointers: it stores the raw id "
            "at object+0x64 (param_1[0x19]) and registers the object in "
            "FUN_005C64D0's runtime hash registry.  The mortar wrapper "
            "FUN_005C4F70 contains no 0x00BF62DC/0x00BF6184 reference (byte "
            "scan of its 371 bytes), so no construction-pool guard is exercised "
            "on this case-5 path; whether any later consumer re-reads a table "
            "through the stored id is NOT established and no host crosswalk "
            "exists"),
    },
}

CASE_RULES_NOTE = (
    "each descriptor's category selects a 0x10-byte dispatch row at "
    "0x00B93EF4 + category*0x10; the case is read from that row.  Only the cases "
    "listed here have captured payload-routing evidence.  Cases 4 and 5 carry "
    "the source-side instruction chain (dispatch site, jump table, payload load "
    "site, constructor, id store and -- case 4 only -- the two construction-pool "
    "guards at 0x00BF62DC/0x00BF6184, both indexed with the same IMUL stride "
    "0x2A4).  The audited base constructor stores the id and resolves nothing "
    "statically itself; that does NOT prove the class-2/3 domains have no "
    "static row table -- a later consumer reading a table through the stored "
    "id is not excluded and stays an explicit unknown.  No payload->row value, "
    "no stride claim beyond the proven 0x2A4-indexed guards and no host "
    "address is substituted; case 1 stays unresolved as before (its "
    "source-side pool base is not in any saved evidence).")

# Host-paired descriptor offsets: observations only, never decoded ownership.
# Offsets are physical row offsets (id-first).  The class base the host
# consumers index is 0x00B8E774, so physical +0x08 is 0x00B8E778 and so on.
# The former +0x18 entry is deliberately gone: under the class-base window that
# address is the NEXT row's id, not a field of this row.
OBSERVED_PAIRED_FIELD_SPECS = (
    {
        "offset": 0x08,
        "width": 4,
        "encoding": "u32",
        "host_reference": "host field base 0x00B8E778 -> FUN_006D14F0 @0x006D18AD",
        "note": (
            "fam: source FUN_006D9990 @0x006D9D4D/@0x006DA06E reads the same "
            "DWORD; the business name and its relationship to a weapon or mount "
            "id are not established"),
    },
    {
        "offset": 0x0C,
        "width": 4,
        "encoding": "f32",
        "host_reference": (
            "host field base 0x00B8E77C -> FUN_0077F200 @0x0077F720/@0x0077F7FF, "
            "FUN_0077E870 @0x0077E8E9, FUN_0077E2A0 @0x0077E607"),
        "note": (
            "f08: source DIVSS sites 0x00785ED7/0x007861B9/0x00786FF0/0x007870CF "
            "read the same f32 as a divisor; business name and unit are UNKNOWN"),
    },
    {
        "offset": 0x10,
        "width": 1,
        "encoding": "u8",
        "host_reference": "host field base 0x00B8E780 -> FUN_00784150 @0x00784237",
        "note": (
            "c0C: the paired host table reads one byte gate; no captured source "
            "instruction reads it; meaning UNKNOWN and not merged with +0x11"),
    },
    {
        "offset": 0x11,
        "width": 1,
        "encoding": "u8",
        "host_reference": "host field base 0x00B8E781 -> FUN_00784150 @0x00784250",
        "note": (
            "c0D: the paired host table reads a second, separately addressed byte "
            "gate; no captured source instruction reads it; meaning UNKNOWN"),
    },
    {
        "offset": 0x16,
        "width": 4,
        "encoding": "u32",
        "host_reference": "host field base 0x00B8E786 -> FUN_0078B1D0 @0x0078BC2F",
        "note": (
            "d12: source FUN_00792CB0 @0x0079370C reads the same DWORD; semantic "
            "name and domain are UNKNOWN"),
    },
    {
        "offset": 0x1A,
        "width": 1,
        "encoding": "u8",
        "host_reference": "host field base 0x00B8E78A -> FUN_00761130 @0x0076127E",
        "note": (
            "c16: source FUN_00768D70 @0x00768EF7 compares the same BYTE against "
            "zero; meaning UNKNOWN.  It is one byte, not the DWORD an old report "
            "placed at +0x18"),
    },
    {
        "offset": 0x1B,
        "width": 1,
        "encoding": "u8",
        "host_reference": None,
        "note": (
            "trailing byte: 0 in all 109 host and 79 source rows and no captured "
            "direct consumer; no field ownership is asserted"),
    },
)

NATIVE_EVIDENCE = {
    "station_list": {
        "vehicle_field": f"vehicle row +0x{STATION_LIST_OFFSET:04X} + slot*0x{STATION_ENTRY_STRIDE:02X}",
        "scan_site": "0x00796480 (FUN_00796460)",
        "dispatch_site": "0x0075F999..0x0075F9B3 (FUN_0075F8A0)",
        "slot_limit": STATION_SLOT_LIMIT,
        "slot_limit_note": (
            "the 20-slot span ends at +0x1FFE, the first byte of the keyed-record "
            "region; nothing beyond a slot's first DWORD is read"),
        "termination_note": (
            "the native active query stops at the first zero descriptor id; a zero "
            "at slot 0 is an empty station list, not a missing record"),
    },
    "descriptor_table": {
        "physical_row_base_va": f"0x{DESCRIPTOR_PHYSICAL_TABLE_VA:08X}",
        "class_base_va": f"0x{DESCRIPTOR_TABLE_VA:08X}",
        "stride": DESCRIPTOR_STRIDE,
        "row_count_proven": DESCRIPTOR_ROW_COUNT_PROVEN,
        "next_domain_va": f"0x{DESCRIPTOR_NEXT_DOMAIN_VA:08X}",
        "row_count_note": (
            "the 79-row extent is the byte range between the id-first table and "
            "the next domain; row 78 is the class-9 row and 0x00B956E4 is the next "
            "domain's zero sentinel.  No station consumer has a captured bounds "
            "check, so this is not a code-proven capacity"),
        "consumed_offsets": [
            f"+0x{DESCRIPTOR_ROW_ID_OFFSET:02X} (id)",
            f"+0x{DESCRIPTOR_CATEGORY_OFFSET:02X} (class)",
            f"+0x{DESCRIPTOR_PAYLOAD_OFFSET:02X} (unaligned payload DWORD)",
        ],
        "id_site": (
            "source FUN_0076CCF0 @0x0076DD85 CMP dword [0x00B94E40 + idx*0x1C],0x4B; "
            "host FUN_00765080 @0x00766115 CMP dword [0x00B8E770 + idx*0x1C],0x69.  "
            "In both tables the id equals the row index for every row"),
        "category_site": "0x00796480 MOV/CMP on [0x00B94E44 + key*0x1C]",
        "payload_width_site": (
            "0x0075FA86..0x0075FAA4 MOV ECX,[0x00B94E52 + key*0x1C] then "
            "CALL FUN_005C4B80; the host mirror reads [0x00B8E782 + id*0x1C]"),
        "payload_scale_site": (
            "FUN_007964E0 IMUL ... 0x30 on the same DWORD for class 11"),
        "d12_site": (
            "source FUN_00792CB0 @0x0079370C MOV EAX,[0x00B94E56 + idx*0x1C]; host "
            "FUN_0078B1D0 @0x0078BC2F MOV EAX,[0x00B8E786 + idx*0x1C]"),
        "c16_site": (
            "source FUN_00768D70 @0x00768EF7 CMP byte [0x00B94E5A + idx*0x1C],0; "
            "host FUN_00761130 @0x0076127E CMP byte [0x00B8E78A + idx*0x1C],0"),
        "class_window_note": (
            "a 28-byte read at the class base returns class..c16 followed by the "
            "NEXT row's id at +0x18; it is a consumer window, not a physical row.  "
            "The host-paired references at +0x04/+0x08/+0x0C/+0x0D/+0x0E/+0x12/"
            "+0x16 in class-window terms are physical +0x08/+0x0C/+0x10/+0x11/"
            "+0x12/+0x16/+0x1A"),
    },
    "dispatch": {
        "table_va": f"0x{DISPATCH_TABLE_VA:08X}",
        "stride": DISPATCH_STRIDE,
        "captured_class_rows": DISPATCH_CAPTURED_CLASS_ROWS,
        "captured_case_by_class": list(CAPTURED_DISPATCH_CASE_BY_CLASS),
    },
    "stage1_rule": {
        "function": "FUN_0073CF70",
        "guard": list(STAGE1_GUARD),
        "copy_size": VEHICLE_STRIDE,
        "preserved_child_ranges": [list(item) for item in
                                   STAGE1_PRESERVED_CHILD_RANGES],
        "artifact": "aio/db/derived/materialized_vehicles/cmbs_stage1.json",
        "document": "aio/analysis/porting_wave13_vehicle_materialization.md",
    },
    "evidence_files": [
        "aio/analysis/porting_wave2_station_domains.md",
        "aio/analysis/porting_wave5_station_descriptor_domain.md",
        "aio/analysis/porting_wave24_station_consumer_audit.md",
        "aio/analysis/porting_wave25_payload_hw_validation.md",
        "aio/analysis/exception_20261019/mount_domain_evidence.md",
        "aio/analysis/porting_wave16_source_pack_integration.md",
        "aio/analysis/host_station_descriptor_refs.json",
        "aio/db/derived/materialized_vehicles/cmbs_stage1.json",
    ],
}

SCOPE_LIMITS = [
    "Only descriptor ids referenced by an active station slot of the supplied "
    "raw vehicle rows are read; unreferenced rows are neither read nor emitted.",
    "Descriptor id 0 is the station-list terminator and is never read or "
    "emitted as a record.",
    "The source table's id-first extent is 79 rows (0..78) for this binary; "
    "0x00B956E4 is the next domain's zero sentinel and is never read as row 79.  "
    "No native bounds check is captured, so this is the table extent between "
    "structures, not a code-proven capacity.",
    "The 20-slot station bound is the native query extent, not a table "
    "capacity; a slot limit reached without a terminator is reported.",
    "Only physical +0x00 (id), +0x04 (class) and the unaligned +0x12 payload "
    "DWORD are decoded; fam/f08/c0C/c0D/d12/c16 and the trailing byte keep their "
    "raw bytes and the host-paired positions are reported only as observations.",
    "Category-local payload routing is per-case and evidence-graded; cases 4 "
    "and 5 carry the proven source-side construction chain (case 4 including "
    "its two 0x2A4-stride construction-pool guards), the audited base "
    "constructor itself only stores the id for runtime resolution, and any "
    "later static table read through that id is an explicit unknown; case 1 "
    "keeps an unresolved source-side target and no host address is "
    "substituted.",
    "No source-to-host descriptor id, payload, class or row mapping and no "
    "primary/Ammo/HeavyWeapon equivalence is produced.",
    "The stage-1 parent-copy rule is reported as a source definition rule edge; "
    "it is never applied to the raw station list and never pulls a descriptor "
    "row into this export.",
    "Read-only offline PE access through MiniPE; no running process, no Ghidra "
    "capture, no deployment and no network access.",
]

# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------


def _require_int(value: Any, name: str, *, minimum: Optional[int] = None,
                 maximum: Optional[int] = None) -> int:
    if type(value) is not int:
        raise ValueError(f"{name} must be an int, got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}, got {value}")
    return value


def _parse_va(value: Any, name: str) -> Tuple[int, str]:
    if type(value) is int:
        va = value
    elif isinstance(value, str):
        text = value.strip()
        try:
            va = int(text, 16) if text.lower().startswith("0x") else int(text, 10)
        except ValueError as exc:
            raise ValueError(f"{name} is not an integer address: {value!r}") from exc
    else:
        raise ValueError(
            f"{name} must be an int or address string, got {type(value).__name__}")
    if va < 0:
        raise ValueError(f"{name} must be non-negative, got {value!r}")
    return va, f"0x{va:08X}"


def _hex32(value: int) -> str:
    return f"0x{value:08X}"


def _u32(raw_bytes: bytes, offset: int) -> int:
    return struct.unpack_from("<I", raw_bytes, offset)[0]


def _finite_float(value: float) -> Optional[float]:
    return value if isinstance(value, float) and math.isfinite(value) else None


def _normalise_vehicle_rows(raw_vehicles: Any) -> List[Dict[str, Any]]:
    """Validates the supplied raw vehicle rows and keeps their exact bytes.

    The rows must be the parser's pre-normalizer static-image rows: each one
    carries ``source_index``, ``raw_va``, ``raw_size`` and the hex
    ``raw_bytes`` of at least the 0x1FFE bytes that cover the station list.
    Normalized/effective rows are not read here; a caller that hands over the
    effective stage loses the raw inheritance edge and is outside the contract.
    """
    if isinstance(raw_vehicles, (str, bytes, dict)) or raw_vehicles is None:
        raise ValueError("raw_vehicles must be a list of raw CMBS vehicle records")
    try:
        items = list(raw_vehicles)
    except TypeError as exc:
        raise ValueError(
            "raw_vehicles must be a list of raw CMBS vehicle records") from exc
    if not items:
        raise ValueError(
            "raw_vehicles is empty; no station list can be read and no empty "
            "success is produced")

    rows: List[Dict[str, Any]] = []
    seen = set()
    for position, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValueError(f"raw_vehicles[{position}] must be a dict")
        entity_type = item.get("entity_type")
        if entity_type is not None and entity_type != VEHICLE_ENTITY_TYPE:
            raise ValueError(
                f"raw_vehicles[{position}].entity_type must be "
                f"{VEHICLE_ENTITY_TYPE!r}, got {entity_type!r}")
        source_index = _require_int(
            item.get("source_index"), f"raw_vehicles[{position}].source_index",
            minimum=0)
        if source_index in seen:
            raise ValueError(
                f"raw_vehicles[{position}] repeats source_index {source_index}")
        seen.add(source_index)
        raw_size = _require_int(
            item.get("raw_size"), f"raw_vehicles[{position}].raw_size",
            minimum=VEHICLE_MIN_REFERENCE_SIZE)
        raw_hex = item.get("raw_bytes")
        if not isinstance(raw_hex, str):
            raise ValueError(
                f"raw_vehicles[{position}].raw_bytes must be a hex string")
        try:
            raw_bytes = bytes.fromhex(raw_hex)
        except ValueError as exc:
            raise ValueError(
                f"raw_vehicles[{position}].raw_bytes is not valid hex") from exc
        if len(raw_bytes) != raw_size:
            raise ValueError(
                f"raw_vehicles[{position}].raw_bytes has {len(raw_bytes)} bytes "
                f"but raw_size is {raw_size}")
        if (item.get("source_title") is not None
                and item.get("source_title") != "CMBS"):
            raise ValueError(
                f"raw_vehicles[{position}].source_title must be 'CMBS', "
                f"got {item.get('source_title')!r}")
        va, va_hex = _parse_va(
            item.get("raw_va"), f"raw_vehicles[{position}].raw_va")
        expected_va = VEHICLE_BASE_VA + source_index * VEHICLE_STRIDE
        if va != expected_va:
            raise ValueError(
                f"raw_vehicles[{position}].raw_va {va_hex} does not match the "
                f"vehicle-table coordinate 0x{expected_va:08X} for source_index "
                f"{source_index}")
        raw_offset = item.get("raw_offset")
        if raw_offset is not None:
            raw_offset = _require_int(
                raw_offset, f"raw_vehicles[{position}].raw_offset", minimum=0)
        rows.append({
            "source_index": source_index,
            "raw_va": va,
            "raw_va_hex": va_hex,
            "raw_offset": raw_offset,
            "raw_size": raw_size,
            "raw_bytes": raw_bytes,
        })
    return rows


# ---------------------------------------------------------------------------
# Station-list scan
# ---------------------------------------------------------------------------


def _scan_station_list(raw_bytes: bytes) -> Dict[str, Any]:
    """Reads one raw row's station list through the native active query.

    Only the first DWORD of each of the 20 station entries is read.  A zero at
    slot 0 is a legitimate empty list; a zero at a later slot terminates the
    query and the later slots are reported as inactive evidence.
    """
    region = raw_bytes[STATION_LIST_OFFSET:STATION_LIST_END_OFFSET]
    active: List[Dict[str, Any]] = []
    first_zero_slot: Optional[int] = None
    post_terminator_nonzero: List[Dict[str, Any]] = []
    post_terminator_zero_slots = 0
    for slot in range(STATION_SLOT_LIMIT):
        entry_offset = slot * STATION_ENTRY_STRIDE
        entry = region[entry_offset:entry_offset + STATION_ENTRY_STRIDE]
        key = _u32(entry, STATION_DESCRIPTOR_OFFSET)
        if key == 0:
            if first_zero_slot is None:
                first_zero_slot = slot
            else:
                post_terminator_zero_slots += 1
            continue
        if first_zero_slot is None:
            active.append({
                "station_slot": slot,
                "station_entry_offset": entry_offset,
                "descriptor_id": key,
                "station_entry_raw_hex": entry.hex(),
                "station_key_raw_hex": entry[
                    STATION_DESCRIPTOR_OFFSET:
                    STATION_DESCRIPTOR_OFFSET + STATION_DESCRIPTOR_WIDTH].hex(),
            })
        else:
            post_terminator_nonzero.append({
                "station_slot": slot,
                "station_entry_offset": entry_offset,
                "observed_first_dword": key,
                "observed_first_dword_raw_hex": entry[
                    STATION_DESCRIPTOR_OFFSET:
                    STATION_DESCRIPTOR_OFFSET + STATION_DESCRIPTOR_WIDTH].hex(),
                "claimed_active": False,
                "reason": (
                    "slot is after the first zero terminator of the native "
                    "active-station query"),
            })
    return {
        "active": active,
        "first_zero_slot": first_zero_slot,
        "empty_station_list": not active and first_zero_slot == 0,
        "slot_limit_reached_without_terminator": first_zero_slot is None,
        "post_terminator_nonzero_slots": post_terminator_nonzero,
        "post_terminator_zero_slots": post_terminator_zero_slots,
        "post_terminator_slots_claimed_active": False,
        "station_region_offset": STATION_LIST_OFFSET,
        "station_region_bytes": STATION_LIST_BYTES,
        "station_region_raw_hex": region.hex(),
    }


# ---------------------------------------------------------------------------
# Reference collection
# ---------------------------------------------------------------------------


def _collect_references(
        rows: List[Dict[str, Any]]) -> Tuple[Dict[int, List[Dict[str, Any]]],
                                             List[Dict[str, Any]],
                                             List[Dict[str, Any]]]:
    """Collects every active station-key edge, keyed by descriptor id.

    The same descriptor reached from several slots or vehicles stays one row
    with every referrer; no edge is merged away and post-terminator slots are
    never collected.  The flat ``references`` list holds the same edge objects
    in vehicle/slot order, so the parser can add the inverse vehicle-side edges
    without re-deriving them.
    """
    references: Dict[int, List[Dict[str, Any]]] = {}
    vehicle_entries: List[Dict[str, Any]] = []
    flat: List[Dict[str, Any]] = []
    for row in rows:
        scan = _scan_station_list(row["raw_bytes"])
        active_ids = [item["descriptor_id"] for item in scan["active"]]
        for item in scan["active"]:
            entry_offset = STATION_LIST_OFFSET + item["station_entry_offset"]
            edge = {
                "source_entity_type": VEHICLE_ENTITY_TYPE,
                "source_index": row["source_index"],
                "vehicle_source_index": row["source_index"],
                "vehicle_raw_va": row["raw_va_hex"],
                "vehicle_raw_offset": row["raw_offset"],
                "source_field": f"{STATION_KEY_FIELD}[{item['station_slot']}]",
                "source_field_geometry": STATION_KEY_GEOMETRY,
                "source_offset": entry_offset,
                "source_va": _hex32(row["raw_va"] + entry_offset),
                "source_width": STATION_DESCRIPTOR_WIDTH,
                "source_raw_hex": item["station_key_raw_hex"],
                "source_value": item["descriptor_id"],
                "station_slot": item["station_slot"],
                "station_entry_offset": entry_offset,
                "station_entry_raw_hex": item["station_entry_raw_hex"],
                "target_domain": IDENTITY_DOMAIN,
                "target_entity_type": ENTITY_TYPE,
                "target_source_index": item["descriptor_id"],
                "target_base": _hex32(DESCRIPTOR_PHYSICAL_TABLE_VA),
                "target_class_base": _hex32(DESCRIPTOR_TABLE_VA),
                "target_stride": DESCRIPTOR_STRIDE,
                "target_field_offset": DESCRIPTOR_ROW_ID_OFFSET,
                "target_field_offset_note": (
                    "the station key selects the whole 0x1C id-first descriptor "
                    "row; the id the consumers compare is the row's +0x00 DWORD "
                    "and the class they index is at +0x04"),
                "mapping_status": MAPPING_STATUS,
                "conditional": None,
                "target_resolution": None,
                "target_raw_va": None,
                "target_raw_offset": None,
                "target_raw_size": None,
                "reason": None,
            }
            references.setdefault(item["descriptor_id"], []).append(edge)
            flat.append(edge)
        vehicle_entries.append({
            "source_index": row["source_index"],
            "raw_va": row["raw_va_hex"],
            "raw_offset": row["raw_offset"],
            "active_station_count": len(active_ids),
            "active_descriptor_ids": active_ids,
            "empty_station_list": scan["empty_station_list"],
            "first_zero_slot": scan["first_zero_slot"],
            "slot_limit_reached_without_terminator":
                scan["slot_limit_reached_without_terminator"],
            "post_terminator_nonzero_slots": scan["post_terminator_nonzero_slots"],
            "post_terminator_zero_slots": scan["post_terminator_zero_slots"],
            "post_terminator_slots_claimed_active": False,
            "station_region_raw_hex": scan["station_region_raw_hex"],
        })
    for edges in references.values():
        edges.sort(key=lambda edge: (
            edge["vehicle_source_index"], edge["station_slot"]))
    flat.sort(key=lambda edge: (edge["vehicle_source_index"], edge["station_slot"]))
    return references, vehicle_entries, flat


# ---------------------------------------------------------------------------
# Scoped station references for a demand pass
# ---------------------------------------------------------------------------


def scan_vehicle_station_references(
        raw_rows: Dict[int, bytes],
        vehicle_ids: Optional[Sequence[int]] = None,
) -> Dict[str, Any]:
    """Reads the raw station lists of the supplied vehicle rows.

    This is the demand-pass entry point: the caller hands the raw stage-1 rows
    (``source_index -> raw bytes``; the same bytes the parser reads) and, when
    it has one, the vehicle scope it actually needs.  Every list is read by
    ``_scan_station_list`` so the slot geometry, the 20-slot bound and the
    first-zero terminator are the native ones; no second slot parser exists
    here.  Only the rows in ``vehicle_ids`` are reported as references, but
    every supplied row takes part in the stage-1 parent-copy edge computation
    (the guard reads the parent's ``+0x08``), so an inherited list is described
    exactly as ``_inheritance_edges`` describes it.

    The policy is the module's: the raw list stays authoritative and an
    inherited list is recorded, never substituted.  ``vehicle_ids=None`` means
    the whole supplied set (a title-wide scan); the caller is responsible for
    labelling that basis, this function only reports it.
    """
    if not isinstance(raw_rows, dict) or not raw_rows:
        raise ValueError("raw_rows must be a non-empty {vehicle id: raw bytes} map")
    rows: List[Dict[str, Any]] = []
    for vehicle_id, raw in sorted(raw_rows.items()):
        if isinstance(vehicle_id, bool) or not isinstance(vehicle_id, int) \
                or vehicle_id < 0:
            raise ValueError(f"vehicle id {vehicle_id!r} is not a non-negative integer")
        if not isinstance(raw, (bytes, bytearray)):
            raise ValueError(f"vehicle {vehicle_id} raw row is not bytes")
        if len(raw) < STATION_LIST_END_OFFSET:
            raise ValueError(
                f"vehicle {vehicle_id} raw row carries {len(raw)} bytes; the "
                f"station list ends at +0x{STATION_LIST_END_OFFSET:X}")
        va = VEHICLE_BASE_VA + vehicle_id * VEHICLE_STRIDE
        rows.append({
            "source_index": vehicle_id,
            "raw_va": va,
            "raw_va_hex": _hex32(va),
            "raw_offset": None,
            "raw_size": len(raw),
            "raw_bytes": bytes(raw),
        })
    if vehicle_ids is None:
        scope = [row["source_index"] for row in rows]
        scope_basis = "whole_supplied_rows"
    else:
        scope = []
        for vehicle_id in vehicle_ids:
            if isinstance(vehicle_id, bool) or not isinstance(vehicle_id, int) \
                    or vehicle_id < 0:
                raise ValueError(
                    f"scope vehicle id {vehicle_id!r} is not a non-negative integer")
            if vehicle_id not in scope:
                scope.append(vehicle_id)
        scope_basis = "supplied_vehicle_ids"

    scans: Dict[int, Dict[str, Any]] = {
        row["source_index"]: _scan_station_list(row["raw_bytes"]) for row in rows}
    active_by_index = {
        index: [item["descriptor_id"] for item in scan["active"]]
        for index, scan in scans.items()}
    reachable_from_raw = set()
    for ids in active_by_index.values():
        reachable_from_raw.update(ids)
    inheritance = _inheritance_edges(rows, active_by_index, reachable_from_raw)

    present = set(active_by_index)
    missing_scope_ids = sorted(set(scope) - present)
    references: Dict[int, List[Dict[str, Any]]] = {}
    vehicles: List[Dict[str, Any]] = []
    for vehicle_id in scope:
        scan = scans.get(vehicle_id)
        if scan is None:
            continue
        active_ids = [item["descriptor_id"] for item in scan["active"]]
        for item in scan["active"]:
            references.setdefault(item["descriptor_id"], []).append({
                "descriptor_id": item["descriptor_id"],
                "vehicle_source_index": vehicle_id,
                "station_slot": item["station_slot"],
                "station_entry_offset": STATION_LIST_OFFSET + item["station_entry_offset"],
                "station_entry_raw_hex": item["station_entry_raw_hex"],
                "station_key_raw_hex": item["station_key_raw_hex"],
            })
        vehicles.append({
            "vehicle_source_index": vehicle_id,
            "active_descriptor_ids": active_ids,
            "active_station_count": len(active_ids),
            "empty_station_list": scan["empty_station_list"],
            "first_zero_slot": scan["first_zero_slot"],
            "slot_limit_reached_without_terminator":
                scan["slot_limit_reached_without_terminator"],
            "post_terminator_nonzero_slots": [
                item["station_slot"] for item in scan["post_terminator_nonzero_slots"]],
            "post_terminator_zero_slots": scan["post_terminator_zero_slots"],
        })
    for edges in references.values():
        edges.sort(key=lambda edge: (
            edge["vehicle_source_index"], edge["station_slot"]))
    scope_set = set(scope)
    return {
        "scope_basis": scope_basis,
        "scope_vehicle_ids": scope,
        "supplied_vehicle_count": len(rows),
        "missing_scope_vehicle_ids": missing_scope_ids,
        "vehicles": vehicles,
        "references": references,
        "reachable_descriptor_ids": sorted(references),
        "inheritance": [edge for edge in inheritance
                        if edge["child_vehicle_source_index"] in scope_set],
        "policy": (
            "the raw +0x16C6 station list is authoritative; stage-1 parent-copy "
            "edges are recorded and never substituted, so an inherited descriptor "
            "does not enter the scope's own references"),
    }


def read_referenced_descriptor_rows(
        image: Any, descriptor_ids: Sequence[int]) -> Dict[int, bytes]:
    """Reads the full 0x1C row of each referenced id from the source image.

    ``image`` only needs ``read(va, size) -> bytes`` (the same duck type the
    payload module uses).  A row whose ``+0x00`` DWORD is not the id is refused:
    the extent is id-first, so an equal byte range at an equal index is not
    accepted as an identity argument.
    """
    rows: Dict[int, bytes] = {}
    for descriptor_id in descriptor_ids:
        if isinstance(descriptor_id, bool) or not isinstance(descriptor_id, int) \
                or descriptor_id <= 0:
            raise ValueError(
                f"descriptor id {descriptor_id!r} is not a positive integer")
        va = DESCRIPTOR_PHYSICAL_TABLE_VA + descriptor_id * DESCRIPTOR_STRIDE
        raw = image.read(va, DESCRIPTOR_STRIDE)
        if len(raw) != DESCRIPTOR_STRIDE:
            raise ValueError(
                f"descriptor {descriptor_id} at 0x{va:08X} returned "
                f"{len(raw)} of 0x{DESCRIPTOR_STRIDE:X} bytes")
        row_id = _u32(raw, DESCRIPTOR_ROW_ID_OFFSET)
        if row_id != descriptor_id:
            raise ValueError(
                f"descriptor {descriptor_id} at 0x{va:08X} carries id {row_id}; "
                f"the id-first extent does not hold this binary's table")
        rows[descriptor_id] = raw
    return rows


def class3_profile_ids_from_descriptor_rows(
        rows: Dict[int, bytes]) -> Dict[int, int]:
    """Maps each class-3 descriptor id to the source profile index it selects.

    Only ``+0x04`` category and the ``+0x12`` payload DWORD are used (the two
    offsets with captured source consumers), and a payload with a nonzero high
    half is refused because the host dispatch loads the full unaligned DWORD.
    """
    profiles: Dict[int, int] = {}
    for descriptor_id, raw in sorted(rows.items()):
        if _u32(raw, DESCRIPTOR_ROW_ID_OFFSET) != descriptor_id:
            raise ValueError(f"descriptor row {descriptor_id} does not carry its id")
        category = _u32(raw, DESCRIPTOR_CATEGORY_OFFSET)
        if category != STATION_CLASS3_DESCRIPTOR_CLASS:
            continue
        payload = _u32(raw, DESCRIPTOR_PAYLOAD_OFFSET)
        if payload & 0xFFFF0000:
            raise ValueError(
                f"class-3 descriptor {descriptor_id} payload 0x{payload:08X} has a "
                f"nonzero high half; the unaligned DWORD cannot be truncated")
        profiles[descriptor_id] = payload
    return profiles


# ---------------------------------------------------------------------------
# Table reads
# ---------------------------------------------------------------------------


def _read_table_row(pe: Any, base_va: int, index: int, stride: int
                    ) -> Dict[str, Any]:
    """Reads one full-stride row only when the range is file-backed."""
    va = base_va + index * stride
    if va >= ADDRESS_SPACE_LIMIT:
        return {
            "va": va,
            "file_offset": None,
            "raw_bytes": None,
            "reason": (
                f"0x{base_va:08X} + {index}*0x{stride:X} exceeds the 32-bit "
                f"address space; the native non-wrapping calculation is not "
                f"reproduced"),
        }
    file_offset = pe.va_to_file_offset(va)
    if file_offset is None:
        return {"va": va, "file_offset": None, "raw_bytes": None,
                "reason": f"VA 0x{va:08X}+0x{stride:X} is not file-backed"}
    try:
        raw_bytes = pe.read_bytes_at_va(va, stride)
    except ValueError as exc:
        return {"va": va, "file_offset": None, "raw_bytes": None, "reason": str(exc)}
    if len(raw_bytes) != stride:
        return {
            "va": va,
            "file_offset": None,
            "raw_bytes": None,
            "reason": f"VA 0x{va:08X} returned {len(raw_bytes)} of 0x{stride:X} bytes",
        }
    return {"va": va, "file_offset": file_offset, "raw_bytes": raw_bytes,
            "reason": None}


def read_source_descriptor_extent(pe: Any) -> Dict[str, Any]:
    """Reads the proven 79-row id-first source descriptor extent.

    This is the bounded PE-direct input the pack producer uses to refresh the
    private descriptor document without re-parsing the 117 MB export: 79 rows at
    ``0x00B94E40 + id*0x1C`` (2212 bytes) plus the four bytes at the next
    domain.  Every row must carry id == index, so the extent is data-verified in
    addition to being the byte range between the two structures.  Returns the
    exact row bytes, the class-11 and class-14 ids (the two classes whose private
    rows need no external binding document) and the geometry checks; raises
    ValueError on any mismatch instead of returning a partial table.
    """
    rows: Dict[int, bytes] = {}
    for index in range(DESCRIPTOR_ROW_COUNT_PROVEN):
        read = _read_table_row(
            pe, DESCRIPTOR_PHYSICAL_TABLE_VA, index, DESCRIPTOR_STRIDE)
        if read["raw_bytes"] is None:
            raise ValueError(
                f"source descriptor row {index} at 0x{read['va']:08X} is not "
                f"readable: {read['reason']}")
        row_id = _u32(read["raw_bytes"], DESCRIPTOR_ROW_ID_OFFSET)
        if row_id != index:
            raise ValueError(
                f"source descriptor row at 0x{read['va']:08X} carries id {row_id}, "
                f"not {index}; the id-first extent does not hold this binary's table")
        rows[index] = read["raw_bytes"]
    next_read = _read_table_row(pe, DESCRIPTOR_NEXT_DOMAIN_VA, 0, 4)
    if next_read["raw_bytes"] is None:
        raise ValueError(
            f"next domain at 0x{DESCRIPTOR_NEXT_DOMAIN_VA:08X} is not readable: "
            f"{next_read['reason']}")
    next_dword = _u32(next_read["raw_bytes"], 0)
    row0 = rows[0]
    row0_all_zero = row0 == b"\x00" * DESCRIPTOR_STRIDE
    last_class = _u32(rows[DESCRIPTOR_ROW_COUNT_PROVEN - 1],
                      DESCRIPTOR_CATEGORY_OFFSET)
    class11_ids = sorted(
        index for index, raw in rows.items()
        if _u32(raw, DESCRIPTOR_CATEGORY_OFFSET) == APS_CLASS)
    class14_ids = sorted(
        index for index, raw in rows.items()
        if _u32(raw, DESCRIPTOR_CATEGORY_OFFSET) == STATION_CLASS14_DESCRIPTOR_CLASS)
    class2_ids = sorted(
        index for index, raw in rows.items()
        if _u32(raw, DESCRIPTOR_CATEGORY_OFFSET) == STATION_CLASS2_DESCRIPTOR_CLASS)
    class3_ids = sorted(
        index for index, raw in rows.items()
        if _u32(raw, DESCRIPTOR_CATEGORY_OFFSET) == STATION_CLASS3_DESCRIPTOR_CLASS)
    class5_ids = sorted(
        index for index, raw in rows.items()
        if _u32(raw, DESCRIPTOR_CATEGORY_OFFSET) == STATION_CLASS5_DESCRIPTOR_CLASS)
    class12_ids = sorted(
        index for index, raw in rows.items()
        if _u32(raw, DESCRIPTOR_CATEGORY_OFFSET) == STATION_CLASS12_DESCRIPTOR_CLASS)
    digest = hashlib.sha256(b"".join(rows[index] for index in sorted(rows))).hexdigest()
    return {
        "rows": rows,
        "class11_ids": class11_ids,
        "class14_ids": class14_ids,
        "class2_ids": class2_ids,
        "class3_ids": class3_ids,
        "class5_ids": class5_ids,
        "class12_ids": class12_ids,
        "private_row_candidate_ids": sorted(set(class11_ids) | set(class14_ids)),
        "geometry": {
            "physical_base_va": _hex32(DESCRIPTOR_PHYSICAL_TABLE_VA),
            "row_count": DESCRIPTOR_ROW_COUNT_PROVEN,
            "table_bytes": DESCRIPTOR_ROW_COUNT_PROVEN * DESCRIPTOR_STRIDE,
            "table_sha256": digest,
            "id_equals_index_all_rows": True,
            "row0_all_zero": row0_all_zero,
            "last_row_class": last_class,
            "next_domain_va": _hex32(DESCRIPTOR_NEXT_DOMAIN_VA),
            "next_domain_dword": next_dword,
            "next_domain_is_zero": next_dword == 0,
            "class11_ids": class11_ids,
            "class14_ids": class14_ids,
            "class2_ids": class2_ids,
            "class3_ids": class3_ids,
            "class5_ids": class5_ids,
            "class12_ids": class12_ids,
        },
    }


def _read_dispatch_case(pe: Any, category: int) -> Dict[str, Any]:
    """Reads the category's dispatch-row case DWORD from the source PE."""
    base = {
        "dispatch_table_va": _hex32(DISPATCH_TABLE_VA),
        "dispatch_row_stride": DISPATCH_STRIDE,
        "dispatch_row_bytes_read": DISPATCH_CASE_WIDTH,
        "category_u32": category,
        "captured_class_rows": DISPATCH_CAPTURED_CLASS_ROWS,
    }
    if not 0 <= category < DISPATCH_CAPTURED_CLASS_ROWS:
        return dict(base, **{
            "case": None,
            "case_source": "category_outside_captured_dispatch_index_domain",
            "dispatch_row_va": None,
            "dispatch_row_file_offset": None,
            "dispatch_row_raw_hex": None,
            "captured_case_map_crosscheck": "outside_captured_class_rows",
            "dispatch_note": (
                f"category {category} is outside the captured dispatch-row index "
                f"domain 0..{DISPATCH_CAPTURED_CLASS_ROWS - 1}; no dispatch row is "
                f"read and no case or payload routing is inferred"),
        })
    va = DISPATCH_TABLE_VA + category * DISPATCH_STRIDE
    read = _read_table_row(
        pe, va, 0, DISPATCH_CASE_WIDTH)
    if read["raw_bytes"] is None:
        return dict(base, **{
            "case": None,
            "case_source": "dispatch_row_not_file_backed",
            "dispatch_row_va": _hex32(va),
            "dispatch_row_file_offset": None,
            "dispatch_row_raw_hex": None,
            "captured_case_map_crosscheck": "unresolved",
            "dispatch_note": read["reason"],
        })
    case = _u32(read["raw_bytes"], DISPATCH_CASE_OFFSET)
    captured = CAPTURED_DISPATCH_CASE_BY_CLASS[category]
    return dict(base, **{
        "case": case,
        "case_source": "source_pe_dispatch_row_first_dword",
        "dispatch_row_va": _hex32(va),
        "dispatch_row_file_offset": read["file_offset"],
        "dispatch_row_raw_hex": read["raw_bytes"].hex(),
        "captured_case_map_crosscheck": (
            "matches_captured_evidence" if case == captured
            else "differs_from_captured_evidence"),
        "captured_case_value": captured,
        "dispatch_note": (
            "the case is the first DWORD of the source dispatch row; a difference "
            "from the captured map is reported, not corrected"),
    })


def _payload_rule(case: Optional[int], category: int) -> Dict[str, Any]:
    if case is None:
        return {
            "payload_disposition": "unresolved_no_dispatch_case",
            "payload_target_domain": None,
            "payload_target_base_va": None,
            "payload_target_stride": None,
            "payload_resolution": "dispatch_case_not_available",
            "payload_evidence_grade": "UNRESOLVED",
            "payload_note": (
                "the category dispatch row could not be read, so no proven payload "
                "routing exists; the raw payload value is kept"),
        }
    rule = CASE_RULES.get(case)
    if rule is None:
        return {
            "payload_disposition": "unresolved_unknown_case",
            "payload_target_domain": None,
            "payload_target_base_va": None,
            "payload_target_stride": None,
            "payload_resolution": "no_captured_payload_rule_for_case",
            "payload_evidence_grade": "UNRESOLVED",
            "payload_note": (
                f"case {case} (category {category}) has no captured payload-routing "
                f"rule; the raw payload value is kept and no target domain is "
                f"assigned"),
        }
    return {key: value for key, value in rule.items()}


# ---------------------------------------------------------------------------
# Class-2/3 construction dependencies (case 4/5), source-proven only
# ---------------------------------------------------------------------------
# The case-4/5 branches of FUN_0075F8A0 hand the descriptor's unaligned +0x12
# payload to the launcher/mortar construction path.  This module exports what
# the instructions prove for exactly the referenced class-2/3 descriptors and
# invents nothing else:
#
# * the dispatch chain (jump table 0x0075FBFC, case entries, payload loads at
#   0x0075FB48 / 0x0075FB78, constructor calls);
# * case 4's two construction-pool guards inside FUN_005C4D40.  Both are
#   indexed with the same IMUL stride 0x2A4 (0x005C4DB1/0x005C4DC4/0x005C4DDF):
#   0x00BF62DC is a byte element, 0x00BF6184 a DWORD element.  The guard row
#   bytes the payload actually selects are read and kept raw with UNKNOWN
#   semantics -- they are a real static dependency of the audited branch, and
#   their full-row meaning stays unknown;
# * the audited base constructors (FUN_005C0F70 / FUN_005C3550) store the id
#   at object+0x64 and register the object in the runtime hash registry
#   FUN_005C64D0.  That does not prove the domains have no static row table:
#   any later consumer reading a table through the stored id is not excluded
#   and is reported as an explicit unknown.
LAUNCHER_DISPATCH_EVIDENCE = {
    "dispatch_site": "0x0075F999..0x0075F9B3 (FUN_0075F8A0 switch)",
    "jump_table_va": "0x0075FBFC",
    "case4_entry": "0x0075FB39",
    "case4_payload_load": (
        "0x0075FB48 MOV ECX,dword ptr [EDI*0x4+0x00B94E52] (physical +0x12)"),
    "case4_call": (
        "0x0075FB59 CALL FUN_005C4D40; pushes 0x0075FB44..0x0075FB59: "
        "[ESI+0x5C], [ESI+0x60], [EBP+0xC], EAX=[ESI+0x64], ECX=[ESI+0x18], "
        "ESI, 4"),
    "case5_entry": "0x0075FB75",
    "case5_payload_load": (
        "0x0075FB78 MOV EDI,dword ptr [EDI*0x4+0x00B94E52] (physical +0x12)"),
    "case5_call": (
        "0x0075FB7F PUSH 0x68 / CALL FUN_0095A8D4; 0x0075FB9B CALL "
        "FUN_005C3550 with pushes EDI (payload id), ESI (vehicle), "
        "ESI=[ESI+0x5C]"),
    "entry_clamp": (
        "FUN_005C4D40 0x005C4D70..0x005C4D99: payload > 27 maps to 0 except "
        "payload 28, which becomes 15 or 16 from the param_5/random context; "
        "payload 0 returns null at 0x005C4DD7"),
    "pool_guards": {
        "byte_base_va": "0x00BF62DC",
        "byte_element": "u8 (CMP byte ptr at 0x005C4DB7/0x005C4E04)",
        "dword_base_va": "0x00BF6184",
        "dword_element": "u32 (CMP dword ptr at 0x005C4DCA/0x005C4DE5)",
        "index_stride": 0x2A4,
        "stride_evidence": (
            "both guards use the same IMUL reg,reg,0x2A4 at 0x005C4DB1, "
            "0x005C4DC4 and 0x005C4DDF; the decompiler's 0xA9 on 0x00BF6184 is "
            "a pointer-element-count artifact, not the byte stride"),
        "branch_wiring": (
            "0x00BF62DC[payload*0x2A4]==0 or param_8!=0 -> 0x68-byte small "
            "path (0x005C4F1B alloc, FUN_005C0F70); 0x00BF62DC[..]!=0 and "
            "param_8==0 -> 0x22C-byte large path (0x005C4E1C alloc, "
            "FUN_005C0F70 then FUN_00603290, vtable 0x00B9C8E4 at object+0); "
            "the 0x00BF6184 dword only decides whether the extra context gate "
            "0x00A9E320[payload*4] (0x005C4DF3..0x005C4DFE) runs before that "
            "compare"),
        "semantics": "UNKNOWN",
    },
    "id_store": (
        "FUN_005C0F70 / FUN_005C3550 store the id at object+0x64 "
        "(param_1[0x19]) and register the object in FUN_005C64D0's runtime "
        "hash registry (map at 0x00D62DE8)"),
    "open_unknowns": [
        "whether any later consumer re-reads a static table through the stored "
        "id (not excluded; not established)",
        "the meaning of the 0x00BF62DC/0x00BF6184 guard rows beyond the "
        "audited branch compare",
        "case-4's param_8 value on the FUN_0075F8A0 path (7 pushes only)",
        "any host crosswalk",
    ],
}


LAUNCHER_PARAMETER_TABLE = {
    "entity_type": "personnel_smallarm",
    "identity_domain": "CMBS.personnel_smallarm",
    "row_base_va": 0x00BF6160,
    "row_stride": 0x2A4,
    "tag_offset": 0x178,
    "guard_byte_offset": 0x17C,
    "guard_dword_offset": 0x24,
    "name_table_base_va": 0x00AEC644,
    "name_row_stride": 0x30,
    "getter_evidence": {
        "tag_getter": (
            "0x005C14C0 IMUL EAX,dword ptr [ECX+0x64],0x2A4; 0x005C14C8 MOV "
            "EAX,dword ptr [EAX+0x00BF62D8]; tag*0x30 + 0x00AEC644 is a "
            "NUL-terminated modelName the getter copies (reached through the "
            "smallarm vtable 0x00B9C484 +0x18)"),
        "guard_getters": (
            "FUN_005C4D40 0x005C4DB7 CMP byte [reg+0x00BF62DC] "
            "(row +0x17C) and 0x005C4DCA/0x005C4DE5 CMP dword [reg+0x00BF6184] "
            "(row +0x24), both after IMUL reg,reg,0x2A4"),
        "neighbor_getters": (
            "0x005C1500 dword [row+0x14] (0x00BF6174) and 0x005C1510 f32 "
            "[row+0x20] (0x00BF6180, the legacy smallarm view) read the same "
            "rows; not decoded here"),
    },
}

MORTAR_PARAMETER_TABLE = {
    "entity_type": "personnel_support_table_row",
    "identity_domain": "CMBS_support_table_index",
    "row_base_va": 0x00A9D494,
    "row_stride": 0x228,
    "raw_byte_offset": 0x1C,
    "name_offset": 0x1D,
    "getter_evidence": {
        "name_getter": (
            "0x005C3910 IMUL EDX,dword ptr [ECX+0x64],0x228; 0x005C3918 ADD "
            "EDX,0x00A9D4B1 (row +0x1D); copies the NUL-terminated name "
            "(reached through the mortar vtable 0x00B9BE0C +0x18)"),
        "byte_getter": (
            "0x005C3940 IMUL EAX,dword ptr [ECX+0x64],0x228; 0x005C3947 MOV "
            "AL,byte ptr [EAX+0x00A9D4B0] (row +0x1C)"),
        "canonical_consumer": (
            "source_personnel_dependency_records.py personnel_support_table_row "
            "reads the same rows' +0x00 f32 (FUN_0070B5E0 @0x0070B689/"
            "0x0070B68F, FUN_006DD9D0 @0x006DDA95/0x006DDA9C); +0x1C/+0x1D are "
            "different fields of the same rows, not a formation support domain"),
    },
}


def _read_nul_string(pe: Any, va: int, limit: int) -> Dict[str, Any]:
    """Reads one NUL-terminated string bounded by an exact byte window.

    The returned shape is uniform: ``value_ascii`` is present only when the
    getter's NUL was actually observed inside the window; an unterminated or
    unreadable window carries ``resolution: unresolved_*`` and no invented
    value (never an empty string, never a truncated name).
    """
    try:
        file_offset = pe.va_to_file_offset(va)
        raw = pe.read_bytes_at_va(va, limit)
    except ValueError as exc:
        return {"va": _hex32(va), "file_offset": None, "raw_hex": None,
                "terminated": None, "observed_width_bytes": None,
                "value_ascii": None, "resolution": "unresolved_read_failed",
                "reason": str(exc)}
    nul = raw.find(b"\x00")
    if nul < 0:
        return {"va": _hex32(va), "file_offset": file_offset,
                "raw_hex": raw.hex(), "terminated": False,
                "observed_width_bytes": None, "value_ascii": None,
                "resolution": (
                    "unresolved_no_nul_in_window: the getter's NUL is outside "
                    "the bounded window, so no name value is claimed and the "
                    "raw window bytes are kept"),
                "reason": None}
    return {"va": _hex32(va), "file_offset": file_offset,
            "raw_hex": raw[:nul + 1].hex(), "terminated": True,
            "observed_width_bytes": nul + 1, "value_ascii":
                raw[:nul].decode("ascii", "replace"),
            "resolution": "source_string_read", "reason": None}


def _launcher_parameter_row(pe: Any, payload: int) -> Dict[str, Any]:
    """Reads the smallarm-table row one class-2 payload actually selects.

    The FUN_005C4D40 entry clamp decides what the stored id selects: payload
    0 and payload > 28 produce no weapon object at all (a legal native empty
    state -- no parameter row is read, the raw payload value is kept and no
    row is claimed as selected); payload 28 is context-mapped to 15 or 16 by
    an unresolved random context, so its table row is an explicit unresolved
    context and neither raw value is claimed as selected.  Payloads 1..27
    select exactly the row below.
    """
    table = LAUNCHER_PARAMETER_TABLE
    row_va = table["row_base_va"] + payload * table["row_stride"]
    block: Dict[str, Any] = {
        "table": "personnel_smallarm",
        "row_base_va": _hex32(table["row_base_va"]),
        "row_stride": table["row_stride"],
        "payload_u32": payload,
        "row_va": _hex32(row_va),
        "row_id_domain": "same id domain as personnel_smallarm "
                         "(0x00BF6160 + id*0x2A4); no host crosswalk",
    }
    if payload == 0 or payload > 28:
        block["resolution"] = "native_no_weapon_object"
        block["resolution_note"] = (
            f"payload {payload} leaves FUN_005C4D40's entry clamp as 0: the "
            f"native path builds no weapon object and reads no parameter row; "
            f"this is the legal native empty state, not a missing record and "
            f"not a row read")
        return block
    if payload == 28:
        block["resolution"] = "unresolved_context_selection"
        block["resolution_note"] = (
            "payload 28 is context-mapped by FUN_005C4D40 to 15 or 16 from "
            "the param_5/random context (0x005C4D7A..0x005C4D99); the context "
            "value is not established, so neither row 15 nor row 16 nor the "
            "raw 28 is claimed as the selected row and no row is read")
        return block
    read = _read_table_row(pe, table["row_base_va"], payload,
                           table["row_stride"])
    if read["raw_bytes"] is None:
        block["row_read"] = {
            "file_offset": None, "raw_hex": None, "reason": read["reason"]}
        block["resolution"] = "unresolved_target_row"
        return block
    raw = read["raw_bytes"]
    tag = _u32(raw, table["tag_offset"])
    guard_byte = raw[table["guard_byte_offset"]]
    guard_dword = _u32(raw, table["guard_dword_offset"])
    name_read = _read_nul_string(
        pe, table["name_table_base_va"] + tag * table["name_row_stride"],
        table["name_row_stride"])
    fields = [
        {"offset": table["tag_offset"], "width": 4, "encoding": "u32",
         "name": "model_name_tag", "value": tag, "raw_hex":
             raw[table["tag_offset"]:table["tag_offset"] + 4].hex(),
         "evidence": "VERIFIED",
         "semantics": (
             "the tag the name getter multiplies by 0x30 into "
             "0x00AEC644; the getter is reached through the constructed "
             "object's vtable, so this is the row the stored id selects")},
        {"offset": table["guard_byte_offset"], "width": 1,
         "encoding": "u8", "name": "construction_guard_byte",
         "value": guard_byte, "raw_hex": bytes([guard_byte]).hex(),
         "evidence": "VERIFIED",
         "semantics": (
             "byte the launcher constructor compares at 0x00BF62DC; the "
             "branch semantics are in construction_dependencies.pool_"
             "guards, the byte's wider meaning is UNKNOWN")},
        {"offset": table["guard_dword_offset"], "width": 4,
         "encoding": "u32", "name": "construction_guard_dword",
         "value": guard_dword, "raw_hex":
             raw[table["guard_dword_offset"]:
                 table["guard_dword_offset"] + 4].hex(),
         "evidence": "VERIFIED",
         "semantics": (
             "dword the launcher constructor compares at 0x00BF6184; "
             "wider meaning UNKNOWN")},
    ]
    if name_read["resolution"] == "source_string_read":
        fields.append({
            "offset": None, "width": name_read["observed_width_bytes"],
            "encoding": "nul_ascii", "name": "model_name",
            "value": name_read["value_ascii"],
            "raw_hex": name_read["raw_hex"], "evidence": "VERIFIED",
            "semantics": (
                "the NUL-terminated modelName at 0x00AEC644 + tag*0x30 "
                "copied by getter 0x005C14C0 for this row's tag")})
    block["proven_fields"] = fields
    block["model_name_window"] = name_read
    block["resolution"] = (
        "source_row_read" if name_read["resolution"] == "source_string_read"
        else "source_row_read_name_unresolved")
    return block


def _mortar_parameter_row(pe: Any, payload: int) -> Dict[str, Any]:
    """Reads the support-table fields one class-3 payload actually selects."""
    table = MORTAR_PARAMETER_TABLE
    row_va = table["row_base_va"] + payload * table["row_stride"]
    block: Dict[str, Any] = {
        "table": "personnel_support_table_row",
        "row_base_va": _hex32(table["row_base_va"]),
        "row_stride": table["row_stride"],
        "payload_u32": payload,
        "row_va": _hex32(row_va),
        "row_id_domain": (
            "same id domain as personnel_support_table_row "
            "(0x00A9D494 + id*0x228); no host crosswalk and no formation "
            "type_tag support-domain reuse"),
    }
    read = _read_table_row(pe, table["row_base_va"], payload,
                           table["row_stride"])
    if read["raw_bytes"] is None:
        block["row_read"] = {
            "file_offset": None, "raw_hex": None, "reason": read["reason"]}
        block["resolution"] = "unresolved_target_row"
        return block
    raw = read["raw_bytes"]
    byte_value = raw[table["raw_byte_offset"]]
    name_read = _read_nul_string(
        pe, row_va + table["name_offset"],
        table["row_stride"] - table["name_offset"])
    fields = [
        {"offset": table["raw_byte_offset"], "width": 1, "encoding": "u8",
         "name": "raw_byte_plus_1C", "value": byte_value,
         "raw_hex": bytes([byte_value]).hex(), "evidence": "VERIFIED",
         "semantics": (
             "the byte getter 0x005C3940 returns for the stored id; its "
             "meaning is UNKNOWN")},
    ]
    if name_read["resolution"] == "source_string_read":
        fields.append({
            "offset": table["name_offset"],
            "width": name_read["observed_width_bytes"],
            "encoding": "nul_ascii", "name": "name_plus_1D",
            "value": name_read["value_ascii"],
            "raw_hex": name_read["raw_hex"], "evidence": "VERIFIED",
            "semantics": (
                "the NUL-terminated name getter 0x005C3910 copies for the "
                "stored id")})
    block["proven_fields"] = fields
    block["name_window"] = name_read
    block["resolution"] = (
        "source_row_read" if name_read["resolution"] == "source_string_read"
        else "source_row_read_name_unresolved")
    return block


def _construction_dependencies(
        pe: Any, category: int, payload: int) -> Optional[Dict[str, Any]]:
    """Exports the construction dependencies a referenced class-2/3 row proves.

    Only the referenced class-2/3 descriptors reach this function, keyed by
    their actual payload value -- no descriptor whitelist.  Case 4 follows
    FUN_005C4D40's entry clamp: payloads 1..27 read the smallarm-table row
    they select (tag +0x178, guard byte +0x17C, guard dword +0x24 and the
    tag's modelName); payload 0 and > 28 are the native no-weapon-object
    state and read no row; payload 28 stays an unresolved context selection.
    Case 5 reads the support-table byte (+0x1C) and name (+0x1D) getters'
    windows.  A non-file-backed row is reported as unresolved, never
    remapped and never filled from a host row.
    """
    evidence: Dict[str, Any] = {
        "dispatch": LAUNCHER_DISPATCH_EVIDENCE,
        "payload_u32": payload,
    }
    if category == STATION_CLASS2_DESCRIPTOR_CLASS:
        evidence["parameter_row"] = _launcher_parameter_row(pe, payload)
    elif category == STATION_CLASS3_DESCRIPTOR_CLASS:
        evidence["parameter_row"] = _mortar_parameter_row(pe, payload)
    return evidence


# ---------------------------------------------------------------------------
# Record builder
# ---------------------------------------------------------------------------


def _decoded_fields(raw_bytes: bytes) -> List[Dict[str, Any]]:
    from parser_cmbs import _field_entry

    return [
        _field_entry(
            raw_bytes,
            DESCRIPTOR_ROW_ID_OFFSET,
            DESCRIPTOR_ROW_ID_WIDTH,
            "u32",
            "row_id[+0x00]",
            _u32(raw_bytes, DESCRIPTOR_ROW_ID_OFFSET),
            "VERIFIED",
            "id-first row identifier at physical +0x00.  In both title tables it "
            "equals the row index for every row; source FUN_0076CCF0 @0x0076DD85 "
            "compares it to 0x4B and host FUN_00765080 @0x00766115 compares it to "
            "0x69.  It is a table-index-domain value, not the class-local payload "
            "and not a host crosswalk"),
        _field_entry(
            raw_bytes,
            DESCRIPTOR_CATEGORY_OFFSET,
            DESCRIPTOR_CATEGORY_WIDTH,
            "u32",
            "category[+0x04]",
            _u32(raw_bytes, DESCRIPTOR_CATEGORY_OFFSET),
            "VERIFIED",
            "class/category selector at physical +0x04, which is the leading "
            "DWORD the station consumers index at class base 0x00B94E44. " +
            CATEGORY_NOTE +
            " The value is a title-local category code and not a host class value",
        ),
        _field_entry(
            raw_bytes,
            DESCRIPTOR_PAYLOAD_OFFSET,
            DESCRIPTOR_PAYLOAD_WIDTH,
            "u32",
            "category_local_payload_index[+0x12]",
            _u32(raw_bytes, DESCRIPTOR_PAYLOAD_OFFSET),
            "VERIFIED",
            "category-local payload/index DWORD at the unaligned physical +0x12 "
            "(class base +0x0E). " + PAYLOAD_WIDTH_NOTE +
            " Its meaning depends on the dispatched category and it is not a "
            "universal weapon, primary or ammunition id",
        ),
    ]


def _unproven_field_observations(raw_bytes: bytes) -> List[Dict[str, Any]]:
    observations = []
    for spec in OBSERVED_PAIRED_FIELD_SPECS:
        offset = spec["offset"]
        width = spec["width"]
        if spec["encoding"] == "f32":
            value = _finite_float(struct.unpack_from("<f", raw_bytes, offset)[0])
        elif width == 1:
            value = raw_bytes[offset]
        else:
            value = _u32(raw_bytes, offset)
        observations.append({
            "offset": offset,
            "width": width,
            "encoding": spec["encoding"],
            "raw_hex": raw_bytes[offset:offset + width].hex(),
            "value": value,
            "source_field_ownership": "NOT_ASSERTED",
            "host_reference": spec["host_reference"],
            "note": spec["note"],
        })
    return observations


def _build_descriptor_record(pe: Any, read: Dict[str, Any], index: int,
                             referrers: List[Dict[str, Any]],
                             dispatch: Dict[str, Any]) -> Dict[str, Any]:
    from parser_cmbs import (
        _build_field_accounting,
        _source_field_record,
    )

    raw_bytes = read["raw_bytes"]
    row_id = _u32(raw_bytes, DESCRIPTOR_ROW_ID_OFFSET)
    category = _u32(raw_bytes, DESCRIPTOR_CATEGORY_OFFSET)
    payload = _u32(raw_bytes, DESCRIPTOR_PAYLOAD_OFFSET)
    fields = _decoded_fields(raw_bytes)
    accounting = _build_field_accounting(
        raw_bytes,
        fields,
        span_notes=[
            (0x08, 0x12,
             "descriptor +0x08..+0x11: fam(+0x08) and f08(+0x0C) have captured "
             "source reads (FUN_006D9990 @0x006D9D4D/@0x006DA06E; the DIVSS sites "
             "0x00785ED7/0x007861B9/0x00786FF0/0x007870CF), but the converter does "
             "not claim their semantics; the byte gates +0x10/+0x11 have no captured "
             "source read at all.  No source field ownership is asserted here; the "
             "raw bytes are preserved and the observations are listed separately"),
            (0x16, DESCRIPTOR_STRIDE,
             "descriptor +0x16..+0x1B: d12 is the DWORD at +0x16 (source "
             "FUN_00792CB0 @0x0079370C; host FUN_0078B1D0 @0x0078BC2F), c16 is the "
             "BYTE at +0x1A (source FUN_00768D70 @0x00768EF7; host FUN_00761130 "
             "@0x0076127E), and +0x1B is a trailing byte with no captured consumer.  "
             "The raw bytes are preserved and no source field ownership is asserted"),
        ],
    )
    note = (
        f"canonical source record for CMBS vehicle-station descriptor {index}, the "
        f"28-byte id-first physical row at VA 0x{read['va']:08X} (file offset "
        f"0x{read['file_offset']:X}); physical +0x00 id, +0x04 class and the "
        f"unaligned +0x12 payload DWORD are consumer-proven fields, every other "
        f"byte is raw/UNKNOWN; the row is emitted once and keeps all "
        f"{len(referrers)} referencing station slot(s)")
    record = _source_field_record(
        ENTITY_TYPE, index, read["va"], read["file_offset"], raw_bytes,
        accounting, note)
    record["extractor"] = EXTRACTOR
    record["identity_domain"] = IDENTITY_DOMAIN
    record["row_id"] = row_id
    record["row_id_equals_source_index"] = row_id == index
    record["category"] = category
    record["category_local_payload_index"] = payload
    record["category_dispatch"] = dict(
        dispatch,
        payload_index_raw_u32=payload,
        **_payload_rule(dispatch.get("case"), category))
    if category in (STATION_CLASS2_DESCRIPTOR_CLASS,
                    STATION_CLASS3_DESCRIPTOR_CLASS):
        record["construction_dependencies"] = _construction_dependencies(
            pe, category, payload)
    record["unproven_field_observations"] = _unproven_field_observations(raw_bytes)
    record["row_geometry"] = {
        "identity_domain": IDENTITY_DOMAIN,
        "row_base_va": _hex32(DESCRIPTOR_PHYSICAL_TABLE_VA),
        "row_class_base_va": _hex32(DESCRIPTOR_TABLE_VA),
        "row_stride_bytes": DESCRIPTOR_STRIDE,
        "canonical_raw_bytes": DESCRIPTOR_STRIDE,
        "row_count_proven": DESCRIPTOR_ROW_COUNT_PROVEN,
        "row_id": {
            "offset": DESCRIPTOR_ROW_ID_OFFSET,
            "width": DESCRIPTOR_ROW_ID_WIDTH,
            "value": row_id,
            "equals_source_index": row_id == index,
        },
        "consumer_payload": {
            "offset": DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET,
            "bytes": DESCRIPTOR_CONSUMER_PAYLOAD_BYTES,
            "note": (
                "class..c16 as a host consumer reads it; the id at +0x00 is the "
                "row index domain and is not part of this payload"),
        },
        "count_scope": "referenced_indices",
        "decoded_offsets": [
            {"offset": DESCRIPTOR_ROW_ID_OFFSET,
             "width": DESCRIPTOR_ROW_ID_WIDTH},
            {"offset": DESCRIPTOR_CATEGORY_OFFSET,
             "width": DESCRIPTOR_CATEGORY_WIDTH},
            {"offset": DESCRIPTOR_PAYLOAD_OFFSET, "width": DESCRIPTOR_PAYLOAD_WIDTH},
        ],
        "unread_ranges_outside_canonical_raw": "none: the complete 28-byte row is read",
    }
    # The parser owns the canonical ``source_references`` envelope; the module
    # publishes the edges it proved under ``referrers`` so the wiring adds the
    # inverse vehicle-side edges from the same objects.
    record["referrers"] = referrers
    record["referrer_count"] = len(referrers)
    return record


# ---------------------------------------------------------------------------
# Private descriptor rows (class 11 APS, class 1 primary-selector, class 14
# scalar magnitude)
# ---------------------------------------------------------------------------
# The host station descriptor table is id-first at 0x00B8E770 (class base
# 0x00B8E774), 109 rows: `[id u32][class u32][fam u32][f08 f32][c0C u8]
# [c0D u8][payload DWORD at +0x12][d12 DWORD at +0x16][c16 u8 at +0x1A]
# [trailing u8 at +0x1B]`.  It holds no class-11 row (0 of 109), while the
# source table at 0x00B94E40 (class base 0x00B94E44) carries exactly descriptors
# 58..61 (fam 29/29/31/30, payload 1..4) among its 79 proven rows.
#
# The host mechanism is proven: FUN_00757B80 case 2 (0x00757D50..0x00757D71)
# reads the unaligned payload DWORD at class base +0x0E (physical +0x12), copies
# *(u32*)(0x00ADA72C + payload*0x30) into station slot +8 and sets
# vehicle+0x1D7; FUN_0078E930 gates on class == 0xB; FUN_0078E9B0 is the full
# detect/intercept chain over the 0x30-stride parameter table at 0x00ADA714.
#
# Every private row is a physical 28-byte row: the id at +0x00 is the appended
# union index the runtime installer assigns (the native consumers index
# class_base + id*0x1C, so the id must be the row's own index), and the 24 bytes
# from +0x04 are the source row's class..+0x1B payload.  A 28-byte read at
# the source class base is NOT that row: it ends on the next row's id.  Only
# rows whose payload DWORD's high half is zero and whose class is one of the
# proven private classes are emitted; everything else stays blocked with an
# explicit gap.
#
# Three classes share this document and one ordinal sequence:
#
# * class 11 (APS): the payload index selects one of the proven 0x30-byte host
#   parameter rows, so the 24 payload bytes are copied verbatim.
# * class 1 (HeavyGun): the payload DWORD's low 16 bits are fed to the class-1
#   primary factory (source FUN_005c4b80, host FUN_005be870), which resolves a
#   title-local primary row through its alias/chain layer.  A target *appended*
#   row cannot be named by an ordinal a native selector produces, so the row is
#   emitted only when the primary producer's binding names a complete private
#   primary row and supplies its reference tag: the low 16 bits become that tag
#   (0x8000 + ordinal - 118, see PRIMARY_REFERENCE_TAG_BASE) and the exact tag
#   resolver maps it to the physical ordinal at the factory join.  The high
#   half and every other payload byte stay the source bytes.  The physical
#   ordinal is NOT written here: as a factory input it would land on the alias
#   table (0x77..0x84) or the 0x278-stride chain and select a different row.
#   The source persistent key is never written either; the tag is the only
#   carrier and the key is a separate identity domain.
#
# Class-1 rows additionally verify the binding against the private primary
# row's raw 512 bytes (ordinal, key, +0x180 enable gate, digest), so a prepared
# descriptor row is never emitted for a row whose bytes no longer match.
#
# * class 14 (scalar magnitude): the payload DWORD is a load/weight value, read
#   in full by host FUN_00788810 (0x00788A88), floored at 2000 (0x00788B57) and
#   compared with 22800.0 (0x0078E652 over 0x00BADB28); the CMBS mirror
#   FUN_007902B0 (0x00790528, clamp 0x007905F7, 0x00BB00F0) carries the same
#   constants byte-for-byte.  Nothing is converted: the 24 payload bytes are
#   copied verbatim and only the id domain changes.  Four of the five source
#   rows (45..48) are the host rows 69..72 byte-for-byte apart from the id; the
#   fifth (49, 20000) has no host row and is carried as the same magnitude.  See
#   the CLASS14_* block below for the census and the high-half domain rule.
#
# The parameter rows need no conversion: the host and source 5x48-byte tables
# are byte-identical (240 bytes; host 0x00ADA714, source 0x00AF1354; the domain
# ends at +0xF0).  The host table's append position past row 108 is not free:
# row 109 would start at 0x00B8F35C and overlap the float table at 0x00B8F360
# (FUN_0077F200 @0x0077FE51), so the runtime union installer must relocate the
# table; the producer never bakes an index.

STATION_PRIVATE_DESCRIPTOR_SCHEMA = "aio.station-private-descriptors.v2"
STATION_PRIVATE_DESCRIPTOR_EXTRACTOR = "source_station_records.py"
PRIVATE_STATION_DESCRIPTOR_REFERENCE_BASE = 0x41000000
PRIVATE_STATION_DESCRIPTOR_ORDINAL_MAX = 0x0FFF
STATION_PRIVATE_DESCRIPTOR_STATUS = "prepared_offline_row"
APS_CLASS = 11
STATION_CLASS2_DESCRIPTOR_CLASS = 2
STATION_CLASS3_DESCRIPTOR_CLASS = 3
STATION_CLASS5_DESCRIPTOR_CLASS = 5
STATION_CLASS12_DESCRIPTOR_CLASS = 12

# Class-1 station descriptors select a primary row; see the comment above.
STATION_CLASS1_DESCRIPTOR_CLASS = 1
PRIMARY_BINDINGS_SCHEMA = "aio.primary-native-row-bindings.v1"
PRIMARY_REFERENCE_TAG_BASE = 0x8000
PRIMARY_REFERENCE_ANCHOR_ORDINAL = 118
PRIMARY_REFERENCE_TAG_MAX = 0xFFFF
PRIMARY_PRIVATE_ROW_BYTES = 0x200
PRIMARY_PRIVATE_ROW_ORDINAL_OFFSET = 0x00
PRIMARY_PRIVATE_ROW_KEY_OFFSET = 0x04
PRIMARY_PRIVATE_ROW_KEY_MAX = 0x7FFF
PRIMARY_PRIVATE_ROW_GATE_OFFSET = 0x180
CLASS1_BINDING_STATUS_PRIVATE = "private_row"
APS_PARAMETER_TABLE_HOST_VA = 0x00ADA714
APS_PARAMETER_TABLE_SOURCE_VA = 0x00AF1354
APS_PARAMETER_STRIDE = 0x30
APS_PARAMETER_ROW_BYTES = 0x30
APS_PARAMETER_ROWS_PROVEN = 5
APS_PARAMETER_DOMAIN_BYTES = APS_PARAMETER_STRIDE * APS_PARAMETER_ROWS_PROVEN  # 0xF0
APS_PARAMETER_ROW_INDEX_MAX = APS_PARAMETER_ROWS_PROVEN - 1

# Host station descriptor table (CMSF2).  Id-first 109 rows; the table ends at
# 0x00B8F35C, where four zero bytes precede a referenced float table at
# 0x00B8F360 (FUN_0077F200 @0x0077FE51 reads [EAX*4+0xB8F360] after
# LEA EAX,[EAX+EAX*2], i.e. a 0xC-stride record).  A row 109 starting at
# 0x00B8F35C would overwrite both, so an in-place append is impossible.
HOST_STATION_DESCRIPTOR_PHYSICAL_BASE = 0x00B8E770
HOST_STATION_DESCRIPTOR_CLASS_BASE = 0x00B8E774
HOST_STATION_DESCRIPTOR_ROW_COUNT = 109
HOST_STATION_DESCRIPTOR_TABLE_END = 0x00B8F35C
HOST_STATION_DESCRIPTOR_SUCCESSOR_TABLE = 0x00B8F360

# Live read 2026-11-07 (Ghidra read_memory, both programs): the 240 bytes
# [0x00ADA714,0x00ADA804) and [0x00AF1354,0x00AF1444) are byte-identical.  The
# digests make the claim checkable without carrying the bytes here.
APS_PARAMETER_ROW_EQUALITY = {
    "rows": APS_PARAMETER_ROWS_PROVEN,
    "row_bytes": APS_PARAMETER_ROW_BYTES,
    "domain_bytes": APS_PARAMETER_DOMAIN_BYTES,
    "host_base_va": "0x%08X" % APS_PARAMETER_TABLE_HOST_VA,
    "source_base_va": "0x%08X" % APS_PARAMETER_TABLE_SOURCE_VA,
    "byte_identical": True,
    "sha256": "eed279568ba03f130aaafd370d58a6d15c72976cfc39951b131031faad633c14",
    "beyond_domain": (
        "host 0x00ADA804 and source 0x00AF1444 are zero padding; the item record "
        "domain starts at +0x110 and is not a parameter row"),
    "note": (
        "parameter-row equality is not a descriptor-row identity claim; the "
        "descriptor rows themselves are title-local"),
}

APS_PRIVATE_DESCRIPTOR_EVIDENCE = {
    "physical_row_layout": (
        "id-first 28B: +0x00 id u32, +0x04 class u32, +0x08 fam u32, +0x0C f08 "
        "f32, +0x10 c0C u8, +0x11 c0D u8, +0x12 payload DWORD (unaligned; low 16 "
        "bits are the index), +0x16 d12 DWORD, +0x1A c16 u8, +0x1B trailing u8.  "
        "The class base 0x00B8E774/0x00B94E44 is +0x04 inside the same row"),
    "host_dispatch": (
        "FUN_00757B80 case 2 @0x00757D50..0x00757D71: MOV EAX,dword "
        "[EDI*4+0xB8E782] (class base +0x0E = physical +0x12); *0x30; "
        "MOV EAX,[EAX+0xADA72C] (parameter +0x18 seed) -> slot +8; "
        "vehicle+0x1D7 = 1"),
    "host_availability": (
        "FUN_007608F0 @0x00760931 reads B8E774[desc*0x1C] and case 2 requires "
        "slot+8 > 0; FUN_0078E930 matches the class field == 0xB"),
    "host_intercept_chain": (
        "FUN_0078E9B0: cooldown vs 0x00E54A94+0x10; flyer walk; azimuth "
        "0x00ADA714, pitch 0x00ADA718, probability 0x00ADA71C, radius 0x00ADA720, "
        "distance-squared 0x00ADA724/0x00ADA728, all at payload*0x30; intercept "
        "consumes slot+8 and calls FUN_0069A330; sole caller FUN_007A67B0"),
    "host_class_aggregation": (
        "FUN_00765080 case 0xB @0x0076608A reads [0x00ADA73C + payload*0x30] "
        "(parameter +0x28); case 0x10 @0x00766115 compares the row id at "
        "0x00B8E770 to 0x69, which is why a private row must carry its own id"),
    "source_row_layout": (
        "id-first 28B at 0x00B94E40; id read at [0x00B94E40+idx*0x1C] "
        "(FUN_0076CCF0 @0x0076DD85), class at [0x00B94E44+idx*0x1C] (28 sites), "
        "payload DWORD at [0x00B94E52+idx*0x1C] (28 sites), d12 at "
        "[0x00B94E56+idx*0x1C] (FUN_00792CB0 @0x0079370C), c16 byte at "
        "[0x00B94E5A+idx*0x1C] (FUN_00768D70 @0x00768EF7)"),
    "source_row_extent": (
        "79 rows, ids 0..78; row 78 class 9; 0x00B956E4 is the next domain's zero "
        "sentinel and is not row 79"),
    "source_parameter_table": (
        "FUN_007964E0 @0x0079657D..0x00796590 reads the physical +0x12 DWORD, "
        "multiplies by 0x30 and reads 0x00AF1354 + payload*0x30"),
    "parameter_rows": APS_PARAMETER_ROW_EQUALITY,
    "host_table_bounds": (
        "109 id-first rows [0x00B8E770,0x00B8F35C); 0x00B8F35C is four zero bytes "
        "and 0x00B8F360 is a referenced float table (FUN_0077F200 @0x0077FE51).  "
        "Row 109 would start at 0x00B8F35C and overlap it: no in-place append"),
    "runtime_consumer_contract": (
        "pack data/station_descriptor_rows.json schema "
        "aio.cmx2.station-descriptor-rows.v1: payload_hex = the row's 24 bytes "
        "after the id; ShadowTable composes [109+i][payload], "
        "InstallStationDescriptorTableUnion verifies id == 109+i, and the "
        "0x41000000+ordinal references are rewritten by "
        "BindStationDescriptorReferences"),
    "runtime_unverified": [
        "no production pack has installed these rows yet",
        "no +0x1B consumer exists on either table; the byte is copied verbatim",
        "static evidence only: no game launch, attach, debug or deployment",
    ],
}


CLASS1_PRIVATE_DESCRIPTOR_EVIDENCE = {
    "payload_dword": (
        "physical +0x12 (class base +0x0E), one unaligned DWORD; the class-1 "
        "factory loads it and the low 16 bits are the factory selector.  A "
        "private row replaces exactly those two bytes with the primary producer's "
        "reference tag and keeps the high half and every other payload byte"),
    "target_factory": (
        "FUN_005be870 (CMSF2): while (index > 0x84) index = "
        "*(u32*)(0x00AD9364 + (index-0x85)*0x278); if (index > 0x76) index = "
        "*(u32*)(0x00AD8D28 + index*0xC); row = 0x00BF3D40 + index*0x200.  The "
        "captured 0x77..0x84 alias cells resolve to existing rows and every "
        "0x85..0x9F input walks the chain table, so a physical ordinal of 118.. "
        "cannot be a legal native selector"),
    "source_factory": (
        "FUN_005c4b80 (CMBS) has the same loop shape over 0x57/0x3E/0x2D8; the "
        "source selector itself is title-local and is never written to the host "
        "row"),
    "tag_domain": {
        "base": "0x%08X" % PRIMARY_REFERENCE_TAG_BASE,
        "anchor_ordinal": PRIMARY_REFERENCE_ANCHOR_ORDINAL,
        "encoding": "0x8000 + (physical_ordinal - 118)",
        "carrier": "class-1 station descriptor +0x0E payload low 16 bits",
        "rule": (
            "the exact tag resolver maps a table key to the physical ordinal "
            "before the factory writes +0x5C; the tag is never a native selector "
            "and never the persistent key"),
    },
    "raw_row_verification": (
        "the binding's target block carries the private row's 512 bytes and "
        "digest; the producer re-reads ordinal +0x00, signed-16-bit key +0x04, "
        "enable gate +0x180 and the digest before emitting the descriptor row.  "
        "A binding whose bytes no longer match blocks instead of shipping a "
        "stale selector"),
    "rejects": [
        "the physical ordinal as the payload selector (alias/chain resolution)",
        "the source persistent key as the payload selector (different domain)",
        "a host native row as a substitute for a blocked private row",
        "emitting a row for a binding that is not private_row_complete",
    ],
}


# ---------------------------------------------------------------------------
# Class-14 scalar-magnitude station descriptors
# ---------------------------------------------------------------------------
# Class 14 is the third private-row class, and it is the only one whose payload
# is a *value* rather than an identity: the 4-byte unaligned DWORD at physical
# +0x12 (class base +0x0E) is a load/weight magnitude that the consumer floors at
# 2000 and compares against 22800.0.  It is never used as an index into any
# table, so there is nothing to crosswalk: the source 24 payload bytes are
# carried verbatim and only the id domain changes (the installer assigns the
# union index).
#
# Authoritative decoding: Ghidra's decompiler over both open project programs
# (``CM Shock Force 2.exe`` and ``cmbs_unpacked.exe``; both functions are 861
# bytes and structurally identical).  The consumer's own decompiled body:
#   - it walks the vehicle's 20-station list and, per station, the 3-entry
#     cross-station reference list B (host station base 0x15EE + 0x2E = 0x161C;
#     source 0x16C6 + 0x2E = 0x16F4) whose first DWORD is a descriptor id;
#   - ``if (*(int *)(&DAT_00b8e774 + iVar3 * 0x1c) == 0xe)``        [host]
#     ``if (*(int *)(&DAT_00b94e44 + iVar3 * 0x1c) == 0xe)``        [source]
#     is the class gate (the class field, i.e. physical +0x04);
#   - ``uVar4 = *(uint *)(&DAT_00b8e782 + *piVar8 * 0x1c);``        [host]
#     ``uVar4 = *(uint *)(&DAT_00b94e52 + *piVar8 * 0x1c);``        [source]
#     is the 4-byte unaligned payload load at physical +0x12;
#   - ``if (uVar4 < 2000) { uVar4 = 2000; } return uVar4;`` is the floor and the
#     return value (a prior ``uVar4 += 6000`` applies only when a third argument
#     matches the station's key/subkey pair).
#   Host caller ``FUN_0078dd50`` then does
#   ``param_1 = FUN_00788810(...); ... ((double)(int)param_1 <= 22800.0)`` and
#   stores the value (or 0x2EE0 when it exceeds the threshold) as the station
#   timer/load, so the field is a magnitude with a threshold branch.
# Listing cross-evidence (same sites, de-duplicated in
# ``aio/.tmp/CompleteFormation-20261106/run/work/evidence/
# station_operand_span_20261107.json``, program ``CM Shock Force 2.exe``,
# scope "Ghidra analyzed instruction operands"): ``0x00788A2B``
# ``CMP dword ptr [EAX*0x4 + 0xb8e774],0xe`` and ``0x00788A88``
# ``MOV ECX,dword ptr [ECX*0x4 + 0xb8e782]``; ``0x00788B57`` ``MOV EAX,0x7D0``;
# ``0x0078E652`` ``COMISD XMM0,[0x00BADB28]`` with the double 22800.0
# (``00 00 00 00 00 44 D6 40``).  The source mirror's sites are ``0x007904CB``,
# ``0x00790528``, ``0x007905F7`` and the identical double at ``0x00BB00F0``.
# Of the file's 28 payload-DWORD references, exactly two gate on class 0x0E
# (``0x00784271`` in ``FUN_00784150``, which then reads the c0C/c0D bytes, and
# ``0x00788A2B`` in ``FUN_00788810``, the only one followed by a payload load).
#
# Row census, read id-first from both images (28-byte physical rows, 2026-11-08):
# * source: ids 45..49, payloads 7500/10750/7000/5000/20000; every other payload
#   byte identical (class 14, fam 17, f08 1.0f, c0C 1, c0D 1, d12 0, c16 0,
#   trailing 0).
# * host: ids 69..72, payloads 7500/10750/7000/5000.  The 24-byte payload of
#   source 45/46/47/48 is byte-identical to host 69/70/71/72 (same sha256, see
#   CLASS14_HOST_ROW_PAYLOAD_SHA256); source 49's 20000 has no host row.
#   A class-window (28 bytes read at the class base) census is not used: under
#   that window the last four bytes are the NEXT row's id.
#
# The high-half rule below is a proven-range constraint on this class's rows in
# both title tables (4 host + 5 source rows all carry ``0x0000xxxx``), not a
# claim that the field is 16 bits wide and not a semantic upper bound: the
# consumer loads a full 32-bit magnitude, so a row with a nonzero high half is
# simply outside the observed domain and blocks instead of having its upper half
# reinterpreted as flags, a float or a second field.
STATION_CLASS14_DESCRIPTOR_CLASS = 14
CLASS14_PAYLOAD_SEMANTICS = "scalar_magnitude"
CLASS14_PAYLOAD_TRANSFORM = "verbatim"
CLASS14_CONSUMER_FUNCTION = "FUN_00788810"
CLASS14_CONSUMER_CLASS_GATE = "0x00788A2B CMP dword ptr [EAX*0x4 + 0xb8e774],0xe"
CLASS14_CONSUMER_PAYLOAD_READ = "0x00788A88 MOV ECX,dword ptr [ECX*0x4 + 0xb8e782]"
CLASS14_CONSUMER_CLAMP_SITE = "0x00788B57 MOV EAX,0x7D0"
CLASS14_CONSUMER_CLAMP_VALUE = 2000
CLASS14_CONSUMER_THRESHOLD_SITE = "0x0078E652 COMISD XMM0,[0x00BADB28]"
CLASS14_SHARED_THRESHOLD = 22800.0
CLASS14_SHARED_THRESHOLD_BYTES = "000000000044d640"
CLASS14_SOURCE_FUNCTION = "FUN_007902B0"
CLASS14_SOURCE_CLASS_GATE = "0x007904CB CMP dword ptr [EAX*0x4 + 0xb94e44],0xe"
CLASS14_SOURCE_PAYLOAD_READ = "0x00790528 MOV ECX,dword ptr [ECX*0x4 + 0xb94e52]"
CLASS14_SOURCE_CLAMP_SITE = "0x007905F7 MOV EAX,0x7D0"
CLASS14_SOURCE_THRESHOLD_VA = 0x00BB00F0
# The two payload-read sites a class-14 row's evidence block names (the exact
# addresses pack_builder and the converter compare against).
CLASS14_HOST_CONSUMER_VA = "0x00788A88"
CLASS14_SOURCE_CONSUMER_VA = "0x00790528"
CLASS14_PAYLOAD_HIGH_HALF_MASK = 0xFFFF0000
# Physical id-first census of the class-14 rows each image carries.
CLASS14_SOURCE_ROW_PAYLOADS = {45: 7500, 46: 10750, 47: 7000, 48: 5000, 49: 20000}
CLASS14_HOST_ROW_PAYLOADS = {69: 7500, 70: 10750, 71: 7000, 72: 5000}
# sha256 of the 24-byte payload (class..+0x1B) of the host rows; the source rows
# with the same digest are the same 24 bytes.
CLASS14_HOST_ROW_PAYLOAD_SHA256 = {
    69: "e9591299d484adde8b957d40d6ade283a5e2286d472117aaaa4ddf11017bc1b1",
    70: "6eaed41ce7d0436c67499a8e8cc49e06e0c316c8d927a2e66d9e00ddf3fde46e",
    71: "0e1476618fa2cc4fd38e9994dff867cb836ab7589472f0d0fcd2f4ee98d5c0ed",
    72: "228c9e1e1130d219a0a3e0dbb5c29ec9591f5789e891bf63cf749f09366e02f5",
}

CLASS14_PRIVATE_DESCRIPTOR_EVIDENCE = {
    "payload_dword": (
        "physical +0x12 (class base +0x0E), one 4-byte unaligned DWORD, read in "
        "full by both titles' class-14 consumer; the value is a scalar "
        "magnitude, not an index and not a reference"),
    "host_consumer": {
        "function": CLASS14_CONSUMER_FUNCTION,
        "class_gate": CLASS14_CONSUMER_CLASS_GATE,
        "payload_read": CLASS14_CONSUMER_PAYLOAD_READ,
        "clamp": f"{CLASS14_CONSUMER_CLAMP_SITE} (value < 2000 becomes 2000)",
        "threshold": f"{CLASS14_CONSUMER_THRESHOLD_SITE} = "
                     f"{CLASS14_SHARED_THRESHOLD}",
        "semantics": (
            "the function walks the station list and its 3-entry cross-station "
            "reference list B, gates on the class field == 0x0E, loads the full "
            "unaligned payload DWORD, adds 6000 only when a third argument matches "
            "the station key/subkey pair, floors the value at 2000 and returns it; "
            "caller FUN_0078dd50 compares the returned magnitude with 22800.0 and "
            "stores it (or 0x2EE0 above the threshold) as the station timer"),
        "ghidra": (
            "decompiled FUN_00788810 (CM Shock Force 2.exe, 861 bytes) during "
            "this round's static read; the file-backed listing sites are also "
            "recorded in aio/.tmp/CompleteFormation-20261106/run/work/evidence/"
            "station_operand_span_20261107.json (entries 0x00788a2b, 0x00788a88)"),
    },
    "source_mirror": {
        "function": CLASS14_SOURCE_FUNCTION,
        "class_gate": CLASS14_SOURCE_CLASS_GATE,
        "payload_read": CLASS14_SOURCE_PAYLOAD_READ,
        "clamp": CLASS14_SOURCE_CLAMP_SITE,
        "threshold_va": _hex32(CLASS14_SOURCE_THRESHOLD_VA),
        "threshold_bytes": CLASS14_SHARED_THRESHOLD_BYTES,
        "ghidra": (
            "decompiled FUN_007902b0 (cmbs_unpacked.exe, 861 bytes) during this "
            "round's static read: same class gate on 0x00B94E44, payload load at "
            "0x00B94E52, +6000 branch and `if (uVar4 < 2000) uVar4 = 2000` return, "
            "i.e. the host function's instruction-for-instruction mirror"),
        "threshold_note": (
            "the source double at 0x00BB00F0 is 22800.0 with the same eight bytes "
            "as the host 0x00BADB28; the source caller site was not re-decompiled "
            "this round, so the source threshold is cited from the recorded site "
            "list plus the shared constant bytes"),
    },
    "shared_scale": {
        "threshold_value": CLASS14_SHARED_THRESHOLD,
        "threshold_bytes_both_titles": CLASS14_SHARED_THRESHOLD_BYTES,
        "floor_value": CLASS14_CONSUMER_CLAMP_VALUE,
        "note": (
            "the 2000 floor and the 22800.0 double are byte-identical in both "
            "binaries, so carrying the source magnitude keeps the same branch "
            "behaviour"),
    },
    "source_rows": {
        "ids": sorted(CLASS14_SOURCE_ROW_PAYLOADS),
        "payloads": dict(sorted(CLASS14_SOURCE_ROW_PAYLOADS.items())),
        "layout": (
            "id-first 28B: class 14, fam 17, f08 1.0f, c0C 1, c0D 1, payload, "
            "d12 0, c16 0, trailing 0"),
    },
    "host_rows": {
        "ids": sorted(CLASS14_HOST_ROW_PAYLOADS),
        "payloads": dict(sorted(CLASS14_HOST_ROW_PAYLOADS.items())),
        "payload_sha256": dict(sorted(CLASS14_HOST_ROW_PAYLOAD_SHA256.items())),
        "identical_source_ids": {
            "45": 69, "46": 70, "47": 71, "48": 72,
        },
        "note": (
            "those four source rows are the host rows byte-for-byte apart from "
            "the id; the ids are never carried, the installer assigns the union "
            "index"),
    },
    "payload_high_half_rule": (
        "every class-14 row of both tables carries 0x0000xxxx at +0x12, so a "
        "nonzero high half is outside the proven row domain and blocks.  This is "
        "a proven-range check, not a 16-bit field-width claim and not a general "
        "upper bound on the magnitude: the consumer loads the full 32-bit value "
        "and floors it at 2000"),
    "rejects": [
        "class 14 as an index into any table (the only host reader is a magnitude "
        "comparison)",
        "the host row id (69..72) as an install id (the id domain is the union "
        "index)",
        "a host row as a substitute for source 49 (no host row carries 20000)",
        "any payload edit: the 24 bytes are copied verbatim",
        "class 2 / class 3 rows (no proven crosswalk; the same number is a "
        "different title-local launcher/mortar row)",
    ],
}

# Keys a class-14 row must never carry are enforced where the row is consumed:
# pack_builder's loader rejects payload_index / parameter_row_index /
# primary_reference_tag / primary_binding on a class-14 row, and
# vehicle_row_crosswalk's reader only accepts the class14_scalar block.

# ---------------------------------------------------------------------------
# Class-2 (launcher) station descriptor rows
# ---------------------------------------------------------------------------
# A class-2 station descriptor's payload DWORD is a *source smallarm table id*:
# the source launcher constructor FUN_005C4D40 reads
# [0x00B94E52 + id*0x1C] and, for 1..27, selects the smallarm-table row the id
# names (tag +0x178, guard byte +0x17C, guard dword +0x24 and the tag's
# modelName).  The host constructor reads the same DWORD as a *dense index* into
# the installed smallarm union table, so the private row's only transform is
# that one DWORD: the 24 payload bytes are the source bytes and its +0x0E DWORD
# (physical +0x12) becomes the same-run union row's own dense index.  The
# source bytes are kept beside it as ``source_payload_hex`` so both ends of the
# transform stay checkable and no other payload byte is ever touched.
STATION_CLASS2_UNION_SCHEMA = "aio.cmx2.smallarm-union.v1"
STATION_CLASS2_UNION_NATIVE_ROWS = 31
STATION_CLASS2_UNION_ROW_BYTES = 0x1CC
STATION_CLASS2_UNION_ROW_ID_OFFSET = 0x00
STATION_CLASS2_UNION_ROW_MODEL_TAG_OFFSET = 0x178
STATION_CLASS2_PAYLOAD_DWORD_OFFSET = (
    DESCRIPTOR_PAYLOAD_OFFSET - DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET)
# FUN_005C4D40's entry clamp, read from both titles: payload 1..27 selects a
# smallarm row, 0 and >28 are the native no-weapon-object state, and 28 is the
# one context selection the clamp leaves unresolved.
STATION_CLASS2_PAYLOAD_ROW_MIN = 1
STATION_CLASS2_PAYLOAD_ROW_MAX = 27
STATION_CLASS2_PAYLOAD_CONTEXT_UNRESOLVED = 28

STATION_CLASS2_PRIVATE_DESCRIPTOR_EVIDENCE = {
    "payload_dword": (
        "physical +0x12 (class base +0x0E), one 4-byte unaligned DWORD: the "
        "source bytes hold a source smallarm-table id; the installed private row "
        "holds the same-run smallarm union's dense index of the row that id "
        "names"),
    "source_consumer": {
        "function": "FUN_005C4D40",
        "payload_read": "0x00B94E52 + descriptor_id*0x1C (unaligned DWORD)",
        "entry_clamp": (
            "1..27 read the smallarm-table row the id selects; 0 and >28 are the "
            "no-weapon-object state; 28 is the unresolved context selection"),
        "row_fields": (
            "smallarm row +0x178 model tag index, +0x17C guard byte, +0x24 guard "
            "dword and the tag row's modelName"),
    },
    "host_consumer": {
        "semantics": (
            "the host launcher constructor reads the same DWORD as a dense index "
            "into the installed union: entry_count = 31 native rows + produced "
            "rows, and every index < entry_count must alias a real row"),
        "installer": (
            "InstallPersonnelSmallArmTableUnion(host_base, payload_base, "
            "entry_count)"),
        "evidence": (
            "pack data/smallarm_union.json loader_contract and "
            "aio.cmx2.station-descriptor-rows.v1 class-2 row contract"),
    },
    "transform": (
        "24 payload bytes copied from source physical +0x04..+0x1B; only the "
        "+0x0E DWORD is replaced by the union row index.  The untouched source "
        "payload travels as source_payload_hex and must still carry the bound "
        "source smallarm id at +0x0E"),
    "rejects": [
        "a union row the same-run document does not ship",
        "a union row whose producer left fields unresolved (runtime_ready false)",
        "a union row with no model asset/view for the tag index its row carries",
        "payload 0 or > 28 (the native no-weapon-object state)",
        "payload 28 (the unresolved context selection)",
        "any other payload byte edit; only the +0x0E DWORD moves",
    ],
}


def _index_smallarm_union_for_class2(
        document: Dict[str, Any], label: str,
) -> Dict[str, Any]:
    """Index the same-run smallarm union the class-2 rows bind to.

    Only the facts a station row is allowed to name are kept: the document's own
    entry count, the produced rows by source smallarm id (with their dense
    index and readiness), the model asset each tag view index resolves to, and
    the per-class target block.  Structural disagreement raises instead of
    degrading to "no target": a station row must never invent an index for a
    source row this union does not install.
    """
    if not isinstance(document, dict):
        raise ValueError(f"{label} is not a smallarm union object")
    if document.get("schema") != STATION_CLASS2_UNION_SCHEMA:
        raise ValueError(
            f"{label} declares schema {document.get('schema')!r}, not "
            f"{STATION_CLASS2_UNION_SCHEMA}")
    native_rows = document.get("native_rows")
    if native_rows != STATION_CLASS2_UNION_NATIVE_ROWS:
        raise ValueError(
            f"{label} declares native_rows {native_rows!r}, not "
            f"{STATION_CLASS2_UNION_NATIVE_ROWS}")
    rows = document.get("rows")
    if not isinstance(rows, list) or not rows:
        raise ValueError(f"{label} carries no produced rows")
    entry_count = STATION_CLASS2_UNION_NATIVE_ROWS + len(rows)
    declared_count = document.get("entry_count")
    if declared_count is not None and declared_count != entry_count:
        raise ValueError(
            f"{label} declares entry_count {declared_count!r}, not "
            f"{STATION_CLASS2_UNION_NATIVE_ROWS}+{len(rows)}={entry_count}")
    by_source: Dict[int, Dict[str, Any]] = {}
    for position, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ValueError(f"{label} row {position} is not an object")
        index = row.get("index")
        source_id = row.get("source_smallarm_id")
        if not _is_int(index):
            raise ValueError(f"{label} row {position} has no integer index")
        if index != STATION_CLASS2_UNION_NATIVE_ROWS + position:
            raise ValueError(
                f"{label} row {position} index {index!r} is not its dense host "
                f"index {STATION_CLASS2_UNION_NATIVE_ROWS + position}")
        if not _is_int(source_id, minimum=1):
            raise ValueError(
                f"{label} row {position} has no positive source_smallarm_id")
        if source_id in by_source:
            raise ValueError(
                f"{label} carries source smallarm {source_id} twice")
        row_hex = row.get("row_hex")
        if not isinstance(row_hex, str):
            raise ValueError(f"{label} row {position} carries no row_hex")
        try:
            row_bytes = bytes.fromhex(row_hex)
        except ValueError as exc:
            raise ValueError(f"{label} row {position} row_hex is not hex: {exc}")
        if len(row_bytes) != STATION_CLASS2_UNION_ROW_BYTES:
            raise ValueError(
                f"{label} row {position} is {len(row_bytes)} bytes, not one "
                f"0x{STATION_CLASS2_UNION_ROW_BYTES:X} smallarm row")
        row_id = _u32(row_bytes, STATION_CLASS2_UNION_ROW_ID_OFFSET)
        if row_id != index:
            raise ValueError(
                f"{label} row {position} carries row id {row_id}, not its dense "
                f"index {index}")
        by_source[source_id] = {
            "index": index,
            "source_smallarm_id": source_id,
            "runtime_ready": row.get("runtime_ready"),
            "unresolved_fields": row.get("unresolved_fields"),
            "unresolved_field_count": row.get("unresolved_field_count"),
            "model_tag_index": _u32(
                row_bytes, STATION_CLASS2_UNION_ROW_MODEL_TAG_OFFSET),
        }
    asset_tag_by_view: Dict[int, str] = {}
    for position, asset in enumerate(document.get("model_assets") or []):
        if not isinstance(asset, dict):
            raise ValueError(f"{label} model_assets[{position}] is not an object")
        view_index = asset.get("view_index")
        tag = asset.get("tag")
        if not _is_int(view_index) or not isinstance(tag, str) or not tag:
            raise ValueError(
                f"{label} model_assets[{position}] has no view_index/tag")
        asset_tag_by_view[view_index] = tag
    # A mounted-only tag keeps its union identity but intentionally ships no
    # model asset.  The union's own tag entries must declare that state
    # explicitly; an absent asset alone is never treated as "not required".
    identity_only_tag_by_view: Dict[int, Dict[str, Any]] = {}
    for position, entry in enumerate(document.get("tag_entries") or []):
        if not isinstance(entry, dict):
            raise ValueError(f"{label} tag_entries[{position}] is not an object")
        view_index = entry.get("target_tag_entry_index")
        if not _is_int(view_index):
            raise ValueError(
                f"{label} tag_entries[{position}] has no target_tag_entry_index")
        if entry.get("model_required") is False:
            identity_only_tag_by_view[view_index] = entry
    targets = document.get("d40_class_targets") or {}
    if not isinstance(targets, dict):
        raise ValueError(f"{label} d40_class_targets is not an object")
    return {
        "label": label,
        "schema": document.get("schema"),
        "entry_count": entry_count,
        "native_rows": STATION_CLASS2_UNION_NATIVE_ROWS,
        "by_source": by_source,
        "asset_tag_by_view": asset_tag_by_view,
        "identity_only_tag_by_view": identity_only_tag_by_view,
        "d40_class_targets": targets,
    }


def _prepare_class2_private_descriptor_row(
        descriptor_id: int, raw: bytes, union: Dict[str, Any] | None,
        ordinal: int,
) -> Tuple[Dict[str, Any] | None, List[str]]:
    """Build one class-2 launcher private row, or its exact blocking reasons.

    The row is emitted only when the same-run union this pack ships carries the
    source smallarm id the descriptor's own payload DWORD names and that union
    row is runtime_ready with no unresolved field.  A required target keeps the
    full model-stem/asset check.  An explicit sourced mounted-only target
    (``model_required: false``) needs no MDR: a nonzero tag must be declared in
    the union's identity-only tag entries, and a tag-zero target must carry no
    model stem at all.  Every other case is a typed reason: the vehicle keeps
    its blocked station field instead of receiving an index that would build a
    wrong weapon.
    """
    reasons: List[str] = []
    row_id = _u32(raw, DESCRIPTOR_ROW_ID_OFFSET)
    category = _u32(raw, DESCRIPTOR_CATEGORY_OFFSET)
    payload = _u32(raw, DESCRIPTOR_PAYLOAD_OFFSET)
    if row_id != descriptor_id:
        reasons.append(
            "descriptor_row_id_mismatch: the id-first row's +0x00 DWORD does not "
            "equal the source descriptor id")
    if category != STATION_CLASS2_DESCRIPTOR_CLASS:
        reasons.append(
            f"descriptor_class_not_class2: read {category}, expected "
            f"{STATION_CLASS2_DESCRIPTOR_CLASS}")
    if union is None:
        reasons.append(
            "class2_smallarm_union_not_supplied: a class-2 payload is a source "
            "smallarm id and the host reads it as a dense index into the "
            "installed union, so no row can be prepared without that union "
            "document")
        return None, reasons
    if payload < STATION_CLASS2_PAYLOAD_ROW_MIN or (
            payload > STATION_CLASS2_PAYLOAD_CONTEXT_UNRESOLVED):
        reasons.append(
            f"class2_payload_reads_no_smallarm_row: payload 0x{payload:08X} is "
            f"the native no-weapon-object state (FUN_005C4D40 reads a row only "
            f"for {STATION_CLASS2_PAYLOAD_ROW_MIN}.."
            f"{STATION_CLASS2_PAYLOAD_ROW_MAX})")
    elif payload == STATION_CLASS2_PAYLOAD_CONTEXT_UNRESOLVED:
        reasons.append(
            "class2_payload_context_selection_unresolved: payload 28 is the one "
            "entry the native clamp leaves as an unresolved context selection; "
            "no smallarm row and no union index can be named for it")
    union_row = union["by_source"].get(payload)
    if not reasons and union_row is None:
        reasons.append(
            f"class2_source_smallarm_{payload}_absent_from_union: the same-run "
            f"smallarm union {union['label']} ships no row for that source id, "
            f"so the class-2 payload has no installable target")
    if not reasons and union_row is not None:
        if union_row["runtime_ready"] is not True:
            reasons.append(
                f"class2_union_row_not_runtime_ready: union row "
                f"{union_row['index']} for source smallarm {payload} is not "
                f"runtime_ready, so its unresolved fields would build a wrong "
                f"or empty weapon")
        unresolved = union_row.get("unresolved_fields")
        unresolved_count = union_row.get("unresolved_field_count")
        if (isinstance(unresolved, list) and unresolved) or (
                _is_int(unresolved_count) and unresolved_count):
            reasons.append(
                f"class2_union_row_has_unresolved_fields: union row "
                f"{union_row['index']} for source smallarm {payload} carries "
                f"unresolved fields; the row is not a complete weapon")
        target = union["d40_class_targets"].get(str(payload))
        if not isinstance(target, dict):
            reasons.append(
                f"class2_union_class_target_missing: the union carries no "
                f"d40_class_targets entry for source smallarm {payload}")
        else:
            if target.get("runtime_ready") is not True:
                reasons.append(
                    f"class2_union_class_target_not_ready: the union's own "
                    f"source smallarm {payload} target is not runtime_ready")
            stem = target.get("target_model_stem")
            tag_index = union_row["model_tag_index"]
            model_required = target.get("model_required", True)
            if not isinstance(model_required, bool):
                reasons.append(
                    f"class2_union_class_target_model_required_not_boolean: the "
                    f"union's source smallarm {payload} target does not state a "
                    f"boolean model requirement")
            elif model_required:
                asset_tag = union["asset_tag_by_view"].get(tag_index)
                if not isinstance(stem, str) or not stem:
                    reasons.append(
                        f"class2_union_class_target_has_no_model_stem: source "
                        f"smallarm {payload} names no target model")
                elif asset_tag is None:
                    reasons.append(
                        f"class2_union_model_asset_missing: union row "
                        f"{union_row['index']} carries model tag index {tag_index}, "
                        f"which the same-run union ships no model asset for")
                elif asset_tag != stem:
                    reasons.append(
                        f"class2_union_model_asset_mismatch: union row "
                        f"{union_row['index']} tag index {tag_index} resolves to "
                        f"{asset_tag!r}, not the declared target model {stem!r}")
            else:
                # Explicit, sourced mounted-only target.  The union row and
                # identity stay, but the constructor never builds the model
                # rig.  The union must still declare that state; an absent
                # asset by itself is not a downgrade.
                tag_zero = target.get("tag_zero_mounted_only") is True
                if tag_zero:
                    if tag_index != 0:
                        reasons.append(
                            f"class2_union_tag_zero_row_names_nonzero_tag: source "
                            f"smallarm {payload} is declared mounted-only tag zero "
                            f"but union row {union_row['index']} carries tag index "
                            f"{tag_index}")
                    if stem not in (None, ""):
                        reasons.append(
                            f"class2_union_tag_zero_row_names_model_stem: source "
                            f"smallarm {payload} is declared mounted-only tag zero "
                            f"but names target model {stem!r}")
                elif tag_index == 0:
                    reasons.append(
                        f"class2_union_mounted_only_row_has_no_tag: source smallarm "
                        f"{payload} is declared mounted-only but union row "
                        f"{union_row['index']} carries tag index 0 without a "
                        f"tag-zero declaration")
                elif not isinstance(stem, str) or not stem:
                    reasons.append(
                        f"class2_union_mounted_only_row_has_no_model_stem: source "
                        f"smallarm {payload} is declared mounted-only but names no "
                        f"target model identity")
                else:
                    # The tag can be shared with a D40/personnel class, in
                    # which case its model asset exists and must match.  If no
                    # asset is declared, the union must explicitly declare the
                    # tag identity-only; an absent asset by itself is not a
                    # downgrade.
                    declared_asset = union["asset_tag_by_view"].get(tag_index)
                    if declared_asset is not None:
                        if declared_asset != stem:
                            reasons.append(
                                f"class2_union_model_asset_mismatch: union row "
                                f"{union_row['index']} tag index {tag_index} resolves "
                                f"to {declared_asset!r}, not the declared target model "
                                f"{stem!r}")
                    else:
                        identity_only = union["identity_only_tag_by_view"].get(tag_index)
                        if identity_only is None:
                            reasons.append(
                                f"class2_union_mounted_only_tag_not_declared: union row "
                                f"{union_row['index']} carries model tag index "
                                f"{tag_index}, but the same-run union declares neither a "
                                f"model asset nor an identity-only mounted-only tag")
                        else:
                            declared_tag = identity_only.get("tag")
                            if (isinstance(declared_tag, str) and declared_tag
                                    and declared_tag != stem):
                                reasons.append(
                                    f"class2_union_identity_only_tag_stem_mismatch: union "
                                    f"row {union_row['index']} tag index {tag_index} "
                                    f"declares {declared_tag!r}, not the target model "
                                    f"{stem!r}")
    if reasons:
        return None, reasons
    assert union_row is not None
    source_payload = raw[
        DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET:
        DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET + DESCRIPTOR_CONSUMER_PAYLOAD_BYTES]
    if len(source_payload) != DESCRIPTOR_CONSUMER_PAYLOAD_BYTES:
        raise AssertionError("descriptor consumer payload length")
    if _u32(source_payload, STATION_CLASS2_PAYLOAD_DWORD_OFFSET) != payload:
        raise AssertionError("class2 source payload DWORD position")
    target_row = union_row["index"]
    payload_bytes = bytearray(source_payload)
    payload_bytes[
        STATION_CLASS2_PAYLOAD_DWORD_OFFSET:
        STATION_CLASS2_PAYLOAD_DWORD_OFFSET + DESCRIPTOR_PAYLOAD_WIDTH] = (
            target_row.to_bytes(DESCRIPTOR_PAYLOAD_WIDTH, "little"))
    reference_value = PRIVATE_STATION_DESCRIPTOR_REFERENCE_BASE + ordinal
    row = {
        "descriptor_ordinal": ordinal,
        "descriptor_reference_value_u32": reference_value,
        "descriptor_reference_hex": "0x%08X" % reference_value,
        "source_descriptor_id": descriptor_id,
        "source_row_index": descriptor_id,
        "source_row_id_matches_index": True,
        "source_class_u32": category,
        "source_payload_index": payload,
        "source_smallarm_id": payload,
        "payload_hex": bytes(payload_bytes).hex(),
        "source_payload_hex": bytes(source_payload).hex(),
        "payload_bytes": DESCRIPTOR_CONSUMER_PAYLOAD_BYTES,
        "source_physical_row_hex": raw.hex(),
        "source_physical_row_bytes": DESCRIPTOR_STRIDE,
        "payload_transform": "smallarm_union_dense_index_replaces_payload_dword",
        "class2_smallarm_binding": {
            "source_smallarm_id": payload,
            "target_smallarm_union_row": target_row,
            "union_entry_count": union["entry_count"],
            "union_schema": union["schema"],
            "union_document": union["label"],
            "target_union_row_runtime_ready": True,
            "target_model_tag_index": union_row["model_tag_index"],
            "target_model_stem": union["d40_class_targets"][str(payload)][
                "target_model_stem"],
            "model_required": union["d40_class_targets"][str(payload)].get(
                "model_required", True),
            "model_asset_policy": (
                "REQUIRED" if union["d40_class_targets"][str(payload)].get(
                    "model_required", True)
                else "MOUNTED_ONLY_MODEL_NOT_REQUIRED"),
            "tag_zero_mounted_only": (
                union["d40_class_targets"][str(payload)].get(
                    "tag_zero_mounted_only") is True),
            "usage_basis": union["d40_class_targets"][str(payload)].get(
                "requirement_basis"),
            "payload_dword_offset": STATION_CLASS2_PAYLOAD_DWORD_OFFSET,
        },
        "payload_dword": {
            "offset": DESCRIPTOR_PAYLOAD_OFFSET,
            "width": DESCRIPTOR_PAYLOAD_WIDTH,
            "source_value_u32": payload,
            "install_value_u32": target_row,
            "note": (
                "the source DWORD is a source smallarm-table id; the installed "
                "row carries the same-run union's dense index of that row.  It "
                "is the only payload byte range the transform touches"),
        },
        "evidence": STATION_CLASS2_PRIVATE_DESCRIPTOR_EVIDENCE,
        "status": STATION_PRIVATE_DESCRIPTOR_STATUS,
        "runtime_ready": False,
    }
    return row, []


def _class2_private_reference(row: Dict[str, Any]) -> Dict[str, Any]:
    """The reference entry a class-2 row publishes to the vehicle converter."""
    return {
        "descriptor_ordinal": row["descriptor_ordinal"],
        "descriptor_reference_value_u32": row["descriptor_reference_value_u32"],
        "descriptor_reference_hex": row["descriptor_reference_hex"],
        "source_descriptor_id": row["source_descriptor_id"],
        "source_class_u32": row["source_class_u32"],
        "source_payload_index": row["source_payload_index"],
        "payload_hex": row["payload_hex"],
        "source_payload_hex": row["source_payload_hex"],
        "payload_bytes": row["payload_bytes"],
        "class2_smallarm_binding": row["class2_smallarm_binding"],
        "runtime_index_allocation": "runtime_cross_pack_union",
        "runtime_scope": (
            "offline conversion artifact only: the private row is not installed "
            "and the runtime descriptor-table read is not verified"),
        "row_ref": f"private_descriptors#/rows/{row['descriptor_ordinal']}",
    }


def _is_int(value: Any, minimum: Optional[int] = None,
            maximum: Optional[int] = None) -> bool:
    if isinstance(value, bool) or not isinstance(value, int):
        return False
    if minimum is not None and value < minimum:
        return False
    if maximum is not None and value > maximum:
        return False
    return True


def _index_class1_primary_bindings(
        document: Dict[str, Any],
) -> Tuple[Dict[int, Dict[str, Any]], Dict[int, Dict[str, Any]]]:
    """Index the primary producer's bindings by descriptor and source row.

    Only the two lookups a class-1 descriptor row needs are kept: the per
    descriptor binding and the per source row entry (whose ``target`` block
    carries the private row bytes).  A malformed document raises instead of
    degrading to "no bindings", because silently dropping the class-1 rows would
    look like a data condition rather than a producer error.
    """
    if not isinstance(document, dict):
        raise ValueError("class1 primary bindings must be a JSON object")
    if document.get("schema") != PRIMARY_BINDINGS_SCHEMA:
        raise ValueError(
            f"class1 primary bindings are not {PRIMARY_BINDINGS_SCHEMA}: "
            f"{document.get('schema')!r}")
    by_descriptor: Dict[int, Dict[str, Any]] = {}
    for index, binding in enumerate(document.get("class1_station_payload_bindings") or []):
        if not isinstance(binding, dict):
            raise ValueError(
                f"class1_station_payload_bindings[{index}] is not an object")
        descriptor_id = binding.get("source_descriptor_id")
        if not _is_int(descriptor_id, minimum=1):
            raise ValueError(
                f"class1_station_payload_bindings[{index}] has no valid "
                f"source_descriptor_id")
        if descriptor_id in by_descriptor:
            raise ValueError(
                f"class1 primary bindings bind descriptor {descriptor_id} twice")
        by_descriptor[descriptor_id] = binding
    rows: Dict[int, Dict[str, Any]] = {}
    for index, row in enumerate(document.get("rows") or []):
        if not isinstance(row, dict):
            raise ValueError(f"class1 primary bindings rows[{index}] is not an object")
        source_index = row.get("source_primary_index")
        if not _is_int(source_index, minimum=0):
            raise ValueError(
                f"class1 primary bindings rows[{index}] has no valid "
                f"source_primary_index")
        rows[source_index] = row
    return by_descriptor, rows


def _prepare_class1_private_descriptor_row(
        descriptor_id: int, raw: bytes, binding: Dict[str, Any] | None,
        primary_rows: Dict[int, Dict[str, Any]], ordinal: int,
) -> Tuple[Dict[str, Any] | None, List[str]]:
    """Build one class-1 private row, or the exact reasons it cannot be built."""
    reasons: List[str] = []
    row_id = _u32(raw, DESCRIPTOR_ROW_ID_OFFSET)
    category = _u32(raw, DESCRIPTOR_CATEGORY_OFFSET)
    payload = _u32(raw, DESCRIPTOR_PAYLOAD_OFFSET)
    source_selector = payload & 0xFFFF
    if row_id != descriptor_id:
        reasons.append(
            "descriptor_row_id_mismatch: the id-first row's +0x00 DWORD does not "
            "equal the source descriptor id")
    if category != STATION_CLASS1_DESCRIPTOR_CLASS:
        reasons.append(
            f"descriptor_class_not_class1: read {category}, expected "
            f"{STATION_CLASS1_DESCRIPTOR_CLASS}")
    if payload & 0xFFFF0000:
        reasons.append(
            "payload_dword_high_half_nonzero: the native reader loads the full "
            "DWORD, so only the low 16 bits may be replaced by the reference tag")
    if binding is None:
        reasons.append(
            "class1_primary_binding_missing: no class1_station_payload_bindings "
            "entry names a target primary row for this source descriptor")
        return None, reasons
    status = binding.get("status")
    if status != CLASS1_BINDING_STATUS_PRIVATE:
        blocked = sorted({
            str(entry.get("reason"))
            for entry in (binding.get("blocked_reasons") or [])
            if isinstance(entry, dict) and entry.get("reason")})
        reasons.append(
            f"class1_primary_binding_status_{status}: only a complete private "
            "primary row carries a reference tag; a host native row is not "
            "reused and an incomplete row is not substituted")
        if blocked:
            reasons.append(
                "class1_primary_binding_blocked: " + ", ".join(blocked))
        return None, reasons
    if binding.get("source_payload_ordinal") != source_selector:
        reasons.append(
            "class1_primary_binding_source_selector_mismatch: the binding names "
            f"source selector {binding.get('source_payload_ordinal')}, the row "
            f"carries {source_selector}")
    source_index = binding.get("source_primary_index")
    source_row = primary_rows.get(source_index) if _is_int(source_index, minimum=0) else None
    if source_row is None:
        reasons.append(
            "class1_primary_binding_source_row_missing: the binding names no "
            "readable source primary row")
    else:
        if source_row.get("source_persistent_key") != binding.get("source_persistent_key"):
            reasons.append(
                "class1_primary_binding_source_key_mismatch: the source row's "
                "+0x04 key differs from the binding")
        if (source_row.get("source_gate_byte_at_0x180")
                != binding.get("source_gate_byte_at_0x180")):
            reasons.append(
                "class1_primary_binding_source_gate_mismatch: the source row's "
                "+0x180 enable gate differs from the binding")
    target = binding.get("target_primary_ordinal")
    tag = binding.get("target_reference_value")
    key = binding.get("target_persistent_key")
    if not _is_int(target, minimum=PRIMARY_REFERENCE_ANCHOR_ORDINAL):
        reasons.append(
            "class1_primary_binding_target_ordinal_invalid: a private target row "
            f"starts at ordinal {PRIMARY_REFERENCE_ANCHOR_ORDINAL}")
    elif not _is_int(tag, minimum=0, maximum=PRIMARY_REFERENCE_TAG_MAX):
        reasons.append(
            "class1_primary_binding_reference_tag_invalid: the tag must fit the "
            "payload DWORD's low 16 bits")
    elif tag != PRIMARY_REFERENCE_TAG_BASE + target - PRIMARY_REFERENCE_ANCHOR_ORDINAL:
        reasons.append(
            "class1_primary_binding_reference_tag_not_encodable: the tag is not "
            f"0x{PRIMARY_REFERENCE_TAG_BASE:04X} + ordinal - "
            f"{PRIMARY_REFERENCE_ANCHOR_ORDINAL}")
    if not _is_int(key, minimum=1, maximum=PRIMARY_PRIVATE_ROW_KEY_MAX):
        reasons.append(
            "class1_primary_binding_target_key_invalid: the private key must be "
            "a positive signed-16-bit value")
    if binding.get("target_payload_ordinal") != tag:
        reasons.append(
            "class1_primary_binding_payload_ordinal_not_the_reference_tag: the "
            "payload carrier must hold the reference tag, not the physical ordinal")
    if binding.get("requires_selector_resolver") is not True:
        reasons.append(
            "class1_primary_binding_without_selector_resolver: a private tag is "
            "only legal through the exact tag resolver")
    condition = binding.get("target_condition_value")
    if condition is not None and condition != target:
        reasons.append(
            "class1_primary_binding_condition_value_not_physical: the "
            "object/condition ordinal must be the physical row ordinal")
    if source_row is not None:
        target_block = source_row.get("target")
        if not isinstance(target_block, dict):
            reasons.append(
                "class1_primary_target_row_missing: the source row carries no "
                "target block with the private row bytes")
        else:
            if target_block.get("kind") != "private_row":
                reasons.append(
                    f"class1_primary_target_kind_{target_block.get('kind')}: only "
                    "an appended private row is a valid class-1 target")
            if target_block.get("logical_ordinal") != target:
                reasons.append(
                    "class1_primary_target_logical_ordinal_mismatch")
            if target_block.get("target_primary_ordinal") != target:
                reasons.append(
                    "class1_primary_target_ordinal_mismatch")
            if target_block.get("target_persistent_key") != key:
                reasons.append(
                    "class1_primary_target_key_mismatch")
            if target_block.get("payload_ordinal") != tag:
                reasons.append(
                    "class1_primary_target_payload_ordinal_mismatch")
            if target_block.get("payload_reachable") is not True:
                reasons.append(
                    "class1_primary_target_payload_not_reachable")
            raw_hex = target_block.get("raw_hex")
            private_row = b""
            if isinstance(raw_hex, str):
                try:
                    private_row = bytes.fromhex(raw_hex)
                except ValueError:
                    private_row = b""
            if len(private_row) != PRIMARY_PRIVATE_ROW_BYTES:
                reasons.append(
                    f"class1_primary_target_row_bytes_missing_or_short: expected "
                    f"{PRIMARY_PRIVATE_ROW_BYTES} bytes, got {len(private_row)}")
            else:
                if _u32(private_row, PRIMARY_PRIVATE_ROW_ORDINAL_OFFSET) != target:
                    reasons.append(
                        "class1_primary_target_row_ordinal_mismatch: the private "
                        "row's +0x00 DWORD is not the target ordinal")
                if _u32(private_row, PRIMARY_PRIVATE_ROW_KEY_OFFSET) != key:
                    reasons.append(
                        "class1_primary_target_row_key_mismatch: the private row's "
                        "+0x04 DWORD is not the target persistent key")
                gate = binding.get("target_gate_byte_at_0x180")
                if private_row[PRIMARY_PRIVATE_ROW_GATE_OFFSET] != gate:
                    reasons.append(
                        "class1_primary_target_row_gate_mismatch: the private row's "
                        "+0x180 enable gate differs from the binding")
                digest = hashlib.sha256(private_row).hexdigest()
                if target_block.get("row_sha256") != digest:
                    reasons.append(
                        "class1_primary_target_row_digest_mismatch: the raw bytes "
                        "no longer match the target block's digest")
                if binding.get("row_sha256") != digest:
                    reasons.append(
                        "class1_primary_binding_row_digest_mismatch: the raw bytes "
                        "no longer match the binding's digest")
    if reasons:
        return None, reasons
    payload_bytes = bytearray(raw[
        DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET:
        DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET + DESCRIPTOR_CONSUMER_PAYLOAD_BYTES])
    if len(payload_bytes) != DESCRIPTOR_CONSUMER_PAYLOAD_BYTES:
        raise AssertionError("descriptor consumer payload length")
    payload_dword_offset = DESCRIPTOR_PAYLOAD_OFFSET - DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET
    if bytes(payload_bytes[payload_dword_offset:payload_dword_offset + 2]) != \
            source_selector.to_bytes(2, "little"):
        raise AssertionError("class1 source selector position")
    payload_bytes[payload_dword_offset:payload_dword_offset + 2] = (
        tag.to_bytes(2, "little"))
    reference_value = PRIVATE_STATION_DESCRIPTOR_REFERENCE_BASE + ordinal
    row = {
        "descriptor_ordinal": ordinal,
        "descriptor_reference_value_u32": reference_value,
        "descriptor_reference_hex": "0x%08X" % reference_value,
        "source_descriptor_id": descriptor_id,
        "source_row_index": descriptor_id,
        "source_row_id_matches_index": True,
        "source_class_u32": category,
        "source_payload_index": source_selector,
        "payload_hex": bytes(payload_bytes).hex(),
        "payload_bytes": DESCRIPTOR_CONSUMER_PAYLOAD_BYTES,
        "source_physical_row_hex": raw.hex(),
        "source_physical_row_bytes": DESCRIPTOR_STRIDE,
        "payload_transform": "primary_reference_tag_replaces_payload_low16",
        "primary_reference_tag": tag,
        "primary_binding": {
            "source_primary_index": source_index,
            "source_persistent_key": binding.get("source_persistent_key"),
            "source_payload_ordinal": source_selector,
            "target_primary_ordinal": target,
            "target_condition_value": target,
            "target_persistent_key": key,
            "target_reference_value_u32": tag,
            "target_reference_hex": "0x%04X" % tag,
            "requires_selector_resolver": True,
            "target_row_sha256": binding.get("row_sha256"),
            "binding_document_schema": PRIMARY_BINDINGS_SCHEMA,
        },
        "id_field": {
            "offset": DESCRIPTOR_ROW_ID_OFFSET,
            "width": DESCRIPTOR_ROW_ID_WIDTH,
            "source_value": row_id,
            "install_value": "assigned_union_index",
            "rule": (
                "the native consumers index class_base + id*0x1C, so the "
                "installed row's +0x00 must equal the union index it is appended "
                "at (109+i); the source id is a different domain"),
        },
        "payload_dword": {
            "offset": DESCRIPTOR_PAYLOAD_OFFSET,
            "width": DESCRIPTOR_PAYLOAD_WIDTH,
            "value_u32": tag,
            "source_value_u32": payload,
            "hardware_index_u16": tag,
            "high_half_hex": raw[0x14:0x16].hex(),
            "note": (
                "the low 16 bits are the primary reference tag the exact resolver "
                "maps to the physical ordinal; the high half is the source byte "
                "pair and is never zeroed or parsed as a field"),
        },
        "evidence": CLASS1_PRIVATE_DESCRIPTOR_EVIDENCE,
        "status": STATION_PRIVATE_DESCRIPTOR_STATUS,
        "runtime_ready": False,
    }
    return row, []


def _prepare_class14_private_descriptor_row(
        descriptor_id: int, raw: bytes, ordinal: int,
) -> Tuple[Dict[str, Any] | None, List[str]]:
    """Build one class-14 scalar-magnitude private row, or its blocking reasons.

    The conversion is the identity on the 24 payload bytes: the class-14 payload
    is a magnitude, so no index is remapped, no tag is minted and no host row is
    substituted.  A row is emitted only when the id-first row's own id equals
    the requested descriptor, its class is 14 and the payload DWORD the consumer
    reads sits at its physical +0x12 with a zero high half (the proven row
    domain of both title tables).  The id is never copied: the installer assigns
    the union index.
    """
    reasons: List[str] = []
    row_id = _u32(raw, DESCRIPTOR_ROW_ID_OFFSET)
    category = _u32(raw, DESCRIPTOR_CATEGORY_OFFSET)
    payload = _u32(raw, DESCRIPTOR_PAYLOAD_OFFSET)
    if row_id != descriptor_id:
        reasons.append(
            "descriptor_row_id_mismatch: the id-first row's +0x00 DWORD does not "
            "equal the source descriptor id")
    if category != STATION_CLASS14_DESCRIPTOR_CLASS:
        reasons.append(
            f"descriptor_class_not_class14: read {category}, expected "
            f"{STATION_CLASS14_DESCRIPTOR_CLASS}")
    if payload & CLASS14_PAYLOAD_HIGH_HALF_MASK:
        reasons.append(
            "class14_payload_high_half_nonzero: every class-14 row of both title "
            f"tables carries 0x0000xxxx at +0x12, so 0x{payload:08X} is outside "
            "the proven magnitude domain; the upper half is not reinterpreted")
    payload_bytes = raw[
        DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET:
        DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET + DESCRIPTOR_CONSUMER_PAYLOAD_BYTES]
    if len(payload_bytes) != DESCRIPTOR_CONSUMER_PAYLOAD_BYTES:
        raise AssertionError("descriptor consumer payload length")
    payload_dword_offset = (
        DESCRIPTOR_PAYLOAD_OFFSET - DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET)
    if _u32(payload_bytes, payload_dword_offset) != payload:
        reasons.append(
            "class14_payload_copy_mismatch: the 24 payload bytes do not carry the "
            "payload DWORD at the consumer's +0x0E")
    if reasons:
        return None, reasons
    payload_digest = hashlib.sha256(bytes(payload_bytes)).hexdigest()
    identical_host_ids = sorted(
        host_id for host_id, digest in CLASS14_HOST_ROW_PAYLOAD_SHA256.items()
        if digest == payload_digest)
    threshold_relation = (
        "below_shared_22800_threshold"
        if payload < CLASS14_SHARED_THRESHOLD
        else "at_or_above_shared_22800_threshold")
    reference_value = PRIVATE_STATION_DESCRIPTOR_REFERENCE_BASE + ordinal
    row = {
        "descriptor_ordinal": ordinal,
        "descriptor_reference_value_u32": reference_value,
        "descriptor_reference_hex": "0x%08X" % reference_value,
        "source_descriptor_id": descriptor_id,
        "source_row_index": descriptor_id,
        "source_row_id_matches_index": True,
        "source_class_u32": category,
        "payload_hex": bytes(payload_bytes).hex(),
        "payload_bytes": DESCRIPTOR_CONSUMER_PAYLOAD_BYTES,
        "source_physical_row_hex": raw.hex(),
        "source_physical_row_bytes": DESCRIPTOR_STRIDE,
        "payload_transform": "none_scalar_magnitude",
        "class14_scalar": {
            "payload_offset": payload_dword_offset,
            "payload_width_bytes": DESCRIPTOR_PAYLOAD_WIDTH,
            "value_u32": payload,
            "semantics": CLASS14_PAYLOAD_SEMANTICS,
            "transform": CLASS14_PAYLOAD_TRANSFORM,
            "source_consumer_va": CLASS14_SOURCE_CONSUMER_VA,
            "host_consumer_va": CLASS14_HOST_CONSUMER_VA,
        },
        "payload_dword": {
            "offset": DESCRIPTOR_PAYLOAD_OFFSET,
            "width": DESCRIPTOR_PAYLOAD_WIDTH,
            "value_u32": payload,
            "source_value_u32": payload,
            "install_value_u32": payload,
            "note": (
                "the whole 32-bit magnitude is copied; it is never an index, a "
                "parameter row and never a reference"),
        },
        "consumer_scale": {
            "function": CLASS14_CONSUMER_FUNCTION,
            "class_gate": CLASS14_CONSUMER_CLASS_GATE,
            "payload_read": CLASS14_CONSUMER_PAYLOAD_READ,
            "floor": CLASS14_CONSUMER_CLAMP_VALUE,
            "threshold": CLASS14_SHARED_THRESHOLD,
            "threshold_site": CLASS14_CONSUMER_THRESHOLD_SITE,
            "relation": threshold_relation,
            "source_mirror": CLASS14_SOURCE_FUNCTION,
            "source_payload_read": CLASS14_SOURCE_PAYLOAD_READ,
            "shared_constant_bytes": CLASS14_SHARED_THRESHOLD_BYTES,
        },
        "payload_identity": {
            "payload_sha256": payload_digest,
            "identical_host_row_ids": identical_host_ids,
            "note": (
                "a host row with the same 24 payload bytes is a cross-title value "
                "identity only; the host id is never written into the private row "
                "or into a vehicle field"),
        },
        "id_field": {
            "offset": DESCRIPTOR_ROW_ID_OFFSET,
            "width": DESCRIPTOR_ROW_ID_WIDTH,
            "source_value": row_id,
            "install_value": "assigned_union_index",
            "rule": (
                "the native consumers index class_base + id*0x1C, so the "
                "installed row's +0x00 must equal the union index it is appended "
                "at (109+i); the source id is a different domain"),
        },
        "evidence": CLASS14_PRIVATE_DESCRIPTOR_EVIDENCE,
        "status": STATION_PRIVATE_DESCRIPTOR_STATUS,
        "runtime_ready": False,
    }
    return row, []


def _class14_private_reference(row: Dict[str, Any]) -> Dict[str, Any]:
    """The reference entry a class-14 row publishes to the vehicle converter.

    ``payload_scalar`` uses the converter's field names (``offset`` /
    ``width_bytes``) for the same evidence the pack document carries as
    ``class14_scalar`` (``payload_offset`` / ``payload_width_bytes``).  Two
    consumers, one read: the keys are not a second source of truth.
    """
    scalar = row["class14_scalar"]
    return {
        "descriptor_ordinal": row["descriptor_ordinal"],
        "descriptor_reference_value_u32": row["descriptor_reference_value_u32"],
        "descriptor_reference_hex": row["descriptor_reference_hex"],
        "source_descriptor_id": row["source_descriptor_id"],
        "source_class_u32": row["source_class_u32"],
        "payload_hex": row["payload_hex"],
        "payload_bytes": row["payload_bytes"],
        "payload_scalar": {
            "offset": scalar["payload_offset"],
            "width_bytes": scalar["payload_width_bytes"],
            "value_u32": scalar["value_u32"],
            "semantics": scalar["semantics"],
            "transform": scalar["transform"],
            "source_consumer_va": scalar["source_consumer_va"],
            "host_consumer_va": scalar["host_consumer_va"],
        },
        "runtime_index_allocation": "runtime_cross_pack_union",
        "runtime_scope": (
            "offline conversion artifact only: the private row is not installed "
            "and the runtime descriptor-table read is not verified"),
        "row_ref": f"private_descriptors#/rows/{row['descriptor_ordinal']}",
    }


def _read_va_flexible(image: Any, va: int, size: int) -> bytes:
    """Read a VA through either the parser or the vehicle Image wrapper."""
    if image is None:
        raise ValueError("no image supplied")
    reader = getattr(image, "read", None)
    if callable(reader):
        data = reader(va, size)
    else:
        reader = getattr(image, "read_bytes_at_va", None)
        if not callable(reader):
            raise ValueError("image exposes neither read() nor read_bytes_at_va()")
        data = reader(va, size)
    if data is None or len(data) != size:
        raise ValueError(f"read at 0x{va:08X} returned a short result")
    return data


def _prepare_class3_private_descriptor_row(
        descriptor_id: int, raw: bytes, profile: Optional[Dict[str, Any]],
        ordinal: int,
) -> Tuple[Dict[str, Any] | None, List[str]]:
    """Build one class-3 mortar-profile private descriptor row.

    The descriptor's payload DWORD is the source class-3 profile row index.  A
    static host profile cannot carry the profile's same-run private Ammo ids, so
    the row is private: the source 24 payload bytes are copied and only the
    unaligned +0x0E DWORD is replaced by the profile reference
    ``0x4D000000|source_profile_id``.  The standalone profile union binds that
    tag to the dense installed row; this producer never writes a native index.
    """
    reasons: List[str] = []
    if raw is None or len(raw) != DESCRIPTOR_STRIDE:
        return None, ["descriptor_row_missing_or_short"]
    row_id = _u32(raw, DESCRIPTOR_ROW_ID_OFFSET)
    category = _u32(raw, DESCRIPTOR_CATEGORY_OFFSET)
    payload = _u32(raw, DESCRIPTOR_PAYLOAD_OFFSET)
    if row_id != descriptor_id:
        reasons.append(
            "descriptor_row_id_mismatch: the id-first row's +0x00 DWORD does not "
            "equal the source descriptor id")
    if category != STATION_CLASS3_DESCRIPTOR_CLASS:
        reasons.append(
            f"descriptor_class_not_class3: read {category}, expected "
            f"{STATION_CLASS3_DESCRIPTOR_CLASS}")
    if payload & 0xFFFF0000:
        reasons.append(
            "class3_payload_high_half_nonzero: the host dispatch loads the full "
            "unaligned payload DWORD, so a high half cannot be truncated")
    if profile is None:
        reasons.append(
            "class3_mortar_profile_not_converted: no same-run profile conversion "
            "was supplied, so the private row cannot name a real host profile")
        return None, reasons
    if not profile.get("ok"):
        reasons.append(
            "class3_mortar_profile_conversion_incomplete: "
            + "; ".join(profile.get("unresolved_reasons") or []))
    source_profile_id = profile.get("source_profile_id")
    if source_profile_id != payload:
        reasons.append(
            f"class3_profile_id_mismatch: descriptor payload {payload} is not the "
            f"converted profile {source_profile_id}")
    for field, expected_length in (("source_row_hex",
                                    station_payload_domain.CLASS3_SOURCE_ROW_BYTES * 2),
                                   ("host_row_hex",
                                    station_payload_domain.CLASS3_HOST_ROW_BYTES * 2)):
        value = profile.get(field)
        if not isinstance(value, str) or len(value) != expected_length:
            reasons.append(
                f"class3_profile_{field}_missing_or_short: expected "
                f"{expected_length // 2} bytes")
    payload_bytes = bytearray(raw[
        DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET:
        DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET + DESCRIPTOR_CONSUMER_PAYLOAD_BYTES])
    if len(payload_bytes) != DESCRIPTOR_CONSUMER_PAYLOAD_BYTES:
        raise AssertionError("descriptor consumer payload length")
    profile_reference = (
        station_payload_domain.CLASS3_PROFILE_REFERENCE_BASE | int(payload))
    payload_dword_offset = (
        DESCRIPTOR_PAYLOAD_OFFSET - DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET)
    if _u32(payload_bytes, payload_dword_offset) != payload:
        reasons.append(
            "class3_payload_copy_mismatch: the 24 payload bytes do not carry the "
            "payload DWORD at the consumer's +0x0E")
    if reasons:
        return None, reasons
    payload_bytes[payload_dword_offset:payload_dword_offset + 4] = (
        profile_reference.to_bytes(4, "little"))
    reference_value = PRIVATE_STATION_DESCRIPTOR_REFERENCE_BASE + ordinal
    row = {
        "descriptor_ordinal": ordinal,
        "descriptor_reference_value_u32": reference_value,
        "descriptor_reference_hex": "0x%08X" % reference_value,
        "source_descriptor_id": descriptor_id,
        "source_row_index": descriptor_id,
        "source_row_id_matches_index": True,
        "source_class_u32": category,
        "source_payload_index": payload,
        "payload_hex": bytes(payload_bytes).hex(),
        "payload_bytes": DESCRIPTOR_CONSUMER_PAYLOAD_BYTES,
        "source_physical_row_hex": raw.hex(),
        "source_physical_row_bytes": DESCRIPTOR_STRIDE,
        "payload_transform": "source_payload_dword_replaced_by_profile_reference",
        "mortar_profile": {
            "source_title": profile.get("source_title"),
            "source_profile_id": source_profile_id,
            "source_row_hex": profile.get("source_row_hex"),
            "host_row_hex": profile.get("host_row_hex"),
            "host_row_bytes": station_payload_domain.CLASS3_HOST_ROW_BYTES,
            "prepared_union_row": profile.get("prepared_union_row"),
            "prepared_stream_key": profile.get("prepared_stream_key"),
            "source_stream_key_u32": profile.get("source_stream_key_u32"),
            "name": profile.get("name"),
            "ammo_bindings": profile.get("ammo_bindings"),
            "consumer_fields": profile.get("consumer_fields"),
            "consumer_sites": profile.get("consumer_sites"),
            "ammo_consumer_views": profile.get("ammo_consumer_views"),
            "profile_reference_value_u32": profile_reference,
            "profile_reference_hex": "0x%08X" % profile_reference,
            "profile_union_capacity": station_payload_domain.CLASS3_HOST_ROW_COUNT,
        },
        "payload_dword": {
            "offset": DESCRIPTOR_PAYLOAD_OFFSET,
            "width": DESCRIPTOR_PAYLOAD_WIDTH,
            "value_u32": profile_reference,
            "source_value_u32": payload,
            "note": (
                "the full unaligned DWORD is replaced by the pack-local profile "
                "reference; the profile union rewrites it to the assigned dense "
                "row before any descriptor consumer reads it.  A native profile "
                "index 0..10 is never emitted as a private row"),
        },
        "runtime_index_allocation": "runtime_cross_pack_union",
        "runtime_scope": (
            "offline conversion artifact only: the private row is not installed "
            "and the native descriptor/profile readers are exercised by the "
            "isolated harness, not by this producer"),
        "status": STATION_PRIVATE_DESCRIPTOR_STATUS,
        "runtime_ready": False,
    }
    return row, []


def _class3_private_reference(row: Dict[str, Any]) -> Dict[str, Any]:
    """The reference entry a class-3 row publishes to the vehicle converter."""
    profile = row["mortar_profile"]
    return {
        "descriptor_ordinal": row["descriptor_ordinal"],
        "descriptor_reference_value_u32": row["descriptor_reference_value_u32"],
        "descriptor_reference_hex": row["descriptor_reference_hex"],
        "source_descriptor_id": row["source_descriptor_id"],
        "source_class_u32": row["source_class_u32"],
        "source_payload_index": row["source_payload_index"],
        "payload_hex": row["payload_hex"],
        "payload_bytes": row["payload_bytes"],
        "mortar_profile": profile,
        "runtime_index_allocation": "runtime_cross_pack_union",
        "runtime_scope": (
            "offline conversion artifact only: the private row is not installed "
            "and the runtime descriptor-table read is not verified"),
        "row_ref": f"private_descriptors#/rows/{row['descriptor_ordinal']}",
    }


def _prepare_class12_private_descriptor_row(
        descriptor_id: int, raw: bytes, ordinal: int,
        source_image: Any = None, host_image: Any = None,
) -> Tuple[Dict[str, Any] | None, List[str]]:
    """Build one class-12 payload-preserving private descriptor row.

    Class 12 takes dispatch case 0, so no runtime object is constructed, but
    ``FUN_0066C160`` / ``FUN_0076CCF0`` (source) and ``FUN_00664950`` /
    ``FUN_00765080`` (host) read the descriptor payload as an index into a
    0x10-byte table.  The two tables are byte-identical over the proven rows, so
    the source payload must be preserved.  The host has no native class-12
    descriptor carrying the source payload (the only host row is descriptor 82
    with payload 0 while the CMBS row is 62 with payload 1), which is why the
    row is private.

    The 24 payload bytes are copied verbatim.  A row is emitted only when the
    id-first row's id/class are the requested ones, the payload DWORD is the
    declared index with a zero high half, and both images are supplied and the
    source and host 0x10-byte table rows at that index are byte-identical.  The
    id is never copied; the runtime installer assigns the union index.
    """
    reasons: List[str] = []
    row_id = _u32(raw, DESCRIPTOR_ROW_ID_OFFSET)
    category = _u32(raw, DESCRIPTOR_CATEGORY_OFFSET)
    payload = _u32(raw, DESCRIPTOR_PAYLOAD_OFFSET)
    if row_id != descriptor_id:
        reasons.append(
            "descriptor_row_id_mismatch: the id-first row's +0x00 DWORD does not "
            "equal the source descriptor id")
    if category != STATION_CLASS12_DESCRIPTOR_CLASS:
        reasons.append(
            f"descriptor_class_not_class12: read {category}, expected "
            f"{STATION_CLASS12_DESCRIPTOR_CLASS}")
    if payload & CLASS14_PAYLOAD_HIGH_HALF_MASK:
        reasons.append(
            "class12_payload_high_half_nonzero: the host consumer loads the full "
            "unaligned payload DWORD; the proven rows are 0x0000xxxx")
    if not 0 <= payload < station_payload_domain.CLASS12_TABLE_ROWS:
        reasons.append(
            f"class12_payload_outside_proven_rows: {payload} not in 0.."
            f"{station_payload_domain.CLASS12_TABLE_ROWS - 1}")
    payload_bytes = raw[
        DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET:
        DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET + DESCRIPTOR_CONSUMER_PAYLOAD_BYTES]
    if len(payload_bytes) != DESCRIPTOR_CONSUMER_PAYLOAD_BYTES:
        raise AssertionError("descriptor consumer payload length")
    payload_dword_offset = (
        DESCRIPTOR_PAYLOAD_OFFSET - DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET)
    if _u32(payload_bytes, payload_dword_offset) != payload:
        reasons.append(
            "class12_payload_copy_mismatch: the 24 payload bytes do not carry the "
            "payload DWORD at the consumer's +0x0E")
    if source_image is None or host_image is None:
        reasons.append(
            "class12_table_images_not_provided: the producer must read both "
            "0x10-byte table rows at the payload index; a document-only path "
            "cannot prove the row equality")
    if reasons:
        return None, reasons
    try:
        source_table = station_payload_domain.class12_table_row(
            source_image, payload, True)
        host_table = station_payload_domain.class12_table_row(
            host_image, payload, False)
    except ValueError as exc:
        return None, [f"class12_table_read_failed: {exc}"]
    if source_table["row_hex"] != host_table["row_hex"]:
        return None, [
            "class12_source_and_host_table_rows_differ: "
            f"source {source_table['row_hex']} host {host_table['row_hex']}"]
    reference_value = PRIVATE_STATION_DESCRIPTOR_REFERENCE_BASE + ordinal
    row = {
        "descriptor_ordinal": ordinal,
        "descriptor_reference_value_u32": reference_value,
        "descriptor_reference_hex": "0x%08X" % reference_value,
        "source_descriptor_id": descriptor_id,
        "source_row_index": descriptor_id,
        "source_row_id_matches_index": True,
        "source_class_u32": category,
        "source_payload_index": payload,
        "payload_hex": bytes(payload_bytes).hex(),
        "payload_bytes": DESCRIPTOR_CONSUMER_PAYLOAD_BYTES,
        "source_physical_row_hex": raw.hex(),
        "source_physical_row_bytes": DESCRIPTOR_STRIDE,
        "payload_transform": "verbatim_class12_table_index",
        "class12_payload_table": {
            "payload_index": payload,
            "payload_dword_offset": payload_dword_offset,
            "source_table_row_hex": source_table["row_hex"],
            "host_table_row_hex": host_table["row_hex"],
            "source_consumer_sites": (
                station_payload_domain.CLASS12_CONSUMER_SITES["source"]),
            "host_consumer_sites": (
                station_payload_domain.CLASS12_CONSUMER_SITES["host"]),
            "constructor": station_payload_domain.CLASS12_CONSUMER_SITES[
                "constructor"],
            "evidence": (
                "the class-12 consumers index the 0x10-byte table with the "
                "descriptor payload; the two rows at the source index are "
                "byte-identical, so the payload is preserved verbatim and no "
                "index is remapped"),
        },
        "payload_dword": {
            "offset": DESCRIPTOR_PAYLOAD_OFFSET,
            "width": DESCRIPTOR_PAYLOAD_WIDTH,
            "value_u32": payload,
            "source_value_u32": payload,
            "install_value_u32": payload,
            "note": (
                "the full unaligned DWORD is copied; the high half is zero in "
                "the proven row and is never truncated or interpreted"),
        },
    }
    return row, []


def _class12_private_reference(row: Dict[str, Any]) -> Dict[str, Any]:
    """The reference entry a class-12 row publishes to the vehicle converter."""
    table = row["class12_payload_table"]
    return {
        "descriptor_ordinal": row["descriptor_ordinal"],
        "descriptor_reference_value_u32": row["descriptor_reference_value_u32"],
        "descriptor_reference_hex": row["descriptor_reference_hex"],
        "source_descriptor_id": row["source_descriptor_id"],
        "source_class_u32": row["source_class_u32"],
        "source_payload_index": row["source_payload_index"],
        "payload_hex": row["payload_hex"],
        "payload_bytes": row["payload_bytes"],
        "class12_payload_table": {
            "payload_index": table["payload_index"],
            "source_table_row_hex": table["source_table_row_hex"],
            "host_table_row_hex": table["host_table_row_hex"],
            "source_consumer_sites": table["source_consumer_sites"],
            "host_consumer_sites": table["host_consumer_sites"],
        },
        "runtime_index_allocation": "runtime_cross_pack_union",
        "runtime_scope": (
            "offline conversion artifact only: the private row is not installed "
            "and the runtime descriptor-table read is not verified"),
        "row_ref": f"private_descriptors#/rows/{row['descriptor_ordinal']}",
    }


def _prepare_class5_private_descriptor_row(
        descriptor_id: int, raw: bytes, pool_row: Optional[Dict[str, Any]],
        ordinal: int,
) -> Tuple[Dict[str, Any] | None, List[str]]:
    """Build one class-5 smoke/loadout private descriptor row.

    The class-5 dispatch (source ``FUN_0075F8A0`` case 1, host ``FUN_00757B80``
    case 1) reads the descriptor payload as a 0x30-stride pool index.  A host
    native pool row is only reusable when every captured consumer value and the
    projectile identity match; for the rows this producer emits there is no such
    row (desc 67/68/71/73 are the proven x2-branch gaps), so the descriptor is
    private: the source 24 payload bytes are copied and only the unaligned
    ``+0x0E`` DWORD becomes ``0x4E000000|source_pool_index``.  The pool row the
    binding names must carry a resolved sound identity: its ``+0x28`` is the
    host sound-definition id resolved by definition name (or zero for the legal
    no-sound sentinel), never the raw source id.
    """
    reasons: List[str] = []
    if raw is None or len(raw) != DESCRIPTOR_STRIDE:
        return None, ["descriptor_row_missing_or_short"]
    row_id = _u32(raw, DESCRIPTOR_ROW_ID_OFFSET)
    category = _u32(raw, DESCRIPTOR_CATEGORY_OFFSET)
    payload = _u32(raw, DESCRIPTOR_PAYLOAD_OFFSET)
    if row_id != descriptor_id:
        reasons.append(
            "descriptor_row_id_mismatch: the id-first row's +0x00 DWORD does not "
            "equal the source descriptor id")
    if category != STATION_CLASS5_DESCRIPTOR_CLASS:
        reasons.append(
            f"descriptor_class_not_class5: read {category}, expected "
            f"{STATION_CLASS5_DESCRIPTOR_CLASS}")
    if payload & 0xFFFF0000:
        reasons.append(
            "class5_payload_high_half_nonzero: the host dispatch multiplies the "
            "full unaligned payload DWORD by 0x30, so the index cannot be truncated")
    if pool_row is None:
        reasons.append(
            "class5_pool_row_not_converted: no same-run class-5 pool conversion was "
            "supplied for this descriptor's payload index, so the private row "
            "cannot name a real union pool row")
        return None, reasons
    if pool_row.get("source_pool_index") != payload:
        reasons.append(
            f"class5_pool_row_index_mismatch: descriptor payload {payload} is not "
            f"the converted pool row {pool_row.get('source_pool_index')}")
    if not pool_row.get("row_hex") or pool_row.get("pool_row_ok") is False:
        reasons.append("class5_pool_row_conversion_incomplete")
    sound = pool_row.get("sound_identity")
    if not isinstance(sound, dict):
        reasons.append(
            "class5_sound_identity_missing: the pool row carries no resolved "
            "sound identity; a raw source +0x28 is not a host identity")
    else:
        def _sound_row_bytes() -> bytes:
            try:
                return bytes.fromhex(pool_row.get("row_hex") or "")
            except (TypeError, ValueError):
                return b""

        sound_status = sound.get("status")
        if sound_status == station_payload_domain.CLASS5_SOUND_STATUS_RESOLVED:
            host_sound_id = sound.get("host_sound_id")
            if (isinstance(host_sound_id, bool)
                    or not isinstance(host_sound_id, int)
                    or not 0 < host_sound_id
                    <= station_payload_domain.CLASS5_HOST_SOUND_LIMIT):
                reasons.append(
                    "class5_sound_host_id_invalid: the resolved identity names "
                    "no host sound definition")
            else:
                row_after_union = _sound_row_bytes()
                if (len(row_after_union) != 0x2C
                        or _u32(row_after_union, 0x28) != host_sound_id):
                    reasons.append(
                        "class5_sound_row_mismatch: the pool row's +0x28 is not "
                        "the resolved host sound id")
            if not sound.get("sound_name"):
                reasons.append("class5_sound_name_missing")
        elif sound_status == station_payload_domain.CLASS5_SOUND_STATUS_SILENT:
            row_after_union = _sound_row_bytes()
            if (sound.get("source_sound_id") != 0
                    or sound.get("host_sound_id") != 0
                    or len(row_after_union) != 0x2C
                    or _u32(row_after_union, 0x28) != 0):
                reasons.append(
                    "class5_silent_sound_identity_inconsistent: only a zero "
                    "source id may stay zero")
        elif sound_status == station_payload_domain.CLASS5_SOUND_STATUS_PRIVATE:
            # The pool row carries this run's private definition id.  The same
            # identity rule the pool producer applies is checked here from the
            # row bytes, so a descriptor never claims a private sound the wire
            # does not hold.
            source_sound_id = sound.get("source_sound_id")
            private_id = sound.get("private_definition_id")
            row_after_union = _sound_row_bytes()
            if (isinstance(source_sound_id, bool)
                    or not isinstance(source_sound_id, int)
                    or source_sound_id <= 0):
                reasons.append(
                    "class5_private_source_sound_id_invalid: a private sound "
                    "identity needs a strictly positive source definition id")
            elif (isinstance(private_id, bool)
                    or not isinstance(private_id, int)
                    or private_id != (station_payload_domain
                                      .CLASS5_SOUND_PRIVATE_ID_BASE
                                      + source_sound_id)
                    or not (station_payload_domain
                            .CLASS5_SOUND_PRIVATE_ID_BASE
                            + station_payload_domain
                            .CLASS5_SOUND_PRIVATE_SOURCE_ID_MIN
                            <= private_id
                            <= station_payload_domain
                            .CLASS5_SOUND_PRIVATE_ID_BASE
                            + station_payload_domain
                            .CLASS5_SOUND_PRIVATE_SOURCE_ID_MAX)):
                reasons.append(
                    "class5_private_definition_id_invalid: the private id is not "
                    "0x800 + source definition id inside the private range")
            elif (len(row_after_union) != 0x2C
                    or _u32(row_after_union, 0x28) != private_id):
                reasons.append(
                    "class5_private_sound_row_mismatch: the pool row's +0x28 is "
                    "not the private definition id")
            if sound.get("host_sound_id") is not None:
                reasons.append(
                    "class5_private_sound_claims_host_id: a private sound "
                    "identity must not name a host definition")
            if not sound.get("sound_name"):
                reasons.append("class5_sound_name_missing")
            if not sound.get("private_definition_name"):
                reasons.append("class5_private_definition_name_missing")
        else:
            reasons.append(
                "class5_sound_identity_unresolved: the pool row's sound id has "
                "no host definition, so the descriptor cannot claim the source "
                "sound")
    payload_bytes = bytearray(raw[
        DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET:
        DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET + DESCRIPTOR_CONSUMER_PAYLOAD_BYTES])
    if len(payload_bytes) != DESCRIPTOR_CONSUMER_PAYLOAD_BYTES:
        raise AssertionError("descriptor consumer payload length")
    payload_dword_offset = (
        DESCRIPTOR_PAYLOAD_OFFSET - DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET)
    if _u32(payload_bytes, payload_dword_offset) != payload:
        reasons.append(
            "class5_payload_copy_mismatch: the 24 payload bytes do not carry the "
            "payload DWORD at the consumer's +0x0E")
    if reasons:
        return None, reasons
    pool_reference = (
        station_payload_domain.CLASS5_POOL_REFERENCE_BASE | int(payload))
    payload_bytes[payload_dword_offset:payload_dword_offset + 4] = (
        pool_reference.to_bytes(4, "little"))
    reference_value = PRIVATE_STATION_DESCRIPTOR_REFERENCE_BASE + ordinal
    row = {
        "descriptor_ordinal": ordinal,
        "descriptor_reference_value_u32": reference_value,
        "descriptor_reference_hex": "0x%08X" % reference_value,
        "source_descriptor_id": descriptor_id,
        "source_row_index": descriptor_id,
        "source_row_id_matches_index": True,
        "source_class_u32": category,
        "source_payload_index": payload,
        "payload_hex": bytes(payload_bytes).hex(),
        "source_payload_hex": bytes(
            raw[DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET:
                DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET + DESCRIPTOR_CONSUMER_PAYLOAD_BYTES]
        ).hex(),
        "payload_bytes": DESCRIPTOR_CONSUMER_PAYLOAD_BYTES,
        "source_physical_row_hex": raw.hex(),
        "source_physical_row_bytes": DESCRIPTOR_STRIDE,
        "payload_transform": "source_payload_dword_replaced_by_pool_reference",
        "class5_pool_row": {
            "source_title": pool_row.get("source_title"),
            "source_pool_index": payload,
            "union_pool_row": pool_row.get("union_pool_row"),
            "source_grenade_id": pool_row.get("source_grenade_id"),
            "grenade_reference_tag": pool_row.get("grenade_reference_tag"),
            "row_hex": pool_row.get("row_hex"),
            "source_row_hex": pool_row.get("source_row_hex"),
            "fields": pool_row.get("fields"),
            "sound_identity": pool_row.get("sound_identity"),
            "unresolved_fields": pool_row.get("unresolved_fields"),
            "pool_reference_value_u32": pool_reference,
            "pool_reference_hex": "0x%08X" % pool_reference,
            "pool_union_capacity": station_payload_domain.CLASS5_HOST_POOL_ROWS,
        },
        "payload_dword": {
            "offset": DESCRIPTOR_PAYLOAD_OFFSET,
            "width": DESCRIPTOR_PAYLOAD_WIDTH,
            "value_u32": pool_reference,
            "source_value_u32": payload,
            "note": (
                "the full unaligned DWORD is replaced by the pack-local pool "
                "reference; the class-5 pool union rewrites it to the assigned "
                "union pool row before any descriptor consumer reads it.  A "
                "native pool index 0..19 is never emitted as a private row"),
        },
        "runtime_index_allocation": "runtime_cross_pack_union",
        "runtime_scope": (
            "offline conversion artifact only: the private row and the private "
            "pool row are not installed and the native smokescreen consumer is "
            "not executed"),
        "status": STATION_PRIVATE_DESCRIPTOR_STATUS,
        "runtime_ready": False,
    }
    return row, []


def _class5_private_reference(row: Dict[str, Any]) -> Dict[str, Any]:
    """The reference entry a class-5 row publishes to the vehicle converter."""
    pool = row["class5_pool_row"]
    return {
        "descriptor_ordinal": row["descriptor_ordinal"],
        "descriptor_reference_value_u32": row["descriptor_reference_value_u32"],
        "descriptor_reference_hex": row["descriptor_reference_hex"],
        "source_descriptor_id": row["source_descriptor_id"],
        "source_class_u32": row["source_class_u32"],
        "source_payload_index": row["source_payload_index"],
        "payload_hex": row["payload_hex"],
        "payload_bytes": row["payload_bytes"],
        "class5_pool_row": pool,
        "runtime_index_allocation": "runtime_cross_pack_union",
        "runtime_scope": (
            "offline conversion artifact only: the private row is not installed "
            "and the native smokescreen consumer is not executed"),
        "row_ref": f"private_descriptors#/rows/{row['descriptor_ordinal']}",
    }


def prepare_station_private_descriptor_rows(
    used_descriptor_ids: Sequence[int],
    descriptor_rows: Dict[int, bytes],
    aps_payload_windows: Optional[Dict[int, str]] = None,
    class1_primary_bindings: Optional[Dict[str, Any]] = None,
    smallarm_union_document: Optional[Dict[str, Any]] = None,
    source_image: Any = None,
    host_image: Any = None,
    mortar_profiles: Optional[Dict[int, Dict[str, Any]]] = None,
    class5_pool_document: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, Any], Dict[int, Dict[str, Any]]]:
    """Prepare physical 28-byte private descriptor rows (classes 11, 1, 2, 3, 12, 14).

    ``descriptor_rows`` maps the source descriptor id to its full 28 id-first
    bytes (the canonical export's ``vehicle_station_descriptor`` record, which
    starts at 0x00B94E40 + id*0x1C).  Class-11 rows are emitted when the id
    field equals the requested id, the payload DWORD's high half is zero and the
    low half is one of the proven parameter rows.  Class-1 rows are emitted only
    when ``class1_primary_bindings`` (the primary producer's
    ``aio.primary-native-row-bindings.v1`` document) binds the descriptor to a
    complete private primary row; the descriptor's payload low 16 bits then
    carry that row's reference tag instead of the title-local source selector.
    Without the binding document class-1 descriptors are skipped (the parser
    path has no target authority and must not invent one).  Class-14 rows carry
    the source 24 bytes verbatim: their payload is the scalar magnitude the one
    class-14 consumer floors at 2000 and compares against 22800.0, so there is
    no index or reference to convert.  Class-2 rows need
    ``smallarm_union_document`` -- the same-run ``aio.cmx2.smallarm-union.v1``
    document the pack ships -- because their payload is a source smallarm id the
    host reads as a dense union index; the row's ``+0x0E`` DWORD becomes that
    union row's own index and the untouched source payload travels as
    ``source_payload_hex``.  Without the union document a class-2 descriptor is
    a typed gap, never a guessed index.  Class-12 rows carry the source 24 bytes
    verbatim because their payload is the index both titles read into a
    0x10-byte table; a row is emitted only when ``source_image`` and
    ``host_image`` prove the source and host table rows at that index are
    byte-identical.  Without both images the class-12 row is a typed gap (the
    document-only path cannot establish the equality), and the host has no
    native class-12 descriptor at the source payload, so no native row is
    substituted.

    Every failing condition is recorded under ``gaps``; nothing is guessed and
    no host row is substituted.  Each emitted row carries the 24 bytes that
    follow the id as ``payload_hex``; the id itself is assigned by the runtime
    union installer (``[appended id][24-byte payload]``), so no id is baked
    here.  All five classes share one ordinal sequence, so the returned refs
    never collide: the installer resolves ``base + ordinal`` to the final
    descriptor index and rewrites the station key and both cross-station
    reference lists.
    """
    aps_payload_windows = aps_payload_windows or {}
    class1_by_descriptor: Dict[int, Dict[str, Any]] = {}
    class1_rows: Dict[int, Dict[str, Any]] = {}
    if class1_primary_bindings is not None:
        class1_by_descriptor, class1_rows = _index_class1_primary_bindings(
            class1_primary_bindings)
    class2_union: Optional[Dict[str, Any]] = None
    if smallarm_union_document is not None:
        class2_union = _index_smallarm_union_for_class2(
            smallarm_union_document, "smallarm_union_document")
    rows: List[Dict[str, Any]] = []
    refs: Dict[int, Dict[str, Any]] = {}
    gaps: List[Dict[str, Any]] = []
    ordinal = 0
    for descriptor_id in sorted(set(used_descriptor_ids)):
        raw = descriptor_rows.get(descriptor_id)
        reasons: List[str] = []
        category: Optional[int] = None
        if raw is None or len(raw) != DESCRIPTOR_STRIDE:
            reasons.append("descriptor_row_missing_or_short")
            row_id = category = payload = None
        else:
            row_id = _u32(raw, DESCRIPTOR_ROW_ID_OFFSET)
            category = _u32(raw, DESCRIPTOR_CATEGORY_OFFSET)
            payload = _u32(raw, DESCRIPTOR_PAYLOAD_OFFSET)
            if row_id != descriptor_id:
                reasons.append(
                    "descriptor_row_id_mismatch: the id-first row's +0x00 DWORD "
                    "does not equal the source descriptor id")
        if not reasons and category == STATION_CLASS1_DESCRIPTOR_CLASS:
            # Class-1 rows need the primary producer's target authority; without
            # it the parser path simply has no row to prepare.
            if class1_primary_bindings is None:
                continue
            row, reasons = _prepare_class1_private_descriptor_row(
                descriptor_id, raw, class1_by_descriptor.get(descriptor_id),
                class1_rows, ordinal)
            if reasons:
                gaps.append({
                    "source_descriptor_id": descriptor_id,
                    "reasons": reasons,
                    "note": ("no private row is emitted and no reference value is "
                             "produced; the vehicle row keeps its blocked field "
                             "and no native row is substituted"),
                })
                continue
            assert row is not None
            rows.append(row)
            refs[descriptor_id] = {
                "descriptor_ordinal": ordinal,
                "descriptor_reference_value_u32": row["descriptor_reference_value_u32"],
                "descriptor_reference_hex": row["descriptor_reference_hex"],
                "source_descriptor_id": descriptor_id,
                "source_class_u32": category,
                "source_payload_index": row["source_payload_index"],
                "payload_hex": row["payload_hex"],
                "payload_bytes": DESCRIPTOR_CONSUMER_PAYLOAD_BYTES,
                "primary_reference_tag": row["primary_reference_tag"],
                "primary_binding": row["primary_binding"],
                "runtime_index_allocation": "runtime_cross_pack_union",
                "runtime_scope": (
                    "offline conversion artifact only: the private row is not "
                    "installed and the runtime descriptor-table read is not "
                    "verified"),
                "row_ref": f"private_descriptors#/rows/{ordinal}",
            }
            ordinal += 1
            continue
        if not reasons and category == STATION_CLASS14_DESCRIPTOR_CLASS:
            # Class 14 is a scalar magnitude: no binding, no parameter window and
            # no index.  The row is emitted only from the source bytes that prove
            # the field, and the reference value carries the union ordinal.
            row, reasons = _prepare_class14_private_descriptor_row(
                descriptor_id, raw, ordinal)
            if reasons:
                gaps.append({
                    "source_descriptor_id": descriptor_id,
                    "reasons": reasons,
                    "note": ("no private row is emitted and no reference value is "
                             "produced; the vehicle row keeps its blocked field "
                             "and no native row is substituted"),
                })
                continue
            assert row is not None
            rows.append(row)
            refs[descriptor_id] = _class14_private_reference(row)
            ordinal += 1
            continue
        if not reasons and category == STATION_CLASS3_DESCRIPTOR_CLASS:
            # Class 3's payload is a source profile index.  The host static
            # profile rows cannot reference the same-run private Ammo rows, so
            # the descriptor is private and its payload DWORD becomes the
            # profile reference tag the standalone union binds.
            row, reasons = _prepare_class3_private_descriptor_row(
                descriptor_id, raw, (mortar_profiles or {}).get(descriptor_id),
                ordinal)
            if reasons:
                gaps.append({
                    "source_descriptor_id": descriptor_id,
                    "source_class_u32": category,
                    "source_payload_u32": payload,
                    "reasons": reasons,
                    "note": ("no private row is emitted and no reference value is "
                             "produced; the vehicle row keeps its blocked station "
                             "field and no host profile row is substituted"),
                })
                continue
            assert row is not None
            rows.append(row)
            refs[descriptor_id] = _class3_private_reference(row)
            ordinal += 1
            continue
        if not reasons and category == STATION_CLASS5_DESCRIPTOR_CLASS:
            # Class 5's payload is a source pool index.  No host native pool row
            # reproduces every captured consumer value for the rows this
            # producer emits, so the descriptor is private and its payload DWORD
            # becomes the pool reference tag the class-5 pool union binds.
            pool_index = payload
            pool_rows = {}
            if isinstance(class5_pool_document, dict):
                # The pool document names its own source title; a descriptor is
                # only bound to a pool row of that same title (never a
                # hard-coded title, and never another pack's row).
                pool_title = class5_pool_document.get("source_title")
                for entry in class5_pool_document.get("pool_rows") or []:
                    if (isinstance(entry, dict)
                            and entry.get("source_title") == pool_title):
                        pool_rows[int(entry.get("source_pool_index", -1))] = entry
            row, reasons = _prepare_class5_private_descriptor_row(
                descriptor_id, raw, pool_rows.get(pool_index), ordinal)
            if reasons:
                gaps.append({
                    "source_descriptor_id": descriptor_id,
                    "source_class_u32": category,
                    "source_payload_u32": payload,
                    "reasons": reasons,
                    "note": ("no private row is emitted and no reference value is "
                             "produced; the vehicle row keeps its blocked station "
                             "field and no host pool row is substituted"),
                })
                continue
            assert row is not None
            rows.append(row)
            refs[descriptor_id] = _class5_private_reference(row)
            ordinal += 1
            continue
        if not reasons and category == STATION_CLASS12_DESCRIPTOR_CLASS:
            # Class 12's payload is an index into the 0x10-byte table both titles
            # read.  The host has no native descriptor at the source payload, so
            # the row is private; its payload is preserved verbatim and both
            # table rows must be read from the supplied images.
            row, reasons = _prepare_class12_private_descriptor_row(
                descriptor_id, raw, ordinal, source_image=source_image,
                host_image=host_image)
            if reasons:
                gaps.append({
                    "source_descriptor_id": descriptor_id,
                    "source_class_u32": category,
                    "source_payload_u32": payload,
                    "reasons": reasons,
                    "note": ("no private row is emitted and no reference value is "
                             "produced; the vehicle row keeps its blocked station "
                             "field and no host row is substituted"),
                })
                continue
            assert row is not None
            rows.append(row)
            refs[descriptor_id] = _class12_private_reference(row)
            ordinal += 1
            continue
        if not reasons and category == STATION_CLASS2_DESCRIPTOR_CLASS:
            # Class 2 binds a launcher station to the same-run smallarm union.
            # Without that union the payload's source id has no host target, so
            # the row is a typed gap rather than an invented index.
            row, reasons = _prepare_class2_private_descriptor_row(
                descriptor_id, raw, class2_union, ordinal)
            if reasons:
                gaps.append({
                    "source_descriptor_id": descriptor_id,
                    "source_class_u32": category,
                    "source_payload_u32": payload,
                    "reasons": reasons,
                    "note": ("no private row is emitted and no reference value is "
                             "produced; the vehicle row keeps its blocked station "
                             "field and no union index is guessed"),
                })
                continue
            assert row is not None
            rows.append(row)
            refs[descriptor_id] = _class2_private_reference(row)
            ordinal += 1
            continue
        if not reasons:
            if category != APS_CLASS:
                reasons.append(
                    "descriptor_class_not_convertible: only class-11 (APS), "
                    "class-1 (primary-selector), class-2 (smallarm-union launcher), "
                    "class-3 (mortar profile reference), class-5 (smoke/loadout "
                    "pool reference), class-12 (payload-preserving table index) "
                    "and class-14 (scalar magnitude) descriptors take the "
                    "private-row path; every other unresolved descriptor keeps "
                    "its blocked field")
            elif payload & 0xFFFF0000:
                reasons.append(
                    "payload_dword_high_half_nonzero: the native readers load the "
                    "full DWORD, so truncating to the low 16 bits would not "
                    "preserve the source value; no row is emitted")
            elif payload > APS_PARAMETER_ROW_INDEX_MAX:
                reasons.append(
                    "payload_index_outside_proven_parameter_rows: the host "
                    "parameter table has proven rows 0..4 only")
            elif payload not in aps_payload_windows:
                reasons.append(
                    "aps_payload_window_not_byte_verified: the payload's parameter "
                    "row has no byte-identical cross-title comparison")
        if reasons:
            gaps.append({
                "source_descriptor_id": descriptor_id,
                "reasons": reasons,
                "note": ("no private row is emitted and no reference value is "
                         "produced; the vehicle row keeps its blocked field"),
            })
            continue
        payload_bytes = raw[
            DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET:
            DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET + DESCRIPTOR_CONSUMER_PAYLOAD_BYTES]
        if len(payload_bytes) != DESCRIPTOR_CONSUMER_PAYLOAD_BYTES:
            raise AssertionError("descriptor consumer payload length")
        reference_value = PRIVATE_STATION_DESCRIPTOR_REFERENCE_BASE + ordinal
        rows.append({
            "descriptor_ordinal": ordinal,
            "descriptor_reference_value_u32": reference_value,
            "descriptor_reference_hex": "0x%08X" % reference_value,
            "source_descriptor_id": descriptor_id,
            "source_row_index": descriptor_id,
            "source_row_id_matches_index": True,
            "source_class_u32": category,
            "source_payload_index": payload,
            "payload_hex": payload_bytes.hex(),
            "payload_bytes": DESCRIPTOR_CONSUMER_PAYLOAD_BYTES,
            "source_physical_row_hex": raw.hex(),
            "source_physical_row_bytes": DESCRIPTOR_STRIDE,
            "id_field": {
                "offset": DESCRIPTOR_ROW_ID_OFFSET,
                "width": DESCRIPTOR_ROW_ID_WIDTH,
                "source_value": row_id,
                "install_value": "assigned_union_index",
                "rule": (
                    "the native consumers index class_base + id*0x1C, so the "
                    "installed row's +0x00 must equal the union index it is "
                    "appended at (109+i); the source id is a different domain"),
            },
            "payload_dword": {
                "offset": DESCRIPTOR_PAYLOAD_OFFSET,
                "width": DESCRIPTOR_PAYLOAD_WIDTH,
                "value_u32": payload,
                "hardware_index_u16": payload & 0xFFFF,
                "high_half_hex": raw[0x14:0x16].hex(),
                "note": (
                    "the DWORD is copied verbatim; the high half is zero in all "
                    "proven rows and is never zeroed or parsed as a field"),
            },
            "parameter_row_index": payload,
            "payload_window": {
                "source_base_va": _hex32(APS_PARAMETER_TABLE_SOURCE_VA),
                "host_base_va": _hex32(APS_PARAMETER_TABLE_HOST_VA),
                "stride": APS_PARAMETER_STRIDE,
                "row_bytes": APS_PARAMETER_ROW_BYTES,
                "comparison": aps_payload_windows[payload],
                "byte_identical_sha256": APS_PARAMETER_ROW_EQUALITY["sha256"],
            },
            "evidence": APS_PRIVATE_DESCRIPTOR_EVIDENCE,
            "status": STATION_PRIVATE_DESCRIPTOR_STATUS,
            "runtime_ready": False,
        })
        refs[descriptor_id] = {
            "descriptor_ordinal": ordinal,
            "descriptor_reference_value_u32": reference_value,
            "descriptor_reference_hex": "0x%08X" % reference_value,
            "source_descriptor_id": descriptor_id,
            "source_class_u32": category,
            "source_payload_index": payload,
            "payload_bytes": DESCRIPTOR_CONSUMER_PAYLOAD_BYTES,
            "runtime_index_allocation": "runtime_cross_pack_union",
            "runtime_scope": (
                "offline conversion artifact only: the private row is not installed "
                "and the runtime descriptor-table read is not verified"),
            "row_ref": f"private_descriptors#/rows/{ordinal}",
        }
        ordinal += 1
    document = {
        "schema": STATION_PRIVATE_DESCRIPTOR_SCHEMA,
        "extractor": STATION_PRIVATE_DESCRIPTOR_EXTRACTOR,
        "physical_row_layout": {
            "row_bytes": DESCRIPTOR_STRIDE,
            "id": {"offset": DESCRIPTOR_ROW_ID_OFFSET,
                   "width": DESCRIPTOR_ROW_ID_WIDTH,
                   "install_value": "assigned_union_index"},
            "consumer_payload": {"offset": DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET,
                                 "bytes": DESCRIPTOR_CONSUMER_PAYLOAD_BYTES},
            "fields": [
                {"offset": 0x04, "width": 4, "name": "class"},
                {"offset": 0x08, "width": 4, "name": "fam"},
                {"offset": 0x0C, "width": 4, "name": "f08_f32"},
                {"offset": 0x10, "width": 1, "name": "c0C"},
                {"offset": 0x11, "width": 1, "name": "c0D"},
                {"offset": 0x12, "width": 4, "name": "payload_unaligned_dword"},
                {"offset": 0x16, "width": 4, "name": "d12"},
                {"offset": 0x1A, "width": 1, "name": "c16"},
                {"offset": 0x1B, "width": 1, "name": "trailing"},
            ],
            "payload_by_class": {
                "11": {
                    "semantics": "aps_parameter_row_index",
                    "transform": "source 24 bytes copied verbatim",
                    "consumer": "FUN_00757B80 case 2 reads payload*0x30 in the "
                                "byte-identical 0x00ADA714 parameter domain",
                },
                "1": {
                    "semantics": "primary_reference_tag",
                    "transform": (
                        "source 24 bytes copied verbatim except the payload DWORD's "
                        "low 16 bits, replaced by the primary producer's reference "
                        "tag (0x8000 + physical ordinal - 118)"),
                    "consumer": (
                        "class-1 factory FUN_005be870 / exact tag resolver: the tag "
                        "maps to the physical primary row at the factory join; the "
                        "physical ordinal is never a legal factory selector and the "
                        "persistent key is a different domain"),
                    "requires": "primary binding status private_row",
                },
                "2": {
                    "semantics": "smallarm_union_dense_index",
                    "transform": (
                        "source 24 bytes copied verbatim except the +0x0E "
                        "payload DWORD, replaced by the same-run smallarm "
                        "union's dense index of the source smallarm id the "
                        "source DWORD names; the untouched source payload "
                        "travels as source_payload_hex"),
                    "consumer": (
                        "source FUN_005C4D40 reads +0x12 as a source "
                        "smallarm-table id; the host launcher constructor reads "
                        "the same DWORD as a dense index into the installed "
                        "union (InstallPersonnelSmallArmTableUnion(host_base, "
                        "payload_base, entry_count))"),
                    "requires": (
                        "class2_smallarm_binding {source_smallarm_id, "
                        "target_smallarm_union_row, union_entry_count} from the "
                        "same-run aio.cmx2.smallarm-union.v1; the target row must "
                        "be runtime_ready with no unresolved field and its model "
                        "tag must resolve to the union's declared model asset"),
                },
                "14": {
                    "semantics": CLASS14_PAYLOAD_SEMANTICS,
                    "transform": "source 24 bytes copied verbatim",
                    "consumer": (
                        "FUN_00788810 @0x00788A88 loads the full unaligned DWORD, "
                        "floors it at 2000 (0x00788B57) and compares it with "
                        "22800.0 (0x0078E652 / 0x00BADB28); the CMBS mirror "
                        "FUN_007902B0 @0x00790528 has byte-identical constants.  "
                        "The value is never an index or a reference"),
                    "requires": (
                        "class14_scalar evidence block (offset 14, width 4, "
                        "value_u32, semantics, transform, both consumer VAs); "
                        "payload DWORD high half zero (proven row domain)"),
                },
                "3": {
                    "semantics": "mortar_profile_reference",
                    "transform": (
                        "source 24 bytes copied verbatim except the unaligned "
                        "+0x0E DWORD, replaced by 0x4D000000|source_class3_"
                        "profile_id; the standalone mortar profile union binds "
                        "that tag to the dense installed profile row"),
                    "consumer": (
                        "FUN_00765080 case 3 reads the descriptor payload and "
                        "calls FUN_005be250 with it as ECX; the host class-3 "
                        "profile table is 11 rows x 0x150 at 0x00ADDBE0 "
                        "(source mirror 0x00A9D3B0 x 0x228, 7 rows).  The "
                        "profile consumer reads +0x0C type, +0x18 count, the "
                        "+0x1C (Ammo id,float) list, +0xE4 weight/support "
                        "value and +0xEC/+0xF0; FUN_005bd3a0 builds the support "
                        "key scan from +0x04 and FUN_005bd610 copies the "
                        "embedded NUL name at +0x101"),
                    "requires": (
                        "a same-run class-3 profile conversion (`ok`) whose "
                        "Ammo ids all resolve through the approved crosswalk to "
                        "real host rows, whose Name ordinal resolves to a host "
                        "Name ordinal, and whose 0x150-byte host row carries the "
                        "identity-sorted union row/stream-key preview; the "
                        "runtime mortar union installs the row and binds the "
                        "descriptor tag"),
                },
                "12": {
                    "semantics": "class12_payload_table_index",
                    "transform": "source 24 bytes copied verbatim",
                    "consumer": (
                        "FUN_0066C160 @0x0066C32C/+0x0066C40B reads the 0x10-byte "
                        "table at 0x00AEC624+payload*0x10 (row+0x00/+0x04); "
                        "FUN_0076CCF0 @0x0076DD29 reads row+0x08.  Host "
                        "FUN_00664950 @0x00664B1C/+0x00664BFB and FUN_00765080 "
                        "@0x007660B9 read 0x00A86F44+payload*0x10 with the same "
                        "offsets.  Dispatch case 0 builds no runtime object",
                    ),
                    "requires": (
                        "source and host 0x10-byte rows at the payload index are "
                        "byte-identical; payload DWORD high half zero and index in "
                        "the proven 0..4 rows; the host has no native class-12 "
                        "descriptor at that payload, so the row is private"),
                },
            },
            "source_table": {
                "physical_base_va": _hex32(DESCRIPTOR_PHYSICAL_TABLE_VA),
                "class_base_va": _hex32(DESCRIPTOR_TABLE_VA),
                "row_count": DESCRIPTOR_ROW_COUNT_PROVEN,
                "next_domain_va": _hex32(DESCRIPTOR_NEXT_DOMAIN_VA),
            },
            "host_table": {
                "physical_base_va": "0x%08X" % HOST_STATION_DESCRIPTOR_PHYSICAL_BASE,
                "class_base_va": "0x%08X" % HOST_STATION_DESCRIPTOR_CLASS_BASE,
                "row_count": HOST_STATION_DESCRIPTOR_ROW_COUNT,
                "range": "[0x%08X,0x%08X)" % (
                    HOST_STATION_DESCRIPTOR_PHYSICAL_BASE,
                    HOST_STATION_DESCRIPTOR_TABLE_END),
                "append_constraint": (
                    "row 109 would start at 0x%08X and overlap the referenced "
                    "float table at 0x%08X (FUN_0077F200 @0x0077FE51); the "
                    "runtime union installer relocates the table instead" % (
                        HOST_STATION_DESCRIPTOR_TABLE_END,
                        HOST_STATION_DESCRIPTOR_SUCCESSOR_TABLE)),
            },
        },
        "reference_encoding": {
            "offset": "vehicle station key (+0x00) and both cross-station "
                      "reference lists' descriptor-id entries",
            "base": "0x%08X" % PRIVATE_STATION_DESCRIPTOR_REFERENCE_BASE,
            "ordinal_limit": PRIVATE_STATION_DESCRIPTOR_ORDINAL_MAX,
            "index_allocation": "runtime_cross_pack_union",
            "rule": (
                "a station key in the reference band is resolved by the runtime "
                "union installer to the final descriptor index it assigned and is "
                "rewritten before any descriptor consumer reads it.  A value in "
                "the band without a matching private row is an error, never a "
                "native-index fallback"),
        },
        "parameter_rows": APS_PARAMETER_ROW_EQUALITY,
        "evidence": APS_PRIVATE_DESCRIPTOR_EVIDENCE,
        "class1_evidence": CLASS1_PRIVATE_DESCRIPTOR_EVIDENCE,
        "class2_evidence": STATION_CLASS2_PRIVATE_DESCRIPTOR_EVIDENCE,
        "class14_evidence": CLASS14_PRIVATE_DESCRIPTOR_EVIDENCE,
        "class12_evidence": {
            "source_table_base_va": _hex32(
                station_payload_domain.CLASS12_SOURCE_TABLE_BASE),
            "host_table_base_va": _hex32(
                station_payload_domain.CLASS12_HOST_TABLE_BASE),
            "stride": station_payload_domain.CLASS12_TABLE_STRIDE,
            "proven_rows": station_payload_domain.CLASS12_TABLE_ROWS,
            "source_consumers": station_payload_domain.CLASS12_CONSUMER_SITES[
                "source"],
            "host_consumers": station_payload_domain.CLASS12_CONSUMER_SITES["host"],
            "constructor": station_payload_domain.CLASS12_CONSUMER_SITES[
                "constructor"],
            "row_equality": (
                "the producer emits a row only after reading both 0x10-byte rows "
                "at the payload index from the supplied source/host images and "
                "requiring byte equality; the payload is copied verbatim because "
                "it is the index both consumers read"),
            "host_native_gap": (
                "the host table has one class-12 descriptor (id 82, fam 24, "
                "payload 0) while the CMBS row is descriptor 62 with payload 1; "
                "payload 0 and 1 select different table rows, so descriptor 82 "
                "is not reusable"),
        },
        "ordinal_namespace": {
            "classes": [STATION_CLASS1_DESCRIPTOR_CLASS,
                        STATION_CLASS2_DESCRIPTOR_CLASS,
                        STATION_CLASS12_DESCRIPTOR_CLASS,
                        STATION_CLASS14_DESCRIPTOR_CLASS, APS_CLASS],
            "allocation": (
                "one sequence over every emitted row, sorted by source descriptor "
                "id; class 1, class 2, class 12, class 14 and class 11 rows share "
                "it and never restart at 0"),
            "reference_base": "0x%08X" % PRIVATE_STATION_DESCRIPTOR_REFERENCE_BASE,
        },
        "class2_union": (
            None if class2_union is None else {
                "document": class2_union["label"],
                "schema": class2_union["schema"],
                "entry_count": class2_union["entry_count"],
                "native_rows": class2_union["native_rows"],
                "rule": (
                    "only a source smallarm id this document ships at a "
                    "runtime_ready dense index can be bound; the union doc is the "
                    "same one the pack installs"),
            }),
        "summary": {
            "row_count": len(rows),
            "class_counts": {
                str(cls): sum(1 for row in rows if row["source_class_u32"] == cls)
                for cls in (STATION_CLASS1_DESCRIPTOR_CLASS,
                            STATION_CLASS2_DESCRIPTOR_CLASS,
                            STATION_CLASS12_DESCRIPTOR_CLASS,
                            STATION_CLASS14_DESCRIPTOR_CLASS, APS_CLASS)},
            "gaps": gaps,
            "source_descriptor_ids": sorted(
                row["source_descriptor_id"] for row in rows),
            "payload_bytes_per_row": DESCRIPTOR_CONSUMER_PAYLOAD_BYTES,
        },
        "rows": rows,
    }
    return document, refs


# ---------------------------------------------------------------------------
# Class-1 (HeavyGun) station descriptor identity document
# ---------------------------------------------------------------------------

# A class-1 station descriptor's identity is a primary selector: the host has
# 109 native descriptor rows and the class-1 factory (source FUN_005c4b80, host
# FUN_005be870) turns the descriptor's unaligned +0x0E payload DWORD into a
# title-local primary (HeavyWeapon) row ordinal.  This document therefore carries
# the source row verbatim plus the payload domain status, and assigns no host
# descriptor and no primary union index.  It is the input the primary producer
# and the vehicle converter need to bind a class-1 station to a real target row
# instead of falling back to payload-byte similarity.  The *install* row is the
# class-1 row of aio.station-private-descriptors.v2, whose payload low 16 bits
# carry the primary reference tag instead of the source selector.
STATION_CLASS1_DESCRIPTOR_SCHEMA = "aio.station-class1-descriptors.v1"
STATION_CLASS1_DESCRIPTOR_STATUS = "source_row_and_payload_captured"
CLASS1_DESCRIPTOR_CATEGORY = STATION_CLASS1_DESCRIPTOR_CLASS
CLASS1_SELECTOR_DIRECT_MAX = 0x38
CLASS1_SELECTOR_REMAP = (0x39, 0x3E)
CLASS1_SELECTOR_CHAIN_FIRST = 0x3F


def prepare_station_class1_descriptor_rows(
        descriptor_rows: Dict[int, bytes]) -> Dict[str, Any]:
    """Reads every class-1 station descriptor out of the 79-row source extent.

    ``descriptor_rows`` maps the source descriptor id to its full 28 id-first
    bytes (``0x00B94E40 + id*0x1C``).  Every row is checked against its own id;
    the 24 consumer bytes are copied verbatim.  The payload DWORD is classified
    against the class-1 factory's own selector domain (direct 0..0x38, remap
    0x39..0x3E, variant chain from 0x3F) so the primary producer can require a
    binding instead of treating the ordinal as a persistent key.
    """
    descriptors: List[Dict[str, Any]] = []
    payload_out_of_domain: List[Dict[str, Any]] = []
    for descriptor_id in sorted(descriptor_rows):
        raw = descriptor_rows[descriptor_id]
        if len(raw) != DESCRIPTOR_STRIDE:
            raise ValueError(
                f"source descriptor {descriptor_id} is {len(raw)} bytes, expected "
                f"{DESCRIPTOR_STRIDE}")
        row_id = _u32(raw, DESCRIPTOR_ROW_ID_OFFSET)
        if row_id != descriptor_id:
            raise ValueError(
                f"source descriptor row at 0x{_hex32(DESCRIPTOR_PHYSICAL_TABLE_VA + descriptor_id * DESCRIPTOR_STRIDE)} "
                f"carries id {row_id}, not {descriptor_id}")
        category = _u32(raw, DESCRIPTOR_CATEGORY_OFFSET)
        if category != CLASS1_DESCRIPTOR_CATEGORY:
            continue
        payload = _u32(raw, DESCRIPTOR_PAYLOAD_OFFSET)
        payload_ordinal = payload & 0xFFFF
        if payload & 0xFFFF0000:
            selector_rule = "payload_high_half_nonzero_not_a_class1_ordinal"
            payload_out_of_domain.append({
                "source_descriptor_id": descriptor_id,
                "payload_dword_u32": payload,
                "reason": "the native reader loads the full DWORD; a high half "
                          "cannot be truncated into an ordinal",
            })
        elif payload_ordinal <= CLASS1_SELECTOR_DIRECT_MAX:
            selector_rule = "direct_source_primary_ordinal"
        elif CLASS1_SELECTOR_REMAP[0] <= payload_ordinal <= CLASS1_SELECTOR_REMAP[1]:
            selector_rule = "source_remap_table_0x00A9B60C"
        elif payload_ordinal >= CLASS1_SELECTOR_CHAIN_FIRST:
            selector_rule = "source_variant_chain_0x00AF02B4"
        else:
            selector_rule = "unclassified_payload_domain"
        descriptors.append({
            "source_descriptor_id": descriptor_id,
            "source_row_index": descriptor_id,
            "source_row_id_matches_index": True,
            "category": category,
            "category_local_payload_index": payload_ordinal,
            "payload_dword_u32": payload,
            "payload_dword_offset_bytes": DESCRIPTOR_PAYLOAD_OFFSET,
            "payload_selector_rule": selector_rule,
            "source_physical_row_hex": raw.hex(),
            "payload_hex": raw[
                DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET:
                DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET + DESCRIPTOR_CONSUMER_PAYLOAD_BYTES].hex(),
            "payload_bytes": DESCRIPTOR_CONSUMER_PAYLOAD_BYTES,
            "status": STATION_CLASS1_DESCRIPTOR_STATUS,
            "install_promise": (
                "none: this document is primary-selector/identity evidence; the "
                "station-union install row is prepared in "
                "aio.station-private-descriptors.v2 (class-1 row, payload low 16 "
                "bits = primary reference tag) only when the primary producer's "
                "binding names a complete private primary row"),
        })
    return {
        "schema": STATION_CLASS1_DESCRIPTOR_SCHEMA,
        "extractor": STATION_PRIVATE_DESCRIPTOR_EXTRACTOR,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "physical_row_layout": {
            "row_bytes": DESCRIPTOR_STRIDE,
            "id": {"offset": DESCRIPTOR_ROW_ID_OFFSET,
                   "width": DESCRIPTOR_ROW_ID_WIDTH},
            "category": {"offset": DESCRIPTOR_CATEGORY_OFFSET, "width": 4,
                         "value": CLASS1_DESCRIPTOR_CATEGORY},
            "consumer_payload": {"offset": DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET,
                                 "bytes": DESCRIPTOR_CONSUMER_PAYLOAD_BYTES},
            "payload_dword": {
                "offset": DESCRIPTOR_PAYLOAD_OFFSET,
                "width": 4,
                "unaligned": True,
                "note": ("class base +0x0E; the class-1 case-3 branch loads this "
                         "DWORD into the primary constructor argument.  It is a "
                         "title-local selector, not a persistent key and not a "
                         "host descriptor id"),
            },
            "source_table": {
                "physical_base_va": _hex32(DESCRIPTOR_PHYSICAL_TABLE_VA),
                "class_base_va": _hex32(DESCRIPTOR_TABLE_VA),
                "row_count": DESCRIPTOR_ROW_COUNT_PROVEN,
            },
        },
        "selector_domain": {
            "factory_source": "FUN_005c4b80",
            "factory_target": "FUN_005be870",
            "direct_max": CLASS1_SELECTOR_DIRECT_MAX,
            "remap_range": list(CLASS1_SELECTOR_REMAP),
            "remap_table_va": "0x00A9B60C",
            "chain_first": CLASS1_SELECTOR_CHAIN_FIRST,
            "chain_table_va": "0x00AF02B4",
            "rule": (
                "the payload selects a source primary row after the factory alias "
                "layer; direct/remap/chain are separate resolution cases and the "
                "target row is named by the primary producer's bindings"),
        },
        "summary": {
            "row_count": len(descriptors),
            "source_descriptor_ids": [entry["source_descriptor_id"]
                                      for entry in descriptors],
            "payload_out_of_domain": payload_out_of_domain,
            "install_promise": "none",
        },
        "descriptors": descriptors,
    }


def _row_layouts(emitted_count: int) -> Dict[str, Any]:
    return {
        ENTITY_TYPE: {
            "base_va": _hex32(DESCRIPTOR_PHYSICAL_TABLE_VA),
            "class_base_va": _hex32(DESCRIPTOR_TABLE_VA),
            "stride": DESCRIPTOR_STRIDE,
            "count": emitted_count,
            "count_scope": "referenced_indices",
            "count_note": (
                "only descriptor ids referenced by an active station slot of the "
                "supplied raw vehicle rows are emitted; the source table's proven "
                "extent is 79 id-first rows (0..78) and the next domain at "
                "0x00B956E4 is never read as a row"),
            "native_capacity_status": "UNKNOWN",
            "source_row_count_proven": DESCRIPTOR_ROW_COUNT_PROVEN,
            "source_index_base": 0,
            "referenced_by": (
                f"vehicle station key at row+0x{STATION_LIST_OFFSET:04X} + "
                f"slot*0x{STATION_ENTRY_STRIDE:02X}, first DWORD, active prefix only"),
            "consumed_offsets": [
                f"+0x{DESCRIPTOR_ROW_ID_OFFSET:02X}",
                f"+0x{DESCRIPTOR_CATEGORY_OFFSET:02X}",
                f"+0x{DESCRIPTOR_PAYLOAD_OFFSET:02X}",
            ],
            "consumer_note": (
                STATION_SCAN_NOTE + " " + DESCRIPTOR_CONSUMER_NOTE),
            "measured_layout_note": (
                "physical +0x00 id, +0x04 class and the unaligned +0x12 payload "
                "DWORD are consumer-proven; +0x08..+0x11 and +0x16..+0x1B are "
                "measured positions whose host-paired observations are not source "
                "field ownership.  A 28-byte read at the class base is a consumer "
                "window that ends on the next row's id, not a physical row"),
            "dispatch_table_va": _hex32(DISPATCH_TABLE_VA),
            "dispatch_row_stride": DISPATCH_STRIDE,
            "dispatch_case_note": CASE_RULES_NOTE,
            "read_window": {"kind": "full_stride_id_first", "bytes": DESCRIPTOR_STRIDE},
            "source_module": EXTRACTOR,
        }
    }


# ---------------------------------------------------------------------------
# Stage-1 inheritance edges (raw versus effective)
# ---------------------------------------------------------------------------


def _inheritance_edges(rows: List[Dict[str, Any]],
                       active_by_index: Dict[int, List[int]],
                       reachable_from_raw: set) -> List[Dict[str, Any]]:
    by_index = {row["source_index"]: row for row in rows}
    edges: List[Dict[str, Any]] = []
    for row in rows:
        raw_bytes = row["raw_bytes"]
        parent_index = _u32(raw_bytes, VEHICLE_PARENT_INDEX_OFFSET)
        if parent_index == 0:
            continue
        child_guard = _u32(raw_bytes, VEHICLE_CLASS_RECORD_INDEX_OFFSET)
        parent = by_index.get(parent_index)
        parent_guard = (_u32(parent["raw_bytes"], VEHICLE_PARENT_INDEX_OFFSET)
                        if parent is not None else None)
        eligible = child_guard == 0 and parent_guard == 0
        parent_active = active_by_index.get(parent_index)
        inherited_ids = (list(parent_active)
                         if eligible and parent_active is not None else None)
        new_ids = (sorted(set(inherited_ids) - reachable_from_raw)
                   if inherited_ids is not None else None)
        raw_child_ids = active_by_index.get(row["source_index"], [])
        edges.append({
            "child_vehicle_source_index": row["source_index"],
            "child_raw_va": row["raw_va_hex"],
            "parent_vehicle_source_index": parent_index,
            "rule": "stage1_parent_row_copy",
            "rule_function": "FUN_0073CF70",
            "guard": {
                "child_plus_0x08_parent_index": parent_index,
                "child_plus_0x204": child_guard,
                "parent_plus_0x08": parent_guard,
                "parent_row_supplied": parent is not None,
            },
            "guard_terms": list(STAGE1_GUARD),
            "guard_satisfied": eligible,
            "copy_size_bytes": VEHICLE_STRIDE,
            "preserved_child_ranges": [list(item) for item in
                                       STAGE1_PRESERVED_CHILD_RANGES],
            "station_list_inside_copied_range": True,
            "raw_child_active_descriptor_ids": raw_child_ids,
            "inherited_active_descriptor_ids": inherited_ids,
            "inherited_list_source": (
                "parent raw row +0x16C6..+0x1FFD, because the guard requires "
                "parent+0x08 == 0 so the parent is not itself a copy child"),
            "inherited_descriptor_ids_not_already_reachable": new_ids,
            "inherited_list_available": parent_active is not None,
            "inherited_list_unavailable_reason": (
                None if parent_active is not None else
                "the parent vehicle row is not among the supplied raw rows, so "
                "its station list cannot be read here and none is assumed"),
            "changes_active_references": (
                inherited_ids is not None and inherited_ids != raw_child_ids),
            "substituted_into_raw": False,
            "policy": (
                "the raw station list stays authoritative for this module; the edge "
                "is recorded so a later effective-stage consumer can apply the rule "
                "explicitly, and no descriptor row is pulled in through the edge"),
            "evidence": [NATIVE_EVIDENCE["stage1_rule"]["artifact"],
                         NATIVE_EVIDENCE["stage1_rule"]["document"]],
        })
    return edges


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def extract_records(pe: Any, raw_vehicles: Any) -> Dict[str, Any]:
    """Reads every descriptor row referenced by the supplied raw vehicle rows.

    Parameters
    ----------
    pe:
        A ``parser_cmbs.MiniPE`` over the CMBS executable.  It is used only for
        the referenced descriptor rows and their dispatch rows.
    raw_vehicles:
        The parser's raw (pre-normalizer) vehicle records: one dict per row with
        ``source_index``, ``raw_va``, ``raw_size`` and hex ``raw_bytes``.  The
        station list is read from those exact bytes, not from a second parse and
        not from an effective/materialized copy.

    Returns
    -------
    dict with ``records`` (canonical ``cmx2-aio-source-fields/v1`` rows in
    referenced-id order), ``row_layouts`` (geometry for the source-fields
    document), ``references`` (every active station-slot edge, in
    vehicle/slot order, carrying its target resolution), and ``metadata``
    (reference index, read failures, station-scan results, inheritance edges,
    native evidence, scope limits and totals).  ``reachable_descriptor_ids``
    and ``unresolved_descriptor_ids`` are the two halves of the referenced id
    set.  No host-side value is produced.
    """
    from parser_cmbs import SOURCE_SPEC_VERSION, SOURCE_TITLE

    rows = _normalise_vehicle_rows(raw_vehicles)
    references, vehicle_entries, reference_edges = _collect_references(rows)

    records: List[Dict[str, Any]] = []
    read_failures: List[Dict[str, Any]] = []
    unresolved_source_references: List[Dict[str, Any]] = []
    targets: List[Dict[str, Any]] = []
    dispatch_not_applicable = {
        "case": None,
        "case_source": "descriptor_row_not_file_backed",
        "dispatch_row_va": None,
        "dispatch_row_file_offset": None,
        "dispatch_row_raw_hex": None,
        "captured_case_map_crosscheck": "unresolved",
        "dispatch_table_va": _hex32(DISPATCH_TABLE_VA),
        "dispatch_row_stride": DISPATCH_STRIDE,
        "dispatch_row_bytes_read": DISPATCH_CASE_WIDTH,
        "category_u32": None,
        "captured_class_rows": DISPATCH_CAPTURED_CLASS_ROWS,
        "dispatch_note": "the descriptor row itself is not readable",
    }

    for index in sorted(references):
        referrers = references[index]
        if index >= DESCRIPTOR_ROW_COUNT_PROVEN:
            # The 79-row extent ends before 0x00B956E4.  An id at or past the
            # extent would read the next domain's zero sentinel as if it were a
            # descriptor row, so it is reported as an unresolved reference
            # instead: never a fabricated row and never a silent read.
            reason = (
                f"descriptor id {index} is outside the proven "
                f"{DESCRIPTOR_ROW_COUNT_PROVEN}-row source table extent "
                f"(ids 0..{DESCRIPTOR_ROW_COUNT_PROVEN - 1}); the bytes at "
                f"0x{DESCRIPTOR_NEXT_DOMAIN_VA:08X} belong to the next domain "
                f"and are not read as a descriptor row")
            read = {
                "va": DESCRIPTOR_PHYSICAL_TABLE_VA + index * DESCRIPTOR_STRIDE,
                "file_offset": None,
                "raw_bytes": None,
                "reason": reason,
            }
        else:
            read = _read_table_row(
                pe, DESCRIPTOR_PHYSICAL_TABLE_VA, index, DESCRIPTOR_STRIDE)
        if read["raw_bytes"] is None:
            for edge in referrers:
                edge["target_resolution"] = "unresolved_target_row"
                edge["target_raw_va"] = _hex32(read["va"])
                edge["reason"] = read["reason"]
            failure = {
                "stage": "descriptor_row_read",
                "entity_type": ENTITY_TYPE,
                "identity_domain": IDENTITY_DOMAIN,
                "source_index": index,
                "row_va": _hex32(read["va"]),
                "reason": read["reason"],
                "referrer_count": len(referrers),
                "referrers": [dict(edge) for edge in referrers],
            }
            read_failures.append(failure)
            unresolved_source_references.append({
                "reference_kind": "vehicle_station_key",
                "entity_type": ENTITY_TYPE,
                "target_domain": IDENTITY_DOMAIN,
                "target_index": index,
                "target_row_va": _hex32(read["va"]),
                "unresolved_reason": read["reason"],
                "referrer_count": len(referrers),
            })
            targets.append({
                "source_index": index,
                "record_ref": None,
                "raw_va": _hex32(read["va"]),
                "file_offset": None,
                "referrer_count": len(referrers),
                "status": "row_not_file_backed",
            })
            continue
        row_id = _u32(read["raw_bytes"], DESCRIPTOR_ROW_ID_OFFSET)
        if row_id != index:
            reason = (
                f"descriptor row at 0x{read['va']:08X} carries id {row_id}, not "
                f"{index}; the id-first table's id equals its row index for every "
                f"proven row, so this read is not used as descriptor {index}")
            for edge in referrers:
                edge["target_resolution"] = "unresolved_target_row"
                edge["target_raw_va"] = _hex32(read["va"])
                edge["reason"] = reason
            read_failures.append({
                "stage": "descriptor_row_identity",
                "entity_type": ENTITY_TYPE,
                "identity_domain": IDENTITY_DOMAIN,
                "source_index": index,
                "row_va": _hex32(read["va"]),
                "reason": reason,
                "referrer_count": len(referrers),
                "referrers": [dict(edge) for edge in referrers],
            })
            unresolved_source_references.append({
                "reference_kind": "vehicle_station_key",
                "entity_type": ENTITY_TYPE,
                "target_domain": IDENTITY_DOMAIN,
                "target_index": index,
                "target_row_va": _hex32(read["va"]),
                "unresolved_reason": reason,
                "referrer_count": len(referrers),
            })
            targets.append({
                "source_index": index,
                "record_ref": None,
                "raw_va": _hex32(read["va"]),
                "file_offset": read["file_offset"],
                "referrer_count": len(referrers),
                "status": "row_identity_mismatch",
            })
            continue
        category = _u32(read["raw_bytes"], DESCRIPTOR_CATEGORY_OFFSET)
        dispatch = _read_dispatch_case(pe, category)
        for edge in referrers:
            edge["target_resolution"] = "emitted_source_record"
            edge["target_raw_va"] = _hex32(read["va"])
            edge["target_raw_offset"] = read["file_offset"]
            edge["target_raw_size"] = DESCRIPTOR_STRIDE
            edge["reason"] = None
        record = _build_descriptor_record(pe, read, index, referrers, dispatch)
        records.append(record)
        targets.append({
            "source_index": index,
            "record_ref": f"{ENTITY_TYPE}[{index}]",
            "raw_va": _hex32(read["va"]),
            "file_offset": read["file_offset"],
            "referrer_count": len(referrers),
            "status": "emitted_source_record",
            "category": category,
            "category_local_payload_index":
                record["category_local_payload_index"],
            "dispatch_case": dispatch.get("case"),
            "payload_disposition":
                record["category_dispatch"]["payload_disposition"],
        })

    active_by_index = {entry["source_index"]: entry["active_descriptor_ids"]
                       for entry in vehicle_entries}
    reachable_from_raw = set()
    for ids in active_by_index.values():
        reachable_from_raw.update(ids)
    inheritance_edges = _inheritance_edges(rows, active_by_index,
                                           reachable_from_raw)

    reference_edges_total = sum(len(edges) for edges in references.values())
    emitted_record_bytes = sum(record["raw_size"] for record in records)
    decoded_bytes_total = sum(
        record["byte_accounting"]["decoded_bytes"] for record in records)
    unknown_bytes_total = sum(
        record["byte_accounting"]["unknown_bytes"] for record in records)
    overlap_bytes_total = sum(
        record["byte_accounting"]["overlap_bytes"] for record in records)
    dispatch_inherited_edges = sorted({
        descriptor_id
        for edge in inheritance_edges
        for descriptor_id in (
            edge["inherited_descriptor_ids_not_already_reachable"] or [])})

    # Class-11 (APS), class-1 (primary-selector), class-2 (launcher union),
    # class-12 (payload-preserving table index) and class-14 (scalar magnitude)
    # descriptors take the private host-layout row path; class 1 needs the
    # primary producer's binding document and class 2 the same-run union, neither
    # of which this parser path has.  Class 3/5 stay blocked: their profile/pool
    # tables have no host private-row union and the captured consumers read
    # rows that no native host row reproduces.
    aps_windows = {
        1: ("parameter row 1: 48-byte row byte-identical host/source; the five "
            "rows 0..4 form a byte-identical 240-byte domain"),
        2: ("parameter row 2: 48-byte row byte-identical host/source; the five "
            "rows 0..4 form a byte-identical 240-byte domain"),
        3: ("parameter row 3: 48-byte row byte-identical host/source; the five "
            "rows 0..4 form a byte-identical 240-byte domain"),
        4: ("parameter row 4: 48-byte row byte-identical host/source; the five "
            "rows 0..4 form a byte-identical 240-byte domain"),
    }
    station_private_descriptors, station_private_refs = (
        prepare_station_private_descriptor_rows(
            sorted(references),
            {record["source_index"]: bytes.fromhex(record["raw_bytes"])
             for record in records},
            aps_windows,
            source_image=pe))

    metadata: Dict[str, Any] = {
        "schema": SCHEMA,
        "source_title": SOURCE_TITLE,
        "source_version": SOURCE_SPEC_VERSION,
        "extractor": EXTRACTOR,
        "runtime_ready": False,
        "input_contract": {
            "function": "extract_records",
            "signature": "(pe: MiniPE, raw_vehicles: list[dict]) -> dict",
            "raw_vehicles": (
                "the parser's raw pre-normalizer vehicle rows with source_index, "
                "raw_va, raw_size and hex raw_bytes; the station list is read from "
                "those exact bytes and never from a second parse"),
            "vehicle_row_validation": (
                "raw_size and the decoded hex length must agree and cover the "
                "station list to +0x1FFE; a supplied raw_va must equal "
                "0x00C4F020 + source_index*0x26A8; a non-CMBS source_title and a "
                "duplicate source_index are rejected"),
            "raw_stage_requirement": (
                "effective/materialized rows are outside the contract: the stage-1 "
                "parent copy would erase the recorded inheritance edges and replace "
                "raw station lists"),
            "table_rows": (
                "read from the CMBS PE through MiniPE's file-backed range check; "
                "only the referenced ids at their full 0x1C stride"),
            "host_mapping": "OUT_OF_SCOPE",
        },
        "input_summary": {
            "vehicle_row_count": len(rows),
            "vehicle_source_indices": [row["source_index"] for row in rows],
        },
        "identity_domains": {
            "descriptor": {
                "domain": IDENTITY_DOMAIN,
                "entity_type": ENTITY_TYPE,
                "key": (
                    "the leading DWORD of each 0x76-byte vehicle station entry, "
                    "read for the active prefix only"),
                "mapping_status": MAPPING_STATUS,
            },
        },
        "reference_index": {
            ENTITY_TYPE: {
                "identity_domain": IDENTITY_DOMAIN,
                "target_base_va": _hex32(DESCRIPTOR_TABLE_VA),
                "target_stride": DESCRIPTOR_STRIDE,
                "referenced_indices": sorted(references),
                "referenced_index_count": len(references),
                "referrer_count_total": reference_edges_total,
                "targets": targets,
            }
        },
        "reference_edges_total": reference_edges_total,
        "read_failures": read_failures,
        "unresolved_source_references": unresolved_source_references,
        "station_scan": {
            "vehicle_base_va": _hex32(VEHICLE_BASE_VA),
            "vehicle_stride": VEHICLE_STRIDE,
            "station_list_offset": STATION_LIST_OFFSET,
            "station_entry_stride": STATION_ENTRY_STRIDE,
            "station_slot_limit": STATION_SLOT_LIMIT,
            "station_list_bytes": STATION_LIST_BYTES,
            "station_list_end_offset": STATION_LIST_END_OFFSET,
            "station_list_end_note": (
                "the 20-slot span ends exactly at +0x1FFE, the first byte of the "
                "keyed-record region; the bound is the native loop extent and "
                "neither it nor the region boundary is a descriptor-table capacity"),
            "read_width": STATION_DESCRIPTOR_WIDTH,
            "read_width_note": (
                "only the leading DWORD of each station entry is read as the "
                "descriptor key; the remaining 0x72 entry bytes are not consumed "
                "here"),
            "termination_rule": (
                "zero at the current slot stops the native active query; a zero at "
                "slot 0 is a legitimate empty station list; slots after the first "
                "zero are never active references"),
            "vehicle_station_lists": vehicle_entries,
        },
        "descriptor_geometry": {
            "physical_row_base_va": _hex32(DESCRIPTOR_PHYSICAL_TABLE_VA),
            "class_base_va": _hex32(DESCRIPTOR_TABLE_VA),
            "row_stride": DESCRIPTOR_STRIDE,
            "row_bytes": DESCRIPTOR_STRIDE,
            "row_count_proven": DESCRIPTOR_ROW_COUNT_PROVEN,
            "next_domain_va": _hex32(DESCRIPTOR_NEXT_DOMAIN_VA),
            "row_id_offset": DESCRIPTOR_ROW_ID_OFFSET,
            "row_id_width": DESCRIPTOR_ROW_ID_WIDTH,
            "category_offset": DESCRIPTOR_CATEGORY_OFFSET,
            "category_width": DESCRIPTOR_CATEGORY_WIDTH,
            "payload_offset": DESCRIPTOR_PAYLOAD_OFFSET,
            "payload_width": DESCRIPTOR_PAYLOAD_WIDTH,
            "consumer_payload": {
                "offset": DESCRIPTOR_CONSUMER_PAYLOAD_OFFSET,
                "bytes": DESCRIPTOR_CONSUMER_PAYLOAD_BYTES,
                "note": (
                    "the id-first row's bytes after the id (class..c16); a 28-byte "
                    "read at the class base instead ends on the next row's id"),
            },
            "decoded_source_fields": [
                "+0x00 row id",
                "+0x04 class/category",
                "+0x12 unaligned category-local payload DWORD",
            ],
            "unowned_bytes_note": (
                "16 bytes stay in unknown_spans per record; the values observed at "
                "the host-paired offsets are reported under "
                "unproven_field_observations and are not source field ownership"),
            "table_extent_note": (
                "79 id-first rows (0..78); row 78 is the class-9 row and "
                "0x00B956E4 is the next domain's zero sentinel.  No station "
                "consumer has a captured bounds check, so the extent is the byte "
                "range between the structures, not a code-proven capacity"),
            "table_capacity": "UNKNOWN",
            "terminating_row": (
                "row 78 carries class 9 and is the last row before the next domain; "
                "class 9 is observed, not a proven stop condition"),
            "unreferenced_rows_read": False,
            "descriptor_0_read": False,
            "descriptor_0_note": (
                "id 0 is the station-list terminator and is never read or emitted "
                "as a descriptor record"),
            "table_read_va_wrap_guard": (
                "a non-wrapping 0x00B94E40 + id*0x1C calculation that would exceed "
                "the 32-bit space is reported as a read failure instead of being "
                "wrapped"),
            "row_identity_guard": (
                "a read row whose +0x00 id differs from its index is reported as an "
                "unresolved identity mismatch instead of being emitted; an id at or "
                "past the 79-row extent is never read"),
        },
        "dispatch": {
            "dispatch_table_va": _hex32(DISPATCH_TABLE_VA),
            "dispatch_row_stride": DISPATCH_STRIDE,
            "case_offset": DISPATCH_CASE_OFFSET,
            "case_width": DISPATCH_CASE_WIDTH,
            "captured_class_rows": DISPATCH_CAPTURED_CLASS_ROWS,
            "captured_case_by_class": list(CAPTURED_DISPATCH_CASE_BY_CLASS),
            "captured_case_use": (
                "cross-check only; every record's case is the value read from the "
                "source PE dispatch row"),
            "case_payload_rules": {
                str(case): dict(rule) for case, rule in sorted(CASE_RULES.items())
            },
            "case_rules_note": CASE_RULES_NOTE,
        },
        "native_evidence": NATIVE_EVIDENCE,
        "scope_limits": list(SCOPE_LIMITS),
        "notes": {
            "terminator_is_not_a_record": (
                "a zero station key terminates the list; it never resolves to a "
                "descriptor row and id 0 is never read"),
            "empty_list_is_legal": (
                "a vehicle whose slot 0 is zero is reported with "
                "empty_station_list=true and zero references; it is not an error "
                "and no row is invented for it"),
            "post_terminator_slots": (
                "slots after the first zero keep their raw bytes in the vehicle-row "
                "record; they are listed as inactive evidence and are never claimed "
                "active"),
            "slot_limit_without_terminator": (
                "a vehicle whose 20 slots hold no zero is reported in "
                "slot_limit_reached_without_terminator and contributes exactly the "
                "20 in-bound keys; nothing beyond slot 19 is read"),
            "single_emission": (
                "a descriptor referenced from several slots or vehicles is emitted "
                "once and every referrer is kept on its referrers list"),
            "zero_payload_is_data": (
                "a category-local payload of 0 is a real value and is emitted as "
                "such; it is not read as a missing payload"),
            "raw_vs_effective": (
                "the raw station list is the one followed here; the stage-1 "
                "parent-copy rule is recorded as a source definition rule edge and "
                "never applied"),
        },
        "source_definition_rule_edges": inheritance_edges,
        "raw_vs_effective": {
            "input_stage": (
                "raw static PE vehicle row bytes (pre-normalizer stage) supplied by "
                "the caller; no effective row is substituted"),
            "effective_substitution": False,
            "stage1_rule": NATIVE_EVIDENCE["stage1_rule"],
            "stage1_effect_on_station_lists": (
                "an eligible child's active station list would become the parent's "
                "list because the copied range includes +0x16C6..+0x1FFD; each such "
                "edge is recorded with the inherited list and the raw list remains "
                "the one this module follows"),
            "descriptor_rows_added_by_inheritance_edges": dispatch_inherited_edges,
            "edge_policy": (
                "no parent/child row and no descriptor row is pulled in on account "
                "of an inheritance edge; a later consumer that wants the effective "
                "list must apply the recorded rule explicitly"),
            "edge_count": len(inheritance_edges),
            "edges_with_inherited_lists": sum(
                1 for edge in inheritance_edges
                if edge["inherited_active_descriptor_ids"] is not None),
        },
        "byte_accounting": {
            "descriptor_record_bytes": emitted_record_bytes,
            "decoded_bytes": decoded_bytes_total,
            "unknown_bytes": unknown_bytes_total,
            "overlap_bytes": overlap_bytes_total,
            "record_count": len(records),
            "note": (
                "the parser's _build_field_accounting is the only per-record ledger; "
                "every record satisfies decoded_bytes + unknown_bytes == 28 with "
                "zero overlap bytes"),
        },
        "superseded_argument_note": (
            "aio/analysis/porting_wave25_station_desc_crosswalk.json is not used as "
            "a capacity, identity or payload-equivalence argument"),
        "summary": {
            "emitted_record_count": len(records),
            "referenced_index_count": len(references),
            "referent_ids": sorted(references),
            "reference_edge_count_total": reference_edges_total,
            "read_failure_count": len(read_failures),
            "emitted_record_bytes_total": emitted_record_bytes,
            "decoded_bytes_total": decoded_bytes_total,
            "unknown_bytes_total": unknown_bytes_total,
            "overlap_bytes_total": overlap_bytes_total,
            "empty_station_list_vehicles": sorted(
                entry["source_index"] for entry in vehicle_entries
                if entry["empty_station_list"]),
            "vehicles_without_terminator_within_slot_limit": sorted(
                entry["source_index"] for entry in vehicle_entries
                if entry["slot_limit_reached_without_terminator"]),
            "inheritance_edge_count": len(inheritance_edges),
            "dispatch_case_counts": _case_counts(records),
            "class23_construction_dependency_records": sum(
                1 for record in records
                if "construction_dependencies" in record),
            "station_private_descriptor_rows":
                station_private_descriptors["summary"]["row_count"],
            "station_private_descriptor_gaps":
                station_private_descriptors["summary"]["gaps"],
        },
    }

    return {
        "records": records,
        "row_layouts": _row_layouts(len(records)),
        "metadata": metadata,
        "references": reference_edges,
        "reachable_descriptor_ids": sorted(
            record["source_index"] for record in records),
        "unresolved_descriptor_ids": sorted(
            failure["source_index"] for failure in read_failures),
        "station_private_descriptors": station_private_descriptors,
        "station_private_descriptor_refs": station_private_refs,
    }


def parameter_demand(result: Dict[str, Any]) -> Dict[str, Any]:
    """The canonical source-domain ids this station export's rows actually need.

    Collects, from every class-2/3 descriptor record's ``construction_
    dependencies.parameter_row``, the canonical family row id the payload
    selects -- the smallarm-table id for class 2 rows whose payload passes the
    FUN_005C4D40 entry clamp into a row read, and the support-table id for
    every class-3 row.  Clamp states that read no row (payload 0, 28 and
    > 28) contribute nothing.

    Each demand id maps to the concrete descriptor owners that reach it: one
    edge per (descriptor, payload) with the descriptor's ``source_index``,
    ``raw_va``, ``raw_offset`` and the payload field's exact in-row
    coordinates, so every merged canonical row can name its station owners.
    The parser merges these into its personnel extraction so the canonical
    rows are emitted once with both parent sets.
    """
    smallarm_edges: Dict[int, List[Dict[str, Any]]] = {}
    support_edges: Dict[int, List[Dict[str, Any]]] = {}
    for record in result.get("records") or []:
        dependencies = record.get("construction_dependencies")
        if not isinstance(dependencies, dict):
            continue
        row = dependencies.get("parameter_row")
        if not isinstance(row, dict):
            continue
        resolution = row.get("resolution")
        if resolution == "source_row_read" or (
                resolution == "source_row_read_name_unresolved"):
            payload = row.get("payload_u32")
            if type(payload) is not int:
                continue
            category = record.get("category")
            if category == STATION_CLASS2_DESCRIPTOR_CLASS:
                targets = smallarm_edges
                field_name = "category_local_payload_index"
            elif category == STATION_CLASS3_DESCRIPTOR_CLASS:
                targets = support_edges
                field_name = "category_local_payload_index"
            else:
                continue
            targets.setdefault(payload, []).append({
                "descriptor_source_index": record.get("source_index"),
                "descriptor_raw_va": record.get("raw_va"),
                "descriptor_raw_offset": record.get("raw_offset"),
                "descriptor_raw_size": record.get("raw_size"),
                "field": field_name,
                "field_offset": DESCRIPTOR_PAYLOAD_OFFSET,
                "field_width": DESCRIPTOR_PAYLOAD_WIDTH,
                "payload_u32": payload,
                "identity_domain": (
                    "CMBS.vehicle_station_descriptor"),
            })
    return {
        "personnel_smallarm": {
            index: sorted(edges, key=lambda edge: (
                edge["descriptor_source_index"]
                if type(edge["descriptor_source_index"]) is int else -1))
            for index, edges in sorted(smallarm_edges.items())
        },
        "personnel_support_table_row": {
            index: sorted(edges, key=lambda edge: (
                edge["descriptor_source_index"]
                if type(edge["descriptor_source_index"]) is int else -1))
            for index, edges in sorted(support_edges.items())
        },
    }


def _case_counts(records: List[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for record in records:
        case = record["category_dispatch"].get("case")
        key = "unresolved" if case is None else str(case)
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))
