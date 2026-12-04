#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Resolve the CMBS D38 ``+0x30`` Support identity against the host support rows.

The field is a *row index into the class-3 support/mortar profile table*, in
both titles, not a formation ``type_tag`` support id:

* source ``FUN_006BD100`` (``0x006BD2D2``) loads ``[d38+0x30]`` and, when it is
  nonzero, emits the ``(kind=2, id)`` pair (``0x006BD2E5..0x006BD2FE``).  The
  kind-2 consumers ``FUN_0070B5E0`` (``0x0070B689/0x0070B68F``) and
  ``FUN_006DD9D0`` (``0x006DDA95/0x006DDA9C``) compute
  ``0x00A9D494 + id*0x228`` and convert the f32 there with ``CVTTSS2SI``.
* host ``FUN_006B5000`` (``0x006B51D3``) loads ``[d38+0x30]`` and pushes the
  pair ``(type 2, value = id)`` into the weapon-slot vector — the same
  ``(2, id)`` identity the source emitter publishes.
* host ``FUN_006336A0`` (``0x0063374A``) and ``FUN_00633B00`` (``0x00633B7A``)
  use the value as a row index: ``0x00ADDCFC + id*0x150`` is row ``+0x11C``,
  and both scan that sub-record.  ``FUN_006A2C10`` (``0x006A2CE0``) and
  ``FUN_006B5680`` (``0x006B58A9``) gate their support-weapon construction on
  the same field.

``0x00A9D494`` is the source table's consumer view (row base ``0x00A9D3B0`` +
``0xE4``, stride ``0x228``, 7 proven rows); ``0x00ADDCC4`` is the host view
(row base ``0x00ADDBE0`` + ``0xE4``, stride ``0x150``, 11 proven rows, self id
at ``+0x00``).  See ``export_station_mortar_sites.py`` for the verified host
geometry and ``station_payload_domain.py`` for the class-3 field decode.

A source row is resolved to a native host row only when every value the
captured consumers read is equal after the same-run Ammo crosswalk, and the
only byte differences over the host row's 0x150 bytes are the title-local
identity fields:

    +0x00  row self id                     (row ordinal in its own table)
    +0x08  Name dictionary ordinal         (title-local name index)
    +0x1C  ammo list [0] id                (translated through the crosswalk)
    +0x24  ammo list [1] id
    +0x2C  ammo list [2] id
    +0xE8  sound definition id             (translated through the sound
                                            definition crosswalk below; the
                                            native row carries the host's own)

``+0xE8`` is not a bare ordinal and its title-local offset is not a fixed
delta.  Both titles have one reader of the dword: the getter ``FUN_005BDAF0``
(host) / ``0x005C3DF0`` (source), which computes
``row[obj+0x5C or +0x64].+0xE8`` and writes it as the first of two outputs
(the second is always 0).  It is vtable slot ``0x114`` of ``??_7Mortar@@6B@``
and ``??_7HeavyMortar@@6B@``.  Its only callers pass the value as the sound
id argument of the ``Packet_Sound`` emitter (``sub_6CAE60`` host /
``0x006D31F0`` source), and ``Packet_Sound``'s play step (``0x654940``) feeds
it to ``sub_6CA840``, which resolves it against the static sound definition
table at ``byte_E24E24 + 0x54*id`` (source ``0xD47AE4 + 0x54*id``):
the row's NUL name at ``+0x00``, its volume/parameter dwords at ``+0x3C`` and
``+0x40``, and the runtime variant count at ``word_E5B1C0[id]``.  Each
definition row also carries its own id at ``+0x50`` (``id+1`` in both titles),
which is title-local and excluded from the content compare.  The id space is
title-local by construction: the same consumers remap fixed ids per title
(host 26/29 -> 27/28,30/31; source 24/27 -> 25/26,28/29).

The sound crosswalk is therefore derived from the two binaries in the same
run: a source sound id resolves to the unique host sound row with an equal
``+0x00..+0x50`` content window (name and parameters).  The observed mortar
definitions map 59->63 (``mortar 60``), 60->64 (``mortar 81``) and
61->65 (the second ``mortar 81`` parameter set), while ``+0xE8`` pairs that
merely happen to differ by 4 are not evidence of anything.  A source id whose
definition has no unique host content match blocks the row; the source value is
never installed and the number is never assumed equal.

Everything else in the host row window — type ``+0x0C``, ``+0x10``/``+0x14``,
count ``+0x18``, the list floats, ``+0xE4``, ``+0xEC``/``+0xF0``, the trailing
``+0xDC`` dword, the embedded NUL name at ``+0x101`` and the whole
``+0x11C..+0x150`` sub-record the two TOE consumers scan — must match
byte-for-byte.  Only the host-visible 0x150 window is compared.  The source row's extra
0x228-0x150 tail has no host slot at all: the host row is 0x150 and every host
consumer is bounded by it.  A decoded-instruction scan of both programs for
operand constants naming either row array (41 source field operands + 2 scan-end
compares; the host header's 41 field operands + 2 scan-end compares plus 7 reads
of the adjacent structure) finds no in-row displacement past ``+0x11C``.  That
bounds the captured direct constant-offset consumers only: a row pointer carried
across functions, a second immediate added to a row pointer, or a negative
displacement would not appear in it, so the scan does not prove the source tail
has no consumer.  The tail is therefore neither copied nor claimed, and no reader
of it is invented or denied.

No host row is guessed: a source id with no exact match, with more than one
match, or whose Ammo list cannot be translated stays an explicit blocked entry
and never enters ``support_map``.

A source row with no native equivalent is not lost either.  The class-3 table
union is the existing rule for exactly that case: ``produce_cmbs_mortar_profiles``
converts the source row into a private 0x150 row with its own Ammo, Name and
sound identities, and the run's ``station_mortar_profiles.json`` carries the
conversion.  When such a converted profile for the same source row is supplied
(``--mortar-profiles``), the entry becomes ``private_profile_binding``: the D38
``+0x30`` field ships ``0x4D000000|source_profile_id`` and the runtime rewrites
it to the union row this load assigns, exactly like a class-3 station
descriptor's ``+0x0E``.  The document verifies that binding by requiring the
supplied profile's own ``source_row_hex`` to be this source row's bytes, so a
profile produced for another row can never be bound here.  A referenced source
row with neither a native equal nor a supplied conversion is an explicit
``private_profile_demand`` (what the producer must convert next), never a
same-number fallback.

Which source support ids are involved is read from the title itself: the D38
weapon-set table at ``0x00B66CB0 + id*0x38`` (payload ``+0x04``, Support at
payload ``+0x30``) is scanned until its record prefix stops naming the row, and
the nonzero Support ids become the default request set.  ``--support-ids``
still forces a specific set.  Source rows no D38 row references are reported as
``unreferenced_source_ids`` with their native status, never as a gap.

The emitted ``support_map`` stays the native-row object
``allocate_private_d40_crew_rows.py --support-map`` already reads;
``private_support_map`` carries the ``0x4D000000|id`` references the same
allocator writes into a private D38 row.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import station_payload_domain as spd  # noqa: E402
from vehicle_row_crosswalk import Image, load_ammo_crosswalk  # noqa: E402

SCHEMA = "aio.cmx2.support-record-crosswalk.v1"
SOURCE_TITLE = "CMBS"
SOURCE_PROGRAM = "/cmbs_unpacked.exe"
HOST_PROGRAM = "/CM Shock Force 2.exe"

SUPPORT_VIEW_SOURCE = 0x00A9D494
SUPPORT_VIEW_HOST = 0x00ADDCC4
SUPPORT_ROW_SOURCE = spd.CLASS3_SOURCE_ROW_BASE
SUPPORT_ROW_HOST = spd.CLASS3_HOST_ROW_BASE
SUPPORT_STRIDE_SOURCE = spd.CLASS3_SOURCE_STRIDE
SUPPORT_STRIDE_HOST = spd.CLASS3_HOST_STRIDE
SUPPORT_SOURCE_ROWS = spd.CLASS3_SOURCE_ROW_COUNT
SUPPORT_HOST_ROWS = spd.CLASS3_HOST_ROW_COUNT
SUPPORT_ROW_BYTES = spd.CLASS3_HOST_ROW_BYTES
SUPPORT_SUBRECORD_OFFSET = 0x11C

# D38 weapon-set table of the source title: physical row at
# 0x00B66CB0 + id*0x38 = [u32 record index][0x34 consumer payload]; the Support
# field is payload +0x30.  The host mirror is 0x00B272C0/0x38 (consumer payload
# at 0x00B272C4).  The table is read as data (the same geometry
# allocate_private_d40_crew_rows.py writes), never as code.
D38_SOURCE_ROW_BASE = 0x00B66CB0
D38_SOURCE_STRIDE = 0x38
D38_SOURCE_PAYLOAD_OFFSET = 0x04
D38_SOURCE_SUPPORT_OFFSET = 0x30
D38_SOURCE_ROW_LIMIT = 4096

# A converted class-3 profile references the same identity the class-3 station
# descriptor's +0x0E DWORD carries; the runtime union rewrites it to the union
# row this load assigns.
PROFILE_REFERENCE_BASE = spd.CLASS3_PROFILE_REFERENCE_BASE
PROFILE_REFERENCE_MASK = spd.CLASS3_PROFILE_REFERENCE_MASK

STATUS_NATIVE = "native_row_equivalent"
STATUS_PRIVATE = "private_profile_binding"
STATUS_PRIVATE_DEMAND = "private_profile_demand"
MORTAR_PROFILE_SCHEMA = "aio.cmx2.station-mortar-profiles.v1"

TITLE_LOCAL_BYTE_OFFSETS = {
    0x00: "row_self_id",
    0x08: "name_dictionary_ordinal",
    0x1C: "ammo_list[0].id",
    0x24: "ammo_list[1].id",
    0x2C: "ammo_list[2].id",
    0xE8: "sound_definition_id",
}
CONSUMER_BYTE_WINDOWS = (
    (0x04, 0x08, "stream key (FUN_005BD413 / FUN_005BD49B scan)"),
    (0x0C, 0x0C, "type dword (class-3 consumer)"),
    (0x10, 0x08, "field_10/field_14"),
    (0x18, 0x04, "count dword (class-3 consumer)"),
    (0x1C, 0x18, "ammo (id, f32) list; ids title-local, floats compared"),
    (0x34, 0xA8, "list body + +0xDC trailing dword"),
    (0xDC, 0x04, "trailing dword"),
    (0xE4, 0x04, "f32 read by FUN_0070B5E0/FUN_006DD9D0 (source) and "
                 "FUN_006336A0/FUN_00633B00/FUN_006B5000 (host)"),
    (0xE8, 0x04, "sound definition id read by FUN_005BDAF0 (vtable slot 0x114) "
                 "and consumed by sub_6CAE60 as the Packet_Sound id"),
    (0xEC, 0x08, "+0xEC/+0xF0 indices (class-3 consumer)"),
    (0x101, 0x4F, "embedded NUL name (+0x101)"),
    (0x11C, 0x34, "sub-record scanned by FUN_006336A0 @0x0063374A and "
                  "FUN_00633B00 @0x00633B7A via 0x00ADDCFC + id*0x150"),
)

CONSUMER_SITES = {
    "source_emitter": "FUN_006BD100 0x006BD2D2 MOV EDX,[EAX+0xB66CE4] (d38+0x30); "
                      "0x006BD2E5..0x006BD2FE emits the (kind=2, id) pair",
    "source_kind2_readers": [
        "FUN_0070B5E0 0x0070B689 IMUL EAX,[ECX],0x228; 0x0070B68F "
        "CVTTSS2SI EAX,[EAX+0x00A9D494]",
        "FUN_006DD9D0 0x006DDA95 IMUL ECX,[EAX+0x4],0x228; 0x006DDA9C "
        "CVTTSS2SI ECX,[ECX+0x00A9D494]",
    ],
    "host_identity_pair": "FUN_006B5000 0x006B51D3 MOV EDX,[EAX+0xB272F4]; "
                          "0x006B51E6..0x006B51FF pushes (type 2, value=EDX)",
    "host_gates": [
        "FUN_006A2C10 0x006A2CE0 MOV ECX,[ESI+0xB272F4]; 0x006A2CE6..E8 TEST/JZ",
        "FUN_006B5680 0x006B58A9 MOV ECX,[ECX+0xB272F4]; 0x006B58AF..B1 TEST/JZ",
    ],
    "host_row_index": [
        "FUN_006336A0 0x0063374A MOV EDX,[EAX+0xB272F4]; 0x00633757 "
        "&DAT_00ADDCFC + id*0x150 (row +0x11C)",
        "FUN_00633B00 0x00633B7A MOV EAX,[ESI*8+0xB272F4]; 0x00633B89 "
        "IMUL EBP,EAX,0x150; ADD EBP,0x00ADDCFC",
    ],
    "table_geometry": "export_station_mortar_sites.py: host 11 rows x 0x150 at "
                      "0x00ADDBE0 with row self id at +0x00 and scan end "
                      "0x00ADEA54; source mirror 0x00A9D3B0 x 0x228, 7 rows, "
                      "scan end 0x00A9E2CC",
    "distinct_from": "formation type_tag 7..11 support tables "
                     "(0x00B5E140/0x18, 0x00B5E1C0/0x14, 0x00B81ED8/0x14, "
                     "0x00B7F3D8/0x158, 0x00B600BC/0x30); this domain is the "
                     "class-3 support/mortar profile row index and is never "
                     "merged with them",
}

SOUND_CONSUMER_SITES = {
    "getter_host": (
        "FUN_005BDAF0 0x5BDAF0: IMUL EAX,[ECX+0x5C],0x150; MOV ECX,"
        "DS:0xADDCC8[EAX]; out1 = class3_row[obj+0x5C].+0xE8, out2 = 0 "
        "(RET 8). 0xADDCC8 = 0xADDBE0 + 0xE8, so this reads the row's sound "
        "definition id. Its only direct data reference is 0x5BDAF7 inside the "
        "getter; the getter itself is referenced only from the vtable slots "
        "0xB9A198 and 0xB9A3E0 (= bases 0xB9A084/0xB9A2CC + 0x114; the earlier "
        "capture labelled those ??_7Mortar@@6B@ / ??_7HeavyMortar@@6B@, the "
        "slot arithmetic and contents were re-read here)"),
    "getter_source": (
        "0x5C3DF0: IMUL EAX,[ECX+0x64],0x228; MOV ECX,[EAX+0xA9D498] "
        "(RET 8); 0xA9D498 = 0xA9D3B0 + 0xE8, the same getter shape. Its only "
        "direct data reference is 0x5C3DF7; the getter is referenced only from "
        "the vtable slots 0xB9C168 / 0xB9BF20 (= bases 0xB9C054/0xB9BE0C + "
        "0x114)"),
    "host_callers": [
        "sub_5B35E0 0x5B35EF CALL [EAX+0x114] -> sub_6CAE60(id, pos, 1, 0|150, "
        "0, 2); remaps id 26 -> 27/28 and 29 -> 30/31 for burst variants",
        "sub_600020 case 3 0x6004FD CALL [EAX+0x114] -> sub_6CAE60(id, pos, 1, "
        "0, 0, 2)",
    ],
    "source_callers": [
        "0x5B949F CALL [EAX+0x114]; remaps 0x18 -> 0x19/0x1A and 0x1B -> "
        "0x1C/0x1D",
        "0x607299 CALL [EAX+0x114] -> 0x006D31F0 (Packet_Sound emitter)",
    ],
    "packet": (
        "sub_6CAE60 builds Packet_Sound and stores the value at packet+0x0C; "
        "0x654940 reads [this+0x0C] and calls sub_7CA6D0 / sub_6CA840"),
    "sound_table": (
        "sub_6CA840: if (id > 0x4EF) return; name = byte_E24E24 + 0x54*id; "
        "variant count = word_E5B1C0[id]; volume row+0x40; then "
        "sub_6C8B40(name, row+0x3C, pos, volume).  Source mirror is "
        "FUN_006D2BD0 at 0x006D2C78/0x006D2C86 (IMUL ..,0x54; "
        "LEA ..,[..+0xD47AE4]), guard 0x4E9, variant word 0xD7DD70[id]"),
    "table_geometry": (
        "host 0x00E24E24, source 0x00D47AE4, row 0x54 bytes; the row's own id "
        "sits at +0x50 as id+1 in both tables (host proven rows 1263, source "
        "1257, matching the 0x4EF guard)"),
    "distinct_from": "the runtime variant count word_E5B1C0 (0xE5B1C0), which "
                     "is not part of the static definition row",
}

AMMO_VIEW_FIELDS = ("ammo_plus_14_u32", "subtable_plus_00_u32",
                    "ammo_plus_2c_u32", "ammo_plus_48_u32",
                    "second_ammo_plus_2c_u32", "ammo_plus_4c_u32")

# +0xE8 is the same title-local sound-definition index domain the class-5 pool
# row's +0x28 uses; ``station_payload_domain.class5_sound_identity`` already
# resolves it by definition name (and by the consumer fields +0x3C..+0x4F when
# a name is duplicated) against the per-title 0x54-byte tables
# (source 0x00D47AE4 / host 0x00E24E24, limits 0x4E9 / 0x4EF).  This module
# only adds the class-3 getter chain that reaches that id.
SUPPORT_SOUND_CONSUMERS = {
    "getter_host": (
        "FUN_005BDAF0 0x5BDAF0: IMUL EAX,[ECX+0x5C],0x150; MOV ECX,"
        "DS:0xADDCC8[EAX]; out1 = class3_row[obj+0x5C].+0xE8, out2 = 0, "
        "RET 8 (0xADDCC8 = 0xADDBE0 + 0xE8). Its only direct data reference is "
        "0x5BDAF7; the getter is referenced only from vtable slots 0xB9A198 / "
        "0xB9A3E0 = bases 0xB9A084 / 0xB9A2CC + 0x114"),
    "getter_source": (
        "0x5C3DF0: IMUL EAX,[ECX+0x64],0x228; MOV ECX,[EAX+0xA9D498], RET 8 "
        "(0xA9D498 = 0xA9D3B0 + 0xE8), the same getter shape; its only direct "
        "data reference is 0x5C3DF7 and the getter is referenced only from "
        "vtable slots 0xB9C168 / 0xB9BF20 = bases 0xB9C054 / 0xB9BE0C + 0x114"),
    "callers": (
        "host sub_5B35E0 @0x5B35EF and sub_600020 case 3 @0x6004FD CALL "
        "[EAX+0x114] and pass the value to sub_6CAE60 (Packet_Sound id); "
        "source mirrors FUN_005B9490 @0x5B949F and FUN_00606DF0 case 3 "
        "@0x607299 (emitter 0x006D31F0). The consumers remap fixed ids per "
        "title (host 26/29 -> 27/28,30/31; source 24/27 -> 25/26,28/29), so "
        "the id space is title-local"),
    "playback": (
        "0x654940 reads Packet_Sound+0x0C and calls sub_7CA6D0 / sub_6CA840; "
        "sub_6CA840 resolves 0x00E24E24 + 0x54*id (source FUN_006D2BD0 @ "
        "0x006D2C78/0x006D2C86 over 0x00D47AE4)"),
}


class CrosswalkError(Exception):
    """The inputs are missing or use an unexpected geometry."""


def sound_identities(source: Any, host: Any, source_ids: Sequence[int]
                     ) -> Dict[int, Dict[str, Any]]:
    """Resolve the referenced +0xE8 sound ids with the existing crosswalk.

    ``station_payload_domain.class5_sound_identity`` is the module that already
    proves this title-local sound-definition domain (it resolves the class-5
    pool row's +0x28, the same 0x54-byte tables, by definition name and by the
    consumer fields +0x3C..+0x4F when a name is duplicated).  The class-3
    +0xE8 value is the same domain, so it is resolved by that function rather
    than by a second table reader or a numeric assumption.
    """
    results: Dict[int, Dict[str, Any]] = {}
    for source_id in sorted({int(value) for value in source_ids if value}):
        results[source_id] = spd.class5_sound_identity(source, host, source_id)
    return results


def _sound_definition_summary(results: Dict[int, Dict[str, Any]]
                              ) -> Dict[str, Any]:
    """The per-id sound identity evidence the document carries."""
    pairs: Dict[str, Any] = {}
    for source_id, result in sorted(results.items()):
        pairs[str(source_id)] = {
            "status": result.get("status"),
            "host_sound_id": result.get("host_sound_id"),
            "sound_name": result.get("sound_name"),
            "host_sound_name": result.get("host_sound_name"),
            "host_match_count": result.get("host_match_count"),
            "disambiguated_by_entry_fields":
                bool(result.get("disambiguated_by_entry_fields")),
            "unresolved_reasons": result.get("unresolved_reasons") or [],
        }
    return pairs


def _row_differences(source_row: bytes, host_row: bytes) -> List[Dict[str, Any]]:
    """Every differing byte of the two 0x150 windows, grouped into dwords."""
    if len(source_row) < SUPPORT_ROW_BYTES or len(host_row) < SUPPORT_ROW_BYTES:
        raise CrosswalkError("row windows are shorter than the host row")
    differing = [offset for offset in range(SUPPORT_ROW_BYTES)
                 if source_row[offset] != host_row[offset]]
    groups: List[List[int]] = []
    for offset in differing:
        if groups and offset == groups[-1][1] + 1:
            groups[-1][1] = offset
        else:
            groups.append([offset, offset])
    result: List[Dict[str, Any]] = []
    for start, end in groups:
        dword = start - (start % 4)
        result.append({
            "start_offset": start,
            "end_offset": end,
            "dword_offset": dword,
            "title_local_field": TITLE_LOCAL_BYTE_OFFSETS.get(dword),
            "source_bytes": source_row[start:end + 1].hex(),
            "host_bytes": host_row[start:end + 1].hex(),
        })
    return result


def _consumer_differences(source_profile: Dict[str, Any],
                          host_profile: Dict[str, Any],
                          source_row: bytes, host_row: bytes,
                          translated_sound_id: Optional[int]
                          ) -> List[Dict[str, Any]]:
    """Differences outside the title-local byte set, plus the Ammo view.

    ``+0xE8`` is compared as a sound definition id: the source value is
    translated through this run's sound definition crosswalk and the result
    must equal the host row's own id.  A missing translation is a difference,
    never an ignored field.
    """
    differences: List[Dict[str, Any]] = []
    if translated_sound_id != host_profile["e8_u32"]:
        differences.append({
            "field": "e8_u32",
            "source": source_profile["e8_u32"],
            "host": host_profile["e8_u32"],
            "translated_host_sound_id": translated_sound_id,
        })
    for field in ("field_04_u32", "type_u32", "field_10_u32", "field_14_u32",
                  "count_u32", "e4_u32", "ec_u32", "f0_u32", "trailing_dc_u32"):
        if source_profile[field] != host_profile[field]:
            differences.append({"field": field,
                                "source": source_profile[field],
                                "host": host_profile[field]})
    if source_profile["list_floats_u32"] != host_profile["list_floats_u32"]:
        differences.append({"field": "list_floats_u32",
                            "source": source_profile["list_floats_u32"],
                            "host": host_profile["list_floats_u32"]})
    if len(source_profile["list_ids"]) != len(host_profile["list_ids"]):
        differences.append({"field": "list_length",
                            "source": len(source_profile["list_ids"]),
                            "host": len(host_profile["list_ids"])})
    source_views = source_profile["ammo_consumer_views"]
    host_views = host_profile["ammo_consumer_views"]
    for slot in range(min(len(source_views), len(host_views))):
        left, right = source_views[slot], host_views[slot]
        for key in AMMO_VIEW_FIELDS:
            if left.get(key) != right.get(key):
                differences.append({
                    "field": f"ammo_consumer_views[{slot}].{key}",
                    "source": left.get(key), "host": right.get(key),
                    "source_ammo_id": left.get("source_ammo_id"),
                    "host_ammo_id": right.get("host_ammo_id")})
    if source_row[0x101:0x150] != host_row[0x101:0x150]:
        differences.append({"field": "embedded_name_and_tail_0x101_0x150",
                            "source": source_row[0x101:0x150].hex(),
                            "host": host_row[0x101:0x150].hex()})
    if source_row[SUPPORT_SUBRECORD_OFFSET:SUPPORT_ROW_BYTES] != \
            host_row[SUPPORT_SUBRECORD_OFFSET:SUPPORT_ROW_BYTES]:
        differences.append({"field": "subrecord_0x11C_0x150",
                            "source": source_row[SUPPORT_SUBRECORD_OFFSET:
                                                 SUPPORT_ROW_BYTES].hex(),
                            "host": host_row[SUPPORT_SUBRECORD_OFFSET:
                                             SUPPORT_ROW_BYTES].hex()})
    return differences


def _source_row(image: Any, index: int, ammo_map: Optional[Dict[int, int]]
                ) -> Tuple[Dict[str, Any], bytes]:
    profile = spd.class3_profile(image, index, True, ammo_map)
    return profile, bytes.fromhex(profile["row_hex"])


def _host_row(image: Any, index: int) -> Tuple[Dict[str, Any], bytes]:
    profile = spd.class3_profile(image, index, False, None)
    return profile, bytes.fromhex(profile["row_hex"])


def d38_support_references(source: Any) -> Dict[str, Any]:
    """Read the source D38 weapon-set table's Support references.

    The table is data: physical row ``0x00B66CB0 + id*0x38`` starts with the
    record index and its consumer payload begins at ``+0x04``.  The scan stops
    at the first row whose prefix is not its index.  That is this scan's
    structural boundary, not a proof of the table's capacity; it matches the
    existing ``source_primary_weapon_requests.FIELD_EVIDENCE.d38_physical_row``
    ``captured_row_count`` (95) and its ``captured_row_count_basis``.  The
    returned rows are the real inputs that make a source support id part of this
    title's import.
    """
    rows: List[Dict[str, Any]] = []
    for index in range(D38_SOURCE_ROW_LIMIT):
        base = D38_SOURCE_ROW_BASE + index * D38_SOURCE_STRIDE
        try:
            prefix = int.from_bytes(source.read(base, 4), "little")
        except (TypeError, ValueError) as exc:
            raise CrosswalkError(
                f"D38 source row {index} is unreadable: {exc}") from exc
        if prefix != index:
            return {
                "row_base": hex(D38_SOURCE_ROW_BASE),
                "stride": D38_SOURCE_STRIDE,
                "payload_offset": hex(D38_SOURCE_PAYLOAD_OFFSET),
                "support_offset": hex(D38_SOURCE_SUPPORT_OFFSET),
                "scanned_rows": index,
                "termination": (
                    f"row {index} prefix is {prefix}, which is not its index; the "
                    "scan stops at this structural boundary and no capacity is "
                    "proven"),
                "row_count_basis": (
                    "same structural boundary as "
                    "source_primary_weapon_requests.FIELD_EVIDENCE."
                    "d38_physical_row.captured_row_count (captured row count, "
                    "not proven capacity)"),
                "rows": rows,
                "support_ids": sorted({row["source_support_id"] for row in rows}),
            }
        support = int.from_bytes(
            source.read(base + D38_SOURCE_PAYLOAD_OFFSET + D38_SOURCE_SUPPORT_OFFSET,
                        4), "little")
        if support:
            rows.append({"d38_row": index, "source_support_id": support})
    raise CrosswalkError(
        f"the D38 source table did not end inside {D38_SOURCE_ROW_LIMIT} rows")


def row_shape_equivalence(source: Any, host: Any, source_id: int
                          ) -> Dict[str, Any]:
    """Can this source row still be a native row, ignoring the Ammo identity?

    This is the demand-time screen: it compares every consumer field of the
    host-visible 0x150 window except the title-local identity dwords and the
    Ammo rows' consumer values (which need a same-run Ammo crosswalk to
    compare).  ``could_be_native`` false proves no host row can be equal, so the
    profile has to be converted; true means the final crosswalk must decide with
    the Ammo crosswalk in hand.  It never installs anything.
    """
    try:
        profile, source_row = _source_row(source, source_id, None)
    except (TypeError, ValueError) as exc:
        return {"could_be_native": False, "error": str(exc)}
    unexpected: List[Dict[str, Any]] = []
    for host_index in range(SUPPORT_HOST_ROWS):
        try:
            host_profile, host_row = _host_row(host, host_index)
        except (TypeError, ValueError):
            continue
        differences = _row_differences(source_row, host_row)
        candidate = [item for item in differences
                     if item["title_local_field"] is None]
        if not candidate and (profile["list_floats_u32"] ==
                              host_profile["list_floats_u32"]):
            return {"could_be_native": True, "host_support_row": host_index}
        unexpected = candidate
    return {"could_be_native": False,
            "closest_differences": unexpected,
            "rule": ("no host row matches every non-Ammo consumer field; the "
                     "source row needs a converted private profile")}


def _private_ammo_bindings(entry: Dict[str, Any],
                           ammo_map: Optional[Dict[int, int]]) -> List[int]:
    """Source Ammo ids of this row whose host row is a private shadow row.

    A converted class-3 profile keeps its source Ammo list and binds it to the
    shadow rows the same run allocated; those ids are >= the first private Ammo
    id (``spd.CLASS3_HOST_AMMO_ROWS`` native rows precede it).  Numeric equality
    of the consumer fields is not enough to call such a row native: the identity
    the source profile carries would be dropped and the D38 ``+0x30`` reference
    would keep pointing at the host's own Ammo rows.
    """
    private: List[int] = []
    for binding in entry.get("ammo_bindings") or []:
        source_ammo = binding.get("source_ammo_id")
        host_ammo = binding.get("host_ammo_id")
        if not isinstance(source_ammo, int) or isinstance(source_ammo, bool):
            continue
        declared = ammo_map.get(source_ammo) if ammo_map else None
        mapped = declared if isinstance(declared, int) else host_ammo
        if isinstance(mapped, int) and mapped >= spd.CLASS3_HOST_AMMO_ROWS:
            private.append(int(source_ammo))
    return private


def load_mortar_profiles(path: Optional[Path]) -> Dict[int, Dict[str, Any]]:
    """Index a same-run station_mortar_profiles.json by source profile id."""
    if path is None:
        return {}
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if document.get("schema") != MORTAR_PROFILE_SCHEMA:
        raise CrosswalkError(
            f"{path}: expected schema {MORTAR_PROFILE_SCHEMA}, got "
            f"{document.get('schema')!r}")
    profiles: Dict[int, Dict[str, Any]] = {}
    for profile in document.get("profiles") or []:
        if not isinstance(profile, dict):
            raise CrosswalkError(f"{path}: profiles entries must be objects")
        profile_id = profile.get("source_profile_id")
        if type(profile_id) is not int or profile_id <= 0:
            raise CrosswalkError(
                f"{path}: profile has no integer source_profile_id")
        profiles[profile_id] = profile
    return profiles


def _apply_private_binding(entry: Dict[str, Any], source_row: bytes,
                           profile: Dict[str, Any],
                           ammo_map: Optional[Dict[int, int]]) -> None:
    """Bind one entry to the converted profile produced from this same row."""
    profile_id = entry["source_support_id"]
    expected_source = profile.get("source_row_hex")
    if not isinstance(expected_source, str):
        raise CrosswalkError(
            f"converted profile {profile_id} carries no source_row_hex")
    if bytes.fromhex(expected_source) != source_row:
        raise CrosswalkError(
            f"converted profile {profile_id} was produced from different source "
            "bytes; refusing to bind it to this source row")
    if ammo_map is not None:
        for binding in profile.get("ammo_bindings") or []:
            source_ammo = binding.get("source_ammo_id")
            host_ammo = binding.get("host_ammo_id")
            if type(source_ammo) is not int or type(host_ammo) is not int:
                raise CrosswalkError(
                    f"converted profile {profile_id} has an untyped Ammo binding")
            declared = ammo_map.get(source_ammo)
            if binding.get("host_row_domain") == "native":
                if declared is not None and declared != host_ammo:
                    raise CrosswalkError(
                        f"converted profile {profile_id} names host Ammo "
                        f"{host_ammo} for source {source_ammo} but this run maps "
                        f"it to {declared}")
            elif declared != host_ammo:
                # A private binding must name the row this run's crosswalk
                # produced; a different id is a conversion from another run.
                raise CrosswalkError(
                    f"converted profile {profile_id} binds source Ammo "
                    f"{source_ammo} to {host_ammo}, but this run's crosswalk "
                    f"produces {declared if declared is not None else 'no mapping'}"
                    "; regenerate the profile against this Ammo crosswalk")
    host_hex = profile.get("host_row_hex")
    if not isinstance(host_hex, str) or len(host_hex) != SUPPORT_ROW_BYTES * 2:
        raise CrosswalkError(
            f"converted profile {profile_id} carries no 0x150 host_row_hex")
    union_row = profile.get("prepared_union_row")
    stream_key = profile.get("prepared_stream_key")
    if type(union_row) is not int or union_row < SUPPORT_HOST_ROWS:
        raise CrosswalkError(
            f"converted profile {profile_id} has no assigned union row >= "
            f"{SUPPORT_HOST_ROWS}")
    if type(stream_key) is not int or not (
            spd.CLASS3_PRIVATE_STREAM_KEY_START <= stream_key
            <= spd.CLASS3_PRIVATE_STREAM_KEY_LIMIT):
        raise CrosswalkError(
            f"converted profile {profile_id} has no private stream key")
    reference = PROFILE_REFERENCE_BASE | profile_id
    entry.update(
        status=STATUS_PRIVATE,
        host_row_domain="private",
        host_support_row=union_row,
        host_row_address=(
            "allocated at runtime; row base is the mortar union table and this "
            "load assigns it"),
        host_view_address=(
            "allocated at runtime; table row +0xE4"),
        host_row_hex=host_hex,
        host_name=spd.class3_embedded_name(bytes.fromhex(host_hex))[0],
        profile_reference=f"0x{reference:08X}",
        profile_reference_value=reference,
        prepared_union_row=union_row,
        prepared_stream_key=stream_key,
        host_name_index=profile.get("host_name_index"),
        source_stream_key_u32=profile.get("source_stream_key_u32"),
        ammo_bindings=[
            {"source_ammo_id": binding.get("source_ammo_id"),
             "host_ammo_id": binding.get("host_ammo_id"),
             "host_row_domain": binding.get("host_row_domain")}
            for binding in profile.get("ammo_bindings") or []],
        blocked_reason=None,
        private_profile_basis=(
            "the source row has no native equivalent and the same-run class-3 "
            "producer converted it into a private 0x150 row; the D38 +0x30 field "
            "carries 0x4D000000|source_profile_id and the runtime mortar union "
            "rewrites it to the assigned union row, exactly like a class-3 "
            "station descriptor's +0x0E"),
    )


def resolve_support_row(source: Any, host: Any, source_id: int,
                        ammo_map: Optional[Dict[int, int]],
                        ammo_state: str,
                        sound: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Resolve one source support id to a native host support row."""
    entry: Dict[str, Any] = {
        "source_support_id": source_id,
        "source_identity_domain": "CMBS class-3 support/mortar profile row index",
        "source_view_address": hex(SUPPORT_VIEW_SOURCE + source_id * SUPPORT_STRIDE_SOURCE),
        "source_row_address": hex(SUPPORT_ROW_SOURCE + source_id * SUPPORT_STRIDE_SOURCE),
        "status": None,
        "host_support_row": None,
        "host_identity_domain": "CMSF2 class-3 support/mortar profile row index",
        "host_view_address": None,
        "host_row_address": None,
        "title_local_differences": [],
        "consumer_differences": [],
        "ammo_bindings": [],
        "source_name": None,
        "host_name": None,
        "source_sound_id": None,
        "source_sound_name": None,
        "host_sound_id": None,
        "host_sound_name": None,
        "sound_basis": None,
        "candidate_count": 0,
        "blocked_reason": None,
    }
    try:
        source_profile, source_row = _source_row(source, source_id, ammo_map)
    except (TypeError, ValueError) as exc:
        entry.update(status="source_row_unreadable",
                     blocked_reason=str(exc))
        return entry
    entry["source_name"] = spd.class3_embedded_name(source_row)[0]
    entry["ammo_bindings"] = [
        {"source_ammo_id": view.get("source_ammo_id"),
         "host_ammo_id": view.get("host_ammo_id")}
        for view in source_profile["ammo_consumer_views"]]
    if source_profile["missing_ammo_ids"]:
        entry.update(
            status="ammo_binding_missing",
            blocked_reason=(
                "the source profile's Ammo list ids "
                f"{source_profile['missing_ammo_ids']} have no approved host "
                f"mapping in this run's crosswalk ({ammo_state}); the Ammo "
                "consumer values that decide equivalence cannot be compared"))
        return entry
    # +0xE8 is the same title-local sound-definition id the class-5 pool row's
    # +0x28 carries.  Resolve it through the existing typed crosswalk before
    # comparing anything: the two titles' ids are not comparable by number and
    # their offset is not a fixed delta.
    source_sound_id = source_profile["e8_u32"]
    entry["source_sound_id"] = source_sound_id
    translated_sound_id: Optional[int] = 0
    if sound is None:
        entry.update(
            status="sound_crosswalk_unavailable",
            blocked_reason=("the sound definition identity was not resolved, so "
                            "the row's +0xE8 value cannot be compared"))
        return entry
    identity = sound.get(source_sound_id) if source_sound_id else None
    if source_sound_id:
        entry["source_sound_name"] = (identity or {}).get("sound_name")
        if not identity or not identity.get("host_sound_id"):
            reasons = "; ".join((identity or {}).get("unresolved_reasons") or
                                ["sound identity was not resolved"])
            entry.update(
                status="sound_definition_not_identified",
                blocked_reason=(
                    f"source +0xE8 sound definition id {source_sound_id} has no "
                    "resolved host identity: " + reasons))
            return entry
        translated_sound_id = int(identity["host_sound_id"])
        entry["host_sound_id"] = translated_sound_id
        entry["host_sound_name"] = identity.get("host_sound_name")
        entry["sound_basis"] = (
            "title-local 0x54-byte sound-definition domain resolved by name "
            "(and by consumer fields +0x3C..+0x4F when a name repeats), the "
            "same crosswalk the class-5 pool +0x28 uses; the numeric id is "
            "never copied and no fixed delta is assumed")
    matches: List[Dict[str, Any]] = []
    comparisons: List[Dict[str, Any]] = []
    for host_index in range(SUPPORT_HOST_ROWS):
        try:
            host_profile, host_row = _host_row(host, host_index)
        except (TypeError, ValueError) as exc:
            comparisons.append({"host_support_row": host_index, "error": str(exc)})
            continue
        byte_differences = _row_differences(source_row, host_row)
        unexpected = [item for item in byte_differences
                      if item["title_local_field"] is None]
        consumer_differences = _consumer_differences(
            source_profile, host_profile, source_row, host_row,
            translated_sound_id)
        comparisons.append({
            "host_support_row": host_index,
            "host_name": spd.class3_embedded_name(host_row)[0],
            "title_local_differences": byte_differences,
            "unexpected_byte_differences": unexpected,
            "consumer_differences": consumer_differences,
            "matches": (not unexpected and not consumer_differences),
        })
        if not unexpected and not consumer_differences:
            matches.append({
                "host_support_row": host_index,
                "host_profile": host_profile,
                "host_row": host_row,
                "title_local_differences": byte_differences,
            })
    entry["candidate_count"] = len(matches)
    if len(matches) == 1:
        chosen = matches[0]
        entry.update(
            status="native_row_equivalent",
            host_support_row=chosen["host_support_row"],
            host_view_address=hex(SUPPORT_VIEW_HOST
                                  + chosen["host_support_row"] * SUPPORT_STRIDE_HOST),
            host_row_address=hex(SUPPORT_ROW_HOST
                                 + chosen["host_support_row"] * SUPPORT_STRIDE_HOST),
            host_name=spd.class3_embedded_name(chosen["host_row"])[0],
            title_local_differences=chosen["title_local_differences"],
            consumer_differences=[])
        return entry
    if len(matches) > 1:
        entry.update(
            status="ambiguous_native_row_match",
            blocked_reason=("more than one host support row matches every consumer "
                            "value: "
                            + ",".join(str(item["host_support_row"]) for item in matches)))
        return entry
    # No match: keep the closest candidates so the gap is diagnosable.
    entry.update(
        status="no_native_row_match",
        blocked_reason=("no native host support row is equal on every captured "
                        "consumer value after the Ammo crosswalk"),
        closest_candidates=sorted(
            (item for item in comparisons if "consumer_differences" in item),
            key=lambda item: (len(item["consumer_differences"]),
                              len(item["unexpected_byte_differences"])))[:3])
    return entry


def build_document(source_exe: Path, host_exe: Path,
                   ammo_crosswalk: Optional[Path],
                   support_ids: Optional[Sequence[int]] = None,
                   mortar_profiles: Optional[Path] = None,
                   scan_d38: bool = True) -> Dict[str, Any]:
    source = Image(source_exe)
    host = Image(host_exe)
    ammo_map, ammo_state, _ammo_status = load_ammo_crosswalk(ammo_crosswalk)
    profiles = load_mortar_profiles(mortar_profiles)
    references = (d38_support_references(source) if scan_d38 else {
        "row_base": hex(D38_SOURCE_ROW_BASE),
        "stride": D38_SOURCE_STRIDE,
        "payload_offset": hex(D38_SOURCE_PAYLOAD_OFFSET),
        "support_offset": hex(D38_SOURCE_SUPPORT_OFFSET),
        "scanned_rows": None,
        "termination": "the caller disabled the D38 table scan",
        "rows": [],
        "support_ids": [],
    })
    referenced = set(references["support_ids"])
    if support_ids:
        ids = sorted({int(value) for value in support_ids})
    elif scan_d38:
        # Only a source support id some real D38 row names is a request.  A
        # source table row nobody references is material, not a gap.
        ids = list(references["support_ids"])
    else:
        ids = list(range(1, SUPPORT_SOURCE_ROWS))
    if any(index < 1 or index >= SUPPORT_SOURCE_ROWS for index in ids):
        raise CrosswalkError(
            f"source support ids must be inside 1..{SUPPORT_SOURCE_ROWS - 1}; "
            "row 0 is the empty sentinel")
    # The unreferenced source rows are still evaluated below so their native
    # status is on the record, but they never count as a request or a gap.
    evaluated = sorted(set(ids) | set(range(1, SUPPORT_SOURCE_ROWS)))
    referenced_sound_ids = []
    for source_id in evaluated:
        try:
            referenced_sound_ids.append(
                spd.class3_profile(source, source_id, True, ammo_map)["e8_u32"])
        except (TypeError, ValueError):
            continue
    sound = sound_identities(source, host, referenced_sound_ids)
    resolved = {source_id: resolve_support_row(
        source, host, source_id, ammo_map, ammo_state, sound)
        for source_id in evaluated}
    requested = set(ids)
    for source_id in evaluated:
        entry = resolved[source_id]
        if source_id not in requested:
            # An unrequested row is title material: its native-check status is
            # recorded under ``unreferenced_source_rows`` and it never becomes a
            # binding, a demand or a gap.
            continue
        # A same-run converted profile whose Ammo slots bind the private shadow
        # rows keeps the source identity even when every consumer value happens
        # to equal a native row: the ids the profile carries are the source's,
        # and dropping them would leave the D38 ``+0x30`` reference on the host's
        # own Ammo rows.  A profile with only native Ammo bindings, or a row with
        # no converted profile, keeps the previous status exactly.
        profile = profiles.get(source_id)
        private_ammo: List[int] = []
        if profile is not None:
            private_ammo = _private_ammo_bindings(entry, ammo_map)
            if not private_ammo:
                for binding in profile.get("ammo_bindings") or []:
                    if binding.get("host_row_domain") != "native":
                        private_ammo.append(int(binding["source_ammo_id"]))
        if entry["status"] == STATUS_NATIVE and not private_ammo:
            continue
        # No native equal (or a source identity the conversion must keep): the
        # existing class-3 private producer is the rule for exactly this row.
        # Bind the conversion the same run produced; a row it did not convert
        # becomes an explicit demand.
        if profile is not None:
            try:
                _profile_row, source_row = _source_row(source, source_id, ammo_map)
            except (TypeError, ValueError) as exc:
                entry["private_profile_error"] = str(exc)
                continue
            try:
                _apply_private_binding(entry, source_row, profile, ammo_map)
            except CrosswalkError as exc:
                # A conversion produced by another Ammo crosswalk cannot be
                # bound here: it would install the wrong class-3 Ammo list.  Keep
                # it a typed blocked entry so the run reports the inconsistency
                # instead of crashing.
                entry.update(
                    status="private_profile_mismatch",
                    host_row_domain=None,
                    blocked_reason=str(exc))
            continue
        entry.update(
            status=STATUS_PRIVATE_DEMAND,
            host_row_domain=None,
            blocked_reason=(
                "the source row has no native equivalent and this run's "
                "station_mortar_profiles.json carries no converted profile for "
                "it; produce_cmbs_mortar_profiles.py must convert the row "
                "before a D38 +0x30 reference can bind"))
        view = spd.class3_ammo_slot_view(source, source_id, True)
        entry["private_profile_demand"] = {
            "source_profile_id": source_id,
            "source_ammo_ids": view["source_ammo_ids"],
            "row_sha256": view["row_sha256"],
            "d38_rows": [row["d38_row"] for row in references["rows"]
                         if row["source_support_id"] == source_id],
        }
    entries = [resolved[source_id] for source_id in ids]
    support_map = {str(entry["source_support_id"]): entry["host_support_row"]
                   for entry in entries
                   if entry["status"] == STATUS_NATIVE}
    private_support_map = {
        str(entry["source_support_id"]): {
            "profile_reference": entry["profile_reference"],
            "profile_reference_value": entry["profile_reference_value"],
            "prepared_union_row": entry["prepared_union_row"],
            "prepared_stream_key": entry["prepared_stream_key"],
            "source_profile_id": entry["source_support_id"],
            "host_row_domain": "private",
        }
        for entry in entries if entry["status"] == STATUS_PRIVATE}
    mapped_ids = set(support_map) | set(private_support_map)
    unreferenced = [] if not scan_d38 else [
        {"source_support_id": source_id,
         "status": resolved[source_id]["status"],
         "host_support_row": resolved[source_id]["host_support_row"],
         "note": ("no source D38 row names this support id, so it is title "
                  "material rather than this import's request")}
        for source_id in sorted(set(range(1, SUPPORT_SOURCE_ROWS)) - referenced)]
    return {
        "schema": SCHEMA,
        "source_title": SOURCE_TITLE,
        "source_program": SOURCE_PROGRAM,
        "host_program": HOST_PROGRAM,
        "identity_domain": (
            "D38 +0x30 selects a class-3 support/mortar profile row, not a "
            "formation type_tag 7..11 support id"),
        "source_table": {
            "row_base": hex(SUPPORT_ROW_SOURCE),
            "consumer_view_base": hex(SUPPORT_VIEW_SOURCE),
            "view_offset": hex(SUPPORT_VIEW_SOURCE - SUPPORT_ROW_SOURCE),
            "stride": SUPPORT_STRIDE_SOURCE,
            "proven_rows": SUPPORT_SOURCE_ROWS,
            "consumers": CONSUMER_SITES["source_emitter"],
        },
        "host_table": {
            "row_base": hex(SUPPORT_ROW_HOST),
            "consumer_view_base": hex(SUPPORT_VIEW_HOST),
            "view_offset": hex(SUPPORT_VIEW_HOST - SUPPORT_ROW_HOST),
            "stride": SUPPORT_STRIDE_HOST,
            "native_rows": SUPPORT_HOST_ROWS,
            "row_bytes": SUPPORT_ROW_BYTES,
            "consumers": CONSUMER_SITES["host_row_index"],
        },
        "consumer_sites": CONSUMER_SITES,
        "consumer_byte_windows": [
            {"start": hex(start), "end": hex(start + length), "role": role}
            for start, length, role in CONSUMER_BYTE_WINDOWS],
        "equivalence_rule": {
            "compare_bytes": [0, SUPPORT_ROW_BYTES],
            "must_match": [
                "type +0x0C, +0x10/+0x14, count +0x18",
                "the (ammo id, f32) list floats and its zero terminator",
                "the Ammo rows' consumer values (+0x14 subtable index, "
                "subtable +0x00, +0x2C, +0x48, the second row's +0x2C, +0x4C)",
                "+0x04 stream key, +0xE4, +0xEC/+0xF0, +0xDC trailing dword",
                "the +0xE8 sound definition id resolved to the host sound "
                "definition identity (name, then consumer fields +0x3C..+0x4F "
                "for a repeated name); the raw source id is never compared "
                "numerically and no fixed delta is applied",
                "the embedded NUL name and +0x101..+0x150",
                "the +0x11C..+0x150 sub-record both TOE consumers scan",
            ],
            "title_local_fields": {
                "description": (
                    "differ by title and are replaced by the chosen host row's "
                    "own value, never copied from the source"),
                "fields": [
                    {"offset": hex(offset), "name": name}
                    for offset, name in sorted(TITLE_LOCAL_BYTE_OFFSETS.items())],
            },
            "sound_definition_identity": {
                "description": (
                    "the +0xE8 dword is a title-local sound definition id, so it "
                    "is compared through the definition identity (name, then the "
                    "consumer fields +0x3C..+0x4F when a name repeats), never by "
                    "its number and never by a fixed delta"),
                "resolver": (
                    "station_payload_domain.class5_sound_identity — the same "
                    "0x54-byte definition tables and the same consumer domain "
                    "already proved for the class-5 pool row's +0x28"),
                "getter": SUPPORT_SOUND_CONSUMERS["getter_host"],
                "getter_source_mirror": SUPPORT_SOUND_CONSUMERS["getter_source"],
                "consumers": SUPPORT_SOUND_CONSUMERS["callers"],
                "playback": SUPPORT_SOUND_CONSUMERS["playback"],
                "ids": _sound_definition_summary(sound),
                "blocked_rule": (
                    "an unresolved or ambiguous sound identity blocks the "
                    "support row; the source id is never installed and the host "
                    "number is never assumed"),
            },
            "unique_match_required": True,
        },
        "ammo_crosswalk": {
            "path": str(ammo_crosswalk) if ammo_crosswalk else None,
            "state": ammo_state,
        },
        "d38_support_references": references,
        "private_profile_source": (
            str(mortar_profiles) if mortar_profiles is not None else None),
        "source_rows_tail": {
            "source_row_bytes": spd.CLASS3_SOURCE_ROW_BYTES,
            "host_row_bytes": SUPPORT_ROW_BYTES,
            "max_captured_displacement": hex(SUPPORT_SUBRECORD_OFFSET),
            "rule": (
                "a decoded-instruction scan of both programs for operand "
                "constants naming either row array finds 41 source field "
                "operands plus 2 scan-end compares, and the host header's 41 "
                "field operands plus 2 scan-end compares (7 further matches read "
                "the adjacent structure), with no in-row displacement past "
                "+0x11C "
                "(source 0x005C3722/0x005D778F, host 0x005BD422/0x005D140F). "
                "It covers captured direct constant-offset consumers only: row "
                "pointers carried across functions, a second immediate added to "
                "a row pointer and negative displacements are outside it, so it "
                "does not prove the source tail is unconsumed. The host row is "
                "0x150, so no host consumer can read a tail; the source "
                "0x150..0x227 tail is neither copied nor claimed"),
        },
        "support_map": support_map,
        "private_support_map": private_support_map,
        "unreferenced_source_rows": unreferenced,
        "private_profile_demand": [
            entry["private_profile_demand"] for entry in entries
            if entry.get("private_profile_demand")],
        "entries": entries,
        "summary": {
            "requested": len(entries),
            "referenced": len(requested & referenced),
            "d38_scan": bool(scan_d38),
            "mapped": len(support_map) + len(private_support_map),
            "native_mapped": len(support_map),
            "private_mapped": len(private_support_map),
            "blocked": len(entries) - len(mapped_ids),
            "unreferenced_rows": len(unreferenced),
            "by_status": {
                status: sum(1 for entry in entries if entry["status"] == status)
                for status in sorted({entry["status"] for entry in entries})},
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-exe", type=Path, required=True)
    parser.add_argument("--host-exe", type=Path, required=True)
    parser.add_argument("--ammo-crosswalk", type=Path, default=None,
                        help="same-run Ammo crosswalk; without it every nonzero "
                             "source row stays blocked (its Ammo consumer values "
                             "cannot be compared)")
    parser.add_argument("--support-ids", default="",
                        help="comma-separated source support ids to force; the "
                             "default is the support ids the source D38 table "
                             "actually names")
    parser.add_argument("--no-d38-scan", action="store_true",
                        help="evaluate every proven source row instead of the "
                             "D38-referenced set (diagnostic only)")
    parser.add_argument("--mortar-profiles", type=Path, default=None,
                        help="same-run data/station_mortar_profiles.json; a "
                             "referenced source row with no native equivalent "
                             "binds to the converted private profile it carries")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    ids = [int(part) for part in args.support_ids.replace(" ", "").split(",")
           if part]
    document = build_document(args.source_exe, args.host_exe,
                              args.ammo_crosswalk, ids or None,
                              args.mortar_profiles,
                              not args.no_d38_scan)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(document, indent=2, ensure_ascii=False),
                        encoding="utf-8")
    print(json.dumps({
        "schema": document["schema"],
        "support_map": document["support_map"],
        "private_support_map": document["private_support_map"],
        "summary": document["summary"],
        "d38_referenced_support_ids":
            document["d38_support_references"]["support_ids"],
        "sound_definition_pairs": {
            str(entry["source_sound_id"]): entry["host_sound_id"]
            for entry in document["entries"]
            if entry.get("source_sound_id")},
        "out": str(args.out),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
