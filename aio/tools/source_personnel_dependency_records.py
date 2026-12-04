#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Read the two CMBS personnel dependency source domains left unresolved.

This module owns exactly two source-only questions:

* the weapon-definition-38 ``+0x30`` Support index.  FUN_006BD100 emits the
  ``(kind=2, id)`` pair from that field; FUN_0070B5E0 (kind 2) and FUN_006DD9D0
  (kind 2) both address ``0x00A9D494 + id * 0x228`` and convert the f32 at
  ``+0x00`` with ``CVTTSS2SI``.  Only that four-byte consumer window is read and
  decoded.  The base is the native consumer address base; no independent table
  header, physical row origin, row capacity, or ownership of the remaining
  stride bytes is claimed.  This domain is not the formation type_tag 7..11
  support tables and is never merged with them.

* the Ammo identity of the ``(packet_id, count)`` pairs.  Both captured
  consumers pass the packet id *by pointer* to FUN_005C50F0, the CMBS Ammo
  replacement helper, which indexes the Ammo row table at
  ``0x00C047F0 + id * 0x6C``.  The requested id is therefore a CMBS.Ammo row
  index, not a row of a separate ``Packet_SoldierAmmo`` table.  Resolution
  reuses :func:`ammo_context.resolve_source_request` unchanged; host mapping is
  out of scope.  When the native branch needs the two caller-supplied context
  values, the edge stays conditional and no branch is selected.

Everything is read through ``MiniPE``'s strict file-backed range check.  A row
that is not file-backed is reported as a read failure with its exact address;
no byte is read from zero-fill, padding or a neighbouring section.
"""

from __future__ import annotations

import struct
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from ammo_context import resolve_source_request
from parser_cmbs import (
    MiniPE,
    _build_field_accounting,
    _field_entry,
    _finite_float,
    _source_field_record,
)


SCHEMA = "aio.personnel-dependency-source-records/v1"
SOURCE_TITLE = "CMBS"
EXTRACTOR = "source_personnel_dependency_records.py"

# ---------------------------------------------------------------------------
# D38 +0x30 -> CMBS Support
# ---------------------------------------------------------------------------

SUPPORT_ENTITY_TYPE = "personnel_support_table_row"
SUPPORT_IDENTITY_DOMAIN = "CMBS_support_table_index"
SUPPORT_BASE_VA = 0x00A9D494
SUPPORT_STRIDE = 0x228
SUPPORT_CONSUMER_FIELD_OFFSET = 0x00
SUPPORT_CONSUMER_FIELD_WIDTH = 0x04
# The mortar descriptor's class-3 chain proves two more family getters on the
# same rows (source_station_records.MORTAR_PARAMETER_TABLE): the byte getter
# 0x005C3940 reads row +0x1C and the name getter 0x005C3910 copies the
# NUL-terminated name at row +0x1D. Same id domain, same rows, merged into one
# canonical record; the gap +0x04..+0x1B stays UNKNOWN.
SUPPORT_MORTAR_BYTE_OFFSET = 0x1C
SUPPORT_MORTAR_NAME_OFFSET = 0x1D
SUPPORT_EMITTER = "FUN_006BD100"

SUPPORT_EMITTER_EVIDENCE = {
    "function": SUPPORT_EMITTER,
    "entry": "0x006BD100",
    "instructions": [
        "0x006BD2CE MOV EAX,[ESP+0x18] (d38_id*0x38)",
        "0x006BD2D2 MOV EDX,dword ptr [EAX+0xB66CE4] (0x00B66CB4+0x30)",
        "0x006BD2D8 TEST EDX,EDX",
        "0x006BD2DA JZ 0x006BD319 (zero support id is not emitted)",
        "0x006BD2E5 MOV dword ptr [ESP+0x20],0x2",
        "0x006BD2ED MOV dword ptr [ESP+0x24],EDX",
        "0x006BD2F6 MOV dword ptr [ECX],0x2",
        "0x006BD2FE MOV dword ptr [ECX+0x4],EDX",
    ],
    "note": "kind=2 pair carries the title-local Support index read from d38+0x30",
}

SUPPORT_CONSUMER_EVIDENCE = {
    "FUN_0070B5E0": {
        "kind_branch": "0x0070B683 (third SUB EAX,1; JZ)",
        "instructions": [
            "0x0070B689 IMUL EAX,dword ptr [ECX],0x228",
            "0x0070B68F CVTTSS2SI EAX,dword ptr [EAX+0x00A9D494]",
        ],
        "reads": "f32 at Support row +0x00, converted to int",
    },
    "FUN_006DD9D0": {
        "kind_branch": "0x006DDA8F (third SUB ECX,1; JZ)",
        "instructions": [
            "0x006DDA95 IMUL ECX,dword ptr [EAX+0x4],0x228",
            "0x006DDA9C CVTTSS2SI ECX,dword ptr [ECX+0x00A9D494]",
        ],
        "reads": "f32 at Support row +0x00, converted to int",
    },
}

SUPPORT_FIELD_NAME = "support_consumer_float_plus_0x00"
SUPPORT_FIELD_SEMANTICS = (
    "f32 stored at Support row +0x00. FUN_0070B5E0 kind 2 (0x0070B689/0x0070B68F) "
    "and FUN_006DD9D0 kind 2 (0x006DDA95/0x006DDA9C) address "
    "0x00A9D494 + index*0x228 and convert this f32 with CVTTSS2SI. The stored "
    "numeric meaning is not established; only the exact read/convert is proven.")

SUPPORT_ROW_ORIGIN_NOTE = (
    "0x00A9D494 is the base of the native indexed expression "
    "([index*0x228 + 0x00A9D494]) used by the captured consumers. It is a "
    "consumer address base: no independent table header, physical row origin, "
    "row capacity, or ownership of bytes +0x04..+0x227 is proven. Only the "
    "merged proven window +0x00..+0x40 is read and decoded (+0x00 f32, +0x1C "
    "byte, +0x1D NUL name); the remaining stride bytes are outside raw_bytes "
    "and are not claimed as this row's semantics.")

MORTAR_WINDOW_EVIDENCE = {
    "byte_getter": (
        "0x005C3940 IMUL EAX,dword ptr [ECX+0x64],0x228; 0x005C3947 MOV AL,"
        "byte ptr [EAX+0x00A9D4B0] (row +0x1C)"),
    "name_getter": (
        "0x005C3910 IMUL EDX,dword ptr [ECX+0x64],0x228; 0x005C3918 ADD EDX,"
        "0x00A9D4B1 (row +0x1D); copies the NUL-terminated name (reached "
        "through the mortar vtable 0x00B9BE0C +0x18)"),
    "provenance": (
        "source_station_records.py MORTAR_PARAMETER_TABLE getter evidence, "
        "captured on the station class-3 descriptor construction chain; the "
        "same 0x00A9D494 + id*0x228 rows, no second table"),
    "name_limit": (
        "the NUL is searched only inside the record's +0x1D..+0x40 read "
        "window; an unterminated name stays an explicit unresolved window"),
}

SUPPORT_DISTINCT_FROM = (
    "formation type_tag 7..11 support tables at 0x00B5E140/0x18, "
    "0x00B5E1C0/0x14, 0x00B81ED8/0x14, 0x00B7F3D8/0x158 and 0x00B600BC/0x30; "
    "this D38+0x30 domain is a different table and is never merged by index")

# ---------------------------------------------------------------------------
# Ammo identity of the (packet_id, count) pairs
# ---------------------------------------------------------------------------

AMMO_ENTITY_TYPE = "ammo"
AMMO_IDENTITY_DOMAIN = "CMBS.Ammo row index"
AMMO_BASE_VA = 0x00C047F0
AMMO_STRIDE = 0x6C
AMMO_MAX_INDEX = 0x239

AMMO_REPLACEMENT_THRESHOLD_A_OFFSET = 0x5C
AMMO_REPLACEMENT_THRESHOLD_B_OFFSET = 0x60
AMMO_REPLACEMENT_ID_OFFSET = 0x64
AMMO_REPLACEMENT_FIELD_NAMES = {
    "replacement_threshold_a": AMMO_REPLACEMENT_THRESHOLD_A_OFFSET,
    "replacement_threshold_b": AMMO_REPLACEMENT_THRESHOLD_B_OFFSET,
    "next_ammo_id": AMMO_REPLACEMENT_ID_OFFSET,
}

AMMO_REPLACEMENT_HELPER = "FUN_005C50F0"
AMMO_REPLACEMENT_EVIDENCE = {
    "function": AMMO_REPLACEMENT_HELPER,
    "entry": "0x005C50F0",
    "instructions": [
        "0x005C50F6 MOV EAX,dword ptr [EDI] (id pointer in ECX/EDI)",
        "0x005C50F8 TEST EAX,EAX",
        "0x005C50FA JS 0x005C5132 (negative id exits)",
        "0x005C5101 CMP EAX,0x23A",
        "0x005C5106 JNC 0x005C5131 (id >= 0x23A exits without indexing)",
        "0x005C5108 IMUL EDX,EAX,0x6C",
        "0x005C510B MOV EAX,dword ptr [EDX+0xC04854] (row +0x64 replacement id)",
        "0x005C5111 TEST EAX,EAX/JLE exit (positive replacement required)",
        "0x005C5115 MOV ECX,dword ptr [EDX+0xC04850] (row +0x60 threshold B)",
        "0x005C511B TEST ECX,ECX/JLE exit (positive threshold B required)",
        "0x005C511F CMP ESI,ECX (context B compares +0x60)",
        "0x005C5121 JL 0x005C512D (B < +0x60 replaces)",
        "0x005C5123 JNZ 0x005C5131 (B > +0x60 keeps)",
        "0x005C5125 CMP EBX,dword ptr [EDX+0xC0484C] (context A compares +0x5C)",
        "0x005C512B JGE 0x005C5131 (B == +0x60 and A >= +0x5C keeps)",
        "0x005C512D MOV dword ptr [EDI],EAX (write replacement into the id slot)",
    ],
    "register_map": {
        "id_pointer": "ECX copied to EDI; MOV EAX,[EDI] and MOV [EDI],EAX",
        "context_a": "EDX copied to EBX; compared with row +0x5C",
        "context_b": "first stack argument ([ESP+0x10] after three pushes); compared with row +0x60",
    },
    "row_geometry": {
        "row_base_va": "0x00C047F0",
        "row_stride_bytes": AMMO_STRIDE,
        "index_domain": "0..569 (helper loop bound 0x23A)",
        "fields": {
            "replacement_threshold_a_i32": "0x00C0484C (row +0x5C)",
            "replacement_threshold_b_i32": "0x00C04850 (row +0x60)",
            "replacement_id_i32": "0x00C04854 (row +0x64)",
        },
    },
}

PACKET_CONSUMER_EVIDENCE = {
    "count_lt_1": {
        "function": "FUN_006AA820",
        "entry": "0x006AA820",
        "pair_loop": "0x006AA885..0x006AA8EB",
        "instructions": [
            "0x006AA87C LEA EAX,[EAX+0xB63B54] (d40 +0x00 pair window)",
            "0x006AA885 MOV ECX,dword ptr [EAX+0x4] (signed count is the guard)",
            "0x006AA88A JLE 0x006AA8ED (count < 1 terminates)",
            "0x006AA892 MOV EAX,dword ptr [EAX] (packet id)",
            "0x006AA8C1 CVTTSS2SI ESI,XMM0 (scaled count)",
            "0x006AA8A1 PUSH dword ptr [EDX+0xA0A8] (context B)",
            "0x006AA8B3 MOV EDX,dword ptr [EDX+0xA0AC] (context A)",
            "0x006AA8C5 CALL 0x005C50F0 (id pointer ECX=[EBP-0x18])",
            "0x006AA8D3 CALL 0x006BC010 (downstream consumer)",
        ],
        "id_input": "ECX = address of the pair's packet-id DWORD; FUN_005C50F0 rewrites that DWORD in place",
        "context_sources": {
            "context_limit_a": {
                "register": "EDX -> EBX inside FUN_005C50F0",
                "value_source": "[0x00D7B6B4]+0xA0AC",
                "call_site": "0x006AA8B3",
                "static_status": "UNKNOWN",
            },
            "context_limit_b": {
                "register": "first stack argument ([ESP+0x10] inside FUN_005C50F0)",
                "value_source": "[0x00D7B6B4]+0xA0A8",
                "call_site": "0x006AA8A1",
                "static_status": "UNKNOWN",
            },
        },
    },
    "packet_id_zero": {
        "function": "FUN_006BD420",
        "entry": "0x006BD420",
        "pair_loops": {
            "personnel_weapon_definition_38": {
                "loop": "0x006BD651..0x006BD68B",
                "window": "0x00B66CCC = 0x00B66CB4 + 0x18",
                "slot_count": 2,
                "instructions": [
                    "0x006BD660 MOV EAX,dword ptr [ESI] (packet id is the guard)",
                    "0x006BD679 JZ 0x006BD690 (zero id terminates)",
                    "0x006BD66C CALL 0x005C50F0 (id pointer ECX=[EBP-0x18])",
                    "0x006BD682 CALL 0x005148C0 (inventory consumer)",
                ],
            },
            "personnel_weapon_definition_40": {
                "loop": "0x006BD695..0x006BD6CB",
                "window": "0x00B63B54 = d40 + 0x00",
                "slot_count": 3,
                "instructions": [
                    "0x006BD6A0 MOV EAX,dword ptr [ESI] (packet id is the guard)",
                    "0x006BD6B9 JZ 0x006BD6D0 (zero id terminates)",
                    "0x006BD6AC CALL 0x005C50F0 (id pointer ECX=[EBP-0x18])",
                    "0x006BD6C2 CALL 0x005148C0 (inventory consumer)",
                ],
            },
        },
        "context_sources": {
            "context_limit_a": {
                "register": "EDX -> EBX inside FUN_005C50F0",
                "value_source": "FUN_006BD420 stack parameter [EBP+0x8]",
                "call_site": "0x006BD6A5 (d40) / 0x006BD665 (d38)",
                "supplier": "caller FUN_0050B290 at 0x0050B31E",
                "static_status": "UNKNOWN",
            },
            "context_limit_b": {
                "register": "first stack argument ([ESP+0x10] inside FUN_005C50F0)",
                "value_source": "FUN_006BD420 stack parameter [EBP+0xC]",
                "call_site": "0x006BD6A8 (d40) / 0x006BD668 (d38)",
                "supplier": "caller FUN_0050B290 at 0x0050B31E",
                "static_status": "UNKNOWN",
            },
        },
    },
}

PACKET_DOMAIN_DECISION = {
    "prior_claim": "the Packet_SoldierAmmo table is not an emitted source domain in this slice",
    "verdict": "MISJUDGED_DOMAIN_LABEL",
    "source_identity_domain": AMMO_IDENTITY_DOMAIN,
    "decision": (
        "Every active (packet_id, count) pair is passed by pointer to "
        "FUN_005C50F0, the captured CMBS Ammo replacement helper, which indexes "
        "0x00C047F0 + id*0x6C. The requested id is therefore a CMBS.Ammo row "
        "index. There is no separate emitted Packet_SoldierAmmo record table in "
        "this chain, and no such table is invented here. The prior claim named "
        "a consumer path, not a distinct source table identity."),
    "not_evidence": (
        "the Packet_SoldierAmmo / FUN_006BC010 label alone is not treated as "
        "table identity proof; the identity rests on the FUN_005C50F0 address "
        "calculation and its call sites"),
    "native_chain": [
        {"consumer": "FUN_006AA820 (count_lt_1)", "call_site": "0x006AA8C5",
         "pair_source": "d40 +0x00/+0x08/+0x10", "helper": AMMO_REPLACEMENT_HELPER},
        {"consumer": "FUN_006BD420 (packet_id_zero, d38)", "call_site": "0x006BD66C",
         "pair_source": "d38 +0x18/+0x20", "helper": AMMO_REPLACEMENT_HELPER},
        {"consumer": "FUN_006BD420 (packet_id_zero, d40)", "call_site": "0x006BD6AC",
         "pair_source": "d40 +0x00/+0x08/+0x10", "helper": AMMO_REPLACEMENT_HELPER},
        {"helper": AMMO_REPLACEMENT_HELPER,
         "address_calculation": "0x005C5108 IMUL EDX,EAX,0x6C; row fields at [EDX+0xC0484C..0xC04854]"},
    ],
}

OWNER_GEOMETRY = {
    "personnel_weapon_definition_38": {
        "row_base_va": "0x00B66CB4",
        "row_stride_bytes": 0x38,
        "support_id_offset": 0x30,
        "pair_offset": 0x18,
        "slot_count": 2,
        "packet_slot_offsets": [0x18, 0x20],
        "count_slot_offsets": [0x1C, 0x24],
        "consumer_rules": ["packet_id_zero"],
        "support_emitter": SUPPORT_EMITTER,
    },
    "personnel_weapon_definition_40": {
        "row_base_va": "0x00B63B54",
        "row_stride_bytes": 0x40,
        "support_id_offset": None,
        "pair_offset": 0x00,
        "slot_count": 3,
        "packet_slot_offsets": [0x00, 0x08, 0x10],
        "count_slot_offsets": [0x04, 0x0C, 0x14],
        "consumer_rules": ["count_lt_1", "packet_id_zero"],
        "support_emitter": None,
    },
}

CONSUMER_RULES = ("count_lt_1", "packet_id_zero")
OWNER_ENTITY_TYPES = tuple(OWNER_GEOMETRY)


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

def _require_int(value: Any, name: str, *, minimum: Optional[int] = None,
                 maximum: Optional[int] = None) -> int:
    """Returns an exact int; booleans are not integers here."""
    if type(value) is not int:
        raise ValueError(f"{name} must be an int, got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}, got {value}")
    return value


def _normalise_support_indices(values: Iterable[int]) -> List[int]:
    """Accepts an explicit non-negative CMBS D38+0x30 Support index set."""
    if isinstance(values, (str, bytes, dict)) or values is None:
        raise ValueError("support_indices must be an iterable of non-negative ints")
    try:
        items = list(values)
    except TypeError as exc:
        raise ValueError("support_indices must be an iterable of non-negative ints") from exc
    indices = {_require_int(item, "support index", minimum=0) for item in items}
    return sorted(indices)


def _parse_va(value: Any, name: str) -> Tuple[int, str]:
    """Accepts an int or a 0x-prefixed string and returns (int, canonical hex)."""
    if type(value) is int:
        va = value
    elif isinstance(value, str):
        text = value.strip()
        try:
            va = int(text, 16) if text.lower().startswith("0x") else int(text, 10)
        except ValueError as exc:
            raise ValueError(f"{name} is not an integer address: {value!r}") from exc
    else:
        raise ValueError(f"{name} must be an int or address string, got {type(value).__name__}")
    if va < 0:
        raise ValueError(f"{name} must be non-negative, got {value!r}")
    return va, f"0x{va:08X}"


def _normalise_packet_requests(
        requests: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Validates one raw request per active (owner, consumer rule, slot).

    The caller keeps every word it read from the owner record.  The required
    coordinates are the owner's raw VA/file offset/size and the record-relative
    packet-id and count offsets, so an edge never loses where it came from.
    """
    if isinstance(requests, (str, bytes, dict)) or requests is None:
        raise ValueError("packet_requests must be a list of request dicts")
    try:
        items = list(requests)
    except TypeError as exc:
        raise ValueError("packet_requests must be a list of request dicts") from exc

    normalised: List[Dict[str, Any]] = []
    for position, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValueError(f"packet_requests[{position}] must be a dict")
        owner_entity_type = item.get("owner_entity_type")
        if owner_entity_type not in OWNER_GEOMETRY:
            raise ValueError(
                f"packet_requests[{position}].owner_entity_type must be one of "
                f"{OWNER_ENTITY_TYPES}, got {owner_entity_type!r}")
        source_index = _require_int(
            item.get("source_index"), f"packet_requests[{position}].source_index",
            minimum=0)
        consumer_rule = item.get("consumer_rule")
        if consumer_rule not in CONSUMER_RULES:
            raise ValueError(
                f"packet_requests[{position}].consumer_rule must be one of "
                f"{CONSUMER_RULES}, got {consumer_rule!r}")
        geometry = OWNER_GEOMETRY[owner_entity_type]
        if consumer_rule not in geometry["consumer_rules"]:
            raise ValueError(
                f"packet_requests[{position}] combines owner {owner_entity_type} with "
                f"consumer rule {consumer_rule!r}; the captured pair read sets do not "
                f"admit that combination")
        slot_index = _require_int(
            item.get("slot_index"), f"packet_requests[{position}].slot_index",
            minimum=0, maximum=geometry["slot_count"] - 1)
        packet_id = _require_int(
            item.get("packet_id"), f"packet_requests[{position}].packet_id",
            minimum=0, maximum=0xFFFFFFFF)
        count = _require_int(
            item.get("count"), f"packet_requests[{position}].count",
            minimum=-(1 << 31), maximum=(1 << 31) - 1)
        packet_id_offset = _require_int(
            item.get("packet_id_offset"),
            f"packet_requests[{position}].packet_id_offset", minimum=0)
        count_offset = _require_int(
            item.get("count_offset"),
            f"packet_requests[{position}].count_offset", minimum=0)
        owner_raw_size = _require_int(
            item.get("owner_raw_size"),
            f"packet_requests[{position}].owner_raw_size", minimum=1)
        expected_packet_offset = geometry["packet_slot_offsets"][slot_index]
        expected_count_offset = geometry["count_slot_offsets"][slot_index]
        if (packet_id_offset, count_offset) != (expected_packet_offset, expected_count_offset):
            raise ValueError(
                f"packet_requests[{position}] coordinates "
                f"(packet_id_offset=0x{packet_id_offset:X}, count_offset=0x{count_offset:X}) "
                f"do not match the captured {owner_entity_type} slot {slot_index} "
                f"(0x{expected_packet_offset:X}, 0x{expected_count_offset:X})")
        if packet_id_offset + 4 > owner_raw_size or count_offset + 4 > owner_raw_size:
            raise ValueError(
                f"packet_requests[{position}] field coordinates exceed owner raw_size "
                f"0x{owner_raw_size:X}")
        # The caller reports only active requests; a guard word is a termination.
        if consumer_rule == "count_lt_1" and count < 1:
            raise ValueError(
                f"packet_requests[{position}] is not active under count_lt_1: "
                f"signed count {count} is below 1")
        if consumer_rule == "packet_id_zero" and packet_id == 0:
            raise ValueError(
                f"packet_requests[{position}] is not active under packet_id_zero: "
                f"packet id is zero")
        _, owner_va_hex = _parse_va(
            item.get("owner_raw_va"), f"packet_requests[{position}].owner_raw_va")
        owner_raw_offset = item.get("owner_raw_offset")
        if owner_raw_offset is not None:
            owner_raw_offset = _require_int(
                owner_raw_offset,
                f"packet_requests[{position}].owner_raw_offset", minimum=0)
        normalised.append({
            "owner_entity_type": owner_entity_type,
            "source_index": source_index,
            "consumer_rule": consumer_rule,
            "slot_index": slot_index,
            "packet_id": packet_id,
            "count": count,
            "packet_id_offset": packet_id_offset,
            "count_offset": count_offset,
            "owner_raw_va": owner_va_hex,
            "owner_raw_offset": owner_raw_offset,
            "owner_raw_size": owner_raw_size,
        })
    return normalised


def _build_ammo_index(ammo_records: Sequence[Dict[str, Any]]
                      ) -> Dict[int, Dict[str, Any]]:
    """Validates the parser-emitted Ammo records and indexes them by source id.

    These are supplied source rows, not a new PE read: each must be an
    ``entity_type == "ammo"`` record with an exact 0x6C raw row.  A malformed
    input is an integration contract violation, so it raises instead of being
    silently repaired.
    """
    if isinstance(ammo_records, (str, bytes, dict)) or ammo_records is None:
        raise ValueError("ammo_records must be a list of parser-emitted ammo records")
    try:
        items = list(ammo_records)
    except TypeError as exc:
        raise ValueError("ammo_records must be a list of parser-emitted ammo records") from exc

    index: Dict[int, Dict[str, Any]] = {}
    for position, record in enumerate(items):
        if not isinstance(record, dict):
            raise ValueError(f"ammo_records[{position}] must be a dict")
        if record.get("entity_type") != AMMO_ENTITY_TYPE:
            raise ValueError(
                f"ammo_records[{position}].entity_type must be {AMMO_ENTITY_TYPE!r}, "
                f"got {record.get('entity_type')!r}")
        source_index = _require_int(
            record.get("source_index"), f"ammo_records[{position}].source_index",
            minimum=0)
        if source_index in index:
            raise ValueError(f"duplicate ammo source_index {source_index}")
        raw_size = _require_int(
            record.get("raw_size"), f"ammo_records[{position}].raw_size",
            minimum=1)
        if raw_size != AMMO_STRIDE:
            raise ValueError(
                f"ammo_records[{position}] raw_size is 0x{raw_size:X}; the captured "
                f"CMBS Ammo row stride is 0x{AMMO_STRIDE:X}")
        raw_hex = record.get("raw_bytes")
        if not isinstance(raw_hex, str):
            raise ValueError(f"ammo_records[{position}].raw_bytes must be a hex string")
        try:
            raw = bytes.fromhex(raw_hex)
        except ValueError as exc:
            raise ValueError(f"ammo_records[{position}].raw_bytes is not valid hex") from exc
        if len(raw) != AMMO_STRIDE:
            raise ValueError(
                f"ammo_records[{position}].raw_bytes decodes to 0x{len(raw):X} bytes, "
                f"expected 0x{AMMO_STRIDE:X}")
        index[source_index] = {"record": record, "raw": raw}
    return index


# ---------------------------------------------------------------------------
# D38 Support records
# ---------------------------------------------------------------------------

def _read_support_window(pe: MiniPE, index: int) -> Dict[str, Any]:
    """Reads one referenced row's merged proven window: +0x00..+0x40.

    The window covers the three family-proven fields of the same 0x228-stride
    row: the +0x00 f32 consumer field (FUN_0070B5E0/FUN_006DD9D0), the +0x1C
    byte getter 0x005C3940 returns, and the +0x1D NUL-terminated name the
    getter 0x005C3910 copies (source_station_records.MORTAR_PARAMETER_TABLE).
    The name NUL is searched only inside this window; a name that does not
    terminate by +0x40 stays an explicit unresolved window, and the rest of
    the 0x228 stride (+0x40..) is never claimed.
    """
    va = SUPPORT_BASE_VA + index * SUPPORT_STRIDE
    window_bytes = 0x40
    try:
        raw = pe.read_bytes_at_va(va, window_bytes)
        file_offset = pe.va_to_file_offset(va)
        if file_offset is None:
            raise ValueError(
                f"VA 0x{va:08X} is not file-backed in this PE")
    except ValueError as exc:
        return {
            "va": va,
            "file_offset": None,
            "raw_bytes": None,
            "unresolved_reason": str(exc),
        }
    return {
        "va": va,
        "file_offset": file_offset,
        "raw_bytes": raw,
        "unresolved_reason": None,
    }


def _support_row_geometry(index: int) -> Dict[str, Any]:
    return {
        "identity_domain": SUPPORT_IDENTITY_DOMAIN,
        "row_base_va": f"0x{SUPPORT_BASE_VA:08X}",
        "row_stride_bytes": SUPPORT_STRIDE,
        "row_va_expression": f"0x{SUPPORT_BASE_VA:08X} + support_index * 0x{SUPPORT_STRIDE:X}",
        "row_va": f"0x{SUPPORT_BASE_VA + index * SUPPORT_STRIDE:08X}",
        "window_offset_in_row": 0x00,
        "window_bytes": 0x40,
        "window_kind": "merged_proven_windows",
        "read_offsets": [
            SUPPORT_CONSUMER_FIELD_OFFSET,
            SUPPORT_MORTAR_BYTE_OFFSET,
            SUPPORT_MORTAR_NAME_OFFSET,
        ],
        "unread_ranges_in_row": [[0x40, SUPPORT_STRIDE]],
        "unread_ranges_outside_canonical_raw": [[0x40, SUPPORT_STRIDE]],
        "count_scope": "referenced_indices",
        "native_capacity_status": "UNKNOWN",
        "row_origin_kind": "native_consumer_address_base",
        "row_origin_note": SUPPORT_ROW_ORIGIN_NOTE,
        "consumers": [
            "FUN_0070B5E0 kind 2 reads +0x00",
            "FUN_006DD9D0 kind 2 reads +0x00",
            "FUN_006BD100 emits the d38+0x30 id as a kind=2 pair",
            "0x005C3940 reads row +0x1C (mortar class-3 chain)",
            "0x005C3910 copies the row +0x1D NUL name (mortar class-3 chain)",
        ],
        "distinct_from": SUPPORT_DISTINCT_FROM,
    }


def _build_support_record(read: Dict[str, Any], index: int) -> Dict[str, Any]:
    """Builds one Support consumer-window record from an already-read window.

    The record merges the three family-proven windows of the same 0x228-stride
    row into one canonical entity: the +0x00 f32, the +0x1C byte and the
    +0x1D NUL-terminated name. The name NUL is searched only inside the read
    window; an unterminated name keeps an explicit unresolved window, and the
    row bytes +0x40.. stay UNKNOWN.
    """
    raw = read["raw_bytes"]
    if raw is None:
        raise ValueError(read["unresolved_reason"])
    value = struct.unpack_from("<f", raw, SUPPORT_CONSUMER_FIELD_OFFSET)[0]
    byte_value = raw[SUPPORT_MORTAR_BYTE_OFFSET]
    fields = [
        _field_entry(
            raw, SUPPORT_CONSUMER_FIELD_OFFSET, SUPPORT_CONSUMER_FIELD_WIDTH,
            "f32", SUPPORT_FIELD_NAME, _finite_float(value), "VERIFIED",
            SUPPORT_FIELD_SEMANTICS),
        _field_entry(
            raw, SUPPORT_MORTAR_BYTE_OFFSET, 1, "u8", "mortar_byte_plus_1C",
            byte_value, "VERIFIED",
            "the byte getter 0x005C3940 returns for the stored id (IMUL "
            "EAX,id,0x228; MOV AL,[EAX+0x00A9D4B0]); its meaning is UNKNOWN"),
    ]
    nul = raw.find(b"\x00", SUPPORT_MORTAR_NAME_OFFSET)
    name_resolution: str
    if nul >= 0:
        name_text = raw[SUPPORT_MORTAR_NAME_OFFSET:nul].decode(
            "ascii", "replace")
        fields.append(_field_entry(
            raw, SUPPORT_MORTAR_NAME_OFFSET, nul - SUPPORT_MORTAR_NAME_OFFSET + 1,
            "cstring", "mortar_name_plus_1D", name_text, "VERIFIED",
            "the NUL-terminated name getter 0x005C3910 copies for the stored "
            "id (IMUL EDX,id,0x228; ADD EDX,0x00A9D4B1); a title-local name, "
            "not asserted to be an MDR model name"))
        name_resolution = "source_string_read"
    else:
        name_resolution = (
            "unresolved_no_nul_in_window: the name getter's NUL is outside "
            "the +0x1D..+0x40 read window, so no name value is claimed and "
            "the raw window bytes are kept")
    accounting = _build_field_accounting(raw, fields)
    note = (
        f"CMBS Support index {index}: the canonical raw range is the merged "
        f"proven window +0x00..+0x40 of the native 0x{SUPPORT_STRIDE:X}-stride "
        f"address expression 0x{SUPPORT_BASE_VA:08X} + index*0x{SUPPORT_STRIDE:X}. "
        f"FUN_0070B5E0 kind 2 and FUN_006DD9D0 kind 2 read the +0x00 f32 and "
        f"convert it with CVTTSS2SI; the stored numeric meaning is not "
        f"established. 0x005C3940 reads the +0x1C byte and 0x005C3910 copies "
        f"the +0x1D NUL name (mortar class-3 chain; name resolution: "
        f"{name_resolution}). The base is a native consumer address base, so "
        f"the physical row origin and capacity stay UNKNOWN; the bytes "
        f"+0x04..+0x1B and +0x40..+0x228 were not read and are not claimed as "
        f"Support semantics. This is not a type_tag 7..11 support table.")
    record = _source_field_record(
        SUPPORT_ENTITY_TYPE, index, read["va"], read["file_offset"], raw,
        accounting, note)
    record["extractor"] = EXTRACTOR
    record["identity_domain"] = SUPPORT_IDENTITY_DOMAIN
    record["row_geometry"] = _support_row_geometry(index)
    record["ownership_scope"] = {
        "proven_consumed_bytes": [
            [0x00, 0x04], [SUPPORT_MORTAR_BYTE_OFFSET, 0x1D],
            [SUPPORT_MORTAR_NAME_OFFSET, nul + 1 if nul >= 0 else 0x40],
        ],
        "bytes_not_claimed": [[0x04, SUPPORT_MORTAR_BYTE_OFFSET], [0x40, SUPPORT_STRIDE]],
        "note": SUPPORT_ROW_ORIGIN_NOTE,
    }
    record["consumer_evidence"] = {
        "emitter": SUPPORT_EMITTER_EVIDENCE,
        "consumers": SUPPORT_CONSUMER_EVIDENCE,
        "mortar_window_evidence": MORTAR_WINDOW_EVIDENCE,
    }
    record["source_references"] = {
        "identity_domain": SUPPORT_IDENTITY_DOMAIN,
        "target_rows": [],
        "owner_edge_location": (
            "parser_cmbs personnel_weapon_definition_38 records keep the "
            "owner -> target edge at source_references.support_reference with "
            "field_offset 0x30; the caller connects that edge to this emitted "
            "source_index"),
    }
    return record


# ---------------------------------------------------------------------------
# Packet resolution edges
# ---------------------------------------------------------------------------

def _context_sources(rule: str) -> Dict[str, Any]:
    return dict(PACKET_CONSUMER_EVIDENCE[rule]["context_sources"])


def _conditional_block(rule: str, owner_entity_type: str,
                       resolution: Dict[str, Any],
                       ammo_index: Dict[int, Dict[str, Any]]
                       ) -> Optional[Dict[str, Any]]:
    """Keeps the unresolved native branch without choosing a context value."""
    if resolution.get("status") != "CONTEXT_REQUIRED":
        return None
    path = resolution.get("replacement_path") or []
    step = path[-1] if path else {}
    pending = resolution.get("pending_source_ammo_id")
    branch = step.get("branch")
    required: List[str]
    if branch == "context_b_required":
        required = ["context_limit_b"]
    elif branch == "context_a_required":
        required = ["context_limit_a"]
    else:
        required = ["context_limit_a", "context_limit_b"]
    pending_row = ammo_index.get(pending) if isinstance(pending, int) else None
    decoded_fields: Dict[str, Any] = {}
    if pending_row is not None:
        for field in pending_row["record"].get("decoded_fields") or []:
            name = field.get("name")
            if name in AMMO_REPLACEMENT_FIELD_NAMES:
                decoded_fields[name] = {
                    "offset": field.get("offset"),
                    "width": field.get("width"),
                    "value": field.get("value"),
                    "raw_hex": field.get("raw_hex"),
                    "evidence": field.get("evidence"),
                }

    def _candidate_availability(value: Any) -> Dict[str, Any]:
        in_domain = type(value) is int and 0 <= value <= AMMO_MAX_INDEX
        row = ammo_index.get(value) if in_domain else None
        return {
            "within_helper_iteration_domain": in_domain,
            "source_record_available": row is not None,
            "source_record_ref": (
                f"{AMMO_ENTITY_TYPE}[{value}]" if row is not None else None),
        }

    replace_id = step.get("replacement_id_i32")
    return {
        "pending_source_ammo_id": pending,
        "pending_row": {
            "source_identity_domain": AMMO_IDENTITY_DOMAIN,
            "source_index": pending,
            "raw_va": pending_row["record"].get("raw_va") if pending_row else None,
            "raw_offset": pending_row["record"].get("raw_offset") if pending_row else None,
            "native_thresholds": {
                "threshold_a_i32": step.get("threshold_a_i32"),
                "threshold_b_i32": step.get("threshold_b_i32"),
                "replacement_id_i32": replace_id,
            },
            "decoded_fields": decoded_fields,
        },
        "required_context_values": required,
        "native_rule": (
            "replace when signed B < row+0x60; when B == row+0x60 replace when "
            "signed A < row+0x5C; a non-positive replacement id or non-positive "
            "threshold B terminates"),
        "native_context_sources": _context_sources(rule),
        "context_values_static_status": "UNKNOWN",
        "immediate_native_branch_candidates": {
            "keep_source_ammo_id": pending,
            "keep_source_ammo_id_availability": _candidate_availability(pending),
            "replace_source_ammo_id": replace_id,
            "replace_source_ammo_id_availability": _candidate_availability(
                replace_id),
            "helper_iteration_domain": [0, AMMO_MAX_INDEX],
            "range_rule": (
                "FUN_005C50F0 indexes only non-negative ids 0..0x239.  A positive "
                "replacement id at or above 0x23A makes the resolver report "
                "NATIVE_OUT_OF_RANGE, and an id absent from ammo_records has no "
                "emitted source row; neither case is a target row."),
            "note": (
                "the exact immediate values of the captured branch are preserved "
                "as stored, with their helper-range and emitted-record "
                "availability reported separately.  Neither candidate is "
                "selected, and no target row is claimed for an unavailable id."),
        },
        "selection": "NOT_SELECTED_CONTEXT_VALUE_UNKNOWN",
        "reason": (
            f"{owner_entity_type} packet id {resolution.get('source_ammo_id')} "
            f"reaches the native FUN_005C50F0 branch at source row {pending}, but "
            "the caller-supplied context value(s) "
            f"{', '.join(required)} are not statically known"),
    }


def _resolution_edge(index: int, request: Dict[str, Any],
                     ammo_rows: Dict[int, bytes],
                     ammo_index: Dict[int, Dict[str, Any]]
                     ) -> Tuple[Dict[str, Any], bool]:
    """Resolves one consumer-rule x slot request through the source Ammo rows."""
    source_id = request["packet_id"]
    if source_id <= AMMO_MAX_INDEX and source_id in ammo_index:
        identity_status = "RESOLVED_AMMO_ROW_INDEX"
    elif source_id <= AMMO_MAX_INDEX:
        identity_status = "AMMO_INDEX_ROW_MISSING_FROM_INPUT"
    else:
        identity_status = "OUTSIDE_NATIVE_AMMO_INDEX_DOMAIN"

    resolution: Optional[Dict[str, Any]]
    missing_row_reason: Optional[str] = None
    try:
        resolution = resolve_source_request(ammo_rows, source_id)
    except ValueError as exc:
        resolution = None
        missing_row_reason = str(exc)

    target: Optional[Dict[str, Any]] = None
    conditional: Optional[Dict[str, Any]] = None
    if resolution is None:
        state = "SOURCE_ROW_MISSING"
        unresolved_reason = missing_row_reason
    else:
        status = resolution.get("status")
        if status == "SOURCE_RESOLVED":
            final_id = resolution.get("final_source_ammo_id")
            final_row = ammo_index.get(final_id) if isinstance(final_id, int) else None
            if final_row is None:
                state = "SOURCE_TARGET_RECORD_MISSING"
                unresolved_reason = (
                    f"native source resolution ended at CMBS.Ammo id {final_id}, "
                    "but the supplied ammo_records contain no such row")
            else:
                state = "SOURCE_FINAL_SELECTED"
                unresolved_reason = None
                target = {
                    "source_identity_domain": AMMO_IDENTITY_DOMAIN,
                    "source_index": final_id,
                    "raw_va": final_row["record"].get("raw_va"),
                    "raw_offset": final_row["record"].get("raw_offset"),
                    "raw_size": final_row["record"].get("raw_size"),
                    "record_ref": f"{AMMO_ENTITY_TYPE}[{final_id}]",
                    "connection": "existing_emitted_ammo_record",
                }
        elif status == "CONTEXT_REQUIRED":
            state = "SOURCE_FINAL_CONDITIONAL_CONTEXT_UNKNOWN"
            unresolved_reason = (
                "the native FUN_005C50F0 replacement branch needs a caller "
                "context value that is not statically known; no branch or final "
                "source Ammo id is selected")
            conditional = _conditional_block(
                request["consumer_rule"], request["owner_entity_type"],
                resolution, ammo_index)
        elif status == "NATIVE_OUT_OF_RANGE":
            state = "SOURCE_ID_OUTSIDE_NATIVE_ITERATION_DOMAIN"
            unresolved_reason = (
                "FUN_005C50F0 exits without indexing for an id at or above 0x23A; "
                "no CMBS.Ammo source row is proven for this request")
        elif status == "NATIVE_NONTERMINATING":
            state = "SOURCE_REPLACEMENT_NONTERMINATING"
            unresolved_reason = (
                "the captured replacement loop revisits a source Ammo id; the "
                "native path is non-terminating for this input and no final row "
                "is selected")
        else:
            state = "SOURCE_UNCLASSIFIED"
            unresolved_reason = f"unhandled native resolver status {status!r}"

    native_consumer = dict(PACKET_CONSUMER_EVIDENCE[request["consumer_rule"]])
    if request["consumer_rule"] == "packet_id_zero":
        native_consumer["active_pair_loop"] = native_consumer["pair_loops"][
            request["owner_entity_type"]]
    else:
        native_consumer["active_pair_loop"] = {
            "function": "FUN_006AA820",
            "loop": "0x006AA885..0x006AA8EB",
            "window": "0x00B63B54 = d40 + 0x00",
            "slot_count": 3,
            "instructions": native_consumer["instructions"],
        }

    edge = {
        "edge_index": index,
        "owner": {
            "entity_type": request["owner_entity_type"],
            "source_index": request["source_index"],
            "raw_va": request["owner_raw_va"],
            "raw_offset": request["owner_raw_offset"],
            "raw_size": request["owner_raw_size"],
        },
        "consumer_rule": request["consumer_rule"],
        "slot_index": request["slot_index"],
        "source_packet_id": source_id,
        "source_count": request["count"],
        "source_field_coordinates": {
            "packet_id": {
                "offset": request["packet_id_offset"],
                "width": 4,
                "owner_record_relative": True,
            },
            "count": {
                "offset": request["count_offset"],
                "width": 4,
                "owner_record_relative": True,
            },
        },
        "source_identity": {
            "identity_domain": AMMO_IDENTITY_DOMAIN,
            "identity_status": identity_status,
            "basis": (
                "the packet id is passed by pointer to FUN_005C50F0, which "
                "indexes 0x00C047F0 + id*0x6C; no distinct Packet_SoldierAmmo "
                "table is used"),
        },
        "native_consumer": native_consumer,
        "resolution": resolution,
        "state": state,
        "target": target,
        "conditional": conditional,
        "unresolved_reason": unresolved_reason,
        "host_identity_status": "NOT_RESOLVED_IN_SCOPE",
        "host_ammo_id": resolution.get("host_ammo_id") if resolution else None,
    }
    return edge, state == "SOURCE_FINAL_SELECTED"


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

D38_TYPED_SCHEMA = "aio.cmx2.d38-typed-dependencies.v1"


def support_indices_from_typed_document(document: Any) -> List[int]:
    """Reads the explicit Support index set from a typed D38 document.

    ``source_primary_weapon_requests.py`` emits ``typed_dependencies`` with one
    ``d38_support_index`` request per owner whose D38 +0x30 word is nonzero.
    The caller passes the result to :func:`extract_personnel_dependency_source_records`
    unchanged: this helper only collects the ids, it never invents one and never
    turns a zero word into an index.
    """
    if not isinstance(document, dict):
        raise ValueError("typed D38 document must be an object")
    typed = document.get("typed_dependencies")
    if typed is None:
        return []
    if not isinstance(typed, dict) or typed.get("schema") != D38_TYPED_SCHEMA:
        raise ValueError(
            "typed_dependencies is not an "
            f"{D38_TYPED_SCHEMA!r} document")
    indices = set()
    for request in typed.get("support_requests") or []:
        if not isinstance(request, dict):
            raise ValueError("support_requests must be objects")
        value = request.get("source_support_id")
        if type(value) is not int or value <= 0:
            raise ValueError(
                "a support request must carry a positive integer "
                "source_support_id")
        indices.add(value)
    return sorted(indices)


def extract_personnel_dependency_source_records(
        pe: MiniPE,
        support_indices: Iterable[int],
        packet_requests: Sequence[Dict[str, Any]],
        ammo_records: Sequence[Dict[str, Any]],
        ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Reads the D38 Support domain and resolves every packet edge to Ammo.

    ``support_indices`` is the caller's explicit non-negative set of title-local
    Support indices taken from ``personnel_weapon_definition_38 +0x30``.
    ``packet_requests`` carries one active request per owner x consumer rule x
    slot with its exact owner and field coordinates.  ``ammo_records`` is the
    parser's own emitted ``CMBS.Ammo`` row set; it is validated, never re-read
    from a process and never replaced by a host table.

    Returns ``(records, metadata)``.  ``records`` are canonical
    ``cmx2-aio-source-fields/v1`` Support consumer-window rows.  ``metadata``
    carries the Support/ Ammo identity domains, source geometry, the native
    domain decision for the packet ids, every per-edge resolution state,
    resolved vs unresolved edge lists, conditional-context details and read
    failures.  No host mapping is produced.
    """
    support_ids = _normalise_support_indices(support_indices)
    requests = _normalise_packet_requests(packet_requests)
    ammo_index = _build_ammo_index(ammo_records)
    ammo_rows = {source_id: entry["raw"]
                 for source_id, entry in ammo_index.items()}

    # Support: referenced-only reads, each failure preserved with its address.
    records: List[Dict[str, Any]] = []
    support_targets: List[Dict[str, Any]] = []
    support_failures: List[Dict[str, Any]] = []
    unresolved: List[Dict[str, Any]] = []
    unresolved_source_references: List[Dict[str, Any]] = []
    for index in support_ids:
        read = _read_support_window(pe, index)
        if read["raw_bytes"] is None:
            failure = {
                "stage": "support_row_read",
                "source_index": index,
                "row_va": f"0x{read['va']:08X}",
                "reason": "row_not_file_backed",
                "detail": read["unresolved_reason"],
            }
            support_failures.append(failure)
            unresolved.append(failure)
            unresolved_source_references.append({
                "reference_kind": "support_d38_index",
                "target_index": index,
                "target_row_va": f"0x{read['va']:08X}",
                "target_identity_domain": SUPPORT_IDENTITY_DOMAIN,
                "unresolved_reason": read["unresolved_reason"],
            })
            support_targets.append({
                "source_index": index,
                "row_va": f"0x{read['va']:08X}",
                "status": "row_not_file_backed",
                "record_ref": None,
                "read_failure": read["unresolved_reason"],
            })
            continue
        records.append(_build_support_record(read, index))
        support_targets.append({
            "source_index": index,
            "row_va": f"0x{read['va']:08X}",
            "status": "emitted_source_record",
            "record_ref": f"{SUPPORT_ENTITY_TYPE}[{index}]",
            "read_failure": None,
        })

    # Packet edges: one per active (rule, slot) request, source-only resolution.
    edges: List[Dict[str, Any]] = []
    resolved_edges: List[Dict[str, Any]] = []
    unresolved_edges: List[Dict[str, Any]] = []
    identity_status_counts: Dict[str, int] = {}
    rule_counts: Dict[str, int] = {rule: 0 for rule in CONSUMER_RULES}
    state_counts: Dict[str, int] = {}
    context_edges: List[int] = []
    for edge_index, request in enumerate(requests):
        edge, resolved = _resolution_edge(
            edge_index, request, ammo_rows, ammo_index)
        edges.append(edge)
        rule_counts[request["consumer_rule"]] += 1
        identity_status_counts[edge["source_identity"]["identity_status"]] = (
            identity_status_counts.get(edge["source_identity"]["identity_status"], 0) + 1)
        state_counts[edge["state"]] = state_counts.get(edge["state"], 0) + 1
        compact = {
            "edge_index": edge_index,
            "owner_entity_type": edge["owner"]["entity_type"],
            "owner_source_index": edge["owner"]["source_index"],
            "consumer_rule": edge["consumer_rule"],
            "slot_index": edge["slot_index"],
            "source_packet_id": edge["source_packet_id"],
            "source_count": edge["source_count"],
            "state": edge["state"],
            "identity_status": edge["source_identity"]["identity_status"],
        }
        if resolved:
            compact["final_source_ammo_id"] = edge["target"]["source_index"]
            compact["target_record"] = edge["target"]["record_ref"]
            compact["target_raw_va"] = edge["target"]["raw_va"]
            resolved_edges.append(compact)
        else:
            compact["unresolved_reason"] = edge["unresolved_reason"]
            if edge["conditional"] is not None:
                compact["required_context_values"] = (
                    edge["conditional"]["required_context_values"])
                context_edges.append(edge_index)
            unresolved_edges.append(compact)

        identity_status = edge["source_identity"]["identity_status"]
        if identity_status != "RESOLVED_AMMO_ROW_INDEX":
            unresolved_source_references.append({
                "reference_kind": "ammo_packet_id",
                "owner_entity_type": edge["owner"]["entity_type"],
                "owner_source_index": edge["owner"]["source_index"],
                "consumer_rule": edge["consumer_rule"],
                "slot_index": edge["slot_index"],
                "source_packet_id": edge["source_packet_id"],
                "target_identity_domain": AMMO_IDENTITY_DOMAIN,
                "unresolved_reason": edge["unresolved_reason"],
            })
            unresolved.append({
                "stage": "packet_source_identity",
                "owner_entity_type": edge["owner"]["entity_type"],
                "owner_source_index": edge["owner"]["source_index"],
                "consumer_rule": edge["consumer_rule"],
                "slot_index": edge["slot_index"],
                "source_packet_id": edge["source_packet_id"],
                "reason": "source_identity_outside_native_ammo_index_domain",
                "detail": edge["unresolved_reason"],
            })

    packet_ids = [request["packet_id"] for request in requests]
    ammo_indices = sorted(ammo_index)
    total_requests = len(requests)
    identity_unresolved = sum(
        count for status, count in identity_status_counts.items()
        if status != "RESOLVED_AMMO_ROW_INDEX")
    conditional_count = state_counts.get(
        "SOURCE_FINAL_CONDITIONAL_CONTEXT_UNKNOWN", 0)
    resolved_count = state_counts.get("SOURCE_FINAL_SELECTED", 0)
    final_unresolved = total_requests - resolved_count

    metadata: Dict[str, Any] = {
        "schema": SCHEMA,
        "source_title": SOURCE_TITLE,
        "extractor": EXTRACTOR,
        "input_contract": {
            "function": "extract_personnel_dependency_source_records",
            "signature": (
                "(pe: MiniPE, support_indices: set[int], "
                "packet_requests: list[dict], ammo_records: list[dict]) -> "
                "(records, metadata)"),
            "support_indices": (
                "explicit non-negative CMBS Support indices from "
                "personnel_weapon_definition_38 +0x30; the caller keeps the "
                "owner->target edges on the D38 records"),
            "packet_requests": (
                "one active request per owner entity/index x consumer rule x slot "
                "with owner_raw_va/owner_raw_offset/owner_raw_size and the "
                "record-relative packet_id_offset/count_offset"),
            "ammo_records": (
                "the parser-emitted entity_type='ammo' rows, exact 0x6C bytes; "
                "they are validated and used as the source Ammo row set, never "
                "re-read and never replaced by a host table"),
            "host_mapping": "OUT_OF_SCOPE",
        },
        "input_summary": {
            "support_indices": support_ids,
            "support_index_count": len(support_ids),
            "packet_request_count": total_requests,
            "packet_request_count_by_consumer_rule": rule_counts,
            "distinct_packet_id_count": len(set(packet_ids)),
            "packet_id_min": min(packet_ids) if packet_ids else None,
            "packet_id_max": max(packet_ids) if packet_ids else None,
            "ammo_record_count": len(ammo_index),
            "ammo_record_index_min": ammo_indices[0] if ammo_indices else None,
            "ammo_record_index_max": ammo_indices[-1] if ammo_indices else None,
        },
        "identity_domains": {
            SUPPORT_ENTITY_TYPE: {
                "identity_domain": SUPPORT_IDENTITY_DOMAIN,
                "row_base_va": f"0x{SUPPORT_BASE_VA:08X}",
                "row_stride_bytes": SUPPORT_STRIDE,
                "row_va_expression": (
                    f"0x{SUPPORT_BASE_VA:08X} + support_index * 0x{SUPPORT_STRIDE:X}"),
                "canonical_raw_bytes": 0x40,
                "captured_window": {
                    "offset": SUPPORT_CONSUMER_FIELD_OFFSET,
                    "bytes": 0x40,
                    "kind": "merged_proven_windows",
                    "windows": [
                        {"offset": 0x00, "bytes": 4, "kind": "f32_consumer_window"},
                        {"offset": SUPPORT_MORTAR_BYTE_OFFSET, "bytes": 1,
                         "kind": "mortar_byte_getter_window"},
                        {"offset": SUPPORT_MORTAR_NAME_OFFSET, "bytes": 0x23,
                         "kind": "mortar_name_getter_window"},
                    ],
                },
                "read_offsets": [
                    SUPPORT_CONSUMER_FIELD_OFFSET,
                    SUPPORT_MORTAR_BYTE_OFFSET,
                    SUPPORT_MORTAR_NAME_OFFSET,
                ],
                "unread_within_stride": [[0x40, SUPPORT_STRIDE]],
                "count_scope": "referenced_indices",
                "native_capacity_status": "UNKNOWN",
                "row_origin_kind": "native_consumer_address_base",
                "row_origin_note": SUPPORT_ROW_ORIGIN_NOTE,
                "consumers": [
                    "FUN_0070B5E0 kind 2",
                    "FUN_006DD9D0 kind 2",
                    "FUN_006BD100 (d38+0x30 kind=2 emitter)",
                ],
                "distinct_from": SUPPORT_DISTINCT_FROM,
            },
            AMMO_ENTITY_TYPE: {
                "identity_domain": AMMO_IDENTITY_DOMAIN,
                "row_base_va": f"0x{AMMO_BASE_VA:08X}",
                "row_stride_bytes": AMMO_STRIDE,
                "row_va_expression": (
                    f"0x{AMMO_BASE_VA:08X} + source_index * 0x{AMMO_STRIDE:X}"),
                "count_scope": "0..569 (FUN_005C50F0 loop bound 0x23A)",
                "native_capacity_status": "UNKNOWN",
                "consumers": [
                    "FUN_005C50F0 replacement helper",
                    "FUN_005BB1E0 getter",
                ],
                "packet_use": (
                    "the D38+0x18 and D40+0x00 pair ids are passed by pointer to "
                    "FUN_005C50F0 and index this same Ammo row domain; there is "
                    "no distinct Packet_SoldierAmmo source table"),
            },
            "personnel_weapon_definition_38": OWNER_GEOMETRY[
                "personnel_weapon_definition_38"],
            "personnel_weapon_definition_40": OWNER_GEOMETRY[
                "personnel_weapon_definition_40"],
        },
        "source_geometry": {
            "support_rows": {
                "row_base_va": f"0x{SUPPORT_BASE_VA:08X}",
                "row_stride_bytes": SUPPORT_STRIDE,
                "row_va_expression": (
                    f"0x{SUPPORT_BASE_VA:08X} + support_index * 0x{SUPPORT_STRIDE:X}"),
                "read_window": {
                    "offset": SUPPORT_CONSUMER_FIELD_OFFSET,
                    "bytes": 0x40,
                    "encoding": "merged_proven_windows",
                    "fields": [
                        "support_consumer_float_plus_0x00 (f32)",
                        "mortar_byte_plus_1C (u8)",
                        "mortar_name_plus_1D (cstring, NUL searched to +0x40)",
                    ],
                },
                "unread_window": [0x40, SUPPORT_STRIDE],
                "row_origin_kind": "native_consumer_address_base",
                "row_origin_note": SUPPORT_ROW_ORIGIN_NOTE,
            },
            "ammo_replacement_rows": AMMO_REPLACEMENT_EVIDENCE["row_geometry"],
            "packet_owner_rows": {
                "personnel_weapon_definition_38": OWNER_GEOMETRY[
                    "personnel_weapon_definition_38"],
                "personnel_weapon_definition_40": OWNER_GEOMETRY[
                    "personnel_weapon_definition_40"],
            },
        },
        "support_reference_resolution": {
            "referenced_ids": support_targets,
            "emitted_source_records": [
                target["source_index"] for target in support_targets
                if target["status"] == "emitted_source_record"],
            "read_failures": support_failures,
            "unresolved_source_reference_count": len(support_failures),
            "owner_edge_note": (
                "owner -> target edges remain on the parser's D38 records "
                "(source_references.support_reference, field_offset 0x30); this "
                "module reports target availability by source_index and does not "
                "duplicate those owner edges"),
        },
        "packet_domain_decision": PACKET_DOMAIN_DECISION,
        "packet_resolution": {
            "total_request_references": total_requests,
            "active_request_references": total_requests,
            "by_consumer_rule": rule_counts,
            "identity_accounting": {
                "source_target_identity_resolved": (
                    total_requests - identity_unresolved),
                "source_target_identity_unresolved": identity_unresolved,
                "identity_status_counts": identity_status_counts,
                "basis": (
                    "native FUN_005C50F0 call sites prove the requested id is a "
                    "CMBS.Ammo row index; a request above 0x239 is counted as "
                    "identity-unresolved because the helper does not index it and "
                    "no source row exists"),
            },
            "final_selection_accounting": {
                "total": total_requests,
                "resolved_final_source_row": resolved_count,
                "conditional_context_unknown": conditional_count,
                "outside_native_iteration_domain": state_counts.get(
                    "SOURCE_ID_OUTSIDE_NATIVE_ITERATION_DOMAIN", 0),
                "replacement_nonterminating": state_counts.get(
                    "SOURCE_REPLACEMENT_NONTERMINATING", 0),
                "target_record_missing": state_counts.get(
                    "SOURCE_TARGET_RECORD_MISSING", 0),
                "source_row_missing": state_counts.get(
                    "SOURCE_ROW_MISSING", 0),
                "unclassified": state_counts.get("SOURCE_UNCLASSIFIED", 0),
                "total_not_resolved_final_selection": final_unresolved,
                "unresolved_excluding_conditional": (
                    final_unresolved - conditional_count),
                "note": (
                    "this is the final source Ammo selection, not the identity "
                    "question; conditional edges are unresolved only because a "
                    "native caller context value is unknown"),
            },
            "context_unknown": {
                "context_limit_a": {
                    "static_status": "UNKNOWN",
                    "native_meaning": "EDX/EBX inside FUN_005C50F0, compared with row +0x5C",
                },
                "context_limit_b": {
                    "static_status": "UNKNOWN",
                    "native_meaning": (
                        "first stack argument inside FUN_005C50F0, compared with "
                        "row +0x60"),
                },
                "affected_edge_count": conditional_count,
                "affected_edge_indices": context_edges,
                "by_consumer_rule": {
                    rule: sum(
                        1 for edge in edges
                        if edge["consumer_rule"] == rule
                        and edge["state"] == "SOURCE_FINAL_CONDITIONAL_CONTEXT_UNKNOWN")
                    for rule in CONSUMER_RULES
                },
                "rule_context_sources": {
                    rule: PACKET_CONSUMER_EVIDENCE[rule]["context_sources"]
                    for rule in CONSUMER_RULES
                },
                "selection_policy": (
                    "no context value, branch or final Ammo id is guessed; every "
                    "affected edge keeps its pending row, thresholds and both "
                    "immediate native outcomes"),
            },
            "edges": edges,
            "resolved_edges": resolved_edges,
            "unresolved_edges": unresolved_edges,
        },
        "read_failures": {
            "support_row_reads": support_failures,
            "ammo_input_records": [],
            "packet_request_input_records": [],
            "total": len(support_failures),
            "note": (
                "ammo_records and packet_requests are supplied by the parser and "
                "are validated as an input contract; only Support rows are read "
                "from the PE in this module"),
        },
        "unresolved_source_references": unresolved_source_references,
        "unresolved": unresolved,
        "native_evidence": {
            "files": {
                "ammo_replacement_helper": (
                    "aio/analysis/porting_wave28_ammo_replacement_listing.json"),
                "ammo_loader": (
                    "aio/analysis/porting_wave27_infantry_ammo_listing.json"),
                "support_and_consumers": (
                    "aio/analysis/porting_wave55_native_cmbs.json"),
            },
            "support_emitter": SUPPORT_EMITTER_EVIDENCE,
            "support_consumers": SUPPORT_CONSUMER_EVIDENCE,
            "ammo_replacement_helper": AMMO_REPLACEMENT_EVIDENCE,
            "packet_consumers": PACKET_CONSUMER_EVIDENCE,
        },
        "scope_limits": [
            "No host identity or cross-title mapping is produced.",
            "No running process is read and no Ghidra/network capture is used.",
            "Only the merged proven Support window +0x00..+0x40 is read (+0x00 "
            "f32, +0x1C byte, +0x1D NUL name); the rest of the 0x228 stride is "
            "not claimed.",
            "0x00A9D494 is treated as the native consumer address base, not a "
            "proven physical table origin or capacity.",
            "The D38+0x30 Support domain is distinct from formation type_tag "
            "7..11 support tables and is not merged with them.",
            "Conditional FUN_005C50F0 branches with unknown caller context keep "
            "conditional candidates and no final source id.",
        ],
        "summary": {
            "support_record_count": len(records),
            "support_read_failure_count": len(support_failures),
            "packet_request_count": total_requests,
            "identity_resolved_count": total_requests - identity_unresolved,
            "identity_unresolved_count": identity_unresolved,
            "final_selection_resolved_count": resolved_count,
            "final_selection_conditional_count": conditional_count,
            "final_selection_not_selected_count": final_unresolved,
            "final_selection_unresolved_excluding_conditional": (
                final_unresolved - conditional_count),
            "state_counts": state_counts,
            "read_failure_count": len(support_failures),
        },
    }
    return records, metadata
