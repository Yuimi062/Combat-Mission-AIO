#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Resolve the D38/D40 primary-selector fields into typed source requests.

This module owns one source question: which *primary* (HeavyWeapon-family) rows
does a reached SoldierTemplate actually reference through its weapon-definition
records, and under which native conditions?

Native layout established from the shipped CMBS Listing (read-only Ghidra reads in
this file's ``FIELD_EVIDENCE``; no release version is asserted):

* weapon-definition-38 is a 0x38-byte physical record at
  ``0x00B66CB0 + d38_id*0x38``: a leading u32 record index followed by a
  0x34-byte (52-byte) payload.  Every consumer addresses the *payload* start
  ``0x00B66CB4 + d38_id*0x38``.  A consumer that reads 0x38 bytes from that
  address therefore touches the next record's 4-byte index prefix at its last
  dword (payload +0x34).  No captured consumer reads that dword: the
  ReferenceManager byte scan of the 0x38-byte consumer window reports readers
  only at +0x00..+0x30, and none of the five decompiled consumers
  (FUN_006AA820, FUN_006BD100, FUN_006BD420, FUN_006BD830, FUN_0070B5E0)
  loads payload +0x34.  The static value there equals ``d38_id + 1`` for every
  row because it is the next record's index prefix, not a chain field of this
  row.  The request document keeps the 52-byte payload and marks +0x34 as
  not-consumed; it never turns the neighbour's prefix into a field.
* weapon-definition-40 is the same shape with stride 0x40: 4-byte record index
  at ``0x00B63B50 + d40_id*0x40`` and a 0x3C-byte payload at
  ``0x00B63B54 + d40_id*0x40``.  +0x3C of the consumer window is the next
  record's index prefix and likewise has no captured reader.

Field domains inside the 52-byte D38 payload (all consumers named with their
Listing sites):

===============  =====  ===================================================
offset           width  domain / consumer
===============  =====  ===================================================
+0x00             u32    primary-table selector.  FUN_006BD100 (emitter,
                          0x006BD192) and FUN_006BD420 (inventory,
                          0x006BD4D7/0x006BD4EB) resolve it through
                          FUN_005BCB40(selector,0,0); FUN_006BD830 reads it
                          directly for its weight composition; FUN_0063AC30 /
                          FUN_0063AE70 / FUN_0063AFE0 / FUN_006A5EC0 /
                          FUN_006A6070 also reference the same field (analysed
                          references only).
+0x04             i16    FUN_006BD420 gate: the whole d38 branch runs only when
                          signed16 > 0 (0x006BD4B3 CMP/JLE); FUN_006AA820 uses
                          the same word as the fallback argument for
                          FUN_006AB080 when its own context argument is zero
                          (0x006AA935).  It is not an Ammo terminator.
+0x08             u32    grenade-pool row index A (CMBS Grenade table
                          0x00A9B6D0, stride 0x2C; ctor FUN_005C4810 stores
                          the row at object +0x18).  FUN_006AA820 0x006AAA4E
                          reads it after the count guard; FUN_006BD830
                          0x006BDB8D reads it for weight composition.
+0x0C             i16    nominal count/scale A for +0x08.  FUN_006AA820 reads
                          it first (0x006AAA20) and stops the pair loop when
                          the scaled value is < 1; FUN_006BD830 stops when the
                          signed 16-bit value is 0.
+0x10             u32    grenade-pool row index B.
+0x14             i16    nominal count/scale B.
+0x18             u32    Ammo packet id slot 1 (CMBS.Ammo row index through
                          FUN_005C50F0; also passed as the pair array start to
                          FUN_006AB080 by FUN_006AA820 at 0x006AA946).
+0x1C             i32    Ammo count slot 1.
+0x20             u32    Ammo packet id slot 2.
+0x24             i32    Ammo count slot 2.
+0x28             u32    equipment/charge id 1: FUN_006BD100 0x006BD143/
                          0x006BD150 emits the two dwords with a zero-stop
                          loop; FUN_006AA820 0x006AAAA? consumes them through
                          FUN_005C6610.  Domain not established as Ammo.
+0x2C             u32    equipment/charge id 2.
+0x30             u32    Support table index (0x00A9D494, stride 0x228):
                          FUN_006BD100 kind 2 emitter 0x006BD2D2; FUN_006AA820
                          0x006AA8F0; FUN_006BD830.
===============  =====  ===================================================

D40's 0x3C-byte payload holds three Ammo (id,count) pairs at
+0x00..+0x17, the smallarm class at +0x18, weight fields at +0x20..+0x30, the
*supplementary* HeavyWeapon selector at +0x34 and its issued-unit count at
+0x38.  The +0x34 selector is not the primary rifle reference; it is emitted
here as a separate request type so a D40 launcher can never be counted as the
D38 primary weapon.  The +0x38 dword is a scalar quantity consumed as the count
argument of the same factory call (FUN_006AA820/FUN_006AB080 in CMBS,
FUN_006A2C10/FUN_006A3470 in CMSF2), so the request carries it as a typed
passthrough field binding rather than as a selector or an index.

Selector resolution is delegated to the primary owner's own
``parser_cmbs._resolve_heavy_weapon_selector`` rule: selector < 0x3F is the
identity, 0x39..0x38-overflow values (resolved > 0x38) read the 12-byte remap
rows at 0x00A9B60C, and >= 0x3F walk the 0x278-byte candidate chain at
0x00AE674C with runtime context.  The request keeps the identity/remap/chain
branch, the resolved source physical primary ordinal(s), the second member of a
two-row combination, and the primary row gate byte at +0x180 used by
FUN_006BD100.  It never assigns a host/private ordinal, so a private selector
can never be mistaken for a physical row index.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import parser_cmbs  # noqa: E402  (primary-owner selector rule and MiniPE)
from parser_cmbs import MiniPE  # noqa: E402
import source_d38_typed_dependencies as d38_typed  # noqa: E402

SCHEMA = "aio.cmx2.primary-weapon-requests.v1"
SOURCE_TITLE = "CMBS"
TARGET_TITLE = "CMSF2"
EXTRACTOR = "source_primary_weapon_requests.py"

# Physical record geometry (record index prefix + payload).  Consumers only ever
# address the payload start.
D38_PHYSICAL_BASE_VA = 0x00B66CB0
D38_CONSUMER_BASE_VA = 0x00B66CB4
D38_STRIDE = 0x38
D38_PAYLOAD_BYTES = 0x34
D38_PREFIX_BYTES = 4
D40_PHYSICAL_BASE_VA = 0x00B63B50
D40_CONSUMER_BASE_VA = 0x00B63B54
D40_STRIDE = 0x40
D40_PAYLOAD_BYTES = 0x3C
D40_PREFIX_BYTES = 4

D38_SELECTOR_OFFSET = 0x00
D38_GATE_WORD_OFFSET = 0x04
D38_GRENADE_SLOTS = ((0x08, 0x0C), (0x10, 0x14))
D38_AMMO_SLOTS = ((0x18, 0x1C), (0x20, 0x24))
D38_EQUIPMENT_SLOTS = (0x28, 0x2C)
D38_SUPPORT_OFFSET = 0x30
D38_TAIL_OFFSET = 0x34
D40_SELECTOR_OFFSET = 0x34
D40_SUPPLEMENTARY_UNITS_OFFSET = 0x38
D40_AMMO_SLOTS = ((0x00, 0x04), (0x08, 0x0C), (0x10, 0x14))
D40_SMALLARM_CLASS_OFFSET = 0x18

# D40 +0x38 is the count argument that travels with the +0x34 selector into the
# title-local keyed factory.  It is a scalar quantity, not a table index and not
# an identity: both titles compare it to 1, scale it by the fire-mode factor and
# multiply it by the resolved weapon's intrinsic per-unit count before emitting
# ammo.  The only read of the field in each image is the pair push at the D40
# consumer; no ReferenceManager hit addresses it as a table.
D40_SUPPLEMENTARY_UNITS_CONSUMERS = (
    {"function": "FUN_006AA820", "site": "0x006AA963",
     "role": "pushes D40 +0x38 as the second argument of FUN_006AB080; "
             "+0x34 is pushed immediately after as the first argument"},
    {"function": "FUN_006AB080", "site": "0x006AB0D9 / 0x006AB0E2 / 0x006AB0FA",
     "role": "param_3 (+0x38): signed compare against 1, multiply by the "
             "0x00A9E320 fire-mode factor, subtract 1.0 (0x00BAF668), multiply "
             "by the resolved weapon's vtable+0x7C count, add 0.5 (0x00BAF3A8), "
             "then issue the rounds through FUN_006BC010; < 1 falls back to the "
             "weapon's own count from the soldier's stock (FUN_00514A50)"},
    {"function": "FUN_006A2C10", "site": "0x006A2D54",
     "role": "host mirror: pushes D40 +0x38 as FUN_006A3470 param_3"},
    {"function": "FUN_006A3470", "site": "0x006A34C9 / 0x006A34D2 / 0x006A34EA",
     "role": "param_3 (+0x38): signed compare against 1, multiply by the "
             "0x00A86F20 fire-mode factor, subtract 1.0 (0x00BAD098), multiply "
             "by vtable+0x7C, add 0.5 (0x00BACDD0), then FUN_006B3FA0(id,count); "
             "< 1 falls back to the weapon's count from the soldier's stock "
             "through FUN_00513C50"},
)

PRIMARY_ROW_BASE_VA = parser_cmbs.PRIMARY_BASE_VA
PRIMARY_ROW_STRIDE = parser_cmbs.PRIMARY_STRIDE
PRIMARY_ROW_COUNT = parser_cmbs.PRIMARY_COUNT
PRIMARY_GATE_OFFSET = parser_cmbs.HW_PRIMARY_GATE_FIELD_OFFSET

# Captured native read sites for the two selector fields.  These are Listing
# addresses of the field read, not the resolver entry.
D38_SELECTOR_CONSUMERS = (
    {"function": "FUN_006BD100", "site": "0x006BD192",
     "role": "candidate emitter; resolved value is remapped when > 0x38 and "
             "emitted as kind 0 only when 0 < resolved and primary row +0x180 != 0"},
    {"function": "FUN_006BD420", "site": "0x006BD4D7 / 0x006BD4EB",
     "role": "inventory consumer; requires selector != 0 and signed16 +0x04 > 0"},
    {"function": "FUN_006BD830", "site": "0x006BD8BE",
     "role": "weight composition; reads the field directly without the +0x04 gate"},
)
D40_SELECTOR_CONSUMERS = (
    {"function": "FUN_006BD100", "site": "0x006BD1BF",
     "role": "candidate emitter for the supplementary HeavyWeapon selector"},
    {"function": "FUN_006BD420", "site": "0x006BD552",
     "role": "inventory consumer; reads the supplementary selector before the 0x38 threshold"},
    {"function": "FUN_006BD830", "site": "0x006BD940",
     "role": "weight composition for the supplementary selector"},
    {"function": "FUN_006AA820", "site": "0x006AA969",
     "role": "fallback path passes the supplementary selector to FUN_006AB080"},
)

FIELD_EVIDENCE = {
    "program": "cmbs_unpacked.exe",
    "method": "read-only Ghidra get_functions (Listing/decompilation); no project mutation",
    "d38_physical_row": {
        "physical_base_va": f"0x{D38_PHYSICAL_BASE_VA:08X}",
        "row_index_prefix_bytes": D38_PREFIX_BYTES,
        "consumer_payload_base_va": f"0x{D38_CONSUMER_BASE_VA:08X}",
        "row_stride_bytes": D38_STRIDE,
        "payload_bytes": D38_PAYLOAD_BYTES,
        "consumer_window_bytes": D38_STRIDE,
        "consumer_window_overlap": (
            "a 0x38-byte read from the payload start reaches the next record's "
            "4-byte index prefix at payload +0x34; that dword has no captured "
            "reader (ReferenceManager byte scan: readers at +0x00..+0x30 only)"),
        "captured_row_count": 95,
        "captured_row_count_basis": (
            "the leading index prefix equals the row index for ids 0..94 at "
            "0x00B66CB0 + id*0x38; id 95 starts a different structure"),
        "reference_query": {
            "targets": ["0x00B66CB0", "0x00B66CB4", "0x00B66CE8", "0x00B66CEC"],
            "result": (
                "0x00B66CB0 (row0 prefix) and 0x00B66CE8 (row0 payload +0x34 = "
                "row1 prefix) have zero references; 0x00B66CB4 (row0 payload "
                "start) is referenced by FUN_0063AC30, FUN_0063AE70, "
                "FUN_0063AFE0, FUN_006A6070, FUN_006A5EC0, FUN_006BD100, "
                "FUN_006BD420 and FUN_006BD830"),
        },
    },
    "d40_physical_row": {
        "physical_base_va": f"0x{D40_PHYSICAL_BASE_VA:08X}",
        "row_index_prefix_bytes": D40_PREFIX_BYTES,
        "consumer_payload_base_va": f"0x{D40_CONSUMER_BASE_VA:08X}",
        "row_stride_bytes": D40_STRIDE,
        "payload_bytes": D40_PAYLOAD_BYTES,
        "consumer_window_overlap": (
            "a 0x40-byte read from the payload start reaches the next record's "
            "4-byte index prefix at payload +0x3C; no captured reader loads "
            "that dword"),
        "captured_row_count": 187,
    },
    "d38_fields": {
        "primary_selector": {
            "offset": D38_SELECTOR_OFFSET, "width": 4, "encoding": "u32",
            "consumers": list(D38_SELECTOR_CONSUMERS),
        },
        "gate_word": {
            "offset": D38_GATE_WORD_OFFSET, "width": 2, "encoding": "i16",
            "consumers": [
                {"function": "FUN_006BD420", "site": "0x006BD4B3",
                 "role": "the d38 branch runs only when signed16 > 0"},
                {"function": "FUN_006AA820", "site": "0x006AA935",
                 "role": "fallback argument for FUN_006AB080 when the caller "
                         "context argument is zero; not an Ammo terminator"},
            ],
        },
        "grenade_slots": [
            {"row_index_offset": row, "nominal_count_offset": count,
             "identity_domain": "CMBS Grenade pool row index (0x00A9B6D0/0x2C)",
             "consumers": [
                 {"function": "FUN_006AA820", "site": "0x006AAA4E / 0x006AAA20",
                  "role": "count-first; effective count < 1 ends the pair loop"},
                 {"function": "FUN_006BD830", "site": "0x006BDB8D / 0x006BDB80",
                  "role": "signed16 count 0 stops the loop; row +0x08 class gate"},
             ]}
            for row, count in D38_GRENADE_SLOTS],
        "ammo_slots": [
            {"packet_id_offset": pid, "count_offset": count,
             "identity_domain": "CMBS.Ammo row index via FUN_005C50F0",
             "consumers": [
                 {"function": "FUN_006BD420", "site": "0x006BD651 / 0x006BD660",
                  "role": "id-first; zero packet id stops the loop"},
                 {"function": "FUN_006AA820", "site": "0x006AA946",
                  "role": "passes &payload[0x18] to FUN_006AB080"},
             ]}
            for pid, count in D38_AMMO_SLOTS],
        "equipment_ids": {
            "offsets": list(D38_EQUIPMENT_SLOTS),
            "identity_domain": "CMBS equipment/charge id (not proven to be Ammo)",
            "consumers": [
                {"function": "FUN_006BD100", "site": "0x006BD143 / 0x006BD150",
                 "role": "emits the two dwords with a zero stop when its "
                         "fourth argument vector is supplied"},
                {"function": "FUN_006AA820", "site": "0x006AAAF3 / 0x006AAB00",
                 "role": "creates the objects through FUN_005C6610"},
            ],
        },
        "support_id": {
            "offset": D38_SUPPORT_OFFSET,
            "identity_domain": "CMBS Support table index (0x00A9D494/0x228)",
            "consumers": [
                {"function": "FUN_006BD100", "site": "0x006BD2D2",
                 "role": "emits the kind=2 pair"},
                {"function": "FUN_006AA820", "site": "0x006AA8F0",
                 "role": "creates a Support object through FUN_005C4F70"},
            ],
        },
        "unconsumed_tail": {
            "offset": D38_TAIL_OFFSET,
            "note": (
                "payload +0x34 is the 4-byte index prefix of the next physical "
                "record (physical base 0x00B66CB0, stride 0x38).  It equals "
                "d38_id+1 in the static image because of that layout.  No "
                "captured reader loads it; it is not a row chain field and must "
                "not be written as one.  The allocator's 0x38-byte 'payload' is "
                "4 bytes too long: the real payload is 0x34 bytes."),
            "reference_scan": (
                "ReferenceManager over 0x00B66CB4..0x00B66CEB reports readers "
                "at +0x00,+0x04,+0x08,+0x0C,+0x10,+0x14,+0x18,+0x1C,+0x20,"
                "+0x28,+0x2C,+0x30; no reference at +0x34"),
        },
    },
    "d40_fields": {
        "ammo_slots": [
            {"packet_id_offset": pid, "count_offset": count,
             "consumers": [
                 {"function": "FUN_006AA820", "site": "0x006AA87C..0x006AA8EB",
                  "role": "count-first, stops when signed count < 1"},
                 {"function": "FUN_006BD420", "site": "0x006BD695..0x006BD6CB",
                  "role": "id-first, stops on zero packet id"},
             ]}
            for pid, count in D40_AMMO_SLOTS],
        "smallarm_class": {
            "offset": D40_SMALLARM_CLASS_OFFSET,
            "identity_domain": "CMBS smallarm table index (0x00BF6160/0x2A4)",
            "consumers": ["FUN_006BD100 0x006BD27A", "FUN_006BD420 0x006BD6D3",
                          "FUN_006BD830 0x006BDAC1"],
            "note": "this is the smallarm class, not a primary row",
        },
        "supplementary_selector": {
            "offset": D40_SELECTOR_OFFSET, "width": 4, "encoding": "u32",
            "consumers": list(D40_SELECTOR_CONSUMERS),
            "note": (
                "resolves through the same FUN_005BCB40/0x00A9B60C rule but is "
                "the supplementary HeavyWeapon selector; it is never the D38 "
                "primary rifle reference.  It is a factory input selector: the "
                "native resolver FUN_005BCB40 / FUN_005B6980 / FUN_005BE870 "
                "accepts the pack's private reference tag and the runtime "
                "selector resolver maps that tag to the assigned physical row"),
        },
        "supplementary_weapon_units": {
            "offset": D40_SUPPLEMENTARY_UNITS_OFFSET,
            "width": 4, "encoding": "i32",
            "identity_domain": (
                "scalar quantity issued with the supplementary weapon; not a "
                "table index, key, tag or row ordinal"),
            "consumers": list(D40_SUPPLEMENTARY_UNITS_CONSUMERS),
            "reference_scan": (
                "the only read of payload +0x38 in each image is the pair push "
                "at FUN_006AA820 0x006AA963 (CMBS) / FUN_006A2C10 0x006A2D54 "
                "(CMSF2); FUN_006B5000 and FUN_006B5320 read +0x34 only"),
            "mapping_rule": (
                "the value is a count and crosses titles verbatim; the "
                "surrounding formula and its constants (1.0, 0.5) are identical "
                "in both images, so the typed mapping is source_value -> "
                "target_value with no id translation"),
        },
    },
}

D38_GATE_CONSUMER = "FUN_006BD420"
D38_EMITTER = "FUN_006BD100"


def _read_indexed_payload(pe: MiniPE, physical_base: int, consumer_base: int,
                          stride: int, payload_bytes: int, index: int,
                          domain: str) -> Dict[str, Any]:
    """Reads one prefixed physical row and returns its index + payload.

    The leading dword is the record index.  A mismatch is reported, never
    silently ignored: a wrong prefix means the address does not belong to the
    named row, so no field is decoded from it.
    """
    va = physical_base + index * stride
    try:
        raw = pe.read_bytes_at_va(va, stride)
    except ValueError as exc:
        return {"status": "read_failed", "va": va, "raw": None,
                "reason": f"{domain} row {index} at 0x{va:08X} is not file-backed: {exc}"}
    if len(raw) != stride:
        return {"status": "read_failed", "va": va, "raw": None,
                "reason": f"{domain} row {index} at 0x{va:08X} read {len(raw)} bytes, "
                          f"expected {stride}"}
    prefix = struct.unpack_from("<I", raw, 0)[0]
    payload = raw[4:]
    if prefix != index:
        return {
            "status": "prefix_mismatch", "va": va, "raw": raw,
            "prefix": prefix, "payload": payload,
            "consumer_va": consumer_base + index * stride,
            "reason": (f"{domain} physical row {index} at 0x{va:08X} carries "
                       f"index prefix {prefix}, not {index}; the row is outside "
                       f"the contiguous prefix-indexed table"),
        }
    return {
        "status": "ok", "va": va, "raw": raw, "prefix": prefix,
        "payload": payload,
        "consumer_va": consumer_base + index * stride,
        "payload_bytes": payload_bytes,
    }


def _resolve_selector(pe: MiniPE, selector: int, gate_word: int,
                      field_offset: int) -> Dict[str, Any]:
    """Delegates to the primary owner's selector rule and keeps its evidence."""
    resolution = parser_cmbs._resolve_heavy_weapon_selector(
        pe, selector, field_offset, [],
        def38_gate_word=gate_word)
    return resolution


def _primary_row_evidence(pe: MiniPE, ordinal: int) -> Dict[str, Any]:
    """Reads the primary row's gate byte and address; never maps to the host."""
    if ordinal < 0 or ordinal >= PRIMARY_ROW_COUNT:
        return {"ordinal": ordinal, "status": "outside_primary_row_domain",
                "count": PRIMARY_ROW_COUNT}
    row_va = PRIMARY_ROW_BASE_VA + ordinal * PRIMARY_ROW_STRIDE
    try:
        gate = pe.read_bytes_at_va(row_va + PRIMARY_GATE_OFFSET, 1)
    except ValueError as exc:
        return {"ordinal": ordinal, "row_va": f"0x{row_va:08X}",
                "status": "gate_unreadable", "reason": str(exc)}
    return {
        "ordinal": ordinal,
        "row_va": f"0x{row_va:08X}",
        "gate_byte_offset": PRIMARY_GATE_OFFSET,
        "gate_byte_va": f"0x{row_va + PRIMARY_GATE_OFFSET:08X}",
        "gate_byte": gate[0] if len(gate) == 1 else None,
        "status": "captured",
        "identity_domain": "CMBS primary physical row index",
    }


def _selector_request(request_type: str, owner: Dict[str, Any],
                      resolution: Dict[str, Any], selector: int,
                      gate_word: Optional[int],
                      active_conditions: List[Dict[str, Any]],
                      consumers: Sequence[Dict[str, Any]],
                      pe: MiniPE) -> Dict[str, Any]:
    """Builds one typed selector request from the resolver output."""
    branch = resolution.get("branch")
    status = resolution.get("resolution")
    resolved = resolution.get("resolved_primary_row_index")
    remap = resolution.get("remap") or {}
    gate = resolution.get("primary_gate") or {}
    rows: List[Dict[str, Any]] = []
    if (branch in ("identity", "remap_table") and resolved is not None
            and resolved > 0):
        primary_row = _primary_row_evidence(pe, int(resolved))
        primary_row["role"] = "primary"
        rows.append(primary_row)
        second = remap.get("second_dword")
        if isinstance(second, int) and 0 < second < PRIMARY_ROW_COUNT:
            second_row = _primary_row_evidence(pe, second)
            second_row["role"] = "combination_secondary"
            rows.append(second_row)
    request_status = {
        "emitted": "SOURCE_RESOLVED_AND_EMITTER_OPEN",
        "suppressed_by_primary_gate_byte": "SOURCE_RESOLVED_EMITTER_SUPPRESSED_BY_PRIMARY_GATE",
        "gate_byte_unreadable": "SOURCE_RESOLVED_PRIMARY_GATE_UNREADABLE",
        "no_candidate": "SOURCE_ZERO_RESOLVED_NO_CANDIDATE",
        "conditional_group_selection": "SOURCE_SELECTOR_CONTEXT_REQUIRED",
        "resolved_value_outside_primary_domain": "SOURCE_OUTSIDE_PRIMARY_ROW_DOMAIN",
        "remap_row_unreadable": "SOURCE_REMAP_ROW_UNREADABLE",
        "identity": "SOURCE_SELECTOR_IDENTITY_UNRESOLVED",
    }.get(status, "SOURCE_UNRESOLVED")
    if branch in ("identity", "remap_table") and resolved is not None:
        request_status = {
            "emitted": "SOURCE_RESOLVED_AND_EMITTER_OPEN",
            "suppressed_by_primary_gate_byte": (
                "SOURCE_RESOLVED_EMITTER_SUPPRESSED_BY_PRIMARY_GATE"),
            "gate_byte_unreadable": "SOURCE_RESOLVED_PRIMARY_GATE_UNREADABLE",
        }.get(status, "SOURCE_PRIMARY_ROW_RESOLVED")
    if selector == 0:
        request_status = "SOURCE_ZERO_SELECTOR"
    return {
        "request_type": request_type,
        "owner": owner,
        "field": {"offset": resolution.get("field_offset"),
                  "width": 4, "encoding": "u32", "value": selector},
        "gate_word": ({"offset": D38_GATE_WORD_OFFSET, "encoding": "i16",
                       "value": gate_word} if gate_word is not None else None),
        "selector_branch": branch,
        "selector_resolution": {
            "resolver": resolution.get("resolver"),
            "remap": remap,
            "candidate_group": resolution.get("candidate_group"),
            "resolved_primary_row_index": resolved,
            "primary_gate": gate,
            "resolution": status,
        },
        "resolved_source_primary_rows": rows,
        "combination": (
            {"primary_ordinal": resolved, "secondary_ordinal": remap.get("second_dword"),
             "rule": ("the 0x0C-stride remap row carries a second primary member; "
                      "FUN_006BD420 pushes it before the primary value and "
                      "FUN_005BD100 stores it at object +0x68")}
            if branch == "remap_table" and isinstance(remap.get("second_dword"), int)
            else None),
        "active_conditions": active_conditions,
        "consumers": list(consumers),
        "status": request_status,
        "runtime_ready": False,
    }


def _d38_request(pe: MiniPE, owner: Dict[str, Any], gate_word: int,
                 selector: int, row: Dict[str, Any]) -> Dict[str, Any]:
    resolution = _resolve_selector(pe, selector, gate_word, D38_SELECTOR_OFFSET)
    resolved = resolution.get("resolved_primary_row_index")
    conditions = [
        {"consumer": D38_GATE_CONSUMER, "condition": "selector != 0",
         "satisfied": selector != 0, "field_offset": D38_SELECTOR_OFFSET},
        {"consumer": D38_GATE_CONSUMER,
         "condition": "signed16(payload +0x04) > 0",
         "satisfied": gate_word > 0, "field_offset": D38_GATE_WORD_OFFSET,
         "value": gate_word},
        {"consumer": D38_EMITTER,
         "condition": "0 < resolved primary row and primary row +0x180 != 0",
         "satisfied": bool(resolved is not None and resolved > 0
                           and (resolution.get("primary_gate") or {}).get("value")),
         "primary_gate": resolution.get("primary_gate")},
        {"consumer": "FUN_006BD830", "condition": "selector != 0",
         "satisfied": selector != 0,
         "note": "weight composition reads the field directly; no +0x04 gate"},
    ]
    request = _selector_request(
        "primary_weapon_selector", owner, resolution, selector, gate_word,
        conditions, D38_SELECTOR_CONSUMERS, pe)
    request["request_id"] = (
        f"template{owner.get('template_id')}/d38/{owner.get('d38_id')}/primary_selector")
    request["row_fields"] = _d38_row_fields(row["payload"])
    return request


def _d40_request(pe: MiniPE, owner: Dict[str, Any], selector: int,
                 row: Dict[str, Any]) -> Dict[str, Any]:
    resolution = _resolve_selector(pe, selector, 0, D40_SELECTOR_OFFSET)
    resolved = resolution.get("resolved_primary_row_index")
    conditions = [
        {"consumer": "FUN_006BD100",
         "condition": "0 < resolved and primary row +0x180 != 0",
         "satisfied": bool(resolved is not None and resolved > 0
                           and (resolution.get("primary_gate") or {}).get("value"))},
        {"consumer": "FUN_006BD420", "condition": "selector != 0",
         "satisfied": selector != 0},
        {"consumer": "FUN_006BD830", "condition": "selector != 0",
         "satisfied": selector != 0},
    ]
    request = _selector_request(
        "supplementary_heavyweapon_selector", owner, resolution, selector, None,
        conditions, D40_SELECTOR_CONSUMERS, pe)
    request["request_id"] = (
        f"template{owner.get('template_id')}/d40/{owner.get('d40_id')}/supplementary_selector")
    request["primary_weapon"] = False
    request["note"] = (
        "D40 +0x34 is the supplementary HeavyWeapon selector; it must never be "
        "counted as the D38 primary rifle reference.  It is a factory input "
        "selector, so a private binding's target_reference_value tag is written "
        "and the runtime selector resolver maps it to the assigned physical row")
    request["row_fields"] = _d40_row_fields(row["payload"])
    request["field_bindings"] = _d40_field_bindings(row["payload"])
    return request


def _d38_row_fields(payload: bytes) -> Dict[str, Any]:
    """Decodes the 52-byte D38 payload into typed source fields (no guessing)."""
    selector = struct.unpack_from("<I", payload, D38_SELECTOR_OFFSET)[0]
    gate = struct.unpack_from("<h", payload, D38_GATE_WORD_OFFSET)[0]
    grenade = []
    for row_offset, count_offset in D38_GRENADE_SLOTS:
        grenade.append({
            "row_index": struct.unpack_from("<I", payload, row_offset)[0],
            "nominal_count_i16": struct.unpack_from("<h", payload, count_offset)[0],
            "row_index_offset": row_offset, "count_offset": count_offset})
    ammo = []
    for pid_offset, count_offset in D38_AMMO_SLOTS:
        ammo.append({
            "packet_id": struct.unpack_from("<I", payload, pid_offset)[0],
            "count_i32": struct.unpack_from("<i", payload, count_offset)[0],
            "packet_id_offset": pid_offset, "count_offset": count_offset})
    equipment = [struct.unpack_from("<I", payload, offset)[0]
                 for offset in D38_EQUIPMENT_SLOTS]
    support = struct.unpack_from("<I", payload, D38_SUPPORT_OFFSET)[0]
    tail = struct.unpack_from("<I", payload, D38_TAIL_OFFSET)[0] \
        if len(payload) > D38_TAIL_OFFSET else None
    return {
        "payload_bytes": len(payload),
        "selector": selector,
        "gate_word_i16": gate,
        "grenade_slots": grenade,
        "ammo_slots": ammo,
        "equipment_ids": equipment,
        "support_id": support,
        "tail_payload_0x34": {
            "value": tail,
            "reader_status": "NO_CAPTURED_READER",
            "semantics": ("physical next-record index prefix, not a field of "
                          "this record; equal to d38_id+1 by layout only"),
        },
    }


def _d40_row_fields(payload: bytes) -> Dict[str, Any]:
    ammo = []
    for pid_offset, count_offset in D40_AMMO_SLOTS:
        ammo.append({
            "packet_id": struct.unpack_from("<I", payload, pid_offset)[0],
            "count_i32": struct.unpack_from("<i", payload, count_offset)[0],
            "packet_id_offset": pid_offset, "count_offset": count_offset})
    return {
        "payload_bytes": len(payload),
        "ammo_slots": ammo,
        "smallarm_class": struct.unpack_from("<I", payload, D40_SMALLARM_CLASS_OFFSET)[0],
        "supplementary_selector": struct.unpack_from("<I", payload, D40_SELECTOR_OFFSET)[0],
        "supplementary_weapon_units": {
            "offset_bytes": D40_SUPPLEMENTARY_UNITS_OFFSET,
            "value_i32": struct.unpack_from(
                "<i", payload, D40_SUPPLEMENTARY_UNITS_OFFSET)[0],
            "identity_domain": (
                "scalar quantity issued with the supplementary weapon; not an "
                "index, key, tag or row ordinal"),
            "consumers": list(D40_SUPPLEMENTARY_UNITS_CONSUMERS),
        },
        "tail_payload_0x3c": {
            "value": struct.unpack_from("<I", payload, 0x3C)[0] if len(payload) > 0x3C else None,
            "reader_status": "NO_CAPTURED_READER",
            "semantics": "physical next-record index prefix, not this record's field",
        },
    }


def _d40_field_bindings(payload: bytes) -> List[Dict[str, Any]]:
    """Typed field bindings for the fields that are not selector requests.

    D40 +0x38 is proven a scalar quantity (see
    :data:`D40_SUPPLEMENTARY_UNITS_CONSUMERS`), so the binding is an explicit
    value passthrough, not a same-number guess: the consumer multiplies it by
    the fire-mode factor and the resolved weapon's intrinsic count in both
    titles, and no consumer indexes a table with it.
    """
    units = struct.unpack_from("<i", payload, D40_SUPPLEMENTARY_UNITS_OFFSET)[0]
    return [{
        "field": "supplementary_weapon_units",
        "offset_bytes": D40_SUPPLEMENTARY_UNITS_OFFSET,
        "width_bytes": 4,
        "encoding": "i32",
        "source_value": units,
        "target_value": units,
        "status": "mapped",
        "mapping_kind": "scalar_quantity_passthrough",
        "identity_domain": (
            "scalar count; carries no cross-title identity, so no id "
            "translation applies"),
        "consumers": list(D40_SUPPLEMENTARY_UNITS_CONSUMERS),
        "gating": (
            "read only when the +0x34 selector is nonzero (FUN_006AB080 / "
            "FUN_006A3470 gate their whole factory block on the selector); the "
            "field is still carried verbatim when the selector is zero because "
            "the source row stores it"),
        "formula_equivalence": {
            "source": (
                "(value * 0x00A9E320[fire_mode] - 1.0) * vtable+0x7C + 0.5 "
                "via FUN_006AB080 0x006AB0FA..0x006AB12F"),
            "target": (
                "(value * 0x00A86F20[fire_mode] - 1.0) * vtable+0x7C + 0.5 "
                "via FUN_006A3470 0x006A34EA..0x006A351F"),
            "constants_equal": True,
            "constants": {"subtract": 1.0, "add": 0.5},
        },
    }]


def _owners_from_document(document: Any) -> List[Dict[str, Any]]:
    """Extracts reachable (template, d38, d40) owners from a graph/slice doc.

    Accepted shapes are the personnel source graph and the dependency slice
    (both carry ``nodes``), or an explicit ``{"owners": [...]}`` document.  The
    function never invents an owner: a D38 record without its template id is a
    contract violation, because the request would lose its reachability.
    """
    if isinstance(document, dict) and isinstance(document.get("owners"), list):
        owners = []
        for position, item in enumerate(document["owners"]):
            if not isinstance(item, dict):
                raise ValueError(f"owners[{position}] must be an object")
            template_id = item.get("template_id")
            d38_id = item.get("d38_id")
            if type(template_id) is not int or type(d38_id) is not int:
                raise ValueError(f"owners[{position}] needs int template_id/d38_id")
            owners.append({
                "template_id": template_id, "d38_id": d38_id,
                "d40_id": item.get("d40_id") if type(item.get("d40_id")) is int else None,
                "source_ref": item.get("source_ref"),
            })
        return owners
    nodes = document.get("nodes") if isinstance(document, dict) else None
    if not isinstance(nodes, list) and isinstance(document, dict):
        # The root-driven dependency slice carries one full node list per
        # template delta; that is the same reachable graph, not a second owner
        # domain.
        collected = []
        for delta in document.get("deltas") or []:
            if isinstance(delta, dict) and isinstance(delta.get("nodes"), list):
                collected.extend(delta["nodes"])
        nodes = collected
    if not isinstance(nodes, list):
        raise ValueError(
            "owners document must be a personnel graph/slice with nodes, or "
            "an {'owners': [...]} object")
    by_template: Dict[int, Dict[str, Any]] = {}
    for node in nodes:
        if not isinstance(node, dict):
            continue
        data = node.get("data") or {}
        template_id = data.get("source_template_id")
        if type(template_id) is not int:
            continue
        slot = by_template.setdefault(template_id, {
            "template_id": template_id, "d38_id": None, "d40_id": None,
            "source_ref": data.get("source_ref")})
        if node.get("type") == "scoped_d38_request":
            d38_id = data.get("source_id")
            if type(d38_id) is int:
                slot["d38_id"] = d38_id
        elif node.get("type") == "scoped_d40_payload_request":
            d40_id = data.get("source_id")
            if type(d40_id) is int:
                slot["d40_id"] = d40_id
    owners = []
    for template_id in sorted(by_template):
        slot = by_template[template_id]
        if slot["d38_id"] is None:
            # A template without a captured D38 window has no primary request;
            # it is not a request with a guessed id.
            continue
        owners.append(slot)
    return owners


def build_primary_weapon_requests(
        pe: MiniPE,
        owners: Sequence[Dict[str, Any]],
        *,
        grenade_crosswalk: Optional[Dict[str, Any]] = None,
        target_pe: Optional[MiniPE] = None) -> Dict[str, Any]:
    """Builds the typed request document for exactly the supplied owners.

    When ``grenade_crosswalk`` and ``target_pe`` are supplied the document also
    carries the typed D38 Grenade/Attachment/Support dependencies: those are
    the fields the primary selector never resolves, and the graph/slice/allocator
    consume them as typed requests instead of raw words.
    """
    seen_38: set = set()
    seen_40: set = set()
    requests: List[Dict[str, Any]] = []
    rows_out: Dict[int, Dict[str, Any]] = {}
    row_fields_by_owner: Dict[Tuple[int, int], Dict[str, Any]] = {}
    typed_owners: List[Dict[str, Any]] = []
    unresolved: List[Dict[str, Any]] = []
    for owner in owners:
        template_id = owner["template_id"]
        d38_id = owner["d38_id"]
        if (template_id, d38_id) in seen_38:
            continue
        seen_38.add((template_id, d38_id))
        row = _read_indexed_payload(
            pe, D38_PHYSICAL_BASE_VA, D38_CONSUMER_BASE_VA, D38_STRIDE,
            D38_PAYLOAD_BYTES, d38_id, "D38")
        if row["status"] != "ok":
            unresolved.append({
                "kind": "d38_primary_selector",
                "template_id": template_id, "d38_id": d38_id,
                "reason": row["reason"], "row_va": f"0x{row['va']:08X}",
                "status": row["status"]})
            continue
        payload = row["payload"]
        selector = struct.unpack_from("<I", payload, D38_SELECTOR_OFFSET)[0]
        gate_word = struct.unpack_from("<h", payload, D38_GATE_WORD_OFFSET)[0]
        request = _d38_request(pe, {
            "template_id": template_id,
            "d38_id": d38_id,
            "d38_physical_row_index": d38_id,
            "consumer_payload_va": f"0x{row['consumer_va']:08X}",
            "source_ref": owner.get("source_ref"),
        }, gate_word, selector, row)
        requests.append(request)
        row_fields_by_owner[(template_id, d38_id)] = request["row_fields"]
        typed_owners.append({"template_id": template_id, "d38_id": d38_id})
        if request["status"] in ("SOURCE_SELECTOR_CONTEXT_REQUIRED",
                                 "SOURCE_OUTSIDE_PRIMARY_ROW_DOMAIN",
                                 "SOURCE_REMAP_ROW_UNREADABLE",
                                 "SOURCE_PRIMARY_GATE_UNREADABLE"):
            unresolved.append({
                "kind": "d38_primary_selector",
                "template_id": template_id, "d38_id": d38_id,
                "selector": selector, "status": request["status"],
                "reason": (request["selector_resolution"].get("resolution")),
                "candidate_group": request["selector_resolution"].get("candidate_group"),
            })
        d40_id = owner.get("d40_id")
        if type(d40_id) is int and (template_id, d40_id) not in seen_40:
            seen_40.add((template_id, d40_id))
            drow = _read_indexed_payload(
                pe, D40_PHYSICAL_BASE_VA, D40_CONSUMER_BASE_VA, D40_STRIDE,
                D40_PAYLOAD_BYTES, d40_id, "D40")
            if drow["status"] != "ok":
                unresolved.append({
                    "kind": "d40_supplementary_selector",
                    "template_id": template_id, "d40_id": d40_id,
                    "reason": drow["reason"], "row_va": f"0x{drow['va']:08X}",
                    "status": drow["status"]})
            else:
                dpayload = drow["payload"]
                dsel = struct.unpack_from("<I", dpayload, D40_SELECTOR_OFFSET)[0]
                requests.append(_d40_request(pe, {
                    "template_id": template_id,
                    "d40_id": d40_id,
                    "d40_physical_row_index": d40_id,
                    "consumer_payload_va": f"0x{drow['consumer_va']:08X}",
                    "source_ref": owner.get("source_ref"),
                }, dsel, drow))
    # Physical-row evidence for every primary row the requests actually reach.
    required: List[int] = []
    for request in requests:
        for member in request.get("resolved_source_primary_rows") or []:
            ordinal = member.get("ordinal")
            if type(ordinal) is int and ordinal not in required:
                required.append(ordinal)
    for ordinal in required:
        rows_out[ordinal] = _primary_row_evidence(pe, ordinal)
    required_sorted = sorted(required)
    typed_document = None
    if grenade_crosswalk is not None or target_pe is not None:
        if grenade_crosswalk is None or target_pe is None:
            raise ValueError(
                "typed D38 dependencies need both the grenade crosswalk and the "
                "target PE: the grenade rows are matched by the crosswalk and "
                "the Attachment id space is proven by comparing the two "
                "[id,weight] tables")
        typed_document = d38_typed.build_typed_d38_dependencies(
            pe, typed_owners, row_fields_by_owner, grenade_crosswalk, target_pe)
    summary = {
        "owner_template_count": len({owner["template_id"] for owner in owners}),
        "d38_owner_row_count": len(seen_38),
        "d40_owner_row_count": len(seen_40),
        "primary_weapon_request_count": sum(
            1 for request in requests
            if request["request_type"] == "primary_weapon_selector"),
        "supplementary_selector_request_count": sum(
            1 for request in requests
            if request["request_type"] == "supplementary_heavyweapon_selector"),
        "resolved_primary_request_count": sum(
            1 for request in requests
            if request["request_type"] == "primary_weapon_selector"
            and request.get("resolved_source_primary_rows")),
        "conditional_candidate_group_count": sum(
            1 for request in requests
            if request["status"] == "SOURCE_SELECTOR_CONTEXT_REQUIRED"),
        "zero_selector_count": sum(
            1 for request in requests
            if request["status"] == "SOURCE_ZERO_SELECTOR"),
        "required_source_primary_row_count": len(required_sorted),
        "unresolved_count": len(unresolved),
        "runtime_ready": False,
    }
    if typed_document is not None:
        typed_summary = typed_document["summary"]
        summary.update({
            "grenade_request_count": typed_summary["grenade_request_count"],
            "grenade_mapped_request_count": typed_summary[
                "grenade_mapped_request_count"],
            "grenade_unmapped_request_count": typed_summary[
                "grenade_unmapped_request_count"],
            "distinct_grenade_target_rows": typed_summary[
                "distinct_grenade_target_rows"],
            "attachment_request_count": typed_summary["attachment_request_count"],
            "attachment_mapped_request_count": typed_summary[
                "attachment_mapped_request_count"],
            "attachment_unmapped_request_count": typed_summary[
                "attachment_unmapped_request_count"],
            "distinct_attachment_target_ids": typed_summary[
                "distinct_attachment_target_ids"],
            "support_request_count": typed_summary["support_request_count"],
            "typed_unresolved_count": typed_summary["unresolved_count"],
            "attachment_table_identical": typed_summary[
                "attachment_table_identical"],
        })
    document = {
        "schema": SCHEMA,
        "source_title": SOURCE_TITLE,
        "target_title": TARGET_TITLE,
        "extractor": EXTRACTOR,
        "field_evidence": FIELD_EVIDENCE,
        "owners": [dict(owner) for owner in owners],
        "requests": requests,
        "required_source_primary_rows": required_sorted,
        "required_source_primary_row_evidence": {
            str(ordinal): rows_out[ordinal] for ordinal in required_sorted},
        "unresolved": unresolved,
        "producer_handoff": {
            "producer": "materialize_cmbs_primary_records.py",
            "input": "--priority-source-index (repeatable)",
            "arguments": [item for ordinal in required_sorted
                          for item in ("--priority-source-index", str(ordinal))],
            "bindings_document": "native_primary_row_bindings.json",
            "rule": (
                "the producer resolves every requested source ordinal to its "
                "captured host row or a private row; this list is the actual "
                "reach of the declared roots, never a 56-row global seed"),
            "d38_typed_bindings": (
                "the same document's typed_dependencies section carries the "
                "D38 Grenade/Attachment requests; the allocator consumes the "
                "projected aio.cmx2.personnel-field-mappings.v1 document "
                "written by --field-mappings-out"),
        },
        "summary": summary,
    }
    if typed_document is not None:
        document["typed_dependencies"] = typed_document
    return document


def verify_producer_bindings(document: Dict[str, Any],
                             bindings: Dict[str, Any]) -> Dict[str, Any]:
    """Checks that the primary producer resolved every requested source row.

    ``document`` is this module's request document; ``bindings`` is the
    producer's ``aio.primary-native-row-bindings`` output.  A requested row is
    only accepted when the producer reports a concrete target
    (``host_native_row`` or ``private_row_complete``).  No host ordinal is
    invented here.
    """
    rows = {row.get("source_primary_index"): row
            for row in bindings.get("rows") or [] if isinstance(row, dict)}
    results = []
    resolved = 0
    for ordinal in document.get("required_source_primary_rows") or []:
        row = rows.get(ordinal)
        if row is None:
            results.append({"source_primary_index": ordinal,
                            "status": "PRODUCER_ROW_MISSING"})
            continue
        status = row.get("resolution")
        target = row.get("target") or {}
        ok = (status in ("host_native_row", "private_row_complete")
              and target.get("target_primary_ordinal") is not None)
        if ok:
            resolved += 1
        results.append({
            "source_primary_index": ordinal,
            "status": status,
            "accepted": ok,
            "target_kind": target.get("kind"),
            "target_primary_ordinal": target.get("target_primary_ordinal"),
            "blocked_reasons": row.get("blocked_reasons"),
        })
    requested = len(document.get("required_source_primary_rows") or [])
    return {
        "schema": "aio.cmx2.primary-weapon-request-consumption.v1",
        "producer": "materialize_cmbs_primary_records.py",
        "requested_source_primary_row_count": requested,
        "resolved_source_primary_row_count": resolved,
        "unresolved_source_primary_row_count": requested - resolved,
        "rows": results,
        "complete": requested == resolved,
    }


def _load_json(path: Path) -> Any:
    with open(path, "r", encoding="utf-8-sig") as stream:
        return json.load(stream)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source-exe", type=Path, required=True,
                        help="CMBS PE (cmbs_unpacked.exe) used for the "
                             "read-only field reads")
    parser.add_argument("--owners", type=Path, required=True,
                        help="personnel graph/slice document with scoped_d38_request "
                             "nodes, or {'owners': [{template_id,d38_id,d40_id}]}")
    parser.add_argument("--output", type=Path, required=True,
                        help="request document (aio.cmx2.primary-weapon-requests.v1)")
    parser.add_argument("--producer-args-out", type=Path,
                        help="optional JSON {'arguments': [...], 'required_source_primary_rows': [...]} "
                             "for the primary producer CLI")
    parser.add_argument("--producer-bindings", type=Path,
                        help="optional producer bindings document to verify against; "
                             "the CLI exits non-zero when a requested row is unresolved")
    parser.add_argument("--target-exe", type=Path,
                        help="CMSF2 PE used only to compare the 38-row Attachment "
                             "[id,weight] table; required with --grenade-crosswalk")
    parser.add_argument("--grenade-crosswalk", type=Path,
                        help="db/derived/equipment/cmbs_to_cmsf2_grenade_crosswalk.json; "
                             "supplies the exact_unique source->host grenade rows")
    parser.add_argument("--typed-bindings-out", type=Path,
                        help="optional integrator document "
                             "(aio.cmx2.d38-typed-bindings.v1): per-template "
                             "requirements, bindings and the table comparison")
    parser.add_argument("--field-mappings-out", type=Path,
                        help="optional allocator input "
                             "(aio.cmx2.personnel-field-mappings.v1) for the "
                             "existing allocate_private_d40_crew_rows "
                             "--field-mappings argument")
    args = parser.parse_args(argv)

    if (args.target_exe is None) != (args.grenade_crosswalk is None):
        parser.error(
            "--target-exe and --grenade-crosswalk are a pair: the grenade rows "
            "come from the crosswalk and the Attachment id space is proven by "
            "comparing the two weight tables")
    pe = MiniPE(str(args.source_exe))
    owners = _owners_from_document(_load_json(args.owners))
    if not owners:
        raise SystemExit(
            "the owners document carries no reachable scoped_d38_request nodes; "
            "run the root personnel graph for real roots first")
    target_pe = MiniPE(str(args.target_exe)) if args.target_exe is not None else None
    crosswalk = (_load_json(args.grenade_crosswalk)
                 if args.grenade_crosswalk is not None else None)
    document = build_primary_weapon_requests(
        pe, owners, grenade_crosswalk=crosswalk, target_pe=target_pe)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n",
                           encoding="utf-8")
    if args.producer_args_out is not None:
        args.producer_args_out.parent.mkdir(parents=True, exist_ok=True)
        args.producer_args_out.write_text(json.dumps({
            "producer": "materialize_cmbs_primary_records.py",
            "arguments": document["producer_handoff"]["arguments"],
            "required_source_primary_rows": document["required_source_primary_rows"],
        }, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.typed_bindings_out is not None:
        if document.get("typed_dependencies") is None:
            parser.error("--typed-bindings-out needs --target-exe and --grenade-crosswalk")
        args.typed_bindings_out.parent.mkdir(parents=True, exist_ok=True)
        bindings = d38_typed.bindings_document(document["typed_dependencies"])
        args.typed_bindings_out.write_text(
            json.dumps(bindings, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8")
    if args.field_mappings_out is not None:
        if document.get("typed_dependencies") is None:
            parser.error("--field-mappings-out needs --target-exe and --grenade-crosswalk")
        args.field_mappings_out.parent.mkdir(parents=True, exist_ok=True)
        mappings = d38_typed.field_mappings_document(
            document["typed_dependencies"])
        args.field_mappings_out.write_text(
            json.dumps(mappings, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8")
    if args.producer_bindings is not None:
        verification = verify_producer_bindings(
            document, _load_json(args.producer_bindings))
        document["consumption"] = verification
        args.output.write_text(
            json.dumps(document, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8")
        print(json.dumps({
            "output": str(args.output),
            "summary": document["summary"],
            "consumption": verification,
        }, ensure_ascii=False))
        return 0 if verification["complete"] else 2
    print(json.dumps({"output": str(args.output), "summary": document["summary"]},
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
