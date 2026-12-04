#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Typed source dependencies of the D38 payload beyond the +0x00 selector.

The D38 consumer window owns four dependency families after the primary
selector.  ``source_primary_weapon_requests.py`` already resolves +0x00 and the
D40 supplementary selector; this module owns the remaining three so the source
graph, the dependency slice and the private-row allocator consume *typed*
requests instead of re-reading raw words:

* ``+0x08/+0x0C`` and ``+0x10/+0x14`` -- CMBS Grenade-pool row index + i16
  nominal count.  FUN_006AA820 reads the count first (0x006AAA20), scales it by
  ``DAT_00a9e320[param_2*4]`` and stops when the scaled value is below 1
  (0x006AAA3D..0x006AAA4E); the row id is read only after that guard
  (0x006AAA4E).  FUN_006BD830 reads the same row for weight composition and
  stops when the signed 16-bit count is 0.  A row id therefore never terminates
  the loop by itself: the count is the terminator, and a zero row with a
  positive count is still a reference to the sentinel row.
* ``+0x28/+0x2C`` -- two dwords read with a zero stop by FUN_006BD100
  (0x006BD143 ``LEA EBX,[EDX+0xb66cdc]``, 0x006BD150 ``MOV EAX,[EBX]``,
  0x006BD158 ``JZ``, 0x006BD177..0x006BD17E two-iteration loop) into the
  caller-supplied ``vector<int>`` fourth argument, and by FUN_006AA820
  (0x006AAAF3 ``LEA EAX,[EAX+0xb66cdc]``, stored at 0x006AAB02).  FUN_006AA820
  builds one 0x1c-byte object per id: vtable ``0x00B9C64C`` (base) then
  ``0x00B9BC4C`` with secondary table ``0x00B9C8C0``, ``+0x14`` = a fresh
  serial number from ``DAT_00d62a1c``, ``+0x18`` = the source id, registered
  through FUN_005C6610 (0x006AABBA).  The CM Shock Force 2 build has the same
  construction in FUN_006A2C10 and the Ghidra symbols there name the class:
  ``Equipment::vftable`` -> ``Attachment::vftable`` with
  ``SerialNumber<Attachment>::vftable``.  The source object is the same
  Attachment class; its ``+0x18`` id is consumed by vtable slot ``+0x1C``
  (source 0x005C4B70, host 0x005BE860), which is
  ``MOV EAX,[ECX+0x18]; FLD float ptr [EAX*0x8 + table]``.
* ``+0x30`` -- CMBS Support index (owned elsewhere: it is emitted as a kind=2
  pair by FUN_006BD100 0x006BD2D2 and read by FUN_0070B5E0 / FUN_006DD9D0).
  This module only reports that a nonzero Support id needs the support owner's
  map; the current reachable set is all zero and stays empty.

Attachment identity.  The id is an index into an 8-byte ``[u32 id][f32 weight]``
table: source ``0x00AF1760`` (38 rows, ids 0..37) and CMSF2 ``0x00ADB9E0``
(38 rows).  Both tables are compared byte for byte at run time; only a fully
equal table makes the two id spaces the same index into the same rows, and only
then does this module emit an identity binding.  A per-title *name* catalogue
exists beside the table (source ``0x00AF1440`` stride 0x24, CMSF2
``0x00ADA824``) and its ordering differs between titles (source id 3 is
"binoculars", CMSF2 id 3 is "ied detonator"), so a same-number or same-name
guess across the two catalogues is explicitly not used and not claimed.

Everything is read from the two PEs through ``parser_cmbs.MiniPE``'s strict
file-backed range checks; no process is read and nothing is written into the
binaries.  Host mappings are emitted only as typed bindings with the evidence
that produced them, and unmapped nonzero ids are preserved as unresolved
requests.
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from parser_cmbs import MiniPE

SCHEMA = "aio.cmx2.d38-typed-dependencies.v1"
BINDINGS_SCHEMA = "aio.cmx2.d38-typed-bindings.v1"
FIELD_MAPPINGS_SCHEMA = "aio.cmx2.personnel-field-mappings.v1"
GRENADE_CROSSWALK_SCHEMA = "aio.grenade_crosswalk.v1"
SOURCE_TITLE = "CMBS"
TARGET_TITLE = "CMSF2"
EXTRACTOR = "source_d38_typed_dependencies.py"

# ---------------------------------------------------------------------------
# D38 payload geometry (shared with source_primary_weapon_requests.py)
# ---------------------------------------------------------------------------
D38_GRENADE_SLOTS = ((0x08, 0x0C), (0x10, 0x14))
D38_EQUIPMENT_SLOTS = (0x28, 0x2C)
D38_SUPPORT_OFFSET = 0x30

# ---------------------------------------------------------------------------
# Grenade-pool identity (CMBS 0x00A9B6D0, stride 0x2C)
# ---------------------------------------------------------------------------
GRENADE_TABLE_BASE_VA = 0x00A9B6D0
GRENADE_TABLE_STRIDE = 0x2C
GRENADE_NATIVE_MAX_ROW = 10  # crosswalk covers 0..10 (11 entries)

GRENADE_COUNT_SCALE_EVIDENCE = {
    "function": "FUN_006AA820",
    "sites": ["0x006AAA20", "0x006AAA3D", "0x006AAA4E"],
    "rule": (
        "the scaled count (signed i16 * DAT_00a9e320[param_2*4] + DAT_00baf3a8) "
        "is computed first; a value below 1 breaks the pair loop before the row "
        "id is read"),
    "scale_array": "0x00A9E320 + param_2*4",
    "scale_status": (
        "param_2 is the caller's per-context index (faction/experience); its "
        "value is not statically known for a template, so the request keeps the "
        "stored nominal count and marks the scaled count as runtime"),
    "second_consumer": {
        "function": "FUN_006BD830",
        "sites": ["0x006BDB80", "0x006BDB8D"],
        "rule": "signed 16-bit count 0 stops the loop; otherwise the row is "
                "read for weight composition",
    },
    "row_constructor": {
        "function": "FUN_005C4810",
        "site": "0x006AAA?..0x006AAB00 (inner loop)",
        "rule": "one object per effective count unit, row id passed as the "
                "constructor id",
    },
}

# ---------------------------------------------------------------------------
# Attachment / equipment identity (D38 +0x28/+0x2C)
# ---------------------------------------------------------------------------
ATTACHMENT_TABLE_STRIDE = 8
ATTACHMENT_TABLE_ROWS = 38
SOURCE_ATTACHMENT_TABLE_VA = 0x00AF1760
TARGET_ATTACHMENT_TABLE_VA = 0x00ADB9E0
ATTACHMENT_ID_OFFSET_IN_OBJECT = 0x18
ATTACHMENT_SERIAL_OFFSET_IN_OBJECT = 0x14

ATTACHMENT_EVIDENCE = {
    "source": {
        "object_size_bytes": 0x1C,
        "primary_vtable_va": "0x00B9BC4C",
        "secondary_vtable_va": "0x00B9C8C0",
        "id_offset_bytes": ATTACHMENT_ID_OFFSET_IN_OBJECT,
        "serial_offset_bytes": ATTACHMENT_SERIAL_OFFSET_IN_OBJECT,
        "constructor_sites": [
            "FUN_006BD100 0x006BD143 LEA EBX,[EDX+0xb66cdc] / 0x006BD150 MOV EAX,[EBX]",
            "FUN_006AA820 0x006AAAF3 LEA EAX,[EAX+0xb66cdc] / 0x006AAB02 store",
        ],
        "id_getter": {
            "vtable_slot": "+0x1C",
            "address": "0x005C4B70",
            "instructions": [
                "0x005C4B70 MOV EAX,dword ptr [ECX + 0x18]",
                "0x005C4B73 FLD float ptr [EAX*0x8 + 0xaf1764] (table start 0x00AF1760 + 4)",
            ],
        },
        "serial_registry": {
            "function": "FUN_005C6610",
            "call_site": "0x006AABBA",
            "rule": (
                "stores the freshly allocated serial (object +0x14) in a global "
                "hash map and returns the map entry; the source id (object +0x18) "
                "is not the serial and is not rewritten by it"),
        },
        "weight_table": {
            "base_va": f"0x{SOURCE_ATTACHMENT_TABLE_VA:08X}",
            "weight_field_base_va": f"0x{SOURCE_ATTACHMENT_TABLE_VA + 4:08X}",
            "rows": ATTACHMENT_TABLE_ROWS,
            "stride_bytes": ATTACHMENT_TABLE_STRIDE,
            "layout": "u32 id + f32 weight (the getter operand is the +4 weight "
                      "field with the same 8-byte stride)",
        },
    },
    "target": {
        "object_size_bytes": 0x1C,
        "primary_vtable_symbol": "Attachment::vftable",
        "primary_vtable_va": "0x00B99EC4",
        "secondary_vtable_symbol": "SerialNumber<Attachment>::vftable",
        "constructor": "FUN_006A2C10 0x006A2EED..0x006A2F99",
        "emitter": "FUN_006B5000 0x006B5043",
        "id_getter": {
            "vtable_slot": "+0x1C",
            "address": "0x005BE860",
            "instruction": "FLD float ptr [EAX*0x8 + 0xadb9e4] (table start 0x00ADB9E0 + 4)",
        },
        "weight_table": {
            "base_va": f"0x{TARGET_ATTACHMENT_TABLE_VA:08X}",
            "weight_field_base_va": f"0x{TARGET_ATTACHMENT_TABLE_VA + 4:08X}",
            "rows": ATTACHMENT_TABLE_ROWS,
            "stride_bytes": ATTACHMENT_TABLE_STRIDE,
            "layout": "u32 id + f32 weight (the getter operand is the +4 weight "
                      "field with the same 8-byte stride)",
        },
    },
    "identity_rule": (
        "the D38 +0x28/+0x2C id is not rewritten by any title: both builds read "
        "the dword and store it at object +0x18, and the only id-indexed table "
        "the object consults is the [id,weight] table above.  The two tables are "
        "compared byte for byte here; an identity binding is emitted only when "
        "all rows are equal, so the id keeps addressing the same row.  The "
        "per-title name catalogues are NOT used as evidence: their ordering "
        "differs (source id 3 = binoculars, CMSF2 id 3 = ied detonator), so a "
        "same-number or same-name reuse of that catalogue would be wrong."),
    "name_catalogue_not_used": {
        "source": {
            "base_va": "0x00AF1440",
            "stride_bytes": 0x24,
            "rows": 21,
            "id_1_name": "demo charge",
            "id_3_name": "binoculars",
            "consumed_by": "FUN_00738F90 (TOE equipment list UI, 0x0073B6xx loop "
                           "adds 0x24 per row and stops at 0x00AF173F)",
        },
        "target": {
            "base_va": "0x00ADA824",
            "stride_bytes": 0x24,
            "id_1_name": "demo charge",
            "id_3_name": "ied detonator",
        },
        "conclusion": (
            "the catalogue id space is title-local and does not describe the "
            "38-row Attachment table; ids above 20 have no catalogue row at all, "
            "while real D38 rows reference 32..37"),
    },
}

SUPPORT_EVIDENCE = {
    "offset": D38_SUPPORT_OFFSET,
    "emitter": "FUN_006BD100 0x006BD2D2 (kind=2 pair, zero id not emitted)",
    "consumers": ["FUN_0070B5E0 kind 2", "FUN_006DD9D0 kind 2"],
    "owner": ("convert_cmbs_support_crosswalk.py (native-equal row or the "
              "private class-3 profile the same run converted)"),
    "rule": (
        "a nonzero Support id is preserved here as a typed request with no host "
        "id; this module does not translate it and does not claim a same-number "
        "map. The identity owner resolves it either to a consumer-equal native "
        "row (support_map) or to 0x4D000000|source_profile_id once "
        "produce_cmbs_mortar_profiles.py converted the row, and "
        "MortarProfileUnion::BindD38PrivatePayload rewrites that tag to the "
        "union row the load assigned"),
}


# ---------------------------------------------------------------------------
# Readers
# ---------------------------------------------------------------------------
def read_attachment_weight_table(pe: MiniPE, base_va: int,
                                 rows: int = ATTACHMENT_TABLE_ROWS
                                 ) -> Dict[str, Any]:
    """Reads the [u32 id][f32 weight] Attachment table with strict bounds."""
    size = rows * ATTACHMENT_TABLE_STRIDE
    raw = pe.read_bytes_at_va(base_va, size)
    if len(raw) != size:
        raise ValueError(
            f"Attachment table at 0x{base_va:08X} read {len(raw)} bytes, "
            f"expected {size}")
    entries = []
    for index in range(rows):
        offset = index * ATTACHMENT_TABLE_STRIDE
        row_id, weight = struct.unpack_from("<If", raw, offset)
        entries.append({
            "row_index": index,
            "id": row_id,
            "weight_f32": weight,
            "raw_hex": raw[offset:offset + ATTACHMENT_TABLE_STRIDE].hex(),
        })
    return {
        "base_va": f"0x{base_va:08X}",
        "rows": rows,
        "stride_bytes": ATTACHMENT_TABLE_STRIDE,
        "raw_hex": raw.hex(),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "entries": entries,
    }


def compare_attachment_tables(source: Dict[str, Any],
                              target: Dict[str, Any]) -> Dict[str, Any]:
    """Compares the two 38-row tables; identity needs the whole table equal."""
    source_rows = {row["id"]: row for row in source["entries"]}
    target_rows = {row["id"]: row for row in target["entries"]}
    differing = [
        {"id": row_id,
         "source_raw_hex": source_rows[row_id]["raw_hex"],
         "target_raw_hex": (target_rows.get(row_id) or {}).get("raw_hex")}
        for row_id in sorted(source_rows)
        if row_id not in target_rows
        or source_rows[row_id]["raw_hex"] != target_rows[row_id]["raw_hex"]]
    return {
        "source_base_va": source["base_va"],
        "target_base_va": target["base_va"],
        "source_sha256": source["sha256"],
        "target_sha256": target["sha256"],
        "row_count_source": source["rows"],
        "row_count_target": target["rows"],
        "identical": source["raw_hex"] == target["raw_hex"],
        "differing_row_count": len(differing),
        "differing_rows": differing,
        "rule": (
            "identical tables make the id an index into the same rows in both "
            "titles; a single differing row leaves every id unmapped because a "
            "row mismatch would silently shift the weight/class the host reads"),
    }


def _load_crosswalk(document: Any) -> Dict[str, Any]:
    if not isinstance(document, dict):
        raise ValueError("grenade crosswalk document must be an object")
    if document.get("schema") != GRENADE_CROSSWALK_SCHEMA:
        raise ValueError(
            f"grenade crosswalk schema is {document.get('schema')!r}, expected "
            f"{GRENADE_CROSSWALK_SCHEMA!r}")
    return document


def _crosswalk_entry_index(document: Dict[str, Any]) -> Dict[int, Dict[str, Any]]:
    index: Dict[int, Dict[str, Any]] = {}
    for entry in document.get("entries") or []:
        if not isinstance(entry, dict):
            raise ValueError("grenade crosswalk entries must be objects")
        source_id = entry.get("source_id")
        if type(source_id) is not int:
            raise ValueError("grenade crosswalk entry has no integer source_id")
        index[source_id] = entry
    return index


# ---------------------------------------------------------------------------
# Request builders
# ---------------------------------------------------------------------------
def _grenade_binding(entry: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Returns the typed grenade binding for one source row, or a refusal."""
    if entry is None:
        return {"status": "unmapped",
                "reason": "the grenade crosswalk carries no entry for this row id"}
    status = entry.get("mapping_status")
    host_id = entry.get("host_id")
    if status == "mapped" and type(host_id) is int:
        if entry.get("record_match_status") != "exact_unique":
            return {"status": "unmapped",
                    "reason": ("the crosswalk entry is mapped but not "
                               "exact_unique; a non-unique row match is not a "
                               "binding"),
                    "crosswalk_status": status,
                    "record_match_status": entry.get("record_match_status")}
        return {
            "status": "mapped",
            "mapping_kind": "exact_unique_grenade_row",
            "source_row_id": entry.get("source_id"),
            "source_name": entry.get("source_name"),
            "source_class_id": entry.get("source_class_id"),
            "target_row_id": host_id,
            "target_candidate_ids": entry.get("host_candidate_ids"),
            "name_comparison": entry.get("name_comparison"),
            "class_dependency": entry.get("class_dependency"),
            "evidence": entry.get("evidence"),
            "basis": (
                "db/derived/equipment/cmbs_to_cmsf2_grenade_crosswalk.json "
                "compares the full 0x2C row bytes except the row ordinal and the "
                "title-local name index; only exact_unique rows are accepted"),
        }
    return {
        "status": "unmapped",
        "reason": (f"crosswalk mapping_status={status!r} does not provide a host "
                   "grenade row; the raw source row id is preserved"),
        "crosswalk_status": status,
        "host_candidate_ids": entry.get("host_candidate_ids"),
        "record_match_status": entry.get("record_match_status"),
        "comparison": entry.get("comparison"),
    }


def _attachment_binding(source_id: int, comparison: Dict[str, Any],
                        source_table: Dict[str, Any]) -> Dict[str, Any]:
    source_rows = {row["id"]: row for row in source_table["entries"]}
    if not comparison["identical"]:
        return {
            "status": "unmapped",
            "reason": ("the source and target Attachment tables are not "
                       "identical; the id cannot be reused"),
            "table_comparison": {
                "source_sha256": comparison["source_sha256"],
                "target_sha256": comparison["target_sha256"],
                "differing_row_count": comparison["differing_row_count"],
            },
        }
    row = source_rows.get(source_id)
    if row is None:
        return {
            "status": "unmapped",
            "reason": (f"Attachment id {source_id} is not a row of the compared "
                       "table"),
        }
    return {
        "status": "mapped",
        "mapping_kind": "shared_attachment_weight_table_identity",
        "source_id": source_id,
        "target_id": source_id,
        "weight_f32": row["weight_f32"],
        "row_raw_hex": row["raw_hex"],
        "source_table_base_va": source_table["base_va"],
        "target_table_base_va": comparison["target_base_va"],
        "table_sha256": comparison["source_sha256"],
        "basis": ATTACHMENT_EVIDENCE["identity_rule"],
    }


def build_typed_d38_dependencies(
        source_pe: MiniPE,
        owners: Sequence[Dict[str, Any]],
        rows_by_owner: Dict[Tuple[int, int], Dict[str, Any]],
        crosswalk: Optional[Dict[str, Any]],
        target_pe: Optional[MiniPE],
        attachment_comparison: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Builds the typed Grenade/Attachment/Support requests for the owners.

    ``owners`` are the reachable (template_id, d38_id) owners;
    ``rows_by_owner`` maps ``(template_id, d38_id)`` to the decoded D38 payload
    fields produced by ``source_primary_weapon_requests._d38_row_fields``.  A
    missing owner row is a contract violation, not an empty request.
    """
    if crosswalk is not None:
        crosswalk_index = _crosswalk_entry_index(_load_crosswalk(crosswalk))
    else:
        crosswalk_index = {}
    if attachment_comparison is None:
        if target_pe is None:
            raise ValueError(
                "typed D38 dependencies need either a target PE (for the "
                "Attachment table comparison) or a precomputed comparison")
        attachment_comparison = compare_attachment_tables(
            read_attachment_weight_table(source_pe, SOURCE_ATTACHMENT_TABLE_VA),
            read_attachment_weight_table(target_pe, TARGET_ATTACHMENT_TABLE_VA))
    source_table = read_attachment_weight_table(
        source_pe, SOURCE_ATTACHMENT_TABLE_VA)

    grenade_requests: List[Dict[str, Any]] = []
    attachment_requests: List[Dict[str, Any]] = []
    support_requests: List[Dict[str, Any]] = []
    unresolved: List[Dict[str, Any]] = []
    grenade_bindings: Dict[int, Dict[str, Any]] = {}
    attachment_bindings: Dict[int, Dict[str, Any]] = {}
    seen_grenade: Dict[Tuple[int, int, int], Dict[str, Any]] = {}
    seen_attachment: Dict[Tuple[int, int, int], Dict[str, Any]] = {}

    for owner in owners:
        template_id = owner["template_id"]
        d38_id = owner["d38_id"]
        row = rows_by_owner.get((template_id, d38_id))
        if row is None:
            raise ValueError(
                f"no decoded D38 payload for template {template_id} d38 {d38_id}")
        for slot, grenade in enumerate(row.get("grenade_slots") or []):
            source_row = grenade.get("row_index")
            count = grenade.get("nominal_count_i16")
            if type(source_row) is not int or type(count) is not int:
                raise ValueError(
                    f"template {template_id} d38 {d38_id} grenade slot {slot} "
                    "is not typed")
            if count < 1:
                # count-first rule: below 1 the native loop breaks before the
                # row id is read, so this slot is inactive, not a row-0 request.
                continue
            key = (template_id, d38_id, slot)
            request = {
                "request_type": "d38_grenade_row",
                "request_id": f"template{template_id}/d38/{d38_id}/grenade_slot{slot}",
                "owner": {"template_id": template_id, "d38_id": d38_id},
                "slot_index": slot,
                "field": {
                    "row_index_offset": grenade.get("row_index_offset"),
                    "count_offset": grenade.get("count_offset"),
                    "count_width": 2,
                    "count_encoding": "i16",
                },
                "source_grenade_row_id": source_row,
                "source_nominal_count_i16": count,
                "native_guard": GRENADE_COUNT_SCALE_EVIDENCE["rule"],
                "native_scale": {
                    "array": GRENADE_COUNT_SCALE_EVIDENCE["scale_array"],
                    "status": GRENADE_COUNT_SCALE_EVIDENCE["scale_status"],
                },
                "runtime_ready": False,
            }
            if source_row == 0:
                request["binding"] = {
                    "status": "unmapped",
                    "reason": ("row 0 is the Grenade-table sentinel; a positive "
                               "count keeps it as a reference to that sentinel "
                               "row and it is never mapped to a real grenade"),
                }
                unresolved.append({
                    "kind": "d38_grenade_row",
                    "template_id": template_id,
                    "d38_id": d38_id,
                    "slot_index": slot,
                    "source_row_id": 0,
                    "reason": request["binding"]["reason"],
                })
            else:
                binding = _grenade_binding(crosswalk_index.get(source_row))
                request["binding"] = binding
                if binding["status"] == "mapped":
                    grenade_bindings[source_row] = binding
                else:
                    unresolved.append({
                        "kind": "d38_grenade_row",
                        "template_id": template_id,
                        "d38_id": d38_id,
                        "slot_index": slot,
                        "source_row_id": source_row,
                        "reason": binding["reason"],
                    })
            seen_grenade.setdefault(key, request)
            grenade_requests.append(request)

        for slot, offset in enumerate(D38_EQUIPMENT_SLOTS):
            values = row.get("equipment_ids") or []
            if slot >= len(values):
                raise ValueError(
                    f"template {template_id} d38 {d38_id} equipment slot {slot} "
                    "is missing")
            source_id = values[slot]
            if type(source_id) is not int:
                raise ValueError(
                    f"template {template_id} d38 {d38_id} equipment slot {slot} "
                    "is not typed")
            if source_id == 0:
                # zero stop: this and the following slot are never read
                break
            request = {
                "request_type": "d38_attachment_id",
                "request_id": f"template{template_id}/d38/{d38_id}/attachment_slot{slot}",
                "owner": {"template_id": template_id, "d38_id": d38_id},
                "slot_index": slot,
                "field": {"offset": offset, "width": 4, "encoding": "u32"},
                "source_attachment_id": source_id,
                "identity_domain": (
                    "CMBS Attachment id (index into the 38-row "
                    "[u32 id][f32 weight] table at "
                    f"0x{SOURCE_ATTACHMENT_TABLE_VA:08X})"),
                "native_semantics": (
                    "FUN_006BD100 pushes the two dwords into the optional "
                    "fourth-argument vector with a zero stop; FUN_006AA820 "
                    "builds one Attachment object per id with the id at object "
                    "+0x18"),
                "runtime_ready": False,
            }
            binding = _attachment_binding(source_id, attachment_comparison,
                                          source_table)
            request["binding"] = binding
            if binding["status"] == "mapped":
                attachment_bindings[source_id] = binding
            else:
                unresolved.append({
                    "kind": "d38_attachment_id",
                    "template_id": template_id,
                    "d38_id": d38_id,
                    "slot_index": slot,
                    "source_id": source_id,
                    "reason": binding["reason"],
                })
            seen_attachment.setdefault((template_id, d38_id, slot), request)
            attachment_requests.append(request)

        support_id = row.get("support_id")
        if type(support_id) is not int:
            raise ValueError(
                f"template {template_id} d38 {d38_id} support id is not typed")
        if support_id != 0:
            support_requests.append({
                "request_type": "d38_support_index",
                "request_id": f"template{template_id}/d38/{d38_id}/support",
                "owner": {"template_id": template_id, "d38_id": d38_id},
                "slot_index": 0,
                "field": {"offset": D38_SUPPORT_OFFSET, "width": 4,
                          "encoding": "u32"},
                "source_support_id": support_id,
                "identity_domain": "CMBS Support table index",
                "binding": {
                    "status": "unmapped",
                    "reason": SUPPORT_EVIDENCE["rule"],
                },
                "runtime_ready": False,
            })
            unresolved.append({
                "kind": "d38_support_index",
                "template_id": template_id,
                "d38_id": d38_id,
                "source_id": support_id,
                "reason": SUPPORT_EVIDENCE["rule"],
            })

    grenade_source_rows = sorted(grenade_bindings)
    grenade_target_rows = sorted({
        binding["target_row_id"] for binding in grenade_bindings.values()})
    attachment_rows = sorted(attachment_bindings)
    summary = {
        "owner_count": len(owners),
        "grenade_request_count": len(grenade_requests),
        "grenade_mapped_request_count": sum(
            1 for request in grenade_requests
            if request["binding"]["status"] == "mapped"),
        "grenade_unmapped_request_count": sum(
            1 for request in grenade_requests
            if request["binding"]["status"] != "mapped"),
        "distinct_grenade_source_rows": sorted({
            request["source_grenade_row_id"] for request in grenade_requests}),
        "distinct_grenade_target_rows": grenade_target_rows,
        "attachment_request_count": len(attachment_requests),
        "attachment_mapped_request_count": sum(
            1 for request in attachment_requests
            if request["binding"]["status"] == "mapped"),
        "attachment_unmapped_request_count": sum(
            1 for request in attachment_requests
            if request["binding"]["status"] != "mapped"),
        "distinct_attachment_source_ids": sorted({
            request["source_attachment_id"] for request in attachment_requests}),
        "distinct_attachment_target_ids": attachment_rows,
        "support_request_count": len(support_requests),
        "attachment_table_identical": bool(
            attachment_comparison.get("identical")),
        "unresolved_count": len(unresolved),
        "runtime_ready": False,
    }
    return {
        "schema": SCHEMA,
        "source_title": SOURCE_TITLE,
        "target_title": TARGET_TITLE,
        "extractor": EXTRACTOR,
        "evidence": {
            "grenade": GRENADE_COUNT_SCALE_EVIDENCE,
            "attachment": ATTACHMENT_EVIDENCE,
            "attachment_table_comparison": attachment_comparison,
            "support": SUPPORT_EVIDENCE,
        },
        "grenade_requests": grenade_requests,
        "attachment_requests": attachment_requests,
        "support_requests": support_requests,
        "grenade_bindings": {str(key): grenade_bindings[key]
                             for key in grenade_source_rows},
        "attachment_bindings": {str(key): attachment_bindings[key]
                                for key in attachment_rows},
        "unresolved": unresolved,
        "summary": summary,
    }


def field_mappings_document(document: Dict[str, Any]) -> Dict[str, Any]:
    """Projects the typed document onto the allocator's field-mapping schema.

    The allocator (:mod:`allocate_private_d40_crew_rows`) already consumes
    ``aio.cmx2.personnel-field-mappings.v1`` with ``kind == "d38_equipment_id"``
    entries and writes the target dword only for ``status == "mapped"`` rows.
    This projection keeps that interface untouched and adds the evidence the
    allocator's report needs.  Grenade rows are deliberately NOT projected here:
    the allocator already consumes them through its own ``--grenade-crosswalk``
    argument, and its schema rejects any other ``kind``.
    """
    if not isinstance(document, dict):
        raise ValueError("typed D38 document must be an object")
    entries: List[Dict[str, Any]] = []
    for key, binding in (document.get("attachment_bindings") or {}).items():
        source_id = binding.get("source_id")
        target_id = binding.get("target_id")
        if type(source_id) is not int or type(target_id) is not int:
            continue
        entries.append({
            "kind": "d38_equipment_id",
            "source_id": source_id,
            "target_id": target_id,
            "status": "mapped",
            "mapping_kind": binding.get("mapping_kind"),
            "source_identity_domain": (
                "CMBS Attachment id (38-row [u32 id][f32 weight] table)"),
            "target_identity_domain": (
                "CMSF2 Attachment id (byte-identical 38-row table)"),
            "source_consumer": "FUN_006BD100 0x006BD143/0x006BD150; FUN_006AA820 0x006AAAF3",
            "target_consumer": "FUN_006B5000 0x006B5043; FUN_006A2C10 0x006A2EE3",
            "table_sha256": binding.get("table_sha256"),
            "weight_f32": binding.get("weight_f32"),
            "row_raw_hex": binding.get("row_raw_hex"),
        })
    return {
        "schema": FIELD_MAPPINGS_SCHEMA,
        "source_title": SOURCE_TITLE,
        "target_title": TARGET_TITLE,
        "producer": EXTRACTOR,
        "entries": entries,
        "note": (
            "only evidenced bindings are emitted; an unknown nonzero id stays "
            "out of this document so the allocator preserves the source bytes "
            "and reports it as unresolved"),
    }


def bindings_document(document: Dict[str, Any]) -> Dict[str, Any]:
    """The integrator-facing document: requirements + bindings + evidence."""
    if not isinstance(document, dict):
        raise ValueError("typed D38 document must be an object")
    return {
        "schema": BINDINGS_SCHEMA,
        "source_title": SOURCE_TITLE,
        "target_title": TARGET_TITLE,
        "producer": EXTRACTOR,
        "requirements": {
            "grenade": document.get("grenade_requests") or [],
            "attachment": document.get("attachment_requests") or [],
            "support": document.get("support_requests") or [],
        },
        "bindings": {
            "grenade": document.get("grenade_bindings") or {},
            "attachment": document.get("attachment_bindings") or {},
        },
        "field_mappings": field_mappings_document(document),
        "evidence": document.get("evidence"),
        "unresolved": document.get("unresolved") or [],
        "summary": document.get("summary") or {},
    }


def load_json(path: Path) -> Any:
    with open(path, "r", encoding="utf-8-sig") as stream:
        return json.load(stream)
