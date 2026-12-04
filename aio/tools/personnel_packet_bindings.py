#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build generic per-slot personnel Ammo packet bindings from source evidence.

This module owns the general packet-request resolution step of the personnel
chain: from the canonical source-fields export's
``personnel_weapon_definition_38/40`` ``ammo_packet_requests`` consumer views,
through the unchanged native ``FUN_005C50F0`` replacement resolver
(:func:`ammo_context.resolve_source_request`, source domain only), to one
host Ammo binding per active ``(source_template, d40 row, request slot,
packet id, base count)`` request whose terminal source row has a converted
host row in the emitted Ammo crosswalk.

The rule is deliberately general and evidence-scoped, not a per-unit
approval list:

* Each binding is keyed by its exact request context
  ``(source_template_id, source_d40_id, request_slot, source_packet_id,
  base_count)`` — the same scoping the wave55 typed bindings use — so no id
  becomes a title-wide alias.
* The source terminal id comes only from the unchanged native replacement
  helper semantics. A request whose resolution is ``CONTEXT_REQUIRED``,
  out of range, or non-terminating is reported as blocked with the native
  reason; no context value is guessed and no branch is selected.
* The host Ammo id comes only from the emitted Ammo crosswalk record of the
  terminal id with status ``native_row_reused`` or ``shadow_row_assigned``.
  ``blocked`` crosswalk records (model-selector and class38 gaps) stay
  blocked here with the crosswalk's own reasons; the terminal id itself is
  still reported so the blocking cause stays visible.
* A terminal id absent from the crosswalk closure is ``NOT_IN_AMMO_CLOSURE``
  with the closure provenance as the reason — the crosswalk producer's
  inventory (``--def-entries`` / stage2) simply did not cover that id, which
  is an input-refresh condition, not a per-id approval.

Everything is a projection: no Ammo row, profile or personnel record is
created, and no ``runtime_ready`` is ever set.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ammo_context import resolve_source_request  # noqa: E402
from export_ammo_records import load_table  # noqa: E402

SCHEMA = "aio.personnel-packet-bindings.v1"
SOURCE_FIELDS_SCHEMA = "cmx2-aio-source-fields/v1"
CROSSWALK_SCHEMA = "aio.ammo-crosswalk.v1"

BINDING_STATUSES = {
    "HOST_RESOLVED",           # terminal id has a converted host Ammo row
    "AMMO_CROSSWALK_BLOCKED",  # terminal id reached the crosswalk and was blocked there
    "NOT_IN_AMMO_CLOSURE",     # terminal id absent from the crosswalk closure inventory
    "NATIVE_CONTEXT_REQUIRED",  # FUN_005C50F0 needs caller context values
    "NATIVE_OUT_OF_RANGE",     # terminal id outside the helper's iteration domain
    "NATIVE_NONTERMINATING",   # replacement loop revisits a source id
    "SOURCE_ROW_MISSING",      # no captured 0x6C source Ammo row for the id
}
HOST_RESOLVED_CROSSWALK_STATUSES = ("native_row_reused", "shadow_row_assigned")

# D38 (weapon-set) consumer window: 0x38 bytes at the title-local base
# (source 0x00B66CB4 / host 0x00B272C4).  The two native consumers read four
# (Ammo id, count) pairs:
#   * count-first loader FUN_006AA820 / FUN_006A2C10 reads the pairs at
#     +0x08/+0x10 and stops when the signed count is below 1 (at most two);
#   * the resolver helper FUN_006AB080 / FUN_006A3470 reads the pair array at
#     +0x18/+0x20, and the inventory consumer FUN_006BD420 stops on packet id 0.
# The parser export only records the +0x18-and-later view, so the loader pairs
# are enumerated from the exact row bytes here; a pair the consumers never
# reached is never promoted to a binding.
D38_WINDOW_BYTES = 0x38
# Only +0x18/+0x20 are proven D38 Ammo pairs: FUN_006BD420 reads up to two
# packet-id-first pairs at 0x00B66CCC (+0x18) and breaks on a zero id; the same
# pair range is passed to the Ammo replacement helper at 0x006BD66C.  The
# +0x00..+0x17 prefix is a different field group (selector `+0x00` is passed to
# FUN_005BCB40; +0x04/+0x08/+0x0C/+0x10/+0x14 have no proven Ammo consumer) and
# must never be enumerated as Ammo requests.  +0x30 is the separate Support id.
D38_PAIR_OFFSETS = (0x18, 0x20)


def _load_json(path: Path, label: str) -> Any:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise ValueError(f"{label} is unreadable: {exc}") from exc
    return value


def _d38_pair_requests(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Enumerate the two proven D38 Ammo pair slots from the exact 0x38 window.

    ``request_slot`` is the pair ordinal in ``D38_PAIR_OFFSETS`` order
    (+0x18 then +0x20).  FUN_006BD420 reads the pair id first and breaks on a
    zero id, so a zero-id pair terminates the request list.  The captured count
    stays the signed i32 the native loader multiplies; nothing in the
    ``+0x00..+0x17`` prefix is treated as an Ammo pair.
    """
    raw_hex = record.get("raw_bytes")
    if not isinstance(raw_hex, str):
        raise ValueError(
            f"personnel_weapon_definition_38[{record.get('source_index')}] has no raw_bytes")
    raw = bytes.fromhex(raw_hex)
    if len(raw) != D38_WINDOW_BYTES:
        raise ValueError(
            f"personnel_weapon_definition_38[{record.get('source_index')}] window is "
            f"{len(raw):#x} bytes, the consumer window is 0x{D38_WINDOW_BYTES:X}")
    requests: List[Dict[str, Any]] = []
    for offset in D38_PAIR_OFFSETS:
        packet_id, count = struct.unpack_from("<Ii", raw, offset)
        if packet_id == 0:
            break
        requests.append({
            "consumer_rule": "packet_id_zero_inventory",
            "packet_id_offset_bytes": offset,
            "count_offset_bytes": offset + 4,
            "packet_id": packet_id,
            "count": count,
        })
    for request in requests:
        request["request_slot"] = D38_PAIR_OFFSETS.index(
            request["packet_id_offset_bytes"])
        request["request_slot_basis"] = "D38 pair ordinal by row offset"
    return requests


def _active_requests(source_fields: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Flatten the parser's per-owner consumer views into one request list.

    Every entry is one active request already validated by the parser: both
    consumer rules (count-first loader and id-first inventory) report the
    same active pairs, so a (owner, slot, packet, count) request may appear
    twice; the deduplication key below collapses that double view and keeps
    the per-rule evidence.
    """
    records = source_fields.get("records")
    if not isinstance(records, list):
        raise ValueError("source-fields document carries no records list")
    requests: List[Dict[str, Any]] = []
    seen: Dict[Tuple[str, int, int, int, int], Dict[str, Any]] = {}
    seen_offsets: Dict[Tuple[str, int, int], Dict[str, Any]] = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        owner_entity_type = record.get("entity_type")
        if owner_entity_type not in ("personnel_weapon_definition_38",
                                     "personnel_weapon_definition_40"):
            continue
        owner_index = record.get("source_index")
        if type(owner_index) is not int or owner_index < 0:
            raise ValueError(
                f"{owner_entity_type} record has no integer source_index")
        views = ((record.get("source_references") or {})
                 .get("ammo_packet_requests") or {}).get("consumers") or {}
        for rule, view in views.items():
            for entry in view.get("entries") or []:
                packet_id = entry.get("packet_id")
                count = entry.get("count")
                slot = entry.get("slot_index")
                if any(type(x) is not int for x in (packet_id, count, slot)):
                    raise ValueError(
                        f"{owner_entity_type}[{owner_index}] {rule} entry lacks "
                        "integer packet_id/count/slot")
                key = (owner_entity_type, owner_index, slot, packet_id, count)
                offset = entry.get("packet_id_offset")
                if (owner_entity_type == "personnel_weapon_definition_38"
                        and offset in D38_PAIR_OFFSETS):
                    slot = D38_PAIR_OFFSETS.index(offset)
                    key = (owner_entity_type, owner_index, slot, packet_id, count)
                existing = seen.get(key)
                if existing is not None:
                    existing["consumer_rules"] = sorted(
                        set(existing["consumer_rules"]) | {rule})
                    continue
                item = {
                    "owner_entity_type": owner_entity_type,
                    "owner_source_index": owner_index,
                    "request_slot": slot,
                    "request_slot_basis": (
                        "D38 pair ordinal by row offset"
                        if owner_entity_type == "personnel_weapon_definition_38"
                        and offset in D38_PAIR_OFFSETS else "parser slot_index"),
                    "packet_id_offset_bytes": offset,
                    "count_offset_bytes": entry.get("count_offset"),
                    "packet_id": packet_id,
                    "count": count,
                    "consumer_rules": [rule],
                    "parser_identity": entry.get("source_identity"),
                    "parser_edge_index": entry.get("dependency_edge_index"),
                    "parser_resolution": entry.get("resolution"),
                    "parser_final_source_ammo_id": entry.get(
                        "final_source_ammo_id"),
                }
                seen[key] = item
                if type(offset) is int:
                    seen_offsets[(owner_entity_type, owner_index, offset)] = item
                requests.append(item)
        if owner_entity_type == "personnel_weapon_definition_38":
            for pair in _d38_pair_requests(record):
                offset = pair["packet_id_offset_bytes"]
                existing = seen_offsets.get(
                    (owner_entity_type, owner_index, offset))
                if existing is not None:
                    existing["consumer_rules"] = sorted(
                        set(existing["consumer_rules"]) | {pair["consumer_rule"]})
                    continue
                key = (owner_entity_type, owner_index, pair["request_slot"],
                       pair["packet_id"], pair["count"])
                item = {
                    "owner_entity_type": owner_entity_type,
                    "owner_source_index": owner_index,
                    "request_slot": pair["request_slot"],
                    "request_slot_basis": pair["request_slot_basis"],
                    "packet_id_offset_bytes": offset,
                    "count_offset_bytes": pair["count_offset_bytes"],
                    "packet_id": pair["packet_id"],
                    "count": pair["count"],
                    "consumer_rules": [pair["consumer_rule"]],
                    "parser_identity": {
                        "identity_domain": "CMBS.Ammo row index",
                        "identity_status": "DERIVED_FROM_EXACT_D38_ROW_PAIR",
                        "basis": (
                            "the pair bytes of the exact 0x38 consumer window are "
                            "read with the native count-first/inventory rules; the "
                            "id is the CMBS Ammo row index the replacement helper "
                            "receives"),
                    },
                    "parser_edge_index": None,
                    "parser_resolution": "derived_from_exact_row_pair",
                    "parser_final_source_ammo_id": None,
                }
                seen[key] = item
                seen_offsets[(owner_entity_type, owner_index, offset)] = item
                requests.append(item)
    return requests


def _template_requests(
    source_fields: Dict[str, Any],
) -> Dict[Tuple[str, int], List[int]]:
    """Attach owning templates to each owner-window request from source fields.

    Ownership comes from the canonical ``personnel_soldier_template`` records'
    own ``+0x0C``/``+0x10`` weapon-definition indices — not from the
    formation-reachable infantry catalog, whose 307 captured slices exclude
    the crew-view-reachable templates (e.g. rows 21/154/396 own D40 171).
    The ownership is many-to-many: the binding stays keyed by the window, and
    the template list is provenance, so one shared window cannot fragment
    into per-template identities.
    """
    owners: Dict[Tuple[str, int], List[int]] = {}
    records = source_fields.get("records")
    if not isinstance(records, list):
        raise ValueError("source-fields document carries no records list")
    for record in records:
        if not isinstance(record, dict):
            continue
        if record.get("entity_type") != "personnel_soldier_template":
            continue
        template_id = record.get("source_index")
        raw_hex = record.get("raw_bytes")
        if type(template_id) is not int or not isinstance(raw_hex, str):
            raise ValueError("personnel_soldier_template record is malformed")
        raw = bytes.fromhex(raw_hex)
        if len(raw) < 0x14:
            raise ValueError(
                f"personnel_soldier_template[{template_id}] raw window is "
                f"{len(raw):#x} bytes; the reader payload is 0x14 bytes")
        d38_id, d40_id = struct.unpack_from("<II", raw, 0x0C)
        owners.setdefault(("personnel_weapon_definition_38", d38_id),
                          []).append(template_id)
        owners.setdefault(("personnel_weapon_definition_40", d40_id),
                          []).append(template_id)
    return owners


def build_packet_bindings(
    source_fields_path: Optional[Path],
    ammo_capture_path: Path,
    crosswalk_path: Path,
    *,
    source_fields_document: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Resolve every active personnel packet request to its host Ammo binding.

    ``source_fields_document`` accepts an already-parsed canonical export so a
    caller that also runs the private-row allocator loads the 117MB artifact
    exactly once; the path form stays for the standalone CLI.
    """
    if source_fields_document is None:
        if source_fields_path is None:
            raise ValueError("source_fields path or document is required")
        source_fields = _load_json(source_fields_path, "source-fields document")
    else:
        source_fields = source_fields_document
    if source_fields.get("schema") != SOURCE_FIELDS_SCHEMA:
        raise ValueError(
            f"source fields schema must be {SOURCE_FIELDS_SCHEMA!r}, got "
            f"{source_fields.get('schema')!r}")
    crosswalk = _load_json(crosswalk_path, "ammo crosswalk")
    if crosswalk.get("schema") != CROSSWALK_SCHEMA:
        raise ValueError(
            f"ammo crosswalk schema must be {CROSSWALK_SCHEMA!r}, got "
            f"{crosswalk.get('schema')!r}")
    ammo_rows = load_table(Path(ammo_capture_path), "CMBS")

    crosswalk_records = {
        record["source_id"]: record
        for record in crosswalk.get("records", [])
        if isinstance(record, dict) and type(record.get("source_id")) is int
    }
    closure_ids = set(crosswalk.get("closure", {}).get("ids") or [])

    template_owners = _template_requests(source_fields)

    bindings: List[Dict[str, Any]] = []
    status_counts: Dict[str, int] = {}
    distinct_ids: set = set()
    distinct_blocked_ids: set = set()
    for request in _active_requests(source_fields):
        packet_id = request["packet_id"]
        distinct_ids.add(packet_id)
        binding: Dict[str, Any] = {
            "source_template_ids": sorted(template_owners.get(
                (request["owner_entity_type"],
                 request["owner_source_index"]), [])),
            "owner_entity_type": request["owner_entity_type"],
            "owner_source_index": request["owner_source_index"],
            "request_slot": request["request_slot"],
            "packet_id_offset_bytes": request["packet_id_offset_bytes"],
            "count_offset_bytes": request["count_offset_bytes"],
            "source_packet_id": packet_id,
            "base_count": request["count"],
            "consumer_rules": sorted(request["consumer_rules"]),
            "parser_identity": request["parser_identity"],
            "parser_resolution": request["parser_resolution"],
            "parser_final_source_ammo_id": request["parser_final_source_ammo_id"],
            "identity_domain": "CMBS.Ammo row index",
            "host_ammo_id": None,
            "terminal_source_ammo_id": None,
        }
        key = (request["owner_entity_type"], request["owner_source_index"],
               request["request_slot"], packet_id, request["count"])
        binding["binding_key"] = {
            "source_template_id": binding["source_template_ids"][0]
            if len(binding["source_template_ids"]) == 1 else None,
            "source_d40_id": (request["owner_source_index"]
                              if request["owner_entity_type"]
                              == "personnel_weapon_definition_40" else None),
            "source_d38_id": (request["owner_source_index"]
                              if request["owner_entity_type"]
                              == "personnel_weapon_definition_38" else None),
            "request_slot": request["request_slot"],
            "request_slot_basis": request.get("request_slot_basis"),
            "pair_offset_bytes": request["packet_id_offset_bytes"],
            "source_packet_id": packet_id,
            "base_count": request["count"],
            "request_identity_key": list(key),
        }
        try:
            resolution = resolve_source_request(ammo_rows, packet_id)
        except ValueError as exc:
            binding.update(status="SOURCE_ROW_MISSING", reason=str(exc))
        else:
            binding["replacement_path"] = resolution.get("replacement_path")
            status = resolution.get("status")
            if status == "SOURCE_RESOLVED":
                terminal = resolution["final_source_ammo_id"]
                binding["terminal_source_ammo_id"] = terminal
                crosswalk_record = crosswalk_records.get(terminal)
                if terminal not in closure_ids or crosswalk_record is None:
                    binding.update(
                        status="NOT_IN_AMMO_CLOSURE",
                        reason=(
                            f"terminal source Ammo {terminal} is absent from the "
                            "emitted crosswalk closure inventory; refresh the "
                            "crosswalk producer's request inventory (--def-entries "
                            "/ stage2) so this id is classified"),
                        closure_provenance=sorted(
                            crosswalk.get("closure", {}).get("provenance", {})
                            .keys()),
                    )
                else:
                    crosswalk_status = crosswalk_record.get("status")
                    binding["crosswalk_status"] = crosswalk_status
                    binding["crosswalk_host_ammo_id"] = (
                        crosswalk_record.get("host_ammo_id"))
                    if crosswalk_status in HOST_RESOLVED_CROSSWALK_STATUSES and (
                            type(crosswalk_record.get("host_ammo_id")) is int):
                        binding.update(
                            status="HOST_RESOLVED",
                            host_ammo_id=crosswalk_record["host_ammo_id"],
                            crosswalk_emitted_private_row=(
                                crosswalk_record.get("emitted_private_row")),
                            reason=None,
                        )
                    else:
                        distinct_blocked_ids.add(terminal)
                        binding.update(
                            status="AMMO_CROSSWALK_BLOCKED",
                            reason=(
                                f"terminal source Ammo {terminal} reached the "
                                "crosswalk and was blocked there; the blocking "
                                "cause stays with the crosswalk record"),
                            crosswalk_reasons=crosswalk_record.get("reasons"),
                            crosswalk_details_reasons=(
                                (crosswalk_record.get("details") or {})
                                if crosswalk_status == "blocked" else None),
                        )
            elif status == "CONTEXT_REQUIRED":
                binding.update(
                    status="NATIVE_CONTEXT_REQUIRED",
                    reason=(
                        "FUN_005C50F0's replacement branch needs caller context "
                        "values that are not statically known; no branch or "
                        "terminal id is selected"),
                    pending_source_ammo_id=resolution.get(
                        "pending_source_ammo_id"),
                    required_context_values=[
                        name for name in ("context_limit_a", "context_limit_b")
                        if resolution.get(name) is None],
                )
            elif status == "NATIVE_OUT_OF_RANGE":
                binding.update(
                    status="NATIVE_OUT_OF_RANGE",
                    reason=(
                        "the replacement helper exits without indexing ids at or "
                        "above 0x23A; no source row is proven for this request"),
                )
            elif status == "NATIVE_NONTERMINATING":
                binding.update(
                    status="NATIVE_NONTERMINATING",
                    reason=(
                        "the captured replacement loop revisits a source id; the "
                        "native path is non-terminating for this input"),
                    repeated_source_ammo_id=resolution.get(
                        "repeated_source_id"),
                )
            else:
                binding.update(status="SOURCE_ROW_MISSING",
                               reason=f"unhandled resolver status {status!r}")
        status_counts[binding["status"]] = status_counts.get(
            binding["status"], 0) + 1
        bindings.append(binding)

    bindings.sort(key=lambda item: (
        item["owner_entity_type"], item["owner_source_index"],
        item["request_slot"], item["source_packet_id"]))
    summary = {
        "request_count": len(bindings),
        "status_counts": status_counts,
        "request_count_by_owner_entity_type": {
            entity_type: sum(1 for item in bindings
                             if item["owner_entity_type"] == entity_type)
            for entity_type in ("personnel_weapon_definition_38",
                                "personnel_weapon_definition_40")},
        "d38_pair_slots_enumerated": sum(
            1 for item in bindings
            if item["owner_entity_type"] == "personnel_weapon_definition_38"
            and item.get("parser_resolution") == "derived_from_exact_row_pair"),
        "distinct_source_packet_ids": sorted(distinct_ids),
        "distinct_blocked_terminal_ids": sorted(distinct_blocked_ids),
        "host_resolved_request_count": status_counts.get("HOST_RESOLVED", 0),
        "runtime_ready": False,
    }
    return {
        "schema": SCHEMA,
        "source_fields_reference": (str(source_fields_path)
                                    if source_fields_path is not None
                                    else "<in-memory source fields document>"),
        "ammo_capture_reference": str(ammo_capture_path),
        "crosswalk_reference": str(crosswalk_path),
        "rule": (
            "per active request: FUN_005C50F0 source resolution (unchanged) -> "
            "terminal id -> emitted crosswalk host row (native_row_reused or "
            "shadow_row_assigned only); every other terminal stays blocked with "
            "its own reason. Bindings are scoped to the exact request context; "
            "no id becomes a title-wide alias"),
        "bindings": bindings,
        "summary": summary,
    }


def loader_view(document: Dict[str, Any]) -> Dict[Tuple[int, int, int], Dict[str, Any]]:
    """Project bindings into the crew converter's (template, d40, slot) key shape.

    Only ``HOST_RESOLVED`` bindings enter the loader view; every other status
    stays visible in the document itself. A shared owner window (one d40 row
    requested by several templates) expands into one loader scope per owning
    template: the crew converter keys its projection per
    ``personnel_soldier_template`` row, and the binding stays the same
    request-scoped evidence. A D38-owner binding has no D40 row key and is not
    loadable by the crew-definition d40 projection, so it is excluded rather
    than silently re-keyed.
    """
    view: Dict[Tuple[int, int, int], Dict[str, Any]] = {}
    for binding in document.get("bindings", []):
        if binding.get("status") != "HOST_RESOLVED":
            continue
        key = binding.get("binding_key") or {}
        template_ids = binding.get("source_template_ids") or []
        if not template_ids:
            raise ValueError(
                f"HOST_RESOLVED binding for {key} names no owning template; "
                "the crew converter keys projections per template")
        for template_id in template_ids:
            scope = (template_id, key.get("source_d40_id"),
                     binding.get("request_slot"))
            if any(part is None for part in scope):
                continue
            existing = view.get(scope)
            if existing is not None and existing["source_packet_id"] != binding["source_packet_id"]:
                raise ValueError(
                    f"two HOST_RESOLVED bindings share scope {scope} with different "
                    f"packet ids ({existing['source_packet_id']} vs "
                    f"{binding['source_packet_id']})")
            view[scope] = {"source_packet_id": binding["source_packet_id"],
                           "target_packet_id": binding["host_ammo_id"],
                           "crosswalk_status": binding.get("crosswalk_status")}
    return view


def d38_loader_view(document: Dict[str, Any]) -> Dict[Tuple[int, int, int], Dict[str, Any]]:
    """Project D38-owner bindings into the (template, d38, pair_slot) key shape.

    The D38 pairs are a separate consumer window from D40: two packet-id-first
    Ammo pairs at +0x18/+0x20 are read by FUN_006BD420, and the window belongs
    to the crew-definition ``+0x10`` weapon-set field.  Only ``HOST_RESOLVED``
    bindings enter this view; the slot is the pair ordinal
    (``D38_PAIR_OFFSETS``), and every binding stays scoped to its owning
    template so one shared D38 row cannot fragment into a title-wide alias.
    """
    view: Dict[Tuple[int, int, int], Dict[str, Any]] = {}
    for binding in document.get("bindings", []):
        if binding.get("status") != "HOST_RESOLVED":
            continue
        if binding.get("owner_entity_type") != "personnel_weapon_definition_38":
            continue
        key = binding.get("binding_key") or {}
        d38_id = key.get("source_d38_id")
        slot = binding.get("request_slot")
        if type(d38_id) is not int or type(slot) is not int:
            continue
        template_ids = binding.get("source_template_ids") or []
        if not template_ids:
            raise ValueError(
                f"HOST_RESOLVED D38 binding for row {d38_id} slot {slot} names no "
                "owning template")
        for template_id in template_ids:
            scope = (template_id, d38_id, slot)
            existing = view.get(scope)
            if existing is not None and (
                    existing["source_packet_id"] != binding["source_packet_id"]
                    or existing["base_count"] != binding.get("base_count")):
                raise ValueError(
                    f"two HOST_RESOLVED D38 bindings share scope {scope} with "
                    "different packet/count pairs")
            view[scope] = {
                "source_packet_id": binding["source_packet_id"],
                "target_packet_id": binding["host_ammo_id"],
                "base_count": binding.get("base_count"),
                "crosswalk_status": binding.get("crosswalk_status"),
                "pair_offset_bytes": key.get("pair_offset_bytes"),
            }
    return view


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-fields", type=Path, required=True,
                        help="the canonical export's source_fields/cmbs_source_fields.json")
    parser.add_argument("--ammo-capture", type=Path, required=True,
                        help="db/derived/equipment/cmbs_ammo_ghidra.json (exact 0x6C source rows)")
    parser.add_argument("--crosswalk", type=Path, required=True,
                        help="the emitted ammo_crosswalk.json (aio.ammo-crosswalk.v1)")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        document = build_packet_bindings(
            args.source_fields, args.ammo_capture, args.crosswalk)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(2, f"refused: {exc}\n")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(document, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8")
    print(json.dumps({"output": str(args.output), **document["summary"]},
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
