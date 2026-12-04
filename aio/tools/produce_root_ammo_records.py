#!/usr/bin/env python3
"""Root-driven CMBS -> CMSF2 Ammo record producer.

The request set is derived from what the declared roots actually name, never from a
fixed Ammo id list:

* every inventory slot of the closure's needed vehicles (materialized ``stage2`` rows),
* every primary-slot source Ammo id of the source primary rows the root reaches: the
  primary request documents' required/resolved rows, the station class-1 descriptor
  payload ordinals and the appearance-condition primary references (all three are
  carriers of primary rows, so their Ammo slots are root demand),
* every D38/D40 packet terminal the root personnel bindings resolve,
* every source Ammo row named by the five ``(Ammo, count)`` pairs of the type_tag 9
  payload rows the root closure's support selectors reach (``--support-demand``
  documents produced from the same run's graph/closure and source executable),
* optional explicit ``--ammo-id`` requests.

Each requested source row is converted with the same domain rules as
``ammo_row_crosswalk`` (descriptor signature, class38 content, model selector view pair,
counter category).  Two domains the base crosswalk leaves blocked are resolved here with
row-level evidence rather than shape or residue guesses:

* duplicate model views: the source selector maps to the candidate whose host Ammo rows
  match the source rows carrying that selector on every byte outside the title-local
  ``+0x00`` id, ``+0x04`` serial, the selector itself and the separately mapped
  ``+0x58`` counter;
* class38 duplicates: content-identical host class rows (they differ only in their own
  ``+0x00`` self index, which no proven consumer reads) resolve to the source index when
  the host carries that index, or to the sole candidate when only one matches.  A source
  index absent from two or more byte-identical candidates stays blocked with its candidate
  list and is never guessed by lowest index (a title-local sentinel such as CMBS class38=40
  would otherwise be rewritten to the unrelated host slot 0 instead of the host sentinel).

Source views with no host row at all become private 0x28 model-view rows.  A source
counter category with no host tuple becomes a private 0x24 category row only when the
host Name dictionary carries the exact source text (the Igla-S case).  Both extensions
are emitted as pack data with an ordinal reference band; the runtime owns the union index
and the table relocation/capacity work.

Outputs (``--out-dir``):
  ammo_native_rows.json              aio.ammo-native-rows.v2 (pack input)
  ammo_private_descriptor_rows.json  aio.ammo-private-descriptors.v1 (pack input; also
                                     carries the model-view and counter extension blocks
                                     so the pack copies them without a second data file)
  ammo_crosswalk.json                aio.ammo-crosswalk.v1
  ammo_private_model_views.json      aio.ammo-private-model-views.v1
  ammo_private_counter_categories.json aio.ammo-private-counter-categories.v1
  ammo_request_selection.json       aio.ammo.root-selection.v1 (the exact pack selection)
  ammo_producer_report.json          demand, per-source target map and handoff

The declared root scope is the only request source.  A closure's
``needed_ammo_packet_ids`` are packet identities, not Ammo row indices: they are
resolved through the root personnel packet bindings into terminal Ammo rows and are
never added to the Ammo request set by themselves.  Omitting ``--primary-request``
means no primary projection is in scope; the title-wide projection list is never used
as a fallback for a legitimate empty selection.

Private 0x28 model views carry the namespaced asset token (``aio_cmbs_<stem>``) from
the shared pack-asset registry, bounded by the 0x20-byte +0x04 field (31 characters
plus the NUL terminator).  A view the registry does not materialize blocks its Ammo
rows instead of being emitted with a bare source token, which would make the native
consumer fall back to an external mod's ``<stem>.mdr``.

Every run also writes ``ammo_model_view_row_coherence.json``: each emitted private row's
``+0x54`` must name a view ordinal the same run emitted, and each native selector must
match the crosswalk's recorded host value.  With ``--verify-shared-view-dir`` the run
additionally writes ``ammo_model_view_asset_verification.json``, which proves the
registry token, the ``pack_asset_index`` entry and the staged ``.mdr`` bytes exist for
every private view; either check failing makes the run exit non-zero.

No game process, no installer and no network are touched.  ``runtime_ready`` stays
false everywhere: the tables are data artifacts and their installation is not verified.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ammo_row_crosswalk as xw  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]

# Ordinal reference bands.  +0x14 already uses 0x40000000 for private descriptors and
# 0x41000000 is the vehicle station descriptor band, so the Ammo view/counter bands are new.
PRIVATE_MODEL_VIEW_REFERENCE_BASE = 0x42000000
PRIVATE_COUNTER_REFERENCE_BASE = 0x44000000

MODEL_VIEW_STRIDE = 0x28
MODEL_VIEW_TOKEN_OFFSET = 0x04
MODEL_VIEW_TOKEN_END = 0x24
MODEL_VIEW_TRAILING_OFFSET = 0x24
MODEL_VIEW_TOKEN_SIZE = MODEL_VIEW_TOKEN_END - MODEL_VIEW_TOKEN_OFFSET
MODEL_VIEW_TOKEN_MAX_BYTES = MODEL_VIEW_TOKEN_SIZE - 1
AMMO_MODEL_REGISTRY_SCHEMA = "aio.cmx2.ammo-model-view-asset-registry.v1"
AMMO_MODEL_MATERIALIZED_STATUS = "EXACT_SOURCE_MODEL_AND_TEXTURE_GRAPH_MATERIALIZED"
ROOT_PERSONNEL_ROWS_SCHEMA = "aio.cmx2.root-personnel-rows.v1"
ROOT_PERSONNEL_DEMANDS_SCHEMA = "aio.cmx2.root-personnel-ammo-demands.v1"
SUPPORT_AMMO_DEMAND_SCHEMA = "aio.cmx2.tag9-support-ammo-demands.v1"
COUNTER_STRIDE = 0x24
COUNTER_VIEW_SIZE = 0x20
COUNTER_TRAILING_OFFSET = 0x20
COUNTER_NAME_OFFSET = 0x00
COUNTER_FLAGS_OFFSET = 0x04
COUNTER_ICON_OFFSET = 0x07

MODEL_VIEW_READ_SITES = [
    {"function": "FUN_005B2E40", "instruction_address": "0x005B2E53",
     "disp32_address": "0x005B2E56",
     "instruction_bytes": "8B 04 C5 54 98 AD 00",
     "instruction": "MOV EAX,dword ptr [EAX*8+0x00AD9854]",
     "reads": "kind (+0x00) only"},
    {"function": "FUN_005B42C0", "instruction_address": "0x005B46B4",
     "disp32_address": "0x005B46B7",
     "instruction_bytes": "83 3C C5 54 98 AD 00 03",
     "instruction": "CMP dword ptr [EAX*8+0x00AD9854],3",
     "reads": "kind gate before FUN_005B5190"},
    {"function": "FUN_005B5190", "instruction_address": "0x005B51E7",
     "disp32_address": "0x005B51EA",
     "instruction_bytes": "83 3C FD 54 98 AD 00 03",
     "instruction": "CMP dword ptr [EDI*8+0x00AD9854],3",
     "reads": "kind gate"},
    {"function": "FUN_005B5190", "instruction_address": "0x005B5207",
     "disp32_address": "0x005B520A",
     "instruction_bytes": "8D 0C FD 58 98 AD 00",
     "instruction": "LEA ECX,[EDI*8+0x00AD9858]",
     "reads": "token base = model base + 4"},
    {"function": "FUN_005BBAE0", "instruction_address": "0x005BBAF3",
     "disp32_address": "0x005BBAF6",
     "instruction_bytes": "8B 04 C5 54 98 AD 00",
     "instruction": "MOV EAX,dword ptr [EAX*8+0x00AD9854]",
     "reads": "kind (+0x00) only"},
]
COUNTER_UI_CONSUMER = {
    "host_function": "FUN_007311E0",
    "view_start": "0x00ADA82F",
    "view_end": "0x00ADAD63",
    "covers": "categories 1..37",
    "aggregate_consumer": "FUN_005142C0 reads Ammo+0x58 and accumulates output+category*4",
    "loop_sites": [
        {"address": "0x00732E41", "instruction": "CMP EAX,0x00ADAD61",
         "size_bytes": 5, "extended_immediate": "0x00ADAD85"},
        {"address": "0x007331F5", "instruction": "CMP EAX,0x00ADAD63",
         "size_bytes": 5, "extended_immediate": "0x00ADAD87"},
        {"address": "0x00732EA9", "instruction": "MOV EAX,0x00ADA82F",
         "size_bytes": 5, "extended_immediate": "unchanged (start)"},
    ],
    "capacity_note": (
        "the native category table ends at index 37 and the UI loops compare against static "
        "address immediates; appending index 38 needs a 0x24-byte table extension plus both "
        "compare immediates advanced by 0x24, otherwise the category is not displayed"),
}


def load_json(path: Path) -> Any:
    with open(path, "r", encoding="utf-8-sig") as fh:
        return json.load(fh)


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                    encoding="utf-8")


def _u32(raw: bytes, off: int) -> int:
    return struct.unpack_from("<I", raw, off)[0]


# --------------------------------------------------------------------------- requests


def stage2_inventory_ids(stage2_path: Path, vehicle_ids: Optional[Set[int]]) -> Tuple[Set[int], Dict[str, Any]]:
    doc = load_json(stage2_path)
    rows = doc.get("rows") if isinstance(doc, dict) else doc
    if not isinstance(rows, list):
        raise ValueError(f"{stage2_path} carries no rows array")
    ids: Set[int] = set()
    by_vehicle: Dict[int, List[int]] = {}
    seen_vehicles: List[int] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        vehicle_id = row.get("id")
        if not isinstance(vehicle_id, int) or isinstance(vehicle_id, bool):
            continue
        seen_vehicles.append(vehicle_id)
        if vehicle_ids is not None and vehicle_id not in vehicle_ids:
            continue
        hexblob = row.get("effective_hex") or row.get("hex")
        if not isinstance(hexblob, str):
            continue
        try:
            buf = bytes.fromhex(hexblob.strip())
        except ValueError:
            continue
        found: Set[int] = set()
        for base in (xw.INV_A_OFF, xw.INV_B_OFF):
            for slot in range(xw.INV_SLOTS):
                off = base + slot * 8
                if off + 8 > len(buf):
                    continue
                ammo_id = struct.unpack_from("<I", buf, off)[0]
                if ammo_id:
                    found.add(ammo_id)
        if found:
            by_vehicle[vehicle_id] = sorted(found)
            ids.update(found)
    missing_vehicles = sorted(set(vehicle_ids or ()) - {v for v in seen_vehicles})
    return ids, {
        "document": str(stage2_path),
        "vehicle_filter": sorted(vehicle_ids) if vehicle_ids is not None else None,
        "vehicles_scanned": len(seen_vehicles),
        "vehicles_selected": sorted(by_vehicle),
        "vehicles_without_inventory_row": missing_vehicles,
        "inventory_by_vehicle": {str(k): v for k, v in sorted(by_vehicle.items())},
    }


def primary_slot_ids(primary_path: Path, allowed_ordinals: Optional[Set[int]]) -> Tuple[Set[int], Dict[str, Any]]:
    """Ammo ids of the primary rows a ``--primary-request`` document declares.

    ``allowed_ordinals is None`` means no request document was passed: no projection
    is in scope.  The title-wide 56-row projection list is never a fallback, because a
    legitimate empty selection must stay empty instead of pulling every Ammo slot the
    source title happens to carry.
    """
    ids: Set[int] = set()
    if allowed_ordinals is None:
        return ids, {
            "document": None,
            "allowed_source_primary_ordinals": None,
            "projections_used": 0,
            "slots_seen": 0,
            "ids_by_projection": {},
            "selection": "no_primary_request_document",
            "rule": ("without --primary-request no primary projection is requested; the producer "
                     "does not fall back to the full projection list"),
        }
    doc = load_json(primary_path)
    if not isinstance(doc, dict):
        raise ValueError(f"{primary_path} is not an object")
    projections = 0
    slots_seen = 0
    per_projection: Dict[str, List[int]] = {}
    for projection in doc.get("primary_field_projections") or []:
        if not isinstance(projection, dict):
            continue
        ordinal = projection.get("source_primary_index")
        if ordinal not in allowed_ordinals:
            continue
        projections += 1
        found: Set[int] = set()
        for slot in projection.get("slots") or []:
            if not isinstance(slot, dict):
                continue
            slots_seen += 1
            ammo_id = slot.get("source_ammo_id")
            if isinstance(ammo_id, int) and not isinstance(ammo_id, bool) and ammo_id:
                found.add(ammo_id)
        if found:
            per_projection[str(ordinal)] = sorted(found)
            ids.update(found)
    return ids, {
        "document": str(primary_path),
        "allowed_source_primary_ordinals": sorted(allowed_ordinals) if allowed_ordinals is not None else None,
        "projections_used": projections,
        "slots_seen": slots_seen,
        "ids_by_projection": per_projection,
    }


def _ammo_id(value: Any) -> Optional[int]:
    if isinstance(value, int) and not isinstance(value, bool) and value:
        return value
    return None


def _binding_terminal(binding: Dict[str, Any]) -> Optional[int]:
    terminal = _ammo_id(binding.get("terminal_source_ammo_id"))
    if terminal is None:
        terminal = _ammo_id(binding.get("parser_final_source_ammo_id"))
    return terminal


def personnel_terminal_ids(bindings_paths: Sequence[Path]) -> Tuple[Set[int], Dict[str, Any]]:
    """Root-scoped Ammo terminals from the personnel packet documents.

    ``aio.cmx2.root-personnel-rows.v1`` carries the root projection in
    ``ammo_packet_bindings``/``ammo_terminals``/``ammo_packet_needs``; the export-wide
    ``packet_bindings`` block the same document embeds is *not* read, because those 153
    bindings belong to every template in the export rather than to the declared roots.
    A legacy document with a top-level ``bindings`` array is still accepted for
    evidence runs and is flagged as export-wide in the provenance.
    """
    ids: Set[int] = set()
    packet_to_terminals: Dict[int, Set[int]] = {}
    documents: List[Dict[str, Any]] = []
    for path in bindings_paths:
        doc = load_json(path)
        if isinstance(doc, dict) and (
                doc.get("schema") in (ROOT_PERSONNEL_ROWS_SCHEMA, ROOT_PERSONNEL_DEMANDS_SCHEMA)
                or isinstance(doc.get("ammo_packet_bindings"), list)
                or isinstance(doc.get("ammo_terminals"), list)):
            bindings = [binding for binding in (
                doc.get("ammo_packet_bindings")
                if isinstance(doc.get("ammo_packet_bindings"), list) else doc.get("bindings")) or []
                if isinstance(binding, dict)]
            declared_source = (
                doc.get("ammo_terminals") if isinstance(doc.get("ammo_terminals"), list) else None)
            declared = {
                terminal for terminal in (
                    _ammo_id(entry.get("terminal_source_ammo_id"))
                    for entry in declared_source or [] if isinstance(entry, dict))
                if terminal is not None}
            if not declared:
                declared = {
                    terminal for terminal in (
                        _ammo_id(value) for value in doc.get("terminal_source_ammo_ids") or [])
                    if terminal is not None}
            terminals: Set[int] = set()
            packet_map: Dict[int, Set[int]] = {}
            for binding in bindings:
                terminal = _binding_terminal(binding)
                if terminal is None:
                    continue
                terminals.add(terminal)
                packet_id = _ammo_id(binding.get("source_packet_id"))
                if packet_id is not None:
                    packet_map.setdefault(packet_id, set()).add(terminal)
            need_terminals: Set[int] = set()
            need_map: Dict[int, Set[int]] = {}
            for need in doc.get("ammo_packet_needs") or []:
                if not isinstance(need, dict):
                    continue
                packet_id = _ammo_id(need.get("closure_need_id"))
                resolved = {terminal for terminal in (
                    _ammo_id(value) for value in
                    need.get("resolved_terminal_source_ammo_ids") or [])
                    if terminal is not None}
                need_terminals.update(resolved)
                if packet_id is not None and resolved:
                    need_map.setdefault(packet_id, set()).update(resolved)
            for packet_id, values in need_map.items():
                packet_map.setdefault(packet_id, set()).update(values)
            for packet_id, values in packet_map.items():
                packet_to_terminals.setdefault(packet_id, set()).update(values)
            ids.update(terminals)
            ids.update(need_terminals)
            documents.append({
                "document": str(path),
                "schema": doc.get("schema"),
                "scope": "root_projection",
                "bindings": len(bindings),
                "terminal_ids": sorted(terminals),
                "need_terminal_ids": sorted(need_terminals),
                "declared_terminal_ids": sorted(declared),
                "declared_terminals_without_binding": sorted(declared - terminals),
                "binding_terminals_not_declared": sorted(terminals - declared),
                "packet_ids": sorted(packet_map),
                "ignored_block": (
                    "packet_bindings: export-wide block is not the root projection"
                    if isinstance(doc.get("packet_bindings"), (dict, list)) else None),
            })
            continue
        bindings = doc.get("bindings") if isinstance(doc, dict) else doc
        if not isinstance(bindings, list):
            raise ValueError(f"{path} carries no bindings array and no root ammo_packet_bindings")
        terminals = set()
        packet_map = {}
        contexts = 0
        for binding in bindings:
            if not isinstance(binding, dict):
                continue
            contexts += 1
            terminal = _binding_terminal(binding)
            if terminal is not None:
                terminals.add(terminal)
                packet_id = _ammo_id(binding.get("source_packet_id"))
                if packet_id is not None:
                    packet_map.setdefault(packet_id, set()).add(terminal)
        for packet_id, values in packet_map.items():
            packet_to_terminals.setdefault(packet_id, set()).update(values)
        ids.update(terminals)
        documents.append({
            "document": str(path),
            "schema": doc.get("schema") if isinstance(doc, dict) else None,
            "scope": "legacy_export_wide",
            "bindings": contexts,
            "terminal_ids": sorted(terminals),
            "packet_ids": sorted(packet_map),
            "warning": ("this document is not root-scoped; prefer the "
                        "aio.cmx2.root-personnel-rows.v1 ammo_packet_bindings block"),
        })
    return ids, {
        "documents": documents,
        "packet_to_terminals": {
            str(packet): sorted(values) for packet, values in sorted(packet_to_terminals.items())},
    }


def support_ammo_demand_ids(paths: Sequence[Path]) -> Tuple[Set[int], Dict[str, Any]]:
    """Demanded source Ammo rows of the type_tag 9 support records in scope.

    Each document is produced by ``source_group_records.build_tag9_support_ammo_demands``
    from the same run's personnel graph/closure and the source executable: the
    type_tag 9 selector is followed to its payload row, whose five
    ``(Ammo row, count factor)`` pairs are the demand.  The document is read
    only as a typed demand; the bytes stay in the source executable.

    An empty document (a closure with no type_tag 9 record) is legitimate and
    contributes nothing.  A document whose declared ids and per-id demand
    entries disagree, or whose demand ids carry no reference, is refused: a
    damaged document must never shrink the demand silently.
    """
    ids: Set[int] = set()
    documents: List[Dict[str, Any]] = []
    for path in paths:
        doc = load_json(path)
        if not isinstance(doc, dict) or doc.get("schema") != SUPPORT_AMMO_DEMAND_SCHEMA:
            raise ValueError(
                f"{path}: expected a {SUPPORT_AMMO_DEMAND_SCHEMA} document, got "
                f"{(doc or {}).get('schema') if isinstance(doc, dict) else type(doc).__name__}")
        declared = doc.get("demand_ids")
        demands = doc.get("demands")
        if not isinstance(declared, list) or not isinstance(demands, dict):
            raise ValueError(f"{path}: the demand document carries no demand_ids/demands")
        if doc.get("empty") is True and declared:
            raise ValueError(f"{path}: the document claims an empty demand but declares ids")
        if doc.get("empty") is not True and not declared:
            raise ValueError(
                f"{path}: a non-empty demand document declares no Ammo id; the source "
                "type_tag 9 payloads carry no pair, which contradicts its own selector rows")
        for value in declared:
            if type(value) is not int or value <= 0:
                raise ValueError(f"{path}: demand id {value!r} is not a positive Ammo row index")
            entry = demands.get(str(value))
            if not isinstance(entry, dict):
                raise ValueError(f"{path}: demand id {value} has no demand entry")
            if entry.get("source_ammo_id") != value:
                raise ValueError(
                    f"{path}: demand entry {value} names source_ammo_id "
                    f"{entry.get('source_ammo_id')!r}; the map key and the entry disagree")
            references = entry.get("references")
            if not isinstance(references, list) or not references:
                raise ValueError(
                    f"{path}: demand id {value} carries no selector/payload reference")
            for reference in references:
                if not isinstance(reference, dict):
                    raise ValueError(f"{path}: demand id {value} has a non-object reference")
                for key in ("source_selector_id", "source_payload_id", "slot_index"):
                    if type(reference.get(key)) is not int:
                        raise ValueError(
                            f"{path}: demand id {value} reference lacks integer {key}")
            if type(entry.get("reference_count")) is not int or \
                    entry["reference_count"] != len(references):
                raise ValueError(
                    f"{path}: demand id {value} reference_count "
                    f"{entry.get('reference_count')!r} does not match its references")
            ids.add(value)
        if set(map(str, declared)) != set(demands):
            raise ValueError(
                f"{path}: demand_ids {declared} and demands keys {sorted(demands)} disagree")
        documents.append({
            "document": str(path),
            "document_schema": doc.get("document_schema"),
            "source_exe": doc.get("source_exe"),
            "empty": bool(doc.get("empty")),
            "typed_tag9_ids": doc.get("typed_tag9_ids") or [],
            "selector_count": len(doc.get("selector_rows") or []),
            "payload_count": len(doc.get("payload_rows") or []),
            "dependency_count": doc.get("dependency_count"),
            "demand_ids": sorted(declared),
            "rule": ("type_tag 9 selector -> payload five (Ammo, count) pairs; the same "
                     "source Ammo row is one request id with every selector/payload/slot "
                     "provenance kept in the demand document"),
        })
    return ids, {"documents": documents, "demand_ids": sorted(ids)}


def collect_requests(args: argparse.Namespace) -> Tuple[Set[int], Dict[str, Any], List[Dict[str, Any]]]:
    provenance: Dict[str, Any] = {}
    ids: Set[int] = set()
    closures: List[Dict[str, Any]] = []

    vehicle_ids: Optional[Set[int]] = None
    packet_ids: Set[int] = set()
    for path in args.closure or []:
        doc = load_json(path)
        if not isinstance(doc, dict):
            raise ValueError(f"{path} is not a closure document")
        closures.append({
            "path": str(path),
            "roots": doc.get("roots"),
            "needed_vehicle_ids": sorted({
                int(v) for v in doc.get("needed_vehicle_ids") or []
                if isinstance(v, int) and not isinstance(v, bool)}),
            "needed_ammo_packet_ids": sorted({
                int(v) for v in doc.get("needed_ammo_packet_ids") or []
                if isinstance(v, int) and not isinstance(v, bool) and v}),
            "needed_smallarm_ammo_ids": sorted({
                int(v) for v in doc.get("needed_smallarm_ammo_ids") or []
                if isinstance(v, int) and not isinstance(v, bool) and v}),
            "needed_weapon_definition_38_ids": sorted({
                int(v) for v in doc.get("needed_weapon_definition_38_ids") or []
                if isinstance(v, int) and not isinstance(v, bool)}),
            "needed_weapon_definition_40_ids": sorted({
                int(v) for v in doc.get("needed_weapon_definition_40_ids") or []
                if isinstance(v, int) and not isinstance(v, bool)}),
        })
        needed = doc.get("needed_vehicle_ids")
        if isinstance(needed, list):
            vehicle_ids = (vehicle_ids or set()) | {
                int(v) for v in needed if isinstance(v, int) and not isinstance(v, bool)}
        for packet_id in doc.get("needed_ammo_packet_ids") or []:
            if isinstance(packet_id, int) and not isinstance(packet_id, bool) and packet_id:
                packet_ids.add(packet_id)
        # Smallarm +0x54 Ammo list references index the CMBS.Ammo row domain
        # directly (a different identity domain from packet requests); they are
        # real Ammo rows the smallarm consumer reads, so they join the request
        # set as first-class Ammo ids — never folded into packet counts.
        for ammo_id in doc.get("needed_smallarm_ammo_ids") or []:
            if isinstance(ammo_id, int) and not isinstance(ammo_id, bool) and ammo_id:
                ids.add(ammo_id)
                provenance.setdefault("smallarm_ammo_ids", set()).add(ammo_id)

    vehicle_ids_found, provenance["vehicle_inventory"] = stage2_inventory_ids(
        Path(args.stage2), vehicle_ids)
    ids.update(vehicle_ids_found)

    allowed_ordinals: Optional[Set[int]] = None
    primary_requests: List[Dict[str, Any]] = []
    for path in args.primary_request or []:
        doc = load_json(path)
        if not isinstance(doc, dict):
            raise ValueError(f"{path} is not a primary request document")
        ordinals: Set[int] = set()
        for value in doc.get("required_source_primary_rows") or []:
            if isinstance(value, int) and not isinstance(value, bool):
                ordinals.add(int(value))
            elif isinstance(value, dict) and isinstance(value.get("source_primary_index"), int):
                ordinals.add(int(value["source_primary_index"]))
        for request in doc.get("requests") or []:
            if not isinstance(request, dict):
                continue
            for value in request.get("resolved_source_primary_rows") or []:
                if isinstance(value, int) and not isinstance(value, bool):
                    ordinals.add(int(value))
                elif isinstance(value, dict) and isinstance(value.get("source_primary_index"), int):
                    ordinals.add(int(value["source_primary_index"]))
        allowed_ordinals = (allowed_ordinals or set()) | ordinals
        primary_requests.append({"path": str(path), "required_source_primary_rows": sorted(ordinals)})
    if primary_requests:
        provenance["primary_requests"] = primary_requests

    # The primary producer's own demand document is the authoritative typed scope
    # for the same roots: its required_source_primary_rows already intersect every
    # real reference (personnel requests, closure station descriptors, appearance
    # conditions).  The 56-row title-wide projection list is never a fallback.
    scope_demands: List[Dict[str, Any]] = []
    for path in getattr(args, "primary_scope_demand", None) or []:
        doc = load_json(path)
        if not isinstance(doc, dict):
            raise ValueError(f"{path} is not a primary producer demand document")
        ordinals = {int(value) for value in doc.get("required_source_primary_rows") or []
                    if isinstance(value, int) and not isinstance(value, bool)}
        if not ordinals:
            raise ValueError(f"{path}: the demand document names no required source primary rows")
        allowed_ordinals = (allowed_ordinals or set()) | ordinals
        scope_demands.append({
            "path": str(path),
            "required_source_primary_rows": sorted(ordinals),
            "roots": doc.get("roots"),
        })
    if scope_demands:
        provenance["primary_scope_demand"] = scope_demands

    # Station class-1 descriptors reference source primary rows (their Ammo slots
    # are part of the root's real demand), but only the descriptors the closure's
    # typed needed_station_descriptor_ids name: the family-wide 20-descriptor
    # class-1 table is never a root scope by itself.
    class1_documents: List[Dict[str, Any]] = []
    closure_descriptor_ids: Optional[Set[int]] = None
    for closure in closures:
        needed = closure.get("needed_station_descriptor_ids")
        if needed is None and isinstance(closure, dict):
            # collect_requests stored only a subset; re-read the closure document
            # for the typed descriptor ids (cheap: one small JSON per closure).
            doc = load_json(Path(closure["path"]))
            needed = doc.get("needed_station_descriptor_ids")
        if isinstance(needed, list):
            ids_now = {int(v) for v in needed
                       if isinstance(v, int) and not isinstance(v, bool)}
            closure_descriptor_ids = (closure_descriptor_ids or set()) | ids_now
    for path in getattr(args, "class1_descriptors", None) or []:
        doc = load_json(path)
        if not isinstance(doc, dict):
            raise ValueError(f"{path} is not a station class-1 descriptor document")
        if closure_descriptor_ids is None:
            raise ValueError(
                f"{path}: a class-1 descriptor document needs a closure document with typed "
                "needed_station_descriptor_ids; the family-wide class-1 table is never a "
                "root scope by itself")
        found: Set[int] = set()
        unresolved: List[Dict[str, Any]] = []
        excluded: List[int] = []
        for descriptor in doc.get("descriptors") or []:
            if not isinstance(descriptor, dict):
                continue
            if int(descriptor.get("category", -1)) != 1:
                continue
            descriptor_id = descriptor.get("source_descriptor_id")
            if not isinstance(descriptor_id, int) or isinstance(descriptor_id, bool):
                continue
            if descriptor_id not in closure_descriptor_ids:
                excluded.append(descriptor_id)
                continue
            payload = descriptor.get("category_local_payload_index")
            if isinstance(payload, int) and not isinstance(payload, bool) and 0 <= payload <= 0x38:
                found.add(int(payload))
            else:
                unresolved.append({
                    "source_descriptor_id": descriptor_id,
                    "category_local_payload_index": payload,
                    "reason": "payload outside the captured direct source-ordinal range",
                })
        allowed_ordinals = (allowed_ordinals or set()) | found
        class1_documents.append({
            "path": str(path),
            "closure_needed_station_descriptor_ids": sorted(closure_descriptor_ids),
            "source_primary_ordinals": sorted(found),
            "excluded_family_descriptor_ids": sorted(set(excluded)),
            "unresolved_payloads": unresolved,
        })
    if class1_documents:
        provenance["class1_descriptor_scope"] = class1_documents

    appearance_documents: List[Dict[str, Any]] = []
    for path in getattr(args, "appearance_conditions", None) or []:
        doc = load_json(path)
        if not isinstance(doc, dict):
            raise ValueError(f"{path} is not an appearance-condition document")
        # The root-referenced appearance results' source condition lists are the
        # demand, whether the result row was emitted or is still blocked: a
        # blocked condition (its target primary row not installable yet) names a
        # source primary row whose Ammo slots the root really needs.  Only
        # reading emitted writes or model-view-unmapped requirements drops that
        # demand and the primary producer later fails with an unmentioned id.
        found: Set[int] = set()
        view_rows: Set[int] = set()
        condition_ids_by_result: Dict[str, List[int]] = {}
        result_ids: Set[int] = set()
        for row in doc.get("rows") or []:
            if not isinstance(row, dict):
                continue
            result_id = row.get("source_appearance_result_id")
            if isinstance(result_id, int) and not isinstance(result_id, bool):
                result_ids.add(int(result_id))
        for entry in doc.get("appearance_result_identity_map") or []:
            if not isinstance(entry, dict):
                continue
            result_id = entry.get("source_appearance_result_id")
            if not (isinstance(result_id, int) and not isinstance(result_id, bool)):
                continue
            result_ids.add(int(result_id))
            values: Set[int] = set()
            for slot in entry.get("source_slot_bindings") or []:
                if not isinstance(slot, dict):
                    continue
                for value in slot.get("weapon_class_conditions_i32") or []:
                    if isinstance(value, int) and not isinstance(value, bool) and value:
                        values.add(int(value))
                for write in slot.get("condition_writes") or []:
                    value = (write or {}).get("source_primary_ordinal")
                    if isinstance(value, int) and not isinstance(value, bool):
                        values.add(int(value))
            condition_ids_by_result[str(result_id)] = sorted(values)
            found |= values
        for row in doc.get("rows") or []:
            if not isinstance(row, dict):
                continue
            result_id = row.get("source_appearance_result_id")
            key = str(result_id) if isinstance(result_id, int) else None
            values: Set[int] = set()
            for slot in row.get("slot_condition_projection") or []:
                if not isinstance(slot, dict):
                    continue
                for value in slot.get("source_conditions_i32") or []:
                    if isinstance(value, int) and not isinstance(value, bool) and value:
                        values.add(int(value))
                for write in slot.get("writes") or []:
                    value = (write or {}).get("source_primary_ordinal")
                    if isinstance(value, int) and not isinstance(value, bool):
                        values.add(int(value))
                        view_rows.add(int(value))
            if key is not None:
                merged = set(condition_ids_by_result.get(key) or []) | values
                condition_ids_by_result[key] = sorted(merged)
                found |= values
        gap = doc.get("primary_condition_gap") or {}
        for requirement in gap.get("requirements") or []:
            if not isinstance(requirement, dict):
                continue
            value = requirement.get("source_primary_ordinal")
            reasons = {str((item or {}).get("reason"))
                       for item in requirement.get("blocked_reasons") or []}
            if (isinstance(value, int) and not isinstance(value, bool)
                    and "model_name_view_index_unmapped" in reasons):
                found.add(int(value))
        allowed_ordinals = (allowed_ordinals or set()) | found
        declared_roots = doc.get("requested_roots") or doc.get("roots") or []
        declared_roots = {int(value) for value in declared_roots
                          if isinstance(value, int) and not isinstance(value, bool)}
        closure_roots = set()
        for closure in closures:
            for value in closure.get("roots") or []:
                if isinstance(value, int) and not isinstance(value, bool):
                    closure_roots.add(int(value))
        if declared_roots and closure_roots and not (declared_roots & closure_roots):
            raise ValueError(
                f"{path}: appearance document declares roots {sorted(declared_roots)} but the "
                f"closure carries {sorted(closure_roots)}; pass the root-scoped appearance "
                "document, not another root's")
        appearance_documents.append({
            "path": str(path),
            "root_appearance_result_ids": sorted(result_ids),
            "source_primary_ordinals": sorted(found),
            "condition_ordinals_by_appearance_result": condition_ids_by_result,
            "view_blocked_source_primary_ordinals": sorted(view_rows),
            "declared_roots": sorted(declared_roots) if declared_roots else None,
            "scope": ("root_declared" if declared_roots else "unproven_source_wide"),
        })
    if appearance_documents:
        provenance["appearance_condition_scope"] = appearance_documents

    explicit_rows = {int(v) for v in getattr(args, "primary_source_index", None) or []}
    if explicit_rows:
        allowed_ordinals = (allowed_ordinals or set()) | explicit_rows
        provenance["explicit_source_primary_ordinals"] = sorted(explicit_rows)

    primary_ids, provenance["primary_slots"] = primary_slot_ids(
        Path(args.primary_slots), allowed_ordinals)
    ids.update(primary_ids)

    if args.personnel_bindings:
        personnel_ids, provenance["personnel_terminals"] = personnel_terminal_ids(
            [Path(p) for p in args.personnel_bindings])
        ids.update(personnel_ids)
    else:
        provenance["personnel_terminals"] = {"documents": [], "note": "no bindings passed"}

    # Type_tag 9 support records are a separate identity domain from the D38/D40
    # packets: their payload rows carry five (Ammo row, count factor) pairs that
    # the group converter reads directly.  The demand document is the source-side
    # extraction of exactly the selectors the root closure reaches; it is never
    # folded into a smallarm/D38 id nor replaced by an explicit --ammo-id list.
    support_paths = [Path(p) for p in getattr(args, "support_demand", None) or []]
    if support_paths:
        support_ids, support_provenance = support_ammo_demand_ids(support_paths)
        ids.update(support_ids)
        provenance["tag9_support_demands"] = support_provenance
        provenance["tag9_support_demand_ids"] = sorted(support_ids)

    # Class-3 mortar profiles are a separate source-side domain: the producer
    # walks the real station descriptors of the vehicles this root closure
    # reaches, reads each referenced profile row, and names every (source Ammo
    # row, slot) pair.  Those Ammo rows are first-class CMBS.Ammo ids and enter
    # the same request set as smallarm/primary terminals; the root scope in the
    # document is checked against the closure, never trusted as a title-wide
    # list, and the document's preview host ids are never read.
    mortar_paths = [Path(p) for p in getattr(args, "mortar_demand", None) or []]
    if mortar_paths:
        closure_vehicles: Set[int] = set()
        for closure in closures:
            for value in closure.get("needed_vehicle_ids") or []:
                if isinstance(value, int) and not isinstance(value, bool):
                    closure_vehicles.add(int(value))
        mortar_ids: Set[int] = set()
        documents: List[Dict[str, Any]] = []
        for path in mortar_paths:
            doc = load_json(path)
            if not isinstance(doc, dict):
                raise ValueError(f"{path} is not a mortar Ammo demand document")
            if doc.get("schema") != "aio.cmx2.mortar-ammo-demands.v1":
                raise ValueError(
                    f"{path}: schema {doc.get('schema')!r} is not "
                    "aio.cmx2.mortar-ammo-demands.v1")
            document_vehicles = {
                int(value) for value in doc.get("vehicle_ids") or []
                if isinstance(value, int) and not isinstance(value, bool)}
            if document_vehicles and closure_vehicles and not (
                    document_vehicles <= closure_vehicles):
                raise ValueError(
                    f"{path}: vehicle scope {sorted(document_vehicles)} is not a subset of the "
                    f"root closure's {sorted(closure_vehicles)}; a mortar demand document from "
                    "another root is not a substitute for this one's own scope")
            slot_ids: Set[int] = set()
            profiles: List[Dict[str, Any]] = []
            for position, profile in enumerate(doc.get("profiles") or []):
                if not isinstance(profile, dict):
                    raise ValueError(f"{path}: profile {position} is not an object")
                profile_id = profile.get("source_profile_id")
                if (isinstance(profile_id, bool) or not isinstance(profile_id, int)
                        or profile_id <= 0):
                    raise ValueError(
                        f"{path}: profile {position} has no positive source_profile_id")
                slots: List[Dict[str, int]] = []
                for slot_position, slot in enumerate(profile.get("ammo_slots") or []):
                    if not isinstance(slot, dict):
                        raise ValueError(
                            f"{path}: profile {profile_id} slot {slot_position} is not an object")
                    slot_index = slot.get("slot")
                    source_ammo_id = slot.get("source_ammo_id")
                    if (isinstance(slot_index, bool) or not isinstance(slot_index, int)
                            or slot_index < 0):
                        raise ValueError(
                            f"{path}: profile {profile_id} slot {slot_position} has no valid slot")
                    if (isinstance(source_ammo_id, bool) or not isinstance(source_ammo_id, int)
                            or source_ammo_id <= 0):
                        raise ValueError(
                            f"{path}: profile {profile_id} slot {slot_index} has no positive "
                            "source_ammo_id")
                    slot_ids.add(int(source_ammo_id))
                    slots.append({"slot": int(slot_index),
                                  "source_ammo_id": int(source_ammo_id)})
                profiles.append({"source_profile_id": int(profile_id), "slots": slots})
            declared = {
                int(value) for value in doc.get("source_ammo_ids") or []
                if isinstance(value, int) and not isinstance(value, bool) and value > 0}
            if declared != slot_ids:
                raise ValueError(
                    f"{path}: source_ammo_ids {sorted(declared)} disagree with the profile "
                    f"slot union {sorted(slot_ids)}; the demand document is stale or "
                    "hand-edited")
            mortar_ids |= slot_ids
            documents.append({
                "path": str(path),
                "vehicle_ids": sorted(document_vehicles),
                "profile_ids": sorted(profile["source_profile_id"] for profile in profiles),
                "source_ammo_ids": sorted(slot_ids),
                "profiles": profiles,
                "empty": bool(doc.get("empty")),
            })
        ids.update(mortar_ids)
        provenance["mortar_demands"] = documents
        provenance["mortar_demand_ids"] = sorted(mortar_ids)

    if packet_ids:
        # A closure ammo packet id is a packet identity, not an Ammo row index.  It is
        # resolved through the root packet bindings into terminal Ammo rows; the packet
        # number itself is never added to the Ammo request set.
        mapping = (provenance.get("personnel_terminals") or {}).get("packet_to_terminals") or {}
        resolved: Dict[str, List[int]] = {}
        unresolved: List[int] = []
        for packet_id in sorted(packet_ids):
            terminals = [int(value) for value in mapping.get(str(packet_id)) or []]
            if terminals:
                resolved[str(packet_id)] = terminals
                ids.update(terminals)
            else:
                unresolved.append(packet_id)
        provenance["closure_ammo_packets"] = {
            "needed_packet_ids": sorted(packet_ids),
            "resolved_terminals": resolved,
            "unresolved_packet_ids": unresolved,
            "rule": ("packet ids are resolved to terminal Ammo rows through the root packet "
                     "bindings; an unresolvable packet is reported, never coerced into an Ammo id"),
        }

    explicit = {int(v) for v in args.ammo_id or []}
    if explicit:
        ids.update(explicit)
        provenance["explicit_ammo_ids"] = sorted(explicit)

    if provenance.get("smallarm_ammo_ids"):
        provenance["smallarm_ammo_ids"] = sorted(provenance["smallarm_ammo_ids"])

    provenance["closures"] = closures
    provenance["fixed_smallarm_list"] = False
    return ids, provenance, closures


# --------------------------------------------------------------------------- sources


def load_sources(args: argparse.Namespace) -> Dict[str, Any]:
    if args.source_export_dir:
        export = xw.load_source_export(str(args.source_export_dir))
        return {
            "mode": "canonical_export",
            "export": export,
            "src_rows": export["rows"]["ammo"],
            "src_views": (
                export["rows"]["ammo_descriptor"],
                export["rows"]["ammo_descriptor_subview"],
                export["rows"]["ammo_descriptor_effect_view"],
            ),
            "class38_source": (
                export["rows"]["ammo_class38"], export["rows"]["ammo_class38_secondary"]),
            "source_names": export["names"],
            "source_identity": export["identity"]["ammo"],
            "source_meta": export["meta"],
            "source_categories": xw.export_counter_categories(
                export["rows"]["ammo_counter_category"], export["names"],
                (export.get("decoded") or {}).get("ammo_counter_category")),
            "model_source_views": xw.export_model_views(export["rows"]["ammo_model_view"]),
            "model_origin": "canonical_export:ammo_model_view",
            "counter_origin": "canonical_export:ammo_counter_category",
        }
    if not args.src_capture or not args.src_desc:
        raise ValueError(
            "no source input: pass --source-export-dir (canonical) or --src-capture/--src-desc "
            "for an explicit evidence run")
    return {
        "mode": "legacy_capture",
        "export": None,
        "src_rows": xw.load_capture(str(args.src_capture)),
        "src_views": xw.load_descriptor_views(str(args.src_desc)),
        "class38_source": None,
        "source_names": xw.load_name_text(str(args.src_names)),
        "source_identity": {},
        "source_meta": {"source_capture": str(args.src_capture), "source_origin": "legacy_capture"},
        "source_categories": None,
        "model_source_views": None,
        "model_origin": "evidence_document",
        "counter_origin": "evidence_document",
    }


# ------------------------------------------------------------- model view resolution


def _pair_supported(src_raw: bytes, host_raw: bytes, desc_map: Dict[int, Dict[str, Any]],
                    class38_map: Dict[int, Dict[str, Any]],
                    counter_map: Dict[int, int]) -> bool:
    if len(src_raw) != xw.ROW_STRIDE or len(host_raw) != xw.ROW_STRIDE:
        return False
    skip: Set[int] = set()
    for start, width in ((0x00, 4), (0x04, 4), (0x54, 4), (0x58, 4)):
        skip.update(range(start, start + width))
    if any(src_raw[off] != host_raw[off] for off in range(xw.ROW_STRIDE) if off not in skip):
        return False
    src_desc = _u32(src_raw, xw.OFF_DESCRIPTOR)
    host_desc = _u32(host_raw, xw.OFF_DESCRIPTOR)
    entry = desc_map.get(src_desc) or {}
    identity = entry.get("identity_host_id")
    expected_desc = identity if identity is not None else entry.get("host_id")
    if expected_desc != host_desc:
        return False
    src_class = _u32(src_raw, xw.OFF_CLASS38)
    host_class = _u32(host_raw, xw.OFF_CLASS38)
    if src_class == 0:
        if host_class != 0:
            return False
    else:
        c38 = class38_map.get(src_class) or {}
        if c38.get("status") == "unique":
            if c38.get("host_index") != host_class:
                return False
        elif host_class not in (c38.get("candidates") or []):
            return False
    src_counter = _u32(src_raw, xw.OFF_COUNTER)
    host_counter = _u32(host_raw, xw.OFF_COUNTER)
    if src_counter != host_counter and counter_map.get(src_counter) != host_counter:
        return False
    return True


def resolve_model_domain(base: Dict[str, Any], src_rows: Dict[int, bytes],
                         host_rows: Dict[int, bytes], host_views: Dict[int, Dict[str, Any]],
                         desc_map: Dict[int, Dict[str, Any]],
                         class38_map: Dict[int, Dict[str, Any]],
                         counter_map: Dict[int, int],
                         used_selectors: Set[int],
                         asset_registry: Dict[int, Dict[str, Any]],
                         asset_registry_meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Resolve the model selectors the root actually uses.

    Duplicate selectors are settled by sibling rows; an absent selector becomes a private
    0x28 row only when the shared pack-asset registry materializes the model under its
    namespaced token.  Selectors no closed row references are not resolved at all, so the
    private view set is exactly the root's foreign model demand.
    """
    unique: Dict[int, int] = dict(base.get("unique") or {})
    status: Dict[int, Dict[str, Any]] = dict(base.get("status") or {})
    asset_registry = asset_registry or {}
    host_max = max(host_views) if host_views else -1
    next_private = host_max + 1
    private_rows: List[Dict[str, Any]] = []
    resolutions: Dict[str, Any] = {}

    for src_id in sorted(used_selectors):
        entry = status.get(src_id)
        if entry is None:
            resolutions[str(src_id)] = {
                "status": "blocked",
                "reason": "the Ammo rows reference a model selector with no source view row",
            }
            continue
        current = str(entry.get("status"))
        if current in ("unique", "zero_sentinel") and src_id in unique:
            continue
        if current == "duplicate_views":
            candidates = [int(c) for c in entry.get("host_candidates") or []]
            supports: Dict[int, List[List[int]]] = {}
            for sid in sorted(src_rows):
                if _u32(src_rows[sid], xw.OFF_MODEL) != src_id:
                    continue
                for hid in sorted(host_rows):
                    if _u32(host_rows[hid], xw.OFF_MODEL) not in candidates:
                        continue
                    if _pair_supported(src_rows[sid], host_rows[hid], desc_map, class38_map,
                                       counter_map):
                        supports.setdefault(_u32(host_rows[hid], xw.OFF_MODEL), []).append(
                            [sid, hid])
            chosen = sorted(supports)
            resolutions[str(src_id)] = {
                "status": "resolved_duplicate_views" if len(chosen) == 1 else "blocked",
                "source_view": entry.get("source_view"),
                "host_candidates": candidates,
                "chosen": chosen[0] if len(chosen) == 1 else None,
                "sibling_pairs": {
                    str(c): [{"source_ammo_id": pair[0], "host_ammo_id": pair[1]}
                             for pair in supports[c]] for c in sorted(supports)},
                "selection_basis": (
                    "both candidate views carry the same kind and complete token, so every proven "
                    "reader sees the same bytes; the chosen slot is the one whose host Ammo rows "
                    "match the source rows carrying this selector on every byte outside the "
                    "title-local +0x00 id, +0x04 serial, this selector and the separately mapped "
                    "+0x58 counter"),
            }
            if len(chosen) == 1:
                unique[src_id] = chosen[0]
                entry = dict(entry)
                entry["status"] = "resolved_duplicate_views"
                entry["host_value"] = chosen[0]
                entry["sibling_support"] = resolutions[str(src_id)]["sibling_pairs"]
                status[src_id] = entry
            continue
        if current == "absent":
            view = entry.get("source_view") or {}
            kind = view.get("kind_u32")
            token_hex = view.get("token_bytes_hex") or ""
            try:
                token = bytes.fromhex(token_hex)
            except ValueError:
                token = b""
            registry_row = asset_registry.get(src_id)
            asset: Optional[Dict[str, Any]] = None
            view_token: Optional[str] = None
            if registry_row is None and not (asset_registry_meta or {}).get("provided"):
                # Order of the root pipeline: Ammo demand -> sharedViews -> Primary later.
                # Without the registry the row stays a *demand* row so the shared view
                # producer has something to materialize; the Ammo rows that reference it
                # stay blocked until a later pass binds the namespaced token.
                if kind is None or not token:
                    resolutions[str(src_id)] = {
                        "status": "blocked",
                        "source_view": view,
                        "reasons": ["source_view_kind_or_token_unavailable"],
                        "registry_entry": None,
                        "note": ("no registry is provided and the source view row carries no "
                                 "kind/token, so there is nothing to demand or bind"),
                    }
                    continue
                encoded = token
                raw = bytearray(MODEL_VIEW_STRIDE)
                struct.pack_into("<I", raw, 0x00, int(kind))
                raw[MODEL_VIEW_TOKEN_OFFSET:MODEL_VIEW_TOKEN_OFFSET + len(encoded)] = encoded
                struct.pack_into("<I", raw, MODEL_VIEW_TRAILING_OFFSET, 0)
                ordinal = len(private_rows)
                reference = PRIVATE_MODEL_VIEW_REFERENCE_BASE | ordinal
                private_rows.append({
                    "ordinal": ordinal,
                    "source_view_id": src_id,
                    "kind_u32": int(kind),
                    "token": (view.get("model_token") or token.decode("latin-1")),
                    "view_token": None,
                    "token_bytes_hex": token_hex,
                    "token_bytes_with_nul": len(token) + 1,
                    "raw_hex": bytes(raw).hex(),
                    "token_status": "PENDING_SHARED_VIEW_ASSET_REGISTRY",
                    "reference_value_u32": reference,
                    "reference_hex": "0x%08X" % reference,
                    "union_index_hint": next_private + ordinal,
                })
                resolutions[str(src_id)] = {
                    "status": "pending_asset_registry",
                    "source_view": view,
                    "ordinal": ordinal,
                    "reference_hex": "0x%08X" % reference,
                    "union_index_hint": next_private + ordinal,
                    "reason": ("demand-only row: run the shared view producer and pass "
                               "--model-asset-registry to bind the namespaced token before a pack "
                               "build; the Ammo rows stay blocked meanwhile"),
                }
                continue
            if registry_row is None:
                # A registry was provided but has no row for this source view: the
                # shared producer has not seen this selector yet.  The private-view
                # demand row is still emitted (pending binding) so the shared view
                # producer can materialize the new asset and a later pass binds it;
                # the Ammo rows themselves stay blocked until that binding exists.
                # A bare source token is never written into a row.
                if kind is None or not token:
                    resolutions[str(src_id)] = {
                        "status": "blocked",
                        "source_view": view,
                        "reasons": ["source_view_kind_or_token_unavailable"],
                        "registry_entry": None,
                        "note": ("the provided registry has no entry and the source view row "
                                 "carries no kind/token, so there is nothing to demand"),
                    }
                    continue
                encoded = token
                raw = bytearray(MODEL_VIEW_STRIDE)
                struct.pack_into("<I", raw, 0x00, int(kind))
                raw[MODEL_VIEW_TOKEN_OFFSET:MODEL_VIEW_TOKEN_OFFSET + len(encoded)] = encoded
                struct.pack_into("<I", raw, MODEL_VIEW_TRAILING_OFFSET, 0)
                ordinal = len(private_rows)
                reference = PRIVATE_MODEL_VIEW_REFERENCE_BASE | ordinal
                private_rows.append({
                    "ordinal": ordinal,
                    "source_view_id": src_id,
                    "kind_u32": int(kind),
                    "token": (view.get("model_token") or token.decode("latin-1")),
                    "view_token": None,
                    "token_bytes_hex": token_hex,
                    "token_bytes_with_nul": len(token) + 1,
                    "raw_hex": bytes(raw).hex(),
                    "token_status": "PENDING_SHARED_VIEW_ASSET_REGISTRY",
                    "reference_value_u32": reference,
                    "reference_hex": "0x%08X" % reference,
                    "union_index_hint": next_private + ordinal,
                })
                resolutions[str(src_id)] = {
                    "status": "pending_asset_registry",
                    "source_view": view,
                    "ordinal": ordinal,
                    "reference_hex": "0x%08X" % reference,
                    "union_index_hint": next_private + ordinal,
                    "reason": ("demand-only row: the provided model asset registry has no entry "
                               "for this source view; re-run the shared view producer with this "
                               "demand so it can materialize the asset, then re-run this producer "
                               "with the refreshed registry to bind the namespaced token. The "
                               "Ammo rows referencing this selector stay blocked meanwhile"),
                }
                continue
            reasons: List[str] = []
            if kind is None or not token:
                reasons.append("source_view_kind_or_token_unavailable")
            asset: Optional[Dict[str, Any]] = None
            view_token: Optional[str] = None
            source_token = registry_row.get("source_token")
            target_token = registry_row.get("target_token")
            registry_kind = registry_row.get("kind_u32")
            registry_status = str(registry_row.get("status") or "")
            if not isinstance(source_token, str) or \
                    source_token.encode("latin-1", "replace") != token:
                reasons.append("model_asset_registry_source_token_mismatch")
            if registry_kind is not None and int(registry_kind) != int(kind):
                reasons.append("model_asset_registry_kind_mismatch")
            if not isinstance(target_token, str) or not target_token:
                reasons.append("model_asset_registry_target_token_missing")
            elif len(target_token.encode("latin-1")) > MODEL_VIEW_TOKEN_MAX_BYTES:
                reasons.append("model_asset_target_token_exceeds_%d_bytes"
                               % MODEL_VIEW_TOKEN_MAX_BYTES)
            elif registry_status != AMMO_MODEL_MATERIALIZED_STATUS:
                reasons.append("model_asset_not_materialized:" + (registry_status or "unknown"))
            if not reasons:
                view_token = target_token
                asset = {
                    "target_token": target_token,
                    "target_model_filename": registry_row.get("target_model_filename"),
                    "base_model": registry_row.get("base_model"),
                    "registry_status": registry_status,
                    "registry_union_index_hint": registry_row.get("union_index_hint"),
                    "registry": (asset_registry_meta or {}).get("path"),
                    "field_bytes": MODEL_VIEW_TOKEN_SIZE,
                    "token_bytes_with_nul": len(target_token.encode("latin-1")) + 1,
                }
            if reasons or view_token is None or asset is None:
                resolutions[str(src_id)] = {
                    "status": "blocked",
                    "source_view": view,
                    "reasons": reasons or ["model_asset_binding_missing"],
                    "registry_entry": registry_row,
                    "note": ("a foreign model view is not emitted with a bare source token: the "
                             "native consumer would fall back to an external <stem>.mdr"),
                }
                continue
            encoded = view_token.encode("latin-1")
            if len(encoded) + 1 > MODEL_VIEW_TOKEN_SIZE:
                resolutions[str(src_id)] = {
                    "status": "blocked",
                    "reasons": ["model_asset_target_token_exceeds_field"],
                }
                continue
            raw = bytearray(MODEL_VIEW_STRIDE)
            struct.pack_into("<I", raw, 0x00, int(kind))
            raw[MODEL_VIEW_TOKEN_OFFSET:MODEL_VIEW_TOKEN_OFFSET + len(encoded)] = encoded
            struct.pack_into("<I", raw, MODEL_VIEW_TRAILING_OFFSET, 0)
            ordinal = len(private_rows)
            reference = PRIVATE_MODEL_VIEW_REFERENCE_BASE | ordinal
            private_rows.append({
                "ordinal": ordinal,
                "source_view_id": src_id,
                "kind_u32": int(kind),
                "token": (view.get("model_token")
                          or token.decode("latin-1")),
                "view_token": view_token,
                "token_bytes_hex": encoded.hex(),
                "token_bytes_with_nul": len(encoded) + 1,
                "raw_hex": bytes(raw).hex(),
                "reference_value_u32": reference,
                "reference_hex": "0x%08X" % reference,
                "union_index_hint": next_private + ordinal,
                "asset_binding": asset,
            })
            unique[src_id] = reference
            entry = dict(entry)
            entry["status"] = "private_view_assigned"
            entry["host_value"] = reference
            entry["private_view_ordinal"] = ordinal
            status[src_id] = entry
            resolutions[str(src_id)] = {
                "status": "private_view_assigned",
                "source_view": view,
                "ordinal": ordinal,
                "reference_hex": "0x%08X" % reference,
                "union_index_hint": next_private + ordinal,
                "asset_binding": asset,
                "reason": (
                    "no host view carries this kind + complete token; the 0x28 row carries the "
                    "namespaced target token from the shared pack-asset registry so the native "
                    "consumer never resolves an external bare-name .mdr"),
            }

    domain = dict(base)
    domain["unique"] = unique
    domain["status"] = status
    used_status = {int(k): status[k] for k in used_selectors if int(k) in status}
    domain["unresolved"] = [
        int(k) for k in used_status
        if str(used_status[k].get("status")) not in
        ("unique", "zero_sentinel", "resolved_duplicate_views", "private_view_assigned")]
    domain["resolutions"] = resolutions
    domain["private_views"] = private_rows
    domain["used_selectors"] = sorted(int(value) for value in used_selectors)
    domain["private_view_reference"] = {
        "offset": "+0x54",
        "base": "0x%08X" % PRIVATE_MODEL_VIEW_REFERENCE_BASE,
        "ordinal": "reference_value - base",
        "first_union_index": next_private,
        "rule": (
            "a private view row's +0x54 carries base+ordinal; the runtime unions the rows by "
            "(source_title, source_view_id), assigns the index after the native view rows and "
            "rewrites +0x54 before any model consumer reads it"),
    }
    return domain


# ------------------------------------------------------------------ class38 resolution


def resolve_class38_map(class38_map: Dict[int, Dict[str, Any]], closed: Sequence[int],
                        src_rows: Dict[int, bytes],
                        host_class: Dict[int, bytes],
                        host_secondary: Dict[int, bytes]) -> Dict[str, Any]:
    used = {_u32(src_rows[sid], xw.OFF_CLASS38) for sid in closed}
    resolutions: Dict[str, Any] = {}
    for src_index in sorted(used):
        if src_index == 0:
            continue
        entry = class38_map.get(src_index)
        if not entry or entry.get("status") != "multiple":
            continue
        candidates = [int(c) for c in entry.get("candidates") or []]
        if not candidates:
            continue
        if src_index in candidates:
            chosen = src_index
        elif len(candidates) == 1:
            chosen = candidates[0]
        else:
            # Several host class rows are byte-identical to the source row outside their +0x00
            # self index, yet the source index names none of them.  Picking the lowest candidate
            # is an unproven guess: for a title-local sentinel (CMBS class38=40, whose host
            # sentinel is 43) it rewrites the row to an unrelated slot such as host 0 ("no
            # class").  Keep the ambiguity explicit so the row stays blocked with its candidates.
            resolutions[str(src_index)] = {
                "status": "blocked",
                "reason": (
                    "multiple byte-identical host class candidates, but the source index is not "
                    "one of them; a lowest-index choice is not evidence"),
                "candidates": candidates,
            }
            continue
        # The candidates matched the full class content from +0x04 and the secondary content
        # from +0x04; verify that equality on the captured rows before declaring equivalence.
        reference = host_class.get(chosen)
        secondary_ref = host_secondary.get(
            _u32(reference, 0x04)) if reference is not None else None
        equivalent = reference is not None and secondary_ref is not None
        for other in candidates:
            row = host_class.get(other)
            if row is None:
                equivalent = False
                break
            sec = host_secondary.get(_u32(row, 0x04))
            if sec is None:
                equivalent = False
                break
            if row[4:] != reference[4:] or sec[4:] != secondary_ref[4:]:
                equivalent = False
                break
        if not equivalent:
            resolutions[str(src_index)] = {
                "status": "blocked",
                "reason": "candidate class rows are not byte-identical outside their self indexes",
                "candidates": candidates,
            }
            continue
        class38_map[src_index] = dict(entry)
        class38_map[src_index].update({
            "status": "unique",
            "host_index": chosen,
            "resolution": {
                "basis": (
                    "every candidate class row and the secondary row it indexes are byte-identical "
                    "outside the +0x00 self index; no proven consumer reads that self index"),
                "candidates": candidates,
                "chosen": chosen,
                "preferred_source_index": chosen == src_index,
            },
        })
        resolutions[str(src_index)] = class38_map[src_index]["resolution"]
    return {
        "map": class38_map,
        "resolutions": resolutions,
    }


# ------------------------------------------------------------------ counter resolution

SMALLARM_RECORDS_SCHEMA = "aio.cmx2.smallarm-records.v1"


def load_smallarm_counter_categories(
        paths: Optional[Sequence[Path]]) -> Tuple[Set[int], Dict[str, Any]]:
    """Collect the demanded smallarm rows' own +0x174 source categories.

    The document is the same run's typed smallarm producer output. Every row in
    it is a demanded class; ``source_head.counter_category_raw`` is the source
    field, independent of the conversion decision. Using it keeps the counter
    domain's demand set identical to the consumers' input instead of scanning a
    fixed category list or assuming the source offset equals a host value.
    """
    categories: Set[int] = set()
    documents: List[Dict[str, Any]] = []
    for path in paths or []:
        document = load_json(Path(path))
        if not isinstance(document, dict) or document.get("schema") != SMALLARM_RECORDS_SCHEMA:
            raise ValueError(
                f"{path}: expected a {SMALLARM_RECORDS_SCHEMA} document, got "
                f"{document.get('schema') if isinstance(document, dict) else type(document).__name__}")
        rows = document.get("rows")
        if not isinstance(rows, list):
            raise ValueError(f"{path}: smallarm records carry no rows list")
        found: Set[int] = set()
        for index, row in enumerate(rows):
            if not isinstance(row, dict):
                raise ValueError(f"{path}: smallarm row {index} is not an object")
            head = row.get("source_head")
            if not isinstance(head, dict):
                raise ValueError(
                    f"{path}: smallarm row {index} carries no source_head; the typed producer "
                    "document is required for the counter demand")
            value = head.get("counter_category_raw")
            if value is None:
                continue
            if type(value) is not int or isinstance(value, bool) or value < 0:
                raise ValueError(
                    f"{path}: smallarm row {index} counter_category_raw is not a non-negative "
                    f"integer: {value!r}")
            if value:
                found.add(value)
        categories |= found
        documents.append({
            "path": str(path),
            "schema": SMALLARM_RECORDS_SCHEMA,
            "demanded_rows": len(rows),
            "counter_categories": sorted(found),
        })
    return categories, {
        "documents": documents,
        "rule": ("every row in the same run's aio.cmx2.smallarm-records.v1 document is a demanded "
                 "class; its source_head.counter_category_raw joins the counter domain exactly as "
                 "the Ammo rows' +0x58 does, with no category allowlist and no source/host offset "
                 "equivalence assumed"),
    }


def resolve_counter_domain(base: Dict[str, Any], closed: Sequence[int],
                           src_rows: Dict[int, bytes], source_categories: Optional[Dict[int, Dict[str, Any]]],
                           host_views: List[Dict[str, Any]], host_names: Dict[int, str],
                           smallarm_categories: Optional[Set[int]] = None) -> Dict[str, Any]:
    unique: Dict[int, int] = dict(base.get("unique") or {})
    status: Dict[str, Dict[str, Any]] = dict(base.get("status") or {})
    by_text: Dict[str, List[int]] = {}
    for index, text in host_names.items():
        by_text.setdefault(text, []).append(index)
    for indices in by_text.values():
        indices.sort()

    used = {_u32(src_rows[sid], xw.OFF_COUNTER) for sid in closed}
    # The same run's demanded smallarm rows carry their own +0x174 source
    # category. They are real consumers of the counter domain even when no Ammo
    # row names them (for example a launcher class reached only through a D40
    # slot or a class-2 station). The category is taken from the typed
    # smallarm-records document's source_head, never from a fixed id list.
    used |= set(smallarm_categories or ())
    private_rows: List[Dict[str, Any]] = []
    resolutions: Dict[str, Any] = {}
    for category in sorted(used):
        if category in unique:
            continue
        entry = status.get(category) or {}
        view = entry.get("source_view") or {}
        if source_categories and category in source_categories:
            view = source_categories[category]
        name_text = view.get("name_text")
        flags_hex = view.get("flags_hex")
        icon = view.get("icon")
        reasons: List[str] = []
        if not isinstance(name_text, str) or not name_text:
            reasons.append("source_name_text_missing")
        if not isinstance(flags_hex, str) or len(flags_hex) != 6:
            reasons.append("source_flags_missing")
        if not isinstance(icon, str):
            reasons.append("source_icon_unavailable")
        name_indices = by_text.get(name_text or "", [])
        if not name_indices:
            reasons.append("host_name_text_missing")
        if reasons:
            resolutions[str(category)] = {"status": "blocked", "reasons": reasons}
            continue
        host_name_index = name_indices[0]
        raw = bytearray(COUNTER_STRIDE)
        struct.pack_into("<I", raw, COUNTER_NAME_OFFSET, host_name_index)
        raw[COUNTER_FLAGS_OFFSET:COUNTER_FLAGS_OFFSET + 3] = bytes.fromhex(flags_hex)
        icon_bytes = icon.encode("latin-1")
        if COUNTER_ICON_OFFSET + len(icon_bytes) >= COUNTER_TRAILING_OFFSET:
            resolutions[str(category)] = {
                "status": "blocked", "reasons": ["source_icon_too_long"]}
            continue
        raw[COUNTER_ICON_OFFSET:COUNTER_ICON_OFFSET + len(icon_bytes)] = icon_bytes
        ordinal = len(private_rows)
        reference = PRIVATE_COUNTER_REFERENCE_BASE | ordinal
        private_rows.append({
            "ordinal": ordinal,
            "source_category": category,
            "source_name_index": view.get("name_index"),
            "name_text": name_text,
            "host_name_index": host_name_index,
            "host_name_indices_with_same_text": name_indices,
            "flags_hex": flags_hex,
            "icon": icon,
            "raw_hex": bytes(raw).hex(),
            "reference_value_u32": reference,
            "reference_hex": "0x%08X" % reference,
            "union_index_hint": len(host_views) + ordinal,
        })
        unique[category] = reference
        entry = dict(entry)
        entry["status"] = "private_category_assigned"
        entry["host_value"] = reference
        entry["private_category_ordinal"] = ordinal
        status[category] = entry
        resolutions[str(category)] = {
            "status": "private_category_assigned",
            "source_view": view,
            "host_name_index": host_name_index,
            "host_name_indices_with_same_text": name_indices,
            "ordinal": ordinal,
            "reference_hex": "0x%08X" % reference,
            "union_index_hint": len(host_views) + ordinal,
            "basis": (
                "the host has no category with this Name text + flags + icon tuple, but its Name "
                "dictionary carries the exact text; the row is emitted with that host Name index "
                "instead of substituting a similar host category"),
        }
    domain = dict(base)
    domain["unique"] = unique
    domain["status"] = status
    domain["unresolved"] = [
        int(k) for k in status
        if str(status[k].get("status")) not in
        ("unique", "unique_without_icon", "private_category_assigned")]
    domain["resolutions"] = resolutions
    domain["private_categories"] = private_rows
    domain["private_category_reference"] = {
        "offset": "+0x58",
        "base": "0x%08X" % PRIVATE_COUNTER_REFERENCE_BASE,
        "ordinal": "reference_value - base",
        "first_union_index": len(host_views),
        "rule": (
            "a private category row's +0x58 carries base+ordinal; the runtime unions the rows by "
            "(source_title, source_category), assigns the index after the native categories and "
            "rewrites +0x58 before the aggregate/UI consumers read it.  The UI loop bound and the "
            "aggregate array capacity still have to cover the appended index"),
    }
    return domain


# ------------------------------------------------------------------------ documents


def model_host_views(path: Path) -> Dict[int, Dict[str, Any]]:
    """Host 0x28 model views from the model-selector evidence document."""
    doc = load_json(path)
    views = (doc.get("host") or {}).get("views") or []
    return {int(view["id"]): view for view in views
            if isinstance(view, dict) and isinstance(view.get("id"), int)}


def counter_host_views(path: Path) -> List[Dict[str, Any]]:
    """Host 0x24 counter-category views from the counter evidence document."""
    doc = load_json(path)
    node = doc.get("counter_domain") if isinstance(doc.get("counter_domain"), dict) else doc
    return [view for view in node.get("host_views") or [] if isinstance(view, dict)]


def load_model_asset_registry(path: Optional[Path]) -> Tuple[Dict[int, Dict[str, Any]], Dict[str, Any]]:
    """Namespaced 0x28 model assets the shared view pipeline materialized.

    The registry is keyed by the source view id and is the only accepted source of a
    private view's token.  Without it a foreign view cannot be emitted, because a bare
    source token would let the native consumer resolve an external ``<stem>.mdr``.
    """
    if path is None:
        return {}, {
            "provided": False,
            "note": ("no --model-asset-registry: every foreign model view is blocked instead of "
                     "being emitted with a bare source token"),
        }
    doc = load_json(path)
    if not isinstance(doc, dict) or doc.get("schema") != AMMO_MODEL_REGISTRY_SCHEMA:
        raise ValueError(
            f"{path}: expected a {AMMO_MODEL_REGISTRY_SCHEMA} document, got "
            f"{doc.get('schema') if isinstance(doc, dict) else type(doc).__name__}")
    by_view: Dict[int, Dict[str, Any]] = {}
    for row in doc.get("rows") or []:
        if not isinstance(row, dict):
            continue
        view_id = row.get("source_view_id")
        if not isinstance(view_id, int) or isinstance(view_id, bool):
            continue
        if view_id in by_view:
            raise ValueError(f"{path}: duplicate source_view_id {view_id}")
        by_view[view_id] = row
    table = doc.get("table") if isinstance(doc.get("table"), dict) else {}
    meta = {
        "provided": True,
        "path": str(path),
        "schema": doc.get("schema"),
        "rows": len(by_view),
        "table": table,
        "token_field_bytes": MODEL_VIEW_TOKEN_SIZE,
        "runtime_ready": doc.get("runtime_ready"),
        "rule": ("a private view row carries the registry's target_token (namespaced aio_cmbs_<stem>) "
                 "in +0x04..+0x23, never the bare source token"),
    }
    geometry_ok = (table.get("first_union_index") is not None
                   and isinstance(table.get("native_row_count"), int))
    if doc.get("rows") and not geometry_ok:
        meta["warning"] = ("the registry carries no complete 0x28 geometry; the producer still reads "
                           "its own host view table for the union start index")
    return by_view, meta


PACK_ASSET_CONTRACT = "data/shared_model_view_pack_assets.json"


def _resolve_materialized(path_value: str, repo_root: Path) -> Path:
    candidate = Path(path_value)
    if candidate.is_absolute():
        return candidate
    return (repo_root / candidate).resolve()


def verify_model_view_chain(model_views: Dict[str, Any],
                            asset_registry: Dict[int, Dict[str, Any]],
                            shared_view_dir: Path) -> Dict[str, Any]:
    """Prove every emitted private 0x28 view has a real, indexed pack asset.

    ``ammo_private_model_views.json`` and the pack's model files travel as one unit: a
    row's ``+0x54`` is ``0x42000000 + ordinal`` and its ``+0x04`` token is the registry's
    namespaced target token, so a row without the staged ``.mdr`` would make the native
    consumer load a file the pack never ships.  Three facts must hold together:

    * the shared producer's ``ammo_model_view_asset_registry.json`` carries the same
      ``source_view_id`` with the same ``target_token`` and ``kind_u32`` as the row;
    * that ``target_model_filename`` is listed in
      ``data/shared_model_view_pack_assets.json``'s ``pack_asset_index`` with the
      ``ammo_view_indices`` table;
    * the indexed source file exists with the declared size and sha256.

    The registry's ordinal / union-index hint is advisory (the runtime unions the demand
    rows and owns the index), so a hint that differs from this run's ordinal is reported,
    not failed.  A row still marked pending is a failure: its token is not bound yet.
    """
    shared_view_dir = Path(shared_view_dir)
    contracts_path = shared_view_dir / PACK_ASSET_CONTRACT
    if not contracts_path.is_file():
        raise SystemExit(
            "model-view chain check needs the shared view producer's "
            f"{PACK_ASSET_CONTRACT}: {contracts_path}")
    contracts = load_json(contracts_path)
    contract = contracts.get("pack_asset_contract") or {}
    if contract.get("consumer_key") != "pack_asset_index":
        raise SystemExit(
            f"{contracts_path}: pack_asset_contract.consumer_key is "
            f"{contract.get('consumer_key')!r}, not 'pack_asset_index'")
    index = contracts.get("pack_asset_index")
    if not isinstance(index, list):
        raise SystemExit(f"{contracts_path}: pack_asset_index is not a list")
    by_target: Dict[str, Dict[str, Any]] = {}
    by_name: Dict[str, List[Dict[str, Any]]] = {}
    for entry in index:
        if not isinstance(entry, dict):
            continue
        target = str(entry.get("target_pack_path") or "").replace("\\", "/")
        by_target[target] = entry
        name = target.rsplit("/", 1)[-1]
        if name:
            by_name.setdefault(name, []).append(entry)

    repo_root = Path(__file__).resolve().parents[1]
    errors: List[Dict[str, Any]] = []
    warnings: List[Dict[str, Any]] = []
    rows_out: List[Dict[str, Any]] = []
    for row in model_views.get("rows") or []:
        view_id = row.get("source_view_id")
        ordinal = row.get("ordinal")
        status = row.get("token_status")
        detail: Dict[str, Any] = {
            "source_view_id": view_id,
            "ordinal": ordinal,
            "union_index_hint": row.get("union_index_hint"),
            "view_token": row.get("view_token"),
        }
        if status:
            detail["status"] = "pending_asset_binding"
            errors.append({**detail, "reason": status})
            rows_out.append(detail)
            continue
        registry_row = asset_registry.get(view_id) if isinstance(view_id, int) else None
        if registry_row is None:
            detail["status"] = "registry_entry_missing"
            errors.append({**detail, "reason": "ammo_model_view_asset_registry"})
            rows_out.append(detail)
            continue
        failed = False
        if registry_row.get("target_token") != row.get("view_token"):
            detail["status"] = "target_token_mismatch"
            failed = True
            errors.append({
                **detail,
                "reason": "registry token differs from the emitted row token",
                "registry_target_token": registry_row.get("target_token"),
            })
        if registry_row.get("kind_u32") != row.get("kind_u32"):
            detail["status"] = "kind_mismatch"
            failed = True
            errors.append({
                **detail,
                "reason": "registry kind differs from the emitted row kind",
                "registry_kind_u32": registry_row.get("kind_u32"),
            })
        pipe_hint = registry_row.get("union_index_hint")
        if pipe_hint != row.get("union_index_hint"):
            warnings.append({
                **detail,
                "reason": ("registry union_index_hint differs from this run's ordinal; the "
                           "runtime unions the demand document, so the document's ordinal "
                           "is authoritative"),
                "registry_union_index_hint": pipe_hint,
            })
        filename = (row.get("asset_binding") or {}).get("target_model_filename") \
            or registry_row.get("target_model_filename")
        detail["target_model_filename"] = filename
        entry = None
        if isinstance(filename, str):
            entry = by_target.get("assets/models/" + filename)
            if entry is None:
                matches = by_name.get(filename) or []
                if len(matches) == 1:
                    entry = matches[0]
        if entry is None:
            detail["status"] = "pack_asset_index_entry_missing"
            errors.append({**detail, "reason": "no pack_asset_index entry for the model"})
            rows_out.append(detail)
            continue
        detail["pack_asset_target"] = entry.get("target_pack_path")
        detail["ammo_view_indices"] = entry.get("ammo_view_indices")
        source_path = _resolve_materialized(str(entry.get("source_materialized_path") or ""),
                                            repo_root)
        if not source_path.is_file():
            detail["status"] = "materialized_asset_missing"
            errors.append({**detail, "reason": str(source_path)})
            rows_out.append(detail)
            continue
        payload = source_path.read_bytes()
        digest = hashlib.sha256(payload).hexdigest()
        if len(payload) != int(entry.get("size_bytes") or -1):
            detail["status"] = "size_mismatch"
            failed = True
            errors.append({**detail, "reason": "stage size differs from the contract"})
        elif digest != entry.get("sha256"):
            detail["status"] = "sha256_mismatch"
            failed = True
            errors.append({**detail, "reason": "stage sha256 differs from the contract"})
        elif failed:
            detail["status"] = "asset_indexed_but_token_mismatch"
        else:
            detail["status"] = "asset_indexed_and_verified"
            detail["sha256"] = digest
        rows_out.append(detail)

    return {
        "schema": "aio.ammo-model-view-asset-verification.v1",
        "runtime_ready": False,
        "shared_view_dir": str(shared_view_dir),
        "contract": str(contracts_path),
        "rows": rows_out,
        "checked": len(rows_out),
        "errors": errors,
        "warnings": warnings,
        "rule": ("the emitted Ammo private view rows, the shared Ammo registry and the "
                 "pack_asset_index entries are one chain; the document's ordinal is the "
                 "authority and every token must resolve to an indexed, byte-verified file"),
    }


def build_documents(args: argparse.Namespace) -> Dict[str, Any]:
    sources = load_sources(args)
    src_rows: Dict[int, bytes] = sources["src_rows"]
    src_views = sources["src_views"]
    src_names: Dict[int, str] = sources["source_names"]

    host_rows = xw.load_capture(str(args.host_capture))
    host_views = xw.load_descriptor_views(str(args.host_desc), str(args.host_desc_supplement))
    host_names = xw.load_name_text(str(args.host_names))
    host_name_text = host_names
    model_host = model_host_views(Path(args.model_selectors))
    counter_host = counter_host_views(Path(args.counters))

    desc_map = xw.build_descriptor_map(
        src_views, host_views, names=(src_names, host_names))
    class38_src, class38_host, class38_meta = xw.load_class38_tables(
        str(args.class38),
        str(args.class38_supplement) if args.class38_supplement else None,
        source_class=sources["class38_source"][0] if sources["class38_source"] else None,
        source_secondary=sources["class38_source"][1] if sources["class38_source"] else None,
        source_origin="canonical_export" if sources["class38_source"] else "capture_file",
    )
    class38_map = xw.build_class38_map(class38_src, class38_host)
    model_domain = xw.build_model_selector_domain(
        str(args.model_selectors), sources["model_source_views"], sources["model_origin"])
    counter_domain = xw.build_counter_domain(
        str(args.counters), sources["source_categories"], sources["counter_origin"])
    asset_registry, asset_registry_meta = load_model_asset_registry(
        Path(args.model_asset_registry) if args.model_asset_registry else None)

    ids, provenance, closures = collect_requests(args)
    smallarm_categories, smallarm_counter_provenance = load_smallarm_counter_categories(
        getattr(args, "smallarm_records", None))
    provenance["smallarm_counter_categories"] = smallarm_counter_provenance
    closed = xw.closure(ids, src_rows, src_views[0])
    missing = sorted(set(ids) - set(src_rows))

    class38_state = resolve_class38_map(
        class38_map, closed, src_rows, class38_host[0], class38_host[1])
    class38_map = class38_state["map"]

    used_model_selectors = {_u32(src_rows[sid], xw.OFF_MODEL) for sid in closed}
    model_domain = resolve_model_domain(
        model_domain, src_rows, host_rows, model_host, desc_map, class38_map,
        counter_domain["unique"], used_model_selectors, asset_registry, asset_registry_meta)
    counter_domain = resolve_counter_domain(
        counter_domain, closed, src_rows, sources["source_categories"],
        counter_host, host_name_text, smallarm_categories)

    reused, ambiguous, private = xw.decide_native_reuse(
        closed, src_rows, host_rows, desc_map, class38_map, model_domain,
        counter_domain["unique"], src_views[0])
    private_ids = [sid for sid in closed if sid not in reused]
    shadow_of = {sid: xw.SHADOW_BASE + i for i, sid in enumerate(private_ids)}
    host_of: Dict[int, int] = dict(shadow_of)
    host_of.update({sid: entry["host_ammo_id"] for sid, entry in reused.items()})
    tokens = xw.assign_tokens(src_rows, host_rows, private_ids)

    # +0x04 is the Ammo row's own Name index in the *source* dictionary; the pack appends the
    # source strings after the original host entries, so the emitted private rows carry the host
    # slot for the same text.  Loaded here because the blocker fixpoint below already needs it.
    namespace_by_source = xw.load_name_namespace(
        str(args.name_namespace) if args.name_namespace else None)

    blocked: Set[int] = set()
    while True:
        newly: Set[int] = set()
        for sid in private_ids:
            _, record = xw.convert_row(
                sid, src_rows[sid], host_of, desc_map, class38_map, model_domain,
                counter_domain["unique"], tokens, src_views[0], blocked,
                None, namespace_by_source)
            if record["reasons"] and sid not in blocked:
                newly.add(sid)
        if not newly:
            break
        blocked.update(newly)

    ammo_by_descriptor: Dict[int, List[int]] = {}
    used_descriptor_ids: List[int] = []
    for sid in private_ids:
        if sid in blocked:
            continue
        desc_id = _u32(src_rows[sid], xw.OFF_DESCRIPTOR)
        used_descriptor_ids.append(desc_id)
        ammo_by_descriptor.setdefault(desc_id, []).append(sid)

    plans_doc, plan_rows = xw.load_descriptor_plans(
        str(args.descriptor_plans) if args.descriptor_plans else None)
    private_descriptors, private_descriptor_refs, _descriptor_gaps = (
        xw.prepare_private_descriptor_rows(
            used_descriptor_ids, src_views[0], host_views[0], desc_map, plan_rows,
            str(args.descriptor_plans) if args.descriptor_plans else None,
            src_names, host_names, ammo_by_descriptor, namespace_by_source))

    records: List[Dict[str, Any]] = []
    native_rows: List[Dict[str, Any]] = []
    for sid in closed:
        if sid in reused:
            entry = reused[sid]
            records.append({
                "source_id": sid,
                "status": "native_row_reused",
                "decision": "native_row_reused",
                "host_ammo_id": entry["host_ammo_id"],
                "emitted_private_row": False,
                "reasons": [],
                "details": {"reuse": {
                    "differing_offsets": entry["differing_offsets"],
                    "identity": entry["identity"],
                    "next_host": entry["next_host"],
                    "linked_source": entry["linked_source"],
                    "linked_host": entry["linked_host"],
                    "domains": entry["domains"],
                }},
                "edits": [],
                "reference_rewrite": {
                    "field": "ammo inventory / chain reference",
                    "from": sid,
                    "to": entry["host_ammo_id"],
                },
                "referenced_by": referenced_by(sid, provenance),
            })
            continue
        converted, record = xw.convert_row(
            sid, src_rows[sid], host_of, desc_map, class38_map, model_domain,
            counter_domain["unique"], tokens, src_views[0], blocked,
            private_descriptor_refs, namespace_by_source)
        record["referenced_by"] = referenced_by(sid, provenance)
        if sid in ambiguous:
            record["details"]["native_reuse_ambiguity"] = ambiguous[sid]
        records.append(record)
        if converted is None:
            continue
        native_row = {
            "host_ammo_id": record["host_ammo_id"],
            # The converted row's source identity. The host id and the +0x10
            # token are both reassigned by this conversion, so neither can be
            # used to recover the source Ammo row; the mortar profile's
            # same-run resolver needs this explicit pair.
            "source_ammo_id": sid,
            "host_persistent_key": tokens[sid]["token"],
            "raw_hex": converted.hex(),
        }
        descriptor_ref = private_descriptor_refs.get(_u32(src_rows[sid], xw.OFF_DESCRIPTOR))
        if descriptor_ref is not None:
            native_row["descriptor_reference_ordinal"] = descriptor_ref["descriptor_ordinal"]
            native_row["descriptor_source_id"] = descriptor_ref["source_descriptor_id"]
        model_ref = model_domain["unique"].get(_u32(src_rows[sid], xw.OFF_MODEL))
        if isinstance(model_ref, int) and model_ref >= PRIVATE_MODEL_VIEW_REFERENCE_BASE:
            record["details"].setdefault("model_selector", {})
            record["details"]["model_selector"]["private_view_reference"] = "0x%08X" % model_ref
        counter_ref = counter_domain["unique"].get(_u32(src_rows[sid], xw.OFF_COUNTER))
        if isinstance(counter_ref, int) and counter_ref >= PRIVATE_COUNTER_REFERENCE_BASE:
            record["details"].setdefault("counter", {})
            record["details"]["counter"]["private_category_reference"] = "0x%08X" % counter_ref
        native_rows.append(native_row)

    status_counts: Dict[str, int] = {}
    reason_counts: Dict[str, int] = {}
    for record in records:
        status_counts[record["status"]] = status_counts.get(record["status"], 0) + 1
        for reason in record["reasons"]:
            reason_counts[reason] = reason_counts.get(reason, 0) + 1

    model_views_doc = build_model_view_document(model_domain, model_host, asset_registry_meta)
    counter_categories_doc = build_counter_document(counter_domain, counter_host)
    model_view_row_coherence = verify_model_view_row_coherence(
        records, native_rows, model_views_doc)
    private_descriptors["model_view_extension"] = model_views_doc
    private_descriptors["counter_category_extension"] = counter_categories_doc

    status_by_id = {record["source_id"]: record for record in records}
    source_records = {
        "total": len(src_rows),
        "in_closure": len(closed),
        "converted_rows": sum(1 for r in records
                              if r["status"] in ("shadow_row_assigned", "native_row_reused")),
        "converted_private_rows": status_counts.get("shadow_row_assigned", 0),
        "native_rows_reused": status_counts.get("native_row_reused", 0),
        "blocked_rows": status_counts.get("blocked", 0),
        "outside_closure_rows": len(src_rows) - len(closed),
        "not_in_closure_ids": sorted(set(src_rows) - set(closed)),
        "unconverted_count": sum(1 for r in records if r["status"] == "blocked"),
        "rows": [{
            "source_index": sid,
            "in_closure": sid in set(closed),
            "conversion_status": (status_by_id.get(sid) or {}).get("status", "not_in_closure"),
            "raw_size": len(src_rows[sid]),
            "raw_sha256": hashlib.sha256(src_rows[sid]).hexdigest(),
        } for sid in sorted(src_rows)],
    }

    unresolved_ids = sorted(set(closed) - {
        r["source_id"] for r in records
        if r["status"] in ("shadow_row_assigned", "native_row_reused")})
    pending_selectors = {
        int(view_id) for view_id, entry in (model_domain.get("resolutions") or {}).items()
        if str(entry.get("status")) == "pending_asset_registry"}
    pending_binding_ids = sorted(
        record["source_id"] for record in records
        if record["status"] == "blocked"
        and list(record.get("reasons") or []) == ["blocked:model_selector_map"]
        and _u32(src_rows[record["source_id"]], xw.OFF_MODEL) in pending_selectors)
    unresolved_after_binding = sorted(set(unresolved_ids) - set(pending_binding_ids))
    native_map: Dict[str, Dict[str, Any]] = {}
    for record in records:
        status = str(record.get("status"))
        host_id = record.get("host_ammo_id")
        blocked_reasons = [str(reason) for reason in (record.get("reasons") or [])]
        blocked = status != "native_row_reused" and (
            status != "shadow_row_assigned" or bool(blocked_reasons))
        if not blocked and not (isinstance(host_id, int) and host_id):
            blocked = True
            blocked_reasons = blocked_reasons or ["crosswalk_record_has_no_host_ammo_id"]
        descriptor = (record.get("details") or {}).get("descriptor") or {}
        native_map[str(record["source_id"])] = {
            "source_ammo_id": record["source_id"],
            "status": status,
            "host_ammo_id": host_id,
            "shadow_row": status == "shadow_row_assigned",
            "emitted_private_row": status == "shadow_row_assigned",
            "blocked": blocked,
            "blocked_reasons": blocked_reasons,
            "source_descriptor_id": descriptor.get("source_id"),
            "host_descriptor_id": descriptor.get("host_id"),
            "pending_model_binding": record["source_id"] in pending_binding_ids,
        }
    for sid in missing:
        # A requested id with no source row blocks its caller honestly instead of looking
        # like an unmentioned id the primary producer might resolve elsewhere.
        native_map[str(sid)] = {
            "source_ammo_id": sid,
            "status": "source_row_missing",
            "host_ammo_id": None,
            "shadow_row": False,
            "emitted_private_row": False,
            "blocked": True,
            "blocked_reasons": ["source_row_missing"],
            "source_descriptor_id": None,
            "host_descriptor_id": None,
        }

    crosswalk = {
        "schema": "aio.ammo-crosswalk.v1",
        "source_input": {
            "mode": sources["mode"],
            "source_meta": sources["source_meta"],
            "source_export_dir": (sources["source_meta"].get("export_dir")
                                  if sources["mode"] == "canonical_export" else None),
            "source_capture": (str(args.src_capture) if args.src_capture else None),
            "host_evidence": {
                "rows": str(args.host_capture),
                "descriptor_views": str(args.host_desc),
                "descriptor_supplement": str(args.host_desc_supplement),
                "class38_supplement": str(args.class38_supplement) if args.class38_supplement else None,
                "names": str(args.host_names),
            },
        },
        "root_driven": {
            "request_provenance": provenance,
            "requested_ids": sorted(ids),
            "missing_source_rows": missing,
            "closure_count": len(closed),
            "closure_ids": closed,
            "root_closures": closures,
            "fixed_smallarm_list": False,
            "rule": (
                "requests are the union of the closure vehicles' inventory slots, the requested "
                "primary rows' slot ids, the D38/D40 packet terminal ids, the type_tag 9 support "
                "payload Ammo pairs and explicit ids; the closure then follows +0x64 and +0x48. "
                "No title-wide Ammo id constant is used."),
        },
        "source_records": source_records,
        "host_capture": str(args.host_capture),
        "shadow_base": xw.SHADOW_BASE,
        "source_row_count": len(src_rows),
        "host_row_count": len(host_rows),
        "closure": {"count": len(closed), "ids": closed, "provenance": provenance},
        "status_counts": status_counts,
        "blocked_reason_counts": reason_counts,
        "records": records,
        "ammo_id_map": native_map,
        "descriptor_map": {str(k): v for k, v in sorted(desc_map.items())},
        "private_descriptors": private_descriptors,
        "class38_map": {
            "table": class38_meta,
            "map": {str(k): v for k, v in sorted(class38_map.items())},
            "resolutions": class38_state["resolutions"],
        },
        "model_selector_domain": model_domain,
        "counter_domain": counter_domain,
        "native_reuse": {
            "rule": (
                "the base crosswalk rule: every payload byte outside +0x00 and +0x64 compared, "
                "including +0x04 and +0x54; a row whose serial differs stays private"),
            "reused": [
                {"source_id": sid, "host_ammo_id": entry["host_ammo_id"],
                 "differing_offsets": entry["differing_offsets"], "domains": entry["domains"]}
                for sid, entry in sorted(reused.items())],
            "ambiguous": {str(k): v for k, v in sorted(ambiguous.items())},
            "private": {str(k): v for k, v in sorted(private.items())},
            "private_row_count": len(native_rows),
            "reused_row_count": len(reused),
        },
        "global_gaps": [
            {"id": "class38_self_index_unread",
             "detail": ("candidate class rows are content-identical outside +0x00; no captured "
                        "consumer reference reads that self index")},
            {"id": "model_view_capacity",
             "detail": ("the native 0x28 view table ends at index 31 and the memory after it holds "
                        "another structure; installing private views requires relocating/extending "
                        "the table and rebasing the four read sites")},
            {"id": "counter_capacity",
             "detail": ("an appended counter category needs the UI loop end and aggregate array "
                        "capacity extended; the data row alone is not displayed")},
        ],
        "runtime_ready": False,
    }
    native = {
        "schema": "aio.ammo-native-rows.v2",
        "host_row_stride_bytes": xw.ROW_STRIDE,
        "shadow_base": xw.SHADOW_BASE,
        "descriptor_reference": {
            "offset": "+0x14",
            "encoding": "pack_descriptor_reference_u32",
            "base": "0x%08X" % xw.PRIVATE_DESCRIPTOR_REFERENCE_BASE,
            "ordinal_limit": xw.PRIVATE_DESCRIPTOR_ORDINAL_MAX,
            "index_allocation": "runtime_cross_pack_union",
            "private_descriptor_document": "ammo_private_descriptor_rows.json",
            "rule": (
                "a row bound to a private descriptor carries base+descriptor_ordinal at +0x14; the "
                "runtime resolves it before any descriptor consumer reads it"),
        },
        "rows": native_rows,
    }
    report = {
        "schema": "aio.ammo.root-producer-report.v1",
        "runtime_ready": False,
        "mode": sources["mode"],
        "requests": provenance,
        "requested_ids": sorted(ids),
        "missing_source_rows": missing,
        "closure_count": len(closed),
        "status_counts": status_counts,
        "blocked_reason_counts": reason_counts,
        "private_rows": len(native_rows),
        "native_reused_rows": len(reused),
        "unresolved_closure_ids": unresolved_ids,
        "unresolved_after_model_binding": unresolved_after_binding,
        "pending_model_binding_rows": pending_binding_ids,
        "private_model_views": len(model_domain["private_views"]),
        "private_counter_categories": len(counter_domain["private_categories"]),
        "private_descriptor_rows": len(private_descriptors.get("rows") or []),
        "ammo_id_map": native_map,
        "descriptor_references": {
            str(row["source_descriptor_id"]): {
                "ordinal": row["descriptor_ordinal"],
                "reference_hex": row["descriptor_reference_hex"],
                "source_ammo_ids": row["source_ammo_ids"],
            } for row in private_descriptors.get("rows") or []},
        "model_view_references": [
            {"source_view_id": row["source_view_id"], "ordinal": row["ordinal"],
             "reference_hex": row["reference_hex"], "union_index_hint": row["union_index_hint"],
             "view_token": row.get("view_token"),
             "target_model_filename": (row.get("asset_binding") or {}).get(
                 "target_model_filename")}
            for row in model_domain["private_views"]],
        "model_asset_registry": asset_registry_meta,
        "model_view_pending_asset_binding": sum(
            1 for row in model_domain["private_views"] if row.get("token_status")),
        "model_view_pending_asset_registry": [
            {"source_view_id": row["source_view_id"], "ordinal": row["ordinal"],
             "reference_hex": row["reference_hex"], "union_index_hint": row["union_index_hint"],
             "token": row.get("token"), "token_status": row.get("token_status"),
             "reason": ((model_domain.get("resolutions") or {}).get(str(row["source_view_id"]))
                        or {}).get("reason")}
            for row in model_domain["private_views"] if row.get("token_status")],
        "model_view_blocked": {
            str(view_id): entry for view_id, entry in sorted(
                (model_domain.get("resolutions") or {}).items())
            if str(entry.get("status")) == "blocked"},
        "model_view_row_coherence": {
            "schema": model_view_row_coherence["schema"],
            "checked_rows": model_view_row_coherence["checked_rows"],
            "errors": model_view_row_coherence["errors"],
            "rule": model_view_row_coherence["rule"],
        },
        "counter_references": [
            {"source_category": row["source_category"], "ordinal": row["ordinal"],
             "reference_hex": row["reference_hex"], "union_index_hint": row["union_index_hint"]}
            for row in counter_domain["private_categories"]],
    }
    unresolved_packets = list(
        ((provenance.get("closure_ammo_packets") or {}).get("unresolved_packet_ids")) or [])
    report["unresolved_closure_packet_ids"] = unresolved_packets
    selection = {
        "schema": "aio.ammo.root-selection.v1",
        "runtime_ready": False,
        "requested_ids": sorted(ids),
        "closure_ids": closed,
        "status_by_id": {str(r["source_id"]): r["status"] for r in records},
        "request_provenance": provenance,
        "ammo_id_map": native_map,
        "unresolved_closure_packet_ids": unresolved_packets,
        "rule": (
            "this is the Ammo selection the declared roots actually need: the union of the closure "
            "vehicles' inventory slots, the requested primary rows' slot ids, the root personnel "
            "bindings' terminal Ammo rows (including the closure's ammo_packet needs resolved "
            "through those bindings), the type_tag 9 support payload Ammo pairs and explicit ids, "
            "closed over +0x64 and +0x48.  A closure packet id is never used as an Ammo id."),
    }
    return {
        "crosswalk": crosswalk,
        "native": native,
        "private_descriptors": private_descriptors,
        "model_views": model_views_doc,
        "model_view_row_coherence": model_view_row_coherence,
        "counter_categories": counter_categories_doc,
        "report": report,
        "selection": selection,
        "unresolved_ids": unresolved_ids,
        "unresolved_after_binding": unresolved_after_binding,
        "pending_binding_ids": pending_binding_ids,
        "unresolved_packets": unresolved_packets,
        "missing": missing,
    }


def counter_domain_view_host(counter_domain: Dict[str, Any],
                             args: argparse.Namespace) -> List[Dict[str, Any]]:
    """Host category views the counter resolution must index; read back from the evidence doc."""
    doc = load_json(Path(args.counters))
    node = doc.get("counter_domain") if isinstance(doc.get("counter_domain"), dict) else doc
    views = node.get("host_views") or []
    return [view for view in views if isinstance(view, dict)]


def build_model_view_document(model_domain: Dict[str, Any],
                              host_views: Dict[int, Dict[str, Any]],
                              asset_registry_meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    native_max = max(host_views) if host_views else -1
    return {
        "schema": "aio.ammo-private-model-views.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "table_base": "0x00AD9854",
        "row_stride_bytes": MODEL_VIEW_STRIDE,
        "native_row_count": native_max + 1,
        "native_max_index": native_max,
        "first_union_index": native_max + 1,
        "view_layout": {
            "kind_offset": "+0x00",
            "token_offset": "+0x04",
            "token_end": "+0x23",
            "trailing_dword_offset": "+0x24",
            "token_field_bytes": MODEL_VIEW_TOKEN_SIZE,
            "token_max_chars": MODEL_VIEW_TOKEN_MAX_BYTES,
        },
        "consumed": {
            "kind": "+0x00..+0x03",
            "token": "+0x04..NUL",
            "trailing_dword": (
                "no captured reference reads +0x24; the native 1..31,0 values are not a "
                "proven successor chain"),
        },
        "token_policy": {
            "row_token": "namespaced target_token from the shared pack-asset registry",
            "demand_token": "row.token stays the bare source stem the shared view producer reads",
            "encoding": "latin-1, NUL-terminated inside +0x04..+0x23",
            "why": ("a bare source token would make the native 0x28 consumer load <stem>.mdr from "
                    "the host search path, where an installed third-party mod can shadow it"),
        },
        "asset_registry": asset_registry_meta,
        "read_sites": MODEL_VIEW_READ_SITES,
        "ammo_row_reference": model_domain["private_view_reference"],
        "used_selectors": model_domain.get("used_selectors") or [],
        "pending_asset_binding": [
            {"source_view_id": row["source_view_id"], "ordinal": row["ordinal"],
             "token": row.get("token"), "token_status": row.get("token_status")}
            for row in model_domain["private_views"] if row.get("token_status")],
        "rows": model_domain["private_views"],
        "limits": [
            "The native 0x28 view table ends at index 31 and the following bytes are another "
            "structure; the table must be relocated/extended and the five disp32 sites (four "
            "functions; the token site is base+4) rebased by the installer.",
            "The trailing dword (+0x24) is not read by any captured consumer; private rows "
            "carry 0. Do not treat the native 1..31,0 values as a proven successor chain.",
            "The row token is the namespaced aio_cmbs_<stem> asset token, not the bare source "
            "stem; the demand document keeps the source stem so the shared view producer stays "
            "the single asset allocator.",
            "No game process ran; these rows are not installed.",
        ],
    }


def verify_model_view_row_coherence(records: Sequence[Dict[str, Any]],
                                    native_rows: Sequence[Dict[str, Any]],
                                    model_views_doc: Dict[str, Any]) -> Dict[str, Any]:
    """Check one run's own outputs describe the same 0x28 row for every Ammo row.

    The crosswalk edit, the emitted 108-byte row and the private-view document are three
    views of one decision.  For a private selector the row's ``+0x54`` must be
    ``0x42000000 + ordinal`` and that ordinal must be a view row this run emitted; for a
    native selector the crosswalk's recorded host value must be the row's own ``+0x54``.
    A mismatch means the pack would index a view row this run did not write.  The Ammo
    row carries no model token of its own (its ``+0x04`` is not a view field), so the
    token is checked against the registry by ``verify_model_view_chain`` instead.
    """
    base = PRIVATE_MODEL_VIEW_REFERENCE_BASE
    native_max = int(model_views_doc.get("native_max_index") or 0)
    by_host = {int(row["host_ammo_id"]): row for row in native_rows}
    views = {int(row["ordinal"]): row for row in model_views_doc.get("rows") or []}
    errors: List[Dict[str, Any]] = []
    checked = 0
    for record in records:
        if record.get("status") != "shadow_row_assigned":
            continue
        host_id = record.get("host_ammo_id")
        row = by_host.get(host_id) if isinstance(host_id, int) else None
        if row is None:
            continue
        raw = bytes.fromhex(row["raw_hex"])
        selector = _u32(raw, xw.OFF_MODEL)
        detail = (record.get("details") or {}).get("model_selector") or {}
        checked += 1
        if selector >= base:
            ordinal = selector - base
            view = views.get(ordinal)
            if view is None:
                errors.append({"source_id": record.get("source_id"),
                               "host_ammo_id": host_id, "selector": "0x%08X" % selector,
                               "reason": "private selector names no emitted view ordinal"})
                continue
            expected = "0x%08X" % selector
            if detail.get("private_view_reference") != expected:
                errors.append({"source_id": record.get("source_id"),
                               "host_ammo_id": host_id, "selector": expected,
                               "reason": "crosswalk does not record the row's private view reference",
                               "crosswalk_reference": detail.get("private_view_reference")})
        else:
            if selector and selector > native_max:
                errors.append({"source_id": record.get("source_id"),
                               "host_ammo_id": host_id, "selector": selector,
                               "reason": "selector is outside the native view table"})
            if detail.get("host_value") != selector:
                errors.append({"source_id": record.get("source_id"),
                               "host_ammo_id": host_id, "selector": selector,
                               "reason": "crosswalk host_value differs from the emitted row",
                               "crosswalk_host_value": detail.get("host_value")})
    return {
        "schema": "aio.ammo-model-view-row-coherence.v1",
        "runtime_ready": False,
        "checked_rows": checked,
        "errors": errors,
        "rule": ("the crosswalk edit, the emitted Ammo row and the private-view document "
                 "are one decision; +0x54 and +0x04 must agree with the view row the "
                 "document allocates"),
    }


def build_counter_document(counter_domain: Dict[str, Any],
                           host_views: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "schema": "aio.ammo-private-counter-categories.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "table_base": "0x00ADA804",
        "row_stride_bytes": COUNTER_STRIDE,
        "view_size_bytes": COUNTER_VIEW_SIZE,
        "trailing_dword_offset": "+0x20",
        "native_row_count": len(host_views),
        "native_max_index": len(host_views) - 1,
        "first_union_index": len(host_views),
        "view_layout": {
            "name_index_offset": "+0x00",
            "flags_offset": "+0x04",
            "icon_offset": "+0x07",
            "trailing_dword_offset": "+0x20",
        },
        "consumers": COUNTER_UI_CONSUMER,
        "ammo_row_reference": counter_domain["private_category_reference"],
        "rows": counter_domain["private_categories"],
        "limits": [
            "The native category table ends at index 37 and the memory after it is another "
            "structure; the table must be extended and both UI compare immediates advanced by "
            "0x24 (0x00732E41: 0xADAD61->0xADAD85; 0x007331F5: 0xADAD63->0xADAD87), otherwise "
            "the row is not displayed.",
            "The dword at +0x20 is not read by any captured consumer; native values 1..37 then "
            "0x2EE are not a proven successor chain. Private rows carry 0.",
            "The row is keyed by the host Name dictionary text (Igla-S -> host index 1135), not by "
            "a similar host category.",
            "No game process ran; these rows are not installed.",
        ],
    }


def referenced_by(source_id: int, provenance: Dict[str, Any]) -> List[str]:
    out: List[str] = []
    inventory = (provenance.get("vehicle_inventory", {}) or {}).get(
        "inventory_by_vehicle") or {}
    if any(source_id in ids for ids in inventory.values()):
        out.append("stage2_inventory")
    if any(source_id in ids for ids in
           (provenance.get("primary_slots", {}).get("ids_by_projection") or {}).values()):
        out.append("primary_ammo_slots")
    for doc in (provenance.get("personnel_terminals", {}).get("documents") or []):
        if source_id in (doc.get("terminal_ids") or []):
            out.append("personnel_packet_terminals")
            break
        if source_id in (doc.get("need_terminal_ids") or []):
            out.append("personnel_packet_needs")
            break
    if source_id in (provenance.get("explicit_ammo_ids") or []):
        out.append("explicit")
    if source_id in (provenance.get("tag9_support_demand_ids") or []):
        out.append("tag9_support_payload")
    packets = provenance.get("closure_ammo_packets") or {}
    if any(source_id in terminals for terminals in (packets.get("resolved_terminals") or {}).values()):
        out.append("closure_ammo_packets")
    return out


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--source-export-dir", type=Path,
                        help="canonical cmx2-aio-source-fields/v1 export (production path)")
    parser.add_argument("--src-capture", type=Path, help="legacy evidence source capture")
    parser.add_argument("--src-desc", type=Path, help="legacy source descriptor views")
    parser.add_argument("--src-names", type=Path,
                        default=ROOT / "db/dictionaries/cmbs_names.json")
    parser.add_argument("--host-capture", type=Path,
                        default=ROOT / "db/derived/equipment/cmsf2_ammo_ghidra.json")
    parser.add_argument("--host-desc", type=Path,
                        default=ROOT / "db/derived/equipment/cmsf2_ammo_descriptor_views_wave32.json")
    parser.add_argument("--host-desc-supplement", type=Path,
                        default=ROOT / "db/derived/equipment/cmsf2_ammo_descriptor_supplement_wave32.json")
    parser.add_argument("--host-names", type=Path,
                        default=ROOT / "db/dictionaries/cmsf2_names.json")
    parser.add_argument("--class38", type=Path,
                        default=ROOT / "db/derived/equipment/cmbs_ammo_class38_wave33.json")
    parser.add_argument("--class38-supplement", type=Path,
                        default=ROOT / ".tmp/AmmoBlockedImpl-20261105/cmsf2_ammo_class38_supplement.json")
    parser.add_argument("--model-selectors", type=Path,
                        default=ROOT / "db/derived/equipment/cmbs_ammo_model_selectors.json")
    parser.add_argument("--counters", type=Path,
                        default=ROOT / "db/derived/equipment/cmbs_ammo_counters_wave31.json")
    parser.add_argument("--descriptor-plans", type=Path,
                        default=ROOT / "db/derived/equipment/ammo_physical_descriptor_plans.json")
    parser.add_argument("--name-namespace", type=Path)
    parser.add_argument("--model-asset-registry", type=Path,
                        help="aio.cmx2.ammo-model-view-asset-registry.v1 document from "
                             "materialize_cmbs_primary_models.py --shared-view-assets; supplies the "
                             "namespaced aio_cmbs_<stem> token for every private 0x28 view")
    parser.add_argument("--verify-shared-view-dir", type=Path,
                        help="shared view producer output to verify the emitted private 0x28 "
                             "views against (data/shared_model_view_pack_assets.json + the "
                             "registry + the staged model bytes); a mismatch is a hard failure")
    parser.add_argument("--stage2", type=Path,
                        default=ROOT / "db/derived/materialized_vehicles/cmbs_stage2.json")
    parser.add_argument("--primary-slots", type=Path,
                        default=ROOT / "db/derived/equipment/primary_ammo_slot_bindings.json")
    parser.add_argument("--primary-request", type=Path, action="append",
                        help="primary weapon request document; required_source_primary_rows and "
                             "requests[].resolved_source_primary_rows feed the slot projections "
                             "(repeatable)")
    parser.add_argument("--primary-scope-demand", type=Path, action="append",
                        help="primary producer demand document "
                             "(aio.cmx2.primary-producer-demand.v1); its typed "
                             "required_source_primary_rows join the primary scope exactly as the "
                             "primary producer computed it for the same roots (repeatable).  The "
                             "family-wide 56-row projection list stays out of scope")
    parser.add_argument("--class1-descriptors", type=Path, action="append",
                        help="station class-1 descriptor document; only the descriptors the "
                             "passed closures' needed_station_descriptor_ids name contribute a "
                             "payload ordinal (repeatable)")
    parser.add_argument("--appearance-conditions", type=Path, action="append",
                        help="appearance-condition document; every condition ordinal of the "
                             "root-referenced appearance results joins the primary scope, "
                             "whether the row was emitted or is still blocked (repeatable)")
    parser.add_argument("--primary-source-index", type=int, action="append",
                        help="explicit source primary row ordinal for the slot projections "
                             "(repeatable; the documents above are the normal scope source)")
    parser.add_argument("--personnel-bindings", type=Path, action="append",
                        help="root personnel packet-binding document "
                             "(aio.cmx2.root-personnel-rows.v1 or "
                             "aio.cmx2.root-personnel-ammo-demands.v1); terminal_source_ammo_id is "
                             "the requested Ammo id and source_packet_id feeds packet resolution "
                             "(repeatable)")
    parser.add_argument("--closure", type=Path, action="append",
                        help="root closure document; needed_vehicle_ids filters stage2 (repeatable)")
    parser.add_argument("--ammo-id", type=int, action="append",
                        help="explicit extra source Ammo id (repeatable)")
    parser.add_argument("--support-demand", type=Path, action="append",
                        help="aio.cmx2.tag9-support-ammo-demands.v1 document(s) from the same "
                             "run; every type_tag 9 payload (Ammo row, count factor) pair of the "
                             "root closure's selectors joins the request set (repeatable)")
    parser.add_argument("--mortar-demand", type=Path, action="append",
                        help="aio.cmx2.mortar-ammo-demands.v1 document(s) from the same run; "
                             "every class-3 mortar profile slot's source Ammo id of this "
                             "root's vehicle scope joins the request set (repeatable)")
    parser.add_argument("--smallarm-records", type=Path, action="append",
                        help="aio.cmx2.smallarm-records.v1 document(s) from the same run; every "
                             "demanded row's source_head.counter_category_raw joins the counter "
                             "domain so the smallarm consumer's +0x174 demand is produced too")
    parser.add_argument("--allow-unresolved", action="store_true",
                        help="write the documents even when a requested id is missing or blocked")
    args = parser.parse_args(argv)

    documents = build_documents(args)
    out_dir: Path = args.out_dir
    verification: Optional[Dict[str, Any]] = None
    if args.verify_shared_view_dir is not None:
        registry_path = args.model_asset_registry
        if registry_path is None:
            registry_path = (Path(args.verify_shared_view_dir) / "data"
                             / "ammo_model_view_asset_registry.json")
        registry, _registry_meta = load_model_asset_registry(registry_path)
        verification = verify_model_view_chain(
            documents["model_views"], registry, args.verify_shared_view_dir)
        documents["report"]["model_view_asset_verification"] = {
            key: verification[key]
            for key in ("schema", "shared_view_dir", "contract", "checked", "errors",
                        "warnings", "rule")}
    write_json(out_dir / "ammo_native_rows.json", documents["native"])
    write_json(out_dir / "ammo_private_descriptor_rows.json", documents["private_descriptors"])
    write_json(out_dir / "ammo_crosswalk.json", documents["crosswalk"])
    write_json(out_dir / "ammo_private_model_views.json", documents["model_views"])
    write_json(out_dir / "ammo_private_counter_categories.json", documents["counter_categories"])
    write_json(out_dir / "ammo_request_selection.json", documents["selection"])
    write_json(out_dir / "ammo_producer_report.json", documents["report"])
    if verification is not None:
        write_json(out_dir / "ammo_model_view_asset_verification.json", verification)
    write_json(out_dir / "ammo_model_view_row_coherence.json",
               documents["model_view_row_coherence"])

    summary = {
        "closure": documents["report"]["closure_count"],
        "private_rows": documents["report"]["private_rows"],
        "native_reused": documents["report"]["native_reused_rows"],
        "blocked": documents["report"]["status_counts"].get("blocked", 0),
        "private_model_views": documents["report"]["private_model_views"],
        "private_counter_categories": documents["report"]["private_counter_categories"],
        "missing_source_rows": documents["missing"],
        "unresolved_closure_ids": documents["unresolved_ids"],
        "unresolved_after_model_binding": documents["unresolved_after_binding"],
        "pending_model_binding_rows": documents["pending_binding_ids"],
        "unresolved_closure_packet_ids": documents["unresolved_packets"],
        "model_view_row_coherence_errors": len(
            documents["model_view_row_coherence"]["errors"]),
    }
    if verification is not None:
        summary["model_view_asset_errors"] = len(verification["errors"])
        summary["model_view_asset_warnings"] = len(verification["warnings"])
    print(json.dumps(summary))
    if documents["model_view_row_coherence"]["errors"]:
        return 1
    if verification is not None and verification["errors"]:
        return 1
    if ((documents["missing"] or documents["unresolved_after_binding"]
         or documents["unresolved_packets"]) and not args.allow_unresolved):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
