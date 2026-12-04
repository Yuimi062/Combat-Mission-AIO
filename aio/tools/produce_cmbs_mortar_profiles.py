#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Produce the CMBS class-3 mortar Ammo demand, profiles and private descriptors.

The producer has two passes over the same scope:

**Demand pass** (``--demand-only``, needs no host binary and no Ammo crosswalk)

* resolves the scope vehicles: explicit ``--demand-vehicle-ids`` and/or the
  ``needed_vehicle_ids`` of ``--closure`` documents, and only those rows when
  neither is given is the whole supplied stage-1 set the scope (and then it is
  labelled ``whole_source_title``, never a pinned root scope),
* reads their raw station lists through ``source_station_records``' native
  scanner (``+0x16C6``, 20 slots, first-zero terminator),
* reads the referenced source descriptor rows and keeps the class-3 ones whose
  ``+0x12`` payload is the source profile index,
* reads every selected profile row's ``+0x1C`` ``(Ammo id, float)`` list with
  the captured source offsets, and
* writes ``aio.cmx2.mortar-ammo-demands.v1``: the scope's real CMBS.Ammo row
  demand with every profile/descriptor/vehicle/station-slot provenance.  A
  scope that reaches no class-3 descriptor is a legitimate empty demand; a
  class-3 profile reached by an out-of-scope vehicle is reported only under
  ``out_of_scope`` and is never this scope's required row.

The document feeds the same run's unified Ammo demand (the existing
``produce_root_ammo_records.py`` request set), so the final crosswalk carries
exactly the rows the mortar consumer will read.

**Conversion pass** (the normal invocation)

* reads the run's referenced station descriptors from the scoped raw vehicle
  rows,
* converts each required source profile row to the host 0x150-byte row with the
  captured consumer fields (type, count, the (Ammo id, float) list,
  weight/support values, the embedded NUL name and the +0x11C sub-record),
* binds every Ammo id through the same-run approved crosswalk (never same
  number, never a native row substitution),
* resolves the +0x08 Name ordinal into the host Name namespace,
* assigns the identity-sorted private union row and 16-bit stream key preview
  that the standalone union module re-assigns at load,
* appends one private class-3 station descriptor per converted descriptor,
  renumbering the existing private rows in descriptor-id order so a fresh
  canonical preparation produces the same ordinals, and
* writes the runtime pack document and a merged source-stage document for the
  vehicle converter / pack projection.

A required profile that the same-run crosswalk cannot bind is never a silent
success: its descriptor/profile/vehicle identity and the unmapped Ammo ids stay
in ``producer_report.json`` (``class3_descriptors``, ``required_profiles``),
the merged station document keeps a typed gap for its descriptor, no private
row/profile reference is emitted for it, and the pass exits 1.  Only a scope
with no class-3 descriptor at all exits 0 as an empty document.

It does not install, inject, deploy, or launch anything.  The isolated harness
is a separate throwaway driver.
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

AIO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(AIO_ROOT / "tools"))

import source_station_records
import station_payload_domain
from vehicle_row_crosswalk import Image, load_ammo_crosswalk

SCHEMA = "aio.cmx2.station-mortar-profiles.v1"
DEMAND_SCHEMA = "aio.cmx2.mortar-ammo-demands.v1"
REPORT_SCHEMA = "aio.cmbs.mortar-profile-production-report.v1"
STATION_DOCUMENT_SCHEMA = "aio.station-private-descriptors.v2"


def _u32(buf: bytes, offset: int) -> int:
    return struct.unpack_from("<I", buf, offset)[0]


def _load_raw_vehicle_rows(path: Path) -> Dict[int, bytes]:
    """The stage-1 rows keyed by source index, raw bytes only.

    The raw row (never the normalized ``effective_hex``) is the station-list
    source ``source_station_records`` declares authoritative.
    """
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    rows: Dict[int, bytes] = {}
    for row in data.get("rows") or []:
        source_id = int(row["id"])
        raw_hex = row.get("raw_hex")
        if not isinstance(raw_hex, str) or not raw_hex:
            continue
        rows[source_id] = bytes.fromhex(raw_hex)
    if not rows:
        raise SystemExit(f"{path}: the stage-1 document carries no raw vehicle row")
    return rows


def _parse_id_list(text: Optional[str], *, what: str) -> List[int]:
    values: List[int] = []
    for chunk in (text or "").split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        try:
            value = int(chunk, 0)
        except ValueError as exc:
            raise SystemExit(f"{what}: {chunk!r} is not an integer") from exc
        if value < 0:
            raise SystemExit(f"{what}: {value} is negative")
        if value not in values:
            values.append(value)
    return values


def _resolve_vehicle_scope(raw_rows: Dict[int, bytes],
                           explicit_ids: Sequence[int],
                           closure_paths: Sequence[Path]
                           ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """The vehicle scope and the D38 row scope the demand and conversion share.

    ``--demand-vehicle-ids`` and ``--closure`` are unioned when both are given;
    without either, the scope is every supplied stage-1 row and that basis is
    reported as ``whole_source_title`` so an unpinned invocation cannot be read
    as a root's own scope.

    A closure document that declares ``needed_vehicle_ids`` as an empty list has
    declared a real "this root reaches no vehicle" scope: that is a pinned empty
    scope, not a missing field, so the stage-1 document may be omitted for it.

    A closure document that declares ``needed_weapon_definition_38_ids`` narrows
    the D38 ``+0x30`` references to those rows; the field present with an empty
    list means this run reads no D38 support reference at all.
    """
    closure_ids: List[int] = []
    documents: List[Dict[str, Any]] = []
    empty_vehicle_scope = False
    d38_declared = False
    d38_ids: List[int] = []
    for path in closure_paths:
        document = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(document, dict):
            raise SystemExit(f"{path} is not a closure document")
        needed = document.get("needed_vehicle_ids")
        if not isinstance(needed, list):
            raise SystemExit(
                f"{path}: the closure document declares no needed_vehicle_ids; "
                "an empty root scope is only read from a declared empty list")
        ids = sorted({int(value) for value in needed
                      if isinstance(value, int) and not isinstance(value, bool)})
        if needed and not ids:
            raise SystemExit(f"{path}: needed_vehicle_ids carries no vehicle id")
        if ids:
            closure_ids = sorted(set(closure_ids) | set(ids))
        else:
            empty_vehicle_scope = True
        d38_needed = document.get("needed_weapon_definition_38_ids")
        d38_row_ids: List[int] = []
        if d38_needed is not None:
            if not isinstance(d38_needed, list):
                raise SystemExit(
                    f"{path}: needed_weapon_definition_38_ids is not a list")
            d38_declared = True
            d38_row_ids = sorted({
                int(value) for value in d38_needed
                if isinstance(value, int) and not isinstance(value, bool)})
            d38_ids = sorted(set(d38_ids) | set(d38_row_ids))
        documents.append({
            "path": str(path),
            "roots": document.get("roots"),
            "needed_vehicle_ids": ids,
            "needed_station_descriptor_ids": sorted({
                int(value) for value in document.get("needed_station_descriptor_ids") or []
                if isinstance(value, int) and not isinstance(value, bool)}),
            "needed_weapon_definition_38_ids": d38_row_ids,
        })
    if explicit_ids and closure_ids:
        basis = "root_closure_and_explicit_vehicle_ids"
        scope_ids = sorted(set(closure_ids) | set(explicit_ids))
    elif closure_ids:
        basis = "root_closure"
        scope_ids = list(closure_ids)
    elif explicit_ids:
        basis = "explicit_vehicle_ids"
        scope_ids = list(explicit_ids)
    elif empty_vehicle_scope:
        basis = "explicit_empty_vehicle_scope"
        scope_ids = []
    else:
        basis = "whole_source_title"
        scope_ids = sorted(raw_rows)
    missing = [vehicle_id for vehicle_id in scope_ids if vehicle_id not in raw_rows]
    scope = {
        "basis": basis,
        # Only a scope the caller named is a root's own requirement.  Without
        # one the scope is the whole supplied title material, and a profile it
        # cannot convert stays an advisory diagnostic instead of a blocking
        # "this root needs it" claim.
        "pinned": basis != "whole_source_title",
        "vehicle_ids": scope_ids,
        "present_vehicle_ids": [vehicle_id for vehicle_id in scope_ids
                                if vehicle_id in raw_rows],
        "missing_source_vehicle_ids": missing,
        "source_row_count": len(raw_rows),
        "closure_documents": documents,
        "explicit_vehicle_ids": list(explicit_ids),
        "rule": (
            "only the rows of these vehicles carry station lists that this scope's "
            "class-3 demand and conversion read; ids without a stage-1 row are "
            "reported, never invented"),
    }
    return scope, {"declared": d38_declared, "ids": d38_ids}


def _out_of_scope_class3(raw_rows: Dict[int, bytes], source: Image,
                         scope_ids: Sequence[int],
                         scope_class3: Dict[int, int]) -> Dict[str, Any]:
    """The title's class-3 descriptors this scope does not reach (informational)."""
    in_scope = set(scope_ids)
    others = {vehicle_id: raw for vehicle_id, raw in raw_rows.items()
              if vehicle_id not in in_scope}
    if not others:
        return {"descriptor_profile_ids": [], "vehicle_ids": [],
                "rule": "the scope is the whole supplied source row set"}
    scan = source_station_records.scan_vehicle_station_references(others, None)
    rows = source_station_records.read_referenced_descriptor_rows(
        source, scan["reachable_descriptor_ids"])
    profiles = source_station_records.class3_profile_ids_from_descriptor_rows(rows)
    remaining = {descriptor_id: profile_id
                 for descriptor_id, profile_id in profiles.items()
                 if descriptor_id not in scope_class3}
    return {
        "descriptor_profile_ids": [
            {"source_descriptor_id": descriptor_id,
             "source_profile_id": profile_id,
             "vehicle_ids": sorted({edge["vehicle_source_index"]
                                    for edge in scan["references"].get(descriptor_id) or []})}
            for descriptor_id, profile_id in sorted(remaining.items())],
        "vehicle_ids": sorted(others),
        "rule": (
            "class-3 descriptors reached only by source vehicles outside this scope; "
            "they are the title's material, not this scope's required demand, and "
            "they never open a profile row, an Ammo request or a gap here"),
    }


def _build_demand(source: Image, class3_descriptors: Dict[int, int],
                  references: Dict[int, List[Dict[str, Any]]]
                  ) -> Dict[str, Any]:
    """Collect every Ammo dependency of the scope's class-3 profiles.

    One profile row is read once even when several descriptors or vehicles
    select it; each Ammo id keeps every (profile, slot, descriptor, vehicle,
    station slot) reference that demands it.
    """
    profile_views: Dict[int, Dict[str, Any]] = {}
    unresolved: List[Dict[str, Any]] = []
    descriptor_entries: List[Dict[str, Any]] = []
    for descriptor_id, profile_id in sorted(class3_descriptors.items()):
        edges = references.get(descriptor_id) or []
        descriptor_entries.append({
            "source_descriptor_id": descriptor_id,
            "source_profile_id": profile_id,
            "vehicle_ids": sorted({edge["vehicle_source_index"] for edge in edges}),
            "station_references": [
                {"vehicle_id": edge["vehicle_source_index"],
                 "station_slot": edge["station_slot"]} for edge in edges],
        })
        if profile_id == 0:
            unresolved.append({
                "source_descriptor_id": descriptor_id,
                "source_profile_id": 0,
                "reason": "class3_profile_zero_is_the_empty_row: no Ammo list and "
                          "no host profile can be emitted for it",
            })
            continue
        if profile_id in profile_views:
            continue
        try:
            profile_views[profile_id] = station_payload_domain.class3_ammo_slot_view(
                source, profile_id, True)
        except ValueError as exc:
            unresolved.append({
                "source_descriptor_id": descriptor_id,
                "source_profile_id": profile_id,
                "reason": f"class3_profile_row_unreadable: {exc}",
            })
    profiles: List[Dict[str, Any]] = []
    demands: Dict[int, Dict[str, Any]] = {}
    diagnostics: List[Dict[str, Any]] = []
    for profile_id in sorted(profile_views):
        view = profile_views[profile_id]
        descriptors = sorted(descriptor_id for descriptor_id, value
                             in class3_descriptors.items() if value == profile_id)
        station_references: List[Dict[str, int]] = []
        for descriptor_id in descriptors:
            for edge in references.get(descriptor_id) or []:
                entry = {"vehicle_id": edge["vehicle_source_index"],
                         "station_slot": edge["station_slot"]}
                if entry not in station_references:
                    station_references.append(entry)
        station_references.sort(key=lambda item: (item["vehicle_id"],
                                                 item["station_slot"]))
        vehicle_ids = sorted({item["vehicle_id"] for item in station_references})
        slots = [{
            "slot": slot["slot"],
            "source_ammo_id": slot["source_ammo_id"],
            "quantity_f32_bits": slot["quantity_f32_bits"],
            "quantity": slot["quantity"],
        } for slot in view["slots"]]
        if not view["terminated_inside_native_slots"]:
            unresolved.append({
                "source_descriptor_id": descriptors[0] if descriptors else None,
                "source_profile_id": profile_id,
                "reason": "class3_ammo_list_has_no_zero_terminator_inside_24_slots",
            })
        if not view["count_matches_slot_count"]:
            # +0x18 and the +0x1C list are independent captured consumer fields
            # (FUN_005C4560 reads both separately), so a difference is reported
            # and never treated as a truncated list.
            diagnostics.append({
                "source_descriptor_id": descriptors[0] if descriptors else None,
                "source_profile_id": profile_id,
                "reason": (f"class3_count_field_u32_{view['count_u32']}_differs_from_"
                           f"list_slot_count_{view['slot_count']}: the two are "
                           f"independent captured consumer fields"),
            })
        profiles.append({
            "source_profile_id": profile_id,
            "descriptor_ids": descriptors,
            "vehicle_ids": vehicle_ids,
            "station_references": station_references,
            "source_sound_id": view["e8_u32"],
            "source_name_index_u32": view["source_name_index_u32"],
            "source_stream_key_u32": view["source_stream_key_u32"],
            "type_u32": view["type_u32"],
            "count_u32": view["count_u32"],
            "slot_count": view["slot_count"],
            "terminated_inside_native_slots": view["terminated_inside_native_slots"],
            "count_matches_slot_count": view["count_matches_slot_count"],
            "row_sha256": view["row_sha256"],
            "row_hex": view["row_hex"],
            "ammo_slots": slots,
            "source_ammo_ids": view["source_ammo_ids"],
        })
        for slot in view["slots"]:
            ammo_id = slot["source_ammo_id"]
            entry = demands.setdefault(ammo_id, {
                "source_ammo_id": ammo_id,
                "references": [],
            })
            entry["references"].append({
                "source_profile_id": profile_id,
                "slot_index": slot["slot"],
                "descriptor_ids": descriptors,
                "vehicle_ids": vehicle_ids,
                "station_references": station_references,
                "quantity_f32_bits": slot["quantity_f32_bits"],
            })
    for entry in demands.values():
        entry["references"].sort(key=lambda item: (item["source_profile_id"],
                                                  item["slot_index"]))
        entry["reference_count"] = len(entry["references"])
    return {
        "descriptor_entries": descriptor_entries,
        "profiles": profiles,
        "demands": demands,
        "source_ammo_ids": sorted(demands),
        "unresolved": unresolved,
        "diagnostics": diagnostics,
    }


def _d38_support_scan(source: Image, class3_descriptors: Dict[int, int],
                      host: Optional[Image], enabled: bool,
                      ammo_map: Optional[Dict[int, int]] = None,
                      ammo_state: str = "",
                      d38_row_scope: Optional[Sequence[int]] = None) -> Dict[str, Any]:
    """Source support ids the D38 weapon-set rows name, and which need conversion.

    ``D38 +0x30`` is the same class-3 profile row index the station descriptors
    name, so a referenced source row with no native equivalent must be converted
    by this producer even when no vehicle station reaches it.  With the same-run
    Ammo crosswalk present the authoritative comparison decides (the same
    ``resolve_support_row`` the crosswalk uses); without it (demand-only pass)
    the cheaper non-Ammo screen runs and the final crosswalk decides later.
    Without a host image nothing is demanded: a blind demand would pull Ammo rows
    of already-native profiles into the run, so those ids are reported instead.

    ``d38_row_scope`` is the closure's declared ``needed_weapon_definition_38_ids``
    set.  When it is given, only those D38 rows contribute a reference, so the
    returned table, ``referenced_support_ids`` and every id list below describe
    exactly the scope the run was asked for; an empty list therefore reads no
    D38 support reference at all.
    """
    import convert_cmbs_support_crosswalk as support_crosswalk

    if not enabled:
        return {"enabled": False, "referenced_support_ids": [],
                "required_profile_ids": [], "native_screened_ids": [],
                "host_screen": "disabled", "references": None}
    if d38_row_scope is not None and not d38_row_scope:
        # The closure declared an empty needed_weapon_definition_38_ids set: this
        # run reads no D38 support reference at all, so the title's D38 table is
        # not scanned and its structural validation is never asked a question
        # this scope does not pose.
        return {"enabled": True, "referenced_support_ids": [],
                "required_profile_ids": [], "native_screened_ids": [],
                "host_unavailable_ids": [],
                "host_screen": ("not scanned: the closure declares an empty "
                                "needed_weapon_definition_38_ids"),
                "screen_errors": [],
                "references_by_id": {},
                "references": {
                    "rows": [],
                    "support_ids": [],
                    "scanned_rows": 0,
                    "row_count_basis": (
                        "not scanned: the closure's "
                        "needed_weapon_definition_38_ids is empty"),
                }}
    references = support_crosswalk.d38_support_references(source)
    if d38_row_scope is not None:
        wanted = {int(value) for value in d38_row_scope}
        scanned = references.get("scanned_rows")
        boundary = references.get("row_count_basis") or "captured row count"
        scoped_rows = [row for row in references.get("rows") or []
                       if row.get("d38_row") in wanted]
        references = dict(references)
        references["rows"] = scoped_rows
        references["support_ids"] = sorted({row["source_support_id"]
                                            for row in scoped_rows})
        # The structural boundary and the scoped reference set are two different
        # statements: the first says how far the table was read, the second says
        # which rows this root's references come from.
        references["row_count_basis"] = (
            f"scan boundary: {boundary} (scanned_rows "
            f"{scanned if scanned is not None else 'unreported'}); "
            f"references scoped to needed_weapon_definition_38_ids: "
            f"{len(scoped_rows)} row(s)")
    descriptor_profiles = {value for value in class3_descriptors.values() if value}
    required: List[int] = []
    native_screened: List[int] = []
    host_unavailable: List[int] = []
    ammo_undetermined: List[int] = []
    non_native_proved: List[int] = []
    private_ammo_required: List[int] = []
    comparison_unresolved: List[Dict[str, Any]] = []
    screen_errors: List[Dict[str, Any]] = []
    # Both no-match verdicts (the resolver's and ``row_shape_equivalence``'s)
    # skip a host row they cannot read, so "no host row matches" only proves
    # non-equivalence when every candidate row was actually compared: a skipped
    # row could be the equal one.  Probe all of them once for this scan.
    unreadable_host_rows: List[int] = []
    if host is not None:
        for host_index in range(support_crosswalk.SUPPORT_HOST_ROWS):
            try:
                support_crosswalk._host_row(host, host_index)
            except (TypeError, ValueError):
                unreadable_host_rows.append(host_index)
    host_rows_complete = host is not None and not unreadable_host_rows
    references_by_id: Dict[int, List[Dict[str, Any]]] = {}
    for row in references["rows"]:
        references_by_id.setdefault(row["source_support_id"], []).append(row)
    sound: Dict[int, Dict[str, Any]] = {}
    if host is not None and ammo_map is not None:
        sound_ids = []
        for support_id in references["support_ids"]:
            try:
                sound_ids.append(
                    station_payload_domain.class3_profile(
                        source, support_id, True, ammo_map)["e8_u32"])
            except (TypeError, ValueError):
                continue
        sound = support_crosswalk.sound_identities(source, host, sound_ids)
    for support_id in references["support_ids"]:
        if support_id in descriptor_profiles:
            continue
        if host is None:
            # Without the host rows a referenced row cannot be proved native or
            # non-native.  Demanding it blindly would pull Ammo rows of rows that
            # are already native-equal into the run, so it is reported instead.
            host_unavailable.append(support_id)
            continue
        if ammo_map is not None:
            entry = support_crosswalk.resolve_support_row(
                source, host, support_id, ammo_map, ammo_state, sound)
            # A row whose Ammo slots this run maps onto the private shadow rows
            # carries a source identity the host's own rows cannot express; the
            # numeric equality of the consumer fields is not enough to keep it
            # native, so the profile it needs is required here exactly as a
            # non-equivalent row would be.
            private_ammo = [
                binding.get("source_ammo_id")
                for binding in entry.get("ammo_bindings") or []
                if isinstance(ammo_map.get(binding.get("source_ammo_id")), int)
                and ammo_map[binding["source_ammo_id"]]
                >= station_payload_domain.CLASS3_HOST_AMMO_ROWS]
            if entry.get("status") == support_crosswalk.STATUS_NATIVE and not private_ammo:
                native_screened.append(support_id)
                continue
            # Only a completed comparison that found no equal host row proves the
            # row cannot stay native.  A row whose Ammo ids this crosswalk does
            # not map, a row that cannot be read, an unresolvable sound identity
            # and an ambiguous multi-row match are all *failed or inconclusive*
            # comparisons: they must stay required, but calling them proved would
            # claim evidence this run does not have.
            status = entry.get("status")
            if status == "no_native_row_match" and not private_ammo:
                if host_rows_complete:
                    non_native_proved.append(support_id)
                else:
                    comparison_unresolved.append({
                        "source_profile_id": support_id,
                        "status": "host_rows_incomplete",
                        "detail": ("no host row matched, but unreadable host rows "
                                   f"{unreadable_host_rows} were skipped")})
            elif status == "ambiguous_native_row_match":
                comparison_unresolved.append({"source_profile_id": support_id,
                                              "status": status,
                                              "detail": entry.get("blocked_reason")})
            elif private_ammo:
                private_ammo_required.append(support_id)
            else:
                comparison_unresolved.append({"source_profile_id": support_id,
                                              "status": status,
                                              "detail": entry.get("blocked_reason")})
            required.append(support_id)
            continue
        # Demand-time screen, three-valued by construction: this pass has no
        # Ammo crosswalk, so an Ammo-bearing row's equivalence is undecidable.
        # ``row_shape_equivalence`` compares every host-visible consumer field
        # except the title-local identity dwords and the Ammo consumer values,
        # so its ``false`` is a proof that no host row can be equal (the row is
        # required) while its ``true`` only means the row may still be native
        # and the final crosswalk must decide.  A row it cannot read at all is
        # also required: an unreadable row is never native.
        decision = support_crosswalk.row_shape_equivalence(source, host, support_id)
        if decision.get("error"):
            # The source row could not be read: no comparison happened.
            comparison_unresolved.append({"source_profile_id": support_id,
                                          "status": "source_row_unreadable",
                                          "detail": decision["error"]})
            required.append(support_id)
            continue
        if decision.get("could_be_native"):
            ammo_undetermined.append(support_id)
            required.append(support_id)
            continue
        if not host_rows_complete:
            # A host row the helper skipped could be the equal one, so its
            # ``False`` is not a no-match proof when any candidate is unreadable.
            comparison_unresolved.append({
                "source_profile_id": support_id,
                "status": "host_rows_incomplete",
                "detail": ("no host row matched, but unreadable host rows "
                           f"{unreadable_host_rows} were skipped")})
            required.append(support_id)
            continue
        non_native_proved.append(support_id)
        required.append(support_id)
    return {
        "enabled": True,
        "referenced_support_ids": references["support_ids"],
        "required_profile_ids": sorted(required),
        "native_screened_ids": sorted(native_screened),
        "host_unavailable_ids": sorted(host_unavailable),
        "ammo_undetermined_ids": sorted(ammo_undetermined),
        "non_native_proved_ids": sorted(non_native_proved),
        "host_screen": (
            "authoritative consumer comparison against the host rows, including "
            "the same-run Ammo crosswalk; only a row equal on every captured "
            "consumer value is left native"
            if ammo_map is not None else (
            "three-valued demand screen: no referenced row can be dropped, because "
             "this pass has no Ammo crosswalk and an Ammo-bearing row's equivalence "
             "is undecidable. 'non_native_proved_ids' are rows a completed comparison "
             "proved no host row can equal on the non-Ammo consumer fields; "
             "'ammo_undetermined_ids' may still be native; 'comparison_unresolved' "
             "names every row whose comparison did not complete (unreadable source "
             "row, unreadable host rows, unmapped Ammo ids, unresolved sound "
             "identity, ambiguous match) and is never counted as proof. "
             "All of them are carried as required; no row is accepted as native "
             "on this pass"
             if host is not None else
             "host image unavailable; no referenced row is demanded")),
        "comparison_unresolved": sorted(comparison_unresolved,
                                        key=lambda item: item["source_profile_id"]),
        "private_ammo_required_ids": sorted(private_ammo_required),
        "screen_errors": screen_errors,
        "references_by_id": references_by_id,
        "references": references,
    }


def _merge_d38_demand(source: Image, demand: Dict[str, Any],
                      scan: Dict[str, Any]) -> List[int]:
    """Add the D38-demanded profiles and their Ammo slots to the demand.

    Returns the profile ids that have to be converted in addition to the ones
    the station descriptors already reach.
    """
    added: List[int] = []
    if not scan.get("enabled"):
        return added
    references_by_id = scan.get("references_by_id") or {}
    existing = {profile["source_profile_id"] for profile in demand["profiles"]}
    for profile_id in scan.get("required_profile_ids") or []:
        if profile_id in existing:
            continue
        try:
            view = station_payload_domain.class3_ammo_slot_view(source, profile_id, True)
        except ValueError as exc:
            demand["unresolved"].append({
                "source_descriptor_id": None,
                "source_profile_id": profile_id,
                "reason": f"d38_support_profile_row_unreadable: {exc}",
            })
            continue
        d38_rows = sorted(row["d38_row"]
                          for row in references_by_id.get(profile_id) or [])
        slots = [{"slot": slot["slot"],
                  "source_ammo_id": slot["source_ammo_id"],
                  "quantity_f32_bits": slot["quantity_f32_bits"],
                  "quantity": slot["quantity"]} for slot in view["slots"]]
        demand["profiles"].append({
            "source_profile_id": profile_id,
            "descriptor_ids": [],
            "vehicle_ids": [],
            "station_references": [],
            "d38_rows": d38_rows,
            "source_sound_id": view["e8_u32"],
            "source_name_index_u32": view["source_name_index_u32"],
            "source_stream_key_u32": view["source_stream_key_u32"],
            "type_u32": view["type_u32"],
            "count_u32": view["count_u32"],
            "slot_count": view["slot_count"],
            "terminated_inside_native_slots": view["terminated_inside_native_slots"],
            "count_matches_slot_count": view["count_matches_slot_count"],
            "row_sha256": view["row_sha256"],
            "row_hex": view["row_hex"],
            "ammo_slots": slots,
            "source_ammo_ids": view["source_ammo_ids"],
        })
        if not view["terminated_inside_native_slots"]:
            demand["unresolved"].append({
                "source_descriptor_id": None,
                "source_profile_id": profile_id,
                "reason": "class3_ammo_list_has_no_zero_terminator_inside_24_slots",
            })
        for slot in view["slots"]:
            ammo_id = slot["source_ammo_id"]
            entry = demand["demands"].setdefault(ammo_id, {
                "source_ammo_id": ammo_id,
                "references": [],
            })
            entry["references"].append({
                "source_profile_id": profile_id,
                "slot_index": slot["slot"],
                "descriptor_ids": [],
                "vehicle_ids": [],
                "station_references": [],
                "d38_rows": d38_rows,
                "quantity_f32_bits": slot["quantity_f32_bits"],
                "reference_kind": "d38_support",
            })
        added.append(profile_id)
    demand["profiles"].sort(key=lambda item: item["source_profile_id"])
    for entry in demand["demands"].values():
        entry["references"].sort(key=lambda item: (item["source_profile_id"],
                                                   item["slot_index"]))
        entry["reference_count"] = len(entry["references"])
    demand["source_ammo_ids"] = sorted(demand["demands"])
    return added


def _demand_document(source_title: str, scope: Dict[str, Any],
                     demand: Dict[str, Any],
                     out_of_scope: Dict[str, Any],
                     class3_descriptors: Dict[int, int],
                     d38_scan: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    profiles_without_slots = [profile["source_profile_id"]
                              for profile in demand["profiles"]
                              if not profile["ammo_slots"]]
    descriptor_profiles = {profile_id for profile_id
                           in class3_descriptors.values() if profile_id != 0}
    d38_profiles = {profile["source_profile_id"] for profile in demand["profiles"]
                    if not profile["descriptor_ids"]}
    required_profiles = descriptor_profiles | d38_profiles
    # ``empty`` means "this scope demands no Ammo row", which is what the
    # unified Ammo demand cares about; a scope that reaches a class-3 profile
    # whose list is empty is still named by ``descriptor_profile_ids`` and
    # ``profiles_without_ammo_slots``, never silently folded into "no demand".
    empty = not demand["source_ammo_ids"]
    return {
        "schema": DEMAND_SCHEMA,
        "source_title": source_title,
        "target_title": "CMSF2",
        "scope": scope,
        "vehicle_ids": scope["present_vehicle_ids"],
        "descriptor_profile_ids": demand["descriptor_entries"],
        "source_ammo_ids": demand["source_ammo_ids"],
        "demands": {str(ammo_id): entry
                    for ammo_id, entry in sorted(demand["demands"].items())},
        "profiles": demand["profiles"],
        "d38_support": {
            "referenced_support_ids": (d38_scan or {}).get(
                "referenced_support_ids") or [],
            "required_profile_ids": (d38_scan or {}).get(
                "required_profile_ids") or [],
            "native_screened_ids": (d38_scan or {}).get(
                "native_screened_ids") or [],
            "non_native_proved_ids": (d38_scan or {}).get(
                "non_native_proved_ids") or [],
            "ammo_undetermined_ids": (d38_scan or {}).get(
                "ammo_undetermined_ids") or [],
            "comparison_unresolved": (d38_scan or {}).get(
                "comparison_unresolved") or [],
            "private_ammo_required_ids": (d38_scan or {}).get(
                "private_ammo_required_ids") or [],
            "screen_errors": (d38_scan or {}).get("screen_errors") or [],
            "host_screen": (d38_scan or {}).get("host_screen"),
            "references": ((d38_scan or {}).get("references") or {}).get("rows") or [],
            "table": ((d38_scan or {}).get("references") or {}),
        },
        "required_profile_ids": sorted(required_profiles),
        "required_profile_count": len(required_profiles),
        "profiles_without_ammo_slots": profiles_without_slots,
        "has_class3_descriptor": bool(demand["descriptor_entries"]),
        "empty": empty,
        "out_of_scope": out_of_scope,
        "unresolved": demand["unresolved"],
        "diagnostics": demand["diagnostics"],
        "rule": (
            "these are the CMBS.Ammo row indices (0x00C047F0 domain) the class-3 "
            "mortar profile rows of this scope's station descriptors and of the "
            "title's D38 +0x30 support references read at profile+0x1C; each id is "
            "demanded by the named profile slots and is merged into the same run's "
            "unified Ammo request set before the final crosswalk — never a "
            "title-wide list, never a substituted native row"),
    }


def _load_name_entries() -> Tuple[Optional[List[dict]], Optional[str]]:
    try:
        from materialize_cmbs_names import build_name_namespace

        catalog, _merged = build_name_namespace(AIO_ROOT)
        return list(catalog["entries"]), None
    except Exception as exc:  # missing extracted strings are an explicit gap
        return None, f"{type(exc).__name__}: {exc}"


def _load_ammo_rows(path: Optional[Path]) -> Dict[int, bytes]:
    if path is None or not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    rows: Dict[int, bytes] = {}
    for row in data.get("rows") or []:
        host_id = row.get("host_ammo_id")
        raw_hex = row.get("raw_hex")
        if (isinstance(host_id, int) and not isinstance(host_id, bool)
                and isinstance(raw_hex, str)
                and len(raw_hex) == station_payload_domain.CLASS3_AMMO_STRIDE * 2):
            rows[host_id] = bytes.fromhex(raw_hex)
    return rows


def _load_private_descriptor_rows(path: Optional[Path]) -> Dict[int, bytes]:
    if path is None or not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    rows: Dict[int, bytes] = {}
    for row in data.get("rows") or []:
        index = row.get("descriptor_row_index", row.get("host_index",
                                                       row.get("index")))
        raw_hex = row.get("raw_hex")
        if (isinstance(index, int) and not isinstance(index, bool)
                and isinstance(raw_hex, str)
                and len(raw_hex) == station_payload_domain.CLASS3_AMMO_SUBTABLE_STRIDE * 2):
            rows[index] = bytes.fromhex(raw_hex)
    return rows


def _make_readers(host: Image, ammo_rows: Dict[int, bytes],
                  private_descriptors: Dict[int, bytes]):
    def read_ammo_row(host_ammo_id: int) -> bytes:
        if host_ammo_id in ammo_rows:
            return ammo_rows[host_ammo_id]
        if 0 <= host_ammo_id < station_payload_domain.CLASS3_HOST_AMMO_ROWS:
            return host.read(
                station_payload_domain.CLASS3_HOST_AMMO_BASE
                + host_ammo_id * station_payload_domain.CLASS3_AMMO_STRIDE,
                station_payload_domain.CLASS3_AMMO_STRIDE)
        raise ValueError(f"host Ammo row {host_ammo_id} has no bytes")

    def read_descriptor_row(index: int) -> bytes:
        if index in private_descriptors:
            return private_descriptors[index]
        if 0 <= index < station_payload_domain.CLASS3_HOST_AMMO_DESCRIPTOR_ROWS:
            return host.read(
                station_payload_domain.CLASS3_HOST_AMMO_SUBTABLE_BASE
                + index * station_payload_domain.CLASS3_AMMO_SUBTABLE_STRIDE,
                station_payload_domain.CLASS3_AMMO_SUBTABLE_STRIDE)
        raise ValueError(f"host descriptor row {index} has no bytes")
    return read_ammo_row, read_descriptor_row


def _native_stream_keys(host: Image) -> List[int]:
    return [
        _u32(host.read(
            station_payload_domain.CLASS3_HOST_ROW_BASE
            + index * station_payload_domain.CLASS3_HOST_STRIDE
            + station_payload_domain.CLASS3_STREAM_KEY_OFFSET, 4), 0)
        for index in range(station_payload_domain.CLASS3_HOST_ROW_COUNT)]


def _renumber_document(document: Dict[str, Any]) -> Dict[str, Any]:
    """Sort the merged private rows by descriptor id and renumber ordinals."""
    rows = sorted(document["rows"], key=lambda row: row["source_descriptor_id"])
    for ordinal, row in enumerate(rows):
        reference = source_station_records.PRIVATE_STATION_DESCRIPTOR_REFERENCE_BASE + ordinal
        row["descriptor_ordinal"] = ordinal
        row["descriptor_reference_value_u32"] = reference
        row["descriptor_reference_hex"] = "0x%08X" % reference
        row["row_ref"] = f"private_descriptors#/rows/{ordinal}"
        if row.get("source_class_u32") == source_station_records.STATION_CLASS3_DESCRIPTOR_CLASS:
            profile = row.get("mortar_profile")
            if isinstance(profile, dict):
                profile["descriptor_ordinal"] = ordinal
    document["rows"] = rows
    counts: Dict[str, int] = {}
    for row in rows:
        key = str(row.get("source_class_u32"))
        counts[key] = counts.get(key, 0) + 1
    summary = document.setdefault("summary", {})
    summary["row_count"] = len(rows)
    summary["class_counts"] = dict(sorted(counts.items(), key=lambda kv: int(kv[0])))
    summary["source_descriptor_ids"] = [row["source_descriptor_id"] for row in rows]
    namespace = document.setdefault("ordinal_namespace", {})
    classes = sorted({int(row["source_class_u32"]) for row in rows})
    namespace["classes"] = classes
    namespace["allocation"] = (
        "one sequence over every emitted row, sorted by source descriptor id; "
        "classes 1, 2, 3, 11, 12 and 14 share it and never restart at 0")
    return document


def _runtime_document(source_title: str, scope: Dict[str, Any],
                      profiles: Sequence[Dict[str, Any]],
                      descriptors: Sequence[Dict[str, Any]],
                      geometry: Dict[str, Any],
                      required_profiles: Sequence[Dict[str, Any]],
                      unpublished: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    entries = []
    for profile in profiles:
        entries.append({
            "source_title": source_title,
            "source_profile_id": profile["source_profile_id"],
            "source_stream_key_u32": profile["source_stream_key_u32"],
            "source_name_index_u32": profile["source_name_index_u32"],
            "host_name_index": profile["name"]["host_name_index"],
            "requires_name_resource_extension": bool(
                profile["name"].get("requires_name_resource_extension")),
            "source_row_hex": profile["source_row_hex"],
            "host_row_hex": profile["host_row_hex"],
            "host_row_bytes": station_payload_domain.CLASS3_HOST_ROW_BYTES,
            "prepared_union_row": profile["prepared_union_row"],
            "prepared_stream_key": profile["prepared_stream_key"],
            "named_embedded_text": profile.get("embedded_name_text"),
            "ammo_bindings": [
                {"slot": binding["slot"],
                 "source_ammo_id": binding["source_ammo_id"],
                 "host_ammo_id": binding["host_ammo_id"],
                 **({"host_row_domain": binding["host_row_domain"]}
                    if binding.get("host_row_domain") in ("native", "private") else {})}
                for binding in profile["ammo_bindings"]],
            "consumer_fields": profile["consumer_fields"],
        })
    return {
        "schema": SCHEMA,
        "source_title": source_title,
        "scope": scope,
        "profile_reference_base": "0x%08X" % (
            station_payload_domain.CLASS3_PROFILE_REFERENCE_BASE),
        "profile_reference_mask": "0x%08X" % (
            station_payload_domain.CLASS3_PROFILE_REFERENCE_MASK),
        "native_profile_rows": station_payload_domain.CLASS3_HOST_ROW_COUNT,
        "profile_stride_bytes": station_payload_domain.CLASS3_HOST_STRIDE,
        "profile_row_bytes": station_payload_domain.CLASS3_HOST_ROW_BYTES,
        "private_stream_key_start": station_payload_domain.CLASS3_PRIVATE_STREAM_KEY_START,
        "private_stream_key_limit": station_payload_domain.CLASS3_PRIVATE_STREAM_KEY_LIMIT,
        "native_stream_keys": geometry["native_stream_keys"],
        "consumer_sites": station_payload_domain.CLASS3_CONSUMER_SITES,
        "profiles": entries,
        "descriptor_bindings": descriptors,
        "summary": {
            "profile_count": len(entries),
            "descriptor_count": len(descriptors),
            "ammo_binding_count": sum(len(entry["ammo_bindings"]) for entry in entries),
            "private_union_rows": [entry["prepared_union_row"] for entry in entries],
            "private_stream_keys": [entry["prepared_stream_key"] for entry in entries],
            "all_name_bindings_resolved": all(
                entry["host_name_index"] is not None for entry in entries),
            "all_ammo_bindings_crosswalked": all(
                entry["ammo_bindings"] for entry in entries),
            "required_profile_ids": [item["source_profile_id"]
                                     for item in required_profiles],
            "converted_profile_ids": [entry["source_profile_id"] for entry in entries],
            "unconverted_required_profiles": list(unpublished),
        },
        "runtime_ready": False,
        "note": (
            "offline conversion artifact: the standalone mortar union installs "
            "the native 11 rows plus these private rows and retargets the "
            "captured operands; no deployment or game launch is performed"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-exe", type=Path,
                        default=Path("cmbs_unpacked.exe"))
    parser.add_argument("--host-exe", type=Path, default=Path("CM Shock Force 2.exe"))
    parser.add_argument("--ammo-crosswalk", type=Path, default=None,
                        help="same-run Ammo crosswalk; required outside --demand-only")
    parser.add_argument("--ammo-native-rows", type=Path, default=None)
    parser.add_argument("--ammo-private-descriptors", type=Path, default=None)
    parser.add_argument("--source-effective", type=Path, default=None,
                        help="stage-1 rows keyed by source vehicle index; required "
                             "unless a --closure document declares an empty "
                             "needed_vehicle_ids list (a root that reaches no vehicle)")
    parser.add_argument("--station-records", type=Path, default=None,
                        help="existing aio.station-private-descriptors.v2 document "
                             "whose rows/ordinals are merged with the class-3 rows; "
                             "required only when this scope converts a class-3 "
                             "station descriptor")
    parser.add_argument("--out-dir", type=Path, default=None)
    parser.add_argument("--source-title", default="CMBS")
    parser.add_argument("--demand-vehicle-ids", default="",
                        help="comma-separated source vehicle ids this pass's scope "
                             "reads station lists from (the root closure's "
                             "needed_vehicle_ids is the normal source)")
    parser.add_argument("--closure", type=Path, action="append", default=[],
                        help="root closure document(s); their needed_vehicle_ids "
                             "form this pass's vehicle scope (an explicit empty list "
                             "is a root that reaches no vehicle), and their "
                             "needed_weapon_definition_38_ids, when present, narrow "
                             "the D38 support references to those rows (repeatable)")
    parser.add_argument("--descriptor-ids", default="",
                        help="extra comma-separated source descriptor ids to include")
    parser.add_argument("--ammo-demand-out", type=Path, default=None,
                        help="write the aio.cmx2.mortar-ammo-demands.v1 document here")
    parser.add_argument("--demand-only", action="store_true",
                        help="write only the Ammo demand document: no host binary, "
                             "no Ammo crosswalk, no Name namespace, no profile row")
    parser.add_argument("--no-d38-support", action="store_true",
                        help="do not read the title's D38 weapon-set +0x30 support "
                             "references (diagnostic: a referenced source row with no "
                             "native equivalent is then never converted)")
    parser.add_argument("--sound-private-identity", type=Path, default=None,
                        help="this run's aio.sound-private-identity.v1 export; the "
                             "class-3 +0xE8 field then carries that run's private "
                             "definition id instead of a same-named host row")
    args = parser.parse_args()

    if args.demand_only:
        if args.ammo_demand_out is None:
            parser.error("--demand-only requires --ammo-demand-out")
    elif args.out_dir is None:
        parser.error("--out-dir is required outside --demand-only")
    elif args.ammo_crosswalk is None:
        parser.error("--ammo-crosswalk is required outside --demand-only")

    source = Image(args.source_exe)
    explicit_ids = _parse_id_list(args.demand_vehicle_ids, what="--demand-vehicle-ids")
    extra_ids = _parse_id_list(args.descriptor_ids, what="--descriptor-ids")
    if args.source_effective is None and not args.closure:
        parser.error(
            "--source-effective is required unless a --closure document declares "
            "needed_vehicle_ids: [] for this run")
    raw_rows = (_load_raw_vehicle_rows(args.source_effective)
                if args.source_effective is not None else {})
    scope, d38_scope = _resolve_vehicle_scope(raw_rows, explicit_ids, args.closure)
    if args.source_effective is None and (scope["vehicle_ids"] or explicit_ids
                                          or extra_ids):
        # The stage-1 document is only omissible for a declared empty vehicle
        # scope that selects nothing explicitly; a named vehicle or descriptor
        # still needs the rows it is read from.
        parser.error(
            "--source-effective is required when a vehicle or descriptor is "
            "selected explicitly")

    if scope["present_vehicle_ids"]:
        scan = source_station_records.scan_vehicle_station_references(
            raw_rows, scope["present_vehicle_ids"])
    else:
        # No vehicle row is in this run's scope, so no station list is read: the
        # scope is the D38 material only and its demand is never derived from a
        # title-wide station scan.
        scan = {
            "scope_basis": "no_present_vehicle_rows",
            "scope_vehicle_ids": [],
            "supplied_vehicle_count": len(raw_rows),
            "missing_scope_vehicle_ids": [],
            "vehicles": [],
            "references": {},
            "reachable_descriptor_ids": [],
            "inheritance": [],
            "policy": ("no vehicle row is in scope; no station list is read and "
                       "no title-wide scan stands in for it"),
        }
    scope["missing_scope_vehicle_ids"] = sorted(
        set(scope["missing_source_vehicle_ids"])
        | set(scan["missing_scope_vehicle_ids"]))
    scope["station_scan"] = {
        "supplied_vehicle_count": scan["supplied_vehicle_count"],
        "reachable_descriptor_ids": scan["reachable_descriptor_ids"],
        "vehicles": scan["vehicles"],
        "inheritance": scan["inheritance"],
        "policy": scan["policy"],
    }
    descriptor_rows = source_station_records.read_referenced_descriptor_rows(
        source, scan["reachable_descriptor_ids"])
    class3_descriptors = source_station_records.class3_profile_ids_from_descriptor_rows(
        descriptor_rows)
    if extra_ids:
        scope["explicit_extra_descriptor_ids"] = extra_ids
        extra_rows = source_station_records.read_referenced_descriptor_rows(
            source, [descriptor_id for descriptor_id in extra_ids
                     if descriptor_id not in descriptor_rows])
        descriptor_rows.update(extra_rows)
        class3_descriptors.update(
            source_station_records.class3_profile_ids_from_descriptor_rows(extra_rows))
    scope["class3_descriptor_ids"] = sorted(class3_descriptors)

    demand = _build_demand(source, class3_descriptors, scan["references"])
    # D38 +0x30 is the other real reference to a class-3 profile row.  A source
    # row no native row can equal must be converted even when no vehicle station
    # reaches it, so its Ammo slots join this run's demand before the Ammo
    # producer runs.  The host image is only needed for that screen; it is
    # loaded once and reused by the profile conversion below.
    host: Optional[Image] = None
    try:
        host = Image(args.host_exe)
    except (OSError, ValueError) as exc:
        scope["d38_host_screen_error"] = f"{type(exc).__name__}: {exc}"
    early_ammo_map: Optional[Dict[int, int]] = None
    early_ammo_state = ""
    early_ammo_status: Dict[int, str] = {}
    if args.ammo_crosswalk is not None:
        early_ammo_map, early_ammo_state, early_ammo_status = load_ammo_crosswalk(
            args.ammo_crosswalk)
    d38_scan = _d38_support_scan(source, class3_descriptors, host,
                                 not args.no_d38_support,
                                 early_ammo_map, early_ammo_state,
                                 d38_scope["ids"] if d38_scope["declared"] else None)
    d38_profile_ids = _merge_d38_demand(source, demand, d38_scan)
    d38_profile_ids = sorted(set(d38_scan.get("required_profile_ids") or []))
    if scope["basis"] == "explicit_empty_vehicle_scope" or not raw_rows:
        # The scope declares no vehicle: reading every other row of the title to
        # describe them would be a title-wide scan, and its profiles are not this
        # scope's material.
        out_of_scope = {
            "descriptor_profile_ids": [],
            "vehicle_ids": [],
            "rule": ("the scope declares no vehicle, so no out-of-scope station "
                     "material is scanned"),
        }
    else:
        out_of_scope = _out_of_scope_class3(raw_rows, source,
                                            scope["present_vehicle_ids"],
                                            class3_descriptors)
    demand_document = _demand_document(args.source_title, scope, demand,
                                       out_of_scope, class3_descriptors,
                                       d38_scan)
    if args.ammo_demand_out is not None:
        args.ammo_demand_out.parent.mkdir(parents=True, exist_ok=True)
        args.ammo_demand_out.write_text(
            json.dumps(demand_document, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.demand_only:
        print(json.dumps({
            "status": ("ok" if not demand_document["empty"] else
                       ("empty_scope_no_class3"
                        if not demand_document["has_class3_descriptor"] and
                        not d38_profile_ids
                        else "empty_no_ammo_slots")),
            "scope_basis": scope["basis"],
            "pinned": scope["pinned"],
            "vehicle_ids": scope["present_vehicle_ids"],
            "class3_descriptor_ids": sorted(class3_descriptors),
            "descriptor_profile_ids": demand["descriptor_entries"],
            "source_ammo_ids": demand["source_ammo_ids"],
            "empty": demand_document["empty"],
            "d38_support": demand_document["d38_support"],
            "d38_profile_ids": d38_profile_ids,
            "out_of_scope_descriptor_profile_ids":
                out_of_scope["descriptor_profile_ids"],
            "unresolved": demand["unresolved"],
            "diagnostics": demand["diagnostics"],
            "demand_document": str(args.ammo_demand_out),
        }, indent=2, ensure_ascii=False))
        return 0

    if host is None:
        raise SystemExit(
            f"host image is unavailable for the profile conversion: "
            f"{scope.get('d38_host_screen_error')}")
    ammo_map, ammo_state, ammo_status = (early_ammo_map, early_ammo_state,
                                         early_ammo_status)
    if ammo_map is None:
        raise SystemExit(f"ammo crosswalk is not usable: {ammo_state}")
    ammo_rows = _load_ammo_rows(args.ammo_native_rows)
    private_descriptors = _load_private_descriptor_rows(
        args.ammo_private_descriptors)
    read_ammo_row, read_descriptor_row = _make_readers(
        host, ammo_rows, private_descriptors)

    native_keys = _native_stream_keys(host)
    required_profiles = demand["profiles"]
    profile_ids = sorted(
        {profile_id for profile_id in class3_descriptors.values()
         if profile_id != 0} | set(d38_profile_ids))
    # The +0xE8 field of every demanded profile is a source sound-definition id.
    # When this run ships private sound definitions, the row must carry that
    # run's private id; an id the export does not cover is an explicit failure,
    # never a fallback to a same-named host row.  Zero stays zero and needs no
    # entry.  The demand side already read each row, so this collects ids without
    # a second table scan.
    private_sound_authority: Optional[Dict[int, Dict[str, Any]]] = None
    if args.sound_private_identity is not None:
        try:
            authority_document = json.loads(
                args.sound_private_identity.read_text(encoding="utf-8-sig"))
            private_sound_authority = (
                station_payload_domain.load_private_sound_authority(
                    authority_document))
        except (OSError, ValueError) as exc:
            raise SystemExit(
                f"--sound-private-identity is not usable: {exc}") from exc
        sound_failures: List[str] = []
        for profile in required_profiles:
            source_sound_id = profile.get("source_sound_id") or 0
            if not source_sound_id:
                continue
            reasons = station_payload_domain.private_sound_identity_reasons(
                source, int(source_sound_id),
                private_sound_authority.get(int(source_sound_id)))
            if reasons:
                sound_failures.extend(
                    f"profile {profile['source_profile_id']}: {reason}"
                    for reason in reasons)
        if sound_failures:
            raise SystemExit(
                "--sound-private-identity does not cover this scope's sound "
                "demand: " + "; ".join(sound_failures))
    name_entries: Optional[List[dict]] = None
    conversions: Dict[int, Dict[str, Any]] = {}
    if profile_ids:
        name_entries, name_error = _load_name_entries()
        if name_entries is None:
            raise SystemExit(f"Name namespace unavailable: {name_error}")
        assignments = station_payload_domain.class3_assign_private_identities(
            [(args.source_title, profile_id) for profile_id in profile_ids],
            native_keys)
        by_profile = {value["source_profile_id"]: value for value in assignments}
        for profile_id in profile_ids:
            assignment = by_profile[profile_id]
            conversions[profile_id] = station_payload_domain.class3_convert_profile(
                source, host, profile_id, ammo_map, name_entries,
                assignment["union_row"], assignment["stream_key"],
                read_ammo_row=read_ammo_row,
                read_descriptor_row=read_descriptor_row,
                ammo_status=ammo_status,
                private_sound_authority=private_sound_authority)
            conversions[profile_id]["source_title"] = args.source_title
    else:
        assignments = []

    # A required profile the same-run crosswalk cannot bind keeps its source
    # identity: descriptor id, profile id, vehicles and the unmapped Ammo ids
    # are reported, its descriptor keeps a typed gap, and nothing is emitted.
    failed = {profile_id: conversion.get("unresolved_reasons") or []
              for profile_id, conversion in conversions.items()
              if not conversion.get("ok")}
    for entry in demand["unresolved"]:
        profile_id = entry.get("source_profile_id")
        if not isinstance(profile_id, int):
            continue
        failed.setdefault(profile_id, []).append(str(entry.get("reason")))
    # A pinned scope is a root's own requirement: an unconverted profile there
    # fails this pass.  An unpinned (whole-title) scope is diagnostic material:
    # the same identity and reasons are reported as advisory, never upgraded to
    # "this root needs it" and never turned into a blocking exit.  A profile
    # demanded only by the title's D38 table is title material, never a pinned
    # root requirement -- unless the closure declares the D38 rows this root
    # needs (``needed_weapon_definition_38_ids``), and then those rows are the
    # root's own requirement and their failure is not the title-wide advisory.
    enforced = bool(scope["pinned"])
    descriptor_profile_ids = {value for value in class3_descriptors.values() if value}
    d38_only_profiles = {profile_id for profile_id in d38_profile_ids
                         if profile_id not in descriptor_profile_ids}
    blocking_failures: Dict[int, List[str]] = {}
    if enforced:
        blocking_failures = {profile_id: reasons
                             for profile_id, reasons in failed.items()
                             if profile_id not in d38_only_profiles}
        if d38_scope["declared"]:
            blocking_failures.update({profile_id: reasons
                                      for profile_id, reasons in failed.items()
                                      if profile_id in d38_only_profiles})
    advisory_failures = {profile_id: reasons
                         for profile_id, reasons in failed.items()
                         if profile_id not in blocking_failures}
    failed_descriptors = {
        descriptor_id: profile_id
        for descriptor_id, profile_id in class3_descriptors.items()
        if profile_id in failed}
    converted_descriptors = {
        descriptor_id: profile_id
        for descriptor_id, profile_id in class3_descriptors.items()
        if profile_id not in failed}
    converted_profiles = [profile_id for profile_id in profile_ids
                          if profile_id not in failed]
    unpublished = [{
        "source_descriptor_ids": sorted(descriptor_id for descriptor_id, value
                                       in class3_descriptors.items()
                                       if value == profile_id),
        "source_profile_id": profile_id,
        "vehicle_ids": sorted({vehicle_id
                               for descriptor_id in class3_descriptors
                               if class3_descriptors[descriptor_id] == profile_id
                               for vehicle_id in
                               {edge["vehicle_source_index"]
                                for edge in scan["references"].get(descriptor_id) or []}}),
        "source_ammo_ids": sorted({slot["source_ammo_id"]
                                   for profile in demand["profiles"]
                                   if profile["source_profile_id"] == profile_id
                                   for slot in profile["ammo_slots"]}),
        "reasons": failed.get(profile_id) or [],
    } for profile_id in sorted(failed)]
    by_descriptor_profile = {
        descriptor_id: conversions[profile_id]
        for descriptor_id, profile_id in converted_descriptors.items()}
    # Build the class-3 rows with temporary ordinals; the merge pass renumbers
    # every row in descriptor-id order, matching a fresh canonical preparation.
    new_rows: List[Dict[str, Any]] = []
    for descriptor_id in sorted(converted_descriptors):
        row, reasons = source_station_records._prepare_class3_private_descriptor_row(
            descriptor_id, descriptor_rows[descriptor_id],
            by_descriptor_profile[descriptor_id], 0)
        if reasons or row is None:
            print(json.dumps({"error": "class-3 descriptor row failed",
                              "descriptor_id": descriptor_id,
                              "reasons": reasons}, indent=2))
            return 1
        new_rows.append(row)

    # The merged station document only exists when this run has a station
    # document to merge into: a D38-only scope emits its profiles without one,
    # and no empty stand-in document is fabricated for it.
    document: Optional[Dict[str, Any]] = None
    merged_path: Optional[Path] = None
    if args.station_records is None:
        if converted_descriptors:
            raise SystemExit(
                "--station-records is required: this scope converts class-3 station "
                "descriptors and the merged document is their base")
    else:
        document = json.loads(args.station_records.read_text(encoding="utf-8-sig"))
        if document.get("schema") != STATION_DOCUMENT_SCHEMA:
            raise SystemExit(f"--station-records is not {STATION_DOCUMENT_SCHEMA}")
        existing_ids = {row["source_descriptor_id"]
                        for row in document.get("rows") or []}
        for descriptor_id in converted_descriptors:
            if descriptor_id in existing_ids:
                raise SystemExit(
                    f"descriptor {descriptor_id} already has a private row; refusing "
                    f"a second identity")
        document["rows"] = list(document.get("rows") or []) + new_rows
        gaps = [gap for gap in document.get("summary", {}).get("gaps") or []
                if gap.get("source_descriptor_id") not in class3_descriptors]
        for descriptor_id, profile_id in sorted(failed_descriptors.items()):
            gaps.append({
                "source_descriptor_id": descriptor_id,
                "source_class_u32":
                    source_station_records.STATION_CLASS3_DESCRIPTOR_CLASS,
                "source_payload_u32": profile_id,
                "vehicle_ids": sorted({
                    edge["vehicle_source_index"]
                    for edge in scan["references"].get(descriptor_id) or []}),
                "reasons": (failed.get(profile_id) or []) + [
                    "class3_mortar_profile_not_converted: the same-run Ammo "
                    "crosswalk does not carry every source Ammo id this "
                    "profile's list reads"],
                "note": ("no private row is emitted and no profile reference is "
                         "produced; the vehicle row keeps its source station field "
                         "and no native profile row is substituted"),
                "enforcement": ("pinned_required"
                                if profile_id in blocking_failures
                                else "whole_title_advisory"),
            })
        document.setdefault("summary", {})["gaps"] = gaps
        document = _renumber_document(document)
        merged_path = args.out_dir / "station_source_records.json"

    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    profile_document = _runtime_document(
        args.source_title, scope,
        [conversions[value] for value in converted_profiles],
        [{"source_descriptor_id": descriptor_id,
          "source_profile_id": profile_id,
          "profile_reference_hex": "0x%08X" % (
              station_payload_domain.CLASS3_PROFILE_REFERENCE_BASE | profile_id)}
         for descriptor_id, profile_id in sorted(converted_descriptors.items())],
        {"native_stream_keys": native_keys},
        required_profiles, unpublished)
    (out_dir / "mortar_profiles.json").write_text(
        json.dumps(profile_document, indent=2, ensure_ascii=False),
        encoding="utf-8")
    if merged_path is not None:
        merged_path.write_text(
            json.dumps(document, indent=2, ensure_ascii=False),
            encoding="utf-8")
    pack_dir = out_dir / "mortar_pack" / "data"
    pack_dir.mkdir(parents=True, exist_ok=True)
    (pack_dir / "station_mortar_profiles.json").write_text(
        json.dumps(profile_document, indent=2, ensure_ascii=False),
        encoding="utf-8")
    demand_path: Optional[Path] = None
    if args.ammo_demand_out is not None:
        args.ammo_demand_out.parent.mkdir(parents=True, exist_ok=True)
        args.ammo_demand_out.write_text(
            json.dumps(demand_document, indent=2, ensure_ascii=False), encoding="utf-8")
        demand_path = args.ammo_demand_out

    if blocking_failures:
        status = "failed_required_profiles"
    elif advisory_failures:
        status = "ok_with_advisory_gaps"
    elif not class3_descriptors and not d38_profile_ids:
        status = "empty_no_class3_in_scope"
    else:
        status = "ok"
    report = {
        "schema": REPORT_SCHEMA,
        "source_title": args.source_title,
        "status": status,
        "enforcement": ("pinned_required" if enforced
                        else "whole_title_advisory"),
        "inputs": {
            "source_exe": str(args.source_exe),
            "host_exe": str(args.host_exe),
            "ammo_crosswalk": str(args.ammo_crosswalk),
            "ammo_state": ammo_state,
            "ammo_private_row_bytes": len(ammo_rows),
            "source_effective": (str(args.source_effective)
                                 if args.source_effective is not None else None),
            "station_records": (str(args.station_records)
                                if args.station_records is not None else None),
            "sound_private_identity": (
                str(args.sound_private_identity)
                if args.sound_private_identity is not None else None),
            "demand_document": str(demand_path) if demand_path is not None else None,
        },
        "scope": scope,
        "referenced_descriptor_count": len(scan["reachable_descriptor_ids"]),
        "class3_descriptors": {str(key): value
                               for key, value in sorted(class3_descriptors.items())},
        "converted_descriptors": {str(key): value
                                  for key, value in sorted(converted_descriptors.items())},
        "failed_descriptors": {str(key): value
                               for key, value in sorted(failed_descriptors.items())},
        "advisory_descriptors": {
            str(descriptor_id): profile_id
            for descriptor_id, profile_id in sorted(failed_descriptors.items())
            if profile_id in advisory_failures},
        "advisory_profile_ids": sorted(advisory_failures),
        "profile_ids": profile_ids,
        "converted_profile_ids": converted_profiles,
        "d38_support": {
            "referenced_support_ids": d38_scan.get("referenced_support_ids") or [],
            "required_profile_ids": d38_profile_ids,
            "native_screened_ids": d38_scan.get("native_screened_ids") or [],
            "non_native_proved_ids": d38_scan.get("non_native_proved_ids") or [],
            "ammo_undetermined_ids": d38_scan.get("ammo_undetermined_ids") or [],
            "comparison_unresolved": d38_scan.get("comparison_unresolved") or [],
            "private_ammo_required_ids": d38_scan.get("private_ammo_required_ids") or [],
            "host_unavailable_ids": d38_scan.get("host_unavailable_ids") or [],
            "host_screen": d38_scan.get("host_screen"),
            "table": d38_scan.get("references"),
        },
        "required_profiles": [{
            "source_profile_id": profile["source_profile_id"],
            "descriptor_ids": profile["descriptor_ids"],
            "vehicle_ids": profile["vehicle_ids"],
            "source_ammo_ids": profile["source_ammo_ids"],
            "ammo_slot_count": len(profile["ammo_slots"]),
        } for profile in required_profiles],
        "unconverted_required_profiles": unpublished,
        "demand": {
            "schema": DEMAND_SCHEMA,
            "empty": demand_document["empty"],
            "source_ammo_ids": demand_document["source_ammo_ids"],
            "out_of_scope": out_of_scope,
            "unresolved": demand["unresolved"],
            "diagnostics": demand["diagnostics"],
        },
        "assignments": assignments,
        "conversions": [conversions[value] for value in converted_profiles],
        "merged_document": (str(merged_path) if merged_path is not None else None),
        "profile_document": str(out_dir / "mortar_profiles.json"),
        "pack_document": str(pack_dir / "station_mortar_profiles.json"),
        "summary": profile_document["summary"],
        "no_class3_reason": (
            None if class3_descriptors else
            ("this scope declares no vehicle and reaches no class-3 station "
             "descriptor, so only the D38 support references are read"
             if scope["basis"] == "explicit_empty_vehicle_scope" else
             "no class-3 station descriptor is reached by this scope's vehicles; "
             "the profile document is empty and the union installs nothing"
             + (" (the title-wide class-3 descriptors are listed under "
                "demand.out_of_scope)"
                if out_of_scope["descriptor_profile_ids"] else ""))),
    }
    (out_dir / "producer_report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({
        "status": status,
        "enforcement": report["enforcement"],
        "scope_basis": scope["basis"],
        "vehicle_ids": scope["present_vehicle_ids"],
        "class3_descriptors": report["class3_descriptors"],
        "converted_descriptors": report["converted_descriptors"],
        "advisory_profile_ids": report["advisory_profile_ids"],
        "profile_ids": profile_ids,
        "converted_profile_ids": converted_profiles,
        "d38_profile_ids": d38_profile_ids,
        "assignments": assignments,
        "demand_source_ammo_ids": demand_document["source_ammo_ids"],
        "out_of_scope_descriptor_profile_ids":
            out_of_scope["descriptor_profile_ids"],
        "summary": profile_document["summary"],
        "documents": [report["profile_document"],
                      report["merged_document"],
                      report["pack_document"]],
    }, indent=2, ensure_ascii=False))
    return 1 if blocking_failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
