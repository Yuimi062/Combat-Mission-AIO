#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build the complete root-driven CMBS personnel row set in one entry.

This is the single generic entry the pack caller uses for a declared root
closure (for example roots 194,61 or 201).  It performs the whole personnel
stage automatically, without a hand-picked template list:

1. the root closure's ``needs`` supply every reachable SoldierTemplate and
   crew-definition reader row (``kind == "soldier_template"`` /
   ``"crew_definition"``) plus the reachable source crew templates
   (``kind == "crew_template"``); the export's own ``+0x08`` profile index is
   cross-checked against each need;
2. ``convert_cmbs_personnel_profile.build_root_profile_stage`` builds the
   definition-time selector context for every template from the explicit
   ``--source-country``/``--source-sub-variant`` inputs, actually resolves the
   profile selector through the reviewed chooser, and emits the per-template
   ``root_profile_requests`` batch with the appearance owner's real target
   identity. It then compiles one private profile row per *referenced* source
   profile index (``compile_root_profile_rows``): the row is written from the
   four-input selection, keeps the source fourth selector dimension, rewrites
   the wildcards to the host constants, and drops only entries no referenced
   template in the declared country can select;
3. ``personnel_packet_bindings.build_packet_bindings`` resolves every active
   D38/D40 Ammo packet request against the emitted Ammo crosswalk;
4. ``allocate_private_d40_crew_rows.build_document`` allocates the private
   D40 / D38 / crew-definition / profile rows, translating the D38 primary
   selector, grenade slots (approved crosswalk), Ammo pairs, equipment ids
   (typed mapping interface) and Support id, and the D40 supplementary
   selector through the primary owner's typed request/binding documents. The
   profile rows come from the stage's ``profile_row_plan`` (used verbatim);
   only a profile the plan does not cover falls back to a direct compilation;
5. ``convert_cmbs_crew_templates.build_document`` converts the reachable crew
   templates, resolving their slots to the allocated private crew-definition
   rows;
6. the run document ties each source SoldierTemplate id to its host
   crew-definition row/token, profile row, weapon set, equipment row and
   appearance target, and carries the per-(source_team, slot) bindings the
   source-group producer consumes.

Optionally, ``--pool-crew-rows`` supplies the typed pool crew source document
(``aio.cmx2.pool-crew-source-rows.v1``): every source team-row index a
converted pool slot preserves through ``FUN_0072C990`` is expanded to the
crew-definition reader rows of that team view, and those rows are allocated
into the *same* private crew-definition union as the root's soldier templates.
The raw slot value is never written as a host crew number.  A crew-definition
(or profile/D38/D40) row that the canonical export does not carry because the
pool path does not pass through the exported squad/team graph is read from the
source executable at the export's own reader base/stride
(``--source-exe``); the injected rows are recorded in
``source_row_injections`` and nothing is synthesised when the executable is
absent.

The canonical source export is parsed exactly once per invocation and the
same in-memory document feeds steps 3, 4 and 5.  No game process is read or
started, and nothing is written outside the requested output paths.

``--ammo-demands-out`` writes the root-scoped Ammo terminal demand document
(``aio.cmx2.root-personnel-ammo-demands.v1``): a top-level ``bindings`` array
holding only this root's resolved personnel requests, directly consumable by
``produce_root_ammo_records.py --personnel-bindings``.  The export-wide
packet resolution is never handed on as the root's Ammo closure.

``--appearance-requirements-out`` writes the appearance-row request document
(``aio.cmx2.personnel-appearance-row-requests.v1``): the source appearance
result ids the root's referenced profile rows select, identical to the run
document's ``appearance_private_row_requests``.  Feed its
``requested_result_ids`` to the appearance producer; its ``missing_result_ids``
are exactly the ids that keep a referenced profile row typed-blocked.

Pack files written when ``--pack-data-dir`` is supplied (exact loader names):

* ``private_personnel_d40_crew_rows.json`` (schema
  ``aio.private-personnel-d40-crew-rows.v1``; D40 + D38 + crew-definition +
  profile rows, loader tag resolution);
* ``crew_template_rows.json`` (schema
  ``cmsf2-crew-template-merged-rows-v1``).
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

SCHEMA = "aio.cmx2.root-personnel-rows.v1"
SOURCE_FIELDS_SCHEMA = "cmx2-aio-source-fields/v1"

DEFAULT_ROOT = Path(__file__).resolve().parents[1]


class RootPersonnelError(Exception):
    """The declared inputs cannot produce a consistent personnel row set."""


def _load_json(path: Path, label: str) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise RootPersonnelError(f"{label} is unreadable: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise RootPersonnelError(f"{label} is not valid JSON: {exc}") from exc


def _int_ids(values: Any) -> List[int]:
    if not isinstance(values, (list, tuple)):
        return []
    result: List[int] = []
    for value in values:
        if isinstance(value, int) and not isinstance(value, bool):
            result.append(int(value))
    return result


def _scoped_needs(closure: Dict[str, Any],
                  roots: Optional[Sequence[int]]) -> List[Dict[str, Any]]:
    """Needs of the closure that at least one requested root reaches.

    A closure computed for several roots keeps every owner in
    ``root_formation_ids``; narrowing to one root drops only the needs that
    root does not reach, while a dependency shared by several roots keeps all
    its owners.
    """
    needs = [need for need in closure.get("needs") or [] if isinstance(need, dict)]
    if not roots:
        return needs
    wanted = set(int(value) for value in roots)
    scoped = []
    for need in needs:
        owners = set(_int_ids(need.get("root_formation_ids")))
        if owners & wanted:
            scoped.append(need)
    return scoped


def _template_rows(source_document: Dict[str, Any]) -> Dict[int, Dict[str, Any]]:
    """Decoded ``personnel_soldier_template`` fields by source index.

    The canonical export decodes each row by field *name*
    (``profile_definition_index``/``weapon_definition_38_id``/
    ``weapon_definition_40_id``/``record_leading_dword``); this reads those
    names instead of re-deriving offsets, so a table whose physical layout
    differs cannot silently swap the profile and weapon fields.
    """
    rows: Dict[int, Dict[str, Any]] = {}
    for record in source_document.get("records") or []:
        if not isinstance(record, dict):
            continue
        if record.get("entity_type") != "personnel_soldier_template":
            continue
        index = record.get("source_index")
        if not isinstance(index, int) or isinstance(index, bool):
            continue
        decoded = {field.get("name"): field.get("value")
                   for field in record.get("decoded_fields") or []
                   if isinstance(field, dict)}
        rows[int(index)] = {
            "role_index": decoded.get("record_leading_dword"),
            "profile_definition_index": decoded.get("profile_definition_index"),
            "weapon_definition_38_id": decoded.get("weapon_definition_38_id"),
            "weapon_definition_40_id": decoded.get("weapon_definition_40_id"),
        }
    return rows


def _template_profile_indices(needs: Sequence[Dict[str, Any]],
                              source_document: Dict[str, Any],
                              *, extra_template_ids: Sequence[int] = ()
                              ) -> Tuple[Dict[int, int], List[Dict[str, Any]]]:
    """Per-template profile index from the closure and the export.

    A crew-definition reader row and a squad/team SoldierTemplate are the same
    table, so both are collected here.  The export's own record is the
    authority for the value; a closure need that disagrees, or an index the
    export does not decode, is reported instead of silently trusting either
    side.  ``extra_template_ids`` are typed ids from another proven source (for
    example a pool crew team's definition rows): they need the same profile
    context but no closure need exists for them.
    """
    rows = _template_rows(source_document)
    indices: Dict[int, int] = {}
    conflicts: List[Dict[str, Any]] = []
    for need in needs:
        if need.get("kind") not in ("soldier_template", "crew_definition"):
            continue
        template_id = need.get("id")
        if not isinstance(template_id, int) or isinstance(template_id, bool):
            continue
        row = rows.get(template_id)
        if row is None:
            conflicts.append({
                "template_id": template_id,
                "reason_code": "SOURCE_SOLDIER_TEMPLATE_ROW_MISSING",
            })
            continue
        row_index = row["profile_definition_index"]
        if not isinstance(row_index, int) or isinstance(row_index, bool):
            conflicts.append({
                "template_id": template_id,
                "reason_code": "SOURCE_ROW_PROFILE_INDEX_NOT_DECODED",
            })
            continue
        need_index = need.get("profile_definition_index")
        if (isinstance(need_index, int) and not isinstance(need_index, bool)
                and need_index != row_index):
            conflicts.append({
                "template_id": template_id,
                "reason_code": "PROFILE_INDEX_DISAGREES_WITH_SOURCE_ROW",
                "closure_value": need_index,
                "source_row_value": row_index,
            })
            continue
        indices[int(template_id)] = int(row_index)
    for value in extra_template_ids:
        if not isinstance(value, int) or isinstance(value, bool):
            continue
        if value in indices:
            continue
        row = rows.get(value)
        if row is None:
            conflicts.append({
                "template_id": value,
                "reason_code": "SOURCE_SOLDIER_TEMPLATE_ROW_MISSING",
            })
            continue
        row_index = row["profile_definition_index"]
        if not isinstance(row_index, int) or isinstance(row_index, bool):
            conflicts.append({
                "template_id": value,
                "reason_code": "SOURCE_ROW_PROFILE_INDEX_NOT_DECODED",
            })
            continue
        indices[value] = int(row_index)
    return indices, conflicts


def _purchase_root_nations(document: Dict[str, Any],
                           root_ids: Sequence[int],
                           *,
                           allow_missing: bool = False) -> Dict[int, int]:
    """Source nation per requested root from a purchase-roots v2 document.

    The document's ``roots[].contexts[].side`` is the source ownership-table side,
    i.e. the same 0/1/2 index domain as the CMBS nation table (0=U.S. Army,
    1=Russian Army, 2=Ukrainian Army) and the profile selector's first input.
    A root listed under several sides is refused: one formation cannot be
    placed in two nations.  ``allow_missing`` distinguishes the two honest
    "not named here" cases from a malformed pairing: a root absent from the
    document, or one whose own entries the selected source mode skips (no
    context), is left unresolved for the caller's next real source instead of
    being treated as an ambiguous identity.
    """
    if document.get("schema") != "aio.purchase-roots.v2":
        raise RootPersonnelError(
            "purchase roots schema must be 'aio.purchase-roots.v2', got "
            f"{document.get('schema')!r}")
    roots: Dict[int, Dict[str, Any]] = {}
    for root in document.get("roots") or []:
        if not isinstance(root, dict):
            continue
        formation_id = root.get("formation_id")
        if isinstance(formation_id, int) and not isinstance(formation_id, bool):
            roots[int(formation_id)] = root
    result: Dict[int, int] = {}
    for root_id in root_ids:
        root = roots.get(int(root_id))
        if root is None:
            if allow_missing:
                continue
            raise RootPersonnelError(
                f"purchase roots document has no root {root_id}; the requested root "
                "set and the purchase classification are not the same document")
        sides = sorted({
            int(context["side"])
            for context in root.get("contexts") or []
            if isinstance(context, dict) and isinstance(context.get("side"), int)
            and not isinstance(context.get("side"), bool)})
        if len(sides) > 1:
            raise RootPersonnelError(
                f"root {root_id} has source sides {sides}; exactly one source nation "
                "is required to compile its personnel profile rows")
        if not sides:
            if allow_missing:
                continue
            raise RootPersonnelError(
                f"root {root_id} has source sides []; the purchase document names no "
                "source context for it and a source nation is required to compile its "
                "personnel profile rows")
        result[int(root_id)] = sides[0]
    return result


def _ownership_root_nations(source_exe: Path, host_exe: Path,
                            root_ids: Sequence[int]) -> Dict[int, int]:
    """Source nation per requested root from the source ownership table.

    This is the same ``DAT_00AFB360`` reader the purchase classifier uses; it
    only projects the kind-1 entry's block side, so the builder does not need a
    second roster model.  A root absent from the table, or listed under several
    sides, is refused.
    """
    from purchase_static_tables import read_static_inputs  # local import: PE only

    try:
        static = read_static_inputs(
            Path(source_exe), Path(host_exe),
            read_source_flags=False, read_host_flags=False)
    except SystemExit as exc:
        raise RootPersonnelError(
            f"source ownership table could not be read from {source_exe}: {exc}") from exc
    sides: Dict[int, set] = {}
    for block in static["roster"].get("blocks") or []:
        side = block.get("side")
        if not isinstance(side, int):
            continue
        for entry in block.get("entries") or []:
            if not isinstance(entry, dict) or entry.get("kind") != 1:
                continue
            key = entry.get("key")
            if isinstance(key, int) and not isinstance(key, bool):
                sides.setdefault(int(key), set()).add(int(side))
    result: Dict[int, int] = {}
    for root_id in root_ids:
        values = sorted(sides.get(int(root_id), set()))
        if len(values) > 1:
            raise RootPersonnelError(
                f"root {root_id} has source ownership sides {values}; exactly one "
                "source nation is required to compile its personnel profile rows")
        if len(values) == 1:
            result[int(root_id)] = values[0]
    return result


def _resolve_root_nations(*, requested_roots: Sequence[int],
                          purchase_roots_document: Optional[Dict[str, Any]],
                          source_executable: Optional[Path],
                          host_exe: Path,
                          declared_country: Optional[int],
                          allow_declared_for_unknown: bool
                          ) -> Tuple[Dict[int, int], Optional[str], List[int], List[int]]:
    """Source nation per root, from the real purchase/ownership sources only.

    Returns ``(root_nations, source, unknown, declared)``.  Two real sources are
    consulted in order and neither invents a value:

    1. the purchase-roots document's ``roots[].contexts[].side`` -- the source
       ownership-table side of the root's own entry, or of the nearest
       mode-eligible ancestor layer when the root has no own entry (a declared
       inherited formation such as root 9 gets the side of its real ancestor
       context, and that context's ``membership`` stays ``inherited``);
    2. the source ownership table read from the source executable, for roots
       whose own entries the selected source mode skips (no context).

    A root that neither source names keeps *no* source nation; ``declared_country``
    is a caller-declared external input and is only entered, listed in
    ``declared``, when the caller explicitly allowed that substitution.  It is
    never reported as the root's real source nation.  Contexts on several sides
    are a real ambiguity and are refused by ``_purchase_root_nations``.
    """
    root_nations: Dict[int, int] = {}
    unknown: List[int] = []
    declared: List[int] = []
    document_named = 0
    source: Optional[str] = None
    if purchase_roots_document is not None:
        root_nations = _purchase_root_nations(
            purchase_roots_document, requested_roots, allow_missing=True)
        document_named = len(root_nations)
        source = "purchase_roots_document"
    remaining = [root_id for root_id in requested_roots
                 if int(root_id) not in root_nations]
    if remaining and source_executable is not None and Path(source_executable).is_file():
        root_nations.update(_ownership_root_nations(
            Path(source_executable), Path(host_exe), remaining))
        source = ("purchase_roots_document+source_ownership_table" if document_named
                  else "source_ownership_table")
    if not document_named and (source_executable is None
                               or not Path(source_executable).is_file()):
        return root_nations, None, unknown, declared
    unknown = [root_id for root_id in requested_roots if int(root_id) not in root_nations]
    if unknown:
        if not allow_declared_for_unknown:
            raise RootPersonnelError(
                "roots " + ",".join(str(value) for value in unknown)
                + " have no source nation in the purchase roots document or the source "
                "ownership table; a single --source-country default is not substituted "
                "for a missing source identity (pass "
                "--allow-declared-country-for-unknown-roots with an explicit "
                "--source-country to declare the external substitution)")
        if declared_country is None:
            raise RootPersonnelError(
                "roots " + ",".join(str(value) for value in unknown)
                + " have no source nation and --allow-declared-country-for-unknown-roots "
                "was requested without an explicit --source-country to declare")
        for root_id in unknown:
            root_nations[root_id] = declared_country
        declared = list(unknown)
    if declared:
        source = (source or "source_ownership_table") + "_with_declared_country_substitution"
    return root_nations, source, unknown, declared


def _template_source_countries(needs: Sequence[Dict[str, Any]],
                               template_ids: Sequence[int],
                               root_nation: Dict[int, int],
                               requested_roots: Sequence[int]
                               ) -> Dict[int, int]:
    """Source nation per template from the roots that actually reach it.

    A template is instantiated inside a root formation, and every shadow child
    node inherits the root's placed host nation (hooks.cpp BuildChildNode passes
    parent_nation).  The template's source nation is therefore the source side of
    the requested roots that reference it; a template reached by roots of two
    different nations is refused instead of being folded into one default.
    """
    wanted = {int(root) for root in requested_roots}
    by_template: Dict[int, set] = {}
    for need in needs:
        if need.get("kind") not in ("soldier_template", "crew_definition"):
            continue
        template_id = need.get("id")
        if not isinstance(template_id, int) or isinstance(template_id, bool):
            continue
        sides: set = set()
        for root_id in need.get("root_formation_ids") or []:
            if not isinstance(root_id, int) or isinstance(root_id, bool):
                continue
            if int(root_id) not in wanted:
                continue
            side = root_nation.get(int(root_id))
            if side is None:
                continue
            sides.add(side)
        if sides:
            by_template.setdefault(int(template_id), set()).update(sides)
    result: Dict[int, int] = {}
    for template_id in template_ids:
        sides = sorted(by_template.get(int(template_id), set()))
        if len(sides) > 1:
            raise RootPersonnelError(
                f"template {template_id} is reached by roots of source nations "
                f"{sides}; one private profile row cannot serve two source nations")
        if len(sides) == 1:
            result[int(template_id)] = sides[0]
    return result


def _binding_for_template(template_id: int,
                          crew_row: Optional[Dict[str, Any]],
                          profile_stage_record: Optional[Dict[str, Any]],
                          team_slot_bindings: Sequence[Dict[str, Any]],
                          crew_slot_bindings: Sequence[Dict[str, Any]],
                          field_row: Optional[Dict[str, Any]]
                          ) -> Dict[str, Any]:
    """One source-template identity card for the pack and the group producer."""
    resolution = profile_stage_record or {}
    return {
        "source_template_id": template_id,
        "source_role_index": (field_row or {}).get("role_index"),
        "source_profile_definition_index": (field_row or {}).get(
            "profile_definition_index"),
        "source_weapon_definition_38_id": (field_row or {}).get(
            "weapon_definition_38_id"),
        "source_weapon_definition_40_id": (field_row or {}).get(
            "weapon_definition_40_id"),
        "profile_stage_status": resolution.get("status"),
        "profile_selector_inputs": resolution.get("selector_inputs"),
        "selected_source_appearance_result_id": resolution.get(
            "source_appearance_result_id"),
        "appearance_target_status": resolution.get("appearance_target_status"),
        "appearance_target": resolution.get("appearance_target"),
        "host_appearance_variant_index": resolution.get(
            "host_appearance_variant_index"),
        "private_crew_definition": (
            {
                "reference": crew_row.get("reference"),
                "expected_union_index": crew_row.get("expected_union_index"),
                "token": crew_row.get("token"),
                "role_index": crew_row.get("role_index"),
                "profile_row_reference": crew_row.get("profile_index"),
                "profile_row_status": crew_row.get("profile_row_status"),
                "weapon_set_index": crew_row.get("weapon_set_index"),
                "weapon_set_mode": crew_row.get("weapon_set_mode"),
                "equipment_index": crew_row.get("equipment_index"),
                "status": crew_row.get("status"),
                "producer_status": crew_row.get("producer_status"),
                "chain_complete": crew_row.get("chain_complete"),
                "unresolved_fields": crew_row.get("unresolved_fields"),
                "weapon_set_semantic_gaps": crew_row.get(
                    "weapon_set_semantic_gaps"),
                "packet_pairs": crew_row.get("packet_pairs"),
                "root_profile_context": crew_row.get("root_profile_context"),
            } if crew_row is not None else None),
        "team_slot_bindings": [binding for binding in team_slot_bindings
                               if binding.get("source_soldier_template_id") == template_id],
        "crew_slot_bindings": [binding for binding in crew_slot_bindings
                               if binding.get("source_crew_definition_row") == template_id],
    }


def _pool_crew_teams(document: Optional[Dict[str, Any]]
                     ) -> List[Dict[str, Any]]:
    """Typed pool-crew teams from the pool crew source document.

    A converted vehicle pool slot may carry a source crew-team index instead of
    a host crew number (``FUN_0072C990`` preserves a positive node+0x18 and
    ``FUN_0072E7F0`` case 4 reads it through ``FUN_0070B500``).  The slot value
    is a CMBS team-row index, so it is never written into the merged crew union
    as-is: each team is expanded to its source crew-definition rows, which the
    allocator turns into private rows of the *same* crew union.
    """
    if document is None:
        return []
    if document.get("schema") != "aio.cmx2.pool-crew-source-rows.v1":
        raise RootPersonnelError(
            "pool crew rows schema must be 'aio.cmx2.pool-crew-source-rows.v1', "
            f"got {document.get('schema')!r}")
    views = {
        view.get("source_crew_template_id"): view
        for view in document.get("crew_views") or []
        if isinstance(view, dict)}
    host_mapping = document.get("host_mapping") or {}
    teams: List[Dict[str, Any]] = []
    for row in document.get("rows") or []:
        if not isinstance(row, dict):
            raise RootPersonnelError("pool crew rows must be objects")
        team_id = row.get("crew_template_id")
        if not isinstance(team_id, int) or isinstance(team_id, bool):
            raise RootPersonnelError(
                f"pool crew row has no integer crew_template_id: {row!r}")
        view = views.get(team_id)
        if view is None:
            # The team row is the authority for its slots; a row without the
            # read view cannot be expanded, so it is refused instead of being
            # emitted as an empty (unknowable) crew.
            raise RootPersonnelError(
                f"pool crew row {team_id} has no crew view in the document; "
                "the team's slots were not read")
        slots = []
        for slot in view.get("slots") or []:
            if not isinstance(slot, dict):
                raise RootPersonnelError("pool crew view slots must be objects")
            definition_row = slot.get("crew_definition_row")
            if not isinstance(definition_row, int) or isinstance(definition_row, bool):
                raise RootPersonnelError(
                    f"pool crew team {team_id} slot has no integer crew_definition_row")
            slots.append({
                "slot_index": slot.get("slot_index"),
                "seat_value": slot.get("seat_value"),
                "team_row_offset": slot.get("team_row_offset"),
                "view_offset": slot.get("view_offset"),
                "source_crew_definition_row": definition_row,
            })
        teams.append({
            "source_crew_template_id": team_id,
            "owner_formation_id": row.get("owner_formation_id"),
            "pool_slot": row.get("pool_slot"),
            "slot_index": (row.get("slot_index")
                           if row.get("slot_index") is not None
                           else (row.get("evidence") or {}).get("slot_index")),
            "vehicle_id": row.get("vehicle_id"),
            "source_ref": row.get("source_ref"),
            "crew_view_va": view.get("crew_view_va"),
            "token": view.get("token"),
            "source_crew_index_conditional": bool(
                view.get("conditional_pool_reference")),
            "runtime_crew_approved": bool(row.get("runtime_crew_approved")),
            "host_mapping_status": (
                (row.get("evidence") or {}).get("host_mapping_status")
                or host_mapping.get("status")),
            "host_mapping_note": host_mapping.get("note"),
            "slots": slots,
        })
    return teams


SOURCE_ROW_INJECTION_SCHEMA = "aio.cmx2.root-personnel-source-row-injections.v1"


def _family_indexes(document: Dict[str, Any]) -> Dict[str, Dict[int, Dict[str, Any]]]:
    """Index the export's records by entity type and source index."""
    indexes: Dict[str, Dict[int, Dict[str, Any]]] = {}
    for record in document.get("records") or []:
        if not isinstance(record, dict):
            continue
        entity_type = record.get("entity_type")
        index = record.get("source_index")
        if isinstance(entity_type, str) and type(index) is int:
            indexes.setdefault(entity_type, {})[index] = record
    return indexes


def _source_reader_geometry() -> Dict[str, Tuple[int, int]]:
    """Reader base/stride the canonical export itself uses for these families.

    A pool crew slot reaches a team-row index outside the exported squad/team
    graph, so its crew-definition reader row (and the rows that row names) can
    be absent from the export.  Reading them at the export's own coordinates
    keeps one geometry instead of inventing a second one.
    """
    from parser_cmbs import (  # local import, the export owns these constants
        PERSONNEL_DEF38_BASE_VA,
        PERSONNEL_DEF38_STRIDE,
        PERSONNEL_DEF40_BASE_VA,
        PERSONNEL_DEF40_STRIDE,
        PERSONNEL_PROFILE_BASE_VA,
        PERSONNEL_PROFILE_STRIDE,
        PERSONNEL_TEMPLATE_READER_BASE_VA,
        PERSONNEL_TEMPLATE_READER_STRIDE,
    )
    return {
        "personnel_soldier_template": (PERSONNEL_TEMPLATE_READER_BASE_VA,
                                       PERSONNEL_TEMPLATE_READER_STRIDE),
        "personnel_weapon_definition_38": (PERSONNEL_DEF38_BASE_VA,
                                           PERSONNEL_DEF38_STRIDE),
        "personnel_weapon_definition_40": (PERSONNEL_DEF40_BASE_VA,
                                           PERSONNEL_DEF40_STRIDE),
        "personnel_profile_definition": (PERSONNEL_PROFILE_BASE_VA,
                                         PERSONNEL_PROFILE_STRIDE),
    }


def _template_record_from_raw(raw: bytes, index: int, va: int,
                              file_offset: Optional[int],
                              geometry: Dict[str, Any],
                              provenance: Dict[str, Any]) -> Dict[str, Any]:
    """One ``personnel_soldier_template`` record with the export's field names.

    ``raw`` is the 0x18-byte reader row: u32 wire key, role/class index, profile
    index, definition-38 index, definition-40 index, next row's self index.
    """
    def u32(offset: int) -> int:
        return struct.unpack_from("<I", raw, offset)[0]

    decoded = [
        {"name": "wire_key_dword", "offset": 0x00, "width": 4, "encoding": "u32",
         "value": u32(0x00), "evidence": "UNKNOWN",
         "semantics": ("leading DWORD of the 0x18-byte reader row; the reader "
                       "compares only the low 16 bits as key material"),
         "raw_hex": raw[0x00:0x04].hex()},
        {"name": "record_leading_dword", "offset": 0x04, "width": 4,
         "encoding": "u32", "value": u32(0x04), "evidence": "INFERRED",
         "semantics": ("role/class index read by the crew-definition consumers; "
                       "the pool crew view's own role index is cross-checked "
                       "against this value"),
         "raw_hex": raw[0x04:0x08].hex()},
        {"name": "profile_definition_index", "offset": 0x08, "width": 4,
         "encoding": "u32", "value": u32(0x08), "evidence": "VERIFIED",
         "semantics": "profile row index consumed by the profile selector path",
         "raw_hex": raw[0x08:0x0C].hex()},
        {"name": "weapon_definition_38_id", "offset": 0x0C, "width": 4,
         "encoding": "u32", "value": u32(0x0C), "evidence": "VERIFIED",
         "semantics": "index of the 0x38-byte weapon-definition consumer slice",
         "raw_hex": raw[0x0C:0x10].hex()},
        {"name": "weapon_definition_40_id", "offset": 0x10, "width": 4,
         "encoding": "u32", "value": u32(0x10), "evidence": "VERIFIED",
         "semantics": "index of the 0x40-byte weapon-definition consumer slice",
         "raw_hex": raw[0x10:0x14].hex()},
        {"name": "next_record_self_index_dword", "offset": 0x14, "width": 4,
         "encoding": "u32", "value": u32(0x14), "evidence": "UNKNOWN",
         "semantics": ("outside the 0x14-byte consumer payload; the reader "
                       "records it as the next indexed record's self index"),
         "raw_hex": raw[0x14:0x18].hex()},
    ]
    return {
        "entity_type": "personnel_soldier_template",
        "source_index": index,
        "raw_va": f"0x{va:08X}",
        "raw_offset": file_offset,
        "raw_bytes": raw.hex(),
        "raw_size": len(raw),
        "decoded_fields": decoded,
        "consumer_evidence": provenance["consumer_evidence"],
        "source_geometry": geometry,
        "source_row_injection": provenance["source_row_injection"],
    }


def _definition_record_from_raw(entity_type: str, index: int, va: int,
                                file_offset: Optional[int], raw: bytes,
                                geometry: Dict[str, Any],
                                provenance: Dict[str, Any]) -> Dict[str, Any]:
    """One D38/D40 record with the parser's canonical consumer views."""
    from export_infantry_reachable import (  # local import, shared builders
        _definition_38_source_fields,
        _definition_40_source_fields,
        native_layout,
    )
    from parser_cmbs import (  # local import, the export owns this rule
        _personnel_ammo_request_references,
        _personnel_builder_accounting,
    )

    layout = native_layout("CMBS")
    if entity_type == "personnel_weapon_definition_38":
        builder = _definition_38_source_fields(list(raw), "CMBS", layout)
        consumers: Tuple[str, ...] = ("packet_id_zero",)
    elif entity_type == "personnel_weapon_definition_40":
        builder = _definition_40_source_fields(list(raw), "CMBS", layout)
        consumers = ("count_lt_1", "packet_id_zero")
    else:  # personnel_profile_definition keeps its raw bytes only
        return {
            "entity_type": entity_type,
            "source_index": index,
            "raw_va": f"0x{va:08X}",
            "raw_offset": file_offset,
            "raw_bytes": raw.hex(),
            "raw_size": len(raw),
            "source_geometry": geometry,
            "source_row_injection": provenance["source_row_injection"],
        }
    record = {
        "entity_type": entity_type,
        "source_index": index,
        "raw_va": f"0x{va:08X}",
        "raw_offset": file_offset,
        "raw_bytes": raw.hex(),
        "raw_size": len(raw),
        "consumer_evidence": provenance["consumer_evidence"],
        "source_geometry": geometry,
        "source_row_injection": provenance["source_row_injection"],
        **_personnel_builder_accounting(builder),
    }
    for key in ("consumer_subviews", "ammo_pair_consumer_views"):
        if builder.get(key):
            record[key] = builder[key]
    record["source_references"] = {
        "identity_domain": (
            "CMBS weapon_definition_38_id"
            if entity_type == "personnel_weapon_definition_38"
            else "CMBS weapon_definition_40_id"),
        "target_rows": [],
        "ammo_packet_requests": _personnel_ammo_request_references(
            record, consumers=consumers),
    }
    return record


def _inject_missing_source_rows(
        document: Dict[str, Any],
        pool_teams: Sequence[Dict[str, Any]],
        source_executable: Optional[Path],
        *,
        expected_sha256: Optional[str] = None,
        extra_crew_views: Sequence[Dict[str, Any]] = (),
) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    """Read pool-crew-reached source rows the canonical export does not carry.

    The root closure's own squad/team graph never names the source team rows a
    converted pool slot or specialist-teams catalog row preserves, so the export
    can legitimately omit their crew-definition rows and the profile/D38/D40
    rows those name.  Each such row is read from the source executable at the
    export's reader coordinates; the injected set is closed over the template
    row's three references.  When no row is missing the document is returned
    unchanged.
    """
    indexes = _family_indexes(document)
    required: Dict[str, set] = {}

    def require(entity_type: str, index: int) -> None:
        if index < 0:
            raise RootPersonnelError(
                f"pool crew source row names a negative {entity_type} index: {index}")
        required.setdefault(entity_type, set()).add(index)

    for team in pool_teams:
        for slot in team["slots"]:
            require("personnel_soldier_template",
                    slot["source_crew_definition_row"])

    for view in extra_crew_views:
        for slot in view.get("slots") or []:
            crew_def_id = int(slot.get("crew_definition_row") or 0)
            if crew_def_id > 0:
                require("personnel_soldier_template", crew_def_id)

    missing: Dict[str, List[int]] = {}
    for entity_type, values in required.items():
        absent = sorted(value for value in values
                        if value not in indexes.get(entity_type, {}))
        if absent:
            missing[entity_type] = absent
    if not missing:
        return document, None
    if source_executable is None:
        detail = ", ".join(f"{entity}[{','.join(str(v) for v in values)}]"
                           for entity, values in sorted(missing.items()))
        raise RootPersonnelError(
            "pool crew rows reach source rows the canonical export does not "
            f"carry: {detail}.  Pass --source-exe with the CMBS executable so "
            "the exact reader rows are read at the export's coordinates; the "
            "full export is never re-run for this stage")

    import hashlib

    source_executable = Path(source_executable)
    try:
        payload = source_executable.read_bytes()
    except OSError as exc:
        raise RootPersonnelError(
            f"source executable is unreadable: {source_executable}: {exc}") from exc
    sha256 = hashlib.sha256(payload).hexdigest()
    if expected_sha256 and sha256 != expected_sha256:
        raise RootPersonnelError(
            f"source executable hash {sha256} does not match the pool crew "
            f"document's declared source_file_sha256 {expected_sha256}")

    from parser_cmbs import MiniPE

    pe = MiniPE(str(source_executable))
    geometry = _source_reader_geometry()
    records = list(document.get("records") or [])
    report_rows: List[Dict[str, Any]] = []
    injected: Dict[str, Dict[int, Dict[str, Any]]] = {}

    def pool_team_owners(entity_type: str, index: int) -> List[Dict[str, Any]]:
        owners: List[Dict[str, Any]] = []
        for team in pool_teams:
            for slot in team["slots"]:
                if (entity_type == "personnel_soldier_template"
                        and slot["source_crew_definition_row"] == index):
                    owners.append({
                        "source_crew_template_id": team["source_crew_template_id"],
                        "pool_slot": team["pool_slot"],
                        "slot_index": slot["slot_index"],
                    })
        for view in extra_crew_views:
            for slot in view.get("slots") or []:
                if (entity_type == "personnel_soldier_template"
                        and int(slot.get("crew_definition_row") or 0) == index):
                    owners.append({
                        "source_crew_template_id": view["source_crew_template_id"],
                        "specialist_teams_catalog": True,
                        "slot_index": slot["slot_index"],
                    })
        return owners

    def owners_for(entity_type: str, index: int,
                   parent_templates: Dict[str, List[int]]) -> List[Dict[str, Any]]:
        if entity_type == "personnel_soldier_template":
            return pool_team_owners(entity_type, index)
        return [{"referenced_by_source_template_id": template_id}
                for template_id in parent_templates.get(entity_type + ":" + str(index),
                                                        [])]

    # Close the set: an injected soldier-template row names its profile, D38
    # and D40 rows; those rows are read in the same pass.
    parent_templates: Dict[str, List[int]] = {}
    pending = {entity: set(values) for entity, values in missing.items()}
    while pending:
        entity_type = sorted(pending)[0]
        values = sorted(pending.pop(entity_type))
        base, stride = geometry[entity_type]
        for index in values:
            if index in indexes.get(entity_type, {}):
                continue
            va = base + index * stride
            file_offset = pe.va_to_file_offset(va)
            try:
                raw = pe.read_bytes_at_va(va, stride)
            except ValueError as exc:
                raise RootPersonnelError(
                    f"{entity_type}[{index}] at 0x{va:08X} is not a file-backed "
                    f"range of {source_executable}: {exc}") from exc
            owner_rows = owners_for(entity_type, index, parent_templates)
            readers = {
                "reader_base_va": f"0x{base:08X}",
                "reader_stride_bytes": stride,
                "reader_window_bytes": stride,
                "export_reference": (
                    "parser_cmbs personnel reader coordinates; the pool crew "
                    "document's crew view declares the same slice base/stride"),
            }
            provenance = {
                "consumer_evidence": (
                    "read at the reader coordinates the canonical export uses; "
                    "the row is a pool-crew-reached source row, not a guessed id"),
                "source_row_injection": {
                    "reason": (
                        "pool crew source rows reach this row, but the canonical "
                        "export's squad/team graph does not name it"),
                    "declared_by": "pool_crew_rows",
                    "required_by": owner_rows,
                    "source_executable": str(source_executable),
                    "source_file_sha256": sha256,
                    **readers,
                },
            }
            if entity_type == "personnel_soldier_template":
                record = _template_record_from_raw(
                    raw, index, va, file_offset, readers, provenance)
                profile_id, d38_id, d40_id = struct.unpack_from("<III", raw, 0x08)
                # Profile row 0 is a real fallback-domain row, not a sentinel;
                # the two weapon-definition indices use 0 as "none".
                pending.setdefault("personnel_profile_definition",
                                   set()).add(profile_id)
                for target_entity, target_id in (
                        ("personnel_weapon_definition_38", d38_id),
                        ("personnel_weapon_definition_40", d40_id)):
                    if target_id == 0:
                        continue
                    pending.setdefault(target_entity, set()).add(target_id)
                    parent_templates.setdefault(
                        f"{target_entity}:{target_id}", []).append(index)
            else:
                record = _definition_record_from_raw(
                    entity_type, index, va, file_offset, raw, readers, provenance)
            records.append(record)
            indexes.setdefault(entity_type, {})[index] = record
            injected.setdefault(entity_type, {})[index] = record
            report_rows.append({
                "entity_type": entity_type,
                "source_index": index,
                "raw_va": f"0x{va:08X}",
                "raw_file_offset": file_offset,
                "raw_bytes": len(raw),
                **readers,
                "required_by": owner_rows,
                "derived_from_source_template_ids": sorted(set(
                    parent_templates.get(f"{entity_type}:{index}", []))),
            })
    report = {
        "schema": SOURCE_ROW_INJECTION_SCHEMA,
        "source_executable": str(source_executable),
        "source_file_sha256": sha256,
        "reason": (
            "pool crew source rows reach personnel source rows the canonical "
            "export does not carry; each row is read at the export's reader "
            "coordinates"),
        "rows": report_rows,
        "injected_counts": {entity: len(rows)
                            for entity, rows in sorted(injected.items())},
        "runtime_ready": False,
    }
    updated = dict(document)
    updated["records"] = records
    return updated, report


def build_root_personnel_rows(
        *,
        root: Path,
        closure: Dict[str, Any],
        source_document: Dict[str, Any],
        host_exe: Path,
        role_bindings_path: Path,
        name_namespace_path: Path,
        ammo_capture_path: Path,
        ammo_crosswalk_path: Path,
        appearance_private_rows_path: Optional[Path],
        roots: Optional[Sequence[int]] = None,
        source_country: Optional[int],
        source_sub_variant: int,
        profile_projection: Optional[Dict[str, Any]] = None,
        primary_requests_document: Optional[Dict[str, Any]] = None,
        primary_bindings_document: Optional[Dict[str, Any]] = None,
        grenade_crosswalk_document: Optional[Dict[str, Any]] = None,
        grenade_references_path: Optional[Path] = None,
        field_mappings_document: Optional[Dict[str, Any]] = None,
        smallarm_records_path: Optional[Path] = None,
        smallarm_union_path: Optional[Path] = None,
        complete_payload_paths: Optional[Sequence[Path]] = None,
        support_map_path: Optional[Path] = None,
        crew_template_rows_path: Optional[Path] = None,
        pool_crew_rows_document: Optional[Dict[str, Any]] = None,
        pool_crew_rows_path: Optional[Path] = None,
        specialist_teams_document: Optional[Dict[str, Any]] = None,
        purchase_roots_document: Optional[Dict[str, Any]] = None,
        source_executable: Optional[Path] = None,
        declared_country_for_unknown_roots: bool = False,
        primary_requests_path: Optional[Path] = None,
        primary_bindings_path: Optional[Path] = None,
        grenade_crosswalk_path: Optional[Path] = None,
        field_mappings_path: Optional[Path] = None,
        identity_registry_path: Optional[Path] = None,
        pack_id: Optional[str] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Run the whole personnel stage; returns (run document, allocator document)."""
    from convert_cmbs_personnel_profile import (
        HOST_NATION_PLACEMENT,
        appearance_row_requests,
        build_profile_projection,
        build_root_profile_stage,
    )
    from personnel_packet_bindings import build_packet_bindings
    from allocate_private_d40_crew_rows import build_document as build_private_rows
    from allocate_private_d40_crew_rows import pool_crew_view_templates
    from convert_cmbs_crew_templates import (
        build_document as build_crew_templates,
        packet_bindings_view,
    )
    from allocate_private_d40_crew_rows import private_rows_manifest

    root = Path(root)
    scoped = _scoped_needs(closure, roots)
    pool_teams = _pool_crew_teams(pool_crew_rows_document)

    specialist_views: List[Dict[str, Any]] = []
    specialist_team_nations: Dict[int, int] = {}
    specialist_team_ids: List[int] = []
    specialist_crew_definition_ids: List[int] = []
    if specialist_teams_document is not None:
        if source_executable is None:
            raise RootPersonnelError(
                "--source-exe is required when --specialist-teams-capture is supplied")
        from specialist_teams_membership import (
            SPECIALIST_TEAM_REFERENCE_KIND,
            scoped_specialist_crew_views,
            specialist_team_crew_views,
            specialist_team_source_nations,
        )
        spec_loaded = specialist_team_crew_views(
            specialist_teams_document, source_executable)
        all_specialist_views = spec_loaded["crew_views"]
        all_specialist_nations = specialist_team_source_nations(
            specialist_teams_document)
        # Scope the specialist catalog to the teams/crew definitions this root
        # closure actually names.  The capture holds every specialist team in
        # the title; a team the closure never references must not inject crew
        # definitions or impose a nation requirement (a wildcard-side-only team
        # would otherwise demand a guessed nationality for an unrelated root).
        referenced_team_ids = {
            int(need["id"]) for need in scoped
            if need.get("kind") == SPECIALIST_TEAM_REFERENCE_KIND
            and isinstance(need.get("id"), int)}
        referenced_team_ids |= {
            int(x) for x in (closure.get("needed_team_ids") or [])
            if isinstance(x, int)}
        referenced_team_ids |= {
            int(x) for x in (closure.get("pool_candidate_team_ids") or [])
            if isinstance(x, int)}
        referenced_crew_templates = {
            int(need["id"]) for need in scoped
            if need.get("kind") == "crew_template" and isinstance(need.get("id"), int)}
        referenced_crew_definitions = {
            int(need["id"]) for need in scoped
            if need.get("kind") == "crew_definition" and isinstance(need.get("id"), int)}

        specialist_views = scoped_specialist_crew_views(
            all_specialist_views,
            team_ids=referenced_team_ids,
            crew_template_ids=referenced_crew_templates,
            crew_definition_ids=referenced_crew_definitions)
        specialist_team_ids = sorted(
            {int(view["source_crew_template_id"]) for view in specialist_views})
        specialist_team_nations = {
            int(team_id): nation
            for team_id, nation in all_specialist_nations.items()
            if int(team_id) in set(specialist_team_ids)}
        specialist_crew_definition_ids = sorted({
            int(slot["crew_definition_row"])
            for view in specialist_views
            for slot in view.get("slots") or []
            if int(slot.get("crew_definition_row") or 0) > 0
        })

    source_document, injection_report = _inject_missing_source_rows(
        source_document, pool_teams, source_executable,
        expected_sha256=((pool_crew_rows_document or {}).get(
            "source_file_sha256")),
        extra_crew_views=specialist_views)
    pool_crew_definition_ids = sorted({
        slot["source_crew_definition_row"]
        for team in pool_teams for slot in team["slots"]})
    pool_crew_template_ids = sorted({
        int(team["source_crew_template_id"]) for team in pool_teams})
    # The pool crew source document carries the +0x04 crew window of each
    # converted pool slot's source team row, plus the direct type-tag 4 crew
    # views the same formation scan reached.  The export's squad/team graph
    # may never reach those rows, so their views are handed to the allocator
    # and merged into the one crew-view block instead of being treated as a
    # second team family.
    pool_crew_views = (pool_crew_view_templates(pool_crew_rows_document)
                       if pool_crew_rows_document is not None else None)
    if specialist_views:
        merged_views: List[Dict[str, Any]] = list(pool_crew_views or [])
        by_tid = {int(v["source_crew_template_id"]): v for v in merged_views}
        for spec_view in specialist_views:
            tid = int(spec_view["source_crew_template_id"])
            existing_view = by_tid.get(tid)
            if existing_view is None:
                merged_views.append(spec_view)
                by_tid[tid] = spec_view
            else:
                existing_slots = [
                    (int(s["slot_index"]), int(s["crew_definition_row"]), int(s["seat_value"]))
                    for s in existing_view.get("slots") or []
                    if int(s.get("crew_definition_row") or 0) > 0
                ]
                spec_slots = [
                    (int(s["slot_index"]), int(s["crew_definition_row"]), int(s["seat_value"]))
                    for s in spec_view.get("slots") or []
                    if int(s.get("crew_definition_row") or 0) > 0
                ]
                if existing_slots != spec_slots:
                    raise RootPersonnelError(
                        f"specialist team {tid} slots {spec_slots} disagree with pool crew view slots {existing_slots}")
                kinds = list(existing_view.get("source_reference_kinds") or [])
                if SPECIALIST_TEAM_REFERENCE_KIND not in kinds:
                    kinds.append(SPECIALIST_TEAM_REFERENCE_KIND)
                existing_view["source_reference_kinds"] = kinds
        pool_crew_views = merged_views

    profile_indices, index_conflicts = _template_profile_indices(
        scoped, source_document,
        extra_template_ids=sorted(set(pool_crew_definition_ids) | set(specialist_crew_definition_ids)))
    row_cards = _template_rows(source_document)
    soldier_ids = sorted({
        int(need["id"]) for need in scoped
        if need.get("kind") == "soldier_template"
        and isinstance(need.get("id"), int) and not isinstance(need.get("id"), bool)})
    crew_definition_ids = sorted({
        int(need["id"]) for need in scoped
        if need.get("kind") == "crew_definition"
        and isinstance(need.get("id"), int) and not isinstance(need.get("id"), bool)}
        | set(pool_crew_definition_ids)
        | set(specialist_crew_definition_ids))
    crew_template_ids = sorted({
        int(need["id"]) for need in scoped
        if need.get("kind") == "crew_template"
        and isinstance(need.get("id"), int) and not isinstance(need.get("id"), bool)}
        | set(specialist_team_ids))
    # The export's team table is a catalogue.  Only team rows the declared
    # roots actually reach may become root team slots or crew-view contexts;
    # every other row stays a lookup source inside the allocator, never an
    # emitted private row or team binding.
    crew_view_template_ids = sorted({
        int(need["id"]) for need in scoped
        if need.get("kind") in ("team", "crew_template")
        and isinstance(need.get("id"), int) and not isinstance(need.get("id"), bool)}
        | set(crew_template_ids)
        | set(pool_crew_template_ids)
        | set(specialist_team_ids))
    template_ids = sorted(set(soldier_ids) | set(crew_definition_ids))

    # The real source nation of every template comes from the roots that reach
    # it.  The purchase document the import already selected its roots from is
    # preferred; without it the source ownership table read from the source
    # executable is the same side domain.  A root neither document names has no
    # source nation: the single explicit --source-country is a caller-declared
    # external input, never this root's source identity, and is only accepted
    # for such a root when it is explicitly marked as a declared substitution.
    requested_roots = sorted({
        int(value) for value in (roots if roots is not None
                                 else closure.get("roots") or [])
        if isinstance(value, int) and not isinstance(value, bool)})
    (root_nations, root_nation_source,
     root_nation_unknown, root_nation_declared) = _resolve_root_nations(
        requested_roots=requested_roots,
        purchase_roots_document=purchase_roots_document,
        source_executable=source_executable,
        host_exe=host_exe,
        declared_country=source_country,
        allow_declared_for_unknown=declared_country_for_unknown_roots)
    if source_country is None and not root_nations:
        raise RootPersonnelError(
            "no source nation is available for any requested root: the purchase roots "
            "document and the source ownership table named none of "
            + ",".join(str(value) for value in requested_roots)
            + "; pass --purchase-roots (roots[].contexts[].side) or --source-exe (the "
            "source ownership table), or declare --source-country explicitly "
            "(0=American, 1=Russian, 2=Ukrainian); it is never defaulted here")
    template_countries: Optional[Dict[int, int]] = None
    placement: Optional[Dict[int, int]] = None
    used_source_countries: List[int] = []
    if root_nations:
        template_countries = _template_source_countries(
            scoped, template_ids, root_nations, requested_roots)
        placement = HOST_NATION_PLACEMENT
        used_source_countries = sorted(set(template_countries.values()))
    if specialist_views:
        specialist_def_sides: Dict[int, set] = {}
        for view in specialist_views:
            team_id = int(view["source_crew_template_id"])
            spec_side = specialist_team_nations.get(team_id)
            if spec_side is None:
                continue
            for slot in view.get("slots") or []:
                cid = int(slot.get("crew_definition_row") or 0)
                if cid > 0:
                    specialist_def_sides.setdefault(cid, set()).add(spec_side)
        for cid, sides in sorted(specialist_def_sides.items()):
            if len(sides) > 1:
                raise RootPersonnelError(
                    f"specialist crew_definition {cid} is reached by teams with "
                    f"conflicting non-wildcard source_sides {sorted(sides)}")
            spec_side = next(iter(sides))
            if template_countries is not None and cid in template_countries:
                if template_countries[cid] != spec_side:
                    raise RootPersonnelError(
                        f"specialist crew_definition {cid} nation mismatch: "
                        f"root_nations={template_countries[cid]} vs specialist={spec_side}")
            else:
                if template_countries is None:
                    template_countries = {}
                    placement = HOST_NATION_PLACEMENT
                template_countries[cid] = spec_side
        for cid in specialist_crew_definition_ids:
            if template_countries is None or cid not in template_countries:
                raise RootPersonnelError(
                    f"specialist crew_definition {cid} has no non-wildcard source_side "
                    "and no root nation; wildcard side==3 is never guessed as nationality")
        used_source_countries = sorted(set(template_countries.values()))
    allocator_scope = (
        used_source_countries[0] if len(used_source_countries) == 1
        else (None if template_countries is not None else source_country))

    appearance_document = None
    if appearance_private_rows_path is not None:
        appearance_document = _load_json(appearance_private_rows_path,
                                         "appearance private rows")

    projection = profile_projection or build_profile_projection(root)
    profile_stage = build_root_profile_stage(
        root,
        template_profile_indices=profile_indices,
        source_country_descriptor_index=source_country,
        sub_variant_index=source_sub_variant,
        projection=projection,
        appearance_private_rows=appearance_document,
        source_country_scope=(None if template_countries is not None
                              else source_country),
        template_countries=template_countries,
        country_placement=placement)
    # The references this root actually resolves now drive the private profile
    # rows: one row per referenced source profile index, written from the
    # four-input selection instead of copying the captured 0x3C4 table row.
    profile_row_plan = profile_stage["profile_row_compilations"]
    appearance_requests = appearance_row_requests(profile_row_plan)

    packet_bindings_document = build_packet_bindings(
        None, ammo_capture_path, ammo_crosswalk_path,
        source_fields_document=source_document)

    allocator_document = build_private_rows(
        None, None, host_exe, role_bindings_path,
        source_fields_document=source_document,
        packet_bindings_document=packet_bindings_document,
        smallarm_aliases_path=smallarm_records_path,
        smallarm_union_path=smallarm_union_path,
        complete_payload_paths=(list(complete_payload_paths)
                               if complete_payload_paths else None),
        appearance_private_rows_path=appearance_private_rows_path,
        crew_template_rows_path=crew_template_rows_path,
        source_country_scope=allocator_scope,
        template_ids=template_ids,
        template_contexts=profile_stage["contexts"],
        profile_row_plan=profile_stage["profile_row_compilations"],
        support_map_path=support_map_path,
        primary_requests_document=primary_requests_document,
        primary_bindings_document=primary_bindings_document,
        grenade_crosswalk_document=grenade_crosswalk_document,
        grenade_references_path=grenade_references_path,
        field_mappings_document=field_mappings_document,
        crew_view_template_ids=crew_view_template_ids,
        crew_view_templates=pool_crew_views,
        identity_registry_path=identity_registry_path,
        pack_id=pack_id)

    crew_document: Optional[Dict[str, Any]] = None
    crew_report: Optional[Dict[str, Any]] = None
    if crew_template_ids or crew_view_template_ids:
        # Any closure that reaches a crew-view row needs the canonical
        # crew-template document, not only the tag-4/crew-template leaves: its
        # ``source_crew_source`` provenance is what attests the normal team rows
        # the group converter appends to the same merged family.  Without a
        # crew-template need the group stage has no existing document to inherit
        # that block from, and pack_builder refuses the merged rows.
        crew_document, crew_report = build_crew_templates(
            None, host_exe, name_namespace_path,
            expected_template_ids=crew_template_ids,
            projection={
                "bindings": packet_bindings_view(packet_bindings_document),
                "private_rows": private_rows_manifest(allocator_document),
                "private_rows_reference": "<in-memory allocator document>",
            },
            source_fields_document=source_document,
            identity_registry_path=identity_registry_path,
            pack_id=pack_id)
        # ``build_document`` returns the same condition its CLI turns into exit
        # code 3: a requested crew template the export cannot emit, and any
        # reachable template left unmapped.  This caller runs it in process, so
        # the exit code never reaches anyone and an empty report would read as
        # success.
        #
        # The condition is a convergence state, not a failure of this pass: the
        # crew-template set is emitted across passes (the first pass emits none
        # of the reachable templates, a later pass a partial set, the final pass
        # the whole set once the profiles and private rows it depends on exist).
        # Refusing on the first pass would make that sequence unreachable, so
        # the gap is recorded on the run document and the caller that drives
        # the passes decides whether the final set is complete.  A template the
        # export can never emit still surfaces there, with these ids.
        crew_summary = (crew_report or {}).get("summary") or {}
        missing_expected = list(crew_summary.get("missing_expected_template_ids") or [])
        unmapped_count = crew_summary.get("unmapped_template_count")

    crew_by_template = {
        row.get("source_crew_definition_row"): row
        for row in allocator_document.get("private_crew_definition_rows") or []
        if isinstance(row, dict)}
    stage_records = {
        record.get("source_template_id"): record
        for record in (profile_stage["root_profile_requests"].get("records") or [])
        if isinstance(record, dict)}
    team_slot_bindings = allocator_document.get("team_template_slot_bindings") or []
    crew_slot_bindings = allocator_document.get("crew_slot_bindings") or []

    template_bindings = [
        _binding_for_template(template_id, crew_by_template.get(template_id),
                              stage_records.get(template_id),
                              team_slot_bindings, crew_slot_bindings,
                              row_cards.get(template_id))
        for template_id in template_ids]

    teams: Dict[int, Dict[str, Any]] = {}
    for binding in team_slot_bindings:
        team_id = binding.get("parent_team_id")
        if not isinstance(team_id, int):
            continue
        team = teams.setdefault(team_id, {
            "source_team_id": team_id,
            "slots": [],
        })
        team["slots"].append({
            "slot_index": binding.get("slot_index"),
            "row_offset_bytes": binding.get("row_offset_bytes"),
            "source_soldier_template_id": binding.get("source_soldier_template_id"),
            "private_crew_definition_reference": binding.get(
                "private_crew_definition_reference"),
            "private_crew_definition_expected_union_index": binding.get(
                "private_crew_definition_expected_union_index"),
            "private_crew_definition_token": binding.get(
                "private_crew_definition_token"),
            "role_index": binding.get("role_index"),
            "profile_row_reference": binding.get("profile_row_reference"),
            "weapon_set_index": binding.get("weapon_set_index"),
            "equipment_index": binding.get("equipment_index"),
            "installable": binding.get("installable"),
            "crew_definition_status": binding.get("crew_definition_status"),
        })
    for team in teams.values():
        team["slots"].sort(key=lambda slot: (slot.get("slot_index") is None,
                                             slot.get("slot_index") or 0))

    # Pool crew teams: the pool slot value is a source team-row index, so the
    # emitted team carries the allocated private crew-definition references of
    # that team's slots (the same merged union) and never the raw 250/94 value.
    # Each slot also carries the allocator's exact (source crew template, slot)
    # binding, so the group converter and any runtime consumer resolve the same
    # source->private row pair.
    pool_team_records: List[Dict[str, Any]] = []
    pool_crew_slot_bindings: List[Dict[str, Any]] = []
    for team in pool_teams:
        slot_records: List[Dict[str, Any]] = []
        for slot in team["slots"]:
            crew_row = crew_by_template.get(slot["source_crew_definition_row"]) or {}
            installable = crew_row.get("status") == "ALLOCATED_COMPLETE_ROW"
            exact_bindings = [
                binding for binding in crew_slot_bindings
                if binding.get("source_crew_template_id") == team["source_crew_template_id"]
                and binding.get("slot_index") == slot["slot_index"]]
            if len(exact_bindings) > 1:
                raise RootPersonnelError(
                    f"allocator emitted {len(exact_bindings)} crew-slot bindings for source crew "
                    f"template {team['source_crew_template_id']} slot {slot['slot_index']}")
            exact_binding = exact_bindings[0] if exact_bindings else None
            slot_record = {
                **slot,
                "private_crew_definition_reference": crew_row.get("reference"),
                "private_crew_definition_expected_union_index": crew_row.get(
                    "expected_union_index"),
                "private_crew_definition_token": crew_row.get("token"),
                "crew_definition_status": crew_row.get("status"),
                "chain_complete": crew_row.get("chain_complete"),
                "role_index": crew_row.get("role_index"),
                "profile_row_reference": crew_row.get("profile_index"),
                "weapon_set_index": crew_row.get("weapon_set_index"),
                "equipment_index": crew_row.get("equipment_index"),
                "installable": installable,
                "allocator_slot_binding": exact_binding,
            }
            if exact_binding is None:
                # The allocator only creates a crew-slot binding when its crew
                # view is merged; a missing binding means the pool view was not
                # handed to the allocator, which must not silently pass.
                raise RootPersonnelError(
                    f"no allocator crew-slot binding for source crew template "
                    f"{team['source_crew_template_id']} slot {slot['slot_index']} "
                    f"(source crew-definition row {slot['source_crew_definition_row']}); "
                    "the pool crew view did not reach the allocator")
            if exact_binding.get("private_crew_definition_reference") != crew_row.get("reference"):
                raise RootPersonnelError(
                    f"allocator crew-slot binding and private crew-definition row disagree for "
                    f"source crew template {team['source_crew_template_id']} slot "
                    f"{slot['slot_index']}")
            slot_records.append(slot_record)
            pool_crew_slot_bindings.append({
                "source_crew_template_id": team["source_crew_template_id"],
                "slot_index": slot["slot_index"],
                "seat_value": slot["seat_value"],
                "source_crew_definition_row": slot["source_crew_definition_row"],
                "source_d40_id": exact_binding.get("source_d40_id"),
                "private_crew_definition_reference": crew_row.get("reference"),
                "private_crew_definition_expected_union_index": crew_row.get(
                    "expected_union_index"),
                "private_crew_definition_token": crew_row.get("token"),
                "private_d40_reference": exact_binding.get("private_d40_reference"),
                "status": exact_binding.get("status"),
            })
        pool_team_records.append({
            "kind": "POOL_CREW_TEAM",
            "source_crew_template_id": team["source_crew_template_id"],
            "source_param1": team["source_crew_template_id"],
            "source_param1_domain": "CMBS team-row / crew-view index",
            "owner_formation_id": team["owner_formation_id"],
            "pool_slot": team["pool_slot"],
            "slot_index": team["slot_index"],
            "vehicle_id": team["vehicle_id"],
            "source_ref": team["source_ref"],
            "crew_view_va": team["crew_view_va"],
            "source_crew_index_conditional": team["source_crew_index_conditional"],
            "runtime_crew_approved": team["runtime_crew_approved"],
            "host_mapping_status": team["host_mapping_status"],
            "host_mapping_note": team["host_mapping_note"],
            "crew_union": "merged_crew_definition_union",
            "slot_crew_definition_references": [
                slot["private_crew_definition_reference"] for slot in slot_records],
            "slots": slot_records,
            "late_crew_template_resolution": {
                "rule": (
                    "the pool slot keeps the source crew id in param1; the merged "
                    "749-native crew-template row is assigned by "
                    "convert_cmbs_personnel_groups.py / the loader and must not be "
                    "assumed to be addressable in an early pool node. The native "
                    "option selector rewrites values above 0x2EC, so the merged row "
                    "is lowered immediately before the crew consumer reads node+0x18"),
                "source_param1": team["source_crew_template_id"],
                "source_param1_domain": "CMBS team-row / crew-view index",
                "union_row_source": "data/crew_template_rows.json",
                "union_row_basis": (
                    "native 749 rows + rank over every row sorted by "
                    "(source_title, source_crew_template_id)"),
                "internal_slot_param1_is_metadata": True,
                "native_node_value_is_safe_placeholder": True,
            },
            "installable": bool(slot_records) and all(
                slot["installable"] for slot in slot_records),
        })

    # Per-root Ammo terminal projection.  The packet-binding producer resolves
    # every request in the export; the pack needs the terminals this root
    # actually reaches, both as the exact per-context bindings and as the
    # closure's ``ammo_packet`` needs resolved from packet id to terminal id.
    template_id_set = set(template_ids)
    root_bindings = [
        binding for binding in (packet_bindings_document.get("bindings") or [])
        if isinstance(binding, dict)
        and (set(_int_ids(binding.get("source_template_ids"))) & template_id_set)]
    terminal_map: Dict[int, Dict[str, Any]] = {}
    packet_to_terminals: Dict[int, List[int]] = {}
    for binding in root_bindings:
        terminal = binding.get("terminal_source_ammo_id")
        source_packet_id = binding.get("source_packet_id")
        if isinstance(source_packet_id, int):
            bucket = packet_to_terminals.setdefault(source_packet_id, [])
            if isinstance(terminal, int) and terminal not in bucket:
                bucket.append(terminal)
        if not isinstance(terminal, int):
            continue
        entry = terminal_map.setdefault(terminal, {
            "terminal_source_ammo_id": terminal,
            "host_ammo_ids": [],
            "statuses": [],
            "source_packet_ids": [],
            "binding_scopes": [],
        })
        host_ammo_id = binding.get("host_ammo_id")
        if isinstance(host_ammo_id, int) and host_ammo_id not in entry["host_ammo_ids"]:
            entry["host_ammo_ids"].append(host_ammo_id)
        status = binding.get("status")
        if status not in entry["statuses"]:
            entry["statuses"].append(status)
        if isinstance(source_packet_id, int) and source_packet_id not in entry["source_packet_ids"]:
            entry["source_packet_ids"].append(source_packet_id)
        key = binding.get("binding_key") or {}
        entry["binding_scopes"].append({
            "owner_entity_type": binding.get("owner_entity_type"),
            "owner_source_index": binding.get("owner_source_index"),
            "source_d40_id": key.get("source_d40_id"),
            "source_d38_id": key.get("source_d38_id"),
            "request_slot": binding.get("request_slot"),
            "source_packet_id": source_packet_id,
            "base_count": binding.get("base_count"),
            "status": status,
            "host_ammo_id": host_ammo_id,
            "crosswalk_status": binding.get("crosswalk_status"),
        })
    ammo_packet_needs = []
    for need in scoped:
        if need.get("kind") != "ammo_packet":
            continue
        need_id = need.get("id")
        packet_id = need_id.get("packet_id") if isinstance(need_id, dict) else need_id
        template_id = need_id.get("template_id") if isinstance(need_id, dict) else None
        if not isinstance(packet_id, int):
            ammo_packet_needs.append({
                "closure_need_id": need_id,
                "source_template_id": template_id,
                "closure_source_targets": need.get("source_targets"),
                "resolved_terminal_source_ammo_ids": [],
                "resolved": False,
                "reason_code": "CLOSURE_AMMO_PACKET_ID_NOT_RESOLVED",
            })
            continue
        terminals = sorted(packet_to_terminals.get(packet_id, []))
        ammo_packet_needs.append({
            "closure_need_id": packet_id,
            "source_template_id": template_id,
            "closure_source_targets": need.get("source_targets"),
            "resolved_terminal_source_ammo_ids": terminals,
            "resolved": bool(terminals),
        })

    ammo_demands = {
        "schema": "aio.cmx2.root-personnel-ammo-demands.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "roots": sorted(int(value) for value in (roots or closure.get("roots") or [])),
        "source_templates": template_ids,
        # Top-level ``bindings`` is the interface produce_root_ammo_records.py
        # --personnel-bindings consumes; only this root's resolved requests are
        # present.  There is no export-wide (153-binding) array here.
        "bindings": root_bindings,
        "terminal_source_ammo_ids": sorted(terminal_map),
        "source_packet_ids": sorted(packet_to_terminals),
        "terminals": [terminal_map[key] for key in sorted(terminal_map)],
        "status_counts": {
            status: sum(1 for binding in root_bindings
                        if binding.get("status") == status)
            for status in sorted({binding.get("status")
                                  for binding in root_bindings if binding.get("status")})},
        "note": (
            "root-scoped personnel Ammo demand: every binding belongs to a "
            "source template the declared roots reach (including pool crew "
            "crew-definition rows); packet ids resolve through the native "
            "FUN_005C50F0 replacement rule before the host crosswalk"),
        "runtime_ready": False,
    }

    summary = {
        "roots": sorted(int(value) for value in (roots or closure.get("roots") or [])),
        "soldier_template_count": len(soldier_ids),
        "crew_definition_row_count": len(crew_definition_ids),
        "crew_template_count": len(crew_template_ids),
        "profile_index_conflict_count": len(index_conflicts),
        "source_country_descriptor_indices": (
            used_source_countries if template_countries is not None
            else [source_country]),
        "template_source_country_count": len(template_countries or {}),
        "template_source_country_missing_count": (
            len(set(template_ids) - set(template_countries))
            if template_countries is not None else 0),
        "root_nation_source": root_nation_source,
        "root_nation_unknown_count": len(root_nation_unknown),
        "root_nation_unknown_ids": sorted(root_nation_unknown),
        "root_nation_declared_substitution_count": len(root_nation_declared),
        "profile_stage": profile_stage["summary"],
        "profile_row_complete_count": profile_row_plan["summary"][
            "complete_profile_row_count"],
        "profile_row_installable_count": profile_row_plan["summary"][
            "installable_profile_row_count"],
        "profile_row_blocked_count": profile_row_plan["summary"][
            "blocked_profile_row_count"],
        "profile_row_required_appearance_result_ids": profile_row_plan["summary"][
            "required_appearance_result_ids"],
        "profile_row_missing_appearance_result_ids": profile_row_plan["summary"][
            "missing_appearance_result_ids"],
        "packet_binding_status_counts": (
            packet_bindings_document.get("summary") or {}).get("status_counts"),
        "allocator": allocator_document.get("summary"),
        "crew_template_rows": ((crew_document or {}).get("summary")),
        "source_template_bindings_complete": sum(
            1 for binding in template_bindings
            if (binding.get("private_crew_definition") or {}).get("status")
            == "ALLOCATED_COMPLETE_ROW"),
        "source_template_bindings_blocked": sum(
            1 for binding in template_bindings
            if (binding.get("private_crew_definition") or {}).get("status")
            != "ALLOCATED_COMPLETE_ROW"),
        "team_count": len(teams),
        "team_slot_count": len(team_slot_bindings),
        "pool_crew_team_count": len(pool_team_records),
        "pool_crew_team_installable_count": sum(
            1 for team in pool_team_records if team["installable"]),
        "pool_crew_definition_count": len(pool_crew_definition_ids),
        "pool_crew_slot_binding_count": len(pool_crew_slot_bindings),
        "pool_crew_slot_bindings_allocated": sum(
            1 for binding in pool_crew_slot_bindings
            if binding.get("status") == "ALLOCATED_PRIVATE_CREW_DEFINITION_ROW"),
        "pool_crew_view_merged_template_ids": (
            (allocator_document.get("summary") or {}).get(
                "crew_view_pool_merged_template_ids") or []),
        "source_row_injection_count": (
            sum(injection_report["injected_counts"].values())
            if injection_report is not None else 0),
        "source_row_injection_families": (
            injection_report["injected_counts"]
            if injection_report is not None else {}),
        "pool_crew_team_host_mapping_status": sorted({
            team["host_mapping_status"] for team in pool_team_records
            if team.get("host_mapping_status")}),
        "root_ammo_binding_count": len(root_bindings),
        "root_ammo_terminal_count": len(terminal_map),
        "root_ammo_terminal_ids": sorted(terminal_map),
        "root_ammo_terminal_statuses": sorted({
            status for entry in terminal_map.values()
            for status in entry["statuses"] if status}),
        "closure_ammo_packet_needs_resolved": sum(
            1 for need in ammo_packet_needs if need["resolved"]),
        "closure_ammo_packet_needs_unresolved": sum(
            1 for need in ammo_packet_needs if not need["resolved"]),
        "runtime_ready": False,
    }
    run_document = {
        "schema": SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "source_country_descriptor_index": source_country,
        "source_country_descriptor_indices": (
            used_source_countries if template_countries is not None
            else [source_country]),
        "source_country_scope": (used_source_countries
                                 if template_countries is not None
                                 else source_country),
        "host_slot_placement": ({str(key): value
                                 for key, value in sorted(placement.items())}
                                if placement is not None else None),
        "template_source_countries": (
            {str(key): value for key, value in sorted(template_countries.items())}
            if template_countries is not None else None),
        "root_nations": {
            "schema": "aio.cmx2.root-nations.v1",
            "source": root_nation_source,
            "unknown_source_nation_root_ids": sorted(root_nation_unknown),
            "declared_country_substitution_root_ids": sorted(root_nation_declared),
            "formation_nation": {str(key): value
                                 for key, value in sorted(root_nations.items())},
            "host_slot_placement": ({str(key): value
                                     for key, value in sorted(placement.items())}
                                    if placement is not None else None),
            "host_nation_by_formation": {
                str(key): placement[value]
                for key, value in sorted(root_nations.items())
                if placement is not None and value in placement},
            "basis": (
                "source nation = the source ownership-table side of the root "
                "formation (0=U.S. Army, 1=Russian Army, 2=Ukrainian Army); the "
                "runtime selector's first input is the placed host purchase slot, "
                "not the native country record at that slot"),
            "pack_contract": (
                "each pack formation record must carry nation = its source "
                "ownership side (0/1/2); middleware HK-13 maps 0->0, 1->1, 2->3 "
                "into TOE node +0x10 and the runtime selector reads it as the "
                "first input. Without the field the loader defaults every shadow "
                "formation to nation 0, so a multi-nation closure cannot select "
                "its per-country private profile entries"),
        },
        "source_sub_variant_index": source_sub_variant,
        "closure_schema": closure.get("schema"),
        "closure_roots": closure.get("roots"),
        "requested_roots": summary["roots"],
        "input_references": {
            "host_exe": str(host_exe),
            "role_bindings": str(role_bindings_path),
            "name_namespace": str(name_namespace_path),
            "ammo_capture": str(ammo_capture_path),
            "ammo_crosswalk": str(ammo_crosswalk_path),
            "appearance_private_rows": (str(appearance_private_rows_path)
                                        if appearance_private_rows_path else None),
            "smallarm_records": (str(smallarm_records_path)
                                 if smallarm_records_path else None),
            "support_map": str(support_map_path) if support_map_path else None,
            "smallarm_union": (str(smallarm_union_path)
                               if smallarm_union_path else None),
            "crew_template_rows": (str(crew_template_rows_path)
                                   if crew_template_rows_path else None),
            "primary_requests": (str(primary_requests_path)
                                 if primary_requests_path else None),
            "primary_bindings": (str(primary_bindings_path)
                                 if primary_bindings_path else None),
            "grenade_crosswalk": (str(grenade_crosswalk_path)
                                  if grenade_crosswalk_path else None),
            "grenade_row_references": (str(grenade_references_path)
                                       if grenade_references_path else None),
            "field_mappings": (str(field_mappings_path)
                               if field_mappings_path else None),
            "complete_payloads": ([str(path) for path in complete_payload_paths]
                                  if complete_payload_paths else []),
            "source_executable": (str(source_executable)
                                  if source_executable else None),
            "pool_crew_rows_path": (str(pool_crew_rows_path)
                                    if pool_crew_rows_path else None),
            "pool_crew_rows": (None if pool_crew_rows_document is None else {
                "schema": pool_crew_rows_document.get("schema"),
                "source_file": pool_crew_rows_document.get("source_file"),
                "source_file_sha256": pool_crew_rows_document.get(
                    "source_file_sha256"),
                "requested_formations": pool_crew_rows_document.get(
                    "requested_formations"),
                "row_count": len(pool_crew_rows_document.get("rows") or []),
            }),
        },
        "profile_stage": profile_stage,
        "profile_row_plan": profile_row_plan,
        "appearance_private_row_requests": appearance_requests,
        "profile_index_conflicts": index_conflicts,
        "source_row_injections": injection_report,
        "packet_bindings": {
            "schema": packet_bindings_document.get("schema"),
            "summary": packet_bindings_document.get("summary"),
            "root_scoped_binding_count": len(root_bindings),
            # Only the root's own bindings are published; the export-wide
            # resolution stays an internal intermediate, never the pack's Ammo
            # closure.
            "bindings": root_bindings,
            "note": (
                "export-wide packet resolution is not republished here; this "
                "list is exactly the declared roots' personnel requests"),
        },
        "ammo_demands": ammo_demands,
        "ammo_packet_bindings": root_bindings,
        "ammo_terminals": [terminal_map[key] for key in sorted(terminal_map)],
        "ammo_packet_needs": ammo_packet_needs,
        "private_personnel_rows": {
            "schema": allocator_document.get("schema"),
            "summary": allocator_document.get("summary"),
            "document": allocator_document,
        },
        "crew_template_rows": (crew_document if crew_document is not None else {
            "schema": None,
            "summary": None,
            "reason": "no source crew template is reachable from these roots",
        }),
        "crew_template_mapping_report": crew_report,
        "source_template_bindings": template_bindings,
        "teams": [teams[key] for key in sorted(teams)],
        "pool_crew_teams": pool_team_records,
        # The exact (source crew template, slot) -> (source crew-definition row,
        # private row) pairs the allocator produced for the pool crew views; the
        # same pairs the merged crew_template_rows slots carry as tags.
        "pool_crew_slot_bindings": pool_crew_slot_bindings,
        "summary": summary,
    }
    return run_document, allocator_document


def _write_json(path: Path, document: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "One generic root entry: closure -> profile contexts/requests -> "
            "Ammo packet bindings -> private D40/D38/crew/profile rows -> "
            "crew-template rows -> per-template/team bindings."),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument("--root", type=Path, default=DEFAULT_ROOT,
                        help="repository root (the 'aio' directory)")
    parser.add_argument("--closure", type=Path, required=True,
                        help="deps_resolver --roots output (aio.cmx2.root-closure.v1)")
    parser.add_argument("--roots", default=None,
                        help=("comma-separated root formation ids; narrows a closure "
                              "computed for several roots"))
    parser.add_argument("--source-export-dir", type=Path, default=None,
                        help=("unified source export directory containing run_index.json; "
                              "the canonical source_fields artifact is read once"))
    parser.add_argument("--source-fields", type=Path, default=None,
                        help="explicit source_fields/cmbs_source_fields.json")
    parser.add_argument("--host-exe", type=Path, required=True,
                        help="CMSF2 executable, read statically")
    parser.add_argument("--role-bindings", type=Path, required=True,
                        help="db/derived/infantry/native_personnel_role_bindings.json")
    parser.add_argument("--name-namespace", type=Path, required=True,
                        help="materialize_cmbs_names.py name_namespace.json")
    parser.add_argument("--ammo-capture", type=Path, required=True,
                        help="db/derived/equipment/cmbs_ammo_ghidra.json")
    parser.add_argument("--ammo-crosswalk", type=Path, required=True,
                        help="emitted ammo_crosswalk.json (aio.ammo-crosswalk.v1)")
    parser.add_argument("--appearance-private-rows", type=Path, default=None,
                        help=("appearance owner's personnel_appearance_private_rows.json"))
    parser.add_argument("--appearance-requirements-out", type=Path, default=None,
                        help=("write the appearance-row request document "
                              "(aio.cmx2.personnel-appearance-row-requests.v1) this root "
                              "needs: the source appearance result ids its referenced "
                              "profile rows select, for the appearance producer's "
                              "requested_result_ids input"))
    parser.add_argument("--source-country", type=int, default=None,
                        help=("declared external source country descriptor index for the "
                              "definition-time selector (0=American, 1=Russian, "
                              "2=Ukrainian). Optional: with --purchase-roots (or a readable "
                              "--source-exe roster) every template uses the real source "
                              "nation of the roots that reach it. When supplied it is only "
                              "the fallback/declaration for templates those sources do not "
                              "name; a root neither document names keeps no source nation "
                              "and is refused unless "
                              "--allow-declared-country-for-unknown-roots explicitly "
                              "declares this value as a substitution"))
    parser.add_argument("--allow-declared-country-for-unknown-roots", action="store_true",
                        help=("accept --source-country as an explicitly declared "
                              "substitution for roots the purchase/ownership sources do "
                              "not name; the substitution is recorded per root and never "
                              "reported as the root's real source nation"))
    parser.add_argument("--purchase-roots", type=Path, default=None,
                        help=("purchase-roots v2 document already used to select the "
                              "roots (aio.purchase-roots.v2); its roots[].contexts[].side "
                              "is the real per-root source nation. Without it the "
                              "source ownership table in --source-exe is read"))
    parser.add_argument("--source-sub-variant", type=int, default=10,
                        help=("scenario unit-definition sub-variant word; the native "
                              "count scan normalizes it; 10 is the source wildcard"))
    parser.add_argument("--profile-projection", type=Path, default=None,
                        help="optional prebuilt personnel_profile_projection.json")
    parser.add_argument("--primary-requests", type=Path, default=None,
                        help="source_primary_weapon_requests.py output")
    parser.add_argument("--primary-bindings", type=Path, default=None,
                        help="primary producer's native_primary_row_bindings.json")
    parser.add_argument("--grenade-crosswalk", type=Path, default=None,
                        help="db/derived/equipment/cmbs_to_cmsf2_grenade_crosswalk.json")
    parser.add_argument("--grenade-row-references", type=Path, default=None,
                        help=("the Grenade producer's "
                              "aio.cmx2.grenade-row-references.v1 document; without it "
                              "a nonzero D38 Grenade slot stays an unresolved source "
                              "value and is never passed through by number"))
    parser.add_argument("--field-mappings", type=Path, default=None,
                        help=("typed cross-title field mappings "
                              "(aio.cmx2.personnel-field-mappings.v1)"))
    parser.add_argument("--smallarm-records", type=Path, default=None,
                        help="fresh convert_cmbs_smallarm_records.py output")
    parser.add_argument("--smallarm-union", type=Path, default=None,
                        help=("the pack's data/smallarm_union.json; when it declares a "
                              "class target's union row, D40 +0x18 carries that real "
                              "union index"))
    parser.add_argument("--complete-payload", action="append", default=None,
                        help=("complete D40 payload projection JSON from "
                              "extend_cmbs_template259_d40.py; repeat for several "
                              "scopes"))
    parser.add_argument("--support-map", type=Path, default=None,
                        help=("D38 +0x30 Support crosswalk: the typed "
                              "aio.cmx2.support-record-crosswalk.v1 document from "
                              "convert_cmbs_support_crosswalk.py, or a plain "
                              "support_map object"))
    parser.add_argument("--pool-crew-rows", type=Path, default=None,
                        help=("pool crew source rows "
                              "(aio.cmx2.pool-crew-source-rows.v1); its teams are "
                              "expanded to source crew-definition rows so the merged "
                              "crew union carries allocated private rows instead of "
                              "raw source team indices"))
    parser.add_argument("--specialist-teams-capture", type=Path, default=None,
                        help=("Specialist Teams companion capture "
                              "(aio.cmx2.teams-source-catalog-capture.v1); its "
                              "distinct source_team_rows and non-wildcard sides "
                              "feed crew views, missing source injection, and "
                              "nationality provenance"))
    parser.add_argument("--source-exe", type=Path, default=None,
                        help=("CMBS executable; required when --pool-crew-rows names "
                              "crew-definition/profile/D38/D40 rows the canonical "
                              "export does not carry.  Each such row is read at the "
                              "export's reader base/stride and recorded in "
                              "source_row_injections; the export is never re-run"))
    parser.add_argument("--ammo-demands-out", type=Path, default=None,
                        help=("write the root-scoped personnel Ammo demand document "
                              "(aio.cmx2.root-personnel-ammo-demands.v1) whose "
                              "top-level bindings array is the exact "
                              "produce_root_ammo_records.py --personnel-bindings input"))
    parser.add_argument("--crew-template-rows", type=Path, default=None,
                        help="existing crew_template_rows.json for reference validation")
    parser.add_argument("--identity-registry", type=Path, default=None,
                        help="permanent wire identity ledger JSON shared across pack stages")
    parser.add_argument("--pack-id", type=str, default="aio_cmbs_runtime",
                        help="pack_id owner recorded in --identity-registry")
    parser.add_argument("--pack-data-dir", type=Path, default=None,
                        help=("write data/private_personnel_d40_crew_rows.json and "
                              "data/crew_template_rows.json into this directory"))
    parser.add_argument("--output", type=Path, required=True,
                        help="run document (aio.cmx2.root-personnel-rows.v1)")
    args = parser.parse_args(argv)

    roots = ([int(part) for part in args.roots.split(",") if part.strip()]
             if args.roots else None)
    source_document: Dict[str, Any]
    source_fields_path = args.source_fields
    if args.source_export_dir is not None:
        from source_record_input import SourceRecordReader  # noqa: E402
        reader = SourceRecordReader(args.source_export_dir)
        artifact = reader.artifact_path("source_fields")
        source_document = _load_json(artifact, "source-fields artifact")
        if source_fields_path is None:
            source_fields_path = artifact
    elif source_fields_path is not None:
        source_document = _load_json(source_fields_path, "source fields document")
    else:
        parser.error("one of --source-export-dir or --source-fields is required")
    if source_document.get("schema") != SOURCE_FIELDS_SCHEMA:
        parser.error(
            f"source fields schema must be {SOURCE_FIELDS_SCHEMA!r}, got "
            f"{source_document.get('schema')!r}")
    closure = _load_json(args.closure, "root closure")
    projection = (_load_json(args.profile_projection, "profile projection")
                  if args.profile_projection else None)
    primary_requests = (_load_json(args.primary_requests, "primary weapon requests")
                        if args.primary_requests else None)
    primary_bindings = (_load_json(args.primary_bindings, "primary row bindings")
                        if args.primary_bindings else None)
    grenade = (_load_json(args.grenade_crosswalk, "grenade crosswalk")
               if args.grenade_crosswalk else None)
    field_mappings = (_load_json(args.field_mappings, "field mappings")
                      if args.field_mappings else None)
    pool_crew_rows = (_load_json(args.pool_crew_rows, "pool crew source rows")
                      if args.pool_crew_rows else None)
    specialist_teams = (_load_json(args.specialist_teams_capture, "specialist teams capture")
                        if args.specialist_teams_capture else None)
    purchase_roots = (_load_json(args.purchase_roots, "purchase roots")
                      if args.purchase_roots else None)
    try:
        run_document, allocator_document = build_root_personnel_rows(
            root=args.root,
            closure=closure,
            source_document=source_document,
            host_exe=args.host_exe,
            role_bindings_path=args.role_bindings,
            name_namespace_path=args.name_namespace,
            ammo_capture_path=args.ammo_capture,
            ammo_crosswalk_path=args.ammo_crosswalk,
            appearance_private_rows_path=args.appearance_private_rows,
            roots=roots,
            source_country=args.source_country,
            source_sub_variant=args.source_sub_variant,
            profile_projection=projection,
            primary_requests_document=primary_requests,
            primary_bindings_document=primary_bindings,
            grenade_crosswalk_document=grenade,
            field_mappings_document=field_mappings,
            smallarm_records_path=args.smallarm_records,
            smallarm_union_path=args.smallarm_union,
            complete_payload_paths=([Path(value) for value in args.complete_payload]
                                    if args.complete_payload else None),
            support_map_path=args.support_map,
            crew_template_rows_path=args.crew_template_rows,
            pool_crew_rows_document=pool_crew_rows,
            pool_crew_rows_path=args.pool_crew_rows,
            specialist_teams_document=specialist_teams,
            purchase_roots_document=purchase_roots,
            source_executable=args.source_exe,
            declared_country_for_unknown_roots=args.allow_declared_country_for_unknown_roots,
            primary_requests_path=args.primary_requests,
            primary_bindings_path=args.primary_bindings,
            grenade_crosswalk_path=args.grenade_crosswalk,
            grenade_references_path=args.grenade_row_references,
            field_mappings_path=args.field_mappings,
            identity_registry_path=args.identity_registry,
            pack_id=args.pack_id)
    except RootPersonnelError as exc:
        parser.exit(2, f"refused: {exc}\n")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(2, f"refused: {exc}\n")
    if args.ammo_demands_out is not None:
        _write_json(args.ammo_demands_out, run_document["ammo_demands"])
    if args.appearance_requirements_out is not None:
        _write_json(args.appearance_requirements_out,
                    run_document["appearance_private_row_requests"])
    if args.pack_data_dir is not None:
        _write_json(args.pack_data_dir / "private_personnel_d40_crew_rows.json",
                    allocator_document)
        crew_document = run_document.get("crew_template_rows") or {}
        if crew_document.get("schema"):
            _write_json(args.pack_data_dir / "crew_template_rows.json",
                        crew_document)
    _write_json(args.output, run_document)
    print(json.dumps({
        "output": str(args.output),
        "pack_data_dir": str(args.pack_data_dir) if args.pack_data_dir else None,
        **run_document["summary"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
