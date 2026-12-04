#!/usr/bin/env python3
"""Connect reachable CMBS kind-1 personnel templates to the explicit native smallarm alias.

This emits provenance references only.  It never fabricates a personnel/profile
row, and keeps SoldierAmmo packet requests separate from Ammo-table IDs.
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any

from source_profile_rows import (
    NATIVE_CAPTURE_RELATIVE,
    load_document as load_profile_row_capture,
    resolve_captured_profile_rows,
)


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_INFANTRY = ROOT / "db/derived/infantry/cmbs_reachable_wave27.json"
DEFAULT_EQUIPMENT_SOURCE = ROOT / "db/derived/infantry/cmbs_equipment_wave27.json"
DEFAULT_EQUIPMENT_PROJECTION = ROOT / "db/derived/infantry/cmbs_equipment_wave28.json"
DEFAULT_SMALLARM_RECORDS = ROOT / "db/derived/equipment/cmbs_smallarm_records.json"
DEFAULT_OUTPUT = ROOT / "db/derived/infantry/cmbs_personnel_equipment.json"
RECORDS_SCHEMA = "aio.cmx2.smallarm-records.v1"
# Producer status for a D40 slice whose +0x18 smallarm class is zero: the row
# consumes no smallarm-table record, so no class target exists by construction.
D40_ZERO_CLASS_STATUS = "ZERO_CLASS_NO_SMALLARM"

SMALLARM_ROW_STRIDE = 0x2A4
SMALLARM_VIEW_OFFSET = 0x20
SMALLARM_KIND1_GATE_OFFSET = 0x15C
SMALLARM_AMMO_LIST_OFFSET = 0x54
TEMPLATE_SLICE_STRIDE = 0x18
TEMPLATE_D40_ID_OFFSET = 0x0C
D40_SLICE_STRIDE = 0x40
D40_SMALLARM_CLASS_OFFSET = 0x18
D38_SUPPORT_OFFSET = 0x30
D40_TRACKED_PAIR_SLOTS = 3
PERSONNEL_REQUEST_BINDINGS = {
    # These are explicit source-request contexts, not a global Ammo-ID alias.
    (83, 73, 0, 481, 2): 503,
    (259, 124, 0, 481, 2): 503,
}


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _address(value: Any, label: str) -> int:
    if not isinstance(value, str):
        raise ValueError(f"{label}: missing address")
    try:
        return int(value, 0)
    except ValueError:
        try:
            return int(value, 16)
        except ValueError as exc:
            raise ValueError(f"{label}: malformed address") from exc


def _u32(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<I", raw, offset)[0]


def _bytes_field(value: Any, size: int, label: str) -> bytes:
    if not isinstance(value, list) or len(value) != size:
        raise ValueError(f"{label}: expected exactly {size} captured bytes")
    if any(type(x) is not int or x < 0 or x > 255 for x in value):
        raise ValueError(f"{label}: invalid byte value")
    return bytes(value)


def _extract_kind1_templates(infantry: dict[str, Any], equipment_source: dict[str, Any],
                             equipment_projection: dict[str, Any],
                             smallarm_records: dict[str, Any],
                             ammo_crosswalk: dict[str, Any] | None = None,
                             crew_rows: dict[str, Any] | None = None,
                             *,
                             profile_row_capture: dict[str, Any]) -> dict[str, Any]:
    # The same-run Ammo crosswalk is the authority for a source SoldierAmmo
    # packet's host row. The static PERSONNEL_REQUEST_BINDINGS table below was
    # captured before the crosswalk existed and can name a superseded row; when
    # the caller supplies the crosswalk, every mapped request uses its
    # shadow_row_assigned host id and records the superseded static target.
    crosswalk_targets: dict[int, int] = {}
    crosswalk_records: dict[int, dict[str, Any]] = {}
    if ammo_crosswalk is not None:
        ammo_map = ammo_crosswalk.get("ammo_id_map")
        if not isinstance(ammo_map, dict):
            raise ValueError("ammo crosswalk has no ammo_id_map object")
        for key, entry in ammo_map.items():
            if not isinstance(entry, dict):
                continue
            try:
                source_id = int(key)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"ammo crosswalk has a non-integer key {key!r}") from exc
            crosswalk_records[source_id] = entry
            if entry.get("status") != "shadow_row_assigned" or entry.get("blocked"):
                continue
            host_id = entry.get("host_ammo_id")
            if type(host_id) is not int or host_id <= 0:
                raise ValueError(
                    f"ammo crosswalk source {source_id}: shadow_row_assigned entry has no "
                    "positive host_ammo_id")
            if source_id in crosswalk_targets and crosswalk_targets[source_id] != host_id:
                raise ValueError(
                    f"ammo crosswalk source {source_id} has conflicting host ids "
                    f"{crosswalk_targets[source_id]} and {host_id}")
            crosswalk_targets[source_id] = host_id

    # The allocated private crew-definition rows are the only artifact that ties a
    # source soldier template to the host row the converted slot will carry. The
    # allocator emits exactly one private crew-definition row per source
    # crew-definition row, and a source soldier template IS a crew-definition row
    # (`source_template_id` at the source template slice). That identity is the
    # join key: the (D40, role, profile) triple is the allocator's chain context,
    # not a template identity, and 75 of its 281 values are shared by two or more
    # distinct source templates — a handful of identical loadouts (two drivers,
    # two ammo bearers) collide on it. Matching the triple therefore answered the
    # wrong host row or declared the template ambiguous and dropped its equipment
    # row, which is what removed the mortar crew (D40 44..47) and the Stinger
    # gunner slot (D40 62) from the runtime equipment registry.
    crew_targets: dict[int, list[dict[str, Any]]] = {}
    if crew_rows is not None:
        rows = crew_rows.get("private_crew_definition_rows")
        if not isinstance(rows, list):
            raise ValueError(
                "private crew rows document has no private_crew_definition_rows list")
        for index, row in enumerate(rows):
            if not isinstance(row, dict):
                continue
            template = row.get("source_crew_definition_row")
            if type(template) is not int:
                continue
            crew_targets.setdefault(template, []).append({"index": index, "row": row})

    # Support weapon bindings already proven by the private D38 allocation: each
    # D38 weapon-set row carries one `support_record_id` field whose crosswalk
    # names the host class-3 row that is consumer-equal to the source profile
    # (identical embedded name, +0x0C type, +0x18 count, the (Ammo, float) list
    # after the Ammo crosswalk, and +0xE4 weight). Keyed by (source template,
    # source D38 row) so a template that shares a weapon set still resolves.
    support_bindings: dict[tuple[int, int], dict[str, Any]] = {}
    if crew_rows is not None:
        for d38_row in crew_rows.get("private_d38_rows") or []:
            if not isinstance(d38_row, dict):
                continue
            fields = [field for field in d38_row.get("field_initialization") or []
                      if isinstance(field, dict) and field.get("field") == "support_record_id"]
            if len(fields) != 1:
                continue
            field = fields[0]
            crosswalk = field.get("crosswalk") or {}
            entry = {
                "status": field.get("status"),
                "source_support_id": field.get("source_support_id"),
                "target_support_id": field.get("target_support_id"),
                "host_row_domain": crosswalk.get("host_row_domain"),
                "host_support_row": crosswalk.get("host_support_row"),
                "source_name": crosswalk.get("source_name"),
                "host_name": crosswalk.get("host_name"),
                "d38_reference": d38_row.get("reference"),
                # The allocated private row itself: the support row's real
                # consumer is this union row, not the host class-3 row number.
                # The row keeps its exact payload and the field-initialisation
                # plan, so the support reference can point at both.
                "private_d38_ordinal": d38_row.get("descriptor_ordinal"),
                "private_d38_expected_union_index": d38_row.get("expected_union_index"),
                "private_d38_payload_hex": d38_row.get("payload_hex"),
                "private_d38_window_hex": d38_row.get("source_window_hex"),
                "private_d38_source_selector": d38_row.get("source_selector"),
                "private_d38_source_ammo_pairs": d38_row.get("source_ammo_pairs"),
                "private_d38_status": d38_row.get("status"),
            }
            for context in d38_row.get("source_contexts") or []:
                if not isinstance(context, dict):
                    continue
                template = context.get("source_template_id")
                d38_id = context.get("source_d38_id")
                if type(template) is not int or type(d38_id) is not int:
                    continue
                support_bindings.setdefault((template, d38_id), entry)

    def resolved_request_target(source_packet_id: int, static_target: int) -> tuple[int, str, int | None]:
        crosswalk_target = crosswalk_targets.get(source_packet_id)
        if crosswalk_target is None:
            return static_target, "static_personnel_request_binding", None
        superseded = static_target if crosswalk_target != static_target else None
        return crosswalk_target, "same_run_ammo_crosswalk", superseded
    for doc, label in ((infantry, "personnel"), (equipment_source, "source equipment")):
        if (doc.get("source_title") != "CMBS"
                or doc.get("schema") != "cmx2-aio-infantry-reachable/v4"):
            raise ValueError(f"{label} catalog has unexpected schema or source title")
    if (equipment_projection.get("schema") != "aio.cmbs.infantry-equipment.source-view.v1"
            or equipment_projection.get("source_title") != "CMBS"
            or equipment_projection.get("runtime_ready") is not False
            or equipment_projection.get("target_title") != "CMSF2"):
        raise ValueError("equipment projection must remain offline/source-only")
    if (smallarm_records.get("schema") != RECORDS_SCHEMA
            or smallarm_records.get("source_title") != "CMBS"
            or smallarm_records.get("target_title") != "CMSF2"):
        raise ValueError("smallarm records document has unexpected schema or title pair")
    class_targets = smallarm_records.get("d40_class_targets")
    published_rows = smallarm_records.get("rows")
    records_by_class: dict[int, dict[str, Any]] = {}
    for row in published_rows or []:
        if isinstance(row, dict) and type(row.get("source_smallarm_id")) is int:
            records_by_class[row["source_smallarm_id"]] = row
    # A D40 slice whose +0x18 class is zero consumes no smallarm record, so the
    # producer emits neither a class target nor a source row for it.  When every
    # requested D40 row is in exactly that state the empty target set is a real
    # zero demand and must not abort the projection (the templates keep their
    # source-only references).  A positive class - inside the emitter domain,
    # the conditional 0x1C path, or outside the emitter bound - is never read as
    # "no smallarm": it must still carry a produced target.  The zero demand is
    # only the producer's explicit `rows: []`: a non-empty list whose entries
    # are malformed must not be mistaken for the same empty answer.
    zero_class_demand = False
    if (isinstance(class_targets, dict) and not class_targets
            and isinstance(published_rows, list) and not published_rows):
        consumers = smallarm_records.get("d40_consumers")
        zero_class_demand = (
            isinstance(consumers, list) and bool(consumers)
            and all(
                isinstance(consumer, dict)
                and type(consumer.get("class_id")) is int
                and consumer["class_id"] == 0
                and consumer.get("status") == D40_ZERO_CLASS_STATUS
                and consumer.get("emitter_accepts_class") is False
                for consumer in consumers))
    if zero_class_demand:
        target_classes: set[int] = set()
        conditional_selector_classes: set[int] = set()
    else:
        if not isinstance(class_targets, dict) or not class_targets or not records_by_class:
            raise ValueError("smallarm records document carries no resolved D40 class targets")
        # A conditional selector class (D40 +0x18 outside the direct 1..0x1A
        # emitter domain, e.g. 0x1C) has no source row of its own; its class
        # target is the typed mapping onto produced branch rows.  Validate the
        # branches instead of demanding a selector row, and keep the selector
        # out of the source-row class set.
        conditional_selector_classes = {
            int(key) for key, value in class_targets.items()
            if isinstance(value, dict)
            and isinstance(value.get("conditional"), dict)
            and value.get("target_kind") is not None}
        for selector_class in sorted(conditional_selector_classes):
            selector_target = class_targets[str(selector_class)]
            branches = ((selector_target.get("conditional") or {}).get("branches") or [])
            if not branches:
                raise ValueError(
                    f"conditional smallarm class {selector_class} has no produced branch row")
            for branch in branches:
                branch_id = branch.get("source_smallarm_id") if isinstance(branch, dict) else None
                if type(branch_id) is not int or branch_id not in records_by_class:
                    raise ValueError(
                        f"conditional smallarm class {selector_class} branch {branch_id!r} "
                        "has no emitted source row")
                if type(branch.get("target_smallarm_id")) is not int:
                    raise ValueError(
                        f"conditional smallarm class {selector_class} branch {branch_id} "
                        "has no target row id")
        target_classes = {int(key) for key, value in class_targets.items()
                          if isinstance(value, dict)
                          and value.get("target_smallarm_id") is not None
                          and int(key) not in conditional_selector_classes}
        if not target_classes:
            raise ValueError("smallarm records document has no class target with a target row id")
        for source_class in target_classes:
            if source_class not in records_by_class:
                raise ValueError(f"smallarm class target {source_class} has no emitted source row")
    # The personnel graph is a source view over every captured catalog row, not
    # a root-scoped subset: a template whose smallarm class has no produced
    # target this generation still keeps its source row (target unresolved).
    source_smallarm_catalog = (
        (equipment_source.get("memory_layout") or {}).get("source_smallarm_records") or {}
    ).get("records") or {}
    selected_template_ids = sorted({
        template["source_template_id"]
        for template in (equipment_projection.get("source_templates") or [])
        if isinstance(template, dict)
        and type(template.get("source_template_id")) is int
        and isinstance(template.get("smallarm_candidate"), dict)
        and template["smallarm_candidate"].get("status") == "KIND1_EMITTED"
        and str(template["smallarm_candidate"].get("source_smallarm_id"))
        in source_smallarm_catalog})

    layout = equipment_source.get("memory_layout", {})
    template_views = layout.get("soldier_template_consumer_slices", {})
    d40_views = layout.get("weapon_definition_40_consumer_slices", {})
    smallarms = layout.get("source_smallarm_records", {})
    template_base = _address(template_views.get("consumer_slice_base"), "template slice base")
    template_stride = template_views.get("template_index_stride")
    d40_base = _address(d40_views.get("consumer_slice_base"), "D40 consumer slice base")
    d40_stride = d40_views.get("index_stride")
    smallarm_base = _address(smallarms.get("table_base"), "smallarm table base")
    smallarm_stride = smallarms.get("row_stride")
    if (template_stride != TEMPLATE_SLICE_STRIDE or d40_stride != D40_SLICE_STRIDE
            or smallarm_stride != SMALLARM_ROW_STRIDE):
        raise ValueError("source capture stride differs from the evidenced coordinates")

    template_ref_rows = template_views.get("referenced_slices", {})
    d40_ref_rows = d40_views.get("referenced_slices", {})
    smallarm_rows = smallarms.get("records", {})
    source_templates = equipment_projection.get("source_templates")
    team_template_refs = infantry.get("team_template_references")
    if not isinstance(source_templates, list) or not isinstance(team_template_refs, list):
        raise ValueError("source templates or team-to-template references are missing")
    source_template_index_by_id: dict[int, int] = {}
    for array_index, source_template in enumerate(source_templates):
        if not isinstance(source_template, dict) or type(source_template.get("source_template_id")) is not int:
            raise ValueError(f"source template array entry {array_index}: missing integer source_template_id")
        source_template_id = source_template["source_template_id"]
        if source_template_id in source_template_index_by_id:
            raise ValueError(f"source template ID {source_template_id} occurs more than once")
        source_template_index_by_id[source_template_id] = array_index
    team_refs_by_template: dict[int, list[dict[str, Any]]] = {}
    for ref in team_template_refs:
        if isinstance(ref, dict) and type(ref.get("soldier_template_id")) is int:
            team_refs_by_template.setdefault(ref["soldier_template_id"], []).append(ref)
    squad_records = layout.get("squads", {}).get("referenced_records", {})
    team_layout = layout.get("teams", {})
    team_records = team_layout.get("referenced_records", {})
    team_base = _address(team_layout.get("base"), "source team table base")
    team_stride = team_layout.get("stride")
    squad_layout = layout.get("squads", {})
    squad_base = _address(squad_layout.get("base"), "source squad table base")
    squad_stride = squad_layout.get("stride")
    if (not isinstance(team_records, dict) or team_stride != 0x54
            or squad_stride != 0x28):
        raise ValueError("source squad/team table coordinates differ from captured layout")
    if not isinstance(squad_records, dict):
        raise ValueError("source squad-to-team references are missing")
    squad_refs_by_team: dict[int, list[dict[str, Any]]] = {}
    for squad_id_text, squad in squad_records.items():
        try:
            squad_id = int(squad_id_text)
        except (TypeError, ValueError) as exc:
            raise ValueError("source squad catalog contains a malformed ID") from exc
        if not isinstance(squad, dict) or not isinstance(squad.get("team_refs"), list):
            raise ValueError(f"source squad {squad_id}: malformed team references")
        for team_ref in squad["team_refs"]:
            if not isinstance(team_ref, dict) or type(team_ref.get("team_id")) is not int:
                raise ValueError(f"source squad {squad_id}: malformed team reference")
            squad_refs_by_team.setdefault(team_ref["team_id"], []).append({
                "squad_id": squad_id,
                "squad_slot_index": team_ref.get("slot_index"),
            })
    formation_references = equipment_source.get("formation_references")
    if not isinstance(formation_references, list):
        raise ValueError("source formation references are missing")
    formation_squad_refs: dict[int, list[dict[str, Any]]] = {}
    formation_team_refs: dict[int, list[dict[str, Any]]] = {}
    for formation_ref in formation_references:
        if not isinstance(formation_ref, dict):
            raise ValueError("malformed source formation reference")
        tag, target_id = formation_ref.get("type_tag"), formation_ref.get("target_id")
        if tag == 5 and type(target_id) is int:
            formation_squad_refs.setdefault(target_id, []).append(formation_ref)
        elif tag == 6 and type(target_id) is int:
            formation_team_refs.setdefault(target_id, []).append(formation_ref)

    # Preserve the complete source leaf membership chain for the type-5/6 leaves
    # that reach the matched templates.  Formation count is retained as metadata;
    # it is not interpreted as a Soldier count.
    # Derive the bounded leaf set from the source template rows themselves.
    member_leaf_keys = set()
    for template_id in selected_template_ids:
        for team_ref in team_refs_by_template.get(template_id, []):
            team_id = team_ref.get("team_id")
            if type(team_id) is not int:
                raise ValueError(f"template {template_id}: malformed team identity")
            if str(team_id) not in team_records:
                raise ValueError(f"template {template_id}: team {team_id} lacks captured member row")
            member_leaf_keys.add((6, team_id))
            for membership in squad_refs_by_team.get(team_id, []):
                member_leaf_keys.add((5, membership["squad_id"]))

    def team_members(team_id: int) -> list[dict[str, Any]]:
        row = team_records.get(str(team_id))
        if not isinstance(row, dict) or not isinstance(row.get("soldier_templates"), list):
            raise ValueError(f"source team {team_id}: missing captured member list")
        members = row["soldier_templates"]
        if len(members) > 7:
            raise ValueError(f"source team {team_id}: member list exceeds native seven-slot bound")
        result: list[dict[str, Any]] = []
        for ordinal, member in enumerate(members):
            if (not isinstance(member, dict) or type(member.get("slot_index")) is not int
                    or type(member.get("soldier_template_id")) is not int
                    or type(member.get("second_dword_raw")) is not int):
                raise ValueError(f"source team {team_id}: malformed member slot {ordinal}")
            slot = member["slot_index"]
            if slot != ordinal:
                raise ValueError(f"source team {team_id}: non-contiguous active member slots")
            template_member_id = member["soldier_template_id"]
            if not 0 < template_member_id <= 0xFFFFFFFF:
                raise ValueError(f"source team {team_id}: invalid nonzero SoldierTemplate ID")
            result.append({
                "team_member_slot_index": slot,
                "native_member_ordinal": slot,
                "source_soldier_template_id": template_member_id,
                "source_soldier_template_identity_domain": "CMBS SoldierTemplate index",
                "member_second_dword_raw": member["second_dword_raw"],
                "member_second_dword_semantics": "UNKNOWN; passed as native constructor param2",
                "native_constructor_arguments": {
                    "param1": {
                        "value": template_member_id,
                        "source_domain": "CMBS SoldierTemplate index",
                        "soldier_field_offset": 0x358,
                    },
                    "param2": {
                        "value": member["second_dword_raw"],
                        "source_domain": "CMBS team member second DWORD",
                        "soldier_field_offset": 0x344,
                        "semantics": "UNKNOWN",
                    },
                    "param3": {
                        "value": slot,
                        "source_domain": "CMBS team member ordinal",
                        "soldier_field_offset": 0x2C4,
                    },
                },
                "target_soldier_template_id": None,
                "target_profile_status": "UNMAPPED",
                "native_evidence": [
                    "analysis/porting_wave55_native_cmbs.json: FUN_0070B880 @ 0x0070BC70-0x0070BCB5",
                    "analysis/porting_wave55_native_cmbs.json: FUN_006A6070 @ 0x006A609A-0x006A60A3, 0x006A6255-0x006A6258",
                    "analysis/porting_wave55_native_cmbs.json: FUN_006A6330 @ 0x006A64D8-0x006A64DB, 0x006A65F4-0x006A65F7, 0x006A662F-0x006A6632",
                ],
            })
        return result

    source_member_initializations: list[dict[str, Any]] = []
    member_group_id_by_key: dict[tuple[int, int], str] = {}
    ordered_member_leaf_keys = sorted(member_leaf_keys)
    member_group_pointer_by_key = {
        key: f"#/source_member_initializations/{index}"
        for index, key in enumerate(ordered_member_leaf_keys)
    }
    for type_tag, source_target_id in ordered_member_leaf_keys:
        if type_tag == 5:
            leaf_record = squad_records.get(str(source_target_id))
            if not isinstance(leaf_record, dict) or not isinstance(leaf_record.get("team_refs"), list):
                raise ValueError(f"source squad {source_target_id}: missing captured Team references")
            team_edges = leaf_record["team_refs"]
            formation_edges = formation_squad_refs.get(source_target_id, [])
            leaf_address = squad_base + source_target_id * squad_stride
            domain = "CMBS Squad index"
        else:
            leaf_record = {"team_refs": [{"slot_index": 0, "team_id": source_target_id}]}
            team_edges = leaf_record["team_refs"]
            formation_edges = formation_team_refs.get(source_target_id, [])
            leaf_address = team_base + source_target_id * team_stride
            domain = "CMBS Team index"
        group_id = f"type{type_tag}:{source_target_id}"
        member_group_id_by_key[(type_tag, source_target_id)] = group_id
        resolved_teams: list[dict[str, Any]] = []
        for edge in sorted(team_edges, key=lambda x: x.get("slot_index", -1)):
            if (not isinstance(edge, dict) or type(edge.get("team_id")) is not int
                    or type(edge.get("slot_index")) is not int):
                raise ValueError(f"{group_id}: malformed Team edge")
            team_id = edge["team_id"]
            if str(team_id) not in team_records:
                raise ValueError(f"{group_id}: target Team {team_id} has no captured member row")
            resolved_teams.append({
                "source_team_id": team_id,
                "source_team_identity_domain": "CMBS Team index",
                "squad_team_slot_index": edge["slot_index"] if type_tag == 5 else None,
                "team_member_initialization_ref": {
                    "ref_id": f"type6:{team_id}",
                    "json_pointer": member_group_pointer_by_key[(6, team_id)],
                },
                "team_row_address": f"0x{team_base + team_id * team_stride:08X}",
                "member_record_start_address": f"0x{team_base + team_id * team_stride + 0x1C:08X}",
                "member_record_stride_bytes": 8,
                "members": team_members(team_id) if type_tag == 6 else None,
            })
        source_member_initializations.append({
            "ref_id": group_id,
            "json_pointer": member_group_pointer_by_key[(type_tag, source_target_id)],
            "source_leaf_type_tag": type_tag,
            "source_target_id": source_target_id,
            "source_target_identity_domain": domain,
            "source_leaf_record_address": f"0x{leaf_address:08X}" if leaf_address is not None else None,
            "source_formation_references": [dict(ref) for ref in sorted(
                formation_edges, key=lambda x: (x.get("source_formation_id", -1), x.get("slot_index", -1)))],
            "formation_count_semantics": "preserved source field; not interpreted as Soldier count",
            "resolved_team_memberships": resolved_teams,
            "target_personnel_template_id": None,
            "runtime_ready": False,
        })

    selected_classes = sorted({
        template["smallarm_candidate"]["source_smallarm_id"]
        for template in (equipment_projection.get("source_templates") or [])
        if isinstance(template, dict)
        and template.get("source_template_id") in selected_template_ids
        and isinstance(template.get("smallarm_candidate"), dict)
        and type(template["smallarm_candidate"].get("source_smallarm_id")) is int})

    # Each selected source smallarm class carries its captured source row.  The
    # target row exists only when the records artifact resolved this class for
    # the current root; a class without a produced target stays source-only and
    # never receives an invented host id.
    smallarm_evidence: dict[int, dict[str, Any]] = {}
    for class_id in selected_classes:
        class_target = class_targets.get(str(class_id)) or {}
        record = records_by_class.get(class_id)
        if str(class_id) not in smallarm_rows:
            raise ValueError(f"source smallarm {class_id} record was not captured")
        catalog_row = smallarm_rows[str(class_id)]
        catalog_view = _bytes_field(catalog_row.get("raw_bytes"), SMALLARM_ROW_STRIDE,
                                    f"source smallarm {class_id} consumer view")
        view_address = _address(catalog_row.get("native_record_base"),
                                f"source smallarm {class_id} consumer view address")
        expected_view = smallarm_base + class_id * SMALLARM_ROW_STRIDE
        if view_address != expected_view:
            raise ValueError(
                f"source smallarm {class_id} consumer view does not start at its indexed slot")
        if int(catalog_row.get("source_record_index", -1)) != class_id:
            raise ValueError(f"source smallarm {class_id} record index does not match its identity")
        gate_view = catalog_view[SMALLARM_KIND1_GATE_OFFSET]
        source_row = None
        if record is not None:
            source_head = record.get("source_head") or {}
            source_hex = source_head.get("row_hex")
            if not isinstance(source_hex, str):
                raise ValueError(f"produced smallarm {class_id} carries no full source row")
            source_row = bytes.fromhex(source_hex)
            if len(source_row) != SMALLARM_ROW_STRIDE:
                raise ValueError(f"produced smallarm {class_id} source row is not 0x2A4 bytes")
            if _u32(source_row, 0) != class_id:
                raise ValueError(f"produced source smallarm row self-ID does not match {class_id}")
            if (catalog_view[SMALLARM_AMMO_LIST_OFFSET - SMALLARM_VIEW_OFFSET:
                             SMALLARM_AMMO_LIST_OFFSET - SMALLARM_VIEW_OFFSET + 4]
                    != source_row[SMALLARM_AMMO_LIST_OFFSET:SMALLARM_AMMO_LIST_OFFSET + 4]):
                raise ValueError(
                    f"source smallarm {class_id} consumer view and full-row literal disagree")
            if source_row[SMALLARM_VIEW_OFFSET + SMALLARM_KIND1_GATE_OFFSET] != gate_view:
                raise ValueError(f"source smallarm {class_id} kind-1 gate views disagree")
        target_id = class_target.get("target_smallarm_id")
        target_kind = class_target.get("target_kind")
        target_hex = None
        ammo_slots: list[dict[str, Any]] = []
        tag_requirement = None
        if type(target_id) is int:
            if target_kind == "union":
                private = (record or {}).get("private_row") or {}
                target_hex = private.get("target_row_hex")
                ammo_slots = list(private.get("ammo_literal_slots") or [])
                tag_requirement = private.get("tag_requirement")
            elif target_kind == "native":
                target_hex = ((record or {}).get("target_row_identity") or {}).get("row_hex")
            else:
                raise ValueError(
                    f"smallarm class {class_id} has an unknown target kind {target_kind!r}")
            if not isinstance(target_hex, str):
                raise ValueError(f"smallarm class {class_id} has no produced target row")
            target_row = bytes.fromhex(target_hex)
            if len(target_row) != 0x1CC:
                raise ValueError(f"smallarm class {class_id} target row is not 0x1CC bytes")
        else:
            target_row = None
        smallarm_evidence[class_id] = {
            "source_smallarm_id": class_id,
            "source_row": source_row,
            "source_view": catalog_view,
            "source_record_base": expected_view - SMALLARM_VIEW_OFFSET,
            "gate_open": gate_view == 1,
            "target_smallarm_id": target_id if type(target_id) is int else None,
            "target_kind": target_kind if type(target_id) is int else None,
            "union_row_index": class_target.get("union_row_index"),
            "target_row": target_row,
            "target_row_hex": target_hex,
            "ammo_slots": ammo_slots,
            "tag_requirement": tag_requirement,
            "class_target": class_target,
            "decision": (record or {}).get("decision"),
            "produced_for_root": record is not None,
        }

    matching = []
    applied_request_binding_counts: dict[tuple[int, int, int, int, int], int] = {}
    crosswalk_bindings: list[dict[str, Any]] = []
    unresolvable_class_writes: list[dict[str, Any]] = []
    # Scope accounting.  Every rule above is a skip (`continue`) over templates
    # and crew rows the source export does carry; without this ledger an
    # exported template that this producer does not link leaves no trace in
    # the published document at all.  The counters name the first condition
    # each skipped candidate met, so a missing row is attributable instead of
    # silent.  Nothing here changes which rows are emitted.
    skipped_scope: list[dict[str, Any]] = []

    for template in source_templates:
        if not isinstance(template, dict):
            raise ValueError("malformed source template entry")
        candidate = template.get("smallarm_candidate")
        if (not isinstance(candidate, dict)
                or candidate.get("source_smallarm_id") not in smallarm_evidence):
            if template.get("source_d40_id") is not None:
                skipped_scope.append({
                    "source_template_id": template.get("source_template_id"),
                    "source_d38_id": template.get("source_d38_id"),
                    "source_d40_id": template.get("source_d40_id"),
                    "route": "kind1",
                    "reason": "smallarm_candidate_absent_or_outside_evidence",
                    "smallarm_candidate_status": (
                        candidate.get("status") if isinstance(candidate, dict) else None),
                    "source_smallarm_id": (
                        candidate.get("source_smallarm_id")
                        if isinstance(candidate, dict) else None),
                })
            continue
        if candidate.get("status") != "KIND1_EMITTED":
            skipped_scope.append({
                "source_template_id": template.get("source_template_id"),
                "source_d38_id": template.get("source_d38_id"),
                "source_d40_id": template.get("source_d40_id"),
                "route": "kind1",
                "reason": "smallarm_candidate_status_not_kind1_emitted",
                "smallarm_candidate_status": candidate.get("status"),
                "source_smallarm_id": candidate.get("source_smallarm_id"),
            })
            continue
        class_id = candidate["source_smallarm_id"]
        evidence = smallarm_evidence[class_id]
        if not evidence["gate_open"]:
            raise ValueError(
                f"template {template.get('source_template_id')}: catalog declares a kind-1 "
                f"emission for closed-gate smallarm {class_id}")
        template_id = template.get("source_template_id")
        d40_id = template.get("source_d40_id")
        d38_id = template.get("source_d38_id")
        if type(template_id) is not int or type(d40_id) is not int or type(d38_id) is not int:
            raise ValueError("matched template is missing its source indices")
        if source_template_index_by_id.get(template_id) is None:
            raise ValueError(f"source template {template_id}: missing projection array index")
        template_array_index = source_template_index_by_id[template_id]
        template_view = template_ref_rows.get(str(template_id))
        if not isinstance(template_view, dict):
            raise ValueError(f"template {template_id}: missing exact source consumer slice")
        if template_view.get("weapon_definition_40_id") != d40_id:
            raise ValueError(f"template {template_id}: source D40 identity disagrees across catalogs")
        if template_view.get("weapon_definition_38_id") != d38_id:
            raise ValueError(f"template {template_id}: source D38 identity disagrees across catalogs")
        template_address = _address(template.get("source_template_address"), "source template address")
        if template_address != template_base + template_id * TEMPLATE_SLICE_STRIDE:
            raise ValueError(f"template {template_id}: address does not match its indexed slice")
        template_words = template_view.get("raw_words")
        if (not isinstance(template_words, list) or len(template_words) != 6
                or template_words[TEMPLATE_D40_ID_OFFSET // 4] != d40_id):
            raise ValueError(f"template {template_id}: D40 index is not present at source slice +0x0C")

        d40 = d40_ref_rows.get(str(d40_id))
        if not isinstance(d40, dict):
            raise ValueError(f"template {template_id}: missing source D40 consumer slice {d40_id}")
        d40_raw = _bytes_field(d40.get("raw_bytes"), D40_SLICE_STRIDE, f"source D40 {d40_id}")
        if _u32(d40_raw, D40_SMALLARM_CLASS_OFFSET) != class_id:
            raise ValueError(
                f"template {template_id}: D40 +0x18 does not select smallarm {class_id}")
        d40_address = d40_base + d40_id * D40_SLICE_STRIDE
        linked_templates = d40.get("source_template_ids", [])
        if linked_templates and template_id not in linked_templates:
            raise ValueError(f"template {template_id}: D40 reverse reference omits the template")

        candidate_addr = _address(candidate.get("source_record_address"), "smallarm candidate view")
        if candidate_addr != evidence["source_record_base"] + SMALLARM_VIEW_OFFSET:
            raise ValueError(
                f"template {template_id}: candidate view is not source smallarm "
                f"{class_id} +0x20")
        if candidate.get("native_fields", {}).get("kind1_gate_plus_0x15c") != 1:
            raise ValueError(f"template {template_id}: source catalog gate value disagrees")

        profile_slice = template_view.get("profile_definition_index")
        if type(profile_slice) is not int:
            raise ValueError(f"template {template_id}: profile definition index is unavailable")
        # Profile existence, row base and row stride come from the shared
        # resolver (source_profile_rows.resolve_captured_profile_rows), the same
        # authority the closure and the profile compiler read.  The capture's
        # own referenced_rows object is no longer a second read of this index.
        profile_rows = profile_row_capture["rows"]
        if str(profile_slice) not in profile_rows:
            raise ValueError(f"template {template_id}: profile index has no captured source row")
        profile_row_base = _address(profile_row_capture["row_base"], "profile row base")
        profile_stride = profile_row_capture["row_bytes"]
        if type(profile_stride) is not int or profile_stride <= 0:
            raise ValueError("profile row stride is unavailable")

        # Host crew-definition row: a source soldier template IS a crew-definition
        # row (`source_template_id` at the same source slice), so that identity is
        # the join key. The D40/role/profile triple is the allocator's chain
        # context, not a template identity: 75 of its 281 values are shared by two
        # or more distinct templates, so keying on it answered a sibling's row or
        # went ambiguous. Still at most one private row may claim a template; more
        # than one stays null with a status instead of a nearest-value guess.
        role_slice = template_words[0] if isinstance(template_words, list) and template_words else None
        if crew_rows is None:
            host_template_id = None
            host_template_status = "CREW_ROWS_NOT_SUPPLIED"
            host_template_evidence = None
            host_source_crew_row = None
        else:
            crew_matches = crew_targets.get(template_id, [])
            if len(crew_matches) == 1:
                candidate_host = crew_matches[0]["row"].get("expected_union_index")
                if type(candidate_host) is not int or candidate_host <= 0:
                    raise ValueError(
                        f"template {template_id}: matched private crew row has no host union index")
                host_template_id = candidate_host
                host_template_status = "MAPPED_PRIVATE_CREW_ROW"
                host_template_evidence = (
                    "data/private_personnel_d40_crew_rows.json#/private_crew_definition_rows/"
                    f"{crew_matches[0]['index']}")
                host_source_crew_row = crew_matches[0]["row"].get("source_crew_definition_row")
            elif len(crew_matches) > 1:
                host_template_id = None
                host_template_status = "AMBIGUOUS_PRIVATE_CREW_ROW"
                host_template_evidence = None
                host_source_crew_row = None
            else:
                host_template_id = None
                host_template_status = "NO_PRIVATE_CREW_ROW"
                host_template_evidence = None
                host_source_crew_row = None

        request_rows = template.get("source_ammo_requests", [])
        if not isinstance(request_rows, list):
            raise ValueError(f"template {template_id}: malformed SoldierAmmo requests")
        preserved_requests = []
        for request in request_rows:
            if not isinstance(request, dict):
                raise ValueError(f"template {template_id}: malformed SoldierAmmo request row")
            request_id = request.get("packet_id")
            domain = request.get("source_packet_identity_domain")
            if type(request_id) is not int or not isinstance(domain, str):
                raise ValueError(f"template {template_id}: SoldierAmmo request lacks its identity domain")
            request_slot = request.get("request_slot")
            base_count = request.get("base_count")
            binding_key = (template_id, d40_id, request_slot, request_id, base_count)
            target_packet_id = None
            target_source = None
            superseded_static_target = None
            binding = None
            status = "UNMAPPED_SOLDIERAMMO_REQUEST_CONTEXT"
            exclusion_reason = (
                "No explicit template/D40/request-slot terminal binding exists for this request; "
                "Wave54 smallarm initializer alias is not applied here")

            # The native replacement helper's terminal id is the only source-side
            # authority. A request that does not resolve to its own terminal id is
            # never translated, whichever table would claim it.
            resolution = request.get("source_resolution")
            path = resolution.get("replacement_path") if isinstance(resolution, dict) else None
            terminal = path[-1] if isinstance(path, list) and path else None
            terminal_ok = (
                domain == "CMBS Packet_SoldierAmmo ID"
                and isinstance(resolution, dict)
                and resolution.get("status") == "SOURCE_RESOLVED"
                and resolution.get("source_ammo_id") == request_id
                and resolution.get("final_source_ammo_id") == request_id
                and isinstance(terminal, dict)
                and terminal.get("branch") == "terminal_nonpositive_replacement_or_threshold"
                and terminal.get("replacement_id_i32") == 0)

            if binding_key in PERSONNEL_REQUEST_BINDINGS:
                if not terminal_ok:
                    raise ValueError(
                        f"template {template_id} D40 {d40_id} request {request_slot}: "
                        "approved source request no longer resolves to its explicit terminal ID"
                    )
                target_packet_id, target_source, superseded_static_target = resolved_request_target(
                    request_id, PERSONNEL_REQUEST_BINDINGS[binding_key])
                applied_request_binding_counts[binding_key] = (
                    applied_request_binding_counts.get(binding_key, 0) + 1
                )
                if applied_request_binding_counts[binding_key] != 1:
                    raise ValueError(f"duplicate approved SoldierAmmo binding context: {binding_key}")
                status = "MAPPED_CONTEXT_ONLY"
                exclusion_reason = None
                binding = {
                    "mapping_kind": "typed_source_request_translation",
                    "source_packet_id": request_id,
                    "source_packet_identity_domain": domain,
                    "target_packet_id": target_packet_id,
                    "target_packet_source": target_source,
                    "superseded_static_target_packet_id": superseded_static_target,
                    "target_packet_identity_domain": "CMSF2 D40 Ammo table ID",
                    "translation_scope": {
                        "source_template_id": template_id,
                        "source_d40_id": d40_id,
                        "request_slot": request_slot,
                        "base_count": base_count,
                        "source_resolution_terminal_id": request_id,
                    },
                    "not_a_global_ammo_id_alias": True,
                    "not_the_wave54_smallarm_initializer_mapping": True,
                    "evidence": [
                        "analysis/porting_wave27_infantry_ammo_listing.json",
                        "analysis/porting_wave55_native_cmsf2.json",
                        "analysis/porting_wave54_integration.md",
                    ],
                }
            elif (request_id in crosswalk_targets and terminal_ok
                  and host_template_id is not None
                  and request.get("packet_id_offset_bytes") == 0
                  and request.get("base_count_offset_bytes") == 4
                  and type(base_count) is int and base_count > 0
                  and _u32(d40_raw, 0) == request_id
                  and _u32(d40_raw, 4) == base_count):
                # The D40 slice itself carries this exact (packet id, count) pair,
                # so the request context is proven by the row bytes; the same-run
                # crosswalk is then the only authority for its host Ammo row. No
                # id is hardcoded here and no context is invented: a source packet
                # without a shadow_row_assigned crosswalk entry stays unmapped. A
                # row with no host template row has no runtime site, so its
                # request is not asserted either.
                crosswalk_target = crosswalk_targets[request_id]
                record = crosswalk_records.get(request_id) or {}
                target_packet_id = crosswalk_target
                target_source = "same_run_ammo_crosswalk"
                status = "MAPPED_CROSSWALK_CONTEXT"
                exclusion_reason = None
                binding = {
                    "mapping_kind": "typed_crosswalk_request_translation",
                    "source_packet_id": request_id,
                    "source_packet_identity_domain": domain,
                    "target_packet_id": target_packet_id,
                    "target_packet_source": target_source,
                    "superseded_static_target_packet_id": superseded_static_target,
                    "target_packet_identity_domain": "CMSF2 D40 Ammo table ID",
                    "translation_scope": {
                        "source_template_id": template_id,
                        "source_d40_id": d40_id,
                        "request_slot": request_slot,
                        "base_count": base_count,
                        "source_resolution_terminal_id": request_id,
                    },
                    "crosswalk_evidence": {
                        "crosswalk_status": record.get("status"),
                        "source_descriptor_id": record.get("source_descriptor_id"),
                        "host_descriptor_id": record.get("host_descriptor_id"),
                        "emitted_private_row": record.get("emitted_private_row"),
                        "pending_model_binding": record.get("pending_model_binding"),
                        "d40_pair": {"offset_bytes": 0, "packet_id": request_id,
                                     "count_offset_bytes": 4, "count": base_count},
                    },
                    "not_a_global_ammo_id_alias": True,
                    "not_the_wave54_smallarm_initializer_mapping": True,
                    "evidence": [
                        "analysis/porting_wave28_ammo_replacement_listing.json",
                        "data/ammo_crosswalk.json#/ammo_id_map/" + str(request_id),
                    ],
                }
                crosswalk_bindings.append({
                    "source_template_id": template_id,
                    "source_d40_id": d40_id,
                    "request_slot": request_slot,
                    "source_packet_id": request_id,
                    "source_packet_identity_domain": domain,
                    "target_packet_id": target_packet_id,
                    "target_packet_source": target_source,
                    "superseded_static_target_packet_id": None,
                    "target_packet_identity_domain": "CMSF2 D40 Ammo table ID",
                    "base_count": base_count,
                    "mapping_kind": "typed_crosswalk_request_translation",
                    "global_alias": False,
                    "same_run_crosswalk_ref": "data/ammo_crosswalk.json#/ammo_id_map/" + str(request_id),
                })
            preserved_requests.append({
                "request_slot": request_slot,
                "source_packet_id": request_id,
                "source_packet_identity_domain": domain,
                "base_count": base_count,
                "packet_id_offset_bytes": request.get("packet_id_offset_bytes"),
                "base_count_offset_bytes": request.get("base_count_offset_bytes"),
                "source_resolution": request.get("source_resolution"),
                "target_packet_id": target_packet_id,
                "target_packet_identity_domain": (
                    "CMSF2 D40 Ammo table ID" if target_packet_id is not None else None
                ),
                "target_packet_source": target_source,
                "typed_binding": binding,
                "wave54_ammo_table_mapping_applied": False,
                "status": status,
                "mapping_exclusion_reason": exclusion_reason,
                "same_run_crosswalk_ref": (
                    "data/ammo_crosswalk.json#/ammo_id_map/" + str(request_id)
                    if target_source == "same_run_ammo_crosswalk" else None),
            })

        target_consumer_field_writes = []
        bound_requests = [request for request in preserved_requests
                          if request["target_packet_id"] is not None]
        source_pair_requests = [
            request for request in preserved_requests
            if (type(request.get("base_count")) is int and request["base_count"] >= 1)]
        # A source pair the native readers consume but which no host write is
        # emitted for.  Only the single-pair form is written above; every other
        # form must say why, including the all-bound case (the earlier rule
        # silently published no pair then).  Nothing is added to the writes.
        unemitted_pair_writes = [
            {
                "request_slot": request["request_slot"],
                "source_packet_id": request["source_packet_id"],
                "source_identity_domain": request["source_packet_identity_domain"],
                "base_count": request["base_count"],
                "packet_id_offset_bytes": request["packet_id_offset_bytes"],
                "base_count_offset_bytes": request["base_count_offset_bytes"],
                "target_packet_id": request["target_packet_id"],
                "source_status": request.get("status"),
                "reason": ("multiple_bound_requests_one_row_cannot_carry_the_pair"
                           if len(bound_requests) > 1
                           else "source_pair_without_approved_binding"),
            }
            for request in source_pair_requests
            if not (len(bound_requests) == 1
                    and request is bound_requests[0])]
        # The class field is always a produced target. The Ammo request pair is
        # emitted only for the explicitly bound (template, D40, slot) context;
        # an unbound request stays source-only.
        if len(bound_requests) == 1:
            bound_request = bound_requests[0]
            packet_offset = bound_request["packet_id_offset_bytes"]
            count_offset = bound_request["base_count_offset_bytes"]
            count_value = bound_request["base_count"]
            # The pair is written from the source row's own bytes: the offsets must
            # be the proven 0/4 pair, the count stays whatever the source declares
            # (a weapon with one round is still a valid pair), and the slice must
            # carry exactly those values.
            if (packet_offset != 0 or count_offset != 4
                    or type(count_value) is not int or count_value <= 0
                    or _u32(d40_raw, 0) != bound_request["source_packet_id"]
                    or _u32(d40_raw, 4) != count_value
                    or _u32(d40_raw, D40_SMALLARM_CLASS_OFFSET) != class_id):
                raise ValueError(
                    f"template {template_id} D40 {d40_id}: source slice bytes disagree "
                    "with the bound request and smallarm class fields"
                )
            target_consumer_field_writes.extend([
                {
                    "offset_bytes": 0,
                    "width_bytes": 4,
                    "value_type": "u32",
                    "field": "D40 Ammo request packet ID",
                    "source_value": bound_request["source_packet_id"],
                    "source_identity_domain": bound_request["source_packet_identity_domain"],
                    "target_value": bound_request["target_packet_id"],
                    "target_identity_domain": bound_request["target_packet_identity_domain"],
                    "request_slot": bound_request["request_slot"],
                    "consumer_evidence": [
                        "analysis/porting_wave55_native_cmsf2.json: FUN_006A2C10 @ 0x006A2C82, 0x006A2C8E, 0x006A2CB5, 0x006A2CC3",
                        "analysis/porting_wave27_infantry_ammo_listing.json: FUN_006AA820 source D40 pair consumption",
                    ],
                },
                {
                    "offset_bytes": 4,
                    "width_bytes": 4,
                    "value_type": "i32",
                    "field": "D40 Ammo request base count",
                    "source_value": count_value,
                    "target_value": count_value,
                    "request_slot": bound_request["request_slot"],
                    "note": "base count preserved before title-specific native scaling",
                    "consumer_evidence": [
                        "analysis/porting_wave55_native_cmsf2.json: FUN_006A2C10 @ 0x006A2C75",
                        "analysis/porting_wave27_formations_infantry.md: source FUN_006AA820 pair offsets +0/+4",
                    ],
                },
            ])
        if evidence["target_smallarm_id"] is not None:
            target_consumer_field_writes.append({
                "offset_bytes": D40_SMALLARM_CLASS_OFFSET,
                "width_bytes": 4,
                "value_type": "u32",
                "field": "D40 kind-1 smallarm class ID",
                "source_value": class_id,
                "source_identity_domain": "CMBS smallarm table index",
                "target_value": evidence["target_smallarm_id"],
                "target_identity_domain": (
                    "CMSF2 smallarm union row index" if evidence["target_kind"] == "union"
                    else "CMSF2 native smallarm table index"),
                "target_kind": evidence["target_kind"],
                "union_row_index": evidence["union_row_index"],
                "consumer_evidence": [
                    "analysis/porting_wave31_infantry_smallarm_evidence.json: source FUN_006BD100 @ 0x006BD27A",
                    "analysis/porting_wave31_infantry_smallarm_evidence.json: host FUN_006B5000 @ 0x006B517B",
                ],
            })
        else:
            unresolvable_class_writes.append({
                "source_template_id": template_id,
                "source_smallarm_id": class_id,
                "offset_bytes": D40_SMALLARM_CLASS_OFFSET,
                "status": "SOURCE_ONLY_NO_PRODUCED_CLASS_TARGET",
                "note": ("this class is not requested by the current root's smallarm records; "
                         "the D40 +0x18 field keeps its source bytes"),
            })

        team_refs = sorted(team_refs_by_template.get(template_id, []),
                           key=lambda r: (r.get("team_id", -1), r.get("slot_index", -1)))
        squad_template_refs = []
        teams_without_squad_parent: list[int] = []
        for ref in team_refs:
            team_id = ref["team_id"]
            memberships = squad_refs_by_team.get(team_id, [])
            if not memberships:
                # A captured Team can be reachable without a captured Squad
                # parent; the row keeps the team reference and records the
                # missing parent instead of failing the whole projection.
                teams_without_squad_parent.append(team_id)
                continue
            for membership in sorted(memberships, key=lambda x: (x["squad_id"], x["squad_slot_index"])):
                squad_template_refs.append({
                    "source_squad_id": membership["squad_id"],
                    "squad_team_slot_index": membership["squad_slot_index"],
                    "team_id": team_id,
                    "team_template_slot_index": ref.get("slot_index"),
                    "team_template_second_dword_raw": ref.get("second_dword_raw"),
                    "team_template_second_dword_semantics": ref.get("second_dword_semantics", "UNKNOWN"),
                })
        linked_squad_ids = sorted({edge["source_squad_id"] for edge in squad_template_refs})
        linked_formations = [
            formation_ref
            for squad_id in linked_squad_ids
            for formation_ref in formation_squad_refs.get(squad_id, [])
        ]
        direct_team_formations = [
            formation_ref
            for team_ref in team_refs
            for formation_ref in formation_team_refs.get(team_ref["team_id"], [])
        ]
        member_group_refs = []
        for squad_id in linked_squad_ids:
            key = (5, squad_id)
            if key in member_group_id_by_key:
                member_group_refs.append({"ref_id": member_group_id_by_key[key],
                                          "json_pointer": member_group_pointer_by_key[key],
                                          "source_leaf_type_tag": 5,
                                          "source_target_id": squad_id})
        for team_ref in team_refs:
            team_id = team_ref["team_id"]
            key = (6, team_id)
            if key in member_group_id_by_key:
                member_group_refs.append({"ref_id": member_group_id_by_key[key],
                                          "json_pointer": member_group_pointer_by_key[key],
                                          "source_leaf_type_tag": 6,
                                          "source_target_id": team_id})
        matching.append({
            "source_template_id": template_id,
            "source_template_address": f"0x{template_address:08X}",
            "source_profile_definition_index": profile_slice,
            "source_profile_identity_domain": profile_row_capture["summary"]["index_domain"],
            "source_profile_row_address": f"0x{profile_row_base + profile_slice * profile_stride:08X}",
            "target_personnel_template_id": host_template_id,
            "target_personnel_template_status": host_template_status,
            "target_personnel_template_evidence": host_template_evidence,
            "source_crew_definition_row": host_source_crew_row,
            "target_profile_status": "UNMAPPED",
            "source_d38_id": d38_id,
            "source_d40_id": d40_id,
            "source_d40_class_reference": {
                "address": f"0x{d40_address + D40_SMALLARM_CLASS_OFFSET:08X}",
                "record_address": f"0x{d40_address:08X}",
                "offset_bytes": D40_SMALLARM_CLASS_OFFSET,
                "width_bytes": 4,
                "source_smallarm_id": class_id,
                "source_identity_domain": "CMBS smallarm table index",
            },
            "source_d40_consumer_slice": {
                "source_slice_index": d40_id,
                "source_slice_address": f"0x{d40_address:08X}",
                "stride_bytes": D40_SLICE_STRIDE,
                "source_identity_domain": "CMBS weapon_definition_40_id",
                "raw_bytes_hex": d40_raw.hex(),
                "raw_bytes_preserved": True,
            },
            "target_consumer_field_writes": target_consumer_field_writes,
            "source_smallarm_reference": {
                "source_smallarm_id": class_id,
                "source_record_address": f"0x{evidence['source_record_base']:08X}",
                "candidate_consumer_view_address": f"0x{candidate_addr:08X}",
                "candidate_view_offset_bytes": SMALLARM_VIEW_OFFSET,
                "kind1_gate_offset_bytes": SMALLARM_KIND1_GATE_OFFSET,
                "kind1_gate_full_row_offset_bytes": (
                    SMALLARM_VIEW_OFFSET + SMALLARM_KIND1_GATE_OFFSET),
                "kind1_gate_value": 1,
                "source_status": "KIND1_EMITTED",
                "target_native_smallarm_id": evidence["target_smallarm_id"],
                "mapping_kind": ("native_host_reuse" if evidence["target_kind"] == "native"
                                 else ("shared_union_row"
                                       if evidence["target_kind"] == "union"
                                       else "source_only_no_produced_target")),
                "target_smallarm_row_kind": evidence["target_kind"],
                "target_union_row_index": evidence["union_row_index"],
                "target_model_stem": (evidence["tag_requirement"] or {}).get("target_stem"),
                "target_smallarm_record_emitted": evidence["target_kind"] == "union",
            },
            "source_smallarm_initializer_literal": {
                "source_record_offset_bytes": SMALLARM_AMMO_LIST_OFFSET,
                "source_ammo_table_id": (
                    _u32(evidence["source_row"], SMALLARM_AMMO_LIST_OFFSET)
                    if evidence["source_row"] is not None else
                    _u32(evidence["source_view"],
                         SMALLARM_AMMO_LIST_OFFSET - SMALLARM_VIEW_OFFSET)),
                "target_smallarm_id": evidence["target_smallarm_id"],
                "target_smallarm_row_kind": evidence["target_kind"],
                "target_record_offset_bytes": SMALLARM_AMMO_LIST_OFFSET,
                "target_ammo_table_id": (
                    _u32(evidence["target_row"], SMALLARM_AMMO_LIST_OFFSET)
                    if evidence["target_kind"] == "native" else
                    (evidence["ammo_slots"][0].get("target_ammo_id")
                     if evidence["ammo_slots"] else None)),
                "scope": ("the converted initializer literal of the dense-union row"
                          if evidence["target_kind"] == "union" else
                          ("the native initializer literal inside the reused host row"
                           if evidence["target_kind"] == "native" else
                           "source literal only; no target row for this class in the current root")),
                "not_a_mapping_for_soldier_ammo_requests": True,
            },
            "team_template_references": [
                {
                    "team_id": ref.get("team_id"),
                    "slot_index": ref.get("slot_index"),
                    "second_dword_raw": ref.get("second_dword_raw"),
                    "second_dword_semantics": ref.get("second_dword_semantics", "UNKNOWN"),
                    "team_identity_domain": "CMBS team index",
                }
                for ref in team_refs
            ],
            "squad_team_template_references": squad_template_refs,
            "teams_without_captured_squad_parent": teams_without_squad_parent,
            "formation_squad_references": [dict(ref) for ref in linked_formations],
            "formation_team_references": [dict(ref) for ref in direct_team_formations],
            "source_member_initialization_refs": member_group_refs,
            "source_soldier_ammo_requests": preserved_requests,
            "unemitted_source_pair_writes": unemitted_pair_writes,
            "source_heavyweapon_inputs_ref": (
                "data/infantry_equipment_projection.json#/source_templates/"
                f"{template_array_index}/heavyweapon_inputs"
            ),
            "source_support_candidate_ref": (
                "data/infantry_equipment_projection.json#/source_templates/"
                f"{template_array_index}/support_candidate"
            ),
            "complete_personnel_profile_emitted": False,
        })

    # D38 +0x30 support weapons. The kind-1 loop above needs a non-zero D40 +0x18
    # class, so a mortar gunner (class 0, weapon in the weapon-set support field)
    # never produced a row: FUN_006A2C10 read the +0x30 column, HK-WPN-15B asked
    # PersonnelEquipmentRegistry for it, got "converted slot, no declaration" and
    # replayed the native value, and `ResolveSupportWeapon`'s source-id path had
    # no declaration to resolve. The row keeps everything the kind-1 row carries —
    # the same host template row, the same D40 three-pair SoldierAmmo requests
    # through the same resolver — and adds the SOURCE class-3 profile id, which
    # the registry resolves against the mortar union this load prepared.
    #
    # Scope, from captured source data only: a captured Team member (a formation
    # leaf's crew), whose D40 +0x18 is zero (a non-zero class is already the
    # kind-1 row above, so no template is declared twice), whose D38 +0x30 is
    # non-zero, and which has exactly one allocated private crew row.
    #
    # The earlier form of this rule also required the slice's +0x04 DWORD
    # (`raw_words[1]`) to be zero, described as "1 marks a slot record".  That
    # reading is contradicted by the same producer's own output: the field is
    # the role / `index_0x6c_domain` index (``convert_cmbs_soldier_template.py``
    # ``ROW_FIELDS["index_0x6c_domain"] = 0x04``), pack_builder publishes it as
    # ``source_role_index`` (template 83 carries 9, template 145 carries 1), and
    # the template's last DWORD is the next template's id, not a slot marker.
    # Requiring zero therefore dropped every mortar crew whose role index is
    # non-zero - templates 98/102/272/273 with a typed support binding inside
    # the captured scope - without recording anything.  Nothing else in that
    # rule is used to identify a slot record, so the condition is removed and
    # the route is bounded by the marks it actually needs.
    if crew_rows is not None:
        team_member_ids: set[int] = set()
        for team in (team_records or {}).values():
            if not isinstance(team, dict):
                continue
            for member in team.get("soldier_templates") or []:
                if isinstance(member, dict) and type(member.get("soldier_template_id")) is int:
                    team_member_ids.add(member["soldier_template_id"])
        d38_slices = (layout.get("weapon_definition_38_consumer_slices") or {}).get(
            "referenced_slices") or {}
        for template_id in sorted(team_member_ids - set(selected_template_ids)):
            template_view = template_ref_rows.get(str(template_id))
            if not isinstance(template_view, dict):
                continue
            matches = crew_targets.get(template_id) or []
            if len(matches) != 1:
                continue
            crew_row = matches[0]["row"]
            host_template_id = crew_row.get("expected_union_index")
            if type(host_template_id) is not int or host_template_id <= 0:
                continue
            d38_id = template_view.get("weapon_definition_38_id")
            d40_id = template_view.get("weapon_definition_40_id")
            d38_entry = d38_slices.get(str(d38_id))
            d40_entry = d40_ref_rows.get(str(d40_id))
            if (not isinstance(d38_entry, dict) or "raw_bytes" not in d38_entry
                    or not isinstance(d40_entry, dict) or "raw_bytes" not in d40_entry):
                continue
            d38_raw = bytes(d38_entry["raw_bytes"])
            d40_raw = bytes(d40_entry["raw_bytes"])
            if len(d38_raw) != 0x38 or len(d40_raw) != D40_SLICE_STRIDE:
                continue
            support_id = _u32(d38_raw, D38_SUPPORT_OFFSET)
            if support_id == 0:
                # Not a support request at all: the field is the zero sentinel.
                continue
            zero_class = _u32(d40_raw, D40_SMALLARM_CLASS_OFFSET) == 0
            if not zero_class:
                # A non-zero class is the kind-1 row above; no second row.
                continue
            binding = support_bindings.get((template_id, d38_id)) or {}
            host_support_row = binding.get("host_support_row")
            if (binding.get("status") != "TYPED_SUPPORT_BINDING"
                    or binding.get("host_row_domain") != "native"
                    or type(host_support_row) is not int or host_support_row <= 0
                    or binding.get("source_support_id") != support_id):
                # A source support/mortar crew row this producer cannot link.
                # The D38 private row records why; this ledger keys it by the
                # template so a missing equipment row is attributable.
                skipped_scope.append({
                    "source_template_id": template_id,
                    "source_d38_id": d38_id,
                    "source_d40_id": d40_id,
                    "route": "kind2_support",
                    "reason": "native_support_row_binding_absent_or_mismatched",
                    "source_support_id": support_id,
                    "binding_status": binding.get("status"),
                    "binding_host_row_domain": binding.get("host_row_domain"),
                    "binding_host_support_row": host_support_row,
                    "source_heavyweapon_inputs_ref": (
                        "data/infantry_equipment_projection.json#/source_templates/"
                        f"{source_template_index_by_id[template_id]}/heavyweapon_inputs"),
                    "source_support_candidate_ref": (
                        "data/infantry_equipment_projection.json#/source_templates/"
                        f"{source_template_index_by_id[template_id]}/support_candidate"),
                })
                continue
            preserved_requests = []
            for slot in range(3):
                offset = slot * 8
                count = int.from_bytes(d40_raw[offset + 4:offset + 8], "little", signed=True)
                if count < 1:
                    break
                request_id = _u32(d40_raw, offset)
                target_packet_id = crosswalk_targets.get(request_id)
                preserved_requests.append({
                    "request_slot": slot,
                    "source_packet_id": request_id,
                    "source_packet_identity_domain": "CMBS Packet_SoldierAmmo ID",
                    "base_count": count,
                    "packet_id_offset_bytes": offset,
                    "base_count_offset_bytes": offset + 4,
                    "target_packet_id": target_packet_id,
                    "target_packet_identity_domain": (
                        "CMSF2 D40 Ammo table ID" if target_packet_id is not None else None),
                    "target_packet_source": ("same_run_ammo_crosswalk"
                                             if target_packet_id is not None else None),
                    "typed_binding": None,
                    "wave54_ammo_table_mapping_applied": False,
                    "status": ("MAPPED_CROSSWALK_CONTEXT"
                               if target_packet_id is not None
                               else "UNMAPPED_SOLDIERAMMO_REQUEST_CONTEXT"),
                })
            matching.append({
                "source_template_id": template_id,
                "source_template_address":
                    f"0x{template_base + template_id * TEMPLATE_SLICE_STRIDE:08X}",
                "source_profile_definition_index":
                    template_view.get("profile_definition_index"),
                "source_profile_identity_domain":
                    profile_row_capture["summary"]["index_domain"],
                "source_profile_row_address": None,
                "target_personnel_template_id": host_template_id,
                "target_personnel_template_status": "MAPPED_PRIVATE_CREW_ROW",
                "target_personnel_template_evidence": (
                    "data/private_personnel_d40_crew_rows.json#/private_crew_definition_rows/"
                    f"{matches[0]['index']}"),
                "source_crew_definition_row": crew_row.get("source_crew_definition_row"),
                "target_profile_status": "UNMAPPED",
                "source_d38_id": d38_id,
                "source_d40_id": d40_id,
                "source_d38_consumer_slice": {
                    "source_slice_index": d38_id,
                    "stride_bytes": 0x38,
                    "source_identity_domain": "CMBS weapon_definition_38_id",
                    "raw_bytes_hex": d38_raw.hex(),
                    "raw_bytes_preserved": True,
                    "support_offset_bytes": D38_SUPPORT_OFFSET,
                    "support_field_raw_hex": d38_raw[D38_SUPPORT_OFFSET:
                                                     D38_SUPPORT_OFFSET + 4].hex(),
                },
                "source_d40_consumer_slice": {
                    "source_slice_index": d40_id,
                    "source_slice_address": f"0x{d40_base + d40_id * D40_SLICE_STRIDE:08X}",
                    "stride_bytes": D40_SLICE_STRIDE,
                    "source_identity_domain": "CMBS weapon_definition_40_id",
                    "raw_bytes_hex": d40_raw.hex(),
                    "raw_bytes_preserved": True,
                },
                "private_d38_row_ref": (
                    binding.get("private_d38_ordinal") is not None and
                    f"data/private_personnel_d40_crew_rows.json#/private_d38_rows/"
                    f"{binding['private_d38_ordinal']}" or None),
                # The ordinal in the reference is read from the allocator artifact
                # this run was handed, so it is an occurrence, not an identity.
                # The durable key is (source_template_id, source_d38_id); the
                # pack's own row list may order the same rows differently, so the
                # reference is relocatable by this key alone.
                "private_d38_row_identity": {
                    "source_template_id": template_id,
                    "source_d38_id": d38_id,
                    "allocator_reference": binding.get("d38_reference"),
                    "identity_rule": (
                        "private_d38_rows[] is resolved by (source_template_id, "
                        "source_d38_id); the ordinal in private_d38_row_ref is the "
                        "allocator artifact's array position and must never be "
                        "carried into a different pack as a number"),
                },
                "private_d38_row_status": binding.get("private_d38_status"),
                "private_d38_expected_union_index":
                    binding.get("private_d38_expected_union_index"),
                "private_d38_payload_hex": binding.get("private_d38_payload_hex"),
                "private_support_row_ref": (
                    f"data/private_personnel_d40_crew_rows.json#/private_d38_rows/"
                    f"{binding['private_d38_ordinal']}/payload_hex"
                    if binding.get("private_d38_ordinal") is not None else None),
                "source_support_reference": {
                    "source_support_id": support_id,
                    "source_identity_domain": "CMBS class-3 support/mortar profile row index",
                    "source_field": "D38 payload +0x30",
                    "source_slice_index": d38_id,
                    "source_row_name": binding.get("source_name"),
                    "declaration": "native_support_row",
                    "host_support_row": host_support_row,
                    "host_support_row_name": binding.get("host_name"),
                    "declaration_scope": (
                        "a native host class-3 row whose captured consumer values equal this "
                        "source profile after the Ammo crosswalk: the same embedded name, +0x0C "
                        "type, +0x18 count, the (Ammo, float) list and +0xE4 weight. The runtime "
                        "registry writes this host row index unchanged; it never resolves a "
                        "source number by position"),
                    "consumer": (
                        "FUN_006A2C10 reads the D38 +0x30 support column and HK-WPN-15B calls "
                        "PersonnelEquipmentRegistry::ResolveSupportWeapon with the soldier "
                        "template row the converted slot carries"),
                },
                "source_heavyweapon_inputs_ref": (
                    "data/infantry_equipment_projection.json#/source_templates/"
                    f"{source_template_index_by_id[template_id]}/heavyweapon_inputs"),
                "source_support_candidate_ref": (
                    "data/infantry_equipment_projection.json#/source_templates/"
                    f"{source_template_index_by_id[template_id]}/support_candidate"),
                "team_template_references": [],
                "squad_team_template_references": [],
                "teams_without_captured_squad_parent": [],
                "formation_squad_references": [],
                "formation_team_references": [],
                "source_member_initialization_refs": [],
                "source_soldier_ammo_requests": preserved_requests,
                "complete_personnel_profile_emitted": False,
            })
    expected_request_contexts = {key for key in PERSONNEL_REQUEST_BINDINGS
                                 if key[0] in selected_template_ids}
    if applied_request_binding_counts != {key: 1 for key in expected_request_contexts}:
        missing = sorted(expected_request_contexts - set(applied_request_binding_counts))
        raise ValueError(
            f"approved SoldierAmmo request contexts were not uniquely observed: {missing}")
    if not matching:
        unmatched_classes = sorted(target_classes)
        reason = (
            "no source template with an open kind-1 smallarm gate selects a produced class "
            f"target {unmatched_classes}; the D40 +0x18 class targets are still resolved for "
            "the record-level conversion, but no SoldierTemplate equipment row exists to bind")
    else:
        reason = None
    resolved_static_request_bindings = {
        key: (*resolved_request_target(key[3], static_target), static_target)
        for key, static_target in PERSONNEL_REQUEST_BINDINGS.items()
    }
    return {
        "schema": "aio.cmx2.personnel-equipment-native-reuse.wave55.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "complete_personnel_profiles_emitted": 0,
        "complete_smallarm_records_emitted": 0,
        "native_host_reuse_only": True,
        "complete_host_d40_rows_emitted": 0,
        "empty_reason": reason,
        "native_smallarm_alias": {
            "entries": [
                {"source_id": class_id,
                 "target_id": smallarm_evidence[class_id]["target_smallarm_id"],
                 "target_kind": smallarm_evidence[class_id]["target_kind"],
                 "union_row_index": smallarm_evidence[class_id]["union_row_index"]}
                for class_id in sorted(smallarm_evidence)],
            "reference": "data/smallarm_union.json#/d40_class_targets",
        },
        "native_ammo_alias": {
            "entries": [
                {"source_smallarm_id": class_id,
                 "source_ammo_table_id": slot.get("source_ammo_id"),
                 "target_ammo_id": slot.get("target_ammo_id"),
                 "status": slot.get("status")}
                for class_id in sorted(smallarm_evidence)
                for slot in smallarm_evidence[class_id]["ammo_slots"]],
            "scope": "smallarm initializer literal only; the unified Ammo crosswalk supplies "
                     "every target id for this generation",
        },
        "source_only_smallarm_classes": sorted(
            class_id for class_id in smallarm_evidence
            if smallarm_evidence[class_id]["target_smallarm_id"] is None),
        "unresolved_class_writes": unresolvable_class_writes,
        "personnel_soldier_ammo_request_bindings": [
            {
                "source_template_id": template_id,
                "source_d40_id": d40_id,
                "request_slot": request_slot,
                "source_packet_id": source_packet_id,
                "source_packet_identity_domain": "CMBS Packet_SoldierAmmo ID",
                "target_packet_id": target_packet_id,
                "target_packet_source": target_source,
                "superseded_static_target_packet_id": superseded_static_target,
                "target_packet_identity_domain": "CMSF2 D40 Ammo table ID",
                "base_count": base_count,
                "mapping_kind": "typed_source_request_translation",
                "global_alias": False,
            }
            for (template_id, d40_id, request_slot, source_packet_id, base_count), (
                target_packet_id, target_source, superseded_static_target, _static_target
            ) in sorted(resolved_static_request_bindings.items())
        ] + crosswalk_bindings,
        "source_member_initializations": source_member_initializations,
        "formation_association_status": "CONNECTED for captured type-tag 5 squad leaves; "
        "type-tag 6 Team member groups are emitted for the nested Team rows, while direct "
        "type-tag 6 formation refs are emitted only when captured",
        "source_catalog_refs": {
            "personnel": "db/derived/infantry/cmbs_reachable_wave27.json",
            "source_equipment": "db/derived/infantry/cmbs_equipment_wave27.json",
            "source_template_projection": "db/derived/infantry/cmbs_equipment_wave28.json",
            "smallarm_records": "aio.cmx2.smallarm-records.v1 producer output",
        },
        "rows": matching,
        "summary": {
            "source_templates_scanned": len(source_templates),
            "selected_template_candidates": len(selected_template_ids),
            "kind1_smallarm6_templates": len(matching),
            "kind1_smallarm_templates": len(matching),
            "team_template_reference_edges": sum(len(row["team_template_references"]) for row in matching),
            "squad_team_template_reference_edges": sum(len(row["squad_team_template_references"]) for row in matching),
            "formation_squad_reference_edges": sum(len(row["formation_squad_references"]) for row in matching),
            "formation_team_reference_edges": sum(len(row["formation_team_references"]) for row in matching),
            "source_soldier_ammo_requests_preserved": sum(len(row["source_soldier_ammo_requests"]) for row in matching),
            "soldier_ammo_requests_mapped": sum(
                request["target_packet_id"] is not None
                for row in matching for request in row["source_soldier_ammo_requests"]
            ),
            # Provenance counters describe where each bound target value came
            # from, not which producer branch ran: a statically approved context
            # whose host id is superseded by the same-run crosswalk is a
            # crosswalk-supplied value too.
            "soldier_ammo_requests_bound_by_crosswalk": sum(
                request.get("target_packet_source") == "same_run_ammo_crosswalk"
                for row in matching for request in row["source_soldier_ammo_requests"]
                if request["target_packet_id"] is not None),
            "soldier_ammo_requests_bound_by_crosswalk_context": len(crosswalk_bindings),
            "target_personnel_templates_unmapped": sum(
                row["target_personnel_template_id"] is None for row in matching),
            "d40_rows_with_scoped_field_projection": sum(
                bool(row.get("target_consumer_field_writes")) for row in matching
            ),
            "d40_field_writes_projected": sum(
                len(row.get("target_consumer_field_writes") or []) for row in matching
            ),
            "source_member_initialization_groups": len(source_member_initializations),
            "source_member_team_membership_entries": sum(
                len(group["resolved_team_memberships"]) for group in source_member_initializations),
            "source_member_unique_team_rows": sum(
                group["source_leaf_type_tag"] == 6 for group in source_member_initializations),
            "source_member_slots": sum(len(team["members"])
                                       for group in source_member_initializations
                                       for team in group["resolved_team_memberships"]
                                       if isinstance(team.get("members"), list)),
            "target_personnel_templates_mapped": sum(
                row["target_personnel_template_id"] is not None for row in matching),
        },
        "limits": [
            "Only source templates whose D40 +0x18 selects a class the smallarm records resolved and whose +0x15C kind-1 gate is open are linked.",
            "The smallarm target id is the records artifact's class target (dense-union private row or a proven native reuse); no Wave54 or caller alias is applied.",
            "A union target's model tag and Ammo literals are the produced private row's shared name-view index and unified-crosswalk ids.",
            "D40 SoldierAmmo requests retain source ID/count/replacement trace; a request is translated only when the native replacement helper resolves it to its own terminal id, the D40 slice +0x00/+0x04 carries that exact (packet id, count) pair, and the same-run Ammo crosswalk gives the source packet a shadow_row_assigned, unblocked host row. No global packet/Ammo ID alias is created and no host id is filled without that chain.",
            "The template-scoped SoldierAmmo translation is explicit and is not a global packet/Ammo ID alias or the Wave54 smallarm initializer mapping.",
            "Source profile/team/squad/formation references remain in CMBS domains; no CMSF2 personnel profile, team, or complete loadout is inferred.",
            "Type-tag 5 Squad leaves expand through captured Squad->Team references to every active Team member; type-tag 6 Team groups preserve the same member records. Type-2 parent formations and nested type-3 pools are not expanded.",
            "Native member construction is proven for source FUN_0070B880->FUN_006A6070->FUN_006A6330: each nonzero Team slot creates one Soldier; slot ordinal becomes constructor param3; second DWORD is passed as param2 and its semantics remain UNKNOWN.",
            "Source member IDs and constructor values are not mapped to CMSF2 SoldierTemplate IDs; no complete personnel profile or runtime-ready member row is emitted.",
            "Templates outside the matched set remain available in the source catalogs and are not modified by this projection.",
        ],
    }


def build_personnel_equipment_projection(root: Path, native_bindings: dict[str, Any] | None = None, *,
                                         bindings_path: Path | None = None,
                                         wave54_path: Path | None = None,
                                         infantry_path: Path | None = None,
                                         equipment_source_path: Path | None = None,
                                         equipment_projection_path: Path | None = None,
                                         smallarm_records_path: Path | None = None,
                                         smallarm_union_path: Path | None = None,
                                         ammo_crosswalk_path: Path | None = None,
                                         crew_rows_path: Path | None = None) -> dict[str, Any]:
    """Build source-template references from the produced smallarm records.

    ``native_bindings`` is accepted for call-site compatibility but no longer
    supplies the smallarm target: the records artifact's ``d40_class_targets``
    is the only authority for the target row of every required class.
    """
    infantry_path = infantry_path or root / "db/derived/infantry/cmbs_reachable_wave27.json"
    equipment_source_path = equipment_source_path or root / "db/derived/infantry/cmbs_equipment_wave27.json"
    equipment_projection_path = equipment_projection_path or root / "db/derived/infantry/cmbs_equipment_wave28.json"
    smallarm_records_path = smallarm_records_path or root / "db/derived/equipment/cmbs_smallarm_records.json"
    if smallarm_union_path is not None and not Path(smallarm_union_path).is_file():
        raise ValueError(f"smallarm union document is missing: {smallarm_union_path}")
    ammo_crosswalk = None
    if ammo_crosswalk_path is not None:
        ammo_crosswalk_path = Path(ammo_crosswalk_path)
        if not ammo_crosswalk_path.is_file():
            raise ValueError(f"ammo crosswalk document is missing: {ammo_crosswalk_path}")
        ammo_crosswalk = _load_json(ammo_crosswalk_path)
    crew_rows = None
    if crew_rows_path is not None:
        crew_rows_path = Path(crew_rows_path)
        if not crew_rows_path.is_file():
            raise ValueError(f"private crew rows document is missing: {crew_rows_path}")
        crew_rows = _load_json(crew_rows_path)
    # One resolution of the profile row set for this run: the infantry capture
    # that drives the projection plus the native selector window, read from the
    # tool module's ROOT (aio/) rather than the caller's temporary DB parent.
    # The resolver keeps its own conflict and stride errors; a missing native
    # capture stays a recorded status, not a silent fallback to the old
    # referenced-rows read.
    infantry = _load_json(infantry_path)
    native_path = ROOT / NATIVE_CAPTURE_RELATIVE
    native_capture = load_profile_row_capture(native_path)
    profile_row_capture = resolve_captured_profile_rows(
        infantry,
        native_capture=native_capture,
        capture_ref=str(infantry_path),
        native_ref=(str(native_path) if native_capture is not None else None),
        label="CMBS")
    return _extract_kind1_templates(infantry, _load_json(equipment_source_path),
                                   _load_json(equipment_projection_path),
                                   _load_json(smallarm_records_path),
                                   ammo_crosswalk, crew_rows,
                                   profile_row_capture=profile_row_capture)


def _ammo_crosswalk_data_document(ammo_crosswalk: dict[str, Any],
                                  cited_source_ids: set[int],
                                  source_path: Path) -> dict[str, Any]:
    """Projection of the same-run crosswalk for the rows this pack cites.

    The equipment projection references ``data/ammo_crosswalk.json#/ammo_id_map/<id>``
    for every crosswalk-bound request, so the pack has to ship the rows it names.
    Only the cited ids are copied; nothing is invented and no status is rewritten.
    """
    ammo_map = ammo_crosswalk.get("ammo_id_map")
    if not isinstance(ammo_map, dict):
        raise ValueError("ammo crosswalk has no ammo_id_map object")
    selected: dict[str, Any] = {}
    for source_id in sorted(cited_source_ids):
        entry = ammo_map.get(str(source_id))
        if not isinstance(entry, dict):
            raise ValueError(
                f"cited Ammo crosswalk id {source_id} has no entry in {source_path}")
        selected[str(source_id)] = entry
    document = {
        "schema": "aio.ammo-crosswalk.data-v1",
        "derived_from": str(source_path),
        "cited_source_ids": sorted(cited_source_ids),
        "ammo_id_map": selected,
        "scope": "the cited rows of this run's Ammo crosswalk, copied unchanged for the "
                 "pack's data/ammo_crosswalk.json reference; not a new mapping. The run's "
                 "crosswalk artifact has no source/target title at its root, so those keys "
                 "appear only when the input actually carries them; the pack identity is "
                 "never synthesised from the file name.",
    }
    # Copy the title pair only when the run's artifact really carries it. The
    # current generator root has neither key, so an absent key stays absent
    # instead of being written as a null that a reader might validate.
    for title_key in ("source_title", "target_title"):
        title_value = ammo_crosswalk.get(title_key)
        if isinstance(title_value, str) and title_value:
            document[title_key] = title_value
    return document


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--infantry-catalog", type=Path, default=DEFAULT_INFANTRY)
    parser.add_argument("--equipment-source-catalog", type=Path, default=DEFAULT_EQUIPMENT_SOURCE)
    parser.add_argument("--equipment-projection", type=Path, default=DEFAULT_EQUIPMENT_PROJECTION)
    parser.add_argument("--smallarm-records", type=Path, default=DEFAULT_SMALLARM_RECORDS,
                        help="aio.cmx2.smallarm-records.v1 producer output")
    parser.add_argument("--ammo-crosswalk", type=Path, default=None,
                        help="same-run Ammo crosswalk; its ammo_id_map supplies the host row of "
                             "every structurally proven SoldierAmmo request and supersedes the "
                             "static PERSONNEL_REQUEST_BINDINGS target")
    parser.add_argument("--crew-rows", type=Path, default=None,
                        help="allocated private crew-definition rows; supplies each row's host "
                             "template row (target_personnel_template_id)")
    parser.add_argument("--ammo-crosswalk-data-out", type=Path, default=None,
                        help="write the cited Ammo crosswalk rows for the pack's "
                             "data/ammo_crosswalk.json reference")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    result = build_personnel_equipment_projection(
        ROOT, infantry_path=args.infantry_catalog,
        equipment_source_path=args.equipment_source_catalog,
        equipment_projection_path=args.equipment_projection,
        smallarm_records_path=args.smallarm_records,
        ammo_crosswalk_path=args.ammo_crosswalk,
        crew_rows_path=args.crew_rows)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {args.output}")
    cited = {
        binding["source_packet_id"]
        for binding in result["personnel_soldier_ammo_request_bindings"]
        if binding.get("target_packet_source") == "same_run_ammo_crosswalk"
    }
    if cited:
        if args.ammo_crosswalk is None:
            raise ValueError(
                "the projection cites the same-run Ammo crosswalk but no --ammo-crosswalk was given")
        if args.ammo_crosswalk_data_out is None:
            raise ValueError(
                "the projection cites data/ammo_crosswalk.json#/ammo_id_map/<id>; pass "
                "--ammo-crosswalk-data-out so the pack ships the rows it references")
        document = _ammo_crosswalk_data_document(
            _load_json(args.ammo_crosswalk), cited, args.ammo_crosswalk)
        args.ammo_crosswalk_data_out.parent.mkdir(parents=True, exist_ok=True)
        args.ammo_crosswalk_data_out.write_text(
            json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"wrote {args.ammo_crosswalk_data_out} ({len(cited)} cited crosswalk row(s))")
    print(f"linked {result['summary']['kind1_smallarm_templates']} source kind-1 template(s) "
          f"to produced smallarm targets")
    print(f"mapped {result['summary']['soldier_ammo_requests_mapped']} typed SoldierAmmo request "
          f"contexts ({result['summary']['soldier_ammo_requests_bound_by_crosswalk']} by the "
          f"same-run crosswalk); no complete personnel profile or record emitted")
    print(f"host template rows: {result['summary']['target_personnel_templates_mapped']} mapped, "
          f"{result['summary']['target_personnel_templates_unmapped']} without a private crew row")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
