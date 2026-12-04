#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build a package-scoped personnel dependency slice for the existing AIO graph.

This module deliberately describes source/runtime dependencies without changing
the meaning of the dependency resolver's formation status statistics.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any

from personnel_source_graph import (
    APPEARANCE_NATIVE_SLOT_COUNT,
    appearance_condition_identity,
)


SCHEMA = "aio.cmx2.personnel-dependency-slice.wave68.v1"
DEFAULT_TEMPLATE_ID = 259


def _not_generated_delta(template_id: int, reason: str) -> dict[str, Any]:
    report = {
        "schema": SCHEMA,
        "status": "NOT_GENERATED",
        "template_scope": {"source_soldier_template_id": template_id},
        "reason": reason,
        "runtime_ready": False,
        "summary": {"generated": False, "reason": reason, "runtime_ready": False},
    }
    return {
        "schema": SCHEMA,
        "template_id": template_id,
        "status": "NOT_GENERATED",
        "nodes": [],
        "node_updates": [],
        "edges": [],
        "report": report,
        "summary": report["summary"],
    }


def _load_json(path: Path, *, required: bool = True) -> Any:
    if not path.is_file():
        if required:
            raise FileNotFoundError(path)
        return None
    with path.open("r", encoding="utf-8") as stream:
        return json.load(stream)


def _package_pointer(filename: str, pointer: str) -> str:
    if pointer == "#":
        return f"data/{filename}#"
    if pointer.startswith("#"):
        return f"data/{filename}{pointer}"
    return f"data/{filename}#/{pointer.lstrip('/')}"


def _pointer_get(document: Any, pointer: str) -> Any:
    if not pointer or pointer == "#":
        return document
    if not pointer.startswith("#/"):
        raise ValueError(f"Expected a JSON pointer fragment, got {pointer!r}")
    current = document
    for encoded in pointer[2:].split("/"):
        key = encoded.replace("~1", "/").replace("~0", "~")
        if isinstance(current, list):
            current = current[int(key)]
        elif isinstance(current, dict):
            current = current[key]
        else:
            raise KeyError(pointer)
    return current


def _index_by(items: list[dict[str, Any]], key: str, value: Any) -> list[tuple[int, dict[str, Any]]]:
    return [(index, item) for index, item in enumerate(items) if item.get(key) == value]


def _primary_pair_getter_rule(evidence: Any) -> tuple[int, dict[str, Any]] | None:
    """Return the one package-local rule that is safe to attach as evidence only."""
    if not isinstance(evidence, dict) or evidence.get("schema") != "aio.native_primary_consumer_evidence.v1":
        return None
    rules = evidence.get("rules")
    if not isinstance(rules, list):
        return None
    matches = [
        (index, rule) for index, rule in enumerate(rules)
        if isinstance(rule, dict) and rule.get("rule_id") == "primary_pair_getter"
    ]
    if len(matches) != 1:
        return None
    index, rule = matches[0]
    if (
        rule.get("source_title") != "CMBS"
        or rule.get("target_title") != "CMSF2"
        or not isinstance(rule.get("source"), dict)
        or not rule["source"]
        or not isinstance(rule.get("target"), dict)
        or not rule["target"]
        or rule.get("receiver_resolution") != "conditional_unresolved"
        or rule.get("identity_mapping_status") != "unmapped"
        or rule.get("runtime_ready") is not False
    ):
        return None
    return index, rule


def _id_node(title: str, domain: str, identity: Any, stage: str = "source") -> str:
    safe_title = title.lower()
    return f"personnel:{safe_title}:{domain}:{identity}:{stage}"


def _graph_node_id(nodes: dict[str, dict[str, Any]], kind: str, identity: Any) -> str | None:
    expected_id = f"unit:cmbs:{kind}:{identity}"
    return expected_id if expected_id in nodes else None


def _reverse_formation_closure(
    graph_nodes: dict[str, dict[str, Any]],
    edges: list[dict[str, Any]],
    seed_formation_ids: set[int],
) -> dict[str, Any]:
    """Reverse-walk only known formation/pool reachability edge types."""
    incoming: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for edge in edges:
        incoming[edge.get("target", "")].append(edge)

    direct_nodes = {f"formation:cmbs:{identity}" for identity in seed_formation_ids}
    seen = set(direct_nodes)
    queue = deque(direct_nodes)
    pool_nodes: set[str] = set()
    pool_candidate_edges_to_direct_leaf: list[dict[str, Any]] = []

    # Pool candidates that directly yield a squad/team are separate starts from
    # nested type-2 formations. Keep this separate so direct formation ownership
    # is never overstated.
    leaf_nodes = {"unit:cmbs:5:29", "unit:cmbs:6:285", "unit:cmbs:6:286"}
    for edge in edges:
        if edge.get("type") == "offers_source_unit_candidate" and edge.get("target") in leaf_nodes:
            pool_candidate_edges_to_direct_leaf.append(edge)
            source = edge.get("source", "")
            if source.startswith("unit:cmbs:3:"):
                pool_nodes.add(source)
                if source not in seen:
                    seen.add(source)
                    queue.append(source)

    while queue:
        current = queue.popleft()
        if current.startswith("formation:cmbs:"):
            allowed = {"contains_sub_formation", "offers_source_formation_candidate"}
        elif current.startswith("unit:cmbs:3:"):
            allowed = {"contains_unit", "offers_source_unit_candidate"}
        else:
            continue
        for edge in incoming.get(current, []):
            if edge.get("type") not in allowed:
                continue
            parent = edge.get("source", "")
            if parent.startswith("unit:cmbs:3:"):
                pool_nodes.add(parent)
            if parent.startswith("formation:cmbs:") or parent.startswith("unit:cmbs:3:"):
                if parent not in seen:
                    seen.add(parent)
                    queue.append(parent)

    direct_ids = sorted(seed_formation_ids)
    direct_type2_seen = set(direct_nodes)
    type2_queue = deque(direct_nodes)
    while type2_queue:
        current = type2_queue.popleft()
        for edge in incoming.get(current, []):
            if edge.get("type") != "contains_sub_formation":
                continue
            parent = edge.get("source", "")
            if parent.startswith("formation:cmbs:") and parent not in direct_type2_seen:
                direct_type2_seen.add(parent)
                type2_queue.append(parent)

    all_formations = sorted(
        int(node_id.rsplit(":", 1)[1])
        for node_id in seen
        if node_id.startswith("formation:cmbs:")
    )
    type2_formations = sorted(
        int(node_id.rsplit(":", 1)[1])
        for node_id in direct_type2_seen
        if node_id.startswith("formation:cmbs:")
    )
    pool_mediated = sorted(set(all_formations) - set(type2_formations))
    return {
        "direct_owning_formation_ids": direct_ids,
        "type2_reverse_reachable_formation_ids": type2_formations,
        "pool_mediated_additional_formation_ids": pool_mediated,
        "all_graph_reachable_formation_ids": all_formations,
        "reverse_reachable_type3_pool_nodes": sorted(pool_nodes),
        "direct_pool_candidate_edges_to_squad_or_team": pool_candidate_edges_to_direct_leaf,
        "scope": "Only reverse paths represented by the supplied dependency graph are included.",
    }


def build_personnel_dependency_slice(
    root: Path,
    pack_dir: Path,
    source_graph: dict[str, Any],
    template_id: int = DEFAULT_TEMPLATE_ID,
) -> dict[str, Any]:
    """Return a delta graph/report for personnel reachable from a real package leaf.

    ``root`` is the AIO repository root. ``pack_dir`` is the just-built package
    directory. The source graph is read-only; no DB cache is written.
    """
    if template_id != DEFAULT_TEMPLATE_ID:
        raise ValueError("This bounded slice currently contains complete joins only for template 259")
    root = Path(root)
    pack_dir = Path(pack_dir)
    if not isinstance(source_graph, dict) or not isinstance(source_graph.get("nodes"), list) or not isinstance(source_graph.get("edges"), list):
        raise TypeError("source_graph must be the serialized dependency graph dict")
    if template_id != DEFAULT_TEMPLATE_ID:
        return _not_generated_delta(template_id, "This bounded dependency slice is currently implemented only for source SoldierTemplate 259.")

    # Core files are required for an actual chain; optional materializer outputs
    # are loaded below with required=False and become explicit unresolved items.
    data_dir = pack_dir / "data"
    manifest = _load_json(pack_dir / "manifest.json")
    source_context = _load_json(data_dir / "personnel_source_context.json", required=False) or {}
    if source_context.get("source_template_id") != template_id:
        return _not_generated_delta(template_id, "No explicit offline source-template context for SoldierTemplate 259 was supplied in this package.")
    formations = _load_json(data_dir / "formations.json")
    infantry = _load_json(data_dir / "infantry_source.json")
    personnel = _load_json(data_dir / "personnel_equipment_projection.json")
    profile_projection = _load_json(data_dir / "personnel_profile_projection.json", required=False) or {}
    template_projection = _load_json(data_dir / "personnel_template259_projection.json", required=False) or {}
    d40_projection = _load_json(data_dir / "personnel_template259_d40_projection.json", required=False) or {}
    appearance_projection = _load_json(data_dir / "personnel_appearance_projection.json", required=False) or {}
    slot_projection = _load_json(data_dir / "personnel_equipment_slots_projection.json", required=False) or {}
    # The authoritative private appearance rows: the producer the loader
    # validates, carrying the primary-kind0 condition crosswalk and every
    # condition write the producer performed. Absent in packs that did not
    # select --personnel-appearance-private-rows; the condition identity below
    # then keeps its existing unmapped result instead of guessing.
    appearance_private_rows = _load_json(
        data_dir / "personnel_appearance_private_rows.json", required=False) or {}
    static_projection = _load_json(data_dir / "personnel_static_equipment_projection.json", required=False) or {}
    descriptor_bindings = _load_json(data_dir / "native_personnel_static_descriptor_bindings.json", required=False) or {}
    equipment_bindings = _load_json(data_dir / "native_equipment_bindings.json", required=False) or {}
    primary_ammo_bindings = _load_json(data_dir / "native_primary_initializer_ammo_bindings.json", required=False) or {}
    role_bindings = _load_json(data_dir / "native_personnel_role_bindings.json", required=False) or {}
    body_name_projection = _load_json(data_dir / "personnel_body_name_projection.json", required=False) or {}
    static_descriptor3 = _load_json(data_dir / "personnel_static_descriptor3_projection.json", required=False) or {}
    primary_consumer_evidence = _load_json(data_dir / "native_primary_consumer_evidence.json", required=False) or {}
    primary_pair_getter = _primary_pair_getter_rule(primary_consumer_evidence)
    primary_resource_fields = _load_json(data_dir / "native_primary_resource_field_bindings.json", required=False) or {}
    primary_scalar_fields = _load_json(data_dir / "native_primary_scalar_field_bindings.json", required=False) or {}
    primary_selector_fields = _load_json(data_dir / "native_primary_selector_field_bindings.json", required=False) or {}
    primary_class_codes = _load_json(data_dir / "native_primary_class_code_field_bindings.json", required=False) or {}
    primary_flags = _load_json(data_dir / "native_primary_flag_field_bindings.json", required=False) or {}
    primary_identity_dependencies = _load_json(data_dir / "native_primary_identity_dependencies.json", required=False) or {}
    primary_model_dependencies = _load_json(data_dir / "native_primary_model_dependencies.json", required=False) or {}
    primary_model_assets = _load_json(data_dir / "native_primary_model_asset_candidates.json", required=False) or {}
    primary_model_materials = _load_json(data_dir / "native_primary_model_material_dependencies.json", required=False) or {}
    primary_key_codec = _load_json(data_dir / "native_primary_key_codec.json", required=False) or {}
    primary_sparse_records = _load_json(data_dir / "native_primary_sparse_record_plans.json", required=False) or {}
    weapon_factory_dispatch = _load_json(data_dir / "native_weapon_factory_dispatch.json", required=False) or {}
    primary_ballistic_slots = _load_json(data_dir / "native_primary_ammo_slot_bindings.json", required=False) or {}

    source_title = infantry.get("source_title", "CMBS")
    memory = infantry.get("memory_layout", {})
    squad = memory.get("squads", {}).get("referenced_records", {}).get("29")
    teams_by_id = memory.get("teams", {}).get("referenced_records", {})
    template_slice = memory.get("soldier_template_consumer_slices", {}).get("referenced_slices", {}).get("259")
    if not squad or not template_slice or not all(str(team_id) in teams_by_id for team_id in (285, 286)):
        raise ValueError("Package infantry source catalog lacks the verified squad29/team285,286/template259 chain")
    equipment_rows = [
        (index, row) for index, row in enumerate(personnel.get("rows", []))
        if row.get("source_template_id") == template_id
    ]
    if len(equipment_rows) != 1:
        raise ValueError(f"Expected one package personnel row for template {template_id}; found {len(equipment_rows)}")
    equipment_row_index, equipment_row = equipment_rows[0]
    source_profile_index = equipment_row.get("source_profile_definition_index")
    source_d38_id = equipment_row.get("source_d38_id")
    source_d40_id = equipment_row.get("source_d40_id")
    if source_d38_id != template_slice.get("weapon_definition_38_id") or source_d40_id != template_slice.get("weapon_definition_40_id"):
        raise ValueError("Package personnel row and source SoldierTemplate consumer window disagree")
    context_selection = source_context.get("selection", {})
    context_result = context_selection.get("selected_source_appearance_result_id")
    if context_selection.get("selected_source_profile_definition_index") != source_profile_index:
        return _not_generated_delta(template_id, "Explicit source context profile does not match the package SoldierTemplate projection.")
    if source_context.get("dependencies", {}).get("source_appearance_result_id") != context_result:
        return _not_generated_delta(template_id, "Explicit source context appearance result does not match its dependency selection.")

    graph_nodes = {node.get("id"): node for node in source_graph["nodes"] if isinstance(node, dict) and node.get("id")}
    graph_edges = source_graph["edges"]
    formation_refs = infantry.get("formation_references", [])
    direct_refs = [
        (index, ref) for index, ref in enumerate(formation_refs)
        if ref.get("type_tag") == 5 and ref.get("target_id") == 29
    ]
    direct_formation_ids = {int(ref["source_formation_id"]) for _, ref in direct_refs}
    if len(direct_formation_ids) != 6:
        # Do not hardcode six as a general rule; report the current package scope.
        pass
    root_scope = _reverse_formation_closure(graph_nodes, graph_edges, direct_formation_ids)

    package_formation_by_source_token = {
        row.get("source_token"): (index, row)
        for index, row in enumerate(formations)
        if isinstance(row, dict) and row.get("source_token") is not None
    }
    formation_package_links: list[dict[str, Any]] = []
    graph_root_edges = []
    for catalog_index, ref in direct_refs:
        source_formation_id = int(ref["source_formation_id"])
        source_token = ref.get("source_token")
        package_match = package_formation_by_source_token.get(source_token)
        if package_match is None:
            formation_package_links.append({
                "source_formation_id": source_formation_id,
                "source_token": source_token,
                "status": "PACKAGE_FORMATION_ROW_NOT_FOUND",
                "source_ref": _package_pointer("infantry_source.json", f"#/formation_references/{catalog_index}"),
            })
            continue
        package_index, package_row = package_match
        subunit_matches = [
            (index, item) for index, item in enumerate(package_row.get("sub_units", []))
            if item.get("type_tag") == 5 and item.get("source_target_id") == 29
        ]
        source_graph_formation_id = f"formation:cmbs:{source_formation_id}"
        graph_target_id = "unit:cmbs:5:29"
        graph_matches = [
            edge for edge in graph_edges
            if edge.get("source") == source_graph_formation_id
            and edge.get("target") == graph_target_id
            and edge.get("type") == "contains_unit"
        ]
        if graph_matches:
            graph_root_edges.extend(graph_matches)
        formation_package_links.append({
            "source_formation_id": source_formation_id,
            "source_token": source_token,
            "source_slot_index": ref.get("slot_index"),
            "count": ref.get("count"),
            "source_ref": _package_pointer("infantry_source.json", f"#/formation_references/{catalog_index}"),
            "package_formation_ref": _package_pointer("formations.json", f"#/{package_index}"),
            "package_subunit_refs": [
                _package_pointer("formations.json", f"#/{package_index}/sub_units/{subunit_index}")
                for subunit_index, _ in subunit_matches
            ],
            "package_subunit_match_count": len(subunit_matches),
            "source_graph_root_edge_count": len(graph_matches),
        })

    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    node_updates: list[dict[str, Any]] = []
    unresolved: list[dict[str, Any]] = []
    scoped_mappings: list[dict[str, Any]] = []
    shared_dependencies: list[dict[str, Any]] = []
    package_refs: set[str] = set()

    def add_node(
        node_id: str,
        node_type: str,
        name: str,
        status: str,
        data: dict[str, Any] | None = None,
    ) -> None:
        node = {"id": node_id, "type": node_type, "name": name, "status": status, "data": data or {}}
        previous = nodes.get(node_id)
        if previous is not None and (previous["type"] != node_type or previous["name"] != name):
            raise ValueError(f"Dependency slice has conflicting node identity {node_id}")
        if previous is None:
            nodes[node_id] = node
        else:
            previous["data"].update(node["data"])

    def add_edge(source: str, target: str, edge_type: str, slot_index: int | None = None, count: int = 1, **details: Any) -> None:
        edges.append({"source": source, "target": target, "type": edge_type, "slot_index": slot_index, "count": count, "details": details})

    def add_unresolved(key: str, domain: str, identity: Any, context: str, reason: str, refs: list[str] | None = None) -> None:
        unresolved.append({
            "dependency_id": key,
            "source_title": source_title,
            "identity_domain": domain,
            "source_id": identity,
            "context": context,
            "status": "SOURCE_CAPTURED_NOT_MAPPED",
            "reason": reason,
            "package_refs": refs or [],
            "affected_direct_formation_ids": root_scope["direct_owning_formation_ids"],
            "affected_graph_reachable_formation_ids": root_scope["all_graph_reachable_formation_ids"],
        })
        for ref in refs or []:
            package_refs.add(ref)

    squad_node = _id_node(source_title, "squad", 29)
    add_node(squad_node, "source_squad_record", "CMBS squad 29", "SOURCE_CAPTURED_NOT_MAPPED", {
        "identity_domain": "CMBS type_tag_5 squad index",
        "source_id": 29,
        "package_ref": _package_pointer("infantry_source.json", "#/memory_layout/squads/referenced_records/29"),
        "team_slots": squad.get("team_refs", []),
        "native_leaf_catalog_ref": "unit:cmbs:5:29",
    })
    package_refs.add(_package_pointer("infantry_source.json", "#/memory_layout/squads/referenced_records/29"))
    squad_leaf_node = _graph_node_id(graph_nodes, 5, 29)
    if squad_leaf_node:
        node_updates.append({"id": squad_leaf_node, "data": {
            "personnel_dependency_slice": {
                "source_record_ref": _package_pointer("infantry_source.json", "#/memory_layout/squads/referenced_records/29"),
                "personnel_slice_node_id": squad_node,
                "personnel_slice_report": "reports/personnel_dependency_slice.json",
            }
        }})
        add_edge(squad_leaf_node, squad_node, "expands_source_record", details_scope="source squad 29")

    team_nodes: dict[int, str] = {}
    for squad_slot, team_ref in enumerate(squad.get("team_refs", [])):
        team_id = int(team_ref["team_id"])
        team_record = teams_by_id.get(str(team_id))
        if team_record is None:
            add_unresolved(f"team:{team_id}", "CMBS type_tag_6 team index", team_id, "squad29 member", "Referenced team row is not present in the package source catalog")
            continue
        team_node = _id_node(source_title, "team", team_id)
        team_nodes[team_id] = team_node
        team_member_refs = [
            (index, row) for index, row in enumerate(personnel.get("source_member_initializations", []))
            if row.get("source_leaf_type_tag") == 6 and row.get("source_target_id") == team_id
        ]
        team_member_ref = (
            _package_pointer("personnel_equipment_projection.json", f"#/source_member_initializations/{team_member_refs[0][0]}")
            if team_member_refs else None
        )
        add_node(team_node, "source_team_record", f"CMBS team {team_id}", "SOURCE_CAPTURED_NOT_MAPPED", {
            "identity_domain": "CMBS type_tag_6 team index",
            "source_id": team_id,
            "package_ref": _package_pointer("infantry_source.json", f"#/memory_layout/teams/referenced_records/{team_id}"),
            "source_member_initialization_ref": team_member_ref,
        })
        package_refs.add(_package_pointer("infantry_source.json", f"#/memory_layout/teams/referenced_records/{team_id}"))
        if team_member_ref:
            package_refs.add(team_member_ref)
        add_edge(squad_node, team_node, "contains_team", slot_index=int(team_ref.get("slot_index", squad_slot)), count=1,
                 squad_team_slot_index=team_ref.get("slot_index"), source_leaf_type_tag=5)
        existing_team_leaf = _graph_node_id(graph_nodes, 6, team_id)
        if existing_team_leaf:
            node_updates.append({"id": existing_team_leaf, "data": {
                "personnel_dependency_slice": {
                    "source_record_ref": _package_pointer("infantry_source.json", f"#/memory_layout/teams/referenced_records/{team_id}"),
                    "personnel_slice_node_id": team_node,
                    "personnel_slice_report": "reports/personnel_dependency_slice.json",
                }
            }})
            add_edge(existing_team_leaf, team_node, "expands_source_record", details_scope="source team record")

        for member in team_record.get("soldier_templates", []):
            source_soldier_id = int(member.get("soldier_template_id", -1))
            if source_soldier_id != template_id:
                continue
            template_node = _id_node(source_title, "soldier_template", template_id)
            source_member_init = next((
                (index, row) for index, row in enumerate(personnel.get("source_member_initializations", []))
                if row.get("source_leaf_type_tag") == 6 and row.get("source_target_id") == team_id
            ), None)
            member_ref = None
            if source_member_init:
                member_ref = _package_pointer(
                    "personnel_equipment_projection.json",
                    f"#/source_member_initializations/{source_member_init[0]}/resolved_team_memberships/0/members/{member.get('slot_index', 0)}",
                )
            add_node(template_node, "source_soldier_template", f"CMBS SoldierTemplate {template_id}", "SOURCE_CAPTURED_NOT_MAPPED", {
                "identity_domain": "CMBS SoldierTemplate index",
                "source_id": template_id,
                "package_ref": _package_pointer("infantry_source.json", "#/memory_layout/soldier_template_consumer_slices/referenced_slices/259"),
                "member_initialization_ref": member_ref,
                "member_record_slot_index": member.get("slot_index"),
                "native_member_ordinal": member.get("native_member_ordinal"),
                "member_second_dword_raw": member.get("member_second_dword_raw"),
                "member_second_dword_semantics": "UNKNOWN; preserved as a constructor parameter, not treated as member count",
                "native_constructor_offsets": {"template_id_to_soldier_plus_0x358": 856, "second_dword_to_soldier_plus_0x344": 836, "ordinal_to_soldier_plus_0x2c4": 708},
            })
            package_refs.add(_package_pointer("infantry_source.json", "#/memory_layout/soldier_template_consumer_slices/referenced_slices/259"))
            if member_ref:
                package_refs.add(member_ref)
            add_edge(team_node, template_node, "constructs_soldier_template", slot_index=int(member.get("slot_index", 0)), count=1,
                     native_member_ordinal=member.get("native_member_ordinal"),
                     member_second_dword_raw=member.get("member_second_dword_raw"),
                     member_second_dword_semantics="UNKNOWN; constructor parameter, not a count")
            existing_shared = next((item for item in shared_dependencies if item["dependency_id"] == template_node), None)
            if existing_shared is None:
                existing_shared = {
                    "dependency_id": template_node,
                    "identity_domain": "CMBS SoldierTemplate index",
                    "source_id": template_id,
                    "shared_by": [],
                    "package_ref": _package_pointer("infantry_source.json", "#/memory_layout/soldier_template_consumer_slices/referenced_slices/259"),
                }
                shared_dependencies.append(existing_shared)
            existing_shared["shared_by"].append(f"CMBS team {team_id} member slot {member.get('slot_index')}")

    # Connect the six actual formation owners from both the source catalog and
    # the just-built package. Count is the formation slot count, not Soldier count.
    direct_formations_node = _id_node(source_title, "direct_formation_owners", 29, "context")
    add_node(direct_formations_node, "personnel_leaf_owners", "Formations containing squad 29", "SOURCE_REFERENCE_ONLY", {
        "direct_owning_formation_ids": root_scope["direct_owning_formation_ids"],
        "type2_reverse_reachable_formation_ids": root_scope["type2_reverse_reachable_formation_ids"],
        "pool_mediated_additional_formation_ids": root_scope["pool_mediated_additional_formation_ids"],
        "all_graph_reachable_formation_ids": root_scope["all_graph_reachable_formation_ids"],
        "direct_formation_package_links": formation_package_links,
        "pool_candidate_edges_to_squad_or_team_count": len(root_scope["direct_pool_candidate_edges_to_squad_or_team"]),
    })
    for link in formation_package_links:
        package_refs.add(link["source_ref"])
        if link.get("package_formation_ref"):
            package_refs.add(link["package_formation_ref"])
        package_refs.update(link.get("package_subunit_refs", []))
        if link.get("package_subunit_match_count") != 1 or link.get("source_graph_root_edge_count") != 1:
            add_unresolved(
                f"formation-squad29:{link['source_formation_id']}",
                "CMBS formation_id -> type_tag_5 squad index",
                29,
                f"formation {link['source_formation_id']}",
                "Source catalog, package subunit and/or dependency-graph edge did not form a unique exact join",
                [link["source_ref"], *link.get("package_subunit_refs", [])],
            )
        else:
            add_edge(
                f"formation:cmbs:{link['source_formation_id']}",
                squad_node,
                "contains_source_squad_record",
                slot_index=link.get("source_slot_index"),
                count=int(link.get("count") or 1),
                source_catalog_ref=link["source_ref"],
                package_formation_ref=link.get("package_formation_ref"),
                package_subunit_refs=link.get("package_subunit_refs", []),
            )
    add_edge(direct_formations_node, squad_node, "owned_by_direct_formation_set", count=len(direct_refs),
             direct_owner_count=len(direct_formation_ids), graph_reachable_formation_candidate_count=len(root_scope["all_graph_reachable_formation_ids"]))

    source_row_ref = _package_pointer("personnel_equipment_projection.json", f"#/rows/{equipment_row_index}")
    source_template_ref = _package_pointer("infantry_source.json", "#/memory_layout/soldier_template_consumer_slices/referenced_slices/259")
    source_profile_node = _id_node(source_title, "profile_definition", source_profile_index)
    profile_rows = profile_projection.get("profiles", [])
    profile_matches = [(index, row) for index, row in enumerate(profile_rows) if row.get("source_profile_definition_index") == source_profile_index]
    profile_ref = _package_pointer("personnel_profile_projection.json", f"#/profiles/{profile_matches[0][0]}") if len(profile_matches) == 1 else None
    add_node(source_profile_node, "source_personnel_profile", f"CMBS profile definition {source_profile_index}", "SOURCE_CAPTURED_NOT_MAPPED", {
        "identity_domain": "CMBS profile_definition_index",
        "source_id": source_profile_index,
        "package_ref": profile_ref,
        "target_profile_id": None,
        "runtime_ready": False,
    })
    if profile_ref:
        package_refs.add(profile_ref)
    if source_context.get("selection", {}).get("target_profile_id") is None:
        add_unresolved("target-profile-template259", "CMSF2 personnel profile ID", source_profile_index,
                       "template259 selected profile definition", "The package identifies source profile 1 but assigns no CMSF2 profile ID.", [profile_ref] if profile_ref else [source_row_ref])
    add_edge(_id_node(source_title, "soldier_template", template_id), source_profile_node, "uses_profile_definition",
             source_template_id=template_id, source_profile_definition_index=source_profile_index, source_row_ref=source_row_ref)
    package_refs.update([source_row_ref, source_template_ref])

    context_node = _id_node(source_title, "explicit_profile_appearance_context", template_id, "offline")
    selected_result = source_context.get("selection", {}).get("selected_source_appearance_result_id")
    add_node(context_node, "offline_personnel_context", "Explicit offline context for template 259", "SOURCE_REFERENCE_ONLY", {
        "package_ref": _package_pointer("personnel_source_context.json", "#"),
        "source_template_id": template_id,
        "source_profile_definition_index": source_profile_index,
        "selected_source_appearance_result_id": selected_result,
        "selection_path": source_context.get("selection", {}).get("selection_path"),
        "input_scope": source_context.get("input_scope"),
        "runtime_ready": False,
    })
    package_refs.add(_package_pointer("personnel_source_context.json", "#"))
    add_edge(source_profile_node, context_node, "selected_in_explicit_offline_context", count=1,
             selected_appearance_result_id=selected_result, target_profile_id=source_context.get("selection", {}).get("target_profile_id"))

    # Profile/appearance row is still source-only; keep index and context distinct.
    appearance_node = _id_node(source_title, "appearance_result", selected_result)
    appearance_ref = _package_pointer("personnel_appearance_projection.json", "#") if appearance_projection else None
    add_node(appearance_node, "source_appearance_result", f"CMBS appearance result {selected_result}", "SOURCE_CAPTURED_NOT_MAPPED", {
        "identity_domain": "CMBS FF0 appearance result ID",
        "source_id": selected_result,
        "package_ref": appearance_ref,
        "target_appearance_row_index": appearance_projection.get("target_appearance_row_index"),
        "target_persistent_key": appearance_projection.get("target_persistent_key"),
        "runtime_ready": False,
    })
    if appearance_ref:
        package_refs.add(appearance_ref)
    add_edge(context_node, appearance_node, "selects_source_appearance_result", count=1, source_row_ref=source_row_ref)
    if appearance_projection and appearance_projection.get("target_appearance_row_index") is None:
        add_unresolved("target-appearance-result2", "CMSF2 appearance row index", selected_result,
                       "template259 selected source appearance result 2", "The source appearance prefix and resource projections have no allocated CMSF2 appearance row/key.", [appearance_ref] if appearance_ref else [])

    # Role reuse is scoped to this template context; no profile/appearance row is implied.
    role_index = equipment_row.get("source_role_index")
    role_map = role_bindings.get("role_map", {})
    mapped_role = role_map.get(str(role_index)) if role_index is not None else None
    role_node = _id_node(source_title, "role_index", role_index, "template259")
    add_node(role_node, "scoped_native_role_reuse", f"Personnel role {role_index} reuse request", "RESOLVED" if mapped_role is not None else "SOURCE_CAPTURED_NOT_MAPPED", {
        "source_identity_domain": "CMBS role index",
        "source_id": role_index,
        "target_title": "CMSF2",
        "target_identity_domain": "CMSF2 native role index",
        "target_id": mapped_role,
        "scope": "template259 only",
        "binding_ref": equipment_row.get("native_role_reuse_ref"),
        "runtime_ready": False,
    })
    if equipment_row.get("native_role_reuse_ref"):
        package_refs.add(equipment_row["native_role_reuse_ref"])
    add_edge(_id_node(source_title, "soldier_template", template_id), role_node, "uses_scoped_role_mapping", count=1, template_id=template_id)
    scoped_mappings.append({"kind": "personnel_role", "source_id": role_index, "target_id": mapped_role, "scope": {"template_id": template_id}, "status": "validated_native_reuse" if mapped_role is not None else "unmapped"})

    # D38 and D40 are separate index domains. Only this template's zero D38
    # consumer window has an existing host reuse; D40 has bytes but no row/index.
    d38_node = _id_node(source_title, "weapon_definition_38_index", source_d38_id, "template259")
    d38_case = d40_projection.get("d38_zero_case", {})
    target_d38_id = d38_case.get("target_d38_id")
    add_node(d38_node, "scoped_d38_request", f"Template {template_id} D38 request {source_d38_id}", "RESOLVED" if d38_case.get("status") == "TEMPLATE_259_SCOPED_NATIVE_REUSE" else "SOURCE_CAPTURED_NOT_MAPPED", {
        "source_id": source_d38_id,
        "source_identity_domain": "CMBS weapon_definition_38_id",
        "target_id": target_d38_id,
        "target_identity_domain": "CMSF2 weapon_definition_38_id",
        "scope": "template259 zero consumer case only",
        "mapping_kind": d38_case.get("mapping_kind"),
        "evidence_ref": _package_pointer("personnel_template259_d40_projection.json", "#/d38_zero_case") if d40_projection else None,
    })
    add_edge(_id_node(source_title, "soldier_template", template_id), d38_node, "uses_scoped_d38_request", count=1)
    if d40_projection:
        package_refs.add(_package_pointer("personnel_template259_d40_projection.json", "#/d38_zero_case"))
    scoped_mappings.append({"kind": "D38_zero_index_reuse", "source_id": source_d38_id, "target_id": target_d38_id, "scope": {"template_id": template_id, "consumer_window_bytes": d38_case.get("consumer_view", {}).get("length_bytes")}, "status": d38_case.get("status")})

    # The source graph may already carry the typed D38 Grenade/Attachment/
    # Support requests under exactly this node id (the same producer id
    # convention).  Mirror them so the slice shows the real references instead
    # of only the selector fields.  Nothing is invented when the graph has no
    # typed section: the block is a no-op.
    typed_d38_counts = {"grenade": 0, "attachment": 0, "support": 0,
                        "mapped": 0, "unmapped": 0}
    typed_edge_types = {
        "requests_grenade_row": "grenade",
        "requests_attachment_id": "attachment",
        "requests_support_index": "support",
    }
    follow_edge_types = {
        "references_grenade_row", "binds_host_grenade_row",
        "references_attachment_row", "binds_host_attachment_row",
        "binds_host_support_row", "binds_private_support_profile",
        "binds_private_grenade_reference",
    }

    def _copy_graph_node(node_id: str) -> dict[str, Any] | None:
        node = graph_nodes.get(node_id)
        if not isinstance(node, dict):
            return None
        add_node(node_id, node.get("type"), node.get("name"),
                 node.get("status"), dict(node.get("data") or {}))
        return node

    def _copy_graph_edge(edge: dict[str, Any]) -> None:
        details = {
            key: value for key, value in edge.items()
            if key not in ("source", "target", "type", "slot_index", "count")
        }
        add_edge(edge.get("source"), edge.get("target"), edge.get("type"),
                 slot_index=edge.get("slot_index"),
                 count=edge.get("count", 1), **details)

    for graph_edge in graph_edges:
        if graph_edge.get("source") != d38_node:
            continue
        group = typed_edge_types.get(graph_edge.get("type"))
        if group is None:
            continue
        typed_node = _copy_graph_node(graph_edge.get("target"))
        if typed_node is None:
            continue
        typed_d38_counts[group] += 1
        status = typed_node.get("status")
        if status == "TYPED_SOURCE_REQUEST_MAPPED":
            typed_d38_counts["mapped"] += 1
        elif status == "TYPED_SOURCE_REQUEST_UNMAPPED":
            typed_d38_counts["unmapped"] += 1
        _copy_graph_edge(graph_edge)
        for follow in graph_edges:
            if follow.get("source") != graph_edge.get("target"):
                continue
            if follow.get("type") not in follow_edge_types:
                continue
            if _copy_graph_node(follow.get("target")) is None:
                continue
            _copy_graph_edge(follow)
    if any(typed_d38_counts[key] for key in ("grenade", "attachment", "support")):
        report_typed = {
            "source": "personnel_source_graph typed_d38_dependencies",
            "grenade_request_count": typed_d38_counts["grenade"],
            "attachment_request_count": typed_d38_counts["attachment"],
            "support_request_count": typed_d38_counts["support"],
            "mapped_request_count": typed_d38_counts["mapped"],
            "unmapped_request_count": typed_d38_counts["unmapped"],
        }
    else:
        report_typed = {
            "source": "not supplied",
            "grenade_request_count": 0,
            "attachment_request_count": 0,
            "support_request_count": 0,
            "mapped_request_count": 0,
            "unmapped_request_count": 0,
        }

    d40_node = _id_node(source_title, "weapon_definition_40_index", source_d40_id, "template259")
    target_d40_payload = d40_projection.get("target_d40_payload_projection", {})
    add_node(d40_node, "scoped_d40_payload_request", f"Template {template_id} D40 request {source_d40_id}", "SOURCE_CAPTURED_NOT_MAPPED", {
        "source_id": source_d40_id,
        "source_identity_domain": "CMBS weapon_definition_40_id",
        "target_id": target_d40_payload.get("target_d40_index"),
        "target_identity_domain": "CMSF2 D40 row index",
        "payload_bytes": target_d40_payload.get("length_bytes"),
        "payload_conversion_complete": target_d40_payload.get("payload_conversion_complete"),
        "host_row_allocated": d40_projection.get("summary", {}).get("host_d40_row_allocated"),
        "host_template_index_rebound": d40_projection.get("summary", {}).get("host_template_d40_index_rebound"),
        "package_ref": _package_pointer("personnel_template259_d40_projection.json", "#/target_d40_payload_projection") if d40_projection else None,
    })
    add_edge(_id_node(source_title, "soldier_template", template_id), d40_node, "uses_scoped_d40_request", count=1)
    if d40_projection:
        package_refs.add(_package_pointer("personnel_template259_d40_projection.json", "#/target_d40_payload_projection"))
    if target_d40_payload.get("target_d40_index") is None:
        add_unresolved(
            "d40-row-template259", "CMSF2 D40 row index", source_d40_id,
            "template259 D40 payload",
            "The scoped projection does not prove target row/index allocation or "
            "template rebinding",
            ([_package_pointer("personnel_template259_d40_projection.json",
                               "#/target_d40_payload_projection")]
             if d40_projection else []))

    d40_request_fields = [item for item in equipment_row.get("target_consumer_field_writes", []) if item.get("offset_bytes") in (0, 4, 24)]
    ammo_common_matches = [
        (index, item) for index, item in enumerate(equipment_bindings.get("bindings", []))
        if item.get("kind") == "ammo" and item.get("source_id") == 481 and item.get("host_id") == 503
    ]
    ammo_common_binding_ref = (
        _package_pointer("native_equipment_bindings.json", f"#/bindings/{ammo_common_matches[0][0]}")
        if len(ammo_common_matches) == 1 else None
    )
    source_packet_requests = equipment_row.get("source_soldier_ammo_requests", [])
    source_slot0_requests = [item for item in source_packet_requests if item.get("request_slot") == 0]
    source_slot0_request = source_slot0_requests[0] if len(source_slot0_requests) == 1 else None
    source_packet_id = source_slot0_request.get("source_packet_id") if source_slot0_request else None
    source_packet_count = source_slot0_request.get("base_count") if source_slot0_request else None
    source_packet_translation = source_slot0_request.get("typed_binding", {}) if source_slot0_request else {}
    typed_request_ref = (
        source_row_ref + f"/source_soldier_ammo_requests/{source_packet_requests.index(source_slot0_request)}"
        if source_slot0_request else None
    )
    typed_binding_ref = typed_request_ref + "/typed_binding" if typed_request_ref else None
    initializer_binding = (equipment_row.get("source_smallarm_initializer_literal") or {})
    d40_ammo_mapping_valid = (
        source_packet_id == 481
        and source_packet_count == 2
        and source_slot0_request.get("target_packet_id") == 503
        and source_packet_translation.get("source_packet_id") == source_packet_id
        and source_packet_translation.get("target_packet_id") == 503
        and source_packet_translation.get("translation_scope", {}).get("source_template_id") == template_id
        and source_packet_translation.get("translation_scope", {}).get("source_d40_id") == source_d40_id
        and source_packet_translation.get("translation_scope", {}).get("request_slot") == 0
        and source_packet_translation.get("translation_scope", {}).get("base_count") == 2
        and source_packet_translation.get("not_a_global_ammo_id_alias") is True
        and source_packet_translation.get("mapping_kind") == "typed_source_request_translation"
        and source_packet_translation.get("not_the_wave54_smallarm_initializer_mapping") is True
        and source_slot0_request.get("status") == "MAPPED_CONTEXT_ONLY"
        and sum(1 for field in d40_request_fields if field.get("offset_bytes") == 0
                and field.get("source_value") == 481 and field.get("target_value") == 503
                and field.get("request_slot") == 0) == 1
    )
    d40_ammo_target_id = 503 if d40_ammo_mapping_valid else None
    smallarm_reference = equipment_row.get("source_smallarm_reference", {})
    smallarm_mapping_matches = [
        (index, item) for index, item in enumerate(equipment_bindings.get("bindings", []))
        if item.get("kind") == "smallarm" and item.get("source_id") == 6 and item.get("host_id") == 19
    ]
    d40_smallarm_mapping_valid = (
        smallarm_reference.get("source_smallarm_id") == 6
        and smallarm_reference.get("target_native_smallarm_id") == 19
        and smallarm_reference.get("mapping_kind") == "native_host_reuse"
        and smallarm_reference.get("source_status") == "KIND1_EMITTED"
        and smallarm_reference.get("kind1_gate_value") == 1
        and equipment_bindings.get("smallarm_map", {}).get("6") == 19
        and len(smallarm_mapping_matches) == 1
        and smallarm_mapping_matches[0][1].get("mapping_kind") == "native_host_reuse"
    )
    smallarm_common_binding_ref = (
        _package_pointer("native_equipment_bindings.json", f"#/bindings/{smallarm_mapping_matches[0][0]}")
        if len(smallarm_mapping_matches) == 1 else None
    )
    initializer_mapping_valid = (
        d40_smallarm_mapping_valid
        and len(ammo_common_matches) == 1
        and initializer_binding.get("source_ammo_table_id") == 481
        and initializer_binding.get("target_ammo_table_id") == 503
        and initializer_binding.get("target_native_smallarm_id") == 19
        and initializer_binding.get("source_record_offset_bytes") == 84
        and initializer_binding.get("target_record_offset_bytes") == 84
        and ammo_common_matches[0][1].get("mapping_kind") == "native_host_reuse"
        and ammo_common_matches[0][1].get("consumer_scope") == "smallarm initialization Ammo-ID reference only"
    )
    available_native_ammo_target_id = 503 if (d40_ammo_mapping_valid or initializer_mapping_valid) else None
    for field in d40_request_fields:
        offset = int(field["offset_bytes"])
        source_value = field.get("source_value")
        if offset == 0:
            domain, label = "CMBS Packet_SoldierAmmo ID", "D40 typed SoldierAmmo request"
            target_value = d40_ammo_target_id if source_value == source_packet_id == 481 and field.get("request_slot") == 0 else None
            binding_ref = typed_binding_ref if target_value is not None else None
            scoped = {"template_id": template_id, "d40_id": source_d40_id, "request_slot": field.get("request_slot"), "base_count": source_packet_count}
        elif offset == 4:
            domain, label, binding_ref, scoped = "CMBS D40 request count", "D40 request base count", None, {"template_id": template_id, "d40_id": source_d40_id, "request_slot": field.get("request_slot")}
            target_value = source_value if source_value == 2 and field.get("request_slot") == 0 and source_packet_count == 2 else None
        else:
            domain, label, binding_ref, scoped = "CMBS smallarm table index", "D40 kind-1 class request", None, {"template_id": template_id, "d40_id": source_d40_id, "kind": 1}
            target_value = 19 if d40_smallarm_mapping_valid and source_value == 6 else None
        request_node = _id_node(source_title, f"d40_field_{offset:02x}", source_value, f"template{template_id}")
        add_node(request_node, "scoped_personnel_equipment_request", label, "RESOLVED" if target_value is not None else "SOURCE_CAPTURED_NOT_MAPPED", {
            "source_id": source_value,
            "source_identity_domain": field.get("source_identity_domain", domain),
            "target_id": target_value,
            "target_identity_domain": field.get("target_identity_domain") if target_value is not None else None,
            "consumer_offset_bytes": offset,
            "scope": scoped,
            "evidence": field.get("consumer_evidence", []),
            "binding_ref": binding_ref,
        })
        add_edge(d40_node, request_node, "contains_scoped_consumer_field", slot_index=field.get("request_slot"), count=1, offset_bytes=offset, width_bytes=field.get("width_bytes"))
        if binding_ref and offset == 0 and target_value is not None:
            package_refs.add(binding_ref)
        scoped_mappings.append({"kind": label, "source_id": source_value, "target_id": target_value, "scope": scoped, "status": "scoped_projection" if target_value is not None else "unmapped", "target_payload_offset_bytes": offset})

    # The source and host Ammo/smallarm rows have different identity domains.
    # Keep typed D40 request mapping separate from the initializer literal alias.
    ammo_source_node = _id_node(source_title, "packet_soldier_ammo_id", source_packet_id if source_packet_id is not None else "unknown")
    ammo_target_node = _id_node("CMSF2", "ammo_table_index", available_native_ammo_target_id if available_native_ammo_target_id is not None else "unmapped", "native")
    add_node(ammo_source_node, "source_packet_ammo_request", f"CMBS Packet_SoldierAmmo {source_packet_id}", "SOURCE_CAPTURED_NOT_MAPPED", {
        "source_id": source_packet_id,
        "identity_domain": "CMBS Packet_SoldierAmmo ID",
        "scope": {"template_id": template_id, "D40_id": source_d40_id, "request_slot": 0, "base_count": source_packet_count},
        "package_ref": typed_request_ref,
    })
    if available_native_ammo_target_id is not None:
        add_node(ammo_target_node, "native_host_ammo_row", "CMSF2 Ammo row 503", "RESOLVED", {
        "target_id": available_native_ammo_target_id,
        "identity_domain": "CMSF2 Ammo table index",
        "presence_scope": "Shared target row identity; mapping authority remains on each typed consumer request.",
        "host_row_presence_ref": ammo_common_binding_ref,
        })
        if ammo_common_binding_ref:
            package_refs.add(ammo_common_binding_ref)
    ammo_request_node = _id_node(source_title, "typed_d40_packet_request", f"{template_id}:{source_d40_id}:slot0", "personnel_D40")
    # Same identity convention as personnel_source_graph._add_ammo_request: the
    # node type is the identity class and the status carries the mapping result,
    # so the two producers can never declare one request with two types.
    add_node(ammo_request_node, "scoped_packet_ammo_request",
             f"Typed Packet_SoldierAmmo request for template {template_id} "
             f"D40 {source_d40_id} slot 0",
             "TYPED_SOURCE_REQUEST_MAPPED" if d40_ammo_target_id is not None
             else "SOURCE_CAPTURED_NOT_MAPPED", {
        "source_id": source_packet_id,
        "consumer_window": "d40",
        "source_weapon_definition_id": source_d40_id,
        "target_packet_id": d40_ammo_target_id,
        "scope": {"template_id": template_id, "source_d40_id": source_d40_id, "request_slot": 0, "base_count": source_packet_count},
        "mapping_kind": "typed D40 request mapping; independent of the smallarm initializer literal and primary initializer Ammo slots",
        "source_request_ref": typed_request_ref,
        "typed_binding_ref": typed_binding_ref if d40_ammo_target_id is not None else None,
    })
    add_edge(d40_node, ammo_request_node, "has_typed_ammo_request", slot_index=0, count=source_packet_count or 1)
    if source_packet_id is not None:
        add_edge(ammo_request_node, ammo_source_node, "uses_source_ammo_id", count=source_packet_count or 1)
    if d40_ammo_target_id is not None:
        package_refs.add(typed_request_ref)
        package_refs.add(typed_binding_ref)
        add_edge(ammo_request_node, ammo_target_node, "maps_to_native_host_ammo", count=source_packet_count, scope="template259 D40 request slot 0 only")
    else:
        add_unresolved("typed-d40-ammo-request-259", "CMSF2 D40 Packet_SoldierAmmo ID", source_packet_id,
                       "template259 D40 request slot 0", "The source request and its scoped target binding did not pass exact ID/count/context checks.",
                       [source_row_ref + "/source_soldier_ammo_requests/0"] if source_slot0_request else [source_row_ref])
    scoped_mappings.append({"kind": "D40_Packet_SoldierAmmo", "source_id": source_packet_id, "target_id": d40_ammo_target_id, "scope": {"template_id": template_id, "d40_id": source_d40_id, "request_slot": 0, "count": source_packet_count}, "status": "explicit_scoped_mapping" if d40_ammo_target_id is not None else "unmapped"})

    smallarm_source_id = smallarm_reference.get("source_smallarm_id")
    smallarm_target_id = 19 if d40_smallarm_mapping_valid else None
    smallarm_source_node = _id_node(source_title, "smallarm_table_index", smallarm_source_id if smallarm_source_id is not None else "unknown")
    smallarm_target_node = _id_node("CMSF2", "smallarm_table_index", smallarm_target_id if smallarm_target_id is not None else "unmapped", "native")
    add_node(smallarm_source_node, "source_smallarm_row", f"CMBS smallarm index {smallarm_source_id}", "SOURCE_CAPTURED_NOT_MAPPED", {
        "source_id": smallarm_source_id,
        "identity_domain": "CMBS smallarm table index",
        "package_ref": source_row_ref + "/source_smallarm_reference",
    })
    if smallarm_target_id is not None:
        add_node(smallarm_target_node, "native_host_smallarm_row", "CMSF2 smallarm index 19", "RESOLVED", {
        "target_id": smallarm_target_id,
        "identity_domain": "CMSF2 smallarm table index",
        "reuse_scope": "template259 D40 kind-1 class reference only",
        })
    smallarm_request = _id_node(source_title, "smallarm_kind1_request", f"{template_id}:{source_d40_id}:kind1", "personnel_D40")
    add_node(smallarm_request, "scoped_native_smallarm_reuse" if smallarm_target_id is not None else "scoped_smallarm_request", "D40 kind-1 smallarm class request", "RESOLVED" if smallarm_target_id is not None else "SOURCE_CAPTURED_NOT_MAPPED", {
        "source_id": smallarm_source_id,
        "target_id": smallarm_target_id,
        "scope": {"template_id": template_id, "source_d40_id": source_d40_id, "class_gate": "kind-1"},
        "mapping_kind": "native host row reuse",
        "initializer_ammo_literal": {"source_ammo_id": initializer_binding.get("source_ammo_table_id"), "target_ammo_id": initializer_binding.get("target_ammo_table_id") if smallarm_target_id is not None else None, "separate_scope": "inside reused smallarm row 19, not a global Ammo map"},
        "package_ref": source_row_ref + "/source_smallarm_reference",
    })
    package_refs.add(source_row_ref + "/source_smallarm_reference")
    add_edge(d40_node, smallarm_request, "has_kind1_smallarm_reference", slot_index=None, count=1, offset_bytes=24)
    if smallarm_source_id is not None:
        add_edge(smallarm_request, smallarm_source_node, "uses_source_smallarm_id", count=1)
    if smallarm_target_id is not None:
        package_refs.add(smallarm_common_binding_ref)
        add_edge(smallarm_request, smallarm_target_node, "maps_to_native_host_smallarm", count=1, scope="template259 D40 kind1 only")
    else:
        add_unresolved("d40-kind1-smallarm-259", "CMSF2 smallarm table index", smallarm_source_id,
                       "template259 D40 kind-1 request", "The source smallarm row and exact scoped host binding did not pass source row/binding ID checks.", [source_row_ref + "/source_smallarm_reference"])
    scoped_mappings.append({"kind": "D40_kind1_smallarm", "source_id": smallarm_source_id, "target_id": smallarm_target_id, "scope": {"template_id": template_id, "d40_id": source_d40_id}, "status": "explicit_scoped_native_reuse" if smallarm_target_id is not None else "unmapped"})

    # This is a second use of Ammo 481: the initializer literal inside native
    # smallarm row 6/19. It is not the D40 packet request above.
    if initializer_binding.get("source_ammo_table_id") is not None:
        init_request = _id_node(source_title, "smallarm_initializer_ammo_request", "template259:smallarm6:+54", "kind1")
        init_source_id = initializer_binding.get("source_ammo_table_id")
        init_target_id = initializer_binding.get("target_ammo_table_id") if initializer_mapping_valid else None
        add_node(init_request, "scoped_smallarm_initializer_ammo_request", "Native smallarm initializer Ammo literal", "RESOLVED" if init_target_id is not None else "SOURCE_CAPTURED_NOT_MAPPED", {
            "source_id": init_source_id,
            "target_id": init_target_id,
            "source_record_offset_bytes": initializer_binding.get("source_record_offset_bytes"),
            "target_record_offset_bytes": initializer_binding.get("target_record_offset_bytes"),
            "scope": "inside the template259 kind-1 smallarm6 to CMSF2 native smallarm19 reuse only",
            "not_a_mapping_for_D40_request": True,
            "binding_ref": initializer_binding.get("ammo_mapping_ref"),
        })
        add_edge(smallarm_request, init_request, "has_native_initializer_literal", count=1, record_offset=initializer_binding.get("source_record_offset_bytes"))
        init_source_node = _id_node(source_title, "ammo_table_index", init_source_id)
        add_node(init_source_node, "source_ammo_table_row", f"CMBS Ammo table row {init_source_id}", "SOURCE_CAPTURED_NOT_MAPPED", {
            "source_id": init_source_id,
            "identity_domain": "CMBS Ammo table index",
            "use_scope": "smallarm initializer literal only",
        })
        add_edge(init_request, init_source_node, "uses_initializer_ammo_id", count=1)
        if init_target_id is not None:
            add_edge(init_request, ammo_target_node, "maps_initializer_to_native_host_ammo", count=1, scope="smallarm initializer literal only")
            if initializer_binding.get("ammo_mapping_ref"):
                package_refs.add(initializer_binding["ammo_mapping_ref"])
            scoped_mappings.append({"kind": "smallarm_initializer_ammo", "source_id": init_source_id, "target_id": init_target_id,
                                    "scope": {"source_smallarm_id": 6, "target_smallarm_id": 19, "record_offset_bytes": initializer_binding.get("source_record_offset_bytes")},
                                    "status": "scoped_native_reuse"})

    # The independent primary kind-0 condition on static slot 15 is not the
    # smallarm index above. Only initializer Ammo slots 1 and 2 have mappings.
    source_primary_id = None
    condition_identity: dict[str, Any] | None = None
    condition_conflict: str | None = None
    condition_identity_mapped = 0
    condition_runtime_unemitted = 0
    condition_identity_ref: str | None = None
    condition_write_ref: str | None = None
    slot_rows = slot_projection.get("appearance_rows", [])
    appearance_slot_rows = [(index, row) for index, row in enumerate(slot_rows) if row.get("source_appearance_result_id") == selected_result]
    primary_condition_slot = None
    if len(appearance_slot_rows) == 1:
        app_idx, app_row = appearance_slot_rows[0]
        for slot_idx, slot in enumerate(app_row.get("slots", [])):
            conditions = slot.get("weapon_class_conditions", [])
            matching = [condition for condition in conditions if condition.get("source_value") == 6]
            if matching:
                source_primary_id = 6
                primary_condition_slot = (app_idx, slot_idx, slot, matching[0])
                break
    if primary_condition_slot:
        app_idx, slot_idx, slot, condition = primary_condition_slot
        condition_ref = _package_pointer("personnel_equipment_slots_projection.json", f"#/appearance_rows/{app_idx}/slots/{slot_idx}/weapon_class_conditions/{condition.get('index', 0)}")
        # Identity comes only from the authoritative private-row document. The
        # lookup re-checks the appearance result, the slot, the condition
        # position and the source ordinal; a missing document leaves the
        # condition in its existing unmapped state, and a document whose two
        # carriers disagree stays unresolved with the conflict named.
        condition_identity, condition_conflict = appearance_condition_identity(
            appearance_private_rows,
            result_id=selected_result,
            slot_index=slot_idx,
            condition_index=condition.get("index"),
            source_value=condition.get("source_value"))
        condition_identity_status = (
            "IDENTITY_MAPPED_RUNTIME_UNPROVEN" if condition_identity is not None
            else "SOURCE_CAPTURED_NOT_MAPPED")
        condition_identity_ref = None
        condition_write_ref = None
        if condition_identity is not None:
            condition_identity_ref = _package_pointer(
                "personnel_appearance_private_rows.json",
                f"#/primary_condition_crosswalk/entries/{condition_identity['source_value']}")
            condition_write_ref = _package_pointer(
                "personnel_appearance_private_rows.json",
                f"#/rows/{condition_identity['row_index']}/source_slot_bindings/"
                f"{condition_identity['binding_index']}")
            package_refs.add(condition_identity_ref)
            package_refs.add(condition_write_ref)
        primary_node = _id_node(source_title, "primary_kind0_id", source_primary_id)
        primary_node_data = {
            "source_id": source_primary_id,
            "identity_domain": "CMBS primary weapon kind-0 table index",
            "appearance_condition_ref": condition_ref,
            "target_id": None,
            "target_identity_domain": "CMSF2 primary kind-0 table index",
        }
        if condition_identity is not None:
            primary_node_data.update({
                "target_id": condition_identity["target_primary_ordinal"],
                "target_persistent_key": condition_identity["target_persistent_key"],
                "target_gate_byte_at_0x180": condition_identity["target_gate_byte_at_0x180"],
                "identity_resolution": condition_identity["resolution"],
                "identity_evidence_ref": condition_identity_ref,
            })
        if primary_pair_getter is not None:
            rule_index, rule = primary_pair_getter
            consumer_rule_ref = _package_pointer("native_primary_consumer_evidence.json", f"#/rules/{rule_index}")
            rule_node = "consumer_rule:cmbs:primary-kind0:primary_pair_getter"
            primary_node_data["native_consumer_rule_ref"] = consumer_rule_ref
            primary_node_data["native_consumer_rule_id"] = rule["rule_id"]
            add_node(rule_node, "native_record_consumer_rule", "CMBS/CMSF2 primary pair getter evidence", "EVIDENCE_ONLY", {
                "record_type": "primary_kind0",
                "rule_id": rule["rule_id"],
                "source_title": rule["source_title"],
                "target_title": rule["target_title"],
                "evidence_ref": consumer_rule_ref,
                "receiver_resolution": "conditional_unresolved",
                "identity_mapping_status": "unmapped",
                "identity_mapping_authority": False,
                "runtime_ready": False,
            })
            package_refs.add(consumer_rule_ref)
            add_edge(primary_node, rule_node, "has_native_consumer_evidence", count=1,
                     scope="record-type getter/caller evidence; no primary ID mapping")
        add_node(primary_node, "source_primary_kind0_row_request", "CMBS primary kind-0 row 6", condition_identity_status, primary_node_data)
        condition_node = _id_node(source_title, "appearance_condition_primary_kind0", f"result{selected_result}:slot{slot_idx}:index{condition.get('index')}", "context")
        condition_node_data = {
            "source_appearance_result_id": selected_result,
            "source_slot_index": slot_idx,
            "condition_index": condition.get("index"),
            "source_value": condition.get("source_value"),
            "target_value": condition.get("target_value"),
            "identity_domain": "CMBS primary weapon kind-0 index (not smallarm index)",
            "package_ref": condition_ref,
        }
        if condition_identity is not None:
            condition_node_data.update({
                "target_primary_ordinal": condition_identity["target_primary_ordinal"],
                "target_persistent_key": condition_identity["target_persistent_key"],
                "target_gate_byte_at_0x180": condition_identity["target_gate_byte_at_0x180"],
                "target_resolution": condition_identity["resolution"],
                "identity_evidence_ref": condition_identity_ref,
                "slot_write_ref": condition_write_ref,
                "capacity_eligible": condition_identity["capacity_eligible"],
                "emitted": condition_identity["emitted"],
                "emission_status": condition_identity["emission_status"],
                "host_slot_count": APPEARANCE_NATIVE_SLOT_COUNT,
                "runtime_effect": {
                    "emitted_in_slot_condition_projection":
                        "emitted_no_captured_consumer_observed",
                    "capacity_eligible_without_emitted_write":
                        "capacity_eligible_but_not_emitted",
                    "outside_native_slot_geometry":
                        "outside_native_slot_geometry_not_relocated",
                }.get(condition_identity["emission_status"], "not_relocated_not_validated"),
            })
        elif condition_conflict is not None:
            condition_node_data["identity_conflict"] = condition_conflict
        add_node(condition_node, "scoped_appearance_condition_request",
                 f"Appearance result {selected_result} static equipment condition "
                 f"{condition.get('source_value')}", condition_identity_status,
                 condition_node_data)
        package_refs.add(condition_ref)
        add_edge(appearance_node, condition_node, "requires_static_equipment_condition", slot_index=slot_idx, count=1)
        add_edge(condition_node, primary_node, "references_primary_kind0_id", slot_index=condition.get("index"), count=1)

        if primary_resource_fields.get("schema") == "aio.primary-resource-field-bindings.v1":
            for projection_index, projection in enumerate(primary_resource_fields.get("primary_field_projections", [])):
                if projection.get("source_primary_index") != source_primary_id:
                    continue
                projection_ref = _package_pointer("native_primary_resource_field_bindings.json",
                                                  f"#/primary_field_projections/{projection_index}")
                package_refs.add(projection_ref)
                primary_node_data["sparse_resource_field_projection_ref"] = projection_ref
                for field in projection.get("fields", []):
                    if field.get("status") != "scoped_native_resource_reuse":
                        continue
                    source_resource_id, target_resource_id = field["source_value_u32"], field["target_value_u32"]
                    binding_index = next(index for index, binding in enumerate(primary_resource_fields["resource_bindings"])
                                         if binding["source_resource_id"] == source_resource_id
                                         and binding["target_resource_id"] == target_resource_id)
                    binding_ref = _package_pointer("native_primary_resource_field_bindings.json",
                                                   f"#/resource_bindings/{binding_index}")
                    package_refs.add(binding_ref)
                    resource_node = _id_node(source_title, "primary_resource_request",
                                             f"primary{source_primary_id}:offset{field['source_offset_bytes']}", "context")
                    host_resource = _id_node("CMSF2", "native_resource_name_index", target_resource_id, "native")
                    add_node(resource_node, "scoped_primary_resource_request", "Primary getter resource field", "RESOLVED", {
                        "source_primary_id": source_primary_id, "source_resource_id": source_resource_id,
                        "target_resource_id": target_resource_id, "package_ref": binding_ref,
                        "scope": primary_resource_fields["consumer_rule"]["mapping_scope"],
                    })
                    add_node(host_resource, "native_host_resource_name_row", f"CMSF2 resource {target_resource_id}", "RESOLVED", {
                        "target_id": target_resource_id, "identity_domain": "CMSF2 native resource-name table index"})
                    add_edge(primary_node, resource_node, "uses_primary_getter_resource", count=1)
                    add_edge(resource_node, host_resource, "reuses_native_host_resource", count=1)
                    scoped_mappings.append({"kind": "primary_getter_resource", "source_id": source_resource_id,
                                            "target_id": target_resource_id, "status": "scoped_native_reuse",
                                            "scope": {"source_primary_id": source_primary_id,
                                                      "record_offset_bytes": field["source_offset_bytes"]}})

        if primary_scalar_fields.get("schema") == "aio.primary-scalar-field-bindings.v1":
            for projection_index, projection in enumerate(primary_scalar_fields.get("primary_field_projections", [])):
                if projection.get("source_primary_index") != source_primary_id or not projection.get("fields"):
                    continue
                projection_ref = _package_pointer("native_primary_scalar_field_bindings.json",
                                                  f"#/primary_field_projections/{projection_index}")
                package_refs.add(projection_ref)
                primary_node_data["sparse_scalar_field_projection_ref"] = projection_ref
                for rule_index in range(len(primary_scalar_fields.get("rules", []))):
                    rule_ref = _package_pointer("native_primary_scalar_field_bindings.json", f"#/rules/{rule_index}")
                    package_refs.add(rule_ref)
                numeric_refs = [_package_pointer("native_primary_scalar_field_bindings.json",
                                                 f"#/numeric_consumer_rules/{rule_index}")
                                for rule_index in range(len(primary_scalar_fields.get("numeric_consumer_rules", [])))]
                package_refs.update(numeric_refs)
                if numeric_refs:
                    primary_node_data["numeric_scalar_consumer_rule_refs"] = numeric_refs
                primary_node_data["scalar_field_scope"] = "conditional raw field plans; no primary identity mapping"

        if primary_selector_fields.get("schema") == "aio.primary-selector-field-bindings.v1":
            for projection_index, projection in enumerate(primary_selector_fields["primary_field_projections"]):
                if projection["source_primary_index"] != source_primary_id:
                    continue
                projection_ref = _package_pointer("native_primary_selector_field_bindings.json",
                                                  f"#/primary_field_projections/{projection_index}")
                package_refs.add(projection_ref)
                for rule_index in range(len(primary_selector_fields["rules"])):
                    package_refs.add(_package_pointer("native_primary_selector_field_bindings.json", f"#/rules/{rule_index}"))
                primary_node_data["scoped_selector_field_projection_ref"] = projection_ref
                primary_node_data["selector_field_scope"] = "observed +0x160 selectors in slot15 only; general slot60 parameter domain unresolved; separate +0x18 indices reuse equal 32-byte consumer windows only at the six captured source indices"

        if primary_class_codes.get("schema") == "aio.primary-class-code-field-bindings.v1":
            for projection_index, projection in enumerate(primary_class_codes["primary_field_projections"]):
                if projection["source_primary_index"] != source_primary_id:
                    continue
                projection_ref = _package_pointer("native_primary_class_code_field_bindings.json",
                                                  f"#/primary_field_projections/{projection_index}")
                package_refs.add(projection_ref)
                for rule_index in range(len(primary_class_codes["rules"])):
                    package_refs.add(_package_pointer("native_primary_class_code_field_bindings.json", f"#/rules/{rule_index}"))
                primary_node_data["scoped_class_code_projection_ref"] = projection_ref
                primary_node_data["class_code_scope"] = "six stored DWORDs with observed codes 0..3; optional +8 zero/no-op, +1C0 scoped LUT selector, +188 conditional raw-zero and +190 conditional consumer-selector projections; host native gates and coefficients retained; nonzero +188 and arbitrary getter arguments unresolved"

        if primary_flags.get("schema") == "aio.primary-flag-field-bindings.v1":
            for projection_index, projection in enumerate(primary_flags["primary_field_projections"]):
                if projection["source_primary_index"] != source_primary_id:
                    continue
                projection_ref = _package_pointer("native_primary_flag_field_bindings.json",
                                                  f"#/primary_field_projections/{projection_index}")
                package_refs.add(projection_ref)
                for rule_index in range(len(primary_flags["rules"])):
                    package_refs.add(_package_pointer("native_primary_flag_field_bindings.json", f"#/rules/{rule_index}"))
                primary_node_data["scoped_flag_field_projection_ref"] = projection_ref
                primary_node_data["flag_field_scope"] = "observed 0/1 stored flags, paired consumers only; business meaning and all-consumer equivalence unresolved"

        if primary_identity_dependencies.get("schema") == "aio.primary-identity-dependencies.v1":
            identity_ref = _package_pointer("native_primary_identity_dependencies.json", "#")
            package_refs.add(identity_ref)
            primary_node_data["native_identity_dependencies_ref"] = identity_ref
            primary_node_data["primary_identity_scope"] = "unmapped local row ordinal and persistent key; native per-row side-container initialization required"

        if primary_model_dependencies.get("schema") == "aio.primary-model-dependencies.v1":
            for model_index, model in enumerate(primary_model_dependencies["source_and_host"]["source"]["rows"]):
                if model["reader_index"] != source_primary_id:
                    continue
                model_ref = _package_pointer("native_primary_model_dependencies.json",
                                             f"#/source_and_host/source/rows/{model_index}")
                package_refs.add(model_ref)
                primary_node_data["conditional_native_model_names_ref"] = model_ref
                primary_node_data["model_name_scope"] = "mutually exclusive native getter branches; asset existence and instance selection unresolved"

        if primary_model_assets.get("schema") == "aio.cmbs.primary-model-candidates.wave1.v1":
            candidates = []
            for asset_index, asset in enumerate(primary_model_assets["candidate_assets"]):
                if not any(use["source_reader_index"] == source_primary_id for use in asset["usages"]):
                    continue
                asset_ref = _package_pointer("native_primary_model_asset_candidates.json", f"#/candidate_assets/{asset_index}")
                package_refs.add(asset_ref)
                candidates.append(asset_ref)
            if candidates:
                primary_node_data["conditional_source_model_asset_refs"] = candidates
                primary_node_data["source_model_asset_scope"] = "source snapshot or unresolved candidate; no host compatibility or instance selection"

        if primary_model_materials.get("schema") == "aio.cmbs.primary-model-materialization.wave2.v1":
            material_refs = []
            for model_index, model in enumerate(primary_model_materials["models"]):
                if not any(use["source_reader_index"] == source_primary_id for use in model["source_primary_routes"]):
                    continue
                model_ref = _package_pointer("native_primary_model_material_dependencies.json", f"#/models/{model_index}")
                package_refs.add(model_ref)
                material_refs.append(model_ref)
            if material_refs:
                primary_node_data["source_model_material_refs"] = material_refs
                primary_node_data["source_model_material_scope"] = "source and prefixed model snapshots with bitmap candidates; component/tag winner and host compatibility unresolved"

        if primary_key_codec.get("schema") == "aio.primary-key-codec-observations.v1":
            source_keys = primary_key_codec.get("source", {}).get("rows", [])
            host_keys = primary_key_codec.get("target", {}).get("rows", [])
            for row_index, key_row in enumerate(source_keys):
                if key_row.get("native_primary_index") != source_primary_id:
                    continue
                source_key_ref = _package_pointer("native_primary_key_codec.json", f"#/source/rows/{row_index}")
                host_keys_ref = _package_pointer("native_primary_key_codec.json", "#/target/rows")
                package_refs.update((source_key_ref, host_keys_ref))
                numeric_matches = [row["native_primary_index"] for row in host_keys
                                   if row["row_key_u32"] == key_row["decoded_key_u32"]]
                primary_node_data["native_key_codec_ref"] = source_key_ref
                primary_node_data["persistent_key_observation"] = {
                    "source_key_u32": key_row["row_key_u32"], "source_wire_hex": key_row["wire_hex"],
                    "native_host_numeric_match_indices": numeric_matches,
                    "binding_status": "NUMERIC_MATCH_NOT_IDENTITY_MAPPING" if numeric_matches else "SOURCE_KEY_ABSENT_FROM_NATIVE_HOST_READER",
                    "native_host_key_miss_fallback_index": primary_key_codec["target"]["key_miss_fallback_index"],
                    "private_host_key": None,
                }

        if primary_sparse_records.get("schema") == "aio.primary-host-sparse-records.v1":
            for record_index, record in enumerate(primary_sparse_records.get("records", [])):
                if record.get("source_primary_index") != source_primary_id:
                    continue
                record_ref = _package_pointer("native_primary_sparse_record_plans.json", f"#/records/{record_index}")
                package_refs.add(record_ref)
                package_refs.update(fragment["component_ref"] for fragment in record["fragments"])
                primary_node_data["sparse_host_record_plan_ref"] = record_ref
                primary_node_data["planned_host_row_bytes"] = record["planned_byte_count"]
                primary_node_data["unknown_host_row_bytes"] = record["unknown_byte_count"]

        if weapon_factory_dispatch.get("schema") == "aio.weapon-factory-dispatch.v1" and primary_key_codec:
            reader_classes = {}
            for role in ("source", "target"):
                classes = []
                reader = primary_key_codec[role]["reader_entry"]
                for case_index, case in enumerate(weapon_factory_dispatch[role]["cases"]):
                    if any((allocation.get("first_initializer_candidate") or {}).get("instruction") == f"CALL 0x{reader}"
                           for allocation in case["allocation_calls"]):
                        case_ref = _package_pointer("native_weapon_factory_dispatch.json", f"#/{role}/cases/{case_index}")
                        package_refs.add(case_ref)
                        classes.append(case["serialized_class_tag"])
                reader_classes[role] = classes
            primary_node_data["serialized_factory_classes_sharing_native_key_reader"] = reader_classes

        if primary_ballistic_slots.get("schema") == "aio.primary-ammo-slot-bindings.v1":
            for projection_index, projection in enumerate(primary_ballistic_slots.get("primary_field_projections", [])):
                if projection.get("source_primary_index") != source_primary_id:
                    continue
                projection_ref = _package_pointer("native_primary_ammo_slot_bindings.json", f"#/primary_field_projections/{projection_index}")
                package_refs.add(projection_ref)
                primary_node_data["ballistic_cache_slot_projection_ref"] = projection_ref
                primary_node_data["ballistic_cache_slot_status_counts"] = dict(Counter(slot["status"] for slot in projection["slots"]))
                primary_node_data["initializer_native_product_domain"] = "ballistic lookup cache; not live Ammo object construction"
                for slot in projection["slots"]:
                    if "binding_index" in slot:
                        binding_ref = _package_pointer("native_primary_ammo_slot_bindings.json", f"#/ammo_bindings/{slot['binding_index']}")
                        package_refs.add(binding_ref)

        primary_map = primary_ammo_bindings.get("primary_initializer_ammo_reuse_map", {}).get(str(source_primary_id), {})
        primary_bindings = primary_ammo_bindings.get("bindings", [])
        primary_unmapped = primary_ammo_bindings.get("unmapped", [])
        primary_map_ref = _package_pointer("native_primary_initializer_ammo_bindings.json", "#/primary_initializer_ammo_reuse_map/6") if primary_ammo_bindings else None
        if primary_map_ref:
            package_refs.add(primary_map_ref)
        for slot_number in range(3):
            binding = next((item for item in primary_bindings if item.get("source_primary_id") == source_primary_id and item.get("source_slot_index") == slot_number), None)
            unmapped = next((item for item in primary_unmapped if item.get("source_primary_id") == source_primary_id and item.get("source_slot_index") == slot_number), None)
            source_ammo_id = binding.get("source_id") if binding else (unmapped.get("source_id") if unmapped else None)
            if source_ammo_id is None:
                continue
            target_ammo_id = binding.get("target_id") if binding else None
            ammo_node = _id_node(source_title, "primary_initializer_ammo_id", source_ammo_id)
            add_node(ammo_node, "source_primary_initializer_ammo_row", f"CMBS Ammo {source_ammo_id} in primary row {source_primary_id} slot {slot_number}", "SOURCE_CAPTURED_NOT_MAPPED", {
                "source_id": source_ammo_id,
                "identity_domain": "CMBS Ammo table index",
                "primary_id": source_primary_id,
                "slot_index": slot_number,
                "package_ref": _package_pointer("native_primary_initializer_ammo_bindings.json", f"#/bindings/{primary_bindings.index(binding)}") if binding else _package_pointer("native_primary_initializer_ammo_bindings.json", f"#/unmapped/{primary_unmapped.index(unmapped)}"),
            })
            ammo_ref = _package_pointer("native_primary_initializer_ammo_bindings.json", f"#/bindings/{primary_bindings.index(binding)}") if binding else _package_pointer("native_primary_initializer_ammo_bindings.json", f"#/unmapped/{primary_unmapped.index(unmapped)}")
            package_refs.add(ammo_ref)
            request_node = _id_node(source_title, "primary_ammo_reuse_request", f"primary{source_primary_id}:slot{slot_number}", "context")
            add_node(request_node, "scoped_primary_initializer_ammo_request", f"Primary row {source_primary_id} Ammo initializer slot {slot_number}", "RESOLVED" if target_ammo_id is not None else "SOURCE_CAPTURED_NOT_MAPPED", {
                "source_primary_id": source_primary_id,
                "source_slot_index": slot_number,
                "source_ammo_id": source_ammo_id,
                "target_ammo_id": target_ammo_id,
                "identity_domain": "CMBS Ammo -> CMSF2 native Ammo, only this primary initializer slot",
                "mapping_status": binding.get("record_equal_except_ordinal") if binding else unmapped.get("status"),
                "package_ref": ammo_ref,
            })
            add_edge(primary_node, request_node, "initializes_primary_ammo_slot", slot_index=slot_number, count=1)
            add_edge(request_node, ammo_node, "uses_source_ammo_id", count=1)
            if target_ammo_id is not None:
                host_ammo = _id_node("CMSF2", "ammo_table_index", target_ammo_id, "native")
                add_node(host_ammo, "native_host_ammo_row", f"CMSF2 Ammo {target_ammo_id}", "RESOLVED", {"target_id": target_ammo_id, "identity_domain": "CMSF2 Ammo table index"})
                add_edge(request_node, host_ammo, "maps_to_native_host_ammo", slot_index=slot_number, count=1, scope=f"primary row {source_primary_id} slot {slot_number}")
            else:
                add_unresolved(f"primary{source_primary_id}-ammo-slot{slot_number}", "CMBS Ammo table index", source_ammo_id,
                               f"primary kind-0 row {source_primary_id} initializer slot {slot_number}",
                               "No scoped target reuse: source and host descriptor local Name values differ (ABHE vs Abbot).", [ammo_ref])
            scoped_mappings.append({"kind": "primary_initializer_ammo", "source_id": source_ammo_id, "target_id": target_ammo_id,
                                    "scope": {"primary_id": source_primary_id, "slot_index": slot_number},
                                    "status": "scoped_native_reuse" if target_ammo_id is not None else "unmapped"})

    # Static equipment descriptors are shared source dependencies, while their
    # host reuse edges apply only to appearance result 2 and do not bind its row.
    static_rows = static_projection.get("source_appearance_rows", [])
    static_matches = [(index, row) for index, row in enumerate(static_rows) if row.get("source_appearance_result_id") == selected_result]
    descriptor_map = descriptor_bindings.get("source_descriptor_map", {})
    validated_bindings = {item.get("source_descriptor_id"): item for item in descriptor_bindings.get("validated_bindings", [])}
    if len(static_matches) == 1:
        static_row_idx, static_row = static_matches[0]
        for record_idx, record in enumerate(static_row.get("equipment_records", [])):
            source_desc_id = record.get("source_static_equipment_descriptor_id")
            if source_desc_id is None:
                continue
            desc_node = _id_node(source_title, "static_equipment_descriptor_id", source_desc_id)
            record_ref = _package_pointer("personnel_static_equipment_projection.json", f"#/source_appearance_rows/{static_row_idx}/equipment_records/{record_idx}")
            add_node(desc_node, "source_static_equipment_descriptor", f"CMBS static equipment descriptor {source_desc_id}", "SOURCE_CAPTURED_NOT_MAPPED", {
                "source_id": source_desc_id,
                "identity_domain": "CMBS static-equipment descriptor index",
                "source_resource_name": record.get("source_resource_name"),
                "record_ref": record_ref,
            })
            package_refs.add(record_ref)
            add_edge(appearance_node, desc_node, "requires_static_equipment_descriptor", slot_index=record.get("slot_index"), count=1,
                     scope=f"source appearance result {selected_result}")
            binding = validated_bindings.get(source_desc_id)
            target_desc_id = binding.get("host_native_descriptor_id") if binding else descriptor_map.get(str(source_desc_id))
            if target_desc_id is not None:
                host_desc = _id_node("CMSF2", "static_equipment_descriptor_id", target_desc_id, "native")
                add_node(host_desc, "native_host_static_equipment_descriptor", f"CMSF2 static equipment descriptor {target_desc_id}", "RESOLVED", {
                    "target_id": target_desc_id,
                    "identity_domain": "CMSF2 static-equipment descriptor index",
                    "reuse_scope": f"appearance result {selected_result} descriptor payload only",
                })
                add_edge(desc_node, host_desc, "reuses_native_descriptor_payload", slot_index=record.get("slot_index"), count=1,
                         binding_kind="56-byte descriptor payload reuse; appearance/profile semantics not bound")
                scoped_mappings.append({"kind": "static_descriptor_payload", "source_id": source_desc_id, "target_id": target_desc_id,
                                        "scope": {"appearance_result_id": selected_result, "slot_index": record.get("slot_index")}, "status": "validated_native_payload_reuse"})
            else:
                add_unresolved(f"static-descriptor:{source_desc_id}", "CMBS static-equipment descriptor index", source_desc_id,
                               f"appearance result {selected_result} slot {record.get('slot_index')}",
                               "No native descriptor payload reuse is declared; any private append remains unregistered until runtime table rebase.", [record_ref])
    else:
        add_unresolved("static-equipment-result2", "CMBS FF0 appearance result ID", selected_result, "template259 appearance context",
                       "Optional static equipment projection is missing or not uniquely keyed by result 2.")

    # Descriptor 3 has a materialized asset and a planned private row, but no
    # registered target descriptor index yet. Keep it separate from condition 6.
    desc3_asset = static_descriptor3.get("target_asset", {})
    if static_descriptor3:
        descriptor3_node = _id_node(source_title, "static_equipment_descriptor_id", static_descriptor3.get("source_descriptor_id", 3), "result2")
        add_node(descriptor3_node, "source_static_equipment_descriptor", "CMBS descriptor 3 american_ammo-m25", "SOURCE_CAPTURED_NOT_MAPPED", {
            "source_id": static_descriptor3.get("source_descriptor_id", 3),
            "identity_domain": "CMBS static-equipment descriptor index",
            "target_planned_id": static_descriptor3.get("target_descriptor_id"),
            "target_persistent_key_i16": static_descriptor3.get("target_persistent_key_i16"),
            "target_row_registered": static_descriptor3.get("target_row_registered"),
            "asset_ref": desc3_asset.get("current_pack_asset_ref"),
            "asset_materialized_in_current_pack": desc3_asset.get("materialized_in_current_pack"),
            "package_ref": _package_pointer("personnel_static_descriptor3_projection.json", "#"),
        })
        package_refs.add(_package_pointer("personnel_static_descriptor3_projection.json", "#"))
        if desc3_asset.get("current_pack_asset_ref"):
            asset_node = _id_node("CMSF2", "asset_path", desc3_asset["current_pack_asset_ref"], "package")
            add_node(asset_node, "materialized_personnel_model_asset", "Namespaced M25 model asset", "SOURCE_REFERENCE_ONLY", {
                "package_path": desc3_asset["current_pack_asset_ref"],
                "size_bytes": desc3_asset.get("materialized_size_bytes"),
            })
            add_edge(descriptor3_node, asset_node, "requires_materialized_model_asset", count=1, slot_context="appearance result 2 descriptor 3")
        add_unresolved("private-static-descriptor3-registration", "CMSF2 static-equipment descriptor index", static_descriptor3.get("target_descriptor_id"),
                       "appearance result 2 descriptor 3", "The target row is not registered for this package. Runtime registration/rebase code exists, but this source-only package is refused before that path executes.", [_package_pointer("personnel_static_descriptor3_projection.json", "#")])

    if source_primary_id is not None:
        slot_ref = _package_pointer(
            "personnel_equipment_slots_projection.json",
            f"#/appearance_rows/{appearance_slot_rows[0][0]}/slots/{primary_condition_slot[1]}")
        condition_context = (
            f"appearance result {selected_result} slot {primary_condition_slot[1]} "
            f"condition index {primary_condition_slot[3].get('index')}")
        if condition_identity is not None:
            # The identity comes from the authoritative producer, but it is not
            # runtime support: an out-of-range slot has no carrier at all, and an
            # in-range slot has only been emitted (no captured consumer read was
            # observed for a converted soldier). The unresolved entry therefore
            # stays and names the runtime status instead of "no target row".
            refs = [slot_ref, condition_identity_ref, condition_write_ref]
            scoped_mappings.append({
                "kind": "appearance_static_equipment_condition",
                "source_id": source_primary_id,
                "target_id": condition_identity["target_primary_ordinal"],
                "scope": {
                    "source_appearance_result_id": selected_result,
                    "slot_index": primary_condition_slot[1],
                    "condition_index": primary_condition_slot[3].get("index"),
                },
                "status": "identity_mapped_private_row_complete",
                "target_persistent_key": condition_identity["target_persistent_key"],
                "capacity_eligible": condition_identity["capacity_eligible"],
                "emitted": condition_identity["emitted"],
                "emission_status": condition_identity["emission_status"],
                "identity_ref": condition_identity_ref,
                "slot_write_ref": condition_write_ref,
            })
            condition_identity_mapped += 1
            if condition_identity["emitted"]:
                add_unresolved(
                    "appearance-condition-primary6-runtime",
                    "CMBS primary weapon kind-0 index", source_primary_id,
                    condition_context,
                    "The source identity is mapped and the producer emitted the write into "
                    "slot_condition_projection, but no captured consumer read was observed for a "
                    "converted soldier; identity is not runtime support.", refs)
            elif condition_identity["capacity_eligible"]:
                condition_runtime_unemitted += 1
                add_unresolved(
                    "appearance-condition-primary6-runtime",
                    "CMBS primary weapon kind-0 index", source_primary_id,
                    condition_context,
                    "The source identity is mapped and the slot is inside the native "
                    f"{APPEARANCE_NATIVE_SLOT_COUNT}-slot row, but the private rows "
                    "document carries no explicit slot_condition_projection write for this "
                    "condition, so emission stays unknown and nothing is loader-validated or "
                    "relocated here; identity is not runtime support.", refs)
            else:
                condition_runtime_unemitted += 1
                add_unresolved(
                    "appearance-condition-primary6-runtime",
                    "CMBS primary weapon kind-0 index", source_primary_id,
                    condition_context,
                    "The source identity is mapped, but the slot lies outside the native "
                    f"{APPEARANCE_NATIVE_SLOT_COUNT}-slot row geometry "
                    "(36 * 0x68 + 0x150 == 0xFF0 is the full row), so no consumer can read it; "
                    "the defect is slot geometry, not a capacity decision.", refs)
        elif condition_conflict is not None:
            add_unresolved(
                "appearance-condition-primary6", "CMBS primary weapon kind-0 index",
                source_primary_id, condition_context,
                "The private appearance rows describe this condition but their two "
                f"carriers disagree: {condition_conflict}", [slot_ref])
        else:
            add_unresolved(
                "appearance-condition-primary6", "CMBS primary weapon kind-0 index",
                source_primary_id, condition_context,
                "This is a kind-0 primary weapon condition, not the mapped D40 kind-1 "
                "smallarm index 6; no target primary row is bound.", [slot_ref])

    # Materialized body/skin paths are package dependencies, not proof of a
    # target appearance row or runtime model/texture resolver registration.
    dependencies = source_context.get("dependencies", {})
    body_name_ref = dependencies.get("body_name_payload_projection_ref")
    body_node = _id_node(source_title, "body_name_index", body_name_projection.get("source_body_name_index"), "template259")
    add_node(body_node, "source_personnel_body_name", "Template 259 body name", "SOURCE_CAPTURED_NOT_MAPPED", {
        "source_body_name_index": body_name_projection.get("source_body_name_index"),
        "source_stem": body_name_projection.get("source_body_stem"),
        "target_name_index": body_name_projection.get("target_name_index"),
        "target_stem": body_name_projection.get("target_body_stem"),
        "target_row_registered": body_name_projection.get("target_row_registered"),
        "package_ref": body_name_ref,
    })
    if body_name_ref:
        package_refs.add(body_name_ref)
    add_edge(appearance_node, body_node, "uses_body_name_index", count=1, scope="template259 / selected result2")
    for alias_index, alias in enumerate(body_name_projection.get("aliases", [])):
        alias_path = alias.get("target_pack_path") or alias.get("target_relative_path")
        if not alias_path:
            continue
        alias_node = _id_node("CMSF2", "body_mds_asset_path", alias_path, "package")
        add_node(alias_node, "materialized_personnel_body_mds_asset", Path(alias_path).name, "SOURCE_REFERENCE_ONLY", {
            "package_path": alias_path,
            "source_lookup_key": alias.get("source_lookup_key"),
            "target_lookup_key": alias.get("target_lookup_key"),
            "size_bytes": alias.get("size_bytes"),
            "materialized_in_current_pack": alias.get("materialized_in_current_pack"),
            "parse_ref": alias.get("source_parse_ref"),
            "runtime_asset_binding": "not established by filename alias",
        })
        add_edge(body_node, alias_node, "materializes_namespaced_body_model_alias", count=1, alias_index=alias_index)
    if body_name_projection and body_name_projection.get("target_name_index") is None:
        add_unresolved("appearance-body-name-index", "CMSF2 body-name table index", body_name_projection.get("source_body_name_index"),
                       "template259 body model alias", "The package has no target body-name index. The private body-name table/rebase component exists, but this source-only package is refused before that path executes.", [body_name_ref] if body_name_ref else [])

    skin = dependencies.get("skin", {})
    skin_refs = skin.get("materialized_asset_refs", [])
    skin_nodes = []
    for skin_idx, path in enumerate(skin_refs):
        asset_node = _id_node("CMSF2", "asset_path", path, "personnel_skin")
        add_node(asset_node, "personnel_skin_asset", Path(path).name, "SOURCE_REFERENCE_ONLY", {
            "package_path": path,
            "materialized_status": "PACKAGE_REFERENCE_ONLY; verify actual file when builder materializes optional skins",
            "source_context_ref": _package_pointer("personnel_source_context.json", f"#/dependencies/skin/materialized_asset_refs/{skin_idx}"),
        })
        package_refs.add(_package_pointer("personnel_source_context.json", f"#/dependencies/skin/materialized_asset_refs/{skin_idx}"))
        skin_nodes.append(asset_node)
    for asset_node in skin_nodes:
        add_edge(appearance_node, asset_node, "references_skin_asset_candidate", count=1, scope="template259 source-country candidate; winner unresolved")
    if skin.get("host_skin_binding") != "MAPPED":
        add_unresolved("appearance-skin-binding", "CMSF2 skin/model asset lookup key", skin.get("source_country_index"),
                       "template259 body and uniform", "Source skin candidates and materialized aliases do not select a native host bitmap family winner.", [_package_pointer("personnel_source_context.json", "#/dependencies/skin")])

    source_body_ref = dependencies.get("source_body_resource_ref")
    body_asset_path = source_body_ref
    if source_body_ref:
        package_refs.add(source_body_ref)
        asset_node = _id_node("CMBS", "body_mds_resource", source_body_ref, "template259")
        add_node(asset_node, "source_body_mds_asset_reference", "CMBS template259 body MDS asset reference", "SOURCE_REFERENCE_ONLY", {
            "package_ref": source_body_ref,
            "target_host_render_binding": "UNKNOWN",
        })
        add_edge(appearance_node, asset_node, "uses_source_body_model_asset", count=1)
    if source_body_ref:
        add_unresolved("appearance-body-host-binding", "CMSF2 personnel body model alias", source_body_ref,
                       "template259 body model", "The source MDS parse/materialization reference does not prove host skeleton/animation compatibility or a bound host body identity.", [source_body_ref])

    # Runtime status is based on the actual package manifest and middleware
    # limits; optional materialization does not turn absent data into an error.
    runtime_status = manifest.get("runtime_content_status")
    runtime_node = "package:cmbs_to_cmsf2:runtime_personnel_content"
    add_node(runtime_node, "package_runtime_status", "Wave68 package personnel runtime content", "SOURCE_REFERENCE_ONLY", {
        "runtime_content_status": runtime_status,
        "manifest_ref": "manifest.json#/runtime_content_status",
        "source_only_rejected_by_loader": runtime_status == "source_references_only",
        "scope": "This package only; not a claim that no runtime path exists elsewhere.",
    })
    package_refs.add("manifest.json#/runtime_content_status")
    add_edge(runtime_node, _id_node(source_title, "soldier_template", template_id), "package_contains_source_personnel_reference", count=1)
    if runtime_status == "source_references_only":
        add_unresolved("personnel-runtime-load", "middleware package runtime", template_id, "Wave68 package", "The package manifest declares source_references_only and is refused by the current package loader.", ["manifest.json#/runtime_content_status"])

    # The graph captures native construction evidence, but there is no package
    # path that supplies this source member profile to those constructors.
    construction_status = {
        "source_constructor_evidence": "analysis/porting_wave55_native_cmbs.json: FUN_0070BC70 and FUN_006A6330 member constructor path",
        "host_constructor_evidence": "analysis/porting_wave55_native_cmsf2.json: FUN_0069E780 member constructor path",
        "middleware_profile_constructor_binding": "NOT_EVIDENCED_FOR_THIS_PACKAGE",
        "personnel_identity_save_load_binding": "NOT_EVIDENCED_FOR_THIS_PACKAGE",
        "reason": "The package is source-only; the D40 payload has no allocated/rebound host index, and profile/appearance target IDs remain null.",
    }
    unresolved.append({
        "dependency_id": "personnel-native-construction-and-persistence",
        "source_title": source_title,
        "identity_domain": "SoldierTemplate/profile/appearance runtime identity",
        "source_id": template_id,
        "context": "Team 285/286 member slot 1",
        "status": "SOURCE_CAPTURED_NOT_MAPPED",
        "reason": construction_status["reason"],
        "evidence": construction_status,
        "package_refs": [source_row_ref, source_template_ref, "manifest.json#/runtime_content_status"],
        "affected_direct_formation_ids": root_scope["direct_owning_formation_ids"],
        "affected_graph_reachable_formation_ids": root_scope["all_graph_reachable_formation_ids"],
    })
    package_refs.update([source_row_ref, source_template_ref, "manifest.json#/runtime_content_status"])

    # Validate every package JSON pointer generated by this slice. Asset paths
    # and source-capture refs are intentionally not parsed as JSON pointers.
    package_json_cache: dict[str, Any] = {}
    invalid_package_refs = []
    validated_package_pointer_count = 0
    for ref in sorted(package_refs):
        if "#" not in ref or not ref.split("#", 1)[0].endswith(".json"):
            continue
        file_name, fragment = ref.split("#", 1)
        if file_name not in package_json_cache:
            package_json_cache[file_name] = _load_json(pack_dir / file_name, required=False)
        document = package_json_cache[file_name]
        try:
            if document is None:
                raise FileNotFoundError(file_name)
            _pointer_get(document, "#" + fragment)
            validated_package_pointer_count += 1
        except FileNotFoundError as exc:
            # Asset catalogs are optional when the corresponding materializer
            # was not selected. Their absence is represented by unresolved
            # dependencies above rather than aborting the whole slice.
            if file_name.startswith("assets/"):
                continue
            invalid_package_refs.append({"ref": ref, "error": str(exc)})
        except (KeyError, IndexError, ValueError, TypeError) as exc:
            invalid_package_refs.append({"ref": ref, "error": str(exc)})
    if invalid_package_refs:
        raise ValueError(f"Personnel dependency slice contains unresolved package JSON pointers: {invalid_package_refs[:4]}")

    report = {
        "schema": SCHEMA,
        "source_title": source_title,
        "target_title": "CMSF2",
        "template_scope": {
            "source_soldier_template_id": template_id,
            "source_profile_definition_index": source_profile_index,
            "source_d38_id": source_d38_id,
            "source_d40_id": source_d40_id,
            "selected_appearance_result_id": selected_result,
            "scope_kind": "one actually reachable source SoldierTemplate instance shared by two teams and six direct squad-owning formations",
        },
        "root_scope": root_scope,
        "formation_package_links": formation_package_links,
        "native_member_constructor": construction_status,
        "runtime_content_status": runtime_status,
        "runtime_ready": False,
        "scoped_mappings": scoped_mappings,
        "shared_dependencies": shared_dependencies,
        "unresolved_dependencies": unresolved,
        "optional_outputs": {
            "skin_asset_refs_seen": len(skin_refs),
            "source_body_resource_ref_present": bool(body_asset_path),
            "static_equipment_projection_present": bool(static_projection),
            "appearance_projection_present": bool(appearance_projection),
            "missing_optional_materialization_is_reported_not_fatal": True,
        },
        "package_json_refs": sorted(package_refs),
        "limits": [
            "Formation count is preserved as a formation leaf quantity; it is not multiplied by team member rows or interpreted as Soldier count.",
            "Squad 29 is directly present in six formations; the supplied graph adds type-2 reverse ancestors and pool-mediated paths separately.",
            "The two team member rows share SoldierTemplate 259. Their second DWORD is passed as a native constructor parameter with UNKNOWN semantics, not a Soldier count.",
            "Role 9, D38 index 0, D40 fields, smallarm 6 to 19, Ammo 481 to 503, and descriptor payload mappings remain scoped to their documented consumer contexts.",
            "Appearance result 2, profile 1, D40 124, static descriptor payloads, body names, skins, and packaged assets do not form a complete target personnel profile or native runtime registration.",
            "No middleware profile constructor or personnel identity save/load binding is evidenced for this package; source-only loader refusal remains in force.",
            "Appearance static-equipment conditions carry an identity from personnel_appearance_private_rows.json (primary condition crosswalk plus the producer's per-slot writes). That identity is not runtime support. Both native consumers read the full "
            f"{APPEARANCE_NATIVE_SLOT_COUNT}-slot 0xFF0 row (loop bound 0x24), and the C++ loader/ShadowTable side covers the same row; a slot is reported as emitted only when this document actually carries the matching slot_condition_projection write. A capacity-eligible slot without that write keeps its payload bytes and stays emission-unknown and runtime-unproven, not truncated.",
        ],
        "summary": {
            "direct_owning_formations": len(root_scope["direct_owning_formation_ids"]),
            "type2_reverse_reachable_formations": len(root_scope["type2_reverse_reachable_formation_ids"]),
            "pool_mediated_additional_formations": len(root_scope["pool_mediated_additional_formation_ids"]),
            "graph_reachable_formation_candidates": len(root_scope["all_graph_reachable_formation_ids"]),
            "team_records": len(team_nodes),
            "template_member_occurrences": sum(1 for edge in edges if edge["type"] == "constructs_soldier_template"),
            "scoped_mappings": len(scoped_mappings),
            "unresolved_dependencies": len(unresolved),
            "package_json_pointers_validated": validated_package_pointer_count,
            "appearance_condition_identity_mapped": condition_identity_mapped,
            "appearance_condition_runtime_unemitted": condition_runtime_unemitted,
            "d38_typed_dependencies": report_typed,
            "runtime_ready": False,
        },
    }
    return {
        "schema": SCHEMA,
        "template_id": template_id,
        "nodes": list(nodes.values()),
        "node_updates": node_updates,
        "edges": edges,
        "report": report,
        "summary": report["summary"],
    }


# ---------------------------------------------------------------------------
# Root-driven multi-template entry
# ---------------------------------------------------------------------------

ROOT_SLICE_SCHEMA = "aio.cmx2.personnel-dependency-slices.root.v1"


def _normalise_contexts(contexts: Any) -> dict[int, dict[str, Any]]:
    """Accept a plain {template_id: context} map or a wave63 derive document.

    ``convert_cmbs_personnel_profile.derive_template_profile_contexts`` returns
    ``{"schema": "...wave63.v1", "contexts": {"<tid>": doc}, "unresolved": [...]}``;
    the shared normaliser merges its unresolved entries into the plain-map
    shape so the per-template loop sees one uniform mapping and every
    unresolved template keeps its typed reason instead of silently dropping to
    "no context".  Both CLIs pass the loaded document through unchanged, so no
    caller ever calls ``int()`` on a schema member.
    """
    from personnel_source_graph import normalise_profile_contexts
    return normalise_profile_contexts(contexts)


def _load_optional_doc(data_dir: Path | None, name: str) -> Any:
    if data_dir is None:
        return None
    return _load_json(data_dir / name, required=False)


def build_personnel_dependency_slices(
    root: Path,
    pack_dir: Path | None,
    source_graph: dict[str, Any] | None = None,
    *,
    root_formation_ids: list[int] | None = None,
    template_ids: list[int] | None = None,
    crew_template_ids: list[int] | None = None,
    contexts: dict[int, dict[str, Any]] | Any | None = None,
    closure: dict[str, Any] | None = None,
    db_dir: Path | None = None,
    private_rows: dict[str, Any] | None = None,
    appearance_private_rows: dict[str, Any] | None = None,
    pool_crew_source: dict[str, Any] | None = None,
    primary_requests: dict[str, Any] | None = None,
    crew_view_source: Path | None = None,
    personnel_packet_bindings: Any = None,
    native_ammo_reuse: Any = None,
    grenade_private_rows: dict[str, Any] | None = None,
    cache_dir: Path | None = None,
) -> dict[str, Any]:
    """Build the typed personnel source deltas for a declared root closure.

    ``root_formation_ids`` selects the closure roots.  When a precomputed
    ``closure`` is supplied for several roots, only the needs that a requested
    root actually reaches are used: another root's exclusive squad/team/
    template is never pulled in, while a dependency shared by several roots
    keeps every owner the closure recorded.  Without roots the closure's own
    roots drive the slice.

    The template set is derived from those typed needs (root -> type-5 squad ->
    type-6 team -> SoldierTemplate, plus the crew templates named by type-tag
    3/4 slot ``param1``), never from every formation row in the package and
    never by unioning the crew-template id domain into the SoldierTemplate id
    domain.  ``template_ids`` adds explicit SoldierTemplate ids to the derived
    set (or is the only set without roots); ``crew_template_ids`` does the
    same for the crew domain.  ``contexts`` supplies per-template explicit
    offline source contexts and is consumed for every template, not only 259;
    a plain map and the wave63 derive document are both accepted unchanged.

    ``closure`` accepts the root-closure document the pack caller already
    computed; without it the closure is computed from ``db_dir`` (default
    ``root/db``) and the roots, so a source-only run needs no package.
    ``crew_view_source`` is the crew-view capture given to the source catalog --
    both the one the computed closure uses and the one the graph reads -- so a
    caller that supplies it keeps one crew-view authority instead of the
    catalog's own default; ``None`` leaves that default unchanged and a supplied
    ``closure`` is never recomputed.
    ``pack_dir`` supplies the optional package projections and the current
    producer artifacts (``private_personnel_d40_crew_rows.json``,
    ``personnel_appearance_private_rows.json``); missing ones are boundaries,
    never a reason to drop a source need.

    ``personnel_packet_bindings`` (the root document's own ``packet_bindings``)
    and ``native_ammo_reuse`` (the builder's validated
    ``declared_subset.ammo_rows.native_reused`` rows) are passed through to the
    graph unchanged, as documents rather than paths: no CLI flag, no file
    lookup and no discovery is added here.  The graph promotes a canonical crew
    D40 request to a native host row only when both are supplied and both name
    the same scope and host row; with either missing the request keeps its
    unresolved host mapping.

    Every delta comes from the one generic source-record builder.  The legacy
    single-template template-259 join stays available only through
    ``build_personnel_dependency_slice`` for the explicit full-source caller;
    it is not a second rule inside this root-driven entry.
    """
    root = Path(root)
    pack_dir = Path(pack_dir) if pack_dir is not None else None
    data_dir = pack_dir / "data" if pack_dir is not None else None
    db_dir = Path(db_dir) if db_dir is not None else root / "db"
    contexts = _normalise_contexts(contexts)
    roots = sorted({int(value) for value in (root_formation_ids or [])})
    if closure is None and roots:
        from personnel_source_graph import build_closure_for_roots
        closure = build_closure_for_roots(db_dir, roots,
                                         crew_view_source=crew_view_source,
                                         cache_dir=cache_dir)
    if closure is None:
        closure = {"roots": roots, "needs": []}
    elif not roots:
        roots = sorted({
            int(value) for value in closure.get("roots") or []
            if isinstance(value, int) and not isinstance(value, bool)})
    if not roots and not template_ids and not crew_template_ids:
        raise ValueError(
            "build_personnel_dependency_slices needs root_formation_ids, "
            "template_ids or crew_template_ids (or a closure document carrying "
            "its roots)")
    if not db_dir.is_dir():
        raise FileNotFoundError(
            f"normalized source db is missing: {db_dir}; the personnel source "
            "graph is built from the captured source records, not from guessed "
            "ids")

    from closure_source_catalog import ClosureSourceCatalog
    from personnel_source_graph import (
        build_personnel_source_graph,
        delta_for_template,
        delta_for_crew,
    )

    if private_rows is None:
        private_rows = _load_optional_doc(
            data_dir, "private_personnel_d40_crew_rows.json")
    if appearance_private_rows is None:
        appearance_private_rows = _load_optional_doc(
            data_dir, "personnel_appearance_private_rows.json")
    # The appended-grenade-row document the pack writes into this same data
    # directory before it calls this builder.  Loaded the same optional way as
    # the other producer artifacts: a pack without it leaves every unmapped
    # grenade request exactly as before.
    if grenade_private_rows is None:
        grenade_private_rows = _load_optional_doc(
            data_dir, "grenade_private_rows.json")

    graph = build_personnel_source_graph(
        closure=closure,
        catalog=ClosureSourceCatalog(db_dir, crew_view_source=crew_view_source,
                                     cache_dir=cache_dir),
        roots=roots,
        contexts=contexts,
        crew_rows=_load_optional_doc(data_dir, "crew_template_rows.json"),
        profile_projection=_load_optional_doc(
            data_dir, "personnel_profile_projection.json"),
        appearance_projection=_load_optional_doc(
            data_dir, "personnel_appearance_index_projection.json"),
        equipment_projection=_load_optional_doc(
            data_dir, "personnel_equipment_projection.json"),
        private_rows=private_rows,
        appearance_private_rows=appearance_private_rows,
        pool_crew_source=pool_crew_source,
        source_graph=source_graph,
        extra_template_ids=template_ids,
        extra_crew_template_ids=crew_template_ids,
        primary_requests=primary_requests,
        personnel_packet_bindings=personnel_packet_bindings,
        native_ammo_reuse=native_ammo_reuse,
        grenade_private_rows=grenade_private_rows,
    )

    deltas: list[dict[str, Any]] = []
    for template_id in sorted(graph["template_reports"]):
        deltas.append(delta_for_template(graph, template_id))
    for crew_id in sorted(graph["crew_reports"]):
        deltas.append(delta_for_crew(graph, crew_id))

    unresolved_totals: dict[str, int] = {}
    for delta in deltas:
        for key, count in (delta.get("report", {}).get("summary", {})
                           .get("unresolved_counts") or {}).items():
            unresolved_totals[key] = unresolved_totals.get(key, 0) + count

    soldier_ids = sorted(graph["template_reports"])
    crew_ids = sorted(graph["crew_reports"])
    derivation = {
        "roots": roots,
        "closure_schema": closure.get("schema"),
        "closure_summary": closure.get("summary") or {},
        "closure_roots": graph["report"]["closure_roots"],
        "requested_roots": graph["report"]["roots"],
        "need_scope": graph["report"]["need_scope"],
        "target_inputs": graph["report"]["target_inputs"],
        "private_rows": graph["report"]["private_rows"],
        "appearance_private_rows": graph["report"]["appearance_private_rows"],
        "pool_crew_source": graph["report"]["pool_crew_source"],
        "primary_requests": graph["report"].get("primary_requests"),
        "squad_ids": graph["report"]["squad_ids"],
        "team_ids": graph["report"]["team_ids"],
        "soldier_template_ids": soldier_ids,
        "crew_template_ids": crew_ids,
        "id_domains": {
            "crew_template": graph["report"]["identity_domains"]["crew_template"],
            "soldier_template": graph["report"]["identity_domains"]["soldier_template"],
        },
        "rule": ("soldier templates come only from captured squad->team member "
                 "slots and captured crew-view slots; crew template ids stay in "
                 "their own domain and are never treated as SoldierTemplate ids"),
    }
    return {
        "schema": ROOT_SLICE_SCHEMA,
        "roots": roots,
        "template_ids": soldier_ids,
        "crew_template_ids": crew_ids,
        "derivation": derivation,
        "deltas": deltas,
        "report": graph["report"],
        "source_graph_summary": graph["summary"],
        "summary": {
            "template_count": len(soldier_ids),
            "crew_template_count": len(crew_ids),
            "node_count": sum(len(delta.get("nodes", [])) for delta in deltas),
            "edge_count": sum(len(delta.get("edges", [])) for delta in deltas),
            "unresolved_totals": unresolved_totals,
            "host_gap_total": graph["summary"]["host_gap_count"],
            "needs_in_scope": graph["summary"]["needs_in_scope"],
            "needs_out_of_scope": graph["summary"]["needs_out_of_scope"],
            "private_d40_row_count": graph["summary"]["private_d40_row_count"],
            "private_crew_definition_row_count": (
                graph["summary"]["private_crew_definition_row_count"]),
            "private_profile_row_count": graph["summary"]["private_profile_row_count"],
            "private_appearance_row_count": (
                graph["summary"]["private_appearance_row_count"]),
            "pool_crew_source_row_count": (
                graph["summary"]["pool_crew_source_row_count"]),
            "primary_weapon_request_count": (
                graph["summary"]["primary_weapon_request_count"]),
            "supplementary_selector_request_count": (
                graph["summary"]["supplementary_selector_request_count"]),
            "source_primary_row_count": graph["summary"]["source_primary_row_count"],
            "resolved_primary_weapon_request_count": (
                graph["summary"]["resolved_primary_weapon_request_count"]),
            "d38_grenade_request_count": graph["summary"].get(
                "d38_grenade_request_count", 0),
            "d38_grenade_mapped_request_count": graph["summary"].get(
                "d38_grenade_mapped_request_count", 0),
            "d38_attachment_request_count": graph["summary"].get(
                "d38_attachment_request_count", 0),
            "d38_attachment_mapped_request_count": graph["summary"].get(
                "d38_attachment_mapped_request_count", 0),
            "d38_support_request_count": graph["summary"].get(
                "d38_support_request_count", 0),
            "legacy_259_joins_applied": False,
            "runtime_ready": False,
        },
    }


def main(argv: list[str] | None = None) -> int:
    """CLI: build the typed personnel source deltas for a root set."""
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--db-dir", type=Path, default=None,
                        help="normalized db directory (default: <root>/db)")
    parser.add_argument("--pack-dir", type=Path, default=None,
                        help="optional built package directory (manifest.json's parent); "
                             "without it the source graph is built from db captures only")
    parser.add_argument("--source-graph", type=Path, default=None,
                        help="optional reports/deps_graph.json for node updates")
    parser.add_argument("--closure", type=Path, default=None,
                        help=("optional root-closure JSON; with --roots it is "
                              "narrowed to those roots, without them its own "
                              "roots drive the derivation"))
    parser.add_argument("--roots", default=None,
                        help=("comma-separated source formation ids driving the "
                              "template derivation; also narrows --closure"))
    parser.add_argument("--template-ids", default=None,
                        help="explicit SoldierTemplate ids added to the derived set")
    parser.add_argument("--crew-template-ids", default=None,
                        help="explicit crew template ids (type-tag 3/4 slot param1 domain)")
    parser.add_argument("--contexts", type=Path, default=None,
                        help=("JSON object mapping template id -> explicit offline "
                              "source context, or the wave63 derive document with "
                              "'contexts'/'unresolved' members"))
    parser.add_argument("--private-rows", type=Path, default=None,
                        help="optional aio.private-personnel-d40-crew-rows.v1 "
                             "document (default: <pack-dir>/data/"
                             "private_personnel_d40_crew_rows.json when present)")
    parser.add_argument("--appearance-private-rows", type=Path, default=None,
                        help="optional "
                             "aio.cmx2.personnel-appearance-private-rows.v1 "
                             "document (default: <pack-dir>/data/"
                             "personnel_appearance_private_rows.json when present)")
    parser.add_argument("--pool-crew-source", type=Path, default=None,
                        help="optional aio.cmx2.pool-crew-source-rows.v1 document "
                             "from the pool extractor; never inferred from slot words")
    parser.add_argument("--primary-requests", type=Path, default=None,
                        help="optional aio.cmx2.primary-weapon-requests.v1 document "
                             "from source_primary_weapon_requests.py; its requests are "
                             "attached only for templates this root closure reaches")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    roots = ([int(part) for part in args.roots.split(",") if part.strip()]
             if args.roots else None)
    template_ids = ([int(part) for part in args.template_ids.split(",") if part.strip()]
                    if args.template_ids else None)
    crew_template_ids = ([int(part) for part in args.crew_template_ids.split(",")
                          if part.strip()]
                         if args.crew_template_ids else None)
    contexts = _load_json(args.contexts, required=False) if args.contexts else None
    closure = _load_json(args.closure, required=False) if args.closure else None
    source_graph = (_load_json(args.source_graph, required=False)
                    if args.source_graph else None)
    private_rows = (_load_json(args.private_rows, required=False)
                    if args.private_rows else None)
    appearance_private_rows = (
        _load_json(args.appearance_private_rows, required=False)
        if args.appearance_private_rows else None)
    pool_crew_source = (_load_json(args.pool_crew_source, required=False)
                        if args.pool_crew_source else None)
    primary_requests = (_load_json(args.primary_requests, required=False)
                        if args.primary_requests else None)
    result = build_personnel_dependency_slices(
        args.root, args.pack_dir, source_graph,
        root_formation_ids=roots,
        template_ids=template_ids,
        crew_template_ids=crew_template_ids,
        contexts=contexts,
        closure=closure,
        db_dir=args.db_dir,
        private_rows=private_rows,
        appearance_private_rows=appearance_private_rows,
        pool_crew_source=pool_crew_source,
        primary_requests=primary_requests)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output),
                      "template_ids": result["template_ids"],
                      "crew_template_ids": result["crew_template_ids"],
                      **result["summary"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
