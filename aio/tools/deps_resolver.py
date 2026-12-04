#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
CMX2 All-in-One Mod - Dependency Graph Resolver (deps_resolver.py)
Resolves dependencies from formations down to sub-formations, leaf units,
vehicles, weapons, ammo, and visual/audio assets.

Conforms to PLAN.md §2.7, §2.10 and pack_contract.md §2.
Outputs db/derived/deps_graph_<title>.json with node/edge topology and
severity-graded missing dependencies (BLOCK vs PLACEHOLDER).
"""

import argparse
import copy
import datetime
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from vehicle_model_bindings import resolve_vehicle_model_bindings
from loader_vehicle_rows import AIO_LOADER_VEHICLE_SLOT_BAND

# Severity classification per PLAN §2.10
SEVERITY_BLOCK = "BLOCK"
SEVERITY_PLACEHOLDER = "PLACEHOLDER"

POLICY_BLOCK_SPAWN = "block_spawn"
POLICY_PLACEHOLDER_CARD = "placeholder_card"
POLICY_FALLBACK_TEXT = "fallback_text"
POLICY_FALLBACK_SILENCE = "fallback_silence"


class DependencyGraph:
    """Directed acyclic dependency graph for CMX2 TO&E and assets."""

    def __init__(self, title: str):
        self.title = title
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.edges: List[Dict[str, Any]] = []
        self.missing_dependencies: Dict[str, Dict[str, Any]] = {}
        self.stats: Dict[str, int] = {
            "total_formations": 0,
            "ok_formations": 0,
            "blocked_formations": 0,
            "degraded_formations": 0,
            "total_nodes": 0,
            "total_edges": 0,
            "ok_deps_count": 0,
            "blocked_deps_count": 0,
            "placeholder_deps_count": 0,
        }

    def add_node(
        self,
        node_id: str,
        node_type: str,
        name: str,
        status: str = "RESOLVED",
        data: Optional[Dict[str, Any]] = None,
    ) -> None:
        if node_id not in self.nodes:
            self.nodes[node_id] = {
                "id": node_id,
                "type": node_type,
                "name": name,
                "status": status,
                "data": data or {},
            }
        else:
            if status != "RESOLVED":
                self.nodes[node_id]["status"] = status
            if data:
                self.nodes[node_id]["data"].update(data)

    def add_edge(
        self,
        source: str,
        target: str,
        edge_type: str,
        slot_index: Optional[int] = None,
        count: int = 1,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.edges.append({
            "source": source,
            "target": target,
            "type": edge_type,
            "slot_index": slot_index,
            "count": count,
            "details": details or {},
        })

    def record_missing(
        self,
        dep_id: str,
        dep_type: str,
        severity: str,
        policy: str,
        referenced_by: str,
        reason: str,
    ) -> None:
        if dep_id not in self.missing_dependencies:
            self.missing_dependencies[dep_id] = {
                "dep_id": dep_id,
                "dep_type": dep_type,
                "severity": severity,
                "policy": policy,
                "referenced_by": [referenced_by],
                "reason": reason,
            }
        else:
            if referenced_by not in self.missing_dependencies[dep_id]["referenced_by"]:
                self.missing_dependencies[dep_id]["referenced_by"].append(referenced_by)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "meta": {
                "schema_version": "1.0",
                "title": self.title,
                "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "summary": self.stats,
            },
            "nodes": list(self.nodes.values()),
            "edges": self.edges,
            "missing_dependencies": list(self.missing_dependencies.values()),
        }


def load_json_file(file_path: Path) -> Any:
    if not file_path.exists():
        return None
    with open(file_path, "r", encoding="utf-8") as f:
        return json.load(f)


def merge_personnel_dependency_slice(
    source_graph: Dict[str, Any],
    delta: Dict[str, Any],
) -> Dict[str, Any]:
    """Merge a package-scoped personnel slice without mutating the source graph.

    Existing node identity/status and formation-resolution statistics remain
    authoritative. New dependencies are added as nodes/edges; updates to an
    existing source unit are stored under a namespaced data member.
    """
    if not isinstance(source_graph, dict) or not isinstance(delta, dict):
        raise TypeError("source_graph and personnel delta must be dictionaries")
    merged = copy.deepcopy(source_graph)
    nodes = merged.setdefault("nodes", [])
    edges = merged.setdefault("edges", [])
    if not isinstance(nodes, list) or not isinstance(edges, list):
        raise ValueError("Serialized dependency graph must contain node and edge arrays")

    node_by_id = {node.get("id"): node for node in nodes if isinstance(node, dict) and node.get("id")}
    for update in delta.get("node_updates", []):
        node_id = update.get("id")
        existing = node_by_id.get(node_id)
        if existing is None:
            continue
        data = existing.setdefault("data", {})
        for key, value in update.get("data", {}).items():
            if key not in data:
                data[key] = copy.deepcopy(value)
            elif data[key] != value:
                namespace = data.setdefault("personnel_dependency_slice", {})
                namespace[key] = copy.deepcopy(value)

    for incoming in delta.get("nodes", []):
        node_id = incoming.get("id")
        if not node_id:
            raise ValueError("Personnel dependency node is missing id")
        existing = node_by_id.get(node_id)
        if existing is None:
            new_node = copy.deepcopy(incoming)
            nodes.append(new_node)
            node_by_id[node_id] = new_node
            continue
        if existing.get("type") != incoming.get("type") or existing.get("name") != incoming.get("name"):
            raise ValueError(f"Conflicting dependency node identity while merging personnel slice: {node_id}")
        # Do not downgrade or promote an existing graph node based on a scoped
        # package observation. Preserve status and add only non-conflicting data.
        existing_data = existing.setdefault("data", {})
        for key, value in incoming.get("data", {}).items():
            if key not in existing_data:
                existing_data[key] = copy.deepcopy(value)
            elif existing_data[key] != value:
                namespace = existing_data.setdefault("personnel_dependency_slice", {})
                namespace[key] = copy.deepcopy(value)

    edge_keys = {
        json.dumps(edge, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        for edge in edges
    }
    for edge in delta.get("edges", []):
        key = json.dumps(edge, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        if key not in edge_keys:
            edges.append(copy.deepcopy(edge))
            edge_keys.add(key)

    summary = merged.setdefault("meta", {}).setdefault("summary", {})
    summary["total_nodes"] = len(nodes)
    summary["total_edges"] = len(edges)
    # Do not alter ok/blocked/degraded formation counts or the existing
    # missing-dependency set: this slice adds source evidence, not resolver policy.
    merged.setdefault("extensions", {})["personnel_dependency_slice"] = {
        "schema": delta.get("schema"),
        "template_id": delta.get("template_id"),
        "summary": copy.deepcopy(delta.get("summary", {})),
        "report_ref": "reports/personnel_dependency_slice.json",
    }
    return merged


def resolve_dependencies(
    title: str,
    db_dir: Path,
    verbose: bool = False,
) -> DependencyGraph:
    """Build the complete dependency graph for the specified title."""
    graph = DependencyGraph(title)

    # 1. Load primary database files
    formations_file = db_dir / "formations" / f"{title}.json"
    vehicles_file = db_dir / "units" / f"{title}_vehicles.json"
    names_file = db_dir / "dictionaries" / f"{title}_names.json"

    if not formations_file.exists():
        raise FileNotFoundError(f"Formations file not found: {formations_file}")

    formations = load_json_file(formations_file) or []
    from host_converter import _apply_formation_overrides
    formations, _ = _apply_formation_overrides(formations, db_dir)
    vehicles = load_json_file(vehicles_file) or []
    names = load_json_file(names_file) or []

    infantry_catalog = None
    if title.lower() == "cmbs":
        infantry_catalog_path = db_dir / "derived" / "infantry" / "cmbs_reachable_wave27.json"
        infantry_catalog = load_json_file(infantry_catalog_path)
        if infantry_catalog is not None and infantry_catalog.get("source_title") != "CMBS":
            raise ValueError(f"Infantry catalog source title mismatch: {infantry_catalog_path}")
    captured_source_units: Dict[int, Set[int]] = {}
    if infantry_catalog:
        memory_layout = infantry_catalog.get("memory_layout", {})
        captured_source_units = {
            3: {int(x) for x in memory_layout.get("type_tag_3_variant_pools", {}).get("records", {})},
            5: {int(x) for x in memory_layout.get("squads", {}).get("referenced_records", {})},
            6: {int(x) for x in memory_layout.get("teams", {}).get("referenced_records", {})},
        }

    model_resolution = resolve_vehicle_model_bindings(title, db_dir, vehicles)
    vehicles = model_resolution["model_view"]

    vehicle_map = {v["id"]: v for v in vehicles if "id" in v}
    source_vehicle_rows = None
    if title.lower() == "cmbs":
        from export_materialized_vehicle_records import materialize_vehicle_records, station_bindings
        catalog = materialize_vehicle_records(
            db_dir / "sourcerecords" / "cmbs_vehicles.json",
        )
        source_vehicle_rows = {row["id"]: row for row in catalog["rows"]}
    name_map = {n["source_index"]: n for n in names if "source_index" in n}
    formation_map = {f["id"]: f for f in formations if "id" in f}

    graph.stats["total_formations"] = len(formations)
    is_native_cmsf2 = (title.lower() == "cmsf2")

    if verbose:
        print(f"Loaded {len(formations)} formations, {len(vehicles)} vehicles, {len(names)} name strings for {title}")

    # Register all formation nodes first
    for f in formations:
        f_id = f["id"]
        node_id = f"formation:{title}:{f_id}"
        full_name = f.get("name_ref", {}).get("full_name") or f"Formation_{f_id}"
        token_val = f.get("token", {}).get("value")
        echelon_val = f.get("echelon", {}).get("value")

        graph.add_node(
            node_id=node_id,
            node_type="formation",
            name=full_name,
            status="RESOLVED",
            data={
                "formation_id": f_id,
                "token": token_val,
                "echelon": echelon_val,
                "active_subunits": f.get("children17", {}).get("active_count", 0),
            },
        )

    # Register all vehicle nodes and their asset / weapon dependencies
    for v_id, v in vehicle_map.items():
        v_node_id = f"vehicle:{title}:{v_id}"
        disp_name = v.get("name_strings", {}).get("display_name") or f"Vehicle_{v_id}"
        mdr_token = v.get("token", {}).get("value", "").strip()

        v_status = "RESOLVED"
        if not mdr_token and v_id > 0:
            # Index 0 is standard Null Vehicle; other vehicles lacking model token are blocked
            v_status = "BLOCKED"
            graph.record_missing(
                dep_id=f"asset:model:missing_veh_{v_id}",
                dep_type="model",
                severity=SEVERITY_BLOCK,
                policy=POLICY_BLOCK_SPAWN,
                referenced_by=v_node_id,
                reason=f"Vehicle '{disp_name}' (ID {v_id}) has empty or missing 3D model token (.mdr)",
            )

        graph.add_node(
            node_id=v_node_id,
            node_type="vehicle",
            name=disp_name,
            status=v_status,
            data={
                "vehicle_id": v_id,
                "model_token": mdr_token,
                "model_binding": v.get("vehicle_model_binding"),
                "faction_id": v.get("faction_id", {}).get("value"),
            },
        )

        # Asset dependency (MDR model)
        if mdr_token:
            asset_node_id = f"asset:model:{mdr_token}"
            graph.add_node(
                node_id=asset_node_id,
                node_type="asset",
                name=f"{mdr_token}.mdr",
                status="RESOLVED",
                data={"asset_type": "mdr", "token": mdr_token},
            )
            graph.add_edge(
                source=v_node_id,
                target=asset_node_id,
                edge_type="requires_model",
            )

        # Native CMBS rows contain station-descriptor IDs, not weapon IDs.
        if source_vehicle_rows is not None:
            for entry in station_bindings(source_vehicle_rows[v_id]):
                descriptor_id = entry["source_descriptor_id"]
                descriptor_node_id = f"station_descriptor:CMBS:{descriptor_id}"
                graph.add_node(
                    node_id=descriptor_node_id,
                    node_type="station_descriptor",
                    name=f"CMBS_StationDescriptor_{descriptor_id}",
                    status="SOURCE_REFERENCE_ONLY",
                    data={"source_descriptor_id": descriptor_id,
                          "source_title": "CMBS", "host_mapping": "not_converted"},
                )
                graph.add_edge(
                    source=v_node_id, target=descriptor_node_id,
                    edge_type="requires_station_descriptor",
                    slot_index=entry["station_index"],
                    details={"source_stage": catalog["source_stage"]},
                )

        # Other titles retain their existing normalized view pending domain evidence.
        wm = v.get("weapon_mounts", {})
        for entry in wm.get("entries", []) if source_vehicle_rows is None else []:
            weapon_id = entry.get("weapon_id", 0)
            if weapon_id > 0:
                weapon_node_id = f"weapon:{weapon_id}"
                graph.add_node(
                    node_id=weapon_node_id,
                    node_type="weapon",
                    name=f"Weapon_{weapon_id}",
                    status="RESOLVED",
                    data={"weapon_id": weapon_id},
                )
                graph.add_edge(
                    source=v_node_id,
                    target=weapon_node_id,
                    edge_type="mounts_weapon",
                    slot_index=entry.get("mount_index"),
                )

    # 2. Iterate each formation to build TO&E edges and detect broken references
    formation_blocked_set: Set[int] = set()
    formation_degraded_set: Set[int] = set()

    for f in formations:
        f_id = f["id"]
        f_node_id = f"formation:{title}:{f_id}"
        name_ref = f.get("name_ref", {})
        prefix_idx = name_ref.get("prefix_idx", 0)
        suffix_idx = name_ref.get("suffix_idx", 0)

        # Text dictionary references
        for idx_type, idx_val in [("prefix", prefix_idx), ("suffix", suffix_idx)]:
            if idx_val > 0:
                text_node_id = f"text:name:{idx_val}"
                if idx_val in name_map:
                    text_str = name_map[idx_val].get("text", "")
                    graph.add_node(
                        node_id=text_node_id,
                        node_type="dictionary",
                        name=f"[{idx_val}] {text_str}",
                        status="RESOLVED",
                        data={"index": idx_val, "text": text_str},
                    )
                    graph.add_edge(
                        source=f_node_id,
                        target=text_node_id,
                        edge_type=f"references_{idx_type}_text",
                    )
                else:
                    graph.record_missing(
                        dep_id=text_node_id,
                        dep_type="text",
                        severity=SEVERITY_PLACEHOLDER,
                        policy=POLICY_FALLBACK_TEXT,
                        referenced_by=f_node_id,
                        reason=f"Name string index {idx_val} ({idx_type}) not found in strings dictionary",
                    )
                    formation_degraded_set.add(f_id)

        # Children slots traversal
        slots = f.get("children17", {}).get("slots", [])
        for slot in slots:
            count = slot.get("count", 0)
            type_tag = slot.get("type_tag", 0)
            target_id = slot.get("target_id", 0)
            slot_idx = slot.get("slot_index", 0)

            if count <= 0 or type_tag == 0:
                continue

            if type_tag == 2:
                # Sub-Formation
                sub_node_id = f"formation:{title}:{target_id}"
                if target_id in formation_map:
                    graph.add_edge(
                        source=f_node_id,
                        target=sub_node_id,
                        edge_type="contains_sub_formation",
                        slot_index=slot_idx,
                        count=count,
                    )
                else:
                    graph.record_missing(
                        dep_id=sub_node_id,
                        dep_type="formation",
                        severity=SEVERITY_BLOCK,
                        policy=POLICY_BLOCK_SPAWN,
                        referenced_by=f_node_id,
                        reason=f"Sub-formation ID {target_id} does not exist in database",
                    )
                    formation_blocked_set.add(f_id)

            elif type_tag == 4:
                # Combat Vehicle (direct vehicle instance in vehicle table)
                veh_node_id = f"vehicle:{title}:{target_id}"
                if target_id in vehicle_map:
                    v = vehicle_map[target_id]
                    mdr_token = v.get("token", {}).get("value", "").strip()
                    graph.add_edge(
                        source=f_node_id,
                        target=veh_node_id,
                        edge_type="contains_vehicle",
                        slot_index=slot_idx,
                        count=count,
                    )
                    if not mdr_token and target_id > 0:
                        formation_blocked_set.add(f_id)
                else:
                    graph.record_missing(
                        dep_id=veh_node_id,
                        dep_type="vehicle",
                        severity=SEVERITY_BLOCK,
                        policy=POLICY_BLOCK_SPAWN,
                        referenced_by=f_node_id,
                        reason=f"Vehicle ID {target_id} not found in vehicle table",
                    )
                    formation_blocked_set.add(f_id)

            elif type_tag in (3, 5, 6, 7, 8, 9, 10, 11):
                # Source identity remains type-tag-local. CMBS type 3 is an
                # option pool that may resolve to multiple child kinds.
                type_name = slot.get("type_name") or f"UnitType_{type_tag}"
                unit_node_id = f"unit:{title}:{type_tag}:{target_id}"

                source_captured = target_id in captured_source_units.get(type_tag, set())
                unit_status = ("SOURCE_CAPTURED_NOT_MAPPED" if source_captured else "SOURCE_REFERENCE_ONLY") \
                    if title.lower() == "cmbs" else "RESOLVED"
                source_catalog_ref = None
                if source_captured:
                    section = {3: "type_tag_3_variant_pools", 5: "squads", 6: "teams"}[type_tag]
                    source_catalog_ref = f"memory_layout.{section}.records/{target_id}" if type_tag == 3 else (
                        f"memory_layout.{section}.referenced_records/{target_id}")
                graph.add_node(
                    node_id=unit_node_id,
                    node_type="unit",
                    name=f"{type_name}_{target_id}",
                    status=unit_status,
                    data={
                        "type_tag": type_tag,
                        "type_name": type_name,
                        "target_id": target_id,
                        "param1": slot.get("param1", 0),
                        "param2": slot.get("param2", 0),
                        "source_identity_domain": f"{title.upper()}_type_tag_{type_tag}_index",
                        "source_catalog_status": "captured" if source_captured else "not_captured",
                        "source_catalog_ref": source_catalog_ref,
                        "runtime_status": "source_reference_only" if not is_native_cmsf2 else "host_native",
                    },
                )
                graph.add_edge(
                    source=f_node_id,
                    target=unit_node_id,
                    edge_type="contains_unit",
                    slot_index=slot_idx,
                    count=count,
                )

    # CMBS tag-3 rows are source option pools. Preserve their exact candidate
    # graph separately from host-resolved formation dependencies.
    if infantry_catalog:
        pools = infantry_catalog.get("memory_layout", {}).get("type_tag_3_variant_pools", {}).get("records", {})
        for pool_id, pool in pools.items():
            pool_node_id = f"unit:{title}:3:{int(pool_id)}"
            graph.add_node(pool_node_id, "unit", f"CMBS_OptionPool_{pool_id}",
                           status="SOURCE_CAPTURED_NOT_MAPPED",
                           data={"type_tag": 3, "target_id": int(pool_id),
                                 "source_identity_domain": "CMBS_type_tag_3_pool_index",
                                 "source_catalog_ref": f"memory_layout.type_tag_3_variant_pools.records/{pool_id}",
                                 "runtime_status": "source_reference_only"})
            for candidate in pool.get("active_candidates", []):
                child_tag = int(candidate["child_type_tag"])
                child_id = int(candidate["child_target_id"])
                if child_id <= 0:
                    continue
                details = {"candidate_index": candidate["candidate_index"],
                           "source_type_tag": child_tag, "source_target_id": child_id,
                           "remaining_candidate_fields": "opaque"}
                if child_tag == 2:
                    target_node = f"formation:{title}:{child_id}"
                    edge_type = "offers_source_formation_candidate"
                    if child_id not in formation_map:
                        graph.add_node(target_node, "formation", f"SourceFormation_{child_id}",
                                       status="SOURCE_REFERENCE_ONLY",
                                       data={"source_identity_domain": "CMBS_formation_id",
                                             "runtime_status": "source_reference_only"})
                elif child_tag == 4:
                    target_node = f"vehicle:{title}:{child_id}"
                    edge_type = "offers_source_vehicle_candidate"
                    if child_id not in vehicle_map:
                        graph.add_node(target_node, "vehicle", f"SourceVehicle_{child_id}",
                                       status="SOURCE_REFERENCE_ONLY",
                                       data={"source_identity_domain": "CMBS_type_tag_4_index",
                                             "runtime_status": "source_reference_only"})
                else:
                    target_node = f"unit:{title}:{child_tag}:{child_id}"
                    edge_type = "offers_source_unit_candidate"
                    captured = child_id in captured_source_units.get(child_tag, set())
                    section = {3: "type_tag_3_variant_pools", 5: "squads", 6: "teams"}.get(child_tag)
                    source_catalog_ref = None
                    if captured and section:
                        source_catalog_ref = (
                            f"memory_layout.{section}.records/{child_id}" if child_tag == 3 else
                            f"memory_layout.{section}.referenced_records/{child_id}"
                        )
                    graph.add_node(target_node, "unit", f"UnitType_{child_tag}_{child_id}",
                                   status="SOURCE_CAPTURED_NOT_MAPPED" if captured else "SOURCE_REFERENCE_ONLY",
                                   data={"type_tag": child_tag, "target_id": child_id,
                                         "source_identity_domain": f"{title.upper()}_type_tag_{child_tag}_index",
                                         "source_catalog_status": "captured" if captured else "not_captured",
                                         "source_catalog_ref": source_catalog_ref,
                                         "runtime_status": "source_reference_only"})
                graph.add_edge(pool_node_id, target_node, edge_type,
                               slot_index=int(candidate["candidate_index"]), count=1, details=details)

    # Propagate blocked status up the formation DAG
    # If a sub-formation is blocked, the parent formation is also blocked
    changed = True
    while changed:
        changed = False
        for edge in graph.edges:
            if edge["type"] == "contains_sub_formation":
                src = edge["source"]  # formation:title:f_id
                tgt = edge["target"]
                src_fid = int(src.split(":")[-1])
                tgt_fid = int(tgt.split(":")[-1])
                if tgt_fid in formation_blocked_set and src_fid not in formation_blocked_set:
                    formation_blocked_set.add(src_fid)
                    changed = True

    # Update node statuses for formations
    for f in formations:
        f_id = f["id"]
        f_node_id = f"formation:{title}:{f_id}"
        if f_id in formation_blocked_set:
            graph.nodes[f_node_id]["status"] = "BLOCKED"
        elif f_id in formation_degraded_set:
            graph.nodes[f_node_id]["status"] = "DEGRADED"

    # Compute aggregate stats
    total_f = len(formations)
    blocked_f = len(formation_blocked_set)
    degraded_f = len(formation_degraded_set - formation_blocked_set)
    ok_f = total_f - blocked_f - degraded_f

    blocked_deps = sum(1 for d in graph.missing_dependencies.values() if d["severity"] == SEVERITY_BLOCK)
    placeholder_deps = sum(1 for d in graph.missing_dependencies.values() if d["severity"] == SEVERITY_PLACEHOLDER)
    ok_deps = len([n for n in graph.nodes.values() if n["status"] == "RESOLVED"])

    graph.stats["total_formations"] = total_f
    graph.stats["ok_formations"] = ok_f
    graph.stats["blocked_formations"] = blocked_f
    graph.stats["degraded_formations"] = degraded_f
    graph.stats["total_nodes"] = len(graph.nodes)
    graph.stats["total_edges"] = len(graph.edges)
    graph.stats["total_missing"] = len(graph.missing_dependencies)
    graph.stats["blocked_deps_count"] = blocked_deps
    graph.stats["placeholder_deps_count"] = placeholder_deps
    graph.stats["ok_deps_count"] = ok_deps

    return graph


def resolve_root_closure(
    title: str,
    db_dir: Path,
    root_formation_ids: List[int],
    verbose: bool = False,
    vehicle_rows_dir: Optional[Path] = None,
    pool_reference: Optional[Path] = None,
    crew_source_rows: Optional[Path] = None,
    crew_view_source: Optional[Path] = None,
    cache_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Root-driven source discovery plus the caller-supplied host readiness.

    The walk reads the normalized runtime records and the captured source
    catalog: option pools expand to their real candidate leaves (nested pools
    included and type-2 candidates recursed as the source formations they name),
    tag-4 leaves pull their crew template's crew definitions (role, profile,
    D38/D40 windows and Ammo packet requests), squad/team leaves pull soldier
    templates, and support leaves keep their captured conversion status.  None
    of that depends on finished host rows or a built pack.

    Host readiness is separate.  When ``vehicle_rows_dir`` is supplied, the
    finished loader rows decide each vehicle need; without it every vehicle is
    a typed ``VEHICLE_ROW_SOURCE_NOT_PROVIDED`` unready entry, never a reason to
    empty the needed set.  ``crew_source_rows`` optionally checks the needed
    crew template ids against the merged crew rows (the crew rows' presence, not
    a runtime verification).  ``crew_view_source`` names the source crew-view
    document (the canonical export's ``crew_view_source`` block or an extracted
    ``aio.crew-view-source-records/v1`` document); without it crew templates are
    still typed needs with an explicit ``CREW_VIEW_SOURCE_NOT_PROVIDED`` entry.
    ``pool_reference`` is read only for its declared classifications: a
    host-equivalent pool is an unverified fixture substitution and stays a
    blocker (its real source candidates are still listed), while a shadow pool's
    loader admission is a pack-build fact and stays ``not_evaluated`` here
    instead of being guessed.

    This view never imports pack_builder; pool admission rules remain solely in
    the pack producer.
    """
    from pack_runtime_context import DerivedCacheContext
    from title_adapters import require_implemented_adapter

    title_lower = title.lower()
    require_implemented_adapter(title_lower, purpose="resolve_root_closure")

    runtime_file = DerivedCacheContext(db_dir, cache_dir=cache_dir).runtime_read_path(title_lower)
    if not runtime_file.exists():
        raise FileNotFoundError(
            f"runtime records are missing: {runtime_file}; run pack_builder once or "
            "host_converter to produce the normalized runtime records")

    def load_json(file_path: Path) -> Any:
        if not file_path.exists():
            return None
        with open(file_path, "r", encoding="utf-8") as f:
            return json.load(f)

    vehicles = load_json(db_dir / "units" / f"{title_lower}_vehicles.json") or []
    model_resolution = resolve_vehicle_model_bindings(title_lower, db_dir, vehicles)
    vehicles = model_resolution["model_view"]
    runtime_data = load_json(runtime_file)
    runtime_records = runtime_data.get("records", [])

    vehicle_state = None
    if vehicle_rows_dir is not None:
        from loader_vehicle_rows import build_loader_vehicle_rows
        vehicle_state = build_loader_vehicle_rows(
            db_dir.parent, title.upper(), slot_band=AIO_LOADER_VEHICLE_SLOT_BAND,
            rows_dir=vehicle_rows_dir)

    crew_template_ids: Optional[Set[int]] = None
    crew_capture_ref: Optional[str] = None
    if crew_source_rows is not None:
        crew_document = load_json(crew_source_rows)
        if not isinstance(crew_document, dict) or (
                crew_document.get("schema") != "cmsf2-crew-template-merged-rows-v1"):
            raise ValueError(
                f"{crew_source_rows} is not a cmsf2-crew-template-merged-rows-v1 document")
        crew_template_ids = set()
        for row in crew_document.get("rows") or []:
            for key in ("source_crew_template_id", "source_template_index"):
                value = row.get(key)
                if isinstance(value, int) and not isinstance(value, bool):
                    crew_template_ids.add(value)
        crew_capture_ref = str(crew_source_rows)

    reference_status: Dict[int, str] = {}
    reference_ref: Optional[str] = None
    if pool_reference is not None:
        reference_document = load_json(pool_reference)
        if not isinstance(reference_document, dict) or (
                reference_document.get("schema") != "aio.pool_reference_catalog.v1"):
            raise ValueError(
                f"{pool_reference} is not an aio.pool_reference_catalog.v1 document")
        reference_ref = str(pool_reference)
        for entry in reference_document.get("host_equivalent_pools") or []:
            reference_status[int(entry["cmbs_pool_slot"])] = (
                "host_equivalent_semantic_unverified")
        for entry in reference_document.get("shadow_pools") or []:
            reference_status[int(entry["cmbs_pool_slot"])] = "shadow_pool"

    from closure_source_catalog import ClosureSourceCatalog
    source = ClosureSourceCatalog(
        db_dir, title=title_lower, crew_view_source=crew_view_source, cache_dir=cache_dir
    )

    class _PrePackHost:
        def vehicle_support(self, source_vehicle_id: int) -> Dict[str, Any]:
            if vehicle_state is None:
                return {"emittable": False, "blocker": {
                    "code": "VEHICLE_ROW_SOURCE_NOT_PROVIDED",
                    "reason": (
                        "no --vehicle-rows-dir was supplied; the source vehicle has no finished "
                        "loader row in this run")}}
            if source_vehicle_id in vehicle_state["rows"]:
                return {"emittable": True}
            blocker = vehicle_state["blockers"].get(source_vehicle_id, {})
            return {"emittable": False,
                    "blocker": {"code": blocker.get("code", "VEHICLE_ROW_MISSING"),
                                "reason": blocker.get(
                                    "reason",
                                    f"no loader vehicle row can be emitted for source vehicle "
                                    f"{source_vehicle_id}")}}

        def pool_admission(self, slot: int) -> Optional[Dict[str, Any]]:
            status = reference_status.get(int(slot))
            if status == "host_equivalent_semantic_unverified":
                return {"admissible": False, "status": status, "blocker": {
                    "code": "POOL_HOST_EQUIVALENT_SUBSTITUTION_UNVERIFIED",
                    "reason": (
                        f"tag-3 pool {slot} is carried only as an unverified host-equivalent "
                        "semantic substitution; the real source candidates are not delivered")}}
            # A shadow pool's loader admission is a pack-build decision (row,
            # grade and candidate projection).  This pre-pack view does not
            # re-derive it: the pool stays not_evaluated and its source
            # candidates stay listed.
            return None

        def crew_template_support(self, template_id: int) -> Optional[Dict[str, Any]]:
            if crew_template_ids is None:
                return None
            if template_id in crew_template_ids:
                return {"emittable": True}
            return {"emittable": False, "blocker": {
                "code": "CREW_TEMPLATE_ROW_MISSING",
                "reason": (
                    f"source crew template {template_id} is required by a closed vehicle leaf "
                    f"but {crew_capture_ref} carries no row for it")}}

    from root_closure import compute_runtime_root_closure
    closure = compute_runtime_root_closure(
        root_formation_ids=root_formation_ids,
        runtime_records=runtime_records,
        source=source,
        host=_PrePackHost(),
    )
    # Decorate with the title's own source view: which closed vehicles are
    # known runnable per their finished row documents is the row producer's
    # answer, not this resolver's, so only identity/availability facts already
    # present in the source graph are attached.
    vehicle_names = {v["id"]: v.get("name_strings", {}).get("display_name") for v in vehicles if "id" in v}
    closure["vehicle_names"] = {
        str(vehicle_id): vehicle_names.get(vehicle_id)
        for vehicle_id in closure["vehicle_ids"]}
    closure["roots_source"] = "explicit --roots ids"
    crew_view_state = (source.crew_view_document()
                       if closure["needed_crew_template_ids"] else None)
    closure["context"] = {
        "vehicle_rows_dir": str(vehicle_rows_dir) if vehicle_rows_dir is not None else None,
        "pool_reference": reference_ref,
        "crew_source_rows": crew_capture_ref,
        "crew_view_source": (
            crew_view_state.get("ref") if crew_view_state is not None
            else (str(crew_view_source) if crew_view_source is not None else None)),
        "crew_view_status": (
            crew_view_state.get("status") if crew_view_state is not None
            else "not_read_no_crew_template_need"),
        "source_catalog": {
            "pool_capture": source.pool["path"],
            "equipment_capture": str(source.capture_ref),
            "support_capture": source.support_ref,
            "station_capture": source.stations_ref,
            "source_graph": source.graph_ref,
        },
        "host_pool_admission_evaluated": False,
        "note": (
            "vehicle row presence and crew row presence are evaluated here; pool loader "
            "admission and pack emission stay in pack_builder"),
    }
    return closure


def main():
    parser = argparse.ArgumentParser(
        description="CMX2 All-in-One Mod - Dependency Graph Resolver (PLAN §2.7, §2.10)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--title",
        default="cmsf2",
        help="Target game title (default: cmsf2, choices: cmsf2, cmbs, cmcw, cmbn, cmrt, cmfi, cmfb)",
    )
    parser.add_argument(
        "--db-dir",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "db",
        help="Path to database root directory (default: aio/db)",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        default=None,
        help="Custom output JSON path (default: aio/db/derived/deps_graph_<title>.json)",
    )
    parser.add_argument(
        "--roots",
        help="Root-driven closure mode: comma-separated source formation ids (or @path to a "
             "JSON list of ids, or a root_closure.json/aio.cmx2.roots.v1 document). Emits "
             "root_closure.json (schema aio.cmx2.root-closure.v1) instead of the full graph",
    )
    parser.add_argument(
        "--roots-from",
        type=Path,
        help="Root-driven closure mode: path to a PurchaseRoots artifact. Its filtered "
             "selection is the root input: aio.purchase-roots.v2 selected_root_ids, "
             "aio.purchase-roots.v1 source_candidate_root_ids/host_listed_root_ids, "
             "aio.cmx2.roots.v1 purchasable_roots, a bare id array, or a prior "
             "aio.cmx2.root-closure.v1 document. An empty filtered selection stays empty "
             "(it is not widened to the requested/declared set); name roots explicitly "
             "with --roots to bypass the purchase filter. Overrides --roots",
    )
    parser.add_argument(
        "--vehicle-rows-dir",
        type=Path,
        help="Root-driven closure mode: directory of finished <source_title>_<id>_row.json "
             "+ .bin pairs; without it tag-4/pool vehicle needs stay typed "
             "VEHICLE_ROW_SOURCE_NOT_PROVIDED unready entries (source needs are still listed)",
    )
    parser.add_argument(
        "--pool-reference",
        type=Path,
        help="Root-driven closure mode: pool remap reference catalog "
             "(aio.pool_reference_catalog.v1). A host-equivalent pool stays an unverified "
             "substitution blocker; a shadow pool's loader admission is a pack-build fact "
             "and stays not_evaluated here",
    )
    parser.add_argument(
        "--crew-source-rows",
        type=Path,
        help="Root-driven closure mode: merged crew-template rows "
             "(cmsf2-crew-template-merged-rows-v1). Checks each needed crew template id "
             "against the rows' source_crew_template_id/source_template_index (host axis: "
             "row presence, not runtime verification). Without it crew-template host status "
             "stays not_evaluated",
    )
    parser.add_argument(
        "--crew-view-source",
        type=Path,
        help="Root-driven closure mode: source crew-view document. Either the canonical "
             "cmx2-aio-source-fields/v1 export (its crew_view_source block is used) or an "
             "extracted aio.crew-view-source-records/v1 document. Default: "
             "<db-dir>/../source/source_fields/cmbs_source_fields.json when it exists. "
             "Without it each crew template keeps CREW_VIEW_SOURCE_NOT_PROVIDED",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=None,
        help="Optional working cache directory storing runtime_<title>_to_cmsf2.json and deps_graph_<title>.json",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable detailed log output",
    )

    args = parser.parse_args()

    title = args.title.lower()
    db_dir = args.db_dir.resolve()
    cache_dir = args.cache_dir.resolve() if args.cache_dir else None

    if args.roots_from is not None or args.roots is not None:
        from root_closure import load_roots_document
        context_hints: Dict[str, Any] = {}
        if args.roots_from is not None:
            try:
                roots_document = load_roots_document(args.roots_from)
            except ValueError as e:
                # A legitimately empty purchase selection is not widened back to
                # the requested/declared set; the operator must name roots with
                # --roots to bypass the filter.
                print(f"[deps_resolver] ERROR: {e}", file=sys.stderr)
                sys.exit(1)
            roots = roots_document["roots"]
            roots_source = roots_document["source"]
            prior = roots_document["provenance"]
            if isinstance(prior, dict) and isinstance(prior.get("context"), dict):
                # A prior root_closure.json names the producer context it was
                # resolved under; re-resolving without it would degrade pool/
                # vehicle edges back into blockers, so adopt its hints unless
                # the CLI overrides them.
                context_hints = prior["context"]
        else:
            text = args.roots.strip()
            if text.startswith("@"):
                try:
                    roots_document = load_roots_document(text[1:])
                except ValueError as e:
                    print(f"[deps_resolver] ERROR: {e}", file=sys.stderr)
                    sys.exit(1)
                roots = roots_document["roots"]
                roots_source = roots_document["source"]
            elif text.startswith("["):
                roots = [int(str(value).strip()) for value in json.loads(text) if str(value).strip()]
                roots_source = "explicit --roots json list"
            else:
                roots = [int(chunk) for chunk in text.split(",") if chunk.strip()]
                roots_source = "explicit --roots ids"
        if args.output:
            out_path = args.output.resolve()
        else:
            out_path = db_dir / "derived" / "root_closure.json"
        print(f"[deps_resolver] Root-driven closure for title: '{title}'")
        print(f"[deps_resolver] Roots ({len(roots)}): {roots} from {roots_source}")
        print(f"[deps_resolver] DB Directory: {db_dir}")
        try:
            vehicle_rows_dir = (args.vehicle_rows_dir.resolve()
                                if args.vehicle_rows_dir is not None
                                else (Path(context_hints["vehicle_rows_dir"])
                                      if context_hints.get("vehicle_rows_dir") else None))
            pool_reference = (args.pool_reference.resolve()
                              if args.pool_reference is not None
                              else (Path(context_hints["pool_reference"])
                                    if context_hints.get("pool_reference") else None))
            crew_source_rows = (args.crew_source_rows.resolve()
                                if args.crew_source_rows is not None
                                else (Path(context_hints["crew_source_rows"])
                                      if context_hints.get("crew_source_rows") else None))
            crew_view_source = (args.crew_view_source.resolve()
                                if args.crew_view_source is not None
                                else (Path(context_hints["crew_view_source"])
                                      if context_hints.get("crew_view_source") else None))
            closure = resolve_root_closure(title, db_dir, roots, verbose=args.verbose,
                                           vehicle_rows_dir=vehicle_rows_dir,
                                           pool_reference=pool_reference,
                                           crew_source_rows=crew_source_rows,
                                           crew_view_source=crew_view_source,
                                           cache_dir=cache_dir)
        except Exception as e:
            print(f"[deps_resolver] ERROR: Failed to resolve root closure: {e}", file=sys.stderr)
            sys.exit(1)
        closure["roots_source"] = roots_source
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(closure, f, indent=2, ensure_ascii=False)
        print(f"[deps_resolver] Root closure written: {out_path}")
        summary = closure["summary"]
        print(f"[deps_resolver] ---------------- Root Closure Statistics ----------------")
        print(f"[deps_resolver] Roots:                  {summary['root_count']}")
        print(f"[deps_resolver] Closed Formations:      {summary['formation_count']}")
        print(f"[deps_resolver] Needed Vehicle IDs:     {summary['vehicle_count']}")
        print(f"[deps_resolver] Needed Crew Templates:  {summary['crew_template_count']}")
        print(f"[deps_resolver] Crew Definitions:       {summary['crew_definition_count']}")
        print(f"[deps_resolver] Crew View:              {closure['context']['crew_view_status']}")
        print(f"[deps_resolver] Personnel Templates:    {summary['soldier_template_count']}")
        print(f"[deps_resolver] Squads/Teams:           {summary['squad_count']}/{summary['team_count']}")
        print(f"[deps_resolver] Profiles/D38/D40/Ammo:  "
              f"{summary['profile_definition_count']}/{len(closure['needed_weapon_definition_38_ids'])}"
              f"/{len(closure['needed_weapon_definition_40_ids'])}/{summary['ammo_packet_count']}")
        print(f"[deps_resolver] D38 Support/Primary selectors: "
              f"{summary['support_weapon_count']}/{summary['heavy_weapon_selector_count']}")
        print(f"[deps_resolver] Pool Slots:             {summary['pool_slot_count']}")
        print(f"[deps_resolver] Unsupported Edges:      {summary['blocker_count']}")
        print(f"[deps_resolver] ------------------------------------------------------------")
        if summary["blocker_count"]:
            print(f"[deps_resolver] Unsupported edges stay typed blockers (never dropped):")
            for blocker in closure["blockers"]:
                print(f"  [BLOCKER] {blocker['code']} at formation {blocker['owner_formation_id']} "
                      f"slot {blocker['slot_index']} (type_tag {blocker['type_tag']}, "
                      f"target {blocker['target_id']}): {blocker['reason']}")
        return

    print(f"[deps_resolver] Resolving dependencies for title: '{title}'...")
    print(f"[deps_resolver] DB Directory: {db_dir}")

    if args.output:
        out_path = args.output.resolve()
    elif cache_dir is not None:
        cache_dir.mkdir(parents=True, exist_ok=True)
        out_path = cache_dir / f"deps_graph_{title}.json"
    else:
        derived_dir = db_dir / "derived"
        derived_dir.mkdir(parents=True, exist_ok=True)
        out_path = derived_dir / f"deps_graph_{title}.json"

    try:
        graph = resolve_dependencies(title, db_dir, verbose=args.verbose)
    except Exception as e:
        print(f"[deps_resolver] ERROR: Failed to resolve dependencies: {e}", file=sys.stderr)
        sys.exit(1)

    out_dict = graph.to_dict()
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out_dict, f, indent=2, ensure_ascii=False)

    stats = graph.stats
    print(f"[deps_resolver] Successfully generated dependency graph: {out_path}")
    print(f"[deps_resolver] ---------------- Dependency Statistics ----------------")
    print(f"[deps_resolver] Total Formations:        {stats['total_formations']}")
    print(f"[deps_resolver]   - Fully OK:            {stats['ok_formations']}")
    print(f"[deps_resolver]   - Degraded:            {stats['degraded_formations']}")
    print(f"[deps_resolver]   - Blocked (Missing):   {stats['blocked_formations']}")
    print(f"[deps_resolver] Graph Topology:")
    print(f"[deps_resolver]   - Total Nodes:         {stats['total_nodes']}")
    print(f"[deps_resolver]   - Total Edges:         {stats['total_edges']}")
    print(f"[deps_resolver] Missing Dependencies:    {len(graph.missing_dependencies)}")
    print(f"[deps_resolver]   - Blocked Items:       {stats['blocked_deps_count']}")
    print(f"[deps_resolver]   - Placeholder Items:   {stats['placeholder_deps_count']}")
    print(f"[deps_resolver] --------------------------------------------------------")

    if stats["blocked_deps_count"] > 0:
        print(f"[deps_resolver] Note: {stats['blocked_deps_count']} blocked items recorded according to PLAN §2.10.")
        for missing in out_dict["missing_dependencies"]:
            if missing["severity"] == SEVERITY_BLOCK:
                print(f"  [BLOCK] {missing['dep_id']}: {missing['reason']}")


if __name__ == "__main__":
    main()
