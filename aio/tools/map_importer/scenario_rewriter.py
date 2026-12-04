#!/usr/bin/env python3
"""Semantic CMx2 cross-title scenario rewriter (NOT a naive token replacer).

Translates TOENode trees, meta1 side nation keys, and deployment/transport
references against a published AIO pack's explicit wire identity assignments
while preserving unit instance IDs, positions, embarkations, AI groups,
soft factors, and reinforcements.
"""

from __future__ import annotations

import copy
import hashlib
import json
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from . import scenario_toe


class UnmappedScenarioIdentityError(ValueError):
    """Raised in strict mode when one or more scenario entities lack host mappings."""

    def __init__(self, message: str, unmapped_items: list[dict[str, Any]]) -> None:
        super().__init__(message)
        self.unmapped_items = unmapped_items


def _read_pe_u32_at_va(pe_bytes: bytes, va: int) -> Optional[int]:
    if len(pe_bytes) < 0x40:
        return None
    pe_off = struct.unpack_from("<I", pe_bytes, 0x3C)[0]
    if pe_off + 24 > len(pe_bytes):
        return None
    nsec = struct.unpack_from("<H", pe_bytes, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", pe_bytes, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_size
    rva = va - 0x00400000
    for i in range(nsec):
        o = sec_off + i * 40
        if o + 40 > len(pe_bytes):
            break
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", pe_bytes, o + 8)
        if vaddr <= rva < vaddr + max(vsize, rsize):
            file_off = rptr + (rva - vaddr)
            if file_off + 4 <= len(pe_bytes):
                return struct.unpack_from("<I", pe_bytes, file_off)[0]
            return None
    return None


_CMBS_BRANCH_KEY_MAP: Dict[int, int] = {
    0: 0,
    15: 15,
    1: 1,
    18: 1,
    2: 2,
    6: 6,
    5: 5,
    10: 10,
    11: 11,
    12: 12,
}

_CMBS_SERVICE_CAMO_MAP: Dict[int, int] = {0: 0, 1: 0, 2: 0}

_TAG_TO_DOMAIN: Dict[int, str] = {
    2: "formation",
    3: "pool",
    4: "vehicle",
    5: "squad",
    6: "crew_template",
    7: "fortification_tag7",
    9: "support_selector",
    10: "air_support_aircraft",
    11: "fortification_tag11",
}


@dataclass(frozen=True)
class PackIdentityMap:
    """Normalized source_persistent_token -> host_persistent_token lookup per semantic domain."""

    pack_id: str
    pack_version: str
    source_title: str
    source_hash: str
    crosswalk_digest: str
    maps: Dict[str, Dict[int, int]]

    @classmethod
    def from_pack_dir(
        cls,
        pack_dir: Path,
        source_exe: Optional[Path] = None,
    ) -> "PackIdentityMap":
        pack_dir = Path(pack_dir)
        manifest_path = pack_dir / "manifest.json"
        assign_path = pack_dir / "reports" / "wire_identity_assignments.json"
        if not manifest_path.is_file():
            raise FileNotFoundError(f"pack manifest not found: {manifest_path}")
        if not assign_path.is_file():
            raise FileNotFoundError(f"pack wire_identity_assignments.json not found: {assign_path}")

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assign = json.loads(assign_path.read_text(encoding="utf-8"))

        pack_id = str(manifest.get("pack_id") or assign.get("pack_id") or "")
        pack_version = str(manifest.get("pack_version") or assign.get("pack_version") or "1.0.0")
        source_meta = manifest.get("source") or {}
        source_title = str(source_meta.get("title") or assign.get("source_title") or "")
        source_hash = str(source_meta.get("source_hash") or assign.get("source_hash") or "")

        # Prefer normalized scenario_identity_map when emitted by pack_builder.
        sim = assign.get("scenario_identity_map")
        if isinstance(sim, dict) and isinstance(sim.get("domains"), dict):
            expected_digest = hashlib.sha256(
                json.dumps(sim, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            declared_digest = assign.get("crosswalk_digest")
            if declared_digest and declared_digest != expected_digest:
                raise ValueError(
                    f"wire_identity_assignments.json crosswalk_digest mismatch: "
                    f"{declared_digest} != {expected_digest}"
                )
            maps: Dict[str, Dict[int, int]] = {}
            for dom, entries in sim["domains"].items():
                if dom == "fortification_minefield":
                    f7: Dict[int, int] = {}
                    f11: Dict[int, int] = {}
                    for e in entries:
                        rk = str(e["source_record_key"])
                        st = int(e["source_persistent_token"])
                        ht = int(e["host_persistent_token"])
                        if rk.startswith("tag7:"):
                            f7[st] = ht
                        elif rk.startswith("tag11:"):
                            f11[st] = ht
                    maps["fortification_tag7"] = f7
                    maps["fortification_tag11"] = f11
                else:
                    maps[dom] = {
                        int(e["source_persistent_token"]): int(e["host_persistent_token"])
                        for e in entries
                    }
            return cls(
                pack_id=pack_id,
                pack_version=pack_version,
                source_title=source_title,
                source_hash=source_hash,
                crosswalk_digest=expected_digest,
                maps=maps,
            )

        # Fallback for existing packs whose wire_identity_assignments.json predates scenario_identity_map.
        source_pe_bytes: Optional[bytes] = None
        if source_exe is not None and Path(source_exe).is_file():
            source_pe_bytes = Path(source_exe).read_bytes()

        da = assign.get("domain_assignments") or {}
        st = assign.get("source_tokens_by_domain") or {}
        data_dir = pack_dir / "data"
        tools_dir = Path(__file__).resolve().parents[1]
        if str(tools_dir) not in sys.path:
            sys.path.insert(0, str(tools_dir))
        from binary_pack_codec import open_pack_runtime_tables
        runtime_tables = open_pack_runtime_tables(pack_dir)

        def pair_from_wire(dom: str) -> Dict[int, int]:
            d_a = da.get(dom) or {}
            d_s = st.get(dom) or {}
            return {int(d_s[k]): int(d_a[k]) for k in d_a if k in d_s}

        maps = {
            "formation": pair_from_wire("formation"),
            "vehicle": pair_from_wire("vehicle"),
            "crew_template": pair_from_wire("crew_template"),
            "branch": dict(_CMBS_BRANCH_KEY_MAP),
            "service_camo": dict(_CMBS_SERVICE_CAMO_MAP),
        }

        sq_path = data_dir / "squad_rows.json"
        sq_doc = (
            json.loads(sq_path.read_text(encoding="utf-8"))
            if sq_path.is_file()
            else (runtime_tables.read_squad_rows() if runtime_tables is not None else None)
        )
        if sq_doc is not None:
            sq_map: Dict[int, int] = {}
            for row in sq_doc.get("rows") or []:
                if isinstance(row.get("source_token"), int):
                    sq_map[int(row["source_token"])] = int(row["token"])
                elif source_pe_bytes is not None and row.get("source_row_va") is not None:
                    va_raw = row["source_row_va"]
                    va = int(va_raw, 16) if isinstance(va_raw, str) else int(va_raw)
                    val = _read_pe_u32_at_va(source_pe_bytes, va + 4)
                    if val is not None:
                        sq_map[int(val & 0xFFFF)] = int(row["token"])
            maps["squad"] = sq_map

        pool_path = data_dir / "pools.json"
        pool_doc = (
            json.loads(pool_path.read_text(encoding="utf-8"))
            if pool_path.is_file()
            else (runtime_tables.read_pools() if runtime_tables is not None else None)
        )
        if pool_doc is not None:
            pool_map: Dict[int, int] = {}
            for entry in pool_doc.get("shadow_pools") or []:
                slot = int(entry["cmbs_pool_slot"])
                htok = int(entry["persistent_token"])
                if isinstance(entry.get("source_persistent_token"), int):
                    pool_map[int(entry["source_persistent_token"])] = htok
                elif source_pe_bytes is not None:
                    val = _read_pe_u32_at_va(source_pe_bytes, 0x00AF4094 + slot * 0xD0)
                    if val is not None:
                        pool_map[int(val & 0xFFFF)] = htok
            maps["pool"] = pool_map

        sup_path = data_dir / "support_union_rows.json"
        sup_doc = (
            json.loads(sup_path.read_text(encoding="utf-8"))
            if sup_path.is_file()
            else (runtime_tables.read_support_union_rows() if runtime_tables is not None else None)
        )
        if sup_doc is not None and source_pe_bytes is not None:
            sup_map: Dict[int, int] = {}
            for row in sup_doc.get("selector_rows") or []:
                sid = int(row["source_id"])
                val = _read_pe_u32_at_va(source_pe_bytes, 0x00B81ED4 + sid * 0x14)
                if val is not None:
                    sup_map[int(val & 0xFFFF)] = int(row["stream_key"])
            maps["support_selector"] = sup_map

        air_path = data_dir / "air_support_union_rows.json"
        air_doc = (
            json.loads(air_path.read_text(encoding="utf-8"))
            if air_path.is_file()
            else (runtime_tables.read_air_support_union_rows() if runtime_tables is not None else None)
        )
        if air_doc is not None and source_pe_bytes is not None:
            air_map: Dict[int, int] = {}
            for row in air_doc.get("aircraft_rows") or []:
                sid = int(row["source_id"])
                val = _read_pe_u32_at_va(source_pe_bytes, 0x00B7F3D4 + sid * 0x158)
                if val is not None:
                    air_map[int(val & 0xFFFF)] = int(row["stream_id"])
            maps["air_support_aircraft"] = air_map

        fort_path = data_dir / "fortification_minefield_routes.json"
        fort_doc = (
            json.loads(fort_path.read_text(encoding="utf-8"))
            if fort_path.is_file()
            else (runtime_tables.read_fortification_routes() if runtime_tables is not None else None)
        )
        if fort_doc is not None:
            maps["fortification_tag7"] = {
                int(r["source_id"]): int(r["host_target_slot"])
                for r in fort_doc.get("routes") or []
                if int(r["type_tag"]) == 7
            }
            maps["fortification_tag11"] = {
                int(r["source_id"]): int(r["host_target_slot"])
                for r in fort_doc.get("routes") or []
                if int(r["type_tag"]) == 11
            }

        nsf_path = data_dir / "nation_soft_factors.json"
        if nsf_path.is_file():
            nsf_doc = json.loads(nsf_path.read_text(encoding="utf-8"))
            maps["nation"] = {
                int(r["cmbs_nat"]) + 1: int(r["host_nation"]) + 1
                for r in nsf_doc.get("nations") or []
            }

        app_path = data_dir / "personnel_appearance_private_rows.json"
        app_doc = (
            json.loads(app_path.read_text(encoding="utf-8"))
            if app_path.is_file()
            else (runtime_tables.read_appearance_rows() if runtime_tables is not None else None)
        )
        if app_doc is not None:
            app_map: Dict[int, int] = {}
            app_wire = pair_from_wire("appearance")
            if app_wire:
                app_map.update(app_wire)
            else:
                capture_cache: Dict[str, Any] = {}
                for row in app_doc.get("rows") or []:
                    htok = row.get("target_persistent_key_u32")
                    if isinstance(htok, bool) or not isinstance(htok, int):
                        continue
                    src_key: Optional[int] = None
                    for cand in (row.get("source_persistent_key_u32"), row.get("source_token")):
                        if isinstance(cand, int) and not isinstance(cand, bool):
                            src_key = int(cand)
                            break
                    if src_key is None and source_pe_bytes is not None and row.get("source_row_address") is not None:
                        va_raw = row["source_row_address"]
                        va = int(va_raw, 16) if isinstance(va_raw, str) else int(va_raw)
                        val = _read_pe_u32_at_va(source_pe_bytes, va + 4)
                        if val is not None:
                            src_key = int(val)
                    if src_key is None and isinstance(row.get("source_row_capture_ref"), str) and "#/" in row["source_row_capture_ref"]:
                        cap_file, frag = row["source_row_capture_ref"].split("#/", 1)
                        cap_path = Path(cap_file)
                        if cap_path.is_file():
                            if cap_file not in capture_cache:
                                capture_cache[cap_file] = json.loads(cap_path.read_text(encoding="utf-8"))
                            node: Any = capture_cache[cap_file]
                            for part in frag.split("/"):
                                if isinstance(node, list):
                                    node = node[int(part)]
                                elif isinstance(node, dict):
                                    node = node[part]
                                else:
                                    node = None
                                    break
                            if isinstance(node, str):
                                cap_raw = bytes.fromhex(node)
                                if len(cap_raw) >= 8:
                                    src_key = int.from_bytes(cap_raw[4:8], "little")
                    if src_key is not None:
                        app_map[src_key] = int(htok)
            if app_map:
                maps["appearance"] = app_map

        canonical = {
            dom: sorted([k, v] for k, v in tbl.items())
            for dom, tbl in sorted(maps.items())
        }
        digest = hashlib.sha256(
            json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        return cls(
            pack_id=pack_id,
            pack_version=pack_version,
            source_title=source_title,
            source_hash=source_hash,
            crosswalk_digest=digest,
            maps=maps,
        )


def _collect_subtree_inst_ids(node: scenario_toe.ToeNode, out: set[int]) -> None:
    out.add(node.inst_id)
    for ch in node.children:
        _collect_subtree_inst_ids(ch, out)


def _count_subtree_nodes(node: scenario_toe.ToeNode) -> int:
    return 1 + sum(_count_subtree_nodes(ch) for ch in node.children)


def rewrite_scenario_forces(
    tail: scenario_toe.ScenarioForceTail,
    meta1_bytes: bytes,
    identity_map: PackIdentityMap,
    *,
    drop_unmapped_units: bool = False,
) -> tuple[scenario_toe.ScenarioForceTail, bytes, dict[str, Any]]:
    """Translate a parsed v0x9B scenario's meta1 nation keys and TOENode trees."""
    out_tail = copy.deepcopy(tail)
    nation_map = identity_map.maps.get("nation") or {}
    branch_map = identity_map.maps.get("branch") or {}
    svc_map = identity_map.maps.get("service_camo") or {}

    out_meta1, meta1_report = scenario_toe.rewrite_meta1_nation_keys(meta1_bytes, nation_map)

    unmapped: list[dict[str, Any]] = []
    dropped_nodes: list[dict[str, Any]] = []
    dropped_inst_ids: set[int] = set()
    domain_counts: Dict[str, int] = {}
    total_in = sum(
        _count_subtree_nodes(root)
        for side in out_tail.side_trees
        for root in side
    )
    total_out = 0

    def bump(dom: str) -> None:
        domain_counts[dom] = domain_counts.get(dom, 0) + 1

    def translate_node(node: scenario_toe.ToeNode, side_idx: int) -> Optional[scenario_toe.ToeNode]:
        nonlocal total_out
        missing: list[dict[str, Any]] = []

        if node.nation_key not in nation_map:
            missing.append({"field": "nation_key", "domain": "nation", "source_token": node.nation_key})
        if node.branch_key not in branch_map:
            missing.append({"field": "branch_key", "domain": "branch", "source_token": node.branch_key})
        if node.service_camo_key not in svc_map:
            missing.append({"field": "service_camo_key", "domain": "service_camo", "source_token": node.service_camo_key})

        ttag = node.type_tag
        if ttag == 1:
            new_primary = node.primary_token
            bump("type_tag_1_passthrough")
        elif ttag == 8:
            if 0 <= node.primary_token <= 12:
                new_primary = node.primary_token
                bump("fortification_tag8_native")
            else:
                new_primary = node.primary_token
                missing.append({"field": "primary_token", "domain": "fortification_tag8_native", "source_token": node.primary_token})
        elif ttag in _TAG_TO_DOMAIN:
            dom = _TAG_TO_DOMAIN[ttag]
            tbl = identity_map.maps.get(dom) or {}
            if node.primary_token in tbl:
                new_primary = tbl[node.primary_token]
                bump(dom)
            else:
                new_primary = node.primary_token
                missing.append({"field": "primary_token", "domain": dom, "source_token": node.primary_token})
        else:
            new_primary = node.primary_token
            missing.append({"field": "type_tag", "domain": f"unknown_tag_{ttag}", "source_token": node.primary_token})

        new_crew = node.crew_template_token
        if node.crew_template_token is not None and node.crew_template_token != 0:
            ct_tbl = identity_map.maps.get("crew_template") or {}
            if node.crew_template_token in ct_tbl:
                new_crew = ct_tbl[node.crew_template_token]
                bump("crew_template_vehicle_link")
            else:
                missing.append({"field": "crew_template_token", "domain": "crew_template", "source_token": node.crew_template_token})

        pool_tbl = identity_map.maps.get("pool") or {}
        new_hist: list[int] = []
        for ptok in node.pool_history:
            if ptok in pool_tbl:
                new_hist.append(pool_tbl[ptok])
                bump("pool_history")
            else:
                missing.append({"field": "pool_history", "domain": "pool", "source_token": ptok})

        if missing:
            rec = {
                "side": side_idx,
                "inst_id": node.inst_id,
                "type_tag": ttag,
                "missing": missing,
            }
            unmapped.append(rec)
            if drop_unmapped_units:
                _collect_subtree_inst_ids(node, dropped_inst_ids)
                dropped_nodes.append({**rec, "reason": "unmapped_identity"})
                return None

        node.nation_key = nation_map.get(node.nation_key, node.nation_key)
        node.branch_key = branch_map.get(node.branch_key, node.branch_key)
        node.service_camo_key = svc_map.get(node.service_camo_key, node.service_camo_key)
        node.primary_token = new_primary
        node.crew_template_token = new_crew
        if not missing:
            node.pool_history = new_hist

        had_children = len(node.children) > 0
        kept_children: list[scenario_toe.ToeNode] = []
        for ch in node.children:
            res = translate_node(ch, side_idx)
            if res is not None:
                kept_children.append(res)
        node.children = kept_children

        if drop_unmapped_units and ttag == 2 and had_children and not node.children:
            dropped_inst_ids.add(node.inst_id)
            dropped_nodes.append({
                "side": side_idx,
                "inst_id": node.inst_id,
                "type_tag": ttag,
                "reason": "empty_formation_after_child_drop",
            })
            return None

        total_out += 1
        return node

    new_sides: list[list[scenario_toe.ToeNode]] = []
    for side_idx in range(2):
        kept_roots: list[scenario_toe.ToeNode] = []
        for root in out_tail.side_trees[side_idx]:
            res = translate_node(root, side_idx)
            if res is not None:
                kept_roots.append(res)
        new_sides.append(kept_roots)
    out_tail.side_trees = (new_sides[0], new_sides[1])

    if unmapped and not drop_unmapped_units:
        raise UnmappedScenarioIdentityError(
            f"{len(unmapped)} scenario node(s) lack host identity mapping in pack {identity_map.pack_id!r}; "
            f"pass --drop-unmapped-units to prune unmapped subtrees",
            unmapped,
        )

    scrubbed_embarkations: list[dict[str, Any]] = []
    if dropped_inst_ids:
        def scrub_node(node: scenario_toe.ToeNode, side_idx: int) -> None:
            if node.main_deploy is not None and node.main_deploy.deploy_mode == 2:
                if node.main_deploy.d4 in dropped_inst_ids:
                    scrubbed_embarkations.append({
                        "side": side_idx,
                        "passenger_inst_id": node.inst_id,
                        "dropped_transport_inst_id": node.main_deploy.d4,
                        "slot": "main",
                    })
                    node.main_deploy.deploy_mode = 0
                    node.main_deploy.d4 = 0
            for idx, sd in enumerate(node.sub_deploys):
                if sd.deploy.deploy_mode == 2 and sd.deploy.d4 in dropped_inst_ids:
                    scrubbed_embarkations.append({
                        "side": side_idx,
                        "passenger_inst_id": node.inst_id,
                        "dropped_transport_inst_id": sd.deploy.d4,
                        "slot": f"sub[{idx}]",
                    })
                    sd.deploy.deploy_mode = 0
                    sd.deploy.d4 = 0
            for ch in node.children:
                scrub_node(ch, side_idx)

        for side_idx in range(2):
            for root in out_tail.side_trees[side_idx]:
                scrub_node(root, side_idx)

    report = {
        "schema": "aio.scenario-rewrite-report.v1",
        "pack_id": identity_map.pack_id,
        "pack_version": identity_map.pack_version,
        "source_title": identity_map.source_title,
        "source_hash": identity_map.source_hash,
        "crosswalk_digest": identity_map.crosswalk_digest,
        "sidecar_role": "audit_only_not_runtime_enforcement",
        "runtime_caveats": [
            "type_tag 9 (support) and type_tag 10 (air support) fall back to native row 1 if the pack is absent; runtime safe-cancel hook coverage applies to proven formation/vehicle/squad/crew boundaries",
        ],
        "nodes_in": total_in,
        "nodes_out": total_out,
        "translations_by_domain": domain_counts,
        "dropped_nodes": dropped_nodes,
        "scrubbed_embarkations": scrubbed_embarkations,
        "meta1_nation_remaps": meta1_report["side_nation_remaps"],
        "reinforcements_preserved": len(out_tail.reinforcements),
    }
    return out_tail, out_meta1, report
