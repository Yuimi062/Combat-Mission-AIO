#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Convert captured CMBS type_tag=3 pool rows into same-run host candidate rows.

The source capture (``source_pool_catalog``) owns only source identities: each
pool is an ordered list of up to eight ``{child_type, child_token, str_id,
tier, param1, param2}`` candidates, and a candidate may itself be a nested pool
(``child_type 3``).  This producer resolves every captured candidate to the host
entity this *same run* produced, by child_type:

* ``4`` vehicle   -> the finished loader vehicle row for that source vehicle
* ``5`` squad     -> the personnel-group route's squad table slot
* ``6`` team      -> the personnel-group route's crew-template union slot
* ``2`` formation -> the source formation this run registered as a shadow
                     formation (the loader defers the virtual-slot index)
* ``9`` support   -> the producer's support selector union row
* ``3`` nested    -> the nested pool reference itself (never flattened away)

Every candidate stays at its captured position and keeps its identity, Name,
tier and both params.  A pool is ``complete`` only when every captured
candidate has a real same-run row; a candidate without one is recorded as an
explicit blocker and the pool is ``blocked``.  Candidates are never deleted,
zero-filled, renumbered to a host slot, or replaced by the catalog's unverified
host-equivalent pool.  A captured pool with no active candidates is ``empty``
(legal); a pool slot absent from the capture is a capture error, not empty.

The second output, ``loader_projection``, is the row set the existing
``pools.json`` consumer reads (``shadow_pools``/``unmatched_pools`` rows with the
established candidate arrays), extended with three additive arrays for the
domains the current loader does not parse yet: ``formation_candidates``
(child_type 2), ``support_candidates`` (child_type 9) and
``nested_pool_candidates`` (child_type 3).  Every candidate carries its
``candidate_slot`` (captured direct-candidate index), so a loader that accepts
the arrays can write the native 0xD0 record in source order instead of
array-grouped order.  The projection has no ``host_equivalent_pools`` rows: a
pool whose captured candidates cannot all be delivered is blocked, never
substituted.

Output schema: ``aio.cmx2.pool-candidate-rows.v1``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from loader_vehicle_rows import (AIO_LOADER_VEHICLE_SLOT_BAND,  # noqa: E402
                                 build_loader_vehicle_rows)
from source_pool_catalog import (CMBS_POOL_SLOT_MAX,  # noqa: E402
                                 CMBS_POOL_SLOT_MIN, POOL_CANDIDATE_LIMIT,
                                 POOL_CAPTURE_SCHEMA, expand_pool_leaves,
                                 load_pool_capture)

SCHEMA = "aio.cmx2.pool-candidate-rows.v1"


def _stage1_source_rows(root: Path) -> Optional[Dict[int, bytes]]:
    """The stage-1 effective vehicle bytes the loader row check reads.

    This is the same materialization the pack build feeds its own vehicle-row
    check, taken from the run's canonical source catalog beside the DB.  It is
    returned as ``{source_vehicle_id: effective_bytes}`` and stays ``None`` when
    the catalog is absent, so a run without it keeps its previous behaviour
    instead of silently accepting rows.
    """
    catalog = Path(root) / "db" / "sourcerecords" / "cmbs_vehicles.json"
    if not catalog.is_file():
        return None
    from export_materialized_vehicle_records import materialize_vehicle_records
    records = materialize_vehicle_records(catalog)
    return {row["id"]: bytes.fromhex(row["effective_hex"])
            for row in records["rows"]}


PRODUCER = "convert_cmbs_pool_rows.py"
SOURCE_TITLE = "CMBS"
TARGET_TITLE = "CMSF2"
RUNTIME_RECORDS_RELATIVE = Path("derived") / "runtime_cmbs_to_cmsf2.json"

# child_type -> (source identity domain, loader-facing host domain).  A value
# outside the table has no same-run host row and blocks its pool.
CHILD_TYPE_DOMAINS = {
    2: ("CMBS source formation id", "registered_shadow_formation_virtual_slot"),
    3: ("CMBS source pool slot", "nested_cmbs_pool_reference"),
    4: ("CMBS source vehicle id", "loader_vehicle_union_row"),
    5: ("CMBS type_tag_5 squad id", "host_squad_table_index"),
    6: ("CMBS type_tag_6 team id", "host_crew_template_union_row"),
    9: ("CMBS type_tag_9 support id", "host_support_selector_union_row"),
}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_json(path: Path) -> Any:
    with open(path, "r", encoding="utf-8") as stream:
        return json.load(stream)


def _source_names(db_dir: Path) -> List[Dict[str, Any]]:
    path = Path(db_dir) / "dictionaries" / "cmbs_names.json"
    if not path.is_file():
        return []
    document = _load_json(path)
    return document if isinstance(document, list) else []


def _name_text(names: List[Dict[str, Any]], source_name_id: int) -> Optional[str]:
    if isinstance(source_name_id, bool) or not isinstance(source_name_id, int):
        return None
    if 0 <= source_name_id < len(names):
        text = names[source_name_id].get("text")
        if isinstance(text, str) and text:
            return text
    return None


class _Names:
    """Map captured CMBS Name ordinals into the prepared host Name domain."""

    def __init__(self, namespace_dir: Optional[Path], db_dir: Path) -> None:
        self.domain = None
        self.names = _source_names(db_dir)
        if namespace_dir is None:
            return
        from pack_documents import (  # noqa: E402 - reuse the pack's prepared namespace rule
            PoolNameDomain,
            read_pool_name_namespace_catalog,
        )
        namespace = read_pool_name_namespace_catalog(
            Path(db_dir), Path(namespace_dir))
        self.domain = PoolNameDomain(namespace, self.names)

    def map(self, source_name_id: int, label: str) -> Dict[str, Any]:
        if self.domain is None:
            return {
                "source_str_id": source_name_id,
                "str_id": None,
                "str_id_name_route": "not_mapped_no_name_namespace",
                "source_text": _name_text(self.names, source_name_id),
            }
        try:
            mapped = self.domain.map(source_name_id, label)
        except ValueError as exc:
            return {
                "source_str_id": source_name_id,
                "str_id": None,
                "str_id_name_route": "unmapped_source_ordinal",
                "source_text": _name_text(self.names, source_name_id),
                "name_blocker": {"code": "SOURCE_NAME_NOT_IN_PREPARED_NAMESPACE",
                                 "reason": str(exc)},
            }
        return {
            "source_str_id": mapped["source_name_id"],
            "str_id": mapped["host_name_id"],
            "str_id_name_route": mapped["name_route"],
            "source_text": mapped["source_text"],
        }


class _SameRun:
    """The host rows this run produced, indexed by source identity."""

    def __init__(self, *, closure: Optional[Dict[str, Any]],
                 closure_path: Optional[Path],
                 personnel_groups: Optional[Dict[str, Any]],
                 personnel_groups_path: Optional[Path],
                 vehicles: Optional[Dict[str, Any]],
                 vehicle_rows_dir: Optional[Path],
                 support_union: Optional[Dict[str, Any]],
                 support_union_path: Optional[Path],
                 runtime_records: Optional[Dict[str, Any]],
                 runtime_records_path: Optional[Path]) -> None:
        self.closure_path = closure_path
        self.formation_ids: Set[int] = set(
            int(value) for value in (closure or {}).get("formation_ids") or [])
        self.pool_slots: List[int] = sorted(
            {int(value) for value in (closure or {}).get("pool_slots") or []})
        self.pool_candidate_formation_ids: Set[int] = set(
            int(value) for value in (closure or {}).get("pool_candidate_formation_ids") or [])
        self.personnel_groups_path = personnel_groups_path
        self.routes: Dict[Tuple[int, int], Dict[str, Any]] = (
            (personnel_groups or {}).get("routes") or {})
        self.vehicles = vehicles
        self.vehicle_rows_dir = vehicle_rows_dir
        self.support_union_path = support_union_path
        self.support_rows: Dict[int, int] = {}
        if support_union is not None:
            selector_table = support_union.get("selector_table") or {}
            for row in selector_table.get("appended_rows") or []:
                source_id = row.get("source_id")
                union_row = row.get("union_row")
                if (isinstance(source_id, int) and not isinstance(source_id, bool)
                        and isinstance(union_row, int) and not isinstance(union_row, bool)):
                    self.support_rows[source_id] = union_row
        self.runtime_records_path = runtime_records_path
        self.formation_tokens: Dict[int, int] = {}
        for record in (runtime_records or {}).get("records") or []:
            source_id = record.get("source_id")
            source_token = record.get("source_token")
            if (isinstance(source_id, int) and not isinstance(source_id, bool)
                    and isinstance(source_token, int)
                    and not isinstance(source_token, bool)):
                self.formation_tokens[source_id] = source_token

    def formation_member(self, source_formation_id: int) -> bool:
        return source_formation_id in self.formation_ids

    def formation_token(self, source_formation_id: int) -> Optional[int]:
        return self.formation_tokens.get(source_formation_id)

    def vehicle_row(self, source_vehicle_id: int) -> Optional[Dict[str, Any]]:
        if self.vehicles is None:
            return None
        return (self.vehicles.get("rows") or {}).get(source_vehicle_id)

    def vehicle_blocker(self, source_vehicle_id: int) -> Optional[Dict[str, Any]]:
        if self.vehicles is None:
            return None
        return (self.vehicles.get("blockers") or {}).get(source_vehicle_id)

    def route(self, type_tag: int, source_id: int) -> Optional[Dict[str, Any]]:
        return self.routes.get((int(type_tag), int(source_id)))

    def support_row(self, source_support_id: int) -> Optional[int]:
        return self.support_rows.get(source_support_id)


def _blocked(code: str, reason: str, **extra: Any) -> Dict[str, Any]:
    return {"status": "blocked", "blocker": {"code": code, "reason": reason, **extra}}


def _delivered(host_domain: str, **fields: Any) -> Dict[str, Any]:
    return {"status": "delivered", "host_target_domain": host_domain, **fields}


def _identity_domain(child_type: int) -> str:
    entry = CHILD_TYPE_DOMAINS.get(int(child_type))
    return entry[0] if entry is not None else f"unknown child_type {child_type}"


def _candidate_identity(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "child_type": int(row["child_type"]),
        "source_target_id": int(row["child_token"]),
        "source_identity_domain": _identity_domain(row["child_type"]),
        "source_str_id": int(row["str_id"]),
        "tier": int(row["tier"]),
        "param1": int(row["param1"]),
        "param2": int(row["param2"]),
    }


class PoolRowProducer:
    def __init__(self, capture: Dict[str, Any], same_run: _SameRun,
                 names: _Names) -> None:
        self.records: Dict[int, Dict[str, Any]] = capture["records"]
        self.edge_targets: Dict[Tuple[int, int], int] = capture["edge_targets"]
        self.same_run = same_run
        self.names = names
        self._pool_rows: Dict[int, Dict[str, Any]] = {}

    # -- candidate resolution (one domain per child_type) ------------------
    def _resolve_candidate(self, leaf: Dict[str, Any], *,
                           stack: Tuple[int, ...]) -> Dict[str, Any]:
        child_type = int(leaf["child_type"])
        token = int(leaf["child_token"])
        str_mapping = self.names.map(
            int(leaf["str_id"]),
            f"CMBS type_tag_3 source candidate {child_type}:{token} str_id")
        base = {**_candidate_identity(leaf),
                **{key: value for key, value in str_mapping.items()
                   if key != "name_blocker"}}
        name_blocker = str_mapping.get("name_blocker")
        if name_blocker is not None:
            return {**base, **_blocked(
                name_blocker["code"], name_blocker["reason"])}

        if child_type == 4:
            row = self.same_run.vehicle_row(token)
            if row is not None:
                return {**base, **_delivered(
                    CHILD_TYPE_DOMAINS[4][1],
                    source_vehicle_id=token,
                    host_template_vehicle_id=row.get("host_template_vehicle_id"),
                    virtual_slot_index=row.get("virtual_slot_index"),
                    runtime_row_file=row.get("runtime_row_file"),
                    persistent_token=row.get("persistent_token"))}
            blocker = self.same_run.vehicle_blocker(token)
            if blocker is not None:
                return {**base, **_blocked(
                    blocker.get("code", "VEHICLE_ROW_MISSING"),
                    blocker.get("reason")
                    or f"source vehicle {token} has no finished loader row in this run")}
            if self.same_run.vehicles is None:
                return {**base, **_blocked(
                    "VEHICLE_ROWS_NOT_PROVIDED",
                    "no --vehicle-rows-dir was supplied; this run produced no loader vehicle "
                    f"row for source vehicle {token}")}
            return {**base, **_blocked(
                "NO_EMITTED_VEHICLE_ROW",
                f"no loader vehicle row is emitted for source vehicle {token}; the loader "
                "would drop the candidate at load time")}

        if child_type in (5, 6):
            route = self.same_run.route(child_type, token)
            if route is not None and route.get("emittable"):
                return {**base, **_delivered(
                    CHILD_TYPE_DOMAINS[child_type][1],
                    host_target_slot=int(route["host_target_slot"]),
                    host_route=route.get("kind"),
                    host_row_ref=route.get("row_ref"),
                    target_identity_domain=route.get("target_identity_domain"))}
            if route is not None:
                blocker = route.get("blocker") or {}
                return {**base, **_blocked(
                    blocker.get("code") or "UNIT_HOST_ROUTE_MISSING",
                    blocker.get("reason")
                    or f"tag-{child_type} source record {token} has no emittable host route")}
            if self.same_run.personnel_groups_path is None:
                return {**base, **_blocked(
                    "PERSONNEL_GROUP_ROUTES_NOT_PROVIDED",
                    "no --personnel-groups document was supplied; this run produced no "
                    f"tag-{child_type} route for source record {token}")}
            return {**base, **_blocked(
                "UNIT_HOST_ROUTE_MISSING",
                f"tag-{child_type} source record {token} is absent from the run's personnel "
                "group routes; the producer routed no host row for it")}

        if child_type == 2:
            if self.same_run.closure_path is None:
                return {**base, **_blocked(
                    "SAME_RUN_CLOSURE_NOT_PROVIDED",
                    "no --root-closure was supplied; this run's formation set is unknown, so "
                    f"source formation {token} cannot be shown to be registered")}
            if not self.same_run.formation_member(token):
                pool_member = token in self.same_run.pool_candidate_formation_ids
                return {**base, **_blocked(
                    "POOL_CANDIDATE_FORMATION_NOT_IN_CLOSURE",
                    f"source formation {token} is not part of this run's formation closure"
                    + ("; the closure reports the candidate as unresolved"
                       if pool_member else
                       "; the source pool captures a formation the run does not expand"))}
            source_token = self.same_run.formation_token(token)
            if source_token is None:
                return {**base, **_blocked(
                    "SOURCE_FORMATION_TOKEN_MISSING",
                    f"source formation {token} has no runtime source_token in "
                    f"{self.same_run.runtime_records_path}; the loader cannot resolve the "
                    "registered shadow formation")}
            return {**base, **_delivered(
                CHILD_TYPE_DOMAINS[2][1],
                source_formation_id=token,
                source_formation_token=source_token,
                same_run_formation_member=True,
                deferred_resolution=(
                    "the pack emits this source formation's row and the loader resolves "
                    "(source_title, source_formation_token) to its registered shadow formation "
                    "virtual slot; no pack-local slot number is written here"))}

        if child_type == 9:
            route = self.same_run.route(9, token)
            support_row = self.same_run.support_row(token)
            if route is not None and route.get("emittable"):
                return {**base, **_delivered(
                    CHILD_TYPE_DOMAINS[9][1],
                    source_support_id=token,
                    planned_selector_union_row=int(route["host_target_slot"]),
                    support_union_selector_row=support_row,
                    host_route=route.get("kind"),
                    host_row_ref=route.get("row_ref"))}
            if support_row is not None:
                return {**base, **_delivered(
                    CHILD_TYPE_DOMAINS[9][1],
                    source_support_id=token,
                    planned_selector_union_row=None,
                    support_union_selector_row=support_row,
                    host_route="support_union_rows",
                    host_row_ref=(f"{self.same_run.support_union_path}"
                                  "#/selector_table/appended_rows"))}
            if route is not None:
                blocker = route.get("blocker") or {}
                return {**base, **_blocked(
                    blocker.get("code") or "SUPPORT_HOST_ROW_MISSING",
                    blocker.get("reason")
                    or f"tag-9 source support record {token} has no host row")}
            if (self.same_run.personnel_groups_path is None
                    and self.same_run.support_union_path is None):
                return {**base, **_blocked(
                    "SUPPORT_ROWS_NOT_PROVIDED",
                    "neither --personnel-groups nor --support-union-rows was supplied; this "
                    f"run produced no selector row for source support {token}")}
            return {**base, **_blocked(
                "SUPPORT_HOST_ROW_MISSING",
                f"tag-9 source support record {token} is absent from the run's support rows")}

        if child_type == 3:
            target = self._target_slot(leaf)
            if target is None:
                return {**base, **_blocked(
                    "NESTED_POOL_EDGE_MISSING",
                    "the captured nested-pool candidate has no captured edge target")}
            if target in stack:
                return {**base, **_blocked(
                    "NESTED_POOL_CYCLE",
                    "nested pool cycle: " + " -> ".join(str(item) for item in stack + (target,)))}
            target_row = self._build_pool(target, stack)
            if target_row["status"] == "complete":
                return {**base, **_delivered(
                    CHILD_TYPE_DOMAINS[3][1],
                    target_pool_slot=int(target),
                    target_pool_status=target_row["status"],
                    target_pool_candidate_count=len(target_row["direct_candidates"]),
                    deferred_resolution=(
                        "the loader drills into the nested pool's own registered row; this "
                        "candidate is never flattened into the outer pool"))}
            reasons = ", ".join(sorted({item["code"] for item in target_row["block_reasons"]}))
            return {**base, **_blocked(
                "NESTED_POOL_NOT_DELIVERABLE",
                f"nested pool {target} is {target_row['status']}"
                + (f": {reasons}" if reasons else ""))}

        return {**base, **_blocked(
            "CHILD_TYPE_HAS_NO_HOST_ROW_DOMAIN",
            f"child_type {child_type} has no same-run host row domain; the loader would "
            "drop the candidate")}

    def _target_slot(self, leaf: Dict[str, Any]) -> Optional[int]:
        return self.edge_targets.get(
            (int(leaf["pool_slot"]), int(leaf["candidate_index"])))

    # -- per-pool rows -----------------------------------------------------
    def _build_pool(self, slot: int,
                    ancestors: Tuple[int, ...] = ()) -> Dict[str, Any]:
        if slot in ancestors:
            raise ValueError(
                f"CMBS type_tag_3 pool cycle: {ancestors + (slot,)}")
        cached = self._pool_rows.get(slot)
        if cached is not None:
            return cached
        record = self.records[slot]
        row: Dict[str, Any] = {
            "cmbs_pool_slot": slot,
            "source_name_id": int(record["name_id"]),
            "source_name": _name_text(self.names.names, int(record["name_id"])),
            "flags": int(record["flags"]),
            "capture_ref": f"#/memory_layout/type_tag_3_variant_pools/records/{slot}",
            "direct_candidates": [],
            "block_reasons": [],
            "status": "empty",
        }
        if not record["candidates"]:
            self._pool_rows[slot] = row
            return row

        for index, candidate in enumerate(record["candidates"]):
            leaf = {
                "pool_slot": slot,
                "candidate_index": index,
                "child_type": candidate["child_type"],
                "child_token": candidate["child_token"],
                "str_id": candidate["str_id"],
                "tier": candidate["tier"],
                "param1": candidate["param1"],
                "param2": candidate["param2"],
            }
            resolution = self._resolve_candidate(leaf, stack=ancestors + (slot,))
            entry = {
                "candidate_index": index,
                "candidate_slot": index,
                **resolution,
                "pool_path": [slot],
                "candidate_path": [{"pool_slot": slot, "candidate_index": index}],
            }
            row["direct_candidates"].append(entry)
            if resolution["status"] != "delivered":
                blocker = resolution["blocker"]
                row["block_reasons"].append({
                    "candidate_index": index,
                    "child_type": int(candidate["child_type"]),
                    "source_target_id": int(candidate["child_token"]),
                    "code": blocker["code"],
                    "reason": blocker["reason"],
                })

        row["status"] = "complete" if not row["block_reasons"] else "blocked"
        row["expanded_candidates"] = self._expanded_rows(slot, ())
        self._pool_rows[slot] = row
        return row

    def _expanded_rows(self, slot: int,
                       ancestors: Tuple[int, ...]) -> List[Dict[str, Any]]:
        """Legacy pre-expanded view in unified depth-first captured order.

        The recursive walk itself is ``source_pool_catalog.expand_pool_leaves``;
        this method only re-merges its vehicle/non-vehicle leaf lists into the
        single captured order and resolves each leaf against the same-run rows.
        ``direct_candidates`` above keeps the unflattened nesting, so the two
        views cannot disagree about a candidate's resolution.
        """
        if slot in ancestors:
            raise ValueError(
                f"CMBS type_tag_3 pool cycle: {ancestors + (slot,)}")
        try:
            leaves = expand_pool_leaves(slot, self.records, self.edge_targets)
        except ValueError as exc:
            return [{
                "candidate_slot": 0,
                "child_type": None,
                "source_target_id": None,
                "status": "blocked",
                "blocker": {"code": "SOURCE_POOL_EXPANSION_FAILED", "reason": str(exc)},
                "pool_path": [slot],
                "candidate_path": [],
            }]
        combined = list(leaves["vehicle_leaves"]) + list(leaves["non_vehicle_leaves"])

        def order_key(leaf: Dict[str, Any]) -> Tuple[Tuple[int, int], ...]:
            return tuple((int(hop["pool_slot"]), int(hop["candidate_index"]))
                         for hop in leaf["candidate_path"])

        combined.sort(key=order_key)
        rows: List[Dict[str, Any]] = []
        for leaf in combined:
            child_type = int(leaf["child_type"])
            token = (int(leaf["source_vehicle_id"]) if child_type == 4
                     else int(leaf["child_token"]))
            last_hop = leaf["candidate_path"][-1]
            candidate = {
                "pool_slot": int(last_hop["pool_slot"]),
                "candidate_index": int(last_hop["candidate_index"]),
                "child_type": child_type,
                "child_token": token,
                "str_id": int(leaf["str_id"]),
                "tier": int(leaf["tier"]),
                "param1": int(leaf["param1"]),
                "param2": int(leaf["param2"]),
            }
            resolved = self._resolve_candidate(
                candidate, stack=tuple(int(item) for item in leaf["pool_path"]))
            rows.append({
                "candidate_slot": len(rows),
                **_candidate_identity(candidate),
                "source_str_id": int(leaf["str_id"]),
                "tier": int(leaf["tier"]),
                "param1": int(leaf["param1"]),
                "param2": int(leaf["param2"]),
                **{key: value for key, value in resolved.items()
                   if key not in ("source_str_id", "tier", "param1", "param2")},
                "pool_path": list(leaf["pool_path"]),
                "candidate_path": [dict(hop) for hop in leaf["candidate_path"]],
            })
        return rows

    # -- document ----------------------------------------------------------
    def build(self, slots: Sequence[int], *,
              nested_required_by: Optional[Dict[int, List[int]]] = None) -> Dict[str, Any]:
        for slot in slots:
            self._build_pool(int(slot))
        pools = [self._pool_rows[int(slot)] for slot in slots]
        if nested_required_by:
            for pool in pools:
                owners = nested_required_by.get(int(pool["cmbs_pool_slot"]))
                if owners:
                    pool["required_by_nested_pool_of"] = sorted(owners)
        summary = {
            "pool_count": len(pools),
            "complete": sum(1 for row in pools if row["status"] == "complete"),
            "blocked": sum(1 for row in pools if row["status"] == "blocked"),
            "empty": sum(1 for row in pools if row["status"] == "empty"),
            "candidate_count": sum(len(row["direct_candidates"]) for row in pools),
            "delivered_candidate_count": sum(
                1 for row in pools for candidate in row["direct_candidates"]
                if candidate["status"] == "delivered"),
            "blocked_candidate_count": sum(
                1 for row in pools for candidate in row["direct_candidates"]
                if candidate["status"] != "delivered"),
            "by_child_type": {
                str(child_type): sum(
                    1 for row in pools for candidate in row["direct_candidates"]
                    if int(candidate["child_type"]) == child_type)
                for child_type in sorted({
                    int(candidate["child_type"])
                    for row in pools for candidate in row["direct_candidates"]})},
            "blocked_reason_counts": dict(sorted(
                Counter(reason["code"]
                        for row in pools for reason in row["block_reasons"]).items())),
        }
        return {
            "schema": SCHEMA,
            "producer": PRODUCER,
            "source_title": SOURCE_TITLE,
            "target_title": TARGET_TITLE,
            "policy": {
                "rule": (
                    "one captured candidate row per source option, at its captured position, "
                    "resolved by child_type to the host row this same run produced; a "
                    "candidate without a real same-run row blocks its pool"),
                "empty_vs_missing": (
                    "a captured pool with zero active candidates is empty; a pool slot absent "
                    "from the capture is a capture error, never an empty pool"),
                "nested_pools": (
                    "child_type 3 stays a nested pool reference; its own row is produced "
                    "recursively and the candidate is never flattened into the outer pool"),
                "no_substitution": (
                    "host_equivalent_pools are not used as a candidate fallback; the pool is "
                    "blocked instead"),
                "name_domain": (
                    "source Name ordinals stay in source_str_id; str_id is the prepared host "
                    "ordinal when a name namespace was supplied"),
            },
            "source_capture": {
                "schema": POOL_CAPTURE_SCHEMA,
                "records": len(self.records),
                "slot_range": [CMBS_POOL_SLOT_MIN, CMBS_POOL_SLOT_MAX],
                "candidate_limit": POOL_CANDIDATE_LIMIT,
                "path": None,
            },
            "same_run_inputs": self._same_run_summary(),
            "pools": pools,
            "summary": summary,
        }

    def _same_run_summary(self) -> Dict[str, Any]:
        same = self.same_run
        return {
            "root_closure": ({
                "path": str(same.closure_path),
                "sha256": _sha256(same.closure_path),
                "formation_count": len(same.formation_ids),
                "pool_slots": same.pool_slots,
            } if same.closure_path is not None else None),
            "personnel_groups": ({
                "path": str(same.personnel_groups_path),
                "sha256": _sha256(same.personnel_groups_path),
                "route_count": len(same.routes),
            } if same.personnel_groups_path is not None else None),
            "vehicle_rows": ({
                "rows_dir": str(same.vehicle_rows_dir),
                "row_count": len((same.vehicles or {}).get("rows") or {}),
                "blocker_count": len((same.vehicles or {}).get("blockers") or {}),
            } if same.vehicle_rows_dir is not None else None),
            "support_union_rows": ({
                "path": str(same.support_union_path),
                "sha256": _sha256(same.support_union_path),
                "selector_rows": len(same.support_rows),
            } if same.support_union_path is not None else None),
            "runtime_records": ({
                "path": str(same.runtime_records_path),
                "sha256": _sha256(same.runtime_records_path),
                "source_formation_tokens": len(same.formation_tokens),
            } if same.runtime_records_path is not None else None),
        }

    # -- loader-facing projection -----------------------------------------
    def loader_projection(self, document: Dict[str, Any]) -> Dict[str, Any]:
        if self.names.domain is None:
            return {
                "schema": "aio.pool_remap.v2",
                "producer": PRODUCER,
                "source_title": SOURCE_TITLE,
                "status": "UNAVAILABLE_NO_NAME_NAMESPACE",
                "reason": (
                    "the loader requires a host str_id for every nonzero source Name ordinal; "
                    "pass --names-resource-dir with this run's name_namespace.json to emit the "
                    "loader-facing projection"),
                "host_equivalent_pools": [],
                "superseded_host_equivalent_pools": [],
                "shadow_pools": [],
                "unmatched_pools": [],
                "semantic_only_pools": [],
                "empty_pools": [],
            }
        shadow_rows: List[Dict[str, Any]] = []
        blocked_rows: List[Dict[str, Any]] = []
        empty_rows: List[Dict[str, Any]] = []
        for pool in document["pools"]:
            slot = int(pool["cmbs_pool_slot"])
            if pool["status"] == "empty":
                empty_rows.append({
                    "cmbs_pool_slot": slot,
                    "shadow_pool_slot": 9000 + slot,
                    "status": "EMPTY_POOL",
                    "capture_ref": pool["capture_ref"],
                })
                continue
            if pool["status"] == "blocked":
                blocked_rows.append({
                    "cmbs_pool_slot": slot,
                    "shadow_pool_slot": 9000 + slot,
                    "status": "UNMATCHED",
                    "reason_code": "SOURCE_CANDIDATES_NOT_DELIVERABLE",
                    "reason": (
                        "at least one captured source candidate has no real same-run host row; "
                        "the pool is not registered and is not replaced by a host-equivalent "
                        "substitution"),
                    "capture_ref": pool["capture_ref"],
                    "source_candidate_count": len(pool["direct_candidates"]),
                    "block_reasons": pool["block_reasons"],
                    "excluded_candidates": [
                        {
                            "candidate_index": candidate["candidate_index"],
                            "child_type": int(candidate["child_type"]),
                            "source_target_id": int(candidate["source_target_id"]),
                            "exclusion_reason": candidate["blocker"]["code"],
                            "exclusion_detail": candidate["blocker"]["reason"],
                        }
                        for candidate in pool["direct_candidates"]
                        if candidate["status"] != "delivered"],
                    "runtime_effect": (
                        "NO_POOL_REGISTERED; formations that reference this cmbs_pool_slot are "
                        "blocked, never substituted by an unverified host-equivalent pool"),
                })
                continue
            direct = pool["direct_candidates"]
            name_mapping = self.names.map(
                int(pool["source_name_id"]),
                f"CMBS type_tag_3 pool {slot} name_id")
            if name_mapping.get("name_blocker") is not None:
                blocked_rows.append({
                    "cmbs_pool_slot": slot,
                    "shadow_pool_slot": 9000 + slot,
                    "status": "UNMATCHED",
                    "reason_code": "SOURCE_NAME_NOT_IN_PREPARED_NAMESPACE",
                    "reason": name_mapping["name_blocker"]["reason"],
                    "capture_ref": pool["capture_ref"],
                    "source_candidate_count": len(direct),
                    "block_reasons": [{
                        "candidate_index": None,
                        "child_type": None,
                        "source_target_id": int(pool["source_name_id"]),
                        "code": name_mapping["name_blocker"]["code"],
                        "reason": name_mapping["name_blocker"]["reason"],
                    }],
                    "excluded_candidates": [],
                    "runtime_effect": "NO_POOL_REGISTERED; pool Name cannot be emitted",
                })
                continue
            shadow_rows.append({
                "cmbs_pool_slot": slot,
                "shadow_pool_slot": 9000 + slot,
                "captured_name_id": pool["source_name_id"],
                "name_id": name_mapping["str_id"],
                "name_domain": {
                    "name_route": name_mapping.get("str_id_name_route"),
                    "host_name_id": name_mapping.get("str_id"),
                },
                "name": name_mapping.get("source_text") or pool["source_name"],
                "flags": pool["flags"],
                "capture_ref": pool["capture_ref"],
                "candidates": [
                    self._vehicle_candidate(candidate) for candidate in direct
                    if int(candidate["child_type"]) == 4],
                "personnel_candidates": [
                    self._personnel_candidate(candidate) for candidate in direct
                    if int(candidate["child_type"]) in (5, 6)],
                "formation_candidates": [
                    self._formation_candidate(candidate) for candidate in direct
                    if int(candidate["child_type"]) == 2],
                "support_candidates": [
                    self._support_candidate(candidate) for candidate in direct
                    if int(candidate["child_type"]) == 9],
                "nested_pool_candidates": [
                    self._nested_candidate(candidate) for candidate in direct
                    if int(candidate["child_type"]) == 3],
                "source_candidate_count": len(direct),
                "delivery_status": "SOURCE_CANDIDATES_COMPLETE",
                "loader_extension": {
                    "formation_candidates": (
                        "child_type 2; loader resolves source_formation_token to the registered "
                        "shadow formation virtual slot after every pack's formations load"),
                    "support_candidates": (
                        "child_type 9; loader resolves source_support_id through "
                        "ResolvePersonnelSupportSelectorUnionRow after "
                        "PreparePersonnelSupportUnionRows"),
                    "nested_pool_candidates": (
                        "child_type 3; loader keeps child_token = target_pool_slot and requires "
                        "that nested pool to be registered; candidates are not pre-expanded"),
                    "candidate_slot": (
                        "captured direct-candidate index; write the native 0xD0 candidate "
                        "array in this order so source order survives"),
                },
            })
        return {
            "schema": "aio.pool_remap.v2",
            "producer": PRODUCER,
            "source_title": SOURCE_TITLE,
            "host_equivalent_pools": [],
            "superseded_host_equivalent_pools": [],
            "shadow_pools": shadow_rows,
            "unmatched_pools": blocked_rows,
            "semantic_only_pools": [],
            "empty_pools": empty_rows,
        }

    def _vehicle_candidate(self, candidate: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "child_type": 4,
            "candidate_slot": candidate["candidate_index"],
            "source_vehicle_id": int(candidate["source_target_id"]),
            "source_str_id": candidate["source_str_id"],
            "str_id": candidate["str_id"],
            "str_id_name_route": candidate.get("str_id_name_route"),
            "tier": int(candidate["tier"]),
            "param1": int(candidate["param1"]),
            "param2": int(candidate["param2"]),
            "host_template_vehicle_id": candidate.get("host_template_vehicle_id"),
            "deliverable": True,
            "loader_deliverable": True,
            "runtime_ready": False,
            "runtime_verified": False,
        }

    def _personnel_candidate(self, candidate: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "child_type": int(candidate["child_type"]),
            "candidate_slot": candidate["candidate_index"],
            "source_target_id": int(candidate["source_target_id"]),
            "source_str_id": candidate["source_str_id"],
            "str_id": candidate["str_id"],
            "str_id_name_route": candidate.get("str_id_name_route"),
            "tier": int(candidate["tier"]),
            "param1": int(candidate["param1"]),
            "param2": int(candidate["param2"]),
            "host_target_slot": candidate.get("host_target_slot"),
            "host_route": candidate.get("host_route"),
            "host_row_ref": candidate.get("host_row_ref"),
            "deliverable": True,
            "runtime_ready": False,
            "runtime_verified": False,
        }

    def _formation_candidate(self, candidate: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "child_type": 2,
            "candidate_slot": candidate["candidate_index"],
            "source_formation_id": int(candidate["source_target_id"]),
            "source_formation_token": candidate.get("source_formation_token"),
            "source_str_id": candidate["source_str_id"],
            "str_id": candidate["str_id"],
            "str_id_name_route": candidate.get("str_id_name_route"),
            "tier": int(candidate["tier"]),
            "param1": int(candidate["param1"]),
            "param2": int(candidate["param2"]),
            "same_run_formation_member": True,
            "deliverable": True,
            "runtime_ready": False,
            "runtime_verified": False,
        }

    def _support_candidate(self, candidate: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "child_type": 9,
            "candidate_slot": candidate["candidate_index"],
            "source_support_id": int(candidate["source_target_id"]),
            "source_str_id": candidate["source_str_id"],
            "str_id": candidate["str_id"],
            "str_id_name_route": candidate.get("str_id_name_route"),
            "tier": int(candidate["tier"]),
            "param1": int(candidate["param1"]),
            "param2": int(candidate["param2"]),
            "planned_selector_union_row": candidate.get("planned_selector_union_row"),
            "support_union_selector_row": candidate.get("support_union_selector_row"),
            "deliverable": True,
            "runtime_ready": False,
            "runtime_verified": False,
        }

    def _nested_candidate(self, candidate: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "child_type": 3,
            "candidate_slot": candidate["candidate_index"],
            "target_pool_slot": int(candidate["target_pool_slot"]),
            "target_pool_status": candidate.get("target_pool_status"),
            "source_str_id": candidate["source_str_id"],
            "str_id": candidate["str_id"],
            "str_id_name_route": candidate.get("str_id_name_route"),
            "tier": int(candidate["tier"]),
            "param1": int(candidate["param1"]),
            "param2": int(candidate["param2"]),
            "deliverable": True,
            "runtime_ready": False,
            "runtime_verified": False,
        }


def build_document(*, db_dir: Path, capture: Dict[str, Any],
                   closure_path: Optional[Path],
                   personnel_groups_path: Optional[Path],
                   vehicle_rows_dir: Optional[Path],
                   support_union_path: Optional[Path],
                   name_namespace_dir: Optional[Path],
                   runtime_records_path: Optional[Path],
                   pool_slots: Optional[Sequence[int]],
                   host_exe: Optional[Path] = None,
                   identity_registry_path: Optional[Path] = None,
                   pack_id: Optional[str] = None,
                   cache_dir: Optional[Path] = None) -> Dict[str, Any]:
    closure = _load_json(closure_path) if closure_path is not None else None
    personnel_groups = None
    if personnel_groups_path is not None:
        from pack_documents import read_personnel_group_rows  # noqa: E402 - reuse the pack's route reader
        personnel_groups = read_personnel_group_rows(personnel_groups_path)
    vehicles = None
    if vehicle_rows_dir is not None:
        # The loader row check compares each row's recorded smoke seed against
        # the stage-1 source bytes and against the row's own +0x2434/+0x2438, so
        # the source rows have to be supplied here exactly as the pack build
        # supplies them.  Without them every row reports
        # VEHICLE_ROW_SOURCE_RECORD_MISSING and the pool candidates those rows
        # back stay blocked, which the pack then refuses as an unusable pool.
        vehicles = build_loader_vehicle_rows(
            Path(db_dir).parent, SOURCE_TITLE,
            slot_band=AIO_LOADER_VEHICLE_SLOT_BAND, rows_dir=vehicle_rows_dir,
            source_rows_by_id=_stage1_source_rows(Path(db_dir).parent))
    support_union = (_load_json(support_union_path)
                     if support_union_path is not None else None)
    runtime_records = None
    if runtime_records_path is None:
        from pack_runtime_context import DerivedCacheContext

        candidate = DerivedCacheContext(
            Path(db_dir), cache_dir=cache_dir
        ).runtime_read_path("cmbs")
        runtime_records_path = candidate if candidate.is_file() else None
    if runtime_records_path is not None:
        runtime_records = _load_json(runtime_records_path)
    same_run = _SameRun(
        closure=closure, closure_path=closure_path,
        personnel_groups=personnel_groups,
        personnel_groups_path=personnel_groups_path,
        vehicles=vehicles, vehicle_rows_dir=vehicle_rows_dir,
        support_union=support_union, support_union_path=support_union_path,
        runtime_records=runtime_records,
        runtime_records_path=runtime_records_path)
    names = _Names(name_namespace_dir, db_dir)
    producer = PoolRowProducer(capture, same_run, names)
    if pool_slots is None:
        requested = same_run.pool_slots or list(
            range(CMBS_POOL_SLOT_MIN, CMBS_POOL_SLOT_MAX + 1))
    else:
        requested = sorted({int(slot) for slot in pool_slots})
    missing = [slot for slot in requested
               if slot < CMBS_POOL_SLOT_MIN or slot > CMBS_POOL_SLOT_MAX]
    if missing:
        raise ValueError(
            f"pool slots outside {CMBS_POOL_SLOT_MIN}..{CMBS_POOL_SLOT_MAX}: {missing}")
    absent = [slot for slot in requested if slot not in capture["records"]]
    if absent:
        raise ValueError(f"requested pool slots are absent from the capture: {absent}")
    # A nested candidate cannot be consumed unless the loader also registers the
    # nested pool's own row, so every target pool a requested row drills into is
    # part of the same batch.  The map records which requested pools need it.
    slots: Set[int] = set(requested)
    nested_required_by: Dict[int, List[int]] = {}
    pending = [(slot, slot) for slot in requested]
    while pending:
        slot, owner = pending.pop()
        for index, candidate in enumerate(capture["records"][slot]["candidates"]):
            if int(candidate["child_type"]) != 3:
                continue
            target = capture["edge_targets"].get((slot, index))
            if target is None or target in slots:
                if target is not None:
                    nested_required_by.setdefault(target, [])
                    if owner not in nested_required_by[target]:
                        nested_required_by[target].append(owner)
                continue
            slots.add(target)
            nested_required_by.setdefault(target, [])
            if owner not in nested_required_by[target]:
                nested_required_by[target].append(owner)
            pending.append((target, owner))
    ordered_slots = sorted(slots)
    document = producer.build(ordered_slots, nested_required_by=nested_required_by)
    document["summary"]["requested_pool_slots"] = requested
    document["summary"]["nested_required_pool_slots"] = sorted(
        set(ordered_slots) - set(requested))
    document["source_capture"]["path"] = capture["path"]
    projection = producer.loader_projection(document)
    shadow_pools = projection.get("shadow_pools") or []
    if shadow_pools:
        from pack_wire_identity import DEFAULT_HOST_EXE, WireIdentityLedger, read_native_host_tokens  # noqa: E402
        resolved_host_exe = Path(host_exe) if host_exe is not None else DEFAULT_HOST_EXE
        ordered_pool_slots = sorted({int(row["cmbs_pool_slot"]) for row in shadow_pools})
        native_pool_tokens = read_native_host_tokens(resolved_host_exe, "pool")
        if identity_registry_path is not None:
            ledger = WireIdentityLedger.load(identity_registry_path)
            alloc_map = ledger.allocate(
                "pool",
                pack_id or "aio_cmbs_runtime",
                [str(slot) for slot in ordered_pool_slots],
                host_exe=resolved_host_exe,
                native_tokens=native_pool_tokens,
                commit=True,
                retire_missing=False,
            )
            ledger.save(identity_registry_path)
            pool_tokens = {slot: int(alloc_map[str(slot)]) for slot in ordered_pool_slots}
        else:
            blocked_pool = set(native_pool_tokens)
            pool_tokens = {}
            cursor = 16384
            for slot in ordered_pool_slots:
                while cursor in blocked_pool or cursor == 0x8000:
                    cursor += 1
                if cursor > 0x7FFF:
                    raise ValueError("pool permanent persistent_token domain exhausted [16384, 32767]")
                pool_tokens[slot] = cursor
                blocked_pool.add(cursor)
                cursor += 1
        for row in shadow_pools:
            row["persistent_token"] = pool_tokens[int(row["cmbs_pool_slot"])]
        for pool_entry in document.get("pools") or []:
            slot = pool_entry.get("cmbs_pool_slot")
            if slot in pool_tokens:
                pool_entry["persistent_token"] = pool_tokens[int(slot)]
    document["loader_projection"] = projection
    return document


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=("Convert captured CMBS tag3 pool candidates into the host rows this same "
                     "run produced, preserving every source candidate or blocking the pool "
                     "explicitly."))
    parser.add_argument("--db-dir", type=Path, default=Path("db"),
                        help="database root holding derived/infantry/cmbs_reachable_wave27.json")
    parser.add_argument("--root-closure", type=Path,
                        help="same-run root_closure.json whose pool_slots define the batch")
    parser.add_argument("--pool", type=int, action="append",
                        help="pool slot to convert (repeatable; default: closure pool_slots)")
    parser.add_argument("--personnel-groups", type=Path,
                        help="same-run group_routes.json (type 5/6/9 routes)")
    parser.add_argument("--vehicle-rows-dir", type=Path,
                        help="same-run finished <title>_<id>_row.json directory")
    parser.add_argument("--support-union-rows", type=Path,
                        help="same-run tag9_support_union_rows.json")
    parser.add_argument("--names-resource-dir", type=Path,
                        help="same-run name_namespace directory (name_namespace.json)")
    parser.add_argument("--runtime-records", type=Path,
                        help="source runtime records carrying source_id -> source_token "
                             "(default: <db-dir>/derived/runtime_cmbs_to_cmsf2.json)")
    parser.add_argument("--cache-dir", type=Path, default=None,
                        help="working cache directory holding runtime_cmbs_to_cmsf2.json")
    parser.add_argument("--host-exe", type=Path, default=None,
                        help="CMSF2 executable for native pool wire-token collision check")
    parser.add_argument("--identity-registry", type=Path, default=None,
                        help="permanent wire identity ledger JSON shared across pack stages")
    parser.add_argument("--pack-id", type=str, default="aio_cmbs_runtime",
                        help="pack_id owner recorded in --identity-registry")
    parser.add_argument("--out", type=Path, required=True,
                        help="output aio.cmx2.pool-candidate-rows.v1 JSON")
    parser.add_argument("--indent", type=int, default=2,
                        help="JSON indentation (default: 2)")
    args = parser.parse_args(argv)

    capture_path = Path(args.db_dir) / "derived" / "infantry" / "cmbs_reachable_wave27.json"
    if not capture_path.is_file():
        raise SystemExit(f"CMBS pool capture is missing: {capture_path}")
    capture = load_pool_capture(capture_path)
    document = build_document(
        db_dir=Path(args.db_dir), capture=capture,
        closure_path=args.root_closure,
        personnel_groups_path=args.personnel_groups,
        vehicle_rows_dir=args.vehicle_rows_dir,
        support_union_path=args.support_union_rows,
        name_namespace_dir=args.names_resource_dir,
        runtime_records_path=args.runtime_records,
        pool_slots=args.pool,
        host_exe=args.host_exe,
        identity_registry_path=args.identity_registry,
        pack_id=args.pack_id,
        cache_dir=args.cache_dir)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as stream:
        json.dump(document, stream, indent=args.indent, sort_keys=False)
        stream.write("\n")

    summary = document["summary"]
    projection = document["loader_projection"]
    print(json.dumps({
        "schema": document["schema"],
        "out": str(args.out),
        "pool_count": summary["pool_count"],
        "complete": summary["complete"],
        "blocked": summary["blocked"],
        "empty": summary["empty"],
        "candidate_count": summary["candidate_count"],
        "delivered_candidate_count": summary["delivered_candidate_count"],
        "blocked_reason_counts": summary["blocked_reason_counts"],
        "by_child_type": summary["by_child_type"],
        "shadow_pools": len(projection["shadow_pools"]),
        "blocked_pools": len(projection["unmatched_pools"]),
        "host_equivalent_pools": len(projection["host_equivalent_pools"]),
    }, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
