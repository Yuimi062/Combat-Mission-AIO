#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Source-domain CMBS type_tag=3 option-pool capture.

This module owns the capture validation and candidate expansion rules that the
pack producer and the pre-pack closure both need.  It reads only the captured
source pool table: it never applies the pack's host admission rules (grades,
row bindings, host-equivalent substitutions), which stay in ``pack_builder``.

``load_pool_capture`` validates the capture geometry, every candidate's raw
bytes, and the nested-pool edge list.  ``expand_pool_leaves`` walks nested
pools depth-first and returns the leaf candidates exactly as captured, split
into vehicle leaves (child type 4) and non-vehicle leaves (every other child
type).  Those are source identities, not host mappings.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

CMBS_POOL_SLOT_MIN = 1
CMBS_POOL_SLOT_MAX = 124          # in sync with shadow_table.h CMBS_MAX_POOL_SLOT
POOL_CANDIDATE_LIMIT = 8
POOL_CAPTURE_SCHEMA = "cmx2-aio-infantry-reachable/v4"
POOL_CAPTURE_RELATIVE = Path("derived") / "infantry" / "cmbs_reachable_wave27.json"
EQUIPMENT_CAPTURE_RELATIVE = Path("derived") / "infantry" / "cmbs_equipment_wave27.json"


def pool_capture_path(db_dir: Path) -> Path:
    return Path(db_dir) / POOL_CAPTURE_RELATIVE


def _pool_u32(raw: List[Any], offset: int, label: str) -> int:
    if not isinstance(raw, list) or offset < 0 or offset + 4 > len(raw):
        raise ValueError(f"{label} lacks four bytes at offset {offset:#x}")
    chunk = raw[offset:offset + 4]
    if any(isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFF
           for value in chunk):
        raise ValueError(f"{label} has a non-byte value at offset {offset:#x}")
    return int.from_bytes(bytes(chunk), "little", signed=False)


def _pool_i32(raw: List[Any], offset: int, label: str) -> int:
    if not isinstance(raw, list) or offset < 0 or offset + 4 > len(raw):
        raise ValueError(f"{label} lacks four bytes at offset {offset:#x}")
    chunk = raw[offset:offset + 4]
    if any(isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFF
           for value in chunk):
        raise ValueError(f"{label} has a non-byte value at offset {offset:#x}")
    return int.from_bytes(bytes(chunk), "little", signed=True)


def decode_pool_candidate(raw: Any, label: str) -> Dict[str, int]:
    if not isinstance(raw, list) or len(raw) != 0x18:
        raise ValueError(f"{label} must be exactly 24 bytes")
    return {
        "child_type": _pool_u32(raw, 0x00, label),
        "child_token": _pool_u32(raw, 0x04, label),
        "str_id": _pool_u32(raw, 0x08, label),
        "tier": _pool_u32(raw, 0x0C, label),
        "param1": _pool_i32(raw, 0x10, label),
        "param2": _pool_i32(raw, 0x14, label),
    }


def load_pool_capture(path: Path) -> Dict[str, Any]:
    """Validate the captured CMBS type_tag=3 pools, candidate bytes, and edges."""
    with open(path, "r", encoding="utf-8") as stream:
        capture = json.load(stream)
    if capture.get("schema") != POOL_CAPTURE_SCHEMA:
        raise ValueError(f"CMBS pool capture has unexpected schema {capture.get('schema')!r}: {path}")
    if capture.get("source_title") != "CMBS":
        raise ValueError(f"CMBS pool capture has unexpected source title: {path}")
    layout = capture.get("memory_layout")
    if not isinstance(layout, dict):
        raise ValueError(f"CMBS pool capture has no memory_layout: {path}")
    pools = layout.get("type_tag_3_variant_pools")
    if not isinstance(pools, dict):
        raise ValueError(f"CMBS pool capture has no type_tag_3_variant_pools: {path}")
    if pools.get("base") != "0xaf4090" or pools.get("stride") != 0xD0:
        raise ValueError(f"CMBS pool capture geometry differs from the verified source table: {path}")
    if pools.get("candidate_stride") != 0x18 or pools.get("candidate_count_max") != POOL_CANDIDATE_LIMIT:
        raise ValueError(f"CMBS pool capture candidate geometry is unexpected: {path}")
    records = pools.get("records")
    if not isinstance(records, dict):
        raise ValueError(f"CMBS pool capture has no pool records: {path}")
    slots = sorted(int(key) for key in records)
    if slots != list(range(CMBS_POOL_SLOT_MIN, CMBS_POOL_SLOT_MAX + 1)):
        raise ValueError(f"CMBS pool capture slots are not contiguous {CMBS_POOL_SLOT_MIN}..{CMBS_POOL_SLOT_MAX}: {path}")

    normalized_records: Dict[int, Dict[str, Any]] = {}
    for slot in slots:
        record = records[str(slot)]
        if not isinstance(record, dict):
            raise ValueError(f"CMBS pool record {slot} is not an object")
        if record.get("record_identity_domain") != "CMBS type_tag_3_pool_index":
            raise ValueError(f"CMBS pool record {slot} has unexpected identity domain")
        if record.get("status") != "source_captured_not_host_mapped":
            raise ValueError(f"CMBS pool record {slot} has unexpected status {record.get('status')!r}")
        raw = record.get("raw_bytes")
        if not isinstance(raw, list) or len(raw) != 0xD0:
            raise ValueError(f"CMBS pool record {slot} must be exactly 208 bytes")
        if _pool_u32(raw, 0x00, f"pool {slot} header") != slot:
            raise ValueError(f"CMBS pool record {slot} does not carry its own slot index")
        candidates = record.get("active_candidates")
        if not isinstance(candidates, list) or len(candidates) > POOL_CANDIDATE_LIMIT:
            raise ValueError(f"CMBS pool {slot} exceeds the {POOL_CANDIDATE_LIMIT}-candidate bound")
        decoded_candidates = []
        for index, candidate in enumerate(candidates):
            if candidate.get("candidate_index") != index:
                raise ValueError(f"CMBS pool {slot} candidate order is not contiguous at {index}")
            decoded = decode_pool_candidate(candidate.get("raw_bytes"),
                                            f"pool {slot} candidate {index}")
            if decoded["child_type"] > 9:
                raise ValueError(
                    f"CMBS pool {slot} candidate {index} has child_type "
                    f"{decoded['child_type']} outside the loader-bound 0..9 domain")
            if candidate.get("child_type_tag") != decoded["child_type"]:
                raise ValueError(f"CMBS pool {slot} candidate {index} child_type differs from raw bytes")
            if candidate.get("child_target_id") != decoded["child_token"]:
                raise ValueError(f"CMBS pool {slot} candidate {index} child_token differs from raw bytes")
            decoded_candidates.append(decoded)
        normalized_records[slot] = {
            "name_id": _pool_u32(raw, 0x08, f"pool {slot} header"),
            "flags": _pool_u32(raw, 0x0C, f"pool {slot} header"),
            "candidates": decoded_candidates,
            "raw_bytes": raw,
        }

    references = capture.get("type_tag_3_pool_references")
    if not isinstance(references, list):
        raise ValueError(f"CMBS pool capture has no type_tag_3_pool_references: {path}")
    for index, reference in enumerate(references):
        if reference.get("type_tag") != 3:
            raise ValueError(f"CMBS pool reference {index} is not a type_tag 3 edge")
        if reference.get("identity_domain") != "CMBS type_tag_3_pool_index":
            raise ValueError(f"CMBS pool reference {index} has an unexpected identity domain")
        target = reference.get("target_id")
        if isinstance(target, bool) or not isinstance(target, int) or target not in normalized_records:
            raise ValueError(f"CMBS pool reference {index} targets an uncaptured pool {target!r}")
        if not isinstance(reference.get("count"), int) or reference["count"] <= 0:
            raise ValueError(f"CMBS pool reference {index} has an invalid count")
        if not isinstance(reference.get("source_formation_id"), int):
            raise ValueError(f"CMBS pool reference {index} lacks a source formation id")

    edges = capture.get("type_tag_3_pool_edges")
    if not isinstance(edges, list):
        raise ValueError(f"CMBS pool capture has no type_tag_3_pool_edges: {path}")
    expected_edges = set()
    for slot, record in normalized_records.items():
        for index, candidate in enumerate(record["candidates"]):
            if candidate["child_type"] == 3:
                expected_edges.add((slot, index, candidate["child_token"]))
    actual_edges = set()
    edge_targets: Dict[Tuple[int, int], int] = {}
    for index, edge in enumerate(edges):
        parent = edge.get("parent_pool_id")
        candidate_index = edge.get("candidate_index")
        target = edge.get("target_pool_id")
        if any(isinstance(value, bool) or not isinstance(value, int)
               for value in (parent, candidate_index, target)):
            raise ValueError(f"CMBS pool edge {index} has a non-integer field")
        if target not in normalized_records or parent not in normalized_records:
            raise ValueError(f"CMBS pool edge {index} references an uncaptured pool")
        key = (parent, candidate_index)
        if key in actual_edges or key in edge_targets:
            raise ValueError(f"CMBS pool edge {index} duplicates parent {parent} candidate {candidate_index}")
        actual_edges.add(key)
        edge_targets[key] = target
    expected_pairs = {(parent, candidate_index) for parent, candidate_index, _ in expected_edges}
    if actual_edges != expected_pairs:
        missing = sorted(expected_pairs - actual_edges)
        extra = sorted(actual_edges - expected_pairs)
        raise ValueError(f"CMBS pool edges do not match captured type_tag 3 candidates; missing={missing}, extra={extra}")
    for parent, candidate_index, target in expected_edges:
        if edge_targets[(parent, candidate_index)] != target:
            raise ValueError(f"CMBS pool edge target differs at pool {parent} candidate {candidate_index}")
    if len(edge_targets) != len(edges):
        raise ValueError("CMBS pool edge list contains duplicates")

    return {
        "records": normalized_records,
        "references": references,
        "edge_targets": edge_targets,
        "scope": capture.get("scope") if isinstance(capture.get("scope"), dict) else {},
        "path": str(path),
        "document": capture,
    }


def expand_pool_leaves(pool_slot: int,
                       records: Dict[int, Dict[str, Any]],
                       edge_targets: Dict[Tuple[int, int], int],
                       stack: Tuple[int, ...] = (),
                       candidate_path: Tuple[Dict[str, int], ...] = ()) -> Dict[str, List[Dict[str, Any]]]:
    """Expand nested type_tag 3 candidates depth-first and collect vehicle/non-vehicle leaves."""
    if pool_slot in stack:
        raise ValueError(f"CMBS type_tag 3 pool cycle: {' -> '.join(str(item) for item in stack + (pool_slot,))}")
    if pool_slot not in records:
        raise ValueError(f"CMBS type_tag 3 pool {pool_slot} is not captured")
    record = records[pool_slot]
    path = stack + (pool_slot,)
    vehicle_leaves: List[Dict[str, Any]] = []
    non_vehicle_leaves: List[Dict[str, Any]] = []
    for index, candidate in enumerate(record["candidates"]):
        hop = {"pool_slot": pool_slot, "candidate_index": index}
        hops = candidate_path + (hop,)
        if candidate["child_type"] == 4:
            leaf = {
                "source_vehicle_id": candidate["child_token"],
                "child_type": 4,
                "str_id": candidate["str_id"],
                "tier": candidate["tier"],
                "param1": candidate["param1"],
                "param2": candidate["param2"],
                "pool_path": list(path),
                "candidate_path": [dict(item) for item in hops],
            }
            vehicle_leaves.append(leaf)
        elif candidate["child_type"] == 3:
            target = edge_targets.get((pool_slot, index))
            if target is None:
                raise ValueError(f"CMBS pool {pool_slot} candidate {index} is a nested pool without a captured edge")
            if target != candidate["child_token"]:
                raise ValueError(f"CMBS pool {pool_slot} candidate {index} edge target differs from the candidate token")
            nested = expand_pool_leaves(target, records, edge_targets, path, hops)
            vehicle_leaves.extend(nested["vehicle_leaves"])
            non_vehicle_leaves.extend(nested["non_vehicle_leaves"])
        else:
            non_vehicle_leaves.append({
                "child_type": candidate["child_type"],
                "child_token": candidate["child_token"],
                "str_id": candidate["str_id"],
                "tier": candidate["tier"],
                "param1": candidate["param1"],
                "param2": candidate["param2"],
                "pool_path": list(path),
                "candidate_path": [dict(item) for item in hops],
            })
    return {"vehicle_leaves": vehicle_leaves, "non_vehicle_leaves": non_vehicle_leaves}


def expand_capture_slots(records: Dict[int, Dict[str, Any]],
                         edge_targets: Dict[Tuple[int, int], int]) -> Dict[int, Dict[str, List[Dict[str, Any]]]]:
    """Expand every captured slot once so every reader sees one leaf set.

    ``expand_pool_leaves`` is recursive and pure, but a producer that walks all
    slots repeatedly (classification, per-pool reconciliation, subset filtering)
    must not re-derive a leaf set it already walked: two walks of the same
    capture are only equal by accident if the capture is re-read in between.
    The returned map is keyed by every captured slot, including empty pools.
    """
    return {slot: expand_pool_leaves(slot, records, edge_targets)
            for slot in records}
