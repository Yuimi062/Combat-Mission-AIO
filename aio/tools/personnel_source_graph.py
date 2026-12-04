#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Typed personnel source graph for the root-driven CMBS -> CMSF2 closure.

The graph is built from the captured source records that
``closure_source_catalog.ClosureSourceCatalog`` already exposes plus the typed
needs of the root closure (``root_closure.compute_runtime_root_closure``).  It
is the callable form of the source chain

    root formation -> type-2 sub-formation / type-3 option pool
                  -> type-5 squad -> type-6 team
                  -> type-4 vehicle -> crew template
                  -> SoldierTemplate -> profile / D38 / D40 / Ammo packet
                  -> appearance result (only with an explicit context)

and nothing more: the graph never adds a leaf that the closure did not reach.

Identity domains stay separate:

* ``crew_template`` is the type-tag 4 / type-tag 3 slot ``param1`` team-row
  (crew-view) index -- it is not a SoldierTemplate id;
* ``soldier_template`` is the captured 0x18-stride reader-row index
  (``0x00C41D14 + index*0x18``, the same physical rows whose +0x04 window the
  crew view reads), used by team member slots and crew slots alike;
* profile definitions, weapon definitions 38/40, source Ammo row ids (the
  D38 ``+0x18`` and D40 ``+0x00`` pair ids index the CMBS.Ammo row domain;
  there is no distinct Packet_SoldierAmmo table), appearance results and every
  CMSF2 target row keep their own domains.

The graph is root scoped: the closure's typed needs are filtered to the
requested roots before any squad, team, crew template or SoldierTemplate is
collected, so a closure computed for several roots can never carry one root's
exclusive dependency into another root's slice.  A dependency shared by
several roots keeps every owner the closure recorded.  Each kept need keeps
its full ``root_formation_ids`` / ``source_targets`` lists.

Host readiness never truncates a source need.  A missing host row, an unmapped
Ammo packet or an unallocated target profile/appearance row is recorded as a
``host_gaps`` entry on the same source node; the source node and its edges stay
in the graph.  When the current producer artifacts are supplied -- the private
D40 / D38 / crew-definition / profile rows, the appearance private-row identity
map and the pool extractor's explicit pool crew rows -- their real target
references are recorded on the source node instead.  A D38-window Ammo request
binds only through the private D38 payload's own ``+0x18/+0x20`` consumer pair
(the bytes the native readers receive), verified against the allocator's
binding record and scoped to the source weapon-set identity and request slot;
the D40 and smallarm literals are never borrowed for it.  A *missing* artifact is
reported as ``*_MAPPING_NOT_PROVIDED`` (the target was not provided in this
run) and never as a proven-absent target.  A missing *capture* (for example a
crew view that was never read for a required crew template) is an explicit
``unresolved`` boundary with its own code; it is never replaced by an invented
record and it never hides the records that were captured.

The emitted ``nodes`` / ``node_updates`` / ``edges`` use exactly the shape
``deps_resolver.merge_personnel_dependency_slice`` consumes; per-template and
per-crew deltas are cut from the same graph.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

SCHEMA = "aio.cmx2.personnel-source-graph.v1"
TEMPLATE_DELTA_SCHEMA = "aio.cmx2.personnel-source-template-graph.v1"
CREW_DELTA_SCHEMA = "aio.cmx2.personnel-source-crew-graph.v1"

SOLDIER_TEMPLATE_DOMAIN = (
    "CMBS SoldierTemplate index (0x00C41D14 + index*0x18; the +0x04 window is "
    "the captured consumer slice, the same rows the crew view reads)")
CREW_TEMPLATE_DOMAIN = (
    "CMBS team-row / crew-view index (type-tag 4 or type-tag 3 slot param1)")

IDENTITY_DOMAINS: Dict[str, str] = {
    "squad": "CMBS type_tag_5 squad index",
    "team": "CMBS type_tag_6 team index",
    "soldier_template": SOLDIER_TEMPLATE_DOMAIN,
    "crew_template": CREW_TEMPLATE_DOMAIN,
    "profile_definition": "CMBS profile_definition_index",
    "weapon_definition_38": "CMBS weapon_definition_38_id",
    "weapon_definition_40": "CMBS weapon_definition_40_id",
    "ammo_packet": ("CMBS.Ammo row index (D38 +0x18 / D40 +0x00 pair ids; no "
                    "distinct Packet_SoldierAmmo table)"),
    "appearance_result": "CMBS FF0 appearance result ID",
    "appearance_condition": "CMBS primary weapon kind-0 index",
    "host_profile": "CMSF2 personnel profile definition index",
    "host_appearance": "CMSF2 appearance row index",
    "host_ammo": "CMSF2 Ammo table index",
}

# Node types shared with the legacy template-259 slice so that a merge of both
# documents cannot report a conflicting node identity.
_EXISTING_NODE_TYPES = {
    "squad": "source_squad_record",
    "team": "source_team_record",
    "soldier_template": "source_soldier_template",
    "profile_definition": "source_personnel_profile",
    "appearance_result": "source_appearance_result",
    "context": "offline_personnel_context",
}

# ---------------------------------------------------------------------------
# Source record locations and optional target artifacts
# ---------------------------------------------------------------------------

# The exact indexed expressions the captured native readers use.  They are
# quoted from the captured geometry (``cmbs_reachable_wave27`` memory_layout)
# and the source modules reading the same tables; they locate the record a
# source need names, never a row layout or a capacity beyond the captured
# window.
SOLDIER_TEMPLATE_READER_BASE = 0x00C41D14
SOLDIER_TEMPLATE_READER_STRIDE = 0x18
PROFILE_ROW_BASE = 0x00B62870
PROFILE_ROW_STRIDE = 0x3C4
D38_CONSUMER_BASE = 0x00B66CB4
D38_CONSUMER_STRIDE = 0x38
D40_CONSUMER_BASE = 0x00B63B54
D40_CONSUMER_STRIDE = 0x40
AMMO_ROW_BASE = 0x00C047F0
AMMO_ROW_STRIDE = 0x6C
ROLE_TABLE_BASE = 0x00B7C16C
ROLE_TABLE_STRIDE = 0x6C
ROLE_TABLE_ANALYZED_ROWS = 32
TEAM_ROW_BASE = 0x00B88890
TEAM_ROW_STRIDE = 0x54
TEAM_CREW_VIEW_OFFSET = 0x04

PRIVATE_ROWS_SCHEMA = "aio.private-personnel-d40-crew-rows.v1"
# The crew-definition +0x10 weapon-set field carries this tag instead of a host
# row index for a converted source D38 row: 0x46000000 | allocator ordinal.
# ShadowTable resolves it to the union row the D38 union installer appended;
# the low 24 bits are never a native row index.
PRIVATE_D38_REFERENCE_BASE = 0x46000000
APPEARANCE_PRIVATE_ROWS_SCHEMA = "aio.cmx2.personnel-appearance-private-rows.v1"
# Both native consumers read the full 36-slot 0xFF0 appearance row: host
# FUN_006A3050 bounds its loop at 0x24 (006a343f "CMP ECX,0x24" / 006a3442
# "JL"), the source FUN_006AAC60 loop is "local_40 < 0x24", and both stop on a
# zero item. 36 * 0x68 + 0x150 == 0xFF0 is the row geometry. This is a native
# capacity fact, not an emission or runtime-observation claim.
APPEARANCE_NATIVE_SLOT_COUNT = 36
# The private appearance payload carries the slot table at +0x150 with a 0x68
# stride; slot +0x00 is the descriptor dword and +0x08..+0x54 the twenty
# weapon-class condition dwords. Descriptor zero terminates the reachable
# source prefix; it does not mean the remaining native slots are unreadable.
APPEARANCE_SLOT_OFFSET_BYTES = 0x150
APPEARANCE_SLOT_STRIDE_BYTES = 0x68
APPEARANCE_CONDITION_COUNT = 20
POOL_CREW_SOURCE_SCHEMA = "aio.cmx2.pool-crew-source-rows.v1"
WAVE63_CONTEXTS_SCHEMA_SUFFIX = "wave63.v1"

# Smallarm rules shared with the closure catalog (the same native consumer
# evidence): the D40 +0x18 class gate and the smallarm row's +0x54 Ammo list.
# FUN_006BD100's direct branch takes 1..0x1A; 0x1B is the excluded boundary.
# Class 0x1C is a two-branch conditional selector verified at
# FUN_005C4D40 / FUN_006BD420 / FUN_006BD830 / FUN_0063AFE0: the shared
# generator FUN_00754480 yields a uniform and the consumer computes
# class = 0x0F + (uniform < threshold).  Both branch rows are real demands and
# each carries its own +0x54 Ammo list, so dependency discovery must expand
# both instead of aliasing the selector to one branch.
SMALLARM_CLASS_DIRECT_MAX = 0x1A
SMALLARM_CLASS_BOUNDARY_EXCLUDED = 0x1B
SMALLARM_CONDITIONAL_CLASS = 0x1C
SMALLARM_CONDITIONAL_BRANCHES = (0x0F, 0x10)
SMALLARM_CONDITIONAL_THRESHOLD = 0.25


def _source_slot(base: int, stride: int, index: Optional[int],
                 *, note: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Locate one source record from its verified indexed expression."""
    if index is None:
        return None
    slot = {
        "base": f"0x{base:08X}",
        "stride_bytes": stride,
        "index": index,
        "address": f"0x{base + index * stride:08X}",
        "formula": f"0x{base:08X} + {index}*0x{stride:X}",
    }
    if note:
        slot["note"] = note
    return slot


def _coerce_context_key(key: Any) -> int:
    if isinstance(key, bool):
        raise ValueError(
            f"personnel context key {key!r} is not an integer template id")
    if isinstance(key, int):
        return key
    if isinstance(key, str) and key.strip().isdigit():
        return int(key)
    raise ValueError(
        f"personnel context key {key!r} is not an integer template id; a wave63 "
        "document must carry its contexts under the 'contexts' member")


def _wave63_context_value(template_id: int, value: Any) -> Any:
    """Return the consumer-shaped context of one wave63 template entry.

    ``convert_cmbs_personnel_profile.derive_template_profile_contexts`` keeps the
    definition-time inputs (kind, selector inputs, provenance) on the entry and
    stores the real ``resolve_source_profile_context`` output under
    ``resolution``.  The graph reads the legacy context shape -- ``selection`` and
    ``dependencies`` at the top level -- so a ``RESOLVED`` entry is handed on as
    that resolution document unchanged; the resolver is not re-run and nothing
    is copied into it.

    A ``RESOLVED`` entry whose resolution is not a legal context document is a
    broken authority rather than a missing context, so it raises with its
    template id instead of degrading to "no context".  Every other status
    (unresolved, appearance target blocked, resolution error) is returned as-is
    so the caller keeps the entry's own typed reason.
    """
    if not isinstance(value, dict) or value.get("resolution_status") != "RESOLVED":
        return value
    resolution = value.get("resolution")
    if not isinstance(resolution, dict):
        raise ValueError(
            f"wave63 context for template {template_id} is RESOLVED but carries "
            "no resolution document")
    for member in ("selection", "dependencies"):
        if not isinstance(resolution.get(member), dict):
            raise ValueError(
                f"wave63 context for template {template_id} is RESOLVED but its "
                f"resolution document has no {member} member")
    return resolution


def normalise_profile_contexts(contexts: Any) -> Dict[int, Dict[str, Any]]:
    """Accept a plain ``{template_id: context}`` map or a wave63 derive document.

    ``convert_cmbs_personnel_profile.derive_template_profile_contexts`` returns
    ``{"schema": "...wave63.v1", "contexts": {"<tid>": doc}, "unresolved": [...]}``.
    Its ``RESOLVED`` entries are passed on as their ``resolution`` document (the
    real resolver output the graph consumes), and its unresolved entries are
    merged into the plain mapping so every template keeps a typed reason instead
    of silently falling back to "no context".  Callers (including both CLIs)
    pass the document through unchanged; nothing ever calls ``int()`` on a
    schema member.
    """
    if not contexts:
        return {}
    if not isinstance(contexts, dict):
        raise TypeError(
            "contexts must be the {template_id: context} mapping or the wave63 "
            "context document")
    if (str(contexts.get("schema", "")).endswith(WAVE63_CONTEXTS_SCHEMA_SUFFIX)
            and isinstance(contexts.get("contexts"), dict)):
        mapping: Dict[int, Dict[str, Any]] = {}
        for key, value in contexts["contexts"].items():
            template_id = _coerce_context_key(key)
            mapping[template_id] = _wave63_context_value(template_id, value)
        for item in contexts.get("unresolved") or []:
            if not isinstance(item, dict):
                continue
            template_id = item.get("template_id")
            if type(template_id) is not int or template_id in mapping:
                continue
            mapping[template_id] = {
                "status": "UNRESOLVED",
                "reason_code": item.get("reason_code",
                                        "PROFILE_SELECTOR_CONTEXT_REQUIRED"),
                "required_inputs": item.get("required_inputs"),
                "detail": item.get("detail"),
            }
        return mapping
    return {_coerce_context_key(key): value for key, value in contexts.items()}


def _int_roots(values: Any) -> List[int]:
    return sorted({value for value in values or []
                   if isinstance(value, int) and not isinstance(value, bool)})


def _need_roots(entry: Dict[str, Any]) -> Set[int]:
    """Every root that reaches one typed need, from both owner records."""
    roots = set(_int_roots(entry.get("root_formation_ids")))
    for target in entry.get("source_targets") or []:
        if not isinstance(target, dict):
            continue
        root = target.get("root_formation_id")
        if isinstance(root, int) and not isinstance(root, bool):
            roots.add(root)
    return roots


def _scope_closure_needs(
    closure: Dict[str, Any],
    requested_roots: Sequence[int],
    closure_roots: Sequence[int],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Restrict a closure's typed needs to the caller's requested roots.

    A need is in scope when any root recorded on its ``root_formation_ids`` or
    on one of its ``source_targets`` is requested.  The kept need is unchanged,
    so a dependency shared by several roots keeps every owner the closure
    recorded; only needs whose entire owner set lies outside the request are
    dropped.  A need with no recorded root cannot be scoped reliably: it is
    kept only when the request covers every closure root, otherwise it is
    counted as unattributed and excluded instead of leaking another root's
    dependency into the report.
    """
    needs = [entry for entry in closure.get("needs") or []
             if isinstance(entry, dict)]
    requested = sorted({int(root) for root in requested_roots or []})
    if not requested:
        return dict(closure, needs=needs), {
            "requested_roots": [],
            "closure_roots": list(closure_roots),
            "needs_total": len(needs),
            "needs_in_scope": len(needs),
            "needs_out_of_scope": 0,
            "needs_unattributed_kept": 0,
            "needs_unattributed_excluded": 0,
            "rule": "no root request; the closure's own need set is used as-is",
        }
    requested_set = set(requested)
    closure_root_set = set(int(root) for root in closure_roots or [])
    covers_closure = bool(closure_root_set) and requested_set >= closure_root_set
    kept: List[Dict[str, Any]] = []
    in_scope = out_of_scope = unattributed_kept = unattributed_excluded = 0
    dropped_roots: Dict[str, int] = {}
    for entry in needs:
        roots = _need_roots(entry)
        if not roots:
            if covers_closure:
                kept.append(entry)
                unattributed_kept += 1
            else:
                unattributed_excluded += 1
            continue
        if roots & requested_set:
            kept.append(entry)
            in_scope += 1
            continue
        out_of_scope += 1
        for root in sorted(roots - requested_set):
            key = str(root)
            dropped_roots[key] = dropped_roots.get(key, 0) + 1
    scoped = dict(closure)
    scoped["needs"] = kept
    stats = {
        "requested_roots": requested,
        "closure_roots": sorted(closure_root_set),
        "needs_total": len(needs),
        "needs_in_scope": in_scope + unattributed_kept,
        "needs_out_of_scope": out_of_scope,
        "needs_unattributed_kept": unattributed_kept,
        "needs_unattributed_excluded": unattributed_excluded,
        "roots_dropped_with_needs": dropped_roots,
        "rule": ("a need is kept only when a requested root is recorded on the "
                 "need or one of its source_targets; shared needs keep every "
                 "recorded owner"),
    }
    return scoped, stats


# The allocator ships the private D38 row's 0x34-byte consumer payload verbatim
# (``payload_hex``); the two Ammo requests live at payload +0x18/+0x20 as
# (u32 packet id, i32 count).  The native D38 consumers materialise exactly
# that pair array: FUN_006A2C10's ``LEA EAX,[EAX+0xB272DC]`` at 0x006A2D36 and
# FUN_006B5000's ``LEA ESI,[EDX+0xB272DC]`` at 0x006B5550 point at
# payload+0x18 (0xB272DC = payload base 0xB272C4 + 0x18), and the D38 union
# installer rewrites both displacements to the installed union row.  So a
# shipped pair is not just a producer claim: it is the bytes the consumer
# reads, and it must agree with the allocator's own binding record.
D38_PAYLOAD_BYTES = 0x34
D38_AMMO_PAIR_OFFSETS = (0x18, 0x20)
# D38 +0x30 is the class-3 support/mortar profile row index (both titles).  The
# private row's own ``source_window_hex`` is the exact 0x38-byte source window, so
# its +0x30 is the *source* support id; the emitted ``payload_hex`` is the 0x34-byte
# host payload, so its +0x30 is the value this pack publishes there (a host row
# ordinal for a native-equivalent row, or the 0x4D000000|profile tag for a private
# profile).  The two dwords live in different domains and are never compared.
D38_SUPPORT_OFFSET = 0x30
D38_SOURCE_WINDOW_BYTES = 0x38
# The runtime reference tag the allocator writes for a converted class-3 profile
# row; MortarProfileUnion::BindD38PrivatePayload rewrites it to the union row the
# load assigned, so no union row number is ever a producer value.
PRIVATE_D38_SUPPORT_REFERENCE_BASE = 0x4D000000
# The runtime tag the allocator writes into D38 +0x08/+0x10 for a grenade source
# row that has no native host row.  It is resolved to the global Grenade union
# row when the union is prepared; the tag itself is never a row index.
PRIVATE_D38_GRENADE_REFERENCE_BASE = 0x48000000
GRENADE_PRIVATE_ROWS_SCHEMA = "aio.cmx2.grenade-private-rows.v1"
# Both the allocator document and the appended-row declaration must describe the
# same source title as the typed D38 request (CMBS).  A document for another or
# an unknown title is not an authority for a CMBS slot.
GRENADE_PRIVATE_SOURCE_TITLE = "CMBS"
# The D40 consumer window reads a 0x3C-byte payload whose +0x00/+0x08/+0x10
# words are its three Ammo id/count pairs.  A private row is this exact size in
# this run's artifacts, so a shorter (truncated) or longer (extra tail words)
# payload is not the artifact the consumer reads and proves nothing.
D40_PAYLOAD_BYTES = 0x3C
D40_AMMO_PAIR_OFFSETS = (0x00, 0x08, 0x10)
# The mapping kind of a D40 pair proven through a host row the pack does *not*
# emit because the host already carries it.  It is a different proof class from
# ``private_d40_row_packet_pair``: the same payload artifact, but the target row
# is the host's own, established by the builder's validated native reuse and the
# existing packet-bindings claim -- never by an id coincidence.
NATIVE_REUSE_MAPPING_KIND = "native_row_reuse_d40_packet_pair"
# The provider name the catalog stamps on a D40 window it read from the explicit
# canonical source export (``closure_source_catalog._canonical_d40``'s ``source``
# field).  The new host-reuse proof is gated on this exact value: any other or
# unrecognised provider string is not the canonical export and must not qualify.
CANONICAL_D40_WINDOW_SOURCE = "canonical_source_fields"


def _d38_private_payloads(private_rows: Dict[str, Any]) -> Dict[str, Any]:
    """Index the private D38 payloads by the consumer pair they actually carry.

    Each entry is keyed ``(source_d38_id, slot)`` and is accepted only when the
    exact emitted payload bytes at the slot's pair offset equal the allocator's
    recorded ``target_packet_id``/``base_count`` for the same
    ``source_packet_id``.  A row whose payload disagrees with its own binding
    record is reported in ``divergences`` and never binds a request: the
    consumer window is the authority, so a stale or hand-edited payload cannot
    turn into a graph binding.

    ``template_ids`` is the allocator's own context list
    (``source_contexts``/``source_template_id``): a request from a template the
    allocator did not build this D38 identity for is not bound by this row, so
    one shared source row never leaks into a template that never produced it.
    """
    pairs: Dict[Tuple[int, int], Dict[str, Any]] = {}
    rows: Dict[int, Dict[str, Any]] = {}
    supports: Dict[Tuple[int, int, int], Dict[str, Any]] = {}
    conflicted: Set[Tuple[int, int, int]] = set()
    grenades: Dict[Tuple[int, int, int], Dict[str, Any]] = {}
    grenade_conflicted: Set[Tuple[int, int, int]] = set()
    divergences: List[Dict[str, Any]] = []
    if not isinstance(private_rows, dict):
        return {"pairs": pairs, "rows": rows, "supports": supports,
                "grenades": grenades, "divergences": divergences}
    # The typed D38 grenade request is a CMBS identity: an allocator document
    # declared for another (or no) source title never answers it.
    grenade_authority = (
        private_rows.get("source_title") == GRENADE_PRIVATE_SOURCE_TITLE)
    for position, row in enumerate(private_rows.get("private_d38_rows") or []):
        if not isinstance(row, dict):
            continue
        d38_id = _int_or_none(row.get("source_d38_id"))
        payload_hex = row.get("payload_hex")
        if d38_id is None or not isinstance(payload_hex, str):
            divergences.append({
                "reason": "private D38 row carries no source id or payload_hex",
                "row_index": position})
            continue
        try:
            payload = bytes.fromhex(payload_hex)
        except ValueError:
            divergences.append({
                "reason": "private D38 payload_hex is not hexadecimal",
                "source_d38_id": d38_id, "row_index": position})
            continue
        if len(payload) != D38_PAYLOAD_BYTES:
            divergences.append({
                "reason": (f"private D38 payload is {len(payload):#x} bytes, the "
                           f"consumer payload is 0x{D38_PAYLOAD_BYTES:X}"),
                "source_d38_id": d38_id, "row_index": position})
            continue
        template_ids: Set[int] = set()
        for context in row.get("source_contexts") or []:
            if not isinstance(context, dict):
                continue
            context_template = _int_or_none(context.get("source_template_id"))
            context_d38 = _int_or_none(context.get("source_d38_id"))
            if context_template is not None and context_d38 == d38_id:
                template_ids.add(context_template)
        owner_template = _int_or_none(row.get("source_template_id"))
        if owner_template is not None:
            template_ids.add(owner_template)
        rows[d38_id] = {
            "source_d38_id": d38_id,
            "descriptor_ordinal": _int_or_none(row.get("descriptor_ordinal")),
            "reference": row.get("reference"),
            "expected_union_index": _int_or_none(
                row.get("expected_union_index")),
            "status": row.get("status"),
            "template_ids": sorted(template_ids),
            "payload_length_bytes": _int_or_none(
                row.get("payload_length_bytes")),
            "payload_hex": payload_hex,
            "payload": payload,
        }
        for entry in row.get("field_initialization") or []:
            if not isinstance(entry, dict):
                continue
            field = str(entry.get("field") or "")
            if not (field.startswith("ammo_pair[") and field.endswith("]")):
                continue
            try:
                slot = int(field[len("ammo_pair["):-1])
            except ValueError:
                continue
            if not 0 <= slot < len(D38_AMMO_PAIR_OFFSETS):
                continue
            if entry.get("status") != "TYPED_AMMO_BINDING":
                continue
            offset = D38_AMMO_PAIR_OFFSETS[slot]
            target = _int_or_none(entry.get("target_packet_id"))
            source_id = _int_or_none(entry.get("source_packet_id"))
            base_count = _int_or_none(entry.get("base_count"))
            if (_int_or_none(entry.get("offset_bytes")) != offset
                    or target is None or source_id is None or base_count is None):
                divergences.append({
                    "reason": ("private D38 binding record names no integer "
                               "source/target/count or the wrong pair offset"),
                    "source_d38_id": d38_id, "field": field, "row_index": position})
                continue
            consumer_id, consumer_count = struct.unpack_from("<Ii", payload, offset)
            if consumer_id != target or consumer_count != base_count:
                divergences.append({
                    "reason": ("the emitted consumer pair does not carry the "
                               "allocator's bound identity/quantity"),
                    "source_d38_id": d38_id, "field": field,
                    "consumer_payload_pair": [consumer_id, consumer_count],
                    "binding_pair": [target, base_count],
                    "row_index": position})
                continue
            key = (d38_id, slot)
            binding = {
                "source_d38_id": d38_id,
                "request_slot": slot,
                "pair_offset_bytes": offset,
                "source_packet_id": source_id,
                "target_packet_id": target,
                "base_count": base_count,
                "consumer_payload_pair": [consumer_id, consumer_count],
                "private_d38_reference": row.get("reference"),
                "private_d38_union_index": _int_or_none(
                    row.get("expected_union_index")),
                "allocator_status": row.get("status"),
            }
            existing = pairs.get(key)
            if existing is not None and existing != binding:
                divergences.append({
                    "reason": ("two private D38 rows claim the same source "
                               "weapon set and pair slot with different pairs"),
                    "source_d38_id": d38_id, "request_slot": slot,
                    "row_index": position})
                continue
            pairs[key] = binding
        # D38 +0x08/+0x10 carry the grenade row identity (id dword + i16 count).
        # A private reference tag is accepted only when the allocator's own
        # record for this slot names the same source row id and count and the
        # emitted payload carries exactly that tag and count.  A zero slot, a
        # crosswalk-bound slot, or a row from an older producer claims nothing
        # and is never diagnosed here.
        for entry in ((row.get("field_initialization") or [])
                      if grenade_authority else []):
            if not isinstance(entry, dict):
                continue
            field = str(entry.get("field") or "")
            if not (field.startswith("grenade_slot[") and field.endswith("]")):
                continue
            if entry.get("status") != "TYPED_GRENADE_RUNTIME_REFERENCE":
                continue
            try:
                slot = int(field[len("grenade_slot["):-1])
            except ValueError:
                divergences.append({
                    "reason": "private D38 grenade slot name is not an index",
                    "source_d38_id": d38_id, "row_index": position})
                continue
            if slot not in (0, 1):
                divergences.append({
                    "reason": ("the private D38 grenade slot name is outside the "
                               "two-slot geometry"),
                    "source_d38_id": d38_id, "row_index": position,
                    "slot_index": slot})
                continue
            # The allocator's own geometry: D38_GRENADE_SLOTS is
            # ((0x08, 0x0C), (0x10, 0x14)), so slot N reads its row id at
            # 0x08 + 8*N and its i16 count four bytes later.  A record that
            # claims another offset (negative, or a copy of the other slot) is
            # not this slot's evidence.
            slot_offset = 0x08 + 8 * slot
            offset = _int_or_none(entry.get("offset_bytes"))
            source_row = _int_or_none(entry.get("source_row_index"))
            count = _int_or_none(entry.get("count_i16"))
            reference = _int_or_none(entry.get("reference"))
            if offset != slot_offset:
                divergences.append({
                    "reason": ("the private grenade slot record names an offset "
                               "other than its own two-slot geometry"),
                    "source_d38_id": d38_id, "row_index": position,
                    "slot_index": slot, "offset_bytes": offset,
                    "expected_offset_bytes": slot_offset})
                continue
            if (source_row is None or count is None or reference is None
                    or reference != (PRIVATE_D38_GRENADE_REFERENCE_BASE
                                     | source_row)):
                divergences.append({
                    "reason": ("the private grenade reference record is not the "
                               "exact 0x48000000|source_id tag of its own source row"),
                    "source_d38_id": d38_id, "row_index": position,
                    "source_grenade_row_id": source_row})
                continue
            if slot_offset + 8 > len(payload):
                divergences.append({
                    "reason": ("the private grenade slot offset lies outside the "
                               "emitted D38 payload"),
                    "source_d38_id": d38_id, "row_index": position})
                continue
            payload_row, payload_count = struct.unpack_from(
                "<Ih", payload, slot_offset)
            if payload_row != reference or payload_count != count:
                divergences.append({
                    "reason": ("the emitted D38 grenade slot does not carry the "
                               "allocator's tag and count"),
                    "source_d38_id": d38_id, "row_index": position,
                    "payload_row": payload_row, "payload_count": payload_count,
                    "reference": reference, "count_i16": count})
                continue
            binding = {
                "source_d38_id": d38_id,
                "slot_index": slot,
                "row_index_offset": offset,
                "source_grenade_row_id": source_row,
                "count_i16": count,
                "reference_tag": reference,
                "count_status": entry.get("count_status"),
                "basis": entry.get("basis"),
            }
            for template_id in sorted(template_ids):
                key = (template_id, d38_id, slot)
                existing = grenades.get(key)
                if existing is not None and existing != binding:
                    divergences.append({
                        "reason": ("two private D38 rows claim the same "
                                   "template/grenade slot with different "
                                   "references"),
                        "source_template_id": template_id,
                        "source_d38_id": d38_id, "slot_index": slot,
                        "row_index": position})
                    grenades.pop(key, None)
                    grenade_conflicted.add(key)
                    continue
                if key in grenade_conflicted:
                    continue
                grenades[key] = binding
        # D38 +0x30 is the class-3 support/mortar profile row index.  Only an
        # entry that actually claims a mapping is an authority input: a zero
        # sentinel, a preserved-unresolved field, or a row from an older
        # producer without any support field publishes nothing here, so it binds
        # nothing and is never diagnosed as a broken binding.  Only a claiming
        # entry whose evidence shape or bytes disagree is a divergence.
        support_entries = [
            entry for entry in row.get("field_initialization") or []
            if isinstance(entry, dict)
            and str(entry.get("field") or "") == "support_record_id"
            and entry.get("status") in (
                "TYPED_SUPPORT_BINDING",
                "TYPED_SUPPORT_PRIVATE_PROFILE_REFERENCE")]
        if not support_entries:
            continue
        # The private row's 0x38-byte source window carries the *source* id at
        # +0x30; the 0x34-byte emitted payload carries the value this pack
        # publishes there: a host row ordinal for a native-equivalent row, or the
        # 0x4D000000|profile runtime tag.  The two dwords live in different
        # domains and are never compared.
        window_hex = row.get("source_window_hex")
        window = None
        if isinstance(window_hex, str):
            try:
                window = bytes.fromhex(window_hex)
            except ValueError:
                window = None
        if window is None:
            divergences.append({
                "reason": ("a private D38 row claims a Support binding but "
                           "carries no readable source_window_hex"),
                "source_d38_id": d38_id, "row_index": position})
            continue
        if len(window) != D38_SOURCE_WINDOW_BYTES:
            divergences.append({
                "reason": (f"private D38 source window is {len(window):#x} "
                           f"bytes, the source view is "
                           f"0x{D38_SOURCE_WINDOW_BYTES:X}"),
                "source_d38_id": d38_id, "row_index": position})
            continue
        row_source_support_id = _int_or_none(row.get("source_support_id"))
        window_support_id = struct.unpack_from("<I", window, D38_SUPPORT_OFFSET)[0]
        if (row_source_support_id is None
                or window_support_id != row_source_support_id):
            divergences.append({
                "reason": ("the private D38 source window +0x30 is not the row's "
                           "own source Support id"),
                "source_d38_id": d38_id,
                "source_window_support_id": window_support_id,
                "row_source_support_id": row_source_support_id,
                "row_index": position})
            continue
        payload_support_value = struct.unpack_from(
            "<I", payload, D38_SUPPORT_OFFSET)[0]
        for entry in support_entries:
            if _int_or_none(entry.get("offset_bytes")) != D38_SUPPORT_OFFSET:
                divergences.append({
                    "reason": ("the private D38 support binding record names an "
                               "offset other than +0x30"),
                    "source_d38_id": d38_id, "row_index": position})
                continue
            status = entry.get("status")
            if _int_or_none(entry.get("source_support_id")) != window_support_id:
                divergences.append({
                    "reason": ("the private D38 support binding names another "
                               "source Support id than the source window"),
                    "source_d38_id": d38_id, "row_index": position})
                continue
            if status == "TYPED_SUPPORT_BINDING":
                target = _int_or_none(entry.get("target_support_id"))
                crosswalk = entry.get("crosswalk")
                crosswalk = crosswalk if isinstance(crosswalk, dict) else {}
                if (target is None
                        or crosswalk.get("host_row_domain") != "native"
                        or _int_or_none(crosswalk.get("host_support_row")) != target):
                    divergences.append({
                        "reason": ("the native support binding carries no paired "
                                   "host row ordinal and native-domain evidence"),
                        "source_d38_id": d38_id, "row_index": position,
                        "target_support_id": target,
                        "host_row_domain": crosswalk.get("host_row_domain")})
                    continue
                if payload_support_value != target:
                    divergences.append({
                        "reason": ("the emitted D38 payload +0x30 does not carry "
                                   "the allocator's bound host row ordinal"),
                        "source_d38_id": d38_id, "row_index": position,
                        "payload_support_value": payload_support_value,
                        "target_support_id": target})
                    continue
                binding = {
                    "source_d38_id": d38_id,
                    "source_support_id": window_support_id,
                    "host_row_domain": "native",
                    "target_support_id": target,
                    "requires_runtime_binding": False,
                    "identity_domain": entry.get("identity_domain"),
                    "crosswalk": crosswalk or None,
                    "allocator_status": status,
                    "private_d38_reference": row.get("reference"),
                    "private_d38_union_index": _int_or_none(
                        row.get("expected_union_index")),
                }
            elif status == "TYPED_SUPPORT_PRIVATE_PROFILE_REFERENCE":
                reference = _hex_or_int_or_none(entry.get("profile_reference"))
                profile_id = _int_or_none(entry.get("source_profile_id"))
                if (reference is None
                        or (reference & 0xFF000000) != PRIVATE_D38_SUPPORT_REFERENCE_BASE
                        or profile_id is None
                        or profile_id != (reference & 0x00FFFFFF)
                        or entry.get("requires_runtime_binding") is not True):
                    divergences.append({
                        "reason": ("the private support reference is not a "
                                   "published 0x4D000000|profile tag with a real "
                                   "runtime binding requirement"),
                        "source_d38_id": d38_id, "row_index": position})
                    continue
                if payload_support_value != reference:
                    divergences.append({
                        "reason": ("the emitted D38 payload +0x30 does not carry "
                                   "the allocator's published private profile tag"),
                        "source_d38_id": d38_id, "row_index": position,
                        "payload_support_value": payload_support_value,
                        "profile_reference": reference})
                    continue
                binding = {
                    "source_d38_id": d38_id,
                    "source_support_id": window_support_id,
                    "host_row_domain": "private",
                    "profile_reference": reference,
                    "source_profile_id": profile_id,
                    "requires_runtime_binding": True,
                    "identity_domain": entry.get("identity_domain"),
                    "binding_rule": entry.get("binding_rule"),
                    "crosswalk": (entry.get("crosswalk")
                                  if isinstance(entry.get("crosswalk"), dict)
                                  else None),
                    "allocator_status": status,
                    "private_d38_reference": row.get("reference"),
                    "private_d38_union_index": _int_or_none(
                        row.get("expected_union_index")),
                }
            else:
                # ``support_entries`` only carries the two claiming statuses, so
                # this branch is unreachable and binds nothing.
                continue
            for template_id in sorted(template_ids):
                key = (template_id, d38_id, window_support_id)
                existing = supports.get(key)
                if existing is not None and existing != binding:
                    divergences.append({
                        "reason": ("two private D38 rows claim the same "
                                   "template/source Support request with "
                                   "different bindings"),
                        "source_template_id": template_id,
                        "source_d38_id": d38_id,
                        "source_support_id": window_support_id,
                        "row_index": position})
                    supports.pop(key, None)
                    conflicted.add(key)
                    continue
                if key in conflicted:
                    continue
                supports[key] = binding
    return {"pairs": pairs, "rows": rows, "supports": supports,
            "grenades": grenades, "divergences": divergences}


def _bound_d38_pair(private_d38: Optional[Dict[str, Any]], template_id: int,
                    d38_id: Optional[int], slot: Optional[int],
                    packet_id: Optional[int],
                    base_count: Optional[int] = None) -> Optional[Dict[str, Any]]:
    """Return the verified private-payload binding for one D38 Ammo request.

    The pair is answered only when the allocator built this source weapon-set
    identity for this template and the emitted consumer bytes carry the same
    source packet id (and count, when the caller has one) at that pair slot.
    """
    if d38_id is None or slot is None or packet_id is None:
        return None
    pairs = (private_d38 or {}).get("pairs") or {}
    binding = pairs.get((d38_id, slot))
    if not isinstance(binding, dict):
        return None
    row = ((private_d38 or {}).get("rows") or {}).get(d38_id) or {}
    if template_id not in (row.get("template_ids") or []):
        return None
    if binding.get("source_packet_id") != packet_id:
        return None
    if base_count is not None and binding.get("base_count") != base_count:
        return None
    return binding


def _private_personnel_rows(private_rows: Optional[Dict[str, Any]]
                            ) -> Dict[str, Any]:
    """Index the allocator's private D40 / D38 / crew-definition / profile rows."""
    result: Dict[str, Any] = {
        "provided": isinstance(private_rows, dict),
        "schema": None,
        "d40": {}, "d38": {"pairs": {}, "rows": {}, "supports": {},
                           "divergences": []},
        "crew": {}, "profile": {},
        "slot_bindings": {}, "team_template_bindings": {},
        "summary": {},
    }
    if not isinstance(private_rows, dict):
        return result
    if private_rows.get("schema") != PRIVATE_ROWS_SCHEMA:
        raise ValueError(
            "private_rows must be an "
            f"{PRIVATE_ROWS_SCHEMA} document, got "
            f"{private_rows.get('schema')!r}")
    result["schema"] = private_rows.get("schema")
    result["d38"] = _d38_private_payloads(private_rows)
    for row in private_rows.get("private_d40_rows") or []:
        if not isinstance(row, dict):
            continue
        key = (_int_or_none(row.get("source_template_id")),
               _int_or_none(row.get("source_d40_id")))
        if key[0] is None or key[1] is None:
            continue
        result["d40"][key] = row
    for row in private_rows.get("private_crew_definition_rows") or []:
        if not isinstance(row, dict):
            continue
        template_id = _int_or_none(row.get("source_crew_definition_row"))
        if template_id is not None:
            result["crew"][template_id] = row
    for row in private_rows.get("private_profile_rows") or []:
        if not isinstance(row, dict):
            continue
        profile_id = _int_or_none(row.get("source_profile_row_id"))
        if profile_id is not None:
            result["profile"][profile_id] = row
    for binding in private_rows.get("crew_slot_bindings") or []:
        if not isinstance(binding, dict):
            continue
        crew_id = _int_or_none(binding.get("source_crew_template_id"))
        if crew_id is not None:
            result["slot_bindings"].setdefault(crew_id, []).append(binding)
    for binding in private_rows.get("team_template_slot_bindings") or []:
        if not isinstance(binding, dict):
            continue
        template_id = _int_or_none(binding.get("source_crew_definition_row"))
        if template_id is not None:
            result["team_template_bindings"].setdefault(
                template_id, []).append(binding)
    summary = private_rows.get("summary")
    result["summary"] = dict(summary) if isinstance(summary, dict) else {}
    return result


def _private_grenade_references(document: Optional[Dict[str, Any]]
                                ) -> Dict[str, Any]:
    """Index the appended-grenade-row document by source identity.

    ``aio.cmx2.grenade-private-rows.v1`` is the same-run declaration that a
    source grenade row is shipped as an appended union row referenced by
    ``0x48000000|source_id``.  Only a row whose ``record_binding`` says
    ``unsupported`` (no native host row) and whose ``reference_tag`` encodes its
    own source id is an authority entry; a duplicated source identity with a
    different tag is a conflict and binds nothing.
    """
    result: Dict[str, Any] = {
        "provided": isinstance(document, dict), "schema": None,
        "source_title": None, "rows": {}, "conflicted": set(),
    }
    if not isinstance(document, dict):
        return result
    if document.get("schema") != GRENADE_PRIVATE_ROWS_SCHEMA:
        raise ValueError(
            "grenade_private_rows must be an "
            f"{GRENADE_PRIVATE_ROWS_SCHEMA} document, got "
            f"{document.get('schema')!r}")
    result["schema"] = document.get("schema")
    source_title = document.get("source_title")
    result["source_title"] = source_title if isinstance(source_title, str) else None
    if result["source_title"] != GRENADE_PRIVATE_SOURCE_TITLE:
        # The typed D38 request is a CMBS identity; a document declared for
        # another (or no) title is not an authority here.
        return result

    # Any second row for one source identity contradicts the document's
    # uniqueness promise, whatever it says, so the identity is dropped in a
    # single pass: ``seen`` remembers every identity met, ``conflicted`` the ones
    # already contradicted.  A row's own validity is only ever considered for the
    # first occurrence, and no per-row container is allocated.
    seen: Set[Tuple[str, int]] = set()
    for row in document.get("rows") or []:
        if not isinstance(row, dict):
            continue
        if row.get("source_title") != result["source_title"]:
            continue
        source_id = _int_or_none(row.get("source_grenade_id"))
        if source_id is None or not 1 <= source_id <= 0xFFFFFF:
            continue
        key = (result["source_title"], source_id)
        if key in result["conflicted"]:
            continue
        if key in seen:
            result["rows"].pop(key, None)
            result["conflicted"].add(key)
            continue
        seen.add(key)
        tag = _hex_or_int_or_none(row.get("reference_tag"))
        record_binding = row.get("record_binding")
        record_binding = (record_binding
                          if isinstance(record_binding, dict) else {})
        if (tag != (PRIVATE_D38_GRENADE_REFERENCE_BASE | source_id)
                or record_binding.get("mapping_status") != "unsupported"):
            continue
        result["rows"][key] = {
            "source_title": result["source_title"],
            "source_grenade_id": source_id,
            "reference_tag": tag,
            "source_name": row.get("source_name"),
            "record_binding": record_binding,
            "runtime_ready": row.get("runtime_ready"),
        }
    return result


def _private_appearance_rows(document: Optional[Dict[str, Any]]
                             ) -> Dict[str, Any]:
    """Index the appearance owner's per-result private-row identity map."""
    result: Dict[str, Any] = {
        "provided": isinstance(document, dict), "schema": None, "by_result": {},
        "summary": {}, "document": document if isinstance(document, dict) else None,
    }
    if not isinstance(document, dict):
        return result
    if document.get("schema") != APPEARANCE_PRIVATE_ROWS_SCHEMA:
        raise ValueError(
            "appearance_private_rows must be an "
            f"{APPEARANCE_PRIVATE_ROWS_SCHEMA} document, got "
            f"{document.get('schema')!r}")
    result["schema"] = document.get("schema")
    for entry in document.get("appearance_result_identity_map") or []:
        if not isinstance(entry, dict):
            continue
        result_id = _int_or_none(entry.get("source_appearance_result_id"))
        if result_id is not None:
            result["by_result"][result_id] = entry
    summary = document.get("summary")
    result["summary"] = dict(summary) if isinstance(summary, dict) else {}
    return result


def appearance_condition_identity(
    document: Dict[str, Any],
    *,
    result_id: int,
    slot_index: int,
    condition_index: int,
    source_value: int,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Locate one source static-equipment condition in the authoritative rows.

    ``document`` is ``aio.cmx2.personnel-appearance-private-rows.v1``: the
    producer whose payload the loader validates. The lookup matches the
    appearance result, the slot and the condition position, and requires the
    slot write's source ordinal to equal the captured source value, so a
    same-position condition of another weapon is never reported as this one.

    Returns ``(mapping, conflict)``. ``(None, None)`` means the document is
    absent or does not describe this row, and the caller keeps its existing
    unmapped result. ``(None, reason)`` means the document describes the
    condition but its two carriers (crosswalk entry and slot write) disagree;
    the caller must keep the condition unresolved and report the reason.
    """
    if document.get("schema") != APPEARANCE_PRIVATE_ROWS_SCHEMA:
        return None, None
    rows = document.get("rows")
    if not isinstance(rows, list):
        return None, None
    crosswalk = (document.get("primary_condition_crosswalk") or {}).get("entries") or {}
    for row_index, row in enumerate(rows):
        if not isinstance(row, dict) or row.get("source_appearance_result_id") != result_id:
            continue
        bindings = row.get("source_slot_bindings")
        if not isinstance(bindings, list):
            return None, None
        for binding_index, binding in enumerate(bindings):
            if not isinstance(binding, dict) or binding.get("slot_index") != slot_index:
                continue
            writes = binding.get("condition_writes")
            if not isinstance(writes, list):
                return None, None
            for write in writes:
                if not isinstance(write, dict) or write.get("position") != condition_index:
                    continue
                written_source = write.get("source_primary_ordinal")
                if written_source != source_value:
                    return None, (
                        f"appearance result {result_id} slot {slot_index} condition "
                        f"{condition_index} carries source primary ordinal "
                        f"{written_source!r}, not the captured {source_value}")
                entry = crosswalk.get(str(source_value))
                if not isinstance(entry, dict):
                    return None, (
                        f"appearance result {result_id} slot {slot_index} condition "
                        f"{condition_index} has a write for source primary {source_value} "
                        "but no primary condition crosswalk entry")
                target_ordinal = write.get("target_primary_ordinal")
                target_key = write.get("target_persistent_key")
                if (entry.get("condition_value") != target_ordinal
                        or entry.get("target_persistent_key") != target_key):
                    return None, (
                        f"authoritative documents disagree for source primary {source_value}: "
                        f"the crosswalk names ordinal {entry.get('condition_value')!r} / key "
                        f"{entry.get('target_persistent_key')!r}, the slot write names "
                        f"{target_ordinal!r} / {target_key!r}")
                if entry.get("installable") is not True:
                    return None, (
                        f"source primary {source_value} is not installable in the private "
                        "condition crosswalk")
                # Native capacity and emission are different facts. Every slot
                # inside the native 36-slot row is capacity-eligible; "emitted"
                # means only that this row's slot_condition_projection carries
                # the matching explicit write, which the C++ loader validates.
                capacity_eligible = slot_index < APPEARANCE_NATIVE_SLOT_COUNT
                emitted = False
                projections = row.get("slot_condition_projection")
                if isinstance(projections, list):
                    for projection in projections:
                        if (not isinstance(projection, dict)
                                or projection.get("slot_index") != slot_index):
                            continue
                        for candidate in projection.get("writes") or []:
                            if (isinstance(candidate, dict)
                                    and candidate.get("position") == condition_index
                                    and candidate.get("target_primary_ordinal") == target_ordinal):
                                emitted = True
                                break
                        break
                if emitted:
                    emission_status = "emitted_in_slot_condition_projection"
                elif capacity_eligible:
                    emission_status = "capacity_eligible_without_emitted_write"
                else:
                    emission_status = "outside_native_slot_geometry"
                return {
                    "source_value": source_value,
                    "target_primary_ordinal": target_ordinal,
                    "target_persistent_key": target_key,
                    "target_gate_byte_at_0x180": entry.get("target_gate_byte_at_0x180"),
                    "resolution": entry.get("resolution"),
                    "write_status": write.get("status"),
                    "row_index": row_index,
                    "binding_index": binding_index,
                    "capacity_eligible": capacity_eligible,
                    "emitted": emitted,
                    "emission_status": emission_status,
                }, None
    return None, None


CREW_DEFINITION_SLICE_BASE_VA = 0x00C41D14
CREW_DEFINITION_SLICE_STRIDE = 0x18
CREW_DEFINITION_SLICE_ROLE_OFFSET = 0x04
CREW_DEFINITION_SLICE_PROFILE_OFFSET = 0x08
CREW_DEFINITION_SLICE_D38_OFFSET = 0x0C
CREW_DEFINITION_SLICE_D40_OFFSET = 0x10
_POOL_SOURCE_PE_CACHE: Dict[str, Any] = {}


def pool_crew_views(document: Optional[Dict[str, Any]]
                    ) -> Dict[int, Dict[str, Any]]:
    """Indexes the pool extractor's captured crew views by source crew id.

    A pool crew is a type-tag 4 slot ``param1`` (a personnel_team row index);
    the canonical export only carries the +0x04 crew window of team rows some
    captured team template references.  For the crews its own rows name, the
    pool extractor read the same window, so those views are the authority for
    that crew's slots.  The graph never invents a slot.
    """
    if not isinstance(document, dict):
        return {}
    result: Dict[int, Dict[str, Any]] = {}
    for view in document.get("crew_views") or []:
        if not isinstance(view, dict):
            continue
        crew_id = _int_or_none(view.get("source_crew_template_id"))
        if crew_id is None:
            continue
        result[crew_id] = view
    return result


def _pool_source_pe(path: str) -> Any:
    """Returns one cached MiniPE reader for the pool extractor's source binary."""
    cached = _POOL_SOURCE_PE_CACHE.get(path)
    if cached is not None:
        return cached
    from parser_cmbs import MiniPE  # local import: only pool-only crews pay it
    pe = MiniPE(path)
    _POOL_SOURCE_PE_CACHE[path] = pe
    return pe


def _crew_definition_row_bytes(document: Optional[Dict[str, Any]], row: int
                               ) -> Optional[bytes]:
    """Reads one SoldierTemplate reader row from the pool extractor's binary.

    The pool document names the exact source binary it scanned; the row layout
    is the documented ``0x00C41D14 + index*0x18`` reader row (wire key, role,
    profile index, D38 id, D40 id, next-row self index).  Only a pool-only
    crew's definition rows are read this way, and only when the canonical
    export carries no row for them.  A missing or unreadable binary returns
    ``None`` so the caller records an unresolved code instead of fabricating
    fields.
    """
    path = (document or {}).get("source_file")
    if not isinstance(path, str) or not path:
        return None
    va = CREW_DEFINITION_SLICE_BASE_VA + int(row) * CREW_DEFINITION_SLICE_STRIDE
    try:
        return _pool_source_pe(path).read_bytes_at_va(
            va, CREW_DEFINITION_SLICE_STRIDE)
    except Exception:
        return None


def _captured_d40_raw(slice_row: Any) -> Optional[bytes]:
    """The captured D40 slice's own raw window, or None when it carries none.

    Delegates to the catalog's single predicate so the graph and the closure
    cannot disagree about whether a slice row is a usable capture.
    """
    from closure_source_catalog import _captured_d40_raw as catalog_predicate
    return catalog_predicate(slice_row)


def _crew_definition_d40_window(catalog: Any, d40: Optional[int]) -> Optional[bytes]:
    """Returns the captured D40 consumer window the crew definition names.

    The same captured 0x40 slices the catalog's template rule reads, so the
    crew-definition path and the template path can never disagree on the
    +0x18 smallarm class.  A missing capture returns ``None``.
    """
    if d40 is None:
        return None
    slice_40 = getattr(catalog, "slices_40", None) or {}
    raw = _captured_d40_raw(slice_40.get(str(d40)))
    if raw is not None:
        return raw
    # A window the captures lack may come from the same explicitly supplied
    # canonical export this crew view already came from; a captured slice above
    # always wins and is never re-decoded.
    getter = getattr(catalog, "canonical_d40_window", None)
    if callable(getter):
        window = getter(d40)
        if isinstance(window, dict):
            raw = window.get("raw_bytes")
            if raw is not None:
                return bytes(raw)
    return None


def _pool_crew_definition_needs(catalog: Any, document: Optional[Dict[str, Any]],
                                definition_row: int, *, slot_index: Any = None,
                                seat_value: Any = None) -> Dict[str, Any]:
    """Builds the typed need of one pool-only crew-definition reader row.

    The fields come from the pool extractor's own metadata (role dword) and
    from the source row it names (profile / D38 / D40 indices); the ammo
    requests and the host-mapping gaps are projected exactly like the catalog's
    captured crew-definition path so the two entry points cannot disagree.
    """
    row = int(definition_row)
    view_va = CREW_DEFINITION_SLICE_BASE_VA + row * CREW_DEFINITION_SLICE_STRIDE
    entry: Dict[str, Any] = {
        "kind": "crew_definition",
        "id": row,
        "source_ref": None,
        "identity_domain": "CMBS soldier-template reader-row index",
        "crew_definition_slice_index": row,
        "crew_definition_row": row,
        "crew_definition_row_va": f"0x{view_va:08X}",
        "crew_definition_row_source": "pool_crew_source_rows.crew_definition_rows",
        "slot_index": slot_index,
        "seat_value": seat_value,
        "role_index": None,
        "profile_definition_index": None,
        "weapon_definition_38_id": None,
        "weapon_definition_40_id": None,
        "ammo_requests": [],
        "appearance_context_status": "unresolved",
        "unresolved": [],
    }
    metas = (document or {}).get("crew_definition_rows")
    meta = metas.get(str(row)) if isinstance(metas, dict) else None
    if isinstance(meta, dict):
        role = _int_or_none(meta.get("role_index"))
        if role is not None:
            entry["role_index"] = role
            entry["role_index_evidence"] = (
                "pool extractor reads the row dword at +"
                f"0x{CREW_DEFINITION_SLICE_ROLE_OFFSET:02X}")
        entry["referenced_by"] = meta.get("referenced_by")
    raw = _crew_definition_row_bytes(document, row)
    if raw is None:
        entry["unresolved"].append({
            "code": "CREW_DEFINITION_ROW_NOT_IN_EXPORT",
            "reason": (
                f"crew definition slice {row} is referenced by a pool-only crew "
                "template; the canonical source export carries no "
                "personnel_soldier_template row for it and the pool extractor's "
                "source binary is not readable here, so its profile/D38/D40 "
                "fields are unread"),
        })
        return entry
    wire_key, role_word, profile, d38, d40, _next = struct.unpack_from(
        "<6I", raw, 0)
    entry["wire_key_dword"] = wire_key
    if entry["role_index"] is None and role_word:
        entry["role_index"] = role_word
        entry["role_index_evidence"] = (
            "reader row dword at +0x04 (role/class; same word the crew view "
            "reads as the slot role key)")
    entry["profile_definition_index"] = profile
    entry["weapon_definition_38_id"] = d38
    entry["weapon_definition_40_id"] = d40
    entry["crew_definition_fields_source"] = (
        "source PE reader row 0x00C41D14 + "
        f"{row}*0x18 (role +0x04, profile +0x08, D38 +0x0C, D40 +0x10)")
    profile_rows = getattr(catalog, "profile_rows", {}) or {}
    slices_40 = getattr(catalog, "slices_40", {}) or {}
    if f"{profile}" not in profile_rows:
        entry["unresolved"].append({
            "code": "PROFILE_DEFINITION_ROW_NOT_CAPTURED",
            "reason": (
                f"crew definition {row} names profile_definition_index "
                f"{profile} with no captured profile row"),
        })
    # The D38 window comes from the same provider order the D40 window below
    # uses: a captured 0x38 slice first, then only the explicitly supplied
    # canonical crew-view/source export.  The capture bit is never rewritten;
    # the provider travels on the need so ``add_template_graph`` sees it.  Only
    # the canonical case adds D38 requests: a captured crew definition already
    # carries the window on its own soldier-template need, so this entry keeps
    # the demand set it had.  The requests join the lists this run already
    # flattens (``ammo_requests``/``support_requests``) and name their own
    # ``weapon_definition_38_id``, which is what gives them the D38 identity and
    # keeps them out of the D40-only gap loop.
    from closure_source_catalog import _d38_source_window, _d38_window_needs
    window_38, window_38_issue, window_38_conflict = _d38_source_window(
        catalog, d38)
    if window_38 is None and isinstance(d38, int) and d38 > 0:
        src_path = (document or {}).get("source_file")
        if isinstance(src_path, str) and src_path:
            va_38 = D38_CONSUMER_BASE + int(d38) * D38_CONSUMER_STRIDE
            try:
                raw_38 = _pool_source_pe(src_path).read_bytes_at_va(va_38, D38_CONSUMER_STRIDE)
                window_38 = {
                    "source": "source_exe_pe_read",
                    "raw_bytes": raw_38,
                    "source_ref": f"0x{va_38:08X}",
                    "record_index": int(d38),
                    "raw_va": f"0x{va_38:08X}",
                    "raw_size": D38_CONSUMER_STRIDE,
                    "source_title": "CMBS",
                }
            except Exception:
                pass
    if window_38 is None and isinstance(d38, int):
        entry["unresolved"].append({
            "code": "WEAPON_DEFINITION_38_SLICE_NOT_CAPTURED",
            "reason": (
                f"crew definition {row} names weapon_definition_38_id "
                f"{d38} with no captured 0x38 consumer slice"
                + (f"; the canonical source export also refuses it: "
                   f"{window_38_issue}" if window_38_issue else "")),
        })
    elif window_38 is not None:
        entry["d38_window_source"] = window_38["source"]
        entry["d38_window_evidence"] = {
            key: window_38.get(key) for key in (
                "source", "source_ref", "record_index", "raw_va", "raw_size",
                "source_title", "source_version")}
        if window_38["source"] != "captured_slice":
            decoded_38 = _d38_window_needs(
                window_38["raw_bytes"], d38, f"crew_definition/{row}")
            for request in decoded_38["ammo_requests"]:
                request["template_id"] = row
                request["host_packet_id_mapping"] = "UNMAPPED"
                request["source_provider"] = window_38["source"]
                request["source_window_ref"] = window_38.get("source_ref")
                entry["ammo_requests"].append(request)
            if decoded_38["support_request"] is not None:
                support = dict(decoded_38["support_request"])
                support["template_id"] = row
                support["source_provider"] = window_38["source"]
                entry.setdefault("support_requests", []).append(support)
            entry["heavy_weapon_selectors"] = (
                list(entry.get("heavy_weapon_selectors") or [])
                + list(decoded_38["heavy_weapon_selectors"]))
    if window_38_conflict is not None:
        entry["unresolved"].append(dict(window_38_conflict))
    slice_40 = slices_40.get(f"{d40}")
    captured_raw = _captured_d40_raw(slice_40)
    canonical_40 = None
    if captured_raw is None:
        # Same accessor and same capture predicate as the catalog's
        # crew-definition path: a slice present without a usable raw window is
        # not "captured" here either, and only the explicitly supplied canonical
        # export may answer.
        getter = getattr(catalog, "canonical_d40_window", None)
        if callable(getter):
            canonical_40 = getter(d40)
    if captured_raw is None and canonical_40 is None and isinstance(d40, int) and d40 > 0:
        src_path = (document or {}).get("source_file")
        if isinstance(src_path, str) and src_path:
            va_40 = D40_CONSUMER_BASE + int(d40) * D40_CONSUMER_STRIDE
            try:
                raw_40 = _pool_source_pe(src_path).read_bytes_at_va(va_40, D40_CONSUMER_STRIDE)
                canonical_40 = {
                    "source": "source_exe_pe_read",
                    "raw_bytes": raw_40,
                    "source_ref": f"0x{va_40:08X}",
                    "raw_va": f"0x{va_40:08X}",
                    "raw_size": D40_CONSUMER_STRIDE,
                }
            except Exception:
                pass
    if captured_raw is None and canonical_40 is None:
        issue = None
        issue_getter = getattr(catalog, "canonical_d40_window_issue", None)
        if callable(issue_getter):
            issue = issue_getter(d40)
        entry["unresolved"].append({
            "code": "WEAPON_DEFINITION_40_SLICE_NOT_CAPTURED",
            "reason": (
                f"crew definition {row} names weapon_definition_40_id "
                f"{d40}; the native read is the 0x40 consumer window at "
                f"0x00B63B54 + {d40}*0x40, which the captures do not carry"
                + (f"; the canonical source export also refuses it: {issue}"
                   if issue else "")),
            "d40_window_canonical_issue": issue,
        })
    elif captured_raw is not None:
        entry["d40_window_source"] = "captured_slice"
        entry["d40_window_evidence"] = {"provider": "captured_slice"}
    else:
        entry["d40_window_source"] = canonical_40["source"]
        entry["d40_window_evidence"] = {
            "provider": canonical_40["source"],
            "source_ref": canonical_40["source_ref"],
            "raw_va": canonical_40.get("raw_va"),
            "raw_size": canonical_40.get("raw_size"),
        }
    if captured_raw is not None:
        for request in (slice_40 or {}).get("native_ammo_packet_requests") or []:
            entry["ammo_requests"].append({
                "template_id": row,
                "weapon_definition_40_id": d40,
                "request_slot": request.get("request_slot"),
                "packet_id": request.get("packet_id"),
                "base_count": request.get("base_count"),
                "host_packet_id_mapping": request.get(
                    "host_packet_id_mapping", "UNMAPPED"),
                "source_ref": (
                    "pool_crew_source_rows/weapon_definition_40_slices/"
                    f"{d40}/request_slot/{request.get('request_slot')}"),
                "source_provider": "captured_slice",
            })
    if captured_raw is None and canonical_40 is not None:
        from closure_source_catalog import _d40_window_raw_needs
        window = _d40_window_raw_needs(
            canonical_40["raw_bytes"], d40, f"crew_definition/{row}")
        for request in window["ammo_requests"]:
            request["template_id"] = row
            request["host_packet_id_mapping"] = "UNMAPPED"
            request["source_provider"] = canonical_40["source"]
            request["source_window_ref"] = canonical_40["source_ref"]
            entry["ammo_requests"].append(request)
    # The crew-definition path consumes the same D40 window, so its +0x18
    # smallarm class and that row's +0x54 Ammo list follow the same template
    # rule the catalog applies; the ids are CMBS.Ammo row indices, a different
    # identity domain from the packet requests above.  Class 0x1C resolves to
    # two branch rows at the verified consumer sites, so the graph keeps both
    # branches' Ammo references instead of aliasing the selector to 0x0F.
    smallarm_refs: List[Dict[str, Any]] = []
    raw_40 = _crew_definition_d40_window(catalog, d40)
    if raw_40 is None and canonical_40 is not None and canonical_40.get("raw_bytes") is not None:
        raw_40 = bytes(canonical_40["raw_bytes"])
    if raw_40 is not None:
        from closure_source_catalog import _smallarm_ammo_list_needs
        class_id = int.from_bytes(raw_40[0x18:0x1C], "little", signed=False)
        branch_ids: List[int] = []
        if class_id == 0:
            pass
        elif 1 <= class_id <= SMALLARM_CLASS_DIRECT_MAX:
            branch_ids = [class_id]
        elif class_id == SMALLARM_CLASS_BOUNDARY_EXCLUDED:
            entry["unresolved"].append({
                "code": "SMALLARM_CLASS_BOUNDARY_EXCLUDED",
                "reason": (
                    f"crew definition {row} D40 {d40} class DWORD {class_id} is "
                    "the direct consumer branch's excluded boundary class, so no "
                    "smallarm row or Ammo list reference is established"),
                "class_id": class_id,
                "weapon_definition_40_id": d40,
            })
        elif class_id == SMALLARM_CONDITIONAL_CLASS:
            branch_ids = list(SMALLARM_CONDITIONAL_BRANCHES)
            entry["smallarm_conditional_class"] = {
                "selector_class_id": class_id,
                "branch_source_smallarm_ids": branch_ids,
                "threshold": SMALLARM_CONDITIONAL_THRESHOLD,
                "resolution": ("class = 0x0F + (uniform_random < 0.25) at the "
                               "verified consumer sites; each branch row carries "
                               "its own +0x54 Ammo list"),
            }
        else:
            entry["unresolved"].append({
                "code": "SMALLARM_CLASS_OUTSIDE_CONSUMER_GATE",
                "reason": (
                    f"crew definition {row} D40 {d40} class DWORD {class_id} is "
                    "outside the verified 1..0x1A direct consumer gate and is not "
                    "the 0x1C conditional selector, so no smallarm row or Ammo "
                    "list reference is established"),
                "class_id": class_id,
                "weapon_definition_40_id": d40,
            })
        smallarm_records = getattr(catalog, "smallarm_records", None) or {}
        for smallarm_id in branch_ids:
            record = smallarm_records.get(str(smallarm_id))
            if record is None:
                entry["unresolved"].append({
                    "code": "SMALLARM_RECORD_NOT_CAPTURED",
                    "reason": (
                        f"crew definition {row} D40 {d40} class {class_id} names "
                        f"smallarm row {smallarm_id}, which the captures do not "
                        "carry; its +0x54 Ammo list references are unread "
                        "rather than proven absent"),
                    "source_smallarm_id": smallarm_id,
                    "weapon_definition_40_id": d40,
                })
                continue
            branch_refs = _smallarm_ammo_list_needs(
                smallarm_id, record,
                f"pool_crew_definition/{row}"
                + (f"/conditional_class/{class_id}" if len(branch_ids) > 1 else ""))
            if len(branch_ids) > 1:
                for reference in branch_refs:
                    reference["conditional_selector_class_id"] = class_id
                    reference["conditional_branch_source_smallarm_id"] = smallarm_id
            smallarm_refs.extend(branch_refs)


    entry["smallarm_ammo_references"] = smallarm_refs
    for request in entry["ammo_requests"]:
        if request.get("host_packet_id_mapping") not in (None, "UNMAPPED"):
            continue
        entry["unresolved"].append({
            "code": "AMMO_PACKET_HOST_MAPPING_UNRESOLVED",
            "reason": (
                f"crew definition {row} slot {request['request_slot']} "
                f"requests source Ammo packet {request['packet_id']} whose host "
                "packet is unmapped"),
            "packet_id": request["packet_id"],
            "request_slot": request["request_slot"],
        })
    return entry


def _apply_pool_crew_view(entry: Dict[str, Any], view: Dict[str, Any],
                          catalog: Any, document: Optional[Dict[str, Any]]
                          ) -> bool:
    """Fills a pool-only crew template's slots from the pool extractor view.

    No slot is synthesized: every slot is one captured ``crew_views[].slots[]``
    entry, and its definition row is the captured ``crew_definition_row``.
    Returns True when at least one slot was attached.
    """
    slots: List[Dict[str, Any]] = []
    for slot in view.get("slots") or []:
        if not isinstance(slot, dict):
            continue
        slot_index = _int_or_none(slot.get("slot_index"))
        seat_value = _int_or_none(slot.get("seat_value"))
        row = _int_or_none(slot.get("crew_definition_row"))
        if row is None:
            entry.setdefault("unresolved", []).append({
                "code": "CREW_SLOT_DEFINITION_ROW_MISSING",
                "reason": (
                    f"crew template {entry.get('id')} slot {slot_index} carries "
                    f"no integer crew-definition row ({slot.get('crew_definition_row')!r})"),
                "slot_index": slot_index,
            })
            continue
        slots.append({
            "slot_index": slot_index,
            "seat_value": seat_value,
            "crew_definition_row": row,
            "crew_definition": _pool_crew_definition_needs(
                catalog, document, row, slot_index=slot_index,
                seat_value=seat_value),
        })
    entry["slots"] = slots
    entry["slot_count"] = len(slots)
    entry["termination"] = view.get("termination")
    entry["crew_view_va"] = view.get("crew_view_va")
    entry["crew_view_raw_hex"] = view.get("crew_view_raw_hex")
    entry["crew_view_status"] = "captured_via_pool_crew_source_rows"
    entry["crew_view_source"] = "pool_crew_source_rows.crew_views"
    if slots:
        entry["unresolved"] = [
            item for item in entry.get("unresolved") or []
            if str(item.get("code")) != "CREW_VIEW_ROW_NOT_CAPTURED"]
    return bool(slots)


def pool_crew_source_rows(document: Optional[Dict[str, Any]]
                          ) -> List[Dict[str, Any]]:
    """Validate the pool -> crew source rows owned by the pool extractor.

    The graph never interprets a type-tag 3 candidate's ``param1`` as a crew
    index: the analyzed pool consumers read those words as cost/availability
    and template-match values, and every observed ``child_type 4`` candidate
    carries zero there.  A crew template enters through a pool slot or source
    vehicle only when the source extractor states it explicitly, with its own
    source reference::

        {"schema": "aio.cmx2.pool-crew-source-rows.v1",
         "rows": [{"pool_slot": int|null, "vehicle_id": int|null,
                   "crew_template_id": int, "source_ref": str,
                   "owner_formation_id": int|null, "evidence": {...}}]}

    ``pool_slot`` and ``vehicle_id`` are the two owner keys; at least one is
    required.  Rows are applied only when that owner is in the requested root
    scope.
    """
    if not isinstance(document, dict):
        return []
    if document.get("schema") != POOL_CREW_SOURCE_SCHEMA:
        raise ValueError(
            "pool_crew_source must be an "
            f"{POOL_CREW_SOURCE_SCHEMA} document, got "
            f"{document.get('schema')!r}")
    rows: List[Dict[str, Any]] = []
    for raw in document.get("rows") or []:
        if not isinstance(raw, dict):
            continue
        pool_slot = _int_or_none(raw.get("pool_slot"))
        vehicle_id = _int_or_none(raw.get("vehicle_id"))
        crew_id = _int_or_none(raw.get("crew_template_id"))
        source_ref = raw.get("source_ref")
        if pool_slot is None and vehicle_id is None:
            raise ValueError(
                "a pool crew source row needs a pool_slot or a vehicle_id")
        if crew_id is None or not isinstance(source_ref, str):
            raise ValueError(
                "a pool crew source row needs an integer crew_template_id and "
                "an explicit source_ref")
        rows.append({
            "pool_slot": pool_slot,
            "vehicle_id": vehicle_id,
            "crew_template_id": crew_id,
            "source_ref": source_ref,
            "owner_formation_id": _int_or_none(raw.get("owner_formation_id")),
            "evidence": raw.get("evidence"),
        })
    return rows


def _id(kind: str, identity: Any, stage: str = "source") -> str:
    return f"personnel:cmbs:{kind}:{identity}:{stage}"


def _host_id(kind: str, identity: Any) -> str:
    return f"personnel:cmsf2:{kind}:{identity}:native"


def _int_or_none(value: Any) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _hex_or_int_or_none(value: Any) -> Optional[int]:
    """Reads an integer field that a producer may write as ``0x``-prefixed hex."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(text, 16) if text[:2].lower() == "0x" else int(text, 10)
        except ValueError:
            return None
    return None


def _dedupe(items: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[str] = set()
    unique: List[Dict[str, Any]] = []
    for item in items:
        key = json.dumps(item, sort_keys=True, separators=(",", ":"), default=str)
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    return unique


class _Graph:
    """Accumulates nodes/edges once and remembers which owners reached them."""

    def __init__(self, source_graph: Optional[Dict[str, Any]] = None) -> None:
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.node_order: List[str] = []
        self.edges: List[Dict[str, Any]] = []
        self._edge_keys: Set[str] = set()
        self.node_updates: List[Dict[str, Any]] = []
        self.template_node_ids: Dict[int, List[str]] = {}
        self.template_edges: Dict[int, List[Dict[str, Any]]] = {}
        self.template_reports: Dict[int, Dict[str, Any]] = {}
        self.crew_node_ids: Dict[int, List[str]] = {}
        self.crew_edges: Dict[int, List[Dict[str, Any]]] = {}
        self.crew_reports: Dict[int, Dict[str, Any]] = {}
        existing = source_graph if isinstance(source_graph, dict) else {}
        self.existing_node_ids: Set[str] = {
            node.get("id") for node in existing.get("nodes") or []
            if isinstance(node, dict) and isinstance(node.get("id"), str)}
        self.existing_edges: Set[Tuple[Any, Any, Any]] = {
            (edge.get("source"), edge.get("target"), edge.get("type"))
            for edge in existing.get("edges") or [] if isinstance(edge, dict)}

    # -- nodes -----------------------------------------------------------
    def add_node(self, node_id: str, node_type: str, name: str, status: str,
                 data: Dict[str, Any], *, owners: Iterable[int] = (),
                 crew_owners: Iterable[int] = ()) -> Dict[str, Any]:
        node = {"id": node_id, "type": node_type, "name": name,
                "status": status, "data": data}
        previous = self.nodes.get(node_id)
        if previous is None:
            self.nodes[node_id] = node
            self.node_order.append(node_id)
        else:
            if previous["type"] != node_type or previous["name"] != name:
                raise ValueError(
                    f"personnel source graph has conflicting node identity {node_id}")
            for key, value in data.items():
                if key not in previous["data"]:
                    previous["data"][key] = value
            node = previous
        for owner in owners:
            self._remember(self.template_node_ids, int(owner), node_id)
        for owner in crew_owners:
            self._remember(self.crew_node_ids, int(owner), node_id)
        return node

    def add_update(self, node_id: str, data: Dict[str, Any], *,
                   owners: Iterable[int] = (),
                   crew_owners: Iterable[int] = ()) -> None:
        """Record a non-destructive update for a node owned by the upstream graph."""
        update = {"id": node_id, "data": data}
        if update not in self.node_updates:
            self.node_updates.append(update)
        for owner in owners:
            self._remember(self.template_node_ids, int(owner), node_id)
        for owner in crew_owners:
            self._remember(self.crew_node_ids, int(owner), node_id)

    @staticmethod
    def _remember(bucket_map: Dict[int, List[str]], owner: int, value: str) -> None:
        bucket = bucket_map.setdefault(owner, [])
        if value not in bucket:
            bucket.append(value)

    # -- edges -----------------------------------------------------------
    def add_edge(self, source: str, target: str, edge_type: str, *,
                 slot_index: Optional[int] = None, count: int = 1,
                 owners: Iterable[int] = (), crew_owners: Iterable[int] = (),
                 skip_if_present_in: bool = False,
                 **details: Any) -> Dict[str, Any]:
        edge = {
            "source": source,
            "target": target,
            "type": edge_type,
            "slot_index": slot_index,
            "count": count,
            "details": details,
        }
        if skip_if_present_in and (source, target, edge_type) in self.existing_edges:
            return edge
        key = json.dumps(edge, sort_keys=True, separators=(",", ":"))
        if key not in self._edge_keys:
            self.edges.append(edge)
            self._edge_keys.add(key)
        for owner in owners:
            bucket = self.template_edges.setdefault(int(owner), [])
            if edge not in bucket:
                bucket.append(edge)
        for owner in crew_owners:
            bucket = self.crew_edges.setdefault(int(owner), [])
            if edge not in bucket:
                bucket.append(edge)
        return edge


# ---------------------------------------------------------------------------
# Closure / catalog helpers
# ---------------------------------------------------------------------------

def _dangling_endpoint_node(endpoint: str,
                            indexed: Dict[str, Dict[Any, Dict[str, Any]]],
                            graph_nodes: Optional[Dict[str, Dict[str, Any]]] = None
                            ) -> Optional[Dict[str, Any]]:
    """Return the captured node to reuse for a graph edge endpoint this run's
    sub-graph builders did not create — or None when nothing captured carries
    it.

    The builder graphs are INCREMENTS over a source graph (``_Graph.__init__``
    ``existing_node_ids``/``existing_edges``; ``add_update`` records
    ``node_updates`` for nodes an upstream pass owns).  An edge endpoint that
    exists in the catalog's captured source graph is upstream-owned: reuse that
    exact node (type/name/status/data) so the increment never invents a second
    identity that a dependency-slice merge would conflict with.  An endpoint
    nothing captured carries stays a typed dangling edge — a closure reference
    proves "referenced", not "object data captured", and the personnel
    dependency-slice merge consumes the final graph where the captured nodes
    are present.  No node is fabricated from a bare formation number or a
    reference alone.
    """
    captured = (graph_nodes or {}).get(endpoint)
    if isinstance(captured, dict) and captured.get("id") == endpoint:
        return {"type": captured.get("type"), "name": captured.get("name"),
                "status": captured.get("status") or "SOURCE_CAPTURED_NOT_MAPPED",
                "data": dict(captured.get("data") or {})}
    return None


def _need_index(closure: Dict[str, Any]) -> Dict[str, Dict[Any, Dict[str, Any]]]:
    indexed: Dict[str, Dict[Any, Dict[str, Any]]] = {}
    for entry in closure.get("needs") or []:
        if not isinstance(entry, dict):
            continue
        kind = entry.get("kind")
        identity = entry.get("id")
        if not isinstance(kind, str):
            continue
        try:
            hash(identity)
        except TypeError:
            continue
        indexed.setdefault(kind, {})[identity] = entry
    return indexed


def _ammo_packet_request_index(
        closure: Dict[str, Any]) -> Dict[int, List[Dict[str, Any]]]:
    """The closure's own scoped typed Ammo requests, rehydrated by identity.

    ``ammo_packet`` needs are projected from a source entry's ``ammo_requests``
    list and deduped by their identity dict, so each item here is one
    (template, window, slot, packet, count) tuple that the source itself names.
    Nothing is read from reason text and no mapping is introduced: the request
    keeps the ``host_packet_id_mapping`` the closure recorded, so a consumer
    still decides the binding from this run's artifacts.

    The D38 and D40 windows stay separate entries: a D38-window request is a
    different native consumer site and never borrows a D40 pair.
    """
    index: Dict[int, List[Dict[str, Any]]] = {}
    for entry in closure.get("needs") or []:
        if not isinstance(entry, dict) or entry.get("kind") != "ammo_packet":
            continue
        identity = entry.get("id")
        if not isinstance(identity, dict):
            continue
        template_id = _int_or_none(identity.get("template_id"))
        if template_id is None:
            continue
        index.setdefault(template_id, []).append({
            "template_id": template_id,
            "weapon_definition_40_id": _int_or_none(
                identity.get("weapon_definition_40_id")),
            "weapon_definition_38_id": _int_or_none(
                identity.get("weapon_definition_38_id")),
            "request_slot": _int_or_none(identity.get("request_slot")),
            "packet_id": _int_or_none(identity.get("packet_id")),
            "base_count": _int_or_none(identity.get("base_count")),
            "host_packet_id_mapping": entry.get("host_packet_id_mapping"),
            "source_provider": entry.get("source_provider"),
            "source_window_ref": entry.get("source_window_ref"),
            "source_ref": entry.get("source_ref"),
        })
    return index


def _packet_binding_claim_index(document: Any) -> Dict[
        Tuple[int, int, int, int, int], List[Dict[str, Any]]]:
    """The supplied packet-bindings document's claims, keyed by request scope.

    The document is the long-standing ``aio.personnel-packet-bindings.v1`` output
    of the personnel chain (``build_root_personnel_rows`` already embeds it in
    its own root document as ``packet_bindings``), so this reads the run's own
    artifact.  Only that schema's document object is accepted -- a bare list is
    not the artifact and proves nothing -- and the schema name is taken from the
    owning module instead of being restated here.

    Each entry is keyed by the exact request scope the source names --
    ``(template, D40, slot, source packet, base count)`` -- and every identity
    word the entry repeats must agree with that key: the entry must be owned by a
    ``personnel_weapon_definition_40`` row whose ``owner_source_index`` is the
    key's D40, and its own ``request_slot``/``source_packet_id``/``base_count``
    must equal the key's.  The owning template comes only from the entry's
    ``source_template_ids``; a missing or empty list is refused rather than
    back-filled from another field.

    Every surviving entry is indexed, whatever its status, so a scope carrying
    two entries is a conflict the caller must reject: filtering opposite statuses
    out here would leave a lone entry and silently promote it.
    """
    from personnel_packet_bindings import SCHEMA as packet_bindings_schema
    if not isinstance(document, dict):
        return {}
    if document.get("schema") != packet_bindings_schema:
        return {}
    bindings = document.get("bindings")
    if not isinstance(bindings, list):
        return {}
    index: Dict[Tuple[int, int, int, int, int], List[Dict[str, Any]]] = {}
    for entry in bindings:
        if not isinstance(entry, dict):
            continue
        if entry.get("owner_entity_type") != "personnel_weapon_definition_40":
            continue
        key = entry.get("binding_key")
        if not isinstance(key, dict):
            continue
        d40_id = _int_or_none(key.get("source_d40_id"))
        slot = _int_or_none(key.get("request_slot"))
        packet_id = _int_or_none(key.get("source_packet_id"))
        base_count = _int_or_none(key.get("base_count"))
        if None in (d40_id, slot, packet_id, base_count):
            continue
        if _int_or_none(entry.get("owner_source_index")) != d40_id:
            continue
        if _int_or_none(entry.get("request_slot")) != slot:
            continue
        if _int_or_none(entry.get("source_packet_id")) != packet_id:
            continue
        if _int_or_none(entry.get("base_count")) != base_count:
            continue
        template_ids = entry.get("source_template_ids")
        if not isinstance(template_ids, list) or not template_ids:
            continue
        for template_id in template_ids:
            template_id = _int_or_none(template_id)
            if template_id is None:
                continue
            index.setdefault(
                (template_id, d40_id, slot, packet_id, base_count), []).append({
                    "status": entry.get("status"),
                    "source_packet_id": packet_id,
                    "base_count": base_count,
                    "host_ammo_id": _int_or_none(entry.get("host_ammo_id")),
                    "terminal_source_ammo_id": _int_or_none(
                        entry.get("terminal_source_ammo_id")),
                    "crosswalk_status": entry.get("crosswalk_status"),
                    "crosswalk_emitted_private_row": entry.get(
                        "crosswalk_emitted_private_row"),
                })
    return index


def _native_ammo_reuse_index(document: Any) -> Dict[
        int, List[Dict[str, Any]]]:
    """The supplied builder-validated native Ammo reuse rows, by source id.

    ``document`` is the builder's own ``declared_subset.ammo_rows.native_reused``
    list.  Every row naming an integer source/host pair is indexed, whatever its
    decision, so a source id carrying two rows is a conflict the caller must
    reject; filtering the non-reuse rows out here would leave a lone reuse row
    and promote it by elimination.
    """
    if isinstance(document, dict):
        rows = document.get("native_reused")
    elif isinstance(document, list):
        rows = document
    else:
        return {}
    if not isinstance(rows, list):
        return {}
    index: Dict[int, List[Dict[str, Any]]] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        source_id = _int_or_none(row.get("source_id"))
        host_ammo_id = _int_or_none(row.get("host_ammo_id"))
        if source_id is None or host_ammo_id is None:
            continue
        index.setdefault(source_id, []).append({
            "decision": row.get("decision"),
            "source_id": source_id,
            "host_ammo_id": host_ammo_id,
            "emitted_private_row": row.get("emitted_private_row"),
        })
    return index


def _verified_ammo_binding_for_item(
        item: Dict[str, Any],
        template_reports: Dict[int, Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The one binding record this run already formed for a parent gap copy.

    A parent (crew-template) report holds a copy of each crew-definition slot's
    gap.  This looks the copy up by the five values the source names -- which
    definition row, which D40 window, which request slot, which source packet and
    which pair count -- in the definition's own template report, where
    ``_add_ammo_request`` and ``_close_catalog_d40_ammo_gaps`` already decided
    the binding from this run's private row.  Nothing is re-resolved here and
    nothing is inferred from the reason text; an item missing any of the five
    values, matching no record, or matching more than one keeps its gap.
    """
    if str(item.get("status")) != "AMMO_PACKET_HOST_MAPPING_UNRESOLVED":
        return None
    definition_id = _int_or_none(item.get("crew_definition_id"))
    d40_id = _int_or_none(item.get("weapon_definition_40_id"))
    slot = _int_or_none(item.get("request_slot"))
    packet_id = _int_or_none(item.get("packet_id"))
    base_count = _int_or_none(item.get("base_count"))
    if None in (definition_id, d40_id, slot, packet_id, base_count):
        return None
    report = (template_reports or {}).get(definition_id)
    if not isinstance(report, dict):
        return None
    matches = [
        binding for binding in report.get("ammo_packet_bindings") or []
        if isinstance(binding, dict)
        # Both proof classes are the same payload artifact read from the private
        # row; they differ only in whose host row the payload proves, and both
        # carry the payload offsets the record was decoded from.
        and binding.get("mapping_kind") in ("private_d40_row_packet_pair",
                                            NATIVE_REUSE_MAPPING_KIND)
        # Only a payload proof carries these two facts; the looser private pair
        # record with a private kind must never stand in for one, so the parent
        # requires the payload the binding was read from.
        and _int_or_none(binding.get("target_count")) is not None
        and _int_or_none(binding.get("payload_pair_offset_bytes")) is not None
        and _int_or_none(binding.get("source_template_id")) == definition_id
        and _int_or_none(binding.get("source_weapon_definition_id")) == d40_id
        and _int_or_none(binding.get("request_slot")) == slot
        and _int_or_none(binding.get("source_packet_id")) == packet_id
        and _int_or_none(binding.get("base_count")) == base_count]
    if len(matches) != 1:
        return None
    return matches[0]


def _roots_of(entry: Optional[Dict[str, Any]]) -> List[int]:
    if not entry:
        return []
    return sorted(root for root in (entry.get("root_formation_ids") or [])
                  if isinstance(root, int) and not isinstance(root, bool))


def _targets_of(entry: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not entry:
        return []
    return [dict(target) for target in entry.get("source_targets") or []
            if isinstance(target, dict)]


def _add_unresolved(report: Dict[str, Any], code: str, identity_domain: str,
                    source_id: Any, context: str, reason: str,
                    **extra: Any) -> None:
    item = {
        "dependency_id": code.lower(),
        "status": code,
        "identity_domain": identity_domain,
        "source_id": source_id,
        "context": context,
        "reason": reason,
    }
    item.update(extra)
    if item not in report["unresolved"]:
        report["unresolved"].append(item)


def _add_host_gap(report: Dict[str, Any], code: str, identity_domain: str,
                  source_id: Any, context: str, reason: str,
                  **extra: Any) -> None:
    item = {
        "code": code,
        "identity_domain": identity_domain,
        "source_id": source_id,
        "context": context,
        "reason": reason,
    }
    item.update(extra)
    if item not in report["host_gaps"]:
        report["host_gaps"].append(item)


def _tag9_support_records(closure: Dict[str, Any], catalog: Any) -> Dict[str, Any]:
    """Typed ``(type_tag 9, target_id)`` records for the graph report.

    A closure indexes its ``support`` needs by id alone, so one id can stand for
    a type_tag 9 and a type_tag 10 record at once.  The identity used here is
    always the pair, taken from ``source_targets`` and cross-checked against the
    closure's typed ``needed_support_ids`` list; the source capture is then
    asked for that exact pair (``catalog.unit_needs(9, id)``), never for the
    bare id.  The report records what the capture knows (payload id, consumers,
    weapon pairs) and keeps the host-conversion status unresolved: this graph
    never claims a host row.
    """
    from source_group_records import (  # local import: same tools directory
        GroupSourceError, discover_tag9_needs)

    try:
        discovery = discover_tag9_needs(closure)
    except GroupSourceError as exc:
        return {"ids": [], "records": {}, "unresolved": [{
            "dependency_id": "tag9_support_discovery",
            "status": "TAG9_SUPPORT_DISCOVERY_REFUSED",
            "identity_domain": "CMBS type_tag_9 selector table index",
            "source_id": None,
            "context": "root closure",
            "reason": str(exc),
        }], "host_gaps": [], "findings": []}

    records: Dict[str, Any] = {}
    unresolved: List[Dict[str, Any]] = []
    host_gaps: List[Dict[str, Any]] = []
    for target_id in discovery["ids"]:
        needs = catalog.unit_needs(9, target_id) if hasattr(catalog, "unit_needs") else {}
        record = {
            "source_id": target_id,
            "type_tag": 9,
            "identity_domain": "CMBS type_tag_9 selector table index",
            "identity_key": f"9:{target_id}",
            "owners": discovery["owners"].get(target_id) or [],
            "reach_kinds": discovery["reach_kinds"].get(target_id) or [],
            "host_conversion_status": needs.get("host_conversion_status"),
            "runtime_ready": needs.get("runtime_ready"),
            "payload_id": needs.get("payload_id"),
            "consumer_view_address": needs.get("consumer_view_address"),
            "consumers": needs.get("consumers") or [],
            "source_ammo_pairs": needs.get("source_runtime_weapon_pairs") or [],
            "capture_unresolved": needs.get("unresolved") or [],
            "runtime_ready_claim": False,
        }
        records[str(target_id)] = record
        for problem in record["capture_unresolved"]:
            unresolved.append({
                "dependency_id": "tag9_support_record",
                "status": problem.get("code") or "SUPPORT_RECORD_UNRESOLVED",
                "identity_domain": "CMBS type_tag_9 selector table index",
                "source_id": target_id,
                "context": f"unit:cmbs:9:{target_id}",
                "reason": problem.get("reason"),
            })
        if record["host_conversion_status"] != "converted":
            host_gaps.append({
                "code": "TAG9_HOST_ROW_NOT_PRODUCED",
                "identity_domain": "CMBS type_tag_9 selector table index",
                "source_id": target_id,
                "context": f"unit:cmbs:9:{target_id}",
                "reason": ("the source capture records this type_tag 9 record, and this "
                           "source-stage catalogue report is read without the same-pack "
                           "selector/payload union rows, so it carries no host "
                           "publication or installation evidence for this source id; "
                           "the source record itself stays source-only here"),
                "payload_id": record["payload_id"],
            })
    for finding in discovery.get("findings") or []:
        unresolved.append({
            "dependency_id": "tag9_support_identity",
            "status": str(finding.get("kind") or "TAG9_SUPPORT_IDENTITY"),
            "identity_domain": "CMBS type_tag_9 selector table index",
            "source_id": finding.get("need_id"),
            "context": "root closure support needs",
            "reason": finding,
        })
    return {"ids": discovery["ids"], "records": records,
            "unresolved": unresolved, "host_gaps": host_gaps,
            "findings": discovery.get("findings") or []}


def _new_template_report(template_id: int) -> Dict[str, Any]:
    return {
        "schema": TEMPLATE_DELTA_SCHEMA,
        "status": "SOURCE_GRAPH",
        "source_template_id": template_id,
        "identity_domains": dict(IDENTITY_DOMAINS),
        "owners": [],
        "crew_owners": [],
        "ammo_requests": [],
        "smallarm_ammo_references": [],
        "grenade_requests": [],
        "attachment_requests": [],
        "support_requests": [],
        "unresolved": [],
        "host_gaps": [],
        "runtime_ready": False,
    }


def _new_crew_report(crew_template_id: int) -> Dict[str, Any]:
    return {
        "schema": CREW_DELTA_SCHEMA,
        "status": "SOURCE_GRAPH",
        "source_crew_template_id": crew_template_id,
        "identity_domains": dict(IDENTITY_DOMAINS),
        "owners": [],
        "slots": [],
        "unresolved": [],
        "host_gaps": [],
        "runtime_ready": False,
    }


PRIMARY_SELECTOR_FIELD = "d38+0x00"
SUPPLEMENTARY_SELECTOR_FIELD = "d40+0x34"
PRIMARY_REQUEST_SCHEMA = "aio.cmx2.primary-weapon-requests.v1"


def _primary_request_index(document: Optional[Dict[str, Any]]
                           ) -> Dict[Tuple[str, int, int], Dict[str, Any]]:
    """Indexes a typed primary-request document by (kind, owner, record id).

    ``source_primary_weapon_requests.py`` reads the CMBS PE and emits one
    request per reached (template, D38) and (template, D40) owner.  The graph
    only enriches an owner it actually reached; a request for any other
    template is not pulled in here.
    """
    if not isinstance(document, dict):
        return {}
    if document.get("schema") != PRIMARY_REQUEST_SCHEMA:
        raise ValueError(
            f"primary request document schema is {document.get('schema')!r}, "
            f"expected {PRIMARY_REQUEST_SCHEMA!r}")
    index: Dict[Tuple[str, int, int], Dict[str, Any]] = {}
    for request in document.get("requests") or []:
        if not isinstance(request, dict):
            continue
        owner = request.get("owner") or {}
        template_id = owner.get("template_id")
        if type(template_id) is not int or isinstance(template_id, bool):
            continue
        kind = request.get("request_type")
        if kind == "primary_weapon_selector":
            record_id = owner.get("d38_id")
            key = ("primary", template_id, record_id)
        elif kind == "supplementary_heavyweapon_selector":
            record_id = owner.get("d40_id")
            key = ("supplementary", template_id, record_id)
        else:
            continue
        if type(record_id) is int and not isinstance(record_id, bool):
            index[key] = request
    return index


_PRIMARY_REQUEST_STATUS = {
    "SOURCE_RESOLVED_AND_EMITTER_OPEN": "SOURCE_PRIMARY_ROW_RESOLVED",
    "SOURCE_RESOLVED_EMITTER_SUPPRESSED_BY_PRIMARY_GATE": (
        "SOURCE_PRIMARY_ROW_RESOLVED_EMITTER_SUPPRESSED"),
    "SOURCE_RESOLVED_PRIMARY_GATE_UNREADABLE": (
        "SOURCE_PRIMARY_ROW_RESOLVED_GATE_UNREADABLE"),
    "SOURCE_PRIMARY_ROW_RESOLVED": "SOURCE_PRIMARY_ROW_RESOLVED",
    "SOURCE_ZERO_SELECTOR": "SOURCE_ZERO_SELECTOR",
    "SOURCE_SELECTOR_CONTEXT_REQUIRED": "SOURCE_SELECTOR_CONTEXT_REQUIRED",
    "SOURCE_OUTSIDE_PRIMARY_ROW_DOMAIN": "SOURCE_OUTSIDE_PRIMARY_ROW_DOMAIN",
    "SOURCE_REMAP_ROW_UNREADABLE": "SOURCE_REMAP_ROW_UNREADABLE",
    "SOURCE_UNRESOLVED": "SOURCE_SELECTOR_UNRESOLVED",
}

D38_TYPED_SCHEMA = "aio.cmx2.d38-typed-dependencies.v1"


def _typed_d38_index(document: Optional[Dict[str, Any]]
                     ) -> Dict[Tuple[int, int], Dict[str, List[Dict[str, Any]]]]:
    """Indexes the typed D38 Grenade/Attachment/Support requests by owner.

    The typed document is emitted by ``source_primary_weapon_requests.py`` with
    ``--grenade-crosswalk`` and ``--target-exe``; a document without the
    section leaves the graph exactly as before.  Requests for an owner the graph
    did not reach are never pulled in: the graph only annotates its own owners.
    """
    if not isinstance(document, dict):
        return {}
    typed = document.get("typed_dependencies")
    if not isinstance(typed, dict):
        return {}
    if typed.get("schema") != D38_TYPED_SCHEMA:
        raise ValueError(
            f"typed D38 section schema is {typed.get('schema')!r}, expected "
            f"{D38_TYPED_SCHEMA!r}")
    index: Dict[Tuple[int, int], Dict[str, List[Dict[str, Any]]]] = {}
    for group, key in (("grenade", "grenade_requests"),
                       ("attachment", "attachment_requests"),
                       ("support", "support_requests")):
        for request in typed.get(key) or []:
            if not isinstance(request, dict):
                raise ValueError(f"{key} must be objects")
            owner = request.get("owner") or {}
            template_id = owner.get("template_id")
            d38_id = owner.get("d38_id")
            if type(template_id) is not int or type(d38_id) is not int:
                raise ValueError(f"{key} entry has no integer owner")
            slot = index.setdefault((template_id, d38_id), {
                "grenade": [], "attachment": [], "support": []})
            slot[group].append(request)
    return index


def _private_grenade_binding(
        grenade_scope: Optional[Dict[str, Any]],
        private_d38: Optional[Dict[str, Any]], template_id: int, d38: int,
        slot: Optional[int], source_row: Optional[int],
        count: Optional[int]) -> Optional[Dict[str, Any]]:
    """Return the same-run appended-row binding for one D38 grenade slot.

    Both halves must agree on the identical slot: the allocator's own record and
    emitted payload (``private_d38["grenades"]``) and this run's declared
    ``0x48000000|source_id`` row for the same source identity
    (``grenade_scope["declared"]``).  A missing half, a conflicting duplicate, a
    different source row/count/tag proves nothing, so no binding is returned and
    the request keeps its unresolved host mapping.
    """
    if grenade_scope is None or slot is None or source_row is None:
        return None
    declared = grenade_scope.get("declared") or {}
    record = ((private_d38 or {}).get("grenades") or {}).get(
        (template_id, d38, slot))
    if not isinstance(record, dict):
        return None
    if (record.get("source_grenade_row_id") != source_row
            or record.get("count_i16") != count):
        return None
    tag = record.get("reference_tag")
    rows = declared.get("rows") or {}
    title = declared.get("source_title")
    entry = rows.get((title, source_row))
    if not isinstance(entry, dict):
        # A declared conflict removes the key, so this also covers duplicates.
        return None
    if entry.get("reference_tag") != tag:
        return None
    if (title, source_row) in (declared.get("conflicted") or set()):
        return None
    return {**record, "declared": entry}


def _add_typed_d38_dependencies(
        graph: _Graph, report: Dict[str, Any], template_id: int, d38: int,
        typed: Optional[Dict[str, List[Dict[str, Any]]]],
        private_d38: Optional[Dict[str, Any]] = None,
        grenade_scope: Optional[Dict[str, Any]] = None) -> None:
    """Adds the typed Grenade/Attachment/Support requests under the D38 node.

    Every request becomes a first-class node so the dependency slice and the
    allocator hand-off can see it, with the source row node it references and —
    only when the request carries a mapped binding — the host row node it is
    bound to.  An unmapped request stays a node with its unresolved code; it is
    never dropped and never given a guessed target.

    A Support request is answered from the same-run allocator document: the
    private D38 row for this owner is accepted only when its 0x38-byte source
    window still carries the request's own source Support id at +0x30 and its
    emitted 0x34-byte payload carries the value the allocator recorded there.
    ``TYPED_SOURCE_REQUEST_MAPPED`` means "this run published a value for the
    field", not "the load bound it": a private profile tag still needs the
    runtime union pass, so ``requires_runtime_binding`` stays true and
    ``runtime_ready`` stays false.
    """
    if not typed:
        return
    owner_node = _id("weapon_definition_38_index", d38, f"template{template_id}")
    if not any(typed.get(group) for group in ("grenade", "attachment", "support")):
        return
    for request in typed.get("grenade") or []:
        slot = request.get("slot_index")
        source_row = request.get("source_grenade_row_id")
        binding = request.get("binding") or {}
        mapped = binding.get("status") == "mapped"
        private_binding = None
        if not mapped:
            private_binding = _private_grenade_binding(
                grenade_scope, private_d38, template_id, d38, slot,
                source_row, request.get("source_nominal_count_i16"))
        node_id = _id("typed_d38_grenade_request",
                      f"t{template_id}_d38_{d38}_slot{slot}")
        report["grenade_requests"].append({
            "template_id": template_id, "d38_id": d38, "slot_index": slot,
            "source_row_id": source_row,
            "nominal_count_i16": request.get("source_nominal_count_i16"),
            # The effective status of this request in this run: a native
            # crosswalk hit, or an appended-row reference proven above, both
            # publish "mapped".  ``target_row_id`` stays the native host row and
            # is therefore null for the appended reference, whose tag is not a
            # row id.
            "binding_status": ("mapped"
                               if (mapped or private_binding is not None)
                               else binding.get("status")),
            # A native hit names the host row; an appended-row reference names a
            # tag, not a row id, so the field is explicitly null there.
            "target_row_id": (binding.get("target_row_id") if mapped else None),
            "request_id": request.get("request_id"),
        })
        node_data = {
            "identity_domain": "CMBS Grenade-pool row index (0x00A9B6D0/0x2C)",
            "source_template_id": template_id,
            "source_d38_id": d38,
            "slot_index": slot,
            "source_row_id": source_row,
            "source_nominal_count_i16": request.get("source_nominal_count_i16"),
            "native_guard": request.get("native_guard"),
            "native_scale": request.get("native_scale"),
            "binding": binding,
            "request_id": request.get("request_id"),
            "runtime_ready": False,
        }
        if private_binding is not None:
            tag = private_binding.get("reference_tag")
            node_data.update({
                "identity_domain": (
                    "CMBS Grenade-pool row index -> appended union reference tag"),
                "binding": {
                    "status": "mapped",
                    "identity_domain": (
                        "global Grenade union reference tag 0x48000000|source_id"),
                    "reference_tag": f"0x{tag:08X}",
                    "source_grenade_row_id": private_binding.get(
                        "source_grenade_row_id"),
                    "count_i16": private_binding.get("count_i16"),
                    "host_row_domain": "private",
                    "requires_runtime_binding": True,
                },
                "host_row_domain": "private",
                "requires_runtime_binding": True,
                "reference_tag": f"0x{tag:08X}",
                "source_request_binding": binding,
            })
        graph.add_node(
            node_id, "typed_d38_grenade_request",
            f"Template {template_id} D38 {d38} grenade slot {slot}",
            "TYPED_SOURCE_REQUEST_MAPPED"
            if (mapped or private_binding is not None)
            else "TYPED_SOURCE_REQUEST_UNMAPPED",
            node_data, owners=(template_id,))
        graph.add_edge(owner_node, node_id, "requests_grenade_row", count=1,
                       owners=(template_id,), slot_index=slot,
                       source_row_id=source_row)
        if type(source_row) is int and source_row > 0:
            source_node = _id("grenade_row", source_row)
            graph.add_node(
                source_node, "source_grenade_row",
                f"CMBS Grenade row {source_row}",
                "SOURCE_ROW_REFERENCED",
                {"identity_domain": "CMBS Grenade-pool row index (0x00A9B6D0/0x2C)",
                 "source_id": source_row,
                 "runtime_ready": False}, owners=(template_id,))
            graph.add_edge(node_id, source_node, "references_grenade_row",
                           count=1, owners=(template_id,))
            if mapped:
                target_node = _host_id("grenade_row", binding.get("target_row_id"))
                graph.add_node(
                    target_node, "native_host_grenade_row",
                    f"CMSF2 grenade row {binding.get('target_row_id')}",
                    "RESOLVED",
                    {"identity_domain": "CMSF2 native grenade row index",
                     "target_id": binding.get("target_row_id"),
                     "mapping_kind": binding.get("mapping_kind"),
                     "evidence": binding.get("basis"),
                     "runtime_ready": False}, owners=(template_id,))
                graph.add_edge(node_id, target_node, "binds_host_grenade_row",
                               count=1, owners=(template_id,),
                               mapping_status="mapped")
            elif private_binding is not None:
                # The row ships appended: the slot carries a union reference tag
                # the load resolves, so there is no host row id to name here.
                tag = private_binding.get("reference_tag")
                target_node = (f"personnel:cmsf2:private_grenade_row:"
                               f"0x{tag:08X}:private")
                graph.add_node(
                    target_node, "private_grenade_row",
                    f"CMSF2 appended grenade row 0x{tag:08X}",
                    "PRIVATE_REFERENCE_PUBLISHED",
                    {"identity_domain": "global Grenade union reference tag",
                     "reference_tag": f"0x{tag:08X}",
                     "source_grenade_row_id": private_binding.get(
                         "source_grenade_row_id"),
                     "source_name": (private_binding.get("declared") or {}).get(
                         "source_name"),
                     "host_row_domain": "private",
                     "requires_runtime_binding": True,
                     "runtime_ready": False}, owners=(template_id,))
                graph.add_edge(node_id, target_node,
                               "binds_private_grenade_reference", count=1,
                               owners=(template_id,), mapping_status="mapped")
        if not mapped and private_binding is None:
            _add_unresolved(
                report, "D38_GRENADE_ROW_UNMAPPED",
                "CMBS Grenade-pool row index", source_row,
                f"template {template_id} D38 {d38} grenade slot {slot}",
                str(binding.get("reason") or "no typed binding"))
    for request in typed.get("attachment") or []:
        slot = request.get("slot_index")
        source_id = request.get("source_attachment_id")
        binding = request.get("binding") or {}
        mapped = binding.get("status") == "mapped"
        node_id = _id("typed_d38_attachment_request",
                      f"t{template_id}_d38_{d38}_slot{slot}")
        report["attachment_requests"].append({
            "template_id": template_id, "d38_id": d38, "slot_index": slot,
            "source_id": source_id,
            "binding_status": binding.get("status"),
            "target_id": binding.get("target_id"),
            "mapping_kind": binding.get("mapping_kind"),
            "request_id": request.get("request_id"),
        })
        graph.add_node(
            node_id, "typed_d38_attachment_request",
            f"Template {template_id} D38 {d38} attachment slot {slot}",
            "TYPED_SOURCE_REQUEST_MAPPED" if mapped
            else "TYPED_SOURCE_REQUEST_UNMAPPED",
            {
                "identity_domain": request.get("identity_domain"),
                "source_template_id": template_id,
                "source_d38_id": d38,
                "slot_index": slot,
                "source_attachment_id": source_id,
                "native_semantics": request.get("native_semantics"),
                "binding": binding,
                "request_id": request.get("request_id"),
                "runtime_ready": False,
            }, owners=(template_id,))
        graph.add_edge(owner_node, node_id, "requests_attachment_id", count=1,
                       owners=(template_id,), slot_index=slot,
                       source_id=source_id)
        source_node = _id("attachment_row", source_id)
        graph.add_node(
            source_node, "source_attachment_row",
            f"CMBS Attachment row {source_id}",
            "SOURCE_ROW_REFERENCED",
            {"identity_domain": request.get("identity_domain"),
             "source_id": source_id,
             "weight_f32": binding.get("weight_f32"),
             "runtime_ready": False}, owners=(template_id,))
        graph.add_edge(node_id, source_node, "references_attachment_row",
                       count=1, owners=(template_id,))
        if mapped:
            target_node = _host_id("attachment_row", binding.get("target_id"))
            graph.add_node(
                target_node, "native_host_attachment_row",
                f"CMSF2 Attachment row {binding.get('target_id')}",
                "RESOLVED",
                {"identity_domain": "CMSF2 Attachment id",
                 "target_id": binding.get("target_id"),
                 "mapping_kind": binding.get("mapping_kind"),
                 "table_sha256": binding.get("table_sha256"),
                 "weight_f32": binding.get("weight_f32"),
                 "runtime_ready": False}, owners=(template_id,))
            graph.add_edge(node_id, target_node, "binds_host_attachment_row",
                           count=1, owners=(template_id,),
                           mapping_status="mapped")
        else:
            _add_unresolved(
                report, "D38_ATTACHMENT_ID_UNMAPPED",
                "CMBS Attachment id", source_id,
                f"template {template_id} D38 {d38} attachment slot {slot}",
                str(binding.get("reason") or "no typed binding"))
    for request in typed.get("support") or []:
        source_id = request.get("source_support_id")
        field = request.get("field")
        field = field if isinstance(field, dict) else {}
        source_int = _int_or_none(source_id)
        node_id = _id("typed_d38_support_request",
                      f"t{template_id}_d38_{d38}")
        report["support_requests"].append({
            "template_id": template_id, "d38_id": d38,
            "source_support_id": source_id,
            "request_id": request.get("request_id"),
        })
        binding = None
        if (_int_or_none(field.get("offset")) == D38_SUPPORT_OFFSET
                and source_int is not None):
            binding = ((private_d38 or {}).get("supports") or {}).get(
                (template_id, d38, source_int))
        data = {
            "identity_domain": "CMBS Support table index",
            "source_template_id": template_id, "source_d38_id": d38,
            "source_support_id": source_id,
            "request_id": request.get("request_id"),
            "runtime_ready": False,
        }
        if binding is not None:
            # The allocator published this field in the same run.  "Mapped" here
            # means allocated, never runtime-bound: a native host row ordinal is
            # still only an index, and a private profile tag is rewritten by the
            # load's union pass before the consumer reads it.  The node's own
            # ``binding`` is this node's effective status; the producer request's
            # unmapped claim is kept apart as provenance, never as a second
            # current status.
            status = "TYPED_SOURCE_REQUEST_MAPPED"
            if binding.get("host_row_domain") == "native":
                target = binding.get("target_support_id")
                data["target_support_id"] = target
                data["identity_domain"] = (
                    "CMBS Support table index -> CMSF2 native class-3 row")
                data["binding"] = {
                    "status": "mapped",
                    "identity_domain": (
                        "CMSF2 class-3 support/mortar profile row index"),
                    "target_support_id": target,
                    "host_row_domain": "native",
                    "requires_runtime_binding": False,
                }
            else:
                reference = binding.get("profile_reference")
                data["profile_reference"] = f"0x{reference:08X}"
                data["source_profile_id"] = binding.get("source_profile_id")
                data["binding_rule"] = binding.get("binding_rule")
                data["identity_domain"] = (
                    "CMBS Support table index -> private class-3 profile tag")
                data["binding"] = {
                    "status": "mapped",
                    "identity_domain": (
                        "class-3 support/mortar profile reference tag"),
                    "profile_reference": f"0x{reference:08X}",
                    "source_profile_id": binding.get("source_profile_id"),
                    "host_row_domain": "private",
                    "requires_runtime_binding": True,
                }
            data.update({
                "host_row_domain": binding.get("host_row_domain"),
                "requires_runtime_binding": binding.get(
                    "requires_runtime_binding"),
                "allocator_status": binding.get("allocator_status"),
                "crosswalk": binding.get("crosswalk"),
                "source_request_binding": request.get("binding"),
            })
        else:
            status = "TYPED_SOURCE_REQUEST_UNMAPPED"
            data["binding"] = request.get("binding")
        graph.add_node(
            node_id, "typed_d38_support_request",
            f"Template {template_id} D38 {d38} Support request",
            status, data, owners=(template_id,))
        graph.add_edge(owner_node, node_id, "requests_support_index", count=1,
                       owners=(template_id,), source_support_id=source_id)
        if binding is None:
            _add_unresolved(
                report, "D38_SUPPORT_INDEX_UNMAPPED", "CMBS Support table index",
                source_id, f"template {template_id} D38 {d38}",
                str((request.get("binding") or {}).get("reason")
                    or "no typed binding"))
            continue
        if binding.get("host_row_domain") == "native":
            target = binding.get("target_support_id")
            target_node = _host_id("support_row", target)
            graph.add_node(
                target_node, "native_host_support_row",
                f"CMSF2 class-3 support row {target}",
                "RESOLVED",
                {"identity_domain": (
                    "CMSF2 class-3 support/mortar profile row index"),
                 "target_support_id": target,
                 "host_row_domain": "native",
                 "host_row_address": (binding.get("crosswalk") or {}).get(
                     "host_row_address"),
                 "mapping_kind": "allocator_support_crosswalk",
                 "requires_runtime_binding": False,
                 "runtime_ready": False}, owners=(template_id,))
            graph.add_edge(node_id, target_node, "binds_host_support_row",
                           count=1, owners=(template_id,),
                           mapping_status="mapped")
        else:
            reference = binding.get("profile_reference")
            target_node = (f"personnel:cmsf2:private_support_profile:"
                           f"0x{reference:08X}:private")
            graph.add_node(
                target_node, "private_support_profile",
                f"CMSF2 private support profile 0x{reference:08X}",
                "PRIVATE_PROFILE_REFERENCE_PUBLISHED",
                {"identity_domain": (
                    "class-3 support/mortar profile reference tag"),
                 "profile_reference": f"0x{reference:08X}",
                 "source_profile_id": binding.get("source_profile_id"),
                 "host_row_domain": "private",
                 "requires_runtime_binding": True,
                 "binding_rule": binding.get("binding_rule"),
                 "runtime_ready": False}, owners=(template_id,))
            graph.add_edge(node_id, target_node,
                           "binds_private_support_profile", count=1,
                           owners=(template_id,), mapping_status="mapped")


def _add_primary_selector(graph: _Graph, report: Dict[str, Any],
                          template_id: int, d38: int,
                          selector_need: Optional[Dict[str, Any]],
                          primary_request: Optional[Dict[str, Any]]) -> None:
    """Adds the D38 +0x00 primary-row request and its resolved source rows.

    The catalog need exists even without a PE read; it keeps the raw selector
    and its native address.  When the typed request document is supplied, the
    node also carries the resolver branch, the gate conditions, the real source
    primary ordinal(s) and the two-row combination.  No private or host ordinal
    is ever assigned here: a private selector is not a physical row index.
    """
    if selector_need is None and primary_request is None:
        return
    owner = (primary_request or {}).get("owner") or {}
    source_ref = ((selector_need or {}).get("source_ref")
                  or owner.get("source_ref"))
    node_id = _id("primary_weapon_selector_request", d38, f"template{template_id}")
    if primary_request is not None:
        status = _PRIMARY_REQUEST_STATUS.get(
            primary_request.get("status"), "SOURCE_SELECTOR_UNRESOLVED")
        data = {
            "identity_domain": "CMBS primary physical row index",
            "source_field": PRIMARY_SELECTOR_FIELD,
            "source_template_id": template_id,
            "source_weapon_definition_38_id": d38,
            "source_ref": source_ref,
            "request_id": primary_request.get("request_id"),
            "selector": (primary_request.get("field") or {}).get("value"),
            "selector_branch": primary_request.get("selector_branch"),
            "gate_word_i16": (primary_request.get("gate_word") or {}).get("value"),
            "conditions": primary_request.get("active_conditions"),
            "consumers": primary_request.get("consumers"),
            "selector_resolution": primary_request.get("selector_resolution"),
            "combination": primary_request.get("combination"),
            "resolved_source_primary_rows": [
                member.get("ordinal")
                for member in primary_request.get("resolved_source_primary_rows") or []],
            "private_selector_note": (
                "the source selector and the source primary physical row index "
                "are source identities; no host/private ordinal is derived here"),
            "runtime_ready": False,
        }
    else:
        status = "SOURCE_SELECTOR_TYPED_NEED"
        data = {
            "identity_domain": "CMBS primary physical row index",
            "source_field": PRIMARY_SELECTOR_FIELD,
            "source_template_id": template_id,
            "source_weapon_definition_38_id": d38,
            "source_ref": source_ref,
            "selector": (selector_need or {}).get("selector_id"),
            "selector_resolution_status": (selector_need or {}).get(
                "resolution_status"),
            "resolver": (selector_need or {}).get("resolver"),
            "resolved_source_primary_rows": [],
            "note": ("the captured selector is a typed need; the PE-resolution "
                     "document was not supplied to this graph run, so no "
                     "primary row and no remap value is asserted"),
            "runtime_ready": False,
        }
    graph.add_node(node_id, "source_primary_weapon_selector_request",
                   f"Template {template_id} D38 {d38} primary weapon selector",
                   status, data, owners=(template_id,))
    graph.add_edge(_id("weapon_definition_38_index", d38, f"template{template_id}"),
                   node_id, "requests_primary_weapon_selector", count=1,
                   owners=(template_id,),
                   source_template_id=template_id,
                   source_field=PRIMARY_SELECTOR_FIELD)
    report.setdefault("primary_weapon_requests", []).append({
        "request_node_id": node_id,
        "source_field": PRIMARY_SELECTOR_FIELD,
        "weapon_definition_38_id": d38,
        "selector": data.get("selector"),
        "status": status,
        "resolved_source_primary_rows": data.get(
            "resolved_source_primary_rows"),
        "provider": ("aio.cmx2.primary-weapon-requests.v1"
                     if primary_request is not None
                     else "catalog typed need"),
    })
    resolved_rows = data.get("resolved_source_primary_rows") or []
    for ordinal in resolved_rows:
        if type(ordinal) is not int:
            continue
        row_node = f"personnel:cmbs:primary_row:{ordinal}:source"
        member = next(
            (item for item in (primary_request or {}).get(
                "resolved_source_primary_rows") or []
             if item.get("ordinal") == ordinal), {}) if primary_request else {}
        graph.add_node(row_node, "source_primary_row",
                       f"CMBS primary physical row {ordinal}",
                       "SOURCE_PRIMARY_ROW_REFERENCED",
                       {
                           "identity_domain": "CMBS primary physical row index",
                           "source_id": ordinal,
                           "row_va": member.get("row_va"),
                           "gate_byte_offset": member.get("gate_byte_offset"),
                           "gate_byte": member.get("gate_byte"),
                           "runtime_ready": False,
                       }, owners=(template_id,))
        graph.add_edge(node_id, row_node, "resolves_to_source_primary_row",
                       count=1, owners=(template_id,),
                       member_role=member.get("role"),
                       source_primary_ordinal=ordinal,
                       source_template_id=template_id,
                       source_field=PRIMARY_SELECTOR_FIELD)
    if status == "SOURCE_SELECTOR_TYPED_NEED":
        _add_unresolved(
            report, "PRIMARY_WEAPON_SELECTOR_RESOLUTION_NOT_PROVIDED",
            "CMBS primary physical row index", data.get("selector"),
            f"template {template_id} D38 {d38} +0x00",
            "the captured selector is present, but the PE selector-resolution "
            "document was not supplied, so the primary row(s) stay a typed need")
    elif status in ("SOURCE_SELECTOR_CONTEXT_REQUIRED",
                    "SOURCE_OUTSIDE_PRIMARY_ROW_DOMAIN",
                    "SOURCE_REMAP_ROW_UNREADABLE",
                    "SOURCE_SELECTOR_UNRESOLVED"):
        _add_unresolved(
            report, f"PRIMARY_WEAPON_SELECTOR_{status}", 
            "CMBS primary physical row index", data.get("selector"),
            f"template {template_id} D38 {d38} +0x00",
            ((primary_request or {}).get("selector_resolution") or {}).get(
                "resolution") or status)


def _add_supplementary_selector(graph: _Graph, report: Dict[str, Any],
                                template_id: int, d40: int,
                                selector_need: Optional[Dict[str, Any]],
                                supplementary_request: Optional[Dict[str, Any]]
                                ) -> None:
    """Adds the D40 +0x34 supplementary selector, never as the primary rifle."""
    if selector_need is None and supplementary_request is None:
        return
    owner = (supplementary_request or {}).get("owner") or {}
    node_id = _id("supplementary_selector_request", d40, f"template{template_id}")
    if supplementary_request is not None:
        status = _PRIMARY_REQUEST_STATUS.get(
            supplementary_request.get("status"), "SOURCE_SELECTOR_UNRESOLVED")
        data = {
            "identity_domain": "CMBS primary physical row index",
            "source_field": SUPPLEMENTARY_SELECTOR_FIELD,
            "source_template_id": template_id,
            "source_weapon_definition_40_id": d40,
            "request_id": supplementary_request.get("request_id"),
            "selector": (supplementary_request.get("field") or {}).get("value"),
            "selector_branch": supplementary_request.get("selector_branch"),
            "conditions": supplementary_request.get("active_conditions"),
            "consumers": supplementary_request.get("consumers"),
            "selector_resolution": supplementary_request.get("selector_resolution"),
            "primary_weapon": False,
            "resolved_source_primary_rows": [
                member.get("ordinal")
                for member in supplementary_request.get(
                    "resolved_source_primary_rows") or []],
            "runtime_ready": False,
        }
    else:
        status = "SOURCE_SELECTOR_TYPED_NEED"
        data = {
            "identity_domain": "CMBS primary physical row index",
            "source_field": SUPPLEMENTARY_SELECTOR_FIELD,
            "source_template_id": template_id,
            "source_weapon_definition_40_id": d40,
            "selector": (selector_need or {}).get("selector_id"),
            "selector_resolution_status": (selector_need or {}).get(
                "resolution_status"),
            "primary_weapon": False,
            "resolved_source_primary_rows": [],
            "note": ("supplementary HeavyWeapon selector; not the D38 primary "
                     "weapon reference, and no PE-resolution document was supplied"),
            "runtime_ready": False,
        }
    graph.add_node(node_id, "source_supplementary_heavyweapon_selector_request",
                   f"Template {template_id} D40 {d40} supplementary selector",
                   status, data, owners=(template_id,))
    graph.add_edge(_id("weapon_definition_40_index", d40, f"template{template_id}"),
                   node_id, "requests_supplementary_heavyweapon_selector",
                   count=1, owners=(template_id,),
                   source_template_id=template_id,
                   source_field=SUPPLEMENTARY_SELECTOR_FIELD,
                   primary_weapon=False)
    report.setdefault("supplementary_selector_requests", []).append({
        "request_node_id": node_id,
        "source_field": SUPPLEMENTARY_SELECTOR_FIELD,
        "weapon_definition_40_id": d40,
        "selector": data.get("selector"),
        "status": status,
        "resolved_source_primary_rows": data.get(
            "resolved_source_primary_rows"),
        "primary_weapon": False,
    })
    for ordinal in data.get("resolved_source_primary_rows") or []:
        if type(ordinal) is not int:
            continue
        row_node = f"personnel:cmbs:primary_row:{ordinal}:source"
        member = next(
            (item for item in (supplementary_request or {}).get(
                "resolved_source_primary_rows") or []
             if item.get("ordinal") == ordinal), {}) if supplementary_request else {}
        graph.add_node(row_node, "source_primary_row",
                       f"CMBS primary physical row {ordinal}",
                       "SOURCE_PRIMARY_ROW_REFERENCED",
                       {
                           "identity_domain": "CMBS primary physical row index",
                           "source_id": ordinal,
                           "row_va": member.get("row_va"),
                           "gate_byte_offset": member.get("gate_byte_offset"),
                           "gate_byte": member.get("gate_byte"),
                           "runtime_ready": False,
                       }, owners=(template_id,))
        graph.add_edge(node_id, row_node,
                       "resolves_to_source_primary_row", count=1,
                       owners=(template_id,),
                       member_role=member.get("role"),
                       source_primary_ordinal=ordinal,
                       source_template_id=template_id,
                       source_field=SUPPLEMENTARY_SELECTOR_FIELD,
                       primary_weapon=False)
    if status in ("SOURCE_SELECTOR_TYPED_NEED",
                  "SOURCE_SELECTOR_CONTEXT_REQUIRED",
                  "SOURCE_OUTSIDE_PRIMARY_ROW_DOMAIN",
                  "SOURCE_REMAP_ROW_UNREADABLE"):
        _add_unresolved(
            report, f"SUPPLEMENTARY_HEAVYWEAPON_SELECTOR_{status}",
            "CMBS primary physical row index", data.get("selector"),
            f"template {template_id} D40 {d40} +0x34",
            "the supplementary selector is a typed need; it is not the primary "
            "weapon reference and no host mapping is asserted")



def _summary(report: Dict[str, Any], nodes: int, edges: int,
             **extra: Any) -> Dict[str, Any]:
    counts: Dict[str, int] = {}
    for item in report.get("unresolved") or []:
        code = str(item.get("status"))
        counts[code] = counts.get(code, 0) + 1
    summary = {
        "generated": True,
        "node_count": nodes,
        "edge_count": edges,
        "unresolved_counts": counts,
        "unresolved_total": len(report.get("unresolved") or []),
        "host_gap_total": len(report.get("host_gaps") or []),
        "runtime_ready": False,
    }
    summary.update(extra)
    return summary


def _profile_rows(profile_projection: Optional[Dict[str, Any]]
                  ) -> Dict[int, Dict[str, Any]]:
    rows: Dict[int, Dict[str, Any]] = {}
    if not isinstance(profile_projection, dict):
        return rows
    for row in profile_projection.get("profiles") or []:
        if not isinstance(row, dict):
            continue
        index = _int_or_none(row.get("source_profile_definition_index"))
        if index is not None:
            rows[index] = row
    return rows


def _appearance_rows(appearance_projection: Optional[Dict[str, Any]]
                     ) -> Dict[int, Dict[str, Any]]:
    rows: Dict[int, Dict[str, Any]] = {}
    if not isinstance(appearance_projection, dict):
        return rows
    batch = appearance_projection.get("target_appearance_index_batch_field_writes")
    if not isinstance(batch, dict):
        return rows
    for position, row in enumerate(batch.get("mapped_rows") or []):
        if not isinstance(row, dict):
            continue
        result_id = _int_or_none(row.get("source_appearance_result_id"))
        if result_id is not None:
            enriched = dict(row)
            enriched["__mapped_index"] = position
            rows[result_id] = enriched
    return rows


def _equipment_rows(equipment_projection: Optional[Dict[str, Any]]
                    ) -> Dict[int, Dict[str, Any]]:
    rows: Dict[int, Dict[str, Any]] = {}
    if not isinstance(equipment_projection, dict):
        return rows
    for position, row in enumerate(equipment_projection.get("rows") or []):
        if not isinstance(row, dict):
            continue
        template_id = _int_or_none(row.get("source_template_id"))
        if template_id is not None:
            enriched = dict(row)
            enriched["__row_index"] = position
            rows[template_id] = enriched
    return rows


def _crew_row_index(crew_rows: Optional[Dict[str, Any]]
                    ) -> Dict[int, Dict[str, Any]]:
    rows: Dict[int, Dict[str, Any]] = {}
    if not isinstance(crew_rows, dict):
        return rows
    if crew_rows.get("schema") != "cmsf2-crew-template-merged-rows-v1":
        raise ValueError(
            "crew_rows must be a cmsf2-crew-template-merged-rows-v1 document")
    for row in crew_rows.get("rows") or []:
        if not isinstance(row, dict):
            continue
        key = _int_or_none(row.get("source_crew_template_id"))
        if key is None:
            key = _int_or_none(row.get("source_template_index"))
        if key is not None:
            rows[key] = row
    return rows


def _context_selection(context: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Return the resolved selection/dependency facts of one explicit context."""
    if not isinstance(context, dict):
        return {}
    selection = context.get("selection") if isinstance(context.get("selection"), dict) else {}
    dependencies = (context.get("dependencies")
                    if isinstance(context.get("dependencies"), dict) else {})
    result_id = _int_or_none(selection.get("selected_source_appearance_result_id"))
    if result_id is None:
        result_id = _int_or_none(dependencies.get("source_appearance_result_id"))
    return {
        "selected_source_appearance_result_id": result_id,
        "selected_source_profile_definition_index": _int_or_none(
            selection.get("selected_source_profile_definition_index")),
        "selection_path": selection.get("selection_path"),
        "host_appearance_result_id": _int_or_none(
            dependencies.get("host_appearance_result_id")),
        "host_binding_status": dependencies.get("host_binding_status"),
        "host_binding_basis": dependencies.get("host_binding_basis"),
        "target_profile_id": _int_or_none(selection.get("target_profile_id")),
        "constructor_effective_source_appearance_result_id": _int_or_none(
            selection.get("constructor_effective_source_appearance_result_id")),
    }


# ---------------------------------------------------------------------------
# Squad / team / crew records
# ---------------------------------------------------------------------------

def add_squad_graph(graph: _Graph, catalog: Any, squad_id: int,
                    entry: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Add one reached squad record and its captured team references."""
    squad_needs = catalog.unit_needs(5, squad_id)
    if squad_needs.get("kind") != "squad":
        raise ValueError(
            f"source catalog returned {squad_needs.get('kind')!r} for squad {squad_id}")
    node_id = _id("squad", squad_id)
    team_refs = [
        {"slot_index": team.get("squad_slot_index"), "team_id": team.get("id")}
        for team in squad_needs.get("teams") or []]
    graph.add_node(node_id, _EXISTING_NODE_TYPES["squad"], f"CMBS squad {squad_id}",
                   "SOURCE_CAPTURED_NOT_MAPPED", {
                       "identity_domain": IDENTITY_DOMAINS["squad"],
                       "source_id": squad_id,
                       "source_ref": squad_needs.get("source_ref"),
                       "team_refs": team_refs,
                       "root_formation_ids": _roots_of(entry),
                       "scope": ("captured type_tag_5 squad record reached from "
                                 "the declared roots"),
                   })
    unit_id = f"unit:cmbs:5:{squad_id}"
    if unit_id in graph.existing_node_ids:
        graph.add_update(unit_id, {"personnel_dependency_slice": {
            "source_record_ref": squad_needs.get("source_ref"),
            "personnel_slice_node_id": node_id,
            "personnel_slice_report": "reports/personnel_dependency_slice.json",
        }})
        graph.add_edge(unit_id, node_id, "expands_source_record",
                       details_scope="source squad record")
    report = {"owners": _targets_of(entry),
              "team_refs": team_refs,
              "team_ids": [team["team_id"] for team in team_refs
                           if _int_or_none(team["team_id"]) is not None],
              "unresolved": []}
    for item in squad_needs.get("unresolved") or []:
        _add_unresolved(report, str(item.get("code")), IDENTITY_DOMAINS["squad"],
                        squad_id, "squad record", str(item.get("reason")))
    return report


def add_team_graph(graph: _Graph, catalog: Any, team_id: int,
                   entry: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Add one reached team record and its captured soldier-template slots."""
    team_needs = catalog.unit_needs(6, team_id)
    if team_needs.get("kind") != "team":
        raise ValueError(
            f"source catalog returned {team_needs.get('kind')!r} for team {team_id}")
    node_id = _id("team", team_id)
    slots = [
        {"slot_index": template.get("team_slot_index"),
         "soldier_template_id": template.get("id"),
         "second_dword_raw": template.get("second_dword_raw")}
        for template in team_needs.get("soldier_templates") or []]
    graph.add_node(node_id, _EXISTING_NODE_TYPES["team"], f"CMBS team {team_id}",
                   "SOURCE_CAPTURED_NOT_MAPPED", {
                       "identity_domain": IDENTITY_DOMAINS["team"],
                       "source_id": team_id,
                       "source_ref": team_needs.get("source_ref"),
                       "soldier_template_slots": [
                           {**slot,
                            "member_second_dword_semantics": (
                                "UNKNOWN; preserved as a constructor parameter, "
                                "not a member count")}
                           for slot in slots],
                       "root_formation_ids": _roots_of(entry),
                       "scope": ("captured type_tag_6 team record reached from "
                                 "the declared roots"),
                   })
    unit_id = f"unit:cmbs:6:{team_id}"
    if unit_id in graph.existing_node_ids:
        graph.add_update(unit_id, {"personnel_dependency_slice": {
            "source_record_ref": team_needs.get("source_ref"),
            "personnel_slice_node_id": node_id,
            "personnel_slice_report": "reports/personnel_dependency_slice.json",
        }})
        graph.add_edge(unit_id, node_id, "expands_source_record",
                       details_scope="source team record")
    report = {"owners": _targets_of(entry),
              "template_slots": slots,
              "unresolved": []}
    for item in team_needs.get("unresolved") or []:
        _add_unresolved(report, str(item.get("code")), IDENTITY_DOMAINS["team"],
                        team_id, "team record", str(item.get("reason")),
                        **({"scope": item["scope"]} if item.get("scope") else {}))
    return report


def add_crew_graph(graph: _Graph, crew_template_id: int,
                   entry: Optional[Dict[str, Any]],
                   crew_rows: Dict[int, Dict[str, Any]],
                   private_slot_bindings: Optional[List[Dict[str, Any]]] = None
                   ) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Add one required crew template and the crew view that captured it.

    The crew template id is the type-tag 4 slot ``param1`` (team-row /
    crew-view domain).  Its captured slots name crew-definition rows, which are
    the same SoldierTemplate reader rows (``0x00C41D18 + index*0x18``) that
    carry a profile index and the D38/D40 consumer windows; each one becomes a
    real template need.  When no crew view was captured the id keeps its own
    node and the catalog's explicit unresolved codes -- nothing is invented and
    the crew id is never treated as a SoldierTemplate id.
    """
    report = _new_crew_report(crew_template_id)
    report["owners"] = _targets_of(entry)
    report["vehicle_ids"] = sorted(
        int(value) for value in (entry or {}).get("vehicle_ids") or []
        if isinstance(value, int) and not isinstance(value, bool))
    row = crew_rows.get(crew_template_id)
    closure_slots = [slot for slot in (entry or {}).get("slots") or []
                     if isinstance(slot, dict)]
    node_id = _id("crew_template", crew_template_id)
    data = {
        "identity_domain": IDENTITY_DOMAINS["crew_template"],
        "source_id": crew_template_id,
        "source_ref": (entry or {}).get("source_ref"),
        "root_formation_ids": _roots_of(entry),
        "vehicle_ids": report["vehicle_ids"],
        "crew_view_status": (entry or {}).get("crew_view_status"),
        "team_row_va": (entry or {}).get("team_row_va"),
        "crew_view_va": (entry or {}).get("crew_view_va"),
        "crew_view_captured": bool(closure_slots),
        "scope": ("type-tag 4 slot param1; the crew view is the team row's "
                  "+0x04 consumer window, not a SoldierTemplate id"),
    }
    if closure_slots:
        data["source_slot_count"] = (entry or {}).get(
            "slot_count", len(closure_slots))
        data["source_slots"] = [
            {"slot": slot.get("slot_index"),
             "crew_definition_row": slot.get("crew_definition_row"),
             "seat_value": slot.get("seat_value"),
             "token": (slot.get("crew_definition") or {}).get("token")}
            for slot in closure_slots]
    if row is not None:
        data["host_merged_slots"] = [
            {"slot": slot.get("slot"),
             "source_crew_definition_row": slot.get("source_crew_definition_row"),
             "merged_crew_definition_row": slot.get("merged_crew_definition_row"),
             "role_index": slot.get("role_index"),
             "role_name": slot.get("role_name"),
             "seat_value": slot.get("slot_dword1")}
            for slot in row.get("slots") or []]
    if private_slot_bindings:
        data["private_crew_slot_bindings"] = private_slot_bindings
    graph.add_node(node_id, "source_crew_template",
                   f"CMBS crew template {crew_template_id}",
                   "SOURCE_CAPTURED_NOT_MAPPED" if closure_slots
                   else "SOURCE_CREW_VIEW_NOT_CAPTURED",
                   data, crew_owners=(crew_template_id,))
    for target in report["owners"]:
        owner_formation = _int_or_none(target.get("owner_formation_id"))
        type_tag = _int_or_none(target.get("type_tag"))
        if owner_formation is None:
            continue
        root = _int_or_none(target.get("root_formation_id"))
        if type_tag == 3:
            source = f"unit:cmbs:3:{target.get('target_id')}"
            via = "tag3_slot_param1"
        else:
            source = f"formation:cmbs:{owner_formation}"
            via = "tag4_slot_param1"
        graph.add_edge(source, node_id, "declares_crew_template",
                       slot_index=_int_or_none(target.get("slot_index")),
                       count=1, crew_owners=(crew_template_id,),
                       via=via, root_formation_ids=([root] if root else []))
    for vehicle_id in report["vehicle_ids"]:
        graph.add_edge(f"vehicle:cmbs:{vehicle_id}", node_id,
                       "uses_crew_template", count=1,
                       crew_owners=(crew_template_id,),
                       scope="source vehicle candidate only; no host row claim")

    for unresolved in (entry or {}).get("unresolved") or []:
        _add_unresolved(
            report, str(unresolved.get("code")),
            IDENTITY_DOMAINS["crew_template"], crew_template_id,
            str(unresolved.get("scope") or "crew template"),
            str(unresolved.get("reason")),
            **({key: value for key, value in unresolved.items()
                if key not in ("code", "reason", "scope")}))

    derived: List[Dict[str, Any]] = []
    if not closure_slots:
        if not (entry or {}).get("unresolved"):
            if _int_or_none((entry or {}).get("slot_count")) == 0:
                _add_unresolved(
                    report, "CREW_VIEW_SLOT_COUNT_ZERO",
                    IDENTITY_DOMAINS["crew_template"], crew_template_id,
                    "crew template reached from the declared roots",
                    "the captured crew view for this team row declares zero "
                    "slots, so the source names no SoldierTemplate rows")
            else:
                _add_unresolved(
                    report, "CREW_VIEW_NOT_CAPTURED",
                    IDENTITY_DOMAINS["crew_template"], crew_template_id,
                    "crew template reached from the declared roots",
                    "the source crew view for this team row was not captured; "
                    "its slot references to SoldierTemplate rows are unknown and "
                    "no template is invented")
        report["summary"] = _summary(report, 1, len(
            graph.crew_edges.get(crew_template_id, [])),
            crew_template_id=crew_template_id, slot_count=0)
        return report, derived

    for slot in closure_slots:
        definition = slot.get("crew_definition")
        definition = definition if isinstance(definition, dict) else {}
        template_id = _int_or_none(definition.get("id"))
        if template_id is None:
            template_id = _int_or_none(slot.get("crew_definition_row"))
        slot_index = _int_or_none(slot.get("slot_index"))
        role_index = _int_or_none(definition.get("role_index"))
        record = {
            "slot": slot_index,
            "soldier_template_id": template_id,
            "crew_definition_row": _int_or_none(slot.get("crew_definition_row")),
            "role_index": role_index,
            "seat_value": slot.get("seat_value"),
            "source_profile_index": _int_or_none(
                definition.get("profile_definition_index")),
        }
        if row is not None:
            for host_slot in row.get("slots") or []:
                if (_int_or_none(host_slot.get("source_crew_definition_row"))
                        == record["crew_definition_row"]):
                    record["host_merged_crew_definition_row"] = _int_or_none(
                        host_slot.get("merged_crew_definition_row"))
                    record["host_role_name"] = host_slot.get("role_name")
                    break
        report["slots"].append(record)
        if template_id is None:
            _add_unresolved(
                report, "CREW_SLOT_DEFINITION_ROW_MISSING",
                IDENTITY_DOMAINS["crew_template"], crew_template_id,
                f"crew slot {slot_index}",
                "the captured crew slot carries no integer crew-definition row")
            continue
        derived.append(record)
        graph.add_edge(node_id, _id("soldier_template", template_id),
                       "crew_slot_references_soldier_template",
                       slot_index=slot_index, count=1,
                       crew_owners=(crew_template_id,), owners=(template_id,),
                       crew_definition_row=record["crew_definition_row"],
                       role_index=role_index,
                       seat_value=slot.get("seat_value"),
                       slot_dword0_is_soldier_template_row=True)
    report["summary"] = _summary(report, 1, len(
        graph.crew_edges.get(crew_template_id, [])),
        crew_template_id=crew_template_id, slot_count=len(closure_slots))
    return report, derived


# ---------------------------------------------------------------------------
# Template sub-graph
# ---------------------------------------------------------------------------

def add_template_graph(graph: _Graph, catalog: Any, template_id: int,
                       entry: Optional[Dict[str, Any]],
                       contexts: Dict[int, Dict[str, Any]],
                       profile_rows: Dict[int, Dict[str, Any]],
                       appearance_rows: Dict[int, Dict[str, Any]],
                       equipment_rows: Dict[int, Dict[str, Any]],
                       crew_hint: Optional[Dict[str, Any]] = None,
                       needs_override: Optional[Dict[str, Any]] = None,
                       ammo_request_fallback: Optional[List[Dict[str, Any]]] = None,
                       private: Optional[Dict[str, Any]] = None,
                       appearance_private: Optional[Dict[str, Any]] = None,
                       target_inputs: Optional[Dict[str, bool]] = None,
                       private_team_bindings: Optional[List[Dict[str, Any]]] = None,
                       primary_index: Optional[Dict[Tuple[str, int, int],
                                                    Dict[str, Any]]] = None,
                       typed_d38_index: Optional[Dict[
                           Tuple[int, int],
                           Dict[str, List[Dict[str, Any]]]]] = None,
                       native_reuse_scope: Optional[Dict[str, Any]] = None,
                       grenade_scope: Optional[Dict[str, Any]] = None,
                       ) -> Dict[str, Any]:
    """Add the source-record sub-graph of one SoldierTemplate.

    ``needs_override`` is the catalog's crew-definition needs document: crew
    slots name the same SoldierTemplate reader rows, so their profile / D38 /
    D40 / Ammo fields are consumed here with the template rule instead of
    falling back to a single-node "unmapped" record.

    ``ammo_request_fallback`` is this run's deduped ``ammo_packet`` projection
    (see ``_ammo_packet_request_index``), offered only to a crew-definition
    need whose own entry carries no ``ammo_requests`` list.

    ``native_reuse_scope`` is this run's two supplied host-reuse authorities
    (the existing packet-bindings claims and the builder-validated native
    reuse rows).  It is only ever consulted for a crew definition whose D40
    window came from the explicit canonical export, and only after the same
    payload proof the private class requires; a missing authority proves
    nothing, so the request keeps its gap.

    ``private`` is the indexed ``aio.private-personnel-d40-crew-rows.v1``
    document and ``appearance_private`` the indexed appearance private-row
    identity map.  When they carry a row for this template/profile/D40/result
    the node records the real target reference and the target gap is not
    reported; a missing artifact is reported with its own ``*_NOT_PROVIDED``
    code instead of claiming the target was proven absent.
    """
    private = private or {}
    appearance_private = appearance_private or {}
    target_inputs = target_inputs or {}
    report = _new_template_report(template_id)
    report["owners"] = _targets_of(entry)
    needs = (needs_override if needs_override is not None
             else catalog.soldier_template_needs(template_id))
    codes = {str(item.get("code")) for item in needs.get("unresolved") or []}
    slice_captured = "SOURCE_TEMPLATE_SLICE_NOT_CAPTURED" not in codes
    profile_captured = "PROFILE_DEFINITION_ROW_NOT_CAPTURED" not in codes
    d38 = _int_or_none(needs.get("weapon_definition_38_id"))
    # ``captured_slice_present`` must answer only "do the captures carry a usable
    # 0x38 window for this id", never "did some provider answer": a window closed
    # by the canonical export would otherwise be recorded as a capture.  The
    # predicate is the shared resolver's own, so a slice whose raw window is the
    # wrong length is not a capture here either.
    from closure_source_catalog import _coerce_byte_window as _d38_bytes
    from closure_source_catalog import SOURCE_D38_ROW_STRIDE as _D38_STRIDE
    d38_slices = getattr(catalog, "slices_38", None) or {}
    d38_slice_row = (d38_slices.get(str(d38))
                     if d38 is not None and isinstance(d38_slices, dict) else None)
    d38_captured = _d38_bytes(
        (d38_slice_row or {}).get("raw_bytes") if isinstance(d38_slice_row, dict)
        else None, _D38_STRIDE) is not None
    # A D38 window is available either from this run's captured 0x38 slice or,
    # for a window the captures lack, from the explicit canonical source export
    # (the same document the D40 provider reads).  The provider is carried
    # separately so a canonical window is never mistaken for a capture.
    d38_window_source = needs.get("d38_window_source")
    d38_window_evidence = needs.get("d38_window_evidence")
    # A D40 window is available either from this run's captured slice or, for a
    # window the captures lack, from the explicit canonical source export.  The
    # provider is carried onto the node so the two are never conflated.
    d40_window_source = needs.get("d40_window_source")
    d40_window_evidence = needs.get("d40_window_evidence")
    if d40_window_source is None:
        d40_captured = "WEAPON_DEFINITION_40_SLICE_NOT_CAPTURED" not in codes
    else:
        d40_captured = True
    is_crew_definition = needs_override is not None
    # The consumer window is the reader row's +0x04 window, so its first word
    # is the same +0x04 role key the crew view reads for a crew definition.
    role_evidence: Dict[str, Any] = dict(needs)
    if _int_or_none(role_evidence.get("role_index")) is None:
        template_slices = getattr(catalog, "template_slices", None)
        slice_row = (template_slices.get(str(template_id))
                     if isinstance(template_slices, dict) else None)
        if isinstance(slice_row, dict):
            words = slice_row.get("raw_words")
            if (isinstance(words, list) and words
                    and isinstance(words[0], int)
                    and not isinstance(words[0], bool)):
                role_evidence["role_index"] = words[0]
                role_evidence["role_reason"] = (
                    "captured consumer window word 0 (physical reader row +0x04)")
    private_crew_row = (private.get("crew") or {}).get(template_id)

    node_id = _id("soldier_template", template_id)
    profile_index = _int_or_none(needs.get("profile_definition_index"))
    d40 = _int_or_none(needs.get("weapon_definition_40_id"))
    private_d40_row = ((private.get("d40") or {}).get((template_id, d40))
                       if d40 is not None else None)
    profile_source = ("captured crew-definition reader row"
                      if is_crew_definition else
                      "captured template consumer slice")
    if profile_index is None and crew_hint and crew_hint.get("source_profile_index") is not None:
        profile_index = _int_or_none(crew_hint.get("source_profile_index"))
        profile_source = ("captured crew view slot equivalence "
                          "(source_profile_index)")
    data = {
        "identity_domain": IDENTITY_DOMAINS["soldier_template"],
        "source_id": template_id,
        "source_ref": needs.get("source_ref"),
        "source_reader_row": _source_slot(
            SOLDIER_TEMPLATE_READER_BASE, SOLDIER_TEMPLATE_READER_STRIDE,
            template_id,
            note=("the captured consumer slice starts at the row's +0x04 "
                  "window; the 0x18-stride bytes are the analyzed reader row")),
        "profile_definition_index": profile_index,
        "profile_definition_source": profile_source if profile_index is not None else None,
        "weapon_definition_38_id": needs.get("weapon_definition_38_id"),
        "weapon_definition_40_id": needs.get("weapon_definition_40_id"),
        "captured_slice_present": slice_captured,
        "crew_definition_row": bool(is_crew_definition),
        "crew_definition_role_index": needs.get("role_index") if is_crew_definition else None,
        "crew_definition_seat_value": needs.get("seat_value") if is_crew_definition else None,
        "private_crew_definition_row": (
            {key: private_crew_row.get(key) for key in (
                "reference", "expected_union_index", "status",
                "token", "source_token_u16", "token_allocation",
                "role_index", "profile_index", "weapon_set_index",
                "equipment_index", "source_role_index",
                "source_profile_definition_index", "source_weapon_set_id",
                "source_d40_id", "unresolved_fields", "chain_complete",
                "consumer_references", "runtime_ready")}
            if isinstance(private_crew_row, dict) else None),
        "target_inputs_provided": dict(target_inputs),
        "root_formation_ids": _roots_of(entry),
        "private_team_template_slot_bindings": private_team_bindings or [],
        "scope": ("captured crew-definition reader row (same 0x18-stride "
                  "SoldierTemplate table as the template consumer slice)"
                  if is_crew_definition else
                  "captured SoldierTemplate consumer slice reached from the "
                  "declared roots" if slice_captured else
                  "reached SoldierTemplate row whose consumer slice was not "
                  "captured in this run"),
    }
    if isinstance(private_crew_row, dict) and private_crew_row.get("reference"):
        private_node = ("personnel:cmsf2:private_crew_definition_row:"
                        f"{private_crew_row['reference']}:private")
        graph.add_node(private_node, "private_target_crew_definition_row",
                       f"CMSF2 private crew-definition row "
                       f"{private_crew_row['reference']}",
                       "TARGET_PRIVATE_ROW_ALLOCATED",
                       {
                           "target_id": private_crew_row["reference"],
                           "expected_union_index": private_crew_row.get(
                               "expected_union_index"),
                           "status": private_crew_row.get("status"),
                           "source_crew_definition_row": template_id,
                           "token": private_crew_row.get("token"),
                           "role_index": private_crew_row.get("role_index"),
                           "profile_index": private_crew_row.get("profile_index"),
                           "weapon_set_index": private_crew_row.get(
                               "weapon_set_index"),
                           "equipment_index": private_crew_row.get(
                               "equipment_index"),
                           "consumer_references": private_crew_row.get(
                               "consumer_references"),
                           "runtime_ready": False,
                       }, owners=(template_id,))
        graph.add_edge(node_id, private_node,
                       "allocates_private_crew_definition_row", count=1,
                       owners=(template_id,),
                       scope=f"source crew-definition row {template_id} only")
    if crew_hint:
        data["crew_view_context"] = {
            "crew_template_id": crew_hint.get("crew_template_id"),
            "slot": crew_hint.get("slot"),
            "role_index": crew_hint.get("role_index"),
            "role_name": crew_hint.get("role_name"),
            "seat_value": crew_hint.get("seat_value"),
        }
        report["crew_owners"].append(dict(crew_hint))
    graph.add_node(node_id, _EXISTING_NODE_TYPES["soldier_template"],
                   f"CMBS SoldierTemplate {template_id}",
                   "SOURCE_CAPTURED_NOT_MAPPED" if slice_captured
                   else "SOURCE_TEMPLATE_SLICE_NOT_CAPTURED",
                   data, owners=(template_id,))
    for item in needs.get("unresolved") or []:
        # The catalog decodes two independent native windows (D38 FUN_006BD420
        # and D40 FUN_006AA820) whose slots are numbered separately, so a code
        # plus a bare "slot N" does not identify the need.  Carry the window
        # fields the need already names instead of flattening it to one
        # context string.
        window = _int_or_none(item.get("weapon_definition_38_id"))
        context = "template consumer slice"
        extra: Dict[str, Any] = {}
        if (str(item.get("code"))
                == "WEAPON_DEFINITION_38_WINDOW_PROVIDER_CONFLICT"):
            # A provider disagreement is judged by the two refs and the dword
            # offsets that differ, never by the reason text.  The captured bytes
            # stay where they are and are not copied onto the report item.
            context = f"template {template_id} D38 provider conflict"
            extra = {
                "consumer_window": "d38",
                "source_weapon_definition_id": _int_or_none(
                    item.get("record_index")
                    if item.get("record_index") is not None
                    else item.get("weapon_definition_38_id")),
                "canonical_source_ref": item.get("canonical_source_ref"),
                "differing_dword_offsets": list(
                    item.get("differing_dword_offsets") or []),
            }
        elif window is not None:
            context = (f"template {template_id} D38 {window} "
                       f"slot {item.get('request_slot')}")
            extra = {"consumer_window": "d38",
                     "source_weapon_definition_id": window,
                     "request_slot": item.get("request_slot")}
        elif _int_or_none(item.get("weapon_definition_40_id")) is not None:
            window = _int_or_none(item.get("weapon_definition_40_id"))
            context = (f"template {template_id} D40 {window} "
                       f"slot {item.get('request_slot')}")
            extra = {"consumer_window": "d40",
                     "source_weapon_definition_id": window,
                     "request_slot": item.get("request_slot"),
                     "source_packet_id": _int_or_none(item.get("packet_id"))}
            # A crew-definition need is the only path that can close this gap
            # from a private D40 pair, so it also carries the pair count: the
            # close then has to match the count as well as the slot and packet,
            # and two definitions that disagree about it cannot both be closed
            # by one record.  A need that names no count keeps the previous
            # slot/packet match instead of gaining a defaulted value.
            if is_crew_definition and _int_or_none(item.get("base_count")) is not None:
                extra["base_count"] = _int_or_none(item.get("base_count"))
        if (str(item.get("code")) == "AMMO_PACKET_HOST_MAPPING_UNRESOLVED"
                and extra.get("consumer_window") == "d38"):
            # The catalog records the request from the captured source window
            # alone, so it cannot know whether this run's D38 conversion bound
            # the pair.  When the emitted private D38 payload carries the
            # verified consumer pair for exactly this template/weapon set/slot/
            # packet, the gap the catalog recorded is closed by that artifact
            # and is not re-reported as an open dependency; the binding itself
            # is recorded on the request node and its host Ammo edge.
            bound = _bound_d38_pair(private.get("d38"), template_id, window,
                                    _int_or_none(item.get("request_slot")),
                                    _int_or_none(item.get("packet_id")))
            if bound is not None:
                report.setdefault("ammo_packet_bindings", []).append({
                    "consumer_window": "d38",
                    "source_weapon_definition_id": window,
                    "source_packet_id": bound["source_packet_id"],
                    "request_slot": bound["request_slot"],
                    "base_count": bound["base_count"],
                    "target_packet_id": bound["target_packet_id"],
                    "private_d38_reference": bound["private_d38_reference"],
                    "closed_catalog_dependency": (
                        "AMMO_PACKET_HOST_MAPPING_UNRESOLVED recorded from the "
                        "captured source window; the emitted private D38 payload "
                        "binds it"),
                })
                continue
        _add_unresolved(report, str(item.get("code")),
                        IDENTITY_DOMAINS["soldier_template"], template_id,
                        context, str(item.get("reason")), **extra)

    if profile_index is not None:
        _add_profile(graph, report, profile_index, profile_rows,
                     profile_captured, template_id, catalog,
                     source_ref=needs.get("source_ref"),
                     private_profile_rows=private.get("profile"),
                     target_inputs=target_inputs)
        graph.add_edge(node_id, _id("profile_definition", profile_index),
                       "uses_profile_definition", count=1, owners=(template_id,),
                       source_template_id=template_id,
                       source_profile_definition_index=profile_index,
                       profile_definition_source=data["profile_definition_source"])

    if d38 is not None:
        _add_weapon38(graph, report, d38, d38_captured, template_id,
                      source_ref=needs.get("source_ref"),
                      private_crew_row=private_crew_row,
                      private_d38=private.get("d38"),
                      target_inputs=target_inputs,
                      selector_need=next(
                          (item for item in needs.get("heavy_weapon_selectors") or []
                           if item.get("source_field") == PRIMARY_SELECTOR_FIELD),
                          None),
                      primary_request=(primary_index or {}).get(
                          ("primary", template_id, d38)),
                      typed_dependencies=(typed_d38_index or {}).get(
                          (template_id, d38)),
                      window_source=d38_window_source,
                      window_evidence=d38_window_evidence,
                      grenade_scope=grenade_scope)

    if d40 is not None:
        _add_weapon40(graph, report, d40, d40_captured, template_id,
                      equipment_rows.get(template_id),
                      source_ref=needs.get("source_ref"),
                      d40_window_source=d40_window_source,
                      d40_window_evidence=d40_window_evidence,
                      private_d40_row=private_d40_row,
                      target_inputs=target_inputs,
                      selector_need=next(
                          (item for item in needs.get("heavy_weapon_selectors") or []
                           if item.get("source_field") == SUPPLEMENTARY_SELECTOR_FIELD),
                          None),
                      supplementary_request=(primary_index or {}).get(
                          ("supplementary", template_id, d40)))

    # A crew-definition need comes from the closure's flattened need, which has
    # no ``ammo_requests`` list (that list is catalog-internal).  This run's
    # ``ammo_packet`` needs are the deduped projection of exactly that list, so
    # they are fed to the same resolver instead of introducing a second mapping.
    # An ordinary soldier template always carries its own list and never sees
    # the fallback; a fallback entry is used only when it names this template and
    # this window.  D38 and D40 pairs number their slots independently, so each
    # window takes only its own entries and the D38 arm resolves the pair
    # through the same D38 payload binding the catalog path uses.
    requests = list(needs.get("ammo_requests") or [])
    fallback_scope = False
    if not requests and is_crew_definition and ammo_request_fallback:
        seen_requests = set()
        for candidate in ammo_request_fallback:
            if _int_or_none(candidate.get("template_id")) != template_id:
                continue
            if _int_or_none(candidate.get("weapon_definition_38_id")) is not None:
                continue
            if d40 is None or _int_or_none(
                    candidate.get("weapon_definition_40_id")) != d40:
                continue
            identity = (_int_or_none(candidate.get("request_slot")),
                        _int_or_none(candidate.get("packet_id")),
                        _int_or_none(candidate.get("base_count")))
            if identity in seen_requests:
                continue
            seen_requests.add(identity)
            requests.append(candidate)
        fallback_scope = bool(requests)
    if (d38 is not None and is_crew_definition and ammo_request_fallback
            and not [item for item in requests
                     if _int_or_none(item.get("weapon_definition_38_id")) is not None]):
        # The D38 window's own pairs, when a canonical provider supplied them.
        # Same shape as the D40 fallback: only this template and this D38 id, and
        # two definitions that disagree about a pair cannot both be satisfied by
        # one record because the identity carries the count too.
        seen_d38 = set()
        for candidate in ammo_request_fallback:
            if _int_or_none(candidate.get("template_id")) != template_id:
                continue
            if _int_or_none(candidate.get("weapon_definition_38_id")) != d38:
                continue
            identity = (_int_or_none(candidate.get("request_slot")),
                        _int_or_none(candidate.get("packet_id")),
                        _int_or_none(candidate.get("base_count")))
            if identity in seen_d38:
                continue
            seen_d38.add(identity)
            _add_ammo_request(graph, report, template_id, None, candidate,
                              equipment_rows.get(template_id),
                              private_d40_row=private_d40_row,
                              private_d38=private.get("d38"),
                              target_inputs=target_inputs)
    # A canonical D40 window on a crew definition is the new source path, and it
    # is recognised only by the catalog's own provider value for the explicit
    # canonical export: an absent, captured or unrecognised provider is not that
    # authority.  Such a window is held to the same strict criteria whether the
    # requests arrive through the fallback projection or on the definition's own
    # list (the pool extractor's path), so one canonical window can never be
    # judged strictly in one entry point and loosely in the other.  A captured
    # crew window and every non-crew template keep exactly the behaviour they
    # had.
    canonical_crew_window = (is_crew_definition
                             and d40_window_source == CANONICAL_D40_WINDOW_SOURCE)
    strict_scope = fallback_scope or canonical_crew_window
    for request in requests:
        # The D40 window's strict criteria never decide a D38 pair: the two
        # windows carry different payloads and different bindings.
        request_is_d38 = _int_or_none(
            request.get("weapon_definition_38_id")) is not None
        _add_ammo_request(graph, report, template_id, d40, request,
                          equipment_rows.get(template_id),
                          private_d40_row=private_d40_row,
                          private_d38=private.get("d38"),
                          target_inputs=target_inputs,
                          require_private_pair_metadata=(
                              strict_scope and not request_is_d38),
                          native_reuse_scope=(
                              native_reuse_scope
                              if canonical_crew_window and not request_is_d38
                              else None))
    _close_catalog_d40_ammo_gaps(report, template_id)

    for reference in needs.get("smallarm_ammo_references") or []:
        _add_smallarm_ammo_reference(graph, report, template_id, reference,
                                     target_inputs=target_inputs)

    _add_appearance(graph, report, template_id, profile_index,
                    contexts.get(template_id), appearance_rows,
                    private_appearance_rows=appearance_private.get("by_result"),
                    private_appearance_document=appearance_private.get("document"),
                    target_inputs=target_inputs)

    equipment_row = equipment_rows.get(template_id)
    _add_role(graph, report, template_id, equipment_row,
              needs=role_evidence, private_crew_row=private_crew_row,
              target_inputs=target_inputs)
    if equipment_row is None and slice_captured:
        if target_inputs.get("equipment_projection"):
            _add_host_gap(
                report, "PERSONNEL_EQUIPMENT_ROW_NOT_PRODUCED",
                SOLDIER_TEMPLATE_DOMAIN, template_id,
                "template personnel equipment",
                "the source template is captured, but the supplied equipment "
                "projection carries no row for it (that projection is produced "
                "only for the captured kind-1 smallarm cases); its D40/Ammo "
                "source needs remain in the graph instead of being truncated")
        elif not target_inputs.get("private_rows"):
            _add_host_gap(
                report, "PERSONNEL_EQUIPMENT_TARGET_MAPPING_NOT_PROVIDED",
                SOLDIER_TEMPLATE_DOMAIN, template_id,
                "template personnel equipment",
                "the source template is captured; no personnel equipment "
                "projection and no private personnel rows were supplied in this "
                "run, so the equipment row target was not provided rather than "
                "proven absent")

    report["summary"] = _summary(
        report, len(graph.template_node_ids.get(template_id, [])),
        len(graph.template_edges.get(template_id, [])),
        template_id=template_id,
        primary_weapon_request_count=len(
            report.get("primary_weapon_requests") or []),
        supplementary_selector_request_count=len(
            report.get("supplementary_selector_requests") or []),
        resolved_primary_source_row_count=len({
            ordinal
            for request in report.get("primary_weapon_requests") or []
            for ordinal in request.get("resolved_source_primary_rows") or []
            if type(ordinal) is int}),
        grenade_request_count=len(report.get("grenade_requests") or []),
        grenade_mapped_request_count=sum(
            1 for request in report.get("grenade_requests") or []
            if request.get("binding_status") == "mapped"),
        attachment_request_count=len(report.get("attachment_requests") or []),
        attachment_mapped_request_count=sum(
            1 for request in report.get("attachment_requests") or []
            if request.get("binding_status") == "mapped"),
        support_request_count=len(report.get("support_requests") or []))
    return report


def _add_role(graph: _Graph, report: Dict[str, Any], template_id: int,
              equipment_row: Optional[Dict[str, Any]], *,
              needs: Optional[Dict[str, Any]] = None,
              private_crew_row: Optional[Dict[str, Any]] = None,
              target_inputs: Optional[Dict[str, bool]] = None) -> None:
    """Attach the template's source role key and whatever target mapping exists.

    The source role key is the captured crew-definition slice ``+0x04`` value
    (or the equipment projection's ``source_role_index``); it is never called
    unknown because a target artifact is absent.  A missing mapping artifact and
    an artifact that leaves the key unassigned are reported with different
    codes.
    """
    target_inputs = target_inputs or {}
    source_roles: Dict[str, int] = {}
    target_roles: Dict[str, int] = {}
    role_reason = None
    if isinstance(equipment_row, dict):
        value = _int_or_none(equipment_row.get("source_role_index"))
        if value is not None:
            source_roles["personnel_equipment_projection"] = value
        target = _int_or_none(equipment_row.get("target_native_role_index"))
        if target is not None:
            target_roles["personnel_equipment_projection"] = target
    if isinstance(private_crew_row, dict):
        value = _int_or_none(private_crew_row.get("source_role_index"))
        if value is not None:
            source_roles["private_crew_definition_row"] = value
        target = _int_or_none(private_crew_row.get("role_index"))
        if target is not None:
            target_roles["private_crew_definition_row"] = target
    if isinstance(needs, dict):
        value = _int_or_none(needs.get("role_index"))
        if value is not None:
            source_roles["crew_definition_slice_plus_0x04"] = value
            role_reason = needs.get("role_reason")
    if not source_roles:
        return
    role_index = source_roles["crew_definition_slice_plus_0x04"] \
        if "crew_definition_slice_plus_0x04" in source_roles \
        else next(iter(source_roles.values()))
    role_source = ("crew_definition_slice_plus_0x04"
                   if "crew_definition_slice_plus_0x04" in source_roles
                   else next(iter(source_roles)))
    if len(set(source_roles.values())) > 1:
        _add_unresolved(
            report, "ROLE_SOURCE_KEY_DISAGREEMENT",
            "CMBS role index", role_index,
            f"template {template_id} role key",
            "the captured source artifacts disagree on the role key",
            source_role_candidates=source_roles)
    if len(set(target_roles.values())) > 1:
        _add_unresolved(
            report, "ROLE_TARGET_DISAGREEMENT",
            "CMSF2 native role index", role_index,
            f"template {template_id} role mapping",
            "the provided target artifacts disagree on the native role index",
            target_role_candidates=target_roles)
    role_target = (target_roles.get("personnel_equipment_projection")
                   if "personnel_equipment_projection" in target_roles
                   else (target_roles.get("private_crew_definition_row")
                         if "private_crew_definition_row" in target_roles
                         else None))
    binding_ref = (equipment_row or {}).get("native_role_reuse_ref")
    role_node = _id("role_index", role_index, f"template{template_id}")
    graph.add_node(role_node, "scoped_native_role_reuse",
                   f"Personnel role {role_index} reuse request",
                   "RESOLVED" if role_target is not None
                   else "SOURCE_CAPTURED_NOT_MAPPED",
                   {
                       "source_identity_domain": "CMBS role index",
                       "source_id": role_index,
                       "source_role_source": role_source,
                       "source_role_candidates": source_roles,
                       "source_role_reason": role_reason,
                       "source_role_table": _source_slot(
                           ROLE_TABLE_BASE, ROLE_TABLE_STRIDE, role_index,
                           note=(f"role key read from the crew-definition slice "
                                 f"+0x04; the analyzed role table carries rows "
                                 f"0..{ROLE_TABLE_ANALYZED_ROWS - 1}")),
                       "target_title": "CMSF2",
                       "target_identity_domain": "CMSF2 native role index",
                       "target_id": role_target,
                       "target_role_candidates": target_roles,
                       "scope": f"template {template_id} only",
                       "binding_ref": binding_ref,
                       "private_crew_definition_row_ref": (
                           (private_crew_row or {}).get("reference")),
                       "runtime_ready": False,
                   }, owners=(template_id,))
    graph.add_edge(_id("soldier_template", template_id), role_node,
                   "uses_scoped_role_mapping", count=1, owners=(template_id,),
                   template_id=template_id)
    if role_target is not None:
        return
    if equipment_row is not None or private_crew_row is not None:
        _add_host_gap(report, "ROLE_TARGET_NOT_ASSIGNED",
                      "CMSF2 native role index", role_index,
                      f"template {template_id} role reuse",
                      "the source role key is captured and the provided target "
                      "artifact carries no native role index for this template",
                      source_role_source=role_source,
                      private_crew_definition_row_unresolved_fields=(
                          (private_crew_row or {}).get("unresolved_fields")))
    elif not (target_inputs.get("equipment_projection")
              or target_inputs.get("private_rows")):
        _add_host_gap(report, "ROLE_TARGET_MAPPING_NOT_PROVIDED",
                      "CMSF2 native role index", role_index,
                      f"template {template_id} role reuse",
                      "no personnel equipment projection and no private "
                      "personnel rows were supplied; the source role key is "
                      "captured, its target mapping was not provided in this run",
                      source_role_source=role_source)
    else:
        _add_host_gap(report, "ROLE_TARGET_NOT_ASSIGNED",
                      "CMSF2 native role index", role_index,
                      f"template {template_id} role reuse",
                      "the supplied target artifacts carry no equipment row or "
                      "private crew-definition row for this template",
                      source_role_source=role_source)


def _add_profile(graph: _Graph, report: Dict[str, Any], profile_index: int,
                 profile_rows: Dict[int, Dict[str, Any]],
                 captured: bool, template_id: int,
                 catalog: Any = None, *,
                 source_ref: Optional[str] = None,
                 private_profile_rows: Optional[Dict[int, Dict[str, Any]]] = None,
                 target_inputs: Optional[Dict[str, bool]] = None) -> None:
    target_inputs = target_inputs or {}
    catalog_rows = getattr(catalog, "profile_rows", None)
    if isinstance(catalog_rows, dict):
        captured = str(profile_index) in catalog_rows
    row = profile_rows.get(profile_index)
    if row is None and isinstance(catalog_rows, dict):
        row = catalog_rows.get(str(profile_index))
    private_row = (private_profile_rows or {}).get(profile_index)
    target_index = _int_or_none((row or {}).get("target_profile_definition_index"))
    target_status = (row or {}).get("target_profile_status")
    if private_row is not None:
        target_status = private_row.get("status")
    graph.add_node(_id("profile_definition", profile_index),
                   _EXISTING_NODE_TYPES["profile_definition"],
                   f"CMBS profile definition {profile_index}",
                   "SOURCE_CAPTURED_NOT_MAPPED" if captured
                   else "SOURCE_PROFILE_ROW_NOT_CAPTURED",
                   {
                       "identity_domain": IDENTITY_DOMAINS["profile_definition"],
                       "source_id": profile_index,
                       "source_ref": source_ref,
                       "source_profile_row_captured": captured,
                       "source_row_address": (row or {}).get("source_row_address"),
                       "source_capture_windows": (row or {}).get("capture_windows"),
                       "source_capture_ref": (row or {}).get("capture_ref"),
                       "source_row_geometry": _source_slot(
                           PROFILE_ROW_BASE, PROFILE_ROW_STRIDE, profile_index,
                           note=("native consumer passes base + index*0x3C4 to "
                                 "the profile selector")),
                       "target_profile_definition_index": target_index,
                       "target_profile_status": target_status,
                       "target_profile_mapping_provided": bool(
                           target_inputs.get("profile_projection")
                           or private_row is not None),
                       "private_profile_row": (
                           {key: private_row.get(key) for key in (
                               "reference", "expected_union_index", "status",
                               "selector_entry_count", "source_selector_entry_count",
                               "pending_appearance_row_count",
                               "blocked_selector_results", "runtime_ready")}
                           if private_row is not None else None),
                       "runtime_ready": False,
                   }, owners=(template_id,))
    if private_row is not None:
        reference = private_row.get("reference")
        node_id = f"personnel:cmsf2:private_profile_row:{reference}:private"
        graph.add_node(node_id, "private_target_profile_row",
                       f"CMSF2 private profile row {reference}",
                       "TARGET_PRIVATE_ROW_ALLOCATED",
                       {
                           "target_id": reference,
                           "expected_union_index": private_row.get(
                               "expected_union_index"),
                           "status": private_row.get("status"),
                           "source_profile_row_id": profile_index,
                           "consumer_references": private_row.get(
                               "consumer_references"),
                           "runtime_ready": False,
                       }, owners=(template_id,))
        graph.add_edge(_id("profile_definition", profile_index), node_id,
                       "allocates_private_profile_row", count=1,
                       owners=(template_id,),
                       scope=f"source profile {profile_index} only")
    if not captured:
        _add_unresolved(report, "PROFILE_DEFINITION_ROW_NOT_CAPTURED",
                        IDENTITY_DOMAINS["profile_definition"], profile_index,
                        f"template {template_id} profile reference",
                        "the captured profile row set carries no row for this index")
    elif target_index is None and private_row is None:
        if target_inputs.get("profile_projection") or target_inputs.get("private_rows"):
            _add_host_gap(report, "PROFILE_TARGET_ROW_NOT_ASSIGNED",
                          IDENTITY_DOMAINS["host_profile"], profile_index,
                          f"template {template_id} profile definition",
                          "the source profile row is captured and the provided "
                          "target artifacts assign no CMSF2 profile definition "
                          "index or private profile row",
                          source_profile_row_captured=True)
        else:
            _add_host_gap(report, "PROFILE_TARGET_MAPPING_NOT_PROVIDED",
                          IDENTITY_DOMAINS["host_profile"], profile_index,
                          f"template {template_id} profile definition",
                          "the source profile row is captured; no profile "
                          "projection and no private profile rows were supplied "
                          "in this run, so its target assignment is unknown "
                          "rather than proven absent",
                          source_profile_row_captured=True)


def _add_weapon38(graph: _Graph, report: Dict[str, Any], d38: int,
                  captured: bool, template_id: int, *,
                  source_ref: Optional[str] = None,
                  private_crew_row: Optional[Dict[str, Any]] = None,
                  private_d38: Optional[Dict[str, Any]] = None,
                  target_inputs: Optional[Dict[str, bool]] = None,
                  selector_need: Optional[Dict[str, Any]] = None,
                  primary_request: Optional[Dict[str, Any]] = None,
                  typed_dependencies: Optional[Dict[str, List[Dict[str, Any]]]] = None,
                  grenade_scope: Optional[Dict[str, Any]] = None,
                  window_source: Optional[str] = None,
                  window_evidence: Optional[Dict[str, Any]] = None,
                  ) -> None:
    target_inputs = target_inputs or {}
    node_id = _id("weapon_definition_38_index", d38, f"template{template_id}")
    weapon_set_target = None
    if isinstance(private_crew_row, dict):
        private_source = _int_or_none(private_crew_row.get("source_weapon_set_id"))
        if private_source is None or private_source == d38:
            weapon_set_target = _int_or_none(private_crew_row.get("weapon_set_index"))
    weapon_set_is_private_tag = (
        weapon_set_target is not None
        and (weapon_set_target & 0xFF000000) == PRIVATE_D38_REFERENCE_BASE)
    data = {
        "identity_domain": IDENTITY_DOMAINS["weapon_definition_38"],
        "source_id": d38,
        "source_ref": source_ref,
        "source_template_id": template_id,
        "source_address": _source_slot(
            D38_CONSUMER_BASE, D38_CONSUMER_STRIDE, d38,
            note=("raw consumer-address slice; row start and the remaining "
                  "0x38-stride bytes are not proven")),
        "consumer_window": (
            "0x34-byte payload at 0x00B66CB4 + d38_id*0x38 inside a physical "
            "record whose 4-byte index prefix is at 0x00B66CB0: +0x00 u32 "
            "primary selector, +0x04 i16 gate/fallback, +0x08/+0x10 grenade "
            "row ids with +0x0C/+0x14 i16 nominal counts, +0x18/+0x20 Ammo "
            "packet ids with +0x1C/+0x24 i32 counts, +0x28/+0x2C equipment "
            "ids, +0x30 Support id.  A 0x38-byte read reaches the next "
            "record's index prefix at +0x34; no captured reader loads it"),
        "captured_slice_present": captured,
        # The provider of the window these requests were decoded from, kept
        # apart from the capture bit: ``captured_slice_present`` still answers
        # only whether the captures carry the 0x38 slice, and a canonical
        # window never turns it true.
        "d38_window_source": window_source,
        "d38_window_evidence": window_evidence,
        "target_weapon_set_index": weapon_set_target,
        "target_weapon_set_domain": (
            "private D38 reference tag (0x46000000|ordinal)"
            if weapon_set_is_private_tag else
            "CMSF2 native weapon-set row index"
            if weapon_set_target is not None else None),
        "private_crew_definition_row": (
            {key: private_crew_row.get(key) for key in (
                "reference", "expected_union_index", "status",
                "source_weapon_set_id", "weapon_set_selection",
                "unresolved_fields", "runtime_ready")}
            if isinstance(private_crew_row, dict) else None),
        "runtime_ready": False,
    }
    graph.add_node(node_id, "scoped_d38_request",
                   f"Template {template_id} D38 request {d38}",
                   "SOURCE_CAPTURED_NOT_MAPPED" if (captured or
                                                     window_source is not None)
                   else "SOURCE_WEAPON_38_SLICE_NOT_CAPTURED",
                   data, owners=(template_id,))
    graph.add_edge(_id("soldier_template", template_id), node_id,
                   "uses_scoped_d38_request", count=1, owners=(template_id,),
                   source_template_id=template_id)
    _add_primary_selector(graph, report, template_id, d38, selector_need,
                          primary_request)
    _add_typed_d38_dependencies(graph, report, template_id, d38,
                                typed_dependencies, private_d38=private_d38,
                                grenade_scope=grenade_scope)
    if weapon_set_target is not None:
        if weapon_set_is_private_tag:
            # The crew-definition +0x10 field holds the allocator's private D38
            # reference tag, not a native row index.  Record the real target:
            # the private D38 row that ShadowTable resolves the tag to and the
            # union installer appends after the 402 native rows.
            private_d38_row = ((private_d38 or {}).get("rows") or {}).get(d38)
            private_node = (f"personnel:cmsf2:private_d38_row:"
                            f"0x{weapon_set_target:08X}:private")
            graph.add_node(
                private_node, "private_target_d38_row",
                f"CMSF2 private D38 row 0x{weapon_set_target:08X}",
                "TARGET_PRIVATE_ROW_ALLOCATED",
                {
                    "target_id": weapon_set_target,
                    "identity_domain": (
                        "private D38 reference tag (0x46000000|allocator ordinal)"),
                    "expected_union_index": (
                        (private_d38_row or {}).get("expected_union_index")),
                    "status": (private_d38_row or {}).get("status"),
                    "source_d38_id": d38,
                    "payload_length_bytes": (
                        (private_d38_row or {}).get("payload_length_bytes")),
                    "payload_hex": (private_d38_row or {}).get("payload_hex"),
                    "source_contexts": (
                        (private_d38_row or {}).get("template_ids")),
                    "resolution": (
                        "ShadowTable::ResolvePersonnelD38UnionRow maps the tag "
                        "to the union row appended after the 402 native rows; "
                        "the D38 union installer rewrites the 23 captured "
                        "operand sites, so the native consumers read this row"),
                    "runtime_ready": False,
                }, owners=(template_id,))
            graph.add_edge(node_id, private_node,
                           "allocates_private_d38_row", count=1,
                           owners=(template_id,),
                           scope=f"template {template_id} D38 {d38} consumer only")
            return
        host_set = f"personnel:cmsf2:weapon_set_row:{weapon_set_target}:native"
        graph.add_node(host_set, "native_host_weapon_set_row",
                       f"CMSF2 weapon-set row {weapon_set_target}", "RESOLVED",
                       {
                           "target_id": weapon_set_target,
                           "identity_domain": "CMSF2 native weapon-set row index",
                           "reuse_scope": (
                               f"template {template_id} crew-definition "
                               "weapon-set only; selected by the private "
                               "crew-definition allocator from a same-role/"
                               "same-profile native row"),
                           "runtime_ready": False,
                       }, owners=(template_id,))
        graph.add_edge(node_id, host_set, "reuses_native_weapon_set_row",
                       count=1, owners=(template_id,),
                       scope=f"template {template_id} D38 consumer only")
        return
    if not captured:
        return
    if target_inputs.get("private_rows"):
        _add_host_gap(report, "WEAPON_DEFINITION_38_TARGET_ROW_NOT_ASSIGNED",
                      "CMSF2 weapon_definition_38_id", d38,
                      f"template {template_id} D38 consumer",
                      "the source D38 consumer window is captured, but the "
                      "private crew-definition rows supply no host weapon-set "
                      "row for this template's source D38",
                      private_crew_definition_row_unresolved_fields=(
                          (private_crew_row or {}).get("unresolved_fields")))
    elif target_inputs.get("equipment_projection"):
        _add_host_gap(report, "WEAPON_DEFINITION_38_TARGET_ROW_NOT_ASSIGNED",
                      "CMSF2 weapon_definition_38_id", d38,
                      f"template {template_id} D38 consumer",
                      "the source D38 consumer window is captured; the supplied "
                      "equipment projection carries no host weapon-set mapping "
                      "for it in this package")
    else:
        _add_host_gap(report, "WEAPON_DEFINITION_38_TARGET_MAPPING_NOT_PROVIDED",
                      "CMSF2 weapon_definition_38_id", d38,
                      f"template {template_id} D38 consumer",
                      "the source D38 consumer window is captured; no private "
                      "personnel rows and no equipment projection were supplied "
                      "in this run, so its target mapping is unknown rather "
                      "than proven absent")


def _add_weapon40(graph: _Graph, report: Dict[str, Any], d40: int,
                  captured: bool, template_id: int,
                  equipment_row: Optional[Dict[str, Any]], *,
                  source_ref: Optional[str] = None,
                  d40_window_source: Optional[str] = None,
                  d40_window_evidence: Optional[Dict[str, Any]] = None,
                  private_d40_row: Optional[Dict[str, Any]] = None,
                  target_inputs: Optional[Dict[str, bool]] = None,
                  selector_need: Optional[Dict[str, Any]] = None,
                  supplementary_request: Optional[Dict[str, Any]] = None) -> None:
    node_id = _id("weapon_definition_40_index", d40, f"template{template_id}")
    private_reference = None
    if isinstance(private_d40_row, dict):
        private_reference = private_d40_row.get("reference")
    data = {
        "identity_domain": IDENTITY_DOMAINS["weapon_definition_40"],
        "source_id": d40,
        "source_ref": source_ref,
        "source_template_id": template_id,
        "source_address": _source_slot(
            D40_CONSUMER_BASE, D40_CONSUMER_STRIDE, d40,
            note=("0x3C-byte payload at 0x00B63B54 + d40_id*0x40 inside a "
                  "physical record whose 4-byte index prefix is at 0x00B63B50; "
                  "a 0x40-byte read reaches the next record's prefix at +0x3C, "
                  "which has no captured reader")),
        "consumer_slice": (
            "+0x00/+0x04, +0x08/+0x0C and +0x10/+0x14 Ammo id/count pairs; "
            "+0x18 smallarm class; +0x20..+0x38 weight fields; +0x34 "
            "supplementary HeavyWeapon selector (never the primary rifle)"),
        "captured_slice_present": captured,
        "d40_window_source": d40_window_source,
        "d40_window_evidence": d40_window_evidence,
        "private_d40_row": (
            {key: private_d40_row.get(key) for key in (
                "reference", "expected_union_index", "status",
                "payload_hex", "packet_pairs", "unresolved_fields",
                "consumer_references", "runtime_ready")}
            if isinstance(private_d40_row, dict) else None),
        "target_private_d40_reference": private_reference,
        "allocation_status": ((private_d40_row or {}).get("status")
                              if isinstance(private_d40_row, dict) else None),
        "runtime_ready": False,
    }
    if equipment_row is not None:
        data["pack_equipment_projection_ref"] = (
            "data/personnel_equipment_projection.json#/rows/"
            f"{equipment_row.get('__row_index')}")
        data["source_d40_consumer_slice"] = equipment_row.get("source_d40_consumer_slice")
        data["target_consumer_field_writes"] = equipment_row.get("target_consumer_field_writes")
        data["target_personnel_template_id"] = equipment_row.get("target_personnel_template_id")
        data["target_profile_status"] = equipment_row.get("target_profile_status")
        if equipment_row.get("target_personnel_template_id") is None:
            _add_host_gap(report, "TARGET_PERSONNEL_TEMPLATE_NOT_ASSIGNED",
                          SOLDIER_TEMPLATE_DOMAIN, template_id,
                          f"template {template_id} equipment row",
                          "the source template row is projected, but the package "
                          "assigns no CMSF2 personnel template id")
    graph.add_node(node_id, "scoped_d40_payload_request",
                   f"Template {template_id} D40 request {d40}",
                   "SOURCE_CAPTURED_NOT_MAPPED" if captured
                   else "SOURCE_WEAPON_40_SLICE_NOT_CAPTURED",
                   data, owners=(template_id,))
    graph.add_edge(_id("soldier_template", template_id), node_id,
                   "uses_scoped_d40_request", count=1, owners=(template_id,),
                   source_template_id=template_id)
    _add_supplementary_selector(graph, report, template_id, d40, selector_need,
                                supplementary_request)
    if isinstance(private_d40_row, dict) and private_reference:
        private_node = f"personnel:cmsf2:private_d40_row:{private_reference}:private"
        graph.add_node(private_node, "private_target_d40_row",
                       f"CMSF2 private D40 row {private_reference}",
                       "TARGET_PRIVATE_ROW_ALLOCATED",
                       {
                           "target_id": private_reference,
                           "expected_union_index": private_d40_row.get(
                               "expected_union_index"),
                           "status": private_d40_row.get("status"),
                           "source_template_id": template_id,
                           "source_d40_id": d40,
                           "payload_length_bytes": private_d40_row.get(
                               "payload_length_bytes"),
                           "consumer_references": private_d40_row.get(
                               "consumer_references"),
                           "runtime_ready": False,
                       }, owners=(template_id,))
        graph.add_edge(node_id, private_node,
                       "allocates_private_d40_row", count=1,
                       owners=(template_id,),
                       scope=(f"template {template_id} D40 {d40} consumer only"))


def _d40_record_binding_target(binding: Dict[str, Any],
                               record: Dict[str, Any]) -> Optional[int]:
    """Read the already-validated target from the record's own binding shape.

    ``private_d40_row_packet_pair`` carries its target packet id; the
    equipment projection's ``typed_source_request_translation`` binding was
    scope-validated by ``_add_ammo_request`` and its target is the record's
    resolved ``target_packet_id``. No field is invented for either kind.
    """
    kind = binding.get("mapping_kind")
    if kind in ("private_d40_row_packet_pair", NATIVE_REUSE_MAPPING_KIND):
        return _int_or_none(binding.get("target_packet_id"))
    if kind == "typed_source_request_translation":
        return _int_or_none(record.get("target_packet_id"))
    return None


def _close_catalog_d40_ammo_gaps(report: Dict[str, Any], template_id: int) -> None:
    """Close a catalog D40 Ammo gap only when this run's typed request bound it.

    The catalog records ``AMMO_PACKET_HOST_MAPPING_UNRESOLVED`` from the captured
    source window alone, before this run's target artifacts are consulted.  A
    request that the same template's typed D40 resolution already bound for the
    exact template/window/slot/source-packet identity is not an open
    dependency.  The catalog carries no ``base_count``, so the count is taken
    from the record/typed scope that already passed its own validation; a
    duplicate identity keeps the gap open instead of picking one candidate.
    Unbound, wrong-window or mismatched requests keep their gap unchanged.
    """
    unresolved = report.get("unresolved") or []
    records = report.get("ammo_requests") or []
    retained: List[Dict[str, Any]] = []
    for item in unresolved:
        if (not isinstance(item, dict)
                or item.get("status") != "AMMO_PACKET_HOST_MAPPING_UNRESOLVED"
                or item.get("consumer_window") != "d40"
                or item.get("source_id") != template_id):
            retained.append(item)
            continue
        window = _int_or_none(item.get("source_weapon_definition_id"))
        slot = _int_or_none(item.get("request_slot"))
        packet_id = _int_or_none(item.get("source_packet_id"))
        # A need that names its pair count (the crew-definition projection does)
        # has to be closed by a record with that same count, so two definitions
        # that disagree about the count cannot both be satisfied by one record.
        # A need that names none (older and ordinary projections) keeps the
        # slot/packet match it had.
        gap_base_count = _int_or_none(item.get("base_count"))
        candidates = [
            record for record in records
            if isinstance(record, dict)
            and record.get("template_id") == template_id
            and record.get("consumer_window") == "d40"
            and _int_or_none(record.get("weapon_definition_40_id")) == window
            and _int_or_none(record.get("request_slot")) == slot
            and _int_or_none(record.get("packet_id")) == packet_id
            and (gap_base_count is None
                 or _int_or_none(record.get("base_count")) == gap_base_count)]
        if len(candidates) != 1:
            retained.append(item)
            continue
        record = candidates[0]
        binding = record.get("target_binding")
        target_packet = _int_or_none(record.get("target_packet_id"))
        if not isinstance(binding, dict) or target_packet is None:
            retained.append(item)
            continue
        if binding.get("mapping_kind") == "typed_source_request_translation":
            scope = (binding.get("translation_scope")
                     if isinstance(binding.get("translation_scope"), dict) else {})
            if (_int_or_none(scope.get("source_template_id")) != template_id
                    or _int_or_none(scope.get("source_d40_id")) != window
                    or _int_or_none(scope.get("request_slot")) != slot
                    or _int_or_none(scope.get("base_count"))
                    != _int_or_none(record.get("base_count"))):
                retained.append(item)
                continue
        if _d40_record_binding_target(binding, record) != target_packet:
            retained.append(item)
            continue
        # A payload proof carries the pair it was read from; those facts are
        # copied only when the binding actually has them, so an older or looser
        # record keeps exactly the fields it had instead of gaining a null
        # placeholder, and a consumer can tell the proofs apart by mapping_kind.
        strict_proof: Dict[str, Any] = {}
        if binding.get("mapping_kind") in ("private_d40_row_packet_pair",
                                           NATIVE_REUSE_MAPPING_KIND):
            if _int_or_none(binding.get("target_count")) is not None:
                strict_proof["target_count"] = _int_or_none(
                    binding.get("target_count"))
            if _int_or_none(binding.get("payload_pair_offset_bytes")) is not None:
                strict_proof["payload_pair_offset_bytes"] = _int_or_none(
                    binding.get("payload_pair_offset_bytes"))
            if binding.get("mapping_kind") == NATIVE_REUSE_MAPPING_KIND:
                strict_proof["target_host_row_class"] = "native_row_reused"
                strict_proof["terminal_source_ammo_id"] = _int_or_none(
                    binding.get("terminal_source_ammo_id"))
        report.setdefault("ammo_packet_bindings", []).append({
            "consumer_window": "d40",
            "source_template_id": template_id,
            "source_weapon_definition_id": window,
            "source_packet_id": packet_id,
            "request_slot": slot,
            "base_count": _int_or_none(record.get("base_count")),
            "target_packet_id": target_packet,
            "mapping_kind": binding.get("mapping_kind"),
            "private_d40_reference": binding.get("private_d40_reference"),
            **strict_proof,
            "closed_catalog_dependency": (
                "AMMO_PACKET_HOST_MAPPING_UNRESOLVED recorded from the captured "
                "source window; the typed D40 request validated this exact "
                "template/window/slot/packet identity in the supplied target "
                "artifacts. This closes the dependency record, not a runtime "
                "or game-visible claim."),
        })
    report["unresolved"] = retained


def _d40_payload_pair(private_d40_row: Dict[str, Any], slot: Optional[int],
                      packet_id: Optional[int], base_count: Optional[int]
                      ) -> Optional[Tuple[Dict[str, Any], int, int, int]]:
    """The private row's own payload pair for this exact request identity.

    This is the artifact the native D40 consumer reads: the row's payload at
    exactly ``D40_PAYLOAD_BYTES``, with the slot's +0x00/+0x08/+0x10 pair
    decoding to the request's Ammo id and count.  The identity is claimed by the
    summary pairs first: every pair naming this ``(slot, source packet, source
    count)`` must be the only such claim, and it must carry a positive source
    count and the request's own positive count.  Two declarations of the same
    identity stay open even when the payload check would afterwards leave one of
    them, because the row would then be attesting two different targets for one
    request.

    The decoded pair is returned with its offsets; *whose* host row it proves is
    decided by the caller's proof class, never here.
    """
    if slot is None or packet_id is None or base_count is None:
        return None
    if base_count <= 0:
        return None
    if slot not in (0, 1, 2):
        return None
    payload = private_d40_row.get("payload_hex")
    if not isinstance(payload, str):
        return None
    try:
        raw = bytes.fromhex(payload.strip())
    except ValueError:
        return None
    if len(raw) != D40_PAYLOAD_BYTES:
        return None
    offset = D40_AMMO_PAIR_OFFSETS[slot]
    claims: List[Dict[str, Any]] = []
    for pair in private_d40_row.get("packet_pairs") or []:
        if not isinstance(pair, dict):
            continue
        if _int_or_none(pair.get("slot")) != slot:
            continue
        if _int_or_none(pair.get("source_packet_id")) != packet_id:
            continue
        if _int_or_none(pair.get("source_count")) != base_count:
            continue
        claims.append(pair)
    if len(claims) != 1:
        return None
    pair = claims[0]
    if _int_or_none(pair.get("source_count")) <= 0:
        return None
    ammo_id, count = struct.unpack_from("<Ii", raw, offset)
    if ammo_id <= 0 or count <= 0 or count != base_count:
        return None
    if _int_or_none(pair.get("ammo_id")) != ammo_id:
        return None
    if _int_or_none(pair.get("count")) != count:
        return None
    return pair, ammo_id, count, offset


def _private_d40_binding(
        private_d40_row: Dict[str, Any],
        payload_proof: Optional[Tuple[Dict[str, Any], int, int, int]],
        packet_id: Optional[int],
        base_count: Optional[int]) -> Optional[Tuple[Dict[str, Any], int,
                                                     Dict[str, Any]]]:
    """The private-host binding for an already-decoded payload pair, or ``None``.

    Takes the shared payload proof instead of re-reading and re-decoding the
    row, so a request that is tried as private and then as native decodes its
    payload once.
    """
    if payload_proof is None:
        return None
    pair, ammo_id, count, offset = payload_proof
    binding = pair.get("binding")
    if not isinstance(binding, dict):
        return None
    if binding.get("private_host_row") is not True:
        return None
    if _int_or_none(binding.get("source_packet_id")) != packet_id:
        return None
    if _int_or_none(binding.get("host_ammo_id")) != ammo_id:
        return None
    if _int_or_none(binding.get("base_count")) != base_count:
        return None
    return pair, ammo_id, {
        "mapping_kind": "private_d40_row_packet_pair",
        "source_packet_id": packet_id,
        "source_count": count,
        "target_packet_id": ammo_id,
        "target_count": count,
        "private_d40_reference": private_d40_row.get("reference"),
        "payload_pair_offset_bytes": offset,
        "consumer_payload_pair": "0x3C payload +0x00/+0x08/+0x10 Ammo id/count "
                                 "pairs read by the D40 consumer window",
    }


def _strict_private_d40_pair(
        private_d40_row: Dict[str, Any], slot: Optional[int],
        packet_id: Optional[int],
        base_count: Optional[int]) -> Optional[Tuple[Dict[str, Any], int,
                                                     Dict[str, Any]]]:
    """The one private D40 payload pair that proves this request, or ``None``.

    The proof is the row's own payload (see :func:`_d40_payload_pair`) plus the
    pair's binding record attesting a *private* host row.  Anything else leaves
    the request unbound; a native-reused host row is a different proof class and
    never passes here.
    """
    return _private_d40_binding(
        private_d40_row,
        _d40_payload_pair(private_d40_row, slot, packet_id, base_count),
        packet_id, base_count)


def _native_reuse_d40_pair(
        private_d40_row: Dict[str, Any], slot: Optional[int],
        packet_id: Optional[int], base_count: Optional[int], *,
        claim: Dict[str, Any], native_host: Dict[str, Any],
        payload_proof: Optional[Tuple[Dict[str, Any], int, int, int]] = None,
        ) -> Optional[Tuple[Dict[str, Any], int, Dict[str, Any]]]:
    """The one D40 pair this request proves through a *native* host row.

    The payload proof is the same artifact and the same rule as the private
    proof (:func:`_d40_payload_pair`): unique claim in the row, exact 0x3C
    payload, the slot's own +0/+4 pair, and the request's count.  The caller may
    hand back an already-decoded proof so one request decodes its payload once
    while being tried as private and then as native.

    What differs from the private class is the host proof, and every link of it
    must be supplied by this run:

    * the existing packet-bindings claim for this exact
      ``(template, D40, slot, packet, count)`` scope is ``HOST_RESOLVED``, says
      ``crosswalk_status == native_row_reused`` **and**
      ``crosswalk_emitted_private_row is False`` (the crosswalk emitted no
      private row for it), and resolved through the native replacement helper to
      this ``terminal_source_ammo_id`` and host row;
    * the builder's own ``native_reused`` row for that exact terminal id says
      ``decision == native_row_reused`` with ``emitted_private_row is False`` at
      the same host row (the builder proved that host row is the host's own row
      before this run started);
    * the private row's summary binding says ``native_row_reused`` with
      ``private_host_row is False`` -- a missing flag is not a pass -- and names
      the same packet/host/count triple;
    * and the payload pair decodes to exactly that host row and count.

    A duplicate claim, a missing terminal, a shadow/private host row, an
    unlisted native id, a missing boolean flag, or any tuple mismatch returns
    ``None`` so the request stays unbound.  No id equality is used as evidence
    by itself.
    """
    if payload_proof is None:
        payload_proof = _d40_payload_pair(private_d40_row, slot, packet_id,
                                          base_count)
    if payload_proof is None:
        return None
    pair, ammo_id, count, offset = payload_proof
    if not isinstance(claim, dict) or not isinstance(native_host, dict):
        return None
    if claim.get("status") != "HOST_RESOLVED":
        return None
    if claim.get("crosswalk_status") != "native_row_reused":
        return None
    if claim.get("crosswalk_emitted_private_row") is not False:
        return None
    if _int_or_none(claim.get("source_packet_id")) != packet_id:
        return None
    if _int_or_none(claim.get("base_count")) != base_count:
        return None
    if _int_or_none(claim.get("host_ammo_id")) != ammo_id:
        return None
    terminal = _int_or_none(claim.get("terminal_source_ammo_id"))
    if terminal is None:
        return None
    if native_host.get("decision") != "native_row_reused":
        return None
    if native_host.get("emitted_private_row") is not False:
        return None
    if _int_or_none(native_host.get("source_id")) != terminal:
        return None
    if _int_or_none(native_host.get("host_ammo_id")) != ammo_id:
        return None
    binding = pair.get("binding")
    if not isinstance(binding, dict):
        return None
    if binding.get("private_host_row") is not False:
        return None
    if binding.get("crosswalk_status") != "native_row_reused":
        return None
    if _int_or_none(binding.get("source_packet_id")) != packet_id:
        return None
    if _int_or_none(binding.get("host_ammo_id")) != ammo_id:
        return None
    if _int_or_none(binding.get("base_count")) != base_count:
        return None
    return pair, ammo_id, {
        "mapping_kind": NATIVE_REUSE_MAPPING_KIND,
        "source_packet_id": packet_id,
        "source_count": count,
        "target_packet_id": ammo_id,
        "target_count": count,
        "private_d40_reference": private_d40_row.get("reference"),
        "payload_pair_offset_bytes": offset,
        "target_host_row_class": "native_row_reused",
        "not_a_private_host_row": True,
        "terminal_source_ammo_id": terminal,
        "native_reuse_evidence": {
            "decision": "native_row_reused",
            "host_ammo_id": ammo_id,
            "source_packet_id": packet_id,
            "base_count": base_count,
            "basis": ("the builder validated this declared-subset native reuse "
                      "against the host ammo capture (the host row carries its "
                      "own table id and no private row packs the same id)"),
        },
        "consumer_payload_pair": ("0x3C payload +0x00/+0x08/+0x10 Ammo id/count "
                                  "pairs read by the D40 consumer window"),
    }


def _add_ammo_request(graph: _Graph, report: Dict[str, Any], template_id: int,
                      d40: Optional[int], request: Dict[str, Any],
                      equipment_row: Optional[Dict[str, Any]], *,
                      private_d40_row: Optional[Dict[str, Any]] = None,
                      private_d38: Optional[Dict[str, Any]] = None,
                      target_inputs: Optional[Dict[str, bool]] = None,
                      require_private_pair_metadata: bool = False,
                      native_reuse_scope: Optional[Dict[str, Any]] = None
                      ) -> None:
    target_inputs = target_inputs or {}
    slot = _int_or_none(request.get("request_slot"))
    packet_id = _int_or_none(request.get("packet_id"))
    base_count = _int_or_none(request.get("base_count"))
    # A request belongs to the native consumer window that produced it: the
    # D38 row's +0x18/+0x20 Ammo pairs (FUN_006BD420) or the D40 row's
    # +0x00/+0x08/+0x10 pairs (FUN_006AA820).  The two windows number their
    # slots independently, so ``(template, slot)`` alone is not a request
    # identity: keying a D38-window request under the template's D40 id merges
    # two genuinely different requests into one node.  Keep the D40 window's
    # historical id/type convention and give the D38 window its own.
    d38_window = _int_or_none(request.get("weapon_definition_38_id"))
    d40_id = _int_or_none(request.get("weapon_definition_40_id"))
    if d38_window is not None and d40_id is not None:
        raise ValueError(
            f"template {template_id} slot {slot} packet {packet_id} names both "
            f"weapon_definition_38_id {d38_window} and weapon_definition_40_id "
            f"{d40_id}; one Ammo pair cannot belong to two consumer windows")
    if d38_window is None and d40_id is None:
        d40_id = d40
    host_mapping = request.get("host_packet_id_mapping")
    is_d38_window = d38_window is not None
    if is_d38_window:
        identity = f"{template_id}:{d38_window}:slot{slot}"
        request_node = _id("typed_d38_packet_request", identity, "personnel_D38")
        window_kind = "d38"
        window_id = d38_window
        window_scope = {"template_id": template_id,
                        "weapon_definition_38_id": d38_window,
                        "request_slot": slot, "base_count": base_count}
        window_label = f"template {template_id} D38 {d38_window} slot {slot}"
    else:
        identity = f"{template_id}:{d40_id}:slot{slot}"
        request_node = _id("typed_d40_packet_request", identity, "personnel_D40")
        window_kind = "d40"
        window_id = d40_id
        window_scope = {"template_id": template_id,
                        "weapon_definition_40_id": d40_id,
                        "request_slot": slot, "base_count": base_count}
        window_label = f"template {template_id} D40 {d40_id} slot {slot}"
    record = {
        "template_id": template_id,
        "consumer_window": window_kind,
        "source_weapon_definition_id": window_id,
        "weapon_definition_38_id": d38_window,
        "weapon_definition_40_id": d40_id,
        "request_slot": slot,
        "packet_id": packet_id,
        "base_count": base_count,
        "host_packet_id_mapping": host_mapping,
        "source_slice_address": request.get("source_slice_address"),
        "source_ref": request.get("source_ref"),
    }
    report["ammo_requests"].append(record)
    target_packet = None
    target_binding = None
    private_pair = None
    # The supplied target artifacts describe the D40 window: the private row's
    # ``packet_pairs`` are that row's +0x00/+0x08/+0x10 payload pairs and the
    # equipment projection's requests carry a ``source_d40_id`` translation
    # scope.  A D38-window request is a different native consumer site, so it
    # never matches them by a slot/packet coincidence; it stays a source demand
    # with its host mapping unresolved instead of borrowing a D40 binding.
    if is_d38_window:
        # The D38 window's own artifact is the allocator's private D38 row: its
        # 0x34-byte payload is the exact bytes the native pair-array consumer
        # reads (payload +0x18/+0x20, reached through the installer-rewritten
        # LEA displacements).  The binding is therefore taken from the emitted
        # consumer pair itself, and only when the allocator built that source
        # weapon-set identity for this template and the pair agrees with the
        # row's own binding record -- never from the number's coincidence.
        binding = _bound_d38_pair(private_d38, template_id, d38_window, slot,
                                  packet_id, base_count)
        if binding is not None:
            private_pair = {
                "pair_offset_bytes": binding["pair_offset_bytes"],
                "source_packet_id": binding["source_packet_id"],
                "source_count": binding["base_count"],
                "ammo_id": binding["target_packet_id"],
                "consumer_payload_pair": binding["consumer_payload_pair"],
                "private_d38_reference": binding["private_d38_reference"],
                "private_d38_union_index": binding["private_d38_union_index"],
            }
            target_packet = binding["target_packet_id"]
            target_binding = {
                "mapping_kind": "private_d38_consumer_payload_pair",
                "source_packet_id": binding["source_packet_id"],
                "source_count": binding["base_count"],
                "target_packet_id": binding["target_packet_id"],
                "private_d38_reference": binding["private_d38_reference"],
                "private_d38_union_index": binding["private_d38_union_index"],
                "consumer_window_bytes": (
                    "0x34-byte private payload at 0x00B272C4 + union_row*0x38; "
                    "the pair array at payload+0x18 is read through the "
                    "installer-rewritten LEA displacements at 0x006A2D36 and "
                    "0x006B5550 (native 0x00B272DC)"),
                "allocator_status": binding["allocator_status"],
                "not_a_global_ammo_id_alias": True,
                "scope": {
                    "source_template_id": template_id,
                    "source_d38_id": d38_window,
                    "request_slot": slot,
                    "base_count": base_count,
                },
            }
        record["private_d38_pair"] = private_pair
    if isinstance(private_d40_row, dict) and not is_d38_window:
        if require_private_pair_metadata:
            # Crew-definition path: the proof is this row's own payload.  A
            # missing count, an out-of-range slot, a payload that does not decode
            # to the pair, more than one matching pair, or metadata that
            # disagrees all leave the request unbound.  The equipment projection
            # below is a different artifact and never substitutes for it here.
            # One decode for this request: the payload pair is the same artifact
            # for both proof classes, so it is read once and offered to each.
            payload_proof = _d40_payload_pair(private_d40_row, slot, packet_id,
                                              base_count)
            proof = _private_d40_binding(private_d40_row, payload_proof,
                                         packet_id, base_count)
            if proof is not None:
                private_pair, private_target, proof_binding = proof
                target_packet = private_target
                target_binding = proof_binding
            elif native_reuse_scope is not None:
                # Same payload artifact, different host proof class: the host
                # already carries this Ammo row, so the pack emits no private
                # row for it.  Both supplied authorities have to name this exact
                # scope once, and the row's own summary binding has to say the
                # same thing; anything less leaves the request unbound.
                claims = (native_reuse_scope.get("claims") or {}).get(
                    (template_id, d40_id, slot, packet_id, base_count)) or []
                if len(claims) == 1:
                    claim = claims[0]
                    terminal = _int_or_none(
                        claim.get("terminal_source_ammo_id"))
                    hosts = ((native_reuse_scope.get("native_hosts") or {})
                             .get(terminal) or [])
                    if len(hosts) == 1:
                        native_proof = _native_reuse_d40_pair(
                            private_d40_row, slot, packet_id, base_count,
                            claim=claim, native_host=hosts[0],
                            payload_proof=payload_proof)
                        if native_proof is not None:
                            private_pair, private_target, native_binding = native_proof
                            target_packet = private_target
                            target_binding = native_binding
        else:
            for pair in private_d40_row.get("packet_pairs") or []:
                if not isinstance(pair, dict):
                    continue
                if _int_or_none(pair.get("slot")) != slot:
                    continue
                if _int_or_none(pair.get("source_packet_id")) != packet_id:
                    continue
                if base_count is not None and _int_or_none(
                        pair.get("source_count")) != base_count:
                    continue
                private_pair = pair
                private_target = _int_or_none(pair.get("ammo_id"))
                if private_target not in (None, 0):
                    target_packet = private_target
                    target_binding = {
                        "mapping_kind": "private_d40_row_packet_pair",
                        "source_packet_id": packet_id,
                        "source_count": pair.get("source_count"),
                        "target_packet_id": private_target,
                        "private_d40_reference": private_d40_row.get("reference"),
                    }
                break
    if (equipment_row is not None and not is_d38_window
            and not require_private_pair_metadata):
        for candidate in equipment_row.get("source_soldier_ammo_requests") or []:
            if _int_or_none(candidate.get("request_slot")) != slot:
                continue
            if _int_or_none(candidate.get("source_packet_id")) != packet_id:
                continue
            if _int_or_none(candidate.get("base_count")) != base_count:
                continue
            typed = (candidate.get("typed_binding")
                     if isinstance(candidate.get("typed_binding"), dict) else {})
            scope = (typed.get("translation_scope")
                     if isinstance(typed.get("translation_scope"), dict) else {})
            candidate_target = _int_or_none(candidate.get("target_packet_id"))
            if (candidate_target is not None
                    and _int_or_none(scope.get("source_template_id")) == template_id
                    and _int_or_none(scope.get("source_d40_id")) == d40_id
                    and _int_or_none(scope.get("request_slot")) == slot
                    and _int_or_none(scope.get("base_count")) == base_count
                    and typed.get("mapping_kind") == "typed_source_request_translation"
                    and typed.get("not_a_global_ammo_id_alias") is True):
                target_packet = candidate_target
                target_binding = typed
            record["equipment_projection_request"] = {
                "target_packet_id": candidate.get("target_packet_id"),
                "status": candidate.get("status"),
                "mapping_exclusion_reason": candidate.get("mapping_exclusion_reason"),
                "typed_binding_scope_validated": (
                    target_binding is not None
                    and target_binding.get("mapping_kind")
                    == "typed_source_request_translation"),
            }
            break
    # Carry the already-validated resolution on the existing record so a
    # catalog gap recorded earlier from the source window can be closed from
    # this exact decision without a second mapping rule.
    record["target_packet_id"] = target_packet
    record["target_binding"] = target_binding
    d38_row_view = None
    if is_d38_window:
        d38_row_data = ((private_d38 or {}).get("rows") or {}).get(d38_window)
        if isinstance(d38_row_data, dict):
            d38_row_view = {
                key: d38_row_data.get(key) for key in (
                    "reference", "expected_union_index", "status",
                    "template_ids", "payload_hex")
            }
    node_data = {
        "identity_domain": IDENTITY_DOMAINS["ammo_packet"],
        "source_id": packet_id,
        "consumer_window": window_kind,
        "source_weapon_definition_id": window_id,
        "scope": window_scope,
        "source_ref": request.get("source_ref"),
        "source_slice_address": request.get("source_slice_address"),
        "source_provider": request.get("source_provider"),
        "source_window_ref": request.get("source_window_ref"),
        "source_ammo_row_address": _source_slot(
            AMMO_ROW_BASE, AMMO_ROW_STRIDE, packet_id,
            note=("the request ids index the CMBS.Ammo row domain; no distinct "
                  "Packet_SoldierAmmo table")),
        "target_mapping_provided": bool(
            target_inputs.get("equipment_projection")
            or target_inputs.get("private_rows")),
        "private_packet_pair": private_pair,
        "private_d38_row": d38_row_view,
        "native_reuse_proof": (
            target_binding
            if isinstance(target_binding, dict)
            and target_binding.get("mapping_kind") == NATIVE_REUSE_MAPPING_KIND
            else None),
        "host_packet_id_mapping": host_mapping,
        "target_packet_id": target_packet,
        "runtime_ready": False,
    }
    # The node TYPE is the identity class ("a scoped Packet_SoldierAmmo
    # request of this template/window/slot"); whether a host binding was
    # supplied in *this* run is resolution state and belongs in the status and
    # data.  Encoding it in the type made one request flip type between a
    # source-only build and a target-artifact build, which is the same
    # identity/parse inconsistency this producer must not have.
    graph.add_node(request_node, "scoped_packet_ammo_request",
                   f"Typed Packet_SoldierAmmo request for {window_label}",
                   "TYPED_SOURCE_REQUEST_MAPPED" if target_packet is not None
                   else "SOURCE_CAPTURED_NOT_MAPPED",
                   node_data, owners=(template_id,))
    if is_d38_window:
        graph.add_edge(
            _id("weapon_definition_38_index", d38_window,
                f"template{template_id}"),
            request_node, "has_typed_ammo_request", slot_index=slot,
            count=base_count or 1, owners=(template_id,),
            consumer_window=window_kind)
    elif d40_id is not None:
        graph.add_edge(
            _id("weapon_definition_40_index", d40_id, f"template{template_id}"),
            request_node, "has_typed_ammo_request", slot_index=slot,
            count=base_count or 1, owners=(template_id,),
            consumer_window=window_kind)
    if packet_id is not None:
        ammo_source = _id("packet_soldier_ammo_id", packet_id)
        graph.add_node(ammo_source, "source_packet_ammo_request",
                       f"CMBS Packet_SoldierAmmo {packet_id}",
                       "SOURCE_CAPTURED_NOT_MAPPED",
                       {
                           "identity_domain": IDENTITY_DOMAINS["ammo_packet"],
                           "source_id": packet_id,
                           "source_address": _source_slot(
                               AMMO_ROW_BASE, AMMO_ROW_STRIDE, packet_id),
                           "capture_scope": (
                               "the D38 +0x18 and D40 +0x00 pair ids index the "
                               "CMBS.Ammo row domain; there is no distinct "
                               "Packet_SoldierAmmo table"),
                       }, owners=(template_id,))
        graph.add_edge(request_node, ammo_source, "uses_source_ammo_id",
                       count=base_count or 1, owners=(template_id,))
    if target_packet is not None:
        host_ammo = _host_id("ammo_table_index", target_packet)
        graph.add_node(host_ammo, "native_host_ammo_row",
                       f"CMSF2 Ammo row {target_packet}", "RESOLVED",
                       {
                           "target_id": target_packet,
                           "identity_domain": IDENTITY_DOMAINS["host_ammo"],
                           "reuse_scope": (
                               f"{window_label} typed request only; independent "
                               "of the smallarm initializer literal and the "
                               "primary initializer Ammo slots"),
                           "typed_binding": target_binding,
                       }, owners=(template_id,))
        graph.add_edge(request_node, host_ammo, "maps_to_native_host_ammo",
                       slot_index=slot, count=base_count or 1,
                       owners=(template_id,),
                       scope=f"{window_label} request only")
    elif target_inputs.get("equipment_projection") or target_inputs.get(
            "private_rows"):
        if is_d38_window:
            reason = (
                f"the emitted private D38 payload for source weapon set "
                f"{d38_window} carries no verified consumer pair for slot {slot} "
                f"(source packet {packet_id}, count {base_count}); the D38 "
                "window's +0x18/+0x20 pair array is the only artifact that can "
                "bind it, so the request stays unbound instead of borrowing a "
                "D40 pair or a same-number id")
        else:
            reason = (
                f"source Packet_SoldierAmmo {packet_id} (count {base_count}) has "
                "no validated typed CMSF2 target packet mapping in the supplied "
                "target artifacts")
        _add_host_gap(
            report, "AMMO_PACKET_HOST_MAPPING_UNRESOLVED",
            IDENTITY_DOMAINS["host_ammo"], packet_id, window_label, reason,
            request_slot=slot, consumer_window=window_kind,
            source_weapon_definition_id=window_id, private_packet_pair=private_pair)
    else:
        _add_host_gap(
            report, "AMMO_PACKET_TARGET_MAPPING_NOT_PROVIDED",
            IDENTITY_DOMAINS["host_ammo"], packet_id, window_label,
            f"source Packet_SoldierAmmo {packet_id} (count {base_count}) is "
            "captured; no equipment projection and no private personnel rows "
            "were supplied in this run, so the target mapping was not provided "
            "rather than proven absent",
            request_slot=slot, consumer_window=window_kind,
            source_weapon_definition_id=window_id)
    if host_mapping not in (None, "UNMAPPED") and target_packet is None:
        _add_host_gap(
            report, "AMMO_PACKET_MAPPING_NOT_CONSUMED",
            IDENTITY_DOMAINS["host_ammo"], packet_id, window_label,
            f"the catalog records host_packet_id_mapping {host_mapping!r} but the "
            "supplied target artifacts validate no typed binding for this "
            "context", consumer_window=window_kind,
            source_weapon_definition_id=window_id)


def _add_smallarm_ammo_reference(graph: _Graph, report: Dict[str, Any],
                                 template_id: int, reference: Dict[str, Any], *,
                                 target_inputs: Optional[Dict[str, bool]] = None
                                 ) -> None:
    """Adds one smallarm +0x54 Ammo list reference as its own typed node.

    The list ids index the same source Ammo physical row table as the
    D38/D40 packet request ids (one identity domain; proven by the
    source_personnel_dependency_records capture).  The separate node kind and
    edge names distinguish the REQUEST CONTEXT — the smallarm consumer indexes
    its +0x54 list directly, while packet requests flow through the crew
    initializer — not a second table, and no base_count is claimed from the
    two factory-argument floats.
    """
    slot = _int_or_none(reference.get("slot_index"))
    ammo_id = _int_or_none(reference.get("ammo_id"))
    smallarm_id = _int_or_none(reference.get("source_smallarm_id"))
    node_id = _id("smallarm_ammo_reference", f"{template_id}:{smallarm_id}:slot{slot}",
                  "smallarm_list")
    graph.add_node(node_id, "smallarm_list_ammo_reference",
                   f"Smallarm {smallarm_id} Ammo list slot {slot}",
                   "SOURCE_CAPTURED_NOT_MAPPED",
                   {
                       "identity_domain": IDENTITY_DOMAINS["ammo_packet"],
                       "reference_identity_domain": "CMBS.Ammo row index",
                       "source_id": ammo_id,
                       "scope": {"template_id": template_id,
                                 "source_smallarm_id": smallarm_id,
                                 "slot_index": slot},
                       "source_ref": reference.get("source_ref"),
                       "quantity_f32": reference.get("quantity_f32"),
                       "clamp_compare_value_f32": reference.get(
                           "clamp_compare_value_f32"),
                       "count_semantics": reference.get("count_semantics"),
                       "source_ammo_row_address": _source_slot(
                           AMMO_ROW_BASE, AMMO_ROW_STRIDE, ammo_id,
                           note=("the smallarm +0x54 list ids index the "
                                 "CMBS.Ammo row domain directly")),
                       "consumer": reference.get("consumer"),
                   }, owners=(template_id,))
    ammo_node = _id("packet_soldier_ammo_id", ammo_id)
    if ammo_node not in graph.nodes:
        # The +0x54 list ids index the same CMBS.Ammo row domain as the packet
        # request ids; reuse the existing source Ammo node shape when this run's
        # packet requests did not already create it, so the edge below never
        # dangles and the identity domain stays one.
        graph.add_node(ammo_node, "source_packet_ammo_request",
                       f"CMBS Packet_SoldierAmmo {ammo_id}",
                       "SOURCE_CAPTURED_NOT_MAPPED",
                       {
                           "identity_domain": IDENTITY_DOMAINS["ammo_packet"],
                           "source_id": ammo_id,
                           "source_address": _source_slot(
                               AMMO_ROW_BASE, AMMO_ROW_STRIDE, ammo_id),
                           "capture_scope": (
                               "created by a smallarm +0x54 Ammo list reference; "
                               "the D38 +0x18 and D40 +0x00 pair ids index the "
                               "same CMBS.Ammo row domain and there is no distinct "
                               "Packet_SoldierAmmo table"),
                       }, owners=(template_id,))
    graph.add_edge(node_id, ammo_node,
                   "uses_smallarm_list_ammo_row", slot_index=slot, count=1,
                   owners=(template_id,),
                   scope=(f"smallarm {smallarm_id} +0x54 list slot {slot} only"))
    report["smallarm_ammo_references"].append({
        "template_id": template_id,
        "source_smallarm_id": smallarm_id,
        "slot_index": slot,
        "ammo_id": ammo_id,
        "source_ref": reference.get("source_ref"),
    })


def _appearance_condition_conflict_node(
    graph: _Graph, template_id: int, result_id: int,
    slot_index: Optional[int], reason: str,
) -> None:
    """Record an authority contradiction without inventing a mapped condition."""
    identity = (f"result{result_id}:authority_conflict" if slot_index is None
                else f"result{result_id}:slot{slot_index}:authority_conflict")
    node_id = _id("appearance_condition_primary_kind0", identity)
    graph.add_node(
        node_id, "source_appearance_static_equipment_condition",
        f"Appearance result {result_id} static equipment authority conflict",
        "SOURCE_CAPTURED_NOT_MAPPED",
        {
            "identity_domain": IDENTITY_DOMAINS["appearance_condition"],
            "source_appearance_result_id": result_id,
            "source_slot_index": slot_index,
            "identity_conflict": reason,
            "runtime_ready": False,
        },
        owners=(template_id,))
    graph.add_edge(_id("appearance_result", result_id), node_id,
                   "has_static_equipment_condition", count=1,
                   owners=(template_id,), slot_index=slot_index)


def _appearance_binding_matches(binding: Dict[str, Any], raw_descriptor: int,
                                raw_target_conditions: List[int],
                                raw_prerequisites: List[int]) -> bool:
    """True when one slot binding still describes the raw slot it claims.

    The raw payload carries converted target values at +0x00 (descriptor),
    +0x08..+0x54 (twenty condition dwords) and +0x58..+0x64 (four signed
    prerequisites); the binding must agree with all of them. Source condition
    values stay in ``weapon_class_conditions_i32`` and are checked position by
    position by the shared resolver's write lookup, never inferred from raw.
    """
    if _int_or_none(binding.get("target_descriptor_index")) != raw_descriptor:
        return False
    if binding.get("target_weapon_class_conditions_i32") != raw_target_conditions:
        return False
    return binding.get("mapped_prerequisites") == raw_prerequisites


def _add_appearance_condition_dependencies(
    graph: _Graph, template_id: int, result_id: int,
    document: Optional[Dict[str, Any]],
) -> None:
    """Attach the selected appearance row's real static-equipment conditions.

    The reachable prefix comes from the selected row's own payload: slot zero
    at +0x150, stride 0x68, descriptor dword first, stopped by the first zero
    descriptor inside the native 36-slot geometry. ``source_slot_bindings`` is
    never used as a length proxy for native reachability. Every nonzero source
    condition inside the prefix keeps its slot and position and is resolved by
    the shared authority resolver; identity, capacity, emission and gate stay
    separate facts, and an authority contradiction is recorded instead of
    choosing one carrier.
    """
    if not isinstance(document, dict):
        return
    rows = [
        (index, row) for index, row in enumerate(document.get("rows") or [])
        if isinstance(row, dict)
        and row.get("source_appearance_result_id") == result_id]
    if not rows:
        return
    if len(rows) > 1:
        _appearance_condition_conflict_node(
            graph, template_id, result_id, None,
            f"authority document carries {len(rows)} rows for appearance "
            f"result {result_id}; refusing to treat any of them as the "
            "authoritative row")
        return
    row_index, row = rows[0]
    payload_hex = row.get("payload_hex")
    if not isinstance(payload_hex, str):
        _appearance_condition_conflict_node(
            graph, template_id, result_id, None,
            f"authority row for appearance result {result_id} carries no payload; "
            "the reachable slot prefix cannot be established")
        return
    try:
        payload = bytes.fromhex(payload_hex)
    except ValueError:
        _appearance_condition_conflict_node(
            graph, template_id, result_id, None,
            f"authority payload for appearance result {result_id} is not valid hex")
        return
    expected_payload_bytes = (
        APPEARANCE_SLOT_OFFSET_BYTES
        + APPEARANCE_NATIVE_SLOT_COUNT * APPEARANCE_SLOT_STRIDE_BYTES)
    if len(payload) != expected_payload_bytes:
        _appearance_condition_conflict_node(
            graph, template_id, result_id, None,
            f"authority payload for appearance result {result_id} is "
            f"{len(payload)} bytes, not the fixed {expected_payload_bytes}-byte "
            "0xFF0 row; refusing to shorten or empty the native slot closure")
        return
    bindings: Dict[int, List[Dict[str, Any]]] = {}
    for binding in row.get("source_slot_bindings") or []:
        if not isinstance(binding, dict):
            continue
        slot_index = _int_or_none(binding.get("slot_index"))
        if slot_index is None:
            continue
        bindings.setdefault(slot_index, []).append(binding)
    for slot_index in range(APPEARANCE_NATIVE_SLOT_COUNT):
        offset = APPEARANCE_SLOT_OFFSET_BYTES + slot_index * APPEARANCE_SLOT_STRIDE_BYTES
        raw_descriptor = int.from_bytes(
            payload[offset:offset + 4], "little", signed=False)
        if raw_descriptor == 0:
            break
        raw_target_conditions = [
            int.from_bytes(
                payload[offset + 8 + index * 4:offset + 12 + index * 4],
                "little", signed=True)
            for index in range(APPEARANCE_CONDITION_COUNT)]
        raw_prerequisites = [
            int.from_bytes(
                payload[offset + 0x58 + index * 4:offset + 0x5C + index * 4],
                "little", signed=True)
            for index in range(4)]
        slot_bindings = bindings.get(slot_index) or []
        if len(slot_bindings) > 1:
            _appearance_condition_conflict_node(
                graph, template_id, result_id, slot_index,
                f"authority carries {len(slot_bindings)} bindings for slot "
                f"{slot_index}; refusing to pick one")
            continue
        if not slot_bindings:
            _appearance_condition_conflict_node(
                graph, template_id, result_id, slot_index,
                f"authority carries no slot binding for reachable slot "
                f"{slot_index}, so its source conditions are unknown")
            continue
        binding = slot_bindings[0]
        if not _appearance_binding_matches(
                binding, raw_descriptor, raw_target_conditions, raw_prerequisites):
            _appearance_condition_conflict_node(
                graph, template_id, result_id, slot_index,
                f"authority slot {slot_index} binding no longer matches the raw "
                "descriptor, target condition dwords or prerequisites")
            continue
        source_conditions = binding.get("weapon_class_conditions_i32")
        if (not isinstance(source_conditions, list)
                or len(source_conditions) != APPEARANCE_CONDITION_COUNT):
            _appearance_condition_conflict_node(
                graph, template_id, result_id, slot_index,
                f"authority slot {slot_index} binding carries no usable "
                "weapon_class_conditions_i32 array")
            continue
        if any((source == 0) != (target == 0) for source, target in
               zip(source_conditions, raw_target_conditions)):
            _appearance_condition_conflict_node(
                graph, template_id, result_id, slot_index,
                f"authority slot {slot_index} source conditions and target "
                "payload disagree on which positions are nonzero")
            continue
        for condition_index, source_value in enumerate(source_conditions):
            if source_value == 0:
                continue
            mapping, conflict = appearance_condition_identity(
                document, result_id=result_id, slot_index=slot_index,
                condition_index=condition_index, source_value=source_value)
            if mapping is not None:
                raw_target_ordinal = raw_target_conditions[condition_index]
                if mapping["target_primary_ordinal"] != raw_target_ordinal:
                    conflict = (
                        f"authority metadata and payload disagree for source "
                        f"primary {source_value} at slot {slot_index} index "
                        f"{condition_index}: the crosswalk write names ordinal "
                        f"{mapping['target_primary_ordinal']!r}, the raw target "
                        f"dword is {raw_target_ordinal!r}")
                    mapping = None
            node_id = _id(
                "appearance_condition_primary_kind0",
                f"result{result_id}:slot{slot_index}:index{condition_index}")
            data: Dict[str, Any] = {
                "identity_domain": IDENTITY_DOMAINS["appearance_condition"],
                "source_appearance_result_id": result_id,
                "source_slot_index": slot_index,
                "condition_index": condition_index,
                "source_value": source_value,
                "runtime_ready": False,
            }
            if mapping is not None:
                data.update({
                    "target_identity_domain": "CMSF2 private primary row ordinal",
                    "target_primary_ordinal": mapping["target_primary_ordinal"],
                    "target_persistent_key": mapping["target_persistent_key"],
                    "target_gate_byte_at_0x180": mapping["target_gate_byte_at_0x180"],
                    "target_resolution": mapping["resolution"],
                    "capacity_eligible": mapping["capacity_eligible"],
                    "emitted": mapping["emitted"],
                    "emission_status": mapping["emission_status"],
                    "runtime_effect": (
                        "emitted_no_captured_consumer_observed"
                        if mapping["emitted"]
                        else "capacity_eligible_but_not_emitted"
                        if mapping["capacity_eligible"]
                        else "outside_native_slot_geometry_not_relocated"),
                    "package_refs": [
                        "data/personnel_appearance_private_rows.json"
                        f"#/primary_condition_crosswalk/entries/{source_value}",
                        "data/personnel_appearance_private_rows.json"
                        f"#/rows/{row_index}/source_slot_bindings/"
                        f"{mapping['binding_index']}",
                    ],
                })
            else:
                data["package_refs"] = []
            if conflict is not None:
                data["identity_conflict"] = conflict
            graph.add_node(
                node_id, "source_appearance_static_equipment_condition",
                f"Appearance result {result_id} static equipment condition "
                f"{source_value} (slot {slot_index}, index {condition_index})",
                ("IDENTITY_MAPPED_RUNTIME_UNPROVEN"
                 if mapping is not None else "SOURCE_CAPTURED_NOT_MAPPED"),
                data, owners=(template_id,))
            graph.add_edge(
                _id("appearance_result", result_id), node_id,
                "has_static_equipment_condition", count=1,
                owners=(template_id,), slot_index=slot_index,
                condition_index=condition_index)


def _add_appearance(graph: _Graph, report: Dict[str, Any], template_id: int,
                    profile_index: Optional[int],
                    context: Optional[Dict[str, Any]],
                    appearance_rows: Dict[int, Dict[str, Any]], *,
                    private_appearance_rows: Optional[Dict[int, Dict[str, Any]]] = None,
                    private_appearance_document: Optional[Dict[str, Any]] = None,
                    target_inputs: Optional[Dict[str, bool]] = None) -> None:
    target_inputs = target_inputs or {}
    selection = _context_selection(context)
    result_id = selection.get("selected_source_appearance_result_id")
    if context is not None and result_id is not None:
        context_node = _id("explicit_profile_appearance_context", template_id, "offline")
        graph.add_node(context_node, _EXISTING_NODE_TYPES["context"],
                       f"Explicit offline context for template {template_id}",
                       "SOURCE_REFERENCE_ONLY",
                       {
                           "source_template_id": template_id,
                           "source_profile_definition_index": (
                               selection.get("selected_source_profile_definition_index")),
                           "selected_source_appearance_result_id": result_id,
                           "selection_path": selection.get("selection_path"),
                           "host_appearance_result_id": selection.get("host_appearance_result_id"),
                           "host_binding_status": selection.get("host_binding_status"),
                           "constructor_effective_source_appearance_result_id": (
                               selection.get(
                                   "constructor_effective_source_appearance_result_id")),
                           "input_scope": context.get("input_scope"),
                           "runtime_ready": False,
                       }, owners=(template_id,))
        if profile_index is not None:
            graph.add_edge(_id("profile_definition", profile_index), context_node,
                           "selected_in_explicit_offline_context", count=1,
                           owners=(template_id,),
                           selected_appearance_result_id=result_id,
                           target_profile_id=selection.get("target_profile_id"))
        projected = appearance_rows.get(result_id)
        private_row = (private_appearance_rows or {}).get(result_id)
        graph.add_node(_id("appearance_result", result_id),
                       _EXISTING_NODE_TYPES["appearance_result"],
                       f"CMBS appearance result {result_id}",
                       "SOURCE_CAPTURED_NOT_MAPPED",
                       {
                           "identity_domain": IDENTITY_DOMAINS["appearance_result"],
                           "source_id": result_id,
                           "source_full_row_address": (projected or {}).get(
                               "source_full_row_address"),
                           "pack_appearance_projection_ref": (
                               "data/personnel_appearance_index_projection.json"
                               "#/target_appearance_index_batch_field_writes/"
                               f"mapped_rows/{projected['__mapped_index']}"
                               if projected is not None else None),
                           "private_appearance_row": (
                               {key: private_row.get(key) for key in (
                                   "target_appearance_row_index",
                                   "target_appearance_key_u32",
                                   "target_appearance_variant_index",
                                   "target_profile_result_dword",
                                   "target_appearance_row_ref",
                                   "target_persistent_key_u32", "status",
                                   "payload_status", "installable",
                                   "blocking_fields")}
                               if private_row is not None else None),
                           "target_mapping_provided": bool(
                               target_inputs.get("appearance_projection")
                               or private_row is not None),
                           "runtime_ready": False,
                       }, owners=(template_id,))
        graph.add_edge(context_node, _id("appearance_result", result_id),
                       "selects_source_appearance_result", count=1,
                       owners=(template_id,), source_template_id=template_id)
        host_result = selection.get("host_appearance_result_id")
        if host_result is None and projected is not None:
            host_result = _int_or_none(projected.get("target_host_index"))
        private_installable = (
            private_row is not None
            and private_row.get("status") == "COMPLETE_PRIVATE_ROW"
            and _int_or_none(private_row.get("target_appearance_row_index")) is not None)
        if host_result is not None:
            graph.add_node(_host_id("appearance_row", host_result),
                           "native_host_appearance_row",
                           f"CMSF2 appearance row {host_result}", "RESOLVED",
                           {
                               "target_id": host_result,
                               "identity_domain": IDENTITY_DOMAINS["host_appearance"],
                               "binding_status": selection.get("host_binding_status")
                               or (projected or {}).get("status"),
                               "binding_scope": (
                                   selection.get("host_binding_basis")
                                   or (projected or {}).get("scope")
                                   or "+0x14C index field only"),
                               "runtime_ready": False,
                           }, owners=(template_id,))
            graph.add_edge(_id("appearance_result", result_id),
                           _host_id("appearance_row", host_result),
                           "maps_to_native_appearance_row", count=1,
                           owners=(template_id,),
                           scope="appearance index field only; not a whole-row claim")
        elif private_installable:
            row_index = _int_or_none(private_row.get("target_appearance_row_index"))
            private_node = (
                f"personnel:cmsf2:private_appearance_row:{row_index}:private")
            graph.add_node(private_node, "private_target_appearance_row",
                           f"CMSF2 private appearance row {row_index}",
                           "TARGET_PRIVATE_ROW_ALLOCATED",
                           {
                               "target_id": row_index,
                               "target_appearance_key_u32": private_row.get(
                                   "target_appearance_key_u32"),
                               "target_profile_result_dword": private_row.get(
                                   "target_profile_result_dword"),
                               "target_persistent_key_u32": private_row.get(
                                   "target_persistent_key_u32"),
                               "target_appearance_row_ref": private_row.get(
                                   "target_appearance_row_ref"),
                               "status": private_row.get("status"),
                               "installable": private_row.get("installable"),
                               "identity_domain": IDENTITY_DOMAINS[
                                   "host_appearance"],
                               "reuse_scope": (
                                   f"source appearance result {result_id} only; "
                                   "a private 0xFF0 row, not a native row index"),
                               "runtime_ready": False,
                           }, owners=(template_id,))
            graph.add_edge(_id("appearance_result", result_id), private_node,
                           "allocates_private_appearance_row", count=1,
                           owners=(template_id,),
                           scope=(f"source appearance result {result_id} only"))
        else:
            if target_inputs.get("appearance_projection") or private_row is not None:
                _add_host_gap(report, "APPEARANCE_TARGET_ROW_NOT_ALLOCATED",
                              IDENTITY_DOMAINS["host_appearance"], result_id,
                              f"template {template_id} selected appearance result",
                              "the source appearance result is selected and the "
                              "supplied target artifacts allocate no CMSF2 "
                              "appearance row/key for it",
                              private_row_status=(private_row or {}).get("status"))
            else:
                _add_host_gap(report, "APPEARANCE_TARGET_MAPPING_NOT_PROVIDED",
                              IDENTITY_DOMAINS["host_appearance"], result_id,
                              f"template {template_id} selected appearance result",
                              "the source appearance result is selected; no "
                              "appearance index projection and no private "
                              "appearance rows were supplied in this run, so its "
                              "target allocation is unknown rather than proven "
                              "absent")
        _add_appearance_condition_dependencies(
            graph, template_id, result_id, private_appearance_document)
        return
    if context is not None:
        status = (context.get("reason_code") or context.get("status")
                  or "PROFILE_CONTEXT_NOT_RESOLVED")
        _add_unresolved(report, str(status), IDENTITY_DOMAINS["profile_definition"],
                        profile_index, f"template {template_id} profile context",
                        context.get("detail") or context.get("reason")
                        or "the supplied context carries no resolved appearance result",
                        required_inputs=context.get("required_inputs"))
        return
    _add_unresolved(
        report, "PROFILE_SELECTOR_CONTEXT_REQUIRED",
        IDENTITY_DOMAINS["profile_definition"], profile_index,
        f"template {template_id} profile selector",
        "the four selector inputs have no source-side definition-instance "
        "derivation for this template and no explicit context was supplied; the "
        "profile/appearance result is not defaulted. Every other captured need "
        "of this template stays in the graph")


# ---------------------------------------------------------------------------
# Whole graph
# ---------------------------------------------------------------------------

def build_personnel_source_graph(
    *,
    closure: Dict[str, Any],
    catalog: Any,
    roots: Optional[Sequence[int]] = None,
    contexts: Any = None,
    crew_rows: Optional[Dict[str, Any]] = None,
    profile_projection: Optional[Dict[str, Any]] = None,
    appearance_projection: Optional[Dict[str, Any]] = None,
    equipment_projection: Optional[Dict[str, Any]] = None,
    private_rows: Optional[Dict[str, Any]] = None,
    appearance_private_rows: Optional[Dict[str, Any]] = None,
    pool_crew_source: Optional[Dict[str, Any]] = None,
    source_graph: Optional[Dict[str, Any]] = None,
    extra_template_ids: Optional[Sequence[int]] = None,
    extra_crew_template_ids: Optional[Sequence[int]] = None,
    primary_requests: Optional[Dict[str, Any]] = None,
    personnel_packet_bindings: Any = None,
    native_ammo_reuse: Any = None,
    grenade_private_rows: Optional[Dict[str, Any]] = None,
    specialist_teams_capture: Optional[Dict[str, Any]] = None,
    source_exe: Optional[Path] = None,
) -> Dict[str, Any]:
    """Build the typed personnel source graph for one declared root closure.

    ``closure`` is the ``compute_runtime_root_closure`` document (its ``needs``
    carry the roots, owner formation/slot path and every typed leaf).  The
    catalog and the optional pack projections are read only.

    ``roots`` narrows that closure to the roots the caller is asking about.  A
    caller may pass a closure computed for several roots and still ask for one
    of them; only needs that at least one requested root actually reaches stay
    in the graph, while a dependency shared by several roots keeps every owner
    the closure recorded.  Without ``roots`` the closure's own root list is
    used, so a precomputed closure is never silently expanded to every root.

    ``private_rows`` (``aio.private-personnel-d40-crew-rows.v1``) and
    ``appearance_private_rows`` (``aio.cmx2.personnel-appearance-private-rows.v1``)
    are the current target-row artifacts of the profile/appearance producers;
    when present their real references replace the fixed "not assigned" target
    gap.  ``pool_crew_source`` is the pool extractor's explicit pool -> crew
    source rows; the graph never derives a crew index from type-tag 3 slot
    words.

    ``personnel_packet_bindings`` and ``native_ammo_reuse`` are this run's two
    host-reuse authorities, supplied as documents (never paths, so no CLI flag or
    discovery is involved): the existing packet-bindings output (dict with
    ``bindings`` or the bare list) and the builder's validated
    ``declared_subset.ammo_rows.native_reused`` rows.  They are consulted **only**
    for a crew definition whose D40 window came from the explicit canonical
    export, only after the same private-row payload proof, and only when both
    name the same scope and host row.  Either one missing proves nothing, so such
    a request keeps its unresolved host mapping instead of being promoted.

    ``grenade_private_rows`` (``aio.cmx2.grenade-private-rows.v1``) is the
    same-run declaration that certain source grenade rows ship as appended union
    rows.  It is consulted only for a typed D38 grenade request whose native
    crosswalk did not bind, and only when the allocator's own D38 slot record
    and the emitted payload carry the same full tag, source id and count.
    """
    if not isinstance(closure, dict):
        raise TypeError("closure must be the root-closure document dict")
    if not isinstance(closure.get("needs"), list):
        raise TypeError("closure must carry the typed needs list")
    contexts = normalise_profile_contexts(contexts)
    closure_roots = _int_roots(closure.get("roots"))
    requested_roots = (_int_roots(list(roots)) if roots is not None
                       else list(closure_roots))
    closure, need_scope = _scope_closure_needs(
        closure, requested_roots, closure_roots)
    indexed = _need_index(closure)
    ammo_packet_index = _ammo_packet_request_index(closure)
    # The native host-reuse proof needs *both* supplied authorities; with either
    # one missing nothing is promoted and every such request keeps its gap.
    native_reuse_scope: Optional[Dict[str, Any]] = None
    if personnel_packet_bindings is not None and native_ammo_reuse is not None:
        claims = _packet_binding_claim_index(personnel_packet_bindings)
        native_hosts = _native_ammo_reuse_index(native_ammo_reuse)
        if claims and native_hosts:
            native_reuse_scope = {"claims": claims,
                                 "native_hosts": native_hosts}
    tag9_support = _tag9_support_records(closure, catalog)
    squad_ids = sorted(key for key in indexed.get("squad", {})
                       if isinstance(key, int) and not isinstance(key, bool))
    team_ids = sorted(key for key in indexed.get("team", {})
                      if isinstance(key, int) and not isinstance(key, bool))
    soldier_ids = {key for key in indexed.get("soldier_template", {})
                   if isinstance(key, int) and not isinstance(key, bool)}
    # Crew slots name the same SoldierTemplate reader rows; they are template
    # needs in the same id domain, not crew-template ids.
    soldier_ids |= {key for key in indexed.get("crew_definition", {})
                    if isinstance(key, int) and not isinstance(key, bool)}
    crew_ids = {key for key in indexed.get("crew_template", {})
                if isinstance(key, int) and not isinstance(key, bool)}
    if extra_template_ids:
        soldier_ids |= {int(value) for value in extra_template_ids}
    if extra_crew_template_ids:
        crew_ids |= {int(value) for value in extra_crew_template_ids}

    private = _private_personnel_rows(private_rows)
    appearance_private = _private_appearance_rows(appearance_private_rows)
    primary_index = _primary_request_index(primary_requests)
    typed_index = _typed_d38_index(primary_requests)
    # The same-run appended-grenade-row document.  A D38 grenade slot whose
    # native crosswalk did not bind is answered from here only when both halves
    # agree: the allocator's own slot record/payload (indexed by the private D38
    # rows) and this document's declared tag for the same source identity.
    grenade_scope: Optional[Dict[str, Any]] = None
    typed_source_title = (primary_requests.get("source_title")
                          if isinstance(primary_requests, dict) else None)
    if (grenade_private_rows is not None
            and typed_source_title == GRENADE_PRIVATE_SOURCE_TITLE):
        declared = _private_grenade_references(grenade_private_rows)
        if declared["rows"]:
            grenade_scope = {"declared": declared}
    target_inputs = {
        "profile_projection": isinstance(profile_projection, dict),
        "appearance_projection": isinstance(appearance_projection, dict),
        "equipment_projection": isinstance(equipment_projection, dict),
        "private_rows": private["provided"],
        "appearance_private_rows": appearance_private["provided"],
        "crew_rows": isinstance(crew_rows, dict),
        "primary_requests": bool(primary_index),
    }

    # Explicit pool -> crew rows owned by the pool extractor.  Only rows whose
    # pool slot or source vehicle is in the requested root scope are applied;
    # the type-tag 3 slot words are never interpreted as a crew index here.
    pool_entries = indexed.get("pool") or {}
    vehicle_entries = indexed.get("vehicle") or {}
    pool_scope = {slot for slot in pool_entries
                  if isinstance(slot, int) and not isinstance(slot, bool)}
    vehicle_scope = {vehicle for vehicle in vehicle_entries
                     if isinstance(vehicle, int) and not isinstance(vehicle, bool)}
    pool_crew_applied: List[Dict[str, Any]] = []
    pool_crew_excluded: List[str] = []
    pool_views = pool_crew_views(pool_crew_source)
    for row in pool_crew_source_rows(pool_crew_source):
        pool_slot = row["pool_slot"]
        vehicle_id = row["vehicle_id"]
        owner_key = (f"pool:{pool_slot}" if pool_slot is not None
                     else f"vehicle:{vehicle_id}")
        in_scope = ((pool_slot is not None and pool_slot in pool_scope)
                    or (vehicle_id is not None and vehicle_id in vehicle_scope))
        if not in_scope:
            pool_crew_excluded.append(owner_key)
            continue
        crew_id = row["crew_template_id"]
        crew_ids.add(crew_id)
        owner_roots: Set[int] = set()
        if pool_slot is not None:
            owner_roots |= _need_roots(pool_entries.get(pool_slot) or {})
        if vehicle_id is not None:
            owner_roots |= _need_roots(vehicle_entries.get(vehicle_id) or {})
        entry = (indexed.get("crew_template") or {}).get(crew_id)
        if entry is None:
            needs = catalog.crew_template_needs(crew_id)
            entry = dict(needs) if isinstance(needs, dict) else {
                "kind": "crew_template", "id": crew_id, "slots": [],
                "unresolved": []}
            entry["source_ref"] = row.get("source_ref")
            indexed.setdefault("crew_template", {})[crew_id] = entry
        if not [slot for slot in (entry.get("slots") or [])
                if isinstance(slot, dict)]:
            view = pool_views.get(crew_id)
            if view is not None:
                _apply_pool_crew_view(entry, view, catalog, pool_crew_source)
                for slot in entry.get("slots") or []:
                    definition = slot.get("crew_definition")
                    if not isinstance(definition, dict):
                        continue
                    definition_id = _int_or_none(definition.get("id"))
                    if definition_id is None:
                        continue
                    indexed.setdefault("crew_definition", {}).setdefault(
                        definition_id, definition)
        entry["pool_crew_source"] = row
        entry["pool_crew_source_rows"] = [
            *(entry.get("pool_crew_source_rows") or []), row]
        entry["root_formation_ids"] = sorted(
            set(_int_roots(entry.get("root_formation_ids"))) | owner_roots)
        if vehicle_id is not None:
            entry["vehicle_ids"] = sorted(
                set(_int_roots(entry.get("vehicle_ids"))) | {vehicle_id})
        pool_crew_applied.append(row)

    specialist_team_ids: List[int] = []
    if specialist_teams_capture is not None:
        from specialist_teams_membership import (
            scoped_specialist_crew_views, specialist_team_crew_views)
        effective_exe = (
            Path(source_exe) if source_exe is not None
            else (Path(pool_crew_source["source_file"])
                  if isinstance(pool_crew_source, dict) and pool_crew_source.get("source_file")
                  else None))
        if effective_exe is None or not effective_exe.is_file():
            raise ValueError(
                "specialist_teams_capture requires --source-exe (or pool_crew_source.source_file) "
                "to read 0x54 team rows and missing crew definitions")
        spec_info = specialist_team_crew_views(specialist_teams_capture, effective_exe)
        specialist_views = scoped_specialist_crew_views(
            spec_info["crew_views"],
            team_ids=team_ids,
            crew_template_ids=crew_ids,
            crew_definition_ids=indexed.get("crew_definition", {}))
        specialist_team_ids = [
            int(view["source_crew_template_id"]) for view in specialist_views]
        spec_doc = {"source_file": str(effective_exe)}
        for view in specialist_views:
            crew_id = int(view["source_crew_template_id"])
            crew_ids.add(crew_id)
            entry = (indexed.get("crew_template") or {}).get(crew_id)
            if entry is None:
                needs = catalog.crew_template_needs(crew_id)
                entry = dict(needs) if isinstance(needs, dict) else {
                    "kind": "crew_template", "id": crew_id, "slots": [],
                    "unresolved": []}
                indexed.setdefault("crew_template", {})[crew_id] = entry
            if not [slot for slot in (entry.get("slots") or [])
                    if isinstance(slot, dict)]:
                _apply_pool_crew_view(entry, view, catalog, spec_doc)
                for slot in entry.get("slots") or []:
                    definition = slot.get("crew_definition")
                    if not isinstance(definition, dict):
                        continue
                    definition_id = _int_or_none(definition.get("id"))
                    if definition_id is None:
                        continue
                    indexed.setdefault("crew_definition", {}).setdefault(
                        definition_id, definition)

    # Explicitly requested crew ids have no closure entry; ask the catalog for
    # the same typed crew-view expansion the closure path uses.
    for crew_id in sorted(crew_ids):
        if crew_id in (indexed.get("crew_template") or {}):
            continue
        needs = catalog.crew_template_needs(crew_id)
        if isinstance(needs, dict):
            indexed.setdefault("crew_template", {})[crew_id] = needs
    for template_id in sorted(soldier_ids):
        if template_id in (indexed.get("soldier_template") or {}):
            continue
        if template_id in (indexed.get("crew_definition") or {}):
            continue
        # The template rules are applied by add_template_graph through
        # catalog.soldier_template_needs; no closure owner path exists.

    crew_index = _crew_row_index(crew_rows)
    profiles = _profile_rows(profile_projection)
    appearances = _appearance_rows(appearance_projection)
    equipment = _equipment_rows(equipment_projection)

    graph = _Graph(source_graph)
    graph.add_node(
        "personnel:cmbs:source_root_closure:context",
        "personnel_root_context",
        "Declared root closure for the personnel source graph",
        "SOURCE_REFERENCE_ONLY",
        {
            "roots": requested_roots,
            "closure_roots": closure_roots,
            "requested_roots_not_in_closure": sorted(
                set(requested_roots) - set(closure_roots)),
            "need_scope": need_scope,
            "identity_domains": dict(IDENTITY_DOMAINS),
            "scope": ("The requested roots are the only entry points; every "
                      "squad, team, crew template and SoldierTemplate below is "
                      "reachable from a typed need one of them reaches."),
            "runtime_ready": False,
        })

    squad_reports: Dict[int, Dict[str, Any]] = {}
    for squad_id in squad_ids:
        squad_reports[squad_id] = add_squad_graph(
            graph, catalog, squad_id, indexed["squad"].get(squad_id))

    team_reports: Dict[int, Dict[str, Any]] = {}
    for team_id in team_ids:
        team_reports[team_id] = add_team_graph(
            graph, catalog, team_id, indexed["team"].get(team_id))

    crew_reports: Dict[int, Dict[str, Any]] = {}
    crew_derived: Dict[int, List[Dict[str, Any]]] = {}
    for crew_id in sorted(crew_ids):
        report, derived = add_crew_graph(
            graph, crew_id, indexed["crew_template"].get(crew_id), crew_index,
            private_slot_bindings=private["slot_bindings"].get(crew_id))
        crew_reports[crew_id] = report
        graph.crew_reports[crew_id] = report
        crew_derived[crew_id] = derived
        soldier_ids |= {int(slot["soldier_template_id"]) for slot in derived
                        if slot.get("soldier_template_id") is not None}

    for row in pool_crew_applied:
        if row["pool_slot"] is None:
            # A vehicle-only row joins through the crew entry's vehicle_ids,
            # which add_crew_graph already turned into a vehicle edge.
            continue
        graph.add_edge(f"unit:cmbs:3:{row['pool_slot']}",
                       _id("crew_template", row["crew_template_id"]),
                       "offers_source_crew_template", count=1,
                       crew_owners=(row["crew_template_id"],),
                       source_ref=row["source_ref"],
                       via="explicit_pool_crew_source_row",
                       owner_formation_id=row["owner_formation_id"],
                       vehicle_id=row["vehicle_id"],
                       scope=("explicit pool extractor row; type-tag 3 slot "
                              "words are not interpreted as a crew index"))

    # Squad membership of each reached team (from the captured squad records),
    # keeping the squad's own team-slot index for the ownership edge.
    squads_of_team: Dict[int, List[Dict[str, Any]]] = {}
    for squad_id, report in squad_reports.items():
        for team_ref in report.get("team_refs") or []:
            team_id = _int_or_none(team_ref.get("team_id"))
            if team_id is None:
                continue
            squads_of_team.setdefault(int(team_id), []).append(
                {"squad_id": int(squad_id),
                 "squad_team_slot_index": _int_or_none(team_ref.get("slot_index"))})
    # Template ownership by reached teams (from the captured team records).
    teams_of_template: Dict[int, List[Dict[str, Any]]] = {}
    for team_id, report in team_reports.items():
        for slot in report.get("template_slots") or []:
            template_id = _int_or_none(slot.get("soldier_template_id"))
            if template_id is None:
                continue
            teams_of_template.setdefault(template_id, []).append(
                {"team_id": int(team_id), **slot})
    # Crew slots that name each template.
    crews_of_template: Dict[int, List[Dict[str, Any]]] = {}
    for crew_id, derived in crew_derived.items():
        for slot in derived:
            template_id = _int_or_none(slot.get("soldier_template_id"))
            if template_id is None:
                continue
            crews_of_template.setdefault(template_id, []).append(
                {"crew_template_id": int(crew_id), **slot})

    # Build every reached template and attach its ownership chain so that a
    # per-template delta is self-contained for the merge.
    for template_id in sorted(soldier_ids):
        crew_slots = crews_of_template.get(template_id) or []
        hint = crew_slots[0] if crew_slots else None
        profile_hint = None
        if crew_slots:
            indexes = {slot.get("source_profile_index") for slot in crew_slots
                       if slot.get("source_profile_index") is not None}
            if len(indexes) == 1:
                profile_hint = indexes.pop()
        crew_hint = dict(hint) if hint else None
        if crew_hint is not None:
            crew_hint["source_profile_index"] = profile_hint
        owner_entry = indexed.get("soldier_template", {}).get(template_id)
        if owner_entry is None and crew_slots:
            owner_entry = indexed.get("crew_template", {}).get(
                crew_slots[0].get("crew_template_id"))
        report = add_template_graph(
            graph, catalog, template_id, owner_entry,
            contexts, profiles, appearances, equipment, crew_hint=crew_hint,
            needs_override=indexed.get("crew_definition", {}).get(template_id),
            ammo_request_fallback=ammo_packet_index.get(template_id),
            private=private, appearance_private=appearance_private,
            target_inputs=target_inputs,
            private_team_bindings=private["team_template_bindings"].get(template_id),
            primary_index=primary_index,
            typed_d38_index=typed_index,
            grenade_scope=grenade_scope,
            native_reuse_scope=native_reuse_scope)

        # Ownership chain: team -> template (already emitted by add_team_graph),
        # squad -> team, unit expands, and crew -> template edges.
        for slot in teams_of_template.get(template_id, []):
            team_id = int(slot["team_id"])
            team_node = _id("team", team_id)
            _remember_node(graph, template_id, team_node)
            graph.add_update(
                f"unit:cmbs:6:{team_id}",
                {"personnel_dependency_slice": {
                    "source_record_ref": graph.nodes[team_node]["data"].get(
                        "source_ref"),
                    "personnel_slice_node_id": team_node,
                    "personnel_slice_report": (
                        "reports/personnel_dependency_slice.json"),
                }}, owners=(template_id,))
            graph.add_edge(f"unit:cmbs:6:{team_id}", team_node,
                           "expands_source_record",
                           owners=(template_id,),
                           details_scope="source team record")
            graph.add_edge(team_node, _id("soldier_template", template_id),
                           "constructs_soldier_template",
                           slot_index=_int_or_none(slot.get("slot_index")),
                           count=1, owners=(template_id,),
                           native_member_ordinal=slot.get("slot_index"),
                           member_second_dword_raw=slot.get("second_dword_raw"),
                           member_second_dword_semantics=(
                               "UNKNOWN; constructor parameter, not a member count"))
            for squad_parent in squads_of_team.get(team_id, []):
                squad_id = int(squad_parent["squad_id"])
                squad_node = _id("squad", squad_id)
                _remember_node(graph, template_id, squad_node)
                graph.add_update(
                    f"unit:cmbs:5:{squad_id}",
                    {"personnel_dependency_slice": {
                        "source_record_ref": graph.nodes[squad_node]["data"].get(
                            "source_ref"),
                        "personnel_slice_node_id": squad_node,
                        "personnel_slice_report": (
                            "reports/personnel_dependency_slice.json"),
                    }}, owners=(template_id,))
                graph.add_edge(f"unit:cmbs:5:{squad_id}", squad_node,
                               "expands_source_record",
                               owners=(template_id,),
                               details_scope="source squad record")
                graph.add_edge(squad_node, team_node, "contains_team",
                               slot_index=squad_parent.get("squad_team_slot_index"),
                               count=1, owners=(template_id,),
                               source_leaf_type_tag=5)
        for slot in crew_slots:
            crew_node = _id("crew_template", slot["crew_template_id"])
            _remember_node(graph, template_id, crew_node)
            # The crew->template edge is emitted once by add_crew_graph and is
            # already registered under this template's edges.
        report["crew_owners"] = [dict(slot) for slot in crew_slots]
        report["summary"] = _summary(
            report, len(graph.template_node_ids.get(template_id, [])),
            len(graph.template_edges.get(template_id, [])),
            template_id=template_id)
        graph.template_reports[template_id] = report

    # A crew template's unresolved list carries copies of its crew-definition
    # slots' own gaps (the catalog copies them so the parent summarises what its
    # slots need).  When the definition's own template report closed one of those
    # gaps from this run's private D40 row, the copy is closed from that same
    # verified binding record -- the parent never re-runs the resolver, so one
    # decision serves both reports.  An item that this run did not close, or that
    # cannot be attributed to exactly one binding, stays exactly as it was.
    for crew_id, crew_report in crew_reports.items():
        retained_items: List[Dict[str, Any]] = []
        for item in crew_report.get("unresolved") or []:
            binding = _verified_ammo_binding_for_item(item,
                                                      graph.template_reports)
            if binding is None:
                retained_items.append(item)
                continue
            crew_report.setdefault("ammo_packet_bindings", []).append({
                **binding,
                "closed_parent_copy": True,
                "parent_crew_template_id": crew_id,
            })
        crew_report["unresolved"] = retained_items
        previous = crew_report.get("summary")
        previous = previous if isinstance(previous, dict) else {}
        # Re-derive the summary through the same helper the crew builder used, so
        # every field keeps its own definition; only the inputs that changed
        # (the gap list) are recomputed.
        crew_report["summary"] = _summary(
            crew_report,
            _int_or_none(previous.get("node_count")) or 0,
            _int_or_none(previous.get("edge_count")) or 0,
            crew_template_id=crew_id,
            slot_count=previous.get("slot_count"))

    # Keep the reached pool-candidate paths (squad/team option pools) in the
    # personnel graph; they are the real source reasons those squads/teams are
    # reachable.  Existing dependency-graph edges are not duplicated.
    for slot, entry in sorted(indexed.get("pool", {}).items()):
        if not isinstance(slot, int) or isinstance(slot, bool):
            continue
        for leaf in entry.get("source_candidate_non_vehicle") or []:
            type_tag = _int_or_none(leaf.get("type_tag"))
            target_id = _int_or_none(leaf.get("target_id"))
            if type_tag not in (5, 6) or target_id is None:
                continue
            graph.add_edge(f"unit:cmbs:3:{slot}",
                           f"unit:cmbs:{type_tag}:{target_id}",
                           "offers_source_unit_candidate",
                           count=1, skip_if_present_in=True,
                           source_type_tag=type_tag,
                           source_target_id=target_id,
                           pool_slot=slot,
                           scope="captured pool candidate; source option only")

    # Close dangling edge endpoints with nodes built from the closure's own
    # records (no invented identity): the sub-graph builders emit edges FROM
    # unit/formation pseudo-source ids that only an upstream formation-merge
    # pass would have created.  When no upstream pass supplied those nodes, the
    # edges would dangle; the closure's typed needs carry the same leaves
    # (source_ref / source_targets with root/owner formation, slot and via), so
    # the node is recorded from that evidence instead of the edge pointing at
    # nothing.  A node id a real pass did create is never touched.
    for edge in list(graph.edges):
        for endpoint in (edge["source"], edge["target"]):
            if endpoint in graph.nodes:
                continue
            node = _dangling_endpoint_node(endpoint, indexed, catalog.graph_nodes)
            if node is not None:
                graph.add_node(endpoint, node["type"], node["name"],
                               node["status"], node["data"])

    unresolved: List[Dict[str, Any]] = []
    host_gaps: List[Dict[str, Any]] = []
    for report in ([*squad_reports.values(), *team_reports.values(),
                    *crew_reports.values(), *graph.template_reports.values()]):
        unresolved.extend(report.get("unresolved") or [])
        host_gaps.extend(report.get("host_gaps") or [])
    unresolved = _dedupe(unresolved)
    host_gaps = _dedupe(host_gaps)

    report = {
        "schema": SCHEMA,
        "status": "SOURCE_GRAPH",
        "roots": requested_roots,
        "closure_roots": closure_roots,
        "need_scope": need_scope,
        "target_inputs": dict(target_inputs),
        "private_rows": {
            "provided": private["provided"],
            "schema": private["schema"],
            "d40_row_count": len(private["d40"]),
            "d38_row_count": len(private["d38"]["rows"]),
            "d38_consumer_pair_count": len(private["d38"]["pairs"]),
            "d38_payload_divergences": list(private["d38"]["divergences"]),
            "crew_definition_row_count": len(private["crew"]),
            "profile_row_count": len(private["profile"]),
            "crew_slot_binding_count": sum(
                len(value) for value in private["slot_bindings"].values()),
            "team_template_binding_count": sum(
                len(value) for value in private["team_template_bindings"].values()),
            "producer_summary": private["summary"],
        },
        "appearance_private_rows": {
            "provided": appearance_private["provided"],
            "schema": appearance_private["schema"],
            "identity_count": len(appearance_private["by_result"]),
            "producer_summary": appearance_private["summary"],
        },
        "pool_crew_source": {
            "provided": isinstance(pool_crew_source, dict),
            "schema": ((pool_crew_source or {}).get("schema")
                       if isinstance(pool_crew_source, dict) else None),
            "applied_row_count": len(pool_crew_applied),
            "excluded_owner_keys": sorted(set(pool_crew_excluded)),
            "rule": ("only explicit extractor rows apply, and only when their "
                     "pool slot or vehicle is in the requested root scope; "
                     "type-tag 3 slot words are never interpreted as a crew "
                     "index"),
        },
        "identity_domains": dict(IDENTITY_DOMAINS),
        "primary_requests": {
            "provided": isinstance(primary_requests, dict),
            "schema": ((primary_requests or {}).get("schema")
                       if isinstance(primary_requests, dict) else None),
            "request_count": len(primary_index),
            "required_source_primary_rows": (
                (primary_requests or {}).get("required_source_primary_rows")
                if isinstance(primary_requests, dict) else []),
            "producer_handoff": (
                (primary_requests or {}).get("producer_handoff")
                if isinstance(primary_requests, dict) else None),
            "rule": ("only requests whose template is reached by the requested "
                     "roots are attached; the document's other owners are not "
                     "pulled into this graph"),
        },
        "squad_ids": squad_ids,
        "team_ids": team_ids,
        "tag9_ids": tag9_support["ids"],
        "tag9_records": tag9_support["records"],
        "soldier_template_ids": sorted(soldier_ids),
        "crew_template_ids": sorted(crew_ids),
        "crew_definition_template_ids": sorted(
            template_id for template_id in graph.template_reports
            if template_id in indexed.get("crew_definition", {})),
        "squad_reports": {str(key): value for key, value in squad_reports.items()},
        "team_reports": {str(key): value for key, value in team_reports.items()},
        "crew_templates": {str(key): value for key, value in crew_reports.items()},
        "templates": {str(template_id): graph.template_reports[template_id].get("summary")
                      for template_id in sorted(graph.template_reports)},
        "unresolved_dependencies": [*unresolved, *tag9_support["unresolved"]],
        "host_gaps": [*host_gaps, *tag9_support["host_gaps"]],
        "runtime_ready": False,
        "summary": {
            "root_count": len(requested_roots),
            "closure_root_count": len(closure_roots),
            "needs_in_scope": need_scope["needs_in_scope"],
            "needs_out_of_scope": need_scope["needs_out_of_scope"],
            "squad_count": len(squad_ids),
            "team_count": len(team_ids),
            "tag9_support_count": len(tag9_support["ids"]),
            "soldier_template_count": len(soldier_ids),
            "crew_template_count": len(crew_ids),
            "crew_definition_template_count": sum(
                1 for template_id in graph.template_reports
                if template_id in indexed.get("crew_definition", {})),
            "crew_template_captured_count": sum(
                1 for value in crew_reports.values()
                if any(slot.get("soldier_template_id") is not None
                       for slot in value.get("slots") or [])),
            "private_d40_row_count": len(private["d40"]),
            "private_crew_definition_row_count": len(private["crew"]),
            "private_profile_row_count": len(private["profile"]),
            "private_appearance_row_count": len(appearance_private["by_result"]),
            "pool_crew_source_row_count": len(pool_crew_applied),
            "primary_weapon_request_count": sum(
                len(report.get("primary_weapon_requests") or [])
                for report in graph.template_reports.values()),
            "supplementary_selector_request_count": sum(
                len(report.get("supplementary_selector_requests") or [])
                for report in graph.template_reports.values()),
            "source_primary_row_count": sum(
                1 for node in graph.nodes.values()
                if node.get("type") == "source_primary_row"),
            "resolved_primary_weapon_request_count": sum(
                1 for report in graph.template_reports.values()
                for request in report.get("primary_weapon_requests") or []
                if request.get("resolved_source_primary_rows")),
            "d38_grenade_request_count": sum(
                len(report.get("grenade_requests") or [])
                for report in graph.template_reports.values()),
            "d38_grenade_mapped_request_count": sum(
                1 for report in graph.template_reports.values()
                for request in report.get("grenade_requests") or []
                if request.get("binding_status") == "mapped"),
            "d38_attachment_request_count": sum(
                len(report.get("attachment_requests") or [])
                for report in graph.template_reports.values()),
            "d38_attachment_mapped_request_count": sum(
                1 for report in graph.template_reports.values()
                for request in report.get("attachment_requests") or []
                if request.get("binding_status") == "mapped"),
            "d38_support_request_count": sum(
                len(report.get("support_requests") or [])
                for report in graph.template_reports.values()),
            "node_count": len(graph.nodes),
            "edge_count": len(graph.edges),
            "node_update_count": len(graph.node_updates),
            "unresolved_count": len(unresolved),
            "host_gap_count": len(host_gaps),
            "runtime_ready": False,
        },
    }
    return {
        "schema": SCHEMA,
        "nodes": [graph.nodes[node_id] for node_id in graph.node_order],
        "node_updates": graph.node_updates,
        "edges": graph.edges,
        "report": report,
        "summary": report["summary"],
        "template_nodes": graph.template_node_ids,
        "template_edges": graph.template_edges,
        "template_reports": graph.template_reports,
        "crew_nodes": graph.crew_node_ids,
        "crew_edges": graph.crew_edges,
        "crew_reports": graph.crew_reports,
    }


def _remember_node(graph: _Graph, template_id: int, node_id: str) -> None:
    bucket = graph.template_node_ids.setdefault(template_id, [])
    if node_id not in bucket:
        bucket.append(node_id)


def delta_for_template(graph: Dict[str, Any], template_id: int) -> Dict[str, Any]:
    """Slice the built graph into the mergeable delta of one template."""
    nodes_by_id = {node["id"]: node for node in graph["nodes"]}
    node_ids = list(graph.get("template_nodes", {}).get(template_id, []))
    nodes = [nodes_by_id[node_id] for node_id in node_ids if node_id in nodes_by_id]
    node_id_set = set(node_ids)
    node_updates = [
        update for update in graph.get("node_updates") or []
        if update.get("id") in node_id_set]
    edges = list(graph.get("template_edges", {}).get(template_id, []))
    report = graph.get("template_reports", {}).get(template_id) or {}
    summary = report.get("summary") or _summary(report, len(nodes), len(edges),
                                                template_id=template_id)
    return {
        "schema": TEMPLATE_DELTA_SCHEMA,
        "template_id": template_id,
        "source_template_id": template_id,
        "nodes": nodes,
        "node_updates": node_updates,
        "edges": edges,
        "report": report,
        "summary": summary,
    }


def delta_for_crew(graph: Dict[str, Any], crew_template_id: int) -> Dict[str, Any]:
    """Slice the built graph into the mergeable delta of one crew template."""
    nodes_by_id = {node["id"]: node for node in graph["nodes"]}
    node_ids = list(graph.get("crew_nodes", {}).get(crew_template_id, []))
    nodes = [nodes_by_id[node_id] for node_id in node_ids if node_id in nodes_by_id]
    # The crew delta carries the template records its captured slots name.
    for edge in graph.get("crew_edges", {}).get(crew_template_id, []):
        target = edge.get("target")
        if target in nodes_by_id and target not in node_ids:
            nodes.append(nodes_by_id[target])
            node_ids.append(target)
    node_id_set = set(node_ids)
    node_updates = [
        update for update in graph.get("node_updates") or []
        if update.get("id") in node_id_set]
    edges = list(graph.get("crew_edges", {}).get(crew_template_id, []))
    report = graph.get("crew_reports", {}).get(crew_template_id) or {}
    summary = report.get("summary") or _summary(
        report, len(nodes), len(edges), crew_template_id=crew_template_id)
    return {
        "schema": CREW_DELTA_SCHEMA,
        "template_id": None,
        "source_crew_template_id": crew_template_id,
        "nodes": nodes,
        "node_updates": node_updates,
        "edges": edges,
        "report": report,
        "summary": summary,
    }


# ---------------------------------------------------------------------------
# CLI and closure convenience
# ---------------------------------------------------------------------------

def build_closure_for_roots(db_dir: Path, roots: Sequence[int],
                            *, title: str = "cmbs",
                            crew_view_source: Optional[Path] = None,
                            cache_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Compute the root closure from the normalized db records (read-only).

    ``crew_view_source`` is the crew-view capture the catalog must read (the same
    document a caller gives the graph catalog); ``None`` keeps the catalog's own
    default resolution unchanged.
    """
    from pack_runtime_context import DerivedCacheContext
    from title_adapters import require_implemented_adapter

    adapter = require_implemented_adapter(title, purpose="build_closure_for_roots")
    db_dir = Path(db_dir)
    runtime_file = DerivedCacheContext(db_dir, cache_dir=cache_dir).runtime_read_path(
        adapter.title
    )
    if not runtime_file.is_file():
        raise FileNotFoundError(
            f"normalized runtime records are missing: {runtime_file}")
    with runtime_file.open("r", encoding="utf-8") as stream:
        runtime_records = json.load(stream).get("records") or []
    from root_closure import compute_runtime_root_closure
    return compute_runtime_root_closure(
        root_formation_ids=[int(root) for root in roots],
        runtime_records=runtime_records,
        source=adapter.open_source_catalog(
            db_dir, crew_view_source=crew_view_source, cache_dir=cache_dir))


def _load_optional(path: Optional[Path]) -> Optional[Dict[str, Any]]:
    if path is None:
        return None
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(path)
    with path.open("r", encoding="utf-8") as stream:
        return json.load(stream)


def _catalog_for_cli(db_dir: Path, crew_view_source: Optional[Path] = None,
                     cache_dir: Optional[Path] = None,
                     *, title: str = "cmbs") -> Any:
    """The CLI's catalog: the same optional crew-view capture the resolver takes.

    ``None`` keeps the adapter's own default resolution unchanged,
    so a run that does not pass the option behaves exactly as before.
    """
    from title_adapters import require_implemented_adapter

    adapter = require_implemented_adapter(title, purpose="personnel_source_graph")
    return adapter.open_source_catalog(
        Path(db_dir), crew_view_source=crew_view_source, cache_dir=cache_dir)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """CLI: build the typed personnel source graph for explicit roots."""
    import argparse
    from title_adapters import SUPPORTED_TITLES, require_implemented_adapter

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--title", default="cmbs", choices=SUPPORTED_TITLES,
                        help="source game title (default: cmbs)")
    parser.add_argument("--db-dir", type=Path, required=True,
                        help="normalized db directory carrying derived/ and units/")
    parser.add_argument("--roots", default=None,
                        help="comma-separated source formation ids; with --closure "
                             "they narrow that closure to those roots, without it "
                             "they drive the closure computation")
    parser.add_argument("--closure", type=Path, default=None,
                        help="optional existing root-closure JSON; when omitted the "
                             "closure is computed from --db-dir and --roots")
    parser.add_argument("--contexts", type=Path, default=None,
                        help=("optional JSON object template_id -> explicit offline "
                              "context, or the wave63 derive document with "
                              "'contexts'/'unresolved' members"))
    parser.add_argument("--crew-rows", type=Path, default=None,
                        help="optional cmsf2-crew-template-merged-rows-v1 document")
    parser.add_argument("--profile-projection", type=Path, default=None)
    parser.add_argument("--appearance-projection", type=Path, default=None)
    parser.add_argument("--equipment-projection", type=Path, default=None)
    parser.add_argument("--private-rows", type=Path, default=None,
                        help="optional aio.private-personnel-d40-crew-rows.v1 "
                             "document (current allocator artifact)")
    parser.add_argument("--appearance-private-rows", type=Path, default=None,
                        help="optional "
                             "aio.cmx2.personnel-appearance-private-rows.v1 document")
    parser.add_argument("--pool-crew-source", type=Path, default=None,
                        help="optional aio.cmx2.pool-crew-source-rows.v1 document "
                             "from the pool extractor; never inferred from slot words")
    parser.add_argument("--specialist-teams-capture", type=Path, default=None,
                        help="optional aio.cmx2.teams-source-catalog-capture.v1 document; "
                             "its 58 distinct team rows join the crew-template dependency graph")
    parser.add_argument("--source-exe", type=Path, default=None,
                        help="source CMBS executable for reading team/crew-definition rows "
                             "not present in the canonical export")
    parser.add_argument("--source-graph", type=Path, default=None,
                        help="optional serialized dependency graph for node updates")
    parser.add_argument("--primary-requests", type=Path, default=None,
                        help="optional aio.cmx2.primary-weapon-requests.v1 document "
                             "from source_primary_weapon_requests.py; its requests are "
                             "attached only for templates this root closure reaches")
    parser.add_argument("--crew-view-source", type=Path, default=None,
                        help=("optional explicit crew-view source export (the same "
                              "document build_personnel_dependency_slices accepts as "
                              "crew_view_source).  It is passed to this CLI's catalog "
                              "and, when --closure is omitted, to the closure "
                              "computation.  Omitted keeps the catalog's own default "
                              "resolution; it is never discovered from the pack"))
    parser.add_argument("--cache-dir", type=Path, default=None,
                        help="working cache directory holding runtime_<title>_to_cmsf2.json "
                             "and deps_graph_<title>.json")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)

    roots = ([int(part) for part in args.roots.split(",") if part.strip()]
             if args.roots else None)
    if roots is None and args.closure is None:
        parser.error("either --roots or --closure is required")
    require_implemented_adapter(args.title, purpose="personnel_source_graph")
    cache_dir = args.cache_dir.resolve() if args.cache_dir else None
    closure = (_load_optional(args.closure)
               if args.closure is not None
               else build_closure_for_roots(args.db_dir, roots or [],
                                            title=args.title,
                                            crew_view_source=args.crew_view_source,
                                            cache_dir=cache_dir))
    result = build_personnel_source_graph(
        closure=closure,
        catalog=_catalog_for_cli(
            args.db_dir, args.crew_view_source, cache_dir=cache_dir, title=args.title),
        roots=roots,
        contexts=_load_optional(args.contexts) or {},
        crew_rows=_load_optional(args.crew_rows),
        profile_projection=_load_optional(args.profile_projection),
        appearance_projection=_load_optional(args.appearance_projection),
        equipment_projection=_load_optional(args.equipment_projection),
        private_rows=_load_optional(args.private_rows),
        appearance_private_rows=_load_optional(args.appearance_private_rows),
        pool_crew_source=_load_optional(args.pool_crew_source),
        source_graph=_load_optional(args.source_graph),
        primary_requests=_load_optional(args.primary_requests),
        specialist_teams_capture=_load_optional(args.specialist_teams_capture),
        source_exe=args.source_exe)
    payload = {
        "schema": result["schema"],
        "nodes": result["nodes"],
        "node_updates": result["node_updates"],
        "edges": result["edges"],
        "report": result["report"],
        "summary": result["summary"],
        "deltas": {
            "templates": {
                str(template_id): delta_for_template(result, template_id)
                for template_id in sorted(result["template_reports"])},
            "crew_templates": {
                str(crew_id): delta_for_crew(result, crew_id)
                for crew_id in sorted(result["crew_reports"])},
        },
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), **result["summary"]},
                     ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
