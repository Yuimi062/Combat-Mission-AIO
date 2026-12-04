#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Root-driven declared-subset closure for CMBS → CMSF2 packs.

One traversal engine, two inputs:

* the normalized runtime formation records (the exact slots a pack would emit);
* a source dependency catalog (pools, squads/teams/templates, crew views,
  support records, vehicles and their station/asset references) that answers
  what each source leaf needs.  Source discovery is independent of host
  artifacts: a leaf that has no host conversion still joins the typed needed
  sets and gets an explicit unready entry instead of disappearing.

Identity domains stay separate.  A tag-3 pool candidate's ``child_token`` with
child type 2 is a **source formation id** (all captured targets resolve to
normalized records and none lies in the host token domain), so the candidate is
both a typed need and a real subtree the walk expands.  A crew-template index is
the slot's own ``param1``: for a tag-4 leaf that is the documented source crew
index (a personnel_team row index, not a soldier template), and for a tag-3 pool
slot the constructor copies the same ``param1`` into ``node+0x18`` for every
non-type-2 slot and the pool selector preserves a positive value, so the
expanded type-4 leaf still reads it as its crew row.  A pool candidate's
``+0x10/+0x14`` are option-recursion/template-match parameters and never become a
crew index.  A crew template expands through its crew-view slots into
crew-definition rows, which are soldier-template reader rows carrying the
profile / D38 / D40 / Ammo needs.

Host readiness is a separate, optional adapter.  Callers that own host rules
(``pack_builder``) evaluate row/pool admission themselves and hand the engine a
``vehicle_support`` / ``pool_admission`` / ``crew_template_support`` /
``unit_support`` answer per need; callers without host artifacts (the
``deps_resolver`` pre-pack view) omit them and the needs stay typed
``not_evaluated``.  No caller's private internals are read here.

Root selection comes from explicit formation ids or from a PurchaseRoots
artifact; a purchase-roots artifact contributes only its filtered selection
(``selected_root_ids`` for the v2 schema).  A legitimately empty selection is
never widened back to the requested/declared set: bypassing the purchase filter
is an explicit ``--roots`` action.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

ROOT_CLOSURE_SCHEMA = "aio.cmx2.root-closure.v1"
ROOTS_DOCUMENT_SCHEMA = "aio.cmx2.roots.v1"
PURCHASE_ROOTS_V2_SCHEMA = "aio.purchase-roots.v2"
PURCHASE_ROOTS_V1_SCHEMA = "aio.purchase-roots.v1"


def load_roots_document(path: Path) -> Dict[str, Any]:
    """Load a root-selection artifact.

    Returns ``{"roots": [...], "source": <path>, "provenance": <raw doc>}``.
    Accepted documents:

    * ``aio.cmx2.roots.v1`` with ``purchasable_roots`` (or ``roots``);
    * ``aio.cmx2.root-closure.v1`` (a prior closure document);
    * ``aio.purchase-roots.v2`` - the filtered selection ``selected_root_ids``
      is the closure root input.  An empty selection stays empty (the caller
      gets an error and must name roots explicitly with ``--roots`` if it wants
      to bypass the purchase filter);
    * ``aio.purchase-roots.v1`` - ``source_candidate_root_ids`` (or
      ``host_listed_root_ids``) on the same no-fallback rule;
    * a bare JSON array of formation ids.

    ``declared_formation_ids``/``requested_root_ids`` are never substituted for
    a filtered selection: doing so would turn a legitimate empty result into a
    pseudo-positive closure.
    """
    path = Path(path)
    with open(path, "r", encoding="utf-8") as stream:
        raw = json.load(stream)
    provenance = raw
    roots: Optional[List[Any]] = None
    if isinstance(raw, dict):
        schema = raw.get("schema")
        if schema == ROOTS_DOCUMENT_SCHEMA:
            roots = raw.get("purchasable_roots")
            if roots is None and isinstance(raw.get("roots"), list):
                roots = raw["roots"]
        elif schema == ROOT_CLOSURE_SCHEMA:
            roots = raw.get("roots")
        elif schema == PURCHASE_ROOTS_V2_SCHEMA:
            if "selected_root_ids" not in raw:
                raise ValueError(
                    f"{path} is a {PURCHASE_ROOTS_V2_SCHEMA} document without "
                    "selected_root_ids; the requested set is not a substitute")
            roots = raw.get("selected_root_ids")
        elif schema == PURCHASE_ROOTS_V1_SCHEMA:
            roots = raw.get("source_candidate_root_ids")
            if roots is None:
                roots = raw.get("host_listed_root_ids")
        elif schema is not None:
            raise ValueError(
                f"{path} declares schema {schema!r}, not {ROOTS_DOCUMENT_SCHEMA}, "
                f"{PURCHASE_ROOTS_V2_SCHEMA} or a root-closure document; the root list is "
                "never read from an unrecognized document")
    elif isinstance(raw, list):
        roots = raw
    if not isinstance(roots, list):
        raise ValueError(
            f"{path} supplies no root-selection list; a root closure cannot start")
    if not roots:
        raise ValueError(
            f"{path} selects no root formation ids. An empty selection is a legitimate "
            "purchase-filter result and is not widened to the requested/declared set; name "
            "roots explicitly (--roots) to bypass the filter")
    normalized: List[int] = []
    for entry in roots:
        if isinstance(entry, dict):
            entry = entry.get("root", entry.get("formation_id"))
        if isinstance(entry, bool) or not isinstance(entry, int) or entry <= 0:
            raise ValueError(f"{path} root entry is not a positive formation id: {entry!r}")
        normalized.append(entry)
    if len(set(normalized)) != len(normalized):
        raise ValueError(f"{path} lists duplicate roots: {sorted(normalized)}")
    return {"roots": sorted(normalized), "source": str(path), "provenance": provenance}


def _slot_target(slot: Dict[str, Any]) -> int:
    """The source-domain target id of a children17 slot.

    Runtime records name the host token in ``target_host_id`` and keep the
    source identity in ``source_target_id``; fallback to the host id preserves
    the historical shape for records that predate the explicit field.
    """
    target = slot.get("source_target_id", slot.get("target_host_id", 0))
    return int(target)


class _NeedIndex:
    """Typed need accumulator: one entry per (kind, identity)."""

    def __init__(self) -> None:
        self.entries: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self.order: List[Tuple[str, str]] = []

    def add(self, kind: str, identity: Any, *, source_ref: Optional[str],
            root: Optional[int] = None, **fields: Any) -> Dict[str, Any]:
        key = (kind, json.dumps(identity, sort_keys=True, default=str))
        entry = self.entries.get(key)
        if entry is None:
            entry = {
                "kind": kind,
                "id": identity,
                "source_ref": source_ref,
                "root_formation_ids": [],
                "source_targets": [],
                "host_status": "not_evaluated",
                "unresolved": [],
            }
            entry.update(fields)
            self.entries[key] = entry
            self.order.append(key)
        else:
            for field, value in fields.items():
                if entry.get(field) is None and value is not None:
                    entry[field] = value
        if root is not None and root not in entry["root_formation_ids"]:
            entry["root_formation_ids"].append(root)
        return entry

    def add_target(self, kind: str, identity: Any, *, source_ref: Optional[str],
                   root: int, owner_formation_id: Optional[int],
                   slot_index: Optional[int], type_tag: Any, target_id: Any,
                   via: str) -> Dict[str, Any]:
        entry = self.add(kind, identity, source_ref=source_ref, root=root)
        target = {
            "root_formation_id": root,
            "owner_formation_id": owner_formation_id,
            "slot_index": slot_index,
            "type_tag": type_tag,
            "target_id": target_id,
            "via": via,
        }
        if target not in entry["source_targets"]:
            entry["source_targets"].append(target)
        return entry

    def add_unresolved(self, entry: Dict[str, Any], code: str, reason: str,
                       **extra: Any) -> None:
        item = {"code": code, "reason": reason}
        item.update(extra)
        if item not in entry["unresolved"]:
            entry["unresolved"].append(item)

    def values(self) -> List[Dict[str, Any]]:
        return [self.entries[key] for key in self.order]


# Integer identity fields an Ammo packet gap may carry.  A consumer judges the
# item by this tuple (definition/template row, D38 or D40 window, request slot,
# packet id, pair count) instead of by its reason text, so the projection has to
# keep them.  Only this code is extended; every other unresolved item keeps the
# projection it had before.
AMMO_GAP_IDENTITY_FIELDS = (
    "type_tag", "source_id", "packet_id", "request_slot", "base_count",
    "weapon_definition_38_id", "weapon_definition_40_id", "crew_definition_id",
)


def _forwarded_unresolved_identity(unresolved: Dict[str, Any],
                                   *, legacy_pair: bool = True) -> Dict[str, Any]:
    """The source item's own structured identity, never derived from its text.

    ``legacy_pair`` keeps each call site's previous projection for every other
    code: the source-need path forwarded ``type_tag``/``source_id`` and the
    template path forwarded nothing.  Only the Ammo packet gap is extended, so an
    item this change does not target keeps exactly the fields it had.
    """
    if str(unresolved.get("code")) == "WEAPON_DEFINITION_38_WINDOW_PROVIDER_CONFLICT":
        # A captured/canonical disagreement keeps both refs and the differing
        # dword offsets so a consumer can judge it structurally; the window bytes
        # are never copied onto the need.
        forwarded: Dict[str, Any] = {
            "differing_dword_offsets": list(
                unresolved.get("differing_dword_offsets") or [])}
        reference = unresolved.get("canonical_source_ref")
        if isinstance(reference, str):
            forwarded["canonical_source_ref"] = reference
        record_index = unresolved.get("record_index")
        if isinstance(record_index, int) and not isinstance(record_index, bool):
            forwarded["weapon_definition_38_id"] = record_index
        return forwarded
    if str(unresolved.get("code")) == "AMMO_PACKET_HOST_MAPPING_UNRESOLVED":
        fields: Tuple[str, ...] = AMMO_GAP_IDENTITY_FIELDS
    elif legacy_pair:
        fields = ("type_tag", "source_id")
    else:
        return {}
    return {key: unresolved[key] for key in fields
            if isinstance(unresolved.get(key), int)
            and not isinstance(unresolved.get(key), bool)}


def compute_runtime_root_closure(
    *,
    root_formation_ids: List[int],
    runtime_records: List[Dict[str, Any]],
    source: Optional[Any] = None,
    host: Optional[Any] = None,
) -> Dict[str, Any]:
    """Expand explicit roots over the normalized runtime formation records.

    Source discovery (when ``source`` supplies the methods) is exhaustive for
    every slot the records carry: sub-formations recurse, option pools expand
    to their captured candidate leaves (a type-2 candidate is a source formation
    id and recurses as a subtree; a type-4 candidate is a vehicle need), a tag-4
    leaf pulls its source crew template and that template's crew-definition rows
    (profile / D38 / D40 / Ammo packet needs), and squad/team/support leaves pull
    the captured personnel, profile, weapon and Ammo packet records.  A leaf
    whose host conversion is unknown still lands in the typed need sets; the host
    adapter only decides whether the pack may emit it.

    ``source`` methods (optional): ``pool_leaves(slot)``,
    ``formation_needs(formation_id)``, ``vehicle_needs(source_vehicle_id)``,
    ``unit_needs(type_tag, target_id)``, ``crew_template_needs(crew_template_id)``.
    ``host`` methods (optional): ``vehicle_support(id)``, ``pool_admission(slot)``,
    ``crew_template_support(id)``, ``unit_support(type_tag, id)``; each returns
    ``None`` when that caller does not evaluate the need, otherwise a dict with
    ``emittable``/``admissible`` plus ``blocker``.

    Multi-root attribution: every root's reachability is computed separately.
    A formation or edge reachable from several roots keeps every root in its
    ``root_formation_ids``; nothing is attributed to the first root only.
    Cycles are reported per root with the witnessing path.
    """
    records_by_id = {int(record["source_id"]): record for record in runtime_records}
    source_id_by_token = {int(record["token"]): int(record["source_id"])
                          for record in runtime_records}
    roots = sorted({int(root) for root in root_formation_ids})
    if not roots:
        raise ValueError("root-driven closure needs at least one root formation id")

    blockers: List[Dict[str, Any]] = []
    formation_edges: List[Dict[str, Any]] = []
    edge_by_key: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
    formation_ids: Set[int] = set()
    pool_slots: Set[int] = set()
    needs = _NeedIndex()
    reachable_by_root: Dict[str, Dict[str, Set[int]]] = {
        str(root): {"formation_ids": set(), "vehicle_ids": set(), "pool_slots": set()}
        for root in roots}

    def add_blocker(root: int, owner: Optional[int], slot_index: Any, type_tag: Any,
                    target_id: Any, code: str, reason: str, **extra: Any) -> None:
        item = {
            "code": code,
            "root_formation_id": root,
            "owner_formation_id": owner,
            "slot_index": slot_index,
            "type_tag": type_tag,
            "target_id": target_id,
            "reason": reason,
        }
        item.update(extra)
        if item not in blockers:
            blockers.append(item)

    def add_edge(root: int, formation_id: int, child: Dict[str, Any]) -> Dict[str, Any]:
        type_tag = int(child["type_tag"])
        target_id = _slot_target(child)
        slot_index = child.get("slot_index")
        key = (formation_id, slot_index, type_tag, target_id, int(child.get("count", 0)))
        edge = edge_by_key.get(key)
        if edge is None:
            edge = {
                "edge_index": len(formation_edges),
                "from_formation_id": formation_id,
                "slot_index": slot_index,
                "count": int(child.get("count", 0)),
                "type_tag": type_tag,
                "target": target_id,
                "root_formation_ids": [],
            }
            edge_by_key[key] = edge
            formation_edges.append(edge)
        if root not in edge["root_formation_ids"]:
            edge["root_formation_ids"].append(root)
            edge["root_formation_ids"].sort()
        return edge

    def merge_source_needs(entry: Dict[str, Any], root: int,
                           owner: Optional[int], slot_index: Optional[int],
                           type_tag: Any, target_id: Any, via: str) -> None:
        """Register every typed dependency the source catalog reports."""
        if entry is None:
            return
        kind = entry.get("kind")
        identity = entry.get("id")
        if kind in ("vehicle",):
            need = needs.add_target(kind, identity, source_ref=entry.get("source_ref"),
                                    root=root, owner_formation_id=owner,
                                    slot_index=slot_index, type_tag=type_tag,
                                    target_id=target_id, via=via)
            for field in ("model_token", "asset_tokens", "station_descriptors",
                          "station_descriptor_ids", "display_name",
                          "source_graph_status", "graph_station_descriptor_ids"):
                if field in entry and need.get(field) is None:
                    need[field] = entry[field]
            for asset_token in entry.get("asset_tokens") or []:
                needs.add_target("asset_model", asset_token,
                                 source_ref=f"{entry.get('source_ref')} model asset",
                                 root=root, owner_formation_id=owner,
                                 slot_index=slot_index, type_tag=type_tag,
                                 target_id=target_id, via="vehicle_asset")
            for descriptor in entry.get("station_descriptors") or []:
                descriptor_id = descriptor.get("descriptor_id")
                if descriptor_id is None:
                    continue
                descriptor_entry = needs.add_target(
                    "station_descriptor", int(descriptor_id),
                    source_ref=(f"{entry.get('source_ref')} station "
                                f"{descriptor.get('station_index')}"),
                    root=root, owner_formation_id=owner, slot_index=slot_index,
                    type_tag=type_tag, target_id=target_id,
                    via="vehicle_station")
                for field in ("category", "category_local_payload_index"):
                    if descriptor.get(field) is not None:
                        descriptor_entry.setdefault(field, descriptor[field])
            for unresolved in entry.get("unresolved") or []:
                needs.add_unresolved(need, unresolved["code"], unresolved["reason"],
                                     **(unresolved.get("extra") or {}))
            return

        if kind in ("squad", "team", "soldier_template", "support", "crew_template",
                    "crew_definition") or (kind or "").startswith("type_tag_"):
            need = needs.add_target(kind, identity, source_ref=entry.get("source_ref"),
                                    root=root, owner_formation_id=owner,
                                    slot_index=slot_index, type_tag=type_tag,
                                    target_id=target_id, via=via)
            for field in ("source_graph_status", "host_conversion_status",
                          "runtime_ready", "payload_id", "consumer_view_address",
                          "consumers", "source_runtime_weapon_pairs",
                          "runtime_weapon_initialization", "identity_domain",
                          "parse_status", "source_crew_template_index",
                          "crew_definition_row", "crew_definition_slice_index",
                          "seat_value", "slot_index", "role_index",
                          "native_role_table_index", "type_tag",
                          "d40_window_source", "d40_window_evidence"):
                if field in entry and need.get(field) is None:
                    need[field] = entry[field]
            for unresolved in entry.get("unresolved") or []:
                # Forward the source item's explicit identity. A tag 9 and a tag
                # 10 record can share an id, so a consumer must judge the pair,
                # never the reason text. Fields absent from the source item are
                # simply not forwarded.
                needs.add_unresolved(need, unresolved["code"], unresolved["reason"],
                                     **_forwarded_unresolved_identity(unresolved))
            if kind == "squad":
                for team in entry.get("teams") or []:
                    merge_source_needs(team, root, owner, slot_index, type_tag,
                                       target_id, "squad_team")
            elif kind == "team":
                for template in entry.get("soldier_templates") or []:
                    merge_source_needs(template, root, owner, slot_index, type_tag,
                                       target_id, "team_template")
            elif kind == "soldier_template":
                _merge_template_needs(entry, need, root, owner, slot_index, type_tag,
                                      target_id)
            elif kind == "crew_template":
                if entry.get("slots") is not None and need.get("slots") is None:
                    need["slots"] = entry["slots"]
                for slot in entry.get("slots") or []:
                    definition = slot.get("crew_definition")
                    if definition is not None:
                        merge_source_needs(definition, root, owner, slot_index,
                                           type_tag, target_id, "crew_slot")
            elif kind == "crew_definition":
                _merge_template_needs(entry, need, root, owner, slot_index, type_tag,
                                      target_id)
            return

        if kind == "formation":
            need = needs.add_target("formation_source", identity,
                                    source_ref=entry.get("source_ref"), root=root,
                                    owner_formation_id=owner, slot_index=slot_index,
                                    type_tag=type_tag, target_id=target_id, via=via)
            for field in ("source_graph_status",):
                if entry.get(field) is not None and need.get(field) is None:
                    need[field] = entry[field]
            for text in entry.get("dictionary_texts") or []:
                text_entry = needs.add_target(
                    "dictionary_text", text.get("id"), source_ref=text.get("source_ref"),
                    root=root, owner_formation_id=owner, slot_index=slot_index,
                    type_tag=type_tag, target_id=target_id, via="formation_text")
                for field in ("text", "reference", "status"):
                    if text.get(field) is not None:
                        text_entry.setdefault(field, text[field])
            return

    def _merge_template_needs(template: Dict[str, Any], template_need: Dict[str, Any],
                              root: int, owner: Optional[int], slot_index: Optional[int],
                              type_tag: Any, target_id: Any) -> None:
        for field in ("profile_definition_index", "weapon_definition_38_id",
                      "weapon_definition_40_id", "appearance_context_status",
                      "d40_window_source", "d40_window_evidence",
                      "d38_window_source", "d38_window_evidence"):
            if template.get(field) is not None and template_need.get(field) is None:
                template_need[field] = template[field]
        for field, kind, via in (
                ("profile_definition_index", "profile_definition", "template_profile"),
                ("weapon_definition_38_id", "weapon_definition_38", "template_weapon38"),
                ("weapon_definition_40_id", "weapon_definition_40", "template_weapon40")):
            value = template.get(field)
            if value is None:
                continue
            needs.add_target(kind, value, source_ref=template.get("source_ref"),
                             root=root, owner_formation_id=owner,
                             slot_index=slot_index, type_tag=type_tag,
                             target_id=target_id, via=via)
        for request in template.get("ammo_requests") or []:
            request_identity = {
                "template_id": request.get("template_id"),
                "weapon_definition_40_id": request.get("weapon_definition_40_id"),
                "weapon_definition_38_id": request.get("weapon_definition_38_id"),
                "request_slot": request.get("request_slot"),
                "packet_id": request.get("packet_id"),
                "base_count": request.get("base_count"),
                "packet_identity_domain": request.get("packet_identity_domain"),
            }
            request_need = needs.add_target(
                "ammo_packet", request_identity, source_ref=request.get("source_ref"),
                root=root, owner_formation_id=owner, slot_index=slot_index,
                type_tag=type_tag, target_id=target_id, via="template_ammo")
            for field in ("host_packet_id_mapping", "source_slice_address",
                          "source_provider", "source_window_ref"):
                if request.get(field) is not None:
                    request_need.setdefault(field, request[field])
        # The template's smallarm row (its D40 +0x18 class) carries its own
        # +0x54 Ammo list; those ids are CMBS.Ammo row indices consumed directly
        # by FUN_005C0DD0, a different identity domain from the packet requests,
        # so they stay a separate typed need kind.  The two floats are factory
        # arguments with no established base-count semantics and are carried as
        # provenance only.
        for reference in template.get("smallarm_ammo_references") or []:
            reference_identity = {
                "source_smallarm_id": reference.get("source_smallarm_id"),
                "slot_index": reference.get("slot_index"),
                "ammo_id": reference.get("ammo_id"),
                "ammo_identity_domain": reference.get("ammo_identity_domain"),
            }
            reference_need = needs.add_target(
                "smallarm_ammo_reference", reference_identity,
                source_ref=reference.get("source_ref"),
                root=root, owner_formation_id=owner, slot_index=slot_index,
                type_tag=type_tag, target_id=target_id, via="smallarm_ammo_list")
            for field in ("quantity_f32", "clamp_compare_value_f32",
                          "count_semantics", "ammo_id_offset_bytes", "consumer"):
                if reference.get(field) is not None:
                    reference_need.setdefault(field, reference[field])
        # The D38 row's own +0x30 Support id and the primary/HeavyWeapon
        # selectors at d38+0x00 / d40+0x34 are typed source needs of the same
        # template.  They are recorded so the weapon chain is visible; no host
        # mapping is claimed for them here.
        for request in template.get("support_requests") or []:
            needs.add_target(
                "support_weapon", request.get("source_support_id"),
                source_ref=request.get("source_ref"), root=root,
                owner_formation_id=owner, slot_index=slot_index, type_tag=type_tag,
                target_id=target_id, via="template_d38_support")
        for selector in template.get("heavy_weapon_selectors") or []:
            selector_identity = {
                "selector_id": selector.get("selector_id"),
                "source_field": selector.get("source_field"),
                "source_weapon_definition_id": selector.get("source_weapon_definition_id"),
                "resolution_status": selector.get("resolution_status"),
            }
            needs.add_target(
                "heavy_weapon_selector", selector_identity,
                source_ref=selector.get("source_ref"), root=root,
                owner_formation_id=owner, slot_index=slot_index, type_tag=type_tag,
                target_id=target_id, via="template_primary_selector")
        for unresolved in template.get("unresolved") or []:
            # Same forwarded identity as the source-need path, so an item that
            # both paths see collapses to one entry instead of gaining a second
            # structure-less copy.
            needs.add_unresolved(template_need, unresolved["code"],
                                 unresolved["reason"],
                                 **_forwarded_unresolved_identity(
                                     unresolved, legacy_pair=False))

    def register_crew_template(root: int, owner: Optional[int],
                               slot_index: Optional[int], type_tag: Any,
                               target_id: Any, crew_template_id: int, via: str,
                               **provenance: Any) -> Dict[str, Any]:
        """Record one source crew-template need and expand its crew view.

        A tag-4 leaf's ``param1`` is the crew index.  A tag-3 pool slot's own
        ``param1`` is the same identity: the source constructor writes the slot
        param1 into ``node+0x18`` for every non-type-2 slot (FUN_00588400
        0x005886EC..0x005886FF), the pool selector preserves a positive value
        (FUN_0072C990 0x0072CF65..0x0072CF86), and the expanded type-4 leaf still
        reads that number as its crew row (FUN_0072E7F0 case 4
        0x0072E8A4..0x0072E8B5 -> FUN_0070B500 0x0070B542 ``IMUL ESI,ESI,0x54``).
        It is a source team-row/crew-view index, never a host row, so the pack
        can only deliver it through the merged crew-template table.
        """
        crew_need = needs.add_target(
            "crew_template", int(crew_template_id), source_ref=None, root=root,
            owner_formation_id=owner, slot_index=slot_index, type_tag=type_tag,
            target_id=target_id, via=via)
        for field, value in provenance.items():
            if value is None:
                continue
            if isinstance(value, list):
                bucket = crew_need.setdefault(field, [])
                for item in value:
                    if item not in bucket:
                        bucket.append(item)
            elif crew_need.get(field) is None:
                crew_need[field] = value
        if source is None:
            return crew_need
        # Expand the crew view into its crew-definition rows: those rows are
        # soldier-template reader rows (0x00C41D18 + index*0x18) whose profile /
        # D38 / D40 fields and Ammo requests are the same typed needs a dismounted
        # team template carries.  A missing crew-view capture stays an explicit
        # unresolved entry instead of an empty crew.
        lookup = getattr(source, "crew_template_needs", None)
        if lookup is None:
            needs.add_unresolved(
                crew_need, "CREW_TEMPLATE_SOURCE_EXPANSION_UNAVAILABLE",
                "the source catalog supplies no crew-view expansion; the crew "
                "template is recorded but its crew definitions are unknown")
            return crew_need
        try:
            crew_entry = lookup(int(crew_template_id))
        except Exception as exc:
            needs.add_unresolved(
                crew_need, "CREW_TEMPLATE_SOURCE_LOOKUP_FAILED",
                f"source crew-template lookup failed: {exc}")
        else:
            merge_source_needs(crew_entry, root, owner, slot_index, type_tag,
                               target_id, "crew_template")
        return crew_need

    def register_vehicle(root: int, owner: Optional[int], slot_index: Optional[int],
                         type_tag: Any, source_vehicle_id: int, via: str,
                         crew_template_id: Optional[int] = None,
                         **provenance: Any) -> None:
        vehicle_need = needs.add_target(
            "vehicle", int(source_vehicle_id), source_ref=None, root=root,
            owner_formation_id=owner, slot_index=slot_index, type_tag=type_tag,
            target_id=source_vehicle_id, via=via)
        for field, value in provenance.items():
            if vehicle_need.get(field) is None:
                vehicle_need[field] = value
        reachable_by_root[str(root)]["vehicle_ids"].add(int(source_vehicle_id))
        if source is not None:
            try:
                source_entry = source.vehicle_needs(int(source_vehicle_id))
            except Exception as exc:  # a source catalog gap must stay visible
                needs.add_unresolved(vehicle_need, "VEHICLE_SOURCE_LOOKUP_FAILED",
                                     f"source vehicle lookup failed: {exc}")
            else:
                merge_source_needs(source_entry, root, owner, slot_index, type_tag,
                                   source_vehicle_id, via)
        if crew_template_id is not None and int(crew_template_id) > 0:
            crew_need = register_crew_template(
                root, owner, slot_index, type_tag, source_vehicle_id,
                int(crew_template_id), "tag4_param1",
                vehicle_ids=[int(source_vehicle_id)])
            vehicle_need.setdefault("crew_template_id", int(crew_template_id))
            vehicle_need.setdefault("crew_template_ids", [])
            if int(crew_template_id) not in vehicle_need["crew_template_ids"]:
                vehicle_need["crew_template_ids"].append(int(crew_template_id))
            vehicle_need["crew_template_status"] = "source_crew_index"
        else:
            vehicle_need.setdefault("crew_template_status", "none_in_slot")
            if via == "pool_candidate":
                vehicle_need["crew_template_status"] = "unresolved_pool_candidate"

    def register_unit(root: int, owner: Optional[int], slot_index: Optional[int],
                      type_tag: int, target_id: int, via: str) -> None:
        if source is None:
            need = needs.add_target("unit", {"type_tag": type_tag, "id": target_id},
                                    source_ref=None, root=root,
                                    owner_formation_id=owner, slot_index=slot_index,
                                    type_tag=type_tag, target_id=target_id, via=via)
            needs.add_unresolved(
                need, "SOURCE_CATALOG_UNAVAILABLE",
                f"no source catalog was supplied; type_tag {type_tag} target {target_id} "
                "remains an unexpanded source need")
            return
        try:
            source_entry = source.unit_needs(int(type_tag), int(target_id))
        except Exception as exc:
            need = needs.add_target("unit", {"type_tag": type_tag, "id": target_id},
                                    source_ref=None, root=root,
                                    owner_formation_id=owner, slot_index=slot_index,
                                    type_tag=type_tag, target_id=target_id, via=via)
            needs.add_unresolved(need, "UNIT_SOURCE_LOOKUP_FAILED",
                                 f"source unit lookup failed: {exc}")
            return
        merge_source_needs(source_entry, root, owner, slot_index, type_tag, target_id,
                           via)

    def visit(root: int, formation_id: int, path: List[int],
              via_pool_slot: Optional[int] = None) -> None:
        if formation_id in reachable_by_root[str(root)]["formation_ids"]:
            return
        record = records_by_id.get(formation_id)
        if record is None:
            add_blocker(root, formation_id, None, None, formation_id,
                        "FORMATION_MISSING",
                        "the formation id does not exist in the normalized runtime records")
            return
        reachable_by_root[str(root)]["formation_ids"].add(formation_id)
        formation_ids.add(formation_id)
        if source is not None:
            try:
                formation_source = source.formation_needs(formation_id)
            except Exception as exc:
                add_blocker(root, formation_id, None, None, formation_id,
                            "FORMATION_SOURCE_LOOKUP_FAILED",
                            f"source formation lookup failed: {exc}")
            else:
                merge_source_needs(formation_source, root, formation_id, None, 2,
                                   formation_id, "formation_text")
        for child in record.get("children17_host_ids", []):
            if int(child.get("count", 0)) <= 0:
                continue
            type_tag = int(child["type_tag"])
            target_id = _slot_target(child)
            slot_index = child.get("slot_index")
            edge = add_edge(root, formation_id, child)
            if via_pool_slot is not None:
                edge.setdefault("via_pool_slots", [])
                if via_pool_slot not in edge["via_pool_slots"]:
                    edge["via_pool_slots"].append(via_pool_slot)
            if type_tag == 2:
                child_source_id = source_id_by_token.get(int(child["target_host_id"]))
                if child_source_id is None:
                    add_blocker(root, formation_id, slot_index, type_tag, target_id,
                                "SUB_FORMATION_UNRESOLVED",
                                f"tag-2 target host token {child['target_host_id']} resolves to "
                                "no normalized formation record")
                elif child_source_id in path:
                    add_blocker(root, formation_id, slot_index, type_tag, target_id,
                                "SUB_FORMATION_CYCLE",
                                "tag-2 cycle witness: " + " -> ".join(
                                    str(node) for node in path + [child_source_id]),
                                cycle_witness=path + [child_source_id])
                else:
                    edge["resolution"] = "formation_row_resolved"
                    visit(root, child_source_id, path + [child_source_id])
            elif type_tag == 3:
                pool_slots.add(int(target_id))
                reachable_by_root[str(root)]["pool_slots"].add(int(target_id))
                pool_need = needs.add_target(
                    "pool", int(target_id), source_ref=None, root=root,
                    owner_formation_id=formation_id, slot_index=slot_index,
                    type_tag=type_tag, target_id=target_id, via="tag3")
                # The pool slot's own param1 is the crew index the expanded leaf
                # reads (see register_crew_template); the candidate +0x10/+0x14
                # stay option-recursion/template-match parameters and never
                # become a crew index.  param1 <= 0 means the constructor left
                # node+0x18 zero, and FUN_0072E7F0 case 4 then skips the crew
                # expansion (0x0072E8A9 JZ), so no crew need is recorded.
                pool_crew_template_id = int(child.get("param1", 0) or 0)
                if pool_crew_template_id > 0:
                    register_crew_template(
                        root, formation_id, slot_index, type_tag, target_id,
                        pool_crew_template_id, "tag3_param1",
                        pool_ids=[int(target_id)])
                    pool_need.setdefault("crew_template_ids", [])
                    if pool_crew_template_id not in pool_need["crew_template_ids"]:
                        pool_need["crew_template_ids"].append(pool_crew_template_id)
                if source is None:
                    edge["resolution"] = "source_pool_catalog_unavailable"
                    needs.add_unresolved(
                        pool_need, "POOL_SOURCE_CATALOG_UNAVAILABLE",
                        "no source pool catalog was supplied; the pool's captured "
                        "candidates are unknown")
                    continue
                try:
                    leaves = source.pool_leaves(int(target_id))
                except Exception as exc:
                    leaves = None
                    needs.add_unresolved(pool_need, "POOL_SOURCE_LOOKUP_FAILED",
                                         f"source pool expansion failed: {exc}")
                if leaves is None:
                    edge["resolution"] = "pool_not_captured"
                    needs.add_unresolved(
                        pool_need, "POOL_NOT_CAPTURED",
                        f"type_tag 3 pool {target_id} is absent from the source capture")
                    continue
                vehicle_leaves = leaves.get("vehicle_leaves") or []
                non_vehicle_leaves = leaves.get("non_vehicle_leaves") or []
                edge["resolution"] = "source_pool_candidates"
                edge["source_pool_candidates"] = {
                    "vehicle_ids": sorted({int(leaf["source_vehicle_id"])
                                           for leaf in vehicle_leaves}),
                    "non_vehicle": [
                        {"type_tag": int(leaf["child_type"]),
                         "target_id": int(leaf["child_token"])}
                        for leaf in non_vehicle_leaves],
                }
                pool_need.setdefault("source_candidate_vehicle_ids", sorted({
                    int(leaf["source_vehicle_id"]) for leaf in vehicle_leaves}))
                pool_need.setdefault("source_candidate_non_vehicle", [
                    {"type_tag": int(leaf["child_type"]),
                     "target_id": int(leaf["child_token"])}
                    for leaf in non_vehicle_leaves])
                for leaf in vehicle_leaves:
                    # A tag-3 candidate's own +0x10/+0x14 are the option-recursion /
                    # template-match parameters (source_crew_records.py and the pack's
                    # pool notes: no consumer indexes the 0x54 crew-template table with
                    # them).  The crew index of a tag-3 slot is its own param1, which
                    # the constructor copies into node+0x18 and the selector preserves;
                    # it is recorded above, never taken from a candidate.
                    register_vehicle(root, formation_id, slot_index, type_tag,
                                     int(leaf["source_vehicle_id"]), "pool_candidate",
                                     pool_candidate_param1=int(leaf.get("param1") or 0),
                                     pool_candidate_param2=int(leaf.get("param2") or 0),
                                     pool_slot_param1=int(child.get("param1", 0) or 0))
                for leaf in non_vehicle_leaves:
                    child_type = int(leaf["child_type"])
                    child_target = int(leaf["child_token"])
                    if child_type == 2:
                        # child_token of a type-2 pool candidate is a source formation
                        # id: all 62 captured targets resolve to normalized records and
                        # none lies in the host token domain.  The candidate is both a
                        # typed need and a real subtree the closure must expand.
                        formation_need = needs.add_target(
                            "pool_candidate_formation", child_target,
                            source_ref=None, root=root,
                            owner_formation_id=formation_id, slot_index=slot_index,
                            type_tag=type_tag, target_id=target_id,
                            via="pool_candidate_formation")
                        if child_target in path:
                            add_blocker(
                                root, formation_id, slot_index, type_tag, child_target,
                                "POOL_CANDIDATE_FORMATION_CYCLE",
                                "type_tag 3 pool candidate cycle witness: " + " -> ".join(
                                    str(node) for node in path + [child_target]),
                                cycle_witness=path + [child_target],
                                need_kind="pool_candidate_formation")
                        elif child_target not in records_by_id:
                            add_blocker(
                                root, formation_id, slot_index, type_tag, child_target,
                                "POOL_CANDIDATE_FORMATION_MISSING",
                                f"tag-3 pool {target_id} candidate {child_target} names a source "
                                "formation id with no normalized runtime record",
                                need_kind="pool_candidate_formation")
                        else:
                            formation_need.setdefault("resolution", "source_subtree_expanded")
                            visit(root, child_target, path + [child_target],
                                  via_pool_slot=int(target_id))
                        continue
                    register_unit(root, formation_id, slot_index, child_type,
                                  child_target, "pool_candidate")
            elif type_tag == 4:
                crew_template_id = int(child.get("param1", 0) or 0)
                register_vehicle(root, formation_id, slot_index, type_tag, target_id,
                                 "tag4", crew_template_id=crew_template_id)
                edge["resolution"] = "source_vehicle_identified"
            else:
                register_unit(root, formation_id, slot_index, type_tag, target_id,
                              "tag_leaf")
                edge["resolution"] = "source_unit_identified"

    for root in roots:
        visit(root, root, [root])

    # -- host readiness (optional adapter) ------------------------------
    def host_call(method: str, *args: Any) -> Optional[Dict[str, Any]]:
        if host is None:
            return None
        caller = getattr(host, method, None)
        if caller is None:
            return None
        return caller(*args)

    def mark_host_unready(entry: Dict[str, Any], blocker: Dict[str, Any],
                          targets: Optional[Iterable[Dict[str, Any]]] = None) -> None:
        entry["host_status"] = "unready"
        needs.add_unresolved(entry, blocker.get("code", "HOST_DEPENDENCY_UNRESOLVED"),
                             blocker.get("reason", "the host cannot consume this dependency"))
        for target in targets if targets is not None else entry.get("source_targets") or []:
            add_blocker(
                int(target["root_formation_id"]),
                target.get("owner_formation_id"),
                target.get("slot_index"),
                target.get("type_tag"),
                entry.get("id") if isinstance(entry.get("id"), int) else target.get("target_id"),
                blocker.get("code", "HOST_DEPENDENCY_UNRESOLVED"),
                blocker.get("reason", "the host cannot consume this dependency"),
                need_kind=entry.get("kind"))

    for entry in needs.values():
        kind = entry.get("kind")
        if kind == "vehicle":
            support = host_call("vehicle_support", int(entry["id"]))
            if support is None:
                continue
            if support.get("emittable"):
                entry["host_status"] = "ready"
            else:
                mark_host_unready(entry, support.get("blocker") or {})
        elif kind == "pool":
            admission = host_call("pool_admission", int(entry["id"]))
            if admission is None:
                continue
            if admission.get("admissible"):
                entry["host_status"] = "ready"
                host_candidates = sorted(
                    int(value) for value in admission.get("candidates") or [])
                entry["host_candidate_vehicle_ids"] = host_candidates
                entry["host_status_detail"] = admission.get("status")
                source_candidates = sorted(
                    int(value) for value in entry.get("source_candidate_vehicle_ids") or [])
                excluded = admission.get("excluded_source_vehicle_ids") or {}
                for source_vehicle_id in source_candidates:
                    if source_vehicle_id in host_candidates:
                        continue
                    detail = excluded.get(str(source_vehicle_id)) or {}
                    code = detail.get("code") or "POOL_SOURCE_CANDIDATE_NOT_DELIVERED"
                    reason = detail.get("reason") or (
                        f"source pool {entry['id']} offers source vehicle "
                        f"{source_vehicle_id}, but the host pool admits no candidate for it")
                    needs.add_unresolved(entry, code, reason)
                    for target in entry.get("source_targets") or []:
                        add_blocker(
                            int(target["root_formation_id"]),
                            target.get("owner_formation_id"),
                            target.get("slot_index"),
                            target.get("type_tag"),
                            source_vehicle_id, code, reason,
                            need_kind="pool")
            else:
                mark_host_unready(entry, admission.get("blocker") or {
                    "code": "POOL_WITHOUT_ADMISSIBLE_REMAP",
                    "reason": f"tag-3 pool {entry['id']} is not admissible to the loader"})
        elif kind == "crew_template":
            support = host_call("crew_template_support", int(entry["id"]))
            if support is None:
                continue
            if support.get("emittable"):
                entry["host_status"] = "ready"
            else:
                mark_host_unready(entry, support.get("blocker") or {})
        elif kind == "station_descriptor":
            support = host_call("station_descriptor_support", int(entry["id"]),
                                entry.get("category"), entry.get("source_targets") or [])
            if support is None:
                continue
            if support.get("emittable"):
                entry["host_status"] = "ready"
                if support.get("basis"):
                    entry["host_status_detail"] = support["basis"]
            else:
                mark_host_unready(entry, support.get("blocker") or {})
        elif kind in ("squad", "team", "support") or kind.startswith("type_tag_"):
            # A need identity is not a type tag. One source support id can be
            # reached as type 7, 9, 10 and 11 at once, so the host route must be
            # asked for every real (type_tag, target_id) pair the need carries.
            # Evaluating entry["type_tag"] once would both skip a type-9 route
            # and attach a type-9 mechanism reason to a type-10 slot.
            pairs: List[Tuple[int, int, Optional[Dict[str, Any]]]] = []
            seen_pairs = set()
            for target in entry.get("source_targets") or []:
                tag = target.get("type_tag")
                target_id = target.get("target_id")
                if (not isinstance(tag, bool) and isinstance(tag, int)
                        and not isinstance(target_id, bool)
                        and isinstance(target_id, int)):
                    key = (tag, target_id)
                    if key in seen_pairs:
                        continue
                    seen_pairs.add(key)
                    pairs.append((tag, target_id, target))
            if not pairs:
                tag = entry.get("type_tag")
                target_id = entry.get("id")
                if (not isinstance(tag, bool) and isinstance(tag, int)
                        and not isinstance(target_id, bool)
                        and isinstance(target_id, int)):
                    pairs.append((tag, target_id, None))
            unresolved_pairs = 0
            for tag, target_id, target in pairs:
                support = host_call("unit_support", tag, target_id)
                if support is None:
                    continue
                if support.get("emittable"):
                    continue
                unresolved_pairs += 1
                blocker = support.get("blocker") or {}
                code = blocker.get("code", "HOST_DEPENDENCY_UNRESOLVED")
                reason = blocker.get("reason", "the host cannot consume this dependency")
                needs.add_unresolved(entry, code, reason,
                                     type_tag=tag, target_id=target_id)
                if target is None:
                    continue
                add_blocker(
                    int(target["root_formation_id"]),
                    target.get("owner_formation_id"),
                    target.get("slot_index"),
                    target.get("type_tag"),
                    target.get("target_id")
                    if isinstance(target.get("target_id"), int) else target_id,
                    code, reason, need_kind=entry.get("kind"))
            entry["host_status"] = "unready" if unresolved_pairs else "ready"

    # -- aggregate output ----------------------------------------------
    def ids_of(kind: str) -> List[int]:
        values: Set[int] = set()
        for entry in needs.values():
            if entry.get("kind") != kind:
                continue
            identity = entry.get("id")
            if isinstance(identity, int) and not isinstance(identity, bool):
                values.add(identity)
        return sorted(values)

    def ammo_packet_ids() -> List[int]:
        values: Set[int] = set()
        for entry in needs.values():
            if entry.get("kind") != "ammo_packet":
                continue
            identity = entry.get("id") or {}
            packet_id = identity.get("packet_id")
            if isinstance(packet_id, int) and not isinstance(packet_id, bool):
                values.add(packet_id)
        return sorted(values)

    def smallarm_ammo_ids() -> List[int]:
        # The smallarm +0x54 list ids are CMBS.Ammo row indices, kept separate
        # from the packet-identity domain of needed_ammo_packet_ids.
        values: Set[int] = set()
        for entry in needs.values():
            if entry.get("kind") != "smallarm_ammo_reference":
                continue
            identity = entry.get("id") or {}
            ammo_id = identity.get("ammo_id")
            if isinstance(ammo_id, int) and not isinstance(ammo_id, bool):
                values.add(ammo_id)
        return sorted(values)

    def asset_tokens() -> List[str]:
        return sorted({str(entry["id"]) for entry in needs.values()
                       if entry.get("kind") == "asset_model"})

    def dictionary_ids() -> List[int]:
        return ids_of("dictionary_text")

    def support_ids() -> List[Dict[str, int]]:
        # Publish every real typed pair, not one folded tag per id: a source id
        # reached as both type 9 and type 10 is two different host routes.
        seen: Set[Tuple[int, int]] = set()
        result: List[Dict[str, int]] = []
        for entry in needs.values():
            if entry.get("kind") != "support":
                continue
            pairs: Set[Tuple[int, int]] = set()
            for target in entry.get("source_targets") or []:
                tag = target.get("type_tag")
                target_id = target.get("target_id")
                if (not isinstance(tag, bool) and isinstance(tag, int)
                        and not isinstance(target_id, bool)
                        and isinstance(target_id, int)):
                    pairs.add((tag, target_id))
            if not pairs:
                tag = entry.get("type_tag")
                target_id = entry.get("id")
                if (not isinstance(tag, bool) and isinstance(tag, int)
                        and not isinstance(target_id, bool)
                        and isinstance(target_id, int)):
                    pairs.add((tag, target_id))
            for pair in sorted(pairs):
                if pair in seen:
                    continue
                seen.add(pair)
                result.append({"type_tag": pair[0], "id": pair[1]})
        return result

    def pool_candidate_ids(kind: str) -> List[int]:
        values: Set[int] = set()
        for entry in needs.values():
            if entry.get("kind") != "pool":
                continue
            for leaf in entry.get("source_candidate_non_vehicle") or []:
                if kind == "formation" and leaf["type_tag"] == 2:
                    values.add(int(leaf["target_id"]))
                elif kind == "squad" and leaf["type_tag"] == 5:
                    values.add(int(leaf["target_id"]))
                elif kind == "team" and leaf["type_tag"] == 6:
                    values.add(int(leaf["target_id"]))
                elif kind == "support" and leaf["type_tag"] in (7, 9, 10, 11):
                    values.add(int(leaf["target_id"]))
        return sorted(values)

    def pool_candidate_vehicle_ids() -> List[int]:
        values: Set[int] = set()
        for entry in needs.values():
            if entry.get("kind") == "pool":
                values.update(int(value) for value in entry.get("source_candidate_vehicle_ids") or [])
        return sorted(values)

    all_entries = needs.values()
    unready = [{"kind": entry["kind"], "id": entry["id"],
                # The entry-level tag is the source record's own tag when the
                # item carries one; a shared id alone never names a family.
                "type_tag": entry.get("type_tag"),
                "host_status": entry.get("host_status"),
                "unresolved": entry["unresolved"],
                "root_formation_ids": entry["root_formation_ids"]}
               for entry in all_entries if entry["unresolved"]]

    vehicle_ids = ids_of("vehicle")
    crew_template_ids = ids_of("crew_template")
    crew_definition_ids = ids_of("crew_definition")
    return {
        "schema": ROOT_CLOSURE_SCHEMA,
        "closure_revision": "source-first-v3",
        "roots": roots,
        "formation_ids": sorted(formation_ids),
        "vehicle_ids": vehicle_ids,
        "needed_vehicle_ids": vehicle_ids,
        "pool_slots": sorted(pool_slots),
        "needed_crew_template_ids": crew_template_ids,
        "needed_crew_definition_ids": crew_definition_ids,
        "needed_squad_ids": ids_of("squad"),
        "needed_team_ids": ids_of("team"),
        "needed_soldier_template_ids": ids_of("soldier_template"),
        "needed_profile_definition_ids": ids_of("profile_definition"),
        "needed_weapon_definition_38_ids": ids_of("weapon_definition_38"),
        "needed_weapon_definition_40_ids": ids_of("weapon_definition_40"),
        "needed_ammo_packet_ids": ammo_packet_ids(),
        "needed_smallarm_ammo_ids": smallarm_ammo_ids(),
        "needed_station_descriptor_ids": ids_of("station_descriptor"),
        "needed_asset_tokens": asset_tokens(),
        "needed_dictionary_text_ids": dictionary_ids(),
        "needed_support_ids": support_ids(),
        "pool_candidate_vehicle_ids": pool_candidate_vehicle_ids(),
        "pool_candidate_formation_ids": pool_candidate_ids("formation"),
        "pool_candidate_squad_ids": pool_candidate_ids("squad"),
        "pool_candidate_team_ids": pool_candidate_ids("team"),
        "pool_candidate_support_ids": pool_candidate_ids("support"),
        "formation_edges": formation_edges,
        "needs": all_entries,
        "unready": unready,
        "blockers": blockers,
        "reachable_by_root": {
            root: {
                "formation_ids": sorted(state["formation_ids"]),
                "vehicle_ids": sorted(state["vehicle_ids"]),
                "pool_slots": sorted(state["pool_slots"]),
            }
            for root, state in reachable_by_root.items()
        },
        "summary": {
            "root_count": len(roots),
            "formation_count": len(formation_ids),
            "vehicle_count": len(vehicle_ids),
            "pool_slot_count": len(pool_slots),
            "crew_template_count": len(crew_template_ids),
            "crew_definition_count": len(crew_definition_ids),
            "edge_count": len(formation_edges),
            "blocker_count": len(blockers),
            "need_count": len(all_entries),
            "unready_count": len(unready),
            "squad_count": len(ids_of("squad")),
            "team_count": len(ids_of("team")),
            "soldier_template_count": len(ids_of("soldier_template")),
            "profile_definition_count": len(ids_of("profile_definition")),
            "weapon_definition_count": (
                len(ids_of("weapon_definition_38")) + len(ids_of("weapon_definition_40"))),
            "ammo_packet_count": len(ammo_packet_ids()),
            "smallarm_ammo_reference_count": len(smallarm_ammo_ids()),
            "station_descriptor_count": len(ids_of("station_descriptor")),
            "asset_token_count": len(asset_tokens()),
            "support_count": len(support_ids()),
            "support_weapon_count": len(ids_of("support_weapon")),
            "heavy_weapon_selector_count": sum(
                1 for entry in needs.values()
                if entry.get("kind") == "heavy_weapon_selector"),
            "pool_candidate_vehicle_count": len(pool_candidate_vehicle_ids()),
        },
    }
