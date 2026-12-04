#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CMBS purchase catalog: one formation, several native purchase contexts.

The classifier in ``purchase_roots`` answers *which* native ``(side, category)``
contexts a formation has, whether each is a direct own-entry listing or an
inherited ancestor conversion context, and what the host category named the same
way is.  It deliberately keeps every legal context and never picks one.

The host editor, however, lists a formation inside **one cell** of its
``nation x category`` grid per listing, and a source formation may legally be
listed in several source categories at once (CMBS formation 1 is a direct
kind-1 entry under both ``motor infantry`` (row 3) and ``armor`` (row 5) at
month 0 / year 1 / tier 7).  Those are *parallel listings of one unit identity*,
not two unit identities and not an ambiguity to abort on.

This module is the single producer of that model:

* ``build_purchase_entries`` turns one ``aio.purchase-roots.v2`` document into
  ``aio.cmx2.purchase-entries.v1``: one entry per ``(formation, context)``, the
  formation's stable identity kept in ``source_unit_id`` (never duplicated), a
  per-formation roll-up that says whether the formation has at least one
  consumable entry, and the AIO category cells the editor needs for source
  categories the host does not name.
* ``project_purchase_documents`` is the whole consumer-facing projection: it
  returns the entries document, the pack's single-cell
  ``category``/``rarity_records`` compatibility fields (the **primary** entry,
  documented ordering below) and the per-formation report the pack manifest
  carries.  Nothing is invented: a unit without a consumable entry is the only
  fatal case, and several listings of one unit are entries, not an ambiguity.
  ``project_shadow_fields`` is the same projection when only the first two
  results are needed; both call one implementation, so the pack and any
  offline emitter cannot fork.

AIO categories
--------------
The host category table has 15 rows and no row named ``motor infantry``.  The
source category is therefore represented as an **AIO category**: a real editor
cell ``(aio_nation, category_row)`` whose native ``row[0]`` mask is 0, chosen
deterministically from the host's own static mask table (``DAT_00C61EB4``,
``host_branch_masks`` in this document).  The cell is an editor carrier only:

* the native category row is untouched (no name, key, weight or tab order is
  rewritten);
* the pack declares the carrier row and the title separately, so the editor can
  label the tab with the source category name (``aio_category_title``);
* the cell is chosen from rows the host itself disables, so no native listing is
  displaced, and a row already used by another entry of the same nation is never
  reused.

The AIO nation index is the editor grid's first index (0..7).  ``source_side``
is a different domain, so the mapping is an explicit AIO-side convention
(``aio_nation_map``), the same one the loader's ``nation`` field (0=US,
1=Russia, 2=Ukraine) and the injected purchase grid already use; it is never
derived from the host branch masks.

Consumability
-------------
An entry is consumable when it has one record set (``rarity_records``) and a
cell the editor can list it in (a name-mapped host row, or an allocated AIO
category row).  A formation is ``purchasable`` when it has at least one
consumable entry; otherwise the blocker names why.  ``direct_purchasable`` keeps
the narrower fact ("the source purchase tree itself lists this formation") so an
inherited conversion context is never reported as a source purchase listing.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from purchase_roots import (
    AIO_PURCHASE_NATION_BY_SOURCE_SIDE,
    SHADOW_PURCHASE_FIELDS_SCHEMA,
    SOURCE_DIRECT_OUT_OF_WINDOW,
    SOURCE_DIRECT_PURCHASABLE,
    SOURCE_DIRECT_UNDETERMINED,
    SOURCE_INELIGIBLE,
    SOURCE_INHERITED_DEPLOYABLE,
    SOURCE_INHERITED_OUT_OF_WINDOW,
    SOURCE_INHERITED_UNDETERMINED,
    STATUS_HOST_CONTEXT_UNRESOLVED,
    STATUS_HOST_EDITOR_TAB,
    STATUS_HOST_LISTED,
    STATUS_HOST_UNAVAILABLE,
    STATUS_HOST_UNKNOWN,
)

PURCHASE_ENTRIES_SCHEMA = "aio.cmx2.purchase-entries.v1"
PURCHASE_ENTRIES_REF = "data/purchase_entries.json"

ENTRY_HOST_ROW = "host_row"
ENTRY_AIO_CATEGORY = "aio_category"
ENTRY_BLOCKED = "host_blocked"

HOST_CELL_ROW_COUNT = 15          # DAT_00B8C920 / DAT_00C61EB4 category rows 1..15
AIO_CATEGORY_ID_BASE = 1000     # stable id of a source category with no host row

CELL_VIA_NATIVE_MASK = "native_mask"
CELL_VIA_AIO_TAB_GATE = "aio_tab_gate"

_DIRECT_STATUS = {
    True: SOURCE_DIRECT_PURCHASABLE,
    False: SOURCE_DIRECT_OUT_OF_WINDOW,
    None: SOURCE_DIRECT_UNDETERMINED,
}
_INHERITED_STATUS = {
    True: SOURCE_INHERITED_DEPLOYABLE,
    False: SOURCE_INHERITED_OUT_OF_WINDOW,
    None: SOURCE_INHERITED_UNDETERMINED,
}


def aio_category_id_for_row(source_category_row: int, source_side: int = 0) -> int:
    """Stable AIO category id of one *source* ``(side, category row)`` pair.

    Same formula the pack builder writes (``1000 + side*100 + row``): the id has
    to be identical in both producers, because the editor registry is keyed by
    it and a second convention would silently split one source category in two.
    """
    row = int(source_category_row)
    side = int(source_side)
    if side < 0 or side > 9 or row < 0 or row > 99:
        raise ValueError(f"cannot derive an AIO category id for side {side}, row {row}")
    return AIO_CATEGORY_ID_BASE + side * 100 + row


def _normalize_branch_masks(raw: Any) -> Optional[Dict[int, Dict[int, int]]]:
    """``{branch: {row: mask}}`` with integer keys, or ``None`` when unsupplied."""
    if not isinstance(raw, dict) or not raw:
        return None
    out: Dict[int, Dict[int, int]] = {}
    for branch, rows in raw.items():
        if not isinstance(rows, dict) or not rows:
            return None
        out[int(branch)] = {int(row): int(mask) for row, mask in rows.items()}
    return out


def _entry_id(source_title: str, fid: int, side: int, row: int) -> str:
    return f"{source_title}:{fid}:s{side}c{row}"


def _host_of_context(ctx: Dict[str, Any], aio_nation: Optional[int]) -> Dict[str, Any]:
    """The host/AIO cell statement of one source context.

    ``host_row`` means the source category name maps onto exactly one host
    category row; ``aio_category`` means the host has no row with that name, so
    the source category gets its own AIO category carrier cell.  ``host_blocked``
    keeps the reason and never falls back to a row.
    """
    host = ctx.get("host_adaptation") or {}
    status = host.get("status")
    reason = host.get("reason_code")
    row = host.get("host_category_row")
    name = str(ctx.get("source_category_name") or "")
    base = {
        "aio_nation": aio_nation,
        "source_category_row": int(ctx["source_category_row"]),
        "source_category_name": name,
        # The host table's own row name when the text mapping found one; it is
        # the same ``host_adaptation.host_category_name`` the classifier
        # reports, carried here so the pack report keeps the mapped name.
        "host_category_name": host.get("host_category_name"),
    }
    if status in (STATUS_HOST_LISTED, STATUS_HOST_EDITOR_TAB):
        return {**base, "kind": ENTRY_HOST_ROW, "host_category_row": int(row),
                "aio_category_id": None, "aio_category_row": None,
                "host_branch": host.get("host_branch"),
                "host_branch_flag": host.get("host_branch_flag"),
                "natively_enabled": True, "reason_code": reason,
                "cell_available_via": CELL_VIA_NATIVE_MASK}
    if status == STATUS_HOST_CONTEXT_UNRESOLVED and row is not None:
        # The name mapping is a text fact; whether the mapped host branch lists
        # that row is not asserted (no evidence-backed side->branch pair).  The
        # cell is still listable through the AIO tab gate, which keys on content.
        return {**base, "kind": ENTRY_HOST_ROW, "host_category_row": int(row),
                "aio_category_id": None, "aio_category_row": None,
                "host_branch": host.get("host_branch"),
                "host_branch_flag": host.get("host_branch_flag"),
                "natively_enabled": None, "reason_code": reason,
                "cell_available_via": CELL_VIA_AIO_TAB_GATE}
    if status == STATUS_HOST_UNAVAILABLE and row is not None:
        return {**base, "kind": ENTRY_HOST_ROW, "host_category_row": int(row),
                "aio_category_id": None, "aio_category_row": None,
                "host_branch": host.get("host_branch"),
                "host_branch_flag": host.get("host_branch_flag"),
                "natively_enabled": False, "reason_code": reason,
                "cell_available_via": CELL_VIA_AIO_TAB_GATE}
    if status == STATUS_HOST_UNKNOWN and reason == "no_host_category_name" and name:
        # The host has no category with this name: a real AIO category carries it.
        return {**base, "kind": ENTRY_AIO_CATEGORY, "host_category_row": None,
                "aio_category_id": aio_category_id_for_row(ctx["source_category_row"],
                                                          int(ctx["side"])),
                "aio_category_row": None, "host_branch": None,
                "host_branch_flag": None, "natively_enabled": None,
                "reason_code": reason,
                "cell_available_via": CELL_VIA_AIO_TAB_GATE}
    return {**base, "kind": ENTRY_BLOCKED, "host_category_row": None,
            "aio_category_id": None, "aio_category_row": None,
            "host_branch": host.get("host_branch"),
            "host_branch_flag": host.get("host_branch_flag"),
            "natively_enabled": None,
            "reason_code": reason or status or "host_context_unknown",
            "cell_available_via": None}


def _allocate_aio_cells(entries: List[Dict[str, Any]],
                        masks: Optional[Dict[int, Dict[int, int]]]
                        ) -> Tuple[Dict[Tuple[int, int], Optional[int]], List[Dict[str, Any]]]:
    """Assign each needed (aio_nation, aio_category_id) a real free host cell.

    Free means: the host's own static mask for that branch/row is 0 (the native
    editor would not draw that tab) and no other entry of the same nation uses
    that row.  Rows are taken in ascending order, so the allocation is a pure
    function of the host table plus the entry set.  Nothing is defaulted: a
    nation with no free row leaves the entry blocked.

    ``masks`` is the host mask table carried by the classifier document.  When
    it is absent the producer never evaluated a cell, so it reports that fact
    (``host_branch_masks_not_supplied``) instead of claiming the table has no
    free row; the cell itself is then still obtained by the editor from the live
    mask table, which is the same ``aio_tab_gate`` path every AIO category uses.
    """
    reserved: Dict[int, set] = {}
    for entry in entries:
        nation = entry["host"].get("aio_nation")
        row = entry["host"].get("host_category_row")
        if nation is None or row is None:
            continue
        reserved.setdefault(int(nation), set()).add(int(row))
    needed: List[Tuple[int, int]] = []
    for entry in entries:
        if entry["host"]["kind"] != ENTRY_AIO_CATEGORY:
            continue
        key = (int(entry["host"]["aio_nation"]), int(entry["host"]["aio_category_id"]))
        if key not in needed:
            needed.append(key)
    allocation: Dict[Tuple[int, int], Optional[int]] = {}
    categories: List[Dict[str, Any]] = []
    for (nation, category_id) in needed:
        row: Optional[int] = None
        branch_masks = (masks or {}).get(nation) or {}
        if branch_masks:
            used = reserved.setdefault(nation, set())
            for candidate in range(1, HOST_CELL_ROW_COUNT + 1):
                if int(branch_masks.get(candidate, -1)) != 0:
                    continue          # the host draws this row: not a carrier
                if candidate in used:
                    continue          # another listing of this nation sits here
                row = candidate
                used.add(candidate)
                break
        allocation[(nation, category_id)] = row
        sample = next(entry for entry in entries
                      if entry["host"]["kind"] == ENTRY_AIO_CATEGORY
                      and (int(entry["host"]["aio_nation"]),
                           int(entry["host"]["aio_category_id"])) == (nation, category_id))
        if row is not None:
            # A real carrier row was chosen from the supplied host mask table.
            reason_code = sample["host"]["reason_code"]
            cell_available_via: Optional[str] = CELL_VIA_AIO_TAB_GATE
        elif not branch_masks:
            # No mask table for this nation reached the producer: no candidate was
            # ever examined, so this is not a "no free cell" answer.
            reason_code = "host_branch_masks_not_supplied"
            cell_available_via = CELL_VIA_AIO_TAB_GATE
        else:
            reason_code = "no_free_aio_category_cell"
            cell_available_via = None
        categories.append({
            "aio_category_id": category_id,
            "aio_nation": nation,
            "category_row": row,
            "title": sample["host"]["source_category_name"],
            "source_title": sample["source_title"],
            "source_side": sample["source_side"],
            "source_category_row": sample["host"]["source_category_row"],
            "source_category_name": sample["host"]["source_category_name"],
            "reason_code": reason_code,
            "cell_available_via": cell_available_via,
        })
    return allocation, categories


def _primary_key(entry: Dict[str, Any]) -> Tuple[int, int, int, int]:
    """Deterministic ordering of a formation's entries (primary first).

    It ranks the *compat field* choice only; every entry stays listed:
    direct own-entry listings before inherited conversion contexts, then a
    host-row cell before an AIO category cell, then the native context order.
    """
    host = entry["host"]
    if host["kind"] == ENTRY_HOST_ROW:
        host_rank = 0 if host.get("natively_enabled") is True else 1
    elif host["kind"] == ENTRY_AIO_CATEGORY:
        host_rank = 2
    else:
        host_rank = 3
    return (0 if entry["membership"] == "direct" else 1, host_rank,
            int(entry["source_side"]), int(host["source_category_row"]))


def build_purchase_entries(document: Dict[str, Any],
                           formation_ids: Optional[Sequence[int]] = None,
                           source_tokens: Optional[Dict[int, int]] = None) -> Dict[str, Any]:
    """Build ``aio.cmx2.purchase-entries.v1`` from one classifier document.

    Every ``(formation, context)`` becomes one entry; entries of one formation are
    parallel listings of the same ``source_unit_id`` and are never merged, ranked
    away or copied into a second unit.  ``formation_ids`` restricts the emitted
    set to the pack's formations (the classifier document must already cover
    them) and never widens it.
    """
    roots = {int(root["formation_id"]): root for root in document.get("roots") or []}
    if formation_ids is None:
        order = sorted(roots)
    else:
        order = [int(fid) for fid in formation_ids]
        missing = [fid for fid in order if fid not in roots]
        if missing:
            raise ValueError(
                "the purchase classifier was not run over these formations: "
                + repr(missing))
    source_title = str(document.get("source_title") or "")
    # Stable unit identity: the source's persistent formation token (the u16 in
    # loads/saves), not the source row id. A grid TOENode carries only a
    # virtual_slot_index, bridged by ShadowFormation.source_token; without this
    # field a consumer cannot bind one entry to its own formation object.
    tokens = {int(k): int(v) for k, v in (source_tokens or {}).items()}
    masks = _normalize_branch_masks(document.get("host_branch_masks"))
    aio_nation_map = {int(side): int(nation)
                      for side, nation in AIO_PURCHASE_NATION_BY_SOURCE_SIDE.items()}

    entries: List[Dict[str, Any]] = []
    for fid in order:
        root = roots[fid]
        contexts = root.get("contexts") or []
        for ctx in contexts:
            side = int(ctx["side"])
            row = int(ctx["source_category_row"])
            aio_nation = aio_nation_map.get(side)
            membership = str(ctx.get("membership") or "")
            availability = dict(ctx.get("availability") or {})
            records = ctx.get("rarity_records")
            status_map = _DIRECT_STATUS if membership == "direct" else _INHERITED_STATUS
            entries.append({
                "entry_id": _entry_id(source_title, fid, side, row),
                "source_unit_id": fid,
                "source_token": tokens.get(fid),
                "source_title": source_title,
                "source_side": side,
                # Within this document one listing is identified by
                # (source_unit_id, source_side, source_category_row); at run time the
                # editor registry scopes that same key by the installed pack
                # (pack_scope), because several packs may derive from one title. The
                # loader requires the last field, so the native pair is a top-level
                # field of the listing; ``host.source_category_row`` repeats it as
                # the cell statement.
                "source_category_row": row,
                "source_category_name": ctx.get("source_category_name"),
                "source_context_formation_ids": list(ctx.get("source_formation_ids") or []),
                "membership": membership,
                "purchase_status": status_map[availability.get("listed")],
                "availability": availability,
                "rarity_records": ([dict(record) for record in records]
                                   if records is not None else None),
                "host": _host_of_context(ctx, aio_nation),
                # The single-cell compatibility consumer reads the primary
                # entry; it is set on exactly one entry per unit below and is
                # not a ranking of the listings themselves.
                "primary": False,
            })

    allocation, categories = _allocate_aio_cells(entries, masks)
    for entry in entries:
        host = entry["host"]
        if host["kind"] == ENTRY_AIO_CATEGORY:
            key = (int(host["aio_nation"]), int(host["aio_category_id"]))
            host["aio_category_row"] = allocation.get(key)
        # Same rule as the loader and the pack producer: a rarity record plus a
        # host.kind that is not blocked makes the entry consumable. For AIO
        # categories the carrier cell is assigned by the editor from the *live*
        # host mask table when it builds the tab, so the production stage does
        # not need a concrete row number (and must not fabricate one).
        consumable = (entry["rarity_records"] is not None
                      and host["kind"] in (ENTRY_HOST_ROW, ENTRY_AIO_CATEGORY))
        entry["consumable"] = bool(consumable)
        if not consumable:
            if entry["rarity_records"] is None:
                entry["blocker_reason_code"] = (entry["availability"].get("reason_code")
                                                or "rarity_records_ambiguous")
            else:
                entry["blocker_reason_code"] = (host.get("reason_code")
                                                or "no_purchase_cell")
        else:
            entry["blocker_reason_code"] = None

    by_unit: Dict[int, List[Dict[str, Any]]] = {}
    for entry in entries:
        by_unit.setdefault(int(entry["source_unit_id"]), []).append(entry)

    formations: List[Dict[str, Any]] = []
    blocked: List[Dict[str, Any]] = []
    for fid in order:
        root = roots[fid]
        unit_entries = by_unit.get(fid) or []
        consumable = sorted((entry for entry in unit_entries if entry["consumable"]),
                            key=_primary_key)
        primary = consumable[0] if consumable else None
        if primary is not None:
            primary["primary"] = True
        direct_consumable = [entry for entry in consumable
                             if entry["membership"] == "direct"]
        record: Dict[str, Any] = {
            "source_unit_id": fid,
            "source_token": tokens.get(fid),
            "name": root.get("name"),
            "echelon": root.get("echelon"),
            "source_status": root.get("status"),
            "native_purchase_eligible": root.get("native_purchase_eligible"),
            "source_membership": root.get("source_membership"),
            "structural": root.get("structural"),
            "entry_ids": [entry["entry_id"] for entry in unit_entries],
            "consumable_entry_ids": [entry["entry_id"] for entry in consumable],
            "primary_entry_id": primary["entry_id"] if primary else None,
            "membership": (primary["membership"] if primary else
                           (unit_entries[0]["membership"] if unit_entries else "none")),
            "purchasable": primary is not None,
            "direct_purchasable": bool(direct_consumable),
            "category_row": None,
            "category_identity": None,
            "aio_category_id": None,
            "aio_nation": None,
            "rarity_records": None,
            "purchase_status": (primary["purchase_status"] if primary
                                else SOURCE_INELIGIBLE),
            "blocker": None,
            "blocker_reason_code": None,
        }
        if primary is not None:
            host = primary["host"]
            record["category_row"] = (host["host_category_row"]
                                      if host["kind"] == ENTRY_HOST_ROW
                                      else host["aio_category_row"])
            record["category_identity"] = host["kind"]
            record["aio_category_id"] = host.get("aio_category_id")
            record["aio_nation"] = host.get("aio_nation")
            record["rarity_records"] = primary["rarity_records"]
        else:
            reasons = sorted({str(entry["blocker_reason_code"]) for entry in unit_entries})
            if not unit_entries:
                record["blocker"] = "SOURCE_PURCHASE_CONTEXT_MISSING"
                record["blocker_reason_code"] = str(root.get("status") or "unknown")
            elif len(reasons) == 1 and reasons[0] == "rarity_records_ambiguous":
                record["blocker"] = "SOURCE_RARITY_RECORDS_AMBIGUOUS"
                record["blocker_reason_code"] = reasons[0]
            else:
                record["blocker"] = "PURCHASE_ENTRY_UNAVAILABLE"
                record["blocker_reason_code"] = ",".join(reasons)
            blocked.append({
                "formation_id": fid,
                "source_unit_id": fid,
                "code": record["blocker"],
                "fatal": True,
                "reason_code": record["blocker_reason_code"],
                "reason": ("no purchase entry of this formation is listable: every context "
                           "lacks either one record set or an editor cell (the pack does not "
                           "pick a row, a default or a neighbor's category)"),
                "source_status": root.get("status"),
                "native_purchase_eligible": root.get("native_purchase_eligible"),
                "contexts": [[int(ctx["side"]), int(ctx["source_category_row"])]
                             for ctx in (root.get("contexts") or [])],
                "entry_ids": record["entry_ids"],
            })
        formations.append(record)

    return {
        "schema": PURCHASE_ENTRIES_SCHEMA,
        "source_title": source_title,
        "source_mode": document.get("source_mode"),
        "selection_mode": document.get("selection_mode"),
        "context": {
            "month": (document.get("provenance") or {}).get("context_month"),
            "year": (document.get("provenance") or {}).get("context_year"),
        },
        "aio_nation_map": {str(side): nation for side, nation in sorted(aio_nation_map.items())},
        "aio_categories": categories,
        "entries": entries,
        "formations": formations,
        "blocked": blocked,
        "counts": {
            "formations": len(formations),
            "purchasable": len([item for item in formations if item["purchasable"]]),
            "direct_purchasable": len([item for item in formations
                                       if item["direct_purchasable"]]),
            "entries": len(entries),
            "consumable_entries": len([entry for entry in entries if entry["consumable"]]),
            "aio_categories": len(categories),
            "aio_categories_with_cell": len([item for item in categories
                                             if item["category_row"] is not None]),
            "multi_entry_formations": len([item for item in formations
                                           if len(item["entry_ids"]) > 1]),
        },
        "rule": (
            "one entry per (formation, native purchase context). A formation may be listed "
            "in several source categories at once: they are parallel listings of one stable "
            "source_unit_id, never duplicated units and never an ambiguity. An entry is "
            "consumable when it has one record set and a cell the editor lists it in: a "
            "name-mapped host row, or an AIO category carrier cell allocated from a row the "
            "host's own static mask disables. category_identity says which of the two the "
            "primary entry's row is"),
        "identity": {
            "rule": ("source_token is the stable source unit identity (the persisted u16 the "
                     "source title serializes); source_unit_id stays the source row id used "
                     "by the classifier and the pack report. A consumer that holds the "
                     "runtime formation row must join on (pack_scope, source_token) and "
                     "never on id == token; pack_scope is the installed pack directory the "
                     "loader assigns, so one source_title shared by several packs stays "
                     "distinct"),
            "units_without_token": sorted(fid for fid in order
                                          if tokens.get(int(fid)) is None),
        },
        "not_claimed": [
            "that a name-mapped host row is listed by the mapped host branch: without an "
            "evidence-backed source side -> host branch pair, natively_enabled stays null",
            "that an AIO category exists in the host category table: it is an editor "
            "carrier cell plus a title, the native row is unchanged",
            "that an inherited context is a source purchase listing: membership stays "
            "'inherited' and direct_purchasable stays false for it",
            "any runtime behaviour (deployment, spawn, purchase economy)",
        ],
    }


def attach_source_tokens(document: Dict[str, Any],
                         source_tokens: Mapping[int, int]) -> Dict[str, Any]:
    """Write the stable source unit token into an already built entries document.

    The classifier keys units by the source row id; the runtime formation row
    only carries the persisted source token.  This is the one-field bridge the
    editor consumer joins on, so it must be written by the producer that holds
    both numbers -- never re-derived by a consumer from id order or id equality.
    ``source_unit_id`` keeps its meaning; ``source_token`` is added next to it,
    and a unit whose token is unknown stays ``None`` (the consumer then reports
    the listing as unplaceable instead of guessing).
    """
    tokens = {int(k): int(v) for k, v in (source_tokens or {}).items()}
    out = dict(document)
    out["entries"] = [dict(entry, source_token=tokens.get(int(entry["source_unit_id"])))
                      for entry in document.get("entries") or []]
    out["formations"] = [dict(record, source_token=tokens.get(int(record["source_unit_id"])))
                         for record in document.get("formations") or []]
    out["identity"] = {
        "rule": ("source_token is the stable source unit identity (the persisted u16 the "
                 "source title serializes); source_unit_id stays the source row id used by "
                 "the classifier and the pack report. A consumer that holds the runtime "
                 "formation row must join on (pack_scope, source_token) and never on "
                 "id == token; pack_scope is the installed pack directory the loader "
                 "assigns, so one source_title shared by several packs stays distinct"),
        "units_without_token": sorted({int(record["source_unit_id"])
                                       for record in out["formations"]
                                       if record.get("source_token") is None}),
    }
    return out


def project_shadow_fields(*, document: Dict[str, Any],
                          formation_ids: Sequence[int]
                          ) -> Tuple[Dict[int, Dict[str, Any]], Dict[str, Any]]:
    """Compatibility projection where only the pack fields and report are needed.

    Delegates to ``project_purchase_documents`` so the pack, an offline emitter
    and this shim cannot produce two projections of one classification.
    """
    fields, report, _ = project_purchase_documents(
        document=document, formation_ids=formation_ids)
    return fields, report


def project_purchase_documents(*, document: Dict[str, Any],
                               formation_ids: Sequence[int]
                               ) -> Tuple[Dict[int, Dict[str, Any]], Dict[str, Any],
                                          Dict[str, Any]]:
    """The one consumer-facing projection of a purchase classification.

    Returns ``(fields, report, entries_document)``:

    * ``entries_document`` is ``aio.cmx2.purchase-entries.v1`` -- every
      legitimate ``(side, category)`` listing of every requested formation;
    * ``fields[fid]`` is the pack's single-cell compatibility cell: ``category``
      (the primary entry's editor cell row), ``rarity_records`` (that entry's
      records verbatim), ``category_identity`` (``host_row`` or
      ``aio_category``) and ``aio_category_id`` for an AIO category;
    * ``report`` is the per-formation status the pack report consumes.

    Nothing is defaulted: a formation with no consumable entry is a fatal
    blocker; a formation with several entries is not, because every entry is
    listed by the editor.
    """
    entries_document = build_purchase_entries(document, formation_ids)
    entries_by_unit: Dict[int, List[Dict[str, Any]]] = {}
    for entry in entries_document["entries"]:
        entries_by_unit.setdefault(int(entry["source_unit_id"]), []).append(entry)

    fields: Dict[int, Dict[str, Any]] = {}
    rows: List[Dict[str, Any]] = []
    counts: Dict[str, int] = {}
    for record in entries_document["formations"]:
        fid = int(record["source_unit_id"])
        unit_entries = entries_by_unit.get(fid) or []
        primary_entry = next((entry for entry in unit_entries
                              if entry["entry_id"] == record["primary_entry_id"]), None)
        row: Dict[str, Any] = {
            "formation_id": fid,
            "name": record["name"],
            "echelon": record["echelon"],
            "source_status": record["source_status"],
            "native_purchase_eligible": record["native_purchase_eligible"],
            "source_membership": record["source_membership"],
            "structural": record["structural"],
            "purchase_status": record["purchase_status"],
            "purchasable": record["purchasable"],
            "direct_purchasable": record["direct_purchasable"],
            "membership": record["membership"],
            "entry_ids": record["entry_ids"],
            "consumable_entry_ids": record["consumable_entry_ids"],
            "primary_entry_id": record["primary_entry_id"],
            "category": record["category_row"],
            "category_identity": record["category_identity"],
            "aio_category_id": record["aio_category_id"],
            "aio_nation": record["aio_nation"],
            "rarity_records": record["rarity_records"],
            "source_context": None,
            "host_mapping": None,
            "blocker": record["blocker"],
            "blocker_reason_code": record["blocker_reason_code"],
        }
        if primary_entry is not None:
            host = primary_entry["host"]
            row["source_context"] = {
                "side": primary_entry["source_side"],
                "source_category_row": host["source_category_row"],
                "source_category_name": host["source_category_name"],
                "membership": primary_entry["membership"],
                "source_formation_ids": primary_entry["source_context_formation_ids"],
                "rarity_records": primary_entry["rarity_records"],
                "availability": primary_entry["availability"],
            }
            row["host_mapping"] = {
                "kind": host["kind"],
                "status": host["kind"],
                "reason_code": host["reason_code"],
                "host_category_row": host["host_category_row"],
                "host_category_name": host.get("host_category_name"),
                "aio_category_id": host["aio_category_id"],
                "aio_category_row": host["aio_category_row"],
                "aio_nation": host["aio_nation"],
                "host_branch": host["host_branch"],
                "host_branch_flag": host["host_branch_flag"],
                "natively_enabled": host["natively_enabled"],
                "cell_available_via": host["cell_available_via"],
                "blocked": False,
            }
            fields[fid] = {
                # A host row is a real 1-based cell number. An AIO category has no
                # production-time row (the editor assigns its carrier cell from the
                # live mask table), so this single-cell field stays null and the
                # category is carried by aio_category_id instead of a fabricated row.
                "category": (int(record["category_row"])
                             if record["category_row"] is not None else None),
                "rarity_records": [dict(record_row)
                                   for record_row in primary_entry["rarity_records"]],
                "purchase_entry_id": primary_entry["entry_id"],
                "category_identity": host["kind"],
                "aio_category_id": host["aio_category_id"],
                "aio_nation": host["aio_nation"],
            }
        counts[record["purchase_status"]] = counts.get(record["purchase_status"], 0) + 1
        rows.append(row)

    blocked_ids = sorted({int(item["formation_id"])
                          for item in entries_document["blocked"]})
    report = {
        "schema": SHADOW_PURCHASE_FIELDS_SCHEMA,
        "classification_schema": document.get("schema"),
        "entries_schema": PURCHASE_ENTRIES_SCHEMA,
        "entries_ref": PURCHASE_ENTRIES_REF,
        "source_mode": document.get("source_mode"),
        "context_month": (document.get("provenance") or {}).get("context_month"),
        "context_year": (document.get("provenance") or {}).get("context_year"),
        "rule": (
            "one classification, projected: the source axis supplies each context and its "
            "membership (direct kind-1 entry vs inherited ancestor layer), the host axis "
            "supplies the name-mapped host row, and a source category the host does not name "
            "gets an AIO category carrier cell. category = the primary entry's editor cell "
            "row, rarity_records = that entry's records verbatim, category_identity = "
            "host_row or aio_category. Every context is an entry; several entries of one "
            "formation are parallel listings of one unit identity"),
        "source_axis": (
            "direct = the formation's own kind-1 entry in a block the selected source mode "
            "normalizes to a category row, with the availability rule applied; inherited = "
            "no own entry, the nearest eligible ancestor layer is the conversion context "
            "only and is not a native purchase root"),
        "host_axis": (
            "host_row = the source category name maps onto one host category row (text "
            "only); aio_category = the host has no row with that name, so the source "
            "category gets its own editor carrier cell (a row the host's static mask "
            "disables, plus a title); host_blocked = neither is established. natively_enabled "
            "is null when no evidence-backed source side -> host branch pair was supplied"),
        "classification_counts": document.get("status_counts"),
        "classification": {
            # Source-axis facts, each read from the consumable entries rather
            # than from a single-context status: a unit may legitimately be
            # listed in several source categories, and the only fatal case is a
            # unit with no consumable entry at all. ``source_direct_ids`` keeps
            # the narrower fact "the source purchase tree lists this unit",
            # which stays false for an inherited conversion context.
            "source_direct_ids": sorted(int(item["source_unit_id"])
                                        for item in entries_document["formations"]
                                        if item["direct_purchasable"]),
            "source_inherited_ids": sorted(int(item["source_unit_id"])
                                           for item in entries_document["formations"]
                                           if item["purchasable"]
                                           and not item["direct_purchasable"]),
            "ineligible_ids": sorted(int(item["source_unit_id"])
                                     for item in entries_document["formations"]
                                     if not item["purchasable"]),
            "blocked_ids": blocked_ids,
            "fatal_blocked_ids": blocked_ids,
            "multi_entry_ids": sorted(int(item["source_unit_id"])
                                      for item in entries_document["formations"]
                                      if len(item["entry_ids"]) > 1),
            "aio_category_ids": sorted(int(item["source_unit_id"])
                                       for item in entries_document["formations"]
                                       if item["category_identity"] == ENTRY_AIO_CATEGORY),
        },
        "purchase_status_counts": counts,
        "entries": entries_document["entries"],
        "aio_categories": entries_document["aio_categories"],
        "aio_nation_map": entries_document["aio_nation_map"],
        "entry_counts": entries_document["counts"],
        "formations": rows,
        "blocked": entries_document["blocked"],
        "not_claimed": list(entries_document["not_claimed"]) + [
            "that the single-cell category field is the only purchase entry: it describes "
            "the primary entry, the entries document is the full listing",
        ],
    }
    return fields, report, entries_document
