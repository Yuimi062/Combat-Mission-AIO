#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""CMBS purchase-root selection (aio.purchase-roots.v2).

Two separate axes, never merged:

* **source axis** (``source_purchase``): the formation's native CMBS purchase
  context, derived only from the captured source ownership table
  (``cmbs_unpacked.exe`` ``DAT_00AFB360``, block stride 0x2BC8, entries at +8
  stride 0x118, availability records {month, year, tier}) and the source
  category table (``DAT_00B92500``, row stride 0x5C, name at +3).  The rule is
  the one executed by the source purchase-tree builder ``FUN_00589370``:

  1. every block is normalized through ``FUN_005CF5D0(block, mode)``; a block
     whose normalized row is 0 is skipped entirely (the builder calls the
     normalizer at 0x00589875 and jumps over the block on EAX == 0);
  2. ``mode == 0`` (``--source-mode current``) reads ``block[1]`` as a 1-based
     category row and keeps it when ``block[1] <= row_count`` (9 for CMBS);
     ``mode != 0`` (``--source-mode legacy``) reads ``block[1]`` as a table
     ``+0x18`` match key, scans rows 1..9 in order and takes the first row
     whose key matches AND whose ``DAT_00C4EA54[side*0x22C + row*0x24]`` flag
     is non-zero.  This is a caller argument, not a block property (editor
     refresh passes ``ctx[0xCD8]``, the scene/quick-battle path passes the
     literal 1), so the mode is an explicit input of this tool and both modes
     are executable; neither is silently assumed to be the one a given UI path
     uses.
  3. within a normalized block, a formation is listed when its **own** kind-1
     entry exists (``key > 0``, up to 40 entries) and the availability rule
     passes; there is no ancestor substitution in the native tree.  The
     builder marks the formation id itself (``marker[formation_id] = 1`` at
     0x00589A0D), so a formation that is absent from the block is never listed
     by this tree, whatever its ancestors carry.

  A **direct** source context is therefore ``(side, category_row)`` from the
  formation's own kind-1 roster entry under the selected mode.  A formation
  that is absent from the roster is *not* a native purchase root; the nearest
  ancestor layer's entries are recorded only as an **inherited conversion
  context** (the category a shadow node needs), flagged ``membership:
  inherited`` and never promoted to a purchase candidate.  This is the
  root-187 / root-194 distinction: 187 has a direct current entry (0,1), 194
  has none and inherits (0,4) from 193/310.

  The ancestor layer is chosen under the **selected mode**: a block the mode
  skips (FUN_005CF5D0 returns 0) carries no category row, so an ancestor
  layer whose kind-1 entries are all skipped by the selected mode is not a
  purchase layer at all and the search ascends to the nearest layer that has
  a mode-eligible entry.  The whole nearest eligible layer is kept (no further
  ascent, no subsetting) and the passed-over layers' skipped entries are
  recorded as provenance (``mode_skipped_blocks`` /
  ``source_membership.ancestor_layer_search``) only.  A skipped block is never
  turned into a context and its raw key is never read as a category row (a
  legacy key 14 is not current row 14).  This is the root-201 distinction:
  in current mode its parent 480 carries only the skipped legacy key 14, so
  201 inherits (0,4) from 199/310 and stays a non-native root, while in
  legacy mode 480's key 14 is eligible and 201 inherits from 480.

* **applicability context** (``--month``/``--year``): the availability records
  carried by the roster entry are compared exactly as ``FUN_00589370`` does it
  (0x005898D4..0x00589916): first-record ``year == 0`` means the entry is
  listed unconditionally (empty/unrestricted record area); otherwise up to
  **11** records are scanned in order, stopping at a ``year == 0`` sentinel or
  when the context is earlier than the record (``year < rec.year`` or
  ``year == rec.year and month < rec.month`` — month comparison inclusive),
  and the last reached ``tier`` decides: ``tier != 0`` lists the entry,
  ``tier == 0`` does not.  ``month`` and ``year`` are the raw native context
  dwords (``year = *(u32*)(ctx+0x2C)``, ``month = *(u32*)(ctx+0x30)``); they
  are compared verbatim against the record fields, with no calendar-epoch or
  base-1/base-0 conversion.  The host consumer ``FUN_00583640`` reads at most
  2 records instead of 11; that cap belongs to the host axis and is never
  applied to the source records.

* **host axis** (``host_adaptation``): whether a source context maps onto the
  CMSF2 purchase listing.  Mapping the source category row to a host row is by
  name text only (``+0x18`` match-key tie-break, field
  ``match_key_0x18``).  The host branch is an **identity-domain question**:
  source ``side`` keys ``DAT_00AFB360`` rows, host ``branch`` indexes
  ``CM Shock Force 2.exe`` ``DAT_00C61EB4`` (branch stride 0x304, row offset
  ``row * 0x24``, 1-based row, ``row[0]`` is the static mask).  The two number
  spaces are NOT the same domain and are never matched numerically.  The
  caller must supply an explicit evidence-backed ``--side-branch-map``; without
  it every context is ``host_context_unresolved`` and the source axis stays
  intact.  With a supplied map, flag != 0 lists the category and flag == 2
  also draws the editor tab (host ``FUN_005C91E0`` / ``FUN_00583640`` /
  ``FUN_00587580``).

**Input modes** (mutually exclusive, never mixed):

* normal PE mode -- ``--source-exe <cmbs_unpacked.exe> --host-exe
  <CM Shock Force 2.exe>`` (a pair).  The source ownership table, the two
  category tables and the static branch masks (``row[0]``, never the runtime
  ``row[8]``) are read directly from the binaries by
  ``purchase_static_tables.py``.  The source masks are read in legacy mode
  (the current-mode normalizer does not consult them); the host masks are read
  when a ``--side-branch-map`` is supplied.  The classifier below and the
  ``aio.purchase-roots.v2`` schema are the same in both modes.
* explicit offline evidence mode -- ``--roster-capture`` +
  ``--category-tables`` (+ ``--source-branch-flags`` for legacy,
  ``--host-branch-flags`` with the host map): previously captured JSON tables.
  No PE file is opened in this mode.

Any combination of a PE input with a captured table file is rejected rather
than silently mixing sources.  ``--side-branch-map`` stays an explicit,
caller-supplied identity statement in both modes; it is never derived from a
side number or a country name.

Selection and schema contract (single contract, no compatibility variants):

* ``--declared-formations`` names the operator's exact request set.  Every
  requested formation is emitted as a **requested root**, including a
  formation that is also a structural tag-2 child of another requested
  formation.  The structural parent relation is recorded per root
  (``structural.tag2_parent_ids_in_requested_set``) and never used to drop a
  root, because "is a child in this subset" is not a source-purchase fact.
* Roots with several legal source contexts keep all of them
  (``contexts``).  There is no cross-root context intersection: selecting
  root A never narrows root B's category.
* ``--source-context SIDE:ROW`` is the only context narrowing.  It filters
  each root's own contexts by the supplied native ``(side, row)`` pairs; a
  root whose contexts all fail the filter is ``context_excluded`` and is not
  in ``selected_root_ids``.  A filter that matches nothing yields an empty
  selection; nothing falls back to the declared set.
* ``--direct-purchase-only`` changes the selection policy, not the sources: it
  keeps only roots whose ``native_purchase_eligible`` is ``True`` after the
  selected source mode, the availability date and the ``--source-context``
  filter -- i.e. the formations the source purchase tree itself lists as
  direct entries.  Inherited contexts, entries outside the availability window
  and undetermined entries are excluded by construction; they are not
  promoted.  Without the flag the default context selection keeps every root
  with a context (inherited conversion contexts included) because that is what
  "import this formation and its conversion context" means.  The document
  records the chosen policy, its rule, the source mode, the date and the
  context filter in ``selection_policy``; neither policy ever widens an empty
  result.
* Consumers take ``selected_root_ids`` as the closure root input: it is the
  subset of the request set selected by ``selection_mode`` after the explicit
  filter.  An empty selection stays empty (a legitimate result); the
  closure refuses an empty list instead of widening it back to
  ``requested_root_ids``.  Bypassing the purchase filter is an explicit
  ``--roots`` action.  The derived lists
  (``native_purchase_root_candidate_ids``, ``inherited_context_root_ids``,
  ``host_listed_root_ids``, ``unknown_root_ids``, ...) are per-axis facts, never
  substitutes for the selection.  Empty derived lists are legitimate results.

Row counts and record limits are read from the analyzed PE tables or from the
explicit captured documents; they are never inferred from a list position.

**Consumer projection** lives in ``purchase_catalog``
(``project_purchase_documents``): it turns the per-root result into the
``aio.cmx2.purchase-entries.v1`` identity document, the two single-cell loader
fields a shadow formation needs (``category`` / ``rarity_records``, the primary
listing only) and the per-axis status the pack report carries.  It re-derives
nothing: the source axis contributes each context and its membership
(``direct`` / ``inherited``), the host axis contributes the name-mapped host row
or the AIO category carrier.  Several legitimate listings of one unit are
parallel entries, not an ambiguity; only a unit with no consumable entry is a
fatal blocker.  The input-mode contract (PE pair vs captured documents) is
``resolve_purchase_inputs``, shared by every caller so the two modes cannot
drift apart.
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

AIO_PURCHASE_ROOTS_SCHEMA = "aio.purchase-roots.v2"
SHADOW_PURCHASE_FIELDS_SCHEMA = "aio.cmx2.formation-purchase-fields.v2"

SOURCE_MODE_CURRENT = "current"
SOURCE_MODE_LEGACY = "legacy"
SOURCE_RECORD_LIMIT = 11  # FUN_00589370: CMP EDX, 0xb at 0x00589903

# Selection policies over the classified roots.  `context` is the historical
# behaviour (every root keeping a context, inherited ones included); it is a
# conversion/deployability selection, not a claim that each root is directly
# purchasable.  `direct_purchase` selects only roots the source purchase tree
# itself lists (`native_purchase_eligible is True`) under the caller's mode,
# date and context filter.
SELECTION_CONTEXT = "context"
SELECTION_DIRECT_PURCHASE = "direct_purchase"

_SELECTION_RULES = {
    SELECTION_CONTEXT: (
        "every requested root that keeps at least one source context after the explicit "
        "--source-context filter. Inherited contexts are included because they are deployable "
        "conversion contexts; this selection is NOT a claim that every selected root is a "
        "directly purchasable source unit"),
    SELECTION_DIRECT_PURCHASE: (
        "only requested roots whose native_purchase_eligible is True after the selected "
        "source mode, the availability (month, year) and the explicit --source-context "
        "filter: the root has its own kind-1 roster entry in a mode-eligible block and that "
        "entry's availability rule lists it. Inherited contexts, out-of-window entries and "
        "undetermined entries are excluded; an empty selection stays empty and is never "
        "widened to the requested set or to derived lists"),
}

# Root statuses on the source axis.
STATUS_NATIVE_ROOT = "native_purchase_root"                       # direct entry, listed at this date
STATUS_NATIVE_OUT_OF_WINDOW = "native_purchase_root_out_of_window"  # direct entry, filtered by availability
STATUS_NATIVE_UNDETERMINED = "native_purchase_undetermined"       # direct entry, records ambiguous
STATUS_INHERITED = "inherited_context_only"                       # no direct entry; ancestor context for conversion
STATUS_NOT_LISTED_IN_MODE = "not_listed_in_selected_mode"         # entries exist, all blocks skipped by this mode
STATUS_NO_MEMBERSHIP = "no_roster_membership"                     # no kind-1 entry in self or ancestors
STATUS_NON_FORMATION_KIND = "non_formation_kind_only"             # entries exist but none kind 1
STATUS_CONTEXT_EXCLUDED = "context_excluded"                      # explicit --source-context matched none

# Source side -> editor nation slot, using the same table as the existing
# hooks.cpp HK-13 injection convention (0 = US blue slot 0, 1 = Russia red slot
# 1, 2 = Ukraine blue slot 3). Both sides must agree, otherwise an entry's
# destination cell and the cell holding its node would drift apart.
AIO_PURCHASE_NATION_BY_SOURCE_SIDE = {0: 0, 1: 1, 2: 3}

# Per-context host statuses.
STATUS_HOST_LISTED = "host_listed"
STATUS_HOST_EDITOR_TAB = "host_editor_tab"
STATUS_HOST_UNAVAILABLE = "host_unavailable"
STATUS_HOST_CONTEXT_UNRESOLVED = "host_context_unresolved"
STATUS_HOST_UNKNOWN = "host_unknown"

UNKNOWN_ROOT_STATUSES = {STATUS_NATIVE_UNDETERMINED, STATUS_NON_FORMATION_KIND}

_ROOT_REASONS = {
    STATUS_NATIVE_ROOT: (
        "the formation has its own kind-1 entry in a block that the selected source mode "
        "normalizes to a category row, and that entry's availability rule lists it at the "
        "supplied (month, year)"),
    STATUS_NATIVE_OUT_OF_WINDOW: (
        "the formation has its own kind-1 entry in a selected-mode block, but the availability "
        "records do not list it at the supplied (month, year) (tier resolved to 0 or the "
        "context date is earlier than the first record)"),
    STATUS_NATIVE_UNDETERMINED: (
        "the formation's own selected-mode entries exist, but every contributing block's "
        "record set is ambiguous (several sources disagree and no listed block resolves it); "
        "the native answer is not established"),
    STATUS_INHERITED: (
        "the formation has no kind-1 roster entry of its own. The source purchase-tree "
        "builder marks only enumerated entries, so this formation is NOT a native purchase "
        "root. The nearest ancestor layer that carries a mode-eligible entry is recorded "
        "solely as the conversion context (category row, records) a shadow node needs"),
    STATUS_NOT_LISTED_IN_MODE: (
        "kind-1 entries exist in the formation's own roster set or somewhere in its tag-2 "
        "ancestor chain, but every one of those blocks is skipped by the selected source "
        "mode: current mode keeps only block[1] <= row_count, legacy mode keeps only keys "
        "that match a table +0x18 row whose side flag is non-zero. No ancestor layer has a "
        "mode-eligible entry, so there is no purchase context at all. This is a definite "
        "'not listed' result for the selected mode, not a fallback case"),
    STATUS_NO_MEMBERSHIP: (
        "neither the formation nor any ancestor layer of its tag-2 parent chain carries a "
        "kind-1 roster entry; the source ownership table provides no category context and "
        "the native purchase tree never enumerates the formation. A chain that does carry "
        "kind-1 entries which are all skipped by the selected mode is reported as "
        "'not listed in selected mode', not as no membership"),
    STATUS_NON_FORMATION_KIND: (
        "the formation's roster rows exist but none carries kind 1, the formation entry kind "
        "of the capture; the kind domain of those rows is not established, so no source "
        "purchase statement is made"),
    STATUS_CONTEXT_EXCLUDED: (
        "the formation has selected-mode source contexts, but none matches the explicit "
        "--source-context filter; the root is not part of the selection"),
}


def _load_json(path: Path) -> Any:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _parse_records(raw: Any, where: str) -> List[Dict[str, int]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError(f"{where}: records must be a list")
    out: List[Dict[str, int]] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError(f"{where}: record must be an object")
        out.append({
            "month": int(item["month"]),
            "year": int(item["year"]),
            "tier": int(item["tier"]),
        })
    return out


def _index_roster(document: Dict[str, Any]) -> Dict[str, Any]:
    """Index a roster capture as blocks plus the kind-1 formation membership.

    ``membership[fid]`` holds only kind-1 entries (the formation entry domain).
    Other kinds are counted per formation and never used as source context.
    """
    blocks = document.get("blocks") if isinstance(document, dict) else None
    if not isinstance(blocks, list) or not blocks:
        raise ValueError("roster capture carries no blocks list")
    indexed_blocks: List[Dict[str, Any]] = []
    membership: Dict[int, List[Dict[str, Any]]] = {}
    other_kind: Dict[int, int] = {}
    seen: Set[Tuple[int, int, int]] = set()
    for block in blocks:
        side = int(block["side"])
        category = int(block["category"])
        block_index = int(block.get("block_index", len(indexed_blocks)))
        entries: List[Dict[str, Any]] = []
        for entry in block.get("entries") or []:
            key = int(entry["key"])
            kind = int(entry.get("kind", -1))
            records = _parse_records(
                entry.get("records"),
                f"roster block {block_index} (side {side}, category {category}) key {key}")
            entries.append({"key": key, "kind": kind, "records": records})
            if kind != 1:
                other_kind[key] = other_kind.get(key, 0) + 1
                continue
            marker = (side, category, key)
            if marker in seen:
                raise ValueError(
                    f"roster capture repeats the kind-1 entry {key} in block "
                    f"(side {side}, category {category})")
            seen.add(marker)
            membership.setdefault(key, []).append({
                "side": side,
                "raw_block_key": category,
                "block_index": block_index,
                "records": records,
            })
        indexed_blocks.append({"block_index": block_index, "side": side,
                               "raw_block_key": category, "entries": entries})
    return {"blocks": indexed_blocks, "membership": membership,
            "other_kind_entry_counts": other_kind}


def _roster_ancestors(formations: Sequence[Dict[str, Any]]) -> Dict[int, List[int]]:
    """Reverse the tag-2 children17 edges: child formation id -> parent formation ids."""
    parents: Dict[int, List[int]] = {}
    for formation in formations:
        for slot in (formation.get("children17") or {}).get("slots") or []:
            if int(slot.get("type_tag", -1)) != 2:
                continue
            parents.setdefault(int(slot["target_id"]), []).append(int(formation["id"]))
    return {child: sorted(set(values)) for child, values in parents.items()}


def _normalize_membership(entries: Sequence[Dict[str, Any]],
                          source_mode: str,
                          source_rows_by_row: Dict[int, Dict[str, Any]],
                          source_row_count: int,
                          source_flags: Optional[Dict[str, Dict[int, int]]]) -> List[Dict[str, Any]]:
    """Normalize every kind-1 entry of one formation through the selected mode.

    Each returned record carries the normalized ``row`` (None when the mode
    skips the block, i.e. FUN_005CF5D0 returns 0) and the ``skip_reason``.
    Normalization happens once per formation and is reused by the layer search
    and by the context builder, so the two never disagree.
    """
    out: List[Dict[str, Any]] = []
    for entry in entries:
        side = int(entry["side"])
        raw_key = int(entry["raw_block_key"])
        row, reason = _normalize_block(side, raw_key, source_mode, source_rows_by_row,
                                       source_row_count, source_flags)
        out.append({"side": side, "raw_block_key": raw_key,
                    "block_index": int(entry["block_index"]),
                    "records": entry["records"], "row": row, "skip_reason": reason})
    return out


def _nearest_membership_layer(fid: int,
                              normalized_membership: Dict[int, List[Dict[str, Any]]],
                              ancestors: Dict[int, List[int]]) -> Tuple[List[int], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Nearest tag-2 ancestor layer carrying mode-eligible kind-1 entries.

    Eligibility is decided by the selected source mode *before* the layer is
    accepted: a block the mode skips normalizes to row 0 (FUN_005CF5D0), so it
    carries no category row at all.  An ancestor layer whose kind-1 entries
    are all skipped by the selected mode therefore contributes no purchase
    context and the ascent continues to the next layer, instead of stopping on
    the mere presence of a roster entry.

    Returns the whole nearest eligible layer (no further ascent), the
    mode-skipped entries of the layers that were passed over, and the layer
    search trace.  The skipped entries and the trace are provenance only: they
    are never a context and never a candidate.
    """
    seen = {fid}
    frontier = [fid]
    skipped: List[Dict[str, Any]] = []
    trace: List[Dict[str, Any]] = []
    while True:
        nxt = sorted({p for node in frontier for p in ancestors.get(node, []) if p not in seen})
        if not nxt:
            trace.append({"layer": [], "eligible_formation_ids": [],
                          "mode_skipped_formation_ids": [],
                          "kind1_formation_ids": [],
                          "outcome": "no_further_ancestor_layer"})
            return [], skipped, trace
        seen.update(nxt)
        eligible: List[int] = []
        layer_skipped: List[int] = []
        layer_kind1: List[int] = []
        for node in nxt:
            records = normalized_membership.get(node) or []
            if records:
                layer_kind1.append(node)
            if any(record["row"] is not None for record in records):
                eligible.append(node)
                continue
            if records:
                layer_skipped.append(node)
            for record in records:
                skipped.append({"side": record["side"],
                                "raw_block_key": record["raw_block_key"],
                                "block_index": record["block_index"],
                                "source_formation_id": int(node),
                                "reason_code": record["skip_reason"]})
        if eligible:
            trace.append({"layer": list(nxt), "eligible_formation_ids": list(eligible),
                          "mode_skipped_formation_ids": list(layer_skipped),
                          "kind1_formation_ids": list(layer_kind1),
                          "outcome": "nearest_eligible_layer"})
            return eligible, skipped, trace
        trace.append({"layer": list(nxt), "eligible_formation_ids": [],
                      "mode_skipped_formation_ids": list(layer_skipped),
                      "kind1_formation_ids": list(layer_kind1),
                      "outcome": "layer_has_no_mode_eligible_entry_ascend"})
        frontier = nxt


def _normalize_block(side: int,
                     raw_block_key: int,
                     source_mode: str,
                     source_rows_by_row: Dict[int, Dict[str, Any]],
                     source_row_count: int,
                     source_flags: Optional[Dict[str, Dict[int, int]]]) -> Tuple[Optional[int], Optional[str]]:
    """Replicate FUN_005CF5D0: block -> 1-based category row, or None when skipped."""
    if source_mode == SOURCE_MODE_CURRENT:
        if 1 <= raw_block_key <= source_row_count:
            return raw_block_key, None
        return None, "block_key_outside_current_row_range"
    # legacy: first table row whose +0x18 key matches AND whose side flag is non-zero
    for row in range(1, source_row_count + 1):
        table_row = source_rows_by_row.get(row)
        if table_row is None:
            continue
        if int(table_row.get("match_key_0x18") or 0) != int(raw_block_key):
            continue
        flag = ((source_flags or {}).get(str(side)) or {}).get(row, 0)
        if int(flag) != 0:
            return row, None
    return None, "no_legacy_key_row_with_nonzero_side_flag"


def _source_availability(records: List[Dict[str, int]],
                         month: int,
                         year: int) -> Dict[str, Any]:
    """Exact FUN_00589370 availability decision for one roster entry's record block.

    Source record shape is {month, year, tier} at +0/+4/+8, stride 0xC, at most
    11 records. First record year == 0 means "unrestricted/empty" and the entry
    is listed without a tier. Otherwise the scan stops at a year-0 sentinel or
    when the context is earlier than the record; month comparison is inclusive.
    Listed iff the last reached tier is non-zero.
    """
    if not records:
        return {"listed": True, "tier": None,
                "reason_code": "empty_record_area_unconditional"}
    if int(records[0]["year"]) == 0:
        return {"listed": True, "tier": None,
                "reason_code": "first_record_year_zero_unconditional"}
    tier = 0
    scanned = 0
    for record in records[:SOURCE_RECORD_LIMIT]:
        scanned += 1
        if int(record["year"]) == 0:
            break
        if year < int(record["year"]):
            break
        if year == int(record["year"]) and month < int(record["month"]):
            break
        tier = int(record["tier"])
    return {"listed": tier != 0, "tier": tier,
            "reason_code": "tier_nonzero" if tier != 0 else "tier_zero",
            "records_considered": scanned}


def _records_signature(records: List[Dict[str, int]]) -> str:
    return json.dumps(records, sort_keys=True)


def _map_host_row(source_name: str,
                  host_rows_by_row: Dict[int, Dict[str, Any]]) -> Tuple[Optional[int], Optional[str]]:
    """Source category row name -> host row number, by text only."""
    matches = sorted(row for row, text in host_rows_by_row.items()
                     if (text.get("name") or "") == source_name)
    if not matches:
        return None, "no_host_category_name"
    if len(matches) == 1:
        return matches[0], None
    keyed = [row for row in matches
             if int(host_rows_by_row[row].get("match_key_0x18") or 0) != 0]
    if len(keyed) != 1:
        return None, "ambiguous_host_category_name"
    return keyed[0], None


def _host_adaptation(source_name: str,
                     side: int,
                     side_branch_map: Dict[int, int],
                     host_rows_by_row: Dict[int, Dict[str, Any]],
                     host_flags: Optional[Dict[str, Dict[int, int]]]) -> Dict[str, Any]:
    """Host-axis listing condition for one source context (never numeric side==branch).

    The axis has two independent statements and both are reported:

    * the name mapping (source category row name -> host 1-based row), which
      needs no branch identity and is therefore computed and carried even when
      the branch is unmapped;
    * the branch listing condition (static mask at branch/row), which needs an
      explicit caller-supplied ``side -> branch`` pair and is
      ``host_context_unresolved``/``side_branch_unmapped`` without one.

    The source side number is never used as the branch.
    """
    if not source_name:
        return {"status": STATUS_HOST_UNKNOWN,
                "reason_code": "no_source_category_name",
                "host_category_row": None, "host_category_name": None,
                "host_branch": None, "host_branch_flag": None,
                "editor_tab_visible": None}
    host_row, ambiguity = _map_host_row(source_name, host_rows_by_row)
    if ambiguity:
        return {"status": STATUS_HOST_UNKNOWN, "reason_code": ambiguity,
                "host_category_row": None, "host_category_name": None,
                "host_branch": side_branch_map.get(side),
                "host_branch_flag": None, "editor_tab_visible": None}
    host_category_name = host_rows_by_row[host_row].get("name")
    host_branch = side_branch_map.get(side)
    if host_branch is None:
        return {"status": STATUS_HOST_CONTEXT_UNRESOLVED,
                "reason_code": "side_branch_unmapped",
                "reason": ("no caller-supplied evidence-backed source side -> host branch "
                           "pair; the two domains are not matched numerically"),
                "host_category_row": host_row,
                "host_category_name": host_category_name,
                "host_branch": None,
                "host_branch_flag": None, "editor_tab_visible": None}
    flag = None if host_flags is None else (host_flags.get(str(host_branch)) or {}).get(host_row)
    if flag is None:
        return {"status": STATUS_HOST_CONTEXT_UNRESOLVED,
                "reason_code": "host_flag_unavailable",
                "reason": "no captured host branch availability flag for this branch/row",
                "host_category_row": host_row,
                "host_category_name": host_category_name,
                "host_branch": host_branch, "host_branch_flag": None,
                "editor_tab_visible": None}
    if flag == 0:
        return {"status": STATUS_HOST_UNAVAILABLE,
                "reason_code": "host_flag_zero",
                "reason": ("host category row is not available in the mapped host branch "
                           "(row[0] static mask == 0); the host purchase tree would not list "
                           "it. This is a host-side fact and does not negate the source context"),
                "host_category_row": host_row,
                "host_category_name": host_rows_by_row[host_row].get("name"),
                "host_branch": host_branch, "host_branch_flag": flag,
                "editor_tab_visible": False}
    return {"status": STATUS_HOST_EDITOR_TAB if flag == 2 else STATUS_HOST_LISTED,
            "host_category_row": host_row,
            "host_category_name": host_rows_by_row[host_row].get("name"),
            "host_branch": host_branch, "host_branch_flag": flag,
            "editor_tab_visible": flag == 2}


def _parse_side_branch_map(text: Optional[str]) -> Dict[int, int]:
    if text is None:
        return {}
    mapping: Dict[int, int] = {}
    for chunk in text.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "=" not in chunk:
            raise SystemExit(
                "--side-branch-map entries must be 'sourceSide=hostBranch', got "
                f"{chunk!r}; numeric identity of the two domains is forbidden without "
                "an explicit evidence-backed pair")
        left, right = chunk.split("=", 1)
        side = int(left.strip())
        branch = int(right.strip())
        if not 0 <= side < 3:
            raise SystemExit(
                f"--side-branch-map source side {side} is outside the native source "
                "side domain 0..2 (DAT_00AFB360 blocks keep block[0] < 3)")
        if not 0 <= branch < 8:
            raise SystemExit(
                f"--side-branch-map host branch {branch} is outside the native host "
                "branch domain 0..7 (FUN_00583640 enumerates branches < 8)")
        mapping[side] = branch
    return mapping


def _parse_source_contexts(text: Optional[str]) -> Optional[List[Tuple[int, int]]]:
    if text is None:
        return None
    out: List[Tuple[int, int]] = []
    for chunk in text.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if ":" not in chunk:
            raise SystemExit(
                "--source-context entries must be 'side:categoryRow' (both native integers, "
                f"row 1-based), got {chunk!r}")
        left, right = chunk.split(":", 1)
        pair = (int(left.strip()), int(right.strip()))
        if pair[0] < 0 or pair[1] < 1:
            raise SystemExit(f"--source-context entry out of domain: {chunk!r}")
        out.append(pair)
    return out


def _load_host_flags(document: Dict[str, Any], host_row_count: int) -> Dict[str, Dict[int, int]]:
    """Load DAT_00C61EB4 masks from either documented capture shape.

    * the PE reader's row-map shape (``branches`` = {branch: {row: flag}},
      with the explicit strides and ``indexing == 'row is 1-based; key = row'``);
    * the inline shape of ``aio.cmx2.category-table-capture.v1`` (``branches``
      = list of ``{branch, flags_1_based}``).

    Both name the same 1-based row order and the same table base, so the flags
    are mapped, never inferred from a list position.  A branch absent from the
    capture stays absent (absence is never a zero), and a missing row inside a
    branch is an error.
    """
    if str(document.get("base") or "").lower() != "0x00c61eb4":
        raise ValueError(
            f"host branch flags capture has base={document.get('base')!r}, expected "
            "'0x00C61EB4'; a different table is not accepted as DAT_00C61EB4")
    branches = document.get("branches") or document.get("sides")
    if isinstance(branches, list):
        if "1-based" not in str(document.get("indexing") or ""):
            raise ValueError(
                "inline host branch flags must state the 1-based category row order in "
                f"indexing, got {document.get('indexing')!r}")
        inline: Dict[str, Dict[int, int]] = {}
        for entry in branches:
            if not isinstance(entry, dict):
                raise ValueError("inline host branch flags entry must be an object")
            branch = int(entry["branch"])
            flags = entry.get("flags_1_based")
            if not isinstance(flags, list) or len(flags) != host_row_count:
                raise ValueError(
                    f"inline host branch flags for branch {branch} carry "
                    f"{len(flags) if isinstance(flags, list) else 'no'} flags for "
                    f"{host_row_count} host category rows; the 1-based row list must be "
                    "complete for the rows it claims")
            inline[str(branch)] = {row: int(flags[row - 1])
                                   for row in range(1, host_row_count + 1)}
        if not inline:
            raise ValueError("inline host branch flags carry no branches")
        return inline
    if not isinstance(branches, dict) or not branches:
        raise ValueError("host branch flags document carries no branches")
    expected = {"stride_branch": "0x304", "stride_row": "0x24"}
    for key, value in expected.items():
        if str(document.get(key) or "").lower() != value.lower():
            raise ValueError(
                f"host branch flags capture has {key}={document.get(key)!r}, expected "
                f"{value!r}; a different table is not accepted as DAT_00C61EB4")
    if document.get("indexing") != "row is 1-based; key = row":
        raise ValueError(
            "host branch flags document must state indexing == 'row is 1-based; key = row'; "
            "the 0x24 row offsets are addressed by the 1-based row number")
    out: Dict[str, Dict[int, int]] = {}
    for branch, rows in branches.items():
        if int(branch) < 0:
            raise ValueError(f"host branch flags: negative branch {branch!r}")
        kept: Dict[int, int] = {}
        for row, flag in rows.items():
            row_number = int(row)
            if not 1 <= row_number <= host_row_count:
                continue  # beyond the category table: adjacent data, never a mask
            kept[row_number] = int(flag)
        missing = [row for row in range(1, host_row_count + 1) if row not in kept]
        if missing:
            raise ValueError(
                f"host branch flags for branch {branch!r} lack row(s) {missing}; a missing "
                "mask row is not treated as zero")
        out[str(int(branch))] = kept
    return out


def _load_source_flags(document: Dict[str, Any],
                       source_row_count: int) -> Tuple[Dict[str, Dict[int, int]], int]:
    """Load DAT_00C4EA54 flags, keeping only rows 1..row_count.

    The capture's rows beyond the category table are adjacent memory (the
    nation descriptor/alias text: e.g. 0x73737572 'russ', 0x61726b75 'ukra').
    They are not flags and are never read as identity or availability.
    """
    sides = document.get("sides") or document.get("branches")
    if not isinstance(sides, dict) or not sides:
        raise ValueError("source branch flags document carries no sides")
    expected = {"base": "0x00C4EA54", "stride_side": "0x22C", "stride_row": "0x24"}
    for key, value in expected.items():
        if str(document.get(key) or "").lower() != value.lower():
            raise ValueError(
                f"source branch flags capture has {key}={document.get(key)!r}, expected "
                f"{value!r}; a different table is not accepted as DAT_00C4EA54")
    if document.get("indexing") != "row is 1-based; key = row":
        raise ValueError(
            "source branch flags document must state indexing == 'row is 1-based; key = row'")
    out: Dict[str, Dict[int, int]] = {}
    ignored = 0
    for side, rows in sides.items():
        kept: Dict[int, int] = {}
        for row, flag in rows.items():
            row_number = int(row)
            if not 1 <= row_number <= source_row_count:
                ignored += 1
                continue
            kept[row_number] = int(flag)
        missing = [row for row in range(1, source_row_count + 1) if row not in kept]
        if missing:
            raise ValueError(
                f"source branch flags for side {side!r} lack row(s) {missing}; a missing "
                "flag row is not treated as zero")
        out[str(int(side))] = kept
    return out, ignored


def _rows_by_row(rows: Sequence[Dict[str, Any]]) -> Dict[int, Dict[str, Any]]:
    return {int(row["row"]): row for row in rows}


def classify_roots(*,
                   formations: List[Dict[str, Any]],
                   roster: Dict[str, Any],
                   source_rows: List[Dict[str, Any]],
                   source_row_count: int,
                   host_rows: List[Dict[str, Any]],
                   host_row_count: int,
                   source_mode: str,
                   source_flags: Optional[Dict[str, Dict[int, int]]],
                   side_branch_map: Dict[int, int],
                   host_flags: Optional[Dict[str, Dict[int, int]]],
                   month: int,
                   year: int,
                   declared_ids: Optional[List[int]] = None,
                   source_contexts: Optional[List[Tuple[int, int]]] = None,
                   selection: str = SELECTION_CONTEXT,
                   inputs_provenance: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Run the source/host axes over the requested formation set.

    Every requested formation is emitted; structural tag-2 parents inside the
    request set are a recorded fact, never a reason to drop a root.  Roots keep
    every source context they have; ``source_contexts`` (explicit side/row
    pairs) is the only filter.  ``selection`` decides which roots land in
    ``selected_root_ids``: the default context selection keeps inherited
    conversion contexts, ``direct_purchase`` keeps only roots the source
    purchase tree itself lists.  Neither widens an empty result.
    """
    if selection not in _SELECTION_RULES:
        raise ValueError(
            f"unknown selection mode {selection!r}; expected one of "
            f"{sorted(_SELECTION_RULES)}")
    by_id = {int(f["id"]): f for f in formations}
    ancestors = _roster_ancestors(formations)
    membership: Dict[int, List[Dict[str, Any]]] = roster["membership"]
    other_kind: Dict[int, int] = roster["other_kind_entry_counts"]

    if declared_ids is None:
        requested = sorted(by_id)
    else:
        requested = sorted({int(fid) for fid in declared_ids})
        for fid in requested:
            if fid not in by_id:
                raise ValueError(f"declared formation {fid} does not exist in the formation rows")

    source_rows_by_row = _rows_by_row(source_rows)
    host_rows_by_row = _rows_by_row(host_rows)
    filter_set = set(source_contexts) if source_contexts is not None else None
    if source_mode == SOURCE_MODE_LEGACY:
        roster_sides = {int(block["side"]) for block in roster["blocks"]}
        missing_sides = sorted(side for side in roster_sides
                               if str(side) not in (source_flags or {}))
        if missing_sides:
            raise ValueError(
                "legacy mode needs source side flags for every roster side; missing "
                f"{missing_sides}")
    requested_set = set(requested)

    # One normalization per formation through the selected mode: the layer
    # search and the context builder read the same result, so a block the mode
    # skips can never be an eligible layer and a context at the same time.
    normalized_membership: Dict[int, List[Dict[str, Any]]] = {
        fid: _normalize_membership(entries, source_mode, source_rows_by_row,
                                   source_row_count, source_flags)
        for fid, entries in membership.items()
    }

    provenance = {
        "source_axis_rule": (
            "source purchase-tree builder FUN_00589370 (cmbs_unpacked.exe): each block "
            "(DAT_00AFB360, stride 0x2BC8) is normalized by FUN_005CF5D0(block, mode) at "
            "0x00589875 and skipped entirely when the normalized row is 0; within a kept "
            "block the builder walks the formation's own kind-1 entries (key > 0, up to 40, "
            "stride 0x118), evaluates the entry's availability records, and marks the "
            "formation id itself (0x00589A0D). No ancestor substitution happens in the tree: "
            "a formation absent from the block is not listed by it"),
        "source_mode": source_mode,
        "source_mode_rule": {
            SOURCE_MODE_CURRENT: (
                "mode == 0: block[1] is a 1-based category row and is kept when "
                "1 <= block[1] <= source row count (9). FUN_005CF5D0 returns 0 otherwise"),
            SOURCE_MODE_LEGACY: (
                "mode != 0: block[1] is a table +0x18 match key; rows 1..9 are scanned in "
                "order and the first row with a matching key and a non-zero "
                "DAT_00C4EA54[side*0x22C + row*0x24] flag is used; no match returns 0"),
        }[source_mode],
        "inheritance_rule": (
            "a formation with no kind-1 entry of its own is not a native purchase root. The "
            "nearest tag-2 ancestor layer that carries a MODE-ELIGIBLE entry (whole layer, no "
            "further ascent) is recorded only as an inherited conversion context: its (side, "
            "row) and records describe what a shadow node needs, not a native listing. A "
            "block the selected mode skips (FUN_005CF5D0 returns 0) carries no category row, "
            "so an ancestor layer whose kind-1 entries are all skipped by the selected mode is "
            "not a purchase layer and the search ascends to the nearest layer that has one. "
            "Skipped blocks are provenance only (mode_skipped_blocks / "
            "source_membership.ancestor_layer_search); a skipped raw key is never read as a "
            "category row (legacy key 14 is not current row 14) and a skipped block never "
            "becomes a context or a candidate"),
        "availability_rule": (
            "FUN_00589370 0x005898D4..0x00589916: first record year == 0 (or an empty record "
            "area) lists the entry unconditionally; otherwise up to 11 records of "
            "{month, year, tier} (stride 0xC) are scanned, stopping at a year == 0 sentinel or "
            "when the context is earlier than the record (year < rec.year, or equal year and "
            "month < rec.month, month inclusive); the last reached tier decides, tier != 0 "
            "lists. The host consumer FUN_00583640 caps at 2 records; that cap is not applied "
            "to source records"),
        "date_encoding": (
            "month/year are raw native context dwords (year = *(u32*)(ctx+0x2C), "
            "month = *(u32*)(ctx+0x30)); they are compared verbatim with the record fields. "
            "No calendar epoch, base-0/base-1 or timezone conversion is applied or proven"),
        "host_axis_rule": (
            "source category row name -> host row by text only (match_key_0x18 tie-break). "
            "The host branch comes exclusively from the caller-supplied side->branch map; "
            "source side and host branch are different identity domains and are never matched "
            "numerically. Host listing: DAT_00C61EB4 + branch*0x304 + row*0x24 (row 1-based, "
            "row[0] static mask); flag != 0 lists the category, flag == 2 also draws the "
            "editor tab (FUN_005C91E0/FUN_00583640/FUN_00587580)"),
        "identity_note": (
            "no source side -> host branch identity is derived from the source capture's "
            "nation descriptor/alias tail; the tail bytes (rows beyond the category table) "
            "are not read as flags or as identity"),
        "evidence": {
            "source_tree_builder": "cmbs_unpacked.exe FUN_00589370 (0x0058985D..0x00589A48)",
            "source_normalizer": "cmbs_unpacked.exe FUN_005CF5D0 (mode 0 rows, mode!=0 keys+flags)",
            "host_normalizer": "CM Shock Force 2.exe FUN_005C91E0",
            "host_tree_builder": "CM Shock Force 2.exe FUN_00583640",
            "inputs": inputs_provenance,
            "analysis_doc": "aio/analysis/formation194_purchase_fields_20261106.md",
        },
        "source_current_category_limit": source_row_count,
        "source_record_limit": SOURCE_RECORD_LIMIT,
        "source_branch_flags_supplied": source_flags is not None,
        "side_branch_map_supplied": {str(k): v for k, v in sorted(side_branch_map.items())},
        "context_month": month,
        "context_year": year,
        "context_selection": sorted([list(p) for p in filter_set]) if filter_set is not None else None,
    }

    def build_contexts(fid: int) -> Dict[str, Any]:
        own = membership.get(fid) or []
        if own:
            membership_kind = "direct"
            chosen = [{"source_id": fid, **record}
                      for record in normalized_membership.get(fid, [])]
            layer: List[int] = []
            layer_skipped: List[Dict[str, Any]] = []
            layer_trace: List[Dict[str, Any]] = []
        else:
            layer, layer_skipped, layer_trace = _nearest_membership_layer(
                fid, normalized_membership, ancestors)
            membership_kind = "inherited"
            chosen = [{"source_id": node, **record}
                      for node in layer for record in normalized_membership.get(node, [])]

        contributions: Dict[Tuple[int, int], List[Dict[str, Any]]] = {}
        skipped: List[Dict[str, Any]] = list(layer_skipped)
        for item in chosen:
            side = int(item["side"])
            raw_key = int(item["raw_block_key"])
            row = item["row"]
            if row is None:
                skipped.append({"side": side, "raw_block_key": raw_key,
                                "block_index": int(item["block_index"]),
                                "source_formation_id": int(item["source_id"]),
                                "reason_code": item["skip_reason"]})
                continue
            contributions.setdefault((side, row), []).append(item)

        contexts: List[Dict[str, Any]] = []
        for (side, row) in sorted(contributions):
            items = contributions[(side, row)]
            source_ids = sorted({int(item["source_id"]) for item in items})
            blocks: List[Dict[str, Any]] = []
            by_block: Dict[Tuple[int, int], List[Dict[str, Any]]] = {}
            for item in items:
                by_block.setdefault((int(item["block_index"]), int(item["raw_block_key"])),
                                    []).append(item)
            all_signatures: Set[str] = set()
            listed_values: List[bool] = []
            for (block_index, raw_key), block_items in sorted(by_block.items()):
                records_by_source = {str(int(item["source_id"])): item["records"]
                                     for item in block_items}
                signatures = {_records_signature(recs) for recs in records_by_source.values()}
                if len(signatures) == 1:
                    records = next(iter(records_by_source.values()))
                    availability = _source_availability(records, month, year)
                    availability["applies_to"] = (
                        "direct_entry" if membership_kind == "direct" else "ancestor_entry")
                else:
                    records = None
                    availability = {"listed": None, "tier": None,
                                    "reason_code": "rarity_records_ambiguous",
                                    "applies_to": ("direct_entry" if membership_kind == "direct"
                                                   else "ancestor_entry")}
                all_signatures.update(signatures)
                listed_values.append(availability["listed"])
                blocks.append({
                    "block_index": block_index,
                    "raw_block_key": raw_key,
                    "source_formation_ids": sorted({int(item["source_id"])
                                                    for item in block_items}),
                    "records_by_source": records_by_source,
                    "availability": availability,
                })

            if len(all_signatures) == 1:
                rarity_records = next(iter(records_by_source.values()))
            else:
                rarity_records = None
            if len(listed_values) == 1:
                listed = listed_values[0]
                reason_code = blocks[0]["availability"]["reason_code"]
            elif any(value is True for value in listed_values):
                listed = True
                reason_code = "any_block_listed"
            elif all(value is False for value in listed_values):
                listed = False
                reason_code = "no_block_listed"
            else:
                listed = None
                reason_code = "rarity_records_ambiguous"
            tier_values = {block["availability"]["tier"] for block in blocks}
            tier = next(iter(tier_values)) if len(tier_values) == 1 else None

            source_name = str((source_rows_by_row.get(row) or {}).get("name") or "")
            contexts.append({
                "side": side,
                "source_category_row": row,
                "source_category_name": source_name,
                "membership": membership_kind,
                "source_formation_ids": source_ids,
                "blocks": blocks,
                "rarity_records": rarity_records,
                "availability": {
                    "listed": listed,
                    "tier": tier,
                    "applies_to": ("direct_entry" if membership_kind == "direct"
                                   else "ancestor_entry"),
                    "evaluated_month": month,
                    "evaluated_year": year,
                    "reason_code": reason_code,
                },
                "host_adaptation": _host_adaptation(
                    source_name, side, side_branch_map, host_rows_by_row, host_flags),
            })

        # explicit context filter: the only narrowing; never cross-root inference
        before_filter = len(contexts)
        if filter_set is not None:
            contexts = [ctx for ctx in contexts
                        if (ctx["side"], ctx["source_category_row"]) in filter_set]
        return {"contexts": contexts, "skipped_blocks": skipped,
                "layer": layer, "own": own, "before_filter": before_filter,
                "layer_trace": layer_trace}

    def classify_one(fid: int) -> Dict[str, Any]:
        formation = by_id[fid]
        built = build_contexts(fid)
        own = built["own"]
        contexts = built["contexts"]
        structural = {
            "tag2_parent_ids": ancestors.get(fid, []),
            "tag2_parent_ids_in_requested_set": sorted(
                p for p in ancestors.get(fid, []) if p in requested_set),
        }
        source_membership = {
            "direct_kind1_entries": [
                {"side": int(entry["side"]), "raw_block_key": int(entry["raw_block_key"]),
                 "block_index": int(entry["block_index"])}
                for entry in own],
            "direct_non_kind1_entry_count": int(other_kind.get(fid, 0)),
            "inherited_from_formation_ids": list(built["layer"]),
            "ancestor_layer_search": built["layer_trace"],
        }
        entry: Dict[str, Any] = {
            "formation_id": fid,
            "name": (formation.get("name_ref") or {}).get("full_name"),
            "echelon": (formation.get("echelon") or {}).get("value"),
            "structural": structural,
            "source_membership": source_membership,
            "mode_skipped_blocks": built["skipped_blocks"],
            "contexts": contexts,
        }

        if built["before_filter"] and not contexts:
            status = STATUS_CONTEXT_EXCLUDED
            eligible: Optional[bool] = None
        elif own:
            listed = [ctx["availability"]["listed"] for ctx in contexts]
            ambiguous = any(value is None for value in listed)
            if any(value is True for value in listed):
                status, eligible = STATUS_NATIVE_ROOT, True
            elif ambiguous:
                status, eligible = STATUS_NATIVE_UNDETERMINED, None
            elif listed:
                status, eligible = STATUS_NATIVE_OUT_OF_WINDOW, False
            else:
                status, eligible = STATUS_NOT_LISTED_IN_MODE, False
        else:
            # A kind-1 entry anywhere in the ancestor chain is a source-purchase
            # fact even when the selected mode skips its block: the chain
            # carries entries, and this mode lists none of them.
            chain_kind1_ids = sorted({
                int(node)
                for step in built["layer_trace"]
                for node in step.get("kind1_formation_ids", [])
            })
            has_any_kind1_chain = bool(membership.get(fid)) or bool(chain_kind1_ids)
            if contexts:
                status, eligible = STATUS_INHERITED, False
            elif has_any_kind1_chain:
                status, eligible = STATUS_NOT_LISTED_IN_MODE, False
            elif other_kind.get(fid, 0):
                status, eligible = STATUS_NON_FORMATION_KIND, None
            else:
                status, eligible = STATUS_NO_MEMBERSHIP, False
        entry["status"] = status
        entry["native_purchase_eligible"] = eligible
        entry["reason"] = _ROOT_REASONS[status]
        return entry

    roots = [classify_one(fid) for fid in requested]
    roots.sort(key=lambda item: item["formation_id"])

    def ids_with(statuses: Set[str]) -> List[int]:
        return sorted(item["formation_id"] for item in roots if item["status"] in statuses)

    def ids_with_context_host(statuses: Set[str]) -> List[int]:
        return sorted(item["formation_id"] for item in roots
                      if any(ctx["host_adaptation"]["status"] in statuses
                             for ctx in item["contexts"]))

    def in_selection(item: Dict[str, Any]) -> bool:
        if not item["contexts"] or item["status"] == STATUS_CONTEXT_EXCLUDED:
            return False
        if selection == SELECTION_DIRECT_PURCHASE:
            return item["native_purchase_eligible"] is True
        return True

    selected = sorted(item["formation_id"] for item in roots if in_selection(item))

    counts: Dict[str, int] = {}
    for item in roots:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
        for ctx in item["contexts"]:
            key = f"host:{ctx['host_adaptation']['status']}"
            counts[key] = counts.get(key, 0) + 1

    return {
        "schema": AIO_PURCHASE_ROOTS_SCHEMA,
        "source_title": "CMBS",
        "mode": "declared_subset" if declared_ids is not None else "whole_database",
        "source_mode": source_mode,
        "selection_mode": selection,
        "selection_policy": {
            "mode": selection,
            "rule": _SELECTION_RULES[selection],
            "source_mode": source_mode,
            "context_month": month,
            "context_year": year,
            "source_context_filter": (sorted([list(p) for p in filter_set])
                                      if filter_set is not None else None),
            "requested_root_count": len(requested),
            "selected_root_count": len(selected),
        },
        "requested_root_ids": requested,
        "selected_root_ids": selected,
        "context_selection": (sorted([list(p) for p in filter_set])
                              if filter_set is not None else None),
        "status_counts": counts,
        "native_purchase_root_candidate_ids": ids_with({STATUS_NATIVE_ROOT}),
        "native_purchase_root_out_of_window_ids": ids_with({STATUS_NATIVE_OUT_OF_WINDOW}),
        "native_purchase_undetermined_ids": ids_with({STATUS_NATIVE_UNDETERMINED}),
        "inherited_context_root_ids": ids_with({STATUS_INHERITED}),
        "not_listed_in_selected_mode_ids": ids_with({STATUS_NOT_LISTED_IN_MODE}),
        "no_roster_membership_ids": ids_with({STATUS_NO_MEMBERSHIP}),
        "non_formation_kind_only_ids": ids_with({STATUS_NON_FORMATION_KIND}),
        "context_excluded_root_ids": ids_with({STATUS_CONTEXT_EXCLUDED}),
        "unknown_root_ids": ids_with(UNKNOWN_ROOT_STATUSES),
        "host_listed_root_ids": ids_with_context_host({STATUS_HOST_LISTED,
                                                       STATUS_HOST_EDITOR_TAB}),
        "roots": roots,
        "provenance": provenance,
        "claims": {
            "source_axis": (
                "a direct kind-1 roster entry in a block the selected source mode normalizes "
                "to a category row, whose availability rule lists it at the supplied "
                "(month, year), is a native source purchase root candidate. A formation "
                "without its own entry is not a native purchase root; ancestor contexts are "
                "conversion data only"),
            "host_axis": (
                "host_listed/host_editor_tab means the mapped host branch's static mask lists "
                "the name-mapped host category; it is a host listing condition on the mapped "
                "pair, not a runtime-ready ported unit"),
            "selection_modes": (
                "selection_mode=context (default) selects every root that keeps a context, "
                "inherited conversion contexts included; it is a deployability/conversion "
                "selection, not a 'directly purchasable' claim. selection_mode="
                f"{SELECTION_DIRECT_PURCHASE} selects only roots with native_purchase_eligible "
                "is True under the selected source mode, the availability date and the "
                "--source-context filter. Neither mode widens an empty selection"),
            "schema_contract": (
                "consumers take 'selected_root_ids' as the closure root input: the subset of "
                "the request set selected by selection_mode after the explicit --source-context "
                "filter. An empty selection is a legitimate result and nothing widens it back "
                "to 'requested_root_ids' or to 'all rows'; bypassing the purchase filter is an "
                "explicit --roots action. The derived id lists are per-axis facts and never "
                "substitutes"),
            "not_claimed": [
                "a source title -> host title purchase rule beyond the caller-supplied "
                "side->branch map",
                "any source side identity inferred from the descriptor/alias tail of the "
                "source capture",
                "which mode (current or legacy) a given UI path passes to FUN_00589370",
                "the host date filter for source records (the host consumer reads host roster "
                "records; source records are not substituted for them)",
                "a proven count of 'purchasable' units: candidate lists are entry, mode and "
                "date facts",
            ],
        },
    }


# ---------------------------------------------------------------------------
# purchase_status domain of the pack projection
#
# The projection itself lives in ``purchase_catalog.project_purchase_documents``
# (entries document + single-cell fields + report, one implementation).  These
# status values stay here because they are the vocabulary of the classifier's
# per-context facts that the projection reports verbatim.
# ---------------------------------------------------------------------------
SOURCE_DIRECT_PURCHASABLE = "source_direct_purchasable"
SOURCE_DIRECT_OUT_OF_WINDOW = "source_direct_out_of_window"
SOURCE_DIRECT_UNDETERMINED = "source_direct_undetermined"
SOURCE_INHERITED_DEPLOYABLE = "source_inherited_deployable"
SOURCE_INHERITED_OUT_OF_WINDOW = "source_inherited_out_of_window"
SOURCE_INHERITED_UNDETERMINED = "source_inherited_undetermined"
SOURCE_INELIGIBLE = "source_ineligible"


def build_classifier_inputs(*,
                            formations: List[Dict[str, Any]],
                            roster_document: Dict[str, Any],
                            category_document: Dict[str, Any],
                            host_flags_document: Optional[Dict[str, Any]],
                            source_flags_document: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Validate one set of table documents, however it was obtained.

    Both input modes funnel through this function, so the classifier, the row
    domain checks and the flag-row filtering are the same for a PE read and for
    an explicit captured document.
    """
    if not isinstance(formations, list):
        raise ValueError("formations must be a list of normalized formation rows")
    category_doc = category_document
    tables = category_doc.get("tables") if isinstance(category_doc, dict) else None
    if not isinstance(tables, dict):
        tables = {name: {"rows": category_doc[name]} for name in ("source", "host")
                  if name in category_doc}
    source_rows = [dict(row, row=int(row["row"]), name=str(row.get("name") or "").strip())
                   for row in tables["source"]["rows"]]
    host_rows = [dict(row, row=int(row["row"]), name=str(row.get("name") or "").strip())
                 for row in tables["host"]["rows"]]
    source_row_count = int(tables["source"].get("row_count") or len(source_rows))
    host_row_count = int(tables["host"].get("row_count") or len(host_rows))
    for label, rows, count in (("source", source_rows, source_row_count),
                               ("host", host_rows, host_row_count)):
        missing = [row for row in range(1, count + 1)
                   if row not in {int(item["row"]) for item in rows}]
        if missing:
            raise ValueError(
                f"{label} category table records lack the declared row(s) {missing}; the "
                "row count and the row list must agree (a position is never inferred)")
    loaded_source_flags: Optional[Dict[str, Dict[int, int]]] = None
    ignored_source_flag_rows = 0
    if source_flags_document is not None:
        loaded_source_flags, ignored_source_flag_rows = _load_source_flags(
            source_flags_document, source_row_count)
    return {
        "formations": formations,
        "roster": _index_roster(roster_document),
        "source_rows": source_rows,
        "source_row_count": source_row_count,
        "host_rows": host_rows,
        "host_row_count": host_row_count,
        "host_flags": (_load_host_flags(host_flags_document, host_row_count)
                       if host_flags_document is not None else None),
        "source_flags": loaded_source_flags,
        "ignored_source_flag_rows": ignored_source_flag_rows,
        "inputs_provenance": None,
    }


def _host_flags_from_category_document(document: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Inline host branch availability block of a category-table capture, if any.

    ``aio.cmx2.category-table-capture.v1`` may carry
    ``tables.host.branch_category_flags`` from the same read as the category
    rows.  It is the same DAT_00C61EB4 evidence, so it is used as the host
    masks in capture mode instead of requiring a second file.
    """
    tables = document.get("tables") if isinstance(document, dict) else None
    host = tables.get("host") if isinstance(tables, dict) else None
    flags = host.get("branch_category_flags") if isinstance(host, dict) else None
    if isinstance(flags, dict) and flags.get("branches"):
        return flags
    return None


def validate_input_mode(*,
                        source_exe: Optional[Path],
                        host_exe: Optional[Path],
                        roster_capture: Optional[Path],
                        category_tables: Optional[Path],
                        source_branch_flags: Optional[Path],
                        host_branch_flags: Optional[Path],
                        side_branch_map: Optional[str],
                        source_mode: str,
                        month: int = 0,
                        year: int = 1,
                        category_tables_option: str = "--category-tables") -> str:
    """Enforce the mutually exclusive input contract; return ``"pe"`` or ``"capture"``.

    This is the one validation every caller runs (purchase_roots CLI,
    pack_builder CLI, import stage), so a mixed or incomplete input set fails
    the same way everywhere instead of falling back to one mode.  The host
    mask pairing in capture mode is completed by ``resolve_purchase_inputs``,
    which is the only place that knows whether the category capture carries
    the inline branch flags.
    """
    pe_mode = source_exe is not None
    capture_mode = roster_capture is not None or category_tables is not None
    if source_mode not in (SOURCE_MODE_CURRENT, SOURCE_MODE_LEGACY):
        raise SystemExit(
            f"source mode must be {SOURCE_MODE_CURRENT!r} or {SOURCE_MODE_LEGACY!r}, "
            f"got {source_mode!r}; the classifier branches on these two values only, so "
            "any other value would fall through to the legacy key resolution")
    if pe_mode != (host_exe is not None):
        raise SystemExit("--source-exe and --host-exe are a pair: the static purchase "
                         "tables of both titles are read together")
    if (roster_capture is None) != (category_tables is None):
        raise SystemExit(f"--roster-capture and {category_tables_option} are a pair: the "
                         "source ownership table and the two category tables are needed "
                         "together")
    if pe_mode and capture_mode:
        raise SystemExit("PE table input and captured table documents are mutually "
                         "exclusive: supply --source-exe/--host-exe OR "
                         f"--roster-capture/{category_tables_option}, never both")
    if pe_mode and (source_branch_flags is not None or host_branch_flags is not None):
        raise SystemExit("--source-branch-flags/--host-branch-flags are captured-table "
                         "inputs; with --source-exe/--host-exe the masks are read from the "
                         "executables, and a captured file is not mixed in")
    if not pe_mode and not capture_mode:
        raise SystemExit("supply the static purchase inputs: --source-exe/--host-exe "
                         "(read from the analyzed PEs) or --roster-capture/"
                         f"{category_tables_option} (explicit captured documents)")
    if not pe_mode:
        if source_mode == SOURCE_MODE_LEGACY and source_branch_flags is None:
            raise SystemExit("--source-mode legacy resolves block keys through the source "
                             "side flags; supply --source-branch-flags (rows 1..row_count) "
                             "or use --source-exe")
        if source_mode != SOURCE_MODE_LEGACY and source_branch_flags is not None:
            raise SystemExit("--source-branch-flags is only read with --source-mode "
                             "legacy; current mode (mode == 0) does not consult the source "
                             "flags")
        if side_branch_map is None and host_branch_flags is not None:
            raise SystemExit("--side-branch-map and --host-branch-flags are a pair in "
                             "capture mode: host adaptation is only computed with both; "
                             "omit both to keep the source axis standalone")
    if month < 0 or year < 0:
        raise SystemExit("--month/--year are raw native unsigned context fields; negative "
                         "values are not a valid native encoding")
    return "pe" if pe_mode else "capture"


def resolve_purchase_inputs(*,
                            formations: List[Dict[str, Any]],
                            source_exe: Optional[Path],
                            host_exe: Optional[Path],
                            roster_capture: Optional[Path],
                            category_tables: Optional[Path],
                            source_branch_flags: Optional[Path],
                            host_branch_flags: Optional[Path],
                            side_branch_map: Optional[str],
                            source_mode: str,
                            month: int = 0,
                            year: int = 1,
                            category_tables_option: str = "--category-tables") -> Dict[str, Any]:
    """Load the classifier inputs from exactly one input mode.

    ``formations`` is the caller's normalized formation list (the CLI reads it
    from ``--formations-doc``; pack_builder passes the effective in-memory rows
    it is already packing), so both callers classify the same documents and no
    second classification path exists.  The returned inputs carry
    ``side_branch_map`` (parsed, possibly empty), the loaded tables and their
    provenance.
    """
    mode = validate_input_mode(
        source_exe=source_exe, host_exe=host_exe,
        roster_capture=roster_capture, category_tables=category_tables,
        source_branch_flags=source_branch_flags, host_branch_flags=host_branch_flags,
        side_branch_map=side_branch_map, source_mode=source_mode,
        month=month, year=year, category_tables_option=category_tables_option)
    if mode == "pe":
        for option, path in (("--source-exe", source_exe), ("--host-exe", host_exe)):
            if not Path(path).is_file():
                raise SystemExit(f"{option} is missing: {path}")
        from purchase_static_tables import read_static_inputs  # local import: PE only
        static = read_static_inputs(
            source_exe,
            host_exe,
            read_source_flags=source_mode == SOURCE_MODE_LEGACY,
            read_host_flags=side_branch_map is not None)
        inputs = build_classifier_inputs(
            formations=formations,
            roster_document=static["roster"],
            category_document=static["category_tables"],
            host_flags_document=static["host_branch_flags"],
            source_flags_document=static["source_branch_flags"])
        inputs["inputs_provenance"] = static["provenance"]
    else:
        for option, path in (("--roster-capture", roster_capture),
                             (category_tables_option, category_tables),
                             ("--source-branch-flags", source_branch_flags),
                             ("--host-branch-flags", host_branch_flags)):
            if path is not None and not Path(path).is_file():
                raise SystemExit(f"{option} is missing: {path}")
        category_document = _load_json(category_tables)
        inline_host_flags = _host_flags_from_category_document(category_document)
        if side_branch_map is not None and host_branch_flags is None \
                and inline_host_flags is None:
            raise SystemExit(
                "--side-branch-map needs host branch availability evidence: pass "
                "--host-branch-flags or a --category-tables capture that carries "
                "tables.host.branch_category_flags")
        host_flags_document = (_load_json(host_branch_flags)
                               if host_branch_flags is not None else inline_host_flags)
        inputs = build_classifier_inputs(
            formations=formations,
            roster_document=_load_json(roster_capture),
            category_document=category_document,
            host_flags_document=host_flags_document,
            source_flags_document=(_load_json(source_branch_flags)
                                   if source_branch_flags is not None else None))
        inputs["inputs_provenance"] = {
            "mode": "capture",
            "files": {
                "roster_capture": str(roster_capture),
                "category_tables": str(category_tables),
                "source_branch_flags": (str(source_branch_flags)
                                        if source_branch_flags is not None else None),
                "host_branch_flags": (str(host_branch_flags)
                                      if host_branch_flags is not None else None),
                "host_branch_flags_source": (
                    "explicit_file" if host_branch_flags is not None else
                    ("category_capture_inline" if inline_host_flags is not None else None)),
            },
        }
    inputs["side_branch_map"] = _parse_side_branch_map(side_branch_map)
    return inputs


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Select CMBS purchase roots from the analyzed executables or from "
        "explicit captured native evidence (source roster axis + explicit host "
        "adaptation axis)")
    parser.add_argument("--formations-doc", type=Path, required=True,
                        help="normalized formation rows (list), e.g. db/formations/cmbs.json")
    parser.add_argument("--source-exe", type=Path, default=None,
                        help="normal PE mode: cmbs_unpacked.exe; the source ownership, "
                        "source category and (legacy mode) source mask tables are read "
                        "from it; requires --host-exe")
    parser.add_argument("--host-exe", type=Path, default=None,
                        help="normal PE mode: CM Shock Force 2.exe; the host category and "
                        "(with --side-branch-map) host mask tables are read from it; "
                        "requires --source-exe")
    parser.add_argument("--roster-capture", type=Path, default=None,
                        help="explicit offline evidence mode: source ownership table "
                        "capture (blocks of (side, category) with kind-1 formation "
                        "entries); requires --category-tables and excludes the PEs")
    parser.add_argument("--category-tables", type=Path, default=None,
                        help="explicit offline evidence mode: source/host category table "
                        "capture (rows with name text and match_key_0x18); requires "
                        "--roster-capture and excludes the PEs")
    parser.add_argument("--source-mode", choices=(SOURCE_MODE_CURRENT, SOURCE_MODE_LEGACY),
                        default=SOURCE_MODE_CURRENT,
                        help="native FUN_005CF5D0 mode: 'current' = mode 0, block[1] is a "
                        "1-based row; 'legacy' = mode != 0, block[1] is a table +0x18 key "
                        "resolved with the source side masks (read from --source-exe, or "
                        "from --source-branch-flags in capture mode)")
    parser.add_argument("--source-branch-flags", type=Path, default=None,
                        help="capture mode only: source DAT_00C4EA54 capture, rows "
                        "1..row_count only; required by --source-mode legacy and rejected "
                        "otherwise")
    parser.add_argument("--host-branch-flags", type=Path, default=None,
                        help="capture mode only: host DAT_00C61EB4 capture, 1-based row "
                        "indexing; required together with --side-branch-map")
    parser.add_argument("--side-branch-map", type=str, default=None,
                        help="explicit evidence-backed source side -> host branch pairs, "
                        "'0=0,1=1' form; without it every host adaptation is "
                        "host_context_unresolved (numeric identity of the two domains "
                        "is never assumed). In PE mode the host masks are read from "
                        "--host-exe when this is present")
    parser.add_argument("--month", type=int, default=0,
                        help="raw native context month (ctx+0x30), compared verbatim and "
                        "inclusively against the record month field; no epoch conversion")
    parser.add_argument("--year", type=int, default=1,
                        help="raw native context year (ctx+0x2C), compared verbatim; first "
                        "record year 0 is the unconditional/empty sentinel, not a date")
    parser.add_argument("--source-context", type=str, default=None,
                        help="explicit native context filter, 'side:categoryRow' pairs "
                        "(comma separated, row 1-based); only each root's own contexts are "
                        "filtered, never another root's")
    parser.add_argument("--declared-formations", type=str, default=None,
                        help="exact requested roots: comma-separated ids, @file or [json]; "
                        "the output contains exactly these formations, children included")
    parser.add_argument("--direct-purchase-only", action="store_true",
                        help="select only roots the source purchase tree lists "
                        "(native_purchase_eligible is True) under --source-mode, "
                        "(month, year) and --source-context; inherited conversion "
                        "contexts are excluded. Without the flag every root keeping a "
                        "context is selected")
    parser.add_argument("--output", type=Path, required=True,
                        help="output path for the aio.purchase-roots.v2 document")
    args = parser.parse_args(argv)

    formations = _load_json(args.formations_doc)
    if not isinstance(formations, list):
        raise ValueError(f"formations document {args.formations_doc} must be a list")
    inputs = resolve_purchase_inputs(
        formations=formations,
        source_exe=args.source_exe,
        host_exe=args.host_exe,
        roster_capture=args.roster_capture,
        category_tables=args.category_tables,
        source_branch_flags=args.source_branch_flags,
        host_branch_flags=args.host_branch_flags,
        side_branch_map=args.side_branch_map,
        source_mode=args.source_mode,
        month=args.month,
        year=args.year)
    declared: Optional[List[int]] = None
    if args.declared_formations is not None:
        text = args.declared_formations.strip()
        if text.startswith("@"):
            raw = _load_json(Path(text[1:]))
        elif text.startswith("["):
            raw = json.loads(text)
        else:
            raw = [chunk for chunk in text.split(",") if chunk.strip()]
        declared = [int(str(v).strip()) for v in raw]

    document = classify_roots(formations=inputs["formations"],
                              roster=inputs["roster"],
                              source_rows=inputs["source_rows"],
                              source_row_count=inputs["source_row_count"],
                              host_rows=inputs["host_rows"],
                              host_row_count=inputs["host_row_count"],
                              source_mode=args.source_mode,
                              source_flags=inputs["source_flags"],
                              side_branch_map=inputs["side_branch_map"],
                              host_flags=inputs["host_flags"],
                              month=args.month,
                              year=args.year,
                              declared_ids=declared,
                              source_contexts=_parse_source_contexts(args.source_context),
                              selection=(SELECTION_DIRECT_PURCHASE
                                         if args.direct_purchase_only
                                         else SELECTION_CONTEXT),
                              inputs_provenance=inputs["inputs_provenance"])
    document["provenance"]["source_branch_flag_rows_outside_table"] = \
        inputs["ignored_source_flag_rows"]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(document, f, indent=1)
    print(f"[purchase_roots] mode={document['mode']} source_mode={document['source_mode']} "
          f"selection={document['selection_mode']} "
          f"roots={len(document['roots'])} selected={len(document['selected_root_ids'])} "
          f"native_candidates={len(document['native_purchase_root_candidate_ids'])} "
          f"inherited_context={len(document['inherited_context_root_ids'])} "
          f"not_listed={len(document['not_listed_in_selected_mode_ids'])} "
          f"unknown={len(document['unknown_root_ids'])} "
          f"host_listed={len(document['host_listed_root_ids'])} "
          f"context_excluded={len(document['context_excluded_root_ids'])} -> {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
