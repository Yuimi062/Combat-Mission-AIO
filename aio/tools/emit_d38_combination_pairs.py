#!/usr/bin/env python3
"""Publish the source two-row weapon combination behind each private D38 row.

The native Gun constructor (``FUN_005b6f60``) stores a primary row index at
``object+0x5C`` and a secondary row index at ``object+0x60``; the secondary is
non-zero only when the resolved selector sits in the combination region of the
0xC-stride alias table.  The corresponding source evidence is the captured
native two-row route: one input selector whose combination record names a
primary and a secondary primary-table row.

A private D38 row carries its own selector and, through that selector, the
primary row it points at; it carries nothing for the secondary.  This module
publishes the pair, per emitted private D38 row, in the same identity domain
the constructor stores: primary-table logical ordinals.  It refuses to invent
a pair: a selector without a captured route, a route whose primary row is not
the row this D38 payload already points at, or a secondary row that has no
published private identity all block that row with the reason named.

Inputs are existing capture/binding documents; nothing here runs the game,
touches a binary or writes a pack.
"""
from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

AIO_ROOT = Path(__file__).resolve().parents[1]

SCHEMA = "aio.private-d38-combination-pairs.v1"
PAYLOAD_TAG_BASE = 0x8000
PAYLOAD_TAG_SHIFT_ORDINAL = 118
# Native selectors stop at 0x84 (`FUN_005b6980 CMP EDI,0x84`); a combination
# identity inside that range would be read as a native selector.
NATIVE_SELECTOR_MAX = 0x84
# The constructor writes the alias row's second dword at object+0x60 and zero
# below the combination boundary; that boundary is a property of the host
# table, not of a display name.
HOST_COMBINATION_BOUNDARY = 0x77


def _load(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def source_routes(routes_doc: Dict[str, Any]) -> Dict[int, Dict[str, Any]]:
    """Return input selector -> captured source route, keeping every captured route.

    A captured route either names a second primary row (the two-row combination)
    or states a zero second row (a single-primary route).  Both are captured
    facts and are kept distinct: a selector the capture never reached is not the
    same thing as a captured route that says "no secondary", so the caller must
    never fold the unknown case into the zero case.
    """
    domain = (routes_doc.get("domains") or {}).get("source") or {}
    routes = domain.get("routes")
    if not routes:
        raise ValueError("source primary route capture has no routes")
    table = {}
    for route in routes:
        selector = route.get("input_selector")
        secondary = route.get("secondary_primary_index")
        status = route.get("status")
        if not isinstance(selector, int):
            raise ValueError("route without an integer input selector")
        if not isinstance(secondary, int) or secondary < 0:
            raise ValueError(f"selector {selector}: route has no integer secondary row")
        if secondary:
            if status != "CAPTURED_NATIVE_TWO_ROW_COMBINATION_ROUTE":
                raise ValueError(
                    f"selector {selector}: a secondary row is captured without the "
                    "two-row combination status")
        elif status != "CAPTURED_NATIVE_ROW_INDEX_ROUTE":
            raise ValueError(
                f"selector {selector}: a zero secondary row is captured without the "
                "single-row route status")
        if selector in table:
            raise ValueError(f"selector {selector}: duplicate source route")
        table[selector] = route
    return table


def published_rows(bindings: Dict[str, Any]) -> Dict[int, Dict[str, Any]]:
    """Return source primary index -> published private row identity."""
    rows = bindings.get("rows")
    if not rows:
        raise ValueError("primary row bindings have no rows")
    out = {}
    for row in rows:
        index = row.get("source_primary_index")
        target = row.get("target") or {}
        if not isinstance(index, int):
            raise ValueError("binding without an integer source primary index")
        if target.get("kind") != "private_row":
            out[index] = {"kind": target.get("kind"), "identity": None}
            continue
        out[index] = {
            "kind": "private_row",
            "logical_ordinal": target.get("logical_ordinal"),
            "persistent_key": target.get("target_persistent_key"),
            "payload_ordinal": target.get("payload_ordinal"),
            "resolution": row.get("resolution"),
        }
    return out


def payload_tag_for(ordinal: int) -> int:
    return PAYLOAD_TAG_BASE | (ordinal - PAYLOAD_TAG_SHIFT_ORDINAL)


def load_codec(path: Optional[Path]) -> Dict[str, Any]:
    """Read the published combination-identity codec.

    The factories of this pack resolve a D38 payload's ``+0x00`` to one private
    primary row, so a plain row and a combination row that point at the same
    primary row are indistinguishable at run time unless the combination row
    carries its own identity value.  The codec fixes that value's band; it is
    published by the middleware owner, not inferred here.

    The band must stay outside the two other ``+0x00`` domains: the private
    primary tag shape (high word 0 or 0xFFFF with a low word of at least
    0x8000) and the native selector range (up to 0x84).  Collision with the
    tags this run actually emits is checked in ``build_pairs`` against the real
    published rows, not against a formula here.
    """
    if path is None:
        return {}
    doc = _load(path)
    if doc.get("schema") != "aio.cmsf2.combination-selector-codec.v1":
        raise ValueError(f"{path} is not aio.cmsf2.combination-selector-codec.v1")
    base = doc.get("combination_identity_base")
    base_hex = doc.get("combination_identity_base_hex")
    stride = doc.get("combination_identity_stride")
    count = doc.get("combination_identity_count")
    if isinstance(base_hex, str):
        try:
            hex_value = int(base_hex, 0)
        except ValueError:
            raise ValueError(f"combination identity base hex is not a number: {base_hex!r}")
        if base is None:
            base = hex_value
        elif base != hex_value:
            raise ValueError(
                "combination identity base is inconsistent: decimal/base field 0x%08X "
                "(%d) and base_hex %r disagree; the band must be published with one value"
                % (base, base, base_hex))
    if not all(isinstance(value, int) for value in (base, stride, count)):
        raise ValueError("combination identity codec needs integer base/stride/count")
    if stride < 1 or count < 1:
        raise ValueError("combination identity codec has an empty band")
    for index in range(count):
        value = base + stride * index
        high, low = value & 0xFFFF0000, value & 0xFFFF
        if high in (0, 0xFFFF0000) and low >= PAYLOAD_TAG_BASE:
            raise ValueError(
                "combination identity 0x%08X is inside the private primary tag shape "
                "(high word 0 or 0xFFFF, low word >= 0x8000)" % value)
        if value <= NATIVE_SELECTOR_MAX:
            raise ValueError(
                "combination identity 0x%08X is inside the native selector range (<= 0x%X)"
                % (value, NATIVE_SELECTOR_MAX))
    out = dict(doc)
    out["combination_identity_base"] = base
    return out


def combination_identity(codec: Dict[str, Any], pair_index: int) -> Optional[int]:
    if not codec:
        return None
    base = codec["combination_identity_base"]
    stride = codec["combination_identity_stride"]
    count = codec["combination_identity_count"]
    if not 0 <= pair_index < count:
        raise ValueError(f"pair index {pair_index} is outside the published codec band")
    return base + stride * pair_index


def build_pairs(d38_doc: Dict[str, Any], routes_doc: Dict[str, Any],
                bindings: Dict[str, Any], codec: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    codec = codec or {}
    routes = source_routes(routes_doc)
    identity = published_rows(bindings)
    rows_out: List[Dict[str, Any]] = []
    unresolved: List[Dict[str, Any]] = []
    seen = set()
    private_rows = d38_doc.get("private_d38_rows") or []
    if not private_rows:
        raise ValueError("private D38 document has no private_d38_rows")
    # Pair index is assigned over the distinct published (primary, secondary) ordinal
    # pairs, so the same combination always receives the same identity value and two
    # different combinations never share one.
    published_pairs: List[Tuple[int, int]] = []
    for row in private_rows:
        selector = row.get("source_selector")
        route = routes.get(selector) if isinstance(selector, int) else None
        if not route or not route["secondary_primary_index"]:
            continue
        primary = identity.get(route["primary_index"]) or {}
        secondary = identity.get(route["secondary_primary_index"]) or {}
        if primary.get("kind") == "private_row" and secondary.get("kind") == "private_row":
            published_pairs.append((int(primary["logical_ordinal"]),
                                    int(secondary["logical_ordinal"])))
    pair_index_of = {key: index for index, key in enumerate(sorted(set(published_pairs)))}
    # The identity band must not collide with a tag this run really publishes for a
    # single-primary row.  Compute that set from the actual published rows instead of
    # comparing the band against a formula derived from a different domain.
    single_primary_tags = set()
    for row in private_rows:
        selector = row.get("source_selector")
        route = routes.get(selector) if isinstance(selector, int) else None
        if not route or route["secondary_primary_index"]:
            continue
        primary = identity.get(route["primary_index"]) or {}
        if primary.get("kind") == "private_row" and primary.get("logical_ordinal") is not None:
            single_primary_tags.add(payload_tag_for(int(primary["logical_ordinal"])))
        observed = struct.unpack_from("<I", bytes.fromhex(row["payload_hex"]), 0x00)[0]
        single_primary_tags.add(observed)
    if codec:
        band = {combination_identity(codec, index)
                for index in range(codec["combination_identity_count"])}
        collisions = sorted(single_primary_tags & band)
        if collisions:
            raise ValueError(
                "combination identity band collides with tags this run publishes for "
                "single-primary D38 rows: %s" % ", ".join("0x%08X" % value
                                                          for value in collisions))
    for row in private_rows:
        reference = row.get("reference")
        payload = bytes.fromhex(row.get("payload_hex") or "")
        if len(payload) != 0x34:
            raise ValueError(f"{reference}: private D38 payload is not 0x34 bytes")
        selector = row.get("source_selector")
        primary_tag = struct.unpack_from("<I", payload, 0x00)[0]
        base = {
            "d38_reference": reference,
            "source_d38_id": row.get("source_d38_id"),
            "source_selector": selector,
            "primary_payload_tag": primary_tag,
            "primary_payload_tag_hex": "0x%08X" % primary_tag,
        }
        route = routes.get(selector) if isinstance(selector, int) else None
        if route is None:
            # The captured route table never reached this selector.  That is not
            # evidence of "no secondary": the row's second slot is unknown, so the
            # row is blocked instead of being published with a fabricated zero.
            # The key is the private D38 reference, so the ordinary 0x46000000
            # row that points at the same primary row as a combination row is a
            # different identity and is never given that row's secondary.
            reasons = ["no captured source selector route for selector %r; the row's "
                       "second primary slot is unknown, so no +0x60 value is published"
                       % (selector,)]
            rows_out.append({
                **base, "binding_mode": "UNCAPTURED_SELECTOR_ROUTE",
                "gun_object_stores": {"plus_0x5C": None, "plus_0x60": None},
                "status": "BLOCKED_UNCAPTURED_SELECTOR_ROUTE",
                "blocked_reasons": reasons})
            unresolved.append({**base, "reasons": reasons})
            continue
        if reference in seen:
            raise ValueError(f"{reference}: duplicate private D38 reference")
        seen.add(reference)
        primary_src = route["primary_index"]
        secondary_src = route["secondary_primary_index"]
        primary = identity.get(primary_src) or {}
        secondary = identity.get(secondary_src) or {} if secondary_src else {}
        problems = []
        if primary.get("kind") != "private_row":
            problems.append(f"primary source row {primary_src} has no published private row")
        if secondary_src and secondary.get("kind") != "private_row":
            problems.append(f"secondary source row {secondary_src} has no published private row")
        if not problems:
            expected_tag = payload_tag_for(int(primary["logical_ordinal"]))
            if primary_tag != expected_tag:
                problems.append(
                    "the D38 payload points at primary tag 0x%08X but this selector's "
                    "captured primary row is published as 0x%08X" % (primary_tag, expected_tag))
        entry = {
            **base,
            "binding_mode": ("SOURCE_TWO_ROW_COMBINATION_ROUTE" if secondary_src
                             else "SOURCE_SINGLE_PRIMARY_ROUTE"),
            "route_status": route.get("status"),
            "primary": {
                "source_primary_index": primary_src,
                "logical_ordinal": primary.get("logical_ordinal"),
                "persistent_key": primary.get("persistent_key"),
                "payload_ordinal": primary.get("payload_ordinal"),
                "payload_tag": (payload_tag_for(int(primary["logical_ordinal"]))
                                if primary.get("logical_ordinal") is not None else None),
                "payload_tag_hex": ("0x%08X" % payload_tag_for(int(primary["logical_ordinal"]))
                                    if primary.get("logical_ordinal") is not None else None),
            },
            "secondary": ({
                "source_primary_index": secondary_src,
                "logical_ordinal": secondary.get("logical_ordinal"),
                "persistent_key": secondary.get("persistent_key"),
                "payload_ordinal": secondary.get("payload_ordinal"),
                "payload_tag": (payload_tag_for(int(secondary["logical_ordinal"]))
                                if secondary.get("logical_ordinal") is not None else None),
                "payload_tag_hex": ("0x%08X" % payload_tag_for(int(secondary["logical_ordinal"]))
                                    if secondary.get("logical_ordinal") is not None else None),
                "requires_private_primary_row": True,
            } if secondary_src else {
                "source_primary_index": 0,
                "logical_ordinal": 0,
                "captured_zero": True,
                "note": ("the captured source route states a zero second row for this "
                         "selector; the native constructor stores +0x60 = 0 for it"),
            }),
            "gun_object_stores": {
                "domain": "primary-table logical ordinal",
                "plus_0x5C": primary.get("logical_ordinal"),
                "plus_0x60": (secondary.get("logical_ordinal") if secondary_src else 0),
            },
        }
        if secondary_src:
            entry["source_combination_record"] = {
                "raw_hex": route.get("combination_raw_hex"),
                "address": route.get("combination_address"),
                "native_key_stream_fragments": route.get("native_key_stream_fragments"),
            }
            if not problems:
                key = (int(primary["logical_ordinal"]), int(secondary["logical_ordinal"]))
                identity_value = combination_identity(codec, pair_index_of[key])
                if identity_value is None:
                    problems.append(
                        "no combination identity codec is published, so this row would keep "
                        "the plain payload tag 0x%08X of primary row %d and become "
                        "indistinguishable from an ordinary row pointing at the same primary"
                        % (payload_tag_for(key[0]), key[0]))
                else:
                    entry["combination_identity"] = {
                        "value": identity_value,
                        "value_hex": "0x%08X" % identity_value,
                        "pair_index": pair_index_of[key],
                        "d38_payload_plus_0x00_before": primary_tag,
                        "d38_payload_plus_0x00_before_hex": "0x%08X" % primary_tag,
                        "d38_payload_plus_0x00_after": identity_value,
                        "d38_payload_plus_0x00_after_hex": "0x%08X" % identity_value,
                        "replaces_plain_primary_tag": payload_tag_for(key[0]),
                        "replaces_plain_primary_tag_hex": "0x%08X" % payload_tag_for(key[0]),
                        "source_selector_retained": True,
                    }
        if problems:
            entry["status"] = "BLOCKED_COMBINATION_IDENTITY"
            entry["blocked_reasons"] = problems
            unresolved.append({**base, "reasons": problems,
                               "primary_source_index": primary_src,
                               "secondary_source_index": secondary_src})
        else:
            entry["status"] = ("PUBLISHED_COMBINATION_PAIR" if secondary_src
                               else "PUBLISHED_SINGLE_PRIMARY_ROUTE")
        rows_out.append(entry)
    combination_rows = [row for row in rows_out
                        if row["binding_mode"] == "SOURCE_TWO_ROW_COMBINATION_ROUTE"]
    pair_entries = []
    by_identity: Dict[str, List[Dict[str, Any]]] = {}
    for row in combination_rows:
        if row["status"] != "PUBLISHED_COMBINATION_PAIR":
            continue
        value = row["combination_identity"]["value"]
        by_identity.setdefault(value, []).append(row)
    for value in sorted(by_identity):
        # One identity per distinct (primary, secondary) pair.  Several selectors may
        # legitimately resolve to the same pair; they share one identity value and are
        # named together.  Two different pairs never share an identity, and a single
        # primary row may appear in several pairs with different secondaries.
        members = by_identity[value]
        lead = members[0]
        pairs_in_members = {(member["primary"]["logical_ordinal"],
                             member["secondary"]["logical_ordinal"]) for member in members}
        if len(pairs_in_members) != 1:
            raise ValueError(
                "combination identity %s is attached to more than one (primary, secondary) "
                "pair: %s" % (value, sorted(pairs_in_members)))
        pair_entries.append({
            "combination_identity": value,
            "combination_identity_hex": "0x%08X" % value,
            "pair_index": lead["combination_identity"]["pair_index"],
            "source_selectors": sorted({member["source_selector"] for member in members}),
            "primary_logical_ordinal": lead["primary"]["logical_ordinal"],
            "primary_persistent_key": lead["primary"]["persistent_key"],
            "secondary_logical_ordinal": lead["secondary"]["logical_ordinal"],
            "secondary_persistent_key": lead["secondary"]["persistent_key"],
            "d38_references": sorted(member["d38_reference"] for member in members),
        })
    identity_values = [entry["combination_identity"] for entry in pair_entries]
    if len(set(identity_values)) != len(identity_values):
        raise ValueError("combination identities are not unique across pairs")
    return {
        "schema": SCHEMA,
        "source_title": d38_doc.get("source_title") or "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "consumer": {
            "native_function": "FUN_005b6f60 (host Gun constructor)",
            "stores": ["object+0x5C = primary row logical ordinal",
                       "object+0x60 = secondary row logical ordinal, 0 when the selector "
                       "is below the combination boundary"],
            "boundary": "0x%X" % HOST_COMBINATION_BOUNDARY,
            "note": ("the alias row at 0x00AD8D28 + selector*0xC supplies the pair natively; "
                     "for a private selector the middleware must supply the same two values "
                     "instead of clearing +0x60"),
        },
        "identity_domain": {
            "primary_secondary": "primary-table logical ordinal (the row index the constructor stores)",
            "payload_tag": ("0x8000 | (logical ordinal - %d); a D38 payload +0x00 tag is this "
                            "domain, not a logical ordinal and not a Name index"
                            % PAYLOAD_TAG_SHIFT_ORDINAL),
            "combination_identity": ("a D38 payload +0x00 value from the published combination "
                                     "identity band; it is the only value that carries a "
                                     "pair, so an ordinary row pointing at the same primary "
                                     "row keeps its plain tag and is never given a secondary"),
            "persistent_key": "save/persistent key, not the row index",
        },
        "combination_codec": codec or None,
        "rows": rows_out,
        "pairs": pair_entries,
        "summary": {
            "private_d38_rows": len(rows_out),
            "combination_rows": len(combination_rows),
            "single_primary_rows": sum(1 for row in rows_out
                                       if row["binding_mode"] == "SOURCE_SINGLE_PRIMARY_ROUTE"),
            "uncaptured_route_rows": sum(1 for row in rows_out
                                         if row["binding_mode"] == "UNCAPTURED_SELECTOR_ROUTE"),
            "published_pairs": sum(1 for row in combination_rows
                                   if row["status"] == "PUBLISHED_COMBINATION_PAIR"),
            "blocked_pairs": sum(1 for row in combination_rows
                                 if row["status"] == "BLOCKED_COMBINATION_IDENTITY"),
            "distinct_pairs": len({(r["primary"]["logical_ordinal"],
                                    r["secondary"]["logical_ordinal"])
                                   for r in combination_rows
                                   if r["status"] == "PUBLISHED_COMBINATION_PAIR"}),
            "selectors_with_route": sorted(routes),
            "selectors_with_combination_route": sorted(
                selector for selector, route in routes.items()
                if route["secondary_primary_index"]),
        },
        "unresolved": unresolved,
        "limits": [
            "A selector the capture never reached is published as "
            "BLOCKED_UNCAPTURED_SELECTOR_ROUTE with no +0x60 value; it is not the same "
            "thing as a captured route that states a zero second row, which is published "
            "as SOURCE_SINGLE_PRIMARY_ROUTE with +0x60 = 0.",
            "Publishing the pair does not construct a Gun. The runtime object, its vtable, "
            "the alias-row path and the +0x60 name selector were not observed in a game "
            "process; this document is the offline conversion artifact.",
            "Logical ordinals are only valid for the same private primary allocation as the "
            "bindings input; re-running a producer with a different allocation changes them.",
        ],
    }


def migrate_combination_carrier(row: Dict[str, Any], entry: Dict[str, Any],
                                value: int, plain_tag: int) -> None:
    """Move a combination row's selector carriers onto the combination identity.

    The row's payload ``+0x00`` is not the only place that names the primary row:
    every ``target_selector`` / ``target_reference_value`` / resolution ``target``
    that still holds the plain single-primary tag is a second carrier, and a
    consumer that reads those first would map the row back to the plain primary
    and never reach the combination pair.  Only the rows this run publishes as
    pairs are touched; single-primary rows keep every field they had.
    """
    reference = row.get("reference")
    rewritten = 0

    def walk(node: Any) -> None:
        nonlocal rewritten
        if isinstance(node, dict):
            for key, current in list(node.items()):
                if key in ("target_selector", "target_reference_value") and current == plain_tag:
                    node[key] = value
                    node[key + "_hex"] = "0x%08X" % value
                    rewritten += 1
                elif (key == "target" and "target_primary_ordinal" in node
                      and current == plain_tag):
                    node["target"] = value
                    node["target_hex"] = "0x%08X" % value
                    node["combination_selector"] = value
                    node["status"] = "PRIVATE_COMBINATION_SELECTOR_REQUIRES_RESOLVER"
                    node["rule"] = (
                        "the carrier holds a combination identity; the runtime selector "
                        "resolver maps it to the captured primary+secondary pair, so the "
                        "plain single-primary tag is never written into this field")
                    rewritten += 1
            for current in list(node.values()):
                walk(current)
        elif isinstance(node, list):
            for current in node:
                walk(current)

    walk(row)
    if not rewritten:
        raise ValueError(
            "%s: no selector carrier declared the plain tag 0x%08X, so the migration "
            "target is unknown" % (reference, plain_tag))

    stale: List[str] = []

    def check(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for key, current in node.items():
                if key in ("target_selector", "target_reference_value") and current == plain_tag:
                    stale.append(path + "/" + key)
                if key == "target" and "target_primary_ordinal" in node and current == plain_tag:
                    stale.append(path + "/target")
                check(current, path + "/" + key)
        elif isinstance(node, list):
            for index, current in enumerate(node):
                check(current, path + "[%d]" % index)

    check(row, "row")
    if stale:
        raise ValueError(
            "%s: a single-primary carrier survived the migration: %s"
            % (reference, ", ".join(sorted(stale))))

    primary = entry.get("primary") or {}
    secondary = entry.get("secondary") or {}
    row["combination_selector_resolution"] = {
        "combination_identity": value,
        "combination_identity_hex": "0x%08X" % value,
        "replaces_plain_primary_tag": plain_tag,
        "primary": {key: primary.get(key) for key in
                    ("source_primary_index", "logical_ordinal", "persistent_key")},
        "secondary": ({key: secondary.get(key) for key in
                       ("source_primary_index", "logical_ordinal", "persistent_key")}
                      if secondary.get("logical_ordinal") else
                      {"logical_ordinal": 0, "captured_zero": True}),
        "note": ("the true primary/secondary identities stay here and in the pairs entry; "
                 "only the selector carrier moves to the combination identity"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--d38-rows", type=Path, required=True,
                        help="data/private_personnel_d40_crew_rows.json for the run")
    parser.add_argument("--routes", type=Path,
                        default=AIO_ROOT / "db/derived/equipment/primary_constructor_routes.json")
    parser.add_argument("--bindings", type=Path, required=True,
                        help="primary_native_row_bindings.json for the same run")
    parser.add_argument("--output", type=Path, required=True,
                        help="standalone pair document")
    parser.add_argument("--merge-into", type=Path, default=None,
                        help=("rewrite this private D38 row document in place with the same "
                              "rows/pairs under the top-level key "
                              "private_d38_combination_pairs, and write the published "
                              "combination identity into each published combination row's "
                              "payload +0x00; the pack ships that document verbatim, so the "
                              "loader reads both from the file it already opens"))
    parser.add_argument("--codec", type=Path, default=None,
                        help=("published combination identity codec "
                              "(aio.cmsf2.combination-selector-codec.v1); without it a "
                              "combination row cannot be distinguished from an ordinary row "
                              "that points at the same primary row, so the run blocks"))
    args = parser.parse_args()
    d38_document = _load(args.d38_rows)
    codec = load_codec(args.codec)
    result = build_pairs(d38_document, _load(args.routes), _load(args.bindings), codec)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=1) + "\n",
                           encoding="utf-8")
    print(json.dumps(result["summary"]))
    if result["unresolved"]:
        # A blocked row means the combination metadata would look complete while one
        # identity is unresolved.  Nothing is merged in that case: the pack must not
        # receive a pair document whose gaps are only visible in prose.
        already = []
        if codec:
            low = codec["combination_identity_base"]
            high = low + codec["combination_identity_stride"] * codec["combination_identity_count"]
            already = [item for item in result["unresolved"]
                       if isinstance(item.get("primary_payload_tag"), int)
                       and low <= item["primary_payload_tag"] < high]
        hint = ""
        if already and len(already) == len(result["unresolved"]):
            hint = ("; every blocked row already carries a combination identity in its payload, "
                    "so this input document is already migrated (or was left half-migrated by an "
                    "interrupted run). Produce a fresh plain D38 document and run once on that.")
        print(json.dumps({"merge": "refused", "blocked_rows": len(result["unresolved"]),
                          "hint": hint.strip("; ") or None}))
        return 2
    if args.merge_into is not None:
        merged = _load(args.merge_into)
        if merged.get("schema") != d38_document.get("schema"):
            raise ValueError("merge target is not the same D38 row document schema")
        if [row.get("reference") for row in merged.get("private_d38_rows") or []] != \
                [row.get("reference") for row in d38_document.get("private_d38_rows") or []]:
            raise ValueError(
                "merge target rows do not match the rows the pairs were computed from; the "
                "pair ordinals would be attached to different private rows")
        published = {row["d38_reference"]: row for row in result["rows"]
                     if row["status"] == "PUBLISHED_COMBINATION_PAIR"}
        for merged_row in merged.get("private_d38_rows") or []:
            entry = published.get(merged_row.get("reference"))
            if entry is None:
                continue
            payload = bytearray(bytes.fromhex(merged_row["payload_hex"]))
            value = int(entry["combination_identity"]["value"])
            before = int(entry["combination_identity"]["d38_payload_plus_0x00_before"])
            current = struct.unpack_from("<I", payload, 0x00)[0]
            if current != before:
                raise ValueError(
                    "%s: merge target payload +0x00 is 0x%08X but the pairs were computed "
                    "from 0x%08X" % (merged_row.get("reference"), current, before))
            struct.pack_into("<I", payload, 0x00, value)
            merged_row["payload_hex"] = payload.hex()
            migrate_combination_carrier(merged_row, entry, value, before)
        merged["private_d38_combination_pairs"] = {
            key: result[key] for key in
            ("schema", "identity_domain", "consumer", "combination_codec", "rows", "pairs",
             "summary", "unresolved", "limits")}
        args.merge_into.write_text(json.dumps(merged, ensure_ascii=False, indent=2) + "\n",
                                   encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())