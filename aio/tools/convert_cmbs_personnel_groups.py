#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Convert the CMBS type-5 squad / type-6 team families into host union rows.

The producer answers one question per source group: *which host runtime row
does this source record address, and what are its complete bytes?*

* A type-5 squad leaf addresses the host squad table (0x28-byte rows). The
  loader appends converted rows after the 125 native rows and resolves each
  formation leaf from its source squad id, so the route this producer publishes
  is a pre-resolution placeholder and the source identity is authoritative.
* A type-6 team leaf addresses the **same** 0x54 crew-template/team family the
  crew producer already merges (749 native rows). No second team table is
  created: the team rows are emitted into ``data/crew_template_rows.json`` in
  the same ``cmsf2-crew-template-merged-rows-v1`` shape the loader already
  consumes.
* A **pool crew** row (``--pool-crew-rows``) is a row of that same family
  reached through a converted vehicle pool slot instead of a type-tag 6 leaf
  (source ``FUN_0072C990`` preserves a positive ``node+0x18`` and
  ``FUN_0072E7F0`` case 4 reads it through ``FUN_0070B500``). The row is read
  with the same reader and relocated by the same rules, so it lands in the
  same union; only its route identity differs (``type_tag`` 4,
  ``reach = formation_type_tag_3_pool_slot``) and the owning
  ``(formation, pool slot, slot, count)`` references travel beside it. The raw
  pool value (250 / 94) is never written as a host crew row.

Nothing is derived from a name, a same-looking number or a default: every host
value is either carried verbatim from the source row, relocated through an
explicit typed binding, or reported as a blocker.

Typed relocations applied here
------------------------------

============================  ===============================================
source field                  host value
============================  ===============================================
squad +0x08 / +0x0C           prepared host Name index (``--name-namespace``)
squad +0x1C/+0x20/+0x24       ``0x4A000000|source_team_id`` reference tag
squad +0x00                   expected union row (native rows carry their index)
squad other words             verbatim
crew header +0x08 / +0x0C     prepared host Name index (``--name-namespace``)
crew header +0x04/+0x10/+0x14 verbatim
crew slot dword0              allocated private crew-definition reference
                              (``0x43000000|ordinal``) from
                              ``--private-crew-rows``; a native host row index
                              is only accepted when the allocator states one
crew slot dword1              verbatim seat value
crew +0x50                    never a source field; the loader writes union+1
============================  ===============================================

Dependencies the producer does not own
--------------------------------------

* ``allocate_private_d40_crew_rows.py`` must have allocated a private
  crew-definition row for every source SoldierTemplate a team or pool crew slot
  names (``--private-crew-rows``). A template with no allocated row is a
  blocker; a guessed ordinal is never written.
* ``materialize_cmbs_names.py`` must have prepared the Name namespace
  (``--name-namespace``) for every nonzero header Name index.

Outputs
-------

``--routes-out``            ``aio.cmx2.personnel-group-rows.v1`` for
                            ``pack_builder.py --personnel-groups``
``--squad-rows-out``        ``aio.cmx2.squad-union.v1`` = the pack's
                            ``data/squad_rows.json``
``--crew-template-rows-out`` merged ``cmsf2-crew-template-merged-rows-v1`` =
                            the pack's ``data/crew_template_rows.json``
                            (existing crew rows preserved verbatim + every
                            type-6 team row + every pool-reached crew row)
``--source-records-out``    static source rows and relocations for the record
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import source_group_records as groups  # noqa: E402

ROUTES_SCHEMA = "aio.cmx2.personnel-group-rows.v1"
SQUAD_ROWS_SCHEMA = "aio.cmx2.squad-union.v1"
CREW_TEMPLATE_ROWS_SCHEMA = "cmsf2-crew-template-merged-rows-v1"
PRIVATE_ROWS_SCHEMA = "aio.private-personnel-d40-crew-rows.v1"
NAME_NAMESPACE_SCHEMA = "aio.cmbs.name-namespace.v1"
ROLE_CATALOG_SCHEMA = "aio.cmx2.personnel-role-catalog.wave62.v1"

PRODUCER = "convert_cmbs_personnel_groups.py"
SOURCE_TITLE = groups.SOURCE_TITLE
TARGET_TITLE = groups.TARGET_TITLE

FIELD_RULES = {
    "squad.0x00": (
        "expected host union row (every native host squad row carries its own row index at "
        "+0x00; the loader keeps the payload byte-for-byte)"),
    "squad.0x04": "source 16-bit persisted token, checked unique against the 125 native tokens",
    "squad.0x08": "title-local Name index -> prepared host Name index",
    "squad.0x0C": "title-local Name index -> prepared host Name index",
    "squad.0x10": "source value carried verbatim (zero in every analyzed row)",
    "squad.0x14": "source value carried verbatim (zero in every analyzed row)",
    "squad.0x18": "source formation-type flag carried verbatim",
    "squad.0x1C": "team slot 0 -> 0x4A000000|source_team_id reference tag",
    "squad.0x20": "team slot 1 -> 0x4A000000|source_team_id reference tag",
    "squad.0x24": "team slot 2 -> 0x4A000000|source_team_id reference tag",
    "team.0x00": "source 16-bit persisted token, checked unique against the 749 native tokens",
    "team.0x04": (
        "source header dword carried verbatim; the only analyzed host comparison is == 0x1D "
        "and the source value lives in the same domain"),
    "team.0x08": "title-local Name index -> prepared host Name index",
    "team.0x0C": "title-local Name index -> prepared host Name index",
    "team.0x10": "source value carried verbatim (zero in every analyzed row)",
    "team.0x14": "source value carried verbatim (zero in every analyzed row)",
    "team.0x18": (
        "slot dword0 -> allocated private crew-definition reference "
        "(0x43000000|ordinal); the loader resolves the tag to the crew-definition union row"),
    "team.0x1C": "slot dword1 carried verbatim (seat value; copied to unit+0x130, default 5)",
    "team.0x50": "NOT a source field: the loader writes union_row + 1",
}


class ConvertError(Exception):
    """The inputs are missing, inconsistent, or cannot be relocated."""


def _load_json(path: Path, label: str) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            document = json.load(handle)
    except OSError as exc:
        raise ConvertError(f"cannot read {label} {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ConvertError(f"{label} {path} is not valid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise ConvertError(f"{label} {path} is not a JSON object")
    return document


class NameNamespace:
    """Prepared source Name index -> host Name index (same rule as the crew producer)."""

    def __init__(self, document: Dict[str, Any]):
        if document.get("schema") != NAME_NAMESPACE_SCHEMA:
            raise ConvertError(
                f"name namespace schema must be {NAME_NAMESPACE_SCHEMA!r}, got "
                f"{document.get('schema')!r}")
        entries = document.get("entries")
        if not isinstance(entries, list):
            raise ConvertError("name namespace carries no entries list")
        self.by_source: Dict[int, Dict[str, Any]] = {}
        for entry in entries:
            if not isinstance(entry, dict):
                raise ConvertError("name namespace entries must be objects")
            index = entry.get("source_index")
            if type(index) is not int:
                raise ConvertError("name namespace entry has no integer source_index")
            if index in self.by_source:
                raise ConvertError(f"name namespace repeats source index {index}")
            self.by_source[index] = entry

    def lookup(self, source_index: int) -> Tuple[int, str]:
        entry = self.by_source.get(source_index)
        if entry is None:
            raise ConvertError(
                f"source Name index {source_index} is absent from the prepared Name namespace")
        existing = entry.get("existing_host_name_index")
        if existing is not None:
            if type(existing) is not int or existing < 0:
                raise ConvertError(
                    f"source Name index {source_index} has a non-integer existing host index")
            return existing, "EXISTING_HOST_NAME"
        prepared = entry.get("prepared_host_index")
        if type(prepared) is not int or prepared < 0:
            raise ConvertError(
                f"source Name index {source_index} has no prepared host index")
        return prepared, "PREPARED_APPEND_NAME"


class PrivateCrewDefinitions:
    """The allocator's private crew-definition rows, keyed by source template."""

    def __init__(self, document: Optional[Dict[str, Any]]):
        self.provided = isinstance(document, dict)
        self.path = None
        self.by_template: Dict[int, Dict[str, Any]] = {}
        if document is None:
            return
        if document.get("schema") != PRIVATE_ROWS_SCHEMA:
            raise ConvertError(
                f"private crew rows schema must be {PRIVATE_ROWS_SCHEMA!r}, got "
                f"{document.get('schema')!r}")
        rows = document.get("private_crew_definition_rows")
        if not isinstance(rows, list):
            raise ConvertError("private crew rows document carries no private_crew_definition_rows")
        for row in rows:
            if not isinstance(row, dict):
                raise ConvertError("private_crew_definition_rows entries must be objects")
            template_id = row.get("source_crew_definition_row")
            if type(template_id) is not int:
                raise ConvertError(
                    "private crew-definition row has no integer source_crew_definition_row")
            reference = row.get("reference")
            if not isinstance(reference, str):
                raise ConvertError(
                    f"private crew-definition row {template_id} has no reference string")
            try:
                value = int(reference, 16)
            except ValueError as exc:
                raise ConvertError(
                    f"private crew-definition row {template_id} reference {reference!r} is not "
                    "a hexadecimal value") from exc
            if value < groups.NATIVE_CREW_DEFINITION_ROWS:
                raise ConvertError(
                    f"private crew-definition row {template_id} reference 0x{value:08X} is below "
                    "the native row count; a private row must carry a reference tag")
            existing = self.by_template.get(template_id)
            if existing is not None and existing["value"] != value:
                raise ConvertError(
                    f"private crew rows carry two different allocations for source template "
                    f"{template_id}")
            self.by_template[template_id] = {
                "value": value,
                "reference": reference,
                "status": row.get("status"),
                "chain_complete": row.get("chain_complete"),
                "chain_allocated": row.get("chain_allocated"),
                "producer_status": row.get("producer_status"),
                "token": row.get("token"),
                "expected_union_index": row.get("expected_union_index"),
                "role_index": row.get("role_index"),
                "unresolved_fields": row.get("unresolved_fields") or [],
            }


def _role_catalog(document: Optional[Dict[str, Any]]) -> Dict[int, str]:
    if document is None:
        return {}
    schema = document.get("schema")
    if schema not in (ROLE_CATALOG_SCHEMA, "aio.cmx2.personnel-role-catalog.wave62.v1"):
        raise ConvertError(f"role catalog schema {schema!r} is not the analyzed role catalog")
    names: Dict[int, str] = {}
    for binding in document.get("bindings") or []:
        if not isinstance(binding, dict):
            continue
        source_index = binding.get("source_index")
        if type(source_index) is not int:
            continue
        meanings = binding.get("name_meanings") or []
        text = None
        for meaning in meanings:
            if isinstance(meaning, dict) and isinstance(meaning.get("text"), str):
                if meaning["text"].strip():
                    text = meaning["text"].strip()
                    break
        if text is None:
            host_name_indices = binding.get("host_name_indices") or []
            if host_name_indices:
                text = f"role_name_index_{host_name_indices[0]}"
        if text:
            names[source_index] = text
    return names


def _existing_crew_rows(document: Optional[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]],
                                                                     Optional[Dict[str, Any]]]:
    if document is None:
        return [], None
    schema = document.get("schema")
    if schema not in (CREW_TEMPLATE_ROWS_SCHEMA, "aio.crew-template-rows.v1"):
        raise ConvertError(
            f"existing crew-template rows schema {schema!r} is not a crew-template row document")
    rows = document.get("rows")
    if not isinstance(rows, list):
        raise ConvertError("existing crew-template rows document carries no rows list")
    copied: List[Dict[str, Any]] = []
    ids = set()
    tokens = set()
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ConvertError(f"existing crew-template row {index} is not an object")
        source_id = row.get("source_crew_template_id", row.get("source_template_index"))
        if type(source_id) is not int or source_id <= 0:
            raise ConvertError(
                f"existing crew-template row {index} carries no positive source_crew_template_id")
        token = row.get("token")
        if type(token) is not int or token <= 0 or token > 0xFFFF:
            raise ConvertError(
                f"existing crew-template row {index} carries no 16-bit nonzero token")
        if source_id in ids:
            raise ConvertError(
                f"existing crew-template rows repeat source id {source_id}; the union row order "
                "would be ambiguous")
        if token in tokens:
            raise ConvertError(
                f"existing crew-template rows repeat token {token}; the loader requires unique "
                "16-bit tokens")
        ids.add(source_id)
        tokens.add(token)
        copied.append(json.loads(json.dumps(row)))
    return copied, document


def _check_token(token: int, label: str, native_tokens: Sequence[int],
                 used: Dict[int, str]) -> Optional[str]:
    if token == 0 or token > 0xFFFF:
        return f"{label} token {token} is outside the 16-bit domain"
    if token in native_tokens:
        return f"{label} token {token} collides with a native host row"
    if token in used:
        return f"{label} token {token} collides with {used[token]}"
    return None


# Source facts that define one crew-template identity.  The host crew-definition
# mapping of each slot is NOT part of the identity: the canonical pre-merge
# producer (convert_cmbs_crew_templates.py) selects a native row when the source
# slice equals it on the projected consumer fields and only falls back to an
# allocated private reference otherwise, while this route converter can only
# emit the allocator's private tag.  Two different host mappings of the same
# source slots are therefore a mapping difference to report, not an identity
# conflict.
_CREW_ROW_IDENTITY_FIELDS = (
    "token", "header_0x04", "header_0x08", "header_0x0C", "header_0x10", "header_0x14",
    "slot_count")


def _crew_row_identity(row: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize the fields the loader and the pack gate consume from one crew row.

    Used only to decide whether a newly converted source row and a row already
    carried by ``--existing-crew-template-rows`` are the same content.  Kept to
    consumer-read fields so a provenance-only difference (for example the
    existing row's ``name_projection`` block) is not mistaken for a conflict.
    """
    slots = []
    for slot in row.get("slots") or []:
        slots.append({
            "slot": slot.get("slot", slot.get("slot_index")),
            "source_crew_definition_row": slot.get("source_crew_definition_row"),
            "merged_crew_definition_row": slot.get(
                "merged_crew_definition_row", slot.get("crew_definition_row")),
            "slot_dword1": slot.get("slot_dword1", slot.get("seat_value")),
        })
    return {
        **{key: row.get(key) for key in _CREW_ROW_IDENTITY_FIELDS},
        "slot_source_rows": [slot["source_crew_definition_row"] for slot in slots],
        "slot_seat_values": [slot["slot_dword1"] for slot in slots],
        "slot_host_rows": [slot["merged_crew_definition_row"] for slot in slots],
        "slots": slots,
    }


def _crew_row_conflicts(produced: Dict[str, Any], existing: Dict[str, Any]) -> List[str]:
    """Source-level differences between a produced row and the carried row.

    An empty list means the same source identity (token, headers, per-slot source
    crew-definition rows and seat values) is carried by both documents.  A
    nonempty list is a real identity conflict: the two documents disagree about
    which source row this identity is, so neither may be silently preferred.
    """
    left = _crew_row_identity(produced)
    right = _crew_row_identity(existing)
    conflicts: List[str] = []
    for key in _CREW_ROW_IDENTITY_FIELDS:
        if left[key] != right[key]:
            conflicts.append(f"{key}: produced {left[key]!r} != existing {right[key]!r}")
    for key in ("slot_source_rows", "slot_seat_values"):
        if left[key] != right[key]:
            conflicts.append(f"{key}: produced {left[key]!r} != existing {right[key]!r}")
    return conflicts


def _crew_row_mapping_differences(produced: Dict[str, Any],
                                 existing: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Host crew-definition mapping differences of an otherwise identical identity."""
    left = _crew_row_identity(produced)
    right = _crew_row_identity(existing)
    differences: List[Dict[str, Any]] = []
    for index, (produced_host, existing_host) in enumerate(
            zip(left["slot_host_rows"], right["slot_host_rows"])):
        if produced_host != existing_host:
            differences.append({
                "slot_index": left["slots"][index]["slot"],
                "source_crew_definition_row": left["slots"][index][
                    "source_crew_definition_row"],
                "produced_host_value": produced_host,
                "existing_host_value": existing_host,
            })
    return differences


def _crew_row_document(crew_id: int, entry: Dict[str, Any]) -> Dict[str, Any]:
    """Build one crew-template row document entry from the emitted payload.

    The header dwords and the slot arrays are read back from the payload so the
    document and the bytes can never disagree about a relocated value.

    The emitted shape is the one the pack gate and the native loader both read:

    * ``slots`` lists only the **occupied** seats, each with the host
      crew-definition value at both ``crew_definition_row`` (native key) and
      ``merged_crew_definition_row`` (reviewed key), the source row it came
      from and the verbatim seat value at ``seat_value``/``slot_dword1``;
    * ``slot_crew_definition`` / ``slot_seat_value`` are the parallel arrays the
      loader reads first, index-aligned with ``slots``;
    * ``slot_count`` is that seat count. The native row always holds seven
      (``native_slot_count``); the empty trailing seats stay zero in
      ``row_hex`` because the source rule is a contiguous seat list.
    """
    raw = bytes.fromhex(entry["payload_hex"])
    if len(raw) != groups.CREW_VIEW_FIELD_BYTES + 4:
        raise ConvertError(
            f"crew template {crew_id} payload is {len(raw)} bytes, not "
            f"{groups.CREW_VIEW_FIELD_BYTES + 4}")
    header_keys = ("header_0x04", "header_0x08", "header_0x0C", "header_0x10", "header_0x14")
    headers = {
        key: struct.unpack_from("<I", raw, groups.CREW_HEADER_OFFSETS[index])[0]
        for index, key in enumerate(header_keys)}
    slot_crew_definition: List[int] = []
    slot_seat_value: List[int] = []
    slots: List[Dict[str, Any]] = []
    for detail in entry["slots"]:
        source_row = detail["source_crew_definition_row"]
        if not source_row:
            continue
        host_value = detail["host_crew_definition_value"]
        seat_value = detail["source_seat_value"]
        slot_crew_definition.append(host_value)
        slot_seat_value.append(seat_value)
        slot: Dict[str, Any] = {
            "slot": detail["slot_index"],
            "crew_definition_row": host_value,
            "seat_value": seat_value,
            "source_crew_definition_row": source_row,
            "merged_crew_definition_row": host_value,
            "slot_dword1": seat_value,
            "resolution": detail["resolution"],
        }
        role_index = detail.get("role_index")
        if type(role_index) is int:
            slot["role_index"] = role_index
        if detail.get("role_name"):
            slot["role_name"] = detail["role_name"]
        slots.append(slot)
    document = {
        "source_template_index": crew_id,
        "source_crew_template_id": crew_id,
        "source_token": entry.get("source_token"),
        "token": entry["token"],
        **headers,
        "slot_count": len(slots),
        "native_slot_count": groups.CREW_SLOT_COUNT,
        "slot_crew_definition": slot_crew_definition,
        "slot_seat_value": slot_seat_value,
        "slots": slots,
        "host_union_row": entry.get("host_target_slot"),
        "host_union_row_basis": entry.get("host_union_basis"),
        "row_hex": entry["payload_hex"],
        "source_row_va": entry["row_va"],
        "source_reach": [reach["reach"] for reach in entry["reaches"]],
    }
    pool_owners = [owner for reach in entry["reaches"] for owner in reach.get("owners") or []]
    if pool_owners:
        document["pool_owners"] = pool_owners
    return document


def _convert_crew_template_row(*, crew_id: int, row: Dict[str, Any], reach: Dict[str, Any],
                              private: "PrivateCrewDefinitions",
                              namespace: Optional["NameNamespace"],
                              role_names: Dict[int, str],
                              native_crew_tokens: Sequence[int],
                              used_tokens: Dict[int, str],
                              blockers: List[Dict[str, Any]],
                              existing_row: Optional[Dict[str, Any]] = None,
                              existing_row_index: Optional[int] = None,
                              target_token: Optional[int] = None) -> Dict[str, Any]:
    """Convert one 0x54 source team row into a crew-template union row.

    Shared by the type-6 team reach and the pool-crew reach: the row bytes, the
    crew-definition relocation and the Name relocation are identical, so a row
    named by both reaches is converted once and carries both identities.

    A source identity already carried by ``--existing-crew-template-rows`` is
    converted anyway and then compared field-by-field against the carried row:
    equal content reuses that row (``row_source`` = ``existing``; no second
    loader row for one source identity), while different content is a real
    ``CREW_TEMPLATE_IDENTITY_CONFLICT``, never a token collision and never a
    silent preference for either document.
    """
    wire_token = int(target_token) if target_token is not None else int(row["token"])
    entry: Dict[str, Any] = {
        "kind": reach["kind"],
        "type_tag": reach["type_tag"],
        "source_id": crew_id,
        "source_team_id": crew_id,
        "source_token": row["token"],
        "token": wire_token,
        "row_va": row["row_va"],
        "identity_domain": row["identity_domain"],
        "soldier_template_rows": [slot["crew_definition_row"] for slot in row["slots"]
                                  if slot["crew_definition_row"] != 0],
        "occupied_slot_count": row["occupied_slot_count"],
        "reaches": [reach],
    }
    problems: List[Dict[str, Any]] = []
    warnings: List[Dict[str, Any]] = []
    if row["token"] == 0 or row["token"] > 0xFFFF:
        problems.append({
            "code": "CREW_TEMPLATE_TOKEN_UNUSABLE",
            "reason": f"crew template {crew_id} source token {row['token']} is outside 16-bit domain",
        })
    if existing_row is None:
        token_problem = _check_token(wire_token, f"crew template {crew_id}",
                                     native_crew_tokens, used_tokens)
        if token_problem:
            problems.append({"code": "CREW_TEMPLATE_TOKEN_UNUSABLE", "reason": token_problem})
    elif existing_row.get("token") != wire_token:
        problems.append({
            "code": "CREW_TEMPLATE_IDENTITY_CONFLICT",
            "reason": (
                f"crew template {crew_id} already exists at row {existing_row_index} with "
                f"token {existing_row.get('token')!r}, while ledger/row resolved token "
                f"{wire_token!r}; one source identity cannot carry two tokens"),
            "existing_row_index": existing_row_index,
        })
    if row["slots_after_first_zero"]:
        problems.append({
            "code": "CREW_TEMPLATE_SLOT_NOT_CONTIGUOUS",
            "reason": (f"slots {row['slots_after_first_zero']} carry a crew definition after "
                       "an empty seat; the analyzed row rule is a contiguous seat list"),
        })
    crew_values: List[Tuple[int, str]] = []
    slot_details: List[Dict[str, Any]] = []
    for slot in row["slots"]:
        source_value = slot["crew_definition_row"]
        if source_value == 0:
            crew_values.append((0, "EMPTY_SEAT"))
            slot_details.append({
                "slot_index": slot["slot_index"],
                "source_crew_definition_row": 0,
                "source_seat_value": slot["seat_value"],
                "resolution": "EMPTY_SEAT",
            })
            continue
        allocated = private.by_template.get(source_value)
        if allocated is None:
            reason = (
                f"crew template {crew_id} slot {slot['slot_index']} names source crew-definition "
                f"row {source_value} and "
                + ("the private crew rows document carries no row for it"
                   if private.provided else
                   "no --private-crew-rows document was supplied; "
                   "allocate_private_d40_crew_rows.py --template-ids allocates the row"))
            problems.append({
                "code": "CREW_DEFINITION_PRIVATE_ROW_MISSING",
                "reason": reason,
                "slot_index": slot["slot_index"],
                "source_crew_definition_row": source_value,
            })
            crew_values.append((0, "UNRESOLVED"))
            slot_details.append({
                "slot_index": slot["slot_index"],
                "source_crew_definition_row": source_value,
                "source_seat_value": slot["seat_value"],
                "resolution": "UNRESOLVED_PRIVATE_ROW_MISSING",
            })
            continue
        if allocated["status"] not in (None, "ALLOCATED_COMPLETE_ROW",
                                       "BLOCKED_UNRESOLVED_FIELDS"):
            problems.append({
                "code": "CREW_DEFINITION_PRIVATE_ROW_UNRECOGNISED_STATUS",
                "reason": (f"private crew-definition row for source template {source_value} "
                           f"declares status {allocated['status']!r}"),
                "slot_index": slot["slot_index"],
            })
        if allocated["unresolved_fields"]:
            # The row identity is real (the allocator allocated it), so the
            # slot keeps its tag; the declared gaps travel with the route
            # instead of silently deleting the whole crew row.
            warnings.append({
                "code": "CREW_DEFINITION_ROW_INCOMPLETE",
                "slot_index": slot["slot_index"],
                "source_crew_definition_row": source_value,
                "status": allocated["status"],
                "unresolved_fields": allocated["unresolved_fields"],
                "reason": (f"private crew-definition row for source template {source_value} "
                           "is allocated but declares unresolved fields "
                           f"{[field.get('field') for field in allocated['unresolved_fields']]}"),
            })
        crew_values.append((allocated["value"], "PRIVATE_REFERENCE_TAG"))
        slot_details.append({
            "slot_index": slot["slot_index"],
            "source_crew_definition_row": source_value,
            "source_seat_value": slot["seat_value"],
            "private_crew_definition_reference": allocated["reference"],
            "private_crew_definition_status": allocated["status"],
            "resolution": "PRIVATE_REFERENCE_TAG",
        })
    payload = None
    relocations = None
    if not problems:
        try:
            payload, built = groups.build_team_payload(
                row, namespace.lookup if namespace is not None else None, crew_values,
                token_override=wire_token)
            relocations = built
            slot_details = built["slots"]
        except (groups.GroupSourceError, ConvertError) as exc:
            problems.append({"code": "CREW_TEMPLATE_ROW_NOT_BUILDABLE", "reason": str(exc)})
    entry["slots"] = slot_details
    entry["warnings"] = warnings
    if warnings:
        entry["warning_codes"] = sorted({warning["code"] for warning in warnings})
    mapping_differences: List[Dict[str, Any]] = []
    if not problems and existing_row is not None:
        entry["payload_hex"] = payload.hex()
        produced = _crew_row_document(crew_id, entry)
        conflicts = _crew_row_conflicts(produced, existing_row)
        if conflicts:
            problems.append({
                "code": "CREW_TEMPLATE_IDENTITY_CONFLICT",
                "reason": (
                    f"crew template {crew_id} is already carried at existing row "
                    f"{existing_row_index} with different source content: "
                    + "; ".join(conflicts)),
                "existing_row_index": existing_row_index,
                "conflicts": conflicts,
            })
        else:
            mapping_differences = _crew_row_mapping_differences(produced, existing_row)
    if problems:
        entry["emittable"] = False
        entry["host_target_slot"] = None
        entry["blocker"] = {
            "code": problems[0]["code"],
            "reason": problems[0]["reason"],
            "problems": problems,
        }
        blockers.extend({
            "code": problem["code"],
            "source_id": crew_id,
            "type_tag": reach["type_tag"],
            "reach": reach["reach"],
            "reason": problem["reason"],
            **({"slot_index": problem["slot_index"]}
               if "slot_index" in problem else {}),
        } for problem in problems)
        return entry
    used_tokens[entry["token"]] = f"crew template {crew_id}"
    entry["emittable"] = True
    if existing_row is not None:
        # The carried row is authoritative: it already passed the canonical
        # producer's native-row selection, which this route converter cannot
        # reproduce (it has no source crew-definition slice bytes).  The route
        # reuses it verbatim and reports any host-mapping difference instead of
        # appending a second loader row for one source identity.
        entry["row_source"] = "existing"
        entry["existing_row_index"] = existing_row_index
        entry["host_row_reuse"] = (
            "existing carried row reused; the canonical pre-merge producer selected this "
            "host crew-definition mapping and this converter does not override it")
        if mapping_differences:
            entry["host_mapping_differences"] = mapping_differences
            entry["host_mapping_authority"] = "existing_row"
            warnings.append({
                "code": "CREW_TEMPLATE_HOST_MAPPING_DEFERRED_TO_EXISTING_ROW",
                "reason": (
                    f"crew template {crew_id} reuses existing row {existing_row_index}; "
                    "this converter's private-tag mapping differs from the carried host "
                    "mapping on " + f"{len(mapping_differences)} slot(s)"),
                "differences": mapping_differences,
            })
            entry["warnings"] = warnings
            entry["warning_codes"] = sorted({warning["code"] for warning in warnings})
    else:
        entry["row_source"] = "appended"
    entry["payload_hex"] = payload.hex()
    entry["relocations"] = relocations["relocations"]
    entry["slot_count"] = len(row["slots"])
    entry["source_headers"] = [
        {"offset": header["offset"], "value": header["value"],
         "host_value": struct.unpack_from(
             "<I", payload, groups.CREW_HEADER_OFFSETS[index])[0]}
        for index, header in enumerate(row["headers"])]
    entry["role_names"] = {}
    for detail in slot_details:
        template_id = detail["source_crew_definition_row"]
        if not template_id:
            continue
        allocated = private.by_template.get(template_id) or {}
        if type(allocated.get("role_index")) is int:
            detail["role_index"] = allocated["role_index"]
        name = role_names.get(template_id)
        if name:
            detail["role_name"] = name
            entry["role_names"][str(detail["slot_index"])] = name
    return entry


TAG9_ROWS_SCHEMA = "aio.cmx2.tag9-support-union-rows.v1"
TAG9_BLOCKER_AMMO = "TAG9_AMMO_ROW_UNRESOLVED"
TAG9_BLOCKER_PAYLOAD = "TAG9_PAYLOAD_ROW_UNRESOLVED"
TAG9_BLOCKER_SELECTOR = "TAG9_SELECTOR_ROW_UNREADABLE"
# Captured host operand sites of the two adjacent tables (decoded-instruction
# scan in export_support_table_sites.py / support_sites.generated.h):
#   15 selector sites = 12 field reads (+0x08/+0x0C/+0x10), the +0x04 stream-key
#     read, and the +0x04 scan start/end pair;
#   73 payload sites = row fields 0x00..0x38/0x5C/0x70, the three secondary
#     +0xA4/+0xA8/+0xAC key-scan start/end pairs, and the main +0x04 scan
#     start/end pair;
#   4 end comparisons total (main +0x1134 and secondary 0x11D4/0x11D8/0x11DC).
# The following 0x1C-stride table at 0x00B79174 and the aircraft table ending
# at selector+4 are NOT part of either table and are not retargeted.
TAG9_HOST_SELECTOR_OPERAND_SITES = 15
TAG9_HOST_PAYLOAD_OPERAND_SITES = 73
TAG9_HOST_PAYLOAD_BOUND_SITES = 4
TAG9_STREAM_KEY_MIN = 0x0200
TAG9_STREAM_KEY_MAX = 0x7FFF


def _ammo_crosswalk_lookup(document: Optional[Dict[str, Any]]):
    """Map a source Ammo row index to its host row through the ammo crosswalk."""
    if document is None:
        return None
    schema = document.get("schema")
    if schema is not None and schema != "aio.ammo-crosswalk.v1":
        raise ConvertError(
            f"ammo crosswalk schema must be 'aio.ammo-crosswalk.v1', got {schema!r}")
    mapping = document.get("ammo_id_map")
    if not isinstance(mapping, dict):
        raise ConvertError("ammo crosswalk carries no ammo_id_map object")

    def lookup(source_ammo_id: int) -> Tuple[int, str]:
        entry = mapping.get(str(int(source_ammo_id)))
        if not isinstance(entry, dict):
            return 0, "AMMO_CROSSWALK_NO_ENTRY"
        if entry.get("blocked"):
            reasons = ",".join(str(reason) for reason in entry.get("blocked_reasons") or [])
            return 0, f"AMMO_CROSSWALK_BLOCKED:{reasons or 'unspecified'}"
        host_ammo_id = entry.get("host_ammo_id")
        if type(host_ammo_id) is not int or host_ammo_id <= 0:
            return 0, "AMMO_CROSSWALK_NO_HOST_ROW"
        return host_ammo_id, str(entry.get("status") or "AMMO_CROSSWALK_RESOLVED")

    return lookup


def _tag9_name_text(namespace: Optional[NameNamespace], source_index: int) -> Optional[str]:
    if namespace is None or source_index == 0:
        return None
    entry = namespace.by_source.get(source_index) or {}
    text = entry.get("source_text")
    return text if isinstance(text, str) else None


def _tag9_stream_key(source_title: str, table: str, identity: int,
                     used: set, forbidden: set) -> int:
    """Derive a stable 16-bit stream key from the source identity.

    Both +0x04 columns are persisted wire keys (FUN_00728160 case 9 for the
    selector, FUN_006e50b0 for the payload).  The key must be positive because
    the reader sign-extends a 16-bit wire value, and it must be unique across
    the native rows and every private row of the same table.  A per-pack
    counter is not stable across packs, so the identity itself seeds the key;
    the loader still re-checks the complete registered set and refuses a
    collision instead of silently resolving to another row.
    """
    text = f"{source_title}|tag9|{table}|{int(identity)}".encode("utf-8")
    value = 2166136261
    for byte in text:
        value = ((value ^ byte) * 16777619) & 0xFFFFFFFF
    span = TAG9_STREAM_KEY_MAX - TAG9_STREAM_KEY_MIN + 1
    start = TAG9_STREAM_KEY_MIN + (value % span)
    for step in range(span):
        key = TAG9_STREAM_KEY_MIN + ((start - TAG9_STREAM_KEY_MIN + step) % span)
        if key not in used and key not in forbidden:
            return key
    raise ConvertError(
        f"the {table} stream-key space is exhausted for {source_title}:{identity}")


def _build_tag9_section(*, source_pe: Any, host_pe: Any, needs_document: Dict[str, Any],
                        namespace: Optional[NameNamespace],
                        ammo_crosswalk: Optional[Dict[str, Any]],
                        blockers: List[Dict[str, Any]], source_title: str) -> Dict[str, Any]:
    """Read every reached type_tag 9 record and publish its installable host rows.

    A type_tag 9 formation child is one crew-served weapon system: the host
    constructor FUN_006e4d50 indexes the 0x14 selector table by the child's fid
    and the 0xB0 payload table by selector +0x08.  Both tables now have a union
    installer (native_table_rebase.cpp); this producer only publishes rows whose
    every dependency is real:

      * payload rows are assigned dense union rows 25+j over the payloads that
        actually built (missing Ammo/Name/parameter rows stay out; no zero hole);
      * selectors are assigned dense rows 36+i over the selectors whose payload
        was emitted; each selector +0x08 is rebound to that payload's union row;
      * selector and payload +0x04 stream keys come from the source identity and
        never repeat a native key.

    Identity is (source_title, source_id) for selectors and
    (source_title, source_payload_id) for payloads; the loader re-assigns the
    global union rows across all loaded packs, so the numbers here are a
    same-pack plan.  A legal empty need set is an empty section, not a failure.
    """
    discovery = groups.discover_tag9_needs(needs_document)
    ids = discovery["ids"]
    section: Dict[str, Any] = {
        "schema": TAG9_ROWS_SCHEMA,
        "source": discovery["source"],
        "identity_domain": "CMBS type_tag_9 selector table index (formation child fid)",
        "discovery_findings": discovery["findings"],
        "records": [],
        "row_document": None,
        "host_geometry": {
            key: groups.GEOMETRY[key] for key in
            ("source_tag9_selector", "source_tag9_payload",
             "host_tag9_selector", "host_tag9_payload")},
        "summary": {
            "tag9_record_count": len(ids),
            "tag9_emittable": 0,
            "tag9_selector_rows_planned": 0,
            "tag9_payload_rows_planned": 0,
            "tag9_payload_rows_unresolved": 0,
            "tag9_ammo_dependency_count": 0,
            "tag9_ammo_unresolved_count": 0,
            "tag9_blocker_count": 0,
        },
    }
    if not ids:
        return section

    for finding in discovery["findings"]:
        blockers.append({
            "code": "TAG9_NEED_IDENTITY_AMBIGUOUS",
            "type_tag": 9,
            "source_id": finding.get("need_id"),
            "reason": finding,
        })

    ammo_lookup = _ammo_crosswalk_lookup(ammo_crosswalk)
    native_selectors = groups.native_tag9_selector_rows(host_pe)
    native_payloads = groups.native_tag9_payload_rows(host_pe)
    # Host +0x04 is the persisted selector wire key; the reader labels it
    # unknown_0x04 only because an earlier sweep missed FUN_00728160 case 9 and
    # FUN_00727a60.  Both tables' native keys are forbidden for private rows.
    native_selector_keys = {row["unknown_0x04"] for row in native_selectors}
    native_payload_keys = {row["stream_self_key"] for row in native_payloads}
    host_selector_rows = len(native_selectors)
    host_payload_rows = len(native_payloads)

    selectors: Dict[int, Dict[str, Any]] = {}
    payloads: Dict[int, Dict[str, Any]] = {}
    row_errors: Dict[Any, str] = {}
    for source_id in ids:
        try:
            selectors[source_id] = groups.read_tag9_selector_row(source_pe, source_id)
        except groups.GroupSourceError as exc:
            row_errors[source_id] = str(exc)
    payload_ids = sorted({row["payload_index"] for row in selectors.values()})
    for payload_id in payload_ids:
        try:
            payloads[payload_id] = groups.read_tag9_payload_row(source_pe, payload_id)
        except groups.GroupSourceError as exc:
            row_errors[f"payload:{payload_id}"] = str(exc)

    parameter_checks: Dict[int, Dict[str, Any]] = {}
    for payload in payloads.values():
        index = payload["parameter_index"]
        if index in parameter_checks:
            continue
        try:
            parameter_checks[index] = groups.tag9_parameter_identity(
                source_pe, host_pe, index)
        except groups.GroupSourceError as exc:
            parameter_checks[index] = {"index": index, "bytes_equal": False,
                                       "index_carried_verbatim": False,
                                       "error": str(exc)}

    # Stable stream keys, allocated in sorted identity order within this pack.
    payload_keys: Dict[int, int] = {}
    used_payload_keys: set = set()
    for payload_id in sorted(payloads):
        key = _tag9_stream_key(source_title, "payload", payload_id,
                               used_payload_keys, native_payload_keys)
        payload_keys[payload_id] = key
        used_payload_keys.add(key)
    selector_keys: Dict[int, int] = {}
    used_selector_keys: set = set()
    for source_id in sorted(selectors):
        key = _tag9_stream_key(source_title, "selector", source_id,
                               used_selector_keys, native_selector_keys)
        selector_keys[source_id] = key
        used_selector_keys.add(key)

    # Probe first: a payload row exists only when the builder accepts every
    # dependency (Name ordinals, parameter-table identity, all Ammo pairs).
    payload_probe: Dict[int, Dict[str, Any]] = {}
    for payload_id, payload in sorted(payloads.items()):
        check = parameter_checks.get(payload["parameter_index"]) or {}
        try:
            row, built = groups.build_tag9_payload_payload(
                payload, union_row=host_payload_rows,
                self_key=payload_keys[payload_id],
                name_lookup=namespace.lookup if namespace is not None else None,
                ammo_lookup=ammo_lookup,
                parameter_identity=bool(check.get("bytes_equal")))
        except (groups.GroupSourceError, ConvertError) as exc:
            payload_probe[payload_id] = {"row_hex": None, "error": str(exc),
                                         "relocations": []}
        else:
            payload_probe[payload_id] = {"row_hex": row.hex(),
                                         "relocations": built["relocations"]}
    installable_payload_ids = sorted(pid for pid, probe in payload_probe.items()
                                     if probe["row_hex"] is not None)
    payload_union = {pid: host_payload_rows + rank
                     for rank, pid in enumerate(installable_payload_ids)}
    # Rebuild the emitted payload rows with the final dense union row so both
    # the bytes and the relocation record carry the installed identity.
    emitted_payload_rows: List[Dict[str, Any]] = []
    for payload_id in installable_payload_ids:
        payload = payloads[payload_id]
        check = parameter_checks.get(payload["parameter_index"]) or {}
        row, built = groups.build_tag9_payload_payload(
            payload, union_row=payload_union[payload_id],
            self_key=payload_keys[payload_id],
            name_lookup=namespace.lookup if namespace is not None else None,
            ammo_lookup=ammo_lookup,
            parameter_identity=bool(check.get("bytes_equal")))
        emitted_payload_rows.append({
            "source_payload_id": payload_id,
            "union_row": payload_union[payload_id],
            "stream_self_key": payload_keys[payload_id],
            "source_mortar_profile_id": payload["fields_beyond_host_window"].get("0x17C", 0),
            "row_hex": row.hex(),
            "relocations": built["relocations"],
            "installable": True,
        })

    # A selector is emittable only when its payload row was emitted.
    installable_selector_ids = sorted(
        sid for sid, selector in selectors.items()
        if selector["payload_index"] in payload_union)
    selector_union = {sid: host_selector_rows + rank
                      for rank, sid in enumerate(installable_selector_ids)}
    selector_rows: List[Dict[str, Any]] = []
    for source_id in installable_selector_ids:
        selector = selectors[source_id]
        payload_id = selector["payload_index"]
        row_bytes, built = groups.build_tag9_selector_payload(
            selector, union_row=selector_union[source_id],
            payload_union_row=payload_union[payload_id])
        row = bytearray(row_bytes)
        struct.pack_into("<I", row, 0x04, selector_keys[source_id])
        relocations = list(built["relocations"])
        relocations[1] = {
            "host_offset": "0x04", "source_field": "none",
            "host_value": selector_keys[source_id],
            "rule": ("persisted selector stream key: FUN_00728160 case 9 reads the wire id "
                     "and scans this +0x04 column (start 0x00B77D74, end 0x00B78044 = "
                     "selector base + 36*0x14 + 4) to store the row index at object +0x0C; "
                     "the key must not repeat a native or private selector key")}
        selector_rows.append({
            "source_id": source_id,
            "union_row": selector_union[source_id],
            "source_row_va": selector["row_va"],
            "row_hex": bytes(row).hex(),
            "payload_union_row": payload_union[payload_id],
            "source_payload_index": payload_id,
            "stream_self_key": selector_keys[source_id],
            "count_scale": selector["count_scale"],
            "count_floor": selector["count_floor"],
            "relocations": relocations,
            "installable": True,
        })

    records: List[Dict[str, Any]] = []
    ammo_total = 0
    ammo_unresolved = 0
    for source_id in ids:
        owners = discovery["owners"].get(source_id) or []
        reach_kinds = discovery["reach_kinds"].get(source_id) or []
        selector = selectors.get(source_id)
        payload: Optional[Dict[str, Any]] = None
        payload_id: Optional[int] = None
        problems: List[Dict[str, Any]] = []
        emittable = False
        if selector is None:
            problems.append({"code": TAG9_BLOCKER_SELECTOR,
                             "reason": row_errors.get(source_id)})
        else:
            payload_id = selector["payload_index"]
            payload = payloads.get(payload_id)
            if payload is None:
                problems.append({"code": TAG9_BLOCKER_PAYLOAD,
                                 "reason": row_errors.get(f"payload:{payload_id}")})
            elif payload_id not in payload_union:
                problems.append({"code": TAG9_BLOCKER_PAYLOAD,
                                 "reason": (payload_probe.get(payload_id) or {}).get("error")})
        ammo_dependencies: List[Dict[str, Any]] = []
        if payload is not None:
            for pair in payload["source_ammo_pairs"]:
                source_ammo_id = pair["source_ammo_id"]
                if source_ammo_id == 0:
                    continue
                ammo_total += 1
                if ammo_lookup is None:
                    host_ammo_id, status = 0, "AMMO_CROSSWALK_NOT_SUPPLIED"
                else:
                    host_ammo_id, status = ammo_lookup(source_ammo_id)
                if host_ammo_id <= 0:
                    ammo_unresolved += 1
                ammo_dependencies.append({
                    **pair, "host_ammo_id": host_ammo_id or None,
                    "resolution": status, "resolved": bool(host_ammo_id)})
        unresolved_ammo = [dep["source_ammo_id"] for dep in ammo_dependencies
                           if not dep["resolved"]]
        if unresolved_ammo and payload_id not in payload_union:
            problems.append({
                "code": TAG9_BLOCKER_AMMO,
                "reason": (f"source Ammo rows {unresolved_ammo} of this weapon system have no "
                           "host row in the supplied ammo crosswalk; the ammunition dependency "
                           "belongs to the Ammo producer, not to this row"),
            })
        emittable = selector is not None and payload_id in payload_union and not problems
        planned_selector_row = None
        if selector is not None and source_id in selector_union:
            for row in selector_rows:
                if row["source_id"] == source_id:
                    planned_selector_row = row
                    break
        records.append({
            "type_tag": 9,
            "kind": "tag9_support_row",
            "source_id": source_id,
            "source_title": source_title,
            "identity_domain": "CMBS type_tag_9 selector table index (formation child fid)",
            "emittable": emittable,
            "host_target_slot": selector_union.get(source_id) if emittable else None,
            "planned_host_target_slot": selector_union.get(source_id),
            "target_identity_domain": "host_support_selector_union_row",
            "installable": emittable,
            "row_ref": (f"tag9_support_union_rows.json#/selector_table/appended_rows/"
                        f"{installable_selector_ids.index(source_id)}"
                        if emittable else None),
            "owners": owners,
            "reach_kinds": reach_kinds,
            "selector": (None if selector is None else {
                key: selector[key] for key in
                ("source_selector_id", "row_va", "payload_index", "count_scale",
                 "count_floor", "unread_words", "raw_hex")}),
            "payload": (None if payload is None else {
                "source_payload_id": payload["source_payload_id"],
                "row_va": payload["row_va"],
                "token": payload["token"],
                "stream_self_key": payload["stream_self_key"],
                "name_indices": payload["name_indices"],
                "name_texts": {
                    f"0x{offset:02X}": _tag9_name_text(namespace, value)
                    for offset, value in
                    ((0x08, payload["name_indices"]["0x08"]),
                     (0x0C, payload["name_indices"]["0x0C"]),
                     (0x10, payload["name_indices"]["0x10"]))},
                "parameter_index": payload["parameter_index"],
                "parameter_identity": parameter_checks.get(payload["parameter_index"]),
                "fields_beyond_host_window": payload["fields_beyond_host_window"],
                "planned_union_row": payload_union.get(payload["source_payload_id"]),
            }),
            "ammo_dependencies": ammo_dependencies,
            "planned_payload_row": next(
                (row for row in emitted_payload_rows
                 if row["source_payload_id"] == payload_id), None),
            "planned_selector_row": planned_selector_row,
            "blocker": None if emittable else (problems[0] if problems else {
                "code": TAG9_BLOCKER_PAYLOAD,
                "reason": "the selector's payload row is not installable"}),
            "blockers": problems,
        })

    blocked_payload_rows = [
        {"source_payload_id": pid,
         "stream_self_key": payload_keys[pid],
         "error": payload_probe[pid]["error"],
         "installable": False}
        for pid in sorted(payload_probe) if pid not in payload_union]
    blocked_selector_rows = [
        {"source_id": sid,
         "source_payload_index": selectors[sid]["payload_index"],
         "stream_self_key": selector_keys[sid],
         "reason": (row_errors.get(f"payload:{selectors[sid]['payload_index']}")
                    or (payload_probe.get(selectors[sid]["payload_index"]) or {}).get("error")
                    or "payload row not emitted"),
         "installable": False}
        for sid in sorted(selectors) if sid not in selector_union]

    section["records"] = records
    installable = bool(selector_rows and emitted_payload_rows)
    section["row_document"] = {
        "schema": TAG9_ROWS_SCHEMA,
        "producer": PRODUCER,
        "source_title": source_title,
        "installable": installable,
        "install_blocker": None if installable else TAG9_BLOCKER_PAYLOAD,
        "why_not_installable": None if installable else (
            "no reached type_tag 9 unit has a complete payload row; every selector that names "
            "an unbuilt payload stays out instead of being zero-filled"),
        "required_consumer": {
            "owner": "aio/middleware/src/native_table_rebase.{h,cpp}",
            "installers": ["InstallSupportSelectorTableUnion",
                           "InstallSupportPayloadTableUnion"],
            "loader_side": (
                "ShadowTable::PreparePersonnelSupportUnionRows assigns payload rows 25+j and "
                "selector rows 36+i globally by (source_title, source id), rewrites each "
                "selector +0x08 to the assigned payload row, and resolves every tag-9 formation "
                "leaf by (source_title, source_target_id)"),
            "operand_sites": {
                "selector_field_sites": TAG9_HOST_SELECTOR_OPERAND_SITES,
                "payload_field_sites": TAG9_HOST_PAYLOAD_OPERAND_SITES,
                "payload_end_bound_sites": TAG9_HOST_PAYLOAD_BOUND_SITES,
                "selector_field_addresses": ["0x00B77D78", "0x00B77D7C", "0x00B77D80"],
                "payload_window": ["0x00B78040", "0x00B7809C"],
                "payload_end_bound_addresses": ["0x00B79174", "0x00B79214",
                                                "0x00B79218", "0x00B7921C"],
            },
            "bound_rule": (
                "the main payload key scan FUN_006e50b0 compares against 0x00B79174 = payload "
                "base + 4 + 25*0xB0; the secondary +0xA4/+0xA8/+0xAC key scans compare against "
                "payload base + 25*0xB0 + field (0x00B79214/18/1C). All four address operands "
                "take the generic at-or-past-the-end rule. 0x00B79174 is also the base of a "
                "following 0x1C-stride table whose [reg*4+const] reads are not payload fields "
                "and are not retargeted."),
            "stream_key_rule": (
                "selector +0x04 and payload +0x04 are persisted 16-bit wire keys "
                "(FUN_00728160 case 9 / FUN_006e50b0). Private keys are positive, derived from "
                "(source_title, table, source id) and checked against the native key sets and "
                "every other private row of the same table; the loader refuses a duplicate"),
        },
        "selector_table": {
            "host_base_va": f"0x{groups.HOST_TAG9_SELECTOR_BASE_VA:08X}",
            "host_native_rows": host_selector_rows,
            "stride": groups.HOST_TAG9_SELECTOR_STRIDE,
            "row_hex_bytes": groups.HOST_TAG9_SELECTOR_STRIDE,
            "appended_rows": selector_rows,
            "blocked_rows": blocked_selector_rows,
        },
        "payload_table": {
            "host_base_va": f"0x{groups.HOST_TAG9_PAYLOAD_BASE_VA:08X}",
            "host_native_rows": host_payload_rows,
            "stride": groups.HOST_TAG9_PAYLOAD_STRIDE,
            "appended_rows": emitted_payload_rows,
            "blocked_rows": blocked_payload_rows,
        },
        "parameter_table_checks": [parameter_checks[index]
                                   for index in sorted(parameter_checks)],
    }
    section["summary"].update({
        "tag9_emittable": len(selector_rows),
        "tag9_selector_rows_planned": len(selector_rows),
        "tag9_payload_rows_planned": len(emitted_payload_rows),
        "tag9_payload_rows_unresolved": len(blocked_payload_rows),
        "tag9_ammo_dependency_count": ammo_total,
        "tag9_ammo_unresolved_count": ammo_unresolved,
        "tag9_blocker_count": sum(len(record["blockers"]) for record in records),
    })
    return section


def build_document(*, source_exe: Path, host_exe: Path, needs_document: Dict[str, Any],
                   private_rows: Optional[Dict[str, Any]], name_namespace: Optional[Dict[str, Any]],
                   role_catalog: Optional[Dict[str, Any]],
                   existing_crew_rows: Optional[Dict[str, Any]],
                   pool_crew_rows: Optional[Dict[str, Any]] = None,
                   specialist_teams_document: Optional[Dict[str, Any]] = None,
                   ammo_crosswalk: Optional[Dict[str, Any]] = None,
                   source_title: str = SOURCE_TITLE,
                   identity_registry_path: Optional[Path] = None,
                   pack_id: Optional[str] = None) -> Dict[str, Any]:
    needs = groups.discover_group_needs(needs_document, pool_crew_rows)
    specialist_team_ids: List[int] = []
    if specialist_teams_document is not None:
        from specialist_teams_membership import distinct_source_team_rows
        catalog_team_ids = distinct_source_team_rows(specialist_teams_document)
        # Only a specialist team this closure reaches as a team need may be
        # emitted.  The capture is the whole title's Specialist Teams purchase
        # directory (one row per (side, category) cell); treating it as crew
        # membership would append teams and private crew definitions the root
        # never uses.  A team reached through the formation graph is already in
        # ``needs["team_ids"]``.
        reachable_team_ids = {int(value) for value in needs["team_ids"]}
        specialist_team_ids = [
            tid for tid in catalog_team_ids if int(tid) in reachable_team_ids]
    if (not needs["squad_ids"] and not needs["team_ids"]
            and not needs["pool_crew_ids"] and not specialist_team_ids):
        raise ConvertError(
            "the personnel group input declares no reachable squad, team, pool crew, or specialist team; "
            "nothing to convert")

    source_pe = groups.open_pe(source_exe)
    host_pe = groups.open_pe(host_exe)

    squad_rows = {sid: groups.read_squad_row(source_pe, sid) for sid in needs["squad_ids"]}
    team_rows = {tid: groups.read_team_row(source_pe, tid) for tid in needs["team_ids"]}
    # A pool-reached row is the same 0x54 team row read through a converted
    # vehicle pool slot; it is read with the same reader and cross-checked
    # against the captured crew view.  A row that is also reached by a type-6
    # team leaf is read once and carries both reaches.
    pool_rows: Dict[int, Dict[str, Any]] = {
        crew_id: groups.read_team_row(source_pe, crew_id)
        for crew_id in needs["pool_crew_ids"]}
    specialist_team_rows: Dict[int, Dict[str, Any]] = {
        tid: groups.read_team_row(source_pe, tid)
        for tid in specialist_team_ids}
    disagreements = groups.cross_check_needs(
        needs, squad_rows, {**team_rows, **pool_rows})

    namespace = NameNamespace(name_namespace) if name_namespace is not None else None
    private = PrivateCrewDefinitions(private_rows)
    role_names = _role_catalog(role_catalog)

    native_squad_tokens = groups.native_squad_tokens(host_pe)
    native_crew_tokens = groups.native_crew_template_tokens(host_pe)
    existing_rows, existing_document = _existing_crew_rows(existing_crew_rows)

    blockers: List[Dict[str, Any]] = []
    for finding in disagreements:
        blockers.append({
            "code": "SOURCE_REFERENCE_DISAGREEMENT",
            "reason": "the closure document and the source bytes disagree on this record",
            **finding,
        })

    # ---- type_tag 9 support rows (crew-served artillery / mortar) --------
    # Read and published beside the routes: the host has the same two-table
    # family but no union installer, so every record carries its blocker.
    tag9_section = _build_tag9_section(
        source_pe=source_pe, host_pe=host_pe, needs_document=needs_document,
        namespace=namespace, ammo_crosswalk=ammo_crosswalk, blockers=blockers,
        source_title=source_title)

    # ---- crew-template rows (type-6 teams and pool-reached crew rows) -----
    # Both reaches name a row of the same 0x54 family, so the row is converted
    # once and every reach is recorded on it.  A source id named by both a
    # type-6 team leaf and a pool slot therefore gets one union row, never two.
    used_team_tokens: Dict[int, str] = {}
    existing_by_source: Dict[int, Dict[str, Any]] = {}
    existing_index_by_source: Dict[int, int] = {}
    for index, row in enumerate(existing_rows):
        source_id = int(row.get("source_crew_template_id", row.get("source_template_index")))
        existing_by_source[source_id] = row
        existing_index_by_source[source_id] = index
        used_team_tokens[int(row.get("token"))] = (
            f"existing crew-template row {row.get('source_crew_template_id')}")

    all_ct_rows: Dict[int, Dict[str, Any]] = {**team_rows, **pool_rows, **specialist_team_rows}
    ordered_ct_ids = sorted(all_ct_rows)
    ct_source_tokens = {
        int(all_ct_rows[cid]["token"]) for cid in ordered_ct_ids
        if 1 <= int(all_ct_rows[cid]["token"]) <= 0xFFFF
    }
    ct_preferred = {
        str(sid): int(erow["token"])
        for sid, erow in existing_by_source.items()
        if isinstance(erow.get("token"), int) and not isinstance(erow.get("token"), bool)
        and 16384 <= int(erow["token"]) <= 0x7FFF
    }
    crew_target_tokens: Dict[int, int] = {}
    if ordered_ct_ids:
        if identity_registry_path is not None:
            from pack_wire_identity import WireIdentityLedger  # noqa: E402
            ledger = WireIdentityLedger.load(identity_registry_path)
            alloc_ct = ledger.allocate(
                "crew_template",
                pack_id or "aio_cmbs_runtime",
                [str(cid) for cid in ordered_ct_ids],
                host_exe=host_exe,
                native_tokens=set(native_crew_tokens),
                forbidden_tokens=ct_source_tokens,
                preferred_tokens=ct_preferred,
                commit=True,
                retire_missing=False,
            )
            ledger.save(identity_registry_path)
            crew_target_tokens = {cid: int(alloc_ct[str(cid)]) for cid in ordered_ct_ids}
        else:
            blocked_ct = set(native_crew_tokens) | ct_source_tokens | set(used_team_tokens)
            for cid in ordered_ct_ids:
                pref = ct_preferred.get(str(cid))
                if pref is not None and pref not in set(native_crew_tokens) and pref not in ct_source_tokens:
                    crew_target_tokens[cid] = pref
                    blocked_ct.add(pref)
            cursor = 16384
            for cid in ordered_ct_ids:
                if cid in crew_target_tokens:
                    continue
                while cursor in blocked_ct or cursor == 0x8000:
                    cursor += 1
                if cursor > 0x7FFF:
                    raise ConvertError("crew_template permanent token domain exhausted [16384, 32767]")
                crew_target_tokens[cid] = cursor
                blocked_ct.add(cursor)
                cursor += 1

    crew_entries: Dict[int, Dict[str, Any]] = {}

    for team_id in sorted(team_rows):
        crew_entries[team_id] = _convert_crew_template_row(
            crew_id=team_id,
            row=team_rows[team_id],
            reach={
                "type_tag": 6,
                "kind": "team_crew_template_row",
                "reach": "formation_type_tag_6_team",
                "owners": [],
            },
            private=private, namespace=namespace, role_names=role_names,
            native_crew_tokens=native_crew_tokens, used_tokens=used_team_tokens,
            blockers=blockers,
            existing_row=existing_by_source.get(team_id),
            existing_row_index=existing_index_by_source.get(team_id),
            target_token=crew_target_tokens[team_id])

    for crew_id in sorted(pool_rows):
        owners = needs["pool_crew_owners"].get(crew_id) or []
        if crew_id in crew_entries:
            # The same physical row is also reached by a type-6 team leaf: the
            # converted row stays authoritative and the pool reach is declared
            # beside it.
            crew_entries[crew_id]["reaches"].append({
                "type_tag": 4,
                "kind": "pool_crew_template_row",
                "reach": groups.POOL_CREW_REACH,
                "owners": owners,
            })
            continue
        crew_entries[crew_id] = _convert_crew_template_row(
            crew_id=crew_id,
            row=pool_rows[crew_id],
            reach={
                "type_tag": 4,
                "kind": "pool_crew_template_row",
                "reach": groups.POOL_CREW_REACH,
                "owners": owners,
            },
            private=private, namespace=namespace, role_names=role_names,
            native_crew_tokens=native_crew_tokens, used_tokens=used_team_tokens,
            blockers=blockers,
            existing_row=existing_by_source.get(crew_id),
            existing_row_index=existing_index_by_source.get(crew_id),
            target_token=crew_target_tokens[crew_id])

    for tid in sorted(specialist_team_rows):
        spec_reach = {
            "type_tag": 6,
            "kind": "specialist_team_crew_template_row",
            "reach": "specialist_teams_catalog_0x00AFA620",
            "owners": [],
        }
        if tid in crew_entries:
            crew_entries[tid]["reaches"].append(spec_reach)
            continue
        crew_entries[tid] = _convert_crew_template_row(
            crew_id=tid,
            row=specialist_team_rows[tid],
            reach=spec_reach,
            private=private, namespace=namespace, role_names=role_names,
            native_crew_tokens=native_crew_tokens, used_tokens=used_team_tokens,
            blockers=blockers,
            existing_row=existing_by_source.get(tid),
            existing_row_index=existing_index_by_source.get(tid),
            target_token=crew_target_tokens[tid])

    # One converted row per source id, whether the reach is a type-6 team leaf,
    # a converted pool slot, or both.  ``emitted_crew`` is the authoritative
    # set of rows the merged 749-native crew-template table can resolve; the two
    # reach lists only classify the routes.  A row whose source identity is
    # already carried by ``--existing-crew-template-rows`` with equal content is
    # reused in place (``row_source`` = ``existing``): appending it again would
    # emit two loader rows for one source identity, which the loader refuses.
    emitted_crew: Dict[int, Dict[str, Any]] = {
        crew_id: entry for crew_id, entry in crew_entries.items() if entry["emittable"]}
    appended_crew: Dict[int, Dict[str, Any]] = {
        crew_id: entry for crew_id, entry in emitted_crew.items()
        if entry.get("row_source") != "existing"}
    team_entries: List[Dict[str, Any]] = [
        entry for crew_id, entry in sorted(crew_entries.items())
        if any(reach["type_tag"] == 6 for reach in entry["reaches"])]
    pool_entries: List[Dict[str, Any]] = [
        entry for crew_id, entry in sorted(crew_entries.items())
        if any(reach["type_tag"] == 4 for reach in entry["reaches"])]
    emitted_team_rows: Dict[int, Dict[str, Any]] = {
        crew_id: entry for crew_id, entry in emitted_crew.items()
        if any(reach["type_tag"] == 6 for reach in entry["reaches"])}
    emitted_pool_rows: Dict[int, Dict[str, Any]] = {
        crew_id: entry for crew_id, entry in emitted_crew.items()
        if any(reach["type_tag"] == 4 for reach in entry["reaches"])}

    # ---- squads ----------------------------------------------------------
    ordered_squad_ids = sorted(squad_rows)
    squad_source_tokens = {
        int(squad_rows[sid]["token"]) for sid in ordered_squad_ids
        if 1 <= int(squad_rows[sid]["token"]) <= 0xFFFF
    }
    squad_target_tokens: Dict[int, int] = {}
    if ordered_squad_ids:
        if identity_registry_path is not None:
            from pack_wire_identity import WireIdentityLedger  # noqa: E402
            ledger = WireIdentityLedger.load(identity_registry_path)
            alloc_sq = ledger.allocate(
                "squad",
                pack_id or "aio_cmbs_runtime",
                [str(sid) for sid in ordered_squad_ids],
                host_exe=host_exe,
                native_tokens=set(native_squad_tokens),
                forbidden_tokens=squad_source_tokens,
                commit=True,
                retire_missing=False,
            )
            ledger.save(identity_registry_path)
            squad_target_tokens = {sid: int(alloc_sq[str(sid)]) for sid in ordered_squad_ids}
        else:
            blocked_sq = set(native_squad_tokens) | squad_source_tokens
            cursor = 16384
            for sid in ordered_squad_ids:
                while cursor in blocked_sq or cursor == 0x8000:
                    cursor += 1
                if cursor > 0x7FFF:
                    raise ConvertError("squad permanent token domain exhausted [16384, 32767]")
                squad_target_tokens[sid] = cursor
                blocked_sq.add(cursor)
                cursor += 1

    used_squad_tokens: Dict[int, str] = {}
    squad_entries: List[Dict[str, Any]] = []
    emitted_squads: Dict[int, Dict[str, Any]] = {}
    for squad_id in ordered_squad_ids:
        row = squad_rows[squad_id]
        wire_squad_tok = squad_target_tokens[squad_id]
        entry = {
            "kind": "squad_row",
            "type_tag": 5,
            "source_id": squad_id,
            "source_squad_id": squad_id,
            "source_token": row["token"],
            "token": wire_squad_tok,
            "row_va": row["row_va"],
            "identity_domain": row["identity_domain"],
            "team_ids": [slot["team_id"] for slot in row["team_slots"] if slot["team_id"]],
        }
        problems = []
        if row["token"] == 0 or row["token"] > 0xFFFF:
            problems.append({
                "code": "SQUAD_TOKEN_UNUSABLE",
                "reason": f"squad {squad_id} source token {row['token']} is outside 16-bit domain",
            })
        token_problem = _check_token(wire_squad_tok, f"squad {squad_id}", native_squad_tokens,
                                     used_squad_tokens)
        if token_problem:
            problems.append({"code": "SQUAD_TOKEN_UNUSABLE", "reason": token_problem})
        for slot in row["team_slots"]:
            team_id = slot["team_id"]
            if team_id == 0:
                continue
            if team_id not in team_rows:
                problems.append({
                    "code": "SQUAD_TEAM_NOT_REACHABLE",
                    "reason": (f"squad {squad_id} slot {slot['slot_index']} references team "
                               f"{team_id} which the closure does not reach"),
                    "slot_index": slot["slot_index"],
                })
            elif team_id not in emitted_crew:
                problems.append({
                    "code": "SQUAD_TEAM_ROW_BLOCKED",
                    "reason": (f"squad {squad_id} slot {slot['slot_index']} references team "
                               f"{team_id} whose crew-template row is blocked"),
                    "slot_index": slot["slot_index"],
                })
        entry["team_references"] = [
            {"slot_index": slot["slot_index"], "source_team_id": slot["team_id"]}
            for slot in row["team_slots"]]
        if problems:
            entry["emittable"] = False
            entry["host_target_slot"] = None
            entry["blocker"] = {
                "code": problems[0]["code"],
                "reason": problems[0]["reason"],
                "problems": problems,
            }
            blockers.extend({
                "code": problem["code"],
                "source_id": squad_id,
                "type_tag": 5,
                "reason": problem["reason"],
                **({"slot_index": problem["slot_index"]} if "slot_index" in problem else {}),
            } for problem in problems)
        else:
            used_squad_tokens[entry["token"]] = f"squad {squad_id}"
            entry["emittable"] = True
            entry["payload_build"] = "deferred_to_union_row_assignment"
            emitted_squads[squad_id] = entry
        squad_entries.append(entry)

    # ---- union rows ------------------------------------------------------
    # The loader sorts appended rows by (source_title, source_id); the same
    # order is applied here so the published route number is the number the
    # loader will assign.  The union spans every appended row: existing
    # (already converted) rows, type-6 team rows and pool-reached crew rows.
    all_crew_ids = sorted({int(row.get("source_crew_template_id",
                                       row.get("source_template_index"))) for row in existing_rows}
                          | set(emitted_crew))
    crew_union: Dict[int, int] = {
        source_id: groups.HOST_CREW_TEMPLATE_ROWS + index
        for index, source_id in enumerate(all_crew_ids)}
    squad_union: Dict[int, int] = {
        source_id: groups.HOST_SQUAD_ROWS + index
        for index, source_id in enumerate(sorted(emitted_squads))}

    for crew_id, entry in sorted(crew_entries.items()):
        if not entry.get("emittable") or crew_id not in crew_union:
            continue
        entry["host_target_slot"] = crew_union[crew_id]
        entry["target_identity_domain"] = "host_team_table_union_row"
        entry["host_union_basis"] = (
            "loader assignment: native 749 rows + rank over every appended crew-template row "
            "sorted by (source_title, source_crew_template_id)")
        # The pool slot keeps the source crew id in its native param1 domain;
        # the loader resolves it late (the native selector rejects/rewrites
        # values above 0x2EC, so no early consumer may assume the union row is
        # already in node+0x18).
        entry["source_param1"] = crew_id
        entry["source_param1_domain"] = "CMBS team-row / crew-view index"
        entry["requires_late_crew_template_resolution"] = any(
            reach["type_tag"] == 4 for reach in entry["reaches"])

    for entry in squad_entries:
        squad_id = entry["source_id"]
        if not entry["emittable"]:
            continue
        union_row = squad_union[squad_id]
        payload, built = groups.build_squad_payload(
            squad_rows[squad_id], namespace.lookup if namespace is not None else None, union_row,
            token_override=entry["token"])
        entry["host_target_slot"] = union_row
        entry["target_identity_domain"] = "host_squad_table_union_row"
        entry["host_union_basis"] = (
            "loader assignment: native 125 rows + rank over appended squad rows sorted by "
            "(source_title, source_squad_id)")
        entry["payload_hex"] = payload.hex()
        entry["relocations"] = built["relocations"]
        entry["team_references"] = built["team_references"]

    # ---- documents -------------------------------------------------------
    team_document: Optional[Dict[str, Any]] = None
    if emitted_crew:
        appended_crew_ids = sorted(appended_crew)
        team_document = {
            "schema": CREW_TEMPLATE_ROWS_SCHEMA,
            "program": (existing_document or {}).get("program") or "CM Shock Force 2.exe",
            "source_program": (existing_document or {}).get("source_program") or "cmbs_unpacked.exe",
            "source_capture": str(source_exe),
            "rows_note": (
                "existing crew rows are preserved verbatim; the appended rows are the reachable "
                "type-6 team rows and the pool-reached crew rows of the same physical family "
                "(no second team table). A reachable source identity the existing rows already "
                "carry with equal content is reused in place and not appended again; a "
                "same-identity row with different content is a reported conflict, never a "
                "second loader row. The loader assigns each row's union index and +0x50 "
                "from this file's identities."),
            "rows": existing_rows + [
                _crew_row_document(crew_id, entry)
                for crew_id, entry in sorted(appended_crew.items())],
        }
        if (existing_document or {}).get("source_crew_source") is not None:
            team_document["source_crew_source"] = existing_document["source_crew_source"]
        team_document["personnel_group_source"] = {
            "schema": groups.SCHEMA,
            "producer": PRODUCER,
            "source_title": source_title,
            "source_exe": str(source_exe),
            "host_exe": str(host_exe),
            "team_ids": sorted(emitted_team_rows),
            "pool_crew_ids": sorted(emitted_pool_rows),
            "crew_template_ids": appended_crew_ids,
            "identity_domain": "CMBS type_tag_6 team table index",
            "pool_identity_domain": "CMBS team-row / crew-view index",
        }
        team_document["summary"] = {
            "existing_row_count": len(existing_rows),
            "team_row_count": len(emitted_team_rows),
            "pool_crew_row_count": len(emitted_pool_rows),
            "reused_existing_row_count": len(emitted_crew) - len(appended_crew),
            "appended_row_count": len(appended_crew),
            "row_count": len(team_document["rows"]),
            "native_rows": groups.HOST_CREW_TEMPLATE_ROWS,
            "union_row_range": [
                groups.HOST_CREW_TEMPLATE_ROWS,
                groups.HOST_CREW_TEMPLATE_ROWS + len(team_document["rows"]) - 1],
        }

    squad_document: Optional[Dict[str, Any]] = None
    if emitted_squads:
        squad_document = {
            "schema": SQUAD_ROWS_SCHEMA,
            "source_title": source_title,
            "native_rows": groups.HOST_SQUAD_ROWS,
            "rows": [
                {
                    "source_squad_id": squad_id,
                    "descriptor_ordinal": index,
                    "source_token": entry["source_token"],
                    "token": entry["token"],
                    "row_hex": entry["payload_hex"],
                    "host_union_row": entry["host_target_slot"],
                    "team_references": entry["team_references"],
                    "source_row_va": entry["row_va"],
                }
                for index, (squad_id, entry) in enumerate(sorted(emitted_squads.items()))
            ],
            "summary": {
                "squad_row_count": len(emitted_squads),
                "native_rows": groups.HOST_SQUAD_ROWS,
                "union_row_range": [
                    groups.HOST_SQUAD_ROWS,
                    groups.HOST_SQUAD_ROWS + len(emitted_squads) - 1],
            },
            "identity_domain": "CMBS type_tag_5 squad table index",
            "producer": PRODUCER,
        }

    appended_crew_rank = {crew_id: index for index, crew_id
                          in enumerate(sorted(appended_crew))}

    def _crew_document_row_index(entry: Dict[str, Any]) -> int:
        # A reused row lives at its existing position; an appended row follows
        # every carried row, ordered exactly as the document writes it.
        if entry.get("row_source") == "existing":
            return int(entry["existing_row_index"])
        return len(existing_rows) + appended_crew_rank[entry["source_id"]]

    routes = [
        {
            "type_tag": 5,
            "source_id": entry["source_id"],
            "kind": entry["kind"],
            "emittable": entry["emittable"],
            "host_target_slot": entry["host_target_slot"],
            "target_identity_domain": entry.get("target_identity_domain"),
            "row_ref": (f"data/squad_rows.json#/rows/"
                        f"{sorted(emitted_squads).index(entry['source_id'])}"
                        if entry["emittable"] else None),
            "soldier_template_rows": [],
            "blocker": entry.get("blocker"),
        }
        for entry in squad_entries
    ] + [
        {
            "type_tag": 6,
            "source_id": entry["source_id"],
            "kind": entry["kind"],
            "emittable": entry["emittable"],
            "host_target_slot": entry["host_target_slot"],
            "target_identity_domain": entry.get("target_identity_domain"),
            "row_ref": (f"data/crew_template_rows.json#/rows/"
                        f"{_crew_document_row_index(entry)}"
                        if entry["emittable"] else None),
            "row_source": entry.get("row_source"),
            "soldier_template_rows": entry.get("soldier_template_rows") or [],
            "warnings": entry.get("warnings") or [],
            "blocker": entry.get("blocker"),
        }
        for entry in team_entries
    ]

    # A pool-reached crew row is not a type-5/6 leaf route: the pool slot keeps
    # the source crew id in its native param1 domain (the source constructor
    # writes slot param1 into node+0x18 for every non-type-2 slot) and the
    # loader resolves it late against the merged crew-template table.  It is
    # published beside the routes so no reader mistakes the union row for an
    # eagerly addressable node value.
    pool_crew_records = [
        {
            "type_tag": 4,
            "kind": entry["kind"],
            "source_id": entry["source_id"],
            "source_crew_template_id": entry["source_id"],
            "source_param1": entry.get("source_param1", entry["source_id"]),
            "source_param1_domain": entry.get("source_param1_domain"),
            "emittable": entry["emittable"],
            "host_target_slot": entry["host_target_slot"],
            "target_identity_domain": entry.get("target_identity_domain"),
            "requires_late_crew_template_resolution": entry.get(
                "requires_late_crew_template_resolution", False),
            "row_ref": (f"data/crew_template_rows.json#/rows/"
                        f"{_crew_document_row_index(entry)}"
                        if entry["emittable"] else None),
            "row_source": entry.get("row_source"),
            "owners": [owner for reach in entry["reaches"]
                       for owner in reach.get("owners") or []],
            "soldier_template_rows": entry.get("soldier_template_rows") or [],
            "warnings": entry.get("warnings") or [],
            "blocker": entry.get("blocker"),
        }
        for entry in pool_entries
    ]

    pool_late_consumer_contract = {
        "rule": (
            "a converted pool slot declares the source crew id in param1 "
            "(source_param1). The source constructor FUN_00588400 writes slot param1 "
            "into node+0x18 for every non-type-2 slot and the pool selector "
            "FUN_0072C990 preserves a positive value, so the final type-4 leaf reads "
            "that source id. The id is NOT a host row: the loader resolves "
            "(manifest source_title, source_param1) against data/crew_template_rows.json "
            "and supplies the assigned merged union row (native 749 + rank) only to "
            "the crew consumer's actual index at the late hook. Values at or above "
            "0x2ED are rewritten by the native option selector, so the native "
            "node+0x18/+0x1C stay selector-safe (the source id) and are never "
            "overwritten with the union row; no early pool node may be required to "
            "carry a 749+ row"),
        "source_param1_field": "source_param1",
        "source_param1_domain": "CMBS team-row / crew-view index",
        "native_node_fields": (
            "node+0x18/+0x1C keep the selector-safe declared value; the union row is "
            "passed to the crew consumer only (late hook EDX) and is not written back "
            "into native fields"),
        "resolution_state": (
            "the late-lowering registry maps the node to the assigned union row only; "
            "the source crew id is a registration-time check, and the "
            "accepted-before/after-resolve state is carried by the formation slot's "
            "own resolved-row metadata and the node's registration"),
        "resolution_file": "data/crew_template_rows.json",
        "union_row_basis": (
            "native 749 rows + rank over every row of this file sorted by "
            "(source_title, source_crew_template_id)"),
        "skipped_pool_slots_are_not_missing_rows": (
            "a captured pool slot with no consumed crew index (for example pool 87 "
            "slot 1, node+0x18 <= 0 and every candidate +0x10 clamps to 0) is a "
            "legitimate skip: it produces no row and no route, never a missing-row "
            "blocker"),
    }

    # Every source crew-definition row a team or pool crew slot names is a
    # requirement on the allocator. The list is emitted whether or not the
    # private document already covers it, so the batch can pass exactly these
    # ids to allocate_private_d40_crew_rows.py --template-ids.
    requirements: Dict[int, Dict[str, Any]] = {}
    crew_requirement_rows: Dict[int, Dict[str, Any]] = {
        **team_rows, **pool_rows, **specialist_team_rows}
    for crew_id, row in sorted(crew_requirement_rows.items()):
        reach_kind = ("pool_crew_template_row" if crew_id in pool_rows else
                      "team_crew_template_row")
        for slot in row["slots"]:
            template_id = slot["crew_definition_row"]
            if template_id == 0:
                continue
            entry = requirements.setdefault(template_id, {
                "source_crew_definition_row": template_id,
                "identity_domain": "CMBS SoldierTemplate / crew-definition consumer slice index",
                "team_slots": [],
                "pool_crew_slots": [],
                "allocated": template_id in private.by_template,
            })
            slot_entry = {
                "source_crew_template_id": crew_id,
                "slot_index": slot["slot_index"],
                "seat_value": slot["seat_value"],
                "reach": reach_kind,
            }
            if crew_id in team_rows:
                slot_entry["source_team_id"] = crew_id
            entry["team_slots"].append(slot_entry)
            if crew_id in pool_rows:
                entry["pool_crew_slots"].append(slot_entry)
    missing_templates = sorted(template_id for template_id in requirements
                               if not requirements[template_id]["allocated"])

    summary = {
        "squad_route_count": len(squad_entries),
        "squad_emittable": len(emitted_squads),
        "team_route_count": len(team_entries),
        "team_emittable": len(emitted_team_rows),
        "pool_crew_route_count": len(pool_entries),
        "pool_crew_emittable": len(emitted_pool_rows),
        "crew_template_row_count": len(emitted_crew),
        "crew_template_appended_row_count": len(appended_crew),
        "crew_template_reused_row_count": len(emitted_crew) - len(appended_crew),
        "tag9_record_count": tag9_section["summary"]["tag9_record_count"],
        "tag9_emittable": tag9_section["summary"]["tag9_emittable"],
        "tag9_selector_rows_planned": tag9_section["summary"]["tag9_selector_rows_planned"],
        "tag9_payload_rows_planned": tag9_section["summary"]["tag9_payload_rows_planned"],
        "tag9_ammo_dependency_count": tag9_section["summary"]["tag9_ammo_dependency_count"],
        "tag9_ammo_unresolved_count": tag9_section["summary"]["tag9_ammo_unresolved_count"],
        "blocker_count": len(blockers),
        "soldier_template_ids": needs["soldier_template_ids"],
        "pool_crew_ids": needs["pool_crew_ids"],
        "private_crew_rows_provided": private.provided,
        "name_namespace_provided": namespace is not None,
        "existing_crew_row_count": len(existing_rows),
        "appended_crew_row_count": len(appended_crew),
        "reused_existing_crew_row_count": len(emitted_crew) - len(appended_crew),
        "crew_union_row_range": (
            [groups.HOST_CREW_TEMPLATE_ROWS,
             groups.HOST_CREW_TEMPLATE_ROWS + len(existing_rows) + len(appended_crew) - 1]
            if existing_rows or appended_crew else None),
        "warning_count": sum(len(entry.get("warnings") or [])
                             for entry in team_entries + pool_entries),
        "crew_definition_template_ids": sorted(requirements),
        "crew_definition_templates_missing": missing_templates,
        "host_geometry": groups.GEOMETRY,
    }

    return {
        "rows": {
            "routes": routes,
            "squads": squad_entries,
            "teams": team_entries,
            "pool_crew_records": pool_crew_records,
            "tag9_rows": tag9_section["row_document"],
            "squad_document": squad_document,
            "team_document": team_document,
        },
        "routes_document": {
            "schema": ROUTES_SCHEMA,
            "producer": PRODUCER,
            "source_title": source_title,
            "target_title": TARGET_TITLE,
            "source_program": str(source_exe),
            "host_program": str(host_exe),
            "source_identity_domains": {
                "squad": "CMBS type_tag_5 squad index",
                "team": "CMBS type_tag_6 team index",
                "pool_crew": "CMBS team-row / crew-view index (pool slot param1)",
            },
            "field_rules": FIELD_RULES,
            "host_geometry": groups.GEOMETRY,
            "closure": {
                "roots": needs["roots"],
                "source": needs["source"],
                "squad_ids": needs["squad_ids"],
                "team_ids": needs["team_ids"],
                "pool_crew_ids": needs["pool_crew_ids"],
                "pool_crew_owners": needs["pool_crew_owners"],
                "soldier_template_ids": needs["soldier_template_ids"],
            },
            "routes": routes,
            # The per-family detail collections are deliberately NOT named
            # "squads"/"teams": pack_builder.read_personnel_group_rows reads a
            # "squads"/"teams" collection as a second route list and would see
            # every route twice.
            "squad_records": squad_entries,
            "team_records": team_entries,
            # Type-4 pool-reached crew rows travel beside the routes: the loader
            # resolves their source_param1 late, and pack_builder's route reader
            # only accepts type-5/type-6 leaf routes in "routes".
            "pool_crew_records": pool_crew_records,
            "pool_crew_late_consumer_contract": pool_late_consumer_contract,
            # Type-9 support rows travel beside the routes: pack_builder's route
            # reader only accepts type-5/6 leaf routes in "routes", so a type-9
            # entry there would refuse the whole pack. A reader that admits
            # type_tag 9 consumes this collection instead.
            "support_unit_records": tag9_section["records"],
            "tag9_row_document": tag9_section["row_document"],
            "tag9_geometry": tag9_section["host_geometry"],
            "tag9_summary": tag9_section["summary"],
            "crew_definition_requirements": {
                "rule": (
                    "each team or pool crew slot dword0 is a source crew-definition row; the "
                    "produced row carries the allocated private reference tag "
                    "0x43000000|ordinal and this producer never derives an ordinal. The ids "
                    "below are the exact allocate_private_d40_crew_rows.py --template-ids "
                    "argument"),
                "template_ids": sorted(requirements),
                "missing_template_ids": missing_templates,
                "requirements": [requirements[template_id]
                                 for template_id in sorted(requirements)],
            },
            "blockers": blockers,
            "summary": summary,
        },
        "source_document": {
            "schema": groups.SCHEMA,
            "producer": PRODUCER,
            "source_title": source_title,
            "target_title": TARGET_TITLE,
            "source_program": str(source_exe),
            "host_program": str(host_exe),
            "host_geometry": groups.GEOMETRY,
            "field_rules": FIELD_RULES,
            "source_rows": {
                "squads": [squad_rows[sid] for sid in sorted(squad_rows)],
                "teams": [team_rows[tid] for tid in sorted(team_rows)],
                "pool_crew_rows": [pool_rows[cid] for cid in sorted(pool_rows)],
            },
            "native_token_sets": {
                "squad_row_count": len(native_squad_tokens),
                "squad_token_max": max(native_squad_tokens) if native_squad_tokens else 0,
                "crew_template_row_count": len(native_crew_tokens),
                "crew_template_token_max": max(native_crew_tokens) if native_crew_tokens else 0,
            },
            "disagreements": disagreements,
            "closure": {
                "roots": needs["roots"],
                "source": needs["source"],
                "squad_ids": needs["squad_ids"],
                "team_ids": needs["team_ids"],
                "pool_crew_ids": needs["pool_crew_ids"],
                "soldier_template_ids": needs["soldier_template_ids"],
            },
        },
    }


def _write(path: Path, document: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Convert reachable CMBS type-5 squads / type-6 teams into host union rows.")
    parser.add_argument("--source-exe", type=Path, required=True,
                        help="CMBS executable read statically (never executed)")
    parser.add_argument("--host-exe", type=Path, required=True,
                        help="CMSF2 executable read statically for the native token sets")
    parser.add_argument("--personnel-graph", type=Path, required=True,
                        help="accepted closure graph (aio.cmx2.personnel-source-graph.v1) or "
                             "infantry_source.json; the squad/team id sets are read from it")
    parser.add_argument("--pool-crew-rows", type=Path, default=None,
                        help=("pool crew source rows (aio.cmx2.pool-crew-source-rows.v1); the "
                              "crew views they declare are converted into the same merged "
                              "749-native crew-template family as the type-6 team rows, and "
                              "their owning pool slots are published beside the routes"))
    parser.add_argument("--specialist-teams-capture", type=Path, default=None,
                        help=("Specialist Teams companion capture "
                              "(aio.cmx2.teams-source-catalog-capture.v1); its distinct "
                              "source_team_rows are converted into the same merged 749-native "
                              "crew-template family without creating duplicate rows"))
    parser.add_argument("--private-crew-rows", type=Path, default=None,
                        help="aio.private-personnel-d40-crew-rows.v1 from "
                             "allocate_private_d40_crew_rows.py; supplies the private "
                             "crew-definition references the team slots carry")
    parser.add_argument("--name-namespace", type=Path, default=None,
                        help="aio.cmbs.name-namespace.v1 prepared Name namespace")
    parser.add_argument("--role-catalog", type=Path, default=None,
                        help="aio.cmx2.personnel-role-catalog.wave62.v1; adds role names to the "
                             "emitted slot identity (display only)")
    parser.add_argument("--ammo-crosswalk", type=Path, default=None,
                        help=("aio.ammo-crosswalk.v1; maps the type_tag 9 payload's source Ammo "
                              "row indices to host rows. Without it every tag-9 ammunition "
                              "dependency is reported as unresolved instead of guessed"))
    parser.add_argument("--tag9-rows-out", type=Path, default=None,
                        help=("aio.cmx2.tag9-support-union-rows.v1 plan document (selector + "
                              "payload buffers and the installer contract); never installable "
                              "until the host tables gain a union installer"))
    parser.add_argument("--existing-crew-template-rows", type=Path, default=None,
                        help="the crew-template rows the same pack ships (data/"
                             "crew_template_rows.json after pack_builder); used to compute the "
                             "exact union row of every team row")
    parser.add_argument("--routes-out", type=Path, default=None,
                        help="aio.cmx2.personnel-group-rows.v1 for pack_builder "
                             "--personnel-groups")
    parser.add_argument("--squad-rows-out", type=Path, default=None,
                        help="aio.cmx2.squad-union.v1 document (pack data/squad_rows.json)")
    parser.add_argument("--crew-template-rows-out", type=Path, default=None,
                        help="merged cmsf2-crew-template-merged-rows-v1 document (pack "
                             "data/crew_template_rows.json)")
    parser.add_argument("--source-records-out", type=Path, default=None,
                        help="static source rows, token sets and relocations")
    parser.add_argument("--identity-registry", type=Path, default=None,
                        help="permanent wire identity ledger JSON shared across pack stages")
    parser.add_argument("--pack-id", type=str, default="aio_cmbs_runtime",
                        help="pack_id owner recorded in --identity-registry")
    args = parser.parse_args(argv)

    if not any((args.routes_out, args.squad_rows_out, args.crew_template_rows_out,
                args.source_records_out, args.tag9_rows_out)):
        parser.exit(2, "refused: no output path was named\n")

    try:
        needs_document = _load_json(args.personnel_graph, "personnel graph")
        private_rows = (_load_json(args.private_crew_rows, "private crew rows")
                        if args.private_crew_rows is not None else None)
        name_namespace = (_load_json(args.name_namespace, "name namespace")
                          if args.name_namespace is not None else None)
        role_catalog = (_load_json(args.role_catalog, "role catalog")
                        if args.role_catalog is not None else None)
        existing = (_load_json(args.existing_crew_template_rows, "existing crew-template rows")
                    if args.existing_crew_template_rows is not None else None)
        pool_crew_rows = (_load_json(args.pool_crew_rows, "pool crew source rows")
                          if args.pool_crew_rows is not None else None)
        specialist_teams = (_load_json(args.specialist_teams_capture, "specialist teams capture")
                            if args.specialist_teams_capture is not None else None)
        ammo_crosswalk = (_load_json(args.ammo_crosswalk, "ammo crosswalk")
                          if args.ammo_crosswalk is not None else None)
        result = build_document(
            source_exe=args.source_exe, host_exe=args.host_exe,
            needs_document=needs_document, private_rows=private_rows,
            name_namespace=name_namespace, role_catalog=role_catalog,
            existing_crew_rows=existing, pool_crew_rows=pool_crew_rows,
            specialist_teams_document=specialist_teams,
            ammo_crosswalk=ammo_crosswalk,
            identity_registry_path=args.identity_registry,
            pack_id=args.pack_id)
    except (OSError, ValueError, groups.GroupSourceError, ConvertError) as exc:
        parser.exit(2, f"refused: {exc}\n")

    routes_document = result["routes_document"]
    if args.routes_out is not None:
        _write(args.routes_out, routes_document)
    rows = result["rows"]
    written: Dict[str, Any] = {
        "routes": str(args.routes_out) if args.routes_out else None,
        "squad_rows": None,
        "crew_template_rows": None,
        "source_records": None,
    }
    skipped: Dict[str, str] = {}
    if args.squad_rows_out is not None:
        if rows["squad_document"] is None:
            # An empty squad table is not written over a pack: the gap is fully
            # described in the routes document and no loader file is invented.
            skipped["squad_rows"] = (
                "no squad row is emittable; the routes document carries every blocker")
        else:
            squad_document = dict(rows["squad_document"])
            squad_document["blockers"] = [
                blocker for blocker in routes_document["blockers"] if blocker["type_tag"] == 5]
            _write(args.squad_rows_out, squad_document)
            written["squad_rows"] = str(args.squad_rows_out)
    if args.crew_template_rows_out is not None:
        if rows["team_document"] is None:
            # A pack may already ship tag-4 crew rows; writing an empty document
            # here would delete them, so the file is left exactly as it is.
            skipped["crew_template_rows"] = (
                "no team or pool crew row is emittable; the existing crew-template rows are "
                "left untouched and every blocker is in the routes document")
        else:
            team_document = dict(rows["team_document"])
            team_document["blockers"] = [
                blocker for blocker in routes_document["blockers"]
                if blocker["type_tag"] in (4, 6)]
            _write(args.crew_template_rows_out, team_document)
            written["crew_template_rows"] = str(args.crew_template_rows_out)
    if args.source_records_out is not None:
        _write(args.source_records_out, result["source_document"])
        written["source_records"] = str(args.source_records_out)
    if args.tag9_rows_out is not None:
        if rows["tag9_rows"] is None:
            skipped["tag9_rows"] = (
                "no type_tag 9 leaf is reached; an empty row document is never fabricated")
        else:
            _write(args.tag9_rows_out, rows["tag9_rows"])
            written["tag9_rows"] = str(args.tag9_rows_out)

    summary = routes_document["summary"]
    print(json.dumps({
        "squads": f"{summary['squad_emittable']}/{summary['squad_route_count']}",
        "teams": f"{summary['team_emittable']}/{summary['team_route_count']}",
        "pool_crew": f"{summary['pool_crew_emittable']}/{summary['pool_crew_route_count']}",
        "tag9": (f"{summary['tag9_emittable']}/{summary['tag9_record_count']} "
                 f"selector_rows={summary['tag9_selector_rows_planned']} "
                 f"payload_rows={summary['tag9_payload_rows_planned']} "
                 f"ammo_unresolved={summary['tag9_ammo_unresolved_count']}"),
        "crew_template_rows": summary["crew_template_row_count"],
        "blockers": summary["blocker_count"],
        "private_crew_rows_provided": summary["private_crew_rows_provided"],
        "outputs": written,
        "skipped_outputs": skipped,
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
