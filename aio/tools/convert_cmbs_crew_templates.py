#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Convert reachable CMBS crew views into the CMSF2 crew-template union rows.

The source side is the canonical unified export
(``source_generator_cmbs.py`` -> ``source_fields/cmbs_source_fields.json``).
The crew template is **not** a separate source family: it is the ``+0x04``
consumer window of a ``personnel_team`` row. This converter therefore reads the
already emitted team records and the already emitted soldier-template /
weapon-definition rows, and never opens the source executable.

Host evidence is read statically from the explicit ``--host-exe`` (the CMSF2
executable; a PE file read, never a running process):

===========================  ==========  =====  ==================================
table                        VA          stride rows
===========================  ==========  =====  ==================================
crew-definition rows         0x00C52D80  0x18   815
role table (names)           0x00B6BE2C  0x6C   32
weapon-set rows (view)       0x00B272C4  0x38   -
weapon-definition-40 rows    0x00B23EC4  0x40   -
native crew-template tokens  0x00B7C724  0x54   749
===========================  ==========  =====  ==================================

The slot's consumer is the allocator's private crew-definition row compiled for
that exact source crew-definition slice.  A source slice is never mapped onto a
host crew-definition row merely because the recorded consumer-read facts agree:

* the role index (source slice ``+0x04`` == host row ``+0x08``),
* the profile index (source slice ``+0x08`` == host row ``+0x0C``),
* the weapon-set window (three DWORDs at row ``+0x28``, recorded as
  ``zero_tuple_equal`` when zero), and
* the weapon-definition-40 consumer-read **word union** after projecting each
  read nonzero title-local packet id through the existing scoped typed binding
  (keyed by crew-definition row / d40 row / request slot). The count-first
  loader FUN_006AA820 and the id-first inventory FUN_006BD420 are independent,
  so both guards are tracked: a ``count < 1`` stop never ends the scan while
  the id-first reader is still active, and vice versa.

Those host facts are recorded per slot as an auditable *diagnostic comparison*.
The ``0x0C`` key is a title-local 0x3C4 profile-table index (host FUN_0069F860,
source mirror FUN_006A6070). The cross-title index assignment is explicitly
unmapped, and the rows at one index are different rows with different selector
predicates and result dwords, so index equality proves nothing about the
profile or appearance a slot would show. A host (role, profile index) pair
present in the table therefore never replaces the source's own private chain;
``role_profile_index_pair_absent`` remains a diagnostic about the host table.

A nonzero packet id with no scoped binding is reported as
``equipment_packet_id_unmapped`` with reason code ``NO_APPROVED_BINDING``;
that is a statement about the scoped approved binding evidence only, not about
native context resolution or content inequivalence, and no identity is
guessed. Ammo *item* crosswalks, byte-equality candidates, global packet maps
and fuzzy matches are never used as packet mappings.

The private crew-definition row is installable when its payload is allocated
and the private profile row it tags (the row for its source
``profile_definition_index``) is present with status
``ALLOCATED_COMPLETE_PROFILE_ROW``.  A row whose own payload is allocated but
whose weapon-set row still carries unresolved semantics is reported as mapped
with those gaps, not as a missing row.  A missing allocator row or an
absent/pending private profile row leaves the slot unmapped: no same-number
host row is substituted for the source appearance.  Any crew template whose
slots cannot all be mapped this way is **not emitted**;
it is listed under ``unmapped`` with per-slot reasons. No host default and no
synthesized crew-definition row is ever written.
The mapping claim covers exactly the recorded facts, never "every
consumer-read field" of a record.

The output document is the loader contract (``cmsf2-crew-template-merged-rows-
v1``): ``source_template_index``/``source_crew_template_id``, ``token``, the
five header DWORDs and the parallel slot arrays. The union row index and the
row's ``+0x50`` are assigned by the runtime, never here.

Name projection: the crew header ``+0x08``/``+0x0C`` are title-local Name
indices. They are projected through the prepared Name namespace
(``materialize_cmbs_names.py`` -> ``name_namespace.json``) so a source index is
never written as if it were a host Name index.
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from parser_cmbs import MiniPE  # noqa: E402
from allocate_private_d40_crew_rows import (  # noqa: E402
    _d40_consumed_words, load_private_rows)

SOURCE_FIELDS_SCHEMA = "cmx2-aio-source-fields/v1"
CREW_VIEW_SOURCE_SCHEMA = "aio.crew-view-source-records/v1"
PROVENANCE_SCHEMA = "aio.crew-template-source-records/v1"
OUTPUT_SCHEMA = "cmsf2-crew-template-merged-rows-v1"
PACKET_BINDINGS_SCHEMA = "aio.personnel-packet-bindings.v1"
NAME_NAMESPACE_SCHEMA = "aio.cmbs.name-namespace.v1"

SOURCE_TITLE = "CMBS"
TARGET_TITLE = "CMSF2"

# Team row / crew view (source export geometry; must agree with the metadata).
TEAM_BASE_VA = 0x00B88890
TEAM_STRIDE = 0x54
CREW_VIEW_OFFSET = 0x04
CREW_TOKEN_OFFSET = 0x00
CREW_HEADER_OFFSETS = (0x04, 0x08, 0x0C, 0x10, 0x14)
CREW_SLOT_ARRAY_OFFSET = 0x18
CREW_SLOT_STRIDE = 0x08
CREW_SLOT_LIMIT = 7

# Crew-definition consumer slice geometry in the source export.
CREW_DEFINITION_SLICE_BASE_VA = 0x00C41D14
CREW_DEFINITION_SLICE_STRIDE = 0x18
CREW_DEFINITION_ROLE_OFFSET = 0x04
CREW_DEFINITION_PROFILE_OFFSET = 0x08
CREW_DEFINITION_WEAPON_SET_OFFSET = 0x0C
CREW_DEFINITION_EQUIPMENT_OFFSET = 0x10
CREW_DEFINITION_BORROWED_OFFSET = 0x14

# Host tables.
HOST_CREW_DEFINITION_BASE_VA = 0x00C52D80
HOST_CREW_DEFINITION_STRIDE = 0x18
HOST_CREW_DEFINITION_ROWS = 815
HOST_WEAPON_SET_BASE_VA = 0x00B272C4
HOST_WEAPON_SET_STRIDE = 0x38
HOST_WEAPON_SET_CONTENT_OFFSET = 0x28
HOST_WEAPON_SET_CONTENT_BYTES = 0x0C
HOST_D40_BASE_VA = 0x00B23EC4
HOST_D40_STRIDE = 0x40
HOST_D40_CONTENT_BYTES = 0x3C
HOST_CREW_TEMPLATE_BASE_VA = 0x00B7C724
HOST_CREW_TEMPLATE_STRIDE = 0x54
HOST_CREW_TEMPLATE_ROWS = 749

# Source consumer-window bases of the two content tables referenced by a
# crew-definition slice (+0x0C weapon set, +0x10 weapon-definition-40). The
# source export emits these rows at the same consumer-window geometry.
SOURCE_D38_BASE_VA = 0x00B66CB4
SOURCE_D38_STRIDE = 0x38
SOURCE_D40_BASE_VA = 0x00B63B54
SOURCE_D40_STRIDE = 0x40

HOST_GEOMETRY = {
    "program": "CM Shock Force 2.exe",
    "crew_definition": {
        "base_va": f"0x{HOST_CREW_DEFINITION_BASE_VA:08X}",
        "stride": HOST_CREW_DEFINITION_STRIDE,
        "rows": HOST_CREW_DEFINITION_ROWS,
        "role_offset": 0x08,
        "profile_offset": 0x0C,
        "weapon_set_offset": 0x10,
        "equipment_offset": 0x14,
        "evidence": "aio/analysis/crew_template_mapping_20261106.md section 1, 4.5",
    },
    "weapon_set": {
        "base_va": f"0x{HOST_WEAPON_SET_BASE_VA:08X}",
        "stride": HOST_WEAPON_SET_STRIDE,
        "content_offset": HOST_WEAPON_SET_CONTENT_OFFSET,
        "content_bytes": HOST_WEAPON_SET_CONTENT_BYTES,
        "evidence": "aio/analysis/crew_template_mapping_20261106.md section 5.2",
    },
    "weapon_definition_40": {
        "base_va": f"0x{HOST_D40_BASE_VA:08X}",
        "stride": HOST_D40_STRIDE,
        "content_bytes": HOST_D40_CONTENT_BYTES,
        "evidence": "aio/analysis/crew_template_mapping_20261106.md section 5.2",
    },
    "native_crew_template": {
        "base_va": f"0x{HOST_CREW_TEMPLATE_BASE_VA:08X}",
        "stride": HOST_CREW_TEMPLATE_STRIDE,
        "rows": HOST_CREW_TEMPLATE_ROWS,
        "token_offset": 0x00,
        "evidence": "aio/analysis/crew_template_mapping_20261106.md sections 1, 2",
    },
}

FIELD_RULES = {
    "0x00": "source token carried verbatim (crew view +0x00, i.e. team row +0x04)",
    "0x04": (
        "source value carried verbatim; only analyzed host comparison is == 0x1D "
        "and the source value lives in the same domain"),
    "0x08": (
        "source title-local Name index projected through the prepared Name "
        "namespace (display only; never the raw source index)"),
    "0x0C": (
        "second source title-local Name index projected through the prepared "
        "Name namespace (display only; never the raw source index)"),
    "0x10": "source value carried verbatim (0 in every analyzed row)",
    "0x14": "source value carried verbatim (0 in every analyzed row)",
    "0x18": (
        "slot dword0 mapped to an existing host crew-definition row only when "
        "role index, profile index (+0x0C as a selection constraint), the "
        "weapon-set window and the projected weapon-definition-40 consumer-read "
        "word union all agree"),
    "0x1C": "slot dword1 carried verbatim (copied to unit+0x130, default 5)",
    "0x50": (
        "NOT a source field: the loader/runtime writes union_row + 1; the crew "
        "view's +0x50 is the next team row's +0x00 identity prefix"),
}


class ConvertError(Exception):
    """The inputs are missing, inconsistent or use an unexpected geometry."""


def _load_json(path: Path, label: str) -> Dict[str, Any]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            document = json.load(handle)
    except OSError as exc:
        raise ConvertError(f"cannot read {label} at {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ConvertError(f"invalid JSON in {label} at {path}: {exc}") from exc
    if not isinstance(document, dict):
        raise ConvertError(f"{label} at {path} must be a JSON object")
    return document


def _hex_int(value: Any) -> Optional[int]:
    if not isinstance(value, str):
        return None
    try:
        return int(value, 16)
    except ValueError:
        return None


def _u32(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<I", raw, offset)[0]


def _u16(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<H", raw, offset)[0]


class HostTables:
    """Static reads of the explicit CMSF2 executable (no process, no injection)."""

    def __init__(self, exe_path: Path):
        self.pe = MiniPE(str(exe_path))
        self.exe_path = str(exe_path)
        self._crew_rows: Optional[List[Dict[str, Any]]] = None
        # Fail early if the analyzed tables are not file-backed in this build.
        self.native_tokens = []
        for index in range(HOST_CREW_TEMPLATE_ROWS):
            raw = self._read(HOST_CREW_TEMPLATE_BASE_VA
                             + index * HOST_CREW_TEMPLATE_STRIDE,
                             HOST_CREW_TEMPLATE_STRIDE, "native crew-template row")
            self.native_tokens.append(_u16(raw, 0))

    def _read(self, va: int, length: int, label: str) -> bytes:
        try:
            return self.pe.read_bytes_at_va(va, length)
        except ValueError as exc:
            raise ConvertError(
                f"{label} at 0x{va:08X} is not a file-backed range of {self.exe_path}: "
                f"{exc}") from exc

    def crew_definition_row(self, index: int) -> Dict[str, Any]:
        if not 0 <= index < HOST_CREW_DEFINITION_ROWS:
            raise ConvertError(
                f"host crew-definition row {index} is outside the analyzed "
                f"{HOST_CREW_DEFINITION_ROWS}-row table")
        va = HOST_CREW_DEFINITION_BASE_VA + index * HOST_CREW_DEFINITION_STRIDE
        raw = self._read(va, HOST_CREW_DEFINITION_STRIDE,
                         "host crew-definition row")
        return {
            "host_row_index": index,
            "va": f"0x{va:08X}",
            "raw_hex": raw.hex(),
            "role_index": _u32(raw, 0x08),
            "field_0x0C": _u32(raw, 0x0C),
            "weapon_set_index": _u32(raw, 0x10),
            "equipment_index": _u32(raw, 0x14),
        }

    def weapon_set_content(self, index: int) -> bytes:
        va = (HOST_WEAPON_SET_BASE_VA + index * HOST_WEAPON_SET_STRIDE
              + HOST_WEAPON_SET_CONTENT_OFFSET)
        return self._read(va, HOST_WEAPON_SET_CONTENT_BYTES, "host weapon-set row")

    def weapon_set_row(self, index: int) -> bytes:
        """The full 0x38-byte D38 consumer window (all four pair slots + tail)."""
        va = HOST_WEAPON_SET_BASE_VA + index * HOST_WEAPON_SET_STRIDE
        return self._read(va, HOST_WEAPON_SET_STRIDE, "host weapon-set row")

    def d40_content(self, index: int) -> bytes:
        va = HOST_D40_BASE_VA + index * HOST_D40_STRIDE
        return self._read(va, HOST_D40_CONTENT_BYTES,
                          "host weapon-definition-40 row")

class NameNamespace:
    """The prepared CMBS Name namespace (source index -> prepared host index)."""

    def __init__(self, document: Dict[str, Any]):
        if document.get("schema") != NAME_NAMESPACE_SCHEMA:
            raise ConvertError(
                f"name namespace schema must be {NAME_NAMESPACE_SCHEMA!r}, got "
                f"{document.get('schema')!r}")
        entries = document.get("entries")
        if not isinstance(entries, list) or not entries:
            raise ConvertError("name namespace carries no entries")
        self.document = document
        self.by_source_index: Dict[int, Dict[str, Any]] = {}
        for entry in entries:
            if not isinstance(entry, dict):
                raise ConvertError("name namespace entries must be objects")
            index = entry.get("source_index")
            if type(index) is not int:
                raise ConvertError("name namespace entry has no source_index")
            if index in self.by_source_index:
                raise ConvertError(f"name namespace repeats source index {index}")
            self.by_source_index[index] = entry
        self.summary = document.get("summary") or {}

    def project(self, source_index: int) -> Dict[str, Any]:
        """Returns the prepared host index and how it was obtained."""
        if source_index == 0:
            return {"source_name_index": 0, "prepared_host_name_index": 0,
                    "name_binding_mode": "ZERO_SENTINEL_PRESERVED",
                    "requires_name_resource_extension": False}
        entry = self.by_source_index.get(source_index)
        if entry is None:
            raise ConvertError(
                f"source Name index {source_index} is absent from the prepared Name "
                "namespace; the raw source index is never written as a host index")
        existing = entry.get("existing_host_name_index")
        if existing is not None:
            return {
                "source_name_index": source_index,
                "prepared_host_name_index": existing,
                "name_binding_mode": "EXISTING_HOST_NAME",
                "requires_name_resource_extension": False,
                "existing_host_name_match_basis": entry.get(
                    "existing_host_name_match_basis"),
            }
        prepared = entry.get("prepared_host_index")
        if type(prepared) is not int:
            raise ConvertError(
                f"source Name index {source_index} has no prepared host index")
        return {
            "source_name_index": source_index,
            "prepared_host_name_index": prepared,
            "name_binding_mode": "PREPARED_APPEND_NAME",
            "requires_name_resource_extension": True,
        }


def _source_records(document: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
    if document.get("schema") != SOURCE_FIELDS_SCHEMA:
        raise ConvertError(
            f"source fields schema must be {SOURCE_FIELDS_SCHEMA!r}, got "
            f"{document.get('schema')!r}")
    if document.get("source_title") != SOURCE_TITLE:
        raise ConvertError(
            f"source fields title must be {SOURCE_TITLE!r}, got "
            f"{document.get('source_title')!r}")
    records = document.get("records")
    if not isinstance(records, list) or not records:
        raise ConvertError("source fields document carries no records")
    families: Dict[str, List[Dict[str, Any]]] = {}
    for record in records:
        if not isinstance(record, dict):
            raise ConvertError("source field records must be objects")
        families.setdefault(record.get("entity_type"), []).append(record)
    return families


def _crew_view(document: Dict[str, Any]) -> Dict[str, Any]:
    view = document.get("crew_view_source")
    if not isinstance(view, dict):
        raise ConvertError(
            "source fields document carries no crew_view_source block; the crew "
            "reachability must be generated by the canonical source export")
    metadata = view.get("metadata")
    if not isinstance(metadata, dict) or metadata.get("schema") != CREW_VIEW_SOURCE_SCHEMA:
        raise ConvertError(
            "crew_view_source.metadata is missing or does not declare "
            f"{CREW_VIEW_SOURCE_SCHEMA!r}")
    templates = view.get("crew_templates")
    if not isinstance(templates, list):
        raise ConvertError("crew_view_source.crew_templates must be a list")
    return view


def _index_by_source_index(records: List[Dict[str, Any]],
                           family: str) -> Dict[int, Dict[str, Any]]:
    indexed: Dict[int, Dict[str, Any]] = {}
    for record in records:
        index = record.get("source_index")
        if type(index) is not int:
            raise ConvertError(f"{family} record has no integer source_index")
        if index in indexed:
            raise ConvertError(f"{family} repeats source index {index}")
        indexed[index] = record
    return indexed


def _record_bytes(record: Dict[str, Any], expected_va: int, expected_size: int,
                  label: str) -> bytes:
    raw_hex = record.get("raw_bytes")
    if not isinstance(raw_hex, str):
        raise ConvertError(f"{label} has no hex raw_bytes")
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError as exc:
        raise ConvertError(f"{label} has malformed raw_bytes: {exc}") from exc
    if len(raw) != expected_size or record.get("raw_size") != expected_size:
        raise ConvertError(
            f"{label} carries {len(raw)}/{record.get('raw_size')!r} bytes, "
            f"expected {expected_size}")
    declared_va = _hex_int(record.get("raw_va"))
    if declared_va != expected_va:
        raise ConvertError(
            f"{label} declares raw_va {record.get('raw_va')!r}, expected "
            f"0x{expected_va:08X}")
    return raw


EQUIVALENCE_RULE = {
    "scope": (
        "a source crew-definition slice maps to a host crew-definition row only "
        "when every analyzed consumer-read fact for that pair is equal; the "
        "claim is limited to the recorded facts and is not a claim that the "
        "whole record is equivalent"),
    "role_index": "source slice +0x04 == host row +0x08",
    "profile_index": (
        "source slice +0x08 and host row +0x0C are both title-local 0x3C4 "
        "profile-table indices (host FUN_0069F860: 0xC52D8C + idx*0x18 then "
        "0xB6CE50 + idx*0x3C4; source mirror FUN_006A6070: 0xC41D1C then "
        "0xB62870). The cross-title index assignment is unmapped and the rows "
        "at one index are different rows with different selector predicates "
        "and result dwords, so index equality is recorded only as a diagnostic "
        "(profile_index_selection = "
        "unmapped_domain_equality_recorded_as_diagnostic_only). It is not a "
        "selection constraint, not a cross-title identity or alias and not "
        "profile/appearance equivalence. A (role, profile index) pair present "
        "in the host table never substitutes the source's own private chain"),
    "private_chain": (
        "the consumer selected for a slot is the allocator's private "
        "crew-definition row compiled for that exact source crew-definition "
        "slice. It is installable when its payload is allocated AND the "
        "private profile row it tags (the row for its source "
        "profile_definition_index) is present with status "
        "ALLOCATED_COMPLETE_PROFILE_ROW. chain_complete covers the rest of the "
        "chain (weapon-set row semantics); a row whose payload is allocated "
        "but whose weapon-set row still declares unresolved fields is emitted "
        "with those exact gaps recorded, never silently dropped and never "
        "replaced by a host row. A missing allocator row or an absent/pending "
        "profile row leaves the slot unmapped: a same-number host row is not a "
        "substitute for the source appearance"),
    "native_comparison": (
        "the host (role index, profile index) pair plus the recorded "
        "weapon-set window and the projected d40 consumer-read word union are "
        "an auditable diagnostic comparison only; equal values never select the "
        "host row while an allocator document is supplied. Only a standalone "
        "converter run with no allocator document (--private-rows omitted) can "
        "select a host row, and it labels that selection native-only, never "
        "cross-title equivalence"),
    "weapon_set_content": (
        "source/host weapon-set row, the three DWORDs at row +0x28. Every "
        "reachable slice observed here carries a zero tuple, so the claim is "
        "recorded as zero_tuple_equal; a nonzero window is reported as "
        "nonzero_window_unverified (integer equality only) and never as full "
        "field equivalence"),
    "equipment_packet_identity": (
        "the d40 ammo packet id is title-local and is projected through the "
        "existing scoped typed binding before any host content is compared: "
        "keyed by (crew-definition row = personnel_soldier_template index, d40 "
        "row, request slot), because wave55's source_template_id is that "
        "0x18-stride row, not the crew template/team-row id. Ammo *item* "
        "crosswalks and byte-equality candidates are never used as a packet "
        "mapping. A zero packet id is the id-first guard/sentinel and is "
        "compared raw, never projected"),
    "equipment_content": (
        "after projection, the two consumers' read union is equal word by "
        "word: the count-first loader FUN_006AA820 and the id-first inventory "
        "FUN_006BD420 are independent, so both guards are tracked and a stop "
        "in one never ends the scan while the other is active (same policy as "
        "export_infantry_reachable._definition_40_source_fields and "
        "parser_cmbs ammo_pair_consumer_policy)"),
    "equipment_unmapped": (
        "if any read nonzero packet id has no scoped binding, the slot is "
        "reported as equipment_packet_id_unmapped with reason_code "
        "NO_APPROVED_BINDING and that id. This is a statement about the scoped "
        "approved evidence only, not about native context resolution or "
        "content inequivalence: no Ammo row table is loaded here, so no "
        "CONTEXT_REQUIRED/NATIVE_* status is claimed and no identity is "
        "guessed"),
    "selection": (
        "exactly one consumer is selected per slot and it is recorded on the "
        "slot (private_crew_definition_reference and crew_definition_"
        "reference_kind = private). Every host candidate and content-equal row "
        "is recorded for audits but does not decide the consumer. This is a "
        "producer selection for the source's own row, not a title identity"),
    "no_match": (
        "the slot is unresolved and its crew template is not emitted: an "
        "unprojected packet id, a missing private allocator row, an absent or "
        "pending private profile row, or (standalone mode only) no host row "
        "equal on the recorded facts"),
}


def _decode_crew_template(template: Dict[str, Any],
                          team_raw: bytes) -> Dict[str, Any]:
    view = team_raw[CREW_VIEW_OFFSET:CREW_VIEW_OFFSET + 0x50]
    metadata_view_hex = template.get("crew_view_raw_hex")
    try:
        metadata_view = (bytes.fromhex(metadata_view_hex)
                         if isinstance(metadata_view_hex, str) else None)
    except ValueError as exc:
        raise ConvertError(
            f"crew view {template.get('source_crew_template_id')} metadata hex is "
            f"invalid: {exc}") from exc
    if metadata_view is not None and metadata_view != view:
        raise ConvertError(
            f"crew view {template.get('source_crew_template_id')} bytes disagree "
            "between the crew source metadata and the emitted team row")
    token = _u16(view, CREW_TOKEN_OFFSET)
    headers = [_u32(view, offset) for offset in CREW_HEADER_OFFSETS]
    slots: List[Dict[str, Any]] = []
    for slot_index in range(CREW_SLOT_LIMIT):
        offset = CREW_SLOT_ARRAY_OFFSET + slot_index * CREW_SLOT_STRIDE
        crew_row = _u32(view, offset)
        if crew_row == 0:
            break
        slots.append({"slot_index": slot_index, "crew_definition_row": crew_row,
                      "seat_value": _u32(view, offset + 4)})
    if token != template.get("token"):
        raise ConvertError(
            f"crew view {template.get('source_crew_template_id')} token disagrees "
            "between the crew source metadata and the emitted team row")
    metadata_slots = [
        {"slot_index": slot.get("slot_index"),
         "crew_definition_row": slot.get("crew_definition_row"),
         "seat_value": slot.get("seat_value")}
        for slot in template.get("slots") or []]
    if metadata_slots != slots:
        raise ConvertError(
            f"crew view {template.get('source_crew_template_id')} slots disagree "
            "between the crew source metadata and the emitted team row")
    return {"token": token, "headers": headers, "slots": slots,
            "crew_view_hex": view.hex()}


def _source_slice_fields(raw: bytes, label: str) -> Dict[str, int]:
    if len(raw) != CREW_DEFINITION_SLICE_STRIDE:
        raise ConvertError(
            f"{label} carries {len(raw)} bytes, expected "
            f"{CREW_DEFINITION_SLICE_STRIDE}")
    return {
        "role_index": _u32(raw, CREW_DEFINITION_ROLE_OFFSET),
        "field_0x0C": _u32(raw, CREW_DEFINITION_PROFILE_OFFSET),
        "weapon_set_index": _u32(raw, CREW_DEFINITION_WEAPON_SET_OFFSET),
        "equipment_index": _u32(raw, CREW_DEFINITION_EQUIPMENT_OFFSET),
    }


def _source_d38_content(raw: bytes) -> bytes:
    return raw[HOST_WEAPON_SET_CONTENT_OFFSET:
               HOST_WEAPON_SET_CONTENT_OFFSET + HOST_WEAPON_SET_CONTENT_BYTES]


def _project_packet_id(ctx: Dict[str, Any], crew_row: int, d40_id: int,
                       slot_index: int, packet_id: int
                       ) -> Tuple[Optional[int], bool]:
    """Projects one source d40 packet identity through the scoped typed binding.

    ``crew_row`` is the ``personnel_soldier_template`` index (the crew-definition
    slice at ``0x00C41D14``, stride ``0x18``), which is what the scoped wave55
    bindings name in ``source_template_id`` -- not the crew-template/team-row id.

    Only the scoped typed binding is consulted: same crew-definition row, same
    d40 row, same request slot, same source packet. No global packet-id map, no
    byte-equality candidate, model selector or fuzzy match is used, and an Ammo
    *item* crosswalk is never consulted. The second result marks a binding whose
    host Ammo row is a pack-private shadow row: such an id exists only in the
    pack's own Ammo table, so no native host crew-definition d40 window can
    carry it.
    """
    bindings = ctx.get("bindings") or {}
    binding = bindings.get((crew_row, d40_id, slot_index))
    if binding is not None and binding.get("source_packet_id") == packet_id:
        return binding.get("target_packet_id"), bool(
            binding.get("private_host_row"))
    return None, False


def _allocated_private_crew(private_manifest: Optional[Dict[str, Any]],
                            crew_row: int,
                            d40_id: int,
                            projected_words: List[Dict[str, Any]]
                            ) -> Tuple[Optional[Dict[str, Any]],
                                       Optional[Dict[str, Any]]]:
    """Looks up the allocator's private crew-definition row for this context.

    The lookup is keyed by the source crew-definition slice index alone, and
    the row's own D40 identity and packet pairs are checked against this
    slot's source/projected words before the row may be used.  Returns the
    crew-definition row and its private profile row, or ``(None, None)``.
    """
    if not private_manifest:
        return None, None
    row = (private_manifest.get("crew_by_template") or {}).get(crew_row)
    if row is None:
        return None, None
    if row.get("source_d40_id") != d40_id:
        raise ConvertError(
            f"private crew-definition row {crew_row} is allocated for "
            f"D40 {row.get('source_d40_id')}, not {d40_id}")
    pair_by_slot = {pair.get("slot"): pair
                    for pair in row.get("packet_pairs") or []}
    for word in projected_words:
        if not word["packet_id_read"]:
            continue
        pair = pair_by_slot.get(word["slot_index"])
        if pair is None:
            raise ConvertError(
                f"private crew-definition row {crew_row} has no pair "
                f"{word['slot_index']}")
        if pair.get("ammo_id") != (word["packet_id"] or 0):
            raise ConvertError(
                f"private crew-definition row {crew_row} pair "
                f"{word['slot_index']} ammo id {pair.get('ammo_id')} "
                f"disagrees with the scoped binding {word['packet_id']}")
        if word["count_read"] and pair.get("count") != word["count"]:
            raise ConvertError(
                f"private crew-definition row {crew_row} pair "
                f"{word['slot_index']} count {pair.get('count')} "
                f"disagrees with the source count {word['count']}")
    profile = (private_manifest.get("profile_by_source") or {}).get(
        row.get("source_profile_definition_index"))
    return row, profile


PROFILE_ROW_COMPLETE_STATUS = "ALLOCATED_COMPLETE_PROFILE_ROW"


def _private_crew_override(private_crew: Dict[str, Any],
                           private_profile: Optional[Dict[str, Any]]
                           ) -> Dict[str, Any]:
    """Classifies an allocated private crew-definition row for one slot.

    The private profile row is part of the same chain: a crew-definition row
    whose own payload is allocated may only be installed when the profile row
    it tags (its source ``profile_definition_index``) is present and complete.
    A pending or absent profile row is a real missing piece of the source
    chain, so the classification stays ``usable = False`` and the slot is not
    emitted; it never falls back to the host row selected by equal profile
    index.
    """
    reference = private_crew["reference"]
    status = private_crew["status"]
    missing = list(private_crew.get("unresolved_fields") or [])
    for gap in private_crew.get("weapon_set_semantic_gaps") or []:
        missing.append({
            "field": gap.get("field"),
            "offset_bytes": gap.get("offset_bytes"),
            "source_value": gap.get("source_value"),
            "reason": gap.get("reason"),
            "origin": "D38_WEAPON_SET",
        })
    profile_status = (private_profile or {}).get("status")
    profile_fields = {
        "profile_reference": (private_profile or {}).get("reference"),
        "profile_expected_union_index": (private_profile or {}).get(
            "expected_union_index"),
        "profile_source_index": (private_profile or {}).get(
            "source_profile_row_id"),
        "profile_status": profile_status,
    }
    if private_profile is None:
        return {
            "content_status": "private_crew_definition_pending",
            "reason_code": "PRIVATE_PROFILE_ROW_ABSENT",
            "reference": reference,
            "status": status,
            "missing": missing + [{
                "field": "profile_row",
                "source_profile_definition_index": private_crew.get(
                    "source_profile_definition_index"),
                "reason": (
                    "the allocator's profile row for this crew definition's "
                    "source profile index is not in the document"),
                "origin": "PROFILE_ROW",
            }],
            "semantic_gaps": private_crew.get("weapon_set_semantic_gaps") or [],
            "usable": False,
            **profile_fields,
        }
    if profile_status != PROFILE_ROW_COMPLETE_STATUS:
        return {
            "content_status": "private_crew_definition_pending",
            "reason_code": "PRIVATE_PROFILE_ROW_PENDING",
            "reference": reference,
            "status": status,
            "missing": missing + [{
                "field": "profile_row",
                "source_profile_definition_index": private_crew.get(
                    "source_profile_definition_index"),
                "reason": (
                    f"the private profile row declares status {profile_status!r}; "
                    "the chain is not installable"),
                "origin": "PROFILE_ROW",
            }],
            "semantic_gaps": private_crew.get("weapon_set_semantic_gaps") or [],
            "usable": False,
            **profile_fields,
        }
    if private_crew.get("chain_complete"):
        return {
            "content_status": "mapped_to_private_crew_definition_row",
            "reason_code": None,
            "reference": reference,
            "status": status,
            "missing": [],
            "usable": True,
            **profile_fields,
        }
    if status == "ALLOCATED_COMPLETE_ROW":
        return {
            "content_status": (
                "mapped_to_private_crew_definition_row_with_unresolved_weapon_set"),
            "reason_code": "PRIVATE_WEAPON_SET_SEMANTIC_GAPS",
            "reference": reference,
            "status": status,
            "missing": missing,
            "semantic_gaps": private_crew.get(
                "weapon_set_semantic_gaps") or [],
            "usable": True,
            **profile_fields,
        }
    return {
        "content_status": "private_crew_definition_pending",
        "reason_code": "PRIVATE_CREW_DEFINITION_PENDING",
        "reference": reference,
        "status": status,
        "missing": missing,
        "semantic_gaps": private_crew.get("weapon_set_semantic_gaps") or [],
        "usable": False,
        **profile_fields,
    }


def _map_crew_definition(host: HostTables,
                         source_fields: Dict[str, int],
                         source_d38: bytes,
                         source_d40: bytes,
                         host_rows: List[Dict[str, Any]],
                         crew_row: int,
                         ctx: Dict[str, Any]) -> Dict[str, Any]:
    """Selects the slot's consumed crew-definition row.

    The d40 field is a *packet request*: its packet id lives in a title-local
    packet domain, so each read request is projected through the existing
    scoped typed bindings before any host content is compared. An unprojected
    id is reported as ``equipment_packet_id_unmapped`` /
    ``NO_APPROVED_BINDING``; content inequivalence and unresolved native
    context are never claimed.

    The ``0x0C`` key is a title-local profile-table index: the host consumer
    FUN_0069F860 indexes ``0xC52D8C + idx*0x18`` and then
    ``0xB6CE50 + idx*0x3C4``. The cross-title index assignment is unmapped and
    the profile rows at one index are different rows with different selector
    predicates/results, so index equality is recorded only as a diagnostic and
    is never a selection constraint or equivalence evidence. The allocator's
    private crew-definition row for this exact source slice is the consumer
    whenever its chain (crew row + profile row + appearance selection) is
    installable; a missing or pending private chain leaves the slot unmapped
    instead of substituting a same-number host row.
    """
    source_weapon = _source_d38_content(source_d38)
    source_words = _d40_consumed_words(source_d40)
    d40_id = source_fields["equipment_index"]
    projected_words: List[Dict[str, Any]] = []
    unprojected: List[Dict[str, Any]] = []
    private_host_row_words: List[int] = []
    for word in source_words:
        projected = dict(word)
        if word["packet_id_read"] and word["packet_id"] != 0:
            host_packet, private_row = _project_packet_id(
                ctx, crew_row, d40_id, word["slot_index"], word["packet_id"])
            if host_packet is None:
                unprojected.append({"slot_index": word["slot_index"],
                                    "source_packet_id": word["packet_id"],
                                    "count": word["count"]})
                projected["packet_id"] = None
            else:
                projected["packet_id"] = host_packet
                if private_row:
                    private_host_row_words.append(word["slot_index"])
        projected_words.append(projected)
    zero_tuple = source_weapon == b"\x00" * len(source_weapon)

    # The allocator's private crew-definition row compiled for this exact
    # source slice is the producer's consumer of the source profile /
    # appearance selection.  It is consulted for every all-resolved request
    # context (no unprojected packet id), not only for pack-private Ammo:
    # whether the D40 request happened to project to a native Ammo row says
    # nothing about which profile row the slot must show.
    private_override: Optional[Dict[str, Any]] = None
    private_crew: Optional[Dict[str, Any]] = None
    private_profile: Optional[Dict[str, Any]] = None
    private_manifest = ctx.get("private_rows")
    if private_manifest and not unprojected:
        private_crew, private_profile = _allocated_private_crew(
            private_manifest, crew_row, d40_id, projected_words)
        if private_crew is not None:
            private_override = _private_crew_override(private_crew,
                                                      private_profile)

    def equal_words(host_raw: bytes) -> bool:
        host_words = _d40_consumed_words(host_raw)
        if len(host_words) != len(projected_words):
            return False
        for host_word, source_word in zip(host_words, projected_words):
            if (host_word["packet_id_read"] != source_word["packet_id_read"]
                    or host_word["count_read"] != source_word["count_read"]):
                return False
            if (source_word["packet_id_read"]
                    and host_word["packet_id"] != source_word["packet_id"]):
                return False
            if (source_word["count_read"]
                    and host_word["count"] != source_word["count"]):
                return False
        return True

    # The native candidates below are a diagnostic comparison only. Role and
    # profile index equality is an unmapped-domain selection constraint: the
    # cross-title index assignment is unmapped, and the profile row consulted
    # at that index is not the source profile row (its selector predicates and
    # result dwords carry host-native values). Equal indices therefore prove
    # nothing about the profile/appearance the slot would show, so a native
    # row is never preferred over the source's own complete private chain.
    candidates = [row for row in host_rows
                  if row["role_index"] == source_fields["role_index"]
                  and row["field_0x0C"] == source_fields["field_0x0C"]]
    matches: List[Dict[str, Any]] = []
    if not unprojected:
        for row in candidates:
            if host.weapon_set_content(row["weapon_set_index"]) != source_weapon:
                continue
            if not equal_words(host.d40_content(row["equipment_index"])):
                continue
            matches.append(row)
    # Selection:
    # * the allocator's private crew-definition row for this exact source slice
    #   is the consumer whenever it is installable (chain complete, or complete
    #   payload with declared weapon-set gaps) and its profile row is complete;
    # * when an allocator document is supplied and carries no row for the
    #   slice, the source chain is truly missing and the slot is not emitted --
    #   a same-number host row is not a substitute for the source appearance;
    # * only a caller that supplies no allocator document at all (standalone
    #   converter run) gets the narrowed native comparison, and that selection
    #   is labelled as native-only, never as cross-title equivalence.
    native_selection_allowed = not private_manifest
    if unprojected:
        content_status = "equipment_packet_id_unmapped"
        reason_code = "NO_APPROVED_BINDING"
    elif private_override is not None:
        content_status = private_override["content_status"]
        reason_code = private_override["reason_code"]
    elif private_manifest:
        content_status = "private_crew_definition_not_allocated"
        reason_code = "PRIVATE_CREW_DEFINITION_NOT_ALLOCATED"
    elif private_host_row_words:
        content_status = "projected_to_private_host_ammo_row"
        reason_code = "PROJECTED_TO_PRIVATE_HOST_ROW"
    elif not candidates:
        content_status = "role_profile_index_pair_absent"
        reason_code = "ROLE_PROFILE_INDEX_PAIR_ABSENT"
    elif matches:
        content_status = "content_equal_on_projected_consumer_fields"
        reason_code = None
    else:
        content_status = "no_equal_host_row_on_projected_content"
        reason_code = "NO_EQUAL_HOST_ROW"
    selected_host_row = None
    if native_selection_allowed and matches:
        selected_host_row = matches[0]["host_row_index"]
    return {
        "source_role_index": source_fields["role_index"],
        "source_profile_index": source_fields["field_0x0C"],
        "source_weapon_set_index": source_fields["weapon_set_index"],
        "source_equipment_index": d40_id,
        "source_crew_definition_row": crew_row,
        "source_weapon_set_content_hex": source_weapon.hex(),
        "weapon_set_content_claim": (
            "zero_tuple_equal" if zero_tuple else
            "nonzero_window_unverified (only integer equality of the three "
            "words is observed; their semantics are not established)"),
        "source_equipment_words": source_words,
        "projected_equipment_words": projected_words,
        "equipment_packet_id_unmapped": unprojected,
        "packet_identity_reason_code": reason_code,
        "role_profile_candidate_count": len(candidates),
        "role_profile_candidate_rows": [row["host_row_index"]
                                        for row in candidates],
        "content_equal_rows": [row["host_row_index"] for row in matches],
        "content_equal_row_count": len(matches),
        "selected_host_row": selected_host_row,
        "native_selection_allowed": native_selection_allowed,
        "native_selection_status": (
            "selected" if selected_host_row is not None else
            "not_consulted_private_chain_selected"
            if private_override is not None else
            "not_a_substitute_private_chain_missing"
            if private_manifest else
            "no_native_equal_row"),
        "profile_index_selection": (
            "unmapped_domain_equality_recorded_as_diagnostic_only"),
        "projected_private_host_row_slots": private_host_row_words,
        "private_crew_definition_reference": (
            private_override["reference"] if private_override is not None else None),
        "private_crew_definition_usable": (
            bool(private_override["usable"])
            if private_override is not None else False),
        "private_crew_definition_status": (
            private_override["status"] if private_override is not None else None),
        "private_crew_definition_missing": (
            private_override["missing"] if private_override is not None else []),
        "private_profile_reference": (
            (private_override or {}).get("profile_reference")),
        "private_profile_expected_union_index": (
            (private_override or {}).get("profile_expected_union_index")),
        "private_profile_source_index": (
            (private_override or {}).get("profile_source_index")),
        "private_profile_status": (
            (private_override or {}).get("profile_status")),
        "private_crew_definition_chain_complete": (
            private_crew.get("chain_complete")
            if private_crew is not None else None),
        "private_weapon_set_semantic_gaps": (
            (private_crew.get("weapon_set_semantic_gaps") or [])
            if private_crew is not None else []),
        "private_crew_definition_compilation_source": (
            private_profile.get("compilation_source") if private_profile else None),
        "profile_row_required_results": (
            private_profile.get("required_results") if private_profile else None),
        "profile_row_not_referenced_entries": (
            (private_profile or {}).get("not_referenced_selector_entries") or []),
        "content_comparison_status": content_status,
        "equivalence_scope": (
            "the slot's selected consumer is the allocator's private "
            "crew-definition row compiled for this exact source slice, whose "
            "profile row and appearance selection are the source's own "
            "translated chain. The host (role index, profile index) pair and "
            "the projected d40 consumer-read word union are recorded only as a "
            "diagnostic comparison: the profile index is a title-local 0x3C4 "
            "table index (C41D1C->C52D8C unmapped), so equal indices are not a "
            "cross-title identity, not profile equivalence and not appearance "
            "equivalence. No claim is made that every field of a native record "
            "is equivalent to the source record"),
    }


def _crew_rows(host: HostTables) -> List[Dict[str, Any]]:
    if host._crew_rows is None:
        host._crew_rows = [host.crew_definition_row(index)
                           for index in range(HOST_CREW_DEFINITION_ROWS)]
    return host._crew_rows


def build_document(source_fields_path: Path, host_exe: Path,
                   name_namespace_path: Path,
                   expected_template_ids: Optional[List[int]] = None,
                   projection: Optional[Dict[str, Any]] = None,
                   *,
                   source_fields_document: Optional[Dict[str, Any]] = None,
                   identity_registry_path: Optional[Path] = None,
                   pack_id: Optional[str] = None
                   ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Builds the loader document and the mapping report for one export.

    ``source_fields_document`` accepts an already-parsed canonical export so a
    caller that also runs the packet-binding resolver and the private-row
    allocator loads the 117MB artifact exactly once.
    """
    projection = dict(projection or {})
    projection.setdefault("bindings", {})
    projection.setdefault("private_rows", None)
    if source_fields_document is None:
        source_document = _load_json(source_fields_path, "source-fields document")
    else:
        source_document = source_fields_document
    families = _source_records(source_document)
    crew_view = _crew_view(source_document)
    metadata = crew_view["metadata"]
    namespace = NameNamespace(_load_json(name_namespace_path, "name namespace"))
    host = HostTables(host_exe)
    host_rows = _crew_rows(host)

    team_by_index = _index_by_source_index(
        families.get("personnel_team") or [], "personnel_team")
    template_by_index = _index_by_source_index(
        families.get("personnel_soldier_template") or [],
        "personnel_soldier_template")
    d38_by_index = _index_by_source_index(
        families.get("personnel_weapon_definition_38") or [],
        "personnel_weapon_definition_38")
    d40_by_index = _index_by_source_index(
        families.get("personnel_weapon_definition_40") or [],
        "personnel_weapon_definition_40")
    role_names: Dict[int, Optional[str]] = {}
    for record in families.get("crew_role_definition") or []:
        index = record.get("source_index")
        if type(index) is not int:
            continue
        name = None
        for field in record.get("decoded_fields") or []:
            if field.get("name") == "role_name":
                name = field.get("value")
                break
        role_names[index] = name

    native_tokens = set(host.native_tokens)
    emitted_tokens: Dict[int, int] = {}
    rows: List[Dict[str, Any]] = []
    unmapped: List[Dict[str, Any]] = []
    emitted_ids: List[int] = []
    mapping_evidence: List[Dict[str, Any]] = []

    for template in crew_view.get("crew_templates") or []:
        template_id = template.get("source_crew_template_id")
        if type(template_id) is not int:
            raise ConvertError("crew source template has no integer id")
        reasons: List[str] = []
        slot_reports: List[Dict[str, Any]] = []
        team_record = team_by_index.get(template_id)
        if team_record is None:
            unmapped.append({
                "source_crew_template_id": template_id,
                "reasons": ["personnel_team_row_not_emitted"],
                "slots": [],
            })
            continue
        team_raw = _record_bytes(
            team_record, TEAM_BASE_VA + template_id * TEAM_STRIDE, TEAM_STRIDE,
            f"personnel_team[{template_id}]")
        decoded = _decode_crew_template(template, team_raw)
        if decoded["token"] == 0:
            reasons.append("zero_token")

        slot_crew_definition: List[int] = []
        slot_seat_value: List[int] = []
        for slot in decoded["slots"]:
            slot_index = slot["slot_index"]
            crew_row = slot["crew_definition_row"]
            seat_value = slot["seat_value"]
            report: Dict[str, Any] = {
                "slot_index": slot_index,
                "source_crew_definition_row": crew_row,
                "seat_value": seat_value,
                "resolution": "unresolved",
                "reasons": [],
            }
            slice_record = template_by_index.get(crew_row)
            if slice_record is None:
                report["reasons"].append("crew_definition_row_not_emitted")
                report["packet_identity_reason_code"] = (
                    "SOURCE_SLICE_ROW_NOT_EMITTED")
            else:
                expected_va = (CREW_DEFINITION_SLICE_BASE_VA
                               + crew_row * CREW_DEFINITION_SLICE_STRIDE)
                try:
                    slice_raw = _record_bytes(
                        slice_record, expected_va, CREW_DEFINITION_SLICE_STRIDE,
                        f"personnel_soldier_template[{crew_row}]")
                except ConvertError as exc:
                    report["reasons"].append(str(exc))
                    slice_raw = None
                if slice_raw is not None:
                    source_fields = _source_slice_fields(
                        slice_raw, f"personnel_soldier_template[{crew_row}]")
                    d38_record = d38_by_index.get(source_fields["weapon_set_index"])
                    d40_record = d40_by_index.get(source_fields["equipment_index"])
                    if d38_record is None:
                        report["reasons"].append(
                            f"weapon_definition_38_row_"
                            f"{source_fields['weapon_set_index']}_not_emitted")
                        report["packet_identity_reason_code"] = (
                            "SOURCE_WEAPON_SET_ROW_NOT_EMITTED")
                    if d40_record is None:
                        report["reasons"].append(
                            f"weapon_definition_40_row_"
                            f"{source_fields['equipment_index']}_not_emitted")
                        report["packet_identity_reason_code"] = (
                            "SOURCE_D40_ROW_NOT_EMITTED")
                    if d38_record is not None and d40_record is not None:
                        d38_raw = _record_bytes(
                            d38_record,
                            SOURCE_D38_BASE_VA
                            + source_fields["weapon_set_index"] * SOURCE_D38_STRIDE,
                            SOURCE_D38_STRIDE,
                            f"personnel_weapon_definition_38"
                            f"[{source_fields['weapon_set_index']}]")
                        d40_raw = _record_bytes(
                            d40_record,
                            SOURCE_D40_BASE_VA
                            + source_fields["equipment_index"] * SOURCE_D40_STRIDE,
                            SOURCE_D40_STRIDE,
                            f"personnel_weapon_definition_40"
                            f"[{source_fields['equipment_index']}]")
                        mapping = _map_crew_definition(
                            host, source_fields, d38_raw, d40_raw, host_rows,
                            crew_row, projection)
                        report.update(mapping)
                        report["role_name"] = role_names.get(
                            source_fields["role_index"])
                        report["crew_definition_slice_va"] = (
                            f"0x{expected_va:08X}")
                        if (mapping.get("private_crew_definition_usable")
                                and mapping.get("private_crew_definition_reference")
                                and mapping.get("private_crew_definition_status")
                                == "ALLOCATED_COMPLETE_ROW"):
                            reference = int(mapping["private_crew_definition_reference"], 16)
                            report["resolution"] = (
                                "mapped_to_private_crew_definition_row")
                            report["private_crew_definition_reference"] = (
                                mapping["private_crew_definition_reference"])
                            report["merged_crew_definition_row"] = reference
                            report["crew_definition_reference_kind"] = "private"
                            slot_crew_definition.append(reference)
                            slot_seat_value.append(seat_value)
                        elif mapping["selected_host_row"] is None:
                            reason_code = report.get(
                                "packet_identity_reason_code")
                            if reason_code == "NO_APPROVED_BINDING":
                                report["reasons"].append(
                                    "equipment_packet_id_unmapped:"
                                    + ",".join(
                                        str(entry["source_packet_id"])
                                        for entry in report.get(
                                            "equipment_packet_id_unmapped")
                                        or []))
                            elif reason_code == (
                                    "ROLE_PROFILE_INDEX_PAIR_ABSENT"):
                                report["reasons"].append(
                                    "role_profile_index_pair_absent")
                            elif reason_code == (
                                    "PROJECTED_TO_PRIVATE_HOST_ROW"):
                                report["reasons"].append(
                                    "projected_to_private_host_ammo_row:"
                                    + ",".join(
                                        str(entry["slot_index"])
                                        for entry in
                                        report.get("projected_equipment_words")
                                        or []
                                        if entry.get("slot_index")
                                        in (report.get(
                                            "projected_private_host_row_slots")
                                            or [])))
                            elif reason_code == (
                                    "PRIVATE_CREW_DEFINITION_PENDING"):
                                report["reasons"].append(
                                    "private_crew_definition_pending:"
                                    + ",".join(
                                        str(entry.get("field"))
                                        for entry in report.get(
                                            "private_crew_definition_missing")
                                        or []))
                            elif reason_code in (
                                    "PRIVATE_PROFILE_ROW_ABSENT",
                                    "PRIVATE_PROFILE_ROW_PENDING"):
                                report["reasons"].append(
                                    "private_profile_row_not_installable:"
                                    + ",".join(
                                        str(entry.get("field"))
                                        for entry in report.get(
                                            "private_crew_definition_missing")
                                        or []))
                            elif reason_code == (
                                    "PRIVATE_CREW_DEFINITION_NOT_ALLOCATED"):
                                report["reasons"].append(
                                    "private_crew_definition_not_allocated:"
                                    f"{report['source_crew_definition_row']}")
                            else:
                                report["reasons"].append(
                                    "no_equal_host_row_on_projected_content")
                        else:
                            report["resolution"] = (
                                "mapped_to_existing_host_crew_definition_row")
                            report["merged_crew_definition_row"] = (
                                mapping["selected_host_row"])
                            report["crew_definition_reference_kind"] = "native"
                            slot_crew_definition.append(
                                mapping["selected_host_row"])
                            slot_seat_value.append(seat_value)
            if report["resolution"] not in (
                    "mapped_to_existing_host_crew_definition_row",
                    "mapped_to_private_crew_definition_row"):
                slot_crew_definition = []
                slot_seat_value = []
                reasons.append(f"slot_{slot_index}:"
                               + ",".join(report["reasons"]))
            slot_reports.append(report)

        name_a: Optional[Dict[str, Any]] = None
        name_b: Optional[Dict[str, Any]] = None
        try:
            name_a = namespace.project(decoded["headers"][1])
            name_b = namespace.project(decoded["headers"][2])
        except ConvertError as exc:
            reasons.append(f"name_projection:{exc}")
        if reasons:
            unmapped.append({
                "source_crew_template_id": template_id,
                "team_row_va": f"0x{TEAM_BASE_VA + template_id * TEAM_STRIDE:08X}",
                "crew_view_va": f"0x{TEAM_BASE_VA + template_id * TEAM_STRIDE + CREW_VIEW_OFFSET:08X}",
                "token": decoded["token"],
                "slot_count": len(decoded["slots"]),
                "reasons": reasons,
                "slots": slot_reports,
            })
            continue

        emitted_ids.append(template_id)
        headers = list(decoded["headers"])
        headers[1] = name_a["prepared_host_name_index"]
        headers[2] = name_b["prepared_host_name_index"]
        row = {
            "source_template_index": template_id,
            "source_crew_template_id": template_id,
            "source_token": decoded["token"],
            "token": 0,
            "header_0x04": headers[0],
            "header_0x08": headers[1],
            "header_0x0C": headers[2],
            "header_0x10": headers[3],
            "header_0x14": headers[4],
            "slot_count": len(decoded["slots"]),
            "slot_crew_definition": slot_crew_definition,
            "slot_seat_value": slot_seat_value,
            "crew_definition_reference_encoding": (
                "native row index (<815) or 0x43000000|ordinal private "
                "crew-definition reference"),
            "slots": [
                {
                    "slot": report["slot_index"],
                    "crew_definition_row": report["merged_crew_definition_row"],
                    "crew_definition_reference_kind": report.get(
                        "crew_definition_reference_kind"),
                    "seat_value": report["seat_value"],
                    "source_crew_definition_row": report[
                        "source_crew_definition_row"],
                    "merged_crew_definition_row": report[
                        "merged_crew_definition_row"],
                    "private_crew_definition_reference": report.get(
                        "private_crew_definition_reference"),
                    "private_crew_definition_usable": report.get(
                        "private_crew_definition_usable"),
                    "private_profile_reference": report.get(
                        "private_profile_reference"),
                    "private_profile_expected_union_index": report.get(
                        "private_profile_expected_union_index"),
                    "private_profile_source_index": report.get(
                        "private_profile_source_index"),
                    "private_profile_status": report.get(
                        "private_profile_status"),
                    "private_crew_definition_chain_complete": report.get(
                        "private_crew_definition_chain_complete"),
                    "private_crew_definition_missing": report.get(
                        "private_crew_definition_missing"),
                    "slot_dword1": report["seat_value"],
                    "role_index": report.get("source_role_index"),
                    "role_name": report.get("role_name"),
                    "equivalence": {
                        "content_comparison_status": report.get(
                            "content_comparison_status"),
                        "equivalence_scope": report.get("equivalence_scope"),
                        "weapon_set_content_claim": report.get(
                            "weapon_set_content_claim"),
                        "equipment_packet_id_unmapped": report.get(
                            "equipment_packet_id_unmapped"),
                        "source_equipment_words": report.get(
                            "source_equipment_words"),
                        "projected_equipment_words": report.get(
                            "projected_equipment_words"),
                        "packet_identity_reason_code": report.get(
                            "packet_identity_reason_code"),
                        "profile_index_selection": report.get(
                            "profile_index_selection"),
                        "native_selection_status": report.get(
                            "native_selection_status"),
                        "private_profile_reference": report.get(
                            "private_profile_reference"),
                        "private_profile_expected_union_index": report.get(
                            "private_profile_expected_union_index"),
                        "private_profile_source_index": report.get(
                            "private_profile_source_index"),
                        "private_profile_status": report.get(
                            "private_profile_status"),
                        "private_crew_definition_usable": report.get(
                            "private_crew_definition_usable"),
                        "content_equal_row_count": report.get(
                            "content_equal_row_count"),
                        "content_equal_rows": report.get("content_equal_rows"),
                        "role_profile_candidate_rows": report.get(
                            "role_profile_candidate_rows"),
                        "role_profile_candidate_count": report.get(
                            "role_profile_candidate_count"),
                        "source_weapon_set_index": report.get(
                            "source_weapon_set_index"),
                        "source_equipment_index": report.get(
                            "source_equipment_index"),
                        "source_weapon_set_content_hex": report.get(
                            "source_weapon_set_content_hex"),
                        "source_profile_index": report.get(
                            "source_profile_index"),
                        "private_crew_definition_chain_complete": report.get(
                            "private_crew_definition_chain_complete"),
                        "private_weapon_set_semantic_gaps": report.get(
                            "private_weapon_set_semantic_gaps"),
                        "profile_row_compilation_source": report.get(
                            "private_crew_definition_compilation_source"),
                        "profile_row_required_results": report.get(
                            "profile_row_required_results"),
                        "profile_row_not_referenced_entries": report.get(
                            "profile_row_not_referenced_entries"),
                    },
                }
                for report in slot_reports
            ],
            "source_team_row_va": f"0x{TEAM_BASE_VA + template_id * TEAM_STRIDE:08X}",
            "source_crew_view_va": (
                f"0x{TEAM_BASE_VA + template_id * TEAM_STRIDE + CREW_VIEW_OFFSET:08X}"),
            "source_view_offset_from_team_row": CREW_VIEW_OFFSET,
            "self_window_note": (
                "the crew view's +0x50 (team row +0x54) is the next team row's "
                "+0x00 identity prefix; the loader/runtime writes the union row's "
                "own +0x50"),
            "name_projection": {
                "header_0x08": name_a,
                "header_0x0C": name_b,
            },
        }
        rows.append(row)
        mapping_evidence.append({"source_crew_template_id": template_id,
                                 "slots": slot_reports})

    # Allocate permanent pack-local wire tokens in [16384, 32767] for every
    # emitted crew template, never reusing native or source tokens.
    if rows:
        ordered_rows = sorted(rows, key=lambda r: int(r["source_crew_template_id"]))
        source_tokens_set = {
            int(r["source_token"]) for r in ordered_rows
            if 1 <= int(r["source_token"]) <= 0xFFFF
        }
        if identity_registry_path is not None:
            from pack_wire_identity import WireIdentityLedger  # noqa: E402
            ledger = WireIdentityLedger.load(identity_registry_path)
            alloc_map = ledger.allocate(
                "crew_template",
                pack_id or "aio_cmbs_runtime",
                [str(r["source_crew_template_id"]) for r in ordered_rows],
                host_exe=host_exe,
                native_tokens=native_tokens,
                forbidden_tokens=source_tokens_set,
                commit=True,
                retire_missing=False,
            )
            ledger.save(identity_registry_path)
            for row in ordered_rows:
                tid = int(row["source_crew_template_id"])
                tok = int(alloc_map[str(tid)])
                row["token"] = tok
                emitted_tokens[tok] = tid
        else:
            blocked_ct = set(native_tokens) | source_tokens_set
            cursor = 16384
            for row in ordered_rows:
                tid = int(row["source_crew_template_id"])
                while cursor in blocked_ct or cursor == 0x8000:
                    cursor += 1
                if cursor > 0x7FFF:
                    raise ConvertError(
                        "crew_template permanent token domain exhausted [16384, 32767]"
                    )
                row["token"] = cursor
                blocked_ct.add(cursor)
                emitted_tokens[cursor] = tid
                cursor += 1

    # Every emitted slot value is either a native crew-definition row index or
    # a private row this run allocated.  A tag that skipped allocation is a
    # hard error: an emitted crew row must never point at an unallocated row.
    private_references = set()
    if projection.get("private_rows"):
        private_references = set(
            projection["private_rows"].get("crew_references") or set())
    for row in rows:
        for value in row.get("slot_crew_definition") or []:
            if type(value) is not int:
                raise ConvertError(
                    f"crew template {row['source_crew_template_id']} has a "
                    f"non-integer slot value {value!r}")
            if value == 0:
                continue
            if value < HOST_CREW_DEFINITION_ROWS:
                continue
            if value not in private_references:
                raise ConvertError(
                    f"crew template {row['source_crew_template_id']} points at "
                    f"unallocated crew-definition reference 0x{value:08X}")

    # Every template's slot reports, including the ones whose template was not
    # emitted: the unmapped records carry their slots too, and the counters must
    # see them or a whole class of unmapped slots would report zero.
    slot_reports_all = [report for evidence in mapping_evidence
                        for report in evidence["slots"]]
    slot_reports_all.extend(report for template in unmapped
                            for report in template.get("slots") or [])
    all_reachable = sorted(t.get("source_crew_template_id")
                           for t in crew_view.get("crew_templates") or [])
    missing_expected = sorted(set(expected_template_ids or []) - set(emitted_ids))
    already_unmapped = {t.get("source_crew_template_id") for t in unmapped}
    for missing_id in missing_expected:
        if missing_id in already_unmapped:
            continue
        unmapped.append({
            "source_crew_template_id": missing_id,
            "reasons": ["expected_template_not_emitted"],
            "slots": [],
        })

    provenance = {
        "schema": PROVENANCE_SCHEMA,
        "source_title": SOURCE_TITLE,
        "source_version": source_document.get("source_version"),
        "extractor": "source_crew_records.py",
        "source_fields_reference": (str(source_fields_path)
                                    if source_fields_document is None
                                    else "<in-memory source fields document>"),
        "crew_view_schema": CREW_VIEW_SOURCE_SCHEMA,
        "crew_view": metadata.get("crew_view"),
        "crew_definition_slice": metadata.get("crew_definition_slice"),
        "identity_domains": metadata.get("identity_domains"),
        "reachable_template_ids": all_reachable,
        "emitted_template_ids": emitted_ids,
        "unmapped_template_ids": sorted({
            t["source_crew_template_id"] for t in unmapped
            if t.get("source_crew_template_id") is not None}),
        "host_evidence": HOST_GEOMETRY,
        "host_exe": str(host_exe),
        "host_native_token_count": len(native_tokens),
        "equivalence_rule": EQUIVALENCE_RULE,
        "equipment_packet_projection": {
            "scoped_binding_count": len(projection["bindings"]),
            "scoped_binding_evidence": (
                "cmbs_personnel_equipment_wave55.json"
                "#personnel_soldier_ammo_request_bindings"),
            "note": ("packet ids are projected only through those scoped typed "
                     "bindings, before content comparison; no projected id is "
                     "written into the loader rows"),
        },
        "private_personnel_rows": (
            {
                "path": str(projection["private_rows_reference"]),
                "schema": (projection["private_rows"].get("document") or {}).get("schema"),
                "summary": (projection["private_rows"].get("document") or {}).get("summary"),
                "crew_definition_reference_encoding": (
                    "0x43000000|ordinal; the runtime resolves the tag to its "
                    "crew-definition union row before install"),
            }
            if projection.get("private_rows") else None
        ),
        "name_projection_source": {
            "path": str(name_namespace_path),
            "schema": namespace.document.get("schema"),
            "summary": namespace.summary,
        },
        "crew_view_not_a_source_family": (
            "crew templates are the +0x04 consumer window of personnel_team rows; "
            "this document carries no second physical family"),
        "runtime_ready": False,
    }
    document = {
        "schema": OUTPUT_SCHEMA,
        "program": "CM Shock Force 2.exe",
        "source_program": "cmbs_unpacked.exe",
        "source_crew_source": provenance,
        "field_rules": FIELD_RULES,
        "param1_rule": (
            "tag-4 leaf param1 is the SOURCE crew-template id "
            "(source_crew_template_id); the loader resolves (source_title, param1) "
            "to the union row (749 + i) and rewrites the leaf's +0x18/+0x1C. The "
            "union row index is never written here"),
        "rows": rows,
        "unmapped": unmapped,
        "rows_note": (
            "rows carry source_template_index/source_crew_template_id, token, the "
            "five header DWORDs and the parallel slot arrays; merged_row_index, "
            "self_id_0x50 and raw_hex are deliberately absent"),
        "summary": {
            "reachable_template_count": len(all_reachable),
            "emitted_template_count": len(rows),
            "unmapped_template_count": len(
                provenance["unmapped_template_ids"]),
            "emitted_slot_count": sum(row["slot_count"] for row in rows),
            "distinct_source_crew_definition_rows": len({
                report["source_crew_definition_row"]
                for evidence in mapping_evidence
                for report in evidence["slots"]}),
            "distinct_selected_crew_definition_rows": len({
                report["merged_crew_definition_row"]
                for evidence in mapping_evidence
                for report in evidence["slots"]
                if report.get("merged_crew_definition_row") is not None}),
            "distinct_native_crew_definition_rows": len({
                report["merged_crew_definition_row"]
                for evidence in mapping_evidence
                for report in evidence["slots"]
                if report.get("merged_crew_definition_row") is not None
                and report["merged_crew_definition_row"] < HOST_CREW_DEFINITION_ROWS}),
            "distinct_private_crew_definition_rows": len({
                report["merged_crew_definition_row"]
                for evidence in mapping_evidence
                for report in evidence["slots"]
                if report.get("merged_crew_definition_row") is not None
                and report["merged_crew_definition_row"] >= HOST_CREW_DEFINITION_ROWS}),
            "distinct_private_profile_rows": len({
                report.get("private_profile_reference")
                for evidence in mapping_evidence
                for report in evidence["slots"]
                if report.get("private_profile_reference")}),
            "expected_template_ids": sorted(expected_template_ids or []),
            "missing_expected_template_ids": missing_expected,
            "slots_unmapped_by_packet_identity": sum(
                1 for report in slot_reports_all
                if report.get("packet_identity_reason_code")
                == "NO_APPROVED_BINDING"),
            "distinct_unmapped_source_packet_ids": sorted({
                entry["source_packet_id"]
                for report in slot_reports_all
                if report.get("packet_identity_reason_code")
                == "NO_APPROVED_BINDING"
                for entry in report.get("equipment_packet_id_unmapped") or []}),
            "slots_unmapped_by_content": sum(
                1 for report in slot_reports_all
                if report.get("packet_identity_reason_code")
                == "NO_EQUAL_HOST_ROW"),
            "slots_unmapped_by_role_profile_pair_absent": sum(
                1 for report in slot_reports_all
                if report.get("packet_identity_reason_code")
                == "ROLE_PROFILE_INDEX_PAIR_ABSENT"),
            "slots_unmapped_by_private_host_ammo_row": sum(
                1 for report in slot_reports_all
                if report.get("packet_identity_reason_code")
                == "PROJECTED_TO_PRIVATE_HOST_ROW"),
            "slots_unmapped_by_private_crew_definition_not_allocated": sum(
                1 for report in slot_reports_all
                if report.get("packet_identity_reason_code")
                == "PRIVATE_CREW_DEFINITION_NOT_ALLOCATED"),
            "slots_unmapped_by_private_profile_row": sum(
                1 for report in slot_reports_all
                if report.get("packet_identity_reason_code")
                in ("PRIVATE_PROFILE_ROW_ABSENT",
                    "PRIVATE_PROFILE_ROW_PENDING")),
            "slots_pending_private_crew_definition": sum(
                1 for report in slot_reports_all
                if report.get("packet_identity_reason_code")
                == "PRIVATE_CREW_DEFINITION_PENDING"),
            "slots_mapped_private_crew_definition": sum(
                1 for report in slot_reports_all
                if report.get("resolution")
                == "mapped_to_private_crew_definition_row"),
            "slots_mapped_private_crew_definition_with_unresolved_weapon_set": sum(
                1 for report in slot_reports_all
                if report.get("packet_identity_reason_code")
                == "PRIVATE_WEAPON_SET_SEMANTIC_GAPS"),
            "emitted_slots_on_private_crew_definition": sum(
                1 for row in rows
                for value in row.get("slot_crew_definition") or []
                if type(value) is int and value >= HOST_CREW_DEFINITION_ROWS),
            "emitted_slots_on_native_crew_definition": sum(
                1 for row in rows
                for value in row.get("slot_crew_definition") or []
                if type(value) is int and 0 < value < HOST_CREW_DEFINITION_ROWS),
            "slots_unmapped_by_missing_source_row": sum(
                1 for report in slot_reports_all
                if report.get("packet_identity_reason_code") in (
                    "SOURCE_SLICE_ROW_NOT_EMITTED",
                    "SOURCE_WEAPON_SET_ROW_NOT_EMITTED",
                    "SOURCE_D40_ROW_NOT_EMITTED")),
            "slots_without_reason_code": sum(
                1 for report in slot_reports_all
                if report.get("resolution") not in (
                    "mapped_to_existing_host_crew_definition_row",
                    "mapped_to_private_crew_definition_row")
                and not report.get("packet_identity_reason_code")),
        },
        "runtime_ready": False,
    }
    report = {
        "schema": "aio.cmbs.crew-template-mapping-report/v1",
        "output_schema": OUTPUT_SCHEMA,
        "source_fields_reference": str(source_fields_path),
        "host_exe": str(host_exe),
        "name_namespace": str(name_namespace_path),
        "equivalence_rule": EQUIVALENCE_RULE,
        "host_evidence": HOST_GEOMETRY,
        "mapped_templates": mapping_evidence,
        "unmapped": unmapped,
        "summary": document["summary"],
    }
    return document, report


def _load_equipment_bindings(path: Path) -> Dict[Tuple[int, int, int],
                                                Dict[str, Any]]:
    """Loads the existing scoped d40 request bindings (wave55 shape).

    Only ``personnel_soldier_ammo_request_bindings`` entries that declare a
    ``typed_source_request_translation`` and ``global_alias: false`` are
    accepted; each one is keyed by its exact (crew-definition row, d40 row,
    request slot) scope -- wave55's ``source_template_id`` is the 0x18-stride
    ``personnel_soldier_template`` index, not the crew-template/team-row id --
    so no packet id becomes a title-wide alias by accident.
    """
    document = _load_json(path, "equipment bindings")
    bindings = document.get("personnel_soldier_ammo_request_bindings")
    if not isinstance(bindings, list):
        raise ConvertError(
            f"{path} has no personnel_soldier_ammo_request_bindings list")
    resolved: Dict[Tuple[int, int, int], Dict[str, Any]] = {}
    for entry in bindings:
        if not isinstance(entry, dict):
            raise ConvertError(f"{path} carries a non-object binding")
        if entry.get("mapping_kind") != "typed_source_request_translation":
            raise ConvertError(
                f"{path} binding mapping_kind is not a typed request translation")
        if entry.get("global_alias") is not False:
            raise ConvertError(
                f"{path} binding claims a global alias; scoped evidence only")
        key = (entry.get("source_template_id"), entry.get("source_d40_id"),
               entry.get("request_slot"))
        if any(type(part) is not int for part in key):
            raise ConvertError(f"{path} binding lacks an integer scope")
        if key in resolved:
            raise ConvertError(f"{path} repeats binding scope {key}")
        resolved[key] = {"source_packet_id": entry.get("source_packet_id"),
                         "target_packet_id": entry.get("target_packet_id")}
    return resolved


def packet_bindings_view(document: Dict[str, Any], *,
                         label: str = "packet bindings"
                         ) -> Dict[Tuple[int, int, int], Dict[str, Any]]:
    """Project an already-loaded packet-bindings document to scoped slots.

    Only ``HOST_RESOLVED`` bindings enter the projection, already narrowed to
    the (template, d40 row, request slot) scope: each binding is scoped to its
    exact request context, so no packet id becomes a title-wide alias. A
    binding whose host Ammo row is a pack-private shadow row
    (``crosswalk_status == "shadow_row_assigned"``) is marked
    ``private_host_row``: a native host crew-definition d40 window cannot
    carry that id, so the slot is not comparable against native host rows.
    Blocked and unresolved bindings stay in the producer document; a slot
    whose packet has no HOST_RESOLVED binding here is reported by the usual
    ``equipment_packet_id_unmapped`` path.
    """
    if document.get("schema") != PACKET_BINDINGS_SCHEMA:
        raise ConvertError(
            f"{label} schema is {document.get('schema')!r}, not "
            f"{PACKET_BINDINGS_SCHEMA!r}")
    bindings = document.get("bindings")
    if not isinstance(bindings, list):
        raise ConvertError(f"{label} carries no bindings list")
    resolved: Dict[Tuple[int, int, int], Dict[str, Any]] = {}
    for entry in bindings:
        if not isinstance(entry, dict) or entry.get("status") != "HOST_RESOLVED":
            continue
        key = entry.get("binding_key") or {}
        template_ids = entry.get("source_template_ids") or []
        if not template_ids:
            raise ConvertError(
                f"{label} carries a HOST_RESOLVED binding for {key} with no "
                "owning template; the projection is keyed per "
                "personnel_soldier_template row")
        for template_id in template_ids:
            if type(template_id) is not int:
                raise ConvertError(f"{label} binding has a non-integer template id")
            for d40_id in ([key.get("source_d40_id")]
                           if key.get("source_d40_id") is not None else []):
                if type(d40_id) is not int:
                    raise ConvertError(
                        f"{label} binding has a non-integer d40 row")
                for slot in ([entry.get("request_slot")]
                             if entry.get("request_slot") is not None else []):
                    if type(slot) is not int:
                        raise ConvertError(
                            f"{label} binding has a non-integer request slot")
                    scope = (template_id, d40_id, slot)
                    if scope in resolved:
                        raise ConvertError(f"{label} repeats binding scope {scope}")
                    resolved[scope] = {
                        "source_packet_id": entry.get("source_packet_id"),
                        "target_packet_id": entry.get("host_ammo_id"),
                        "private_host_row": (
                            entry.get("crosswalk_status")
                            == "shadow_row_assigned"),
                    }
    return resolved


def _load_packet_bindings(path: Path) -> Dict[Tuple[int, int, int],
                                              Dict[str, Any]]:
    """Loads the generic per-slot packet bindings (aio.personnel-packet-bindings.v1)."""
    return packet_bindings_view(_load_json(path, "packet bindings"),
                                label=str(path))


def _parse_id_list(values: Optional[List[str]]) -> Optional[List[int]]:
    if not values:
        return None
    ids: List[int] = []
    for value in values:
        for part in value.replace(";", ",").split(","):
            part = part.strip()
            if not part:
                continue
            try:
                identifier = int(part, 0)
            except ValueError as exc:
                raise ConvertError(
                    f"--expected-template-ids value {part!r} is not an integer") from exc
            if identifier <= 0:
                raise ConvertError(
                    f"--expected-template-ids value {identifier} must be positive")
            ids.append(identifier)
    return sorted(set(ids))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Convert the reachable CMBS crew views (the +0x04 window of the "
            "personnel_team rows) into the CMSF2 crew-template union rows."),
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument("--source-fields", type=Path, required=True,
                        help=("the canonical export's "
                              "source_fields/cmbs_source_fields.json"))
    parser.add_argument("--host-exe", type=Path, required=True,
                        help="the CMSF2 executable, read statically (never run)")
    parser.add_argument("--name-namespace", type=Path, required=True,
                        help=("the prepared Name namespace "
                              "(materialize_cmbs_names.py name_namespace.json)"))
    parser.add_argument("--output", type=Path, required=True,
                        help="crew_template_rows.json destination")
    parser.add_argument("--report", type=Path, default=None,
                        help="optional mapping report destination")
    parser.add_argument("--expected-template-ids", action="append", default=None,
                        help=("comma-separated source crew-template ids the caller "
                              "needs (for example 165,166,167); a missing id is "
                              "reported as unmapped and changes the exit code"))
    parser.add_argument("--equipment-bindings", type=Path, default=None,
                        help=("optional existing scoped d40 request bindings "
                              "(cmbs_personnel_equipment_wave55.json); each "
                              "binding is keyed by (template, d40 row, slot)"))
    parser.add_argument("--packet-bindings", type=Path, default=None,
                        help=("optional generic per-slot packet bindings "
                              "(aio.personnel-packet-bindings.v1, from "
                              "personnel_packet_bindings.py); only HOST_RESOLVED "
                              "bindings are projected, still scoped per "
                              "(template, d40 row, slot)"))
    parser.add_argument("--private-rows", type=Path, default=None,
                        help=("the allocation document "
                              "(aio.private-personnel-d40-crew-rows.v1 from "
                              "allocate_private_d40_crew_rows.py). Every slot "
                              "selects the private crew-definition row compiled "
                              "for its exact source slice; a missing row or a "
                              "pending private profile row leaves the slot "
                              "unmapped. Without it the converter can only report "
                              "a native-only diagnostic comparison and must not "
                              "be used as the pack's consumer producer"))
    parser.add_argument("--identity-registry", type=Path, default=None,
                        help="permanent wire identity ledger JSON shared across pack stages")
    parser.add_argument("--pack-id", type=str, default="aio_cmbs_runtime",
                        help="pack_id owner recorded in --identity-registry")
    args = parser.parse_args(argv)

    try:
        expected = _parse_id_list(args.expected_template_ids)
        projection = {
            "bindings": (_load_equipment_bindings(args.equipment_bindings)
                         if args.equipment_bindings else {}),
        }
        if args.private_rows is not None:
            projection["private_rows"] = load_private_rows(args.private_rows)
            projection["private_rows_reference"] = args.private_rows
        if args.packet_bindings is not None:
            generic = _load_packet_bindings(args.packet_bindings)
            overlap = sorted(set(generic) & set(projection["bindings"]))
            if overlap:
                raise ConvertError(
                    f"generic packet bindings and equipment bindings overlap on "
                    f"scopes {overlap}; a request must have exactly one binding "
                    "source")
            projection["bindings"].update(generic)
            projection["generic_packet_binding_count"] = len(generic)
        document, report = build_document(
            args.source_fields, args.host_exe, args.name_namespace, expected,
            projection,
            identity_registry_path=args.identity_registry,
            pack_id=args.pack_id)
    except ConvertError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    if args.report is not None:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        with open(args.report, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2, ensure_ascii=False)
            handle.write("\n")

    summary = document["summary"]
    print(json.dumps({
        "output": str(args.output),
        "report": str(args.report) if args.report else None,
        "schema": document["schema"],
        "reachable": summary["reachable_template_count"],
        "emitted": summary["emitted_template_count"],
        "unmapped": summary["unmapped_template_count"],
        "unmapped_template_ids": document["source_crew_source"][
            "unmapped_template_ids"],
        "missing_expected": summary["missing_expected_template_ids"],
        "slots_unmapped_by_packet_identity": summary[
            "slots_unmapped_by_packet_identity"],
        "slots_unmapped_by_content": summary["slots_unmapped_by_content"],
        "slots_unmapped_by_role_profile_pair_absent": summary[
            "slots_unmapped_by_role_profile_pair_absent"],
        "slots_unmapped_by_private_host_ammo_row": summary[
            "slots_unmapped_by_private_host_ammo_row"],
        "slots_pending_private_crew_definition": summary[
            "slots_pending_private_crew_definition"],
        "slots_mapped_private_crew_definition": summary[
            "slots_mapped_private_crew_definition"],
        "slots_mapped_private_crew_definition_with_unresolved_weapon_set": summary[
            "slots_mapped_private_crew_definition_with_unresolved_weapon_set"],
        "emitted_slots_on_private_crew_definition": summary[
            "emitted_slots_on_private_crew_definition"],
        "emitted_slots_on_native_crew_definition": summary[
            "emitted_slots_on_native_crew_definition"],
        "slots_unmapped_by_private_crew_definition_not_allocated": summary[
            "slots_unmapped_by_private_crew_definition_not_allocated"],
        "slots_unmapped_by_private_profile_row": summary[
            "slots_unmapped_by_private_profile_row"],
        "slots_unmapped_by_missing_source_row": summary[
            "slots_unmapped_by_missing_source_row"],
        "slots_without_reason_code": summary["slots_without_reason_code"],
        "distinct_unmapped_source_packet_ids": summary[
            "distinct_unmapped_source_packet_ids"],
    }, ensure_ascii=False))
    if summary["missing_expected_template_ids"] or summary["unmapped_template_count"]:
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())




