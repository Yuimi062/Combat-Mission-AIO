#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Source-domain dependency catalog for the root-driven closure.

This module answers "what does the source data say this leaf needs" for every
formation slot type the runtime records can carry.  It is deliberately separate
from host readiness: a node's ``RESOLVED`` status in the source dependency graph
only means the source record exists, never that a host row was converted.

Sources (all read-only, all under the normalized ``db`` tree):

* ``derived/infantry/cmbs_reachable_wave27.json`` - captured type_tag=3 option
  pools, squads, teams, soldier-template consumer slices and profile/weapon
  window references (same capture the pack's pool remap uses).
* ``derived/infantry/cmbs_equipment_wave27.json`` - the same capture extended
  with the captured per-slot Ammo packet requests; used when present.
* ``derived/infantry/cmbs_support_wave27.json`` - type_tag 7/9/10/11 support
  records with their explicit host conversion status.
* ``derived/stations/cmbs_reachable.json`` - per-vehicle active station
  descriptor ids and the source asset token.
* ``derived/deps_graph_cmbs.json`` - the serialized source dependency graph:
  formation text references, vehicle model/station edges, unit/source ids.
* ``units/cmbs_vehicles.json`` - the normalized source vehicle identities.
* optionally the canonical export's ``crew_view_source`` block (or an extracted
  ``aio.crew-view-source-records/v1`` document) - the source personnel_team row's
  ``+0x04`` crew window: crew templates, their crew-definition slots and the
  crew-definition role keys.  Crew-definition rows are the existing
  ``personnel_soldier_template`` reader rows, so their profile / D38 / D40 and
  Ammo needs expand with the template rules; the crew-template id itself is a
  team-row index and is never merged into the soldier-template id space.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from source_pool_catalog import (
    expand_pool_leaves,
    load_pool_capture,
)
from source_profile_rows import (
    load_document as load_profile_row_capture,
    resolve_captured_profile_rows,
)

ROOT = Path(__file__).resolve().parents[1]

CREW_VIEW_SCHEMA = "aio.crew-view-source-records/v1"
SOURCE_EXPORT_SCHEMA = "cmx2-aio-source-fields/v1"
CREW_VIEW_SECTION = "crew_view_source"
CREW_VIEW_EXPORT_RELATIVE = (
    Path("source") / "source_fields" / "cmbs_source_fields.json")
CREW_TEAM_ROW_BASE_VA = 0x00B88890
CREW_TEAM_ROW_STRIDE = 0x54
CREW_VIEW_OFFSET = 0x04

# Native CMBS weapon-definition windows.  The 0x38-byte D38 row is read by
# FUN_006BD420, whose loops stop on a zero packet id; +0x18/+0x1C and
# +0x20/+0x24 are its only two Ammo (packet_id, count) pairs, +0x30 is the
# Support id FUN_006BD100 emits as a kind-2 pair, and +0x00 is the HeavyWeapon
# selector FUN_005BCB40(selector, 0, 0) resolves.  The 0x40-byte D40 row is the
# three-pair consumer window at 0x00B63B54 (pairs at +0x00/+0x04, +0x08/+0x0C,
# +0x10/+0x14; stop when count < 1) plus the +0x34 HeavyWeapon selector.
SOURCE_D38_ROW_BASE_VA = 0x00B66CB4
SOURCE_D38_ROW_STRIDE = 0x38
SOURCE_D40_ROW_BASE_VA = 0x00B63B54
SOURCE_D40_ROW_STRIDE = 0x40
SOURCE_SUPPORT_ROW_BASE_VA = 0x00A9D494
SOURCE_SUPPORT_ROW_STRIDE = 0x228
D38_AMMO_PAIR_OFFSETS = ((0x18, 0x1C), (0x20, 0x24))
D40_AMMO_PAIR_OFFSETS = ((0x00, 0x04), (0x08, 0x0C), (0x10, 0x14))
HEAVYWEAPON_SELECTOR_DIRECT_MAX = 0x38
HEAVYWEAPON_SELECTOR_REMAP = (0x39, 0x3E)

# The captured smallarm rows (source_smallarm_records) are the consumers' view
# that starts 0x20 bytes into the 0x2A4-byte indexed record (0x00BF6160 +
# id*0x2A4; captured view base 0x00BF6180).  The capture reads a full stride
# (0x2A4) bytes FROM the view base, so raw_bytes length == stride_bytes and its
# final 0x20 bytes are borrowed neighbour data of the next indexed record
# (export_infantry_reachable.py borrowed-suffix note), never this row's fields.
# The smallarm row's own Ammo list is the indexed-record +0x54 list: 0x0C-byte
# entries, at most 24, whose leading DWORD is a CMBS.Ammo row id and a zero id
# stops the scan (FUN_005C0DD0: 005C0EA3 MOV ECX,[EBX+ESI*4+0x54]; 005C0EA7
# TEST ECX; 005C0EA9 JZ).  In the captured view bytes that list starts at +0x34
# and stays inside this row's 0x284 owned bytes.
# The two floats after the id are passed to the Ammo factory; the native
# proof that either is a base inventory count is NOT established, so they are
# carried as provenance floats and never coerced into a base_count.
SMALLARM_VIEW_OFFSET_IN_CAPTURE = 0x20
SMALLARM_LIST_INDEXED_OFFSET = 0x54
SMALLARM_LIST_VIEW_OFFSET = SMALLARM_LIST_INDEXED_OFFSET - SMALLARM_VIEW_OFFSET_IN_CAPTURE
SMALLARM_LIST_SLOT_BYTES = 0x0C
SMALLARM_LIST_SLOT_COUNT = 24
SMALLARM_CLASS_DIRECT_MAX = 0x1A
# FUN_006BD100's direct consumer branch takes classes 1..0x1A; class 0x1B is the
# direct-branch boundary that the consumer excludes (converted rows treat it as
# NATIVE_BOUNDARY_EXCLUDED).  Class 0x1C is a verified two-branch conditional
# selector: FUN_005C4D40 / FUN_006BD420 / FUN_006BD830 / FUN_0063AFE0 advance
# the shared generator (FUN_00754480) and compute
# class = 0x0F + (uniform < 0.25), i.e. class 0x0F or 0x10.  Both branch rows
# are real demands and carry their own +0x54 Ammo lists.
SMALLARM_CLASS_BOUNDARY_EXCLUDED = 0x1B
SMALLARM_CONDITIONAL_CLASS = 0x1C
SMALLARM_CONDITIONAL_BRANCHES = (0x0F, 0x10)
SMALLARM_CONDITIONAL_THRESHOLD = 0.25


def _smallarm_ammo_list_needs(source_smallarm_id: int, record: Dict[str, Any],
                              label: str) -> List[Dict[str, Any]]:
    """Decode one captured smallarm row's +0x54 Ammo list into typed references.

    The ids are CMBS.Ammo row indices (the consumer indexes the Ammo table
    directly), a different identity domain from the D38/D40 packet requests;
    the two floats stay provenance.  A zero leading DWORD terminates the scan
    exactly like the native consumer, and later slots are never read.
    """
    raw = record.get("raw_bytes")
    if not isinstance(raw, (bytes, bytearray, list)):
        raise ValueError(f"{label}: smallarm record carries no raw bytes")
    raw = bytes(raw)
    stride = record.get("stride_bytes")
    if stride is not None and int(stride) != len(raw):
        raise ValueError(
            f"{label}: smallarm view is {len(raw)} bytes with declared stride "
            f"{stride}; the capture reads one full stride from the view base "
            "(its final 0x20 bytes are the next record's borrowed prefix)")
    owned_bytes = len(raw) - SMALLARM_VIEW_OFFSET_IN_CAPTURE
    list_end = SMALLARM_LIST_VIEW_OFFSET + SMALLARM_LIST_SLOT_COUNT * SMALLARM_LIST_SLOT_BYTES
    if list_end > owned_bytes:
        raise ValueError(
            f"{label}: smallarm view is {len(raw)} bytes; the +0x54 Ammo list "
            f"needs {list_end} view bytes but only {owned_bytes} belong to this "
            "indexed record")
    references: List[Dict[str, Any]] = []
    for slot in range(SMALLARM_LIST_SLOT_COUNT):
        offset = SMALLARM_LIST_VIEW_OFFSET + slot * SMALLARM_LIST_SLOT_BYTES
        ammo_id = _u32(raw, offset)
        if ammo_id == 0:
            break
        references.append({
            "source_smallarm_id": source_smallarm_id,
            "slot_index": slot,
            "ammo_id": ammo_id,
            "ammo_identity_domain": "CMBS.Ammo",
            "quantity_f32": struct.unpack_from("<f", raw, offset + 4)[0],
            "clamp_compare_value_f32": struct.unpack_from("<f", raw, offset + 8)[0],
            "count_semantics": (
                "NOT_a_base_count: the two floats are factory arguments whose "
                "inventory-count semantics are not natively established; kept "
                "as provenance only"),
            "ammo_id_offset_bytes": (
                SMALLARM_LIST_INDEXED_OFFSET + slot * SMALLARM_LIST_SLOT_BYTES),
            "source_ref": (
                f"{label}/smallarm/{source_smallarm_id}/ammo_list/{slot}"
                f"/ammo={ammo_id}"),
            "consumer": (
                "FUN_005C0DD0 smallarm list (+0x54, 0x0C stride, at most 24, "
                "zero Ammo id stops; host comparison FUN_005BAB00)"),
        })
    return references


def _u32(raw: bytes, offset: int) -> int:
    return int.from_bytes(raw[offset:offset + 4], "little", signed=False)


def _i32(raw: bytes, offset: int) -> int:
    return int.from_bytes(raw[offset:offset + 4], "little", signed=True)


def _heavyweapon_selector_need(raw: bytes, offset: int, source_field: str,
                               slice_id: int, slice_base: int, stride: int,
                               label: str) -> Dict[str, Any]:
    """Record a source HeavyWeapon selector without pretending to resolve it.

    ``FUN_005BCB40(selector, 0, 0)`` is the native alias layer: 0 and 1..0x38
    are direct, 0x39..0x3E go through the 12-byte remap table at 0x00A9B60C, and
    larger values follow the 0x278-byte variant chain at 0x00AF02B4.  Only the
    direct case can be named from this capture; the remap cells and chain rows
    are not carried here, so those selectors stay typed needs with their exact
    native address instead of being dropped or guessed.
    """
    selector = _u32(raw, offset)
    if selector == 0:
        status = "zero_sentinel"
    elif selector <= HEAVYWEAPON_SELECTOR_DIRECT_MAX:
        status = "direct_source_heavyweapon_ordinal"
    elif HEAVYWEAPON_SELECTOR_REMAP[0] <= selector <= HEAVYWEAPON_SELECTOR_REMAP[1]:
        status = "source_remap_table_0x00A9B60C_not_captured"
    else:
        status = "source_variant_chain_0x00AF02B4_not_captured"
    return {
        "selector_id": selector,
        "source_field": source_field,
        "source_weapon_definition_id": slice_id,
        "source_row_address": hex(slice_base + slice_id * stride),
        "selector_offset_bytes": offset,
        "resolution_status": status,
        "resolver": "FUN_005BCB40(selector, 0, 0)",
        "resolved_source_heavyweapon_ordinal": (
            selector if status == "direct_source_heavyweapon_ordinal" else None),
        "identity_domain": "CMBS class-1 HeavyWeapon constructor selector",
        "source_ref": f"{label}/{source_field}",
    }


def _d38_window_needs(raw: bytes, d38_id: int, label: str) -> Dict[str, Any]:
    """Decode the D38 consumer window into typed Ammo/Support/selector needs."""
    if len(raw) != SOURCE_D38_ROW_STRIDE:
        raise ValueError(
            f"{label}: D38 {d38_id} capture is {len(raw)} bytes, expected "
            f"{SOURCE_D38_ROW_STRIDE}")
    ammo = []
    for slot, (packet_offset, count_offset) in enumerate(D38_AMMO_PAIR_OFFSETS):
        packet_id = _u32(raw, packet_offset)
        if packet_id == 0:
            # FUN_006BD420's d38 loop uses the packet id as its guard and stops
            # at the first zero entry; a later slot is not read by the native
            # consumer, so it is not a request.
            break
        ammo.append({
            "weapon_definition_38_id": d38_id,
            "request_slot": slot,
            "packet_id": packet_id,
            "base_count": _i32(raw, count_offset),
            "packet_id_offset_bytes": packet_offset,
            "base_count_offset_bytes": count_offset,
            "source_slice_address": hex(SOURCE_D38_ROW_BASE_VA
                                        + d38_id * SOURCE_D38_ROW_STRIDE),
            "source_ref": (
                f"{label}/d38/{d38_id}/ammo_pair/{slot}/packet={packet_id}"),
            "packet_identity_domain": "CMBS Packet_SoldierAmmo packet_id",
            "consumer": ("FUN_006BD420 d38 window (+0x18/+0x20, zero packet id "
                         "stops the loop)"),
        })
    support_id = _u32(raw, 0x30)
    support = None
    if support_id:
        support = {
            "source_support_id": support_id,
            "source_row_address": hex(SOURCE_SUPPORT_ROW_BASE_VA
                                      + support_id * SOURCE_SUPPORT_ROW_STRIDE),
            "identity_domain": "CMBS Support table index",
            "emitter": "FUN_006BD100 emits kind=2 when the d38 +0x30 id is nonzero",
            "source_ref": f"{label}/d38/{d38_id}/support/{support_id}",
        }
    selectors = [
        _heavyweapon_selector_need(
            raw, 0x00, "d38+0x00", d38_id, SOURCE_D38_ROW_BASE_VA,
            SOURCE_D38_ROW_STRIDE, label),
    ]
    return {"ammo_requests": ammo, "support_request": support,
            "heavy_weapon_selectors": selectors}


def _d38_source_window(catalog: Any, d38_id: Any
                       ) -> Tuple[Optional[Dict[str, Any]], Optional[str],
                                  Optional[Dict[str, Any]]]:
    """One D38 consumer window and where it came from: (window, issue, conflict).

    The provider order is the D40 provider order: a captured 0x38 slice whose
    raw window really is 0x38 bytes answers first, and only a window the
    captures do not carry may come from the explicitly supplied canonical
    source export.  ``captured_slice_present`` stays what the captures say; this
    function only answers "which bytes are the window, and who said so".

    When both providers carry a window they must agree byte for byte.  A
    disagreement never lets the canonical export overwrite the capture: the
    captured window is returned unchanged and the structured conflict is handed
    back so the caller can report it instead of closing silently.
    """
    if isinstance(d38_id, bool) or not isinstance(d38_id, int):
        return None, None, None
    slices = getattr(catalog, "slices_38", None) or {}
    slice_row = slices.get(str(d38_id)) if isinstance(slices, dict) else None
    captured = _coerce_byte_window(
        (slice_row or {}).get("raw_bytes") if isinstance(slice_row, dict) else None,
        SOURCE_D38_ROW_STRIDE)
    getter = getattr(catalog, "canonical_d38_window", None)
    canonical = getter(d38_id) if callable(getter) else None
    if captured is not None:
        window = {
            "raw_bytes": captured,
            "source": "captured_slice",
            "source_ref": f"slices_38/{d38_id}",
            "record_index": d38_id,
            "raw_size": len(captured),
        }
        conflict = None
        if canonical is not None:
            canonical_raw = canonical.get("raw_bytes")
            if canonical_raw != captured:
                offsets = [
                    offset for offset in range(0, SOURCE_D38_ROW_STRIDE, 4)
                    if (canonical_raw or b"")[offset:offset + 4]
                    != captured[offset:offset + 4]]
                conflict = {
                    "code": "WEAPON_DEFINITION_38_WINDOW_PROVIDER_CONFLICT",
                    "reason": (
                        f"D38 {d38_id} has a captured 0x38 window and the "
                        "canonical source export carries a different row for the "
                        "same id; the captured window is used unchanged and the "
                        "canonical row is not substituted"),
                    "record_index": d38_id,
                    "captured_source": "captured_slice",
                    "canonical_source_ref": canonical.get("source_ref"),
                    "differing_dword_offsets": offsets,
                }
        return window, None, conflict
    if canonical is not None:
        return dict(canonical), None, None
    issue = None
    issue_getter = getattr(catalog, "canonical_d38_window_issue", None)
    if callable(issue_getter):
        issue = issue_getter(d38_id)
    return None, issue, None


def _d40_selector_need(raw: bytes, d40_id: int, label: str) -> Dict[str, Any]:
    return _heavyweapon_selector_need(
        raw, 0x34, "d40+0x34", d40_id, SOURCE_D40_ROW_BASE_VA,
        SOURCE_D40_ROW_STRIDE, label)


def _d40_window_raw_needs(raw: bytes, d40_id: int, label: str) -> Dict[str, Any]:
    """Decode the D40 consumer window's own three Ammo pairs plus selector.

    Used where the capture carries the raw D40 row (the crew view) instead of
    the equipment capture's pre-decoded ``native_ammo_packet_requests``.
    FUN_006AA820 treats the signed count as the guard and stops at count < 1,
    so a zero/negative count terminates the native loop.
    """
    if len(raw) != SOURCE_D40_ROW_STRIDE:
        raise ValueError(
            f"{label}: D40 {d40_id} capture is {len(raw)} bytes, expected "
            f"{SOURCE_D40_ROW_STRIDE}")
    ammo = []
    for slot, (packet_offset, count_offset) in enumerate(D40_AMMO_PAIR_OFFSETS):
        count = _i32(raw, count_offset)
        if count < 1:
            break
        packet_id = _u32(raw, packet_offset)
        if packet_id == 0:
            break
        ammo.append({
            "weapon_definition_40_id": d40_id,
            "request_slot": slot,
            "packet_id": packet_id,
            "base_count": count,
            "packet_id_offset_bytes": packet_offset,
            "base_count_offset_bytes": count_offset,
            "source_slice_address": hex(SOURCE_D40_ROW_BASE_VA
                                        + d40_id * SOURCE_D40_ROW_STRIDE),
            "source_ref": (
                f"{label}/d40/{d40_id}/ammo_pair/{slot}/packet={packet_id}"),
            "packet_identity_domain": "CMBS Packet_SoldierAmmo packet_id",
            "consumer": "FUN_006AA820 count_lt_1 window (+0x00/+0x08/+0x10)",
        })
    return {"ammo_requests": ammo,
            "heavy_weapon_selectors": [_d40_selector_need(raw, d40_id, label)]}


def _coerce_byte_window(value: Any, expected: int) -> Optional[bytes]:
    """Reads a captured byte window without ever synthesizing one.

    Only the shapes a JSON/loaded document really carries are accepted: a
    ``bytes``/``bytearray`` object or a sequence of 0..255 integers.  An integer
    (which ``bytes(n)`` would turn into ``n`` zero bytes) or any other object is
    not a capture.
    """
    if isinstance(value, (bytes, bytearray)):
        data = bytes(value)
    elif isinstance(value, (list, tuple)) and all(
            isinstance(item, int) and not isinstance(item, bool)
            and 0 <= item <= 0xFF for item in value):
        data = bytes(value)
    else:
        return None
    return data if len(data) == expected else None


def _captured_d40_raw(slice_row: Any) -> Optional[bytes]:
    """The captured D40 slice's own raw window, or None when it carries none.

    One predicate for every reader, so a row that is present in the capture set
    but has no (or unusable) raw payload is never treated as captured by one path
    while another quietly reads the canonical export instead.
    """
    if not isinstance(slice_row, dict):
        return None
    return _coerce_byte_window(slice_row.get("raw_bytes"),
                               SOURCE_D40_ROW_STRIDE)


def _parse_va(value: Any) -> Optional[int]:
    """Reads a hex-or-decimal address; ``None`` when it is not one."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    try:
        return int(text, 0)
    except ValueError:
        return None


def _canonical_d40_window_bytes(record: Dict[str, Any], source_index: Any,
                                document_title: Any
                                ) -> Tuple[Optional[bytes], Optional[str]]:
    """The record's decoded window and why it cannot be used (one of them).

    The consumer window is exactly ``SOURCE_D40_ROW_STRIDE`` bytes at the
    documented ``SOURCE_D40_ROW_BASE_VA + index*SOURCE_D40_ROW_STRIDE`` address,
    carrying the same title as the document that contains it.  The hex is
    decoded here once and handed back with the bytes, so a caller never
    re-parses the same row.  A release label is recorded elsewhere and is not a
    condition here.
    """
    if isinstance(source_index, bool) or not isinstance(source_index, int):
        return None, "the record has no integer source_index"
    if source_index < 0:
        return None, f"the record source_index {source_index} is negative"
    # A release label is not required: the caller only needs the document's
    # title identity and the record's own structural fields below.
    size = record.get("raw_size")
    if size != SOURCE_D40_ROW_STRIDE:
        return None, (f"the record raw_size is {size!r}, expected "
                      f"{SOURCE_D40_ROW_STRIDE}")
    expected_va = SOURCE_D40_ROW_BASE_VA + source_index * SOURCE_D40_ROW_STRIDE
    actual_va = _parse_va(record.get("raw_va"))
    if actual_va is None:
        return None, f"the record raw_va {record.get('raw_va')!r} is not an address"
    if actual_va != expected_va:
        return None, (f"the record raw_va {record.get('raw_va')!r} is not "
                      f"0x{expected_va:08X} ({hex(SOURCE_D40_ROW_BASE_VA)} + "
                      f"index*{hex(SOURCE_D40_ROW_STRIDE)})")
    if record.get("source_title") != document_title:
        return None, (f"the record source_title {record.get('source_title')!r} "
                      f"is not the document's {document_title!r}")
    raw_hex = record.get("raw_bytes")
    if not isinstance(raw_hex, str):
        return None, "the record carries no raw_bytes hex string"
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError:
        return None, "the record raw_bytes is not valid hex"
    if len(raw) != SOURCE_D40_ROW_STRIDE:
        return None, (f"the record raw_bytes is {len(raw)} bytes, expected "
                      f"{SOURCE_D40_ROW_STRIDE}")
    return raw, None


def _canonical_d38_window_bytes(record: Dict[str, Any], source_index: Any,
                                document_title: Any
                                ) -> Tuple[Optional[bytes], Optional[str]]:
    """The D38 record's decoded window and why it cannot be used.

    Same responsibility as ``_canonical_d40_window_bytes`` for the D38 consumer
    window: exactly ``SOURCE_D38_ROW_STRIDE`` bytes at the documented
    ``SOURCE_D38_ROW_BASE_VA + index*SOURCE_D38_ROW_STRIDE`` address, carrying
    the containing document's own title.  A release label is recorded elsewhere
    and is not a condition here.  The D40 validator is left untouched: one
    window's rules never decide another's.
    """
    if isinstance(source_index, bool) or not isinstance(source_index, int):
        return None, "the record has no integer source_index"
    if source_index < 0:
        return None, f"the record source_index {source_index} is negative"
    # A release label is not required: the caller only needs the document's
    # title identity and the record's own structural fields below.
    size = record.get("raw_size")
    if size != SOURCE_D38_ROW_STRIDE:
        return None, (f"the record raw_size is {size!r}, expected "
                      f"{SOURCE_D38_ROW_STRIDE}")
    expected_va = SOURCE_D38_ROW_BASE_VA + source_index * SOURCE_D38_ROW_STRIDE
    actual_va = _parse_va(record.get("raw_va"))
    if actual_va is None:
        return None, f"the record raw_va {record.get('raw_va')!r} is not an address"
    if actual_va != expected_va:
        return None, (f"the record raw_va {record.get('raw_va')!r} is not "
                      f"0x{expected_va:08X} ({hex(SOURCE_D38_ROW_BASE_VA)} + "
                      f"index*{hex(SOURCE_D38_ROW_STRIDE)})")
    if record.get("source_title") != document_title:
        return None, (f"the record source_title {record.get('source_title')!r} "
                      f"is not the document's {document_title!r}")
    raw_hex = record.get("raw_bytes")
    if not isinstance(raw_hex, str):
        return None, "the record carries no raw_bytes hex string"
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError:
        return None, "the record raw_bytes is not valid hex"
    if len(raw) != SOURCE_D38_ROW_STRIDE:
        return None, (f"the record raw_bytes is {len(raw)} bytes, expected "
                      f"{SOURCE_D38_ROW_STRIDE}")
    return raw, None


def _load_json(path: Path, *, required: bool, label: str) -> Any:
    if not path.is_file():
        if required:
            raise FileNotFoundError(f"{label} is missing: {path}")
        return None
    with open(path, "r", encoding="utf-8") as stream:
        return json.load(stream)


def _uint_ids(values: Any) -> List[int]:
    ids: Set[int] = set()
    for value in values or []:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            continue
        ids.add(value)
    return sorted(ids)


class ClosureSourceCatalog:
    """Read-only access to the captured source dependency records."""

    def __init__(self, db_dir: Path, *, title: str = "cmbs",
                 crew_view_source: Optional[Path] = None,
                 profile_rows_capture: Optional[Path] = None,
                 cache_dir: Optional[Path] = None) -> None:
        from title_adapters import require_implemented_adapter

        self.db_dir = Path(db_dir)
        self.cache_dir = Path(cache_dir).resolve() if cache_dir is not None else None
        self.title = title.lower()
        self.adapter = require_implemented_adapter(
            self.title, purpose="ClosureSourceCatalog"
        )

        # Crew views are the +0x04 consumer window of the source personnel_team
        # rows.  They are read lazily from an explicit document or from the
        # canonical export's crew_view_source block; only a closure that actually
        # references a tag-4 crew template pays for that read.
        self.crew_view_source = Path(crew_view_source) if crew_view_source else None
        self._crew_view_cache: Optional[Dict[str, Any]] = None
        # One validated-and-decoded outcome per canonical D40 id: the record is
        # read, checked and decoded once, then answered from here.
        self._canonical_d40_cache: Dict[int, Tuple[Optional[Dict[str, Any]],
                                                   Optional[str]]] = {}
        # Same contract for the canonical D38 window (the 0x38-byte row at
        # 0x00B66CB4 + id*0x38).  Kept in its own cache so the two windows can
        # never answer for each other.
        self._canonical_d38_cache: Dict[int, Tuple[Optional[Dict[str, Any]],
                                                   Optional[str]]] = {}

        self.pool = load_pool_capture(self.adapter.pool_capture_path(self.db_dir))
        equipment_path = self.adapter.equipment_capture_path(self.db_dir)
        equipment = _load_json(
            equipment_path,
            required=False,
            label=f"{self.adapter.upper_title} equipment capture",
        )
        if equipment is not None:
            if equipment.get("source_title") != self.adapter.upper_title:
                raise ValueError(
                    f"{equipment_path} is not a {self.adapter.upper_title} capture"
                )
            self.capture = equipment
            self.capture_ref = equipment_path
        else:
            self.capture = self.pool["document"]
            self.capture_ref = self.pool["path"]
        layout = self.capture.get("memory_layout")
        if not isinstance(layout, dict):
            raise ValueError(
                f"{self.adapter.upper_title} capture has no memory_layout: {self.capture_ref}"
            )
        self.layout = layout
        self.squads: Dict[str, Dict[str, Any]] = layout.get("squads", {}).get("referenced_records", {})
        self.teams: Dict[str, Dict[str, Any]] = layout.get("teams", {}).get("referenced_records", {})
        self.template_slices: Dict[str, Dict[str, Any]] = (
            layout.get("soldier_template_consumer_slices", {}).get("referenced_slices", {}))
        # Source profile rows are one table read by two captures: the rows the
        # template scan referenced and the bounded native selector window.  The
        # shared resolver validates both (base 0xB62870, 0x3C4-byte stride,
        # contiguous addresses, byte equality on every overlapping index), so a
        # row the native window carries but the referenced-row scan never
        # needed (source row 4, named by this run's crew definitions) is a
        # captured row here too, exactly as the profile compiler already treats
        # it.  A missing native capture keeps only the referenced rows and says
        # so instead of pretending the window was checked.
        native_path = (
            Path(profile_rows_capture)
            if profile_rows_capture is not None
            else self.adapter.profile_rows_capture_path(ROOT)
        )
        native_capture = (load_profile_row_capture(native_path)
                          if native_path.is_file() else None)
        self.profile_row_capture = resolve_captured_profile_rows(
            self.capture,
            native_capture=native_capture,
            capture_ref=str(self.capture_ref),
            native_ref=(str(native_path) if native_capture is not None else None),
            label=self.adapter.upper_title)
        self.profile_rows: Dict[str, Dict[str, Any]] = (
            self.profile_row_capture["rows"])
        self.capture_profile_rows: Dict[str, Dict[str, Any]] = (
            layout.get("profile_definition_rows", {}).get("referenced_rows", {}))
        self.slices_38: Dict[str, Dict[str, Any]] = (
            layout.get("weapon_definition_38_consumer_slices", {}).get("referenced_slices", {}))
        self.slices_40: Dict[str, Dict[str, Any]] = (
            layout.get("weapon_definition_40_consumer_slices", {}).get("referenced_slices", {}))
        dependencies = self.capture.get("equipment_dependencies") or {}
        self.ammo_requests: List[Dict[str, Any]] = list(
            dependencies.get("source_ammo_packet_requests") or [])
        self.smallarm_records: Dict[str, Any] = (
            layout.get("source_smallarm_records", {}).get("records", {}))

        support_path = self.adapter.support_capture_path(self.db_dir)
        support = _load_json(
            support_path,
            required=False,
            label=f"{self.adapter.upper_title} support capture",
        )
        self.support_records: Dict[str, Dict[str, Any]] = (
            (support or {}).get("records") or {})
        self.support_ref = str(support_path) if support is not None else None

        stations_path = self.adapter.stations_capture_path(self.db_dir)
        stations = _load_json(
            stations_path,
            required=False,
            label=f"{self.adapter.upper_title} station capture",
        )
        self.station_vehicles: Dict[int, Dict[str, Any]] = {}
        self.station_descriptors: Dict[int, Dict[str, Any]] = {}
        if stations is not None:
            for entry in stations.get("vehicles") or []:
                source_vehicle_id = entry.get("source_vehicle_id")
                if isinstance(source_vehicle_id, int) and not isinstance(source_vehicle_id, bool):
                    self.station_vehicles[int(source_vehicle_id)] = entry
            for entry in stations.get("descriptors") or []:
                descriptor_id = entry.get("source_descriptor_id")
                if isinstance(descriptor_id, int) and not isinstance(descriptor_id, bool):
                    self.station_descriptors[int(descriptor_id)] = entry
        self.stations_ref = str(stations_path) if stations is not None else None

        vehicles_path = self.adapter.vehicle_units_path(self.db_dir)
        vehicles = _load_json(
            vehicles_path,
            required=False,
            label=f"{self.adapter.upper_title} vehicle table",
        )
        self.vehicles: Dict[int, Dict[str, Any]] = {}
        for row in vehicles or []:
            vehicle_id = row.get("id")
            if isinstance(vehicle_id, int) and not isinstance(vehicle_id, bool):
                self.vehicles[int(vehicle_id)] = row
        self.vehicles_ref = str(vehicles_path) if vehicles is not None else None

        from pack_runtime_context import DerivedCacheContext

        graph_path = DerivedCacheContext(
            self.db_dir, cache_dir=self.cache_dir
        ).deps_graph_read_path(self.title)
        graph = _load_json(
            graph_path,
            required=False,
            label=f"{self.adapter.upper_title} source dependency graph",
        )
        self.graph_ref = str(graph_path) if graph is not None else None
        self.graph_nodes: Dict[str, Dict[str, Any]] = {}
        self.edges_by_source: Dict[str, List[Dict[str, Any]]] = {}
        self.graph_missing: List[Dict[str, Any]] = []
        if isinstance(graph, dict):
            for node in graph.get("nodes") or []:
                node_id = node.get("id")
                if isinstance(node_id, str):
                    self.graph_nodes[node_id] = node
            for edge in graph.get("edges") or []:
                source = edge.get("source")
                if isinstance(source, str):
                    self.edges_by_source.setdefault(source, []).append(edge)
            self.graph_missing = list(graph.get("missing_dependencies") or [])

    # -- source pool -----------------------------------------------------
    def pool_leaves(self, slot: int) -> Optional[Dict[str, List[Dict[str, Any]]]]:
        if int(slot) not in self.pool["records"]:
            return None
        return expand_pool_leaves(int(slot), self.pool["records"],
                                  self.pool["edge_targets"])

    def pool_reference_formations(self, slot: int) -> List[int]:
        return sorted({int(reference["source_formation_id"])
                       for reference in self.pool["references"]
                       if int(reference["target_id"]) == int(slot)})

    # -- crew view (source personnel_team row + 0x04 consumer window) -----
    def crew_view_document(self) -> Dict[str, Any]:
        """Lazy crew-view read: the source team-row window, never a host row."""
        if self._crew_view_cache is not None:
            return self._crew_view_cache
        path = self.crew_view_source
        if path is None:
            path = self.adapter.source_fields_path(self.db_dir.parent / "source")
        path = Path(path)
        if not path.is_file():
            result = {
                "status": "not_provided",
                "path": str(path),
                "ref": str(path),
                "templates": {},
                "definitions": {},
                "records": {},
                "reachable_template_ids": [],
            }
            self._crew_view_cache = result
            return result
        document = _load_json(
            path, required=True, label=f"{self.adapter.upper_title} crew-view source"
        )
        schema = document.get("schema") if isinstance(document, dict) else None
        if schema == CREW_VIEW_SCHEMA:
            section = document
            records: Dict[int, Dict[str, Any]] = {}
            ref = str(path)
        elif schema == SOURCE_EXPORT_SCHEMA:
            section = document.get(CREW_VIEW_SECTION)
            if not isinstance(section, dict):
                raise ValueError(f"{path} carries no {CREW_VIEW_SECTION} block")
            declared = (section.get("metadata") or {}).get("schema")
            if declared != CREW_VIEW_SCHEMA:
                raise ValueError(
                    f"{path} {CREW_VIEW_SECTION} declares schema {declared!r}, not "
                    f"{CREW_VIEW_SCHEMA}")
            records = {
                int(record["source_index"]): record
                for record in document.get("records") or []
                if record.get("entity_type") == "personnel_soldier_template"
                and isinstance(record.get("source_index"), int)
                and not isinstance(record.get("source_index"), bool)}
            # The same export also carries the D40 consumer windows.  They are
            # indexed only when the caller named this document explicitly: a
            # default-layout crew document is not a licence to read another
            # artifact's rows.  A duplicate or malformed row is refused rather
            # than overwritten, so no record ever becomes the last-wins answer.
            d40_records: Dict[int, Dict[str, Any]] = {}
            d40_refused: Dict[int, Dict[str, Any]] = {}
            # The same export carries the D38 consumer windows (the 0x38-byte
            # rows at 0x00B66CB4 + id*0x38).  They are indexed with exactly the
            # D40 row's rule: identity and duplication are decided here, the row
            # is validated and decoded only when a caller asks for it, and a
            # second row for one index is refused so no record ever becomes the
            # last-wins answer.
            d38_records: Dict[int, Dict[str, Any]] = {}
            d38_refused: Dict[int, Dict[str, Any]] = {}
            if self.crew_view_source is not None:
                title = document.get("source_title")
                if title != self.adapter.upper_title:
                    raise ValueError(
                        f"{path} declares source_title {title!r}, not {self.adapter.upper_title!r}")
                for record in document.get("records") or []:
                    if not isinstance(record, dict) or (
                            record.get("entity_type")
                            != "personnel_weapon_definition_40"):
                        continue
                    index = record.get("source_index")
                    if isinstance(index, bool) or not isinstance(index, int):
                        continue
                    # Only identity and duplication are decided here; the row is
                    # validated and decoded once, when a caller actually asks for
                    # it.  A second row for the same index is refused, so no
                    # record ever becomes the last-wins answer.
                    if index in d40_records or index in d40_refused:
                        d40_records.pop(index, None)
                        d40_refused[index] = {
                            "index": index,
                            "reason": ("the export carries more than one "
                                       "personnel_weapon_definition_40 row for "
                                       "this index"),
                            "raw_va": record.get("raw_va"),
                            "raw_size": record.get("raw_size"),
                        }
                        continue
                    d40_records[index] = record
                for record in document.get("records") or []:
                    if not isinstance(record, dict) or (
                            record.get("entity_type")
                            != "personnel_weapon_definition_38"):
                        continue
                    index = record.get("source_index")
                    if isinstance(index, bool) or not isinstance(index, int):
                        continue
                    if index in d38_records or index in d38_refused:
                        d38_records.pop(index, None)
                        d38_refused[index] = {
                            "index": index,
                            "reason": ("the export carries more than one "
                                       "personnel_weapon_definition_38 row for "
                                       "this index"),
                            "raw_va": record.get("raw_va"),
                            "raw_size": record.get("raw_size"),
                        }
                        continue
                    d38_records[index] = record
            ref = f"{path}#/{CREW_VIEW_SECTION}"
        else:
            raise ValueError(
                f"crew-view source {path} declares schema {schema!r}; expected "
                f"{CREW_VIEW_SCHEMA} or the canonical {SOURCE_EXPORT_SCHEMA} export")
        templates: Dict[int, Dict[str, Any]] = {}
        for template in section.get("crew_templates") or []:
            template_id = template.get("source_crew_template_id")
            if isinstance(template_id, bool) or not isinstance(template_id, int):
                continue
            templates[template_id] = template
        definitions: Dict[int, Dict[str, Any]] = {}
        for key, row in (section.get("crew_definition_rows") or {}).items():
            if isinstance(key, str) and key.strip().isdigit():
                definitions[int(key)] = row
        result = {
            "status": "loaded",
            "path": str(path),
            "ref": ref,
            "templates": templates,
            "definitions": definitions,
            "records": records,
            "document_title": document.get("source_title"),
            "document_version": document.get("source_version"),
            "weapon_definition_40": (
                d40_records if schema == SOURCE_EXPORT_SCHEMA else {}),
            "weapon_definition_40_refused": (
                d40_refused if schema == SOURCE_EXPORT_SCHEMA else {}),
            "weapon_definition_38": (
                d38_records if schema == SOURCE_EXPORT_SCHEMA else {}),
            "weapon_definition_38_refused": (
                d38_refused if schema == SOURCE_EXPORT_SCHEMA else {}),
            "reachable_template_ids": _uint_ids(
                section.get("reachable_template_ids")),
        }
        self._crew_view_cache = result
        return result

    def _canonical_d40(self, d40_id: Any) -> Tuple[Optional[Dict[str, Any]],
                                                   Optional[str]]:
        """The validated window (or its refusal reason) for one D40 id.

        The record is read, checked against the document and its address, and
        decoded exactly once; later callers get the memoised answer, so no
        consumer re-parses the same hex or re-runs the same checks.
        """
        if isinstance(d40_id, bool) or not isinstance(d40_id, int):
            return None, None
        if d40_id in self._canonical_d40_cache:
            return self._canonical_d40_cache[d40_id]
        view = self.crew_view_document()
        record = (view.get("weapon_definition_40") or {}).get(d40_id)
        issue: Optional[str] = None
        window: Optional[Dict[str, Any]] = None
        if isinstance(record, dict):
            raw, issue = _canonical_d40_window_bytes(
                record, d40_id, view.get("document_title"))
            if raw is not None:
                window = {
                    "raw_bytes": raw,
                    "source": "canonical_source_fields",
                    "source_ref": (f"{view['path']}#/records/"
                                   f"entity_type=personnel_weapon_definition_40/"
                                   f"source_index={d40_id}"),
                    "raw_va": record.get("raw_va"),
                    "raw_size": record.get("raw_size"),
                    "source_title": record.get("source_title"),
                    "source_version": record.get("source_version"),
                    "record_index": d40_id,
                }
        else:
            refused = (view.get("weapon_definition_40_refused") or {}).get(d40_id)
            if isinstance(refused, dict):
                issue = str(refused.get("reason") or "the record was refused")
        self._canonical_d40_cache[d40_id] = (window, issue)
        return window, issue

    def canonical_d40_window(self, d40_id: Any) -> Optional[Dict[str, Any]]:
        """The canonical export's own D40 consumer window for one id, or None.

        Only the explicitly supplied crew-view/source export is consulted: a
        default-layout crew document never answers this.  The returned evidence
        is the record the bytes came from, so a caller can put the provider on
        the graph node instead of losing it in a local variable.
        """
        return self._canonical_d40(d40_id)[0]

    def canonical_d40_window_issue(self, d40_id: Any) -> Optional[str]:
        """Why the canonical export cannot answer for this D40 id, or None."""
        return self._canonical_d40(d40_id)[1]

    def _canonical_d38(self, d38_id: Any) -> Tuple[Optional[Dict[str, Any]],
                                                   Optional[str]]:
        """The validated D38 window (or its refusal reason) for one id.

        The D38 counterpart of ``_canonical_d40``: the record is read, checked
        against the document and its own address, and decoded exactly once, so
        no consumer re-parses the same hex or re-runs the same checks.  Only the
        explicitly supplied crew-view/source export is consulted.
        """
        if isinstance(d38_id, bool) or not isinstance(d38_id, int):
            return None, None
        if d38_id in self._canonical_d38_cache:
            return self._canonical_d38_cache[d38_id]
        view = self.crew_view_document()
        record = (view.get("weapon_definition_38") or {}).get(d38_id)
        issue: Optional[str] = None
        window: Optional[Dict[str, Any]] = None
        if isinstance(record, dict):
            raw, issue = _canonical_d38_window_bytes(
                record, d38_id, view.get("document_title"))
            if raw is not None:
                window = {
                    "raw_bytes": raw,
                    "source": "canonical_source_fields",
                    "source_ref": (f"{view['path']}#/records/"
                                   f"entity_type=personnel_weapon_definition_38/"
                                   f"source_index={d38_id}"),
                    "raw_va": record.get("raw_va"),
                    "raw_size": record.get("raw_size"),
                    "source_title": record.get("source_title"),
                    "source_version": record.get("source_version"),
                    "record_index": d38_id,
                }
        else:
            refused = (view.get("weapon_definition_38_refused") or {}).get(d38_id)
            if isinstance(refused, dict):
                issue = str(refused.get("reason") or "the record was refused")
        self._canonical_d38_cache[d38_id] = (window, issue)
        return window, issue

    def canonical_d38_window(self, d38_id: Any) -> Optional[Dict[str, Any]]:
        """The canonical export's own D38 consumer window for one id, or None.

        An address-proven 0x38-byte source row, never an allocator product: the
        private-row document this closure may consume is generated *from* the
        export, so reading it here would feed a later stage back into its own
        input.
        """
        return self._canonical_d38(d38_id)[0]

    def canonical_d38_window_issue(self, d38_id: Any) -> Optional[str]:
        """Why the canonical export cannot answer for this D38 id, or None."""
        return self._canonical_d38(d38_id)[1]

    def crew_template_needs(self, crew_template_id: int) -> Dict[str, Any]:
        """Typed needs of one source crew template (a personnel_team row index).

        The template's identity is the source team-row index, not a soldier
        template.  Its slots name crew-definition rows; those rows are the same
        ``personnel_soldier_template`` reader rows (``0x00C41D18 + index*0x18``)
        that carry a profile index and the D38/D40 consumer-window ids, so they
        are expanded with the template rules instead of being merged into the
        crew-template id space.
        """
        crew_template_id = int(crew_template_id)
        view = self.crew_view_document()
        team_row_va = CREW_TEAM_ROW_BASE_VA + crew_template_id * CREW_TEAM_ROW_STRIDE
        view_va = team_row_va + CREW_VIEW_OFFSET
        entry: Dict[str, Any] = {
            "kind": "crew_template",
            "id": crew_template_id,
            "source_ref": f"{view['ref']}/crew_templates/{crew_template_id}",
            "identity_domain": f"{self.adapter.upper_title} team-row / crew-view index",
            "crew_view_status": view["status"],
            "team_row_va": f"0x{team_row_va:08X}",
            "crew_view_va": f"0x{view_va:08X}",
            "slots": [],
            "crew_definition_row_ids": [],
            "unresolved": [],
        }
        if view["status"] != "loaded":
            entry["unresolved"].append({
                "code": "CREW_VIEW_SOURCE_NOT_PROVIDED",
                "reason": (
                    f"no crew-view capture is available ({view['path']}); source crew "
                    f"template {crew_template_id} is a personnel_team row at "
                    f"0x{team_row_va:08X} (crew window 0x{view_va:08X}) whose crew "
                    "definitions are not read in this run"),
            })
            return entry
        template = view["templates"].get(crew_template_id)
        if template is None:
            entry["unresolved"].append({
                "code": "CREW_VIEW_ROW_NOT_CAPTURED",
                "reason": (
                    f"the crew-view capture ({view['path']}) has no row for crew template "
                    f"{crew_template_id}; the native read is the source team row at "
                    f"0x{team_row_va:08X} (crew window 0x{view_va:08X}, 80 bytes)"),
                "team_row_va": f"0x{team_row_va:08X}",
            })
            return entry
        entry["source_crew_template_index"] = template.get("source_crew_template_id")
        entry["token"] = template.get("token")
        entry["header_dwords"] = [template.get(key) for key in (
            "header_0x04", "header_0x08", "header_0x0C", "header_0x10", "header_0x14")]
        entry["slot_count"] = template.get(
            "slot_count", len(template.get("slots") or []))
        entry["termination"] = template.get("termination")
        entry["referenced_by"] = template.get("referenced_by")
        for slot in template.get("slots") or []:
            slot_index = slot.get("slot_index")
            seat_value = slot.get("seat_value", slot.get("slot_dword1"))
            definition_row = slot.get("crew_definition_row")
            if isinstance(definition_row, bool) or not isinstance(definition_row, int):
                entry["unresolved"].append({
                    "code": "CREW_SLOT_DEFINITION_ROW_MISSING",
                    "reason": (
                        f"crew template {crew_template_id} slot {slot_index} carries no "
                        f"integer crew-definition row ({definition_row!r})"),
                    "slot_index": slot_index,
                })
                continue
            definition = self._crew_definition_needs(
                definition_row, slot_index=slot_index, seat_value=seat_value)
            entry["slots"].append({
                "slot_index": slot_index,
                "seat_value": seat_value,
                "crew_definition_row": definition_row,
                "crew_definition": definition,
            })
            entry["crew_definition_row_ids"].append(definition_row)
            for unresolved in definition.get("unresolved") or []:
                # The parent's copy is the definition's own item plus the scope
                # note.  ``crew_definition_id`` is the one structured fact the
                # nested item cannot know about itself: which definition row
                # this crew template slot named.  It is added to the Ammo packet
                # gap only -- every other code keeps exactly the fields it had.
                # The window, slot, packet and count arrive unchanged from that
                # item, so a consumer never reads ``scope`` to attribute a copy.
                attribution = (
                    {"crew_definition_id": definition_row}
                    if str(unresolved.get("code"))
                    == "AMMO_PACKET_HOST_MAPPING_UNRESOLVED" else {})
                entry["unresolved"].append({
                    "scope": (f"crew template {crew_template_id} slot {slot_index} "
                              f"(definition {definition_row})"),
                    **attribution,
                    **unresolved})
        return entry

    def _crew_definition_needs(self, definition_row: int, *,
                               slot_index: Any = None,
                               seat_value: Any = None) -> Dict[str, Any]:
        definition_row = int(definition_row)
        view = self.crew_view_document()
        entry: Dict[str, Any] = {
            "kind": "crew_definition",
            "id": definition_row,
            "source_ref": f"{view['ref']}/crew_definition_rows/{definition_row}",
            "identity_domain": f"{self.adapter.upper_title} soldier-template consumer-slice index",
            "crew_definition_slice_index": definition_row,
            "crew_definition_row": definition_row,
            "slot_index": slot_index,
            "seat_value": seat_value,
            "role_index": None,
            "profile_definition_index": None,
            "weapon_definition_38_id": None,
            "weapon_definition_40_id": None,
            "ammo_requests": [],
            "smallarm_ammo_references": [],
            "appearance_context_status": "unresolved",
            "unresolved": [],
        }
        row = view["definitions"].get(definition_row)
        if row is not None:
            entry["role_index"] = row.get("role_index")
            entry["role_reason"] = row.get("role_reason")
            entry["referenced_by"] = row.get("referenced_by")
        record = view["records"].get(definition_row)
        if record is None:
            entry["unresolved"].append({
                "code": "CREW_DEFINITION_ROW_NOT_IN_EXPORT",
                "reason": (
                    f"crew definition slice {definition_row} is referenced by a crew "
                    "template but the canonical source export carries no "
                    "personnel_soldier_template row for it; its profile/D38/D40 fields "
                    "are unread"),
            })
            return entry
        decoded = {field.get("name"): field.get("value")
                   for field in record.get("decoded_fields") or []}
        entry["profile_definition_index"] = decoded.get("profile_definition_index")
        entry["weapon_definition_38_id"] = decoded.get("weapon_definition_38_id")
        entry["weapon_definition_40_id"] = decoded.get("weapon_definition_40_id")
        if entry["role_index"] is None:
            role = decoded.get("record_leading_dword")
            if isinstance(role, int) and not isinstance(role, bool):
                entry["role_index"] = role
                entry["role_index_evidence"] = (
                    "record_leading_dword (INFERRED role/class at +0x04)")
        profile_index = entry["profile_definition_index"]
        if isinstance(profile_index, int) and str(profile_index) not in self.profile_rows:
            entry["unresolved"].append({
                "code": "PROFILE_DEFINITION_ROW_NOT_CAPTURED",
                "reason": (
                    f"crew definition {definition_row} names profile_definition_index "
                    f"{profile_index} with no captured profile row"),
            })
        d38 = entry["weapon_definition_38_id"]
        # The D38 window's provider order is the D40 one below: a captured 0x38
        # slice answers first, and only a window the captures do not carry may
        # come from the canonical export this crew view already came from.  Only
        # the canonical case adds D38 requests here: a captured crew definition
        # already carries the window on its own soldier-template need, so this
        # entry keeps the demand set it had and only loses the false gap.  The
        # requests join ``ammo_requests``/``support_requests`` because those are
        # the lists the closure's flatten loop reads; each item names its own
        # ``weapon_definition_38_id``, which is what keeps it out of the D40-only
        # gap loop at the end of this method.
        window_38, window_38_issue, window_38_conflict = _d38_source_window(
            self, d38)
        if window_38 is None and isinstance(d38, int):
            entry["unresolved"].append({
                "code": "WEAPON_DEFINITION_38_SLICE_NOT_CAPTURED",
                "reason": (
                    f"crew definition {definition_row} names weapon_definition_38_id "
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
                    window_38["raw_bytes"], d38,
                    f"crew_definition/{definition_row}")
                for request in decoded_38["ammo_requests"]:
                    request["template_id"] = definition_row
                    request["host_packet_id_mapping"] = "UNMAPPED"
                    request["source_provider"] = window_38["source"]
                    request["source_window_ref"] = window_38.get("source_ref")
                    entry["ammo_requests"].append(request)
                if decoded_38["support_request"] is not None:
                    support = dict(decoded_38["support_request"])
                    support["template_id"] = definition_row
                    support["source_provider"] = window_38["source"]
                    entry.setdefault("support_requests", []).append(support)
                entry["heavy_weapon_selectors"] = (
                    list(entry.get("heavy_weapon_selectors") or [])
                    + list(decoded_38["heavy_weapon_selectors"]))
        if window_38_conflict is not None:
            entry["unresolved"].append(dict(window_38_conflict))
        d40 = entry["weapon_definition_40_id"]
        slice_40 = self.slices_40.get(str(d40)) if isinstance(d40, int) else None
        captured_raw = _captured_d40_raw(slice_40)
        # A captured slice is authoritative and is never re-decoded against the
        # canonical export; only a window it does not actually carry (absent row
        # or no raw payload) may come from the canonical export this crew view
        # already came from.  The provider is recorded on the need so the graph
        # keeps it on the D40 node and on every Ammo request.
        canonical_40 = None
        if isinstance(d40, int) and captured_raw is None:
            canonical_40 = self.canonical_d40_window(d40)
        if isinstance(d40, int) and captured_raw is not None:
            entry["d40_window_source"] = "captured_slice"
            entry["d40_window_evidence"] = {"provider": "captured_slice"}
        elif isinstance(d40, int) and canonical_40 is not None:
            entry["d40_window_source"] = canonical_40["source"]
            entry["d40_window_evidence"] = {
                "provider": canonical_40["source"],
                "source_ref": canonical_40["source_ref"],
                "raw_va": canonical_40.get("raw_va"),
                "raw_size": canonical_40.get("raw_size"),
                "source_title": canonical_40.get("source_title"),
                "source_version": canonical_40.get("source_version"),
            }
        elif isinstance(d40, int):
            issue = self.canonical_d40_window_issue(d40)
            entry["unresolved"].append({
                "code": "WEAPON_DEFINITION_40_SLICE_NOT_CAPTURED",
                "reason": (
                    f"crew definition {definition_row} names weapon_definition_40_id "
                    f"{d40}; the native read is the 0x40 consumer window at "
                    f"0x00B63B54 + {d40}*0x40, which the captures do not carry"
                    + (f"; the canonical source export also refuses it: {issue}"
                       if issue else
                       "; the supplied canonical source export carries no row for "
                       "it either")),
                "d40_window_canonical_issue": issue,
            })
        if captured_raw is not None:
            for request in (slice_40 or {}).get("native_ammo_packet_requests") or []:
                entry["ammo_requests"].append({
                    "template_id": definition_row,
                    "weapon_definition_40_id": d40,
                    "request_slot": request.get("request_slot"),
                    "packet_id": request.get("packet_id"),
                    "base_count": request.get("base_count"),
                    "host_packet_id_mapping": request.get(
                        "host_packet_id_mapping", "UNMAPPED"),
                    "source_provider": "captured_slice",
                    "source_slice_address": request.get("source_slice_address"),
                })
        elif canonical_40 is not None:
            window = _d40_window_raw_needs(
                canonical_40["raw_bytes"], d40,
                f"crew_definition/{definition_row}")
            for request in window["ammo_requests"]:
                request["template_id"] = definition_row
                request["host_packet_id_mapping"] = "UNMAPPED"
                request["source_provider"] = canonical_40["source"]
                request["source_window_ref"] = canonical_40["source_ref"]
                entry["ammo_requests"].append(request)
            entry["heavy_weapon_selectors"] = (
                list(entry.get("heavy_weapon_selectors") or [])
                + list(window["heavy_weapon_selectors"]))
        # Same template rule: the D40 +0x18 class names the smallarm row whose
        # +0x54 Ammo list is a real Ammo-row demand of this crew definition.
        smallarm_refs: List[Dict[str, Any]] = []
        raw_40 = captured_raw
        if raw_40 is None and canonical_40 is not None:
            raw_40 = canonical_40["raw_bytes"]
        if raw_40 is not None:
            class_id = _u32(raw_40, 0x18)
            smallarm_id: Optional[int] = None
            if class_id == 0:
                pass
            elif 1 <= class_id <= SMALLARM_CLASS_DIRECT_MAX:
                smallarm_id = class_id
            elif class_id == SMALLARM_CLASS_BOUNDARY_EXCLUDED:
                entry["unresolved"].append({
                    "code": "SMALLARM_CLASS_BOUNDARY_EXCLUDED",
                    "reason": (
                        f"crew definition {definition_row} D40 {d40} class DWORD "
                        f"{class_id} is the direct consumer branch's excluded boundary "
                        "class, so no smallarm row or Ammo list reference is established"),
                    "class_id": class_id,
                    "weapon_definition_40_id": d40,
                })
            elif class_id == SMALLARM_CONDITIONAL_CLASS:
                # Verified conditional selector: every consuming source site
                # resolves the class with the shared generator to
                # 0x0F + (uniform < threshold), i.e. class 0x0F or 0x10, and
                # then uses the selected row's own +0x54 Ammo list.  Both
                # branch rows are real demands; keep their Ammo references and
                # the selector identity instead of the retired "pending caller
                # path" unresolved state.
                for branch_id in SMALLARM_CONDITIONAL_BRANCHES:
                    record = self.smallarm_records.get(str(branch_id))
                    if record is None:
                        entry["unresolved"].append({
                            "code": "SMALLARM_CONDITIONAL_BRANCH_RECORD_NOT_CAPTURED",
                            "reason": (
                                f"crew definition {definition_row} D40 {d40} class "
                                f"{class_id} resolves to branch smallarm {branch_id}, "
                                "which the captures do not carry; its +0x54 Ammo "
                                "list is unread rather than proven absent"),
                            "conditional_selector_class_id": class_id,
                            "source_smallarm_id": branch_id,
                            "weapon_definition_40_id": d40,
                        })
                        continue
                    branch_refs = _smallarm_ammo_list_needs(
                        branch_id, record,
                        f"crew_definition/{definition_row}/conditional_class/{class_id}")
                    for reference in branch_refs:
                        reference["conditional_selector_class_id"] = class_id
                        reference["conditional_branch_source_smallarm_id"] = branch_id
                    smallarm_refs.extend(branch_refs)
                entry["smallarm_conditional_class"] = {
                    "selector_class_id": class_id,
                    "branch_source_smallarm_ids": list(SMALLARM_CONDITIONAL_BRANCHES),
                    "resolution": ("class = 0x0F + (uniform_random < 0.25) at the "
                                   "verified consumer sites; branch rows carry "
                                   "their own Ammo lists"),
                }
            else:
                entry["unresolved"].append({
                    "code": "SMALLARM_CLASS_OUTSIDE_CONSUMER_GATE",
                    "reason": (
                        f"crew definition {definition_row} D40 {d40} class DWORD "
                        f"{class_id} is outside the verified 1..{SMALLARM_CLASS_DIRECT_MAX} "
                        "direct consumer gate, so no smallarm row "
                        "or Ammo list reference is established"),
                    "class_id": class_id,
                    "weapon_definition_40_id": d40,
                })
            if smallarm_id is not None:
                record = self.smallarm_records.get(str(smallarm_id))
                if record is None:
                    entry["unresolved"].append({
                        "code": "SMALLARM_RECORD_NOT_CAPTURED",
                        "reason": (
                            f"crew definition {definition_row} D40 {d40} class "
                            f"{class_id} names smallarm row {smallarm_id}, which "
                            "the captures do not carry; its +0x54 Ammo list "
                            "references are unread rather than proven absent"),
                        "source_smallarm_id": smallarm_id,
                        "weapon_definition_40_id": d40,
                    })
                else:
                    smallarm_refs = _smallarm_ammo_list_needs(
                        smallarm_id, record,
                        f"crew_definition/{definition_row}")
        entry["smallarm_ammo_references"] = smallarm_refs
        for request in entry["ammo_requests"]:
            if request.get("weapon_definition_38_id") is not None:
                # A D38-window pair (added above from the canonical D38 window)
                # is a different native consumer site: it is not this D40
                # window's request and must never be labelled with the D40 id.
                continue
            if request.get("host_packet_id_mapping") not in (None, "UNMAPPED"):
                continue
            # The request itself already carries the D40 window and the pair
            # count; carrying them on the gap as well is what lets a consumer
            # judge the item by (definition, window, slot, packet, count)
            # instead of by the reason text.
            entry["unresolved"].append({
                "code": "AMMO_PACKET_HOST_MAPPING_UNRESOLVED",
                "reason": (
                    f"crew definition {definition_row} slot {request['request_slot']} "
                    f"requests source Ammo packet {request['packet_id']} whose host "
                    "packet is unmapped"),
                "packet_id": request["packet_id"],
                "request_slot": request["request_slot"],
                "weapon_definition_40_id": d40,
                "base_count": request.get("base_count"),
            })
        return entry

    # -- formation -------------------------------------------------------
    def formation_needs(self, formation_id: int) -> Dict[str, Any]:
        node_id = f"formation:{self.title}:{formation_id}"
        node = self.graph_nodes.get(node_id)
        texts: List[Dict[str, Any]] = []
        for edge in self.edges_by_source.get(node_id, []):
            if edge.get("type") not in ("references_prefix_text", "references_suffix_text"):
                continue
            target = self.graph_nodes.get(edge.get("target"))
            data = (target or {}).get("data") or {}
            texts.append({
                "kind": "dictionary_text",
                "id": data.get("index"),
                "text": data.get("text"),
                "reference": edge.get("type"),
                "status": (target or {}).get("status"),
                "source_ref": f"{node_id} -[{edge.get('type')}]-> {edge.get('target')}",
            })
        return {
            "kind": "formation",
            "id": int(formation_id),
            "source_ref": node_id,
            "source_graph_status": (node or {}).get("status"),
            "dictionary_texts": texts,
            "missing": [entry for entry in self.graph_missing
                        if node_id in (entry.get("referenced_by") or [])],
        }

    # -- vehicles --------------------------------------------------------
    def vehicle_needs(self, source_vehicle_id: int) -> Dict[str, Any]:
        source_vehicle_id = int(source_vehicle_id)
        station = self.station_vehicles.get(source_vehicle_id)
        vehicle = self.vehicles.get(source_vehicle_id)
        node_id = f"vehicle:{self.title}:{source_vehicle_id}"
        node = self.graph_nodes.get(node_id)
        token = None
        if isinstance(vehicle, dict):
            token = (vehicle.get("token") or {}).get("value")
        if not token and isinstance(station, dict):
            token = station.get("source_asset_token")
        descriptors: List[Dict[str, Any]] = []
        if isinstance(station, dict):
            for entry in station.get("stations") or []:
                descriptor_id = entry.get("source_descriptor_id")
                if isinstance(descriptor_id, bool) or not isinstance(descriptor_id, int):
                    continue
                descriptor = self.station_descriptors.get(descriptor_id, {})
                descriptors.append({
                    "descriptor_id": descriptor_id,
                    "station_index": entry.get("station_index"),
                    "category": descriptor.get("category"),
                    "category_local_payload_index": descriptor.get("category_local_payload_index"),
                })
        graph_descriptors = sorted({
            int((self.graph_nodes.get(edge.get("target")) or {}).get("data", {})
                .get("source_descriptor_id"))
            for edge in self.edges_by_source.get(node_id, [])
            if edge.get("type") == "requires_station_descriptor"
            and (self.graph_nodes.get(edge.get("target")) or {}).get("data", {})
            .get("source_descriptor_id") is not None})
        asset_tokens = sorted({
            str((self.graph_nodes.get(edge.get("target")) or {}).get("data", {}).get("token"))
            for edge in self.edges_by_source.get(node_id, [])
            if edge.get("type") == "requires_model"
            and (self.graph_nodes.get(edge.get("target")) or {}).get("data", {}).get("token")})
        if token:
            asset_tokens = sorted(set(asset_tokens) | {str(token)})
        unresolved: List[Dict[str, Any]] = []
        if station is None:
            unresolved.append({
                "code": "VEHICLE_SOURCE_ROW_NOT_CAPTURED",
                "reason": "the station catalog carries no row for this source vehicle; its "
                          "station/asset dependencies are unknown",
            })
        return {
            "kind": "vehicle",
            "id": source_vehicle_id,
            "source_ref": node_id,
            "source_graph_status": (node or {}).get("status"),
            "display_name": (vehicle or {}).get("name_strings", {}).get("display_name"),
            "model_token": token,
            "asset_tokens": asset_tokens,
            "station_descriptors": descriptors,
            "station_descriptor_ids": _uint_ids(
                [entry["descriptor_id"] for entry in descriptors]),
            "graph_station_descriptor_ids": graph_descriptors,
            "unresolved": unresolved,
        }

    # -- units -----------------------------------------------------------
    def unit_needs(self, type_tag: int, target_id: int) -> Dict[str, Any]:
        type_tag = int(type_tag)
        target_id = int(target_id)
        if type_tag == 6:
            return self._team_needs(target_id)
        if type_tag == 5:
            return self._squad_needs(target_id)
        if type_tag in (7, 9, 10, 11):
            return self._support_needs(type_tag, target_id)
        return {
            "kind": f"type_tag_{type_tag}",
            "type_tag": type_tag,
            "id": target_id,
            "source_ref": f"unit:{self.title}:{type_tag}:{target_id}",
            "host_conversion_status": "uncaptured_leaf_type",
            "unresolved": [{
                "code": "UNIT_TYPE_TAG_NOT_CAPTURED",
                "reason": f"the source catalog has no captured records for type_tag {type_tag}; "
                          "the leaf remains a typed source need",
            }],
        }

    def _template_slice(self, template_id: int) -> Optional[Dict[str, Any]]:
        return self.template_slices.get(str(int(template_id)))

    def soldier_template_needs(self, template_id: int) -> Dict[str, Any]:
        template_id = int(template_id)
        slice_data = self._template_slice(template_id)
        unresolved: List[Dict[str, Any]] = []
        if slice_data is None:
            unresolved.append({
                "code": "SOURCE_TEMPLATE_SLICE_NOT_CAPTURED",
                "reason": f"soldier template {template_id} has no captured consumer slice",
            })
            return {
                "kind": "soldier_template",
                "id": template_id,
                "source_ref": (
                    "memory_layout.soldier_template_consumer_slices/referenced_slices/"
                    f"{template_id}"),
                "profile_definition_index": None,
                "weapon_definition_38_id": None,
                "weapon_definition_40_id": None,
                "ammo_requests": [],
                "smallarm_ammo_references": [],
                "unresolved": unresolved,
            }
        profile_index = slice_data.get("profile_definition_index")
        d38 = slice_data.get("weapon_definition_38_id")
        d40 = slice_data.get("weapon_definition_40_id")
        if profile_index is not None and str(profile_index) not in self.profile_rows:
            unresolved.append({
                "code": "PROFILE_DEFINITION_ROW_NOT_CAPTURED",
                "reason": f"profile_definition_index {profile_index} has no captured row",
            })
        # The D38 window's provider order matches the D40 one below: a captured
        # 0x38 slice answers first, and only a window the captures do not carry
        # may come from the canonical export this run was explicitly given.  The
        # capture bit is untouched; the provider is carried on the need.
        soldier_window_38, soldier_window_38_issue, soldier_window_38_conflict = (
            _d38_source_window(self, d38))
        if soldier_window_38 is None and d38 is not None:
            unresolved.append({
                "code": "WEAPON_DEFINITION_38_SLICE_NOT_CAPTURED",
                "reason": (
                    f"weapon_definition_38_id {d38} has no captured consumer "
                    "slice"
                    + (f"; the canonical source export also refuses it: "
                       f"{soldier_window_38_issue}"
                       if soldier_window_38_issue else "")),
            })
        # Same rule as the crew-definition path: a captured slice that really
        # carries its raw window wins and is never re-decoded, and only a window
        # the captures lack may read the canonical export this run was given.
        # ``d40 is None`` never fabricates a window.
        soldier_slice_40 = (self.slices_40.get(str(d40))
                            if isinstance(d40, int) else None)
        soldier_captured_raw = _captured_d40_raw(soldier_slice_40)
        soldier_canonical_40 = None
        if d40 is not None and soldier_captured_raw is None:
            soldier_canonical_40 = self.canonical_d40_window(d40)
            if soldier_canonical_40 is None:
                issue = self.canonical_d40_window_issue(d40)
                unresolved.append({
                    "code": "WEAPON_DEFINITION_40_SLICE_NOT_CAPTURED",
                    "reason": (
                        f"weapon_definition_40_id {d40} has no captured consumer "
                        "slice"
                        + (f"; the canonical source export also refuses it: {issue}"
                           if issue else
                           "; the supplied canonical source export carries no row "
                           "for it either")),
                    "d40_window_canonical_issue": issue,
                })
        if soldier_captured_raw is not None:
            soldier_window_source = "captured_slice"
            soldier_window_evidence = {"provider": "captured_slice"}
        elif soldier_canonical_40 is not None:
            soldier_window_source = soldier_canonical_40["source"]
            soldier_window_evidence = {
                "provider": soldier_canonical_40["source"],
                "source_ref": soldier_canonical_40["source_ref"],
                "raw_va": soldier_canonical_40.get("raw_va"),
                "raw_size": soldier_canonical_40.get("raw_size"),
                "source_title": soldier_canonical_40.get("source_title"),
                "source_version": soldier_canonical_40.get("source_version"),
            }
        else:
            soldier_window_source = None
            soldier_window_evidence = None
        requests = []
        for request in self.ammo_requests:
            if request.get("source_template_id") != template_id:
                continue
            requests.append({
                "template_id": template_id,
                "weapon_definition_40_id": request.get("source_weapon_definition_40_id"),
                "request_slot": request.get("request_slot"),
                "packet_id": request.get("packet_id"),
                "base_count": request.get("base_count"),
                "host_packet_id_mapping": request.get("host_packet_id_mapping"),
                "source_slice_address": request.get("source_slice_address"),
                "source_ref": (
                    f"equipment_dependencies/source_ammo_packet_requests/"
                    f"template={template_id}/slot={request.get('request_slot')}/"
                    f"packet={request.get('packet_id')}"),
            })
        # The D40 equipment-dependency capture above covers the count_lt_1
        # consumer window.  The D38 row is a separate native window with its own
        # two Ammo pairs and Support id; without this decode the closure named
        # the D38 id but dropped the Ammo/Support it actually requests.  Both
        # windows are kept distinct by ``weapon_definition_38_id`` /
        # ``weapon_definition_40_id``.
        label = f"soldier_template/{template_id}"
        support_requests: List[Dict[str, Any]] = []
        heavy_selectors: List[Dict[str, Any]] = []
        if soldier_window_38 is not None:
            window = _d38_window_needs(
                soldier_window_38["raw_bytes"], d38, label)
            for request in window["ammo_requests"]:
                request["template_id"] = template_id
                request["source_provider"] = soldier_window_38["source"]
                requests.append(request)
            if window["support_request"] is not None:
                window["support_request"]["template_id"] = template_id
                window["support_request"]["source_provider"] = (
                    soldier_window_38["source"])
                support_requests.append(window["support_request"])
            heavy_selectors.extend(window["heavy_weapon_selectors"])
        if soldier_window_38_conflict is not None:
            unresolved.append(dict(soldier_window_38_conflict))
        raw_40 = (soldier_captured_raw
                  if soldier_captured_raw is not None
                  else (soldier_canonical_40["raw_bytes"]
                        if soldier_canonical_40 is not None else None))
        if raw_40 is not None:
            heavy_selectors.append(_d40_selector_need(raw_40, d40, label))
        if raw_40 is not None and soldier_captured_raw is None:
            canonical_window = _d40_window_raw_needs(
                raw_40, d40, f"{label}/canonical_source_fields")
            for request in canonical_window["ammo_requests"]:
                request["template_id"] = template_id
                request["host_packet_id_mapping"] = "UNMAPPED"
                request["source_provider"] = soldier_canonical_40["source"]
                request["source_window_ref"] = soldier_canonical_40["source_ref"]
                requests.append(request)
        # The D40 window's +0x18 class DWORD names the template's smallarm row
        # (direct consumer gate 1..0x1A; 0x1B is the excluded boundary; 0x1C is the
        # weather-conditional class that only the FUN_006BD420 runtime branch
        # resolves — kept pending, never aliased statically).  A resolved row's own
        # +0x54 Ammo list is a real Ammo-row demand of the same template; the
        # generic rule is the same for soldier templates and crew definitions.
        smallarm_refs: List[Dict[str, Any]] = []
        if raw_40 is not None:
            class_id = _u32(raw_40, 0x18)
            smallarm_id: Optional[int] = None
            smallarm_status = "zero_class_no_smallarm"
            if class_id == 0:
                pass
            elif 1 <= class_id <= SMALLARM_CLASS_DIRECT_MAX:
                smallarm_id = class_id
                smallarm_status = "consumer_gate_direct_consumed"
            elif class_id == SMALLARM_CLASS_BOUNDARY_EXCLUDED:
                smallarm_status = "class_boundary_excluded"
                unresolved.append({
                    "code": "SMALLARM_CLASS_BOUNDARY_EXCLUDED",
                    "reason": (
                        f"template {template_id} D40 {d40} class DWORD {class_id} is "
                        "the direct consumer branch's excluded boundary class, so no "
                        "smallarm row or Ammo list reference is established"),
                    "class_id": class_id,
                    "weapon_definition_40_id": d40,
                })
            elif class_id == SMALLARM_CONDITIONAL_CLASS:
                # Verified conditional selector: both branch rows (0x0F, 0x10)
                # are real demands and carry their own +0x54 Ammo lists; the
                # shared generator resolves the class at every source consumer.
                smallarm_status = "conditional_branch_consumed"
                conditional_refs: List[Dict[str, Any]] = []
                for branch_id in SMALLARM_CONDITIONAL_BRANCHES:
                    branch_record = self.smallarm_records.get(str(branch_id))
                    if branch_record is None:
                        unresolved.append({
                            "code": "SMALLARM_CONDITIONAL_BRANCH_RECORD_NOT_CAPTURED",
                            "reason": (
                                f"template {template_id} D40 {d40} class {class_id} "
                                f"resolves to branch smallarm {branch_id}, which the "
                                "captures do not carry; its +0x54 Ammo list is "
                                "unread rather than proven absent"),
                            "conditional_selector_class_id": class_id,
                            "source_smallarm_id": branch_id,
                            "weapon_definition_40_id": d40,
                        })
                        continue
                    branch_slot_refs = _smallarm_ammo_list_needs(
                        branch_id, branch_record,
                        f"{label}/conditional_class/{class_id}")
                    for reference in branch_slot_refs:
                        reference["conditional_selector_class_id"] = class_id
                        reference["conditional_branch_source_smallarm_id"] = branch_id
                    conditional_refs.extend(branch_slot_refs)
                smallarm_refs.extend(conditional_refs)
            else:
                smallarm_status = "class_outside_consumer_gate"
                unresolved.append({
                    "code": "SMALLARM_CLASS_OUTSIDE_CONSUMER_GATE",
                    "reason": (
                        f"template {template_id} D40 {d40} class DWORD {class_id} is "
                        f"outside the verified 1..{SMALLARM_CLASS_DIRECT_MAX} direct "
                        "consumer gate, so no smallarm row or Ammo list "
                        "reference is established"),
                    "class_id": class_id,
                    "weapon_definition_40_id": d40,
                })
            if smallarm_id is not None:
                record = self.smallarm_records.get(str(smallarm_id))
                if record is None:
                    smallarm_status = "smallarm_record_not_captured"
                    unresolved.append({
                        "code": "SMALLARM_RECORD_NOT_CAPTURED",
                        "reason": (
                            f"template {template_id} D40 {d40} class {class_id} names "
                            f"smallarm row {smallarm_id}, which the captures do not "
                            "carry; its +0x54 Ammo list references are unread "
                            "rather than proven absent"),
                        "source_smallarm_id": smallarm_id,
                        "weapon_definition_40_id": d40,
                    })
                else:
                    smallarm_refs = _smallarm_ammo_list_needs(
                        smallarm_id, record, label)
        for request in requests:
            if request.get("host_packet_id_mapping") not in (None, "UNMAPPED"):
                continue
            unresolved.append({
                "code": "AMMO_PACKET_HOST_MAPPING_UNRESOLVED",
                "reason": (
                    f"template {template_id} slot {request['request_slot']} requests source "
                    f"Ammo packet {request['packet_id']} whose host packet is unmapped"),
                "packet_id": request["packet_id"],
                "request_slot": request["request_slot"],
                "weapon_definition_38_id": request.get("weapon_definition_38_id"),
                "weapon_definition_40_id": request.get("weapon_definition_40_id"),
            })
        return {
            "kind": "soldier_template",
            "id": template_id,
            "source_ref": (
                "memory_layout.soldier_template_consumer_slices/referenced_slices/"
                f"{template_id}"),
            "profile_definition_index": profile_index,
            "weapon_definition_38_id": d38,
            "weapon_definition_40_id": d40,
            "d40_window_source": soldier_window_source,
            "d40_window_evidence": soldier_window_evidence,
            "d38_window_source": (
                soldier_window_38["source"]
                if soldier_window_38 is not None else None),
            "d38_window_evidence": (
                {key: soldier_window_38.get(key) for key in (
                    "source", "source_ref", "record_index", "raw_va", "raw_size",
                    "source_title", "source_version")}
                if soldier_window_38 is not None else None),
            "ammo_requests": requests,
            "smallarm_ammo_references": smallarm_refs,
            "support_requests": support_requests,
            "heavy_weapon_selectors": heavy_selectors,
            "appearance_result_ids": [],
            "appearance_context_status": "unresolved",
            "unresolved": unresolved,
        }

    def _team_needs(self, team_id: int) -> Dict[str, Any]:
        node_id = f"unit:{self.title}:6:{team_id}"
        node = self.graph_nodes.get(node_id)
        team = self.teams.get(str(team_id))
        unresolved: List[Dict[str, Any]] = []
        templates: List[Dict[str, Any]] = []
        if team is None:
            unresolved.append({
                "code": "TEAM_RECORD_NOT_CAPTURED",
                "reason": f"team record {team_id} is not in the captured team set",
            })
        else:
            for slot in team.get("soldier_templates") or []:
                template_id = slot.get("soldier_template_id")
                if isinstance(template_id, bool) or not isinstance(template_id, int):
                    continue
                needs = self.soldier_template_needs(template_id)
                needs["team_slot_index"] = slot.get("slot_index")
                needs["second_dword_raw"] = slot.get("second_dword_raw")
                templates.append(needs)
                unresolved.extend(
                    {"scope": f"team {team_id} slot {slot.get('slot_index')}", **entry}
                    for entry in needs.get("unresolved") or [])
        return {
            "kind": "team",
            "type_tag": 6,
            "id": int(team_id),
            "source_ref": node_id,
            "source_graph_status": (node or {}).get("status"),
            "host_conversion_status": _host_status_from_graph(node),
            "soldier_templates": templates,
            "soldier_template_ids": _uint_ids(
                [entry["id"] for entry in templates]),
            "unresolved": unresolved,
        }

    def _squad_needs(self, squad_id: int) -> Dict[str, Any]:
        node_id = f"unit:{self.title}:5:{squad_id}"
        node = self.graph_nodes.get(node_id)
        squad = self.squads.get(str(squad_id))
        unresolved: List[Dict[str, Any]] = []
        teams: List[Dict[str, Any]] = []
        if squad is None:
            unresolved.append({
                "code": "SQUAD_RECORD_NOT_CAPTURED",
                "reason": f"squad record {squad_id} is not in the captured squad set",
            })
        else:
            for slot in squad.get("team_refs") or []:
                team_id = slot.get("team_id")
                if isinstance(team_id, bool) or not isinstance(team_id, int):
                    continue
                needs = self._team_needs(team_id)
                needs["squad_slot_index"] = slot.get("slot_index")
                teams.append(needs)
                unresolved.extend(
                    {"scope": f"squad {squad_id} slot {slot.get('slot_index')}", **entry}
                    for entry in needs.get("unresolved") or [])
        templates: List[Dict[str, Any]] = []
        for team in teams:
            templates.extend(team.get("soldier_templates") or [])
        return {
            "kind": "squad",
            "type_tag": 5,
            "id": int(squad_id),
            "source_ref": node_id,
            "source_graph_status": (node or {}).get("status"),
            "host_conversion_status": _host_status_from_graph(node),
            "teams": teams,
            "team_ids": _uint_ids([entry["id"] for entry in teams]),
            "soldier_templates": templates,
            "soldier_template_ids": _uint_ids(
                [entry["id"] for entry in templates]),
            "unresolved": unresolved,
        }

    def _support_needs(self, type_tag: int, target_id: int) -> Dict[str, Any]:
        key = f"{type_tag}:{target_id}"
        record = self.support_records.get(key)
        node_id = f"unit:{self.title}:{type_tag}:{target_id}"
        node = self.graph_nodes.get(node_id)
        if record is None:
            return {
                "kind": "support",
                "type_tag": int(type_tag),
                "id": int(target_id),
                "source_ref": node_id,
                "source_graph_status": (node or {}).get("status"),
                "host_conversion_status": "not_captured",
                "unresolved": [{
                    "code": "SUPPORT_RECORD_NOT_CAPTURED",
                    # Structured identity: the pair (type_tag, source id) is the
                    # only key that distinguishes tag 7/9/10/11 records sharing an
                    # id. Consumers read this field, never the reason text.
                    "type_tag": int(type_tag),
                    "source_id": int(target_id),
                    "reason": f"the support capture has no record {key}",
                }],
            }
        status = record.get("host_conversion_status")
        unresolved: List[Dict[str, Any]] = []
        if status != "converted" or record.get("runtime_ready") is not True:
            unresolved.append({
                "code": "SUPPORT_HOST_CONVERSION_UNRESOLVED",
                # The typed pair travels with the item so a consumer never has to
                # parse the reason string, and an id shared by tag 9 and tag 10
                # (or 7/11) can never clear the other family's gap.
                "type_tag": int(type_tag),
                "source_id": int(target_id),
                "reason": (
                    f"support record {key} declares host_conversion_status {status!r} and "
                    f"runtime_ready {record.get('runtime_ready')!r}; its source payload is "
                    "recorded here but no host row is claimed"),
            })
        consumer_view = record.get("consumer_view") or record.get("selector_view") or {}
        return {
            "kind": "support",
            "type_tag": int(type_tag),
            "id": int(target_id),
            "source_ref": node_id,
            "source_graph_status": (node or {}).get("status"),
            "host_conversion_status": status,
            "runtime_ready": record.get("runtime_ready"),
            "payload_id": record.get("payload_id"),
            "consumer_view_address": consumer_view.get("address"),
            "consumers": record.get("consumers") or [],
            "source_runtime_weapon_pairs": record.get("source_runtime_weapon_pairs") or [],
            "runtime_weapon_initialization": record.get("runtime_weapon_initialization"),
            "unresolved": unresolved,
        }


def _host_status_from_graph(node: Optional[Dict[str, Any]]) -> Optional[str]:
    if not node:
        return None
    status = node.get("status")
    if status == "RESOLVED":
        return "source_record_present"
    return status.lower() if isinstance(status, str) else None
