#!/usr/bin/env python3
"""Emit source-faithful CMBS weapon-definition rows for the pack's weapons.json.

Scope
-----
This producer converts the two *weapon definition* tables of the CMBS image:

* ``personnel_weapon_definition_38`` - 0x38-byte physical records at
  ``0x00B66CB0 + index*0x38``; a 4-byte record index prefix followed by a
  0x34-byte payload whose +0x00 dword is the primary-table HeavyWeapon selector.
* ``personnel_weapon_definition_40`` - 0x40-byte physical records at
  ``0x00B63B50 + index*0x40``; a 4-byte prefix followed by a 0x3C-byte payload
  carrying three Ammo (id,count) pairs, the smallarm class at +0x18, weight
  fields at +0x20..+0x30 and the supplementary HeavyWeapon selector at +0x34.

Field decoding is delegated to ``source_primary_weapon_requests`` (the module
that owns the D38/D40 field evidence) and selector resolution to its
``parser_cmbs._resolve_heavy_weapon_selector`` wrapper, so this file does not
establish a second convention for the same bytes.

What this file is NOT
---------------------
``PakLoader::LoadWeaponsData`` reads exactly one field per row: a nonzero
``weapon_id``.  It then logs

    "no verified native weapon profiles imported, host templates remain in use"

and installs nothing.  No code path in ``aio/middleware/src`` calls
``ShadowTable::RegisterWeapon``; the old ``InitDefaultCmbsWeapons`` demo set no
longer exists in the sources at all.  ``weapons.json`` is therefore pack
metadata, not a runtime weapon profile.  ``report.json`` states this, names the
missing installer symbols, and lists every field this producer refuses to
invent (name, caliber, ammo id, mount category, 460-byte raw record).

The 460-byte ``RawWeaponRecord_460B`` container is declared in
``shadow_table.h`` as a *legacy demo layout* whose member names "are not a
verified native schema".  This producer never writes one.

Identity domains
----------------
* ``source_definition_index`` - index into the source physical table above. It
  is a CMBS-local row index and is never written as a host id.
* ``weapon_id`` - a converted-definition identity in the shadow band
  (``SHADOW_WEAPON_BASE + dense ordinal``, i.e. >= 1000). Nothing consumes it
  yet: ``RegisterWeapon`` has no caller, so the band is not a live namespace.
  It is dense over (all D38 rows ascending, then all D40 rows ascending), so the
  mapping is stable and reproducible.
* ``resolved_primary_row_index`` - a CMBS primary physical row index produced by
  the title's own selector rule; it is a source domain, not a host ordinal.

Consumer slices
---------------
The recorded consumers never read the 0x34/0x3C payload alone: they read a
window that also covers the next record's 4-byte prefix.  ``--slices-out``
publishes that window for every captured-or-reconstructible index, keyed by
source identity (``d38:<index>`` / ``d40:<index>``), in the layout the existing
equipment capture already uses
(``memory_layout.weapon_definition_38/40_consumer_slices.referenced_slices``),
so an existing consumer reads it unchanged.  ``--equipment-capture`` merges a
capture: its entries stay byte-authoritative, are compared against the
reconstruction and are reported as identical/differing instead of being
rewritten.  ``--merged-capture-out`` writes one full copy of that capture with
only the two weapon-slice blocks replaced, so readers of
``cmx2-aio-infantry-reachable/v4`` take the result without merge code.
``--require-slice`` asks for one identity and records SERVED /
OUT_OF_SOURCE_EXTENT; an unservable request makes the process exit 2.  The last
physical row of a table is never synthesized from a neighbour: its tail lies
past the captured extent, so without a capture entry it is listed in
``unreconstructable_indices`` with the reason.

Usage
-----
    python aio/tools/build_cmbs_weapons.py \
        --out aio/.tmp/Roadmap-20261107/weapons/weapons.json \
        --equipment-capture aio/db/derived/infantry/cmbs_equipment_wave27.json \
        --require-slice d38:27 --require-slice d40:82
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
import struct
import sys
from pathlib import Path
from typing import Any

TOOLS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOLS_DIR.parents[1]
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import parser_cmbs  # noqa: E402
import source_primary_weapon_requests as spw  # noqa: E402

SCHEMA = "aio.cmbs.weapons-rows.v1"
REPORT_SCHEMA = "aio.cmbs.weapons-report.v1"
PRODUCER = "build_cmbs_weapons.py"
SOURCE_TITLE = "CMBS"

DEFAULT_SOURCE_EXE = Path("cmbs_unpacked.exe")
DEFAULT_OUT = REPO_ROOT / "aio/.tmp/Roadmap-20261107/weapons/weapons.json"
DEFAULT_SOURCE_FIELDS = (
    REPO_ROOT / "aio/.tmp/AioSharedFamilies-20261106/run/source/source_fields/cmbs_source_fields.json"
)
DEFAULT_MIDDLEWARE_SRC = REPO_ROOT / "aio/middleware/src"

# Source table geometry (physical prefix-indexed record, payload after the prefix).
D38_PHYSICAL_BASE = spw.D38_PHYSICAL_BASE_VA     # 0x00B66CB0
D38_CONSUMER_BASE = spw.D38_CONSUMER_BASE_VA     # 0x00B66CB4
D38_STRIDE = spw.D38_STRIDE                      # 0x38
D38_PAYLOAD_BYTES = spw.D38_PAYLOAD_BYTES        # 0x34
D40_PHYSICAL_BASE = spw.D40_PHYSICAL_BASE_VA     # 0x00B63B50
D40_CONSUMER_BASE = spw.D40_CONSUMER_BASE_VA     # 0x00B63B54
D40_STRIDE = spw.D40_STRIDE                      # 0x40
D40_PAYLOAD_BYTES = spw.D40_PAYLOAD_BYTES        # 0x3C
EXTENT_SCAN_CAP = 1024

# ShadowWeapon.weapon_id must be >= SHADOW_WEAPON_BASE (shadow_table.h:473).
SHADOW_WEAPON_BASE = 1000

# D40 +0x18 smallarm class domain. The converter's consumer gate is 1..26 plus
# the conditional 0x1C weather alias (row_layouts.personnel_smallarm).
SMALLARM_CLASS_GATE_MIN = 1
SMALLARM_CLASS_GATE_MAX = 26
SMALLARM_CLASS_WEATHER_ALIAS = 0x1C

LOCKED_FIELDS = (
    "name",
    "caliber_name",
    "default_ammo_id",
    "mount_category",
    "raw_record_460B",
    "pack_category",
)

# Payload spans that no captured consumer decodes, so their bytes are carried
# verbatim and labelled UNKNOWN instead of being typed.
# D38 payload (+0x00..+0x34 from 0x00B66CB4): selector 0..4, gate i16 4..6,
# grenade pairs 8..16 / 16..24, ammo pairs 24..32 / 32..40, equipment 40..48,
# support 48..52. The gaps below are the 2-byte pads after each i16 count.
D38_UNDECODED_SPANS = ((6, 2), (14, 2), (22, 2))
# D40 payload (+0x00..+0x3C from 0x00B63B54): three ammo pairs 0..24, smallarm
# class 24..28, weight region 32..48, selector 52..56, units 56..60. The gaps
# are 28..32 (the +0x1C byte-predicate view) and 48..52.
D40_UNDECODED_SPANS = ((28, 4), (48, 4))
# The weight region is described by the owning layout note only as
# "+0x20..+0x30 weight fields"; it is carried as raw bytes plus an f32 reading
# and is never presented as a translated value.
D40_WEIGHT_REGION = (32, 16)


def _load_json(path: Path) -> Any:
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def _u32(payload: bytes, offset: int) -> int:
    return struct.unpack_from("<I", payload, offset)[0]


# ---------------------------------------------------------------------------
# Source reads
# ---------------------------------------------------------------------------

def read_extent(pe: parser_cmbs.MiniPE, physical_base: int, consumer_base: int,
                stride: int, payload_bytes: int, domain: str) -> dict[str, Any]:
    """Read the contiguous prefix-indexed extent and every payload in it."""
    rows: list[dict[str, Any]] = []
    stop_reason = "cap_reached"
    for index in range(EXTENT_SCAN_CAP):
        read = spw._read_indexed_payload(
            pe, physical_base, consumer_base, stride, payload_bytes, index, domain)
        if read["status"] != "ok":
            stop_reason = read["status"]
            next_read = read
            break
        rows.append({
            "index": index,
            "va": read["va"],
            "consumer_va": read["consumer_va"],
            "row_hex": read["raw"].hex(),
            "payload": read["payload"],
        })
    else:
        next_read = None
    extent_end_va = physical_base + len(rows) * stride
    next_prefix = None
    next_tail_hex = None
    if next_read is not None and next_read.get("raw"):
        next_prefix = struct.unpack_from("<I", next_read["raw"], 0)[0]
        if len(next_read["raw"]) >= SLICE_TAIL_BYTES:
            next_tail_hex = next_read["raw"][:SLICE_TAIL_BYTES].hex()
    return {
        "domain": domain,
        "physical_base_va": f"0x{physical_base:08X}",
        "consumer_base_va": f"0x{consumer_base:08X}",
        "stride_bytes": stride,
        "payload_bytes": payload_bytes,
        "row_count": len(rows),
        "index_range": [0, len(rows) - 1] if rows else [],
        "rows": rows,
        "extent_end_va": f"0x{extent_end_va:08X}",
        "extent_stop_reason": stop_reason,
        "next_row_index_prefix": next_prefix,
        "next_row_tail_hex": next_tail_hex,
    }


def referenced_indices(source_fields_path: Path | None,
                       entity_type: str) -> set[int] | None:
    """The captured reachable-index set, used only to annotate rows."""
    if source_fields_path is None or not Path(source_fields_path).is_file():
        return None
    document = _load_json(source_fields_path)
    return {
        int(record["source_index"]) for record in document.get("records") or []
        if record.get("entity_type") == entity_type
        and record.get("source_index") is not None
    }


# ---------------------------------------------------------------------------
# Consumer slice publication
# ---------------------------------------------------------------------------
#
# The recorded consumers read one window per index: the row payload (0x34 for
# D38, 0x3C for D40, starting at the consumer base) plus the 4-byte physical
# prefix of the next record.  Only the payload belongs to row i; the tail is a
# neighbour's prefix, so a slice is never presented as a self-contained record.
SLICE_SCHEMA = "aio.cmbs.weapon-consumer-slices.v1"
SLICE_TAIL_BYTES = 4
SLICE_SMALLARM_CLASS_OFFSET = 0x18
SLICE_CONSTRUCTION_NEXT_PREFIX = "PAYLOAD_PLUS_NEXT_RECORD_PREFIX"
SLICE_CONSTRUCTION_OVER_EXTENT = "OVER_EXTENT_TAIL_NOT_CAPTURED"
SLICE_CONSTRUCTION_CAPTURE = "CARRIED_FROM_EQUIPMENT_CAPTURE"

# (memory_layout block name, index domain, slice semantics).  The two strings
# are the ones the existing equipment capture publishes for the same blocks, so
# a consumer that already reads that document keeps one meaning.
SLICE_DOMAIN_LAYOUT = {
    "d38": ("weapon_definition_38_consumer_slices",
            "weapon_definition_38_id",
            "raw consumer-address slice only; row-start/completeness and semantic "
            "domain name are unverified"),
    "d40": ("weapon_definition_40_consumer_slices",
            "weapon_definition_40_id",
            "raw consumer-address slice; only native ammo packet ID/count pairs at "
            "offsets 0/4, 8/12, 16/20 are decoded; remaining bytes opaque"),
}

# The count-first SoldierAmmo consumer that reads every D40 window.  Copied from
# the existing capture as one domain-level description, never per row.
D40_SLICE_CONSUMER = {
    "program": "/cmbs_unpacked.exe",
    "function": "FUN_006aa820",
    "pair_offsets": "(0,4), (8,12), (16,20); at most three, stop when signed count < 1",
    "callee": "FUN_006bc010 -> Packet_SoldierAmmo path",
    "runtime_scaling": ("count * faction_scale + DAT_00BAEA18, then integer conversion; "
                        "faction context required"),
}


def _slice_words(raw: bytes) -> list[int]:
    return list(struct.unpack_from(f"<{len(raw) // 4}I", raw, 0))


def _d40_ammo_requests(raw: bytes) -> list[dict[str, Any]]:
    """Decode the count-first pairs with the capture's single shared rule."""
    from export_infantry_reachable import native_ammo_packet_requests  # noqa: PLC0415
    return native_ammo_packet_requests(list(raw))


def slice_window(extent: dict[str, Any], index: int) -> dict[str, Any]:
    """Build the consumer window of one physical row.

    ``raw_bytes`` stays ``None`` for the last physical row: its 4-byte consumer
    tail lies past the captured table extent and no captured record supplies it,
    so the rule cannot synthesize the window and nothing is invented.
    """
    rows = extent["rows"]
    stride = int(extent["stride_bytes"])
    record = rows[index]
    payload = record["payload"]
    tail = None
    tail_owner = None
    if index + 1 < len(rows):
        tail = bytes.fromhex(rows[index + 1]["row_hex"])[:SLICE_TAIL_BYTES]
        tail_owner = "next_record_prefix"
    elif extent.get("next_row_tail_hex"):
        tail = bytes.fromhex(extent["next_row_tail_hex"])[:SLICE_TAIL_BYTES]
        tail_owner = "extent_end_pe_tail"
    raw = payload + tail if tail is not None else None
    entry: dict[str, Any] = {
        "source_index": index,
        "source_record_address": f"0x{record['va']:08X}",
        "source_slice_address": f"0x{record['consumer_va']:08X}",
        "window_bytes": stride,
        "raw_bytes": list(raw) if raw is not None else None,
        "raw_words": _slice_words(raw) if raw is not None else None,
        "slice_provenance": {
            "construction": (SLICE_CONSTRUCTION_NEXT_PREFIX if raw is not None
                             else SLICE_CONSTRUCTION_OVER_EXTENT),
            "payload_bytes": len(payload),
            "tail_bytes": SLICE_TAIL_BYTES,
            "tail_owner": tail_owner,
            "tail_missing_reason": (
                None if raw is not None else
                "last physical row of the captured extent; the consumer tail lies "
                "past the table and no captured record supplies those 4 bytes"),
            "source_row_sha1": hashlib.sha1(
                bytes.fromhex(record["row_hex"])).hexdigest(),
            "slice_sha1": (hashlib.sha1(raw).hexdigest() if raw is not None else None),
        },
    }
    if extent["domain"].endswith("definition_40") and raw is not None:
        entry["native_ammo_packet_requests"] = _d40_ammo_requests(raw)
        entry["native_consumer"] = {
            **D40_SLICE_CONSUMER,
            "slice_base_expression": (
                f"0x{D40_CONSUMER_BASE:08X} + {index} * 0x{D40_STRIDE:X}"),
        }
        # The equipment capture records the soldier templates whose +0x10 names
        # this index.  A window built from the physical extent carries no such
        # ownership evidence, so the list stays empty and says why instead of
        # borrowing another row's owners.
        entry["source_template_ids"] = []
        entry["source_template_ids_basis"] = (
            "no soldier-template ownership is captured for this window; the "
            "equipment capture is the only document that records +0x10 owners")
    return entry


def load_capture_slices(capture_path: Path) -> tuple[dict[str, Any], dict[str, dict[str, Any]],
                                                     dict[str, dict[str, Any]]]:
    """Read the referenced_slices of an existing equipment capture, if any."""
    document = _load_json(capture_path)
    layout = document.get("memory_layout") or {}
    slices: dict[str, dict[str, Any]] = {}
    blocks: dict[str, dict[str, Any]] = {}
    for domain, (label, _index_domain, _semantics) in SLICE_DOMAIN_LAYOUT.items():
        block = layout.get(label)
        if block is None:
            continue
        referenced = block.get("referenced_slices")
        if not isinstance(referenced, dict):
            raise SystemExit(
                f"capture {capture_path} block {label} has no referenced_slices object")
        slices[domain] = referenced
        blocks[domain] = block
    return document, slices, blocks


def request_identity(value: str) -> tuple[str, int]:
    """Parse one ``d38:27`` / ``d40:82`` source-identity request."""
    domain, separator, raw_index = value.partition(":")
    domain = domain.strip().lower()
    if not separator or domain not in SLICE_DOMAIN_LAYOUT:
        raise SystemExit(
            f"slice request {value!r} must be <d38|d40>:<source index>")
    try:
        index = int(raw_index.strip(), 0)
    except ValueError:
        raise SystemExit(f"slice request {value!r} has no integer source index")
    if index < 0:
        raise SystemExit(f"slice request {value!r} has a negative source index")
    return domain, index


def publish_consumer_slices(extents: dict[str, dict[str, Any]],
                            capture_path: Path | None,
                            capture_slices: dict[str, dict[str, Any]],
                            capture_blocks: dict[str, dict[str, Any]],
                            requests: list[tuple[str, int]],
                            source_sha256: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Publish every captured-or-reconstructible window, keyed by source index."""
    memory_layout: dict[str, Any] = {}
    domain_summary: dict[str, Any] = {}
    served: dict[tuple[str, int], dict[str, Any]] = {}

    for domain, extent in extents.items():
        label, index_domain, semantics = SLICE_DOMAIN_LAYOUT[domain]
        stride = int(extent["stride_bytes"])
        windows = {index: slice_window(extent, index)
                   for index in range(extent["row_count"])}
        carried = capture_slices.get(domain) or {}
        published: dict[str, Any] = {}
        carried_keys: list[int] = []
        published_keys: list[int] = []
        identical: list[int] = []
        different: list[int] = []
        not_comparable: list[int] = []

        for key, captured in sorted(carried.items(), key=lambda item: int(item[0])):
            index = int(key)
            raw = captured.get("raw_bytes")
            if (not isinstance(raw, list) or any(type(value) is not int for value in raw)
                    or len(raw) != stride):
                raise SystemExit(
                    f"capture {capture_path} slice {domain}:{index} is not a "
                    f"{stride}-byte integer list")
            window = windows.get(index)
            reconstructed = None if window is None else window["raw_bytes"]
            if reconstructed is None:
                status = "NO_RECONSTRUCTED_WINDOW"
                not_comparable.append(index)
            elif list(reconstructed) == list(raw):
                status = "BYTE_IDENTICAL_TO_RECONSTRUCTED_WINDOW"
                identical.append(index)
            else:
                status = "DIFFERS_FROM_RECONSTRUCTED_WINDOW"
                different.append(index)
            entry = dict(captured)
            entry["slice_provenance"] = {
                "construction": SLICE_CONSTRUCTION_CAPTURE,
                "captured_slice_sha1": hashlib.sha1(bytes(raw)).hexdigest(),
                "reconstruction_status": status,
                "note": ("capture bytes stay authoritative; a differing window is "
                         "reported, never overwritten"),
            }
            if window is not None:
                entry.setdefault("source_slice_address", window["source_slice_address"])
                entry.setdefault("window_bytes", window["window_bytes"])
            published[key] = entry
            carried_keys.append(index)
            served[(domain, index)] = entry

        unreconstructable: list[dict[str, Any]] = []
        for index, window in sorted(windows.items()):
            key = str(index)
            if key in published:
                continue
            if window["raw_bytes"] is None:
                unreconstructable.append({
                    "source_index": index,
                    "source_slice_address": window["source_slice_address"],
                    "status": SLICE_CONSTRUCTION_OVER_EXTENT,
                    "reason": window["slice_provenance"]["tail_missing_reason"],
                })
                continue
            published[key] = window
            published_keys.append(index)
            served[(domain, index)] = window

        block_meta = capture_blocks.get(domain) or {}
        memory_layout[label] = {
            "consumer_slice_base": (block_meta.get("consumer_slice_base")
                                    or f"0x{int(extent['consumer_base_va'], 16):x}"),
            "index_stride": stride,
            "slice_semantics": block_meta.get("slice_semantics") or semantics,
            "index_domain": block_meta.get("index_domain") or index_domain,
            "physical_base": extent["physical_base_va"],
            "declared_rows": extent["row_count"],
            "referenced_slices": published,
            "unreconstructable_indices": unreconstructable,
            "slice_sources": {
                "carried_from_capture": carried_keys,
                "published_from_extent": published_keys,
                "capture_vs_reconstruction": {
                    "byte_identical": identical,
                    "differing": different,
                    "not_comparable": not_comparable,
                },
            },
        }
        domain_summary[domain] = {
            "declared_rows": extent["row_count"],
            "capture_entries": len(carried),
            "published_entries": len(published),
            "published_from_extent": len(published_keys),
            "carried_from_capture": len(carried_keys),
            "unreconstructable": [item["source_index"] for item in unreconstructable],
            "byte_mismatches": different,
        }

    request_records: list[dict[str, Any]] = []
    unreconstructable_by_domain = {
        domain: set(info.get("unreconstructable", []))
        for domain, info in domain_summary.items()}
    for domain, index in requests:
        extent = extents[domain]
        entry = served.get((domain, index))
        record: dict[str, Any] = {
            "source_identity": f"{domain}:{index}",
            "domain": domain,
            "source_index": index,
        }
        if entry is None:
            if index >= extent["row_count"]:
                record["status"] = "OUT_OF_SOURCE_EXTENT"
            elif index in unreconstructable_by_domain.get(domain, set()):
                record["status"] = "UNRECONSTRUCTABLE_OVER_EXTENT"
            else:
                record["status"] = "NOT_SERVED"
            record["source_row_count"] = extent["row_count"]
        else:
            provenance = entry.get("slice_provenance") or {}
            record["status"] = "SERVED"
            record["construction"] = provenance.get("construction")
            record["source_slice_address"] = entry.get("source_slice_address")
            record["slice_sha1"] = provenance.get("slice_sha1") or provenance.get(
                "captured_slice_sha1")
            if domain == "d40" and entry.get("raw_bytes") is not None:
                window = bytes(entry["raw_bytes"])
                class_id = _u32(window, SLICE_SMALLARM_CLASS_OFFSET)
                record["smallarm_class"] = class_id
                record["class_target_required"] = (
                    SMALLARM_CLASS_GATE_MIN <= class_id <= SMALLARM_CLASS_GATE_MAX)
                record["native_ammo_packet_requests"] = len(
                    entry.get("native_ammo_packet_requests") or [])
        request_records.append(record)

    document = {
        "schema": SLICE_SCHEMA,
        "source_title": SOURCE_TITLE,
        "producer": PRODUCER,
        "source_exe_sha256": source_sha256,
        "capture_merge": (None if capture_path is None else {
            "path": str(capture_path),
            "role": ("existing equipment capture; its referenced_slices stay "
                     "authoritative and are byte-checked against the "
                     "physical-extent reconstruction"),
        }),
        "window_rule": {
            "definition": ("window = payload_bytes of row i (consumer base + i*stride) "
                           "followed by the 4-byte physical prefix of row i+1"),
            "tail_is_not_a_field": True,
            "last_row": ("the tail lies past the captured extent; the window stays "
                         "unpublished with an explicit reason instead of a guessed "
                         "4-byte value"),
        },
        "merge_rule": (
            "overlay document: replace memory_layout.weapon_definition_38_consumer_slices "
            "and memory_layout.weapon_definition_40_consumer_slices in the equipment "
            "capture; no other memory_layout key is produced here, so the rest of the "
            "capture stays the caller's"),
        "memory_layout": memory_layout,
        "requests": request_records,
        "summary": {
            "domains": domain_summary,
            "requested": len(request_records),
            "served": sum(1 for item in request_records if item["status"] == "SERVED"),
            "unserved": [item["source_identity"] for item in request_records
                         if item["status"] != "SERVED"],
        },
    }
    return document, request_records


# ---------------------------------------------------------------------------
# Row classification
# ---------------------------------------------------------------------------

def _all_zero(payload: bytes) -> bool:
    return not any(payload)


def classify_d38(fields: dict[str, Any], payload: bytes) -> tuple[int | None, str]:
    if _all_zero(payload):
        return None, (
            "all-zero payload: this is the table's null record (index 0); no "
            "weapon class is claimed")
    return 0, (
        "ShadowWeapon.weapon_type 0 (heavy/launcher): D38 +0x00 is the "
        "primary-table HeavyWeapon selector resolved through FUN_005BCB40 to a "
        "CMBS primary physical row, which is the HeavyWeapon family, not a "
        "smallarm class reference")


def classify_d40(fields: dict[str, Any], payload: bytes) -> tuple[int | None, str]:
    smallarm = int(fields["smallarm_class"])
    selector = int(fields["supplementary_selector"])
    if _all_zero(payload):
        return None, (
            "all-zero payload: null record; no weapon class is claimed")
    if SMALLARM_CLASS_GATE_MIN <= smallarm <= SMALLARM_CLASS_GATE_MAX:
        return 1, (
            f"D40 +0x18 smallarm class {smallarm} is inside the proven consumer "
            f"gate {SMALLARM_CLASS_GATE_MIN}..{SMALLARM_CLASS_GATE_MAX}: the row "
            "names a smallarm class, i.e. ShadowWeapon.weapon_type 1")
    if smallarm == SMALLARM_CLASS_WEATHER_ALIAS:
        return 1, (
            f"D40 +0x18 smallarm class {smallarm} is the conditional 0x1C weather "
            "alias of the same smallarm class path: weapon_type 1")
    if selector != 0:
        return 0, (
            f"D40 +0x18 smallarm class {smallarm} is outside the proven gate and "
            f"the supplementary selector +0x34 is {selector}: the row names a "
            "supplementary HeavyWeapon row, i.e. weapon_type 0")
    return None, (
        "D40 +0x18 smallarm class is outside the proven gate and the "
        "supplementary selector +0x34 is zero: the row carries Ammo pairs and "
        "weight fields only, so no weapon class is claimed")


def opaque_spans(payload: bytes, domain: str) -> dict[str, Any]:
    """The payload byte ranges this producer carries without any semantics."""
    spans = D38_UNDECODED_SPANS if domain == "d38" else D40_UNDECODED_SPANS
    out: list[dict[str, Any]] = []
    for offset, width in spans:
        chunk = payload[offset:offset + width]
        out.append({
            "offset": offset,
            "width": width,
            "hex": chunk.hex(),
            "status": "UNKNOWN",
            "note": "no captured consumer decodes this span; bytes are carried verbatim",
        })
    extras: dict[str, Any] = {}
    if domain == "d40":
        offset, width = D40_WEIGHT_REGION
        chunk = payload[offset:offset + width]
        extras["weight_region"] = {
            "offset": offset,
            "width": width,
            "hex": chunk.hex(),
            "float32_reading": [
                struct.unpack_from("<f", chunk, i)[0] for i in range(0, width, 4)],
            "status": "raw_region_layout_note_only",
            "note": (
                "the owning layout note calls +0x20..+0x30 'weight fields' without "
                "naming each field or its consumer; carried as raw bytes plus an "
                "f32 reading, never as a translated value"),
        }
    return {"undecoded_spans": out, "raw_regions": extras}


def _compact_selector(resolution: dict[str, Any]) -> dict[str, Any]:
    """Keep the resolved source identity, drop the long prose evidence."""
    edges = resolution.get("edges") or []
    return {
        "source_field": resolution.get("source_field"),
        "field_offset": resolution.get("field_offset"),
        "field_width": resolution.get("field_width"),
        "selector": resolution.get("selector"),
        "resolver": resolution.get("resolver"),
        "remap": resolution.get("remap"),
        "row_domain": resolution.get("row_domain"),
        "edges": [
            {
                "source_selector": edge.get("source_selector"),
                "resolved_primary_row_index": edge.get("resolved_primary_row_index"),
                "resolution": edge.get("resolution"),
                "target_row_va": edge.get("target_row_va"),
                "identity_domain": edge.get("identity_domain"),
            }
            for edge in edges
        ],
        "note": (
            "the resolved index is a CMBS primary physical row index (a source "
            "domain); this producer never assigns a host or private ordinal"),
    }


def blocked_fields(weapon_type: int | None, fields: dict[str, Any],
                   domain: str) -> dict[str, Any]:
    """Every loader-facing field this producer refuses to invent, with why."""
    out = {
        "name": (
            "no name field in the definition row: D38/D40 carry no text and are "
            "resolved to a Name ordinal only through the row they select"),
        "caliber_name": (
            "no caliber field in the definition row; the caliber lives on the "
            "selected primary/smallarm row, which is a different identity domain"),
        "default_ammo_id": (
            "the definition row carries title-local Ammo packet ids only; a host "
            "Ammo id requires the unified aio.ammo-crosswalk.v1 and none is "
            "applied here"),
        "mount_category": (
            "ShadowWeapon.mount_category (1=main gun, 2=coax, 3=rws) is a vehicle "
            "mount classification that no definition-38/40 field states"),
        "raw_record_460B": (
            "RawWeaponRecord_460B is declared a legacy demo layout in "
            "shadow_table.h; the source rows are 0x34/0x3C payloads, so no "
            "460-byte projection is established and none is fabricated"),
        "pack_category": (
            "LoadWeaponsData's infantry_weapons/squad_weapons/vehicle_weapons "
            "groups are a pack grouping, not a source domain; this producer emits "
            "a top-level array so no category is claimed"),
    }
    if weapon_type is None:
        out["weapon_type"] = (
            "no weapon class is derivable from this row's decoded fields "
            f"({domain})")
    return out


# ---------------------------------------------------------------------------
# Middleware installer scan (evidence for the report)
# ---------------------------------------------------------------------------

SYMBOLS = (
    "LoadWeaponsData",
    "InitDefaultCmbsWeapons",
    "RegisterWeapon",
    "RegisterSquadWeapon",
    "RegisterAmmo",
    "RegisterUnitWeapons",
    "RegisterSlotWeapons",
)

_DEFINITION_PATTERNS = {
    "RegisterWeapon": re.compile(r"bool\s+ShadowTable::RegisterWeapon\s*\("),
    "LoadWeaponsData": re.compile(r"bool\s+PakLoader::LoadWeaponsData\s*\("),
}


def scan_middleware(src_dir: Path) -> dict[str, Any]:
    """Count each weapon-installer symbol across the middleware sources.

    A declaration and the member definition are separated from call sites so the
    report can say "no caller" instead of "the symbol appears twice".
    """
    files = sorted(p for p in src_dir.glob("*.cpp")) + sorted(p for p in src_dir.glob("*.h"))
    counts: dict[str, dict[str, Any]] = {}
    for symbol in SYMBOLS:
        per_file: dict[str, int] = {}
        call_sites: list[str] = []
        definition_sites: list[str] = []
        for path in files:
            text = path.read_text(encoding="utf-8", errors="replace")
            total = text.count(symbol)
            if not total:
                continue
            per_file[path.name] = total
            pattern = _DEFINITION_PATTERNS.get(symbol)
            for match in re.finditer(re.escape(symbol), text):
                line = text.count("\n", 0, match.start()) + 1
                window = text[max(0, match.start() - 120):match.start() + len(symbol) + 8]
                is_definition = bool(pattern.search(window)) if pattern else False
                is_declaration = path.suffix == ".h"
                if is_definition:
                    definition_sites.append(f"{path.name}:{line}")
                elif not is_declaration:
                    call_sites.append(f"{path.name}:{line}")
        counts[symbol] = {
            "files": per_file,
            "occurrences": sum(per_file.values()),
            "definition_sites": definition_sites,
            "call_sites": call_sites,
        }
    return {
        "scanned_dir": str(src_dir),
        "file_count": len(files),
        "symbols": counts,
    }


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------

def build(source_exe: Path, source_fields: Path | None
          ) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, dict[str, Any]]]:
    pe = parser_cmbs.MiniPE(str(source_exe))
    source_sha256 = hashlib.sha256(Path(source_exe).read_bytes()).hexdigest()

    d38 = read_extent(pe, D38_PHYSICAL_BASE, D38_CONSUMER_BASE, D38_STRIDE,
                      D38_PAYLOAD_BYTES, "personnel_weapon_definition_38")
    d40 = read_extent(pe, D40_PHYSICAL_BASE, D40_CONSUMER_BASE, D40_STRIDE,
                      D40_PAYLOAD_BYTES, "personnel_weapon_definition_40")
    ref38 = referenced_indices(source_fields, "personnel_weapon_definition_38")
    ref40 = referenced_indices(source_fields, "personnel_weapon_definition_40")

    rows: list[dict[str, Any]] = []
    ordinal = 0
    for table, fields_fn, domain, entity, refs in (
            (d38, spw._d38_row_fields, "d38", "personnel_weapon_definition_38", ref38),
            (d40, spw._d40_row_fields, "d40", "personnel_weapon_definition_40", ref40)):
        for record in table["rows"]:
            payload = record["payload"]
            fields = fields_fn(payload)
            if domain == "d38":
                weapon_type, basis = classify_d38(fields, payload)
                selector = _u32(payload, spw.D38_SELECTOR_OFFSET)
                gate_word = struct.unpack_from("<h", payload, spw.D38_GATE_WORD_OFFSET)[0]
                resolution = _compact_selector(
                    spw._resolve_selector(pe, selector, gate_word,
                                          spw.D38_SELECTOR_OFFSET))
            else:
                weapon_type, basis = classify_d40(fields, payload)
                selector = _u32(payload, spw.D40_SELECTOR_OFFSET)
                gate_word = None
                resolution = _compact_selector(
                    spw._resolve_selector(pe, selector, 0,
                                          spw.D40_SELECTOR_OFFSET))
            row = {
                "weapon_id": SHADOW_WEAPON_BASE + ordinal,
                "source_title": SOURCE_TITLE,
                "source_definition_domain": f"cmbs.{entity}",
                "source_definition_index": record["index"],
                "source_domain_tag": domain,
                "source_row_va": f"0x{record['va']:08X}",
                "source_consumer_va": f"0x{record['consumer_va']:08X}",
                "source_row_hex": record["row_hex"],
                "source_payload_hex": payload.hex(),
                "referenced_by_soldier_template": (
                    None if refs is None else record["index"] in refs),
                "null_record": _all_zero(payload),
                "weapon_type": weapon_type,
                "weapon_type_basis": basis,
                "decoded_fields": fields,
                "opaque_bytes": opaque_spans(payload, domain),
                "selector_resolution": resolution,
                "blocked_fields": blocked_fields(weapon_type, fields, domain),
                "runtime_ready": False,
                "runtime_status": (
                    "pack_metadata_only: PakLoader::LoadWeaponsData reads only "
                    "weapon_id and installs no native weapon profile"),
            }
            rows.append(row)
            ordinal += 1

    stats = {
        "source_exe": str(source_exe),
        "source_exe_sha256": source_sha256,
        "tables": {
            "personnel_weapon_definition_38": {
                k: v for k, v in d38.items() if k != "rows"},
            "personnel_weapon_definition_40": {
                k: v for k, v in d40.items() if k != "rows"},
        },
        "referenced_index_sets": {
            "source_fields_document": str(source_fields) if source_fields else None,
            "personnel_weapon_definition_38": sorted(ref38) if ref38 is not None else None,
            "personnel_weapon_definition_40": sorted(ref40) if ref40 is not None else None,
            "d38_rows_not_referenced": (
                sorted(set(range(d38["row_count"])) - ref38) if ref38 is not None else None),
            "d40_rows_not_referenced": (
                sorted(set(range(d40["row_count"])) - ref40) if ref40 is not None else None),
        },
    }
    return rows, stats, {"d38": d38, "d40": d40}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source-exe", type=Path, default=DEFAULT_SOURCE_EXE)
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--report-out", type=Path, default=None)
    parser.add_argument("--source-fields", type=Path, default=DEFAULT_SOURCE_FIELDS,
                        help="captured cmbs_source_fields.json, used only to annotate "
                             "which rows a soldier template reaches")
    parser.add_argument("--middleware-src", type=Path, default=DEFAULT_MIDDLEWARE_SRC)
    parser.add_argument("--slices-out", type=Path, default=None,
                        help="consumer-slice publication target (default: "
                             "weapon_consumer_slices.json beside --out)")
    parser.add_argument("--equipment-capture", type=Path, default=None,
                        help="existing equipment capture; its referenced_slices are "
                             "carried, byte-checked and completed, never rewritten")
    parser.add_argument("--merged-capture-out", type=Path, default=None,
                        help="write a copy of --equipment-capture with the two "
                             "weapon-slice blocks replaced; every existing capture "
                             "key is preserved, so readers take it unchanged")
    parser.add_argument("--require-slice", action="append", default=[],
                        metavar="D38:ID|D40:ID",
                        help="request one consumer slice by source identity; repeatable")
    args = parser.parse_args(argv)

    out_path: Path = args.out
    report_path: Path = args.report_out or out_path.with_name("report.json")
    slices_path: Path = args.slices_out or out_path.with_name(
        "weapon_consumer_slices.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    if not args.source_exe.is_file():
        parser.error(f"source exe not found: {args.source_exe}")

    requests = [request_identity(value) for value in args.require_slice]
    capture_document: dict[str, Any] | None = None
    capture_slices: dict[str, dict[str, Any]] = {}
    capture_blocks: dict[str, dict[str, Any]] = {}
    if args.equipment_capture is not None:
        if not args.equipment_capture.is_file():
            parser.error(f"equipment capture not found: {args.equipment_capture}")
        capture_document, capture_slices, capture_blocks = load_capture_slices(
            args.equipment_capture)
    if args.merged_capture_out is not None and args.equipment_capture is None:
        parser.error("--merged-capture-out requires --equipment-capture")

    rows, stats, extents = build(args.source_exe, args.source_fields)

    # Self-check against the exact predicate LoadWeaponsData applies: the row is
    # an object and weapon_id is an unsigned integer != 0.
    bad = [row["weapon_id"] for row in rows
           if not isinstance(row.get("weapon_id"), int)
           or isinstance(row.get("weapon_id"), bool)
           or row["weapon_id"] <= 0]
    if bad:
        raise SystemExit(f"emitted rows with an invalid weapon_id: {bad[:8]}")

    out_path.write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")

    slices_document, slice_requests = publish_consumer_slices(
        extents, args.equipment_capture, capture_slices, capture_blocks, requests,
        stats["source_exe_sha256"])
    slices_path.parent.mkdir(parents=True, exist_ok=True)
    slices_path.write_text(json.dumps(slices_document, indent=1) + "\n",
                           encoding="utf-8")
    unserved_slices = slices_document["summary"]["unserved"]

    merged_blocks: list[str] = []
    if args.merged_capture_out is not None:
        assert capture_document is not None
        layout = capture_document.setdefault("memory_layout", {})
        for domain, (label, _index_domain, _semantics) in SLICE_DOMAIN_LAYOUT.items():
            if label not in slices_document["memory_layout"]:
                continue
            layout[label] = slices_document["memory_layout"][label]
            merged_blocks.append(label)
        args.merged_capture_out.parent.mkdir(parents=True, exist_ok=True)
        args.merged_capture_out.write_text(
            json.dumps(capture_document, indent=1) + "\n", encoding="utf-8")

    scan = scan_middleware(args.middleware_src)
    symbols = scan["symbols"]

    by_domain = collections.Counter(row["source_domain_tag"] for row in rows)
    by_type = collections.Counter(
        ("null_record" if row["null_record"]
         else "unclassified" if row["weapon_type"] is None
         else f"weapon_type_{row['weapon_type']}")
        for row in rows)
    null_rows = sum(1 for row in rows if row["null_record"])
    blocked_census = collections.Counter()
    for row in rows:
        for field in row["blocked_fields"]:
            blocked_census[field] += 1

    d38_rows = [row for row in rows if row["source_domain_tag"] == "d38"]
    d40_rows = [row for row in rows if row["source_domain_tag"] == "d40"]
    d38_gate_pos = sum(
        1 for row in d38_rows
        if row["decoded_fields"]["gate_word_i16"] > 0)
    d38_selector_nonzero = sum(1 for row in d38_rows if row["decoded_fields"]["selector"] != 0)
    d40_selector_nonzero = sum(
        1 for row in d40_rows if row["decoded_fields"]["supplementary_selector"] != 0)
    d40_smallarm_in_gate = sum(
        1 for row in d40_rows
        if SMALLARM_CLASS_GATE_MIN <= row["decoded_fields"]["smallarm_class"]
        <= SMALLARM_CLASS_GATE_MAX)
    d40_smallarm_alias = sum(
        1 for row in d40_rows
        if row["decoded_fields"]["smallarm_class"] == SMALLARM_CLASS_WEATHER_ALIAS)
    d38_resolved = sum(
        1 for row in d38_rows
        for edge in row["selector_resolution"]["edges"]
        if edge.get("resolved_primary_row_index") is not None)
    d40_resolved = sum(
        1 for row in d40_rows
        for edge in row["selector_resolution"]["edges"]
        if edge.get("resolved_primary_row_index") is not None)

    report = {
        "schema": REPORT_SCHEMA,
        "producer": PRODUCER,
        "output": str(out_path),
        "source": stats,
        "identity_domains": {
            "source_definition_index": (
                "index into the source physical table (0x38/0x40 stride). A "
                "CMBS-local row index; never written into a host field."),
            "weapon_id": (
                f"converted-definition identity = {SHADOW_WEAPON_BASE} + dense "
                "ordinal over (all D38 rows ascending, then all D40 rows "
                "ascending). The shadow band (>= 1000) is above the native "
                "smallarm row range 1..30 and the primary table's own ordinal "
                "domain, so it cannot alias a native row. Nothing consumes it "
                "yet: RegisterWeapon has no caller."),
            "resolved_primary_row_index": (
                "CMBS primary physical row index produced by FUN_005BCB40; a "
                "source domain, not a host ordinal and not a weapon_id."),
            "ammo_packet_id": (
                "CMBS.Ammo row index; a title-local domain that needs the "
                "unified aio.ammo-crosswalk.v1 before it can become a host id."),
        },
        "row_counts": {
            "emitted": len(rows),
            "by_source_domain": dict(sorted(by_domain.items())),
            "by_weapon_type": dict(sorted(by_type.items())),
            "null_records": null_rows,
            "weapon_id_min": min(row["weapon_id"] for row in rows),
            "weapon_id_max": max(row["weapon_id"] for row in rows),
            "all_weapon_ids_nonzero": True,
            "d38_selector_nonzero": d38_selector_nonzero,
            "d38_gate_word_positive": d38_gate_pos,
            "d38_selector_resolved_edges": d38_resolved,
            "d40_supplementary_selector_nonzero": d40_selector_nonzero,
            "d40_smallarm_class_in_proven_gate": d40_smallarm_in_gate,
            "d40_smallarm_class_weather_alias": d40_smallarm_alias,
            "d40_selector_resolved_edges": d40_resolved,
        },
        "loader_contract": {
            "function": "PakLoader::LoadWeaponsData",
            "location": "aio/middleware/src/pak_loader.cpp:771-819",
            "what_it_reads": (
                "one field only: each row must be a JSON object whose "
                "'weapon_id' is an unsigned integer != 0. An array root is "
                "inspected item by item; an object root inspects the optional "
                "infantry_weapons / squad_weapons / vehicle_weapons arrays."),
            "what_it_does_with_them": (
                "counts the references and logs one WARN: 'no verified native "
                "weapon profiles imported, host templates remain in use'. It "
                "never registers, never installs and never rewrites a host "
                "weapon row."),
            "other_keys": (
                "every other key in this file is pack metadata; the loader does "
                "not read it and the comments in LoadWeaponsData state that "
                "these scalar fields 'do not describe a verified native record "
                "layout and must not become runtime rows'."),
            "self_check": (
                f"all {len(rows)} emitted rows satisfy the predicate "
                "(object + nonzero unsigned weapon_id)"),
            "acceptable_root": "array (this file) or object with the three arrays",
        },
        "installer_gap": {
            "verdict": (
                "OPEN: weapons.json does not close the weapons domain. The pack "
                "loader parses it as metadata; no native weapon profile is "
                "installed by any code path in aio/middleware/src."),
            "load_weapons_data_installs_native_weapon_profiles": False,
            "init_default_cmbs_weapons_has_caller": False,
            "init_default_cmbs_weapons_symbol_present": False,
            "init_default_cmbs_weapons_occurrences":
                symbols["InitDefaultCmbsWeapons"]["occurrences"],
            "register_weapon_caller_count": len(symbols["RegisterWeapon"]["call_sites"]),
            "register_weapon_call_sites": list(symbols["RegisterWeapon"]["call_sites"]),
            "evidence": scan,
            "missing_symbols": [
                {
                    "symbol": "ShadowTable::RegisterWeapon",
                    "state": "defined, never called",
                    "detail": (
                        "the only occurrences are the declaration in "
                        "shadow_table.h and the definition in shadow_table.cpp; "
                        "no pack or hook path calls it, so no ShadowWeapon row "
                        "can enter the runtime map"),
                },
                {
                    "symbol": "InitDefaultCmbsWeapons",
                    "state": "absent from the current sources",
                    "detail": (
                        "0 occurrences across aio/middleware/src: the hardcoded "
                        "demo set was removed, so there is neither a caller nor a "
                        "definition left to feed the runtime"),
                },
                {
                    "symbol": "PakLoader::LoadWeaponsData",
                    "state": "metadata-only by design",
                    "detail": (
                        "installs nothing; it exists so a pack can retain source "
                        "weapon references without claiming a runtime profile"),
                },
                {
                    "symbol": "ShadowTable::RegisterUnitWeapons / RegisterSlotWeapons",
                    "state": "metadata maps only",
                    "detail": (
                        "called from pak_loader.cpp:756/757 with a formation slot's "
                        "'weapons' id list; the bodies store the vector in "
                        "m_unit_weapon_map / m_slot_weapon_map and touch no "
                        "weapon profile, no raw record and no native row. These are "
                        "the only weapon-shaped calls the loader makes and they are "
                        "not an installer."),
                },
                {
                    "symbol": "RawWeaponRecord_460B",
                    "state": "no verified producer",
                    "detail": (
                        "shadow_table.h declares the 460-byte container a legacy "
                        "demo layout whose member names are not a verified native "
                        "schema; the source definition rows are 0x34/0x3C "
                        "payloads, so no 460-byte projection exists"),
                },
            ],
            "blocked_runtime_fields": {
                field: {
                    "rows": blocked_census[field],
                    "reason": rows[0]["blocked_fields"].get(field) if rows else None,
                }
                for field in LOCKED_FIELDS
            },
            "blocked_weapon_type_rows": blocked_census.get("weapon_type", 0),
            "what_would_close_it": [
                "a verified 460-byte projection of the selected primary/smallarm "
                "row (the definition row itself is not that row), plus a "
                "shadow_table.cpp registration caller and a ShadowTable::Init "
                "hook that runs it",
                "the unified Ammo crosswalk applied to every ammo packet id in "
                "the D38/D40 payloads",
                "the Name-table identity for name/caliber_name (reached through "
                "the selected row, not the definition)",
                "the smallarm union installer (InstallPersonnelSmallArmTableUnion) "
                "for D40 smallarm classes, which is the separate reject reported "
                "by the offline PE smoke",
            ],
            "non_claims": [
                "weapons.json is not runtime verification and is not a native "
                "weapon profile",
                "no host weapon id, no private weapon row and no 460-byte record "
                "is assigned by this producer",
                "the resolved primary row index stays a CMBS domain value",
            ],
        },
        "consumer_slices": {
            "schema": SLICE_SCHEMA,
            "output": str(slices_path),
            "capture_merge": (None if args.equipment_capture is None
                              else str(args.equipment_capture)),
            "layout": ("memory_layout.weapon_definition_38_consumer_slices and "
                       "memory_layout.weapon_definition_40_consumer_slices keep the "
                       "existing equipment-capture keys, so a consumer that already "
                       "reads that document keeps one meaning"),
            "window_rule": slices_document["window_rule"],
            "merge_rule": slices_document["merge_rule"],
            "merged_capture": (None if args.merged_capture_out is None else {
                "path": str(args.merged_capture_out),
                "base_capture": str(args.equipment_capture),
                "replaced_blocks": merged_blocks,
                "note": ("a full copy of the base capture with those two blocks "
                         "replaced; readers of cmx2-aio-infantry-reachable/v4 take "
                         "it unchanged"),
            }),
            "domains": slices_document["summary"]["domains"],
            "requests": slice_requests,
            "unserved_requests": unserved_slices,
            "non_claim": ("a published slice is source bytes plus its recorded "
                          "consumer window; it is not a host row, not an Ammo id and "
                          "not a smallarm class target"),
        },
        "limits": [
            "Anonymous report of MCP-listed tool catalogs cannot be used to prove "
            "the installer exists; only aio/middleware/src was scanned.",
            "Rows are the contiguous prefix-indexed source extents; a table "
            "region beyond the first prefix mismatch is not claimed.",
            "Selector resolution keeps the source branch (identity/remap/chain); it "
            "never converts a CMBS physical row index into a host ordinal.",
        ],
    }
    report_path.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")

    print(json.dumps({
        "output": str(out_path),
        "report": str(report_path),
        "slices_output": str(slices_path),
        "merged_capture": (None if args.merged_capture_out is None
                           else str(args.merged_capture_out)),
        "rows": len(rows),
        "by_domain": dict(by_domain),
        "by_weapon_type": dict(by_type),
        "null_records": null_rows,
        "weapon_id_range": [min(r["weapon_id"] for r in rows),
                            max(r["weapon_id"] for r in rows)],
        "consumer_slices": slices_document["summary"]["domains"],
        "slice_requests": slice_requests,
        "unserved_slice_requests": unserved_slices,
        "register_weapon_call_sites": symbols["RegisterWeapon"]["call_sites"],
        "init_default_cmbs_weapons_occurrences":
            symbols["InitDefaultCmbsWeapons"]["occurrences"],
    }, indent=1))
    if unserved_slices:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
