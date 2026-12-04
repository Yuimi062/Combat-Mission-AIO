#!/usr/bin/env python3
"""Resolve CMBS primary (HeavyWeapon) rows into their real CMSF2 target identity.

The 56-row CMBS primary table (stride 0x2D8) and the 118-row CMSF2 table
(stride 0x200) are the same record family: a vehicle station descriptor of
class 1 passes its ``+0x0E`` payload to the HeavyGun factory
(CMBS ``FUN_005c4b80`` / CMSF2 ``FUN_005be870``), which uses it as a title-local
primary row ordinal after its own alias layer.  A source ordinal is therefore
never a target ordinal.

This producer keeps five domains separate:

* source ordinal   - title-local index into the captured CMBS reader range;
* persistent key   - the DWORD at row ``+4``, looked up by a sign-extended
  16-bit reader input and required to be in ``[1, 0x7FFF]`` for private rows;
* host ordinal     - title-local index into the CMSF2 table;
* physical row     - the row the HeavyGun object stores at ``+0x5C`` and the
  class-1 condition compares against;
* ctor selector    - the value a descriptor payload carries; for native rows it
  is the same number as the physical row only up to ``0x76``.

Reusing a host row is approved only by *full converted-field equivalence*, never
by the persistent key alone.  A shared key means the two rows claim the same
weapon; it does not mean the rows behave the same.  The comparison covers every
byte of the converted 512-byte record except the fields that are provably
title-local to a named native consumer, which are compared semantically:

* ``+0x0C`` / ``+0x14`` - Name-dictionary indices, compared by resolved text
  (a private row carries the prepared host index of the same text);
* ``+0x178`` / ``+0x17C`` - 0x30-stride model-name-view indices, compared as
  the converted view binding (see below), never by a normalized stem;
* ``+0x24..+0x143`` - 24 Ammo slots, compared as ``(source id -> host Ammo id,
  slot parameters)`` against the host row's own slots;
* ``+0x168`` - class-lookup id, compared by its captured consumer signature
  (class LUT dword, secondary LUT dword, tertiary byte, multiplier), which is
  identical per id in both titles.

Everything else must be byte-equal after conversion.  A row that fails any check
is not "explained away": it becomes a private row so the source values survive,
and a private row is emitted only when every field is either converted, carried
with a named consumer, carried verbatim as an inert value the target table
itself holds, or zero in the source.  Otherwise it is blocked with the exact
field, and never silently replaced by the host row of the same key.

Model views have one rule: a row's view field carries a *binding*, not a stem
spelling.  A native re-use compares the binding's target stem against the host
row's captured stem byte-for-byte; separator-normalized equality is not evidence
and is never applied.  A row reached by the current roots (personnel primary
requests, station class-1 descriptors, appearance conditions, or an explicit
scope row) is bound to the ``aio_cmbs_`` namespaced view the shared view producer
appends, so even a source stem that also exists natively is not borrowed from a
bare host file.  The appended rows start at the authoritative native end (328)
and are contiguous; the earlier hand-picked 400..402 layout is rejected.  Every
binding is validated against the captured source view record and the emitted
pack asset index before it is written into a row.

The emitted ``aio.primary-native-rows.v1`` document is only written when at
least one private row is complete, so ``complete_host_records`` is never set on
an empty or partial file.  The bindings document is always written and is what
a pack caller consumes to rewrite class-1 station payloads.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path
from typing import Any

SOURCE_STRIDE = 0x2D8
HOST_STRIDE = 0x200
HOST_READER_ROWS = 118
FIRST_PRIVATE_ORDINAL = 118
MAX_SIGNED_PRIMARY_KEY = 0x7FFF

# Private-row references live outside every selector either title is observed to
# use, and are matched by an exact tag table in the resolver - never by a range
# test - so a native value can never be mistaken for a private tag.
PRIVATE_REFERENCE_FIRST = 0x8000

# CMBS class-1 factory FUN_005c4b80: payload <= 0x38 is the row ordinal;
# 0x39..0x3E go through a 0x0C-stride remap table at 0x00A9B60C; payloads from
# 0x3F follow the 0x278-stride variant chain at 0x00AF02B4 until they land in
# 0..0x3E, then take the same remap test.
# CMSF2 class-1 factory FUN_005be870: payload <= 0x76 is the row ordinal;
# 0x77..0x84 go through the 0x0C-stride table at 0x00AD8D28; 0x85 and above
# follow the 0x278-stride chain at 0x00AD9364.  The captured 0x77..0x84 cells
# are 3, 5, 8, 5, 6, 64, 37, 65, 38, 49, 74, 86, 85, 0 - every one of them
# aliases an existing row, so none can address an appended private row.
# Ordinal 0x76 (118) is the first appended row and the only appended row a
# class-1 payload can select directly.
SOURCE_DIRECT_ORDINAL_MAX = 0x38
SOURCE_REMAP_FIRST = 0x39
SOURCE_REMAP_LAST = 0x3E
SOURCE_CHAIN_FIRST = 0x3F
SOURCE_CHAIN_STRIDE = 0x278
HOST_DIRECT_ORDINAL_MAX = 0x76
HOST_REMAP_FIRST = 0x77
HOST_REMAP_LAST = 0x84
HOST_CHAIN_FIRST = 0x85
HOST_ALIAS_CELLS = {
    0x77: 3, 0x78: 5, 0x79: 8, 0x7A: 5, 0x7B: 6, 0x7C: 64, 0x7D: 37,
    0x7E: 65, 0x7F: 38, 0x80: 49, 0x81: 74, 0x82: 86, 0x83: 85, 0x84: 0,
}

# Empirically zero in all 118 host rows and all 56 source rows at the same
# offsets, and inside a u8 field's alignment tail: 0x14C u8, 0x174 u8,
# 0x180/0x181 u8s, 0x1BC u8.  The loader's PrimaryPrivateRecordInput is
# value-initialised before the decoded row is copied, so these stay zero.
# (+0x1C9..+0x1CB is the tail of the single-byte flag at +0x1C8 that the
# completion binding plans; it is zero in every captured row of both titles.
# The flag byte itself is NOT padding: it is nonzero in source row 47 and in the
# host's own rows 109/110, and it is planned verbatim, so it is compared and
# carried like any other data byte.)
PADDING_RANGES = ((0x14D, 3), (0x175, 3), (0x182, 2), (0x1BD, 3), (0x1C9, 3))

# Fields with a named title-local native consumer.  They are compared
# semantically (see the module docstring), never byte-for-byte, and a private
# row projects them from its own binding instead of copying the host value.
SEMANTIC_TEXT_FIELDS = ((0x0C, "primary_name"), (0x14, "category_name"))
SEMANTIC_VIEW_FIELDS = (0x178, 0x17C)
AMMO_SLOT_RANGE = (0x24, 0x144)  # 24 slots * 0x0C
CLASS_LOOKUP_OFFSET = 0x168
CLASS_CODE_OFFSET = 0x188
CAPABILITY_OFFSET = 0x1C8

BLOCK_REASONS = (
    ((0x178, 0x180), "model_name_view_index_unmapped"),
    (AMMO_SLOT_RANGE, "ammo_slot_id_unmapped"),
)

# Blockers that name a missing or wrong namespace/index binding.  They are a
# different failure class from an absent source model asset (which is a real
# ``pack_asset=null`` lineage entry and never blocks a row by itself) and from a
# source-only capability value the target table never carries (which therefore
# cannot be represented at all).
NAMESPACE_INDEX_REASONS = frozenset((
    "model_name_view_index_unmapped",
    "plan_view_without_source_view",
))

NAME_VIEW_TABLE_SCHEMA = "aio.primary-model-name-views.v1"
MODEL_VIEW_EXTENSION_SCHEMA = "aio.primary-model-view-extension.v2"
MODEL_VIEW_EXTENSION_REJECTED_SCHEMA = "aio.primary-model-view-extension.v1"
DEMAND_SCHEMA = "aio.primary-producer-demand.v1"
MODEL_VIEW_NAMESPACE_PREFIX = "aio_cmbs_"
# Authoritative structural end of the native 0x30 name-view table: row 327 is
# the last native stem and the next structure begins at 0xA86F64 + 328*0x30 =
# 0xA8ACE4.  The captured read extent (400 rows) is not capacity; appended rows
# start here and are contiguous.
NATIVE_NAME_VIEW_ROWS = 328


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _in_ranges(offset: int, ranges: tuple[tuple[int, int], ...]) -> bool:
    return any(start <= offset < start + length for start, length in ranges)


def _semantic(offset: int) -> bool:
    if offset < 8 or _in_ranges(offset, PADDING_RANGES):
        return True
    if AMMO_SLOT_RANGE[0] <= offset < AMMO_SLOT_RANGE[1]:
        return True
    if any(start <= offset < start + 4 for start, _ in SEMANTIC_TEXT_FIELDS):
        return True
    return any(start <= offset < start + 4 for start in SEMANTIC_VIEW_FIELDS)


def _ranges_of(offsets: set[int]) -> list[dict[str, int]]:
    if not offsets:
        return []
    ordered = sorted(offsets)
    runs: list[dict[str, int]] = []
    start = previous = ordered[0]
    for value in ordered[1:]:
        if value != previous + 1:
            runs.append({"offset_bytes": start, "length_bytes": previous - start + 1})
            start = value
        previous = value
    runs.append({"offset_bytes": start, "length_bytes": previous - start + 1})
    return runs


def _block_reason(offset: int) -> str:
    for (start, end), reason in BLOCK_REASONS:
        if start <= offset < end:
            return reason
    if offset == CLASS_CODE_OFFSET:
        return "field_0x188_nonzero_without_identified_target_consumer"
    if offset == CAPABILITY_OFFSET:
        return "source_only_capability_without_target_consumer"
    return "unprojected_byte"


def _name_text(dictionary: list[Any], index: int) -> str | None:
    if 0 <= index < len(dictionary):
        entry = dictionary[index]
        if isinstance(entry, dict):
            text = entry.get("text")
            return text if isinstance(text, str) else None
        if isinstance(entry, str):
            return entry
    return None


def _load_rows(path: Path, expected_stride: int, expected_count: int,
               label: str) -> list[bytes]:
    document = _read_json(path)
    domain = document.get("primary_native_key_reader_rows")
    if not isinstance(domain, dict):
        raise SystemExit(f"{label}: missing primary_native_key_reader_rows")
    if int(domain.get("row_stride_bytes", -1)) != expected_stride:
        raise SystemExit(f"{label}: unexpected row stride {domain.get('row_stride_bytes')!r}")
    entries = domain.get("entries")
    if not isinstance(entries, list) or len(entries) != expected_count:
        raise SystemExit(f"{label}: expected {expected_count} captured rows, "
                         f"saw {len(entries) if isinstance(entries, list) else 'none'}")
    rows: list[bytes] = []
    for index, entry in enumerate(entries):
        if entry.get("index") != index or entry.get("status") != "captured":
            raise SystemExit(f"{label}: row {index} is not a complete capture")
        raw = bytes.fromhex(entry["raw_hex"])
        if len(raw) != expected_stride:
            raise SystemExit(f"{label}: row {index} is {len(raw)} bytes, expected {expected_stride}")
        rows.append(raw)
    return rows


def _exact_view_indices(views: dict[str, Any], stem: str) -> list[int]:
    """Target name-view indices whose stem is byte-identical.

    There is deliberately no case/separator folding: two different view
    spellings are different evidence, and a normalized match is not a binding.
    """
    return list(views["target"]["stem_to_indices"].get(stem, ()))


def _target_stem_from_index(views: dict[str, Any], index: int) -> str | None:
    """Captured native stem for one target view index, or None if not native.

    Indices at or beyond the structural native end (328) have no captured stem:
    the capture beyond that point is another structure.  An appended row is
    named only by the validated view-extension entry that declares it.
    """
    if index == 0:
        return ""
    if index < views["target"]["native_count"]:
        return views["target"]["stems"].get(index)
    return None


def _load_name_views(path: Path) -> dict[str, Any]:
    doc = _read_json(path)
    if doc.get("schema") != NAME_VIEW_TABLE_SCHEMA:
        raise SystemExit(f"{path}: schema is not {NAME_VIEW_TABLE_SCHEMA}")
    if int(doc.get("source", {}).get("stride_bytes", -1)) != 0x30 or \
            int(doc.get("target", {}).get("stride_bytes", -1)) != 0x30:
        raise SystemExit(f"{path}: name-view stride is not 0x30")
    views: dict[str, dict[str, Any]] = {}
    for role in ("source", "target"):
        entries = doc.get(role, {}).get("entries")
        if not isinstance(entries, list) or not entries:
            raise SystemExit(f"{path}: no {role} entries")
        stem_by_index: dict[int, str] = {}
        raw_by_index: dict[int, str] = {}
        stem_to_indices: dict[str, list[int]] = {}
        for entry in entries:
            index = int(entry["index"])
            stem = entry.get("stem") or ""
            stem_by_index[index] = stem
            raw_by_index[index] = entry.get("raw_hex")
            if stem:
                stem_to_indices.setdefault(stem, []).append(index)
        views[role] = {"stems": stem_by_index, "raw_hex": raw_by_index,
                       "stem_to_indices": stem_to_indices,
                       "count": int(doc[role].get("count", len(entries))),
                       "base_va": doc[role].get("base_va"),
                       "stride_bytes": 0x30}
    if views["target"]["count"] < NATIVE_NAME_VIEW_ROWS:
        raise SystemExit(f"{path}: captured target rows {views['target']['count']} "
                         f"do not cover the {NATIVE_NAME_VIEW_ROWS} native rows")
    views["target"]["native_count"] = NATIVE_NAME_VIEW_ROWS
    views["record_layout"] = doc.get("record_layout")
    views["evidence"] = doc.get("evidence")
    return views


def _source_view_record(views: dict[str, Any], index: int) -> bytes:
    raw_hex = views["source"]["raw_hex"].get(index)
    if not isinstance(raw_hex, str):
        raise SystemExit(f"captured source name-view row {index} has no raw record")
    raw = bytes.fromhex(raw_hex)
    if len(raw) != 0x30:
        raise SystemExit(f"captured source name-view row {index} is not 0x30 bytes")
    return raw


def _load_pack_asset_index(path: Path) -> dict[str, Any]:
    """Read the pack-level asset index the view producer publishes."""
    doc = _read_json(path)
    if doc.get("schema") != "aio.cmx2.pack-asset-index.v1":
        raise SystemExit(f"{path}: schema is not aio.cmx2.pack-asset-index.v1")
    entries = doc.get("entries")
    if not isinstance(entries, list) or not entries:
        raise SystemExit(f"{path}: pack asset index is empty")
    by_path: dict[str, dict[str, Any]] = {}
    for entry in entries:
        target = entry.get("target_pack_path")
        if not isinstance(target, str) or not target:
            raise SystemExit(f"{path}: pack asset entry has no target_pack_path")
        if target in by_path:
            raise SystemExit(f"{path}: duplicate pack asset path {target!r}")
        by_path[target] = entry
    return {"path": str(path), "by_path": by_path, "doc": doc}


def _load_model_view_extension(path: Path, views: dict[str, Any],
                               pack_asset_index: Path | None) -> dict[str, Any]:
    """Validate the shared view producer's appended-view bindings.

    The extension is the only source of a namespaced target view.  Every entry
    is checked against the captured source record, the authoritative native end
    (328), the contiguous append run, and the pack asset index, so a binding is
    a sourced statement rather than a stem substitution.
    """
    doc = _read_json(path)
    if doc.get("schema") == MODEL_VIEW_EXTENSION_REJECTED_SCHEMA:
        raise SystemExit(
            f"{path}: {MODEL_VIEW_EXTENSION_REJECTED_SCHEMA} is the removed manual "
            "400..402 layout; regenerate with the shared view producer's "
            f"{MODEL_VIEW_EXTENSION_SCHEMA} contract")
    if doc.get("schema") != MODEL_VIEW_EXTENSION_SCHEMA:
        raise SystemExit(f"{path}: schema is not {MODEL_VIEW_EXTENSION_SCHEMA}")
    if int(doc.get("stride_bytes", -1)) != 0x30:
        raise SystemExit(f"{path}: extension stride is not 0x30")
    if not doc.get("target_base_va"):
        raise SystemExit(f"{path}: extension must declare target_base_va")
    if int(doc.get("native_row_count", -1)) != NATIVE_NAME_VIEW_ROWS:
        raise SystemExit(f"{path}: extension native_row_count is not {NATIVE_NAME_VIEW_ROWS}")
    if int(doc.get("append_start_index", -1)) != NATIVE_NAME_VIEW_ROWS:
        raise SystemExit(f"{path}: extension append_start_index is not {NATIVE_NAME_VIEW_ROWS}")
    entries = doc.get("entries")
    if not isinstance(entries, list) or not entries:
        raise SystemExit(f"{path}: extension has no entries")

    index_path = pack_asset_index
    declared_index_sha = None
    if index_path is None:
        declared = doc.get("pack_asset_index")
        if isinstance(declared, dict) and declared.get("path"):
            declared_path = Path(declared["path"])
            if not declared_path.is_absolute():
                declared_path = path.parent / declared_path
            if not declared_path.is_file():
                raise SystemExit(
                    f"{path}: declared pack_asset_index {declared['path']!r} is not at "
                    f"{declared_path}; pass --pack-asset-index with the real index path")
            index_path = declared_path
            declared_index_sha = declared.get("sha256")
    assets = _load_pack_asset_index(index_path) if index_path is not None else None
    if assets is not None and declared_index_sha is not None:
        actual_sha = hashlib.sha256(Path(assets["path"]).read_bytes()).hexdigest()
        if actual_sha != declared_index_sha:
            raise SystemExit(f"{path}: declared pack_asset_index sha256 does not match "
                             f"{assets['path']}")

    by_source: dict[int, dict[str, Any]] = {}
    by_target: dict[int, dict[str, Any]] = {}
    for position, entry in enumerate(entries):
        source_index = int(entry["source_view_index"])
        if source_index in by_source:
            raise SystemExit(f"{path}: entry {position} repeats source view {source_index}")
        source_stem = entry.get("source_stem")
        if not isinstance(source_stem, str) or not source_stem:
            raise SystemExit(f"{path}: entry {position} has no source_stem")
        captured_stem = views["source"]["stems"].get(source_index)
        if captured_stem != source_stem:
            raise SystemExit(f"{path}: entry {position} source_view_index {source_index} "
                             f"declares {source_stem!r} but the captured source row names "
                             f"{captured_stem!r}")
        source_raw = _source_view_record(views, source_index)
        declared_source_hex = entry.get("source_record_hex")
        if not isinstance(declared_source_hex, str) or \
                bytes.fromhex(declared_source_hex) != source_raw:
            raise SystemExit(f"{path}: entry {position} source_record_hex is not the "
                             f"captured record of source view {source_index}")

        target_index = int(entry["target_view_index"])
        if target_index < NATIVE_NAME_VIEW_ROWS:
            raise SystemExit(f"{path}: entry {position} target view {target_index} is below the "
                             f"native end {NATIVE_NAME_VIEW_ROWS}; the removed manual 400..402 "
                             "layout is not accepted")
        if target_index in by_target:
            raise SystemExit(f"{path}: entry {position} repeats target view {target_index}")
        target_stem = entry.get("target_stem")
        expected_stem = MODEL_VIEW_NAMESPACE_PREFIX + source_stem
        if target_stem != expected_stem:
            raise SystemExit(f"{path}: entry {position} target_stem {target_stem!r} is not "
                             f"the namespaced binding {expected_stem!r}")
        raw_hex = entry.get("target_record_hex")
        if not isinstance(raw_hex, str):
            raise SystemExit(f"{path}: entry {position} has no target_record_hex")
        raw = bytes.fromhex(raw_hex)
        if len(raw) != 0x30:
            raise SystemExit(f"{path}: entry {position} target record is not 0x30 bytes")
        if raw[:0x20].split(b"\0", 1)[0].decode("latin1") != target_stem:
            raise SystemExit(f"{path}: entry {position} target record stem is not {target_stem!r}")
        metadata = list(struct.unpack_from("<III", raw, 0x20))
        source_metadata = list(struct.unpack_from("<III", source_raw, 0x20))
        if metadata != source_metadata:
            raise SystemExit(f"{path}: entry {position} metadata {metadata} does not come "
                             f"from the source record {source_metadata}")
        if entry.get("metadata_dwords") not in (None, metadata):
            raise SystemExit(f"{path}: entry {position} metadata_dwords disagrees with its record")
        if struct.unpack_from("<I", raw, 0x2C)[0] != target_index + 1:
            raise SystemExit(f"{path}: entry {position} +0x2C is not the next physical row "
                             "prefix of the appended table")

        asset = entry.get("pack_asset")
        asset_status = entry.get("pack_asset_status")
        if asset is None:
            # The source title has no exact <stem>.mdr in any indexed archive.
            # The view row is still a real source binding; the absent asset is
            # recorded, never replaced by a host/Z model under another name.
            if not isinstance(asset_status, str) or not asset_status.strip():
                raise SystemExit(f"{path}: entry {position} has neither a pack_asset nor a "
                                 "pack_asset_status for the absent source model")
            target_path = f"assets/models/{target_stem}.mdr"
            if assets is not None:
                if assets["by_path"].get(target_path) is not None:
                    raise SystemExit(f"{path}: entry {position} declares an absent source model "
                                     f"but the pack asset index lists {target_path!r}")
            indexed_asset = {
                "filename": None,
                "target_pack_path": None,
                "size_bytes": None,
                "sha256": None,
                "status": asset_status,
            }
        else:
            if not isinstance(asset, dict):
                raise SystemExit(f"{path}: entry {position} pack_asset is not an object")
            filename = asset.get("filename")
            target_path = asset.get("target_pack_path")
            size_bytes = asset.get("size_bytes")
            sha256 = asset.get("sha256")
            if filename != target_stem + ".mdr":
                raise SystemExit(f"{path}: entry {position} pack asset filename is not {target_stem}.mdr")
            if not isinstance(target_path, str) or not target_path.startswith("assets/models/") or \
                    not target_path.endswith("/" + filename):
                raise SystemExit(f"{path}: entry {position} pack asset path {target_path!r} is "
                                 "not an assets/models/ file of the declared filename")
            if type(size_bytes) is not int or size_bytes <= 0:
                raise SystemExit(f"{path}: entry {position} pack asset size is missing")
            if not isinstance(sha256, str) or len(sha256) != 64 or \
                    any(ch not in "0123456789abcdef" for ch in sha256.lower()):
                raise SystemExit(f"{path}: entry {position} pack asset sha256 is invalid")
            if assets is not None:
                indexed = assets["by_path"].get(target_path)
                if indexed is None:
                    raise SystemExit(f"{path}: entry {position} pack asset {target_path!r} is not "
                                     "in the pack asset index")
                if indexed.get("filename") != filename or indexed.get("size_bytes") != size_bytes \
                        or indexed.get("sha256") != sha256:
                    raise SystemExit(f"{path}: entry {position} pack asset lineage disagrees with "
                                     f"the pack asset index entry {target_path!r}")
                if target_index not in (indexed.get("view_indices") or []):
                    raise SystemExit(f"{path}: entry {position} target view {target_index} is not "
                                     "registered on the indexed pack asset")
            indexed_asset = {
                "filename": filename,
                "target_pack_path": target_path,
                "size_bytes": size_bytes,
                "sha256": sha256,
                "status": asset_status if isinstance(asset_status, str) else "INDEXED",
            }
        record = {
            "source_view_index": source_index,
            "source_stem": source_stem,
            "source_record_hex": source_raw.hex(),
            "target_view_index": target_index,
            "target_stem": target_stem,
            "target_record_hex": raw.hex(),
            "metadata_dwords": metadata,
            "pack_asset": indexed_asset,
            "requested_by_primary_rows": list(entry.get("requested_by_primary_rows") or []),
            "fields": list(entry.get("fields") or []),
            "binding_ref": f"{path.name}#/entries/{position}",
        }
        by_source[source_index] = record
        by_target[target_index] = record

    targets = sorted(by_target)
    expected_targets = list(range(NATIVE_NAME_VIEW_ROWS, NATIVE_NAME_VIEW_ROWS + len(targets)))
    if targets != expected_targets:
        raise SystemExit(f"{path}: appended target views are not the contiguous run "
                         f"{NATIVE_NAME_VIEW_ROWS}..{NATIVE_NAME_VIEW_ROWS + len(targets) - 1}: "
                         f"{targets}")
    return {"path": str(path), "doc": doc, "by_source": by_source,
            "by_target": by_target, "entries": entries,
            "pack_asset_index": assets["path"] if assets is not None else None}


def _closure_station_descriptor_ids(paths: list[Path]) -> dict[str, Any]:
    """Typed station-descriptor reach of the current roots.

    ``needed_station_descriptor_ids`` is the closure's own list: the station
    descriptors the packed vehicles reference.  It is the only scope source for
    station descriptors.  The class-1 export is a family-wide source table, so
    its 20 category-1 rows are never used as a root reach by themselves.
    """
    ids: set[int] = set()
    sources: list[dict[str, Any]] = []
    for path in paths:
        doc = _read_json(path)
        values = doc.get("needed_station_descriptor_ids")
        if not isinstance(values, list):
            raise SystemExit(f"{path}: not a root-closure document "
                             "(no needed_station_descriptor_ids)")
        found = {int(value) for value in values if type(value) is int}
        ids |= found
        sources.append({"path": str(path), "roots": doc.get("roots"),
                        "needed_station_descriptor_ids": sorted(found)})
    return {"ids": ids, "sources": sources}


def _root_appearance_result_ids(paths: list[Path]) -> dict[str, Any]:
    """Source appearance results the current root's profile rows reference.

    A ``aio.cmx2.root-personnel-rows.v1`` document records one entry per source
    appearance result its profile selector rows name.  That list is the typed
    root set; the appearance table itself carries the whole source family.
    """
    ids: set[int] = set()
    sources: list[dict[str, Any]] = []
    for path in paths:
        doc = _read_json(path)
        document = doc
        if isinstance(doc.get("private_personnel_rows"), dict):
            document = doc["private_personnel_rows"].get("document") or {}
        requirements = document.get("appearance_requirements")
        if not isinstance(requirements, list) or not requirements:
            raise SystemExit(f"{path}: no appearance_requirements in a root personnel "
                             "document; the appearance result scope cannot be typed")
        found: dict[int, list[dict[str, Any]]] = {}
        for requirement in requirements:
            value = requirement.get("source_appearance_result_id")
            if type(value) is not int:
                continue
            entry = found.setdefault(value, [])
            for reference in requirement.get("required_by_profile_rows") or []:
                if reference not in entry:
                    entry.append(reference)
        if not found:
            raise SystemExit(f"{path}: appearance_requirements name no source appearance result")
        ids |= set(found)
        sources.append({
            "path": str(path),
            "scope": "root_personnel_appearance_requirements",
            "roots": doc.get("requested_roots") or doc.get("closure_roots"),
            "appearance_result_ids": sorted(found),
            "required_by_profile_rows": [
                {"source_appearance_result_id": value,
                 "required_by_profile_rows": found[value]}
                for value in sorted(found)],
        })
    roots = sorted({int(root) for source in sources
                    for root in (source.get("roots") or []) if type(root) is int})
    return {"ids": ids, "roots": roots, "sources": sources}


def _appearance_condition_scope(paths: list[Path],
                                root_result_ids: set[int],
                                roots: list[int] | None = None) -> dict[str, Any]:
    """Source primary conditions of the root's own appearance results.

    The condition lists are source data (``weapon_class_conditions_i32``); a
    blocked appearance result keeps them in its identity entry, and an emitted
    row keeps them in its slot projection.  ``primary_condition_gap`` is *not*
    read: it is derived from a whole appearance generation, so its ordinals can
    belong to results this root never uses.  What the family-wide gap declares
    beyond the typed root set is reported as excluded, never applied.
    """
    rows: set[int] = set()
    sources: list[dict[str, Any]] = []
    for path in paths:
        doc = _read_json(path)
        identity = doc.get("appearance_result_identity_map")
        if not isinstance(identity, list):
            raise SystemExit(f"{path}: appearance document carries no "
                             "appearance_result_identity_map")
        indexed: dict[int, dict[str, Any]] = {}
        for entry in identity:
            value = entry.get("source_appearance_result_id")
            if type(value) is int:
                indexed[value] = entry
        emitted: dict[int, dict[str, Any]] = {}
        for row in doc.get("rows") or []:
            value = row.get("source_appearance_result_id")
            if type(value) is int:
                emitted[value] = row
        found: set[int] = set()
        per_result: dict[int, list[int]] = {}
        missing: list[int] = []
        for result_id in sorted(root_result_ids):
            entry = indexed.get(result_id)
            row = emitted.get(result_id)
            if entry is None and row is None:
                missing.append(result_id)
                continue
            values: set[int] = set()
            for slot in (entry or {}).get("source_slot_bindings") or []:
                for value in slot.get("weapon_class_conditions_i32") or []:
                    if type(value) is int and value:
                        values.add(value)
                for write in slot.get("condition_writes") or []:
                    value = write.get("source_primary_ordinal")
                    if type(value) is int:
                        values.add(value)
            for slot in (row or {}).get("slot_condition_projection") or []:
                for value in slot.get("source_conditions_i32") or []:
                    if type(value) is int and value:
                        values.add(value)
                for write in slot.get("writes") or []:
                    value = write.get("source_primary_ordinal")
                    if type(value) is int:
                        values.add(value)
            per_result[result_id] = sorted(values)
            found |= values
        gap = doc.get("primary_condition_gap") or {}
        family = {int(value) for value in gap.get("blocked_source_primary_ordinals") or []
                  if type(value) is int}
        sources.append({
            "kind": "appearance_conditions",
            "path": str(path),
            "scope": "root_appearance_results_only",
            "roots": sorted(roots) if roots else None,
            "root_appearance_result_ids": sorted(root_result_ids),
            "source_primary_ordinals": sorted(found),
            "condition_ordinals_by_appearance_result": {
                str(value): per_result[value] for value in sorted(per_result)},
            "missing_root_appearance_result_ids": missing,
            "excluded_family_gap_ordinals": sorted(family - found),
        })
        rows |= found
    return {"rows": rows, "sources": sources}


def _collect_scope_rows(station_descriptors: Path | None,
                        primary_requests: list[Path] | None,
                        appearance_conditions: list[Path] | None,
                        explicit_rows: list[int] | None,
                        closure_documents: list[Path] | None = None,
                        personnel_documents: list[Path] | None = None) -> dict[str, Any]:
    """Collect the real source-primary reach of the current pack roots.

    Every scope source is typed:

    * the D38/D40 request documents name the primary rows the root personnel
      weapon definitions select;
    * the root closure's ``needed_station_descriptor_ids`` select the class-1
      station descriptors the packed vehicles actually reference;
    * the root personnel document's ``appearance_requirements`` select the
      appearance results its profile rows reference, and those results' source
      condition lists name the remaining primary rows.

    A family-wide source table (the 20 class-1 descriptors, the whole
    appearance gap) is never a root reach, and there is no directory scan or
    hand-picked list.  The rows are the scope whose view fields must bind to
    namespaced views.
    """
    rows: set[int] = set()
    sources: list[dict[str, Any]] = []
    for value in explicit_rows or []:
        rows.add(int(value))
    if explicit_rows:
        sources.append({"kind": "explicit_cli", "path": None,
                        "rows": sorted(int(value) for value in explicit_rows)})

    for path in primary_requests or []:
        doc = _read_json(path)
        found: set[int] = set()
        required = doc.get("required_source_primary_rows")
        if isinstance(required, list):
            for value in required:
                if type(value) is int:
                    found.add(value)
                elif isinstance(value, dict) and type(value.get("source_primary_index")) is int:
                    found.add(value["source_primary_index"])
        for request in doc.get("requests") or []:
            for value in request.get("resolved_source_primary_rows") or []:
                if type(value) is int:
                    found.add(value)
                elif isinstance(value, dict) and type(value.get("source_primary_index")) is int:
                    found.add(value["source_primary_index"])
        if not found:
            raise SystemExit(f"{path}: no source primary rows in a primary-request document")
        rows |= found
        sources.append({
            "kind": "primary_requests", "path": str(path),
            "scope": "personnel_primary_weapon_requests",
            "owner_template_ids": sorted({
                int(owner["template_id"]) for owner in doc.get("owners") or []
                if type(owner.get("template_id")) is int}),
            "rows": sorted(found)})

    appearance_scope: dict[str, Any] | None = None
    if appearance_conditions:
        if not personnel_documents:
            raise SystemExit(
                "--scope-appearance-conditions needs --scope-personnel-rows: the appearance "
                "table is family-wide, and only the root personnel document says which "
                "appearance results this root references")
        root_appearance = _root_appearance_result_ids(personnel_documents)
        appearance_scope = _appearance_condition_scope(appearance_conditions,
                                                      root_appearance["ids"],
                                                      root_appearance["roots"])
        appearance_scope["personnel_sources"] = root_appearance["sources"]
        rows |= appearance_scope["rows"]
        sources.extend(appearance_scope["sources"])

    unresolved_payloads: list[dict[str, Any]] = []
    class1_scope: dict[str, Any] | None = None
    if station_descriptors is not None:
        if not closure_documents:
            raise SystemExit(
                "--station-descriptors needs --scope-closure: the class-1 export is the "
                "family-wide station table, and only the closure's typed "
                "needed_station_descriptor_ids say which descriptors the root reaches")
        doc = _read_json(station_descriptors)
        closure = _closure_station_descriptor_ids(closure_documents)
        descriptors: dict[int, dict[str, Any]] = {}
        for descriptor in doc.get("descriptors") or []:
            if int(descriptor.get("category", -1)) != 1:
                continue
            descriptor_id = descriptor.get("source_descriptor_id")
            if type(descriptor_id) is not int:
                raise SystemExit(f"{station_descriptors}: class-1 descriptor has no integer id")
            descriptors[descriptor_id] = descriptor
        reached = sorted(set(descriptors) & closure["ids"])
        found = set()
        for descriptor_id in reached:
            descriptor = descriptors[descriptor_id]
            payload = int(descriptor.get("category_local_payload_index", -1))
            if 0 <= payload <= SOURCE_DIRECT_ORDINAL_MAX:
                found.add(payload)
            else:
                unresolved_payloads.append({
                    "source_descriptor_id": descriptor_id,
                    "category_local_payload_index": payload,
                    "reason": "payload outside the captured direct source-ordinal range",
                })
        rows |= found
        class1_scope = {
            "closure_sources": closure["sources"],
            "needed_station_descriptor_ids": sorted(closure["ids"]),
            "class1_descriptor_ids": sorted(descriptors),
            "reached_class1_descriptor_ids": reached,
            "excluded_class1_descriptor_ids": sorted(set(descriptors) - closure["ids"]),
            "needed_descriptor_ids_not_class1": sorted(closure["ids"] - set(descriptors)),
            "source_primary_rows": sorted(found),
        }
        sources.append({
            "kind": "station_class1_descriptors",
            "path": str(station_descriptors),
            "scope": "closure_needed_station_descriptor_ids",
            "roots": [root for item in closure["sources"] for root in (item.get("roots") or [])],
            "rows": sorted(found),
            "descriptor_ids": reached,
            "excluded_family_descriptor_ids": sorted(set(descriptors) - closure["ids"]),
            "closure_paths": [item["path"] for item in closure["sources"]]})

    invalid = sorted(row for row in rows if not 0 <= row < 56)
    if invalid:
        raise SystemExit(f"scope source primary rows outside the 56 captured rows: {invalid}")
    roots = sorted({int(root) for source in sources
                    for root in (source.get("roots") or []) if type(root) is int})
    # Demand-role split (native consumer evidence: the appearance-condition readers
    # SOURCE FUN_006AAC60 / HOST FUN_006A3050 only compare the bound view identity —
    # they never construct the referenced model; model construction happens on the
    # actual assembly/ctor path for equipment rows).  A row reached by personnel
    # primary requests or class-1 station descriptors is an equipment row; a row
    # carries the condition-compare identity role ONLY when a root appearance
    # result's condition list reaches it (``appearance_scope`` rows are exactly
    # those, derived from the root's own appearance results — never the
    # family-wide gap).  Everything else — an explicit ``--scope-source-primary-index``
    # row, any future scope source whose consumer purpose is not read from a real
    # document — is conservatively an equipment demand: a bare ``rows`` set is
    # not positive appearance evidence, and treating an unknown purpose as
    # "condition-only" would silently exempt it from model assets.
    equipment_rows: set[int] = set()
    for source in sources:
        if source.get("kind") in ("primary_requests", "station_class1_descriptors",
                                  "explicit_cli"):
            equipment_rows |= {int(value) for value in source.get("rows") or []
                               if type(value) is int}
    condition_rows = ((appearance_scope or {}).get("rows") or set()) - equipment_rows
    return {"rows": sorted(rows), "roots": roots, "sources": sources,
            "equipment_rows": sorted(equipment_rows),
            "appearance_condition_rows": sorted(condition_rows),
            "unresolved_class1_payloads": unresolved_payloads,
            "class1_scope": class1_scope,
            "appearance_scope": appearance_scope}


def _load_class_signatures(doc: dict[str, Any]) -> dict[str, Any]:
    """Read the captured +0x168 consumer signature table for both titles."""
    rules = doc.get("numeric_consumer_rules") or []
    rule = next((item for item in rules
                 if int(item.get("source_offset_bytes", -1)) == CLASS_LOOKUP_OFFSET), None)
    if rule is None:
        raise SystemExit("scalar bindings have no +0x168 class-lookup rule")
    if rule.get("status") != "conditional_native_class_lookup_field_identity":
        raise SystemExit("+0x168 rule is not the captured class-lookup identity rule")
    signatures = {}
    for role in ("source", "target"):
        observed = rule.get(role, {}).get("observed_class_signatures")
        if not isinstance(observed, dict) or not observed:
            raise SystemExit(f"+0x168 rule has no {role} signatures")
        signatures[role] = {int(key): value for key, value in observed.items()}
    shared = set(signatures["source"]) & set(signatures["target"])
    for class_id in sorted(shared):
        if signatures["source"][class_id] != signatures["target"][class_id]:
            raise SystemExit(f"+0x168 class id {class_id} has different consumer "
                             "signatures across titles; identity projection is invalid")
    return {"signatures": signatures, "rule": rule,
            "shared_ids": sorted(shared),
            "source_only_ids": sorted(set(signatures["source"]) - shared),
            "target_only_ids": sorted(set(signatures["target"]) - shared)}


def _load_ammo_map(path: Path) -> dict[int, dict[str, Any]]:
    """Read either Ammo crosswalk shape into one {source id: record} map.

    * ``aio.ammo.root-producer-report.v1`` (produce_root_ammo_records.py) keys the
      map by source id and gives ``{status, host_ammo_id, shadow_row}``;
    * ``pack_verification.json`` gives a list of records with ``source_ammo_id``
      and ``blocked_reasons``.

    The root producer report is the authority for what the pack can ship, so a
    caller should pass it; both are accepted so an older run still resolves.
    """
    doc = _read_json(path)
    entries = doc.get("ammo_id_map")
    if isinstance(entries, dict):
        mapping = {}
        for raw_id, entry in entries.items():
            source_id = int(raw_id)
            if not isinstance(entry, dict):
                continue
            record = dict(entry)
            record.setdefault("source_ammo_id", source_id)
            if record.get("blocked") and not record.get("blocked_reasons"):
                record["blocked_reasons"] = ["blocked_by_ammo_producer"]
            mapping[source_id] = record
        if not mapping:
            raise SystemExit(f"{path}: ammo_id_map is empty")
        return mapping
    if not isinstance(entries, list) or not entries:
        raise SystemExit(f"{path}: no ammo_id_map")
    mapping = {}
    for entry in entries:
        source_id = entry.get("source_ammo_id")
        if not isinstance(source_id, int):
            continue
        mapping[source_id] = entry
    return mapping


def _ammo_resolution(entry: dict[str, Any] | None) -> tuple[int | None, str | None]:
    """Return (host Ammo id, blocker) for one crosswalk record."""
    if entry is None:
        return None, "outside_ammo_crosswalk_closure"
    blocked = entry.get("blocked_reasons") or []
    if blocked:
        return None, "blocked_by_ammo_producer:" + ",".join(str(reason) for reason in blocked)
    host_id = entry.get("host_ammo_id")
    if not isinstance(host_id, int) or not host_id:
        return None, "crosswalk_record_has_no_host_ammo_id"
    return host_id, None


def _fragments(record: dict[str, Any], row_index: int) -> tuple[bytearray, bytearray,
                                                               list[dict[str, Any]]]:
    planned = bytearray(HOST_STRIDE)
    seen = bytearray(HOST_STRIDE)
    citations: list[dict[str, Any]] = []
    for fragment in record.get("fragments") or []:
        offset = int(fragment["offset_bytes"])
        length = int(fragment["length_bytes"])
        raw = bytes.fromhex(fragment["raw_hex"])
        if length != len(raw) or offset < 0 or offset + length > HOST_STRIDE:
            raise SystemExit(f"row {row_index}: fragment {offset}+{length} is outside the row")
        for position, value in enumerate(raw):
            target = offset + position
            if seen[target] and planned[target] != value:
                raise SystemExit(f"row {row_index}: conflicting fragments at +0x{target:03X}")
            seen[target] = 1
            planned[target] = value
        citations.append({"offset_bytes": offset, "length_bytes": length,
                          "component_kind": fragment.get("component_kind"),
                          "component_ref": fragment.get("component_ref")})
    return planned, seen, citations


def _write_view_index(planned: bytearray, seen: bytearray, citations: list[dict[str, Any]],
                      offset: int, value: int, row_index: int, kind: str, ref: str) -> None:
    """Write a converted view index, recording any plan value it supersedes.

    A view binding is authoritative over the sparse plan (which predates the
    shared view producer).  Only a fragment that is exactly this dword may be
    superseded; refusing a wider fragment keeps the rest of the plan intact.
    """
    raw = struct.pack("<I", value)
    covered = bytes(planned[offset:offset + 4])
    if all(seen[offset:offset + 4]):
        if covered == raw:
            return
        for fragment in citations:
            start = fragment["offset_bytes"]
            length = fragment["length_bytes"]
            if start <= offset < start + length:
                if start != offset or length != 4:
                    raise SystemExit(
                        f"row {row_index}: plan fragment {start}+{length} covers "
                        f"+0x{offset:03X}; refusing to supersede a wider fragment")
        planned[offset:offset + 4] = raw
        citations.append({"offset_bytes": offset, "length_bytes": 4,
                          "component_kind": kind, "component_ref": ref,
                          "superseded_plan_view_index": int.from_bytes(covered, "little")})
        return
    if any(seen[offset:offset + 4]):
        raise SystemExit(f"row {row_index}: partial plan coverage at +0x{offset:03X}; "
                         "refusing to write a view binding")
    planned[offset:offset + 4] = raw
    seen[offset:offset + 4] = b"\x01" * 4
    citations.append({"offset_bytes": offset, "length_bytes": 4,
                      "component_kind": kind, "component_ref": ref})


def _resolve_view_bindings(index: int, source_row: bytes,
                           planned: bytearray, seen: bytearray,
                           citations: list[dict[str, Any]],
                           views: dict[str, Any],
                           extension: dict[str, Any] | None,
                           scope_rows: set[int],
                           demand_models: dict[int, dict[str, Any]],
                           condition_rows: frozenset[int] = frozenset(),
                           ) -> dict[int, dict[str, Any]]:
    """Bind each +0x178/+0x17C view field to one stated target view.

    The binding is either an extension entry (a validated namespaced appended
    row), the sparse plan's byte-exact native index, or unresolved.  Scope rows
    require the namespaced extension: a native row with the same stem is not a
    substitute, so the field stays unresolved until the view producer supplies
    the appended row.
    """
    bindings: dict[int, dict[str, Any]] = {}
    for offset in SEMANTIC_VIEW_FIELDS:
        source_index = struct.unpack_from("<I", source_row, offset)[0]
        if not source_index:
            bindings[offset] = {"offset_bytes": offset, "kind": "empty",
                                "source_view_index": 0, "source_stem": "",
                                "target_view_index": 0, "target_stem": "",
                                "plan_view_index": (struct.unpack_from("<I", planned, offset)[0]
                                                    if seen[offset] else None)}
            continue
        source_stem = views["source"]["stems"].get(source_index)
        if not source_stem:
            raise SystemExit(f"row {index}: source view index {source_index} has no captured stem")
        plan_present = bool(seen[offset])
        plan_value = struct.unpack_from("<I", planned, offset)[0] if plan_present else None
        plan_stem = _target_stem_from_index(views, plan_value) if plan_value is not None else None
        reasons: list[str] = []
        if index in scope_rows:
            reasons.append("scope_requires_namespaced_view")
        if not _exact_view_indices(views, source_stem):
            reasons.append("source_stem_has_no_exact_native_view")
        if plan_value is not None and plan_stem != source_stem:
            reasons.append("plan_view_binding_not_byte_exact")
        if plan_value is None and not _exact_view_indices(views, source_stem):
            reasons.append("plan_view_binding_missing")
        # Only a row the current roots actually reach may widen the producer
        # demand.  An out-of-scope row keeps its recorded reasons and stays
        # blocked when it has no byte-exact plan binding, but it never asks the
        # shared view producer for an asset the root does not reference.
        if reasons and index in scope_rows:
            role = ("appearance_condition" if index in condition_rows
                    else "equipment")
            request = demand_models.setdefault(source_index, {
                "source_view_index": source_index,
                "source_stem": source_stem,
                "target_stem_required": MODEL_VIEW_NAMESPACE_PREFIX + source_stem,
                "source_record_hex": None,
                "requested_by_primary_rows": [],
                "fields": [],
                "demand_reasons": [],
                "requesting_row_roles": {},
            })
            request["requested_by_primary_rows"].append(index)
            request["fields"].append(f"0x{offset:03X}")
            request["requesting_row_roles"][str(index)] = role
            for reason in reasons:
                if reason not in request["demand_reasons"]:
                    request["demand_reasons"].append(reason)

        entry = (extension["by_source"].get(source_index)
                 if extension and source_index in demand_models else None)
        if entry is not None:
            target_view_index = int(entry["target_view_index"])
            _write_view_index(planned, seen, citations, offset, target_view_index, index,
                              "model_view_extension",
                              f"model-view-extension:{source_index}->{target_view_index}")
            bindings[offset] = {
                "offset_bytes": offset, "kind": "explicit_namespaced",
                "source_view_index": source_index, "source_stem": source_stem,
                "target_view_index": target_view_index,
                "target_stem": entry["target_stem"],
                "binding_ref": entry["binding_ref"],
                "manifest_asset": entry["pack_asset"]["target_pack_path"],
                "pack_asset_status": entry["pack_asset"]["status"],
                "model_asset_unmet": entry["pack_asset"]["filename"] is None,
                "superseded_plan_view_index": (
                    plan_value if plan_value is not None and plan_value != target_view_index
                    else None),
            }
            continue
        if index in scope_rows:
            bindings[offset] = {
                "offset_bytes": offset, "kind": "unresolved_scope_binding",
                "source_view_index": source_index, "source_stem": source_stem,
                "target_view_index": None, "target_stem": None,
                "plan_view_index": plan_value, "plan_stem": plan_stem,
                "demand_reasons": reasons,
            }
            continue
        if plan_value is not None and plan_stem == source_stem:
            bindings[offset] = {
                "offset_bytes": offset, "kind": "plan_native_exact",
                "source_view_index": source_index, "source_stem": source_stem,
                "target_view_index": plan_value, "target_stem": source_stem,
            }
            continue
        bindings[offset] = {
            "offset_bytes": offset,
            "kind": "plan_binding_not_byte_exact" if plan_value is not None else "missing_binding",
            "source_view_index": source_index, "source_stem": source_stem,
            "target_view_index": plan_value, "plan_stem": plan_stem,
            "target_stem": None, "demand_reasons": reasons,
        }
    return bindings


def _slot_projections(source_row: bytes, planned: bytearray, seen: bytearray,
                      ammo_map: dict[int, dict[str, Any]],
                      citations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Project the 24 Ammo slots to target (id, parameters) or an exact blocker.

    The same-generation Ammo crosswalk is authoritative over the sparse plan's
    older per-slot binding: the crosswalk id is always written, every
    disagreement is recorded, and a source id the crosswalk does not cover is a
    blocker instead of a plan fallback, because the crosswalk is the document
    the Ammo producer actually builds rows from.
    """
    slots: list[dict[str, Any]] = []
    for slot in range(24):
        base = AMMO_SLOT_RANGE[0] + slot * 12
        source_id = struct.unpack_from("<I", source_row, base)[0]
        if source_id == 0:
            continue
        parameters = planned[base + 4:base + 12]
        if not all(seen[base + 4:base + 12]):
            raise SystemExit(f"row slot {slot}: slot parameters are not planned")
        projected = struct.unpack_from("<I", planned, base)[0] if seen[base] else None
        superseded: int | None = None
        record = ammo_map.get(source_id)
        # The same-generation Ammo crosswalk is authoritative for every active
        # slot.  The sparse plan predates it, so a plan value is never kept as a
        # fallback when the crosswalk has no entry: that id would name an Ammo
        # row the current pack does not emit.
        crosswalk_id, blocker = _ammo_resolution(record)
        if blocker:
            projected = None
        elif crosswalk_id != projected:
            superseded = projected
            struct.pack_into("<I", planned, base, crosswalk_id)
            seen[base:base + 4] = b"\x01" * 4
            citations.append({
                "offset_bytes": base, "length_bytes": 4,
                "component_kind": "ammo_crosswalk_correction",
                "component_ref": f"ammo_id_map:{source_id}->{crosswalk_id}",
                "superseded_plan_value": projected,
            })
            projected = crosswalk_id
        item: dict[str, Any] = {
            "slot_index": slot,
            "source_ammo_id": source_id,
            "target_ammo_id": projected,
            "parameters_hex": (bytes(planned[base + 4:base + 12])).hex(),
        }
        if superseded is not None:
            item["superseded_plan_ammo_id"] = superseded
        if blocker:
            item["blocker"] = blocker
        if record is not None:
            item["crosswalk_status"] = record.get("status")
            item["crosswalk_blocked_reasons"] = record.get("blocked_reasons") or []
        slots.append(item)
    return slots


def _semantic_equivalence(source_row: bytes, host_row: bytes, planned: bytes,
                          seen: bytearray, slots: list[dict[str, Any]],
                          cmbs_names: list[Any], cmsf2_names: list[Any],
                          views: dict[str, Any], classes: dict[str, Any],
                          view_bindings: dict[int, dict[str, Any]],
                          ) -> dict[str, Any]:
    """Decide whether reusing the host row preserves every converted field."""
    differences: list[dict[str, Any]] = []
    unproven: list[dict[str, Any]] = []

    text_checks = []
    for offset, role in SEMANTIC_TEXT_FIELDS:
        source_index = struct.unpack_from("<I", source_row, offset)[0]
        host_index = struct.unpack_from("<I", host_row, offset)[0]
        source_text = _name_text(cmbs_names, source_index)
        host_text = _name_text(cmsf2_names, host_index)
        equal = source_text is not None and source_text == host_text
        text_checks.append({"field": role, "offset_bytes": offset,
                            "source_index": source_index, "source_text": source_text,
                            "target_index": host_index, "target_text": host_text,
                            "equal": equal})
        if not equal:
            differences.append({"field": role,
                                "source": source_text, "target": host_text})

    view_checks = []
    for offset in SEMANTIC_VIEW_FIELDS:
        source_index = struct.unpack_from("<I", source_row, offset)[0]
        host_index = struct.unpack_from("<I", host_row, offset)[0]
        source_stem = views["source"]["stems"].get(source_index, "") if source_index else ""
        host_stem = _target_stem_from_index(views, host_index)
        binding = view_bindings.get(offset) or {}
        intended_stem = binding.get("target_stem")
        item = {"offset_bytes": offset,
                "source_index": source_index, "source_stem": source_stem,
                "binding_kind": binding.get("kind"),
                "intended_target_stem": intended_stem,
                "target_index": host_index, "target_stem": host_stem}
        if intended_stem is not None:
            equal = host_stem is not None and intended_stem == host_stem
            item["equal"] = equal
            if not equal:
                differences.append({
                    "field": f"model_view_0x{offset:03X}",
                    "source_binding": {"kind": binding.get("kind"),
                                       "target_view_index": binding.get("target_view_index"),
                                       "target_stem": intended_stem},
                    "target": {"index": host_index, "stem": host_stem},
                })
        else:
            item["equal"] = False
            reason = ("scope_view_binding_missing"
                      if binding.get("kind") == "unresolved_scope_binding"
                      else "plan_view_binding_not_byte_exact"
                      if binding.get("kind") == "plan_binding_not_byte_exact"
                      else "view_binding_missing")
            unproven.append({"field": f"model_view_0x{offset:03X}",
                             "reason": reason,
                             "source_stem": source_stem,
                             "binding_kind": binding.get("kind")})
        view_checks.append(item)

    class_offset = CLASS_LOOKUP_OFFSET
    source_class = struct.unpack_from("<I", source_row, class_offset)[0]
    host_class = struct.unpack_from("<I", host_row, class_offset)[0]
    source_signature = classes["signatures"]["source"].get(source_class)
    host_signature = classes["signatures"]["target"].get(host_class)
    class_equal = source_signature is not None and source_signature == host_signature
    if source_signature is None:
        unproven.append({"field": "class_lookup_id", "reason": "source_class_id_not_captured",
                         "source_class_id": source_class})
    elif not class_equal:
        differences.append({"field": "class_lookup_id",
                            "source": {"class_id": source_class, "signature": source_signature},
                            "target": {"class_id": host_class, "signature": host_signature}})

    host_slots = []
    for slot in range(24):
        base = AMMO_SLOT_RANGE[0] + slot * 12
        host_id = struct.unpack_from("<I", host_row, base)[0]
        if host_id == 0:
            continue
        host_slots.append({"slot_index": slot, "target_ammo_id": host_id,
                           "parameters_hex": host_row[base + 4:base + 12].hex()})
    ammo_equal = True
    for item in slots:
        if item.get("blocker"):
            ammo_equal = False
            unproven.append({"field": f"ammo_slot_{item['slot_index']}",
                             "reason": item["blocker"],
                             "source_ammo_id": item["source_ammo_id"]})
        elif item["target_ammo_id"] is None:
            ammo_equal = False
            unproven.append({"field": f"ammo_slot_{item['slot_index']}",
                             "reason": "ammo_id_unresolved",
                             "source_ammo_id": item["source_ammo_id"]})
    if [{"slot_index": item["slot_index"], "target_ammo_id": item["target_ammo_id"],
         "parameters_hex": item["parameters_hex"]} for item in slots] != host_slots:
        ammo_equal = False
        differences.append({"field": "ammo_slots",
                            "source_projection": [
                                {"slot_index": item["slot_index"],
                                 "target_ammo_id": item["target_ammo_id"],
                                 "parameters_hex": item["parameters_hex"]}
                                for item in slots],
                            "target": host_slots})

    checked = 0
    mismatches: list[dict[str, Any]] = []
    for offset in range(HOST_STRIDE):
        if _semantic(offset):
            continue
        if not seen[offset]:
            unproven.append({"field": f"byte_0x{offset:03X}",
                             "reason": "field_not_projected_by_sparse_plan"})
            continue
        checked += 1
        if planned[offset] != host_row[offset]:
            mismatches.append({"offset_bytes": offset,
                               "planned_byte": planned[offset],
                               "host_byte": host_row[offset]})
    if mismatches:
        differences.append({"field": "converted_bytes",
                            "mismatches": mismatches})

    verdict = "equivalent" if not differences and not unproven else (
        "different" if differences else "unproven")
    return {
        "verdict": verdict,
        "text": text_checks,
        "model_views": view_checks,
        "class_lookup": {"source_class_id": source_class,
                         "target_class_id": host_class,
                         "source_signature": source_signature,
                         "target_signature": host_signature,
                         "equal": class_equal},
        "ammo_slots": {"equal": ammo_equal, "source_projection": slots,
                       "target_slots": host_slots},
        "converted_bytes": {"checked_bytes": checked, "mismatches": mismatches},
        "differences": differences,
        "unproven": unproven,
    }


def _row_references(row: bytes, slots: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Expose the row's native resource selectors and active Ammo slots."""
    resources = [struct.unpack_from("<I", row, offset)[0]
                 for offset in (0x150, 0x154, 0x158)]
    if slots is None:
        projected = []
        for slot in range(24):
            base = AMMO_SLOT_RANGE[0] + slot * 12
            ammo_id = struct.unpack_from("<I", row, base)[0]
            if ammo_id == 0:
                continue
            projected.append({
                "slot_index": slot,
                "ammo_id": ammo_id,
                "parameter_0_hex": row[base + 4:base + 8].hex(),
                "parameter_1_hex": row[base + 8:base + 12].hex(),
            })
        return {"resource_selectors": resources, "active_ammo_slots": projected}
    return {
        "resource_selectors": resources,
        "active_ammo_slots": [{
            "slot_index": item["slot_index"],
            "ammo_id": item["target_ammo_id"],
            "parameter_0_hex": item["parameters_hex"][:8],
            "parameter_1_hex": item["parameters_hex"][8:],
        } for item in slots],
    }


def _primary_slot_demand(source_rows: list[bytes], scope_rows: list[int],
                         ammo_map: dict[int, dict[str, Any]]) -> dict[str, Any]:
    """Root demand on the Ammo producer: every active slot of every scope row.

    A scope row is reached by the current root (a D38/D40 request, a class-1
    station descriptor the packed vehicles reference, or a root appearance
    condition), so its Ammo slots are part of the root's real demand.  The
    document lists the source id and slot parameters, plus the host id the
    current same-generation crosswalk already resolves; a missing id is
    reported as unresolved instead of being dropped.  Rows outside the scope
    are not projected here, so a family-wide source table cannot widen the
    Ammo request.
    """
    entries: list[dict[str, Any]] = []
    ids: set[int] = set()
    resolved: set[int] = set()
    for index in scope_rows:
        row = source_rows[index]
        slots: list[dict[str, Any]] = []
        for slot in range(24):
            base = AMMO_SLOT_RANGE[0] + slot * 12
            ammo_id = struct.unpack_from("<I", row, base)[0]
            if not ammo_id:
                continue
            host_id, blocker = _ammo_resolution(ammo_map.get(ammo_id))
            item: dict[str, Any] = {
                "slot_index": slot,
                "source_ammo_id": ammo_id,
                "target_ammo_id": host_id,
                "parameters_hex": row[base + 4:base + 12].hex(),
            }
            if blocker is not None:
                item["blocker"] = blocker
            else:
                resolved.add(ammo_id)
            ids.add(ammo_id)
            slots.append(item)
        entries.append({
            "source_primary_index": index,
            "source_persistent_key": struct.unpack_from("<I", row, 4)[0],
            "slots": slots,
        })
    return {
        "rows": entries,
        "required_source_ammo_ids": sorted(ids),
        "resolved_source_ammo_ids": sorted(resolved),
        "unresolved_source_ammo_ids": sorted(ids - resolved),
        "rule": ("the Ammo producer must map every required source id to a host Ammo id "
                 "(native row reuse or shadow row) for the same root scope/run; slot "
                 "parameters are copied from the captured source slot"),
    }


def _assembly_blockers(seen: bytearray, explained: set[int] | None = None,
                       allowed_zero: set[int] | None = None) -> list[dict[str, Any]]:
    """Every byte not supplied by the plan is an unconverted field.

    ``explained`` holds offsets a more specific blocker already covers (an Ammo
    slot id with its source id, for instance), so they are not double-reported.
    """
    missing = {offset for offset in range(HOST_STRIDE) if not seen[offset]}
    for group in (explained, allowed_zero):
        if group:
            missing -= group
    if not missing:
        return []
    # 0x188 and 0x1C8 are planned in every row (class_codes / completion), so an
    # uncovered byte there is a plan regression rather than a zero-carry case.
    grouped: dict[str, set[int]] = {}
    for offset in missing:
        grouped.setdefault(_block_reason(offset), set()).add(offset)
    return [{"reason": reason, "ranges": _ranges_of(offsets)}
            for reason, offsets in sorted(grouped.items())]


def _allocation_order(records: list[dict[str, Any]],
                      priority_source_indices: list[int] | None) -> list[int]:
    """Order source rows for private-ordinal allocation, not for output.

    The host class-1 factory can select exactly one appended row directly: the
    first one, logical ordinal 0x76 (118).  Aliased selectors 0x77..0x84 all
    resolve to existing rows, so a row that a packed vehicle really reaches must
    be allocated first.  Callers pass those source indices in
    ``priority_source_indices``; every other row keeps source order behind them.
    """
    order = [index for index in range(len(records))]
    if not priority_source_indices:
        return order
    seen: set[int] = set()
    front: list[int] = []
    for index in priority_source_indices:
        if type(index) is not int or not 0 <= index < len(records):
            raise SystemExit(f"priority source index {index!r} is outside the 56 captured rows")
        if index in seen:
            continue
        seen.add(index)
        front.append(index)
    return front + [index for index in order if index not in seen]


def _validate_loader_rows_document(document: dict[str, Any],
                                   first_private_ordinal: int = FIRST_PRIVATE_ORDINAL) -> None:
    """Mirror the C++ loader checks so a rows document is never emitted invalid.

    PakLoader::LoadPrimaryNativeRows and ShadowTable::PreparePrimaryRows require
    this exact schema, a 512-byte stride, complete_host_records=true, exactly the
    host_persistent_key/raw_hex pair per row, a 512-byte raw row, a key in
    [1, 0x7FFF] matching the row's +4 DWORD, unique keys, and the row's +0 DWORD
    equal to the appended ordinal.
    """
    if document.get("schema") != "aio.primary-native-rows.v1":
        raise SystemExit("rows document schema is not aio.primary-native-rows.v1")
    if int(document.get("host_row_stride_bytes", -1)) != HOST_STRIDE:
        raise SystemExit("rows document stride is not 512")
    if document.get("complete_host_records") is not True:
        raise SystemExit("rows document must declare complete_host_records=true")
    keys: set[int] = set()
    for position, entry in enumerate(document.get("rows") or []):
        if set(entry) != {"host_persistent_key", "raw_hex"}:
            raise SystemExit(f"rows document entry {position} has unexpected fields")
        key = entry["host_persistent_key"]
        raw = bytes.fromhex(entry["raw_hex"])
        if type(key) is not int or not 1 <= key <= MAX_SIGNED_PRIMARY_KEY:
            raise SystemExit(f"rows document entry {position} key is outside [1, 0x7FFF]")
        if len(raw) != HOST_STRIDE:
            raise SystemExit(f"rows document entry {position} is not 512 bytes")
        if struct.unpack_from("<I", raw, 4)[0] != key:
            raise SystemExit(f"rows document entry {position} key disagrees with row +4")
        if struct.unpack_from("<I", raw, 0)[0] != first_private_ordinal + position:
            raise SystemExit(f"rows document entry {position} ordinal is not the appended ordinal")
        if key in keys:
            raise SystemExit(f"rows document entry {position} duplicates key {key}")
        keys.add(key)


def _allocate_private_key(taken: set[int], source_key: int) -> int:
    """Pick a deterministic free signed-16-bit key for a private row."""
    for candidate in range(MAX_SIGNED_PRIMARY_KEY, 0, -1):
        if candidate not in taken and candidate != source_key:
            return candidate
    raise SystemExit("no free signed-16-bit primary key remains")


def _selector_fields(ordinal: int, private: bool) -> dict[str, Any]:
    """Expose the three distinct numbers a consumer must not confuse.

    ``target_selector_input`` is the physical row the HeavyGun object stores at
    +0x5C and therefore the value the appearance condition list must compare
    against (the condition vtable+0x2C returns +0x5C).  ``target_reference_value``
    is what a class-1 descriptor payload or a D38 weapon reference carries: the
    same number for native rows, a reserved private tag for private rows, which
    the resolver maps to the physical row before the factory runs.
    """
    if not private:
        reachable = ordinal <= HOST_DIRECT_ORDINAL_MAX
        return {
            "target_selector_input": ordinal,
            "target_condition_value": ordinal,
            "target_reference_value": ordinal,
            "selector_reachability": ("native_direct_payload" if reachable
                                      else "native_alias_or_variant_chain"),
            "requires_selector_resolver": False,
        }
    # Tag 0x8000 always maps to the first appended ordinal of the whole runtime
    # table (118 = READER_OBSERVED_NATIVE_PRIMARY_ROWS), never to a per-pack
    # start: two packs that each anchored at their own first ordinal would
    # allocate the same tags.
    tag = PRIVATE_REFERENCE_FIRST + (ordinal - FIRST_PRIVATE_ORDINAL)
    return {
        # A private row is never a legal *input*: the payload carrier holds the
        # tag, and only the resolver turns it into the physical row.  Consumers
        # that compare an object against its condition take
        # target_condition_value (what the HeavyGun object stores at +0x5C).
        "target_selector_input": None,
        "target_condition_value": ordinal,
        "target_reference_value": tag,
        "selector_reachability": "private_row_requires_selector_resolver",
        "requires_selector_resolver": True,
    }


def build_documents(repo_root: Path, source_native: Path, target_native: Path,
                    sparse_plans: Path,
                    station_descriptors: Path | None = None,
                    priority_source_indices: list[int] | None = None,
                    ammo_id_map: Path | None = None,
                    name_views: Path | None = None,
                    model_view_extension: Path | None = None,
                    first_private_ordinal: int = FIRST_PRIVATE_ORDINAL,
                    scope_primary_requests: list[Path] | None = None,
                    scope_appearance_conditions: list[Path] | None = None,
                    scope_source_indices: list[int] | None = None,
                    pack_asset_index: Path | None = None,
                    scope_closures: list[Path] | None = None,
                    scope_personnel_rows: list[Path] | None = None) -> dict[str, Any]:
    if first_private_ordinal < HOST_READER_ROWS:
        raise SystemExit("first private ordinal cannot precede the native reader rows")
    source_rows = _load_rows(source_native, SOURCE_STRIDE, 56, "CMBS primary")
    host_rows = _load_rows(target_native, HOST_STRIDE, HOST_READER_ROWS, "CMSF2 primary")
    plan = _read_json(sparse_plans)
    records = plan.get("records")
    if not isinstance(records, list) or len(records) != 56:
        raise SystemExit("sparse plan must hold the 56 captured source records")

    data_dir = sparse_plans.parent / "data"
    durable_views = repo_root / "analysis" / "primary_model_name_views_cmbs_cmsf2.json"
    name_views_path = name_views or (durable_views if durable_views.is_file()
                                     else data_dir / "primary_model_name_views.json")
    scalar_path = data_dir / "native_primary_scalar_field_bindings.json"
    if ammo_id_map is None:
        raise SystemExit("--ammo-id-map is required: pass the Ammo report produced for this "
                         "root scope; no cached crosswalk fallback is used")
    ammo_path = ammo_id_map
    views = _load_name_views(name_views_path)
    classes = _load_class_signatures(_read_json(scalar_path))
    ammo_map = _load_ammo_map(ammo_path)
    extension = (_load_model_view_extension(model_view_extension, views, pack_asset_index)
                 if model_view_extension else None)
    scope = _collect_scope_rows(station_descriptors, scope_primary_requests,
                                scope_appearance_conditions, scope_source_indices,
                                scope_closures, scope_personnel_rows)
    scope_rows = set(scope["rows"])

    cmbs_names = _read_json(repo_root / "db" / "dictionaries" / "cmbs_names.json")
    cmsf2_names = _read_json(repo_root / "db" / "dictionaries" / "cmsf2_names.json")

    host_key_to_ordinal: dict[int, int] = {}
    for ordinal, row in enumerate(host_rows):
        if struct.unpack_from("<I", row, 0)[0] != ordinal:
            raise SystemExit(f"host primary row {ordinal} does not carry its own ordinal at +0")
        key = struct.unpack_from("<I", row, 4)[0]
        if key in host_key_to_ordinal:
            raise SystemExit(f"duplicate host primary key {key}")
        host_key_to_ordinal[key] = ordinal

    observed_0x188 = {
        "source": sorted({row[CLASS_CODE_OFFSET] for row in source_rows}),
        "target": sorted({row[CLASS_CODE_OFFSET] for row in host_rows}),
    }
    # +0x1C8 is a single data byte with two captured source read sites inside the
    # Gun class: the vtable slot CMBS FUN_005bf540 (+0xE0) returns true only when
    # its first condition (vtable+0xF8 = row+0x180 nonzero with a positive index)
    # holds and the row byte is nonzero, and the +0x158 getter FUN_005bf380 reads
    # it on its ordered-equal branch (row+0x1B8 == 0.0f).  For source row 47 the
    # composed +0xE0 predicate evaluates true.  The host exposes neither path: the
    # host method at the same vtable slot (+0xE0) is the class's shared
    # constant-zero thunk (FUN_004736a0: XOR AL,AL / RET, also installed at +0x4C,
    # +0x80, +0x8C, +0xCC, +0x16C, +0x170, +0x17C, +0x180, +0x18C), its +0x158
    # getter FUN_005b9120 has no +0x1C8 read, and a whole-program instruction scan
    # finds no reference to the folded row address 0x00bf3f08 and no byte-width
    # [reg+0x1C8] access.  That bounds the host read to the captured instruction
    # text; a pointer precomputed elsewhere and offset-truncated is not excluded.
    # The byte is therefore carried as data with no behavioural claim: it is never
    # zero-filled and never parsed.  Host rows 109/110 (keys 138/131) happen to
    # carry 1, but that value is unread on the host too, so it is not evidence that
    # the source capability was ported.
    observed_0x1C8 = {
        "source": sorted({row[CAPABILITY_OFFSET] for row in source_rows}),
        "target": sorted({row[CAPABILITY_OFFSET] for row in host_rows}),
    }

    host_padding_zero = all(row[offset] == 0 for row in host_rows
                            for start, length in PADDING_RANGES
                            for offset in range(start, start + length))
    source_padding_zero = all(row[offset] == 0 for row in source_rows
                              for start, length in PADDING_RANGES
                              for offset in range(start, start + length))
    if not (host_padding_zero and source_padding_zero):
        raise SystemExit("allocator padding ranges are not uniformly zero; refusing to assume them")

    demand_models: dict[int, dict[str, Any]] = {}
    demand_ammo: dict[int, dict[str, Any]] = {}

    rows_by_index: dict[int, dict[str, Any]] = {}
    complete_private: list[dict[str, Any]] = []
    for index in _allocation_order(records, priority_source_indices):
        record = records[index]
        if int(record.get("source_primary_index", -1)) != index:
            raise SystemExit(f"sparse plan record {index} carries a different source index")
        source_row = source_rows[index]
        key = struct.unpack_from("<I", source_row, 4)[0]
        declared_key = int(record.get("source_reader_key_u32", -1))
        if key != declared_key:
            raise SystemExit(f"row {index}: sparse plan key {declared_key} != captured key {key}")
        name_index = struct.unpack_from("<I", source_row, 0x0C)[0]
        category_index = struct.unpack_from("<I", source_row, 0x14)[0]

        planned, seen, citations = _fragments(record, index)
        for offset in range(HOST_STRIDE):
            if _in_ranges(offset, PADDING_RANGES) or offset < 8:
                seen[offset] = 1
        for fragment in citations:
            for offset in range(fragment["offset_bytes"],
                                fragment["offset_bytes"] + fragment["length_bytes"]):
                seen[offset] = 1

        slots = _slot_projections(source_row, planned, seen, ammo_map, citations)
        for item in slots:
            if item.get("blocker"):
                demand_ammo.setdefault(item["source_ammo_id"], {
                    "source_ammo_id": item["source_ammo_id"],
                    "blocker": item["blocker"],
                    "primary_rows": [],
                })["primary_rows"].append(index)

        # Each view field binds to exactly one target view: a validated
        # namespaced extension row, a byte-exact native plan index, or nothing.
        # Scope rows never fall back to a native row with the same stem.
        view_bindings = _resolve_view_bindings(
            index, source_row, planned, seen, citations, views,
            extension, scope_rows, demand_models,
            condition_rows=frozenset(scope.get("appearance_condition_rows") or ()))

        entry: dict[str, Any] = {
            "source_primary_index": index,
            "source_persistent_key": key,
            "source_primary_display_name": _name_text(cmbs_names, name_index),
            "source_primary_category_text": _name_text(cmbs_names, category_index),
            "source_capture_stage": "static_image_row_not_effective_initialization",
            "source_gate_byte_at_0x180": source_row[0x180],
            "planned_bytes": sum(fragment["length_bytes"] for fragment in citations),
            "fragment_refs": citations[:8],
            "source_ammo_slots": _row_references(source_row)["active_ammo_slots"],
            "model_view_bindings": [view_bindings[offset] for offset in SEMANTIC_VIEW_FIELDS],
        }
        if index == 0 or key == 0:
            entry["resolution"] = "sentinel_not_a_weapon"
            rows_by_index[index] = entry
            continue

        if key in host_key_to_ordinal:
            ordinal = host_key_to_ordinal[key]
            host_row = host_rows[ordinal]
            equivalence = _semantic_equivalence(source_row, host_row, planned, seen, slots,
                                                cmbs_names, cmsf2_names, views, classes,
                                                view_bindings)
            host_name_index = struct.unpack_from("<I", host_row, 0x0C)[0]
            host_category_index = struct.unpack_from("<I", host_row, 0x14)[0]
            entry.update({
                "target": {
                    "kind": "host_native_row",
                    "target_primary_ordinal": ordinal,
                    "target_persistent_key": struct.unpack_from("<I", host_row, 4)[0],
                    "host_row_sha256": hashlib.sha256(host_row).hexdigest(),
                    "host_row_raw_hex": host_row.hex(),
                },
                "target_display_name": _name_text(cmsf2_names, host_name_index),
                "target_category_text": _name_text(cmsf2_names, host_category_index),
                "alias_evidence": {
                    "source_payload_rule": ("payload <= 0x38 selects the captured source ordinal directly; "
                                            "0x39..0x3E use the source remap table; >= 0x3F use the source variant chain"),
                    "target_payload_rule": ("payload <= 0x76 selects the captured host ordinal directly; "
                                            "0x77..0x84 alias existing host rows; >= 0x85 use the host variant chain"),
                    "target_payload_ordinal": ordinal if ordinal <= HOST_DIRECT_ORDINAL_MAX else None,
                    "target_gate_byte_offset": 0x180,
                    "target_gate_byte": host_row[0x180],
                    "source_gate_byte": source_row[0x180],
                    "gate_bytes_equal": host_row[0x180] == source_row[0x180],
                },
                "identity_evidence": equivalence,
                "target_references": _row_references(host_row),
                "title_local_fields": [{"offset_bytes": start, "length_bytes": 4,
                                        "role": role}
                                       for start, role in SEMANTIC_TEXT_FIELDS],
                "source_gate_byte_at_0x180": source_row[0x180],
            })
            if equivalence["verdict"] == "equivalent":
                entry["resolution"] = "host_native_row"
                entry.update(_selector_fields(ordinal, private=False))
                rows_by_index[index] = entry
                continue
            # The host row claims the same key but does not behave the same: the
            # source values must survive in a private row, so this row continues
            # into the private path below with the rejection recorded.
            entry["host_row_rejection"] = {
                "reason": "host_row_not_equivalent_to_converted_source_row",
                "target_primary_ordinal": ordinal,
                "differences": equivalence["differences"],
                "unproven": equivalence["unproven"],
            }
            entry.pop("target", None)
            entry.pop("target_display_name", None)
            entry.pop("target_category_text", None)

        # Only a source primary row this run's closure actually reaches may be
        # appended as a private row.  Emitting a row the roots never reach would
        # bake its model view into an appended row, and the loader requires an
        # appended primary row's +0x178 to be a shared-union index -- never a
        # native host index the roots did not ask the view producer to alias.
        if index not in scope_rows:
            entry.update({
                "resolution": "blocked_incomplete_private_row",
                "blocked_reasons": [{
                    "reason": "out_of_scope_not_reached",
                    "detail": ("the root closure does not reach this source primary row; it is "
                               "reported but never emitted as a private row, so its model view is "
                               "not demanded and no native view index is baked into an appended row"),
                }],
            })
            rows_by_index[index] = entry
            continue

        # No host key: the row is a private-row candidate.  It is complete only
        # when every byte not supplied by the plan is justified, every Ammo slot
        # resolves, and no source-only capability is claimed as preserved.  A
        # capability byte the target table itself carries is copied verbatim
        # with value-carry-only provenance; the capability stays unclaimed.
        # An inactive slot word is the captured absence value (0), so an
        # unplanned zero there carries no claim and needs no converter.
        inactive_slot_words = {
            offset for slot in range(24)
            if struct.unpack_from("<I", source_row, AMMO_SLOT_RANGE[0] + slot * 12)[0] == 0
            for offset in range(AMMO_SLOT_RANGE[0] + slot * 12,
                                AMMO_SLOT_RANGE[0] + slot * 12 + 4)}
        blockers = _assembly_blockers(
            seen,
            {offset for item in slots
             if item.get("blocker") or item["target_ammo_id"] is None
             for offset in range(AMMO_SLOT_RANGE[0] + item["slot_index"] * 12,
                                 AMMO_SLOT_RANGE[0] + item["slot_index"] * 12 + 4)}
            | {offset for view_offset in SEMANTIC_VIEW_FIELDS if not seen[view_offset]
               for offset in range(view_offset, view_offset + 4)},
            inactive_slot_words)
        class_code_value = source_row[CLASS_CODE_OFFSET]
        if class_code_value != 0 and class_code_value not in observed_0x188["target"]:
            blockers.append({
                "reason": "field_0x188_value_not_representable_in_target",
                "ranges": [{"offset_bytes": CLASS_CODE_OFFSET, "length_bytes": 4}],
                "source_value": class_code_value,
                "target_observed_values": observed_0x188["target"],
                "evidence": ("the field is accessor-readable in both titles (CMBS 0x005bdd77, "
                             "CMSF2 FUN_005b7bd0 returns &row+0x188); the target never carries this "
                             "value, so it cannot be represented"),
            })
        capability_value = source_row[CAPABILITY_OFFSET]
        if capability_value != 0 and capability_value not in observed_0x1C8["target"]:
            blockers.append({
                "reason": "source_only_capability_without_target_consumer",
                "ranges": [{"offset_bytes": CAPABILITY_OFFSET, "length_bytes": 4}],
                "source_value": capability_value,
                "target_observed_values": observed_0x1C8["target"],
                "evidence": ("CMBS FUN_005bf540 vtable slot (+0xE0) reads this byte after its "
                             "vtable+0xF8 gate; the host slot is the class's shared constant-zero "
                             "thunk (FUN_004736a0) and the host +0x158 getter FUN_005b9120 has no "
                             "+0x1C8 read, and a whole-program instruction scan finds no reference "
                             "to the folded row address 0x00bf3f08 and no byte-width [reg+0x1C8] "
                             "access, so no captured host instruction consumes this value.  The "
                             "byte is carried as data and the capability stays unclaimed; the value "
                             "is not evidence that the source behaviour was ported"),
            })
        for item in slots:
            if item.get("blocker") or item["target_ammo_id"] is None:
                blockers.append({
                    "reason": "ammo_slot_id_unmapped",
                    "ranges": [{"offset_bytes": AMMO_SLOT_RANGE[0] + item["slot_index"] * 12,
                                "length_bytes": 4}],
                    "slot_index": item["slot_index"],
                    "source_ammo_id": item["source_ammo_id"],
                    "blocker": item.get("blocker") or "ammo_id_unresolved",
                })
        for offset in SEMANTIC_VIEW_FIELDS:
            binding = view_bindings[offset]
            if not binding.get("source_view_index"):
                if binding.get("plan_view_index") not in (None, 0):
                    blockers.append({
                        "reason": "plan_view_without_source_view",
                        "ranges": [{"offset_bytes": offset, "length_bytes": 4}],
                        "plan_view_index": binding["plan_view_index"],
                    })
                continue
            if binding.get("target_stem") is not None:
                continue
            blockers.append({
                "reason": "model_name_view_index_unmapped",
                "ranges": [{"offset_bytes": offset, "length_bytes": 4}],
                "source_view_index": binding["source_view_index"],
                "source_stem": binding["source_stem"],
                "binding_kind": binding.get("kind"),
                "demand_reasons": binding.get("demand_reasons") or [],
            })
        entry.update({"model_view_requests": [
            {"source_view_index": view_bindings[offset]["source_view_index"],
             "source_stem": view_bindings[offset]["source_stem"],
             "offset_bytes": offset,
             "binding_kind": view_bindings[offset].get("kind"),
             "demand_reasons": view_bindings[offset].get("demand_reasons") or []}
            for offset in SEMANTIC_VIEW_FIELDS
            if view_bindings[offset].get("source_view_index")
            and view_bindings[offset].get("target_stem") is None
        ]})
        if blockers:
            entry.update({"resolution": "blocked_incomplete_private_row",
                          "blocked_reasons": blockers})
            rows_by_index[index] = entry
            continue

        if key > MAX_SIGNED_PRIMARY_KEY:
            entry.update({"resolution": "blocked_incomplete_private_row",
                          "blocked_reasons": [{"reason": "persistent_key_outside_signed16_domain",
                                               "ranges": [{"offset_bytes": 4, "length_bytes": 4}]}]})
            rows_by_index[index] = entry
            continue

        private_ordinal = first_private_ordinal + len(complete_private)
        if key in host_key_to_ordinal:
            # The loader matches private keys against the host table first, so a
            # duplicate would shadow the appended row.  Allocate a fresh key in
            # the signed-16-bit domain; every reference carrier must use
            # target_persistent_key from this binding.
            remapped = _allocate_private_key(set(host_key_to_ordinal) |
                                             {entry_["target"]["target_persistent_key"]
                                              for entry_ in complete_private}, key)
            entry["key_remap"] = {
                "source_persistent_key": key,
                "target_persistent_key": remapped,
                "reason": ("the source key already exists in the host table, so a private row "
                           "that kept it would be shadowed by the host row in the reader scan"),
                "consumer_rule": "references carry target_persistent_key, not source_persistent_key",
            }
            key = remapped

        row = bytearray(planned)
        struct.pack_into("<I", row, 0, private_ordinal)
        struct.pack_into("<I", row, 4, key)
        assert len(row) == HOST_STRIDE
        selector = _selector_fields(private_ordinal, private=True)
        entry.update({
            "resolution": "private_row_complete",
            "target": {
                "kind": "private_row",
                "logical_ordinal": private_ordinal,
                "target_primary_ordinal": private_ordinal,
                "target_persistent_key": key,
                "payload_ordinal": selector["target_reference_value"],
                "payload_reachable": True,
                "payload_blocked_reason": None,
                "target_gate_byte_offset": 0x180,
                "target_gate_byte": row[0x180],
                "row_sha256": hashlib.sha256(row).hexdigest(),
                "raw_hex": row.hex(),
                "ordinal_note": "loader rewrites +0 with the appended ordinal; value equals it here",
            },
            "target_references": _row_references(bytes(row), slots),
            "field_provenance": {
                "ammo_slots": [{"slot_index": item["slot_index"],
                                "source_ammo_id": item["source_ammo_id"],
                                "target_ammo_id": item["target_ammo_id"],
                                "crosswalk_status": item.get("crosswalk_status"),
                                "superseded_plan_ammo_id": item.get("superseded_plan_ammo_id")}
                               for item in slots],
                "class_lookup": {
                    "class_id": struct.unpack_from("<I", row, CLASS_LOOKUP_OFFSET)[0],
                    "consumer_signature": classes["signatures"]["source"].get(
                        struct.unpack_from("<I", row, CLASS_LOOKUP_OFFSET)[0]),
                    "rule": "carried verbatim; the captured +0x168 consumer signature is "
                            "identical for this id in both titles",
                },
                "class_code_0x188": {
                    "value": row[CLASS_CODE_OFFSET],
                    "observed_values": observed_0x188,
                    "rule": ("readable through a virtual accessor in both titles (CMBS 0x005bdd77, "
                             "CMSF2 FUN_005b7bd0 returns &row+0x188); the value is carried because "
                             "the target table itself carries this exact value, but the comparison "
                             "rule of its consumers is not captured, so no behavioural claim beyond "
                             "value carry is made"),
                    "not_claimed": "consumer equivalence of the +0x188 value",
                },
                "capability_0x1C8": {
                    "value": row[CAPABILITY_OFFSET],
                    "observed_values": observed_0x1C8,
                    "rule": ("carried verbatim from the source row when the host table itself "
                             "carries that value.  The two captured source read sites are Gun "
                             "vtable slot +0xE0 (CMBS FUN_005bf540, which also requires "
                             "vtable+0xF8, i.e. a positive index and row+0x180 nonzero) and the "
                             "+0x158 getter FUN_005bf380, which reads it only on its "
                             "row+0x1B8 == 0.0f branch.  The host +0xE0 cell is the class's "
                             "shared constant-zero thunk (FUN_004736a0, also installed at "
                             "+0x4C/+0x80/+0x8C/+0xCC/+0x16C...+0x18C) and the host +0x158 "
                             "getter FUN_005b9120 has no +0x1C8 read, so the native host "
                             "consumes nothing.  The ported consumer is "
                             "aio/middleware/src/gun_primary_capability.cpp: it repoints only the "
                             "+0xE0 and +0x158 cells of the two Gun vtables, applies the source "
                             "predicate and +0x154 dispatch to appended rows only (ordinal >= "
                             "118), and keeps every native row 0..117 on the captured host "
                             "behaviour.  That consumer is not evidence for any other field, and "
                             "it does not change the byte: the row still carries the converted "
                             "source value verbatim"),
                    "consumer": {
                        "module": "aio/middleware/src/gun_primary_capability.cpp",
                        "cells": ["vtable+0xE0 (base and derived Gun vtables)",
                                  "vtable+0x158 (base and derived Gun vtables)"],
                        "scope": "appended private primary rows only (ordinal >= 118)",
                        "native_rows": "unchanged 0..117, including the host's own flagged rows "
                                       "109/110",
                        "not_claimed": ("that the host's native rows ever carried this "
                                        "capability, or that any consumer beyond these four "
                                        "vtable cells reads +0x1C8"),
                    },
                },
                "model_views": [
                    {"offset_bytes": offset,
                     "binding_kind": view_bindings[offset].get("kind"),
                     "source_view_index": view_bindings[offset].get("source_view_index"),
                     "source_stem": view_bindings[offset].get("source_stem"),
                     "target_view_index": struct.unpack_from("<I", row, offset)[0],
                     "target_stem": view_bindings[offset].get("target_stem"),
                     "binding_ref": view_bindings[offset].get("binding_ref"),
                     "manifest_asset": view_bindings[offset].get("manifest_asset"),
                     "pack_asset_status": view_bindings[offset].get("pack_asset_status"),
                     "model_asset_unmet": view_bindings[offset].get("model_asset_unmet"),
                     "superseded_plan_view_index":
                         view_bindings[offset].get("superseded_plan_view_index")}
                    for offset in SEMANTIC_VIEW_FIELDS],
                "text": [
                    {"field": role, "offset_bytes": offset,
                     "prepared_target_index": struct.unpack_from("<I", row, offset)[0],
                     "static_target_text": _name_text(cmsf2_names,
                                                      struct.unpack_from("<I", row, offset)[0]),
                     "expected_text": _name_text(cmbs_names,
                                                 struct.unpack_from("<I", source_row, offset)[0]),
                     "rule": ("the prepared index is resolved by the Name projection that appends "
                              "the source text to the target dictionary; a None static text here "
                              "means the index is a prepared entry, not a dropped name")}
                    for offset, role in SEMANTIC_TEXT_FIELDS],
            },
            **selector,
        })
        complete_private.append(entry)
        rows_by_index[index] = entry

    rows = [rows_by_index[index] for index in range(len(records))]

    # Private ordinals are assigned in allocation order; verify the row's
    # embedded ordinal/key agree with the file position the loader will use.
    rows_document = {
        "schema": "aio.primary-native-rows.v1",
        "host_row_stride_bytes": HOST_STRIDE,
        "complete_host_records": True,
        "rows": [{"host_persistent_key": entry["target"]["target_persistent_key"],
                  "raw_hex": entry["target"]["raw_hex"]}
                 for entry in complete_private],
    }
    for position, private in enumerate(complete_private):
        expected = first_private_ordinal + position
        if private["target"]["logical_ordinal"] != expected:
            raise SystemExit("private ordinal assignment is not contiguous")
    _validate_loader_rows_document(rows_document, first_private_ordinal)

    for request in demand_models.values():
        request["source_record_hex"] = views["source"]["raw_hex"].get(request["source_view_index"])
        request["source_metadata_dwords"] = list(struct.unpack_from(
            "<III", _source_view_record(views, request["source_view_index"]), 0x20))
        request["requested_by_primary_rows"] = sorted(set(request["requested_by_primary_rows"]))
        request["fields"] = sorted(set(request["fields"]))
        request["demand_reasons"] = sorted(set(request["demand_reasons"]))
        roles = set((request.get("requesting_row_roles") or {}).values())
        # Unknown/absent roles keep the conservative equipment role: an
        # unclassified request must not lose its required-asset status.
        request["demand_role"] = (
            "appearance_condition" if roles == {"appearance_condition"}
            else "equipment")
    for item in demand_ammo.values():
        item["primary_rows"] = sorted(set(item["primary_rows"]))

    if extension is not None:
        demanded = set(demand_models)
        supplied = set(extension["by_source"])
        missing = sorted(demanded - supplied)
        extra = sorted(supplied - demanded)
        for source_index in sorted(demanded & supplied):
            supplied_entry = extension["by_source"][source_index]
            request = demand_models[source_index]
            if supplied_entry["source_stem"] != request["source_stem"]:
                raise SystemExit(f"model-view extension source view {source_index} stem disagrees "
                                 "with the demand record")
            for field in request["fields"]:
                if field not in supplied_entry["fields"]:
                    raise SystemExit(f"model-view extension source view {source_index} does not "
                                     f"cover demanded field {field}")
        # A missing entry is an incomplete view set, not a licence to borrow a
        # native row: the affected rows stay blocked and the gap is recorded.
        # A supplied entry that no row demanded is still validated against its
        # captured source record above; it is recorded, never silently used to
        # rewrite a field no row asked for.
        extension_report: dict[str, Any] | None = {
            "schema": extension["doc"]["schema"],
            "path": extension["path"],
            "entries": len(extension["by_source"]),
            "append_start_index": NATIVE_NAME_VIEW_ROWS,
            "native_row_count": NATIVE_NAME_VIEW_ROWS,
            "target_view_indices": sorted(extension["by_target"]),
            "target_stems": [extension["by_target"][index]["target_stem"]
                             for index in sorted(extension["by_target"])],
            "pack_asset_index": extension["pack_asset_index"],
            "demand_coverage": {
                "demanded_source_view_indices": sorted(demanded),
                "missing_source_view_indices": missing,
                "undemanded_source_view_indices": extra,
            },
            "assets_present": sum(1 for item in extension["by_source"].values()
                                  if item["pack_asset"]["filename"]),
            "assets_absent": sum(1 for item in extension["by_source"].values()
                                 if not item["pack_asset"]["filename"]),
            "absent_asset_statuses": sorted({item["pack_asset"]["status"]
                                             for item in extension["by_source"].values()
                                             if not item["pack_asset"]["filename"]}),
        }
    else:
        extension_report = None

    unmet_assets = sorted(
        ({"source_view_index": item["source_view_index"],
          "source_stem": item["source_stem"],
          "target_stem": item["target_stem"],
          "status": item["pack_asset"]["status"]}
         for item in (extension["by_source"].values() if extension is not None else [])
         if not item["pack_asset"]["filename"]),
        key=lambda item: item["source_view_index"])

    slot_demand = _primary_slot_demand(source_rows, scope["rows"], ammo_map)
    scope_ammo_unresolved: dict[int, dict[str, Any]] = {}
    for demand_row in slot_demand["rows"]:
        for demand_slot in demand_row["slots"]:
            if not demand_slot.get("blocker"):
                continue
            refusal = scope_ammo_unresolved.setdefault(demand_slot["source_ammo_id"], {
                "source_ammo_id": demand_slot["source_ammo_id"],
                "blocker": demand_slot["blocker"],
                "primary_rows": [],
            })
            refusal["primary_rows"].append(demand_row["source_primary_index"])
    for refusal in scope_ammo_unresolved.values():
        refusal["primary_rows"] = sorted(set(refusal["primary_rows"]))

    scope_resolution_counts: dict[str, int] = {}
    scope_blocked_reason_counts: dict[str, int] = {}
    scope_namespace_index_rows: list[int] = []
    scope_unsupported_capability_rows: list[int] = []
    scope_missing_binding: list[int] = []
    for index in scope["rows"]:
        entry = rows_by_index.get(index)
        if entry is None:
            scope_missing_binding.append(index)
            continue
        resolution = str(entry["resolution"])
        scope_resolution_counts[resolution] = scope_resolution_counts.get(resolution, 0) + 1
        reasons = [blocked.get("reason") for blocked in entry.get("blocked_reasons") or []]
        for reason in reasons:
            scope_blocked_reason_counts[reason] = scope_blocked_reason_counts.get(reason, 0) + 1
        if set(reasons) & NAMESPACE_INDEX_REASONS:
            scope_namespace_index_rows.append(index)
        if "source_only_capability_without_target_consumer" in reasons:
            scope_unsupported_capability_rows.append(index)
    all_namespace_index_rows: list[int] = []
    all_capability_rows: list[int] = []
    all_ammo_outside_crosswalk_rows: list[int] = []
    for row in rows:
        reasons = [blocked.get("reason") for blocked in row.get("blocked_reasons") or []]
        index = row["source_primary_index"]
        if set(reasons) & NAMESPACE_INDEX_REASONS:
            all_namespace_index_rows.append(index)
        if "source_only_capability_without_target_consumer" in reasons:
            all_capability_rows.append(index)
        if "ammo_slot_id_unmapped" in reasons:
            all_ammo_outside_crosswalk_rows.append(index)
    demanded_view_indices = set(demand_models)
    scope_unmet_assets = [item for item in unmet_assets
                          if item["source_view_index"] in demanded_view_indices]
    out_of_scope_extension_assets = [item for item in unmet_assets
                                     if item["source_view_index"] not in demanded_view_indices]

    bindings = {
        "schema": "aio.primary-native-row-bindings.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "source_capture_stage": "static_image_rows_not_effective_initialization",
        "target_stage": "resolved_target_identity_and_complete_private_rows_only",
        "host_row_reuse_rule": {
            "approval": ("a shared persistent key only nominates the host row; the row is reused "
                         "only when every converted field matches"),
            "compared_byte_fields": ("every byte of the 512-byte row except the fields below; each "
                                     "must be equal between the sparse plan's converted value and "
                                     "the host row"),
            "semantic_fields": [
                {"offset_bytes": 0x0C, "role": "primary_name",
                 "rule": "resolved Name text must be equal"},
                {"offset_bytes": 0x14, "role": "category_name",
                 "rule": "resolved Name text must be equal"},
                {"offset_bytes": 0x178, "role": "model_view_0x178",
                 "rule": ("the converted view binding's target stem must byte-equal the host "
                          "row's captured stem; a namespaced scope binding therefore rejects a "
                          "bare native row")},
                {"offset_bytes": 0x17C, "role": "model_view_0x17C",
                 "rule": ("the converted view binding's target stem must byte-equal the host "
                          "row's captured stem; a namespaced scope binding therefore rejects a "
                          "bare native row")},
                {"offset_bytes": 0x168, "role": "class_lookup_id",
                 "rule": ("captured consumer signature (class LUT dword, secondary LUT dword, "
                          "tertiary byte, selected multiplier) must be equal")},
                {"offset_bytes": AMMO_SLOT_RANGE[0], "length_bytes": AMMO_SLOT_RANGE[1] - AMMO_SLOT_RANGE[0],
                 "role": "ammo_slots",
                 "rule": ("each active slot must resolve through the Ammo crosswalk to the host "
                          "row's own Ammo id, and the slot parameters must be equal")},
            ],
            "rejected_shorcuts": [
                "persistent key equality alone",
                "name equality alone",
                "zero unexplained_mismatches computed over projected bytes only",
                "title-local range suppression of a field that has a named consumer",
            ],
        },
        "private_row_rule": {
            "approval": ("emitted only when every byte is converted, carried with a named native "
                         "consumer, or zero in the source, and every Ammo slot resolves"),
            "zero_carried_fields": [
                {"offset_bytes": CLASS_CODE_OFFSET,
                 "rule": ("carried when the value is zero or already present in the target table "
                          "(observed source values %s vs target values %s); a value the target never "
                          "carries blocks the row"
                          % (observed_0x188["source"], observed_0x188["target"])),
                 "declared_limit": ("the accessor proves the field is read; the consumer comparison "
                                    "rule is not captured, so only value carry is claimed")},
                {"offset_bytes": CAPABILITY_OFFSET,
                 "rule": ("carried when the value is zero or already present in the target table "
                          "(observed source values %s vs target values %s); a value the target never "
                          "carries blocks the row"
                          % (observed_0x1C8["source"], observed_0x1C8["target"])),
                 "declared_limit": ("the captured source consumer is a Gun vtable slot whose host "
                                    "counterpart is a title-constant false stub and no host row-base "
                                    "reference targets +0x1C8, so the byte is inert on the host: only "
                                    "value carry is claimed, never the source-only capability")},
            ],
            "captured_class_lookup_rule": {
                "offset_bytes": CLASS_LOOKUP_OFFSET,
                "evidence": ("class LUT 0x00B9449C / secondary 0x00A9BD0C / tertiary 0x00AEFFAC (CMBS) "
                             "and 0x00B8F8FC / 0x00ADD78C / 0x00A8ACEC (CMSF2) yield identical "
                             "signatures for every captured class id; the sparse plan carries the "
                             "id verbatim, and a host row with a different signature is not reused"),
                "observed_ids": {"source": classes["rule"]["source"].get("observed_primary_class_ids"),
                                 "target": classes["rule"]["target"].get("observed_primary_class_ids")},
                "source_only_ids": classes["source_only_ids"],
                "target_only_ids": classes["target_only_ids"],
            },
        },
        "host_table": {
            "program": "CM Shock Force 2.exe",
            "base_va": "0x00BF3D40",
            "row_stride_bytes": HOST_STRIDE,
            "reader_rows": HOST_READER_ROWS,
            "row_identity_rule": "row +0 is the table ordinal; row +4 is the signed-16-bit persistent key",
            "enable_gate": {
                "offset_bytes": 0x180,
                "width_bytes": 1,
                "evidence": ("FUN_005be870 reads (&DAT_00bf3ec0)[ordinal * 0x200], i.e. row +0x180; "
                             "nonzero selects the full HeavyGun constructor, zero selects the fallback. "
                             "0x00BF3EC0 = 0x00BF3D40 + 0x180."),
                "same_byte_class1_factory_site": "CMP byte ptr [reg + 0xbf3ec0],0x0",
            },
            "class1_payload_domain": {
                "direct_max": HOST_DIRECT_ORDINAL_MAX,
                "remap_range": [HOST_REMAP_FIRST, HOST_REMAP_LAST],
                "remap_table_va": "0x00AD8D28",
                "remap_stride_bytes": 0xC,
                "remap_cells": {f"0x{key:02X}": value for key, value in HOST_ALIAS_CELLS.items()},
                "chain_first": HOST_CHAIN_FIRST,
                "chain_table_va": "0x00AD9364",
                "chain_stride_bytes": SOURCE_CHAIN_STRIDE,
                "evidence": ("FUN_005be870: while (index > 0x84) index = *(u32 *)(0x00AD9364 + (index-0x85)*0x278); "
                             "if (index > 0x76) index = *(u32 *)(0x00AD8D28 + index*0xC); then row = 0x00BF3D40 + index*0x200. "
                             "The captured 0x77..0x84 cells alias existing rows, so only 0x76 (118) can select an appended private row."),
            },
        },
        "source_table": {
            "program": "cmbs_unpacked.exe",
            "base_va": "0x00BFA8B0",
            "row_stride_bytes": SOURCE_STRIDE,
            "reader_rows": 56,
            "enable_gate": {
                "offset_bytes": 0x180,
                "width_bytes": 1,
                "evidence": "FUN_005c4b80 reads (&DAT_00bfaa30)[ordinal * 0x2D8], i.e. row +0x180 (0x00BFAA30 = 0x00BFA8B0 + 0x180)",
            },
            "class1_payload_domain": {
                "direct_max": SOURCE_DIRECT_ORDINAL_MAX,
                "remap_range": [SOURCE_REMAP_FIRST, SOURCE_REMAP_LAST],
                "remap_table_va": "0x00A9B60C",
                "remap_stride_bytes": 0xC,
                "chain_first": SOURCE_CHAIN_FIRST,
                "chain_table_va": "0x00AF02B4",
                "chain_stride_bytes": SOURCE_CHAIN_STRIDE,
                "evidence": "FUN_005c4b80 decompilation (same loop shape as the CMSF2 factory)",
            },
        },
        "class1_consumer_chain": {
            "descriptor": "station descriptor +0x0E payload DWORD (low 16 bits carry the selector)",
            "source_factory": "FUN_005c4b80",
            "target_factory": "FUN_005be870",
            "source_callers": ["FUN_006ab080", "FUN_006bff70", "FUN_0075f8a0", "FUN_0075fc10"],
            "target_callers": ["FUN_006a3470", "FUN_006b7d20", "FUN_00757b80", "FUN_00757f60"],
            "note": ("payload is a title-local primary row ordinal after the factory's alias layer, "
                     "not a persistent key; the factory then tests row +0x180 before choosing the "
                     "full HeavyGun constructor"),
        },
        "selector_domain": {
            "native_facts": {
                "row_index_field": {
                    "object_offset_bytes": 0x5C,
                    "evidence": ("every captured row read uses [obj+0x5C] as the row index: the "
                                 "classification accessor FUN_005b7bd0 returns &DAT_00bf3ec8 + "
                                 "[obj+0x5C]*0x200, and the +0x168 consumers index their LUTs from "
                                 "the same slot"),
                },
                "condition_value_field": {
                    "object_offset_bytes": 0x2C,
                    "vtable_offset_bytes": 0x2C,
                    "evidence": ("the appearance/condition list compares its 20 dwords against "
                                 "vtable+0x2C, whose captured implementation returns +0x5C"),
                    "consequence": ("a condition entry is a physical row ordinal, so a private row is "
                                    "matched by writing its physical ordinal, not its reference tag"),
                },
                "constructor_alias_gate": {
                    "function": "FUN_005b6f60",
                    "resolved_by": "FUN_005b6980(selector) returns its input unchanged for <=0x84 "
                                   "(005B6F09 MOV EAX,EDI) and chain-walks 0x278-stride entries above it",
                    "writes": [
                        "005B7088 MOV [this+0x5C],EAX   ; +0x5C := FUN_005b6980(selector)",
                        "005B708B CMP EAX,0x76 / 005B708E JG 005B7094   ; >0x76 -> alias remap",
                        "005B7097 MOV EAX,[ECX*4+0xAD8D28] / 005B709E MOV [this+0x5C],EAX",
                        "005B70A1 MOV EAX,[ECX*4+0xAD8D2C] / 005B70A8 MOV [this+0x60],EAX",
                        "005B7090 XOR EAX,EAX / 005B7092 JMP 005B70A8   ; <=0x76: +0x60 := 0",
                    ],
                    "consequence": ("the native constructor rewrites +0x5C through the alias table for "
                                    "every resolved value above 0x76, so private ordinals 119..159 "
                                    "cannot survive unless the alias branch is bypassed; ordinal 118 "
                                    "(0x76) is the only appended row the native path keeps intact"),
                    "required_patch": ("at 0x005B708B / 0x005B708E route a private ordinal to the "
                                       "0x005B7090 path, which already produces the required state "
                                       "(+0x5C = ordinal stored at 005B7088, +0x60 = 0); no "
                                       "post-construction field write is needed"),
                },
                "reference_value_field": {
                    "carriers": ["class-1 station descriptor +0x0E payload",
                                 "D38 personnel primary weapon reference"],
                    "consequence": ("a reference must be resolved to a physical row before the "
                                    "HeavyGun object stores +0x5C"),
                },
            },
            "private_reference_tags": {
                "tag_base": "0x8000",
                "anchor": ("tag 0x8000 maps to logical ordinal 118 = "
                           "READER_OBSERVED_NATIVE_PRIMARY_ROWS, the first appended row of the "
                           "runtime table; tag = 0x8000 + (runtime_ordinal - 118)"),
                "multi_pack": ("this document assumes it is the only appended primary set. If a "
                               "second primary pack is ever prepared into the same table, its rows "
                               "land at higher ordinals and its bindings must be regenerated so the "
                               "tags continue from the shared anchor instead of restarting at "
                               "0x8000"),
                "target_selector_input": ("null for a private row: the value is not a legal "
                                          "factory input, only a tag the resolver maps; the "
                                          "object/condition ordinal is target_condition_value"),
                "encoding": "0x8000 + (physical_ordinal - 118)",
                "collision_rule": ("the resolver matches allocated tags by exact table lookup, never by "
                                   "a range test, so no native selector can be mistaken for a tag"),
                "resolver_contract": [
                    "build a tag table from this document's private_row_complete entries "
                    "(target_reference_value -> target_primary_ordinal)",
                    "class-1 factory (FUN_005be870): if the input is a table key, skip the alias/chain "
                    "layer (0x005BE89E / 0x005BE8CA) and use the mapped physical row at the join "
                    "0x005BE8D9; otherwise leave the native path byte-identical",
                    "variant resolver (FUN_005b6980): guard at entry before 0x005B69DE so a table key "
                    "returns the mapped ordinal; 0x85..0x9F ordinals would otherwise enter the "
                    "0x278-stride chain walk",
                    "constructor alias gate (FUN_005b6f60): 0x005B708B CMP EAX,0x76 / 0x005B708E JG "
                    "0x005B7094 remaps +0x5C through 0xAD8D28 for any resolved value above 0x76, so a "
                    "private ordinal must take the 0x005B7090 path instead",
                    "key reader (CMBS FUN_005b7100 / CMSF2 FUN_005b7100 shape): the appended rows are "
                    "already visible to the linear key scan, so a private key returns its physical "
                    "ordinal; propagate that ordinal as the reference for every consumer that "
                    "re-reads +0x5C",
                    "HeavyGun object: store the physical ordinal at +0x5C, zero +0x60, and derive the "
                    "cached row pointers from the resolved row",
                    "do not treat 118..151 as private ordinals on input: those values are native alias "
                    "cells and chain indices",
                ],
                "required_for": "every private_row_complete entry",
            },
        },
        "private_key_allocation": {
            "rule": ("a private row keeps the source persistent key only when no host row uses it; "
                     "otherwise it receives a fresh key from the signed-16-bit domain, allocated "
                     "descending from 0x7FFF in allocation order"),
            "why": ("the captured reader returns the first row whose +4 equals the sign-extended "
                    "16-bit input, so a duplicate private key would be shadowed by the host row"),
            "consumer_rule": "references carry target_persistent_key, never source_persistent_key",
            "loader_rule": "keys are unique across the host table and the appended rows",
        },
        "class1_payload_acceptance": {
            "requires": [
                "source primary index resolves from the source payload (0..0x38 is direct in this capture)",
                "binding.source_persistent_key equals the source row +4 key",
                "binding.target_persistent_key equals the target row +4 key at target_primary_ordinal",
                "for host_native_row: target_payload_ordinal equals target_primary_ordinal and is <= 0x76",
                "for private_row_complete: the payload carrier holds target_reference_value and the "
                "selector resolver maps it to target_primary_ordinal",
                "target row +0 equals target_primary_ordinal",
                "source and target bytes at +0x180 are equal",
            ],
            "rejects": [
                "name-only or descriptor-similarity substitutes",
                "persistent-key equality presented as behaviour equality",
                "payload byte equality across titles (the payload is title-local)",
                "host alias cells 0x77..0x84 (they resolve to existing rows, not appended rows)",
                "using the physical ordinal as a descriptor payload without the resolver "
                "(D38/class-1 references would read an alias or chain cell)",
            ],
        },
        "capture_verification": {
            "method": "read-only program memory compare against the captured static image",
            "host_sampled_ordinals": [1, 2, 29, 59],
            "source_sampled_ordinals": [1, 15, 16, 21, 22],
            "result": "all sampled rows are byte-identical to the captured image",
            "scope": "static image bytes; not runtime effective initialization",
        },
        "name_and_model_policy": {
            "binding_rule": "a source row binds to a host row only by persistent-key equality plus full converted-field equivalence",
            "name_projection": ("a private row carries the prepared host Name index whose resolved text "
                                "equals the source text; the host-index namespace is written by the "
                                "existing Name projection, not by this producer"),
            "single_shared_stem_table": ("the 0x30-stride stem table at CMBS 0x00AEC644 / CMSF2 "
                                         "0x00A86F64 is the one table both the model tag and the "
                                         "+0x178/+0x17C view indices resolve through; no second "
                                         "tag table is introduced"),
            "model_view_projection": ("each +0x178/+0x17C field carries one explicit binding: a "
                                      "validated aio.primary-model-view-extension.v2 entry (target "
                                      "row appended at the native end, stem aio_cmbs_<source_stem>) "
                                      "or a byte-exact native index from the sparse plan.  A row "
                                      "whose binding is unresolved is blocked; a different stem, a "
                                      "stripped namespace prefix, or a separator-normalized match "
                                      "is never substituted"),
            "model_view_binding_rule": {
                "native_reuse": ("the converted binding's target stem must byte-equal the host "
                                 "row's captured stem; exact bytes only, no case/separator folding"),
                "scope_rows": ("a row reached by the current roots (personnel primary requests, "
                               "station class-1 descriptors, appearance conditions, explicit scope) "
                               "is bound to the namespaced appended view even when the native table "
                               "has the same stem, so a host row pointing at a bare native file is "
                               "not reused"),
                "scope_sources": scope["sources"],
                "typed_scope": {
                    "station_class1": scope["class1_scope"],
                    "appearance": ({key: value for key, value in scope["appearance_scope"].items()
                                    if key != "rows"}
                                   if scope["appearance_scope"] is not None else None),
                    "rule": ("station descriptors come from the root closure's "
                             "needed_station_descriptor_ids, and appearance results come from the "
                             "root personnel document's appearance_requirements; the family-wide "
                             "class-1 export and the whole appearance condition gap are never a "
                             "root reach"),
                },
                "extension": extension_report,
                "append_policy": {
                    "native_row_count": NATIVE_NAME_VIEW_ROWS,
                    "append_start_index": NATIVE_NAME_VIEW_ROWS,
                    "contiguity": "entries fill append_start_index..append_start_index+N-1",
                    "removed_layout": ("the earlier hand-picked indices 400..402 (behind a zero "
                                       "gap) are rejected; the producer refuses extension schema v1"),
                },
                "pack_asset_rule": ("every extension entry declares the namespaced .mdr as a pack "
                                    "asset (filename, assets/models path, size, sha256); when the "
                                    "pack asset index is supplied the entry must exist there and "
                                    "register the bound target view index"),
                "source_provenance_rule": ("the extension entry's source_view_index, source_stem "
                                           "and source_record_hex must equal the captured source "
                                           "row and the row's +0x178/+0x17C field, and its record "
                                           "metadata must be copied from that source record"),
            },
            "target_name_view_table": {
                "program": views["target"]["base_va"] and "CM Shock Force 2.exe",
                "base_va": views["target"]["base_va"],
                "stride_bytes": 0x30,
                "count": views["target"]["count"],
                "evidence": views["evidence"],
            },
            "source_name_view_table": {
                "program": "cmbs_unpacked.exe",
                "base_va": views["source"]["base_va"],
                "stride_bytes": 0x30,
                "count": views["source"]["count"],
            },
        },
        "ammo_policy": {
            "crosswalk": str(ammo_path),
            "crosswalk_sha256": hashlib.sha256(ammo_path.read_bytes()).hexdigest(),
            "crosswalk_generation": ("must be produced for the same root scope and run order as this "
                                     "primary document; a crosswalk from a different generation may "
                                     "name host Ammo ids that the current pack does not emit, so the "
                                     "pack caller passes the current Ammo producer report explicitly "
                                     "and never relies on a cached file"),
            "host_native_rows": ("approved only when every active source slot resolves to the host "
                                 "row's own Ammo id and the slot parameters are equal; otherwise the "
                                 "row is not reused"),
            "private_rows": ("every active slot carries the host Ammo id produced by the Ammo "
                             "producer (native row reuse or shadow row); an id outside the crosswalk "
                             "closure blocks the row with the exact slot and id"),
            "slot_parameters": ("copied from the captured source slot; the Ammo converter binds them "
                                "as native floats of the same ballistic cache"),
            "plan_supersession": ("the sparse plan's per-slot Ammo binding is superseded by the "
                                  "crosswalk; every disagreement is rewritten and recorded as an "
                                  "ammo_crosswalk_correction fragment with the superseded value"),
        },
        "loader_compatibility": {
            "schema": "aio.primary-native-rows.v1",
            "validated_against_cpp_loader_rules": True,
            "rows_emitted": len(complete_private),
            "rules": [
                "host_row_stride_bytes == 512",
                "complete_host_records == true",
                "each row has exactly host_persistent_key and raw_hex",
                "raw_hex is exactly 512 bytes",
                "host_persistent_key is in [1, 0x7FFF] and equals row +4",
                "row +0 equals the appended ordinal (118 + position)",
                "keys are unique across host and private rows",
            ],
            "note": ("the C++ loader path is engaged only for private rows; the shared-key bindings in this "
                     "document select existing host rows and therefore do not write a rows document"),
        },
        "allocator_padding": {
            "ranges": [{"offset_bytes": start, "length_bytes": length}
                       for start, length in PADDING_RANGES],
            "host_rows_all_zero": host_padding_zero,
            "source_rows_all_zero": source_padding_zero,
            "loader_initialization": "PrimaryPrivateRecordInput is value-initialised before the decoded row is copied",
        },
        "row_allocation": {
            "first_logical_ordinal": first_private_ordinal,
            "priority_source_indices": list(priority_source_indices or []),
            "allocation_order": [entry["source_primary_index"] for entry in complete_private],
            "rows": [{
                "source_primary_index": entry["source_primary_index"],
                "source_persistent_key": entry["source_persistent_key"],
                "logical_ordinal": entry["target"]["logical_ordinal"],
                "gate_byte_at_0x180": entry["target"]["target_gate_byte"],
                "target_reference_value": entry["target"]["payload_ordinal"],
                "requires_selector_resolver": True,
            } for entry in complete_private],
            "rule": ("private rows are appended after the 118 native rows; the host class-1 factory "
                     "reaches only the first appended ordinal (0x76) directly, so rows a packed "
                     "vehicle actually reaches are allocated first and every private row is referenced "
                     "through the selector resolver"),
        },
        "unprojected_host_field": {
            "offset_bytes": CAPABILITY_OFFSET,
            "evidence": ("nonzero in host rows 109/110 (keys 138/131) and zero in every other "
                         "captured host row; the CMBS read sites are Gun vtable slot +0xE0 "
                         "(FUN_005bf540, gated by vtable+0xF8) and the +0x158 getter "
                         "FUN_005bf380; the host +0xE0 cell is the class's shared constant-zero "
                         "thunk FUN_004736a0 and the host +0x158 getter FUN_005b9120 has no "
                         "+0x1C8 read, so no native host instruction consumes the byte"),
            "treatment": ("the byte is carried verbatim; the source behaviour is supplied by the "
                          "ported consumer aio/middleware/src/gun_primary_capability.cpp, which "
                          "repoints the +0xE0 and +0x158 cells of the two Gun vtables and applies "
                          "the source predicate and +0x154 dispatch only to appended rows "
                          "(ordinal >= 118).  Every native row 0..117, including the host's own "
                          "flagged rows 109/110, keeps the captured host behaviour.  A value the "
                          "host table never carries would still be an unrepresented conversion "
                          "claim, so the representability gate below is unchanged"),
            "consumer": {
                "module": "aio/middleware/src/gun_primary_capability.cpp",
                "entry": "aio::InstallGunPrimaryCapabilityForPrimaryUnion("
                         "host_base, GetRebasedPrimaryTable(), GetPrimaryRowCount())",
                "installed_after": "ShadowTable::PreparePrimaryRows + InstallPrimaryTableRebase",
                "writes": "four vtable cells only (base/derived Gun +0xE0 and +0x158)",
                "not_claimed": ("any consumer of +0x1C8 beyond those four cells, or any "
                                "behaviour for a pack that ships no private primary row (the "
                                "install is refused with \"primary-union-missing\")"),
            },
            "observed_values": observed_0x1C8,
        },
        "producer_dependencies": {
            "schema": DEMAND_SCHEMA,
            "model_views": sorted(demand_models.values(),
                                  key=lambda item: item["source_view_index"]),
            "roots": scope["roots"],
            "required_source_primary_rows": scope["rows"],
            "primary_slots": slot_demand["rows"],
            "required_source_ammo_ids": slot_demand["required_source_ammo_ids"],
            "resolved_source_ammo_ids": slot_demand["resolved_source_ammo_ids"],
            "unresolved_source_ammo_ids": slot_demand["unresolved_source_ammo_ids"],
            "ammo_ids": sorted(scope_ammo_unresolved.values(),
                               key=lambda item: item["source_ammo_id"]),
            "unresolved_ammo_ids": sorted(demand_ammo.values(),
                                          key=lambda item: item["source_ammo_id"]),
            "unresolved_ammo_ids_rule": ("conversion-wide: every source row of the captured "
                                         "domain that has an unresolved Ammo slot, including "
                                         "rows the root never reaches.  ``ammo_ids`` is the "
                                         "scope-only list and is what a producer should consume"),
            "ammo_rule": slot_demand["rule"],
            "model_view_extension_contract": {
                "schema": MODEL_VIEW_EXTENSION_SCHEMA,
                "rejected_schema": MODEL_VIEW_EXTENSION_REJECTED_SCHEMA,
                "required_top_level": ["schema", "target_base_va", "stride_bytes=48",
                                       f"native_row_count={NATIVE_NAME_VIEW_ROWS}",
                                       f"append_start_index={NATIVE_NAME_VIEW_ROWS}", "entries"],
                "required_entry_fields": [
                    "source_view_index", "source_stem", "source_record_hex",
                    "target_view_index", "target_stem", "target_record_hex",
                    "requested_by_primary_rows", "fields",
                    "pack_asset{filename,target_pack_path,size_bytes,sha256} OR "
                    "pack_asset=null with a non-empty pack_asset_status",
                ],
                "rule": ("one entry per demanded source view; target_view_index is the contiguous "
                         "run from 328; target_stem is exactly aio_cmbs_<source_stem>; the target "
                         "record stem and metadata come from the captured source record; a present "
                         "pack asset must be registered in the supplied pack asset index with this "
                         "target view index; an absent source model is declared null with its status "
                         "and must not appear in the index"),
                "contract_boundary": ("the extension is the only source of a namespaced view; this "
                                      "producer never folds case/separators, strips the prefix, or "
                                      "accepts the removed 400..402 layout"),
                "coverage_rule": ("an extension may be partial or a superset.  A demanded view with "
                                  "no entry leaves its row blocked on model_name_view_index_unmapped "
                                  "and is listed in name_and_model_policy.model_view_binding_rule."
                                  "extension.demand_coverage.missing_source_view_indices; an entry "
                                  "no row demanded is still validated against its captured source "
                                  "record and is listed as undemanded.  Coverage is never assumed "
                                  "from a stem spelling"),
            },
            "ammo_contract": {
                "rule": ("the Ammo producer maps every required_source_ammo_id of the root "
                         "primary slots to a host Ammo id (native row reuse or shadow row) in "
                         "pack_verification.json#/ammo_id_map; the primary producer then writes "
                         "that id into the slot"),
                "scope": ("primary_slots carries one entry per scope row with its active source "
                          "slots and parameters; rows outside the scope are not projected, so a "
                          "family-wide source table cannot widen the Ammo request"),
                "same_generation": ("the crosswalk passed here must be produced for the same root "
                                    "scope/run; an id the crosswalk does not cover stays in "
                                    "unresolved_source_ammo_ids and blocks its row instead of "
                                    "receiving an invented host id"),
            },
        },
        "blocker_classification": {
            "namespace_or_index": {
                "rows": all_namespace_index_rows,
                "scope_rows": scope_namespace_index_rows,
                "reasons": sorted(NAMESPACE_INDEX_REASONS),
                "rule": ("the source row names a model view with no byte-exact native "
                         "binding; the demanded view is listed in producer_dependencies."
                         "model_views and becomes bindable when the shared view producer "
                         "appends it.  This is not a missing model file"),
            },
            "actual_absent_model_assets": {
                "count": len(scope_unmet_assets),
                "source_view_indices": sorted({item["source_view_index"]
                                               for item in scope_unmet_assets}),
                "entries": scope_unmet_assets,
                "rule": ("the source stem has no exact .mdr in any indexed title archive; "
                         "the view row is still bound and the pack asset is declared null "
                         "with its status, never replaced by a foreign model file"),
            },
            "unsupported_source_only_capability": {
                "rows": all_capability_rows,
                "scope_rows": scope_unsupported_capability_rows,
                "rule": ("a nonzero source +0x1C8 value the host table never carries is still "
                         "blocked instead of carrying the byte with a false claim.  A value the "
                         "host table itself carries is copied verbatim and consumed by the "
                         "ported Gun consumer (gun_primary_capability.cpp) for appended rows "
                         "only; that consumer is not evidence for any other field"),
            },
            "ammo_outside_current_crosswalk": {
                "rows": all_ammo_outside_crosswalk_rows,
                "scope_rows": sorted({
                    demand_row["source_primary_index"]
                    for demand_row in slot_demand["rows"]
                    if any(slot.get("blocker") for slot in demand_row["slots"])}),
                "rule": ("an active source Ammo slot has no entry in the same-generation "
                         "ammo_id_map; only the current crosswalk is accepted, no cached "
                         "native id is reused"),
            },
        },
        "scope": {
            "roots": scope["roots"],
            "source_primary_rows": scope["rows"],
            "sources": scope["sources"],
            "equipment_rows": scope["equipment_rows"],
            "appearance_condition_rows": scope["appearance_condition_rows"],
            "demand_role_rule": ("a row reached by personnel primary requests, class-1 "
                                 "station descriptors, or an explicit --scope-source-"
                                 "primary-index is an equipment demand; a row carries the "
                                 "condition-compare identity role only when a root "
                                 "appearance result's condition list reaches it "
                                 "(appearance-condition readers compare the bound view "
                                 "identity and never construct the referenced model: "
                                 "SOURCE FUN_006AAC60 / HOST FUN_006A3050); any other "
                                 "purpose is conservatively equipment"),
            "unresolved_class1_payloads": scope["unresolved_class1_payloads"],
            "class1": scope["class1_scope"],
            "appearance": ({key: value for key, value in scope["appearance_scope"].items()
                            if key != "rows"}
                           if scope["appearance_scope"] is not None else None),
            "row_bindings": [
                ({"source_primary_index": index,
                  "source_persistent_key": rows_by_index[index]["source_persistent_key"],
                  "resolution": rows_by_index[index]["resolution"],
                  "target_kind": (rows_by_index[index].get("target") or {}).get("kind"),
                  "target_primary_ordinal":
                      (rows_by_index[index].get("target") or {}).get("target_primary_ordinal"),
                  "target_persistent_key":
                      (rows_by_index[index].get("target") or {}).get("target_persistent_key"),
                  "target_condition_value": rows_by_index[index].get("target_condition_value"),
                  "target_reference_value": rows_by_index[index].get("target_reference_value"),
                  "blocked_reasons": [blocked["reason"] for blocked
                                      in rows_by_index[index].get("blocked_reasons") or []]}
                 if index in rows_by_index else
                 {"source_primary_index": index,
                  "resolution": "missing_from_source_capture",
                  "blocked_reasons": ["scope_row_has_no_source_capture_row"]})
                for index in scope["rows"]],
            "rule": ("every source primary row the current roots reach is listed here with its "
                     "resolved target identity or its explicit absence; a row outside this list "
                     "is not part of the root scope even though the conversion-wide ``rows`` "
                     "array still documents it"),
        },
        "unmet_model_assets": unmet_assets,
        "rows": rows,
        "summary": {
            "source_primary_rows": len(rows),
            "host_native_rows": sum(1 for row in rows if row["resolution"] == "host_native_row"),
            "host_row_rejected_for_private_producer": sum(
                1 for row in rows if "host_row_rejection" in row),
            "host_row_rejected_and_private_row_emitted": sum(
                1 for row in rows if "host_row_rejection" in row
                and row["resolution"] == "private_row_complete"),
            "host_row_rejected_and_private_row_blocked": sum(
                1 for row in rows if "host_row_rejection" in row
                and row["resolution"].startswith("blocked")),
            "private_rows_with_remapped_key": sum(1 for row in rows if "key_remap" in row),
            "private_rows_complete": len(complete_private),
            "blocked_incomplete_private_rows": sum(
                1 for row in rows if row["resolution"].startswith("blocked")),
            "sentinel_rows": sum(1 for row in rows if row["resolution"] == "sentinel_not_a_weapon"),
            "complete_host_primary_records_emitted": len(complete_private),
            "private_rows_requiring_selector_resolver": len(complete_private),
            "host_rows_reused_by_persistent_key_only": 0,
            "scope_source_primary_rows": scope["rows"],
            "scope_primary_slot_rows": len(slot_demand["rows"]),
            "scope_primary_slots": sum(len(item["slots"]) for item in slot_demand["rows"]),
            "required_source_ammo_ids": slot_demand["required_source_ammo_ids"],
            "unresolved_source_ammo_ids": slot_demand["unresolved_source_ammo_ids"],
            "model_view_demand_entries": len(demand_models),
            "model_view_extension_entries": (len(extension["by_source"])
                                             if extension is not None else 0),
            "private_rows_with_namespaced_view_binding": sum(
                1 for row in complete_private
                if any(binding.get("kind") == "explicit_namespaced"
                       for binding in row.get("model_view_bindings") or [])),
            "host_rows_rejected_by_view_binding": sum(
                1 for row in rows
                if any(difference.get("field", "").startswith("model_view_")
                       for difference in (row.get("host_row_rejection") or {}).get("differences") or [])),
            "rows_with_unmet_model_asset": sum(
                1 for row in rows
                if any(binding.get("model_asset_unmet")
                       for binding in row.get("model_view_bindings") or [])),
            "unmet_model_asset_count": len(unmet_assets),
            "scope_roots": scope["roots"],
            "scope_rows_by_resolution": scope_resolution_counts,
            "scope_rows_missing_binding": scope_missing_binding,
            "scope_rows_blocked_by_reason": scope_blocked_reason_counts,
            "namespace_or_index_blocked_rows": all_namespace_index_rows,
            "namespace_or_index_blocked_scope_rows": scope_namespace_index_rows,
            "unsupported_source_only_capability_rows": all_capability_rows,
            "unsupported_source_only_capability_scope_rows":
                scope_unsupported_capability_rows,
            "ammo_outside_current_crosswalk_rows": all_ammo_outside_crosswalk_rows,
            "actual_absent_model_assets": {
                "count": len(scope_unmet_assets),
                "source_view_indices": sorted({item["source_view_index"]
                                               for item in scope_unmet_assets}),
                "entries": scope_unmet_assets,
                "out_of_scope_extension_entries": out_of_scope_extension_assets,
                "rule": ("these source models do not exist in any indexed title archive; they "
                         "are declared null with an explicit status, never replaced by a foreign "
                         "model file, and they are reported apart from namespace/index blockers"),
            },
        },
    }

    if station_descriptors is not None:
        descriptor_document = _read_json(station_descriptors)
        by_index = {row["source_primary_index"]: row for row in rows}
        class1_scope_ids = set(
            (scope["class1_scope"] or {}).get("reached_class1_descriptor_ids") or [])
        class1 = []
        for descriptor in descriptor_document.get("descriptors") or []:
            if int(descriptor.get("category", -1)) != 1:
                continue
            payload = int(descriptor.get("category_local_payload_index", -1))
            if 0 <= payload <= SOURCE_DIRECT_ORDINAL_MAX:
                source_index, payload_rule = payload, "direct"
            elif SOURCE_REMAP_FIRST <= payload <= SOURCE_REMAP_LAST:
                source_index, payload_rule = None, "source_remap_table_0x39_0x3e_not_captured"
            else:
                source_index, payload_rule = None, "source_variant_chain_not_captured"
            binding = by_index.get(source_index) if source_index is not None else None
            item: dict[str, Any] = {
                "source_descriptor_id": descriptor.get("source_descriptor_id"),
                "in_root_scope": descriptor.get("source_descriptor_id") in class1_scope_ids,
                "source_payload_ordinal": payload,
                "source_payload_rule": payload_rule,
                "source_primary_index": source_index,
                "source_persistent_key": binding["source_persistent_key"] if binding else None,
            }
            if source_index is None:
                item["status"] = "unresolved_source_payload_domain"
            elif binding is None:
                item["status"] = "unresolved_source_primary_index_outside_captured_range"
            elif binding["resolution"] == "host_native_row":
                target = binding["target"]
                item.update({
                    "status": "host_native_row",
                    "target_primary_ordinal": target["target_primary_ordinal"],
                    "target_persistent_key": target["target_persistent_key"],
                    "target_selector_input": binding["target_selector_input"],
                    "target_condition_value": binding["target_condition_value"],
                    "target_reference_value": binding["target_reference_value"],
                    "target_payload_ordinal": binding["alias_evidence"]["target_payload_ordinal"],
                    "target_gate_byte_at_0x180": binding["alias_evidence"]["target_gate_byte"],
                    "source_gate_byte_at_0x180": binding["alias_evidence"]["source_gate_byte"],
                    "host_row_sha256": target["host_row_sha256"],
                    "requires_selector_resolver": False,
                })
            elif binding["resolution"] == "private_row_complete":
                target = binding["target"]
                item.update({
                    "status": "private_row",
                    "target_primary_ordinal": target["target_primary_ordinal"],
                    "target_persistent_key": target["target_persistent_key"],
                    "target_selector_input": binding["target_selector_input"],
                    "target_condition_value": binding["target_condition_value"],
                    "target_reference_value": binding["target_reference_value"],
                    "target_payload_ordinal": target["payload_ordinal"],
                    "target_gate_byte_at_0x180": target["target_gate_byte"],
                    "source_gate_byte_at_0x180": binding.get("source_gate_byte_at_0x180"),
                    "row_sha256": target["row_sha256"],
                    "requires_selector_resolver": True,
                })
            else:
                item.update({"status": binding["resolution"],
                             "blocked_reasons": binding.get("blocked_reasons")})
            class1.append(item)
        bindings["class1_station_payload_bindings"] = class1
        bindings["summary"]["class1_station_descriptors"] = len(class1)
        bindings["summary"]["class1_station_descriptors_resolved"] = sum(
            1 for item in class1 if item["status"] in ("host_native_row", "private_row"))
        bindings["summary"]["class1_station_descriptors_requiring_resolver"] = sum(
            1 for item in class1 if item.get("requires_selector_resolver"))
        bindings["summary"]["class1_scope_descriptor_ids"] = sorted(class1_scope_ids)
        bindings["summary"]["class1_scope_descriptors_resolved"] = sum(
            1 for item in class1 if item.get("in_root_scope")
            and item["status"] in ("host_native_row", "private_row"))

    scope_document = {
        "roots": scope["roots"],
        "source_primary_rows": scope["rows"],
        "sources": scope["sources"],
        "equipment_rows": scope["equipment_rows"],
        "appearance_condition_rows": scope["appearance_condition_rows"],
        "unresolved_class1_payloads": scope["unresolved_class1_payloads"],
        "class1": scope["class1_scope"],
        "appearance": ({key: value for key, value in scope["appearance_scope"].items()
                        if key != "rows"}
                       if scope["appearance_scope"] is not None else None),
        "rule": ("the demand covers exactly the primary rows the current roots reach: the "
                 "personnel primary-request rows, the class-1 station descriptors the root "
                 "closure names, and the primary conditions of the appearance results the root "
                 "personnel document references.  A family-wide class-1 table, a whole appearance "
                 "condition gap and the other captured source rows are not scope"),
    }
    demand = {
        "schema": DEMAND_SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "producer": "materialize_cmbs_primary_records.py",
        "roots": scope["roots"],
        "required_source_primary_rows": scope["rows"],
        "model_views": bindings["producer_dependencies"]["model_views"],
        "ammo": {
            "required_source_ammo_ids": slot_demand["required_source_ammo_ids"],
            "resolved_source_ammo_ids": slot_demand["resolved_source_ammo_ids"],
            "unresolved_source_ammo_ids": slot_demand["unresolved_source_ammo_ids"],
            "primary_slots": slot_demand["rows"],
            "rule": slot_demand["rule"],
        },
        "ammo_ids": sorted(scope_ammo_unresolved.values(),
                           key=lambda item: item["source_ammo_id"]),
        "scope": scope_document,
        "known_gaps": {
            "namespace_or_index_scope_rows": scope_namespace_index_rows,
            "actual_absent_model_assets": scope_unmet_assets,
            "unsupported_source_only_capability_scope_rows":
                scope_unsupported_capability_rows,
            "ammo_outside_current_crosswalk_scope_rows": sorted({
                demand_row["source_primary_index"]
                for demand_row in slot_demand["rows"]
                if any(slot.get("blocker") for slot in demand_row["slots"])}),
            "rule": ("a namespace/index gap is closed by the shared view producer "
                     "appending the demanded view; an actual absent model asset is a "
                     "source stem with no exact .mdr and stays null; an unsupported "
                     "source-only capability blocks its row instead of being copied"),
        },
        "extension_contract": bindings["producer_dependencies"][
            "model_view_extension_contract"],
        "binding_rule": ("the primary bindings document resolves every required row to a host "
                         "native row, a complete private row, or an explicit blocked state; a "
                         "required row is never silently absent"),
    }
    return {"bindings": bindings, "rows_document": rows_document,
            "private_rows": len(complete_private), "demand": demand}


def resolve_primary_binding(bindings: dict[str, Any],
                            source_primary_index: int) -> dict[str, Any] | None:
    """Return the target identity for one source primary ordinal, if resolved."""
    for row in bindings.get("rows") or []:
        if row.get("source_primary_index") == source_primary_index:
            return row
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--source-native", type=Path,
                        default=Path("analysis/porting_wave55_native_cmbs.json"))
    parser.add_argument("--target-native", type=Path,
                        default=Path("analysis/porting_wave55_native_cmsf2.json"))
    parser.add_argument("--sparse-plans", type=Path, required=True)
    parser.add_argument("--station-descriptors", type=Path)
    parser.add_argument("--ammo-id-map", type=Path, required=True,
                        help="Ammo crosswalk document providing ammo_id_map, produced for the same "
                             "root scope/run as this primary run (the Ammo producer report, "
                             "aio.ammo.root-producer-report.v1, when it exists).  This producer does "
                             "not fall back to a cached crosswalk from another generation")
    parser.add_argument("--name-views", type=Path,
                        help="captured 0x30-stride model name-view tables; defaults to "
                             "analysis/primary_model_name_views_cmbs_cmsf2.json, then "
                             "<sparse-plans>/data/primary_model_name_views.json")
    parser.add_argument("--model-view-extension", type=Path,
                        help="shared view producer output (aio.primary-model-view-extension.v2) that "
                             "appends the demanded source stems as aio_cmbs_<stem> rows at the "
                             "native end of the target name-view table")
    parser.add_argument("--pack-asset-index", type=Path,
                        help="pack asset index (aio.cmx2.pack-asset-index.v1) used to verify each "
                             "extension entry's namespaced model asset lineage; the extension may "
                             "also declare its own index path")
    parser.add_argument("--scope-primary-requests", type=Path, action="append", default=None,
                        help="primary-weapon request document (aio.cmx2.primary-weapon-requests.v1); "
                             "its required/resolved source primary rows become view scope. "
                             "Repeatable; this is the real root reach, not a hand-picked list")
    parser.add_argument("--scope-appearance-conditions", type=Path, action="append", default=None,
                        help="appearance private-row document whose primary condition dependencies "
                             "become view scope (repeatable); requires --scope-personnel-rows so "
                             "only the appearance results this root references contribute")
    parser.add_argument("--scope-personnel-rows", type=Path, action="append", default=None,
                        help="root personnel document (aio.cmx2.root-personnel-rows.v1, or the "
                             "wrapping document that carries it under private_personnel_rows); its "
                             "appearance_requirements decide which appearance results the root "
                             "references (repeatable)")
    parser.add_argument("--scope-closure", type=Path, action="append", default=None,
                        help="root closure document (aio.cmx2.root-closure.v1); its "
                             "needed_station_descriptor_ids filter the class-1 station table to "
                             "the descriptors the packed vehicles actually reference "
                             "(repeatable; required with --station-descriptors)")
    parser.add_argument("--scope-source-primary-index", type=int, action="append", default=None,
                        help="explicit source primary index to include in view scope (repeatable)")
    parser.add_argument("--rows-out", type=Path, required=True)
    parser.add_argument("--bindings-out", type=Path, required=True)
    parser.add_argument("--demand-out", type=Path,
                        help="write the model-view and Ammo producer demand document")
    parser.add_argument("--first-private-ordinal", type=int, default=FIRST_PRIVATE_ORDINAL,
                        help="logical ordinal of the first appended row; it must equal the "
                             "first_private_ordinal ShadowTable::PreparePrimaryRows returns for "
                             "this pack (118 when it is the only primary pack)")
    parser.add_argument("--priority-source-index", type=int, action="append", default=None,
                        help="source primary index to allocate a private ordinal to first "
                             "(repeatable).  The host class-1 factory reaches only the first "
                             "appended ordinal directly, so pass the indices a packed vehicle "
                             "actually reaches.")
    args = parser.parse_args()

    repo_root = args.repo_root.resolve()
    result = build_documents(
        repo_root,
        (repo_root / args.source_native).resolve() if not args.source_native.is_absolute() else args.source_native,
        (repo_root / args.target_native).resolve() if not args.target_native.is_absolute() else args.target_native,
        args.sparse_plans.resolve(),
        args.station_descriptors.resolve() if args.station_descriptors else None,
        args.priority_source_index,
        args.ammo_id_map.resolve() if args.ammo_id_map else None,
        args.name_views.resolve() if args.name_views else None,
        args.model_view_extension.resolve() if args.model_view_extension else None,
        args.first_private_ordinal,
        [path.resolve() for path in args.scope_primary_requests or []],
        [path.resolve() for path in args.scope_appearance_conditions or []],
        args.scope_source_primary_index,
        args.pack_asset_index.resolve() if args.pack_asset_index else None,
        [path.resolve() for path in args.scope_closure or []],
        [path.resolve() for path in args.scope_personnel_rows or []],
    )

    args.bindings_out.parent.mkdir(parents=True, exist_ok=True)
    args.bindings_out.write_text(
        json.dumps(result["bindings"], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if args.demand_out is not None:
        args.demand_out.parent.mkdir(parents=True, exist_ok=True)
        args.demand_out.write_text(
            json.dumps(result["demand"], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if result["private_rows"]:
        args.rows_out.parent.mkdir(parents=True, exist_ok=True)
        args.rows_out.write_text(
            json.dumps(result["rows_document"], ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8")
        rows_written = str(args.rows_out)
    else:
        # A previous run may have left a generated rows document at this path.
        # Do not let it outlive the evidence: remove it only when it is one of
        # this producer's own documents, never an unrelated file.
        if args.rows_out.is_file():
            try:
                existing = json.loads(args.rows_out.read_text(encoding="utf-8-sig"))
            except (OSError, ValueError):
                existing = None
            if isinstance(existing, dict) and existing.get("schema") == "aio.primary-native-rows.v1":
                args.rows_out.unlink()
        rows_written = None
    print(json.dumps({
        "summary": result["bindings"]["summary"],
        "producer_demand": {
            "roots": result["demand"]["roots"],
            "scope_source_primary_rows": result["demand"]["required_source_primary_rows"],
            "model_views": [item["source_stem"]
                            for item in result["demand"]["model_views"]],
            "required_source_ammo_ids":
                result["demand"]["ammo"]["required_source_ammo_ids"],
            "unresolved_source_ammo_ids":
                result["demand"]["ammo"]["unresolved_source_ammo_ids"],
            "ammo_ids": [item["source_ammo_id"] for item in result["demand"]["ammo_ids"]],
        },
        "private_rows_document": rows_written,
        "bindings_document": str(args.bindings_out),
        "demand_document": str(args.demand_out) if args.demand_out else None,
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
