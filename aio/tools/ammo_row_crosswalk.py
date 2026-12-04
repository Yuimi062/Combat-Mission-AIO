"""CMBS ammo rows -> CMSF2 rows: native reuse when the host already carries the row, private shadow
rows (596+) otherwise.

What is preserved is the source *byte* inventory: every source row is emitted or reported with its own
raw bytes and hash, and a converted row carries the 108 source bytes with only the enumerated
title-local references rewritten (descriptor / class38 / model selector / counter category / chain).
What is NOT thereby preserved automatically is the host Name numbering: an Ammo row carries three
Name ordinals in the dictionary that owns the row (+0x04, +0x08 and +0x0C), and +0x0C is the display
Name the inventory/ammo-list consumer reads as a *host* ordinal (CMSF2 Ammo row 2 carries 1519,
"M193", at +0x0C).  Keeping a source ordinal there mislabels the row: CMBS 2418 is "VOG-30" while
CMSF2 2418 is "T-64BV", so an unremapped AGS-17 round displays "30mm T-64BV HE".  All three slots are
therefore routed through the prepared Name namespace: the host's own slot when the namespace proves a
complete raw Name-block match, else the prepared appended slot -- and the prepared slot only while the
prepared Name resource is actually loaded (the namespace document's ``runtime_ready`` /
``runtime_dictionary_binding``); with the resource unloaded a prepared-only Name blocks the row
instead of passing the source ordinal through.  Separately, a row whose *descriptor* Name text
differs from the host descriptor's is rebound to a private host-layout descriptor row (see
``ammo_private_descriptor_rows.json``) for the descriptor consumer; that binding is descriptor-slot
scoped and is not a row-level display-name claim.  This is an offline artifact: the descriptor table
is not installed, the Name dictionary is not loaded and no game process is run, so the runtime
display is not verified and the row is not called lossless.

A closed source row is first tested for native reuse (see ``decide_native_reuse``): when a host row is
byte-identical outside the ordinal and the chain pointer, and every title-local domain this module
already gates resolves to a value that row carries, the host row itself is the converted row and no
private copy is emitted (status ``native_row_reused``).  Everything else keeps the private shadow-row
path (status ``shadow_row_assigned`` or ``blocked``).

Reads:
  - source rows: ``--source-export-dir`` (canonical unified CMBS source export, read through
    aio/tools/source_record_input.py: entity types ``ammo``, ``ammo_descriptor``,
    ``ammo_descriptor_subview``, ``ammo_descriptor_effect_view``, ``ammo_class38``,
    ``ammo_class38_secondary``, ``ammo_model_view``, ``ammo_counter_category`` and the normalized
    Name dictionary).  Every source-side domain needed for the conversion is read from the export;
    an export that lacks one of these families is an incomplete input and the run stops naming it,
    because the fix is to re-run the existing generator, never to add a hand-kept source capture.
    The legacy hand capture mode (``--src-capture`` plus the descriptor/class38 capture files) stays
    available as an explicit forensic input and is selected only by passing it.
    The canonical rows are the static PE image bytes decoded by parser_cmbs.py; this module never
    claims they are a post-initializer runtime state.  The legacy source captures are not an input of
    this path at all: they are optional migration smoke evidence, readable only via the explicit
    ``--compare-legacy-captures`` reporting switch, which never gates a row.
  - host ammo row capture (schema aio.ghidra.ammo.capture.v1, rows grouped by chunks, 108 bytes hex)
  - descriptor views (descriptor row 76B, nested_subview 24B, nested_effect_view 32B).  In
    ``--source-export-dir`` mode all three come from the export (``ammo_descriptor``,
    ``ammo_descriptor_subview``, ``ammo_descriptor_effect_view``); in the explicit legacy capture
    mode they come from the capture file, and the host descriptor supplement stays a CMSF2 input.
  - counter categories: host categories are always the captured ``host_views``, and the source side is
    ``ammo_counter_category`` from the export (the legacy capture mode uses the document's own
    ``source_views``).  A category resolves only when exactly one host category carries the same Name
    text + three flag bytes + icon; the ``mappings`` claim is cross-checked, never trusted, and a
    missing view table blocks every category instead of promoting the claim.
  - model selector evidence: host ``host.views`` (0x28 stride) and, as the source side,
    ``ammo_model_view`` from the export (the legacy capture mode uses the document's
    ``source.views``).  A selector resolves only when exactly one host view carries the same kind
    DWORD and the same complete token bytes, or when it is the 0 sentinel the consumers gate on; the
    ``selector_map.mapping`` claim is kept and cross-checked, never trusted.  A selector that
    resolves to two interchangeable views, or to none, stays blocked, and a missing view side refuses
    to resolve anything beyond the sentinel instead of falling back to the claim.
  - Name dictionaries (source and host) for the descriptors' +0x40 name index: the descriptor
    signature zeroes that index, so equal signatures do not imply an equal name and the decoded text
    is compared separately
  - prepared physical-descriptor plans (``--descriptor-plans``,
    aio.ammo.physical-descriptor-plans.v1): the 76-byte host-layout physical row and prepared host
    Name index for a source descriptor whose Name text conflicts with the host descriptor.  Only a
    row that revalidates against the captured source/host descriptor views is emitted; an optional
    ``--name-namespace`` document cross-checks the prepared index against the prepared Name
    namespace.  The plans document never supplies a target index.
  - class view evidence (cmbs_ammo_class38_wave33.json: referenced 120B class rows + 32B secondary rows)
    plus an optional host supplement carrying the host class rows that no captured host Ammo row
    references, so the class38 content search covers the whole host class table
  - materialized vehicle stage2 (for ammo packet id inventory references)
  - def_entries.json (personnel ammo_packet_requests)
  - smallarm id list (written as constants; host does not model these ids as row refs)

Emits:
  - ammo_crosswalk.json  : per source row decision record + ``source_input`` stage/provenance,
    ``source_records`` (every canonical source row, converted or not, with its byte identity) and
    ``model_selector_domain`` and ``counter_domain`` (per-value classification and the evidence it
    rests on)
  - ammo_native_rows.json: rewritten shadow rows (schema aio.ammo-native-rows.v2; v2 because a
    private row's +0x14 may carry a pack-local descriptor reference instead of a native index)
  - ammo_private_descriptor_rows.json: one host-layout private descriptor row per source descriptor
    whose Name text conflicts with the host descriptor the Ammo rows map to (schema
    aio.ammo-private-descriptors.v1).  A bound private Ammo row carries
    ``PRIVATE_DESCRIPTOR_REFERENCE_BASE + descriptor_ordinal`` at +0x14 instead of a native
    descriptor index; the runtime owns the cross-pack union index and rewrites +0x14 before a
    descriptor consumer reads it.  The shared host descriptor is never modified.

Shadow id allocation: ascending source_id -> 596 + ordinal (596..).

Usage:
  # canonical: the source export must carry every family listed above
  python aio/tools/ammo_row_crosswalk.py --out-dir OUT --source-export-dir aio/.tmp/<generated-export>
  # explicit legacy capture mode (forensic input; never required by the canonical path)
  python aio/tools/ammo_row_crosswalk.py --out-dir OUT --src-capture aio/db/derived/equipment/cmbs_ammo_ghidra.json
  # optional migration verification of the export against those captures (report only)
  python aio/tools/ammo_row_crosswalk.py --out-dir OUT --source-export-dir DIR --compare-legacy-captures
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import struct
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

ROW_STRIDE = 108
SHADOW_BASE = 596
SMALLARM_IDS = [
    456, 457, 458, 459, 460, 461, 462, 463, 464, 467, 468, 469, 470,
    471, 472, 473, 474, 475, 481, 485, 493, 494, 496, 497, 499, 500, 501,
]

# Row field offsets, little endian (see capture layout).
OFF_ID = 0x00
OFF_TOKEN = 0x10
OFF_DESCRIPTOR = 0x14
OFF_CLASS38 = 0x38
# Ammo+0x40/0x44 are the two float inputs the row constructor scales (parser_cmbs decodes them as
# ``float_input_0x40``/``float_input_0x44``).  The row itself carries three Name dictionary
# ordinals at +0x04, +0x08 and +0x0C; +0x0C is the display Name the host inventory/ammo-list
# consumer reads as a host ordinal.  The descriptor row also carries a Name at +0x40 (DESC_NAME_OFF).
OFF_FLOAT_INPUT = 0x40
OFF_FLOAT_INPUT_LEN = 8
OFF_LINKED_ID = 0x48
OFF_LINKED_COUNT = 0x4C
OFF_MODEL = 0x54
OFF_COUNTER = 0x58
OFF_NEXT = 0x64
# The inlined constructor loop both titles run over each Ammo row (host FUN_007355B0, source
# FUN_0073D300) writes its output at +0x68:  float32(+0x1C [+100 when kind == 11]) squared, divided
# by float32(+0x28).  The analyzed PE image stores 0 there, so a private row frozen from the static
# bytes would reach the ballistic consumers (FUN_005BF100 mulss [edi+0x68]) with a zero factor.
OFF_CONSTRUCTOR_KIND = 0x30
OFF_CONSTRUCTOR_INPUT = 0x1C
OFF_CONSTRUCTOR_DIVISOR = 0x28
OFF_CONSTRUCTOR_OUTPUT = 0x68

# descriptor view offsets
DESC_SIG_SKIP = (0x40, 0x44)  # zeroed when building signature
DESC_NAME_OFF = 0x40  # Name dictionary index (decoded by the existing name-mismatch evidence)
SUBVIEW_OFF = 0x00
EFFECT_OFF = 0x08

# A private Ammo descriptor row is a host-layout physical record: the captured consumer view
# starts 4 bytes into every physical row, so the canonical-consumer Name index (+0x40) is the
# physical row's +0x44, and the physical +0x00..+0x03 is a header the native equality predicate
# reads (it is *not* the row's own table index and is preserved as captured).
DESC_PHYSICAL_STRIDE = 0x4C
DESC_VIEW_BASE_DELTA = 0x04
DESC_VIEW_NAME_OFF = 0x40
DESC_PHYSICAL_NAME_OFF = DESC_VIEW_NAME_OFF + DESC_VIEW_BASE_DELTA  # 0x44
DESC_PHYSICAL_HEADER_BYTES = DESC_VIEW_BASE_DELTA

# A private Ammo row never writes an append/union descriptor index into +0x14 (the runtime owns
# that allocation across packs).  The pack instead carries a pack-local reference value in a band
# no native descriptor index reaches; the loader/runtime resolves it to the union index it
# assigned and rewrites the row before the descriptor consumers read it.
PRIVATE_DESCRIPTOR_REFERENCE_BASE = 0x40000000
PRIVATE_DESCRIPTOR_ORDINAL_MAX = 0x0FFF
PRIVATE_DESCRIPTOR_SCHEMA = "aio.ammo-private-descriptors.v1"
# v2 because the descriptor-reference semantics of the packed rows changed: a private row's +0x14
# may hold a pack-local reference value instead of a native descriptor index.  A v1 loader must
# reject the document outright instead of reading that value as a native index.
AMMO_NATIVE_ROWS_SCHEMA = "aio.ammo-native-rows.v2"
DESCRIPTOR_PLAN_ROW_STATUS = "PRIVATE_RECORD_BYTES_PREPARED_INDEX_UNASSIGNED"
PRIVATE_DESCRIPTOR_ROW_STATUS = "PRIVATE_DESCRIPTOR_ROW_PREPARED_RUNTIME_UNION_INDEX_UNASSIGNED"

# Effect view (0x20 stride) DWORD offsets actually read by the single consumer function each side:
#   CMBS   FUN_00671920 (effect base 0x00B5FD6C), ref sites +0x00 0x00671b97, +0x04 0x00671c2a,
#          +0x08 0x00671bb3, +0x0C 0x00671bd5/0x00671c07, +0x10 0x00671b83, +0x14 0x00671bc1,
#          +0x18 0x00671bf9
#   CMSF2  FUN_00669DA0 (effect base 0x00B23794), ref sites +0x00 0x0066a017, +0x04 0x0066a0aa,
#          +0x08 0x0066a033, +0x0C 0x0066a055/0x0066a087, +0x10 0x0066a003, +0x14 0x0066a041,
#          +0x18 0x0066a079
# Neither enumerated consumer function references +0x1C (0x00B5FD88 / 0x00B237B0) or +0x1E
# (0x00B5FD8A / 0x00B237B2), and each effect base has one xref: those two paths are the extent of what
# is established. An indirect reader that computes the base another way is NOT excluded by this.
# Scope: "no reader on the enumerated consumer paths", not "no reader in either program".
DESC_EFFECT_CONSUMED = (0x00, 0x04, 0x08, 0x0C, 0x10, 0x14, 0x18)
DESC_EFFECT_IGNORED = (0x1C, 0x1F)  # inclusive byte range with no consumer on the enumerated paths

# Ghidra evidence for "nothing reads effect+0x1C / +0x1E" (needed before the consumed-field fallback).
DESCRIPTOR_EFFECT_EVIDENCE = {
    "source": {
        "program": "/cmbs_unpacked.exe",
        "effect_view_base": "0x00B5FD6C",
        "effect_view_stride": 0x20,
        "consumer": "FUN_00671920",
        "effect_base_xrefs": [{"from": "0x00671b97", "type": "DATA"}],
        "consumed_read_sites": {
            "+0x00": ["0x00671b97"],
            "+0x04": ["0x00671c2a"],
            "+0x08": ["0x00671bb3"],
            "+0x0C": ["0x00671bd5", "0x00671c07"],
            "+0x10": ["0x00671b83"],
            "+0x14": ["0x00671bc1"],
            "+0x18": ["0x00671bf9"],
        },
        "unconsumed_probe": {
            "+0x1C": {"addresses": ["0x00B5FD88", "0x00B5FDA8"], "references": []},
            "+0x1E": {"addresses": ["0x00B5FD8A", "0x00B5FDAA"], "references": []},
        },
    },
    "target": {
        "program": "/CM Shock Force 2.exe",
        "effect_view_base": "0x00B23794",
        "effect_view_stride": 0x20,
        "consumer": "FUN_00669DA0",
        "effect_base_xrefs": [{"from": "0x0066a017", "type": "DATA"}],
        "consumed_read_sites": {
            "+0x00": ["0x0066a017"],
            "+0x04": ["0x0066a0aa"],
            "+0x08": ["0x0066a033"],
            "+0x0C": ["0x0066a055", "0x0066a087"],
            "+0x10": ["0x0066a003"],
            "+0x14": ["0x0066a041"],
            "+0x18": ["0x0066a079"],
        },
        "unconsumed_probe": {
            "+0x1C": {"addresses": ["0x00B237B0", "0x00B237D0"], "references": []},
            "+0x1E": {"addresses": ["0x00B237B2", "0x00B237D2"], "references": []},
        },
    },
    "scope": (
        "each effect view base has exactly one xref, both consumers address rows as base+index*0x20 and "
        "read DWORDs +0x00..+0x18 only; no reference exists at row+0x1C or row+0x1E in either program"
    ),
}

# class view: 0x78 class row + 0x20 secondary row, both starting with the row's own index.
CLASS38_STRIDE = 120
CLASS38_SECONDARY_STRIDE = 32
CLASS38_SECONDARY_INDEX_OFF = 0x04
CLASS38_ROW_INDEX_OFF = 0x00
# +0x00 holds the row's own index in every captured source/host class and secondary row, and no consumer
# reads it as a value (the class table base has a single xref: the pointer build in the row constructor
# FUN_0069B400/FUN_006A3450), so content equality starts at +0x04.
CLASS38_CONTENT_START = 0x04

# stage2 inventory offsets (non 4-aligned -> struct.unpack_from)
INV_A_OFF = 0x249C
INV_B_OFF = 0x2512
INV_SLOTS = 7

DEFAULT_PATHS = {
    "src_capture": "aio/db/derived/equipment/cmbs_ammo_ghidra.json",
    "host_capture": "aio/db/derived/equipment/cmsf2_ammo_ghidra.json",
    "src_desc": "aio/db/derived/equipment/cmbs_ammo_descriptor_views_wave32.json",
    "host_desc": "aio/db/derived/equipment/cmsf2_ammo_descriptor_views_wave32.json",
    "host_desc_supplement": "aio/db/derived/equipment/cmsf2_ammo_descriptor_supplement_wave32.json",
    "counters": "aio/db/derived/equipment/cmbs_ammo_counters_wave31.json",
    "model_selectors": "aio/db/derived/equipment/cmbs_ammo_model_selectors.json",
    "stage2": "aio/db/derived/materialized_vehicles/cmbs_stage2.json",
    "def_entries": "aio/.tmp/AmmoConversion-20261105/def_entries.json",
    "class38": "aio/db/derived/equipment/cmbs_ammo_class38_wave33.json",
    "class38_supplement": (
        "aio/.tmp/AmmoBlockedImpl-20261105/cmsf2_ammo_class38_supplement.json"
    ),
    "src_names": "aio/db/dictionaries/cmbs_names.json",
    "host_names": "aio/db/dictionaries/cmsf2_names.json",
    "descriptor_plans": "aio/db/derived/equipment/ammo_physical_descriptor_plans.json",
}


# --------------------------------------------------------------------------- io


def _load_json(path: str) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _capture_items(path: str) -> Tuple[Dict[int, bytes], Dict[int, str]]:
    """Load an ammo row capture: ({ammo_id: raw 108-byte row}, {ammo_id: address}).

    ``chunks`` in the capture only records address/first_id/count metadata; the row bodies
    live in the top-level ``rows`` list as {id, address, raw_hex}.
    """
    doc = _load_json(path)
    stride = int(doc.get("stride") or doc.get("row_stride_bytes") or ROW_STRIDE)
    out: Dict[int, bytes] = {}
    addresses: Dict[int, str] = {}
    rows = doc.get("rows")
    if isinstance(rows, list):
        for item in rows:
            if not isinstance(item, dict):
                continue
            hexval = item.get("raw_hex") or item.get("hex")
            if not isinstance(hexval, str):
                continue
            raw = bytes.fromhex(hexval.strip())
            if len(raw) != stride:
                continue
            ammo_id = item.get("id")
            if not isinstance(ammo_id, int):
                ammo_id = struct.unpack_from("<I", raw, OFF_ID)[0]
            out[ammo_id] = raw
            address = item.get("address")
            if isinstance(address, str):
                addresses[ammo_id] = address
    if not out:
        for chunk in doc.get("chunks") or ():
            if isinstance(chunk, dict) and isinstance(chunk.get("rows"), list):
                for item in chunk["rows"]:
                    if not isinstance(item, dict):
                        continue
                    hexval = item.get("raw_hex") or item.get("hex")
                    if not isinstance(hexval, str):
                        continue
                    raw = bytes.fromhex(hexval.strip())
                    if len(raw) == stride:
                        ammo_id = item.get("id", struct.unpack_from("<I", raw, OFF_ID)[0])
                        out[ammo_id] = raw
                        address = item.get("address")
                        if isinstance(address, str):
                            addresses[ammo_id] = address
    return out, addresses


def load_capture(path: str) -> Dict[int, bytes]:
    """Load an ammo row capture: {ammo_id: raw row} (row addresses are dropped)."""
    return _capture_items(path)[0]


def load_capture_addresses(path: str) -> Dict[int, str]:
    """Load only the recorded row addresses of a capture: {ammo_id: address}."""
    return _capture_items(path)[1]


# --------------------------------------------------------------- canonical source
#
# The canonical CMBS source export is produced by aio/tools/source_generator_cmbs.py and read only
# through aio/tools/source_record_input.py.  This module never re-implements that reader: it asks for
# the entity types it needs and keeps the records' own identity (source_index, raw_va, raw_offset,
# raw_size, sha256) so every converted row can be traced back to source bytes.
#
# Stage: the canonical rows are the static PE image bytes decoded by parser_cmbs.py.  They are the
# source row payload this crosswalk rewrites; they are *not* claimed to be a post-initializer runtime
# state.  When a runtime capture is also supplied, the two are compared and a row that disagrees is
# recorded as a stage mismatch and blocked rather than converted.

MODEL_VIEW_STRIDE = 0x28
MODEL_VIEW_KIND_OFF = 0x00
MODEL_VIEW_TOKEN_OFF = 0x04
MODEL_VIEW_TOKEN_END = 0x24
MODEL_VIEW_SELF_NEXT_OFF = 0x24
MODEL_VIEW_CONSUMED = ((MODEL_VIEW_KIND_OFF, 4), (MODEL_VIEW_TOKEN_OFF, MODEL_VIEW_TOKEN_END - MODEL_VIEW_TOKEN_OFF))

# Every source-side domain this converter resolves comes from the export.  There is no fallback to a
# hand-kept source capture: an export produced by an older parser that lacks one of these families is
# an incomplete input, and the run stops with the family named so the existing generator is re-run.
SOURCE_EXPORT_ENTITY_TYPES = (
    "ammo",
    "ammo_descriptor",
    "ammo_descriptor_subview",
    "ammo_descriptor_effect_view",
    "ammo_class38",
    "ammo_class38_secondary",
    "ammo_model_view",
    "ammo_counter_category",
)
SOURCE_EXPORT_STRIDE = {
    "ammo": ROW_STRIDE,
    "ammo_descriptor": 76,
    "ammo_descriptor_subview": 0x18,
    "ammo_descriptor_effect_view": 0x20,
    "ammo_class38": CLASS38_STRIDE,
    "ammo_class38_secondary": CLASS38_SECONDARY_STRIDE,
    "ammo_model_view": MODEL_VIEW_STRIDE,
    "ammo_counter_category": 0x24,
}
SOURCE_STAGE_NOTE = (
    "static PE image bytes decoded by parser_cmbs.py from the declared CMBS build; the row payload is "
    "used as the source row, and no post-initializer runtime state is claimed for it. A runtime capture "
    "supplied alongside is compared, not substituted."
)

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))


def _source_reader() -> Any:
    """Import the shared canonical source reader (owned by aio/tools/source_record_input.py)."""
    if TOOLS_DIR not in sys.path:
        sys.path.insert(0, TOOLS_DIR)
    try:
        import source_record_input
    except ImportError as exc:  # pragma: no cover - depends on the sibling module landing
        raise RuntimeError(
            "--source-export-dir requires aio/tools/source_record_input.py to read the canonical "
            "source export; this module does not carry a second copy of that reader"
        ) from exc
    return source_record_input


def _index_entity_records(
    records: Sequence[Dict[str, Any]], entity_type: str, stride: int
) -> Tuple[Dict[int, bytes], Dict[int, Dict[str, Any]]]:
    """{source_index: raw bytes} plus the byte identity the export carries for each record."""
    rows: Dict[int, bytes] = {}
    identity: Dict[int, Dict[str, Any]] = {}
    for record in records:
        if not isinstance(record, dict):
            raise ValueError("canonical source export returned a non-object %s record" % entity_type)
        index = record.get("source_index")
        raw_hex = record.get("raw_bytes")
        if not isinstance(index, int):
            raise ValueError(
                "canonical %s record without an integer source_index: %r" % (entity_type, record)
            )
        if index in rows:
            raise ValueError(
                "canonical source export carries duplicate %s source_index %d; the table index is "
                "the only key this input has for that entity type" % (entity_type, index)
            )
        if not isinstance(raw_hex, str):
            raise ValueError(
                "canonical %s record %d has no raw_bytes hex" % (entity_type, index)
            )
        raw = bytes.fromhex(raw_hex)
        declared = record.get("raw_size")
        if isinstance(declared, int) and declared != len(raw):
            raise ValueError(
                "canonical %s record %d declares raw_size %d but carries %d bytes"
                % (entity_type, index, declared, len(raw))
            )
        if len(raw) != stride:
            raise ValueError(
                "canonical %s record %d carries %d bytes, expected %d"
                % (entity_type, index, len(raw), stride)
            )
        rows[index] = raw
        identity[index] = {
            "entity_type": record.get("entity_type", entity_type),
            "source_title": record.get("source_title"),
            "source_version": record.get("source_version"),
            "raw_va": record.get("raw_va"),
            "raw_offset": record.get("raw_offset"),
            "raw_size": len(raw),
            "raw_sha256": hashlib.sha256(raw).hexdigest(),
            "extractor": record.get("extractor"),
        }
    return rows, identity


def _decoded_fields(records: Sequence[Dict[str, Any]]) -> Dict[int, Dict[str, Any]]:
    """{source_index: {field_name: value}} from the export's declared field decodes.

    Only used for families whose meaning is carried by a field a raw hex slice can not resolve (the
    counter category's icon is a text pointer).  Missing decodes are not an error: the caller records
    that the comparison had to fall back to the fields the raw bytes carry.
    """
    out: Dict[int, Dict[str, Any]] = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        index = record.get("source_index")
        if not isinstance(index, int):
            continue
        fields = record.get("decoded_fields") or record.get("fields") or []
        values: Dict[str, Any] = {}
        if isinstance(fields, dict):
            values = dict(fields)
        elif isinstance(fields, list):
            for field in fields:
                if isinstance(field, dict) and field.get("name"):
                    values[str(field["name"])] = field.get("value")
        if values:
            out[index] = values
    return out


def load_source_export(export_dir: str) -> Dict[str, Any]:
    """Read the canonical CMBS source export for the ammo family through the shared reader.

    Returns ``{"rows": {entity_type: {source_index: bytes}}, "identity": {...}, "names": {...},
    "meta": {...}}``.  Nothing is filtered by host availability and no record is keyed by anything
    other than its own ``source_index``; a duplicate source_index inside one table is reported as an
    error instead of being collapsed.
    """
    module = _source_reader()
    reader = module.open_source_records(export_dir)
    # One parse: read_many loads every requested family from a single decode of the source-fields
    # artifact (the schema is 100 MB+), so the declared-domain check runs off the cheap run index
    # before it and metadata() after it is served from that same parse.
    declared = set(reader.declared_domain_order())
    declared |= set(
        ((reader.run_index().get("checks") or {}).get("source_fields") or {}).get(
            "entity_type_counts") or {}
    )
    try:
        documents = reader.read_many(list(SOURCE_EXPORT_ENTITY_TYPES))
    except module.SourceRecordInputError as exc:
        missing = [t for t in SOURCE_EXPORT_ENTITY_TYPES if t not in declared]
        if not missing:
            raise
        raise ValueError(
            "the source export at %r does not carry %s. Every source-side domain this converter "
            "resolves is read from the export, so an older export is an incomplete input: re-run the "
            "existing generator (python aio/tools/source_generator_cmbs.py --manifest "
            "aio/analysis/cmbs_source_generator_manifest.json --output-dir <dir>) instead of adding "
            "a hand-kept source capture" % (export_dir, ", ".join(missing))
        ) from exc
    metadata = reader.metadata() or {}
    rows_by_type: Dict[str, Dict[int, bytes]] = {}
    identity_by_type: Dict[str, Dict[int, Dict[str, Any]]] = {}
    decoded_by_type: Dict[str, Dict[int, Dict[str, Any]]] = {}
    empty_types: List[str] = []
    for entity_type in SOURCE_EXPORT_ENTITY_TYPES:
        records = documents.get(entity_type) or []
        if not records:
            # A declared family with zero rows is an empty domain, not a broken export: the empty
            # table is reported and any conversion that needs a value from it blocks that row.
            empty_types.append(entity_type)
        rows, identity = _index_entity_records(records, entity_type, SOURCE_EXPORT_STRIDE[entity_type])
        rows_by_type[entity_type] = rows
        identity_by_type[entity_type] = identity
        decoded_by_type[entity_type] = _decoded_fields(records)
    names: Dict[int, str] = {}
    for entry in reader.names() or []:
        if not isinstance(entry, dict):
            continue
        index = entry.get("source_index")
        if isinstance(index, int) and index not in names:
            names[index] = entry.get("text") or ""
    layouts = (metadata or {}).get("row_layouts") or {}
    meta: Dict[str, Any] = {
        "export_dir": os.path.abspath(export_dir),
        "stage": SOURCE_STAGE_NOTE,
        "entity_type_counts": {
            entity_type: len(rows_by_type[entity_type]) for entity_type in SOURCE_EXPORT_ENTITY_TYPES
        },
        "row_layouts": {
            entity_type: layouts.get(entity_type) for entity_type in SOURCE_EXPORT_ENTITY_TYPES
        },
        "source_title": metadata.get("source_title") if isinstance(metadata, dict) else None,
        "source_version": metadata.get("source_version") if isinstance(metadata, dict) else None,
        "source_binary": metadata.get("source_binary") if isinstance(metadata, dict) else None,
        "name_entries": len(names),
        "empty_entity_types": empty_types,
    }
    return {
        "rows": rows_by_type,
        "identity": identity_by_type,
        "decoded": decoded_by_type,
        "names": names,
        "meta": meta,
    }


def _compare_row_set(
    label: str,
    path: Optional[str],
    export_rows: Dict[int, bytes],
    loader: Any,
) -> Dict[str, Any]:
    """Compare one canonical export table with the legacy capture it replaces (report only)."""
    entry: Dict[str, Any] = {
        "label": label,
        "path": path,
        "status": "input_not_provided",
        "comparable_rows": 0,
        "equal_rows": 0,
        "differing_ids": [],
        "capture_only_ids": [],
        "export_only_ids": [],
    }
    if not path:
        return entry
    if not os.path.exists(path):
        entry["status"] = "input_missing"
        return entry
    try:
        rows = loader(path)
    except (OSError, ValueError, KeyError) as exc:
        entry["status"] = "input_unreadable"
        entry["error"] = str(exc)
        return entry
    common = sorted(set(rows) & set(export_rows))
    differing = [index for index in common if rows[index] != export_rows[index]]
    entry.update({
        "status": "compared",
        "comparable_rows": len(common),
        "equal_rows": len(common) - len(differing),
        "differing_ids": differing,
        "capture_only_ids": sorted(set(rows) - set(export_rows)),
        "export_only_ids": sorted(set(export_rows) - set(rows)),
    })
    return entry


def _compare_class38_rows(
    path: Optional[str],
    export_class: Dict[int, bytes],
    export_secondary: Dict[int, bytes],
) -> Dict[str, Any]:
    """Compare the export's class38 tables with the wave33 referenced-row capture."""
    entry = {
        "label": "ammo_class38",
        "path": path,
        "status": "input_not_provided",
        "class": None,
        "secondary": None,
    }
    if not path:
        return entry
    if not os.path.exists(path):
        entry["status"] = "input_missing"
        return entry
    try:
        (cap_class, cap_sec), _host, _meta = load_class38_tables(path)
    except (OSError, ValueError, KeyError) as exc:
        entry["status"] = "input_unreadable"
        entry["error"] = str(exc)
        return entry
    entry["status"] = "compared"
    entry["class"] = _compare_row_set("ammo_class38", path, export_class, lambda _p: cap_class)
    entry["secondary"] = _compare_row_set(
        "ammo_class38_secondary", path, export_secondary, lambda _p: cap_sec
    )
    return entry


def verify_source_export(
    export: Dict[str, Any],
    src_capture: Optional[str],
    src_desc: Optional[str],
    class38_path: Optional[str],
    compare_legacy_captures: bool = False,
) -> Dict[str, Any]:
    """Compare the canonical static export with the legacy captures (migration smoke evidence).

    The legacy captures are NOT an input of the canonical path: a conversion from
    ``--source-export-dir`` neither requires them to exist nor to be regenerated.  When
    ``compare_legacy_captures`` is set the export is diffed against them purely as evidence that the
    new source product describes the same bytes as the hand-kept snapshot.  The result is reported
    and never gates a row: there is no blocking mode.
    """
    if not compare_legacy_captures:
        return {
            "status": "not_requested",
            "note": (
                "the legacy capture comparison is migration smoke evidence only; it is not part of "
                "the canonical conversion and nothing here gates a row. Pass --compare-legacy-captures "
                "to diff"
            ),
            "reported_differing_ids": [],
            "global_gaps": [],
        }
    rows_by_type = export["rows"]
    ammo = _compare_row_set("ammo", src_capture, rows_by_type["ammo"], load_capture)
    descriptors = _compare_row_set(
        "ammo_descriptor",
        src_desc,
        rows_by_type["ammo_descriptor"],
        lambda path: load_descriptor_views(path)[0],
    )
    class38 = _compare_class38_rows(
        class38_path, rows_by_type["ammo_class38"], rows_by_type["ammo_class38_secondary"]
    )
    comparisons = {"ammo": ammo, "ammo_descriptor": descriptors, "ammo_class38": class38}
    compared = [entry for entry in comparisons.values() if entry.get("status") == "compared"]
    gaps: List[Dict[str, Any]] = []
    for entry in comparisons.values():
        if entry.get("status") != "compared":
            gaps.append({
                "id": "source_stage_not_compared_" + str(entry.get("label")),
                "detail": (
                    "legacy capture %r was not compared (%s); the export rows it would cover are not "
                    "checked against the runtime/consumer state"
                    % (entry.get("path"), entry.get("status"))
                ),
            })
    if ammo.get("differing_ids"):
        gaps.append({
            "id": "source_stage_mismatch_reported",
            "detail": (
                "%d AMMO rows differ between the canonical export and the legacy stream capture. This "
                "is migration smoke evidence only: the exported bytes are the source of record and the "
                "rows convert from them; no row is gated by this comparison"
                % len(ammo["differing_ids"])
            ),
            "ids": ammo["differing_ids"],
        })
    for key, entry in (("ammo_descriptor", descriptors), ("ammo_class38", class38)):
        if key == "ammo_class38":
            differing = sorted(set(
                (entry.get("class") or {}).get("differing_ids") or []
            ) | set((entry.get("secondary") or {}).get("differing_ids") or []))
        else:
            differing = list(entry.get("differing_ids") or [])
        if differing:
            gaps.append({
                "id": "source_stage_mismatch_" + key,
                "detail": (
                    "%d %s records differ between the export and the legacy capture; rows resolving "
                    "through them are mapped from the export bytes, not from the captured ones"
                    % (len(differing), key)
                ),
                "ids": differing,
            })
    return {
        "status": "compared" if compared else "not_compared",
        "note": (
            "migration smoke evidence: the export is the source of record and the captures are the "
            "runtime/consumer state read earlier. Equal rows are the same bytes; differing rows are "
            "reported, never merged, and never gate a row"
        ),
        "ammo_rows": ammo,
        "ammo_descriptors": descriptors,
        "ammo_class38": class38,
        "reported_differing_ids": list(ammo.get("differing_ids") or []),
        "global_gaps": gaps,
    }


def _collect_view_container(doc: Any, stride: int) -> Dict[int, bytes]:
    """Pull {key: bytes} out of a descriptor view document.

    Handles {rows:[{key, raw_hex}]}, {views:{key:hex}} and plain {key:hex} forms.
    """
    out: Dict[int, bytes] = {}
    if not isinstance(doc, dict):
        return out

    def _put(key: Any, val: Any) -> None:
        try:
            k = int(key)
        except (TypeError, ValueError):
            return
        if isinstance(val, str):
            try:
                raw = bytes.fromhex(val.strip())
            except ValueError:
                return
        elif isinstance(val, (bytes, bytearray)):
            raw = bytes(val)
        else:
            return
        if len(raw) == stride:
            out[k] = raw

    container = doc.get("views") or doc.get("rows") or doc.get("entries")
    if isinstance(container, dict):
        for k, v in container.items():
            _put(k, v)
    elif isinstance(container, list):
        for item in container:
            if not isinstance(item, dict):
                continue
            key = item.get("ammo_id", item.get("id", item.get("key")))
            for field in ("raw_hex", "hex", "row_hex", "bytes", "data"):
                if isinstance(item.get(field), str):
                    _put(key, item[field])
                    break
    else:
        for k, v in doc.items():
            if k in ("schema", "note", "notes", "generated", "row_stride_bytes"):
                continue
            _put(k, v)
    return out


def _nested_view_containers(doc: Any) -> Tuple[Dict[int, bytes], Dict[int, bytes]]:
    """Pull the nested subview (24B) and effect (32B) tables out of a descriptor view document."""
    subview = _collect_view_container(
        doc.get("nested_subview") or doc.get("subviews") or doc.get("subview") or {}, 24
    )
    effect = _collect_view_container(
        doc.get("nested_effect_view") or doc.get("effects") or doc.get("effect_view") or {}, 32
    )
    return subview, effect


def load_nested_descriptor_views(path: str) -> Tuple[Dict[int, bytes], Dict[int, bytes]]:
    """Return only (subview 24B by index, effect 32B by index).

    Legacy capture mode only: the canonical export carries these tables as their own entity types
    (``ammo_descriptor_subview`` / ``ammo_descriptor_effect_view``) and never needs this reader.
    """
    return _nested_view_containers(_load_json(path))


def load_descriptor_views(
    path: str, supplement: Optional[str] = None
) -> Tuple[Dict[int, bytes], Dict[int, bytes], Dict[int, bytes]]:
    """Return (descriptor 76B by ammo id, subview 24B by index, effect 32B by index).

    The supplement file only carries extra host descriptor rows (e.g. id 36) that the
    wave32 consumer capture did not reach.
    """
    doc = _load_json(path)
    desc = _collect_view_container(doc, 76)
    subview, effect = _nested_view_containers(doc)
    if supplement and os.path.exists(supplement):
        desc.update(_collect_view_container(_load_json(supplement), 76))
    return desc, subview, effect


# ------------------------------------------------------------------ descriptors


def descriptor_signature(
    desc_row: bytes,
    subviews: Dict[int, bytes],
    effects: Dict[int, bytes],
) -> Optional[bytes]:
    """Signature = descriptor row (+0x40..+0x44 zeroed) + subview(row+0) + effect(subview+8)."""
    if not desc_row:
        return None
    buf = bytearray(desc_row)
    lo, hi = DESC_SIG_SKIP
    if lo < len(buf):
        for i in range(lo, min(hi, len(buf))):
            buf[i] = 0
    sub_key = struct.unpack_from("<I", desc_row, SUBVIEW_OFF)[0] if len(desc_row) >= 4 else 0
    sub = subviews.get(sub_key)
    if sub is None:
        # fall back to positional lookup when the descriptor stores no explicit key
        sub = subviews.get(0) if 0 in subviews and len(subviews) == 1 else None
    if sub is None:
        return None
    eff_key = struct.unpack_from("<I", sub, EFFECT_OFF)[0]
    eff = effects.get(eff_key)
    if eff is None:
        return None
    return bytes(buf) + sub + eff


def _descriptor_selector(desc_row: Optional[bytes]) -> Optional[int]:
    if not desc_row or len(desc_row) < 8:
        return None
    return struct.unpack_from("<I", desc_row, 0x04)[0]


def _diff_offsets(a: bytes, b: bytes, limit: int = 24) -> List[int]:
    out: List[int] = []
    for i in range(min(len(a), len(b))):
        if a[i] != b[i]:
            out.append(i)
            if len(out) >= limit:
                break
    return out


def descriptor_consumed_signature(
    desc_row: bytes,
    subviews: Dict[int, bytes],
    effects: Dict[int, bytes],
) -> Optional[bytes]:
    """Signature over consumed fields only: descriptor (same +0x40..+0x44 skip) + subview + read DWORDs.

    The effect view bytes outside DESC_EFFECT_CONSUMED (i.e. +0x1C..+0x1F) are dropped. That is only
    legitimate because neither program reads them: the effect base of each title has a single xref, the
    consumer reads +0x00..+0x18, and no reference exists at effect+0x1C / effect+0x1E.
    """
    if not desc_row:
        return None
    buf = bytearray(desc_row)
    lo, hi = DESC_SIG_SKIP
    if lo < len(buf):
        for i in range(lo, min(hi, len(buf))):
            buf[i] = 0
    sub_key = struct.unpack_from("<I", desc_row, SUBVIEW_OFF)[0] if len(desc_row) >= 4 else 0
    sub = subviews.get(sub_key)
    if sub is None:
        return None
    eff_key = struct.unpack_from("<I", sub, EFFECT_OFF)[0]
    eff = effects.get(eff_key)
    if eff is None:
        return None
    parts = [bytes(buf), sub]
    for off in DESC_EFFECT_CONSUMED:
        if off + 4 <= len(eff):
            parts.append(eff[off:off + 4])
        else:
            return None
    return b"".join(parts)


def _descriptor_name_text(row: bytes, names: Optional[Dict[int, str]]) -> Optional[str]:
    """Resolve a descriptor row's Name dictionary index (+0x40) to its text."""
    if names is None or len(row) < DESC_NAME_OFF + 4:
        return None
    return names.get(_u32(row, DESC_NAME_OFF))


def build_descriptor_map(
    src: Tuple[Dict[int, bytes], Dict[int, bytes], Dict[int, bytes]],
    host: Tuple[Dict[int, bytes], Dict[int, bytes], Dict[int, bytes]],
    consumed_fallback: bool = True,
    names: Optional[Tuple[Dict[int, str], Dict[int, str]]] = None,
) -> Dict[int, Dict[str, Any]]:
    """Map each source descriptor id to host id by exact signature over ALL host ids.

    When the complete signature has no host hit, the consumed-field signature is retried so a source
    descriptor whose only difference sits in an unread effect byte can still be mapped; those entries
    are marked ``unique_consumed_fields`` and record which offsets were ignored.

    ``names`` = (source Name dictionary, host Name dictionary).  The signature zeroes descriptor
    +0x40..+0x43, which is the descriptor's Name dictionary index, so equal signatures do not imply an
    equal display name.  With ``names`` supplied every entry also resolves that index on both sides and
    reports the real text; ``identity_host_id`` is then set only when the texts are equal, so a row can
    be rewritten onto the host descriptor (``host_id``) without claiming the two descriptors are the
    same identity.  Without ``names`` the comparison is not performed and ``identity_host_id`` equals
    ``host_id``.
    """
    src_desc, src_sub, src_eff = src
    host_desc, host_sub, host_eff = host
    host_consumed: Optional[Dict[bytes, List[int]]] = None
    host_sigs: Dict[bytes, List[int]] = {}
    for host_id, row in host_desc.items():
        sig = descriptor_signature(row, host_sub, host_eff)
        if sig is None:
            continue
        host_sigs.setdefault(sig, []).append(host_id)

    def _name_block(src_id: int, cand_ids: Sequence[int]) -> Dict[str, Any]:
        """Real Name dictionary text on both sides for this descriptor and its candidates."""
        if names is None:
            return {"status": "not_compared"}
        src_names, host_names = names
        src_index = _u32(src_desc[src_id], DESC_NAME_OFF)
        src_text = src_names.get(src_index)
        candidates = []
        for host_id in cand_ids:
            host_index = _u32(host_desc[host_id], DESC_NAME_OFF)
            host_text = host_names.get(host_index)
            candidates.append({
                "host_id": host_id,
                "host_name_index": host_index,
                "host_text": host_text,
                "equal": host_text is not None and host_text == src_text,
            })
        equal_ids = [c["host_id"] for c in candidates if c["equal"]]
        block: Dict[str, Any] = {
            "source_name_index": src_index,
            "source_text": src_text,
            "candidates": candidates,
            "equal_candidates": equal_ids,
            "status": (
                "equal" if equal_ids else "conflict" if candidates else "not_comparable"
            ),
            "support": (
                "descriptor +0x40 is the Name dictionary index; the two titles index the same text "
                "strings through their own dictionaries, so the decoded text is comparable directly"
            ),
        }
        if len(candidates) == 1 and candidates[0]["host_id"] is not None:
            block["host_name_index"] = candidates[0]["host_name_index"]
            block["host_text"] = candidates[0]["host_text"]
        return block

    result: Dict[int, Dict[str, Any]] = {}
    for src_id in sorted(src_desc):
        sig = descriptor_signature(src_desc[src_id], src_sub, src_eff)
        if sig is None:
            result[src_id] = {
                "host_id": None,
                "identity_host_id": None,
                "candidates": [],
                "status": "no_signature",
                "diff": [],
            }
            continue
        hits = sorted(host_sigs.get(sig, []))
        if len(hits) == 1:
            name_block = _name_block(src_id, hits)
            result[src_id] = {
                "host_id": hits[0],
                "identity_host_id": hits[0] if name_block.get("status") != "conflict" else None,
                "candidates": hits,
                "status": "unique",
                "diff": [],
                "name_text": name_block,
            }
        elif len(hits) > 1:
            chosen = hits[0]
            name_block = _name_block(src_id, hits)
            equal = list(name_block.get("equal_candidates") or [])
            result[src_id] = {
                "host_id": chosen,
                "identity_host_id": equal[0] if len(equal) == 1 else None,
                "candidates": hits,
                "status": "multiple",
                "diff": _diff_offsets(sig, descriptor_signature(host_desc[chosen], host_sub, host_eff) or b""),
                "name_text": name_block,
            }
        else:
            nearest: Optional[Tuple[int, int, List[int]]] = None
            for host_id, row in host_desc.items():
                other = descriptor_signature(row, host_sub, host_eff)
                if other is None or len(other) != len(sig):
                    continue
                diff = _diff_offsets(sig, other)
                ndiff = sum(1 for i in range(len(sig)) if sig[i] != other[i])
                cand = (ndiff, host_id, diff)
                if nearest is None or cand[0] < nearest[0]:
                    nearest = cand
            result[src_id] = {
                "host_id": None,
                "identity_host_id": None,
                "candidates": [],
                "status": "missing",
                "diff": nearest[2][:8] if nearest else [],
                "name_text": _name_block(src_id, []),
            }
            if consumed_fallback:
                if host_consumed is None:
                    host_consumed = {}
                    for host_id, row in host_desc.items():
                        csig = descriptor_consumed_signature(row, host_sub, host_eff)
                        if csig is not None:
                            host_consumed.setdefault(csig, []).append(host_id)
                cons = descriptor_consumed_signature(src_desc[src_id], src_sub, src_eff)
                cons_hits = sorted(host_consumed.get(cons, [])) if cons is not None else []
                if len(cons_hits) == 1:
                    name_block = _name_block(src_id, cons_hits)
                    result[src_id] = {
                        "host_id": cons_hits[0],
                        "identity_host_id": None,  # consumed-field scope is never identity-grade
                        "candidates": cons_hits,
                        "status": "unique_consumed_fields",
                        "diff": result[src_id]["diff"],
                        "ignored_offsets": [
                            "effect_view+0x%02X..+0x%02X" % DESC_EFFECT_IGNORED
                        ],
                        "name_text": name_block,
                    }
                elif len(cons_hits) > 1:
                    result[src_id] = {
                        "host_id": None,
                        "identity_host_id": None,
                        "candidates": cons_hits,
                        "status": "multiple_consumed_fields",
                        "diff": result[src_id]["diff"],
                        "ignored_offsets": [
                            "effect_view+0x%02X..+0x%02X" % DESC_EFFECT_IGNORED
                        ],
                        "name_text": _name_block(src_id, cons_hits),
                    }
    return result


# --------------------------------------------------- private descriptor rows


def load_descriptor_plans(
    path: Optional[str],
) -> Tuple[Optional[Dict[str, Any]], Dict[int, Dict[str, Any]]]:
    """Load the prepared physical-descriptor plan rows (aio.ammo.physical-descriptor-plans.v1).

    The plans document is evidence preparation only: every row keeps
    ``target_descriptor_index: null`` and ``runtime_ready: false``.  This module reads the prepared
    physical bytes and the prepared Name index from it; it never trusts a target index from it.
    """
    if not path:
        return None, {}
    doc = _load_json(path)
    if not isinstance(doc, dict):
        raise ValueError(f"descriptor plans are not a JSON object: {path}")
    if doc.get("schema") != "aio.ammo.physical-descriptor-plans.v1":
        raise ValueError(
            f"descriptor plans declare schema {doc.get('schema')!r}, not "
            f"'aio.ammo.physical-descriptor-plans.v1': {path}")
    if doc.get("runtime_ready") is not False or doc.get("private_indices_allocated") != 0:
        raise ValueError(
            f"descriptor plans must keep runtime_ready=false and allocate no private index: {path}")
    rows: Dict[int, Dict[str, Any]] = {}
    for item in doc.get("rows") or []:
        if not isinstance(item, dict):
            raise ValueError(f"descriptor plan row is not an object: {path}")
        descriptor_id = item.get("source_descriptor_id")
        if type(descriptor_id) is not int or descriptor_id in rows:
            raise ValueError(
                f"descriptor plan row has an invalid or duplicate source_descriptor_id: {path}")
        rows[descriptor_id] = item
    return doc, rows


def load_name_namespace(path: Optional[str]) -> Dict[int, Dict[str, Any]]:
    """Load ``aio.cmbs.name-namespace.v1`` entries by source Name index (optional cross-check)."""
    if not path:
        return {}
    doc = _load_json(path)
    schema = doc.get("schema") if isinstance(doc, dict) else None
    if not isinstance(doc, dict) or schema != "aio.cmbs.name-namespace.v1":
        raise ValueError(
            f"name namespace declares schema {schema!r}, not "
            f"'aio.cmbs.name-namespace.v1': {path}")
    entries: Dict[int, Dict[str, Any]] = {}
    for entry in doc.get("entries") or []:
        if not isinstance(entry, dict):
            continue
        source_index = entry.get("source_index")
        if type(source_index) is int:
            entries[source_index] = entry
    return entries


def name_namespace_prepared_loaded(path: Optional[str]) -> bool:
    """Whether the prepared appended Name resource the namespace describes is loaded.

    The document states it twice (``runtime_ready`` and ``runtime_dictionary_binding``).  A prepared
    appended ordinal is only writable while the resource that owns those slots is really loaded, so
    anything short of a loaded binding keeps the prepared route closed and a missing document closes
    it as well.
    """
    if not path:
        return False
    doc = _load_json(path)
    if not isinstance(doc, dict):
        return False
    binding = str(doc.get("runtime_dictionary_binding") or "")
    return doc.get("runtime_ready") is True and "NOT_LOADED" not in binding


def _private_descriptor_document(
    rows: List[Dict[str, Any]], gaps: List[Dict[str, Any]], plans_path: Optional[str],
) -> Dict[str, Any]:
    by_source = {str(row["source_descriptor_id"]): row["descriptor_ordinal"] for row in rows}
    return {
        "schema": PRIVATE_DESCRIPTOR_SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "host_row_stride_bytes": DESC_PHYSICAL_STRIDE,
        "physical_record_stride_bytes": DESC_PHYSICAL_STRIDE,
        "source_ammo_row_stride_bytes": ROW_STRIDE,
        "descriptor_plans_ref": plans_path,
        "descriptor_index_allocation": {
            "owner": "runtime",
            "mode": "cross_pack_union",
            "rule": (
                "the producer never writes a union/append descriptor index; the runtime unions the "
                "private rows by (source_title, source_descriptor_id), checks byte equality for a "
                "duplicate, assigns the index after the native descriptor rows, and only then "
                "rewrites the bound Ammo rows' +0x14"
            ),
        },
        "ammo_row_reference": {
            "offset": "+0x14",
            "encoding": "pack_descriptor_reference_u32",
            "base": "0x%08X" % PRIVATE_DESCRIPTOR_REFERENCE_BASE,
            "ordinal": "reference_value - base",
            "ordinal_limit": PRIVATE_DESCRIPTOR_ORDINAL_MAX,
            "rule": (
                "a bound private Ammo row carries base+ordinal at +0x14 instead of a native "
                "descriptor index; the runtime resolves the ordinal to the union index it assigned "
                "and writes that index into the row before any descriptor consumer reads it.  A "
                "value in this band that has no matching row here is an error, never a fallback to "
                "the host descriptor"
            ),
        },
        "consumer_window": {
            "canonical_view_row_base_delta_bytes": DESC_VIEW_BASE_DELTA,
            "canonical_view_name_offset_bytes": "0x%02X" % DESC_VIEW_NAME_OFF,
            "physical_row_name_offset_bytes": "0x%02X" % DESC_PHYSICAL_NAME_OFF,
            "physical_row_header_bytes": DESC_PHYSICAL_HEADER_BYTES,
            "rule": (
                "the captured consumer view starts 4 bytes into each physical 0x4C row, so the "
                "Name index the consumers read at view+0x40 is stored at physical+0x44; the "
                "physical +0x00..+0x03 header is read by a native equality predicate and is "
                "preserved byte-for-byte, not overwritten with a table index"
            ),
        },
        "header_value_scope": {
            "offset": "+0x00",
            "bytes": DESC_PHYSICAL_HEADER_BYTES,
            "value": "preserved source/host value",
            "native_observation": (
                "all 40 native rows carry 0..39, one value per row, and four captured operands read "
                "physical_delta 0; that column is therefore consistent with a packed class code and "
                "with a descriptor identity alike"),
            "captured_reader": (
                "the only captured consumer compares the value to the constant 6, which is evidence "
                "for value semantics but not proof"),
            "ambiguity": (
                "class-code vs identity is unresolved by the captured evidence.  This document "
                "preserves the source value (6 for the ABHE row, which is also the native host row's "
                "value) so the private row differs from the host row only in the Name index; the "
                "runtime must not rewrite +0x00.  The identity reading, under which an appended row "
                "would carry its union index, remains UNVERIFIED and is deliberately not implemented"),
        },
        "rows": rows,
        "by_source_descriptor": by_source,
        "gaps": gaps,
        "summary": {
            "private_descriptor_rows": len(rows),
            "source_descriptors": sorted(int(key) for key in by_source),
            "source_ammo_ids": sorted({sid for row in rows for sid in row["source_ammo_ids"]}),
            "name_preserved_rows": sum(1 for row in rows if row["prepared_name_text"] is not None),
            "rows_requiring_name_resource_extension": sum(
                1 for row in rows if row["requires_name_resource_extension"]),
            "unresolved_descriptors": [gap["source_descriptor_id"] for gap in gaps],
            "private_indices_allocated": 0,
        },
        "limits": [
            "These rows are offline conversion artifacts with a host-layout physical record and a "
            "prepared Name index; no descriptor table was installed, no Name dictionary was loaded "
            "and no game process was run.",
            "Nested subview/effect indexes are the proven host values carried by the host-layout "
            "payload; source indexes are never written into the host row.",
            "The runtime owns the cross-pack union index; this document intentionally carries no "
            "append index and must not be installed by simply appending it to the captured table.",
            "The physical +0x00 header is preserved as the source value. Native evidence is "
            "ambiguous between a packed class code and a descriptor identity (all 40 native rows "
            "carry 0..39, one per row, and the only captured reader compares to the constant 6); "
            "the identity reading remains unverified and is not implemented.",
        ],
    }


def prepare_private_descriptor_rows(
    used_descriptor_ids: Sequence[int],
    src_desc: Dict[int, bytes],
    host_desc: Dict[int, bytes],
    desc_map: Dict[int, Dict[str, Any]],
    plan_rows: Dict[int, Dict[str, Any]],
    plans_path: Optional[str],
    source_names: Dict[int, str],
    host_names: Dict[int, str],
    ammo_by_descriptor: Dict[int, List[int]],
    namespace_by_source: Optional[Dict[int, Dict[str, Any]]] = None,
) -> Tuple[Dict[str, Any], Dict[int, Dict[str, Any]], List[Dict[str, Any]]]:
    """Prepare one host-layout private descriptor row per name-conflicting source descriptor.

    A row is emitted only when the source descriptor's Name text differs from the host descriptor
    the Ammo row is rewritten to, the prepared physical record revalidates against the captured
    source view, the captured host view (identical except the Name index) and the Name namespace,
    and the prepared Name index resolves to the source text in the host Name dictionary.  Every
    failing condition leaves the Ammo row on the host descriptor and records a gap; nothing is
    guessed.
    """
    namespace_by_source = namespace_by_source or {}
    rows: List[Dict[str, Any]] = []
    refs: Dict[int, Dict[str, Any]] = {}
    gaps: List[Dict[str, Any]] = []
    ordinal = 0
    for descriptor_id in sorted(set(used_descriptor_ids)):
        entry = desc_map.get(descriptor_id) or {}
        name_block = entry.get("name_text") or {}
        if name_block.get("status") != "conflict":
            continue
        reasons: List[str] = []
        plan = plan_rows.get(descriptor_id)
        source_view = src_desc.get(descriptor_id)
        host_id = entry.get("host_id")
        host_view = host_desc.get(host_id) if type(host_id) is int else None
        if plan is None:
            reasons.append("descriptor_plan_row_missing")
        if source_view is None or len(source_view) != DESC_PHYSICAL_STRIDE:
            reasons.append("source_descriptor_view_missing")
        if host_view is None or len(host_view) != DESC_PHYSICAL_STRIDE:
            reasons.append("host_descriptor_view_missing")
        source_physical = b""
        prepared = b""
        if plan is not None:
            try:
                source_physical = bytes.fromhex(plan["source_raw_hex"])
                prepared = bytes.fromhex(plan["prepared_raw_hex"])
            except (KeyError, TypeError, ValueError):
                reasons.append("descriptor_plan_bytes_invalid")
        if plan is not None and not reasons:
            if plan.get("status") != DESCRIPTOR_PLAN_ROW_STATUS:
                reasons.append("descriptor_plan_status_not_prepared")
            if plan.get("runtime_ready") is not False or plan.get("target_descriptor_index") is not None:
                reasons.append("descriptor_plan_allocates_target_index")
            if len(source_physical) != DESC_PHYSICAL_STRIDE or len(prepared) != DESC_PHYSICAL_STRIDE:
                reasons.append("descriptor_plan_record_length")
            elif (source_physical[DESC_PHYSICAL_HEADER_BYTES:]
                  != source_view[:DESC_PHYSICAL_STRIDE - DESC_PHYSICAL_HEADER_BYTES]):
                reasons.append("descriptor_plan_source_disagrees_with_view")
        if plan is not None and not reasons:
            source_name_index = _u32(source_view, DESC_VIEW_NAME_OFF)
            prepared_name_index = plan.get("prepared_host_name_index")
            host_name_index = _u32(host_view, DESC_VIEW_NAME_OFF)
            if plan.get("source_name_index") != source_name_index:
                reasons.append("descriptor_plan_source_name_index")
            if _u32(source_physical, DESC_PHYSICAL_NAME_OFF) != source_name_index:
                reasons.append("descriptor_plan_source_name_offset")
            if _u32(prepared, DESC_PHYSICAL_NAME_OFF) != prepared_name_index:
                reasons.append("descriptor_plan_prepared_name_offset")
            if _u32(prepared, 0) != _u32(source_physical, 0):
                reasons.append("descriptor_header_not_preserved")
            if prepared[:DESC_PHYSICAL_NAME_OFF] != source_physical[:DESC_PHYSICAL_NAME_OFF]:
                reasons.append("descriptor_payload_differs_beyond_name")
            if prepared[DESC_PHYSICAL_NAME_OFF + 4:] != source_physical[DESC_PHYSICAL_NAME_OFF + 4:]:
                reasons.append("descriptor_tail_differs")
            # The private row is the host row plus the prepared Name index: the whole host-layout
            # payload must be byte-identical to the captured host descriptor.
            if prepared[DESC_PHYSICAL_HEADER_BYTES:DESC_PHYSICAL_NAME_OFF] != host_view[:DESC_VIEW_NAME_OFF]:
                reasons.append("descriptor_host_payload_differs")
            if (prepared[DESC_PHYSICAL_NAME_OFF + 4:]
                    != host_view[DESC_VIEW_NAME_OFF + 4:DESC_VIEW_NAME_OFF + 8]):
                reasons.append("descriptor_host_tail_differs")
            if prepared_name_index == host_name_index:
                reasons.append("descriptor_name_index_unchanged")
            source_text = source_names.get(source_name_index)
            prepared_text = host_names.get(prepared_name_index)
            if source_text is None or prepared_text is None or source_text != prepared_text:
                reasons.append("prepared_name_text_not_source_text")
            expected_host_text = name_block.get("host_text")
            if name_block.get("host_name_index") != host_name_index or (
                    expected_host_text is not None and host_names.get(host_name_index) != expected_host_text):
                reasons.append("host_descriptor_name_disagrees")
            binding_mode = plan.get("name_binding_mode", "PREPARED_APPEND_NAME")
            requires_extension = bool(plan.get("requires_name_resource_extension", True))
            namespace_entry = namespace_by_source.get(source_name_index) or {}
            if binding_mode == "EXISTING_HOST_NAME":
                if requires_extension:
                    reasons.append("existing_host_name_declares_resource_extension")
                if (namespace_entry and (
                        namespace_entry.get("existing_host_name_index") != prepared_name_index
                        or namespace_entry.get("existing_host_name_candidates") != [prepared_name_index]
                        or namespace_entry.get("existing_host_name_match_basis")
                        != "COMPLETE_RAW_NAME_BLOCK_CRLF_NORMALIZED")):
                    reasons.append("name_namespace_existing_host_index_disagrees")
            elif binding_mode == "PREPARED_APPEND_NAME":
                if (namespace_entry and namespace_entry.get("prepared_host_index") is not None
                        and namespace_entry.get("prepared_host_index") != prepared_name_index):
                    reasons.append("name_namespace_prepared_index_disagrees")
            else:
                reasons.append("unknown_name_binding_mode")
            if _u32(prepared, DESC_PHYSICAL_HEADER_BYTES) != plan.get("nested_subview_index"):
                reasons.append("nested_subview_index_disagrees")
            if ordinal > PRIVATE_DESCRIPTOR_ORDINAL_MAX:
                reasons.append("descriptor_ordinal_limit")
        if reasons:
            gaps.append({
                "source_descriptor_id": descriptor_id,
                "host_descriptor_id": host_id,
                "source_name_index": name_block.get("source_name_index"),
                "source_text": name_block.get("source_text"),
                "host_text": name_block.get("host_text"),
                "reasons": reasons,
                "descriptor_plan_ref": f"{plans_path}#/rows" if plans_path else None,
                "note": (
                    "the Ammo rows stay on the host descriptor and keep name_binding_required=true; "
                    "a wrong-byte private row is never emitted"),
            })
            continue
        prepared_name_text = host_names.get(plan.get("prepared_host_name_index"))
        reference_value = PRIVATE_DESCRIPTOR_REFERENCE_BASE + ordinal
        row = {
            "descriptor_ordinal": ordinal,
            "descriptor_reference_value_u32": reference_value,
            "descriptor_reference_hex": "0x%08X" % reference_value,
            "source_descriptor_id": descriptor_id,
            "host_descriptor_id": host_id,
            "source_name_index": plan.get("source_name_index"),
            "source_name_text": source_names.get(plan.get("source_name_index")),
            "prepared_host_name_index": plan.get("prepared_host_name_index"),
            "prepared_name_text": prepared_name_text,
            "host_name_index": _u32(host_view, DESC_VIEW_NAME_OFF),
            "host_name_text": host_names.get(_u32(host_view, DESC_VIEW_NAME_OFF)),
            "name_binding_mode": plan.get("name_binding_mode", "PREPARED_APPEND_NAME"),
            "requires_name_resource_extension": bool(
                plan.get("requires_name_resource_extension", True)),
            "name_namespace_ref": plan.get("name_namespace_ref"),
            "raw_hex": prepared.hex(),
            "raw_bytes": DESC_PHYSICAL_STRIDE,
            "header_value_u32": _u32(prepared, 0),
            "header_value_scope": (
                "preserved source value; class-code vs row-identity is unverified and the runtime "
                "must not rewrite +0x00"),
            "nested_subview_index": plan.get("nested_subview_index"),
            "nested_effect_index": plan.get("nested_effect_index"),
            "nested_index_scope": (
                "proven host mapping: the physical payload is the captured host descriptor row "
                "except the Name index, so its nested subview/effect indexes are the host values; "
                "no source index is written into the host row"),
            "source_ammo_ids": sorted(set(ammo_by_descriptor.get(descriptor_id) or [])),
            "status": PRIVATE_DESCRIPTOR_ROW_STATUS,
            "runtime_ready": False,
        }
        rows.append(row)
        refs[descriptor_id] = {
            "descriptor_ordinal": ordinal,
            "descriptor_reference_value_u32": reference_value,
            "descriptor_reference_hex": "0x%08X" % reference_value,
            "source_descriptor_id": descriptor_id,
            "host_descriptor_id": host_id,
            "source_name_index": row["source_name_index"],
            "source_name_text": row["source_name_text"],
            "prepared_host_name_index": row["prepared_host_name_index"],
            "prepared_name_text": prepared_name_text,
            "host_name_index": row["host_name_index"],
            "host_name_text": row["host_name_text"],
            "name_preserved": True,
            "runtime_index_allocation": "runtime_cross_pack_union",
            "runtime_scope": (
                "offline conversion artifact only: the private descriptor row is not installed and "
                "the runtime dictionary/descriptor table read is not verified"),
            "row_ref": f"private_descriptors#/rows/{ordinal}",
        }
        ordinal += 1
    return _private_descriptor_document(rows, gaps, plans_path), refs, gaps


# ------------------------------------------------------------------ class views


def _indexed_rows(entries: Any, key: str, stride: int) -> Dict[int, bytes]:
    """Pull {index: row bytes} out of a wave33 style row list."""
    rows: Dict[int, bytes] = {}
    if not isinstance(entries, list):
        return rows
    for item in entries:
        if not isinstance(item, dict):
            continue
        idx = item.get(key)
        raw_hex = item.get("raw_hex") or item.get("hex")
        if not isinstance(idx, int) or not isinstance(raw_hex, str):
            continue
        try:
            raw = bytes.fromhex(raw_hex.strip())
        except ValueError:
            continue
        if len(raw) != stride:
            continue
        rows[idx] = raw
    return rows


ClassTables = Tuple[Dict[int, bytes], Dict[int, bytes], Dict[int, bytes], Dict[int, bytes]]


def load_class38_tables(
    path: str,
    supplement: Optional[str] = None,
    source_class: Optional[Dict[int, bytes]] = None,
    source_secondary: Optional[Dict[int, bytes]] = None,
    source_origin: str = "capture_file",
) -> Tuple[ClassTables, ClassTables, Dict[str, Any]]:
    """Return ((src class, src secondary), (host class, host secondary), meta).

    The wave33 document only carries the class rows that its own Ammo capture references. ``supplement``
    adds the remaining host class rows (read from the host image) so the content search sees the whole
    host class table; without it the search scope is the referenced subset and ``meta`` says so.

    ``source_class``/``source_secondary`` let the caller supply the source rows from the canonical
    source export instead of this file's ``source`` section; the host section and the host supplement
    always come from this file (host evidence is never taken from a source export).
    """
    doc = _load_json(path)
    src = doc.get("source") or {}
    host = doc.get("target") or {}
    if source_class is not None:
        src_class = dict(source_class)
        src_sec = dict(source_secondary or {})
    else:
        src_class = _indexed_rows(
            src.get("referenced_class_views"), "class_view_index", CLASS38_STRIDE
        )
        src_sec = _indexed_rows(
            src.get("referenced_secondary_views"), "secondary_view_index", CLASS38_SECONDARY_STRIDE
        )
    host_class = _indexed_rows(
        host.get("referenced_class_views"), "class_view_index", CLASS38_STRIDE
    )
    host_sec = _indexed_rows(
        host.get("referenced_secondary_views"), "secondary_view_index", CLASS38_SECONDARY_STRIDE
    )
    meta: Dict[str, Any] = {
        "evidence": path,
        "source_origin": source_origin,
        "source_base": src.get("class_view_capture_base"),
        "source_stride": CLASS38_STRIDE,
        "source_secondary_base": src.get("secondary_view_capture_base"),
        "host_base": host.get("class_view_capture_base"),
        "host_stride": CLASS38_STRIDE,
        "host_secondary_base": host.get("secondary_view_capture_base"),
        "source_class_rows": len(src_class),
        "source_secondary_rows": len(src_sec),
        "host_referenced_class_rows": len(host_class),
        "host_class_rows": len(host_class),
        "supplement": None,
        "supplement_requested": supplement,
        "supplement_missing": False,
        "scope": "host_referenced_rows_only",
    }
    referenced = set(host_class)
    if supplement and not os.path.exists(supplement):
        meta["supplement_missing"] = True
    if supplement and os.path.exists(supplement):
        sup = _load_json(supplement)
        extra = _indexed_rows(sup.get("rows"), "class_view_index", CLASS38_STRIDE)
        host_class.update(extra)
        meta["supplement"] = supplement
        meta["supplement_rows"] = sorted(extra)
        meta["host_class_rows"] = len(host_class)
        meta["scope"] = "whole_host_table"
    meta["host_referenced_rows"] = sorted(referenced)
    meta["host_unreferenced_rows"] = sorted(i for i in host_class if i not in referenced)
    meta["self_index_invariant"] = {
        "source_class": _self_indexed(src_class),
        "source_secondary": _self_indexed(src_sec),
        "host_class": _self_indexed(host_class),
        "host_secondary": _self_indexed(host_sec),
    }
    return (src_class, src_sec), (host_class, host_sec), meta


def _self_indexed(rows: Dict[int, bytes]) -> bool:
    """True when every row's +0x00 dword equals the row's own index (a table index, not payload)."""
    return all(
        len(raw) >= 4 and struct.unpack_from("<I", raw, CLASS38_ROW_INDEX_OFF)[0] == idx
        for idx, raw in rows.items()
    )


def _secondary_content(raw: bytes) -> bytes:
    return raw[CLASS38_CONTENT_START:]


def build_class38_map(
    src: ClassTables, host: ClassTables
) -> Dict[int, Dict[str, Any]]:
    """Map a source class index to a host class index by content, never by equal index alone.

    A candidate must match the whole 0x78 class row (except the +0x00 self index) AND the 0x20 secondary
    row that the class points at through +0x04 (again except its own +0x00). Candidates are searched over
    every host class row the caller supplied, so an unreferenced host row can win and a duplicate host row
    makes the source class ambiguous.
    """
    src_class, src_sec = src
    host_class, host_sec = host
    result: Dict[int, Dict[str, Any]] = {}
    for idx in sorted(src_class):
        raw = src_class[idx]
        sec_idx = struct.unpack_from("<I", raw, CLASS38_SECONDARY_INDEX_OFF)[0]
        sec_raw = src_sec.get(sec_idx)
        content = raw[CLASS38_CONTENT_START:]
        candidates: List[int] = []
        if sec_raw is not None:
            sec_content = _secondary_content(sec_raw)
            for hidx in sorted(host_class):
                hraw = host_class[hidx]
                if hraw[CLASS38_CONTENT_START:] != content:
                    continue
                hsec_idx = struct.unpack_from("<I", hraw, CLASS38_SECONDARY_INDEX_OFF)[0]
                hsec = host_sec.get(hsec_idx)
                if hsec is None or _secondary_content(hsec) != sec_content:
                    continue
                candidates.append(hidx)
        if len(candidates) == 1:
            status = "unique"
        elif candidates:
            status = "multiple"
        else:
            status = "missing"
        entry: Dict[str, Any] = {
            "host_index": candidates[0] if status == "unique" else None,
            "candidates": candidates,
            "status": status,
            "source_secondary_index": sec_idx,
            "ignored_offsets": ["class_view+0x00", "secondary_view+0x00"],
        }
        if sec_raw is None:
            entry["note"] = "source secondary view for class %d not captured" % idx
        result[idx] = entry
    return result


# -------------------------------------------------------------------- inventory


def referenced_ids(
    stage2_path: str,
    def_entries_path: str,
    smallarm: Sequence[int],
) -> Tuple[Set[int], Dict[str, List[int]]]:
    """Collect ammo ids referenced by vehicle inventories and personnel packets."""
    provenance: Dict[str, List[int]] = {"stage2_inventory": [], "def_entries": [], "smallarm_const": list(smallarm)}
    ids: Set[int] = set(smallarm)

    try:
        stage2 = _load_json(stage2_path)
    except (OSError, ValueError):
        stage2 = None
    if stage2 is not None:
        rows = stage2.get("rows") if isinstance(stage2, dict) else stage2
        if isinstance(rows, list):
            found: Set[int] = set()
            for row in rows:
                if not isinstance(row, dict):
                    continue
                hexblob = row.get("effective_hex") or row.get("hex")
                if not isinstance(hexblob, str):
                    continue
                try:
                    buf = bytes.fromhex(hexblob.strip())
                except ValueError:
                    continue
                for base in (INV_A_OFF, INV_B_OFF):
                    for slot in range(INV_SLOTS):
                        off = base + slot * 8
                        if off + 8 > len(buf):
                            continue
                        ammo_id, count = struct.unpack_from("<II", buf, off)
                        if ammo_id:
                            found.add(ammo_id)
            provenance["stage2_inventory"] = sorted(found)
            ids.update(found)

    try:
        defs = _load_json(def_entries_path)
    except (OSError, ValueError):
        defs = None
    if defs is not None:
        entries = defs.get("entries") if isinstance(defs, dict) else defs
        found2: Set[int] = set()
        if isinstance(entries, list):
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                # def_entries.json: ammo_packet_requests rows keyed packet_id / final_source_ammo_id
                for field in ("packet_id", "final_source_ammo_id", "ammo_id", "id"):
                    val = entry.get(field)
                    if isinstance(val, int):
                        found2.add(val)
                reqs = entry.get("ammo_packet_requests")
                if isinstance(reqs, list):
                    for req in reqs:
                        if isinstance(req, dict):
                            val = req.get("id", req.get("ammo_id"))
                        else:
                            val = req
                        if isinstance(val, int):
                            found2.add(val)
        provenance["def_entries"] = sorted(found2)
        ids.update(found2)
    return ids, provenance


def primary_slot_ammo_ids(path: str) -> Tuple[Set[int], Dict[str, Any]]:
    """Source ammo ids reachable from the primary rows' 24 ammo slots.

    ``aio.primary-ammo-slot-bindings.v1`` projects each shipped host primary row's slots as
    ``source_ammo_id`` / ``target_ammo_id``.  The source side is what this crosswalk classifies:
    a primary row naming an ammo id whose source row has no converted/private row is exactly the
    case this closure must feed, otherwise a pack ships primary rows that point at ammo rows it
    does not carry.  Zero terminators and target-only (host) ids are not source rows and are
    therefore not added here.
    """
    document = _load_json(path)
    if not isinstance(document, dict):
        raise ValueError(f"{path} is not an aio.primary-ammo-slot-bindings.v1 object")
    ids: Set[int] = set()
    slots_seen = 0
    for projection in document.get("primary_field_projections") or []:
        if not isinstance(projection, dict):
            continue
        for slot in projection.get("slots") or []:
            if not isinstance(slot, dict):
                continue
            slots_seen += 1
            source_id = slot.get("source_ammo_id")
            if isinstance(source_id, int) and not isinstance(source_id, bool) and source_id:
                ids.add(source_id)
    return ids, {
        "path": str(path),
        "projections": len(document.get("primary_field_projections") or []),
        "slots": slots_seen,
        "source_ammo_ids": sorted(ids),
    }



# ---------------------------------------------------------------------- closure


def _effective_linked_id(raw: bytes, src_desc: Dict[int, bytes]) -> Optional[int]:
    desc_id = struct.unpack_from("<I", raw, OFF_DESCRIPTOR)[0]
    if _descriptor_selector(src_desc.get(desc_id)) != 17:
        return None
    linked = struct.unpack_from("<I", raw, OFF_LINKED_ID)[0]
    return linked or None


# ----------------------------------------------------------------- native reuse
#
# A source row whose whole 108-byte payload is already present in the host capture is not copied into a
# second private row: the host row *is* the converted row, and the reference that points at the source id
# is rewritten to that host id.  Reuse is decided per row, never by index proximity, and only when
#   * every byte outside +0x00 (ordinal) and +0x64 (chain pointer) is equal,
#   * the candidate's own +0x00 equals its table id,
#   * the candidate's +0x64 equals the reused host id of the source row's own +0x64 child (0 when the
#     source row has no child); the whole +0x64 chain must therefore be reused, otherwise the row keeps
#     the private path and chains to a private id,
#   * the descriptor signature, class38 content, model selector and counter category this crosswalk
#     already gates each resolve to a value the candidate row itself carries.  A first-match pick is
#     never used: for a multi-candidate descriptor/class signature the candidate's value must be one of
#     the signature-equal host ids, which is exactly what the signature proves,
#   * the display-name index at +0x40 resolves to the *same text* in each title's name dictionary, so
#     equal bytes are never mistaken for an equal name,
#   * +0x48 (when the descriptor selector makes it a reference) equals the reused host id of the linked
#     child, exactly like +0x64 does for the chain child: the source number itself proves nothing.
# +0x04 (a title-local serial) is *not* exempted; a row whose only difference sits there keeps the
# private path because no consumer of that field is proved to tolerate the difference.

NATIVE_REUSE_EXEMPT_FIELDS = ((OFF_ID, 4), (OFF_NEXT, 4))

# Descriptor statuses whose signature is complete enough to identify a row.
# ``*_consumed_fields`` maps on the DWORDs the primary ballistic-cache consumer actually reads and
# ignores the rest of the effect view (+0x1C..+0x1F); that evidence is scoped to the primary-cache
# projection, so it cannot by itself make an ammo row the host row (identity).  Rows whose descriptor
# only maps that way stay on the private conversion path, which rewrites the index rather than
# asserting the two tables agree.
DESCRIPTOR_FALLBACK_STATUSES = ("unique_consumed_fields", "multiple_consumed_fields")


def _u32(raw: bytes, off: int) -> int:
    return struct.unpack_from("<I", raw, off)[0]


def load_name_text(path: str) -> Dict[int, str]:
    """Read a name dictionary (`source_index` -> UI text)."""
    doc = _load_json(path)
    out: Dict[int, str] = {}
    if isinstance(doc, list):
        for entry in doc:
            if isinstance(entry, dict) and isinstance(entry.get("source_index"), int):
                out[entry["source_index"]] = entry.get("text") or ""
    return out


def _reuse_diff(
    raw: bytes,
    hrow: bytes,
    linked_is_reference: bool,
) -> List[int]:
    """Byte offsets that differ outside the fields this rule compares by value instead."""
    exempt = list(NATIVE_REUSE_EXEMPT_FIELDS)
    if linked_is_reference:
        exempt.append((OFF_LINKED_ID, 4))
    skip: Set[int] = set()
    for off, width in exempt:
        skip.update(range(off, off + width))
    return [off for off in range(min(len(raw), len(hrow))) if off not in skip and raw[off] != hrow[off]]


def resolve_row_domains(
    sid: int,
    raw: bytes,
    desc_map: Dict[int, Dict[str, Any]],
    class38_map: Dict[int, Dict[str, Any]],
    model_domain: Dict[str, Any],
    counter_map: Dict[int, int],
    src_desc: Dict[int, bytes],
) -> Dict[str, Any]:
    """Resolve one source row's title-local domains to the host values that would accept it."""
    desc_id = _u32(raw, OFF_DESCRIPTOR)
    dm = desc_map.get(desc_id) or {}
    desc_status = str(dm.get("status", "missing"))
    # Identity-grade means: a signature/content match *and* the descriptor's Name dictionary text is
    # equal on both sides.  A host descriptor reached only through the consumed-field fallback is not
    # identity-grade regardless of its name.
    name_text = dm.get("name_text") or {}
    identity = dm.get("identity_host_id")
    desc_candidates = [identity] if identity is not None else []

    class38 = _u32(raw, OFF_CLASS38)
    if class38 == 0:
        class38_candidates: List[int] = [0]
        class38_status = "zero_dependency"
    else:
        c38 = class38_map.get(class38) or {}
        class38_status = str(c38.get("status", "missing"))
        if class38_status == "unique" and c38.get("host_index") is not None:
            class38_candidates = [c38["host_index"]]
        elif class38_status == "multiple":
            class38_candidates = list(c38.get("candidates") or [])
        else:
            class38_candidates = []

    model = _u32(raw, OFF_MODEL)
    counter = _u32(raw, OFF_COUNTER)
    model_map = model_domain.get("unique") or {}
    model_entry = (model_domain.get("status") or {}).get(model) or {}
    model_status = str(model_entry.get("status", "absent"))
    unresolved: List[str] = []
    if not desc_candidates:
        if desc_status in ("unique", "multiple") and name_text.get("status") == "conflict":
            unresolved.append("descriptor:name_text_conflict")
        else:
            unresolved.append("descriptor:" + desc_status)
    if not class38_candidates:
        unresolved.append("class38:" + class38_status)
    if model not in model_map:
        unresolved.append("model_selector:" + model_status)
    if counter not in counter_map:
        unresolved.append("counter_category")
    return {
        "descriptor": desc_candidates,
        "descriptor_status": desc_status,
        "descriptor_name_text": name_text,
        "class38": class38_candidates,
        "class38_status": class38_status,
        "model": model_map.get(model),
        "model_status": model_status,
        "model_entry": model_entry,
        "counter": counter_map.get(counter),
        "next": struct.unpack_from("<i", raw, OFF_NEXT)[0],
        "linked": _effective_linked_id(raw, src_desc),
        "unresolved": unresolved,
    }


def native_reuse_candidates(
    raw: bytes,
    host_rows: Dict[int, bytes],
    domains: Dict[str, Any],
    next_host: int,
    linked_host: int,
) -> List[Dict[str, Any]]:
    """Every host row that is the row itself under the reuse rule; the caller accepts only one."""
    out: List[Dict[str, Any]] = []
    linked_is_reference = domains["linked"] is not None
    for hid in sorted(host_rows):
        hrow = host_rows[hid]
        if len(hrow) != ROW_STRIDE:
            continue
        if _u32(hrow, OFF_ID) != hid:
            continue
        if _u32(hrow, OFF_NEXT) != (next_host & 0xFFFFFFFF):
            continue
        if linked_is_reference:
            if _u32(hrow, OFF_LINKED_ID) != (linked_host & 0xFFFFFFFF):
                continue
        elif _u32(hrow, OFF_LINKED_ID) != _u32(raw, OFF_LINKED_ID):
            continue
        diff = _reuse_diff(raw, hrow, linked_is_reference)
        if diff:
            continue
        if _u32(hrow, OFF_DESCRIPTOR) not in domains["descriptor"]:
            continue
        if _u32(hrow, OFF_CLASS38) not in domains["class38"]:
            continue
        if _u32(hrow, OFF_MODEL) != domains["model"]:
            continue
        if _u32(hrow, OFF_COUNTER) != domains["counter"]:
            continue
        compared = list(NATIVE_REUSE_EXEMPT_FIELDS)
        if linked_is_reference:
            compared.append((OFF_LINKED_ID, 4))
        out.append({
            "host_ammo_id": hid,
            "differing_offsets": [
                off for off in range(ROW_STRIDE) if raw[off] != hrow[off]
            ],
            "compared_by_value_fields": [
                {"offset": off, "bytes": width} for off, width in compared
            ],
        })
    return out


def decide_native_reuse(
    closed: Sequence[int],
    src_rows: Dict[int, bytes],
    host_rows: Dict[int, bytes],
    desc_map: Dict[int, Dict[str, Any]],
    class38_map: Dict[int, Dict[str, Any]],
    model_domain: Dict[str, Any],
    counter_map: Dict[int, int],
    src_desc: Dict[int, bytes],
) -> Tuple[Dict[int, Dict[str, Any]], Dict[int, Dict[str, Any]], Dict[int, Dict[str, Any]]]:
    """Settle which closed rows are the host row itself.  Returns (reused, ambiguous, private)."""
    reused: Dict[int, Dict[str, Any]] = {}
    ambiguous: Dict[int, Dict[str, Any]] = {}
    private: Dict[int, Dict[str, Any]] = {}
    for _ in range(len(closed) + 1):
        progress = False
        for sid in closed:
            if sid in reused or sid in ambiguous or sid in private:
                continue
            domains = resolve_row_domains(
                sid, src_rows[sid], desc_map, class38_map, model_domain, counter_map, src_desc,
            )
            unresolved = list(domains["unresolved"])
            if unresolved:
                # A selector or counter with no unique host value blocks the row: the host row that
                # would carry the value is only "the same row" under this module's own reuse rule, so
                # using it to justify the selector would assume what it is trying to prove.
                entry: Dict[str, Any] = {"reason": "domain_unresolved", "detail": unresolved}
                model_gaps = [item for item in unresolved if item.startswith("model_selector:")]
                if model_gaps and len(model_gaps) == len(unresolved):
                    entry["reason"] = "model_selector_unresolved"
                    entry["selector"] = _u32(src_rows[sid], OFF_MODEL)
                    entry["model_status"] = domains["model_status"]
                private[sid] = entry
                progress = True
                continue
            if domains["descriptor_status"] in DESCRIPTOR_FALLBACK_STATUSES:
                dm_entry = desc_map.get(_u32(src_rows[sid], OFF_DESCRIPTOR), {})
                private[sid] = {
                    "reason": "descriptor_scope_primary_cache_only",
                    "descriptor_status": domains["descriptor_status"],
                    "descriptor_host_id": dm_entry.get("host_id"),
                    "ignored_offsets": dm_entry.get("ignored_offsets"),
                }
                progress = True
                continue
            nxt = domains["next"]
            if nxt > 0:
                child = reused.get(nxt)
                if child is None:
                    if nxt in ambiguous or nxt in private or nxt not in src_rows:
                        private[sid] = {"reason": "chain_target_not_reused", "next": nxt}
                        progress = True
                    continue  # chain decision not settled yet
                next_host = child["host_ammo_id"]
            else:
                next_host = 0
            linked = domains["linked"]
            if linked is not None:
                target = reused.get(linked)
                if target is None:
                    if linked in ambiguous or linked in private or linked not in src_rows:
                        private[sid] = {"reason": "linked_target_not_reused", "linked": linked}
                        progress = True
                    continue
                linked_host = target["host_ammo_id"]
            else:
                linked_host = 0
            domains_view = {
                "descriptor": _u32(src_rows[sid], OFF_DESCRIPTOR),
                "descriptor_status": domains["descriptor_status"],
                "descriptor_candidates": domains["descriptor"],
                "descriptor_name_text": domains["descriptor_name_text"],
                "class38": _u32(src_rows[sid], OFF_CLASS38),
                "class38_status": domains["class38_status"],
                "class38_candidates": domains["class38"],
                "counter": domains["counter"],
            }
            candidates = native_reuse_candidates(
                src_rows[sid], host_rows, domains, next_host, linked_host,
            )
            if len(candidates) == 1:
                domains_view["model"] = domains["model"]
                domains_view["model_status"] = domains["model_status"]
                reused[sid] = {
                    "rule": "equal_row_except_ordinal",
                    "host_ammo_id": candidates[0]["host_ammo_id"],
                    "differing_offsets": candidates[0]["differing_offsets"],
                    "identity": candidates[0]["host_ammo_id"] == sid,
                    "domains": domains_view,
                    "next_host": next_host,
                    "linked_source": linked,
                    "linked_host": linked_host,
                }
            elif len(candidates) > 1:
                ambiguous[sid] = {
                    "reason": "multiple_native_rows",
                    "candidates": [c["host_ammo_id"] for c in candidates],
                }
            else:
                private[sid] = {"reason": "no_equal_host_row"}
            progress = True
        if not progress:
            break
    for sid in closed:
        if sid not in reused and sid not in ambiguous and sid not in private:
            private[sid] = {"reason": "chain_decision_unsettled"}
    return reused, ambiguous, private


def closure(
    ids: Iterable[int],
    src_rows: Dict[int, bytes],
    src_desc: Dict[int, bytes],
) -> List[int]:
    """Close over +0x64 next_ammo_id (>0) and +0x48 linked id (descriptor selector == 17)."""
    seen: Set[int] = set()
    stack = [i for i in ids if i in src_rows]
    while stack:
        cur = stack.pop()
        if cur in seen:
            continue
        seen.add(cur)
        raw = src_rows[cur]
        nxt = struct.unpack_from("<i", raw, OFF_NEXT)[0]
        if 0 < nxt and nxt in src_rows and nxt not in seen:
            stack.append(nxt)
        linked = _effective_linked_id(raw, src_desc)
        if linked is not None and linked in src_rows and linked not in seen:
            stack.append(linked)
    return sorted(seen)


# ----------------------------------------------------------------------- tokens


def assign_tokens(
    src_rows: Dict[int, bytes],
    host_rows: Dict[int, bytes],
    ids: Sequence[int],
) -> Dict[int, Dict[str, Any]]:
    """Keep the source persistent token when free on the host, else smallest unused nonzero."""
    used: Set[int] = set()
    for host_id, raw in host_rows.items():
        tok = struct.unpack_from("<I", raw, OFF_TOKEN)[0]
        if tok:
            used.add(tok)
    out: Dict[int, Dict[str, Any]] = {}
    reserved: Set[int] = set()
    for sid in ids:
        raw = src_rows[sid]
        original = struct.unpack_from("<I", raw, OFF_TOKEN)[0]
        if original and original not in used and original not in reserved:
            token = original
            remapped = False
        else:
            token = 1
            while token in used or token in reserved:
                token += 1
            if token > 0xFFFF:
                token = 0
            remapped = True
        reserved.add(token)
        out[sid] = {"token": token, "original": original, "remapped": remapped}
    return out


# ----------------------------------------------------------- model selector domain
#
# The Ammo row stores a model selector at +0x54.  Its only readers in CMSF2 are the four sites that read
# 0x00C02994 (ammo+0x54) in the model consumers; every one of them uses the value as an index into the
# 0x28-stride view table at 0x00AD9854 and then reads only that view's kind (+0x00) and NUL-terminated
# token (+0x04).  FUN_005B5190 tests `selector != 0` and the *selected* view's kind against 3; it never
# compares the selector itself with a constant, and the `- 1U < 0x250` bound in that function is on the
# Ammo id, not on the model view index.  So the selector number has no meaning beyond which view it
# selects, and two host views that are byte-identical over the consumed offsets are interchangeable.


MODEL_SELECTOR_EVIDENCE = {
    "host": {
        "program": "/CM Shock Force 2.exe",
        "ammo_row_field": "ammo+0x54 (absolute 0x00C02994)",
        "view_table": {"base": "0x00AD9854", "stride": 0x28, "kind_off": 0x00, "token_off": 0x04,
                       "consumed_offsets": ["+0x00..+0x03 (kind)", "+0x04..+0x23 (NUL-terminated token bytes)"]},
        "read_sites": [
            {"function": "FUN_005B2E40", "site": "0x005B2E4A",
             "instruction": "MOV EAX,dword ptr [EAX + 0xc02994]"},
            {"function": "FUN_005B5190", "site": "0x005B51D2",
             "instruction": "MOV EAX,dword ptr [EAX + 0xc02994]"},
            {"function": "FUN_005B42C0", "site": "0x005B46A3",
             "instruction": "MOV EAX,dword ptr [EAX + 0xc02994]"},
            {"function": "FUN_005BBAE0", "site": "0x005BBAEA",
             "instruction": "MOV EAX,dword ptr [EAX + 0xc02994]"},
        ],
        "read_site_completeness": (
            "aio/db/derived/equipment/native_ammo_table_reference_inventory.json lists exactly these four "
            "references to 0x00C02994, so the field has no other reader"
        ),
        "consumer_use": (
            "selector -> view index only: FUN_005B5190 gates selector != 0 and the selected view kind != 3 "
            "and then loads the token at view+0x04; FUN_005B2E40/FUN_005BBAE0 compare the selected kind "
            "with 1/2. No site compares the selector value with a constant and none reads view+0x24."
        ),
        "bound_correction": (
            "the `param_1 - 1U < 0x250` check in FUN_005B5190 bounds the Ammo id used to load ammo+0x54 "
            "(0x00C02940 + id*0x6C), not the model view index; the model view table has no consumer bound"
        ),
    },
    "source": {
        "program": "/cmbs_unpacked.exe",
        "view_table": {"base": "0x00AF052C", "stride": 0x28},
        "consumers": ["FUN_005BB320", "FUN_005B8CF0"],
    },
    "duplicate_view_equivalence": (
        "two host views whose kind and complete token bytes are equal differ only at +0x24, which has no "
        "reader (get_field_access_context(0x00AD9854, +36) returned no examples); every reader of the "
        "selector resolves it through those views, so the two selectors are interchangeable for them"
    ),
    "zero_sentinel": (
        "selector 0 is not a view index: the consumer gates on it (FUN_005B5190 tests the loaded value "
        "against 0 before indexing the view table, and the source consumers do the same), so 0 is the "
        "'no model view' value on both sides and is carried byte-identically instead of being looked up"
    ),
}

MODEL_SELECTOR_BLOCK_NOTE = (
    "no host model view row carries an equal kind(+0x00)+token(+0x04) pair; the host view table holds "
    "only 31 initialized views and the selector is read only as a view index, so an equal index number "
    "is not evidence of an equal selector"
)
MODEL_SELECTOR_DUPLICATE_NOTE = (
    "more than one host view carries this exact kind+token pair and they differ only at +0x24, which has "
    "no reader; the views are interchangeable, but this Ammo row has no host sibling row, so no evidence "
    "picks one slot and the value is left unmapped instead of guessed"
)


def export_model_views(rows: Dict[int, bytes]) -> Dict[int, Dict[str, Any]]:
    """Adapt canonical ``ammo_model_view`` records to the view shape the domain resolves with.

    The record's own bytes are the authority: kind is the DWORD at +0x00 and the token is the bytes
    from +0x04 up to the NUL terminator (never the whole 0x20 region, so trailing zero/next-index
    bytes can not make two equal tokens look different).  Keys are the record ``source_index``, which
    is the value an Ammo row's ``model_selector`` names.
    """
    views: Dict[int, Dict[str, Any]] = {}
    for index in sorted(rows):
        raw = rows[index]
        if len(raw) < MODEL_VIEW_TOKEN_OFF:
            raise ValueError(
                "canonical ammo_model_view %d carries %d bytes, shorter than the kind field"
                % (index, len(raw))
            )
        kind = _u32(raw, MODEL_VIEW_KIND_OFF)
        region = raw[MODEL_VIEW_TOKEN_OFF:min(len(raw), MODEL_VIEW_TOKEN_END)]
        end = region.find(b"\x00")
        token_bytes = region if end < 0 else region[:end]
        views[index] = {
            "id": index,
            "kind_u32": kind,
            "model_token_bytes_hex": token_bytes.hex(),
            "model_token": token_bytes.decode("latin-1"),
            "raw_hex": raw.hex(),
            "address": None,
            "origin": "canonical_export",
        }
    return views


def build_model_selector_domain(
    path: str,
    source_views: Optional[Dict[int, Dict[str, Any]]] = None,
    source_origin: Optional[str] = None,
) -> Dict[str, Any]:
    """Classify every model selector: ``unique``, ``duplicate_views`` or ``absent``.

    The classification is computed from the view pairs (kind DWORD + complete token bytes), never from
    an equal index number.  ``selector_map.mapping`` from the same document is kept as the producer's
    previous claim and cross-checked against the computed result.

    ``source_views`` supplies the source side from the canonical export (``ammo_model_view``); when it
    is omitted the document's own captured source views are used and ``source_origin`` records which
    side of the comparison came from where.  The host side is always the captured host view table:
    there is no host export.
    """
    doc = _load_json(path)
    source_origin = source_origin or "evidence_document"
    if source_views is None:
        source_views = {
            int(view["id"]): view
            for view in (doc.get("source", {}) or {}).get("views") or []
            if isinstance(view.get("id"), int)
        }
    host_views = {
        int(view["id"]): view
        for view in (doc.get("host", {}) or {}).get("views") or []
        if isinstance(view.get("id"), int)
    }
    claimed = _load_mapping(path, "selector_map", "mapping")
    if not source_views or not host_views:
        # A missing view side is missing evidence, not a resolution: the producer's mapping claim is
        # retained as a claim and nothing is promoted from it.  Only the selector that the consumers
        # gate on (0) is still resolved, because native gating proves it without a view lookup.
        lacks = [
            name for name, table in (("source views", source_views), ("host views", host_views))
            if not table
        ]
        note = (
            "no %s were loaded, so no view pair can be compared; the selector_map.mapping claim is "
            "kept for reference and NOT applied" % " and ".join(lacks)
        )
        return {
            "checked_views": False,
            "source_views_origin": source_origin,
            "unique": {0: 0},
            "status": {
                0: {
                    "status": "zero_sentinel",
                    "support": MODEL_SELECTOR_EVIDENCE["zero_sentinel"],
                    "source_view": None,
                    "host_candidates": [],
                    "host_views": {},
                },
            },
            "claimed_mapping": {str(k): v for k, v in sorted(claimed.items())},
            "claimed_mapping_mismatches": [],
            "missing_evidence": lacks,
            "refused_mapping": note,
            "evidence": MODEL_SELECTOR_EVIDENCE,
            "document": path,
            "unresolved": sorted(src_id for src_id in source_views if src_id != 0),
        }

    host_by_consumed: Dict[Tuple[int, str], List[int]] = {}
    for host_id in sorted(host_views):
        view = host_views[host_id]
        key = (int(view.get("kind_u32") or 0), str(view.get("model_token_bytes_hex") or ""))
        host_by_consumed.setdefault(key, []).append(host_id)

    status: Dict[int, Dict[str, Any]] = {}
    unique: Dict[int, int] = {}
    # Selector 0 is not a view lookup on either side (the consumers gate on it); the export still
    # emits a record for index 0, so it is excluded here and classified by the sentinel rule below.
    for src_id in sorted(source_views):
        if src_id == 0:
            continue
        view = source_views[src_id]
        key = (int(view.get("kind_u32") or 0), str(view.get("model_token_bytes_hex") or ""))
        hits = sorted(host_by_consumed.get(key, []))
        entry: Dict[str, Any] = {
            "source_view": {
                "kind_u32": key[0],
                "token_bytes_hex": key[1],
                "token": view.get("model_token"),
                "raw_hex": view.get("raw_hex"),
                "address": view.get("address"),
            },
            "host_candidates": hits,
            "host_views": {
                str(host_id): {
                    "kind_u32": host_views[host_id].get("kind_u32"),
                    "token": host_views[host_id].get("model_token"),
                    "address": host_views[host_id].get("address"),
                }
                for host_id in hits
            },
        }
        if len(hits) == 1:
            entry["status"] = "unique"
            entry["support"] = "exactly one host view carries this kind + complete token"
            unique[src_id] = hits[0]
        elif hits:
            entry["status"] = "duplicate_views"
            entry["support"] = MODEL_SELECTOR_DUPLICATE_NOTE
            entry["differing_offsets"] = _view_diff_offsets(hits, host_views)
            entry["differing_offsets_note"] = (
                "only these byte offsets differ between the candidate host views; +0x24 holds the "
                "view's own successor index and no consumer reads it"
            )
        else:
            entry["status"] = "absent"
            entry["support"] = MODEL_SELECTOR_BLOCK_NOTE
        status[src_id] = entry

    # Selector 0 never addresses the view table (the consumers gate on it), so it resolves to itself
    # without a view lookup in either title.  This holds even when the export emits a record for view
    # index 0 (kind 0, no token field): FUN_005B8CF0 reads the selector-0 window unguarded but the value
    # is still carried through, not looked up, so no host view is compared for it.
    status[0] = {
        "status": "zero_sentinel",
        "support": MODEL_SELECTOR_EVIDENCE["zero_sentinel"],
        "source_view": None,
        "host_candidates": [],
        "host_views": {},
        "source_record_emitted": 0 in source_views,
    }
    unique[0] = 0

    resolved = ("unique", "zero_sentinel")
    mismatches = sorted(
        src_id for src_id, host_id in claimed.items()
        if src_id in source_views and (status.get(src_id, {}).get("status") not in resolved
             or unique.get(src_id) != host_id)
    )
    return {
        "checked_views": True,
        "source_views_origin": source_origin,
        "source_view_count": len(source_views),
        "host_view_count": len(host_views),
        "unique": unique,
        "status": status,
        "claimed_mapping": {str(k): v for k, v in sorted(claimed.items())},
        "claimed_mapping_mismatches": mismatches,
        "unresolved": [src_id for src_id in sorted(status) if status[src_id]["status"] not in resolved],
        "evidence": MODEL_SELECTOR_EVIDENCE,
        "document": path,
    }


def _status_histogram(entries: Dict[int, Dict[str, Any]]) -> Dict[str, int]:
    """Count resolution statuses, e.g. {'unique': 6, 'absent': 24}."""
    out: Dict[str, int] = {}
    for entry in entries.values():
        status = str(entry.get("status", "unknown"))
        out[status] = out.get(status, 0) + 1
    return dict(sorted(out.items()))


def _view_diff_offsets(host_ids: Sequence[int], host_views: Dict[int, Dict[str, Any]]) -> List[int]:
    """Byte offsets that differ between the candidate host view rows (first row is the reference)."""
    raws = []
    for host_id in host_ids:
        raw_hex = host_views[host_id].get("raw_hex")
        if isinstance(raw_hex, str):
            raws.append(bytes.fromhex(raw_hex))
    if len(raws) < 2:
        return []
    base = raws[0]
    out: Set[int] = set()
    for other in raws[1:]:
        for offset in range(min(len(base), len(other))):
            if base[offset] != other[offset]:
                out.add(offset)
    return sorted(out)


# -------------------------------------------------------------------- conversion

COUNTER_BLOCK_NOTE = (
    "no host counter category carries this exact (Name text, three flag bytes, icon) tuple, so the "
    "category index is left unmapped.  An equal index number is not evidence, and a near-miss label "
    "(a different weapon in the same family) is not accepted: the tuple either matches exactly or the "
    "row stays blocked"
)


def _load_mapping(path: str, *keys: str) -> Dict[int, int]:
    """Load an int->int mapping from a nested JSON path, e.g. ('counter_domain','mappings')."""
    doc = _load_json(path)
    node: Any = doc
    for key in keys:
        if isinstance(node, dict) and key in node:
            node = node[key]
        else:
            node = None
            break
    if not isinstance(node, dict):
        for fallback in ("mapping", "mappings", "selector_map"):
            cand = doc.get(fallback)
            if isinstance(cand, dict):
                if isinstance(cand.get("mapping"), dict):
                    node = cand["mapping"]
                else:
                    node = cand
                break
    out: Dict[int, int] = {}
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(v, dict):
                continue
            try:
                out[int(k)] = int(v)
            except (TypeError, ValueError):
                continue
    return out


COUNTER_MATCH_BASIS = (
    "exact primary Name text + three flag bytes (+0x04..+0x06) + native icon bytes, unique host tuple "
    "only; a source category with no unique host tuple stays unmapped"
)
COUNTER_OWNER_EVIDENCE = (
    "aio/db/derived/equipment/cmbs_ammo_counters_wave31.json counter_domain.mapping_basis/scope and "
    "analysis/porting_wave31_ammo_counter_native_evidence.md: the category is a counter/index field "
    "read by the aggregate and UI consumers, not the Ammo identity or ballistics"
)


def export_counter_categories(
    rows: Dict[int, bytes],
    names: Optional[Dict[int, str]] = None,
    decoded: Optional[Dict[int, Dict[str, Any]]] = None,
) -> Dict[int, Dict[str, Any]]:
    """Adapt canonical ``ammo_counter_category`` records to the counter-category shape.

    Field geometry comes from the record bytes themselves: ``name_index`` is the DWORD at +0x00, the
    three flag bytes are +0x04..+0x06.  ``name_text`` resolves through the export's own Name
    dictionary, which is what the host side must be compared against; a record whose ordinal is not
    in the export's Name table keeps ``None`` instead of inventing text.
    """
    names = names or {}
    decoded = decoded or {}
    # The export publishes ``icon_text`` as a decoded cstring on every record whose +0x07 buffer is
    # non-empty; an absent field means the empty icon (category 0), not a parse failure.  Only when no
    # record at all carries the field is the icon genuinely unavailable for comparison.
    icon_available = any(
        isinstance((decoded.get(index) or {}).get("icon_text"), str) for index in rows
    )
    out: Dict[int, Dict[str, Any]] = {}
    for index in sorted(rows):
        raw = rows[index]
        if len(raw) < 0x07:
            raise ValueError(
                "canonical ammo_counter_category %d carries %d bytes, shorter than the flag bytes"
                % (index, len(raw))
            )
        name_index = _u32(raw, 0x00)
        fields = decoded.get(index) or {}
        field_icon = fields.get("icon_text")
        if icon_available:
            icon: Optional[str] = field_icon if isinstance(field_icon, str) else ""
            icon_source = "export_field_icon_text" if isinstance(field_icon, str) else "empty_icon"
        else:
            icon = None
            icon_source = "family_carries_no_icon_field"
        out[index] = {
            "category": index,
            "name_index": name_index,
            "name_text": names.get(name_index),
            "flags_hex": raw[0x04:0x07].hex(),
            "icon": icon,
            "icon_source": icon_source,
            "view_payload_hex": raw.hex(),
            "origin": "canonical_export",
        }
    return out


def build_counter_domain(
    path: str,
    source_categories: Optional[Dict[int, Dict[str, Any]]] = None,
    source_origin: Optional[str] = None,
) -> Dict[str, Any]:
    """Derive the source->host counter category map from category content, not from an index claim.

    The category tuple is (Name text, three flag bytes, icon), the same basis the evidence document
    states.  ``source_categories`` supplies the source side from the canonical export
    (``ammo_counter_category``); the host side is always the captured host categories, since no host
    export exists.  ``counter_domain.mappings`` is kept as the producer's claim and cross-checked.
    """
    doc = _load_json(path)
    node = doc.get("counter_domain") if isinstance(doc.get("counter_domain"), dict) else doc
    source_origin = source_origin or "evidence_document"
    if source_categories is None:
        source_categories = {
            int(view["category"]): view
            for view in (node.get("source_views") or [])
            if isinstance(view.get("category"), int)
        }
    host_views = {
        int(view["category"]): view
        for view in (node.get("host_views") or [])
        if isinstance(view.get("category"), int)
    }
    claimed = _load_mapping(path, "counter_domain", "mappings")

    def key_of(view: Dict[str, Any]) -> Tuple[str, str, Optional[str]]:
        icon = view.get("icon")
        return (
            str(view.get("name_text") or ""),
            str(view.get("flags_hex") or ""),
            None if icon is None else str(icon),
        )

    by_strict: Dict[Tuple[str, str, Optional[str]], List[int]] = {}
    by_loose: Dict[Tuple[str, str], List[int]] = {}
    for host_id in sorted(host_views):
        text, flags, icon = key_of(host_views[host_id])
        by_strict.setdefault((text, flags, icon), []).append(host_id)
        by_loose.setdefault((text, flags), []).append(host_id)

    status: Dict[int, Dict[str, Any]] = {}
    unique: Dict[int, int] = {}
    for src_id in sorted(source_categories):
        view = source_categories[src_id]
        text, flags, icon = key_of(view)
        entry: Dict[str, Any] = {
            "source_view": {
                "category": src_id,
                "name_index": view.get("name_index"),
                "name_text": text,
                "flags_hex": flags,
                "icon": icon,
            },
            "basis": COUNTER_MATCH_BASIS,
        }
        strict_hits = sorted(by_strict.get((text, flags, icon), []))
        loose_hits = sorted(by_loose.get((text, flags), []))
        if len(strict_hits) == 1:
            entry["status"] = "unique"
            entry["host_category"] = strict_hits[0]
            entry["host_candidates"] = strict_hits
            entry["support"] = "exactly one host category carries this Name text + flags + icon"
            unique[src_id] = strict_hits[0]
        elif not strict_hits and len(loose_hits) == 1 and icon is None:
            entry["status"] = "unique_without_icon"
            entry["host_category"] = loose_hits[0]
            entry["host_candidates"] = loose_hits
            entry["support"] = (
                "the export record carries no icon text, so the match rests on Name text + flags and "
                "is unique on that pair alone"
            )
            unique[src_id] = loose_hits[0]
        elif strict_hits or loose_hits:
            hits = strict_hits or loose_hits
            entry["status"] = "duplicate_categories"
            entry["host_candidates"] = hits
            entry["support"] = (
                "more than one host category carries this tuple; no evidence picks one and the "
                "category is left unmapped instead of guessed"
            )
            entry["host_text"] = {
                str(h): {
                    "name_text": host_views[h].get("name_text"),
                    "flags_hex": host_views[h].get("flags_hex"),
                    "icon": host_views[h].get("icon"),
                }
                for h in hits
            }
        else:
            entry["status"] = "absent"
            entry["host_candidates"] = []
            entry["support"] = COUNTER_BLOCK_NOTE
        status[src_id] = entry

    resolved = ("unique", "unique_without_icon")
    mismatches = sorted(
        src_id for src_id, host_id in claimed.items()
        if src_id in source_categories and (status.get(src_id, {}).get("status") not in resolved
             or unique.get(src_id) != host_id)
    )
    without_icon = sorted(
        src_id for src_id, entry in status.items()
        if entry.get("status") == "unique_without_icon"
    )
    return {
        "checked_content": bool(source_categories and host_views),
        "missing_evidence": [
            name for name, table in
            (("source counter categories", source_categories), ("host counter categories", host_views))
            if not table
        ],
        "icon_basis": (
            "icon_compared" if not without_icon else "name_and_flags_only_for_some_categories"
        ),
        "categories_matched_without_icon": without_icon,
        "source_views_origin": source_origin,
        "source_category_count": len(source_categories),
        "host_category_count": len(host_views),
        "unique": unique,
        "status": status,
        "claimed_mapping": {str(k): v for k, v in sorted(claimed.items())},
        "claimed_mapping_mismatches": mismatches,
        "unresolved": [k for k in sorted(status) if status[k]["status"] not in resolved],
        "basis": COUNTER_MATCH_BASIS,
        "native_evidence": COUNTER_OWNER_EVIDENCE,
        "document": path,
    }


def _descriptor_name_detail(
    desc_map: Dict[int, Dict[str, Any]], desc_id: int,
    private_descriptor: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """The real Name dictionary text the row's descriptor carries on each side."""
    entry = desc_map.get(desc_id) or {}
    block = entry.get("name_text") or {"status": "not_compared"}
    status = block.get("status")
    detail = {
        "source_descriptor_id": desc_id,
        "host_descriptor_id": entry.get("host_id"),
        "source_name_index": block.get("source_name_index"),
        "source_text": block.get("source_text"),
        "host_name_index": block.get("host_name_index"),
        "host_text": block.get("host_text"),
        "status": status,
        "display_name_preserved": status == "equal",
        "name_binding_required": status == "conflict",
        "scope": "descriptor_name_slot_only",
        "note": (
            "this text is the descriptor's +0x40 Name dictionary entry, resolved on both sides; it "
            "is one consumer's label, not the row's display name.  The row's own display Name "
            "ordinal lives at +0x0C (with +0x04/+0x08 as further Name slots) and is routed "
            "separately by convert_row, so a row preserves its display name only when those slots "
            "route as well.  A conflict means the descriptor consumer would show the host "
            "descriptor's name instead of the source's"
        ),
    }
    if private_descriptor is not None:
        detail.update({
            "host_name_text": block.get("host_text"),
            "prepared_host_name_index": private_descriptor["prepared_host_name_index"],
            "prepared_name_text": private_descriptor["prepared_name_text"],
            "display_name_preserved": True,
            "name_binding_required": False,
            "conversion_name_status": "PRIVATE_DESCRIPTOR_NAME_PRESERVED",
            "private_descriptor": dict(private_descriptor),
            "note": (
                "the row is rebound to a private host-layout descriptor row whose Name index "
                "resolves to the source text, so the descriptor consumer's label is preserved "
                "while the shared host descriptor stays untouched; the row's own +0x04/+0x08/+0x0C "
                "Name slots are routed separately and are not covered by this binding.  This is "
                "not runtime proof: the private descriptor row is not installed and the game "
                "dictionary/descriptor table read is not verified"
            ),
        })
    return detail


def _f32(value: float) -> float:
    """Round one double to the nearest float32, refusing a non-finite result.

    This is the CVTPD2PS / round-to-nearest step of the constructor loop; the runtime MXCSR is
    unobserved, so only the default rounding mode is modelled.  A double outside the float32 range
    makes struct.pack raise OverflowError before any rounding; that is the same out-of-domain input
    as a non-finite result, so it is reported as the one ValueError the callers already handle.
    """
    try:
        rounded = struct.unpack("<f", struct.pack("<f", value))[0]
    except OverflowError:
        raise ValueError("nonfinite/overflow Ammo constructor value") from None
    if not math.isfinite(rounded):
        raise ValueError("nonfinite/overflow Ammo constructor value")
    return rounded


def constructor_scalar(data: bytes) -> float:
    """The +0x68 value the inlined constructor loop derives from one Ammo row.

    Reads the row's own +0x1C / +0x28 / +0x30 and returns float32(float32(v*v) / d) with
    v = float32(+0x1C) + 100.0 first when kind == 11.  ``export_ammo_records.normalize_ammo_rows``
    derives its constructor catalog through this same function, so the private rows a pack freezes
    and that catalog cannot disagree.  Any out-of-domain input (non-finite operand, zero divisor,
    range change on the add) raises instead of yielding a silent 0/Inf, because the native loop
    makes no such check and a substituted value would be a guess.
    """
    value = struct.unpack_from("<f", data, OFF_CONSTRUCTOR_INPUT)[0]
    divisor = struct.unpack_from("<f", data, OFF_CONSTRUCTOR_DIVISOR)[0]
    if not math.isfinite(value) or not math.isfinite(divisor) or divisor == 0:
        raise ValueError("unsupported Ammo constructor inputs")
    if struct.unpack_from("<I", data, OFF_CONSTRUCTOR_KIND)[0] == 11:
        value = _f32(value + 100.0)
    return _f32(_f32(value * value) / divisor)


def route_row_name_index(
    value: int,
    namespace_by_source: Optional[Dict[int, Dict[str, Any]]],
    prepared_loaded: bool = False,
) -> Dict[str, Any]:
    """Route one Ammo-row Name ordinal into the host Name domain.

    Every name slot a row can carry (+0x04, +0x08 and the +0x0C display Name)
    holds an ordinal in the dictionary that owns the row, so all are routed by
    the same rule: the host's own slot when the prepared namespace proves a
    complete raw Name-block match for the same text, otherwise the prepared
    appended slot -- and that fallback only while the prepared Name resource is
    loaded, because an unloaded resource would leave the ordinal addressing a
    slot the host dictionary owns.  A zero stays zero and a value with no
    namespace entry is not guessed.
    """
    if value == 0:
        return {"source_index": 0, "host_name_index": 0, "name_route": "zero_preserved",
                "entry": None, "blocked": False}
    entry = (namespace_by_source or {}).get(value) or {}
    existing = entry.get("existing_host_name_index")
    basis = entry.get("existing_host_name_match_basis") or ""
    prepared = entry.get("prepared_host_index")
    if existing and str(basis).startswith("COMPLETE_RAW_NAME_BLOCK"):
        return {"source_index": value, "host_name_index": existing,
                "name_route": "existing_host_name_slot", "entry": entry, "blocked": False}
    if prepared is not None and prepared_loaded:
        return {"source_index": value, "host_name_index": prepared,
                "name_route": "name_namespace_prepared_index", "entry": entry,
                "blocked": False}
    return {"source_index": value, "host_name_index": None, "name_route": None,
            "entry": entry,
            "blocked_reason": (
                "prepared_name_resource_not_loaded"
                if prepared is not None else "no_namespace_entry"),
            "blocked": True}


def convert_row(
    sid: int,
    raw: bytes,
    host_of: Dict[int, int],
    desc_map: Dict[int, Dict[str, Any]],
    class38_map: Dict[int, Dict[str, Any]],
    model_domain: Dict[str, Any],
    counter_map: Dict[int, int],
    tokens: Dict[int, Dict[str, Any]],
    src_desc: Dict[int, bytes],
    blocked_sources: Set[int],
    private_descriptor_refs: Optional[Dict[int, Dict[str, Any]]] = None,
    namespace_by_source: Optional[Dict[int, Dict[str, Any]]] = None,
    name_namespace_prepared_loaded: bool = False,
) -> Tuple[Optional[bytes], Dict[str, Any]]:
    buf = bytearray(raw)
    reasons: List[str] = []
    edits: List[Dict[str, Any]] = []
    details: Dict[str, Any] = {}

    def _edit(off: int, old: int, new: int, evidence: str) -> None:
        struct.pack_into("<I", buf, off, new & 0xFFFFFFFF)
        edits.append({"offset": off, "old": old, "new": new & 0xFFFFFFFF, "evidence": evidence})

    shadow = host_of[sid]
    old_id = struct.unpack_from("<I", raw, OFF_ID)[0]
    _edit(OFF_ID, old_id, shadow, "shadow_id_allocation")

    tok = tokens[sid]
    old_tok = struct.unpack_from("<I", raw, OFF_TOKEN)[0]
    _edit(
        OFF_TOKEN,
        old_tok,
        tok["token"],
        "token_keep" if not tok["remapped"] else "token_remap_unused_nonzero",
    )

    desc_id = struct.unpack_from("<I", raw, OFF_DESCRIPTOR)[0]
    dm = desc_map.get(desc_id)
    if not dm or dm.get("host_id") is None:
        reasons.append("blocked:descriptor_domain")
        _edit(OFF_DESCRIPTOR, desc_id, 0, "descriptor_unmapped")
        details["descriptor"] = {
            "source_id": desc_id,
            "host_id": None,
            "status": (dm or {}).get("status", "missing"),
            "candidates": (dm or {}).get("candidates", []),
            "note": (
                "no unique host descriptor row on the full 76B descriptor + 24B subview + 32B effect "
                "signature or on the consumed-field fallback"
            ),
        }
    else:
        _edit(
            OFF_DESCRIPTOR,
            desc_id,
            dm["host_id"],
            "descriptor_signature_" + dm.get("status", "unique"),
        )
        details["descriptor"] = {
            "source_id": desc_id,
            "host_id": dm["host_id"],
            "status": dm.get("status", "unique"),
        }
        if dm.get("ignored_offsets"):
            details["descriptor"]["ignored_offsets"] = dm["ignored_offsets"]
            details["descriptor"]["note"] = (
                "full signature had no host hit; mapped on consumed fields only, offsets listed in "
                "ignored_offsets are read by no consumer in either program"
            )
        private_descriptor = (private_descriptor_refs or {}).get(desc_id)
        if private_descriptor is not None:
            # The shared host descriptor is left byte-identical for its native rows; this row is
            # rebound to the private host-layout descriptor row through the pack-local reference.
            _edit(
                OFF_DESCRIPTOR,
                dm["host_id"],
                private_descriptor["descriptor_reference_value_u32"],
                "private_descriptor_row_reference",
            )
            details["descriptor"]["private_descriptor"] = dict(private_descriptor)

    class38 = struct.unpack_from("<I", raw, OFF_CLASS38)[0]
    if class38 == 0:
        _edit(OFF_CLASS38, 0, 0, "class0_dependency_preserved")
        details["class38"] = {
            "source_index": 0,
            "host_index": 0,
            "status": "zero_dependency",
        }
    else:
        c38 = class38_map.get(class38) or {"status": "missing", "candidates": [], "host_index": None}
        if c38.get("status") == "unique" and c38.get("host_index") is not None:
            _edit(OFF_CLASS38, class38, c38["host_index"], "class38_content_map")
            details["class38"] = {
                "source_index": class38,
                "host_index": c38["host_index"],
                "status": "unique",
                "candidates": c38["candidates"],
            }
        else:
            reasons.append("blocked:class38_domain")
            details["class38"] = {
                "source_index": class38,
                "host_index": None,
                "status": c38.get("status", "missing"),
                "candidates": c38.get("candidates", []),
                "note": (
                    "no unique host class row: the 0x78 class row (self index +0x00 excluded) plus the "
                    "0x20 secondary row it indexes must be byte-identical; status "
                    + str(c38.get("status", "missing"))
                ),
            }

    model_old = struct.unpack_from("<I", raw, OFF_MODEL)[0]
    model_unique = model_domain.get("unique") or {}
    model_entry = (model_domain.get("status") or {}).get(model_old) or {}
    model_status = str(model_entry.get("status", "absent"))
    if model_old in model_unique:
        _edit(OFF_MODEL, model_old, model_unique[model_old], "model_selector_view_pair")
        details["model_selector"] = {
            "source_value": model_old,
            "host_value": model_unique[model_old],
            "status": model_status,
            "support": model_entry.get("support"),
            "source_view": model_entry.get("source_view"),
        }
    else:
        reasons.append("blocked:model_selector_map")
        details["model_selector"] = {
            "source_value": model_old,
            "host_value": None,
            "status": model_status,
            "host_candidates": model_entry.get("host_candidates", []),
            "host_views": model_entry.get("host_views", {}),
            "source_view": model_entry.get("source_view"),
            "differing_offsets": model_entry.get("differing_offsets"),
            "note": (
                MODEL_SELECTOR_DUPLICATE_NOTE if model_status == "duplicate_views"
                else MODEL_SELECTOR_BLOCK_NOTE
            ),
        }

    counter_old = struct.unpack_from("<I", raw, OFF_COUNTER)[0]
    if counter_old in counter_map:
        _edit(OFF_COUNTER, counter_old, counter_map[counter_old], "counter_category_map")
        details["counter"] = {
            "source_value": counter_old,
            "host_value": counter_map[counter_old],
        }
    else:
        reasons.append("blocked:counter_category_map")
        details["counter"] = {
            "source_value": counter_old,
            "host_value": None,
            "note": COUNTER_BLOCK_NOTE,
        }

    nxt = struct.unpack_from("<i", raw, OFF_NEXT)[0]
    if nxt > 0:
        target = host_of.get(nxt)
        if target is None:
            reasons.append("blocked:dependency_blocked")
            _edit(OFF_NEXT, nxt & 0xFFFFFFFF, 0, "next_unavailable")
            details["next"] = {
                "source_id": nxt,
                "host_id": None,
                "note": "chained source row is outside the conversion closure",
            }
        elif nxt in blocked_sources:
            reasons.append("blocked:dependency_blocked")
            _edit(OFF_NEXT, nxt & 0xFFFFFFFF, 0, "next_blocked")
            details["next"] = {
                "source_id": nxt,
                "host_id": target,
                "note": "chained source row is itself blocked, so the pointer is cleared",
            }
        else:
            _edit(OFF_NEXT, nxt & 0xFFFFFFFF, target, "next_host_id")
            details["next"] = {"source_id": nxt, "host_id": target}

    linked = _effective_linked_id(raw, src_desc)
    if linked is not None:
        lcount = struct.unpack_from("<I", raw, OFF_LINKED_COUNT)[0]
        if linked in host_of and linked not in blocked_sources:
            _edit(OFF_LINKED_ID, linked, host_of[linked], "linked_host_id")
            details["linked"] = {"source_id": linked, "host_id": host_of[linked]}
        else:
            reasons.append("blocked:dependency_blocked")
            _edit(OFF_LINKED_ID, linked, 0, "linked_unavailable")
            details["linked"] = {
                "source_id": linked,
                "host_id": host_of.get(linked),
                "note": "linked row (descriptor selector 17) is outside the closure or itself blocked",
            }
        edits.append(
            {
                "offset": OFF_LINKED_COUNT,
                "old": lcount,
                "new": lcount,
                "evidence": "linked_count_preserved",
            }
        )

    # +0x04, +0x08 and +0x0C are the row's three Name dictionary ordinals, in the source
    # dictionary's numbering.  +0x0C is the display Name: the host table carries projectile
    # names there (CMSF2 Ammo row 2 holds 1519, "M193"), and the inventory/ammo-list consumer
    # decodes it as a host ordinal, so a source ordinal left in place mislabels the row
    # (CMBS 2418 "VOG-30" is CMSF2 2418 "T-64BV", which is how an AGS-17 round displayed
    # "30mm T-64BV HE").  A row is bound to the host slot that already holds the same text
    # whenever the prepared namespace proves a complete raw Name-block match; the prepared
    # appended slot is used only while the prepared Name resource is loaded, and a value with
    # neither is not silently kept (the row would mislabel itself, so it blocks).  All three
    # slots are routed by that one rule.
    #
    # The slots are disjoint in the captured tables: 68/61 of 570/593 source/host rows carry a
    # nonzero +0x04, 16/16 a nonzero +0x08 and 55/56 a nonzero +0x0C, and no row carries a
    # value outside its own title's Name dictionary range.  Which native formatter reads
    # +0x04 and +0x08 is a separate claim and is not asserted here; +0x0C is the display Name.
    # The sound fields (model +0x54, counter +0x58) are untouched here.
    for slot in (0x04, 0x08, 0x0C):
        name_old = struct.unpack_from("<I", raw, slot)[0]
        detail_key = {0x04: "row_name_index", 0x08: "row_secondary_name_index",
                      0x0C: "row_display_name_index"}[slot]
        routed = route_row_name_index(name_old, namespace_by_source,
                                      name_namespace_prepared_loaded)
        entry = routed["entry"]
        if routed["blocked"]:
            reasons.append("blocked:name_index_domain")
            _edit(slot, name_old, 0, "name_index_unprepared")
            details[detail_key] = {
                "source_index": name_old,
                "prepared_host_index": None,
                "blocked_reason": routed.get("blocked_reason"),
                "note": ("no usable name-namespace route for this source Name index (the prepared "
                         "appended slot counts only while the prepared Name resource is loaded), "
                         "so the row would display whatever string the host dictionary holds at "
                         "that slot"),
            }
        elif name_old == 0:
            details[detail_key] = {
                "source_index": 0,
                "prepared_host_index": 0,
                "note": ("zero Name index at this slot: index 0 is the empty dictionary entry; "
                         "the row's other Name slots route independently"),
            }
        else:
            _edit(slot, name_old, routed["host_name_index"], routed["name_route"])
            details[detail_key] = {
                "source_index": name_old,
                "host_name_index": routed["host_name_index"],
                "name_route": routed["name_route"],
                "source_text": entry.get("source_text"),
                "existing_host_name_candidates": entry.get("existing_host_name_candidates"),
                "prepared_host_index": entry.get("prepared_host_index"),
                "status": entry.get("status"),
            }

    # The private row is frozen from the analyzed PE image, which stores 0 at the constructor
    # output.  The native installer only memcpy's the packed row and never re-runs FUN_007355B0,
    # so the emission stage owes the post-constructor +0x68; without it every ballistic consumer
    # that multiplies by +0x68 sees a zero factor.  The output is not a source field with a host
    # counterpart: it is derived from this row's own +0x1C / +0x28 / +0x30, so it is computed
    # here rather than remapped.
    try:
        scalar = constructor_scalar(raw)
    except ValueError as exc:
        reasons.append("blocked:constructor_scalar_domain")
        details["constructor_scalar"] = {
            "offset": OFF_CONSTRUCTOR_OUTPUT,
            "note": "%s; the native loop has no domain check, so no value is substituted" % exc,
        }
    else:
        _edit(OFF_CONSTRUCTOR_OUTPUT, struct.unpack_from("<I", raw, OFF_CONSTRUCTOR_OUTPUT)[0],
              struct.unpack("<I", struct.pack("<f", scalar))[0],
              "constructor_scalar_from_row_inputs")
        details["constructor_scalar"] = {
            "offset": OFF_CONSTRUCTOR_OUTPUT,
            "value_f32": scalar,
            "value_hex": struct.pack("<f", scalar).hex(),
            "kind_at_%#04x" % OFF_CONSTRUCTOR_KIND:
                struct.unpack_from("<I", raw, OFF_CONSTRUCTOR_KIND)[0],
            "formula": ("kind!=11: (+0x1C)^2/+0x28 (float32 each step); "
                        "kind==11: ((+0x1C)+100)^2/+0x28"),
            "source_raw_hex": raw[OFF_CONSTRUCTOR_OUTPUT:OFF_CONSTRUCTOR_OUTPUT + 4].hex(),
        }

    status = "shadow_row_assigned" if not reasons else "blocked"
    record = {
        "source_id": sid,
        "status": status,
        "host_ammo_id": shadow,
        "emitted_private_row": status == "shadow_row_assigned",
        "reasons": reasons,
        "details": details,
        "edits": edits,
        "descriptor_name": _descriptor_name_detail(
            desc_map, desc_id, (private_descriptor_refs or {}).get(desc_id)),
    }
    if status == "blocked":
        record["shadow_id_reserved"] = shadow
    return (bytes(buf) if status == "shadow_row_assigned" else None), record


# -------------------------------------------------------------------------- main


def build_documents(
    src_capture: Optional[str] = DEFAULT_PATHS["src_capture"],
    source_export_dir: Optional[str] = None,
    host_capture: str = DEFAULT_PATHS["host_capture"],
    src_desc: str = DEFAULT_PATHS["src_desc"],
    host_desc: str = DEFAULT_PATHS["host_desc"],
    host_desc_supplement: Optional[str] = DEFAULT_PATHS["host_desc_supplement"],
    counters: str = DEFAULT_PATHS["counters"],
    model_selectors: str = DEFAULT_PATHS["model_selectors"],
    stage2: str = DEFAULT_PATHS["stage2"],
    def_entries: str = DEFAULT_PATHS["def_entries"],
    class38: str = DEFAULT_PATHS["class38"],
    class38_supplement: Optional[str] = DEFAULT_PATHS["class38_supplement"],
    src_names: str = DEFAULT_PATHS["src_names"],
    host_names: str = DEFAULT_PATHS["host_names"],
    descriptor_plans: Optional[str] = DEFAULT_PATHS["descriptor_plans"],
    name_namespace: Optional[str] = None,
    primary_ammo_slots: Optional[str] = None,
    compare_legacy_captures: bool = False,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Build (crosswalk document, native rows document) without touching disk.

    ``source_export_dir`` (the canonical ``cmx2-aio-source-fields/v1`` export written by
    ``source_generator_cmbs``) replaces the hand-kept source captures for the Ammo row family: rows,
    descriptors and class38 tables come from the same export the rest of the port reads.  Host
    evidence (host rows, host descriptor views, host class rows, host name table) always stays a CMSF2
    capture; a source export never supplies host values, and a host capture never supplies source
    values.  The legacy captures are read on this path only when ``compare_legacy_captures`` is
    explicitly true, and then only to report where the static source records and the runtime/consumer
    captures disagree; by default the canonical path never opens them.
    """
    host_rows = load_capture(host_capture)
    host_views = load_descriptor_views(host_desc, host_desc_supplement)
    host_name_text = load_name_text(host_names)

    source_input: Dict[str, Any] = {
        "mode": "legacy_capture",
        "source_capture": src_capture,
        "source_export_dir": None,
        "stage": "capture_file: rows are the aio.ghidra.ammo.capture.v1 stream capture as supplied",
        "capture_verification": None,
        "nested_descriptor_views": src_desc,
        "class38_evidence": class38,
        "name_source": src_names,
        "host_evidence": {
            "rows": host_capture,
            "descriptor_views": host_desc,
            "descriptor_supplement": host_desc_supplement,
            "class38_supplement": class38_supplement,
            "names": host_names,
        },
    }
    source_identity: Dict[int, Dict[str, Any]] = {}
    export: Optional[Dict[str, Any]] = None
    model_source_views = None
    model_origin = "evidence_document"
    counter_source_categories = None
    counter_origin = "evidence_document"

    if source_export_dir:
        export = load_source_export(source_export_dir)
        model_source_views = export_model_views(export["rows"]["ammo_model_view"])
        model_origin = "canonical_export:ammo_model_view"
        counter_source_categories = export_counter_categories(
            export["rows"]["ammo_counter_category"],
            export["names"],
            (export.get("decoded") or {}).get("ammo_counter_category"),
        )
        counter_origin = "canonical_export:ammo_counter_category"
        src_rows = export["rows"]["ammo"]
        src_views = (
            export["rows"]["ammo_descriptor"],
            export["rows"]["ammo_descriptor_subview"],
            export["rows"]["ammo_descriptor_effect_view"],
        )
        class38_source: Optional[ClassTables] = (
            export["rows"]["ammo_class38"], export["rows"]["ammo_class38_secondary"],
        )
        source_name_text = export["names"]
        source_identity = export["identity"]["ammo"]
        verification = verify_source_export(
            export,
            src_capture,
            src_desc,
            class38,
            compare_legacy_captures=compare_legacy_captures,
        )
        source_input = {
            "mode": "canonical_export",
            "source_capture": src_capture,
            "source_export_dir": export["meta"]["export_dir"],
            "stage": export["meta"]["stage"],
            "entity_type_counts": export["meta"]["entity_type_counts"],
            "row_layouts": export["meta"]["row_layouts"],
            "source_title": export["meta"]["source_title"],
            "source_version": export["meta"]["source_version"],
            "source_binary": export["meta"]["source_binary"],
            "name_entries": export["meta"]["name_entries"],
            "name_source": "normalized/cmbs_names.json (export)",
            "capture_verification": verification,
            "nested_descriptor_views": {
                "subview": "export:ammo_descriptor_subview",
                "effect_view": "export:ammo_descriptor_effect_view",
            },
            "model_selector_source": model_origin,
            "counter_category_source": counter_origin,
            "class38_evidence": class38,
            "host_evidence": {
                "rows": host_capture,
                "descriptor_views": host_desc,
                "descriptor_supplement": host_desc_supplement,
                "class38_supplement": class38_supplement,
                "names": host_names,
            },
        }
        unresolved_entity_types = [
            entity_type for entity_type in SOURCE_EXPORT_ENTITY_TYPES
            if export["meta"]["entity_type_counts"].get(entity_type) == 0
        ]
        if unresolved_entity_types:
            source_input["empty_entity_types"] = unresolved_entity_types
    else:
        # Explicit evidence mode: every source value comes from the hand-kept captures.  It stays
        # available for forensic runs only; the canonical conversion path never needs it.
        if not src_capture:
            raise ValueError(
                "no source input: pass --source-export-dir (canonical, produced by "
                "aio/tools/source_generator_cmbs.py) or an explicit legacy capture via --src-capture"
            )
        src_rows = load_capture(src_capture)
        src_views = load_descriptor_views(src_desc)
        class38_source = None
        source_name_text = load_name_text(src_names)

    model_domain = build_model_selector_domain(model_selectors, model_source_views, model_origin)
    counter_domain = build_counter_domain(counters, counter_source_categories, counter_origin)
    counter_map = counter_domain["unique"]

    desc_map = build_descriptor_map(
        src_views, host_views, names=(source_name_text, host_name_text)
    )
    class38_src, class38_host, class38_meta = load_class38_tables(
        class38,
        class38_supplement,
        source_class=class38_source[0] if class38_source else None,
        source_secondary=class38_source[1] if class38_source else None,
        source_origin="canonical_export" if class38_source else "capture_file",
    )
    class38_map = build_class38_map(class38_src, class38_host)
    ids, provenance = referenced_ids(stage2, def_entries, SMALLARM_IDS)
    if primary_ammo_slots:
        slot_ids, slot_provenance = primary_slot_ammo_ids(primary_ammo_slots)
        ids.update(slot_ids)
        provenance["primary_ammo_slots"] = slot_provenance["source_ammo_ids"]
        provenance["primary_ammo_slots_ref"] = slot_provenance
    closed = closure(ids, src_rows, src_views[0])

    reused, ambiguous, private = decide_native_reuse(
        closed,
        src_rows,
        host_rows,
        desc_map,
        class38_map,
        model_domain,
        counter_map,
        src_views[0],
    )
    # The Name dictionary is renumbered by the pack: the original host entries keep their slots
    # and every source string is appended after them (aio.cmbs.name-namespace.v1
    # prepared_host_index).  The Ammo row's own +0x04 is a Name index in the *source* dictionary
    # (68 of 68 non-zero source rows resolve to a source text, and the host's own row at the same
    # ordinal carries the host slot for the same text), so a private row that keeps the source
    # value addresses whatever text happens to live at that slot on the host.  That is how a
    # .50cal Ammo ends up displaying "40x53mm" and a 40x53mm Ammo displays ".30cal M2": source
    # 182 is '.50cal' while host slot 182 is '40x53mm', and source 177 is '40x53mm' while host
    # slot 177 is '.30cal M2'.  The mapping is needed for every emitted row, not for reused rows.
    namespace_by_source = load_name_namespace(name_namespace)
    prepared_name_loaded = name_namespace_prepared_loaded(name_namespace)

    private_ids = [sid for sid in closed if sid not in reused]
    shadow_of = {sid: SHADOW_BASE + i for i, sid in enumerate(private_ids)}
    host_of: Dict[int, int] = dict(shadow_of)
    host_of.update({sid: entry["host_ammo_id"] for sid, entry in reused.items()})
    tokens = assign_tokens(src_rows, host_rows, private_ids)

    # Dependency edges can chain, so settle the blocked set to a fixpoint before emitting.
    blocked: Set[int] = set()
    while True:
        newly: Set[int] = set()
        for sid in private_ids:
            _, record = convert_row(
                sid,
                src_rows[sid],
                host_of,
                desc_map,
                class38_map,
                model_domain,
                counter_map,
                tokens,
                src_views[0],
                blocked,
                None,
                namespace_by_source,
                name_namespace_prepared_loaded=prepared_name_loaded,
            )
            if record["reasons"] and sid not in blocked:
                newly.add(sid)
        if not newly:
            break
        blocked.update(newly)

    # A name-conflicting descriptor cannot be fixed on the shared host descriptor: its native
    # rows must keep their display name.  One private host-layout descriptor row is prepared per
    # such descriptor (never per Ammo row) and the emitted private rows are rebound to it; the
    # runtime owns the actual union index across packs.
    ammo_by_descriptor: Dict[int, List[int]] = {}
    used_descriptor_ids: List[int] = []
    for sid in private_ids:
        if sid in blocked:
            continue
        desc_id = _u32(src_rows[sid], OFF_DESCRIPTOR)
        used_descriptor_ids.append(desc_id)
        ammo_by_descriptor.setdefault(desc_id, []).append(sid)
    _plan_doc, plan_rows = load_descriptor_plans(descriptor_plans)
    private_descriptors, private_descriptor_refs, _private_descriptor_gaps = (
        prepare_private_descriptor_rows(
            used_descriptor_ids,
            src_views[0],
            host_views[0],
            desc_map,
            plan_rows,
            descriptor_plans,
            source_name_text,
            host_name_text,
            ammo_by_descriptor,
            namespace_by_source,
        )
    )

    records: List[Dict[str, Any]] = []
    native_rows: List[Dict[str, Any]] = []
    for sid in closed:
        if sid in reused:
            entry = reused[sid]
            records.append(
                {
                    "source_id": sid,
                    "status": "native_row_reused",
                    "decision": "native_row_reused",
                    "host_ammo_id": entry["host_ammo_id"],
                    "emitted_private_row": False,
                    "reasons": [],
                    "details": {
                        "reuse": {
                            "differing_offsets": entry["differing_offsets"],
                            "identity": entry["identity"],
                            "next_host": entry["next_host"],
                            "linked_source": entry["linked_source"],
                            "linked_host": entry["linked_host"],
                            "domains": entry["domains"],
                        }
                    },
                    "edits": [],
                    "reference_rewrite": {
                        "field": "ammo inventory / chain reference",
                        "from": sid,
                        "to": entry["host_ammo_id"],
                    },
                    "referenced_by": _referenced_by(sid, provenance),
                }
            )
            continue
        converted, record = convert_row(
            sid,
            src_rows[sid],
            host_of,
            desc_map,
            class38_map,
            model_domain,
            counter_map,
            tokens,
            src_views[0],
            blocked,
            private_descriptor_refs,
            namespace_by_source,
            name_namespace_prepared_loaded=prepared_name_loaded,
        )
        record["referenced_by"] = _referenced_by(sid, provenance)
        if sid in ambiguous:
            record["details"]["native_reuse_ambiguity"] = ambiguous[sid]
        records.append(record)
        if converted is None:
            continue
        native_row = {
            "host_ammo_id": record["host_ammo_id"],
            # See produce_root_ammo_records.py: the host id and +0x10 token are
            # conversion-assigned, so the source Ammo ordinal is declared here
            # for consumers that must bind a converted slot to its source row.
            "source_ammo_id": sid,
            "host_persistent_key": tokens[sid]["token"],
            "raw_hex": converted.hex(),
        }
        descriptor_ref = private_descriptor_refs.get(
            _u32(src_rows[sid], OFF_DESCRIPTOR))
        if descriptor_ref is not None:
            native_row["descriptor_reference_ordinal"] = descriptor_ref["descriptor_ordinal"]
            native_row["descriptor_source_id"] = descriptor_ref["source_descriptor_id"]
        native_rows.append(native_row)

    status_counts: Dict[str, int] = {}
    reason_counts: Dict[str, int] = {}
    for record in records:
        status_counts[record["status"]] = status_counts.get(record["status"], 0) + 1
        for reason in record["reasons"]:
            reason_counts[reason] = reason_counts.get(reason, 0) + 1

    class38_gaps: List[Dict[str, Any]] = []
    if class38_meta.get("scope") != "whole_host_table":
        class38_gaps.append(
            {
                "id": "class38_content_search_scope_referenced_only",
                "detail": (
                    "host class-row supplement %r is missing, so the class38 content search only saw the "
                    "%d host class rows the host Ammo capture references; an unreferenced host row could "
                    "add a candidate"
                    % (
                        class38_meta.get("supplement_requested"),
                        class38_meta.get("host_class_rows"),
                    )
                ),
            }
        )

    name_gaps: List[Dict[str, Any]] = []
    for desc_id, entry in sorted(desc_map.items()):
        block = entry.get("name_text") or {}
        if block.get("status") != "conflict":
            continue
        users = [
            sid for sid in closed
            if _u32(src_rows[sid], OFF_DESCRIPTOR) == desc_id
        ]
        name_gaps.append({
            "id": "descriptor_name_text_conflict",
            "descriptor": desc_id,
            "host_descriptor": entry.get("host_id"),
            "source_text": block.get("source_text"),
            "host_text": block.get("host_text"),
            "rows": users,
            "private_descriptor_resolution": (
                private_descriptor_refs.get(desc_id) if desc_id in private_descriptor_refs else None),
            "detail": (
                "the descriptor signature (which zeroes the +0x40 Name index) matches, but the Name "
                "dictionary text is %r on the source side and %r on the host side. The rows are not "
                "native-reused because the descriptors are not the same identity; they stay private "
                "rows. %s"
                % (
                    block.get("source_text"), block.get("host_text"),
                    ("A private host-layout descriptor row (ordinal %d) carries the prepared host "
                     "Name index %s (%r), so the conversion artifact resolves the source name; the "
                     "shared host descriptor is unchanged and runtime dictionary/table installation "
                     "is not verified."
                     % (private_descriptor_refs[desc_id]["descriptor_ordinal"],
                        private_descriptor_refs[desc_id]["prepared_host_name_index"],
                        private_descriptor_refs[desc_id]["prepared_name_text"]))
                    if desc_id in private_descriptor_refs else
                    ("No private descriptor row was emitted for this descriptor (see "
                     "private_descriptors#/gaps), so the runtime name would still be the host "
                     "descriptor's and name_binding_required stays true.")
                )
            ),
        })
    stage_gaps = list(
        ((source_input.get("capture_verification") or {}).get("global_gaps") or [])
    )
    domain_gaps: List[Dict[str, Any]] = []
    if counter_domain.get("categories_matched_without_icon"):
        domain_gaps.append({
            "id": "counter_icon_not_compared",
            "detail": (
                "the source counter category records used here carry no icon text, so these categories "
                "were matched on Name text + flag bytes alone: %s"
                % ", ".join(str(c) for c in counter_domain["categories_matched_without_icon"])
            ),
            "categories": counter_domain["categories_matched_without_icon"],
        })

    status_counts_by_id = {record["source_id"]: record["status"] for record in records}
    capture_addresses: Dict[int, str] = (
        load_capture_addresses(src_capture)
        if src_capture and os.path.exists(src_capture)
        else {}
    )
    source_record_rows: List[Dict[str, Any]] = []
    for sid in sorted(src_rows):
        ident = source_identity.get(sid) or {}
        raw = src_rows[sid]
        source_record_rows.append({
            "source_index": sid,
            "in_closure": sid in set(closed),
            "conversion_status": status_counts_by_id.get(sid, "not_in_closure"),
            "raw_size": len(raw),
            "raw_va": ident.get("raw_va") or capture_addresses.get(sid),
            "raw_offset": ident.get("raw_offset"),
            "raw_sha256": ident.get("raw_sha256") or hashlib.sha256(raw).hexdigest(),
            "extractor": ident.get("extractor"),
        })
    converted_statuses = ("shadow_row_assigned", "native_row_reused")
    unconverted = [
        row for row in source_record_rows if row["conversion_status"] not in converted_statuses
    ]
    source_records = {
        "total": len(src_rows),
        "in_closure": len(closed),
        "converted_rows": sum(1 for row in source_record_rows
                              if row["conversion_status"] in converted_statuses),
        "converted_private_rows": status_counts.get("shadow_row_assigned", 0),
        "native_rows_reused": status_counts.get("native_row_reused", 0),
        "blocked_rows": status_counts.get("blocked", 0),
        "outside_closure_rows": len(src_rows) - len(closed),
        "not_in_closure_ids": sorted(set(src_rows) - set(closed)),
        "unconverted_count": len(unconverted),
        "rows": source_record_rows,
    }

    crosswalk = {
        "schema": "aio.ammo-crosswalk.v1",
        "source_input": source_input,
        "source_records": source_records,
        "source_capture": src_capture,
        "host_capture": host_capture,
        "shadow_base": SHADOW_BASE,
        "source_row_count": len(src_rows),
        "host_row_count": len(host_rows),
        "closure": {
            "count": len(closed),
            "ids": closed,
            "provenance": provenance,
        },
        "status_counts": status_counts,
        "blocked_reason_counts": reason_counts,
        "descriptor_map": {str(k): v for k, v in sorted(desc_map.items())},
        "private_descriptors": private_descriptors,
        "descriptor_consumed_fallback": {
            "used_for": [
                src_id for src_id, entry in sorted(desc_map.items())
                if entry.get("status") == "unique_consumed_fields"
            ],
            "ignored_offsets": ["effect_view+0x%02X..+0x%02X" % DESC_EFFECT_IGNORED],
            "consumed_effect_dwords": ["+0x%02X" % off for off in DESC_EFFECT_CONSUMED],
            "evidence": DESCRIPTOR_EFFECT_EVIDENCE,
            "scope": (
                "the read-set evidence comes from the primary ballistic-cache consumer projection only; "
                "it does not establish ammo inventory identity, so rows mapping only this way are not "
                "eligible for native reuse and keep the private descriptor rewrite"
            ),
            "private_only_rows": [
                sid for sid, entry in sorted(private.items())
                if entry.get("reason") == "descriptor_scope_primary_cache_only"
            ],
        },
        "class38_map": {
            "table": class38_meta,
            "map": {str(k): v for k, v in sorted(class38_map.items())},
            "unmapped_status": {
                status: sorted(k for k, v in class38_map.items() if v.get("status") == status)
                for status in ("missing", "multiple")
            },
        },
        "blocked_domain_notes": {
            "class38_domain": (
                "ammo+0x38 is rewritten only on a unique content match of the 0x78 class row plus the "
                "0x20 secondary row it indexes (both compared from +0x04); equal index alone is never used"
            ),
            "model_selector_map": MODEL_SELECTOR_BLOCK_NOTE,
            "counter_category_map": COUNTER_BLOCK_NOTE,
        },
        "model_selector_domain": {
            "document": model_selectors,
            "checked_views": model_domain.get("checked_views"),
            "unique": {str(k): v for k, v in sorted((model_domain.get("unique") or {}).items())},
            "unique_count": len(model_domain.get("unique") or {}),
            "status_counts": _status_histogram(model_domain.get("status") or {}),
            "blocked_values": sorted(
                src_id for src_id, entry in (model_domain.get("status") or {}).items()
                if entry.get("status") != "unique"
            ),
            "claimed_mapping": model_domain.get("claimed_mapping"),
            "claimed_mapping_mismatches": model_domain.get("claimed_mapping_mismatches"),
            "source_views_origin": model_domain.get("source_views_origin"),
            "source_view_count": model_domain.get("source_view_count"),
            "host_view_count": model_domain.get("host_view_count"),
            "evidence": model_domain.get("evidence"),
            "status": {str(k): v for k, v in sorted((model_domain.get("status") or {}).items())},
        },
        "counter_domain": {
            "document": counters,
            "checked_content": counter_domain.get("checked_content"),
            "basis": counter_domain.get("basis"),
            "icon_basis": counter_domain.get("icon_basis"),
            "categories_matched_without_icon": counter_domain.get(
                "categories_matched_without_icon"
            ),
            "source_views_origin": counter_domain.get("source_views_origin"),
            "source_category_count": counter_domain.get("source_category_count"),
            "host_category_count": counter_domain.get("host_category_count"),
            "unique": {str(k): v for k, v in sorted((counter_domain.get("unique") or {}).items())},
            "unique_count": len(counter_domain.get("unique") or {}),
            "status_counts": _status_histogram(counter_domain.get("status") or {}),
            "unresolved": counter_domain.get("unresolved"),
            "claimed_mapping": counter_domain.get("claimed_mapping"),
            "claimed_mapping_mismatches": counter_domain.get("claimed_mapping_mismatches"),
            "native_evidence": counter_domain.get("native_evidence"),
            "status": {str(k): v for k, v in sorted((counter_domain.get("status") or {}).items())},
        },
        "records": records,
        "native_reuse": {
            "rules": {
                "equal_row_except_ordinal": (
                    "the only rule. A closed source row whose 108-byte payload equals a host row on every "
                    "byte except +0x00 (ordinal) and +0x64 (chain pointer) is that host row. +0x54 (model "
                    "selector) is compared byte for byte like every other payload field, so a source "
                    "selector that resolves to no unique host view blocks the row; it is never taken from "
                    "a host row that this rule would otherwise accept."
                ),
            },
            "rejected_rules": {
                "selector_carried_by_sibling_row": (
                    "rejected: accepting a host row's own +0x54 because the rest of the row already "
                    "matched under the reuse rule would use the conclusion to justify a premise. No "
                    "independent evidence (separate source/host consumers, final model identity or a "
                    "proof-backed transform) exists for those selectors, so they stay blocked."
                ),
            },
            "rule": (
                "a closed source row whose 108-byte payload equals a host row on every byte except "
                "+0x00 (ordinal) and +0x64 (chain pointer) is that host row: no private copy is "
                "emitted and the reference that named the source id is rewritten to the host id. "
                "Every other payload byte is compared, including +0x04 (token), +0x14 (descriptor), "
                "+0x38 (class38), +0x40/+0x44 (the row's two float constructor inputs), +0x54 (model "
                "selector) and +0x58 (counter category); +0x48 is byte-compared too unless the source "
                "descriptor selector is 17, in which case it is a reference and must equal the reused "
                "host id of the source row's linked child. "
                "The candidate's own +0x00 must equal its table id, its +0x64 must be the reused host "
                "id of the source row's +0x64 child, and the descriptor / class38 content / model "
                "selector / counter category must each resolve to a value the candidate carries. "
                "Descriptor identity additionally requires equal Name dictionary text: the descriptor's "
                "Name index at +0x40 is resolved on both sides and compared as text (the signature "
                "zeroes that index, so a signature hit alone does not imply an equal name). "
                "A first-match pick is never used: for a multi-candidate descriptor or class signature "
                "the candidate's own value must be one of the identity-grade host ids."
            ),
            "scope": (
                "per row inside the pack closure only; this is not a global Ammo identity claim, and it "
                "says nothing about rows outside the closure or about fields no consumer is proved to read. "
                "A descriptor that only maps on the primary ballistic-cache consumer's read set "
                "(status *_consumed_fields) is not identity-grade here: such rows stay private."
            ),
            "reused": [
                {
                    "source_id": sid,
                    "host_ammo_id": entry["host_ammo_id"],
                    "identity": entry["identity"],
                    "differing_offsets": entry["differing_offsets"],
                    "next_host": entry["next_host"],
                    "domains": entry["domains"],
                }
                for sid, entry in sorted(reused.items())
            ],
            "ambiguous": {str(sid): entry for sid, entry in sorted(ambiguous.items())},
            "private": {
                str(sid): entry for sid, entry in sorted(private.items())
            },
            "private_row_count": len(native_rows),
            "reused_row_count": len(reused),
        },
        "global_gaps": class38_gaps + name_gaps + stage_gaps + domain_gaps + [
            {
                "id": "native_key_lookup_loop_covers_593_rows",
                "detail": (
                    "host native ammo key lookup loop only iterates the 593 captured rows; "
                    "shadow rows 596+ are not reachable by that loop"
                ),
                "owner": "LTT-08",
            },
            {
                "id": "ammo_row_display_name_ordinal",
                "detail": (
                    "the Ammo row carries its display Name at +0x0C and further Name ordinals at "
                    "+0x04/+0x08; all three are routed through the host Name namespace so the row "
                    "resolves to the source text. The prepared appended slot is used only while the "
                    "prepared Name resource is loaded; otherwise that slot is zeroed and the row is "
                    "marked blocked:name_index_domain instead of passing the source ordinal through. "
                    "This remains an offline artifact: no Name dictionary was loaded and no game "
                    "process was run, so the display at runtime is not verified."
                ),
            },
        ],
    }
    native = {
        "schema": AMMO_NATIVE_ROWS_SCHEMA,
        "host_row_stride_bytes": ROW_STRIDE,
        "shadow_base": SHADOW_BASE,
        "descriptor_reference": {
            "offset": "+0x14",
            "encoding": "pack_descriptor_reference_u32",
            "base": "0x%08X" % PRIVATE_DESCRIPTOR_REFERENCE_BASE,
            "ordinal_limit": PRIVATE_DESCRIPTOR_ORDINAL_MAX,
            "index_allocation": "runtime_cross_pack_union",
            "private_descriptor_document": "ammo_private_descriptor_rows.json",
            "rule": (
                "a row bound to a private descriptor carries base+descriptor_ordinal at +0x14; the "
                "runtime resolves it to the union descriptor index it assigned and rewrites the row "
                "before any descriptor consumer reads it.  Any other row's +0x14 is a native "
                "descriptor index.  A value in the reference band without a matching private "
                "descriptor row is an error, never a native-index fallback"
            ),
        },
        "rows": native_rows,
    }
    return crosswalk, native


def write_documents(out_dir: str, crosswalk: Dict[str, Any], native: Dict[str, Any]) -> None:
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "ammo_crosswalk.json"), "w", encoding="utf-8") as fh:
        json.dump(crosswalk, fh, indent=2)
    with open(os.path.join(out_dir, "ammo_native_rows.json"), "w", encoding="utf-8") as fh:
        json.dump(native, fh, indent=2)
    with open(os.path.join(out_dir, "ammo_private_descriptor_rows.json"), "w", encoding="utf-8") as fh:
        json.dump(crosswalk["private_descriptors"], fh, indent=2)


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument(
        "--source-export-dir",
        default=None,
        help=(
            "canonical CMBS source export directory (cmx2-aio-source-fields/v1, written by "
            "source_generator_cmbs); Ammo rows, descriptors and class38 tables are read from it. "
            "Without it the legacy --src-capture/--src-desc captures are the source input."
        ),
    )
    ap.add_argument(
        "--src-capture",
        default=DEFAULT_PATHS["src_capture"],
        help=(
            "legacy source row capture; with --source-export-dir it is only compared against the export "
            "(pass an empty string to skip the comparison)"
        ),
    )
    ap.add_argument("--host-capture", default=DEFAULT_PATHS["host_capture"])
    ap.add_argument("--src-desc", default=DEFAULT_PATHS["src_desc"])
    ap.add_argument("--host-desc", default=DEFAULT_PATHS["host_desc"])
    ap.add_argument("--host-desc-supplement", default=DEFAULT_PATHS["host_desc_supplement"])
    ap.add_argument("--counters", default=DEFAULT_PATHS["counters"])
    ap.add_argument("--model-selectors", default=DEFAULT_PATHS["model_selectors"])
    ap.add_argument("--stage2", default=DEFAULT_PATHS["stage2"])
    ap.add_argument("--def-entries", default=DEFAULT_PATHS["def_entries"])
    ap.add_argument("--class38", default=DEFAULT_PATHS["class38"])
    ap.add_argument("--class38-supplement", default=DEFAULT_PATHS["class38_supplement"])
    ap.add_argument("--src-names", default=DEFAULT_PATHS["src_names"])
    ap.add_argument("--host-names", default=DEFAULT_PATHS["host_names"])
    ap.add_argument("--descriptor-plans", default=DEFAULT_PATHS["descriptor_plans"],
                    help="prepared physical-descriptor plan document "
                         "(aio.ammo.physical-descriptor-plans.v1); source of the prepared Name index "
                         "for private descriptor rows")
    ap.add_argument("--name-namespace", default=None,
                    help="optional aio.cmbs.name-namespace.v1 document used to cross-check the "
                         "prepared Name index of a private descriptor row")
    ap.add_argument(
        "--compare-legacy-captures",
        action="store_true",
        help=(
            "diff the canonical export against the legacy source captures as explicit migration "
            "verification; report only, nothing is blocked and nothing requires the old snapshot"
        ),
    )
    args = ap.parse_args(argv)

    crosswalk, native = build_documents(
        src_capture=args.src_capture or None,
        source_export_dir=args.source_export_dir,
        host_capture=args.host_capture,
        src_desc=args.src_desc,
        host_desc=args.host_desc,
        host_desc_supplement=args.host_desc_supplement,
        counters=args.counters,
        model_selectors=args.model_selectors,
        stage2=args.stage2,
        def_entries=args.def_entries,
        class38=args.class38,
        class38_supplement=args.class38_supplement,
        src_names=args.src_names,
        host_names=args.host_names,
        descriptor_plans=args.descriptor_plans,
        name_namespace=args.name_namespace,
        compare_legacy_captures=args.compare_legacy_captures,
    )
    write_documents(args.out_dir, crosswalk, native)
    print(
        json.dumps(
            {
                "closure": crosswalk["closure"]["count"],
                "source_input": {
                    "mode": crosswalk["source_input"]["mode"],
                    "source_export_dir": crosswalk["source_input"]["source_export_dir"],
                    "entity_type_counts": crosswalk["source_input"].get("entity_type_counts"),
                    "capture_verification": (
                        (crosswalk["source_input"].get("capture_verification") or {})
                        .get("status")
                    ),
                    "reported_capture_differences": (
                        (crosswalk["source_input"].get("capture_verification") or {})
                        .get("reported_differing_ids")
                    ),
                },
                "source_records": {
                    "total": crosswalk["source_records"]["total"],
                    "unconverted": crosswalk["source_records"]["unconverted_count"],
                },
                "status": crosswalk["status_counts"],
                "blocked_reasons": crosswalk["blocked_reason_counts"],
                "class38": {
                    "scope": crosswalk["class38_map"]["table"].get("scope"),
                    "unique": sum(
                        1 for v in crosswalk["class38_map"]["map"].values()
                        if v.get("status") == "unique"
                    ),
                    "missing": crosswalk["class38_map"]["unmapped_status"]["missing"],
                    "multiple": crosswalk["class38_map"]["unmapped_status"]["multiple"],
                },
                "descriptor_consumed_fallback": crosswalk["descriptor_consumed_fallback"][
                    "used_for"
                ],
                "native_rows": len(native["rows"]),
                "private_descriptors": crosswalk["private_descriptors"]["summary"],
                "out_dir": args.out_dir,
            }
        )
    )
    return 0


def _referenced_by(sid: int, provenance: Dict[str, List[int]]) -> List[str]:
    out: List[str] = []
    if sid in provenance.get("stage2_inventory", ()):
        out.append("stage2_inventory")
    if sid in provenance.get("def_entries", ()):
        out.append("def_entries")
    if sid in provenance.get("smallarm_const", ()):
        out.append("smallarm_const")
    return out


if __name__ == "__main__":
    sys.exit(main())
