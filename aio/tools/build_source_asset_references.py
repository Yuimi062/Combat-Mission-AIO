#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build a source-side asset-reference manifest from parsed CMBS fields.

The manifest starts from an existing ``cmx2-aio-source-fields/v1`` artifact and
answers one narrow question: which parsed source fields reference an asset-like
consumer window, and what does that window actually contain in the source PE?

Every reference keeps its source entity/index, field offset and width, raw
bytes, domain, and provenance.  Indexed target windows are read directly from
the supplied EXE through ``parser_cmbs.MiniPE`` and accounted with the canonical
``_field_entry`` / ``_build_field_accounting`` helpers, so no second accounting
algorithm or storage schema is introduced.

The tool deliberately stops at the source side.  It does not map to a host
title, select a winner between mutually exclusive source branches, append file
extensions or paths, emit material aliases, check whether a file is installed,
or assert runtime readiness.  Empty strings, non-ASCII bytes, missing or
ambiguous source fields, and unterminated windows are distinct states; raw
bytes are preserved in all of them.

The seven G11 domains are:

* vehicle model-token region at +0x255A (20 bytes, bounded by the observed NUL);
* primary +0x178/+0x17C Name-view indices (0x00AEC644 stride 0x30);
* primary +0x154/+0x158 resource-name indices (0x00D47AE4 stride 0x54);
* Ammo +0x54 model selectors (0x00AF052C stride 0x28);
* personnel_appearance five fixed 0x40-byte string windows at
  0x00B681C0 + index * 0xFF0 (+0x0C/+0x4C/+0x8C/+0xCC/+0x10C);
* personnel_body_name stem/suffix at 0x00B60634 + index * 0x44;
* the personnel_appearance_option_item inline name window at
  0x00B61A4C + index * 0x3C (+0x00, a NUL only inside the 0x28-byte region).

The appearance variant table (0x00A9BA24 stride 0x14), the option-item
windows (0x00B61A4C stride 0x3C), the option-control DWORD pairs
(0x00B61A44 stride 0x3C, exactly 8 bytes) and the override-label rows
(0x00B66B10 stride 0x20, 32-byte save window) are parsed as their own source
domains by ``source_appearance_records.py``.  This tool consumes that module's
``resolved_source_references`` list rather than describing the tables as
undecoded: every edge is accepted only after its owner field name/offset/width/
raw/value and the target record's own VA, file offset, size and raw bytes agree
with the canonical records and the PE, so no edge is inferred from an index
range.  A reference the module could not resolve is copied into the manifest's
unresolved list verbatim; it is never re-derived from the parsed records.

Each option-slot item index addresses two source windows of the same
descriptor index: the inline name row at 0x00B61A4C and the control DWORD pair
8 bytes earlier at 0x00B61A44.  The control bytes are an alias of the
preceding option window's +0x34..+0x3B tail, not a second allocation, and this
tool re-checks that byte alias against the emitted rows instead of running a
second global footprint algorithm.

The option-item inline name is a source token view for one consumer
(FUN_006AAC60: byte scan at 0x006AAD42..0x006AAD47, copy at 0x006AAD50, resolve
at 0x006AAD6A CALL 0x00696640).  The name-override path FUN_006A5670 reads the
override DWORD at 0x00B61A44 + index * 0x3C + 0x04 (the control window) and,
when it is non-zero, selects a row of the 0x00B66B10 stride-0x20 label table;
a zero override is the native branch that reuses the inline name of the same
descriptor index and is never a reference to label row 0.  Both branches are
consumed from the module's ``option_name_branch_selections`` metadata and
independently re-validated here (condition field bytes, target row
coordinates/size/PE bytes, and an actually decoded target token); a branch is
published as RESOLVED only when its target token is decoded ASCII.  The two
paths have distinct resolvers, and both mechanisms are consumed from the
module's ``option_name_resolvers`` metadata: the inline renderer calls
0x00696640 at 0x006AAD6A, a bool membership over the this+0x94 map whose key is
the caller string plus ``.mdr`` and whose miss falls through to 0x00696C90 with
``.txt``; the label path calls 0x006948E0 at 0x006A571A (and its fallback at
0x006A57F5 calls the same function), which returns an int32 from the this+0x64
map at node+0x28 after the meubipede->bip01 key rewrite, and both appearance
call sites push a zero flag so a miss returns 0.  The published coordinates are
re-checked against this tool's constants.  Both container insert chains and the
0x15C record source are consumed as provenance
(``runtime_container.writer_provenance`` and
``binary_search_consumer.source_provenance``), so no writer is reported
missing; what the two maps hold at runtime for a given token, the array's
runtime count and element domain, and whether a hit selects a model asset stay
UNKNOWN.  No source token is therefore asserted to be a terminal resource
name.  The seven +0x28..+0x2E gate bytes are not name bytes, the variant's four
decoded fields are numeric/behavioural parameters rather than an asset-name
domain, and the headgear/chinstrap/optional-headset windows are lookup labels
passed through the runtime-id resolver, never model asset names, and an
attachment interpretation of them is unproven.

The appearance/body fields are consumed only when the input artifact actually
contains those canonical records.  Their fixed windows preserve the complete
raw window and the extractor's `window_state`; a missing NUL or non-ASCII byte
stays unresolved rather than being decoded lossily.  INFERRED and VERIFIED
evidence grades are copied, never promoted.  The body stem and suffix remain
separate fields and are never concatenated into an asset path.  G11 reports
SOURCE_REFERENCE_DOMAINS_PARSED only when all seven domains have records,
selected edges validate, the resolved reference list was consumed, no
published source reference is unresolved, and no source-side name-resolution
dependency is open; otherwise it reports PARTIAL.  The source-token branch
closure is a separate axis (published as ``source_label_branch_consumption``
and ``name_override_view_closed``) and covers only the control window plus the
inline/label token.  The resolver mechanism is a third axis
(``option_name_resolver_mechanism``): it is proven from the module's
Listing-derived metadata together with both container writer chains and the
0x15C record source, while the maps' runtime key/value domains and the final
asset identity stay UNKNOWN, so the resolver identity and the
attachment-search identity remain open and G11 stays PARTIAL.  Host mapping,
asset installation and runtime readiness are different axes: they are never
gates for this status and stay explicit false flags/limitations. Neither status
is a complete source-asset closure claim.
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from parser_cmbs import MiniPE, _build_field_accounting, _field_entry


SOURCE_FIELDS_SCHEMA = "cmx2-aio-source-fields/v1"
OUTPUT_SCHEMA = "aio.source-asset-references.v1"

VEHICLE_TOKEN_OFFSET = 0x255A
VEHICLE_TOKEN_WINDOW = 0x14

PRIMARY_NAME_BASE = 0x00AEC644
PRIMARY_NAME_STRIDE = 0x30
PRIMARY_NAME_WINDOW = 0x30

# Smallarm family model/Name view: the same 0x00AEC644 + tag*0x30 table the
# primary domain indexes, reached through the smallarm vtable 0x00B9C484 +0x18
# getter 0x005C14C0 (source_station_records.LAUNCHER_PARAMETER_TABLE). The
# tag lives at smallarm indexed record +0x178.
SMALLARM_NAME_TAG_OFFSET = 0x178
SMALLARM_NAME_BASE = 0x00AEC644
SMALLARM_NAME_STRIDE = 0x30
SMALLARM_NAME_WINDOW = 0x30
SMALLARM_ENTITY_TYPE = "personnel_smallarm"

PRIMARY_NAME_BRANCHES = (
    ("model_name_index_guard_zero", 0x178, "object_guard_zero"),
    ("model_name_index_guard_nonzero", 0x17C, "object_guard_nonzero"),
)

PRIMARY_RESOURCE_BASE = 0x00D47AE4
PRIMARY_RESOURCE_STRIDE = 0x54
PRIMARY_RESOURCE_NAME_WINDOW = 0x3C
PRIMARY_RESOURCE_OBSERVED_INDEX_COUNT = 1258
PRIMARY_RESOURCE_FIELDS = (
    ("resource_name_index", 0x154, "getter_first_output"),
    ("resource_name_index_state", 0x158, "getter_state_second_output"),
)

AMMO_MODEL_VIEW_BASE = 0x00AF052C
AMMO_MODEL_VIEW_STRIDE = 0x28
AMMO_MODEL_VIEW_WINDOW = 0x28

APPEARANCE_ENTITY_TYPE = "personnel_appearance"
BODY_NAME_ENTITY_TYPE = "personnel_body_name"
APPEARANCE_PREFIX_BASE = 0x00B681C0
APPEARANCE_PREFIX_STRIDE = 0xFF0
APPEARANCE_PREFIX_BYTES = 0x14C
APPEARANCE_STRING_BYTES = 0x40
APPEARANCE_STRING_FIELDS = (
    ("uniform_default", 0x00C, 0x40, "VERIFIED"),
    ("boots_default", 0x04C, 0x40, "VERIFIED"),
    ("headgear_attachment_key", 0x08C, 0x40, "INFERRED"),
    ("chinstrap_attachment_key", 0x0CC, 0x40, "INFERRED"),
    ("optional_headset_key", 0x10C, 0x40, "VERIFIED"),
)
APPEARANCE_STRING_STATES = (
    "ascii_terminated", "empty", "non_ascii", "unterminated",
)
APPEARANCE_VARIANT_ENTITY_TYPE = "personnel_appearance_variant"
APPEARANCE_VARIANT_TABLE_VA = 0x00A9BA24
APPEARANCE_VARIANT_STRIDE = 0x14
APPEARANCE_VARIANT_OBSERVED_WINDOW_COUNT = 36
APPEARANCE_VARIANT_INDEX_OFFSET = 0x14C
APPEARANCE_VARIANT_PARAMETER_FIELDS = (
    ("variant_key", 0x00, "u32"),
    ("modifier_float", 0x04, "f32"),
    ("variant_kind", 0x08, "u32"),
    ("actor_field_0x2d4_value", 0x0C, "u32"),
)
APPEARANCE_VARIANT_UNKNOWN_OFFSET = 0x10

APPEARANCE_SLOT_ITEM_INDEX_OFFSET = 0x150
APPEARANCE_SLOT_ITEM_INDEX_STRIDE = 0x68
APPEARANCE_SLOT_ITEM_INDEX_COUNT = 0x24

APPEARANCE_SLOT_NAME_TABLE_VA = 0x00B61A4C
APPEARANCE_SLOT_NAME_STRIDE = 0x3C
APPEARANCE_OPTION_ITEM_ENTITY_TYPE = "personnel_appearance_option_item"
APPEARANCE_OPTION_ITEM_ROW_BYTES = APPEARANCE_SLOT_NAME_STRIDE
APPEARANCE_OPTION_ITEM_NAME_OFFSET = 0x00
APPEARANCE_OPTION_ITEM_NAME_REGION_BYTES = 0x28
APPEARANCE_OPTION_ITEM_GATE_OFFSET = 0x28
APPEARANCE_OPTION_ITEM_GATE_COUNT = 7
APPEARANCE_OPTION_ITEM_TRAILING_OFFSET = (
    APPEARANCE_OPTION_ITEM_GATE_OFFSET + APPEARANCE_OPTION_ITEM_GATE_COUNT
)
APPEARANCE_OPTION_ITEM_TRAILING_BYTES = (
    APPEARANCE_OPTION_ITEM_ROW_BYTES - APPEARANCE_OPTION_ITEM_TRAILING_OFFSET
)
APPEARANCE_OPTION_ITEM_OBSERVED_INDEX_MAX = 57
APPEARANCE_OPTION_ITEM_NAME_STATES = (
    "ascii_terminated", "empty", "non_ascii",
)
APPEARANCE_OPTION_ITEM_NAME_ENCODING = "ascii_nul_terminated"
APPEARANCE_OPTION_OVERRIDE_OFFSET_VA = 0x00B61A48
APPEARANCE_OPTION_OVERRIDE_NAME_TABLE_VA = 0x00B66B10
APPEARANCE_OPTION_OVERRIDE_NAME_STRIDE = 0x20

APPEARANCE_CONTROL_ENTITY_TYPE = "personnel_appearance_option_control"
APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE = "personnel_appearance_override_label"
APPEARANCE_CONTROL_BASE = 0x00B61A44
APPEARANCE_CONTROL_STRIDE = APPEARANCE_SLOT_NAME_STRIDE
APPEARANCE_CONTROL_BYTES = 0x08
APPEARANCE_CONTROL_KEY_OFFSET = 0x00
APPEARANCE_CONTROL_OVERRIDE_OFFSET = 0x04
APPEARANCE_OVERRIDE_LABEL_STRIDE = APPEARANCE_OPTION_OVERRIDE_NAME_STRIDE
APPEARANCE_OVERRIDE_LABEL_BYTES = 0x20
APPEARANCE_OVERRIDE_LABEL_TOKEN_OFFSET = 0x00
APPEARANCE_OVERRIDE_LABEL_TOKEN_REGION = APPEARANCE_OVERRIDE_LABEL_BYTES
APPEARANCE_BRANCH_INLINE_SAME_INDEX = "inline_same_index"
APPEARANCE_BRANCH_OVERRIDE_LABEL = "override_label"
APPEARANCE_BRANCH_TARGET_FIELD_INLINE = "item_name"
APPEARANCE_BRANCH_TARGET_FIELD_LABEL = "label_token"
APPEARANCE_BRANCH_RESOLVED = "RESOLVED_TO_SOURCE_RECORD"
APPEARANCE_BRANCH_UNRESOLVED = "UNRESOLVED"

# Resolver mechanism constants re-checked against
# source_reference_closure.appearance_source.option_name_resolvers. The two
# resolvers are separate functions over separate containers, so the module's
# published mechanism is validated on both sides instead of being restated.
OPTION_NAME_INLINE_RESOLVER_ENTRY = 0x00696640
OPTION_NAME_TEXT_FALLBACK_ENTRY = 0x00696C90
OPTION_NAME_LABEL_RESOLVER_ENTRY = 0x006948E0
OPTION_NAME_RESOLVER_THIS_GLOBAL = 0x00D774B4
OPTION_NAME_RESOLVER_THIS_OFFSET = 0x54
OPTION_NAME_INLINE_MAP_OFFSET = 0x94
OPTION_NAME_LABEL_MAP_OFFSET = 0x64
OPTION_NAME_LABEL_VALUE_OFFSET = 0x28
OPTION_NAME_LABEL_INSERT_COUNTER = 0x00DC00F0
OPTION_NAME_MDR_LITERAL_HEX = "2e6d6472"
OPTION_NAME_TXT_LITERAL_HEX = "2e747874"
OPTION_NAME_MEUBIPEDE_LITERAL_HEX = "6d6575626970656465"
OPTION_NAME_BIP01_LITERAL_HEX = "626970303100"
OPTION_NAME_LABEL_CALL_SITES = ("0x006A571A", "0x006A57F5")
OPTION_NAME_ATTACHMENT_ROW_STRIDE = 0x15C
OPTION_NAME_ATTACHMENT_COUNT_MULTIPLIER = 0x6FD0EB67
OPTION_NAME_RESOLVER_METADATA_PATH = (
    "source_reference_closure.appearance_source.option_name_resolvers")
# writer/source provenance contract of source_appearance_records.py. The
# producer publishes these three dicts next to the mechanism facts; their
# evidence is consumed verbatim so the writer chains reach this result instead
# of being restated here, and a missing or reshaped dict fails loudly rather
# than being silently dropped.
OPTION_NAME_PROVENANCE_STATUS = "MECHANISM_DECODED_RUNTIME_IDENTITY_UNKNOWN"
OPTION_NAME_INLINE_WRITER_KEYS = (
    "status", "container_constructor", "writer_entry", "insert_helper",
    "writer_chain", "node_layout", "upstream_enumerator", "evidence_artifact",
    "unresolved",
)
OPTION_NAME_LABEL_WRITER_KEYS = (
    "status", "container_constructor", "writer_entry", "insert_helper",
    "writer_chain", "node_layout", "value_source", "evidence_artifact",
    "unresolved",
)
OPTION_NAME_SOURCE_PROVENANCE_KEYS = (
    "status", "owner_object", "owner_slot_loader", "record_vtable",
    "record_read_chain", "id_field_writers", "same_container_as_probe",
    "evidence_artifact", "identity_boundary", "unresolved",
)

BODY_NAME_BASE = 0x00B60634
BODY_NAME_STRIDE = 0x44
BODY_NAME_PAYLOAD_BYTES = 0x40
BODY_NAME_STEM_BYTES = 0x30
BODY_NAME_SUFFIX_BYTES = 0x10
BODY_NAME_WINDOW = 0x44
BODY_NAME_FIELDS = (
    ("stem", 0x00, 0x30, "VERIFIED"),
    ("suffix", 0x30, 0x10, "VERIFIED"),
)
BODY_NAME_BORROWED_TAIL_OFFSET = 0x40
BODY_NAME_BORROWED_TAIL_BYTES = 0x04

G11_DOMAINS = (
    "vehicle_model_token",
    "smallarm_model_name",
    "primary_name_view",
    "primary_resource_view",
    "ammo_model_view",
    "appearance_prefix",
    "body_name",
    "appearance_option_item_name",
)

# Only an unresolved *source-side* name-resolution dependency makes the source
# domain status PARTIAL. Host mapping, asset installation existence and runtime
# readiness are different axes: they stay false flags and limitations and are
# never used as a source-closure gate. The control window plus inline/label
# token branch is consumed and validated; the terminal resolver identity and
# the attachment-search identity are still genuinely open.
SOURCE_CLOSURE_BLOCKING_DEPENDENCIES = (
    "appearance_option_name_resolver_identity",
    "attachment_search_identity",
)

DOMAIN_META: Dict[str, Dict[str, Any]] = {
    "smallarm_model_name": {
        "source_entity": "personnel_smallarm",
        "source_fields": ["model_name_tag"],
        "consumer_rule": "smallarm_model_name_consumer_view_0x00AEC644_stride_0x30",
        "evidence_refs": [
            "aio/tools/source_station_records.py:LAUNCHER_PARAMETER_TABLE (getter 0x005C14C0 IMUL EAX,[ECX+0x64],0x2A4; MOV EAX,[EAX+0x00BF62D8] -> tag*0x30 + 0x00AEC644 NUL modelName, smallarm vtable 0x00B9C484 +0x18)",
            "aio/tools/parser_cmbs.py personnel_smallarm builder (model_name_tag at indexed record +0x178)",
        ],
        "scope": (
            "The smallarm record's own +0x178 model-name tag indexes the same "
            "title-local 0x30-stride model/Name consumer window the primary "
            "domain indexes; the string is the first NUL inside the 0x30 "
            "window, is a different namespace from the global Name dictionary, "
            "and an equal numeric index is not shared identity. Tag 0 is the "
            "legal native empty-name state (empty_string), not missing."
        ),
    },
    "vehicle_model_token": {
        "source_entity": "vehicle",
        "source_fields": ["model_token"],
        "consumer_rule": "vehicle_record_token_region",
        "evidence_refs": [
            "aio/tools/parser_cmbs.py:2000-2015 (model_token field from the NUL inside the proven 0x14-byte region at +0x255A..+0x256E)",
            "aio/tools/parser_cmbs.py:2038-2040 (proven source token region note)",
        ],
        "scope": (
            "The source record's own model-token region. The legacy normalized "
            "token (64-byte read with strip) and the 48-byte host model-writer "
            "window are different views and are not used here."
        ),
    },
    "primary_name_view": {
        "source_entity": "primary",
        "source_fields": [
            "model_name_index_guard_zero",
            "model_name_index_guard_nonzero",
        ],
        "consumer_rule": "primary_name_consumer_view_0x00AEC644_stride_0x30",
        "evidence_refs": [
            "aio/tools/build_primary_model_dependencies.py:29-52 (source table base 0x00AEC644, stride 0x30; FIELD_SPECS +0x178/+0x17C)",
            "aio/tools/build_primary_model_dependencies.py:1021-1066 (per-field captured string, +0x20/+0x24 metadata views, no concatenation)",
            "aio/tools/parser_cmbs.py:2600-2609 (+0x178 guard-zero, +0x17C guard-nonzero, mutually exclusive returns)",
        ],
        "scope": (
            "Guard zero selects +0x178; guard nonzero selects +0x17C. Both "
            "entries are emitted for every captured row and no winner is "
            "selected. The string is the first NUL inside the 0x30 consumer "
            "window, is not truncated at +0x20, and is a different namespace "
            "from the global Name dictionary; an equal numeric index is not "
            "shared identity. If the string span crosses +0x20/+0x24, the "
            "canonical helper reports the overlap explicitly."
        ),
    },
    "primary_resource_view": {
        "source_entity": "primary",
        "source_fields": ["resource_name_index", "resource_name_index_state"],
        "consumer_rule": "primary_resource_name_consumer_view_0x00D47AE4_stride_0x54",
        "evidence_refs": [
            "aio/tools/build_primary_consumer_evidence.py:35-38 (0x154/0x158 are DWORD out-pointer stores)",
            "aio/tools/build_primary_consumer_evidence.py:344-383 (resource registry: 0xD47AE4, stride 84, 1258 accepted reader indices, name base is not a verified physical record origin)",
            "aio/tools/parser_cmbs.py:2564-2572 (+0x154 first output, +0x158 state/second-output index)",
        ],
        "scope": (
            "Each field is a native resource-name table index. The consumer "
            "reads a 0x3C name window, two 4-byte parameters at +0x3C/+0x40, "
            "and leaves +0x44..+0x53 opaque. 0x00D47AE4 is a name-consumer base, "
            "not a proven physical row origin; 1258 is the captured reader "
            "index envelope, not a capacity. A zero value is read as index 0, "
            "not as an absence sentinel."
        ),
    },
    "ammo_model_view": {
        "source_entity": "ammo",
        "source_fields": ["model_selector"],
        "consumer_rule": "ammo_model_consumer_view_0x00AF052C_stride_0x28",
        "evidence_refs": [
            "aio/tools/export_ammo_records.py:29 (CMBS model view base 0x00AF052C)",
            "aio/tools/export_ammo_records.py:105-155 (nonzero +0x54 ids only; 0x28 view; kind DWORD at +0 and NUL token at +4)",
        ],
        "scope": (
            "A zero selector means no model in this Ammo domain only. The "
            "indexed view is 0x28 bytes and is not a complete logical row. Kind "
            "and token value domains remain unmapped, and no extension, path, "
            "or file-existence claim is made."
        ),
    },
    "appearance_prefix": {
        "source_entity": "personnel_appearance",
        "source_fields": [
            "uniform_default",
            "boots_default",
            "headgear_attachment_key",
            "chinstrap_attachment_key",
            "optional_headset_key",
        ],
        "consumer_rule": "appearance_fixed_string_windows_0x00B681C0_stride_0xFF0",
        "evidence_refs": [
            "aio/tools/source_appearance_records.py:63-105 (row geometry and the five 0x40-byte windows with VERIFIED/INFERRED grades)",
            "aio/tools/source_appearance_records.py:300-380 (canonical record fields and window_state)",
            "aio/tools/source_appearance_records.py:592-612 (published field contract)",
            "aio/tools/source_appearance_records.py:892-927 (single appearance-index hop i+0 -> j, not i+8)",
            "aio/tools/source_appearance_records.py:785-893 (descriptor, resolved-edge and unresolved-entry contract for the +0x14C variant and option-slot item references)",
            "aio/tools/source_appearance_records.py:1600-1650 (resolved_source_references assembled only after the referenced row is read)",
        ],
        "scope": (
            "Five fixed 0x40-byte string windows. Each window keeps its full raw "
            "bytes and the extractor's window_state; empty, non-ASCII, and "
            "unterminated windows remain distinct, and INFERRED evidence stays "
            "INFERRED. The appearance index hop is one step from row i +0x000 to "
            "row j; the body index comes from row j +0x008, never from i +0x008. "
            "The +0x14C variant index and each option_slot[k].item_index are "
            "direct references into their own source domains; this domain only "
            "re-validates the owner field coordinates against the canonical "
            "record and copies the module's resolved/unresolved reference lists. "
            "Each option-slot index also addresses the 8-byte control DWORD pair "
            "at 0x00B61A44 + index * 0x3C; those bytes alias the preceding "
            "option window's +0x34..+0x3B tail and the alias is re-checked "
            "against the emitted rows. "
            "No asset path is built from any index."
        ),
    },
    "body_name": {
        "source_entity": "personnel_body_name",
        "source_fields": ["stem", "suffix"],
        "consumer_rule": "body_name_consumer_window_0x00B60634_stride_0x44",
        "evidence_refs": [
            "aio/tools/source_appearance_records.py:107-120 (body window geometry)",
            "aio/tools/source_appearance_records.py:430-470 (stem/suffix fields and UNKNOWN borrowed tail)",
            "aio/tools/source_appearance_records.py:625-640 (published stem/suffix contract)",
            "aio/tools/source_appearance_records.py:934-980 (j+8 body edge, one hop)",
        ],
        "scope": (
            "A 0x44 consumer window whose first 0x40 bytes are separate 0x30 stem "
            "and 0x10 suffix fixed windows. The stem and suffix are never "
            "concatenated into a single path, and no extension is appended. "
            "+0x40..+0x43 is an UNKNOWN borrowed span whose physical owner is not "
            "established, not a field."
        ),
    },
    "appearance_option_item_name": {
        "source_entity": APPEARANCE_OPTION_ITEM_ENTITY_TYPE,
        "source_fields": ["item_name"],
        "consumer_rule": (
            "appearance_option_item_inline_name_window_0x00B61A4C_stride_0x3C"
        ),
        "evidence_refs": [
            "aio/tools/source_appearance_records.py (stride-0x3C window, 0x28-byte name region, seven +0x28..+0x2E gate bytes, UNKNOWN +0x2F..+0x3B, the 0x00B61A44/0x3C control pair and the 0x00B66B10/0x20 label table)",
            "aio/tools/source_appearance_records.py (canonical option-item record: inline name decoded only when a NUL falls inside the name region, gates decoded separately, trailing bytes left UNKNOWN)",
            "aio/tools/source_appearance_records.py (published item_name/gate/trailing field contract)",
            "aio/tools/source_appearance_records.py (FUN_006AAC60 name sites 0x006AAD37/0x006AAD42..0x006AAD47/0x006AAD50/0x006AAD6A and the 0x00B61A44 physical-origin note)",
            "aio/tools/source_appearance_records.py (FUN_006A5670 control window 0x00B61A44 + index * 0x3C, override DWORD at +0x04, non-zero branch scanning the 0x00B66B10 stride-0x20 label row to a NUL)",
        ],
        "scope": (
            "The inline NUL-terminated option-item name window read by "
            "FUN_006AAC60 at 0x00B61A4C + item_index * 0x3C. The string is the "
            "first NUL inside the 0x28-byte name region only; the seven "
            "+0x28..+0x2E gate bytes are separately decoded flags and are never "
            "treated as name bytes, and +0x2F..+0x3B stays UNKNOWN because no "
            "captured operand reads it and it may belong to a neighbouring "
            "descriptor record. 0x00B61A4C is a consumer name-field origin, not a "
            "proven physical record start, and no capacity is claimed. This is "
            "the name for the FUN_006AAC60 consumer and for FUN_006A5670's "
            "override-zero branch: the override DWORD at 0x00B61A44 + index * "
            "0x3C + 0x04 selects a row of the 0x00B66B10 stride-0x20 label table "
            "only when it is non-zero, and a zero value reuses this same-index "
            "inline token rather than referencing label row 0. Each branch is "
            "consumed from the module's published branch metadata and re-"
            "validated here. The inline renderer's resolver 0x00696640 (called "
            "at 0x006AAD6A) is a bool membership over the this+0x94 map whose "
            "key is the caller string plus '.mdr' and whose miss falls through "
            "to 0x00696C90 with '.txt'; the label path's resolver 0x006948E0 "
            "(called at 0x006A571A, with its fallback call at 0x006A57F5) "
            "returns an int32 from the this+0x64 map at node+0x28 after the "
            "meubipede->bip01 key rewrite, and both appearance call sites push "
            "a zero flag. Both mechanisms are consumed from the module's "
            "option_name_resolvers metadata, including "
            "runtime_container.writer_provenance and "
            "binary_search_consumer.source_provenance; the maps' runtime "
            "key/value domains and the final asset identity stay UNKNOWN, so a "
            "source token is not asserted to be the terminal resource name of "
            "every path."
        ),
    },
}


# ---------------------------------------------------------------------------
# Small deterministic helpers
# ---------------------------------------------------------------------------

def _fail(message: str) -> None:
    raise ValueError(message)


def _load_json(path: Path) -> Dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        _fail(f"cannot read JSON at {path}: {exc}")
    except json.JSONDecodeError as exc:
        _fail(f"invalid JSON at {path}: {exc}")
    if not isinstance(data, dict):
        _fail(f"JSON root at {path} must be an object")
    return data


def _parse_hex(value: Any, label: str) -> int:
    if not isinstance(value, str):
        _fail(f"{label} must be a hexadecimal string")
    text = value.strip()
    if text.lower().startswith("0x"):
        text = text[2:]
    if not text:
        _fail(f"{label} is empty")
    try:
        return int(text, 16)
    except ValueError:
        _fail(f"{label} is not hexadecimal: {value!r}")


def _u32(value: Any, label: str) -> int:
    if type(value) is not int or not 0 <= value <= 0xFFFFFFFF:
        _fail(f"{label} must be an unsigned 32-bit integer, got {value!r}")
    return value


def _record_bytes(record: Dict[str, Any]) -> bytes:
    raw_hex = record.get("raw_bytes")
    raw_size = record.get("raw_size")
    if not isinstance(raw_hex, str) or type(raw_size) is not int:
        _fail("source record is missing raw_bytes/raw_size")
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError:
        _fail("source record raw_bytes is not hexadecimal")
    if len(raw) != raw_size:
        _fail(
            f"{record.get('entity_type')} record {record.get('source_index')} "
            f"raw_size {raw_size} does not match {len(raw)} raw bytes"
        )
    return raw


def _record_slice(record: Dict[str, Any], offset: int, width: int) -> Optional[str]:
    raw = _record_bytes(record)
    if offset < 0 or width <= 0 or offset + width > len(raw):
        return None
    return raw[offset:offset + width].hex()


def _record_field(record: Dict[str, Any], name: str, offset: int
                  ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    matches = [
        field for field in record.get("decoded_fields", [])
        if isinstance(field, dict)
        and field.get("name") == name
        and field.get("offset") == offset
    ]
    if len(matches) > 1:
        return None, "ambiguous"
    if not matches:
        return None, "missing"
    field = matches[0]
    raw_hex = field.get("raw_hex")
    width = field.get("width")
    if not isinstance(raw_hex, str) or type(width) is not int or width <= 0:
        _fail(f"source field {name}@0x{offset:X} has invalid raw_hex/width")
    try:
        raw = bytes.fromhex(raw_hex)
    except ValueError:
        _fail(f"source field {name}@0x{offset:X} raw_hex is not hexadecimal")
    if len(raw) != width:
        _fail(
            f"source field {name}@0x{offset:X} width {width} does not match "
            f"{len(raw)} raw bytes"
        )
    record_raw = _record_bytes(record)
    if offset < 0 or offset + width > len(record_raw):
        _fail(
            f"source field {name}@0x{offset:X} range exceeds the record raw bytes"
        )
    if record_raw[offset:offset + width] != raw:
        _fail(
            f"source field {name}@0x{offset:X} raw_hex does not match the record "
            f"raw slice"
        )
    encoding = field.get("encoding")
    if encoding == "u32":
        if width != 4:
            _fail(f"source field {name}@0x{offset:X} u32 width is not 4")
        value = field.get("value")
        if type(value) is not int:
            _fail(f"source field {name}@0x{offset:X} u32 value is not an integer")
        if value != int.from_bytes(raw, "little", signed=False):
            _fail(
                f"source field {name}@0x{offset:X} u32 value does not match its "
                f"4 raw bytes"
            )
    return field, None


def _u32_index_field(record: Dict[str, Any], name: str, offset: int
                     ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Read one index field with the exact 4-byte u32 contract.

    ``_record_field`` already proves the decoded bytes equal the record slice.
    This wrapper additionally proves that the value used for target indexing is
    the little-endian u32 of those same four bytes, so a forged value cannot
    select a different PE window while identity checking still passes.
    """
    field, state = _record_field(record, name, offset)
    if state is not None:
        return None, state
    if field.get("width") != 4 or field.get("encoding") != "u32":
        _fail(
            f"index source field {name}@0x{offset:X} is not a 4-byte u32 field"
        )
    raw = bytes.fromhex(field["raw_hex"])
    value = field.get("value")
    if type(value) is not int or value != int.from_bytes(raw, "little",
                                                        signed=False):
        _fail(
            f"index source field {name}@0x{offset:X} value does not match its "
            f"4 raw bytes"
        )
    return field, None


def _iter_record_groups(records: List[Dict[str, Any]], entity_type: str
                        ) -> Iterator[List[Dict[str, Any]]]:
    groups: Dict[int, List[Dict[str, Any]]] = {}
    for record in records:
        if record.get("entity_type") != entity_type:
            continue
        index = record.get("source_index")
        if type(index) is not int:
            _fail(f"{entity_type} record has a non-integer source_index")
        groups.setdefault(index, []).append(record)
    for index in sorted(groups):
        yield groups[index]


def _read_window(pe: MiniPE, va: int, size: int) -> Dict[str, Any]:
    try:
        raw = pe.read_bytes_at_va(va, size)
    except (ValueError, OverflowError) as exc:
        return {
            "raw": None,
            "file_offset": pe.va_to_file_offset(va),
            "error": str(exc),
        }
    return {
        "raw": raw,
        "file_offset": pe.va_to_file_offset(va),
        "error": None,
    }


def _string_field(raw: bytes, start: int, limit: int, name: str,
                  semantics: str) -> Tuple[Optional[Dict[str, Any]], str, Optional[int]]:
    """Return one cstring field, its state, and the observed NUL offset.

    ``start`` is inclusive and ``limit`` exclusive. A missing NUL leaves the
    field unset so the window remains an explicit unresolved region rather
    than a field with a guessed width.
    """
    nul = raw.find(b"\x00", start, limit)
    if nul < 0:
        return None, "unterminated", None
    payload = raw[start:nul]
    width = nul - start + 1
    try:
        text = payload.decode("ascii")
    except UnicodeDecodeError:
        text = None
        state = "non_ascii"
    else:
        state = "empty" if not payload else "ok"
    field = _field_entry(raw, start, width, "cstring", name, text, "VERIFIED",
                         semantics)
    return field, state, nul


def _accounted_window(raw: bytes, fields: List[Dict[str, Any]],
                      span_notes: List[Tuple[int, int, str]]) -> Dict[str, Any]:
    accounting = _build_field_accounting(raw, fields, span_notes)
    return {
        "decoded_fields": accounting["decoded_fields"],
        "unknown_spans": accounting["unknown_spans"],
        "overlap_spans": accounting["overlap_spans"],
        "byte_accounting": accounting["byte_accounting"],
    }


def _window_result(pe: MiniPE, va: int, size: int) -> Dict[str, Any]:
    window = _read_window(pe, va, size)
    target = {
        "window_va": f"0x{va:08X}",
        "window_file_offset": window["file_offset"],
        "window_bytes": size,
        "raw_hex": window["raw"].hex() if window["raw"] is not None else None,
    }
    if window["raw"] is None:
        target["read_error"] = window["error"]
    return target


def _canonical_field_evidence(record: Dict[str, Any], field_name: str,
                               field_offset: int,
                               field_width: Optional[int],
                               field_raw_hex: Optional[str]) -> str:
    """Returns the canonical grade only for one exact decoded-field match.

    A missing field, a proven source region without a decoded field, or an
    ambiguous duplicate stays UNKNOWN; a native window boundary is never
    promoted into a decoded-field evidence grade.
    """
    if field_width is None or field_raw_hex is None:
        return "UNKNOWN"
    matches = [
        field for field in record.get("decoded_fields", [])
        if isinstance(field, dict)
        and field.get("name") == field_name
        and field.get("offset") == field_offset
        and field.get("width") == field_width
        and field.get("raw_hex") == field_raw_hex
    ]
    if len(matches) != 1:
        return "UNKNOWN"
    evidence = matches[0].get("evidence")
    if evidence not in ("VERIFIED", "INFERRED", "HYPOTHESIS", "UNKNOWN"):
        return "UNKNOWN"
    return evidence


def _base_reference(domain: str, record: Dict[str, Any], field_name: str,
                    field_offset: int, field_width: Optional[int],
                    field_raw_hex: Optional[str], status: str,
                    status_detail: str, target: Optional[Dict[str, Any]],
                    index_value: Optional[int] = None,
                    extra_source: Optional[Dict[str, Any]] = None,
                    notes: Optional[List[str]] = None) -> Dict[str, Any]:
    meta = DOMAIN_META[domain]
    reference: Dict[str, Any] = {
        "reference_id": (
            f"{domain}:{record['source_index']}:{field_name}"
            f"@0x{field_offset:04X}"
        ),
        "domain": domain,
        "source_entity": record["entity_type"],
        "source_index": record["source_index"],
        "source_record_va": record["raw_va"],
        "source_record_file_offset": record["raw_offset"],
        "source_field": {
            "name": field_name,
            "offset_bytes": field_offset,
            "offset_hex": f"0x{field_offset:04X}",
            "width_bytes": field_width,
            "raw_hex": field_raw_hex,
            "evidence": (
                "UNKNOWN" if status == "ambiguous_source_field"
                else _canonical_field_evidence(
                    record, field_name, field_offset, field_width,
                    field_raw_hex,
                )
            ),
        },
        "status": status,
        "status_detail": status_detail,
        "target": target,
        "provenance": {
            "domain": domain,
            "consumer_rule": meta["consumer_rule"],
            "evidence_refs": meta["evidence_refs"],
        },
    }
    if index_value is not None:
        reference["source_field"]["index_value_u32"] = index_value
    if extra_source:
        reference["source_field"].update(extra_source)
    if notes:
        reference["notes"] = notes
    return reference


def _ambiguous_reference(domain: str, record: Dict[str, Any], field_name: str,
                         field_offset: int, field_width: Optional[int],
                         raw_hex: Optional[str], candidate_vas: List[str],
                         candidate_count: int) -> Dict[str, Any]:
    return _base_reference(
        domain, record, field_name, field_offset, field_width, raw_hex,
        "ambiguous_source_field",
        "multiple source records share this entity type and source index",
        None,
        notes=[
            f"ambiguous source record: {candidate_count} candidates at "
            f"{', '.join(candidate_vas)}; no target view was selected",
        ],
    )


def _ambiguous_field_reference(domain: str, record: Dict[str, Any],
                               field_name: str, field_offset: int,
                               field_width: Optional[int],
                               raw_hex: Optional[str]) -> Dict[str, Any]:
    return _base_reference(
        domain, record, field_name, field_offset, field_width, raw_hex,
        "ambiguous_source_field",
        "multiple decoded fields with this name and offset exist in one source "
        "record",
        None,
        notes=["no target view was derived from an ambiguous source field"],
    )


def _missing_reference(domain: str, record: Dict[str, Any], field_name: str,
                       field_offset: int, expected_width: int) -> Dict[str, Any]:
    slice_hex = _record_slice(record, field_offset, expected_width)
    return _base_reference(
        domain, record, field_name, field_offset, None, slice_hex,
        "missing_source_field",
        "the parsed source record has no decoded field at the expected offset",
        None,
        extra_source={
            "raw_source": "record_slice_no_decoded_field",
            "record_slice_hex": slice_hex,
        },
        notes=[
            "the record slice is preserved for inspection, but it was not used "
            "as a source field and no target view was derived",
        ],
    )


# ---------------------------------------------------------------------------
# Source binary identity
# ---------------------------------------------------------------------------

def _validate_source_binary(artifact: Dict[str, Any], pe: MiniPE,
                            exe_path: Path) -> Dict[str, Any]:
    source_binary = artifact.get("source_binary")
    if not isinstance(source_binary, dict):
        _fail("source-fields artifact has no source_binary metadata")
    records = artifact.get("records")
    if not isinstance(records, list) or not records:
        _fail("source-fields artifact has no records")

    errors: List[str] = []

    artifact_size = source_binary.get("file_size")
    if artifact_size != len(pe.data):
        errors.append(
            f"file_size artifact={artifact_size} exe={len(pe.data)}"
        )
    artifact_base = _parse_hex(source_binary.get("image_base"), "artifact image_base")
    if artifact_base != pe.image_base:
        errors.append(
            f"image_base artifact=0x{artifact_base:08X} exe=0x{pe.image_base:08X}"
        )

    artifact_sections = source_binary.get("sections")
    if not isinstance(artifact_sections, list):
        _fail("source_binary.sections must be a list")
    if len(artifact_sections) != len(pe.sections):
        errors.append(
            f"section_count artifact={len(artifact_sections)} exe={len(pe.sections)}"
        )
    else:
        for index, (expected, actual) in enumerate(zip(artifact_sections, pe.sections)):
            if not isinstance(expected, dict):
                _fail(f"source_binary.sections[{index}] must be an object")
            expected_va = _parse_hex(expected.get("virtual_address"),
                                     f"section[{index}].virtual_address")
            expected_fields = {
                "name": expected.get("name"),
                "virtual_address": expected_va,
                "virtual_size": expected.get("virtual_size"),
                "pointer_to_raw_data": expected.get("pointer_to_raw_data"),
                "size_of_raw_data": expected.get("size_of_raw_data"),
                "file_backed_extent": expected.get("file_backed_extent"),
            }
            actual_fields = {
                "name": actual.name,
                "virtual_address": actual.virtual_address,
                "virtual_size": actual.virtual_size,
                "pointer_to_raw_data": actual.pointer_to_raw_data,
                "size_of_raw_data": actual.size_of_raw_data,
                "file_backed_extent": MiniPE._file_backed_extent(actual),
            }
            for key in expected_fields:
                if expected_fields[key] != actual_fields[key]:
                    errors.append(
                        f"section[{index}].{key} artifact={expected_fields[key]!r} "
                        f"exe={actual_fields[key]!r}"
                    )

    if errors:
        _fail(
            "source EXE does not match the source-fields source_binary geometry: "
            + "; ".join(errors[:8])
        )

    record_mismatches: List[str] = []
    checked = 0
    for record in records:
        entity = record.get("entity_type")
        index = record.get("source_index")
        if not isinstance(entity, str) or type(index) is not int:
            _fail("source record has an invalid entity_type/source_index")
        raw = _record_bytes(record)
        va = _parse_hex(record.get("raw_va"),
                        f"{entity}[{index}].raw_va")
        raw_offset = record.get("raw_offset")
        if type(raw_offset) is not int:
            _fail(f"{entity}[{index}].raw_offset must be an integer")
        recomputed_offset = pe.va_to_file_offset(va)
        if recomputed_offset != raw_offset:
            record_mismatches.append(
                f"{entity}[{index}] file_offset artifact={raw_offset} "
                f"exe={recomputed_offset}"
            )
            continue
        try:
            actual = pe.read_bytes_at_va(va, len(raw))
        except (ValueError, OverflowError) as exc:
            record_mismatches.append(
                f"{entity}[{index}] unreadable: {exc}"
            )
            continue
        if actual != raw:
            record_mismatches.append(
                f"{entity}[{index}] raw bytes differ at VA 0x{va:08X}"
            )
            continue
        checked += 1
    if record_mismatches:
        _fail(
            "source EXE bytes do not match the parsed source-field records: "
            + "; ".join(record_mismatches[:8])
        )

    return {
        "status": "source_binary_geometry_and_record_bytes_match",
        "filename_used_as_proof": False,
        "artifact": {
            "file_name": source_binary.get("file_name"),
            "file_size": artifact_size,
            "image_base": f"0x{artifact_base:08X}",
            "sections": [
                {
                    "name": section.get("name"),
                    "virtual_address": (
                        f"0x{_parse_hex(section.get('virtual_address'), 'section virtual_address'):08X}"
                    ),
                    "virtual_size": section.get("virtual_size"),
                    "pointer_to_raw_data": section.get("pointer_to_raw_data"),
                    "size_of_raw_data": section.get("size_of_raw_data"),
                    "file_backed_extent": section.get("file_backed_extent"),
                }
                for section in artifact_sections
            ],
        },
        "exe": {
            "file_name": exe_path.name,
            "file_size": len(pe.data),
            "image_base": f"0x{pe.image_base:08X}",
            "machine": f"0x{pe.machine:04X}",
            "sections": [
                {
                    "name": section.name,
                    "virtual_address": f"0x{section.virtual_address:08X}",
                    "virtual_size": section.virtual_size,
                    "pointer_to_raw_data": section.pointer_to_raw_data,
                    "size_of_raw_data": section.size_of_raw_data,
                    "file_backed_extent": MiniPE._file_backed_extent(section),
                }
                for section in pe.sections
            ],
        },
        "checks": {
            "file_size_matches": True,
            "image_base_matches": True,
            "section_geometry_matches": True,
            "record_file_offsets_recomputed": True,
            "record_bytes_checked": checked,
            "record_byte_mismatches": 0,
        },
        "limitation": (
            "Identity is established by PE geometry and exact source-record "
            "byte equality, not by a filename comparison, hash, or freeze."
        ),
    }


# ---------------------------------------------------------------------------
# Per-domain reference builders
# ---------------------------------------------------------------------------

def _vehicle_references(records: List[Dict[str, Any]], pe: MiniPE
                        ) -> List[Dict[str, Any]]:
    references: List[Dict[str, Any]] = []
    domain = "vehicle_model_token"
    for group in _iter_record_groups(records, "vehicle"):
        if len(group) != 1:
            candidate_vas = [record.get("raw_va", "?") for record in group]
            for record in group:
                raw = _record_bytes(record)
                raw_hex = (
                    raw[VEHICLE_TOKEN_OFFSET:VEHICLE_TOKEN_OFFSET + VEHICLE_TOKEN_WINDOW].hex()
                    if len(raw) >= VEHICLE_TOKEN_OFFSET + VEHICLE_TOKEN_WINDOW
                    else None
                )
                references.append(_ambiguous_reference(
                    domain, record, "model_token", VEHICLE_TOKEN_OFFSET,
                    VEHICLE_TOKEN_WINDOW if raw_hex else None, raw_hex,
                    candidate_vas, len(group),
                ))
            continue

        record = group[0]
        raw = _record_bytes(record)
        record_va = _parse_hex(record.get("raw_va"), "vehicle raw_va")
        if len(raw) < VEHICLE_TOKEN_OFFSET + VEHICLE_TOKEN_WINDOW:
            references.append(_missing_reference(
                domain, record, "model_token", VEHICLE_TOKEN_OFFSET,
                VEHICLE_TOKEN_WINDOW,
            ))
            continue

        region = raw[VEHICLE_TOKEN_OFFSET:VEHICLE_TOKEN_OFFSET + VEHICLE_TOKEN_WINDOW]
        field, field_state = _record_field(record, "model_token", VEHICLE_TOKEN_OFFSET)
        if field_state == "ambiguous":
            references.append(_ambiguous_field_reference(
                domain, record, "model_token", VEHICLE_TOKEN_OFFSET,
                VEHICLE_TOKEN_WINDOW, region.hex(),
            ))
            continue

        target_va = record_va + VEHICLE_TOKEN_OFFSET
        window = _read_window(pe, target_va, VEHICLE_TOKEN_WINDOW)
        nul = region.find(b"\x00")

        if field is not None:
            field_width: Optional[int] = field["width"]
            field_raw_hex = field["raw_hex"]
            source_raw = "decoded_field"
            decoded_field_width = field["width"]
            field_boundary_basis = "decoded_field"
        else:
            # With no decoded field the proven 20-byte window is still a known
            # boundary. Keep its width instead of emitting None when no NUL is
            # present; only the token boundary inside the window is unresolved.
            field_width = VEHICLE_TOKEN_WINDOW if nul < 0 else None
            field_raw_hex = region.hex()
            source_raw = (
                "proven_region_not_decoded_field" if nul < 0
                else "missing_decoded_field"
            )
            decoded_field_width = None
            field_boundary_basis = source_raw

        extra_source = {
            "region_width_bytes": VEHICLE_TOKEN_WINDOW,
            "raw_source": source_raw,
            "field_boundary_basis": field_boundary_basis,
            "decoded_field_width_bytes": decoded_field_width,
            "boundary_status": (
                "nul_terminated" if nul >= 0 else "unresolved_no_nul"
            ),
        }

        if window["raw"] is None:
            references.append(_base_reference(
                domain, record, "model_token", VEHICLE_TOKEN_OFFSET,
                field_width, field_raw_hex, "unreadable_target_window",
                "the source-record token window could not be read from the PE",
                _window_result(pe, target_va, VEHICLE_TOKEN_WINDOW),
                extra_source=extra_source,
            ))
            continue

        window_raw = window["raw"]
        fields: List[Dict[str, Any]] = []
        span_notes: List[Tuple[int, int, str]] = []
        string_field, string_state, string_nul = _string_field(
            window_raw, 0, VEHICLE_TOKEN_WINDOW, "model_token",
            "NUL-terminated token inside the source record's 20-byte token "
            "region; the legacy normalized token and the 48-byte host writer "
            "window are different views; no extension or path is appended",
        )
        if string_field is not None:
            fields.append(string_field)
        else:
            span_notes.append((
                0, VEHICLE_TOKEN_WINDOW,
                "no NUL terminator in the 20-byte source token region; the "
                "token boundary is unresolved and the full region is preserved",
            ))

        if (nul >= 0 and field is not None
                and (field["width"] != nul + 1
                     or field["raw_hex"] != window_raw[:nul + 1].hex())):
            status = "ambiguous_source_field"
            status_detail = (
                "the decoded model_token field width/raw bytes do not agree "
                "with the NUL observed in the source token region"
            )
        elif field is None and nul >= 0:
            status = "missing_source_field"
            status_detail = (
                "a NUL exists in the proven token region but the artifact has "
                "no decoded model_token field"
            )
        elif string_state == "unterminated":
            status = "unterminated_window"
            status_detail = (
                "no NUL in the 20-byte source token region; token boundary "
                "unresolved and all 20 bytes preserved"
            )
        elif string_state == "empty":
            status = "empty_string"
            status_detail = (
                "NUL at the first byte of the token region; the empty string is "
                "a legal captured value, not a missing field"
            )
        elif string_state == "non_ascii":
            status = "non_ascii_raw_preserved"
            status_detail = (
                "NUL terminator found but the token bytes are not ASCII; raw "
                "bytes are preserved and no text is asserted"
            )
        else:
            status = "resolved"
            status_detail = "NUL-terminated token captured inside the 20-byte region"

        target = _window_result(pe, target_va, VEHICLE_TOKEN_WINDOW)
        target.update({
            "view": "vehicle_record_token_region",
            "view_base_va": None,
            "stride_bytes": None,
            "index_value_u32": None,
            "nul_offset_bytes": string_nul,
            "decoded_text": (
                string_field["value"] if string_field is not None else None
            ),
            "text_status": string_state,
        })
        target.update(_accounted_window(window_raw, fields, span_notes))
        references.append(_base_reference(
            domain, record, "model_token", VEHICLE_TOKEN_OFFSET,
            field_width, field_raw_hex, status, status_detail, target,
            extra_source=extra_source,
        ))
    return references


def _primary_name_references(records: List[Dict[str, Any]], pe: MiniPE
                             ) -> List[Dict[str, Any]]:
    references: List[Dict[str, Any]] = []
    domain = "primary_name_view"
    for group in _iter_record_groups(records, "primary"):
        if len(group) != 1:
            candidate_vas = [record.get("raw_va", "?") for record in group]
            for record in group:
                for name, offset, _branch in PRIMARY_NAME_BRANCHES:
                    references.append(_ambiguous_reference(
                        domain, record, name, offset, 4,
                        _record_slice(record, offset, 4),
                        candidate_vas, len(group),
                    ))
            continue

        record = group[0]
        for name, offset, branch in PRIMARY_NAME_BRANCHES:
            field, field_state = _u32_index_field(record, name, offset)
            if field_state is not None:
                if field_state == "ambiguous":
                    references.append(_ambiguous_field_reference(
                        domain, record, name, offset, 4,
                        _record_slice(record, offset, 4),
                    ))
                else:
                    references.append(_missing_reference(
                        domain, record, name, offset, 4,
                    ))
                continue

            value = _u32(field.get("value"), f"{name} value")
            target_va = PRIMARY_NAME_BASE + value * PRIMARY_NAME_STRIDE
            window = _read_window(pe, target_va, PRIMARY_NAME_WINDOW)
            extra_source = {"consumer_branch": branch}

            if window["raw"] is None:
                references.append(_base_reference(
                    domain, record, name, offset, 4, field["raw_hex"],
                    "unreadable_target_window",
                    "the indexed 0x30 primary Name consumer window could not be "
                    "read from the PE",
                    _window_result(pe, target_va, PRIMARY_NAME_WINDOW),
                    index_value=value,
                    extra_source=extra_source,
                ))
                continue

            window_raw = window["raw"]
            fields: List[Dict[str, Any]] = []
            span_notes: List[Tuple[int, int, str]] = []
            string_field, string_state, string_nul = _string_field(
                window_raw, 0, PRIMARY_NAME_WINDOW, "name",
                "first NUL inside the 0x30 primary Name consumer window; this "
                "is the title-local 0x30-stride model/Name consumer table, not "
                "the global Name dictionary, so an equal numeric index is not "
                "shared identity; the index is not a token or path",
            )
            if string_field is not None:
                fields.append(string_field)
            else:
                span_notes.append((
                    0, PRIMARY_NAME_WINDOW,
                    "no NUL terminator in the 0x30 primary Name consumer "
                    "window; the string boundary is unresolved and the full "
                    "window is preserved",
                ))

            meta20 = int.from_bytes(window_raw[0x20:0x24], "little")
            meta24 = int.from_bytes(window_raw[0x24:0x28], "little")
            fields.append(_field_entry(
                window_raw, 0x20, 4, "u32", "metadata_0x20", meta20, "VERIFIED",
                "DWORD read at +0x20 by the captured conditional metadata "
                "caller; the value domain is unmapped and it is not a name, "
                "token, or path",
            ))
            fields.append(_field_entry(
                window_raw, 0x24, 4, "u32", "metadata_0x24", meta24, "VERIFIED",
                "DWORD read at +0x24 by the captured conditional gate caller; "
                "the value domain is unmapped and it is not a name, token, or "
                "path",
            ))

            if string_state == "unterminated":
                status = "unterminated_window"
                status_detail = (
                    "no NUL in the 0x30 primary Name consumer window; the "
                    "string boundary is unresolved"
                )
            elif string_state == "empty":
                status = "empty_string"
                status_detail = (
                    "NUL at the first byte of the primary Name window; the "
                    "empty string is a legal captured value"
                )
            elif string_state == "non_ascii":
                status = "non_ascii_raw_preserved"
                status_detail = (
                    "NUL terminator found but the primary Name bytes are not "
                    "ASCII; raw bytes are preserved and no text is asserted"
                )
            else:
                status = "resolved"
                status_detail = (
                    "first NUL string captured inside the 0x30 primary Name "
                    "consumer window"
                )

            target = _window_result(pe, target_va, PRIMARY_NAME_WINDOW)
            target.update({
                "view": "primary_name_consumer_view",
                "view_base_va": f"0x{PRIMARY_NAME_BASE:08X}",
                "stride_bytes": PRIMARY_NAME_STRIDE,
                "index_value_u32": value,
                "consumer_branch": branch,
                "branch_note": (
                    "guard zero selects +0x178; guard nonzero selects +0x17C; "
                    "both are separate return paths and no winner is selected"
                ),
                "nul_offset_bytes": string_nul,
                "decoded_text": (
                    string_field["value"] if string_field is not None else None
                ),
                "text_status": string_state,
                "name_window_raw_hex": window_raw.hex(),
            })
            target.update(_accounted_window(window_raw, fields, span_notes))
            references.append(_base_reference(
                domain, record, name, offset, 4, field["raw_hex"], status,
                status_detail, target, index_value=value,
                extra_source=extra_source,
            ))
    return references


def _primary_resource_references(records: List[Dict[str, Any]], pe: MiniPE
                                 ) -> List[Dict[str, Any]]:
    references: List[Dict[str, Any]] = []
    domain = "primary_resource_view"
    for group in _iter_record_groups(records, "primary"):
        if len(group) != 1:
            candidate_vas = [record.get("raw_va", "?") for record in group]
            for record in group:
                for name, offset, _path in PRIMARY_RESOURCE_FIELDS:
                    references.append(_ambiguous_reference(
                        domain, record, name, offset, 4,
                        _record_slice(record, offset, 4),
                        candidate_vas, len(group),
                    ))
            continue

        record = group[0]
        for name, offset, consumer_path in PRIMARY_RESOURCE_FIELDS:
            field, field_state = _u32_index_field(record, name, offset)
            if field_state is not None:
                if field_state == "ambiguous":
                    references.append(_ambiguous_field_reference(
                        domain, record, name, offset, 4,
                        _record_slice(record, offset, 4),
                    ))
                else:
                    references.append(_missing_reference(
                        domain, record, name, offset, 4,
                    ))
                continue

            value = _u32(field.get("value"), f"{name} value")
            target_va = PRIMARY_RESOURCE_BASE + value * PRIMARY_RESOURCE_STRIDE
            window = _read_window(pe, target_va, PRIMARY_RESOURCE_STRIDE)
            extra_source = {"consumer_path": consumer_path}

            if window["raw"] is None:
                references.append(_base_reference(
                    domain, record, name, offset, 4, field["raw_hex"],
                    "unreadable_target_window",
                    "the indexed 0x54 resource-name consumer window could not "
                    "be read from the PE",
                    _window_result(pe, target_va, PRIMARY_RESOURCE_STRIDE),
                    index_value=value,
                    extra_source=extra_source,
                ))
                continue

            window_raw = window["raw"]
            fields: List[Dict[str, Any]] = []
            span_notes: List[Tuple[int, int, str]] = []
            string_field, string_state, string_nul = _string_field(
                window_raw, 0, PRIMARY_RESOURCE_NAME_WINDOW, "name",
                "first NUL inside the 0x3C resource-name window; 0x00D47AE4 is "
                "a native name-consumer base, not a verified physical row "
                "origin, and the index is not a path or token",
            )
            if string_field is not None:
                fields.append(string_field)
            else:
                span_notes.append((
                    0, PRIMARY_RESOURCE_NAME_WINDOW,
                    "no NUL terminator in the 0x3C resource-name window; the "
                    "name boundary is unresolved and the full name window is "
                    "preserved",
                ))

            param_3c = int.from_bytes(window_raw[0x3C:0x40], "little")
            param_40 = int.from_bytes(window_raw[0x40:0x44], "little")
            fields.append(_field_entry(
                window_raw, 0x3C, 4, "u32", "consumed_parameter_0x3C",
                param_3c, "VERIFIED",
                "DWORD consumed by the captured resource emitter/footprint path; "
                "the value domain is unmapped and it is not a name, token, or path",
            ))
            fields.append(_field_entry(
                window_raw, 0x40, 4, "u32", "consumed_parameter_0x40",
                param_40, "VERIFIED",
                "DWORD consumed by the captured resource emitter/footprint path; "
                "the value domain is unmapped and it is not a name, token, or path",
            ))
            span_notes.append((
                0x44, PRIMARY_RESOURCE_STRIDE,
                "opaque resource-window suffix; semantics UNKNOWN and not a name",
            ))

            if string_state == "unterminated":
                status = "unterminated_window"
                status_detail = (
                    "no NUL in the 0x3C resource-name window; the name boundary "
                    "is unresolved"
                )
            elif string_state == "empty":
                status = "empty_string"
                status_detail = (
                    "NUL at the first byte of the resource-name window; the "
                    "empty string is a legal captured value"
                )
            elif string_state == "non_ascii":
                status = "non_ascii_raw_preserved"
                status_detail = (
                    "NUL terminator found but the resource-name bytes are not "
                    "ASCII; raw bytes are preserved and no text is asserted"
                )
            else:
                status = "resolved"
                status_detail = (
                    "first NUL string captured inside the 0x3C resource-name "
                    "window"
                )

            target = _window_result(pe, target_va, PRIMARY_RESOURCE_STRIDE)
            target.update({
                "view": "primary_resource_name_consumer_view",
                "view_base_va": f"0x{PRIMARY_RESOURCE_BASE:08X}",
                "stride_bytes": PRIMARY_RESOURCE_STRIDE,
                "index_value_u32": value,
                "consumer_path": consumer_path,
                "observed_index_envelope": PRIMARY_RESOURCE_OBSERVED_INDEX_COUNT,
                "observed_index_envelope_is_capacity": False,
                "nul_offset_bytes": string_nul,
                "decoded_text": (
                    string_field["value"] if string_field is not None else None
                ),
                "text_status": string_state,
                "name_window_raw_hex": window_raw[:PRIMARY_RESOURCE_NAME_WINDOW].hex(),
            })
            target.update(_accounted_window(window_raw, fields, span_notes))
            notes = None
            if value >= PRIMARY_RESOURCE_OBSERVED_INDEX_COUNT:
                notes = [
                    "index is outside the previously observed 1258-index "
                    "envelope; that envelope is not a capacity and this is not "
                    "evidence of absence",
                ]
            references.append(_base_reference(
                domain, record, name, offset, 4, field["raw_hex"], status,
                status_detail, target, index_value=value,
                extra_source=extra_source, notes=notes,
            ))
    return references


def _ammo_model_references(records: List[Dict[str, Any]], pe: MiniPE
                            ) -> List[Dict[str, Any]]:
    references: List[Dict[str, Any]] = []
    domain = "ammo_model_view"
    for group in _iter_record_groups(records, "ammo"):
        if len(group) != 1:
            candidate_vas = [record.get("raw_va", "?") for record in group]
            for record in group:
                references.append(_ambiguous_reference(
                    domain, record, "model_selector", 0x54, 4,
                    _record_slice(record, 0x54, 4),
                    candidate_vas, len(group),
                ))
            continue

        record = group[0]
        field, field_state = _u32_index_field(record, "model_selector", 0x54)
        if field_state is not None:
            if field_state == "ambiguous":
                references.append(_ambiguous_field_reference(
                    domain, record, "model_selector", 0x54, 4,
                    _record_slice(record, 0x54, 4),
                ))
            else:
                references.append(_missing_reference(
                    domain, record, "model_selector", 0x54, 4,
                ))
            continue

        value = _u32(field.get("value"), "model_selector value")
        if value == 0:
            references.append(_base_reference(
                domain, record, "model_selector", 0x54, 4, field["raw_hex"],
                "zero_no_model",
                "Ammo +0x54 is zero; the native model constructor returns no "
                "model before table lookup; this zero sentinel is local to the "
                "Ammo domain",
                None,
                index_value=0,
                notes=[
                    "no view at index 0 is read and no other domain inherits "
                    "this no-model sentinel",
                ],
            ))
            continue

        target_va = AMMO_MODEL_VIEW_BASE + value * AMMO_MODEL_VIEW_STRIDE
        window = _read_window(pe, target_va, AMMO_MODEL_VIEW_WINDOW)
        if window["raw"] is None:
            references.append(_base_reference(
                domain, record, "model_selector", 0x54, 4, field["raw_hex"],
                "unreadable_target_window",
                "the indexed 0x28 Ammo model view could not be read from the PE",
                _window_result(pe, target_va, AMMO_MODEL_VIEW_WINDOW),
                index_value=value,
            ))
            continue

        window_raw = window["raw"]
        kind = int.from_bytes(window_raw[0:4], "little")
        fields: List[Dict[str, Any]] = [
            _field_entry(
                window_raw, 0, 4, "u32", "kind", kind, "VERIFIED",
                "kind DWORD at indexed view +0 read by the native model reader; "
                "its value domain is unmapped and it is not a token or path",
            )
        ]
        span_notes: List[Tuple[int, int, str]] = []
        token_field, token_state, token_nul = _string_field(
            window_raw, 4, AMMO_MODEL_VIEW_WINDOW, "model_token",
            "ASCII NUL-terminated model token at indexed view +4; no extension, "
            "path, or material alias is appended and no file existence is claimed",
        )
        if token_field is not None:
            fields.append(token_field)
        else:
            span_notes.append((
                4, AMMO_MODEL_VIEW_WINDOW,
                "no NUL terminator after the kind DWORD; the token boundary is "
                "unresolved and the full remaining view is preserved",
            ))

        if token_state == "unterminated":
            status = "unterminated_window"
            status_detail = (
                "no NUL after +4 in the 0x28 Ammo model view; the token boundary "
                "is unresolved"
            )
        elif token_state == "empty":
            status = "empty_string"
            status_detail = (
                "the selector is nonzero but the token at +4 is empty; this is "
                "not the zero no-model state"
            )
        elif token_state == "non_ascii":
            status = "non_ascii_raw_preserved"
            status_detail = (
                "NUL terminator found but the Ammo model token is not ASCII; "
                "raw bytes are preserved and no text is asserted"
            )
        else:
            status = "resolved"
            status_detail = (
                "kind DWORD and NUL-terminated ASCII token captured inside the "
                "0x28 indexed view"
            )

        target = _window_result(pe, target_va, AMMO_MODEL_VIEW_WINDOW)
        target.update({
            "view": "ammo_model_consumer_view",
            "view_base_va": f"0x{AMMO_MODEL_VIEW_BASE:08X}",
            "stride_bytes": AMMO_MODEL_VIEW_STRIDE,
            "index_value_u32": value,
            "kind_u32": kind,
            "nul_offset_bytes": token_nul,
            "decoded_text": (
                token_field["value"] if token_field is not None else None
            ),
            "text_status": token_state,
            "token_window_raw_hex": window_raw[4:].hex(),
        })
        target.update(_accounted_window(window_raw, fields, span_notes))
        references.append(_base_reference(
            domain, record, "model_selector", 0x54, 4, field["raw_hex"],
            status, status_detail, target, index_value=value,
        ))
    return references


# ---------------------------------------------------------------------------
# Smallarm model/Name consumer view
# ---------------------------------------------------------------------------

def _smallarm_name_references(records: List[Dict[str, Any]], pe: MiniPE
                              ) -> List[Dict[str, Any]]:
    """Resolves each smallarm record's +0x178 model-name tag to its Name window.

    The getter 0x005C14C0 (smallarm vtable 0x00B9C484 +0x18) multiplies the
    tag by 0x30 into 0x00AEC644 and copies the NUL-terminated modelName. Tag 0
    is the legal native empty-name state and is reported as ``empty_string``
    (the window at index 0 is still read); an index whose window is not
    file-backed keeps ``unreadable_target_window``.
    """
    references: List[Dict[str, Any]] = []
    domain = "smallarm_model_name"
    for group in _iter_record_groups(records, SMALLARM_ENTITY_TYPE):
        if len(group) != 1:
            candidate_vas = [record.get("raw_va", "?") for record in group]
            for record in group:
                references.append(_ambiguous_reference(
                    domain, record, "model_name_tag",
                    SMALLARM_NAME_TAG_OFFSET, 4,
                    _record_slice(record, SMALLARM_NAME_TAG_OFFSET, 4),
                    candidate_vas, len(group),
                ))
            continue

        record = group[0]
        field, field_state = _u32_index_field(
            record, "model_name_tag", SMALLARM_NAME_TAG_OFFSET)
        if field_state is not None:
            if field_state == "ambiguous":
                references.append(_ambiguous_field_reference(
                    domain, record, "model_name_tag",
                    SMALLARM_NAME_TAG_OFFSET, 4,
                    _record_slice(record, SMALLARM_NAME_TAG_OFFSET, 4),
                ))
            else:
                references.append(_missing_reference(
                    domain, record, "model_name_tag",
                    SMALLARM_NAME_TAG_OFFSET, 4,
                ))
            continue

        value = _u32(field.get("value"), "model_name_tag value")
        target_va = SMALLARM_NAME_BASE + value * SMALLARM_NAME_STRIDE
        window = _read_window(pe, target_va, SMALLARM_NAME_WINDOW)

        if window["raw"] is None:
            references.append(_base_reference(
                domain, record, "model_name_tag", SMALLARM_NAME_TAG_OFFSET, 4,
                field["raw_hex"], "unreadable_target_window",
                "the indexed 0x30 smallarm model/Name consumer window could "
                "not be read from the PE",
                _window_result(pe, target_va, SMALLARM_NAME_WINDOW),
                index_value=value,
            ))
            continue

        window_raw = window["raw"]
        fields: List[Dict[str, Any]] = []
        span_notes: List[Tuple[int, int, str]] = []
        string_field, string_state, string_nul = _string_field(
            window_raw, 0, SMALLARM_NAME_WINDOW, "model_name",
            "first NUL inside the 0x30 smallarm model/Name consumer window; "
            "this is the same title-local 0x30-stride table the primary name "
            "getter indexes, not the global Name dictionary, so an equal "
            "numeric index is not shared identity; the index is not a token "
            "or path",
        )
        if string_field is not None:
            fields.append(string_field)
        else:
            span_notes.append((
                0, SMALLARM_NAME_WINDOW,
                "no NUL terminator in the 0x30 smallarm model/Name consumer "
                "window; the string boundary is unresolved and the full "
                "window is preserved",
            ))

        if string_state == "unterminated":
            status = "unterminated_window"
            status_detail = (
                "no NUL in the 0x30 smallarm model/Name consumer window; the "
                "string boundary is unresolved"
            )
        elif string_state == "empty":
            status = "empty_string"
            status_detail = (
                "tag 0 (or an empty window string): the legal native empty "
                "model-name state for this family, not missing data"
            )
        elif string_state == "non_ascii":
            status = "non_ascii_raw_preserved"
            status_detail = (
                "NUL terminator found but the smallarm model name bytes are "
                "not ASCII; raw bytes are preserved and no text is asserted"
            )
        else:
            status = "resolved"
            status_detail = (
                "first NUL string captured inside the 0x30 smallarm model/"
                "Name consumer window"
            )

        target = _window_result(pe, target_va, SMALLARM_NAME_WINDOW)
        target.update({
            "view": "smallarm_model_name_consumer_view",
            "view_base_va": f"0x{SMALLARM_NAME_BASE:08X}",
            "stride_bytes": SMALLARM_NAME_STRIDE,
            "index_value_u32": value,
            "getter": "0x005C14C0 (smallarm vtable 0x00B9C484 +0x18)",
            "nul_offset_bytes": string_nul,
            "decoded_text": (
                string_field["value"] if string_field is not None else None
            ),
            "text_status": string_state,
            "name_window_raw_hex": window_raw.hex(),
        })
        target.update(_accounted_window(window_raw, fields, span_notes))
        references.append(_base_reference(
            domain, record, "model_name_tag", SMALLARM_NAME_TAG_OFFSET, 4,
            field["raw_hex"], status, status_detail, target,
            index_value=value,
        ))
    return references


# ---------------------------------------------------------------------------
# Personnel appearance / body-name fixed windows
# ---------------------------------------------------------------------------

def _fixed_window_status(state: str) -> str:
    mapping = {
        "ascii_terminated": "resolved",
        "empty": "empty_string",
        "non_ascii": "non_ascii_raw_preserved",
        "unterminated": "unterminated_window",
    }
    if state not in mapping:
        _fail(f"unsupported fixed-window state {state!r}")
    return mapping[state]


def _fixed_window_detail(state: str, label: str) -> str:
    if state == "ascii_terminated":
        return f"NUL-terminated ASCII {label} captured in its fixed window"
    if state == "empty":
        return (
            f"NUL at the first byte of the {label} window; the empty string is "
            f"a legal captured value"
        )
    if state == "non_ascii":
        return (
            f"NUL terminator found but {label} contains non-ASCII bytes; the raw "
            f"fixed window is preserved and no text is asserted"
        )
    if state == "unterminated":
        return (
            f"no NUL in the fixed {label} window; the string boundary is "
            f"unresolved and the full raw window is preserved"
        )
    _fail(f"unsupported fixed-window state {state!r}")


def _validated_fixed_string_field(record: Dict[str, Any], name: str,
                                  offset: int, width: int, evidence: str,
                                  encoding: str
                                  ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Validates one canonical fixed string field before it is referenced."""
    field, state = _record_field(record, name, offset)
    if state is not None:
        return None, state
    if field.get("width") != width:
        _fail(
            f"fixed string {name}@0x{offset:X} width is not 0x{width:X}"
        )
    if field.get("encoding") != encoding:
        _fail(
            f"fixed string {name}@0x{offset:X} encoding is "
            f"{field.get('encoding')!r}, expected {encoding!r}"
        )
    if field.get("evidence") != evidence:
        _fail(
            f"fixed string {name}@0x{offset:X} evidence is "
            f"{field.get('evidence')!r}, expected {evidence!r}"
        )
    window_state = field.get("window_state")
    if window_state not in APPEARANCE_STRING_STATES:
        _fail(
            f"fixed string {name}@0x{offset:X} has unsupported window_state "
            f"{window_state!r}"
        )
    span = field.get("decoded_span_bytes")
    if type(span) is not int or not 0 <= span <= width:
        _fail(
            f"fixed string {name}@0x{offset:X} decoded_span_bytes is invalid"
        )
    value = field.get("value")
    if window_state == "ascii_terminated":
        if not isinstance(value, str) or not value or span >= width:
            _fail(
                f"fixed string {name}@0x{offset:X} is not a terminated ASCII "
                f"string as declared"
            )
    elif window_state == "empty":
        if value != "" or span != 0:
            _fail(f"fixed string {name}@0x{offset:X} empty state is inconsistent")
    elif window_state == "non_ascii":
        if value is not None:
            _fail(f"fixed string {name}@0x{offset:X} non-ASCII value is not None")
    elif window_state == "unterminated":
        if value is not None or span != width:
            _fail(
                f"fixed string {name}@0x{offset:X} unterminated state is "
                f"inconsistent"
            )
    return field, None


def _fixed_target_field(window_raw: bytes, field: Dict[str, Any],
                        semantics: str, target_offset: int = 0
                        ) -> Dict[str, Any]:
    entry = _field_entry(
        window_raw, target_offset, field["width"], field["encoding"],
        field["name"], field.get("value"), field["evidence"], semantics,
    )
    entry["window_state"] = field["window_state"]
    entry["decoded_span_bytes"] = field["decoded_span_bytes"]
    return entry


def _appearance_references(records: List[Dict[str, Any]], pe: MiniPE
                           ) -> List[Dict[str, Any]]:
    references: List[Dict[str, Any]] = []
    domain = "appearance_prefix"
    for group in _iter_record_groups(records, APPEARANCE_ENTITY_TYPE):
        if len(group) != 1:
            candidate_vas = [record.get("raw_va", "?") for record in group]
            for record in group:
                for name, offset, width, _evidence in APPEARANCE_STRING_FIELDS:
                    references.append(_ambiguous_reference(
                        domain, record, name, offset, width,
                        _record_slice(record, offset, width),
                        candidate_vas, len(group),
                    ))
            continue

        record = group[0]
        record_va = _parse_hex(record.get("raw_va"), "appearance raw_va")
        for name, offset, width, evidence in APPEARANCE_STRING_FIELDS:
            field, field_state = _validated_fixed_string_field(
                record, name, offset, width, evidence, "ascii_fixed_0x40",
            )
            if field_state is not None:
                if field_state == "ambiguous":
                    references.append(_ambiguous_field_reference(
                        domain, record, name, offset, width,
                        _record_slice(record, offset, width),
                    ))
                else:
                    references.append(_missing_reference(
                        domain, record, name, offset, width,
                    ))
                continue

            target_va = record_va + offset
            window = _read_window(pe, target_va, width)
            extra_source = {
                "evidence": field["evidence"],
                "window_state": field["window_state"],
                "decoded_span_bytes": field["decoded_span_bytes"],
                "field_kind": "fixed_string_window",
                "raw_window_bytes": width,
            }
            if window["raw"] is None:
                references.append(_base_reference(
                    domain, record, name, offset, width, field["raw_hex"],
                    "unreadable_target_window",
                    "the fixed appearance string window could not be read from "
                    "the PE",
                    _window_result(pe, target_va, width),
                    extra_source=extra_source,
                ))
                continue

            window_raw = window["raw"]
            if window_raw != bytes.fromhex(field["raw_hex"]):
                _fail(
                    f"appearance field {name}@0x{offset:X} PE window does not "
                    f"match the validated record slice"
                )
            semantics = (
                f"fixed 0x40-byte personnel_appearance string window; evidence "
                f"{field['evidence']}; window_state {field['window_state']}; the "
                f"value is None unless the extractor recorded a clean ASCII "
                f"token; the full raw window is preserved and no extension or "
                f"path is appended"
            )
            target_field = _fixed_target_field(window_raw, field, semantics)
            accounting = _accounted_window(window_raw, [target_field], [])
            status = _fixed_window_status(field["window_state"])
            target = _window_result(pe, target_va, width)
            target.update({
                "view": "personnel_appearance_fixed_string_window",
                "view_base_va": f"0x{record_va:08X}",
                "field_offset_bytes": offset,
                "window_bytes": width,
                "window_state": field["window_state"],
                "decoded_span_bytes": field["decoded_span_bytes"],
                "raw_window_bytes": width,
                "nul_trimmed": False,
                "decoded_text": field.get("value"),
                "text_status": field["window_state"],
            })
            target.update(accounting)
            references.append(_base_reference(
                domain, record, name, offset, width, field["raw_hex"], status,
                _fixed_window_detail(field["window_state"], name), target,
                extra_source=extra_source,
            ))
    return references


def _option_item_name_expectation(raw: bytes) -> Dict[str, Any]:
    """Derives the canonical inline-name state of one 0x3C option-item window.

    The extractor decodes the name only from a NUL that falls inside the
    +0x00..+0x27 region; a window whose first NUL is at or beyond +0x28 carries
    no name field, because the native byte scan would run into the gate bytes.
    """
    terminator = raw.find(
        b"\x00",
        APPEARANCE_OPTION_ITEM_NAME_OFFSET,
        APPEARANCE_OPTION_ITEM_NAME_REGION_BYTES,
    )
    if terminator < 0:
        return {
            "terminator": None,
            "state": "unterminated_inside_name_region",
            "width": None,
            "value": None,
            "decoded_span_bytes": None,
        }
    payload = raw[APPEARANCE_OPTION_ITEM_NAME_OFFSET:terminator]
    if not payload:
        state, value = "empty", ""
    elif any(byte > 0x7F for byte in payload):
        state, value = "non_ascii", None
    else:
        state, value = "ascii_terminated", payload.decode("ascii")
    return {
        "terminator": terminator,
        "state": state,
        "width": terminator + 1,
        "value": value,
        "decoded_span_bytes": len(payload),
    }


def _validated_option_item_name_field(
        record: Dict[str, Any]
        ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Validates the canonical ``item_name`` field against its own raw window.

    The field must carry exactly the encoding, width, value, window state and
    decoded span implied by the first NUL inside the +0x00..+0x27 region, so a
    forged name cannot be referenced while the record bytes stay consistent.
    """
    raw = _record_bytes(record)
    if len(raw) != APPEARANCE_OPTION_ITEM_ROW_BYTES:
        _fail(
            f"{APPEARANCE_OPTION_ITEM_ENTITY_TYPE} record "
            f"{record.get('source_index')} raw_size {len(raw)} is not the "
            f"0x{APPEARANCE_OPTION_ITEM_ROW_BYTES:X} consumer window"
        )
    field, state = _record_field(
        record, "item_name", APPEARANCE_OPTION_ITEM_NAME_OFFSET,
    )
    if state is not None:
        return None, state
    expectation = _option_item_name_expectation(raw)
    if expectation["terminator"] is None:
        _fail(
            f"{APPEARANCE_OPTION_ITEM_ENTITY_TYPE} record "
            f"{record['source_index']} carries an item_name field although no "
            f"NUL falls inside +0x00..+0x{APPEARANCE_OPTION_ITEM_NAME_REGION_BYTES - 1:02X}"
        )
    declared = {
        "encoding": APPEARANCE_OPTION_ITEM_NAME_ENCODING,
        "evidence": "VERIFIED",
        "width": expectation["width"],
        "value": expectation["value"],
        "window_state": expectation["state"],
        "decoded_span_bytes": expectation["decoded_span_bytes"],
    }
    for key, expected in declared.items():
        if field.get(key) != expected:
            _fail(
                f"item_name@{field.get('offset')} {key} is "
                f"{field.get(key)!r}, expected {expected!r} for the window bytes"
            )
    if field["window_state"] not in APPEARANCE_OPTION_ITEM_NAME_STATES:
        _fail(
            f"item_name window_state {field['window_state']!r} is not one of "
            f"{APPEARANCE_OPTION_ITEM_NAME_STATES!r}"
        )
    geometry = record.get("item_geometry")
    if isinstance(geometry, dict) and isinstance(geometry.get("name"), dict):
        name_geometry = geometry["name"]
        if name_geometry.get("terminator_offset") != expectation["terminator"]:
            _fail(
                f"item_name geometry terminator "
                f"{name_geometry.get('terminator_offset')!r} does not match the "
                f"record window terminator {expectation['terminator']!r}"
            )
        if name_geometry.get("region_bytes") != (
                APPEARANCE_OPTION_ITEM_NAME_REGION_BYTES):
            _fail("item_geometry.name.region_bytes does not match the name region")
    return field, None


def _consumed_provenance(
        container: Optional[Dict[str, Any]], key: str, path: str,
        required_keys: Tuple[str, ...]) -> Dict[str, Any]:
    """Returns one producer-authored provenance object unchanged."""
    provenance = container.get(key) if isinstance(container, dict) else None
    if not isinstance(provenance, dict) or not provenance:
        _fail(
            f"option_name_resolvers {path}.{key} must be a non-empty object "
            f"published by source_appearance_records.py"
        )
    missing = [name for name in required_keys if name not in provenance]
    if missing:
        _fail(
            f"option_name_resolvers {path}.{key} is missing {missing!r}; the "
            f"writer/source provenance contract is not downgraded silently"
        )
    if provenance.get("status") != OPTION_NAME_PROVENANCE_STATUS:
        _fail(
            f"option_name_resolvers {path}.{key} status is "
            f"{provenance.get('status')!r}, expected "
            f"{OPTION_NAME_PROVENANCE_STATUS!r}"
        )
    return provenance


def _option_name_resolver_mechanism(
        metadata: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Consumes the resolver mechanism published by the source module.

    Both resolver bodies are decoded over their full Listing windows in the
    wave55 capture (132 and 188 instructions, neither truncated), so the return
    kind, the runtime container, the key construction/rewrite and the actual
    caller flags are mechanism facts. Those published coordinates are re-checked
    against the constants used here. The container writers are published as
    well: ``runtime_container.writer_provenance`` carries the FUN_00695430 ->
    FUN_00698FC0 and FUN_006948E0 -> FUN_00698D20 insert chains, and
    ``binary_search_consumer.source_provenance`` carries the owner/record
    loader chain of the 0x15C array. Those are sources, not identities: what
    the two maps hold at runtime for a given token, the array's runtime count
    and element domain, and whether a hit selects a model asset stay UNKNOWN
    and keep the resolver-identity dependency open. Nothing here is merged
    into a single resolver.
    """
    result: Dict[str, Any] = {
        "metadata_path": OPTION_NAME_RESOLVER_METADATA_PATH,
        "status": "METADATA_ABSENT",
        "merge_status": "SEPARATE_FUNCTIONS_SEPARATE_CONTAINERS",
        "mechanism_proven": [],
        "runtime_identity_unknown": [],
        "checks": {
            "resolver_entries_checked": 0,
            "container_offsets_checked": 0,
            "key_literals_checked": 0,
            "call_sites_checked": 0,
        },
        "reason": (
            "no option_name_resolvers metadata in the input artifact; the two "
            "resolvers are neither described nor merged, and no mechanism is "
            "asserted from this side"
        ),
    }
    if metadata is None:
        return result
    published = metadata.get("option_name_resolvers")
    if not isinstance(published, dict):
        result["status"] = "RESOLVER_METADATA_ABSENT"
        result["reason"] = (
            "appearance_source is present but publishes no option_name_resolvers "
            "object; the resolver mechanism stays undetermined here"
        )
        return result

    if published.get("merge_status") != "SEPARATE_FUNCTIONS_SEPARATE_CONTAINERS":
        _fail(
            "option_name_resolvers must keep the two resolvers separate, got "
            f"{published.get('merge_status')!r}"
        )
    inline = published.get("inline_renderer_resolver")
    label = published.get("label_path_resolver")
    if not isinstance(inline, dict) or not isinstance(label, dict):
        _fail(
            "option_name_resolvers must publish inline_renderer_resolver and "
            "label_path_resolver objects"
        )

    this_expression = (
        f"[0x{OPTION_NAME_RESOLVER_THIS_GLOBAL:08X}] + "
        f"0x{OPTION_NAME_RESOLVER_THIS_OFFSET:X}"
    )
    inline_container = inline.get("runtime_container") or {}
    inline_key = inline.get("key_construction") or {}
    inline_miss = inline.get("miss_path") or {}
    inline_caller = inline.get("caller") or {}
    label_container = label.get("runtime_container") or {}
    label_caller = label.get("caller") or {}
    rewrite = label.get("key_rewrite") or []
    checks = result["checks"]

    inline_writer = _consumed_provenance(
        inline_container, "writer_provenance",
        "inline_renderer_resolver.runtime_container",
        OPTION_NAME_INLINE_WRITER_KEYS)
    label_writer = _consumed_provenance(
        label_container, "writer_provenance",
        "label_path_resolver.runtime_container",
        OPTION_NAME_LABEL_WRITER_KEYS)
    binary_search = label.get("binary_search_consumer")
    if not isinstance(binary_search, dict):
        _fail(
            "option_name_resolvers label resolver must publish its "
            "binary_search_consumer object"
        )
    # The consumer reaches the 0x15C array through this dict, so its source
    # provenance is validated here and travels intact inside it.
    _consumed_provenance(
        binary_search, "source_provenance",
        "label_path_resolver.binary_search_consumer",
        OPTION_NAME_SOURCE_PROVENANCE_KEYS)

    expectations = [
        (inline.get("function_entry"), f"0x{OPTION_NAME_INLINE_RESOLVER_ENTRY:08X}",
         "inline resolver entry"),
        (inline_miss.get("function_entry"), f"0x{OPTION_NAME_TEXT_FALLBACK_ENTRY:08X}",
         "inline text-fallback entry"),
        (label.get("function_entry"), f"0x{OPTION_NAME_LABEL_RESOLVER_ENTRY:08X}",
         "label resolver entry"),
    ]
    for published_value, expected, what in expectations:
        if published_value != expected:
            _fail(
                f"option_name_resolvers {what} is {published_value!r}, "
                f"expected {expected!r}"
            )
        checks["resolver_entries_checked"] += 1

    container_expectations = [
        (inline_container.get("map_object_expression"),
         f"this + 0x{OPTION_NAME_INLINE_MAP_OFFSET:X}", "inline map offset"),
        (label_container.get("map_object_expression"),
         f"this + 0x{OPTION_NAME_LABEL_MAP_OFFSET:X}", "label map offset"),
        (label_container.get("returned_value_offset"),
         f"0x{OPTION_NAME_LABEL_VALUE_OFFSET:02X}", "label returned value offset"),
        (inline_caller.get("this_expression"), this_expression,
         "inline this expression"),
        (label_caller.get("this_expression"), this_expression,
         "label this expression"),
    ]
    for published_value, expected, what in container_expectations:
        if published_value != expected:
            _fail(
                f"option_name_resolvers {what} is {published_value!r}, "
                f"expected {expected!r}"
            )
        checks["container_offsets_checked"] += 1

    if inline_key.get("literal_raw_hex") != OPTION_NAME_MDR_LITERAL_HEX:
        _fail(
            "option_name_resolvers inline key literal is "
            f"{inline_key.get('literal_raw_hex')!r}, expected "
            f"{OPTION_NAME_MDR_LITERAL_HEX!r}"
        )
    if inline_miss.get("literal_raw_hex") != OPTION_NAME_TXT_LITERAL_HEX:
        _fail(
            "option_name_resolvers inline fallback literal is "
            f"{inline_miss.get('literal_raw_hex')!r}, expected "
            f"{OPTION_NAME_TXT_LITERAL_HEX!r}"
        )
    checks["key_literals_checked"] += 2
    if not isinstance(rewrite, list) or len(rewrite) != 2 or not all(
            isinstance(entry, dict) and entry.get("rule") for entry in rewrite):
        _fail("option_name_resolvers must publish the two label key rewrites")
    if (
        rewrite[0].get("marker_raw_hex") != OPTION_NAME_MEUBIPEDE_LITERAL_HEX
        or rewrite[0].get("replacement_raw_hex") != OPTION_NAME_BIP01_LITERAL_HEX
    ):
        _fail(
            "option_name_resolvers label key rewrite literals do not match the "
            "captured meubipede/bip01 bytes"
        )
    checks["key_literals_checked"] += 2

    if tuple(label_caller.get("call_sites") or ()) != (
            OPTION_NAME_LABEL_CALL_SITES):
        _fail(
            "option_name_resolvers label call sites are "
            f"{label_caller.get('call_sites')!r}, expected "
            f"{list(OPTION_NAME_LABEL_CALL_SITES)!r}"
        )
    checks["call_sites_checked"] += len(OPTION_NAME_LABEL_CALL_SITES)

    unproven = published.get("unproven")
    if not isinstance(unproven, list) or not unproven:
        _fail("option_name_resolvers must publish its unproven list")

    result.update({
        "status": "MECHANISM_CONSUMED_IDENTITY_UNKNOWN",
        "merge_status": published["merge_status"],
        "inline_resolver": {
            "function_entry": inline["function_entry"],
            "body_end": inline.get("body_end"),
            "listing_instruction_count": inline.get("listing_instruction_count"),
            "listing_truncated": inline.get("listing_truncated"),
            "return_kind": inline.get("return_kind"),
            "runtime_container": {
                "map_object_expression": inline_container.get(
                    "map_object_expression"),
                "lookup_helper": inline_container.get("lookup_helper"),
                "key_compare_helper": inline_container.get(
                    "key_compare_helper"),
                "node_flag_offset": inline_container.get("node_flag_offset"),
                "writer_provenance": inline_writer,
            },
            "key": (
                f"{inline_key.get('expression')} "
                f"({inline_key.get('literal_ascii')}, "
                f"{inline_key.get('literal_raw_hex')} at "
                f"{inline_key.get('literal_va')})"
            ),
            "miss_path": (
                f"{inline_miss.get('function_entry')}: "
                f"{inline_miss.get('behaviour')} "
                f"({inline_miss.get('literal_ascii')}, "
                f"{inline_miss.get('literal_raw_hex')} at "
                f"{inline_miss.get('literal_va')})"
            ),
            "call_site": inline_caller.get("call_site"),
            "stack_arguments": inline_caller.get("stack_arguments"),
            "returns_resource_pointer": False,
        },
        "label_resolver": {
            "function_entry": label["function_entry"],
            "body_end": label.get("body_end"),
            "listing_instruction_count": label.get("listing_instruction_count"),
            "listing_truncated": label.get("listing_truncated"),
            "return_kind": label.get("return_kind"),
            "runtime_container": {
                "map_object_expression": label_container.get(
                    "map_object_expression"),
                "lookup_helper": label_container.get("lookup_helper"),
                "key_compare_helper": label_container.get(
                    "key_compare_helper"),
                "node_flag_offset": label_container.get("node_flag_offset"),
                "returned_value_offset": label_container.get(
                    "returned_value_offset"),
                "writer_provenance": label_writer,
            },
            "key_rewrites": rewrite,
            "call_sites": list(OPTION_NAME_LABEL_CALL_SITES),
            "actual_flags": label_caller.get("actual_flags"),
            "insertion_reachable_from_appearance": False,
            "binary_search_consumer": binary_search,
            "fallback_key": label.get("fallback_key"),
            "returns_resource_pointer": False,
            "is_name_table_or_fixed_id": False,
        },
        "mechanism_proven": [
            "inline resolver is a bool membership test over the this+0x94 map "
            "with a .mdr key and a .txt fallback; that map's insert chain "
            "FUN_00695430 -> FUN_00698FC0 inserts a filename key and stores a "
            "value of a std::string at node+0x28, a byte at node+0x40 and "
            "dwords at node+0x44/+0x48 (runtime_container.writer_provenance)",
            "label resolver returns an int32 from the this+0x64 string->id map "
            "(node + 0x28) or 0, with the 9-byte marker predicate at "
            "0x00BAA674 rewriting the key to the 5-byte bip01 literal; that "
            "predicate is FUN_0047ADF0, whose body requires equal lengths and "
            "byte equality, so the gate is an exact 9-byte match rather than a "
            "substring test (the bipXX digit checks remain decompiled-only), "
            "and the insert chain FUN_006948E0 -> FUN_00698D20 stores the "
            "incremented 0x00DC00F0 counter at node+0x28 "
            "(runtime_container.writer_provenance)",
            "the two appearance call sites of the label resolver push a zero "
            "flag, so neither can insert and a miss yields 0",
            "the 0x15C records' +0x04 ids are minted through the same "
            "FUN_006948E0 on the same [0x00D774B4]+0x54 registry with a "
            "non-zero second argument during FUN_00528D80, and the consumer "
            "compares that stored id with its flag-0 probe result; sharing a "
            "function and a container is a positive source path, not a "
            "numeric-equality proof of one id domain "
            "(binary_search_consumer.source_provenance)",
            "the binary-search consumer computes its element count with the "
            f"0x{OPTION_NAME_ATTACHMENT_COUNT_MULTIPLIER:08X} inverse of 87 and "
            f"steps 0x{OPTION_NAME_ATTACHMENT_ROW_STRIDE:X}-byte rows, comparing "
            "+0x04 against the resolved id; the product equals the count only "
            "when the pre-shift byte span is non-negative and an exact multiple "
            f"of 0x{OPTION_NAME_ATTACHMENT_ROW_STRIDE:X}",
        ],
        "runtime_identity_unknown": list(unproven),
        "reason": (
            "the resolver mechanism and both container writer chains are "
            "consumed from the source module's own Listing-derived metadata, so "
            "the insert chains are no longer UNKNOWN; the archive/loose-file "
            "enumerator's internals behind the +0x94 keys, the value the "
            "+0x64 map holds for a given token at runtime, and the source "
            "token's final asset identity are still UNKNOWN, so the "
            "resolver-identity dependency stays open"
        ),
    })
    return result


def _appearance_override_view(
        branch_consumption: Dict[str, Any],
        alias_consumption: Dict[str, Any],
        control_record_count: int,
        label_record_count: int,
        resolver_mechanism: Dict[str, Any],
        ) -> Dict[str, Any]:
    """Describes the consumed FUN_006A5670 control/label state.

    The control window and the referenced label rows are parsed source
    domains now, so this view reports their consumed state instead of calling
    the table undecoded. Closure here means the source control byte plus the
    inline/label token only. The two resolvers are separate functions over
    separate containers and their mechanism is consumed from the source
    module's metadata: the inline renderer's 0x00696640 (CALL at 0x006AAD6A)
    is a bool membership over the this+0x94 map with a .mdr key and a .txt
    fallback, and the label path's 0x006948E0 (CALL at 0x006A571A, fallback
    CALL at 0x006A57F5) returns an int32 from the this+0x64 map. What those
    maps hold at runtime and the source token's final asset identity stay
    UNKNOWN, so no token is asserted to be a terminal resource name.
    """
    status = branch_consumption["status"]
    if status == "METADATA_ABSENT":
        token_closure = "UNKNOWN"
    elif branch_consumption["closed"]:
        token_closure = "CLOSED"
    else:
        token_closure = "PARTIAL"
    return {
        "consumer": "FUN_006A5670",
        "control_window_va_expression": (
            f"0x{APPEARANCE_CONTROL_BASE:08X} + index * "
            f"0x{APPEARANCE_CONTROL_STRIDE:X}"
        ),
        "control_window_bytes": APPEARANCE_CONTROL_BYTES,
        "override_field_va_expression": (
            f"0x{APPEARANCE_OPTION_OVERRIDE_OFFSET_VA:08X} + index * "
            f"0x{APPEARANCE_SLOT_NAME_STRIDE:X}"
        ),
        "override_name_table_va": (
            f"0x{APPEARANCE_OPTION_OVERRIDE_NAME_TABLE_VA:08X}"
        ),
        "override_name_stride_bytes": APPEARANCE_OPTION_OVERRIDE_NAME_STRIDE,
        "override_label_save_window_bytes": APPEARANCE_OVERRIDE_LABEL_BYTES,
        "override_zero_branch": (
            "uses the same inline 0x00B61A4C + index * 0x3C name FUN_006AAC60 "
            "reads; it is not a reference to label row 0"
        ),
        "override_nonzero_branch": (
            "selects the 0x00B66B10 + override * 0x20 label row and scans it to "
            "the first NUL inside the 32-byte save window"
        ),
        "control_record_count": control_record_count,
        "override_label_record_count": label_record_count,
        "branch_selection_status": status,
        "branch_selection_count": branch_consumption["branch_selection_count"],
        "branch_resolved_count": branch_consumption["resolved_branch_count"],
        "branch_unresolved_count": branch_consumption["unresolved_branch_count"],
        "branch_kind_counts": branch_consumption["branch_kind_counts"],
        "control_alias_status": alias_consumption["status"],
        "control_alias_counts": alias_consumption["counts"],
        "source_token_branch_closure": token_closure,
        "token_closure_scope": (
            "source control byte plus inline/label token only; not a resolver, "
            "fallback or literal terminal value"
        ),
        "resolver_terminal_identity": "UNKNOWN",
        "resolver_mechanism_status": resolver_mechanism["status"],
        "resolver_mechanism": resolver_mechanism,
        "inline_resolver_entry": (
            "0x00696640 (called from the inline renderer at 0x006AAD6A): bool "
            "membership over the this+0x94 map, key = caller string + '.mdr', "
            "miss falls back to 0x00696C90 with '.txt'; it returns no resource "
            "pointer"
        ),
        "label_resolver_entry": (
            "0x006948E0 (called from the FUN_006A5670 label path at 0x006A571A; "
            "the fallback at 0x006A57F5 calls the same 0x006948E0): int32 from "
            "the this+0x64 map at node+0x28, or 0 on a miss because both "
            "appearance call sites push a zero flag; it returns no resource "
            "pointer and is not a Name-table or fixed-id lookup"
        ),
        "resolver_entries_are_distinct": True,
        "label_token_is_asset_name": False,
        "inline_name_is_all_paths_final_name": False,
        "status": token_closure,
        "reason": branch_consumption["reason"],
    }


def _appearance_option_item_references(records: List[Dict[str, Any]], pe: MiniPE
                                       ) -> List[Dict[str, Any]]:
    """Builds the inline-name token view of each referenced option-item row."""
    references: List[Dict[str, Any]] = []
    domain = "appearance_option_item_name"
    for group in _iter_record_groups(
            records, APPEARANCE_OPTION_ITEM_ENTITY_TYPE):
        if len(group) != 1:
            candidate_vas = [record.get("raw_va", "?") for record in group]
            for record in group:
                references.append(_ambiguous_reference(
                    domain, record, "item_name",
                    APPEARANCE_OPTION_ITEM_NAME_OFFSET, None,
                    _record_slice(
                        record, APPEARANCE_OPTION_ITEM_NAME_OFFSET,
                        APPEARANCE_OPTION_ITEM_NAME_REGION_BYTES,
                    ),
                    candidate_vas, len(group),
                ))
            continue

        record = group[0]
        index = _u32(record.get("source_index"), "option-item source_index")
        record_va = _parse_hex(record.get("raw_va"), "option-item raw_va")
        expected_va = (
            APPEARANCE_SLOT_NAME_TABLE_VA
            + index * APPEARANCE_SLOT_NAME_STRIDE
        )
        if record_va != expected_va:
            _fail(
                f"option-item record {index} raw_va 0x{record_va:08X} does not "
                f"match the consumer expression 0x00B61A4C + index * 0x3C "
                f"(0x{expected_va:08X}); its identity coordinates are not this "
                f"window"
            )
        raw = _record_bytes(record)
        if len(raw) != APPEARANCE_OPTION_ITEM_ROW_BYTES:
            _fail(
                f"option-item record {index} raw_size {len(raw)} is not the "
                f"0x{APPEARANCE_OPTION_ITEM_ROW_BYTES:X} consumer window"
            )
        expectation = _option_item_name_expectation(raw)
        field, field_state = _validated_option_item_name_field(record)
        if field_state == "ambiguous":
            references.append(_ambiguous_field_reference(
                domain, record, "item_name",
                APPEARANCE_OPTION_ITEM_NAME_OFFSET,
                expectation["width"], raw[:APPEARANCE_OPTION_ITEM_NAME_REGION_BYTES].hex(),
            ))
            continue
        if field_state is not None and field_state != "missing":
            _fail(
                f"option-item record {index} item_name state "
                f"{field_state!r} is unsupported"
            )
        if field is None and expectation["terminator"] is not None:
            _fail(
                f"option-item record {index} has a NUL inside the name region "
                f"but no canonical item_name field"
            )

        window = _read_window(pe, record_va, APPEARANCE_OPTION_ITEM_ROW_BYTES)
        if window["raw"] is None:
            references.append(_base_reference(
                domain, record, "item_name",
                APPEARANCE_OPTION_ITEM_NAME_OFFSET,
                field["width"] if field is not None else None,
                field["raw_hex"] if field is not None else (
                    raw[:APPEARANCE_OPTION_ITEM_NAME_REGION_BYTES].hex()
                ),
                "unreadable_target_window",
                "the 0x3C option-item inline name window could not be read from "
                "the PE",
                _window_result(pe, record_va, APPEARANCE_OPTION_ITEM_ROW_BYTES),
                index_value=index,
                extra_source={
                    "field_kind": "inline_nul_terminated_name",
                    "name_region_bytes": APPEARANCE_OPTION_ITEM_NAME_REGION_BYTES,
                    "name_region_state": expectation["state"],
                    "gate_bytes_are_not_name": True,
                    "override_branch_metadata_status": "PUBLISHED_IN_SOURCE_LABEL_BRANCH_CONSUMPTION",
                    "final_resource_name_asserted": False,
                },
            ))
            continue

        window_raw = window["raw"]
        if window_raw != raw:
            _fail(
                f"option-item record {index} PE window does not match the "
                f"validated record bytes"
            )

        fields: List[Dict[str, Any]] = []
        span_notes: List[Tuple[int, int, str]] = []
        if field is not None:
            name_field = _field_entry(
                window_raw, APPEARANCE_OPTION_ITEM_NAME_OFFSET, field["width"],
                field["encoding"], "item_name", field.get("value"),
                field["evidence"],
                "inline NUL-terminated option-item name FUN_006AAC60 scans at "
                "0x006AAD42..0x006AAD47 (LEA EDX,[ECX+0xb61a4c] with "
                "ECX = item_index*0x3C), copies at 0x006AAD50 and resolves at "
                "0x006AAD6A CALL 0x00696640; the name stops at the first NUL "
                "inside the 0x28-byte region, the gate bytes are not name bytes, "
                "and no extension, path, material alias or file existence is "
                "claimed",
            )
            name_field["window_state"] = field["window_state"]
            name_field["decoded_span_bytes"] = field["decoded_span_bytes"]
            fields.append(name_field)
            if expectation["terminator"] + 1 < (
                    APPEARANCE_OPTION_ITEM_NAME_REGION_BYTES):
                span_notes.append((
                    expectation["terminator"] + 1,
                    APPEARANCE_OPTION_ITEM_NAME_REGION_BYTES,
                    "padding after the inline name terminator up to the +0x28 "
                    "gate flags: no captured operand reads these bytes and they "
                    "are not part of the name",
                ))
            status = _fixed_window_status(field["window_state"])
            status_detail = _fixed_window_detail(
                field["window_state"], "option-item inline name")
        else:
            span_notes.append((
                APPEARANCE_OPTION_ITEM_NAME_OFFSET,
                APPEARANCE_OPTION_ITEM_NAME_REGION_BYTES,
                "no NUL inside the +0x00..+0x27 name region: the native byte scan "
                "would run into the +0x28 gate bytes, so the extractor decoded no "
                "name and the whole region stays UNKNOWN",
            ))
            status = "missing_source_field"
            status_detail = (
                "the extractor decoded no inline item name because no NUL falls "
                "inside the 0x28-byte name region; the +0x28..+0x2E gate bytes "
                "are not name bytes"
            )

        gate_offsets = list(range(
            APPEARANCE_OPTION_ITEM_GATE_OFFSET,
            APPEARANCE_OPTION_ITEM_GATE_OFFSET + APPEARANCE_OPTION_ITEM_GATE_COUNT,
        ))
        for gate_offset in gate_offsets:
            fields.append(_field_entry(
                window_raw, gate_offset, 1, "u8",
                f"gate_flag_0x{gate_offset:02X}", window_raw[gate_offset],
                "VERIFIED",
                f"char gate at row +0x{gate_offset:02X} compared by FUN_006AAC60; "
                f"it is a flag byte and is never part of the inline name",
            ))
        span_notes.append((
            APPEARANCE_OPTION_ITEM_TRAILING_OFFSET,
            APPEARANCE_OPTION_ITEM_ROW_BYTES,
            "bytes +0x2F..+0x3B are not read by FUN_006AAC60; the wave55 capture "
            "reports this 0x3C window extends 8 bytes past a record that starts at "
            "0x00B61A44, so these bytes may belong to the neighbouring record; "
            "physical origin UNKNOWN",
        ))
        accounting = _accounted_window(window_raw, fields, span_notes)

        extra_source = {
            "field_kind": "inline_nul_terminated_name",
            "name_region_bytes": APPEARANCE_OPTION_ITEM_NAME_REGION_BYTES,
            "name_region_state": expectation["state"],
            "window_state": field["window_state"] if field is not None else None,
            "decoded_span_bytes": (
                field["decoded_span_bytes"] if field is not None else None
            ),
            "gate_offsets": (
                f"0x{APPEARANCE_OPTION_ITEM_GATE_OFFSET:02X}.."
                f"0x{APPEARANCE_OPTION_ITEM_GATE_OFFSET + APPEARANCE_OPTION_ITEM_GATE_COUNT - 1:02X}"
            ),
            "gate_bytes_are_not_name": True,
            "row_base_status": (
                "consumer_name_field_origin_not_physical_record_origin"
            ),
            "observed_index_envelope_max": (
                APPEARANCE_OPTION_ITEM_OBSERVED_INDEX_MAX
            ),
            "override_branch_metadata_status": "PUBLISHED_IN_SOURCE_LABEL_BRANCH_CONSUMPTION",
        }
        target = _window_result(pe, record_va, APPEARANCE_OPTION_ITEM_ROW_BYTES)
        target.update({
            "view": "personnel_appearance_option_item_inline_name_window",
            "view_base_va": f"0x{APPEARANCE_SLOT_NAME_TABLE_VA:08X}",
            "stride_bytes": APPEARANCE_SLOT_NAME_STRIDE,
            "index_value_u32": index,
            "consumer": "FUN_006AAC60",
            "name_region_bytes": APPEARANCE_OPTION_ITEM_NAME_REGION_BYTES,
            "nul_offset_bytes": expectation["terminator"],
            "decoded_text": field.get("value") if field is not None else None,
            "text_status": (
                field["window_state"] if field is not None
                else expectation["state"]
            ),
            "gate_flag_offsets": gate_offsets,
            "gate_bytes_are_name_bytes": False,
            "row_base_status": (
                "consumer_name_field_origin_not_physical_record_origin"
            ),
            "physical_origin": "UNKNOWN",
            "inside_observed_envelope": (
                index <= APPEARANCE_OPTION_ITEM_OBSERVED_INDEX_MAX
            ),
            "observed_index_envelope": {
                "max_index": APPEARANCE_OPTION_ITEM_OBSERVED_INDEX_MAX,
                "semantics": (
                    "observed capture envelope (wave55 rows 0..57), not a table "
                    "capacity"
                ),
            },
            "name_override_branch_metadata": (
                "document.source_label_branch_consumption "
                "(per-control branch selection)"
            ),
            "final_resource_name_asserted": False,
        })
        target.update(accounting)
        notes = None
        if index > APPEARANCE_OPTION_ITEM_OBSERVED_INDEX_MAX:
            notes = [
                "index is outside the previously observed 57-index envelope; "
                "that envelope is not a capacity and this is not evidence of "
                "absence",
            ]
        references.append(_base_reference(
            domain, record, "item_name",
            APPEARANCE_OPTION_ITEM_NAME_OFFSET,
            field["width"] if field is not None else None,
            field["raw_hex"] if field is not None else (
                raw[:APPEARANCE_OPTION_ITEM_NAME_REGION_BYTES].hex()
            ),
            status, status_detail, target, index_value=index,
            extra_source=extra_source, notes=notes,
        ))
    return references


def _body_borrowed_tail(record: Dict[str, Any]) -> Dict[str, Any]:
    geometry = record.get("window_geometry")
    tail = geometry.get("borrowed_tail") if isinstance(geometry, dict) else None
    result = {
        "offset": BODY_NAME_BORROWED_TAIL_OFFSET,
        "width": BODY_NAME_BORROWED_TAIL_BYTES,
        "physical_origin": "UNKNOWN",
    }
    if isinstance(tail, dict):
        for key in ("physical_origin", "observation"):
            if key in tail:
                result[key] = tail[key]
    return result


def _body_borrowed_tail_note(record: Dict[str, Any]) -> str:
    tail = _body_borrowed_tail(record)
    return (
        "borrowed 4 bytes of the 0x44 body-name consumer window; not part of "
        "the stem/suffix payload and not a field; physical_origin "
        f"{tail['physical_origin']}; the bytes stay an UNKNOWN span"
    )


def _body_name_references(records: List[Dict[str, Any]], pe: MiniPE,
                          body_edges: List[Dict[str, Any]],
                          selection_status: str
                          ) -> List[Dict[str, Any]]:
    references: List[Dict[str, Any]] = []
    domain = "body_name"
    inbound: Dict[int, set] = {}
    for edge in body_edges:
        if edge.get("validated_against_records") is not True:
            continue
        target_index = edge.get("target_index")
        selected_indices = edge.get("selected_row_indices")
        if type(target_index) is not int or not isinstance(
                selected_indices, list):
            continue
        for owner_index in selected_indices:
            if type(owner_index) is int:
                inbound.setdefault(target_index, set()).add(owner_index)

    for group in _iter_record_groups(records, BODY_NAME_ENTITY_TYPE):
        if len(group) != 1:
            candidate_vas = [record.get("raw_va", "?") for record in group]
            for record in group:
                for name, offset, width, _evidence in BODY_NAME_FIELDS:
                    references.append(_ambiguous_reference(
                        domain, record, name, offset, width,
                        _record_slice(record, offset, width),
                        candidate_vas, len(group),
                    ))
            continue

        record = group[0]
        record_va = _parse_hex(record.get("raw_va"), "body raw_va")
        for field in record.get("decoded_fields", []):
            if not isinstance(field, dict):
                continue
            offset = field.get("offset")
            width = field.get("width")
            if (type(offset) is int and type(width) is int
                    and offset < BODY_NAME_WINDOW
                    and offset + width > BODY_NAME_BORROWED_TAIL_OFFSET):
                _fail(
                    "personnel_body_name decoded field overlaps the borrowed "
                    "tail +0x40..+0x43"
                )

        validated: Dict[str, Dict[str, Any]] = {}
        for name, offset, width, evidence in BODY_NAME_FIELDS:
            encoding = (
                "ascii_fixed_0x30" if name == "stem" else "ascii_fixed_0x10"
            )
            field, field_state = _validated_fixed_string_field(
                record, name, offset, width, evidence, encoding,
            )
            if field_state is not None:
                if field_state == "ambiguous":
                    references.append(_ambiguous_field_reference(
                        domain, record, name, offset, width,
                        _record_slice(record, offset, width),
                    ))
                else:
                    references.append(_missing_reference(
                        domain, record, name, offset, width,
                    ))
                continue
            validated[name] = field

        if not validated:
            continue

        window = _read_window(pe, record_va, BODY_NAME_WINDOW)
        if window["raw"] is None:
            for name, offset, width, _evidence in BODY_NAME_FIELDS:
                field = validated.get(name)
                if field is None:
                    continue
                references.append(_base_reference(
                    domain, record, name, offset, width, field["raw_hex"],
                    "unreadable_target_window",
                    "the 0x44 body-name consumer window could not be read from "
                    "the PE",
                    _window_result(pe, record_va, BODY_NAME_WINDOW),
                    extra_source={
                        "evidence": field["evidence"],
                        "window_state": field["window_state"],
                        "decoded_span_bytes": field["decoded_span_bytes"],
                        "field_kind": "fixed_string_window",
                        "inbound_appearance_owners": sorted(
                            inbound.get(record["source_index"], set())
                        ),
                    },
                ))
            continue

        window_raw = window["raw"]
        if window_raw != _record_bytes(record):
            _fail(
                "body-name PE consumer window does not match the validated "
                "record bytes"
            )
        tail = _body_borrowed_tail(record)
        tail_note = _body_borrowed_tail_note(record)
        target_fields: List[Dict[str, Any]] = []
        for name, offset, width, _evidence in BODY_NAME_FIELDS:
            field = validated.get(name)
            if field is None:
                continue
            semantics = (
                f"fixed {width:#x}-byte personnel_body_name {name} window; the "
                f"stem and suffix remain separate fields and are never "
                f"concatenated into one path; evidence {field['evidence']}; "
                f"window_state {field['window_state']}; the full raw window is "
                f"preserved and no extension is appended"
            )
            target_fields.append(_fixed_target_field(
                window_raw, field, semantics, offset,
            ))
        accounting = _accounted_window(
            window_raw, target_fields,
            [(BODY_NAME_BORROWED_TAIL_OFFSET, BODY_NAME_WINDOW, tail_note)],
        )

        for name, offset, width, _evidence in BODY_NAME_FIELDS:
            field = validated.get(name)
            if field is None:
                continue
            status = _fixed_window_status(field["window_state"])
            target = _window_result(pe, record_va, BODY_NAME_WINDOW)
            target.update({
                "view": "personnel_body_name_consumer_window",
                "view_base_va": f"0x{record_va:08X}",
                "field_offset_bytes": offset,
                "window_bytes": BODY_NAME_WINDOW,
                "window_state": field["window_state"],
                "decoded_span_bytes": field["decoded_span_bytes"],
                "raw_window_bytes": BODY_NAME_WINDOW,
                "nul_trimmed": False,
                "stem_and_suffix_are_separate_fields": True,
                "concatenated_asset_path_emitted": False,
                "borrowed_tail": tail,
                "decoded_text": field.get("value"),
                "text_status": field["window_state"],
            })
            target.update(accounting)
            references.append(_base_reference(
                domain, record, name, offset, width, field["raw_hex"], status,
                _fixed_window_detail(field["window_state"], name), target,
                extra_source={
                    "evidence": field["evidence"],
                    "window_state": field["window_state"],
                    "decoded_span_bytes": field["decoded_span_bytes"],
                    "field_kind": "fixed_string_window",
                    "inbound_appearance_owners": sorted(
                        inbound.get(record["source_index"], set())
                    ),
                    "inbound_selection_status": selection_status,
                },
            ))
    return references


def _appearance_metadata_from_artifact(artifact: Dict[str, Any]
                                       ) -> Optional[Dict[str, Any]]:
    closure = artifact.get("source_reference_closure")
    if not isinstance(closure, dict):
        return None
    metadata = closure.get("appearance_source")
    return metadata if isinstance(metadata, dict) else None


def _validate_edge_owner(record: Dict[str, Any], edge: Dict[str, Any],
                         field_name: str, field_offset: int,
                         target_entity_type: str) -> None:
    field, state = _u32_index_field(record, field_name, field_offset)
    if state is not None:
        _fail(
            f"appearance edge owner field {field_name}@{field_offset:#x} is "
            f"{state} in the selected record"
        )
    expected = {
        "field_name": field_name,
        "field_offset": field_offset,
        "field_width": 4,
        "field_raw_hex": field["raw_hex"],
        "field_value": field["value"],
        "target_index": field["value"],
        "target_entity_type": target_entity_type,
        "owner_raw_va": record["raw_va"],
        "owner_raw_offset": record["raw_offset"],
    }
    for key, value in expected.items():
        if edge.get(key) != value:
            _fail(
                f"appearance edge field {key} does not match the canonical "
                f"record: edge={edge.get(key)!r} record={value!r}"
            )


def _appearance_index_edges(records: List[Dict[str, Any]], pe: MiniPE,
                            metadata: Optional[Dict[str, Any]]
                            ) -> Tuple[List[Dict[str, Any]],
                                       List[Dict[str, Any]], Dict[str, Any]]:
    """Reuses only the appearance module's real selected-row edges.

    All parsed appearance rows are potential reference owners, but only the
    ``source_reference_closure.appearance_source`` edge lists identify the real
    selected roots. Deriving edges from every parsed row would silently add an
    extra hop for rows that were themselves read only as an i+0 -> j target.
    """
    if metadata is None:
        return [], [], {
            "status": "UNKNOWN",
            "reason": (
                "no source_reference_closure.appearance_source metadata in the "
                "input; the selected appearance set is UNKNOWN and no derived "
                "edge is fabricated"
            ),
            "selected_row_rules": [],
            "selected_appearance_indices": [],
            "appearance_index_edge_count": 0,
            "body_name_edge_count": 0,
        }
    raw_edges = metadata.get("appearance_index_edges")
    raw_body_edges = metadata.get("body_name_edges")
    if not isinstance(raw_edges, list) or not isinstance(raw_body_edges, list):
        return [], [], {
            "status": "UNKNOWN",
            "reason": (
                "appearance_source metadata is present but its edge lists are "
                "missing or malformed; selection is UNKNOWN"
            ),
            "selected_row_rules": list(
                metadata.get("selected_row_rules") or []
            ),
            "selected_appearance_indices": [],
            "appearance_index_edge_count": 0,
            "body_name_edge_count": 0,
        }

    groups: Dict[int, List[Dict[str, Any]]] = {}
    for group in _iter_record_groups(records, APPEARANCE_ENTITY_TYPE):
        groups[group[0]["source_index"]] = group

    edges: List[Dict[str, Any]] = []
    for edge in raw_edges:
        if not isinstance(edge, dict):
            _fail("appearance_index_edges entry is not an object")
        owner_index = edge.get("owner_source_index")
        group = groups.get(owner_index)
        if group is None or len(group) != 1:
            _fail(
                f"appearance_index_edge owner {owner_index!r} has no unique "
                f"personnel_appearance record"
            )
        _validate_edge_owner(
            group[0], edge, "row_identity_index", 0x00,
            APPEARANCE_ENTITY_TYPE,
        )
        target_index = edge.get("target_index")
        if type(target_index) is not int:
            _fail("appearance_index_edge target_index is not an integer")
        expected_va = (
            APPEARANCE_PREFIX_BASE
            + target_index * APPEARANCE_PREFIX_STRIDE
        )
        if _parse_hex(edge.get("target_va"), "appearance edge target_va") != expected_va:
            _fail("appearance_index_edge target_va does not match its index")
        if edge.get("target_file_offset") != pe.va_to_file_offset(expected_va):
            _fail(
                "appearance_index_edge target_file_offset does not match the PE"
            )
        validated = dict(edge)
        validated["validated_against_records"] = True
        validated["selection_source"] = (
            "source_reference_closure.appearance_source"
        )
        edges.append(validated)

    body_edges: List[Dict[str, Any]] = []
    for edge in raw_body_edges:
        if not isinstance(edge, dict):
            _fail("body_name_edges entry is not an object")
        owner_index = edge.get("owner_source_index")
        group = groups.get(owner_index)
        if group is None or len(group) != 1:
            _fail(
                f"body_name_edge owner {owner_index!r} has no unique "
                f"personnel_appearance record"
            )
        _validate_edge_owner(
            group[0], edge, "body_name_index", 0x08,
            BODY_NAME_ENTITY_TYPE,
        )
        target_index = edge.get("target_index")
        if type(target_index) is not int:
            _fail("body_name_edge target_index is not an integer")
        expected_va = BODY_NAME_BASE + target_index * BODY_NAME_STRIDE
        if _parse_hex(edge.get("target_va"), "body edge target_va") != expected_va:
            _fail("body_name_edge target_va does not match its index")
        if edge.get("target_file_offset") != pe.va_to_file_offset(expected_va):
            _fail("body_name_edge target_file_offset does not match the PE")
        validated = dict(edge)
        validated["validated_against_records"] = True
        validated["selection_source"] = (
            "source_reference_closure.appearance_source"
        )
        body_edges.append(validated)

    selected_indices = sorted({
        edge["owner_source_index"] for edge in edges
        if type(edge.get("owner_source_index")) is int
    })
    return edges, body_edges, {
        "status": "VALIDATED_FROM_SOURCE_REFERENCE_CLOSURE",
        "reason": (
            "appearance_index_edges/body_name_edges were reused from the "
            "appearance module metadata after owner field/raw and target "
            "coordinate validation"
        ),
        "metadata_path": "source_reference_closure.appearance_source",
        "selected_row_rules": list(metadata.get("selected_row_rules") or []),
        "selected_appearance_indices": selected_indices,
        "appearance_index_edge_count": len(edges),
        "body_name_edge_count": len(body_edges),
    }


def _reference_record_groups(records: List[Dict[str, Any]]
                             ) -> Dict[Tuple[str, int], List[Dict[str, Any]]]:
    groups: Dict[Tuple[str, int], List[Dict[str, Any]]] = {}
    for entity_type in (
        APPEARANCE_ENTITY_TYPE,
        APPEARANCE_VARIANT_ENTITY_TYPE,
        APPEARANCE_OPTION_ITEM_ENTITY_TYPE,
        APPEARANCE_CONTROL_ENTITY_TYPE,
        APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE,
    ):
        for group in _iter_record_groups(records, entity_type):
            groups[(entity_type, group[0]["source_index"])] = group
    return groups


def _appearance_reference_owner_field(
        record: Dict[str, Any], entry: Dict[str, Any]
        ) -> Tuple[Dict[str, Any], str, int, int]:
    """Validates one owner field and returns its target table geometry.

    The field name and offset are derived from the canonical record, not from
    the metadata entry. An appearance row owns ``appearance_variant_index``
    (+0x14C) and ``option_slot[k].item_index`` (+0x150 + k * 0x68 with k inside
    the 0x24-entry slot array); an option-slot index addresses either the
    stride-0x3C inline-name row or the 8-byte control pair of the same
    descriptor index. A control row owns ``override_index`` (+0x04) and its
    non-zero value addresses a stride-0x20 label row; a zero override is the
    inline same-index branch and is never a label foreign key. Every metadata
    entry must agree byte for byte with the canonical owner record.
    """
    field_name = entry.get("field_name")
    if not isinstance(field_name, str):
        _fail("appearance source reference has no field_name")
    owner_entity = entry.get("owner_entity_type")
    if owner_entity == APPEARANCE_CONTROL_ENTITY_TYPE:
        if field_name != "override_index":
            _fail(
                f"control owner field {field_name!r} is not the +0x04 override "
                f"DWORD"
            )
        offset = APPEARANCE_CONTROL_OVERRIDE_OFFSET
        target_entity = APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE
        table_va = APPEARANCE_OPTION_OVERRIDE_NAME_TABLE_VA
        stride = APPEARANCE_OVERRIDE_LABEL_STRIDE
    elif owner_entity == APPEARANCE_ENTITY_TYPE:
        if field_name == "appearance_variant_index":
            offset = APPEARANCE_VARIANT_INDEX_OFFSET
            target_entity = APPEARANCE_VARIANT_ENTITY_TYPE
            table_va = APPEARANCE_VARIANT_TABLE_VA
            stride = APPEARANCE_VARIANT_STRIDE
        else:
            match = re.fullmatch(
                r"option_slot\[(\d+)\]\.item_index", field_name)
            if match is None:
                _fail(f"unsupported appearance reference field {field_name!r}")
            slot = int(match.group(1))
            if not 0 <= slot < APPEARANCE_SLOT_ITEM_INDEX_COUNT:
                _fail(
                    f"option slot index {slot} is outside the 0x24-entry array"
                )
            offset = (
                APPEARANCE_SLOT_ITEM_INDEX_OFFSET
                + slot * APPEARANCE_SLOT_ITEM_INDEX_STRIDE
            )
            target_entity = entry.get("target_entity_type")
            if target_entity == APPEARANCE_OPTION_ITEM_ENTITY_TYPE:
                table_va = APPEARANCE_SLOT_NAME_TABLE_VA
                stride = APPEARANCE_SLOT_NAME_STRIDE
            elif target_entity == APPEARANCE_CONTROL_ENTITY_TYPE:
                table_va = APPEARANCE_CONTROL_BASE
                stride = APPEARANCE_CONTROL_STRIDE
            else:
                _fail(
                    f"option-slot reference target {target_entity!r} is neither "
                    f"the inline-name row nor the control pair"
                )
    else:
        _fail(
            f"appearance source reference owner {owner_entity!r} is neither a "
            f"personnel_appearance row nor an option-control row"
        )

    field, state = _u32_index_field(record, field_name, offset)
    if state is not None:
        _fail(
            f"appearance reference owner field {field_name}@0x{offset:X} is "
            f"{state} in the canonical record"
        )
    if (owner_entity == APPEARANCE_CONTROL_ENTITY_TYPE
            and field["value"] == 0):
        _fail(
            "a zero override_index is the inline same-index branch and is never "
            "a label row reference"
        )
    expected = {
        "owner_entity_type": owner_entity,
        "owner_source_index": record["source_index"],
        "owner_raw_va": record["raw_va"],
        "owner_raw_offset": record["raw_offset"],
        "field_name": field_name,
        "field_offset": offset,
        "field_width": 4,
        "field_raw_hex": field["raw_hex"],
        "field_value": field["value"],
    }
    for key, value in expected.items():
        if entry.get(key) != value:
            _fail(
                f"appearance source reference {key} does not match the "
                f"canonical owner record: entry={entry.get(key)!r} "
                f"record={value!r}"
            )
    if _parse_hex(entry.get("target_table_va"), "target_table_va") != table_va:
        _fail(
            f"appearance source reference target_table_va does not match "
            f"0x{table_va:08X}"
        )
    if entry.get("target_stride_bytes") != stride:
        _fail(
            f"appearance source reference target_stride_bytes is "
            f"{entry.get('target_stride_bytes')!r}, expected {stride}"
        )
    expected_expression = f"0x{table_va:08X} + index * 0x{stride:X}"
    if entry.get("target_va_expression") != expected_expression:
        _fail(
            f"appearance source reference target_va_expression is "
            f"{entry.get('target_va_expression')!r}, expected "
            f"{expected_expression!r}"
        )
    if entry.get("target_entity_type") != target_entity:
        _fail(
            f"appearance source reference target_entity_type is "
            f"{entry.get('target_entity_type')!r}, expected {target_entity!r}"
        )
    if entry.get("target_source_index") != field["value"]:
        _fail(
            "appearance source reference target_source_index does not match its "
            "owner field value"
        )
    if entry.get("asset_reference_emitted") not in (None, False):
        _fail(
            "appearance source reference must not claim an emitted asset "
            "reference at the source stage"
        )
    return field, target_entity, table_va, stride


def _appearance_reference_target(
        groups: Dict[Tuple[str, int], List[Dict[str, Any]]], pe: MiniPE,
        entry: Dict[str, Any], target_entity: str, table_va: int, stride: int
        ) -> Tuple[Dict[str, Any], bytes]:
    """Validates the referenced target row's identity and re-reads its bytes."""
    index = entry.get("target_source_index")
    if index is None:
        index = entry.get("field_value")
    if type(index) is not int:
        _fail("appearance source reference has no integer target index")
    group = groups.get((target_entity, index))
    if group is None or len(group) != 1:
        _fail(
            f"appearance source reference target {target_entity}[{index}] has "
            f"no unique canonical record"
        )
    record = group[0]
    expected_va = table_va + index * stride
    record_va = _parse_hex(record.get("raw_va"), "target raw_va")
    if record_va != expected_va:
        _fail(
            f"{target_entity}[{index}] raw_va 0x{record_va:08X} does not match "
            f"the consumer expression 0x{table_va:08X} + index * 0x{stride:X}"
        )
    if entry.get("target_raw_va") != record["raw_va"]:
        _fail(
            f"{target_entity}[{index}] target_raw_va does not match the "
            f"canonical record"
        )
    if entry.get("target_raw_offset") != record["raw_offset"]:
        _fail(
            f"{target_entity}[{index}] target_raw_offset does not match the "
            f"canonical record"
        )
    if entry.get("target_raw_size") != record["raw_size"]:
        _fail(
            f"{target_entity}[{index}] target_raw_size does not match the "
            f"canonical record"
        )
    if pe.va_to_file_offset(expected_va) != record["raw_offset"]:
        _fail(
            f"{target_entity}[{index}] file offset does not match the PE "
            f"translation of 0x{expected_va:08X}"
        )
    raw = _record_bytes(record)
    try:
        actual = pe.read_bytes_at_va(expected_va, len(raw))
    except (ValueError, OverflowError) as exc:
        _fail(f"{target_entity}[{index}] target bytes unreadable: {exc}")
    if actual != raw:
        _fail(
            f"{target_entity}[{index}] PE bytes differ from the canonical "
            f"record at 0x{expected_va:08X}"
        )
    canonical_fields = [
        field["name"] for field in record.get("decoded_fields", [])
        if isinstance(field, dict)
    ]
    if entry.get("target_record_fields") != canonical_fields:
        _fail(
            f"{target_entity}[{index}] target_record_fields do not match the "
            f"canonical record's decoded fields"
        )
    expected_size = {
        APPEARANCE_VARIANT_ENTITY_TYPE: APPEARANCE_VARIANT_STRIDE,
        APPEARANCE_OPTION_ITEM_ENTITY_TYPE: APPEARANCE_OPTION_ITEM_ROW_BYTES,
        APPEARANCE_CONTROL_ENTITY_TYPE: APPEARANCE_CONTROL_BYTES,
        APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE: APPEARANCE_OVERRIDE_LABEL_BYTES,
    }[target_entity]
    if record["raw_size"] != expected_size:
        _fail(
            f"{target_entity}[{index}] raw_size {record['raw_size']} is not the "
            f"canonical {expected_size}-byte window"
        )
    return record, raw


def _variant_target_payload(record: Dict[str, Any]) -> Dict[str, Any]:
    """Returns the variant row's numeric/behavioural parameters only.

    The four decoded fields are a key, a clamped modifier, a switch kind and an
    actor-field copy. No name, token, path or material alias is derived from
    them, so this payload deliberately carries no asset-name domain.
    """
    payload: Dict[str, Any] = {}
    offsets: Dict[str, str] = {}
    for name, offset, encoding in APPEARANCE_VARIANT_PARAMETER_FIELDS:
        field, state = _record_field(record, name, offset)
        if state is not None:
            _fail(
                f"variant target {record.get('source_index')} has no unique "
                f"{name} field"
            )
        if field.get("width") != 4 or field.get("encoding") != encoding:
            _fail(
                f"variant target {name}@{offset:#x} is not a 4-byte {encoding} "
                f"field"
            )
        if field.get("evidence") != "VERIFIED":
            _fail(
                f"variant target {name}@{offset:#x} evidence is not VERIFIED"
            )
        payload[name] = field.get("value")
        offsets[name] = f"0x{offset:02X}"
    raw = _record_bytes(record)
    if APPEARANCE_VARIANT_UNKNOWN_OFFSET + 4 > len(raw):
        _fail("variant target row is shorter than its +0x10 trailing DWORD")
    payload.update({
        "variant_trailing_dword": "UNKNOWN",
        "numeric_field_offsets": offsets,
        "parameter_semantics": (
            "numeric/behavioural parameters (key, clamped modifier, switch kind, "
            "actor +0x2D4 copy); no asset-name, extension, path, material alias "
            "or file-existence claim is derived"
        ),
        "asset_name_domain": False,
    })
    return payload


def _option_item_target_payload(record: Dict[str, Any]) -> Dict[str, Any]:
    """Describes one referenced option-item row without inventing a name.

    Linkage resolution and name decoding are separate: a file-backed row whose
    first NUL falls outside the 0x28-byte name region is still a resolved
    target, but its inline token stays undecoded and the region is preserved.
    """
    field, state = _validated_option_item_name_field(record)
    if state == "ambiguous":
        _fail(
            f"option-item target {record.get('source_index')} has ambiguous "
            f"item_name fields"
        )
    raw = _record_bytes(record)
    expectation = _option_item_name_expectation(raw)
    if field is None and expectation["terminator"] is not None:
        _fail(
            f"option-item target {record.get('source_index')} has a NUL inside "
            f"the name region but no canonical item_name field"
        )
    if field is not None:
        name_payload: Dict[str, Any] = {
            "value": field.get("value"),
            "width_bytes": field["width"],
            "raw_hex": field["raw_hex"],
            "window_state": field["window_state"],
            "decoded_span_bytes": field["decoded_span_bytes"],
            "nul_offset_bytes": field["width"] - 1,
            "evidence": field["evidence"],
            "status": "decoded",
        }
    else:
        name_payload = {
            "value": None,
            "width_bytes": None,
            "raw_hex": raw[
                APPEARANCE_OPTION_ITEM_NAME_OFFSET:
                APPEARANCE_OPTION_ITEM_NAME_REGION_BYTES
            ].hex(),
            "window_state": expectation["state"],
            "decoded_span_bytes": None,
            "nul_offset_bytes": None,
            "evidence": "UNKNOWN",
            "status": "not_decoded_no_nul_inside_name_region",
        }
    gate_offsets = list(range(
        APPEARANCE_OPTION_ITEM_GATE_OFFSET,
        APPEARANCE_OPTION_ITEM_GATE_OFFSET + APPEARANCE_OPTION_ITEM_GATE_COUNT,
    ))
    return {
        "item_name": name_payload,
        "inline_name_decoded": field is not None,
        "gate_flags": [raw[offset] for offset in gate_offsets],
        "gate_offsets": "0x28..0x2E",
        "gate_bytes_are_name_bytes": False,
        "trailing_bytes_status": "UNKNOWN (+0x2F..+0x3B)",
        "source_token_domain": True,
        "host_asset_name_domain": False,
        "final_resource_name_asserted": False,
        "override_branch_metadata_published_separately": True,
    }


def _validated_control_record(
        record: Dict[str, Any]
        ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Validates one 8-byte control pair and its consumer-row address.

    The control window is exactly the two DWORDs FUN_006a7410 and FUN_006a5670
    read for the same descriptor index: the searched key at +0x00 and the
    override index at +0x04. ``0x3C`` is the stride, not a read extent, so the
    record must be exactly 8 raw bytes at 0x00B61A44 + index * 0x3C.
    """
    index = _u32(record.get("source_index"), "control source_index")
    raw = _record_bytes(record)
    if len(raw) != APPEARANCE_CONTROL_BYTES:
        _fail(
            f"{APPEARANCE_CONTROL_ENTITY_TYPE}[{index}] raw_size {len(raw)} is "
            f"not the {APPEARANCE_CONTROL_BYTES}-byte control pair"
        )
    expected_va = APPEARANCE_CONTROL_BASE + index * APPEARANCE_CONTROL_STRIDE
    if _parse_hex(record.get("raw_va"), "control raw_va") != expected_va:
        _fail(
            f"{APPEARANCE_CONTROL_ENTITY_TYPE}[{index}] raw_va does not match "
            f"0x{APPEARANCE_CONTROL_BASE:08X} + index * "
            f"0x{APPEARANCE_CONTROL_STRIDE:X}"
        )
    key, key_state = _u32_index_field(
        record, "persistent_key", APPEARANCE_CONTROL_KEY_OFFSET,
    )
    if key_state is not None:
        _fail(
            f"{APPEARANCE_CONTROL_ENTITY_TYPE}[{index}] persistent_key is "
            f"{key_state}"
        )
    override, override_state = _u32_index_field(
        record, "override_index", APPEARANCE_CONTROL_OVERRIDE_OFFSET,
    )
    if override_state is not None:
        _fail(
            f"{APPEARANCE_CONTROL_ENTITY_TYPE}[{index}] override_index is "
            f"{override_state}"
        )
    return key, override


def _validated_label_token_field(
        record: Dict[str, Any]
        ) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any]]:
    """Validates one override-label row's token against its raw bytes.

    Only the first NUL inside the 32-byte save window bounds the token: the
    native scan has no captured length bound. A row without such a NUL, or with
    non-ASCII payload bytes, publishes no ``label_token`` field at all, so no
    empty or lossy token is substituted.
    """
    index = _u32(record.get("source_index"), "label source_index")
    raw = _record_bytes(record)
    if len(raw) != APPEARANCE_OVERRIDE_LABEL_BYTES:
        _fail(
            f"{APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE}[{index}] raw_size "
            f"{len(raw)} is not the {APPEARANCE_OVERRIDE_LABEL_BYTES}-byte save "
            f"window"
        )
    expected_va = (
        APPEARANCE_OPTION_OVERRIDE_NAME_TABLE_VA
        + index * APPEARANCE_OVERRIDE_LABEL_STRIDE
    )
    if _parse_hex(record.get("raw_va"), "label raw_va") != expected_va:
        _fail(
            f"{APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE}[{index}] raw_va does not "
            f"match 0x{APPEARANCE_OPTION_OVERRIDE_NAME_TABLE_VA:08X} + index * "
            f"0x{APPEARANCE_OVERRIDE_LABEL_STRIDE:X}"
        )
    terminator = raw.find(
        b"\x00",
        APPEARANCE_OVERRIDE_LABEL_TOKEN_OFFSET,
        APPEARANCE_OVERRIDE_LABEL_TOKEN_REGION,
    )
    field, field_state = _record_field(
        record, "label_token", APPEARANCE_OVERRIDE_LABEL_TOKEN_OFFSET,
    )
    if field_state == "ambiguous":
        _fail(
            f"{APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE}[{index}] has ambiguous "
            f"label_token fields"
        )
    if terminator < 0:
        if field is not None:
            _fail(
                f"{APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE}[{index}] declares a "
                f"label_token although no NUL falls inside the save window"
            )
        return None, {
            "state": (
                "non_ascii"
                if any(byte > 0x7F for byte in raw)
                else "unterminated"
            ),
            "terminator": None,
            "payload_bytes": None,
        }
    payload = raw[
        APPEARANCE_OVERRIDE_LABEL_TOKEN_OFFSET:terminator
    ]
    try:
        text = payload.decode("ascii")
    except UnicodeDecodeError:
        if field is not None:
            _fail(
                f"{APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE}[{index}] declares a "
                f"label_token although its payload is not ASCII"
            )
        return None, {
            "state": "non_ascii",
            "terminator": terminator,
            "payload_bytes": len(payload),
        }
    if field is None:
        _fail(
            f"{APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE}[{index}] has a "
            f"NUL-terminated ASCII token but no label_token field"
        )
    width = terminator - APPEARANCE_OVERRIDE_LABEL_TOKEN_OFFSET + 1
    expected = {
        "width": width,
        "raw_hex": raw[
            APPEARANCE_OVERRIDE_LABEL_TOKEN_OFFSET:terminator + 1
        ].hex(),
        "value": text,
        "evidence": "VERIFIED",
    }
    for key, value in expected.items():
        if field.get(key) != value:
            _fail(
                f"{APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE}[{index}] label_token "
                f"{key} is {field.get(key)!r}, expected {value!r} for the save "
                f"window bytes"
            )
    if field.get("encoding") != APPEARANCE_OPTION_ITEM_NAME_ENCODING:
        _fail(
            f"{APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE}[{index}] label_token "
            f"encoding is {field.get('encoding')!r}, expected "
            f"{APPEARANCE_OPTION_ITEM_NAME_ENCODING!r}"
        )
    return field, {
        "state": "empty" if not payload else "ascii_terminated",
        "terminator": terminator,
        "payload_bytes": len(payload),
    }


def _control_target_payload(record: Dict[str, Any]) -> Dict[str, Any]:
    """Describes one referenced control pair without deriving any name."""
    key, override = _validated_control_record(record)
    raw = _record_bytes(record)
    return {
        "persistent_key": key["value"],
        "override_index": override["value"],
        "branch_kind": (
            APPEARANCE_BRANCH_INLINE_SAME_INDEX
            if override["value"] == 0
            else APPEARANCE_BRANCH_OVERRIDE_LABEL
        ),
        "numeric_field_offsets": {
            "persistent_key": f"0x{APPEARANCE_CONTROL_KEY_OFFSET:02X}",
            "override_index": f"0x{APPEARANCE_CONTROL_OVERRIDE_OFFSET:02X}",
        },
        "canonical_window_bytes": APPEARANCE_CONTROL_BYTES,
        "row_stride_bytes": APPEARANCE_CONTROL_STRIDE,
        "alias_rule": (
            "the 8 control bytes are the same bytes as option row [index-1] "
            "+0x34..+0x3B; they are an alias, never a second allocation"
        ),
        "zero_override_semantics": (
            "override_index 0 is the native branch that reuses the inline "
            "same-index name; it is never a reference to label row 0"
        ),
        "asset_name_domain": False,
        "override_label_is_asset_name": False,
        "raw_hex": raw.hex(),
    }


def _override_label_target_payload(record: Dict[str, Any]) -> Dict[str, Any]:
    """Describes one referenced override-label row without claiming a name."""
    index = _u32(record.get("source_index"), "label source_index")
    field, expectation = _validated_label_token_field(record)
    if field is not None:
        token_payload: Dict[str, Any] = {
            "value": field.get("value"),
            "width_bytes": field["width"],
            "raw_hex": field["raw_hex"],
            "nul_offset_bytes": expectation["terminator"],
            "evidence": field["evidence"],
            "status": "decoded",
        }
    else:
        token_payload = {
            "value": None,
            "width_bytes": None,
            "raw_hex": _record_bytes(record).hex(),
            "nul_offset_bytes": None,
            "evidence": "UNKNOWN",
            "status": expectation["state"],
        }
    return {
        "label_token": token_payload,
        "label_token_decoded": field is not None,
        "label_token_state": expectation["state"],
        "save_window_bytes": APPEARANCE_OVERRIDE_LABEL_BYTES,
        "row_stride_bytes": APPEARANCE_OVERRIDE_LABEL_STRIDE,
        "native_scan_length_bound": (
            "UNBOUNDED: no captured operand bounds the NUL scan, so only the "
            "32-byte save window is decoded"
        ),
        "source_token_domain": True,
        "label_token_is_asset_name": False,
        "resolver_terminal_identity": "UNKNOWN",
        "index": index,
    }


def _option_item_inline_token(record: Dict[str, Any]
                              ) -> Tuple[Optional[Dict[str, Any]], str]:
    """Returns the canonical inline item_name field and its decoded state."""
    field, state = _validated_option_item_name_field(record)
    if state == "ambiguous":
        _fail(
            f"option-item target {record.get('source_index')} has ambiguous "
            f"item_name fields"
        )
    if state is not None and state != "missing":
        _fail(
            f"option-item target {record.get('source_index')} item_name state "
            f"{state!r} is unsupported"
        )
    raw = _record_bytes(record)
    expectation = _option_item_name_expectation(raw)
    if field is None and expectation["terminator"] is not None:
        _fail(
            f"option-item target {record.get('source_index')} has a NUL inside "
            f"the name region but no canonical item_name field"
        )
    if field is None:
        return None, expectation["state"]
    if field["window_state"] not in APPEARANCE_OPTION_ITEM_NAME_STATES:
        _fail(
            f"option-item target {record.get('source_index')} item_name "
            f"window_state {field['window_state']!r} is not canonical"
        )
    if field.get("value") is None:
        return None, field["window_state"]
    return field, field["window_state"]


def _appearance_source_reference_consumption(
        records: List[Dict[str, Any]], pe: MiniPE,
        metadata: Optional[Dict[str, Any]]
        ) -> Dict[str, Any]:
    """Consumes the appearance module's real reference lists.

    ``resolved_source_references`` is accepted only after every owner field and
    every target row coordinate, size and byte content agree with the canonical
    records and the PE. ``unresolved_source_references`` is copied exactly as
    published, with its owner field re-validated; the manifest never derives an
    unresolved entry from a decoded index field of its own.
    """
    checks: Dict[str, Any] = {
        "resolved_declared": None,
        "resolved_validated": 0,
        "unresolved_declared": None,
        "unresolved_consumed": 0,
        "owner_fields_validated": 0,
        "target_coordinates_validated": 0,
        "target_record_bytes_verified": 0,
        "declared_counts_match": None,
    }
    result: Dict[str, Any] = {
        "metadata_path": "source_reference_closure.appearance_source",
        "resolved": [],
        "unresolved": [],
        "by_target_domain": {},
        "checks": checks,
        "status": "METADATA_ABSENT",
        "resolved_entries_derived_from_manifest": False,
        "unresolved_entries_derived_from_manifest": False,
        "reason": (
            "no source_reference_closure.appearance_source metadata in the "
            "input; no resolved or unresolved reference list is asserted"
        ),
    }
    if metadata is None:
        return result

    resolved_raw = metadata.get("resolved_source_references")
    unresolved_raw = metadata.get("unresolved_source_references")
    if resolved_raw is not None and not isinstance(resolved_raw, list):
        _fail("appearance_source.resolved_source_references must be a list")
    if unresolved_raw is not None and not isinstance(unresolved_raw, list):
        _fail(
            "appearance_source.unresolved_source_references must be a list"
        )

    groups = _reference_record_groups(records)
    resolved: List[Dict[str, Any]] = []
    for entry in resolved_raw or []:
        if not isinstance(entry, dict):
            _fail("resolved_source_references entry is not an object")
        if entry.get("stage") != "resolved_source_record_edge":
            _fail("resolved source reference stage is not a resolved row edge")
        if entry.get("status") != "RESOLVED_TO_SOURCE_RECORD":
            _fail("resolved source reference status is not RESOLVED_TO_SOURCE_RECORD")
        owner_entity = entry.get("owner_entity_type")
        owner_index = entry.get("owner_source_index")
        owner_group = groups.get((owner_entity, owner_index))
        if owner_entity not in (
                APPEARANCE_ENTITY_TYPE, APPEARANCE_CONTROL_ENTITY_TYPE,
        ) or not owner_group or len(owner_group) != 1:
            _fail(
                f"resolved source reference owner {owner_entity}[{owner_index}] "
                f"is not one unique personnel_appearance or option-control record"
            )
        field, target_entity, table_va, stride = (
            _appearance_reference_owner_field(owner_group[0], entry)
        )
        checks["owner_fields_validated"] += 1
        if entry.get("target_source_index") is None:
            _fail("resolved source reference has no target_source_index")
        target_record, _target_raw = _appearance_reference_target(
            groups, pe, entry, target_entity, table_va, stride,
        )
        checks["target_coordinates_validated"] += 1
        checks["target_record_bytes_verified"] += 1
        if target_entity == APPEARANCE_VARIANT_ENTITY_TYPE:
            payload = _variant_target_payload(target_record)
        elif target_entity == APPEARANCE_OPTION_ITEM_ENTITY_TYPE:
            payload = _option_item_target_payload(target_record)
        elif target_entity == APPEARANCE_CONTROL_ENTITY_TYPE:
            payload = _control_target_payload(target_record)
        else:
            payload = _override_label_target_payload(target_record)
        resolved.append({
            "edge_id": (
                f"{target_entity}[{target_record['source_index']}]"
                f"<-{owner_entity}[{owner_group[0]['source_index']}]."
                f"{field['name']}@0x{field['offset']:04X}"
            ),
            "owner_entity_type": owner_entity,
            "owner_source_index": owner_group[0]["source_index"],
            "owner_raw_va": owner_group[0]["raw_va"],
            "owner_raw_offset": owner_group[0]["raw_offset"],
            "field_name": field["name"],
            "field_offset": field["offset"],
            "field_width": field["width"],
            "field_raw_hex": field["raw_hex"],
            "field_value": field["value"],
            "target_entity_type": target_entity,
            "target_source_index": target_record["source_index"],
            "target_table_va": f"0x{table_va:08X}",
            "target_stride_bytes": stride,
            "target_va_expression": f"0x{table_va:08X} + index * 0x{stride:X}",
            "target_raw_va": target_record["raw_va"],
            "target_raw_offset": target_record["raw_offset"],
            "target_raw_size": target_record["raw_size"],
            "target_record_fields": entry.get("target_record_fields"),
            "target_payload": payload,
            "consumer": entry.get("consumer"),
            "status": "RESOLVED_TO_SOURCE_RECORD_VALIDATED",
            "owner_field_validated": True,
            "target_coordinates_validated": True,
            "target_record_bytes_verified": True,
            "source_descriptor_asset_reference_emitted": False,
            "host_asset_claim": False,
            "runtime_claim": False,
        })
        checks["resolved_validated"] += 1

    unresolved: List[Dict[str, Any]] = []
    for entry in unresolved_raw or []:
        if not isinstance(entry, dict):
            _fail("unresolved_source_references entry is not an object")
        if not isinstance(entry.get("stage"), str):
            _fail("unresolved source reference has no stage")
        if entry.get("status") != "UNRESOLVED":
            _fail("unresolved source reference status is not UNRESOLVED")
        owner_entity = entry.get("owner_entity_type")
        owner_index = entry.get("owner_source_index")
        owner_group = groups.get((owner_entity, owner_index))
        if owner_entity not in (
                APPEARANCE_ENTITY_TYPE, APPEARANCE_CONTROL_ENTITY_TYPE,
        ) or not owner_group or len(owner_group) != 1:
            _fail(
                f"unresolved source reference owner {owner_entity}"
                f"[{owner_index}] is not one unique personnel_appearance or "
                f"option-control record"
            )
        field, _target_entity, _table_va, _stride = (
            _appearance_reference_owner_field(owner_group[0], entry)
        )
        copied = dict(entry)
        copied.update({
            "owner_field_validated": True,
            "selection_source": "source_reference_closure.appearance_source",
            "asset_name_derived": False,
            "host_mapping_emitted": False,
        })
        unresolved.append(copied)
        checks["unresolved_consumed"] += 1
    unresolved.sort(key=lambda entry: (
        entry.get("owner_source_index", -1),
        entry.get("field_offset", -1),
    ))

    declared_summary = metadata.get("summary")
    if isinstance(declared_summary, dict):
        declared_resolved = declared_summary.get(
            "resolved_source_reference_count")
        declared_unresolved = declared_summary.get(
            "unresolved_source_reference_count")
        if type(declared_resolved) is int:
            if resolved_raw is None:
                _fail(
                    "appearance_source declares a resolved source-reference "
                    "count but publishes no resolved_source_references list"
                )
            if declared_resolved != len(resolved_raw):
                _fail(
                    f"appearance_source declares {declared_resolved} resolved "
                    f"references but publishes {len(resolved_raw)}"
                )
            checks["resolved_declared"] = declared_resolved
        if type(declared_unresolved) is int:
            if unresolved_raw is None:
                _fail(
                    "appearance_source declares an unresolved source-reference "
                    "count but publishes no unresolved_source_references list"
                )
            if declared_unresolved != len(unresolved_raw):
                _fail(
                    f"appearance_source declares {declared_unresolved} "
                    f"unresolved references but publishes {len(unresolved_raw)}"
                )
            checks["unresolved_declared"] = declared_unresolved

    if resolved_raw is None:
        status = "MISSING_RESOLVED_SOURCE_REFERENCES"
        reason = (
            "appearance_source publishes no resolved_source_references list, "
            "so the +0x14C variant, option-slot item, control-pair and "
            "override-label linkage is not consumed and no resolved count is "
            "asserted; supplied unresolved entries are copied as published and "
            "are never re-derived"
        )
    else:
        status = "CONSUMED_FROM_APPEARANCE_SOURCE"
        reason = (
            "resolved_source_references and unresolved_source_references were "
            "consumed from appearance_source after owner field and target "
            "coordinate/byte validation; each option-slot reference also "
            "validates its same-index control pair, and a non-zero control "
            "override resolves its own label-row target"
        )

    by_target: Dict[str, int] = {}
    for edge in resolved:
        by_target[edge["target_entity_type"]] = (
            by_target.get(edge["target_entity_type"], 0) + 1
        )
    checks["declared_counts_match"] = (
        checks["resolved_declared"] in (None, len(resolved))
        and checks["unresolved_declared"] in (None, len(unresolved))
    )
    result.update({
        "resolved": resolved,
        "unresolved": unresolved,
        "by_target_domain": dict(sorted(by_target.items())),
        "status": status,
        "resolved_entries_derived_from_manifest": False,
        "unresolved_entries_derived_from_manifest": False,
        "reason": reason,
    })
    return result


def _branch_target_geometry(branch_kind: str
                            ) -> Tuple[str, int, int]:
    """Returns the target entity/table geometry of one option-name branch."""
    if branch_kind == APPEARANCE_BRANCH_INLINE_SAME_INDEX:
        return (
            APPEARANCE_OPTION_ITEM_ENTITY_TYPE,
            APPEARANCE_SLOT_NAME_TABLE_VA,
            APPEARANCE_SLOT_NAME_STRIDE,
        )
    if branch_kind == APPEARANCE_BRANCH_OVERRIDE_LABEL:
        return (
            APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE,
            APPEARANCE_OPTION_OVERRIDE_NAME_TABLE_VA,
            APPEARANCE_OVERRIDE_LABEL_STRIDE,
        )
    _fail(f"unsupported option-name branch kind {branch_kind!r}")


def _branch_target_resolution(
        groups: Dict[Tuple[str, int], List[Dict[str, Any]]], pe: MiniPE,
        entry: Dict[str, Any], target_entity: str, table_va: int, stride: int
        ) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]], str]:
    """Validates one branch target row and its decoded token.

    Returns (record, decoded_field, state). An index whose row was never
    emitted stays absent: the published coordinates are checked against the
    consumer expression and the PE translation, and no record is fabricated.
    """
    index = entry.get("target_source_index")
    if type(index) is not int:
        _fail("option-name branch target_source_index is not an integer")
    group = groups.get((target_entity, index))
    if group is not None and len(group) != 1:
        _fail(
            f"option-name branch target {target_entity}[{index}] has "
            f"{len(group)} canonical records, not one"
        )
    if group is None:
        expected_va = table_va + index * stride
        published_va = entry.get("target_raw_va")
        if published_va is not None:
            if _parse_hex(
                    published_va,
                    "option-name branch target_raw_va") != expected_va:
                _fail(
                    f"option-name branch target {target_entity}[{index}] "
                    f"target_raw_va does not match 0x{table_va:08X} + index * "
                    f"0x{stride:X}"
                )
            if entry.get("target_raw_offset") != (
                    pe.va_to_file_offset(expected_va)):
                _fail(
                    f"option-name branch target {target_entity}[{index}] "
                    f"target_raw_offset does not match the PE translation of "
                    f"0x{expected_va:08X}"
                )
        elif entry.get("target_raw_offset") is not None:
            _fail(
                f"option-name branch target {target_entity}[{index}] has no "
                f"target_raw_va but declares a file offset"
            )
        if entry.get("target_raw_size") is not None:
            _fail(
                f"option-name branch target {target_entity}[{index}] was never "
                f"emitted but declares target_raw_size"
            )
        return None, None, "target_row_not_emitted"
    record, _raw = _appearance_reference_target(
        groups, pe, entry, target_entity, table_va, stride,
    )
    if target_entity == APPEARANCE_OPTION_ITEM_ENTITY_TYPE:
        field, state = _option_item_inline_token(record)
    else:
        field, expectation = _validated_label_token_field(record)
        state = expectation["state"]
    return record, field, state


def _validate_branch_selection(
        groups: Dict[Tuple[str, int], List[Dict[str, Any]]], pe: MiniPE,
        control_index: int, control_record: Dict[str, Any],
        entry: Dict[str, Any]
        ) -> Dict[str, Any]:
    """Re-validates one published branch selection against the source bytes.

    The condition is the real +0x04 override DWORD of the control row. A zero
    override selects the inline name of the same descriptor index (never label
    row 0); a non-zero override selects the label row of that value. The
    published status must match what the target row and token actually decode
    to, so an unknown, unterminated or non-ASCII token can never be RESOLVED.
    """
    _key, override = _validated_control_record(control_record)
    value = override["value"]
    expected = {
        "owner_entity_type": APPEARANCE_CONTROL_ENTITY_TYPE,
        "owner_source_index": control_index,
        "owner_raw_va": control_record["raw_va"],
        "owner_raw_offset": control_record["raw_offset"],
        "condition_field_name": "override_index",
        "condition_field_offset": APPEARANCE_CONTROL_OVERRIDE_OFFSET,
        "condition_field_width": 4,
        "condition_field_raw_hex": override["raw_hex"],
        "condition_value_u32": value,
    }
    for key, expected_value in expected.items():
        if entry.get(key) != expected_value:
            _fail(
                f"option-name branch selection {key} is {entry.get(key)!r}, "
                f"expected {expected_value!r} for control[{control_index}]"
            )
    branch_kind = (
        APPEARANCE_BRANCH_INLINE_SAME_INDEX if value == 0
        else APPEARANCE_BRANCH_OVERRIDE_LABEL
    )
    if entry.get("branch_kind") != branch_kind:
        _fail(
            f"option-name branch selection branch_kind is "
            f"{entry.get('branch_kind')!r}, expected {branch_kind!r} for "
            f"override_index {value}"
        )
    if branch_kind == APPEARANCE_BRANCH_INLINE_SAME_INDEX:
        if entry.get("target_entity_type") != APPEARANCE_OPTION_ITEM_ENTITY_TYPE:
            _fail(
                "a zero override selects the inline name of the same descriptor "
                "index, not an override-label row"
            )
        if entry.get("target_source_index") != control_index:
            _fail(
                "a zero override branch must target the inline name of the same "
                "descriptor index; label row 0 is never implied"
            )
        if entry.get("target_field_name") != (
                APPEARANCE_BRANCH_TARGET_FIELD_INLINE):
            _fail(
                f"a zero override branch targets item_name, not "
                f"{entry.get('target_field_name')!r}"
            )
    else:
        if entry.get("target_entity_type") != (
                APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE):
            _fail(
                "a non-zero override selects a row of the 0x00B66B10 label "
                "table"
            )
        if entry.get("target_source_index") != value:
            _fail(
                "a non-zero override branch target must be the override value"
            )
        if entry.get("target_field_name") != (
                APPEARANCE_BRANCH_TARGET_FIELD_LABEL):
            _fail(
                f"a non-zero override branch targets label_token, not "
                f"{entry.get('target_field_name')!r}"
            )
    target_entity, table_va, stride = _branch_target_geometry(branch_kind)
    record, decoded_field, token_state = _branch_target_resolution(
        groups, pe, entry, target_entity, table_va, stride,
    )
    published_status = entry.get("status")
    if published_status not in (
            APPEARANCE_BRANCH_RESOLVED, APPEARANCE_BRANCH_UNRESOLVED):
        _fail(
            f"option-name branch selection status {published_status!r} is not "
            f"RESOLVED_TO_SOURCE_RECORD or UNRESOLVED"
        )
    reason = entry.get("reason")
    if published_status == APPEARANCE_BRANCH_RESOLVED:
        if record is None or decoded_field is None:
            _fail(
                f"control[{control_index}] branch {branch_kind} claims "
                f"RESOLVED_TO_SOURCE_RECORD but its target token is not decoded "
                f"(state {token_state!r})"
            )
        if reason is not None:
            _fail(
                f"control[{control_index}] resolved branch must not carry a "
                f"failure reason"
            )
    else:
        if not isinstance(reason, str) or not reason:
            _fail(
                f"control[{control_index}] unresolved branch must publish its "
                f"reason"
            )
        if record is not None and decoded_field is not None:
            _fail(
                f"control[{control_index}] declares UNRESOLVED although its "
                f"target token is decoded"
            )
    return {
        "owner_entity_type": APPEARANCE_CONTROL_ENTITY_TYPE,
        "owner_source_index": control_index,
        "owner_raw_va": control_record["raw_va"],
        "owner_raw_offset": control_record["raw_offset"],
        "condition_field_name": "override_index",
        "condition_field_offset": APPEARANCE_CONTROL_OVERRIDE_OFFSET,
        "condition_field_width": 4,
        "condition_field_raw_hex": override["raw_hex"],
        "condition_value_u32": value,
        "branch_kind": branch_kind,
        "target_entity_type": target_entity,
        "target_source_index": entry["target_source_index"],
        "target_raw_va": entry.get("target_raw_va"),
        "target_raw_offset": entry.get("target_raw_offset"),
        "target_raw_size": entry.get("target_raw_size"),
        "target_field_name": entry.get("target_field_name"),
        "status": published_status,
        "reason": reason,
        "consumer_validation": "VALIDATED_SOURCE_BRANCH",
        "condition_matches_control_override_field": True,
        "target_record_emitted": record is not None,
        "target_field_decoded": decoded_field is not None,
        "target_field_state": token_state,
        "decoded_target_value": (
            decoded_field.get("value") if decoded_field is not None else None
        ),
        "inline_same_index_is_not_label_zero": (
            branch_kind == APPEARANCE_BRANCH_INLINE_SAME_INDEX
        ),
        "asset_name_derived": False,
        "target_token_is_asset_name": False,
        "resolver_terminal_identity": "UNKNOWN",
    }


def _appearance_option_branch_consumption(
        records: List[Dict[str, Any]], pe: MiniPE,
        metadata: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Consumes and independently validates the option-name branch metadata.

    One entry per emitted control row is required. Every condition field, target
    coordinate/size and PE byte is re-checked, and the published status must
    agree with the actual target token decode; a missing entry is published as
    an explicit UNRESOLVED branch rather than derived from an observed count.
    """
    groups = _reference_record_groups(records)
    control_records: Dict[int, Dict[str, Any]] = {}
    for group in _iter_record_groups(
            records, APPEARANCE_CONTROL_ENTITY_TYPE):
        if len(group) != 1:
            _fail(
                "duplicate personnel_appearance_option_control records for "
                f"index {group[0].get('source_index')}"
            )
        _validated_control_record(group[0])
        control_records[group[0]["source_index"]] = group[0]

    checks: Dict[str, Any] = {
        "control_rows_validated": len(control_records),
        "branch_entries_validated": 0,
        "branch_entries_resolved": 0,
        "branch_entries_unresolved": 0,
        "inline_branch_count": 0,
        "label_branch_count": 0,
        "unpublished_control_rows": 0,
        "target_rows_verified_against_records_and_pe": 0,
        "declared_unresolved_count": None,
        "declared_counts_match": None,
    }
    result: Dict[str, Any] = {
        "metadata_path": (
            "source_reference_closure.appearance_source."
            "option_name_branch_selections"
        ),
        "status": "METADATA_ABSENT",
        "scope": "source_control_window_and_inline_or_label_token_only",
        "control_record_count": len(control_records),
        "branch_selection_count": 0,
        "resolved_branch_count": 0,
        "unresolved_branch_count": 0,
        "branch_kind_counts": {},
        "branches": [],
        "checks": checks,
        "closed": False,
        "resolver_terminal_identity": "UNKNOWN",
        "reason": (
            "no source_reference_closure.appearance_source metadata in the "
            "input; the option-name branch set is UNKNOWN and no branch is "
            "derived from observed control records"
        ),
    }
    if metadata is None:
        return result

    raw_branches = metadata.get("option_name_branch_selections")
    if not isinstance(raw_branches, list):
        result.update({
            "status": "MISSING_BRANCH_SELECTIONS_LIST",
            "reason": (
                "appearance_source is present but publishes no "
                "option_name_branch_selections list; every emitted control row "
                "keeps an explicit UNRESOLVED branch and no edge is derived"
            ),
        })
        for index in sorted(control_records):
            checks["unpublished_control_rows"] += 1
            result["branches"].append({
                "owner_entity_type": APPEARANCE_CONTROL_ENTITY_TYPE,
                "owner_source_index": index,
                "owner_raw_va": control_records[index]["raw_va"],
                "owner_raw_offset": control_records[index]["raw_offset"],
                "condition_field_name": "override_index",
                "condition_field_offset": APPEARANCE_CONTROL_OVERRIDE_OFFSET,
                "condition_field_width": 4,
                "condition_field_raw_hex": None,
                "condition_value_u32": None,
                "branch_kind": None,
                "target_entity_type": None,
                "target_source_index": None,
                "target_raw_va": None,
                "target_raw_offset": None,
                "target_raw_size": None,
                "target_field_name": None,
                "status": APPEARANCE_BRANCH_UNRESOLVED,
                "reason": "branch_selection_not_published",
                "consumer_validation": "UNRESOLVED",
                "target_record_emitted": False,
                "target_field_decoded": False,
                "decoded_target_value": None,
            })
        result["unresolved_branch_count"] = len(result["branches"])
        return result

    published: Dict[int, Dict[str, Any]] = {}
    for entry in raw_branches:
        if not isinstance(entry, dict):
            _fail("option_name_branch_selections entry is not an object")
        owner_index = entry.get("owner_source_index")
        if type(owner_index) is not int:
            _fail(
                "option_name_branch_selections entry has no integer "
                "owner_source_index"
            )
        if owner_index in published:
            _fail(
                f"duplicate option_name_branch_selections entry for control "
                f"index {owner_index}"
            )
        published[owner_index] = entry
    unknown_owners = sorted(set(published) - set(control_records))
    if unknown_owners:
        _fail(
            "option_name_branch_selections references control indices with no "
            "emitted record: " + ", ".join(str(index) for index in unknown_owners)
        )

    branches: List[Dict[str, Any]] = []
    for index in sorted(control_records):
        control = control_records[index]
        entry = published.get(index)
        if entry is None:
            checks["unpublished_control_rows"] += 1
            branches.append({
                "owner_entity_type": APPEARANCE_CONTROL_ENTITY_TYPE,
                "owner_source_index": index,
                "owner_raw_va": control["raw_va"],
                "owner_raw_offset": control["raw_offset"],
                "condition_field_name": "override_index",
                "condition_field_offset": APPEARANCE_CONTROL_OVERRIDE_OFFSET,
                "condition_field_width": 4,
                "condition_field_raw_hex": None,
                "condition_value_u32": None,
                "branch_kind": None,
                "target_entity_type": None,
                "target_source_index": None,
                "target_raw_va": None,
                "target_raw_offset": None,
                "target_raw_size": None,
                "target_field_name": None,
                "status": APPEARANCE_BRANCH_UNRESOLVED,
                "reason": "branch_selection_not_published",
                "consumer_validation": "UNRESOLVED",
                "target_record_emitted": False,
                "target_field_decoded": False,
                "decoded_target_value": None,
            })
            continue
        branch = _validate_branch_selection(
            groups, pe, index, control, entry,
        )
        checks["branch_entries_validated"] += 1
        checks["target_rows_verified_against_records_and_pe"] += (
            1 if branch["target_record_emitted"] else 0
        )
        if branch["branch_kind"] == APPEARANCE_BRANCH_INLINE_SAME_INDEX:
            checks["inline_branch_count"] += 1
        else:
            checks["label_branch_count"] += 1
        if branch["status"] == APPEARANCE_BRANCH_RESOLVED:
            checks["branch_entries_resolved"] += 1
        else:
            checks["branch_entries_unresolved"] += 1
        branches.append(branch)

    kind_counts: Dict[str, int] = {}
    for branch in branches:
        kind = branch["branch_kind"] or "unpublished"
        kind_counts[kind] = kind_counts.get(kind, 0) + 1
    unresolved_count = sum(
        1 for branch in branches
        if branch["status"] == APPEARANCE_BRANCH_UNRESOLVED
    )
    declared_summary = metadata.get("summary")
    if isinstance(declared_summary, dict):
        declared = declared_summary.get(
            "option_name_branch_unresolved_count")
        if type(declared) is int:
            if declared != unresolved_count:
                _fail(
                    f"appearance_source declares {declared} unresolved "
                    f"option-name branches but {unresolved_count} were "
                    f"validated"
                )
            checks["declared_unresolved_count"] = declared
        checks["declared_counts_match"] = (
            checks["declared_unresolved_count"] in (None, unresolved_count)
        )
    else:
        checks["declared_counts_match"] = None
    status = "CONSUMED_FROM_APPEARANCE_SOURCE"
    result.update({
        "status": status,
        "branches": branches,
        "branch_selection_count": len(raw_branches),
        "resolved_branch_count": sum(
            1 for branch in branches
            if branch["status"] == APPEARANCE_BRANCH_RESOLVED
        ),
        "unresolved_branch_count": unresolved_count,
        "branch_kind_counts": dict(sorted(kind_counts.items())),
        "reason": (
            "option_name_branch_selections were consumed from "
            "appearance_source after the control +0x04 condition, target "
            "coordinates/size, PE bytes and decoded target token were "
            "re-validated; zero overrides close through the inline same-index "
            "token and are never label row 0"
        ),
    })
    result["closed"] = bool(
        status == "CONSUMED_FROM_APPEARANCE_SOURCE"
        and unresolved_count == 0
        and len(branches) == len(control_records)
        and checks["unpublished_control_rows"] == 0
    )
    return result


def _control_alias_consumption(
        records: List[Dict[str, Any]], pe: MiniPE,
        metadata: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Re-checks the control/option byte alias published per control row.

    Control row ``i`` occupies the same 8 bytes as option row ``i-1``
    +0x34..+0x3B, so the alias is a byte-identity check between two emitted
    windows, not a second footprint algorithm. An absent predecessor row is
    NOT_COMPARABLE and never a failure.
    """
    control_records: Dict[int, Dict[str, Any]] = {}
    for group in _iter_record_groups(
            records, APPEARANCE_CONTROL_ENTITY_TYPE):
        if len(group) != 1:
            _fail(
                "duplicate personnel_appearance_option_control records for "
                f"index {group[0].get('source_index')}"
            )
        control_records[group[0]["source_index"]] = group[0]
    option_records: Dict[int, Dict[str, Any]] = {}
    for group in _iter_record_groups(
            records, APPEARANCE_OPTION_ITEM_ENTITY_TYPE):
        if len(group) != 1:
            _fail(
                "duplicate personnel_appearance_option_item records for "
                f"index {group[0].get('source_index')}"
            )
        option_records[group[0]["source_index"]] = group[0]

    result: Dict[str, Any] = {
        "metadata_path": (
            "source_reference_closure.appearance_source.control_alias_checks"
        ),
        "status": "METADATA_ABSENT",
        "control_record_count": len(control_records),
        "checks": [],
        "counts": {
            "total": 0,
            "equal": 0,
            "different": 0,
            "not_comparable": 0,
            "declared_count_match": None,
        },
        "alias_rule": (
            "control[i] raw 8 bytes == option[i-1] raw[0x34:0x3C]; part of the "
            "same window, not a second allocation"
        ),
        "reason": (
            "no source_reference_closure.appearance_source metadata in the "
            "input; no alias check is asserted"
        ),
    }
    if metadata is None:
        return result
    raw_checks = metadata.get("control_alias_checks")
    if not isinstance(raw_checks, list):
        result.update({
            "status": "MISSING_CONTROL_ALIAS_CHECKS_LIST",
            "reason": (
                "appearance_source is present but publishes no "
                "control_alias_checks list"
            ),
        })
        return result

    entries: List[Dict[str, Any]] = []
    seen: set = set()
    for entry in raw_checks:
        if not isinstance(entry, dict):
            _fail("control_alias_checks entry is not an object")
        index = entry.get("control_source_index")
        if type(index) is not int:
            _fail("control_alias_checks entry has no integer control index")
        if index in seen:
            _fail(
                f"duplicate control_alias_checks entry for control index {index}"
            )
        if index not in control_records:
            _fail(
                f"control_alias_checks references control index {index} with no "
                f"emitted control record"
            )
        seen.add(index)
        control = control_records[index]
        control_raw = _record_bytes(control)
        expected = {
            "control_raw_va": control["raw_va"],
            "control_raw_offset": control["raw_offset"],
            "control_raw_hex": control_raw.hex(),
        }
        for key, expected_value in expected.items():
            if entry.get(key) != expected_value:
                _fail(
                    f"control_alias_checks[{index}] {key} is "
                    f"{entry.get(key)!r}, expected {expected_value!r}"
                )
        previous_index = entry.get("previous_option_source_index")
        if index == 0 or previous_index is None:
            if entry.get("status") != "NOT_COMPARABLE":
                _fail(
                    f"control_alias_checks[{index}] has no predecessor option "
                    f"row but status is {entry.get('status')!r}"
                )
            for key in (
                "previous_option_raw_va", "previous_option_raw_offset",
                "previous_option_slice_hex",
            ):
                if entry.get(key) is not None:
                    _fail(
                        f"control_alias_checks[{index}] {key} must be null when "
                        f"the predecessor row is not comparable"
                    )
            if entry.get("equal") is not None:
                _fail(
                    f"control_alias_checks[{index}] equal must be null when the "
                    f"predecessor row is not comparable"
                )
            consumed = dict(entry)
            consumed["consumer_validation"] = "NOT_COMPARABLE"
            entries.append(consumed)
            continue
        if previous_index != index - 1:
            _fail(
                f"control_alias_checks[{index}] predecessor option index "
                f"{previous_index} is not index-1"
            )
        previous = option_records.get(previous_index)
        if previous is None:
            if entry.get("status") != "NOT_COMPARABLE":
                _fail(
                    f"control_alias_checks[{index}] names option[{previous_index}] "
                    f"which was not emitted, but status is "
                    f"{entry.get('status')!r}"
                )
            consumed = dict(entry)
            consumed["consumer_validation"] = "NOT_COMPARABLE"
            entries.append(consumed)
            continue
        previous_raw = _record_bytes(previous)
        tail_offset = APPEARANCE_CONTROL_STRIDE - APPEARANCE_CONTROL_BYTES
        slice_hex = previous_raw[
            tail_offset:tail_offset + APPEARANCE_CONTROL_BYTES
        ].hex()
        expected = {
            "previous_option_raw_va": previous["raw_va"],
            "previous_option_raw_offset": previous["raw_offset"],
            "previous_option_slice_hex": slice_hex,
        }
        for key, expected_value in expected.items():
            if entry.get(key) != expected_value:
                _fail(
                    f"control_alias_checks[{index}] {key} is "
                    f"{entry.get(key)!r}, expected {expected_value!r}"
                )
        equal = control_raw == previous_raw[0x34:0x3C]
        if entry.get("equal") is not equal:
            _fail(
                f"control_alias_checks[{index}] equal is "
                f"{entry.get('equal')!r} but the emitted bytes are "
                f"{'equal' if equal else 'different'}"
            )
        expected_status = "EQUAL" if equal else "DIFFERENT"
        if entry.get("status") != expected_status:
            _fail(
                f"control_alias_checks[{index}] status is "
                f"{entry.get('status')!r}, expected {expected_status}"
            )
        consumed = dict(entry)
        consumed["consumer_validation"] = "BYTE_IDENTITY_CHECKED"
        entries.append(consumed)

    missing = sorted(set(control_records) - seen)
    counts = {
        "total": len(entries),
        "equal": sum(1 for entry in entries if entry["status"] == "EQUAL"),
        "different": sum(
            1 for entry in entries if entry["status"] == "DIFFERENT"),
        "not_comparable": sum(
            1 for entry in entries if entry["status"] == "NOT_COMPARABLE"),
        "unchecked_control_rows": missing,
    }
    declared_summary = metadata.get("summary")
    if isinstance(declared_summary, dict):
        declared = declared_summary.get("control_alias_check_count")
        if type(declared) is int:
            if declared != len(entries):
                _fail(
                    f"appearance_source declares {declared} control alias checks "
                    f"but publishes {len(entries)}"
                )
            counts["declared_count_match"] = True
    result.update({
        "status": "CONSUMED_FROM_APPEARANCE_SOURCE",
        "checks": entries,
        "counts": counts,
        "reason": (
            "control_alias_checks were consumed after each check was re-run "
            "against the emitted control and option row bytes; missing "
            "predecessor rows stay NOT_COMPARABLE"
        ),
    })
    return result


def _variant_parameter_ranges(resolved_edges: List[Dict[str, Any]]
                              ) -> Dict[str, Any]:
    """Summarises the numeric variant parameters of referenced rows only."""
    rows = [
        edge["target_payload"] for edge in resolved_edges
        if edge["target_entity_type"] == APPEARANCE_VARIANT_ENTITY_TYPE
    ]
    fields: Dict[str, Any] = {}
    for name, _offset, _encoding in APPEARANCE_VARIANT_PARAMETER_FIELDS:
        values = [
            row.get(name) for row in rows
            if type(row.get(name)) in (int, float)
            and row.get(name) is not None
        ]
        distinct = sorted(set(values))
        fields[name] = {
            "observed_count": len(values),
            "min": min(values) if values else None,
            "max": max(values) if values else None,
            "distinct_values": distinct[:64],
            "distinct_values_truncated": len(distinct) > 64,
        }
    return {
        "referenced_variant_row_count": len(rows),
        "fields": fields,
        "note": (
            "observed across referenced variant rows only; these are numeric/"
            "behavioural parameters, not an asset-name domain, and the counts "
            "are not a table capacity or a domain enumeration"
        ),
    }


def _appearance_unclosed_dependencies(
        branch_consumption: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Lists what is still open after the control/label consumption.

    The source control byte and its inline/label token branches are one axis;
    the resolver terminal identity, the attachment-search identity and the
    host/installation/runtime axes are separate and stay explicit here.
    """
    if branch_consumption["status"] == "METADATA_ABSENT":
        branch_status = "UNKNOWN"
        branch_detail = (
            "the option-name branch metadata was absent, so no control-to-token "
            "branch is asserted"
        )
    elif branch_consumption["closed"]:
        branch_status = "CLOSED"
        branch_detail = (
            "every emitted control row resolves through the inline same-index "
            "token when its +0x04 override is zero, and through its own "
            "0x00B66B10 label row when it is non-zero; a zero override is never "
            "label row 0"
        )
    else:
        branch_status = "PARTIAL"
        branch_detail = (
            f"{branch_consumption['unresolved_branch_count']} of "
            f"{branch_consumption['branch_selection_count']} published "
            f"option-name branches remain UNRESOLVED"
        )
    return [
        {
            "dependency": "appearance_option_name_branch_tokens",
            "status": branch_status,
            "detail": branch_detail,
        },
        {
            "dependency": "appearance_option_name_resolver_identity",
            "status": "UNRESOLVED",
            "detail": (
                "both resolver mechanisms are consumed from "
                "source_reference_closure.appearance_source."
                "option_name_resolvers: the inline renderer resolves through "
                "0x00696640 (CALL at 0x006AAD6A), a bool membership over the "
                "this+0x94 map with a .mdr key and a .txt fallback at "
                "0x00696C90, and the FUN_006A5670 label path resolves through "
                "0x006948E0 (CALL at 0x006A571A, with its fallback at 0x006A57F5 "
                "calling the same function), an int32 from the this+0x64 map at "
                "node+0x28 with the meubipede->bip01 key rewrite. The container "
                "writers are consumed too: inline_renderer_resolver."
                "runtime_container.writer_provenance carries the FUN_00695430 -> "
                "FUN_00698FC0 insert chain on [0x00D774B4]+0x54, and "
                "label_path_resolver.runtime_container.writer_provenance "
                "carries FUN_006948E0 -> FUN_00698D20, which stores the "
                "incremented [0x00DC00F0] counter at node+0x28 on the same "
                "registry, so who writes the two containers is no longer "
                "UNKNOWN. That is a positive source path, not an identity: the "
                "archive/loose-file enumerator's internals and the .brz "
                "container format behind the +0x94 keys, the value the +0x64 "
                "map holds for a given token at runtime, the 0x15C-stride "
                "array's runtime count and element domain, and whether a hit "
                "selects a model asset remain UNKNOWN, so a resolved inline or "
                "label token is a source token, not a proven terminal resource "
                "name"
            ),
        },
        {
            "dependency": "attachment_search_identity",
            "status": "UNRESOLVED",
            "detail": (
                "the headgear/chinstrap/optional-headset windows (and the same "
                "storage-holster label family) are lookup labels passed through "
                "the runtime-id resolver; an attachment interpretation is "
                "UNPROVEN. The search consumer is static: FUN_006A5670 "
                "binary-searches the "
                "array at [param_3+0x10]+0x144/+0x148, deriving the element "
                "count by shifting the byte span right by 2 and multiplying the "
                "low 32 bits by 0x6FD0EB67 (87^-1 mod 2^32, 87 dwords per "
                "0x15C-byte row); that product equals the count only when the "
                "pre-shift span is non-negative and an exact multiple of 348, "
                "and it compares candidate+0x04 against the resolved id. The "
                "array source is consumed from label_path_resolver."
                "binary_search_consumer.source_provenance: the 0x00BAA5F4 "
                "owner installed by FUN_00693E80 zeroes +0x144/+0x148/+0x14C, "
                "its +0x54 slot is FUN_0061E250, which resizes +0x144 and "
                "drives each 0x15C record's vtable slot +4 "
                "(0x00528F60 -> 0x00528D80), and 0x00528D80 mints record+0x04 "
                "through FUN_006948E0 on the same [0x00D774B4]+0x54 registry "
                "and record+0x08 from a second string (0 when empty); the "
                "0x006A854C path of FUN_00642DF0 stores big+0x9C. The "
                "record+0x04 id and the resolver's flag-0 probe result "
                "therefore come from the same function and container, "
                "which is a positive source path and not a numeric-equality "
                "proof of one id domain; the array's runtime count and element "
                "domain and whether a hit selects a model asset are still not "
                "decoded, so these labels are never treated as model asset names"
            ),
        },
        {
            "dependency": "appearance_option_item_physical_origin",
            "status": "UNKNOWN",
            "detail": (
                "0x00B61A4C is a consumer name-field origin; the capture reports "
                "a record start 8 bytes earlier at 0x00B61A44 (exactly the "
                "control pair), and the 0x3C window extends 8 bytes past such a "
                "record, so ownership of +0x2F..+0x3B is not established"
            ),
        },
        {
            "dependency": "appearance_override_label_save_window",
            "status": "UNKNOWN",
            "detail": (
                "the native label scan has no captured length bound; only a "
                "32-byte save window is read, so a decoded label token is only "
                "the NUL-terminated prefix inside that window"
            ),
        },
        {
            "dependency": "source_table_capacity",
            "status": "UNKNOWN",
            "detail": (
                "no native capacity is established for the variant, option-item, "
                "control, override-label, body-name or appearance row sets; "
                "observed envelopes and referenced index sets are not capacities"
            ),
        },
        {
            "dependency": "asset_installation_existence",
            "status": "UNCHECKED",
            "detail": (
                "the manifest never checks whether any referenced asset is "
                "installed or materialised"
            ),
        },
        {
            "dependency": "host_title_mapping",
            "status": "UNRESOLVED",
            "detail": (
                "no host title, row, Material or runtime slot is mapped or "
                "chosen"
            ),
        },
        {
            "dependency": "runtime_readiness",
            "status": "UNPROVEN",
            "detail": (
                "no runtime state, loader activation or in-game resolution is "
                "asserted"
            ),
        },
    ]


def _evidence_counts(references: List[Dict[str, Any]]) -> Dict[str, int]:
    return dict(sorted(Counter(
        reference["source_field"].get("evidence", "UNKNOWN")
        for reference in references
    ).items()))


# ---------------------------------------------------------------------------
# Document assembly
# ---------------------------------------------------------------------------

def _domain_entry(domain: str, status: str, reference_count: int,
                  extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    meta = DOMAIN_META[domain]
    entry = {
        "domain": domain,
        "status": status,
        "source_entity": meta["source_entity"],
        "source_fields_present": status == "parsed",
        "source_fields_used": list(meta["source_fields"]),
        "consumer_rule": meta["consumer_rule"],
        "evidence_refs": list(meta["evidence_refs"]),
        "scope": meta["scope"],
        "reference_count": reference_count,
    }
    if extra:
        entry.update(extra)
    return entry


def _count_by(items: List[Dict[str, Any]], key: str) -> Dict[str, int]:
    return dict(sorted(Counter(item[key] for item in items).items()))


def _validate_declared_input_counts(
        metadata: Optional[Dict[str, Any]], records: List[Dict[str, Any]],
        resolved_refs: List[Dict[str, Any]],
        unresolved_refs: List[Dict[str, Any]],
        branch_consumption: Dict[str, Any]) -> Dict[str, Any]:
    """Checks every declared new-entity count against the real lists.

    The counts are only checked when the appearance module declares them; a
    declared value that disagrees with the emitted records or the validated
    branch list is an error, never a silently preferred number.
    """
    control_rows = sum(
        1 for record in records
        if record.get("entity_type") == APPEARANCE_CONTROL_ENTITY_TYPE
    )
    label_rows = sum(
        1 for record in records
        if record.get("entity_type") == APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE
    )
    by_target = Counter(
        edge["target_entity_type"] for edge in resolved_refs)
    unresolved_by_target = Counter(
        edge.get("target_entity_type") for edge in unresolved_refs)
    expected = {
        "control_record_count": control_rows,
        "override_label_record_count": label_rows,
        "control_reference_count": by_target.get(
            APPEARANCE_CONTROL_ENTITY_TYPE, 0),
        "override_label_reference_count": by_target.get(
            APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE, 0),
        "control_reference_descriptor_count": (
            by_target.get(APPEARANCE_CONTROL_ENTITY_TYPE, 0)
            + unresolved_by_target.get(APPEARANCE_CONTROL_ENTITY_TYPE, 0)
        ),
        "override_label_reference_descriptor_count": (
            by_target.get(APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE, 0)
            + unresolved_by_target.get(
                APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE, 0)
        ),
        "option_name_branch_selection_count": (
            branch_consumption["branch_selection_count"]
        ),
        "option_name_branch_unresolved_count": (
            branch_consumption["unresolved_branch_count"]
        ),
    }
    result: Dict[str, Any] = {
        "status": "METADATA_ABSENT",
        "checked": {},
        "mismatches": [],
    }
    if metadata is None:
        return result
    summary = metadata.get("summary")
    if not isinstance(summary, dict):
        result["status"] = "SUMMARY_ABSENT"
        return result
    mismatches: List[str] = []
    checked: Dict[str, int] = {}
    for key, actual in expected.items():
        declared = summary.get(key)
        if declared is None:
            continue
        if type(declared) is not int:
            _fail(
                f"appearance_source summary {key} is {declared!r}, not an "
                f"integer"
            )
        if declared != actual:
            mismatches.append(
                f"{key}: declared {declared} actual {actual}"
            )
        checked[key] = declared
    if mismatches:
        _fail(
            "appearance_source summary counts disagree with the emitted records "
            "and validated lists: " + "; ".join(mismatches)
        )
    result.update({
        "status": "DECLARED_COUNTS_MATCH",
        "checked": checked,
    })
    return result


def build_document(artifact_path: Path, exe_path: Path) -> Dict[str, Any]:
    artifact = _load_json(artifact_path)
    if artifact.get("schema") != SOURCE_FIELDS_SCHEMA:
        _fail(
            f"source-fields schema must be {SOURCE_FIELDS_SCHEMA!r}, got "
            f"{artifact.get('schema')!r}"
        )
    if artifact.get("source_title") != "CMBS":
        _fail(
            f"this tool is scoped to CMBS source fields, got "
            f"{artifact.get('source_title')!r}"
        )
    records = artifact.get("records")
    if not isinstance(records, list) or not records:
        _fail("source-fields artifact has no records")

    pe = MiniPE(str(exe_path))
    identity = _validate_source_binary(artifact, pe, exe_path)

    vehicle_refs = _vehicle_references(records, pe)
    primary_name_refs = _primary_name_references(records, pe)
    primary_resource_refs = _primary_resource_references(records, pe)
    ammo_refs = _ammo_model_references(records, pe)
    smallarm_name_refs = _smallarm_name_references(records, pe)
    appearance_metadata = _appearance_metadata_from_artifact(artifact)
    appearance_refs = _appearance_references(records, pe)
    option_item_refs = _appearance_option_item_references(records, pe)
    appearance_edges, body_edges, appearance_edge_status = (
        _appearance_index_edges(records, pe, appearance_metadata)
    )
    body_refs = _body_name_references(
        records, pe, body_edges,
        appearance_edge_status["status"],
    )
    reference_consumption = _appearance_source_reference_consumption(
        records, pe, appearance_metadata,
    )
    resolved_source_refs = reference_consumption["resolved"]
    unresolved_source_refs = reference_consumption["unresolved"]
    branch_consumption = _appearance_option_branch_consumption(
        records, pe, appearance_metadata,
    )
    alias_consumption = _control_alias_consumption(
        records, pe, appearance_metadata,
    )
    resolver_mechanism = _option_name_resolver_mechanism(
        appearance_metadata,
    )
    declared_count_checks = _validate_declared_input_counts(
        appearance_metadata, records, resolved_source_refs,
        unresolved_source_refs, branch_consumption,
    )
    variant_parameter_ranges = _variant_parameter_ranges(resolved_source_refs)
    unclosed_dependencies = _appearance_unclosed_dependencies(
        branch_consumption)
    option_item_rows = sum(
        1 for record in records
        if record.get("entity_type") == APPEARANCE_OPTION_ITEM_ENTITY_TYPE
    )
    variant_rows = sum(
        1 for record in records
        if record.get("entity_type") == APPEARANCE_VARIANT_ENTITY_TYPE
    )
    control_rows = sum(
        1 for record in records
        if record.get("entity_type") == APPEARANCE_CONTROL_ENTITY_TYPE
    )
    override_label_rows = sum(
        1 for record in records
        if record.get("entity_type") == APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE
    )
    option_item_inbound = [
        edge for edge in resolved_source_refs
        if edge["target_entity_type"] == APPEARANCE_OPTION_ITEM_ENTITY_TYPE
    ]
    variant_inbound = [
        edge for edge in resolved_source_refs
        if edge["target_entity_type"] == APPEARANCE_VARIANT_ENTITY_TYPE
    ]
    references = (
        vehicle_refs + primary_name_refs + primary_resource_refs + ammo_refs
        + smallarm_name_refs + appearance_refs + body_refs + option_item_refs
    )

    present_entities = {record.get("entity_type") for record in records}
    domain_entries: List[Dict[str, Any]] = []
    for domain, refs, entity, extras in (
        ("vehicle_model_token", vehicle_refs, "vehicle", {}),
        ("smallarm_model_name", smallarm_name_refs, SMALLARM_ENTITY_TYPE, {}),
        ("primary_name_view", primary_name_refs, "primary", {}),
        ("primary_resource_view", primary_resource_refs, "primary", {}),
        ("ammo_model_view", ammo_refs, "ammo", {}),
        (
            "appearance_prefix", appearance_refs, APPEARANCE_ENTITY_TYPE,
            {
                "index_edges": appearance_edges,
                "index_edge_count": len(appearance_edges),
                "resolved_source_reference_ids": [
                    edge["edge_id"] for edge in resolved_source_refs
                ],
                "resolved_source_reference_count": len(resolved_source_refs),
                "resolved_source_reference_by_target_domain":
                    reference_consumption["by_target_domain"],
                "unresolved_source_references": unresolved_source_refs,
                "unresolved_source_reference_count": len(unresolved_source_refs),
                "source_reference_consumption": {
                    "metadata_path": reference_consumption["metadata_path"],
                    "status": reference_consumption["status"],
                    "reason": reference_consumption["reason"],
                    "checks": reference_consumption["checks"],
                },
                "referenced_source_domains": [
                    {
                        "table": "appearance_variant",
                        "entity_type": APPEARANCE_VARIANT_ENTITY_TYPE,
                        "target_table_va": (
                            f"0x{APPEARANCE_VARIANT_TABLE_VA:08X}"
                        ),
                        "target_stride_bytes": APPEARANCE_VARIANT_STRIDE,
                        "rows_read": variant_rows,
                        "observed_index_envelope": {
                            "reader_observed_window_count": (
                                APPEARANCE_VARIANT_OBSERVED_WINDOW_COUNT
                            ),
                            "semantics": (
                                "observed capture window, not a table capacity"
                            ),
                        },
                        "resolved_inbound_reference_count": len(variant_inbound),
                        "status": "PARSED_SOURCE_DOMAIN",
                        "asset_name_domain": False,
                        "note": (
                            "the four decoded fields are numeric/behavioural "
                            "parameters; only the source linkage is validated"
                        ),
                    },
                    {
                        "table": "option_item_name",
                        "entity_type": APPEARANCE_OPTION_ITEM_ENTITY_TYPE,
                        "target_table_va": (
                            f"0x{APPEARANCE_SLOT_NAME_TABLE_VA:08X}"
                        ),
                        "target_stride_bytes": APPEARANCE_SLOT_NAME_STRIDE,
                        "rows_read": option_item_rows,
                        "observed_index_envelope": {
                            "max_index": (
                                APPEARANCE_OPTION_ITEM_OBSERVED_INDEX_MAX
                            ),
                            "semantics": (
                                "observed capture envelope, not a table capacity"
                            ),
                        },
                        "row_base_status": (
                            "consumer_name_field_origin_not_physical_record_origin"
                        ),
                        "resolved_inbound_reference_count": len(
                            option_item_inbound),
                        "status": "PARSED_SOURCE_DOMAIN",
                        "source_token_domain": True,
                        "host_asset_name_domain": False,
                        "note": (
                            "the inline name token is available for the "
                            "FUN_006AAC60 consumer and the FUN_006A5670 zero-"
                            "override branch; non-zero overrides resolve their "
                            "own label row and the resolver terminal identity "
                            "stays UNRESOLVED"
                        ),
                    },
                    {
                        "table": "appearance_option_control",
                        "entity_type": APPEARANCE_CONTROL_ENTITY_TYPE,
                        "target_table_va": (
                            f"0x{APPEARANCE_CONTROL_BASE:08X}"
                        ),
                        "target_stride_bytes": APPEARANCE_CONTROL_STRIDE,
                        "canonical_window_bytes": APPEARANCE_CONTROL_BYTES,
                        "rows_read": control_rows,
                        "resolved_inbound_reference_count": (
                            reference_consumption["by_target_domain"].get(
                                APPEARANCE_CONTROL_ENTITY_TYPE, 0)
                        ),
                        "status": "PARSED_SOURCE_DOMAIN",
                        "asset_name_domain": False,
                        "note": (
                            "the +0x00 key and +0x04 override condition of the "
                            "same descriptor index; the bytes alias the "
                            "preceding option window's +0x34..+0x3B tail"
                        ),
                    },
                    {
                        "table": "appearance_override_label",
                        "entity_type": APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE,
                        "target_table_va": (
                            f"0x{APPEARANCE_OPTION_OVERRIDE_NAME_TABLE_VA:08X}"
                        ),
                        "target_stride_bytes": (
                            APPEARANCE_OVERRIDE_LABEL_STRIDE
                        ),
                        "save_window_bytes": APPEARANCE_OVERRIDE_LABEL_BYTES,
                        "rows_read": override_label_rows,
                        "resolved_inbound_reference_count": (
                            reference_consumption["by_target_domain"].get(
                                APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE, 0)
                        ),
                        "status": "PARSED_SOURCE_DOMAIN",
                        "source_token_domain": True,
                        "asset_name_domain": False,
                        "note": (
                            "only non-zero override values held by emitted "
                            "control rows are read; a save window without a "
                            "NUL-terminated ASCII token stays UNKNOWN"
                        ),
                    },
                ],
                "expected_source_geometry": {
                    "base_va": f"0x{APPEARANCE_PREFIX_BASE:08X}",
                    "stride_bytes": APPEARANCE_PREFIX_STRIDE,
                    "prefix_bytes": APPEARANCE_PREFIX_BYTES,
                    "string_bytes": APPEARANCE_STRING_BYTES,
                    "string_offsets": [
                        f"0x{offset:03X}"
                        for _name, offset, _width, _evidence
                        in APPEARANCE_STRING_FIELDS
                    ],
                },
            },
        ),
        (
            "body_name", body_refs, BODY_NAME_ENTITY_TYPE,
            {
                "inbound_edges": body_edges,
                "inbound_edge_count": len(body_edges),
                "borrowed_tail": {
                    "offset": BODY_NAME_BORROWED_TAIL_OFFSET,
                    "width": BODY_NAME_BORROWED_TAIL_BYTES,
                    "physical_origin": "UNKNOWN",
                    "is_field": False,
                },
                "expected_source_geometry": {
                    "base_va": f"0x{BODY_NAME_BASE:08X}",
                    "stride_bytes": BODY_NAME_STRIDE,
                    "payload_bytes": BODY_NAME_PAYLOAD_BYTES,
                    "stem_bytes": BODY_NAME_STEM_BYTES,
                    "suffix_bytes": BODY_NAME_SUFFIX_BYTES,
                    "trailing_bytes": BODY_NAME_BORROWED_TAIL_BYTES,
                    "trailing_bytes_status": (
                        "borrowed bytes, physical ownership UNKNOWN, not a field"
                    ),
                },
            },
        ),
        (
            "appearance_option_item_name", option_item_refs,
            APPEARANCE_OPTION_ITEM_ENTITY_TYPE,
            {
                "resolved_inbound_reference_ids": [
                    edge["edge_id"] for edge in option_item_inbound
                ],
                "resolved_inbound_reference_count": len(option_item_inbound),
                "inline_name_consumer": {
                    "function_entry": "0x006AAC60",
                    "index_scaling": "item_index * 0x3C",
                    "name_sites": (
                        "0x006AAD37 LEA EDX,[ECX+0xb61a4c]; 0x006AAD42.."
                        "0x006AAD47 byte scan to the NUL; 0x006AAD50 CALL "
                        "0x00462270 copies the inline name; 0x006AAD6A CALL "
                        "0x00696640 resolves it"
                    ),
                },
                "name_override_view": _appearance_override_view(
                    branch_consumption, alias_consumption,
                    control_rows, override_label_rows,
                    resolver_mechanism,
                ),
                "source_label_branch_consumption": {
                    key: value
                    for key, value in branch_consumption.items()
                    if key != "branches"
                },
                "control_alias_consumption": {
                    key: value
                    for key, value in alias_consumption.items()
                    if key != "checks"
                },
                "control_record_count": control_rows,
                "override_label_record_count": override_label_rows,
                "gate_bytes": {
                    "offset": f"0x{APPEARANCE_OPTION_ITEM_GATE_OFFSET:02X}",
                    "count": APPEARANCE_OPTION_ITEM_GATE_COUNT,
                    "offsets": [
                        f"0x{offset:02X}"
                        for offset in range(
                            APPEARANCE_OPTION_ITEM_GATE_OFFSET,
                            APPEARANCE_OPTION_ITEM_GATE_OFFSET
                            + APPEARANCE_OPTION_ITEM_GATE_COUNT,
                        )
                    ],
                    "are_name_bytes": False,
                    "note": (
                        "flag bytes compared by FUN_006AAC60; they are decoded "
                        "separately and never treated as part of the name"
                    ),
                },
                "unknown_spans": [
                    {
                        "offset": (
                            f"0x{APPEARANCE_OPTION_ITEM_TRAILING_OFFSET:02X}"
                        ),
                        "width": APPEARANCE_OPTION_ITEM_TRAILING_BYTES,
                        "physical_origin": "UNKNOWN",
                        "note": (
                            "not read by FUN_006AAC60; may belong to the "
                            "neighbouring descriptor record"
                        ),
                    },
                ],
                "name_region": {
                    "offset": "0x00",
                    "width": APPEARANCE_OPTION_ITEM_NAME_REGION_BYTES,
                    "decoded_only_when_nul_inside": True,
                    "note": (
                        "a row whose first NUL falls inside this region yields "
                        "the inline name; any other row keeps the whole region "
                        "as an UNKNOWN span"
                    ),
                },
                "expected_source_geometry": {
                    "base_va": f"0x{APPEARANCE_SLOT_NAME_TABLE_VA:08X}",
                    "stride_bytes": APPEARANCE_SLOT_NAME_STRIDE,
                    "row_bytes": APPEARANCE_OPTION_ITEM_ROW_BYTES,
                    "name_region_bytes": (
                        APPEARANCE_OPTION_ITEM_NAME_REGION_BYTES
                    ),
                    "gate_offset": (
                        f"0x{APPEARANCE_OPTION_ITEM_GATE_OFFSET:02X}"
                    ),
                    "gate_count": APPEARANCE_OPTION_ITEM_GATE_COUNT,
                    "trailing_offset": (
                        f"0x{APPEARANCE_OPTION_ITEM_TRAILING_OFFSET:02X}"
                    ),
                    "trailing_bytes": APPEARANCE_OPTION_ITEM_TRAILING_BYTES,
                },
                "observed_index_envelope": {
                    "max_index": APPEARANCE_OPTION_ITEM_OBSERVED_INDEX_MAX,
                    "semantics": (
                        "observed capture envelope, not a table capacity"
                    ),
                },
                "row_base_status": (
                    "consumer_name_field_origin_not_physical_record_origin"
                ),
                "physical_origin": "UNKNOWN",
                "host_asset_name_domain": False,
                "final_resource_name_asserted": False,
                "remaining_dependencies": [
                    dependency for dependency in unclosed_dependencies
                    if dependency["dependency"] in (
                        "appearance_option_name_branch_tokens",
                        "appearance_option_name_resolver_identity",
                    )
                ],
            },
        ),
    ):
        status = "parsed" if entity in present_entities else "no_source_records"
        domain_extras = {
            "status_counts": _count_by(refs, "status"),
            "evidence_counts": _evidence_counts(refs),
        }
        domain_extras.update(extras)
        domain_entries.append(_domain_entry(
            domain, status, len(refs), domain_extras,
        ))

    by_domain = _count_by(references, "domain")
    by_status = _count_by(references, "status")
    parsed_present = [
        entry["domain"] for entry in domain_entries
        if entry["status"] == "parsed"
    ]
    selection_unknown = (
        appearance_edge_status["status"] !=
        "VALIDATED_FROM_SOURCE_REFERENCE_CLOSURE"
    )
    missing_parsed = [
        domain for domain in G11_DOMAINS if domain not in parsed_present
    ]
    consumption_incomplete = (
        reference_consumption["status"] != "CONSUMED_FROM_APPEARANCE_SOURCE"
    )
    source_blocking_dependencies = [
        dependency for dependency in unclosed_dependencies
        if dependency["dependency"] in SOURCE_CLOSURE_BLOCKING_DEPENDENCIES
        and dependency["status"] != "CLOSED"
    ]
    source_closure_incomplete = bool(source_blocking_dependencies)
    g11_partial = bool(
        missing_parsed or unresolved_source_refs or selection_unknown
        or consumption_incomplete or source_closure_incomplete
    )
    g11_reason_parts = []
    if missing_parsed:
        g11_reason_parts.append(
            "domains without source records: " + ", ".join(missing_parsed)
        )
    if selection_unknown:
        g11_reason_parts.append(
            "appearance selection/index edges UNKNOWN (no validated "
            "source_reference_closure metadata)"
        )
    if consumption_incomplete:
        g11_reason_parts.append(
            "appearance resolved source-reference list not consumed "
            f"({reference_consumption['status']})"
        )
    if unresolved_source_refs:
        g11_reason_parts.append(
            f"{len(unresolved_source_refs)} appearance source references remain "
            f"UNRESOLVED as published by source_appearance_records.py"
        )
    if source_closure_incomplete:
        branch_axis = (
            "UNKNOWN" if branch_consumption["status"] == "METADATA_ABSENT"
            else ("CLOSED" if branch_consumption["closed"] else "PARTIAL")
        )
        g11_reason_parts.append(
            "source name-resolution dependency open: "
            + ", ".join(
                dependency["dependency"]
                for dependency in source_blocking_dependencies
            )
            + f"; the source-token branch axis is {branch_axis} and even a "
              f"closed branch only fixes the control byte plus inline/label "
              f"token, not the terminal resolver, fallback or literal value"
        )
    g11_reason = (
        "; ".join(g11_reason_parts) if g11_reason_parts
        else "all seven source-reference domains are parsed, the appearance "
             "resolved reference edges validate owner/coordinate/byte "
             "agreement, and no unresolved source reference was published; "
             "this is still not a complete G11 source-asset closure claim"
    )

    limitations = [
        "References are source-side coordinates only. No host-title mapping, "
        "winner, installed-file check, extension/path construction, material "
        "alias, or runtime state is established.",
        "0x00AEC644, 0x00D47AE4, and 0x00AF052C are consumer-window bases; a "
        "window is not necessarily a complete physical record, and 1258 is "
        "an observed reader-index envelope rather than a capacity.",
        "Empty strings, non-ASCII bytes, missing/ambiguous source fields, and "
        "unterminated windows are distinct states; raw bytes are preserved "
        "for every state.",
        "Source-binary identity is established by PE geometry and exact "
        "parsed-record byte equality, not by a filename comparison, hash, or "
        "freeze.",
        "Each target window has its own canonical decoded/unknown span "
        "accounting. Window byte totals are not PE-unique byte totals: "
        "different source references may read the same window, and a decoded "
        "string may overlap the +0x20/+0x24 metadata fields; overlap_spans "
        "reports that overlap rather than hiding it.",
    ]
    if missing_parsed:
        limitations.append(
            "The following domains have no source records in the input: "
            + ", ".join(missing_parsed) + "."
        )
    if selection_unknown:
        limitations.append(
            "Appearance selection and index edges are UNKNOWN because no "
            "validated source_reference_closure.appearance_source metadata was "
            "available; no i+0 -> j or j+8 -> body edge was derived from record "
            "presence alone."
        )
    if unresolved_source_refs:
        limitations.append(
            f"{len(unresolved_source_refs)} appearance source references "
            f"published by source_appearance_records.py remain UNRESOLVED; "
            f"their stage/reason are copied verbatim and no asset path is "
            f"generated from those IDs."
        )
    if consumption_incomplete:
        limitations.append(
            "source_appearance_records.py published no resolved_source_references "
            "list, so the +0x14C variant, option-slot item, control-pair and "
            "override-label linkage is not consumed and no resolved reference "
            "count is asserted. The parsed records alone are not used to "
            "re-derive those references."
        )
    limitations.append(
        "The option-item inline name and the FUN_006A5670 override branch are "
        "source tokens. The control pair at 0x00B61A44 + index * 0x3C is parsed "
        "for each referenced descriptor index: a zero +0x04 override reuses the "
        "same-index inline name (never label row 0), and a non-zero override "
        "reads its own 0x00B66B10 stride-0x20 label row. The two paths use "
        "different resolvers, and both mechanisms are consumed from the source "
        "module's option_name_resolvers metadata: 0x00696640 for the inline "
        "renderer (CALL at 0x006AAD6A) is a bool membership over the this+0x94 "
        "map with a .mdr key and a .txt fallback at 0x00696C90, while 0x006948E0 "
        "for the label path (CALL at 0x006A571A, fallback CALL at 0x006A57F5) "
        "returns an int32 from the this+0x64 map at node+0x28 with the "
        "meubipede->bip01 key rewrite and a zero caller flag that disables "
        "insertion. What those maps hold at runtime and whether a hit selects a "
        "model asset stay UNKNOWN; both container insert chains and the 0x15C "
        "record source are consumed as provenance "
        "(runtime_container.writer_provenance, "
        "binary_search_consumer.source_provenance), so no writer is reported "
        "missing, and no source token is asserted to be the terminal resource "
        "name of a path; the +0x28..+0x2E gate bytes are not name bytes."
    )
    limitations.append(
        "The headgear/chinstrap/optional-headset windows are lookup labels passed "
        "through the runtime-id resolver, not model asset names; an attachment "
        "interpretation of them is UNPROVEN. FUN_006A5670 binary-searches the array "
        "at [param_3+0x10]+0x144/+0x148 with the 0x6FD0EB67 inverse-of-87 count "
        "derivation over 0x15C-byte rows, valid only for a non-negative pre-shift "
        "span that is an exact multiple of 348, and compares candidate+0x04 against "
        "the resolved id; the array's owner/record loader chain is consumed from "
        "binary_search_consumer.source_provenance, while the array's runtime count "
        "and element domain, the same storage-holster lookup family, and whether a "
        "hit selects a model asset are not established, and no attachment or model "
        "asset is selected."
    )
    limitations.append(
        "name_override_view_closed is a source-token statement only: it says "
        "the control byte and the inline/label token branch were consumed and "
        "validated, not that a resolver, fallback or literal produced a final "
        "resource name. The two resolver mechanisms are consumed, together with "
        "both container writer chains and the 0x15C record source, but their "
        "runtime key/value domains and the final asset identity stay UNKNOWN."
    )
    limitations.append(
        "The variant +0x14C rows are numeric/behavioural parameters (key, "
        "clamped modifier, switch kind, actor +0x2D4 copy); they are not an "
        "asset-name domain and no name, token, extension, path, alias or "
        "winner is derived from them."
    )
    if g11_partial:
        limitations.append(
            "G11 is PARTIAL / source-reference-domains-only; it is not a "
            "complete appearance or host mapping claim."
        )
    else:
        limitations.append(
            "All seven source-reference domains are parsed and the appearance "
            "resolved reference edges validate owner/coordinate/byte agreement "
            "only. This is not a complete G11 source-asset closure claim and "
            "does not prove runtime execution, asset installation, host "
            "mapping, or that every target record exists."
        )

    return {
        "schema": OUTPUT_SCHEMA,
        "generated_at": datetime.datetime.now(
            datetime.timezone.utc).isoformat(),
        "source_title": artifact.get("source_title"),
        "source_version": artifact.get("source_version"),
        "source_fields_input": str(artifact_path),
        "source_exe_input": str(exe_path),
        "source_binary_identity": identity,
        "g11_status": {
            "domain_total": len(G11_DOMAINS),
            "domains": list(G11_DOMAINS),
            "parsed_domains": parsed_present,
            "missing_domains": missing_parsed,
            "appearance_index_edge_status": appearance_edge_status["status"],
            "appearance_index_edge_reason": appearance_edge_status["reason"],
            "appearance_index_edge_count":
                appearance_edge_status["appearance_index_edge_count"],
            "body_name_edge_count":
                appearance_edge_status["body_name_edge_count"],
            "selected_appearance_indices":
                appearance_edge_status["selected_appearance_indices"],
            "selected_row_rules":
                appearance_edge_status["selected_row_rules"],
            "unresolved_source_reference_count": len(unresolved_source_refs),
            "resolved_source_reference_count": len(resolved_source_refs),
            "resolved_source_reference_by_target_domain":
                reference_consumption["by_target_domain"],
            "resolved_source_reference_legacy_count": (
                reference_consumption["by_target_domain"].get(
                    APPEARANCE_VARIANT_ENTITY_TYPE, 0)
                + reference_consumption["by_target_domain"].get(
                    APPEARANCE_OPTION_ITEM_ENTITY_TYPE, 0)
            ),
            "control_reference_count": (
                reference_consumption["by_target_domain"].get(
                    APPEARANCE_CONTROL_ENTITY_TYPE, 0)
            ),
            "override_label_reference_count": (
                reference_consumption["by_target_domain"].get(
                    APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE, 0)
            ),
            "source_reference_consumption_status":
                reference_consumption["status"],
            "source_reference_consumption_reason":
                reference_consumption["reason"],
            "source_reference_checks": reference_consumption["checks"],
            "source_closure_status": (
                "PARTIAL_UNRESOLVED_SOURCE_DEPENDENCY"
                if source_closure_incomplete
                else "SOURCE_NAME_RESOLUTION_CLOSED"
            ),
            "source_closure_scope": "source_name_resolution_only",
            "source_closure_blocking_dependencies": [
                dependency["dependency"]
                for dependency in source_blocking_dependencies
            ],
            "source_token_branch_closure_status": (
                "UNKNOWN" if branch_consumption["status"] == "METADATA_ABSENT"
                else ("CLOSED" if branch_consumption["closed"] else "PARTIAL")
            ),
            "source_token_branch_closure_scope": (
                "source control byte plus inline/label token only; not a "
                "resolver, fallback or literal terminal value"
            ),
            "option_name_resolver_mechanism_status":
                resolver_mechanism["status"],
            "option_name_resolver_mechanism_scope": (
                "return kind, runtime container offset, key "
                "construction/rewrite, the actual caller flags and both "
                "container writer chains, consumed from the source module's "
                "Listing-derived metadata; the maps' runtime key/value domains "
                "and the final asset identity stay UNKNOWN"
            ),
            "option_name_resolver_mechanism_checks":
                resolver_mechanism["checks"],
            "option_name_branch_selection_status":
                branch_consumption["status"],
            "option_name_branch_selection_count":
                branch_consumption["branch_selection_count"],
            "option_name_branch_resolved_count":
                branch_consumption["resolved_branch_count"],
            "option_name_branch_unresolved_count":
                branch_consumption["unresolved_branch_count"],
            "option_name_branch_kind_counts":
                branch_consumption["branch_kind_counts"],
            "appearance_option_control_record_count": control_rows,
            "appearance_override_label_record_count": override_label_rows,
            "control_alias_status": alias_consumption["status"],
            "control_alias_counts": alias_consumption["counts"],
            "declared_input_count_checks": declared_count_checks,
            "host_mapping_runtime_installation_gate_source_status": False,
            "unclosed_dependencies": unclosed_dependencies,
            "complete_claim": False,
            "status": (
                "PARTIAL" if g11_partial
                else "SOURCE_REFERENCE_DOMAINS_PARSED"
            ),
            "scope": "source_reference_domains_only",
            "reason": g11_reason,
        },
        "appearance_index_edges": appearance_edges,
        "body_name_edges": body_edges,
        "source_reference_consumption": {
            "metadata_path": reference_consumption["metadata_path"],
            "status": reference_consumption["status"],
            "reason": reference_consumption["reason"],
            "by_target_domain": reference_consumption["by_target_domain"],
            "resolved_entries_derived_from_manifest": False,
            "unresolved_entries_derived_from_manifest": False,
            "checks": reference_consumption["checks"],
        },
        "resolved_source_references": resolved_source_refs,
        "unresolved_source_references": unresolved_source_refs,
        "option_name_branch_selections": branch_consumption["branches"],
        "source_label_branch_consumption": {
            key: value
            for key, value in branch_consumption.items()
            if key != "branches"
        },
        "control_alias_checks": alias_consumption["checks"],
        "control_alias_consumption": {
            key: value
            for key, value in alias_consumption.items()
            if key != "checks"
        },
        "declared_input_count_checks": declared_count_checks,
        "appearance_variant_parameter_ranges": variant_parameter_ranges,
        "unclosed_dependencies": unclosed_dependencies,
        "domains": domain_entries,
        "references": references,
        "summary": {
            "references_total": len(references),
            "references_by_domain": by_domain,
            "references_by_status": by_status,
            "source_records_in_input": len(records),
            "source_entity_types_in_input": sorted(
                str(entity) for entity in present_entities
            ),
            "source_records_byte_verified": identity["checks"][
                "record_bytes_checked"
            ],
            "source_record_byte_mismatches": identity["checks"][
                "record_byte_mismatches"
            ],
            "target_windows_read": sum(
                1 for reference in references
                if reference["target"] is not None
                and reference["target"].get("raw_hex") is not None
            ),
            "target_windows_unreadable": by_status.get(
                "unreadable_target_window", 0
            ),
            "appearance_index_edge_count": len(appearance_edges),
            "body_name_edge_count": len(body_edges),
            "appearance_index_edge_status": appearance_edge_status["status"],
            "appearance_option_item_records_in_input": option_item_rows,
            "appearance_variant_records_in_input": variant_rows,
            "appearance_option_control_records_in_input": control_rows,
            "appearance_override_label_records_in_input": override_label_rows,
            "appearance_option_item_name_reference_count": len(
                option_item_refs),
            "resolved_source_reference_count": len(resolved_source_refs),
            "resolved_source_reference_by_target_domain":
                reference_consumption["by_target_domain"],
            "unresolved_source_reference_count": len(unresolved_source_refs),
            "source_reference_consumption_status":
                reference_consumption["status"],
            "resolved_source_reference_legacy_count": (
                reference_consumption["by_target_domain"].get(
                    APPEARANCE_VARIANT_ENTITY_TYPE, 0)
                + reference_consumption["by_target_domain"].get(
                    APPEARANCE_OPTION_ITEM_ENTITY_TYPE, 0)
            ),
            "control_reference_count": (
                reference_consumption["by_target_domain"].get(
                    APPEARANCE_CONTROL_ENTITY_TYPE, 0)
            ),
            "override_label_reference_count": (
                reference_consumption["by_target_domain"].get(
                    APPEARANCE_OVERRIDE_LABEL_ENTITY_TYPE, 0)
            ),
            "option_name_branch_selection_status":
                branch_consumption["status"],
            "option_name_branch_selection_count":
                branch_consumption["branch_selection_count"],
            "option_name_branch_resolved_count":
                branch_consumption["resolved_branch_count"],
            "option_name_branch_unresolved_count":
                branch_consumption["unresolved_branch_count"],
            "option_name_branch_kind_counts":
                branch_consumption["branch_kind_counts"],
            "control_alias_status": alias_consumption["status"],
            "control_alias_check_count": alias_consumption["counts"]["total"],
            "control_alias_equal_count": alias_consumption["counts"]["equal"],
            "control_alias_not_comparable_count":
                alias_consumption["counts"]["not_comparable"],
            "name_override_view_closed": bool(
                branch_consumption["closed"]),
            "option_name_resolver_mechanism_status":
                resolver_mechanism["status"],
            "option_name_resolver_mechanism_checks":
                resolver_mechanism["checks"],
            "runtime_ready": False,
        },
        "limitations": limitations,
        "runtime_ready": False,
        "host_mapping_emitted": False,
        "asset_existence_checked": False,
        "file_extension_or_path_appended": False,
        "material_alias_emitted": False,
        "winner_selected": False,
        "option_item_inline_name_is_final_resource_name": False,
        "override_label_token_is_asset_name": False,
        "name_override_view_closed": bool(branch_consumption["closed"]),
        "name_override_view_closed_scope": (
            "source control window and inline/label token only; the two resolver "
            "mechanisms (0x00696640 inline bool membership over this+0x94 with "
            ".mdr/.txt keys, 0x006948E0 label int32 over this+0x64) are consumed "
            "as mechanism together with their container writer provenance, while "
            "their runtime key/value domains and final asset identity stay "
            "UNKNOWN"
        ),
        "option_name_resolver_mechanism": resolver_mechanism,
        "asset_name_domain_emitted_for_variant": False,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source-fields", type=Path, required=True,
        help="canonical cmx2-aio-source-fields/v1 JSON artifact",
    )
    parser.add_argument(
        "--exe", type=Path, required=True,
        help="source CMBS PE whose geometry and record bytes are verified",
    )
    parser.add_argument(
        "--output", type=Path, required=True,
        help="isolated output path for the source-asset reference manifest",
    )
    args = parser.parse_args()

    output_path = args.output.resolve()
    if output_path in (args.source_fields.resolve(), args.exe.resolve()):
        parser.error(
            "--output must not overwrite the source-fields artifact or the "
            "source EXE"
        )

    document = build_document(args.source_fields, args.exe)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(document, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(json.dumps({
        "output": str(args.output),
        "g11_status": document["g11_status"]["status"],
        **document["summary"],
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
