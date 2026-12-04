#!/usr/bin/env python3
"""Convert CMBS smallarm rows into real CMSF2 smallarm-union rows.

Every requested D40 consumer slice names one source smallarm class.  For each
class this producer answers two separate questions:

* can the host native row be reused at every recorded consumer?  Identity
  (persistent token, name text, category text) is not equivalence; every
  recorded field must be equal at the consumer level, or translated by a
  proven title-local domain rule.  The model tag is a real field here: the
  host rows carry different stems, so a differing tag blocks a whole-row
  native reuse.
* otherwise emit a complete 0x1CC appended row for the smallarm table union,
  with a field-by-field translation record.

Typed title-local fields (never "learned" from paired rows):

* +0x040 is the ``Packet_Sound`` event id.  The getter in the
  ``Launcher``/``HeavyLauncher`` vtable slot +0x114 reads row+0x40 and both
  callers pass it as the ``Packet_Sound`` id (host 0x005BBF70 ->
  0x006004FD/0x005B35EF -> 0x006CAE60; source 0x005C2260 ->
  0x00607299/0x005B949F -> 0x006D31F0).  The id indexes the title-local
  0x54-stride sound-event registry (source 0x00D47AE4, bound 0x4E9; host
  0x00E24E24, bound 0x4EF).  Each registry row starts with its NUL event
  label, so a translation is a unique exact label match on the target
  registry -- not a guessed copy of the source integer.
  ``--aio-private-sound`` selects the AIO private identity instead: the cell
  carries ``aio_sound_private_id(source id)`` (base + source id, the same rule
  ``build_resource_manifest`` exports under), because this run ships that
  definition itself.  A zero source value stays zero; a source id outside the
  private range is a failure, never a fallback to a host index.  Without the
  flag the label-translation path above is unchanged.
* +0x04C is a shared small enum (0..3) read by the raw/predicate getters
  (source 0x005C1850/0x005C1880, host 0x005BB570/0x005BB5A0).  It is copied
  verbatim into a private row, and a native row must carry the same value.
* +0x034 is the armor/material chain id.  The paired counter consumer
  (source 0x005C2077..0x005C2093, host FUN_005BBD50 0x005BBD8C..0x005BBDA1)
  runs row+0x34 -> primary first DWORD -> secondary +0x18 != 0.  The field is
  title-local: the source number is written only when the host record chain
  reproduces every reviewed reader's bytes (primary first DWORD, secondary
  +0x00..+0x1F, tertiary +0x00..+0x13, the vehicle_row_crosswalk material
  rule); otherwise a unique equivalent host number inside the host's own
  defined material array is used.  The id domain is the static array
  definition (primary 85, secondary 25, tertiary 10, per title), never a scan
  that stops at the first unreadable chain and never the source count applied
  to the host.  A source id outside the array, an in-array record whose chain
  is malformed or unreadable, a missing host equivalent, an ambiguous host
  match, and a host scan that could not be completed are distinct statuses.  A
  chain with no equivalent rejects the class (``MATERIAL_ID_UNMAPPED``) instead
  of writing a foreign index or a fabricated zero.  The raw source value stays
  in ``source_head.material_id_raw`` and the binding evidence in
  ``material_binding``.
* +0x00C/+0x010/+0x014 are Name ordinals read by the name1/name2/category
  getters.  A private row binds every nonzero source ordinal through the
  prepared CMBS Name namespace (``--name-namespace``): an existing host
  ordinal is reused only when exactly one complete raw Name block matches,
  otherwise the prepared appended ordinal is written.  The raw source ordinal
  is never written as a host index, and a missing/conflicting namespace entry
  stays an explicit unresolved field instead of a silent zero.
* +0x178 is an index into the one shared 0x30 model-name-view table.  The
  shared union document (SharedViewPipeline) is the allocation authority:
  private rows take the union's real index and namespaced target stem.  The
  legacy 232/233 identities are never written.
* the Ammo list at +0x54 is resolved only through the unified Ammo crosswalk
  (``aio.ammo-crosswalk.v1``).  The crosswalk's final ``ammo_id_map`` is the
  only source of target Ammo ids; blocked or absent source ids stay
  unresolved instead of being approved by a local byte-identity rule.
* the +0x174 counter category uses the crosswalk's counter domain (exact
  Name text + flags + icon), never a numeric offset.  A native 0..37 target
  writes the native category; an appended private ``0x44000000|ordinal``
  target (status ``private_category_assigned``) writes that reference.  A
  nonzero category with no resolved target rejects the class
  (``COUNTER_CATEGORY_UNMAPPED``) instead of writing zero; the real source
  category stays in ``source_head`` so the next Ammo pass can emit the private
  category from this run's own demanded rows.

Model requirement is a property of the real consumers, not of an empty D40
list.  ``--station-class2-demand`` carries this run's explicit
``class_usages``: a class is downgraded only when every one of its usages is
the exact proven mounted-only consumer kind (currently
``station_class2_mounted``, whose class-2 constructor passes the vehicle as
owner and never reads +0x178), states ``required: false`` and carries both
its source smallarm ids and source vehicle ids.  D40/personnel, owner0,
unknown consumers, unproven ``*_mounted_*`` names, usages without real source
evidence, and a mix of one proven usage with any other usage all stay
required.  Same-tag usages merge with logical OR, so a mounted-only request
never downgrades a shared tag.  A mounted-only class with +0x178 == 0 still
emits the complete weapon row with the real zero, no tag view entry and no
asset.

Inputs are explicit: one or more closure documents (or explicit D40 ids or
explicit ``--require-class`` categories), the wave71 smallarm capture, the
optional equipment slice capture (``aio.cmbs.weapon-consumer-slices.v1`` works
here: it keeps the same ``memory_layout`` keys), the optional unified source
export (full ``personnel_weapon_definition_40`` fallback), the Ammo crosswalk,
the shared name-view union, the prepared Name namespace
(``--name-namespace``), the two executables, and the pack data target.  The
tool never selects a "newest" closure and never defaults to a pack directory.

One refused class does not abort the other requested classes: a class whose
source model tag has no declared shared-union row (or whose union row has no
namespaced stem/metadata) is emitted as a ``rejected_classes`` record with a
stable reason code, no union row index, no persist token and no D40 target, and
the remaining classes keep producing.  Nothing is inferred from a numeric
equality: a shared-union declaration is required before a tag index exists.

``--launcher-demand-out`` writes the typed launcher tag demand
(``aio.cmx2.launcher-tag-demand.v1``) from source fields only: each requested
source class's row +0x178, the source 0x30 tag row's stem and its three +0x20
dwords, plus the host-equal/legacy evidence when ``--host-exe`` is supplied.
``--launcher-demand-only`` produces exactly that document and nothing else, so
it needs no Ammo crosswalk, no shared union and no host row; it is the input
``materialize_cmbs_shared_model_views.py --launcher-demand`` consumes.  A row
whose tag row is unreadable or whose stem is empty/unsafe is listed in
``rejected_tags`` with the reason and never zero-padded.  A supported
mounted-only class whose +0x178 is zero is listed in ``tag_zero_entries`` (it
needs no tag view row and no asset); a required class with tag zero stays in
``rejected_tags`` and fails the full conversion.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[1]
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from parser_cmbs import MiniPE  # noqa: E402
from source_record_input import open_source_records  # noqa: E402
# The armor/material chain bases, strides and reviewed-reader spans are owned
# by the vehicle row converter.  Reuse them read-only so this producer applies
# the same consumer-closed equality rule instead of a second material profile.
from vehicle_row_crosswalk import (  # noqa: E402
    MATERIAL_EVIDENCE_READERS,
    MATERIAL_PRIMARY_COMPARED_BYTES,
    MATERIAL_PRIMARY_HOST,
    MATERIAL_PRIMARY_SOURCE,
    MATERIAL_PRIMARY_STRIDE,
    MATERIAL_SECONDARY_COMPARED_BYTES,
    MATERIAL_SECONDARY_INDEX_OFFSET,
    MATERIAL_SECONDARY_ROW_HOST,
    MATERIAL_SECONDARY_ROW_SOURCE,
    MATERIAL_SECONDARY_STRIDE,
    MATERIAL_TERTIARY_BYTE_HOST,
    MATERIAL_TERTIARY_BYTE_SOURCE,
    MATERIAL_TERTIARY_COMPARED_HEAD_BYTES,
    MATERIAL_TERTIARY_STRIDE,
)

CAPTURE_SCHEMA = "aio.cmx2.wave71.smallarm-rows.v1"
OUTPUT_SCHEMA = "aio.cmx2.smallarm-records.v1"
PACK_DATA_SCHEMA = "aio.cmx2.smallarm-union.v1"
CLOSURE_SCHEMA = "aio.cmx2.root-closure.v1"
CROSSWALK_SCHEMA = "aio.ammo-crosswalk.v1"
NAME_NAMESPACE_SCHEMA = "aio.cmbs.name-namespace.v1"
NAME_NAMESPACE_MATCH_BASIS = "COMPLETE_RAW_NAME_BLOCK_CRLF_NORMALIZED"
NAME_VIEW_UNION_SCHEMA = "aio.cmx2.name-view-union.v1"
NAME_VIEW_DECLARED_SCHEMA = "aio.cmx2.name-view-union-declared.v1"
NAME_VIEW_ROWS_SCHEMA = "aio.cmx2.personnel-name-view-union-rows.v1"
NAME_VIEW_WRAPPER_SCHEMA = "aio.cmx2.primary-model-view-union.v1"
LAUNCHER_TAG_MAPPING_SCHEMA = "aio.cmx2.launcher-tag-view-mapping.v1"
SOURCE_PROGRAM = "/cmbs_unpacked.exe"
HOST_PROGRAM = "/CM Shock Force 2.exe"
SOURCE_STRIDE = 0x2A4
HOST_STRIDE = 0x1CC
SOURCE_VIEW_ORIGIN = 0x20
HOST_ROW_LIMIT = 31          # native ids 1..30; emitters bound with CMP reg,0x1F
# Counter-category domains: the native 0x24 table ends at index 37; the Ammo
# producer appends private rows and writes 0x44000000|ordinal into Ammo+0x58.
NATIVE_COUNTER_CATEGORY_LIMIT = 0x26
PRIVATE_COUNTER_REFERENCE_BASE = 0x44000000
PRIVATE_COUNTER_REFERENCE_CAPACITY = 64
HOST_RECORD_BASE = 0xC12370  # physical row 0; consumer views start 0x20 later
PRIVATE_INDEX_MODE = "dense_native_tail"
IDENTITY_OFFSETS = ("0x004", "0x00C", "0x014")
TAG_STRIDE = 48
TAG_NAME_BYTES = 32
TAG_META_OFFSET = 0x20
TAG_ID_OFFSET = 0x2C
D40_CLASS_OFFSET = 0x18
D40_DIRECT_CLASS_LIMIT = 0x1B
D40_SLICE_STRIDE = 0x40

# D40 +0x18 is a source smallarm table index in 1..0x1A.  Value 0x1B is the
# emitter boundary and every larger value except 0x1C is resolved to class 0
# (no weapon) by the source consumers.  Value 0x1C is not a table row: it is a
# verified two-branch conditional selector.  Every source site that consumes
# the class field resolves it with the shared generator
# (FUN_00754480 advances the 18000/0x9069 state pair and returns a uniform
# [0,1) value in XMM0) and then computes
# ``class = 0x0F + (uniform < threshold)``, i.e. class 0x0F or class 0x10:
#   * FUN_005C4D40 @0x005C4D40 (the smallarm factory called from the D40
#     loader FUN_006AA820 @0x006AA9AD): threshold is 0.25, or
#     0.25 + (param_5 - 2) * 0.05 when the caller parameter is < 5
#     (0x00BAEA18 = 0.25f, 0x00BAE8A8 = 0.05f).
#   * FUN_006BD420 @0x006BD6D3..0x006BD771 (inventory aggregation).
#   * FUN_006BD830 @0x006BDAC1..0x006BDAEE (weapon parameter consumer).
#   * FUN_0063AFE0 @0x0063B112..0x0063B13F (availability/category check).
# Each of those sites keeps the resolved row only when its consumer-view +0x15C
# byte and +0x04 dword are both zero; otherwise the class becomes 0 and the site
# skips.  The kind-1 listing path
# FUN_006BD100 (and FUN_0063AC30 / FUN_0063AE70) gates the class to < 0x1B and
# therefore excludes 0x1C entirely, which is why no KIND1_EMITTED personnel
# equipment row exists for this class in the source view.
#
# The host has no conditional class path: FUN_005BEA30 and the host D40 +0x18
# consumers treat the column as a direct union row index and have no 0x1C
# branch.  The port therefore installs BOTH branch rows (0x0F and 0x10) and
# writes the modal branch (0x0F, 75%) into the static column so the native
# construction/listing paths receive a real weapon; the conditional record
# below keeps the alternative branch and the exact native rule explicit.
# Runtime adapters re-create the per-site draw: HK-WPN-15A at the construction
# factory (with the caller quality step) and
# PersonnelEquipmentRegistry::ResolveConditionalConsumerClass at the three
# consumer counterparts (host FUN_006b5320 inventory, FUN_006b5680 weapon
# parameters, FUN_006338b0/FUN_00633c60 availability), which use the base
# threshold.  The host counterpart of FUN_00754480 is FUN_0074C2A0
# @0x0074C2A0 (same 18000/0x9069 state pair), and host FUN_005BEA30 itself
# contains no 0x1C branch.
D40_CONDITIONAL_CLASS_SELECTORS = {
    0x1C: {
        "branch_source_smallarm_ids": (0x0F, 0x10),
        "uniform_lt_threshold_branch": 0x10,
        "default_branch": 0x0F,
        "threshold": 0.25,
        "threshold_step": 0.05,
        "threshold_step_caller_bound": 5,
        "source_rng": {"function": "FUN_00754480", "address": "0x00754480",
                       "state": ["0x00D775A8", "0x00D774AC"]},
        "host_rng": {"function": "FUN_0074C2A0", "address": "0x0074C2A0",
                     "state": ["0x00E548B0", "0x00E549B0"]},
        "source_consumer_sites": [
            {"function": "FUN_005C4D40", "address": "0x005C4D40",
             "role": "smallarm factory (D40 loader FUN_006AA820 @0x006AA9AD)",
             "threshold": "0.25 + (caller_parameter - 2) * 0.05 when caller_parameter < 5"},
            {"function": "FUN_006BD420", "address": "0x006BD6D3..0x006BD771",
             "role": "inventory aggregation", "threshold": "0.25"},
            {"function": "FUN_006BD830", "address": "0x006BDAC1..0x006BDAEE",
             "role": "weapon parameter consumer", "threshold": "0.25"},
            {"function": "FUN_0063AFE0", "address": "0x0063B112..0x0063B13F",
             "role": "availability/category check", "threshold": "0.25"},
        ],
        "excluded_consumer_sites": [
            {"function": "FUN_006BD100", "role": "kind-1 listing", "gate": "class < 0x1B"},
            {"function": "FUN_0063AC30", "role": "kind-1 candidate scan", "gate": "class < 0x1B"},
            {"function": "FUN_0063AE70", "role": "kind-1 candidate scan", "gate": "class < 0x1B"},
        ],
        "row_gate": ("the resolved class is used only when its row +0x15C byte and "
                     "+0x04 dword are both zero and the class is nonzero"),
        "host_consumption": ("host FUN_005BEA30 and the other D40 +0x18 consumers have no 0x1C "
                             "branch; the static column carries the default branch row while both "
                             "branch rows are installed. The runtime adapters resolve a registered "
                             "selector with one host generator draw: HK-WPN-15A at the construction "
                             "factory (with the caller quality step) and "
                             "PersonnelEquipmentRegistry::ResolveConditionalConsumerClass at the "
                             "inventory/parameter/availability consumers (base threshold)"),
    },
}


def _conditional_class_spec(class_id: int) -> dict[str, Any] | None:
    """The verified conditional-class rule for a source class id, if any."""
    return D40_CONDITIONAL_CLASS_SELECTORS.get(class_id)

AMMO_LIST_OFFSET = 0x54
AMMO_SLOT_STRIDE = 0x0C
AMMO_SLOT_LIMIT = 0x18
STEP_BLOCK_OFFSET = 0x198
DEFAULT_PRIVATE_TOKEN_BASE = 0x100
SMALLARM_UNION_ENTRY_LIMIT = 0x7F  # InstallPersonnelSmallArmTableUnion refuses > 0x7F

# Material-id domain shared with the reviewed armor chain.  A smallarm row's
# +0x34 is an index into the primary/secondary/tertiary record tables that
# both titles consume; the numeric value is written only after the host chain
# reproduces the source chain over every reviewed reader's bytes.
#
# The element counts below are the *defined extents of the static arrays*, not a
# runtime capacity and not the first chain that happens to be unreadable:
#
#   primary 85 x 0x10: every record's +0x0C dword is the next material id and
#     the chain 0->1->...->84->0 closes in both executables.  A shorter array
#     would leave the last id's next pointer outside the array; a longer one
#     would overlap the next object, which is the separately code-referenced
#     station-class switch table at host 0x00B8FE44 / source 0x00B949E4
#     (base + 85*0x10).
#   secondary 25 x 0x24: the complete primary array's P field reaches 24
#     (a lower bound), and the next object begins at host 0x00ADDAF8 /
#     source 0x00A9C078 (base + 25*0x24; both are code-referenced table bases).
#   tertiary 10 x 0x1C: the complete secondary array's N field reaches 9
#     (a lower bound), and the next object begins at host 0x00A8AE00 /
#     source 0x00AF00C0 (base + 10*0x1C; the source float table is
#     code-referenced and the host pointer/word table is not a tertiary record).
#
# The two titles share the same counts here because the arrays are the same
# definition, but each title is traversed with its own geometry (its own bases
# and its own end anchors).  The host candidate search never uses the source
# count as its bound.
PRIMARY_MATERIAL_COUNT = 85
SECONDARY_MATERIAL_COUNT = 25
TERTIARY_MATERIAL_COUNT = 10
MATERIAL_PRIMARY_FIELD_OFFSET = 0x08  # consumer field base is the record's +0x08
MATERIAL_PRIMARY_NEXT_OFFSET = 0x0C   # next material id in the static definition
MATERIAL_IDENTITY_STATUS = "HOST_MATERIAL_CHAIN_IDENTITY_EQUAL"
MATERIAL_TRANSLATED_STATUS = "HOST_MATERIAL_CHAIN_UNIQUE_EQUIVALENT"
MATERIAL_SOURCE_NEGATIVE_STATUS = "SOURCE_MATERIAL_ID_NEGATIVE"
MATERIAL_SOURCE_OOB_STATUS = "SOURCE_MATERIAL_ID_OUT_OF_DEFINED_ARRAY"
MATERIAL_SOURCE_CHAIN_STATUS = "SOURCE_MATERIAL_CHAIN_UNREADABLE"
MATERIAL_ABSENT_STATUS = "HOST_MATERIAL_CHAIN_ABSENT"
MATERIAL_AMBIGUOUS_STATUS = "HOST_MATERIAL_CHAIN_AMBIGUOUS"
MATERIAL_HOST_UNPROVEN_STATUS = "HOST_MATERIAL_CHAIN_UNPROVEN"
MATERIAL_RESOLVED_STATUSES = frozenset({MATERIAL_IDENTITY_STATUS, MATERIAL_TRANSLATED_STATUS})
# Stable probe reasons, kept separate from the resolution status so a source
# id outside the defined array is never confused with an in-array record whose
# chain is malformed/unreadable.
MATERIAL_PROBE_NEGATIVE = "MATERIAL_ID_NEGATIVE"
MATERIAL_PROBE_ID_OUT_OF_ARRAY = "PRIMARY_ID_OUT_OF_DEFINED_ARRAY"
MATERIAL_PROBE_PRIMARY_UNREADABLE = "PRIMARY_RECORD_UNREADABLE"
MATERIAL_PROBE_PRIMARY_INDEX_OUT_OF_SECONDARY = "PRIMARY_INDEX_OUT_OF_SECONDARY_DEFINED_ARRAY"
MATERIAL_PROBE_SECONDARY_UNREADABLE = "SECONDARY_RECORD_UNREADABLE"
MATERIAL_PROBE_SECONDARY_INDEX_OUT_OF_TERTIARY = "SECONDARY_INDEX_OUT_OF_TERTIARY_DEFINED_ARRAY"
MATERIAL_PROBE_TERTIARY_UNREADABLE = "TERTIARY_RECORD_UNREADABLE"


@dataclass(frozen=True)
class MaterialTableGeometry:
    """One title's static material-table geometry and its boundary anchors."""

    title: str
    primary_field_base: int
    primary_record_base: int
    primary_stride: int
    primary_count: int
    primary_end: int
    primary_next_object: str
    secondary_base: int
    secondary_stride: int
    secondary_count: int
    secondary_end: int
    secondary_next_object: str
    tertiary_base: int
    tertiary_stride: int
    tertiary_count: int
    tertiary_end: int
    tertiary_next_object: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "primary": {
                "field_base": f"0x{self.primary_field_base:08X}",
                "record_base": f"0x{self.primary_record_base:08X}",
                "stride": self.primary_stride,
                "count": self.primary_count,
                "end": f"0x{self.primary_end:08X}",
                "next_object": self.primary_next_object,
            },
            "secondary": {
                "record_base": f"0x{self.secondary_base:08X}",
                "stride": self.secondary_stride,
                "count": self.secondary_count,
                "end": f"0x{self.secondary_end:08X}",
                "next_object": self.secondary_next_object,
            },
            "tertiary": {
                "record_base": f"0x{self.tertiary_base:08X}",
                "stride": self.tertiary_stride,
                "count": self.tertiary_count,
                "end": f"0x{self.tertiary_end:08X}",
                "next_object": self.tertiary_next_object,
            },
        }


SOURCE_MATERIAL_GEOMETRY = MaterialTableGeometry(
    title="CMBS source",
    primary_field_base=MATERIAL_PRIMARY_SOURCE,
    primary_record_base=MATERIAL_PRIMARY_SOURCE - MATERIAL_PRIMARY_FIELD_OFFSET,
    primary_stride=MATERIAL_PRIMARY_STRIDE,
    primary_count=PRIMARY_MATERIAL_COUNT,
    primary_end=(MATERIAL_PRIMARY_SOURCE - MATERIAL_PRIMARY_FIELD_OFFSET
                 + PRIMARY_MATERIAL_COUNT * MATERIAL_PRIMARY_STRIDE),
    primary_next_object=(
        "0x16-stride table at 0x00B949E4 (base + 85*0x10); FUN_007795D0 at "
        "0x0077987A reads [&DAT_00b949e4 + index*0x16], so this base is a "
        "separate table, not a continuation of the 0x10 material records"),
    secondary_base=MATERIAL_SECONDARY_ROW_SOURCE,
    secondary_stride=MATERIAL_SECONDARY_STRIDE,
    secondary_count=SECONDARY_MATERIAL_COUNT,
    secondary_end=MATERIAL_SECONDARY_ROW_SOURCE + SECONDARY_MATERIAL_COUNT * MATERIAL_SECONDARY_STRIDE,
    secondary_next_object=(
        "Ammo class/secondary table base 0x00A9C078 (base + 25*0x24), "
        "code-referenced by FUN_006A3450/FUN_005C2480 and others"),
    tertiary_base=MATERIAL_TERTIARY_BYTE_SOURCE,
    tertiary_stride=MATERIAL_TERTIARY_STRIDE,
    tertiary_count=TERTIARY_MATERIAL_COUNT,
    tertiary_end=MATERIAL_TERTIARY_BYTE_SOURCE + TERTIARY_MATERIAL_COUNT * MATERIAL_TERTIARY_STRIDE,
    tertiary_next_object=(
        "float table at 0x00AF00C0 (base + 10*0x1C), code-referenced "
        "e.g. 0x006C22A2 reads 0x00AF00C8"),
)
HOST_MATERIAL_GEOMETRY = MaterialTableGeometry(
    title="CMSF2 host",
    primary_field_base=MATERIAL_PRIMARY_HOST,
    primary_record_base=MATERIAL_PRIMARY_HOST - MATERIAL_PRIMARY_FIELD_OFFSET,
    primary_stride=MATERIAL_PRIMARY_STRIDE,
    primary_count=PRIMARY_MATERIAL_COUNT,
    primary_end=(MATERIAL_PRIMARY_HOST - MATERIAL_PRIMARY_FIELD_OFFSET
                 + PRIMARY_MATERIAL_COUNT * MATERIAL_PRIMARY_STRIDE),
    primary_next_object=(
        "station-class switch table at 0x00B8FE44 (base + 85*0x10); "
        "FUN_00757B80 switches on &DAT_00b8fe44 + index*0x10 at 0x00757CA7"),
    secondary_base=MATERIAL_SECONDARY_ROW_HOST,
    secondary_stride=MATERIAL_SECONDARY_STRIDE,
    secondary_count=SECONDARY_MATERIAL_COUNT,
    secondary_end=MATERIAL_SECONDARY_ROW_HOST + SECONDARY_MATERIAL_COUNT * MATERIAL_SECONDARY_STRIDE,
    secondary_next_object=(
        "separate table at 0x00ADDAF8 (base + 25*0x24), code-referenced "
        "e.g. FUN_006048C0 at 0x00604A32"),
    tertiary_base=MATERIAL_TERTIARY_BYTE_HOST,
    tertiary_stride=MATERIAL_TERTIARY_STRIDE,
    tertiary_count=TERTIARY_MATERIAL_COUNT,
    tertiary_end=MATERIAL_TERTIARY_BYTE_HOST + TERTIARY_MATERIAL_COUNT * MATERIAL_TERTIARY_STRIDE,
    tertiary_next_object=(
        "8-byte pair pattern at 0x00A8AE00 (base + 10*0x1C) with no 0x1C record "
        "shape; an instruction scan of this build found no absolute operand in "
        "0x00A8AE00..0x00A8B000, so the host tertiary extent rests on the shared "
        "chain's N domain (max 9) and the source array's code-referenced "
        "0x00AF00C0 float table"),
)

# Packet_Sound event registry geometry, read from the explicit executables.
SOUND_LABEL_STRIDE = 0x54
SOURCE_SOUND_LABEL_BASE = 0x00D47AE4
SOURCE_SOUND_LABEL_BOUND = 0x4E9
HOST_SOUND_LABEL_BASE = 0x00E24E24
HOST_SOUND_LABEL_BOUND = 0x4EF
# The source/tag stems are read from the shared 0x30 model-name-view table.
SOURCE_NAME_VIEW_BASE = 0x00AEC644
HOST_NAME_VIEW_BASE = 0x00A86F64
NAME_VIEW_STRIDE = 0x30
NAME_VIEW_LOGICAL_BYTES = 0x2C
NAME_VIEW_PRIVATE_START = 328
TARGET_STEM_PREFIX = "aio_cmbs_"

# Physical field policy.  ``kind`` drives the equivalence test:
#   self_index            row's own index, never copied
#   title_local_token     per-title persistent key
#   text_*                per-title dictionary index; equality is text equality
#   shared_*              shared semantics; equality is bit equality
#   shared_enum           shared small enum; bit equality, copied verbatim
#   sound_event_id        Packet_Sound id; typed registry-label translation
#   tag_index             shared 0x30 model-name-view index; equality is stem text
#   material_id           title-local armor/material chain id; equality is the
#                         consumer-closed record chain, never the number
#   counter_category      crosswalk counter-category key
#   byte_gate             u8 kind-1 emission gate
#   ammo_list             24 x (u32 Ammo id, f32 quantity, f32 second scalar)
#   step_profile          date-phased block with different capacities
FIELD_POLICY: dict[int, str] = {
    0x000: "self_index",
    0x004: "title_local_token",
    0x008: "shared_numeric",
    0x00C: "text_name1",
    0x010: "text_name2",
    0x014: "text_category",
    0x018: "shared_float",
    0x01C: "shared_float",
    0x020: "shared_float",
    0x024: "shared_numeric",
    0x028: "shared_numeric",
    0x02C: "shared_numeric",
    0x030: "shared_numeric",
    0x034: "material_id",
    0x038: "shared_float",
    0x03C: "shared_float",
    0x040: "sound_event_id",
    0x044: "shared_float",
    0x048: "shared_numeric",
    0x04C: "shared_enum",
    0x050: "shared_numeric",
    0x07C: "shared_numeric",
    0x174: "counter_category",
    0x178: "tag_index",
    0x17C: "byte_gate",
    0x180: "shared_numeric",
    0x184: "shared_numeric",
    0x188: "shared_numeric",
    0x18C: "shared_numeric",
    0x190: "shared_numeric",
    0x194: "shared_numeric",
}
AMMO_LIST_END = AMMO_LIST_OFFSET + AMMO_SLOT_STRIDE * AMMO_SLOT_LIMIT

EVIDENCE = {
    "rows": "analysis/porting_wave71_smallarm_rows.json",
    "kind1_emitter": "CMBS FUN_006BD100 @0x006BD27A/.289/.28F/.2A1; CMSF2 FUN_006B5000 @0x006B517B/.18A/.190/.1A2",
    "aggregate_scalar": "CMBS FUN_0070B5E0 @0x0070B69F; CMSF2 FUN_00702E70 @0x00702F29/.F2F",
    "name1": "CMBS FUN_005C12A0 (0x00BF616C); CMSF2 FUN_005BBF90 (0x00C1237C)",
    "name2": "CMBS FUN_005C13B0 (0x00BF6170); CMSF2 FUN_005BB0D0 (0x00C12380)",
    "category_getter": "CMBS 0x005C1507 (0x00BF6174); CMSF2 FUN_005BB220 (0x00C12384)",
    "sound_event_id": (
        "CMBS getter 0x005C2260 (row+0x40 -> out1; Launcher/HeavyLauncher vtable +0x114), "
        "callers FUN_00606DF0 @0x00607299 and FUN_005B9490 @0x005B949F -> FUN_006D31F0 "
        "(Packet_Sound); CMSF2 getter FUN_005BBF70, callers FUN_00600020 @0x006004FD and "
        "FUN_005B35E0 @0x005B35EF -> FUN_006CAE60 (Packet_Sound)"),
    "sound_label_registry": (
        "CMBS 0x00D47AE4 stride 0x54 bound 0x4E9, state words 0x00D7DD70; CMSF2 0x00E24E24 "
        "stride 0x54 bound 0x4EF, state words 0x00E5B1C0; lookup FUN_006D2BD0/FUN_006CA840"),
    "shared_enum_0x4c": (
        "CMBS raw 0x005C1850 / predicate 0x005C1880 (arg==0 && value!=3); CMSF2 raw "
        "FUN_005BB5A0 / predicate FUN_005BB570"),
    "counter_category": (
        "CMBS 0x005C204C (0x00BF62D4); CMSF2 FUN_005BBD50 (0x00C124E4); mapping from the "
        "Ammo crosswalk counter domain (exact Name text + flags + icon)"),
    "material_id": (
        "row+0x34 -> primary field base + K*0x10 first DWORD -> secondary row + P*0x24 "
        "with +0x18 tested nonzero; CMBS 0x005C2077..0x005C2093 on bases "
        "0x00B9449C/0x00A9BCF4/0x00AEFFA8, CMSF2 FUN_005BBD50 0x005BBD8C..0x005BBDA1 on "
        "0x00B8F8FC/0x00ADD774/0x00A8ACE8; the reviewed-reader compared spans are the "
        "vehicle_row_crosswalk MATERIAL_* rule, not the numeric id"),
    "tag_index": (
        "CMBS FUN_005C14C8/.1FE7 (0x00BF62D8 -> source 0x00AEC644); CMSF2 FUN_005BB1E0 "
        "(0x00C124E8 -> 0x00A86F64); shared union document is authoritative"),
    "kind1_gate": "CMBS 0x00BF62DC byte; CMSF2 0x00C124EC byte",
    "ammo_list": "CMBS FUN_005C0DD0/FUN_005C2480 (0x00BF61B4); CMSF2 FUN_005BAB00 (0x00C123C4)",
    "ammo_crosswalk": "aio.ammo-crosswalk.v1 from the same Ammo producer run whose native rows ship",
    "step_profile": "CMBS FUN_0063AC30/FUN_0063AE70 (row+0x198, 0x88 blocks, 11 entries); CMSF2 FUN_006336A0/FUN_00633B00 (row+0x198, 0x1C blocks, 2 entries)",
    "table_union_precedent": "middleware/src/native_table_rebase.h InstallPersonnelD40TableUnion / InstallPersonnelAppearanceTableUnion",
}


class SmallarmRecordError(ValueError):
    """Raised when the evidence cannot support the requested record."""


class SmallarmClassRejection(SmallarmRecordError):
    """A per-class refusal that must not abort the other requested classes.

    The reason is a stable code so a caller can route each refusal (shared-union
    declaration, asset materialization, identity review) without parsing prose.
    ``detail`` carries the typed evidence for the refusal (for example the
    material binding), so a rejected class states its exact unresolved domain
    instead of only prose.
    """

    def __init__(self, reason: str, message: str,
                 detail: dict[str, Any] | None = None):
        super().__init__(message)
        self.reason = reason
        self.detail = detail or {}


# ---------------------------------------------------------------- small helpers
def _u32(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<I", raw, offset)[0]


def _load_json(path: Path) -> Any:
    if not Path(path).is_file():
        raise FileNotFoundError(path)
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


def _row_map(program_block: dict[str, Any], *, stride: int, label: str) -> dict[int, bytes]:
    rows: dict[int, bytes] = {}
    for key, entry in (program_block.get("rows") or {}).items():
        if not isinstance(entry, dict):
            raise SmallarmRecordError(f"{label} row {key} is not an object")
        raw = bytes.fromhex(entry["hex"])
        if len(raw) != stride:
            raise SmallarmRecordError(f"{label} row {key} is {len(raw)} bytes, expected {stride}")
        address = int(entry["address"], 16)
        base = int(program_block["table_base"], 16)
        if address != base + int(key) * stride:
            raise SmallarmRecordError(f"{label} row {key} address does not match the table geometry")
        rows[int(key)] = raw
    return rows


def _dictionary_texts(capture: dict[str, Any], title: str) -> dict[int, str]:
    block = capture.get("dictionary_texts", {}).get(title)
    if not isinstance(block, dict):
        raise SmallarmRecordError(f"capture has no {title} dictionary texts")
    return {int(key): (value if isinstance(value, str) else "") for key, value in block.items()}


def _inventory(capture: dict[str, Any], program: str) -> dict[int, list[str]]:
    block = capture["programs"][program].get("consumer_fields") or {}
    return {int(key, 16): list(value) for key, value in block.items()}


def _float(raw: bytes, offset: int) -> float:
    return struct.unpack_from("<f", raw, offset)[0]


def _check_policy_covers(capture: dict[str, Any]) -> None:
    covered = set(FIELD_POLICY)
    covered.add(AMMO_LIST_OFFSET)
    for program in (SOURCE_PROGRAM, HOST_PROGRAM):
        for offset in sorted(_inventory(capture, program)):
            if offset == STEP_BLOCK_OFFSET or offset >= STEP_BLOCK_OFFSET:
                continue
            if AMMO_LIST_OFFSET <= offset < AMMO_LIST_END:
                continue
            if offset in covered or offset == 0x17C:
                continue
            raise SmallarmRecordError(
                f"{program} consumer inventory references unclassified field +0x{offset:03X}")


# ------------------------------------------------- typed title-local resolvers
class PeTable:
    """File-backed reads of one static table in an explicit executable."""

    def __init__(self, path: Path, label: str):
        self.path = Path(path)
        if not self.path.is_file():
            raise SmallarmRecordError(f"{label} executable not found: {self.path}")
        self.label = label
        self.pe = MiniPE(str(self.path))

    def bytes_at(self, va: int, size: int) -> bytes:
        try:
            return self.pe.read_bytes_at_va(va, size)
        except ValueError as exc:
            raise SmallarmRecordError(
                f"{self.label} {self.path}: 0x{va:08X} is not a file-backed range: {exc}") from exc

    def stem(self, base: int, index: int, stride: int, max_width: int, label: str) -> str:
        raw = self.bytes_at(base + index * stride, max_width)
        end = raw.find(b"\x00")
        if end < 0:
            raise SmallarmRecordError(f"{label} at 0x{base + index * stride:08X} has no NUL terminator")
        return raw[:end].decode("latin-1")


class SoundEventRegistry:
    """One title's Packet_Sound event-id -> event-label registry."""

    def __init__(self, table: PeTable, base: int, bound: int, title: str):
        self.table = table
        self.base = base
        self.bound = bound
        self.title = title
        self._labels: dict[int, str] = {}
        # Fail early if the analyzer's bound is not file-backed in this build.
        self.label(bound)

    def label(self, index: int) -> str:
        if type(index) is not int or index < 0:
            raise SmallarmRecordError(f"{self.title} sound event id {index!r} is not an index")
        if index > self.bound:
            raise SmallarmRecordError(
                f"{self.title} sound event id {index} exceeds the consumer bound 0x{self.bound:X}")
        cached = self._labels.get(index)
        if cached is None:
            cached = self.table.stem(self.base, index, SOUND_LABEL_STRIDE, SOUND_LABEL_STRIDE,
                                     f"{self.title} sound event label")
            self._labels[index] = cached
        return cached


class SoundLabelResolver:
    """Translate one Packet_Sound id by unique target-registry label identity."""

    def __init__(self, source_exe: Path, host_exe: Path):
        self.source = SoundEventRegistry(
            PeTable(source_exe, "source"), SOURCE_SOUND_LABEL_BASE,
            SOURCE_SOUND_LABEL_BOUND, "CMBS")
        self.host = SoundEventRegistry(
            PeTable(host_exe, "host"), HOST_SOUND_LABEL_BASE,
            HOST_SOUND_LABEL_BOUND, "CMSF2")
        self._host_by_label: dict[str, list[int]] | None = None

    def _host_lookup(self) -> dict[str, list[int]]:
        if self._host_by_label is None:
            mapping: dict[str, list[int]] = {}
            for index in range(self.host.bound + 1):
                text = self.host.label(index)
                if text:
                    mapping.setdefault(text, []).append(index)
            self._host_by_label = mapping
        return self._host_by_label

    def resolve(self, source_value: int) -> dict[str, Any]:
        base = {
            "domain": "Packet_Sound event id",
            "source_value": source_value,
            "source_label": None,
            "target_value": None,
            "target_label": None,
            "source_registry": {
                "base": f"0x{self.source.base:08X}",
                "stride": SOUND_LABEL_STRIDE,
                "bound": f"0x{self.source.bound:X}",
            },
            "target_registry": {
                "base": f"0x{self.host.base:08X}",
                "stride": SOUND_LABEL_STRIDE,
                "bound": f"0x{self.host.bound:X}",
            },
        }
        if source_value == 0:
            label = self.source.label(0)
            base.update(status="EMPTY_SOUND_EVENT", source_label=label, target_value=0,
                        target_label=self.host.label(0))
            return base
        if source_value > self.source.bound:
            base.update(status="SOURCE_SOUND_ID_OUT_OF_BOUND")
            return base
        label = self.source.label(source_value)
        base["source_label"] = label
        if not label:
            base.update(status="SOURCE_SOUND_LABEL_EMPTY")
            return base
        matches = self._host_lookup().get(label, [])
        if len(matches) == 1:
            target = matches[0]
            base.update(status="RESOLVED_SOUND_LABEL", target_value=target,
                        target_label=self.host.label(target))
        elif not matches:
            base["status"] = "TARGET_SOUND_LABEL_ABSENT"
        else:
            base.update(status="TARGET_SOUND_LABEL_AMBIGUOUS", target_candidates=matches)
        return base


class TagStemTable:
    """One title's shared 0x30 model-name-view stems."""

    def __init__(self, table: PeTable, base: int, title: str):
        self.table = table
        self.base = base
        self.title = title
        self._cache: dict[int, str] = {}

    def stem(self, index: int) -> str:
        cached = self._cache.get(index)
        if cached is None:
            cached = self.table.stem(self.base, index, NAME_VIEW_STRIDE, NAME_VIEW_LOGICAL_BYTES,
                                     f"{self.title} model-name-view stem")
            self._cache[index] = cached
        return cached


class MaterialIdCrosswalk:
    """Resolve a smallarm row's +0x34 material id into the host domain.

    Both titles run the same three-step chain on the row's own +0x34 value
    (source 0x005C2077..0x005C2093, host FUN_005BBD8C..0x005BBDA1):

        K = row[+0x34]
        P = dword at primary_field_base + K*0x10
        N = dword at secondary_row_base + P*0x24 + 0x18
        availability increment iff N != 0

    ``primary_field_base`` is the reviewed consumer address
    (host 0x00B8F8FC, source 0x00B9449C), not the 16-byte record start; the
    secondary row bases are host 0x00ADD774 / source 0x00A9BCF4 and the checked
    dword is the record's +0x18 tertiary index.  The compared spans are the
    established reviewed-reader union in ``vehicle_row_crosswalk`` (primary
    first DWORD, secondary +0x00..+0x1F, tertiary +0x00..+0x13), so an accepted
    id keeps every reviewed reader of the shared records byte-equal, not just
    the smallarm counter.

    The id domain is the *defined extent of each title's static material
    arrays* (see ``MaterialTableGeometry``), not a scan to the first unreadable
    chain.  The source and host arrays are traversed with their own geometry;
    the host candidate search never borrows the source count.  The source
    number is never written as a host index on numeric coincidence: identity is
    accepted only when the host chain at that number reproduces the source
    chain, otherwise a unique equivalent host id inside the host array is used.
    A source id outside the array, an in-array record whose chain is malformed
    or unreadable, a missing host equivalent, an ambiguous host match, and a
    host candidate scan that could not be completed are separate outcomes.
    """

    def __init__(self, source_table: PeTable, host_table: PeTable,
                 *, source_geometry: MaterialTableGeometry | None = None,
                 host_geometry: MaterialTableGeometry | None = None,
                 verify_domain: bool = True):
        self.source = source_table
        self.host = host_table
        self.source_geometry = source_geometry or SOURCE_MATERIAL_GEOMETRY
        self.host_geometry = host_geometry or HOST_MATERIAL_GEOMETRY
        self._source_probes: dict[int, dict[str, Any]] = {}
        self._host_probes: dict[int, dict[str, Any]] = {}
        self._resolve_cache: dict[int, dict[str, Any]] = {}
        self.domain_report = (self._verify_domain() if verify_domain
                              else {"verified": False, "source": {}, "host": {},
                                    "anomalies": [{"kind": "domain_verification_skipped"}]})

    @staticmethod
    def _probe_chain(table: PeTable, geometry: MaterialTableGeometry,
                     material_id: int) -> dict[str, Any]:
        """Read one id's records and report exactly where the chain stopped.

        ``primary`` is the previously delivered 16-byte consumer-field window
        starting at the record's +0x08.  Only two DWORDs of it are interpreted:
        +0 is the secondary index P and +0x04 is the record's +0x0C next
        material id.  For the last primary record the window's trailing 8 bytes
        reach into the following object at base+0x550; they are carried only to
        keep the delivered hex shape unchanged and are never read as material
        data.
        """
        probe: dict[str, Any] = {
            "material_id": material_id,
            "readable": False,
            "reason": None,
            "primary": None,
            "primary_index": None,
            "next_material_id": None,
            "secondary": None,
            "tertiary_index": None,
            "tertiary": None,
            "availability": None,
            "chain": None,
        }
        if not isinstance(material_id, int) or isinstance(material_id, bool):
            probe["reason"] = MATERIAL_PROBE_NEGATIVE
            return probe
        if material_id < 0:
            probe["reason"] = MATERIAL_PROBE_NEGATIVE
            return probe
        if material_id >= geometry.primary_count:
            probe["reason"] = MATERIAL_PROBE_ID_OUT_OF_ARRAY
            return probe
        try:
            primary = table.bytes_at(
                geometry.primary_field_base + material_id * geometry.primary_stride,
                geometry.primary_stride)
        except SmallarmRecordError as exc:
            probe["reason"] = MATERIAL_PROBE_PRIMARY_UNREADABLE
            probe["error"] = str(exc)
            return probe
        probe["primary"] = primary
        primary_index = _u32(primary, 0)
        probe["primary_index"] = primary_index
        probe["next_material_id"] = _u32(
            primary, MATERIAL_PRIMARY_NEXT_OFFSET - MATERIAL_PRIMARY_FIELD_OFFSET)
        if primary_index >= geometry.secondary_count:
            probe["reason"] = MATERIAL_PROBE_PRIMARY_INDEX_OUT_OF_SECONDARY
            return probe
        try:
            secondary = table.bytes_at(
                geometry.secondary_base + primary_index * geometry.secondary_stride,
                geometry.secondary_stride)
        except SmallarmRecordError as exc:
            probe["reason"] = MATERIAL_PROBE_SECONDARY_UNREADABLE
            probe["error"] = str(exc)
            return probe
        probe["secondary"] = secondary
        tertiary_index = _u32(secondary, MATERIAL_SECONDARY_INDEX_OFFSET)
        probe["tertiary_index"] = tertiary_index
        if tertiary_index >= geometry.tertiary_count:
            probe["reason"] = MATERIAL_PROBE_SECONDARY_INDEX_OUT_OF_TERTIARY
            return probe
        try:
            tertiary = table.bytes_at(
                geometry.tertiary_base + tertiary_index * geometry.tertiary_stride,
                geometry.tertiary_stride)
        except SmallarmRecordError as exc:
            probe["reason"] = MATERIAL_PROBE_TERTIARY_UNREADABLE
            probe["error"] = str(exc)
            return probe
        probe["tertiary"] = tertiary
        probe["availability"] = tertiary_index != 0
        probe["readable"] = True
        probe["chain"] = {
            "material_id": material_id,
            "primary": primary,
            "primary_index": primary_index,
            "next_material_id": probe["next_material_id"],
            "secondary": secondary,
            "tertiary_index": tertiary_index,
            "tertiary": tertiary,
            "availability": probe["availability"],
        }
        return probe

    @staticmethod
    def _probe_summary(probe: dict[str, Any] | None) -> dict[str, Any] | None:
        if probe is None:
            return None
        summary = {
            "material_id": probe.get("material_id"),
            "readable": probe.get("readable"),
            "reason": probe.get("reason"),
            "primary_index": probe.get("primary_index"),
            "next_material_id": probe.get("next_material_id"),
            "tertiary_index": probe.get("tertiary_index"),
        }
        if probe.get("error"):
            summary["error"] = probe["error"]
        if probe.get("primary") is not None:
            summary["primary_hex"] = probe["primary"].hex()
        if probe.get("secondary") is not None:
            summary["secondary_hex"] = probe["secondary"].hex()
        if probe.get("tertiary") is not None:
            summary["tertiary_hex"] = probe["tertiary"].hex()
        return summary

    def _verify_domain(self) -> dict[str, Any]:
        """Verify the declared per-title array definition once.

        This is a bounded structural check of the declared arrays, not a
        search for identity and not a fallback table-end scan: the primary
        records' +0x0C next-id chain must close, every in-array primary P must
        address a defined secondary record, and every defined secondary N must
        address a defined tertiary record.  A mismatch marks the domain
        unproven, so non-identity translations become explicit rather than
        borrowing a unique/absent claim from a table whose boundary is not the
        verified one.
        """
        report: dict[str, Any] = {"verified": True, "source": {}, "host": {},
                                  "anomalies": []}
        for label, table, geometry, cache in (
                ("source", self.source, self.source_geometry, self._source_probes),
                ("host", self.host, self.host_geometry, self._host_probes)):
            anomalies: list[dict[str, Any]] = []
            p_max = -1
            n_max = -1
            chain_ok = True
            readable = 0
            for material_id in range(geometry.primary_count):
                probe = cache.get(material_id)
                if probe is None:
                    probe = self._probe_chain(table, geometry, material_id)
                    cache[material_id] = probe
                if not probe["readable"]:
                    anomalies.append({
                        "table": "primary",
                        "material_id": material_id,
                        "kind": "material_chain_unreadable",
                        "reason": probe["reason"],
                    })
                    continue
                readable += 1
                expected_next = 0 if material_id == geometry.primary_count - 1 else material_id + 1
                if probe["next_material_id"] != expected_next:
                    chain_ok = False
                    anomalies.append({
                        "table": "primary",
                        "material_id": material_id,
                        "kind": "next_id_chain_mismatch",
                        "next_material_id": probe["next_material_id"],
                        "expected_next_material_id": expected_next,
                    })
                p_max = max(p_max, probe["primary_index"])
            for secondary_id in range(geometry.secondary_count):
                try:
                    secondary = table.bytes_at(
                        geometry.secondary_base + secondary_id * geometry.secondary_stride,
                        geometry.secondary_stride)
                except SmallarmRecordError as exc:
                    anomalies.append({
                        "table": "secondary",
                        "secondary_id": secondary_id,
                        "kind": "secondary_record_unreadable",
                        "error": str(exc),
                    })
                    continue
                tertiary_index = _u32(secondary, MATERIAL_SECONDARY_INDEX_OFFSET)
                if tertiary_index >= geometry.tertiary_count:
                    anomalies.append({
                        "table": "secondary",
                        "secondary_id": secondary_id,
                        "kind": "tertiary_index_out_of_defined_array",
                        "tertiary_index": tertiary_index,
                    })
                n_max = max(n_max, tertiary_index)
            report[label] = {
                "primary_records_readable": readable,
                "primary_count": geometry.primary_count,
                "next_id_chain_closed": chain_ok,
                "primary_index_max": p_max,
                "secondary_count": geometry.secondary_count,
                "secondary_index_max": n_max,
                "tertiary_count": geometry.tertiary_count,
                "anomalies": anomalies,
            }
            report["anomalies"].extend({"title": label, **item} for item in anomalies)
        report["verified"] = not report["anomalies"]
        return report

    def source_probe(self, material_id: int) -> dict[str, Any]:
        if material_id not in self._source_probes:
            self._source_probes[material_id] = self._probe_chain(
                self.source, self.source_geometry, material_id)
        return self._source_probes[material_id]

    def host_probe(self, material_id: int) -> dict[str, Any]:
        if material_id not in self._host_probes:
            self._host_probes[material_id] = self._probe_chain(
                self.host, self.host_geometry, material_id)
        return self._host_probes[material_id]

    def source_chain(self, material_id: int) -> dict[str, Any] | None:
        return self.source_probe(material_id).get("chain")

    def host_chain(self, material_id: int) -> dict[str, Any] | None:
        return self.host_probe(material_id).get("chain")

    @staticmethod
    def _consumed(chain: dict[str, Any]) -> tuple[bytes, bytes, bytes]:
        primary, secondary, tertiary = chain["primary"], chain["secondary"], chain["tertiary"]
        return (bytes(primary[i] for i in MATERIAL_PRIMARY_COMPARED_BYTES),
                bytes(secondary[i] for i in MATERIAL_SECONDARY_COMPARED_BYTES),
                bytes(tertiary[i] for i in range(MATERIAL_TERTIARY_COMPARED_HEAD_BYTES)))

    @classmethod
    def consumed_equal(cls, source_chain: dict[str, Any],
                       host_chain: dict[str, Any]) -> bool:
        return cls._consumed(source_chain) == cls._consumed(host_chain)

    @staticmethod
    def _summary(chain: dict[str, Any] | None) -> dict[str, Any] | None:
        if chain is None:
            return None
        return {
            "material_id": chain["material_id"],
            "primary_index": chain["primary_index"],
            "next_material_id": chain["next_material_id"],
            "tertiary_index": chain["tertiary_index"],
            "availability": chain["availability"],
            "primary_hex": chain["primary"].hex(),
            "secondary_hex": chain["secondary"].hex(),
            "tertiary_hex": chain["tertiary"].hex(),
        }

    def source_primary_count(self) -> int:
        """Defined source primary-array extent; not a scan-derived count."""
        return self.source_geometry.primary_count

    def host_primary_count(self) -> int:
        """Defined host primary-array extent; not limited by the source count."""
        return self.host_geometry.primary_count

    def source_key_count(self) -> int:
        """Deprecated alias for ``source_primary_count`` (the defined extent)."""
        return self.source_primary_count()

    def resolve(self, source_material_id: int) -> dict[str, Any]:
        """Resolve one source material id; the numeric value alone is never evidence."""
        cached = self._resolve_cache.get(source_material_id)
        if cached is not None:
            return cached
        resolution: dict[str, Any] = {
            "source_material_id": source_material_id,
            "target_material_id": None,
            "status": None,
            "availability": None,
            # Kept for the previous binding shape; it now names the defined
            # source primary-array extent, not a scan-derived key count.
            "source_material_key_count": self.source_geometry.primary_count,
            "source_primary_count": self.source_geometry.primary_count,
            "host_primary_count": self.host_geometry.primary_count,
            "candidate_scope": (
                f"host primary material array 0..{self.host_geometry.primary_count - 1} "
                "(defined static extent)"),
            "domain_verified": bool(self.domain_report["verified"]),
            "identity_numeric": None,
            "compared_spans": {
                "primary": "primary[0:4] at the consumer field base",
                "secondary": "secondary[0:0x20]",
                "tertiary": "tertiary[0:0x14]",
            },
            "evidence_readers": MATERIAL_EVIDENCE_READERS,
            "source_chain": None,
            "host_chain": None,
        }
        source_probe = self.source_probe(source_material_id)
        probe_reason = source_probe.get("reason")
        if not source_probe["readable"]:
            resolution["source_probe"] = self._probe_summary(source_probe)
            if probe_reason == MATERIAL_PROBE_NEGATIVE:
                resolution["status"] = MATERIAL_SOURCE_NEGATIVE_STATUS
            elif probe_reason == MATERIAL_PROBE_ID_OUT_OF_ARRAY:
                resolution["status"] = MATERIAL_SOURCE_OOB_STATUS
            else:
                resolution["status"] = MATERIAL_SOURCE_CHAIN_STATUS
            self._resolve_cache[source_material_id] = resolution
            return resolution

        source_chain = source_probe["chain"]
        resolution["availability"] = source_chain["availability"]
        resolution["source_chain"] = self._summary(source_chain)
        host_same_probe = self.host_probe(source_material_id)
        if (host_same_probe["readable"]
                and self.consumed_equal(source_chain, host_same_probe["chain"])):
            resolution.update(status=MATERIAL_IDENTITY_STATUS,
                              identity_numeric=True,
                              target_material_id=source_material_id,
                              host_chain=self._summary(host_same_probe["chain"]))
            self._resolve_cache[source_material_id] = resolution
            return resolution

        resolution["host_same_probe"] = self._probe_summary(host_same_probe)
        matches: list[int] = []
        unreadable: list[dict[str, Any]] = []
        if (not host_same_probe["readable"]
                and 0 <= source_material_id < self.host_geometry.primary_count):
            # The same-number host row is a real candidate for the equivalence
            # search when it exists; an unreadable chain means absence/unique
            # cannot be claimed from the rest of the scan.
            unreadable.append({
                "material_id": source_material_id,
                "reason": host_same_probe["reason"],
            })
        for candidate in range(self.host_geometry.primary_count):
            if candidate == source_material_id:
                continue
            host_probe = self.host_probe(candidate)
            if not host_probe["readable"]:
                unreadable.append({
                    "material_id": candidate,
                    "reason": host_probe["reason"],
                })
                continue
            if self.consumed_equal(source_chain, host_probe["chain"]):
                matches.append(candidate)
        resolution["host_candidates_checked"] = self.host_geometry.primary_count
        resolution["host_candidates_unreadable"] = unreadable
        if len(matches) >= 2:
            resolution.update(status=MATERIAL_AMBIGUOUS_STATUS,
                              identity_numeric=False,
                              equivalent_host_ids=matches,
                              host_chain=self._summary(host_same_probe.get("chain")))
        elif not self.domain_report["verified"]:
            resolution.update(status=MATERIAL_HOST_UNPROVEN_STATUS,
                              identity_numeric=False,
                              host_chain=self._summary(host_same_probe.get("chain")))
        elif unreadable:
            resolution.update(status=MATERIAL_HOST_UNPROVEN_STATUS,
                              identity_numeric=False,
                              host_chain=self._summary(host_same_probe.get("chain")))
        elif len(matches) == 1:
            resolution.update(status=MATERIAL_TRANSLATED_STATUS,
                              identity_numeric=False,
                              target_material_id=matches[0],
                              host_chain=self._summary(self.host_chain(matches[0])))
        else:
            resolution.update(status=MATERIAL_ABSENT_STATUS,
                              identity_numeric=False,
                              host_chain=self._summary(host_same_probe.get("chain")))
        self._resolve_cache[source_material_id] = resolution
        return resolution



class NameNamespaceConflict(SmallarmRecordError):
    """A per-field Name binding that must stay unresolved instead of guessing."""

    def __init__(self, reason: str, message: str):
        super().__init__(message)
        self.reason = reason


class PreparedNameNamespace:
    """The prepared CMBS Name namespace: source ordinal -> host Name ordinal.

    Mirrors the established ``aio.cmbs.name-namespace.v1`` contract used by the
    crew/personnel producers: the document declares the CMBS->CMSF2 direction
    and the append-only layout, and every nonzero source ordinal either reuses
    one uniquely identical complete host Name block or takes its prepared
    appended ordinal.  A source ordinal is never written as a host index.
    """

    def __init__(self, document: Any):
        if not isinstance(document, dict) or document.get("schema") != NAME_NAMESPACE_SCHEMA:
            declared = document.get("schema") if isinstance(document, dict) else None
            raise SmallarmRecordError(
                f"name namespace declares schema {declared!r}, expected "
                f"{NAME_NAMESPACE_SCHEMA!r}")
        if document.get("source_title") != "CMBS" or document.get("target_title") != "CMSF2":
            raise SmallarmRecordError(
                "name namespace must declare source_title 'CMBS' and target_title 'CMSF2'")
        prefix = document.get("original_host_prefix_bytes_preserved")
        if type(prefix) is not int or prefix <= 0:
            raise SmallarmRecordError(
                "name namespace does not declare the preserved original host prefix")
        entries = document.get("entries")
        if not isinstance(entries, list) or not entries:
            raise SmallarmRecordError("name namespace carries no entries")
        summary = document.get("summary")
        if not isinstance(summary, dict):
            raise SmallarmRecordError("name namespace carries no summary")
        original = summary.get("original_host_entries")
        source_entries = summary.get("source_entries")
        prepared_total = summary.get("prepared_total_entries")
        max_prepared = summary.get("max_prepared_host_index")
        for label, value in (("original_host_entries", original),
                             ("source_entries", source_entries),
                             ("prepared_total_entries", prepared_total),
                             ("max_prepared_host_index", max_prepared)):
            if type(value) is not int or value <= 0:
                raise SmallarmRecordError(
                    f"name namespace summary has no positive integer {label}")
        if original + source_entries - 1 != prepared_total:
            raise SmallarmRecordError(
                "name namespace summary does not describe the append-only layout")
        if max_prepared != prepared_total - 1:
            raise SmallarmRecordError(
                "name namespace max prepared ordinal disagrees with its entry count")
        if len(entries) != source_entries:
            raise SmallarmRecordError(
                "name namespace entries disagree with the declared source entry count")
        by_source_index: dict[int, dict[str, Any]] = {}
        for position, entry in enumerate(entries):
            if not isinstance(entry, dict):
                raise SmallarmRecordError("name namespace entries must be objects")
            index = entry.get("source_index")
            if type(index) is not int or index < 0:
                raise SmallarmRecordError("name namespace entry has no source index")
            if index != position:
                raise SmallarmRecordError(
                    f"name namespace entry {position} carries source index {index}; the "
                    "positional source ordinal layout is required")
            if index in by_source_index:
                raise SmallarmRecordError(f"name namespace repeats source index {index}")
            text = entry.get("source_text")
            if not isinstance(text, str):
                raise SmallarmRecordError(f"name namespace entry {index} has no source text")
            prepared = entry.get("prepared_host_index")
            if type(prepared) is not int or prepared < 0:
                raise SmallarmRecordError(
                    f"name namespace entry {index} has no prepared host ordinal")
            existing = entry.get("existing_host_name_index")
            if existing is not None and (type(existing) is not int
                                         or not 0 <= existing < original
                                         or (index != 0 and existing == 0)):
                raise SmallarmRecordError(
                    f"name namespace entry {index} has an invalid existing host ordinal")
            if index == 0:
                if text or prepared != 0 or entry.get("status") != "ZERO_SENTINEL_PRESERVED":
                    raise SmallarmRecordError(
                        "name namespace entry 0 is not the preserved zero sentinel")
            else:
                if prepared != original + index - 1 or prepared > max_prepared:
                    raise SmallarmRecordError(
                        f"name namespace entry {index} leaves the append-only layout")
                if entry.get("status") != "SOURCE_NAME_BLOCK_APPENDED":
                    raise SmallarmRecordError(
                        f"name namespace entry {index} does not carry an appended Name block")
            by_source_index[index] = entry
        self.document = document
        self.entries = entries
        self.by_source_index = by_source_index
        self.summary = summary
        self.original_host_entries = original
        self.max_prepared_host_index = max_prepared

    def project(self, source_index: int, source_text: str | None) -> dict[str, Any]:
        """Resolve one source Name ordinal; the raw ordinal is never the answer.

        ``source_text`` is the captured source-dictionary text when the capture
        carries that ordinal, else ``None``.  When present it must equal the
        namespace entry text; when the capture does not carry the ordinal the
        namespace entry text is the projected source identity.
        """
        if source_index == 0:
            if source_text:
                raise NameNamespaceConflict(
                    "NAME_NAMESPACE_ZERO_CONFLICT",
                    "source Name index 0 carries text, so it is not the zero sentinel")
            return {"source_name_index": 0, "source_text": "",
                    "target_host_name_index": 0,
                    "name_binding_mode": "ZERO_SENTINEL_PRESERVED",
                    "requires_name_resource_extension": False}
        entry = self.by_source_index.get(source_index)
        if entry is None:
            raise NameNamespaceConflict(
                "NAME_NAMESPACE_ENTRY_MISSING",
                f"source Name index {source_index} is absent from the prepared namespace")
        entry_text = entry.get("source_text")
        if source_text is not None and entry_text != source_text:
            raise NameNamespaceConflict(
                "NAME_NAMESPACE_TEXT_CONFLICT",
                f"source Name index {source_index} reads {source_text!r} in the source "
                f"dictionary but {entry_text!r} in the prepared namespace")
        if not entry_text:
            raise NameNamespaceConflict(
                "SOURCE_NAME_TEXT_UNAVAILABLE",
                f"source Name index {source_index} has no source dictionary text")
        existing = entry.get("existing_host_name_index")
        if existing is not None:
            candidates = entry.get("existing_host_name_candidates")
            if (not isinstance(candidates, list) or len(candidates) != 1
                    or candidates[0] != existing
                    or entry.get("existing_host_name_match_basis")
                    != NAME_NAMESPACE_MATCH_BASIS):
                raise NameNamespaceConflict(
                    "NAME_NAMESPACE_EXISTING_EVIDENCE_CONFLICT",
                    f"source Name index {source_index} does not carry one uniquely identical "
                    "complete host Name block")
            return {"source_name_index": source_index,
                    "source_text": entry_text,
                    "target_host_name_index": existing,
                    "name_binding_mode": "EXISTING_HOST_NAME",
                    "requires_name_resource_extension": False,
                    "existing_host_name_index": existing,
                    "existing_host_name_match_basis": entry.get(
                        "existing_host_name_match_basis"),
                    "prepared_host_name_index": entry.get("prepared_host_index")}
        prepared = entry.get("prepared_host_index")
        if type(prepared) is not int or prepared <= 0 or prepared > self.max_prepared_host_index:
            raise NameNamespaceConflict(
                "NAME_NAMESPACE_PREPARED_INDEX_INVALID",
                f"source Name index {source_index} has no valid prepared host ordinal")
        if prepared != self.original_host_entries + source_index - 1:
            raise NameNamespaceConflict(
                "NAME_NAMESPACE_LAYOUT_CONFLICT",
                f"source Name index {source_index} prepared ordinal {prepared} does not "
                "follow the append-only layout")
        return {"source_name_index": source_index,
                "source_text": entry_text,
                "target_host_name_index": prepared,
                "name_binding_mode": "PREPARED_APPEND_NAME",
                "requires_name_resource_extension": True,
                "prepared_host_name_index": prepared}


class AmmoCrosswalk:
    """The unified Ammo crosswalk; final ids come from its ammo_id_map."""

    def __init__(self, path: Path):
        self.path = Path(path)
        doc = _load_json(self.path)
        if doc.get("schema") != CROSSWALK_SCHEMA:
            raise SmallarmRecordError(
                f"Ammo crosswalk {self.path} declares {doc.get('schema')!r}, "
                f"expected {CROSSWALK_SCHEMA!r}")
        self.doc = doc
        self._records = {record.get("source_id"): record
                         for record in doc.get("records") or []
                         if isinstance(record, dict)}
        id_map = doc.get("ammo_id_map")
        if isinstance(id_map, dict):
            self._id_map = {int(key): value for key, value in id_map.items()
                            if isinstance(value, dict)}
        else:
            self._id_map = {}
            for source_id, record in self._records.items():
                if type(source_id) is int:
                    self._id_map[source_id] = {
                        "status": record.get("status"),
                        "host_ammo_id": record.get("host_ammo_id"),
                        "shadow_row": record.get("status") == "shadow_row_assigned",
                    }
        self._counter_unique = ((doc.get("counter_domain") or {}).get("unique") or {})
        self._counter_status = ((doc.get("counter_domain") or {}).get("status") or {})

    def resolve(self, source_ammo_id: int) -> dict[str, Any]:
        if source_ammo_id == 0:
            return {"source_ammo_id": 0, "target_ammo_id": 0,
                    "status": "EMPTY_SLOT", "crosswalk_status": None}
        entry = self._id_map.get(source_ammo_id)
        if entry is None:
            return {"source_ammo_id": source_ammo_id, "target_ammo_id": None,
                    "status": "NOT_IN_CROSSWALK", "crosswalk_status": None,
                    "evidence": str(self.path)}
        status = entry.get("status")
        target = entry.get("host_ammo_id")
        result = {
            "source_ammo_id": source_ammo_id,
            "target_ammo_id": target if status in ("shadow_row_assigned", "native_row_reused")
                              else None,
            "status": ("RESOLVED_" + str(status).upper()
                       if status in ("shadow_row_assigned", "native_row_reused")
                       else "CROSSWALK_" + str(status).upper()),
            "crosswalk_status": status,
            "shadow_row": bool(entry.get("shadow_row")),
            "evidence": str(self.path),
        }
        if result["target_ammo_id"] is None:
            record = self._records.get(source_ammo_id) or {}
            result["reasons"] = record.get("reasons") or []
        return result

    def record(self, source_ammo_id: int) -> dict[str, Any] | None:
        """The producer's full crosswalk record for one source Ammo id."""
        return self._records.get(source_ammo_id)

    def binding(self, source_ammo_id: int) -> dict[str, Any]:
        """Target id plus the model-selector and counter domains used to reach it."""
        result = self.resolve(source_ammo_id)
        record = self.record(source_ammo_id)
        if record is not None:
            details = record.get("details") or {}
            result["model_selector"] = details.get("model_selector")
            result["counter"] = details.get("counter")
            result["class38"] = details.get("class38")
            result["descriptor"] = details.get("descriptor")
            result["edits"] = record.get("edits")
            result["emitted_private_row"] = record.get("emitted_private_row")
        return result

    def counter_target(self, source_category: int) -> dict[str, Any]:
        if source_category == 0:
            return {"source_category": 0, "target_category": 0,
                    "status": "ZERO_COUNTER_CATEGORY"}
        key = str(source_category)
        value = self._counter_unique.get(key)
        status = (self._counter_status.get(key) or {}).get("status")
        if type(value) is not int or value < 0:
            return {"source_category": source_category, "target_category": None,
                    "status": "COUNTER_CATEGORY_UNMAPPED",
                    "crosswalk_status": status,
                    "crosswalk_value": value}
        if value < NATIVE_COUNTER_CATEGORY_LIMIT and status in ("unique",
                                                                "unique_without_icon"):
            return {"source_category": source_category, "target_category": value,
                    "status": "RESOLVED_COUNTER_CATEGORY", "crosswalk_status": status}
        if (PRIVATE_COUNTER_REFERENCE_BASE
                <= value < PRIVATE_COUNTER_REFERENCE_BASE + PRIVATE_COUNTER_REFERENCE_CAPACITY
                and status == "private_category_assigned"):
            # The Ammo producer appended a private 0x24 category and wrote
            # 0x44000000|ordinal into Ammo+0x58.  The smallarm row carries the
            # same reference; the runtime unions the rows and rewrites +0x58.
            return {"source_category": source_category, "target_category": value,
                    "status": "RESOLVED_PRIVATE_COUNTER_CATEGORY",
                    "crosswalk_status": status,
                    "private_category_ordinal": value - PRIVATE_COUNTER_REFERENCE_BASE}
        return {"source_category": source_category, "target_category": None,
                "status": "COUNTER_CATEGORY_UNMAPPED",
                "crosswalk_status": status,
                "crosswalk_value": value}


def _load_name_view_union(path: Path) -> dict[str, Any]:
    doc = _load_json(Path(path))
    wrapper_assets: list[dict[str, Any]] | None = None
    if doc.get("schema") == LAUNCHER_TAG_MAPPING_SCHEMA:
        tags = doc.get("tags")
        if not isinstance(tags, list):
            raise SmallarmRecordError(
                f"launcher tag mapping {path} has no tags list")
        normalized: list[dict[str, Any]] = []
        for tag in tags:
            if not isinstance(tag, dict):
                raise SmallarmRecordError(f"launcher tag mapping {path} has a non-object tag")
            source_tag = tag.get("source_tag")
            target_stem = tag.get("target_stem")
            union_index = tag.get("union_index")
            previous = tag.get("previous_index")
            metadata = tag.get("metadata_dwords")
            if not isinstance(source_tag, str) or not source_tag:
                raise SmallarmRecordError(f"launcher tag mapping {path}: missing source_tag")
            if not isinstance(target_stem, str) or not target_stem:
                raise SmallarmRecordError(f"launcher tag mapping {path}: missing target_stem for {source_tag!r}")
            if type(union_index) is not int or union_index < 0:
                raise SmallarmRecordError(f"launcher tag mapping {path}: missing union_index for {source_tag!r}")
            if previous is not None and (type(previous) is not int or previous < 0):
                raise SmallarmRecordError(f"launcher tag mapping {path}: invalid previous_index for {source_tag!r}")
            if not isinstance(metadata, list) or len(metadata) != 3 or any(type(v) is not int for v in metadata):
                raise SmallarmRecordError(f"launcher tag mapping {path}: missing metadata_dwords for {source_tag!r}")
            model = tag.get("target_model_filename")
            lods = [v for v in (tag.get("lods") or []) if isinstance(v, str)]
            textures = [v for v in (tag.get("texture_filenames") or []) if isinstance(v, str)]
            files = ([model] if isinstance(model, str) else []) + lods + textures
            normalized.append({
                **tag,
                "source_tag": source_tag,
                "target_stem": target_stem,
                "index": union_index,
                "union_index": union_index,
                "declared_index": previous if previous is not None else union_index,
                "previous_index": previous,
                "index_basis": "launcher_tag_view_mapping.v1",
                "asset_files": files,
                "metadata_dwords": metadata,
                "source_metadata_evidence": f"{path} tag {source_tag!r}",
            })
        result = dict(doc)
        result["entries"] = normalized
        result["asset_source"] = "launcher_tag_view_mapping"
        return result
    if doc.get("schema") == NAME_VIEW_WRAPPER_SCHEMA:
        wrapper_assets = list((doc.get("assets") or {}).get("smallarm_tags") or [])
        inner = doc.get("name_view_union")
        if not isinstance(inner, dict):
            raise SmallarmRecordError(
                f"shared union {path} has no name_view_union object")
        doc = inner
    schema = doc.get("schema")
    if schema not in (NAME_VIEW_UNION_SCHEMA, NAME_VIEW_DECLARED_SCHEMA,
                      NAME_VIEW_ROWS_SCHEMA):
        raise SmallarmRecordError(
            f"name-view union {path} declares {schema!r}; expected "
            f"{NAME_VIEW_UNION_SCHEMA!r}, {NAME_VIEW_DECLARED_SCHEMA!r} or "
            f"{NAME_VIEW_ROWS_SCHEMA!r}")
    entries = doc.get("declared_private_rows")
    if entries is None:
        entries = doc.get("entries")
    if entries is None:
        entries = doc.get("rows")
    if not isinstance(entries, list):
        raise SmallarmRecordError(f"name-view union {path} has no declared_private_rows/entries/rows list")
    normalized: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise SmallarmRecordError(f"name-view union {path} has a non-object entry")
        declared = entry.get("declared_index", entry.get("index", entry.get("target_view_index")))
        union = entry.get("union_index")
        if type(declared) is not int or declared < 0:
            raise SmallarmRecordError(f"name-view union {path} entry has no integer declared index")
        if union is not None and (type(union) is not int or union < 0):
            raise SmallarmRecordError(f"name-view union {path} entry has an invalid union_index")
        index = union if union is not None else declared
        normalized.append({**entry, "index": index,
                           "declared_index": declared,
                           "union_index": union,
                           "index_basis": ("union_index" if union is not None
                                           else "declared_index_pipeline_assigns_union")})
    result = dict(doc)
    result["entries"] = normalized
    if wrapper_assets is not None:
        result["smallarm_assets"] = wrapper_assets
    return result


def _find_union_tag(union: dict[str, Any], source_tag: str) -> dict[str, Any]:
    matches = [entry for entry in union["entries"]
               if entry.get("source_name") == source_tag
               or entry.get("source_tag") == source_tag]
    if not matches:
        raise SmallarmClassRejection(
            "SHARED_UNION_TAG_NOT_DECLARED",
            f"source model tag {source_tag!r} is absent from the shared name-view union; "
            "the SharedViewPipeline must declare its target row first")
    if len(matches) > 1:
        raise SmallarmClassRejection(
            "SHARED_UNION_TAG_AMBIGUOUS",
            f"source model tag {source_tag!r} has {len(matches)} shared-union rows")
    entry = matches[0]
    target = entry.get("target_stem")
    if not isinstance(target, str) or not target:
        raise SmallarmClassRejection(
            "SHARED_UNION_TARGET_STEM_MISSING",
            f"shared-union row for {source_tag!r} has no target_stem")
    if not target.startswith(TARGET_STEM_PREFIX):
        raise SmallarmClassRejection(
            "SHARED_UNION_TARGET_STEM_NOT_NAMESPACED",
            f"shared-union target stem {target!r} for {source_tag!r} is not namespaced "
            f"with {TARGET_STEM_PREFIX!r}")
    return entry


def _smallarm_asset_entry(union: dict[str, Any], entry: dict[str, Any],
                          source_tag: str) -> dict[str, Any]:
    for item in union.get("smallarm_assets") or []:
        if item.get("source_tag") == source_tag or item.get("tag") == source_tag:
            return item
    # The declared union form lists every materialized file on the row itself.
    files = [value for value in (entry.get("asset_files") or []) if isinstance(value, str)]
    model = entry.get("target_model_filename")
    if isinstance(model, str) and model not in files:
        files.append(model)
    if not files:
        raise SmallarmRecordError(
            f"shared union has no materialized asset entry for smallarm tag {source_tag!r}")
    derived_from = ("launcher_tag_view_mapping.v1"
                    if union.get("asset_source") == "launcher_tag_view_mapping"
                    else "declared_private_rows.asset_files")
    return {
        "source_tag": source_tag,
        "target_tag": entry["target_stem"],
        "model_files": [name for name in files if name.lower().endswith(".mdr")],
        "textures": [name for name in files if name.lower().endswith(".bmp")],
        "icons": [],
        "status": entry.get("status") or "MATERIALIZED_SOURCE_ASSETS_RUNTIME_UNVERIFIED",
        "derived_from": derived_from,
        "base_model": entry.get("base_model"),
        "lods": list(entry.get("lods") or []),
        "missing_conditional_models": list(entry.get("missing_conditional_models") or []),
    }


# ------------------------------------------------------------- D40 requirement
def _d40_slice_map(equipment: dict[str, Any]) -> dict[str, dict[str, Any]]:
    layout = (equipment.get("memory_layout") or {}).get("weapon_definition_40_consumer_slices") or {}
    slices = layout.get("referenced_slices") or {}
    if not isinstance(slices, dict):
        raise SmallarmRecordError("equipment capture has no D40 referenced_slices object")
    return slices


def _load_d40_rows(requested: list[int], equipment: dict[str, Any] | None,
                   source_export_dir: Path | None) -> tuple[dict[int, dict[str, Any]], list[dict[str, Any]]]:
    """Resolve every requested D40 row; a missing slice is a real error.

    The equipment capture holds only the slices an earlier wave referenced
    (151 of the 166 source rows).  When a requested id is absent there, read
    the complete ``personnel_weapon_definition_40`` family from the unified
    source export instead of treating the missing slice as zero.
    """
    slices = _d40_slice_map(equipment) if equipment is not None else {}
    result: dict[int, dict[str, Any]] = {}
    provenance: list[dict[str, Any]] = []
    source_records: dict[int, dict[str, Any]] | None = None

    def _source_record(d40_id: int) -> dict[str, Any] | None:
        nonlocal source_records
        if source_export_dir is None:
            return None
        if source_records is None:
            reader = open_source_records(source_export_dir)
            records = reader.read("personnel_weapon_definition_40")
            source_records = {}
            for record in records:
                index = record.get("source_index")
                if type(index) is not int:
                    raise SmallarmRecordError(
                        f"source export D40 record has no integer source_index: {record!r:.200}")
                if index in source_records:
                    raise SmallarmRecordError(
                        f"source export declares personnel_weapon_definition_40[{index}] twice")
                source_records[index] = record
        return source_records.get(d40_id)

    for d40_id in requested:
        entry = slices.get(str(d40_id))
        if entry is not None:
            raw = bytes(entry["raw_bytes"])
            if len(raw) != D40_SLICE_STRIDE:
                raise SmallarmRecordError(
                    f"D40 {d40_id} equipment slice is {len(raw)} bytes, expected {D40_SLICE_STRIDE}")
            address = entry.get("source_slice_address")
            construction = (entry.get("slice_provenance") or {}).get("construction")
            # A published slice that was built from the physical extent is not a
            # memory-captured slice; the output keeps that distinction.
            source = ("equipment_slice_reconstructed_from_physical_extent"
                      if construction == "PAYLOAD_PLUS_NEXT_RECORD_PREFIX"
                      else "equipment_slice")
            provenance.append({"d40_id": d40_id, "source": source,
                               "construction": construction,
                               "address": address, "raw_sha1": hashlib.sha1(raw).hexdigest()})
            result[d40_id] = {"raw": raw, "address": address,
                              "provenance": provenance[-1]}
            continue
        record = _source_record(d40_id)
        if record is None:
            raise SmallarmRecordError(
                f"requested D40 {d40_id} is absent from the equipment capture "
                f"({len(slices)} slices) and no unified source export supplied it")
        raw_hex = record.get("raw_bytes")
        if not isinstance(raw_hex, str):
            raise SmallarmRecordError(
                f"source export D40 {d40_id} has no hex raw_bytes")
        raw = bytes.fromhex(raw_hex)
        if record.get("raw_size") != D40_SLICE_STRIDE or len(raw) != D40_SLICE_STRIDE:
            raise SmallarmRecordError(
                f"source export D40 {d40_id} is {len(raw)}/{record.get('raw_size')!r} bytes, "
                f"expected {D40_SLICE_STRIDE}")
        address = record.get("raw_va") or record.get("source_slice_address")
        provenance.append({"d40_id": d40_id, "source": "unified_source_export",
                           "address": address, "raw_sha1": hashlib.sha1(raw).hexdigest()})
        result[d40_id] = {"raw": raw, "address": address, "provenance": provenance[-1]}
    return result, provenance


# ------------------------------------------------- station class-2 usage
#
# A class-2 station payload is a source smallarm id, but the native class-2
# construction passes the vehicle as the model owner (host FUN_00757B80 case4
# -> FUN_005BACA0; source FUN_0075F8A0 case4 -> FUN_005C4D40).  The mounted
# object therefore never builds the independent model rig and never reads
# row+0x178; owner==0 paths do -- D40/personnel construction and the proven
# class-4/5 mount-list path (host FUN_00757F60 case1, source FUN_0075FC10
# case1).  The current host pack does not convert class-4/5 station rows, so
# that source-side usage is carried as latent evidence and never merged into
# the host class_usages; if class-4/5 conversion is enabled, the affected
# smallarm class immediately becomes required.  That distinction is a property
# of the real consumers, not of an empty D40 list: the same-run station demand
# document must state it explicitly, and anything else stays required.
STATION_CLASS2_DEMAND_SCHEMA = "aio.cmx2.station-class2-demand.v1"
# Exact consumer kinds whose native construction passes the vehicle as owner
# and never builds the independent model rig.  This is an allow-list of proven
# kinds, not a substring test: "dismounted" or an unproven *mounted* name is
# not evidence.
PROVEN_MOUNTED_ONLY_CONSUMERS = frozenset({"station_class2_mounted"})


def _load_station_class2_usage(path: Path | None) -> dict[str, Any] | None:
    """Typed per-class consumer usages from this run's station demand.

    ``class_usages`` is the explicit, sourced form.  A document without it
    (including an older station demand) contributes no downgrade evidence, so
    every class it names stays required.  The loader never infers "mounted"
    from an empty D40 list, never fills missing source ids from the class id,
    and never accepts a consumer name by substring.
    """
    if path is None:
        return None
    document = _load_json(path)
    if document.get("schema") != STATION_CLASS2_DEMAND_SCHEMA:
        raise SmallarmRecordError(
            f"station class-2 usage document {path} declares "
            f"{document.get('schema')!r}, expected {STATION_CLASS2_DEMAND_SCHEMA!r}")
    required_classes = sorted({
        int(value) for value in document.get("required_classes") or []
        if type(value) is int and not isinstance(value, bool)})
    raw_usages = document.get("class_usages")
    usages_by_class: dict[int, list[dict[str, Any]]] = {}
    if raw_usages is not None:
        if not isinstance(raw_usages, dict):
            raise SmallarmRecordError(
                f"station class-2 usage document {path}: class_usages must be an object")
        for key, entries in raw_usages.items():
            try:
                class_id = int(key)
            except (TypeError, ValueError):
                raise SmallarmRecordError(
                    f"station class-2 usage document {path}: class key {key!r} is not an integer")
            if not isinstance(entries, list):
                raise SmallarmRecordError(
                    f"station class-2 usage document {path}: class {class_id} usages must be a list")
            for item in entries:
                if not isinstance(item, dict):
                    raise SmallarmRecordError(
                        f"station class-2 usage document {path}: class {class_id} usage is not an object")
                consumer = item.get("consumer")
                if not isinstance(consumer, str) or not consumer:
                    raise SmallarmRecordError(
                        f"station class-2 usage document {path}: class {class_id} usage has no consumer")
                required = item.get("required")
                if not isinstance(required, bool):
                    raise SmallarmRecordError(
                        f"station class-2 usage document {path}: class {class_id} usage "
                        f"{consumer!r} must state required=true/false")
                source_ids = item.get("source_smallarm_ids")
                if source_ids is None:
                    # No real source context: an absent list is kept empty, never
                    # filled from the class id (a self-reference is not evidence).
                    source_ids = []
                if (not isinstance(source_ids, list)
                        or any(type(value) is not int or isinstance(value, bool)
                               for value in source_ids)):
                    raise SmallarmRecordError(
                        f"station class-2 usage document {path}: class {class_id} usage "
                        "source_smallarm_ids must be integers")
                vehicles = item.get("source_vehicle_ids") or []
                if (not isinstance(vehicles, list)
                        or any(type(value) is not int or isinstance(value, bool)
                               for value in vehicles)):
                    raise SmallarmRecordError(
                        f"station class-2 usage document {path}: class {class_id} usage "
                        "source_vehicle_ids must be integers")
                usages_by_class.setdefault(class_id, []).append({
                    "consumer": consumer,
                    "required": required,
                    "source_smallarm_ids": sorted(set(int(value) for value in source_ids)),
                    "source_vehicle_ids": sorted(set(int(value) for value in vehicles)),
                    "source_descriptor_ids": sorted(set(
                        int(value) for value in item.get("source_descriptor_ids") or []
                        if type(value) is int and not isinstance(value, bool))),
                    "evidence": item.get("evidence"),
                })
    # Source-side owner0 usages are evidence about the source consumer path,
    # not about a host-converted consumer.  They are carried and reported but
    # never merged into class_usages: a class remains optional only when every
    # *host* usage is a proven mounted-only kind.  If the host pack later
    # converts the owner0 station class, the corresponding entry moves into
    # class_usages and becomes required.
    raw_source_side = document.get("source_side_owner0_usages")
    source_side_by_class: dict[int, list[dict[str, Any]]] = {}
    if raw_source_side is not None:
        if not isinstance(raw_source_side, dict):
            raise SmallarmRecordError(
                f"station class-2 usage document {path}: source-side owner0 usages "
                "must be an object")
        for key, entries in raw_source_side.items():
            try:
                source_class_id = int(key)
            except (TypeError, ValueError):
                raise SmallarmRecordError(
                    f"station class-2 usage document {path}: source-side class key "
                    f"{key!r} is not an integer")
            if not isinstance(entries, list):
                raise SmallarmRecordError(
                    f"station class-2 usage document {path}: source-side class "
                    f"{source_class_id} usages must be a list")
            for item in entries:
                if not isinstance(item, dict):
                    raise SmallarmRecordError(
                        f"station class-2 usage document {path}: source-side class "
                        f"{source_class_id} usage is not an object")
                consumer = item.get("consumer")
                required = item.get("required")
                if not isinstance(consumer, str) or not consumer:
                    raise SmallarmRecordError(
                        f"station class-2 usage document {path}: source-side class "
                        f"{source_class_id} usage has no consumer")
                if not isinstance(required, bool):
                    raise SmallarmRecordError(
                        f"station class-2 usage document {path}: source-side class "
                        f"{source_class_id} usage {consumer!r} must state "
                        "required=true/false")
                source_side_by_class.setdefault(source_class_id, []).append({
                    "consumer": consumer,
                    "required": required,
                    "host_converted": item.get("host_converted"),
                    "source_smallarm_ids": sorted(set(
                        int(value) for value in item.get("source_smallarm_ids") or []
                        if type(value) is int and not isinstance(value, bool))),
                    "source_vehicle_ids": sorted(set(
                        int(value) for value in item.get("source_vehicle_ids") or []
                        if type(value) is int and not isinstance(value, bool))),
                    "source_descriptor_ids": sorted(set(
                        int(value) for value in item.get("source_descriptor_ids") or []
                        if type(value) is int and not isinstance(value, bool))),
                    "evidence": item.get("evidence"),
                })
    return {
        "document": str(path),
        "required_classes": required_classes,
        "class_usages": usages_by_class,
        "source_side_usages": source_side_by_class,
        "rule": (
            "only an exact proven mounted-only consumer kind "
            f"({', '.join(sorted(PROVEN_MOUNTED_ONLY_CONSUMERS))}) with explicit "
            "source smallarm and vehicle evidence may make a class's model "
            "optional; a class with no usage entry, a required usage, an unknown "
            "consumer, or any usage that is not proven mounted-only stays "
            "required"),
    }


def _class_model_required(class_id: int, d40_ids: Iterable[int],
                          usage_context: dict[str, Any] | None) -> tuple[bool, str]:
    d40 = sorted({int(value) for value in d40_ids})
    if d40:
        return True, "d40_personnel_owner0"
    if usage_context is None:
        return True, "no_station_usage_document"
    usages = usage_context["class_usages"].get(class_id)
    if not usages:
        return True, "unknown_usage"
    if any(usage["required"] for usage in usages):
        return True, "required_station_usage"
    # Only when EVERY usage is the exact proven mounted-only kind can the class
    # drop the MDR.  One legal mounted usage never masks an unknown usage.
    if all(_is_sourced_mounted_usage(usage) for usage in usages):
        return False, "mounted_only"
    return True, "unknown_usage"


def _is_sourced_mounted_usage(usage: dict[str, Any]) -> bool:
    """Only the exact proven mounted-only consumer with real source context.

    The consumer kind is matched against the allow-list, never a substring:
    ``station_class2_mounted`` qualifies while ``..._dismounted`` or an
    unproven ``xxx_mounted_xxx`` name does not.  The usage must also state
    ``required: false`` and carry both its source smallarm ids and source
    vehicle ids; an absent list was never filled from the class id.
    """
    if usage.get("required") is not False:
        return False
    if usage.get("consumer") not in PROVEN_MOUNTED_ONLY_CONSUMERS:
        return False
    return bool(usage.get("source_smallarm_ids")) and bool(
        usage.get("source_vehicle_ids"))


def _station_demand_role(model_required: bool,
                         usages: Iterable[dict[str, Any]]) -> str:
    """The demand role label, without claiming unproven mounted evidence."""
    if not model_required:
        return "mounted_only"
    optional = [usage for usage in usages if usage.get("required") is False]
    if optional and all(_is_sourced_mounted_usage(usage) for usage in optional):
        return "mixed_required_and_mounted"
    return "personnel_or_owner0"


def _class_usage_records(class_id: int, d40_ids: Iterable[int],
                         usage_context: dict[str, Any] | None) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    d40 = sorted({int(value) for value in d40_ids})
    if d40:
        records.append({
            "consumer": "d40_personnel",
            "required": True,
            "source_smallarm_ids": [class_id],
            "d40_ids": d40,
            "evidence": ("D40 consumer rows name this class; personnel construction passes "
                         "owner=0 and reads +0x178"),
        })
    if usage_context is not None:
        for usage in usage_context["class_usages"].get(class_id) or []:
            # Preserve the document's own evidence verbatim; adding the class id
            # here would manufacture source context the demand did not state.
            records.append(dict(usage))
    if not records:
        records.append({
            "consumer": "unknown_usage",
            "required": True,
            "source_smallarm_ids": [],
            "d40_ids": [],
            "evidence": "no typed usage for this class; required by default",
        })
    return records


def _class_source_side_usages(class_id: int,
                              usage_context: dict[str, Any] | None
                              ) -> list[dict[str, Any]]:
    """Source-side owner0 usages carried for visibility, never for downgrade."""
    if usage_context is None:
        return []
    entries = (usage_context.get("source_side_usages") or {}).get(class_id) or []
    return [dict(usage) for usage in entries]


def _merge_usage_records(groups: Iterable[Iterable[dict[str, Any]]]) -> list[dict[str, Any]]:
    seen: dict[str, dict[str, Any]] = {}
    for group in groups:
        for usage in group:
            key = json.dumps(usage, sort_keys=True, ensure_ascii=False)
            seen.setdefault(key, usage)
    return [seen[key] for key in sorted(seen)]


# ------------------------------------------------------- launcher tag demand
#
# The shared 0x30 name-view union is allocated by
# ``materialize_cmbs_shared_model_views.py`` from a launcher demand document.
# Producing that demand here is what closes the otherwise circular dependency:
# the full smallarm conversion needs an allocated union row, and the union
# needs a typed tag demand that only the source rows can supply.  The demand
# uses only proven source fields (source row +0x178, the source tag view row's
# stem and its three +0x20 metadata dwords); it allocates no host row and makes
# no target-index claim.
LAUNCHER_DEMAND_SCHEMA = "aio.cmx2.launcher-tag-demand.v1"
NAME_VIEW_METADATA_OFFSET = 0x20
NAME_VIEW_METADATA_DWORDS = 3
# materialize_cmbs_shared_model_views.NATIVE_NAME_ROWS / PROTECTED_NATIVE_ROWS:
# the host 0x30 table's native prefix and the two launcher rows CMSF2 ships.
HOST_NATIVE_NAME_VIEW_ROWS = 328
HOST_PROTECTED_LAUNCHER_ROWS = (232, 233)
LAUNCHER_STEM_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ -]*\Z")


def _name_view_row(table: PeTable, base: int, index: int) -> bytes:
    return table.bytes_at(base + index * NAME_VIEW_STRIDE, NAME_VIEW_STRIDE)


def _name_view_stem(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("latin-1")


def _name_view_metadata(raw: bytes) -> list[int]:
    return list(struct.unpack_from(f"<{NAME_VIEW_METADATA_DWORDS}I",
                                   raw, NAME_VIEW_METADATA_OFFSET))


def build_launcher_demand(*, required_classes: dict[int, list[int]],
                          source_rows: dict[int, bytes],
                          source_exe: Path,
                          host_exe: Path | None,
                          usage_context: dict[str, Any] | None = None) -> dict[str, Any]:
    """Typed launcher tag demand for the requested source smallarm classes.

    Each tag entry carries the real consumer usages and the merged
    ``model_required`` flag.  A class whose only consumer is an explicit
    sourced mounted-only station path keeps its union identity but does not
    require an MDR; a D40/personnel or unknown usage keeps it required, and
    same-tag usages merge with logical OR.  A mounted-only tag-zero class is a
    real demand with no tag view row: it is published in ``tag_zero_entries``
    so the full converter writes the real zero into a complete weapon row.
    """
    source_table = PeTable(source_exe, "source")
    host_table = PeTable(host_exe, "host") if host_exe is not None else None
    host_rows: dict[str, list[int]] = {}
    host_metadata: dict[int, list[int]] = {}
    if host_table is not None:
        for row_index in range(HOST_NATIVE_NAME_VIEW_ROWS):
            raw = _name_view_row(host_table, HOST_NAME_VIEW_BASE, row_index)
            stem = _name_view_stem(raw).casefold()
            if not stem:
                continue
            host_rows.setdefault(stem, []).append(row_index)
            host_metadata[row_index] = _name_view_metadata(raw)

    entries: dict[str, dict[str, Any]] = {}
    rejected: list[dict[str, Any]] = []
    tag_zero_entries: list[dict[str, Any]] = []
    for class_id in sorted(required_classes):
        d40_ids = sorted(required_classes[class_id])
        model_required, requirement_basis = _class_model_required(
            class_id, d40_ids, usage_context)
        usages = _class_usage_records(class_id, d40_ids, usage_context)
        source_side_usages = _class_source_side_usages(class_id, usage_context)
        base = {"source_smallarm_id": class_id, "d40_ids": d40_ids,
                "model_required": model_required,
                "requirement_basis": requirement_basis,
                "usages": usages,
                "source_side_usages": source_side_usages}
        source = source_rows.get(class_id)
        if source is None:
            rejected.append({**base, "reason": "SOURCE_SMALLARM_ROW_ABSENT",
                             "message": f"source smallarm table has no row {class_id}"})
            continue
        tag_index = _u32(source, 0x178)
        if tag_index == 0:
            if model_required:
                rejected.append({
                    **base, "reason": "SOURCE_MODEL_TAG_MISSING",
                    "message": (f"source smallarm {class_id} has no model tag at +0x178 "
                                f"(index 0) and a required consumer needs the model")})
                continue
            tag_zero_entries.append({
                "source_smallarm_ids": [class_id],
                "d40_ids": d40_ids,
                "model_required": False,
                "demand_role": "mounted_only",
                "requirement_basis": requirement_basis,
                "usages": usages,
                "source_side_usages": source_side_usages,
                "reason": "MOUNTED_ONLY_TAG_ZERO",
                "message": ("source +0x178 is zero; an explicit sourced mounted-only "
                            "consumer never builds the model rig, so the full row keeps "
                            "the real zero and no tag view entry is demanded"),
            })
            continue
        try:
            raw = _name_view_row(source_table, SOURCE_NAME_VIEW_BASE, tag_index)
        except SmallarmRecordError as exc:
            rejected.append({**base, "reason": "SOURCE_LAUNCHER_TAG_ROW_UNREADABLE",
                             "message": str(exc)})
            continue
        tag = _name_view_stem(raw)
        if not tag:
            rejected.append({**base, "reason": "SOURCE_LAUNCHER_TAG_STEM_EMPTY",
                             "message": f"source launcher tag row {tag_index} has an "
                                        "empty stem"})
            continue
        if not LAUNCHER_STEM_PATTERN.match(tag):
            rejected.append({**base, "reason": "SOURCE_LAUNCHER_TAG_STEM_UNSAFE",
                             "message": f"source launcher tag {tag!r} is not a safe "
                                        "model stem"})
            continue
        metadata = _name_view_metadata(raw)
        matches = host_rows.get(tag.casefold(), [])
        legacy_index = next((index for index in matches
                             if index in HOST_PROTECTED_LAUNCHER_ROWS), None)
        if host_table is None:
            legacy_status = "HOST_EXE_NOT_PROVIDED"
        elif legacy_index is not None:
            legacy_status = "PROTECTED_NATIVE_LAUNCHER_ROW_EQUAL_STEM"
        elif matches:
            legacy_status = "EQUAL_HOST_ROW_IS_NOT_A_PROTECTED_NATIVE_LAUNCHER_ROW"
        else:
            legacy_status = "NO_EQUAL_HOST_NAME_VIEW_ROW"
        key = tag.casefold()
        known = entries.get(key)
        if known is not None:
            if (known["source_tag_entry_index"] != tag_index
                    or known["metadata_dwords"] != metadata):
                rejected.append({**base, "reason": "SOURCE_LAUNCHER_TAG_DISAGREEMENT",
                                 "message": f"source tag {tag!r} is read as index "
                                            f"{tag_index} {metadata} and as index "
                                            f"{known['source_tag_entry_index']} "
                                            f"{known['metadata_dwords']}"})
                continue
            known["requested_by_source_smallarm_ids"].append(class_id)
            known["requested_by_d40_ids"] = sorted(set(known["requested_by_d40_ids"])
                                                   | set(d40_ids))
            # Same-tag usages merge with logical OR: a mounted-only request for
            # one class never downgrades a D40/personnel request for another.
            known["model_required"] = bool(known["model_required"]) or model_required
            known["usages"] = _merge_usage_records([known["usages"], usages])
            known["source_side_usages"] = _merge_usage_records(
                [known.get("source_side_usages") or [], source_side_usages])
            known["requirement_bases"] = sorted(set(known.get("requirement_bases") or [])
                                                | {requirement_basis})
            known["demand_role"] = _station_demand_role(
                known["model_required"], known["usages"])
            continue
        entries[key] = {
            "source_tag": tag,
            "source_tag_entry_index": tag_index,
            "metadata_dwords": metadata,
            "metadata_evidence": (
                f"source launcher tag view row "
                f"0x{SOURCE_NAME_VIEW_BASE + tag_index * NAME_VIEW_STRIDE:08X} "
                f"(0x{NAME_VIEW_STRIDE:X} stride), three dwords at "
                f"+0x{NAME_VIEW_METADATA_OFFSET:02X}"),
            "source_tag_row_sha1": hashlib.sha1(raw).hexdigest(),
            "legacy_index": legacy_index,
            "legacy_index_status": legacy_status,
            "host_equal_name_view_rows": matches,
            "host_equal_row_metadata": [host_metadata[index] for index in matches],
            "requested_by_source_smallarm_ids": [class_id],
            "requested_by_d40_ids": d40_ids,
            "model_required": model_required,
            "demand_role": _station_demand_role(model_required, usages),
            "requirement_bases": [requirement_basis],
            "usages": usages,
            "source_side_usages": source_side_usages,
            "status": "SOURCE_FIELDS_COMPLETE",
        }

    tag_entries = [entries[key] for key in sorted(entries)]
    reference_by_tag = {key: index + 1 for index, key in enumerate(sorted(entries))}
    document = {
        "schema": LAUNCHER_DEMAND_SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "producer": Path(__file__).name,
        "derivation": (
            "every entry comes from one source smallarm row's +0x178 tag index and "
            "that source 0x30 tag view row's stem and three +0x20 dwords; no host "
            "index is allocated and no union row is claimed"),
        "target_base_va": f"0x{HOST_NAME_VIEW_BASE:08X}",
        "stride_bytes": NAME_VIEW_STRIDE,
        "native_rows": HOST_NATIVE_NAME_VIEW_ROWS,
        "protected_native_launcher_rows": list(HOST_PROTECTED_LAUNCHER_ROWS),
        "tag_entries": tag_entries,
        "tag_zero_entries": tag_zero_entries,
        "rejected_tags": rejected,
        "summary": {
            "requested_classes": sorted(required_classes),
            "tag_entries": len(tag_entries),
            "tag_zero_entries": len(tag_zero_entries),
            "rejected_tags": len(rejected),
            "classes_by_tag": {entry["source_tag"]: entry[
                "requested_by_source_smallarm_ids"] for entry in tag_entries},
            "model_required_tags": [entry["source_tag"] for entry in tag_entries
                                    if entry["model_required"]],
            "mounted_only_tags": [entry["source_tag"] for entry in tag_entries
                                  if not entry["model_required"]],
            "tag_zero_source_smallarm_ids": [entry["source_smallarm_ids"]
                                             for entry in tag_zero_entries],
            "rejected_reasons": dict(collections.Counter(
                item["reason"] for item in rejected)),
            "host_equal_tags": {entry["source_tag"]: entry["host_equal_name_view_rows"]
                                for entry in tag_entries},
            "entry_refs": reference_by_tag,
        },
        "limits": [
            "This document is a demand, not a union allocation: index, target stem "
            "and pack assets are assigned by materialize_cmbs_shared_model_views.py.",
            "metadata_dwords are the source tag view row's own +0x20 dwords; an "
            "unreadable or empty row is rejected, never zero-filled.",
            "legacy_index is set only for a protected native launcher row "
            f"{list(HOST_PROTECTED_LAUNCHER_ROWS)} with an equal stem; an equal "
            "stem elsewhere is evidence, not a reusable native row.",
            "A source tag without proven metadata is not published here, so the "
            "full conversion still refuses that class.",
            "model_required is the logical OR over the class's real usages; only an "
            "explicit sourced mounted-only station usage makes it false, and a "
            "mounted-only tag-zero row is published in tag_zero_entries instead of "
            "being rejected or given a fake tag view.",
        ],
    }
    return document


# ---------------------------------------------------------------- Ammo helpers
def _ammo_rows(path: Path, title: str) -> dict[int, bytes]:
    doc = _load_json(path)
    if doc.get("schema") != "aio.ghidra.ammo.capture.v1" or doc.get("title") != title:
        raise SmallarmRecordError(f"unexpected {title} Ammo capture: {path}")
    stride = int(doc["stride"])
    return {int(row["id"]): bytes.fromhex(row["raw_hex"]) for row in doc["rows"]
            if len(bytes.fromhex(row["raw_hex"])) == stride}


# --------------------------------------------------------------- field compare
def _compare_row(source_id: int, source: bytes, host_id: int, host: bytes,
                 context: dict[str, Any]) -> list[dict[str, Any]]:
    source_names = context["source_names"]
    host_names = context["host_names"]
    source_tags: TagStemTable = context["source_tags"]
    host_tags: TagStemTable = context["host_tags"]
    sound: SoundLabelResolver = context["sound"]
    crosswalk: AmmoCrosswalk = context["crosswalk"]
    findings: list[dict[str, Any]] = []

    for offset in sorted(FIELD_POLICY):
        kind = FIELD_POLICY[offset]
        if kind == "byte_gate":
            continue
        a, b = _u32(source, offset), _u32(host, offset)
        finding = {"offset": f"0x{offset:03X}",
                   "view_offset": (f"0x{offset - SOURCE_VIEW_ORIGIN:03X}"
                                   if offset >= SOURCE_VIEW_ORIGIN else None),
                   "kind": kind, "source_value": a, "host_value": b}
        if kind == "self_index":
            finding.update(status="TITLE_LOCAL", note="row's own index; never copied")
        elif kind == "title_local_token":
            finding.update(status="RESOLVED_EQUAL" if a == b else "TITLE_LOCAL",
                           note="per-title persistent key; equality is an identity signal")
            if a == b:
                finding["identity_signal"] = True
        elif kind in ("text_name1", "text_name2", "text_category"):
            source_text, host_text = source_names.get(a, ""), host_names.get(b, "")
            finding.update(source_text=source_text, host_text=host_text)
            if a == b:
                finding["status"] = "RESOLVED_EQUAL"
            elif source_text == host_text:
                finding["status"] = "RESOLVED_TEXT_EQUAL"
            else:
                finding["status"] = "OBSERVED_DIFFERENCE"
        elif kind == "tag_index":
            source_tag = source_tags.stem(a) if a else ""
            host_tag = host_tags.stem(b) if b else ""
            finding.update(source_text=source_tag, host_text=host_tag)
            if a == b:
                finding["status"] = "RESOLVED_EQUAL"
            elif source_tag and source_tag == host_tag:
                finding["status"] = "RESOLVED_TEXT_EQUAL"
            else:
                finding["status"] = "OBSERVED_DIFFERENCE"
                finding["note"] = (
                    "host native row carries a different model-name stem; the source model "
                    "requires a shared-union tag row, so a whole-row native reuse is blocked")
        elif kind == "sound_event_id":
            translation = sound.resolve(a)
            host_label = sound.host.label(b) if b <= sound.host.bound else ""
            finding.update(translation)
            finding["host_label"] = host_label
            finding["title_local"] = True
            if a == 0 and b == 0:
                finding["status"] = "RESOLVED_EMPTY_SOUND"
            elif (translation.get("target_value") is not None
                  and translation.get("target_value") == b
                  and translation.get("target_label") == host_label):
                finding["status"] = "RESOLVED_SOUND_LABEL_EQUAL"
            elif translation.get("target_value") is None:
                finding["status"] = "UNRESOLVED_INPUT"
            else:
                finding["status"] = "OBSERVED_DIFFERENCE"
                finding["note"] = "host row fires a different Packet_Sound event"
        elif kind == "counter_category":
            mapped = crosswalk.counter_target(a)
            finding.update(mapped)
            if a == b and mapped["target_category"] == b:
                finding["status"] = "RESOLVED_EQUAL"
            elif mapped.get("target_category") == b:
                finding["status"] = "RESOLVED_MAPPED"
            elif mapped.get("target_category") is None:
                finding["status"] = "UNRESOLVED_INPUT"
            else:
                finding["status"] = "OBSERVED_DIFFERENCE"
        elif kind == "material_id":
            materials: MaterialIdCrosswalk = context["materials"]
            source_probe = materials.source_probe(a)
            host_probe = materials.host_probe(b)
            source_chain = source_probe.get("chain")
            host_chain = host_probe.get("chain")
            finding.update(source_material_id=a, host_material_id=b,
                           source_chain=MaterialIdCrosswalk._summary(source_chain),
                           host_chain=MaterialIdCrosswalk._summary(host_chain),
                           source_probe_reason=source_probe.get("reason"),
                           host_probe_reason=host_probe.get("reason"))
            if source_chain is None or host_chain is None:
                finding["status"] = "UNRESOLVED_INPUT"
            elif MaterialIdCrosswalk.consumed_equal(source_chain, host_chain):
                finding["status"] = "RESOLVED_EQUAL" if a == b else "RESOLVED_MAPPED"
                finding["availability"] = source_chain["availability"]
            else:
                finding["status"] = "OBSERVED_DIFFERENCE"
                finding["note"] = (
                    "the candidate host row's material chain differs from the source chain "
                    "on a reviewed reader's bytes; the availability outcome would change")
        elif kind in ("shared_numeric", "shared_float", "shared_enum"):
            if a == b:
                finding["status"] = "RESOLVED_EQUAL"
            else:
                finding["status"] = "OBSERVED_DIFFERENCE"
                if kind == "shared_float":
                    finding["source_float"] = _float(source, offset)
                    finding["host_float"] = _float(host, offset)
                if offset == 0x04C:
                    finding["reader_note"] = (
                        "source +0x4C raw getter 0x005C1887 and predicate 0x005C185E "
                        "(arg==0 && value!=3); host FUN_005BB5A0 raw and FUN_005BB570 "
                        "predicate.  The value is a shared 0..3 enum; the raw getter "
                        "exposes the difference to its callers, so it blocks a whole-row "
                        "native reuse.")
        else:  # pragma: no cover - policy table is closed
            raise SmallarmRecordError(f"unhandled policy kind {kind}")
        findings.append(finding)

    gate_a, gate_b = source[0x17C], host[0x17C]
    findings.append({"offset": "0x17C", "kind": "byte_gate", "width": 1,
                     "source_value": gate_a, "host_value": gate_b,
                     "status": "RESOLVED_EQUAL" if gate_a == gate_b else "OBSERVED_DIFFERENCE"})

    for slot in range(AMMO_SLOT_LIMIT):
        offset = AMMO_LIST_OFFSET + slot * AMMO_SLOT_STRIDE
        source_ammo = _u32(source, offset)
        host_ammo = _u32(host, offset)
        if source_ammo == 0 and host_ammo == 0:
            continue
        resolution = crosswalk.resolve(source_ammo)
        same_quantities = (source[offset + 4:offset + 12] == host[offset + 4:offset + 12])
        entry = {
            "offset": f"0x{offset:03X}", "kind": "ammo_list", "slot": slot,
            "source_ammo_id": source_ammo, "host_ammo_id": host_ammo,
            "source_quantity": _float(source, offset + 4),
            "source_second_scalar": _float(source, offset + 8),
            "quantities_equal": same_quantities,
            "ammo_resolution": resolution,
        }
        target = resolution.get("target_ammo_id")
        if target is None:
            entry["status"] = "UNRESOLVED_INPUT"
        elif not same_quantities:
            entry["status"] = "OBSERVED_DIFFERENCE"
        elif target == host_ammo:
            entry["status"] = "RESOLVED_EQUAL" if source_ammo == host_ammo else "RESOLVED_MAPPED"
        else:
            entry["status"] = "OBSERVED_DIFFERENCE"
            entry["note"] = "host row references a different Ammo row for the same slot"
        findings.append(entry)

    findings.append(_compare_step_profile(source_id, source, host_id, host))
    return findings


def _step_blocks(raw: bytes, *, block_stride: int, entry_limit: int,
                 qualifier_offset: int) -> list[dict[str, Any]]:
    blocks: list[dict[str, Any]] = []
    base = STEP_BLOCK_OFFSET
    while base + 8 <= len(raw):
        first, count = _u32(raw, base), _u32(raw, base + 4)
        if count > entry_limit:
            raise SmallarmRecordError(
                f"step profile at +0x{base:03X} declares {count} entries, above the {entry_limit} the consumer walks")
        entries = []
        for index in range(count):
            offset = base + index * 12
            entries.append({
                "date_key": _u32(raw, offset),
                "threshold": _u32(raw, offset + 4),
                "value": _u32(raw, offset + 8),
            })
        blocks.append({"block_offset": f"0x{base:03X}", "first_dword": first,
                       "entry_count": count, "entries": entries,
                       "all_zero": not any(raw[base:base + 8 + count * 12])})
        qualifier = base + qualifier_offset
        if qualifier + 4 > len(raw) or _u32(raw, qualifier) == 0:
            break
        base += block_stride
        if base + 8 > len(raw):
            break
    return blocks


def _compare_step_profile(source_id: int, source: bytes, host_id: int,
                          host: bytes) -> dict[str, Any]:
    source_blocks = _step_blocks(source, block_stride=0x88, entry_limit=11, qualifier_offset=0x84)
    host_blocks = _step_blocks(host, block_stride=0x1C, entry_limit=2, qualifier_offset=0x18)
    source_empty = not any(source[STEP_BLOCK_OFFSET:])
    host_empty = not any(host[STEP_BLOCK_OFFSET:])
    entry = {"offset": f"0x{STEP_BLOCK_OFFSET:03X}", "kind": "step_profile",
             "source_blocks": source_blocks, "host_blocks": host_blocks,
             "source_all_zero": source_empty, "host_all_zero": host_empty,
             "truncation_safe": True}
    if source_empty:
        entry["status"] = "RESOLVED_EQUAL"
        entry["note"] = "source date-phased block is all zero, so the host block carries every value"
        return entry
    if source_empty != host_empty:
        entry["truncation_safe"] = False
        entry["status"] = "UNRESOLVED_INPUT"
        entry["note"] = "source block is non-empty; the host block has a smaller capacity"
        return entry
    entry["status"] = "UNRESOLVED_INPUT"
    entry["truncation_safe"] = False
    return entry


# ------------------------------------------------------------- private row build
def _allocate_private_layout(host_rows: dict[int, bytes]) -> dict[str, Any]:
    used_tokens = {_u32(row, 0x04) for key, row in host_rows.items() if key}
    token_base = max(used_tokens) + 1 if used_tokens else DEFAULT_PRIVATE_TOKEN_BASE
    while token_base in used_tokens:
        token_base += 1
    return {
        "index_mode": PRIVATE_INDEX_MODE,
        "first_private_index": HOST_ROW_LIMIT,
        "used_host_tokens": sorted(used_tokens),
        "private_token_base": token_base,
        "native_row_count": len(host_rows),
    }


def _compile_step_profile(source: bytes) -> dict[str, Any]:
    blocks = _step_blocks(source, block_stride=0x88, entry_limit=11, qualifier_offset=0x84)
    source_tail = source[STEP_BLOCK_OFFSET:]
    if not any(source_tail):
        return {"status": "RESOLVED_ZERO_PROFILE",
                "target_tail_hex": "00" * (HOST_STRIDE - STEP_BLOCK_OFFSET),
                "source_blocks": blocks,
                "note": "source and host date-phased blocks are both all zero"}
    fits_inline = len(blocks) <= 1 and all(block["entry_count"] <= 2 for block in blocks)
    if fits_inline:
        tail = bytearray(HOST_STRIDE - STEP_BLOCK_OFFSET)
        block = blocks[0] if blocks else None
        if block is not None:
            struct.pack_into("<II", tail, 0, block["first_dword"], block["entry_count"])
            for index, entry in enumerate(block["entries"]):
                struct.pack_into("<III", tail, index * 12,
                                 entry["date_key"], entry["threshold"], entry["value"])
            qualifier = _u32(source, STEP_BLOCK_OFFSET + 0x84)
            struct.pack_into("<I", tail, 0x18, qualifier)
        return {"status": "RESOLVED_INLINE_PROFILE", "target_tail_hex": bytes(tail).hex(),
                "source_blocks": blocks}
    return {"status": "SIDE_TABLE_PROFILE_COMPILE_REQUIRED",
            "target_tail_hex": "00" * (HOST_STRIDE - STEP_BLOCK_OFFSET),
            "source_blocks": blocks,
            "source_tail_hex": source_tail.hex(),
            "note": ("source blocks exceed the target inline capacity; compile them through the "
                     "primary step-profile side table, never truncate to two entries")}


def _tag_requirement(union_entry: dict[str, Any], source_tag: str,
                     source_tag_index: int, union_path: Path) -> dict[str, Any]:
    index = int(union_entry["index"])
    declared = union_entry.get("declared_index")
    union_index = union_entry.get("union_index")
    target = union_entry["target_stem"]
    metadata = union_entry.get("metadata_dwords")
    if not isinstance(metadata, list) or len(metadata) != 3 or any(type(v) is not int for v in metadata):
        raise SmallarmClassRejection(
            "SHARED_UNION_TAG_METADATA_MISSING",
            f"shared-union tag {source_tag!r} has no three metadata dwords")
    # AddPersonnelSmallarmTagEntry requires id+1 == index+1.  The union row's
    # own +0x2C next-prefix is owned by the shared name-view installer, not by
    # this field.
    id_plus_one = index + 1
    if id_plus_one > 0xFFFF:
        raise SmallarmClassRejection(
            "SHARED_UNION_TAG_INDEX_OVERFLOW",
            f"shared-union tag {source_tag!r} index {index} exceeds the tag table's 16-bit domain")
    name_bytes = target.encode("latin-1")[:TAG_NAME_BYTES].ljust(TAG_NAME_BYTES, b"\x00")
    return {
        "source_tag": source_tag,
        "source_tag_entry_index": source_tag_index,
        # The pack loader reads ``index`` as the row's allocation target in the
        # shared 0x30 name-view union; the other two keys stay as the producer's
        # own provenance for the declared and assigned indices.
        "index": index,
        "target_tag_entry_index": index,
        "declared_index": declared,
        "union_index": union_index,
        "index_basis": union_entry.get("index_basis"),
        "target_stem": target,
        "name": target,
        "name_bytes_hex": name_bytes.hex(),
        "metadata_dwords": metadata,
        "metadata_evidence": (union_entry.get("source_metadata_evidence")
                              or f"{union_path} entry {index}"),
        "id_plus_one": id_plus_one,
        "previous_index": (declared if union_index is not None and declared is not None
                           and declared != index else union_entry.get("previous_index")),
        "target_model_filename": union_entry.get("target_model_filename"),
        "status": ("SHARED_NAME_VIEW_UNION_INDEX" if union_index is not None
                   else "SHARED_UNION_DECLARED_INDEX_PIPELINE_ASSIGNS_UNION"),
        "union_document": str(union_path),
    }


def _build_private_row(source_id: int, source: bytes, *, index: int, token: int,
                       context: dict[str, Any],
                       name_namespace: PreparedNameNamespace,
                       union: dict[str, Any],
                       union_path: Path,
                       tag_state: dict[int, dict[str, Any]],
                       identity_host_id: int | None,
                       model_required: bool = True,
                       requirement_basis: str = "unknown_usage",
                       class_usages: list[dict[str, Any]] | None = None,
                       aio_private_sound: bool = False) -> dict[str, Any]:
    source_names = context["source_names"]
    source_tags: TagStemTable = context["source_tags"]
    sound: SoundLabelResolver = context["sound"]
    crosswalk: AmmoCrosswalk = context["crosswalk"]
    host_rows: dict[int, bytes] = context["host_rows"]

    target = bytearray(source[:HOST_STRIDE])
    intents: list[dict[str, Any]] = []
    unresolved: list[dict[str, Any]] = []

    def write(offset: int, width: int, value: int, kind: str, status: str,
              evidence: str, **extra: Any) -> None:
        raw = value.to_bytes(width, "little")
        target[offset:offset + width] = raw
        intent = {"offset_bytes": offset, "width_bytes": width, "kind": kind,
                  "source_raw_hex": source[offset:offset + width].hex(),
                  "target_raw_hex": raw.hex(), "status": status, "evidence": evidence}
        intent.update(extra)
        intents.append(intent)

    write(0x000, 4, index, "self_index", "ALLOCATED_DENSE_TAIL_INDEX",
          "dense union index; consumers read row +0x00 as the row id")
    write(0x004, 4, token, "title_local_token", "ALLOCATED_PRIVATE_TOKEN",
          "host rows 1..30 already use other tokens; appended rows take fresh keys")

    for offset, kind in ((0x00C, "text_name1"), (0x010, "text_name2"), (0x014, "text_category")):
        source_index = _u32(source, offset)
        text = source_names.get(source_index)
        if source_index == 0 and not text:
            write(offset, 4, 0, kind, "EMPTY_TEXT", "source index 0 is the empty name",
                  source_name_index=0, source_text="")
            continue
        try:
            binding = name_namespace.project(source_index, text)
        except NameNamespaceConflict as exc:
            unresolved.append({"offset": f"0x{offset:03X}", "kind": kind,
                               "source_index": source_index, "source_text": text,
                               "status": exc.reason, "message": str(exc)})
            write(offset, 4, 0, kind, "UNRESOLVED_WROTE_ZERO", str(exc),
                  source_text=text, source_name_index=source_index)
            continue
        write(offset, 4, int(binding["target_host_name_index"]), kind,
              binding["name_binding_mode"],
              "prepared Name namespace: the source ordinal is resolved by source index "
              "and source text; an existing host ordinal is reused only for one uniquely "
              "identical complete Name block, otherwise the appended prepared ordinal is "
              "written",
              source_text=binding["source_text"], source_name_index=source_index,
              name_namespace_ref=f"name_namespace.json#/entries/{source_index}",
              requires_name_resource_extension=bool(
                  binding["requires_name_resource_extension"]),
              existing_host_name_index=binding.get("existing_host_name_index"),
              existing_host_name_match_basis=binding.get(
                  "existing_host_name_match_basis"),
              prepared_host_name_index=binding.get("prepared_host_name_index"))

    if aio_private_sound:
        # The shipped AIO private definition is the only correct consumer of this
        # cell: it is the definition this run's own sound export emits for the
        # source id, so the row must carry that private id instead of a host
        # event index.  ``aio_sound_private_id`` is the one identity rule
        # (base + source id, with its accepted range), never a second constant.
        from build_resource_manifest import aio_sound_private_id
        source_sound = _u32(source, 0x040)
        if source_sound == 0:
            write(0x040, 4, 0, "sound_event_id", "SOURCE_EMPTY_SOUND_EVENT",
                  "the source row names no Packet_Sound event; the captured zero is preserved",
                  source_value=0)
        else:
            try:
                private_sound = aio_sound_private_id(source_sound)
            except ValueError as exc:
                raise SmallarmRecordError(
                    f"smallarm {source_id} +0x040 sound id {source_sound} has no AIO private "
                    f"identity: {exc}") from exc
            write(0x040, 4, private_sound, "sound_event_id",
                  "AIO_PRIVATE_SOUND_DEFINITION",
                  "Packet_Sound event id served by this run's shipped AIO private definition; "
                  "no host registry index is written, and a missing definition is a build failure",
                  source_value=source_sound, private_definition_id=private_sound)
    else:
        translation = sound.resolve(_u32(source, 0x040))
        if translation.get("target_value") is not None:
            write(0x040, 4, int(translation["target_value"]), "sound_event_id",
                  translation["status"],
                  "Packet_Sound event id translated by unique exact registry label, not copied",
                  source_label=translation.get("source_label"),
                  target_label=translation.get("target_label"))
        else:
            unresolved.append({"offset": "0x040", "kind": "sound_event_id",
                               "source_value": _u32(source, 0x040),
                               "source_label": translation.get("source_label"),
                               "status": translation["status"],
                               "note": "no unique target sound-event label; a caller mapping is required"})
            write(0x040, 4, 0, "sound_event_id", "UNRESOLVED_WROTE_ZERO",
                  "no unique target sound-event label for this event id")

    source_enum = _u32(source, 0x04C)
    write(0x04C, 4, source_enum, "shared_enum", "SOURCE_SHARED_ENUM_COPIED",
          "shared 0..3 enum (raw/predicate getters); copied verbatim, never translated",
          source_value=source_enum,
          host_family_value=(_u32(host_rows[identity_host_id], 0x04C)
                             if identity_host_id in host_rows else None))

    source_tag_index = _u32(source, 0x178)
    source_tag = source_tags.stem(source_tag_index) if source_tag_index else ""
    usages = list(class_usages or [])
    requirement: dict[str, Any] | None = None
    if not source_tag:
        if model_required:
            raise SmallarmClassRejection(
                "SOURCE_MODEL_TAG_MISSING",
                f"source smallarm {source_id} has no model tag at +0x178 "
                f"(index {source_tag_index}) and a required consumer needs the model")
        # Explicit, sourced mounted-only demand: the class-2 constructor passes
        # the vehicle as owner, so no model rig is built and +0x178 is never
        # read.  The real zero is written and the complete weapon row is still
        # emitted; no tag view entry or asset is demanded.
        write(0x178, 4, 0, "tag_index", "MOUNTED_ONLY_TAG_ZERO",
              "source +0x178 is zero; an explicit sourced mounted-only consumer "
              "does not construct the model rig or read the tag",
              source_tag_index=0, model_required=False,
              requirement_basis=requirement_basis, usages=usages)
    else:
        union_entry = _find_union_tag(union, source_tag)
        requirement = _tag_requirement(union_entry, source_tag, source_tag_index, union_path)
        requirement["model_required"] = model_required
        requirement["requirement_basis"] = requirement_basis
        requirement["usages"] = usages
        requirement["demand_role"] = _station_demand_role(model_required, usages)
        index_key = int(requirement["target_tag_entry_index"])
        conflict = tag_state.get(index_key)
        if conflict is not None and conflict["source_tag"] != source_tag:
            raise SmallarmClassRejection(
                "SHARED_UNION_TAG_INDEX_CONFLICT",
                f"shared-union index {requirement['target_tag_entry_index']} is claimed by "
                f"both {conflict['source_tag']!r} and {source_tag!r}")
        if conflict is not None:
            # Same tag, another class: required is the logical OR over every
            # usage, so a mounted-only request never downgrades a D40/personnel
            # request for the shared tag.
            conflict["model_required"] = bool(conflict.get("model_required", True)) or model_required
            conflict["usages"] = _merge_usage_records(
                [conflict.get("usages") or [], usages])
            conflict["requirement_bases"] = sorted(
                set(conflict.get("requirement_bases") or []) | {requirement_basis})
            conflict["demand_role"] = _station_demand_role(
                conflict["model_required"], conflict["usages"])
            requirement = conflict
        else:
            requirement["requirement_bases"] = [requirement_basis]
            tag_state[index_key] = requirement
        write(0x178, 4, int(requirement["target_tag_entry_index"]), "tag_index",
              requirement["status"],
              "index taken from the shared 0x30 union document; a declared identity is "
              "remapped by InstallPersonnelSmallArmTableUnion to the assigned union row",
              source_text=source_tag, target_stem=requirement["target_stem"],
              declared_index=requirement.get("declared_index"),
              union_index=requirement.get("union_index"),
              index_basis=requirement.get("index_basis"),
              model_required=requirement["model_required"],
              requirement_basis=requirement.get("requirement_basis"),
              usages=requirement.get("usages"))

    counter = crosswalk.counter_target(_u32(source, 0x174))
    if counter.get("target_category") is not None:
        write(0x174, 4, int(counter["target_category"]), "counter_category",
              counter["status"],
              "counter category from the crosswalk's exact Name text + flags + icon "
              "mapping (native 0..37 or a private 0x44000000|ordinal category)",
              crosswalk_status=counter.get("crosswalk_status"),
              reference_value_u32=counter.get("target_category"))
    else:
        # A nonzero counter category without a resolved target is a real
        # rejection, not a zero-padded row: writing zero would make the row
        # look ready while pointing at the empty native category.  The source
        # row's real category stays in ``source_head.counter_category_raw`` so
        # the next Ammo pass can emit the private category and re-run.
        raise SmallarmClassRejection(
            "COUNTER_CATEGORY_UNMAPPED",
            f"source smallarm {source_id} carries counter category "
            f"{_u32(source, 0x174)} with no native or private crosswalk target "
            f"(crosswalk status {counter.get('crosswalk_status')!r}); a nonzero "
            "category is never written as zero")

    # +0x34 is the material-chain id consumed by the paired availability test.
    # The raw source number is not evidence: the host chain must reproduce
    # every reviewed reader's bytes at that number, or a unique equivalent host
    # id is used; a chain with no equivalent refuses the class instead of
    # writing a foreign index or a fabricated zero.
    materials: MaterialIdCrosswalk = context["materials"]
    material = materials.resolve(_u32(source, 0x034))
    material_binding = {
        "source_material_id": material["source_material_id"],
        "target_material_id": material["target_material_id"],
        "status": material["status"],
        "availability": material["availability"],
        "identity_numeric": material["identity_numeric"],
        # Legacy binding key: now the defined source primary-array extent, not
        # a scan-derived count.  Both per-title extents travel separately so
        # the loader/consumer can see the host was not limited by the source.
        "source_material_key_count": material["source_material_key_count"],
        "source_primary_count": material["source_primary_count"],
        "host_primary_count": material["host_primary_count"],
        "candidate_scope": material["candidate_scope"],
        "domain_verified": material["domain_verified"],
        "source_chain": material["source_chain"],
        "host_chain": material["host_chain"],
    }
    for key in ("source_probe", "host_same_probe", "host_candidates_checked",
                "host_candidates_unreadable", "equivalent_host_ids"):
        if material.get(key) is not None:
            material_binding[key] = material[key]
    if material["status"] not in MATERIAL_RESOLVED_STATUSES:
        raise SmallarmClassRejection(
            "MATERIAL_ID_UNMAPPED",
            f"source smallarm {source_id} carries material id "
            f"{material['source_material_id']} at +0x34 with no consumer-closed host "
            f"equivalent ({material['status']}); neither the source number nor zero is "
            "written because either would change the native availability count",
            detail={"material_binding": material_binding})
    write(0x034, 4, int(material["target_material_id"]), "material_id",
          material["status"],
          "material record chain equality at the consumer addresses: primary first "
          "DWORD, secondary +0x00..+0x1F and tertiary +0x00..+0x13; the paired "
          "counter consumer (source 0x005C2077..0x005C2093, host "
          "0x005BBD8C..0x005BBDA1) then yields the same availability boolean",
          material_binding=material_binding)

    ammo_slots = []
    for slot in range(AMMO_SLOT_LIMIT):
        offset = AMMO_LIST_OFFSET + slot * AMMO_SLOT_STRIDE
        source_ammo = _u32(source, offset)
        if source_ammo == 0:
            continue
        resolution = crosswalk.resolve(source_ammo)
        entry = {"slot": slot, "offset": f"0x{offset:03X}",
                 "source_ammo_id": source_ammo,
                 "quantity_f32": _float(source, offset + 4),
                 "second_scalar_f32": _float(source, offset + 8),
                 "ammo_resolution": resolution}
        if resolution.get("target_ammo_id") is not None:
            value = int(resolution["target_ammo_id"])
            write(offset, 4, value, "ammo_list", resolution["status"],
                  "unified Ammo crosswalk target id", slot=slot, source_ammo_id=source_ammo)
            entry["target_ammo_id"] = value
            entry["status"] = "RESOLVED"
        else:
            entry["target_ammo_id"] = None
            entry["status"] = "UNRESOLVED"
            unresolved.append({"offset": f"0x{offset:03X}", "kind": "ammo_list", "slot": slot,
                               "source_ammo_id": source_ammo,
                               "status": resolution["status"],
                               "crosswalk_status": resolution.get("crosswalk_status")})
            write(offset, 4, 0, "ammo_list", "UNRESOLVED_WROTE_ZERO",
                  "no crosswalk-approved host Ammo row for this source munition",
                  slot=slot, source_ammo_id=source_ammo)
        ammo_slots.append(entry)

    step = _compile_step_profile(source)
    tail = bytes.fromhex(step["target_tail_hex"])
    target[STEP_BLOCK_OFFSET:STEP_BLOCK_OFFSET + len(tail)] = tail
    if step["status"] == "SIDE_TABLE_PROFILE_COMPILE_REQUIRED":
        unresolved.append({"offset": f"0x{STEP_BLOCK_OFFSET:03X}", "kind": "step_profile",
                           "status": step["status"], "blocks": step["source_blocks"],
                           "note": step["note"]})

    shared_copied = []
    for offset in sorted(FIELD_POLICY):
        kind = FIELD_POLICY[offset]
        if kind not in ("shared_numeric", "shared_float", "shared_enum"):
            continue
        entry = {"offset_bytes": offset, "kind": kind,
                 "value": _u32(source, offset),
                 "status": "SOURCE_SHARED_VALUE_COPIED",
                 "evidence": "field semantics are shared by the recorded consumers in both titles"}
        if offset == 0x04C:
            entry["reader_note"] = (
                "shared 0..3 enum; source raw 0x005C1887/predicate 0x005C185E, host "
                "FUN_005BB5A0/FUN_005BB570.  The raw value is preserved for private rows.")
        shared_copied.append(entry)
    shared_copied.append({"offset_bytes": 0x17C, "kind": "byte_gate",
                          "value": source[0x17C], "status": "SOURCE_SHARED_VALUE_COPIED",
                          "evidence": "kind-1 emission gate byte"})

    name_bindings = [
        {"offset": f"0x{intent['offset_bytes']:03X}", "kind": intent["kind"],
         "source_name_index": intent.get("source_name_index"),
         "source_text": intent.get("source_text"),
         "target_host_name_index": int.from_bytes(
             bytes.fromhex(intent["target_raw_hex"]), "little"),
         "name_binding_mode": intent["status"],
         "requires_name_resource_extension": bool(
             intent.get("requires_name_resource_extension")),
         "existing_host_name_index": intent.get("existing_host_name_index"),
         "existing_host_name_match_basis": intent.get("existing_host_name_match_basis"),
         "prepared_host_name_index": intent.get("prepared_host_name_index")}
        for intent in intents
        if intent["kind"] in ("text_name1", "text_name2", "text_category")
    ]

    return {
        "target_private_row_index": index,
        "target_private_token": token,
        "target_row_hex": bytes(target).hex(),
        "target_row_len": len(target),
        "target_row_sha1": hashlib.sha1(bytes(target)).hexdigest(),
        "target_row_all_zero": not any(target),
        "field_intents": intents,
        "name_bindings": name_bindings,
        "requires_name_resource_extension": any(
            binding["requires_name_resource_extension"] for binding in name_bindings),
        "shared_fields_copied": shared_copied,
        "material_binding": material_binding,
        "unresolved_fields": unresolved,
        "ammo_literal_slots": ammo_slots,
        "source_step_profile_blocks": step["source_blocks"],
        "step_profile_compile": step,
        "source_tail_beyond_host_row_hex": source[HOST_STRIDE:].hex(),
        "source_tail_all_zero": not any(source[HOST_STRIDE:]),
        "identity_host_smallarm_id": identity_host_id,
        "model_required": model_required,
        "requirement_basis": requirement_basis,
        "usages": usages,
        "tag_requirement": requirement,
        "complete_host_record_emitted": True,
        "runtime_ready": not unresolved,
    }


# ---------------------------------------------------------------- public build
def _closure_requirements(closure_paths: Iterable[Path]) -> tuple[list[int], list[dict[str, Any]]]:
    ids: list[int] = []
    refs: list[dict[str, Any]] = []
    for closure_path in closure_paths:
        path = Path(closure_path)
        closure = _load_json(path)
        if closure.get("schema") != CLOSURE_SCHEMA:
            raise SmallarmRecordError(
                f"closure {path} declares {closure.get('schema')!r}, expected {CLOSURE_SCHEMA!r}")
        needed = closure.get("needed_weapon_definition_40_ids")
        if not isinstance(needed, list):
            raise SmallarmRecordError(f"closure {path} has no needed_weapon_definition_40_ids list")
        if any(type(value) is not int or value < 0 for value in needed):
            raise SmallarmRecordError(f"closure {path} has a non-integer D40 id")
        ids.extend(int(value) for value in needed)
        refs.append({"path": str(path),
                     "closure_revision": closure.get("closure_revision"),
                     "roots": closure.get("roots"),
                     "needed_weapon_definition_40_ids": sorted(int(v) for v in needed)})
    return ids, refs


def resolve_smallarm_requirements(*, equipment_capture_path: Path | None,
                                  source_record_input: Path | None,
                                  closure_paths: Iterable[Path] | None,
                                  d40_ids: Iterable[int] | None,
                                  required_class_ids: Iterable[int] | None,
                                  station_class2_demand_path: Path | None = None
                                  ) -> dict[str, Any]:
    """Turn every requirement input into D40 rows and required source classes."""
    closure_ids, closure_refs = _closure_requirements(closure_paths or [])
    explicit_ids = [int(value) for value in (d40_ids or [])]
    requested_d40 = sorted(set(closure_ids + explicit_ids))
    explicit_classes = sorted({int(value) for value in (required_class_ids or [])})
    for class_id in explicit_classes:
        if not 0 < class_id < D40_DIRECT_CLASS_LIMIT:
            raise SmallarmRecordError(
                f"required smallarm class {class_id} is outside the emitter class "
                f"domain 1..{D40_DIRECT_CLASS_LIMIT - 1}")
    if not requested_d40 and not explicit_classes:
        raise SmallarmRecordError(
            "no smallarm requirement: pass one or more explicit --closure documents, "
            "--d40-id and/or --require-class")

    equipment = (_load_json(equipment_capture_path)
                 if equipment_capture_path is not None else None)
    d40_rows_raw, d40_provenance = _load_d40_rows(
        requested_d40, equipment, source_record_input)

    d40_rows: list[dict[str, Any]] = []
    required_classes: dict[int, list[int]] = {}
    conditional_classes: dict[int, dict[str, Any]] = {}
    for d40_id in requested_d40:
        entry = d40_rows_raw[d40_id]
        raw = entry["raw"]
        class_id = _u32(raw, D40_CLASS_OFFSET)
        conditional_spec = _conditional_class_spec(class_id)
        if class_id == 0:
            status = "ZERO_CLASS_NO_SMALLARM"
        elif class_id < D40_DIRECT_CLASS_LIMIT:
            status = "DIRECT_EMITTER_CLASS"
        elif conditional_spec is not None:
            status = "CONDITIONAL_CLASS_TWO_BRANCH_SELECTOR"
        else:
            status = "CLASS_OUTSIDE_EMITTER_BOUND"
        d40_row: dict[str, Any] = {
            "d40_id": d40_id, "class_id": class_id, "status": status,
            "emitter_accepts_class": 0 < class_id < D40_DIRECT_CLASS_LIMIT,
            "slice_address": entry["address"],
            "source": entry["provenance"]["source"]}
        if conditional_spec is not None:
            d40_row["conditional_class"] = {
                "selector_kind": "rng_uniform_threshold",
                "branch_source_smallarm_ids": list(
                    conditional_spec["branch_source_smallarm_ids"]),
                "default_branch_source_smallarm_id": conditional_spec["default_branch"],
                "threshold": conditional_spec["threshold"],
                "resolution": ("source consumers compute class = 0x0F + (uniform < threshold) "
                               "with the shared generator; the host has no such branch"),
            }
        d40_rows.append(d40_row)
        if 0 < class_id < D40_DIRECT_CLASS_LIMIT:
            required_classes.setdefault(class_id, []).append(d40_id)
        elif conditional_spec is not None:
            # A conditional selector has no row of its own.  Every branch it can
            # resolve to is a real source smallarm row and must be produced, so
            # the selector is expanded here from the D40 demand itself (never
            # from a template whitelist).
            record = conditional_classes.setdefault(class_id, {
                "d40_ids": [],
                "branch_source_smallarm_ids": list(
                    conditional_spec["branch_source_smallarm_ids"]),
                "default_branch_source_smallarm_id": conditional_spec["default_branch"],
                "spec": conditional_spec})
            record["d40_ids"].append(d40_id)
            for branch_id in conditional_spec["branch_source_smallarm_ids"]:
                required_classes.setdefault(branch_id, []).append(d40_id)
    # A requirement category may be named by source smallarm class alone (the
    # class target is what a projection needs); it then carries no D40 consumer
    # id and contributes no patch-plan row, instead of borrowing one.
    for class_id in explicit_classes:
        required_classes.setdefault(class_id, [])
    # The usage document is the only source of a mounted-only downgrade.  It is
    # read after the class set so a class it names but this run did not require
    # cannot sneak into the conversion; a missing entry keeps that class
    # required (never inferred from an empty D40 list).
    usage_context = _load_station_class2_usage(station_class2_demand_path)
    if usage_context is not None:
        unknown = sorted(set(usage_context["class_usages"]) - set(required_classes))
        if unknown:
            raise SmallarmRecordError(
                f"station class-2 usage document {station_class2_demand_path} names "
                f"classes {unknown} that this run did not require; the usage document "
                "must describe the same class set")
    return {
        "closure_refs": closure_refs,
        "requested_d40": requested_d40,
        "d40_rows": d40_rows,
        "d40_provenance": d40_provenance,
        "required_classes": required_classes,
        "conditional_classes": conditional_classes,
        "usage_context": usage_context,
    }


def load_capture_source_rows(capture_path: Path) -> tuple[dict[str, Any], dict[int, bytes]]:
    """Load the wave71 capture and its source smallarm rows with stride checks."""
    capture = _load_json(capture_path)
    if capture.get("schema") != CAPTURE_SCHEMA:
        raise SmallarmRecordError(f"unexpected smallarm capture schema: {capture_path}")
    source_block = capture["programs"][SOURCE_PROGRAM]
    if int(source_block["row_stride"]) != SOURCE_STRIDE:
        raise SmallarmRecordError("capture source stride differs from the verified geometry")
    return capture, _row_map(source_block, stride=SOURCE_STRIDE, label="source")


def build_smallarm_records(*, capture_path: Path,
                           equipment_capture_path: Path | None,
                           source_record_input: Path | None,
                           closure_paths: Iterable[Path] | None,
                           d40_ids: Iterable[int] | None,
                           ammo_crosswalk_path: Path,
                           name_view_union_path: Path,
                           name_namespace_path: Path,
                           source_exe: Path,
                           host_exe: Path,
                           required_class_ids: Iterable[int] | None = None,
                           station_class2_demand_path: Path | None = None,
                           source_ammo_path: Path | None = None,
                           host_ammo_path: Path | None = None,
                           asset_index_path: Path | None = None,
                           asset_root: Path | None = None,
                           aio_private_sound: bool = False) -> dict[str, Any]:
    capture = _load_json(capture_path)
    if capture.get("schema") != CAPTURE_SCHEMA:
        raise SmallarmRecordError(f"unexpected smallarm capture schema: {capture_path}")
    _check_policy_covers(capture)

    source_block = capture["programs"][SOURCE_PROGRAM]
    host_block = capture["programs"][HOST_PROGRAM]
    if int(source_block["row_stride"]) != SOURCE_STRIDE or int(host_block["row_stride"]) != HOST_STRIDE:
        raise SmallarmRecordError("capture strides differ from the verified native geometry")
    source_rows = _row_map(source_block, stride=SOURCE_STRIDE, label="source")
    host_rows = _row_map(host_block, stride=HOST_STRIDE, label="host")
    if len(host_rows) != HOST_ROW_LIMIT:
        raise SmallarmRecordError(f"capture holds {len(host_rows)} host rows, expected {HOST_ROW_LIMIT}")

    requirements = resolve_smallarm_requirements(
        equipment_capture_path=equipment_capture_path,
        source_record_input=source_record_input,
        closure_paths=closure_paths,
        d40_ids=d40_ids,
        required_class_ids=required_class_ids,
        station_class2_demand_path=station_class2_demand_path)
    closure_refs = requirements["closure_refs"]
    requested_d40 = requirements["requested_d40"]
    d40_rows = requirements["d40_rows"]
    d40_provenance = requirements["d40_provenance"]
    required_classes = requirements["required_classes"]
    conditional_classes = requirements["conditional_classes"]
    usage_context = requirements["usage_context"]

    crosswalk = AmmoCrosswalk(ammo_crosswalk_path)
    union = _load_name_view_union(name_view_union_path)
    name_namespace = PreparedNameNamespace(_load_json(name_namespace_path))
    sound = SoundLabelResolver(source_exe, host_exe)
    source_table = PeTable(source_exe, "source")
    host_table = PeTable(host_exe, "host")
    context = {
        "source_names": _dictionary_texts(capture, "CMBS"),
        "host_names": _dictionary_texts(capture, "CMSF2"),
        "source_tags": TagStemTable(source_table, SOURCE_NAME_VIEW_BASE, "CMBS"),
        "host_tags": TagStemTable(host_table, HOST_NAME_VIEW_BASE, "CMSF2"),
        "sound": sound,
        "crosswalk": crosswalk,
        "materials": MaterialIdCrosswalk(source_table, host_table),
        "host_rows": host_rows,
    }

    layout = _allocate_private_layout(host_rows)
    next_private_index = layout["first_private_index"]
    next_private_token = layout["private_token_base"]
    tag_state: dict[int, dict[str, Any]] = {}

    rows: list[dict[str, Any]] = []
    smallarm_map: dict[str, int] = {}
    private_row_map: dict[str, int] = {}
    for source_id in sorted(required_classes):
        source = source_rows.get(source_id)
        if source is None:
            rows.append({"source_smallarm_id": source_id,
                         "d40_ids": sorted(required_classes[source_id]),
                         "status": "BLOCKED_MISSING_SOURCE_ROW"})
            continue
        source_name = context["source_names"].get(_u32(source, 0x00C), "")
        candidates = []
        for host_id in sorted(host_rows):
            if host_id == 0:
                continue
            findings = _compare_row(source_id, source, host_id, host_rows[host_id], context)
            by_offset = {item.get("offset"): item for item in findings}
            identity_findings = [by_offset.get(offset) for offset in IDENTITY_OFFSETS]
            identity_equal = all(item is not None and item.get("status") in
                                 ("RESOLVED_EQUAL", "RESOLVED_TEXT_EQUAL")
                                 for item in identity_findings)
            blocking = [item for item in findings
                        if item.get("status") in ("OBSERVED_DIFFERENCE", "UNRESOLVED_INPUT")]
            munitions = [item for item in blocking if item.get("kind") == "ammo_list"]
            record_blockers = [item for item in blocking if item.get("kind") != "ammo_list"]
            translated = [item for item in findings if item.get("status") in
                          ("RESOLVED_SOUND_LABEL_EQUAL", "RESOLVED_MAPPED",
                           "RESOLVED_TEXT_EQUAL", "RESOLVED_COUNTER_CATEGORY")]
            candidates.append({"host_smallarm_id": host_id, "findings": findings,
                               "identity_equal": identity_equal,
                               "blocking": blocking, "record_blockers": record_blockers,
                               "munitions": munitions, "translated": translated,
                               "blocking_count": len(blocking),
                               "record_blocker_count": len(record_blockers)})
        candidates.sort(key=lambda item: (not item["identity_equal"],
                                          item["record_blocker_count"],
                                          len(item["munitions"]),
                                          item["host_smallarm_id"]))
        best = candidates[0]
        token_match = next((item for item in candidates if item["identity_equal"]), None)

        if (best["identity_equal"] and not best["record_blockers"]
                and not best["munitions"]):
            decision = "PROVEN_NATIVE_EQUIVALENT"
        elif best["identity_equal"]:
            decision = "IDENTITY_ONLY_NATIVE_ROW_NOT_EQUIVALENT"
        else:
            decision = "NO_IDENTITY_MATCH"
        if decision == "PROVEN_NATIVE_EQUIVALENT":
            # A reused host row keeps the host's own +0x040 sound-event index.
            # Under ``--aio-private-sound`` a source row that names an event must
            # read this run's private definition instead, so it cannot ride a
            # native row: it gets its own overlay.  A source row with the zero
            # "no event" value may still reuse the native row.
            if aio_private_sound and _u32(source, 0x040) != 0:
                decision = "PROVEN_NATIVE_EQUIVALENT_PRIVATE_SOUND_OVERLAY_REQUIRED"
            else:
                smallarm_map[str(source_id)] = best["host_smallarm_id"]

        private = None
        private_index = None
        private_row_id = None
        rejection = None
        model_required, requirement_basis = _class_model_required(
            source_id, required_classes[source_id], usage_context)
        class_usages = _class_usage_records(
            source_id, required_classes[source_id], usage_context)
        source_side_usages = _class_source_side_usages(source_id, usage_context)
        if str(source_id) not in smallarm_map:
            candidate_index = next_private_index
            candidate_token = next_private_token
            tag_snapshot = dict(tag_state)
            try:
                private = _build_private_row(
                    source_id, source, index=candidate_index, token=candidate_token,
                    context=context, name_namespace=name_namespace,
                    union=union, union_path=name_view_union_path,
                    tag_state=tag_state,
                    identity_host_id=(best["host_smallarm_id"] if best["identity_equal"] else None),
                    model_required=model_required,
                    requirement_basis=requirement_basis,
                    class_usages=class_usages,
                    aio_private_sound=aio_private_sound)
            except SmallarmRecordError as exc:
                # One refused class must not abort the other requested classes.
                # Nothing is allocated or registered for it: the index/token were
                # not committed and tag_state is restored to its pre-call shape.
                tag_state.clear()
                tag_state.update(tag_snapshot)
                rejection = {
                    "reason": getattr(exc, "reason", "PRIVATE_ROW_REJECTED"),
                    "message": str(exc),
                    "source_tag": source_name,
                }
                detail = getattr(exc, "detail", None)
                if detail:
                    rejection["detail"] = detail
            else:
                private_index = candidate_index
                private_token = candidate_token
                private_row_id = private_index
                next_private_index += 1
                next_private_token += 1
                private_row_map[str(source_id)] = private_row_id

        blocking_reasons = {
            "shared_numeric_differences": [
                {"offset": item["offset"], "source_value": item.get("source_value"),
                 "host_value": item.get("host_value"), "reader_note": item.get("reader_note")}
                for item in best["record_blockers"]
                if item.get("kind") in ("shared_numeric", "shared_float", "shared_enum", "byte_gate")],
            "sound_event_difference": [
                {"offset": item["offset"], "source_value": item.get("source_value"),
                 "host_value": item.get("host_value"),
                 "source_label": item.get("source_label"),
                 "host_label": item.get("host_label"),
                 "translation": item.get("target_value"),
                 "translation_status": item.get("status")}
                for item in best["record_blockers"]
                if item.get("kind") == "sound_event_id"],
            "model_tag_variant": [
                {"offset": item["offset"], "source_tag": item.get("source_text"),
                 "host_tag": item.get("host_text"),
                 "resolution": "shared-union model row plus its namespaced assets"}
                for item in best["record_blockers"] if item.get("kind") == "tag_index"],
            "counter_category_unmapped": [
                {"offset": item["offset"], "source_value": item.get("source_value"),
                 "crosswalk_status": item.get("crosswalk_status")}
                for item in best["record_blockers"] if item.get("kind") == "counter_category"],
            "material_domain_difference": [
                {"offset": item["offset"],
                 "source_material_id": item.get("source_material_id"),
                 "host_material_id": item.get("host_material_id"),
                 "source_chain": item.get("source_chain"),
                 "host_chain": item.get("host_chain"),
                 "note": item.get("note")}
                for item in best["record_blockers"] if item.get("kind") == "material_id"],
            "step_profile_not_compilable": [
                item for item in best["record_blockers"] if item.get("kind") == "step_profile"],
            "unresolved_inputs": [
                {"offset": item["offset"], "kind": item.get("kind"),
                 "status": item.get("status")}
                for item in best["record_blockers"]
                if item.get("status") == "UNRESOLVED_INPUT"
                and item.get("kind") not in ("counter_category", "step_profile")],
            "munitions_domain_difference": [
                {"offset": item["offset"], "slot": item.get("slot"),
                 "source_ammo_id": item.get("source_ammo_id"),
                 "host_ammo_id": item.get("host_ammo_id"),
                 "resolution": item.get("ammo_resolution"),
                 "effect": "the reused host row keeps its own Ammo ids; no source Ammo id is written"}
                for item in best["munitions"]],
        }
        resolved = [item for item in best["findings"]
                    if item.get("status") in ("RESOLVED_EQUAL", "RESOLVED_TEXT_EQUAL",
                                              "RESOLVED_MAPPED", "RESOLVED_SOUND_LABEL_EQUAL",
                                              "RESOLVED_EMPTY_SOUND", "RESOLVED_COUNTER_CATEGORY")]
        candidate_basis = (
            f"{len(resolved)} resolved / {len(best['record_blockers'])} record-blocking / "
            f"{len(best['munitions'])} munitions-domain / {len(best['translated'])} translated "
            f"field checks against host row {best['host_smallarm_id']}"
            + ("; identity fields (persist token, name, category) equal" if best["identity_equal"]
               else "; identity fields are not equal"))

        host_raw = host_rows.get(best["host_smallarm_id"])
        rows.append({
            "source_smallarm_id": source_id,
            "d40_ids": sorted(required_classes[source_id]),
            "emitter_class_id": source_id,
            "model_required": model_required,
            "requirement_basis": requirement_basis,
            "usages": class_usages,
            "source_side_usages": source_side_usages,
            "source_head": _source_head(source, context),
            "decision": decision,
            "identity_equal": best["identity_equal"],
            "candidate_basis": candidate_basis,
            "blocking_reasons": blocking_reasons,
            "target_row_identity": None if host_raw is None else {
                "host_smallarm_id": best["host_smallarm_id"],
                "host_record_address": f"0x{HOST_RECORD_BASE + best['host_smallarm_id'] * HOST_STRIDE:08X}",
                "host_view_address": f"0x{HOST_RECORD_BASE + SOURCE_VIEW_ORIGIN + best['host_smallarm_id'] * HOST_STRIDE:08X}",
                "row_hex": host_raw.hex(),
                "row_length": len(host_raw),
            },
            "best_host_candidate": {
                "host_smallarm_id": best["host_smallarm_id"],
                "blocking_findings": best["blocking"],
                "translated_findings": best["translated"],
                "all_findings": best["findings"],
            },
            "identity_matched_candidate": None if token_match is None else {
                "host_smallarm_id": token_match["host_smallarm_id"],
                "blocking_count": token_match["blocking_count"],
                "record_blocker_count": token_match["record_blocker_count"],
                "translated_count": len(token_match["translated"]),
            },
            "approved_native_smallarm_id": smallarm_map.get(str(source_id)),
            "private_row_index": private_index,
            "private_row_id": private_row_id,
            "private_row_selected": str(source_id) in private_row_map,
            "private_row_rejection": rejection,
            "preferred_target": (f"native:{smallarm_map[str(source_id)]}"
                                 if str(source_id) in smallarm_map
                                 else (f"union:{private_row_id}" if private_row_id is not None
                                       else None)),
            "private_row": private,
            "source_name_text": source_name,
            "status": (rejection["reason"] if rejection is not None else decision),
        })

    class_targets: dict[str, dict[str, Any]] = {}
    for class_id, d40_ids_for_class in sorted(required_classes.items()):
        row = next((item for item in rows if item["source_smallarm_id"] == class_id), None)
        if row is None or "decision" not in row:
            class_targets[str(class_id)] = {"d40_ids": sorted(d40_ids_for_class),
                                            "status": "BLOCKED_MISSING_SOURCE_ROW"}
            continue
        tag_index = None
        target_stem = None
        requirement = None
        ammo_targets: list[dict[str, Any]] = []
        if row.get("private_row"):
            requirement = row["private_row"].get("tag_requirement")
            if requirement is not None:
                tag_index = requirement["target_tag_entry_index"]
                target_stem = requirement["target_stem"]
            for slot in row["private_row"]["ammo_literal_slots"]:
                if slot.get("target_ammo_id") is not None:
                    ammo_targets.append({"source_ammo_id": slot["source_ammo_id"],
                                         "target_ammo_id": slot["target_ammo_id"],
                                         "resolution_status": slot["ammo_resolution"]["status"]})
        rejection = row.get("private_row_rejection")
        approved_native = row["approved_native_smallarm_id"]
        target_id = approved_native if approved_native is not None else row["private_row_id"]
        if rejection is not None:
            target_kind = None
        elif approved_native is not None:
            target_kind = "native"
        elif row["private_row_id"] is not None:
            target_kind = "union"
        else:
            target_kind = None
        class_targets[str(class_id)] = {
            "d40_ids": sorted(d40_ids_for_class),
            "model_required": row.get("model_required", True),
            "requirement_basis": row.get("requirement_basis"),
            "usages": row.get("usages") or [],
            "source_side_usages": row.get("source_side_usages") or [],
            "tag_zero_mounted_only": bool(
                row.get("private_row") and requirement is None),
            "native_smallarm_id": approved_native,
            "candidate_native_smallarm_id": row["best_host_candidate"]["host_smallarm_id"],
            "candidate_status": row["decision"],
            "identity_equal": row["identity_equal"],
            "union_row_index": row["private_row_index"],
            "private_row_id": row["private_row_id"],
            "private_row_index": row["private_row_index"],
            "target_smallarm_id": target_id if rejection is None else None,
            "target_kind": target_kind,
            "tag_union_index": tag_index,
            "target_model_stem": target_stem,
            "ammo_targets": ammo_targets,
            "runtime_ready": bool(False if rejection is not None else
                                  (row["private_row"]["runtime_ready"]
                                   if row.get("private_row") else True)),
            "status": (rejection["reason"] if rejection is not None else row["decision"]),
            "rejection": rejection,
        }

    # A conditional selector has no source row of its own.  Its class target is
    # the typed mapping onto the produced branch rows: the static D40 column
    # carries the modal branch and the full native rule is published so a host
    # consumer can reproduce the alternate draw.  Both branches must have a
    # produced target; a missing branch stays an explicit blocked selector
    # instead of collapsing to 0 or to the selector's own number.
    for class_id, record in sorted(conditional_classes.items()):
        spec = record["spec"]
        branch_entries: list[dict[str, Any]] = []
        blocked_branches: list[dict[str, Any]] = []
        for branch_id in spec["branch_source_smallarm_ids"]:
            branch_target = class_targets.get(str(branch_id))
            if (not isinstance(branch_target, dict)
                    or branch_target.get("target_kind") not in ("native", "union")
                    or type(branch_target.get("target_smallarm_id")) is not int):
                blocked_branches.append({
                    "source_smallarm_id": branch_id,
                    "status": (branch_target or {}).get("status"),
                    "target_smallarm_id": (branch_target or {}).get("target_smallarm_id"),
                    "rejection": (branch_target or {}).get("rejection"),
                })
                continue
            branch_entries.append({
                "source_smallarm_id": branch_id,
                "target_smallarm_id": branch_target["target_smallarm_id"],
                "target_kind": branch_target["target_kind"],
                "union_row_index": branch_target.get("union_row_index"),
                "native_smallarm_id": branch_target.get("native_smallarm_id"),
                "private_row_index": branch_target.get("private_row_index"),
                "tag_union_index": branch_target.get("tag_union_index"),
                "target_model_stem": branch_target.get("target_model_stem"),
                "runtime_ready": bool(branch_target.get("runtime_ready")),
            })
        default_target = next(
            (entry for entry in branch_entries
             if entry["source_smallarm_id"] == spec["default_branch"]), None)
        conditional_record = {
            "selector_kind": "rng_uniform_threshold",
            "source_class_id": class_id,
            "d40_ids": sorted(record["d40_ids"]),
            "branch_source_smallarm_ids": list(spec["branch_source_smallarm_ids"]),
            "default_branch_source_smallarm_id": spec["default_branch"],
            "uniform_lt_threshold_branch_source_smallarm_id":
                spec["uniform_lt_threshold_branch"],
            "threshold": spec["threshold"],
            "threshold_step": spec["threshold_step"],
            "threshold_step_caller_bound": spec["threshold_step_caller_bound"],
            "resolution_formula": ("class = 0x0F + (uniform_random < threshold); the "
                                   "uniform value comes from the shared generator"),
            "source_rng": dict(spec["source_rng"]),
            "host_rng": dict(spec["host_rng"]),
            "source_consumer_sites": [dict(site) for site in spec["source_consumer_sites"]],
            "excluded_consumer_sites": [dict(site) for site in spec["excluded_consumer_sites"]],
            "row_gate": spec["row_gate"],
            "host_consumption": spec["host_consumption"],
            "branches": branch_entries,
            "blocked_branches": blocked_branches,
        }
        if default_target is None:
            class_targets[str(class_id)] = {
                "d40_ids": sorted(record["d40_ids"]),
                "model_required": True,
                "requirement_basis": "conditional_class_selector",
                "conditional": conditional_record,
                "native_smallarm_id": None,
                "candidate_native_smallarm_id": None,
                "candidate_status": None,
                "identity_equal": False,
                "union_row_index": None,
                "private_row_id": None,
                "private_row_index": None,
                "target_smallarm_id": None,
                "target_kind": None,
                "tag_union_index": None,
                "target_model_stem": None,
                "ammo_targets": [],
                "runtime_ready": False,
                "status": "BLOCKED_CONDITIONAL_BRANCH_TARGET_MISSING",
                "rejection": {
                    "reason": "CONDITIONAL_BRANCH_TARGET_MISSING",
                    "message": ("a conditional branch class has no produced target; the "
                                "selector cannot be written as a single host row"),
                    "branches": blocked_branches,
                },
            }
            continue
        conditional_record["static_column_branch_source_smallarm_id"] = (
            spec["default_branch"])
        conditional_record["default_branch_probability"] = (
            1.0 - float(spec["threshold"]))
        conditional_record["alternate_branch_probability"] = float(spec["threshold"])
        class_targets[str(class_id)] = {
            "d40_ids": sorted(record["d40_ids"]),
            "model_required": True,
            "requirement_basis": "conditional_class_selector",
            "conditional": conditional_record,
            "native_smallarm_id": None,
            "candidate_native_smallarm_id": default_target.get("native_smallarm_id"),
            "candidate_status": "CONDITIONAL_SELECTOR_DEFAULT_BRANCH",
            "identity_equal": False,
            "union_row_index": default_target.get("union_row_index"),
            "private_row_id": default_target.get("private_row_index"),
            "private_row_index": default_target.get("private_row_index"),
            "target_smallarm_id": default_target["target_smallarm_id"],
            "target_kind": default_target["target_kind"],
            "tag_union_index": default_target.get("tag_union_index"),
            "target_model_stem": default_target.get("target_model_stem"),
            "ammo_targets": [],
            "runtime_ready": bool(all(entry["runtime_ready"]
                                      for entry in branch_entries)),
            "status": "CONDITIONAL_CLASS_DEFAULT_BRANCH_BOUND",
            "rejection": None,
        }

    written = sum(1 for row in rows if row.get("private_row"))
    entry_count = layout["first_private_index"] + written
    if entry_count > SMALLARM_UNION_ENTRY_LIMIT:
        raise SmallarmRecordError(
            f"smallarm union entry count {entry_count} exceeds the installer limit "
            f"0x{SMALLARM_UNION_ENTRY_LIMIT:X}")

    d40_patch_plan: list[dict[str, Any]] = []
    for entry in d40_rows:
        class_id = entry["class_id"]
        if class_id == 0:
            continue
        target = class_targets.get(str(class_id)) or {}
        target_id = target.get("target_smallarm_id")
        patch_entry: dict[str, Any] = {
            "d40_id": entry["d40_id"],
            "slice_address": entry.get("slice_address"),
            "source_class_id": class_id,
            "target_smallarm_id": target_id,
            "target_kind": target.get("target_kind"),
            "write": {"offset_bytes": D40_CLASS_OFFSET, "width_bytes": 4, "value": target_id},
            "emitter_accepts_target_natively": bool(
                target_id is not None and 0 < int(target_id) < 0x1F),
            "emitter_accepts_target_after_union": bool(
                target_id is not None and 0 < int(target_id) < entry_count),
        }
        conditional = target.get("conditional")
        if isinstance(conditional, dict):
            # The static column carries the default branch; the selector rule
            # and both branch row ids stay attached to every patched D40 row.
            patch_entry["conditional_selector"] = {
                "selector_kind": conditional.get("selector_kind"),
                "branch_source_smallarm_ids":
                    conditional.get("branch_source_smallarm_ids"),
                "branches": conditional.get("branches"),
                "default_branch_source_smallarm_id":
                    conditional.get("default_branch_source_smallarm_id"),
                "uniform_lt_threshold_branch_source_smallarm_id":
                    conditional.get("uniform_lt_threshold_branch_source_smallarm_id"),
                "threshold": conditional.get("threshold"),
                "source_rng": conditional.get("source_rng"),
                "host_rng": conditional.get("host_rng"),
            }
        d40_patch_plan.append(patch_entry)

    union_rows = [
        {"index": row["private_row_index"],
         "row_id": row["private_row_id"],
         "persist_token": row["private_row"]["target_private_token"],
         "source_smallarm_id": row["source_smallarm_id"],
         "source_name_text": row.get("source_name_text"),
         "row_hex": row["private_row"]["target_row_hex"],
         "unresolved_field_count": len(row["private_row"]["unresolved_fields"]),
         "runtime_ready": row["private_row"]["runtime_ready"],
         "material_binding": row["private_row"]["material_binding"]}
        for row in rows if row.get("private_row")
    ]

    tag_requirements = [tag_state[index] for index in sorted(tag_state)]
    model_assets = []
    identity_only_tags = []
    for requirement in tag_requirements:
        if not requirement.get("model_required", True):
            # The union identity and metadata stay; the model asset is not
            # requested because every consumer is an explicit sourced
            # mounted-only path.  This is recorded, never treated as a
            # missing required asset.
            identity_only_tags.append({
                "tag": requirement["target_stem"],
                "source_tag": requirement["source_tag"],
                "view_index": requirement["target_tag_entry_index"],
                "metadata_dwords": requirement.get("metadata_dwords"),
                "model_required": False,
                "requirement_basis": requirement.get("requirement_basis"),
                "usages": requirement.get("usages") or [],
                "status": "MOUNTED_ONLY_MODEL_NOT_REQUIRED",
            })
            continue
        union_entry = _find_union_tag(union, requirement["source_tag"])
        asset = _smallarm_asset_entry(union, union_entry, requirement["source_tag"])
        model_assets.append({
            "tag": requirement["target_stem"],
            "source_tag": requirement["source_tag"],
            "view_index": requirement["target_tag_entry_index"],
            "pack_relative_root": "assets/models/",
            "model_files": list(asset.get("model_files") or []),
            "textures": list(asset.get("textures") or []),
            "icons": list(asset.get("icons") or []),
            "model_required": True,
            "requirement_basis": requirement.get("requirement_basis"),
            "usages": requirement.get("usages") or [],
            "status": asset.get("status") or "MATERIALIZED_SOURCE_ASSETS_RUNTIME_UNVERIFIED",
        })

    ammo_aliases: dict[int, dict[str, Any]] = {}
    for row in rows:
        private = row.get("private_row")
        if not private:
            continue
        for slot in private["ammo_literal_slots"]:
            target = slot.get("target_ammo_id")
            if target is None:
                continue
            source = slot["source_ammo_id"]
            existing = ammo_aliases.get(source)
            if existing is not None and existing["target_ammo_id"] != target:
                raise SmallarmRecordError(
                    f"source Ammo {source} resolves to two targets "
                    f"{existing['target_ammo_id']} and {target}")
            ammo_aliases[source] = {
                "source_ammo_id": source,
                "target_ammo_id": target,
                "resolution_status": slot["ammo_resolution"]["status"],
                "crosswalk_status": slot["ammo_resolution"].get("crosswalk_status"),
            }

    name_bindings = [binding for row in rows if row.get("private_row")
                     for binding in row["private_row"]["name_bindings"]]

    tag_zero_rows = [
        {"source_smallarm_id": row["source_smallarm_id"],
         "d40_ids": row.get("d40_ids"),
         "model_required": False,
         "requirement_basis": row.get("requirement_basis"),
         "usages": row.get("usages") or [],
         "status": "MOUNTED_ONLY_TAG_ZERO_ROW_EMITTED"}
        for row in rows
        if row.get("private_row") and row["private_row"].get("tag_requirement") is None
    ]
    material_rows = [
        {"index": row["index"],
         "source_smallarm_id": row["source_smallarm_id"],
         "source_material_id": row["material_binding"]["source_material_id"],
         "target_material_id": row["material_binding"]["target_material_id"],
         "status": row["material_binding"]["status"],
         "availability": row["material_binding"]["availability"]}
        for row in union_rows
    ]
    pack_contract = {
        "data_file": "data/smallarm_union.json",
        "schema": PACK_DATA_SCHEMA,
        "entry_count": entry_count,
        "native_rows": layout["native_row_count"],
        "native_tail_start": layout["first_private_index"],
        "rows": union_rows,
        "tag_entries": tag_requirements,
        "identity_only_tag_entries": identity_only_tags,
        "tag_zero_rows": tag_zero_rows,
        "ammo_aliases": [ammo_aliases[key] for key in sorted(ammo_aliases)],
        "model_assets": model_assets,
        "d40_class_targets": class_targets,
        "material_contract": {
            "consumer": ("source 0x005C2077..0x005C2093 / host "
                         "0x005BBD8C..0x005BBDA1: row+0x34 -> primary first DWORD -> "
                         "secondary[+0x18] != 0"),
            "rule": ("the numeric id is written only when the host material chain "
                     "reproduces the source chain over every reviewed reader's bytes "
                     "(primary first DWORD, secondary +0x00..+0x1F, tertiary "
                     "+0x00..+0x13); otherwise the class is rejected, never zero-padded. "
                     "The candidate domain is each title's defined static array extent, "
                     "not a scan stop and not the source count applied to the host"),
            "source_bases": {"primary": f"0x{MATERIAL_PRIMARY_SOURCE:08X}",
                             "secondary_row": f"0x{MATERIAL_SECONDARY_ROW_SOURCE:08X}",
                             "tertiary_row": f"0x{MATERIAL_TERTIARY_BYTE_SOURCE:08X}"},
            "host_bases": {"primary": f"0x{MATERIAL_PRIMARY_HOST:08X}",
                           "secondary_row": f"0x{MATERIAL_SECONDARY_ROW_HOST:08X}",
                           "tertiary_row": f"0x{MATERIAL_TERTIARY_BYTE_HOST:08X}"},
            "domain": {
                "source": context["materials"].source_geometry.as_dict(),
                "host": context["materials"].host_geometry.as_dict(),
                "basis": (
                    "per-title static array definition: primary 85 x 0x10 with the "
                    "closed next-id chain 0->1->...->84->0 and the next "
                    "code-referenced object at +0x550; secondary 25 x 0x24 with the "
                    "complete primary array's P reaching 24 and the next "
                    "code-referenced object at +0x384; tertiary 10 x 0x1C with the "
                    "complete secondary array's N reaching 9 and the next object at "
                    "+0x118.  These are defined array extents, not a runtime capacity "
                    "claim and not a first-unreadable-chain scan"),
                "candidate_scope": (
                    f"host primary material array 0.."
                    f"{context['materials'].host_geometry.primary_count - 1}"),
                "runtime_capacity_claim": False,
                "verified": bool(context["materials"].domain_report["verified"]),
                "anomalies": context["materials"].domain_report["anomalies"],
            },
            "loader_binding_contract": {
                "accepted_statuses": sorted(MATERIAL_RESOLVED_STATUSES),
                "required_fields": ["target_material_id", "status", "availability"],
                "optional_fields": ["source_material_id"],
                "payload_check": "target_material_id == u32(payload+0x34)",
                "live_check": (
                    "P=u32[0x00B8F8FC+target*0x10]; "
                    "N=u32[0x00ADD78C+P*0x24]; (N!=0) == availability"),
                "extra_fields": "ignored by the loader (domain metadata is additive)",
                "verified_source": (
                    "aio/middleware/src/pak_loader.cpp LoadPersonnelSmallarmUnion, "
                    "material_binding block (read 2026-11-10)"),
            },
            "rows": material_rows,
        },
        "loader_contract": {
            "installer": "InstallPersonnelSmallArmTableUnion(host_base, payload_base, entry_count)",
            "tag_installer": "InstallPersonnelSmallArmTagUnion(host_base, payload_base, entry_count)",
            "lookup": "GetUnionPersonnelSmallArmTable() / GetUnionPersonnelSmallArmRowCount()",
            "alias_sink": "PersonnelEquipmentRegistry::AddSmallArmAlias must accept every index < entry_count",
            "entry_limit": SMALLARM_UNION_ENTRY_LIMIT,
        },
    }

    if asset_index_path is not None:
        _verify_asset_index(model_assets, asset_index_path)
    if asset_root is not None:
        _verify_asset_files(model_assets, asset_root)

    material_rejection_statuses = collections.Counter(
        row["private_row_rejection"]["detail"]["material_binding"]["status"]
        for row in rows
        if row.get("private_row_rejection")
        and (row["private_row_rejection"].get("detail") or {}).get("material_binding"))

    return {
        "schema": OUTPUT_SCHEMA,
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "complete_host_records_emitted": written,
        "input_refs": {
            "row_capture": str(capture_path),
            "equipment_capture": str(equipment_capture_path) if equipment_capture_path else None,
            "source_record_input": str(source_record_input) if source_record_input else None,
            "ammo_crosswalk": str(ammo_crosswalk_path),
            "name_view_union": str(name_view_union_path),
            "name_namespace": str(name_namespace_path),
            "source_exe": str(source_exe),
            "host_exe": str(host_exe),
            "closures": closure_refs,
            "asset_index": str(asset_index_path) if asset_index_path else None,
            "asset_root": str(asset_root) if asset_root else None,
        },
        "native_geometry": {
            "source": {"program": SOURCE_PROGRAM, "physical_base": source_block["table_base"],
                       "stride": SOURCE_STRIDE, "rows": len(source_rows),
                       "consumer_view_origin": f"0x{SOURCE_VIEW_ORIGIN:02X}"},
            "host": {"program": HOST_PROGRAM, "physical_base": host_block["table_base"],
                     "stride": HOST_STRIDE, "rows": len(host_rows),
                     "native_ids": "1..30", "emitter_bound": "CMP reg,0x1F"},
            "step_profile": capture["step_profile"],
        },
        "field_policy": {f"0x{offset:03X}": kind for offset, kind in sorted(FIELD_POLICY.items())},
        "d40_consumers": d40_rows,
        "d40_provenance": d40_provenance,
        "missing_d40_slices": [],
        "requirement_status": (
            "NO_D40_SMALLARM_REQUIREMENT" if not d40_rows and not required_classes
            else ("CLASS_REQUIREMENTS_WITHOUT_D40_SLICES" if not d40_rows
                  else "D40_CLASS_SET_RESOLVED")),
        "d40_class_targets": class_targets,
        "conditional_classes": [
            target["conditional"]
            for _class_key, target in sorted(class_targets.items(), key=lambda item: int(item[0]))
            if isinstance(target, dict) and isinstance(target.get("conditional"), dict)
        ],
        "d40_patch_plan": d40_patch_plan,
        "rejected_classes": [
            {"source_smallarm_id": row["source_smallarm_id"],
             "source_name_text": row.get("source_name_text"),
             "d40_ids": row.get("d40_ids"),
             "reason": row["private_row_rejection"]["reason"],
             "message": row["private_row_rejection"]["message"],
             "identity_equal": row["identity_equal"],
             "detail": row["private_row_rejection"].get("detail"),
             "candidate_native_smallarm_id":
                 row["best_host_candidate"]["host_smallarm_id"]}
            for row in rows if row.get("private_row_rejection")],
        "smallarm_map": dict(sorted(smallarm_map.items(), key=lambda item: int(item[0]))),
        "identity_map": {str(row["source_smallarm_id"]): row["best_host_candidate"]["host_smallarm_id"]
                         for row in rows if row.get("identity_equal")},
        "caller_decisions": [
            {"source_smallarm_id": row["source_smallarm_id"],
             "source_name_text": row.get("source_name_text"),
             "proposed_native_smallarm_id": row["best_host_candidate"]["host_smallarm_id"],
             "d40_ids": row.get("d40_ids"),
             "residual_offsets": [item["offset"] for item in
                                  row["best_host_candidate"]["blocking_findings"]
                                  if item.get("kind") != "ammo_list"],
             "blocking_reasons": row["blocking_reasons"],
             "emitted_union_row": row["private_row_id"],
             "rejection_reason": (row["private_row_rejection"]["reason"]
                                  if row.get("private_row_rejection") else None),
             "evidence": row["candidate_basis"]}
            for row in rows if row.get("decision")
            and row["decision"] not in ("PROVEN_NATIVE_EQUIVALENT",
                                        "PROVEN_NATIVE_EQUIVALENT_PRIVATE_SOUND_OVERLAY_REQUIRED")],
        "private_row_map": dict(sorted(private_row_map.items(), key=lambda item: int(item[0]))),
        "tag_requirements": tag_requirements,
        "identity_only_tag_entries": identity_only_tags,
        "tag_zero_rows": tag_zero_rows,
        "pack_contract": pack_contract,
        "rows": rows,
        "table_union_contract": _table_union_contract(capture, host_rows),
        "evidence": EVIDENCE,
        "summary": {
            "required_source_smallarm_ids": sorted(required_classes),
            "required_d40_count": len(requested_d40),
            "conditional_class_count": len(conditional_classes),
            "conditional_class_d40_count": sum(
                len(record["d40_ids"]) for record in conditional_classes.values()),
            "conditional_class_branch_source_smallarm_ids": sorted({
                branch_id
                for record in conditional_classes.values()
                for branch_id in record["branch_source_smallarm_ids"]}),
            "conditional_class_default_branch_source_smallarm_ids": sorted({
                record["default_branch_source_smallarm_id"]
                for record in conditional_classes.values()}),
            "rows_with_source_capture": sum(1 for row in rows if row.get("decision")),
            "proven_native_equivalent": sum(1 for row in rows
                                            if row.get("decision") == "PROVEN_NATIVE_EQUIVALENT"),
            "private_sound_overlay_rows": sum(
                1 for row in rows
                if row.get("decision")
                == "PROVEN_NATIVE_EQUIVALENT_PRIVATE_SOUND_OVERLAY_REQUIRED"),
            "identity_only_not_equivalent": sum(
                1 for row in rows
                if row.get("decision") == "IDENTITY_ONLY_NATIVE_ROW_NOT_EQUIVALENT"),
            "no_identity_match": sum(1 for row in rows
                                     if row.get("decision") == "NO_IDENTITY_MATCH"),
            "private_rows_emitted": written,
            "model_not_required_rows": sum(
                1 for row in rows
                if row.get("private_row") and not row.get("model_required", True)),
            "tag_zero_rows": len(tag_zero_rows),
            "identity_only_tag_entries": len(identity_only_tags),
            "private_rows_rejected": sum(1 for row in rows
                                          if row.get("private_row_rejection")),
            "rejected_class_reasons": dict(collections.Counter(
                row["private_row_rejection"]["reason"] for row in rows
                if row.get("private_row_rejection"))),
            "private_rows_with_unresolved_fields": sum(
                1 for row in rows if row.get("private_row") and row["private_row"]["unresolved_fields"]),
            "private_rows_runtime_ready": sum(
                1 for row in rows if row.get("private_row") and row["private_row"]["runtime_ready"]),
            "smallarm_map_entries": len(smallarm_map),
            "identity_map_entries": sum(1 for row in rows if row.get("identity_equal")),
            "new_tag_entries_required": len(tag_requirements),
            "d40_rows_to_patch": len(d40_patch_plan),
            "union_entry_count": entry_count,
            "missing_d40_slices": 0,
            "missing_source_rows": sum(1 for row in rows if row["status"] == "BLOCKED_MISSING_SOURCE_ROW"),
            "ammo_aliases": len(ammo_aliases),
            "name_fields_bound_existing_host": sum(
                1 for binding in name_bindings
                if binding["name_binding_mode"] == "EXISTING_HOST_NAME"),
            "name_fields_bound_prepared_append": sum(
                1 for binding in name_bindings
                if binding["name_binding_mode"] == "PREPARED_APPEND_NAME"),
            "name_fields_empty": sum(
                1 for binding in name_bindings
                if binding["name_binding_mode"] == "EMPTY_TEXT"),
            "name_fields_unresolved": sum(
                1 for binding in name_bindings
                if binding["name_binding_mode"] == "UNRESOLVED_WROTE_ZERO"),
            "private_rows_requiring_name_resource_extension": sum(
                1 for row in rows if row.get("private_row")
                and row["private_row"]["requires_name_resource_extension"]),
            "material_rows_identity_equal": sum(
                1 for row in rows if row.get("private_row")
                and row["private_row"]["material_binding"]["status"] == MATERIAL_IDENTITY_STATUS),
            "material_rows_unique_equivalent": sum(
                1 for row in rows if row.get("private_row")
                and row["private_row"]["material_binding"]["status"] == MATERIAL_TRANSLATED_STATUS),
            "material_rows_available": sum(
                1 for row in rows if row.get("private_row")
                and row["private_row"]["material_binding"]["availability"]),
            "material_rows_rejected": sum(
                1 for row in rows
                if row.get("private_row_rejection")
                and row["private_row_rejection"]["reason"] == "MATERIAL_ID_UNMAPPED"),
            "material_rejection_statuses": dict(sorted(material_rejection_statuses.items())),
            "material_domain_verified": bool(context["materials"].domain_report["verified"]),
            "material_domain_primary_counts": {
                "source": context["materials"].source_geometry.primary_count,
                "host": context["materials"].host_geometry.primary_count,
            },
        },
        "limits": [
            "Appended rows take the dense native tail; there is no SHADOW_WEAPON_BASE offset.",
            "Identity (token + name + category) never approves a whole-row native reuse.",
            "Private-row Name fields (+0x0C/+0x10/+0x14) are bound through the prepared Name "
            "namespace: an existing host ordinal is reused only for one uniquely identical "
            "complete Name block, otherwise the appended prepared ordinal is written; the raw "
            "source ordinal is never written and a missing/conflicting entry stays unresolved.",
            "The Packet_Sound event id at +0x40 is translated only by a unique exact label "
            "match on the target 0x54-stride sound-event registry; unresolved ids are written "
            "as zero and recorded, never copied from the source table.",
            "+0x4C is a shared 0..3 enum and is copied verbatim for private rows; a native row "
            "must carry the same value (the M136 AT4 pair differs 0 vs 1).",
            "Tag +0x178 takes the shared name-view union's allocated index and namespaced stem; "
            "232/233 are native rows and are never written.",
            "Ammo ids come only from the unified crosswalk's ammo_id_map; blocked or absent "
            "source ids stay unresolved and are written as zero with a real error record.",
            "A nonzero +0x174 counter category is written only from a native 0..37 or a "
            "private 0x44000000|ordinal crosswalk target; an unresolved nonzero category "
            "rejects the class (COUNTER_CATEGORY_UNMAPPED) instead of writing zero, and its "
            "real source category stays in source_head for the next Ammo pass.",
            "The +0x34 material id is written only after the host material chain reproduces "
            "the source chain over every reviewed reader's bytes (primary first DWORD, "
            "secondary +0x00..+0x1F, tertiary +0x00..+0x13) at the same number, or at a "
            "uniquely equivalent host number inside the host's own defined material array; "
            "a chain with no equivalent rejects the class (MATERIAL_ID_UNMAPPED) instead of "
            "writing a foreign index or a fabricated zero.  Domain extents are the static "
            "array definitions (primary 85, secondary 25, tertiary 10 per title), verified "
            "from the closed next-id chain and each title's next code-referenced object; a "
            "source id outside the array, an in-array unreadable chain, a missing host "
            "equivalent, an ambiguous host match and an uncompleted host scan stay distinct "
            "statuses.  The paired consumer is source 0x005C2077..0x005C2093 / host "
            "0x005BBD8C..0x005BBDA1 (row+0x34 -> primary first DWORD -> secondary +0x18 != 0).",
            "A class whose only consumers are explicit sourced mounted-only station paths "
            "keeps its union identity but does not require an MDR; a mounted-only +0x178=0 "
            "class still emits the complete weapon row with the real zero.  Any D40/personnel, "
            "owner0 or unknown usage requires the model, and same-tag usages merge with OR.",
            "A source tag without a shared-union row, or a union row without a namespaced stem, "
            "raises instead of inventing an index or a bare model name.",
            "Nonzero step profiles that exceed the target inline capacity are kept in full for the primary "
            "step-profile side table compile; they are never truncated to two entries.",
            "runtime_ready stays false until the union installer, tag union and the remaining "
            "unresolved ammo/text/sound values are closed.",
        ],
    }


def _source_head(source: bytes, context: dict[str, Any]) -> dict[str, Any]:
    names = context["source_names"]
    tags: TagStemTable = context["source_tags"]
    return {
        "self_id": _u32(source, 0x000),
        "persist_token": _u32(source, 0x004),
        "name1_text": names.get(_u32(source, 0x00C), ""),
        "name2_text": names.get(_u32(source, 0x010), ""),
        "category_text": names.get(_u32(source, 0x014), ""),
        "tag_text": tags.stem(_u32(source, 0x178)) if _u32(source, 0x178) else "",
        "counter_category_raw": _u32(source, 0x174),
        "material_id_raw": _u32(source, 0x034),
        "kind1_gate": source[0x17C],
        "row_sha1": hashlib.sha1(source).hexdigest(),
        "row_hex": source.hex(),
    }


def _table_union_contract(capture: dict[str, Any], host_rows: dict[int, bytes]) -> dict[str, Any]:
    inventory = _inventory(capture, HOST_PROGRAM)
    return {
        "native_geometry": {
            "physical_base": capture["programs"][HOST_PROGRAM]["table_base"],
            "stride": HOST_STRIDE,
            "native_rows": HOST_ROW_LIMIT,
            "consumer_view_origin": f"0x{SOURCE_VIEW_ORIGIN:02X}",
        },
        "captured_field_operands": sum(len(value) for value in inventory.values()),
        "field_offsets_with_operands": sorted(f"0x{offset:03X}" for offset in inventory),
        "bound_immediates": [
            {"site": "0x006B5185", "function": "FUN_006B5000", "instruction": "CMP ECX,0x1F"},
            {"site": "0x006B5913", "function": "FUN_006B5680", "instruction": "CMP ECX,0x1F"},
            {"site": "0x006B5D35", "function": "FUN_006B5680", "instruction": "CMP EAX,0x1F"},
            {"site": "0x006B5535", "function": "FUN_006B5320", "instruction": "CMP EAX,0x1F"},
            {"site": "0x006B55D0", "function": "FUN_006B5320", "instruction": "CMP EBX,0x1F"},
            {"site": "0x00702F96", "function": "FUN_00702E70", "instruction": "CMP EAX,0x1F"},
            {"site": "0x006337D8", "function": "FUN_006336A0", "instruction": "CMP EAX,0x1F"},
        ],
        "payload_layout": ("native rows 0..30 in physical order followed by appended rows at dense "
                           "indices 31, 32, ...; each appended row carries its own index at +0x00 and "
                           "a fresh token at +0x04"),
        "required_cpp_api": [
            "InstallPersonnelSmallArmTableUnion(host_base, payload_base, entry_count)",
            "InstallPersonnelSmallArmTagUnion(host_base, payload_base, entry_count)",
            "GetUnionPersonnelSmallArmTable()",
            "GetUnionPersonnelSmallArmRowCount()",
            "GetUnionPersonnelSmallArmTag()",
            "PersonnelEquipmentRegistry::AddSmallArmAlias must accept every index < entry_count",
        ],
        "tag_table": {
            "stride": TAG_STRIDE,
            "name_bytes": TAG_NAME_BYTES,
            "source": "the shared name-view union document; launcher tag rows are appended "
                      "by SharedViewPipeline, and the legacy 232/233 identities are aliases only",
        },
        "rewrite_rule": ("every captured field operand moves by (union_row_address - native_row_address), "
                         "and each CMP reg,0x1F bound site is raised to entry_count"),
        "consumer_bound_note": ("the 0x2D8-stride heavy-weapon consumers are unaffected; only the 0x1CC "
                                "smallarm operands are union-relative"),
    }


def _verify_asset_index(model_assets: list[dict[str, Any]], asset_index_path: Path) -> None:
    index = _load_json(Path(asset_index_path))
    entries = index.get("entries")
    if not isinstance(entries, list):
        raise SmallarmRecordError(f"asset index {asset_index_path} has no entries list")
    known = {entry.get("filename") for entry in entries if isinstance(entry, dict)}
    missing = [name for asset in model_assets
               for name in (list(asset["model_files"]) + list(asset["textures"]) + list(asset["icons"]))
               if name not in known]
    if missing:
        raise SmallarmRecordError(
            f"shared asset index {asset_index_path} does not carry: {sorted(set(missing))}")


def _verify_asset_files(model_assets: list[dict[str, Any]], asset_root: Path) -> None:
    root = Path(asset_root)
    missing = []
    for asset in model_assets:
        for name in asset["model_files"]:
            candidates = [root / "models" / name, root / name]
            if not any(path.is_file() for path in candidates):
                missing.append(f"models/{name}")
        for name in asset["textures"] + asset["icons"]:
            candidates = [root / "textures" / name, root / name]
            if not any(path.is_file() for path in candidates):
                missing.append(f"textures/{name}")
    if missing:
        raise SmallarmRecordError(
            f"asset root {asset_root} is missing materialized files: {sorted(set(missing))}")


# ------------------------------------------------------------------------ output
def _conditional_smallarm_selectors(contract: dict[str, Any]) -> list[dict[str, Any]]:
    """Loader-consumable list of conditional D40 class selectors.

    Identity is stated in source domains only (source D40 ids, source smallarm
    branch ids); the loader resolves the branch ids to the prepared smallarm
    union rows and the D40 ids to the prepared D40 union rows, so no pack-local
    row number is baked in. The static column carries the default branch (the
    D40 producer writes it), while the runtime adapter must draw the host's own
    uniform generator per construction to reach the alternate branch.
    """
    selectors: list[dict[str, Any]] = []
    for class_key, target in sorted(contract.get("d40_class_targets", {}).items(),
                                    key=lambda item: int(item[0])):
        conditional = target.get("conditional") if isinstance(target, dict) else None
        if not isinstance(conditional, dict):
            continue
        branches = [entry for entry in conditional.get("branches") or []
                    if entry.get("target_kind") in ("native", "union")
                    and type(entry.get("target_smallarm_id")) is int]
        if len(branches) != len(conditional.get("branch_source_smallarm_ids") or []):
            # A selector with a missing branch stays blocked; publishing a
            # partial selector would let the runtime draw into a row that was
            # never produced.
            continue
        selectors.append({
            "selector_class_id": int(class_key),
            "source_d40_ids": list(conditional.get("d40_ids") or []),
            "branch_source_smallarm_ids": list(
                conditional.get("branch_source_smallarm_ids") or []),
            "default_branch_source_smallarm_id":
                conditional.get("default_branch_source_smallarm_id"),
            "uniform_lt_threshold_branch_source_smallarm_id":
                conditional.get("uniform_lt_threshold_branch_source_smallarm_id"),
            "threshold": conditional.get("threshold"),
            "threshold_step": conditional.get("threshold_step"),
            "threshold_step_caller_bound":
                conditional.get("threshold_step_caller_bound"),
            "static_column_branch_source_smallarm_id":
                conditional.get("static_column_branch_source_smallarm_id"),
            "resolution_formula": conditional.get("resolution_formula"),
            "host_rng": conditional.get("host_rng"),
            "source_rng": conditional.get("source_rng"),
            "row_gate": conditional.get("row_gate"),
            "excluded_consumer_sites": conditional.get("excluded_consumer_sites"),
        })
    return selectors


def _write_pack_data(result: dict[str, Any], path: Path,
                     asset_index_path: Path | None = None,
                     asset_root: Path | None = None) -> None:
    contract = result["pack_contract"]
    if asset_index_path is not None:
        _verify_asset_index(contract["model_assets"], asset_index_path)
    if asset_root is not None:
        _verify_asset_files(contract["model_assets"], asset_root)
    document = {
        "schema": PACK_DATA_SCHEMA,
        "source_title": result["source_title"],
        "target_title": result["target_title"],
        "entry_count": contract["entry_count"],
        "native_rows": contract["native_rows"],
        "native_tail_start": contract["native_tail_start"],
        "rows": [
            {"index": row["index"], "row_id": row["row_id"],
             "persist_token": row["persist_token"], "row_hex": row["row_hex"],
             "source_smallarm_id": row["source_smallarm_id"],
             "source_name_text": row["source_name_text"],
             "runtime_ready": row["runtime_ready"],
             "material_binding": row["material_binding"]}
            for row in contract["rows"]
        ],
        "tag_entries": contract["tag_entries"],
        # A converted row whose source +0x178 is genuinely zero keeps that real
        # zero in the packed row. The declaration travels with the row so the
        # loader can distinguish the legal mounted-only sentinel from a missing
        # conversion; it never infers the semantics from the zero itself.
        "tag_zero_rows": contract["tag_zero_rows"],
        "ammo_aliases": contract["ammo_aliases"],
        "model_assets": contract["model_assets"],
        "d40_class_targets": contract["d40_class_targets"],
        "conditional_smallarm_selectors": _conditional_smallarm_selectors(contract),
        "material_contract": contract["material_contract"],
        "loader_contract": contract["loader_contract"],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, required=True,
                        help="wave71 smallarm row capture (aio.cmx2.wave71.smallarm-rows.v1)")
    parser.add_argument("--equipment-capture", type=Path, default=None,
                        help="optional equipment capture carrying the referenced D40 slices")
    parser.add_argument("--source-record-input", type=Path, default=None,
                        help="unified source export directory; supplies the full "
                             "personnel_weapon_definition_40 family when a slice is absent")
    parser.add_argument("--closure", type=Path, action="append", default=None,
                        help="explicit closure document; repeat for multiple roots")
    parser.add_argument("--d40-id", type=int, action="append", default=None)
    parser.add_argument("--require-class", type=int, action="append", default=None,
                        dest="require_class",
                        help="source smallarm class id to convert as a requirement "
                             "category even when no D40 consumer slice names it; "
                             "repeatable")
    parser.add_argument("--station-class2-demand", type=Path, default=None,
                        help="this run's aio.cmx2.station-class2-demand.v1 document; "
                             "its explicit class_usages are the only evidence that can "
                             "make a class's model optional, and only when every usage "
                             "is the exact proven mounted-only consumer "
                             "(station_class2_mounted) with required=false and both "
                             "source smallarm and vehicle ids.  Omitted, without "
                             "class_usages, unknown/dismounted, unsourced or mixed "
                             "usages keep every class required")
    parser.add_argument("--ammo-crosswalk", type=Path, default=None,
                        help="unified Ammo crosswalk (aio.ammo-crosswalk.v1); "
                             "required unless --launcher-demand-only")
    parser.add_argument("--name-view-union", type=Path, default=None,
                        help="shared 0x30 name-view union document; required unless "
                             "--launcher-demand-only")
    parser.add_argument("--name-namespace", type=Path, default=None,
                        help="prepared Name namespace "
                             "(materialize_cmbs_names.py name_namespace.json); binds the "
                             "private-row Name fields and is required for a full conversion")
    parser.add_argument("--source-exe", type=Path, required=True)
    parser.add_argument("--host-exe", type=Path, default=None,
                        help="CMSF2 executable; required for a full conversion, "
                             "optional for --launcher-demand-only (the host table is "
                             "then only used for legacy-index evidence)")
    parser.add_argument("--source-ammo", type=Path, default=None)
    parser.add_argument("--host-ammo", type=Path, default=None)
    parser.add_argument("--asset-index", type=Path, default=None,
                        help="shared pack asset index; every referenced file must be present")
    parser.add_argument("--asset-root", type=Path, default=None,
                        help="materialized pack assets root; every referenced file must exist")
    parser.add_argument("--output", type=Path, default=None,
                        help="records document output path; required unless "
                             "--launcher-demand-only")
    parser.add_argument("--pack-data", type=Path, default=None,
                        help="data/smallarm_union.json target inside the real pack; "
                             "required unless --launcher-demand-only")
    parser.add_argument("--launcher-demand-out", type=Path, default=None,
                        help="write the typed launcher tag demand "
                             "(aio.cmx2.launcher-tag-demand.v1) for the requested "
                             "classes; needs no allocated union and allocates no "
                             "host row")
    parser.add_argument("--launcher-demand-only", action="store_true",
                        help="produce only the launcher tag demand from the source "
                             "rows and exit; no union, records or pack document is read "
                             "or written")
    parser.add_argument("--aio-private-sound", action="store_true",
                        help="write the row's +0x040 Packet_Sound cell as the AIO private "
                             "definition id (aio_sound_private_id: base + source id) instead "
                             "of a translated host event index; the id is only valid when "
                             "this run's own sound export ships that definition, so a source "
                             "id with no private identity fails instead of degrading to a "
                             "host index. Omitted, the host-registry label translation path "
                             "is unchanged")
    parser.add_argument("--summary", action="store_true", help="print only the summary object")
    args = parser.parse_args()

    if args.closure is None and args.d40_id is None and args.require_class is None:
        parser.error("--closure, --d40-id and/or --require-class is required")
    if args.d40_id is not None and any(value < 0 for value in args.d40_id):
        parser.error("--d40-id must be non-negative")

    if args.launcher_demand_only:
        if args.launcher_demand_out is None:
            parser.error("--launcher-demand-only requires --launcher-demand-out")
        for flag, value in (("--ammo-crosswalk", args.ammo_crosswalk),
                            ("--name-view-union", args.name_view_union),
                            ("--name-namespace", args.name_namespace),
                            ("--output", args.output),
                            ("--pack-data", args.pack_data)):
            if value is not None:
                parser.error(f"--launcher-demand-only allocates no host row; drop {flag}")
        _, source_rows = load_capture_source_rows(args.capture)
        requirements = resolve_smallarm_requirements(
            equipment_capture_path=args.equipment_capture,
            source_record_input=args.source_record_input,
            closure_paths=args.closure,
            d40_ids=args.d40_id,
            required_class_ids=args.require_class,
            station_class2_demand_path=args.station_class2_demand)
        demand = build_launcher_demand(
            required_classes=requirements["required_classes"],
            source_rows=source_rows,
            source_exe=args.source_exe,
            host_exe=args.host_exe,
            usage_context=requirements["usage_context"])
        args.launcher_demand_out.parent.mkdir(parents=True, exist_ok=True)
        args.launcher_demand_out.write_text(
            json.dumps(demand, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(demand["summary"], ensure_ascii=False))
        return 2 if demand["rejected_tags"] else 0

    for flag, value in (("--ammo-crosswalk", args.ammo_crosswalk),
                        ("--name-view-union", args.name_view_union),
                        ("--name-namespace", args.name_namespace),
                        ("--output", args.output),
                        ("--pack-data", args.pack_data)):
        if value is None:
            parser.error(f"{flag} is required unless --launcher-demand-only")
    if args.host_exe is None:
        parser.error("--host-exe is required unless --launcher-demand-only")

    result = build_smallarm_records(
        capture_path=args.capture,
        equipment_capture_path=args.equipment_capture,
        source_record_input=args.source_record_input,
        closure_paths=args.closure,
        d40_ids=args.d40_id,
        required_class_ids=args.require_class,
        station_class2_demand_path=args.station_class2_demand,
        ammo_crosswalk_path=args.ammo_crosswalk,
        name_view_union_path=args.name_view_union,
        name_namespace_path=args.name_namespace,
        source_exe=args.source_exe,
        host_exe=args.host_exe,
        source_ammo_path=args.source_ammo,
        host_ammo_path=args.host_ammo,
        asset_index_path=args.asset_index,
        asset_root=args.asset_root,
        aio_private_sound=args.aio_private_sound,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    _write_pack_data(result, args.pack_data, args.asset_index, args.asset_root)
    if args.launcher_demand_out is not None:
        _, source_rows = load_capture_source_rows(args.capture)
        demand = build_launcher_demand(
            required_classes={int(key): list(value.get("d40_ids") or [])
                              for key, value in result["d40_class_targets"].items()},
            source_rows=source_rows,
            source_exe=args.source_exe,
            host_exe=args.host_exe,
            usage_context=_load_station_class2_usage(args.station_class2_demand))
        args.launcher_demand_out.parent.mkdir(parents=True, exist_ok=True)
        args.launcher_demand_out.write_text(
            json.dumps(demand, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if args.summary:
        print(json.dumps(result["summary"], ensure_ascii=False))
    else:
        print(f"wrote {args.output}")
        print(f"wrote {args.pack_data}")
        if args.launcher_demand_out is not None:
            print(f"wrote {args.launcher_demand_out}")
        print(json.dumps(result["summary"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
