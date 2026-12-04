#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Read CMBS type_tag 7..11 support source records from the source PE.

This module is the source-side extractor for the support-unit consumer tables a
formation slot or a recursive type_tag_3 pool candidate can reach:

* ``support_type_tag_7_row``: 0x18-stride rows at 0x00B5E140. The table holds
  five slots (indices 0..4); the type_tag 8 table starts at 0x00B5E1C0, i.e.
  eight bytes after the last tag-7 slot. FUN_00631980 (the minefield
  constructor, called from FUN_0072EFB0 case 7) reads +0x00 and +0x04 as the
  two values it scales by a random factor and +0x08 as the value it copies
  unchanged into consumer +0xC8; FUN_0072D260 case 7 reads +0x0C as the
  purchase value. +0x10 and +0x14 carry no xref in the image and stay UNKNOWN.
  The consumer object fields the three constructor values land in (+0xC0,
  +0xC4, +0xC8) are not named by any captured code, so no field role is
  asserted.
* ``support_type_tag_8_row``: 0x14-stride rows at 0x00B5E1C0. Only the
  purchase-value DWORD at +0x00 is evidenced (FUN_0072D260 case 8).
* ``support_type_tag_9_selector``: 0x14-stride selector rows at 0x00B81ED8.
  FUN_0072D260 case 9 reads +0x00/+0x04 and FUN_006ED240 reads all three of
  +0x00/+0x04/+0x08.
* ``support_type_tag_9_payload``: shared 0x188-stride payload rows at
  0x00B82220, indexed by the selector's +0x00 DWORD. FUN_006ED240 reads the
  five 8-byte Ammo/count pairs at +0x34 and passes each pair id as the first
  argument of FUN_005148C0, whose key domain is the CMBS Ammo row index
  (0x00C047F0 + id*0x6C) as proven through its consumers. The pair id is a
  closed source identity; the count remains a runtime-scaled input. The same
  row also carries five prefix scalar reads inside the preserved window:
  +0x04 is a row self-key compared against a 16-bit stream value by
  FUN_006ED5A0, +0x08/+0x0C/+0x10 are integer indices into a runtime "name"
  container read by FUN_006EFA30, and +0x14 is a raw index that FUN_006ED240
  scales by 0x20 to read one DWORD at 0x00B7EBA0. All five keep an UNKNOWN
  external identity: no Name, model, descriptor or Ammo reference is attached.
  The same row also carries seven further instruction-proven scalars in the
  +0x18..+0x33 range and a NUL-scanned token at +0x5C. +0x1C/+0x20/+0x24 are
  float32 inputs, +0x28/+0x30 are signed i32 values, and +0x18/+0x2C are raw
  32-bit bit patterns whose signedness is UNKNOWN. The +0x5C token is emitted
  only through the first in-row NUL because its consumer FUN_006EDE90 scans
  without a row bound; a row without an in-row NUL stays unresolved and is
  never read past the 0x188-byte record. None of these bytes carries a model,
  Name, asset or host identity, and no capacity or runtime value is inferred.
* ``support_type_tag_9_parameter_window``: the 4-byte signed-i32 consumer
  window at 0x00B7EBA0 + index*0x20 that payload +0x14 addresses through
  ``SHL 0x5``. It is a static-image consumer view of that exact native
  expression: no element count, physical origin or runtime writer is claimed.
  The same 0x20-scaled expression is also read at neighboring constants
  (0xB7EB8C/0xB7EB90/0xB7EB94/0xB7EB98/0xB7EB9C/0xB7EBA4/0xB7EBA5) by other
  saved consumers; their proved reads are emitted as separate
  ``support_type_tag_9_parameter_read_set_window`` records (one 26-byte
  read-set bounding window per referenced index) without widening this 4-byte
  canonical window. The element anchor, physical base, capacity and writer of
  that wider read side stay UNKNOWN.
* ``support_type_tag_10_row``: 0x158-stride rows at 0x00B7F3D8. FUN_006F70F0
  reads +0x00 and up to five 0x0C-byte runtime-weapon pairs starting at +0x08.
  Each entry weapon id also reaches a 0x00D617B4 + id*0x50 source-image record
  (0x28-byte consumer window) with four instruction-proven fields +0x00/+0x04/
  +0x18/+0x24; FUN_006F6EC0 is an additional proven reader of +0x18/+0x24 that
  performs no source write (it builds a runtime heap-object cache referenced
  from the element's +0x48 pointer slot, outside the window).
* ``support_type_tag_11_row``: full 0x30-byte PHYSICAL records at 0x00B60090
  (indices 0..7; the block ends at 0x00B60210).  The captured consumers index a
  field view because the compiler folds the +0x04 Name field into the constant:
  * +0x04 is the ``Name`` ordinal: FUN_00685B70 (0x00685B8F) reads
    ``*(uint *)(0x00B60094 + id * 0x30)`` and resolves it through the ``name``
    string section with FUN_00479F20. It is a title-local CMBS Name ordinal and
    never a host ordinal.
  * +0x14 is a byte branch flag: the spawn factory FUN_0072EFB0 case 11
    (0x0072F9E8) and the setup pass FUN_0058CAE0 (0x0058D0B4) test
    ``(&DAT_00B600A4)[id * 0x30]``, i.e. physical +0x14, and randomise two
    object fields on the non-zero branch.
  * +0x2C is the purchase value (FUN_0072D260 case 0xb at 0x0072D95C, operand
    base 0x00B600BC, converted with CVTDQ2PS).
  Physical +0x00 is the row ordinal 0..7 in both analysed images and has no
  captured reader; the remaining offsets (+0x08..+0x13, +0x15..+0x2B) also have
  no captured reader in the source image.  They are emitted as UNKNOWN spans and
  no role is asserted for them.  A 0x30-byte window taken from the 0x00B60094
  field view would end one dword inside the following record, which is why the
  earlier capture reported a mysterious +0x2C dword; the extractor now reads the
  physical record instead.

The caller supplies the source ids it verified as reachable (formation direct
slots plus recursive type_tag_3 pool candidates). This module never guesses a
capacity: an empty set for a tag is reported as ``not_referenced``, which is a
statement about the caller's reference closure and not about the table size.

Every row is read through ``parser_cmbs.MiniPE`` so the reported
``raw_offset``/``raw_bytes`` are file-backed source coordinates, and every
record is accounted by the canonical ``_field_entry`` /
``_build_field_accounting`` / ``_source_field_record`` helpers. Two byte classes
are kept apart: bytes inside a record's canonical window that no captured
consumer addresses are that record's ``unknown_spans``, while bytes of the
native row stride outside the window were never read and are reported only as
unread stride ranges in the metadata (they are not in ``raw_bytes`` and not in
``unknown_spans``). A decoded field whose meaning is not established keeps its
exact offset/width/value and says so in its semantics instead of inventing a
role.

Cross-table index edges are returned as reference records with the exact owner
entity/index, field offset/width/raw bytes, target domain/index, reason and
evidence. A type_tag 9 pair id resolves to the CMBS Ammo identity domain
(``CMBS.Ammo``) with the existing Ammo row index; the Ammo rows themselves are
emitted by the Ammo source extractor and are never re-emitted here. Ids the
accumulator's own guard rejects are reported as guard-rejected non-targets
instead of being folded into Ammo row 0. The type_tag 10 row +0x00 value
resolves to the 0x00B7ED24 + index*0x3C consumer window and each entry weapon
id resolves to the 0x00D617B4 + id*0x50 source-image record; both are
file-backed windows of the analyzed image, their runtime writers are UNKNOWN,
and no runtime-final value, weapon category or capacity is claimed.

Nothing is mapped to a host title, no runtime value is declared, and no file is
written. The evidence is the captured listing and decompilation in
``analysis/porting_wave27_support_listing.json`` and
``analysis/porting_wave27_support_native.json`` plus the read-only Ghidra
captures in ``analysis/porting_support_tag9_payload_reader_closure.json``,
``analysis/porting_support_tag9_dependency_closure.json``,
``analysis/porting_support_tag9_absolute_read_set.json``,
``analysis/porting_support_tag9_raw_function_bodies.json`` and
``analysis/porting_support_tag10_image_windows.json``. The wave27 listing holds
one entry covering 0x0072D260..0x0072DABE only, so every 0x006EDxxx instruction
this module cites for type_tag 9 is anchored in the payload-reader capture's own
instruction listing, in the absolute read set's saved listing windows, or in the
raw function-body capture's verbatim site contexts instead of in that file; the
reachable reference set itself comes from the caller
(``analysis/porting_wave2_infantry_dispatch.json`` records the dispatch context,
and ``db/derived/infantry/cmbs_support_wave27.json`` remains a read-only
comparison artifact, never a PE input).
"""

from __future__ import annotations

import struct
from typing import Any, Dict, List, Optional, Tuple

from parser_cmbs import (
    MiniPE,
    _build_field_accounting,
    _field_entry,
    _finite_float,
    _source_field_record,
)


SOURCE_TITLE = "CMBS"
SUPPORT_SCHEMA = "aio.support-source-records/v1"

EVIDENCE_LISTING = "analysis/porting_wave27_support_listing.json"
EVIDENCE_NATIVE = "analysis/porting_wave27_support_native.json"
EVIDENCE_TAG9_DEPENDENCY = (
    "analysis/porting_support_tag9_dependency_closure.json")
EVIDENCE_TAG9_PAYLOAD_READER = (
    "analysis/porting_support_tag9_payload_reader_closure.json")
EVIDENCE_TAG9_ABSOLUTE_READ_SET = (
    "analysis/porting_support_tag9_absolute_read_set.json")
EVIDENCE_TAG9_RAW_FUNCTION_BODIES = (
    "analysis/porting_support_tag9_raw_function_bodies.json")
EVIDENCE_TAG9_PARAMETER_READ_SET = (
    "analysis/porting_support_tag9_parameter_read_set.json")

SUPPORT_TYPE_TAGS: Tuple[int, ...] = (7, 8, 9, 10, 11)
MAX_SOURCE_ID = 0xFFFFFFFF

TAG7_ENTITY_TYPE = "support_type_tag_7_row"
TAG8_ENTITY_TYPE = "support_type_tag_8_row"
TAG9_SELECTOR_ENTITY_TYPE = "support_type_tag_9_selector"
TAG9_PAYLOAD_ENTITY_TYPE = "support_type_tag_9_payload"
TAG9_PARAMETER_WINDOW_ENTITY_TYPE = "support_type_tag_9_parameter_window"
TAG9_PARAMETER_READ_SET_ENTITY_TYPE = (
    "support_type_tag_9_parameter_read_set_window")
TAG10_ENTITY_TYPE = "support_type_tag_10_row"
TAG10_INDEX_WINDOW_ENTITY_TYPE = "support_type_tag_10_index_window"
TAG10_WEAPON_IMAGE_ENTITY_TYPE = "support_type_tag_10_weapon_image_row"
TAG11_ENTITY_TYPE = "support_type_tag_11_row"

TAG7_IDENTITY_DOMAIN = "CMBS_type_tag_7_index"
TAG8_IDENTITY_DOMAIN = "CMBS_type_tag_8_index"
TAG9_SELECTOR_IDENTITY_DOMAIN = "CMBS_type_tag_9_index"
TAG9_PAYLOAD_IDENTITY_DOMAIN = "CMBS_type_tag_9_payload_index"
TAG9_PARAMETER_WINDOW_IDENTITY_DOMAIN = (
    "CMBS_0x00B7EBA0_plus_index_times_0x20_first_dword")
TAG9_PARAMETER_READ_SET_IDENTITY_DOMAIN = (
    "CMBS_type_tag_9_parameter_read_set_index")
TAG10_IDENTITY_DOMAIN = "CMBS_type_tag_10_index"
TAG10_INDEX_WINDOW_IDENTITY_DOMAIN = (
    "CMBS_0x00B7ED24_index_window_stride_0x3C")
TAG10_WEAPON_IMAGE_IDENTITY_DOMAIN = (
    "CMBS_0x00D617B4_source_image_stride_0x50")
TAG11_IDENTITY_DOMAIN = "CMBS_type_tag_11_index"

# Row geometry. Each base is the exact operand base of the captured consumer, so
# the base+index*stride expression below is the native address calculation and
# not a derived guess.  For type_tag 11 the operand bases are FIELD-view bases
# (physical row + field offset), so the physical record base is recovered by
# subtracting the field offset:
#
#   case 7 : MOV EAX,dword ptr [EAX*0x8 + 0x00B5E14C]  with EAX = id*3
#            (LEA EAX,[ESI + ESI*0x2] at 0x0072D938) => 0x00B5E140 + id*0x18 + 0x0C
#   case 8 : MOV EAX,dword ptr [EAX*0x4 + 0x00B5E1C0]  with EAX = id*5
#            (LEA EAX,[ESI + ESI*0x4] at 0x0072D947) => 0x00B5E1C0 + id*0x14
#   case 9 : MOV ECX,dword ptr [ECX*0x4 + 0x00B81ED8]  with ECX = id*5
#            (LEA ECX,[ESI + ESI*0x4] at 0x0072D9B1)  => 0x00B81ED8 + id*0x14
#   case 10: IMUL EAX,ECX,0x158 then LEA EDI,[EAX + 0x00B7F3E4]
#            (0x006F7133 / 0x006F7157, EDI = row + 0x0C)
#   case 11: LEA EAX,[ESI + ESI*0x2]; SHL EAX,0x4; MOVD XMM0,dword ptr
#            [EAX + 0x00B600BC] (0x0072D956/0x0072D959/0x0072D95C) => id*0x30
#            The same record's Name ordinal is read by FUN_00685B70 at
#            0x00685B8F (MOV EBX,[EAX + 0xb60094] with EAX = id*0x30, field
#            base = physical +0x04) and its flag byte by FUN_0072EFB0 case 11 /
#            FUN_0058CAE0 ((&DAT_00b600a4)[id*0x30] = physical +0x14).  The
#            physical record base is therefore 0x00B60090: eight 0x30-byte
#            records end at 0x00B60210, where the following static block begins,
#            while a 0x30-byte window from 0x00B60094 would end one dword inside
#            the next record.  0x00B600BC is physical +0x2C, not the row base.
TAG7_BASE_VA = 0x00B5E140
TAG7_ROW_STRIDE = 0x18
TAG7_CONSUMER_WINDOW_BYTES = 0x10
TAG7_READ_OFFSETS: Tuple[int, ...] = (0x00, 0x04, 0x08, 0x0C)
# The type_tag 8 table at 0x00B5E1C0 bounds the tag-7 table: five slots
# (indices 0..4) ending at 0x00B5E1B8, followed by eight bytes of padding.
TAG7_TABLE_SLOTS = 5
TAG7_NEXT_TABLE_VA = 0x00B5E1C0

TAG8_BASE_VA = 0x00B5E1C0
TAG8_ROW_STRIDE = 0x14
TAG8_CONSUMER_WINDOW_BYTES = 0x04

TAG9_SELECTOR_BASE_VA = 0x00B81ED8
TAG9_SELECTOR_ROW_STRIDE = 0x14
TAG9_SELECTOR_WINDOW_BYTES = 0x0C

TAG9_PAYLOAD_BASE_VA = 0x00B82220
TAG9_PAYLOAD_ROW_STRIDE = 0x188
TAG9_PAYLOAD_WINDOW_BYTES = 0x188
TAG9_PAYLOAD_PAIR_OFFSET = 0x34
TAG9_PAYLOAD_PAIR_STRIDE = 0x08
TAG9_PAYLOAD_PAIR_COUNT = 5
TAG9_PAYLOAD_PAIR_END = (
    TAG9_PAYLOAD_PAIR_OFFSET
    + TAG9_PAYLOAD_PAIR_COUNT * TAG9_PAYLOAD_PAIR_STRIDE)

# Verified scalar reads inside the preserved 0x188-byte payload window. Each one
# is instruction-proven at the offset/width below, and each keeps an UNKNOWN
# external identity: no Name, model, descriptor or Ammo reference is attached.
#   +0x04  FUN_006ED5A0 0x006ED646 CMP EDX,dword ptr [EAX] over the 0x188 scan
#          (EAX starts at 0x00B82224, stops before 0x00B8455C, i.e. rows 0..22)
#   +0x08  FUN_006EFA30 0x006EFBEE MOV ECX,dword ptr [EAX + 0x00B82228]
#   +0x0C  FUN_006EFA30 0x006EFCC6 MOV EDI,dword ptr [EAX + 0x00B8222C]
#   +0x10  FUN_006EFA30 0x006EFAE1 MOV ECX,dword ptr [EAX + 0x00B82230]
#   +0x14  FUN_006ED240 0x006ED4CA MOV EAX,dword ptr [EAX + 0x14] then
#          0x006ED4CD SHL EAX,0x5 and 0x006ED4D0 MOVD XMM0,[EAX + 0x00B7EBA0]
TAG9_PAYLOAD_SELF_KEY_OFFSET = 0x04
TAG9_PAYLOAD_NAME_INDEX_OFFSETS: Tuple[int, ...] = (0x08, 0x0C, 0x10)
TAG9_PAYLOAD_PARAMETER_INDEX_OFFSET = 0x14
TAG9_SELF_KEY_SCAN_START_VA = TAG9_PAYLOAD_BASE_VA + TAG9_PAYLOAD_SELF_KEY_OFFSET
TAG9_SELF_KEY_SCAN_STOP_VA = 0x00B8455C
TAG9_SELF_KEY_NO_MATCH_DEFAULT_INDEX = 0x1

# Payload fields proved by the tag-9 expansion capture. Each offset is the
# row-relative first byte of a field read by an instruction whose base register
# is a proven row_index*0x188 product. The read width and coordinate are proven;
# the source identity and, where stated, the signedness are not.
#   +0x18  MOV EAX,dword ptr [EAX + 0x00B82238] at 0x006EF87A, immediately after
#          IMUL EAX,dword ptr [ECX + 0x100],0x188 at 0x006EF870; the load result
#          is returned in EAX. The address has no Function definition, so no
#          function name, signature or ABI is attributed.
#   +0x1C  MOVSS from +0x00B8223C in FUN_006EDFD0/FUN_006EE2E0/FUN_006EF630.
#   +0x20  MOVSS from +0x00B82240 in nine functions (largest read set).
#   +0x24  MOVSS from +0x00B82244 in eleven sites.
#   +0x28  integer DWORD from +0x00B82248: IDIV/CVTSI2SS/CVTDQ2PS uses prove a
#          signed i32; two integer divides have no zero guard and a zero value
#          would fault on those consumer paths.
#   +0x2C  IMUL EDX,dword ptr [ESI + 0x00B8224C] at 0x006EEBE9. A two-operand
#          IMUL produces identical low 32 bits for signed and unsigned input and
#          nothing sign-extends the product, so signedness is UNKNOWN.
#   +0x30  MOVD + CVTDQ2PS at 0x006EF8C2/0x006EF8CA prove a signed i32 converted
#          to float and compared with DAT_00BAE490.
#   +0x5C  FUN_006EDE90 adds row + 0x5C and scans bytes until NUL with no row
#          bound, then copies (base, length) to FUN_00462270.
TAG9_PAYLOAD_RAW_18_OFFSET = 0x18
TAG9_PAYLOAD_FLOAT_OFFSETS: Tuple[int, ...] = (0x1C, 0x20, 0x24)
TAG9_PAYLOAD_I32_28_OFFSET = 0x28
TAG9_PAYLOAD_RAW_2C_OFFSET = 0x2C
TAG9_PAYLOAD_I32_30_OFFSET = 0x30
TAG9_PAYLOAD_STRING_OFFSET = 0x5C
TAG9_PAYLOAD_RAW_FIELD_OFFSETS: Tuple[int, ...] = (
    0x18, 0x1C, 0x20, 0x24, 0x28, 0x2C, 0x30)
# The +0x04 DWORD is additionally read as a 2-byte MOVZX at 0x006ED8D1 in an
# unfunctioned region. That is a lower-half consumer of the same 4-byte
# coordinate, not a second overlapping field and not a signedness claim.
TAG9_PAYLOAD_SELF_KEY_WORD_READ_SITE = "0x006ED8D1"
TAG9_PAYLOAD_STRING_CONSUMER = "FUN_006EDE90"
TAG9_PAYLOAD_STRING_COPY = "FUN_00462270"
# Additional absolute-displacement sites of already-decoded coordinates. They
# add consumer coverage; they do not redefine any field.
#   0x006EDD66  IMUL ECX,[EAX + 0x00B82254],0x6C then ADD ECX,0x00C047F0
#               (pair[0] Ammo id, the already-closed coordinate)
#   0x006EF5E0  MOV EAX,[EAX + 0x00B82234] -> SHL 5 -> MOVSS [0x00B7EB90]
#   0x006EF80A  MOV EAX,[EAX + 0x00B82234] -> SHL 5 -> MOV AL,[0x00B7EBA5]
TAG9_PAYLOAD_PAIR0_ADDITIONAL_READ_SITE = "0x006EDD66"
TAG9_PARAMETER_INDEX_ADDITIONAL_READ_SITES: Tuple[str, ...] = (
    "0x006EF5E0", "0x006EF80A")

# Neighbor read constants of the same 0x20-scaled expression payload +0x14
# feeds. Only deltas from the canonical 0x00B7EBA0 window are recorded; no
# physical element base, element count or table origin is inferred, and the
# canonical 4-byte window record itself is unchanged. The instruction-level
# upgrade of these evidence strings comes from EVIDENCE_TAG9_PARAMETER_READ_SET
# (see TAG9_PARAMETER_READ_SET_READS for the per-site instruction chains).
TAG9_PARAMETER_NEIGHBOR_READS: Tuple[Dict[str, Any], ...] = (
    {"constant_va": 0x00B7EB8C, "delta_from_canonical": -0x14, "width": 4,
     "type": "unknown_dword",
     "evidence": "FUN_006EEFD0 0x006EF002 MOVSS XMM1,dword ptr [EAX + "
                 "0x00B7EB8C] (bytes f30f10888cebb700): a 4-byte move with no "
                 "conversion, copied out verbatim at 0x006EF00D; the function "
                 "returns a bool, so raw32/f32-candidate only (read-set site "
                 "S4)"},
    {"constant_va": 0x00B7EB90, "delta_from_canonical": -0x10, "width": 4,
     "type": "float32",
     "evidence": "0x006EF5D6 IMUL row*0x188, 0x006EF5E0 MOV EAX,[EAX+0xB82234], "
                 "0x006EF5E6 SHL EAX,0x5, 0x006EF5EE MOVSS XMM0,[EAX+0xB7EB90] "
                 "with single-precision arithmetic on the value (ADDSS at "
                 "0x006EF611, FLD at 0x006EF620); second reader 0x006EFE5A "
                 "(FUN_006EFDC0) only moves the value (read-set sites S6/S8)"},
    {"constant_va": 0x00B7EB94, "delta_from_canonical": -0x0C, "width": 4,
     "type": "i32 read then converted to float",
     "evidence": "0x006E912B MOV EAX,[EAX+0xB82234], 0x006E9131 SHL EAX,0x5, "
                 "0x006E9134 MOVD XMM0,dword ptr [EAX+0xB7EB94], 0x006E913E "
                 "CVTDQ2PS XMM0,XMM0 (signed i32 -> float), then 0x006E9144 "
                 "MULSS XMM0,dword ptr [0x00BAECC0] (read-set site S2)"},
    {"constant_va": 0x00B7EB98, "delta_from_canonical": -0x08, "width": 4,
     "type": "i32 (interpolation minimum)",
     "evidence": "0x006EADA4 MOV EBX,[EAX+0xB82234], 0x006EADAA SHL EBX,0x5, "
                 "0x006EADB1 MOV ECX,dword ptr [EBX+0xB7EB98], converted "
                 "DIRECTLY: 0x006EADDA MOVD XMM0,ECX, 0x006EADE5 CVTDQ2PS "
                 "XMM0,XMM0, 0x006EADE8 ADDSS XMM1,XMM0, so its signed i32 "
                 "interpretation is proven independently of 0x9C (read-set "
                 "site S3a)"},
    {"constant_va": 0x00B7EB9C, "delta_from_canonical": -0x04, "width": 4,
     "type": "i32 (interpolation maximum)",
     "evidence": "0x006EADBE MOV EAX,dword ptr [EBX+0xB7EB9C]; only the "
                 "max-min DIFFERENCE is converted (SUB 0x006EADC4 + MOVD/"
                 "CVTDQ2PD 0x006EADCA) and 0x006EAF3A CMP dword ptr "
                 "[EBX+0xB7EB9C],EAX zero-tests it; the dword is never "
                 "converted directly, so its own signedness is UNKNOWN "
                 "(read-set sites S3a/S3b)"},
    {"constant_va": 0x00B7EBA4, "delta_from_canonical": 0x04, "width": 1,
     "type": "byte zero test",
     "evidence": "0x006E8C4C MOV EAX,[EAX+0xB82234], 0x006E8C52 SHL EAX,0x5, "
                 "0x006E8C55 CMP byte ptr [EAX+0xB7EBA4],0x0 (bytes "
                 "80b8a4ebb70000), a 1-byte veto-flag comparison with no "
                 "register load (read-set site S1)"},
    {"constant_va": 0x00B7EBA5, "delta_from_canonical": 0x05, "width": 1,
     "type": "byte returned in AL; signedness and meaning UNKNOWN",
     "evidence": "0x006EF800 IMUL row*0x188, 0x006EF80A MOV EAX,[EAX+0xB82234], "
                 "0x006EF810 SHL EAX,0x5, 0x006EF813 MOV AL,[EAX+0xB7EBA5], "
                 "0x006EF819 RET (read-set site S7)"},
)

# The +0x14 operand scales by SHL 0x5 into a 0x20-stride destination. Only the
# destination DWORD is converted (MOVD + CVTDQ2PS at 0x006ED4D0/0x006ED4DD), so
# the destination element is a proven signed i32 while the index's own
# signedness stays UNKNOWN. The captured instruction applies no guard to the
# index, so a value of 0 is a legitimate operand that reads the first window
# at 0x00B7EBA0; no exhaustive control-flow claim is made beyond that site.
TAG9_PARAMETER_WINDOW_BASE_VA = 0x00B7EBA0
TAG9_PARAMETER_WINDOW_STRIDE = 0x20
TAG9_PARAMETER_WINDOW_BYTES = 0x04
TAG9_PARAMETER_INDEX_SHIFT = 0x5
TAG9_ADDRESS_SPACE_LIMIT = 0x100000000

# The wider read side of the same 0x20-scaled index expression. The capture
# analysis/porting_support_tag9_parameter_read_set.json proved, at instruction
# level, that every constant below is read as absolute_constant +
# (payload +0x14 value) * 0x20 (SHL reg,0x5 with no mask/clamp/compare at all
# ten reference sites). The read-set bounding window is the span the captured
# readers cover for one index value, 0x00B7EB8C..0x00B7EBA5 = 0x1A bytes; that
# is a bounding statement about the read set only. 0x14 is not a multiple of
# the 0x20 stride, so the stride-aligned element anchor, element membership,
# physical base, element count and writer stay UNKNOWN and no element record
# is emitted.
TAG9_READ_SET_LOW_VA = 0x00B7EB8C
TAG9_READ_SET_HIGH_VA = 0x00B7EBA5
TAG9_READ_SET_WINDOW_BYTES = (
    TAG9_READ_SET_HIGH_VA - TAG9_READ_SET_LOW_VA + 1)

# Per-constant reads of that expression. width/scale_offset/type follow the
# capture's instruction-level findings exactly:
#   0x8C  S4  FUN_006EEFD0 0x006EF002 MOVSS (4-byte move, no conversion; the
#         function returns a bool, so raw32/f32-candidate, NOT a proven f32)
#   0x90  S6  unfunctioned block 0x006EF5EE MOVSS with single-precision
#         arithmetic (ADDSS 0x006EF611 / FLD 0x006EF620) => f32 supported
#         there; S8 FUN_006EFDC0 0x006EFE5A MOVSS only (f32 candidate)
#   0x94  S2  FUN_006E90B0 0x006E9134 MOVD + 0x006E913E CVTDQ2PS => signed i32
#   0x98  S3a FUN_006EAC70 0x006EADB1 dword load, converted DIRECTLY
#         (MOVD 0x006EADDA + CVTDQ2PS 0x006EADE5 + ADDSS 0x006EADE8) => signed
#         i32 proven independently of 0x9C
#   0x9C  S3a/S3b FUN_006EAC70 0x006EADBE dword load (only the max-min
#         DIFFERENCE is converted) and 0x006EAF3A CMP,0 => signedness UNKNOWN
#   0xA0  S5  FUN_006ED240 0x006ED4D0 MOVD + CVTDQ2PS => signed i32 (the
#         canonical 4-byte window record, unchanged)
#   0xA4  S1  FUN_006E8C10 0x006E8C55 CMP byte ptr,0x0 => 1-byte zero test
#   0xA5  S7  unfunctioned block 0x006EF813 MOV AL,byte ptr => 1-byte load,
#         signedness and meaning UNKNOWN
TAG9_PARAMETER_READ_SET_READS: Tuple[Dict[str, Any], ...] = (
    {"constant_va": 0x00B7EB8C, "scale_offset": -0x14, "width": 4,
     "type": "raw32_4byte_move_f32_candidate",
     "site_id": "S4", "consumer": "FUN_006EEFD0", "read_site": "0x006EF002",
     "instruction": "MOVSS XMM1,dword ptr [EAX + 0x00B7EB8C]",
     "evidence": (
         "0x006EEFE5 IMUL EAX,dword ptr [EAX + 0x108],0x188; 0x006EEFF9 MOV "
         "EAX,[EAX + 0x00B82234]; 0x006EEFFF SHL EAX,0x5; 0x006EF002 MOVSS "
         "XMM1,dword ptr [EAX + 0x00B7EB8C]; 0x006EF00D MOVSS [EAX],XMM1 "
         "copies the 4 bytes verbatim and the function returns a bool "
         "(SETNZ 0x006EF039 / MOV AL 0x006EF2CA), so only 4-byte copy-through "
         "is proven and the numeric type stays raw32/f32-candidate"),
     "convert_site": None},
    {"constant_va": 0x00B7EB90, "scale_offset": -0x10, "width": 4,
     "type": "float32_arithmetic_backed_at_S6_candidate_at_S8",
     "site_id": "S6", "consumer": "(none) unfunctioned block",
     "read_site": "0x006EF5EE",
     "instruction": "MOVSS XMM0,dword ptr [EAX + 0x00B7EB90]",
     "evidence": (
         "0x006EF5D6 IMUL EAX,dword ptr [ESI + 0x100],0x188; 0x006EF5E0 MOV "
         "EAX,[EAX + 0x00B82234]; 0x006EF5E6 SHL EAX,0x5; 0x006EF5EE MOVSS "
         "XMM0,dword ptr [EAX + 0x00B7EB90] with single-precision arithmetic "
         "on the value (ADDSS XMM0,dword ptr [EAX*0x4 + 0x00B6817C] at "
         "0x006EF611 and FLD float ptr [ESP + 0x10] at 0x006EF620), so f32 is "
         "supported at this site; the second reader 0x006EFE5A "
         "(FUN_006EFDC0, S8) only moves the value toward FUN_00504000 with a "
         "float immediate, so f32 stays a candidate there; the enclosing "
         "block has no Function definition"),
     "convert_site": None},
    {"constant_va": 0x00B7EB94, "scale_offset": -0x0C, "width": 4,
     "type": "i32_converted_to_float",
     "site_id": "S2", "consumer": "FUN_006E90B0", "read_site": "0x006E9134",
     "instruction": "MOVD XMM0,dword ptr [EAX + 0x00B7EB94]",
     "evidence": (
         "0x006E912B MOV EAX,dword ptr [EAX + 0x00B82234]; 0x006E9131 SHL "
         "EAX,0x5; 0x006E9134 MOVD XMM0,dword ptr [EAX + 0x00B7EB94]; "
         "0x006E913E CVTDQ2PS XMM0,XMM0 converts the loaded dword as a SIGNED "
         "i32 into float, then 0x006E9144 MULSS XMM0,dword ptr "
         "[0x00BAECC0]"),
     "convert_site": "0x006E913E"},
    {"constant_va": 0x00B7EB98, "scale_offset": -0x08, "width": 4,
     "type": "i32_converted_to_float",
     "site_id": "S3a", "consumer": "FUN_006EAC70", "read_site": "0x006EADB1",
     "instruction": "MOV ECX,dword ptr [EBX + 0x00B7EB98]",
     "evidence": (
         "0x006EADA4 MOV EBX,dword ptr [EAX + 0x00B82234]; 0x006EADAA SHL "
         "EBX,0x5; 0x006EADB1 MOV ECX,dword ptr [EBX + 0x00B7EB98]; the "
         "loaded dword itself is converted DIRECTLY (MOVD XMM0,ECX at "
         "0x006EADDA, CVTDQ2PS XMM0,XMM0 at 0x006EADE5, ADDSS XMM1,XMM0 at "
         "0x006EADE8), so its signed i32 interpretation is proven "
         "independently of 0x00B7EB9C"),
     "convert_site": "0x006EADE5"},
    {"constant_va": 0x00B7EB9C, "scale_offset": -0x04, "width": 4,
     "type": "raw32_signedness_unknown",
     "site_id": "S3a", "consumer": "FUN_006EAC70", "read_site": "0x006EADBE",
     "instruction": "MOV EAX,dword ptr [EBX + 0x00B7EB9C]",
     "evidence": (
         "0x006EADBE MOV EAX,dword ptr [EBX + 0x00B7EB9C]; only the max-min "
         "DIFFERENCE (SUB EAX,ECX at 0x006EADC4) is converted "
         "(MOVD + CVTDQ2PD at 0x006EADCA), and the second read inside the "
         "same function is CMP dword ptr [EBX + 0x00B7EB9C],EAX at "
         "0x006EAF3A against XOR EAX,EAX; the dword is never converted "
         "directly, so its own signedness is UNKNOWN"),
     "convert_site": None},
    {"constant_va": 0x00B7EBA0, "scale_offset": 0x00, "width": 4,
     "type": "i32_converted_to_float",
     "site_id": "S5", "consumer": "FUN_006ED240", "read_site": "0x006ED4D0",
     "instruction": "MOVD XMM0,dword ptr [EAX + 0x00B7EBA0]",
     "evidence": (
         "0x006ED4CA MOV EAX,dword ptr [EAX + 0x14]; 0x006ED4CD SHL EAX,0x5; "
         "0x006ED4D0 MOVD XMM0,dword ptr [EAX + 0x00B7EBA0]; 0x006ED4DD "
         "CVTDQ2PS XMM0,XMM0 (signed i32 -> float). This is the canonical "
         "4-byte window record; it keeps that role unchanged"),
     "convert_site": "0x006ED4DD"},
    {"constant_va": 0x00B7EBA4, "scale_offset": 0x04, "width": 1,
     "type": "byte_zero_test",
     "site_id": "S1", "consumer": "FUN_006E8C10", "read_site": "0x006E8C55",
     "instruction": "CMP byte ptr [EAX + 0x00B7EBA4],0x0",
     "evidence": (
         "0x006E8C4C MOV EAX,dword ptr [EAX + 0x00B82234]; 0x006E8C52 SHL "
         "EAX,0x5; 0x006E8C55 CMP byte ptr [EAX + 0x00B7EBA4],0x0 (bytes "
         "80b8a4ebb70000). Nothing is loaded; the byte acts as a veto flag "
         "(index != 0 && byte == 0 -> return false at 0x006E8C71)"),
     "convert_site": None},
    {"constant_va": 0x00B7EBA5, "scale_offset": 0x05, "width": 1,
     "type": "byte_raw_unsignedness_unknown",
     "site_id": "S7", "consumer": "(none) unfunctioned block",
     "read_site": "0x006EF813",
     "instruction": "MOV AL,byte ptr [EAX + 0x00B7EBA5]",
     "evidence": (
         "0x006EF800 IMUL EAX,dword ptr [ECX + 0x100],0x188; 0x006EF80A MOV "
         "EAX,[EAX + 0x00B82234]; 0x006EF810 SHL EAX,0x5; 0x006EF813 MOV "
         "AL,byte ptr [EAX + 0x00B7EBA5]; 0x006EF819 RET with no conversion; "
         "the block has no Function definition (0x00BABAB0 references it as "
         "the first entry of a code-pointer table whose owner is UNKNOWN)"),
     "convert_site": None},
)

# FUN_005148C0 is the accumulator the pair loop calls (__thiscall, RET 0x8):
#   CMP dword ptr [EBP + 0xc],0x0 / JLE       (0x005148EA/0x005148EE) count > 0
#   LEA EAX,[EDI + -0x1] / CMP EAX,0x238 / JA (0x005148F7/0x005148FA/0x005148FF)
#   ADD dword ptr [EAX + 0x14],ECX            (0x00514929) accumulate a key
#   MOV dword ptr [EAX + 0x10],EDI            (0x005149A1) new node key
#   MOV dword ptr [EAX + 0x14],ECX            (0x00514998) new node value
# Its first stack argument is the key of a std::map<int,int> whose domain is the
# CMBS Ammo row index, and not merely a number that happens to fall inside the
# same numeric range:
#   FUN_005150C0 0x005150E0 IMUL ECX,dword ptr [EAX + 0x10],0x6c
#                0x005150E7 MOV ECX,dword ptr [ECX + 0x00C04848]  (Ammo +0x58)
#   FUN_00514D20 0x00514D81 IMUL EAX,EDI,0x6c
#                0x00514D84 MOV EAX,dword ptr [EAX + 0x00C04828]  (Ammo +0x38)
#   FUN_00514C30 0x00514C50..0x00514C58 pushes node +0x14 and node +0x10 back
#                into FUN_005148C0, pinning the node key/value fields to the
#                helper's (id, count) arguments.
# The Ammo row getter FUN_005BB1E0 returns &DAT_00C047F0 + id*0x6C, and its
# remap branch applies the same 1..0x239 domain test (0x005BB1EC..0x005BB1FB).
AMMO_ENTITY_TYPE = "ammo"
AMMO_IDENTITY_DOMAIN = "CMBS.Ammo"
AMMO_TABLE_VA = 0x00C047F0
AMMO_ROW_STRIDE = 0x6C
AMMO_ROW_COUNTER_INDEX_OFFSET = 0x58
AMMO_ROW_CLASS38_INDEX_OFFSET = 0x38
AMMO_ROW_GETTER = "FUN_005BB1E0"

TAG9_PAIR_HELPER_ACCEPTED_ID_MIN = 1
TAG9_PAIR_HELPER_ACCEPTED_ID_MAX = 0x239
TAG9_PAIR_REJECTED_DOMAIN = "no_target_ammo_helper_id_guard_rejected"
TAG9_PAIR_MAP_NODE_BYTES = 0x18
TAG9_PAIR_MAP_KEY_OFFSET = 0x10
TAG9_PAIR_MAP_VALUE_OFFSET = 0x14
TAG9_PAIR_AMMO_CONSUMER = "FUN_005150C0"
TAG9_PAIR_CLASS38_CONSUMER = "FUN_00514D20"
TAG9_PAIR_MAP_MERGE = "FUN_00514C30"

TAG10_BASE_VA = 0x00B7F3D8
TAG10_ROW_STRIDE = 0x158
# 0x08 + 5 * 0x0C == 0x44: the consumer window is the row header plus the five
# 12-byte runtime-weapon entries the captured loop can visit.
TAG10_CONSUMER_WINDOW_BYTES = 0x44
TAG10_ENTRY_OFFSET = 0x08
TAG10_ENTRY_STRIDE = 0x0C
TAG10_ENTRY_COUNT = 5
TAG10_ENTRY_WEAPON_ID_OFFSET = 0x00
TAG10_ENTRY_COUNT_OFFSET = 0x04
TAG10_ENTRY_END = (
    TAG10_ENTRY_OFFSET + TAG10_ENTRY_COUNT * TAG10_ENTRY_STRIDE)

# FUN_006F70F0 reads row+0x00 at 0x006F7486 (MOV EAX,dword ptr [EAX + 0xB7F3D8])
# and scales it with MOV ESI,EAX / SHL ESI,0x4 / SUB ESI,EAX / SHL ESI,0x2 at
# 0x006F748C..0x006F7493, i.e. index*0x3C, not index*0x50. The consumer then
# reads three DWORDs of that stride:
#   CMP dword ptr [ESI + 0xB7ED24],0x3     (0x006F7771)  => +0x00 discriminator
#   MOVD XMM2,[ESI + 0xB7ED28] / CVTDQ2PS (0x006F754F/0x006F755A)  => +0x04
#   MOVD XMM1,[ESI + 0xB7ED2C] / CVTDQ2PS (0x006F775E/0x006F7769)  => +0x08
# so the canonical window base is 0x00B7ED24 with a 0x0C-byte window inside a
# proven 0x3C stride. Neither the physical table origin nor a capacity is
# established, and the consumer performs no bound check on the index (only the
# 0x006F746A five-entry loop bound), so an index is read only when the exact
# computed VA is file-backed.
TAG10_INDEX_WINDOW_BASE_VA = 0x00B7ED24
TAG10_INDEX_WINDOW_STRIDE = 0x3C
TAG10_INDEX_WINDOW_BYTES = 0x0C
TAG10_INDEX_DISCRIMINATOR_OFFSET = 0x00
TAG10_INDEX_VALUE_A_OFFSET = 0x04
TAG10_INDEX_VALUE_B_OFFSET = 0x08

# Type_tag 11 fortification rows.  The PHYSICAL record is 0x30 bytes.  The
# captured consumers index a FIELD view because the compiler folds the +0x04
# Name field into the base constant:
#   FUN_00685b70 0x00685B8F: MOV EBX,dword ptr [EAX + 0xb60094], EAX = id*0x30
#     -> physical +0x04, the title-local Name ordinal
#   FUN_0072efb0 case 11 0x0072F9E8 and FUN_0058cae0 0x0058D0B4:
#     byte ptr [EAX + 0xb600a4], EAX = id*0x30
#     -> physical +0x14, the spawn/setup branch flag byte
#   FUN_0072d260 case 0xb 0x0072D95C: MOVD XMM0,dword ptr [EAX + 0xb600bc],
#     EAX = (id + id*2) << 4 = id*0x30
#     -> physical +0x2C, the purchase value
# The table is eight 0x30-byte records at 0x00B60090: physical +0x00 is the row
# ordinal 0..7 in both analysed images, and the block ends at 0x00B60210.  The
# 0x00B60094 view is NOT the record base: a 0x30-byte window from it would end
# one dword inside the following record (its trailing dword is the next row's
# +0x00 ordinal), which is what the earlier capture reported as an unexplained
# +0x2C field.
TAG11_BASE_VA = 0x00B60090
TAG11_ROW_STRIDE = 0x30
TAG11_CONSUMER_WINDOW_BYTES = 0x30
TAG11_READ_OFFSETS: Tuple[int, ...] = (0x04, 0x14, 0x2C)
TAG11_NAME_ORDINAL_OFFSET = 0x04
TAG11_SPAWN_FLAG_OFFSET = 0x14
TAG11_PURCHASE_VALUE_OFFSET = 0x2C
TAG11_NAME_FIELD_BASE_VA = 0x00B60094
TAG11_NAME_CONSUMER = "FUN_00685b70"
TAG11_SPAWN_CONSUMER = "FUN_0072efb0"
TAG11_SETUP_FLAG_CONSUMER = "FUN_0058cae0"
# Eight 0x30-stride records (0..7) start at 0x00B60090 and end at 0x00B60210,
# where the following static block begins.
TAG11_TABLE_SLOTS = 8
TAG11_TABLE_END_VA = 0x00B60210

# Source-image weapon domain reached from the tag-10 entry weapon id:
#   MOV EAX,[EDI + -0x4]        (entry+0x00, 0x006F716D)
#   LEA EDI,[EAX + EAX*0x4]     (0x006F7175)
#   SHL EDI,0x4                 (0x006F7178)          => weapon_id * 0x50
#   MOV EAX,[EDI + 0x00D617B4]  (0x006F717B)          => +0x00 discriminator
#   MOV EAX,[EDI + 0x00D617B8]  (0x006F71B8)          => +0x04 flag
#   IMUL ESI,[EDI + 0x00D617CC],0x6C (0x006F728F)     => +0x18 Ammo row index
#   MOVSS XMM1,[EDI + 0x00D617D8]    (0x006F739F)     => +0x24 f32 factor
# The .data section is file-backed at these VAs, so the static source image can be
# read as a bounded 0x28-byte consumer window. That image is pre-runtime content:
# the writer that produces the runtime values is UNKNOWN, and a nonzero static
# dword never proves that no writer exists or that the runtime state is ready.
# FUN_006F6EC0 is an instruction-proven READER of this domain on the same
# id*0x50 grid (MOVSS XMM0,[ECX + 0x00D617D8] at 0x006F6F19, DIVSS DAT_00BF615C
# at 0x006F6F21, IMUL EAX,[ECX + 0x00D617CC],0x6C at 0x006F6F29): it performs no
# source write. Its stores target a freshly allocated object (CALL 0x0095A8D4 at
# 0x006F700B, MOV EDI,EAX at 0x006F7010) and the object pointer into the CURRENT
# element's +0x48 pointer slot (0x00D617FC = 0x00D617B4 + 0x48, MOV dword ptr
# [EAX + 0x00D617FC],EDI at 0x006F70BB with EAX = the element offset product
# restored from [EBP + -0x20] at 0x006F70B8), which lies outside the 0x28
# consumer window. The +0x48 pointers are runtime cache state, not source bytes.
TAG10_WEAPON_IMAGE_BASE_VA = 0x00D617B4
TAG10_WEAPON_IMAGE_STRIDE = 0x50
TAG10_WEAPON_IMAGE_WINDOW_BYTES = 0x28
TAG10_WEAPON_IMAGE_DISCRIMINATOR_OFFSET = 0x00
TAG10_WEAPON_IMAGE_FLAG_OFFSET = 0x04
TAG10_WEAPON_IMAGE_AMMO_INDEX_OFFSET = 0x18
TAG10_WEAPON_IMAGE_FLOAT_OFFSET = 0x24
# The +0x18 index has no observed bound check before IMUL 0x6C at 0x006F728F, so
# the source-image Ammo identity is only claimed inside the emitted Ammo row
# domain 0..0x239; other values are reported as outside that source-image domain.
TAG10_WEAPON_IMAGE_AMMO_INDEX_MIN = 0
TAG10_WEAPON_IMAGE_AMMO_INDEX_MAX = 0x239

# ---------------------------------------------------------------------------
# type_tag 10 full-row geometry (the aircraft / air-support family)
#
# The type_tag 10 consumer captures above address a 0x44-byte window whose
# coordinates are relative to 0xB7F3D8 row+0x00 (window index) and to the
# 0xB7ED24 consumer base (= the window FIELD base 0xB7ED14 + 0x10; the
# physical record base is 0xB7ED10).  The *table rows* are wider than both
# consumer windows, and the host family is a
# field-shifted sibling of them.  The host aircraft physical row starts at
# 0x00B74A70 with a leading ordinal column (0..101 in every native row); the
# captured row-base consumer 0x006EB15D computes `row*0x80 + 0x00B74A70` and
# then `+0x10` for entry[0].weapon_id, which fixes that base.  The identity
# scans instead start at the id column 0x00B74A74 (= base+0x04):
#
#   source tag-10 row 0x158 stride       host physical aircraft row 0x80 stride
#   (no leading columns)                 +0x00 row ordinal (0..101 native)
#                                        +0x04 aircraft id (16-bit stream id)
#   +0x00 window index         --/-->    +0x08 window index
#   +0x04 purpose              --/-->    +0x0C purpose
#   +0x08 entry[0].weapon_id   --/-->    +0x10 entry[0].weapon_id
#   ... 5 x 0x0C entries ...             ... 5 x 0x0C entries ...
#   +0x44 0x20-byte purpose structure    +0x4C 0x20-byte purpose structure
#
# The shift is 8 bytes (two leading host dwords), not 4: measured rows show
# +0x08=window index, +0x0C=purpose and +0x10=entry[0].weapon_id on the host,
# and host FUN_006E8AC0 reads row+0x0C for the purpose that the source reads
# at row+0x04.
#
# The source aircraft FIELD row is at 0xB7F3D8, but the physical record has a
# 4-byte prefix at field-base -4 (0xB7F3D4 + i*0x158).  That prefix column is
# the source aircraft ID (measured 0, 0xB2, 0xB3, 0xB4, 8, 0xB5, ...), not the
# row ordinal: FUN_006F05C0 serializes the 16-bit value at
# `&DAT_00B7F3D4 + row_index*0x158` (0x56 dwords = 0x158 bytes).  The row
# ordinal used by the formation leaf is the source row index itself, proven by
# FUN_0072D260 case 10 calling FUN_006F70F0 with the child id and FUN_006F70F0
# doing IMUL id,0x158.  The 0x158 field row's +0x150 dword is the next-row index
# chain ([1..31, 0]) and +0x154 is the next record's prefix ID, i.e. the same
# field-view-tail alias pattern, not a current-row field.
#
# The id-column view (base 0x00B74A74) sees a dword at +0x7C that equals the
# row index +1 only because it is the NEXT physical row's +0x00 ordinal; it is
# not a field of the current row (all 102 rows carry zero in physical
# +0x6C..+0x7F).
#
# Evidence for the extra source coordinates:
#   * 0x006F09F0 reads `&DAT_00B7ED14 + index*0x3C` (window row name index),
#     proving the window FIELD base is 0xB7ED14 (record base 0xB7ED10), not
#     the 0xB7ED24 consumer coordinate.  0x006F1450 reads window +0x20
#     (0x00B7ED34).
#   * 0x006F100A reads row +0x04 (0x00B7F3DC) as a dword; the host sibling
#     FUN_006E8AC0 reads row +0x0C (0x00B74A7C) with the same role.
#   * 0x0072EFB0 reads the five entry counts at row +0x0C/+0x18/+0x24/+0x30/
#     +0x3C (MOVSX word), matching the 0x0C entry stride.
#   * 0x005D082F adds 0x44 to the row pointer (0x00B7F41C) before a call, the
#     source sibling of host 0x005CA439 adding 0x4C to the physical row base
#     (0x00B74ABC).
#   * the 32 * 0x158 table ends exactly at 0xB81ED8, the type_tag 9 selector
#     base, so source rows 0..31 are the file-backed table; only ids 1..31 are
#     formation-reachable.
#   * the source case-10 dispatcher FUN_0072D260 case 10 calls FUN_006F70F0
#     with ECX = the formation child id, and FUN_006F70F0 does
#     `IMUL EAX,ECX,0x158` + `LEA EDI,[EAX+0xB7F3E4]`: the source leaf value is
#     the source row index directly, not a stream key requiring a scan.

TAG10_ROW_BASE_VA = 0x00B7F3D8
TAG10_ROW_STRIDE = 0x158
TAG10_ROW_COUNT = 32
TAG10_ROW_END_VA = TAG10_ROW_BASE_VA + TAG10_ROW_COUNT * TAG10_ROW_STRIDE
TAG10_PURPOSE_OFFSET = 0x04
TAG10_PURPOSE_STRUCTURE_OFFSET = 0x44
TAG10_PURPOSE_STRUCTURE_BYTES = 0x20

# The source parameter-window table is 23 PHYSICAL records of 0x3C bytes at
# 0x00B7ED10.  A record is: +0x00 row ordinal (0..22), +0x04..+0x3B window
# fields.  Every captured consumer uses the FIELD base 0x00B7ED14 (= record
# +0x04); therefore the dword a field-base row sees at +0x38 is the NEXT
# physical record's +0x00 ordinal, not a field of the current row.  For row 22
# that read lands on the following table's ordinal at 0xB7F274.  The host
# sibling has the same layout at 0x00B74350 (24 records, field base
# 0x00B74354), which is why the field bytes can be carried at field-relative
# offsets.  This is the same "field view tail = next row prefix" alias already
# proven for the host aircraft id column (+0x7C -> next row +0x00).
TAG10_WINDOW_RECORD_BASE_VA = 0x00B7ED10
TAG10_WINDOW_FIELD_BASE_VA = 0x00B7ED14
TAG10_WINDOW_ROW_STRIDE = 0x3C
TAG10_WINDOW_ROW_COUNT = 23
TAG10_WINDOW_ROW_END_VA = (
    TAG10_WINDOW_RECORD_BASE_VA
    + TAG10_WINDOW_ROW_COUNT * TAG10_WINDOW_ROW_STRIDE)
TAG10_WINDOW_RECORD_ORDINAL_OFFSET = 0x00
TAG10_WINDOW_FIELD_OFFSET = 0x04
TAG10_WINDOW_FIELD_BYTES = 0x38
TAG10_WINDOW_NAME_OFFSETS: Tuple[int, ...] = (0x00, 0x04, 0x08)
TAG10_WINDOW_PURPOSE_OFFSET = 0x0C
TAG10_WINDOW_DISCRIMINATOR_OFFSET = 0x10
TAG10_WINDOW_VALUE_A_OFFSET = 0x14
TAG10_WINDOW_VALUE_B_OFFSET = 0x18
TAG10_WINDOW_FLOAT_OFFSET = 0x1C
TAG10_WINDOW_INT_OFFSET = 0x20
TAG10_WINDOW_GATE_OFFSET = 0x24
TAG10_WINDOW_TOKEN_OFFSET = 0x25
TAG10_WINDOW_ROW_BYTES = 0x3C

TAG10_WEAPON_ROW_BASE_VA = 0x00D617B0
TAG10_WEAPON_ROW_STRIDE = 0x50
TAG10_WEAPON_ROW_BYTES = 0x50
TAG10_WEAPON_DISCRIMINATOR_OFFSET = 0x04
TAG10_WEAPON_FLAG_OFFSET = 0x08
TAG10_WEAPON_AMMO_INDEX_OFFSET = 0x1C
TAG10_WEAPON_FLOAT_OFFSET = 0x28

DISPATCH_FUNCTION = "FUN_0072D260"
TAG7_CONSUMER = "FUN_00631980"
TAG9_PAYLOAD_CONSUMER = "FUN_006ED240"
TAG9_PAYLOAD_READER = "FUN_007B74E0"
TAG9_STREAM_CONSTRUCTOR = "FUN_006ED5A0"
TAG9_STRING_FORMATTER = "FUN_006EFA30"
TAG9_PAIR_CONSUMER = "FUN_005148C0"
TAG10_CONSUMER = "FUN_006F70F0"

_TAG7_SCALED_SEMANTICS = (
    "DWORD loaded with MOVD XMM0,dword ptr [EDI*0x8 + {address:08X}] where EDI is "
    "the type_tag 7 id tripled at 0x00631B05, converted as a signed 32-bit integer "
    "to double (CVTDQ2PD at {convert:08X}), multiplied by a randomised caller scale "
    "and truncated with CVTTSD2SI into consumer object +{store:03X}. The read, "
    "width and integer encoding are exact; the meaning of the stored consumer field "
    "is not established, so this is a decoded value with UNKNOWN semantics and not a "
    "named support attribute")

_TAG10_ENTRY_TAIL_NOTE = (
    "bytes +0x06..+0x0B of this 0x0C-byte runtime-weapon entry have no captured "
    "read; FUN_006F70F0 addresses only entry+0x00 (weapon id) and entry+0x04 "
    "(count WORD), so the entry tail stays UNKNOWN")


class SourceRangeNotFileBacked(ValueError):
    """Raised only when a required VA range is not file-backed in this PE.

    Kept as its own type so a caller never confuses "the image does not map
    these bytes" with a layout error inside this module: layout errors are
    programming errors and propagate unchanged.
    """


def _u32(raw: bytes, offset: int) -> int:
    return int.from_bytes(raw[offset:offset + 4], "little")


def _i32(raw: bytes, offset: int) -> int:
    return int.from_bytes(raw[offset:offset + 4], "little", signed=True)


def _i16(raw: bytes, offset: int) -> int:
    return int.from_bytes(raw[offset:offset + 2], "little", signed=True)


def _f32(raw: bytes, offset: int) -> float:
    return struct.unpack_from("<f", raw, offset)[0]


def _tag9_payload_string_token(raw: bytes, start: int,
                               limit: int) -> Dict[str, Any]:
    """Reads the +0x5C NUL-scanned token inside the record only.

    The native consumer scans until NUL with no row bound. This helper never
    reads outside ``raw``: a missing NUL leaves the region unresolved instead
    of inventing a width, and non-ASCII bytes keep the field without a text
    value instead of guessing an encoding.
    """
    nul = raw.find(b"\x00", start, limit)
    if nul < 0:
        return {"state": "unresolved_no_nul", "nul_offset": None,
                "width": None, "text": None}
    payload = raw[start:nul]
    width = nul - start + 1
    try:
        text: Optional[str] = payload.decode("ascii")
    except UnicodeDecodeError:
        return {"state": "non_ascii", "nul_offset": nul, "width": width,
                "text": None}
    return {"state": "empty" if not payload else "ok", "nul_offset": nul,
            "width": width, "text": text}


def _normalise_references(references_by_tag: Any
                          ) -> Tuple[Dict[int, List[int]], List[Dict[str, Any]]]:
    """Validates the caller's reachable reference set for type tags 7..11.

    The input is the caller-verified set of reachable source ids per type tag
    (formation direct slots plus recursive type_tag_3 pool candidates). Values
    are de-duplicated but never widened: an absent or empty set is reported as
    ``not_referenced``, which says nothing about the table's capacity.
    """
    if not isinstance(references_by_tag, dict):
        raise ValueError(
            "references_by_tag must be a mapping of type tag -> source id set")
    unsupported = [key for key in references_by_tag
                   if type(key) is not int or key not in SUPPORT_TYPE_TAGS]
    if unsupported:
        raise ValueError(
            "references_by_tag has unsupported type tag keys "
            f"{sorted(map(repr, unsupported))}; this extractor covers exactly "
            f"{list(SUPPORT_TYPE_TAGS)}")

    normalised: Dict[int, List[int]] = {}
    summary: List[Dict[str, Any]] = []
    for tag in SUPPORT_TYPE_TAGS:
        present = tag in references_by_tag
        values = references_by_tag[tag] if present else ()
        if isinstance(values, (str, bytes, dict)) or not isinstance(
                values, (set, frozenset, list, tuple)):
            raise ValueError(
                f"references_by_tag[{tag}] must be a set of integer source ids")
        ids: List[int] = []
        for value in values:
            if type(value) is not int:
                raise ValueError(
                    f"type_tag {tag} reference {value!r} is not an explicit integer")
            if not 0 <= value <= MAX_SOURCE_ID:
                raise ValueError(
                    f"type_tag {tag} reference {value!r} is not an unsigned "
                    "32-bit source id")
            ids.append(value)
        normalised[tag] = sorted(set(ids))
        summary.append({
            "type_tag": tag,
            "input_key_present": present,
            "requested_ids": normalised[tag],
            "status": "referenced" if normalised[tag] else "not_referenced",
            "status_reason": (
                "the caller's verified closure produced at least one reachable "
                "source id for this type tag"
                if normalised[tag] else
                "no reachable formation direct slot or recursive type_tag_3 pool "
                "candidate in the caller's verified closure carried this type tag; "
                "this is a reference-set observation, not a table capacity of zero"),
            "parsed_ids": [],
            "not_parsed_ids": [],
        })
    return normalised, summary


def _read_va_range(pe: MiniPE, va: int, size: int) -> Tuple[int, bytes]:
    """Reads a file-backed VA range; only file-backing failures are converted."""
    file_offset = pe.va_to_file_offset(va)
    if file_offset is None:
        raise SourceRangeNotFileBacked(
            f"VA 0x{va:08X} is not file-backed in this PE image")
    try:
        raw = pe.read_bytes_at_va(va, size)
    except ValueError as exc:
        raise SourceRangeNotFileBacked(
            f"VA 0x{va:08X}+0x{size:X} is not fully file-backed: {exc}") from exc
    if len(raw) != size:
        raise ValueError(
            f"read at VA 0x{va:08X} returned {len(raw)} bytes, expected {size}")
    return file_offset, raw


def _field_by_name(record: Dict[str, Any], name: str) -> Dict[str, Any]:
    for field in record["decoded_fields"]:
        if field["name"] == name:
            return field
    raise KeyError(f"{record['entity_type']}[{record['source_index']}] has no "
                   f"decoded field {name!r}")


def _support_reference(record: Dict[str, Any], field_name: str,
                       target_domain: str, target_index: int,
                       target_resolution: str,
                       target_record: Optional[str], target_va: Optional[int],
                       reason: str, evidence: List[str]) -> Dict[str, Any]:
    """Builds one index edge with exact owner and target source coordinates."""
    field = _field_by_name(record, field_name)
    return {
        "reference_id": (
            f"{record['entity_type']}[{record['source_index']}]"
            f"+0x{field['offset']:03X}->{target_domain}[{target_index}]"),
        "owner": {
            "entity_type": record["entity_type"],
            "source_index": record["source_index"],
            "raw_va": record["raw_va"],
            "raw_offset": record["raw_offset"],
            "field_name": field["name"],
            "offset": field["offset"],
            "offset_hex": f"0x{field['offset']:03X}",
            "width": field["width"],
            "raw_hex": field["raw_hex"],
            "field_value": field["value"],
        },
        "target_domain": target_domain,
        "target_index": target_index,
        "target_resolution": target_resolution,
        "target_read": target_resolution == "emitted_source_record",
        "target_record": target_record,
        "target_va": f"0x{target_va:08X}" if target_va is not None else None,
        "reason": reason,
        "evidence": list(evidence),
    }


def _row_geometry(identity_domain: str, row_base: int, row_stride: int,
                  row_offset: int, window_bytes: int,
                  read_offsets: List[int], consumers: List[str],
                  extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Describes one captured consumer window inside its native row stride."""
    window_end = row_offset + window_bytes
    unread_ranges = [[window_end, row_stride]] if window_end < row_stride else []
    geometry: Dict[str, Any] = {
        "identity_domain": identity_domain,
        "row_base_va": f"0x{row_base:08X}",
        "row_stride_bytes": row_stride,
        "row_va_expression": f"0x{row_base:08X} + index * 0x{row_stride:X}",
        "window_offset_in_row": row_offset,
        "window_bytes": window_bytes,
        "window_kind": (
            "full_row" if window_bytes == row_stride else "consumer_window"),
        "read_offsets": read_offsets,
        "unread_ranges_in_row": unread_ranges,
        # The portion of the stride beyond the canonical raw window is never
        # read: it is absent from raw_bytes and therefore absent from the
        # record's unknown_spans too. A domain whose unread gaps lie INSIDE the
        # canonical window (tag 9 payload) keeps them in unread_ranges_in_row
        # and leaves this key empty, because those bytes are accounted as
        # unknown_spans of the record.
        "unread_ranges_outside_canonical_raw": list(unread_ranges),
        "count_scope": "referenced_indices_from_caller_closure",
        "native_capacity_status": "UNKNOWN",
        "consumers": consumers,
    }
    if extra:
        geometry.update(extra)
    return geometry


# ---------------------------------------------------------------------------
# Citation helper
# ---------------------------------------------------------------------------

# Section names of the tag-9 payload-reader capture this module cites. The
# wave27 listing covers 0x0072D260..0x0072DABE only, so no 0x006EDxxx address is
# ever attributed to it.
_TAG9_CONSTRUCTOR_LISTING = "disassemble_FUN_006ed240"
_TAG9_STREAM_LISTING = "disassemble_FUN_006ed5a0_window"
_TAG9_FORMATTER_LISTING = "disassemble_FUN_006efa30_windows"


def _tag9_listing(section: str, address: str) -> str:
    """Cites one instruction of the tag-9 payload-reader capture's listing."""
    return (f"{EVIDENCE_TAG9_PAYLOAD_READER}"
            f"#instruction_listings.{section}@{address}")


def _tag9_raw_site(address: str) -> str:
    """Cites one authority-listing context of the raw function-body capture."""
    return (f"{EVIDENCE_TAG9_RAW_FUNCTION_BODIES}"
            f"#unattributed_site_contexts.batch.sites@{address}")


def _tag9_raw_function(address: str) -> str:
    """Cites one full decompiled function of the raw function-body capture."""
    return f"{EVIDENCE_TAG9_RAW_FUNCTION_BODIES}#functions@{address}"


def _tag9_absolute_site(n: int) -> str:
    """Cites one dispositioned site of the absolute read set.

    ``n`` is the one-based ``n`` member of the cited ``site_dispositions``
    element, while the emitted fragment is a real JSON Pointer whose array
    index is zero-based, so the pointer is ``site_dispositions/{n - 1}``.
    """
    return (f"{EVIDENCE_TAG9_ABSOLUTE_READ_SET}"
            f"#/site_dispositions/{n - 1}")


def _tag9_absolute_listing(name: str) -> str:
    """Cites one saved instruction window of the absolute read set."""
    return (f"{EVIDENCE_TAG9_ABSOLUTE_READ_SET}"
            f"#raw_native_responses.listing_windows.{name}")


# ---------------------------------------------------------------------------
# type_tag 7
# ---------------------------------------------------------------------------

def _build_tag7_record(pe: MiniPE, index: int) -> Dict[str, Any]:
    """Builds one type_tag 7 consumer-window record (0x10 of a 0x18-stride row)."""
    va = TAG7_BASE_VA + index * TAG7_ROW_STRIDE
    file_offset, raw = _read_va_range(pe, va, TAG7_CONSUMER_WINDOW_BYTES)

    fields = [
        _field_entry(
            raw, 0x00, 4, "i32", "fun_00631980_scaled_value_a",
            _i32(raw, 0x00), "VERIFIED",
            _TAG7_SCALED_SEMANTICS.format(
                address=TAG7_BASE_VA, convert=0x00631B5C, store=0xC0)),
        _field_entry(
            raw, 0x04, 4, "i32", "fun_00631980_scaled_value_b",
            _i32(raw, 0x04), "VERIFIED",
            _TAG7_SCALED_SEMANTICS.format(
                address=TAG7_BASE_VA + 0x04, convert=0x00631BC0, store=0xC4)),
        _field_entry(
            raw, 0x08, 4, "u32", "fun_00631980_copied_value",
            _u32(raw, 0x08), "VERIFIED",
            "DWORD loaded at 0x00631BD2 with MOV EAX,dword ptr "
            f"[EDI*0x8 + 0x{TAG7_BASE_VA + 0x08:08X}] and stored unchanged into "
            "consumer object +0xC8 (MOV dword ptr [EDI + 0xC8],EAX at 0x00631BDB). "
            "No arithmetic or index use is applied before the store, and the meaning "
            "of the stored consumer field is not established"),
        _field_entry(
            raw, 0x0C, 4, "i32", "dispatcher_value_case_7",
            _i32(raw, 0x0C), "VERIFIED",
            "DWORD assigned as the case value at 0x0072D93B (MOV EAX,dword ptr "
            f"[EAX*0x8 + 0x{TAG7_BASE_VA + 0x0C:08X}] with EAX = id*3). "
            "LAB_0072DA35 multiplies it by a per-unit price table entry "
            "(0x00B9AEA8) as an integer product; it is consumed as a value and no "
            "consumer uses it as a table index, so no reference edge is claimed"),
    ]
    accounting = _build_field_accounting(raw, fields, [])
    note = (
        f"CMBS type_tag 7 source {index} at 0x{va:08X}: the canonical raw range is "
        f"the 0x10-byte consumer window of the 0x{TAG7_ROW_STRIDE:X}-stride row. "
        f"FUN_00631980 reads +0x00/+0x04/+0x08 and FUN_0072D260 case 7 reads +0x0C; "
        f"row bytes +0x10..+0x{TAG7_ROW_STRIDE - 1:02X} have no captured consumer, "
        "were never read, and are therefore not covered by raw_bytes or "
        "unknown_spans")
    record = _source_field_record(
        TAG7_ENTITY_TYPE, index, va, file_offset, raw, accounting, note)
    record["identity_domain"] = TAG7_IDENTITY_DOMAIN
    record["row_geometry"] = _row_geometry(
        TAG7_IDENTITY_DOMAIN, TAG7_BASE_VA, TAG7_ROW_STRIDE, 0x00,
        TAG7_CONSUMER_WINDOW_BYTES, list(TAG7_READ_OFFSETS),
        [f"{TAG7_CONSUMER} reads +0x00/+0x04/+0x08",
         f"{DISPATCH_FUNCTION} case 7 reads +0x0C"],
        {"table_extent": {
            "slots": TAG7_TABLE_SLOTS,
            "slot_indices": "0..4",
            "next_table_va": f"0x{TAG7_NEXT_TABLE_VA:08X}",
            "next_table": "type_tag 8 (0x14 stride)",
            "evidence": (
                f"{DISPATCH_FUNCTION} case 8 uses 0x00B5E1C0 as its operand base "
                f"(0x0072D94A), so the 0x18-stride type_tag 7 rows end at "
                f"0x00B5E1B8; the five slots are 0..4"),
            "out_of_table_policy": (
                "a caller-supplied index >= 5 is reported as outside the table "
                "and never read or clamped"),
        }})
    record["constructs"] = {
        "consumer_object_fields": ["+0xC0", "+0xC4", "+0xC8"],
        "role_status": (
            "FUN_00631980 stores the scaled +0x00/+0x04 values into +0xC0/+0xC4 "
            "and copies +0x08 into +0xC8; no captured code names those object "
            "fields, so no unit-level role (extent, density, count, ...) is "
            "asserted for the row"),
    }
    record["consumer_evidence"] = {
        TAG7_CONSUMER: [f"{EVIDENCE_LISTING}#0x00631B4B",
                        f"{EVIDENCE_LISTING}#0x00631BAF",
                        f"{EVIDENCE_LISTING}#0x00631BD2"],
        DISPATCH_FUNCTION: [f"{EVIDENCE_LISTING}#0x0072D938",
                            f"{EVIDENCE_LISTING}#0x0072D93B"],
    }
    return record


# ---------------------------------------------------------------------------
# type_tag 8 / type_tag 11
# ---------------------------------------------------------------------------

def _build_purchase_value_record(pe: MiniPE, index: int, *, entity_type: str,
                                 identity_domain: str, base_va: int, stride: int,
                                 field_name: str, case_label: str,
                                 read_site: str, consume_note: str,
                                 row_note: str) -> Dict[str, Any]:
    """Builds the single evidenced purchase-value DWORD of a tag 8/11 row."""
    va = base_va + index * stride
    file_offset, raw = _read_va_range(pe, va, 4)
    fields = [_field_entry(
        raw, 0x00, 4, "i32", field_name, _i32(raw, 0x00), "VERIFIED",
        f"DWORD load at {read_site} inside {DISPATCH_FUNCTION} {case_label}; "
        f"{consume_note}. LAB_0072DA35 multiplies the resulting value by a per-unit "
        "price table entry (0x00B9AEA8). Only this one DWORD is evidenced; the "
        "remaining row bytes are not a decoded record")]
    accounting = _build_field_accounting(raw, fields, [])
    note = (
        f"CMBS {entity_type} source {index} at 0x{va:08X}: the canonical raw range "
        f"is the single evidenced purchase-value DWORD at +0x00 of the "
        f"0x{stride:X}-stride row. {row_note}. The rest of the stride was never "
        "read and is therefore not covered by raw_bytes or unknown_spans")
    record = _source_field_record(
        entity_type, index, va, file_offset, raw, accounting, note)
    record["identity_domain"] = identity_domain
    record["row_geometry"] = _row_geometry(
        identity_domain, base_va, stride, 0x00, 4, [0x00],
        [f"{DISPATCH_FUNCTION} {case_label} purchase-value read"],
        {"record_completeness": (
            "single_field_window: this is not a complete type_tag 8/11 record and "
            "the remaining stride bytes stay unresolved")})
    record["consumer_evidence"] = {
        DISPATCH_FUNCTION: [f"{EVIDENCE_LISTING}#{read_site}"],
    }
    return record


def _build_tag8_record(pe: MiniPE, index: int) -> Dict[str, Any]:
    return _build_purchase_value_record(
        pe, index,
        entity_type=TAG8_ENTITY_TYPE,
        identity_domain=TAG8_IDENTITY_DOMAIN,
        base_va=TAG8_BASE_VA,
        stride=TAG8_ROW_STRIDE,
        field_name="dispatcher_value_case_8",
        case_label="case 8",
        read_site="0x0072D94A",
        consume_note=(
            "MOV [param_13],EAX at LAB_0072DA33 assigns the dword as the case value, "
            "so it is consumed as a signed 32-bit scalar and not as an index"),
        row_note=(
            "0x00B5E1C0 is the case-8 operand base; the 0x14 stride comes from "
            "LEA EAX,[ESI + ESI*0x4] before the index*4 read"))


def _build_tag11_record(pe: MiniPE, index: int) -> Dict[str, Any]:
    """Builds one type_tag 11 PHYSICAL row (full 0x30 bytes, three proven fields).

    The record base is 0x00B60090; the captured consumers index the +0x04 field
    view (``0x00B60094 + id*0x30``), which is why the three proven fields sit at
    physical +0x04 (Name ordinal, FUN_00685B70), +0x14 (spawn/setup branch flag,
    FUN_0072EFB0 case 11 / FUN_0058CAE0) and +0x2C (purchase value,
    FUN_0072D260 case 0xb).  Every other byte is emitted as an UNKNOWN span: it
    has no captured reader, so no role is asserted.
    """
    va = TAG11_BASE_VA + index * TAG11_ROW_STRIDE
    file_offset, raw = _read_va_range(pe, va, TAG11_CONSUMER_WINDOW_BYTES)

    fields = [
        _field_entry(
            raw, TAG11_NAME_ORDINAL_OFFSET, 4, "u32", "name_ordinal",
            _u32(raw, TAG11_NAME_ORDINAL_OFFSET), "VERIFIED",
            "DWORD loaded at 0x00685B8F (MOV EBX,dword ptr "
            f"[EAX + 0x{TAG11_NAME_FIELD_BASE_VA:08X}] with EAX = id*0x30, i.e. "
            f"physical +0x{TAG11_NAME_ORDINAL_OFFSET:02X}) and resolved by "
            "FUN_00685B70 through the 'name' string section (FUN_00479F20) as the "
            "ordinal of this fortification's display name. It is a title-local "
            "CMBS Name ordinal and never a host ordinal"),
        _field_entry(
            raw, TAG11_SPAWN_FLAG_OFFSET, 1, "u8", "spawn_branch_flag",
            raw[TAG11_SPAWN_FLAG_OFFSET], "VERIFIED",
            "BYTE tested at FUN_0072EFB0 case 11 (0x0072F9E8) and FUN_0058CAE0 "
            f"(0x0058D0B4) as (&DAT_00B600A4)[id*0x30] = physical "
            f"+0x{TAG11_SPAWN_FLAG_OFFSET:02X}. A zero value takes the "
            "deterministic branch (FUN_006835B0); a non-zero value randomises "
            "object fields +0x2E/+0x2F from the caller value, and the setup pass "
            "stores an elevation derived from the placement record. No other flag "
            "semantics are claimed"),
        _field_entry(
            raw, TAG11_PURCHASE_VALUE_OFFSET, 4, "i32", "dispatcher_value_case_11",
            _i32(raw, TAG11_PURCHASE_VALUE_OFFSET), "VERIFIED",
            "DWORD load at 0x0072D95C inside FUN_0072D260 case 11 with operand "
            f"base 0x00B600BC = physical + 0x{TAG11_PURCHASE_VALUE_OFFSET:02X}; "
            "CVTDQ2PS at 0x0072D964 converts it as a signed integer to float and "
            "LAB_0072DA2F truncates with CVTTSS2SI before LAB_0072DA35 multiplies "
            "it by a per-unit price table entry (0x00B9AEA8)"),
    ]
    span_notes = [
        (0x00, 0x04,
         "row +0x00: row ordinal 0..7 in both analysed images, but no captured "
         "reader addresses it; the value is not claimed as a field"),
        (0x08, 0x14,
         "row +0x08..+0x13: no captured reader in the source image, so these "
         "bytes stay unresolved and no role is asserted"),
        (0x15, 0x2C,
         "row +0x15..+0x2B: no captured reader in the source image, so these "
         "bytes stay unresolved and no role is asserted"),
    ]
    accounting = _build_field_accounting(raw, fields, span_notes)
    note = (
        f"CMBS type_tag 11 source {index} at 0x{va:08X}: the canonical raw range "
        f"is the full 0x{TAG11_ROW_STRIDE:X}-byte physical record. The captured "
        f"consumers index the +0x04 field view (0x{TAG11_NAME_FIELD_BASE_VA:08X} "
        f"+ id*0x30), so FUN_00685B70 reads physical +0x04, FUN_0072EFB0 case 11 "
        f"and FUN_0058CAE0 read the physical +0x14 byte and FUN_0072D260 case 0xb "
        f"reads physical +0x2C. The record base is 0x{TAG11_BASE_VA:08X}: the "
        f"eight 0x30-byte records end at 0x{TAG11_TABLE_END_VA:08X}, where the "
        "following static block begins, so no byte of the next record is inside "
        "this window. The remaining record bytes have no captured reader and stay "
        "UNKNOWN")
    record = _source_field_record(
        TAG11_ENTITY_TYPE, index, va, file_offset, raw, accounting, note)
    record["identity_domain"] = TAG11_IDENTITY_DOMAIN
    record["row_geometry"] = _row_geometry(
        TAG11_IDENTITY_DOMAIN, TAG11_BASE_VA, TAG11_ROW_STRIDE, 0x00,
        TAG11_CONSUMER_WINDOW_BYTES, list(TAG11_READ_OFFSETS),
        [f"{TAG11_NAME_CONSUMER} reads +0x04 as a Name ordinal",
         f"{TAG11_SPAWN_CONSUMER} case 11 and {TAG11_SETUP_FLAG_CONSUMER} read "
         "the +0x14 byte",
         f"{DISPATCH_FUNCTION} case 0xb reads +0x2C"],
        {"record_completeness": (
            "full_physical_row: +0x04 Name ordinal, +0x14 branch flag and +0x2C "
            "purchase value are instruction-proven; the other record bytes are "
            "unread and stay unresolved"),
         "field_view": {
             "base_va": f"0x{TAG11_NAME_FIELD_BASE_VA:08X}",
             "relation": (
                 "physical row base + 0x04; the compiler folds the Name field "
                 "offset into the constant, so this is not the record base")},
         "table_extent": {
             "slots": TAG11_TABLE_SLOTS,
             "slot_indices": "0..7",
             "end_va": f"0x{TAG11_TABLE_END_VA:08X}",
             "evidence": (
                 "eight 0x30-byte records start at 0x00B60090; the type_tag 11 "
                 "table ends at 0x00B60210 and the following static block begins "
                 "there. A 0x30-byte window from the 0x00B60094 field view would "
                 "end one dword inside the next record")}})
    record["consumer_evidence"] = {
        TAG11_NAME_CONSUMER: ["live read-only Ghidra decompilation of "
                              "FUN_00685b70; site 0x00685B8F"],
        TAG11_SPAWN_CONSUMER: ["live read-only Ghidra decompilation of "
                               "FUN_0072efb0 case 11; site 0x0072F9E8"],
        TAG11_SETUP_FLAG_CONSUMER: ["live read-only Ghidra disassembly of "
                                    "FUN_0058cae0; site 0x0058D0B4"],
        DISPATCH_FUNCTION: [f"{EVIDENCE_LISTING}#0x0072D95C"],
    }
    return record


# ---------------------------------------------------------------------------
# type_tag 9
# ---------------------------------------------------------------------------

def _build_tag9_selector_record(pe: MiniPE, index: int) -> Dict[str, Any]:
    """Builds one type_tag 9 selector row (all three DWORDs are evidenced)."""
    va = TAG9_SELECTOR_BASE_VA + index * TAG9_SELECTOR_ROW_STRIDE
    file_offset, raw = _read_va_range(pe, va, TAG9_SELECTOR_WINDOW_BYTES)

    fields = [
        _field_entry(
            raw, 0x00, 4, "u32", "payload_index", _u32(raw, 0x00), "VERIFIED",
            "DWORD loaded at 0x0072D9BE (MOV ECX,dword ptr "
            "[ECX*0x4 + 0x00B81ED8] with ECX = id*5) and at 0x006ED2A2. "
            "FUN_006ED240 multiplies it by 0x188 at 0x006ED364/0x006ED3B4 and adds "
            f"0x{TAG9_PAYLOAD_BASE_VA:08X}, so it is the payload table index; it is "
            "not a Name ordinal, an Ammo row index or a runtime slot"),
        _field_entry(
            raw, 0x04, 4, "i32", "count_scale_i32", _i32(raw, 0x04), "VERIFIED",
            "DWORD loaded at 0x0072D9B4 (EDX argument of FUN_006EFDC0) and at "
            "0x006ED2D5, where FUN_006ED240 converts it with CVTDQ2PS, multiplies it "
            "by the caller's float at [EBP - 0x10] and rounds the product into "
            "consumer +0x110. That +0x110 value then multiplies every Ammo count "
            "factor, so the field is a count-scale input; the per-instance "
            "multiplicand is not part of the source row, so no final quantity is "
            "derivable here"),
        _field_entry(
            raw, 0x08, 4, "i32", "count_floor_i32", _i32(raw, 0x08), "VERIFIED",
            "DWORD loaded at 0x006ED2B1 (MOV EAX,dword ptr [ECX*0x4 + 0x00B81EE0]) "
            "and floored at 8 by CMP/CMOVL at 0x006ED2BD..0x006ED2C2 into consumer "
            "+0x10C. The read is conditional: the JZ at 0x006ED2AF skips it and the "
            "consumer then uses the literal 8, so the field is decoded from the row "
            "but its use depends on the caller's boolean argument"),
    ]
    accounting = _build_field_accounting(raw, fields, [])
    note = (
        f"CMBS type_tag 9 selector source {index} at 0x{va:08X}: the canonical raw "
        f"range is the 0x{TAG9_SELECTOR_WINDOW_BYTES:X}-byte consumer window of the "
        f"0x{TAG9_SELECTOR_ROW_STRIDE:X}-stride selector row, which is exactly the "
        "three DWORDs both captured consumers address. Payload bytes are a separate "
        "shared domain and are never copied into this record")
    record = _source_field_record(
        TAG9_SELECTOR_ENTITY_TYPE, index, va, file_offset, raw, accounting, note)
    record["identity_domain"] = TAG9_SELECTOR_IDENTITY_DOMAIN
    record["row_geometry"] = _row_geometry(
        TAG9_SELECTOR_IDENTITY_DOMAIN, TAG9_SELECTOR_BASE_VA,
        TAG9_SELECTOR_ROW_STRIDE, 0x00, TAG9_SELECTOR_WINDOW_BYTES,
        [0x00, 0x04, 0x08],
        [f"{DISPATCH_FUNCTION} case 9 reads +0x00/+0x04",
         f"{TAG9_PAYLOAD_CONSUMER} reads +0x00/+0x04/+0x08"],
        {"payload_target": {
            "target_domain": TAG9_PAYLOAD_ENTITY_TYPE,
            "target_table_va": f"0x{TAG9_PAYLOAD_BASE_VA:08X}",
            "target_stride_bytes": TAG9_PAYLOAD_ROW_STRIDE,
            "index_field": "payload_index",
            "resolve_policy": (
                "one hop only; the payload record is de-duplicated by payload index "
                "while this selector keeps its own owner edge")}})
    record["consumer_evidence"] = {
        DISPATCH_FUNCTION: [f"{EVIDENCE_LISTING}#0x0072D9B1",
                            f"{EVIDENCE_LISTING}#0x0072D9B4",
                            f"{EVIDENCE_LISTING}#0x0072D9BE"],
        TAG9_PAYLOAD_CONSUMER: [
            _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED2A2"),
            _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED2B1"),
            _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED2D5")],
    }
    return record


def _build_tag9_payload_record(pe: MiniPE, payload_index: int) -> Dict[str, Any]:
    """Builds one shared type_tag 9 payload row (0x188 bytes).

    The row carries the five verified scalars at +0x04/+0x08/+0x0C/+0x10/+0x14,
    the five 8-byte Ammo/count pairs FUN_006ED240 iterates, seven further
    instruction-proven scalars at +0x18..+0x33, and the NUL-scanned token at
    +0x5C. +0x04 is the row self-key FUN_006ED5A0 matches against a 16-bit
    stream value; +0x08/+0x0C/+0x10 are integer indices into a runtime "name"
    container read by FUN_006EFA30; +0x14 is a raw index FUN_006ED240 scales by
    0x20. The +0x18..+0x33 scalars are raw byte coordinates only: +0x1C/+0x20/
    +0x24 are signed float32 inputs, +0x28 and +0x30 are signed i32 values, and
    +0x18/+0x2C are 32-bit raw bit patterns whose signedness is UNKNOWN. The
    +0x5C token is emitted only up to the first in-row NUL; the native consumer
    scans without a row bound, so the enumeration proves no exact tail count.

    Every one of those scalars keeps an UNKNOWN external identity, so no
    Name/model/descriptor/Ammo reference is attached to it.

    Each pair id is the first argument of the FUN_005148C0 accumulator: its
    consumers scale that key by 0x6C over the CMBS Ammo table, so the id is a
    source Ammo row identity while the count stays a runtime-scaled input. The
    +0x00 prefix and any bytes after the string NUL stay explicit unknown spans.
    """
    va = TAG9_PAYLOAD_BASE_VA + payload_index * TAG9_PAYLOAD_ROW_STRIDE
    file_offset, raw = _read_va_range(pe, va, TAG9_PAYLOAD_WINDOW_BYTES)

    fields: List[Dict[str, Any]] = []
    for slot in range(TAG9_PAYLOAD_PAIR_COUNT):
        offset = TAG9_PAYLOAD_PAIR_OFFSET + slot * TAG9_PAYLOAD_PAIR_STRIDE
        fields.append(_field_entry(
            raw, offset, 4, "u32",
            f"source_ammo_pair[{slot}].source_ammo_id",
            _u32(raw, offset), "VERIFIED",
            "first DWORD of the 8-byte pair. The captured loop loads the second "
            "DWORD at 0x006ED3E0 (MOV EAX,dword ptr [ESI + 0x4]) and pushes this "
            "one at 0x006ED416 (PUSH dword ptr [ESI]) before CALL 0x005148C0 at "
            "0x006ED418, so this DWORD is the helper's id argument. FUN_005148C0 "
            "accumulates (id, count) in a std::map<int,int> whose key domain is the "
            "CMBS Ammo row index: FUN_005150C0 scales the node key at +0x10 by 0x6C "
            "and reads CMBS Ammo row +0x58 (0x005150E0/0x005150E7), FUN_00514D20 "
            "scales the same key by 0x6C and reads CMBS Ammo row +0x38 "
            "(0x00514D81/0x00514D84), and FUN_00514C30 pushes the node fields "
            "+0x10/+0x14 back into FUN_005148C0 (0x00514C50..0x00514C58), which pins "
            "those node fields to this id and the count. The id is therefore a CMBS "
            "Ammo row identity, and the historical source_ammo_pair name is a proven "
            "source binding rather than a label. The identity does not depend on "
            "creation context, but the helper's own guard accepts only 1..0x239 "
            "(LEA EAX,[id - 1]; CMP EAX,0x238; JA at 0x005148F7..0x005148FF): id 0 "
            "and ids above 569 address no Ammo row and are never aliased to the Ammo "
            "row-0 sentinel, and the insert additionally requires a positive runtime "
            "count"
            + (
                " Additional absolute-displacement consumers of this same +0x34 "
                "coordinate (0x006EFA9F in FUN_006EFA30, 0x006EFDCF in "
                "FUN_006EFDC0, and the previously unattributed 0x006EDD66, which "
                "does IMUL by 0x6C and adds 0x00C047F0) corroborate the coordinate "
                "read; they add no field, capacity or new identity"
                if slot == 0 else "")))
        fields.append(_field_entry(
            raw, offset + 4, 4, "i32",
            f"source_ammo_pair[{slot}].count_factor_i32",
            _i32(raw, offset + 4), "VERIFIED",
            "second DWORD of the pair, loaded at 0x006ED3E0 and multiplied by "
            "IMUL with consumer +0x110 at 0x006ED3E5, then scaled by the "
            "per-entity float at 0x00A9E320 + [caller + 0x20]*4 (0x006ED3F9) and "
            "truncated into the count argument of FUN_005148C0. It is a count "
            "factor only: the +0x110 multiplicand and that per-entity float are "
            "creation-context inputs, so the deliverable quantity is not a source "
            "constant. Only the pair id carries the Ammo identity; no Ammo field or "
            "quantity is claimed for this factor"
            + (
                " The canonical i32 count proof remains the FUN_006ED240 pair loop "
                "(0x006ED3E0 load, 0x006ED3E5 IMUL, 0x006ED3F9 scaling): this "
                "coordinate is the pair[0] count slot. The additional absolute site "
                "0x006EFED5 in FUN_006EFDC0 multiplies the same coordinate by its "
                "second argument and proves only a 4-byte read; its signedness is "
                "UNKNOWN, and it neither redefines nor downgrades this canonical "
                "field"
                if slot == 0 else "")))

    # Verified scalar reads inside the same preserved window. All five are
    # decoded as exact integers with UNKNOWN external identity: the evidence
    # proves the offset, width, sign handling and consumer, not what the value
    # names in the source title.
    fields.append(_field_entry(
        raw, TAG9_PAYLOAD_SELF_KEY_OFFSET, 4, "u32",
        "observed_self_key_u32",
        _u32(raw, TAG9_PAYLOAD_SELF_KEY_OFFSET), "VERIFIED",
        "DWORD compared at 0x006ED646 (CMP EDX,dword ptr [EAX]) against the "
        "sign-extended 16-bit value read from the stream (MOVSX EDX,word ptr "
        "[EBP + 0x8] at 0x006ED63B) while EAX walks the row keys from 0x00B82224 "
        "in 0x188 steps and stops before 0x00B8455C "
        "(0x006ED641/0x006ED64A/0x006ED650/0x006ED655). The matching row ordinal "
        "is stored into this+0x108 and used as the payload index, with the literal "
        "1 as the no-match default (0x006ED657/0x006ED65C). The DWORD is therefore "
        "a row self-key matched against a 16-bit stream value: its external "
        "identity is UNKNOWN, no Ammo/Name/model/descriptor reference is attached, "
        "and the 23-row scan of that consumer is a search bound and not a table "
        "capacity"))
    for offset, read_site, store_site in (
            (0x08, "0x006EFBEE", "0x006EFC07"),
            (0x0C, "0x006EFCC6", "0x006EFCD0"),
            (0x10, "0x006EFAE1", "0x006EFAFF")):
        fields.append(_field_entry(
            raw, offset, 4, "i32",
            f"runtime_name_index_{offset:02x}_i32",
            _i32(raw, offset), "VERIFIED",
            f"DWORD loaded at {read_site} (MOV reg,dword ptr [EAX + "
            f"0x{TAG9_PAYLOAD_BASE_VA + offset:08X}]) and tested at {store_site}. "
            "A negative value skips the lookup; a non-negative value is "
            "bounds-checked against the element count of a 0x34-byte-element "
            "vector (CMP/JA at 0x006EFB7D/0x006EFB7F or 0x006EFC81/0x006EFC83 or "
            "0x006EFD70/0x006EFD72) reached from [0x00D774B4]+0x110 and looked up "
            "by the literal 0x656D616E (\"name\"). The value is an index into that "
            "runtime container only: no source Name table, model table or "
            "descriptor identity is proven, so this is a decoded integer with "
            "UNKNOWN external identity and not a Name/model FK"))
    fields.append(_field_entry(
        raw, TAG9_PAYLOAD_PARAMETER_INDEX_OFFSET, 4, "u32",
        "parameter_index_raw_u32",
        _u32(raw, TAG9_PAYLOAD_PARAMETER_INDEX_OFFSET), "VERIFIED",
        "DWORD loaded at 0x006ED4CA (MOV EAX,dword ptr [EAX + 0x14] with EAX = "
        "the payload base from [EBP + 0xC] at 0x006ED4C7) and shifted at "
        "0x006ED4CD (SHL EAX,0x5 into index*0x20) before the read at 0x006ED4D0 "
        "(MOVD XMM0,dword ptr [EAX + 0x00B7EBA0]). No comparison, mask or clamp "
        "appears in the captured instruction sequence between the load and the "
        "scaled read, so the source signedness and domain are UNKNOWN and the "
        "value is kept as its raw 32-bit bit pattern; the CVTDQ2PS at 0x006ED4DD "
        "converts the destination DWORD, not this index. The captured read runs "
        "on both saved paths, including the map-copy path that reaches "
        "0x006ED426 with [EBP + 0xC] still holding the payload base; that is a "
        "statement about the captured sites only and no exhaustive control-flow "
        "claim is made. No "
        "Ammo, weapon, category, class or descriptor identity is attached"))

    # Seven further instruction-proven scalars in +0x18..+0x33. Their base
    # registers are proven row_index*0x188 products; their source identities
    # (and the signedness of +0x18/+0x2C) are not.
    fields.append(_field_entry(
        raw, TAG9_PAYLOAD_RAW_18_OFFSET, 4, "u32",
        "payload_18_raw_u32", _u32(raw, TAG9_PAYLOAD_RAW_18_OFFSET), "VERIFIED",
        "4-byte load at 0x006EF87A (MOV EAX,dword ptr [EAX + 0x00B82238]), "
        "immediately after IMUL EAX,dword ptr [ECX + 0x100],0x188 at 0x006EF870, "
        "so the base is the proven row displacement; the loaded value is returned "
        "in EAX (RET at 0x006EF880). The address has no Function definition, so no "
        "function name, caller or ABI is attributed. Nothing at this site "
        "sign-extends, compares or masks the value, so it is kept as its exact "
        "32-bit bit pattern: signedness, domain and source meaning are UNKNOWN, "
        "and no FK, count or capacity is claimed"))
    fields.append(_field_entry(
        raw, 0x1C, 4, "f32",
        "payload_1c_f32", _finite_float(_f32(raw, 0x1C)), "VERIFIED",
        "MOVSS loads from +0x00B8223C at 0x006EE04F (FUN_006EDFD0, after IMUL "
        "[EDI + 0x100]*0x188 at 0x006EE02C), 0x006EE374 (FUN_006EE2E0, after IMUL "
        "[EDI + 0x108]*0x188 at 0x006EE349) and 0x006EF6CF/0x006EF75A "
        "(FUN_006EF630, after IMUL [ESI + 0x100]*0x188 at 0x006EF63F). Every use "
        "converts or operates on the value as signed float arithmetic "
        "(CVTPS2PD/DIVSD/MULSS), so the read is a float32. Exact IEEE bits stay in "
        "raw_hex; a non-finite bit pattern yields a null value. No business "
        "meaning, unit or external identity is claimed"))
    fields.append(_field_entry(
        raw, 0x20, 4, "f32",
        "payload_20_f32", _finite_float(_f32(raw, 0x20)), "VERIFIED",
        "MOVSS loads from +0x00B82240 at ten saved sites in nine functions "
        "(0x006E9BEE/0x006E9C83 in FUN_006E9BC0, 0x006EA77F in FUN_006EA600, "
        "0x006EE044 in FUN_006EDFD0, 0x006EE369 in FUN_006EE2E0, 0x006EF6C1 in "
        "FUN_006EF630, 0x006EFF19 in FUN_006EFDC0, 0x006F1BF5 in FUN_006F17A0, "
        "0x006F7DDF in FUN_006F7C40 and 0x006FE6DC in FUN_006FE3B0). All uses are "
        "float arithmetic: the value is used alone, as a DIVSD divisor, and "
        "weighted with +0x24. Exact IEEE bits stay in raw_hex; a non-finite bit "
        "pattern yields a null value. No business meaning or identity is claimed"))
    fields.append(_field_entry(
        raw, 0x24, 4, "f32",
        "payload_24_f32", _finite_float(_f32(raw, 0x24)), "VERIFIED",
        "MOVSS loads from +0x00B82244 at eleven saved sites (0x006E9BFE, "
        "0x006E9C3C and 0x006E9C8B in FUN_006E9BC0; 0x006EE05B in FUN_006EDFD0; "
        "0x006EE38B in FUN_006EE2E0; 0x006EF6DB and 0x006EF7A2 in FUN_006EF630; "
        "0x006EFF21 in FUN_006EFDC0; 0x006F1BFD in FUN_006F17A0; 0x006F7DE7 in "
        "FUN_006F7C40; 0x006FE6E4 in FUN_006FE3B0). It is frequently a divisor "
        "(0x00BB0108 / value) with no zero test. Exact IEEE bits stay in raw_hex; "
        "a non-finite bit pattern yields a null value. No business meaning or "
        "identity is claimed"))
    fields.append(_field_entry(
        raw, TAG9_PAYLOAD_I32_28_OFFSET, 4, "i32",
        "payload_28_i32", _i32(raw, TAG9_PAYLOAD_I32_28_OFFSET), "VERIFIED",
        "DWORD read from +0x00B82248 at 0x006E9AC1 (CMP with 1), 0x006EA16D "
        "(IDIV divisor), 0x006EA887 (MOV ESI, then IDIV ESI under a > 1 guard at "
        "0x006EA893), 0x006EE3C2 (MOVD + CVTDQ2PS divisor), 0x006EE4A3 (IMUL by "
        "this+0x11c), 0x006EEA41 (IDIV divisor), 0x006EEBD8 (IDIV divisor under a "
        "> 1 guard at 0x006EEBDE), 0x006EF654 (IMUL by this+0x114 then CVTDQ2PS) "
        "and 0x006EFF42 (CVTSI2SS). IDIV, CVTSI2SS and CVTDQ2PS prove a signed "
        "i32. Two consumer integer divides (0x006EA16D, 0x006EEA41) have no zero "
        "guard, so a zero value would fault on those paths; that is a consumer "
        "hazard, not a source-domain claim. No business meaning or identity"))
    fields.append(_field_entry(
        raw, TAG9_PAYLOAD_RAW_2C_OFFSET, 4, "u32",
        "payload_2c_raw_u32", _u32(raw, TAG9_PAYLOAD_RAW_2C_OFFSET), "VERIFIED",
        "IMUL EDX,dword ptr [ESI + 0x00B8224C] at 0x006EEBE9 (FUN_006EE2E0), "
        "reached only under the +0x28 > 1 guard at 0x006EEBDE/0x006EEBE1; the low "
        "product is added at 0x006EEBF0 (ADD EDI,EDX). A two-operand IMUL "
        "produces identical low 32 bits for signed and unsigned inputs and "
        "nothing sign-extends or sign-compares the result, so the field is kept as "
        "its raw 32-bit bit pattern and its signedness is UNKNOWN. Single saved "
        "site; no identity or domain is claimed"))
    fields.append(_field_entry(
        raw, TAG9_PAYLOAD_I32_30_OFFSET, 4, "i32",
        "payload_30_i32", _i32(raw, TAG9_PAYLOAD_I32_30_OFFSET), "VERIFIED",
        "MOVD XMM4,dword ptr [EAX + 0x00B82250] at 0x006EF8C2 (FUN_006EF8B0, "
        "after IMUL [ECX + 0x100]*0x188 at 0x006EF8B6), CVTDQ2PS at 0x006EF8CA, "
        "COMISS against DAT_00BAE490 at 0x006EF8CD and JBE at 0x006EF8D4. "
        "CVTDQ2PS proves a signed i32 converted to float and used only when it "
        "exceeds that threshold. No business meaning or identity is claimed"))

    # +0x5C: FUN_006EDE90 scans row +0x5C for the first NUL with no row bound
    # and copies the preceding characters through FUN_00462270. The emitted
    # field is bounded by this record: a missing NUL leaves the whole region
    # unresolved and is never read outside the 0x188-byte row.
    string_token = _tag9_payload_string_token(
        raw, TAG9_PAYLOAD_STRING_OFFSET, TAG9_PAYLOAD_WINDOW_BYTES)
    if string_token["width"] is not None:
        fields.append(_field_entry(
            raw, TAG9_PAYLOAD_STRING_OFFSET, string_token["width"], "cstring",
            "payload_5c_cstring", string_token["text"], "VERIFIED",
            "NUL-terminated token read by FUN_006EDE90: IMUL "
            "EDX,[ESI + 0x100],0x188 at 0x006EDEBC, ADD EDX,0x00B8227C at "
            "0x006EDEDF, then MOV CL,byte ptr [EAX] / INC EAX / TEST CL,CL / JNZ "
            "as an unbounded scan (0x006EDEF0..0x006EDEF5). The length "
            "EAX-(base+1) and the base are passed to CALL 0x00462270 at "
            "0x006EDEFE, so the copied characters exclude the NUL. This field is "
            "bounded by the record: the width includes the first in-row NUL, the "
            "value excludes it, and non-ASCII bytes keep value null with the exact "
            "bytes in raw_hex. No model, Name, asset or host identity is attached, "
            "and the native scan bound is UNKNOWN"))

    if string_token["width"] is None:
        tail_unknown_ranges: List[List[int]] = [
            [TAG9_PAYLOAD_STRING_OFFSET, TAG9_PAYLOAD_WINDOW_BYTES]]
    else:
        tail_unknown_ranges = []
        if string_token["nul_offset"] + 1 < TAG9_PAYLOAD_WINDOW_BYTES:
            tail_unknown_ranges.append(
                [string_token["nul_offset"] + 1, TAG9_PAYLOAD_WINDOW_BYTES])

    span_notes: List[Tuple[int, int, str]] = [
        (0x00, TAG9_PAYLOAD_SELF_KEY_OFFSET,
         "payload +0x00..+0x03 has no verified consumer read: the two "
         "0x00B82220 references at 0x006ED36A/0x006ED3BE are the row-base "
         "arithmetic of FUN_006ED240, and the pointer receiver FUN_007B74E0 is "
         "passed this (PUSH EBX at 0x006ED340), never a payload address, and "
         "dereferences no payload byte. These bytes stay UNKNOWN"),
        (TAG9_PAYLOAD_STRING_OFFSET, TAG9_PAYLOAD_WINDOW_BYTES,
         "payload bytes at and after +0x5C are not fully decoded. The only "
         "verified consumer is FUN_006EDE90, which scans from row +0x5C to the "
         "first NUL and copies the preceding characters to FUN_00462270 with no "
         "row bound. When an in-row NUL exists the emitted cstring field covers "
         "through that NUL and the bytes after it remain uninterpreted. Because "
         "the native scan is unbounded, this enumeration proves no exact count of "
         "unread tail bytes; a row without an in-row NUL keeps the whole region "
         "as UNKNOWN with the boundary unresolved rather than reading outside the "
         "0x188-byte record"),
    ]
    accounting = _build_field_accounting(
        raw, sorted(fields, key=lambda item: item["offset"]), span_notes)
    note = (
        f"CMBS type_tag 9 shared payload {payload_index} at 0x{va:08X}. The full "
        f"0x{TAG9_PAYLOAD_ROW_STRIDE:X}-byte row is preserved. Verified reads inside "
        f"it are the five prefix scalars at +0x04/+0x08/+0x0C/+0x10/+0x14, the "
        f"seven expanded scalars at +0x18/+0x1C/+0x20/+0x24/+0x28/+0x2C/+0x30, the "
        f"five 8-byte Ammo/count pairs at "
        f"+0x{TAG9_PAYLOAD_PAIR_OFFSET:02X}..+0x{TAG9_PAYLOAD_PAIR_END - 1:02X}, "
        f"and the NUL-scanned token at +0x{TAG9_PAYLOAD_STRING_OFFSET:02X}. "
        f"The +0x04 key is matched against a 16-bit stream value by "
        f"{TAG9_STREAM_CONSTRUCTOR}, the +0x08/+0x0C/+0x10 values index a runtime "
        f"\"name\" container read by {TAG9_STRING_FORMATTER}, and +0x14 is scaled by "
        f"0x{TAG9_PARAMETER_WINDOW_STRIDE:X} into one DWORD at "
        f"0x{TAG9_PARAMETER_WINDOW_BASE_VA:08X}. The expanded scalars are raw "
        "coordinates only: +0x1C/+0x20/+0x24 are float32 inputs, +0x28/+0x30 are "
        "signed i32 values, and +0x18/+0x2C keep an UNKNOWN signedness; none "
        "becomes an index, FK or count, and all keep an UNKNOWN external identity, "
        "so no Name, model, descriptor or Ammo reference is attached to them. The "
        f"+0x{TAG9_PAYLOAD_STRING_OFFSET:02X} token is emitted only through the "
        f"first in-row NUL scanned by {TAG9_PAYLOAD_STRING_CONSUMER}; that consumer "
        "has no row bound, so no exact unread-tail count is claimed and an "
        "unterminated row stays UNKNOWN. Each pair id is the "
        f"{TAG9_PAIR_CONSUMER} key, which native consumers "
        f"scale by 0x{AMMO_ROW_STRIDE:X} over the CMBS Ammo table "
        f"(0x{AMMO_TABLE_VA:08X} + id*0x{AMMO_ROW_STRIDE:X}), so the id identifies a "
        "source Ammo row; the count factor stays a creation-context input, and no "
        "payload byte is mapped to a host weapon or ammunition record and no "
        "quantity is computed. The actor fields this+0x108/0x10C/0x110/0x114/"
        "0x124 and runtime_object+0x4 are consumer-side writes, and the payload base "
        "the map-copy path passes as a third argument at 0x006ED390 is only "
        "propagated: neither is a payload field or a payload read")
    record = _source_field_record(
        TAG9_PAYLOAD_ENTITY_TYPE, payload_index, va, file_offset, raw, accounting,
        note)
    record["identity_domain"] = TAG9_PAYLOAD_IDENTITY_DOMAIN
    record["row_geometry"] = _row_geometry(
        TAG9_PAYLOAD_IDENTITY_DOMAIN, TAG9_PAYLOAD_BASE_VA,
        TAG9_PAYLOAD_ROW_STRIDE, 0x00, TAG9_PAYLOAD_WINDOW_BYTES,
        [TAG9_PAYLOAD_SELF_KEY_OFFSET,
         *TAG9_PAYLOAD_NAME_INDEX_OFFSETS,
         TAG9_PAYLOAD_PARAMETER_INDEX_OFFSET,
         *TAG9_PAYLOAD_RAW_FIELD_OFFSETS,
         TAG9_PAYLOAD_STRING_OFFSET,
         *[TAG9_PAYLOAD_PAIR_OFFSET + slot * TAG9_PAYLOAD_PAIR_STRIDE
           for slot in range(TAG9_PAYLOAD_PAIR_COUNT)]],
        [f"{TAG9_PAYLOAD_CONSUMER} reads +0x14 and five 8-byte pairs at "
         f"+0x{TAG9_PAYLOAD_PAIR_OFFSET:02X}",
         f"{TAG9_STREAM_CONSTRUCTOR} reads +0x04 over a 23-row key scan",
         f"{TAG9_STRING_FORMATTER} reads +0x08/+0x0C/+0x10",
         f"{TAG9_PAYLOAD_STRING_CONSUMER} scans +0x5C to the first NUL with no "
         "row bound and copies the preceding characters through "
         f"{TAG9_PAYLOAD_STRING_COPY}",
         "the +0x1C/+0x20/+0x24 MOVSS, +0x28/+0x2C integer arithmetic and +0x30 "
         "MOVD/CVTDQ2PS consumers are cited per field",
         f"{TAG9_PAYLOAD_READER} receives this, not the row pointer, and reads no "
         "payload byte"],
        {"scalar_reads": {
            "observed_self_key_u32": {
                "offset": TAG9_PAYLOAD_SELF_KEY_OFFSET,
                "consumer": TAG9_STREAM_CONSTRUCTOR,
                "read_site": "0x006ED646",
                "compare_site": "0x006ED63B",
                "status": "row_self_key_matched_against_16bit_stream_value",
                "external_identity": "UNKNOWN",
                "scan_start_va": f"0x{TAG9_SELF_KEY_SCAN_START_VA:08X}",
                "scan_stop_va_exclusive": f"0x{TAG9_SELF_KEY_SCAN_STOP_VA:08X}",
                "no_match_default_payload_index": (
                    TAG9_SELF_KEY_NO_MATCH_DEFAULT_INDEX),
                "consumer_bound_note": (
                    "the scan tests rows 0..22 and stops before 0x00B8455C; that "
                    "is this consumer's search bound, not a table capacity")},
            "runtime_name_index_i32": {
                "offsets": list(TAG9_PAYLOAD_NAME_INDEX_OFFSETS),
                "consumer": TAG9_STRING_FORMATTER,
                "container": (
                    "runtime container reached from [0x00D774B4]+0x110, map entry "
                    "keyed by the literal 0x656D616E (\"name\"), 0x34-byte element "
                    "stride, std::string at element +0x10"),
                "guards": (
                    "a negative value skips the lookup and a zero value skips its "
                    "block; otherwise the index is bound-checked against the "
                    "element count with CMP/JA"),
                "external_identity": "UNKNOWN",
                "not_a_source_name_or_model_fk": True},
            "parameter_index_raw_u32": {
                "offset": TAG9_PAYLOAD_PARAMETER_INDEX_OFFSET,
                "consumer": TAG9_PAYLOAD_CONSUMER,
                "read_sites": ["0x006ED4C7", "0x006ED4CA", "0x006ED4CD",
                               "0x006ED4D0"],
                "scale": (
                    f"SHL EAX,0x{TAG9_PARAMETER_INDEX_SHIFT:X} "
                    f"(index*0x{TAG9_PARAMETER_WINDOW_STRIDE:X})"),
                "target_domain": TAG9_PARAMETER_WINDOW_ENTITY_TYPE,
                "target_window_base_va": (
                    f"0x{TAG9_PARAMETER_WINDOW_BASE_VA:08X}"),
                "target_stride_bytes": TAG9_PARAMETER_WINDOW_STRIDE,
                "zero_index_status": (
                    "index 0 is a legitimate operand: the instruction applies no "
                    "zero guard, so 0x00B7EBA0 + 0*0x20 is read like any other "
                    "window. The FUN_005148C0 1..0x239 Ammo id guard is a "
                    "different domain and never applies here"),
                "source_signedness": "UNKNOWN",
                "converted_operand": (
                    "the CVTDQ2PS at 0x006ED4DD converts the destination DWORD, "
                    "not this index")},
            "self_key_16bit_consumer_alias": {
                "offset": TAG9_PAYLOAD_SELF_KEY_OFFSET,
                "alias_width_bytes": 2,
                "read_site": TAG9_PAYLOAD_SELF_KEY_WORD_READ_SITE,
                "instruction": (
                    "MOVZX EAX,word ptr [EAX + 0x00B82224] immediately after "
                    "IMUL EAX,dword ptr [ESI + 0x108],0x188 at 0x006ED8BE"),
                "status": (
                    "additional lower-2-byte consumer of the same 4-byte key "
                    "coordinate"),
                "not_a_second_field": True,
                "signedness": "UNKNOWN",
                "note": (
                    "a 2-byte MOVZX does not establish a second overlapping field, "
                    "a narrower stored type or a signedness; the canonical 4-byte "
                    "key proof is unchanged")},
            "payload_18_raw_u32": {
                "offset": TAG9_PAYLOAD_RAW_18_OFFSET,
                "width": 4,
                "signedness": "UNKNOWN",
                "read_site": "0x006EF87A",
                "scaling_site": "0x006EF870 IMUL EAX,[ECX + 0x100],0x188",
                "function_definition": "none at or containing the site",
                "external_identity": "UNKNOWN"},
            "payload_float32_inputs": {
                "offsets": list(TAG9_PAYLOAD_FLOAT_OFFSETS),
                "width": 4,
                "encoding": "f32",
                "evidence": [
                    f"{EVIDENCE_TAG9_RAW_FUNCTION_BODIES}#functions@0x006EE2E0",
                    f"{EVIDENCE_TAG9_RAW_FUNCTION_BODIES}#functions@0x006F17A0",
                    f"{EVIDENCE_TAG9_RAW_FUNCTION_BODIES}#functions@0x006F7C40",
                    f"{EVIDENCE_TAG9_RAW_FUNCTION_BODIES}#functions@0x006FE3B0",
                    _tag9_absolute_listing("FUN_006edfd0_scaling_and_reads"),
                    _tag9_absolute_listing("FUN_006ef630_scaling_and_reads")],
                "non_finite_policy": (
                    "raw IEEE bits stay in raw_hex; a non-finite value decodes as "
                    "null instead of a JSON number"),
                "external_identity": "UNKNOWN"},
            "payload_28_i32": {
                "offset": TAG9_PAYLOAD_I32_28_OFFSET,
                "width": 4,
                "signedness": "signed (IDIV / CVTSI2SS / CVTDQ2PS uses)",
                "evidence": [
                    f"{EVIDENCE_TAG9_RAW_FUNCTION_BODIES}#functions@0x006EE2E0",
                    f"{EVIDENCE_TAG9_RAW_FUNCTION_BODIES}#functions@0x006EA600",
                    _tag9_absolute_listing("FUN_006e9aa0_scaling_and_guard"),
                    _tag9_absolute_listing("FUN_006e9f50_idiv")],
                "consumer_hazard": (
                    "two consumer integer divides have no zero guard "
                    "(0x006EA16D, 0x006EEA41); a zero value would fault on those "
                    "paths, which is not a source-domain claim"),
                "external_identity": "UNKNOWN"},
            "payload_2c_raw_u32": {
                "offset": TAG9_PAYLOAD_RAW_2C_OFFSET,
                "width": 4,
                "signedness": "UNKNOWN",
                "read_site": "0x006EEBE9",
                "instruction": "IMUL EDX,dword ptr [ESI + 0x00B8224C]",
                "guard": (
                    "reached only under the +0x28 > 1 guard at "
                    "0x006EEBDE/0x006EEBE1"),
                "external_identity": "UNKNOWN"},
            "payload_30_i32": {
                "offset": TAG9_PAYLOAD_I32_30_OFFSET,
                "width": 4,
                "signedness": "signed (MOVD + CVTDQ2PS)",
                "read_site": "0x006EF8C2",
                "conversion_site": "0x006EF8CA",
                "threshold": "0x00BAE490 at 0x006EF8CD",
                "external_identity": "UNKNOWN"},
            "payload_5c_cstring": {
                "offset": TAG9_PAYLOAD_STRING_OFFSET,
                "consumer": TAG9_PAYLOAD_STRING_CONSUMER,
                "copy_helper": TAG9_PAYLOAD_STRING_COPY,
                "status": string_token["state"],
                "width_bytes": string_token["width"],
                "nul_offset": string_token["nul_offset"],
                "row_limit_exclusive": TAG9_PAYLOAD_WINDOW_BYTES,
                "native_bound": (
                    "UNKNOWN; the consumer scans until NUL with no row bound"),
                "emission_bound": "this 0x188-byte record only",
                "value_is_text_only": True,
                "external_identity": "UNKNOWN"}},
         "pair_array": {
            "offset": TAG9_PAYLOAD_PAIR_OFFSET,
            "stride_bytes": TAG9_PAYLOAD_PAIR_STRIDE,
            "pair_count": TAG9_PAYLOAD_PAIR_COUNT,
            "terminator": "none observed; the captured loop always runs five times",
            "ammo_pair_consumer": TAG9_PAIR_CONSUMER,
            "decoded_region_end_exclusive": TAG9_PAYLOAD_PAIR_END},
         "pair_key_domain": {
            "key_field": "source_ammo_pair[slot].source_ammo_id",
            "key_domain": AMMO_IDENTITY_DOMAIN,
            "key_va_expression": (
                f"0x{AMMO_TABLE_VA:08X} + source_ammo_id * "
                f"0x{AMMO_ROW_STRIDE:X}"),
            "value_field": "source_ammo_pair[slot].count_factor_i32",
            "value_status": "runtime_scaled_count_factor",
            "helper": TAG9_PAIR_CONSUMER,
            "helper_arguments": (
                "ECX = owner std::map<int,int> at FUN_006ED240 this+0x124 "
                "(LEA EDI,[EBX + 0x124] at 0x006ED2CF, MOV ECX,EDI at 0x006ED3E3); "
                "stack[+0x4] = pair id at 0x006ED416; stack[+0x8] = truncated count "
                "at 0x006ED415"),
            "helper_map_node": {
                "bytes": TAG9_PAIR_MAP_NODE_BYTES,
                "key_offset": TAG9_PAIR_MAP_KEY_OFFSET,
                "value_offset": TAG9_PAIR_MAP_VALUE_OFFSET,
            },
            "helper_id_guard": (
                f"{TAG9_PAIR_HELPER_ACCEPTED_ID_MIN}.."
                f"0x{TAG9_PAIR_HELPER_ACCEPTED_ID_MAX:X}; id 0 and ids above 569 "
                "return before any map insert"),
            "ammo_row_consumer": TAG9_PAIR_AMMO_CONSUMER,
            "ammo_row_field_read": (
                f"0x{AMMO_TABLE_VA + AMMO_ROW_COUNTER_INDEX_OFFSET:08X} + "
                f"key*0x{AMMO_ROW_STRIDE:X} (CMBS Ammo row "
                f"+0x{AMMO_ROW_COUNTER_INDEX_OFFSET:02X})"),
            "class38_consumer": TAG9_PAIR_CLASS38_CONSUMER,
            "class38_field_read": (
                f"0x{AMMO_TABLE_VA + AMMO_ROW_CLASS38_INDEX_OFFSET:08X} + "
                f"key*0x{AMMO_ROW_STRIDE:X} (CMBS Ammo row "
                f"+0x{AMMO_ROW_CLASS38_INDEX_OFFSET:02X})"),
            "map_merge_helper": TAG9_PAIR_MAP_MERGE,
            "ammo_row_getter": AMMO_ROW_GETTER,
            "identity_status": "source_ammo_row_identity_closed",
            "selection_status": "runtime_conditional",
            "additional_absolute_read_sites": {
                "pair0_id": [TAG9_PAYLOAD_PAIR0_ADDITIONAL_READ_SITE,
                             _tag9_absolute_site(44),
                             _tag9_absolute_site(48)],
                "pair0_count": [_tag9_absolute_site(50)],
                "note": (
                    "these sites read already-decoded coordinates; the +0x34 "
                    "identity stays the FUN_005148C0 map key, and the +0x38 value "
                    "stays the canonical FUN_006ED240 i32 count field. The "
                    "0x006EFED5 site proves only a 4-byte multiplier read with "
                    "UNKNOWN signedness")},
            "evidence": EVIDENCE_TAG9_DEPENDENCY},
         "string_token": {
             "offset": TAG9_PAYLOAD_STRING_OFFSET,
             "consumer": TAG9_PAYLOAD_STRING_CONSUMER,
             "copy_helper": TAG9_PAYLOAD_STRING_COPY,
             "state": string_token["state"],
             "width_bytes": string_token["width"],
             "nul_offset": string_token["nul_offset"],
             "row_limit_exclusive": TAG9_PAYLOAD_WINDOW_BYTES,
             "native_bound": (
                 "UNKNOWN; the consumer scans until NUL with no row bound"),
             "emission_bound": (
                 "the emitted field never extends past this 0x188-byte record; a "
                 "row without an in-row NUL publishes no string field and keeps "
                 "the region unresolved"),
             "external_identity": "UNKNOWN"},
         "float32_value_status": {
             f"0x{offset:02X}": {
                 "raw_hex": raw[offset:offset + 4].hex(),
                 "finite": _finite_float(_f32(raw, offset)) is not None,
                 "json_value": _finite_float(_f32(raw, offset))}
             for offset in TAG9_PAYLOAD_FLOAT_OFFSETS},
         "float32_non_finite_policy": (
             "finite=false means the stored 4 bytes are an IEEE-754 NaN or "
             "infinity; json_value is then null by construction and must not be "
             "read as a normal number, while raw_hex keeps the exact bits"),
         "unread_ranges_in_row": (
             [[0x00, TAG9_PAYLOAD_SELF_KEY_OFFSET]] + tail_unknown_ranges),
         "unread_ranges_are_not_a_complete_read_set": (
             "bytes outside a decoded field are uninterpreted; the +0x5C NUL "
             "consumer has no native row bound, so no exact count of bytes it "
             "could read is claimed"),
         "owner_edges_are_separate": (
             "ownership lives on support_type_tag_9_selector records; this record is "
             "shared and carries no owner index of its own")})
    record["consumer_evidence"] = {
        TAG9_PAYLOAD_CONSUMER: [
            _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED364"),
            _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED3CC"),
            _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED3E0"),
            _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED415"),
            _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED418"),
            _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED4CA"),
            _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED4D0")],
        TAG9_STREAM_CONSTRUCTOR: [
            _tag9_listing(_TAG9_STREAM_LISTING, "0x006ED63B"),
            _tag9_listing(_TAG9_STREAM_LISTING, "0x006ED641"),
            _tag9_listing(_TAG9_STREAM_LISTING, "0x006ED646"),
            _tag9_listing(_TAG9_STREAM_LISTING, "0x006ED650"),
            _tag9_listing(_TAG9_STREAM_LISTING, "0x006ED657")],
        TAG9_STRING_FORMATTER: [
            _tag9_listing(_TAG9_FORMATTER_LISTING, "0x006EFAE1"),
            _tag9_listing(_TAG9_FORMATTER_LISTING, "0x006EFBEE"),
            _tag9_listing(_TAG9_FORMATTER_LISTING, "0x006EFCC6")],
        TAG9_PAYLOAD_READER: [
            _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED340"),
            _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED35C"),
            _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED3C7")],
        TAG9_PAIR_CONSUMER: [
            f"{EVIDENCE_TAG9_DEPENDENCY}#FUN_005148C0@0x005148EA",
            f"{EVIDENCE_TAG9_DEPENDENCY}#FUN_005148C0@0x005148F7",
            f"{EVIDENCE_TAG9_DEPENDENCY}#FUN_005148C0@0x005149A1",
        ],
        TAG9_PAIR_AMMO_CONSUMER: [
            f"{EVIDENCE_TAG9_DEPENDENCY}#FUN_005150C0@0x005150E0",
            f"{EVIDENCE_TAG9_DEPENDENCY}#FUN_005150C0@0x005150E7",
        ],
        TAG9_PAIR_MAP_MERGE: [
            f"{EVIDENCE_TAG9_DEPENDENCY}#FUN_00514C30@0x00514C55",
        ],
        "unattributed_site_contexts": [
            _tag9_raw_site(TAG9_PAYLOAD_SELF_KEY_WORD_READ_SITE),
            _tag9_raw_site(TAG9_PAYLOAD_PAIR0_ADDITIONAL_READ_SITE),
            *[_tag9_raw_site(address)
              for address in TAG9_PARAMETER_INDEX_ADDITIONAL_READ_SITES],
            _tag9_raw_site("0x006EF87A"),
        ],
        "absolute_read_set_sites": [
            _tag9_absolute_site(n)
            for n in (3, 4, 5, 6, 7, 8, 9, 10, 11, 16, 21, 22, 23, 24, 25, 26,
                      27, 28, 29, 30, 31, 32, 34, 35, 36, 37, 38, 39, 40, 41,
                      42, 43, 44, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58,
                      59)],
        TAG9_PAYLOAD_STRING_CONSUMER: [
            _tag9_absolute_site(21),
            _tag9_absolute_listing("FUN_006ede90_full")],
        TAG9_PAYLOAD_STRING_COPY: [
            _tag9_absolute_listing("FUN_006ede90_full")],
        "expanded_scalar_functions": [
            _tag9_raw_function("0x006EE2E0"),
            _tag9_raw_function("0x006EA600"),
            _tag9_raw_function("0x006F17A0"),
            _tag9_raw_function("0x006F7C40"),
            _tag9_raw_function("0x006FE3B0"),
            _tag9_absolute_listing("FUN_006edfd0_scaling_and_reads"),
            _tag9_absolute_listing("FUN_006ef630_scaling_and_reads"),
            _tag9_absolute_listing("FUN_006ef8b0_full"),
            _tag9_absolute_listing("FUN_006e9aa0_scaling_and_guard"),
            _tag9_absolute_listing("FUN_006e9bc0_scaling_and_reads"),
            _tag9_absolute_listing("FUN_006e9f50_idiv")],
    }
    return record


def _build_tag9_parameter_window_record(pe: MiniPE, index: int
                                        ) -> Dict[str, Any]:
    """Builds one 0x00B7EBA0 + index*0x20 consumer-window record (4 bytes).

    The canonical window is the single DWORD FUN_006ED240 reads after scaling
    the payload +0x14 value by 0x20. It is a consumer view of that exact native
    expression, not a proven table origin: no element count, physical allocation
    or runtime writer is claimed, and no zero guard is observed at the captured
    site or between the load and the scaled read, so index 0 is an ordinary
    operand. The same 0x20-scaled expression is also read at neighboring
    constants; those are recorded as metadata, not added to this window. The
    native shift and address addition are 32-bit, so an index whose non-wrapping
    ``0x00B7EBA0 + index*0x20`` cannot express the native target is refused
    instead of being silently wrapped.
    """
    scaled = index << TAG9_PARAMETER_INDEX_SHIFT
    va = TAG9_PARAMETER_WINDOW_BASE_VA + scaled
    if scaled >= TAG9_ADDRESS_SPACE_LIMIT or va >= TAG9_ADDRESS_SPACE_LIMIT:
        raise SourceRangeNotFileBacked(
            f"parameter index 0x{index:X} shifts to 0x{scaled:X} and wraps the "
            "native 32-bit address arithmetic, so the non-wrapping "
            f"0x{TAG9_PARAMETER_WINDOW_BASE_VA:08X} + index*"
            f"0x{TAG9_PARAMETER_WINDOW_STRIDE:X} geometry cannot express the "
            "target")
    file_offset, raw = _read_va_range(pe, va, TAG9_PARAMETER_WINDOW_BYTES)

    fields = [
        _field_entry(
            raw, 0x00, 4, "i32", "parameter_value_i32",
            _i32(raw, 0x00), "VERIFIED",
            "DWORD loaded at 0x006ED4D0 (MOVD XMM0,dword ptr [EAX + "
            f"0x{TAG9_PARAMETER_WINDOW_BASE_VA:08X}] where EAX = payload +0x14 "
            "shifted left by 0x5) and converted with CVTDQ2PS at 0x006ED4DD, which "
            "proves the destination element is a signed 32-bit integer converted to "
            "float. The value is multiplied at 0x006ED4E0 by the per-instance float "
            "at [EBP + 0x14], truncated by CVTTSS2SI at 0x006ED4E5 into the actor "
            "quantity this+0x114, then scaled again at 0x006ED4F5..0x006ED517 and "
            "floored at 10 (0x006ED51D..0x006ED524). These are file-backed static "
            "image bytes: the writer that populates the element is UNKNOWN and no "
            "runtime-final value is claimed"),
    ]
    accounting = _build_field_accounting(raw, fields, [])
    note = (
        f"CMBS support type_tag 9 parameter window {index} at 0x{va:08X}: the "
        f"canonical raw range is the {TAG9_PARAMETER_WINDOW_BYTES}-byte first DWORD "
        f"of the native expression 0x{TAG9_PARAMETER_WINDOW_BASE_VA:08X} + "
        f"index*0x{TAG9_PARAMETER_WINDOW_STRIDE:X}, addressed from a payload row "
        f"+0x{TAG9_PAYLOAD_PARAMETER_INDEX_OFFSET:02X} value through SHL 0x"
        f"{TAG9_PARAMETER_INDEX_SHIFT:X}. The exact address 0x"
        f"{TAG9_PARAMETER_WINDOW_BASE_VA:08X} has one xref (0x006ED4D0), but the "
        "same 0x20-scaled index expression is also read at the neighboring "
        "constants 0xB7EB8C/0xB7EB90/0xB7EB94/0xB7EB98/0xB7EB9C/0xB7EBA4/0xB7EBA5, "
        "so a wider read side exists and no single-instruction exclusivity is "
        "claimed. The instruction-proven reads of those constants are emitted "
        f"separately as {TAG9_PARAMETER_READ_SET_ENTITY_TYPE} records; this "
        f"{TAG9_PARAMETER_WINDOW_BYTES}-byte canonical window is unchanged. The "
        "table origin, element count, physical base and runtime writer remain UNKNOWN")
    record = _source_field_record(
        TAG9_PARAMETER_WINDOW_ENTITY_TYPE, index, va, file_offset, raw,
        accounting, note)
    record["identity_domain"] = TAG9_PARAMETER_WINDOW_IDENTITY_DOMAIN
    record["row_geometry"] = _row_geometry(
        TAG9_PARAMETER_WINDOW_IDENTITY_DOMAIN, TAG9_PARAMETER_WINDOW_BASE_VA,
        TAG9_PARAMETER_WINDOW_STRIDE, 0x00, TAG9_PARAMETER_WINDOW_BYTES, [0x00],
        [f"{TAG9_PAYLOAD_CONSUMER} reads +0x00 of this window at 0x006ED4D0"],
        {"window_role": (
            "consumer window reached from a type_tag 9 payload +0x14 value; it is "
            "not a proven physical table origin and carries no Ammo, weapon, name "
            "or model identity"),
         "index_field": "parameter_index_raw_u32",
         "index_owner_entity_type": TAG9_PAYLOAD_ENTITY_TYPE,
         "index_scaling": (
             f"SHL EAX,0x{TAG9_PARAMETER_INDEX_SHIFT:X} => "
             f"index*0x{TAG9_PARAMETER_WINDOW_STRIDE:X}"),
         "capacity_status": "UNKNOWN",
         "bound_check": "none observed on the index",
         "zero_index_status": (
             "index 0 is a legitimate operand and reads 0x"
             f"{TAG9_PARAMETER_WINDOW_BASE_VA:08X}; the instruction applies no zero "
             "guard and the FUN_005148C0 1..0x239 Ammo id guard belongs to a "
             "different domain"),
         "runtime_status": (
             "file-backed static image content; the runtime writer is UNKNOWN and "
             "no runtime-final value is claimed"),
         "neighbor_consumer_constants": {
             "canonical_base_va": (
                 f"0x{TAG9_PARAMETER_WINDOW_BASE_VA:08X}"),
             "constant_relation": "delta_from_canonical",
             "physical_element_base": (
                 "UNKNOWN; only the relative deltas of the recorded constants are "
                 "claimed, not a physical element origin"),
             "reads": [
                 {"constant_va": f"0x{item['constant_va']:08X}",
                  "delta_from_canonical": (
                      f"-0x{-item['delta_from_canonical']:X}"
                      if item["delta_from_canonical"] < 0
                      else f"0x{item['delta_from_canonical']:X}"),
                  "width": item["width"],
                  "type": item["type"],
                  "evidence": item["evidence"]}
                 for item in TAG9_PARAMETER_NEIGHBOR_READS],
             "note": (
                 "these are additional consumers of the same 0x20-scaled index "
                 "expression; they widen the read side but establish no element "
                 "count, capacity or physical base. Their instruction-proven "
                 "reads are emitted as "
                 f"{TAG9_PARAMETER_READ_SET_ENTITY_TYPE} records")}})
    record["consumer_evidence"] = {
        TAG9_PAYLOAD_CONSUMER: [
            _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED4C7"),
            _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED4CA"),
            _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED4CD"),
            _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED4D0"),
            _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED4DD")],
        "neighbor_constant_consumers": [
            _tag9_raw_site("0x006EF5E0"),
            _tag9_raw_site("0x006EF80A"),
            _tag9_raw_function("0x006E8C10"),
            _tag9_raw_function("0x006E90B0"),
            _tag9_raw_function("0x006EAC70"),
            _tag9_raw_function("0x006EEFD0")],
        "absolute_read_set_sites": [
            _tag9_absolute_site(1), _tag9_absolute_site(2),
            _tag9_absolute_site(12), _tag9_absolute_site(33),
            _tag9_absolute_site(34), _tag9_absolute_site(41),
            _tag9_absolute_site(49)],
    }
    return record


def _build_tag9_parameter_read_set_record(pe: MiniPE, index: int
                                          ) -> Dict[str, Any]:
    """Builds one 26-byte read-set bounding window for the index value.

    The window 0x00B7EB8C..0x00B7EBA5 is the span the eight instruction-proven
    read points of the SAME ``SHL 0x5`` index expression cover for one index
    value. It is a read-set description keyed by the index value, not an
    element record: the constants are encoded directly into the instructions,
    0x14 is not a multiple of the 0x20 stride, so the stride-aligned element
    anchor, per-index element membership, physical base, element count and
    writer stay UNKNOWN and no element geometry is asserted.
    """
    va = TAG9_READ_SET_LOW_VA + index * TAG9_PARAMETER_WINDOW_STRIDE
    if va > 0xFFFFFFFF:
        raise SourceRangeNotFileBacked(
            f"index 0x{index:X} scales the read-set window past the 32-bit "
            "address space")
    file_offset, raw = _read_va_range(pe, va, TAG9_READ_SET_WINDOW_BYTES)

    fields: List[Dict[str, Any]] = []
    for item in TAG9_PARAMETER_READ_SET_READS:
        offset = item["constant_va"] - TAG9_READ_SET_LOW_VA
        width = item["width"]
        if width == 4:
            # The consumer-proven type of the read is recorded in the
            # semantics and drives the decoded value. 0x00B7EB90 is used in
            # single-precision arithmetic at S6 (ADDSS/FLD), so it decodes as
            # f32; the CVTDQ2PS sites decode as signed i32; every other read
            # only proves a width (move/compare), so the value stays a raw bit
            # pattern and no numeric type is added.
            if item["type"] == "i32_converted_to_float":
                value: Any = _i32(raw, offset)
            elif item["constant_va"] == 0x00B7EB90:
                value = _finite_float(_f32(raw, offset))
            else:
                value = _u32(raw, offset)
        else:
            value = raw[offset]
        fields.append(_field_entry(
            raw, offset, width,
            "i32" if item["type"] == "i32_converted_to_float"
            else ("f32" if item["constant_va"] == 0x00B7EB90
                  else ("u32" if width == 4 else "u8")),
            f"read_set_0x{item['constant_va']:08X}", value, "VERIFIED",
            f"Instruction-proven read of the 0x20-scaled index expression at "
            f"{item['read_site']}: {item['instruction']}. {item['evidence']}. "
            "Consumer-proven read type; the physical element base, the "
            "stride-aligned anchor, the element count and the writer stay "
            "UNKNOWN"))

    accounting = _build_field_accounting(raw, fields, [])
    note = (
        f"CMBS support type_tag 9 parameter read-set window {index} at "
        f"0x{va:08X}: the canonical raw range is the "
        f"0x{TAG9_READ_SET_WINDOW_BYTES:X}-byte span "
        f"0x{TAG9_READ_SET_LOW_VA:08X}..0x{TAG9_READ_SET_HIGH_VA:08X} that the "
        "eight instruction-proven read points of the same 0x20-scaled index "
        "expression cover for one index value. This is a read-set description "
        "keyed by the index value, not an element record: the constants are "
        "encoded directly into the instructions and 0x14 is not a multiple of "
        f"the 0x{TAG9_PARAMETER_WINDOW_STRIDE:X} stride, so the stride-aligned "
        "element anchor, per-index element membership, physical base, element "
        "count and writer stay UNKNOWN. The canonical 4-byte 0x00B7EBA0 window "
        "record keeps its role unchanged and is the only end-to-end "
        "conversion-proven chain into the actor quantity")
    record = _source_field_record(
        TAG9_PARAMETER_READ_SET_ENTITY_TYPE, index, va, file_offset, raw,
        accounting, note)
    record["identity_domain"] = TAG9_PARAMETER_READ_SET_IDENTITY_DOMAIN
    record["row_geometry"] = _row_geometry(
        TAG9_PARAMETER_READ_SET_IDENTITY_DOMAIN, TAG9_READ_SET_LOW_VA,
        TAG9_PARAMETER_WINDOW_STRIDE, 0x00, TAG9_READ_SET_WINDOW_BYTES,
        [item["constant_va"] - TAG9_READ_SET_LOW_VA
         for item in TAG9_PARAMETER_READ_SET_READS],
        [f"{item['consumer']} reads 0x{item['constant_va']:08X} at "
         f"{item['read_site']}" for item in TAG9_PARAMETER_READ_SET_READS],
        {"window_role": (
            "read-set bounding window of the eight instruction-proven read "
            "points of the same SHL-0x5 index expression, keyed by the index "
            "value; it is not an element record and asserts no element "
            "geometry"),
         "index_field": "parameter_index_raw_u32",
         "index_owner_entity_type": TAG9_PAYLOAD_ENTITY_TYPE,
         "index_scaling": (
             f"SHL EAX,0x{TAG9_PARAMETER_INDEX_SHIFT:X} => "
             f"index*0x{TAG9_PARAMETER_WINDOW_STRIDE:X}; every read point is "
             "absolute_constant + index*0x20 with no mask/clamp/compare "
             "between the payload +0x14 load and the scaled read"),
         "anchor_status": (
             "UNKNOWN: 0x00B7EBA0 - 0x00B7EB8C = 0x14 is not a multiple of the "
             "0x20 stride, so an element grid anchored at 0x00B7EB8C puts all "
             "eight reads in one element while an anchor at 0x00B7EBA0 splits "
             "them across elements (i-1) offsets 0x0C..0x1F and i offsets "
             "0x00/0x04/0x05; no instruction materialises either anchor, so "
             "element membership per index is UNKNOWN"),
         "capacity_status": "UNKNOWN",
         "bound_check": "none observed on the index",
         "zero_index_status": (
             "index 0 is a legitimate operand at every site that was checked "
             "(S1, S2, S5); no zero guard is observed at the captured sites"),
         "runtime_status": (
             "file-backed static image content; the runtime writer is UNKNOWN "
             "and no runtime-final value is claimed"),
         "canonical_window_relation": (
             "the 0x00B7EBA0 4-byte window record inside this span keeps its "
             "canonical role and is not widened or re-anchored"),
         "read_points": [
             {"constant_va": f"0x{item['constant_va']:08X}",
              "scale_offset_from_0x00B7EBA0": (
                  f"{'-' if item['scale_offset'] < 0 else '+'}"
                  f"0x{abs(item['scale_offset']):X}"),
              "width_bytes": item["width"],
              "consumer_proven_type": item["type"],
              "site_id": item["site_id"],
              "consumer": item["consumer"],
              "read_site": item["read_site"],
              "instruction": item["instruction"],
              "convert_site": item["convert_site"],
              "evidence": item["evidence"]}
             for item in TAG9_PARAMETER_READ_SET_READS],
         })
    record["consumer_evidence"] = {
        "read_set_capture": [
            f"{EVIDENCE_TAG9_PARAMETER_READ_SET}#sites.{item['site_id']}"
            for item in TAG9_PARAMETER_READ_SET_READS],
        "neighbor_constant_consumers": [
            _tag9_raw_site("0x006EF5E0"),
            _tag9_raw_site("0x006EF80A"),
            _tag9_raw_function("0x006E8C10"),
            _tag9_raw_function("0x006E90B0"),
            _tag9_raw_function("0x006EAC70"),
            _tag9_raw_function("0x006EEFD0")],
    }
    return record


# ---------------------------------------------------------------------------
# type_tag 10
# ---------------------------------------------------------------------------

def _build_tag10_record(pe: MiniPE, index: int) -> Dict[str, Any]:
    """Builds one type_tag 10 consumer-window record (0x44 of a 0x158-stride row)."""
    va = TAG10_BASE_VA + index * TAG10_ROW_STRIDE
    file_offset, raw = _read_va_range(pe, va, TAG10_CONSUMER_WINDOW_BYTES)

    fields: List[Dict[str, Any]] = [
        _field_entry(
            raw, 0x00, 4, "u32", "row_index_into_0x00B7ED28", _u32(raw, 0x00),
            "VERIFIED",
            f"DWORD loaded at 0x006F7486 (MOV EAX,dword ptr [EAX + "
            f"0x{TAG10_BASE_VA:08X}] with EAX = id*0x158) and scaled by 0x3C "
            "(MOV ESI,EAX / SHL ESI,0x4 / SUB ESI,EAX / SHL ESI,0x2 at "
            "0x006F748C..0x006F7493, i.e. (16 - 1) * 4), not by 0x50. The consumer "
            f"then reads the 0x{TAG10_INDEX_WINDOW_BYTES:X}-byte window at "
            f"0x{TAG10_INDEX_WINDOW_BASE_VA:08X} + value*0x{TAG10_INDEX_WINDOW_STRIDE:X} "
            "(+0x00 discriminator, +0x04/+0x08 integer conversion inputs). That "
            "window is a separate address range from the 0x00B7F3D8 row table and its "
            "physical table origin/capacity stay UNKNOWN, so the value is an index "
            "into the 0x00B7ED24 consumer window and not a proven row number")
    ]
    span_notes: List[Tuple[int, int, str]] = [
        (0x04, 0x08,
         "the tag-10 consumer FUN_006F70F0 never addresses row +0x04; the DWORD is "
         "preserved raw and its semantics stay UNKNOWN"),
    ]

    stop_index: Optional[int] = None
    decoded_entries = 0
    for slot in range(TAG10_ENTRY_COUNT):
        entry = TAG10_ENTRY_OFFSET + slot * TAG10_ENTRY_STRIDE
        count = _i16(raw, entry + TAG10_ENTRY_COUNT_OFFSET)
        if count == 0:
            stop_index = slot
            fields.append(_field_entry(
                raw, entry + TAG10_ENTRY_COUNT_OFFSET, 2, "i16",
                f"source_runtime_weapon_pair[{slot}].count_i16", count, "VERIFIED",
                "the loop guard at 0x006F7160 (CMP word ptr [EDI],0x0) reads this "
                "WORD before the entry weapon id; a zero value terminates the captured "
                "five-entry walk, so the entry is retained as the terminating zero "
                "word and the rest of it is not consumed"))
            break
        fields.append(_field_entry(
            raw, entry + TAG10_ENTRY_WEAPON_ID_OFFSET, 4, "u32",
            f"source_runtime_weapon_pair[{slot}].runtime_weapon_id",
            _u32(raw, entry + TAG10_ENTRY_WEAPON_ID_OFFSET), "VERIFIED",
            "DWORD loaded at 0x006F716D (MOV EAX,dword ptr [EDI + -0x4] with EDI = "
            "row + 0x0C + slot*0x0C) and multiplied by 0x50 to index the "
            f"0x{TAG10_WEAPON_IMAGE_BASE_VA:08X} weapon domain. The consumer then "
            "reads +0x00 (discriminator, 0x006F717B), +0x04 (flag, 0x006F71B8), "
            "+0x18 (Ammo row index, 0x006F728F) and +0x24 (f32, 0x006F739F). Those "
            "bytes are file-backed source-image content, but the runtime writer is "
            "UNKNOWN: the id identifies a source-image record whose runtime value is "
            "not claimed"))
        fields.append(_field_entry(
            raw, entry + TAG10_ENTRY_COUNT_OFFSET, 2, "i16",
            f"source_runtime_weapon_pair[{slot}].count_i16", count, "VERIFIED",
            "count WORD read by the loop guard at 0x006F7160 and again with MOVSX at "
            "0x006F73E0, then converted to float and scaled by two constants given as "
            "call arguments (0x3E19999A/0x3F333333). It is a per-entry quantity input "
            "whose final value depends on the weapon domain's runtime content"))
        decoded_entries += 1

    for slot in range(decoded_entries):
        entry = TAG10_ENTRY_OFFSET + slot * TAG10_ENTRY_STRIDE
        span_notes.append((entry + 0x06, entry + TAG10_ENTRY_STRIDE,
                           _TAG10_ENTRY_TAIL_NOTE))
    if stop_index is not None:
        entry = TAG10_ENTRY_OFFSET + stop_index * TAG10_ENTRY_STRIDE
        span_notes.append((
            entry, entry + 4,
            "the terminating entry's weapon-id DWORD is not read: the zero count "
            "WORD at 0x006F7160 exits the walk before 0x006F716D, so these bytes "
            "stay UNKNOWN"))
        span_notes.append((entry + 0x06, entry + TAG10_ENTRY_STRIDE,
                           _TAG10_ENTRY_TAIL_NOTE))
        remainder = entry + TAG10_ENTRY_STRIDE
        if remainder < TAG10_CONSUMER_WINDOW_BYTES:
            span_notes.append((
                remainder, TAG10_CONSUMER_WINDOW_BYTES,
                "entries after the first zero count WORD are never visited; the "
                "captured loop stops there, so these bytes stay UNKNOWN and are not "
                "read as further runtime weapon pairs"))

    accounting = _build_field_accounting(raw, fields, span_notes)
    note = (
        f"CMBS type_tag 10 source {index} at 0x{va:08X}: the canonical raw range is "
        f"the 0x{TAG10_CONSUMER_WINDOW_BYTES:X}-byte consumer window (row header plus "
        f"five 0x{TAG10_ENTRY_STRIDE:X}-byte entries) of the "
        f"0x{TAG10_ROW_STRIDE:X}-stride row. Row +0x00 resolves to the "
        f"0x{TAG10_INDEX_WINDOW_BASE_VA:08X} + index*0x{TAG10_INDEX_WINDOW_STRIDE:X} "
        f"consumer window, and each entry weapon id resolves to the "
        f"0x{TAG10_WEAPON_IMAGE_BASE_VA:08X} source-image record; the runtime values "
        "of both domains are not claimed")
    record = _source_field_record(
        TAG10_ENTITY_TYPE, index, va, file_offset, raw, accounting, note)
    record["identity_domain"] = TAG10_IDENTITY_DOMAIN
    record["row_geometry"] = _row_geometry(
        TAG10_IDENTITY_DOMAIN, TAG10_BASE_VA, TAG10_ROW_STRIDE, 0x00,
        TAG10_CONSUMER_WINDOW_BYTES,
        [0x00] + [TAG10_ENTRY_OFFSET + slot * TAG10_ENTRY_STRIDE
                  for slot in range(TAG10_ENTRY_COUNT)],
        [f"{TAG10_CONSUMER} reads row +0x00 and the +0x08 entry array"],
        {"entry_array": {
            "offset": TAG10_ENTRY_OFFSET,
            "stride_bytes": TAG10_ENTRY_STRIDE,
            "max_entries": TAG10_ENTRY_COUNT,
            "terminator": "count_i16 == 0",
            "terminated_at_entry": stop_index,
            "decoded_entries": decoded_entries,
            "entry_weapon_id_offset": TAG10_ENTRY_WEAPON_ID_OFFSET,
            "entry_count_offset": TAG10_ENTRY_COUNT_OFFSET,
            "decoded_region_end_exclusive": TAG10_ENTRY_END},
         "row_index_window": {
            "field": "row_index_into_0x00B7ED28",
            "target_window_base_va": f"0x{TAG10_INDEX_WINDOW_BASE_VA:08X}",
            "target_stride_bytes": TAG10_INDEX_WINDOW_STRIDE,
            "target_window_bytes": TAG10_INDEX_WINDOW_BYTES,
            "index_scaling": (
                "MOV ESI,EAX / SHL ESI,0x4 / SUB ESI,EAX / SHL ESI,0x2 at "
                "0x006F748C..0x006F7493 => index*0x3C (proven; the earlier 0x50 "
                "reading of this scale was wrong)"),
            "identity_status": "consumer_window_base_established",
            "capacity_status": "UNKNOWN",
            "not_the_row_base": (
                f"0x{TAG10_INDEX_WINDOW_BASE_VA:08X} is a separate consumer window; "
                f"the tag-10 row base is 0x{TAG10_BASE_VA:08X} and the legacy "
                "cmbs_mechanism_portability.md 0x00B7ED20 aircraft address is neither "
                "this row base nor this window base. The field name keeps its "
                "historical 0x00B7ED28 token; the first window DWORD is read at "
                "0x00B7ED24"),
            },
         "source_image_weapon_domain": {
            "domain_va": f"0x{TAG10_WEAPON_IMAGE_BASE_VA:08X}",
            "stride_bytes": TAG10_WEAPON_IMAGE_STRIDE,
            "canonical_window_bytes": TAG10_WEAPON_IMAGE_WINDOW_BYTES,
            "observed_offsets": {
                "+0x00": "u32 discriminator, CMP 0x3 / JA switch at "
                         "0x006F717B..0x006F718A",
                "+0x04": "u32 flag compared with 1 at 0x006F71B8..0x006F71C1",
                f"+0x{TAG10_WEAPON_IMAGE_AMMO_INDEX_OFFSET:02X}":
                    "u32 CMBS Ammo row index, IMUL 0x6C at 0x006F728F",
                f"+0x{TAG10_WEAPON_IMAGE_FLOAT_OFFSET:02X}":
                    "f32 factor read at 0x006F739F",
            },
            "status": "source_image_bytes_read_runtime_writer_unknown"}})
    record["consumer_evidence"] = {
        TAG10_CONSUMER: [f"{EVIDENCE_LISTING}#0x006F7133",
                         f"{EVIDENCE_LISTING}#0x006F7157",
                         f"{EVIDENCE_LISTING}#0x006F7160",
                         f"{EVIDENCE_LISTING}#0x006F716D",
                         f"{EVIDENCE_LISTING}#0x006F7486",
                         f"{EVIDENCE_LISTING}#0x006F754F"],
        DISPATCH_FUNCTION: [f"{EVIDENCE_LISTING}#0x0072D971",
                            f"{EVIDENCE_LISTING}#0x0072D97A"],
    }
    return record


def _build_tag10_index_window_record(pe: MiniPE, index: int) -> Dict[str, Any]:
    """Builds one 0x00B7ED24 consumer-window record (0x0C of a 0x3C stride).

    The window is the three DWORDs FUN_006F70F0 addresses after scaling the
    tag-10 row's +0x00 value by 0x3C. It is a consumer window, not a proven
    physical table origin, and the consumer has no bound check on the index.
    """
    va = (TAG10_INDEX_WINDOW_BASE_VA
          + index * TAG10_INDEX_WINDOW_STRIDE)
    if va > 0xFFFFFFFF:
        raise SourceRangeNotFileBacked(
            f"index 0x{index:X} scales the 0x{TAG10_INDEX_WINDOW_BASE_VA:08X} "
            "window past the 32-bit address space")
    file_offset, raw = _read_va_range(pe, va, TAG10_INDEX_WINDOW_BYTES)

    fields = [
        _field_entry(
            raw, TAG10_INDEX_DISCRIMINATOR_OFFSET, 4, "u32",
            "window_discriminator", _u32(raw, TAG10_INDEX_DISCRIMINATOR_OFFSET),
            "VERIFIED",
            "DWORD compared with 3 at 0x006F7771 (CMP dword ptr "
            f"[ESI + 0x{TAG10_INDEX_WINDOW_BASE_VA:08X}],0x3) where ESI is the "
            "tag-10 row +0x00 value scaled by 0x3C. Equality selects the additive "
            "branch at 0x006F77AE/0x006F77BE. The comparison set the consumer "
            "handles is not a proven closed value domain, and no weapon-category "
            "name is assigned to a value"),
        _field_entry(
            raw, TAG10_INDEX_VALUE_A_OFFSET, 4, "i32",
            "window_value_a_i32", _i32(raw, TAG10_INDEX_VALUE_A_OFFSET), "VERIFIED",
            "DWORD loaded with MOVD XMM2,dword ptr "
            f"[ESI + 0x{TAG10_INDEX_WINDOW_BASE_VA + TAG10_INDEX_VALUE_A_OFFSET:08X}] "
            "at 0x006F754F and converted with CVTDQ2PS at 0x006F755A, so this is an "
            "integer converted to float and not a raw float field. The converted "
            "value enters the first five-point interpolation tree (keys "
            "240/300/360/900 in the saved decompilation), so the exact access and "
            "conversion are VERIFIED while the higher-level meaning stays INFERRED"),
        _field_entry(
            raw, TAG10_INDEX_VALUE_B_OFFSET, 4, "i32",
            "window_value_b_i32", _i32(raw, TAG10_INDEX_VALUE_B_OFFSET), "VERIFIED",
            "DWORD loaded with MOVD XMM1,dword ptr "
            f"[ESI + 0x{TAG10_INDEX_WINDOW_BASE_VA + TAG10_INDEX_VALUE_B_OFFSET:08X}] "
            "at 0x006F775E and converted with CVTDQ2PS at 0x006F7769, then passed to "
            "FUN_007542E0 at 0x006F776C. Again an integer conversion input, not a "
            "raw float"),
    ]
    accounting = _build_field_accounting(raw, fields, [])
    note = (
        f"CMBS support type_tag 10 index window {index} at 0x{va:08X}: the canonical "
        f"raw range is the 0x{TAG10_INDEX_WINDOW_BYTES:X}-byte consumer window of the "
        f"proven 0x{TAG10_INDEX_WINDOW_STRIDE:X} stride. The window is derived from "
        "the consumer's own address calculation, not from an assumed table origin, "
        f"and bytes +0x{TAG10_INDEX_WINDOW_BYTES:X}..+0x{TAG10_INDEX_WINDOW_STRIDE - 1:X} "
        "of the stride are never read by the captured consumer. No index bound check "
        "exists in the consumer (only the five-entry loop bound at 0x006F746A), so "
        "the native capacity stays UNKNOWN and this record is not a table row")
    record = _source_field_record(
        TAG10_INDEX_WINDOW_ENTITY_TYPE, index, va, file_offset, raw, accounting, note)
    record["identity_domain"] = TAG10_INDEX_WINDOW_IDENTITY_DOMAIN
    record["row_geometry"] = _row_geometry(
        TAG10_INDEX_WINDOW_IDENTITY_DOMAIN, TAG10_INDEX_WINDOW_BASE_VA,
        TAG10_INDEX_WINDOW_STRIDE, 0x00, TAG10_INDEX_WINDOW_BYTES,
        [TAG10_INDEX_DISCRIMINATOR_OFFSET, TAG10_INDEX_VALUE_A_OFFSET,
         TAG10_INDEX_VALUE_B_OFFSET],
        [f"{TAG10_CONSUMER} reads +0x00/+0x04/+0x08 of this window"],
        {"window_role": (
            "consumer window reached from the tag-10 row +0x00 value; it is not the "
            "tag-10 row table and it is not a proven physical table origin"),
         "capacity_status": "UNKNOWN",
         "bound_check": "none observed on the index"})
    record["consumer_evidence"] = {
        TAG10_CONSUMER: [f"{EVIDENCE_LISTING}#0x006F748C",
                         f"{EVIDENCE_LISTING}#0x006F748E",
                         f"{EVIDENCE_LISTING}#0x006F7491",
                         f"{EVIDENCE_LISTING}#0x006F7493",
                         f"{EVIDENCE_LISTING}#0x006F754F",
                         f"{EVIDENCE_LISTING}#0x006F755A",
                         f"{EVIDENCE_LISTING}#0x006F775E",
                         f"{EVIDENCE_LISTING}#0x006F7769",
                         f"{EVIDENCE_LISTING}#0x006F7771"],
    }
    return record


def _build_tag10_weapon_image_record(pe: MiniPE, weapon_id: int) -> Dict[str, Any]:
    """Builds one 0x00D617B4 source-image record (0x28 of a 0x50 stride).

    The four DWORD/f32 accesses FUN_006F70F0 makes are decoded; the rest of the
    0x28 consumer window stays an explicit UNKNOWN span inside the record, and
    bytes beyond it stay unread stride. The content is static image bytes: the
    runtime writer is UNKNOWN, so no runtime-final value is claimed. FUN_006F6EC0
    is an instruction-proven READER of the same id*0x50 grid; it writes no source
    byte and no new source field is added for it.
    """
    va = (TAG10_WEAPON_IMAGE_BASE_VA
          + weapon_id * TAG10_WEAPON_IMAGE_STRIDE)
    file_offset, raw = _read_va_range(pe, va, TAG10_WEAPON_IMAGE_WINDOW_BYTES)

    fields = [
        _field_entry(
            raw, TAG10_WEAPON_IMAGE_DISCRIMINATOR_OFFSET, 4, "u32",
            "image_discriminator",
            _u32(raw, TAG10_WEAPON_IMAGE_DISCRIMINATOR_OFFSET), "VERIFIED",
            "DWORD loaded at 0x006F717B (MOV EAX,dword ptr "
            f"[EDI + 0x{TAG10_WEAPON_IMAGE_BASE_VA:08X}]) where EDI is the weapon id "
            "multiplied by 0x50; CMP EAX,0x3 / JA at 0x006F7181/0x006F7184 then "
            "JMP dword ptr [EAX*0x4 + 0x006F7824] selects among four handled cases "
            "and the default path at 0x006F728F. The switch proves the handled case "
            "set {0,1,2,3}; it does not prove a closed native value domain"),
        _field_entry(
            raw, TAG10_WEAPON_IMAGE_FLAG_OFFSET, 4, "u32",
            "image_flag", _u32(raw, TAG10_WEAPON_IMAGE_FLAG_OFFSET), "VERIFIED",
            "DWORD loaded at 0x006F71B8 (MOV EAX,dword ptr "
            f"[EDI + 0x{TAG10_WEAPON_IMAGE_BASE_VA + TAG10_WEAPON_IMAGE_FLAG_OFFSET:08X}]) "
            "and compared with 1 at 0x006F71BE. It is consulted only on the "
            "discriminator==1 path; the per-value constants that follow are "
            "decompilation-derived and are not restated here as proven semantics"),
        _field_entry(
            raw, TAG10_WEAPON_IMAGE_AMMO_INDEX_OFFSET, 4, "u32",
            "source_image_ammo_index",
            _u32(raw, TAG10_WEAPON_IMAGE_AMMO_INDEX_OFFSET), "VERIFIED",
            "DWORD loaded at 0x006F728F (IMUL ESI,dword ptr "
            f"[EDI + 0x{TAG10_WEAPON_IMAGE_BASE_VA + TAG10_WEAPON_IMAGE_AMMO_INDEX_OFFSET:08X}],0x6C) "
            "and again at 0x006F7392, then used to reach the CMBS Ammo rows "
            "(0x006F7296 reads Ammo +0x14 at 0x00C04804). No bound check on this "
            "index is observed before the scale, so only values inside the emitted "
            "Ammo row domain are resolved; other values are reported as outside the "
            "source-image Ammo domain instead of being clamped. A value of 0 is "
            "resolved to the emitted Ammo row-0 sentinel because that is the row the "
            "arithmetic addresses; it is not read as a normal ammunition entry"),
        _field_entry(
            raw, TAG10_WEAPON_IMAGE_FLOAT_OFFSET, 4, "f32",
            "image_float_factor",
            _finite_float(_f32(raw, TAG10_WEAPON_IMAGE_FLOAT_OFFSET)), "VERIFIED",
            "float loaded at 0x006F739F (MOVSS XMM1,dword ptr "
            f"[EDI + 0x{TAG10_WEAPON_IMAGE_BASE_VA + TAG10_WEAPON_IMAGE_FLOAT_OFFSET:08X}]) "
            "and multiplied by DAT_00BAECC0 at 0x006F73A7. It is read as a raw float "
            "(MOVSS, not CVTDQ2PS); its meaning beyond that scaling is not "
            "established. FUN_006F6EC0 reads the same element float with "
            "MOVSS XMM0,dword ptr [ECX + "
            f"0x{TAG10_WEAPON_IMAGE_BASE_VA + TAG10_WEAPON_IMAGE_FLOAT_OFFSET:08X}] "
            "at 0x006F6F19 and divides it by DAT_00BF615C at 0x006F6F21 before use"),
    ]
    span_notes: List[Tuple[int, int, str]] = [
        (TAG10_WEAPON_IMAGE_FLAG_OFFSET + 4, TAG10_WEAPON_IMAGE_AMMO_INDEX_OFFSET,
         "no captured consumer in FUN_006F70F0 addresses these bytes of the 0x28 "
         "window; they are preserved raw and their semantics stay UNKNOWN"),
        (TAG10_WEAPON_IMAGE_AMMO_INDEX_OFFSET + 4, TAG10_WEAPON_IMAGE_FLOAT_OFFSET,
         "no captured consumer in FUN_006F70F0 addresses these bytes of the 0x28 "
         "window; they are preserved raw and their semantics stay UNKNOWN"),
    ]
    accounting = _build_field_accounting(raw, fields, span_notes)
    note = (
        f"CMBS support type_tag 10 source-image weapon record {weapon_id} at "
        f"0x{va:08X}. The canonical raw range is the 0x"
        f"{TAG10_WEAPON_IMAGE_WINDOW_BYTES:X}-byte consumer window of the proven "
        f"0x{TAG10_WEAPON_IMAGE_STRIDE:X} stride. These are file-backed bytes of the "
        "analyzed static image, not runtime-final values: the writer that populates "
        "this domain at run time is UNKNOWN, a nonzero stored dword does not prove "
        "that no writer exists, and no runtime readiness is claimed. The weapon id "
        "identifies this source-image record only; no weapon-category identity is "
        "inferred from the discriminator, the flag or the float")
    record = _source_field_record(
        TAG10_WEAPON_IMAGE_ENTITY_TYPE, weapon_id, va, file_offset, raw,
        accounting, note)
    record["identity_domain"] = TAG10_WEAPON_IMAGE_IDENTITY_DOMAIN
    record["row_geometry"] = _row_geometry(
        TAG10_WEAPON_IMAGE_IDENTITY_DOMAIN, TAG10_WEAPON_IMAGE_BASE_VA,
        TAG10_WEAPON_IMAGE_STRIDE, 0x00, TAG10_WEAPON_IMAGE_WINDOW_BYTES,
        [TAG10_WEAPON_IMAGE_DISCRIMINATOR_OFFSET,
         TAG10_WEAPON_IMAGE_FLAG_OFFSET,
         TAG10_WEAPON_IMAGE_AMMO_INDEX_OFFSET,
         TAG10_WEAPON_IMAGE_FLOAT_OFFSET],
        [f"{TAG10_CONSUMER} reads +0x00/+0x04/+0x18/+0x24 of this domain",
         "FUN_006F6EC0 reads +0x18/+0x24 on the same id*0x50 grid; it performs no "
         "source write"],
        {"domain_role": (
            "file-backed source-image content reached from a tag-10 entry weapon id; "
            "the runtime writer and the runtime-final values stay UNKNOWN"),
         "capacity_status": "UNKNOWN",
         "ammo_identity_field": "source_image_ammo_index",
         "runtime_object_relation": {
             "reader_function": "FUN_006F6EC0",
             "reader_status": (
                 "instruction-proven reader of this domain: the loop counter EAX at "
                 "0x006F6EFE (CMP [0x00D62AB8],0x2A / JGE) is multiplied by 0x50 "
                 "(LEA ECX,[EAX + EAX*0x4] 0x006F6F10 / SHL ECX,0x4 0x006F6F13), so "
                 "ECX is a weapon_id*0x50 element product exactly like the tag-10 "
                 "consumer's EDI"),
             "source_reads": [
                 f"+0x{TAG10_WEAPON_IMAGE_FLOAT_OFFSET:02X} MOVSS XMM0,dword ptr "
                 "[ECX + 0x00D617D8] at 0x006F6F19, divided by DAT_00BF615C at "
                 "0x006F6F21 (DIVSS), saved to [EBP + -0x1c] at 0x006F6F30",
                 f"+0x{TAG10_WEAPON_IMAGE_AMMO_INDEX_OFFSET:02X} IMUL EAX,dword ptr "
                 "[ECX + 0x00D617CC],0x6C at 0x006F6F29 => Ammo row product "
                 "0x00C047F0 + ammo_index*0x6C; 0x006F6F38 reads Ammo +0x38 "
                 "(0x00C04828) and 0x006F7054/0x006F705C/0x006F7064/0x006F706C "
                 "read Ammo +0x40/+0x1C/+0x28/+0x30 of the same row",
                 "no instruction in FUN_006F6EC0 stores into 0x00D617B4 + element "
                 "+ +0x00..+0x27; its source accesses are loads only"],
             "heap_object_construction": {
                 "allocation": (
                     "PUSH 0x10 / CALL 0x0095A8D4 at 0x006F6F70/0x006F6F72 (16-byte "
                     "object) or PUSH 0x138 / CALL 0x0095A8D4 at 0x006F7006/"
                     "0x006F700B; 0x0095A8D4 is a CRT heap-allocating operator "
                     "new-style helper (JMP chain to 0x0095C0D0/0x0095C17E)"),
                 "object_init": (
                     "PUSH 0x4FBFD0 at 0x006F7018, MOV dword ptr [EDI],"
                     "0xB9BFE4 at 0x006F7031, then PUSH 0xC / 0x19 / element-stride "
                     "args with CALL 0x0095ACA0 at 0x006F703A: 0x0095ACA0 is a CRT "
                     "element-construction loop (RET 0x14, CALL [EBP + 0x14] per "
                     "element advancing the base by the stride argument), so 25 "
                     "12-byte sub-objects are CONSTRUCTED in the fresh heap object "
                     "and nothing is copied from the source image"),
                 "pointer_store": (
                     "MOV dword ptr [EAX + 0x00D617FC],EDI at 0x006F70BB where EAX "
                     "is the current element's offset product restored from "
                     "[EBP + -0x20] at 0x006F70B8: 0x00D617FC - 0x00D617B4 = 0x48, "
                     "so this stores the object pointer into the CURRENT element's "
                     "+0x48 pointer slot, outside this record's 0x28 window and "
                     "outside the +0x18/+0x24 field coordinates"),
                 "relation_summary": (
                     "the runtime chain is: source element (+0x18/+0x24) -> CMBS "
                     "Ammo row (+0x38/+0x40/+0x1C/+0x28/+0x30) -> fresh heap object "
                     "-> element +0x48 pointer slot. The heap object and the +0x48 "
                     "slots are runtime cache state; this record keeps emitting "
                     "only the four proved static source fields and adds no new "
                     "field for the object or the pointer slot"),
                 "ammo_row_offset_evidence": {
                     "+0x38": "0x006F6F38 MOV EAX,dword ptr [EAX + 0x00C04828]",
                     "+0x40": "0x006F7054 MOVSS XMM3,dword ptr [EAX + 0x00C04830]",
                     "+0x1C": "0x006F705C MOVSS XMM1,dword ptr [EAX + 0x00C0480C]",
                     "+0x28": "0x006F7064 MOVSS XMM2,dword ptr [EAX + 0x00C04818]",
                     "+0x30": "0x006F706C MOV ECX,dword ptr [EAX + 0x00C04820]",
                     "+0x14": "0x006F7296 reads 0x00C04804 via the tag-10 consumer",
                 },
             },
         }})
    record["consumer_evidence"] = {
        TAG10_CONSUMER: [f"{EVIDENCE_LISTING}#0x006F7175",
                         f"{EVIDENCE_LISTING}#0x006F7178",
                         f"{EVIDENCE_LISTING}#0x006F717B",
                         f"{EVIDENCE_LISTING}#0x006F7181",
                         f"{EVIDENCE_LISTING}#0x006F71B8",
                         f"{EVIDENCE_LISTING}#0x006F728F",
                         f"{EVIDENCE_LISTING}#0x006F7296",
                         f"{EVIDENCE_LISTING}#0x006F7392",
                         f"{EVIDENCE_LISTING}#0x006F739F"],
        "runtime_reader_FUN_006F6EC0": [
            "live read-only Ghidra disassembly of FUN_006f6ec0: 0x006F6EFE CMP "
            "[0x00D62AB8],0x2A / JGE loop guard; 0x006F6F10 LEA ECX,[EAX+EAX*0x4]; "
            "0x006F6F13 SHL ECX,0x4 (element*0x50 product); 0x006F6F19 MOVSS "
            "XMM0,[ECX + 0x00D617D8]; 0x006F6F21 DIVSS XMM0,[0x00BF615C]; "
            "0x006F6F29 IMUL EAX,[ECX + 0x00D617CC],0x6C; 0x006F6F30 MOVSS [EBP + "
            "-0x1c],XMM0 (element float saved); 0x006F6F38 MOV EAX,[EAX + "
            "0x00C04828] (Ammo +0x38); 0x006F6F3E..0x006F6F4F SHL 0x4 / SUB / SHL "
            "0x5 / ADD 0xAF2470 chain selecting the 0xA9C07C-keyed branch object; "
            "0x006F6F70 PUSH 0x10 / CALL 0x0095A8D4; 0x006F7006 PUSH 0x138 / CALL "
            "0x0095A8D4; 0x006F7018 PUSH 0x4FBFD0; 0x006F7031 MOV [EDI],0xB9BFE4; "
            "0x006F7018..0x006F702E PUSH 0xC/0x19/0x494B20/0x4FBFD0; 0x006F703A "
            "CALL 0x0095ACA0 (element-construction loop); 0x006F7054/0x006F705C/"
            "0x006F7064/0x006F706C Ammo +0x40/+0x1C/+0x28/+0x30 reads; 0x006F70B0 "
            "CALL 0x0066FBC0; 0x006F70B8 MOV EAX,[EBP + -0x20]; 0x006F70BB MOV "
            "[EAX + 0x00D617FC],EDI (current element +0x48 pointer slot); "
            "0x006F70C6 INC [0x00D62AB8]"],
    }
    return record


# ---------------------------------------------------------------------------
# type_tag 10 full-row readers (aircraft / air-support family)
# ---------------------------------------------------------------------------

def tag10_row_va(source_id: int) -> int:
    """The source aircraft-row address of one type_tag 10 child id."""
    if type(source_id) is not int or not 0 <= source_id < TAG10_ROW_COUNT:
        raise ValueError(
            f"type_tag 10 source id {source_id!r} is outside the 32-row source window "
            f"0..{TAG10_ROW_COUNT - 1}")
    return TAG10_ROW_BASE_VA + source_id * TAG10_ROW_STRIDE


def tag10_window_row_va(index: int) -> int:
    """The source parameter-window RECORD address (field base = record + 0x04)."""
    if type(index) is not int or not 0 <= index < TAG10_WINDOW_ROW_COUNT:
        raise ValueError(
            f"type_tag 10 window index {index!r} is outside the 23-row window "
            f"0..{TAG10_WINDOW_ROW_COUNT - 1}")
    return TAG10_WINDOW_RECORD_BASE_VA + index * TAG10_WINDOW_ROW_STRIDE


def tag10_weapon_row_va(weapon_id: int) -> int:
    """The source 0x50-stride weapon row address of one entry weapon id."""
    if type(weapon_id) is not int or weapon_id < 0:
        raise ValueError(f"type_tag 10 weapon id {weapon_id!r} is not a non-negative integer")
    return TAG10_WEAPON_ROW_BASE_VA + weapon_id * TAG10_WEAPON_ROW_STRIDE


def read_tag10_aircraft_row(pe: MiniPE, source_id: int) -> Dict[str, Any]:
    """Read one complete source aircraft row (header, five entries, +0x44 structure).

    The row index is the formation child's fid.  Only coordinates that a
    captured source consumer or the field-shifted host sibling addresses are
    named; the remaining bytes are returned verbatim as ``tail_hex`` and are
    not given a meaning.
    """
    va = tag10_row_va(source_id)
    file_offset, raw = _read_va_range(pe, va, TAG10_PURPOSE_STRUCTURE_OFFSET
                                      + TAG10_PURPOSE_STRUCTURE_BYTES)
    window_index = _u32(raw, 0x00)
    purpose = _u32(raw, TAG10_PURPOSE_OFFSET)
    entries: List[Dict[str, Any]] = []
    stop_index: Optional[int] = None
    for slot in range(TAG10_ENTRY_COUNT):
        offset = TAG10_ENTRY_OFFSET + slot * TAG10_ENTRY_STRIDE
        count = _i16(raw, offset + TAG10_ENTRY_COUNT_OFFSET)
        if count == 0:
            stop_index = slot
            entries.append({
                "slot_index": slot,
                "terminator": True,
                "weapon_id": _u32(raw, offset + TAG10_ENTRY_WEAPON_ID_OFFSET),
                "count_i16": count,
                "entry_hex": raw[offset:offset + TAG10_ENTRY_STRIDE].hex(),
            })
            break
        entries.append({
            "slot_index": slot,
            "terminator": False,
            "weapon_id": _u32(raw, offset + TAG10_ENTRY_WEAPON_ID_OFFSET),
            "count_i16": count,
            "entry_hex": raw[offset:offset + TAG10_ENTRY_STRIDE].hex(),
        })
    structure = raw[TAG10_PURPOSE_STRUCTURE_OFFSET:
                    TAG10_PURPOSE_STRUCTURE_OFFSET + TAG10_PURPOSE_STRUCTURE_BYTES]
    return {
        "source_id": source_id,
        "identity_domain": TAG10_IDENTITY_DOMAIN,
        "row_va": f"0x{va:08X}",
        "row_file_offset": file_offset,
        "window_index": window_index,
        "purpose": purpose,
        "entries": entries,
        "terminated_at_entry": stop_index,
        "purpose_structure_hex": structure.hex(),
        "purpose_structure_u32": [_u32(structure, offset)
                                  for offset in range(0, len(structure), 4)],
        "row_window_hex": raw.hex(),
        "row_window_bytes": len(raw),
        "field_sources": {
            "window_index": "row +0x00; FUN_006F70F0 0x006F7486",
            "purpose": ("row +0x04; 0x006F100A MOV EAX,dword ptr [EAX + 0xB7F3DC]; "
                        "host sibling FUN_006E8AC0 reads row +0x0C"),
            "entries": ("row +0x08 + slot*0x0C; FUN_006F70F0 0x006F7160/0x006F716D "
                        "(count WORD then weapon-id DWORD); 0x0072EFB0 reads all five "
                        "counts at +0x0C/+0x18/+0x24/+0x30/+0x3C"),
            "purpose_structure": ("row +0x44; 0x005D082F ADD ECX,0xB7F41C; host "
                                  "sibling 0x005CA439 ADD ESI,0xB74ABC (row +0x48)"),
        },
    }


def read_tag10_window_row(pe: MiniPE, index: int) -> Dict[str, Any]:
    """Read one source parameter-window PHYSICAL record (0x3C at 0xB7ED10 + i*0x3C).

    The record is +0x00 row ordinal, +0x04..+0x3B window fields.  The captured
    consumers address the field base 0xB7ED14 (= record +0x04), so the field
    bytes are exposed as ``fields_hex`` at field-relative offsets and the old
    0x3C ``raw_hex`` field-base view is retained as evidence.  Its last dword
    (+0x38) is the NEXT record's +0x00 ordinal, not a current-row field; it is
    reported separately as ``next_record_ordinal`` and is never converted.

    The host sibling has the same layout at 0xB74350 (field base 0xB74354).
    """
    va = tag10_window_row_va(index)
    file_offset, record = _read_va_range(pe, va, TAG10_WINDOW_ROW_BYTES)
    fields = record[TAG10_WINDOW_FIELD_OFFSET:]
    if len(fields) != TAG10_WINDOW_FIELD_BYTES:
        raise SourceRangeNotFileBacked(
            f"source window record {index} at 0x{va:08X} yielded "
            f"{len(fields)} field bytes, not {TAG10_WINDOW_FIELD_BYTES}")
    field_view_va = va + TAG10_WINDOW_FIELD_OFFSET
    field_view_offset, raw = _read_va_range(
        pe, field_view_va, TAG10_WINDOW_ROW_BYTES)
    try:
        _, next_bytes = _read_va_range(
            pe, va + TAG10_WINDOW_ROW_STRIDE, 4)
        next_record_ordinal: Optional[int] = struct.unpack("<I", next_bytes)[0]
    except (ValueError, SourceRangeNotFileBacked):
        next_record_ordinal = None
    record_ordinal = _u32(record, TAG10_WINDOW_RECORD_ORDINAL_OFFSET)
    token = raw[TAG10_WINDOW_TOKEN_OFFSET:].split(b"\x00")[0]
    return {
        "source_window_index": index,
        "identity_domain": TAG10_INDEX_WINDOW_IDENTITY_DOMAIN,
        "row_va": f"0x{va:08X}",
        "row_file_offset": file_offset,
        "record_ordinal": record_ordinal,
        "record_ordinal_matches_index": record_ordinal == index,
        "record_ordinal_offset": TAG10_WINDOW_RECORD_ORDINAL_OFFSET,
        "field_base_va": f"0x{field_view_va:08X}",
        "field_offset": TAG10_WINDOW_FIELD_OFFSET,
        "fields_hex": bytes(fields).hex(),
        "raw_hex": raw.hex(),
        "field_view_file_offset": field_view_offset,
        "next_record_ordinal": next_record_ordinal,
        "name_indices": {f"0x{offset:02X}": _u32(fields, offset)
                         for offset in TAG10_WINDOW_NAME_OFFSETS},
        "purpose_index": _u32(fields, TAG10_WINDOW_PURPOSE_OFFSET),
        "discriminator": _u32(fields, TAG10_WINDOW_DISCRIMINATOR_OFFSET),
        "value_a_i32": _i32(fields, TAG10_WINDOW_VALUE_A_OFFSET),
        "value_b_i32": _i32(fields, TAG10_WINDOW_VALUE_B_OFFSET),
        "float_factor": _finite_float(_f32(fields, TAG10_WINDOW_FLOAT_OFFSET)),
        "int_value": _u32(fields, TAG10_WINDOW_INT_OFFSET),
        "gate_byte": fields[TAG10_WINDOW_GATE_OFFSET],
        "token": token.decode("latin-1"),
        "field_sources": {
            "record_prefix": ("record +0x00 is the row ordinal on all 23 rows; the "
                              "field-base view's +0x38 is the NEXT record's +0x00 "
                              "ordinal (row 22 reads the following table's ordinal "
                              "at 0xB7F274), not a field"),
            "name_indices": ("field +0x00: FUN_006F09F0 0x006F0A20 reads "
                             "&DAT_00B7ED14 + index*0x3C; host FUN_006E84B0 reads "
                             "the same field +0x00"),
            "+0x04/+0x08": "host FUN_006E85D0 reads the same two name ordinals",
            "+0x0C": ("host FUN_006E8700 reads +0x0C*2 as the pair index into the "
                      "'aircraft purpose' names"),
            "+0x10": "FUN_006F70F0 0x006F7771 compares the discriminator with 3",
            "+0x14/+0x18": ("FUN_006F70F0 0x006F754F/0x006F775E MOVD+CVTDQ2PS; "
                            "host FUN_006EE970 the same offsets"),
            "+0x1C": "FUN_006F1450 reads window +0x20; host reads +0x1C as MOVSS",
            "+0x20": "FUN_006F1450 0x006F146B region reads window +0x20",
            "+0x24/+0x25": ("host FUN_006E9E90/FUN_006EA1B0 read the byte at +0x24 "
                            "and FUN_006E89D0 NUL-scans the token at +0x25"),
        },
    }


def read_tag10_weapon_row(pe: MiniPE, weapon_id: int) -> Dict[str, Any]:
    """Read one source 0x50-stride weapon row reached from a tag-10 entry id.

    The source row base is 0xD617B0: 0x006F5490/0x006F5FA0 add 0xD617B0, while
    the captured consumer coordinates are row +0x04 (discriminator), +0x08
    (flag), +0x1C (Ammo index) and +0x28 (f32).  The host sibling row base is
    0xE3ECE0 with the same +0x04/+0x08/+0x1C coordinates and its f32 at +0x3C;
    the remaining fields sit at the same offsets in both rows.
    """
    va = tag10_weapon_row_va(weapon_id)
    file_offset, raw = _read_va_range(pe, va, TAG10_WEAPON_ROW_BYTES)
    fields = {
        f"0x{offset:02X}": _u32(raw, offset)
        for offset in range(0, TAG10_WEAPON_ROW_BYTES, 4)}
    return {
        "source_weapon_id": weapon_id,
        "identity_domain": "CMBS_0x00D617B0_source_weapon_row_stride_0x50",
        "row_va": f"0x{va:08X}",
        "row_file_offset": file_offset,
        "raw_hex": raw.hex(),
        "discriminator": _u32(raw, TAG10_WEAPON_DISCRIMINATOR_OFFSET),
        "flag": _u32(raw, TAG10_WEAPON_FLAG_OFFSET),
        "ammo_index": _u32(raw, TAG10_WEAPON_AMMO_INDEX_OFFSET),
        "float_factor": _finite_float(_f32(raw, TAG10_WEAPON_FLOAT_OFFSET)),
        "u32_fields": fields,
        "field_sources": {
            "+0x04": "FUN_006F70F0 0x006F717B MOV EAX,[EDI + 0xD617B4]",
            "+0x08": "FUN_006F70F0 0x006F71B8 MOV EAX,[EDI + 0xD617B8]",
            "+0x1C": ("FUN_006F70F0 0x006F728F IMUL ESI,[EDI + 0xD617CC],0x6C "
                      "=> CMBS Ammo row index"),
            "+0x28": ("FUN_006F70F0 0x006F739F MOVSS XMM1,[EDI + 0xD617D8] then "
                      "0x006F73A7 MULSS [0x00BAECC0]"),
            "other": ("FUN_006F6EC0 is a read-only sibling consumer of the same "
                      "0xD617B0 + id*0x50 grid; no source store was captured"),
        },
    }


# ---------------------------------------------------------------------------
# Metadata blocks
# ---------------------------------------------------------------------------

def _identity_metadata() -> Dict[str, Any]:
    """Describes every emitted identity domain without claiming a capacity."""
    domains: Dict[str, Any] = {
        TAG7_ENTITY_TYPE: {
            "identity_domain": TAG7_IDENTITY_DOMAIN,
            "row_base_va": f"0x{TAG7_BASE_VA:08X}",
            "row_stride_bytes": TAG7_ROW_STRIDE,
            "row_va_expression": "0x00B5E140 + type_tag_7_index * 0x18",
            "canonical_raw_bytes": TAG7_CONSUMER_WINDOW_BYTES,
            "captured_window": {"offset": 0x00, "bytes": TAG7_CONSUMER_WINDOW_BYTES,
                                "kind": "consumer_window"},
            "read_offsets": list(TAG7_READ_OFFSETS),
            "unread_within_stride": [[TAG7_CONSUMER_WINDOW_BYTES, TAG7_ROW_STRIDE]],
            "count_scope": "referenced_indices",
            "native_capacity_status": "KNOWN_TABLE_EXTENT",
            "table_slots": TAG7_TABLE_SLOTS,
            "table_extent_evidence": (
                f"{DISPATCH_FUNCTION} case 8 uses 0x{TAG7_NEXT_TABLE_VA:08X} as "
                "its operand base, so the 0x18-stride type_tag 7 rows end at "
                "0x00B5E1B8 and the table holds slots 0..4"),
            "consumers": [f"{TAG7_CONSUMER} (+0x00/+0x04/+0x08)",
                          f"{DISPATCH_FUNCTION} case 7 (+0x0C)"],
            "semantics_note": (
                "FUN_00631980 scales +0x00 and +0x04 by a randomised caller "
                "factor and copies +0x08 unchanged; the consumer-side meaning of "
                "the stored object fields (+0xC0/+0xC4/+0xC8) is not established, "
                "and +0x0C is a value, not an index. +0x10/+0x14 have no xref"),
        },
        TAG8_ENTITY_TYPE: {
            "identity_domain": TAG8_IDENTITY_DOMAIN,
            "row_base_va": f"0x{TAG8_BASE_VA:08X}",
            "row_stride_bytes": TAG8_ROW_STRIDE,
            "row_va_expression": "0x00B5E1C0 + type_tag_8_index * 0x14",
            "canonical_raw_bytes": TAG8_CONSUMER_WINDOW_BYTES,
            "captured_window": {"offset": 0x00, "bytes": TAG8_CONSUMER_WINDOW_BYTES,
                                "kind": "single_evidenced_dword"},
            "read_offsets": [0x00],
            "unread_within_stride": [[0x04, TAG8_ROW_STRIDE]],
            "count_scope": "referenced_indices",
            "native_capacity_status": "UNKNOWN",
            "consumers": [f"{DISPATCH_FUNCTION} case 8"],
            "semantics_note": (
                "only the purchase-value DWORD is evidenced; the remaining 0x10 "
                "stride bytes have no captured consumer and are not a decoded record"),
        },
        TAG9_SELECTOR_ENTITY_TYPE: {
            "identity_domain": TAG9_SELECTOR_IDENTITY_DOMAIN,
            "row_base_va": f"0x{TAG9_SELECTOR_BASE_VA:08X}",
            "row_stride_bytes": TAG9_SELECTOR_ROW_STRIDE,
            "row_va_expression": "0x00B81ED8 + type_tag_9_index * 0x14",
            "canonical_raw_bytes": TAG9_SELECTOR_WINDOW_BYTES,
            "captured_window": {"offset": 0x00, "bytes": TAG9_SELECTOR_WINDOW_BYTES,
                                "kind": "consumer_window"},
            "read_offsets": [0x00, 0x04, 0x08],
            "unread_within_stride": [[TAG9_SELECTOR_WINDOW_BYTES,
                                      TAG9_SELECTOR_ROW_STRIDE]],
            "count_scope": "referenced_indices",
            "native_capacity_status": "UNKNOWN",
            "consumers": [f"{DISPATCH_FUNCTION} case 9", TAG9_PAYLOAD_CONSUMER],
            "followed_reference": {
                "field": "payload_index",
                "target_domain": TAG9_PAYLOAD_ENTITY_TYPE,
                "hops": 1},
        },
        TAG9_PAYLOAD_ENTITY_TYPE: {
            "identity_domain": TAG9_PAYLOAD_IDENTITY_DOMAIN,
            "row_base_va": f"0x{TAG9_PAYLOAD_BASE_VA:08X}",
            "row_stride_bytes": TAG9_PAYLOAD_ROW_STRIDE,
            "row_va_expression": "0x00B82220 + payload_index * 0x188",
            "canonical_raw_bytes": TAG9_PAYLOAD_WINDOW_BYTES,
            "captured_window": {"offset": 0x00, "bytes": TAG9_PAYLOAD_WINDOW_BYTES,
                                "kind": "full_row"},
            "read_offsets": [TAG9_PAYLOAD_SELF_KEY_OFFSET,
                             *TAG9_PAYLOAD_NAME_INDEX_OFFSETS,
                             TAG9_PAYLOAD_PARAMETER_INDEX_OFFSET,
                             *TAG9_PAYLOAD_RAW_FIELD_OFFSETS,
                             TAG9_PAYLOAD_STRING_OFFSET,
                             *[TAG9_PAYLOAD_PAIR_OFFSET
                               + slot * TAG9_PAYLOAD_PAIR_STRIDE
                               for slot in range(TAG9_PAYLOAD_PAIR_COUNT)]],
            "unread_within_stride": [
                [0x00, TAG9_PAYLOAD_SELF_KEY_OFFSET]],
            "unread_within_stride_note": (
                "the +0x5C string region is conditional: an in-row NUL bounds the "
                "emitted token through that NUL, while the native consumer's scan "
                "has no row bound. Per-record trailing ranges and token state are "
                "in row_geometry.string_token and "
                "row_geometry.unread_ranges_in_row"),
            "count_scope": "referenced_payload_indices_deduplicated",
            "native_capacity_status": "UNKNOWN",
            "consumers": [TAG9_PAYLOAD_CONSUMER, TAG9_STREAM_CONSTRUCTOR,
                          TAG9_STRING_FORMATTER,
                          f"{TAG9_PAYLOAD_READER} (receives this only; reads no "
                          "payload byte)"],
            "verified_scalar_reads": {
                "observed_self_key_u32": {
                    "offset": TAG9_PAYLOAD_SELF_KEY_OFFSET,
                    "consumer": TAG9_STREAM_CONSTRUCTOR,
                    "identity": "UNKNOWN; row self-key compared against a 16-bit "
                                "stream value, no external FK"},
                "runtime_name_index_i32": {
                    "offsets": list(TAG9_PAYLOAD_NAME_INDEX_OFFSETS),
                    "consumer": TAG9_STRING_FORMATTER,
                    "identity": "UNKNOWN; runtime \"name\" container index only, no "
                                "source Name/model/descriptor FK"},
                "parameter_index_raw_u32": {
                    "offset": TAG9_PAYLOAD_PARAMETER_INDEX_OFFSET,
                    "consumer": TAG9_PAYLOAD_CONSUMER,
                    "identity": "UNKNOWN; raw 32-bit index shifted by 0x5 into the "
                                f"0x{TAG9_PARAMETER_WINDOW_BASE_VA:08X} window"},
                "expanded_scalar_offsets": {
                    "offsets": list(TAG9_PAYLOAD_RAW_FIELD_OFFSETS),
                    "types": {
                        "0x18": "raw u32; signedness UNKNOWN",
                        "0x1C": "f32",
                        "0x20": "f32",
                        "0x24": "f32",
                        "0x28": "i32",
                        "0x2C": "raw u32; signedness UNKNOWN",
                        "0x30": "i32"},
                    "identity": "UNKNOWN; raw coordinates only, no FK or count",
                    "non_finite_policy": (
                        "raw IEEE bits remain in raw_hex; a non-finite f32 decodes "
                        "as null rather than a JSON number")},
                "string_token": {
                    "offset": TAG9_PAYLOAD_STRING_OFFSET,
                    "consumer": TAG9_PAYLOAD_STRING_CONSUMER,
                    "identity": (
                        "UNKNOWN; NUL-scanned token only, no model/Name/asset FK"),
                    "native_bound": (
                        "UNKNOWN; the consumer scans until NUL with no row bound")},
            },
            "followed_reference": {
                "field": "parameter_index_raw_u32",
                "target_domain": TAG9_PARAMETER_WINDOW_ENTITY_TYPE,
                "target_window_base_va": (
                    f"0x{TAG9_PARAMETER_WINDOW_BASE_VA:08X}"),
                "target_stride_bytes": TAG9_PARAMETER_WINDOW_STRIDE,
                "hops": 1},
            "semantics_note": (
                "one record per payload index, shared by every referencing selector; "
                "ownership stays on the selector records. Every decoded scalar other "
                "than the Ammo pair ids keeps an UNKNOWN external identity; the "
                "+0x5C text is a NUL-scanned token, not a model/Name/asset name"),
        },
        TAG9_PARAMETER_WINDOW_ENTITY_TYPE: {
            "identity_domain": TAG9_PARAMETER_WINDOW_IDENTITY_DOMAIN,
            "row_base_va": f"0x{TAG9_PARAMETER_WINDOW_BASE_VA:08X}",
            "row_stride_bytes": TAG9_PARAMETER_WINDOW_STRIDE,
            "row_va_expression": (
                f"0x{TAG9_PARAMETER_WINDOW_BASE_VA:08X} + index * "
                f"0x{TAG9_PARAMETER_WINDOW_STRIDE:X}"),
            "canonical_raw_bytes": TAG9_PARAMETER_WINDOW_BYTES,
            "captured_window": {"offset": 0x00,
                                "bytes": TAG9_PARAMETER_WINDOW_BYTES,
                                "kind": "consumer_window"},
            "read_offsets": [0x00],
            "unread_within_stride": [[TAG9_PARAMETER_WINDOW_BYTES,
                                      TAG9_PARAMETER_WINDOW_STRIDE]],
            "count_scope": "referenced_parameter_indices_deduplicated",
            "count_semantics": (
                "one record per distinct payload +0x14 value in this call; neither "
                "a table capacity nor a physical first row is established"),
            "native_capacity_status": "UNKNOWN",
            "consumers": [
                f"{TAG9_PAYLOAD_CONSUMER} reads +0x00 at 0x006ED4D0",
                "the same 0x20-scaled index expression is also read at the "
                "neighboring constants 0xB7EB8C/0xB7EB90/0xB7EB94/0xB7EB98/"
                "0xB7EB9C/0xB7EBA4/0xB7EBA5 by FUN_006EEFD0, FUN_006EFDC0, "
                "FUN_006E90B0, FUN_006EAC70, FUN_006E8C10 and the site at "
                "0x006EF80A"],
            "field": {"name": "parameter_value_i32", "offset": 0x00,
                      "width": TAG9_PARAMETER_WINDOW_BYTES, "encoding": "i32"},
            "address_basis": (
                "payload +0x14 -> SHL 0x5 -> 0x00B7EBA0 + index*0x20 "
                "(0x006ED4CA/0x006ED4CD/0x006ED4D0). The exact address 0x00B7EBA0 "
                "has one xref (0x006ED4D0), but neighboring constants of the same "
                "0x20-scaled expression are read by other consumers, so no "
                "single-instruction exclusivity identifies this table"),
            "index_domain": (
                "the source DWORD is kept as a raw 32-bit bit pattern because no "
                "comparison, mask or clamp constrains it; its signedness is "
                "UNKNOWN. The CVTDQ2PS at 0x006ED4DD converts the destination DWORD, "
                "so only the destination element is a proven signed i32"),
            "zero_index_status": (
                "index 0 is a legitimate source operand and reads the first window "
                "at 0x00B7EBA0; no zero guard is observed at the captured site or "
                "in the captured sequence between the load and the scaled read "
                "(no exhaustive control-flow claim), and the FUN_005148C0 "
                "1..0x239 Ammo id guard is a different domain"),
            "neighbor_consumer_constants": {
                "physical_element_base": "UNKNOWN",
                "emitted_as": (
                    f"instruction-proven {TAG9_PARAMETER_READ_SET_ENTITY_TYPE} "
                    "records; see that identity domain"),
                "reads": [
                    {"constant_va": f"0x{item['constant_va']:08X}",
                     "delta_from_canonical": item["delta_from_canonical"],
                     "width": item["width"],
                     "type": item["type"]}
                    for item in TAG9_PARAMETER_NEIGHBOR_READS]},
            "wrap_policy": (
                "the native shift and base addition are 32-bit. An index whose "
                "non-wrapping 0x00B7EBA0 + index*0x20 exceeds the 32-bit address "
                "space is reported as unresolved with its raw value preserved; it "
                "is never silently wrapped, clamped or counted as a capacity"),
            "runtime_status": (
                "file-backed static image content; the runtime writer is UNKNOWN and "
                "no runtime-final value is claimed"),
        },
        TAG9_PARAMETER_READ_SET_ENTITY_TYPE: {
            "identity_domain": TAG9_PARAMETER_READ_SET_IDENTITY_DOMAIN,
            "row_base_va": f"0x{TAG9_READ_SET_LOW_VA:08X}",
            "row_stride_bytes": TAG9_PARAMETER_WINDOW_STRIDE,
            "row_va_expression": (
                f"0x{TAG9_READ_SET_LOW_VA:08X} + index * "
                f"0x{TAG9_PARAMETER_WINDOW_STRIDE:X}"),
            "canonical_raw_bytes": TAG9_READ_SET_WINDOW_BYTES,
            "captured_window": {"offset": 0x00,
                                "bytes": TAG9_READ_SET_WINDOW_BYTES,
                                "kind": "read_set_bounding_window"},
            "read_offsets": [
                item["constant_va"] - TAG9_READ_SET_LOW_VA
                for item in TAG9_PARAMETER_READ_SET_READS],
            "unread_within_stride": [
                [TAG9_READ_SET_WINDOW_BYTES,
                 TAG9_PARAMETER_WINDOW_STRIDE]],
            "count_scope": "referenced_parameter_indices_deduplicated",
            "count_semantics": (
                "one record per distinct payload +0x14 value whose canonical "
                "0x00B7EBA0 window was emitted; a read-set bounding window, "
                "not an element record and not a capacity"),
            "record_kind": (
                "the window is the span the eight instruction-proven read "
                "points of the same 0x20-scaled index expression cover for "
                "one index value. The constants are encoded directly into "
                "the instructions and 0x00B7EBA0 - 0x00B7EB8C = 0x14 is not "
                "a multiple of the 0x20 stride, so the stride-aligned "
                "element anchor, per-index element membership, physical "
                "base, element count and writer stay UNKNOWN; no element "
                "geometry is asserted"),
            "native_capacity_status": "UNKNOWN",
            "consumers": [
                f"{item['consumer']} reads 0x{item['constant_va']:08X} at "
                f"{item['read_site']} ({item['site_id']})"
                for item in TAG9_PARAMETER_READ_SET_READS],
            "read_points": [
                {"constant_va": f"0x{item['constant_va']:08X}",
                 "width_bytes": item["width"],
                 "consumer_proven_type": item["type"],
                 "site_id": item["site_id"],
                 "read_site": item["read_site"],
                 "convert_site": item["convert_site"]}
                for item in TAG9_PARAMETER_READ_SET_READS],
            "canonical_window_relation": (
                "the 0x00B7EBA0 4-byte window record keeps its canonical "
                "role and is not widened or re-anchored"),
            "evidence": EVIDENCE_TAG9_PARAMETER_READ_SET,
        },
        TAG10_ENTITY_TYPE: {
            "identity_domain": TAG10_IDENTITY_DOMAIN,
            "row_base_va": f"0x{TAG10_BASE_VA:08X}",
            "row_stride_bytes": TAG10_ROW_STRIDE,
            "row_va_expression": "0x00B7F3D8 + type_tag_10_index * 0x158",
            "canonical_raw_bytes": TAG10_CONSUMER_WINDOW_BYTES,
            "captured_window": {"offset": 0x00,
                                "bytes": TAG10_CONSUMER_WINDOW_BYTES,
                                "kind": "consumer_window"},
            "read_offsets": [0x00] + [
                TAG10_ENTRY_OFFSET + slot * TAG10_ENTRY_STRIDE
                for slot in range(TAG10_ENTRY_COUNT)],
            "unread_within_stride": [[TAG10_CONSUMER_WINDOW_BYTES,
                                      TAG10_ROW_STRIDE]],
            "count_scope": "referenced_indices",
            "native_capacity_status": "UNKNOWN",
            "consumers": [TAG10_CONSUMER, f"{DISPATCH_FUNCTION} case 10"],
            "followed_references": {
                "row_index_into_0x00B7ED28": {
                    "target_domain": TAG10_INDEX_WINDOW_ENTITY_TYPE,
                    "target_window_base_va": (
                        f"0x{TAG10_INDEX_WINDOW_BASE_VA:08X}"),
                    "target_stride_bytes": TAG10_INDEX_WINDOW_STRIDE,
                    "hops": 1},
                "source_runtime_weapon_pair[*].runtime_weapon_id": {
                    "target_domain": TAG10_WEAPON_IMAGE_ENTITY_TYPE,
                    "target_domain_va": (
                        f"0x{TAG10_WEAPON_IMAGE_BASE_VA:08X}"),
                    "target_stride_bytes": TAG10_WEAPON_IMAGE_STRIDE,
                    "hops": 1},
            },
            "base_correction": (
                "the legacy cmbs_mechanism_portability.md aircraft address 0x00B7ED20 "
                f"is not this consumer base; the captured row base is "
                f"0x{TAG10_BASE_VA:08X}. The row +0x00 value indexes the "
                f"0x{TAG10_INDEX_WINDOW_BASE_VA:08X} consumer window with a proven "
                f"0x{TAG10_INDEX_WINDOW_STRIDE:X} stride; the earlier 0x00B7ED28 "
                "base and 0x50 stride reading of that scale was wrong"),
        },
        TAG10_INDEX_WINDOW_ENTITY_TYPE: {
            "identity_domain": TAG10_INDEX_WINDOW_IDENTITY_DOMAIN,
            "row_base_va": f"0x{TAG10_INDEX_WINDOW_BASE_VA:08X}",
            "row_stride_bytes": TAG10_INDEX_WINDOW_STRIDE,
            "row_va_expression": (
                f"0x{TAG10_INDEX_WINDOW_BASE_VA:08X} + window_index * "
                f"0x{TAG10_INDEX_WINDOW_STRIDE:X}"),
            "canonical_raw_bytes": TAG10_INDEX_WINDOW_BYTES,
            "captured_window": {"offset": 0x00,
                                "bytes": TAG10_INDEX_WINDOW_BYTES,
                                "kind": "consumer_window"},
            "read_offsets": [TAG10_INDEX_DISCRIMINATOR_OFFSET,
                             TAG10_INDEX_VALUE_A_OFFSET,
                             TAG10_INDEX_VALUE_B_OFFSET],
            "unread_within_stride": [[TAG10_INDEX_WINDOW_BYTES,
                                      TAG10_INDEX_WINDOW_STRIDE]],
            "count_scope": "referenced_indices_deduplicated",
            "count_semantics": (
                "one record per distinct tag-10 row +0x00 value in this call; the "
                "native table capacity and even a physical row origin are UNKNOWN"),
            "native_capacity_status": "UNKNOWN",
            "consumers": [f"{TAG10_CONSUMER} reads +0x00/+0x04/+0x08"],
            "address_basis": (
                "row +0x00 is scaled by 0x3C (MOV ESI,EAX / SHL 0x4 / SUB ESI,EAX / "
                "SHL 0x2 at 0x006F748C..0x006F7493) and the three DWORDs are read at "
                f"0x00B7ED24/0x00B7ED28/0x00B7ED2C. No bound check on the index is "
                "observed, so an out-of-domain value would silently read adjacent "
                ".rdata; only file-backed addresses are read here"),
            "semantics_note": (
                "+0x00 is compared with 3 (0x006F7771) and +0x04/+0x08 are integers "
                "converted with CVTDQ2PS (0x006F754F/0x006F755A/0x006F775E/"
                "0x006F7769). The accesses are VERIFIED; the interpolation meaning is "
                "INFERRED and no weapon-category identity is assigned"),
        },
        TAG10_WEAPON_IMAGE_ENTITY_TYPE: {
            "identity_domain": TAG10_WEAPON_IMAGE_IDENTITY_DOMAIN,
            "row_base_va": f"0x{TAG10_WEAPON_IMAGE_BASE_VA:08X}",
            "row_stride_bytes": TAG10_WEAPON_IMAGE_STRIDE,
            "row_va_expression": (
                f"0x{TAG10_WEAPON_IMAGE_BASE_VA:08X} + weapon_id * "
                f"0x{TAG10_WEAPON_IMAGE_STRIDE:X}"),
            "canonical_raw_bytes": TAG10_WEAPON_IMAGE_WINDOW_BYTES,
            "captured_window": {"offset": 0x00,
                                "bytes": TAG10_WEAPON_IMAGE_WINDOW_BYTES,
                                "kind": "consumer_window"},
            "read_offsets": [TAG10_WEAPON_IMAGE_DISCRIMINATOR_OFFSET,
                             TAG10_WEAPON_IMAGE_FLAG_OFFSET,
                             TAG10_WEAPON_IMAGE_AMMO_INDEX_OFFSET,
                             TAG10_WEAPON_IMAGE_FLOAT_OFFSET],
            "unread_within_stride": [[TAG10_WEAPON_IMAGE_WINDOW_BYTES,
                                      TAG10_WEAPON_IMAGE_STRIDE]],
            "count_scope": "referenced_weapon_ids_deduplicated",
            "count_semantics": (
                "one record per distinct entry weapon id in this call; neither a "
                "weapon table capacity nor a runtime population is established"),
            "native_capacity_status": "UNKNOWN",
            "consumers": [
                f"{TAG10_CONSUMER} reads +0x00/+0x04/+0x18/+0x24",
                "FUN_006F6EC0 reads +0x18/+0x24 on the same id*0x50 grid; it "
                "performs no source write and no new source field exists for it"],
            "initialization_status": (
                "file-backed static image content; the runtime writer is UNKNOWN and "
                "no runtime-final value is claimed. A nonzero stored dword is not "
                "evidence that no writer exists and is not runtime readiness"),
            "runtime_object_relation": (
                "FUN_006F6EC0: source element (+0x18/+0x24 loads) -> CMBS Ammo row "
                "(+0x38/+0x40/+0x1C/+0x28/+0x30 loads) -> fresh heap object "
                "(0x0095A8D4 alloc, 0x004FBFD0 stored, 25x12B sub-objects via CRT "
                "construction loop 0x0095ACA0, CALL 0x0066FBC0) -> object pointer "
                "stored into the CURRENT element's +0x48 slot (0x00D617FC, outside "
                "this 0x28 window). The +0x48 slots and the heap objects are "
                "runtime cache state, not source bytes; this domain emits only the "
                "four proved static fields"),
            "ammo_link": {
                "field": "source_image_ammo_index",
                "target_domain": AMMO_IDENTITY_DOMAIN,
                "target_va_expression": (
                    f"0x{AMMO_TABLE_VA:08X} + source_image_ammo_index * "
                    f"0x{AMMO_ROW_STRIDE:X}"),
                "accepted_domain": [
                    TAG10_WEAPON_IMAGE_AMMO_INDEX_MIN,
                    f"0x{TAG10_WEAPON_IMAGE_AMMO_INDEX_MAX:X}"],
                "out_of_domain_policy": (
                    "reported as outside the source-image Ammo domain; never "
                    "clamped and never resolved to Ammo row 0"),
            },
        },
        TAG11_ENTITY_TYPE: {
            "identity_domain": TAG11_IDENTITY_DOMAIN,
            "row_base_va": f"0x{TAG11_BASE_VA:08X}",
            "row_stride_bytes": TAG11_ROW_STRIDE,
            "row_va_expression": "0x00B60090 + type_tag_11_index * 0x30",
            "canonical_raw_bytes": TAG11_CONSUMER_WINDOW_BYTES,
            "captured_window": {"offset": 0x00, "bytes": TAG11_CONSUMER_WINDOW_BYTES,
                                "kind": "full_physical_row_three_proved_fields"},
            "field_view": {
                "base_va": f"0x{TAG11_NAME_FIELD_BASE_VA:08X}",
                "relation": (
                    "physical row base + 0x04; the captured consumers index this "
                    "field view because the compiler folds the Name field offset "
                    "into the base constant, so it is not the record base")},
            "read_offsets": list(TAG11_READ_OFFSETS),
            "unread_within_stride": [],
            "count_scope": "referenced_indices",
            "native_capacity_status": "KNOWN_TABLE_EXTENT",
            "table_slots": TAG11_TABLE_SLOTS,
            "table_end_va": f"0x{TAG11_TABLE_END_VA:08X}",
            "consumers": [f"{TAG11_NAME_CONSUMER} (+0x04 Name ordinal)",
                          f"{TAG11_SPAWN_CONSUMER} case 11 (+0x14 byte)",
                          f"{TAG11_SETUP_FLAG_CONSUMER} (+0x14 byte)",
                          f"{DISPATCH_FUNCTION} case 0xb (+0x2C purchase value)"],
            "semantics_note": (
                "+0x04, +0x14 and +0x2C of the physical record are "
                "instruction-proven; every other record byte has no captured "
                "reader and is emitted as an UNKNOWN span. 0x00B600A4 and "
                "0x00B600BC are field-view operands (physical +0x14/+0x2C), not "
                "the row base"),
            "row_base_correction": (
                "0x00B60090 replaces the earlier 0x00B60094 field-view base. The "
                "eight 0x30-byte records end at 0x00B60210, where the following "
                "static block begins, so a 0x30-byte window from 0x00B60094 would "
                "end one dword inside the next record. FUN_00685B70 (0x00685B8F, "
                "Name), FUN_0072EFB0 case 11 / FUN_0058CAE0 (byte flag) and "
                "FUN_0072D260 case 0xb (purchase value) place the fields at "
                "physical +0x04/+0x14/+0x2C"),
        },
    }
    for entry in domains.values():
        inside_window = entry["canonical_raw_bytes"] >= entry["row_stride_bytes"]
        entry["unread_within_stride_accounting"] = (
            "inside_canonical_raw_window_accounted_in_unknown_spans"
            if inside_window else
            "outside_canonical_raw_window_not_read_and_not_in_unknown_spans")
        entry["unread_within_stride_accounted_in_unknown_spans"] = inside_window
    return domains


def _conditional_dependencies() -> List[Dict[str, Any]]:
    """Lists every condition under which a decoded value or edge is consumed."""
    return [
        {
            "id": "tag9_payload_selection",
            "owner_domain": TAG9_SELECTOR_ENTITY_TYPE,
            "condition": (
                "a support_type_tag_9_payload record exists only for a payload index "
                "that a provided selector row carries at +0x00"),
            "effect": (
                "unreferenced payload rows are not emitted, so payload record "
                "presence follows the caller's closure and does not describe a "
                "table capacity"),
            "evidence": [_tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED364"),
                         _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED3B4")],
        },
        {
            "id": "tag9_selector_count_floor_read",
            "owner_domain": TAG9_SELECTOR_ENTITY_TYPE,
            "condition": (
                "selector +0x08 is read only when FUN_006ED240's boolean argument at "
                "[EBP + 0x0C] is nonzero (JZ 0x006ED2AF); the zero branch uses the "
                "literal 8"),
            "effect": (
                "the field is decoded from the row in every case, but its consumer "
                "effect is conditional, so no unconditional count is claimed"),
            "evidence": [_tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED27A"),
                         _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED2AF"),
                         _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED2B1")],
        },
        {
            "id": "tag9_ammo_count_context",
            "owner_domain": TAG9_PAYLOAD_ENTITY_TYPE,
            "condition": (
                "each Ammo pair count is count_factor_i32 * consumer +0x110, then "
                "scaled by the per-entity float at 0x00A9E320 + [caller + 0x20]*4, "
                "then truncated"),
            "effect": (
                "the source row supplies only the factor; the final quantity needs "
                "the creator instance's +0x110 value and side context, so it is not "
                "derivable from these bytes. This condition affects the inserted "
                "count only; it does not change which CMBS Ammo row the pair id "
                "identifies"),
            "evidence": [_tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED2D5"),
                         _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED3E5"),
                         _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED3F9")],
        },
        {
            "id": "tag9_pair_selection_guard",
            "owner_domain": TAG9_PAYLOAD_ENTITY_TYPE,
            "condition": (
                "FUN_005148C0 performs an insert or accumulation only when the "
                "runtime count at [EBP + 0xc] is positive (CMP/JLE at "
                "0x005148EA/0x005148EE) and the id satisfies id - 1 <= 0x238 "
                "(LEA EAX,[id - 1]; CMP EAX,0x238; JA at 0x005148F7..0x005148FF)"),
            "effect": (
                "the source identity of a pair id is closed independently: an "
                "accepted id names the CMBS Ammo row 0x00C047F0 + id*0x6C, while a "
                "rejected id (0 or above 569) names no Ammo row at all and is never "
                "aliased to the row-0 sentinel. Whether an entry is inserted, and "
                "with which runtime count, is a separate conditional step that "
                "cannot be decided from source bytes"),
            "evidence": [
                f"{EVIDENCE_TAG9_DEPENDENCY}#FUN_005148C0@0x005148EA",
                f"{EVIDENCE_TAG9_DEPENDENCY}#FUN_005148C0@0x005148F7",
                f"{EVIDENCE_TAG9_DEPENDENCY}#FUN_005148C0@0x00514929",
                f"{EVIDENCE_TAG9_DEPENDENCY}#FUN_005148C0@0x005149A1"],
        },
        {
            "id": "tag9_payload_reader_scope",
            "owner_domain": TAG9_PAYLOAD_ENTITY_TYPE,
            "condition": (
                "FUN_007B74E0 is called at 0x006ED35C and 0x006ED3C7 with the "
                "single argument pushed at 0x006ED340 (PUSH EBX, where 0x006ED26D "
                "MOV EBX,ECX captured this); the payload base lives in ESI and "
                "[EBP + 0xC] and is never passed to it"),
            "effect": (
                "the callee compares and registers the object pointer in the "
                "runtime vector at DAT_00D7B6B4+0xC748..+0xC750 and dereferences "
                "nothing, so it reads and writes no payload byte. It is a receiver "
                "of this, not a payload reader, and no payload field or prefix span "
                "is attributed to it"),
            "evidence": [
                _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED340"),
                _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED356"),
                _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED35C"),
                _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED3C7"),
                f"{EVIDENCE_TAG9_PAYLOAD_READER}#fun_007b74e0"],
        },
        {
            "id": "tag9_payload_scalar_reads",
            "owner_domain": TAG9_PAYLOAD_ENTITY_TYPE,
            "condition": (
                "the prefix scalars are read by three different consumers: +0x04 by "
                "FUN_006ED5A0 over a 23-row key scan, +0x08/+0x0C/+0x10 by "
                "FUN_006EFA30 after the runtime \"name\" lookup, and +0x14 by "
                "FUN_006ED240 before the SHL 0x5 read. The expanded +0x18/+0x1C/"
                "+0x20/+0x24/+0x28/+0x2C/+0x30 fields are read by the captured "
                "functions listed per field, and +0x5C by FUN_006EDE90's NUL scan"),
            "effect": (
                "the offsets, widths and encodings are instruction-proven, so the "
                "bytes are decoded, but no consumer proves an external source "
                "identity: +0x04 is a row self-key compared against a 16-bit "
                "stream value, +0x08/+0x0C/+0x10 index a runtime container only, "
                "+0x14 is a raw index, +0x1C/+0x20/+0x24 are float32 inputs, "
                "+0x28/+0x30 are signed i32 values, +0x18/+0x2C keep an UNKNOWN "
                "signedness, and +0x5C is a NUL-scanned token. None becomes a "
                "Name, model, descriptor or Ammo reference, and the 23-row scan "
                "bound is a consumer search range rather than a table capacity"),
            "evidence": [
                _tag9_listing(_TAG9_STREAM_LISTING, "0x006ED641"),
                _tag9_listing(_TAG9_STREAM_LISTING, "0x006ED646"),
                _tag9_listing(_TAG9_FORMATTER_LISTING, "0x006EFAE1"),
                _tag9_listing(_TAG9_FORMATTER_LISTING, "0x006EFBEE"),
                _tag9_listing(_TAG9_FORMATTER_LISTING, "0x006EFCC6"),
                _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED4CA"),
                _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED4D0"),
                _tag9_raw_site("0x006EF87A"),
                _tag9_raw_site("0x006ED8D1"),
                _tag9_absolute_listing("FUN_006ede90_full")],
        },
        {
            "id": "tag9_payload_expanded_scalar_reads",
            "owner_domain": TAG9_PAYLOAD_ENTITY_TYPE,
            "condition": (
                "the +0x18..+0x33 scalars are read only by the saved consumers of "
                "this capture; each read base is an immediately preceding "
                "row_index*0x188 product (or a decompiled expression with the same "
                "scale), and no read is conditional on this module's own parsing"),
            "effect": (
                "the bytes are decoded as exact raw bit patterns. +0x18 and +0x2C "
                "stay raw 32-bit values with UNKNOWN signedness; +0x1C/+0x20/+0x24 "
                "are f32 with raw IEEE bits preserved; +0x28/+0x30 are signed i32. "
                "The +0x28 zero-divisor paths are consumer hazards, not a source "
                "domain. No field is promoted to an index, FK, count or capacity"),
            "evidence": [
                _tag9_raw_function("0x006EE2E0"),
                _tag9_raw_function("0x006EA600"),
                _tag9_raw_function("0x006F17A0"),
                _tag9_raw_function("0x006F7C40"),
                _tag9_raw_function("0x006FE3B0"),
                _tag9_absolute_listing("FUN_006edfd0_scaling_and_reads"),
                _tag9_absolute_listing("FUN_006ef630_scaling_and_reads"),
                _tag9_absolute_listing("FUN_006ef8b0_full"),
                _tag9_absolute_listing("FUN_006e9aa0_scaling_and_guard"),
                _tag9_absolute_listing("FUN_006e9f50_idiv")],
        },
        {
            "id": "tag9_payload_string_token",
            "owner_domain": TAG9_PAYLOAD_ENTITY_TYPE,
            "condition": (
                "FUN_006EDE90 computes row +0x5C from this+0x100*0x188 and scans "
                "forward with MOV CL,[EAX] / INC EAX / TEST CL,CL / JNZ until the "
                "first zero byte, then copies the preceding characters to "
                "FUN_00462270"),
            "effect": (
                "the emitted string field is bounded by this record: it exists only "
                "when an in-row NUL is present and its width includes that NUL. "
                "The native scan has no row bound, so a row without an in-row NUL "
                "is published as unresolved rather than as an untruncated or "
                "out-of-row read, and no exact count of bytes after the token is "
                "claimed. The text carries no model, Name, asset or host identity"),
            "evidence": [
                _tag9_absolute_site(21),
                _tag9_absolute_listing("FUN_006ede90_full")],
        },
        {
            "id": "tag9_parameter_window_read",
            "owner_domain": TAG9_PARAMETER_WINDOW_ENTITY_TYPE,
            "condition": (
                "payload +0x14 is moved to EAX, shifted left by 0x5 and added to "
                "0x00B7EBA0 with no comparison, mask or clamp in the captured "
                "sequence "
                "(0x006ED4CA/0x006ED4CD/0x006ED4D0). The read runs on the map-copy "
                "path too, because that branch reaches 0x006ED426 with [EBP + 0xC] "
                "still holding the payload base"),
            "effect": (
                "the source value is only a raw 32-bit index into the 0x20-scaled "
                "destination; no zero guard is observed at the captured site or "
                "between the load and the scaled read, so index 0 reads the first "
                "window like any other value in the captured sequence and the Ammo "
                "pair guard never applies to it. No exhaustive control-flow claim is "
                "made. The destination DWORD is a proven signed i32 because "
                "CVTDQ2PS at "
                "0x006ED4DD converts it, while the index's own signedness stays "
                "UNKNOWN. The same expression is also read at neighboring "
                "constants, so its wider read side is acknowledged; that does not "
                "establish a table origin, capacity or physical base. Only "
                "file-backed windows are emitted; an index whose non-wrapping "
                "address exceeds the 32-bit space is unresolved with its raw value "
                "preserved"),
            "evidence": [
                _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED4C7"),
                _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED4CA"),
                _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED4CD"),
                _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED4D0"),
                _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED4DD"),
                _tag9_raw_site("0x006EF5E0"),
                _tag9_raw_site("0x006EF80A")],
        },
        {
            "id": "tag9_payload_copy_path_is_not_a_read",
            "owner_domain": TAG9_PAYLOAD_ENTITY_TYPE,
            "condition": (
                "the map-assignment branch pushes the payload base as the third "
                "argument at 0x006ED390, which 0x004FF8A0 forwards to 0x005024C0 "
                "at 0x004FF8B3"),
            "effect": (
                "the copy routine never loads that argument: it only manipulates "
                "tree node pointers and the destination header, so the payload base "
                "is propagated and not consumed. Propagation is neither a source "
                "read nor a copy source, and no payload byte is attributed to the "
                "copy path"),
            "evidence": [
                _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED390"),
                f"{EVIDENCE_TAG9_PAYLOAD_READER}"
                "#fun_004ff8a0_copy_path.payload_base_handling"],
        },
        {
            "id": "tag10_entry_termination",
            "owner_domain": TAG10_ENTITY_TYPE,
            "condition": (
                "the five-entry walk stops at the first entry whose count WORD is "
                "zero (CMP word ptr [EDI],0x0 at 0x006F7160)"),
            "effect": (
                "only entries the loop visits are decoded; later entries are kept as "
                "UNKNOWN bytes and are never read as further pairs"),
            "evidence": [f"{EVIDENCE_LISTING}#0x006F7160",
                         f"{EVIDENCE_LISTING}#0x006F746A"],
        },
        {
            "id": "tag10_index_window_basis",
            "owner_domain": TAG10_INDEX_WINDOW_ENTITY_TYPE,
            "condition": (
                "the tag-10 row +0x00 value is scaled by 0x3C and read as a "
                "0x0C-byte window at 0x00B7ED24 + value*0x3C; the consumer performs "
                "no bound check on the value"),
            "effect": (
                "the window record exists only for a value a provided tag-10 row "
                "carries, and only when that exact address is file-backed. The "
                "window is an address calculation, not a proven table origin, so no "
                "capacity, physical first row or row numbering is claimed"),
            "evidence": [f"{EVIDENCE_LISTING}#0x006F748C",
                         f"{EVIDENCE_LISTING}#0x006F7493",
                         f"{EVIDENCE_LISTING}#0x006F754F",
                         f"{EVIDENCE_LISTING}#0x006F7771"],
        },
        {
            "id": "tag10_weapon_image_is_pre_runtime",
            "owner_domain": TAG10_WEAPON_IMAGE_ENTITY_TYPE,
            "condition": (
                "the entry weapon id is scaled by 0x50 and read as the bounded "
                f"0x{TAG10_WEAPON_IMAGE_WINDOW_BYTES:X}-byte consumer window at "
                f"0x{TAG10_WEAPON_IMAGE_BASE_VA:08X} + id*0x"
                f"{TAG10_WEAPON_IMAGE_STRIDE:X} in the .data section"),
            "effect": (
                "the record documents the static source image only. The writer that "
                "produces the runtime content is UNKNOWN; a nonzero stored dword does "
                "not prove that no writer exists, and neither runtime readiness nor a "
                "runtime-final value is claimed"),
            "evidence": [f"{EVIDENCE_LISTING}#0x006F7175",
                         f"{EVIDENCE_LISTING}#0x006F7178",
                         f"{EVIDENCE_LISTING}#0x006F717B",
                         f"{EVIDENCE_LISTING}#0x006F71B8",
                         f"{EVIDENCE_LISTING}#0x006F728F",
                         f"{EVIDENCE_LISTING}#0x006F739F"],
        },
        {
            "id": "tag10_weapon_image_ammo_link",
            "owner_domain": TAG10_WEAPON_IMAGE_ENTITY_TYPE,
            "condition": (
                "the +0x18 DWORD is multiplied by 0x6C at 0x006F728F and used to "
                "reach the CMBS Ammo rows; no bound check on it is observed"),
            "effect": (
                "only values inside the emitted Ammo row domain resolve to an Ammo "
                "source identity, and only when the caller's Ammo catalog (if "
                "supplied) really contains that id. Out-of-domain or absent ids stay "
                "unresolved instead of being clamped or aliased"),
            "evidence": [f"{EVIDENCE_LISTING}#0x006F728F",
                         f"{EVIDENCE_LISTING}#0x006F7296",
                         f"{EVIDENCE_LISTING}#0x006F7392"],
        },
        {
            "id": "tag10_weapon_image_runtime_reader",
            "owner_domain": TAG10_WEAPON_IMAGE_ENTITY_TYPE,
            "condition": (
                "FUN_006F6EC0 reads the same weapon_id*0x50 grid (loop counter "
                "EAX 0..0x29 at 0x006F6EFE, element product LEA ECX,[EAX+EAX*0x4] "
                "0x006F6F10 / SHL ECX,0x4 0x006F6F13): MOVSS XMM0,[ECX + "
                "0x00D617D8] at 0x006F6F19 and IMUL EAX,[ECX + 0x00D617CC],0x6C at "
                "0x006F6F29 are LOADS of this domain's +0x24/+0x18, and its "
                "0x006F6F38 Ammo +0x38 read plus the 0x006F7054/0x006F705C/"
                "0x006F7064/0x006F706C Ammo +0x40/+0x1C/+0x28/+0x30 reads consume "
                "the same Ammo row the tag-10 consumer addresses"),
            "effect": (
                "FUN_006F6EC0 performs NO source write: it allocates fresh heap "
                "objects (CALL 0x0095A8D4 at 0x006F6F72/0x006F700B), constructs "
                "them (0x004FBFD0 pushed at 0x006F7018, 0xB9BFE4 stored at "
                "0x006F7031, 25 12-byte sub-objects via the CRT element-"
                "construction loop 0x0095ACA0 at 0x006F703A, final CALL 0x0066FBC0 "
                "at 0x006F70B0) and stores the object pointer into the CURRENT "
                "element's +0x48 pointer slot (0x00D617FC = 0x00D617B4 + 0x48, "
                "MOV dword ptr [EAX + 0x00D617FC],EDI at 0x006F70BB with EAX "
                "restored from [EBP + -0x20] at 0x006F70B8). The +0x48 slot lies "
                "outside the 0x28 consumer window and the heap object is runtime "
                "cache state, so no source byte or field changes and no exhaustive "
                "all-writers claim is made. The runtime chain is: source element "
                "(+0x18/+0x24) -> CMBS Ammo row (+0x14/+0x38/+0x40/+0x1C/+0x28/"
                "+0x30) -> fresh heap object -> element +0x48 pointer slot"),
            "evidence": [
                "live read-only Ghidra disassembly of FUN_006f6ec0: 0x006F6EFE, "
                "0x006F6F10, 0x006F6F13, 0x006F6F19, 0x006F6F21, 0x006F6F29, "
                "0x006F6F38, 0x006F6F70, 0x006F7006, 0x006F7018, 0x006F7024, "
                "0x006F703A, 0x006F7054, 0x006F705C, 0x006F7064, 0x006F706C, "
                "0x006F70B0, 0x006F70B8, 0x006F70BB",
                "live read-only Ghidra disassembly of 0x0095ACA0: RET 0x14 CRT "
                "element-construction loop (CALL [EBP + 0x14] per element, base "
                "advanced by the stride argument at 0x0095ACCB..0x0095ACCE)"],
        },
        {
            "id": "tag7_randomised_scale",
            "owner_domain": TAG7_ENTITY_TYPE,
            "condition": (
                "the +0x00 and +0x04 integers are multiplied by a randomised factor "
                "drawn through the import slot 0x009D679C"),
            "effect": (
                "the stored consumer values (+0xC0/+0xC4) are instance-dependent "
                "even though the source integers are exact"),
            "evidence": [f"{EVIDENCE_LISTING}#0x00631B0A",
                         f"{EVIDENCE_LISTING}#0x00631B5C"],
        },
        {
            "id": "tag8_single_field_scope",
            "owner_domain": TAG8_ENTITY_TYPE,
            "condition": (
                "only the +0x00 purchase-value DWORD is read by the captured "
                "dispatcher case 8"),
            "effect": (
                "a type_tag 8 row must not be treated as a complete record; the "
                "rest of the 0x14 stride is unresolved"),
            "evidence": [f"{EVIDENCE_LISTING}#0x0072D94A"],
        },
        {
            "id": "tag11_three_field_scope",
            "owner_domain": TAG11_ENTITY_TYPE,
            "condition": (
                "only physical +0x04 (Name ordinal, FUN_00685B70), +0x14 (spawn "
                "branch byte, FUN_0072EFB0 case 11 / FUN_0058CAE0) and +0x2C "
                "(purchase value, FUN_0072D260 case 0xb) are read by a captured "
                "consumer"),
            "effect": (
                "the emitted record proves those three fields of the 0x30-byte "
                "physical row and leaves every other byte as an UNKNOWN span; the "
                "row base is 0x00B60090 and 0x00B60094 is only the +0x04 field "
                "view the consumers index"),
            "evidence": ["live read-only Ghidra decompilation of FUN_00685b70 "
                         "(site 0x00685B8F)",
                         "live read-only Ghidra decompilation of FUN_0072efb0 "
                         "case 11 (site 0x0072F9E8)",
                         "live read-only Ghidra disassembly of FUN_0058cae0 "
                         "(site 0x0058D0B4)",
                         f"{EVIDENCE_LISTING}#0x0072D95C"],
        },
    ]


def _native_evidence() -> Dict[str, Any]:
    """Cites the captured functions and instructions behind every boundary."""
    return {
        "capture": {
            "listing": EVIDENCE_LISTING,
            "listing_coverage": (
                "porting_wave27_support_listing.json holds one entry covering "
                f"0x0072D260..0x0072DABE, i.e. {DISPATCH_FUNCTION} and the tag-7..11 "
                "case bodies. It contains no 0x006EDxxx address, so no function "
                "outside that range is cited to it and its file-level name is not "
                "extended to code it does not hold"),
            "decompilation": EVIDENCE_NATIVE,
            "program": "cmbs_unpacked.exe",
            "captured_functions": [DISPATCH_FUNCTION, TAG7_CONSUMER,
                                   TAG10_CONSUMER],
            "tag9_payload_reader_capture": {
                "file": EVIDENCE_TAG9_PAYLOAD_READER,
                "program_identity": (
                    "cmbs_unpacked.exe, x86:LE:32:default, image base 0x00400000, "
                    "read-only Ghidra query; no database mutation"),
                "functions": [TAG9_PAYLOAD_CONSUMER, TAG9_STREAM_CONSTRUCTOR,
                              TAG9_STRING_FORMATTER, TAG9_PAYLOAD_READER],
                "listing_sections": [
                    f"instruction_listings.{_TAG9_CONSTRUCTOR_LISTING}",
                    f"instruction_listings.{_TAG9_STREAM_LISTING}",
                    f"instruction_listings.{_TAG9_FORMATTER_LISTING}"],
                "verified_payload_offsets": {
                    TAG9_PAYLOAD_CONSUMER: ["0x14", "0x34..0x5B"],
                    TAG9_STREAM_CONSTRUCTOR: ["0x04"],
                    TAG9_STRING_FORMATTER: ["0x08", "0x0C", "0x10", "0x34"],
                    TAG9_PAYLOAD_STRING_CONSUMER: ["0x5C"],
                    "expanded_scalars": [
                        "0x18", "0x1C", "0x20", "0x24", "0x28", "0x2C", "0x30"],
                },
                "absolute_read_set_status": (
                    "the 60 absolute-displacement payload accesses are "
                    "dispositioned one by one in "
                    f"{EVIDENCE_TAG9_ABSOLUTE_READ_SET}. The five sites that had no "
                    "Function definition are no longer UNKNOWN: the saved site "
                    "contexts in "
                    f"{EVIDENCE_TAG9_RAW_FUNCTION_BODIES} show an immediately "
                    "preceding IMUL by 0x188 from this+0x100 or this+0x108 for each "
                    "of them (0x006ED8D1, 0x006EDD66, 0x006EF5E0, 0x006EF80A, "
                    "0x006EF87A). They still have no Function definition, so no "
                    "function name, caller, signature or ABI is attributed. The "
                    "ambiguous row-1 immediates 0x00B82524/0x00B82528/0x00B8252C "
                    "remain non-payload immediates"),
                "raw_function_body_capture": {
                    "file": EVIDENCE_TAG9_RAW_FUNCTION_BODIES,
                    "schema": "aio.support-tag9-raw-function-bodies/v1",
                    "batches": 3,
                    "functions": 9,
                    "site_contexts": 5,
                    "truncated_responses": 0,
                    "role": (
                        "verbatim tool responses only; full decompiled C is stored "
                        "under batches[].response_text and the five site contexts "
                        "under unattributed_site_contexts.batch.response_text. No "
                        "function, owner or semantic attribution is inherited from "
                        "the file"),
                },
                "refuted_claim": (
                    "FUN_007B74E0 does not receive the payload pointer: it receives "
                    "this (PUSH EBX at 0x006ED340) at 0x006ED35C and 0x006ED3C7 and "
                    "only registers that object pointer, dereferencing nothing"),
            },
            "tag9_pair_dependency_capture": {
                "file": EVIDENCE_TAG9_DEPENDENCY,
                "program_identity": (
                    "cmbs_unpacked.exe, x86:LE:32:default, image base 0x00400000, "
                    "read-only Ghidra query; no database mutation"),
                "functions": [TAG9_PAIR_CONSUMER, TAG9_PAYLOAD_CONSUMER,
                              TAG9_PAIR_AMMO_CONSUMER, TAG9_PAIR_CLASS38_CONSUMER,
                              TAG9_PAIR_MAP_MERGE, AMMO_ROW_GETTER],
            },
        },
        TAG9_PAIR_CONSUMER: {
            "address": "0x005148C0",
            "signature": (
                "__thiscall, RET 0x8: param_1 = std::map<int,int>* in ECX, "
                "param_2 = id at [EBP + 0x8], param_3 = count at [EBP + 0xc]"),
            "guard": {
                "count": "CMP dword ptr [EBP + 0xc],0x0 / JLE at "
                         "0x005148EA/0x005148EE; a non-positive count returns "
                         "before any lookup or insert",
                "id": "MOV EDI,[EBP + 0x8] at 0x005148F4; LEA EAX,[EDI - 0x1] at "
                      "0x005148F7; CMP EAX,0x238 at 0x005148FA; JA at "
                      "0x005148FF returns; accepted id domain is 1..0x239",
            },
            "map_layout": {
                "node_bytes": TAG9_PAIR_MAP_NODE_BYTES,
                "key_offset": TAG9_PAIR_MAP_KEY_OFFSET,
                "value_offset": TAG9_PAIR_MAP_VALUE_OFFSET,
                "lookup": "CALL 0x005022D0 at 0x0051490D (ordered-tree lower bound)",
            },
            "accumulate": "ADD dword ptr [EAX + 0x14],ECX at 0x00514929",
            "insert": "CALL 0x004707A0 at 0x005149B5 with node +0x10 = EDI (id) "
                      "at 0x005149A1 and node +0x14 = count at 0x00514998, node "
                      "allocated as 0x18 bytes at 0x00514984",
            "consumer_proof": (
                "the map key is the CMBS Ammo row index: FUN_005150C0 scales "
                "node +0x10 by 0x6C and reads Ammo +0x58, FUN_00514D20 scales it by "
                "0x6C and reads Ammo +0x38, and FUN_00514C30 re-inserts node "
                "+0x10/+0x14 through this helper"),
        },
        TAG9_PAIR_AMMO_CONSUMER: {
            "address": "0x005150C0",
            "reads": {
                "key": "MOV ECX,dword ptr [EAX + 0x10] inside IMUL ECX,..,0x6C at "
                       "0x005150E0",
                "ammo counter index": "MOV ECX,dword ptr [ECX + 0x00C04848] at "
                                      "0x005150E7 (CMBS Ammo row +0x58)",
                "value": "MOV EAX,dword ptr [EAX + 0x14] at 0x005150E4",
                "apply": "ADD dword ptr [EDI + ECX*0x4],EAX at 0x005150ED",
            },
        },
        TAG9_PAIR_CLASS38_CONSUMER: {
            "address": "0x00514D20",
            "reads": {
                "key": "MOV EDI,dword ptr [ESI + 0x10] at 0x00514D69",
                "ammo +0x38": "IMUL EAX,EDI,0x6C at 0x00514D81; "
                              "MOV EAX,dword ptr [EAX + 0x00C04828] at 0x00514D84",
                "value": "PUSH dword ptr [ESI + 0x14] at 0x00514DB9 before "
                         "CALL 0x005148C0 at 0x00514DC0",
            },
        },
        TAG9_PAIR_MAP_MERGE: {
            "address": "0x00514C30",
            "reads": {
                "value": "PUSH dword ptr [EAX + 0x14] at 0x00514C50",
                "key": "PUSH dword ptr [EAX + 0x10] at 0x00514C55",
                "reinsert": "CALL 0x005148C0 at 0x00514C58",
            },
            "meaning": (
                "an entry of the same map layout is passed back as this helper's "
                "(id, count) pair, which pins node +0x10 to the id argument and "
                "node +0x14 to the count argument"),
        },
        AMMO_ROW_GETTER: {
            "address": "0x005BB1E0",
            "return_expression": "&DAT_00C047F0 + id*0x6C",
            "domain_test": (
                "the remap branch tests param_2 - 1U < 0x239 at "
                "0x005BB1EC..0x005BB1FB, the same 1..0x239 domain the accumulator "
                "guard accepts"),
            "role": (
                "confirms the CMBS Ammo table base and 0x6C stride at the byte level; "
                "this module still does not read or re-emit Ammo rows"),
        },
        DISPATCH_FUNCTION: {
            "address": "0x0072D260",
            "cases": {
                "7": "0x0072D938..0x0072D942 reads row +0x0C",
                "8": "0x0072D947..0x0072D951 reads row +0x00",
                "9": "0x0072D9AD..0x0072D9C6 reads +0x00/+0x04 and calls "
                     "FUN_006EFDC0",
                "10": "0x0072D971..0x0072D97F calls FUN_006F70F0 with the row index",
                "11": "0x0072D956..0x0072D96C reads row +0x00 as a signed DWORD",
                "tail": "LAB_0072DA35 multiplies the case value by a 0x00B9AEA8 "
                        "price entry",
            },
        },
        TAG7_CONSUMER: {
            "address": "0x00631980",
            "reads": {
                "+0x00": "MOVD XMM0,dword ptr [EDI*0x8 + 0x00B5E140] at 0x00631B4B",
                "+0x04": "MOVD XMM0,dword ptr [EDI*0x8 + 0x00B5E144] at 0x00631BAF",
                "+0x08": "MOV EAX,dword ptr [EDI*0x8 + 0x00B5E148] at 0x00631BD2",
            },
            "index_scaling": "LEA EDI,[EDI + EDI*0x2] at 0x00631B05 (id*3)",
        },
        TAG9_PAYLOAD_CONSUMER: {
            "address": "0x006ED240",
            "capture": EVIDENCE_TAG9_PAYLOAD_READER,
            "reads": {
                "+0x00": "MOV EAX,dword ptr [ECX*0x4 + 0x00B81ED8] at 0x006ED2A2",
                "+0x08": "MOV EAX,dword ptr [ECX*0x4 + 0x00B81EE0] at 0x006ED2B1",
                "+0x04": "MOVD XMM0,dword ptr [ECX*0x4 + 0x00B81EDC] at 0x006ED2D5",
                "payload": "IMUL ESI,ESI,0x188 + 0x00B82220 at "
                           "0x006ED364/0x006ED36A and 0x006ED3B4/0x006ED3BE",
                "parameter index": "MOV EAX,dword ptr [EAX + 0x14] at 0x006ED4CA "
                                   "then SHL EAX,0x5 at 0x006ED4CD",
                "parameter window": "MOVD XMM0,dword ptr [EAX + 0x00B7EBA0] at "
                                    "0x006ED4D0 and CVTDQ2PS at 0x006ED4DD; the "
                                    "converted value is multiplied by [EBP + 0x14] "
                                    "and truncated into this+0x114 at 0x006ED4E0.."
                                    "0x006ED4E9, scaled again at 0x006ED4F5.."
                                    "0x006ED517 and floored at 10 at 0x006ED524",
                "pairs": "ADD ESI,0x34 at 0x006ED3CC; the loop at "
                         "0x006ED3E0..0x006ED424 visits five 8-byte pairs and calls "
                         "FUN_005148C0 with (id, scaled count)",
            },
            "does_not_read": (
                "the map-copy branch's third argument (the payload base pushed at "
                "0x006ED390) is only propagated through 0x004FF8A0 to 0x005024C0; "
                "no copy routine loads it"),
        },
        TAG9_STREAM_CONSTRUCTOR: {
            "address": "0x006ED5A0",
            "capture": EVIDENCE_TAG9_PAYLOAD_READER,
            "reads": {
                "+0x04": "MOV EAX,0x00B82224 at 0x006ED641; CMP EDX,dword ptr [EAX] "
                         "at 0x006ED646 against MOVSX EDX,word ptr [EBP + 0x8] at "
                         "0x006ED63B; ADD EAX,0x188 / CMP EAX,0x00B8455C / JL at "
                         "0x006ED64A..0x006ED655",
            },
            "effect": (
                "the matched row ordinal is stored into this+0x108 at 0x006ED65C "
                "with the literal 1 as the no-match default at 0x006ED657; the "
                "0x188 scan compares 23 rows (0..22) and is a consumer search bound, "
                "not a table capacity"),
        },
        TAG9_STRING_FORMATTER: {
            "address": "0x006EFA30",
            "capture": EVIDENCE_TAG9_PAYLOAD_READER,
            "reads": {
                "+0x10": "MOV ECX,dword ptr [EAX + 0x00B82230] at 0x006EFAE1",
                "+0x08": "MOV ECX,dword ptr [EAX + 0x00B82228] at 0x006EFBEE",
                "+0x0C": "MOV EDI,dword ptr [EAX + 0x00B8222C] at 0x006EFCC6",
                "+0x34": "IMUL ECX,dword ptr [EAX + 0x00B82254],0x6C at 0x006EFA9F "
                         "then ADD ECX,0x00C047F0 at 0x006EFAA6, which independently "
                         "corroborates the pair[0] Ammo row coordinate",
            },
            "identity": (
                "the +0x08/+0x0C/+0x10 values index a runtime container reached from "
                "[0x00D774B4]+0x110 and looked up by the literal 0x656D616E "
                "(\"name\") with 0x34-byte elements; no source Name, model or "
                "descriptor identity is proven"),
        },
        TAG9_PAYLOAD_READER: {
            "address": "0x007B74E0",
            "capture": EVIDENCE_TAG9_PAYLOAD_READER,
            "signature": "RET 0x4, one pointer argument",
            "argument_identity": (
                "this (0x006ED340 PUSH EBX where 0x006ED26D MOV EBX,ECX), consumed "
                "by both calls at 0x006ED35C and 0x006ED3C7; the payload base stays "
                "in ESI / [EBP + 0xC] and is never pushed to this callee"),
            "effect": (
                "scans and registers the pointer in the vector at "
                "DAT_00D7B6B4+0xC748..+0xC750 and returns without dereferencing it, "
                "so it cannot read or write a payload byte"),
            "other_call_sites": ["0x006ED629 in FUN_006ED5A0 (PUSH EDI at 0x006ED624)"],
        },
        TAG9_PARAMETER_WINDOW_ENTITY_TYPE: {
            "address": f"0x{TAG9_PARAMETER_WINDOW_BASE_VA:08X}",
            "window_bytes": TAG9_PARAMETER_WINDOW_BYTES,
            "stride_bytes": TAG9_PARAMETER_WINDOW_STRIDE,
            "basis": (
                "the window base is the destination of the captured instruction "
                "that scales payload +0x14 (0x006ED4D0); it is a consumer address "
                "calculation, not a proven physical row origin. The exact address "
                "0x00B7EBA0 has one xref, but the same 0x20-scaled expression is "
                "also read at neighboring constants (0x00B7EB8C/0x00B7EB90/"
                "0x00B7EB94/0x00B7EB98/0x00B7EB9C/0x00B7EBA4/0x00B7EBA5); their "
                "instruction-level reads are proven in "
                f"{EVIDENCE_TAG9_PARAMETER_READ_SET} and emitted as "
                f"{TAG9_PARAMETER_READ_SET_ENTITY_TYPE} records, so this window's "
                "4-byte geometry is unchanged and no longer a gap"),
            "neighbor_constants": [
                {"constant_va": f"0x{item['constant_va']:08X}",
                 "delta_from_canonical": item["delta_from_canonical"],
                 "width": item["width"],
                 "type": item["type"],
                 "evidence": item["evidence"]}
                for item in TAG9_PARAMETER_NEIGHBOR_READS],
            "bound_check": (
                "no guard observed at the captured site or between the payload "
                "load and the scaled read; no exhaustive control-flow claim"),
            "runtime_status": (
                "file-backed .rdata bytes read from the source PE; the runtime "
                "writer is UNKNOWN and no runtime-final value is claimed"),
            "prior_capture_observed_bytes": (
                "the capture read 64 bytes at 0x00B7EBA0 and observed two 0x20-byte "
                "entries; that read length is not an element count and no capacity "
                "is derived from it"),
        },
        TAG10_CONSUMER: {
            "address": "0x006F70F0",
            "reads": {
                "row base": "IMUL EAX,ECX,0x158 at 0x006F7133; "
                            "LEA EDI,[EAX + 0x00B7F3E4] at 0x006F7157 (row + 0x0C)",
                "+0x00": "MOV EAX,dword ptr [EAX + 0x00B7F3D8] at 0x006F7486",
                "entry guard": "CMP word ptr [EDI],0x0 at 0x006F7160",
                "entry weapon id": "MOV EAX,dword ptr [EDI + -0x4] at 0x006F716D",
                "entry step": "ADD EDI,0xC at 0x006F743D",
                "loop bound": "CMP EAX,0x5 / JL at 0x006F746A",
                "index window scale": "MOV ESI,EAX at 0x006F748C; SHL ESI,0x4 at "
                                      "0x006F748E; SUB ESI,EAX at 0x006F7491; "
                                      "SHL ESI,0x2 at 0x006F7493 => value*0x3C",
                "index window reads": "MOVD XMM2,[ESI+0xB7ED28] at 0x006F754F; "
                                      "CVTDQ2PS at 0x006F755A; MOVD "
                                      "XMM1,[ESI+0xB7ED2C] at 0x006F775E; "
                                      "CVTDQ2PS at 0x006F7769; CMP "
                                      "dword ptr [ESI+0xB7ED24],0x3 at 0x006F7771",
                "weapon image reads": "0x00D617B4 + weapon_id*0x50: +0x00 at "
                                      "0x006F717B (CMP/JA switch at "
                                      "0x006F7181/0x006F7184), +0x04 at 0x006F71B8, "
                                      "+0x18 at 0x006F728F (IMUL 0x6C) and "
                                      "0x006F7392, +0x24 at 0x006F739F",
                "weapon image ammo link": "IMUL ESI,[EDI+0xD617CC],0x6C at "
                                          "0x006F728F; MOV EAX,[ESI+0xC04804] at "
                                          "0x006F7296 (CMBS Ammo +0x14)",
            },
        },
        TAG10_INDEX_WINDOW_ENTITY_TYPE: {
            "address": "0x00B7ED24",
            "window_bytes": TAG10_INDEX_WINDOW_BYTES,
            "stride_bytes": TAG10_INDEX_WINDOW_STRIDE,
            "basis": (
                "the window base is the first DWORD the consumer touches after the "
                "0x3C scale; it is a consumer address calculation, not a proven "
                "physical row origin"),
            "bound_check": "none observed on the index",
        },
        TAG10_WEAPON_IMAGE_ENTITY_TYPE: {
            "address": "0x00D617B4",
            "window_bytes": TAG10_WEAPON_IMAGE_WINDOW_BYTES,
            "stride_bytes": TAG10_WEAPON_IMAGE_STRIDE,
            "image_backing": (
                "the .data section is file-backed at this VA (section virtual range "
                "0x007F1000..0x009C1F47, pointer_to_raw_data 0x7F1000); the bytes "
                "are static pre-runtime content"),
            "runtime_status": (
                "the writer that produces runtime values is UNKNOWN; no runtime-final "
                "value and no runtime readiness is claimed. FUN_006F6EC0 is an "
                "instruction-proven READER of +0x18/+0x24 (IMUL ...,0x6C at "
                "0x006F6F29 and MOVSS from the stored float at 0x006F6F19): it "
                "performs no source write. It allocates fresh heap objects "
                "(0x0095A8D4), constructs them (0x004FBFD0 stored, 25x12B sub-objects "
                "via the CRT element-construction loop 0x0095ACA0) and stores the "
                "object pointer into the CURRENT element's +0x48 pointer slot "
                "(MOV dword ptr [EAX + 0x00D617FC],EDI at 0x006F70BB, where EAX is "
                "the element offset product restored from [EBP + -0x20] at "
                "0x006F70B8); its stores target runtime cache state and this module "
                "never reads them as source bytes"),
            "window_provenance": (
                "the canonical 0x28-byte consumer window (+0x00..+0x27 of each "
                "0x50-stride element) is unchanged. The four decoded fields are "
                "FUN_006F70F0's instruction-proven reads +0x00 (0x006F717B), +0x04 "
                "(0x006F71B8), +0x18 (0x006F728F) and +0x24 (0x006F739F); the "
                "remaining window bytes keep no field type. FUN_006F6EC0 reads the "
                "same grid (LEA ECX,[EAX+EAX*0x4] 0x006F6F10 / SHL ECX,0x4 "
                "0x006F6F13 with EAX a 0..0x29 loop counter at 0x006F6EFE) and adds "
                "no source field"),
            "prior_capture": (
                "analysis/porting_support_tag10_initialization_closure.json holds the "
                "earlier read-only capture of the same domains; this module's "
                "constants follow the raw instruction text, including the corrected "
                "0x3C index-window scale"),
        },
        "not_used_as_evidence": [
            "db/derived/infantry/cmbs_support_wave27.json is a legacy Ghidra capture "
            "comparison artifact, never a PE input",
            "no Ghidra snapshot bytes are copied into a record; every raw byte in "
            "this module comes from the PE file",
            "analysis/porting_support_tag9_dependency_closure.json is read-only "
            "function evidence for the pair key domain (addresses, guards and "
            "instruction boundaries); no byte of it is used as a record's raw data",
        ],
    }


def _scope_limits() -> List[str]:
    return [
        "source-side extraction only: no CMSF2 offset, host row, asset reference or "
        "runtime slot is declared or chosen",
        "no table capacity is inferred: an empty caller set is reported as "
        "not_referenced and never as a zero-row table",
        "type_tag 8 and type_tag 11 records are the single evidenced purchase-value "
        "DWORD, not complete records",
        "type_tag 7 records cover the 0x10-byte consumer window of a 0x18-stride row; "
        "the row tail 0x10..0x17 has no captured consumer, was never read, and is "
        "therefore absent from raw_bytes and from unknown_spans",
        "unknown_spans only ever describe bytes inside a record's canonical raw "
        "window; unread stride bytes outside that window are reported separately in "
        "row_stride_unread_ranges and are not claimed as preserved data",
        "type_tag 9 payloads are de-duplicated by payload index while every selector "
        "keeps its own owner edge",
        "type_tag 9 payload +0x04, +0x08, +0x0C, +0x10, +0x14, +0x18..+0x30 and "
        "+0x5C are decoded with UNKNOWN external identity: +0x04 is a row self-key "
        "compared against a 16-bit stream value (the 2-byte MOVZX at 0x006ED8D1 is "
        "a lower-half alias of the same coordinate, not a second field), +0x08/"
        "+0x0C/+0x10 are indices into a runtime \"name\" container, +0x14 is a raw "
        "32-bit index, +0x1C/+0x20/+0x24 are float32 inputs, +0x28/+0x30 are "
        "signed i32 values, +0x18/+0x2C are raw 32-bit bit patterns with UNKNOWN "
        "signedness, and +0x5C is a NUL-scanned token. No Name, model, descriptor "
        "or Ammo reference is emitted for them, and the 23-row key scan of "
        "FUN_006ED5A0 is a consumer search bound, not a table capacity",
        "the 60 enumerated absolute-displacement payload accesses are dispositioned "
        f"in {EVIDENCE_TAG9_ABSOLUTE_READ_SET}; the five previously unattributed "
        "sites are proven by the saved listing contexts in "
        f"{EVIDENCE_TAG9_RAW_FUNCTION_BODIES} (each has an immediately preceding "
        "row*0x188 IMUL) but still have no Function definition, so no function, "
        "ABI or caller is attributed. The +0x5C NUL scan has no native row bound, "
        "so this extraction does not claim an exact count of unread tail bytes; an "
        "in-row NUL bounds the emitted token only, and an unterminated row stays "
        "UNKNOWN. The ambiguous row-1 immediates 0x00B82524/0x00B82528/0x00B8252C "
        "are not payload fields",
        "FUN_007B74E0 receives this (PUSH EBX at 0x006ED340) at 0x006ED35C and "
        "0x006ED3C7 and only registers that object pointer; it dereferences nothing, "
        "so it reads and writes no payload byte. The payload base the map-copy branch "
        "pushes at 0x006ED390 is only propagated to 0x005024C0 and never loaded, and "
        "the this+0x108/+0x10C/+0x110/+0x114/+0x124 and runtime_object+0x4 stores are "
        "consumer-side writes: none of them is a payload field or a payload read",
        f"type_tag 9 payload +0x14 indexes the 0x"
        f"{TAG9_PARAMETER_WINDOW_BASE_VA:08X} + index*0x"
        f"{TAG9_PARAMETER_WINDOW_STRIDE:X} consumer window (0x"
        f"{TAG9_PARAMETER_WINDOW_BYTES:X} bytes). That window is a native address "
        "calculation, not a proven table origin: the exact address 0x"
        f"{TAG9_PARAMETER_WINDOW_BASE_VA:08X} has one xref, but the same 0x20-scaled "
        "expression is also read at the neighboring constants 0xB7EB8C/0xB7EB90/"
        "0xB7EB94/0xB7EB98/0xB7EB9C/0xB7EBA4/0xB7EBA5. Those eight constants' "
        "instruction-proven reads are emitted as one "
        f"{TAG9_PARAMETER_READ_SET_ENTITY_TYPE} record per referenced index "
        f"(the 0x{TAG9_READ_SET_WINDOW_BYTES:X}-byte read-set bounding window "
        f"0x{TAG9_READ_SET_LOW_VA:08X}..0x{TAG9_READ_SET_HIGH_VA:08X}); that "
        "record is a read-set description keyed by the index value, never an "
        "element record: 0x00B7EBA0 - 0x00B7EB8C = 0x14 is not a multiple of "
        "the 0x20 stride, so the stride-aligned element anchor, per-index "
        "element membership, element count, physical base and runtime writer "
        "stay UNKNOWN, and no element geometry is asserted. No element count, "
        "physical allocation or runtime writer is claimed for either record, "
        "and no zero guard is observed at the captured site or between "
        "the payload load and the scaled read (index 0 is a legitimate operand)",
        f"type_tag 10 row +0x00 resolves to the 0x"
        f"{TAG10_INDEX_WINDOW_BASE_VA:08X} + index*0x"
        f"{TAG10_INDEX_WINDOW_STRIDE:X} consumer window (0x"
        f"{TAG10_INDEX_WINDOW_BYTES:X} bytes); that window is an address "
        "calculation, not a proven table origin, and the consumer has no bound "
        "check, so no capacity is claimed",
        f"type_tag 10 entry weapon ids resolve to the 0x"
        f"{TAG10_WEAPON_IMAGE_BASE_VA:08X} + id*0x"
        f"{TAG10_WEAPON_IMAGE_STRIDE:X} source-image record (0x"
        f"{TAG10_WEAPON_IMAGE_WINDOW_BYTES:X} bytes = FUN_006F70F0's proven "
        "consumer window +0x00/+0x04/+0x18/+0x24). Those are file-backed static "
        "image bytes: the runtime writer is UNKNOWN, a nonzero stored dword does not "
        "prove that no writer exists, and no runtime-final value, weapon category or "
        "runtime readiness is claimed. FUN_006F6EC0 is an instruction-proven "
        "READER of +0x18/+0x24 that performs no source write; its heap objects and "
        "the current element's +0x48 pointer slot are runtime cache state and are "
        "never read as source bytes",
        "a type_tag 10 source-image +0x18 Ammo index resolves to the existing CMBS "
        "Ammo row identity only inside the emitted Ammo row domain; out-of-domain "
        "values are reported as such and never clamped",
        "the Ammo id in a type_tag 9 pair is the FUN_005148C0 key, whose consumers "
        "index the CMBS Ammo table at 0x00C047F0 + id*0x6C; the source identity is "
        "closed to the existing Ammo row index, while the row bytes, the runtime "
        "count and any host Ammo identity stay outside this module. Ids outside the "
        "helper's 1..0x239 guard are reported as guard-rejected non-targets and are "
        "never folded into Ammo row 0",
        "no file is written and no side effect is performed: the function only reads "
        "PE bytes and returns Python objects",
    ]


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

def _ammo_catalog_ids(ammo_records: Any) -> Optional[set]:
    """Returns the source indexes of the caller's emitted Ammo records.

    ``ammo_records`` is either ``None`` or the sequence of canonical
    ``entity_type == "ammo"`` source-field records the Ammo extractor emitted.
    Each element must carry that exact entity type and an integer
    ``source_index``; a bare integer (or any alias) is rejected, because an id
    set does not prove that a record was actually emitted.
    """
    if ammo_records is None:
        return None
    if isinstance(ammo_records, (str, bytes, dict)):
        raise ValueError(
            "ammo_records must be None or the sequence of emitted Ammo records")
    try:
        entries = list(ammo_records)
    except TypeError as exc:
        raise ValueError(
            "ammo_records must be None or the sequence of emitted Ammo records"
        ) from exc
    ids: set = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError(
                f"ammo_records entry {entry!r} is not a source-field record mapping")
        if entry.get("entity_type") != AMMO_ENTITY_TYPE:
            raise ValueError(
                "ammo_records entry has entity_type "
                f"{entry.get('entity_type')!r}, expected {AMMO_ENTITY_TYPE!r}")
        value = entry.get("source_index")
        if type(value) is not int:
            raise ValueError(
                "ammo_records entry has no integer source_index coordinate")
        ids.add(value)
    return ids


def extract_support_source_records(
        pe: MiniPE,
        references_by_tag: dict[int, set[int]],
        ammo_records: Optional[Any] = None,
        ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Reads CMBS type_tag 7..11 support source records from the source PE.

    ``references_by_tag`` holds the caller-verified reachable source ids per type
    tag (formation direct slots plus recursive type_tag_3 pool candidates). Each
    provided id is read at its own native address; every referenced type_tag 9
    payload is read once per payload index while each selector keeps its own
    owner edge, every distinct payload +0x14 value emits one 0x00B7EBA0 consumer
    window, and every referenced type_tag 10 index/weapon id is read once.

    ``ammo_records`` is optional and must be either ``None`` or the sequence of
    emitted canonical ``entity_type == "ammo"`` source-field records (each with
    an integer ``source_index``) that the caller already produced. Its presence
    verifies that a resolved Ammo reference points at an actually emitted
    record; a bare id collection is rejected. When it is omitted the identity
    coordinate is still reported but catalog emission is not asserted.

    Returns ``(records, metadata)``. Records are canonical
    ``cmx2-aio-source-fields/v1`` rows; metadata carries the per-tag reference
    status (including ``not_referenced`` for an empty set), the identity
    domains, the shared-payload ownership map, the conditional dependencies, the
    index reference edges with owner and target coordinates, every unresolved
    dependency, and the native evidence.
    """
    ids_by_tag, tag_summary = _normalise_references(references_by_tag)
    summary_by_tag = {entry["type_tag"]: entry for entry in tag_summary}
    ammo_catalog_ids = _ammo_catalog_ids(ammo_records)

    references: List[Dict[str, Any]] = []
    unresolved: List[Dict[str, Any]] = []
    by_entity: Dict[str, List[Dict[str, Any]]] = {
        TAG7_ENTITY_TYPE: [],
        TAG8_ENTITY_TYPE: [],
        TAG9_SELECTOR_ENTITY_TYPE: [],
        TAG9_PAYLOAD_ENTITY_TYPE: [],
        TAG9_PARAMETER_WINDOW_ENTITY_TYPE: [],
        TAG9_PARAMETER_READ_SET_ENTITY_TYPE: [],
        TAG10_ENTITY_TYPE: [],
        TAG10_INDEX_WINDOW_ENTITY_TYPE: [],
        TAG10_WEAPON_IMAGE_ENTITY_TYPE: [],
        TAG11_ENTITY_TYPE: [],
    }
    selector_payload_index: Dict[int, int] = {}

    def note_row_failure(tag: int, index: int, stage: str, exc: Exception) -> None:
        summary_by_tag[tag]["not_parsed_ids"].append(index)
        unresolved.append({
            "stage": stage,
            "type_tag": tag,
            "source_index": index,
            "reason": "row_not_file_backed",
            "detail": str(exc),
        })

    for index in ids_by_tag[7]:
        try:
            by_entity[TAG7_ENTITY_TYPE].append(_build_tag7_record(pe, index))
        except SourceRangeNotFileBacked as exc:
            note_row_failure(7, index, "type_tag_7_row_read", exc)
            continue
        summary_by_tag[7]["parsed_ids"].append(index)

    for index in ids_by_tag[8]:
        try:
            by_entity[TAG8_ENTITY_TYPE].append(_build_tag8_record(pe, index))
        except SourceRangeNotFileBacked as exc:
            note_row_failure(8, index, "type_tag_8_row_read", exc)
            continue
        summary_by_tag[8]["parsed_ids"].append(index)

    for index in ids_by_tag[9]:
        try:
            record = _build_tag9_selector_record(pe, index)
        except SourceRangeNotFileBacked as exc:
            note_row_failure(9, index, "type_tag_9_selector_read", exc)
            continue
        by_entity[TAG9_SELECTOR_ENTITY_TYPE].append(record)
        summary_by_tag[9]["parsed_ids"].append(index)
        selector_payload_index[index] = _field_by_name(
            record, "payload_index")["value"]

    for index in ids_by_tag[10]:
        try:
            by_entity[TAG10_ENTITY_TYPE].append(_build_tag10_record(pe, index))
        except SourceRangeNotFileBacked as exc:
            note_row_failure(10, index, "type_tag_10_row_read", exc)
            continue
        summary_by_tag[10]["parsed_ids"].append(index)

    for index in ids_by_tag[11]:
        try:
            by_entity[TAG11_ENTITY_TYPE].append(_build_tag11_record(pe, index))
        except SourceRangeNotFileBacked as exc:
            note_row_failure(11, index, "type_tag_11_row_read", exc)
            continue
        summary_by_tag[11]["parsed_ids"].append(index)

    # type_tag 10 windows: both are de-duplicated by the id the tag-10 rows
    # carry, because the captured consumer reaches them only through those rows.
    tag10_index_windows: Dict[int, int] = {}
    tag10_weapon_ids: Dict[int, int] = {}
    for record in by_entity[TAG10_ENTITY_TYPE]:
        tag10_index_windows.setdefault(
            _field_by_name(record, "row_index_into_0x00B7ED28")["value"], 0)
        for slot in range(TAG10_ENTRY_COUNT):
            try:
                weapon_id = _field_by_name(
                    record, f"source_runtime_weapon_pair[{slot}]"
                            ".runtime_weapon_id")["value"]
            except KeyError:
                break
            tag10_weapon_ids.setdefault(weapon_id, 0)
    for window_index in sorted(tag10_index_windows):
        try:
            by_entity[TAG10_INDEX_WINDOW_ENTITY_TYPE].append(
                _build_tag10_index_window_record(pe, window_index))
        except SourceRangeNotFileBacked as exc:
            unresolved.append({
                "stage": "type_tag_10_index_window_read",
                "type_tag": 10,
                "window_index": window_index,
                "reason": "index_window_not_file_backed",
                "detail": str(exc),
            })
    for weapon_id in sorted(tag10_weapon_ids):
        try:
            by_entity[TAG10_WEAPON_IMAGE_ENTITY_TYPE].append(
                _build_tag10_weapon_image_record(pe, weapon_id))
        except SourceRangeNotFileBacked as exc:
            unresolved.append({
                "stage": "type_tag_10_weapon_image_read",
                "type_tag": 10,
                "weapon_id": weapon_id,
                "reason": "weapon_image_row_not_file_backed",
                "detail": str(exc),
            })
    tag10_index_records = {record["source_index"]: record
                           for record in by_entity[TAG10_INDEX_WINDOW_ENTITY_TYPE]}
    tag10_weapon_records = {record["source_index"]: record
                            for record in by_entity[TAG10_WEAPON_IMAGE_ENTITY_TYPE]}

    # Shared payloads: one record per payload index, owners kept per selector.
    payload_owners: Dict[int, List[int]] = {}
    for selector_index in sorted(selector_payload_index):
        payload_owners.setdefault(
            selector_payload_index[selector_index], []).append(selector_index)
    for payload_index in sorted(payload_owners):
        try:
            by_entity[TAG9_PAYLOAD_ENTITY_TYPE].append(
                _build_tag9_payload_record(pe, payload_index))
        except SourceRangeNotFileBacked as exc:
            unresolved.append({
                "stage": "type_tag_9_payload_read",
                "type_tag": 9,
                "payload_index": payload_index,
                "reason": "payload_row_not_file_backed",
                "detail": str(exc),
                "owner_selector_indices": payload_owners[payload_index],
            })

    payload_records = {record["source_index"]: record
                       for record in by_entity[TAG9_PAYLOAD_ENTITY_TYPE]}

    # Payload +0x14 reaches the 0x00B7EBA0 consumer window; one record per
    # distinct index, de-duplicated by the value the emitted payload rows carry.
    # Owner payload indices are kept for the metadata and for a failed read.
    parameter_window_owners: Dict[int, List[int]] = {}
    for record in by_entity[TAG9_PAYLOAD_ENTITY_TYPE]:
        parameter_index = _field_by_name(
            record, "parameter_index_raw_u32")["value"]
        parameter_window_owners.setdefault(parameter_index, []).append(
            record["source_index"])
    for parameter_index in sorted(parameter_window_owners):
        scaled = parameter_index << TAG9_PARAMETER_INDEX_SHIFT
        unwrapped_va = (TAG9_PARAMETER_WINDOW_BASE_VA
                        + parameter_index * TAG9_PARAMETER_WINDOW_STRIDE)
        if (scaled >= TAG9_ADDRESS_SPACE_LIMIT
                or unwrapped_va >= TAG9_ADDRESS_SPACE_LIMIT):
            # The native SHL/base add are 32-bit; the non-wrapping expression
            # this module reports cannot express the wrapped target, so the
            # raw value is preserved instead of being wrapped or clamped.
            unresolved.append({
                "stage": "type_tag_9_parameter_window_address",
                "type_tag": 9,
                "parameter_index": parameter_index,
                "reason": "parameter_index_wraps_32bit_address_space",
                "native_scaled_value": f"0x{scaled & 0xFFFFFFFF:08X}",
                "non_wrapping_va": f"0x{unwrapped_va:X}",
                "detail": (
                    "the payload +0x14 raw value shifts to a 32-bit wrapped target, "
                    "so the non-wrapping 0x00B7EBA0 + index*0x20 geometry cannot "
                    "express it. The original value is kept here; it is not wrapped, "
                    "clamped or turned into a capacity"),
                "owner_payload_indices": parameter_window_owners[parameter_index],
            })
            continue
        try:
            by_entity[TAG9_PARAMETER_WINDOW_ENTITY_TYPE].append(
                _build_tag9_parameter_window_record(pe, parameter_index))
        except SourceRangeNotFileBacked as exc:
            unresolved.append({
                "stage": "type_tag_9_parameter_window_read",
                "type_tag": 9,
                "parameter_index": parameter_index,
                "reason": "parameter_window_not_file_backed",
                "detail": str(exc),
                "owner_payload_indices": parameter_window_owners[parameter_index],
            })
    tag9_parameter_records = {
        record["source_index"]: record
        for record in by_entity[TAG9_PARAMETER_WINDOW_ENTITY_TYPE]}

    # The wider read side of the same 0x20-scaled index expression: one
    # 26-byte read-set bounding window per distinct parameter index, emitted
    # only for indices the canonical windows were emitted for (a wrapped or
    # not-file-backed canonical window leaves its index unresolved above, so
    # no read-set window is claimed for it either).
    for parameter_index in sorted(tag9_parameter_records):
        try:
            by_entity[TAG9_PARAMETER_READ_SET_ENTITY_TYPE].append(
                _build_tag9_parameter_read_set_record(pe, parameter_index))
        except SourceRangeNotFileBacked as exc:
            unresolved.append({
                "stage": "type_tag_9_parameter_read_set_read",
                "type_tag": 9,
                "parameter_index": parameter_index,
                "reason": "parameter_read_set_not_file_backed",
                "detail": str(exc),
                "owner_payload_indices": parameter_window_owners[parameter_index],
            })
    tag9_read_set_records = {
        record["source_index"]: record
        for record in by_entity[TAG9_PARAMETER_READ_SET_ENTITY_TYPE]}

    for record in by_entity[TAG9_SELECTOR_ENTITY_TYPE]:
        payload_index = _field_by_name(record, "payload_index")["value"]
        target_va = TAG9_PAYLOAD_BASE_VA + payload_index * TAG9_PAYLOAD_ROW_STRIDE
        if payload_index in payload_records:
            resolution = "emitted_source_record"
            reason = (
                "the selector's +0x00 DWORD indexes the shared 0x188-stride payload "
                "table; the payload record was emitted for this index and is shared "
                "by every referencing selector")
        else:
            resolution = "unresolved"
            reason = (
                "the selector's +0x00 DWORD indexes the shared 0x188-stride payload "
                "table, but that row is not file-backed in this image, so no payload "
                "record exists for this index")
        references.append(_support_reference(
            record, "payload_index", TAG9_PAYLOAD_ENTITY_TYPE, payload_index,
            resolution,
            (f"{TAG9_PAYLOAD_ENTITY_TYPE}[{payload_index}]"
             if payload_index in payload_records else None),
            target_va, reason,
            [f"{EVIDENCE_LISTING}#0x0072D9BE", f"{EVIDENCE_LISTING}#0x0072D9C6",
             _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED2A2"),
             _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED364")]))

    for record in by_entity[TAG9_PAYLOAD_ENTITY_TYPE]:
        for slot in range(TAG9_PAYLOAD_PAIR_COUNT):
            field_name = f"source_ammo_pair[{slot}].source_ammo_id"
            ammo_id = _field_by_name(record, field_name)["value"]
            in_helper_domain = (
                TAG9_PAIR_HELPER_ACCEPTED_ID_MIN
                <= ammo_id <= TAG9_PAIR_HELPER_ACCEPTED_ID_MAX)
            in_catalog = (ammo_catalog_ids is None
                          or ammo_id in ammo_catalog_ids)
            if in_helper_domain and in_catalog:
                references.append(_support_reference(
                    record, field_name, AMMO_IDENTITY_DOMAIN, ammo_id,
                    "referenced_source_record_index",
                    f"{AMMO_ENTITY_TYPE}[{ammo_id}]",
                    AMMO_TABLE_VA + ammo_id * AMMO_ROW_STRIDE,
                    "the pair id is the id argument of FUN_005148C0 at 0x006ED418 "
                    "(PUSH dword ptr [ESI] at 0x006ED416). That helper accumulates "
                    "(id, count) in a std::map<int,int>, and its consumers scale the "
                    "node key at +0x10 by 0x6C over the CMBS Ammo table: FUN_005150C0 "
                    "reads 0x00C04848 + key*0x6C (Ammo row +0x58) and FUN_00514D20 "
                    "reads 0x00C04828 + key*0x6C (Ammo row +0x38); FUN_00514C30 "
                    "re-inserts node +0x10/+0x14 through FUN_005148C0, which pins "
                    "those node fields to this id and the count. The id is therefore "
                    "a CMBS Ammo row identity, so it resolves to the existing Ammo "
                    "source row index. The row is emitted by the Ammo extractor and "
                    "is neither re-emitted here nor mapped to a host Ammo id, and "
                    "this index-domain resolution is not the same claim as a byte "
                    "read of that row",
                    [_tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED416"),
                     _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED418"),
                     f"{EVIDENCE_TAG9_DEPENDENCY}#FUN_005148C0@0x005148F7",
                     f"{EVIDENCE_TAG9_DEPENDENCY}#FUN_005148C0@0x005149A1",
                     f"{EVIDENCE_TAG9_DEPENDENCY}#FUN_005150C0@0x005150E0",
                     f"{EVIDENCE_TAG9_DEPENDENCY}#FUN_005150C0@0x005150E7",
                     f"{EVIDENCE_TAG9_DEPENDENCY}#FUN_00514D20@0x00514D81",
                     f"{EVIDENCE_TAG9_DEPENDENCY}#FUN_00514C30@0x00514C55"]))
            elif in_helper_domain:
                references.append(_support_reference(
                    record, field_name, AMMO_IDENTITY_DOMAIN, ammo_id,
                    "unresolved_ammo_row_absent_from_caller_catalog", None, None,
                    "the pair id is inside FUN_005148C0's accepted 1..0x239 domain "
                    "and is therefore a CMBS Ammo row index, but the caller-supplied "
                    "Ammo catalog has no row with this id, so the existing emitted "
                    "Ammo source record cannot be confirmed. The identity is not "
                    "widened and no Ammo row is synthesized",
                    [_tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED416"),
                     _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED418"),
                     f"{EVIDENCE_TAG9_DEPENDENCY}#FUN_005148C0@0x005148F7"]))
            else:
                references.append(_support_reference(
                    record, field_name, TAG9_PAIR_REJECTED_DOMAIN, ammo_id,
                    "guarded_out_by_helper_id_domain", None, None,
                    "the pair id is the id argument of FUN_005148C0 at 0x006ED418, "
                    "but it is outside the helper's accepted 1..0x239 domain "
                    "(LEA EAX,[id - 1]; CMP EAX,0x238; JA at "
                    "0x005148F7..0x005148FF), so FUN_005148C0 returns before any map "
                    "insert. This is a proven non-target, not an unread one: the call "
                    "addresses no Ammo row, and id 0 in particular must not be "
                    "aliased to the Ammo row-0 sentinel",
                    [_tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED416"),
                     _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED418"),
                     f"{EVIDENCE_TAG9_DEPENDENCY}#FUN_005148C0@0x005148F7",
                     f"{EVIDENCE_TAG9_DEPENDENCY}#FUN_005148C0@0x005148FF"]))

    # Each payload row's +0x14 value reaches exactly one 4-byte window. The
    # reference keeps the owner's exact field coordinates and points at the
    # emitted record's own VA/offset/size; when the native 32-bit shift/base add
    # wraps, or the target is not file-backed, it stays unresolved with the raw
    # value preserved instead of being clamped or counted as a capacity.
    for record in by_entity[TAG9_PAYLOAD_ENTITY_TYPE]:
        parameter_index = _field_by_name(
            record, "parameter_index_raw_u32")["value"]
        window_record = tag9_parameter_records.get(parameter_index)
        scaled = parameter_index << TAG9_PARAMETER_INDEX_SHIFT
        non_wrapping_va = (TAG9_PARAMETER_WINDOW_BASE_VA
                           + parameter_index * TAG9_PARAMETER_WINDOW_STRIDE)
        wraps = (scaled >= TAG9_ADDRESS_SPACE_LIMIT
                 or non_wrapping_va >= TAG9_ADDRESS_SPACE_LIMIT)
        if window_record is not None:
            parameter_resolution = "emitted_source_record"
            parameter_va: Optional[int] = non_wrapping_va
            parameter_reason = (
                "the payload +0x14 DWORD is moved to EAX, shifted left by 0x5 and "
                "read at 0x00B7EBA0 + index*0x20 (0x006ED4CA/0x006ED4CD/"
                "0x006ED4D0) with no guard in the captured sequence. The emitted "
                "record is the "
                "4-byte signed-i32 window that instruction addresses. The window is "
                "a consumer address calculation, not a proven table origin, and no "
                "element count, Ammo/weapon identity or runtime value is implied")
        elif wraps:
            parameter_resolution = (
                "unresolved_parameter_index_wraps_32bit_address_space")
            parameter_va = None
            parameter_reason = (
                "the payload +0x14 raw value shifts into a 32-bit wrapped address, "
                "so the non-wrapping 0x00B7EBA0 + index*0x20 geometry this module "
                "reports cannot express the native target. The raw value is "
                "preserved and is not wrapped, clamped or treated as a capacity")
        else:
            parameter_resolution = "unresolved_parameter_window_not_file_backed"
            parameter_va = None
            parameter_reason = (
                "the payload +0x14 DWORD scales to 0x00B7EBA0 + index*0x20, but that "
                "exact range is not file-backed in this image, so no window record "
                "was emitted and no byte is presented as table content")
        reference = _support_reference(
            record, "parameter_index_raw_u32", TAG9_PARAMETER_WINDOW_ENTITY_TYPE,
            parameter_index, parameter_resolution,
            (f"{TAG9_PARAMETER_WINDOW_ENTITY_TYPE}[{parameter_index}]"
             if window_record is not None else None),
            parameter_va, parameter_reason,
            [_tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED4C7"),
             _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED4CA"),
             _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED4CD"),
             _tag9_listing(_TAG9_CONSTRUCTOR_LISTING, "0x006ED4D0")])
        if window_record is not None:
            reference["target_raw_offset"] = window_record["raw_offset"]
            reference["target_raw_size"] = window_record["raw_size"]
        else:
            reference["unwrapped_target_va"] = f"0x{non_wrapping_va:X}"
        references.append(reference)

        # The same +0x14 value also drives the wider instruction-proven read
        # side of the 0x20-scaled expression. One edge per payload row, tied to
        # the read-set window emitted for this index (present exactly when the
        # canonical window was emitted and its own read stayed file-backed).
        read_set_record = tag9_read_set_records.get(parameter_index)
        read_set_va = (TAG9_READ_SET_LOW_VA
                       + parameter_index * TAG9_PARAMETER_WINDOW_STRIDE)
        if read_set_record is not None:
            read_set_resolution = "emitted_source_record"
            read_set_reason = (
                "the payload +0x14 DWORD feeds the same SHL-0x5 index "
                "expression at eight further instruction-proven read points "
                "(0x00B7EB8C/0xB7EB90/0xB7EB94/0xB7EB98/0xB7EB9C by "
                "FUN_006EEFD0/FUN_006EF5EE-block/FUN_006E90B0/FUN_006EAC70, "
                "0x00B7EBA4 by FUN_006E8C10 and 0x00B7EBA5 by the "
                "0x006EF813-block, beside the canonical 0x00B7EBA0 read). The "
                f"emitted record is the {TAG9_READ_SET_WINDOW_BYTES:X}-byte "
                "read-set bounding window those points cover for this index "
                "value; it is a read-set description, not an element record, "
                "and asserts no element geometry, capacity or runtime value")
        else:
            read_set_resolution = "unresolved_parameter_read_set_not_file_backed"
            read_set_reason = (
                "the read-set bounding window for this index is not file-backed "
                "in this image, so no read-set record was emitted; the canonical "
                "4-byte window and its reference above are unaffected")
        reference = _support_reference(
            record, "parameter_index_raw_u32",
            TAG9_PARAMETER_READ_SET_ENTITY_TYPE, parameter_index,
            read_set_resolution,
            (f"{TAG9_PARAMETER_READ_SET_ENTITY_TYPE}[{parameter_index}]"
             if read_set_record is not None else None),
            (read_set_va if read_set_record is not None else None),
            read_set_reason,
            [f"{EVIDENCE_TAG9_PARAMETER_READ_SET}#read_set_by_constant",
             f"{EVIDENCE_TAG9_PARAMETER_READ_SET}#sites.S1",
             f"{EVIDENCE_TAG9_PARAMETER_READ_SET}#sites.S2",
             f"{EVIDENCE_TAG9_PARAMETER_READ_SET}#sites.S3a",
             f"{EVIDENCE_TAG9_PARAMETER_READ_SET}#sites.S4",
             f"{EVIDENCE_TAG9_PARAMETER_READ_SET}#sites.S6",
             f"{EVIDENCE_TAG9_PARAMETER_READ_SET}#sites.S7"])
        if read_set_record is not None:
            reference["target_raw_offset"] = read_set_record["raw_offset"]
            reference["target_raw_size"] = read_set_record["raw_size"]
        else:
            reference["unwrapped_target_va"] = f"0x{read_set_va:X}"
        references.append(reference)

    for record in by_entity[TAG10_ENTITY_TYPE]:
        row_index = _field_by_name(record, "row_index_into_0x00B7ED28")["value"]
        window_record = tag10_index_records.get(row_index)
        window_va = (TAG10_INDEX_WINDOW_BASE_VA
                     + row_index * TAG10_INDEX_WINDOW_STRIDE)
        if window_record is not None:
            window_resolution = "emitted_source_record"
            window_reason = (
                "FUN_006F70F0 scales row +0x00 by 0x3C (MOV ESI,EAX / SHL 0x4 / "
                "SUB ESI,EAX / SHL 0x2 at 0x006F748C..0x006F7493) and reads the "
                f"0x{TAG10_INDEX_WINDOW_BYTES:X}-byte window at "
                f"0x{TAG10_INDEX_WINDOW_BASE_VA:08X} + value*0x3C; the window record "
                "was emitted for this index. The window is a consumer address "
                "calculation, not a proven table origin, and the consumer performs "
                "no bound check on the index")
        else:
            window_resolution = "unresolved"
            window_reason = (
                "FUN_006F70F0 scales row +0x00 by 0x3C and reads the window at "
                f"0x{TAG10_INDEX_WINDOW_BASE_VA:08X} + value*0x3C, but that range is "
                "not file-backed in this image and no window record was emitted")
        references.append(_support_reference(
            record, "row_index_into_0x00B7ED28",
            TAG10_INDEX_WINDOW_ENTITY_TYPE, row_index,
            window_resolution,
            (f"{TAG10_INDEX_WINDOW_ENTITY_TYPE}[{row_index}]"
             if window_record is not None else None),
            window_va, window_reason,
            [f"{EVIDENCE_LISTING}#0x006F7486", f"{EVIDENCE_LISTING}#0x006F748C",
             f"{EVIDENCE_LISTING}#0x006F748E", f"{EVIDENCE_LISTING}#0x006F7491",
             f"{EVIDENCE_LISTING}#0x006F7493", f"{EVIDENCE_LISTING}#0x006F754F",
             f"{EVIDENCE_LISTING}#0x006F7771"]))
        for slot in range(TAG10_ENTRY_COUNT):
            name = f"source_runtime_weapon_pair[{slot}].runtime_weapon_id"
            try:
                weapon_id = _field_by_name(record, name)["value"]
            except KeyError:
                break
            weapon_record = tag10_weapon_records.get(weapon_id)
            weapon_va = (TAG10_WEAPON_IMAGE_BASE_VA
                         + weapon_id * TAG10_WEAPON_IMAGE_STRIDE)
            if weapon_record is not None:
                weapon_resolution = "emitted_source_record"
                weapon_reason = (
                    "the entry weapon id is multiplied by 0x50 (LEA EDI,[EAX+EAX*0x4] "
                    "then SHL EDI,0x4 at 0x006F7175/0x006F7178) and the source-image "
                    f"record at 0x{TAG10_WEAPON_IMAGE_BASE_VA:08X} + id*0x50 was "
                    f"read as the bounded "
                    f"0x{TAG10_WEAPON_IMAGE_WINDOW_BYTES:X}-byte consumer window "
                    "decoding the four instruction-proven accesses +0x00 "
                    "discriminator (0x006F717B), +0x04 flag (0x006F71B8), +0x18 "
                    "Ammo index (0x006F728F) and +0x24 float (0x006F739F). "
                    "FUN_006F6EC0 reads +0x18/+0x24 on the same grid without any "
                    "source write and builds a runtime cache object referenced from "
                    "this element's +0x48 pointer slot (outside this window). "
                    "These are static image bytes: the runtime writer is UNKNOWN "
                    "and no runtime-final value is claimed")
            else:
                weapon_resolution = "unresolved"
                weapon_reason = (
                    "the entry weapon id is multiplied by 0x50, but the source-image "
                    f"record at 0x{TAG10_WEAPON_IMAGE_BASE_VA:08X} + id*0x50 is not "
                    "file-backed in this image, so no record was emitted and no byte "
                    "is presented as a weapon definition")
            references.append(_support_reference(
                record, name, TAG10_WEAPON_IMAGE_ENTITY_TYPE, weapon_id,
                weapon_resolution,
                (f"{TAG10_WEAPON_IMAGE_ENTITY_TYPE}[{weapon_id}]"
                 if weapon_record is not None else None),
                weapon_va, weapon_reason,
                [f"{EVIDENCE_LISTING}#0x006F716D", f"{EVIDENCE_LISTING}#0x006F7175",
                 f"{EVIDENCE_LISTING}#0x006F7178", f"{EVIDENCE_LISTING}#0x006F717B",
                 f"{EVIDENCE_LISTING}#0x006F71B8", f"{EVIDENCE_LISTING}#0x006F728F",
                 f"{EVIDENCE_LISTING}#0x006F7392", f"{EVIDENCE_LISTING}#0x006F739F"]))

    # The +0x18 source-image Ammo index resolves to the existing CMBS Ammo row
    # identity. The optional ammo_records argument lets the caller verify that
    # the referenced row is actually emitted; without it the identity coordinate
    # is still closed, but catalog emission is not asserted.
    for record in by_entity[TAG10_WEAPON_IMAGE_ENTITY_TYPE]:
        ammo_index = _field_by_name(
            record, "source_image_ammo_index")["value"]
        in_source_image_domain = (
            TAG10_WEAPON_IMAGE_AMMO_INDEX_MIN
            <= ammo_index <= TAG10_WEAPON_IMAGE_AMMO_INDEX_MAX)
        in_catalog = (ammo_catalog_ids is None
                      or ammo_index in ammo_catalog_ids)
        if in_source_image_domain and in_catalog:
            resolution = "referenced_source_record_index"
            target_domain = AMMO_IDENTITY_DOMAIN
            reason = (
                "the +0x18 DWORD is multiplied by 0x6C at 0x006F728F and used to "
                "reach the CMBS Ammo rows (0x006F7296 reads Ammo +0x14 at "
                "0x00C04804), so it is a CMBS Ammo row index. The value lies inside "
                "the emitted Ammo row domain, so it resolves to that existing source "
                "Ammo row identity. Bytes are not read here and no host Ammo id is "
                "produced; the field is pre-runtime image content whose runtime "
                "writer is UNKNOWN")
            if ammo_catalog_ids is not None:
                reason += (
                    "; the caller-supplied Ammo catalog contains this id")
        elif in_source_image_domain:
            resolution = "unresolved_ammo_row_absent_from_caller_catalog"
            target_domain = AMMO_IDENTITY_DOMAIN
            reason = (
                "the +0x18 DWORD is a CMBS Ammo row index, but the caller-supplied "
                "Ammo catalog has no row with this id, so the emitted source record "
                "cannot be confirmed")
        else:
            resolution = "unresolved_ammo_index_outside_source_image_domain"
            target_domain = AMMO_IDENTITY_DOMAIN
            reason = (
                "the +0x18 DWORD is used as a CMBS Ammo row index with no observed "
                "bound check before IMUL 0x6C at 0x006F728F, and its value lies "
                f"outside the emitted Ammo row domain "
                f"{TAG10_WEAPON_IMAGE_AMMO_INDEX_MIN}.."
                f"0x{TAG10_WEAPON_IMAGE_AMMO_INDEX_MAX:X}; it is not clamped and no "
                "source Ammo row is claimed for it")
        references.append(_support_reference(
            record, "source_image_ammo_index", target_domain, ammo_index,
            resolution,
            (f"{AMMO_ENTITY_TYPE}[{ammo_index}]"
             if resolution == "referenced_source_record_index" else None),
            (AMMO_TABLE_VA + ammo_index * AMMO_ROW_STRIDE
             if resolution == "referenced_source_record_index" else None),
            reason,
            [f"{EVIDENCE_LISTING}#0x006F728F", f"{EVIDENCE_LISTING}#0x006F7296",
             f"{EVIDENCE_LISTING}#0x006F7392"]))

    for entry in tag_summary:
        if entry["status"] == "referenced" and not entry["parsed_ids"]:
            unresolved.append({
                "stage": "referenced_ids_not_emitted",
                "type_tag": entry["type_tag"],
                "reason": "all_referenced_rows_unreadable",
                "detail": (
                    "the caller supplied reachable ids for this type tag but none of "
                    "them produced a file-backed row, so no record was emitted"),
            })

    # Two different byte classes must not be described the same way:
    #   (a) unknown bytes INSIDE a record's canonical raw window; these are the
    #       record's own unknown_spans;
    #   (b) bytes of the native row stride OUTSIDE that window; they were never
    #       read, so they are absent from raw_bytes and from unknown_spans and
    #       are reported only as an unread stride range.
    row_stride_unread: List[Dict[str, Any]] = []
    for entity_type in (TAG7_ENTITY_TYPE, TAG8_ENTITY_TYPE,
                        TAG9_SELECTOR_ENTITY_TYPE, TAG9_PAYLOAD_ENTITY_TYPE,
                        TAG9_PARAMETER_WINDOW_ENTITY_TYPE,
                        TAG9_PARAMETER_READ_SET_ENTITY_TYPE,
                        TAG10_ENTITY_TYPE, TAG10_INDEX_WINDOW_ENTITY_TYPE,
                        TAG10_WEAPON_IMAGE_ENTITY_TYPE, TAG11_ENTITY_TYPE):
        records_for_entity = by_entity[entity_type]
        if not records_for_entity:
            continue
        geometry = records_for_entity[0]["row_geometry"]
        outside_ranges = geometry["unread_ranges_outside_canonical_raw"]
        internal_unknown = sum(
            record["byte_accounting"]["unknown_bytes"]
            for record in records_for_entity)
        if outside_ranges:
            row_stride_unread.append({
                "entity_type": entity_type,
                "record_count": len(records_for_entity),
                "row_stride_bytes": geometry["row_stride_bytes"],
                "canonical_raw_bytes": records_for_entity[0]["raw_size"],
                "unread_ranges_in_row": outside_ranges,
                "accounted_in_raw_bytes": False,
                "accounted_in_unknown_spans": False,
                "detail": (
                    "these stride bytes lie outside the captured consumer window, "
                    "so they were never read: they are not part of raw_bytes, are "
                    "not listed in unknown_spans, and carry no decoded field or "
                    "preserved payload"),
            })
            unresolved.append({
                "stage": "row_stride_bytes_outside_canonical_window",
                "entity_type": entity_type,
                "record_count": len(records_for_entity),
                "reason": "outside_canonical_raw_window",
                "detail": (
                    "the canonical record stops at the captured consumer window; "
                    "the remaining stride bytes were not read, so nothing is "
                    "reported for them beyond this unread range"),
            })
        if internal_unknown:
            unresolved.append({
                "stage": "canonical_window_unknown_bytes",
                "entity_type": entity_type,
                "record_count": len(records_for_entity),
                "unknown_bytes_total": internal_unknown,
                "reason": "no_decoded_field_for_bytes_inside_window",
                "detail": (
                    "these bytes ARE inside the canonical raw window and are listed "
                    "per record in unknown_spans; no decoded field covers them, "
                    "their semantics stay UNKNOWN, and they are never decoded from a "
                    "sibling domain or a host layout"),
            })

    records: List[Dict[str, Any]] = []
    for entity_type in (TAG7_ENTITY_TYPE, TAG8_ENTITY_TYPE,
                        TAG9_SELECTOR_ENTITY_TYPE, TAG9_PAYLOAD_ENTITY_TYPE,
                        TAG9_PARAMETER_WINDOW_ENTITY_TYPE,
                        TAG9_PARAMETER_READ_SET_ENTITY_TYPE,
                        TAG10_ENTITY_TYPE, TAG10_INDEX_WINDOW_ENTITY_TYPE,
                        TAG10_WEAPON_IMAGE_ENTITY_TYPE, TAG11_ENTITY_TYPE):
        records.extend(sorted(by_entity[entity_type],
                              key=lambda item: item["source_index"]))

    resolution_resolved = ("emitted_source_record",
                           "referenced_source_record_index")
    resolution_proven_non_target = ("guarded_out_by_helper_id_domain",)
    unresolved_references = [
        reference for reference in references
        if reference["target_resolution"] not in resolution_resolved
        and reference["target_resolution"] not in resolution_proven_non_target]
    shared_payloads = {
        "domain": TAG9_PAYLOAD_ENTITY_TYPE,
        "table_va": f"0x{TAG9_PAYLOAD_BASE_VA:08X}",
        "stride_bytes": TAG9_PAYLOAD_ROW_STRIDE,
        "unique_payload_count": len(payload_records),
        "owner_edges": sum(len(owners) for owners in payload_owners.values()),
        "owners": {str(payload_index): payload_owners[payload_index]
                   for payload_index in sorted(payload_owners)},
        "duplicate_owner_edges": (
            sum(len(owners) for owners in payload_owners.values())
            - len(payload_owners)),
        "decoded_field_offsets": [
            TAG9_PAYLOAD_SELF_KEY_OFFSET,
            *TAG9_PAYLOAD_NAME_INDEX_OFFSETS,
            TAG9_PAYLOAD_PARAMETER_INDEX_OFFSET,
            *TAG9_PAYLOAD_RAW_FIELD_OFFSETS,
            TAG9_PAYLOAD_STRING_OFFSET,
            *[TAG9_PAYLOAD_PAIR_OFFSET + slot * TAG9_PAYLOAD_PAIR_STRIDE
              for slot in range(TAG9_PAYLOAD_PAIR_COUNT)]],
        "string_token_policy": (
            f"+0x{TAG9_PAYLOAD_STRING_OFFSET:02X} is a NUL-scanned token read by "
            f"{TAG9_PAYLOAD_STRING_CONSUMER}. A field is emitted only through the "
            f"first in-row NUL and never past the 0x{TAG9_PAYLOAD_WINDOW_BYTES:X}"
            " -byte record; the native scan has no row bound, so no exact unread "
            "tail count is claimed and an unterminated row stays unresolved"),
        "note": (
            "payloads are de-duplicated by payload index; selector owners keep their "
            "own edges and coordinate, and a payload record carries no owner index"),
    }
    tag9_pair_references = [
        reference for reference in references
        if reference["owner"]["entity_type"] == TAG9_PAYLOAD_ENTITY_TYPE
        and reference["target_domain"] in (AMMO_IDENTITY_DOMAIN,
                                           TAG9_PAIR_REJECTED_DOMAIN)]
    tag9_pair_resolved = [
        reference for reference in tag9_pair_references
        if reference["target_resolution"] == "referenced_source_record_index"]
    tag9_pair_rejected = [
        reference for reference in tag9_pair_references
        if reference["target_resolution"] == "guarded_out_by_helper_id_domain"]
    tag9_pair_ammo_identity = {
        "entity_type": TAG9_PAYLOAD_ENTITY_TYPE,
        "field_pattern": "source_ammo_pair[0..4].source_ammo_id",
        "identity_domain": AMMO_IDENTITY_DOMAIN,
        "ammo_entity_type": AMMO_ENTITY_TYPE,
        "ammo_table_va": f"0x{AMMO_TABLE_VA:08X}",
        "ammo_row_stride_bytes": AMMO_ROW_STRIDE,
        "ammo_row_va_expression": (
            f"0x{AMMO_TABLE_VA:08X} + source_ammo_id * 0x{AMMO_ROW_STRIDE:X}"),
        "accepted_id_domain": {
            "min": TAG9_PAIR_HELPER_ACCEPTED_ID_MIN,
            "max": f"0x{TAG9_PAIR_HELPER_ACCEPTED_ID_MAX:X}",
            "excluded": [0, "above 0x239"],
            "reason": (
                "FUN_005148C0 tests id - 1 against 0x238 (LEA EAX,[id - 1]; "
                "CMP EAX,0x238; JA at 0x005148F7..0x005148FF) before any map insert, "
                "so a rejected id addresses no Ammo row and is never treated as "
                "Ammo row 0"),
        },
        "identity_proof": [
            "FUN_006ED240 pushes the pair id at 0x006ED416 (PUSH dword ptr [ESI]) and "
            "calls FUN_005148C0 at 0x006ED418 with ECX = the std::map at this+0x124 "
            "(LEA EDI,[EBX + 0x124] at 0x006ED2CF, MOV ECX,EDI at 0x006ED3E3)",
            "FUN_005148C0 writes the id at node +0x10 (0x005149A1) and the count at "
            "node +0x14 (0x00514998) of a 0x18-byte std::map<int,int> node, and "
            "accumulates later hits with ADD dword ptr [EAX + 0x14],ECX at 0x00514929",
            "FUN_005150C0 scales node +0x10 by 0x6C (IMUL ECX,..,0x6C at 0x005150E0) "
            "and reads CMBS Ammo row +0x58 at 0x005150E7 (0x00C04848 = 0x00C047F0 + "
            "0x58), then adds node +0x14 into a per-category counter",
            "FUN_00514D20 scales node +0x10 by 0x6C (0x00514D81) and reads CMBS Ammo "
            "row +0x38 at 0x00514D84 (0x00C04828 = 0x00C047F0 + 0x38)",
            "FUN_00514C30 re-inserts node +0x14/+0x10 through FUN_005148C0 "
            "(0x00514C50..0x00514C58), pinning those node fields to the helper's "
            "(id, count) arguments",
            "FUN_005BB1E0 returns &DAT_00C047F0 + id*0x6C and applies the same "
            "1..0x239 domain test (0x005BB1EC..0x005BB1FB)",
        ],
        "resolution": {
            "target_resolution": "referenced_source_record_index",
            "target_record_pattern": f"{AMMO_ENTITY_TYPE}[<source_ammo_id>]",
            "target_read": False,
            "policy": (
                "the pair id resolves to the Ammo source row index that the Ammo "
                "extractor already emits; this module neither re-emits Ammo rows nor "
                "reads their bytes, and it never produces a host Ammo id"),
        },
        "selection": {
            "status": "runtime_conditional",
            "conditions": [
                "the runtime count computed at 0x006ED3E5..0x006ED411 must be "
                "positive for FUN_005148C0 to insert or accumulate",
                "whether an entry is created also depends on the tree lookup result; "
                "the count value itself depends on consumer +0x110 and the per-entity "
                "float at 0x00A9E320 + [caller + 0x20]*4",
            ],
            "note": (
                "identity and selection are separate: the id to Ammo row mapping is "
                "closed, while the inserted quantity and whether the entry survives "
                "are not source constants"),
        },
        "observed_in_this_call": {
            "pair_reference_count": len(tag9_pair_references),
            "resolved_ammo_identity_count": len(tag9_pair_resolved),
            "guard_rejected_count": len(tag9_pair_rejected),
            "ammo_catalog_supplied": ammo_catalog_ids is not None,
            "emitted_ammo_record_count": (
                len(ammo_catalog_ids) if ammo_catalog_ids is not None else None),
            "ammo_catalog_verification": (
                "emitted_records_checked" if ammo_catalog_ids is not None
                else "not_supplied_identity_only"),
            "referenced_ammo_ids": sorted({
                reference["target_index"] for reference in tag9_pair_resolved}),
            "guard_rejected_ids": sorted({
                reference["target_index"] for reference in tag9_pair_rejected}),
            "scope_note": (
                "counts cover the payload indices this call emitted; they are not a "
                "table capacity and not a statement about payload rows that the "
                "caller's closure never referenced"),
        },
        "evidence_file": EVIDENCE_TAG9_DEPENDENCY,
    }
    tag10_index_references = [
        reference for reference in references
        if reference["target_domain"] == TAG10_INDEX_WINDOW_ENTITY_TYPE]
    tag10_weapon_references = [
        reference for reference in references
        if reference["target_domain"] == TAG10_WEAPON_IMAGE_ENTITY_TYPE]
    tag10_ammo_references = [
        reference for reference in references
        if reference["target_domain"] == AMMO_IDENTITY_DOMAIN
        and reference["owner"]["entity_type"] == TAG10_WEAPON_IMAGE_ENTITY_TYPE]
    tag10_ammo_resolved = [
        reference for reference in tag10_ammo_references
        if reference["target_resolution"] == "referenced_source_record_index"]
    tag10_window_domains = {
        "index_window": {
            "entity_type": TAG10_INDEX_WINDOW_ENTITY_TYPE,
            "identity_domain": TAG10_INDEX_WINDOW_IDENTITY_DOMAIN,
            "window_base_va": f"0x{TAG10_INDEX_WINDOW_BASE_VA:08X}",
            "stride_bytes": TAG10_INDEX_WINDOW_STRIDE,
            "window_bytes": TAG10_INDEX_WINDOW_BYTES,
            "scale_instruction_window": "0x006F748C..0x006F7493",
            "accesses": [
                "+0x00 discriminator compared with 3 at 0x006F7771",
                "+0x04 i32 converted with CVTDQ2PS at 0x006F754F/0x006F755A",
                "+0x08 i32 converted with CVTDQ2PS at 0x006F775E/0x006F7769",
            ],
            "capacity_status": "UNKNOWN",
            "bound_check": "none observed; the index is not gated by the observed "
                           "0x01..0x16 value set and no physical row numbering is "
                           "assumed",
            "record_scope": "one record per distinct tag-10 row +0x00 value in this "
                            "call",
            "observed_in_this_call": {
                "reference_count": len(tag10_index_references),
                "emitted_window_count": len(tag10_index_records),
                "referenced_indices": sorted(tag10_index_records),
            },
        },
        "weapon_image": {
            "entity_type": TAG10_WEAPON_IMAGE_ENTITY_TYPE,
            "identity_domain": TAG10_WEAPON_IMAGE_IDENTITY_DOMAIN,
            "domain_va": f"0x{TAG10_WEAPON_IMAGE_BASE_VA:08X}",
            "stride_bytes": TAG10_WEAPON_IMAGE_STRIDE,
            "window_bytes": TAG10_WEAPON_IMAGE_WINDOW_BYTES,
            "accesses": [
                "+0x00 u32 discriminator, 0x006F717B with CMP 0x3 / JA",
                "+0x04 u32 flag, 0x006F71B8 with CMP 1",
                "+0x18 u32 CMBS Ammo row index, 0x006F728F / 0x006F7392",
                "+0x24 f32 factor, 0x006F739F (MOVSS)",
            ],
            "image_backing": "file-backed .data bytes of the analyzed source PE",
            "runtime_status": (
                "the runtime writer is UNKNOWN and the stored bytes are pre-runtime "
                "content; a nonzero value is not evidence that no writer exists and "
                "no runtime readiness or runtime-final value is claimed. FUN_006F6EC0 "
                "is an instruction-proven READER of +0x18/+0x24 that performs no "
                "source write; it builds a heap-object runtime cache and stores the "
                "object pointer into the CURRENT element's +0x48 pointer slot "
                "(0x00D617FC, outside this window), so the +0x48 slots and the "
                "objects are runtime cache state and never read as source bytes"),
            "record_scope": "one record per distinct entry weapon id in this call",
            "observed_in_this_call": {
                "reference_count": len(tag10_weapon_references),
                "emitted_image_record_count": len(tag10_weapon_records),
                "referenced_weapon_ids": sorted(tag10_weapon_records),
            },
        },
        "ammo_link": {
            "field": "source_image_ammo_index",
            "identity_domain": AMMO_IDENTITY_DOMAIN,
            "ammo_table_va": f"0x{AMMO_TABLE_VA:08X}",
            "ammo_row_stride_bytes": AMMO_ROW_STRIDE,
            "accepted_source_image_domain": {
                "min": TAG10_WEAPON_IMAGE_AMMO_INDEX_MIN,
                "max": f"0x{TAG10_WEAPON_IMAGE_AMMO_INDEX_MAX:X}"},
            "ammo_catalog_supplied": ammo_catalog_ids is not None,
            "emitted_ammo_record_count": (
                len(ammo_catalog_ids) if ammo_catalog_ids is not None else None),
            "ammo_catalog_verification": (
                "emitted_records_checked" if ammo_catalog_ids is not None
                else "not_supplied_identity_only"),
            "observed_in_this_call": {
                "reference_count": len(tag10_ammo_references),
                "resolved_ammo_identity_count": len(tag10_ammo_resolved),
                "resolved_ammo_ids": sorted({
                    reference["target_index"]
                    for reference in tag10_ammo_resolved}),
            },
            "policy": (
                "source-image FK closure and runtime-value semantics are separate "
                "counts: an in-domain, catalog-present Ammo id is a resolved source "
                "identity, while the runtime quantity, weapon category and runtime "
                "state stay UNKNOWN"),
        },
        "prior_capture": "analysis/porting_support_tag10_initialization_closure.json",
        "note": (
            "the two window domains are separate from the tag-10 row domain and from "
            "each other; their canonical raw windows touch none of the tag-10 row "
            "bytes, so the original tag-10 row byte accounting is unchanged"),
    }
    tag9_parameter_references = [
        reference for reference in references
        if reference["target_domain"] == TAG9_PARAMETER_WINDOW_ENTITY_TYPE]
    tag9_parameter_resolved = [
        reference for reference in tag9_parameter_references
        if reference["target_resolution"] == "emitted_source_record"]
    tag9_read_set_references = [
        reference for reference in references
        if reference["target_domain"] == TAG9_PARAMETER_READ_SET_ENTITY_TYPE]
    tag9_read_set_resolved = [
        reference for reference in tag9_read_set_references
        if reference["target_resolution"] == "emitted_source_record"]
    tag9_parameter_window_domain = {
        "entity_type": TAG9_PARAMETER_WINDOW_ENTITY_TYPE,
        "identity_domain": TAG9_PARAMETER_WINDOW_IDENTITY_DOMAIN,
        "base_va": f"0x{TAG9_PARAMETER_WINDOW_BASE_VA:08X}",
        "stride_bytes": TAG9_PARAMETER_WINDOW_STRIDE,
        "window_bytes": TAG9_PARAMETER_WINDOW_BYTES,
        "field": {"name": "parameter_value_i32", "offset": 0x00,
                  "width": TAG9_PARAMETER_WINDOW_BYTES, "encoding": "i32"},
        "index_field": "parameter_index_raw_u32",
        "index_owner_entity_type": TAG9_PAYLOAD_ENTITY_TYPE,
        "index_scaling": (
            f"MOV EAX,dword ptr [EAX + 0x{TAG9_PAYLOAD_PARAMETER_INDEX_OFFSET:02X}] "
            f"at 0x006ED4CA then SHL EAX,0x{TAG9_PARAMETER_INDEX_SHIFT:X} at "
            "0x006ED4CD"),
        "accesses": [
            "+0x00 signed i32 loaded with MOVD at 0x006ED4D0 and converted with "
            "CVTDQ2PS at 0x006ED4DD; the converted value is multiplied by the "
            "per-instance float at [EBP + 0x14] and truncated into this+0x114 "
            "(0x006ED4E0..0x006ED4E9), then scaled at 0x006ED4F5..0x006ED517 and "
            "floored at 10 (0x006ED524)",
        ],
        "capacity_status": "UNKNOWN",
        "bound_check": (
            "no guard observed at the captured site or between the payload load "
            "and the scaled read; no exhaustive control-flow claim"),
        "zero_index_status": (
            "the +0x14 load is not zero-guarded at the captured site (no exhaustive "
            "control-flow claim), so index 0 "
            "reads 0x"
            f"{TAG9_PARAMETER_WINDOW_BASE_VA:08X} like any other window; the "
            "FUN_005148C0 1..0x239 Ammo id guard is a different domain and is never "
            "applied here"),
        "wrap_policy": (
            "the native SHL and base addition are 32-bit. An index whose "
            "non-wrapping 0x00B7EBA0 + index*0x20 leaves the 32-bit address space is "
            "reported as unresolved with the raw value preserved; it is never "
            "wrapped, clamped or counted as a capacity"),
        "identity_declaration": (
            "ONLY the native expression 0x00B7EBA0 + index*0x20. The exact address "
            "has one xref in the program (0x006ED4D0), but neighboring constants of "
            "the same 0x20-scaled expression are read by other saved consumers, so "
            "no single-instruction exclusivity is claimed and no Ammo row, weapon "
            "row, name, model, physical allocation, element count or table origin is "
            "claimed"),
        "neighbor_constant_reads": [
            {"constant_va": f"0x{item['constant_va']:08X}",
             "delta_from_canonical": item["delta_from_canonical"],
             "width": item["width"],
             "type": item["type"],
             "evidence": item["evidence"]}
            for item in TAG9_PARAMETER_NEIGHBOR_READS],
        "image_backing": (
            "file-backed .rdata bytes of the analyzed source PE; the captured read "
            "of 64 bytes observed two 0x20-byte entries, which is a read length and "
            "not an element count"),
        "runtime_status": (
            "static pre-runtime image content; the writer that produces runtime "
            "values is UNKNOWN and no runtime-final value is claimed"),
        "observed_in_this_call": {
            "reference_count": len(tag9_parameter_references),
            "emitted_window_count": len(tag9_parameter_records),
            "referenced_parameter_indices": sorted(tag9_parameter_records),
            "unresolved_parameter_indices": sorted({
                reference["target_index"]
                for reference in tag9_parameter_references
                if reference["target_resolution"] != "emitted_source_record"}),
        },
        "evidence": EVIDENCE_TAG9_PAYLOAD_READER,
    }
    tag9_read_set_domain = {
        "entity_type": TAG9_PARAMETER_READ_SET_ENTITY_TYPE,
        "identity_domain": TAG9_PARAMETER_READ_SET_IDENTITY_DOMAIN,
        "base_va": f"0x{TAG9_READ_SET_LOW_VA:08X}",
        "stride_bytes": TAG9_PARAMETER_WINDOW_STRIDE,
        "window_bytes": TAG9_READ_SET_WINDOW_BYTES,
        "read_points_covered": (
            f"0x{TAG9_READ_SET_LOW_VA:08X}..0x{TAG9_READ_SET_HIGH_VA:08X}; the "
            "eight instruction-proven read points of the same 0x20-scaled "
            "index expression"),
        "index_field": "parameter_index_raw_u32",
        "index_owner_entity_type": TAG9_PAYLOAD_ENTITY_TYPE,
        "index_scaling": (
            "absolute_constant + index*0x20 at every read point (SHL "
            f"EAX,0x{TAG9_PARAMETER_INDEX_SHIFT:X}); no mask/clamp/compare at "
            "any of the ten reference sites"),
        "record_kind": (
            "read-set description keyed by the index value; NOT an element "
            "record. The constants are encoded directly into the instructions "
            "and 0x00B7EBA0 - 0x00B7EB8C = 0x14 is not a multiple of the 0x20 "
            "stride, so the stride-aligned element anchor, per-index element "
            "membership, physical base, element count and writer stay UNKNOWN"),
        "anchor_status": "UNKNOWN",
        "capacity_status": "UNKNOWN",
        "runtime_status": (
            "file-backed static image content; the runtime writer is UNKNOWN "
            "and no runtime-final value is claimed"),
        "read_points": [
            {"constant_va": f"0x{item['constant_va']:08X}",
             "width_bytes": item["width"],
             "consumer_proven_type": item["type"],
             "site_id": item["site_id"],
             "consumer": item["consumer"],
             "read_site": item["read_site"],
             "instruction": item["instruction"],
             "convert_site": item["convert_site"]}
            for item in TAG9_PARAMETER_READ_SET_READS],
        "canonical_window_relation": (
            "the 0x00B7EBA0 4-byte window record keeps its canonical role and "
            "is not widened or re-anchored by this read-set domain"),
        "evidence": EVIDENCE_TAG9_PARAMETER_READ_SET,
        "observed_in_this_call": {
            "reference_count": len(tag9_read_set_references),
            "emitted_read_set_count": len(tag9_read_set_records),
            "referenced_parameter_indices": sorted(tag9_read_set_records),
            "unresolved_parameter_indices": sorted({
                reference["target_index"]
                for reference in tag9_read_set_references
                if reference["target_resolution"] != "emitted_source_record"}),
        },
    }
    resolution_counts: Dict[str, int] = {}
    for reference in references:
        resolution = reference["target_resolution"]
        resolution_counts[resolution] = resolution_counts.get(resolution, 0) + 1
    metadata: Dict[str, Any] = {
        "schema": SUPPORT_SCHEMA,
        "source_title": SOURCE_TITLE,
        "extractor": "source_support_records.py",
        "input_reference_set": {
            "signature": "references_by_tag: type tag -> reachable source ids",
            "source": (
                "caller-verified formation direct slots plus recursive type_tag_3 "
                "pool candidates (analysis/porting_wave2_infantry_dispatch.json "
                "records the dispatch context)"),
            "tags": tag_summary,
        },
        "referenced_ids": {str(entry["type_tag"]): {
            "status": entry["status"],
            "status_reason": entry["status_reason"],
            "input_key_present": entry["input_key_present"],
            "requested_ids": entry["requested_ids"],
            "parsed_ids": entry["parsed_ids"],
            "not_parsed_ids": entry["not_parsed_ids"],
        } for entry in tag_summary},
        "identity_domains": _identity_metadata(),
        "row_stride_unread_ranges": row_stride_unread,
        "shared_payloads": shared_payloads,
        "tag9_pair_ammo_identity": tag9_pair_ammo_identity,
        "tag9_parameter_window_domain": tag9_parameter_window_domain,
        "tag9_parameter_read_set_domain": tag9_read_set_domain,
        "tag10_window_domains": tag10_window_domains,
        "conditional_dependencies": _conditional_dependencies(),
        "source_references": references,
        "unresolved_source_references": unresolved_references,
        "unresolved": unresolved,
        "native_evidence": _native_evidence(),
        "scope_limits": _scope_limits(),
        "summary": {
            "record_count": len(records),
            "record_count_by_entity_type": {
                entity_type: len(by_entity[entity_type])
                for entity_type in by_entity},
            "referenced_id_count_by_tag": {
                str(entry["type_tag"]): len(entry["requested_ids"])
                for entry in tag_summary},
            "not_referenced_tags": [
                entry["type_tag"] for entry in tag_summary
                if entry["status"] == "not_referenced"],
            "source_reference_count": len(references),
            "source_reference_resolution_counts": resolution_counts,
            "resolved_source_reference_count": sum(
                resolution_counts.get(resolution, 0)
                for resolution in resolution_resolved),
            "proven_non_target_source_reference_count": sum(
                resolution_counts.get(resolution, 0)
                for resolution in resolution_proven_non_target),
            "unresolved_source_reference_count": len(unresolved_references),
            "ammo_catalog_supplied": ammo_catalog_ids is not None,
            "tag9_parameter_window_reference_count": len(
                tag9_parameter_references),
            "tag9_parameter_window_emitted_count": len(
                tag9_parameter_records),
            "tag9_parameter_window_unresolved_count": (
                len(tag9_parameter_references) - len(tag9_parameter_resolved)),
            "tag9_parameter_read_set_reference_count": len(
                tag9_read_set_references),
            "tag9_parameter_read_set_emitted_count": len(
                tag9_read_set_records),
            "row_stride_unread_domain_count": len(row_stride_unread),
            "canonical_window_unknown_bytes_total": sum(
                record["byte_accounting"]["unknown_bytes"] for record in records),
            "unresolved_count": len(unresolved),
        },
    }
    return records, metadata
