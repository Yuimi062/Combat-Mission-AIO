#!/usr/bin/env python3
"""Read CMBS personnel appearance source records from the PE.

This module is the source-side extractor for the six appearance domains the
CMSF2 port consumes:

* ``personnel_appearance``: one 0x0FF0-byte row per appearance index. The row
  base is 0x00B681C0; the native key reader (FUN_006a7410) compares the WORD
  key at +0x04 while its pointer stays below 0x00B7C084, i.e. across 20 rows.
  That loop bound is the reader's stop condition, not a proven array capacity.
* ``personnel_body_name``: one 0x44-byte consumer window per body index at
  0x00B60634 + index * 0x44. Its first 0x40 bytes are the stem/suffix payload
  of the native name reader (FUN_006a5b40) and the suffix consumer
  (FUN_006a8640); the last 4 bytes are borrowed neighbour bytes of UNKNOWN
  physical ownership.
* ``personnel_appearance_variant``: the stride-0x14 consumer row at 0x00A9BA24
  that appearance row +0x14C indexes. FUN_006a7410 scans its DWORD key column
  (step 0x14) and writes the matched index to actor +0x588; FUN_006bd830 reads
  its +0x04 float and +0x08 switch enum; FUN_006a6330 copies its +0x0C DWORD
  into the actor. The +0x10 DWORD has no captured reader operand.
* ``personnel_appearance_option_item``: the stride-0x3C name window at
  0x00B61A4C that an appearance row's +0x150 option-slot ``item_index``
  indexes. FUN_006aac60 reads the inline NUL-terminated name at +0x00 and the
  seven gate bytes at +0x28..+0x2E; every other byte of the window stays
  UNKNOWN.
* ``personnel_appearance_option_control``: the two DWORDs at
  0x00B61A44 + index * 0x3C that a second consumer reads for the *same*
  descriptor index: FUN_006a7410 compares the searched key against +0x00 and
  FUN_006a5670 (also FUN_006B5E70 for the == 2 test) reads the +0x04 override
  index whose non-zero branch selects a string row of the 0x00B66B10 table.
  The canonical control window is exactly those 8 bytes; 0x3C is the stride,
  not a read extent, and this view is an alias of the previous option window's
  +0x34..+0x3B bytes, never a new allocation.
* ``personnel_appearance_override_label``: the stride-0x20 string row at
  0x00B66B10 + override * 0x20 that the non-zero override branch of
  FUN_006a5670 scans to a NUL. Only the minimal 32-byte save window is kept;
  the native scan itself is unbounded, so a window without a NUL keeps its raw
  bytes and an explicit UNKNOWN state instead of a substituted empty token.
  The token is a lookup label handed to the shared resolver
  0x006948e0: it is not a model asset name, an attachment interpretation is
  UNPROVEN, and no asset path or extension is derived from it.

Only bytes a captured consumer actually reads are decoded; every other byte
stays an explicit UNKNOWN span in the canonical source-field accounting of
``parser_cmbs``. Nothing is mapped to a host title, no asset path or extension
is appended, no file is materialized, and no runtime slot is declared.

Every referenced table is read as its own identity domain, so a decoded index
field becomes a resolved source-record edge only after its target row is
actually read. A row that is not file-backed keeps the reference explicitly
unresolved; a table capacity is never inferred from the number of referenced
indices, from the reader's stop bound, or from an observed capture envelope.

The control window is derived from the same option index the appearance rows
reference, de-duplicated per index, and only a non-zero override publishes a
control -> label foreign key taken from the real +0x04 field. A zero override
is *not* a numeric reference to row 0: it is the native branch that reuses the
inline name of the same index, so it is published as branch metadata with the
condition and identity source and never as a fabricated raw value equal to a
target index.

Both native address computations are 32-bit. A control or label index whose
base + index * stride sum leaves the 32-bit address space is reported
unresolved with its raw value intact: no wrapped address is read and no record
is clamped into the canonical, non-wrapping geometry.

The caller supplies the appearance indices that the personnel profile selector
rows can produce. This module does not evaluate selector predicates and does
not pick a winner between mutually exclusive branches.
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
SOURCE_APPEARANCE_SCHEMA = "aio.source-appearance-records/v1"

APPEARANCE_ENTITY_TYPE = "personnel_appearance"
BODY_NAME_ENTITY_TYPE = "personnel_body_name"
VARIANT_ENTITY_TYPE = "personnel_appearance_variant"
OPTION_ITEM_ENTITY_TYPE = "personnel_appearance_option_item"
CONTROL_ENTITY_TYPE = "personnel_appearance_option_control"
OVERRIDE_LABEL_ENTITY_TYPE = "personnel_appearance_override_label"


class SourceRangeNotFileBacked(ValueError):
    """Raised only when a required VA range is not file-backed in this PE.

    Kept as its own type so a caller never confuses "the image does not map
    these bytes" with a decoding/layout error inside this module: layout errors
    are programming errors and propagate.
    """


# Appearance row geometry. FUN_006a6070 computes the row address as
# ESI * 0xFF0 after the clamp, and FUN_006a7410 walks the key column with a
# 0x3FC-DWORD (0xFF0-byte) step.
APPEARANCE_PREFIX_BASE = 0x00B681C0
APPEARANCE_ROW_STRIDE = 0xFF0
APPEARANCE_CONSUMER_PREFIX_BYTES = 0x14C
APPEARANCE_READER_OBSERVED_ROW_COUNT = 20
APPEARANCE_READER_ROW_SPAN_END = (
    APPEARANCE_PREFIX_BASE + APPEARANCE_READER_OBSERVED_ROW_COUNT * APPEARANCE_ROW_STRIDE
)
APPEARANCE_READER_KEY_ADDRESS = APPEARANCE_PREFIX_BASE + 0x04
APPEARANCE_READER_STOP_KEY_ADDRESS = APPEARANCE_READER_ROW_SPAN_END + 0x04
APPEARANCE_READER_FUNCTION_ENTRY = 0x006A7410
APPEARANCE_READER_SCAN_ANCHOR = 0x006A7CAD

# FUN_006a6070: CALL 0x006a5460, MOV ESI,EAX, XOR EAX,EAX, CMP ESI,0x14,
# CMOVG ESI,EAX, IMUL ECX,ESI,0xFF0, then a +0x14C DWORD read. The compare is
# signed, so only results that are signed-greater than 0x14 collapse to row 0;
# 0x14 itself survives the clamp and is read at its own address.
APPEARANCE_SELECTOR_CALLER_ENTRY = 0x006A6070
APPEARANCE_SELECTOR_CALL_SITE = 0x006A6138
APPEARANCE_SELECTOR_FUNCTION = 0x006A5460
APPEARANCE_SELECTOR_CLAMP_LIMIT = 0x14
SELECTOR_RESULT_MAX_U32 = 0xFFFFFFFF
SELECTOR_RESULT_SIGN_BIT = 0x80000000
SELECTOR_RESULT_MODULUS = 0x100000000

APPEARANCE_IDENTITY_OFFSET = 0x00
APPEARANCE_KEY_OFFSET = 0x04
APPEARANCE_KEY_SUBVIEW_BYTES = 0x02
APPEARANCE_BODY_NAME_INDEX_OFFSET = 0x08
APPEARANCE_STRING_BYTES = 0x40

# Five fixed 0x40-byte string windows tile +0x0C .. +0x14B.
# FUN_006a8640 reads +0x0C (skin fallback), +0x4C (boots) and +0x10C (headset)
# directly; +0x8C and +0xCC are the remaining windows of the same tiling and
# keep the naming already used by convert_cmbs_personnel_appearance.py.
APPEARANCE_STRING_FIELDS: Tuple[Tuple[int, str, str, str], ...] = (
    (0x00C, "uniform_default", "VERIFIED",
     "skin/component string read by FUN_006a8640 at &DAT_00b681cc (placeholder_skin "
     "branch and the non-boots/non-headset fallback)"),
    (0x04C, "boots_default", "VERIFIED",
     "boots component string read by FUN_006a8640 at &DAT_00b6820c (placeholder_boots "
     "branch)"),
    (0x08C, "headgear_attachment_key", "INFERRED",
     "third 0x40-byte window of the 0x14C prefix tiling; no captured operand in the "
     "wave55 inventory points at this window, so the slot is decoded as a fixed window "
     "and its asset meaning stays inferred"),
    (0x0CC, "chinstrap_attachment_key", "INFERRED",
     "fourth 0x40-byte window of the 0x14C prefix tiling; no captured operand in the "
     "wave55 inventory points at this window, so the slot is decoded as a fixed window "
     "and its asset meaning stays inferred"),
    (0x10C, "optional_headset_key", "VERIFIED",
     "headset component string read by FUN_006a8640 at &DAT_00b682cc "
     "(placeholder_headset branch)"),
)

# FUN_006a6070 (+0x6160) and FUN_006bd830 read this DWORD and use it as an index
# into the 0x00A9BA24 stride-0x14 consumer table (36 reader-observed windows in
# __appearance_soldier_588_indexed_table of the wave55 capture).
APPEARANCE_VARIANT_INDEX_OFFSET = 0x14C
APPEARANCE_VARIANT_TABLE_VA = 0x00A9BA24
APPEARANCE_VARIANT_TABLE_STRIDE = 0x14
APPEARANCE_VARIANT_OBSERVED_WINDOW_COUNT = 36
APPEARANCE_VARIANT_OBSERVED_SPAN_END_VA = (
    APPEARANCE_VARIANT_TABLE_VA
    + APPEARANCE_VARIANT_OBSERVED_WINDOW_COUNT * APPEARANCE_VARIANT_TABLE_STRIDE)
APPEARANCE_VARIANT_CONSUMER = (
    "FUN_006a6070 (MOV EAX,dword ptr [ECX + 0x00B6830C]) and FUN_006bd830")

# One stride-0x14 consumer row of the variant table. FUN_006a7410 and
# FUN_006a92d0 read/write the key DWORD, FUN_006bd830 reads the f32 modifier and
# the switch enum, and FUN_006a6330 copies the +0x0C DWORD into actor +0x2D4.
# No captured operand reads +0x10, so that DWORD stays UNKNOWN.
VARIANT_ROW_BYTES = APPEARANCE_VARIANT_TABLE_STRIDE
VARIANT_KEY_OFFSET = 0x00
VARIANT_KEY_LOW_WORD_BYTES = 0x02
VARIANT_MODIFIER_OFFSET = 0x04
VARIANT_KIND_OFFSET = 0x08
VARIANT_ACTOR_FIELD_OFFSET = 0x0C
VARIANT_TRAILING_OFFSET = 0x10
VARIANT_READER_ENTRY = 0x006A7410
VARIANT_READER_KEY_SITES = (
    "0x006A7B31 MOV EAX,0xa9ba24; 0x006A7B36 CMP EDX,dword ptr [EAX] where EDX is "
    "MOVSX of the stream WORD at 0x006A7B2B; 0x006A7B3A ADD EAX,0x14; "
    "0x006A7B3E CMP EAX,0xa9bcf4; 0x006A7B45 MOV ECX,0x1 for a key miss; "
    "0x006A7B4A MOV dword ptr [ESI+0x588],ECX")
VARIANT_SERIALIZER_SITES = (
    "0x006A9530 LEA EAX,[EAX+EAX*0x4] on the +0x588 index; 0x006A9533 "
    "MOVZX EAX,word ptr [EAX*0x4+0xa9ba24]; the low WORD of variant_key is the "
    "wire value")
VARIANT_MODIFIER_CONSUMER_SITES = (
    "FUN_006bd830 0x006BDD41 IMUL EAX,EAX,0xff0; 0x006BDD47 MOV EAX,[EAX+0xb6830c] "
    "(appearance row +0x14C); 0x006BDD4D LEA ECX,[EAX+EAX*0x4]; 0x006BDD50 MOV "
    "EAX,[ECX*0x4+0xa9ba2c] (row +0x08 kind); 0x006BDD57 CMP EAX,0x4 and the "
    "jump table at 0x6BDF30; 0x006BDD9D MOVSS XMM0,[ECX*0x4+0xa9ba28] (row +0x04 "
    "modifier)")
VARIANT_ACTOR_FIELD_SITES = (
    "FUN_006a6330 0x006A651E MOV EAX,[EBP+0x28] (the variant index argument); "
    "0x006A6521 LEA EDI,[ESI+0x2d0]; 0x006A652A LEA EAX,[EAX+EAX*0x4]; "
    "0x006A652D MOV EAX,dword ptr [EAX*0x4+0xa9ba30] (row +0x0C); "
    "0x006A6540 MOV dword ptr [EDI+0x4],EAX (actor +0x2D4)")

# FUN_006aac60 walks a terminated slot array at row +0x150: stride 0x68, at most
# 0x24 entries, stopping at an item index of 0.
APPEARANCE_SLOT_OFFSET = 0x150
APPEARANCE_SLOT_STRIDE = 0x68
APPEARANCE_SLOT_COUNT = 0x24
APPEARANCE_SLOT_CHANCE_OFFSET = 0x04
APPEARANCE_SLOT_REQUIREMENT_OFFSET = 0x58
APPEARANCE_SLOT_REQUIREMENT_COUNT = 4
APPEARANCE_SLOT_UNKNOWN_OFFSET = 0x08
APPEARANCE_SLOT_REGION_END = (
    APPEARANCE_SLOT_OFFSET + APPEARANCE_SLOT_COUNT * APPEARANCE_SLOT_STRIDE)
APPEARANCE_SLOT_NAME_TABLE_VA = 0x00B61A4C
APPEARANCE_SLOT_NAME_TABLE_STRIDE = 0x3C
APPEARANCE_SLOT_CONSUMER = "FUN_006aac60"
APPEARANCE_SLOT_CONSUMER_ENTRY = 0x006AAC60

# One stride-0x3C option-item window, addressed by FUN_006aac60 as
# 0x00B61A4C + item_index * 0x3C. Only the inline NUL-terminated name and the
# seven gate bytes at +0x28..+0x2E are read by that consumer; the wave55
# capture reports the descriptor record start 8 bytes earlier and that this
# 0x3C window extends 8 bytes past such a record, so the trailing bytes are
# never claimed as this domain's own.
OPTION_ITEM_ROW_BYTES = APPEARANCE_SLOT_NAME_TABLE_STRIDE
OPTION_ITEM_NAME_OFFSET = 0x00
OPTION_ITEM_NAME_REGION_BYTES = 0x28
OPTION_ITEM_GATE_OFFSET = 0x28
OPTION_ITEM_GATE_COUNT = 7
OPTION_ITEM_TRAILING_OFFSET = OPTION_ITEM_GATE_OFFSET + OPTION_ITEM_GATE_COUNT
OPTION_ITEM_OBSERVED_INDEX_MAX = 57
OPTION_ITEM_NAME_SITES = (
    "FUN_006aac60 0x006AAD24 MOV EAX,[EAX] (slot item index); 0x006AAD28 SHL ECX,0x4; "
    "0x006AAD2B SUB ECX,EAX; 0x006AAD31 SHL ECX,0x2; 0x006AAD37 LEA EDX,[ECX+0xb61a4c]; "
    "0x006AAD42..0x006AAD47 byte scan to NUL; 0x006AAD50 CALL 0x00462270 copies the "
    "inline name; 0x006AAD6A CALL 0x00696640 resolves it")
OPTION_ITEM_GATE_SITES = {
    0x28: ("three captured byte reads: 0x006AAECE CMP byte ptr [ESI+0xb61a74],0x0; "
           "0x006AAFA3 CMP byte ptr [ESI+0xb61a74],0x0; 0x006AB018 CMP byte ptr "
           "[ESI+0xb61a74],0x0"),
    0x29: "0x006AAF16 CMP byte ptr [ESI+0xb61a75],0x0",
    0x2A: "0x006AAF42 CMP byte ptr [ESI+0xb61a76],0x0",
    0x2B: "0x006AAF58 CMP byte ptr [ESI+0xb61a77],0x0",
    0x2C: "0x006AAF6E CMP byte ptr [ESI+0xb61a78],0x0",
    0x2D: "0x006AAF8D CMP byte ptr [ESI+0xb61a79],0x0",
    0x2E: "0x006AAF2C CMP byte ptr [ESI+0xb61a7a],0x0",
}
OPTION_ITEM_GATE_SEMANTICS = {
    0x28: ("non-zero requires the actor/kit checks at 0x006AAED7..0x006AAF10 to pass; "
           "the module keeps the byte as read and does not name the checked property"),
    0x29: "non-zero requires actor/kit byte +0x578 to be non-zero",
    0x2A: "non-zero requires actor/kit byte +0x570 to be non-zero",
    0x2B: "non-zero requires actor/kit byte +0x571 to be non-zero",
    0x2C: ("non-zero requires actor/kit byte +0x570 or +0x571 to be non-zero "
           "(0x006AAF6E..0x006AAF87)"),
    0x2D: "non-zero requires actor/kit byte +0x573 to be non-zero",
    0x2E: "non-zero requires the actor/kit DWORD at +0x574 to be non-zero",
}
OPTION_ITEM_ADJACENT_VIEWS = {
    "descriptor_key_reader": (
        "FUN_006a7410 scans DWORD keys at 0x00B61A44 + record * 0x3C (0x006A84EB "
        "MOV EAX,0xb61a44; 0x006A84F0 CMP EDX,dword ptr [EAX]; step 0x3C) until "
        "0x00B627DC; the key reader stream compares a sign-extended 16-bit value"),
    "name_override_reader": (
        "FUN_006a5670 computes index*15, reads the override DWORD at 0x00B61A48 + "
        "index*0x3C (0x006A56B6), and when it is non-zero resolves a lookup label "
        "through the shared 0x20-stride string table 0x00B66B10 + override*0x20 "
        "(0x006A56CD), passing it to the runtime-id resolver; an attachment "
        "interpretation of that label is UNPROVEN. When the override is zero it uses "
        "the same inline 0x00B61A4C + index*0x3C name FUN_006aac60 reads"),
}
OPTION_ITEM_PHYSICAL_ORIGIN_NOTE = (
    "the wave55 capture (static_equipment_descriptor_rows, "
    "static_equipment_key_windows) reports this 0x3C window as a name-field window of a "
    "record that starts 8 bytes earlier at 0x00B61A44, with the window exceeding that "
    "record by 8 bytes and possibly including the next record's key and override-index "
    "prefix; this module therefore treats 0x00B61A4C as the consumer window origin and "
    "does not claim a physical record origin or a capacity")

# The control window is the same native descriptor index as the option-item
# name window, read by a different consumer pair. FUN_006a7410 compares the
# searched key against 0x00B61A44 + index*0x3C (0x006A84EB/0x006A84F0) and
# FUN_006A92D0 serialises that DWORD's low WORD (0x006A9FB1); FUN_006a5670
# computes index*15*4 and reads the override DWORD at 0x00B61A48 + index*0x3C
# (0x006A56B6), which FUN_006B5E70 also tests against 2 (0x006B6332). Only
# those two DWORDs are read on this view, so the canonical control window is
# 8 bytes and 0x3C is the record stride, never the read extent.
APPEARANCE_CONTROL_STRIDE = APPEARANCE_SLOT_NAME_TABLE_STRIDE
APPEARANCE_CONTROL_BYTES = 0x08
APPEARANCE_CONTROL_BASE = APPEARANCE_SLOT_NAME_TABLE_VA - APPEARANCE_CONTROL_BYTES
APPEARANCE_CONTROL_KEY_OFFSET = 0x00
APPEARANCE_CONTROL_OVERRIDE_OFFSET = 0x04
APPEARANCE_CONTROL_KEY_READER = APPEARANCE_READER_FUNCTION_ENTRY
APPEARANCE_CONTROL_KEY_READER_SITES = (
    "0x006A84EB MOV EAX,0xb61a44; 0x006A84F0 CMP EDX,dword ptr [EAX] with EDX from "
    "0x006A84E5 MOVSX word ptr [EBP+0x8]; 0x006A84F4 ADD EAX,0x3c; "
    "0x006A84F8 CMP EAX,0xb627dc; 0x006A84FF MOV ECX,0x1 on a key miss; "
    "0x006A8507 MOV dword ptr [ESI+0x4],ECX")
APPEARANCE_CONTROL_KEY_WRITER_SITES = (
    "FUN_006A92D0 0x006A9FAC SUB ECX,dword ptr [ESI+0x4]; 0x006A9FAF PUSH 0x2; "
    "0x006A9FB1 MOVZX EAX,word ptr [ECX*0x4+0xb61a44]: only the low WORD of the "
    "key DWORD is serialised")
APPEARANCE_CONTROL_OVERRIDE_CONSUMER = "FUN_006a5670"
APPEARANCE_CONTROL_OVERRIDE_CONSUMER_SITES = (
    "0x006A56AA MOV EBX,dword ptr [ESI+0x4]; 0x006A56AD SHL EBX,0x4; "
    "0x006A56B0 SUB EBX,dword ptr [ESI+0x4]; "
    "0x006A56B6 MOV EDX,dword ptr [EBX*0x4+0xb61a48]; 0x006A56BD TEST EDX,EDX; "
    "0x006A56BF JNZ 0x006a56ca; 0x006A56C1 LEA EDX,[EBX*0x4+0xb61a4c]; "
    "0x006A56CA SHL EDX,0x5; 0x006A56CD ADD EDX,0xb66b10")
APPEARANCE_CONTROL_OVERRIDE_SECOND_CONSUMER = (
    "FUN_006B5E70 0x006B630E MOV ECX,dword ptr [ESI+0x4]; 0x006B6318 SHL ECX,0x4; "
    "0x006B631B SUB ECX,dword ptr [ESI+0x4]; "
    "0x006B6332 CMP dword ptr [ECX*0x4+0xb61a48],0x2; 0x006B633A JNZ 0x006b636a")
APPEARANCE_CONTROL_BRANCH_ZERO_INSTRUCTION = (
    "0x006A56C1 LEA EDX,[EBX*0x4+0xb61a4c]: the override-zero branch reuses the "
    "inline name of the same index")
APPEARANCE_CONTROL_TEST = (
    "TEST EDX,EDX at 0x006A56BD is a full 32-bit bit-pattern test: it is not a "
    "signed comparison, so a value with bit 31 set takes the non-zero branch and "
    "there is no negative special case")
APPEARANCE_CONTROL_INDEX_BOUND = "UNKNOWN"
APPEARANCE_CONTROL_ALIAS_TAIL_OFFSET = (
    APPEARANCE_SLOT_NAME_TABLE_STRIDE - APPEARANCE_CONTROL_BYTES)
APPEARANCE_CONTROL_ALIAS_GEOMETRY = (
    "0x00B61A44 + i*0x3C == (0x00B61A4C + (i-1)*0x3C) + 0x34, so the control "
    "bytes are the last 8 bytes of the preceding option window; the alias is a "
    "byte-identical view, not a new allocation, and neither window is dropped")
APPEARANCE_CONTROL_PHYSICAL_ORIGIN = "UNKNOWN"
# Both new address computations are performed by the native code in 32 bits.
# A sum outside the 32-bit address space is not clamped: the raw index is kept
# and the reference is reported unresolved.
ADDRESS_SPACE_MODULUS = 0x100000000

# Non-zero override branch: 0x00B66B10 + override*0x20, scanned to a NUL with no
# upper bound. The module keeps the minimal 32-byte save window only.
OVERRIDE_LABEL_BASE = 0x00B66B10
OVERRIDE_LABEL_STRIDE = 0x20
OVERRIDE_LABEL_WINDOW_BYTES = 0x20
OVERRIDE_LABEL_CONSUMER = "FUN_006a5670"
OVERRIDE_LABEL_CONSUMER_SITES = (
    "0x006A56CA SHL EDX,0x5; 0x006A56CD ADD EDX,0xb66b10; 0x006A56D3 MOV ECX,EDX; "
    "0x006A56EE..0x006A56F6 byte scan to the NUL; 0x006A56FF CALL 0x00462270 copies "
    "the token; 0x006A571A CALL 0x006948e0 resolves the label")
OVERRIDE_LABEL_NO_LENGTH_BOUND = (
    "the native scan reads until a NUL and never compares against 0x20, so 32 is "
    "the save-window stride and not a native maximum string length; a window "
    "without a NUL keeps its raw bytes and an explicit UNKNOWN state")
OVERRIDE_LABEL_FALLBACK = (
    "the 6-byte key literal at 0x00BAAE08 / 0x00BAAE0C (DWORD plus WORD read at "
    "0x006A57BE/0x006A57C6 into an SSO string of length 6) is resolved through "
    "0x006A57F5 CALL 0x006948e0; the bytes read as 'helmet' (raw 68656c6d6574), "
    "and the literal is a fallback lookup key only, never a default asset name")
OVERRIDE_LABEL_HARDCODED_LITERALS = (
    "'headgear' at 0x00B66B50 compared at 0x006A5744/0x006A5754 and 'chinstrap' at "
    "0x00B66B30 compared at 0x006A5A51 are compiled comparison keys inside "
    "FUN_006a5670, not rows selected by an index")
OVERRIDE_LABEL_RESOLVER = (
    "FUN_006948e0 label resolver, whose mechanism is decoded (option_name_resolvers: "
    "a this+0x64 string->dword map returning node+0x28 or 0, with the meubipede->bip01 "
    "key rewrite); the runtime key/value domain of that map and whether a hit selects "
    "a model asset stay UNKNOWN/UNCHECKED, while the map's writers and the "
    "[row+0x10]+0x144 array's writer and record-id producer are captured as "
    "MECHANISM_DECODED_RUNTIME_IDENTITY_UNKNOWN (writer_provenance/source_provenance)")
OVERRIDE_LABEL_ADDRESS_WRAP_UNRESOLVED = (
    "the native address is computed in 32 bits; if override*0x20 or the addition "
    "would wrap, the canonical non-wrapping geometry cannot represent the target, "
    "so the reference stays explicitly unresolved instead of being clamped")

# The two option-name resolvers are distinct functions over distinct map
# objects embedded in one container object, and the wave55 capture decoded both
# bodies over their full Listing windows (132 and 188 instructions, neither
# truncated). Their return kinds, maps, key construction/rewrite and the actual
# caller flags are therefore static facts and are published as mechanism by
# ``_option_name_resolvers``. What those maps hold at runtime, the runtime array
# counts and whether a hit selects a model asset are not established; who writes
# both maps and the 0x15C-stride array is established by a later static slice and
# is published as writer_provenance/source_provenance. The two resolvers are
# never merged.
OPTION_NAME_INLINE_RESOLVER_ENTRY = 0x00696640
OPTION_NAME_INLINE_RESOLVER_BODY_END = 0x006967C8
OPTION_NAME_INLINE_RESOLVER_INSTRUCTION_COUNT = 132
OPTION_NAME_TEXT_FALLBACK_ENTRY = 0x00696C90
OPTION_NAME_TEXT_FALLBACK_BODY_END = 0x00696E1C
OPTION_NAME_TEXT_FALLBACK_INSTRUCTION_COUNT = 132
OPTION_NAME_LABEL_RESOLVER_ENTRY = 0x006948E0
OPTION_NAME_LABEL_RESOLVER_BODY_END = 0x00694B0E
OPTION_NAME_LABEL_RESOLVER_INSTRUCTION_COUNT = 188
OPTION_NAME_RESOLVER_THIS_GLOBAL = 0x00D774B4
OPTION_NAME_RESOLVER_THIS_OFFSET = 0x54
OPTION_NAME_INLINE_MAP_OFFSET = 0x94
OPTION_NAME_LABEL_MAP_OFFSET = 0x64
OPTION_NAME_LABEL_INSERT_COUNTER = 0x00DC00F0
OPTION_NAME_MAP_LOOKUP_HELPER = 0x00479F20
OPTION_NAME_MAP_KEY_COMPARE_HELPER = 0x0046D1D0
OPTION_NAME_MDR_LITERAL_VA = 0x00BAA6B8
OPTION_NAME_MDR_LITERAL_HEX = "2e6d6472"
OPTION_NAME_TXT_LITERAL_VA = 0x00B99F5C
OPTION_NAME_TXT_LITERAL_HEX = "2e747874"
OPTION_NAME_MEUBIPEDE_LITERAL_VA = 0x00BAA674
OPTION_NAME_MEUBIPEDE_LITERAL_HEX = "6d6575626970656465"
OPTION_NAME_BIP01_LITERAL_VA = 0x00BAA66C
OPTION_NAME_BIP01_LITERAL_HEX = "626970303100"
# The 6-byte key FUN_006a5670 falls back to (a DWORD read at 0x00BAAE08 plus a
# WORD read at 0x00BAAE0C). The bytes are now read: 'helmet'. It is a fallback
# lookup key inside this resolver only, never a default asset name.
OPTION_NAME_FALLBACK_KEY_LITERAL_VA = 0x00BAAE08
OPTION_NAME_FALLBACK_KEY_LITERAL_TAIL_VA = 0x00BAAE0C
OPTION_NAME_FALLBACK_KEY_BYTES = 6
OPTION_NAME_FALLBACK_KEY_HEX = "68656c6d6574"
OPTION_NAME_FALLBACK_KEY_ASCII = "helmet"
OPTION_NAME_ATTACHMENT_TABLE_BEGIN_OFFSET = 0x144
OPTION_NAME_ATTACHMENT_TABLE_END_OFFSET = 0x148
OPTION_NAME_ATTACHMENT_ROW_STRIDE = 0x15C
OPTION_NAME_ATTACHMENT_COUNT_MULTIPLIER = 0x6FD0EB67

# Writer provenance proved by the later static slices (no runtime):
# container ctor FUN_00692190 at [0x00D774B4]+0x54, the +0x94 map insert chain
# FUN_00695430 -> FUN_00698FC0, the +0x64 map insert helper FUN_00698D20, and
# the 0x15C record Read chain FUN_00528F60 -> FUN_00528D80 that mints record+4.
OPTION_NAME_REGISTRY_CONTAINER_CTOR = 0x00692190
OPTION_NAME_MAP_0X94_SENTINEL_SIZE = 0x4C
OPTION_NAME_MAP_0X64_SENTINEL_SIZE = 0x2C
OPTION_NAME_MAP_0X94_WRITER_ENTRY = 0x00695430
OPTION_NAME_MAP_0X94_INSERT_HELPER = 0x00698FC0
OPTION_NAME_MAP_0X64_INSERT_HELPER = 0x00698D20
OPTION_NAME_MAP_0X94_ENUMERATOR = 0x00694CC0
OPTION_NAME_MAP_0X94_CONSUMER = 0x00695540
OPTION_NAME_ROW_OBJECT_VTABLE = 0x00BAA5F4
OPTION_NAME_ROW_OBJECT_SLOT_PTR = 0x00BAA648
OPTION_NAME_ROW_OWNER_CTOR = 0x00693E80
OPTION_NAME_ROW_OWNER_SLOT_LOADER = 0x0061E250
OPTION_NAME_ROW_RECORD_VTABLE = 0x00B994CC
OPTION_NAME_ROW_RECORD_READ_SLOT = 0x00528F60
OPTION_NAME_ROW_RECORD_READ_BASE = 0x00528D80
OPTION_NAME_ROW_RECORD_READ_DRIVER = 0x00528B70
OPTION_NAME_ROW_RECORD_CTOR = 0x0061F7E0
OPTION_NAME_ROW_STRING_READER = 0x006E3D70


# 0x00B60634 + *(row + 0x08) * 0x44 and reads the NUL-terminated stem;
# FUN_006a8640 reads the 0x30..0x3F suffix from the same window.
BODY_NAME_BASE = 0x00B60634
BODY_NAME_STRIDE = 0x44
BODY_NAME_PAYLOAD_BYTES = 0x40
BODY_NAME_STEM_BYTES = 0x30
BODY_NAME_SUFFIX_BYTES = 0x10
BODY_NAME_CONSUMER_VIEW_BYTES = BODY_NAME_STRIDE
BODY_NAME_BORROWED_TAIL_OFFSET = BODY_NAME_PAYLOAD_BYTES
BODY_NAME_BORROWED_TAIL_BYTES = BODY_NAME_STRIDE - BODY_NAME_PAYLOAD_BYTES
# Highest body-name index any of the 20 reader-observed appearance rows points
# at in the wave55 capture. An observation envelope, not a capacity.
BODY_NAME_OBSERVED_INDEX_MAX = 5

BODY_NAME_READ_PROVENANCE = (
    "FUN_006a5b40 (0x006A5B51 IMUL EDI,dword ptr [ECX],0xFF0; 0x006A5B59 "
    "MOV EAX,[EDI+0x00B681C8]; 0x006A5B66 LEA EDX,[ECX*0x4+0x00B60634])")
APPEARANCE_INDEX_HOP_PROVENANCE = (
    "row +0x000 DWORD is the appearance index the body-name lookup consumes: 0x006A5B51 "
    "IMUL EDI,dword ptr [ECX],0xFF0 and 0x006A5B59 MOV EAX,dword ptr [EDI+0x00B681C8] "
    "load the body index out of that appearance row, and 0x006A5B66 LEA "
    "EDX,[ECX*0x4+0x00B60634] scales the body index by 0x44. This module applies exactly "
    "one such hop per selected row and never re-follows the target row's +0x000")


def _normalise_indices(values: Any) -> List[int]:
    """Accepts the caller's appearance selector results as unsigned DWORDs."""
    if isinstance(values, (str, bytes)) or not isinstance(values, (set, frozenset, list, tuple)):
        raise ValueError("appearance_indices must be a set of integer selector results")
    normalised: List[int] = []
    for value in values:
        if type(value) is not int:
            raise ValueError(f"appearance index {value!r} is not an explicit integer")
        if not 0 <= value <= SELECTOR_RESULT_MAX_U32:
            raise ValueError(
                f"appearance index {value!r} is not an unsigned 32-bit selector result")
        normalised.append(value)
    return sorted(set(normalised))


def _read_va_range(pe: MiniPE, va: int, size: int) -> Tuple[int, bytes]:
    """Reads a file-backed VA range; only file-backing failures are converted.

    A short read is a PE-helper contract violation and is left to propagate as
    a plain error instead of being reported as an unmapped row.
    """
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


def _u32_address(base: int, index: int, stride: int) -> Tuple[Optional[int], bool]:
    """Computes ``base + index * stride`` exactly, as the native 32-bit code does.

    Returns ``(va, wrapped)``. ``va`` is None when the exact sum leaves the
    32-bit address space: the native code would wrap, but the canonical
    non-wrapping row geometry cannot represent that target, so the caller keeps
    the raw index, emits no record, and reports the reference unresolved.
    """
    exact = base + index * stride
    if exact >= ADDRESS_SPACE_MODULUS:
        return None, True
    return exact, False


def _fixed_window_string(raw: bytes, offset: int, width: int) -> Tuple[Optional[str], str, int]:
    """Decodes one fixed ASCII window without ever replacing bytes lossily.

    Returns (decoded, window_state, decoded_span_bytes). ``decoded`` is None
    when the window is not a clean ASCII token, so an invalid window can never
    be mistaken for a valid asset token; the raw window stays in the record.
    """
    window = raw[offset:offset + width]
    if len(window) != width:
        raise ValueError(f"fixed window +0x{offset:X}/0x{width:X} exceeds the record")
    terminator = window.find(b"\x00")
    end = len(window) if terminator < 0 else terminator
    head = window[:end]
    if not head:
        return "", "empty", 0
    if any(byte > 0x7F for byte in head):
        return None, "non_ascii", end
    if terminator < 0:
        return None, "unterminated", width
    return head.decode("ascii"), "ascii_terminated", len(head)


def _string_field(raw: bytes, offset: int, width: int, encoding: str, name: str,
                  evidence: str, semantics: str) -> Dict[str, Any]:
    """Wraps a fixed string window as one canonical field with its window state."""
    text, state, span = _fixed_window_string(raw, offset, width)
    entry = _field_entry(raw, offset, width, encoding, name, text, evidence,
                         f"{semantics}; window state {state}, {span} decoded byte(s)")
    entry["window_state"] = state
    entry["decoded_span_bytes"] = span
    return entry


def _selector_result_to_row(value: int) -> Tuple[Optional[int], str, int]:
    """Applies FUN_006a6070's signed clamp to one unsigned selector result.

    The captured sequence is ``MOV ESI,EAX; XOR EAX,EAX; CMP ESI,0x14;
    CMOVG ESI,EAX``. ``CMOVG`` is a signed compare of the full 32-bit register,
    so a result at or above 0x80000000 is negative, is not greater than 0x14 and
    is never replaced by row 0. 0x14 itself is not greater either and stays a
    real row index.
    """
    signed = value - SELECTOR_RESULT_MODULUS if value >= SELECTOR_RESULT_SIGN_BIT else value
    if signed > APPEARANCE_SELECTOR_CLAMP_LIMIT:
        return 0, "native_clamp_signed_result_gt_0x14_to_row_0", signed
    if signed < 0:
        return None, "negative_signed_result_has_no_native_row_address", signed
    return signed, "no_clamp_applied", signed


def _decode_option_slots(raw: bytes, fields: List[Dict[str, Any]],
                         span_notes: List[Tuple[int, int, str]]) -> Optional[int]:
    """Decodes the terminated 0x24 x 0x68 slot array read by FUN_006aac60."""
    terminated_at: Optional[int] = None
    for slot in range(APPEARANCE_SLOT_COUNT):
        base = APPEARANCE_SLOT_OFFSET + slot * APPEARANCE_SLOT_STRIDE
        item_index = struct.unpack_from("<I", raw, base)[0]
        if item_index == 0:
            fields.append(_field_entry(
                raw, base, 4, "u32", f"option_slot[{slot}].item_index", 0, "VERIFIED",
                "item index 0 terminates FUN_006aac60's slot scan; this slot's chance and "
                "requirement bytes and every later slot are not consumed"))
            terminated_at = slot
            break
        fields.append(_field_entry(
            raw, base, 4, "u32", f"option_slot[{slot}].item_index", item_index, "VERIFIED",
            f"index into the 0x{APPEARANCE_SLOT_NAME_TABLE_VA:08X} name table with stride "
            f"0x{APPEARANCE_SLOT_NAME_TABLE_STRIDE:X}; FUN_006aac60 resolves that name, and "
            f"this module reads the referenced row as its own {OPTION_ITEM_ENTITY_TYPE} "
            f"domain without following anything the row itself may reference"))
        chance_offset = base + APPEARANCE_SLOT_CHANCE_OFFSET
        chance = struct.unpack_from("<f", raw, chance_offset)[0]
        fields.append(_field_entry(
            raw, chance_offset, 4, "f32", f"option_slot[{slot}].chance",
            _finite_float(chance), "VERIFIED",
            "gate read as a float by FUN_006aac60: 0.0 takes the slot unconditionally, "
            "otherwise a normalised rand() value is compared against this float"))
        requirement_offset = base + APPEARANCE_SLOT_REQUIREMENT_OFFSET
        requirements = list(struct.unpack_from(
            f"<{APPEARANCE_SLOT_REQUIREMENT_COUNT}i", raw, requirement_offset))
        fields.append(_field_entry(
            raw, requirement_offset, 4 * APPEARANCE_SLOT_REQUIREMENT_COUNT, "i32[4]",
            f"option_slot[{slot}].requirement_ids", requirements, "VERIFIED",
            "four signed ids compared against the actor's 0x10-stride id list at "
            "record+0x58C: a positive id must be present, a negative id must be absent "
            "(absolute value compared) and zero is skipped"))
        span_notes.append((
            base + APPEARANCE_SLOT_UNKNOWN_OFFSET, base + APPEARANCE_SLOT_REQUIREMENT_OFFSET,
            f"option_slot[{slot}] bytes +0x08..+0x57 are not consumed by FUN_006aac60; "
            f"semantics UNKNOWN"))
    if terminated_at is None:
        span_notes.append((
            APPEARANCE_SLOT_REGION_END, len(raw),
            "trailing bytes after the 0x24 x 0x68 slot array are not covered by the "
            "array geometry; semantics UNKNOWN"))
    else:
        terminator_end = (APPEARANCE_SLOT_OFFSET
                          + terminated_at * APPEARANCE_SLOT_STRIDE
                          + APPEARANCE_SLOT_CHANCE_OFFSET)
        span_notes.append((
            terminator_end, len(raw),
            f"bytes after the zero item index of slot {terminated_at} up to the row end "
            f"are not consumed by the native slot scan; semantics UNKNOWN"))
    return terminated_at


def _build_appearance_record(pe: MiniPE, index: int) -> Dict[str, Any]:
    """Builds one canonical ``personnel_appearance`` source-field record."""
    va = APPEARANCE_PREFIX_BASE + index * APPEARANCE_ROW_STRIDE
    file_offset, raw = _read_va_range(pe, va, APPEARANCE_ROW_STRIDE)

    identity = int.from_bytes(
        raw[APPEARANCE_IDENTITY_OFFSET:APPEARANCE_IDENTITY_OFFSET + 4], "little")
    key = int.from_bytes(raw[APPEARANCE_KEY_OFFSET:APPEARANCE_KEY_OFFSET + 4], "little")
    key_word = key & 0xFFFF
    key_signed = key_word - 0x10000 if key_word >= 0x8000 else key_word
    body_name_index = int.from_bytes(
        raw[APPEARANCE_BODY_NAME_INDEX_OFFSET:APPEARANCE_BODY_NAME_INDEX_OFFSET + 4], "little")
    variant_index = int.from_bytes(
        raw[APPEARANCE_VARIANT_INDEX_OFFSET:APPEARANCE_VARIANT_INDEX_OFFSET + 4], "little")

    fields: List[Dict[str, Any]] = []
    span_notes: List[Tuple[int, int, str]] = []
    fields.append(_field_entry(
        raw, APPEARANCE_IDENTITY_OFFSET, 4, "u32", "row_identity_index", identity, "VERIFIED",
        "row +0x000 DWORD; it is consumed as the appearance index of the body-name lookup "
        "(0x00B681C0 + index * 0xFF0 + 0x08), so this module performs exactly one hop to that "
        "row and never re-follows its own +0x000"))
    fields.append(_field_entry(
        raw, APPEARANCE_KEY_OFFSET, 4, "u32", "persistent_key", key, "VERIFIED",
        "row +0x004 persistent key; FUN_006a7410 compares its low WORD against the searched "
        "key while walking this column"))
    fields.append(_field_entry(
        raw, APPEARANCE_BODY_NAME_INDEX_OFFSET, 4, "u32", "body_name_index", body_name_index,
        "VERIFIED",
        f"index into the {BODY_NAME_ENTITY_TYPE} table at 0x{BODY_NAME_BASE:08X} with stride "
        f"0x{BODY_NAME_STRIDE:X}; FUN_006a5b40 and FUN_006a8640 multiply it directly with no "
        f"bound check"))
    for offset, name, evidence, semantics in APPEARANCE_STRING_FIELDS:
        fields.append(_string_field(
            raw, offset, APPEARANCE_STRING_BYTES, "ascii_fixed_0x40", name, evidence, semantics))
    fields.append(_field_entry(
        raw, APPEARANCE_VARIANT_INDEX_OFFSET, 4, "u32", "appearance_variant_index",
        variant_index, "VERIFIED",
        f"row +0x14C DWORD read by {APPEARANCE_VARIANT_CONSUMER} and used as an index into "
        f"the 0x{APPEARANCE_VARIANT_TABLE_VA:08X} stride-0x14 consumer table; this module "
        f"reads that row as its own {VARIANT_ENTITY_TYPE} domain"))
    terminated_at = _decode_option_slots(raw, fields, span_notes)

    accounting = _build_field_accounting(raw, fields, span_notes)
    note = (
        f"CMBS appearance row {index} read at 0x{va:08X}. Row header, five 0x40-byte string "
        f"windows, the +0x14C variant index and the proven slots of the +0x150 0x24 x 0x68 "
        f"array are decoded; every other byte stays UNKNOWN. The key reader's stop key sits "
        f"at 0x{APPEARANCE_READER_STOP_KEY_ADDRESS:08X}, so the 20 compared rows are a "
        f"reader scan bound and not a proven array capacity")
    record = _source_field_record(
        APPEARANCE_ENTITY_TYPE, index, va, file_offset, raw, accounting, note)
    record["consumer_subviews"] = [{
        "name": "persistent_key_signed_word",
        "offset": APPEARANCE_KEY_OFFSET,
        "width": APPEARANCE_KEY_SUBVIEW_BYTES,
        "value_type": "i16",
        "value": key_signed,
        "raw_hex": raw[APPEARANCE_KEY_OFFSET:APPEARANCE_KEY_OFFSET
                       + APPEARANCE_KEY_SUBVIEW_BYTES].hex(),
        "evidence": "VERIFIED",
        "view_of": "persistent_key",
        "accounted_in_decoded_fields": False,
        "semantics": (
            "signed WORD subview of persistent_key read by FUN_006a7410 as a short compare "
            "and written by the FUN_006a92d0 serializer; the two bytes are already counted "
            "once by the persistent_key DWORD, so this view is listed outside the canonical "
            "field accounting"),
    }]
    record["row_geometry"] = {
        "row_index": index,
        "row_stride_bytes": APPEARANCE_ROW_STRIDE,
        "consumer_prefix_bytes": APPEARANCE_CONSUMER_PREFIX_BYTES,
        "inside_key_reader_scan_span": index < APPEARANCE_READER_OBSERVED_ROW_COUNT,
        "key_reader_scan_span": {
            "row_index_domain": f"0..{APPEARANCE_READER_OBSERVED_ROW_COUNT - 1}",
            "stop_key_va": f"0x{APPEARANCE_READER_STOP_KEY_ADDRESS:08X}",
            "count_semantics": "native reader stop bound, not a proven capacity",
        },
        "header": {"row_identity_offset": APPEARANCE_IDENTITY_OFFSET,
                   "key_offset": APPEARANCE_KEY_OFFSET,
                   "key_signed_word_view_width": APPEARANCE_KEY_SUBVIEW_BYTES,
                   "body_name_index_offset": APPEARANCE_BODY_NAME_INDEX_OFFSET},
        "string_windows": [
            {"name": name, "offset": offset, "width": APPEARANCE_STRING_BYTES,
             "evidence": evidence}
            for offset, name, evidence, _ in APPEARANCE_STRING_FIELDS
        ],
        "variant_index": {
            "offset": APPEARANCE_VARIANT_INDEX_OFFSET,
            "target_table_va": f"0x{APPEARANCE_VARIANT_TABLE_VA:08X}",
            "target_stride_bytes": APPEARANCE_VARIANT_TABLE_STRIDE,
            "consumer": APPEARANCE_VARIANT_CONSUMER,
        },
        "option_slot_array": {
            "offset": APPEARANCE_SLOT_OFFSET,
            "stride_bytes": APPEARANCE_SLOT_STRIDE,
            "max_entries": APPEARANCE_SLOT_COUNT,
            "terminator": "item_index == 0",
            "terminated_at_slot": terminated_at,
            "decoded_region_end_exclusive": APPEARANCE_SLOT_REGION_END,
            "item_name_table_va": f"0x{APPEARANCE_SLOT_NAME_TABLE_VA:08X}",
            "item_name_table_stride": APPEARANCE_SLOT_NAME_TABLE_STRIDE,
            "consumer": APPEARANCE_SLOT_CONSUMER,
        },
    }
    return record


def _build_variant_record(pe: MiniPE, index: int) -> Dict[str, Any]:
    """Builds one canonical ``personnel_appearance_variant`` record.

    The canonical raw range is one stride-0x14 consumer row. Four DWORDs are
    decoded because a captured consumer operand reads each of them; the
    trailing +0x10 DWORD has no captured reader and stays an UNKNOWN span.
    """
    va = APPEARANCE_VARIANT_TABLE_VA + index * APPEARANCE_VARIANT_TABLE_STRIDE
    file_offset, raw = _read_va_range(pe, va, VARIANT_ROW_BYTES)

    key = int.from_bytes(raw[VARIANT_KEY_OFFSET:VARIANT_KEY_OFFSET + 4], "little")
    key_low_word = key & 0xFFFF
    modifier = struct.unpack_from("<f", raw, VARIANT_MODIFIER_OFFSET)[0]
    kind = int.from_bytes(raw[VARIANT_KIND_OFFSET:VARIANT_KIND_OFFSET + 4], "little")
    actor_field_value = int.from_bytes(
        raw[VARIANT_ACTOR_FIELD_OFFSET:VARIANT_ACTOR_FIELD_OFFSET + 4], "little")

    fields: List[Dict[str, Any]] = [
        _field_entry(
            raw, VARIANT_KEY_OFFSET, 4, "u32", "variant_key", key, "VERIFIED",
            "row +0x00 DWORD; FUN_006a7410 sign-extends the stream WORD and compares it "
            "against this DWORD (0x006A7B2B MOVSX EDX; 0x006A7B36 CMP EDX,dword ptr [EAX]) "
            "while walking the column with ADD EAX,0x14, and FUN_006a92d0 serializes the "
            "low WORD of the same row (0x006A9530/0x006A9533); a key miss writes index 1, "
            "not 0"),
        _field_entry(
            raw, VARIANT_MODIFIER_OFFSET, 4, "f32", "modifier_float", _finite_float(modifier),
            "VERIFIED",
            "row +0x04 f32 read by FUN_006bd830 at 0x006BDD9D (MOVSS XMM0,dword ptr "
            "[ECX*0x4+0xa9ba28] after ECX = variant_index*5); the consumer subtracts the "
            "constant at 0x00BAF9F0, clamps the result into [0.0, 0x00BB02B4] and multiplies "
            "it by 0x00BAEEC8 into the accumulated modifier. Exact game quantity not named"),
        _field_entry(
            raw, VARIANT_KIND_OFFSET, 4, "u32", "variant_kind", kind, "VERIFIED",
            "row +0x08 u32 switched by FUN_006bd830 at 0x006BDD50/0x006BDD57 (CMP EAX,0x4; "
            "JA default) to one of four float constants (cases 1..4, default 0.0); values "
            "above 4 take the default branch, so the full value domain is not proven"),
        _field_entry(
            raw, VARIANT_ACTOR_FIELD_OFFSET, 4, "u32", "actor_field_0x2d4_value",
            actor_field_value, "VERIFIED",
            "row +0x0C u32 read by FUN_006a6330 at 0x006A652D (MOV EAX,dword ptr "
            "[EAX*0x4+0xa9ba30] after LEA EAX,[EAX+EAX*0x4] on the variant index) and copied "
            "to the constructed actor at +0x2D4 (0x006A6540); the consumer only stores the "
            "DWORD, so its meaning is not established"),
    ]
    span_notes = [(
        VARIANT_TRAILING_OFFSET, VARIANT_ROW_BYTES,
        "trailing DWORD of the 0x14 consumer window: no captured operand reads it; in the "
        "wave55 capture it equals index+1 and wraps to 0 at the last observed entry, which "
        "this module records as an observation and never interprets")]
    accounting = _build_field_accounting(raw, fields, span_notes)
    note = (
        f"CMBS appearance-variant consumer row {index} read at 0x{va:08X}. The key, the "
        f"clamped f32 modifier, the 1..4 switch enum and the +0x0C DWORD copied by "
        f"FUN_006a6330 are decoded; the trailing +0x10 DWORD stays UNKNOWN. The 36 "
        f"reader-observed windows are FUN_006a7410's stop bound, not a table capacity")
    record = _source_field_record(
        VARIANT_ENTITY_TYPE, index, va, file_offset, raw, accounting, note)
    record["consumer_subviews"] = [{
        "name": "variant_key_low_word",
        "offset": VARIANT_KEY_OFFSET,
        "width": VARIANT_KEY_LOW_WORD_BYTES,
        "value_type": "u16",
        "value": key_low_word,
        "raw_hex": raw[VARIANT_KEY_OFFSET:VARIANT_KEY_OFFSET
                       + VARIANT_KEY_LOW_WORD_BYTES].hex(),
        "evidence": "VERIFIED",
        "view_of": "variant_key",
        "accounted_in_decoded_fields": False,
        "semantics": (
            "the serializer writes this low WORD and the deserializer compares a "
            "sign-extended stream WORD against the full DWORD; the two bytes are already "
            "counted once by variant_key, so this view is listed outside the canonical "
            "field accounting"),
    }]
    record["row_geometry"] = {
        "row_index": index,
        "row_stride_bytes": APPEARANCE_VARIANT_TABLE_STRIDE,
        "consumer_window_bytes": VARIANT_ROW_BYTES,
        "inside_reader_observed_windows": (
            index < APPEARANCE_VARIANT_OBSERVED_WINDOW_COUNT),
        "reader_observed_span": {
            "window_index_domain": f"0..{APPEARANCE_VARIANT_OBSERVED_WINDOW_COUNT - 1}",
            "span_end_exclusive_va": f"0x{APPEARANCE_VARIANT_OBSERVED_SPAN_END_VA:08X}",
            "count_semantics": (
                "FUN_006a7410 ADD EAX,0x14 / CMP EAX,0xa9bcf4 stop bound, not a capacity"),
        },
        "field_offsets": {
            "variant_key": VARIANT_KEY_OFFSET,
            "modifier_float": VARIANT_MODIFIER_OFFSET,
            "variant_kind": VARIANT_KIND_OFFSET,
            "actor_field_0x2d4_value": VARIANT_ACTOR_FIELD_OFFSET,
            "unknown_trailing": VARIANT_TRAILING_OFFSET,
        },
        "index_consumers": {
            "key_scan": f"FUN_006a7410 -> actor +0x588 index field",
            "modifier_and_kind": "FUN_006bd830",
            "actor_field_copy": "FUN_006a6330 -> actor +0x2D4",
            "key_serializer": "FUN_006a92d0",
        },
    }
    return record


def _build_option_item_record(pe: MiniPE, index: int) -> Dict[str, Any]:
    """Builds one canonical ``personnel_appearance_option_item`` record.

    The canonical raw range is one stride-0x3C consumer window starting at the
    name field origin 0x00B61A4C. Only the inline NUL-terminated name and the
    seven gate bytes FUN_006aac60 compares are decoded; the rest of the window
    stays an explicit UNKNOWN span and no physical record origin is claimed.
    """
    va = APPEARANCE_SLOT_NAME_TABLE_VA + index * APPEARANCE_SLOT_NAME_TABLE_STRIDE
    file_offset, raw = _read_va_range(pe, va, OPTION_ITEM_ROW_BYTES)

    fields: List[Dict[str, Any]] = []
    span_notes: List[Tuple[int, int, str]] = []
    terminator = raw.find(b"\x00", 0, OPTION_ITEM_NAME_REGION_BYTES)
    if terminator < 0:
        name_state = "unterminated_inside_name_region"
        span_notes.append((
            OPTION_ITEM_NAME_OFFSET, OPTION_ITEM_NAME_REGION_BYTES,
            "no NUL terminator inside the +0x00..+0x27 name region: the native byte scan at "
            "0x006AAD42..0x006AAD47 would run into the +0x28 gate bytes, which a fixed "
            "window cannot represent, so no name is decoded"))
    else:
        name_state = "terminated_inside_name_region"
        fields.append(_string_field(
            raw, OPTION_ITEM_NAME_OFFSET, terminator + 1, "ascii_nul_terminated",
            "item_name", "VERIFIED",
            "inline name FUN_006aac60 reads at 0x006AAD37 (LEA EDX,[ECX+0xb61a4c] with "
            "ECX = item_index*0x3C) and scans byte by byte to the NUL at 0x006AAD42.."
            "0x006AAD47 before copying it into a std::string"))
        if terminator + 1 < OPTION_ITEM_NAME_REGION_BYTES:
            span_notes.append((
                terminator + 1, OPTION_ITEM_NAME_REGION_BYTES,
                "padding after the inline name terminator up to the +0x28 gate flags: no "
                "captured operand reads these bytes"))

    for gate_offset in range(OPTION_ITEM_GATE_OFFSET,
                             OPTION_ITEM_GATE_OFFSET + OPTION_ITEM_GATE_COUNT):
        fields.append(_field_entry(
            raw, gate_offset, 1, "u8", f"gate_flag_0x{gate_offset:02X}",
            raw[gate_offset], "VERIFIED",
            f"char gate at row +0x{gate_offset:02X} read by FUN_006aac60: "
            f"{OPTION_ITEM_GATE_SITES[gate_offset]}; "
            f"{OPTION_ITEM_GATE_SEMANTICS[gate_offset]}"))

    span_notes.append((
        OPTION_ITEM_TRAILING_OFFSET, APPEARANCE_CONTROL_ALIAS_TAIL_OFFSET,
        "bytes +0x2F..+0x33 are not read by FUN_006aac60 and stay UNKNOWN"))
    span_notes.append((
        APPEARANCE_CONTROL_ALIAS_TAIL_OFFSET, OPTION_ITEM_ROW_BYTES,
        "bytes +0x34..+0x3B are not read by FUN_006aac60. This module emits the same 8 "
        "bytes as the personnel_appearance_option_control window of descriptor index "
        f"{index + 1} (0x00B61A44 + index * 0x3C); the control view is a separate record "
        "and the physical owner of these bytes stays UNKNOWN here"))
    accounting = _build_field_accounting(raw, fields, span_notes)
    note = (
        f"CMBS appearance option-item consumer window {index} read at 0x{va:08X}. The "
        f"inline name and the seven +0x28..+0x2E gate bytes read by FUN_006aac60 are "
        f"decoded; the rest of the 0x3C window stays UNKNOWN. 0x00B61A4C is the consumer "
        f"name-field origin, not a proven physical record start, and no table capacity is "
        f"claimed")
    record = _source_field_record(
        OPTION_ITEM_ENTITY_TYPE, index, va, file_offset, raw, accounting, note)
    record["item_geometry"] = {
        "row_index": index,
        "row_stride_bytes": APPEARANCE_SLOT_NAME_TABLE_STRIDE,
        "consumer_window_bytes": OPTION_ITEM_ROW_BYTES,
        "window_va": f"0x{va:08X}",
        "name": {
            "offset": OPTION_ITEM_NAME_OFFSET,
            "region_bytes": OPTION_ITEM_NAME_REGION_BYTES,
            "terminator_offset": (terminator if terminator >= 0 else None),
            "state": name_state,
        },
        "gate_flags": {
            "offset": OPTION_ITEM_GATE_OFFSET,
            "count": OPTION_ITEM_GATE_COUNT,
            "offsets": list(range(OPTION_ITEM_GATE_OFFSET,
                                  OPTION_ITEM_GATE_OFFSET + OPTION_ITEM_GATE_COUNT)),
        },
        "trailing_bytes": {
            "offset": OPTION_ITEM_TRAILING_OFFSET,
            "width": OPTION_ITEM_ROW_BYTES - OPTION_ITEM_TRAILING_OFFSET,
            "physical_origin": "UNKNOWN",
            "control_alias": {
                "offset": APPEARANCE_CONTROL_ALIAS_TAIL_OFFSET,
                "width": APPEARANCE_CONTROL_BYTES,
                "target_entity_type": CONTROL_ENTITY_TYPE,
                "target_source_index": index + 1,
                "physical_origin": APPEARANCE_CONTROL_PHYSICAL_ORIGIN,
            },
        },
        "inside_observed_envelope": index <= OPTION_ITEM_OBSERVED_INDEX_MAX,
        "observed_index_envelope": {
            "max_index": OPTION_ITEM_OBSERVED_INDEX_MAX,
            "source": (
                "wave55 descriptor_native_key_reader_scan and "
                "static_equipment_descriptor_rows captured rows 0..57"),
            "semantics": "observed capture envelope, not a table capacity",
        },
        "physical_origin": "UNKNOWN",
        "row_base_status": "consumer_name_field_origin_not_physical_record_origin",
    }
    return record


def _build_control_record(pe: MiniPE, index: int) -> Dict[str, Any]:
    """Builds one canonical ``personnel_appearance_option_control`` record.

    The canonical raw range is exactly the two DWORDs two native consumers
    read: the descriptor key at +0x00 and the override index at +0x04. 0x3C is
    the record stride, never the read extent, so the record owns only 8 bytes
    even though it is addressed with the same descriptor index as the 0x3C
    option-item name window.
    """
    va = APPEARANCE_CONTROL_BASE + index * APPEARANCE_CONTROL_STRIDE
    file_offset, raw = _read_va_range(pe, va, APPEARANCE_CONTROL_BYTES)

    key = int.from_bytes(
        raw[APPEARANCE_CONTROL_KEY_OFFSET:APPEARANCE_CONTROL_KEY_OFFSET + 4], "little")
    override_index = int.from_bytes(
        raw[APPEARANCE_CONTROL_OVERRIDE_OFFSET:APPEARANCE_CONTROL_OVERRIDE_OFFSET + 4],
        "little")

    fields: List[Dict[str, Any]] = [
        _field_entry(
            raw, APPEARANCE_CONTROL_KEY_OFFSET, 4, "u32", "persistent_key", key, "VERIFIED",
            f"descriptor key read by 0x{APPEARANCE_CONTROL_KEY_READER:08X}: the key scan "
            f"compares a sign-extended stream WORD against this DWORD while stepping 0x3C "
            f"(0x006A84F0), and FUN_006A92D0 serialises only its low WORD (0x006A9FB1)"),
        _field_entry(
            raw, APPEARANCE_CONTROL_OVERRIDE_OFFSET, 4, "u32", "override_index",
            override_index, "VERIFIED",
            f"override DWORD read by {APPEARANCE_CONTROL_OVERRIDE_CONSUMER} at 0x006A56B6 "
            f"after index*15*4 scaling. {APPEARANCE_CONTROL_TEST} A zero value stays a "
            f"branch condition and is never a label-table row index"),
    ]
    accounting = _build_field_accounting(raw, fields)
    note = (
        f"CMBS appearance option-control window {index} read at 0x{va:08X}. Only the "
        f"descriptor key and the override index are read on this view, so the canonical "
        f"range is these 8 bytes and 0x3C is the stride. The same bytes are the "
        f"+0x34..+0x3B tail of the preceding option-item window; this is a separate "
        f"emitted record and its physical origin stays UNKNOWN")
    record = _source_field_record(
        CONTROL_ENTITY_TYPE, index, va, file_offset, raw, accounting, note)
    record["control_geometry"] = {
        "row_index": index,
        "row_stride_bytes": APPEARANCE_CONTROL_STRIDE,
        "canonical_window_bytes": APPEARANCE_CONTROL_BYTES,
        "window_va": f"0x{va:08X}",
        "alias_tail_offset": APPEARANCE_CONTROL_ALIAS_TAIL_OFFSET,
        "previous_option_source_index": index - 1 if index > 0 else None,
        "physical_origin": APPEARANCE_CONTROL_PHYSICAL_ORIGIN,
        "index_bound": APPEARANCE_CONTROL_INDEX_BOUND,
        "branch": {
            "condition_field_name": "override_index",
            "condition_field_offset": APPEARANCE_CONTROL_OVERRIDE_OFFSET,
            "zero_branch_instruction": APPEARANCE_CONTROL_BRANCH_ZERO_INSTRUCTION,
        },
    }
    return record


def _build_override_label_record(pe: MiniPE, index: int) -> Dict[str, Any]:
    """Builds one canonical ``personnel_appearance_override_label`` record.

    The canonical raw range is the minimal 32-byte save window. Only an ASCII
    token terminated by a NUL inside that window is decoded, with width
    ``terminator + 1``; the native scan itself has no length bound, so a window
    without a NUL (or with a non-ASCII byte) keeps its raw bytes and an explicit
    UNKNOWN state instead of a substituted token.
    """
    va = OVERRIDE_LABEL_BASE + index * OVERRIDE_LABEL_STRIDE
    file_offset, raw = _read_va_range(pe, va, OVERRIDE_LABEL_WINDOW_BYTES)

    token_state = _fixed_window_string(raw, 0x00, OVERRIDE_LABEL_WINDOW_BYTES)[1]
    fields: List[Dict[str, Any]] = []
    span_notes: List[Tuple[int, int, str]] = []
    terminator_offset: Optional[int] = None
    if token_state == "ascii_terminated":
        terminator_offset = raw.find(b"\x00")
        fields.append(_string_field(
            raw, 0x00, terminator_offset + 1, "ascii_nul_terminated", "label_token",
            "VERIFIED",
            "label token FUN_006a5670 scans to the NUL at 0x006A56EE..0x006A56F6 and "
            "passes to the shared resolver at 0x006A571A; width is the exact terminator "
            "offset + 1"))
        span_notes.append((
            terminator_offset + 1, OVERRIDE_LABEL_WINDOW_BYTES,
            "bytes after the NUL terminator are not read by the native scan of this row; "
            "they stay UNKNOWN and the next 0x20-stride row is a separate record"))
    elif token_state == "empty":
        terminator_offset = 0
        fields.append(_string_field(
            raw, 0x00, 1, "ascii_nul_terminated", "label_token", "VERIFIED",
            "the save window starts with the NUL terminator: the decoded token is the "
            "legal empty string, which is a decoded value and not a failed window"))
        span_notes.append((
            1, OVERRIDE_LABEL_WINDOW_BYTES,
            "bytes after the empty token's NUL are not read by the native scan of this "
            "row; they stay UNKNOWN"))
    else:
        span_notes.append((
            0x00, OVERRIDE_LABEL_WINDOW_BYTES,
            f"no usable label token inside the 0x{OVERRIDE_LABEL_WINDOW_BYTES:X}-byte save "
            f"window (window_state {token_state}); the native scan is unbounded and would "
            f"run past this window, so the raw bytes are kept and no token is decoded"))
    accounting = _build_field_accounting(raw, fields, span_notes)
    note = (
        f"CMBS appearance override-label save window {index} read at 0x{va:08X}. Token "
        f"state {token_state}; only a NUL-terminated ASCII token inside the save window is "
        f"decoded, and its raw bytes are kept otherwise. 32 bytes are the save-window "
        f"stride, not a native string-length bound, and the resolver identity, attachment "
        f"table and installed file stay UNKNOWN")
    record = _source_field_record(
        OVERRIDE_LABEL_ENTITY_TYPE, index, va, file_offset, raw, accounting, note)
    record["label_geometry"] = {
        "row_index": index,
        "row_stride_bytes": OVERRIDE_LABEL_STRIDE,
        "save_window_bytes": OVERRIDE_LABEL_WINDOW_BYTES,
        "window_va": f"0x{va:08X}",
        "token_state": token_state,
        "terminator_offset": terminator_offset,
        "physical_origin": "UNKNOWN",
    }
    return record


def _label_token_failure_reason(record: Dict[str, Any]) -> str:
    """Names why an emitted label row yielded no token, from its raw bytes.

    The distinction is exactly the one the save window shows: a missing NUL
    inside the 32 bytes, or a NUL-terminated payload that is not ASCII. The
    native scan is unbounded, so neither case is turned into a token.
    """
    raw = bytes.fromhex(record["raw_bytes"])
    if raw.find(b"\x00") < 0:
        return "label_token_no_nul_inside_save_window"
    return "label_token_non_ascii"


def _build_body_name_record(pe: MiniPE, index: int) -> Dict[str, Any]:
    """Builds one canonical ``personnel_body_name`` source-field record.

    The canonical raw range is the full 68-byte consumer window: the first 64
    bytes are the two fixed payload windows and the last 4 bytes are the
    borrowed neighbour bytes that stay an explicit UNKNOWN span.
    """
    va = BODY_NAME_BASE + index * BODY_NAME_STRIDE
    file_offset, raw = _read_va_range(pe, va, BODY_NAME_CONSUMER_VIEW_BYTES)

    fields: List[Dict[str, Any]] = [
        _string_field(
            raw, 0x00, BODY_NAME_STEM_BYTES, "ascii_fixed_0x30", "stem", "VERIFIED",
            "NUL-terminated body model stem FUN_006a5b40 copies out of this window; a window "
            "without a NUL means the native scan would run past +0x30, which this fixed "
            "window cannot represent"),
        _string_field(
            raw, BODY_NAME_STEM_BYTES, BODY_NAME_SUFFIX_BYTES, "ascii_fixed_0x10", "suffix",
            "VERIFIED",
            "0x10-byte skin suffix FUN_006a8640 reads at payload +0x30; only the captured "
            "empty-suffix path is understood"),
    ]
    span_notes = [(
        BODY_NAME_BORROWED_TAIL_OFFSET, BODY_NAME_CONSUMER_VIEW_BYTES,
        "borrowed 4 bytes of the 68-byte consumer window: they are not part of the "
        "stem/suffix payload and their physical owner is UNKNOWN, so they are not decoded "
        "into any field of this record")]
    accounting = _build_field_accounting(raw, fields, span_notes)
    note = (
        f"CMBS body-name consumer window {index} read at 0x{va:08X}; the canonical raw range "
        f"keeps the full 68 bytes, the first 64 are the stem/suffix payload and +0x40..+0x43 "
        f"stay an UNKNOWN borrowed span whose physical origin is not established")
    record = _source_field_record(
        BODY_NAME_ENTITY_TYPE, index, va, file_offset, raw, accounting, note)
    record["window_geometry"] = {
        "window_va": f"0x{va:08X}",
        "consumer_view_bytes": BODY_NAME_CONSUMER_VIEW_BYTES,
        "own_payload": {"offset": 0x00, "width": BODY_NAME_PAYLOAD_BYTES},
        "borrowed_tail": {
            "offset": BODY_NAME_BORROWED_TAIL_OFFSET,
            "width": BODY_NAME_BORROWED_TAIL_BYTES,
            "physical_origin": "UNKNOWN",
            "observation": (
                "in the captured windows this DWORD equals the next index (index + 1) and "
                "reads as that row's preceding index dword; the capture is not proof that "
                "this record owns those bytes"),
        },
        "partition_status": (
            "68-byte consumer view, own 64 payload bytes plus 4 borrowed bytes; the borrowed "
            "tail is UNKNOWN and is not a field of this record"),
    }
    return record


def _source_reference_descriptors(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Lists decoded index fields that address the referenced tables.

    Each option-slot item index addresses two views of the same descriptor
    index: the stride-0x3C option-item name window and the 8-byte
    option-control key/override window at 0x00B61A44. Both descriptors carry
    the owner's real field coordinates and only the target view differs.
    Resolution happens only after the target row is actually read, so an
    emitted descriptor is never itself a closure claim.
    """
    references: List[Dict[str, Any]] = []
    for field in record["decoded_fields"]:
        name = field["name"]
        if name == "appearance_variant_index":
            if not isinstance(field["value"], int):
                raise ValueError(
                    f"appearance_variant_index at {record['raw_va']} is not an integer")
            value = field["value"]
            references.append({
                "owner_entity_type": APPEARANCE_ENTITY_TYPE,
                "owner_source_index": record["source_index"],
                "owner_raw_va": record["raw_va"],
                "owner_raw_offset": record["raw_offset"],
                "field_name": name,
                "field_offset": field["offset"],
                "field_width": field["width"],
                "field_raw_hex": field["raw_hex"],
                "field_value": value,
                "target_entity_type": VARIANT_ENTITY_TYPE,
                "target_source_index": value,
                "target_table_va": f"0x{APPEARANCE_VARIANT_TABLE_VA:08X}",
                "target_stride_bytes": APPEARANCE_VARIANT_TABLE_STRIDE,
                "target_va_expression": (
                    f"0x{APPEARANCE_VARIANT_TABLE_VA:08X} + index * "
                    f"0x{APPEARANCE_VARIANT_TABLE_STRIDE:X}"),
                "consumer": APPEARANCE_VARIANT_CONSUMER,
                "target_observations": {
                    "reader_observed_window_count": APPEARANCE_VARIANT_OBSERVED_WINDOW_COUNT,
                    "count_semantics": "observed capture window, not a table capacity",
                    "index_inside_observed_windows": (
                        0 <= value < APPEARANCE_VARIANT_OBSERVED_WINDOW_COUNT),
                },
                "asset_reference_emitted": False,
            })
        elif name.startswith("option_slot[") and name.endswith("].item_index"):
            if not isinstance(field["value"], int):
                raise ValueError(
                    f"{name} at {record['raw_va']} is not an integer")
            value = field["value"]
            if value == 0:
                continue
            references.append({
                "owner_entity_type": APPEARANCE_ENTITY_TYPE,
                "owner_source_index": record["source_index"],
                "owner_raw_va": record["raw_va"],
                "owner_raw_offset": record["raw_offset"],
                "field_name": name,
                "field_offset": field["offset"],
                "field_width": field["width"],
                "field_raw_hex": field["raw_hex"],
                "field_value": value,
                "target_entity_type": OPTION_ITEM_ENTITY_TYPE,
                "target_source_index": value,
                "target_table_va": f"0x{APPEARANCE_SLOT_NAME_TABLE_VA:08X}",
                "target_stride_bytes": APPEARANCE_SLOT_NAME_TABLE_STRIDE,
                "target_va_expression": (
                    f"0x{APPEARANCE_SLOT_NAME_TABLE_VA:08X} + index * "
                    f"0x{APPEARANCE_SLOT_NAME_TABLE_STRIDE:X}"),
                "consumer": APPEARANCE_SLOT_CONSUMER,
                "target_observations": {
                    "reader_observed_window_count": None,
                    "count_semantics": "no capture bound established for this table",
                    "index_inside_observed_windows": (
                        value <= OPTION_ITEM_OBSERVED_INDEX_MAX),
                },
                "asset_reference_emitted": False,
            })
            references.append({
                "owner_entity_type": APPEARANCE_ENTITY_TYPE,
                "owner_source_index": record["source_index"],
                "owner_raw_va": record["raw_va"],
                "owner_raw_offset": record["raw_offset"],
                "field_name": name,
                "field_offset": field["offset"],
                "field_width": field["width"],
                "field_raw_hex": field["raw_hex"],
                "field_value": value,
                "target_entity_type": CONTROL_ENTITY_TYPE,
                "target_source_index": value,
                "target_table_va": f"0x{APPEARANCE_CONTROL_BASE:08X}",
                "target_stride_bytes": APPEARANCE_CONTROL_STRIDE,
                "target_va_expression": (
                    f"0x{APPEARANCE_CONTROL_BASE:08X} + index * "
                    f"0x{APPEARANCE_CONTROL_STRIDE:X}"),
                "consumer": (
                    f"{APPEARANCE_CONTROL_OVERRIDE_CONSUMER} override read and "
                    f"0x{APPEARANCE_CONTROL_KEY_READER:08X} descriptor key scan"),
                "target_observations": {
                    "reader_observed_window_count": None,
                    "count_semantics": (
                        "no capture bound establishes this table's extent"),
                    "index_inside_observed_windows": None,
                    "index_bound": APPEARANCE_CONTROL_INDEX_BOUND,
                },
                "asset_reference_emitted": False,
            })
    return references


def _control_override_reference_descriptors(
        record: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Lists the non-zero override reference of one control record.

    A zero override is the native branch that reuses the inline name of the
    same descriptor index, so it never yields a label reference. Only the real
    +0x04 value selects a 0x00B66B10 row, and that value is published as the
    target index without any offset or reinterpretation.
    """
    references: List[Dict[str, Any]] = []
    for field in record["decoded_fields"]:
        if field["name"] != "override_index":
            continue
        if not isinstance(field["value"], int):
            raise ValueError(
                f"override_index at {record['raw_va']} is not an integer")
        value = field["value"]
        if value == 0:
            continue
        references.append({
            "owner_entity_type": CONTROL_ENTITY_TYPE,
            "owner_source_index": record["source_index"],
            "owner_raw_va": record["raw_va"],
            "owner_raw_offset": record["raw_offset"],
            "field_name": "override_index",
            "field_offset": field["offset"],
            "field_width": field["width"],
            "field_raw_hex": field["raw_hex"],
            "field_value": value,
            "target_entity_type": OVERRIDE_LABEL_ENTITY_TYPE,
            "target_source_index": value,
            "target_table_va": f"0x{OVERRIDE_LABEL_BASE:08X}",
            "target_stride_bytes": OVERRIDE_LABEL_STRIDE,
            "target_va_expression": (
                f"0x{OVERRIDE_LABEL_BASE:08X} + index * "
                f"0x{OVERRIDE_LABEL_STRIDE:X}"),
            "consumer": OVERRIDE_LABEL_CONSUMER,
            "target_observations": {
                "reader_observed_window_count": None,
                "count_semantics": (
                    "only non-zero override values held by emitted control rows are read; "
                    "no capture bound establishes the table's extent"),
                "index_inside_observed_windows": None,
            },
            "asset_reference_emitted": False,
        })
    return references


def _resolved_reference_edge(descriptor: Dict[str, Any],
                             target_record: Dict[str, Any]) -> Dict[str, Any]:
    """Turns a read target row into an explicit resolved source-record edge."""
    edge = dict(descriptor)
    edge.update({
        "stage": "resolved_source_record_edge",
        "status": "RESOLVED_TO_SOURCE_RECORD",
        "target_raw_va": target_record["raw_va"],
        "target_raw_offset": target_record["raw_offset"],
        "target_raw_size": target_record["raw_size"],
        "target_record_fields": [field["name"] for field in target_record["decoded_fields"]],
        "resolution": (
            "the referenced row was read from this PE at its own coordinates; this edge "
            "closes the index reference only and makes no asset, materialization or "
            "runtime-slot claim"),
    })
    return edge


def _identity_metadata() -> Dict[str, Any]:
    """Describes all six source identity domains without claiming a capacity."""
    return {
        APPEARANCE_ENTITY_TYPE: {
            "row_base_va": f"0x{APPEARANCE_PREFIX_BASE:08X}",
            "row_stride_bytes": APPEARANCE_ROW_STRIDE,
            "consumer_prefix_bytes": APPEARANCE_CONSUMER_PREFIX_BYTES,
            "row_va_expression": "0x00B681C0 + appearance_index * 0xFF0",
            "reader_observed_row_count": APPEARANCE_READER_OBSERVED_ROW_COUNT,
            "reader_observed_row_index_domain": (
                f"0..{APPEARANCE_READER_OBSERVED_ROW_COUNT - 1}"),
            "reader_row_span_end_exclusive_va": f"0x{APPEARANCE_READER_ROW_SPAN_END:08X}",
            "reader_key_column_va": f"0x{APPEARANCE_READER_KEY_ADDRESS:08X}",
            "reader_stop_key_va": f"0x{APPEARANCE_READER_STOP_KEY_ADDRESS:08X}",
            "count_semantics": (
                "FUN_006a7410 compares the WORD key at +0x04 while its pointer stays below "
                "0x00B7C084, so 20 rows are the reader's stop bound. The clamp in "
                "FUN_006a6070 lets 0x14 through, so row 20 is read by the same consumers "
                "even though the key scan never reaches it; neither fact is a capacity"),
            "known_prefix_layout": {
                "+0x000": "u32 appearance index consumed by the one body-lookup hop",
                "+0x004": "u32 persistent key with a signed WORD consumer subview",
                "+0x008": "u32 body-name index",
                "+0x00C..+0x14B": "five fixed 0x40-byte string windows",
                "+0x14C": "u32 variant index into 0x00A9BA24 stride 0x14",
                "+0x150..+0xFEB": "0x24 x 0x68 terminated option-slot array",
                "+0xFEC..+0xFEF": "UNKNOWN trailing bytes",
            },
        },
        BODY_NAME_ENTITY_TYPE: {
            "window_base_va": f"0x{BODY_NAME_BASE:08X}",
            "stride_bytes": BODY_NAME_STRIDE,
            "consumer_window_bytes": BODY_NAME_CONSUMER_VIEW_BYTES,
            "window_va_expression": "0x00B60634 + body_name_index * 0x44",
            "partition": {
                "own_payload": {"offset": 0x00, "width": BODY_NAME_PAYLOAD_BYTES},
                "borrowed_tail": {"offset": BODY_NAME_BORROWED_TAIL_OFFSET,
                                  "width": BODY_NAME_BORROWED_TAIL_BYTES,
                                  "physical_origin": "UNKNOWN"},
            },
            "observed_index_envelope": {
                "max_index": BODY_NAME_OBSERVED_INDEX_MAX,
                "source": (
                    "highest body-name index referenced by the 20 reader-observed "
                    "appearance rows in the wave55 capture"),
                "semantics": "observation envelope, not a table capacity",
            },
            "count_semantics": (
                "the native readers resolve base + index * 0x44 for any index value without "
                "a bound check; the module reads every file-backed referenced index and "
                "reports whether it stays inside the observed envelope"),
        },
        VARIANT_ENTITY_TYPE: {
            "row_base_va": f"0x{APPEARANCE_VARIANT_TABLE_VA:08X}",
            "row_stride_bytes": APPEARANCE_VARIANT_TABLE_STRIDE,
            "consumer_window_bytes": VARIANT_ROW_BYTES,
            "row_va_expression": "0x00A9BA24 + appearance_variant_index * 0x14",
            "reader_observed_window_count": APPEARANCE_VARIANT_OBSERVED_WINDOW_COUNT,
            "reader_observed_span_end_exclusive_va": (
                f"0x{APPEARANCE_VARIANT_OBSERVED_SPAN_END_VA:08X}"),
            "count_scope": "referenced_indices",
            "count_semantics": (
                "FUN_006a7410 walks the key column with ADD EAX,0x14 while EAX stays below "
                "0x00A9BCF4, so 36 windows are the deserializer's stop bound and not a table "
                "capacity; a key miss writes index 1. Only indices referenced by emitted "
                "appearance rows are read, and no capacity is inferred from them"),
            "known_row_layout": {
                "+0x00": "u32 variant_key with a low-WORD wire subview",
                "+0x04": "f32 clamped modifier read by FUN_006bd830",
                "+0x08": "u32 variant_kind switched 1..4 by FUN_006bd830",
                "+0x0C": "u32 value copied to actor +0x2D4 by FUN_006a6330",
                "+0x10": "UNKNOWN trailing DWORD; no captured reader operand",
            },
            "consumer": (
                "FUN_006a7410 (key scan, index written to actor +0x588), FUN_006bd830 "
                "(+0x04 modifier and +0x08 kind), FUN_006a6330 (+0x0C to actor +0x2D4), "
                "FUN_006a92d0 (low-WORD key serialization)"),
        },
        OPTION_ITEM_ENTITY_TYPE: {
            "row_base_va": f"0x{APPEARANCE_SLOT_NAME_TABLE_VA:08X}",
            "row_stride_bytes": APPEARANCE_SLOT_NAME_TABLE_STRIDE,
            "consumer_window_bytes": OPTION_ITEM_ROW_BYTES,
            "row_va_expression": "0x00B61A4C + option_item_index * 0x3C",
            "row_base_status": (
                "consumer name-field origin, not a proven physical record start; the wave55 "
                "capture reports the descriptor record start 8 bytes earlier at 0x00B61A44 "
                "and that this 0x3C window extends 8 bytes past such a record"),
            "count_scope": "referenced_indices",
            "count_semantics": (
                "FUN_006aac60 resolves the inline name at 0x00B61A4C + item_index*0x3C for "
                "every appearance option-slot item index; no capture establishes a table "
                "capacity, so only referenced indices are read and the emitted count is not "
                "a capacity"),
            "observed_index_envelope": {
                "max_index": OPTION_ITEM_OBSERVED_INDEX_MAX,
                "source": (
                    "wave55 descriptor_native_key_reader_scan (58 stride-0x3C entry windows "
                    "0x00B61A44..0x00B627DC) and static_equipment_descriptor_rows captured "
                    "name windows 0..57"),
                "semantics": "observed capture envelope, not a table capacity",
            },
            "known_row_layout": {
                "+0x00..+0x27": "inline NUL-terminated item name (decoded only when the NUL "
                                "falls inside this region)",
                "+0x28..+0x2E": "seven u8 gate flags compared by FUN_006aac60",
                "+0x2F..+0x33": "UNKNOWN; no captured operand reads these bytes",
                "+0x34..+0x3B": "UNKNOWN here, and emitted as the separate 8-byte "
                                "personnel_appearance_option_control window of descriptor "
                                "index (option_item_index + 1)",
            },
            "consumer": APPEARANCE_SLOT_CONSUMER,
            "physical_origin_note": OPTION_ITEM_PHYSICAL_ORIGIN_NOTE,
            "adjacent_unread_views": OPTION_ITEM_ADJACENT_VIEWS,
        },
        CONTROL_ENTITY_TYPE: {
            "row_base_va": f"0x{APPEARANCE_CONTROL_BASE:08X}",
            "row_stride_bytes": APPEARANCE_CONTROL_STRIDE,
            "canonical_raw_bytes": APPEARANCE_CONTROL_BYTES,
            "row_va_expression": "0x00B61A44 + option_control_index * 0x3C",
            "count_scope": "referenced_indices",
            "count_semantics": (
                "read only at the option-slot item indices the emitted appearance rows "
                "reference, de-duplicated per index; the 0x3C stride is the descriptor "
                "stride, the read extent is the 8-byte key/override window, and no capture "
                "bound or emitted count is a table capacity"),
            "index_bound": APPEARANCE_CONTROL_INDEX_BOUND,
            "physical_origin": APPEARANCE_CONTROL_PHYSICAL_ORIGIN,
            "alias": {
                "tail_offset_in_preceding_option_window": (
                    APPEARANCE_CONTROL_ALIAS_TAIL_OFFSET),
                "geometry": APPEARANCE_CONTROL_ALIAS_GEOMETRY,
                "checks_published_in": "metadata.control_alias_checks",
            },
            "address_arithmetic": (
                "the native code computes base + index*0x3C in 32 bits; an index whose sum "
                "leaves the 32-bit address space is reported unresolved and no record is "
                "emitted for it"),
            "known_row_layout": {
                "+0x00": "u32 persistent_key compared by the FUN_006a7410 key scan; only its "
                         "low WORD is serialised by FUN_006A92D0",
                "+0x04": "u32 override_index read by FUN_006a5670; a zero value takes the "
                         "inline same-index name branch, a non-zero value selects "
                         "0x00B66B10 + value*0x20",
            },
            "consumer": (
                f"FUN_006a7410 (key scan), FUN_006A92D0 (low-WORD key serialisation), "
                f"{APPEARANCE_CONTROL_OVERRIDE_CONSUMER} (override branch and label "
                f"selection)"),
        },
        OVERRIDE_LABEL_ENTITY_TYPE: {
            "row_base_va": f"0x{OVERRIDE_LABEL_BASE:08X}",
            "row_stride_bytes": OVERRIDE_LABEL_STRIDE,
            "canonical_raw_bytes": OVERRIDE_LABEL_WINDOW_BYTES,
            "row_va_expression": "0x00B66B10 + override_index * 0x20",
            "count_scope": "referenced_non_zero_override_indices",
            "count_semantics": (
                "read only at the non-zero override values actually held by emitted control "
                "rows, de-duplicated per value; zero never selects a row, and neither the "
                "referenced set nor any observed envelope is a table capacity"),
            "row_base_status": "consumer_string_window_origin_not_physical_record_origin",
            "role": (
                "lookup-label branch of the non-zero override; the token is passed to "
                "the shared runtime-id resolver, an attachment interpretation is "
                "UNPROVEN, and it is not a model asset name"),
            "known_row_layout": {
                "+0x00..": "inline NUL-terminated label token (decoded only when the NUL and "
                           "an all-ASCII payload fall inside the 0x20-byte save window; the "
                           "field width is the terminator offset + 1)",
                "after the NUL": "not read by the native scan of this row; UNKNOWN",
            },
            "length_bound": OVERRIDE_LABEL_NO_LENGTH_BOUND,
            "address_arithmetic": OVERRIDE_LABEL_ADDRESS_WRAP_UNRESOLVED,
            "physical_origin": "UNKNOWN",
            "resolver": OVERRIDE_LABEL_RESOLVER,
            "consumer": OVERRIDE_LABEL_CONSUMER,
        },
    }


def _field_contract() -> Dict[str, Any]:
    """Publishes the exact names/offsets an asset consumer may rely on."""
    return {
        APPEARANCE_ENTITY_TYPE: [
            {"name": "row_identity_index", "offset": APPEARANCE_IDENTITY_OFFSET, "width": 4,
             "value_type": "u32", "evidence": "VERIFIED",
             "legacy_alias": "redirect_u32",
             "consumed_as": "appearance index of the single body-lookup hop"},
            {"name": "persistent_key", "offset": APPEARANCE_KEY_OFFSET, "width": 4,
             "value_type": "u32", "evidence": "VERIFIED"},
            {"name": "persistent_key_signed_word", "offset": APPEARANCE_KEY_OFFSET, "width": 2,
             "value_type": "i16", "evidence": "VERIFIED",
             "location": "consumer_subviews",
             "view": "signed subview of persistent_key, not re-counted in canonical fields"},
            {"name": "body_name_index", "offset": APPEARANCE_BODY_NAME_INDEX_OFFSET, "width": 4,
             "value_type": "u32", "evidence": "VERIFIED",
             "references_entity_type": BODY_NAME_ENTITY_TYPE},
            *[
                {"name": name, "offset": offset, "width": APPEARANCE_STRING_BYTES,
                 "value_type": "ascii_fixed_0x40", "evidence": evidence,
                 "window_state": ["ascii_terminated", "empty", "non_ascii", "unterminated"]}
                for offset, name, evidence, _ in APPEARANCE_STRING_FIELDS
            ],
            {"name": "appearance_variant_index", "offset": APPEARANCE_VARIANT_INDEX_OFFSET,
             "width": 4, "value_type": "u32", "evidence": "VERIFIED",
             "references_entity_type": VARIANT_ENTITY_TYPE,
             "references_table": "0x00A9BA24 stride 0x14 (read as its own source domain)"},
            {"name": "option_slot[k].item_index", "offset_expression": "0x150 + k * 0x68",
             "width": 4, "value_type": "u32", "evidence": "VERIFIED",
             "k_range": f"0..{APPEARANCE_SLOT_COUNT - 1} until a zero item index",
             "references_entity_type": OPTION_ITEM_ENTITY_TYPE,
             "references_table": "0x00B61A4C stride 0x3C (read as its own source domain)"},
            {"name": "option_slot[k].chance", "offset_expression": "0x154 + k * 0x68",
             "width": 4, "value_type": "f32", "evidence": "VERIFIED"},
            {"name": "option_slot[k].requirement_ids",
             "offset_expression": "0x1A8 + k * 0x68", "width": 16, "value_type": "i32[4]",
             "evidence": "VERIFIED"},
        ],
        BODY_NAME_ENTITY_TYPE: [
            {"name": "stem", "offset": 0x00, "width": BODY_NAME_STEM_BYTES,
             "value_type": "ascii_fixed_0x30", "evidence": "VERIFIED",
             "window_state": ["ascii_terminated", "empty", "non_ascii", "unterminated"]},
            {"name": "suffix", "offset": BODY_NAME_STEM_BYTES,
             "width": BODY_NAME_SUFFIX_BYTES, "value_type": "ascii_fixed_0x10",
             "evidence": "VERIFIED",
             "window_state": ["ascii_terminated", "empty", "non_ascii", "unterminated"]},
            {"name": "borrowed_tail", "offset": BODY_NAME_BORROWED_TAIL_OFFSET,
             "width": BODY_NAME_BORROWED_TAIL_BYTES, "value_type": None,
             "evidence": "UNKNOWN", "decoded": False,
             "note": "borrowed bytes, reported as an unknown span and never decoded"},
        ],
        VARIANT_ENTITY_TYPE: [
            {"name": "variant_key", "offset": VARIANT_KEY_OFFSET, "width": 4,
             "value_type": "u32", "evidence": "VERIFIED",
             "consumed_as": "key column FUN_006a7410 compares; FUN_006a92d0 serializes its "
                            "low WORD"},
            {"name": "variant_key_low_word", "offset": VARIANT_KEY_OFFSET, "width": 2,
             "value_type": "u16", "evidence": "VERIFIED",
             "location": "consumer_subviews",
             "view": "wire subview of variant_key, not re-counted in canonical fields"},
            {"name": "modifier_float", "offset": VARIANT_MODIFIER_OFFSET, "width": 4,
             "value_type": "f32", "evidence": "VERIFIED",
             "consumed_as": "clamped modifier FUN_006bd830 multiplies into its accumulator"},
            {"name": "variant_kind", "offset": VARIANT_KIND_OFFSET, "width": 4,
             "value_type": "u32", "evidence": "VERIFIED",
             "consumed_as": "switch enum 1..4 of FUN_006bd830; values above 4 take the "
                            "default branch"},
            {"name": "actor_field_0x2d4_value", "offset": VARIANT_ACTOR_FIELD_OFFSET,
             "width": 4, "value_type": "u32", "evidence": "VERIFIED",
             "consumed_as": "DWORD FUN_006a6330 copies to actor +0x2D4; meaning not "
                            "established"},
            {"name": "variant_trailing_dword", "offset": VARIANT_TRAILING_OFFSET, "width": 4,
             "value_type": None, "evidence": "UNKNOWN", "decoded": False,
             "note": "no captured reader operand; reported as an unknown span"},
        ],
        OPTION_ITEM_ENTITY_TYPE: [
            {"name": "item_name", "offset": OPTION_ITEM_NAME_OFFSET,
             "width_expression": (
                 f"NUL terminator offset + 1 inside the 0x{OPTION_ITEM_NAME_REGION_BYTES:X} "
                 f"byte name region"),
             "value_type": "ascii_nul_terminated", "evidence": "VERIFIED",
             "window_state": ["ascii_terminated", "empty", "non_ascii"],
             "note": (
                 "a window without a NUL inside the name region is not decoded as a name and "
                 "stays an unknown span"),
             "consumed_as": "inline name FUN_006aac60 copies and resolves"},
            *[
                {"name": f"gate_flag_0x{offset:02X}", "offset": offset, "width": 1,
                 "value_type": "u8", "evidence": "VERIFIED",
                 "consumed_as": OPTION_ITEM_GATE_SEMANTICS[offset]}
                for offset in range(OPTION_ITEM_GATE_OFFSET,
                                    OPTION_ITEM_GATE_OFFSET + OPTION_ITEM_GATE_COUNT)
            ],
            {"name": "item_trailing_bytes", "offset": OPTION_ITEM_TRAILING_OFFSET,
             "width": OPTION_ITEM_ROW_BYTES - OPTION_ITEM_TRAILING_OFFSET,
             "value_type": None, "evidence": "UNKNOWN", "decoded": False,
             "note": (
                 "unread within this consumer window; physical origin UNKNOWN. Bytes "
                 "+0x34..+0x3B are emitted separately as the "
                 "personnel_appearance_option_control window of the next descriptor index, "
                 "and stay UNKNOWN in this record")},
        ],
        CONTROL_ENTITY_TYPE: [
            {"name": "persistent_key", "offset": APPEARANCE_CONTROL_KEY_OFFSET, "width": 4,
             "value_type": "u32", "evidence": "VERIFIED",
             "consumed_as": (
                 "descriptor key compared by the FUN_006a7410 key scan; FUN_006A92D0 "
                 "serialises only its low WORD")},
            {"name": "override_index", "offset": APPEARANCE_CONTROL_OVERRIDE_OFFSET,
             "width": 4, "value_type": "u32", "evidence": "VERIFIED",
             "consumed_as": (
                 "override selector of FUN_006a5670: zero reuses the inline name of the same "
                 "descriptor index, non-zero selects 0x00B66B10 + value * 0x20")},
        ],
        OVERRIDE_LABEL_ENTITY_TYPE: [
            {"name": "label_token", "offset": 0x00,
             "width_expression": (
                 f"NUL terminator offset + 1 inside the 0x{OVERRIDE_LABEL_WINDOW_BYTES:X} "
                 f"byte save window"),
             "value_type": "ascii_nul_terminated", "evidence": "VERIFIED",
             "window_state": ["ascii_terminated", "empty"],
             "note": (
                 "a save window without a NUL, or with a non-ASCII byte before the "
                 "terminator, is not decoded as a token; its raw bytes are kept and the "
                 "reference stays UNRESOLVED. The native scan has no length bound"),
             "consumed_as": (
                 "label token FUN_006a5670 scans to the NUL and resolves through "
                 "0x006A571A CALL 0x006948e0")},
            {"name": "label_trailing_bytes",
             "offset_expression": "terminator offset + 1 .. 0x1F",
             "width_expression": "0x20 - (terminator offset + 1)",
             "value_type": None, "evidence": "UNKNOWN", "decoded": False,
             "note": "not read by the native scan of this row; physical origin UNKNOWN"},
        ],
    }


def _option_name_resolvers() -> Dict[str, Any]:
    """Publishes the two captured option-name resolvers and their writer provenance.

    Both bodies were decoded over their full Listing windows in the wave55
    capture (132 instructions for the inline renderer's resolver, 188 for the
    FUN_006A5670 label resolver, neither truncated), so what each one returns
    and which map and key it builds are static facts. A later read-only static
    slice proved the owning container (engine object -> [0x00D774B4] -> +0x54,
    constructor FUN_00692190), the writer chains of both embedded maps and the
    record+4/+8 mint inside the 0x15C array's record Read; those are published
    below as runtime_container.writer_provenance and
    binary_search_consumer.source_provenance, with the exact Listing anchors.
    What the maps hold at runtime, the runtime array counts, which serialized
    string produced an id, and whether a hit selects a model asset are still
    UNKNOWN, and the two resolvers are never merged.
    """
    return {
        "status": "MECHANISM_DECODED_RUNTIME_IDENTITY_UNKNOWN",
        "merge_status": "SEPARATE_FUNCTIONS_SEPARATE_CONTAINERS",
        "evidence_artifact": (
            "aio/analysis/porting_wave55_native_cmbs.json functions[] "
            "FUN_00696640 (132-instruction listing), FUN_00696c90 "
            "(132-instruction listing) and FUN_006948e0 (188-instruction "
            "listing), plus exact_literal_reads and "
            "mds_name_registry_literal_reads; writer provenance: "
            "aio/analysis/porting_appearance_resolver_map_writers.json "
            "(container_provenance, map_0x94_writer_chain, map_0x64_writer_chain, "
            "literals_verified/6, predicate_47adf0) and "
            "aio/analysis/porting_appearance_attachment_record_writers.json "
            "(R2/R3/R5/R10/R11 with the complete Listings N11/N12/N27); secondary "
            "mechanism provenance, not positive evidence: "
            "aio/analysis/porting_appearance_resolver_identity.json"),
        "inline_renderer_resolver": {
            "function_entry": f"0x{OPTION_NAME_INLINE_RESOLVER_ENTRY:08X}",
            "body_end": f"0x{OPTION_NAME_INLINE_RESOLVER_BODY_END:08X}",
            "listing_instruction_count": (
                OPTION_NAME_INLINE_RESOLVER_INSTRUCTION_COUNT),
            "listing_truncated": False,
            "calling_convention": (
                "MSVC __thiscall: ECX carries this and the std::string* is the "
                "first stack argument, with the second stack dword left unread by "
                "the body; the RET 0x8 epilogue is consistent with a callee-popped "
                "two-dword argument list. RET 0x8 alone does not prove __thiscall "
                "(a __stdcall free function with two dword arguments has the same "
                "epilogue), so the convention rests on the caller setting ECX at "
                "0x006AAD5F/0x006AAD67"),
            "return_kind": (
                "bool membership flag in AL; it returns no resource pointer, name "
                "or file handle"),
            "runtime_container": {
                "map_object_expression": f"this + 0x{OPTION_NAME_INLINE_MAP_OFFSET:X}",
                "lookup_helper": f"0x{OPTION_NAME_MAP_LOOKUP_HELPER:08X}",
                "key_compare_helper": (
                    f"0x{OPTION_NAME_MAP_KEY_COMPARE_HELPER:08X}"),
                "node_flag_offset": "0x0D",
                "hit_rule": (
                    "the returned node's 0x0D flag must be clear, its key must "
                    "compare >= 0, and the node must differ from the map object "
                    "itself; only then is AL 1"),
                "evidence": (
                    "0x006966E1 LEA EAX,[EBP-0x50]; 0x006966E4 LEA "
                    "ECX,[EBX+0x94]; 0x006966EB CALL 0x00479F20; 0x006966F6 CMP "
                    "byte ptr [EAX+0xD],0x0; 0x00696719 CALL 0x0046D1D0; 0x00696725 "
                    "MOV EAX,[EBP-0x48]; 0x00696728 CMP EAX,dword ptr [EBX+0x94]; "
                    "0x00696730 MOV BL,0x1"),
                "writer_provenance": {
                    "status": "MECHANISM_DECODED_RUNTIME_IDENTITY_UNKNOWN",
                    "container_constructor": (
                        f"0x{OPTION_NAME_REGISTRY_CONTAINER_CTOR:08X} constructs "
                        "the subobject at engine+0x54 (caller: 0x00701709 LEA "
                        "ECX,[EBX+0x54]; 0x00701710 CALL) and allocates this map's "
                        f"0x{OPTION_NAME_MAP_0X94_SENTINEL_SIZE:X}-byte sentinel; "
                        "0x007018E7 MOV [0x00D774B4],EBX publishes the same "
                        "engine base, so the resolvers' [0x00D774B4]+0x54 is that "
                        "subobject"),
                    "container_verdict": (
                        "pointer chain VERIFIED at 00701709/00701710/007018E7; "
                        "allocation call and per-map sentinel stores "
                        "DECOMPILED_ONLY (FUN_00692190 decompiled excerpt)"),
                    "writer_entry": f"0x{OPTION_NAME_MAP_0X94_WRITER_ENTRY:08X}",
                    "insert_helper": (
                        f"0x{OPTION_NAME_MAP_0X94_INSERT_HELPER:08X}"),
                    "writer_chain": (
                        "0x0069545E LEA EBX,[ECX+0x94]; 0x00695467 MOV ECX,EBX; "
                        "0x00695469 PUSH EAX (key char*); 0x00695471 CALL "
                        "0x0045E530 (used as the map find; its body is not captured, "
                        "so the find reading is INFERRED); 0x00695479 CMP ESI,[EBX]; 0x0069547D "
                        "PUSH [EBP-0x50]; 0x00695483 CALL 0x00460640 (key "
                        "std::string); 0x00695488 PUSH EDI (value record); "
                        "0x00695493 CALL 0x00460640 (value std::string); "
                        "0x00695498/0x0069549E/0x006954A4 read value +0x18/+0x1C/"
                        "+0x20; 0x006954B8 MOV ECX,EBX; 0x006954BB CALL "
                        f"0x{OPTION_NAME_MAP_0X94_INSERT_HELPER:08X}"),
                    "node_layout": {
                        "node_bytes": f"0x{OPTION_NAME_MAP_0X94_SENTINEL_SIZE:X}",
                        "key_string": (
                            "embedded std::string object at node+0x10 (buffer; "
                            "length at node+0x20, capacity at node+0x24)"),
                        "value_string": (
                            "embedded std::string object at node+0x28 (buffer; "
                            "length at node+0x38, capacity at node+0x3C)"),
                        "value_byte": "node+0x40",
                        "value_dword_1": "node+0x44",
                        "value_dword_2": "node+0x48",
                        "evidence": (
                            "0x0069906C PUSH 0x4C; 0x00699075 CALL 0x0095A8D4; "
                            "0x006990D6 MOVUPS [ECX+0x28],XMM0; 0x006990DF MOVQ "
                            "[ECX+0x38],XMM0; 0x006990F9 MOV [ECX+0x40],AL; "
                            "0x006990FF MOV [ECX+0x44],EAX; 0x00699105 MOV "
                            "[ECX+0x48],EAX"),
                        "note": (
                            "the membership resolver reads only the node flag and "
                            "key comparison; it never reads these value fields"),
                    },
                    "upstream_enumerator": {
                        "function": f"0x{OPTION_NAME_MAP_0X94_ENUMERATOR:08X}",
                        "spec_literal": (
                            "0x00694C3F MOV [EBP-0x2C],0x61746144 ('Data')"),
                        "archive_suffix_test": (
                            "0x00694DB7 CMP byte [EDX+ECX-0x4],0x2E; "
                            "0x00694DCB CMP byte [EDX+ECX-0x3],0x62 (.brz)"),
                        "insert_call_sites": [
                            "0x00694E2A CALL 0x00695430 (archive-member key, "
                            "element cursor stride 0x1C at 0x00694E2F)",
                            "0x00694ED6 CALL 0x00695430 (loose-file basename copy "
                            "built at 0x00694EC1..0x00694EC6)",
                        ],
                        "semantics": (
                            "INFERRED for the FUN_00705120 / FUN_006950E0 / "
                            "FUN_00704240 enumeration helpers; the archive container "
                            "format stays UNKNOWN"),
                    },
                    "reader": {
                        "function": f"0x{OPTION_NAME_MAP_0X94_CONSUMER:08X}",
                        "behaviour": (
                            "looks the same key up in the same map, builds a path "
                            "from DAT_00D624D0 + '\\' + the node+0x28 string, opens "
                            "it with CreateFileA and positions with SetFilePointer "
                            "using node+0x44 as the offset and node+0x48 as the "
                            "length out"),
                        "verdict": "VERIFIED (decompiled body plus xrefs)",
                    },
                    "evidence_artifact": (
                        "aio/analysis/porting_appearance_resolver_map_writers.json "
                        "#/container_provenance and #/map_0x94_writer_chain"),
                    "evidence_boundary": (
                        "instruction-level for the call/insert/store chain and the "
                        "writer entry; the enumerator helpers' internals and the .brz "
                        "format are DECOMPILED_ONLY/INFERRED or UNKNOWN, and the "
                        "container ctor body is a decompiled excerpt (full body "
                        "NOT_RETAINED)"),
                    "unresolved": [
                        "what the map holds at runtime and which keys are inserted "
                        "in a real install",
                        "the enumerator helpers' exact enumeration semantics",
                        "whether a hit selects a model asset or an installed file",
                    ],
                },
            },
            "key_construction": {
                "expression": (
                    "the caller's std::string with the 4 bytes at "
                    f"0x{OPTION_NAME_MDR_LITERAL_VA:08X} appended"),
                "literal_va": f"0x{OPTION_NAME_MDR_LITERAL_VA:08X}",
                "literal_raw_hex": OPTION_NAME_MDR_LITERAL_HEX,
                "literal_ascii": ".mdr",
                "evidence": (
                    "0x006966AD PUSH 0x4; 0x006966AF PUSH 0xbaa6b8; 0x006966BD "
                    "CALL 0x00470D70 concatenates the four bytes onto the caller "
                    "string"),
                "publishing_note": (
                    "the suffix is an internal key component of this resolver only; "
                    "it is never appended to a published source token or asset name"),
            },
            "miss_path": {
                "function_entry": f"0x{OPTION_NAME_TEXT_FALLBACK_ENTRY:08X}",
                "body_end": f"0x{OPTION_NAME_TEXT_FALLBACK_BODY_END:08X}",
                "listing_instruction_count": (
                    OPTION_NAME_TEXT_FALLBACK_INSTRUCTION_COUNT),
                "behaviour": (
                    "the miss case and the node-equal-to-sentinel case fall through "
                    "to the same this, which appends the 4 bytes at "
                    f"0x{OPTION_NAME_TXT_LITERAL_VA:08X} to the same caller string "
                    "and repeats the this+0x94 membership test; that function also "
                    "returns a bool and no resource pointer"),
                "literal_va": f"0x{OPTION_NAME_TXT_LITERAL_VA:08X}",
                "literal_raw_hex": OPTION_NAME_TXT_LITERAL_HEX,
                "literal_ascii": ".txt",
                "evidence": (
                    "0x00696734 PUSH ECX; 0x00696735 PUSH ESI; 0x00696736 MOV "
                    "ECX,EBX; 0x00696738 CALL 0x00696C90; in the callee 0x00696CFE "
                    "PUSH 0x4; 0x00696D00 PUSH 0xb99f5c; 0x00696D32 LEA "
                    "EAX,[EBX+0x94]; 0x00696D3F MOV ECX,EAX; 0x00696D41 CALL "
                    "0x00479F20; 0x00696DF7 MOV AL,byte ptr [EBP-0x41]"),
            },
            "caller": {
                "function": "FUN_006aac60",
                "call_site": "0x006AAD6A",
                "this_expression": (
                    f"[0x{OPTION_NAME_RESOLVER_THIS_GLOBAL:08X}] + "
                    f"0x{OPTION_NAME_RESOLVER_THIS_OFFSET:X}"),
                "evidence": (
                    "0x006AAD5F MOV ECX,dword ptr [0x00d774b4]; 0x006AAD67 ADD "
                    "ECX,0x54; 0x006AAD6A CALL 0x00696640"),
                "stack_arguments": {
                    "count": 2,
                    "arg1_string": "0x006AAD66 PUSH EAX (the built std::string*)",
                    "arg2_global_pointer": (
                        "0x006AAD65 PUSH ECX (the raw [0x00D774B4] pointer)"),
                    "callee_reads": (
                        "only [EBP+0x8]; the second stack argument is never "
                        "dereferenced by this body, so its content is UNKNOWN"),
                },
            },
        },
        "label_path_resolver": {
            "function_entry": f"0x{OPTION_NAME_LABEL_RESOLVER_ENTRY:08X}",
            "body_end": f"0x{OPTION_NAME_LABEL_RESOLVER_BODY_END:08X}",
            "listing_instruction_count": (
                OPTION_NAME_LABEL_RESOLVER_INSTRUCTION_COUNT),
            "listing_truncated": False,
            "calling_convention": (
                "MSVC __thiscall: ECX carries this, the std::string* is the first "
                "stack argument and the char flag the second. The RET 0x8 epilogue "
                "is consistent with two callee-popped dword arguments, but it does "
                "not by itself prove __thiscall (a __stdcall free function with the "
                "same two dwords has the same epilogue); the convention rests on "
                "the callers loading ECX explicitly at 0x006A570E/0x006A57E9 and "
                "at 0x00528DF8/0x00528E04"),
            "return_kind": (
                "int32 value: on a hit the dword at map node + 0x28; on a miss with "
                "flag 0 the literal 0; on a miss with a non-zero flag the "
                "incremented counter at "
                f"0x{OPTION_NAME_LABEL_INSERT_COUNTER:08X}. It is not a Name-table "
                "index, a PE-relative fixed ID or a resource pointer"),
            "runtime_container": {
                "map_object_expression": f"this + 0x{OPTION_NAME_LABEL_MAP_OFFSET:X}",
                "lookup_helper": f"0x{OPTION_NAME_MAP_LOOKUP_HELPER:08X}",
                "key_compare_helper": (
                    f"0x{OPTION_NAME_MAP_KEY_COMPARE_HELPER:08X}"),
                "node_flag_offset": "0x0D",
                "returned_value_offset": "0x28",
                "hit_rule": (
                    "the node's 0x0D flag must be clear, its key must compare >= 0 "
                    "and the node must differ from the map object itself; then "
                    "node + 0x28 is returned"),
                "evidence": (
                    "0x00694A2B LEA EAX,[EBP-0x50]; 0x00694A2F LEA ECX,[EBX+0x64]; "
                    "0x00694A32 CALL 0x00479F20; 0x00694A3A CMP byte ptr "
                    "[EDI+0xD],0x0; 0x00694A5D CALL 0x0046D1D0; 0x00694A6C CMP "
                    "EDI,dword ptr [EBX+0x64]; 0x00694A71 MOV ESI,dword ptr "
                    "[EDI+0x28]; 0x00694A76 CMP byte ptr [EBP+0xC],0x0; 0x00694A7C "
                    "XOR ESI,ESI; 0x00694A80 INC dword ptr [0x00dc00f0]"),
                "writer_provenance": {
                    "status": "MECHANISM_DECODED_RUNTIME_IDENTITY_UNKNOWN",
                    "container_constructor": (
                        f"0x{OPTION_NAME_REGISTRY_CONTAINER_CTOR:08X} initializes "
                        "this map at container+0x64 with a "
                        f"0x{OPTION_NAME_MAP_0X64_SENTINEL_SIZE:X}-byte sentinel; "
                        "the same constructor initializes container+0x94 with a "
                        f"0x{OPTION_NAME_MAP_0X94_SENTINEL_SIZE:X}-byte sentinel, "
                        "and FUN_00692470 frees +0x64/+0x2C and +0x94/+0x4C "
                        "independently, so the two maps are distinct objects in "
                        "one container"),
                    "container_verdict": (
                        "DECOMPILED_ONLY for the sentinel stores and the shutdown "
                        "sizes (FUN_00692190/FUN_00692470 decompiled); the "
                        "engine->[0x00D774B4]->+0x54 pointer chain is "
                        "instruction-level (00701709/00701710/007018E7)"),
                    "writer_entry": f"0x{OPTION_NAME_LABEL_RESOLVER_ENTRY:08X}",
                    "insert_helper": (
                        f"0x{OPTION_NAME_MAP_0X64_INSERT_HELPER:08X}"),
                    "writer_chain": (
                        "0x00694A2F LEA ECX,[EBX+0x64]; 0x00694A32 CALL "
                        "0x00479F20; 0x00694A80 INC [0x00DC00F0]; 0x00694A86 LEA "
                        "ECX,[EBP-0x44]; 0x00694A89 PUSH ESI (key string); "
                        "0x00694A8A CALL 0x00460640; 0x00694A94 MOV [EBP-0x2C],EAX "
                        "(value); 0x00694AA3 LEA ECX,[EBX+0x64]; 0x00694AA6 CALL "
                        f"0x{OPTION_NAME_MAP_0X64_INSERT_HELPER:08X}; 0x00694AB3 "
                        "MOV ESI,[0x00DC00F0]"),
                    "node_layout": {
                        "node_bytes": (
                            f"0x{OPTION_NAME_MAP_0X64_SENTINEL_SIZE:X}"),
                        "key_string": (
                            "embedded std::string object at node+0x10 (buffer; "
                            "length at node+0x20, capacity at node+0x24)"),
                        "value_int32": "node+0x28",
                        "evidence": (
                            "0x00698DCC PUSH 0x2C; 0x00698DD5 CALL 0x0095A8D4; "
                            "0x00698DFB MOVUPS [ECX+0x10],XMM0; 0x00698E07 MOVQ "
                            "[ECX+0x20],XMM0; 0x00698E1D MOV EAX,[EDI+0x18]; "
                            "0x00698E20 MOV [ECX+0x28],EAX; 0x00698E34 CALL "
                            "0x004707A0"),
                    },
                    "value_source": {
                        "global": f"0x{OPTION_NAME_LABEL_INSERT_COUNTER:08X}",
                        "initial_image_bytes": "0000000000000000 (8-byte read)",
                        "rule": (
                            "the stored int32 is the post-INC counter read before "
                            "the insert; it is a fresh per-insert number, not a "
                            "filename, Name-table index or host row"),
                        "verdict": (
                            "VERIFIED for the store; FUN_006948E0 is the only "
                            "writer recorded in that artifact's reference database, "
                            "which is not a whole-binary writer inventory"),
                    },
                    "other_writers": [
                        (
                            "0x15C record Read: 0x00528E04 LEA ECX,[ECX+0x54] "
                            "(ECX=[0x00D774B4] at 0x00528DF8), 0x00528E07 CALL "
                            "0x006948E0 with flag 1, 0x00528E13 MOV [EDI+4],EAX; "
                            "second string at 0x00528E67, 0x00528E6C MOV "
                            "[EDI+8],EAX (empty string -> 0)"),
                    ],
                    "evidence_artifact": (
                        "aio/analysis/porting_appearance_resolver_map_writers.json "
                        "#/container_provenance and #/map_0x64_writer_chain "
                        "(FUN_006948E0 chain sourced from "
                        "porting_wave55_native_cmbs.json #/functions/23/listing, "
                        "not from a local instruction window); record Read anchors: "
                        "aio/analysis/porting_appearance_attachment_record_writers.json "
                        "#/derived/claims R2/R3 (Listing N11)"),
                    "evidence_boundary": (
                        "the FUN_006948E0 writer chain is instruction-level in the "
                        "wave55 Listing (listing_truncated=false) except isdigit, "
                        "which is DECOMPILED_ONLY; the container ctor is a "
                        "decompiled excerpt; the record Read anchors are complete "
                        "Listings N11"),
                    "unresolved": [
                        "what the map holds at runtime and which strings are "
                        "resolved in a real session",
                        "the final key values and the runtime insert counts",
                        "whether a hit selects a model asset or an installed file",
                    ],
                },
            },
            "key_rewrite": [
                {
                    "rule": (
                        "the native predicate is the boolean result of "
                        "FUN_0047ADF0(name, name_length, 0x00BAA674, 9) at "
                        "0x00694947, tested by TEST AL,AL at 0x0069494F; when it "
                        "is non-zero the key becomes the 5-byte literal at "
                        f"0x{OPTION_NAME_BIP01_LITERAL_VA:08X}, otherwise the "
                        "rewrite is skipped"),
                    "marker_match_semantics": (
                        "VERIFIED (FUN_0047ADF0 body captured): the helper returns "
                        "AL=1 only when the two lengths are equal and every byte "
                        "compares equal (4-byte chunks while more than 3 bytes "
                        "remain, then the remaining bytes); callers test AL. At "
                        "0x00694947 this is therefore an exact 9-byte equality test "
                        "against 'meubipede', not a substring/contains test, and it "
                        "is not the source token's asset identity"),
                    "marker_match_evidence": (
                        "aio/analysis/porting_appearance_resolver_map_writers.json "
                        "#/predicate_47adf0 (verdict VERIFIED, size 111, body "
                        "0047ADF0..0047AE5E; supersedes the INFERRED note in "
                        "porting_appearance_resolver_identity.json)"),
                    "marker_va": f"0x{OPTION_NAME_MEUBIPEDE_LITERAL_VA:08X}",
                    "marker_raw_hex": OPTION_NAME_MEUBIPEDE_LITERAL_HEX,
                    "marker_ascii": "meubipede",
                    "replacement_va": f"0x{OPTION_NAME_BIP01_LITERAL_VA:08X}",
                    "replacement_raw_hex": OPTION_NAME_BIP01_LITERAL_HEX,
                    "replacement_ascii": "bip01",
                    "evidence": (
                        "0x0069493C PUSH 0x9; 0x0069493E PUSH 0xbaa674; 0x00694947 "
                        "CALL 0x0047ADF0; 0x0069494F TEST AL,AL; 0x00694951 JZ "
                        "0x00694973; the taken branch at 0x00694953 MOV "
                        "EAX,[0x00baa66c]; 0x0069495B MOV AL,[0x00baa670]; "
                        "0x00694960 MOV dword ptr [EBP-0x18],0x5"),
                },
                {
                    "rule": (
                        "with a non-zero flag, a token that starts with 'b','i','p' "
                        "followed by two digit bytes is normalised to bip01 by "
                        "writing '0' and '1' into those two bytes; a token already "
                        "reading bip01 takes the early exit at 0x00694995. The two "
                        "'is a digit' tests are an indirect call through "
                        "[0x009D6744]; that the callee is isdigit is "
                        "DECOMPILED_ONLY (porting_wave55_native_cmbs.json "
                        "#/functions/23/decompiled_code), not a Listing naming "
                        "proof"),
                    "evidence": (
                        "0x006949A8 CMP byte ptr [EAX],0x62; 0x006949B6 CMP byte "
                        "ptr [EAX+0x1],0x69; 0x006949C5 CMP byte ptr [EAX+0x2],0x70; "
                        "0x006949D4/0x006949DF indirect CALL EDI on [EAX+0x3]; "
                        "0x006949F2/0x006949F7 indirect CALL EDI on [EAX+0x4]; "
                        "0x00694A14 MOV byte ptr [EAX+0x3],0x30; 0x00694A23 MOV "
                        "byte ptr [EAX+0x4],0x31"),
                    "note": (
                        "the rewrite edits a local copy (0x00694A04 CALL "
                        "0x00460460) and never the caller's string"),
                },
            ],
            "caller": {
                "function": "FUN_006a5670",
                "call_sites": ["0x006A571A", "0x006A57F5"],
                "this_expression": (
                    f"[0x{OPTION_NAME_RESOLVER_THIS_GLOBAL:08X}] + "
                    f"0x{OPTION_NAME_RESOLVER_THIS_OFFSET:X}"),
                "actual_flags": (
                    "both appearance call sites push 0x0, so neither can insert and "
                    "a miss returns 0; the counter-insert branch exists but is not "
                    "reachable from these two call sites"),
                "evidence": (
                    "0x006A570E MOV ECX,[0x00d774b4]; 0x006A5714 PUSH 0x0; 0x006A5716 "
                    "PUSH EAX; 0x006A5717 ADD ECX,0x54; 0x006A571A CALL 0x006948e0; "
                    "0x006A57E9 MOV ECX,[0x00d774b4]; 0x006A57EF PUSH 0x0; 0x006A57F1 "
                    "PUSH EAX; 0x006A57F2 ADD ECX,0x54; 0x006A57F5 CALL 0x006948e0"),
            },
            "binary_search_consumer": {
                "function": "FUN_006a5670",
                "begin_expression": (
                    "*(*(param_3 + 0x10) + "
                    f"0x{OPTION_NAME_ATTACHMENT_TABLE_BEGIN_OFFSET:X})"),
                "end_expression": (
                    "*(*(param_3 + 0x10) + "
                    f"0x{OPTION_NAME_ATTACHMENT_TABLE_END_OFFSET:X})"),
                "count_expression": (
                    "the native code takes the byte span (end - begin), shifts it "
                    "right by 2 to a dword span (SAR EAX,0x2 at 0x006A577D), and "
                    "multiplies the low 32 bits by "
                    f"0x{OPTION_NAME_ATTACHMENT_COUNT_MULTIPLIER:08X} (IMUL "
                    "EDI,EAX,0x6fd0eb67 at 0x006A5780); that constant is the "
                    "multiplicative inverse of 87 modulo 2^32, and 87 dwords is "
                    f"one 0x{OPTION_NAME_ATTACHMENT_ROW_STRIDE:X}-byte row, so "
                    "the product equals the element count only when the byte span "
                    "is a signed 32-bit value in [0, INT32_MAX] and an exact "
                    "multiple of 0x15C; the runtime span is not verified, so the "
                    "operation is not a general division and a non-multiple span "
                    "does not floor or truncate to a count"),
                "candidate_expression": (
                    f"begin + mid * 0x{OPTION_NAME_ATTACHMENT_ROW_STRIDE:X}"),
                "compared_field": "candidate + 0x04 against the resolved int32",
                "resolved_id_write_sites": (
                    "main path: 0x006A5714 PUSH 0x0; 0x006A5716 PUSH EAX; "
                    "0x006A5717 ADD ECX,0x54; 0x006A571A CALL 0x006948E0; "
                    "0x006A5724 MOV [EBP-0x48],EAX; 0x006A5727 MOV [ESI+0xC],EAX. "
                    "fallback path: 0x006A57EF PUSH 0x0; 0x006A57F1 PUSH EAX; "
                    "0x006A57F2 ADD ECX,0x54; 0x006A57F5 CALL 0x006948E0; "
                    "0x006A57FE MOV ESI,EAX; 0x006A5837 TEST ESI,ESI; 0x006A5839 "
                    "JLE 0x006A5846; 0x006A583B MOV EAX,[EBP-0x4C]; 0x006A583E MOV "
                    "[EAX+0xC],ESI — a conditional fallback overwrite, not the main "
                    "lookup write. Both sites store the FUN_006948E0 int32 into the "
                    "carrier element at +0xC; see "
                    "aio/analysis/porting_appearance_search_array_writers.json "
                    "#/id_domain_proof ID1"),
                "evidence": (
                    "0x006A576C MOV ECX,dword ptr [EAX+0x144]; 0x006A5772 MOV "
                    "EAX,dword ptr [EAX+0x148]; 0x006A577D SAR EAX,0x2; 0x006A5780 "
                    "IMUL EDI,EAX,0x6fd0eb67; 0x006A579B IMUL ECX,EAX,0x15c; "
                    "0x006A57A4 MOV ECX,dword ptr [ECX+0x4]; 0x006A57A7 CMP "
                    "dword ptr [EBP-0x48],ECX"),
                "domain_status": (
                    "the array's runtime count, its element domain and whether the "
                    "compared id selects a model asset are UNKNOWN. The array's "
                    "writer and the record-id mint are captured at offset level in "
                    "source_provenance below. The runtime span is still unverified, "
                    "so the count identity keeps its precondition: the byte span "
                    "must be a non-negative signed 32-bit value and an exact "
                    "multiple of 0x15C (348), otherwise the SAR/IMUL pair does not "
                    "yield the element count. G11 stays NOT CLOSED"),
                "source_provenance": {
                    "status": "MECHANISM_DECODED_RUNTIME_IDENTITY_UNKNOWN",
                    "owner_object": {
                        "vtable": f"0x{OPTION_NAME_ROW_OBJECT_VTABLE:08X}",
                        "slot_0x54_pointer": (
                            f"0x{OPTION_NAME_ROW_OBJECT_SLOT_PTR:08X} holds "
                            f"0x{OPTION_NAME_ROW_OWNER_SLOT_LOADER:08X}"),
                        "installer": (
                            f"0x{OPTION_NAME_ROW_OWNER_CTOR:08X} writes the vtable "
                            "and zeroes +0x144/+0x148/+0x14C; 0x00693F56 is the "
                            "only direct xref to 0x00BAA5F4 recorded in the current "
                            "Ghidra database, which is not a whole-binary "
                            "exclusivity claim"),
                        "evidence": (
                            "aio/analysis/porting_appearance_attachment_record_writers.json "
                            "#/derived/chain items 1-2 (N21/N22); the ctor/zeroing "
                            "is also accepted rev2 of "
                            "aio/analysis/porting_appearance_row_object_loader.json "
                            "(F7, captures C04/C05)"),
                    },
                    "array_owner_reachability": (
                        "0x006A8545 LEA ECX,[ESI+0x8C]; 0x006A854C CALL "
                        "0x00642DF0; inside the callee 0x00642E1A MOV EDI,ECX; "
                        "0x00642E2F CALL 0x00693C70 with ECX=[0x00D774B4]+0x54 "
                        "(0x00642E22/0x00642E2C); 0x00642E37 MOV [EDI+0x14],EAX; "
                        "0x00642E3A LEA EDX,[EDI+0x10]; 0x00642E40 MOV [EDX],EAX. "
                        "With EDI=big+0x8C that writes the row-object pointer to "
                        "big+0x9C (and big+0xA0). VERIFIED for this 0x006A854C "
                        "path only; the other call site 0x006A64CC passes an "
                        "unestablished base, so its absolute slot is UNKNOWN. "
                        "FUN_00693C70 itself has four distinct outcomes — cache hit, "
                        "loader true, miss with flag 0 (allocate 0x18C and return a "
                        "constructed default object) and miss with flag != 0 (return "
                        "0); the default-object outcome proves only a constructed "
                        "default object, never that a .mds file exists or loaded"),
                    "owner_slot_loader": {
                        "entry": f"0x{OPTION_NAME_ROW_OWNER_SLOT_LOADER:08X}",
                        "behaviour": (
                            "reads a 4-byte count from the reader, resizes "
                            "owner+0x144 with 0x15C-stride records through "
                            f"0x{OPTION_NAME_ROW_RECORD_CTOR:08X}/0x006209A0, then "
                            "calls each record's virtual +4 with ECX=record and the "
                            "reader as the stack argument (0x0061E300..0x0061E305)"),
                        "record_ctor_does_not_mint_the_id": (
                            f"0x{OPTION_NAME_ROW_RECORD_CTOR:08X} per element writes "
                            f"record+0=0x{OPTION_NAME_ROW_RECORD_VTABLE:08X}, "
                            "record+8=0, record+0xC=0x00B97F20, "
                            "record+0x4C/+0x50/+0x54=0, then calls "
                            f"0x{OPTION_NAME_ROW_RECORD_READ_DRIVER:08X} with "
                            "ECX=record+0x58 (0x0061F85C LEA ECX,[ESI+0x58]; "
                            "0x0061F863 CALL). That callee's relative +4 lands at "
                            "record+0x5C, so it does not supply record+4 either; "
                            "the captured bodies contain no identified direct "
                            "initialization of record+4, and callee effects and "
                            "aliases are not exhaustively excluded"),
                        "note": (
                            "0x0061E250's complete Listing is N25; N03 is its "
                            "get_functions C entry, and N01 covers only "
                            "FUN_0061C290/FUN_0061BCC0. The claim that the "
                            "0x0061BCC0 call at 0x0061E546 shares this object is "
                            "PARTIAL (the [ESP+0x14]/[ESP+0x10] slots are not "
                            "bridged by a callee RET 0x4 claim), so it is not used "
                            "as an owner binding; FUN_0061C290's owner identity "
                            "stays UNKNOWN"),
                        "evidence": (
                            "aio/analysis/porting_appearance_attachment_record_writers.json "
                            "#/derived/chain items 3, 8 and #/derived/claims R1 "
                            "(Listing N27), R11 (N25); "
                            "porting_appearance_row_object_loader.json F6 accepted "
                            "rev2"),
                    },
                    "record_vtable": {
                        "base": f"0x{OPTION_NAME_ROW_RECORD_VTABLE:08X}",
                        "slots": (
                            "+0=0x00528ED0, +4=0x00528F60, +8=0x00528F40, "
                            "+0xC=0x00528F50 (dwords read from the image)"),
                        "evidence": (
                            "attachment_record_writers #/derived/chain item 4 "
                            "(N06/N27)"),
                    },
                    "record_read_chain": {
                        "virtual_plus_4": (
                            f"0x{OPTION_NAME_ROW_RECORD_READ_SLOT:08X}: 0x00528F66 "
                            "PUSH ESI (reader); 0x00528F67 MOV EDI,ECX (record); "
                            f"0x00528F69 CALL 0x{OPTION_NAME_ROW_RECORD_READ_BASE:08X}"),
                        "read_base": (
                            f"0x{OPTION_NAME_ROW_RECORD_READ_BASE:08X}: EDI=ECX "
                            "(record), EBX=[EBP+8] (reader); 0x00528DF1 ECX=EBX; "
                            f"0x00528DF3 CALL 0x{OPTION_NAME_ROW_STRING_READER:08X}"),
                        "serialized_string_reader": {
                            "entry": f"0x{OPTION_NAME_ROW_STRING_READER:08X}",
                            "behaviour": (
                                "length-prefixed string reader on the object in "
                                "ECX: reads a 16-bit length, then reads "
                                "min(length,0xFF)-byte chunks and appends them to "
                                "the destination std::string"),
                            "verdict": (
                                "DECOMPILED_ONLY (stored decompiled text; the "
                                "chunking detail is not established by a Listing "
                                "window in this evidence set)"),
                        },
                    },
                    "id_field_writers": {
                        "record_plus_4": (
                            "0x00528DF3 CALL 0x006E3D70(&string1); 0x00528DF8 MOV "
                            "ECX,[0x00D774B4]; 0x00528E01 PUSH 0x1; 0x00528E03 "
                            "PUSH &string1; 0x00528E04 LEA ECX,[ECX+0x54]; "
                            "0x00528E07 CALL 0x006948E0; 0x00528E13 MOV [EDI+4],EAX"),
                        "record_plus_8": (
                            "0x00528E49 CALL 0x006E3D70(&string2); if its length is "
                            "zero EAX=0 (0x00528E54), otherwise 0x00528E67 CALL "
                            "0x006948E0 on the same container with flag 1; "
                            "0x00528E6C MOV [EDI+8],EAX"),
                        "what_the_ids_are": (
                            "FUN_006948E0 registry ids minted from serialized "
                            "strings; the record Read derives both ids from the "
                            "stream, not from another record's stored id"),
                        "copies_preserve_them": (
                            "0x00620D60 param_1[1]=*(src+4) and 0x0061FA20's "
                            "relocation copy writes source+4; both are "
                            "DECOMPILED_ONLY in this evidence set and establish no "
                            "re-mint"),
                        "evidence": (
                            "attachment_record_writers #/derived/claims R2/R3/R4/"
                            "R5/R9 (complete Listings N11/N12; R4/R9 bodies are "
                            "decompiled-only)"),
                    },
                    "same_container_as_probe": (
                        "the record Read (0x00528DF8/0x00528E04) and both probe "
                        "call sites (0x006A5717 ADD ECX,0x54 before 0x006A571A; "
                        "0x006A57F2 before 0x006A57F5) all pass ECX="
                        "[0x00D774B4]+0x54 and a string, differing in the flag "
                        "(writer 1, probes 0). The shared claim is therefore the "
                        "same resolver entry, the same container expression and the "
                        "same argument shape; numeric equality at the 0x006A57A7 "
                        "CMP is NOT used as proof of a common id origin"),
                    "evidence_artifact": (
                        "aio/analysis/porting_appearance_attachment_record_writers.json "
                        "#/derived/claims R2/R3/R5/R10/R11 and #/derived/chain; "
                        "row/stride owner facts also in "
                        "aio/analysis/porting_appearance_row_object_loader.json "
                        "F5/F6/F7/F9; big+0x9C writer in "
                        "aio/analysis/porting_appearance_search_array_writers.json "
                        "#/id_domain_proof and SW4"),
                    "identity_boundary": (
                        "offset/stride-level connection only: nothing here proves "
                        "the record is a bone, attachment, model, mesh or resource, "
                        "that the serialized strings name an asset, that a file "
                        "exists, or which candidate wins; the 0x00693C70 default "
                        "object proves only a constructed default, not file "
                        "existence; runtime counts and ids stay UNKNOWN; G11 stays "
                        "NOT CLOSED"),
                    "unresolved": [
                        "concrete reader/file class and the meaning of the two "
                        "serialized strings interned/resolved to record+4/+8 ids",
                        "other writers of record+4 outside the captured bodies "
                        "(not a whole-binary inventory)",
                        "identity of FUN_0061C290's this object with the search "
                        "owner (different vtable family 0x00B9943C vs 0x00BAA5F4)",
                        "runtime element counts, ids, key values and selection "
                        "outcome",
                    ],
                },
            },
            "fallback_key": {
                "literal_va": f"0x{OPTION_NAME_FALLBACK_KEY_LITERAL_VA:08X}",
                "literal_tail_va": (
                    f"0x{OPTION_NAME_FALLBACK_KEY_LITERAL_TAIL_VA:08X}"),
                "bytes": OPTION_NAME_FALLBACK_KEY_BYTES,
                "byte_values": "VERIFIED",
                "raw_hex": OPTION_NAME_FALLBACK_KEY_HEX,
                "ascii": OPTION_NAME_FALLBACK_KEY_ASCII,
                "evidence": (
                    "0x006A57BE MOV EAX,[0x00baae08]; 0x006A57C6 MOV AX,[0x00baae0c]; "
                    "0x006A57D3 MOV dword ptr [EBP-0x18],0x6; the 6 bytes at "
                    "0x00BAAE08 read back as 68656c6d6574 within the stored literal "
                    "read 68656c6d65740000"),
                "literal_evidence": (
                    "aio/analysis/porting_appearance_resolver_map_writers.json "
                    "#/literals_verified/6 (used_by FUN_006A5670 at 0x006A57BE)"),
                "reason": (
                    "the 6-byte fallback key is a verified literal now; it is a "
                    "lookup key consumed by this resolver only and is never "
                    "published as a default asset name, token suffix or row value"),
            },
        },
        "unproven": [
            "the runtime key/value domain of the this+0x94 map and of the this+0x64 map",
            "the runtime count and element domain of the 0x15C-stride array, and the "
            "absolute slot written by the 0x006A64CC path",
            "whether a hit in either resolver selects a model asset or an installed file",
            "the second stack argument's pointee at the 0x006AAD6A call site",
            "the meaning of the two serialized strings whose FUN_006948E0 ids land "
            "in the 0x15C record's +4/+8",
            "the source token's final asset identity",
        ],
        "never_merged_note": (
            "the two resolvers keep distinct map objects (this+0x94 bool membership vs "
            "this+0x64 string->dword id map), distinct return kinds and distinct key "
            "rewrites; both map objects are embedded in the one container object "
            "constructed by FUN_00692190 at [0x00D774B4]+0x54, and neither resolver is "
            "a Name-table or PE fixed-ID lookup"),
    }


def _native_evidence() -> Dict[str, Any]:
    """Cites the captured consumers behind every decoded boundary."""
    return {
        "appearance_selector": {
            "caller_entry": f"0x{APPEARANCE_SELECTOR_CALLER_ENTRY:08X}",
            "call_site": f"0x{APPEARANCE_SELECTOR_CALL_SITE:08X}",
            "call_target": f"0x{APPEARANCE_SELECTOR_FUNCTION:08X}",
            "clamp": {
                "instruction_sequence": "MOV ESI,EAX; XOR EAX,EAX; CMP ESI,0x14; CMOVG ESI,EAX",
                "limit": APPEARANCE_SELECTOR_CLAMP_LIMIT,
                "signed_compare": True,
                "unclamped_at_and_below_limit": True,
                "effect": (
                    "signed results greater than 0x14 collapse to row 0; results 0..0x14 stay "
                    "as they are; a result that is negative as a signed 32-bit value is not "
                    "clamped and has no proven row address"),
            },
            "row_address_expression": "ESI * 0xFF0 + 0x00B681C0",
            "variant_read": "MOV EAX,dword ptr [ECX + 0x00B6830C] (row + 0x14C)",
        },
        "appearance_key_reader": {
            "function_entry": f"0x{APPEARANCE_READER_FUNCTION_ENTRY:08X}",
            "scan_anchor": f"0x{APPEARANCE_READER_SCAN_ANCHOR:08X}",
            "key_column": f"0x{APPEARANCE_READER_KEY_ADDRESS:08X}",
            "step_bytes": APPEARANCE_ROW_STRIDE,
            "loop_bound_address": f"0x{APPEARANCE_READER_STOP_KEY_ADDRESS:08X}",
            "compare": "(int)(short)key == *(short *)&DAT_00b681c4 + row * 0xFF0",
        },
        "appearance_index_hop": {
            "field_offset": APPEARANCE_IDENTITY_OFFSET,
            "formula": (
                "j = u32(0x00B681C0 + i*0xFF0 + 0x00); body_id = "
                "u32(0x00B681C0 + j*0xFF0 + 0x08); body_window = 0x00B60634 + body_id*0x44"),
            "hop_count": 1,
            "applies_to": "each selected appearance row i",
            "reuse_note": (
                "when j == i the hop reuses the selected row and only one row is read; when "
                "j != i row j is appended and its +0x008 supplies the body edge. Row j's own "
                "+0x000 is decoded as row data but never followed, so no chain or cycle walk "
                "exists"),
            "selected_row_retained": (
                "row i is kept because FUN_006a6070 reads i + 0x14C directly"),
            "provenance": APPEARANCE_INDEX_HOP_PROVENANCE,
        },
        "appearance_string_consumers": {
            "function_entry": "0x006A8640",
            "reads": [
                {"offset": 0x0C, "va": "0x00B681CC", "branch": "placeholder_skin and fallback"},
                {"offset": 0x4C, "va": "0x00B6820C", "branch": "placeholder_boots"},
                {"offset": 0x10C, "va": "0x00B682CC", "branch": "placeholder_headset"},
            ],
        },
        "appearance_key_serializer": {
            "function_entry": "0x006A92D0",
            "read": "MOVZX WORD at &DAT_00b681c4 + row * 0xFF0",
        },
        "appearance_option_slot_consumer": {
            "function_entry": f"0x{APPEARANCE_SLOT_CONSUMER_ENTRY:08X}",
            "array_offset": APPEARANCE_SLOT_OFFSET,
            "stride_bytes": APPEARANCE_SLOT_STRIDE,
            "max_entries": APPEARANCE_SLOT_COUNT,
            "terminator": "item index 0",
            "chance_offset": APPEARANCE_SLOT_CHANCE_OFFSET,
            "requirement_offset": APPEARANCE_SLOT_REQUIREMENT_OFFSET,
            "requirement_count": APPEARANCE_SLOT_REQUIREMENT_COUNT,
            "item_name_table": (
                f"0x{APPEARANCE_SLOT_NAME_TABLE_VA:08X} stride "
                f"0x{APPEARANCE_SLOT_NAME_TABLE_STRIDE:X}"),
        },
        "appearance_variant_table": {
            "row_base_va": f"0x{APPEARANCE_VARIANT_TABLE_VA:08X}",
            "stride_bytes": APPEARANCE_VARIANT_TABLE_STRIDE,
            "row_va_expression": (
                f"0x{APPEARANCE_VARIANT_TABLE_VA:08X} + variant_index * "
                f"0x{APPEARANCE_VARIANT_TABLE_STRIDE:X}"),
            "index_source": (
                "personnel_appearance +0x14C: FUN_006a6070 0x006A6160 MOV EAX,dword ptr "
                "[ECX+0xb6830c]; FUN_006bd830 0x006BDD47 MOV EAX,[EAX+0xb6830c]"),
            "key_reader": {
                "function_entry": f"0x{VARIANT_READER_ENTRY:08X}",
                "sites": VARIANT_READER_KEY_SITES,
                "stop_bound_va": f"0x{APPEARANCE_VARIANT_OBSERVED_SPAN_END_VA:08X}",
                "observed_window_count": APPEARANCE_VARIANT_OBSERVED_WINDOW_COUNT,
                "count_semantics": "reader stop bound, not a table capacity",
                "index_destination": "actor +0x588 (DWORD index 0x162)",
            },
            "key_serializer": {"sites": VARIANT_SERIALIZER_SITES},
            "modifier_and_kind_consumer": {
                "function_entry": "0x006BD830",
                "sites": VARIANT_MODIFIER_CONSUMER_SITES,
                "modifier_use": (
                    "subtracts 0x00BAF9F0, clamps into [0.0, 0x00BB02B4], multiplies by "
                    "0x00BAEEC8 and applies it to the accumulated modifier"),
                "kind_use": (
                    "switch on +0x08 with cases 1,2,3,4 selecting float constants "
                    "0x00BAE844, 0x00BAE9C0, 0x00BAEA24, 0x00BAEAB4; default 0.0"),
            },
            "actor_field_copy_consumer": {
                "function_entry": "0x006A6330",
                "sites": VARIANT_ACTOR_FIELD_SITES,
            },
            "unknown_bytes": {
                "+0x10": "no captured reader operand; value is not interpreted",
            },
        },
        "appearance_option_item_table": {
            "row_base_va": f"0x{APPEARANCE_SLOT_NAME_TABLE_VA:08X}",
            "stride_bytes": APPEARANCE_SLOT_NAME_TABLE_STRIDE,
            "row_va_expression": (
                f"0x{APPEARANCE_SLOT_NAME_TABLE_VA:08X} + option_item_index * "
                f"0x{APPEARANCE_SLOT_NAME_TABLE_STRIDE:X}"),
            "index_source": (
                "personnel_appearance option_slot[k].item_index at row+0x150 + k*0x68, as "
                "read by FUN_006aac60 at 0x006AACB1/0x006AAD24"),
            "consumer": {
                "function_entry": f"0x{APPEARANCE_SLOT_CONSUMER_ENTRY:08X}",
                "name_sites": OPTION_ITEM_NAME_SITES,
                "gate_sites": {
                    f"row+0x{offset:02X}": site
                    for offset, site in OPTION_ITEM_GATE_SITES.items()
                },
                "index_scaling": (
                    "0x006AAD28 SHL ECX,0x4; 0x006AAD2B SUB ECX,EAX; 0x006AAD31 SHL ECX,0x2 "
                    "=> item_index * 0x3C"),
            },
            "physical_origin": {
                "status": "consumer_name_field_origin_not_physical_record_origin",
                "record_origin_candidate": "0x00B61A44",
                "capture_note": OPTION_ITEM_PHYSICAL_ORIGIN_NOTE,
                "adjacent_views": OPTION_ITEM_ADJACENT_VIEWS,
            },
            "unknown_bytes": {
                "+0x2F..+0x3B": (
                    "not read by FUN_006aac60; the last 8 bytes (+0x34..+0x3B) are emitted "
                    "as the separate option-control window of the next descriptor index and "
                    "stay UNKNOWN in this record"),
            },
        },
        "appearance_option_control_table": {
            "row_base_va": f"0x{APPEARANCE_CONTROL_BASE:08X}",
            "stride_bytes": APPEARANCE_CONTROL_STRIDE,
            "canonical_window_bytes": APPEARANCE_CONTROL_BYTES,
            "row_va_expression": (
                f"0x{APPEARANCE_CONTROL_BASE:08X} + option_control_index * "
                f"0x{APPEARANCE_CONTROL_STRIDE:X}"),
            "index_source": (
                "the same option_slot[k].item_index that addresses the option-item name "
                "window: the 8-byte control view holds the descriptor key and override "
                "index, while the 0x3C name window starts 8 bytes later at the same index"),
            "key_reader": {
                "function_entry": f"0x{APPEARANCE_CONTROL_KEY_READER:08X}",
                "sites": APPEARANCE_CONTROL_KEY_READER_SITES,
                "serializer_sites": APPEARANCE_CONTROL_KEY_WRITER_SITES,
            },
            "override_reader": {
                "function_entry": APPEARANCE_CONTROL_OVERRIDE_CONSUMER,
                "sites": APPEARANCE_CONTROL_OVERRIDE_CONSUMER_SITES,
                "second_consumer": APPEARANCE_CONTROL_OVERRIDE_SECOND_CONSUMER,
                "test": APPEARANCE_CONTROL_TEST,
                "zero_branch": APPEARANCE_CONTROL_BRANCH_ZERO_INSTRUCTION,
            },
            "alias": {
                "tail_offset_in_preceding_option_window": (
                    APPEARANCE_CONTROL_ALIAS_TAIL_OFFSET),
                "geometry": APPEARANCE_CONTROL_ALIAS_GEOMETRY,
                "checks_published_in": "metadata.control_alias_checks",
            },
            "index_bound": APPEARANCE_CONTROL_INDEX_BOUND,
            "physical_origin": APPEARANCE_CONTROL_PHYSICAL_ORIGIN,
            "address_arithmetic": (
                "32-bit base + index*0x3C; a wrapping sum is reported unresolved and no "
                "record is emitted for that index"),
        },
        "appearance_override_label_table": {
            "row_base_va": f"0x{OVERRIDE_LABEL_BASE:08X}",
            "stride_bytes": OVERRIDE_LABEL_STRIDE,
            "save_window_bytes": OVERRIDE_LABEL_WINDOW_BYTES,
            "row_va_expression": (
                f"0x{OVERRIDE_LABEL_BASE:08X} + override_index * "
                f"0x{OVERRIDE_LABEL_STRIDE:X}"),
            "index_source": (
                "non-zero personnel_appearance_option_control +0x04 override DWORD only; a "
                "zero value never selects a label row and is never published as index 0"),
            "consumer": {
                "function_entry": OVERRIDE_LABEL_CONSUMER,
                "sites": OVERRIDE_LABEL_CONSUMER_SITES,
                "length_bound": OVERRIDE_LABEL_NO_LENGTH_BOUND,
                "compiled_token_literal": OVERRIDE_LABEL_FALLBACK,
                "compiled_comparison_keys": OVERRIDE_LABEL_HARDCODED_LITERALS,
            },
            "resolver": OVERRIDE_LABEL_RESOLVER,
            "role": (
                "the token is a lookup label consumed by the shared runtime-id "
                "resolver; it is not a model asset name, an attachment interpretation "
                "is UNPROVEN, and no file is resolved here"),
            "address_arithmetic": OVERRIDE_LABEL_ADDRESS_WRAP_UNRESOLVED,
            "physical_origin": "UNKNOWN",
        },
        "appearance_option_name_resolvers": {
            "published_at": "metadata.option_name_resolvers",
            "inline_renderer_resolver": (
                f"0x{OPTION_NAME_INLINE_RESOLVER_ENTRY:08X} "
                f"(0x{OPTION_NAME_INLINE_RESOLVER_ENTRY:08X}.."
                f"0x{OPTION_NAME_INLINE_RESOLVER_BODY_END:08X}, "
                f"{OPTION_NAME_INLINE_RESOLVER_INSTRUCTION_COUNT} instructions): "
                "bool AL membership over the this+0x94 map, key = caller string + "
                "'.mdr', miss falls through to "
                f"0x{OPTION_NAME_TEXT_FALLBACK_ENTRY:08X} with '.txt' over the same "
                "map; it returns no resource pointer"),
            "label_path_resolver": (
                f"0x{OPTION_NAME_LABEL_RESOLVER_ENTRY:08X} "
                f"(0x{OPTION_NAME_LABEL_RESOLVER_ENTRY:08X}.."
                f"0x{OPTION_NAME_LABEL_RESOLVER_BODY_END:08X}, "
                f"{OPTION_NAME_LABEL_RESOLVER_INSTRUCTION_COUNT} instructions): "
                "int32 dword from the this+0x64 string->id map (node + 0x28) or 0 "
                "on a miss, with the meubipede->bip01 key rewrite and the "
                f"0x{OPTION_NAME_LABEL_INSERT_COUNTER:08X} counter taken only when "
                "the caller flag is non-zero; the two appearance call sites push 0"),
            "both_callers": (
                f"this = [0x{OPTION_NAME_RESOLVER_THIS_GLOBAL:08X}] + "
                f"0x{OPTION_NAME_RESOLVER_THIS_OFFSET:X} (0x006AAD67, 0x006A5717, "
                "0x006A57F2, and 0x00528DF8 for the 0x15C record Read)"),
            "writer_provenance": (
                "each resolver publishes a writer_provenance dict and the binary "
                "search consumer publishes a source_provenance dict: container ctor "
                f"0x{OPTION_NAME_REGISTRY_CONTAINER_CTOR:08X}, +0x94 writer "
                f"0x{OPTION_NAME_MAP_0X94_WRITER_ENTRY:08X} -> "
                f"0x{OPTION_NAME_MAP_0X94_INSERT_HELPER:08X}, +0x64 insert helper "
                f"0x{OPTION_NAME_MAP_0X64_INSERT_HELPER:08X}, and record+4/+8 mint at "
                "0x00528E13/0x00528E6C"),
            "unproven": "runtime key/value domain, runtime array counts and key "
                        "values, and whether a hit selects a model asset; see "
                        "metadata.option_name_resolvers",
        },
        "body_lookup_pipeline": {
            "lookups": [
                {
                    "hop_position": 1,
                    "from": "selected personnel_appearance row +0x000",
                    "to": "personnel_appearance row index",
                    "field_offset": APPEARANCE_IDENTITY_OFFSET,
                    "field_width": 4,
                },
                {
                    "hop_position": 2,
                    "from": "hopped personnel_appearance row +0x008",
                    "to": "personnel_body_name window index",
                    "field_offset": APPEARANCE_BODY_NAME_INDEX_OFFSET,
                    "field_width": 4,
                    "window_multiplier": "index * 0x44",
                },
            ],
            "stem_reader": "0x006A5B40",
            "suffix_reader": "0x006A8640 (DAT_00b60664 == payload + 0x30)",
            "note": (
                "the captured path is two index lookups with one appearance hop; nothing in "
                "the capture re-indexes the appearance table from a body window"),
        },
        "evidence_artifacts": [
            "aio/analysis/porting_wave55_native_cmbs.json "
            "(appearance_native_key_reader_scan, appearance_result2_full_physical_window, "
            "appearance_prefix_and_body_name_references, "
            "appearance_native_0xff0_operand_inventory, "
            "appearance_native_reader_boundary_operands, "
            "appearance_soldier_588_indexed_table, static_equipment_descriptor_rows, "
            "static_equipment_key_windows, descriptor_native_key_reader_scan; functions: "
            "006A6070, 006A7410, 006A6330, 006BD830, 006A5B40, 006A8640, 006A92D0, "
            "006AAC60, 006A5670)",
            "aio/tools/convert_cmbs_personnel_appearance.py "
            "(SOURCE_PREFIX_BASE, PREFIX_STRIDE, PREFIX_BYTES, STRING_FIELDS)",
            "aio/tools/convert_cmbs_personnel_body_name.py "
            "(SOURCE_BASE, STRIDE, PAYLOAD_BYTES)",
            "aio/tools/convert_cmbs_personnel_profile.py "
            "(0x3C4 selector rows whose result DWORDs feed the requested index set)",
        ],
    }


def _scope_limits() -> List[str]:
    return [
        "source-side extraction only: no CMSF2 offset, host row, Material or runtime slot is "
        "declared or chosen",
        "no asset path, extension, materialization or file-existence claim; string windows "
        "are decoded as fixed ASCII tokens only",
        "a window without a NUL, or with a non-ASCII byte before the terminator, keeps its "
        "raw bytes and an explicit window_state; it is never decoded with a lossy codec and "
        "the native scan that would run past such a window is not represented",
        "the 20 appearance rows are the native key reader's stop bound, not a proven "
        "capacity; row 0x14 is still read because the native clamp lets it through",
        "the +0x14C variant index and the option-slot item indices address four referenced "
        "tables that this module reads as their own domains (variant, option item, option "
        "control and override label); an index becomes a resolved source-record edge only "
        "when its target row is file-backed and, for a label, only when its token is "
        "actually decoded, and a failed read keeps the reference explicitly unresolved",
        "the referenced domains are read only at the indices the emitted appearance rows "
        "reference; the control view is read at the same referenced option indices and the "
        "label table only at the non-zero override values those control rows actually hold, "
        "so neither the 36 reader-observed variant windows, the 58 observed descriptor rows, "
        "nor any emitted record count is a table capacity",
        "the option-item canonical range is the 0x3C consumer window from the name-field "
        "origin 0x00B61A4C; it is not a proven physical record start, and its last 8 bytes "
        "are emitted separately as the next descriptor index's option-control window while "
        "their physical ownership stays UNKNOWN",
        "the option-control canonical range is exactly the 8 bytes read by its two native "
        "consumers (key +0x00 and override +0x04); 0x3C is the descriptor stride, and the "
        "control view is a byte-identical alias of the preceding option window's "
        "+0x34..+0x3B tail, never a second allocation",
        "a zero override is the native branch that reuses the inline name of the same "
        "descriptor index; it is published as branch metadata and never as a label-table "
        "row index or a fabricated foreign key",
        "the override-label canonical range is the 32-byte save window, not a native string "
        "length bound: the native scan is unbounded, so a window without a NUL or with a "
        "non-ASCII byte keeps its raw bytes and an explicit UNKNOWN state, while an empty "
        "token terminated at +0x00 is a decoded legal empty string",
        "the two option-name resolvers are published as mechanism in "
        "metadata.option_name_resolvers (return kind, map, key construction/rewrite and "
        "the actual caller flags), together with writer_provenance/source_provenance "
        "for the container ctor, both map writers and the 0x15C record+4/+8 mint; what "
        "their maps hold at runtime, the runtime array counts and key values, and "
        "whether a hit selects a model asset stay UNKNOWN/UNCHECKED, a decoded label "
        "token is a lookup label passed through the runtime-id resolver and never a "
        "model asset name, an attachment interpretation of it is UNPROVEN, and the two "
        "resolvers are never merged",
        "both new address computations are 32-bit; an index whose base + index * stride sum "
        "leaves the 32-bit address space is kept raw and reported unresolved, never clamped "
        "into the canonical geometry and never emitted as a wrapped record",
        "the option-item gate bytes +0x28..+0x2E are decoded as read values only; the actor "
        "and kit conditions they test are not modelled here",
        "the variant row's trailing +0x10 DWORD has no captured reader operand and stays an "
        "UNKNOWN span",
        "the body-name canonical range is the 68-byte consumer window; +0x40..+0x43 are "
        "borrowed bytes with UNKNOWN physical origin and are never decoded",
        "the lookups are one appearance-index hop (row +0x000) plus one body-index hop "
        "(hopped row +0x008); the hop target's own +0x000 is never re-followed, so no chain, "
        "cycle or recursion is modelled or claimed, and the +0x14C, option-item, "
        "option-control and override-label reads are fixed-depth direct row reads rather "
        "than recursive follows",
        "selector predicates are not evaluated here and no branch winner is chosen",
    ]


def extract_appearance_source_records(
        pe: MiniPE, appearance_indices: set[int]
        ) -> tuple[list[dict], dict]:
    """Reads CMBS appearance source records from the PE.

    ``appearance_indices`` holds every appearance index the personnel profile
    selector rows can produce. Each unsigned DWORD is put through the captured
    signed clamp of FUN_006a6070 and the selected row ``i`` is read at its own
    address. The native lookups are then applied exactly once each:
    ``j = u32(0xB681C0 + i*0xFF0 + 0x00)`` selects the appearance row whose
    ``+0x008`` is ``body_id``, and ``0xB60634 + body_id*0x44`` is the
    body-name consumer window. Row ``i`` is kept because FUN_006a6070 reads
    ``i + 0x14C`` directly; when ``j != i`` row ``j`` is appended and its
    ``+0x008`` supplies the body edge. Row ``j``'s own ``+0x000`` is never
    re-followed, so no chain or cycle is modelled. Every body index is
    de-duplicated into one record while each owner reference stays in the
    metadata edge lists.

    The tables the appearance rows reference are then read as their own
    domains: ``+0x14C`` addresses a stride-0x14 variant row and each
    option-slot ``item_index`` addresses both a stride-0x3C option-item name
    window and the 8-byte option-control window at ``0x00B61A44 + index * 0x3C``.
    A non-zero control ``override_index`` then addresses one stride-0x20
    override-label save window. Referenced indices are de-duplicated per
    domain, each target row is read once, and only a successfully read row
    turns its owner reference into a resolved source-record edge. A row that
    is not file-backed, a label token that is not decodable, and a 32-bit
    address sum that leaves the address space keep the reference in
    ``unresolved_source_references`` with the raw value intact.

    Returns (records, metadata). Records are canonical
    ``cmx2-aio-source-fields/v1`` rows for ``personnel_appearance``,
    ``personnel_body_name``, ``personnel_appearance_variant``,
    ``personnel_appearance_option_item``,
    ``personnel_appearance_option_control`` and
    ``personnel_appearance_override_label``; metadata carries the six identity
    domains, the field contract, the native evidence, the selector edge, the
    appearance index hop edge, the body-name edge, the two new reference
    domains with their source bytes and coordinates, the option-name branch
    selections, the control/option alias checks, the resolved and unresolved
    source references, and every unresolved request with its reason.
    """
    requested = _normalise_indices(appearance_indices)

    unresolved: List[Dict[str, Any]] = []
    index_resolution: List[Dict[str, Any]] = []
    selector_edges: List[Dict[str, Any]] = []
    selected_rows: List[int] = []
    selected_rule: Dict[int, str] = {}

    for value in requested:
        row_index, clamp_rule, signed_result = _selector_result_to_row(value)
        edge: Dict[str, Any] = {
            "source_field": "personnel_profile_selector_result",
            "selector_result_u32": value,
            "selector_result_signed": signed_result,
            "clamped_row_index": row_index,
            "clamp_rule": clamp_rule,
            "provenance": (
                "FUN_006A6070: CALL 0x006A5460 at 0x006A6138; MOV ESI,EAX; XOR EAX,EAX; "
                "CMP ESI,0x14 at 0x006A6141; CMOVG ESI,EAX at 0x006A6144; IMUL ECX,ESI,0xFF0 "
                "at 0x006A614E"),
            "owner_coordinates": None,
        }
        resolution: Dict[str, Any] = {
            "selector_result_u32": value,
            "selector_result_signed": signed_result,
            "clamp_rule": clamp_rule,
            "selected_row_index": row_index,
        }
        if row_index is None:
            unresolved.append({
                "stage": "selector_clamp",
                "selector_result_u32": value,
                "selector_result_signed": signed_result,
                "reason": clamp_rule,
                "detail": (
                    "the captured caller clamps only signed-greater results, so this value "
                    "has no proven row address and no bytes are read for it"),
            })
            selector_edges.append(edge)
            index_resolution.append(resolution)
            continue
        va = APPEARANCE_PREFIX_BASE + row_index * APPEARANCE_ROW_STRIDE
        file_offset = pe.va_to_file_offset(va)
        edge["owner_coordinates"] = {
            "entity_type": APPEARANCE_ENTITY_TYPE,
            "source_index": row_index,
            "raw_va": f"0x{va:08X}",
            "raw_offset": file_offset,
            "field_offset": None,
            "field_width": 4,
            "field_raw_hex": None,
            "note": (
                "the clamp is a register transform on the selector result; it consumes no "
                "source byte, so only the selected row coordinates are available"),
        }
        selector_edges.append(edge)
        resolution["selected_row_va"] = f"0x{va:08X}"
        resolution["selected_row_file_offset"] = file_offset
        index_resolution.append(resolution)
        if row_index not in selected_rule:
            selected_rule[row_index] = clamp_rule
            selected_rows.append(row_index)

    appearance_by_index: Dict[int, Dict[str, Any]] = {}
    unresolved_source_references: List[Dict[str, Any]] = []
    appearance_index_edges: List[Dict[str, Any]] = []
    hop_targets: List[int] = []

    for index in sorted(selected_rows):
        try:
            record = _build_appearance_record(pe, index)
        except SourceRangeNotFileBacked as exc:
            unresolved.append({
                "stage": "appearance_row_read",
                "source_index": index,
                "reason": "row_not_file_backed",
                "detail": str(exc),
            })
            continue
        appearance_by_index[index] = record

    # Exactly one appearance-index hop: a selected row's +0x000 supplies the
    # appearance index whose +0x008 is the body index. The hop target's own
    # +0x000 is decoded as part of its row but is never followed again.
    for index in sorted(appearance_by_index):
        record = appearance_by_index[index]
        field = next(entry for entry in record["decoded_fields"]
                     if entry["name"] == "row_identity_index")
        target_index = field["value"]
        target_va = APPEARANCE_PREFIX_BASE + target_index * APPEARANCE_ROW_STRIDE
        target_offset = pe.va_to_file_offset(target_va)
        appearance_index_edges.append({
            "hop_count": 1,
            "owner_entity_type": APPEARANCE_ENTITY_TYPE,
            "owner_source_index": index,
            "owner_raw_va": record["raw_va"],
            "owner_raw_offset": record["raw_offset"],
            "field_name": "row_identity_index",
            "field_offset": APPEARANCE_IDENTITY_OFFSET,
            "field_width": 4,
            "field_raw_hex": field["raw_hex"],
            "field_value": target_index,
            "target_entity_type": APPEARANCE_ENTITY_TYPE,
            "target_index": target_index,
            "target_va": f"0x{target_va:08X}",
            "target_file_offset": target_offset,
            "reuses_selected_row": target_index == index,
            "followed_once": True,
            "provenance": APPEARANCE_INDEX_HOP_PROVENANCE,
        })
        if target_index not in appearance_by_index and target_index not in hop_targets:
            hop_targets.append(target_index)

    for hop_index in sorted(hop_targets):
        try:
            record = _build_appearance_record(pe, hop_index)
        except SourceRangeNotFileBacked as exc:
            unresolved.append({
                "stage": "appearance_index_hop_read",
                "source_index": hop_index,
                "reason": "hop_row_not_file_backed",
                "detail": str(exc),
                "owner_selected_row_indices": sorted(
                    edge["owner_source_index"] for edge in appearance_index_edges
                    if edge["target_index"] == hop_index),
            })
            continue
        appearance_by_index[hop_index] = record

    hop_owners: Dict[int, List[int]] = {}
    for edge in appearance_index_edges:
        hop_owners.setdefault(edge["target_index"], []).append(edge["owner_source_index"])

    body_name_edges: List[Dict[str, Any]] = []
    body_indices: List[int] = []
    for hop_index in sorted(hop_owners):
        record = appearance_by_index.get(hop_index)
        if record is None:
            continue
        field = next(entry for entry in record["decoded_fields"]
                     if entry["name"] == "body_name_index")
        body_index = field["value"]
        target_va = BODY_NAME_BASE + body_index * BODY_NAME_STRIDE
        target_offset = pe.va_to_file_offset(target_va)
        body_name_edges.append({
            "hop_count": 1,
            "hop_position": 2,
            "owner_entity_type": APPEARANCE_ENTITY_TYPE,
            "owner_source_index": hop_index,
            "owner_raw_va": record["raw_va"],
            "owner_raw_offset": record["raw_offset"],
            "field_name": "body_name_index",
            "field_offset": APPEARANCE_BODY_NAME_INDEX_OFFSET,
            "field_width": 4,
            "field_raw_hex": field["raw_hex"],
            "field_value": body_index,
            "selected_row_indices": sorted(set(hop_owners[hop_index])),
            "target_entity_type": BODY_NAME_ENTITY_TYPE,
            "target_index": body_index,
            "target_va": f"0x{target_va:08X}",
            "target_file_offset": target_offset,
            "target_window_bytes": BODY_NAME_CONSUMER_VIEW_BYTES,
            "inside_observed_envelope": body_index <= BODY_NAME_OBSERVED_INDEX_MAX,
            "provenance": BODY_NAME_READ_PROVENANCE,
        })
        if body_index not in body_indices:
            body_indices.append(body_index)

    body_records: List[Dict[str, Any]] = []
    for body_index in sorted(body_indices):
        try:
            body_records.append(_build_body_name_record(pe, body_index))
        except SourceRangeNotFileBacked as exc:
            unresolved.append({
                "stage": "body_name_row_read",
                "body_name_index": body_index,
                "reason": "body_name_window_not_file_backed",
                "detail": str(exc),
                "owner_appearance_indices": sorted(
                    edge["owner_source_index"] for edge in body_name_edges
                    if edge["target_index"] == body_index),
            })

    appearance_records = [appearance_by_index[index] for index in sorted(appearance_by_index)]

    # Every referenced table is read as its own identity domain. Only the
    # indices actually referenced by emitted appearance rows are read, each
    # target row is read once, and the control view is read at the same
    # descriptor index as the option-item name window. A reference becomes a
    # resolved edge only after its row is read; an unreadable row, an
    # undecodable label token and a 32-bit wrapping address keep the reference
    # unresolved with the owner's coordinates and the raw value intact.
    pending_references: List[Dict[str, Any]] = []
    for record in appearance_records:
        pending_references.extend(_source_reference_descriptors(record))

    variant_targets = sorted({
        ref["target_source_index"] for ref in pending_references
        if ref["target_entity_type"] == VARIANT_ENTITY_TYPE})
    option_item_targets = sorted({
        ref["target_source_index"] for ref in pending_references
        if ref["target_entity_type"] == OPTION_ITEM_ENTITY_TYPE})
    control_targets = sorted({
        ref["target_source_index"] for ref in pending_references
        if ref["target_entity_type"] == CONTROL_ENTITY_TYPE})

    read_failures: Dict[Tuple[str, int], str] = {}

    variant_by_index: Dict[int, Dict[str, Any]] = {}
    for variant_index in variant_targets:
        try:
            variant_by_index[variant_index] = _build_variant_record(pe, variant_index)
        except SourceRangeNotFileBacked as exc:
            read_failures[(VARIANT_ENTITY_TYPE, variant_index)] = "row_not_file_backed"
            unresolved.append({
                "stage": "appearance_variant_row_read",
                "target_entity_type": VARIANT_ENTITY_TYPE,
                "target_source_index": variant_index,
                "target_table_va": f"0x{APPEARANCE_VARIANT_TABLE_VA:08X}",
                "reason": "row_not_file_backed",
                "detail": str(exc),
                "owner_source_indices": sorted({
                    ref["owner_source_index"] for ref in pending_references
                    if ref["target_entity_type"] == VARIANT_ENTITY_TYPE
                    and ref["target_source_index"] == variant_index}),
            })

    option_item_by_index: Dict[int, Dict[str, Any]] = {}
    for item_index in option_item_targets:
        try:
            option_item_by_index[item_index] = _build_option_item_record(pe, item_index)
        except SourceRangeNotFileBacked as exc:
            read_failures[(OPTION_ITEM_ENTITY_TYPE, item_index)] = "row_not_file_backed"
            unresolved.append({
                "stage": "appearance_option_item_row_read",
                "target_entity_type": OPTION_ITEM_ENTITY_TYPE,
                "target_source_index": item_index,
                "target_table_va": f"0x{APPEARANCE_SLOT_NAME_TABLE_VA:08X}",
                "reason": "row_not_file_backed",
                "detail": str(exc),
                "owner_source_indices": sorted({
                    ref["owner_source_index"] for ref in pending_references
                    if ref["target_entity_type"] == OPTION_ITEM_ENTITY_TYPE
                    and ref["target_source_index"] == item_index}),
            })

    control_by_index: Dict[int, Dict[str, Any]] = {}
    for control_index in control_targets:
        control_owners = sorted({
            ref["owner_source_index"] for ref in pending_references
            if ref["target_entity_type"] == CONTROL_ENTITY_TYPE
            and ref["target_source_index"] == control_index})
        _va, wrapped = _u32_address(
            APPEARANCE_CONTROL_BASE, control_index, APPEARANCE_CONTROL_STRIDE)
        if wrapped:
            read_failures[(CONTROL_ENTITY_TYPE, control_index)] = (
                "control_address_wrap_unrepresentable")
            unresolved.append({
                "stage": "appearance_option_control_row_read",
                "target_entity_type": CONTROL_ENTITY_TYPE,
                "target_source_index": control_index,
                "target_table_va": f"0x{APPEARANCE_CONTROL_BASE:08X}",
                "reason": "control_address_wrap_unrepresentable",
                "detail": (
                    f"0x{APPEARANCE_CONTROL_BASE:08X} + {control_index} * "
                    f"0x{APPEARANCE_CONTROL_STRIDE:X} leaves the 32-bit address space; "
                    f"the canonical non-wrapping geometry cannot represent it, so no "
                    f"record is emitted and the raw index is retained"),
                "owner_source_indices": control_owners,
            })
            continue
        try:
            control_by_index[control_index] = _build_control_record(pe, control_index)
        except SourceRangeNotFileBacked as exc:
            read_failures[(CONTROL_ENTITY_TYPE, control_index)] = "row_not_file_backed"
            unresolved.append({
                "stage": "appearance_option_control_row_read",
                "target_entity_type": CONTROL_ENTITY_TYPE,
                "target_source_index": control_index,
                "target_table_va": f"0x{APPEARANCE_CONTROL_BASE:08X}",
                "reason": "row_not_file_backed",
                "detail": str(exc),
                "owner_source_indices": control_owners,
            })

    target_records_by_domain: Dict[str, Dict[int, Dict[str, Any]]] = {
        VARIANT_ENTITY_TYPE: variant_by_index,
        OPTION_ITEM_ENTITY_TYPE: option_item_by_index,
        CONTROL_ENTITY_TYPE: control_by_index,
    }

    resolved_source_references: List[Dict[str, Any]] = []
    for descriptor in pending_references:
        target_type = descriptor["target_entity_type"]
        target_index = descriptor["target_source_index"]
        target_record = target_records_by_domain[target_type].get(target_index)
        if target_record is None:
            unresolved_source_references.append({
                **descriptor,
                "stage": "referenced_source_row_unreadable",
                "status": "UNRESOLVED",
                "reason": read_failures.get(
                    (target_type, target_index), "referenced_row_unreadable"),
                "detail": (
                    "the referenced row was not read at its own coordinates; the matching "
                    "row-read entry in unresolved carries the failure and the owner list, "
                    "and this reference keeps its owner field coordinates and raw value "
                    "explicit"),
            })
            continue
        resolved = _resolved_reference_edge(descriptor, target_record)
        resolved_source_references.append(resolved)

    # A non-zero override of an emitted control row is the only source of a
    # label reference; the label rows are then read and resolved separately so
    # an undecodable token keeps the reference unresolved instead of publishing
    # a string that the save window does not hold.
    control_override_references: List[Dict[str, Any]] = []
    for control_index in sorted(control_by_index):
        control_override_references.extend(
            _control_override_reference_descriptors(control_by_index[control_index]))

    label_targets = sorted({
        ref["target_source_index"] for ref in control_override_references})

    label_by_index: Dict[int, Dict[str, Any]] = {}
    for label_index in label_targets:
        label_owners = sorted({
            ref["owner_source_index"] for ref in control_override_references
            if ref["target_source_index"] == label_index})
        _va, wrapped = _u32_address(
            OVERRIDE_LABEL_BASE, label_index, OVERRIDE_LABEL_STRIDE)
        if wrapped:
            read_failures[(OVERRIDE_LABEL_ENTITY_TYPE, label_index)] = (
                "override_label_address_wrap_unrepresentable")
            unresolved.append({
                "stage": "appearance_override_label_row_read",
                "target_entity_type": OVERRIDE_LABEL_ENTITY_TYPE,
                "target_source_index": label_index,
                "target_table_va": f"0x{OVERRIDE_LABEL_BASE:08X}",
                "reason": "override_label_address_wrap_unrepresentable",
                "detail": OVERRIDE_LABEL_ADDRESS_WRAP_UNRESOLVED,
                "owner_source_indices": label_owners,
            })
            continue
        try:
            label_by_index[label_index] = _build_override_label_record(pe, label_index)
        except SourceRangeNotFileBacked as exc:
            read_failures[(OVERRIDE_LABEL_ENTITY_TYPE, label_index)] = "row_not_file_backed"
            unresolved.append({
                "stage": "appearance_override_label_row_read",
                "target_entity_type": OVERRIDE_LABEL_ENTITY_TYPE,
                "target_source_index": label_index,
                "target_table_va": f"0x{OVERRIDE_LABEL_BASE:08X}",
                "reason": "row_not_file_backed",
                "detail": str(exc),
                "owner_source_indices": label_owners,
            })

    for descriptor in control_override_references:
        target_index = descriptor["target_source_index"]
        target_record = label_by_index.get(target_index)
        if target_record is None:
            unresolved_source_references.append({
                **descriptor,
                "stage": "referenced_source_row_unreadable",
                "status": "UNRESOLVED",
                "reason": read_failures.get(
                    (OVERRIDE_LABEL_ENTITY_TYPE, target_index),
                    "referenced_row_unreadable"),
                "detail": (
                    "the referenced label row was not read at its own coordinates; the "
                    "matching row-read entry in unresolved carries the failure and the "
                    "owner list, and this reference keeps its owner field coordinates and "
                    "raw override value explicit"),
            })
            continue
        if not any(entry["name"] == "label_token"
                   for entry in target_record["decoded_fields"]):
            unresolved_source_references.append({
                **descriptor,
                "stage": "referenced_target_field_read",
                "status": "UNRESOLVED",
                "reason": _label_token_failure_reason(target_record),
                "detail": (
                    "the label row was read, but its 0x20-byte save window holds no "
                    "decodable NUL-terminated ASCII token, so no resolved string edge is "
                    "published; the row and its raw bytes stay in the record list"),
                "target_raw_va": target_record["raw_va"],
                "target_raw_offset": target_record["raw_offset"],
                "target_raw_size": target_record["raw_size"],
                "target_record_fields": [
                    entry["name"] for entry in target_record["decoded_fields"]],
            })
            continue
        resolved_source_references.append(
            _resolved_reference_edge(descriptor, target_record))

    # One branch selection per emitted control row. A zero override names the
    # inline item name of the same descriptor index; it is never a reference to
    # label row 0. The status is raised only when the target field was actually
    # decoded into an emitted record.
    option_name_branch_selections: List[Dict[str, Any]] = []
    for control_index in sorted(control_by_index):
        control = control_by_index[control_index]
        condition = next(entry for entry in control["decoded_fields"]
                         if entry["name"] == "override_index")
        value = condition["value"]
        reason: Optional[str]
        if value == 0:
            branch_kind = "inline_same_index"
            target_entity_type = OPTION_ITEM_ENTITY_TYPE
            target_index = control_index
            target_field_name = "item_name"
            target_record = option_item_by_index.get(target_index)
            if target_record is None:
                reason = "inline_option_item_row_not_file_backed"
            else:
                name_field = next(
                    (entry for entry in target_record["decoded_fields"]
                     if entry["name"] == target_field_name), None)
                if name_field is None:
                    reason = "inline_option_item_name_no_nul_inside_name_region"
                elif name_field.get("value") is None:
                    reason = "inline_option_item_name_non_ascii"
                else:
                    reason = None
        else:
            branch_kind = "override_label"
            target_entity_type = OVERRIDE_LABEL_ENTITY_TYPE
            target_index = value
            target_field_name = "label_token"
            target_record = label_by_index.get(target_index)
            if target_record is None:
                reason = read_failures.get(
                    (OVERRIDE_LABEL_ENTITY_TYPE, target_index),
                    "override_label_row_not_file_backed")
            elif not any(entry["name"] == target_field_name
                         for entry in target_record["decoded_fields"]):
                reason = _label_token_failure_reason(target_record)
            else:
                reason = None
        option_name_branch_selections.append({
            "owner_entity_type": CONTROL_ENTITY_TYPE,
            "owner_source_index": control_index,
            "owner_raw_va": control["raw_va"],
            "owner_raw_offset": control["raw_offset"],
            "condition_field_name": "override_index",
            "condition_field_offset": APPEARANCE_CONTROL_OVERRIDE_OFFSET,
            "condition_field_width": condition["width"],
            "condition_field_raw_hex": condition["raw_hex"],
            "condition_value_u32": value,
            "branch_kind": branch_kind,
            "target_entity_type": target_entity_type,
            "target_source_index": target_index,
            "target_raw_va": target_record["raw_va"] if target_record else None,
            "target_raw_offset": target_record["raw_offset"] if target_record else None,
            "target_raw_size": target_record["raw_size"] if target_record else None,
            "target_record_fields": (
                [entry["name"] for entry in target_record["decoded_fields"]]
                if target_record else None),
            "target_field_name": target_field_name,
            "status": ("RESOLVED_TO_SOURCE_RECORD" if reason is None else "UNRESOLVED"),
            "reason": reason,
        })

    # The control view and the preceding option window are byte-identical by
    # construction. Both records are emitted; this list proves the alias from
    # the bytes actually read and never treats a missing preceding row as a
    # failure.
    control_alias_checks: List[Dict[str, Any]] = []
    for control_index in sorted(control_by_index):
        control = control_by_index[control_index]
        control_raw = bytes.fromhex(control["raw_bytes"])
        previous_option = (option_item_by_index.get(control_index - 1)
                           if control_index > 0 else None)
        check: Dict[str, Any] = {
            "control_source_index": control_index,
            "control_raw_va": control["raw_va"],
            "control_raw_offset": control["raw_offset"],
            "control_raw_hex": control_raw.hex(),
            "previous_option_source_index": None,
            "previous_option_raw_va": None,
            "previous_option_raw_offset": None,
            "previous_option_slice_hex": None,
            "equal": None,
            "status": "NOT_COMPARABLE",
        }
        if previous_option is not None:
            previous_raw = bytes.fromhex(previous_option["raw_bytes"])
            slice_bytes = previous_raw[
                APPEARANCE_CONTROL_ALIAS_TAIL_OFFSET:
                APPEARANCE_CONTROL_ALIAS_TAIL_OFFSET + APPEARANCE_CONTROL_BYTES]
            check.update({
                "previous_option_source_index": control_index - 1,
                "previous_option_raw_va": previous_option["raw_va"],
                "previous_option_raw_offset": previous_option["raw_offset"],
                "previous_option_slice_hex": slice_bytes.hex(),
                "equal": control_raw == slice_bytes,
                "status": ("EQUAL" if control_raw == slice_bytes else "DIFFERENT"),
            })
        control_alias_checks.append(check)

    variant_records = [variant_by_index[index] for index in sorted(variant_by_index)]
    option_item_records = [
        option_item_by_index[index] for index in sorted(option_item_by_index)]
    control_records = [control_by_index[index] for index in sorted(control_by_index)]
    label_records = [label_by_index[index] for index in sorted(label_by_index)]
    records: List[Dict[str, Any]] = (
        appearance_records + body_records + variant_records + option_item_records
        + control_records + label_records)

    unresolved.sort(key=lambda entry: (
        str(entry.get("stage")),
        entry.get("selector_result_u32",
                  entry.get("owner_source_index",
                            entry.get("source_index",
                                      entry.get("body_name_index",
                                                entry.get("target_source_index", -1)))))))
    metadata: Dict[str, Any] = {
        "schema": SOURCE_APPEARANCE_SCHEMA,
        "source_title": SOURCE_TITLE,
        "extractor": "source_appearance_records.py",
        "requested_selector_results": requested,
        "index_resolution": index_resolution,
        "selector_edges": selector_edges,
        "appearance_index_edges": appearance_index_edges,
        "body_name_edges": body_name_edges,
        "identity_domains": _identity_metadata(),
        "field_contract": _field_contract(),
        "native_evidence": _native_evidence(),
        "option_name_resolvers": _option_name_resolvers(),
        "resolved_source_references": resolved_source_references,
        "unresolved_source_references": unresolved_source_references,
        "option_name_branch_selections": option_name_branch_selections,
        "control_alias_checks": control_alias_checks,
        "source_reference_resolution": {
            "rule": (
                "a decoded index field becomes a resolved source-record edge only when this "
                "PE read the referenced row at its own coordinates, and a label reference "
                "only when the referenced save window actually holds a decodable token; an "
                "unreadable row, a wrapping address and an undecodable token keep the "
                "reference unresolved and no domain identity is asserted for it"),
            "variant_referenced_indices": variant_targets,
            "option_item_referenced_indices": option_item_targets,
            "control_referenced_indices": control_targets,
            "override_label_referenced_indices": label_targets,
            "variant_rows_read": sorted(variant_by_index),
            "option_item_rows_read": sorted(option_item_by_index),
            "control_rows_read": sorted(control_by_index),
            "override_label_rows_read": sorted(label_by_index),
            "capacity_status": "UNKNOWN",
            "capacity_note": (
                "the referenced-index sets and the reader-observed windows are not table "
                "capacities and are never used as one"),
        },
        "unresolved": unresolved,
        "summary": {
            "requested_selector_result_count": len(requested),
            "selected_row_count": sum(1 for index in appearance_by_index
                                      if index in selected_rule),
            "appearance_index_hop_row_count": sum(1 for index in appearance_by_index
                                                  if index not in selected_rule),
            "appearance_record_count": len(appearance_by_index),
            "body_name_record_count": len(body_records),
            "variant_record_count": len(variant_records),
            "option_item_record_count": len(option_item_records),
            "control_record_count": len(control_records),
            "override_label_record_count": len(label_records),
            "selector_edge_count": len(selector_edges),
            "appearance_index_edge_count": len(appearance_index_edges),
            "body_name_edge_count": len(body_name_edges),
            "control_reference_count": sum(
                1 for edge in resolved_source_references
                if edge["target_entity_type"] == CONTROL_ENTITY_TYPE),
            "control_reference_descriptor_count": sum(
                1 for ref in pending_references
                if ref["target_entity_type"] == CONTROL_ENTITY_TYPE),
            "override_label_reference_count": sum(
                1 for edge in resolved_source_references
                if edge["target_entity_type"] == OVERRIDE_LABEL_ENTITY_TYPE),
            "override_label_reference_descriptor_count": len(control_override_references),
            "option_name_branch_selection_count": len(option_name_branch_selections),
            "option_name_branch_unresolved_count": sum(
                1 for selection in option_name_branch_selections
                if selection["status"] == "UNRESOLVED"),
            "control_alias_check_count": len(control_alias_checks),
            "resolved_source_reference_count": len(resolved_source_references),
            "resolved_source_reference_count_by_target_domain": {
                VARIANT_ENTITY_TYPE: sum(
                    1 for edge in resolved_source_references
                    if edge["target_entity_type"] == VARIANT_ENTITY_TYPE),
                OPTION_ITEM_ENTITY_TYPE: sum(
                    1 for edge in resolved_source_references
                    if edge["target_entity_type"] == OPTION_ITEM_ENTITY_TYPE),
                CONTROL_ENTITY_TYPE: sum(
                    1 for edge in resolved_source_references
                    if edge["target_entity_type"] == CONTROL_ENTITY_TYPE),
                OVERRIDE_LABEL_ENTITY_TYPE: sum(
                    1 for edge in resolved_source_references
                    if edge["target_entity_type"] == OVERRIDE_LABEL_ENTITY_TYPE),
            },
            "native_lookup_hops": {
                "appearance_index_hops": 1,
                "body_index_hops": 1,
                "total": 2,
                "note": (
                    "one appearance-index hop from a selected row's +0x000 to the row whose "
                    "+0x008 feeds the body lookup; the +0x14C variant index, each "
                    "option-slot item index, the same-index control view and a non-zero "
                    "override's label row are direct row reads, not further hops, so no "
                    "chain, cycle or recursion is applied"),
            },
            "unresolved_source_reference_count": len(unresolved_source_references),
            "unresolved_count": len(unresolved),
        },
        "selected_row_rules": [
            {"row_index": index, "clamp_rule": selected_rule[index]}
            for index in sorted(selected_rule)
        ],
        "scope_limits": _scope_limits(),
    }
    return records, metadata
