#!/usr/bin/env python3
"""Project the captured CMBS personnel profile selector rows and resolve contexts.

This decodes the 48-entry selector block consumed by the paired native resolvers and
resolves the four reviewed selector inputs to a source appearance result plus the
host-side facts a CMSF2 pack stage needs (wildcard translation, first-input country
descriptor domain, host +0x14C appearance-index projection, host wrapper behaviour and
host row content that rules out same-number identity).

It also owns the one private-profile-row compilation the pack consumes
(:func:`compile_private_profile_row`) and the reference-driven stage
(:func:`compile_root_profile_rows`): one private row per source profile index the
declared roots actually reference, written from the resolved four-input selection
with the host wildcard constants and the preserved fourth selector dimension. A row
is only emitted when every entry it needs has a real appearance target; unknown
semantics stay typed-blocked. It is not a converter for complete soldier profiles
or weapon tables.
"""


from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any, Iterable


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SOURCE = ROOT / "db/derived/infantry/cmbs_equipment_wave27.json"
DEFAULT_HOST = ROOT / "db/derived/infantry/cmsf2_reachable_wave3.json"
DEFAULT_SOURCE_NATIVE = ROOT / "analysis/porting_wave55_native_cmbs.json"
DEFAULT_HOST_NATIVE = ROOT / "analysis/porting_wave55_native_cmsf2.json"
DEFAULT_OUTPUT = ROOT / "db/derived/infantry/cmbs_personnel_profile_wave55.json"
DEFAULT_STATIC_EQUIPMENT = ROOT / "db/derived/infantry/cmbs_personnel_static_equipment_wave57.json"
DEFAULT_HOST_PROFILE_READS = ROOT / "db/derived/infantry/cmsf2_template_referenced_profile_reads.json"

ROW_BYTES = 0x3C4
PREFIX_BYTES = 4
ENTRY_BYTES = 0x14
ENTRY_COUNT = 0x30

# Reviewed resolver semantics (see analysis/profile_predicate_inputs_20261105.md).
# Native score for one accepted entry is
#   1 + 8*(first exact) + 4*(second exact) + 2*(third exact) + 1*(fourth exact)
# built by LEA EAX,[EAX*0x8 + 0x1] plus ADD EAX,0x4 / +2 / INC, and the best entry is
# replaced only on a strictly greater score, so the earlier index wins ties.
SELECTOR_FIELDS = ("first", "second", "third", "fourth")
SELECTOR_WEIGHTS = {"first": 8, "second": 4, "third": 2, "fourth": 1}
SELECTOR_WILDCARDS = {"first": 3, "second": 10, "third": 0, "fourth": 0}
HOST_SELECTOR_WILDCARDS = {"first": 8, "second": 16, "third": 0, "fourth": 0}
SELECTOR_BASE_POINTS = 1
SOURCE_ROW_BASE = 0x00B62870
SOURCE_FALLBACK_ROW_LIMIT = 5
SOURCE_FALLBACK_ROW_END_EXCLUSIVE = 0x00B63B44
HOST_ROW_BASE = 0x00B6CE50
HOST_FALLBACK_ROW_LIMIT = 24
HOST_FALLBACK_ROW_END_EXCLUSIVE = 0x00B728B0
SOURCE_NAME_POOL_BASE = 0x00B937FC
HOST_NAME_POOL_BASE = 0x00B8C84C
NAME_POOL_STRIDE_BYTES = 0x5C
# --- Verified appearance-table geometry (Ghidra listing, read-only) -----------
# CMBS FUN_006A7410 @ 0x006A7CAD: MOV EAX,0xB681C4; CMP EDX,[EAX]; ADD EAX,0xFF0;
#   INC ECX; CMP EAX,0xB7C084; JL  -> 20 physical rows (0..19), key at prefix+4,
#   end sentinel is the KEY address of row 20: base + 20*0xFF0 + 4.
#   Match index clamp 0x006A7CCF: CMP ECX,0x14; CMOVGE ECX,1.
# CMSF2 FUN_0069F860 @ 0x0069FD/0x0069FF: MOV EAX,0xB2D444; CMP EDX,[EAX];
#   ADD EAX,0xFF0; INC ECX; CMP EAX,0xB68094; JL -> 59 physical rows (0..58),
#   end sentinel = base + 59*0xFF0 + 4. Match index clamp 0x006A011F:
#   CMP ECX,0x3B; CMOVGE ECX,1.
# The +4 is the key-field offset, not a capacity remainder: the loop compares key
# addresses, so the row span is exactly 59*0xFF0 bytes (0xB2D440..0xB68090).
# Keys are an independent identity domain: host row 44 has key 58, row 45 key 44,
# row 58 key 54 (Ghidra reads). Source rows 0..19 happen to carry keys 0..19.
SOURCE_APPEARANCE_TABLE_BASE = 0x00B681C0
SOURCE_APPEARANCE_KEY_OFFSET = 0x04
SOURCE_APPEARANCE_TABLE_STRIDE = 0xFF0
SOURCE_APPEARANCE_ROW_LIMIT = 20
SOURCE_APPEARANCE_KEY_END = 0x00B7C084
SOURCE_APPEARANCE_VARIANT_OFFSET = 0x14C
SOURCE_APPEARANCE_INDEX_CLAMP = 0x14
SOURCE_APPEARANCE_RESULT_LIMIT = 0x14
HOST_APPEARANCE_INDEX_CLAMP = 0x3B
HOST_APPEARANCE_KEY_END = 0x00B68094  # key field of row 59 == end of the 59-row key scan
HOST_APPEARANCE_WRAPPER_LIMIT = 0x3B
HOST_APPEARANCE_WRAPPER_STRIDE = 0xDC
HOST_SELECTOR_WRAPPER = 0x0069D470
HOST_SELECTOR_WRAPPER_THRESHOLD_SITE = 0x0069D4A1
HOST_SELECTOR_TRANSLATION_HOOK_SITE = 0x0069D49F
HOST_SELECTOR_WRAPPER_EPILOGUE = 0x0069D537
APPEARANCE_PRIVATE_ROWS_SCHEMA = "aio.cmx2.personnel-appearance-private-rows.v1"
PROFILE_ROW_COMPILATION_SCHEMA = "aio.cmx2.personnel-profile-row-compilations.v1"
PRIVATE_PROFILE_RESULT_BASE = 0x140
PRIVATE_APPEARANCE_REFERENCE_BASE = 0x45000000
PROFILE_ROW_BYTES = ROW_BYTES
PROFILE_SELECTOR_OFFSET = PREFIX_BYTES
PROFILE_SELECTOR_STRIDE = ENTRY_BYTES
PROFILE_SELECTOR_LIMIT = ENTRY_COUNT
SOURCE_APPEARANCE_KEY_IDENTITY_LIMIT = SOURCE_APPEARANCE_ROW_LIMIT - 1
# +0x14C field of source physical rows 0..19 (Ghidra read of row 0; rows 1..19 from
# db/derived/infantry/cmbs_appearance_static_rows.json). This is a variant index into
# the byte-identical 0x14-stride key window (0x00A9BA24 / 0x00ADD4A4), NOT a host
# appearance identity.
SOURCE_APPEARANCE_VARIANT_BY_ROW = (
    0, 1, 1, 1, 1, 2, 5, 5, 5, 5, 6, 7, 7, 7, 7, 7, 7, 7, 7, 8)

# --- Evidence-anchored input domains (read from the packed images, section-mapped VAs;
# see profile_predicate_inputs_20261107_first_input.md for the instruction anchors). ---
# The first selector input indexes the per-side country-descriptor table:
#   CMBS  FUN_006A6070 @ 0x006A6146  IMUL EDX,[EDI+0x4],0x22C; ADD EDX,0xC4EA24
#         (consumer name subview) / FUN_006A8640 reads the adjective at C4EA0C+index*0x22C
#   CMSF2 FUN_0069E4D0 @ 0x0069E599  IMUL EDX,[EDI+0x4],0x304; ADD EDX,0xC61E84
#         (adjective column C61E6C + 0x18; consumer subview C61E84)
# Unit +0x04 (== soldier instance +0x330) is a 0-based index into that table; both
# consumers read a C string from the record, so any value outside the recorded
# adjective rows would print an empty/garbage name rather than a proven identity.
SOURCE_FIRST_INPUT_TABLE = {
    "source_program": "cmbs_unpacked.exe",
    "source_adjective_base_va": 0x00C4EA0C,
    "source_stride_bytes": 0x22C,
    "host_program": "CM Shock Force 2.exe",
    "host_adjective_base_va": 0x00C61E6C,
    "host_stride_bytes": 0x304,
    "source_index_limit": 3,
    "host_index_limit": 8,
}
SOURCE_FIRST_INPUT_ADJECTIVES = ("american", "russian", "ukrainian")
HOST_FIRST_INPUT_ADJECTIVES = ("american", "syrian", "syrian", "american",
                               "british", "canadian", "german", "dutch")
# Only the descriptor whose adjective is the same native literal in both titles has a
# proven identity mapping. "syrian" occupies host indices 1 and 2 with differing
# records; a source side is never mapped onto it.
FIRST_INPUT_DESCRIPTOR_MAP = {0: 0}

# The pack's declared *placement* of a source nation into a host purchase slot.  This
# is not a country identity: the middleware already places every shadow formation by
# this map and the runtime selector reads the placed slot as its first input:
#   middleware/src/hooks.cpp HK-13: sf->nation 1 -> host_nation 1, 2 -> 3, else 0
#   FillTOENode writes host_nation to TOE node +0x10 (hooks.cpp:1283)
#   FUN_007265D0 @ 0x0072663C reads node+0x10 into the scenario unit record +0x04
#   FUN_0069E4D0 @ 0x0069E5xx passes *(record+0x04) to FUN_0069D470 (first input)
# so a ported unit's first input is exactly the placed host slot, not the native
# country record at that slot (host 1 is syrian, host 3 is the USMC american record).
# The appearance result is a private row keyed by the source result id; the slot only
# selects which private entry the host chooser reads.
HOST_NATION_PLACEMENT = {0: 0, 1: 1, 2: 3}
HOST_NATION_PLACEMENT_BASIS = (
    "middleware HK-13 maps pack formation nation 0/1/2 -> host purchase slot 0/1/3; "
    "FillTOENode writes it to TOE +0x10 (hooks.cpp:1283); FUN_007265D0 copies "
    "node+0x10 into the scenario unit record +0x04; FUN_0069E4D0 passes record+0x04 "
    "as the FUN_0069D470 first input. This is a placement, not a country identity: "
    "host slot 1 is the syrian native record and host slot 3 the USMC american record, "
    "and the private appearance result is keyed by the source result id, not by the "
    "host native country record")

# CMSF2 wrapper FUN_0069D470 (0x0069D519..0x0069D530): a resolver result above 0x3B is
# remapped through the 0xDC-stride scenario-date table at 0x00B68090; results at or
# below 0x3B pass through. Source-domain results are always <= 0x14, so a translated
# result in 0..0x3B never reaches the date table; 0x3C..0x13C results carry no proven
# host identity and must not be passed through.
HOST_WRAPPER_PASSTHRU_RESULT_LIMIT = 0x3B
HOST_WRAPPER_DATE_TABLE_BASE = 0x00B68090
HOST_WRAPPER_DATE_STRIDE = 0xDC

# 0x14-stride body-name index windows compared by the delivered appearance projection:
#   source 0x00A9BA24, host 0x00ADD4A4, 36 entries, byte-identical in both titles
# (analysis/porting_wave55_native_{cmbs,cmsf2}.json#/appearance_soldier_588_indexed_table).
# These windows index the FF0 body-name column, not the +0x14C slot field itself.
APPEARANCE_WINDOW_TABLE_SOURCE_BASE = 0x00A9BA24
APPEARANCE_WINDOW_TABLE_HOST_BASE = 0x00ADD4A4
APPEARANCE_WINDOW_ENTRY_COUNT = 36
APPEARANCE_WINDOW_STRIDE = 0x14

# --- Scenario unit-definition record: the real producer of the first two inputs ---
# FUN_0072EFB0 copies the scenario unit-definition record into the stack struct it
# passes to FUN_006DD190 / FUN_0070B880:
#   0x0072F1xx  MOV local_54, [param_1 + 0x10]   (record dword 4)
#   0x0072F1xx  MOV local_50, [param_1 + 0x14]   (record dword 5)
#   0x0072F...  CMP [0x00C4EA54 + local_50*0x24 + local_54*0x22C], 2
# i.e. record dword 4 indexes the same 0x22C-stride country table the selector consumer
# reads (0x00C4EA0C adjective / 0x00C4EA24 name), and record dword 5 indexes the
# 0x24-stride sub-entry array at country record +0x48. FUN_0070B880 then reads the
# caller-supplied struct's +0x04/+0x08 straight into FUN_006A6070, whose country-name
# subview at 0x006A6146 multiplies +0x04 by 0x22C. First input = country descriptor
# index, second input = sub-entry (uniform variant) index, both taken from one
# scenario unit-definition row -- never from the formation/team catalog.
SOURCE_UNIT_RECORD_FIRST_INPUT_OFFSET = 0x04
SOURCE_UNIT_RECORD_SECOND_INPUT_OFFSET = 0x08
SOURCE_UNIT_RECORD_THIRD_INPUT_OFFSET = 0x24
SOURCE_COUNTRY_SUBENTRY_OFFSET = 0x48
SOURCE_COUNTRY_SUBENTRY_STRIDE = 0x24
SOURCE_COUNTRY_SUBENTRY_COUNT = 10
# First dword of each sub-entry, read from the packed image at
# 0x00C4EA54 + sub*0x24 + country*0x22C (FUN_0072EFB0 compares it with 2).
SOURCE_COUNTRY_SUBENTRY_FIRST_DWORD = (
    (0, 2, 2, 0, 2, 1, 0, 2, 2, 2),   # country 0 american
    (0, 1, 0, 2, 0, 2, 0, 2, 2, 2),   # country 1 russian
    (0, 1, 2, 0, 0, 0, 2, 0, 2, 2),   # country 2 ukrainian
)
HOST_COUNTRY_SUBENTRY_FIRST_DWORD = (
    (0, 2, 1, 0, 2, 2, 0, 1, 0, 0),   # host 0 american
    (0, 2, 2, 0, 0, 0, 2, 2, 0, 2),   # host 1 syrian
    (0, 1, 0, 0, 0, 0, 0, 0, 0, 0),   # host 2 syrian
    (0, 2, 1, 0, 0, 0, 0, 2, 0, 0),   # host 3 american (marpat family)
    (0, 2, 0, 2, 0, 0, 0, 1, 2, 0),   # host 4 british
    (0, 0, 2, 0, 0, 0, 0, 1, 0, 0),   # host 5 canadian
    (0, 2, 2, 0, 0, 0, 0, 2, 0, 0),   # host 6 german
    (0, 2, 2, 0, 0, 0, 0, 2, 0, 0),   # host 7 dutch
)
SOURCE_SUB_VARIANT_WILDCARD = 10

# --- Host FF0 appearance table (0x00B2D440, stride 0xFF0) ---
# Row field layout verified against the 59-row native reader scan in
# analysis/porting_wave55_native_cmsf2.json#/appearance_native_key_reader_scan and the
# 24 captured host rows: +0x00 row id, +0x04 persistent key (serialized as a signed
# WORD by the reader), +0x08 body-name index, +0x0C/+0x4C/+0x8C/+0xCC/+0x10C asset
# strings, +0x148 zero on every captured row, +0x14C index into the 0x14-stride key
# window table. The selector result itself is this row index -- not the +0x14C value.
HOST_APPEARANCE_ROW_BASE = 0x00B2D440
HOST_APPEARANCE_ROW_STRIDE = 0xFF0
HOST_APPEARANCE_ROW_COUNT = 59          # 0x00B2D440..0x00B68094, reader-observed bound
HOST_APPEARANCE_ROW_END_EXCLUSIVE = 0x00B68094
HOST_APPEARANCE_ROW_ID_OFFSET = 0x00
HOST_APPEARANCE_KEY_OFFSET = 0x04
HOST_APPEARANCE_BODY_NAME_INDEX_OFFSET = 0x08
HOST_APPEARANCE_STRING_OFFSETS = (0x0C, 0x4C, 0x8C, 0xCC, 0x10C)
HOST_APPEARANCE_STRING_BYTES = 0x40
HOST_APPEARANCE_SLOT_OFFSET = 0x148
HOST_APPEARANCE_VARIANT_INDEX_OFFSET = 0x14C
HOST_APPEARANCE_KEY_SIGNED_WORD_MAX = 0x7FFF

# --- Host profile-definition table (0x00B6CE50, stride 0x3C4) ---
# FUN_0069D550 scans rows 0x00B6CE50..0x00B728B0 (24 rows) for the recursive
# fallback; the template's +0x08 profile index addresses a row with no bound check.
HOST_PROFILE_ROW_BASE = 0x00B6CE50
HOST_PROFILE_ROW_STRIDE = 0x3C4
HOST_PROFILE_ROW_COUNT = 24
HOST_PROFILE_ROW_END_EXCLUSIVE = 0x00B728B0
PRIVATE_PROFILE_ROW_MIN_INDEX = HOST_PROFILE_ROW_COUNT
# Union bases of the private rows appended after the captured native tables.
PRIVATE_PROFILE_UNION_BASE = HOST_PROFILE_ROW_COUNT
PRIVATE_APPEARANCE_UNION_BASE = HOST_APPEARANCE_ROW_COUNT

# Private appearance result codes: a pack-domain code the appearance layer resolves
# before it can reach the native consumer. It is NOT a native FF0 row index and is
# always > 0x3B, so it must never be handed to FUN_0069D470 unchanged.
PRIVATE_APPEARANCE_RESULT_CODE_BASE = 0x140


def _load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object at {path}")
    return value


def _load_any(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _project_root(root: Path) -> Path:
    root = root.resolve()
    if (root / "db").is_dir():
        return root
    if (root / "aio" / "db").is_dir():
        return root / "aio"
    raise ValueError(f"cannot find aio/db below {root}")


def _u32(raw: bytes, offset: int) -> int:
    return int.from_bytes(raw[offset:offset + 4], "little", signed=False)


def _raw_profile(row: dict[str, Any], index: str, label: str) -> bytes:
    try:
        raw = bytes(row["raw_bytes"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"{label} profile row {index} has invalid raw_bytes") from exc
    if len(raw) != ROW_BYTES:
        raise ValueError(f"{label} profile row {index} length is {len(raw)}, expected {ROW_BYTES}")
    return raw


def _wildcard_projection(value: int, *, source_wildcard: int, host_wildcard: int,
                         weight: int, source_offset: int, host_offset: int) -> dict[str, Any]:
    if source_wildcard == 0 and value == 0:
        target_value = 0
        status = "ZERO_WILDCARD_PRESERVED"
    elif value == source_wildcard:
        target_value = host_wildcard
        status = "WILDCARD_SEMANTICS_TRANSLATED"
    else:
        target_value = None
        status = "SOURCE_PREDICATE_VALUE_UNMAPPED"
    return {
        "source_record_offset_bytes": source_offset,
        "host_record_offset_bytes": host_offset,
        "width_bytes": 4,
        "source_value": value,
        "host_value": target_value,
        "exact_match_score_weight": weight,
        "status": status,
    }


def _decode_profile(profile_id: int, row_meta: dict[str, Any], *, base: int,
                    source_wildcards: tuple[int, int], host_wildcards: tuple[int, int]) -> dict[str, Any]:
    raw = _raw_profile(row_meta, str(profile_id), "CMBS")
    address = base + profile_id * ROW_BYTES
    selectors: list[dict[str, Any]] = []
    terminator_index: int | None = None
    for index in range(ENTRY_COUNT):
        offset = PREFIX_BYTES + index * ENTRY_BYTES
        result = _u32(raw, offset)
        if result == 0:
            terminator_index = index
            break
        first = _u32(raw, offset + 4)
        second = _u32(raw, offset + 8)
        fourth = _u32(raw, offset + 12)
        third = _u32(raw, offset + 16)
        selectors.append({
            "selector_index": index,
            "source_record_offset_bytes": offset,
            "source_address": f"0x{address + offset:08X}",
            "result_dword": {
                "source_value": result,
                "source_domain": ("CMBS FF0 appearance row index selected by the profile resolver; "
                                  "the runtime consumer FUN_006A6070 clamps a signed result > 0x14 to 0 "
                                  "(0x006A6144 CMP ESI,0x14 / CMOVG)"),
                "source_signed_clamp_limit": SOURCE_APPEARANCE_RESULT_LIMIT,
                "target_value": None,
                "target_domain": ("HOST_APPEARANCE_ROW_INDEX (native 0..58, or a pack private row) "
                                  "resolved by the profile-row emitter; the row's +0x14C field is a "
                                  "separate variant index and must not be stored here"),
                "status": "SOURCE_APPEARANCE_ROW_INDEX_UNMAPPED",
            },
            "predicates": {
                "first": _wildcard_projection(
                    first, source_wildcard=source_wildcards[0], host_wildcard=host_wildcards[0],
                    weight=SELECTOR_WEIGHTS["first"], source_offset=offset + 4, host_offset=offset + 4),
                "second": _wildcard_projection(
                    second, source_wildcard=source_wildcards[1], host_wildcard=host_wildcards[1],
                    weight=SELECTOR_WEIGHTS["second"], source_offset=offset + 8, host_offset=offset + 8),
                "third": _wildcard_projection(
                    third, source_wildcard=0, host_wildcard=0,
                    weight=SELECTOR_WEIGHTS["third"], source_offset=offset + 16, host_offset=offset + 16),
                "fourth": _wildcard_projection(
                    fourth, source_wildcard=0, host_wildcard=0,
                    weight=SELECTOR_WEIGHTS["fourth"], source_offset=offset + 12, host_offset=offset + 12),
            },
        })

    if terminator_index is None:
        raise ValueError(f"source profile {profile_id} has no zero result sentinel in {ENTRY_COUNT} entries")
    terminator_offset = PREFIX_BYTES + terminator_index * ENTRY_BYTES
    tail = raw[terminator_offset + ENTRY_BYTES:]
    return {
        "source_profile_definition_index": profile_id,
        "source_identity_domain": "CMBS profile_definition_index",
        "source_row_address": f"0x{address:08X}",
        "source_row_bytes": ROW_BYTES,
        "source_raw_hex": raw.hex(),
        "prefix": {
            "offset_bytes": 0,
            "width_bytes": 4,
            "raw_hex": raw[:4].hex(),
            "raw_u32": _u32(raw, 0),
            "semantics": "NOT_READ_BY_THE_REVIEWED_SELECTOR_RESOLVERS; otherwise unknown",
        },
        "selector_entry_count_limit": ENTRY_COUNT,
        "selector_entry_stride_bytes": ENTRY_BYTES,
        "active_selector_count": len(selectors),
        "zero_result_terminator_index": terminator_index,
        "entries_after_terminator": ENTRY_COUNT - terminator_index - 1,
        "nonzero_bytes_after_terminator": sum(byte != 0 for byte in tail),
        "selectors": selectors,
        "target_profile_definition_index": None,
        "target_profile_status": "UNMAPPED",
    }


def _function(capture: dict[str, Any], entry: str, program: str) -> dict[str, Any]:
    if capture.get("program") != program:
        raise ValueError(f"native capture program mismatch: expected {program}, got {capture.get('program')}")
    if capture.get("mode") != "existing-project-readonly-noanalysis":
        raise ValueError(f"native evidence for {program} is not marked existing-project read-only")
    fn = next((item for item in capture.get("functions", []) if item.get("entry") == entry), None)
    if fn is None or fn.get("status") != "captured" or fn.get("listing_truncated"):
        raise ValueError(f"missing complete native listing for {program} function {entry}")
    return fn


def _resolver_evidence(source_native: dict[str, Any], host_native: dict[str, Any]) -> dict[str, Any]:
    source = _function(source_native, "006a5460", "cmbs_unpacked.exe")
    source_caller = _function(source_native, "006a6070", "cmbs_unpacked.exe")
    source_definition = _function(source_native, "006a7410", "cmbs_unpacked.exe")
    source_instance_ctor = _function(source_native, "006a6330", "cmbs_unpacked.exe")
    source_ammo = _function(source_native, "005bcb40", "cmbs_unpacked.exe")
    source_unit_factory = _function(source_native, "0070b880", "cmbs_unpacked.exe")
    host = _function(host_native, "0069d550", "CM Shock Force 2.exe")
    host_wrapper = _function(host_native, "0069d470", "CM Shock Force 2.exe")
    host_caller = _function(host_native, "0069e4d0", "CM Shock Force 2.exe")

    def listing_text(fn: dict[str, Any]) -> str:
        return "\n".join(str(ins.get("text", "")) for ins in fn.get("listing", []))

    def require(fn: dict[str, Any], texts: tuple[str, ...], label: str) -> None:
        text = listing_text(fn)
        missing = [item for item in texts if item not in text]
        if missing:
            raise ValueError(f"{label} listing no longer matches the captured evidence: {missing}")

    source_text, host_text = listing_text(source), listing_text(host)
    source_required = ("CMP dword ptr [ECX + -0x8],0x0", "CMP EDX,0x3", "CMP EDX,0xa",
                       "ADD ECX,0x14", "CMP ESI,0x30", "CMP ESI,0xb63b44", "RET 0x28")
    host_required = ("CMP dword ptr [ECX + -0x8],0x0", "CMP EDX,0x8", "CMP EDX,0x10",
                     "ADD ECX,0x14", "CMP ESI,0x30", "CMP ESI,0xb728b0", "RET 0x28")
    if any(text not in source_text for text in source_required):
        raise ValueError("CMBS selector listing no longer matches the captured sentinel/wildcard/stride/limit evidence")
    if any(text not in host_text for text in host_required):
        raise ValueError("CMSF2 selector listing no longer matches the captured sentinel/wildcard/stride/limit evidence")

    # Call-site evidence. Each tuple is a listing substring that fixes one argument.
    require(source_caller,
            ("PUSH dword ptr [EDI + 0x4]", "PUSH dword ptr [EDI + 0x8]",
             "PUSH dword ptr [EDI + 0x24]", "CALL 0x005bcb40", "CALL 0x006a5460",
             "IMUL EDX,dword ptr [ESI*0x8 + 0xc41d1c],0x3c4"),
            "CMBS runtime consumer FUN_006A6070")
    require(source_definition,
            ("PUSH dword ptr [ESI + 0x330]", "PUSH dword ptr [ESI + 0x334]",
             "PUSH 0x0", "CMP EAX,0x14", "MOV dword ptr [ESI + 0x348],EAX",
             "IMUL ECX,dword ptr [EAX*0x8 + 0xc41d1c],0x3c4"),
            "CMBS definition-path caller FUN_006A7410")
    require(source_instance_ctor,
            ("MOV dword ptr [EDI + 0x330],EDX", "MOV dword ptr [EDI + 0x334],ESI",
             "IMUL EDX,dword ptr [EDI + 0x330],0x22c"),
            "CMBS instance constructor FUN_006A6330")
    require(source_ammo, ("CMP EDI,0x3e", "IMUL EDI,EDI,0x278"), "CMBS ammunition helper FUN_005BCB40")
    require(source_unit_factory, ("CALL 0x006a6070", "IMUL EDI,EDI,0x54"), "CMBS unit factory FUN_0070B880")
    require(host_wrapper, ("IMUL ECX,EDX,0xdc", "CMP EBP,0x3b"), "CMSF2 selector wrapper FUN_0069D470")
    require(host_caller,
            ("PUSH dword ptr [EDI + 0x4]", "PUSH dword ptr [EDI + 0x8]",
             "PUSH dword ptr [EDI + 0x24]", "IMUL ECX,dword ptr [ESI*0x8 + 0xc52d8c],0x3c4"),
            "CMSF2 runtime consumer FUN_0069E4D0")

    return {
        "schema": "aio.cmx2.personnel-profile-resolver-evidence.wave60.v1",
        "source_program": "cmbs_unpacked.exe",
        "source_selector_resolver": "FUN_006A5460",
        "source_selector_consumer": "FUN_006A6070",
        "host_program": "CM Shock Force 2.exe",
        "host_selector_resolver": "FUN_0069D550",
        "host_selector_wrapper": "FUN_0069D470",
        "host_selector_consumer": "FUN_0069E4D0",
        "source_listing_instruction_counts": {
            "006A5460": source.get("listing_instruction_count"),
            "006A6070": source_caller.get("listing_instruction_count"),
            "006A7410": source_definition.get("listing_instruction_count"),
            "006A6330": source_instance_ctor.get("listing_instruction_count"),
            "005BCB40": source_ammo.get("listing_instruction_count"),
            "0070B880": source_unit_factory.get("listing_instruction_count"),
        },
        "host_listing_instruction_counts": {
            "0069D550": host.get("listing_instruction_count"),
            "0069D470": host_wrapper.get("listing_instruction_count"),
            "0069E4D0": host_caller.get("listing_instruction_count"),
        },
        "row_layout": {
            "profile_prefix_bytes": PREFIX_BYTES,
            "selector_count_limit": ENTRY_COUNT,
            "selector_stride_bytes": ENTRY_BYTES,
            "selector_result_offset_within_row": 4,
            "selector_entry_offsets": {"result": 0, "first": 4, "second": 8, "fourth": 12, "third": 16},
            "zero_result_terminates": True,
            "return_value": "selected entry DWORD at profile row + 4 + selector_index*0x14",
        },
        "selection_priority": {
            "base_points_per_accepted_entry": SELECTOR_BASE_POINTS,
            "first_predicate_exact": 8,
            "second_predicate_exact": 4,
            "third_predicate_exact": 2,
            "fourth_predicate_exact": 1,
            "maximum_score": SELECTOR_BASE_POINTS + sum(SELECTOR_WEIGHTS.values()),
            "tie_behavior": "replace best only when score is strictly greater; earlier entry wins ties",
            "entry_limit": ENTRY_COUNT,
        },
        "wildcard_translation": {
            "first_predicate": {"source": 3, "host": 8, "row_offset_bytes": 8},
            "second_predicate": {"source": 10, "host": 16, "row_offset_bytes": 12},
            "third_and_fourth_predicates": {"source": 0, "host": 0,
                                            "semantics": "zero wildcard in both reviewed resolvers"},
        },
        "recursive_fallback": {
            "source_rows": f"0x{SOURCE_ROW_BASE:08X} + index*0x3C4, loop while row < 0x{SOURCE_FALLBACK_ROW_END_EXCLUSIVE:08X} "
                           f"({SOURCE_FALLBACK_ROW_LIMIT} rows)",
            "host_rows": f"0x{HOST_ROW_BASE:08X} + index*0x3C4, loop while row < 0x{HOST_FALLBACK_ROW_END_EXCLUSIVE:08X} "
                         f"({HOST_FALLBACK_ROW_LIMIT} rows)",
            "recursive_call": "FUN_006A5460 @ 0x006A554C",
            "argument_rewrite": ("row pointer replaced, the [EBP+0x24] argument slot zeroed, the four scoring "
                                 "inputs and the name-vector pointer forwarded unchanged"),
            "no_match_result": "the original row's selector entry 0 result DWORD is returned",
            "source_rows_differ_from_host": True,
        },
        "source_input_provenance": {
            "runtime_consumer_FUN_006A6070": {
                "selector_entry_address": "0x006A6138",
                "first": {"native_expression": "*(int *)(unit_instance + 0x04)",
                          "instruction": "0x006A6135 PUSH dword ptr [EDI + 0x4]"},
                "second": {"native_expression": "*(int *)(unit_instance + 0x08)",
                           "instruction": "0x006A6132 PUSH dword ptr [EDI + 0x8]"},
                "third": {"native_expression": "*(int *)(unit_instance + 0x24)",
                          "instruction": "0x006A612F PUSH dword ptr [EDI + 0x24]"},
                "fourth": {"native_expression": "FUN_005BCB40(*(weapon_definition_38_row + 0), *(unit_instance + 0x1C), *(unit_instance + 0x04), &out, 1)",
                           "instruction": "0x006A60F1 CALL 0x005BCB40, pushed at 0x006A612E"},
                "unit_instance_source": ("param_4 of FUN_0070B880; FUN_0070B880 is entered once per "
                                         "soldier slot 0..6 of one unit and forwards this object unchanged"),
            },
            "definition_caller_FUN_006A7410": {
                "selector_entry_address": "0x006A7E3C",
                "first": {"native_expression": "*(int *)(instance + 0x330)",
                          "instruction": "0x006A7E36 PUSH dword ptr [ESI + 0x330]"},
                "second": {"native_expression": "*(int *)(instance + 0x334)",
                           "instruction": "0x006A7E30 PUSH dword ptr [ESI + 0x334]"},
                "third": {"native_expression": "0 (literal)", "instruction": "0x006A7E2C PUSH 0x0"},
                "fourth": {"native_expression": "0 (literal)", "instruction": "0x006A7E2E PUSH 0x0"},
                "row": {"native_expression": "0x00B62870 + soldier_template[+0x08]*0x3C4",
                        "instruction": "0x006A7E03 IMUL ECX,dword ptr [EAX*0x8 + 0xc41d1c],0x3c4"},
                "result_store": {"native_expression": "instance + 0x348, clamped to 0 when signed result > 0x14",
                                 "instruction": "0x006A7E41..0x006A7E49"},
                "instance_field_writers": ("instance +0x330/+0x334 are written only by FUN_006A6330 "
                                           "@ 0x006A638C/0x006A6392 from unit-instance +0x04/+0x08; "
                                           "FUN_006A7410 itself never initialises them"),
            },
            "instance_constructor_FUN_006A6330": {
                "copy_in": "instance+0x32C=unit+0x00, instance+0x330=unit+0x04, instance+0x334=unit+0x08, "
                           "instance+0x338=unit+0x28, instance+0x339=unit+0x2C",
                "call_site": "0x006A625B (from FUN_006A6070)",
            },
            "fourth_input_helper_FUN_005BCB40": {
                "entry": "0x005BCB40",
                "early_out": "argument <= 0x3E returned unchanged (0x005BCB6B CMP EDI,0x3e)",
                "table": "0x00AE674C, 0x278-byte records, at most 0x0D candidates",
                "selection": ("scored by penetration/armour at the requested range and filtered by the "
                              "availability tag list and by the unit selector value; a randomised weighted "
                              "draw when the fifth argument is non-zero"),
                "unit_selector_matches_wildcard": "selector value 3 accepts every availability list",
            },
            "unresolved": [
                "semantic identity of unit-instance +0x04/+0x08/+0x24; their writers are outside the reviewed chain",
                "value domain of the first and second inputs; only the wildcard values 3 and 10 are proven",
            ],
        },
        "third_predicate_name_pool": {
            "source_base": f"0x{SOURCE_NAME_POOL_BASE:08X}",
            "host_base": f"0x{HOST_NAME_POOL_BASE:08X}",
            "stride_bytes": NAME_POOL_STRIDE_BYTES,
            "instruction": "0x006A5590 IMUL EAX,dword ptr [EBX + EAX*0x4 + 0x14],0x5c",
            "semantics": ("on a matched entry with the ninth argument non-zero the resolver appends the C string "
                          "at pool_base + third_predicate*0x5C to that vector; the same expression exists in the host"),
        },
        "definition_appearance_key_path": {
            "branch": "FUN_006A7410 data version >= 0x3A @ 0x006A7C87",
            "physical_row_base": f"0x{SOURCE_APPEARANCE_TABLE_BASE:08X}",
            "key_field_offset_bytes": SOURCE_APPEARANCE_KEY_OFFSET,
            "stride_bytes": SOURCE_APPEARANCE_TABLE_STRIDE,
            "search_limit_records": SOURCE_APPEARANCE_ROW_LIMIT,
            "reader_end_key_address": f"0x{SOURCE_APPEARANCE_KEY_END:08X}",
            "end_derivation": "0x00B681C0 + 20*0xFF0 + 4; the loop compares the key-field address",
            "match_index_clamp": "0x006A7CCF CMP ECX,0x14; CMOVGE ECX,1 (match, not selector result)",
            "no_match_fallback_index": 1,
            "selector_path_result_clamp": ("0x006A7E41..0x006A7E49 CMP EAX,0x14; CMOVG EAX,0; "
                                           "the selector path uses the result directly as a row index"),
            "captured_identity_keys": f"0..{SOURCE_APPEARANCE_KEY_IDENTITY_LIMIT} (physical rows 0..19)",
        },
        "host_appearance_key_path": {
            "reader_function": "FUN_0069F860 @ 0x0069FD/0x0069FF",
            "physical_row_base": f"0x{HOST_APPEARANCE_ROW_BASE:08X}",
            "key_field_offset_bytes": HOST_APPEARANCE_KEY_OFFSET,
            "stride_bytes": HOST_APPEARANCE_ROW_STRIDE,
            "physical_row_count": HOST_APPEARANCE_ROW_COUNT,
            "reader_end_key_address": f"0x{HOST_APPEARANCE_KEY_END:08X}",
            "end_derivation": "0x00B2D440 + 59*0xFF0 + 4; NOT a 59-row capacity claim from a raw difference",
            "match_index_clamp": "0x006A011F CMP ECX,0x3B; CMOVGE ECX,1",
            "no_match_fallback_index": 1,
            "key_index_separation": {
                "identity_domain": "key at prefix+4 is compared; the match index is returned and stored at instance+0x348",
                "non_identity_rows": {"44": 58, "45": 44, "58": 54},
                "capture_ref": "analysis/porting_wave55_native_cmsf2.json#/appearance_native_key_reader_scan",
                "note": ("native rows do not use key == row index; a private row may allocate a unique key, "
                         "but key and index stay separate fields"),
            },
            "row_consumers": {
                "row_pointer": "0x006A0970 IMUL ECX,[instance+0x348],0xFF0; ADD ECX,0xB2D440; CALL 0x0069DC80",
                "body_name_index": "row+0x08 -> 0x00B686C4 + index*0x44 (FUN_0069DC80)",
                "variant_field": ("0x0069E5B2 MOV EAX,[row+0x00B2D58C] reads +0x14C of the row selected by "
                                  "the wrapper result and forwards it to FUN_0069E780"),
            },
            "selector_row_path": {
                "profile_row": "0x006A024F IMUL ECX,[template+8 @ 0xC52D8C],0x3C4; ADD ECX,0xB6CE50",
                "call": "0x006A028B CALL 0x0069D470 (wrapper), result stored at instance+0x348",
                "wrapper_threshold": ("0x0069D4A1 CMP EBP,0x3B; JLE 0x0069D537 returns the result; "
                                      "results >0x3B scan 0x00B68090 stride 0xDC and return 0 when no key matches"),
                "private_code_translation": ("private result codes 0x140+k must be translated to the private "
                                             "appearance union row before 0x0069D4A1 or after the wrapper; "
                                             "the 0x3B literal and native date keys 60..62 stay unchanged"),
            },
        },
        "identity_limit": "appearance/result DWORD and non-wildcard predicate values have no cross-title mapping here",
        "host_selector_difference": {
            "direct_resolver": "FUN_0069D550 reproduces the same weighted four-predicate loop and 0x30-entry limit",
            "wildcards": "first 8 and second 16 in CMSF2 versus 3 and 10 in CMBS",
            "fallback_rows": f"CMSF2 scans {HOST_FALLBACK_ROW_LIMIT} rows (0x00B6CE50..0x00B728B0); CMBS scans "
                             f"{SOURCE_FALLBACK_ROW_LIMIT} (0x00B62870..0x00B63B44)",
            "name_pool": "same 0x5C-stride pool mechanism at 0x00B8C84C",
            "wrapper": ("FUN_0069D470 remaps a result above 0x3B through a host-local 0xDC-stride table using two "
                        "date/range arguments; the source resolver has no such stage"),
            "host_caller": "FUN_0069E4D0 passes host info +0x04/+0x08/+0x24 and the host FUN_005B6980 return",
            "input_abi_isomorphic": True,
            "value_domains_isomorphic": False,
        },
    }


def _native_source_fallback_profiles(source_native: dict[str, Any], source_rows: dict[str, Any],
                                     base: int) -> list[dict[str, Any]]:
    """Decode the bounded source profile row window with the shared resolver.

    ``source_profile_rows`` is the one resolver the closure catalog also uses,
    so the compiler and the source catalog cannot disagree about which source
    profile rows are captured.  Its byte-equality check on every overlapping
    index keeps this function's historical disagreement failure.
    """
    try:
        from source_profile_rows import merge_profile_rows, native_profile_window
    except ModuleNotFoundError:
        from tools.source_profile_rows import merge_profile_rows, native_profile_window
    window = native_profile_window(source_native, base=base, row_bytes=ROW_BYTES,
                                   label="CMBS")
    merged = merge_profile_rows(
        source_rows, window, base=base, row_bytes=ROW_BYTES,
        capture_ref="CMBS referenced-row capture",
        native_ref="analysis/porting_wave55_native_cmbs.json#"
                   "source_profile_definition_fallback_rows",
        label="CMBS")
    result: list[dict[str, Any]] = []
    for index in range(len(window["entries"])):
        raw = bytes(merged[str(index)]["raw_bytes"])
        result.append(_decode_profile(index, {"raw_bytes": list(raw)}, base=base,
                                      source_wildcards=(SELECTOR_WILDCARDS["first"], SELECTOR_WILDCARDS["second"]),
                                      host_wildcards=(HOST_SELECTOR_WILDCARDS["first"], HOST_SELECTOR_WILDCARDS["second"])))
    return result


def _template_profile_references(native_capture: dict[str, Any], *, program: str) -> dict[int, int]:
    """Count profile indices read from complete captured native template windows."""
    # Reuse the consumer-relative field offset; the indexed window starts at
    # the template payload, so ROW_FIELDS applies directly to indexed_window_hex.
    try:
        from tools.convert_cmbs_soldier_template import ROW_FIELDS
    except ModuleNotFoundError:
        from convert_cmbs_soldier_template import ROW_FIELDS

    if native_capture.get("program") != program:
        raise ValueError(f"native template reader capture program mismatch for {program}")
    scan = native_capture.get("native_template_wirekey_reader_scan")
    if not isinstance(scan, dict):
        raise ValueError(f"{program} native template reader scan is missing")
    if (int(scan.get("row_stride_bytes", -1)) != 0x18
            or int(scan.get("indexed_window_read_bytes", -1)) != 0x18):
        raise ValueError(f"{program} template reader scan is not a complete 0x18 indexed window")
    entries = scan.get("entries", [])
    if len(entries) != int(scan.get("reader_scan_entry_count", -1)):
        raise ValueError(f"{program} template reader scan count differs from captured entries")
    expected_bases = {
        "cmbs_unpacked.exe": 0x00C41D14,
        "CM Shock Force 2.exe": 0x00C52D84,
    }
    if program not in expected_bases:
        raise ValueError(f"unsupported native template reader program: {program}")
    base = int(scan.get("base", "0"), 16)
    expected_base = expected_bases[program]
    if base != expected_base:
        raise ValueError(f"{program} template reader scan has unexpected native base")
    counts: dict[int, int] = {}
    field_offset = ROW_FIELDS["profile_definition_index"]
    for native_index, row in enumerate(entries):
        if not isinstance(row, dict) or int(row.get("native_index", -1)) != native_index:
            raise ValueError(f"{program} template reader indices are not contiguous")
        expected_address = base + native_index * 0x18
        if int(row.get("row_address", "0"), 16) != expected_address:
            raise ValueError(f"{program} template reader address is not contiguous at index {native_index}")
        window = bytes.fromhex(row.get("indexed_window_hex", ""))
        if len(window) != 0x18:
            raise ValueError(f"{program} template reader window {native_index} is not 0x18 bytes")
        profile_index = _u32(window, field_offset)
        counts[profile_index] = counts.get(profile_index, 0) + 1
    return counts


def _host_profile_reference_coverage(host_native: dict[str, Any], host_rows: dict[str, Any],
                                     host_base: int, bundle: dict[str, Any] | None,
                                     bundle_ref: str | None) -> dict[str, Any]:
    program = "CM Shock Force 2.exe"
    counts = _template_profile_references(host_native, program=program)
    referenced = set(counts)
    captured: dict[int, dict[str, Any]] = {}
    for raw_index, row in host_rows.items():
        index = int(raw_index)
        raw = _raw_profile(row, str(index), "CMSF2")
        captured[index] = {
            "profile_definition_index": index,
            "address": f"0x{host_base + index * ROW_BYTES:08X}",
            "read_length_bytes": ROW_BYTES,
            "raw_hex": raw.hex(),
            "capture_ref": f"db/derived/infantry/cmsf2_reachable_wave3.json#/memory_layout/profile_definition_rows/referenced_rows/{index}",
        }

    if bundle is not None:
        if (bundle.get("schema") != "aio.cmx2.template-referenced-profile-exact-reads.v1"
                or bundle.get("program") != program
                or bundle.get("capture_stage") != "static_image_not_runtime_normalized"
                or int(bundle.get("profile_base", "0"), 16) != host_base
                or int(bundle.get("profile_stride_bytes", -1)) != ROW_BYTES
                or int(bundle.get("template_profile_field_offset", -1)) != 8):
            raise ValueError("host template-referenced profile read bundle has incompatible identity or geometry")
        seen: set[int] = set()
        for position, row in enumerate(bundle.get("rows", [])):
            index = row.get("profile_definition_index") if isinstance(row, dict) else None
            if type(index) is not int or index not in referenced:
                raise ValueError(f"host profile bundle row {position} is not a referenced profile index")
            if index in seen or index in captured:
                raise ValueError(f"host profile bundle duplicates an already captured index {index}")
            if (row.get("schema") != "native-evidence-task-result-v1"
                    or row.get("kind") != "exact_read"
                    or row.get("program") != program
                    or row.get("status") != "captured"
                    or row.get("completeness") != "complete"
                    or row.get("read_status") != "complete"
                    or row.get("capture_stage") != "static_image_not_runtime_normalized"
                    or int(row.get("read_length_bytes", -1)) != ROW_BYTES
                    or int(row.get("bytes_read", -1)) != ROW_BYTES):
                raise ValueError(f"host profile bundle row {index} is not a complete static exact read")
            expected_address = host_base + index * ROW_BYTES
            if int(row.get("address", "0"), 16) != expected_address:
                raise ValueError(f"host profile bundle row {index} address differs from base + index*0x3C4")
            raw = bytes.fromhex(row.get("raw_hex", ""))
            if len(raw) != ROW_BYTES:
                raise ValueError(f"host profile bundle row {index} raw_hex is not 0x3C4 bytes")
            captured[index] = {
                "profile_definition_index": index,
                "address": f"0x{expected_address:08X}",
                "read_length_bytes": ROW_BYTES,
                "raw_hex": raw.hex(),
                "capture_ref": f"{bundle_ref}#/rows/{position}" if bundle_ref else f"rows/{position}",
            }
            seen.add(index)

    missing = sorted(referenced - set(captured))
    return {
        "program": program,
        "template_reader_capture_ref": "analysis/porting_wave55_native_cmsf2.json#/native_template_wirekey_reader_scan",
        "template_profile_field_offset_bytes": 8,
        "template_reader_entry_count": sum(counts.values()),
        "template_referenced_profile_indices": [
            {"profile_definition_index": index, "template_reference_count": counts[index]}
            for index in sorted(referenced)
        ],
        "captured_profile_rows": [captured[index] for index in sorted(referenced & set(captured))],
        "missing_template_referenced_profile_indices": missing,
        "coverage_complete_for_captured_template_windows": not missing,
        "identity_mapping_assigned": False,
        "scope_note": "Coverage applies only to profile indices read by the captured template windows; same-index values are not cross-title mappings and this is not a table-capacity claim.",
    }


def _selector_candidates(profile: dict[str, Any], inputs: dict[str, int]) -> list[dict[str, Any]]:
    """Enumerate the entries the native loop accepts for these inputs.

    Walk order, accept test and score are reproduced per entry, in native selector
    index order.  FUN_006A5460 scores an entry as
    ``1 + 8*(first exact) + 4*(second exact) + 2*(third exact) + 1*(fourth exact)``
    (0x006A54C2..0x006A550B) and only replaces the best entry on a strictly
    greater score (0x006A5502), so the first entry of the maximum-score run wins.
    """
    candidates: list[dict[str, Any]] = []
    for selector in profile["selectors"]:
        predicates = selector["predicates"]
        matched: dict[str, str] = {}
        rejected = False
        for field in SELECTOR_FIELDS:
            value = predicates[field]["source_value"]
            expected = inputs[field]
            if value == expected:
                matched[field] = "exact"
            elif value != SELECTOR_WILDCARDS[field]:
                rejected = True
                break
            else:
                matched[field] = "wildcard"
        if rejected:
            continue
        score = SELECTOR_BASE_POINTS + sum(
            SELECTOR_WEIGHTS[field] for field in SELECTOR_FIELDS if matched[field] == "exact")
        candidates.append({
            "selector_index": selector["selector_index"],
            "result_id": selector["result_dword"]["source_value"],
            "score": score,
            "matched_predicates": matched,
            "source_selector_entry_address": selector["source_address"],
            "conditions": [
                {"field": field,
                 "predicate_value": predicates[field]["source_value"],
                 "kind": matched[field],
                 "satisfied_input_value": inputs[field],
                 "wildcard_value": SELECTOR_WILDCARDS[field]}
                for field in SELECTOR_FIELDS],
        })
    return candidates


def _score_source_selector(profile: dict[str, Any], inputs: dict[str, int]) -> dict[str, Any] | None:
    candidates = _selector_candidates(profile, inputs)
    if not candidates:
        return None
    best = max(candidates, key=lambda candidate: candidate["score"])
    return {
        "selector_index": best["selector_index"],
        "result_id": best["result_id"],
        "score": best["score"],
        "matched_predicates": best["matched_predicates"],
        "source_selector_entry_address": best["source_selector_entry_address"],
        "candidate_count": len(candidates),
        "candidates": candidates,
    }


def _selector_inputs(values: dict[str, Any]) -> dict[str, int]:
    fields = ("first", "second", "third", "fourth")
    if not isinstance(values, dict) or set(values) != set(fields):
        raise ValueError("selector_inputs must contain exactly first, second, third, and fourth DWORD values")
    parsed: dict[str, int] = {}
    for field in fields:
        value = values[field]
        if type(value) is not int or not 0 <= value <= 0xFFFFFFFF:
            raise ValueError(f"selector input {field} must be an unsigned 32-bit integer")
        parsed[field] = value
    return parsed


def choose_source_profile_result(projection: dict[str, Any], *, source_profile_definition_index: int,
                                 selector_inputs: dict[str, Any]) -> dict[str, Any]:
    """Apply the captured CMBS four-DWORD chooser and bounded recursive row fallback."""
    if type(source_profile_definition_index) is not int or source_profile_definition_index < 0:
        raise ValueError("source_profile_definition_index must be a non-negative integer")
    inputs = _selector_inputs(selector_inputs)
    rows = projection.get("source_fallback_profiles")
    if not isinstance(rows, list) or {row.get("source_profile_definition_index") for row in rows} != set(
            range(SOURCE_FALLBACK_ROW_LIMIT)):
        raise ValueError(
            f"projection must include the exact native CMBS fallback rows 0..{SOURCE_FALLBACK_ROW_LIMIT - 1}")
    by_index = {row["source_profile_definition_index"]: row for row in rows}
    original = by_index.get(source_profile_definition_index)
    if original is None:
        raise ValueError(f"source profile row {source_profile_definition_index} is outside the captured rows 0..4")

    match = _score_source_selector(original, inputs)
    path = "DIRECT_PROFILE_ROW_MATCH"
    selected_row = original
    if match is None:
        match = None
        for index in range(SOURCE_FALLBACK_ROW_LIMIT):
            candidate = _score_source_selector(by_index[index], inputs)
            if candidate is not None:
                match = candidate
                selected_row = by_index[index]
                path = "NATIVE_RECURSIVE_PROFILE_ROW_FALLBACK"
                break
    if match is None:
        original_raw = bytes.fromhex(original["source_raw_hex"])
        match = {"selector_index": 0,
                 "result_id": _u32(original_raw, PREFIX_BYTES),
                 "score": None,
                 "source_selector_entry_address": f"0x{int(original['source_row_address'], 16) + PREFIX_BYTES:08X}",
                 "matched_predicates": None,
                 "candidate_count": 0,
                 "candidates": []}
        path = "NATIVE_UNMATCHED_ENTRY0_DEFAULT"
    candidates = match.get("candidates") or []
    return {
        "source_identity_domain": "CMBS profile_definition_index",
        "requested_source_profile_definition_index": source_profile_definition_index,
        "selected_source_profile_definition_index": selected_row["source_profile_definition_index"],
        "selector_inputs": inputs,
        "selection_path": path,
        "selected_selector_index": match["selector_index"],
        "selected_source_appearance_result_id": match["result_id"],
        "selected_selector_score": match["score"],
        "selected_selector_entry_address": match["source_selector_entry_address"],
        "selected_matched_predicates": match.get("matched_predicates"),
        "selected_candidate_count": match.get("candidate_count", 0),
        "selected_conditions": next(
            (candidate["conditions"] for candidate in candidates
             if candidate["selector_index"] == match["selector_index"]), None),
        "candidates": candidates,
        "native_no_matching_selector": path == "NATIVE_UNMATCHED_ENTRY0_DEFAULT",
        "entry0_default_used": path == "NATIVE_UNMATCHED_ENTRY0_DEFAULT",
        "selector_entry_limit": ENTRY_COUNT,
        "fallback_row_limit": SOURCE_FALLBACK_ROW_LIMIT,
        "target_profile_id": None,
        "runtime_ready": False,
    }


def selector_inputs_for_definition_instance(*, instance_selector_first: Any,
                                           instance_selector_second: Any) -> dict[str, int]:
    """Four inputs used by the reviewed definition-time resolver call site.

    FUN_006A7410 @ 0x006A7E3C passes ``[ESI+0x330]``, ``[ESI+0x334]`` and two literal
    zeros, so the third and fourth inputs are definition constants while the first two
    are instance state: the only writers of +0x330/+0x334 are FUN_006A6330 @
    0x006A638C/0x006A6392, which copy the unit-instance fields +0x04/+0x08. The values
    therefore have to be supplied explicitly and are never defaulted here.
    """
    values = {"first": instance_selector_first, "second": instance_selector_second,
              "third": 0, "fourth": 0}
    return _selector_inputs(values)


def selector_inputs_for_unit_instance(*, unit_instance_first: Any, unit_instance_second: Any,
                                      unit_instance_third: Any,
                                      ammo_selection_result: Any) -> dict[str, int]:
    """Four inputs used by the reviewed runtime consumer FUN_006A6070.

    ``0x006A6135/0x006A6132/0x006A612F`` push ``[EDI+0x4]``, ``[EDI+0x8]`` and
    ``[EDI+0x24]``; ``0x006A612E`` pushes the return of FUN_005BCB40 (the ammunition
    selection at ``0x006A60F1``).  The ammo pick is a stochastic selection inside the
    source, so it is an explicit input here rather than a synthesised value.
    """
    values = {"first": unit_instance_first, "second": unit_instance_second,
              "third": unit_instance_third, "fourth": ammo_selection_result}
    return _selector_inputs(values)


def _source_appearance_key_table(root: Path) -> dict[str, Any]:
    """Captured source reader key table (values read from the image, not row indices).

    ``db/derived/infantry/cmbs_personnel_appearance_wave63.json`` stores the 20 dwords
    observed at ``0x00B681C4 + i*0xFF0`` by the native scan. The values are validated
    for width and uniqueness; nothing here assumes ``key == row index``. (They happen
    to be 0..19 for CMBS; the CMSF2 table is permuted at rows 44/45/58, which is why
    the two domains stay separate.)
    """
    path = root / "db/derived/infantry/cmbs_personnel_appearance_wave63.json"
    values = None
    source = None
    if path.is_file():
        scan = _load(path).get("native_reader_key_scans") or {}
        candidate = scan.get("source_key_values_u32")
        if isinstance(candidate, list) and len(candidate) == SOURCE_APPEARANCE_ROW_LIMIT:
            values = candidate
            source = f"{path}#/native_reader_key_scans/source_key_values_u32"
    if values is None:
        raise ValueError(
            "missing captured source appearance key table "
            f"(expected {SOURCE_APPEARANCE_ROW_LIMIT} dwords in {path})")
    keys = []
    for value in values:
        if type(value) is not int or not 0 <= value <= 0xFFFF:
            raise ValueError("captured source appearance key must be an unsigned 16-bit integer")
        keys.append(value)
    if len(set(keys)) != len(keys):
        raise ValueError("captured source appearance keys are not unique")
    return {
        "keys": keys,
        "source": source,
        "row_limit": len(keys),
        "row_base": f"0x{SOURCE_APPEARANCE_TABLE_BASE:08X}",
        "key_offset_bytes": SOURCE_APPEARANCE_KEY_OFFSET,
        "end_key_address": f"0x{SOURCE_APPEARANCE_KEY_END:08X}",
    }


def source_appearance_result_from_unit_file_key(root: Path, *, key: Any) -> dict[str, Any]:
    """Map the source unit-file appearance key onto the 0xFF0-stride result table.

    FUN_006A7410 @ 0x006A7CAD..0x006A7D1C (data version >= 0x3A) reads a 16-bit value,
    compares it sign-extended against the dword key of each physical row
    (``0x00B681C4 + i*0xFF0``) and returns the matching row index, clamping a match
    index >= 0x14 to 1 and falling back to index 1 when nothing matches. The search
    range is the 20-row key table, whose end sentinel is the key address of row 20.

    The key is an identity domain; the returned ``source_appearance_result_id`` is the
    physical row index. Its +0x14C variant is recorded separately and is not a host
    appearance identity.
    """
    if type(key) is not int or not 0 <= key <= 0xFFFF:
        raise ValueError("unit-file appearance key must be an unsigned 16-bit integer")
    table = _source_appearance_key_table(root)
    keys = table["keys"]
    matches = [index for index, value in enumerate(keys) if value == key]
    if not matches:
        return {
            "status": "SOURCE_KEY_NOT_IN_CAPTURED_TABLE",
            "unit_file_appearance_key": key,
            "source_appearance_row_index": 1,
            "source_appearance_result_id": 1,
            "match_index_clamped": True,
            "reason": ("native no-match fallback returns index 1 (0x006A7D0x stores 1); "
                       "this is a native fallback, not an identity mapping"),
            "key_table": table["source"],
        }
    index = matches[0]
    clamp_applied = index >= SOURCE_APPEARANCE_INDEX_CLAMP
    if clamp_applied:
        index = 1
    variant = (SOURCE_APPEARANCE_VARIANT_BY_ROW[index]
               if index < len(SOURCE_APPEARANCE_VARIANT_BY_ROW) else None)
    return {
        "status": "RESOLVED_BY_CAPTURED_KEY_TABLE",
        "unit_file_appearance_key": key,
        "source_appearance_row_index": index,
        "source_appearance_result_id": index,
        "matched_key_row_index_before_clamp": matches[0],
        "match_index_clamped": clamp_applied,
        "source_result_table_variant_index": variant,
        "table_record_address": (f"0x{SOURCE_APPEARANCE_TABLE_BASE + index * SOURCE_APPEARANCE_TABLE_STRIDE:08X}"),
        "key_field_address": (f"0x{SOURCE_APPEARANCE_TABLE_BASE + index * SOURCE_APPEARANCE_TABLE_STRIDE + SOURCE_APPEARANCE_KEY_OFFSET:08X}"),
        "variant_field_address": (f"0x{SOURCE_APPEARANCE_TABLE_BASE + index * SOURCE_APPEARANCE_TABLE_STRIDE + SOURCE_APPEARANCE_VARIANT_OFFSET:08X}"),
        "key_table": table["source"],
        "end_key_address": table["end_key_address"],
    }



def compile_private_profile_row(raw: bytes, *, source_profile_row_id: int,
                                appearance_targets: dict[int, dict[str, Any]],
                                source_country_scope: int | None = None,
                                required_results: Iterable[int] | None = None,
                                used_source_countries: Iterable[int] | None = None,
                                country_placement: dict[int, int] | None = None,
                                required_results_by_country: dict[int, Iterable[int]] | None = None
                                ) -> dict[str, Any]:
    """Compile one captured CMBS profile row into a host private-row payload.

    This is the single selector compilation used by the profile batch and
    ``allocate_private_d40_crew_rows.py``. It does four things the old producer
    did not do:

    * translates predicate values into the host selector domain: first wildcard 3 -> 8,
      second wildcard 10 -> 16, zero third/fourth wildcards preserved; a non-wildcard
      value is only written when its host identity is evidenced, never by number;
    * applies an explicit source-country scope. Entries whose first input is another
      source country are dropped and recorded, because host index 1/2 are syrian and
      host index 3 is a different "american" record. A wildcard country entry is kept
      and translated, not dropped;
    * validates the result dword's domain. A native result must be a host row index
      0..58; a private result must be 0x140+k and, when the target union index is
      known, must equal 59+k. A 0x45000000 tag is a load-time reference and is left
      pending rather than treated as a complete row;
    * when ``required_results`` is supplied (the source appearance results this
      root's referenced templates actually select), a scoped entry whose result has
      no usable target is dropped with the exact target status instead of blocking
      the whole row, because no referenced unit can select it. A *required* result
      keeps blocking, and a required result with no entry in the scoped row blocks
      with ``DEMANDED_RESULT_ABSENT_FROM_SCOPED_ROW``.

    ``appearance_targets`` maps source appearance result id -> a target accepted by
    :func:`normalize_appearance_target` (``{"kind": "native"|"private"|"blocked",
    "result_dword": int|None, "appearance_union_index": int|None, "status": str}``
    or the appearance artifact's identity form).

    When ``country_placement`` is supplied the row is compiled for every source
    country a referenced template actually uses (``used_source_countries``): each
    entry's first input is translated through that *declared host-slot placement*
    (0->0, 1->1, 2->3) and entries for countries no referenced template uses are
    dropped with an exact reason. ``required_results_by_country`` names the source
    result each (country, template) selection needs, so a demanded result is only
    satisfied by an entry of its own country (or a wildcard-country entry). This is
    a placement, not an identity: the source country's native record is never
    claimed to equal the host slot's record.
    """
    if len(raw) != PROFILE_ROW_BYTES:
        raise ValueError(f"source profile row {source_profile_row_id} is {len(raw)} bytes, "
                         f"expected {PROFILE_ROW_BYTES}")
    if type(source_profile_row_id) is not int or source_profile_row_id < 0:
        raise ValueError("source_profile_row_id must be a non-negative integer")
    source_index_limit = SOURCE_FIRST_INPUT_TABLE["source_index_limit"]
    if source_country_scope is not None:
        if (type(source_country_scope) is not int
                or not 0 <= source_country_scope < source_index_limit):
            raise ValueError("source_country_scope is outside the captured CMBS country table")
    required_set: set[int] | None = None
    if required_results is not None:
        required_set = set()
        for required in required_results:
            if type(required) is not int or not 0 < required <= 0xFFFFFFFF:
                raise ValueError("required_results entries must be positive 32-bit integers")
            required_set.add(required)
    placement_mode = country_placement is not None
    used_countries: set[int] = set()
    placement: dict[int, int] = {}
    required_by_country: dict[int, set[int]] = {}
    if placement_mode:
        if source_country_scope is not None:
            raise ValueError(
                "source_country_scope and country_placement are mutually exclusive: a "
                "multi-country row is compiled per referenced template country")
        if not isinstance(country_placement, dict) or not country_placement:
            raise ValueError("country_placement must be a non-empty mapping")
        host_limit = SOURCE_FIRST_INPUT_TABLE["host_index_limit"]
        for source_country, host_slot in country_placement.items():
            if (type(source_country) is not int
                    or not 0 <= source_country < source_index_limit):
                raise ValueError(
                    f"country_placement source {source_country!r} is outside the captured "
                    "CMBS country table")
            if type(host_slot) is not int or not 0 <= host_slot < host_limit:
                raise ValueError(
                    f"country_placement host {host_slot!r} is outside the recorded CMSF2 "
                    "purchase-slot table")
            placement[source_country] = host_slot
        if used_source_countries is None:
            raise ValueError("used_source_countries is required with country_placement")
        for country in used_source_countries:
            if type(country) is not int or country not in placement:
                raise ValueError(
                    f"used source country {country!r} has no declared host-slot placement")
            used_countries.add(country)
        if not used_countries:
            raise ValueError("used_source_countries must name at least one source country")
        if required_results_by_country is None:
            raise ValueError(
                "required_results_by_country is required with country_placement")
        for country, values in required_results_by_country.items():
            if type(country) is not int or country not in used_countries:
                raise ValueError(
                    f"required_results_by_country names country {country!r} outside the "
                    "used source countries")
            bucket: set[int] = set()
            for value in values:
                if type(value) is not int or not 0 < value <= 0xFFFFFFFF:
                    raise ValueError(
                        "required_results_by_country entries must be positive 32-bit "
                        "integers")
                bucket.add(value)
            required_by_country[country] = bucket
    normalized_targets: dict[int, dict[str, Any]] = {}
    for key, value in appearance_targets.items():
        try:
            source_result = int(key)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"appearance target key {key!r} is not an integer") from exc
        if not isinstance(value, dict):
            raise ValueError(f"appearance target {source_result} is not an object")
        normalized_targets[source_result] = normalize_appearance_target(value)

    source_entries: list[dict[str, Any]] = []
    terminator: int | None = None
    for index in range(PROFILE_SELECTOR_LIMIT):
        offset = PROFILE_SELECTOR_OFFSET + index * PROFILE_SELECTOR_STRIDE
        result = _u32(raw, offset)
        if result == 0:
            if any(raw[offset + PROFILE_SELECTOR_STRIDE:]):
                raise ValueError(f"source profile row {source_profile_row_id} has nonzero bytes "
                                 f"after the zero-result terminator at entry {index}")
            terminator = index
            break
        source_entries.append({
            "source_selector_index": index,
            "record_offset_bytes": offset,
            "source_result": result,
            "first": _u32(raw, offset + 4),
            "second": _u32(raw, offset + 8),
            "fourth": _u32(raw, offset + 12),
            "third": _u32(raw, offset + 16),
        })
    if terminator is None:
        raise ValueError(f"source profile row {source_profile_row_id} has no zero-result "
                         f"terminator in {PROFILE_SELECTOR_LIMIT} entries")

    translated: list[dict[str, Any]] = []
    dropped: list[dict[str, Any]] = []
    blocked: list[dict[str, Any]] = []
    pending: list[dict[str, Any]] = []
    not_referenced: list[dict[str, Any]] = []
    in_scope_results: set[int] = set()
    wildcard_results: set[int] = set()
    present_pairs: set[tuple[int, int]] = set()
    all_required_results = {
        result for results in required_by_country.values() for result in results}
    if placement_mode:
        for entry in source_entries:
            first = entry["first"]
            if (first != SELECTOR_WILDCARDS["first"]
                    and first in used_countries):
                present_pairs.add((first, entry["source_result"]))

    for entry in source_entries:
        first = entry["first"]
        if placement_mode:
            if first == SELECTOR_WILDCARDS["first"]:
                required = entry["source_result"] in all_required_results
            else:
                required = entry["source_result"] in required_by_country.get(first, set())
        else:
            required = required_set is None or entry["source_result"] in required_set
        if first == SELECTOR_WILDCARDS["first"]:
            first_target = HOST_SELECTOR_WILDCARDS["first"]
            first_status = "WILDCARD_SEMANTICS_TRANSLATED"
        elif type(first) is int and 0 <= first < source_index_limit:
            if placement_mode:
                if first not in used_countries:
                    dropped.append({
                        "source_selector_index": entry["source_selector_index"],
                        "source_appearance_result_id": entry["source_result"],
                        "first": first,
                        "reason": "SOURCE_COUNTRY_NOT_REFERENCED_BY_ANY_TEMPLATE",
                        "detail": (
                            "no referenced root template in this row is placed in source "
                            f"country {first}; used source countries are "
                            f"{sorted(used_countries)}"),
                    })
                    continue
                first_target = placement[first]
                first_status = "HOST_PURCHASE_SLOT_PLACEMENT"
            else:
                if source_country_scope is not None and first != source_country_scope:
                    dropped.append({
                        "source_selector_index": entry["source_selector_index"],
                        "source_appearance_result_id": entry["source_result"],
                        "first": first,
                        "reason": "FIRST_INPUT_OUTSIDE_DECLARED_SOURCE_COUNTRY_SCOPE",
                        "detail": ("source country descriptors 1/2 are russian/ukrainian; host 1/2 are "
                                   "syrian, so the entry is not carried into a scoped row"),
                    })
                    continue
                mapped = FIRST_INPUT_DESCRIPTOR_MAP.get(first)
                if mapped is None:
                    record = {
                        "source_selector_index": entry["source_selector_index"],
                        "source_appearance_result_id": entry["source_result"],
                        "first": first,
                        "reason": "FIRST_INPUT_NO_HOST_IDENTITY",
                        "detail": "no evidenced host record for this source country descriptor",
                    }
                    if required:
                        blocked.append(record)
                    else:
                        record["detail"] += (
                            "; no referenced root template in the declared country scope "
                            "selects this result, so the entry is not carried")
                        not_referenced.append(record)
                    continue
                first_target = mapped
                first_status = "DESCRIPTOR_INDEX_LITERAL_MATCH"
        else:
            record = {
                "source_selector_index": entry["source_selector_index"],
                "source_appearance_result_id": entry["source_result"],
                "first": first,
                "reason": "FIRST_INPUT_OUTSIDE_RECORDED_TABLE",
            }
            if required:
                blocked.append(record)
            else:
                not_referenced.append(record)
            continue

        second = entry["second"]
        if second == SELECTOR_WILDCARDS["second"]:
            second_target = HOST_SELECTOR_WILDCARDS["second"]
            second_status = "WILDCARD_SEMANTICS_TRANSLATED"
        else:
            record = {
                "source_selector_index": entry["source_selector_index"],
                "source_appearance_result_id": entry["source_result"],
                "second": second,
                "reason": "SECOND_INPUT_VALUE_OUTSIDE_PROVEN_WILDCARD_DOMAIN",
                "detail": "only the source wildcard 10 -> host 16 is evidenced",
            }
            if required:
                blocked.append(record)
            else:
                not_referenced.append(record)
            continue

        in_scope_results.add(entry["source_result"])
        third = entry["third"]
        fourth = entry["fourth"]
        third_target = third
        fourth_target = fourth
        third_status = ("ZERO_WILDCARD_PRESERVED" if third == 0
                        else "VALUE_PRESERVED_SAME_INT_COMPARISON_DOMAIN")
        fourth_status = ("ZERO_WILDCARD_PRESERVED" if fourth == 0
                         else "VALUE_PRESERVED_SAME_INT_COMPARISON_DOMAIN")

        target = normalized_targets.get(entry["source_result"])
        target_result = None
        target_kind = None
        target_union_index = None
        requires_translation = False
        if target is None or target.get("kind") == "blocked":
            reason = ((target or {}).get("status") if target is not None
                      else "APPEARANCE_TARGET_NOT_SUPPLIED")
            record = {
                "source_selector_index": entry["source_selector_index"],
                "source_appearance_result_id": entry["source_result"],
                "reason": reason,
                "blocking_fields": (target or {}).get("blocking_fields") or [],
            }
            if not required:
                record["detail"] = (
                    "no referenced root template in the declared country scope selects "
                    "this result, so the entry is not carried into the private row")
                not_referenced.append(record)
                continue
            blocked.append(record)
            continue
        value = target.get("result_dword")
        if target.get("kind") == "native":
            if type(value) is not int or not 0 <= value < HOST_APPEARANCE_ROW_COUNT:
                blocked.append({
                    "source_selector_index": entry["source_selector_index"],
                    "source_appearance_result_id": entry["source_result"],
                    "reason": "NATIVE_RESULT_NOT_A_HOST_APPEARANCE_ROW_INDEX",
                    "value": value,
                })
                continue
            target_kind = "native_index"
            target_result = value
        elif target.get("kind") == "private":
            if type(value) is not int:
                blocked.append({
                    "source_selector_index": entry["source_selector_index"],
                    "source_appearance_result_id": entry["source_result"],
                    "reason": "PRIVATE_APPEARANCE_ROW_NOT_BUILT",
                })
                continue
            if value & 0xFFFF0000 == PRIVATE_APPEARANCE_REFERENCE_BASE:
                target_kind = "private_reference_tag"
                target_result = value
                pending.append({
                    "source_selector_index": entry["source_selector_index"],
                    "source_appearance_result_id": entry["source_result"],
                    "reference_tag": value,
                    "reason": "LOAD_TIME_TAG_RESOLUTION_REQUIRED",
                })
                continue
            union_index = target.get("appearance_union_index",
                                     target.get("appearance_row_index"))
            if union_index is not None:
                if type(union_index) is not int or union_index < HOST_APPEARANCE_ROW_COUNT:
                    blocked.append({
                        "source_selector_index": entry["source_selector_index"],
                        "source_appearance_result_id": entry["source_result"],
                        "reason": "PRIVATE_APPEARANCE_UNION_INDEX_INVALID",
                        "value": union_index,
                    })
                    continue
                expected = PRIVATE_PROFILE_RESULT_BASE + (union_index - HOST_APPEARANCE_ROW_COUNT)
                if value != expected:
                    blocked.append({
                        "source_selector_index": entry["source_selector_index"],
                        "source_appearance_result_id": entry["source_result"],
                        "reason": "PRIVATE_RESULT_CODE_UNION_INDEX_MISMATCH",
                        "result_dword": value,
                        "appearance_union_index": union_index,
                        "expected_result_dword": expected,
                    })
                    continue
                target_union_index = union_index
            elif value < PRIVATE_PROFILE_RESULT_BASE:
                blocked.append({
                    "source_selector_index": entry["source_selector_index"],
                    "source_appearance_result_id": entry["source_result"],
                    "reason": "PRIVATE_RESULT_CODE_OUTSIDE_PRIVATE_DOMAIN",
                    "value": value,
                })
                continue
            target_kind = "private_union_index"
            target_result = value
            requires_translation = True
        else:
            raise ValueError(f"appearance target for source result {entry['source_result']} "
                             f"has unknown kind {target.get('kind')!r}")

        if placement_mode and first == SELECTOR_WILDCARDS["first"]:
            wildcard_results.add(entry["source_result"])
        translated.append({
            "selector_index": len(translated),
            "source_selector_index": entry["source_selector_index"],
            "source_appearance_result_id": entry["source_result"],
            "source_record_offset_bytes": entry["record_offset_bytes"],
            "target_result_dword": target_result,
            "target_result_kind": target_kind,
            "target_appearance_union_index": target_union_index,
            "requires_native_result_translation": requires_translation,
            "predicates": {
                "first": {"source": first, "target": first_target, "status": first_status},
                "second": {"source": second, "target": second_target, "status": second_status},
                "third": {"source": third, "target": third_target, "status": third_status},
                "fourth": {"source": fourth, "target": fourth_target, "status": fourth_status},
            },
            "status": "TRANSLATED",
        })

    unmet_required: list[int] = []
    unmet_by_country: dict[int, list[int]] = {}
    if placement_mode:
        for country in sorted(used_countries):
            missing = sorted(
                result for result in required_by_country.get(country, set())
                if (country, result) not in present_pairs
                and result not in wildcard_results)
            if not missing:
                continue
            unmet_by_country[country] = missing
            for required_result in missing:
                blocked.append({
                    "source_appearance_result_id": required_result,
                    "source_country_descriptor_index": country,
                    "reason": "DEMANDED_RESULT_ABSENT_FROM_SCOPED_ROW",
                    "detail": (
                        "a referenced template in source country "
                        f"{country} selects this source result, but the row has no "
                        "entry with that first input; the private row cannot serve "
                        "that template"),
                })
    elif required_set is not None:
        blocked_results = {
            entry.get("source_appearance_result_id") for entry in blocked}
        unmet_required = sorted(required_set - in_scope_results - blocked_results)
        for required_result in unmet_required:
            blocked.append({
                "source_appearance_result_id": required_result,
                "reason": "DEMANDED_RESULT_ABSENT_FROM_SCOPED_ROW",
                "detail": ("a referenced template selects this source result, but the row "
                           "has no entry for it inside the declared country scope; the "
                           "private row cannot serve that template"),
            })

    common = {
        "source_profile_row_id": source_profile_row_id,
        "source_selector_entry_count": len(source_entries),
        "translated_entries": translated,
        "dropped_entries": dropped,
        "not_referenced_entries": not_referenced,
        "required_results": (sorted(all_required_results) if placement_mode
                             else (sorted(required_set) if required_set is not None
                                   else None)),
        "demanded_results_absent": (unmet_required if not placement_mode
                                    else sorted(
                                        result for values in unmet_by_country.values()
                                        for result in values)),
        "selector_scope": _selector_scope(
            source_country_scope,
            used_source_countries=(sorted(used_countries) if placement_mode else None),
            country_placement=(placement if placement_mode else None)),
    }
    if placement_mode:
        common["required_results_by_country"] = {
            str(country): sorted(values)
            for country, values in sorted(required_by_country.items())}
        common["demanded_results_absent_by_country"] = {
            str(country): values
            for country, values in sorted(unmet_by_country.items())}

    if blocked:
        return {
            "status": "BLOCKED_UNRESOLVED_SELECTOR_RESULT",
            "payload": None,
            "payload_hex": None,
            "selector_entry_count": len(translated),
            "blocked_entries": blocked,
            "pending_entries": pending,
            **common,
        }
    if not translated:
        return {
            "status": "BLOCKED_NO_SELECTOR_ENTRIES_IN_DECLARED_SCOPE",
            "payload": None,
            "payload_hex": None,
            "selector_entry_count": 0,
            "blocked_entries": [],
            "pending_entries": [],
            **common,
        }
    if pending:
        return {
            "status": "ALLOCATED_PENDING_APPEARANCE_ROWS",
            "payload": None,
            "payload_hex": None,
            "selector_entry_count": len(translated),
            "blocked_entries": [],
            "pending_entries": pending,
            **common,
        }

    payload = bytearray(raw)
    payload[PROFILE_SELECTOR_OFFSET:] = bytes(PROFILE_ROW_BYTES - PROFILE_SELECTOR_OFFSET)
    for entry in translated:
        offset = PROFILE_SELECTOR_OFFSET + entry["selector_index"] * PROFILE_SELECTOR_STRIDE
        struct.pack_into(
            "<IIIII", payload, offset,
            entry["target_result_dword"],
            entry["predicates"]["first"]["target"],
            entry["predicates"]["second"]["target"],
            entry["predicates"]["fourth"]["target"],
            entry["predicates"]["third"]["target"],
        )
    return {
        "status": "ALLOCATED_COMPLETE_PROFILE_ROW",
        "payload": bytes(payload),
        "payload_hex": bytes(payload).hex(),
        "selector_entry_count": len(translated),
        "blocked_entries": [],
        "pending_entries": [],
        **common,
    }


def _selector_scope(source_country_scope: int | None, *,
                    used_source_countries: list[int] | None = None,
                    country_placement: dict[int, int] | None = None
                    ) -> dict[str, Any]:
    if country_placement is not None:
        countries = list(used_source_countries or [])
        return {
            "source_country_descriptor_index": (countries[0]
                                                if len(countries) == 1 else None),
            "source_country_descriptor_indices": countries,
            "host_slot_placement": {str(key): value
                                    for key, value in sorted(country_placement.items())},
            "basis": (
                "per referenced template: its source country comes from the real source "
                "purchase/ownership context; the row carries every entry of a country a "
                "referenced template uses, translated through the pack's declared host-slot "
                "placement. Entries of countries no referenced template uses are dropped "
                "and recorded"),
            "placement_basis": HOST_NATION_PLACEMENT_BASIS,
            "wildcard_translation": {
                "first": {"source": SELECTOR_WILDCARDS["first"],
                          "host": HOST_SELECTOR_WILDCARDS["first"]},
                "second": {"source": SELECTOR_WILDCARDS["second"],
                           "host": HOST_SELECTOR_WILDCARDS["second"]},
                "third": {"source": 0, "host": 0},
                "fourth": {"source": 0, "host": 0},
            },
            "host_literal_matches": {str(key): value
                                     for key, value in FIRST_INPUT_DESCRIPTOR_MAP.items()},
            "not_identity": (
                "the host-slot placement is not a country identity: host slot 1 is the "
                "syrian native record and host slot 3 the USMC american record; the "
                "private appearance result is keyed by the source result id, so no "
                "syrian/american native appearance is borrowed"),
        }
    return {
        "source_country_descriptor_index": source_country_scope,
        "basis": ("explicit root/source context; entries outside this source country are dropped, "
                  "wildcard-country entries are translated"),
        "wildcard_translation": {
            "first": {"source": SELECTOR_WILDCARDS["first"],
                      "host": HOST_SELECTOR_WILDCARDS["first"]},
            "second": {"source": SELECTOR_WILDCARDS["second"],
                       "host": HOST_SELECTOR_WILDCARDS["second"]},
            "third": {"source": 0, "host": 0},
            "fourth": {"source": 0, "host": 0},
        },
        "host_literal_matches": {str(key): value for key, value in FIRST_INPUT_DESCRIPTOR_MAP.items()},
        "not_identity": ("source 1/2 (russian/ukrainian) are never mapped onto host 1/2 (syrian); "
                         "host 3 also reads 'american' but is a different record"),
    }


def translate_first_input_descriptor(value: Any) -> dict[str, Any]:
    """Translate the first selector input (country-descriptor index) to the host domain.

    The first input is a scenario unit-definition dword: FUN_0072EFB0 copies record
    dword 4 into the struct it hands to FUN_006DD190/FUN_0070B880, whose +0x04 is
    pushed at 0x0070B8C8 and read again by FUN_006A6070 at 0x006A6135. That value
    indexes the 0x22C-stride country table (consumer name subview
    ``0x00C4EA24 + first*0x22C`` at 0x006A6146; adjective column
    ``0x00C4EA0C + first*0x22C`` in FUN_006A8640). CMSF2 mirrors the shape at
    ``0x00C61E84 + first*0x304`` / ``0x00C61E6C + first*0x304``.

    Identity is only accepted when the *record* evidence agrees, not when the
    adjective literal happens to repeat: host index 3 also carries "american" but its
    record diverges from source record 0 at +0x18 (a 0x18-byte common prefix vs the
    0x90-byte prefix shared by source 0 and host 0), and its 0x24-stride sub-entry
    table differs from source record 0's at four entries. Source 1/2 (russian,
    ukrainian) have no host record at all; host 1/2 are "syrian" with different
    contents and are never substituted.
    """
    if type(value) is not int or not 0 <= value <= 0xFFFFFFFF:
        raise ValueError("first selector input must be an unsigned 32-bit integer")
    limit = SOURCE_FIRST_INPUT_TABLE["source_index_limit"]
    host_limit = SOURCE_FIRST_INPUT_TABLE["host_index_limit"]
    record = {
        "input_field": "first",
        "input_domain": "CMBS scenario unit-definition country descriptor index",
        "native_producer": ("FUN_0072EFB0 copies scenario unit-definition record dword 4 into the "
                            "struct passed to FUN_006DD190/FUN_0070B880; FUN_0070B880 reads +0x04"),
        "source_value": value,
        "source_table": ("0x00C4EA24 + value*0x22C consumer subview; adjective column "
                         "0x00C4EA0C + value*0x22C (FUN_006A8640)"),
        "host_table": ("0x00C61E84 + value*0x304 consumer subview; adjective column "
                       "0x00C61E6C + value*0x304 (FUN_0069E780 copies +0x330)"),
        "source_adjective": (SOURCE_FIRST_INPUT_ADJECTIVES[value]
                             if value < len(SOURCE_FIRST_INPUT_ADJECTIVES) else None),
        "host_adjective": (HOST_FIRST_INPUT_ADJECTIVES[value]
                           if value < len(HOST_FIRST_INPUT_ADJECTIVES) else None),
        "host_value": None,
        "status": None,
        "reason": None,
    }
    if value >= limit:
        record["status"] = "SOURCE_DESCRIPTOR_INDEX_OUTSIDE_RECORDED_TABLE"
        record["reason"] = (f"no recorded CMBS country descriptor at index {value}; "
                            "identity not established, value not forwarded")
        return record
    if value in FIRST_INPUT_DESCRIPTOR_MAP:
        record["host_value"] = FIRST_INPUT_DESCRIPTOR_MAP[value]
        record["status"] = "DESCRIPTOR_IDENTITY_TRANSLATED"
        record["reason"] = ("same native adjective literal and a 0x90-byte identical record prefix; "
                            "host index 3 repeats the literal but is not this record")
        record["record_prefix_common_bytes"] = 0x90
        record["competing_host_index_with_same_literal"] = 3
        record["competing_host_index_status"] = (
            "NOT_IDENTITY: 0x18-byte common prefix only and a different sub-entry table")
        return record
    record["status"] = "DESCRIPTOR_WITHOUT_HOST_IDENTITY"
    record["reason"] = (f"CMBS adjective '{record['source_adjective']}' has no record in the "
                        "captured CMSF2 table; host 1/2 are syrian and host 3 is a different "
                        "american record, so no same-index or reindexed host value is assigned")
    return record


def normalize_source_sub_variant(country_index: Any, sub_variant_index: Any) -> dict[str, Any]:
    """Reproduce FUN_0072EFB0's sub-entry normalization for the second selector input.

    ``0x0072F1xx: MOV local_50, [param_1 + 0x14]`` takes the scenario unit-definition
    dword 5, then
    ``if ([0x00C4EA54 + local_50*0x24 + local_54*0x22C] < 2)`` advances to the first
    sub-entry (stride 0x24, at most 10) whose first dword is >= 2. ``local_54`` is the
    same country index the first selector input carries, so the scan never crosses
    country records. A caller-supplied value of 10 is the selector wildcard and is
    passed through untouched, exactly as the native code would.
    """
    if type(country_index) is not int or not 0 <= country_index < len(SOURCE_COUNTRY_SUBENTRY_FIRST_DWORD):
        raise ValueError("country descriptor index is outside the captured CMBS country table")
    if type(sub_variant_index) is not int or not 0 <= sub_variant_index <= 0xF:
        raise ValueError("sub-variant index must be an unsigned small integer")
    counts = SOURCE_COUNTRY_SUBENTRY_FIRST_DWORD[country_index]
    if sub_variant_index == SOURCE_SUB_VARIANT_WILDCARD:
        return {
            "status": "WILDCARD_PASSTHROUGH",
            "country_descriptor_index": country_index,
            "input_sub_variant_index": sub_variant_index,
            "normalized_sub_variant_index": SOURCE_SUB_VARIANT_WILDCARD,
            "normalization_trace": [],
            "evidence": "0x0072F1xx sub-entry count compare with 2; wildcard 10 is not a table index",
        }
    trace = []
    index = sub_variant_index
    while index < SOURCE_COUNTRY_SUBENTRY_COUNT:
        first_dword = counts[index]
        trace.append({"sub_entry_index": index, "first_dword": first_dword,
                      "accepted": first_dword >= 2})
        if first_dword >= 2:
            break
        index += 1
    if index >= SOURCE_COUNTRY_SUBENTRY_COUNT:
        raise ValueError("sub-variant normalization found no accepted sub-entry in 10 slots")
    return {
        "status": "NORMALIZED_BY_NATIVE_COUNT_SCAN",
        "country_descriptor_index": country_index,
        "input_sub_variant_index": sub_variant_index,
        "normalized_sub_variant_index": index,
        "normalization_trace": trace,
        "evidence": "0x0072F1xx: CMP [0x00C4EA54 + sub*0x24 + country*0x22C],2",
    }


def definition_time_selector_inputs(*, country_descriptor_index: Any,
                                    sub_variant_index: Any) -> dict[str, Any]:
    """Four selector inputs for the definition-time call site, with native provenance.

    FUN_006A7410 @ 0x006A7E3C pushes ``[ESI+0x330]``, ``[ESI+0x334]``, and two literal
    zeros. +0x330/+0x334 are written only by FUN_006A6330 from the scenario
    unit-definition dwords 4 and 5 (see :func:`normalize_source_sub_variant`), so the
    inputs are derived from that record rather than defaulted.
    """
    normalization = normalize_source_sub_variant(country_descriptor_index, sub_variant_index)
    values = {
        "first": country_descriptor_index,
        "second": normalization["normalized_sub_variant_index"],
        "third": 0,
        "fourth": 0,
    }
    return {
        "selector_inputs": _selector_inputs(values),
        "context_kind": "DEFINITION_INSTANCE",
        "provenance": {
            "first": ("scenario unit-definition record +0x04 -> FUN_0070B880 struct +0x04 -> "
                      "instance +0x330 -> FUN_006A7410 first"),
            "second": ("scenario unit-definition record +0x08 -> FUN_0070B880 struct +0x08 -> "
                       "instance +0x334 -> FUN_006A7410 second, after the native count scan"),
            "third": "literal 0 at 0x006A7E2C",
            "fourth": "literal 0 at 0x006A7E2E",
            "record_writers": ("FUN_006A6330 @ 0x006A638C/0x006A6392 is the only writer of "
                               "+0x330/+0x334"),
        },
        "sub_variant_normalization": normalization,
    }



def profile_row_by_index(projection: dict[str, Any], index: int) -> dict[str, Any] | None:
    """Return the captured row for one source profile index, if the capture has it.

    Rows are the four template-referenced captures plus the five native fallback rows
    (the bounded recursive chooser's own row window). The fallback row wins when both
    carry the same index because it is the row the chooser can actually select.
    """
    row = None
    for key in ("profiles", "source_fallback_profiles"):
        for candidate in projection.get(key) or []:
            if not isinstance(candidate, dict):
                continue
            if candidate.get("source_profile_definition_index") == index:
                row = candidate
    return row


def _second_input_invariance(row: dict[str, Any]) -> dict[str, Any]:
    """Prove the second selector input cannot change this row's selection.

    Every stored entry of the captured CMBS rows carries the sub-variant wildcard 10,
    so any value below it matches as a wildcard and the row's candidate set, scores
    and tie order are identical for every input. That invariance is checked here, not
    assumed: a row with any non-wildcard second value is reported as needing an
    explicit sub-variant index.
    """
    values = sorted({selector["predicates"]["second"]["source_value"]
                     for selector in row.get("selectors") or []})
    invariant = values == [SELECTOR_WILDCARDS["second"]]
    return {
        "stored_second_values": values,
        "wildcard": SELECTOR_WILDCARDS["second"],
        "invariant_for_any_input": invariant,
        "sub_variant_index_required": not invariant,
    }


def build_root_template_entries(*, template_profile_indices: dict[int, Any],
                                source_country_descriptor_index: Any,
                                projection: dict[str, Any],
                                sub_variant_index: Any = SOURCE_SUB_VARIANT_WILDCARD,
                                template_countries: dict[int, int] | None = None
                                ) -> dict[str, Any]:
    """Per-template definition-time contexts for a real root, in one document.

    ``template_profile_indices`` maps a source SoldierTemplate index to the profile
    index its captured 0x18-byte row carries at +0x08. The country descriptor index is
    the explicit root/source-nation input (the captured export does not store the
    scenario unit-definition record, so it can never be guessed here). The second
    input is the sub-variant word: it is normalized by the native count scan, and the
    captured rows are proven invariant to it, so the wildcard sentinel is passed and
    the invariance is recorded per template.

    Returns ``{"entries": [...], "refusals": [...], "templates": {...}}`` where each
    entry has exactly the shape ``derive_template_profile_contexts`` consumes.
    """
    if source_country_descriptor_index is None:
        if template_countries is None:
            raise ValueError(
                "source_country_descriptor_index is required when template_countries "
                "is not supplied: the per-template real source nation or one explicit "
                "declared country is needed, never a default")
    elif type(source_country_descriptor_index) is not int:
        raise ValueError("source_country_descriptor_index must be an integer or null")
    if template_countries is not None:
        for template_id, country in template_countries.items():
            if type(template_id) is not int or type(country) is not int:
                raise ValueError(
                    "template_countries must map integer template ids to integer "
                    "source country indices")
    entries: list[dict[str, Any]] = []
    refusals: list[dict[str, Any]] = []
    per_template: dict[str, Any] = {}
    for template_id in sorted(template_profile_indices):
        index = template_profile_indices[template_id]
        if type(template_id) is not int or type(index) is not int or index < 0:
            refusals.append({
                "template_id": template_id,
                "reason_code": "TEMPLATE_ID_OR_PROFILE_INDEX_NOT_INT",
            })
            continue
        country = (template_countries.get(template_id)
                   if template_countries is not None else source_country_descriptor_index)
        if type(country) is not int:
            refusals.append({
                "template_id": template_id,
                "source_profile_definition_index": index,
                "reason_code": "TEMPLATE_SOURCE_COUNTRY_UNKNOWN",
                "detail": (
                    "the template has no source country from the real purchase/"
                    "ownership context; a single declared default is not substituted"),
            })
            continue
        row = profile_row_by_index(projection, index)
        if row is None:
            refusals.append({
                "template_id": template_id,
                "source_profile_definition_index": index,
                "reason_code": "PROFILE_ROW_NOT_CAPTURED",
            })
            continue
        invariance = _second_input_invariance(row)
        if invariance["sub_variant_index_required"]:
            refusals.append({
                "template_id": template_id,
                "source_profile_definition_index": index,
                "reason_code": "EXPLICIT_SUB_VARIANT_INDEX_REQUIRED",
                "stored_second_values": invariance["stored_second_values"],
            })
            continue
        selector = definition_time_selector_inputs(
            country_descriptor_index=country,
            sub_variant_index=sub_variant_index)
        entries.append({
            "template_id": template_id,
            "source_profile_definition_index": index,
            "source_country_descriptor_index": country,
            "context": {
                "kind": "DEFINITION_INSTANCE",
                "instance_selector_first": selector["selector_inputs"]["first"],
                "instance_selector_second": selector["selector_inputs"]["second"],
                "definition_time_inputs": selector["selector_inputs"],
                "definition_time_provenance": selector["provenance"],
                "sub_variant_normalization": selector["sub_variant_normalization"],
                "second_input_invariance": invariance,
            },
        })
        per_template[str(template_id)] = {
            "source_profile_definition_index": index,
            "source_country_descriptor_index": country,
            "second_input_invariance": invariance,
        }
    return {
        "entries": entries,
        "refusals": refusals,
        "templates": per_template,
        "source_country_descriptor_index": source_country_descriptor_index,
        "template_source_countries": (
            {str(template_id): country
             for template_id, country in sorted(template_countries.items())}
            if template_countries is not None else None),
        "sub_variant_index": sub_variant_index,
    }


def root_profile_requests(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Turn template entries into ``resolve_root_profile_requests`` requests.

    The same context fields are forwarded, so the batch resolves exactly the
    definition-time selection the entries will hand to the template-context adapter.
    """
    requests: list[dict[str, Any]] = []
    for entry in entries:
        index = entry.get("source_profile_definition_index")
        request = {"request_id": f"template_{entry.get('template_id')}",
                   "source_template_id": entry.get("template_id"),
                   "source_profile_definition_index": index}
        context = entry.get("context") or {}
        request.update({key: value for key, value in context.items()
                        if key not in ("definition_time_inputs",
                                       "definition_time_provenance")})
        requests.append(request)
    return requests


def entry_selection_conditions(profile: dict[str, Any]) -> list[dict[str, Any]]:
    """Static per-entry condition set of one profile row.

    For every predicate that is not the native wildcard value the input must equal
    the stored predicate; for a predicate equal to the wildcard the input is free but
    the entry then earns fewer points, so a competing entry can outrank it.
    """
    conditions: list[dict[str, Any]] = []
    for selector in profile["selectors"]:
        required: dict[str, int] = {}
        free: dict[str, int] = {}
        for field in SELECTOR_FIELDS:
            value = selector["predicates"][field]["source_value"]
            if value == SELECTOR_WILDCARDS[field]:
                free[field] = value
            else:
                required[field] = value
        conditions.append({
            "selector_index": selector["selector_index"],
            "result_id": selector["result_dword"]["source_value"],
            "required_exact_inputs": required,
            "wildcard_fields": free,
            "max_score": SELECTOR_BASE_POINTS + sum(
                SELECTOR_WEIGHTS[field] for field in SELECTOR_FIELDS if field in required),
        })
    return conditions


def summarize_selector_matrix(projection: dict[str, Any]) -> dict[str, Any]:
    """Evaluate every captured row against every context the row data itself contains.

    The context set is the distinct ``(first, second, third, fourth)`` tuple of the
    stored entries; it is not an invented value domain, and each resolution still runs
    the reviewed native chooser including the bounded recursive row fallback.
    """
    rows = projection.get("source_fallback_profiles")
    if not isinstance(rows, list) or not rows:
        raise ValueError("projection must include the captured source fallback rows")
    contexts: set[tuple[int, ...]] = set()
    for row in rows:
        for selector in row["selectors"]:
            contexts.add(tuple(selector["predicates"][field]["source_value"]
                               for field in SELECTOR_FIELDS))
    ordered_contexts = sorted(contexts)

    per_row: list[dict[str, Any]] = []
    selected_counts: dict[str, int] = {}
    path_counts: dict[str, int] = {}
    candidate_histogram: dict[int, int] = {}
    active_total = 0
    for row in rows:
        row_index = row["source_profile_definition_index"]
        active = len(row["selectors"])
        active_total += active
        sentinel = row.get("zero_result_terminator_index")
        row_selected: dict[int, int] = {}
        row_paths: dict[str, int] = {}
        row_candidates: list[int] = []
        for context in ordered_contexts:
            inputs = dict(zip(SELECTOR_FIELDS, context))
            selection = choose_source_profile_result(
                projection, source_profile_definition_index=row_index, selector_inputs=inputs)
            row_selected[selection["selected_selector_index"]] = (
                row_selected.get(selection["selected_selector_index"], 0) + 1)
            row_paths[selection["selection_path"]] = row_paths.get(selection["selection_path"], 0) + 1
            row_candidates.append(selection["selected_candidate_count"])
            selected_total = selected_counts.get(str(selection["selected_selector_index"]), 0) + 1
            selected_counts[str(selection["selected_selector_index"])] = selected_total
            path_counts[selection["selection_path"]] = path_counts.get(selection["selection_path"], 0) + 1
        for count in row_candidates:
            candidate_histogram[count] = candidate_histogram.get(count, 0) + 1
        per_row.append({
            "source_profile_definition_index": row_index,
            "active_selector_entries": active,
            "entry_limit": ENTRY_COUNT,
            "zero_result_terminator_index": sentinel,
            "entries_after_terminator_not_scored": (
                ENTRY_COUNT - sentinel - 1 if isinstance(sentinel, int) else 0),
            "selection_by_selector_index": {str(k): v for k, v in sorted(row_selected.items())},
            "selection_paths": row_paths,
            "candidate_count_max": max(row_candidates) if row_candidates else 0,
            "candidate_count_mean": (sum(row_candidates) / len(row_candidates)) if row_candidates else 0.0,
            "entry_conditions": entry_selection_conditions(row),
        })
    return {
        "schema": "aio.cmx2.personnel-profile-selector-matrix.wave60.v1",
        "row_count": len(rows),
        "entry_limit_per_row": ENTRY_COUNT,
        "entries_scanned": len(rows) * ENTRY_COUNT,
        "entries_scored": active_total,
        "entries_blocked_by_terminator": len(rows) * ENTRY_COUNT - active_total,
        "context_source": ("distinct (first,second,third,fourth) tuples stored in the captured rows; "
                           "not an invented value domain"),
        "distinct_contexts": len(ordered_contexts),
        "resolutions": len(rows) * len(ordered_contexts),
        "selection_by_selector_index": dict(sorted(
            ((k, v) for k, v in selected_counts.items()), key=lambda item: int(item[0]))),
        "selection_paths": dict(sorted(path_counts.items())),
        "candidate_count_histogram": {str(k): v for k, v in sorted(candidate_histogram.items())},
        "per_row": per_row,
    }


CONTEXT_KINDS = ("EXPLICIT", "DEFINITION_INSTANCE", "UNIT_INSTANCE", "UNIT_FILE_APPEARANCE_KEY")


def selector_inputs_from_context(context: dict[str, Any]) -> dict[str, int]:
    """Build the four reviewed inputs from one explicit offline context document."""
    if not isinstance(context, dict):
        raise ValueError("selector context must be a JSON object")
    kind = context.get("kind")
    if kind == "EXPLICIT":
        return _selector_inputs(context.get("selector_inputs"))
    if kind == "DEFINITION_INSTANCE":
        return selector_inputs_for_definition_instance(
            instance_selector_first=context.get("instance_selector_first"),
            instance_selector_second=context.get("instance_selector_second"))
    if kind == "UNIT_INSTANCE":
        unit = context.get("unit_instance")
        if not isinstance(unit, dict):
            raise ValueError("UNIT_INSTANCE context requires a unit_instance object")
        return selector_inputs_for_unit_instance(
            unit_instance_first=unit.get("info_04"),
            unit_instance_second=unit.get("info_08"),
            unit_instance_third=unit.get("info_24"),
            ammo_selection_result=context.get("ammo_selection_result"))
    if kind == "UNIT_FILE_APPEARANCE_KEY":
        raise ValueError("UNIT_FILE_APPEARANCE_KEY resolves without the four-input selector")
    raise ValueError(f"selector context kind must be one of {', '.join(CONTEXT_KINDS)}")


def _appearance_key_selection(root: Path, *, source_profile_definition_index: int,
                              key: Any) -> dict[str, Any]:
    """Selection produced by the unit-file appearance key instead of the selector."""
    resolved = source_appearance_result_from_unit_file_key(root, key=key)
    return {
        "source_identity_domain": "CMBS profile_definition_index",
        "requested_source_profile_definition_index": source_profile_definition_index,
        "selected_source_profile_definition_index": source_profile_definition_index,
        "selector_inputs": None,
        "selection_path": "SOURCE_UNIT_FILE_APPEARANCE_KEY_TABLE",
        "selected_selector_index": None,
        "selected_source_appearance_result_id": resolved["source_appearance_result_id"],
        "selected_selector_score": None,
        "selected_selector_entry_address": None,
        "selected_matched_predicates": None,
        "selected_candidate_count": 0,
        "selected_conditions": None,
        "candidates": [],
        "appearance_key_resolution": resolved,
        "native_no_matching_selector": False,
        "entry0_default_used": False,
        "selector_entry_limit": ENTRY_COUNT,
        "fallback_row_limit": SOURCE_FALLBACK_ROW_LIMIT,
        "target_profile_id": None,
        "runtime_ready": False,
    }


def appearance_target_from_artifact(document: dict[str, Any],
                                    result_id: int) -> dict[str, Any]:
    """Resolve one source appearance result to the appearance owner's real target.

    The identity is four separate values, never one number:

    * ``target_appearance_physical_row_index`` -- the row the native consumer reads;
    * ``target_appearance_key_u32`` -- the independent +0x04 key domain;
    * ``target_appearance_variant_index`` -- the +0x14C variant field only;
    * ``target_profile_result_dword`` -- what the profile selector result must carry.

    A private row is usable only when the artifact marks it complete *and* the
    private identity list marks it installable (the runtime-appended rows must
    carry the same key so the signed-WORD key scan resolves them). A variant
    index is never promoted to an identity, and a 0x45000000 reference tag is
    not an installable row.
    """
    if not isinstance(document, dict) or document.get("schema") != APPEARANCE_PRIVATE_ROWS_SCHEMA:
        raise ValueError(
            f"appearance private rows schema must be {APPEARANCE_PRIVATE_ROWS_SCHEMA!r}")
    entries = [entry for entry in document.get("appearance_result_identity_map") or []
               if isinstance(entry, dict)
               and entry.get("source_appearance_result_id") == result_id]
    if len(entries) != 1:
        return {"status": "APPEARANCE_RESULT_ABSENT_OR_REPEATED",
                "source_appearance_result_id": result_id,
                "entry_count": len(entries)}
    entry = entries[0]
    installable_rows = [row for row in document.get("private_appearance_identities") or []
                        if isinstance(row, dict)
                        and row.get("source_appearance_result_id") == result_id]
    installable_entry = installable_rows[0] if len(installable_rows) == 1 else {}
    row_index = entry.get("target_appearance_physical_row_index",
                          entry.get("target_appearance_row_index"))
    key = entry.get("target_appearance_key_u32", entry.get("target_persistent_key_u32"))
    result_dword = entry.get("target_profile_result_dword")
    variant = entry.get("target_appearance_variant_index")
    target = {
        "source_appearance_result_id": result_id,
        "source_identity_domain": "CMBS FF0 appearance result ID",
        "artifact_row_status": entry.get("status"),
        "installable": installable_entry.get("installable"),
        "target_appearance_physical_row_index": row_index,
        "target_appearance_key_u32": key,
        "target_appearance_variant_index": variant,
        "target_profile_result_dword": result_dword,
        "variant_index_is_not_identity": True,
        "blocking_fields": (entry.get("blocking_fields")
                            or entry.get("source_field_issues") or []),
    }
    if entry.get("status") != "COMPLETE_PRIVATE_ROW" or installable_entry.get("installable") is not True:
        target["status"] = ("APPEARANCE_ROW_BLOCKED" if entry.get("status") != "COMPLETE_PRIVATE_ROW"
                            else "APPEARANCE_ROW_COMPLETE_BUT_NOT_INSTALLABLE")
        return target
    if any(type(value) is not int for value in (row_index, key, result_dword)):
        target["status"] = "APPEARANCE_IDENTITY_FIELDS_NOT_INTEGERS"
        return target
    if row_index < HOST_APPEARANCE_ROW_COUNT or result_dword < PRIVATE_APPEARANCE_RESULT_CODE_BASE:
        target["status"] = "APPEARANCE_PRIVATE_ROW_INDEX_OR_KEY_OUTSIDE_PRIVATE_DOMAIN"
        return target
    expected_result_dword = PRIVATE_APPEARANCE_RESULT_CODE_BASE + (
        row_index - HOST_APPEARANCE_ROW_COUNT)
    if (result_dword != expected_result_dword
            or key <= 0 or key > 0x7FFF or key == 0x8000):
        target["status"] = "APPEARANCE_KEY_UNION_INDEX_RESULT_DWORD_INCONSISTENT"
        target["expected_result_dword_u32"] = expected_result_dword
        return target
    target.update({
        "status": "PRIVATE_APPEARANCE_ROW_INSTALLABLE",
        "appearance_union_index": row_index,
        "native_key_scan_required": True,
        "native_key_scan_note": (
            "the runtime appends the row with this +0x04 key and raises the "
            "0x006A010C scan end / 0x006A011F clamp to the union row count; the "
            "signed-WORD key scan then resolves the profile result to the row index"),
    })
    return target


def normalize_appearance_target(value: dict[str, Any]) -> dict[str, Any]:
    """Normalize every appearance-target producer onto one compile-ready shape.

    Two producers hand targets to :func:`compile_private_profile_row`:

    * the appearance artifact reader (:func:`appearance_target_from_artifact`),
      which speaks ``status``/``target_appearance_physical_row_index``/
      ``target_appearance_key_u32``/``installable``;
    * hand-written target documents (``{"kind": "native"|"private"|"blocked"}``),
      used by the allocator's ``--appearance-targets`` input.

    The compiler must accept both without ever guessing an identity. A private
    target is only promoted when the row index, the +0x04 key and the profile
    result dword agree on ``0x140 + (union_index - 59)``; every other form stays
    ``kind == "blocked"`` with the producer's own status so the caller records
    the exact missing evidence instead of writing a numeric stand-in.
    """
    if not isinstance(value, dict):
        raise ValueError("appearance target must be an object")
    kind = value.get("kind")
    if kind in ("native", "private", "blocked"):
        target_kind = kind
        result_dword = value.get("result_dword")
        union_index = value.get("appearance_union_index",
                                value.get("appearance_row_index"))
        key = value.get("target_persistent_key_u32", value.get("target_appearance_key_u32"))
        status = value.get("status")
        encoding = value.get("result_encoding")
        requires_translation = bool(value.get("requires_native_translation"))
        blocking_fields = list(value.get("blocking_fields") or [])
    else:
        status = value.get("status")
        union_index = value.get("target_appearance_physical_row_index",
                                value.get("target_appearance_row_index"))
        key = value.get("target_appearance_key_u32", value.get("target_persistent_key_u32"))
        result_dword = value.get("target_profile_result_dword")
        encoding = None
        requires_translation = False
        blocking_fields = list(value.get("blocking_fields") or [])
        installable = value.get("installable")
        consistent = (
            type(union_index) is int and type(key) is int and type(result_dword) is int
            and union_index >= HOST_APPEARANCE_ROW_COUNT
            and result_dword == PRIVATE_PROFILE_RESULT_BASE + (union_index - HOST_APPEARANCE_ROW_COUNT)
            and 1 <= key <= 0x7FFF and key != 0x8000)
        if (status == "PRIVATE_APPEARANCE_ROW_INSTALLABLE" and installable is True
                and consistent):
            target_kind = "private"
            encoding = "translated_profile_result_dword_0x140_plus_ordinal"
            requires_translation = True
        else:
            target_kind = "blocked"
            if status is None:
                status = "APPEARANCE_TARGET_UNRECOGNIZED_FORMAT"
            if status == "PRIVATE_APPEARANCE_ROW_INSTALLABLE" and installable is True:
                status = "APPEARANCE_KEY_UNION_INDEX_RESULT_DWORD_INCONSISTENT"
    return {
        "kind": target_kind,
        "status": status,
        "result_dword": result_dword,
        "result_encoding": encoding,
        "appearance_union_index": union_index,
        "target_appearance_key_u32": key,
        "requires_native_translation": requires_translation,
        "blocking_fields": blocking_fields,
    }


def appearance_row_requests(plan: dict[str, Any]) -> dict[str, Any]:
    """Derive the appearance producer's request document from a profile-row plan.

    The ids come only from the plan's own ``requirements`` (the source appearance
    results the root's referenced templates select), so the appearance producer is
    asked for exactly the private 0xFF0 rows the profile rows need. A source
    profile row id of 0 is a real, referenced index and is requested exactly like
    every other id.
    """
    if not isinstance(plan, dict):
        raise ValueError("profile row plan must be an object")
    summary = plan.get("summary") or {}
    rows = plan.get("rows") or {}
    return {
        "schema": "aio.cmx2.personnel-appearance-row-requests.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "requested_result_ids": list(summary.get("required_appearance_result_ids") or []),
        "installable_result_ids": list(
            summary.get("installable_appearance_result_ids") or []),
        "missing_result_ids": list(summary.get("missing_appearance_result_ids") or []),
        "requirements": plan.get("requirements") or [],
        "profile_rows": {
            key: {
                "source_profile_row_id": row.get("source_profile_row_id"),
                "status": row.get("status"),
                "installable": row.get("installable"),
                "required_results": row.get("required_results"),
                "required_by_templates": row.get("required_by_templates"),
            }
            for key, row in rows.items() if isinstance(row, dict)},
        "note": (
            "one private 0xFF0 appearance row is required per requested result id; "
            "the ids already installable in the supplied artifact are listed so an "
            "appearance re-run stays idempotent and never substitutes a same-number "
            "native row"),
        "runtime_ready": False,
    }


def compile_root_profile_rows(*, projection: dict[str, Any],
                              template_records: Iterable[dict[str, Any]],
                              appearance_private_rows: dict[str, Any] | None = None,
                              source_country_scope: int | None = None,
                              template_countries: dict[int, int] | None = None,
                              country_placement: dict[int, int] | None = None
                              ) -> dict[str, Any]:
    """Compile the private profile rows the root's *referenced* templates need.

    This is the stage that connects the resolved four-input selector to the row
    compiler instead of compiling every captured row as if the whole table had
    to be writable. Each resolved template record names the source profile row
    its crew-definition ``+0x08`` references and the entry the reviewed chooser
    selects for the declared definition-time context; those selections are the
    demand set:

    * one private row per referenced source profile index (so every template
      sharing that index reuses the same row automatically);
    * ``required_results`` is the set of source appearance results the referenced
      templates actually select, so a scoped entry with no usable appearance
      target is dropped and recorded instead of blocking a row nobody needs;
    * a demanded result that the row cannot select inside the declared country
      scope, or that has no installable appearance target, blocks the row with
      the exact id (never a numeric stand-in);
    * a template whose selection came from the native recursive row fallback (or
      the unmatched entry-0 default) is refused: the referenced row cannot serve
      it, and copying that result would silently substitute another row.

    ``appearance_private_rows`` is the appearance owner's artifact; without it
    every target stays typed-blocked and nothing is written.

    When ``country_placement`` is supplied, each template's source country is read
    from ``template_countries`` (derived from the real source purchase/ownership
    context, not from a single CLI default). The row then carries every entry of
    each country a referenced template uses, translated through the declared
    host-slot placement, and a demanded result is checked against its own country
    only. A template without a country, or whose resolved selection names another
    country, stays typed-unresolved instead of being folded into one default.

    Returns ``{"schema", "rows", "requirements", "unresolved_templates",
    "summary"}``. ``rows`` maps the source profile row id (string) to a
    JSON-serializable compilation record carrying ``payload_hex``; the allocator
    consumes it directly.
    """
    if not isinstance(projection, dict):
        raise ValueError("profile projection must be a JSON object")
    demands: dict[int, dict[str, Any]] = {}
    unresolved: list[dict[str, Any]] = []
    referenced: set[int] = set()
    for record in template_records:
        if not isinstance(record, dict):
            unresolved.append({"status": "INVALID_TEMPLATE_RECORD"})
            continue
        template_id = record.get("source_template_id")
        profile_id = record.get("source_profile_definition_index")
        selection = (record.get("resolution") or {}).get("selection") or {}
        if record.get("status") != "RESOLVED" or not selection:
            unresolved.append({
                "template_id": template_id,
                "source_profile_definition_index": profile_id,
                "status": "PROFILE_RESOLUTION_UNAVAILABLE",
                "reason_code": (record.get("appearance_target_status")
                                or record.get("status") or "UNKNOWN"),
                "error": record.get("error"),
            })
            continue
        if type(profile_id) is not int or profile_id < 0:
            unresolved.append({
                "template_id": template_id,
                "status": "PROFILE_INDEX_NOT_INTEGER",
            })
            continue
        referenced.add(profile_id)
        selection_path = selection.get("selection_path")
        if selection_path != "DIRECT_PROFILE_ROW_MATCH":
            unresolved.append({
                "template_id": template_id,
                "source_profile_definition_index": profile_id,
                "status": "PROFILE_SELECTION_NOT_IN_REFERENCED_ROW",
                "reason_code": str(selection_path),
                "selected_selector_index": selection.get("selected_selector_index"),
                "detail": ("the reviewed chooser only reached this template's result "
                           "through the native recursive row fallback / entry-0 "
                           "default; the referenced row has no matching translated "
                           "entry, so no private row is generated for it"),
            })
            continue
        result = selection.get("selected_source_appearance_result_id")
        if type(result) is not int:
            unresolved.append({
                "template_id": template_id,
                "source_profile_definition_index": profile_id,
                "status": "SELECTED_APPEARANCE_RESULT_NOT_INTEGER",
            })
            continue
        country: int | None = None
        if country_placement is not None:
            country = (template_countries or {}).get(template_id)
            if type(country) is not int:
                unresolved.append({
                    "template_id": template_id,
                    "source_profile_definition_index": profile_id,
                    "status": "TEMPLATE_SOURCE_COUNTRY_UNKNOWN",
                    "detail": (
                        "per-country compilation is enabled but this template has no "
                        "source country from the purchase/ownership context"),
                })
                continue
            selected_first = (selection.get("selector_inputs") or {}).get("first")
            if (type(selected_first) is int
                    and selected_first != SELECTOR_WILDCARDS["first"]
                    and selected_first != country):
                unresolved.append({
                    "template_id": template_id,
                    "source_profile_definition_index": profile_id,
                    "status": "SELECTOR_FIRST_DISAGREES_WITH_TEMPLATE_COUNTRY",
                    "template_source_country": country,
                    "selector_first": selected_first,
                })
                continue
        bucket = demands.setdefault(profile_id, {
            "required_results": set(),
            "selector_indices": set(),
            "required_by_country": {},
            "selector_indices_by_country": {},
            "templates": [],
        })
        bucket["required_results"].add(result)
        selector_index = selection.get("selected_selector_index")
        if type(selector_index) is int:
            bucket["selector_indices"].add(selector_index)
        if country is not None:
            bucket["required_by_country"].setdefault(country, set()).add(result)
            if type(selector_index) is int:
                bucket["selector_indices_by_country"].setdefault(
                    country, set()).add(selector_index)
        bucket["templates"].append({
            "template_id": template_id,
            "source_country_descriptor_index": country,
            "selector_index": selector_index,
            "selector_inputs": selection.get("selector_inputs"),
            "selection_path": selection_path,
            "source_appearance_result_id": result,
            "appearance_target_status": record.get("appearance_target_status"),
        })

    requirements: dict[int, dict[str, Any]] = {}
    result_targets: dict[int, dict[str, Any]] = {}
    for profile_id in sorted(demands):
        for result_id in sorted(demands[profile_id]["required_results"]):
            if appearance_private_rows is None:
                target = {"kind": "blocked",
                          "status": "APPEARANCE_TARGET_MAP_NOT_PROVIDED",
                          "result_dword": None,
                          "appearance_union_index": None,
                          "blocking_fields": []}
            else:
                target = normalize_appearance_target(
                    appearance_target_from_artifact(appearance_private_rows, result_id))
            result_targets[result_id] = target
            entry = requirements.setdefault(result_id, {
                "source_appearance_result_id": result_id,
                "status": target.get("status"),
                "appearance_target": target,
                "required_by_profile_rows": [],
                "required_by_templates": [],
            })
            entry["required_by_profile_rows"].append(profile_id)
            for template in demands[profile_id]["templates"]:
                if template["source_appearance_result_id"] != result_id:
                    continue
                entry["required_by_templates"].append({
                    "template_id": template["template_id"],
                    "source_profile_definition_index": profile_id,
                    "source_country_descriptor_index": template.get(
                        "source_country_descriptor_index"),
                    "selector_index": template["selector_index"],
                })

    placement_mode = country_placement is not None
    rows: dict[str, Any] = {}
    for profile_id in sorted(demands):
        demand = demands[profile_id]
        used_countries = (sorted(demand["required_by_country"])
                          if placement_mode else None)
        base = {
            "source_profile_row_id": profile_id,
            "required_results": sorted(demand["required_results"]),
            "required_selector_indices": sorted(demand["selector_indices"]),
            "required_by_templates": demand["templates"],
        }
        if placement_mode:
            base["required_results_by_country"] = {
                str(country): sorted(values)
                for country, values in sorted(demand["required_by_country"].items())}
            base["required_selector_indices_by_country"] = {
                str(country): sorted(values)
                for country, values in sorted(
                    demand["selector_indices_by_country"].items())}
            base["source_country_descriptor_indices"] = used_countries
        row = profile_row_by_index(projection, profile_id)
        if row is None:
            rows[str(profile_id)] = {
                **base,
                "status": "PROFILE_ROW_NOT_CAPTURED",
                "payload_hex": None,
                "selector_entry_count": 0,
                "translated_entries": [],
                "dropped_entries": [],
                "not_referenced_entries": [],
                "blocked_entries": [],
                "pending_entries": [],
                "selector_scope": _selector_scope(
                    source_country_scope,
                    used_source_countries=used_countries,
                    country_placement=country_placement),
            }
            continue
        targets: dict[int, dict[str, Any]] = {}
        for selector in row.get("selectors") or []:
            result_id = (selector.get("result_dword") or {}).get("source_value")
            if type(result_id) is not int or result_id in targets:
                continue
            target = result_targets.get(result_id)
            if target is None:
                if appearance_private_rows is None:
                    target = {"kind": "blocked",
                              "status": "APPEARANCE_TARGET_MAP_NOT_PROVIDED",
                              "result_dword": None,
                              "appearance_union_index": None,
                              "blocking_fields": []}
                else:
                    target = normalize_appearance_target(
                        appearance_target_from_artifact(appearance_private_rows, result_id))
            targets[result_id] = target
        compiled = compile_private_profile_row(
            bytes.fromhex(row["source_raw_hex"]),
            source_profile_row_id=profile_id,
            appearance_targets=targets,
            source_country_scope=(None if placement_mode else source_country_scope),
            required_results=sorted(demand["required_results"]),
            used_source_countries=used_countries,
            country_placement=country_placement,
            required_results_by_country=(demand["required_by_country"]
                                         if placement_mode else None))
        record = {
            **base,
            **{key: value for key, value in compiled.items() if key != "payload"},
            "source_row_address": row.get("source_row_address"),
            "appearance_targets": {str(key): value for key, value in sorted(targets.items())},
        }
        record["installable"] = (
            record["status"] == "ALLOCATED_COMPLETE_PROFILE_ROW")
        rows[str(profile_id)] = record

    complete = sum(1 for row in rows.values()
                   if row.get("status") == "ALLOCATED_COMPLETE_PROFILE_ROW")
    installable_rows = sum(1 for row in rows.values() if row.get("installable"))
    pending = sum(1 for row in rows.values()
                  if row.get("status") == "ALLOCATED_PENDING_APPEARANCE_ROWS")
    installable = sorted(
        result_id for result_id, entry in requirements.items()
        if entry["status"] == "PRIVATE_APPEARANCE_ROW_INSTALLABLE")
    used_source_countries = (
        sorted({country for demand in demands.values()
                for country in demand["required_by_country"]})
        if placement_mode else None)
    return {
        "schema": PROFILE_ROW_COMPILATION_SCHEMA,
        "source_country_scope": (used_source_countries if placement_mode
                                 else source_country_scope),
        "source_country_descriptor_indices": used_source_countries,
        "host_slot_placement": ({str(key): value
                                 for key, value in sorted(country_placement.items())}
                                if placement_mode else None),
        "rows": rows,
        "requirements": [requirements[key] for key in sorted(requirements)],
        "unresolved_templates": unresolved,
        "summary": {
            "referenced_template_count": sum(
                len(demand["templates"]) for demand in demands.values()),
            "referenced_profile_row_count": len(referenced),
            "profile_row_count": len(rows),
            "complete_profile_row_count": complete,
            "installable_profile_row_count": installable_rows,
            "pending_appearance_profile_row_count": pending,
            "blocked_profile_row_count": len(rows) - complete - pending,
            "required_appearance_result_ids": sorted(requirements),
            "installable_appearance_result_ids": installable,
            "missing_appearance_result_ids": sorted(
                set(requirements) - set(installable)),
            "unresolved_template_count": len(unresolved),
            "payloads_emitted": complete,
            "source_country_descriptor_indices": used_source_countries,
        },
    }


def resolve_source_profile_context(root: Path, *, source_profile_definition_index: int,
                                   selector_inputs: dict[str, Any] | None = None,
                                   projection: dict[str, Any] | None = None,
                                   skin_catalog: Path | None = None,
                                   static_equipment_projection: dict[str, Any] | None = None,
                                   context: dict[str, Any] | None = None,
                                   appearance_private_rows: dict[str, Any] | None = None
                                   ) -> dict[str, Any]:
    """Resolve source selector dependencies; skin assets are read only from an explicit catalog."""
    root = _project_root(root)
    projection = projection or build_profile_projection(root)
    selection: dict[str, Any] | None = None
    if context is not None and selector_inputs is None:
        if isinstance(context, dict) and context.get("kind") == "UNIT_FILE_APPEARANCE_KEY":
            selection = _appearance_key_selection(
                root, source_profile_definition_index=source_profile_definition_index,
                key=context.get("unit_file_appearance_key"))
        else:
            selector_inputs = selector_inputs_from_context(context)
    if selection is None:
        if selector_inputs is None:
            raise ValueError("personnel profile context requires selector inputs")
        selection = choose_source_profile_result(
            projection, source_profile_definition_index=source_profile_definition_index,
            selector_inputs=selector_inputs)
    raw_result_id = selection["selected_source_appearance_result_id"]
    signed_result = raw_result_id if raw_result_id < 0x80000000 else raw_result_id - 0x100000000
    # FUN_006A6070 @006A613F..6144: CMP ESI,0x14; CMOVG ESI,EAX (EAX=0).
    result_id = 0 if signed_result > 0x14 else raw_result_id
    selection["constructor_effective_source_appearance_result_id"] = result_id
    selection["constructor_result_clamped_to_zero"] = result_id != raw_result_id
    static_path = root / DEFAULT_STATIC_EQUIPMENT.relative_to(ROOT)
    dependencies: dict[str, Any] = {
        "source_appearance_result_id": result_id,
        "source_identity_domain": "CMBS FF0 appearance result ID",
        "appearance_target": None,
        "appearance_target_status": "APPEARANCE_TARGET_MAP_NOT_PROVIDED",
        "host_appearance_variant_index": None,
        "host_appearance_variant_binding_status": "VARIANT_PROJECTION_NOT_READ",
        "host_appearance_identity_status": "NOT_ASSIGNED_VARIANT_INDEX_IS_NOT_IDENTITY",
    }
    if appearance_private_rows is not None:
        target = appearance_target_from_artifact(appearance_private_rows, result_id)
        dependencies["appearance_target"] = target
        dependencies["appearance_target_status"] = target["status"]
    # First-input descriptor translation (country domain), added from the anchored
    # country-table evidence; the wildcarded second/fourth inputs never discriminate
    # the captured rows and the third input is 0 on every stored entry.
    if selection.get("selector_inputs") is not None:
        dependencies["first_input_descriptor"] = translate_first_input_descriptor(
            selection["selector_inputs"]["first"])
    # Host +0x14C appearance-index projection reuse. A mapping is accepted only when
    # the delivered projection carries it with the unique-key-window basis; other
    # results stay UNMAPPED because same-index FF0 rows are not cross-title equal.
    appearance_projection_path = (root / "packs/mods/cmbs_runtime/data/"
                                  "personnel_appearance_index_projection.json")
    if not appearance_projection_path.is_file():
        appearance_projection_path = (root / ".tmp/AioSharedFamilies-20261106/run/packs/"
                                      "mods/cmbs_runtime/data/"
                                      "personnel_appearance_index_projection.json")
    host_index = None
    host_index_status = "HOST_APPEARANCE_INDEX_PROJECTION_NOT_FOUND"
    if appearance_projection_path.is_file():
        appearance_projection = _load(appearance_projection_path)
        mapped = next((row for row in appearance_projection.get(
            "target_appearance_index_batch_field_writes", {}).get("mapped_rows", [])
            if row.get("source_appearance_result_id") == result_id), None)
        if mapped is None:
            host_index_status = "SOURCE_RESULT_NOT_IN_DELIVERED_PROJECTION"
        elif mapped.get("target_host_index") is None:
            host_index_status = str(mapped.get("status", "UNMAPPED"))
        else:
            host_index = mapped["target_host_index"]
            host_index_status = str(mapped.get("status", "MAPPED"))
    if host_index is not None:
        dependencies["host_appearance_variant_index"] = host_index
        dependencies["host_appearance_variant_binding_status"] = (
            "VARIANT_INDEX_MAPPED_BY_UNIQUE_BYTE_IDENTICAL_NATIVE_KEY_WINDOW")
        dependencies["host_appearance_variant_binding_basis"] = (
            "+0x14C index field only, via byte-identical 0x14-stride body-name index "
            "window (source 0x00A9BA24 / host 0x00ADD4A4); this is a variant index, "
            "NOT the appearance row identity (row index + +0x04 key)")
    else:
        dependencies["host_appearance_variant_index"] = None
        dependencies["host_appearance_variant_binding_status"] = "VARIANT_INDEX_UNMAPPED"
        dependencies["host_appearance_variant_binding_basis"] = host_index_status
    static = static_equipment_projection
    if static is None and static_path.is_file():
        static = _load(static_path)
    if static is not None:
        rows = static.get("source_appearance_rows", [])
        index = next((i for i, row in enumerate(rows)
                      if row.get("source_appearance_result_id") == result_id), None)
        if index is None:
            dependencies["static_equipment"] = {"status": "SOURCE_FF0_ROW_NOT_CAPTURED"}
        else:
            row = rows[index]
            dependencies["static_equipment"] = {
                "status": "SOURCE_CONSUMER_ROW_CAPTURED",
                "projection_ref": "db/derived/infantry/cmbs_personnel_static_equipment_wave57.json#/source_appearance_rows/" + str(index),
                "active_record_count": row.get("active_record_count"),
                "descriptor_ids": [record.get("source_static_equipment_descriptor_id")
                                   for record in row.get("equipment_records", [])],
                "resource_names": [record.get("source_resource_name")
                                   for record in row.get("equipment_records", [])],
                "resource_statuses": sorted({record.get("source_resource_status")
                                              for record in row.get("equipment_records", [])}),
                "full_host_equipment_mapping": False,
            }
    else:
        dependencies["static_equipment"] = {"status": "SOURCE_STATIC_EQUIPMENT_PROJECTION_NOT_FOUND"}

    if skin_catalog is not None:
        skin_path = Path(skin_catalog)
        if not skin_path.is_absolute():
            skin_path = root / skin_path
        skin_path = skin_path.resolve()
        if not skin_path.is_file():
            raise FileNotFoundError(f"explicit skin catalog does not exist: {skin_path}")
        try:
            catalog_ref = skin_path.relative_to(root.resolve()).as_posix()
        except ValueError:
            catalog_ref = str(skin_path)
        skin = _load(skin_path)
        rows = skin.get("component_key_candidate_sets", [])
        index = next((i for i, row in enumerate(rows)
                      if row.get("source_profile_result_id") == result_id), None)
        if selection["selector_inputs"] is None:
            dependencies["skin"] = {
                "status": "SELECTOR_INPUTS_UNAVAILABLE_FOR_SKIN_KEY",
                "catalog_path": catalog_ref,
                "assets_collected": False,
                "reason": "the unit-file appearance key path carries no selector country value",
                "host_skin_binding": "UNMAPPED",
            }
        elif index is None:
            dependencies["skin"] = {"status": "SOURCE_FF0_SKIN_WINDOW_NOT_CAPTURED"}
        else:
            row = rows[index]
            country_index = selection["selector_inputs"]["first"]
            country = next((item for item in skin.get("country_string_candidates", [])
                            if item.get("country_index_candidate") == country_index), None)
            special_keys = row.get("special_profile_skin_key_candidates", [])
            selected_special = next((item for item in special_keys
                                     if item.get("country_index_candidate") == country_index), None)
            dependencies["skin"] = {
                "status": "SOURCE_SKIN_CANDIDATES_CAPTURED",
                "catalog_path": catalog_ref,
                "projection_ref": catalog_ref + "#/component_key_candidate_sets/" + str(index),
                "source_country_index": country_index,
                "source_country_name": country.get("country_name_candidate") if country else None,
                "country_name_status": "CAPTURED" if country else "COUNTRY_STRING_NOT_CAPTURED",
                "bitmap_key_roles": [candidate.get("role") for candidate in row.get("bitmap_key_candidates", [])],
                "special_skin_key_candidate": selected_special.get("generated_bitmap_key_candidate") if selected_special else None,
                "materialized_asset_refs": sorted({asset.get("target_asset_ref")
                                                    for result in row.get("bitmap_key_results", [])
                                                    for asset in result.get("selected_archive_candidates", [])
                                                    if asset.get("target_asset_ref")}),
                "runtime_bitmap_winner": "UNKNOWN",
                "host_skin_binding": "UNMAPPED",
            }
    else:
        dependencies["skin"] = {
            "status": "SKIN_CATALOG_NOT_PROVIDED",
            "assets_collected": False,
            "source_country_selector_value": (
                selection["selector_inputs"]["first"] if selection["selector_inputs"] else None),
            "host_skin_binding": "UNMAPPED",
        }
    return {
        "schema": "aio.cmx2.personnel-source-profile-context.wave64.v1",
        "selection": selection,
        "dependencies": dependencies,
        "host_profile_row_facts": _host_profile_row_facts(projection),
        "runtime_ready": False,
    }


def _host_profile_row_facts(projection: dict[str, Any]) -> dict[str, Any]:
    """Host-side selector-row facts the downstream pack stage must respect.

    Row summaries are decoded from the captured host raw rows; per-entry details stay
    in the native captures. Same-number host rows are NOT identity targets (host row
    r covers different first/results than source row r from row 3 on), so no
    source->host row index is assigned here.
    """
    host_rows = (projection.get("template_profile_reference_coverage", {})
                 .get("host", {}).get("captured_profile_rows", []))
    summaries = []
    for row in host_rows:
        raw = bytes.fromhex(row["raw_hex"])
        entries = []
        for e in range(ENTRY_COUNT):
            off = PREFIX_BYTES + e * ENTRY_BYTES
            res = _u32(raw, off)
            if res == 0:
                break
            entries.append({
                "result": res,
                "first": _u32(raw, off + 4),
                "second": _u32(raw, off + 8),
                "fourth": _u32(raw, off + 12),
                "third": _u32(raw, off + 16),
            })
        summaries.append({
            "host_profile_definition_index": row["profile_definition_index"],
            "row_address": row["address"],
            "active_selector_entries": len(entries),
            "first_values": sorted({e["first"] for e in entries}),
            "results": sorted({e["result"] for e in entries}),
        })
    return {
        "identity_note": ("host row numbers are row indices of the host table "
                          "(0x00B6CE50 + index*0x3C4), not cross-title identity; "
                          "host row 3 first-values {0,1,3,4,5,6,7} differ from source "
                          "row 3 {0,1,2}, so no same-number mapping is assigned"),
        "wrapper": {
            "passthru_result_limit": HOST_WRAPPER_PASSTHRU_RESULT_LIMIT,
            "date_table_base": f"0x{HOST_WRAPPER_DATE_TABLE_BASE:08X}",
            "stride_bytes": HOST_WRAPPER_DATE_STRIDE,
            "effect": ("results > 0x3B are remapped through the scenario-date table; "
                       "a source-domain result (<= 0x14) never reaches it"),
        },
        "captured_rows": summaries,
    }


def build_profile_projection(root: Path, *, host_profile_reads_path: Path | None = None) -> dict[str, Any]:
    """Decode the four reachable CMBS selector blocks; assign no CMSF2 profile IDs."""
    root = _project_root(root)
    source_path = root / "db/derived/infantry/cmbs_equipment_wave27.json"
    host_path = root / "db/derived/infantry/cmsf2_reachable_wave3.json"
    source_native_path = root / "analysis/porting_wave55_native_cmbs.json"
    host_native_path = root / "analysis/porting_wave55_native_cmsf2.json"
    source_capture, host_capture = _load(source_path), _load(host_path)
    source_native, host_native = _load(source_native_path), _load(host_native_path)
    if source_capture.get("source_title") != "CMBS" or host_capture.get("source_title") != "CMSF2":
        raise ValueError("expected the CMBS and CMSF2 infantry profile captures")

    source_layout = source_capture["memory_layout"]["profile_definition_rows"]
    host_layout = host_capture["memory_layout"]["profile_definition_rows"]
    if source_layout.get("row_stride") != ROW_BYTES or host_layout.get("row_stride") != ROW_BYTES:
        raise ValueError("captured profile row stride is not 0x3C4 for both titles")
    source_base, host_base = int(source_layout["row_base"], 16), int(host_layout["row_base"], 16)
    source_rows = source_layout.get("referenced_rows", {})
    host_rows = host_layout.get("referenced_rows", {})
    if len(source_rows) != 4:
        raise ValueError(f"expected 4 reachable CMBS profile rows, got {len(source_rows)}")
    if not host_rows:
        raise ValueError("CMSF2 captured profile candidate set is empty")

    resolver = _resolver_evidence(source_native, host_native)
    fallback_profiles = _native_source_fallback_profiles(source_native, source_rows, source_base)
    source_template_counts = _template_profile_references(source_native, program="cmbs_unpacked.exe")
    source_captured_indices = set(map(int, source_rows)) | {
        row["source_profile_definition_index"] for row in fallback_profiles
    }
    source_missing_template_profiles = sorted(set(source_template_counts) - source_captured_indices)
    if host_profile_reads_path is None:
        candidate_bundle_path = root / DEFAULT_HOST_PROFILE_READS.relative_to(ROOT)
        host_profile_reads = _load(candidate_bundle_path) if candidate_bundle_path.is_file() else None
        host_profile_reads_ref = (
            "db/derived/infantry/cmsf2_template_referenced_profile_reads.json"
            if host_profile_reads is not None else None
        )
    else:
        candidate_bundle_path = Path(host_profile_reads_path)
        if not candidate_bundle_path.is_absolute():
            candidate_bundle_path = root / candidate_bundle_path
        host_profile_reads = _load(candidate_bundle_path)
        try:
            host_profile_reads_ref = candidate_bundle_path.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            host_profile_reads_ref = str(candidate_bundle_path.resolve())
    host_profile_coverage = _host_profile_reference_coverage(
        host_native, host_rows, host_base, host_profile_reads, host_profile_reads_ref)
    profiles = [
        _decode_profile(int(profile_id), row, base=source_base,
                        source_wildcards=(SELECTOR_WILDCARDS["first"], SELECTOR_WILDCARDS["second"]),
                        host_wildcards=(HOST_SELECTOR_WILDCARDS["first"], HOST_SELECTOR_WILDCARDS["second"]))
        for profile_id, row in sorted(source_rows.items(), key=lambda item: int(item[0]))
    ]
    return {
        "schema": "aio.cmx2.personnel-profile-selector-projection.wave55.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "complete_personnel_profiles_emitted": 0,
        "target_profile_ids_assigned": 0,
        "host_appearance_results_assigned": 0,
        "source_capture_ref": "db/derived/infantry/cmbs_equipment_wave27.json#/memory_layout/profile_definition_rows",
        "host_capture_ref": "db/derived/infantry/cmsf2_reachable_wave3.json#/memory_layout/profile_definition_rows",
        "template_profile_reference_coverage": {
            "field_offset_bytes": 8,
            "source": {
                "program": "cmbs_unpacked.exe",
                "template_reader_capture_ref": "analysis/porting_wave55_native_cmbs.json#/native_template_wirekey_reader_scan",
                "template_reader_entry_count": sum(source_template_counts.values()),
                "template_referenced_profile_indices": [
                    {"profile_definition_index": index, "template_reference_count": source_template_counts[index]}
                    for index in sorted(source_template_counts)
                ],
                "captured_profile_indices": sorted(source_captured_indices),
                "missing_template_referenced_profile_indices": source_missing_template_profiles,
                "coverage_complete_for_captured_template_windows": not source_missing_template_profiles,
                "identity_mapping_assigned": False,
            },
            "host": host_profile_coverage,
            "host_exact_read_bundle_ref": host_profile_reads_ref,
        },
        "native_evidence": {
            "source_capture": "analysis/porting_wave55_native_cmbs.json",
            "source_functions": ["FUN_006A5460", "FUN_006A6070", "FUN_006A7410",
                                 "FUN_006A6330", "FUN_005BCB40", "FUN_0070B880"],
            "host_capture": "analysis/porting_wave55_native_cmsf2.json",
            "host_functions": ["FUN_0069D550", "FUN_0069D470", "FUN_0069E4D0"],
            "analysis_note": "analysis/profile_predicate_inputs_20261105.md",
        },
        "address_derivation": {
            "source_row_base": source_layout["row_base"],
            "host_row_base": host_layout["row_base"],
            "source_row_stride_bytes": ROW_BYTES,
            "host_row_stride_bytes": ROW_BYTES,
            "source_row_start_formula": "B62870 + source_profile_definition_index*0x3C4",
            "host_row_start_formula": "B6CE50 + host_profile_definition_index*0x3C4",
            "row_start_evidence": "each title's template +0x04 index is multiplied by 0x3C4 and its row-start address is passed to that title's selector consumer",
            "host_candidate_rows_captured": len(host_rows),
            "host_candidate_ids": sorted(int(x) for x in host_rows),
        },
        "resolver": resolver,
        "profiles": profiles,
        "source_fallback_profiles": fallback_profiles,
        "summary": {
            "source_profile_rows": len(profiles),
            "source_native_fallback_rows": len(fallback_profiles),
            "source_selector_entries_active": sum(p["active_selector_count"] for p in profiles),
            "source_fallback_selector_entries_active": sum(p["active_selector_count"] for p in fallback_profiles),
            "source_selector_zero_sentinels": sum(p["zero_result_terminator_index"] is not None for p in profiles),
            "wildcard_fields_translated": sum(
                1 for p in profiles for e in p["selectors"] for field in e["predicates"].values()
                if field["status"] in ("WILDCARD_SEMANTICS_TRANSLATED", "ZERO_WILDCARD_PRESERVED")
            ),
            "exact_predicate_values_mapped": 0,
            "appearance_result_values_mapped": 0,
            "host_profile_ids_assigned": 0,
        },
        "limits": [
            "The 48-entry block is the selector table consumed by the reviewed native resolvers, not a complete person profile or weapon table.",
            "Only wildcard sentinels are translated: source +0x08 value 3 to host value 8; source +0x0C value 10 to host value 16; zero wildcard predicates remain zero.",
            "Non-wildcard predicate values remain source-domain values with no target mapping; selected result/appearance DWORDs remain unmapped.",
            "The source resolver's zero result terminates iteration; bytes after the first sentinel are retained only in source_raw_hex and are not treated as active entries.",
            "The callable source chooser applies the reviewed direct weighted selector and bounded recursive fallback across native rows 0..4; its input values must be supplied explicitly in source DWORD domains.",
            "The four scored inputs are ordered first=unit_instance+0x04, second=+0x08, third=+0x24, fourth=FUN_005BCB40's ammunition-selection return at 0x006A60F1. The helper return is a source-side selection that consumes randomness when its fifth argument is non-zero, so it is an explicit context input and is never synthesised here.",
            "The definition-time call site 0x006A7E3C supplies third=0 and fourth=0 and takes first/second from instance fields +0x330/+0x334, which only FUN_006A6330 writes (from unit_instance +0x04/+0x08). Their value domain is unproven, so both must be passed in explicitly.",
            "The semantic identity of unit-instance +0x04, +0x08 and +0x24 is UNKNOWN; only the field offsets, the consumer shape, the wildcard values 3 and 10 and the name-pool role of the third predicate are established.",
            "The first input is a country-descriptor index: CMBS indexes 0x00C4EA24+first*0x22C (adjectives american/russian/ukrainian at 0x00C4EA0C); CMSF2 indexes 0x00C61E84+first*0x304 (adjectives american/syrian/syrian/american/british/canadian/german/dutch at 0x00C61E6C). Only descriptor 0 (american -> american) has an equal native adjective literal in both tables; russian/ukrainian have no host identity and are reported, never remapped.",
            "Every stored entry of the five captured source rows has second=wildcard 10, fourth=wildcard 0 and third in {0,1,2}; only the first input discriminates the captured rows. The third-predicate name pool (0x00B937FC / 0x00B8C84C, stride 0x5C) is not inert at every reviewed call site: at the runtime consumer call site 0x006A6138 the ninth stack argument is a non-zero local vector address (0x006A610A LEA ESI,[EBP-0x34]; 0x006A6112 PUSH ESI; callee 0x006A5460 saves it from [EBP+0x28] at 0x006A548E and tests it at 0x006A5575), and 0x006A5590 IMUL EAX,[EBX+EAX*4+0x14],0x5C reads pool_base + third*0x5C (0x006A5595 first byte; non-zero takes the C-string path). Source indices 0/1/2 are empty/digital/brown, while the host pool's indices 0/1/2 have a zero first byte. Retaining third 1/2 therefore preserves the selector discriminator value only: the host's runtime consumption of those source strings is not adapted or verified, and the downstream visual consequence is unproven.",
            "The CMSF2 wrapper FUN_0069D470 remaps only results above 0x3B through the 0xDC-stride scenario-date table at 0x00B68090; source-domain results (<= 0x14) never reach it, so no date context is required for translated results.",
            "Source role14/profile3 exists (source templates 34/386/387/417/418) and source profile row 3 selects american/russian/ukrainian uniforms by first; the host has 20 role14 templates but none references profile 3, and host row 3 (first {0,1,3,4,5,6,7}) selects american-marpat/british/canadian/dutch/german/syrian uniforms. Same-number host rows are therefore NOT identity targets from row 3 on.",
            "Host role14 templates exist and are paired with host rows 0/5/10/13/23; a host-role14 identity for a ported unit must come from an actual host consumer (crew/template pairing), not from the source pair.",
            "The +0x14C appearance-index mapping reuses the delivered personnel_appearance_index_projection.json, whose basis is the byte-identical 0x14-stride body-name index window table (source 0x00A9BA24 / host 0x00ADD4A4, 36 entries); it maps only the +0x14C index field.",
            "No CMSF2 profile row, branch result, appearance ID, or complete personnel profile is emitted. runtime_ready remains false.",
        ],
    }


def resolve_root_profile_requests(root: Path, requests: list[dict[str, Any]],
                                  *, projection: dict[str, Any] | None = None,
                                  skin_catalog: Path | None = None,
                                  static_equipment_projection: dict[str, Any] | None = None,
                                  appearance_private_rows: dict[str, Any] | None = None,
                                  ) -> dict[str, Any]:
    """Resolve the profile stage for a root-driven chain: one record per request.

    Each request must carry ``request_id`` plus one of the documented context forms
    accepted by ``selector_inputs_from_context`` / ``UNIT_FILE_APPEARANCE_KEY`` (the
    same schema as ``--selector-context``, plus the optional request id). Requests are
    independent; one bad request fails its own record with an error, not the batch.
    The result is the production input for the root_driven profile pack stage.
    """
    root = _project_root(root)
    projection = projection or build_profile_projection(root)
    records: list[dict[str, Any]] = []
    for position, request in enumerate(requests):
        if not isinstance(request, dict):
            records.append({"batch_position": position, "status": "INVALID_REQUEST",
                            "error": "request must be a JSON object"})
            continue
        request_id = request.get("request_id", f"request_{position}")
        record: dict[str, Any] = {"batch_position": position, "request_id": request_id}
        if "source_template_id" in request:
            record["source_template_id"] = request["source_template_id"]
        index = request.get("source_profile_definition_index")
        if type(index) is not int or index < 0:
            record["status"] = "INVALID_REQUEST"
            record["error"] = "source_profile_definition_index must be a non-negative integer"
            records.append(record)
            continue
        record["source_profile_definition_index"] = index
        try:
            resolution = resolve_source_profile_context(
                root, source_profile_definition_index=index, projection=projection,
                skin_catalog=skin_catalog,
                static_equipment_projection=static_equipment_projection,
                context=request if request.get("kind") else None,
                selector_inputs=request.get("selector_inputs"),
                appearance_private_rows=appearance_private_rows,
            )
            record["status"] = "RESOLVED"
            record["resolution"] = resolution
            deps = resolution["dependencies"]
            record["source_appearance_result_id"] = deps["source_appearance_result_id"]
            record["host_appearance_variant_index"] = deps["host_appearance_variant_index"]
            record["host_appearance_variant_binding_status"] = (
                deps["host_appearance_variant_binding_status"])
            record["host_appearance_identity_status"] = deps["host_appearance_identity_status"]
            target = deps.get("appearance_target")
            record["appearance_target"] = target
            record["appearance_target_status"] = deps.get("appearance_target_status")
            if deps.get("first_input_descriptor") is not None:
                fd = deps["first_input_descriptor"]
                record["first_input_status"] = fd["status"]
                record["first_input_host_value"] = fd["host_value"]
            else:
                record["first_input_status"] = "NOT_APPLICABLE_APPEARANCE_KEY_PATH"
                record["first_input_host_value"] = None
        except Exception as exc:  # one bad request must not sink the batch
            record["status"] = "ERROR"
            record["error"] = f"{type(exc).__name__}: {exc}"
        records.append(record)
    resolved = sum(1 for r in records if r.get("status") == "RESOLVED")
    mapped = sum(1 for r in records if r.get("host_appearance_variant_binding_status")
                 == "VARIANT_INDEX_MAPPED_BY_UNIQUE_BYTE_IDENTICAL_NATIVE_KEY_WINDOW")
    descriptor_ok = sum(1 for r in records
                        if r.get("first_input_status") == "DESCRIPTOR_IDENTITY_TRANSLATED")
    descriptor_gap = sum(1 for r in records if str(r.get("first_input_status", "")).startswith("DESCRIPTOR_WITHOUT"))
    appearance_installable = sum(1 for r in records
                                 if r.get("appearance_target_status")
                                 == "PRIVATE_APPEARANCE_ROW_INSTALLABLE")
    return {
        "schema": "aio.cmx2.personnel-profile-root-requests.wave64.v1",
        "request_count": len(requests),
        "resolved_count": resolved,
        "error_count": len(requests) - resolved,
        "host_appearance_variant_mapped_count": mapped,
        "appearance_target_installable_count": appearance_installable,
        "first_input_translated_count": descriptor_ok,
        "first_input_unproven_count": descriptor_gap,
        "records": records,
    }


def derive_template_profile_contexts(template_entries: list[dict[str, Any]], *,
                                     root: Path | None = None,
                                     projection: dict[str, Any] | None = None,
                                     appearance_private_rows: dict[str, Any] | None = None,
                                     source_country_scope: int | None = None,
                                     template_countries: dict[int, int] | None = None
                                     ) -> dict[str, Any]:
    """Per-template profile-context derivation for the root slice builder.

    Each entry: ``{"template_id": int, "source_profile_definition_index": int
    (soldier template +0x08), "context": <one-kind document>}``. The context's
    first/second (or appearance key) must be supplied explicitly by the caller;
    this adapter validates geometry and value ranges and NEVER invents a missing
    input.

    When ``root`` is supplied the context is actually resolved through the
    reviewed selector (and, when ``appearance_private_rows`` is supplied, through
    the appearance owner's real row identity). The resolution is attached to the
    context document as ``resolution``/``source_appearance_result_id``/
    ``appearance_target`` and the template stays typed-unresolved when the
    selected source result has no installable appearance target. A context whose
    explicit first input names another source country than ``source_country_scope``
    is unresolved: the scoped profile compiler would drop that entry, so carrying
    the row as if it covered this unit would be silent country substitution.

    Output feeds personnel_dependency_slice contexts directly:
    ``{"<template_id>": <context document>}`` plus typed unresolved entries
    carrying the exact missing inputs. The container schema stays wave63 because
    the mapping shape is unchanged; the context document itself is wave64.
    """
    root_path = _project_root(root) if root is not None else None
    contexts: dict[str, Any] = {}
    unresolved: list[dict[str, Any]] = []
    resolved_count = 0
    installable_count = 0
    for entry in template_entries:
        if not isinstance(entry, dict):
            unresolved.append({"template_id": None, "status": "INVALID_ENTRY",
                               "reason_code": "PROFILE_CONTEXT_ENTRY_NOT_OBJECT"})
            continue
        template_id = entry.get("template_id")
        index = entry.get("source_profile_definition_index")
        if type(template_id) is not int or type(index) is not int or index < 0:
            unresolved.append({"template_id": template_id, "status": "INVALID_ENTRY",
                               "reason_code": "TEMPLATE_ID_OR_PROFILE_INDEX_NOT_INT"})
            continue
        context = entry.get("context")
        if context is None:
            unresolved.append({
                "template_id": template_id, "status": "UNRESOLVED",
                "reason_code": "PROFILE_SELECTOR_CONTEXT_REQUIRED",
                "source_profile_definition_index": index,
                "required_inputs": ("one context kind document: EXPLICIT(selector_inputs "
                                    "{first,second,third,fourth}) / DEFINITION_INSTANCE("
                                    "instance_selector_first,instance_selector_second) / "
                                    "UNIT_INSTANCE(unit_instance{info_04,info_08,info_24},"
                                    "ammo_selection_result) / UNIT_FILE_APPEARANCE_KEY("
                                    "unit_file_appearance_key 0..19)"),
            })
            continue
        if not isinstance(context, dict) or context.get("kind") not in CONTEXT_KINDS:
            unresolved.append({"template_id": template_id, "status": "UNRESOLVED",
                               "reason_code": "PROFILE_CONTEXT_KIND_UNKNOWN",
                               "source_profile_definition_index": index,
                               "detail": f"kind must be one of {', '.join(CONTEXT_KINDS)}"})
            continue
        if (context.get("kind") == "UNIT_FILE_APPEARANCE_KEY"
                and (type(context.get("unit_file_appearance_key")) is not int
                     or not 0 <= context["unit_file_appearance_key"]
                     <= SOURCE_APPEARANCE_KEY_IDENTITY_LIMIT)):
            unresolved.append({"template_id": template_id, "status": "UNRESOLVED",
                               "reason_code": "APPEARANCE_KEY_OUTSIDE_CAPTURED_TABLE",
                               "source_profile_definition_index": index,
                               "detail": ("no root->unit-file key capture exists; a key "
                                          f"0..{SOURCE_APPEARANCE_KEY_IDENTITY_LIMIT} from "
                                          "an actual capture is required")})
            continue
        if (context.get("kind") == "EXPLICIT"
                and isinstance(context.get("selector_inputs"), dict)):
            declared_country = (entry.get("source_country_descriptor_index")
                                if entry.get("source_country_descriptor_index") is not None
                                else ((template_countries or {}).get(template_id)
                                      if template_countries is not None
                                      else source_country_scope))
            first = context["selector_inputs"].get("first")
            if (declared_country is not None
                    and type(first) is int
                    and first != SELECTOR_WILDCARDS["first"]
                    and first != declared_country):
                unresolved.append({
                    "template_id": template_id, "status": "UNRESOLVED",
                    "reason_code": "SELECTOR_FIRST_OUTSIDE_DECLARED_SOURCE_COUNTRY",
                    "source_profile_definition_index": index,
                    "declared_source_country_scope": declared_country,
                    "selector_first": first,
                    "detail": ("the profile row is compiled for the template's real "
                               "source country; this unit would silently lose its "
                               "selector result, so the context is refused"),
                })
                continue
        if (context.get("kind") == "DEFINITION_INSTANCE"
                and template_countries is not None):
            declared_country = (entry.get("source_country_descriptor_index")
                                if entry.get("source_country_descriptor_index") is not None
                                else template_countries.get(template_id))
            first = context.get("instance_selector_first")
            if (declared_country is not None and type(first) is int
                    and first != declared_country):
                unresolved.append({
                    "template_id": template_id, "status": "UNRESOLVED",
                    "reason_code": "DEFINITION_FIRST_DISAGREES_WITH_TEMPLATE_COUNTRY",
                    "source_profile_definition_index": index,
                    "template_source_country": declared_country,
                    "definition_selector_first": first,
                })
                continue
        document = dict(context)
        document["source_profile_definition_index"] = index
        if root_path is not None:
            try:
                resolution = resolve_source_profile_context(
                    root_path, source_profile_definition_index=index,
                    projection=projection, context=context,
                    appearance_private_rows=appearance_private_rows)
            except Exception as exc:  # one bad entry must not sink the batch
                document["resolution_status"] = "RESOLUTION_ERROR"
                document["resolution_error"] = f"{type(exc).__name__}: {exc}"
                unresolved.append({
                    "template_id": template_id, "status": "RESOLUTION_ERROR",
                    "reason_code": "PROFILE_CONTEXT_RESOLUTION_ERROR",
                    "source_profile_definition_index": index,
                    "error": document["resolution_error"],
                })
            else:
                deps = resolution["dependencies"]
                document["resolution_status"] = "RESOLVED"
                document["resolution"] = resolution
                document["source_appearance_result_id"] = deps["source_appearance_result_id"]
                document["appearance_target"] = deps.get("appearance_target")
                document["appearance_target_status"] = deps.get("appearance_target_status")
                document["host_appearance_identity_status"] = deps.get(
                    "host_appearance_identity_status")
                resolved_count += 1
                if deps.get("appearance_target_status") == "PRIVATE_APPEARANCE_ROW_INSTALLABLE":
                    installable_count += 1
                else:
                    unresolved.append({
                        "template_id": template_id,
                        "status": "UNRESOLVED_APPEARANCE_TARGET",
                        "reason_code": deps.get("appearance_target_status")
                        or "APPEARANCE_TARGET_MAP_NOT_PROVIDED",
                        "source_profile_definition_index": index,
                        "source_appearance_result_id": deps["source_appearance_result_id"],
                        "appearance_target": deps.get("appearance_target"),
                        "detail": ("the selected source FF0 result has no installable target "
                                   "row in the appearance artifact; a complete profile row "
                                   "cannot carry it"),
                    })
        contexts[str(template_id)] = document
    derived_countries = (
        sorted({entry.get("source_country_descriptor_index")
                for entry in template_entries
                if isinstance(entry, dict)
                and type(entry.get("source_country_descriptor_index")) is int})
        if template_countries is not None else None)
    return {
        "schema": "aio.cmx2.personnel-profile-template-contexts.wave63.v1",
        "contexts": contexts,
        "unresolved": unresolved,
        "source_country_scope": (derived_countries
                                 if template_countries is not None
                                 else source_country_scope),
        "source_country_descriptor_indices": derived_countries,
        "resolved_count": len(contexts),
        "selector_resolved_count": resolved_count,
        "appearance_installable_count": installable_count,
        "unresolved_count": len(unresolved),
    }


def build_root_profile_stage(root: Path, *,
                             template_profile_indices: dict[int, Any],
                             source_country_descriptor_index: Any,
                             sub_variant_index: Any = SOURCE_SUB_VARIANT_WILDCARD,
                             projection: dict[str, Any] | None = None,
                             appearance_private_rows: dict[str, Any] | None = None,
                             source_country_scope: int | None = None,
                             template_countries: dict[int, int] | None = None,
                             country_placement: dict[int, int] | None = None
                             ) -> dict[str, Any]:
    """One generic entry: root templates -> profile contexts -> requests -> targets.

    This is the production entry the root batch helper calls.  It performs the
    whole profile stage for *every* template the caller derived from the root
    closure (SoldierTemplates and crew-definition reader rows alike) instead of
    seeding template ids without a resolver call:

    1. :func:`build_root_template_entries` reads each template's own +0x08
       profile row and builds the definition-time selector context from the
       explicit ``source_country_descriptor_index`` and ``sub_variant_index``
       (the native FUN_0072EFB0 normalization runs for a real sub-variant);
    2. :func:`derive_template_profile_contexts` actually resolves every entry
       through the reviewed chooser and the appearance owner's real row
       identity;
    3. :func:`root_profile_requests` + :func:`resolve_root_profile_requests`
       emit the per-request batch document the pack stage consumes;
    4. the source appearance results the profile rows need are collected into
       ``appearance_requirements`` with their resolved four-domain targets.

    A template whose profile row is missing, whose sub-variant is not invariant,
    whose first input is outside the declared source country, or whose selected
    result has no installable appearance row stays typed-unresolved with the
    exact reason; nothing is defaulted.

    When ``template_countries``/``country_placement`` are supplied, each template
    uses its own source country from the real purchase/ownership context and the
    rows are compiled per referenced country through the declared host-slot
    placement; ``source_country_descriptor_index`` is then only the fallback for
    templates the map does not name.
    """
    root = _project_root(root)
    projection = projection or build_profile_projection(root)
    entries_document = build_root_template_entries(
        template_profile_indices=template_profile_indices,
        source_country_descriptor_index=source_country_descriptor_index,
        projection=projection,
        sub_variant_index=sub_variant_index,
        template_countries=template_countries)
    contexts_document = derive_template_profile_contexts(
        entries_document["entries"], root=root, projection=projection,
        appearance_private_rows=appearance_private_rows,
        source_country_scope=(None if template_countries is not None else
                              (source_country_scope
                               if source_country_scope is not None
                               else source_country_descriptor_index)),
        template_countries=template_countries)
    requests = root_profile_requests(entries_document["entries"])
    resolution_batch = resolve_root_profile_requests(
        root, requests, projection=projection,
        appearance_private_rows=appearance_private_rows)
    requirements: dict[int, dict[str, Any]] = {}
    for record in resolution_batch["records"]:
        result_id = record.get("source_appearance_result_id")
        if not isinstance(result_id, int):
            continue
        target = record.get("appearance_target") or {}
        entry = requirements.setdefault(result_id, {
            "source_appearance_result_id": result_id,
            "appearance_target_status": record.get("appearance_target_status"),
            "appearance_target": target,
            "required_by_templates": [],
        })
        entry["required_by_templates"].append({
            "template_id": record.get("source_template_id"),
            "request_id": record.get("request_id"),
            "source_profile_definition_index": record.get(
                "source_profile_definition_index"),
            "status": record.get("status"),
        })
    installable = sum(1 for entry in requirements.values()
                      if entry["appearance_target_status"]
                      == "PRIVATE_APPEARANCE_ROW_INSTALLABLE")
    profile_row_compilations = compile_root_profile_rows(
        projection=projection,
        template_records=resolution_batch["records"],
        appearance_private_rows=appearance_private_rows,
        source_country_scope=(None if country_placement is not None else
                              (source_country_scope
                               if source_country_scope is not None
                               else source_country_descriptor_index)),
        template_countries=template_countries,
        country_placement=country_placement)
    return {
        "schema": "aio.cmx2.personnel-root-profile-stage.v1",
        "source_country_descriptor_index": source_country_descriptor_index,
        "source_country_descriptor_indices": profile_row_compilations.get(
            "source_country_descriptor_indices"),
        "host_slot_placement": ({str(key): value
                                 for key, value in sorted(country_placement.items())}
                                if country_placement is not None else None),
        "template_source_countries": entries_document.get(
            "template_source_countries"),
        "sub_variant_index": sub_variant_index,
        "source_country_scope": contexts_document["source_country_scope"],
        "template_entries": entries_document,
        "contexts": contexts_document,
        "root_profile_requests": resolution_batch,
        "appearance_requirements": [requirements[key]
                                    for key in sorted(requirements)],
        "profile_row_compilations": profile_row_compilations,
        "summary": {
            "template_count": len(template_profile_indices),
            "entry_count": len(entries_document["entries"]),
            "entry_refusal_count": len(entries_document["refusals"]),
            "context_count": contexts_document["resolved_count"],
            "selector_resolved_count": contexts_document["selector_resolved_count"],
            "appearance_installable_count": contexts_document[
                "appearance_installable_count"],
            "unresolved_count": contexts_document["unresolved_count"],
            "profile_request_count": resolution_batch["request_count"],
            "profile_request_resolved_count": resolution_batch["resolved_count"],
            "appearance_result_requirement_count": len(requirements),
            "appearance_result_installable_count": installable,
            "source_country_descriptor_indices": profile_row_compilations[
                "summary"].get("source_country_descriptor_indices"),
            "host_slot_placement": ({str(key): value
                                     for key, value in sorted(country_placement.items())}
                                    if country_placement is not None else None),
            "profile_row_count": profile_row_compilations["summary"][
                "profile_row_count"],
            "profile_row_complete_count": profile_row_compilations["summary"][
                "complete_profile_row_count"],
            "profile_row_installable_count": profile_row_compilations["summary"][
                "installable_profile_row_count"],
            "profile_row_blocked_count": profile_row_compilations["summary"][
                "blocked_profile_row_count"],
            "profile_row_missing_appearance_result_ids": profile_row_compilations[
                "summary"]["missing_appearance_result_ids"],
            "runtime_ready": False,
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--selector-context", type=Path,
                        help="JSON object with source_profile_definition_index and selector_inputs {first,second,third,fourth}; all are explicit CMBS DWORD values")
    parser.add_argument("--profile-requests", type=Path,
                        help="JSON array of root-driven profile stage requests; each carries source_profile_definition_index plus one context form (kind/selector_inputs as in --selector-context) and an optional request_id")
    parser.add_argument("--skin-catalog", type=Path,
                        help="optional explicit source skin-candidate JSON; without it, only profile and static FF0 dependencies are resolved")
    parser.add_argument("--host-profile-reads", type=Path,
                        help="optional native exact-read bundle for host profile rows referenced by captured template reader windows")
    parser.add_argument("--skip-matrix", action="store_true",
                        help="omit the 5 rows x 48 entry selector matrix; the matrix runs by default")
    args = parser.parse_args()
    result = build_profile_projection(args.root, host_profile_reads_path=args.host_profile_reads)
    if not args.skip_matrix:
        result["selector_matrix"] = summarize_selector_matrix(result)
    if args.selector_context:
        context = _load(args.selector_context)
        result["explicit_source_context_resolution"] = resolve_source_profile_context(
            args.root,
            source_profile_definition_index=context.get("source_profile_definition_index"),
            selector_inputs=context.get("selector_inputs"),
            projection=result,
            skin_catalog=args.skin_catalog,
            context=context,
        )
    elif args.skin_catalog:
        parser.error("--skin-catalog requires --selector-context")
    if args.profile_requests:
        requests = _load_any(args.profile_requests)
        if not isinstance(requests, list):
            raise ValueError("--profile-requests must contain a JSON array")
        result["root_profile_requests"] = resolve_root_profile_requests(
            args.root, requests, projection=result, skin_catalog=args.skin_catalog)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result["summary"], sort_keys=True))
    if "selector_matrix" in result:
        matrix = result["selector_matrix"]
        print(json.dumps({key: matrix[key] for key in (
            "entries_scanned", "entries_scored", "entries_blocked_by_terminator",
            "distinct_contexts", "resolutions", "selection_by_selector_index",
            "selection_paths", "candidate_count_histogram")}, sort_keys=True))
    if "explicit_source_context_resolution" in result:
        selection = result["explicit_source_context_resolution"]["selection"]
        print(json.dumps({key: selection[key] for key in (
            "selected_source_profile_definition_index", "selection_path",
            "selected_selector_index", "selected_source_appearance_result_id",
            "selected_selector_score", "selected_candidate_count")}, sort_keys=True))
    if "root_profile_requests" in result:
        batch = result["root_profile_requests"]
        print(json.dumps({key: batch[key] for key in (
            "request_count", "resolved_count", "error_count",
            "host_appearance_mapped_count", "first_input_translated_count",
            "first_input_unproven_count")}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
