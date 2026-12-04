"""Consumer-evidenced field augmentation for CMBS vehicle source rows.

The module is intentionally input-stage explicit: ``raw_bytes`` is the static
PE row image (the pre-normalizer row bytes used by the source-field CLI), never
the stage-2 bytes produced by ``FUN_0077FD90``.  It adds only field positions
whose offset/width/consumer path is backed by the saved native evidence and
leaves every other byte to the existing parser accounting.

No host row, template, identity, Ammo crosswalk, station-descriptor crosswalk,
or global lookup-table contents are resolved here.  A source field that indexes
a title-local table is reported as such in ``source_references`` (the canonical
``{identity_domain, target_rows, referenced_by, field_references}`` envelope
used by the other CMBS source domains, with the per-field entries unchanged
inside ``field_references``); a missing table geometry is explicitly marked
unresolved instead of being replaced by a same-number host value.  The empty
``target_rows`` / ``referenced_by`` lists are this layer's scope, not a claim
about the row's edges: the parser's linkage layer fills them from emitted rows.

The public entry point is ``augment_vehicle_source_fields``.  It returns the
four keys required by the parser integration: ``decoded_fields``,
``consumer_subviews``, ``source_references`` and ``evidence_scope``.
"""

from __future__ import annotations

import re
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

# Canonical accounting/field constructors live in parser_cmbs.  They are
# imported rather than reimplemented so this module cannot drift from the
# source-field schema or introduce a second float/evidence policy.
# The canonical constructors and Ammo geometry are imported lazily where used
# so that parser_cmbs can import this module without a module-initialization
# cycle.  The imported objects are exactly parser_cmbs._field_entry,
# parser_cmbs._finite_float, and the parser's AMMO_BASE_VA/AMMO_STRIDE/
# AMMO_COUNT constants; no local duplicate implementation or value copy is
# kept.


# ---------------------------------------------------------------------------
# Proven row geometry
# ---------------------------------------------------------------------------

VEHICLE_ROW_SIZE = 0x26A8

INLINE_CATEGORY_BASE = 0x0258
INLINE_CATEGORY_STRIDE = 0x44
INLINE_CATEGORY_COUNT = 14
INLINE_CATEGORY_KEY_OFFSET = 0x00
INLINE_CATEGORY_SUBKEY_OFFSET = 0x04
INLINE_CATEGORY_MECHANIC_OFFSET = 0x0C
INLINE_CATEGORY_ANGLE_OFFSET = 0x10
INLINE_CATEGORY_INIT_SCALAR_OFFSET = 0x1C

PROPERTY_BASE = 0x0610
PROPERTY_STRIDE = 0x6E
PROPERTY_COUNT = 31
PROPERTY_TERMINATOR_OFFSET = 0x00
PROPERTY_KEY_OFFSET = 0x04
PROPERTY_SIDE_MAP_SLOT_OFFSET = 0x1C
PROPERTY_SIDE_MAP_GUARD_OFFSET = 0x20
PROPERTY_STAGE1_SELECTOR_OFFSET = 0x28
PROPERTY_MECHANIC_OFFSETS = (0x2A, 0x2E, 0x3C, 0x40, 0x52, 0x56)

STATION_BASE = 0x16C6
STATION_STRIDE = 0x76
STATION_COUNT = 20
STATION_DESCRIPTOR_OFFSET = 0x00
STATION_CONDITIONAL_FLAG_OFFSET = 0x46

KEYED_BASE = 0x1FFE
KEYED_STRIDE = 0x26
KEYED_COUNT = 29
KEYED_KEY_OFFSET = 0x00
KEYED_SUBKEY_OFFSET = 0x04
KEYED_PREDICATE_A_OFFSET = 0x06
KEYED_PREDICATE_B_OFFSET = 0x0A
KEYED_RESULT_ID_OFFSET = 0x0E
KEYED_ANGLE_OFFSET = 0x16

REMAP_SELECTOR_OFFSET = 0x244C
INVENTORY_A_BASE = 0x249C
INVENTORY_B_BASE = 0x2512
INVENTORY_SLOT_COUNT = 7
INVENTORY_PAIR_STRIDE = 0x08
INVENTORY_ID_OFFSET = 0x00
INVENTORY_COUNT_OFFSET = 0x04

SELECTOR_OFFSET = 0x01E0
CONSTRUCTOR_SCALAR_OFFSET = 0x021A
INTERACTION_FLOAT_OFFSETS = (0x01E4, 0x01EC, 0x01F0, 0x01F4, 0x01F8, 0x01FC)
CORE_DYNAMIC_FLOAT_OFFSETS = (0x0230, 0x0234)

# Header scalars whose source consumer site is established for the whole
# vehicle family, not for one vehicle.  Every offset here is row-relative and
# every one of the 89 source rows is read through the same site.
PHYSICAL_SCALAR_1_OFFSET = 0x01E8
CLASS_RECORD_INDEX_OFFSET = 0x0204
PRESENCE_DWORD_OFFSET = 0x020C
FLAG_BYTE_OFFSET = 0x0210
PHYSICAL_SCALAR_7_OFFSET = 0x021E
FX_FACTOR_INDEX_OFFSET = 0x023C
MOBILITY_QUOTIENT_OFFSET = 0x0244
FX_LOOP_IDLE_INDEX_OFFSET = 0x024C
FX_LOOP_MOVE_INDEX_OFFSET = 0x0250

# Title-local tables the fields above index.  Only geometry proven by the
# consumer instruction is recorded; capacities are read extents, not bounds.
CLASS_RECORD_TABLE_SOURCE = 0x00B92F24
CLASS_RECORD_TABLE_HOST = 0x00B8BED4
CLASS_RECORD_STRIDE = 0x2C
CLASS_RECORD_READ_RECORDS = 46
CLASS_RECORD_CONSUMED_OFFSET = 0x00
FX_FACTOR_ARRAY_SOURCE = 0x00B94B44
FX_FACTOR_ARRAY_SOURCE_VIEW_B = 0x00B94B48
FX_FACTOR_STRIDE = 0x0C
FX_FACTOR_PROVEN_MAX = 3
FX_RECORD_TABLE_SOURCE = 0x00B7D4AC
FX_RECORD_STRIDE = 0x3C
FX_RECORD_CONSUMED_OFFSET = 0x00
FX_RECORD_NAME_OFFSET = 0x0C

# Generic fields that the parser currently emits as u32/f32 UNKNOWN and that
# are replaced by a more precise consumer field.  Only these offsets are
# dropped; every other generic UNKNOWN field remains untouched.
_SUPERSEDED_GENERIC_OFFSETS = frozenset(
    {
        SELECTOR_OFFSET,
        0x01E4,
        PHYSICAL_SCALAR_1_OFFSET,
        0x01EC,
        0x01F0,
        0x01F4,
        0x01F8,
        0x0230,
        0x0234,
    }
)

_CREW_FIELD_RE = re.compile(r"^crew_station_u32\[2\]\[\d+\]$")
_SUBSYSTEM_FIELD_RE = re.compile(r"^subsystem_category\[\d+\]$")
_STATION_FIELD_RE = re.compile(r"^station_descriptor\[\d+\]$")

# ---------------------------------------------------------------------------
# Small native-value helpers
# ---------------------------------------------------------------------------


def _u8(raw_bytes: bytes, offset: int) -> int:
    return raw_bytes[offset]


def _u16(raw_bytes: bytes, offset: int) -> int:
    return struct.unpack_from("<H", raw_bytes, offset)[0]


def _u32(raw_bytes: bytes, offset: int) -> int:
    return struct.unpack_from("<I", raw_bytes, offset)[0]


def _f32(raw_bytes: bytes, offset: int) -> float:
    return struct.unpack_from("<f", raw_bytes, offset)[0]


def _add_field(
    raw_bytes: bytes,
    fields: List[Dict[str, Any]],
    offset: int,
    width: int,
    encoding: str,
    name: str,
    value: Any,
    evidence: str,
    semantics: str,
) -> str:
    """Adds one field unless an exact-range field already exists.

    An exact existing field is reused instead of being duplicated, so the
    parser's byte accounting sees one owner for that range.  Partial overlaps,
    if any, are reported only by the canonical ``_build_field_accounting``;
    this module keeps no second overlap ledger.
    """
    for existing in fields:
        if existing.get("offset") == offset and existing.get("width") == width:
            return str(existing.get("name", name))
    from parser_cmbs import _field_entry

    fields.append(
        _field_entry(
            raw_bytes,
            offset,
            width,
            encoding,
            name,
            value,
            evidence,
            semantics,
        )
    )
    return name


# ---------------------------------------------------------------------------
# Superseded generic fields
# ---------------------------------------------------------------------------


def _superseded_reason(field: Dict[str, Any]) -> Optional[str]:
    name = str(field.get("name", ""))
    offset = field.get("offset")
    width = field.get("width")

    if name == "keyed_record_key[0]":
        return (
            "superseded by the unified 29-slot keyed-record field set; the "
            "single-slot field did not describe the full lookup table"
        )
    if _CREW_FIELD_RE.match(name):
        return (
            "superseded by 0x6E property-record consumer/normalizer fields; "
            "the legacy role_code/optic_code labels were not established"
        )
    if _SUBSYSTEM_FIELD_RE.match(name):
        return (
            "superseded by the inline category key field carrying consumer "
            "scan/terminator evidence"
        )
    if _STATION_FIELD_RE.match(name):
        return (
            "superseded by the consumer-linked station descriptor field; the "
            "offset/value are unchanged and the new field carries the "
            "0x00B94E44/0x1C source-domain reference"
        )
    if (
        field.get("evidence") == "UNKNOWN"
        and width == 4
        and offset in _SUPERSEDED_GENERIC_OFFSETS
    ):
        return (
            "generic u32/f32 UNKNOWN field intersects a proven consumer field; "
            "the generic range is split or replaced"
        )
    return None


def _split_superseded_fields(
    decoded_fields: List[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    kept: List[Dict[str, Any]] = []
    removed: List[Dict[str, Any]] = []
    for field in decoded_fields:
        reason = _superseded_reason(field)
        if reason is None:
            kept.append(dict(field))
            continue
        removed.append(
            {
                "name": field.get("name"),
                "offset": field.get("offset"),
                "width": field.get("width"),
                "encoding": field.get("encoding"),
                "reason": reason,
            }
        )
    return kept, removed


# ---------------------------------------------------------------------------
# Source-reference records
# ---------------------------------------------------------------------------


def _add_reference(
    references: List[Dict[str, Any]],
    raw_bytes: bytes,
    source_field: str,
    source_offset: int,
    source_width: int,
    source_value: int,
    target_domain: str,
    target_base: Optional[str],
    target_stride: Optional[int],
    target_field_offset: Optional[int],
    conditional: Optional[str],
    mapping_status: str,
    reason: str,
    **extra: Any,
) -> None:
    record: Dict[str, Any] = {
        "source_field": source_field,
        "source_offset": source_offset,
        "source_width": source_width,
        "source_raw_hex": raw_bytes[source_offset : source_offset + source_width].hex(),
        "source_value": source_value,
        "target_domain": target_domain,
        "target_base": target_base,
        "target_stride": target_stride,
        "target_field_offset": target_field_offset,
        "conditional": conditional,
        "mapping_status": mapping_status,
        "reason": reason,
    }
    record.update(extra)
    references.append(record)


# ---------------------------------------------------------------------------
# Inline category records
# ---------------------------------------------------------------------------


def _category_subview(
    raw_bytes: bytes,
    fields: List[Dict[str, Any]],
    subviews: List[Dict[str, Any]],
    references: List[Dict[str, Any]],
) -> None:
    from parser_cmbs import _finite_float

    keyed_record_zero_key = _u32(raw_bytes, KEYED_BASE)
    keys = [
        _u32(raw_bytes, INLINE_CATEGORY_BASE + index * INLINE_CATEGORY_STRIDE)
        for index in range(INLINE_CATEGORY_COUNT)
    ]
    stop_index: Optional[int] = next(
        (index for index, key in enumerate(keys) if key == 0), None
    )
    entries: List[Dict[str, Any]] = []

    for index in range(INLINE_CATEGORY_COUNT):
        base = INLINE_CATEGORY_BASE + index * INLINE_CATEGORY_STRIDE
        key = keys[index]
        subkey = _u8(raw_bytes, base + INLINE_CATEGORY_SUBKEY_OFFSET)
        initializer_active = stop_index is None or index < stop_index
        is_terminator = stop_index == index
        if initializer_active:
            initializer_position = "BEFORE_STOP"
        elif is_terminator:
            initializer_position = "TERMINATOR"
        else:
            initializer_position = "AFTER_STOP"
        # FUN_0078A010 scans all 14 entries unconditionally (0x0078A0D0..
        # 0x0078A0DB, CMP ESI,0xE).  The zero-key stop belongs only to the
        # FUN_0076CCF0 initializer scan, so the key/subkey/mechanic/angle
        # positions remain consumer candidates for every ordinal.
        status = "CONSUMED"

        names: List[str] = []

        names.append(
            _add_field(
                raw_bytes,
                fields,
                base + INLINE_CATEGORY_KEY_OFFSET,
                4,
                "u32",
                f"category_key[{index}]",
                key,
                "VERIFIED",
                "inline category DWORD compared with the requested vehicle/"
                "weapon class by FUN_0078A010, which scans all 14 entries; a "
                "zero key stops only the FUN_0076CCF0 initializer scan",
            )
        )

        names.append(
            _add_field(
                raw_bytes,
                fields,
                base + INLINE_CATEGORY_SUBKEY_OFFSET,
                1,
                "u8",
                f"category_subkey[{index}]",
                subkey,
                "VERIFIED",
                "category subkey byte compared by FUN_0078A010 for every "
                "scanned ordinal; the zero-key stop applies only to the "
                "FUN_0076CCF0 initializer",
            )
        )

        mechanic = _u32(raw_bytes, base + INLINE_CATEGORY_MECHANIC_OFFSET)
        mechanic_name = _add_field(
            raw_bytes,
            fields,
            base + INLINE_CATEGORY_MECHANIC_OFFSET,
            4,
            "u32",
            f"category_mechanic_index[{index}]",
            mechanic,
            "VERIFIED",
            "title-local index multiplied by 0x2C and used to read the source "
            "0x00B8469C mechanic slice (+0x00/+0x04/+0x0C); host table "
            "0x00B8D9CC is a distinct domain",
        )
        names.append(mechanic_name)
        _add_reference(
            references,
            raw_bytes,
            mechanic_name,
            base + INLINE_CATEGORY_MECHANIC_OFFSET,
            4,
            mechanic,
            "CMBS.vehicle_category_mechanic_lookup",
            "0x00B8469C",
            0x2C,
            0x00,
            "this category ordinal is selected by FUN_0078A010 from the 14 "
            "scanned entries",
            "TITLE_LOCAL_INDEX_NO_HOST_CROSSWALK",
            "FUN_0078A010 uses the selected category entry's +0x0C DWORD "
            "as an index into the source 0x2C-stride mechanic table; the "
            "host table is separate and is not substituted",
            target_fields=[
                {"offset": 0x00, "width": 4, "role": "consumed DWORD"},
                {"offset": 0x04, "width": 4, "role": "consumed DWORD"},
                {"offset": 0x0C, "width": 4, "role": "consumed float"},
            ],
        )

        angle = _f32(raw_bytes, base + INLINE_CATEGORY_ANGLE_OFFSET)
        names.append(
            _add_field(
                raw_bytes,
                fields,
                base + INLINE_CATEGORY_ANGLE_OFFSET,
                4,
                "f32",
                f"category_angle[{index}]",
                _finite_float(angle),
                "VERIFIED",
                "float read by FUN_007688B0 at row+0x268 and multiplied by "
                "0x35FA8E3C (0.017453292f) in the recursive angle path; the "
                "function scans the category array, and business name/unit "
                "remain unknown",
            )
        )

        init_scalar = _f32(raw_bytes, base + INLINE_CATEGORY_INIT_SCALAR_OFFSET)
        guarded = (
            initializer_active
            and keyed_record_zero_key == 1
            and key == 2
            and subkey == 0
        )
        init_evidence = "VERIFIED" if guarded else "INFERRED"
        names.append(
            _add_field(
                raw_bytes,
                fields,
                base + INLINE_CATEGORY_INIT_SCALAR_OFFSET,
                4,
                "f32",
                f"category_init_scalar[{index}]",
                _finite_float(init_scalar),
                init_evidence,
                "initializer scalar read by FUN_0076CCF0 only inside its "
                "keyed-record[0].key==1 branch, only for key==2/subkey==0, "
                "and only before the zero-key initializer terminator; the "
                "value is divided by 24.0f; other entries have no consumer "
                "evidence",
            )
        )

        entries.append(
            {
                "index": index,
                "offset": base,
                "status": status,
                "initializer_position": initializer_position,
                "field_names": names,
            }
        )

    subviews.append(
        {
            "name": "inline_category_entries",
            "base_offset": INLINE_CATEGORY_BASE,
            "stride": INLINE_CATEGORY_STRIDE,
            "entry_count": INLINE_CATEGORY_COUNT,
            "consumer_functions": ["FUN_0078A010", "FUN_007688B0", "FUN_0076CCF0"],
            "lookup_scan": {
                "consumer": "FUN_0078A010",
                "iterations": INLINE_CATEGORY_COUNT,
                "termination": (
                    "fixed 14-entry comparison loop at 0x0078A0D0..0x0078A0DB; "
                    "no zero-key break"
                ),
            },
            "scan_stop": (
                None
                if stop_index is None
                else {
                    "index": stop_index,
                    "offset": INLINE_CATEGORY_BASE
                    + stop_index * INLINE_CATEGORY_STRIDE,
                    "reason": (
                        "key DWORD == 0 terminates only the FUN_0076CCF0 "
                        "initializer scan; FUN_0078A010 still scans all 14 "
                        "entries"
                    ),
                }
            ),
            "entries": entries,
        }
    )


# ---------------------------------------------------------------------------
# 0x6E property records
# ---------------------------------------------------------------------------


def _property_subview(
    raw_bytes: bytes,
    fields: List[Dict[str, Any]],
    subviews: List[Dict[str, Any]],
    references: List[Dict[str, Any]],
) -> None:
    terminators = [
        _u32(raw_bytes, PROPERTY_BASE + index * PROPERTY_STRIDE)
        for index in range(PROPERTY_COUNT)
    ]
    stop_index: Optional[int] = next(
        (index for index, value in enumerate(terminators) if value == 0), None
    )
    entries: List[Dict[str, Any]] = []

    for index in range(PROPERTY_COUNT):
        base = PROPERTY_BASE + index * PROPERTY_STRIDE
        terminator = terminators[index]
        active = stop_index is None or index < stop_index
        is_terminator = stop_index == index
        if active:
            status = "CONSUMED"
        elif is_terminator:
            status = "TERMINATOR"
        else:
            status = "AFTER_TERMINATOR"

        names: List[str] = []

        term_evidence = "VERIFIED" if active or is_terminator else "INFERRED"
        names.append(
            _add_field(
                raw_bytes,
                fields,
                base + PROPERTY_TERMINATOR_OFFSET,
                4,
                "u32",
                f"property_terminator[{index}]",
                terminator,
                term_evidence,
                "property-record prefix DWORD read by FUN_0076CCF0; a zero "
                "value terminates the 0x6E-record scan, a nonzero value keeps "
                "the record active",
            )
        )

        key = _u16(raw_bytes, base + PROPERTY_KEY_OFFSET)
        names.append(
            _add_field(
                raw_bytes,
                fields,
                base + PROPERTY_KEY_OFFSET,
                2,
                "u16",
                f"property_key[{index}]",
                key,
                "INFERRED",
                "low WORD copied to a synthesized side-map row by the source "
                "normalizer; this is normalizer-stage structure, not a proven "
                "runtime consumer field",
            )
        )

        slot = _u8(raw_bytes, base + PROPERTY_SIDE_MAP_SLOT_OFFSET)
        names.append(
            _add_field(
                raw_bytes,
                fields,
                base + PROPERTY_SIDE_MAP_SLOT_OFFSET,
                1,
                "u8",
                f"property_side_map_slot[{index}]",
                slot,
                "INFERRED",
                "local side-map slot byte used by the source normalizer; "
                "0xFF means no slot unless the paired +0x20 guard is also zero",
            )
        )

        guard = _u32(raw_bytes, base + PROPERTY_SIDE_MAP_GUARD_OFFSET)
        names.append(
            _add_field(
                raw_bytes,
                fields,
                base + PROPERTY_SIDE_MAP_GUARD_OFFSET,
                4,
                "u32",
                f"property_side_map_guard[{index}]",
                guard,
                "INFERRED",
                "DWORD guard paired with the +0x1C slot byte in the source "
                "normalizer; not a proven runtime consumer field",
            )
        )

        stage1_selector = _u8(raw_bytes, base + PROPERTY_STAGE1_SELECTOR_OFFSET)
        names.append(
            _add_field(
                raw_bytes,
                fields,
                base + PROPERTY_STAGE1_SELECTOR_OFFSET,
                1,
                "u8",
                f"property_stage1_selector[{index}]",
                stage1_selector,
                "INFERRED",
                "pre-normalizer byte: the source normalizer turns zero into "
                "0xFF and routes a nonzero value through side-map allocation; "
                "this module preserves the raw PE/stage-1 value only",
            )
        )

        for position, offset in enumerate(PROPERTY_MECHANIC_OFFSETS):
            mechanic_id = _u32(raw_bytes, base + offset)
            evidence = "VERIFIED" if active else "INFERRED"
            field_name = _add_field(
                raw_bytes,
                fields,
                base + offset,
                4,
                "u32",
                f"property_mechanic_id[{index}][{position}]",
                mechanic_id,
                evidence,
                "property-record DWORD read by FUN_0076CCF0 and, when the id "
                "is neither 0 nor 1, used as a 0x10-stride index into the "
                "source 0x00B9449C mechanic chain; business name unknown",
            )
            names.append(field_name)
            if active and mechanic_id not in (0, 1):
                _add_reference(
                    references,
                    raw_bytes,
                    field_name,
                    base + offset,
                    4,
                    mechanic_id,
                    "CMBS.vehicle_property_mechanic_lookup",
                    "0x00B9449C",
                    0x10,
                    0x00,
                    "property record precedes the first zero terminator and "
                    "id is neither 0 nor 1",
                    "TITLE_LOCAL_INDEX_NO_HOST_CROSSWALK",
                    "FUN_0076CCF0 reads this DWORD, resolves it through "
                    "0x00B9449C, then uses 0x00A9BD0C (0x24 stride) and the "
                    "0x00AEFFB4/0x00AEFFAC arrays; the host chain is separate "
                    "and is not substituted",
                    target_secondary={
                        "base": "0x00A9BD0C",
                        "stride": 0x24,
                        "field_offset": 0x00,
                    },
                    target_arrays=[
                        {"base": "0x00AEFFB4", "stride": 0x1C, "role": "float"},
                        {"base": "0x00AEFFAC", "stride": 0x1C, "role": "byte"},
                    ],
                )

        entries.append(
            {
                "index": index,
                "offset": base,
                "status": status,
                "field_names": names,
            }
        )

    subviews.append(
        {
            "name": "property_records",
            "base_offset": PROPERTY_BASE,
            "stride": PROPERTY_STRIDE,
            "entry_count": PROPERTY_COUNT,
            "consumer_functions": ["FUN_0076CCF0"],
            "normalizer_function": "FUN_0077FD90",
            "legacy_label_note": (
                "the previous parser labels crew_station_u32[2] are not "
                "established role/optic semantics; these are 0x6E property "
                "records with their own terminator and normalizer controls"
            ),
            "scan_stop": (
                None
                if stop_index is None
                else {
                    "index": stop_index,
                    "offset": PROPERTY_BASE + stop_index * PROPERTY_STRIDE,
                    "reason": "property prefix DWORD == 0 terminates the scan",
                }
            ),
            "entries": entries,
        }
    )


# ---------------------------------------------------------------------------
# 29-slot keyed records
# ---------------------------------------------------------------------------


def _keyed_subview(
    raw_bytes: bytes,
    fields: List[Dict[str, Any]],
    subviews: List[Dict[str, Any]],
    references: List[Dict[str, Any]],
) -> None:
    from parser_cmbs import _finite_float

    entries: List[Dict[str, Any]] = []
    for index in range(KEYED_COUNT):
        base = KEYED_BASE + index * KEYED_STRIDE
        key = _u32(raw_bytes, base + KEYED_KEY_OFFSET)
        subkey = _u8(raw_bytes, base + KEYED_SUBKEY_OFFSET)
        predicate_a = _u32(raw_bytes, base + KEYED_PREDICATE_A_OFFSET)
        predicate_b = _u32(raw_bytes, base + KEYED_PREDICATE_B_OFFSET)
        result_id = _u32(raw_bytes, base + KEYED_RESULT_ID_OFFSET)
        angle = _f32(raw_bytes, base + KEYED_ANGLE_OFFSET)

        names: List[str] = []
        names.append(
            _add_field(
                raw_bytes,
                fields,
                base + KEYED_KEY_OFFSET,
                4,
                "u32",
                f"keyed_key[{index}]",
                key,
                "VERIFIED",
                "record DWORD +0x00 compared with the selected inline category "
                "key by FUN_0077F040; zero is a normal match value, not a "
                "table terminator",
            )
        )
        names.append(
            _add_field(
                raw_bytes,
                fields,
                base + KEYED_SUBKEY_OFFSET,
                1,
                "u8",
                f"keyed_subkey[{index}]",
                subkey,
                "VERIFIED",
                "record BYTE +0x04 compared with the selected inline category "
                "subkey",
            )
        )
        names.append(
            _add_field(
                raw_bytes,
                fields,
                base + KEYED_PREDICATE_A_OFFSET,
                4,
                "u32",
                f"keyed_predicate_a[{index}]",
                predicate_a,
                "VERIFIED",
                "record DWORD +0x06 compared with caller predicate A; zero is "
                "a wildcard in the consumer",
            )
        )
        names.append(
            _add_field(
                raw_bytes,
                fields,
                base + KEYED_PREDICATE_B_OFFSET,
                4,
                "u32",
                f"keyed_predicate_b[{index}]",
                predicate_b,
                "VERIFIED",
                "record DWORD +0x0A compared with caller predicate B; zero is "
                "a wildcard in the consumer",
            )
        )
        result_name = _add_field(
            raw_bytes,
            fields,
            base + KEYED_RESULT_ID_OFFSET,
            4,
            "u32",
            f"keyed_result_id[{index}]",
            result_id,
            "VERIFIED",
            "record DWORD +0x0E returned by FUN_0078A010 after the match wins "
            "the min/max selection; the value is a title-local index, not a "
            "host identity",
        )
        names.append(result_name)
        _add_reference(
            references,
            raw_bytes,
            result_name,
            base + KEYED_RESULT_ID_OFFSET,
            4,
            result_id,
            "CMBS.vehicle_keyed_result_lookup",
            "0x00B94274",
            0x1C,
            0x00,
            "the record must be selected by key/subkey/predicates before the "
            "consumer returns this +0x0E value",
            "TITLE_LOCAL_INDEX_NO_HOST_CROSSWALK",
            "FUN_0078A010 returns the record ID; FUN_0076CCF0 uses it as an "
            "index into 0x00B94274 and then reads a 0x14-stride scalar at "
            "0x00B94004; capacities and a host crosswalk are not established",
            target_secondary={
                "base": "0x00B94004",
                "stride": 0x14,
                "field_offset": 0x00,
            },
        )
        names.append(
            _add_field(
                raw_bytes,
                fields,
                base + KEYED_ANGLE_OFFSET,
                4,
                "f32",
                f"keyed_angle[{index}]",
                _finite_float(angle),
                "VERIFIED",
                "record float +0x16 loaded by FUN_0078A010 and multiplied by "
                "0x35FA8E3C in the angle path; raw sign is preserved",
            )
        )

        entries.append(
            {
                "index": index,
                "offset": base,
                "status": "CANDIDATE",
                "field_names": names,
            }
        )

    subviews.append(
        {
            "name": "keyed_records",
            "base_offset": KEYED_BASE,
            "stride": KEYED_STRIDE,
            "entry_count": KEYED_COUNT,
            "consumer_functions": ["FUN_0077F040", "FUN_0078A010"],
            "scan_stop": None,
            "excluded_normalizer_only_offsets": [0x12, 0x22],
            "lookup_fallback": {
                "domain": "CMBS.vehicle_keyed_default_record",
                "va": "0x00B95780",
                "record_size": KEYED_STRIDE,
                "return_condition": (
                    "no row-local key/subkey/predicate match among the 29 "
                    "keyed-record slots"
                ),
                "consumer": "FUN_0077F040 returns the literal; FUN_0078A010 "
                "consumes the returned record",
                "payload_consumption": [
                    {"offset": 0x0E, "width": 4, "role": "result id DWORD"},
                    {"offset": 0x16, "width": 4, "role": "angle float"},
                ],
                "payload_consumer_listing": [
                    "0078A71F MOVSS XMM0,dword ptr [ESI+0x16]",
                    "0078A7B4 MOV EAX,dword ptr [ESI+0xE]",
                    "0078A7D4 MOV EAX,dword ptr [ESI+0xE]",
                ],
                "source_provenance": (
                    "native return literal 0x00B95780 in the source listing; "
                    "this is not a row field and no row-relative offset or "
                    "raw row bytes are inferred for it"
                ),
                "host_default_not_used": "0x00B90470",
                "row_field": False,
                "contents_read_here": False,
                "mapping_status": "TITLE_LOCAL_FALLBACK_NO_HOST_CROSSWALK",
            },
            "entries": entries,
        }
    )


# ---------------------------------------------------------------------------
# 20 station records
# ---------------------------------------------------------------------------


def _station_subview(
    raw_bytes: bytes,
    fields: List[Dict[str, Any]],
    subviews: List[Dict[str, Any]],
    references: List[Dict[str, Any]],
) -> None:
    keyed_record_zero_key = _u32(raw_bytes, KEYED_BASE)
    entries: List[Dict[str, Any]] = []
    for index in range(STATION_COUNT):
        base = STATION_BASE + index * STATION_STRIDE
        descriptor_id = _u32(raw_bytes, base + STATION_DESCRIPTOR_OFFSET)
        descriptor_name = _add_field(
            raw_bytes,
            fields,
            base + STATION_DESCRIPTOR_OFFSET,
            4,
            "u32",
            f"station_descriptor[{index}]",
            descriptor_id,
            "VERIFIED",
            "leading DWORD station descriptor index read by FUN_0075F8A0 and "
            "FUN_007583F0; it selects a title-local 0x1C-stride descriptor row "
            "and is not a host descriptor ID",
        )
        _add_reference(
            references,
            raw_bytes,
            descriptor_name,
            base + STATION_DESCRIPTOR_OFFSET,
            4,
            descriptor_id,
            "CMBS.vehicle_station_descriptor",
            "0x00B94E44",
            0x1C,
            0x00,
            None,
            "TITLE_LOCAL_INDEX_NO_HOST_CROSSWALK",
            "FUN_0075F8A0 reads 0x00B94E44 + id*0x1C for the class dispatch "
            "and the case-3 payload at descriptor +0x0E; the host descriptor "
            "table 0x00B8E774 is a distinct domain",
            target_fields=[
                {"offset": 0x00, "width": 4, "role": "class selector"},
                {"offset": 0x0E, "width": 4, "role": "class-local payload id"},
            ],
        )

        flag = _u32(raw_bytes, base + STATION_CONDITIONAL_FLAG_OFFSET)
        flag_evidence = "VERIFIED" if keyed_record_zero_key == 1 else "INFERRED"
        flag_name = _add_field(
            raw_bytes,
            fields,
            base + STATION_CONDITIONAL_FLAG_OFFSET,
            4,
            "u32",
            f"station_conditional_flag[{index}]",
            flag,
            flag_evidence,
            "DWORD read by FUN_0076CCF0 at station entry +0x46 only in the "
            "descriptor class-1 branch when keyed record[0] +0x00 == 1; the "
            "descriptor class comes from the external descriptor table",
        )
        entries.append(
            {
                "index": index,
                "offset": base,
                "status": "CONSUMED_POSITION",
                "field_names": [descriptor_name, flag_name],
            }
        )

    subviews.append(
        {
            "name": "station_entries",
            "base_offset": STATION_BASE,
            "stride": STATION_STRIDE,
            "entry_count": STATION_COUNT,
            "consumer_functions": ["FUN_0075F8A0", "FUN_007583F0", "FUN_0076CCF0"],
            "scan_stop": None,
            "excluded_host_only_fields": [0x06, 0x0A, 0x10, 0x11, 0x40, 0x44, 0x4E, 0x52],
            "conditional_field_note": (
                "station +0x46 is consumed only in the descriptor class-1 "
                "branch when keyed record[0] +0x00 == 1; the class itself is "
                "read from the external descriptor table"
            ),
            "entries": entries,
        }
    )


# ---------------------------------------------------------------------------
# Inventory lists
# ---------------------------------------------------------------------------


def _inventory_subview(
    raw_bytes: bytes,
    fields: List[Dict[str, Any]],
    subviews: List[Dict[str, Any]],
    references: List[Dict[str, Any]],
) -> None:
    from parser_cmbs import AMMO_BASE_VA, AMMO_COUNT, AMMO_STRIDE

    lists: List[Dict[str, Any]] = []
    for list_name, base in (("a", INVENTORY_A_BASE), ("b", INVENTORY_B_BASE)):
        list_entries: List[Dict[str, Any]] = []
        for slot in range(INVENTORY_SLOT_COUNT):
            entry_base = base + slot * INVENTORY_PAIR_STRIDE
            ammo_id = _u32(raw_bytes, entry_base + INVENTORY_ID_OFFSET)
            count = _u32(raw_bytes, entry_base + INVENTORY_COUNT_OFFSET)

            count_name = _add_field(
                raw_bytes,
                fields,
                entry_base + INVENTORY_COUNT_OFFSET,
                4,
                "u32",
                f"inventory_{list_name}_count[{slot}]",
                count,
                "VERIFIED",
                "count DWORD read by FUN_0076CCF0 before deciding whether the "
                "paired id is added to the derived inventory list",
            )
            id_evidence = "VERIFIED" if count > 0 else "INFERRED"
            id_name = _add_field(
                raw_bytes,
                fields,
                entry_base + INVENTORY_ID_OFFSET,
                4,
                "u32",
                f"inventory_{list_name}_id[{slot}]",
                ammo_id,
                id_evidence,
                "title-local Ammo id paired with the count DWORD; the source "
                "consumer reads it only when count > 0 and adds it only when "
                "the id is nonzero",
            )
            if count > 0 and ammo_id != 0:
                _add_reference(
                    references,
                    raw_bytes,
                    id_name,
                    entry_base + INVENTORY_ID_OFFSET,
                    4,
                    ammo_id,
                    "CMBS.Ammo",
                    f"0x{AMMO_BASE_VA:08X}",
                    AMMO_STRIDE,
                    None,
                    "count > 0 and id != 0",
                    "TITLE_LOCAL_AMMO_ROW_INDEX_NO_HOST_CROSSWALK",
                    "FUN_0076CCF0 reads seven id/count pairs and calls the "
                    "source Ammo helper FUN_005C50F0; parser constants place "
                    f"the source Ammo row domain at AMMO_BASE_VA="
                    f"0x{AMMO_BASE_VA:08X}, stride 0x{AMMO_STRIDE:X}, "
                    f"helper iteration domain 0..{AMMO_COUNT - 1}. The id is "
                    "a title-local Ammo row index; no host Ammo ID crosswalk "
                    "is applied and no Ammo row field offset is asserted",
                    helper_function="FUN_005C50F0",
                    target_count=AMMO_COUNT,
                    count_scope="replacement_helper_index_domain",
                )

            list_entries.append(
                {
                    "slot": slot,
                    "offset": entry_base,
                    "status": "CONSUMED" if count > 0 else "STRUCTURAL_ID_ONLY",
                    "field_names": [id_name, count_name],
                }
            )
        lists.append(
            {
                "list": list_name,
                "base_offset": base,
                "slot_count": INVENTORY_SLOT_COUNT,
                "stride": INVENTORY_PAIR_STRIDE,
                "entries": list_entries,
            }
        )

    subviews.append(
        {
            "name": "inventory_lists",
            "consumer_functions": ["FUN_0076CCF0"],
            "lists": lists,
        }
    )


# ---------------------------------------------------------------------------
# Header scalars and remap selector
# ---------------------------------------------------------------------------


def _header_scalar_subview(
    raw_bytes: bytes,
    fields: List[Dict[str, Any]],
    subviews: List[Dict[str, Any]],
    references: List[Dict[str, Any]],
) -> None:
    from parser_cmbs import _finite_float

    names: List[str] = []

    selector = _u32(raw_bytes, SELECTOR_OFFSET)
    selector_name = _add_field(
        raw_bytes,
        fields,
        SELECTOR_OFFSET,
        4,
        "u32",
        f"native_selector[+0x{SELECTOR_OFFSET:04X}]",
        selector,
        "VERIFIED",
        "vehicle-row selector read by FUN_0076CCF0 at 0x0076DEFC and by the "
        "source normalizer FUN_0077FD90; it indexes a title-local 0x0A-stride "
        "dispatch table; the legacy label faction_id is not established",
    )
    names.append(selector_name)
    _add_reference(
        references,
        raw_bytes,
        selector_name,
        SELECTOR_OFFSET,
        4,
        selector,
        "CMBS.vehicle_selector_dispatch",
        "0x00B94B76",
        0x0A,
        0x00,
        None,
        "TITLE_LOCAL_INDEX_NO_HOST_CROSSWALK",
        "the paired consumers read row+0x1E0 and dispatch through "
        "0x00B94B76 + selector*0x0A; the host table 0x00B8F396 is a separate "
        "domain",
    )

    constructor_scalar = _u32(raw_bytes, CONSTRUCTOR_SCALAR_OFFSET)
    names.append(
        _add_field(
            raw_bytes,
            fields,
            CONSTRUCTOR_SCALAR_OFFSET,
            4,
            "u32",
            f"constructor_scalar[+0x{CONSTRUCTOR_SCALAR_OFFSET:04X}]",
            constructor_scalar,
            "VERIFIED",
            "DWORD read by FUN_00757750 as MOV ECX,[EAX+0xC4F23A] while "
            "initializing the Spottable base; the constructor can select row "
            "0x58 instead when its param_5 sentinel is 4, so this is the "
            "selected row's scalar and not necessarily the object +0x10C row",
        )
    )

    for offset in INTERACTION_FLOAT_OFFSETS:
        value = _f32(raw_bytes, offset)
        normalizer_note = (
            "this is a pre-normalizer input; FUN_0077FD90 may rewrite the "
            "+0x1F8/+0x1FC pair when its conditions hold"
            if offset in (0x01F4, 0x01F8, 0x01FC)
            else "consumer-linked float position"
        )
        names.append(
            _add_field(
                raw_bytes,
                fields,
                offset,
                4,
                "f32",
                f"consumer_float[+0x{offset:04X}]",
                _finite_float(value),
                "VERIFIED",
                "float position read by the paired interaction consumer "
                "FUN_00707610; business name and unit remain unknown; "
                + normalizer_note,
            )
        )

    for offset in CORE_DYNAMIC_FLOAT_OFFSETS:
        value = _f32(raw_bytes, offset)
        names.append(
            _add_field(
                raw_bytes,
                fields,
                offset,
                4,
                "f32",
                f"consumer_float[+0x{offset:04X}]",
                _finite_float(value),
                "VERIFIED",
                "float position read by the paired core-dynamic consumers "
                "FUN_0051FEA0/FUN_00520580 and FUN_006D7370; business name "
                "and unit remain unknown",
            )
        )

    remap = _u32(raw_bytes, REMAP_SELECTOR_OFFSET)
    remap_name = _add_field(
        raw_bytes,
        fields,
        REMAP_SELECTOR_OFFSET,
        4,
        "u32",
        "category_remap_index",
        remap,
        "VERIFIED",
        "row scalar read by FUN_0078A010 at 0x0078A052; it feeds the source "
        "category remap side tables and is not a host-global ID",
    )
    names.append(remap_name)
    _add_reference(
        references,
        raw_bytes,
        remap_name,
        REMAP_SELECTOR_OFFSET,
        4,
        remap,
        "CMBS.vehicle_category_remap",
        "0x00B92B40",
        0x1C,
        0x00,
        None,
        "TITLE_LOCAL_INDEX_NO_HOST_CROSSWALK",
        "source FUN_0078A010 reads row+0x244C at 0x0078A052, then "
        "0x0078A063/0x0078A06A/0x0078A06C compute ESI*7*4 and read "
        "[ESI*0x1C + 0x00B92B40]; the same row geometry is checked as a "
        "byte at 0x00B92B3C. The 0x1C source stride is proven by that "
        "listing; table capacity and physical origin remain UNKNOWN, and no "
        "host remap value is substituted",
        target_row_base="0x00B92B3C",
        companion_bases=[
            "0x00B92B3C",
            "0x00B92B2C",
            "0x00B92B30",
            "0x00B92B34",
        ],
        source_listing=[
            "0078a052 MOV ESI,dword ptr [EAX + 0xc5146c]",
            "0078a063 LEA EAX,[ESI*0x8 + 0x0]",
            "0078a06a SUB EAX,ESI",
            "0078a06c MOV EAX,dword ptr [EAX*0x4 + 0xb92b40]",
            "0078a083 CMP byte ptr [EAX*0x4 + 0xb92b3c],CL",
        ],
    )

    subviews.append(
        {
            "name": "header_scalars",
            "consumer_functions": [
                "FUN_00707610",
                "FUN_0051FEA0",
                "FUN_00520580",
                "FUN_006D7370",
                "FUN_00757750",
                "FUN_0076CCF0",
            ],
            "field_names": names,
        }
    )


# ---------------------------------------------------------------------------
# Mobility header scalars and their title-local index targets
# ---------------------------------------------------------------------------


def _mobility_header_subview(
    raw_bytes: bytes,
    fields: List[Dict[str, Any]],
    subviews: List[Dict[str, Any]],
    references: List[Dict[str, Any]],
) -> None:
    """Adds the source consumer fields of the vehicle mobility header block.

    Each entry names the source instruction that reads the offset.  Offsets
    that index a title-local table get a ``field_references`` entry with the
    proven base/stride and no host index; the sibling index fields (+0x208,
    +0x212, +0x216, +0x228, +0x22C, +0x254) are outside this slice and keep
    their existing UNKNOWN accounting.
    """
    from parser_cmbs import _finite_float

    names: List[str] = []

    physical_scalar_1 = _f32(raw_bytes, PHYSICAL_SCALAR_1_OFFSET)
    names.append(
        _add_field(
            raw_bytes,
            fields,
            PHYSICAL_SCALAR_1_OFFSET,
            4,
            "f32",
            f"physical_scalar[+0x{PHYSICAL_SCALAR_1_OFFSET:04X}]",
            _finite_float(physical_scalar_1),
            "VERIFIED",
            "MOVSS XMM1, dword ptr [ESI + 0x1E8] at 0x00778E2F in the CMBS "
            "consumer FUN_00778C30; the paired host site reads the same "
            "position as MOVSS XMM1,[ESI+0x110] at 0x0077163F in FUN_00771440 "
            "and the following consumer read is the declared host +0x118 <-> "
            "source +0x1F0 pair. Business name, unit "
            "and clamp behaviour remain UNKNOWN; the legacy normalized label "
            "'length_m' is not established and is not reused",
        )
    )

    class_record_index = _u32(raw_bytes, CLASS_RECORD_INDEX_OFFSET)
    class_record_name = _add_field(
        raw_bytes,
        fields,
        CLASS_RECORD_INDEX_OFFSET,
        4,
        "u32",
        f"class_record_index[+0x{CLASS_RECORD_INDEX_OFFSET:04X}]",
        class_record_index,
        "VERIFIED",
        "IMUL EAX, dword ptr [EAX + 0x204], 0x2C at 0x00785039 in the CMBS "
        "consumer FUN_00784E20; the product indexes the 0x2C-stride class "
        "record table and only record+0x00 is consumed there (compared "
        "against 0/2/3 or moved into a register). The value is a title-local "
        "class-record index: a zero is a real member, not a missing value",
    )
    names.append(class_record_name)
    _add_reference(
        references,
        raw_bytes,
        class_record_name,
        CLASS_RECORD_INDEX_OFFSET,
        4,
        class_record_index,
        "CMBS.vehicle_class_record",
        f"0x{CLASS_RECORD_TABLE_SOURCE:08X}",
        CLASS_RECORD_STRIDE,
        CLASS_RECORD_CONSUMED_OFFSET,
        None,
        "TITLE_LOCAL_INDEX_NO_HOST_CROSSWALK",
        "source FUN_00784E20 scales row+0x204 by 0x2C and reads "
        f"record+0x00 from 0x{CLASS_RECORD_TABLE_SOURCE:08X}; the same listing "
        "path in the host twin FUN_0077D560 scales row+0x12C into "
        f"0x{CLASS_RECORD_TABLE_HOST:08X}. The consumed byte is identical "
        "between the two tables for every record inside the read extent, so "
        "the host conversion is a plain numeric copy; that conversion belongs "
        "to vehicle_row_crosswalk and no host index is written here",
        table_read_records=CLASS_RECORD_READ_RECORDS,
        table_read_bytes=CLASS_RECORD_READ_RECORDS * CLASS_RECORD_STRIDE,
        host_table_base=f"0x{CLASS_RECORD_TABLE_HOST:08X}",
        read_extent_is_not_a_bound=True,
        consumed_record_field="+0x00 u32",
        host_conversion="numeric copy (vehicle_row_crosswalk)",
    )

    presence_dword = _u32(raw_bytes, PRESENCE_DWORD_OFFSET)
    names.append(
        _add_field(
            raw_bytes,
            fields,
            PRESENCE_DWORD_OFFSET,
            4,
            "u32",
            f"presence_dword[+0x{PRESENCE_DWORD_OFFSET:04X}]",
            presence_dword,
            "VERIFIED",
            "CMP dword ptr [EAX + 0x20C], 0x0 at 0x00763B67 in the CMBS "
            "consumer FUN_00763B40 (paired host site 0x0075BEF7 on +0x134 in "
            "FUN_0075BED0); a nonzero value gates the following virtual call, "
            "so the dword is reported verbatim and is NOT reduced to a "
            "boolean: the 89 source rows carry 0, 1 and 2, and those "
            "differences are part of the value",
        )
    )

    flag_byte = _u8(raw_bytes, FLAG_BYTE_OFFSET)
    names.append(
        _add_field(
            raw_bytes,
            fields,
            FLAG_BYTE_OFFSET,
            1,
            "u8",
            f"flag_byte[+0x{FLAG_BYTE_OFFSET:04X}]",
            flag_byte,
            "VERIFIED",
            "CMP byte ptr [EAX + 0x210], 0x0 at 0x00797EFB in the CMBS "
            "consumer FUN_00797310 (paired host site 0x007903CB on +0x138 in "
            "FUN_0078F7E0); the byte selects which constant pair the consumer "
            "uses. Only this byte is a row field: the selected constants are "
            "EXE build-time data and are not reported as row fields",
        )
    )

    physical_scalar_7 = _f32(raw_bytes, PHYSICAL_SCALAR_7_OFFSET)
    names.append(
        _add_field(
            raw_bytes,
            fields,
            PHYSICAL_SCALAR_7_OFFSET,
            4,
            "f32",
            f"physical_scalar[+0x{PHYSICAL_SCALAR_7_OFFSET:04X}]",
            _finite_float(physical_scalar_7),
            "VERIFIED",
            "MOVSS XMM0, dword ptr [EAX + 0x21E] at 0x007791C8 in the CMBS "
            "consumer FUN_00778C30 (paired host site 0x007719D8 on +0x146 in "
            "FUN_00771440, and the second paired consumer FUN_00791E90 at "
            "0x00791F56), followed by the same UCOMISS-against-0.0 gate. The "
            "offset is consumer-read on every row even though all 89 source "
            "rows carry 0.0, so a zero here is data and not an absent field",
        )
    )

    fx_factor_index = _u32(raw_bytes, FX_FACTOR_INDEX_OFFSET)
    fx_factor_name = _add_field(
        raw_bytes,
        fields,
        FX_FACTOR_INDEX_OFFSET,
        4,
        "u32",
        f"fx_factor_index[+0x{FX_FACTOR_INDEX_OFFSET:04X}]",
        fx_factor_index,
        "VERIFIED",
        "MOV EAX, dword ptr [ECX + 0x23C] at 0x0077DC54 in the CMBS consumer "
        "FUN_0077DBF0; the consumer forms idx*3 and the operand scale is 4, "
        "i.e. it indexes a stride-0xC factor record whose entry+0x00 and "
        "entry+0x04 are read as f32 (host twin FUN_007763E0 reads +0x164 the "
        "same way). The value is an integer index: the same bits as f32 would "
        "be denormals",
    )
    names.append(fx_factor_name)
    _add_reference(
        references,
        raw_bytes,
        fx_factor_name,
        FX_FACTOR_INDEX_OFFSET,
        4,
        fx_factor_index,
        "CMBS.vehicle_fx_factor",
        f"0x{FX_FACTOR_ARRAY_SOURCE:08X}",
        FX_FACTOR_STRIDE,
        0x00,
        None,
        "TITLE_LOCAL_INDEX_NO_HOST_CROSSWALK",
        "the two consumer views read entry+0x00 and entry+0x04 as f32; "
        f"source view A starts at 0x{FX_FACTOR_ARRAY_SOURCE:08X} and view B at "
        f"0x{FX_FACTOR_ARRAY_SOURCE_VIEW_B:08X} (entry+0x04). Host "
        "0x00B8F360/0x00B8F364 and source view A/B hold the same bytes for "
        f"indices 0..{FX_FACTOR_PROVEN_MAX} only; index "
        f"{FX_FACTOR_PROVEN_MAX + 1} already diverges in view B, so that is "
        "the proven domain and every one of the 89 source rows is inside it. "
        "The third dword of a record is an integer whose type is not "
        "established and is not claimed. The factor values are EXE "
        "build-time data, not row fields",
        proven_max_index=FX_FACTOR_PROVEN_MAX,
        companion_view_base=f"0x{FX_FACTOR_ARRAY_SOURCE_VIEW_B:08X}",
        factor_values_are_row_fields=False,
    )

    quotient = _f32(raw_bytes, MOBILITY_QUOTIENT_OFFSET)
    names.append(
        _add_field(
            raw_bytes,
            fields,
            MOBILITY_QUOTIENT_OFFSET,
            4,
            "f32",
            f"mobility_quotient_dividend[+0x{MOBILITY_QUOTIENT_OFFSET:04X}]",
            _finite_float(quotient),
            "VERIFIED",
            "three sites in the CMBS consumer FUN_00775A50, each with its own "
            "register and base: site 1 loads MOVSS XMM5,[EDI+0x244] at "
            "0x00775AAC, copies it with MOVAPS XMM1,XMM5 at 0x00775AB7 and "
            "divides it by [EDI+0x240] at 0x00775ABA, so the field is the "
            "numerator; that same site later divides the constant loaded from "
            "0x00BAEE1C by it (DIVSS XMM2,XMM5 at 0x00775AEC). Site 2 loads "
            "MOVSS XMM4,[EDI+0x244] at 0x00775DCB into XMM3 via MOVAPS "
            "XMM3,XMM4 and divides by the [EDI+0x240] load in XMM0 (MOVSS "
            "XMM0,[EDI+0x240] at 0x00775DE9, DIVSS XMM3,XMM0 at 0x00775DF4). "
            "Site 3 is the other-base form MOVSS XMM4,[EAX+0x244] at "
            "0x00775F15 with MOVSS XMM0,[EAX+0x240] at 0x00775F28 and DIVSS "
            "XMM3,XMM0 at 0x00775F33. The host twin FUN_0076E270 reads +0x16C "
            "as the numerator at 0x0076E2CC and divides by +0x168 at "
            "0x0076E2DA, so the 0x244/0x240 direction is instruction-pair "
            "aligned and not inferred. Both roles of the field (numerator of "
            "that quotient, and divisor of the 0x00BAEE1C scalar at site 1) "
            "are recorded; the name states the numerator role. Only the raw "
            "static f32 is reported. The effective stage "
            "(FUN_0073CF70, aio/db/derived/materialized_vehicles/"
            "cmbs_stage1.json) holds 6.5 at this offset for source rows "
            "60/71/73/76 whose raw bytes hold 0.0, because those rows meet the "
            "stage guard on +0x204; that inherited value is a later stage and "
            "is deliberately not substituted here, so the 5 source rows with "
            "raw 0.0 stay 0.0",
        )
    )

    fx_index_fields: List[Dict[str, Any]] = []
    for offset, role, mode, site in (
        (FX_LOOP_IDLE_INDEX_OFFSET, "idle", 0, "0x0078F090"),
        (FX_LOOP_MOVE_INDEX_OFFSET, "move", 1, "0x0078F0A3"),
    ):
        index = _u32(raw_bytes, offset)
        field_name = _add_field(
            raw_bytes,
            fields,
            offset,
            4,
            "u32",
            f"fx_loop_{role}_index[+0x{offset:04X}]",
            index,
            "VERIFIED",
            f"MOV EDX, dword ptr [EAX + 0x{offset:X}] at {site} in the CMBS "
            "consumer FUN_0078EF90, after the [obj+0x10C] row-pointer load at "
            "0x0078F08A/0x0078F09D; the value feeds the "
            f"select-{mode} branch and a SHL 4 / stride-0x3C lookup into the "
            "title-local FX record table. The two titles order those records "
            "differently, so the index is reported as a title-local record "
            "index and no host index is substituted",
        )
        names.append(field_name)
        fx_index_fields.append({"offset": offset, "name": field_name, "role": role})
        _add_reference(
            references,
            raw_bytes,
            field_name,
            offset,
            4,
            index,
            "CMBS.vehicle_fx_record",
            f"0x{FX_RECORD_TABLE_SOURCE:08X}",
            FX_RECORD_STRIDE,
            FX_RECORD_CONSUMED_OFFSET,
            None,
            "TITLE_LOCAL_INDEX_NO_HOST_CROSSWALK",
            "source FUN_0078EF90 reads row+0x24C for the idle selection and "
            "row+0x250 for the move selection, then indexes the 0x3C-stride "
            f"record table at 0x{FX_RECORD_TABLE_SOURCE:08X} and consumes "
            "record+0x00 as f32. The record name is the NUL-terminated string "
            f"at record+0x{FX_RECORD_NAME_OFFSET:X}, so the cross-title "
            "correspondence has to be keyed by that name and never by the "
            "number: source index 14 ('flames') is host index 24, and host "
            "record order inserts records 3/4 and 16..23 that the source table "
            "does not have. Record content is the host title's definition; a "
            "row remapped there reuses it",
            record_name_offset=FX_RECORD_NAME_OFFSET,
            name_keyed_crosswalk_required=True,
            selection_mode=mode,
            source_index_domain_note=(
                "observed values 0..14 in the source rows; the table read "
                "extent is not a proven code bound"
            ),
        )

    subviews.append(
        {
            "name": "mobility_header_scalars",
            "consumer_functions": [
                "FUN_00778C30",
                "FUN_00784E20",
                "FUN_00763B40",
                "FUN_00797310",
                "FUN_0077DBF0",
                "FUN_00775A50",
                "FUN_0078EF90",
            ],
            "field_names": names,
            "title_local_reference_fields": [
                {
                    "field": class_record_name,
                    "offset": CLASS_RECORD_INDEX_OFFSET,
                    "table_base": f"0x{CLASS_RECORD_TABLE_SOURCE:08X}",
                    "stride": CLASS_RECORD_STRIDE,
                },
                {
                    "field": fx_factor_name,
                    "offset": FX_FACTOR_INDEX_OFFSET,
                    "table_base": f"0x{FX_FACTOR_ARRAY_SOURCE:08X}",
                    "stride": FX_FACTOR_STRIDE,
                    "proven_max_index": FX_FACTOR_PROVEN_MAX,
                },
            ]
            + [
                {
                    "field": entry["name"],
                    "offset": entry["offset"],
                    "table_base": f"0x{FX_RECORD_TABLE_SOURCE:08X}",
                    "stride": FX_RECORD_STRIDE,
                    "selection_mode": entry["role"],
                }
                for entry in fx_index_fields
            ],
            "raw_stage_only_fields": [
                {
                    "field": f"mobility_quotient_dividend[+0x{MOBILITY_QUOTIENT_OFFSET:04X}]",
                    "offset": MOBILITY_QUOTIENT_OFFSET,
                    "reason": (
                        "reported from the static row image; the effective "
                        "stage FUN_0073CF70 rewrites it for rows that meet its "
                        "guard, and that inherited value is not substituted"
                    ),
                }
            ],
            "not_reduced_to_boolean": [
                f"presence_dword[+0x{PRESENCE_DWORD_OFFSET:04X}]",
                f"flag_byte[+0x{FLAG_BYTE_OFFSET:04X}]",
            ],
        }
    )


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------


def augment_vehicle_source_fields(
    raw_bytes: bytes,
    decoded_fields: list[dict],
) -> dict:
    """Adds consumer-evidenced fields to one CMBS vehicle source row.

    Parameters
    ----------
    raw_bytes:
        The exact 0x26A8-byte static PE row image.  This is the pre-normalizer
        input; stage-2 normalized bytes must not be supplied.
    decoded_fields:
        The parser's current decoded-field list for the same row.  The input
        list and its dictionaries are not mutated.

    Returns
    -------
    dict
        ``decoded_fields``, ``consumer_subviews``, ``source_references`` and
        ``evidence_scope``.  ``source_references`` is the canonical envelope
        ``{identity_domain, target_rows, referenced_by, field_references}``
        used by the other CMBS source domains; the field-level reference
        entries stay unchanged inside ``field_references``.  The empty
        ``target_rows`` / ``referenced_by`` lists state this layer's scope
        (a single static row, no PE handle, so no target row is read or
        emitted here); the parser's linkage layer fills them from the rows it
        really emitted.  The parser's own accounting helper remains the sole
        producer of unknown spans, overlap spans and byte totals.
    """
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise TypeError("raw_bytes must be bytes-like")
    if len(raw_bytes) != VEHICLE_ROW_SIZE:
        raise ValueError(
            f"vehicle row must be exactly 0x{VEHICLE_ROW_SIZE:X} bytes, "
            f"got 0x{len(raw_bytes):X}"
        )
    raw = bytes(raw_bytes)
    from parser_cmbs import AMMO_BASE_VA, AMMO_COUNT, AMMO_STRIDE

    fields, removed_fields = _split_superseded_fields(decoded_fields)
    subviews: List[Dict[str, Any]] = []
    references: List[Dict[str, Any]] = []

    _header_scalar_subview(raw, fields, subviews, references)
    _mobility_header_subview(raw, fields, subviews, references)
    _category_subview(raw, fields, subviews, references)
    _property_subview(raw, fields, subviews, references)
    _station_subview(raw, fields, subviews, references)
    _keyed_subview(raw, fields, subviews, references)
    _inventory_subview(raw, fields, subviews, references)

    fields.sort(
        key=lambda field: (
            int(field.get("offset", 0)),
            int(field.get("width", 0)),
            str(field.get("name", "")),
        )
    )
    references.sort(
        key=lambda ref: (
            int(ref.get("source_offset", 0)),
            str(ref.get("target_domain", "")),
            str(ref.get("source_field", "")),
        )
    )

    # Canonical reference envelope, same shape the other CMBS source domains
    # publish (identity_domain / target_rows / referenced_by).  The field-level
    # references stay unchanged under field_references: they name a table base,
    # stride and mapping status, not a resolved target row id, so they must not
    # be restated as target_rows entries.  The empty lists are this layer's
    # scope statement, not a claim that the vehicle row has no outbound edges:
    # the parser's linkage layer is what fills target_rows from emitted rows.
    reference_envelope: Dict[str, Any] = {
        "identity_domain": "CMBS vehicle row index",
        "target_rows": [],
        "referenced_by": [],
        "field_references": references,
    }

    evidence_scope = {
        "schema": "cmx2-aio-vehicle-source-fields/v1",
        "source_title": "CMBS",
        "record_stride": VEHICLE_ROW_SIZE,
        "source_reference_contract": {
            "shape": (
                "{identity_domain, target_rows, referenced_by, "
                "field_references}"
            ),
            "identity_domain": "CMBS vehicle row index",
            "target_rows": (
                "empty in this layer: it reads one static row and holds no PE "
                "handle, so it neither reads nor emits the rows its fields "
                "index. The parser's linkage layer replaces the list with the "
                "edges whose target row it really emitted, so an empty list "
                "here is a scope statement, never a claim that the row has no "
                "outbound edges"
            ),
            "referenced_by": (
                "empty: no inbound reference to a vehicle row index is "
                "established by this module's evidence. That is a limit of "
                "this evidence, not a claim that no other source domain "
                "references vehicle rows"
            ),
            "field_references": (
                "unchanged 87-style entries: source_field, source_offset, "
                "source_width, source_raw_hex, source_value, target_domain, "
                "target_base, target_stride, target_field_offset, "
                "conditional, mapping_status, reason"
            ),
        },
        "input_stage": (
            "static PE row bytes (pre-normalizer); the module does not accept "
            "or reconstruct stage-2 bytes written by FUN_0077FD90"
        ),
        "stage_separation": {
            "policy": (
                "the raw static row bytes are the only input; an inherited or "
                "effective value produced by a later stage is never "
                "substituted into a field of this layer"
            ),
            "proven_effective_divergence": {
                "stage": "FUN_0073CF70",
                "artifact": (
                    "aio/db/derived/materialized_vehicles/cmbs_stage1.json"
                ),
                "rows": [60, 71, 73, 76],
                "condition": (
                    "the recorded stage-1 eligibility guard is "
                    "['child+0x08 != 0', 'child+0x204 == 0', "
                    "'parent[child+0x08]+0x08 == 0']; the four rewritten rows "
                    "are the guarded rows whose raw +0x204 is 0, and the fifth "
                    "row with raw +0x204 == 0 (row 0) is not rewritten"
                ),
                "offsets": [
                    "+0x1E8",
                    "+0x204",
                    "+0x210",
                    "+0x23C",
                    "+0x244",
                    "+0x24C",
                    "+0x250",
                ],
                "raw_vs_effective_example": (
                    "+0x244 raw 0.0 -> effective 6.5 on all four rows; +0x1E8 "
                    "raw 0.0 -> effective 6.45/7.535/7.65/7.65"
                ),
                "handling": (
                    "this layer keeps the raw value (0.0 stays 0.0 for the 5 "
                    "source rows whose raw +0x244 is zero); the inherited "
                    "value is carried by the materialized stage, not here"
                ),
            },
            "unchanged_offsets": (
                "+0x20C and +0x21E are byte-identical between raw and "
                "effective bytes on all 89 rows"
            ),
        },
        "runtime_ready": False,
        "host_mapping_performed": False,
        "integration_target": (
            "returned field set is intended for parser_cmbs vehicle "
            "source-field integration; the actual hook point is selected by "
            "the parser owner. This module does not edit the parser, the "
            "normalized records, or any shared entry point"
        ),
        "verification_scope": (
            "static native evidence plus an offline replay of this module over "
            "the 89 saved static rows (byte sum 0x26A8 per row, one owner per "
            "field range, no overlap); no CLI regeneration, build, test, "
            "lint, formatter, deployment or runtime check was run"
        ),
        "identity_policy": (
            "source persistent token, row index, category key, mechanic index, "
            "station descriptor id, keyed result id, remap selector and Ammo "
            "id remain title-local; no same-number host substitution is made"
        ),
        "evidence_grades": {
            "VERIFIED": (
                "the offset, width and consumer instruction/path are present "
                "in the saved native listing or in the paired consumer field "
                "map; the business name and unit may still be UNKNOWN"
            ),
            "INFERRED": (
                "structural entry after a proven zero terminator, a "
                "normalizer-stage control, or a conditionally unread field; "
                "it is not claimed as a runtime consumer"
            ),
        },
        "consumer_field_families": {
            "header_scalars": {
                "selector": "row+0x1E0, u32, FUN_0076CCF0 / FUN_0077FD90",
                "constructor_scalar": "row+0x21A, u32, FUN_00757750",
                "interaction_floats": [
                    "row+0x1E4",
                    "row+0x1EC",
                    "row+0x1F0",
                    "row+0x1F4",
                    "row+0x1F8",
                    "row+0x1FC",
                ],
                "core_dynamic_floats": ["row+0x230", "row+0x234"],
                "category_remap": "row+0x244C, u32, FUN_0078A010",
            },
            "mobility_header_scalars": {
                "physical_scalar_1": "row+0x1E8, f32, FUN_00778C30 @0x00778E2F",
                "class_record_index": "row+0x204, u32, FUN_00784E20 @0x00785039",
                "presence_dword": "row+0x20C, u32, FUN_00763B40 @0x00763B67",
                "flag_byte": "row+0x210, u8, FUN_00797310 @0x00797EFB",
                "physical_scalar_7": "row+0x21E, f32, FUN_00778C30 @0x007791C8",
                "fx_factor_index": "row+0x23C, u32, FUN_0077DBF0 @0x0077DC54",
                "mobility_quotient_dividend": "row+0x244, f32, FUN_00775A50 "
                                              "@0x00775AAC/@0x00775DCB/@0x00775F15",
                "fx_loop_idle_index": "row+0x24C, u32, FUN_0078EF90 @0x0078F090",
                "fx_loop_move_index": "row+0x250, u32, FUN_0078EF90 @0x0078F0A3",
                "note": (
                    "every field is read through the row pointer on every row "
                    "of the family; none of the sites is conditioned on a "
                    "vehicle identity, a class value or a table position"
                ),
            },
            "inline_category_entries": {
                "base": INLINE_CATEGORY_BASE,
                "stride": INLINE_CATEGORY_STRIDE,
                "count": INLINE_CATEGORY_COUNT,
                "fields": [
                    "+0x00 key u32",
                    "+0x04 subkey u8",
                    "+0x0C mechanic index u32",
                    "+0x10 angle f32",
                    "+0x1C guarded init scalar f32",
                ],
                "lookup_scan": (
                    "FUN_0078A010 compares all 14 entries; no zero-key break"
                ),
                "initializer_scan": (
                    "FUN_0076CCF0 stops at the first zero key and reads +0x1C "
                    "only for key==2/subkey==0 inside its keyed-record[0]"
                    ".key==1 branch"
                ),
            },
            "property_records": {
                "base": PROPERTY_BASE,
                "stride": PROPERTY_STRIDE,
                "count": PROPERTY_COUNT,
                "consumer_fields": [
                    "+0x00 terminator u32",
                    "+0x2A/+0x2E/+0x3C/+0x40/+0x52/+0x56 mechanic ids u32",
                ],
                "normalizer_only_fields": [
                    "+0x04 key u16",
                    "+0x1C slot u8",
                    "+0x20 guard u32",
                    "+0x28 stage1 selector u8",
                ],
            },
            "station_entries": {
                "base": STATION_BASE,
                "stride": STATION_STRIDE,
                "count": STATION_COUNT,
                "fields": [
                    "+0x00 descriptor index u32",
                    "+0x46 conditional flag u32",
                ],
            },
            "keyed_records": {
                "base": KEYED_BASE,
                "stride": KEYED_STRIDE,
                "count": KEYED_COUNT,
                "fields": [
                    "+0x00 key u32",
                    "+0x04 subkey u8",
                    "+0x06 predicate A u32",
                    "+0x0A predicate B u32",
                    "+0x0E result id u32",
                    "+0x16 angle f32",
                ],
                "excluded": "+0x12 and +0x22 are normalizer-only in the saved evidence",
            },
            "inventory_lists": {
                "bases": [INVENTORY_A_BASE, INVENTORY_B_BASE],
                "slots": INVENTORY_SLOT_COUNT,
                "pair_stride": INVENTORY_PAIR_STRIDE,
                "fields": ["+0x00 Ammo id u32", "+0x04 count u32"],
                "ammo_identity_domain": {
                    "domain": "CMBS.Ammo",
                    "base": f"0x{AMMO_BASE_VA:08X}",
                    "stride": AMMO_STRIDE,
                    "helper_iteration_domain": (
                        f"0..{AMMO_COUNT - 1} (FUN_005C50F0)"
                    ),
                    "host_crosswalk": "UNRESOLVED",
                },
            },
        },
        "source_conditional_global_fallback": {
            "domain": "CMBS.vehicle_keyed_default_record",
            "va": "0x00B95780",
            "record_size": KEYED_STRIDE,
            "consumer": "FUN_0077F040",
            "consumer_va": "0x0077F040",
            "return_condition": (
                "conditional: only when no row-local key/subkey/predicate "
                "match is found across the 29 keyed-record slots"
            ),
            "consumer_geometry": (
                "matched rows return cursor-6 (the 0x26 record base); the "
                "no-match path returns the title-local default record at "
                "0x00B95780, which the downstream FUN_0078A010 consumer "
                "treats with the same 0x26-byte record layout"
            ),
            "payload_consumption": [
                {
                    "offset": 0x0E,
                    "width": 4,
                    "role": "result id DWORD returned by the lookup",
                },
                {
                    "offset": 0x16,
                    "width": 4,
                    "role": "angle float consumed by FUN_0078A010",
                },
            ],
            "payload_consumer_listing": [
                "0078A71F MOVSS XMM0,dword ptr [ESI+0x16]",
                "0078A7B4 MOV EAX,dword ptr [ESI+0xE]",
                "0078A7D4 MOV EAX,dword ptr [ESI+0xE]",
            ],
            "source_provenance": (
                "native literal 0x00B95780 in the FUN_0077F040 source "
                "listing; no PE row bytes are read for this global record by "
                "this module and no row field offset/raw value is invented"
            ),
            "host_default_not_used": (
                "0x00B90470 is the host title-local fallback and is not "
                "substituted for the source record"
            ),
            "mapping_status": "TITLE_LOCAL_FALLBACK_NO_HOST_CROSSWALK",
            "row_field": False,
            "contents_read_here": False,
            "integration_note": (
                "treat this as a proven source closure domain for later "
                "FUN_0077F040 payload reading; host mapping is unknown but "
                "does not block the source-side read"
            ),
        },
        "unproven_or_excluded": [
            "source-to-host vehicle row/template/identity mapping",
            "source-to-host category key/subkey mapping",
            "source-to-host station descriptor and payload crosswalk",
            "source-to-host keyed result-ID crosswalk",
            "source-to-host Ammo ID crosswalk (the source Ammo row domain "
            f"0x{AMMO_BASE_VA:08X}/0x{AMMO_STRIDE:X} is known; only the host "
            "crosswalk is unresolved)",
            "keyed default-record contents at 0x00B95780 (the return literal "
            "and +0x0E/+0x16 consumption positions are known, but the record "
            "payload values are not read here)",
            "category remap capacity/physical origin (the 0x1C source stride "
            "is proven by the 0x0078A063..0x0078A06C listing)",
            "station fields that are proven only on the host side "
            "(+0x06/+0x0A/+0x10/+0x11/+0x40/+0x44/+0x4E/+0x52); no blanket "
            "+0xD8 relocation rule is applied",
            "keyed-record +0x12 and +0x22, which have normalizer write "
            "evidence but no read-semantics evidence",
            "side-map consumer semantics at row+0x1362; only the property "
            "normalizer controls that feed side-map synthesis are decoded",
            "vehicle header offsets outside this slice (+0x208, +0x212, "
            "+0x216, +0x228, +0x22C, +0x254): they keep their existing "
            "UNKNOWN accounting and are not newly claimed here even where "
            "vehicle_row_crosswalk declares a host counterpart",
            "source +0x200: the Wave30 mobility report refutes the 0x24-table "
            "index reading (the only caller pushes it as a callee parameter "
            "that the callee stores and never reads) and no other consumer "
            "requires it, so no index or value semantics is asserted and the "
            "generic u32 accounting is left as-is",
            "source +0x254 (host +0x17C): no row consumer was found in the "
            "checked scope of the Wave30 adjacent-fields report (the +0x17C "
            "hits are Vehicle-instance vector-end offsets, not the row field), "
            "so it stays UNKNOWN",
            "class-record table capacity (the 46-record read extent is not a "
            "proven array bound) and the meaning of record fields +0x04..+0x2B",
            "factor-record third dword (+0x08) type inside the stride-0xC FX "
            "factor table, and the FX factor values themselves as row data",
            "FX record table capacity and name-field capacity (the name is "
            "read as a NUL-terminated string from record+0x0C, not as a fixed "
            "field width)",
            "complete 0x26A8 record semantics, armor/material values, model "
            "resource resolution, and runtime initialization/registration",
            "external lookup-table contents, capacities and crosswalks",
        ],
        "evidence_documents": [
            "aio/analysis/porting_wave27_vehicle_fields.md",
            "aio/analysis/porting_wave27_vehicle_inventory_consumers.json",
            "aio/analysis/porting_wave28_vehicle_fields.md",
            "aio/analysis/porting_wave32_vehicle_keyed_payload.md",
            "aio/analysis/porting_wave32_vehicle_keyed_payload.json",
            "aio/analysis/porting_wave31_vehicle_category_lookup.json",
            "aio/analysis/porting_wave4_vehicle_consumer_field_map.md",
            "aio/analysis/porting_wave4_cmbs_vehicle_fields.json",
            "aio/analysis/wave21_vehicle_host_selector.json",
            "aio/analysis/wave22_vehicle_property_evidence.json",
            "aio/analysis/wave23_vehicle_property_sidemap_evidence.json",
            "aio/analysis/wave23_vehicle_property.md",
            "aio/analysis/porting_wave25_station_desc_crosswalk.md",
            "aio/analysis/exception_20261019/mount_domain_evidence.md",
            "aio/.tmp/Wave30-20261106/mobility-gaps/REPORT.md",
            "aio/.tmp/Wave30-20261106/mobility-gaps/raw_instruction_windows.json",
            "aio/.tmp/Wave30-20261106/mobility-gaps/table_2c_full.json",
            "aio/.tmp/Wave30-20261106/mobility-gaps/source_effective_domains.json",
            "aio/.tmp/Wave30-20261106/adjacent-fields/REPORT.md",
            "aio/.tmp/Wave30-20261106/adjacent-fields/fx_index_crosswalk.json",
            "aio/.tmp/Wave30-20261106/adjacent-fields/fx_record_layout.json",
            "aio/.tmp/Wave30-20261106/adjacent-fields/raw_disasm_src_77dbf0_tbl.json",
            "aio/.tmp/Wave30-20261106/adjacent-fields/raw_disasm_src_78ef90_selector.json",
            "aio/.tmp/MgsFreezeProducer-20261106/native/cmbs_FUN_00775a50_disasm.json",
            "aio/db/derived/materialized_vehicles/cmbs_stage1.json",
        ],
        "removed_superseded_fields": removed_fields,
        "decoded_field_count": len(fields),
        "source_reference_count": len(references),
        "consumer_subview_count": len(subviews),
        "accounting_note": (
            "the parser's _build_field_accounting remains the only "
            "record_bytes/decoded_bytes/unknown_bytes/overlap_bytes ledger; "
            "this module only changes the decoded-field list and keeps no "
            "second overlap report"
        ),
    }

    return {
        "decoded_fields": fields,
        "consumer_subviews": subviews,
        "source_references": reference_envelope,
        "evidence_scope": evidence_scope,
    }
