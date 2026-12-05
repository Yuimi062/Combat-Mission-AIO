#!/usr/bin/env python3
"""Upgrade CMBS scenario post-map layers to the CMSF2 v0x9B wire format.

The input is exactly ``CmbsMap.scenario_tail_bytes``::

    u32 ai_length          length of the CEBA0 AI-plan block
    ai_length bytes        CEBA0 AI plan (FUN_007CEBA0 -> FUN_005619F0 / FUN_00569410)
    u32 world_state_length length of the FUN_00636FF0 state block
    world_state_length bytes  world state (targets, deployment zones, weather, time)

The force/TOE tail that follows these blocks in a real file is not part of the
input and is not produced here; the caller appends the zero/extended TOE tail.

Scope of the version delta
--------------------------
Across the supported source versions (0x8B, 0x8C, 0x8D, 0x94, 0x9B) the only
record-layout change is the >= 0x90 extension of the FUN_00561310 record: a
map-presence byte followed by its optional payload, and then a second
triple-presence byte followed by its optional payload. Records written by
0x8B/0x8C/0x8D predate that extension and hold neither block. A v0x9B reader
reaches that point after the shared fields and then reads the map presence byte
first; the triple presence byte comes only after the map payload. Records from
the three older versions are therefore emitted with both presence bytes absent.

The v0x7F flag pair and the v0x7D ``i16_2c == 8 -> 13`` normalization are not
handled as wire changes: every supported source version is already past 0x7F,
and the 0x7D rule is a read-side interpretation that never applies at or above
0x8B. Raw ``u16_2c`` bits are preserved.

The FUN_00636FF0 world-state layout is identical for every supported version
(its >= 0x2E main layout and >= 0x85 trailing bytes both apply), so those bytes
are validated field by field and then copied verbatim; only the length prefix is
recomputed.
"""

from __future__ import annotations

import struct
from typing import Any

# Versions accepted as ``source_version``; each was verified to consume its own
# CEBA0 block exactly (see the module report for the observed boundaries).
SUPPORTED_SOURCE_VERSIONS = (0x8B, 0x8C, 0x8D, 0x94, 0x9B)

# Only CMSF2 v0x9B is a supported target today.
TARGET_VERSION = 0x9B

# First version whose records carry the optional map/triple block.
FIRST_VERSION_WITH_V90_OPTIONALS = 0x90

# Presence flags written for records upgraded from a pre-0x90 source.
#
# Reader FUN_00561310 gates the optional group on version >= 0x90 and then tests
# each presence byte against 1 (``CMP byte,0x1``); only 1 is present, everything
# else is absent. Below 0x90 the reader never touches +0x0C, the +0x10 map,
# +0x18, +0x1C or +0x20 at all, so a pre-0x90 object keeps its constructor
# state: +0x10 map empty, +0x18/+0x1C/+0x20 all zero.
#
# Emitting 0 for both flags therefore reproduces exactly the object a native
# pre-0x90 load leaves behind. Emitting 1 would force a value for +0x0C, which
# the constructor never initializes and whose meaning is unestablished, so that
# would be a guess. Absent keeps the field untouched and fabricates nothing.
_V90_PRESENT_ABSENT = 0

# Widths of the 19 leading FUN_00636FF0 scalars, in stream order.
_WORLD_STATE_SCALAR_WIDTHS = (1, 2, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, 4, 1)

# Bytes skipped by the FUN_00636FF0 relative seek at 0x00637285.
_WORLD_STATE_SEEK_BYTES = 0x27

# The reader loops twice over two 14-byte blocks (four blocks, 56 bytes).
_WORLD_STATE_BLOCK_GROUPS = 2
_WORLD_STATE_BLOCKS_PER_GROUP = 2
_WORLD_STATE_BLOCK_BYTES = 14

# Terrain objectives: two groups of 15 (FUN_006377F0).
_WORLD_STATE_TERRAIN_GROUPS = 2
_WORLD_STATE_TERRAIN_PER_GROUP = 15

# Objectives: two groups of 7.
_WORLD_STATE_OBJECTIVE_GROUPS = 2
_WORLD_STATE_OBJECTIVE_PER_GROUP = 7


class ScenarioLayerError(ValueError):
    """Raised when the scenario layer stream does not match its declared shape."""


class _Reader:
    """Bounded little-endian reader that fails instead of reading past the end."""

    __slots__ = ("_data", "_pos", "_end")

    def __init__(self, data: bytes, start: int = 0, end: int | None = None) -> None:
        self._data = data
        self._pos = start
        self._end = len(data) if end is None else end
        if not 0 <= start <= self._end <= len(data):
            raise ScenarioLayerError(
                f"cursor range 0x{start:X}..0x{self._end:X} is outside a {len(data)}-byte buffer"
            )

    @property
    def pos(self) -> int:
        return self._pos

    @property
    def remaining(self) -> int:
        return self._end - self._pos

    def _take(self, length: int, what: str) -> bytes:
        if length < 0 or self._pos + length > self._end:
            raise ScenarioLayerError(
                f"truncated {what} at 0x{self._pos:X}: need {length} byte(s), "
                f"{self.remaining} left in the block"
            )
        chunk = self._data[self._pos:self._pos + length]
        self._pos += length
        return chunk

    def u8(self, what: str) -> int:
        return self._take(1, what)[0]

    def i8(self, what: str) -> int:
        return struct.unpack("<b", self._take(1, what))[0]

    def u16(self, what: str) -> int:
        return struct.unpack("<H", self._take(2, what))[0]

    def i16(self, what: str) -> int:
        return struct.unpack("<h", self._take(2, what))[0]

    def u32(self, what: str) -> int:
        return struct.unpack("<I", self._take(4, what))[0]

    def raw(self, length: int, what: str) -> bytes:
        return self._take(length, what)

    def counted(self, min_record_bytes: int, what: str) -> int:
        """Read a u32 element count and reject one that cannot fit."""
        count = self.u32(f"{what} count")
        if min_record_bytes > 0 and count > self.remaining // min_record_bytes:
            raise ScenarioLayerError(
                f"{what} count {count} cannot fit in the remaining {self.remaining} byte(s)"
            )
        return count


def _copy_native_map(src: _Reader, out: bytearray, what: str) -> None:
    """Copy one ``u32 count`` + ``count * (u32, u32)`` pair map."""
    count = src.counted(8, what)
    out += struct.pack("<I", count)
    if count:
        out += src.raw(count * 8, what)


def _copy_561310_record(
    src: _Reader,
    out: bytearray,
    source_version: int,
    label: str,
    stats: dict[str, Any],
) -> None:
    """Copy one FUN_00561310 record, materializing the >= 0x90 optionals."""
    # byte_30, then three u16 fields (u16_24/u16_28/u16_2c), then u32_34/u32_38.
    out += src.raw(1 + 6 + 8, label + " fixed head")

    # Every supported source version is >= 0x7F, so the flag pair is always present.
    out.append(src.u8(label + " v7f flag0"))
    flag1 = src.u8(label + " v7f flag1")
    out.append(flag1)
    if flag1 != 0:
        # bool_40 (u8) + i16_44 + i16_48.
        out += src.raw(5, label + " v7f payload")

    out += src.raw(4, label + " u32_00")
    _copy_native_map(src, out, label + " map_04")

    if source_version >= FIRST_VERSION_WITH_V90_OPTIONALS:
        # Already in target layout: copy the map flag/payload and triple flag/payload.
        map_flag = src.u8(label + " v90 map flag")
        out.append(map_flag)
        if map_flag == 1:
            out += src.raw(4, label + " v90 u32_0c")
            _copy_native_map(src, out, label + " map_10")
        triple_flag = src.u8(label + " v90 triple flag")
        out.append(triple_flag)
        if triple_flag == 1:
            # i8_18 + u32_1c + u32_20.
            out += src.raw(9, label + " v90 triple payload")
        stats["records_verbatim"] += 1
        return

    # Pre-0x90 record: both optional blocks are absent by construction.
    out.append(_V90_PRESENT_ABSENT)
    out.append(_V90_PRESENT_ABSENT)
    stats["records_upgraded"] += 1


def _copy_ceba0_vectors(
    src: _Reader,
    out: bytearray,
    source_version: int,
    stats: dict[str, Any],
) -> None:
    """Copy FUN_005619F0 (two vectors) then FUN_00569410 (two vectors)."""
    for vector_index in range(2):
        rows = src.counted(2, f"FUN_005619F0 vector {vector_index}")
        out += struct.pack("<I", rows)
        for row_index in range(rows):
            out += src.raw(2, f"vector {vector_index} row {row_index} id")
            nested_count = src.counted(4, f"vector {vector_index} row {row_index} nested")
            out += struct.pack("<I", nested_count)
            for nested_index in range(nested_count):
                record_count = src.counted(1, f"vector {vector_index} row {row_index} item {nested_index}")
                out += struct.pack("<I", record_count)
                for record_index in range(record_count):
                    _copy_561310_record(
                        src,
                        out,
                        source_version,
                        f"v{vector_index}.r{row_index}.i{nested_index}.rec{record_index}",
                        stats,
                    )
        stats["fun_005619f0_rows"] += rows

    # FUN_00569410 runs whenever the stream version is greater than 1, which holds
    # for every supported version; its rows are version independent.
    for vector_index in range(2):
        out.append(src.u8(f"FUN_00569410 vector {vector_index} header"))
        rows = src.counted(9, f"FUN_00569410 vector {vector_index}")
        out += struct.pack("<I", rows)
        for row_index in range(rows):
            out += src.raw(1 + 4, f"FUN_00569410 vector {vector_index} row {row_index} scalar")
            _copy_native_map(src, out, f"FUN_00569410 vector {vector_index} row {row_index} map")
        stats["fun_00569410_rows"] += rows


def _copy_world_state(src: _Reader, out: bytearray, stats: dict[str, Any]) -> None:
    """Validate the FUN_00636FF0 block field by field, copying it verbatim."""
    start = src.pos

    for index, width in enumerate(_WORLD_STATE_SCALAR_WIDTHS):
        out += src.raw(width, f"world-state scalar {index}")

    out += src.raw(_WORLD_STATE_SEEK_BYTES, "world-state relative seek")
    out += src.raw(2, "world-state post-seek flags")
    for _ in range(_WORLD_STATE_BLOCK_GROUPS * _WORLD_STATE_BLOCKS_PER_GROUP):
        out += src.raw(_WORLD_STATE_BLOCK_BYTES, "world-state 14-byte block")

    terrain_records = 0
    for _ in range(_WORLD_STATE_TERRAIN_GROUPS):
        for _ in range(_WORLD_STATE_TERRAIN_PER_GROUP):
            type_tag = src.i8("terrain objective type")
            out += struct.pack("<b", type_tag)
            out += struct.pack("<b", src.i8("terrain objective subtype"))
            out += struct.pack("<h", src.i16("terrain objective word"))
            name_len = src.u16("terrain objective name length")
            out += struct.pack("<H", name_len)
            out += src.raw(name_len, "terrain objective name")
            out += src.raw(4, "terrain objective DWORD")
            map_count = src.counted(8, "terrain objective map")
            out += struct.pack("<I", map_count)
            if map_count:
                out += src.raw(map_count * 8, "terrain objective map body")
            # FUN_006377F0 reads the closing byte only past the version/type/map gate.
            if (type_tag == 3 or type_tag >= 5) and map_count:
                out += src.raw(1, "terrain objective conditional byte")
            terrain_records += 1
    stats["terrain_objectives"] = terrain_records

    objective_records = 0
    for _ in range(_WORLD_STATE_OBJECTIVE_GROUPS):
        for _ in range(_WORLD_STATE_OBJECTIVE_PER_GROUP):
            out += struct.pack("<b", src.i8("objective type"))
            out += struct.pack("<b", src.i8("objective subtype"))
            out += struct.pack("<h", src.i16("objective word"))
            name_len = src.u16("objective name length")
            out += struct.pack("<H", name_len)
            out += src.raw(name_len, "objective name")
            objective_records += 1
    stats["objectives"] = objective_records

    # Two trailing bytes, then the two v0x85+ optional bytes.
    out += src.raw(2, "world-state trailing bytes")
    out += src.raw(2, "world-state v0x85+ bytes")

    stats["world_state_bytes"] = src.pos - start


def upgrade_scenario_layers(
    data: bytes,
    source_version: int,
    target_version: int = TARGET_VERSION,
) -> tuple[bytes, dict[str, Any]]:
    """Convert a CMBS scenario-tail block into the CMSF2 v0x9B wire layout.

    ``data`` is only the AI plan plus world state, exactly as stored in
    ``CmbsMap.scenario_tail_bytes``. ``source_version`` is the effective version
    of that stream, not necessarily the container's outer version.

    Returns the upgraded block and a report dict. No TOE tail is appended.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ScenarioLayerError(f"data must be bytes-like, got {type(data).__name__}")
    payload = bytes(data)

    if target_version != TARGET_VERSION:
        raise ScenarioLayerError(
            f"unsupported target_version 0x{target_version:X}; only 0x{TARGET_VERSION:X} is implemented"
        )
    if source_version not in SUPPORTED_SOURCE_VERSIONS:
        supported = ", ".join(f"0x{v:X}" for v in SUPPORTED_SOURCE_VERSIONS)
        raise ScenarioLayerError(
            f"unsupported source_version 0x{source_version:X}; supported: {supported}"
        )

    outer = _Reader(payload)
    ai_length = outer.u32("AI plan length")
    ai_bytes = outer.raw(ai_length, "AI plan body")
    world_length = outer.u32("world-state length")
    world_bytes = outer.raw(world_length, "world-state body")
    if outer.remaining:
        raise ScenarioLayerError(
            f"{outer.remaining} trailing byte(s) after the world-state block at 0x{outer.pos:X}; "
            "the input must be only the AI plan plus world state"
        )

    # Source and target share the wire layout once the >= 0x90 records are present.
    ai_reader = _Reader(ai_bytes)
    rebuilt = bytearray()
    stats: dict[str, Any] = {
        "records_upgraded": 0,
        "records_verbatim": 0,
        "fun_005619f0_rows": 0,
        "fun_00569410_rows": 0,
    }
    _copy_ceba0_vectors(ai_reader, rebuilt, source_version, stats)
    if ai_reader.remaining:
        raise ScenarioLayerError(
            f"{ai_reader.remaining} unconsumed AI-plan byte(s) at 0x{ai_reader.pos:X}"
        )
    if bytes(rebuilt) != ai_bytes:
        # At or above 0x90 the copy must be a pure round trip; below it only the two
        # presence bytes may be added per record.
        if source_version >= FIRST_VERSION_WITH_V90_OPTIONALS:
            raise ScenarioLayerError(
                "AI plan did not round-trip byte for byte at a >= 0x90 source version; "
                "the record layout assumption is wrong"
            )
    ai_out = bytes(rebuilt)

    world_reader = _Reader(world_bytes)
    world_out = bytearray()
    world_stats: dict[str, Any] = {}
    _copy_world_state(world_reader, world_out, world_stats)
    if world_reader.remaining:
        raise ScenarioLayerError(
            f"{world_reader.remaining} unconsumed world-state byte(s) at 0x{world_reader.pos:X}"
        )
    if bytes(world_out) != world_bytes:
        raise ScenarioLayerError("world-state block did not round-trip byte for byte")

    result = struct.pack("<I", len(ai_out)) + ai_out + struct.pack("<I", len(world_bytes)) + world_bytes

    report: dict[str, Any] = {
        "source_version": f"0x{source_version:X}",
        "target_version": f"0x{target_version:X}",
        "identity": result == payload,
        "ai_plan_bytes_in": len(ai_bytes),
        "ai_plan_bytes_out": len(ai_out),
        "ai_plan_growth": len(ai_out) - len(ai_bytes),
        "world_state_bytes_in": len(world_bytes),
        "world_state_bytes_out": len(world_bytes),
        "block_bytes_in": len(payload),
        "block_bytes_out": len(result),
        "records_upgraded": stats["records_upgraded"],
        "records_verbatim": stats["records_verbatim"],
        "fun_005619f0_rows": stats["fun_005619f0_rows"],
        "fun_00569410_rows": stats["fun_00569410_rows"],
        "terrain_objectives": world_stats.get("terrain_objectives", 0),
        "objectives": world_stats.get("objectives", 0),
        # Pre-0x90 records gain the two presence bytes, both written absent (0).
        # No map, triple or +0x0C value is written, so no unestablished field is
        # given a fabricated value.
        "v90_optionals_written_as_absent": source_version < FIRST_VERSION_WITH_V90_OPTIONALS,
        "v90_presence_bytes_added_per_record": (
            2 if source_version < FIRST_VERSION_WITH_V90_OPTIONALS else 0
        ),
    }
    return result, report
