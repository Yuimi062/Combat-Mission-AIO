#!/usr/bin/env python3
"""Structured parser and serializer for CMSF2 v2.13 (version 0x9B) .btt maps.

Provides lossless structured roundtrip of the verified native map body
(FUN_004F9380 + FUN_0059AEF0 + FUN_0059B0C0 + FUN_004FE300 + FUN_0059B5E0 +
FUN_0059BDF0 + FUN_004FDEC0) while preserving outer container framing,
FUN_0074A9D0 prefix, AI plans, world state, TOE/reinforcements, and
FUN_0074AA70 tail padding.
"""

from __future__ import annotations

import struct
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from . import codec

SUPPORTED_VERSION = 0x9B


class Cmsf2FormatError(ValueError):
    """Invalid, truncated, or unsupported CMSF2 v0x9B map structure."""


def _req(data: bytes, off: int, n: int, what: str) -> bytes:
    if off < 0 or n < 0 or off + n > len(data):
        raise Cmsf2FormatError(
            f"truncated {what} at 0x{off:X}: need {n} bytes, have {max(0, len(data) - off)}"
        )
    return data[off:off + n]


def _pack_cell_5bytes(
    string_present: int,
    bool_1bit: int,
    code_6bit: int,
    field_8bit: int,
    field_3bit: int,
    field_7bit: int,
    field_4bit: int,
    field_2bit: int,
    tail_3bit: int,
    pad_5bit: int = 0,
) -> bytes:
    val = (
        ((string_present & 1) << 39)
        | ((bool_1bit & 1) << 38)
        | ((code_6bit & 0x3F) << 32)
        | ((field_8bit & 0xFF) << 24)
        | ((field_3bit & 0x07) << 21)
        | ((field_7bit & 0x7F) << 14)
        | ((field_4bit & 0x0F) << 10)
        | ((field_2bit & 0x03) << 8)
        | ((tail_3bit & 0x07) << 5)
        | (pad_5bit & 0x1F)
    )
    return val.to_bytes(5, "big")


def _unpack_cell_5bytes(block: bytes) -> tuple[int, int, int, int, int, int, int, int, int, int]:
    val = int.from_bytes(block, "big")
    return (
        (val >> 39) & 1,
        (val >> 38) & 1,
        (val >> 32) & 0x3F,
        (val >> 24) & 0xFF,
        (val >> 21) & 0x07,
        (val >> 14) & 0x7F,
        (val >> 10) & 0x0F,
        (val >> 8) & 0x03,
        (val >> 5) & 0x07,
        val & 0x1F,
    )


@dataclass
class BuildingRecord:
    """FUN_0059AEF0 pre-grid building/structure record (v0x9B)."""
    prefix_11b: bytes
    version_i16: int
    nested_rows_12b: list[bytes] = field(default_factory=list)

    def to_bytes(self) -> bytes:
        if len(self.prefix_11b) != 11:
            raise Cmsf2FormatError("BuildingRecord.prefix_11b must be 11 bytes")
        out = bytearray(self.prefix_11b)
        out.extend(struct.pack("<hI", self.version_i16, len(self.nested_rows_12b)))
        for row in self.nested_rows_12b:
            if len(row) != 12:
                raise Cmsf2FormatError("BuildingRecord nested row must be 12 bytes")
            out.extend(row)
        return bytes(out)


@dataclass
class ExtraRecord:
    """FUN_0059B0C0 pre-grid 7-byte record."""
    raw_7b: bytes

    def to_bytes(self) -> bytes:
        if len(self.raw_7b) != 7:
            raise Cmsf2FormatError("ExtraRecord.raw_7b must be 7 bytes")
        return self.raw_7b


@dataclass
class CompactObjectRecord:
    """FUN_004FE300 pre-grid 8-byte compact object/flavor record."""
    flag_u8: int
    field_01_i8: int
    category_i8: int
    field_03_i8: int
    x_i16: int
    y_i16: int

    def to_bytes(self) -> bytes:
        return struct.pack(
            "<Bbbbhh",
            self.flag_u8 & 0xFF,
            self.field_01_i8,
            self.category_i8,
            self.field_03_i8,
            self.x_i16,
            self.y_i16,
        )


@dataclass
class GridCell:
    """FUN_0059B5E0 5-byte MSB-first bit-packed terrain cell (+ optional string)."""
    bool_1bit: int
    code_6bit: int
    field_8bit: int
    field_3bit: int
    field_7bit: int
    field_4bit: int
    field_2bit: int
    tail_3bit: int
    pad_5bit: int = 0
    optional_string: bytes | None = None

    def to_bytes(self) -> bytes:
        has_str = 1 if self.optional_string is not None else 0
        block = _pack_cell_5bytes(
            has_str,
            self.bool_1bit,
            self.code_6bit,
            self.field_8bit,
            self.field_3bit,
            self.field_7bit,
            self.field_4bit,
            self.field_2bit,
            self.tail_3bit,
            self.pad_5bit,
        )
        if self.optional_string is None:
            return block
        return block + struct.pack("<H", len(self.optional_string)) + self.optional_string


@dataclass
class PostGridCell:
    """FUN_0059BDF0 per-cell elevation/contour bit payload + 4 trailing bytes."""
    bit_payload: bytes
    trailing_u16: int
    bool0_u8: int
    bool1_u8: int

    def to_bytes(self) -> bytes:
        if len(self.bit_payload) > 0x7F:
            raise Cmsf2FormatError("PostGridCell.bit_payload exceeds 127 bytes")
        return (
            bytes((len(self.bit_payload),))
            + self.bit_payload
            + struct.pack("<HBB", self.trailing_u16 & 0xFFFF, self.bool0_u8 & 0xFF, self.bool1_u8 & 0xFF)
        )


@dataclass
class Cmsf2V9BMap:
    """Complete CMSF2 v0x9B .btt map container with structured terrain body."""
    outer_header_bytes: bytes
    outer_info: codec.OuterHeaderInfo
    inner_prefix_bytes: bytes  # FUN_0074A9D0 + FUN_0074A330 + mode(1B) + inner_ver(2B)
    mode: int
    inner_version: int

    # Structured FUN_004F9380 map body
    leading_dword: int
    origin_x: int
    origin_y: int
    width: int
    height: int
    buildings: list[BuildingRecord]
    extra_records: list[ExtraRecord]
    compact_objects: list[CompactObjectRecord]
    cells: list[GridCell]              # length = width * height (y outer, x inner)
    post_grid_cells: list[PostGridCell]  # length = width * height (x outer, y inner)
    post_grid_vectors: list[tuple[int, int, int]]  # 4 x 3 u32 (FUN_004FDEC0)

    # Lossless post-map tail (FUN_00749970 post-F9380 .. FUN_0074AA70)
    post_map_tail_bytes: bytes

    def serialize_map_body_bytes(self) -> bytes:
        expected_cells = self.width * self.height
        if len(self.cells) != expected_cells:
            raise Cmsf2FormatError(f"cells count {len(self.cells)} != width*height ({expected_cells})")
        if len(self.post_grid_cells) != expected_cells:
            raise Cmsf2FormatError(
                f"post_grid_cells count {len(self.post_grid_cells)} != width*height ({expected_cells})"
            )
        if len(self.post_grid_vectors) != 4:
            raise Cmsf2FormatError("post_grid_vectors must have exactly 4 entries")

        out = bytearray(
            struct.pack(
                "<hhhh",
                self.origin_x,
                self.origin_y,
                self.width,
                self.height,
            )
        )
        out.extend(struct.pack("<I", len(self.buildings)))
        for b in self.buildings:
            out.extend(b.to_bytes())
        out.extend(struct.pack("<I", len(self.extra_records)))
        for e in self.extra_records:
            out.extend(e.to_bytes())
        out.extend(struct.pack("<I", len(self.compact_objects)))
        for c in self.compact_objects:
            out.extend(c.to_bytes())
        for cell in self.cells:
            out.extend(cell.to_bytes())
        for pgc in self.post_grid_cells:
            out.extend(pgc.to_bytes())
        for v0, v1, v2 in self.post_grid_vectors:
            out.extend(struct.pack("<III", v0 & 0xFFFFFFFF, v1 & 0xFFFFFFFF, v2 & 0xFFFFFFFF))
        return bytes(out)

    def serialize_inner_stream(self) -> bytes:
        map_body = self.serialize_map_body_bytes()
        declared_len = len(map_body)
        if declared_len > 0xFFFFFFFF:
            raise Cmsf2FormatError(f"map body length {declared_len} overflows uint32")
        self.leading_dword = declared_len
        out = bytearray(self.inner_prefix_bytes)
        out.extend(struct.pack("<I", declared_len))
        out.extend(map_body)
        out.extend(self.post_map_tail_bytes)
        return bytes(out)

    def serialize_btt_bytes(self, compressed: bool | None = None) -> bytes:
        use_comp = self.outer_info.compressed if compressed is None else compressed
        return codec.pack_btt_container(
            self.outer_header_bytes,
            self.serialize_inner_stream(),
            compressed=use_comp,
        )

    def summary(self) -> dict[str, Any]:
        code_counts = Counter(c.code_6bit for c in self.cells)
        compact_cats = Counter(c.category_i8 for c in self.compact_objects)
        str_count = sum(1 for c in self.cells if c.optional_string is not None)
        return {
            "version": f"0x{self.outer_info.version:X}",
            "compat_version": f"0x{self.outer_info.compat_version:X}",
            "inner_version": f"0x{self.inner_version:X}",
            "mode": self.mode,
            "compressed": self.outer_info.compressed,
            "origin": [self.origin_x, self.origin_y],
            "grid_cells": [self.width, self.height],
            "grid_meters": [self.width * 8, self.height * 8],
            "buildings_count": len(self.buildings),
            "extra_records_count": len(self.extra_records),
            "compact_objects_count": len(self.compact_objects),
            "cell_strings_count": str_count,
            "unique_cell_codes": len(code_counts),
            "top_cell_codes": code_counts.most_common(10),
            "unique_compact_categories": len(compact_cats),
            "post_map_tail_bytes": len(self.post_map_tail_bytes),
        }


def _find_body_offset(raw: bytes) -> tuple[int, int, int]:
    """Parse FUN_0074A9D0 + FUN_0074A330 + mode + inner_ver from inner stream."""
    if len(raw) < 0x119:
        raise Cmsf2FormatError(f"inner stream too short ({len(raw)} bytes)")
    cur = 0x115
    extra_rand = raw[cur]
    cur += 1 + extra_rand
    flag_74a330 = _req(raw, cur, 1, "FUN_0074A330 flag")[0]
    cur += 1
    if flag_74a330 == 1:
        _req(raw, cur, 1, "FUN_0074A330 bitfield")
        cur += 1
        s1 = struct.unpack_from("<H", _req(raw, cur, 2, "FUN_0074A330 str1 len"), 0)[0]
        cur += 2 + s1
        s2 = struct.unpack_from("<H", _req(raw, cur, 2, "FUN_0074A330 str2 len"), 0)[0]
        cur += 2 + s2
        _req(raw, cur, 1, "FUN_0074A330 trailing byte")
        cur += 1
    elif flag_74a330 != 0:
        raise Cmsf2FormatError(f"unexpected FUN_0074A330 flag 0x{flag_74a330:02X}")

    mode = _req(raw, cur, 1, "inner mode byte")[0]
    cur += 1
    if mode != 0:
        raise Cmsf2FormatError(f"unsupported inner mode {mode} (only mode 0 scenario/map is supported)")
    inner_ver = struct.unpack_from("<H", _req(raw, cur, 2, "inner version"), 0)[0]
    cur += 2
    return mode, inner_ver, cur


def parse_btt_bytes(data: bytes) -> Cmsf2V9BMap:
    """Parse a CMSF2 v0x9B .btt file into a structured Cmsf2V9BMap."""
    outer_header, raw, outer_info = codec.split_btt_container(data)
    if outer_info.version != SUPPORTED_VERSION:
        raise Cmsf2FormatError(
            f"unsupported outer version 0x{outer_info.version:X}; only 0x{SUPPORTED_VERSION:X} is supported"
        )
    mode, inner_ver, body_off = _find_body_offset(raw)
    if inner_ver != SUPPORTED_VERSION:
        raise Cmsf2FormatError(
            f"unsupported inner version 0x{inner_ver:X}; only 0x{SUPPORTED_VERSION:X} is supported"
        )

    cur = body_off
    leading_dword, origin_x, origin_y, width, height = struct.unpack_from(
        "<Ihhhh", _req(raw, cur, 12, "FUN_004F9380 header"), 0
    )
    cur += 12
    if width < 0 or height < 0:
        raise Cmsf2FormatError(f"negative grid dimensions {width}x{height}")

    # 1. FUN_0059AEF0 buildings
    b_count = struct.unpack_from("<I", _req(raw, cur, 4, "FUN_0059AEF0 count"), 0)[0]
    cur += 4
    buildings: list[BuildingRecord] = []
    for _ in range(b_count):
        prefix_11b = _req(raw, cur, 11, "FUN_0059AEF0 prefix")
        cur += 11
        ver_i16 = struct.unpack_from("<h", _req(raw, cur, 2, "FUN_0059AEF0 version"), 0)[0]
        cur += 2
        n_count = struct.unpack_from("<I", _req(raw, cur, 4, "FUN_0059AEF0 nested count"), 0)[0]
        cur += 4
        if n_count > (len(raw) - cur) // 12:
            raise Cmsf2FormatError(f"FUN_0059AEF0 nested count {n_count} exceeds input")
        nested = [raw[cur + i * 12:cur + (i + 1) * 12] for i in range(n_count)]
        cur += n_count * 12
        buildings.append(BuildingRecord(prefix_11b=prefix_11b, version_i16=ver_i16, nested_rows_12b=nested))

    # 2. FUN_0059B0C0 extra records
    e_count = struct.unpack_from("<I", _req(raw, cur, 4, "FUN_0059B0C0 count"), 0)[0]
    cur += 4
    if e_count > (len(raw) - cur) // 7:
        raise Cmsf2FormatError(f"FUN_0059B0C0 count {e_count} exceeds input")
    extra_records = [ExtraRecord(raw[cur + i * 7:cur + (i + 1) * 7]) for i in range(e_count)]
    cur += e_count * 7

    # 3. FUN_004FE300 compact objects
    c_count = struct.unpack_from("<I", _req(raw, cur, 4, "FUN_004FE300 count"), 0)[0]
    cur += 4
    if c_count > (len(raw) - cur) // 8:
        raise Cmsf2FormatError(f"FUN_004FE300 count {c_count} exceeds input")
    compact_objects: list[CompactObjectRecord] = []
    for _ in range(c_count):
        f0, f1, cat, f3, x, y = struct.unpack_from("<Bbbbhh", raw, cur)
        cur += 8
        compact_objects.append(CompactObjectRecord(f0, f1, cat, f3, x, y))

    # 4. FUN_0059B5E0 grid cells (y outer, x inner)
    cell_count = width * height
    if cell_count > (len(raw) - cur) // 5:
        raise Cmsf2FormatError(f"grid {width}x{height} requires {cell_count * 5} bytes, have {len(raw) - cur}")
    cells: list[GridCell] = []
    for _ in range(cell_count):
        sp, b1, c6, f8, f3, f7, f4, f2, t3, p5 = _unpack_cell_5bytes(_req(raw, cur, 5, "grid cell"))
        cur += 5
        opt_str: bytes | None = None
        if sp:
            slen = struct.unpack_from("<H", _req(raw, cur, 2, "cell string len"), 0)[0]
            cur += 2
            opt_str = _req(raw, cur, slen, "cell string bytes")
            cur += slen
        cells.append(GridCell(b1, c6, f8, f3, f7, f4, f2, t3, p5, opt_str))

    # 5. FUN_0059BDF0 post-grid cells (x outer, y inner)
    post_grid_cells: list[PostGridCell] = []
    for _ in range(cell_count):
        plen = _req(raw, cur, 1, "post-grid cell payload len")[0]
        cur += 1
        if plen >= 0x80:
            raise Cmsf2FormatError(f"negative signed post-grid payload length {plen - 256}")
        payload = _req(raw, cur, plen, "post-grid cell payload")
        cur += plen
        u16_val, b0, b1 = struct.unpack_from("<HBB", _req(raw, cur, 4, "post-grid cell tail"), 0)
        cur += 4
        post_grid_cells.append(PostGridCell(payload, u16_val, b0, b1))

    # 6. FUN_004FDEC0 post-grid vectors (4 x 3 u32 = 48 bytes)
    vec_bytes = _req(raw, cur, 48, "FUN_004FDEC0 post-grid vectors")
    cur += 48
    vecs = [struct.unpack_from("<III", vec_bytes, i * 12) for i in range(4)]

    actual_map_body_len = cur - (body_off + 4)
    if leading_dword != actual_map_body_len:
        raise Cmsf2FormatError(
            f"map body length mismatch: leading_dword={leading_dword} != actual={actual_map_body_len}"
        )

    return Cmsf2V9BMap(
        outer_header_bytes=outer_header,
        outer_info=outer_info,
        inner_prefix_bytes=raw[:body_off],
        mode=mode,
        inner_version=inner_ver,
        leading_dword=leading_dword,
        origin_x=origin_x,
        origin_y=origin_y,
        width=width,
        height=height,
        buildings=buildings,
        extra_records=extra_records,
        compact_objects=compact_objects,
        cells=cells,
        post_grid_cells=post_grid_cells,
        post_grid_vectors=vecs,
        post_map_tail_bytes=raw[cur:],
    )
