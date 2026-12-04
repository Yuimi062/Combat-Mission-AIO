#!/usr/bin/env python3
"""Bidirectional CMSF2 v2.13 native compression codec and .btt container framing.

Native references (CMSF2 v2.13 /CM Shock Force 2.exe):
- Outer header read/write: FUN_007495C0 / FUN_007494F0, FUN_00640B70 / FUN_00640A70,
  FUN_006340B0 / FUN_00633F90, FUN_00749790.
- Compressed frame read/write: FUN_006DB6D0 / FUN_006DB4E0, FUN_006DB480.
- RLE runs stage: FUN_006DBCC0 (decode) / FUN_006DB990 (encode).
- LZSS history stage: FUN_006DC610 (decode) / FUN_006DBFA0 (encode),
  length prefix table at VA 0x00B741C0.
- Inner obfuscation prefix/suffix: FUN_0074A9D0 (0x115 + 1 + N random bytes),
  FUN_0074AA70 (200 zero bytes from DAT_00BAE7A0 + 50..90 random bytes).
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass
from typing import Any

# Exact (code, bit_length) entries 1..33 at VA 0x00B741C0 (33 * 8 bytes).
LENGTH_CODES: tuple[tuple[int, int], ...] = (
    (0, 2), (2, 2), (6, 3), (14, 4), (4, 4), (30, 5),
    (14, 5), (12, 5), (62, 6), (30, 6), (26, 6), (126, 7),
    (62, 7), (54, 7), (254, 8), (126, 8), (110, 8), (510, 9),
    (254, 9), (222, 9), (1022, 10), (511, 10), (446, 10),
    (2046, 11), (1021, 11), (895, 11), (894, 11), (4094, 12),
    (2041, 12), (2040, 12), (8191, 13), (8190, 13), (5, 4),
)
CODE_TO_LENGTH: dict[tuple[int, int], int] = {
    (width, code): length for length, (code, width) in enumerate(LENGTH_CODES, 1)
}
DEFAULT_MAX_OUTPUT = 256 * 1024 * 1024
MAX_WINDOW = 0x3FFF
MAX_MATCH = 33
CMSF2_FILE_TYPES = {0: "btt", 1: "btb", 2: "bts", 3: "ema"}


class NativeCodecError(ValueError):
    """Unsupported, truncated, or invalid CMSF2 container or compression frame."""


class _BitReader:
    __slots__ = ("data", "pos", "total_bits")

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0
        self.total_bits = len(data) * 8

    def read(self, width: int) -> int:
        if width < 0 or self.pos + width > self.total_bits:
            raise NativeCodecError(f"truncated native bitstream at bit {self.pos}, need {width}")
        value = 0
        data = self.data
        pos = self.pos
        end = pos + width
        while pos < end:
            byte_idx = pos >> 3
            bit_in_byte = pos & 7
            take = min(8 - bit_in_byte, end - pos)
            shift = 8 - bit_in_byte - take
            mask = (1 << take) - 1
            value = (value << take) | ((data[byte_idx] >> shift) & mask)
            pos += take
        self.pos = end
        return value


class _BitWriter:
    __slots__ = ("buf", "acc", "nbits")

    def __init__(self) -> None:
        self.buf = bytearray()
        self.acc = 0
        self.nbits = 0

    def write(self, value: int, width: int) -> None:
        self.acc = (self.acc << width) | (value & ((1 << width) - 1))
        self.nbits += width
        while self.nbits >= 8:
            self.nbits -= 8
            self.buf.append((self.acc >> self.nbits) & 0xFF)
            self.acc &= (1 << self.nbits) - 1

    def finish(self) -> bytes:
        if self.nbits > 0:
            self.buf.append((self.acc << (8 - self.nbits)) & 0xFF)
            self.acc = 0
            self.nbits = 0
        return bytes(self.buf)


def decode_history(data: bytes, max_output: int = DEFAULT_MAX_OUTPUT) -> tuple[bytes, dict[str, Any]]:
    """Decode CMSF2 LZSS history bitstream (FUN_006DC610)."""
    bits = _BitReader(data)
    output = bytearray()
    distance_width = 1
    literals = references = 0
    code_to_len = CODE_TO_LENGTH

    while True:
        code = bits.read(2)
        length = code_to_len.get((2, code))
        if length is None:
            for width in range(3, 14):
                code = (code << 1) | bits.read(1)
                length = code_to_len.get((width, code))
                if length is not None:
                    break
        if length is None:
            raise NativeCodecError(f"invalid native length prefix ending at bit {bits.pos}")
        if length == 1:
            if len(output) >= max_output:
                raise NativeCodecError("history output exceeds configured byte limit")
            output.append(bits.read(8))
            literals += 1
        else:
            width = 9 if distance_width >= 13 and bits.read(1) else distance_width
            distance = bits.read(width)
            if distance == 0:
                break
            if distance > min(len(output), MAX_WINDOW):
                raise NativeCodecError(
                    f"back reference {distance} reaches unwritten history at output {len(output)}"
                )
            if length > max_output - len(output):
                raise NativeCodecError("history output exceeds configured byte limit")
            if distance >= length:
                start = len(output) - distance
                output.extend(output[start:start + length])
            else:
                for _ in range(length):
                    output.append(output[-distance])
            references += 1
        while distance_width < 14 and len(output) >= (1 << distance_width) - 1:
            distance_width += 1

    return bytes(output), {
        "native_decoder": "CMSF2 FUN_006DC610",
        "input_bytes": len(data),
        "consumed_bits": bits.pos,
        "remaining_bits_in_frame": len(data) * 8 - bits.pos,
        "output_bytes": len(output),
        "literal_count": literals,
        "back_reference_count": references,
    }


def encode_history(data: bytes) -> bytes:
    """Encode bytes into CMSF2 LZSS history bitstream compatible with FUN_006DC610."""
    writer = _BitWriter()
    n = len(data)
    if n == 0:
        # Terminator at distance_width == 1: length=2 (0b10), distance=0 (1 bit).
        writer.write(2, 2)
        writer.write(0, 1)
        return writer.finish()

    # Hash table mapping 3-byte prefix -> list of recent positions (bounded chain).
    # For short matches (length 2), check most recent 2-byte occurrence as fallback.
    pos = 0
    distance_width = 1
    head3: dict[bytes, list[int]] = {}
    max_chain = 16
    length_codes = LENGTH_CODES

    def _index_pos(p: int) -> None:
        if p + 3 <= n:
            key = data[p:p + 3]
            chain = head3.get(key)
            if chain is None:
                head3[key] = [p]
            else:
                chain.append(p)
                if len(chain) > max_chain:
                    del chain[:-max_chain]

    while pos < n:
        best_len = 1
        best_dist = 0
        max_len = min(MAX_MATCH, n - pos)
        if max_len >= 3:
            key = data[pos:pos + 3]
            chain = head3.get(key)
            if chain:
                min_cand = max(0, pos - MAX_WINDOW)
                for cand in reversed(chain):
                    if cand < min_cand:
                        break
                    # Check match length up to max_len.
                    mlen = 3
                    while mlen < max_len and data[cand + mlen] == data[pos + mlen]:
                        mlen += 1
                    dist = pos - cand
                    if mlen > best_len or (mlen == best_len and dist < best_dist):
                        best_len = mlen
                        best_dist = dist
                        if best_len == max_len:
                            break

        if best_len < 2:
            # Literal: 2-bit code 0b00 + 8-bit byte.
            writer.write(data[pos], 10)
            _index_pos(pos)
            pos += 1
        else:
            code, cwidth = length_codes[best_len - 1]
            writer.write(code, cwidth)
            if distance_width >= 13:
                if best_dist < 0x200:
                    writer.write(0x200 | best_dist, 10)
                else:
                    writer.write(0, 1)
                    writer.write(best_dist, distance_width)
            else:
                writer.write(best_dist, distance_width)
            for p in range(pos, pos + best_len):
                _index_pos(p)
            pos += best_len

        while distance_width < 14 and pos >= (1 << distance_width) - 1:
            distance_width += 1

    # Native EOF terminator (FUN_006DBFA0): length=2 (0b10), optional selector 0, distance=0.
    writer.write(2, 2)
    if distance_width >= 13:
        writer.write(0, 1)
    writer.write(0, distance_width)
    return writer.finish()


def decode_runs(data: bytes, max_output: int = DEFAULT_MAX_OUTPUT) -> tuple[bytes, dict[str, Any]]:
    """Decode CMSF2 RLE run stream (FUN_006DBCC0)."""
    if len(data) < 2:
        raise NativeCodecError("native run stream needs escape and marker-count bytes")
    escape, marker_count = data[0], data[1]
    if marker_count > 3 or len(data) < 2 + marker_count:
        raise NativeCodecError("invalid or truncated native run marker header")
    markers = data[2:2 + marker_count]
    marker_len = {m: idx + 3 for idx, m in enumerate(markers)}
    position = 2 + marker_count
    n = len(data)
    output = bytearray()
    run_packets = literals = escaped_literals = 0

    while position < n:
        token = data[position]
        position += 1
        if token == escape:
            if position >= n:
                raise NativeCodecError(f"truncated escape packet at byte {position}")
            encoded_count = data[position]
            position += 1
            if encoded_count == 0:
                value, count = escape, 1
                escaped_literals += 1
            else:
                if position >= n:
                    raise NativeCodecError(f"truncated run value at byte {position}")
                value = data[position]
                position += 1
                count = encoded_count + 1
                run_packets += 1
        elif token in marker_len:
            if position >= n:
                raise NativeCodecError(f"truncated short-run value at byte {position}")
            value = data[position]
            position += 1
            count = marker_len[token]
            run_packets += 1
        else:
            value, count = token, 1
            literals += 1
        if count > max_output - len(output):
            raise NativeCodecError("run output exceeds configured byte limit")
        if count == 1:
            output.append(value)
        else:
            output.extend(bytes((value,)) * count)

    return bytes(output), {
        "native_decoder": "CMSF2 FUN_006DBCC0",
        "input_bytes": len(data),
        "consumed_bytes": position,
        "escape_byte": escape,
        "short_run_markers": list(markers),
        "output_bytes": len(output),
        "run_packets": run_packets,
        "literal_count": literals,
        "escaped_literal_count": escaped_literals,
    }


def encode_runs(data: bytes) -> bytes:
    """Encode bytes into CMSF2 RLE run stream (matches FUN_006DB990)."""
    if not data:
        return b"\x00\x00"

    freq = [0] * 256
    for b in data:
        freq[b] += 1

    markers: list[int] = []
    for b in range(256):
        if freq[b] == 0:
            markers.append(b)
            freq[b] = 0x7FFFFFFF
            if len(markers) == 3:
                break

    escape = min(range(256), key=lambda b: freq[b])
    out = bytearray()
    out.append(escape)
    out.append(len(markers))
    out.extend(markers)

    n = len(data)
    i = 0
    max_short = 2 + len(markers)
    while i < n:
        val = data[i]
        run = 1
        limit = min(256, n - i)
        while run < limit and data[i + run] == val:
            run += 1
        if run == 1:
            if val == escape:
                out.append(escape)
                out.append(0)
            else:
                out.append(val)
        elif run == 2:
            if val == escape:
                out.append(escape)
                out.append(1)
                out.append(val)
            else:
                out.append(val)
                out.append(val)
        elif run <= max_short:
            out.append(markers[run - 3])
            out.append(val)
        else:
            out.append(escape)
            out.append(run - 1)
            out.append(val)
        i += run
    return bytes(out)


def decode_frame(data: bytes, max_output: int = DEFAULT_MAX_OUTPUT) -> tuple[bytes, dict[str, Any]]:
    """Decode one length-prefixed CMSF2 compression frame (FUN_006DB6D0)."""
    if max_output <= 0:
        raise NativeCodecError("output byte limit must be positive")
    if len(data) < 4:
        raise NativeCodecError("missing native u32 frame length")
    size = struct.unpack_from("<I", data, 0)[0]
    if size == 0 or size > len(data) - 4:
        raise NativeCodecError(f"invalid or truncated native frame length {size}")
    intermediate, history_report = decode_history(data[4:4 + size], max_output)
    decoded, run_report = decode_runs(intermediate, max_output)
    return decoded, {
        "frame_length_bytes": size,
        "frame_end_offset": 4 + size,
        "history": history_report,
        "runs": run_report,
    }


def encode_frame(payload: bytes) -> bytes:
    """Encode payload into a length-prefixed CMSF2 compression frame (FUN_006DB4E0)."""
    runs = encode_runs(payload)
    hist = encode_history(runs)
    return struct.pack("<I", len(hist)) + hist


@dataclass
class OuterHeaderInfo:
    magic: bytes
    title_id: int
    file_type_index: int
    file_type_ext: str
    version: int
    compressed: bool
    campaign_flag: int
    compat_version: int
    meta1_offset: int
    meta1_length: int
    meta2_offset: int
    meta2_length: int
    frame_offset: int


def parse_outer_header(data: bytes) -> OuterHeaderInfo:
    """Parse CMx2 outer container header (FUN_007495C0 + FUN_00749790)."""
    if len(data) < 25:
        raise NativeCodecError(f"file too small for CMSF2 outer header ({len(data)} bytes)")
    magic = data[:16]
    cur = 16
    title_id, ftype, ver, comp = struct.unpack_from("<BBHB", data, cur)
    cur += 5
    if ftype not in CMSF2_FILE_TYPES:
        raise NativeCodecError(f"unknown CMSF2 file type index: {ftype}")
    if ver >= 0x9C:
        raise NativeCodecError(f"unsupported CMSF2 header version 0x{ver:X} (>= 0x9C)")

    # FUN_00640B70
    mask = struct.unpack_from("<I", data, cur)[0]
    cur += 4
    if mask == 0xFFFFFFFF:
        if cur + 2 > len(data):
            raise NativeCodecError("truncated FUN_00640B70 list 1 count")
        c1 = struct.unpack_from("<H", data, cur)[0]
        cur += 2 + c1
        if cur + 2 > len(data):
            raise NativeCodecError("truncated FUN_00640B70 list 2 count")
        c2 = struct.unpack_from("<H", data, cur)[0]
        cur += 2 + c2 * 2

    if cur + 8 > len(data):
        raise NativeCodecError("truncated campaign flag / 7-byte pad")
    campaign_flag = data[cur]
    cur += 8  # 1B campaign flag + 7B DAT_00BAE7A0

    if ver >= 0x66:
        for _ in range(2):
            if cur >= len(data):
                raise NativeCodecError("truncated FUN_006340B0 presence byte")
            present = data[cur]
            cur += 1
            if present:
                span = 5 + (4 if ver < 0x5B else 0) + (1 if ver >= 0x67 else 0) + 2 + (12 if ver >= 0x5B else 0)
                if cur + span > len(data):
                    raise NativeCodecError("truncated FUN_006340B0 record")
                cur += span

    # FUN_00749790: meta1 (FUN_006381E0), meta2 (preview/briefing blob), optional compat_version
    if cur + 4 > len(data):
        raise NativeCodecError("truncated FUN_00749790 meta1 length")
    meta1_len = struct.unpack_from("<I", data, cur)[0]
    meta1_off = cur + 4
    cur = meta1_off + meta1_len
    if cur + 4 > len(data):
        raise NativeCodecError("truncated FUN_00749790 meta2 length")
    meta2_len = struct.unpack_from("<I", data, cur)[0]
    meta2_off = cur + 4
    cur = meta2_off + meta2_len

    compat_ver = ver
    if title_id == 0 and ver > 0x94:
        if cur + 2 > len(data):
            raise NativeCodecError("truncated FUN_00749790 compat version")
        compat_ver = struct.unpack_from("<H", data, cur)[0]
        cur += 2

    if cur > len(data):
        raise NativeCodecError("outer header overran input file")

    return OuterHeaderInfo(
        magic=magic,
        title_id=title_id,
        file_type_index=ftype,
        file_type_ext=CMSF2_FILE_TYPES[ftype],
        version=ver,
        compressed=(comp == 1),
        campaign_flag=campaign_flag,
        compat_version=compat_ver,
        meta1_offset=meta1_off,
        meta1_length=meta1_len,
        meta2_offset=meta2_off,
        meta2_length=meta2_len,
        frame_offset=cur,
    )


def split_btt_container(data: bytes) -> tuple[bytes, bytes, OuterHeaderInfo]:
    """Split a .btt file into (outer_header_bytes, decoded_inner_stream, info)."""
    info = parse_outer_header(data)
    outer_header = data[:info.frame_offset]
    if info.compressed:
        if info.frame_offset + 4 > len(data):
            raise NativeCodecError("missing compressed frame length")
        flen = struct.unpack_from("<I", data, info.frame_offset)[0]
        frame_end = info.frame_offset + 4 + flen
        if frame_end != len(data):
            raise NativeCodecError(
                f"compressed frame ends at 0x{frame_end:X}, but file size is 0x{len(data):X}"
            )
        decoded, _ = decode_frame(data[info.frame_offset:frame_end])
    else:
        decoded = data[info.frame_offset:]
    return outer_header, decoded, info


def pack_btt_container(outer_header: bytes, inner_stream: bytes, compressed: bool = True) -> bytes:
    """Re-pack outer_header + inner_stream into a valid CMSF2 .btt file."""
    if compressed:
        return outer_header + encode_frame(inner_stream)
    return outer_header + inner_stream


def build_tail_padding(random_len: int = 64, random_bytes: bytes | None = None) -> bytes:
    """Build native FUN_0074AA70 trailing obfuscation block (200 zeros + 50..90 random bytes)."""
    if random_bytes is None:
        if not (50 <= random_len <= 90):
            raise ValueError("FUN_0074AA70 random tail length must be in 50..90")
        random_bytes = os.urandom(random_len)
    return (b"\x00" * 200) + random_bytes
