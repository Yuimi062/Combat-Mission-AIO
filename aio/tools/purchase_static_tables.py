#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Strict readers for the CMBS purchase tables that live in the two PE images.

This module reads the four static purchase inputs that ``purchase_roots.py``
classifies, directly from the analyzed 32-bit (ImageBase ``0x00400000``)
executables.  It is not a scanner: every base address, stride and bound below
is the one a named native consumer actually executes, and a read only succeeds
when the whole range is file-backed (``parser_cmbs.MiniPE`` refuses section
zero-fill and file padding).

Source ownership table -- ``cmbs_unpacked.exe`` ``DAT_00AFB360``
----------------------------------------------------------------
``FUN_00589370`` (the source purchase-tree builder) walks it at
``0x0058985D`` (``MOV ESI,0xafb360``) and steps by ``0x2BC8`` at
``0x00589A31`` (``ADD EBX,0x2bc8``), continuing while the next block's first
dword is ``<= 2`` (``0x00589A45`` ``CMP dword ptr [EBX],0x3`` /
``0x00589A48`` ``JL``).  ``FUN_005CF640`` uses the same domain (``block[0] < 3``
at its ``while`` guard).  The terminator block is therefore data-driven: it is
the first block whose ``block[0] > 2``, and it is not part of the table.  No
block count is assumed.

Each block: entries start at ``+0x8``, stride ``0x118``, key at ``+0x0`` and
kind at ``+0x4``; an entry whose key is ``< 1`` ends the list and at most 40
entries are examined (``0x00589893`` ``CMP dword ptr [EDI],0x0`` / ``JLE``;
``0x00589A16`` ``ADD EDI,0x118``; ``0x00589A22`` ``CMP EBX,0x28``).  Records
start at entry ``+0x8``, stride ``0xC``, ``{month, year, tier}``; a record with
``year == 0`` ends the list and at most 11 are examined (``0x005898D4``
``CMP dword ptr [EDX+0x4],0x0``; ``0x00589903`` ``CMP EDX,0xb``).

The entry also carries a second record block at ``+0x90`` selected by the key
at ``+0x8C`` when the builder's ``param_3`` is non-zero (``0x005898A7``
``LEA ECX,[EDX+0x84]`` / ``0x005898CC`` ``IMUL EAX,EAX,0x88``).  The reader
asserts that every entry's variant key is zero: a zero key cannot match a
non-zero ``param_3``, so the primary block at ``+0x8`` is the record block every
caller reads.  A build with a non-zero variant key raises instead of silently
publishing only the primary records.

Source category table -- ``cmbs_unpacked.exe`` ``DAT_00B92500``
--------------------------------------------------------------
``FUN_00589370`` enumerates rows 1..9 at ``0x00589AB5`` (``MOV ...,
0xb92500``), ``0x00589B6B`` (``ADD ESI,0x5c``) and ``0x00589B7E`` (``CMP ESI,
0xb9283c`` / ``JL``); ``FUN_005CF5D0`` mode 0 rejects rows ``> 9``.  Row stride
``0x5C``: three flag bytes at ``+0x0..+0x2``, inline name at ``+0x3`` (21 bytes,
zero-terminated), match key at ``+0x18``.  The capture's other observed fields
(``+0x1c``, ``+0x20``) are carried verbatim so the result is comparable with the
existing capture.

Host category table -- ``CM Shock Force 2.exe`` ``DAT_00B8C920``
---------------------------------------------------------------
``FUN_00583640`` enumerates 15 rows from ``0x00B8C920`` to ``0x00B8CE84`` at
stride ``0x5C``; ``FUN_005C91E0`` mode 0 rejects rows ``> 15``.  Row layout is
the source table's layout (name at ``+0x3``, match key at ``+0x18``), which is
why both are read here but never conflated.

Branch mask tables -- source ``DAT_00C4EA54`` / host ``DAT_00C61EB4``
--------------------------------------------------------------------
Only ``row[0]`` is read, the static category mask.  The normalizers index it as
``base + side*0x22C + row*0x24`` (source ``FUN_005CF5D0``: ``&DAT_00c4ea54 +
iVar2 + *param_1 * 0x22c``, ``iVar2`` from ``0x24`` by ``0x24``) and
``base + branch*0x304 + row*0x24`` (host ``FUN_005C91E0``).  ``row[8]`` is a
different field: the runtime tier computed at startup by ``FUN_0073DDF0``
(source; write xref ``0x0073DDF5`` into ``row[8]``) and ``FUN_00735FA0`` (host;
``puVar7[8]``), and it is never read here.  Reading only rows ``1..9`` (source)
/ ``1..15`` (host) also keeps the adjacent per-side bytes out of the mask:
source rows beyond 9 are not mask rows, and the tail of each side block holds
the title's descriptor/alias text.

The side domain is 0..2 (source ``block[0] < 3``); the host branch domain is
0..7 (``FUN_00583640``'s ``< 8`` loop, and ``FUN_00735FA0`` / ``FUN_00587580``
clear/visit the eight ``0x304``-byte blocks ending at ``0x00C63718``).
"""

from __future__ import annotations

import hashlib
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional

from parser_cmbs import MiniPE

READER_SCHEMA = "aio.purchase-static-tables.v1"
EXPECTED_IMAGE_BASE = 0x00400000

SOURCE_OWNERSHIP_BASE = 0x00AFB360
SOURCE_OWNERSHIP_BLOCK_STRIDE = 0x2BC8
SOURCE_OWNERSHIP_ENTRY_OFFSET = 0x8
SOURCE_OWNERSHIP_ENTRY_STRIDE = 0x118
SOURCE_OWNERSHIP_ENTRY_LIMIT = 0x28            # 40
SOURCE_OWNERSHIP_RECORD_OFFSET = 0x8
SOURCE_OWNERSHIP_RECORD_STRIDE = 0xC
SOURCE_OWNERSHIP_RECORD_LIMIT = 0xB            # 11
SOURCE_OWNERSHIP_VARIANT_KEY_OFFSET = 0x8C
SOURCE_SIDE_LIMIT = 3                          # block[0] < 3

SOURCE_CATEGORY_BASE = 0x00B92500
SOURCE_CATEGORY_ROWS = 9                       # loop end 0x00B9283C

HOST_CATEGORY_BASE = 0x00B8C920
HOST_CATEGORY_ROWS = 15                        # loop end 0x00B8CE84

CATEGORY_ROW_STRIDE = 0x5C
CATEGORY_NAME_OFFSET = 0x3
CATEGORY_NAME_BYTES = 0x18 - CATEGORY_NAME_OFFSET   # 21
CATEGORY_MATCH_KEY_OFFSET = 0x18
CATEGORY_FIELD_1C = 0x1C
CATEGORY_FIELD_20 = 0x20

SOURCE_FLAG_BASE = 0x00C4EA54
SOURCE_FLAG_SIDE_STRIDE = 0x22C
SOURCE_FLAG_ROWS = 9                           # mode 0 row bound

HOST_FLAG_BASE = 0x00C61EB4
HOST_FLAG_BRANCH_STRIDE = 0x304
HOST_FLAG_ROWS = 15                            # mode 0 row bound
HOST_BRANCHES = 8                              # FUN_00583640 branch loop < 8

FLAG_ROW_STRIDE = 0x24


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _open_pe(path: Path, axis: str) -> MiniPE:
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"{axis} executable is missing: {path}")
    pe = MiniPE(str(path))
    if pe.opt_magic != 0x10B:
        raise ValueError(
            f"{axis} executable {path} is not a 32-bit PE image "
            f"(optional-header magic 0x{pe.opt_magic:X}); the purchase table "
            "addresses are absolute VAs of the 32-bit build")
    if pe.image_base != EXPECTED_IMAGE_BASE:
        raise ValueError(
            f"{axis} executable {path} has ImageBase 0x{pe.image_base:08X}, not "
            f"0x{EXPECTED_IMAGE_BASE:08X}; the purchase table addresses are "
            "absolute VAs of the 0x00400000-based build")
    return pe


def _read(pe: MiniPE, va: int, size: int, what: str) -> bytes:
    try:
        return pe.read_bytes_at_va(va, size)
    except (ValueError, OverflowError) as exc:
        raise ValueError(
            f"{what} at VA 0x{va:08X} (size 0x{size:X}) is not file-backed data "
            f"of {pe.filepath}: {exc}") from exc


def _name_of(pe: MiniPE) -> str:
    return Path(pe.filepath).name


# ---------------------------------------------------------------------------
# source ownership table
# ---------------------------------------------------------------------------
def read_source_ownership(pe: MiniPE) -> Dict[str, Any]:
    """Read ``DAT_00AFB360`` as the capture's ``{"blocks": [...]}`` document.

    The block sequence stops *before* the first block whose ``block[0] > 2``;
    that terminator is reported in the provenance only.
    """
    blocks: List[Dict[str, Any]] = []
    va = SOURCE_OWNERSHIP_BASE
    terminator: Optional[Dict[str, Any]] = None
    while True:
        side = struct.unpack("<i", _read(
            pe, va, 4, "source ownership block head"))[0]
        if side > SOURCE_SIDE_LIMIT - 1:
            terminator = {"address": f"0x{va:08X}", "block_side": side}
            break
        raw = _read(pe, va, SOURCE_OWNERSHIP_BLOCK_STRIDE,
                    "source ownership block")
        entries: List[Dict[str, Any]] = []
        for index in range(SOURCE_OWNERSHIP_ENTRY_LIMIT):
            offset = SOURCE_OWNERSHIP_ENTRY_OFFSET + index * SOURCE_OWNERSHIP_ENTRY_STRIDE
            key, kind = struct.unpack_from("<2i", raw, offset)
            if key < 1:
                break
            variant_key = struct.unpack_from(
                "<i", raw, offset + SOURCE_OWNERSHIP_VARIANT_KEY_OFFSET)[0]
            if variant_key != 0:
                raise ValueError(
                    f"source ownership entry key {key} in block side {side} at "
                    f"0x{va + offset:08X} carries variant key {variant_key} at "
                    f"entry+0x{SOURCE_OWNERSHIP_VARIANT_KEY_OFFSET:X}; a non-zero "
                    "variant key selects the alternate record block at entry+0x90 "
                    "for a non-zero caller variant, so the primary-record model in "
                    "this reader is incomplete for this build")
            records: List[Dict[str, int]] = []
            for record_index in range(SOURCE_OWNERSHIP_RECORD_LIMIT):
                record_offset = (offset + SOURCE_OWNERSHIP_RECORD_OFFSET
                                 + record_index * SOURCE_OWNERSHIP_RECORD_STRIDE)
                month, year, tier = struct.unpack_from("<3I", raw, record_offset)
                if year == 0:
                    break
                records.append({"month": month, "year": year, "tier": tier})
            entries.append({"key": key, "kind": kind, "records": records})
        blocks.append({
            "block_index": len(blocks),
            "side": side,
            "category": struct.unpack_from("<i", raw, 4)[0],
            "entries": entries,
        })
        va += SOURCE_OWNERSHIP_BLOCK_STRIDE
    if not blocks:
        raise ValueError(
            "source ownership table begins with an out-of-domain block; "
            f"no block with block[0] <= {SOURCE_SIDE_LIMIT - 1} at "
            f"0x{SOURCE_OWNERSHIP_BASE:08X}")
    return {"blocks": blocks, "_terminator": terminator}


# ---------------------------------------------------------------------------
# category tables
# ---------------------------------------------------------------------------
def _read_category_rows(pe: MiniPE, base: int, rows: int,
                        label: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for row in range(1, rows + 1):
        va = base + (row - 1) * CATEGORY_ROW_STRIDE
        raw = _read(pe, va, CATEGORY_ROW_STRIDE, f"{label} category row {row}")
        name_bytes = raw[CATEGORY_NAME_OFFSET:
                         CATEGORY_NAME_OFFSET + CATEGORY_NAME_BYTES]
        name_terminated = b"\x00" in name_bytes
        name = name_bytes.split(b"\x00", 1)[0].decode("latin-1")
        if not name or not name_terminated:
            raise ValueError(
                f"{label} category row {row} at 0x{va:08X} has no terminated "
                f"inline name in bytes +0x{CATEGORY_NAME_OFFSET:X}.."
                f"+0x{CATEGORY_NAME_OFFSET + CATEGORY_NAME_BYTES:X} "
                f"(got {name_bytes!r}); this is not the table the native "
                "category loop reads")
        out.append({
            "row": row,
            "flags": [raw[0], raw[1], raw[2]],
            "name": name,
            "match_key_0x18": struct.unpack_from(
                "<I", raw, CATEGORY_MATCH_KEY_OFFSET)[0],
            "field_0x1c": struct.unpack_from("<I", raw, CATEGORY_FIELD_1C)[0],
            "field_0x20": struct.unpack_from("<I", raw, CATEGORY_FIELD_20)[0],
        })
    return out


def read_source_category_table(pe: MiniPE) -> Dict[str, Any]:
    return {
        "program": _name_of(pe),
        "base": f"0x{SOURCE_CATEGORY_BASE:08X}",
        "row_count": SOURCE_CATEGORY_ROWS,
        "rows": _read_category_rows(pe, SOURCE_CATEGORY_BASE,
                                    SOURCE_CATEGORY_ROWS, "source"),
    }


def read_host_category_table(pe: MiniPE) -> Dict[str, Any]:
    return {
        "program": _name_of(pe),
        "base": f"0x{HOST_CATEGORY_BASE:08X}",
        "row_count": HOST_CATEGORY_ROWS,
        "rows": _read_category_rows(pe, HOST_CATEGORY_BASE,
                                    HOST_CATEGORY_ROWS, "host"),
    }


def build_category_tables_document(source: Dict[str, Any],
                                   host: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "row_stride_bytes": CATEGORY_ROW_STRIDE,
        "name_offset": CATEGORY_NAME_OFFSET,
        "name_length": CATEGORY_NAME_BYTES,
        "tables": {"source": source, "host": host},
    }


# ---------------------------------------------------------------------------
# branch mask tables
# ---------------------------------------------------------------------------
def read_source_branch_flags(pe: MiniPE) -> Dict[str, Any]:
    """Read static ``row[0]`` masks for sides 0..2, rows 1..9 only."""
    sides: Dict[str, Dict[str, int]] = {}
    for side in range(SOURCE_SIDE_LIMIT):
        base = (SOURCE_FLAG_BASE + side * SOURCE_FLAG_SIDE_STRIDE
                + FLAG_ROW_STRIDE)
        raw = _read(pe, base, SOURCE_FLAG_ROWS * FLAG_ROW_STRIDE,
                    f"source branch masks for side {side}")
        sides[str(side)] = {
            str(row): struct.unpack_from("<I", raw, (row - 1) * FLAG_ROW_STRIDE)[0]
            for row in range(1, SOURCE_FLAG_ROWS + 1)
        }
    return {
        "program": _name_of(pe),
        "base": f"0x{SOURCE_FLAG_BASE:08X}",
        "stride_side": f"0x{SOURCE_FLAG_SIDE_STRIDE:X}",
        "stride_row": f"0x{FLAG_ROW_STRIDE:X}",
        "indexing": "row is 1-based; key = row",
        "sides": sides,
    }


def read_host_branch_flags(pe: MiniPE) -> Dict[str, Any]:
    """Read static ``row[0]`` masks for branches 0..7, rows 1..15 only."""
    branches: Dict[str, Dict[str, int]] = {}
    for branch in range(HOST_BRANCHES):
        base = (HOST_FLAG_BASE + branch * HOST_FLAG_BRANCH_STRIDE
                + FLAG_ROW_STRIDE)
        raw = _read(pe, base, HOST_FLAG_ROWS * FLAG_ROW_STRIDE,
                    f"host branch masks for branch {branch}")
        branches[str(branch)] = {
            str(row): struct.unpack_from("<I", raw, (row - 1) * FLAG_ROW_STRIDE)[0]
            for row in range(1, HOST_FLAG_ROWS + 1)
        }
    return {
        "program": _name_of(pe),
        "base": f"0x{HOST_FLAG_BASE:08X}",
        "stride_branch": f"0x{HOST_FLAG_BRANCH_STRIDE:X}",
        "stride_row": f"0x{FLAG_ROW_STRIDE:X}",
        "indexing": "row is 1-based; key = row",
        "branches": branches,
    }


# ---------------------------------------------------------------------------
# one call for both axes
# ---------------------------------------------------------------------------
def read_static_inputs(source_exe: Path, host_exe: Path, *,
                       read_source_flags: bool,
                       read_host_flags: bool) -> Dict[str, Any]:
    """Read the static purchase tables of both titles.

    ``read_source_flags`` is needed only by the legacy source mode (the
    current-mode normalizer never consults the table); ``read_host_flags`` only
    when a host side->branch map is supplied.  The returned documents use the
    exact shapes the purchase-root classifier already accepts, so no second
    schema is introduced.
    """
    if Path(source_exe).resolve() == Path(host_exe).resolve():
        raise SystemExit(
            "--source-exe and --host-exe name the same file; the source and host "
            "purchase tables are title-local and cannot be read from one image")
    source_pe = _open_pe(Path(source_exe), "source")
    host_pe = _open_pe(Path(host_exe), "host")

    roster = read_source_ownership(source_pe)
    terminator = roster.pop("_terminator")
    source_category = read_source_category_table(source_pe)
    host_category = read_host_category_table(host_pe)
    source_flags = read_source_branch_flags(source_pe) if read_source_flags else None
    host_flags = read_host_branch_flags(host_pe) if read_host_flags else None

    provenance: Dict[str, Any] = {
        "reader_schema": READER_SCHEMA,
        "mode": "pe",
        "source_executable": {
            "path": str(Path(source_exe).resolve()),
            "sha256": _sha256(Path(source_exe)),
            "image_base": f"0x{source_pe.image_base:08X}",
            "ownership_table": {
                "base": f"0x{SOURCE_OWNERSHIP_BASE:08X}",
                "block_stride": f"0x{SOURCE_OWNERSHIP_BLOCK_STRIDE:X}",
                "block_count": len(roster["blocks"]),
                "terminator": terminator,
                "entry_offset": f"0x{SOURCE_OWNERSHIP_ENTRY_OFFSET:X}",
                "entry_stride": f"0x{SOURCE_OWNERSHIP_ENTRY_STRIDE:X}",
                "entry_limit": SOURCE_OWNERSHIP_ENTRY_LIMIT,
                "record_offset": f"0x{SOURCE_OWNERSHIP_RECORD_OFFSET:X}",
                "record_stride": f"0x{SOURCE_OWNERSHIP_RECORD_STRIDE:X}",
                "record_limit": SOURCE_OWNERSHIP_RECORD_LIMIT,
                "variant_key_offset": f"0x{SOURCE_OWNERSHIP_VARIANT_KEY_OFFSET:X}",
                "entry_variant_keys_nonzero": 0,
                "evidence": (
                    "cmbs_unpacked.exe FUN_00589370 0x0058985D/0x00589A31/"
                    "0x00589A45 (blocks while block[0] <= 2, stride 0x2BC8), "
                    "0x00589893/0x00589A16/0x00589A22 (entry key < 1, stride "
                    "0x118, limit 40), 0x005898D4..0x00589903 (records at entry+8, "
                    "stride 0xC, year-0 sentinel, limit 11); FUN_005CF640 uses "
                    "the same domain; every entry variant key at +0x8C is zero"),
            },
            "category_table": {
                "base": f"0x{SOURCE_CATEGORY_BASE:08X}",
                "row_stride": f"0x{CATEGORY_ROW_STRIDE:X}",
                "row_count": SOURCE_CATEGORY_ROWS,
                "name_offset": f"0x{CATEGORY_NAME_OFFSET:X}",
                "name_bytes": CATEGORY_NAME_BYTES,
                "match_key_offset": f"0x{CATEGORY_MATCH_KEY_OFFSET:X}",
                "evidence": (
                    "FUN_00589370 0x00589AB5/0x00589B6B/0x00589B7E enumerates "
                    "0x00B92500..0x00B9283C at stride 0x5C (9 rows); FUN_005CF5D0 "
                    "mode 0 rejects rows > 9"),
            },
            "branch_flags": ({
                "base": f"0x{SOURCE_FLAG_BASE:08X}",
                "side_stride": f"0x{SOURCE_FLAG_SIDE_STRIDE:X}",
                "row_stride": f"0x{FLAG_ROW_STRIDE:X}",
                "rows": SOURCE_FLAG_ROWS,
                "sides": SOURCE_SIDE_LIMIT,
                "field": "row[0] static category mask only; row[8] is the "
                         "runtime tier written by FUN_0073DDF0 (write xref "
                         "0x0073DDF5) and is not read",
                "evidence": (
                    "FUN_005CF5D0 reads DAT_00C4EA54 + side*0x22C + row*0x24 for "
                    "rows 1..9; the block loop keeps block[0] < 3; no write xref "
                    "to row[0] exists"),
            } if source_flags is not None else None),
            "branch_flags_reason": (None if source_flags is not None else
                                    "current source mode (mode == 0) does not "
                                    "consult the source branch masks"),
        },
        "host_executable": {
            "path": str(Path(host_exe).resolve()),
            "sha256": _sha256(Path(host_exe)),
            "image_base": f"0x{host_pe.image_base:08X}",
            "category_table": {
                "base": f"0x{HOST_CATEGORY_BASE:08X}",
                "row_stride": f"0x{CATEGORY_ROW_STRIDE:X}",
                "row_count": HOST_CATEGORY_ROWS,
                "name_offset": f"0x{CATEGORY_NAME_OFFSET:X}",
                "name_bytes": CATEGORY_NAME_BYTES,
                "match_key_offset": f"0x{CATEGORY_MATCH_KEY_OFFSET:X}",
                "evidence": (
                    "FUN_00583640 enumerates 0x00B8C920..0x00B8CE84 at stride "
                    "0x5C (15 rows); FUN_005C91E0 mode 0 rejects rows > 15"),
            },
            "branch_flags": ({
                "base": f"0x{HOST_FLAG_BASE:08X}",
                "branch_stride": f"0x{HOST_FLAG_BRANCH_STRIDE:X}",
                "row_stride": f"0x{FLAG_ROW_STRIDE:X}",
                "rows": HOST_FLAG_ROWS,
                "branches": HOST_BRANCHES,
                "field": "row[0] static category mask only; row[8] is the "
                         "runtime tier written by FUN_00735FA0 and is not read",
                "evidence": (
                    "FUN_005C91E0 reads DAT_00C61EB4 + branch*0x304 + row*0x24 "
                    "for rows 1..15; FUN_00583640 enumerates branches 0..7; "
                    "FUN_00735FA0/FUN_00587580 clear/visit the eight 0x304-byte "
                    "blocks starting at 0x00C61EF8 (block base +0x44) while the "
                    "pointer stays < 0x00C63718; no write xref to row[0] exists"),
            } if host_flags is not None else None),
            "branch_flags_reason": (None if host_flags is not None else
                                    "no --side-branch-map was supplied, so the "
                                    "host listing condition is not evaluated"),
        },
    }

    return {
        "roster": roster,
        "category_tables": build_category_tables_document(source_category,
                                                           host_category),
        "source_branch_flags": source_flags,
        "host_branch_flags": host_flags,
        "provenance": provenance,
    }