"""Compile a staged pack's runtime content into one little-endian table file.

section_id values are aio::TableId. The file holds private row bytes, a
loader-local identity trailer, and string/fixup records. It does not hold a
union row, a pointer, or a JSON document.
"""

from __future__ import annotations

import json
import math
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

MAGIC = b"AIORTBL\x01"
HEADER_BYTES = 64
DIRECTORY_BYTES = 40
FORMAT_MAJOR = 1
FORMAT_MINOR = 0
LAYOUT_VERSION = 1
HOST_ABI_X86 = 1
HOST_PROFILE_CMSF2_V213 = 0x02130001
ENDIAN_MARKER = 0x01020304
FLAG_IDENTITY = 1
IDENTITY_BYTES = 16

PURCHASE_STRIDE = 80
PURCHASE_CATEGORY_STRIDE = 48
RESOURCE_REF_STRIDE = 64
WEATHER_STRIDE = 8
WAVE1_STRIDE = 96
SOURCE_ASSET_STRIDE = 64

REF_FIXUP = 1
REF_FORMATION_META = 20
REF_SUBUNIT = 21
REF_SLOT_WEAPON = 22
REF_RARITY = 23
REF_VEHICLE_META = 30
REF_ROW_META = 32
REF_POOL_META = 31
REF_ALIAS = 33

WAVE1_GROUND = 1
WAVE1_FLAVOR = 2
WAVE1_DOODAD = 3
ASSET_PROFILE = 1
ASSET_PROVIDER = 2
ASSET_STRING_SLOT = 3
ASSET_CATEGORY = 4
ASSET_SKIN_PREFIX = 5

FORMATION_STRIDE = 0x180
VEHICLE_STRIDE = 0x24F8
RUNTIME_RELATIVE = Path("data") / "runtime_tables.aio.bin"

# Loader-opened content. A present file that is not encoded fails the compile.
CONTENT_FILES = (
    "formations.json",
    "weapons.json",
    "vehicles.json",
    "pools.json",
    "purchase_entries.json",
    "vehicle_single_vehicle_membership.json",
    "specialist_teams_membership.json",
    "nation_soft_factors.json",
    "source_asset_profiles.json",
    "sound_definitions.txt",
    "personnel_body_name_projection.json",
    "personnel_static_descriptor3_projection.json",
    "primary_native_rows.json",
    "ammo_native_rows.json",
    "ammo_private_model_views.json",
    "ammo_private_counter_categories.json",
    "ammo_private_descriptor_rows.json",
    "native_equipment_bindings.json",
    "personnel_equipment_projection.json",
    "personnel_appearance_private_rows.json",
    "personnel_weapon_set_private_rows.json",
    "name_view_union.json",
    "smallarm_union.json",
    "squad_rows.json",
    "support_union_rows.json",
    "air_support_union_rows.json",
    "vehicle_fx_union_rows.json",
    "fortification_minefield_routes.json",
    "private_personnel_d40_crew_rows.json",
    "station_descriptor_rows.json",
    "grenade_private_rows.json",
    "grenade_class5_pool_rows.json",
    "station_mortar_profiles.json",
    "crew_template_rows.json",
    "personnel_group_rows.json",
    "weather_climate_unlock.json",
    "wave1_map_terrain_unlock.json",
    "wave2_foliage_union.json",
    "wave3_facade_style_union.json",
    "wave3_roof_style_union.json",
    "wave3_indep_capabilities.json",
)

# Offline reports the loader does not open. They stay out of the table file.
REPORT_FILES = {
    "crew_closure_report.json",
}


class CompileError(ValueError):
    pass


def _u32(value: int) -> bytes:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 0xFFFFFFFF:
        raise CompileError(f"value is not a u32: {value!r}")
    return struct.pack("<I", value)


def _i32(value: int) -> bytes:
    if isinstance(value, bool) or not isinstance(value, int) or value < -0x80000000 or value > 0x7FFFFFFF:
        raise CompileError(f"value is not an i32: {value!r}")
    return struct.pack("<i", value)


def _append_utf8(buf: bytearray, code: int) -> None:
    if code < 0x80:
        buf.append(code)
    elif code < 0x800:
        buf.append(0xC0 | (code >> 6))
        buf.append(0x80 | (code & 0x3F))
    elif code < 0x10000:
        buf.append(0xE0 | (code >> 12))
        buf.append(0x80 | ((code >> 6) & 0x3F))
        buf.append(0x80 | (code & 0x3F))
    else:
        buf.append(0xF0 | (code >> 18))
        buf.append(0x80 | ((code >> 12) & 0x3F))
        buf.append(0x80 | ((code >> 6) & 0x3F))
        buf.append(0x80 | (code & 0x3F))


def _parse_minijson(raw: bytes):
    """MiniJson admission: BOM, duplicate keys, Unicode escapes, trailing content."""
    pos = 3 if raw.startswith(b"\xef\xbb\xbf") else 0
    size = len(raw)

    def fail(message: str):
        raise CompileError(f"{message} at pos {pos}")

    def skip() -> None:
        nonlocal pos
        while pos < size and raw[pos] in (0x20, 0x09, 0x0D, 0x0A):
            pos += 1

    def parse_string() -> str:
        nonlocal pos
        pos += 1
        buf = bytearray()
        while pos < size:
            c = raw[pos]
            pos += 1
            if c == 0x22:
                try:
                    return buf.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise CompileError(f"Invalid UTF-8 in string at pos {pos}") from exc
            if c == 0x5C:
                if pos >= size:
                    break
                esc = raw[pos]
                pos += 1
                mapping = {0x22: b'"', 0x5C: b"\\", 0x2F: b"/", 0x62: b"\b",
                           0x66: b"\f", 0x6E: b"\n", 0x72: b"\r", 0x74: b"\t"}
                if esc in mapping:
                    buf.extend(mapping[esc])
                    continue
                if esc != 0x75:
                    fail("Invalid string escape")

                def read_hex4():
                    nonlocal pos
                    code = 0
                    for _ in range(4):
                        if pos >= size:
                            return None
                        h = raw[pos]
                        pos += 1
                        if 0x30 <= h <= 0x39:
                            digit = h - 0x30
                        elif 0x61 <= h <= 0x66:
                            digit = h - 0x61 + 10
                        elif 0x41 <= h <= 0x46:
                            digit = h - 0x41 + 10
                        else:
                            return None
                        code = code * 16 + digit
                    return code

                code = read_hex4()
                if code is None:
                    fail("Invalid Unicode escape")
                if 0xD800 <= code <= 0xDBFF:
                    low = None
                    if pos + 2 <= size and raw[pos] == 0x5C and raw[pos + 1] == 0x75:
                        pos += 2
                        low = read_hex4()
                    if low is None or low < 0xDC00 or low > 0xDFFF:
                        fail("Invalid Unicode surrogate pair")
                    code = 0x10000 + ((code - 0xD800) << 10) + low - 0xDC00
                elif 0xDC00 <= code <= 0xDFFF:
                    fail("Unpaired Unicode surrogate")
                _append_utf8(buf, code)
                continue
            if c < 0x20:
                fail("Unescaped control character in string")
            buf.append(c)
        fail("Unterminated string")

    def parse_number():
        nonlocal pos
        start = pos
        if raw[pos] == 0x2D:
            pos += 1
        if pos >= size or not (0x30 <= raw[pos] <= 0x39):
            fail("Expected number digits")
        if raw[pos] == 0x30:
            pos += 1
        else:
            while pos < size and 0x30 <= raw[pos] <= 0x39:
                pos += 1
        if pos < size and raw[pos] == 0x2E:
            pos += 1
            if pos >= size or not (0x30 <= raw[pos] <= 0x39):
                fail("Expected fraction digits")
            while pos < size and 0x30 <= raw[pos] <= 0x39:
                pos += 1
        if pos < size and raw[pos] in (0x65, 0x45):
            pos += 1
            if pos < size and raw[pos] in (0x2B, 0x2D):
                pos += 1
            if pos >= size or not (0x30 <= raw[pos] <= 0x39):
                fail("Expected exponent digits")
            while pos < size and 0x30 <= raw[pos] <= 0x39:
                pos += 1
        token = raw[start:pos]
        if b"." not in token and b"e" not in token and b"E" not in token:
            return int(token)
        value = float(token)
        if value != value or value in (float("inf"), float("-inf")):
            fail("Number outside supported range")
        return value

    def parse_bool():
        nonlocal pos
        if raw.startswith(b"true", pos):
            pos += 4
            return True
        if raw.startswith(b"false", pos):
            pos += 5
            return False
        fail("Expected boolean literal")

    def parse_null():
        nonlocal pos
        if raw.startswith(b"null", pos):
            pos += 4
            return None
        fail("Expected null literal")

    def parse_value():
        skip()
        if pos >= size:
            fail("Unexpected character: '\\0'")
        c = raw[pos]
        if c == 0x7B:
            return parse_object()
        if c == 0x5B:
            return parse_array()
        if c == 0x22:
            return parse_string()
        if c in (0x74, 0x66):
            return parse_bool()
        if c == 0x6E:
            return parse_null()
        if c == 0x2D or 0x30 <= c <= 0x39:
            return parse_number()
        shown = chr(c) if 0x20 <= c < 0x7F else "?"
        fail(f"Unexpected character: '{shown}'")

    def parse_object():
        nonlocal pos
        pos += 1
        obj = {}
        skip()
        if pos < size and raw[pos] == 0x7D:
            pos += 1
            return obj
        while pos < size:
            skip()
            if pos >= size or raw[pos] != 0x22:
                fail("Expected string key in object")
            key = parse_string()
            skip()
            if pos >= size or raw[pos] != 0x3A:
                if pos < size:
                    pos += 1
                fail("Expected ':' after object key")
            pos += 1
            value = parse_value()
            if key in obj:
                fail("Duplicate object key")
            obj[key] = value
            skip()
            if pos < size and raw[pos] == 0x7D:
                pos += 1
                return obj
            if pos < size and raw[pos] == 0x2C:
                pos += 1
                continue
            fail("Expected ',' or '}' in object")
        fail("Unterminated object")

    def parse_array():
        nonlocal pos
        pos += 1
        items = []
        skip()
        if pos < size and raw[pos] == 0x5D:
            pos += 1
            return items
        while pos < size:
            items.append(parse_value())
            skip()
            if pos < size and raw[pos] == 0x5D:
                pos += 1
                return items
            if pos < size and raw[pos] == 0x2C:
                pos += 1
                continue
            fail("Expected ',' or ']' in array")
        fail("Unterminated array")

    skip()
    if pos >= size:
        fail("Empty input")
    value = parse_value()
    skip()
    if pos != size:
        fail("Trailing content after JSON value")
    return value


def _load(path: Path):
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise CompileError(f"cannot read {path}: {exc}") from exc
    try:
        return _parse_minijson(raw)
    except CompileError as exc:
        raise CompileError(f"{path}: {exc}") from exc


def _unhex(text: str, expected: int, where: str) -> bytes:
    if not isinstance(text, str) or len(text) != expected * 2:
        raise CompileError(f"{where} hex length is not {expected} bytes")
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise CompileError(f"{where} is not hex") from exc
    if len(raw) != expected:
        raise CompileError(f"{where} decoded size is not {expected}")
    return raw


def _as_u32(value, where: str, minimum: int = 0, maximum: int = 0xFFFFFFFF) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum or value > maximum:
        raise CompileError(f"{where} is not an integer in {minimum}..{maximum}")
    return value


def _as_i32(value, where: str, minimum: int = -0x80000000, maximum: int = 0x7FFFFFFF) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum or value > maximum:
        raise CompileError(f"{where} is not a signed integer in {minimum}..{maximum}")
    return value


class _StringPool:
    def __init__(self) -> None:
        self.blob = bytearray()

    def add(self, text: str) -> Tuple[int, int]:
        raw = text.encode("utf-8")
        offset = len(self.blob)
        self.blob.extend(raw)
        return offset, len(raw)


class _Section:
    def __init__(self, section_id: int, stride: int, required: int = 1,
                 identity: bool = False) -> None:
        self.section_id = section_id
        self.stride = stride
        self.required = required
        self.identity = identity
        self.rows: List[bytes] = []
        self.identities: List[Tuple[int, int, int, int]] = []

    def add(self, row: bytes, identity: Optional[Tuple[int, int, int, int]] = None) -> int:
        if len(row) != self.stride:
            raise CompileError(
                f"section {self.section_id} row is {len(row)} bytes, stride is {self.stride}")
        index = len(self.rows)
        self.rows.append(row)
        if self.identity:
            if identity is None:
                raise CompileError(f"section {self.section_id} row {index} has no identity")
            self.identities.append(identity)
        return index


class _Writer:
    def __init__(self, source_title: str) -> None:
        title = source_title.encode("ascii")
        if not title or len(title) > 8:
            raise CompileError(f"source title must be 1..8 ASCII bytes: {source_title!r}")
        self.source_title = title
        self.sections: Dict[int, _Section] = {}
        self.pool = _StringPool()
        self.refs = _Section(7, RESOURCE_REF_STRIDE, required=0)

    def section(self, section_id: int, stride: int, identity: bool = False,
                required: int = 1) -> _Section:
        existing = self.sections.get(section_id)
        if existing is None:
            existing = _Section(section_id, stride, required=required, identity=identity)
            self.sections[section_id] = existing
        elif existing.stride != stride or existing.identity != identity:
            raise CompileError(f"section {section_id} stride/identity conflict")
        return existing

    def add_ref(self, kind: int, owner_table: int, owner_index: int, **fields) -> None:
        row = bytearray(RESOURCE_REF_STRIDE)
        values = {
            0: kind,
            4: owner_table,
            8: owner_index,
            12: fields.get("field_offset", 0),
            16: fields.get("width", 0),
            20: fields.get("flags", 0),
            24: fields.get("target_table", 0),
            28: fields.get("target_source_key", 0),
        }
        for offset, value in values.items():
            row[offset:offset + 4] = _u32(value)
        row[32:36] = _i32(fields.get("addend", 0))
        for offset, key in ((36, "aux0"), (40, "aux1"), (44, "aux2"),
                            (48, "string_offset"), (52, "string_length"),
                            (56, "reserved0"), (60, "reserved1")):
            row[offset:offset + 4] = _u32(fields.get(key, fields.get("reserved", 0) if key == "reserved0" else 0))
        self.refs.add(bytes(row))

    def add_string_ref(self, kind: int, owner_table: int, owner_index: int, text: str,
                       **fields) -> None:
        offset, length = self.pool.add(text)
        self.add_ref(kind, owner_table, owner_index, string_offset=offset,
                     string_length=length, **fields)

    def finish(self, path: Path) -> None:
        if self.pool.blob:
            pool = self.section(6, 1, identity=False, required=0)
            pool.rows = [bytes(self.pool.blob)]
            pool.stride = 1
        if self.refs.rows:
            self.sections[7] = self.refs
        ordered = [self.sections[key] for key in sorted(self.sections)]
        cursor = HEADER_BYTES + DIRECTORY_BYTES * len(ordered)
        cursor = (cursor + 7) & ~7
        blobs: List[Tuple[_Section, int, bytes, int, int]] = []
        for section in ordered:
            if section.section_id == 6:
                body = section.rows[0] if section.rows else b""
                count = len(body)
                stride = 1
                trailer = b""
            else:
                body = b"".join(section.rows)
                count = len(section.rows)
                stride = section.stride
                trailer = b"".join(struct.pack("<IIII", *ident) for ident in section.identities)
            blob = body + trailer
            offset = cursor
            blobs.append((section, offset, blob, count, stride))
            cursor = (offset + len(blob) + 7) & ~7
        file_size = cursor
        header = bytearray(HEADER_BYTES)
        header[0:8] = MAGIC
        header[8:12] = _u32(FORMAT_MAJOR)
        header[12:16] = _u32(FORMAT_MINOR)
        header[16:20] = _u32(HEADER_BYTES)
        header[20:24] = _u32(ENDIAN_MARKER)
        header[24:32] = struct.pack("<Q", file_size)
        header[32:36] = _u32(len(ordered))
        header[36:40] = _u32(HOST_ABI_X86)
        header[40:44] = _u32(HOST_PROFILE_CMSF2_V213)
        header[44:52] = self.source_title.ljust(8, b" ")
        out = bytearray(file_size)
        out[0:HEADER_BYTES] = header
        dir_at = HEADER_BYTES
        for section, offset, blob, count, stride in blobs:
            entry = struct.pack(
                "<IIQQIIII",
                section.section_id, LAYOUT_VERSION, offset, len(blob),
                count, stride, FLAG_IDENTITY if section.identity else 0, section.required,
            )
            out[dir_at:dir_at + DIRECTORY_BYTES] = entry
            dir_at += DIRECTORY_BYTES
            out[offset:offset + len(blob)] = blob
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(out)


def _formation_row(item: dict) -> bytes:
    row = bytearray(FORMATION_STRIDE)
    host = _as_u32(item["host_token"], "host_token", 1, 65535)
    echelon = _as_u32(item["echelon"], "echelon", 0, 8)
    struct.pack_into("<H", row, 0x04, host)
    struct.pack_into("<I", row, 0x08, echelon)
    display = item.get("display") if isinstance(item.get("display"), dict) else {}
    prefix = display.get("name_prefix_host_index")
    if prefix is None:
        prefix = item.get("name_prefix_host_index", 0)
    suffix = display.get("name_suffix_host_index")
    if suffix is None:
        suffix = item.get("name_suffix_host_index", 0)
    struct.pack_into("<I", row, 0x0C, _as_u32(prefix, "prefix"))
    struct.pack_into("<I", row, 0x10, _as_u32(suffix, "suffix"))
    row[0x1C] = 1
    struct.pack_into("<I", row, 0x20, _as_u32(item.get("native_ratio", 0), "native_ratio"))
    children = item.get("sub_units") or []
    if len(children) > 17:
        raise CompileError("formation has more than 17 children")
    for index, child in enumerate(children):
        at = 0x24 + index * 20
        target = child.get("target_slot", child.get("target_token"))
        struct.pack_into("<IIIII", row, at,
                         _as_u32(child["count"], "count", 1),
                         _as_u32(child["type_tag"], "type_tag", 2, 11),
                         _as_u32(target, "target"),
                         _as_u32(child.get("param1", 0), "param1"),
                         _as_u32(child.get("param2", 0), "param2"))
    return bytes(row)


def _encode_formations(writer: _Writer, path: Path) -> None:
    rows = _load(path)
    if not isinstance(rows, list):
        raise CompileError(f"{path} is not an array")
    section = writer.section(1, FORMATION_STRIDE, identity=True)
    for index, item in enumerate(rows):
        if not isinstance(item, dict):
            raise CompileError(f"formation {index} is not an object")
        source = _as_u32(item["source_token"], "source_token", 1, 65535)
        host = _as_u32(item["host_token"], "host_token", 1, 65535)
        section.add(_formation_row(item), (source, host, index, 0))
        flags = 1 if "nation" in item else 0
        display = item.get("display") if isinstance(item.get("display"), dict) else {}
        name = display.get("full_name") or ""
        writer.add_string_ref(
            REF_FORMATION_META, 1, index, name,
            aux0=_as_u32(item.get("nation", 0), "nation", 0, 2),
            aux1=_as_u32(item.get("branch", 0), "branch"),
            aux2=_as_u32(item.get("category", 0), "category"),
            target_source_key=_as_u32(item.get("aio_category_id", 0), "aio_category_id"),
            flags=flags,
            field_offset=_as_u32(item.get("virtual_slot_index", 0), "virtual_slot"),
        )
        for child_index, child in enumerate(item.get("sub_units") or []):
            target = child.get("target_slot", child.get("target_token"))
            flags = 0
            if child.get("source_target_id") is not None:
                flags |= 1
            source_param1 = 0
            raw_sp1 = child.get("source_param1")
            raw_ctid = child.get("source_crew_template_id")
            if raw_sp1 is not None or raw_ctid is not None:
                flags |= 2
                if raw_sp1 is not None:
                    sp1_val = _as_u32(raw_sp1, "source_param1")
                    if raw_ctid is not None and _as_u32(raw_ctid, "source_crew_template_id") != sp1_val:
                        raise CompileError("formation sub_unit source_param1 disagrees with source_crew_template_id")
                    source_param1 = sp1_val
                else:
                    source_param1 = _as_u32(raw_ctid, "source_crew_template_id")
            if child.get("shadow_vehicle"):
                flags |= 4
            writer.add_ref(
                REF_SUBUNIT, 1, index,
                aux0=_as_u32(child["slot_index"], "slot_index", 0, 16),
                aux1=_as_u32(child["count"], "count", 1),
                aux2=_as_u32(child["type_tag"], "type_tag", 2, 11),
                target_source_key=_as_u32(target, "target"),
                field_offset=_as_u32(child.get("param1", 0), "param1"),
                width=_as_u32(child.get("param2", 0), "param2"),
                flags=flags,
                addend=_as_u32(child.get("source_target_id"), "source_target_id") if (flags & 1) else 0,
                reserved=source_param1,
                target_table=23 if _as_u32(child["type_tag"], "type_tag") == 3 else 0,
            )
            for weapon in child.get("weapons") or []:
                writer.add_ref(REF_SLOT_WEAPON, 1, index,
                               aux0=_as_u32(child["slot_index"], "slot_index", 0, 16),
                               aux1=_as_u32(weapon, "weapon"))
        for rarity in (item.get("rarity_records") or [])[:11]:
            writer.add_ref(REF_RARITY, 1, index,
                           aux0=_as_u32(rarity.get("month", 0), "month"),
                           aux1=_as_u32(rarity.get("year", 0), "year"),
                           aux2=_as_u32(rarity.get("tier", 0), "tier"))


def _encode_vehicles(writer: _Writer, path: Path, pack_dir: Path) -> List[Path]:
    doc = _load(path)
    rows = doc.get("vehicles", doc) if isinstance(doc, dict) else doc
    if not isinstance(rows, list):
        raise CompileError(f"{path} has no vehicle array")
    section = writer.section(16, VEHICLE_STRIDE, identity=True)
    sidecars: List[Path] = []
    for index, item in enumerate(rows):
        if "runtime_row_file" in item:
            rel = Path(item["runtime_row_file"])
            if rel.is_absolute() or ".." in rel.parts:
                raise CompileError(f"vehicle row {index} runtime_row_file escapes the pack")
            candidates = (path.parent / rel, pack_dir / rel)
            bin_path = next((candidate.resolve() for candidate in candidates if candidate.is_file()), None)
            pack_root = pack_dir.resolve()
            if bin_path is None or not (bin_path == pack_root or pack_root in bin_path.parents):
                raise CompileError(f"vehicle row {index} runtime row is missing: {rel}")
            raw = bin_path.read_bytes()
            sidecars.append(bin_path)
        elif "runtime_row_hex" in item:
            raw = _unhex(item["runtime_row_hex"], VEHICLE_STRIDE, f"vehicle {index}")
        else:
            raise CompileError(f"vehicle row {index} has no runtime row")
        if len(raw) != VEHICLE_STRIDE:
            raise CompileError(f"vehicle row {index} is {len(raw)} bytes, expected {VEHICLE_STRIDE}")
        source_id = _as_u32(item.get("source_vehicle_id", 0), "source_vehicle_id")
        token = struct.unpack_from("<I", raw, 0x04)[0]
        section.add(raw, (source_id, token, index, 1 if "source_vehicle_id" in item else 0))
        host_template = item.get("host_template_vehicle_id", 0)
        if host_template is None:
            host_template = 0
        virtual_slot = item.get("virtual_slot_index")
        if virtual_slot is None:
            virtual_slot = item.get("virtual_slot", 0)
        writer.add_string_ref(
            REF_VEHICLE_META, 16, index, item.get("name") or "",
            aux0=_as_u32(host_template, "host_template"),
            aux1=_as_u32(item.get("source_nation", 0), "source_nation", 0, 2),
            flags=(1 if "source_vehicle_id" in item else 0) | (2 if "source_nation" in item else 0),
            target_source_key=source_id,
            field_offset=_as_u32(virtual_slot, "virtual_slot_index"),
        )
    return sidecars


def _first_array(doc, keys: Sequence[str]):
    if isinstance(doc, list):
        return doc
    if isinstance(doc, dict):
        for key in keys:
            if isinstance(doc.get(key), list):
                return doc[key]
    raise CompileError("document has no row array")


def _encode_hex_rows(writer: _Writer, path: Path, section_id: int, stride: int,
                     hex_keys: Sequence[str], array_keys: Sequence[str],
                     identity_fields: Sequence[str]) -> None:
    doc = _load(path)
    _encode_hex_items(writer, path.name, doc, section_id, stride, hex_keys, array_keys,
                      identity_fields)


def _encode_hex_items(writer: _Writer, origin: str, doc, section_id: int, stride: int,
                      hex_keys: Sequence[str], array_keys: Sequence[str],
                      identity_fields: Sequence[str]) -> None:
    rows = _first_array(doc, array_keys)
    if not rows:
        return
    section = writer.section(section_id, stride, identity=True)
    source_field, token_field, index_field, aux_field = identity_fields
    for index, item in enumerate(rows):
        if not isinstance(item, dict):
            raise CompileError(f"{origin} row {index} is not an object")
        raw = None
        for key in hex_keys:
            if key in item:
                raw = _unhex(item[key], stride, f"{origin} row {index} {key}")
                break
        if raw is None:
            raise CompileError(f"{origin} row {index} has no row bytes")

        def field(name, default):
            if not name or name not in item or item[name] is None or isinstance(item[name], bool):
                return default
            return _as_u32(item[name], name)

        source = field(source_field, index)
        token = field(token_field, struct.unpack_from("<I", raw, 0)[0] if len(raw) >= 4 else 0)
        ordinal = field(index_field, source if section_id == 19 else index)
        aux = field(aux_field, 0)
        section.add(raw, (source, token, ordinal, aux))
        writer.add_ref(REF_ROW_META, section_id, index, target_source_key=source, aux0=ordinal)


def _mask(ids: Iterable[int], where: str, limit: int) -> int:
    mask = 0
    for value in ids:
        number = _as_u32(value, where, 0, limit)
        mask |= 1 << number
    return mask


WAVE1_GROUND_ROW_INDEX = {
    9: 10,   # clover
    10: 11,  # flowers
    14: 15,  # grass extra tall
    46: 16,  # grass extra tall yellow
    29: 28,  # cobblestones
}
WAVE1_GROUND_REQUIRED_DOODAD = {
    9: 19,
    10: 20,
    14: 22,
    46: 32,
}
WAVE1_FLAVOR_ROW_INDEX = {
    54: 3,   # barrier
    43: 6,   # cart
    49: 9,   # farm
    52: 10,  # farmb
    48: 12,  # fountain large
    47: 13,  # garden
    34: 14,  # gravestone
    35: 15,  # handcart
    36: 16,  # haystack
    40: 20,  # milestone
    44: 21,  # monument
    45: 23,  # plant
    46: 26,  # poster
    37: 30,  # roadside
    53: 31,  # roadsideb
    38: 34,  # shed
    50: 36,  # stove
    41: 37,  # streetlamp
    42: 40,  # streetsign
    55: 45,  # vehicle
    39: 47,  # wood-pile
}
WAVE1_DOODAD_WHITELIST = frozenset((19, 20, 22, 32))


def _encode_weather(writer: _Writer, path: Path) -> None:
    doc = _load(path)
    if not isinstance(doc, dict):
        raise CompileError(f"{path.name}: weather root must be an object")
    if doc.get("schema") is not None and doc.get("schema") != "aio.weather-climate-unlock.v1":
        raise CompileError(f"{path.name}: weather schema mismatch")
    if doc.get("data_version") is not None and doc.get("data_version") != 1:
        raise CompileError(f"{path.name}: unsupported weather data_version")
    if doc.get("snow_supported") is not False:
        raise CompileError(f"{path} must set snow_supported=false")
    for key in ("weather_ids", "ground_ids", "months", "temperatures", "years"):
        if not isinstance(doc.get(key), list):
            raise CompileError(f"{path.name}: missing required array {key}")
    section = writer.section(8, WEATHER_STRIDE, identity=False)
    masks = (
        _mask(doc["weather_ids"], "weather id", 12),
        _mask(doc["ground_ids"], "ground id", 4),
        _mask(doc["months"], "month", 11),
        _mask(doc["temperatures"], "temperature", 6),
    )
    for mask in masks:
        section.add(struct.pack("<I", mask).ljust(WEATHER_STRIDE, b"\x00"))
    for year in doc["years"]:
        section.add(struct.pack("<i", _as_u32(year, "year", 1900, 2100)).ljust(WEATHER_STRIDE, b"\x00"))


def _encode_wave1(writer: _Writer, path: Path) -> None:
    doc = _load(path)
    if not isinstance(doc, dict):
        raise CompileError(f"{path.name} root must be an object")
    for forbidden in ("address", "va", "rva", "offset", "patches", "bytes"):
        if forbidden in doc:
            raise CompileError(f"{path.name} contains forbidden address/patch key: {forbidden}")
    if doc.get("schema") is not None and doc.get("schema") != "aio.wave1-map-terrain-unlock.v1":
        raise CompileError(f"{path.name} schema mismatch")
    if doc.get("data_version") is not None and doc.get("data_version") != 1:
        raise CompileError(f"{path.name} unsupported data_version")
    if doc.get("source_title") is not None and doc.get("source_title") != "CMBS":
        raise CompileError(f"{path.name} unsupported source_title")

    section = writer.section(9, WAVE1_STRIDE, identity=False)
    grounds = doc.get("ground_keys")
    flavors = doc.get("flavor_ids")
    doodads = doc.get("doodad_groups")
    if not isinstance(grounds, list) or not isinstance(flavors, list) or not isinstance(doodads, list):
        raise CompileError(f"{path.name} needs ground_keys, flavor_ids and doodad_groups")
    requested_grounds = set()
    for raw_key in grounds:
        key = _as_u32(raw_key, "ground_key", 0, 63)
        row_index = WAVE1_GROUND_ROW_INDEX.get(key)
        if row_index is None:
            raise CompileError(f"{path.name} ground_key {key} is not in Wave 1 whitelist")
        requested_grounds.add(key)
        record = bytearray(WAVE1_STRIDE)
        struct.pack_into("<IIII", record, 0, WAVE1_GROUND, key, row_index, 1)
        section.add(bytes(record))
    for raw_flavor in flavors:
        flavor_id = _as_u32(raw_flavor, "flavor_id", 0, 255)
        row_index = WAVE1_FLAVOR_ROW_INDEX.get(flavor_id)
        if row_index is None:
            raise CompileError(f"{path.name} flavor_id {flavor_id} is not in Wave 1 whitelist")
        record = bytearray(WAVE1_STRIDE)
        struct.pack_into("<IIII", record, 0, WAVE1_FLAVOR, flavor_id, row_index, 1)
        section.add(bytes(record))
    seen_doodads: Dict[int, bytes] = {}
    for item in doodads:
        if not isinstance(item, dict):
            raise CompileError(f"{path.name} doodad group is not an object")
        gid = _as_u32(item.get("group_id"), "group_id", 0, 32)
        if gid not in WAVE1_DOODAD_WHITELIST:
            raise CompileError(f"{path.name} doodad group_id {gid} is not in Wave 1 whitelist")
        pairs = item.get("pairs")
        if not isinstance(pairs, list) or not 1 <= len(pairs) <= 7:
            raise CompileError(f"{path.name} doodad group needs 1..7 pairs")
        for req_key in ("rocky_slope_flag", "crater_cell_prop_a", "crater_cell_prop_b"):
            if req_key not in item:
                raise CompileError(f"{path.name} doodad group {gid} missing {req_key}")
        payload = bytearray(0x44)
        total = 0.0
        for index, pair in enumerate(pairs):
            if not isinstance(pair, dict) or "sprite_id" not in pair or "delta_prob" not in pair:
                raise CompileError(f"{path.name} doodad group {gid} pair {index} is invalid")
            sprite = _as_u32(pair["sprite_id"], "sprite_id", 1, 41)
            raw_prob = pair["delta_prob"]
            if isinstance(raw_prob, bool) or not isinstance(raw_prob, (int, float)):
                raise CompileError(f"{path.name} doodad delta_prob must be numeric")
            prob = float(raw_prob)
            if not math.isfinite(prob) or prob <= 0.0 or prob > 1.0:
                raise CompileError(f"{path.name} doodad delta_prob out of range (0, 1]")
            total += prob
            struct.pack_into("<If", payload, index * 8, sprite, prob)
        if total > 1.0 + 1e-6:
            raise CompileError(f"{path.name} doodad probabilities sum above 1")
        rocky = _as_u32(item["rocky_slope_flag"], "rocky_slope_flag", 0, 1)
        crater_a = _as_u32(item["crater_cell_prop_a"], "crater_cell_prop_a", 0, 107)
        crater_b = _as_u32(item["crater_cell_prop_b"], "crater_cell_prop_b", 0, 107)
        struct.pack_into("<III", payload, 0x38, rocky, crater_a, crater_b)
        payload_bytes = bytes(payload)
        prev_payload = seen_doodads.get(gid)
        if prev_payload is not None:
            if prev_payload != payload_bytes:
                raise CompileError(f"{path.name} conflicting doodad payload for group_id {gid}")
        else:
            seen_doodads[gid] = payload_bytes
        record = bytearray(WAVE1_STRIDE)
        struct.pack_into("<IIII", record, 0, WAVE1_DOODAD, gid,
                         _as_u32(item.get("ground_key", 0), "ground_key"), 1)
        record[16:16 + 0x44] = payload_bytes
        section.add(bytes(record))
    for key in sorted(requested_grounds):
        req_gid = WAVE1_GROUND_REQUIRED_DOODAD.get(key)
        if req_gid is not None and req_gid not in seen_doodads:
            raise CompileError(f"{path.name} ground_key {key} requires doodad_group {req_gid}")
    raw_fc = doc.get("official_flavor_variant_counts")
    if raw_fc is not None:
        if not isinstance(raw_fc, dict):
            raise CompileError(f"{path.name} official_flavor_variant_counts must be an object")
        sorted_items = sorted(
            raw_fc.items(),
            key=lambda kv: _as_u32(
                int(kv[0]) if isinstance(kv[0], str) and kv[0].isdigit() else kv[0],
                "flavor_category",
                0,
                255,
            ),
        )
        for index, (raw_cat, raw_count) in enumerate(sorted_items):
            cat_id = _as_u32(
                int(raw_cat) if isinstance(raw_cat, str) and raw_cat.isdigit() else raw_cat,
                "flavor_category",
                0,
                255,
            )
            variant_count = _as_u32(raw_count, "official_flavor_variant_count")
            writer.add_ref(
                REF_ROW_META, 9, index,
                target_source_key=cat_id,
                aux0=variant_count,
                flags=1,
            )


def _encode_foliage(writer: _Writer, path: Path) -> None:
    doc = _load(path)
    if not isinstance(doc, dict):
        raise CompileError(f"{path.name}: foliage root must be an object")
    species_list = doc.get("species")
    placement_list = doc.get("placements")
    if not isinstance(species_list, list) or len(species_list) != 2:
        raise CompileError(f"{path.name}: foliage requires exactly 2 species (host_species_id 9 and 10)")
    if not isinstance(placement_list, list) or len(placement_list) != 8:
        raise CompileError(f"{path.name}: foliage requires exactly 8 placements (foliage_code 37..44)")
    species = writer.section(47, 0x94, identity=False)
    placements = writer.section(48, 0x14, identity=False)
    seen_species = set()
    for item in species_list:
        row = bytearray(0x94)
        sid = _as_u32(item["host_species_id"], "host_species_id", 9, 10)
        if sid in seen_species:
            raise CompileError(f"{path.name}: duplicate foliage host_species_id {sid}")
        seen_species.add(sid)
        stem = item["model_stem"].encode("ascii")
        if not stem or len(stem) >= 20:
            raise CompileError("foliage model_stem length is out of bounds")
        struct.pack_into("<I", row, 0, sid)
        row[4:4 + len(stem)] = stem
        physics = item["physics_floats"]
        if not isinstance(physics, list) or len(physics) != 6:
            raise CompileError(f"{path.name}: foliage physics_floats must have 6 values")
        for index, raw_val in enumerate(physics):
            value = float(raw_val)
            if not math.isfinite(value) or value < 0.0 or value > 100000.0:
                raise CompileError(f"{path.name}: foliage physics_float out of range")
            struct.pack_into("<f", row, 0x18 + index * 4, value)
        leaf = item["legacy_leaf_floats"]
        if not isinstance(leaf, list) or len(leaf) != 3:
            raise CompileError(f"{path.name}: foliage legacy_leaf_floats must have 3 values")
        for index, raw_val in enumerate(leaf):
            value = float(raw_val)
            if not math.isfinite(value) or value < 0.0 or value > 100000.0:
                raise CompileError(f"{path.name}: foliage legacy_leaf_float out of range")
            struct.pack_into("<f", row, 0x30 + index * 4, value)
        struct.pack_into("<II", row, 0x3C, _as_u32(item["flag_plus3c"], "flag", 0, 1),
                         _as_u32(item["class_plus40"], "class", 0, 2))
        overrides = item["legacy_texture_overrides"]
        if not isinstance(overrides, list) or len(overrides) != 4:
            raise CompileError(f"{path.name}: foliage legacy_texture_overrides must have 4 entries")
        for index, tex in enumerate(overrides):
            raw = tex.encode("ascii")
            if len(raw) >= 20:
                raise CompileError("foliage texture override exceeds 19 bytes")
            row[0x44 + index * 20:0x44 + index * 20 + len(raw)] = raw
        species.add(bytes(row))
    if seen_species != {9, 10}:
        raise CompileError(f"{path.name}: foliage requires host_species_id 9 and 10")
    seen_codes = set()
    for item in placement_list:
        code = _as_u32(item["foliage_code"], "foliage_code", 37, 44)
        if code in seen_codes:
            raise CompileError(f"{path.name}: duplicate foliage_code {code}")
        seen_codes.add(code)
        placements.add(struct.pack(
            "<IIIII",
            code,
            _as_u32(item["density"], "density", 1, 3),
            _as_u32(item["host_species_id"], "host_species_id", 9, 10),
            _as_u32(item["canopy_flag"], "canopy", 13, 13),
            _as_u32(item["center_flag"], "center", 0, 1),
        ))
    if len(seen_codes) != 8:
        raise CompileError(f"{path.name}: foliage requires contiguous foliage_code 37..44")


def _encode_facade(writer: _Writer, path: Path) -> None:
    doc = _load(path)
    if not isinstance(doc, dict):
        raise CompileError(f"{path.name}: facade root must be an object")
    append_rows = doc.get("append_rows")
    if not isinstance(append_rows, list) or len(append_rows) != 39:
        raise CompileError(f"{path.name}: facade append_rows must have 39 contiguous rows (32..70)")
    section = writer.section(49, 0x90, identity=False)
    for expected_index, item in enumerate(append_rows):
        row = bytearray(0x90)
        host = _as_u32(item["host_id"], "host_id", 32, 70)
        if host != 32 + expected_index:
            raise CompileError(f"{path.name}: non-contiguous facade host_id {host} (expected {32 + expected_index})")
        name = item["name"].encode("ascii")
        if len(name) > 63:
            raise CompileError("facade name exceeds 63 bytes")
        struct.pack_into("<i", row, 0, host)
        row[4:4 + len(name)] = name
        slots = item["slots"]
        if len(slots) != 6:
            raise CompileError("facade row must have 6 slots")
        for index, slot in enumerate(slots):
            at = 0x44 + index * 12
            x = float(slot["x"])
            y = float(slot["y"])
            if not math.isfinite(x) or not math.isfinite(y):
                raise CompileError(f"{path.name}: non-finite facade slot coordinate at host_id {host}")
            struct.pack_into("<iff", row, at, _as_i32(slot["kind"], "kind"), x, y)
        for offset, key in ((0x8C, "is_longwindow"), (0x8D, "is_blank_or_destroyed"),
                            (0x8E, "is_rubble_hole"), (0x8F, "pad")):
            row[offset] = _as_u32(item[key], key, 0, 255)
        section.add(bytes(row))


DEFAULT_INDEP_ROOF_ROWS = (
    {"host_row_id": 8, "mdl": 11, "tex": 7, "extra_fl": 0, "f7": 0, "f8": 0,
     "field_0c": 0, "height": 3.75, "fps": (9,)},
    {"host_row_id": 9, "mdl": 13, "tex": 7, "extra_fl": 0, "f7": 0, "f8": 0,
     "field_0c": 0, "height": 3.75, "fps": (13,)},
    {"host_row_id": 10, "mdl": 0, "tex": 0, "extra_fl": 0, "f7": 0, "f8": 0,
     "field_0c": 0, "height": 3.50, "fps": ()},
    {"host_row_id": 11, "mdl": 0, "tex": 0, "extra_fl": 0, "f7": 0, "f8": 0,
     "field_0c": 0, "height": 6.00, "fps": ()},
    {"host_row_id": 12, "mdl": 54, "tex": 54, "extra_fl": 1, "f7": 0, "f8": 0,
     "field_0c": 5, "height": 1.00, "fps": tuple(range(1, 14))},
)


def _encode_roof_rows(writer: _Writer, rows: Sequence[dict], where: str) -> None:
    if len(rows) not in (5, 44):
        raise CompileError(f"{where}: roof append count {len(rows)} is not 5 (v1) or 44 (v2)")
    section = writer.section(50, 0x5C, identity=False)
    for expected_index, item in enumerate(rows):
        if not isinstance(item, dict):
            raise CompileError(f"{where}: roof row {expected_index} is not an object")
        row = bytearray(0x5C)
        host = _as_u32(item.get("host_row_id", item.get("host_id")), "host_id")
        if host != 8 + expected_index:
            raise CompileError(f"{where}: non-contiguous roof host_id {host} (expected {8 + expected_index})")
        height = float(item.get("height", 0))
        if not math.isfinite(height):
            raise CompileError(f"{where}: non-finite roof height at host_id {host}")
        struct.pack_into("<I", row, 0, host)
        row[0x04] = _as_u32(item.get("mdl", 0), "mdl", 0, 255)
        row[0x05] = _as_u32(item.get("tex", 0), "tex", 0, 255)
        row[0x06] = _as_u32(item.get("extra_fl", 0), "extra_fl", 0, 255)
        row[0x07] = _as_u32(item.get("f7", 0), "f7", 0, 255)
        row[0x08] = _as_u32(item.get("f8", 0), "f8", 0, 255)
        struct.pack_into("<If", row, 0x0C, _as_u32(item.get("field_0c", 0), "field_0c"), height)
        fps = item.get("footprints") or item.get("fps") or ()
        if len(fps) > 13:
            raise CompileError(f"{where}: roof footprint count {len(fps)} exceeds 13")
        ended = False
        for index, raw_fp in enumerate(fps):
            fp = _as_u32(raw_fp, "footprint")
            if fp == 0:
                ended = True
            elif ended:
                raise CompileError(f"{where}: roof footprint list has a hole at host_id {host}")
            struct.pack_into("<I", row, 0x14 + index * 4, fp)
        section.add(bytes(row))


def _encode_roof(writer: _Writer, path: Path) -> None:
    doc = _load(path)
    if not isinstance(doc, dict):
        raise CompileError(f"{path.name}: roof root must be an object")
    rows = doc.get("append_rows")
    if rows is None:
        rows = doc.get("rows")
    if not isinstance(rows, list):
        raise CompileError(f"{path.name}: roof rows are missing")
    crosswalk = doc.get("crosswalk_id")
    if crosswalk is not None:
        expected_by_crosswalk = {
            "cmbs_to_cmsf2_roof_style_v1": 5,
            "cmbs_to_cmsf2_roof_style_v2": 44,
        }
        if crosswalk not in expected_by_crosswalk:
            raise CompileError(f"{path.name}: unsupported roof crosswalk_id {crosswalk!r}")
        if len(rows) != expected_by_crosswalk[crosswalk]:
            raise CompileError(
                f"{path.name}: roof append count {len(rows)} disagrees with {crosswalk}")
    _encode_roof_rows(writer, rows, path.name)


def _manifest_needs_default_indep_roof(pack_dir: Path) -> bool:
    manifest_path = pack_dir / "manifest.json"
    if not manifest_path.is_file():
        return False
    manifest = _load(manifest_path)
    if not isinstance(manifest, dict):
        raise CompileError(f"{manifest_path.name}: root must be an object")
    domains = manifest.get("content_domains")
    if not isinstance(domains, dict):
        return False
    indep = domains.get("wave3_indep_building_assets")
    indep_shipped = isinstance(indep, dict) and indep.get("status") == "declared_and_shipped"
    building = domains.get("wave3_building_assets")
    building_shipped = (
        isinstance(building, dict) and building.get("status") == "declared_and_shipped"
    )
    return indep_shipped and not building_shipped


def _provider_kind(name: str) -> int:
    kinds = {"none": 0, "host": 1, "pack_archive": 2, "shared_pack": 3}
    if name not in kinds:
        raise CompileError(f"unsupported asset provider {name!r}")
    return kinds[name]


def _portrait_policy(name: str) -> int:
    policies = {"fallback_default": 0, "omit_draw": 1}
    if name not in policies:
        raise CompileError(f"unsupported portraits.unmapped_policy {name!r}")
    return policies[name]


def _skin_policy(block: dict) -> int:
    policies = {"force_neutral_slot_0": 0, "native_passthrough": 1, "force_explicit_slot": 2}
    tag_policy = block.get("tag_policy", "force_neutral_slot_0")
    if tag_policy not in policies:
        raise CompileError(f"unsupported soldier_skin.tag_policy {tag_policy!r}")
    policy = policies[tag_policy]
    slot = _as_u32(block.get("slot", 0), "skin slot", 0, 7)
    if policy != 2 and slot != 0:
        raise CompileError(f"soldier_skin.tag_policy {tag_policy!r} requires slot 0 (got {slot})")
    return policy | (slot << 8)


def _encode_assets(writer: _Writer, path: Path) -> None:
    doc = _load(path)
    if not isinstance(doc, dict):
        raise CompileError(f"{path.name}: source asset profiles root must be an object")
    section = writer.section(10, SOURCE_ASSET_STRIDE, identity=False)
    axis = doc.get("category_axis") or {}
    names = {}
    for item in axis.get("source_names") or []:
        category = _as_u32(item["source_category"], "source_category", 1, 1024)
        if category in names:
            raise CompileError(f"{path.name} source category {category} name is not unique")
        text = item.get("name") or ""
        if not text:
            raise CompileError(f"{path.name} source category {category} has no name")
        names[category] = text
    seen_host_categories = set()
    for pair in axis.get("host_to_source") or []:
        host_category = _as_u32(pair["host_category"], "host_category", 0, 15)
        if host_category in seen_host_categories:
            raise CompileError(f"{path.name} duplicate host_category {host_category}")
        seen_host_categories.add(host_category)
        source_category = _as_u32(pair["source_category"], "source_category", 1, 1024)
        if source_category not in names:
            raise CompileError(f"{path.name} source category {source_category} has no name")
        name_off, name_len = writer.pool.add(names[source_category])
        record = bytearray(SOURCE_ASSET_STRIDE)
        struct.pack_into("<IIII", record, 0, ASSET_CATEGORY, 0,
                         _as_u32(axis.get("default_source_category", 0), "default"),
                         host_category)
        struct.pack_into("<III", record, 16, source_category, name_off, name_len)
        section.add(bytes(record))
    nations = doc.get("nations")
    if not isinstance(nations, list) or not nations:
        raise CompileError(f"{path.name} nations must be a non-empty array")
    seen_nations = set()
    domains = ("portraits", "rank", "branch", "soldier_name", "voice", "soldier_skin")
    for nation in nations:
        source_nation = _as_u32(nation["source_nation"], "source_nation", 0, 255)
        if source_nation in seen_nations:
            raise CompileError(f"{path.name} duplicate source_nation {source_nation}")
        seen_nations.add(source_nation)
        missing = [key for key in domains if not isinstance(nation.get(key), dict)]
        if missing:
            raise CompileError(f"{path.name} nation {source_nation} missing {', '.join(missing)}")
        header = bytearray(SOURCE_ASSET_STRIDE)
        portraits = nation["portraits"]
        rank = nation["rank"]
        skin = nation["soldier_skin"]
        portrait_kind = _provider_kind(portraits.get("provider", "none"))
        rank_kind = _provider_kind(rank.get("provider", "none"))
        skin_kind = _provider_kind(skin.get("provider", "none"))
        if portrait_kind == 0 or rank_kind == 0 or skin_kind == 0:
            raise CompileError(f"{path.name} nation {source_nation} uses provider none")
        rank_mask = 0
        for index in rank.get("available_indices") or []:
            bit = _as_u32(index, "rank index", 0, 31)
            rank_mask |= 1 << bit
        default_res = portraits.get("default_resource") or ""
        rank_prefix = rank.get("prefix") or ""
        name_lang = nation["soldier_name"].get("host_language") or ""
        voice_lang = nation["voice"].get("host_language") or ""
        skin_prefix = skin.get("prefix") or ""
        for req_name, req_val in (("portraits.default_resource", default_res),
                                  ("rank.prefix", rank_prefix),
                                  ("soldier_name.host_language", name_lang),
                                  ("voice.host_language", voice_lang),
                                  ("soldier_skin.prefix", skin_prefix)):
            if not req_val:
                raise CompileError(f"{path.name} nation {source_nation} {req_name} is required")
        code_off, code_len = writer.pool.add(nation.get("nation_code") or "")
        default_off, default_len = writer.pool.add(default_res)
        prefix_off, prefix_len = writer.pool.add(rank_prefix)
        name_off, name_len = writer.pool.add(name_lang)
        voice_off, voice_len = writer.pool.add(voice_lang)
        skin_off, skin_len = writer.pool.add(skin_prefix)
        struct.pack_into("<IIIIII", header, 0, ASSET_PROFILE, source_nation, 0x3F,
                         _portrait_policy(portraits.get("unmapped_policy", "fallback_default")),
                         rank_mask, _skin_policy(skin))
        struct.pack_into("<IIIIII", header, 24, code_off, code_len, default_off, default_len,
                         prefix_off, prefix_len)
        struct.pack_into("<IIII", header, 48, name_off, name_len, voice_off, voice_len)
        section.add(bytes(header))
        skin_row = bytearray(SOURCE_ASSET_STRIDE)
        struct.pack_into("<IIII", skin_row, 0, ASSET_SKIN_PREFIX, source_nation, skin_off, skin_len)
        section.add(bytes(skin_row))
        for domain_index, domain in enumerate(domains):
            block = nation[domain]
            kind = _provider_kind(block.get("provider", "none"))
            if kind == 0:
                raise CompileError(f"{path.name} nation {source_nation} {domain} provider is none")
            archive = block.get("archive") or ""
            pack_id = block.get("provider_pack_id") or ""
            if kind == 2 and not archive:
                raise CompileError(f"{path.name} nation {source_nation} {domain} pack_archive has no archive")
            if kind == 3 and not pack_id:
                raise CompileError(f"{path.name} nation {source_nation} {domain} shared_pack has no provider_pack_id")
            provider = bytearray(SOURCE_ASSET_STRIDE)
            archive_off = archive_len = pack_off = pack_len = 0
            if kind == 1:
                if archive or pack_id:
                    raise CompileError(
                        f"{path.name} nation {source_nation} {domain} host provider must be empty")
            else:
                archive_off, archive_len = writer.pool.add(archive)
                pack_off, pack_len = writer.pool.add(pack_id)
            struct.pack_into("<IIII", provider, 0, ASSET_PROVIDER, source_nation, domain_index, kind)
            struct.pack_into("<IIII", provider, 16, archive_off, archive_len, pack_off, pack_len)
            section.add(bytes(provider))
            if domain == "rank":
                for override in block.get("overrides") or []:
                    slot = bytearray(SOURCE_ASSET_STRIDE)
                    text_off, text_len = writer.pool.add(override.get("resource_name") or "")
                    rank_index = _as_u32(override.get("rank_index", override.get("source_category", 0)),
                                         "rank override", 0, 31)
                    struct.pack_into("<IIIIII", slot, 0, ASSET_STRING_SLOT, source_nation, 6,
                                     rank_index, text_off, text_len)
                    section.add(bytes(slot))
                continue
            if domain not in ("portraits", "branch"):
                if block.get("entries"):
                    raise CompileError(f"{path.name} nation {source_nation} {domain} cannot declare entries")
                continue
            for entry in block.get("entries") or []:
                slot = bytearray(SOURCE_ASSET_STRIDE)
                text = entry.get("resource_name") or ""
                if not text:
                    raise CompileError(f"{path.name} nation {source_nation} {domain} resource_name is required")
                source_cat = _as_u32(entry.get("source_category", 0), "source_category", 1, 1024)
                if source_cat not in names:
                    raise CompileError(f"{path.name} nation {source_nation} {domain} undeclared source_category {source_cat}")
                text_off, text_len = writer.pool.add(text)
                struct.pack_into("<IIIIII", slot, 0, ASSET_STRING_SLOT, source_nation, domain_index,
                                 source_cat, text_off, text_len)
                section.add(bytes(slot))


def _encode_purchase(writer: _Writer, path: Path) -> None:
    doc = _load(path)
    categories = writer.section(4, PURCHASE_CATEGORY_STRIDE, identity=False)
    entries = writer.section(3, PURCHASE_STRIDE, identity=False)
    availability = writer.section(5, 0x0C, identity=False, required=0)
    for item in doc.get("aio_categories") or doc.get("categories") or []:
        title_off, title_len = writer.pool.add(item.get("title") or "")
        row = bytearray(PURCHASE_CATEGORY_STRIDE)
        struct.pack_into("<IIIIII", row, 0,
                         _as_u32(item.get("source_side", 0), "source_side", 0, 2),
                         _as_u32(item.get("source_category_row", 0), "source_category_row"),
                         _as_u32(item.get("host_name_index", 0), "host_name_index"),
                         _as_u32(item.get("aio_category_id", 0), "aio_category_id"),
                         title_off, title_len)
        categories.add(bytes(row))
    for item in doc.get("entries") or []:
        flags = 0
        raw_token = item.get("source_token")
        source_token = 0
        if raw_token is not None:
            token_val = _as_u32(raw_token, "source_token")
            if 0 < token_val <= 0xFFFF:
                source_token = token_val
                flags |= 1
        if "membership" in item:
            membership = item["membership"]
            if membership not in ("direct", "inherited"):
                raise CompileError(f"{path.name}: purchase membership must be direct|inherited")
            if membership == "inherited":
                flags |= 2
        elif item.get("membership_inherited"):
            flags |= 2

        if "rarity_records" in item:
            raw_records = item["rarity_records"]
            if raw_records is None:
                state = 0
                records = []
            elif isinstance(raw_records, list):
                if len(raw_records) == 0:
                    state = 2
                    records = []
                else:
                    state = 1
                    flags |= 4
                    records = raw_records
            else:
                raise CompileError(f"{path.name}: purchase rarity_records must be null or array")
        else:
            if item.get("has_rarity_records"):
                flags |= 4
            state = {"absent": 0, "records": 1, "empty": 2}.get(item.get("availability_state", "absent"), 0)
            records = item.get("availability_records") or []

        host_obj = item.get("host")
        if isinstance(host_obj, dict):
            host_kind = host_obj.get("kind") or ""
            if host_kind not in ("host_row", "aio_category", "host_blocked"):
                raise CompileError(f"{path.name}: unsupported purchase host.kind {host_kind!r}")
            if host_kind == "host_row":
                host_category_row = _as_u32(host_obj.get("host_category_row"), "host_category_row", 1, 15)
            else:
                host_category_row = _as_u32(host_obj.get("host_category_row") or 0, "host_category_row")
            if host_kind == "aio_category":
                aio_category_id = _as_u32(host_obj.get("aio_category_id"), "aio_category_id", 1)
            else:
                aio_category_id = _as_u32(host_obj.get("aio_category_id") or 0, "aio_category_id")
        else:
            host_kind = item.get("host_kind") or ""
            host_category_row = _as_u32(item.get("host_category_row") or 0, "host_category_row")
            aio_category_id = _as_u32(item.get("aio_category_id") or 0, "aio_category_id")

        if item.get("primary"):
            flags |= 8
        consumable = item.get("consumable") if "consumable" in item else (
            state != 0 and host_kind in ("host_row", "aio_category")
        )
        if consumable:
            flags |= 16
        flags |= state << 8

        first = len(availability.rows)
        for record in records:
            availability.add(struct.pack("<III",
                                         _as_u32(record.get("month", 0), "month"),
                                         _as_u32(record.get("year", 0), "year"),
                                         _as_u32(record.get("tier", 0), "tier")))
        entry_off, entry_len = writer.pool.add(item.get("entry_id") or "")
        name_off, name_len = writer.pool.add(item.get("source_category_name") or "")
        kind_off, kind_len = writer.pool.add(host_kind)
        row = bytearray(PURCHASE_STRIDE)
        struct.pack_into("<IIIIIIIIIIIII", row, 0,
                         _as_u32(item.get("source_unit_id", 0), "source_unit_id"),
                         source_token,
                         _as_u32(item.get("source_side", 0), "source_side", 0, 2),
                         _as_u32(item.get("source_category_row", 0), "source_category_row"),
                         host_category_row,
                         aio_category_id,
                         flags, first, len(records),
                         entry_off, entry_len, name_off, name_len)
        struct.pack_into("<II", row, 52, kind_off, kind_len)
        entries.add(bytes(row))


def _encode_vehicle_fx(writer: _Writer, path: Path) -> None:
    doc = _load(path)
    if not isinstance(doc, dict) or doc.get("schema") != "aio.cmx2.vehicle-fx-union-rows.v1":
        raise CompileError(f"{path.name}: Loop-FX union rows schema mismatch")
    host = doc.get("host_row_count")
    if isinstance(host, bool) or not isinstance(host, int) or host != 25:
        raise CompileError(f"{path.name}: Loop-FX union rows declare {host!r} host rows; this build captures 25")
    rows = doc.get("rows")
    if not isinstance(rows, list) or len(rows) <= host:
        raise CompileError(f"{path.name}: Loop-FX union rows need a host prefix plus one appended row")
    section = writer.section(17, 0x3C, identity=True)
    for index, item in enumerate(rows):
        if not isinstance(item, str):
            raise CompileError(f"{path.name}: Loop-FX row {index} is not a hex string")
        raw = _unhex(item, 0x3C, f"{path.name} row {index}")
        if index >= host:
            section.add(raw, (index, 0, index, 0))
    bindings = doc.get("vehicle_bindings")
    if not isinstance(bindings, list):
        raise CompileError(f"{path.name}: Loop-FX union rows lack vehicle_bindings")
    writer.add_ref(REF_VEHICLE_META, 17, 0, aux0=host, flags=1)
    for index, item in enumerate(bindings):
        if not isinstance(item, dict):
            raise CompileError(f"{path.name}: Loop-FX binding entry is incomplete")
        title = item.get("source_title")
        vehicle = item.get("source_vehicle_id")
        idle = item.get("fx_loop_idle_index")
        move = item.get("fx_loop_move_index")
        if (not isinstance(title, str) or not title or isinstance(vehicle, bool) or
                not isinstance(vehicle, int) or vehicle <= 0 or vehicle > 0xFFFFFFFF or
                isinstance(idle, bool) or not isinstance(idle, int) or idle < 0 or idle >= len(rows) or
                isinstance(move, bool) or not isinstance(move, int) or move < 0 or move >= len(rows)):
            raise CompileError(f"{path.name}: Loop-FX binding {index} has no explicit source identity or out-of-range row")
        writer.add_string_ref(
            REF_ROW_META, 17, index, title, target_source_key=vehicle, aux0=idle, aux1=move)


def _encode_crew_rows(writer: _Writer, path: Path) -> None:
    """Build the 0x54 row from token, headers and slots. row_hex is checked, not required."""
    doc = _load(path)
    rows = doc.get("rows") or []
    if not isinstance(rows, list) or not rows:
        return
    section = writer.section(22, 0x54, identity=True)
    headers = ("header_0x04", "header_0x08", "header_0x0C", "header_0x10", "header_0x14")
    for index, item in enumerate(rows):
        where = f"{path.name} row {index}"
        if not isinstance(item, dict):
            raise CompileError(f"{where} is not an object")
        source = _as_u32(item.get("source_crew_template_id", item.get("source_template_index")),
                         f"{where} source", 1)
        token = _as_u32(item.get("token"), f"{where} token", 1, 0xFFFF)
        raw = bytearray(0x54)
        struct.pack_into("<H", raw, 0, token)
        for header_index, key in enumerate(headers):
            struct.pack_into("<I", raw, 4 + header_index * 4,
                             _as_u32(item.get(key) or 0, f"{where} {key}"))
        if "slots" in item:
            slots = item["slots"]
            if not isinstance(slots, list) or len(slots) > 7:
                raise CompileError(f"{where} slots are not a 7-slot array")
            for slot_index, slot in enumerate(slots):
                if not isinstance(slot, dict):
                    raise CompileError(f"{where} slot {slot_index} is not an object")
                declared = _as_u32(slot.get("slot", slot_index), f"{where} slot", 0, 6)
                crew_row = _as_u32(slot.get("crew_definition_row"), f"{where} crew row")
                seat = _as_u32(slot.get("seat_value", 0), f"{where} seat")
                struct.pack_into("<II", raw, 0x18 + declared * 8, crew_row, seat)
        else:
            crews = item.get("slot_crew_definition") or []
            seats = item.get("slot_seat_value") or []
            if len(crews) > 7 or len(seats) > 7:
                raise CompileError(f"{where} declares more than 7 slots")
            for slot_index, value in enumerate(crews):
                struct.pack_into("<I", raw, 0x18 + slot_index * 8, _as_u32(value, f"{where} crew"))
            for slot_index, value in enumerate(seats):
                struct.pack_into("<I", raw, 0x1C + slot_index * 8, _as_u32(value, f"{where} seat"))
        if isinstance(item.get("row_hex"), str) and item["row_hex"]:
            declared_bytes = _unhex(item["row_hex"], 0x54, where)
            if declared_bytes != bytes(raw):
                raise CompileError(f"{where} row_hex disagrees with reconstructed fields")
        section.add(bytes(raw), (source, token, index, 0))


HEX_DOCUMENTS = {
    "ammo_native_rows.json": (18, 0x6C, ("raw_hex",), ("rows", "ammo_rows"),
                              ("host_ammo_id", "host_persistent_key", "source_ammo_id", None)),
    "ammo_private_descriptor_rows.json": (19, 0x4C, ("raw_hex", "payload_hex", "row_hex"), ("rows",),
                                          ("source_descriptor_id", "prepared_host_name_index",
                                           "descriptor_ordinal", None)),
    "ammo_private_model_views.json": (20, 0x28, ("raw_hex", "payload_hex", "row_hex"), ("rows",),
                                      ("source_view_id", None, "ordinal", None)),
    "ammo_private_counter_categories.json": (21, 0x24, ("raw_hex", "payload_hex", "row_hex"), ("rows",),
                                             ("source_category", "host_name_index", "ordinal", None)),
    "crew_template_rows.json": (22, 0x54, ("raw_hex", "payload_hex", "row_hex"), ("rows",),
                                ("source_crew_template_id", None, None, None)),
}
def _encode_crew_slots(writer: _Writer, path: Path) -> None:
    """The 0x54 row does not carry slot identity. Emit the fields AddCrewSlotIdentity reads."""
    doc = _load(path)
    rows = doc.get("rows")
    if not isinstance(rows, list):
        return
    for index, item in enumerate(rows):
        if not isinstance(item, dict):
            continue
        slots = item.get("slots")
        if not isinstance(slots, list):
            continue
        source_val = item.get("source_crew_template_id", item.get("source_template_index"))
        source = _as_u32(source_val, f"{path.name} row {index} template", 1)
        for slot_index, slot in enumerate(slots):
            if not isinstance(slot, dict):
                raise CompileError(f"{path.name} row {index} slot {slot_index} is not an object")
            declared = slot.get("slot", slot_index)
            crew_row = _as_u32(slot.get("crew_definition_row"), f"{path.name} slot crew", 0)
            seat = _as_u32(slot.get("seat_value", 0), f"{path.name} slot seat", 0)
            source_def = _as_u32(slot.get("source_crew_definition_row", 0), f"{path.name} source crew", 0)
            role = slot.get("role_name") if isinstance(slot.get("role_name"), str) else ""
            equipment = False
            equivalence = slot.get("equivalence")
            if isinstance(equivalence, dict):
                for key in ("source_equipment_words", "projected_equipment_words"):
                    words = equivalence.get(key)
                    if isinstance(words, list) and words:
                        equipment = True
                hex_words = equivalence.get("source_weapon_set_content_hex")
                if isinstance(hex_words, str) and any(ch not in "0" for ch in hex_words if ch in "0123456789abcdefABCDEF"):
                    equipment = True
            writer.add_string_ref(
                REF_ROW_META, 22, index, role,
                flags=(int(declared) & 0xFF) | (0x100 if equipment else 0),
                target_source_key=source, aux0=crew_row, aux1=seat, aux2=source_def)


def _encode_weapons(writer: _Writer, path: Path) -> None:
    """Keep LoadWeaponsData's weapon_id index. Do not invent a 0x1CC native row."""
    doc = _load(path)
    index = 0

    def take(array, where: str) -> None:
        nonlocal index
        if not isinstance(array, list):
            raise CompileError(f"{where} is not an array")
        for row_index, item in enumerate(array):
            weapon_id = item.get("weapon_id") if isinstance(item, dict) else None
            if (not isinstance(item, dict) or isinstance(weapon_id, bool) or
                    not isinstance(weapon_id, int) or weapon_id <= 0 or weapon_id > 0xFFFFFFFF):
                raise CompileError(f"Invalid weapon metadata at row {row_index} in {where}")
            name = item.get("name") if isinstance(item.get("name"), str) else ""
            writer.add_string_ref(
                REF_ROW_META, 2, index, name, target_table=2, target_source_key=weapon_id)
            index += 1

    if isinstance(doc, list):
        take(doc, path.name)
    elif isinstance(doc, dict):
        for category in ("infantry_weapons", "squad_weapons", "vehicle_weapons"):
            if category in doc:
                take(doc[category], f"{path.name}:{category}")
    else:
        raise CompileError(f"Weapons JSON root must be an array or object: {path.name}")


def compile_runtime_tables(pack_dir: Path, source_title: str) -> Path:
    """Write data/runtime_tables.aio.bin and delete the content files it absorbed."""
    pack_dir = Path(pack_dir)
    data_dir = pack_dir / "data"
    if not data_dir.is_dir():
        raise CompileError(f"staged pack has no data directory: {pack_dir}")
    writer = _Writer(source_title)
    consumed: List[Path] = []
    sidecars: List[Path] = []

    formations = data_dir / "formations.json"
    if formations.is_file():
        _encode_formations(writer, formations)
        consumed.append(formations)
    vehicles = data_dir / "vehicles.json"
    if vehicles.is_file():
        sidecars.extend(_encode_vehicles(writer, vehicles, pack_dir))
        consumed.append(vehicles)
    weapons = data_dir / "weapons.json"
    if weapons.is_file():
        _encode_weapons(writer, weapons)
        consumed.append(weapons)
    purchase = data_dir / "purchase_entries.json"
    if purchase.is_file():
        _encode_purchase(writer, purchase)
        consumed.append(purchase)
    weather = data_dir / "weather_climate_unlock.json"
    if weather.is_file():
        _encode_weather(writer, weather)
        consumed.append(weather)
    wave1 = data_dir / "wave1_map_terrain_unlock.json"
    if wave1.is_file():
        _encode_wave1(writer, wave1)
        consumed.append(wave1)
    foliage = data_dir / "wave2_foliage_union.json"
    if foliage.is_file():
        _encode_foliage(writer, foliage)
        consumed.append(foliage)
    facade = data_dir / "wave3_facade_style_union.json"
    if facade.is_file():
        _encode_facade(writer, facade)
        consumed.append(facade)
    roof = data_dir / "wave3_roof_style_union.json"
    if roof.is_file():
        _encode_roof(writer, roof)
        consumed.append(roof)
    elif _manifest_needs_default_indep_roof(pack_dir):
        _encode_roof_rows(writer, DEFAULT_INDEP_ROOF_ROWS, "default_wave3_indep_roof")
    assets = data_dir / "source_asset_profiles.json"
    if assets.is_file():
        _encode_assets(writer, assets)
        consumed.append(assets)
    fx = data_dir / "vehicle_fx_union_rows.json"
    if fx.is_file():
        _encode_vehicle_fx(writer, fx)
        consumed.append(fx)
    from binary_content import encode_remaining
    consumed.extend(encode_remaining(writer, data_dir))

    for name, spec in HEX_DOCUMENTS.items():
        path = data_dir / name
        if not path.is_file():
            continue
        if name == "crew_template_rows.json":
            _encode_crew_slots(writer, path)
            _encode_crew_rows(writer, path)
            consumed.append(path)
            continue
        _encode_hex_rows(writer, path, *spec)
        consumed.append(path)

    descriptor = data_dir / "ammo_private_descriptor_rows.json"
    if descriptor in consumed:
        embedded = _load(descriptor)
        if not (data_dir / "ammo_private_model_views.json").is_file():
            _encode_hex_items(writer, "model_view_extension",
                              embedded.get("model_view_extension") or {}, 20, 0x28,
                              ("raw_hex",), ("rows",),
                              ("source_view_id", None, "ordinal", None))
        if not (data_dir / "ammo_private_counter_categories.json").is_file():
            _encode_hex_items(writer, "counter_category_extension",
                              embedded.get("counter_category_extension") or {}, 21, 0x24,
                              ("raw_hex",), ("rows",),
                              ("source_category", "host_name_index", "ordinal", None))
    missing = [name for name in CONTENT_FILES
               if name.endswith(".json") and (data_dir / name).is_file()
               and (data_dir / name) not in consumed]
    if missing:
        raise CompileError(
            "staged content JSON was not absorbed into the runtime table: "
            + ", ".join(missing))

    out = pack_dir / RUNTIME_RELATIVE
    writer.finish(out)
    for path in consumed + sidecars:
        if path.is_file() and path.resolve() != out.resolve():
            path.unlink()
    return out


_REF_STATION_BINDING = 38
_REF_STATION_SITE = 39
_REF_AIR_WEAPON = 45
_REF_NATION = 46
_REF_MEMBERSHIP = 47
_REF_FORTIFICATION = 48
_REF_CAPABILITY = 49
_REF_POOL_CANDIDATE = 51

_AIO_NATION_BY_SOURCE_SIDE = {0: 0, 1: 1, 2: 3}

# Canonical TableId -> stride table mirrored from aio/middleware/src/canonical_tables.cpp.
_KNOWN_SECTION_STRIDES: Dict[int, int] = {
    1: FORMATION_STRIDE,
    2: 0x1CC,
    3: PURCHASE_STRIDE,
    4: PURCHASE_CATEGORY_STRIDE,
    5: 0x0C,
    6: 1,
    7: RESOURCE_REF_STRIDE,
    8: WEATHER_STRIDE,
    9: WAVE1_STRIDE,
    10: SOURCE_ASSET_STRIDE,
    16: VEHICLE_STRIDE,
    17: 0x3C,
    18: 0x6C,
    19: 0x4C,
    20: 0x28,
    21: 0x24,
    22: 0x54,
    23: 0xD0,
    24: 0x200,
    25: 0x44,
    26: 0x3C,
    27: 0x30,
    28: 0x28,
    29: 0x14,
    30: 0xB0,
    31: 0x38,
    32: 0x40,
    33: 0x1CC,
    35: 0x18,
    36: 0x3C4,
    37: 0xFF0,
    38: 0x1C,
    39: 0x150,
    40: 0x2C,
    41: 0x18,
    42: 0x0C,
    43: 0x30,
    44: 0x80,
    45: 0x3C,
    46: 0x50,
    47: 0x94,
    48: 0x14,
    49: 0x90,
    50: 0x5C,
}
_CPP_HANDLED_SECTIONS = frozenset({
    1, 3, 4, 5, 6, 7, 8, 9, 10, 16, 17, 18, 19, 20, 21, 22, 23,
    24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 35, 36, 37, 38, 39, 40,
    43, 44, 45, 46, 47, 48, 49, 50,
})


def _signed_i32(value: int) -> int:
    u32 = value & 0xFFFFFFFF
    return u32 - 0x100000000 if u32 >= 0x80000000 else u32


def _decode_mask_bits(mask: int, limit: int) -> List[int]:
    return [bit for bit in range(limit + 1) if (mask & (1 << bit)) != 0]


@dataclass(frozen=True)
class SectionDirectory:
    section_id: int
    layout_version: int
    offset: int
    byte_size: int
    count: int
    stride: int
    flags: int
    required: int


@dataclass(frozen=True)
class ResourceRefRecord:
    kind: int
    owner_table: int
    owner_index: int
    field_offset: int
    width: int
    flags: int
    target_table: int
    target_source_key: int
    addend: int
    aux0: int
    aux1: int
    aux2: int
    string_offset: int
    string_length: int
    reserved0: int
    reserved1: int


class BinaryPackReader:
    """Validated read-only reader for ``data/runtime_tables.aio.bin``."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        data = self.path.read_bytes()
        if len(data) < HEADER_BYTES:
            raise CompileError(f"{self.path}: truncated header ({len(data)} bytes)")
        (
            magic,
            major,
            minor,
            header_bytes,
            endian,
            file_size,
            section_count,
            host_abi,
            host_profile,
            raw_title,
        ) = struct.unpack_from("<8sIIIIQIII8s", data, 0)
        if magic != MAGIC:
            raise CompileError(f"{self.path}: bad magic {magic!r}")
        if (major, minor) != (FORMAT_MAJOR, FORMAT_MINOR):
            raise CompileError(f"{self.path}: unsupported format v{major}.{minor}")
        if header_bytes != HEADER_BYTES:
            raise CompileError(f"{self.path}: bad header size {header_bytes}")
        if endian != ENDIAN_MARKER:
            raise CompileError(f"{self.path}: bad endian marker 0x{endian:08X}")
        if file_size != len(data):
            raise CompileError(f"{self.path}: size mismatch ({file_size} != {len(data)})")
        if host_abi != HOST_ABI_X86 or host_profile != HOST_PROFILE_CMSF2_V213:
            raise CompileError(
                f"{self.path}: host profile mismatch (abi={host_abi}, profile=0x{host_profile:08X})"
            )
        dir_end = HEADER_BYTES + section_count * DIRECTORY_BYTES
        if dir_end > len(data):
            raise CompileError(f"{self.path}: truncated section directory")

        self.source_title = raw_title.rstrip(b" \x00").decode("ascii", errors="strict")
        self._data = data
        self.file_size = file_size
        self.sections: Dict[int, SectionDirectory] = {}
        seen_section_ids = set()
        parsed_entries: List[SectionDirectory] = []
        for index in range(section_count):
            (
                section_id,
                layout_version,
                offset,
                byte_size,
                count,
                stride,
                flags,
                required,
            ) = struct.unpack_from("<IIQQIIII", data, HEADER_BYTES + index * DIRECTORY_BYTES)
            if section_id in seen_section_ids:
                raise CompileError(f"{self.path}: duplicate section {section_id}")
            seen_section_ids.add(section_id)
            if (offset % 8) != 0 or offset < dir_end or byte_size > len(data) or offset > len(data) - byte_size:
                raise CompileError(
                    f"{self.path}: section {section_id} overlaps header or extends past EOF"
                )
            if section_id != 6:
                expected = count * stride + (count * IDENTITY_BYTES if (flags & FLAG_IDENTITY) else 0)
                if byte_size != expected:
                    raise CompileError(
                        f"{self.path}: section {section_id} size {byte_size} != expected {expected}"
                    )
            elif byte_size != count * stride:
                raise CompileError(f"{self.path}: string pool size {byte_size} != {count * stride}")
            entry = SectionDirectory(
                section_id=section_id,
                layout_version=layout_version,
                offset=offset,
                byte_size=byte_size,
                count=count,
                stride=stride,
                flags=flags,
                required=required,
            )
            parsed_entries.append(entry)

            unknown_section = section_id not in _KNOWN_SECTION_STRIDES
            unknown_layout = layout_version != LAYOUT_VERSION
            if required == 0 and (unknown_section or unknown_layout):
                continue
            if unknown_layout:
                raise CompileError(
                    f"{self.path}: section {section_id} unsupported layout_version {layout_version}"
                )
            if unknown_section:
                raise CompileError(
                    f"{self.path}: unknown required section {section_id} (required={required})"
                )
            expected_stride = _KNOWN_SECTION_STRIDES[section_id]
            if expected_stride != 0 and stride != expected_stride:
                raise CompileError(
                    f"{self.path}: section {section_id} stride {stride} != expected {expected_stride}"
                )
            if count != 0 and section_id not in _CPP_HANDLED_SECTIONS:
                raise CompileError(
                    f"{self.path}: section {section_id} has {count} rows and no runtime consumer"
                )
            self.sections[section_id] = entry

        ordered_entries = sorted(parsed_entries, key=lambda item: item.offset)
        for idx in range(1, len(ordered_entries)):
            prev = ordered_entries[idx - 1]
            curr = ordered_entries[idx]
            if curr.offset < prev.offset + prev.byte_size:
                raise CompileError(
                    f"{self.path}: section {curr.section_id} overlaps section {prev.section_id}"
                )

        pool_sec = self.sections.get(6)
        self._string_pool = (
            data[pool_sec.offset:pool_sec.offset + pool_sec.byte_size] if pool_sec else b""
        )

        self.refs: List[ResourceRefRecord] = []
        self._refs_by_kind: Dict[int, List[ResourceRefRecord]] = {}
        ref_sec = self.sections.get(7)
        if ref_sec is not None:
            if ref_sec.stride != RESOURCE_REF_STRIDE:
                raise CompileError(
                    f"{self.path}: ResourceRef stride {ref_sec.stride} != {RESOURCE_REF_STRIDE}"
                )
            for idx in range(ref_sec.count):
                fields = struct.unpack_from(
                    "<IIIIIIIIiIIIIIII", data, ref_sec.offset + idx * RESOURCE_REF_STRIDE
                )
                rec = ResourceRefRecord(*fields)
                self.refs.append(rec)
                self._refs_by_kind.setdefault(rec.kind, []).append(rec)

    def has_section(self, section_id: int) -> bool:
        return section_id in self.sections

    def directory_entry(self, section_id: int) -> Optional[SectionDirectory]:
        return self.sections.get(section_id)

    def read_string(self, offset: int, length: int) -> str:
        if length == 0:
            return ""
        if offset < 0 or length < 0 or offset + length > len(self._string_pool):
            raise CompileError(
                f"{self.path}: string slice [{offset}+{length}) exceeds pool ({len(self._string_pool)})"
            )
        return self._string_pool[offset:offset + length].decode("utf-8", errors="strict")

    def rows(self, section_id: int) -> List[bytes]:
        sec = self.sections.get(section_id)
        if sec is None or sec.section_id == 6:
            return []
        base = sec.offset
        stride = sec.stride
        return [self._data[base + i * stride:base + (i + 1) * stride] for i in range(sec.count)]

    def identities(self, section_id: int) -> List[Tuple[int, int, int, int]]:
        sec = self.sections.get(section_id)
        if sec is None or not (sec.flags & FLAG_IDENTITY):
            return []
        trailer = sec.offset + sec.count * sec.stride
        return [
            struct.unpack_from("<IIII", self._data, trailer + i * IDENTITY_BYTES)
            for i in range(sec.count)
        ]

    def rows_with_identities(self, section_id: int) -> List[Tuple[bytes, Optional[Tuple[int, int, int, int]]]]:
        raw_rows = self.rows(section_id)
        sec = self.sections.get(section_id)
        if sec is not None and (sec.flags & FLAG_IDENTITY):
            idents = self.identities(section_id)
            return list(zip(raw_rows, idents))
        return [(raw, None) for raw in raw_rows]

    def refs_by_kind(self, kind: int) -> List[ResourceRefRecord]:
        return list(self._refs_by_kind.get(kind, ()))

    def read_weather_unlock(self) -> Optional[Dict[str, Any]]:
        sec = self.sections.get(8)
        if sec is None:
            return None
        if sec.stride != WEATHER_STRIDE or sec.count < 4:
            raise CompileError(f"{self.path}: invalid weather section {sec}")
        raw_rows = self.rows(8)
        masks = [struct.unpack_from("<I", raw_rows[i], 0)[0] for i in range(4)]
        years = [struct.unpack_from("<i", raw_rows[i], 0)[0] for i in range(4, len(raw_rows))]
        return {
            "schema": "aio.weather-climate-unlock.v1",
            "data_version": 1,
            "snow_supported": False,
            "weather_ids": _decode_mask_bits(masks[0], 12),
            "ground_ids": _decode_mask_bits(masks[1], 4),
            "months": _decode_mask_bits(masks[2], 11),
            "temperatures": _decode_mask_bits(masks[3], 6),
            "years": years,
        }

    def read_wave1_unlock(self) -> Optional[Dict[str, Any]]:
        sec = self.sections.get(9)
        if sec is None:
            return None
        if sec.stride != WAVE1_STRIDE:
            raise CompileError(f"{self.path}: invalid wave1 stride {sec.stride}")
        grounds: List[int] = []
        flavors: List[int] = []
        doodads: List[Dict[str, Any]] = []
        for raw in self.rows(9):
            kind, arg1, arg2, _ = struct.unpack_from("<IIII", raw, 0)
            if kind == WAVE1_GROUND:
                grounds.append(arg1)
            elif kind == WAVE1_FLAVOR:
                flavors.append(arg1)
            elif kind == WAVE1_DOODAD:
                pairs = []
                for idx in range(7):
                    sprite_id, prob = struct.unpack_from("<If", raw, 16 + idx * 8)
                    if sprite_id != 0:
                        pairs.append({"sprite_id": sprite_id, "delta_prob": prob})
                rocky, crater_a, crater_b = struct.unpack_from("<III", raw, 16 + 0x38)
                doodads.append({
                    "group_id": arg1,
                    "ground_key": arg2,
                    "pairs": pairs,
                    "rocky_slope_flag": rocky,
                    "crater_cell_prop_a": crater_a,
                    "crater_cell_prop_b": crater_b,
                })
            else:
                raise CompileError(f"{self.path}: unknown wave1 record kind {kind}")
        official_counts: Dict[str, int] = {}
        for ref in self.refs_by_kind(REF_ROW_META):
            if ref.owner_table == 9 and ref.flags == 1:
                official_counts[str(ref.target_source_key)] = ref.aux0
        return {
            "schema": "aio.wave1-map-terrain-unlock.v1",
            "data_version": 1,
            "source_title": self.source_title,
            "ground_keys": grounds,
            "flavor_ids": flavors,
            "official_flavor_variant_counts": official_counts,
            "doodad_groups": doodads,
        }

    def read_roof_crosswalk_id(self) -> Optional[str]:
        sec = self.sections.get(50)
        if sec is None:
            return None
        if sec.stride != 0x5C or sec.count not in (5, 44):
            raise CompileError(f"{self.path}: invalid roof section count={sec.count} stride=0x{sec.stride:X}")
        return "cmbs_to_cmsf2_roof_style_v2" if sec.count == 44 else "cmbs_to_cmsf2_roof_style_v1"

    def read_indep_capabilities(self) -> Optional[Dict[str, Any]]:
        refs = self.refs_by_kind(_REF_CAPABILITY)
        if not refs:
            return None
        per_id: Dict[str, Dict[str, Any]] = {}
        declared_count: Optional[int] = None
        for ref in refs:
            cid = ref.target_source_key
            text = self.read_string(ref.string_offset, ref.string_length)
            variants = [int(part) for part in text.split(",") if part] if text else [0]
            per_id[str(cid)] = {
                "id": cid,
                "valid_variants": variants,
                "has_lod1": bool(ref.flags & 1),
                "has_roof_submesh": bool(ref.flags & 2),
                "max_levels": ref.aux0,
                "max_wall_levels": ref.aux1,
            }
            if ref.aux2:
                declared_count = ref.aux2
        if declared_count is not None and declared_count != len(per_id):
            raise CompileError(
                f"{self.path}: indep capability count {len(per_id)} != declared {declared_count}"
            )
        return {
            "schema": "aio.wave3-indep-capabilities.v1",
            "supported_indep_ids": sorted(int(k) for k in per_id),
            "per_id": per_id,
        }

    def read_support_union_rows(self) -> Optional[Dict[str, Any]]:
        if not self.has_section(29) and not self.has_section(30):
            return None
        selector_rows: List[Dict[str, Any]] = []
        for raw, ident in self.rows_with_identities(29):
            assert ident is not None
            source_id, source_payload_id, stream_key, _ = ident
            selector_rows.append({
                "source_id": source_id,
                "source_payload_id": source_payload_id,
                "stream_key": stream_key,
                "payload_union_row": struct.unpack_from("<I", raw, 8)[0],
                "row_hex": raw.hex(),
            })
        payload_rows: List[Dict[str, Any]] = []
        for raw, ident in self.rows_with_identities(30):
            assert ident is not None
            source_payload_id, stream_key, mortar_id, _ = ident
            payload_rows.append({
                "source_payload_id": source_payload_id,
                "stream_key": stream_key,
                "source_mortar_profile_id": mortar_id,
                "union_row": struct.unpack_from("<I", raw, 0)[0],
                "row_hex": raw.hex(),
            })
        return {
            "schema": "aio.cmx2.support-union-rows.v2",
            "source_title": self.source_title,
            "blocked": {},
            "selector_rows": selector_rows,
            "payload_rows": payload_rows,
        }

    def read_air_support_union_rows(self) -> Optional[Dict[str, Any]]:
        if not any(self.has_section(sid) for sid in (44, 45, 46)):
            return None
        entries_by_owner: Dict[int, List[Dict[str, Any]]] = {}
        for ref in self.refs_by_kind(_REF_AIR_WEAPON):
            entries_by_owner.setdefault(ref.owner_index, []).append({
                "slot_index": ref.aux0,
                "source_weapon_id": ref.aux1,
                "count_i16": _signed_i32(ref.aux2),
            })
        aircraft_rows: List[Dict[str, Any]] = []
        for idx, (raw, ident) in enumerate(self.rows_with_identities(44)):
            assert ident is not None
            source_id, stream_id, source_window_index, union_row = ident
            aircraft_rows.append({
                "source_id": source_id,
                "stream_id": stream_id,
                "source_window_index": source_window_index,
                "union_row": union_row,
                "row_hex": raw.hex(),
                "entries": sorted(entries_by_owner.get(idx, []), key=lambda e: e["slot_index"]),
            })
        window_rows: List[Dict[str, Any]] = []
        for raw, ident in self.rows_with_identities(45):
            assert ident is not None
            source_window_index, union_row, _, _ = ident
            window_rows.append({
                "source_window_index": source_window_index,
                "union_row": union_row,
                "row_hex": raw.hex(),
            })
        weapon_rows: List[Dict[str, Any]] = []
        for raw, ident in self.rows_with_identities(46):
            assert ident is not None
            source_weapon_id, union_row, _, _ = ident
            weapon_rows.append({
                "source_weapon_id": source_weapon_id,
                "union_row": union_row,
                "row_hex": raw.hex(),
            })
        return {
            "schema": "aio.cmx2.air-support-union-rows.v1",
            "source_title": self.source_title,
            "native_aircraft_rows": 102,
            "native_window_rows": 24,
            "native_weapon_rows": 43,
            "aircraft_rows": aircraft_rows,
            "window_rows": window_rows,
            "weapon_rows": weapon_rows,
        }

    def read_vehicles(self, *, include_bytes: bool = False) -> Optional[Dict[str, Any]]:
        if not self.has_section(16):
            return None
        meta_by_owner = {ref.owner_index: ref for ref in self.refs_by_kind(REF_VEHICLE_META)}
        vehicles: List[Dict[str, Any]] = []
        for idx, (raw, ident) in enumerate(self.rows_with_identities(16)):
            assert ident is not None
            source_id, token, _, has_source_id = ident
            meta = meta_by_owner.get(idx)
            entry: Dict[str, Any] = {
                "source_title": self.source_title,
                "persistent_token": token,
                "name": self.read_string(meta.string_offset, meta.string_length) if meta else "",
                "host_template_vehicle_id": meta.aux0 if (meta and meta.aux0 != 0) else None,
                "virtual_slot_index": meta.field_offset if meta else None,
                "virtual_slot": meta.field_offset if meta else None,
                "runtime_row_file": f"{self.source_title}_{source_id}_row.bin" if has_source_id else None,
            }
            if has_source_id or (meta and (meta.flags & 1)):
                entry["source_vehicle_id"] = source_id
            if meta and (meta.flags & 2):
                entry["source_nation"] = meta.aux1
            if include_bytes:
                entry["row_bytes"] = raw
            vehicles.append(entry)
        return {
            "schema": "aio.loader-vehicle-rows.v1",
            "source_title": self.source_title,
            "vehicles": vehicles,
        }

    def read_formations(self) -> Optional[List[Dict[str, Any]]]:
        if not self.has_section(1):
            return None
        meta_by_owner = {ref.owner_index: ref for ref in self.refs_by_kind(REF_FORMATION_META)}
        subunits_by_owner: Dict[int, List[Dict[str, Any]]] = {}
        weapons_by_owner_slot: Dict[Tuple[int, int], List[int]] = {}
        for wref in self.refs_by_kind(REF_SLOT_WEAPON):
            weapons_by_owner_slot.setdefault((wref.owner_index, wref.aux0), []).append(wref.aux1)
        for sref in self.refs_by_kind(REF_SUBUNIT):
            child: Dict[str, Any] = {
                "slot_index": sref.aux0,
                "count": sref.aux1,
                "type_tag": sref.aux2,
                "target_slot": sref.target_source_key,
                "target_token": sref.target_source_key,
                "param1": sref.field_offset,
                "param2": sref.width,
                "weapons": weapons_by_owner_slot.get((sref.owner_index, sref.aux0), []),
            }
            if sref.flags & 1:
                child["source_target_id"] = sref.addend
            if sref.flags & 2:
                child["source_param1"] = sref.reserved0
                child["source_crew_template_id"] = sref.reserved0
            if sref.flags & 4:
                child["shadow_vehicle"] = True
            subunits_by_owner.setdefault(sref.owner_index, []).append(child)
        rarity_by_owner: Dict[int, List[Dict[str, int]]] = {}
        for rref in self.refs_by_kind(REF_RARITY):
            rarity_by_owner.setdefault(rref.owner_index, []).append({
                "month": rref.aux0,
                "year": rref.aux1,
                "tier": rref.aux2,
            })

        out: List[Dict[str, Any]] = []
        for idx, (raw, ident) in enumerate(self.rows_with_identities(1)):
            assert ident is not None
            source_tok, host_tok, _, _ = ident
            echelon, prefix, suffix = struct.unpack_from("<III", raw, 0x08)
            native_ratio = struct.unpack_from("<I", raw, 0x20)[0]
            meta = meta_by_owner.get(idx)
            subs = sorted(subunits_by_owner.get(idx, []), key=lambda c: c["slot_index"])
            rec: Dict[str, Any] = {
                "source_title": self.source_title,
                "source_token": source_tok,
                "host_token": host_tok,
                "echelon": echelon,
                "name_prefix_host_index": prefix,
                "name_suffix_host_index": suffix,
                "native_ratio": native_ratio,
                "sub_units": subs,
                "rarity_records": rarity_by_owner.get(idx, []),
            }
            if meta is not None:
                rec["display"] = {"full_name": self.read_string(meta.string_offset, meta.string_length)}
                if meta.flags & 1:
                    rec["nation"] = meta.aux0
                rec["branch"] = meta.aux1
                rec["category"] = meta.aux2
                rec["aio_category_id"] = meta.target_source_key
                rec["virtual_slot_index"] = meta.field_offset
            out.append(rec)
        return out

    def read_pools(self) -> Optional[Dict[str, Any]]:
        if not self.has_section(23):
            return None
        host_equiv: List[Dict[str, int]] = []
        shadow_meta: Dict[int, ResourceRefRecord] = {}
        for ref in self.refs_by_kind(REF_POOL_META):
            if ref.flags == 1:
                host_equiv.append({"cmbs_pool_slot": ref.aux0, "host_slot": ref.aux1})
            elif ref.flags == 2:
                shadow_meta[ref.owner_index] = ref

        cands_by_pool: Dict[Tuple[int, int], Dict[str, Any]] = {}
        veh_extra_by_pool_slot: Dict[Tuple[int, int], ResourceRefRecord] = {}
        for ref in self.refs_by_kind(_REF_POOL_CANDIDATE):
            if (ref.flags & 0x100) != 0:
                veh_extra_by_pool_slot[(ref.owner_index, ref.aux0)] = ref
            else:
                cands_by_pool[(ref.owner_index, ref.aux0)] = {
                    "candidate_slot": ref.aux0,
                    "child_type": ref.flags,
                    "source_id": ref.aux1,
                    "source_token": ref.aux2,
                    "str_id": ref.reserved0,
                    "source_str_id": ref.reserved1,
                    "deliverable": True,
                }

        shadow_pools: List[Dict[str, Any]] = []
        for idx, (raw, ident) in enumerate(self.rows_with_identities(23)):
            assert ident is not None
            slot, token, name_id, captured_name_id = ident
            flags = struct.unpack_from("<I", raw, 12)[0]
            meta = shadow_meta.get(idx)
            name = self.read_string(meta.string_offset, meta.string_length) if meta else ""
            candidates: List[Dict[str, Any]] = []
            personnel_candidates: List[Dict[str, Any]] = []
            formation_candidates: List[Dict[str, Any]] = []
            support_candidates: List[Dict[str, Any]] = []
            nested_candidates: List[Dict[str, Any]] = []

            for cand_slot in range(8):
                base_cand = cands_by_pool.get((idx, cand_slot))
                if base_cand is None:
                    continue
                child = base_cand["child_type"]
                if child == 4:
                    extra = veh_extra_by_pool_slot.get((idx, cand_slot))
                    entry = {
                        "candidate_slot": cand_slot,
                        "child_type": 4,
                        "source_vehicle_id": base_cand["source_id"],
                        "str_id": base_cand["str_id"],
                        "source_str_id": base_cand["source_str_id"],
                        "deliverable": True,
                        "loader_deliverable": True,
                        "host_template_vehicle_id": extra.aux2 if (extra and extra.aux2 != 0) else None,
                        "tier": _signed_i32(extra.reserved0) if extra else None,
                        "param1": _signed_i32(extra.reserved1) if extra else None,
                        "param2": _signed_i32(extra.target_source_key) if extra else None,
                    }
                    candidates.append(entry)
                elif child == 3:
                    nested_candidates.append({
                        "candidate_slot": cand_slot,
                        "child_type": 3,
                        "target_pool_slot": base_cand["source_id"],
                        "deliverable": True,
                    })
                elif child == 2:
                    formation_candidates.append({
                        "candidate_slot": cand_slot,
                        "child_type": 2,
                        "source_formation_id": base_cand["source_id"],
                        "source_formation_token": base_cand["source_token"],
                        "deliverable": True,
                    })
                elif child in (5, 6):
                    personnel_candidates.append({
                        "candidate_slot": cand_slot,
                        "child_type": child,
                        "source_target_id": base_cand["source_id"],
                        "deliverable": True,
                    })
                elif child == 9:
                    support_candidates.append({
                        "candidate_slot": cand_slot,
                        "child_type": 9,
                        "source_support_id": base_cand["source_id"],
                        "deliverable": True,
                    })

            shadow_pools.append({
                "cmbs_pool_slot": slot,
                "shadow_pool_slot": 9000 + slot,
                "persistent_token": token if token != 0 else None,
                "name_id": name_id,
                "captured_name_id": captured_name_id,
                "name": name,
                "flags": flags,
                "candidates": candidates,
                "personnel_candidates": personnel_candidates,
                "formation_candidates": formation_candidates,
                "support_candidates": support_candidates,
                "nested_pool_candidates": nested_candidates,
            })

        return {
            "schema": "aio.pool_remap.v2",
            "source_title": self.source_title,
            "host_equivalent_pools": host_equiv,
            "shadow_pools": shadow_pools,
        }

    def read_purchase_entries(self) -> Optional[Dict[str, Any]]:
        if not self.has_section(3) and not self.has_section(4):
            return None
        categories: List[Dict[str, Any]] = []
        for raw in self.rows(4):
            src_side, src_cat_row, host_name_idx, aio_cat_id, t_off, t_len = struct.unpack_from(
                "<IIIIII", raw, 0
            )
            categories.append({
                "source_side": src_side,
                "source_category_row": src_cat_row,
                "host_name_index": host_name_idx,
                "aio_category_id": aio_cat_id,
                "title": self.read_string(t_off, t_len),
            })

        avail_rows = [
            {"month": m, "year": y, "tier": t}
            for m, y, t in (struct.unpack_from("<III", r, 0) for r in self.rows(5))
        ]
        state_names = {0: "absent", 1: "records", 2: "empty"}
        entries: List[Dict[str, Any]] = []
        for raw in self.rows(3):
            (
                source_unit_id,
                source_token,
                source_side,
                source_category_row,
                host_category_row,
                aio_category_id,
                flags,
                avail_first,
                avail_count,
                entry_off,
                entry_len,
                name_off,
                name_len,
                kind_off,
                kind_len,
            ) = struct.unpack_from("<IIIIIIIIIIIIIII", raw, 0)
            state_code = (flags >> 8) & 0x3
            records = avail_rows[avail_first:avail_first + avail_count] if avail_count else []
            host_kind = self.read_string(kind_off, kind_len)
            aio_nation = _AIO_NATION_BY_SOURCE_SIDE.get(source_side, 0)
            entries.append({
                "entry_id": self.read_string(entry_off, entry_len),
                "source_unit_id": source_unit_id,
                "source_token": source_token if (flags & 1) else None,
                "source_side": source_side,
                "source_category_row": source_category_row,
                "source_category_name": self.read_string(name_off, name_len),
                "membership": "inherited" if (flags & 2) else "direct",
                "primary": bool(flags & 8),
                "consumable": bool(flags & 16),
                "availability": {"state": state_names.get(state_code, "absent")},
                "rarity_records": None if state_code == 0 else records,
                "host": {
                    "kind": host_kind,
                    "host_category_row": host_category_row if host_category_row != 0 else None,
                    "aio_category_id": aio_category_id if aio_category_id != 0 else None,
                    "aio_nation": aio_nation,
                },
            })
        return {
            "schema": "aio.cmx2.purchase-entries.v1",
            "source_title": self.source_title,
            "aio_categories": categories,
            "entries": entries,
        }

    def read_single_vehicle_membership(self) -> Optional[Dict[str, Any]]:
        refs = self.refs_by_kind(_REF_MEMBERSHIP)
        records = [
            {
                "record_ordinal": ref.width,
                "source_side": ref.aux0,
                "source_category": ref.aux1,
                "source_vehicle_row": ref.aux2,
                "source_crew_row": ref.reserved0,
            }
            for ref in refs
            if ref.flags == 1
        ]
        cells = [
            {
                "source_side": ref.aux0,
                "source_category_row": ref.aux1,
                "host_category_row": ref.aux2 if not (ref.flags & 8) else None,
                "aio_category_id": ref.target_source_key if (ref.flags & 8) else None,
                "route": "aio_category" if (ref.flags & 8) else "host_row",
                "claimed_by_membership": bool(ref.flags & 16),
                "aio_nation": ref.reserved0,
            }
            for ref in refs
            if (ref.flags & 0x7) == 5
        ]
        if not records and not cells:
            return None
        return {
            "schema": "aio.cmx2.single-vehicle-membership.v1",
            "source_title": self.source_title,
            "records": records,
            "category_routes": {"cells": cells},
        }

    def read_fortification_routes(self) -> Optional[Dict[str, Any]]:
        refs = self.refs_by_kind(_REF_FORTIFICATION)
        if not refs:
            return None
        return {
            "schema": "aio.cmx2.fortification-minefield-routes.v1",
            "routes": [
                {
                    "type_tag": ref.aux0,
                    "source_id": ref.aux1,
                    "host_target_slot": ref.aux2,
                }
                for ref in refs
            ],
        }

    def read_station_descriptors(self) -> Optional[Dict[str, Any]]:
        if not self.has_section(38):
            return None
        rows: List[Dict[str, Any]] = []
        for raw, ident in self.rows_with_identities(38):
            assert ident is not None
            source_id, ref_value, ordinal, _ = ident
            rows.append({
                "source_descriptor_id": source_id,
                "reference_value": ref_value,
                "descriptor_ordinal": ordinal,
                "payload_hex": raw[4:].hex(),
            })
        sites_grouped: Dict[Tuple[int, int, int], List[int]] = {}
        for ref in self.refs_by_kind(_REF_STATION_SITE):
            key = (ref.flags, ref.owner_index, ref.target_source_key)
            sites_grouped.setdefault(key, []).append(ref.aux0)
        ref_sites: List[Dict[str, Any]] = []
        slot_sites: List[Dict[str, Any]] = []
        for (flag, _, vehicle_id), offsets in sorted(sites_grouped.items(), key=lambda item: item[0][1]):
            entry = {"source_vehicle_id": vehicle_id, "host_offsets": offsets}
            if flag == 1:
                ref_sites.append(entry)
            elif flag == 2:
                slot_sites.append(entry)
        return {
            "schema": "aio.cmx2.station-descriptor-rows.v1",
            "rows": rows,
            "vehicle_reference_sites": ref_sites,
            "vehicle_slot_station_sites": slot_sites,
        }

    def read_squad_rows(self) -> Optional[Dict[str, Any]]:
        if not self.has_section(28):
            return None
        rows: List[Dict[str, Any]] = []
        for raw, ident in self.rows_with_identities(28):
            assert ident is not None
            source_id, token, ordinal, aux = ident
            entry: Dict[str, Any] = {
                "source_squad_id": source_id,
                "token": token,
                "descriptor_ordinal": ordinal,
                "row_hex": raw.hex(),
            }
            if aux & 1:
                entry["source_nation"] = (aux >> 8) & 0xFF
            rows.append(entry)
        return {"schema": "aio.cmx2.squad-union.v1", "rows": rows}

    def read_appearance_rows(self) -> Optional[Dict[str, Any]]:
        if not self.has_section(37):
            return None
        rows: List[Dict[str, Any]] = []
        for raw, ident in self.rows_with_identities(37):
            assert ident is not None
            result_id, target_key, ordinal, aux = ident
            entry: Dict[str, Any] = {
                "source_appearance_result_id": result_id,
                "target_persistent_key_u32": target_key,
                "target_appearance_row_index": 59 + ordinal,
                "payload_hex": raw.hex(),
            }
            if aux & 1:
                entry["source_nation"] = (aux >> 8) & 0xFF
            rows.append(entry)
        return {"schema": "aio.cmx2.personnel-appearance-private-rows.v1", "rows": rows}


def open_pack_runtime_tables(pack_dir: Path) -> Optional[BinaryPackReader]:
    """Open validated ``runtime_tables.aio.bin`` for *pack_dir*, or ``None`` if legacy JSON."""
    pack_path = Path(pack_dir)
    manifest_path = pack_path / "manifest.json"
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
        rt = manifest.get("runtime_tables") if isinstance(manifest, dict) else None
        if isinstance(rt, dict):
            rel = rt.get("path")
            if not isinstance(rel, str) or not rel.strip():
                raise CompileError(f"{manifest_path}: runtime_tables lacks 'path'")
            bin_path = pack_path / rel
            if not bin_path.is_file():
                raise FileNotFoundError(f"Declared runtime_tables binary missing: {bin_path}")
            return BinaryPackReader(bin_path)
    default_bin = pack_path / RUNTIME_RELATIVE
    if default_bin.is_file():
        return BinaryPackReader(default_bin)
    return None


def open_data_dir_runtime_tables(data_dir: Path) -> Optional[BinaryPackReader]:
    """Open ``runtime_tables.aio.bin`` from a pack ``data/`` directory, or ``None``."""
    data_path = Path(data_dir)
    if (data_path.parent / "manifest.json").is_file():
        return open_pack_runtime_tables(data_path.parent)
    bin_path = data_path / RUNTIME_RELATIVE.name
    if bin_path.is_file():
        return BinaryPackReader(bin_path)
    return None
