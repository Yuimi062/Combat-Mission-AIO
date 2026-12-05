#!/usr/bin/env python3
"""CMBS (v0x8B..v0x9B) .btt reader and offline CMBS -> CMSF2 v0x9B map/scenario converter.

Verified structural differences between CMBS (title_id=0x0A, versions 0x8B..0x9B)
and CMSF2 v0x9B (title_id=0x00):
1. Outer header: CMBS omits the 2-byte compat_version after meta2.
2. Buildings (FUN_0059AEF0): CMBS nested floor rows are 16 bytes (4 walls x 4B
   [facade, b, c, facade_dup]) vs CMSF2 12 bytes (4 walls x 3B [facade, b, c]).
3. Post-grid cells (FUN_0059BDF0): CMBS stores 4 bytes/cell (u16 elev, u8 b0,
   u8 b1) with no leading bit_payload; CMSF2 requires u8 plen + bit_payload
   (1 byte 0x00 for empty contour bits) + u16 elev + u8 b0 + u8 b1.
4. Non-force scenario layers (meta1, meta2, CEBA0 AI plans, FUN_00636FF0
   objectives/deployment zones/weather): preserved for every supported source
   version when preserve_scenario_layers=True. The meta1/meta2 blobs are copied
   from the source unchanged. For v0x8B..v0x8D the AI plan records predate the
   v0x90 optionals, so scenario_layers upgrades them to the v0x9B wire layout;
   v0x94 and v0x9B AI plans are byte-identical and copied as-is. The
   FUN_00636FF0 world-state block has the same shape in every supported version
   and is copied verbatim. CMBS TOENode forces are cleanly stripped and counted
   for future AIO unit-layer bridging.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

from . import aio_bridge, cmsf2_v9b, codec, scenario_layers, scenario_rewriter, scenario_toe, terrain_mapper

CMBS_TITLE_ID = 0x0A
TARGET_CMSF2_VERSION = 0x9B
SUPPORTED_CMBS_VERSIONS = frozenset((0x8B, 0x8C, 0x8D, 0x94, 0x9B))


@dataclass
class CmbsBuildingRecord:
    prefix_11b: bytes
    version_i16: int
    nested_rows_16b: list[bytes] = field(default_factory=list)


@dataclass
class CmbsPostGridCell:
    elevation_u16: int
    bool0_u8: int
    bool1_u8: int


@dataclass
class CmbsMap:
    outer_header_bytes: bytes
    outer_info: codec.OuterHeaderInfo
    meta1_bytes: bytes
    meta2_bytes: bytes
    mode: int
    inner_version: int
    leading_dword: int
    origin_x: int
    origin_y: int
    width: int
    height: int
    buildings: list[CmbsBuildingRecord]
    extra_records: list[cmsf2_v9b.ExtraRecord]
    compact_objects: list[cmsf2_v9b.CompactObjectRecord]
    cells: list[cmsf2_v9b.GridCell]
    post_grid_cells: list[CmbsPostGridCell]
    post_grid_vectors: list[tuple[int, int, int]]
    # Post-map scenario layers (from scalar through FUN_00636FF0 end)
    scenario_tail_bytes: bytes  # scalar + CEBA0 + ws_prefix + FUN_00636FF0 (when parseable)
    source_toe_counts: tuple[int, int] | None = None
    raw_force_tail_bytes: bytes = b""


def parse_cmbs_btt_bytes(data: bytes) -> CmbsMap:
    """Parse a CMBS (v0x8B..v0x9B) .btt file into a structured CmbsMap."""
    outer_header, raw, outer_info = codec.split_btt_container(data)
    if outer_info.title_id != CMBS_TITLE_ID:
        raise cmsf2_v9b.Cmsf2FormatError(
            f"expected CMBS title_id 0x{CMBS_TITLE_ID:02X}, got 0x{outer_info.title_id:02X}"
        )
    if outer_info.version not in SUPPORTED_CMBS_VERSIONS:
        raise cmsf2_v9b.Cmsf2FormatError(
            f"unsupported CMBS version 0x{outer_info.version:X}; supported: "
            + ", ".join(f"0x{v:X}" for v in sorted(SUPPORTED_CMBS_VERSIONS))
        )
    mode, inner_ver, body_off = cmsf2_v9b._find_body_offset(raw)
    if inner_ver not in SUPPORTED_CMBS_VERSIONS:
        raise cmsf2_v9b.Cmsf2FormatError(f"unsupported CMBS inner version 0x{inner_ver:X}")

    meta1 = data[outer_info.meta1_offset:outer_info.meta1_offset + outer_info.meta1_length]
    meta2 = data[outer_info.meta2_offset:outer_info.meta2_offset + outer_info.meta2_length]

    cur = body_off
    ldw, ox, oy, w, h = struct.unpack_from("<Ihhhh", cmsf2_v9b._req(raw, cur, 12, "CMBS header"), 0)
    cur += 12
    if w < 0 or h < 0:
        raise cmsf2_v9b.Cmsf2FormatError(f"negative CMBS grid dimensions {w}x{h}")

    # 1. Buildings (16-byte nested floor rows in CMBS)
    b_cnt = struct.unpack_from("<I", cmsf2_v9b._req(raw, cur, 4, "CMBS buildings count"), 0)[0]
    cur += 4
    buildings: list[CmbsBuildingRecord] = []
    for _ in range(b_cnt):
        pref = cmsf2_v9b._req(raw, cur, 11, "CMBS building prefix")
        cur += 11
        ver = struct.unpack_from("<h", cmsf2_v9b._req(raw, cur, 2, "CMBS building version"), 0)[0]
        cur += 2
        nc = struct.unpack_from("<I", cmsf2_v9b._req(raw, cur, 4, "CMBS building nested count"), 0)[0]
        cur += 4
        if nc > (len(raw) - cur) // 16:
            raise cmsf2_v9b.Cmsf2FormatError(f"CMBS building nested count {nc} exceeds input")
        rows = [raw[cur + i * 16:cur + (i + 1) * 16] for i in range(nc)]
        cur += nc * 16
        buildings.append(CmbsBuildingRecord(pref, ver, rows))

    # 2. Extra records (7B)
    e_cnt = struct.unpack_from("<I", cmsf2_v9b._req(raw, cur, 4, "CMBS extra count"), 0)[0]
    cur += 4
    if e_cnt > (len(raw) - cur) // 7:
        raise cmsf2_v9b.Cmsf2FormatError(f"CMBS extra count {e_cnt} exceeds input")
    extra_records = [cmsf2_v9b.ExtraRecord(raw[cur + i * 7:cur + (i + 1) * 7]) for i in range(e_cnt)]
    cur += e_cnt * 7

    # 3. Compact objects (8B)
    c_cnt = struct.unpack_from("<I", cmsf2_v9b._req(raw, cur, 4, "CMBS compact count"), 0)[0]
    cur += 4
    if c_cnt > (len(raw) - cur) // 8:
        raise cmsf2_v9b.Cmsf2FormatError(f"CMBS compact count {c_cnt} exceeds input")
    compact_objects: list[cmsf2_v9b.CompactObjectRecord] = []
    for _ in range(c_cnt):
        f0, f1, cat, f3, x, y = struct.unpack_from("<Bbbbhh", raw, cur)
        cur += 8
        compact_objects.append(cmsf2_v9b.CompactObjectRecord(f0, f1, cat, f3, x, y))

    # 4. Grid cells (5B MSB-first 35-bit packed + optional string)
    cell_cnt = w * h
    if cell_cnt > (len(raw) - cur) // 5:
        raise cmsf2_v9b.Cmsf2FormatError(f"CMBS grid {w}x{h} exceeds input")
    cells: list[cmsf2_v9b.GridCell] = []
    for _ in range(cell_cnt):
        sp, b1, c6, f8, f3, f7, f4, f2, t3, p5 = cmsf2_v9b._unpack_cell_5bytes(
            cmsf2_v9b._req(raw, cur, 5, "CMBS grid cell")
        )
        cur += 5
        opt_str: bytes | None = None
        if sp:
            slen = struct.unpack_from("<H", cmsf2_v9b._req(raw, cur, 2, "CMBS cell str len"), 0)[0]
            cur += 2
            opt_str = cmsf2_v9b._req(raw, cur, slen, "CMBS cell str")
            cur += slen
        cells.append(cmsf2_v9b.GridCell(b1, c6, f8, f3, f7, f4, f2, t3, p5, opt_str))

    # 5. Post-grid cells (4B/cell across CMBS v0x8B..v0x9B: u16 elev, u8 b0, u8 b1)
    if cell_cnt > (len(raw) - cur) // 4:
        raise cmsf2_v9b.Cmsf2FormatError("CMBS post-grid cells exceed input")
    post_grid_cells: list[CmbsPostGridCell] = []
    for _ in range(cell_cnt):
        elev, b0, b1 = struct.unpack_from("<HBB", raw, cur)
        cur += 4
        post_grid_cells.append(CmbsPostGridCell(elev, b0, b1))

    # 6. Post-grid vectors (4 x 3 u32 = 48B)
    vbytes = cmsf2_v9b._req(raw, cur, 48, "CMBS post-grid vectors")
    cur += 48
    vecs = [struct.unpack_from("<III", vbytes, i * 12) for i in range(4)]

    # 7. Extract non-force scenario layers (scalar + CEBA0 + ws_prefix + FUN_00636FF0)
    # scalar == exact byte length of CEBA0, ws_prefix == exact byte length of FUN_00636FF0!
    scenario_tail = b""
    raw_force_tail = b""
    toe_counts: tuple[int, int] | None = None
    if cur + 4 <= len(raw):
        ceba0_len = struct.unpack_from("<I", raw, cur)[0]
        ws_pref_off = cur + 4 + ceba0_len
        if ws_pref_off + 4 <= len(raw):
            ws_len = struct.unpack_from("<I", raw, ws_pref_off)[0]
            ws_end = ws_pref_off + 4 + ws_len
            if ws_end + 16 <= len(raw):
                scenario_tail = raw[cur:ws_end]
                raw_force_tail = raw[ws_end:]
                try:
                    parsed_tail = scenario_toe.parse_scenario_force_tail(raw_force_tail)
                    toe_counts = (
                        len(parsed_tail.side_trees[0]),
                        len(parsed_tail.side_trees[1]),
                    )
                except Exception:
                    toe_counts = None

    return CmbsMap(
        outer_header_bytes=outer_header,
        outer_info=outer_info,
        meta1_bytes=meta1,
        meta2_bytes=meta2,
        mode=mode,
        inner_version=inner_ver,
        leading_dword=ldw,
        origin_x=ox,
        origin_y=oy,
        width=w,
        height=h,
        buildings=buildings,
        extra_records=extra_records,
        compact_objects=compact_objects,
        cells=cells,
        post_grid_cells=post_grid_cells,
        post_grid_vectors=vecs,
        scenario_tail_bytes=scenario_tail,
        source_toe_counts=toe_counts,
        raw_force_tail_bytes=raw_force_tail,
    )


def _build_cmsf2_outer_header(
    template_map: cmsf2_v9b.Cmsf2V9BMap,
    cmbs_map: CmbsMap,
    *,
    preserve_meta: bool,
    meta1_override: bytes | None = None,
) -> bytes:
    """Build a CMSF2 v0x9B outer header, optionally preserving CMBS meta1/meta2."""
    t_info = template_map.outer_info
    if preserve_meta:
        # Take template's fixed CMSF2 prefix up to meta1 length (magic..FUN_006340B0),
        # then insert the source meta1 + meta2 + CMSF2 compat_version (0x009B). The
        # meta1/meta2 bodies are copied byte for byte; no source field is invented and
        # the template's own meta1 is not patched over the source identity.
        prefix = template_map.outer_header_bytes[:t_info.meta1_offset - 4]
        meta1_bytes = meta1_override if meta1_override is not None else cmbs_map.meta1_bytes
        return (
            prefix
            + struct.pack("<I", len(meta1_bytes))
            + meta1_bytes
            + struct.pack("<I", len(cmbs_map.meta2_bytes))
            + cmbs_map.meta2_bytes
            + struct.pack("<H", TARGET_CMSF2_VERSION)
        )
    # Fallback: use template's clean 38-byte meta1 with patched meter dimensions. This
    # is now only the explicit --map-only path; a preserve request with no extractable
    # source layers fails in convert_cmbs_to_cmsf2 instead of reaching here.
    hdr = bytearray(template_map.outer_header_bytes)
    if t_info.meta1_length == 38:
        struct.pack_into("<HH", hdr, t_info.meta1_offset + 32, cmbs_map.width * 8, cmbs_map.height * 8)
    if meta1_override is not None:
        prefix = bytes(hdr[:t_info.meta1_offset - 4])
        suffix = bytes(hdr[t_info.meta1_offset + t_info.meta1_length:])
        return prefix + struct.pack("<I", len(meta1_override)) + meta1_override + suffix
    return bytes(hdr)


def extract_scenario_climate_requirements(scenario_tail_bytes: bytes) -> dict[str, Any] | None:
    """Decode FUN_00636FF0 leading calendar/climate header from scenario_tail_bytes."""
    if len(scenario_tail_bytes) < 8:
        return None
    ceba0_len = struct.unpack_from("<I", scenario_tail_bytes, 0)[0]
    ws_pref_off = 4 + ceba0_len
    if ws_pref_off + 4 > len(scenario_tail_bytes):
        return None
    ws_len = struct.unpack_from("<I", scenario_tail_bytes, ws_pref_off)[0]
    ws_start = ws_pref_off + 4
    if ws_len < 16 or ws_start + 16 > len(scenario_tail_bytes):
        return None
    month, year, region, day, _t0, _t1, _t2, weather, wind, wind_dir, temp, ground = (
        struct.unpack_from("<bHbbhhhbbbbb", scenario_tail_bytes, ws_start)
    )
    weather_requires = weather not in terrain_mapper.NATIVE_WEATHER_IDS
    ground_requires = ground not in terrain_mapper.NATIVE_GROUND_IDS
    year_requires = year not in terrain_mapper.NATIVE_YEARS
    month_requires = month not in terrain_mapper.NATIVE_MONTHS
    temp_requires = temp not in terrain_mapper.NATIVE_TEMPERATURES
    snow_required = weather >= 13 or ground >= 5
    return {
        "year": int(year),
        "month": int(month),
        "day": int(day),
        "region": int(region),
        "weather": int(weather),
        "wind": int(wind),
        "wind_direction": int(wind_dir),
        "temperature": int(temp),
        "ground": int(ground),
        "snow_required": bool(snow_required),
        "requires_weather_climate": bool(
            weather_requires or ground_requires or year_requires or month_requires or temp_requires
        ),
    }


def _build_zero_toe_tail(scenario_tail_bytes: bytes) -> bytes:
    """Append clean CMSF2 zero-TOE + zero-reinforcements + FUN_0074AA70 padding."""
    # post_state_dwords=(16, 0), TOENode=(0, 0), FUN_00592A50=0,
    # v0x9A_plus_byte=0, campaign_flag_byte=0, FUN_0074AA70 (200 zeros + 64 random)
    return (
        scenario_tail_bytes
        + struct.pack("<IIIII", 16, 0, 0, 0, 0)
        + b"\x00\x00"
        + codec.build_tail_padding(64)
    )


def convert_cmbs_to_cmsf2(
    cmbs_map: CmbsMap,
    template_cmsf2_bytes: bytes,
    *,
    preserve_scenario_layers: bool = True,
    remap_inactive_flavors: bool = True,
    drop_independent_buildings: bool = False,
    aio_profile: str = "native",
    lossy_wall_bool: bool = False,
    preserve_wall_damage: bool = False,
    preserve_units: bool = False,
    pack_dir: Path | None = None,
    source_exe: Path | None = None,
    drop_unmapped_units: bool = False,
    mod_tags: Sequence[str] = (),
) -> tuple[cmsf2_v9b.Cmsf2V9BMap, dict[str, Any]]:
    """Convert a parsed CMBS (v0x8B..v0x9B) map into a valid CMSF2 v0x9B map.

    When preserve_scenario_layers=True, preserves title/briefing metadata (meta1/meta2),
    AI plans (CEBA0), and terrain objectives/zones/weather (FUN_00636FF0) from the source
    for every supported source version, while cleanly stripping incompatible CMBS TOENode
    forces. AI-plan records from v0x8B..v0x8D are upgraded to the v0x9B wire layout by
    scenario_layers; v0x94 and v0x9B are copied unchanged.
    """
    tmpl = cmsf2_v9b.parse_btt_bytes(template_cmsf2_bytes)
    caps = terrain_mapper.resolve_pack_capabilities(aio_profile, pack_dir)
    audit = terrain_mapper.MappingAudit(aio_profile=aio_profile, capabilities=caps)
    if preserve_wall_damage and not audit.capabilities.wave3_facade_style_union:
        raise ValueError("--preserve-wall-damage requires --aio-profile cmbs")
    requested_mod_tags = [scenario_toe.normalize_mod_tag(t) for t in mod_tags]

    # 1. Convert buildings (16B nested -> 12B nested, safe facade/type/roof bounds)
    out_buildings: list[cmsf2_v9b.BuildingRecord] = []
    wall_damage_entries: list[list[int]] = []
    indep_dropped = 0
    indep_fallback = 0
    indep_preserved = 0
    indep_preserved_ids: set[int] = set()
    for b_idx, b in enumerate(cmbs_map.buildings):
        pref = bytearray(b.prefix_11b)
        ver = b.version_i16
        if pref[0] > 3:
            raise ValueError(
                f"Building {b_idx} has out-of-range material tier pref[0]={pref[0]} (>3)"
            )
        if b.version_i16 >= 0:
            if drop_independent_buildings:
                indep_dropped += 1
                audit.record_independent_building(b.version_i16, dropped=True)
                continue
            if (
                audit.capabilities.wave3_indep_buildings
                and b.version_i16 in audit.capabilities.supported_indep_ids
            ):
                indep_preserved += 1
                indep_preserved_ids.add(int(b.version_i16))
                audit.record_independent_building_preserved(b.version_i16)
            else:
                indep_fallback += 1
                audit.record_independent_building(b.version_i16, dropped=False)
                ver = -1
                if pref[9] == 0:
                    pref[9] = 1
        pref[8] = audit.map_roof_style(pref[8])

        rows_12b: list[bytes] = []
        for floor_idx, row16 in enumerate(b.nested_rows_16b):
            r12 = bytearray(12)
            for wall in range(4):
                r12[wall * 3] = audit.map_facade(row16[wall * 4])
                r12[wall * 3 + 1] = row16[wall * 4 + 1]
                if audit.capabilities.wave3_facade_style_union:
                    raw_bool = row16[wall * 4 + 2]
                    if raw_bool != 0:
                        if preserve_wall_damage:
                            wall_damage_entries.append([b_idx, floor_idx, wall])
                        else:
                            if not lossy_wall_bool:
                                raise ValueError(
                                    f"Strict wall[2] bool non-zero ({raw_bool}) at building={b_idx} "
                                    f"floor={floor_idx} wall={wall}; pass --lossy-wall-bool or --preserve-wall-damage"
                                )
                            audit.record_wall_bool_loss(b_idx, floor_idx, wall, raw_bool)
                    r12[wall * 3 + 2] = row16[wall * 4 + 3]
                else:
                    r12[wall * 3 + 2] = row16[wall * 4 + 2]
            rows_12b.append(bytes(r12))
        out_buildings.append(cmsf2_v9b.BuildingRecord(bytes(pref), ver, rows_12b))

    # 2. Convert compact/flavor objects
    out_compact: list[cmsf2_v9b.CompactObjectRecord] = []
    for co in cmbs_map.compact_objects:
        mapped_cat = audit.map_flavor(co.category_i8, remap_inactive=remap_inactive_flavors)
        audit.note_flavor_variant(co.category_i8, co.field_03_i8)
        out_compact.append(
            cmsf2_v9b.CompactObjectRecord(
                co.flag_u8, co.field_01_i8, mapped_cat, co.field_03_i8, co.x_i16, co.y_i16
            )
        )

    # 3. Convert grid cells
    # Both FUN_005A1590 (CMBS) and FUN_0059B5E0 (CMSF2) shift field_8bit >= 0x40 by +9
    # when effective_ver <= 0x8D. Normalize here so target v0x9B reads identical IDs.
    effective_ver = min(cmbs_map.outer_info.version, cmbs_map.inner_version)
    normalize_f8_v8d = effective_ver <= 0x8D
    f8_v8d_shifted = 0
    out_cells: list[cmsf2_v9b.GridCell] = []
    for c in cmbs_map.cells:
        f8 = c.field_8bit
        if normalize_f8_v8d and f8 >= 0x40:
            if f8 + 9 > 0xFF:
                raise cmsf2_v9b.Cmsf2FormatError(f"CMBS field_8bit {f8} overflows u8 after +9 normalization")
            f8 += 9
            f8_v8d_shifted += 1
        out_cells.append(
            cmsf2_v9b.GridCell(
                bool_1bit=c.bool_1bit,
                code_6bit=audit.map_ground(c.code_6bit),
                field_8bit=f8,
                field_3bit=c.field_3bit,
                field_7bit=audit.map_foliage(c.field_7bit),
                field_4bit=c.field_4bit,
                field_2bit=c.field_2bit,
                tail_3bit=c.tail_3bit,
                pad_5bit=c.pad_5bit,
                optional_string=c.optional_string,
            )
        )

    # 4. Convert post-grid cells (CMBS 4B -> CMSF2 6B with empty 1-byte bit_payload)
    out_pgc = [
        cmsf2_v9b.PostGridCell(
            bit_payload=b"\x00",
            trailing_u16=pgc.elevation_u16,
            bool0_u8=pgc.bool0_u8,
            bool1_u8=pgc.bool1_u8,
        )
        for pgc in cmbs_map.post_grid_cells
    ]

    # 5. Decide outer header + post-map scenario layers.
    #
    # effective_ver (above) is min(outer, inner), matching the native gates at
    # 0x00561499/0x005614B3 (main >= 0x90 and (inner < 0 or inner >= 0x90)). Every
    # supported inner version is positive here, so this reduces to min(outer, inner);
    # an outer 0x8B container with an inner 0x9B marker must still be read as 0x8B.
    scenario_source_version = effective_ver
    can_preserve_layers = (
        preserve_scenario_layers
        and bool(cmbs_map.scenario_tail_bytes)
    )
    if preserve_scenario_layers and not cmbs_map.scenario_tail_bytes:
        # A preserve request that cannot find the non-force layers must fail rather
        # than silently emit the template scenario (the earlier fallback made a parse
        # failure indistinguishable from a successful preservation).
        raise cmsf2_v9b.Cmsf2FormatError(
            "scenario layers were requested but no post-map scenario tail could be "
            "extracted from the source; the source is missing its AI/world-state block "
            "or it could not be parsed"
        )
    if requested_mod_tags and not preserve_scenario_layers:
        raise ValueError(
            "--mod-tag requires preserved scenario meta1 (cannot combine with --map-only)"
        )
    meta1_override: bytes | None = None
    toe_bridge_status = "stripped_pending_aio_toe_pipeline"
    scenario_rewrite_report: dict[str, Any] | None = None
    scenario_layers_report: dict[str, Any] | None = None
    if preserve_units:
        # The AIO force bridge still only understands the v0x9B TOENode wire layout.
        if (
            not can_preserve_layers
            or not cmbs_map.raw_force_tail_bytes
            or scenario_source_version != TARGET_CMSF2_VERSION
        ):
            raise ValueError(
                "--preserve-units requires a CMBS v0x9B scenario with preserved scenario layers"
            )
        if pack_dir is None:
            raise ValueError("--preserve-units requires --pack-dir pointing to an installed AIO pack")
        id_map = scenario_rewriter.PackIdentityMap.from_pack_dir(pack_dir, source_exe=source_exe)
        force_tail = scenario_toe.parse_scenario_force_tail(cmbs_map.raw_force_tail_bytes)
        rewritten_tail, meta1_override, scenario_rewrite_report = scenario_rewriter.rewrite_scenario_forces(
            force_tail,
            cmbs_map.meta1_bytes,
            id_map,
            drop_unmapped_units=drop_unmapped_units,
        )
        post_map_tail = cmbs_map.scenario_tail_bytes + scenario_toe.serialize_scenario_force_tail(
            rewritten_tail
        )
        toe_bridge_status = (
            "translated_with_drops" if scenario_rewrite_report.get("dropped_nodes") else "translated"
        )
    elif can_preserve_layers:
        # Upgrade the AI plan records to the v0x9B wire layout, keep meta2/meta1 and the
        # FUN_00636FF0 world state from the source, then append the host zero-TOE tail.
        # For v0x94 and v0x9B the AI-plan bytes are unchanged by the upgrade
        # (report["identity"] is true for the layer block); their overall conversion
        # still now preserves the source scenario layers, unlike the previous release.
        upgraded_layers, scenario_layers_report = scenario_layers.upgrade_scenario_layers(
            cmbs_map.scenario_tail_bytes, scenario_source_version
        )
        post_map_tail = _build_zero_toe_tail(upgraded_layers)
    else:
        post_map_tail = tmpl.post_map_tail_bytes

    requires_wall_damage_sidecar = bool(preserve_wall_damage and wall_damage_entries)
    requires_roof_v2_tag = bool(
        audit.capabilities.wave3_roof_style_union
        and audit.capabilities.roof_crosswalk_id == terrain_mapper.ROOF_CROSSWALK_V2_ID
        and len(out_buildings) > 0
    )
    for tag in requested_mod_tags:
        if str(tag).strip().lower().startswith("aio-wd-"):
            raise ValueError(f"reserved wall-damage identity mod tag cannot be supplied manually: {tag!r}")
    tags_to_add = list(requested_mod_tags)
    wall_damage_sidecar_id: str | None = None
    if requires_wall_damage_sidecar:
        wall_damage_sidecar_id = aio_bridge.compute_wall_damage_sidecar_id(
            len(out_buildings), wall_damage_entries
        )
        if "aio-wall-damage" not in tags_to_add:
            tags_to_add.append("aio-wall-damage")
        wd_id_tag = f"aio-wd-{wall_damage_sidecar_id}"
        if wd_id_tag not in tags_to_add:
            tags_to_add.append(wd_id_tag)
    if requires_roof_v2_tag and "aio-roof-v2" not in tags_to_add:
        tags_to_add.append("aio-roof-v2")

    base_meta1 = meta1_override if meta1_override is not None else cmbs_map.meta1_bytes
    existing_tags: list[str] = []
    added_tags: list[str] = []
    final_tags: list[str] = []
    if can_preserve_layers and tags_to_add:
        meta1_override, mod_tag_meta = scenario_toe.rewrite_meta1(
            base_meta1, nation_key_map=None, add_mod_tags=tags_to_add
        )
        existing_tags = mod_tag_meta["existing_mod_tags"]
        added_tags = mod_tag_meta["added_mod_tags"]
        final_tags = mod_tag_meta["final_mod_tags"]
    elif can_preserve_layers:
        existing_tags = scenario_toe.parse_meta1_mod_tags(base_meta1)
        final_tags = list(existing_tags)
    elif tags_to_add:
        t_info = tmpl.outer_info
        tmpl_meta1 = bytearray(
            tmpl.outer_header_bytes[t_info.meta1_offset : t_info.meta1_offset + t_info.meta1_length]
        )
        if t_info.meta1_length == 38:
            struct.pack_into("<HH", tmpl_meta1, 32, cmbs_map.width * 8, cmbs_map.height * 8)
        meta1_override, mod_tag_meta = scenario_toe.rewrite_meta1(
            bytes(tmpl_meta1), nation_key_map=None, add_mod_tags=tags_to_add
        )
        existing_tags = mod_tag_meta["existing_mod_tags"]
        added_tags = mod_tag_meta["added_mod_tags"]
        final_tags = mod_tag_meta["final_mod_tags"]

    patched_outer = _build_cmsf2_outer_header(
        tmpl,
        cmbs_map,
        preserve_meta=can_preserve_layers,
        meta1_override=meta1_override,
    )
    out_info = codec.parse_outer_header(patched_outer)
    climate_reqs = (
        extract_scenario_climate_requirements(cmbs_map.scenario_tail_bytes)
        if can_preserve_layers
        else None
    )
    audit.audit_climate_requirements(climate_reqs)

    out_map = cmsf2_v9b.Cmsf2V9BMap(
        outer_header_bytes=patched_outer,
        outer_info=out_info,
        inner_prefix_bytes=tmpl.inner_prefix_bytes,
        mode=0,
        inner_version=TARGET_CMSF2_VERSION,
        leading_dword=0,
        origin_x=cmbs_map.origin_x,
        origin_y=cmbs_map.origin_y,
        width=cmbs_map.width,
        height=cmbs_map.height,
        buildings=out_buildings,
        extra_records=list(cmbs_map.extra_records),
        compact_objects=out_compact,
        cells=out_cells,
        post_grid_cells=out_pgc,
        post_grid_vectors=list(cmbs_map.post_grid_vectors),
        post_map_tail_bytes=post_map_tail,
    )
    out_map.leading_dword = len(out_map.serialize_map_body_bytes())

    report: dict[str, Any] = {
        "source_title_id": f"0x{cmbs_map.outer_info.title_id:02X}",
        "source_version": f"0x{cmbs_map.outer_info.version:X}",
        "target_version": f"0x{TARGET_CMSF2_VERSION:X}",
        "grid_cells": [cmbs_map.width, cmbs_map.height],
        "grid_meters": [cmbs_map.width * 8, cmbs_map.height * 8],
        "scenario_layers_preserved": can_preserve_layers,
        "scenario_source_version": f"0x{scenario_source_version:X}",
        **({"scenario_layers": scenario_layers_report} if scenario_layers_report is not None else {}),
        "source_toe_counts": list(cmbs_map.source_toe_counts) if cmbs_map.source_toe_counts else None,
        "toe_bridge_status": toe_bridge_status,
        **({"scenario_rewrite": scenario_rewrite_report} if scenario_rewrite_report is not None else {}),
        "buildings_in": len(cmbs_map.buildings),
        "buildings_out": len(out_buildings),
        "independent_buildings_dropped": indep_dropped,
        "independent_buildings_fallback_to_modular": indep_fallback,
        "independent_buildings_preserved": indep_preserved,
        "independent_buildings_preserved_ids": sorted(indep_preserved_ids),
        "roof_crosswalk_id": audit.capabilities.roof_crosswalk_id,
        "supported_indep_ids": sorted(audit.capabilities.supported_indep_ids),
        **({"climate_requirements": climate_reqs} if climate_reqs is not None else {}),
        "mod_tags": {
            "applied": final_tags,
            "added": added_tags,
            "existing": existing_tags,
            "requires_wall_damage_sidecar": requires_wall_damage_sidecar,
            **({"wall_damage_sidecar_id": wall_damage_sidecar_id} if wall_damage_sidecar_id is not None else {}),
            "requires_roof_v2_tag": requires_roof_v2_tag,
            "isolation_mechanism": "cmsf2_native_bracket_mod_tags_FUN_0068ddb0",
        },
        "extra_records_copied": len(cmbs_map.extra_records),
        "compact_objects_copied": len(out_compact),
        "field_8bit_v8d_shifted": f8_v8d_shifted,
        **({"wall_damage_entries": wall_damage_entries} if preserve_wall_damage else {}),
        **audit.to_dict(),
    }
    return out_map, report
