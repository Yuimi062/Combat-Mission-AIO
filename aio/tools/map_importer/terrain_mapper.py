#!/usr/bin/env python3
"""Evidence-backed CMBS -> CMSF2 v0x9B semantic terrain, foliage, building, and flavor mapping.

Derived directly from native static tables in:
- CMSF2 v2.13 (/CM Shock Force 2.exe): ground 0x00A53054 (48 rows), flavor 0x00ADEDD4 (55 rows).
- CMBS (/cmbs_unpacked.exe): identical 48-row ground and 55-row flavor schemas;
  only active-flag subsets differ between titles.
"""

from __future__ import annotations

import json
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

_TOOLS_DIR = Path(__file__).resolve().parents[1]
if str(_TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(_TOOLS_DIR))
from binary_pack_codec import CompileError, open_pack_runtime_tables

MAX_CMSF2_FACADE = 31
MAX_CMSF2_FOLIAGE = 36
MAX_CMSF2_ROOF_STYLE = 7
MAX_CMBS_ROOF_STYLE = 43

# Ghidra-verified from CMBS 0x00A98920 (44 rows: 0..43) vs CMSF2 0x00A82D20 (8 rows: 0..7):
# - v1 (13-row): kept 0..7 native, appended 10->8, 12->9, 34->10, 36->11, 14->12.
# - v2 (52-row): preserves host 0..7 untouched and maps all CMBS 0..43 -> host 8..51 (s + 8).
ROOF_CROSSWALK_V1_ID = "cmbs_to_cmsf2_roof_style_v1"
ROOF_CROSSWALK_V2_ID = "cmbs_to_cmsf2_roof_style_v2"
ROOF_CROSSWALK_ID = ROOF_CROSSWALK_V2_ID
CMBS_UNION_ROOF_REMAP_V1: dict[int, int] = {10: 8, 12: 9, 14: 12, 34: 10, 36: 11}
CMBS_UNION_ROOF_REMAP_V2: dict[int, int] = {s: 8 + s for s in range(44)}
CMBS_UNION_ROOF_REMAP: dict[int, int] = CMBS_UNION_ROOF_REMAP_V2

SUPPORTED_INDEP_BUILDING_IDS_LEGACY: frozenset[int] = frozenset({200, 201, 204})
CMBS_ALL_INDEP_BUILDING_IDS: frozenset[int] = frozenset(
    list(range(0, 16))
    + list(range(100, 109))
    + list(range(200, 206))
    + list(range(300, 309))
)
SUPPORTED_INDEP_BUILDING_IDS: frozenset[int] = CMBS_ALL_INDEP_BUILDING_IDS

VALID_AIO_PROFILES: tuple[str, ...] = ("native", "cmbs")
WAVE1_UNLOCKED_GROUNDS: frozenset[int] = frozenset({9, 10, 14, 29, 46})
WAVE1_UNLOCKED_FLAVORS: frozenset[int] = frozenset({
    34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44,
    45, 46, 47, 48, 49, 50, 52, 53, 54, 55,
})


def _build_facade_crosswalk() -> dict[int, int]:
    cw: dict[int, int] = {0: 0}
    for i in range(1, 28):
        cw[i] = i
    for i in range(28, 34):
        cw[i] = i + 4  # 28..33 -> 32..37
    cw[34] = 28
    cw[35] = 29
    cw[36] = 30
    cw[37] = 38  # host 31 preserved
    for i in range(38, 70):
        cw[i] = i + 1  # 38..69 -> 39..70
    return cw


FACADE_CROSSWALK_ID = "cmbs_to_cmsf2_facade_style_v1"
CMBS_TO_CMSF2_FACADE_CROSSWALK: dict[int, int] = _build_facade_crosswalk()


NATIVE_WEATHER_IDS: frozenset[int] = frozenset({0, 1, 2, 3})
NATIVE_GROUND_IDS: frozenset[int] = frozenset({0, 1, 2, 3})
NATIVE_YEARS: tuple[int, ...] = (2008,)
NATIVE_MONTHS: frozenset[int] = frozenset({4, 5, 6})
NATIVE_TEMPERATURES: frozenset[int] = frozenset({0, 1, 2, 3, 4})


@dataclass(frozen=True)
class HostCapabilities:
    """Explicit CMSF2 host runtime capability flags (decoupled from source title)."""
    wave1_terrain_unlock: bool = False
    wave2_foliage_union: bool = False
    wave3_facade_style_union: bool = False
    wave3_roof_style_union: bool = False
    wave3_indep_buildings: bool = False
    weather_climate: bool = False
    weather_climate_snow: bool = False
    roof_crosswalk_id: str = ""
    roof_crosswalk: dict[int, int] = field(default_factory=dict)
    supported_indep_ids: frozenset[int] = field(default_factory=frozenset)
    indep_per_id_caps: dict[int, dict[str, Any]] = field(default_factory=dict)
    official_flavor_variant_counts: dict[int, int] = field(default_factory=dict)
    supported_weather_ids: frozenset[int] = field(default_factory=lambda: NATIVE_WEATHER_IDS)
    supported_ground_ids: frozenset[int] = field(default_factory=lambda: NATIVE_GROUND_IDS)
    supported_years: tuple[int, ...] = NATIVE_YEARS
    supported_months: frozenset[int] = field(default_factory=lambda: NATIVE_MONTHS)
    supported_temperatures: frozenset[int] = field(default_factory=lambda: NATIVE_TEMPERATURES)


AIO_PROFILE_CAPABILITIES: dict[str, HostCapabilities] = {
    "native": HostCapabilities(),
    "cmbs": HostCapabilities(
        wave1_terrain_unlock=True,
        wave2_foliage_union=True,
        wave3_facade_style_union=True,
        wave3_roof_style_union=True,
        wave3_indep_buildings=True,
        weather_climate=True,
        weather_climate_snow=False,
        roof_crosswalk_id=ROOF_CROSSWALK_V2_ID,
        roof_crosswalk=dict(CMBS_UNION_ROOF_REMAP_V2),
        supported_indep_ids=CMBS_ALL_INDEP_BUILDING_IDS,
        supported_weather_ids=frozenset(range(13)),
        supported_ground_ids=frozenset(range(5)),
        supported_years=(2008, 2017),
        supported_months=frozenset(range(12)),
        supported_temperatures=frozenset(range(6)),
    ),
}


def resolve_profile_capabilities(aio_profile: str) -> HostCapabilities:
    caps = AIO_PROFILE_CAPABILITIES.get(aio_profile)
    if caps is None:
        raise ValueError(
            f"Unsupported aio_profile {aio_profile!r}; expected one of {VALID_AIO_PROFILES}"
        )
    return caps


def resolve_pack_capabilities(
    aio_profile: str,
    pack_dir: Path | None = None,
) -> HostCapabilities:
    """Resolve host capabilities from an actual Pack manifest & data documents when given."""
    base = resolve_profile_capabilities(aio_profile)
    if aio_profile == "native" or pack_dir is None:
        return base

    pack_path = Path(pack_dir)
    manifest_path = pack_path / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Pack manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    domains = manifest.get("content_domains") or {}
    runtime_tables = open_pack_runtime_tables(pack_path)

    def domain_shipped(name: str) -> bool:
        entry = domains.get(name)
        return isinstance(entry, dict) and entry.get("status") == "declared_and_shipped"

    w1 = domain_shipped("wave1_map_assets")
    w2 = domain_shipped("wave2_foliage_assets")
    w3_bldg = domain_shipped("wave3_building_assets")
    w3_indep = domain_shipped("wave3_indep_building_assets")

    roof_union = False
    roof_cw_id = ""
    roof_cw: dict[int, int] = {}
    if w3_bldg:
        b_dom = domains["wave3_building_assets"]
        roof_doc_rel = b_dom.get("roof_document")
        if isinstance(roof_doc_rel, str) and roof_doc_rel.strip():
            roof_doc_path = pack_path / roof_doc_rel
            if roof_doc_path.is_file():
                roof_doc = json.loads(roof_doc_path.read_text(encoding="utf-8"))
                if roof_doc.get("schema") != "aio.wave3-roof-style-union.v1":
                    raise ValueError(f"Invalid roof_document schema in {roof_doc_path}")
                roof_cw_id = str(roof_doc.get("crosswalk_id") or "")
                raw_cw = roof_doc.get("crosswalk")
                if not isinstance(raw_cw, dict) or not raw_cw:
                    raise ValueError(f"Missing crosswalk dictionary in {roof_doc_path}")
                roof_cw = {int(k): int(v) for k, v in raw_cw.items()}
                roof_union = True
            elif runtime_tables is not None:
                rt_cw_id = runtime_tables.read_roof_crosswalk_id()
                if not rt_cw_id:
                    raise ValueError(
                        f"Declared roof_document missing and section 50 absent in {runtime_tables.path}"
                    )
                declared_cw_id = str(b_dom.get("roof_crosswalk_id") or "")
                if declared_cw_id and declared_cw_id != rt_cw_id:
                    raise ValueError(
                        f"Manifest roof_crosswalk_id {declared_cw_id!r} != binary section 50 {rt_cw_id!r}"
                    )
                roof_cw_id = rt_cw_id
                roof_cw = (
                    dict(CMBS_UNION_ROOF_REMAP_V2)
                    if roof_cw_id == ROOF_CROSSWALK_V2_ID
                    else dict(CMBS_UNION_ROOF_REMAP_V1)
                )
                roof_union = True
            else:
                raise FileNotFoundError(f"Declared roof_document missing: {roof_doc_path}")
        else:
            roof_union = True
            roof_cw_id = str(b_dom.get("roof_crosswalk_id") or ROOF_CROSSWALK_V1_ID)
            roof_cw = (
                dict(CMBS_UNION_ROOF_REMAP_V2)
                if roof_cw_id == ROOF_CROSSWALK_V2_ID
                else dict(CMBS_UNION_ROOF_REMAP_V1)
            )
    elif w3_indep:
        roof_union = True
        roof_cw_id = (runtime_tables.read_roof_crosswalk_id() if runtime_tables is not None else None) or ROOF_CROSSWALK_V1_ID
        roof_cw = (
            dict(CMBS_UNION_ROOF_REMAP_V2)
            if roof_cw_id == ROOF_CROSSWALK_V2_ID
            else dict(CMBS_UNION_ROOF_REMAP_V1)
        )

    indep_ids: frozenset[int] = frozenset()
    per_id_caps: dict[int, dict[str, Any]] = {}
    if w3_indep:
        i_dom = domains["wave3_indep_building_assets"]
        caps_rel = i_dom.get("capabilities_document")
        if isinstance(caps_rel, str) and caps_rel.strip():
            caps_path = pack_path / caps_rel
            if caps_path.is_file():
                caps_doc = json.loads(caps_path.read_text(encoding="utf-8"))
            elif runtime_tables is not None:
                caps_doc = runtime_tables.read_indep_capabilities()
                if caps_doc is None:
                    raise ValueError(
                        f"Declared capabilities_document missing and REF_CAPABILITY absent in {runtime_tables.path}"
                    )
            else:
                raise FileNotFoundError(f"Declared capabilities_document missing: {caps_path}")
            if caps_doc.get("schema") != "aio.wave3-indep-capabilities.v1":
                raise ValueError(f"Invalid indep capabilities schema in {caps_path}")
            raw_per = caps_doc.get("per_id") or {}
            per_id_caps = {int(k): dict(v) for k, v in raw_per.items()}
            declared = caps_doc.get("supported_indep_ids")
            if isinstance(declared, list):
                indep_ids = frozenset(int(x) for x in declared)
            else:
                indep_ids = frozenset(per_id_caps.keys())
        else:
            declared = i_dom.get("supported_indep_ids") or [200, 201, 204]
            indep_ids = frozenset(int(x) for x in declared)

    official_flavor_variant_counts: dict[int, int] = {}
    if w1:
        w1_dom = domains["wave1_map_assets"]
        w1_doc_rel = w1_dom.get("document")
        if isinstance(w1_doc_rel, str) and w1_doc_rel.strip():
            w1_doc_path = pack_path / w1_doc_rel
            if w1_doc_path.is_file():
                w1_doc = json.loads(w1_doc_path.read_text(encoding="utf-8"))
                raw_fc = w1_doc.get("official_flavor_variant_counts") or {}
                if isinstance(raw_fc, dict):
                    official_flavor_variant_counts = {int(k): int(v) for k, v in raw_fc.items()}
            elif runtime_tables is not None:
                w1_doc = runtime_tables.read_wave1_unlock()
                if w1_doc is None:
                    raise CompileError(
                        f"Declared wave1_map_assets missing and section 9 absent in {runtime_tables.path}"
                    )
                raw_fc = w1_doc.get("official_flavor_variant_counts") or {}
                if isinstance(raw_fc, dict):
                    official_flavor_variant_counts = {int(k): int(v) for k, v in raw_fc.items()}

    # Explicit weather_climate capability resolution (never inferred from wave1_map_assets).
    wc_enabled = False
    wc_snow = False
    wc_weather: set[int] = set(NATIVE_WEATHER_IDS)
    wc_ground: set[int] = set(NATIVE_GROUND_IDS)
    wc_years: set[int] = set(NATIVE_YEARS)
    wc_months: set[int] = set(NATIVE_MONTHS)
    wc_temps: set[int] = set(NATIVE_TEMPERATURES)
    if domain_shipped("weather_climate"):
        wc_dom = domains["weather_climate"]
        wc_rel = wc_dom.get("document")
        if not isinstance(wc_rel, str) or not wc_rel.strip():
            raise ValueError(f"Missing content_domains.weather_climate.document in {manifest_path}")
        wc_path = pack_path / wc_rel
        if wc_path.is_file():
            wc_doc = json.loads(wc_path.read_text(encoding="utf-8"))
        elif runtime_tables is not None:
            wc_doc = runtime_tables.read_weather_unlock()
            if wc_doc is None:
                raise ValueError(
                    f"Declared weather_climate document missing and section 8 absent in {runtime_tables.path}"
                )
        else:
            raise FileNotFoundError(f"Declared weather_climate document missing: {wc_path}")
        if wc_doc.get("schema") != "aio.weather-climate-unlock.v1":
            raise ValueError(f"Invalid weather_climate schema in {wc_path}")
        if wc_doc.get("snow_supported") is True:
            raise ValueError(f"Snow weather_climate is unsupported in this release ({wc_path})")
        wc_enabled = True
        wc_snow = False
        wc_weather.update(int(x) for x in (wc_doc.get("weather_ids") or []) if 0 <= int(x) < 13)
        wc_ground.update(int(x) for x in (wc_doc.get("ground_ids") or []) if 0 <= int(x) < 5)
        wc_years.update(int(x) for x in (wc_doc.get("years") or []))
        wc_months.update(int(x) for x in (wc_doc.get("months") or []) if 0 <= int(x) < 12)
        wc_temps.update(int(x) for x in (wc_doc.get("temperatures") or []) if 0 <= int(x) <= 6)

    return HostCapabilities(
        wave1_terrain_unlock=w1,
        wave2_foliage_union=w2,
        wave3_facade_style_union=w3_bldg,
        wave3_roof_style_union=roof_union,
        wave3_indep_buildings=w3_indep,
        weather_climate=wc_enabled,
        weather_climate_snow=wc_snow,
        roof_crosswalk_id=roof_cw_id,
        roof_crosswalk=roof_cw,
        supported_indep_ids=indep_ids,
        indep_per_id_caps=per_id_caps,
        official_flavor_variant_counts=official_flavor_variant_counts,
        supported_weather_ids=frozenset(wc_weather),
        supported_ground_ids=frozenset(wc_ground),
        supported_years=tuple(sorted(wc_years)),
        supported_months=frozenset(wc_months),
        supported_temperatures=frozenset(wc_temps),
    )

# CMBS-active ground codes (code_6bit) whose row_flag == 0 in CMSF2 0x00A53054.
# Tuple: (cmbs_name, cmsf2_target_code, cmsf2_target_name)
CMBS_TO_CMSF2_GROUND: dict[int, tuple[str, int, str]] = {
    9: ("clover", 7, "grass"),
    10: ("flowers", 11, "grass tall"),
    14: ("grass extra tall", 13, "grass tall weeds"),
    29: ("cobblestones", 19, "pavement2"),
    46: ("grass extra tall yellow", 12, "grass tall yellow"),
}

# CMBS foliage code layout (0x00A622C0, 11 species):
#   0: none, 1..24: tree1..tree6, 25..28: tree7, 29..32: tree8, 33..44: bush1..bush3.
# CMSF2 native foliage layout (0x00A7C860, 9 species):
#   0: none, 1..24: tree1..tree6, 25..36: bush1..bush3.
# Wave 2 append-only union adds fixed host codes:
#   37..40: tree7 (species_id=9), 41..44: tree8 (species_id=10).
CMBS_FOLIAGE_TREE7_RANGE = range(25, 29)
CMBS_FOLIAGE_TREE8_RANGE = range(29, 33)
CMBS_FOLIAGE_BUSH_RANGE = range(33, 45)

# CMBS-active flavor objects (category_i8, 0x00ADEDD4 active=1 in CMBS, active=0 in CMSF2).
# Tuple: (cmbs_name, cmsf2_target_cat, cmsf2_target_name)
CMBS_TO_CMSF2_FLAVOR: dict[int, tuple[str, int, str]] = {
    34: ("gravestone", 16, "rock"),
    35: ("handcart", 9, "junk"),
    36: ("haystack", 17, "sack"),
    37: ("roadside", 15, "roadsign"),
    38: ("shed", 18, "shelter"),
    39: ("wood-pile", 10, "log"),
    40: ("milestone", 16, "rock"),
    41: ("streetlamp", 19, "streetlight"),
    42: ("streetsign", 15, "roadsign"),
    43: ("cart", 9, "junk"),
    44: ("monument", 8, "fountain"),
    45: ("plant", 21, "stump"),
    46: ("poster", 15, "roadsign"),
    47: ("garden", 21, "stump"),
    48: ("fountain large", 8, "fountain"),
    49: ("farm", 12, "pallet"),
    50: ("stove", 7, "drum"),
    52: ("farmb", 6, "crate"),
    53: ("roadsideb", 15, "roadsign"),
    54: ("barrier", 6, "crate"),
    55: ("vehicle", 9, "junk"),
}


@dataclass
class MappingAudit:
    """Audits every semantic remap and records 3-way asset provenance."""
    aio_profile: str = "native"
    capabilities: HostCapabilities | None = None
    ground_remaps: Counter[str] = field(default_factory=Counter)
    foliage_remaps: Counter[str] = field(default_factory=Counter)
    flavor_remaps: Counter[str] = field(default_factory=Counter)
    facade_remaps: Counter[str] = field(default_factory=Counter)
    building_type_remaps: Counter[str] = field(default_factory=Counter)
    roof_style_remaps: Counter[str] = field(default_factory=Counter)
    independent_building_fallbacks: Counter[str] = field(default_factory=Counter)
    official_unlisted_flavor_variants: Counter[str] = field(default_factory=Counter)
    building_wall_bool_losses: list[dict[str, Any]] = field(default_factory=list)
    lossy: bool = False
    host_reused: dict[str, Counter[str]] = field(
        default_factory=lambda: {"ground": Counter(), "foliage": Counter(), "building_facades": Counter()}
    )
    pack_provided: dict[str, Counter[str]] = field(
        default_factory=lambda: {"flavor_objects": Counter(), "foliage": Counter(), "building_facades": Counter()}
    )
    missing_assets: dict[str, Counter[str]] = field(
        default_factory=lambda: {
            "ground": Counter(),
            "foliage": Counter(),
            "flavor_objects": Counter(),
            "building_types": Counter(),
            "building_facades": Counter(),
            "building_roofs": Counter(),
            "independent_buildings": Counter(),
        }
    )

    def __post_init__(self) -> None:
        if self.capabilities is None:
            self.capabilities = resolve_profile_capabilities(self.aio_profile)

    def map_ground(self, code_6bit: int) -> int:
        entry = CMBS_TO_CMSF2_GROUND.get(code_6bit)
        if entry is None:
            return code_6bit
        src_name, dst_code, dst_name = entry
        if self.capabilities.wave1_terrain_unlock and code_6bit in WAVE1_UNLOCKED_GROUNDS:
            self.host_reused["ground"][f"{code_6bit}:{src_name}"] += 1
            return code_6bit
        self.ground_remaps[f"{code_6bit}({src_name})->{dst_code}({dst_name})"] += 1
        self.missing_assets["ground"][f"{code_6bit}:{src_name}"] += 1
        return dst_code

    def map_foliage(self, field_7bit: int) -> int:
        if field_7bit <= 24:
            return field_7bit
        # CMBS 33..44 (bush1..bush3) -> CMSF2 native 25..36 (bush1..bush3) in ALL profiles.
        if field_7bit in CMBS_FOLIAGE_BUSH_RANGE:
            dst = field_7bit - 8
            bush_idx = 1 + (dst - 25) // 4
            self.foliage_remaps[f"{field_7bit}(bush{bush_idx})->{dst}(bush{bush_idx})"] += 1
            self.host_reused["foliage"][f"{field_7bit}->host:{dst}(bush{bush_idx})"] += 1
            return dst
        # CMBS 25..28 (tree7) and 29..32 (tree8)
        if field_7bit in CMBS_FOLIAGE_TREE7_RANGE or field_7bit in CMBS_FOLIAGE_TREE8_RANGE:
            species = "tree7" if field_7bit in CMBS_FOLIAGE_TREE7_RANGE else "tree8"
            if self.capabilities.wave2_foliage_union:
                dst = field_7bit + 12  # fixed host codes 37..40 (tree7), 41..44 (tree8)
                self.foliage_remaps[f"{field_7bit}({species})->{dst}({species})"] += 1
                self.pack_provided["foliage"][f"{dst}:{species}"] += 1
                return dst
            # Fallback to CMSF2 tree5 (17..20) or tree6 (21..24) preserving density variant
            dst = (17 + (field_7bit - 25)) if species == "tree7" else (21 + (field_7bit - 29))
            dst_name = "tree5" if species == "tree7" else "tree6"
            self.foliage_remaps[f"{field_7bit}({species})->{dst}({dst_name})"] += 1
            self.missing_assets["foliage"][f"{field_7bit}:{species}"] += 1
            return dst
        # Unexpected out-of-range foliage code
        dst = 19
        self.foliage_remaps[f"{field_7bit}->19"] += 1
        self.missing_assets["foliage"][f"foliage_{field_7bit}"] += 1
        return dst

    def map_flavor(self, category_i8: int, *, remap_inactive: bool = True) -> int:
        entry = CMBS_TO_CMSF2_FLAVOR.get(category_i8)
        if entry is None:
            return category_i8
        src_name, dst_cat, dst_name = entry
        if self.capabilities.wave1_terrain_unlock and category_i8 in WAVE1_UNLOCKED_FLAVORS:
            self.pack_provided["flavor_objects"][f"{category_i8}:{src_name}"] += 1
            return category_i8
        self.missing_assets["flavor_objects"][f"{category_i8}:{src_name}"] += 1
        if not remap_inactive:
            return category_i8
        self.flavor_remaps[f"{category_i8}({src_name})->{dst_cat}({dst_name})"] += 1
        return dst_cat

    def note_flavor_variant(self, category_i8: int, variant_0based_i8: int) -> None:
        """Record a non-blocking notice when a flavor variant is outside official archives."""
        counts = self.capabilities.official_flavor_variant_counts
        if not counts:
            return
        max_variants = counts.get(category_i8)
        if max_variants is None:
            return
        if variant_0based_i8 < 0 or variant_0based_i8 >= max_variants:
            entry = CMBS_TO_CMSF2_FLAVOR.get(category_i8)
            label = f"{category_i8}:{entry[0]}" if entry is not None else f"{category_i8}"
            key = f"{label}:variant_{variant_0based_i8 + 1}(raw={variant_0based_i8},official_max={max_variants})"
            self.official_unlisted_flavor_variants[key] += 1

    def map_facade(self, facade_u8: int) -> int:
        if self.capabilities.wave3_facade_style_union:
            dst = CMBS_TO_CMSF2_FACADE_CROSSWALK.get(facade_u8)
            if dst is None:
                raise ValueError(
                    f"Unmapped CMBS facade style ID {facade_u8} for crosswalk {FACADE_CROSSWALK_ID}"
                )
            if dst != facade_u8:
                self.facade_remaps[f"{facade_u8}->{dst}"] += 1
            if dst <= MAX_CMSF2_FACADE:
                self.host_reused["building_facades"][f"{facade_u8}->host:{dst}"] += 1
            else:
                self.pack_provided["building_facades"][f"{facade_u8}->union:{dst}"] += 1
            return dst
        if facade_u8 <= MAX_CMSF2_FACADE:
            return facade_u8
        dst = 1 + ((facade_u8 - 1) % MAX_CMSF2_FACADE)
        self.facade_remaps[f"{facade_u8}->{dst}"] += 1
        self.missing_assets["building_facades"][f"facade_{facade_u8}"] += 1
        return dst

    def record_wall_bool_loss(
        self, building_idx: int, floor_idx: int, wall_idx: int, raw_bool: int
    ) -> None:
        self.lossy = True
        self.building_wall_bool_losses.append({
            "building_index": building_idx,
            "floor_index": floor_idx,
            "wall_index": wall_idx,
            "cmbs_wall_field2_bool": raw_bool,
        })

    def map_roof_style(self, roof_u8: int) -> int:
        assert self.capabilities is not None
        if self.capabilities.wave3_roof_style_union:
            cw = self.capabilities.roof_crosswalk
            if cw and roof_u8 in cw:
                dst = cw[roof_u8]
                if dst != roof_u8:
                    self.roof_style_remaps[f"{roof_u8}->union:{dst}"] += 1
                    self.pack_provided.setdefault("building_roofs", Counter())[
                        f"{roof_u8}->union:{dst}"
                    ] += 1
                else:
                    self.host_reused.setdefault("building_roofs", Counter())[
                        f"{roof_u8}->host:{dst}"
                    ] += 1
                return dst
            if (
                self.capabilities.roof_crosswalk_id != ROOF_CROSSWALK_V2_ID
                and 0 <= roof_u8 <= MAX_CMSF2_ROOF_STYLE
            ):
                return roof_u8
        elif 0 <= roof_u8 <= MAX_CMSF2_ROOF_STYLE:
            return roof_u8
        self.lossy = True
        self.roof_style_remaps[f"{roof_u8}->0"] += 1
        self.missing_assets["building_roofs"][f"roof_{roof_u8}"] += 1
        return 0

    def record_independent_building_preserved(self, indep_id: int) -> None:
        self.pack_provided.setdefault("independent_buildings", Counter())[
            f"indep_{indep_id}"
        ] += 1

    def record_independent_building(self, indep_id: int, *, dropped: bool) -> None:
        self.lossy = True
        action = "dropped" if dropped else "modular_fallback"
        self.independent_building_fallbacks[f"indep_{indep_id}->{action}"] += 1
        self.missing_assets["independent_buildings"][f"indep_{indep_id}"] += 1

    def record_building_type_remap(self, src_type: int, dst_type: int) -> None:
        self.lossy = True
        self.building_type_remaps[f"{src_type}->{dst_type}"] += 1
        self.missing_assets["building_types"][f"btype_{src_type}"] += 1

    def audit_climate_requirements(self, reqs: dict[str, Any] | None) -> None:
        """Record weather_climate gaps against resolved HostCapabilities."""
        if not reqs:
            return
        caps = self.capabilities
        assert caps is not None
        weather = int(reqs["weather"])
        ground = int(reqs["ground"])
        year = int(reqs["year"])
        month = int(reqs["month"])
        temp = int(reqs["temperature"])
        bucket = self.missing_assets.setdefault("weather_climate", Counter())
        if weather >= 13 and not caps.weather_climate_snow:
            bucket[f"snow_weather:{weather}"] += 1
        elif weather not in caps.supported_weather_ids:
            bucket[f"weather:{weather}"] += 1
        if ground >= 5 and not caps.weather_climate_snow:
            bucket[f"snow_ground:{ground}"] += 1
        elif ground not in caps.supported_ground_ids:
            bucket[f"ground:{ground}"] += 1
        if year not in caps.supported_years:
            bucket[f"year:{year}"] += 1
        if month not in caps.supported_months:
            bucket[f"month:{month + 1}"] += 1
        if temp not in caps.supported_temperatures:
            bucket[f"temperature:{temp}"] += 1

    def to_dict(self) -> dict[str, Any]:
        host_reused = {d: dict(c) for d, c in self.host_reused.items() if c}
        pack_provided = {d: dict(c) for d, c in self.pack_provided.items() if c}
        missing = {d: dict(c) for d, c in self.missing_assets.items() if c}
        return {
            "aio_profile": self.aio_profile,
            "ground_remaps": dict(self.ground_remaps),
            "foliage_remaps": dict(self.foliage_remaps),
            "flavor_remaps": dict(self.flavor_remaps),
            "facade_remaps": dict(self.facade_remaps),
            "building_type_remaps": dict(self.building_type_remaps),
            "roof_style_remaps": dict(self.roof_style_remaps),
            "independent_building_fallbacks": dict(self.independent_building_fallbacks),
            "official_unlisted_flavor_variants": (
                {
                    "status": "native_fallback_preserved",
                    "note": "not listed in the official archive; the native fallback is preserved",
                    "counts": dict(self.official_unlisted_flavor_variants),
                }
                if self.official_unlisted_flavor_variants
                else {}
            ),
            "lossy": self.lossy,
            "building_wall_bool_losses": self.building_wall_bool_losses,
            "asset_provenance": {
                "host_reused": host_reused,
                "pack_provided": pack_provided,
                "missing_assets": missing,
            },
            "aio_asset_gaps": missing,
        }
