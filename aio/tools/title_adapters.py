#!/usr/bin/env python3
"""Static title adapters, B03 version/layout preflight gates, and B04 consumer boundary checks."""

from __future__ import annotations

from dataclasses import dataclass
import json
import math
from pathlib import Path
import re
import struct
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from pack_runtime_context import REPO_ROOT, TargetPublishContext
from ammo_row_crosswalk import DESC_EFFECT_IGNORED as _DESC_EFFECT_IGNORED

SUPPORTED_TITLES: Tuple[str, ...] = ("cmbs", "cmcw", "cmbn", "cmrt", "cmfi", "cmfb")
HOST_TITLES: Tuple[str, ...] = ("cmsf2",)

TARGET_HOST_PE: Dict[str, Any] = {
    "file_name": "CM Shock Force 2.exe",
    "version": "v2.13",
    "machine": 0x014C,
    "image_base": 0x00400000,
    "size_of_image": 0x00B3E000,
    "file_size": 11469072,
    "timestamp": 0x6993626B,
}


class VersionLayoutGateError(ValueError):
    """Raised on B03 source/host version or layout mismatch before any producer runs."""


class TitleAdapterGateError(ValueError):
    """Raised on B04 unknown/unimplemented title adapters or consumer-boundary blocks."""


@dataclass(frozen=True)
class VersionLayoutProfile:
    # The CMBS (source) game release string is deliberately absent: the shipped
    # export path never asserts one. Only the PE/file identity and the row
    # geometry below are structural facts this gate can check.
    expected_pe_name: str
    expected_pe_size: int
    expected_pe_image_base: int
    expected_pe_size_of_image: int
    expected_pe_timestamp: int
    expected_row_sizes: Tuple[Tuple[str, int], ...] = ()


@dataclass(frozen=True)
class RuntimeSupportBinding:
    domain: str
    dispatch_index: int
    target_host_version: str
    branch_name: str
    required_child_ids: Tuple[int, ...] = ()
    middleware_symbol: str = ""
    enforced: bool = False
    feature: str = ""
    parent_source_id: Optional[int] = None
    child_persistent_key_crosschecks: Tuple[Tuple[int, int], ...] = ()
    required_descriptors: Tuple[int, ...] = ()


@dataclass(frozen=True)
class ConsumerBoundarySpec:
    """Reject invalid mappings and known missing runtime branches.

    Cross-title behaviour certification is reported as a warning, not an
    admission whitelist. Structural data and required runtime bindings remain
    mandatory.
    """

    trimmed_class38_branches: Dict[int, Dict[str, Any]]
    sentinel_class38_branches: Dict[int, Dict[str, Any]]
    runtime_support_bindings: Tuple[RuntimeSupportBinding, ...] = ()
    verified_unread_descriptor_tail_offsets: Tuple[int, ...] = ()
    # Consumer descriptor rows are a 76-byte view starting at physical +0x04, so
    # cls(+8) is at view +0x04; physical rows carry cls(+8) at +0x08.
    descriptor_consumer_view_offset: int = 0x04
    descriptor_consumer_view_bytes: int = 76


@dataclass(frozen=True)
class TitleAdapter:
    title: str
    upper_title: str
    implemented: bool
    identity_token_band: Tuple[int, int]
    runtime_formation_token_band: Optional[Tuple[int, int]]
    nations_rel_path: Optional[str]
    pool_reference_rel_path: Optional[str]
    source_manifest_rel_path: Optional[str]
    version_profile: Optional[VersionLayoutProfile]
    consumer_boundaries: ConsumerBoundarySpec
    missing_adapter_domains: Tuple[str, ...] = ()
    producers: Tuple[Tuple[str, str], ...] = ()
    evidence_rel_paths: Tuple[Tuple[str, str], ...] = ()
    resource_prefix: Optional[str] = None

    def _require_implemented(self, purpose: str) -> None:
        if not self.implemented:
            missing = ", ".join(self.missing_adapter_domains)
            raise TitleAdapterGateError(
                f"title '{self.title}' is not implemented for {purpose} (B04): missing adapter "
                f"domains [{missing}]; CMBS conversion rules are never applied to {self.upper_title}"
            )

    def producer(self, domain: str) -> str:
        self._require_implemented(f"producer:{domain}")
        mapping = dict(self.producers)
        if domain not in mapping:
            raise TitleAdapterGateError(
                f"title '{self.title}' has no registered producer for domain {domain!r}"
            )
        return mapping[domain]

    def has_producer(self, domain: str) -> bool:
        if not self.implemented:
            return False
        return domain in dict(self.producers)

    def _evidence_rel_path(self, key: str, default_rel: str) -> str:
        self._require_implemented(f"evidence:{key}")
        mapping = dict(self.evidence_rel_paths)
        return mapping.get(key, default_rel)

    def source_fields_path(self, export_dir: Path) -> Path:
        self._require_implemented("source_fields_path")
        return Path(export_dir) / "source_fields" / f"{self.title}_source_fields.json"

    def raw_vehicles_path(self, export_dir: Path) -> Path:
        self._require_implemented("raw_vehicles_path")
        return Path(export_dir) / "raw" / f"{self.title}_vehicles.json"

    def sourcerecords_vehicles_path(self, aio_root: Path) -> Path:
        return Path(aio_root) / self._evidence_rel_path(
            "sourcerecords_vehicles", f"db/sourcerecords/{self.title}_vehicles.json"
        )

    def stage2_vehicles_path(self, db_dir: Path) -> Path:
        return Path(db_dir) / self._evidence_rel_path(
            "stage2_vehicles", f"derived/materialized_vehicles/{self.title}_stage2.json"
        )

    def formations_path(self, db_dir: Path) -> Path:
        return Path(db_dir) / self._evidence_rel_path(
            "formations", f"formations/{self.title}.json"
        )

    def role_bindings_path(self, aio_root: Path) -> Path:
        return Path(aio_root) / self._evidence_rel_path(
            "role_bindings", f"db/derived/infantry/{self.title}_personnel_role_catalog_wave62.json"
        )

    def equipment_capture_path(self, db_dir: Path) -> Path:
        return Path(db_dir) / self._evidence_rel_path(
            "equipment_capture", f"derived/infantry/{self.title}_equipment_wave27.json"
        )

    def smallarm_capture_path(self, db_dir: Path) -> Path:
        return Path(db_dir) / self._evidence_rel_path(
            "smallarm_capture", f"derived/infantry/{self.title}_smallarm_kind1_wave34.json"
        )

    def ammo_capture_path(self, db_dir: Path) -> Path:
        return Path(db_dir) / self._evidence_rel_path(
            "ammo_capture", f"derived/equipment/{self.title}_ammo_ghidra.json"
        )

    def grenade_catalog_path(self, db_dir: Path) -> Path:
        return Path(db_dir) / self._evidence_rel_path(
            "grenade_catalog", f"derived/equipment/{self.title}_grenades.json"
        )

    def grenade_crosswalk_path(self, db_dir: Path) -> Path:
        return Path(db_dir) / self._evidence_rel_path(
            "grenade_crosswalk", f"derived/equipment/{self.title}_to_cmsf2_grenade_crosswalk.json"
        )

    def source_manifest_path(self, aio_root: Path) -> Path:
        self._require_implemented("source_manifest_path")
        if not self.source_manifest_rel_path:
            raise TitleAdapterGateError(
                f"title '{self.title}' has no source_manifest_rel_path configured"
            )
        return Path(aio_root) / self.source_manifest_rel_path

    def primary_model_name_views_path(self, aio_root: Path) -> Path:
        return Path(aio_root) / self._evidence_rel_path(
            "primary_model_name_views", f"analysis/primary_model_name_views_{self.title}_cmsf2.json"
        )

    def source_names_path(self, aio_root: Path) -> Path:
        return Path(aio_root) / self._evidence_rel_path(
            "source_names", f"db/dictionaries/{self.title}_names.json"
        )

    def source_strings_path(self, repo_root: Path) -> Path:
        return Path(repo_root) / self._evidence_rel_path(
            "source_strings", f"analysis/{self.title}_strings.txt"
        )

    def pool_capture_path(self, db_dir: Path) -> Path:
        return Path(db_dir) / self._evidence_rel_path(
            "pool_capture", f"derived/infantry/{self.title}_reachable_wave27.json"
        )

    def support_capture_path(self, db_dir: Path) -> Path:
        return Path(db_dir) / self._evidence_rel_path(
            "support_capture", f"derived/infantry/{self.title}_support_wave27.json"
        )

    def stations_capture_path(self, db_dir: Path) -> Path:
        return Path(db_dir) / self._evidence_rel_path(
            "stations_capture", f"derived/stations/{self.title}_reachable.json"
        )

    def source_graph_path(self, db_dir: Path) -> Path:
        return Path(db_dir) / self._evidence_rel_path(
            "source_graph", f"derived/deps_graph_{self.title}.json"
        )

    def vehicle_units_path(self, db_dir: Path) -> Path:
        return Path(db_dir) / self._evidence_rel_path(
            "vehicle_units", f"units/{self.title}_vehicles.json"
        )

    def profile_rows_capture_path(self, aio_root: Path) -> Path:
        return Path(aio_root) / self._evidence_rel_path(
            "profile_rows_capture", f"analysis/porting_wave55_native_{self.title}.json"
        )

    def open_source_catalog(
        self,
        db_dir: Path,
        *,
        crew_view_source: Optional[Path] = None,
        cache_dir: Optional[Path] = None,
        profile_rows_capture: Optional[Path] = None,
    ) -> Any:
        self._require_implemented("source_catalog")
        from closure_source_catalog import ClosureSourceCatalog

        return ClosureSourceCatalog(
            db_dir,
            crew_view_source=crew_view_source,
            title=self.title,
            cache_dir=cache_dir,
            profile_rows_capture=profile_rows_capture,
        )

    def resource_key(self, stem: str) -> str:
        self._require_implemented("resource_key")
        prefix = self.resource_prefix or f"aio_{self.title}_"
        return f"{prefix}{stem}"

    def archive_name(self, kind: str) -> str:
        self._require_implemented("archive_name")
        return f"z_aio_{self.title}_{kind}.brz"


_EMPTY_CONSUMER_BOUNDARIES = ConsumerBoundarySpec(
    trimmed_class38_branches={},
    sentinel_class38_branches={},
    runtime_support_bindings=(),
)

_CMBS_CONSUMER_BOUNDARIES = ConsumerBoundarySpec(
    trimmed_class38_branches={
        27: {
            "branch_name": "Projectile::Step[0x1b]",
            "host_rva": "0x00665270->0x006653AE",
            "source_rva": "0x0066CA80->0x0066CC34",
            "required_child_ammo_ids": (475,),
            "note": (
                "CMSF2 v2.13 Projectile::Step (0x00665270) trims class38=27 (0x1b) "
                "to default exit 0x006653AE while CMBS branch 0x0066CC34 executes "
                "top-attack guidance and hardcodes child ammo 475 (0x1DB)"
            ),
        },
        30: {
            "branch_name": "Projectile::Step[0x1e]",
            "host_rva": "0x00665270->0x006653AE",
            "source_rva": "0x0066CA80->0x0066CC23",
            "required_child_ammo_ids": (),
            "note": (
                "CMSF2 v2.13 Projectile::Step trims class38=30 (0x1e) to default exit "
                "0x006653AE"
            ),
        },
    },
    sentinel_class38_branches={
        40: {
            "branch_name": "Proj::Detonate[0x28]",
            "host_sentinel": 43,
            "note": (
                "CMBS sentinel class38=40 (0x28) collides with CMSF2 sentinel 43 "
                "(0x2B) in Proj::Detonate/Sub666c90/Sub66d900 and is blocked without "
                "explicit host remapping/support"
            ),
        },
    },
    runtime_support_bindings=(
        RuntimeSupportBinding(
            domain="ammo_class38",
            dispatch_index=27,
            target_host_version="v2.13",
            branch_name="Projectile::Step[0x1b]",
            required_child_ids=(475,),
            middleware_symbol="aio::InstallTow2bRepair",
            enforced=True,
            feature="tow2b_class27_efp",
            parent_source_id=474,
            # Host persistent key for 475 is allocated per closure (e.g. 532 via token_keep
            # or 677 via token_remap_unused_nonzero on collision); verified dynamically below
            # against ammo_native_rows +0x10 and emitted into manifest runtime_support_requirements.
            child_persistent_key_crosschecks=(),
            required_descriptors=(36,),
        ),
    ),
    descriptor_consumer_view_offset=0x04,
    descriptor_consumer_view_bytes=76,
)

_UNIMPLEMENTED_DOMAINS: Tuple[str, ...] = (
    "source_layout_profile",
    "nations_table",
    "identity_graph",
    "purchase_axis",
    "domain_producers",
    "resource_request_keys",
)

_CMBS_PRODUCERS: Tuple[Tuple[str, str], ...] = (
    ("names", "materialize_cmbs_names.py"),
    ("vehicle_assets", "materialize_cmbs_vehicle_assets.py"),
    ("vehicle_rows", "vehicle_row_crosswalk.py"),
    ("vehicle_structural_map", "vehicle_template_structural_map.py"),
    ("vehicle_materialized", "export_materialized_vehicle_records.py"),
    ("pool_crew_rows", "export_pool_crew_source_rows.py"),
    ("personnel_graph", "personnel_source_graph.py"),
    ("personnel_rows", "build_root_personnel_rows.py"),
    ("personnel_appearance", "build_cmbs_personnel_appearance_private_rows.py"),
    ("personnel_skins", "materialize_cmbs_personnel_skins.py"),
    ("personnel_body", "materialize_cmbs_personnel_body.py"),
    ("personnel_groups", "convert_cmbs_personnel_groups.py"),
    ("crew_templates", "convert_cmbs_personnel_groups.py"),
    ("smallarm", "convert_cmbs_smallarm_records.py"),
    ("smallarm_silhouettes", "materialize_cmbs_smallarm_silhouettes.py"),
    ("primary_requests", "source_primary_weapon_requests.py"),
    ("primary_records", "materialize_cmbs_primary_records.py"),
    ("primary_models", "materialize_cmbs_primary_models.py"),
    ("primary_resources", "convert_cmbs_primary_resources.py"),
    ("resource_manifest", "build_resource_manifest.py"),
    ("d38_combination_pairs", "emit_d38_combination_pairs.py"),
    ("ammo_and_primary", "materialize_primary_and_ammo_pack.py"),
    ("support_crosswalk", "convert_cmbs_support_crosswalk.py"),
    ("weapons", "build_cmbs_weapons.py"),
    ("grenade_catalog", "export_grenade_catalog.py"),
    ("grenade_rows", "convert_cmbs_grenade_runtime_rows.py"),
    ("grenade_assets", "materialize_cmbs_grenade_assets.py"),
    ("grenade_class5_pool", "convert_cmbs_grenade_class5_pool.py"),
    ("mortar_profiles", "produce_cmbs_mortar_profiles.py"),
    ("air_support", "convert_cmbs_air_support_rows.py"),
    ("fortification_minefield", "convert_cmbs_fortification_minefield_rows.py"),
    ("pool_rows", "convert_cmbs_pool_rows.py"),
    ("tag9_support_ammo", "export_tag9_support_ammo_demands.py"),
    ("wave1_map_assets", "build_cmbs_wave1_map_assets.py"),
    ("wave2_foliage_assets", "build_cmbs_wave2_foliage_assets.py"),
    ("wave3_building_assets", "build_cmbs_wave3_building_assets.py"),
    ("wave3_indep_building_assets", "build_cmbs_indep_buildings_brz.py"),
    ("visual_theme_tagged_assets", "build_mod_tag_theme_brz.py"),
    ("weather_climate", "build_cmbs_weather_climate.py"),
    ("pack_builder", "pack_builder.py"),
    ("source_parser", "parser_cmbs.py"),
)

_CMBS_EVIDENCE_REL_PATHS: Tuple[Tuple[str, str], ...] = (
    ("sourcerecords_vehicles", "db/sourcerecords/cmbs_vehicles.json"),
    ("stage2_vehicles", "derived/materialized_vehicles/cmbs_stage2.json"),
    ("formations", "formations/cmbs.json"),
    ("role_bindings", "db/derived/infantry/cmbs_personnel_role_catalog_wave62.json"),
    ("equipment_capture", "derived/infantry/cmbs_equipment_wave27.json"),
    ("smallarm_capture", "derived/infantry/cmbs_smallarm_kind1_wave34.json"),
    ("ammo_capture", "derived/equipment/cmbs_ammo_ghidra.json"),
    ("grenade_catalog", "derived/equipment/cmbs_grenades.json"),
    ("grenade_crosswalk", "derived/equipment/cmbs_to_cmsf2_grenade_crosswalk.json"),
    ("primary_model_name_views", "analysis/primary_model_name_views_cmbs_cmsf2.json"),
    ("source_names", "db/dictionaries/cmbs_names.json"),
    ("source_strings", "analysis/cmbs_strings.txt"),
    ("pool_capture", "derived/infantry/cmbs_reachable_wave27.json"),
    ("support_capture", "derived/infantry/cmbs_support_wave27.json"),
    ("stations_capture", "derived/stations/cmbs_reachable.json"),
    ("source_graph", "derived/deps_graph_cmbs.json"),
    ("vehicle_units", "units/cmbs_vehicles.json"),
    ("profile_rows_capture", "analysis/porting_wave55_native_cmbs.json"),
)

TITLE_ADAPTERS: Dict[str, TitleAdapter] = {
    "cmbs": TitleAdapter(
        title="cmbs",
        upper_title="CMBS",
        implemented=True,
        identity_token_band=(7000, 7999),
        runtime_formation_token_band=(40000, 40999),
        nations_rel_path="aio/db/nations/cmbs.json",
        pool_reference_rel_path="db/reference/cmbs_pool_reference.json",
        source_manifest_rel_path="db/derived/resource_manifests/cmbs_to_cmsf2.json",
        version_profile=VersionLayoutProfile(
            expected_pe_name="cmbs_unpacked.exe",
            expected_pe_size=10706944,
            expected_pe_image_base=0x00400000,
            expected_pe_size_of_image=0x00A36000,
            expected_pe_timestamp=0x63D83284,
            expected_row_sizes=(("vehicle", 9896), ("ammo", 108)),
        ),
        consumer_boundaries=_CMBS_CONSUMER_BOUNDARIES,
        missing_adapter_domains=(),
        producers=_CMBS_PRODUCERS,
        evidence_rel_paths=_CMBS_EVIDENCE_REL_PATHS,
        resource_prefix="aio_cmbs_",
    ),
    "cmcw": TitleAdapter(
        title="cmcw",
        upper_title="CMCW",
        implemented=False,
        identity_token_band=(20000, 21999),
        runtime_formation_token_band=None,
        nations_rel_path=None,
        pool_reference_rel_path=None,
        source_manifest_rel_path=None,
        version_profile=None,
        consumer_boundaries=_EMPTY_CONSUMER_BOUNDARIES,
        missing_adapter_domains=_UNIMPLEMENTED_DOMAINS,
    ),
    "cmbn": TitleAdapter(
        title="cmbn",
        upper_title="CMBN",
        implemented=False,
        identity_token_band=(10000, 11999),
        runtime_formation_token_band=None,
        nations_rel_path=None,
        pool_reference_rel_path=None,
        source_manifest_rel_path=None,
        version_profile=None,
        consumer_boundaries=_EMPTY_CONSUMER_BOUNDARIES,
        missing_adapter_domains=_UNIMPLEMENTED_DOMAINS,
    ),
    "cmrt": TitleAdapter(
        title="cmrt",
        upper_title="CMRT",
        implemented=False,
        identity_token_band=(12000, 13999),
        runtime_formation_token_band=None,
        nations_rel_path=None,
        pool_reference_rel_path=None,
        source_manifest_rel_path=None,
        version_profile=None,
        consumer_boundaries=_EMPTY_CONSUMER_BOUNDARIES,
        missing_adapter_domains=_UNIMPLEMENTED_DOMAINS,
    ),
    "cmfi": TitleAdapter(
        title="cmfi",
        upper_title="CMFI",
        implemented=False,
        identity_token_band=(14000, 17999),
        runtime_formation_token_band=None,
        nations_rel_path=None,
        pool_reference_rel_path=None,
        source_manifest_rel_path=None,
        version_profile=None,
        consumer_boundaries=_EMPTY_CONSUMER_BOUNDARIES,
        missing_adapter_domains=_UNIMPLEMENTED_DOMAINS,
    ),
    "cmfb": TitleAdapter(
        title="cmfb",
        upper_title="CMFB",
        implemented=False,
        identity_token_band=(18000, 19999),
        runtime_formation_token_band=None,
        nations_rel_path=None,
        pool_reference_rel_path=None,
        source_manifest_rel_path=None,
        version_profile=None,
        consumer_boundaries=_EMPTY_CONSUMER_BOUNDARIES,
        missing_adapter_domains=_UNIMPLEMENTED_DOMAINS,
    ),
}

AIO_RUNTIME_FORMATION_TOKEN_BANDS: Dict[str, Tuple[int, int]] = {
    name: adapter.runtime_formation_token_band
    for name, adapter in TITLE_ADAPTERS.items()
    if adapter.runtime_formation_token_band is not None
}


def get_title_adapter(title: str, *, allow_host: bool = False) -> TitleAdapter:
    """Resolve a registered static title adapter without dynamic discovery."""
    key = str(title or "").strip().lower()
    if key in TITLE_ADAPTERS:
        return TITLE_ADAPTERS[key]
    if allow_host and key in HOST_TITLES:
        return TitleAdapter(
            title=key,
            upper_title=key.upper(),
            implemented=False,
            identity_token_band=(1, 631),
            runtime_formation_token_band=None,
            nations_rel_path=None,
            pool_reference_rel_path=None,
            source_manifest_rel_path=None,
            version_profile=None,
            consumer_boundaries=_EMPTY_CONSUMER_BOUNDARIES,
            missing_adapter_domains=("native_host_only",),
        )
    raise TitleAdapterGateError(
        f"unregistered source title '{title}'; registered titles: {list(SUPPORTED_TITLES)}"
    )


def require_implemented_adapter(title: str, *, purpose: str = "build") -> TitleAdapter:
    """Require an implemented adapter (B04: never fall back to CMBS logic)."""
    adapter = get_title_adapter(title)
    if not adapter.implemented:
        missing = ", ".join(adapter.missing_adapter_domains)
        raise TitleAdapterGateError(
            f"title '{adapter.title}' is not implemented for {purpose} (B04): missing adapter "
            f"domains [{missing}]; CMBS conversion rules are never applied to {adapter.upper_title}"
        )
    return adapter


def read_pe_profile(exe_path: Path) -> Dict[str, Any]:
    """Read static PE32 machine, timestamp, image_base, size_of_image, and file_size."""
    path = Path(exe_path)
    if not path.is_file():
        raise VersionLayoutGateError(f"executable missing for version/layout check: {path}")
    data = path.read_bytes()
    if len(data) < 0x100 or data[:2] != b"MZ":
        raise VersionLayoutGateError(f"not a valid PE binary (missing MZ header): {path}")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 + 96 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
        raise VersionLayoutGateError(f"not a valid PE32 image: {path}")
    machine, num_sections, timestamp, _, _, opt_size, _ = struct.unpack_from(
        "<HHIIIHH", data, pe_off + 4
    )
    opt_off = pe_off + 24
    opt_magic = struct.unpack_from("<H", data, opt_off)[0]
    if opt_magic != 0x010B:
        raise VersionLayoutGateError(
            f"expected 32-bit PE32 optional header (0x010B), got {hex(opt_magic)} in {path}"
        )
    image_base = struct.unpack_from("<I", data, opt_off + 28)[0]
    size_of_image = struct.unpack_from("<I", data, opt_off + 56)[0]
    return {
        "file_name": path.name,
        "file_size": len(data),
        "machine": machine,
        "timestamp": timestamp,
        "image_base": image_base,
        "size_of_image": size_of_image,
        "sections": num_sections,
        "optional_header_size": opt_size,
    }


_SOURCE_FIELDS_METADATA_KEYS = frozenset({
    "schema",
    "source_title",
    "source_version",
    "generated_at",
    "extractor",
    "source_binary",
    "row_layouts",
    "table_layouts",
    "layouts",
})
_JSON_STRING_SCAN_RE = re.compile(r'["\\]')
_JSON_CONTAINER_SCAN_RE = re.compile(r'["{}\[\]]')
_STREAM_CHUNK_CHARS = 65536


def _fill_stream(stream: Any, buf: str, pos: int, eof: bool) -> Tuple[str, int, bool]:
    if pos > _STREAM_CHUNK_CHARS:
        buf = buf[pos:]
        pos = 0
    if not eof and pos >= len(buf):
        chunk = stream.read(_STREAM_CHUNK_CHARS)
        if chunk:
            buf += chunk
        else:
            eof = True
    return buf, pos, eof


def _skip_ws(stream: Any, buf: str, pos: int, eof: bool) -> Tuple[str, int, bool]:
    while True:
        while pos < len(buf) and buf[pos] in " \t\r\n":
            pos += 1
        if pos < len(buf):
            return buf, pos, eof
        if eof:
            return buf, pos, eof
        buf, pos, eof = _fill_stream(stream, buf, pos, eof)


def _skip_json_container(
    stream: Any, buf: str, pos: int, sf_path: Path
) -> Tuple[str, int, bool]:
    """Stream-skip a JSON array or object without retaining its contents in RAM."""
    stack: List[str] = [buf[pos]]
    pos += 1
    in_str = False
    eof = False
    while stack:
        if in_str:
            m = _JSON_STRING_SCAN_RE.search(buf, pos)
            if m is None:
                chunk = stream.read(_STREAM_CHUNK_CHARS)
                if not chunk:
                    raise VersionLayoutGateError(
                        f"unterminated JSON string while streaming {sf_path}"
                    )
                buf = chunk
                pos = 0
                continue
            ch = m.group(0)
            pos = m.end()
            if ch == '"':
                in_str = False
            else:
                if pos >= len(buf):
                    chunk = stream.read(_STREAM_CHUNK_CHARS)
                    if not chunk:
                        raise VersionLayoutGateError(
                            f"unterminated JSON escape while streaming {sf_path}"
                        )
                    buf = chunk
                    pos = 0
                pos += 1
        else:
            m = _JSON_CONTAINER_SCAN_RE.search(buf, pos)
            if m is None:
                chunk = stream.read(_STREAM_CHUNK_CHARS)
                if not chunk:
                    raise VersionLayoutGateError(
                        f"unterminated JSON container while streaming {sf_path}"
                    )
                buf = chunk
                pos = 0
                continue
            ch = m.group(0)
            pos = m.end()
            if ch == '"':
                in_str = True
            elif ch in "{[":
                stack.append(ch)
            else:
                expected_open = "{" if ch == "}" else "["
                if not stack or stack[-1] != expected_open:
                    raise VersionLayoutGateError(
                        f"mismatched JSON delimiter {ch!r} in {sf_path}"
                    )
                stack.pop()
    return buf, pos, eof


def _raw_decode_stream(
    decoder: json.JSONDecoder, stream: Any, buf: str, pos: int, eof: bool, sf_path: Path
) -> Tuple[Any, str, int, bool]:
    while True:
        try:
            value, next_pos = decoder.raw_decode(buf, pos)
            return value, buf, next_pos, eof
        except json.JSONDecodeError as exc:
            if eof:
                raise VersionLayoutGateError(
                    f"malformed JSON in source_fields {sf_path}: {exc}"
                ) from exc
            chunk = stream.read(_STREAM_CHUNK_CHARS)
            if chunk:
                buf = buf[pos:] + chunk
                pos = 0
            else:
                eof = True


def _read_source_fields_header(export_dir: Path, title_lower: str) -> Dict[str, Any]:
    sf_path = Path(export_dir) / "source_fields" / f"{title_lower}_source_fields.json"
    if not sf_path.is_file():
        raise VersionLayoutGateError(
            f"B03 canonical export source_fields missing: {sf_path}"
        )
    decoder = json.JSONDecoder()
    extracted: Dict[str, Any] = {"_path": str(sf_path)}
    try:
        with sf_path.open("r", encoding="utf-8") as stream:
            buf = stream.read(_STREAM_CHUNK_CHARS)
            pos = 0
            eof = not bool(buf)
            if buf.startswith("\ufeff"):
                pos = 1
            buf, pos, eof = _skip_ws(stream, buf, pos, eof)
            if pos >= len(buf) or buf[pos] != "{":
                raise VersionLayoutGateError(
                    f"source_fields root is not a JSON object in {sf_path}"
                )
            pos += 1
            expect_first = True
            while True:
                buf, pos, eof = _skip_ws(stream, buf, pos, eof)
                if pos >= len(buf):
                    raise VersionLayoutGateError(
                        f"unexpected EOF inside root JSON object in {sf_path}"
                    )
                if buf[pos] == "}":
                    pos += 1
                    break
                if not expect_first:
                    if buf[pos] != ",":
                        raise VersionLayoutGateError(
                            f"expected ',' or '}}' in root JSON object in {sf_path}"
                        )
                    pos += 1
                    buf, pos, eof = _skip_ws(stream, buf, pos, eof)
                expect_first = False
                if pos >= len(buf) or buf[pos] != '"':
                    raise VersionLayoutGateError(
                        f"expected JSON object key string in {sf_path}"
                    )
                key, buf, pos, eof = _raw_decode_stream(
                    decoder, stream, buf, pos, eof, sf_path
                )
                buf, pos, eof = _skip_ws(stream, buf, pos, eof)
                if pos >= len(buf) or buf[pos] != ":":
                    raise VersionLayoutGateError(
                        f"expected ':' after key {key!r} in {sf_path}"
                    )
                pos += 1
                buf, pos, eof = _skip_ws(stream, buf, pos, eof)
                if pos >= len(buf):
                    raise VersionLayoutGateError(
                        f"unexpected EOF after ':' for key {key!r} in {sf_path}"
                    )
                if key in _SOURCE_FIELDS_METADATA_KEYS:
                    val, buf, pos, eof = _raw_decode_stream(
                        decoder, stream, buf, pos, eof, sf_path
                    )
                    extracted[key] = val
                elif buf[pos] in "{[":
                    buf, pos, eof = _skip_json_container(stream, buf, pos, sf_path)
                else:
                    _, buf, pos, eof = _raw_decode_stream(
                        decoder, stream, buf, pos, eof, sf_path
                    )
            buf, pos, eof = _skip_ws(stream, buf, pos, eof)
            if pos < len(buf):
                raise VersionLayoutGateError(
                    f"trailing non-whitespace content after root JSON object in {sf_path}"
                )
    except OSError as exc:
        raise VersionLayoutGateError(
            f"failed to read source_fields {sf_path}: {exc}"
        ) from exc
    return extracted


def _parse_positive_int(value: Any, *, context: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise VersionLayoutGateError(f"{context}: expected positive integer row size, got {value!r}")
    return int(value)


def _extract_row_size_from_mapping(mapping: Dict[str, Any], *, context: str) -> Optional[int]:
    for key in ("stride", "stride_bytes", "row_size", "row_stride_bytes", "record_size_bytes", "raw_size"):
        if key in mapping:
            return _parse_positive_int(mapping[key], context=f"{context}.{key}")
    return None


def _hex_byte_len(hex_val: Any, *, context: str) -> int:
    if not isinstance(hex_val, str) or not hex_val.strip():
        raise VersionLayoutGateError(f"{context}: expected non-empty hex payload, got {hex_val!r}")
    try:
        return len(bytes.fromhex(hex_val.strip()))
    except ValueError as exc:
        raise VersionLayoutGateError(f"{context}: invalid hex payload: {exc}") from exc


def _inspect_row_records(
    rows: Sequence[Any], *, expected_size: int, context: str
) -> int:
    if not rows:
        raise VersionLayoutGateError(f"{context}: layout artifact carries empty rows list")
    observed: Optional[int] = None
    for idx, row in enumerate(rows):
        if not isinstance(row, dict):
            raise VersionLayoutGateError(f"{context}[{idx}]: expected object row")
        row_size: Optional[int] = None
        for key in ("raw_size", "record_size_bytes", "stride", "row_size", "row_stride_bytes"):
            if key in row:
                row_size = _parse_positive_int(row[key], context=f"{context}[{idx}].{key}")
                break
        hex_size: Optional[int] = None
        for hex_key in ("raw_bytes", "raw_hex", "effective_hex", "hex"):
            if hex_key in row:
                hex_size = _hex_byte_len(row[hex_key], context=f"{context}[{idx}].{hex_key}")
                break
        if row_size is None and hex_size is None:
            raise VersionLayoutGateError(
                f"{context}[{idx}]: row carries neither size field nor hex payload"
            )
        if row_size is not None and hex_size is not None and row_size != hex_size:
            raise VersionLayoutGateError(
                f"{context}[{idx}]: declared size {row_size} != payload bytes {hex_size}"
            )
        cur = row_size if row_size is not None else hex_size
        assert cur is not None
        if cur != expected_size:
            raise VersionLayoutGateError(
                f"{context}[{idx}]: observed row size {cur} != expected {expected_size}"
            )
        if observed is None:
            observed = cur
    assert observed is not None
    return observed


def _load_json_checked(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise VersionLayoutGateError(f"failed to parse layout artifact {path}: {exc}") from exc


def _check_record_list_file(
    path: Path, *, expected_size: int, domain: str
) -> Dict[str, Any]:
    doc = _load_json_checked(path)
    observed: Optional[int] = None
    if isinstance(doc, list):
        observed = _inspect_row_records(doc, expected_size=expected_size, context=str(path))
    elif isinstance(doc, dict):
        top_size = _extract_row_size_from_mapping(doc, context=str(path))
        if top_size is not None and top_size != expected_size:
            raise VersionLayoutGateError(
                f"{path}: declared stride {top_size} != expected {expected_size} for {domain}"
            )
        rows = doc.get("rows") if isinstance(doc.get("rows"), list) else doc.get("records")
        if isinstance(rows, list):
            observed = _inspect_row_records(rows, expected_size=expected_size, context=f"{path}#rows")
        elif top_size is not None:
            observed = top_size
        else:
            raise VersionLayoutGateError(
                f"{path}: layout artifact lacks rows/records and stride metadata"
            )
    else:
        raise VersionLayoutGateError(f"{path}: expected JSON list or object")
    return {"artifact": str(path), "row_size": observed}


def _check_expected_row_sizes(
    adapter: TitleAdapter,
    vp: VersionLayoutProfile,
    *,
    sf_header: Optional[Dict[str, Any]],
    source_export_dir: Optional[Path],
    db_dir: Optional[Path],
    required_row_domains: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    if not vp.expected_row_sizes:
        if required_row_domains:
            raise VersionLayoutGateError(
                f"B03 row size check for {adapter.upper_title}: required domains "
                f"{list(required_row_domains)} have no expected_row_sizes profile"
            )
        return {}
    expected_map = dict(vp.expected_row_sizes)
    if required_row_domains is None:
        # Explicit external contract: an unqualified call verifies every
        # profiled domain.  Callers that only have a preflight (PE/version)
        # context must pass [] explicitly and the production path re-runs this
        # gate with the actually reached domains (or the full set).
        req_domains = list(expected_map)
    else:
        req_domains = list(required_row_domains)

    unknown_domains = [d for d in req_domains if d not in expected_map]
    if unknown_domains:
        raise VersionLayoutGateError(
            f"B03 row size check for {adapter.upper_title}: unknown required domain(s) "
            f"{unknown_domains}; expected_row_sizes defines {sorted(expected_map)}"
        )
    if req_domains and source_export_dir is None and db_dir is None:
        raise VersionLayoutGateError(
            f"B03 row size check for {adapter.upper_title}: required domains {req_domains} "
            "cannot be verified without source_export_dir or db_dir"
        )

    row_layouts: Optional[Dict[str, Any]] = None
    if sf_header is not None:
        for layout_key in ("row_layouts", "table_layouts", "layouts"):
            candidate = sf_header.get(layout_key)
            if candidate is not None:
                if not isinstance(candidate, dict):
                    raise VersionLayoutGateError(
                        f"{sf_header.get('_path')}: {layout_key} must be an object, got {type(candidate).__name__}"
                    )
                row_layouts = candidate
                break

    observed_report: Dict[str, Any] = {}
    checked_paths_by_domain: Dict[str, List[str]] = {}
    for domain in req_domains:
        expected_size = expected_map[domain]
        sources: List[Dict[str, Any]] = []
        checked_paths: List[str] = []

        if sf_header is not None:
            checked_paths.append(f"{sf_header.get('_path')}#row_layouts.{domain}")
        if row_layouts is not None and domain in row_layouts:
            layout_entry = row_layouts[domain]
            if not isinstance(layout_entry, dict):
                raise VersionLayoutGateError(
                    f"{sf_header.get('_path')}#row_layouts.{domain}: expected object"
                )
            stride = _extract_row_size_from_mapping(
                layout_entry, context=f"{sf_header.get('_path')}#row_layouts.{domain}"
            )
            if stride is None:
                raise VersionLayoutGateError(
                    f"{sf_header.get('_path')}#row_layouts.{domain}: missing stride/row_size"
                )
            if stride != expected_size:
                raise VersionLayoutGateError(
                    f"B03 row size mismatch for {adapter.upper_title} {domain} in "
                    f"{sf_header.get('_path')}#row_layouts.{domain}: {stride} != expected {expected_size}"
                )
            sources.append(
                {"artifact": f"{sf_header.get('_path')}#row_layouts.{domain}", "row_size": stride}
            )

        if source_export_dir is not None:
            for stem in (f"{adapter.title}_{domain}s.json", f"{adapter.title}_{domain}.json"):
                raw_path = Path(source_export_dir) / "raw" / stem
                checked_paths.append(str(raw_path))
                if raw_path.is_file():
                    sources.append(
                        _check_record_list_file(raw_path, expected_size=expected_size, domain=domain)
                    )

        if db_dir is not None:
            db_path = Path(db_dir)
            for stem in (f"{adapter.title}_{domain}s.json", f"{adapter.title}_{domain}.json"):
                sr_path = db_path / "sourcerecords" / stem
                checked_paths.append(str(sr_path))
                if sr_path.is_file():
                    sources.append(
                        _check_record_list_file(sr_path, expected_size=expected_size, domain=domain)
                    )
            if domain == "vehicle":
                st2_path = adapter.stage2_vehicles_path(db_path)
                checked_paths.append(str(st2_path))
                if st2_path.is_file():
                    st2_doc = _load_json_checked(st2_path)
                    if not isinstance(st2_doc, dict):
                        raise VersionLayoutGateError(f"{st2_path}: expected JSON object")
                    st_table = st2_doc.get("source_table")
                    table_size: Optional[int] = None
                    if isinstance(st_table, dict):
                        table_size = _extract_row_size_from_mapping(
                            st_table, context=f"{st2_path}#source_table"
                        )
                        if table_size is None:
                            raise VersionLayoutGateError(
                                f"{st2_path}#source_table: missing row_size/stride"
                            )
                        if table_size != expected_size:
                            raise VersionLayoutGateError(
                                f"B03 row size mismatch for {adapter.upper_title} vehicle in "
                                f"{st2_path}#source_table: {table_size} != expected {expected_size}"
                            )
                    rows = st2_doc.get("rows")
                    if isinstance(rows, list) and rows:
                        row_obs = _inspect_row_records(
                            rows, expected_size=expected_size, context=f"{st2_path}#rows"
                        )
                    elif table_size is not None:
                        row_obs = table_size
                    else:
                        raise VersionLayoutGateError(
                            f"{st2_path}: carries neither source_table.row_size nor non-empty rows"
                        )
                    sources.append({"artifact": str(st2_path), "row_size": row_obs})
            elif domain == "ammo":
                ammo_path = adapter.ammo_capture_path(db_path)
                checked_paths.append(str(ammo_path))
                if ammo_path.is_file():
                    ammo_doc = _load_json_checked(ammo_path)
                    if not isinstance(ammo_doc, dict):
                        raise VersionLayoutGateError(f"{ammo_path}: expected JSON object")
                    stride = _extract_row_size_from_mapping(ammo_doc, context=str(ammo_path))
                    if stride is None:
                        raise VersionLayoutGateError(
                            f"{ammo_path}: missing stride/row_stride_bytes"
                        )
                    if stride != expected_size:
                        raise VersionLayoutGateError(
                            f"B03 row size mismatch for {adapter.upper_title} ammo in "
                            f"{ammo_path}: {stride} != expected {expected_size}"
                        )
                    rows = ammo_doc.get("rows")
                    if not isinstance(rows, list) or not rows:
                        chunk_rows = [
                            item
                            for chunk in (ammo_doc.get("chunks") or ())
                            if isinstance(chunk, dict) and isinstance(chunk.get("rows"), list)
                            for item in chunk["rows"]
                        ]
                        rows = chunk_rows
                    row_obs = _inspect_row_records(
                        rows, expected_size=expected_size, context=f"{ammo_path}#rows"
                    )
                    sources.append({"artifact": str(ammo_path), "row_size": row_obs})

        checked_paths_by_domain[domain] = checked_paths
        if sources:
            observed_report[domain] = {
                "expected": expected_size,
                "observed": sources[0]["row_size"],
                "sources": sources,
            }

    for domain in req_domains:
        if domain not in observed_report or not observed_report[domain]["sources"]:
            raise VersionLayoutGateError(
                f"B03 row size evidence missing for {adapter.upper_title} domain {domain!r} "
                f"(expected row_size={expected_map[domain]}); checked: "
                f"{checked_paths_by_domain.get(domain, [])}"
            )
    return observed_report


def verify_reached_row_layouts(
    adapter: TitleAdapter,
    *,
    db_dir: Optional[Path] = None,
    source_export_dir: Optional[Path] = None,
    required_row_domains: Sequence[str],
) -> Dict[str, Any]:
    """B03 row-size gate for the domains the selected roots actually reach.

    Callers must name the reached domains from their own closure; this function
    rejects when a named domain has no layout evidence and never widens the set
    to every profiled domain on its own.
    """
    vp = adapter.version_profile
    if vp is None:
        if required_row_domains:
            raise VersionLayoutGateError(
                f"B03 row size check for {adapter.upper_title}: required domains "
                f"{list(required_row_domains)} have no version/layout profile"
            )
        return {}
    return _check_expected_row_sizes(
        adapter,
        vp,
        sf_header=None,
        source_export_dir=Path(source_export_dir) if source_export_dir is not None else None,
        db_dir=Path(db_dir) if db_dir is not None else None,
        required_row_domains=list(required_row_domains),
    )


def verify_host_exe_layout(
    host_exe: Path, target_context: Optional[TargetPublishContext] = None
) -> Dict[str, Any]:
    """Verify host CMSF2 executable against the declared v2.13 PE profile."""
    profile = read_pe_profile(host_exe)
    expected = dict(TARGET_HOST_PE)
    if target_context is not None:
        expected["version"] = target_context.host_version_exact
        expected["file_name"] = target_context.host_executable
        expected["image_base"] = int(target_context.host_image_base, 16)
    mismatches: List[str] = []
    if profile["machine"] != expected["machine"]:
        mismatches.append(f"machine {hex(profile['machine'])} != {hex(expected['machine'])}")
    if profile["image_base"] != expected["image_base"]:
        mismatches.append(f"image_base {hex(profile['image_base'])} != {hex(expected['image_base'])}")
    if profile["size_of_image"] != expected["size_of_image"]:
        mismatches.append(
            f"size_of_image {hex(profile['size_of_image'])} != {hex(expected['size_of_image'])}"
        )
    if profile["timestamp"] != expected["timestamp"]:
        mismatches.append(f"timestamp {hex(profile['timestamp'])} != {hex(expected['timestamp'])}")
    if profile["file_size"] != expected["file_size"]:
        mismatches.append(f"file_size {profile['file_size']} != {expected['file_size']}")
    if mismatches:
        raise VersionLayoutGateError(
            f"host executable {host_exe} does not match expected {expected['file_name']} "
            f"{expected['version']} profile: {'; '.join(mismatches)}"
        )
    return profile


def verify_title_version_layout(
    adapter: TitleAdapter,
    *,
    db_dir: Optional[Path] = None,
    source_export_dir: Optional[Path] = None,
    source_exe: Optional[Path] = None,
    host_exe: Optional[Path] = None,
    target_context: Optional[TargetPublishContext] = None,
    formations: Optional[Sequence[Dict[str, Any]]] = None,
    required_row_domains: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Enforce B03 source/host version & layout compatibility before any producer runs."""
    report: Dict[str, Any] = {
        "title": adapter.title,
        "expected_profile": (
            {
                "source_pe_name": adapter.version_profile.expected_pe_name,
                "source_pe_size": adapter.version_profile.expected_pe_size,
                "source_pe_image_base": hex(adapter.version_profile.expected_pe_image_base),
                "source_pe_size_of_image": hex(adapter.version_profile.expected_pe_size_of_image),
                "source_pe_timestamp": hex(adapter.version_profile.expected_pe_timestamp),
                "expected_row_sizes": dict(adapter.version_profile.expected_row_sizes),
            }
            if adapter.version_profile is not None
            else None
        ),
        "observed": {},
    }

    effective_host = host_exe or (target_context.host_exe if target_context is not None else None)
    if effective_host is not None and (host_exe is not None or Path(effective_host).is_file()):
        report["observed"]["host_pe"] = verify_host_exe_layout(
            Path(effective_host), target_context=target_context
        )

    vp = adapter.version_profile
    if vp is None:
        return report

    if source_exe is not None:
        src_pe = read_pe_profile(Path(source_exe))
        report["observed"]["source_pe"] = {
            **src_pe,
            "image_base_hex": hex(src_pe["image_base"]),
            "size_of_image_hex": hex(src_pe["size_of_image"]),
            "timestamp_hex": hex(src_pe["timestamp"]),
        }
        mismatches: List[str] = []
        if src_pe["machine"] != 0x014C:
            mismatches.append(f"machine {hex(src_pe['machine'])} != 0x014c")
        if src_pe["image_base"] != vp.expected_pe_image_base:
            mismatches.append(
                f"image_base {hex(src_pe['image_base'])} != {hex(vp.expected_pe_image_base)}"
            )
        if src_pe["size_of_image"] != vp.expected_pe_size_of_image:
            mismatches.append(
                f"size_of_image {hex(src_pe['size_of_image'])} != {hex(vp.expected_pe_size_of_image)}"
            )
        if src_pe["timestamp"] != vp.expected_pe_timestamp:
            mismatches.append(
                f"timestamp {hex(src_pe['timestamp'])} != {hex(vp.expected_pe_timestamp)}"
            )
        if src_pe["file_size"] != vp.expected_pe_size:
            mismatches.append(f"file_size {src_pe['file_size']} != {vp.expected_pe_size}")
        if mismatches:
            raise VersionLayoutGateError(
                f"B03 layout mismatch for {adapter.upper_title} source executable {source_exe}: "
                f"expected profile ({vp.expected_pe_name}, "
                f"size={vp.expected_pe_size}, image_size={hex(vp.expected_pe_size_of_image)}, "
                f"timestamp={hex(vp.expected_pe_timestamp)}), observed {'; '.join(mismatches)}"
            )

    sf_header: Optional[Dict[str, Any]] = None
    if source_export_dir is not None:
        sf_header = _read_source_fields_header(Path(source_export_dir), adapter.title)
        report["observed"]["source_export"] = sf_header

        raw_title = sf_header.get("source_title")
        if not isinstance(raw_title, str) or not raw_title.strip():
            raise VersionLayoutGateError(
                f"B03 version/layout mismatch for {adapter.upper_title}: canonical export "
                f"at {sf_header.get('_path')} is missing required source_title"
            )
        sf_title = raw_title.strip().upper()
        if sf_title != adapter.upper_title:
            raise VersionLayoutGateError(
                f"B03 version/layout mismatch for {adapter.upper_title}: canonical export "
                f"at {source_export_dir} declares source_title {sf_title!r}"
            )

        # The export's declared source_version is informational only: the actual
        # CMBS release of an input is not something this pipeline can establish,
        # so no producer is refused for it. Layout is still gated structurally
        # (PE identity above, row sizes below).
        report["observed"]["declared_source_version"] = sf_header.get("source_version")

        sb = sf_header.get("source_binary")
        if not isinstance(sb, dict):
            raise VersionLayoutGateError(
                f"B03 version/layout mismatch for {adapter.upper_title}: canonical export "
                f"at {sf_header.get('_path')} is missing required source_binary metadata"
            )
        sb_size = sb.get("file_size")
        if sb_size is None or isinstance(sb_size, bool):
            raise VersionLayoutGateError(
                f"B03 version/layout mismatch for {adapter.upper_title}: canonical export "
                f"at {sf_header.get('_path')} source_binary is missing file_size"
            )
        try:
            sb_size_int = int(sb_size)
        except (TypeError, ValueError) as exc:
            raise VersionLayoutGateError(
                f"B03 version/layout mismatch for {adapter.upper_title}: export source_binary "
                f"file_size {sb_size!r} is not a valid integer"
            ) from exc
        if sb_size_int != vp.expected_pe_size:
            raise VersionLayoutGateError(
                f"B03 version/layout mismatch for {adapter.upper_title}: export source_binary "
                f"file_size {sb_size_int} != expected {vp.expected_pe_size}"
            )

        sb_base_raw = sb.get("image_base")
        if sb_base_raw is None or isinstance(sb_base_raw, bool) or (
            isinstance(sb_base_raw, str) and not sb_base_raw.strip()
        ):
            raise VersionLayoutGateError(
                f"B03 version/layout mismatch for {adapter.upper_title}: canonical export "
                f"at {sf_header.get('_path')} source_binary is missing image_base"
            )
        try:
            sb_base_int = (
                int(sb_base_raw.strip(), 0)
                if isinstance(sb_base_raw, str)
                else int(sb_base_raw)
            )
        except (TypeError, ValueError) as exc:
            raise VersionLayoutGateError(
                f"B03 version/layout mismatch for {adapter.upper_title}: export source_binary "
                f"image_base {sb_base_raw!r} is not parseable"
            ) from exc
        if sb_base_int != vp.expected_pe_image_base:
            raise VersionLayoutGateError(
                f"B03 version/layout mismatch for {adapter.upper_title}: export source_binary "
                f"image_base {hex(sb_base_int)!r} != expected {hex(vp.expected_pe_image_base)!r}"
            )

    observed_row_sizes = _check_expected_row_sizes(
        adapter,
        vp,
        sf_header=sf_header,
        source_export_dir=Path(source_export_dir) if source_export_dir is not None else None,
        db_dir=Path(db_dir) if db_dir is not None else None,
        required_row_domains=required_row_domains,
    )
    if vp.expected_row_sizes or observed_row_sizes:
        report["observed"]["row_sizes"] = observed_row_sizes

    # Declared formation source_versions are recorded, never compared: a row's
    # release label is not layout evidence and must not gate a producer.
    if formations is not None:
        observed_versions = {
            str(row.get("source_version"))
            for row in formations
            if isinstance(row, dict)
            and row.get("source_version") not in (None, "", "unknown")
        }
        if observed_versions:
            report["observed"]["db_formations_versions"] = sorted(observed_versions)
    elif db_dir is not None:
        fmt_file = Path(db_dir) / "formations" / f"{adapter.title}.json"
        if fmt_file.is_file():
            with fmt_file.open("r", encoding="utf-8") as stream:
                rows = json.load(stream)
            observed_versions = {
                str(row.get("source_version"))
                for row in (rows if isinstance(rows, list) else ())
                if isinstance(row, dict)
                and row.get("source_version") not in (None, "", "unknown")
            }
            if observed_versions:
                report["observed"]["db_formations_versions"] = sorted(observed_versions)

    return report


def _check_middleware_runtime_support_build(
    middleware_dir: Optional[Path] = None,
    *,
    middleware_symbol: str = "aio::InstallTow2bRepair",
) -> Dict[str, Any]:
    """Verify real C++ middleware source & compiled DLL build state for enforced runtime hooks."""
    mw_root = Path(middleware_dir) if middleware_dir is not None else (REPO_ROOT / "aio" / "middleware")
    src_dir = mw_root / "src"
    tow2b_cpp = src_dir / "tow2b_repair.cpp"
    tow2b_h = src_dir / "tow2b_repair.h"
    aio_mw_cpp = src_dir / "aio_middleware.cpp"
    pak_loader_cpp = src_dir / "pak_loader.cpp"
    dll_path = mw_root / "aio_middleware.dll"

    symbol_tail = middleware_symbol.split("::")[-1] if middleware_symbol else "InstallTow2bRepair"
    checks: Dict[str, Any] = {
        "middleware_dir": str(mw_root),
        "dll_path": str(dll_path),
        "symbol": middleware_symbol,
        "tow2b_repair_cpp_exists": tow2b_cpp.is_file(),
        "aio_middleware_cpp_exists": aio_mw_cpp.is_file(),
        "pak_loader_cpp_exists": pak_loader_cpp.is_file(),
        "dll_exists": dll_path.is_file(),
        "tow2b_hook1_0x007A6C84": False,
        "tow2b_unresolved_sentinel_absent": False,
        "aio_middleware_calls_install": False,
        "pak_loader_checks_requirements": False,
        "dll_up_to_date": False,
    }
    failures: List[str] = []

    if not tow2b_cpp.is_file():
        failures.append(f"missing {tow2b_cpp}")
    else:
        tow2b_txt = tow2b_cpp.read_text(encoding="utf-8", errors="replace")
        has_hook1 = "0x007A6C84" in tow2b_txt or "0x7A6C84" in tow2b_txt
        unresolved_assigned = bool(
            re.search(r"kHostEfpChildGrenadeRow\s*=\s*kEfpChildRowUnresolved\b", tow2b_txt)
        )
        checks["tow2b_hook1_0x007A6C84"] = has_hook1
        checks["tow2b_unresolved_sentinel_absent"] = not unresolved_assigned
        if unresolved_assigned:
            failures.append(
                f"{tow2b_cpp.name} still pins kHostEfpChildGrenadeRow = kEfpChildRowUnresolved"
            )
        if not has_hook1:
            failures.append(f"{tow2b_cpp.name} lacks repaired end-of-frame Hook #1 site 0x007A6C84")
        if symbol_tail not in tow2b_txt:
            failures.append(f"{tow2b_cpp.name} lacks {symbol_tail}")

    if not aio_mw_cpp.is_file():
        failures.append(f"missing {aio_mw_cpp}")
    else:
        mw_txt = aio_mw_cpp.read_text(encoding="utf-8", errors="replace")
        calls_install = symbol_tail in mw_txt
        checks["aio_middleware_calls_install"] = calls_install
        if not calls_install:
            failures.append(f"{aio_mw_cpp.name} does not invoke {symbol_tail}")

    if not pak_loader_cpp.is_file():
        failures.append(f"missing {pak_loader_cpp}")
    else:
        pl_txt = pak_loader_cpp.read_text(encoding="utf-8", errors="replace")
        reads_reqs = "runtime_support_requirements" in pl_txt
        checks["pak_loader_checks_requirements"] = reads_reqs
        if not reads_reqs:
            failures.append(f"{pak_loader_cpp.name} does not parse runtime_support_requirements")

    shadow_table_h = src_dir / "shadow_table.h"
    shadow_table_cpp = src_dir / "shadow_table.cpp"
    pak_loader_h = src_dir / "pak_loader.h"
    core_headers_and_sources = (
        tow2b_h,
        tow2b_cpp,
        aio_mw_cpp,
        pak_loader_h,
        pak_loader_cpp,
        shadow_table_h,
        shadow_table_cpp,
    )
    missing_core = [p.name for p in core_headers_and_sources if not p.is_file()]
    checks["core_sources_present"] = not missing_core
    if missing_core:
        checks["missing_core_sources"] = missing_core
        failures.append(f"missing middleware dependency file(s): {', '.join(missing_core)}")

    if not dll_path.is_file():
        failures.append(f"missing compiled middleware DLL {dll_path}")
    else:
        dll_mtime = dll_path.stat().st_mtime
        seen_paths: Set[Path] = set()
        src_files: List[Path] = []
        for candidate in list(core_headers_and_sources) + sorted(src_dir.glob("*.h")) + sorted(src_dir.glob("*.cpp")):
            if candidate.is_file() and candidate not in seen_paths:
                seen_paths.add(candidate)
                src_files.append(candidate)
        stale = [p.name for p in src_files if p.stat().st_mtime > dll_mtime]
        checks["dll_mtime"] = dll_mtime
        checks["checked_source_count"] = len(src_files)
        checks["stale_sources"] = stale
        checks["dll_up_to_date"] = not stale
        if stale:
            failures.append(
                f"{dll_path.name} is older than modified middleware source(s): {', '.join(stale)}"
            )

    return {
        "ok": not failures,
        "reason": "; ".join(failures) if failures else None,
        "checks": checks,
    }


def _scan_packed_weapon_ammo_slots(
    raw: bytes, *, slots_offset: int, slot_count: int = 24
) -> List[Tuple[int, int, float, int]]:
    out: List[Tuple[int, int, float, int]] = []
    required_len = slots_offset + slot_count * 12
    if len(raw) < required_len:
        return out
    for slot_idx in range(slot_count):
        aid, speed_mps, flag = struct.unpack_from("<IfI", raw, slots_offset + slot_idx * 12)
        if aid == 0:
            break
        out.append((slot_idx, int(aid), float(speed_mps), int(flag)))
    return out


def _inspect_tow2b_weapon_coverage(
    *,
    parent_source_id: int,
    child_source_id: int,
    ammo_id_map: Dict[str, Any],
    weapon_documents: Optional[Dict[str, Any]],
    persistent_key_by_sid: Optional[Dict[int, int]] = None,
    expected_child_persistent_key: Optional[int] = None,
) -> Dict[str, Any]:
    """Verify every emitted weapon carrier of parent_host_id also binds child_host_id with speed > 0."""
    parent_entry = ammo_id_map.get(str(parent_source_id))
    child_entry = ammo_id_map.get(str(child_source_id))
    parent_host_id = (
        parent_entry.get("host_ammo_id")
        if isinstance(parent_entry, dict) and _is_int(parent_entry.get("host_ammo_id"))
        and not parent_entry.get("blocked", False)
        else None
    )
    child_host_id = (
        child_entry.get("host_ammo_id")
        if isinstance(child_entry, dict) and _is_int(child_entry.get("host_ammo_id"))
        and not child_entry.get("blocked", False)
        else None
    )

    result: Dict[str, Any] = {
        "ok": False,
        "parent_source_id": parent_source_id,
        "child_source_id": child_source_id,
        "parent_host_id": parent_host_id,
        "child_host_id": child_host_id,
        "carriers": [],
        "invalid_carriers": [],
        "reason": None,
    }
    if parent_host_id is None or parent_host_id <= 0:
        result["reason"] = (
            f"parent ammo source id {parent_source_id} does not resolve to a non-blocked host_ammo_id"
        )
        return result
    if child_host_id is None or child_host_id <= 0:
        result["reason"] = (
            f"child ammo source id {child_source_id} does not resolve to a non-blocked host_ammo_id"
        )
        return result

    entry_pk = (
        int(child_entry["host_persistent_key"])
        if isinstance(child_entry, dict) and _is_int(child_entry.get("host_persistent_key"))
        else None
    )
    raw_pk = (
        int(persistent_key_by_sid[child_source_id])
        if persistent_key_by_sid and child_source_id in persistent_key_by_sid
        else None
    )
    if entry_pk is not None and raw_pk is not None and entry_pk != raw_pk:
        result["reason"] = (
            f"child ammo source id {child_source_id} (host_ammo_id={child_host_id}) "
            f"crosswalk host_persistent_key={entry_pk} != ammo_native_rows raw +0x10={raw_pk}"
        )
        return result
    observed_pk = entry_pk if entry_pk is not None else raw_pk
    result["child_host_persistent_key"] = observed_pk
    if observed_pk is not None and observed_pk <= 0:
        result["reason"] = (
            f"child ammo source id {child_source_id} (host_ammo_id={child_host_id}) "
            f"has invalid non-positive host_persistent_key={observed_pk}"
        )
        return result
    if expected_child_persistent_key is not None:
        if observed_pk is not None and observed_pk != expected_child_persistent_key:
            result["reason"] = (
                f"child ammo source id {child_source_id} (host_ammo_id={child_host_id}) "
                f"host_persistent_key={observed_pk} != expected {expected_child_persistent_key}"
            )
            return result

    docs = weapon_documents if isinstance(weapon_documents, dict) else {}
    smallarm_doc = docs.get("smallarm_union")
    primary_doc = docs.get("primary_native_rows")
    slot_bindings = docs.get("weapon_slot_bindings")

    if smallarm_doc is None and primary_doc is None and slot_bindings is None:
        result["reason"] = (
            f"no emitted weapon coverage documents supplied to verify parent={parent_host_id} "
            f"-> child={child_host_id} per-weapon bindings (fail-closed)"
        )
        return result

    def _evaluate_carrier(table_name: str, label: str, slots: List[Tuple[int, int, float, int]]) -> None:
        parent_slots = [s for s in slots if s[1] == parent_host_id]
        if not parent_slots:
            return
        child_slots = [s for s in slots if s[1] == child_host_id]
        carrier_info = {
            "table": table_name,
            "weapon": label,
            "parent_slots": [{"slot": s[0], "ammo_id": s[1], "speed_mps": s[2]} for s in parent_slots],
            "child_slots": [{"slot": s[0], "ammo_id": s[1], "speed_mps": s[2]} for s in child_slots],
        }
        result["carriers"].append(carrier_info)
        if not child_slots:
            result["invalid_carriers"].append({
                "table": table_name,
                "weapon": label,
                "reason": (
                    f"{label} carries parent host_ammo_id={parent_host_id} without "
                    f"child host_ammo_id={child_host_id} in its ammo slots"
                ),
            })
            return
        bad_speeds = [
            (s[0], s[2]) for s in child_slots if not math.isfinite(s[2]) or s[2] <= 0.0
        ]
        if bad_speeds:
            result["invalid_carriers"].append({
                "table": table_name,
                "weapon": label,
                "reason": (
                    f"{label} binds child host_ammo_id={child_host_id} with non-positive/invalid "
                    f"muzzle velocity {bad_speeds!r}"
                ),
            })

    if isinstance(smallarm_doc, dict):
        for pos, row in enumerate(smallarm_doc.get("rows") or ()):
            if not isinstance(row, dict):
                continue
            raw_hex = row.get("row_hex") or row.get("raw_hex")
            if not isinstance(raw_hex, str) or not raw_hex.strip():
                continue
            try:
                raw = bytes.fromhex(raw_hex.strip())
            except ValueError:
                continue
            if len(raw) < 0x54 + 24 * 12:
                continue
            idx = row.get("index", pos)
            src_sa_id = row.get("source_smallarm_id")
            name = row.get("source_name_text")
            label = f"smallarm_union[{idx}] (source_smallarm_id={src_sa_id!r}, name={name!r})"
            _evaluate_carrier("smallarm_union", label, _scan_packed_weapon_ammo_slots(raw, slots_offset=0x54))

    if isinstance(primary_doc, dict):
        for pos, row in enumerate(primary_doc.get("rows") or ()):
            if not isinstance(row, dict):
                continue
            raw_hex = row.get("raw_hex") or row.get("row_hex")
            if not isinstance(raw_hex, str) or not raw_hex.strip():
                continue
            try:
                raw = bytes.fromhex(raw_hex.strip())
            except ValueError:
                continue
            if len(raw) < 0x24 + 24 * 12:
                continue
            pk = row.get("host_persistent_key")
            src_pid = row.get("source_primary_id")
            name = row.get("name") or row.get("source_name_text")
            label = f"primary_native_rows[{pos}] (host_persistent_key={pk!r}, source_primary_id={src_pid!r}, name={name!r})"
            _evaluate_carrier("primary_native_rows", label, _scan_packed_weapon_ammo_slots(raw, slots_offset=0x24))

    if isinstance(slot_bindings, (list, tuple)):
        for pos, entry in enumerate(slot_bindings):
            if not isinstance(entry, dict):
                continue
            table_name = str(entry.get("table") or "weapon_slot_bindings")
            wid = entry.get("weapon_id", entry.get("source_primary_id", pos))
            name = entry.get("name") or entry.get("source_name_text")
            label = f"{table_name}[{wid}] (name={name!r})"
            parsed_slots: List[Tuple[int, int, float, int]] = []
            for s_idx, slot in enumerate(entry.get("slots") or entry.get("ammo_slots") or ()):
                if isinstance(slot, dict):
                    aid = slot.get("ammo_id", slot.get("host_ammo_id", slot.get("target_ammo_id", 0)))
                    spd = slot.get("speed_mps", slot.get("muzzle_velocity_mps", 0.0))
                    flg = slot.get("flag", 0)
                    if _is_int(aid) and aid != 0:
                        parsed_slots.append((int(slot.get("slot_index", s_idx)), int(aid), float(spd or 0.0), int(flg or 0)))
                elif isinstance(slot, (list, tuple)) and len(slot) >= 2:
                    aid = slot[0]
                    spd = slot[1]
                    flg = slot[2] if len(slot) >= 3 else 0
                    if _is_int(aid) and aid != 0:
                        parsed_slots.append((s_idx, int(aid), float(spd or 0.0), int(flg or 0)))
            if parsed_slots:
                _evaluate_carrier(table_name, label, parsed_slots)

    if result["invalid_carriers"]:
        result["reason"] = "; ".join(item["reason"] for item in result["invalid_carriers"])
        return result
    if not result["carriers"]:
        result["reason"] = (
            f"parent host_ammo_id={parent_host_id} (source {parent_source_id}) was reached, "
            f"but no emitted weapon row in smallarm_union/primary_native_rows carries it "
            f"to prove child host_ammo_id={child_host_id} coverage"
        )
        return result

    result["ok"] = True
    return result


def _has_enforced_runtime_support(
    bindings: Sequence[RuntimeSupportBinding],
    *,
    domain: str,
    dispatch_index: int,
    target_version_exact: str,
    reached_source_ids: Iterable[int],
    ammo_id_map: Dict[str, Any],
    weapon_coverage_by_binding: Optional[Dict[Tuple[str, int], Dict[str, Any]]] = None,
    middleware_check_by_symbol: Optional[Dict[str, Dict[str, Any]]] = None,
    middleware_dir: Optional[Path] = None,
) -> Tuple[bool, Optional[str]]:
    reached = set(reached_source_ids)
    for binding in bindings:
        if binding.domain != domain or binding.dispatch_index != dispatch_index:
            continue
        if binding.target_host_version != target_version_exact:
            return False, (
                f"runtime support target host {binding.target_host_version!r} != {target_version_exact!r}"
            )
        if not binding.enforced:
            return False, (
                f"runtime support {binding.middleware_symbol or binding.branch_name} is not enforced"
            )
        missing_children = [
            cid
            for cid in binding.required_child_ids
            if cid not in reached
            or (ammo_id_map.get(str(cid)) or {}).get("blocked", True)
            or not _is_int((ammo_id_map.get(str(cid)) or {}).get("host_ammo_id"))
        ]
        if missing_children:
            return False, (
                f"hardcoded child ammo id(s) {missing_children} required by {binding.branch_name} "
                "are not closed in the host-mapped ammo set"
            )
        if weapon_coverage_by_binding is not None:
            cov = weapon_coverage_by_binding.get((domain, dispatch_index))
            if not isinstance(cov, dict) or not cov.get("ok"):
                return False, (
                    (cov or {}).get("reason")
                    or f"per-weapon child coverage verification failed for {binding.branch_name}"
                )
        mw_check: Optional[Dict[str, Any]] = None
        if middleware_check_by_symbol is not None and binding.middleware_symbol in middleware_check_by_symbol:
            mw_check = middleware_check_by_symbol[binding.middleware_symbol]
        elif binding.middleware_symbol:
            mw_check = _check_middleware_runtime_support_build(
                middleware_dir=middleware_dir,
                middleware_symbol=binding.middleware_symbol,
            )
        if mw_check is not None and not mw_check.get("ok"):
            return False, (
                f"middleware runtime hook {binding.middleware_symbol} is not active/ready: "
                f"{mw_check.get('reason')}"
            )
        return True, None
    return False, None


_PRIVATE_DESC_REF_BASE = 0x40000000
_PRIVATE_DESC_REF_LIMIT = 0x40001000


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _extract_private_descriptors(crosswalk: Dict[str, Any]) -> Dict[int, Dict[str, Any]]:
    raw_pd = crosswalk.get("private_descriptors")
    if not isinstance(raw_pd, dict):
        return {}
    by_src_ord = raw_pd.get("by_source_descriptor")
    result: Dict[int, Dict[str, Any]] = {}
    for row in raw_pd.get("rows") or ():
        if not isinstance(row, dict):
            continue
        src_desc_id = row.get("source_descriptor_id")
        if not _is_int(src_desc_id) or src_desc_id < 0:
            continue
        ordinal = row.get("descriptor_ordinal")
        if not _is_int(ordinal) or ordinal < 0:
            continue
        ref_u32 = row.get("descriptor_reference_value_u32")
        if not _is_int(ref_u32):
            ref_hex = row.get("descriptor_reference_hex")
            if isinstance(ref_hex, str) and ref_hex.strip():
                try:
                    ref_u32 = int(ref_hex.strip(), 0)
                except ValueError:
                    continue
            else:
                continue
        if not (_PRIVATE_DESC_REF_BASE <= ref_u32 < _PRIVATE_DESC_REF_LIMIT):
            continue
        if (ref_u32 - _PRIVATE_DESC_REF_BASE) != ordinal:
            continue
        if isinstance(by_src_ord, dict) and str(src_desc_id) in by_src_ord:
            if by_src_ord.get(str(src_desc_id)) != ordinal:
                continue
        result[int(src_desc_id)] = row
    return result


def _first_int(mapping: Dict[str, Any], keys: Tuple[str, ...]) -> Optional[int]:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            val = mapping[key]
            return int(val) if _is_int(val) else -1
    return None


def _class38_view_evidence_error(
    c38_idx: int, c38_table: Optional[Dict[str, Any]]
) -> Optional[str]:
    """Check that class38 mapping rows and their self-index bounds are valid."""
    if not isinstance(c38_table, dict) or not c38_table:
        return (
            f"reached class38={c38_idx} has no captured class38 consumer-view evidence table"
        )
    secondary_rows = c38_table.get("source_secondary_rows")
    if not _is_int(secondary_rows) or secondary_rows <= 0:
        return (
            f"reached class38={c38_idx} captured secondary-view rows are absent "
            f"({secondary_rows!r})"
        )
    invariant = c38_table.get("self_index_invariant")
    if not isinstance(invariant, dict) or not invariant or any(v is not True for v in invariant.values()):
        return (
            f"reached class38={c38_idx} self_index_invariant is not proven {invariant!r}"
        )
    return None


def _class38_host_secondary_from_capture(
    c38_table: Optional[Dict[str, Any]], host_idx: int
) -> Tuple[Optional[int], Optional[str]]:
    """Read the captured host class-view row's +0x04 secondary index.

    The crosswalk map does not store host_secondary_index; the authoritative
    captures do.  ``table.evidence`` carries target.referenced_class_views and
    ``table.supplement`` carries extra full host rows (e.g. 33/34).  Missing rows
    or a row whose +0 identity disagrees with its index are rejected.
    """
    if not isinstance(c38_table, dict):
        return None, "class38 table is absent"
    for key, rows_key in (("evidence", "target"), ("supplement", None)):
        raw_path = c38_table.get(key)
        if not isinstance(raw_path, str) or not raw_path.strip():
            continue
        path = Path(raw_path)
        if not path.is_file():
            continue
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(doc, dict):
            continue
        if rows_key is not None:
            container = doc.get(rows_key)
            rows = container.get("referenced_class_views") if isinstance(container, dict) else None
        else:
            rows = doc.get("rows")
        for row in rows or ():
            if not isinstance(row, dict):
                continue
            idx = row.get("class_view_index")
            if not _is_int(idx) or int(idx) != host_idx:
                continue
            raw_hex = row.get("raw_hex")
            if not isinstance(raw_hex, str) or not raw_hex.strip():
                return None, f"host class38 row {host_idx} has no captured raw bytes"
            try:
                raw = bytes.fromhex(raw_hex.strip())
            except ValueError:
                return None, f"host class38 row {host_idx} raw bytes are not hex"
            if len(raw) < 0x08:
                return None, f"host class38 row {host_idx} is shorter than +0x08"
            row_id = struct.unpack_from("<I", raw, 0x00)[0]
            if row_id != host_idx:
                return None, (
                    f"host class38 row {host_idx} captured +0x00={row_id} does not match "
                    "its class_view_index"
                )
            return struct.unpack_from("<I", raw, 0x04)[0], None
    return None, f"host class38 row {host_idx} is absent from the captured host class views"


def _verify_nonzero_class38_entry(
    c38_idx: int,
    c38_info: Any,
    detail_entries: Sequence[Dict[str, Any]],
    *,
    c38_table: Optional[Dict[str, Any]],
    spec: ConsumerBoundarySpec,
    target_version_exact: str,
    reached_source_ids: Iterable[int],
    ammo_id_map: Dict[str, Any],
    weapon_coverage_by_binding: Optional[Dict[Tuple[str, int], Dict[str, Any]]] = None,
    middleware_check_by_symbol: Optional[Dict[str, Dict[str, Any]]] = None,
    middleware_dir: Optional[Path] = None,
) -> Optional[str]:
    if not isinstance(c38_info, dict):
        return f"reached class38={c38_idx} is missing from crosswalk class38_map"
    status = c38_info.get("status", "missing")
    if status != "unique":
        return f"reached class38={c38_idx} status={status!r} lacks unique verified host consumer correspondence"
    host_idx = c38_info.get("host_index")
    if not _is_int(host_idx) or host_idx < 0:
        return f"reached class38={c38_idx} lacks valid integer host_index ({host_idx!r})"
    host_rows = (c38_table or {}).get("host_class_rows") if isinstance(c38_table, dict) else None
    if not _is_int(host_rows) or int(host_rows) <= 0:
        return (
            f"reached class38={c38_idx} class38 table carries no valid host_class_rows bound "
            f"({host_rows!r})"
        )
    if int(host_idx) >= int(host_rows):
        return (
            f"reached class38={c38_idx} host_index={int(host_idx)} is outside the captured "
            f"host class table bound ({int(host_rows)} rows)"
        )
    candidates = c38_info.get("candidates")
    candidate_ids = [int(item) for item in (candidates or ()) if _is_int(item)]
    if not isinstance(candidates, list) or not candidate_ids:
        return (
            f"reached class38={c38_idx} has no candidate mapping "
            f"(candidates={candidates!r})"
        )
    if len(candidate_ids) != len(candidates):
        return (
            f"reached class38={c38_idx} candidates carry non-integer entries "
            f"({candidates!r})"
        )
    if len(candidate_ids) == 1:
        if candidate_ids[0] != int(host_idx):
            return (
                f"reached class38={c38_idx} candidate id {candidate_ids[0]} does not match "
                f"host_index={int(host_idx)}"
            )
    else:
        # Producer resolution: several class rows may be byte-identical outside the
        # +0x00 self index (which no proven consumer reads); the map records the
        # chosen host and the basis.  Require that explicit resolution, not a guess.
        resolution = c38_info.get("resolution")
        resolved = resolution if isinstance(resolution, dict) else {}
        if int(host_idx) not in candidate_ids \
                or resolved.get("chosen") is None \
                or not _is_int(resolved.get("chosen")) \
                or int(resolved["chosen"]) != int(host_idx) \
                or list(resolved.get("candidates") or ()) != candidate_ids \
                or not isinstance(resolved.get("basis"), str) \
                or not resolved["basis"].strip():
            return (
                f"reached class38={c38_idx} multi-candidate set {candidate_ids} has no "
                f"producer resolution choosing host_index={int(host_idx)}"
            )

    evidence_error = _class38_view_evidence_error(c38_idx, c38_table)
    if evidence_error is not None:
        return evidence_error

    note = str(c38_info.get("note") or "").lower()
    if "not captured" in note:
        return f"reached class38={c38_idx} secondary view was not captured ({c38_info.get('note')})"

    src_sec = _first_int(c38_info, ("source_secondary_index", "secondary_index"))
    if src_sec is None or src_sec < 0:
        return (
            f"reached class38={c38_idx} lacks verified class38(+0x04) source_secondary_index "
            f"({c38_info.get('source_secondary_index')!r})"
        )

    sec_status = c38_info.get("secondary_status")
    if sec_status is not None and sec_status not in ("unique", "verified", "equal"):
        return f"reached class38={c38_idx} class38 secondary_status={sec_status!r} is unverified"

    host_sec = _first_int(c38_info, ("host_secondary_index", "target_secondary_index"))
    if host_sec is None:
        host_sec, host_sec_error = _class38_host_secondary_from_capture(c38_table, int(host_idx))
        if host_sec is None:
            return (
                f"reached class38={c38_idx} lacks a captured host class38(+0x04) secondary "
                f"index for host_index={int(host_idx)}: {host_sec_error}"
            )
    if host_sec < 0 or host_sec != src_sec:
        return (
            f"reached class38={c38_idx} class38(+0x04) secondary-view mismatch: "
            f"source_secondary_index={src_sec} != host_secondary_index={host_sec}"
        )

    for detail in detail_entries:
        d_host = detail.get("host_index")
        if d_host is not None and (not _is_int(d_host) or d_host != host_idx):
            return (
                f"reached class38={c38_idx} record host_index={d_host!r} conflicts with "
                f"class38_map host_index={host_idx}"
            )
        d_status = detail.get("status")
        if d_status is not None and d_status != "unique":
            return f"reached class38={c38_idx} record status={d_status!r} is not unique"
        d_src_sec = _first_int(detail, ("source_secondary_index", "secondary_index"))
        if d_src_sec is not None and (d_src_sec < 0 or d_src_sec != src_sec):
            return (
                f"reached class38={c38_idx} record source_secondary_index={d_src_sec!r} "
                f"conflicts with class38_map source_secondary_index={src_sec}"
            )
        d_host_sec = _first_int(detail, ("host_secondary_index", "target_secondary_index"))
        if d_host_sec is not None and (d_host_sec < 0 or d_host_sec != src_sec):
            return (
                f"reached class38={c38_idx} record host_secondary_index={d_host_sec!r} "
                f"conflicts with source_secondary_index={src_sec}"
            )
        d_sec_status = detail.get("secondary_status")
        if d_sec_status is not None and d_sec_status not in ("unique", "verified", "equal"):
            return (
                f"reached class38={c38_idx} record secondary_status={d_sec_status!r} "
                "is unverified"
            )

    reached_set = set(reached_source_ids)
    declared_children: Set[int] = set()
    for src_container in (c38_info, *detail_entries):
        for child_key in ("required_child_ammo_ids", "required_child_ids"):
            for cid in src_container.get(child_key) or ():
                if _is_int(cid):
                    declared_children.add(int(cid))
    for binding in spec.runtime_support_bindings:
        if binding.domain == "ammo_class38" and binding.dispatch_index == c38_idx:
            declared_children.update(binding.required_child_ids)
    if declared_children:
        missing_children = sorted(
            cid
            for cid in declared_children
            if cid not in reached_set or (ammo_id_map.get(str(cid)) or {}).get("blocked", True)
        )
        if missing_children:
            return (
                f"hardcoded child ammo id(s) {missing_children} required by class38={c38_idx} "
                "are not closed in the host-mapped ammo set"
            )
    return None


def _extract_descriptor_fields_from_doc(
    doc: Any, *, physical_default: bool = False
) -> Tuple[Dict[int, int], Dict[int, int], Dict[int, bytes]]:
    """Extract {descriptor_id: cls8}, {descriptor_id: subview_idx}, {subview_id: subview_bytes}."""
    cls8_out: Dict[int, int] = {}
    subview_idx_out: Dict[int, int] = {}
    subview_rows_out: Dict[int, bytes] = {}
    if not isinstance(doc, dict):
        return cls8_out, subview_idx_out, subview_rows_out

    nested_subview = doc.get("nested_subview")
    if isinstance(nested_subview, dict):
        for srow in nested_subview.get("rows") or ():
            if not isinstance(srow, dict):
                continue
            sid = srow.get("id", srow.get("index"))
            s_hex = srow.get("raw_hex") or srow.get("hex")
            if _is_int(sid) and sid >= 0 and isinstance(s_hex, str) and s_hex.strip():
                try:
                    subview_rows_out[int(sid)] = bytes.fromhex(s_hex.strip())
                except ValueError:
                    continue

    doc_layout = str(doc.get("layout") or "").strip().lower()
    if doc_layout == "physical":
        is_physical = True
    elif doc_layout in ("consumer", "consumer_view", "view"):
        is_physical = False
    elif "physical_record_stride_bytes" in doc and "descriptor_base" not in doc:
        is_physical = True
    elif ("descriptor_base" in doc and _is_int(doc.get("descriptor_stride"))
          and int(doc["descriptor_stride"]) == 76):
        is_physical = False
    elif physical_default:
        is_physical = True
    else:
        return cls8_out, subview_idx_out, subview_rows_out
    cls_off = 0x08 if is_physical else 0x04
    sub_off = 0x04 if is_physical else 0x00

    rows = doc.get("rows")
    if isinstance(rows, list):
        for row in rows:
            if not isinstance(row, dict):
                continue
            if is_physical:
                did = row.get("source_descriptor_id")
                if did is None:
                    did = row.get("descriptor_id", row.get("id", row.get("index")))
            else:
                did = row.get("id")
                if did is None:
                    did = row.get("source_descriptor_id", row.get("index"))
            if not _is_int(did) or did < 0:
                continue
            did_int = int(did)
            if _is_int(row.get("cls8")):
                cls8_out[did_int] = int(row["cls8"])
            if _is_int(row.get("nested_view_index")):
                subview_idx_out[did_int] = int(row["nested_view_index"])
            elif _is_int(row.get("subview_index")):
                subview_idx_out[did_int] = int(row["subview_index"])
            raw_hex = row.get("raw_hex") or row.get("hex")
            if isinstance(raw_hex, str) and raw_hex.strip():
                try:
                    raw = bytes.fromhex(raw_hex.strip())
                except ValueError:
                    continue
                if did_int not in cls8_out and len(raw) >= cls_off + 4:
                    cls8_out[did_int] = struct.unpack_from("<I", raw, cls_off)[0]
                if did_int not in subview_idx_out and len(raw) >= sub_off + 4:
                    subview_idx_out[did_int] = struct.unpack_from("<I", raw, sub_off)[0]
    for key_str, val in doc.items():
        if str(key_str).isdigit():
            did_int = int(key_str)
            if isinstance(val, str) and val.strip():
                try:
                    raw = bytes.fromhex(val.strip())
                except ValueError:
                    continue
                if len(raw) >= cls_off + 4:
                    cls8_out[did_int] = struct.unpack_from("<I", raw, cls_off)[0]
                if len(raw) >= sub_off + 4:
                    subview_idx_out[did_int] = struct.unpack_from("<I", raw, sub_off)[0]
            elif isinstance(val, dict):
                if _is_int(val.get("cls8")):
                    cls8_out[did_int] = int(val["cls8"])
                if _is_int(val.get("subview_index")):
                    subview_idx_out[did_int] = int(val["subview_index"])
    return cls8_out, subview_idx_out, subview_rows_out


_DESC_SIGNATURE_VIEW_BYTES = 0x4C  # descriptor view row (producer _collect_view_container(...,76))
_DESC_SIGNATURE_SUBVIEW_BYTES = 0x18  # producer _nested_view_containers (24B subview prefix)
_DESC_SIGNATURE_EFFECT_BASE = _DESC_SIGNATURE_VIEW_BYTES + _DESC_SIGNATURE_SUBVIEW_BYTES


def _descriptor_unexpected_diff(
    diff_offsets: Sequence[int], ignored_offsets: Sequence[str]
) -> List[int]:
    """Return signature offsets not covered by the producer's declared ignore region.

    The producer (``ammo_row_crosswalk.descriptor_signature``) builds the
    compared signature as ``76B descriptor + 24B subview + 32B effect`` and emits
    exactly one ignore token for the effect bytes no enumerated consumer reads:
    ``effect_view+0x1C..+0x1F`` (``DESC_EFFECT_IGNORED``).  Any other token shape
    or range is unknown evidence and refuses the whole diff; a known token only
    excuses offsets that actually fall inside that effect range.
    """
    diff = list(diff_offsets)
    if not diff:
        return []
    expected = "effect_view+0x%02X..+0x%02X" % _DESC_EFFECT_IGNORED
    tokens = [item.strip() for item in ignored_offsets if isinstance(item, str)]
    if len(tokens) != len(ignored_offsets) or set(tokens) != {expected}:
        return diff
    lo, hi = _DESC_EFFECT_IGNORED
    allowed = {
        _DESC_SIGNATURE_EFFECT_BASE + off
        for off in range(lo, hi + 1)
    }
    return [off for off in diff if off not in allowed]


def _private_descriptor_evidence_error(
    private_row: Any, desc_idx: int, view_bytes: int
) -> Optional[str]:
    """Validate the pack-private descriptor row that stands in for a generic mapping."""
    if not isinstance(private_row, dict):
        return None
    sid = private_row.get("source_descriptor_id")
    if not _is_int(sid) or int(sid) != desc_idx:
        return (
            f"private descriptor row names source_descriptor_id={sid!r}, expected {desc_idx}"
        )
    raw_bytes = private_row.get("raw_bytes")
    raw_hex = private_row.get("raw_hex")
    if not _is_int(raw_bytes):
        if not isinstance(raw_hex, str) or not raw_hex.strip():
            return "private descriptor row carries neither raw_bytes nor raw_hex"
        try:
            raw_bytes = len(bytes.fromhex(raw_hex.strip()))
        except ValueError:
            return "private descriptor row raw_hex is not hex"
    if int(raw_bytes) != view_bytes:
        return (
            f"private descriptor row carries {int(raw_bytes)} bytes, expected the "
            f"{view_bytes}-byte descriptor view"
        )
    ref = private_row.get("descriptor_reference_value_u32")
    ref_hex = private_row.get("descriptor_reference_hex")
    if not _is_int(ref):
        if isinstance(ref_hex, str):
            try:
                ref = int(ref_hex, 16)
            except ValueError:
                ref = None
    if not _is_int(ref):
        return "private descriptor row has no assigned descriptor reference value"
    source_name = private_row.get("source_name_text")
    prepared_name = private_row.get("prepared_name_text")
    if isinstance(source_name, str) and source_name:
        if not isinstance(prepared_name, str) or prepared_name != source_name:
            return (
                f"private descriptor row prepared name {prepared_name!r} does not preserve "
                f"the source name {source_name!r}"
            )
    return None


def _load_descriptor_consumer_evidence(
    adapter: TitleAdapter,
    *,
    crosswalk_path: Path,
    crosswalk: Dict[str, Any],
    ammo_state: Dict[str, Any],
    private_desc_by_id: Dict[int, Dict[str, Any]],
) -> Dict[str, Dict[int, Any]]:
    src_cls8: Dict[int, int] = {}
    host_cls8: Dict[int, int] = {}
    src_subview_idx: Dict[int, int] = {}
    host_subview_idx: Dict[int, int] = {}
    src_subview_rows: Dict[int, bytes] = {}
    host_subview_rows: Dict[int, bytes] = {}

    for did, row in private_desc_by_id.items():
        raw_hex = row.get("raw_hex")
        if isinstance(raw_hex, str) and raw_hex.strip():
            try:
                raw = bytes.fromhex(raw_hex.strip())
            except ValueError:
                continue
            if len(raw) >= 0x0C:
                host_cls8.setdefault(did, struct.unpack_from("<I", raw, 0x08)[0])
                host_subview_idx.setdefault(did, struct.unpack_from("<I", raw, 0x04)[0])

    pd_doc = ammo_state.get("private_descriptor_document")
    if isinstance(pd_doc, dict):
        p_cls, p_sidx, p_srows = _extract_descriptor_fields_from_doc(pd_doc, physical_default=True)
        for did, val in p_cls.items():
            host_cls8.setdefault(did, val)
        for did, val in p_sidx.items():
            host_subview_idx.setdefault(did, val)
        for sid, val in p_srows.items():
            host_subview_rows.setdefault(sid, val)

    cw_dir = Path(crosswalk_path).parent
    src_candidates: List[Path] = []
    host_candidates: List[Path] = []

    for key in ("descriptor_views_path",):
        v = ammo_state.get(key)
        if isinstance(v, (str, Path)) and v:
            src_candidates.append(Path(v))
    ammo_src_in = ammo_state.get("source_input")
    if isinstance(ammo_src_in, dict) and ammo_src_in.get("descriptor_views"):
        src_candidates.append(Path(ammo_src_in["descriptor_views"]))
    for key in ("src_desc", "source_descriptor_views"):
        v = crosswalk.get(key)
        if isinstance(v, (str, Path)) and v:
            src_candidates.append(Path(v))
    for key in ("host_desc", "host_descriptor_views"):
        v = crosswalk.get(key)
        if isinstance(v, (str, Path)) and v:
            host_candidates.append(Path(v))

    for sibling in (
        cw_dir / "ammo_descriptor_views.json",
        cw_dir / f"{adapter.title}_ammo_descriptor_views_wave32.json",
    ):
        src_candidates.append(sibling)
    for sibling in (
        cw_dir / "host_ammo_descriptor_views.json",
        cw_dir / "cmsf2_ammo_descriptor_views_wave32.json",
        cw_dir / "cmsf2_ammo_descriptor_supplement_wave32.json",
    ):
        host_candidates.append(sibling)

    pd_sibling = cw_dir / "ammo_private_descriptor_rows.json"
    if pd_sibling.is_file():
        try:
            pd_sib_doc = json.loads(pd_sibling.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            pd_sib_doc = None
        p_cls, p_sidx, _ = _extract_descriptor_fields_from_doc(pd_sib_doc, physical_default=True)
        for did, val in p_cls.items():
            host_cls8.setdefault(did, val)
        for did, val in p_sidx.items():
            host_subview_idx.setdefault(did, val)

    for cap_key in ("host_capture", "source_capture"):
        cap_val = crosswalk.get(cap_key)
        if isinstance(cap_val, str) and cap_val.strip():
            cap_path = Path(cap_val)
            if cap_path.is_file():
                cap_dir = cap_path.parent
                src_candidates.append(cap_dir / f"{adapter.title}_ammo_descriptor_views_wave32.json")
                host_candidates.append(cap_dir / "cmsf2_ammo_descriptor_views_wave32.json")
                host_candidates.append(cap_dir / "cmsf2_ammo_descriptor_supplement_wave32.json")

    seen_src: Set[Path] = set()
    for cand in src_candidates:
        if cand in seen_src or not cand.is_file():
            continue
        seen_src.add(cand)
        try:
            doc = json.loads(cand.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(doc, dict) and ("source" in doc or "host" in doc):
            s_cls, s_sidx, s_srows = _extract_descriptor_fields_from_doc(doc.get("source"))
            for did, val in s_cls.items():
                src_cls8.setdefault(did, val)
            for did, val in s_sidx.items():
                src_subview_idx.setdefault(did, val)
            for sid, val in s_srows.items():
                src_subview_rows.setdefault(sid, val)
            h_cls, h_sidx, h_srows = _extract_descriptor_fields_from_doc(doc.get("host"))
            for did, val in h_cls.items():
                host_cls8.setdefault(did, val)
            for did, val in h_sidx.items():
                host_subview_idx.setdefault(did, val)
            for sid, val in h_srows.items():
                host_subview_rows.setdefault(sid, val)
        else:
            s_cls, s_sidx, s_srows = _extract_descriptor_fields_from_doc(doc)
            for did, val in s_cls.items():
                src_cls8.setdefault(did, val)
            for did, val in s_sidx.items():
                src_subview_idx.setdefault(did, val)
            for sid, val in s_srows.items():
                src_subview_rows.setdefault(sid, val)

    seen_host: Set[Path] = set()
    for cand in host_candidates:
        if cand in seen_host or not cand.is_file():
            continue
        seen_host.add(cand)
        try:
            doc = json.loads(cand.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        h_cls, h_sidx, h_srows = _extract_descriptor_fields_from_doc(doc)
        for did, val in h_cls.items():
            host_cls8.setdefault(did, val)
        for did, val in h_sidx.items():
            host_subview_idx.setdefault(did, val)
        for sid, val in h_srows.items():
            host_subview_rows.setdefault(sid, val)

    return {
        "src_cls8": src_cls8,
        "host_cls8": host_cls8,
        "src_subview_idx": src_subview_idx,
        "host_subview_idx": host_subview_idx,
        "src_subview_rows": src_subview_rows,
        "host_subview_rows": host_subview_rows,
    }


def evaluate_ammo_consumer_boundaries(
    adapter: TitleAdapter,
    *,
    target_context: TargetPublishContext,
    crosswalk_path: Optional[Path],
    native_rows_path: Optional[Path],
    ammo_state: Optional[Dict[str, Any]],
    weapon_documents: Optional[Dict[str, Any]] = None,
    middleware_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Enforce B04 consumer-equivalence and branch gates over reached closure ammo rows."""
    if not adapter.implemented:
        blocker = {
            "stage": "consumer_boundary",
            "code": "TITLE_ADAPTER_UNIMPLEMENTED",
            "severity": "BLOCK",
            "source_title": adapter.upper_title,
            "domain": "title_adapter",
            "missing_domains": list(adapter.missing_adapter_domains),
            "reason": (
                f"no implemented consumer adapter for {adapter.upper_title}; missing: "
                + ", ".join(adapter.missing_adapter_domains)
            ),
        }
        return {
            "ok": False,
            "blockers": [blocker],
            "checked_source_ammo_ids": [],
            "checked_class38": [],
            "checked_descriptors": [],
            "runtime_support_requirements": [],
        }

    if ammo_state is None:
        # No Ammo row entered this run's build, so no dispatch index was reached.
        return {
            "ok": True,
            "blockers": [],
            "checked_source_ammo_ids": [],
            "checked_class38": [],
            "checked_descriptors": [],
            "runtime_support_requirements": [],
        }
    if crosswalk_path is None or not Path(crosswalk_path).is_file():
        # Ammo rows exist but their consumer evidence does not: fail closed rather
        # than report success with an unverified crosswalk.
        return {
            "ok": False,
            "blockers": [{
                "stage": "consumer_boundary",
                "code": "AMMO_CONSUMER_BRANCH_UNSUPPORTED",
                "severity": "BLOCK",
                "source_title": adapter.upper_title,
                "target_host": f"{target_context.host_title} {target_context.host_version_exact}",
                "domain": "ammo_crosswalk",
                "reason": (
                    "Ammo rows were built for this run but the Ammo crosswalk evidence is "
                    f"missing ({crosswalk_path!r}); consumer boundaries cannot be verified"
                ),
            }],
            "checked_source_ammo_ids": [],
            "checked_class38": [],
            "checked_descriptors": [],
            "runtime_support_requirements": [],
        }

    crosswalk = json.loads(Path(crosswalk_path).read_text(encoding="utf-8"))
    if not isinstance(crosswalk, dict):
        return {
            "ok": False,
            "blockers": [{
                "stage": "consumer_boundary",
                "code": "AMMO_CONSUMER_BRANCH_UNSUPPORTED",
                "severity": "BLOCK",
                "source_title": adapter.upper_title,
                "target_host": f"{target_context.host_title} {target_context.host_version_exact}",
                "domain": "ammo_crosswalk",
                "reason": f"ammo crosswalk at {crosswalk_path} is not a JSON object",
            }],
            "checked_source_ammo_ids": [],
            "checked_class38": [],
            "checked_descriptors": [],
            "runtime_support_requirements": [],
        }

    ammo_id_map = crosswalk.get("ammo_id_map")
    if not isinstance(ammo_id_map, dict):
        ammo_id_map = {}
    raw_c38_container = crosswalk.get("class38_map")
    c38_table = raw_c38_container.get("table") if isinstance(raw_c38_container, dict) else None
    class38_map = raw_c38_container.get("map") if isinstance(raw_c38_container, dict) else None
    descriptor_map = crosswalk.get("descriptor_map")
    private_desc_by_id = _extract_private_descriptors(crosswalk)
    desc_evidence = _load_descriptor_consumer_evidence(
        adapter,
        crosswalk_path=Path(crosswalk_path),
        crosswalk=crosswalk,
        ammo_state=ammo_state,
        private_desc_by_id=private_desc_by_id,
    )
    src_desc_cls8_by_id = desc_evidence["src_cls8"]
    host_desc_cls8_by_id = desc_evidence["host_cls8"]
    src_subview_idx_by_id = desc_evidence["src_subview_idx"]
    host_subview_idx_by_id = desc_evidence["host_subview_idx"]

    crosswalk_records = {
        int(rec["source_id"]): rec
        for rec in (crosswalk.get("records") or ())
        if isinstance(rec, dict) and _is_int(rec.get("source_id"))
    }

    native_raw_by_sid: Dict[int, bytes] = {}
    persistent_key_by_sid: Dict[int, int] = {}
    if native_rows_path is not None and Path(native_rows_path).is_file():
        native_doc = json.loads(Path(native_rows_path).read_text(encoding="utf-8"))
        for row in (native_doc.get("rows") or () if isinstance(native_doc, dict) else ()):
            if isinstance(row, dict) and _is_int(row.get("source_ammo_id")):
                sid_int = int(row["source_ammo_id"])
                raw_hex = row.get("raw_hex")
                if isinstance(raw_hex, str) and raw_hex:
                    native_raw_by_sid[sid_int] = bytes.fromhex(raw_hex)
                if _is_int(row.get("host_persistent_key")):
                    persistent_key_by_sid[sid_int] = int(row["host_persistent_key"])
    for row in (ammo_state.get("rows") or () if isinstance(ammo_state.get("rows"), list) else ()):
        if isinstance(row, dict) and _is_int(row.get("source_ammo_id")) and _is_int(row.get("host_persistent_key")):
            persistent_key_by_sid.setdefault(int(row["source_ammo_id"]), int(row["host_persistent_key"]))

    raw_ids = ammo_state.get("source_ids")
    if raw_ids is None:
        raw_ids = ammo_state.get("selected_source_ids")
    selected_ids = sorted(
        int(sid)
        for sid in (raw_ids or ())
        if _is_int(sid) and sid > 0
    )

    effective_weapon_docs = weapon_documents
    if effective_weapon_docs is None and isinstance(ammo_state.get("weapon_documents"), dict):
        effective_weapon_docs = ammo_state.get("weapon_documents")
    effective_mw_dir = middleware_dir
    if effective_mw_dir is None and ammo_state.get("middleware_dir"):
        effective_mw_dir = Path(ammo_state["middleware_dir"])

    spec = adapter.consumer_boundaries
    blockers: List[Dict[str, Any]] = []
    checked_class38: Dict[int, Dict[str, Any]] = {}
    checked_descriptors: Dict[int, Dict[str, Any]] = {}
    runtime_support_requirements: List[Dict[str, Any]] = []
    runtime_support_checks: Dict[str, Any] = {}
    weapon_coverage_by_binding: Dict[Tuple[str, int], Dict[str, Any]] = {}
    middleware_check_by_symbol: Dict[str, Dict[str, Any]] = {}

    if selected_ids and (not isinstance(class38_map, dict) or not class38_map):
        blockers.append({
            "stage": "consumer_boundary",
            "code": "AMMO_CONSUMER_BRANCH_UNSUPPORTED",
            "severity": "BLOCK",
            "source_title": adapter.upper_title,
            "target_host": f"{target_context.host_title} {target_context.host_version_exact}",
            "domain": "ammo_class38",
            "source_ammo_ids": selected_ids,
            "reason": (
                f"crosswalk {crosswalk_path} lacks class38_map; cannot verify consumer branch "
                "equivalence for reached ammo rows"
            ),
        })
        class38_map = {}

    if selected_ids and (
        (not isinstance(descriptor_map, dict) or not descriptor_map) and not private_desc_by_id
    ):
        blockers.append({
            "stage": "consumer_boundary",
            "code": "AMMO_DESCRIPTOR_CONSUMER_UNSUPPORTED",
            "severity": "BLOCK",
            "source_title": adapter.upper_title,
            "target_host": f"{target_context.host_title} {target_context.host_version_exact}",
            "domain": "ammo_descriptor",
            "source_ammo_ids": selected_ids,
            "reason": (
                f"crosswalk {crosswalk_path} lacks descriptor_map and private_descriptors; "
                "cannot verify warhead descriptor equivalence for reached ammo rows"
            ),
        })
    if not isinstance(descriptor_map, dict):
        descriptor_map = {}

    # Aggregate reached source rows per dispatch/descriptor index cleanly.
    trimmed_hits: Dict[int, List[Tuple[int, Optional[int]]]] = {}
    sentinel_hits: Dict[int, List[Tuple[int, Optional[int]]]] = {}
    nonzero_c38_hits: Dict[int, List[Tuple[int, Optional[int], Dict[str, Any]]]] = {}
    missing_c38_sids: List[int] = []
    missing_desc_sids: List[int] = []
    desc_hits: Dict[int, List[int]] = {}

    for sid in selected_ids:
        entry = ammo_id_map.get(str(sid))
        if not isinstance(entry, dict):
            entry = {}
        host_ammo_id = entry.get("host_ammo_id") if _is_int(entry.get("host_ammo_id")) else None
        cw_rec = crosswalk_records.get(sid)
        if not isinstance(cw_rec, dict):
            cw_rec = {}
        cw_details = cw_rec.get("details") if isinstance(cw_rec.get("details"), dict) else {}
        reuse_block = cw_details.get("reuse") if isinstance(cw_details.get("reuse"), dict) else {}
        reuse_domains = reuse_block.get("domains") if isinstance(reuse_block.get("domains"), dict) else {}
        c38_detail = cw_details.get("class38") if isinstance(cw_details.get("class38"), dict) else {}
        desc_detail = cw_details.get("descriptor") if isinstance(cw_details.get("descriptor"), dict) else {}

        src_c38 = c38_detail.get("source_index")
        if src_c38 is None:
            src_c38 = reuse_domains.get("class38")
        if src_c38 is None:
            src_c38 = entry.get("source_class38")
        if src_c38 is None and not cw_rec and sid in native_raw_by_sid and len(native_raw_by_sid[sid]) > 0x38:
            src_c38 = native_raw_by_sid[sid][0x38]

        if not _is_int(src_c38) or src_c38 < 0:
            missing_c38_sids.append(sid)
        else:
            c38_entry = class38_map.get(str(src_c38)) if isinstance(class38_map.get(str(src_c38)), dict) else {}
            checked_class38.setdefault(
                src_c38,
                {
                    "source_class38": src_c38,
                    "host_class38": (
                        c38_detail.get("host_index")
                        if c38_detail.get("host_index") is not None
                        else c38_entry.get("host_index")
                    ),
                    "source_secondary_index": c38_entry.get("source_secondary_index"),
                    "crosswalk_status": c38_entry.get("status"),
                },
            )
            if src_c38 in spec.trimmed_class38_branches:
                trimmed_hits.setdefault(src_c38, []).append((sid, host_ammo_id))
            elif src_c38 in spec.sentinel_class38_branches:
                sentinel_hits.setdefault(src_c38, []).append((sid, host_ammo_id))
            elif src_c38 != 0:
                nonzero_c38_hits.setdefault(src_c38, []).append((sid, host_ammo_id, c38_detail))

        src_desc = desc_detail.get("source_id")
        if src_desc is None:
            src_desc = reuse_domains.get("descriptor")
        if src_desc is None:
            src_desc = entry.get("source_descriptor_id")
        if (
            src_desc is None
            and not cw_rec
            and str(sid) not in ammo_id_map
            and sid in native_raw_by_sid
            and len(native_raw_by_sid[sid]) >= 0x18
        ):
            raw_desc = struct.unpack_from("<I", native_raw_by_sid[sid], 0x14)[0]
            if raw_desc < _PRIVATE_DESC_REF_BASE:
                src_desc = raw_desc

        if not _is_int(src_desc) or src_desc < 0:
            missing_desc_sids.append(sid)
        else:
            desc_hits.setdefault(src_desc, []).append(sid)

    selected_id_set = set(selected_ids)
    reached_c38_set = set(checked_class38)
    for binding in spec.runtime_support_bindings:
        is_reached = (
            (binding.domain == "ammo_class38" and binding.dispatch_index in reached_c38_set)
            or (binding.parent_source_id is not None and binding.parent_source_id in selected_id_set)
        )
        if not is_reached:
            continue
        child_sid = binding.required_child_ids[0] if binding.required_child_ids else None
        pk_map = dict(binding.child_persistent_key_crosschecks)
        expected_child_pk = pk_map.get(child_sid) if child_sid is not None else None
        feature_key = binding.feature or f"{binding.domain}_{binding.dispatch_index}"
        req_entry = {
            "feature": feature_key,
            "source_title": adapter.upper_title,
            "domain": binding.domain,
            "dispatch_index": binding.dispatch_index,
            "parent_source_ammo_id": binding.parent_source_id,
            "child_source_ammo_id": child_sid,
            "child_persistent_key_crosscheck": expected_child_pk,
            "required_descriptors": list(binding.required_descriptors),
            "required_host_version": binding.target_host_version,
            "middleware_symbol": binding.middleware_symbol,
        }
        runtime_support_requirements.append(req_entry)

        mw_check: Dict[str, Any] = {"ok": True, "reason": None, "checks": {}}
        if binding.middleware_symbol:
            mw_check = middleware_check_by_symbol.get(binding.middleware_symbol)
            if mw_check is None:
                mw_check = _check_middleware_runtime_support_build(
                    middleware_dir=effective_mw_dir,
                    middleware_symbol=binding.middleware_symbol,
                )
                middleware_check_by_symbol[binding.middleware_symbol] = mw_check

        cov_result: Optional[Dict[str, Any]] = None
        if binding.parent_source_id is not None and child_sid is not None:
            cov_result = _inspect_tow2b_weapon_coverage(
                parent_source_id=binding.parent_source_id,
                child_source_id=child_sid,
                ammo_id_map=ammo_id_map,
                weapon_documents=effective_weapon_docs,
                persistent_key_by_sid=persistent_key_by_sid,
                expected_child_persistent_key=expected_child_pk,
            )
            weapon_coverage_by_binding[(binding.domain, binding.dispatch_index)] = cov_result
            if expected_child_pk is None and cov_result.get("child_host_persistent_key") is not None:
                req_entry["child_persistent_key_crosscheck"] = cov_result["child_host_persistent_key"]
            if not cov_result["ok"]:
                blockers.append({
                    "stage": "consumer_boundary",
                    "code": "AMMO_TOW2B_WEAPON_COVERAGE_UNSUPPORTED",
                    "severity": "BLOCK",
                    "source_title": adapter.upper_title,
                    "target_host": f"{target_context.host_title} {target_context.host_version_exact}",
                    "domain": "ammo_weapon_coverage",
                    "dispatch_index": binding.dispatch_index,
                    "branch_name": binding.branch_name,
                    "source_ammo_ids": [binding.parent_source_id, child_sid],
                    "parent_host_id": cov_result.get("parent_host_id"),
                    "child_host_id": cov_result.get("child_host_id"),
                    "invalid_carriers": list(cov_result.get("invalid_carriers") or ()),
                    "reason": cov_result["reason"],
                })

        runtime_support_checks[feature_key] = {
            "middleware": mw_check,
            "weapon_coverage": cov_result,
        }

        if (
            binding.parent_source_id is not None
            and binding.parent_source_id in selected_id_set
            and binding.dispatch_index not in trimmed_hits
            and binding.dispatch_index not in sentinel_hits
            and binding.dispatch_index not in nonzero_c38_hits
        ):
            supported, reject_detail = _has_enforced_runtime_support(
                spec.runtime_support_bindings,
                domain=binding.domain,
                dispatch_index=binding.dispatch_index,
                target_version_exact=target_context.host_version_exact,
                reached_source_ids=selected_ids,
                ammo_id_map=ammo_id_map,
                weapon_coverage_by_binding=weapon_coverage_by_binding,
                middleware_check_by_symbol=middleware_check_by_symbol,
                middleware_dir=effective_mw_dir,
            )
            if not supported:
                blockers.append({
                    "stage": "consumer_boundary",
                    "code": "AMMO_RUNTIME_SUPPORT_UNSUPPORTED",
                    "severity": "BLOCK",
                    "source_title": adapter.upper_title,
                    "target_host": f"{target_context.host_title} {target_context.host_version_exact}",
                    "domain": binding.domain,
                    "dispatch_index": binding.dispatch_index,
                    "branch_name": binding.branch_name,
                    "source_ammo_ids": [binding.parent_source_id],
                    "reason": reject_detail or f"runtime support unavailable for {binding.branch_name}",
                })

    if missing_c38_sids:
        blockers.append({
            "stage": "consumer_boundary",
            "code": "AMMO_CONSUMER_BRANCH_UNSUPPORTED",
            "severity": "BLOCK",
            "source_title": adapter.upper_title,
            "target_host": f"{target_context.host_title} {target_context.host_version_exact}",
            "domain": "ammo_class38",
            "source_ammo_ids": sorted(missing_c38_sids),
            "reason": (
                f"reached source ammo id(s) {sorted(missing_c38_sids)} failed to resolve a valid "
                "integer class38 dispatch index (fail-closed)"
            ),
        })

    if missing_desc_sids:
        blockers.append({
            "stage": "consumer_boundary",
            "code": "AMMO_DESCRIPTOR_CONSUMER_UNSUPPORTED",
            "severity": "BLOCK",
            "source_title": adapter.upper_title,
            "target_host": f"{target_context.host_title} {target_context.host_version_exact}",
            "domain": "ammo_descriptor",
            "source_ammo_ids": sorted(missing_desc_sids),
            "reason": (
                f"reached source ammo id(s) {sorted(missing_desc_sids)} failed to resolve a valid "
                "integer warhead descriptor_id (fail-closed)"
            ),
        })

    for c38_idx, pairs in sorted(trimmed_hits.items()):
        supported, reject_detail = _has_enforced_runtime_support(
            spec.runtime_support_bindings,
            domain="ammo_class38",
            dispatch_index=c38_idx,
            target_version_exact=target_context.host_version_exact,
            reached_source_ids=selected_ids,
            ammo_id_map=ammo_id_map,
            weapon_coverage_by_binding=weapon_coverage_by_binding,
            middleware_check_by_symbol=middleware_check_by_symbol,
            middleware_dir=effective_mw_dir,
        )
        meta = spec.trimmed_class38_branches[c38_idx]
        if supported:
            req_children = [cid for cid in (meta.get("required_child_ammo_ids") or ()) if _is_int(cid)]
            missing_children = [
                cid
                for cid in req_children
                if cid not in selected_ids or (ammo_id_map.get(str(cid)) or {}).get("blocked", True)
            ]
            if not missing_children:
                continue
            reject_detail = (
                f"hardcoded child ammo id(s) {missing_children} required by {meta.get('branch_name')} "
                "are not closed in the host-mapped ammo set"
            )
        sids = sorted(sid for sid, _ in pairs)
        hids = [hid for _, hid in sorted(pairs) if hid is not None]
        reason = meta["note"]
        if reject_detail:
            reason = f"{reason}; {reject_detail}"
        else:
            reason = f"{reason}; no enforced {target_context.host_title} {target_context.host_version_exact} runtime support hook is active"
        blockers.append({
            "stage": "consumer_boundary",
            "code": "AMMO_CONSUMER_BRANCH_UNSUPPORTED",
            "severity": "BLOCK",
            "source_title": adapter.upper_title,
            "target_host": f"{target_context.host_title} {target_context.host_version_exact}",
            "domain": "ammo_class38",
            "dispatch_index": c38_idx,
            "branch_name": meta.get("branch_name"),
            "source_ammo_ids": sids,
            "host_ammo_ids": hids,
            "required_child_ids": list(meta.get("required_child_ammo_ids") or ()),
            "reason": reason,
        })

    for c38_idx, pairs in sorted(sentinel_hits.items()):
        supported, reject_detail = _has_enforced_runtime_support(
            spec.runtime_support_bindings,
            domain="ammo_class38",
            dispatch_index=c38_idx,
            target_version_exact=target_context.host_version_exact,
            reached_source_ids=selected_ids,
            ammo_id_map=ammo_id_map,
            weapon_coverage_by_binding=weapon_coverage_by_binding,
            middleware_check_by_symbol=middleware_check_by_symbol,
            middleware_dir=effective_mw_dir,
        )
        meta = spec.sentinel_class38_branches[c38_idx]
        if supported:
            req_children = [cid for cid in (meta.get("required_child_ammo_ids") or ()) if _is_int(cid)]
            missing_children = [
                cid
                for cid in req_children
                if cid not in selected_ids or (ammo_id_map.get(str(cid)) or {}).get("blocked", True)
            ]
            if not missing_children:
                continue
            reject_detail = (
                f"hardcoded child ammo id(s) {missing_children} required by {meta.get('branch_name')} "
                "are not closed in the host-mapped ammo set"
            )
        sids = sorted(sid for sid, _ in pairs)
        reason = meta["note"]
        if reject_detail:
            reason = f"{reason}; {reject_detail}"
        blockers.append({
            "stage": "consumer_boundary",
            "code": "AMMO_CONSUMER_BRANCH_UNSUPPORTED",
            "severity": "BLOCK",
            "source_title": adapter.upper_title,
            "target_host": f"{target_context.host_title} {target_context.host_version_exact}",
            "domain": "ammo_class38",
            "dispatch_index": c38_idx,
            "branch_name": meta.get("branch_name"),
            "source_ammo_ids": sids,
            "reason": reason,
        })

    if class38_map:
        for c38_idx, entries in sorted(nonzero_c38_hits.items()):
            c38_info = class38_map.get(str(c38_idx))
            detail_entries = [detail for _, _, detail in entries if detail]
            reject_reason = _verify_nonzero_class38_entry(
                c38_idx,
                c38_info,
                detail_entries,
                c38_table=c38_table if isinstance(c38_table, dict) else None,
                spec=spec,
                target_version_exact=target_context.host_version_exact,
                reached_source_ids=selected_ids,
                ammo_id_map=ammo_id_map,
                weapon_coverage_by_binding=weapon_coverage_by_binding,
                middleware_check_by_symbol=middleware_check_by_symbol,
                middleware_dir=effective_mw_dir,
            )
            if reject_reason is not None:
                sids = sorted(sid for sid, _, _ in entries)
                status_val = c38_info.get("status", "missing") if isinstance(c38_info, dict) else "missing"
                blockers.append({
                    "stage": "consumer_boundary",
                    "code": "AMMO_CONSUMER_BRANCH_UNSUPPORTED",
                    "severity": "BLOCK",
                    "source_title": adapter.upper_title,
                    "target_host": f"{target_context.host_title} {target_context.host_version_exact}",
                    "domain": "ammo_class38",
                    "dispatch_index": c38_idx,
                    "source_ammo_ids": sids,
                    "crosswalk_status": status_val,
                    "reason": reject_reason,
                })

    for desc_idx, sids in sorted(desc_hits.items()):
        raw_d_info = descriptor_map.get(str(desc_idx))
        d_info = raw_d_info if isinstance(raw_d_info, dict) else {}
        d_status = d_info.get("status", "missing") if isinstance(raw_d_info, dict) else "missing"
        raw_diff = list(d_info.get("diff") or ())
        ignored_offsets = [
            item for item in (d_info.get("ignored_offsets") or ())
            if isinstance(item, str) and item.strip()
        ]
        unexpected_diff = _descriptor_unexpected_diff(raw_diff, ignored_offsets)
        private_row = private_desc_by_id.get(desc_idx)
        private_evidence_reason = _private_descriptor_evidence_error(
            private_row, desc_idx,
            spec.descriptor_consumer_view_bytes or 76)
        identity_host_id = d_info.get("identity_host_id")
        name_status = (d_info.get("name_text") or {}).get("status") if isinstance(d_info.get("name_text"), dict) else None
        host_desc_id = d_info.get("host_id") if _is_int(d_info.get("host_id")) else None

        src_cls8 = _first_int(d_info, ("cls8", "source_cls8", "descriptor_cls8"))
        if src_cls8 is None:
            src_cls8 = src_desc_cls8_by_id.get(desc_idx)
        host_cls8 = _first_int(d_info, ("host_cls8", "target_cls8"))
        if host_cls8 is None and host_desc_id is not None and host_desc_id in host_desc_cls8_by_id:
            host_cls8 = host_desc_cls8_by_id[host_desc_id]
        elif host_cls8 is None and private_row is not None and desc_idx in host_desc_cls8_by_id:
            host_cls8 = host_desc_cls8_by_id[desc_idx]

        src_subview_idx = _first_int(d_info, ("subview_index", "source_subview_index", "nested_view_index"))
        if src_subview_idx is None:
            src_subview_idx = src_subview_idx_by_id.get(desc_idx)
        host_subview_idx = _first_int(d_info, ("host_subview_index", "target_subview_index"))
        if host_subview_idx is None and host_desc_id is not None and host_desc_id in host_subview_idx_by_id:
            host_subview_idx = host_subview_idx_by_id[host_desc_id]
        elif host_subview_idx is None and private_row is not None and desc_idx in host_subview_idx_by_id:
            host_subview_idx = host_subview_idx_by_id[desc_idx]


        checked_descriptors[desc_idx] = {
            "source_descriptor_id": desc_idx,
            "host_descriptor_id": host_desc_id,
            "source_cls8": src_cls8,
            "host_cls8": host_cls8,
            "source_subview_index": src_subview_idx,
            "host_subview_index": host_subview_idx,
            "status": d_status,
            "identity_host_id": identity_host_id,
            "diff": raw_diff,
            "unexpected_diff": unexpected_diff,
            "ignored_offsets": ignored_offsets,
            "private_descriptor_ref": (
                private_row.get("descriptor_reference_hex") if private_row is not None else None
            ),
            "source_ammo_count": len(sids),
        }

        cls8_reason: Optional[str] = None
        if src_cls8 is None or src_cls8 < 0:
            cls8_reason = (
                f"reached warhead descriptor={desc_idx} lacks a valid cls(+8) field"
            )
        elif host_cls8 is None or not _is_int(host_cls8):
            cls8_reason = (
                f"reached warhead descriptor={desc_idx} has no host cls(+8) mapping"
            )
        elif host_cls8 != src_cls8:
            cls8_reason = (
                f"reached warhead descriptor={desc_idx} cls(+8) mismatch: "
                f"source_cls8={src_cls8} != host_cls8={host_cls8}"
            )

        raw_candidates = d_info.get("candidates")
        candidate_ids = [
            int(item) for item in (raw_candidates or ()) if _is_int(item)
        ]
        candidate_unique = (
            isinstance(raw_candidates, list) and len(raw_candidates) == 1
            and len(candidate_ids) == 1 and host_desc_id is not None
            and candidate_ids[0] == host_desc_id
        )
        status_reason: Optional[str] = None
        if d_status not in ("unique", "unique_consumed_fields"):
            status_reason = (
                f"reached warhead descriptor={desc_idx} status={d_status!r} is not an "
                "audited descriptor consumer status"
            )
        elif not candidate_unique:
            status_reason = (
                f"reached warhead descriptor={desc_idx} candidate mapping is not unique for "
                f"host_id={host_desc_id!r} (candidates={raw_candidates!r})"
            )

        diff_reason: Optional[str] = None
        if d_status == "unique" and unexpected_diff:
            diff_reason = (
                f"reached warhead descriptor={desc_idx} unique mapping has unexpected diff "
                f"offsets {unexpected_diff}"
            )
        elif d_status == "unique_consumed_fields" and (
                unexpected_diff or not ignored_offsets):
            diff_reason = (
                f"reached warhead descriptor={desc_idx} consumed-field mapping has "
                f"unexpected diff offsets {unexpected_diff} or no producer ignored region "
                f"({ignored_offsets})"
            )

        identity_reason: Optional[str] = None
        if private_row is not None:
            # A private row replaces the generic identity/name mapping, not the
            # consumer gate: bytes/prepared name/reference are verified here.
            identity_reason = private_evidence_reason
            private_host = private_row.get("host_descriptor_id")
            if identity_reason is None and _is_int(private_host) and _is_int(host_desc_id):
                if int(private_host) != int(host_desc_id):
                    identity_reason = (
                        f"private descriptor row host_descriptor_id={private_host!r} "
                        f"conflicts with crosswalk host_id={host_desc_id}"
                    )
        elif d_status == "unique_consumed_fields":
            # Producer semantics: consumed-field scope is never identity-grade
            # (identity_host_id is intentionally None) but the host row and the
            # read-DWORD equality are explicit.  Name text must still match.
            if name_status not in (None, "equal"):
                identity_reason = (
                    f"reached warhead descriptor={desc_idx} consumed-field name text is not "
                    f"equal (name_text.status={name_status!r})"
                )
        else:
            if not _is_int(identity_host_id):
                identity_reason = (
                    f"reached warhead descriptor={desc_idx} has no established host identity "
                    f"(identity_host_id={identity_host_id!r}); identity conflict"
                )
            elif not _is_int(host_desc_id) or int(identity_host_id) != int(host_desc_id):
                identity_reason = (
                    f"reached warhead descriptor={desc_idx} identity_host_id={identity_host_id!r} "
                    f"does not match the unique host_id={host_desc_id!r}"
                )
            elif name_status not in (None, "equal"):
                identity_reason = (
                    f"reached warhead descriptor={desc_idx} name identity conflict "
                    f"(name_text.status={name_status!r})"
                )

        consumer_reason = cls8_reason or status_reason or diff_reason or identity_reason
        if consumer_reason is not None:
            reason = consumer_reason
            blockers.append({
                "stage": "consumer_boundary",
                "code": "AMMO_DESCRIPTOR_CONSUMER_UNSUPPORTED",
                "severity": "BLOCK",
                "source_title": adapter.upper_title,
                "target_host": f"{target_context.host_title} {target_context.host_version_exact}",
                "domain": "ammo_descriptor",
                "dispatch_index": desc_idx,
                "source_cls8": src_cls8,
                "host_cls8": host_cls8,
                "source_ammo_ids": sorted(sids),
                "crosswalk_status": d_status,
                "unexpected_diff_offsets": unexpected_diff,
                "reason": reason,
            })

    warnings = []
    if checked_class38 or checked_descriptors:
        warnings.append({
            "stage": "consumer_boundary",
            "code": "AMMO_BEHAVIOR_EQUIVALENCE_UNVERIFIED",
            "severity": "WARN",
            "source_title": adapter.upper_title,
            "source_descriptor_ids": sorted(checked_descriptors),
            "source_ammo_ids": selected_ids,
            "reason": (
                "cross-title ammunition behaviour is not certified; mapped records use "
                "CMSF2 native consumers and may differ from the source title"
            ),
        })
    return {
        "ok": not blockers,
        "blockers": blockers,
        "warnings": warnings,
        "checked_source_ammo_ids": selected_ids,
        "checked_class38": [checked_class38[k] for k in sorted(checked_class38)],
        "checked_descriptors": [checked_descriptors[k] for k in sorted(checked_descriptors)],
        "runtime_support_requirements": runtime_support_requirements,
        "runtime_support_checks": runtime_support_checks,
    }
