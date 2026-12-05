#!/usr/bin/env python3
"""AIO mod integration bridge for offline cross-title map imports.

Emits a structured conversion & asset-gap manifest consumed by AIO's
deps_resolver / pack_builder pipeline, and reserves the TOENode bridge contract
for future full-scenario unit migration once AIO vehicle/specialist/save-load
support is complete.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Any

MANIFEST_SCHEMA_VERSION = 1


def build_aio_manifest(
    source_path: Path,
    output_path: Path,
    conversion_report: dict[str, Any],
) -> dict[str, Any]:
    """Build standardized AIO map-import manifest with 3-way asset provenance and TOE bridge status."""
    gaps = conversion_report.get("aio_asset_gaps", {})
    gap_summary = {domain: len(items) for domain, items in gaps.items()}
    aio_profile = conversion_report.get("aio_profile", "native")
    runtime_requirements: dict[str, Any] = {
        "enforcement": "startup_install_guarantee_and_artifact_hint_only",
        "required_content_domains": [],
        "required_archives": [],
    }
    if aio_profile == "cmbs":
        runtime_requirements["enforcement"] = "preload_facade_gate_refusal_and_startup_install"
        runtime_requirements["required_content_domains"].append(
            {
                "domain": "wave1_map_assets",
                "schema": "aio.wave1-map-terrain-unlock.v1",
            }
        )
        runtime_requirements["required_archives"].append("z_aio_cmbs_map_wave1.brz")
        runtime_requirements["required_content_domains"].append(
            {
                "domain": "wave2_foliage_assets",
                "schema": "aio.wave2-foliage-union.v1",
            }
        )
        runtime_requirements["required_archives"].append("z_aio_cmbs_foliage_wave2.brz")
        roof_cw_id = (
            conversion_report.get("roof_crosswalk_id")
            or "cmbs_to_cmsf2_roof_style_v2"
        )
        runtime_requirements["required_content_domains"].append(
            {
                "domain": "wave3_building_assets",
                "schema": "aio.wave3-facade-style-union.v1",
                "crosswalk_id": "cmbs_to_cmsf2_facade_style_v1",
                "roof_crosswalk_id": roof_cw_id,
                **({"roof_schema": "aio.wave3-roof-style-union.v1"} if roof_cw_id == "cmbs_to_cmsf2_roof_style_v2" else {}),
            }
        )
        if conversion_report.get("independent_buildings_preserved", 0) > 0:
            supported_ids = conversion_report.get("supported_indep_ids") or []
            runtime_requirements["required_content_domains"].append(
                {
                    "domain": "wave3_indep_building_assets",
                    "schema": "aio.wave3-indep-building-assets.v1",
                    "supported_indep_ids": list(supported_ids),
                    "required_indep_ids": list(conversion_report.get("independent_buildings_preserved_ids") or []),
                }
            )
            runtime_requirements["required_archives"].append("z_aio_cmbs_indep_buildings.brz")
    climate_reqs = conversion_report.get("climate_requirements")
    if isinstance(climate_reqs, dict) and climate_reqs.get("requires_weather_climate"):
        runtime_requirements["required_content_domains"].append(
            {
                "domain": "weather_climate",
                "schema": "aio.weather-climate-unlock.v1",
                "snow_required": bool(climate_reqs.get("snow_required", False)),
            }
        )
    mod_tags = conversion_report.get("mod_tags", {})
    applied_tags = [
        str(t)
        for t in (mod_tags.get("applied") or [])
        if str(t).strip()
        and str(t).strip().lower() not in {"aio-wall-damage", "aio-roof-v2"}
        and not str(t).strip().lower().startswith("aio-wd-")
    ]
    if applied_tags:
        runtime_requirements["mod_tag_isolation_note"] = (
            "Scenario meta1 carries native bracket Mod Tags; install tagged visual theme "
            "archives in Data/ so FUN_0068ddb0 applies [tag] BMP overrides only to "
            "scenarios carrying the matching tag without polluting untagged native maps."
        )
        runtime_requirements["recommended_tagged_archives"] = [
            f"z_aio_{tag.lower()}_visual_theme_tagged.brz" for tag in applied_tags
        ]
    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "pipeline": "aio_offline_map_importer",
        "aio_profile": aio_profile,
        "source_file": str(source_path),
        "output_file": str(output_path),
        "source_title_id": conversion_report.get("source_title_id"),
        "source_version": conversion_report.get("source_version"),
        "target_version": conversion_report.get("target_version"),
        "grid_cells": conversion_report.get("grid_cells"),
        "grid_meters": conversion_report.get("grid_meters"),
        "scenario_layers_preserved": conversion_report.get("scenario_layers_preserved"),
        "scenario_source_version": conversion_report.get("scenario_source_version"),
        **(
            {"scenario_layers": conversion_report["scenario_layers"]}
            if isinstance(conversion_report.get("scenario_layers"), dict)
            else {}
        ),
        **(
            {"climate_requirements": climate_reqs}
            if isinstance(climate_reqs, dict)
            else {}
        ),
        "mod_tags": conversion_report.get("mod_tags", {}),
        "runtime_requirements": runtime_requirements,
        "toe_bridge": {
            "status": conversion_report.get("toe_bridge_status"),
            "source_toe_counts": conversion_report.get("source_toe_counts"),
            **(
                {"scenario_rewrite": conversion_report["scenario_rewrite"]}
                if "scenario_rewrite" in conversion_report
                else {
                    "requires": [
                        "HK-VEH-06 (Single Vehicles)",
                        "Specialist Teams eligibility catalog",
                        "Runtime save/load vehicle object stream verification",
                    ]
                }
            ),
        },
        "remaps": {
            "ground": conversion_report.get("ground_remaps", {}),
            "foliage": conversion_report.get("foliage_remaps", {}),
            "flavor_objects": conversion_report.get("flavor_remaps", {}),
            "building_types": conversion_report.get("building_type_remaps", {}),
            "building_facades": conversion_report.get("facade_remaps", {}),
            "building_roofs": conversion_report.get("roof_style_remaps", {}),
            "independent_buildings": conversion_report.get("independent_building_fallbacks", {}),
        },
        "independent_buildings_preserved": conversion_report.get("independent_buildings_preserved", 0),
        **(
            {
                "independent_building_note": (
                    "CMSF2 construction/save-load paths (FUN_0059add0/FUN_0052eba0/FUN_0052fbd0) "
                    "hardcode Building+0x94 = -1 and use a 0x438 Building layout (vs CMBS 0x440), "
                    "while FUN_0053AE60 retains a +0x94 >= 0 floor-mesh render branch not yet wired; "
                    "independent buildings therefore currently fall back to modular geometry or are "
                    "dropped via --drop-independent-buildings."
                )
            }
            if conversion_report.get("independent_building_fallbacks")
            else {}
        ),
        "lossy": conversion_report.get("lossy", False),
        "building_wall_bool_losses": conversion_report.get("building_wall_bool_losses", []),
        **(
            {
                "wall_damage_sidecar": conversion_report["wall_damage_sidecar"],
                "wall_damage_entries_count": conversion_report.get("wall_damage_entries_count", 0),
            }
            if "wall_damage_sidecar" in conversion_report
            else {}
        ),
        "asset_provenance": conversion_report.get("asset_provenance", {}),
        **(
            {
                "official_unlisted_flavor_variants": conversion_report[
                    "official_unlisted_flavor_variants"
                ]
            }
            if conversion_report.get("official_unlisted_flavor_variants")
            else {}
        ),
        "aio_asset_gaps_summary": gap_summary,
        "aio_asset_gaps": gaps,
    }


def fnv1a_64_hex(data: bytes) -> str:
    """Compute exact 64-bit FNV-1a hex digest matching WallDamageSidecar::ComputeFnv1a64."""
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return f"{h:016x}"


def compute_wall_damage_sidecar_id(
    building_count: int,
    entries: list[list[int]],
) -> str:
    """Compute canonical 64-bit FNV-1a hex identity of (building_count, sorted entries)."""
    canonical = sorted((int(b), int(fl), int(w)) for b, fl, w in entries)
    buf = bytearray(struct.pack("<II", int(building_count) & 0xFFFFFFFF, len(canonical) & 0xFFFFFFFF))
    for b, fl, w in canonical:
        buf.extend(struct.pack("<III", b & 0xFFFFFFFF, fl & 0xFFFFFFFF, w & 0xFFFFFFFF))
    return fnv1a_64_hex(bytes(buf))


def write_wall_damage_sidecar(
    output_path: Path,
    inner_stream_bytes: bytes,
    building_count: int,
    entries: list[list[int]],
    map_body_bytes: bytes | None = None,
) -> Path:
    """Write <output_stem>.aio_wall_damage.json alongside the converted .btt."""
    if map_body_bytes is None:
        from . import cmsf2_v9b

        _, _, body_off = cmsf2_v9b._find_body_offset(inner_stream_bytes)
        declared_len = struct.unpack_from("<I", inner_stream_bytes, body_off)[0]
        body_start = body_off + 4
        if body_start + declared_len > len(inner_stream_bytes):
            raise ValueError("inner_stream_bytes truncated before declared map body end")
        map_body_bytes = inner_stream_bytes[body_start : body_start + declared_len]
    sidecar_id = compute_wall_damage_sidecar_id(building_count, entries)
    target = output_path.with_suffix(".aio_wall_damage.json")
    payload = {
        "schema": "aio.scenario-wall-damage.v1",
        "btt_inner_fnv1a64": fnv1a_64_hex(inner_stream_bytes),
        "map_body_fnv1a64": fnv1a_64_hex(map_body_bytes),
        "sidecar_id": sidecar_id,
        "building_count": int(building_count),
        "entries": entries,
    }
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return target


def write_aio_manifest(
    source_path: Path,
    output_path: Path,
    conversion_report: dict[str, Any],
    manifest_path: Path | None = None,
) -> Path:
    """Write the AIO manifest JSON next to the converted .btt (or explicit path)."""
    target = manifest_path or output_path.with_suffix(".aio_manifest.json")
    manifest = build_aio_manifest(source_path, output_path, conversion_report)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return target
