#!/usr/bin/env python3
"""Offline CMBS -> CMSF2 non-snow weather/ground/calendar capability producer.

Reads static Weather (0x00d27e10, 17 rows x 0x38), GroundCondition (0x00b5e3f8,
9 rows x 0x44), and Region/Calendar (0x00c41ba4, 0x54) tables from CMBS
executable (and cross-checks against CMSF2 native tables), emitting:
  - <output-dir>/weather_climate_unlock.json (schema: aio.weather-climate-unlock.v1)
  - <output-dir>/weather_climate_report.json

This non-snow phase intentionally excludes snow weather (13..16) and snow ground
(5..8), keeps `snow_supported=false`, unlocks non-snow weather (0..12), non-snow
ground (0..4), discrete declared years (e.g. [2017]), months (0..11), and
discrete temperature enums declared by source region bounds ([0..5]).
"""

from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List

import pefile

SCHEMA_UNLOCK = "aio.weather-climate-unlock.v1"
SCHEMA_REPORT = "aio.weather-climate-report.v1"

# Static table VAs in unpacked 32-bit executables (preferred ImageBase 0x00400000).
CMBS_WEATHER_TABLE_VA = 0x00D27E10
CMBS_GROUND_TABLE_VA = 0x00B5E3F8
CMBS_REGION_ROW0_VA = 0x00C41BA4

CMSF2_WEATHER_TABLE_VA = 0x00E05150
CMSF2_GROUND_TABLE_VA = 0x00B21CE8
CMSF2_REGION_ROW0_VA = 0x00C52874

WEATHER_COUNT = 17
WEATHER_STRIDE = 0x38
WEATHER_AVAIL_OFF = 0x30
WEATHER_COND_OFF = 0x34

GROUND_COUNT = 9
GROUND_STRIDE = 0x44
GROUND_AVAIL_OFF = 0x38
GROUND_C1_OFF = 0x3C
GROUND_C2_OFF = 0x40

NON_SNOW_WEATHER_MAX_EXCL = 13  # 0..12 non-snow, 13..16 snow
NON_SNOW_GROUND_MAX_EXCL = 5    # 0..4 non-snow, 5..8 snow


def _read_weather_rows(pe: pefile.PE, table_va: int) -> List[Dict[str, int]]:
    ib = pe.OPTIONAL_HEADER.ImageBase
    rows: List[Dict[str, int]] = []
    for idx in range(WEATHER_COUNT):
        rva = (table_va - ib) + idx * WEATHER_STRIDE
        avail = pe.get_data(rva + WEATHER_AVAIL_OFF, 1)[0]
        cond = struct.unpack_from("<i", pe.get_data(rva + WEATHER_COND_OFF, 4), 0)[0]
        rows.append({"id": idx, "avail": int(avail), "cond": int(cond)})
    return rows


def _read_ground_rows(pe: pefile.PE, table_va: int) -> List[Dict[str, int]]:
    ib = pe.OPTIONAL_HEADER.ImageBase
    rows: List[Dict[str, int]] = []
    for idx in range(GROUND_COUNT):
        rva = (table_va - ib) + idx * GROUND_STRIDE
        avail = pe.get_data(rva + GROUND_AVAIL_OFF, 1)[0]
        c1, c2 = struct.unpack_from("<ii", pe.get_data(rva + GROUND_C1_OFF, 8), 0)
        rows.append({"id": idx, "avail": int(avail), "c1": int(c1), "c2": int(c2)})
    return rows


def _read_region_row0(pe: pefile.PE, row0_va: int) -> Dict[str, int]:
    ib = pe.OPTIONAL_HEADER.ImageBase
    raw = pe.get_data(row0_va - ib, 0x54)
    min_day, min_month, min_year, max_day, max_month, max_year = struct.unpack_from("<6i", raw, 0x24)
    min_temp, max_temp, cond2 = struct.unpack_from("<3i", raw, 0x44)
    return {
        "min_day": int(min_day),
        "min_month": int(min_month),
        "min_year": int(min_year),
        "max_day": int(max_day),
        "max_month": int(max_month),
        "max_year": int(max_year),
        "min_temp": int(min_temp),
        "max_temp": int(max_temp),
        "cond2": int(cond2),
    }


def build_weather_climate_unlock(
    *,
    source_exe: Path,
    host_exe: Path | None,
    output_dir: Path,
) -> Dict[str, Any]:
    src_pe = pefile.PE(str(source_exe), fast_load=True)
    src_weather = _read_weather_rows(src_pe, CMBS_WEATHER_TABLE_VA)
    src_ground = _read_ground_rows(src_pe, CMBS_GROUND_TABLE_VA)
    src_reg0 = _read_region_row0(src_pe, CMBS_REGION_ROW0_VA)

    for r in src_weather:
        if r["id"] >= NON_SNOW_WEATHER_MAX_EXCL and r["avail"] != 0:
            raise ValueError(
                f"Source EXE unexpectedly has snow weather {r['id']} avail={r['avail']}; "
                "non-snow phase excludes snow weather 13..16"
            )
    for r in src_ground:
        if r["id"] >= NON_SNOW_GROUND_MAX_EXCL and r["avail"] != 0:
            raise ValueError(
                f"Source EXE unexpectedly has snow ground {r['id']} avail={r['avail']}; "
                "non-snow phase excludes snow ground 5..8"
            )

    weather_ids = [
        r["id"]
        for r in src_weather
        if r["id"] < NON_SNOW_WEATHER_MAX_EXCL and r["avail"] != 0
    ]
    ground_ids = [
        r["id"]
        for r in src_ground
        if r["id"] < NON_SNOW_GROUND_MAX_EXCL and r["avail"] != 0
    ]
    if weather_ids != list(range(13)):
        raise ValueError(f"Unexpected CMBS non-snow weather_ids: {weather_ids}")
    if ground_ids != list(range(5)):
        raise ValueError(f"Unexpected CMBS non-snow ground_ids: {ground_ids}")

    min_y = src_reg0["min_year"]
    max_y = src_reg0["max_year"]
    if min_y < 1939 or max_y < min_y or max_y > 2100:
        raise ValueError(f"Invalid source region year range: {min_y}..{max_y}")
    years = list(range(min_y, max_y + 1))

    min_t = src_reg0["min_temp"]
    max_t = src_reg0["max_temp"]
    if min_t < 0 or max_t < min_t or max_t > 6:
        raise ValueError(f"Invalid source region temperature enum range: {min_t}..{max_t}")
    temperatures = list(range(min_t, max_t + 1))

    months = list(range(12))  # 0..11 (Jan..Dec); native FUN_0056ecb0 enforces month days & leap years

    host_baseline: Dict[str, Any] | None = None
    if host_exe is not None and host_exe.is_file():
        host_pe = pefile.PE(str(host_exe), fast_load=True)
        host_weather = _read_weather_rows(host_pe, CMSF2_WEATHER_TABLE_VA)
        host_ground = _read_ground_rows(host_pe, CMSF2_GROUND_TABLE_VA)
        host_reg0 = _read_region_row0(host_pe, CMSF2_REGION_ROW0_VA)
        host_baseline = {
            "native_weather_ids": [r["id"] for r in host_weather if r["avail"] != 0],
            "native_ground_ids": [r["id"] for r in host_ground if r["avail"] != 0],
            "native_years": list(range(host_reg0["min_year"], host_reg0["max_year"] + 1)),
            "native_months": list(range(host_reg0["min_month"], host_reg0["max_month"] + 1)),
            "native_temperatures": list(range(host_reg0["min_temp"], host_reg0["max_temp"] + 1)),
        }

    output_dir.mkdir(parents=True, exist_ok=True)
    unlock_doc: Dict[str, Any] = {
        "schema": SCHEMA_UNLOCK,
        "data_version": 1,
        "source_title": "CMBS",
        "snow_supported": False,
        "weather_ids": weather_ids,
        "ground_ids": ground_ids,
        "years": years,
        "months": months,
        "temperatures": temperatures,
        "source_region_defaults": {
            "min_month": src_reg0["min_month"],
            "max_month": src_reg0["max_month"],
            "min_day": src_reg0["min_day"],
            "max_day": src_reg0["max_day"],
            "min_temp": min_t,
            "max_temp": max_t,
        },
        "notes": (
            "Non-snow weather/ground/calendar unlock for CMBS in CMSF2. "
            "Excludes snow weather (13..16) and snow ground (5..8); "
            "years are merged discretely as native U packs in middleware."
        ),
    }
    report_doc: Dict[str, Any] = {
        "schema": SCHEMA_REPORT,
        "source_exe": str(source_exe),
        "host_exe": str(host_exe) if host_exe is not None else None,
        "snow_supported": False,
        "weather_ids": weather_ids,
        "ground_ids": ground_ids,
        "years": years,
        "months": months,
        "temperatures": temperatures,
        "source_region_row0": src_reg0,
        "host_native_baseline": host_baseline,
    }

    (output_dir / "weather_climate_unlock.json").write_text(
        json.dumps(unlock_doc, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "weather_climate_report.json").write_text(
        json.dumps(report_doc, indent=2) + "\n", encoding="utf-8"
    )
    return report_doc


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--source-exe", type=Path, required=True, help="Unpacked CMBS executable")
    ap.add_argument("--host-exe", type=Path, default=None, help="CMSF2 host executable")
    ap.add_argument("--output-dir", type=Path, required=True, help="Output directory")
    args = ap.parse_args()
    report = build_weather_climate_unlock(
        source_exe=args.source_exe.resolve(),
        host_exe=args.host_exe.resolve() if args.host_exe is not None else None,
        output_dir=args.output_dir.resolve(),
    )
    print(
        f"[weather_climate] weather={report['weather_ids']} "
        f"ground={report['ground_ids']} years={report['years']} "
        f"months={report['months']} temps={report['temperatures']} "
        f"snow={report['snow_supported']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
