#!/usr/bin/env python3
"""Convert narrowly paired CMBS/CMSF2 vehicle-row fields from native evidence.

These converters emit sparse pre-host-initialization overlays only. They do not
construct a complete host vehicle row or infer the business meaning of fields.
"""

from __future__ import annotations

import json
import math
import re
import struct
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
STAGE1_PATH = ROOT / "aio/db/derived/materialized_vehicles/cmbs_stage1.json"
STAGE2_PATH = ROOT / "aio/db/derived/materialized_vehicles/cmbs_stage2.json"
TEMPLATE_MATCH_PATH = ROOT / "aio/analysis/porting_wave25_vehicle_template_match.md"
CATEGORY_CONSUMER_CAPTURE_PATH = ROOT / "aio/analysis/porting_wave28_category_consumer_capture.json"

SOURCE_STRIDE = 0x26A8
HOST_STRIDE = 0x24F8
SOURCE_FIELDS = (0x1F4, 0x1F8, 0x1FC)
HOST_FIELDS = (0x11C, 0x120, 0x124)
SOURCE_NORMALIZER = "FUN_0077FD90"
HOST_NORMALIZER = "FUN_00778500"
NORMALIZER_SCALE = 0.9
SOURCE_INTERACTION_SCALAR = 0x1E4
HOST_INTERACTION_SCALAR = 0x10C
SOURCE_INTERACTION_INPUTS = (0x1E4, 0x1EC, 0x1F0, 0x1F4, 0x1F8, 0x1FC)
HOST_INTERACTION_INPUTS = (0x10C, 0x114, 0x118, 0x11C, 0x120, 0x124)
INTERACTION_INPUT_ROLES = (
    "paired interaction calculation input; also denominator in detail-ratio path",
    "first float in the paired min-selection branch",
    "second float in the paired min-selection branch",
    "float multiplied by a local factor in the paired branch; source/host normalizer leaves this first triplet value unchanged",
    "conditional normalizer input; host initializer applies the paired fallback from the previous float times 0.9",
    "conditional normalizer input; host initializer applies the paired fallback from the normalized middle float times 0.9",
)
SOURCE_CORE_DYNAMIC_FIELDS = (0x1E4, 0x230, 0x234)
HOST_CORE_DYNAMIC_FIELDS = (0x10C, 0x158, 0x15C)
CORE_DYNAMIC_ROLES = (
    "interaction consumer scalar and denominator in the detail-stats ratio",
    "paired positive-value gate with the following scalar",
    "numerator in the detail-stats ratio and paired positive-value gate",
)

SOURCE_CATEGORY_BASE = 0x258
HOST_CATEGORY_BASE = 0x180
CATEGORY_STRIDE = 0x44
CATEGORY_COUNT = 14
CATEGORY_LOOKUP_STRIDE = 0x2C
CATEGORY_LOOKUP_FIELDS = (0x0, 0x4, 0xC)
CATEGORY_ANGLE_FIELD = 0x10
CATEGORY_INIT_SCALAR_FIELD = 0x1C
KEYED_RECORD_BASE = 0x1FFE
KEYED_RECORD_STRIDE = 0x26
KEYED_RECORD_COUNT = 29
KEYED_RECORD_RESULT_ID_FIELD = 0x0E
KEYED_RECORD_ANGLE_FIELD = 0x16


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _load_template_matches(path: Path) -> dict[int, dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    match = re.search(r"```json\s*(\{.*?\})\s*```", text, re.S)
    if not match:
        raise ValueError(f"no JSON template map found in {path}")
    data = json.loads(match.group(1))
    return {int(key): value for key, value in data.items()}


def _float32s(row: bytes, offsets: tuple[int, ...]) -> list[float]:
    values = [struct.unpack_from("<f", row, offset)[0] for offset in offsets]
    if not all(math.isfinite(value) for value in values):
        raise ValueError("normalizer triplet contains a non-finite float")
    return values


def _f32(value: float) -> tuple[float, bytes]:
    raw = struct.pack("<f", value)
    return struct.unpack("<f", raw)[0], raw


def _expected_source_normalizer_triplet(before: list[float]) -> tuple[list[float], list[bytes]]:
    first = before[0]
    middle = before[1]
    middle_raw = None
    if middle == 0.0:
        middle, middle_raw = _f32(first * NORMALIZER_SCALE)
    else:
        middle_raw = struct.pack("<f", middle)
    last = before[2]
    if last == 0.0:
        last, last_raw = _f32(middle * NORMALIZER_SCALE)
    else:
        last_raw = struct.pack("<f", last)
    return [first, middle, last], [struct.pack("<f", first), middle_raw, last_raw]


def build_normalizer_triplet_overlay(
    stage1: dict[str, Any], stage2: dict[str, Any], template_matches: dict[int, dict[str, Any]]
) -> dict[str, Any]:
    if stage1.get("schema") != "cmx2-aio-cmbs-materialized-vehicles/v1":
        raise ValueError("unexpected CMBS stage-one schema")
    if stage2.get("schema") != "aio.cmbs_source_vehicle_normalizer.v1":
        raise ValueError("unexpected CMBS stage-two schema")
    if stage1.get("source_stage") != "FUN_0073CF70" or stage2.get("source_stage") != SOURCE_NORMALIZER:
        raise ValueError("input native stages differ from the reviewed source pipeline")

    first = {int(row["id"]): bytes.fromhex(row["effective_hex"]) for row in stage1["rows"]}
    second = {int(row["id"]): bytes.fromhex(row["effective_hex"]) for row in stage2["rows"]}
    if set(first) != set(second) or set(first) != set(range(89)):
        raise ValueError("stage inputs must contain the same unique source rows 0..88")
    if any(len(row) != SOURCE_STRIDE for row in (*first.values(), *second.values())):
        raise ValueError("CMBS stage input contains a row with the wrong stride")

    rows: list[dict[str, Any]] = []
    for source_id in sorted(first):
        source_stage1 = first[source_id]
        source_stage2 = second[source_id]
        if source_id == 0:
            rows.append({
                "source_vehicle_id": source_id,
                "status": "not_visited_by_source_normalizer",
                "mapped_fields": [],
            })
            continue

        match = template_matches.get(source_id, {})
        confidence = match.get("confidence", "NO_MATCH")
        host_template = match.get("host_template") if confidence in ("EXACT", "FAMILY") else None
        input_values = _float32s(source_stage1, SOURCE_FIELDS)
        output_values = _float32s(source_stage2, SOURCE_FIELDS)
        expected_values, expected_raw = _expected_source_normalizer_triplet(input_values)
        actual_raw = [source_stage2[offset:offset + 4] for offset in SOURCE_FIELDS]
        if actual_raw != expected_raw:
            raise ValueError(f"source row {source_id}: stage-two triplet differs from paired native operations")
        mapped_fields = []
        for ordinal, (source_offset, host_offset, before, after) in enumerate(
            zip(SOURCE_FIELDS, HOST_FIELDS, input_values, output_values)
        ):
            mapped_fields.append({
                "field_ordinal": ordinal,
                "source_stage1_offset": f"+0x{source_offset:X}",
                "source_stage1_raw_hex": source_stage1[source_offset:source_offset + 4].hex(),
                "source_stage1_f32": before,
                "host_pre_normalizer_offset": f"+0x{host_offset:X}",
                "host_pre_normalizer_raw_hex": source_stage1[source_offset:source_offset + 4].hex(),
                "source_stage2_offset": f"+0x{source_offset:X}",
                "source_stage2_raw_hex": source_stage2[source_offset:source_offset + 4].hex(),
                "source_stage2_f32": after,
                "host_post_normalizer_expected_raw_hex": expected_raw[ordinal].hex(),
                "host_post_normalizer_expected_f32": expected_values[ordinal],
                "business_semantics": "UNKNOWN",
                "mapping_status": "PAIRED_NORMALIZER_INPUT_POSITION",
            })
        rows.append({
            "source_vehicle_id": source_id,
            "source_row_stride": f"0x{SOURCE_STRIDE:X}",
            "host_row_stride": f"0x{HOST_STRIDE:X}",
            "template_match_confidence": confidence,
            "host_template_candidate_index": host_template,
            "status": "sparse_fields_only",
            "source_normalizer_applied": True,
            "host_overlay_phase": "pre-host-normalizer input values",
            "mapped_fields": mapped_fields,
            "source_post_normalizer_triplet_raw_hex": "".join(
                source_stage2[offset:offset + 4].hex() for offset in SOURCE_FIELDS
            ),
            "complete_vehicle_row_emitted": False,
            "runtime_ready": False,
        })

    return {
        "schema": "cmx2-aio-cmbs-vehicle-normalizer-triplet-overlay/v1",
        "status": "STATIC_SPARSE_FIELD_FAMILY_ONLY_NOT_RUNTIME_READY",
        "source_program": "/cmbs_unpacked.exe",
        "host_program": "/CM Shock Force 2.exe",
        "source_input": str(STAGE1_PATH.relative_to(ROOT)),
        "source_normalized_input": str(STAGE2_PATH.relative_to(ROOT)),
        "source_stage": SOURCE_NORMALIZER,
        "host_stage": HOST_NORMALIZER,
        "native_evidence_locations": {
            "source_listing": "0x0077FDE0..0x0077FE2E",
            "host_listing": "0x00778550..0x0077859E",
            "source_scale_exact_read": "0x00BAF5B8",
            "host_scale_exact_read": "0x00BACFE8",
        },
        "source_native_coordinates": {
            "row_base": "0x00C4F020",
            "row_stride": f"0x{SOURCE_STRIDE:X}",
            "normalizer_operands": ["0x00C4F214", "0x00C4F218", "0x00C4F21C"],
            "relative_fields": [f"+0x{offset:X}" for offset in SOURCE_FIELDS],
            "visited_rows": "1..88; row 0 is not visited",
        },
        "host_native_coordinates": {
            "row_base": "0x00C63610",
            "row_stride": f"0x{HOST_STRIDE:X}",
            "normalizer_operands": ["0x00C6372C", "0x00C63730", "0x00C63734"],
            "relative_fields": [f"+0x{offset:X}" for offset in HOST_FIELDS],
            "visited_rows": "1..179 in FUN_00778500",
        },
        "paired_operations": [
            "if source +0x1F8 / host +0x120 is 0, write the previous field times 0.9",
            "if source +0x1FC / host +0x124 is 0, write the normalized middle field times 0.9",
        ],
        "scale_exact_read": {
            "source_program_address": "0x00BAF5B8",
            "host_program_address": "0x00BACFE8",
            "raw_hex_both": "cdccccccccccec3f",
            "float64": NORMALIZER_SCALE,
        },
        "scope": "only the three corresponding normalizer fields; no physical meaning, full-row equivalence, template correctness, or runtime registration is inferred",
        "ammo_or_station_data_used": False,
        "rows": rows,
    }


def build_interaction_scalar_overlay(
    stage1: dict[str, Any], stage2: dict[str, Any], template_matches: dict[int, dict[str, Any]]
) -> dict[str, Any]:
    """Emit the single float pair consumed analogously by the vehicle interaction paths.

    The business label remains deliberately neutral: this only maps the exact
    scalar read by the paired source/host consumers, not a complete physical
    row or a claim that all behavior in either consumer is equivalent.
    """
    if stage1.get("schema") != "cmx2-aio-cmbs-materialized-vehicles/v1":
        raise ValueError("unexpected CMBS stage-one schema")
    if stage2.get("schema") != "aio.cmbs_source_vehicle_normalizer.v1":
        raise ValueError("unexpected CMBS stage-two schema")
    if stage1.get("source_stage") != "FUN_0073CF70" or stage2.get("source_stage") != SOURCE_NORMALIZER:
        raise ValueError("input native stages differ from the reviewed source pipeline")

    first = {int(row["id"]): bytes.fromhex(row["effective_hex"]) for row in stage1["rows"]}
    second = {int(row["id"]): bytes.fromhex(row["effective_hex"]) for row in stage2["rows"]}
    if set(first) != set(second) or set(first) != set(range(89)):
        raise ValueError("stage inputs must contain the same unique source rows 0..88")
    if any(len(row) != SOURCE_STRIDE for row in (*first.values(), *second.values())):
        raise ValueError("CMBS stage input contains a row with the wrong stride")

    rows: list[dict[str, Any]] = []
    for source_id in sorted(first):
        before = first[source_id]
        after = second[source_id]
        source_raw = before[SOURCE_INTERACTION_SCALAR:SOURCE_INTERACTION_SCALAR + 4]
        normalized_raw = after[SOURCE_INTERACTION_SCALAR:SOURCE_INTERACTION_SCALAR + 4]
        if source_raw != normalized_raw:
            raise ValueError(f"source row {source_id}: interaction scalar changed between stage1 and stage2")
        value = struct.unpack("<f", source_raw)[0]
        if not math.isfinite(value):
            raise ValueError(f"source row {source_id}: interaction scalar is non-finite")
        match = template_matches.get(source_id, {})
        confidence = match.get("confidence", "NO_MATCH")
        host_template = match.get("host_template") if confidence in ("EXACT", "FAMILY") else None
        rows.append({
            "source_vehicle_id": source_id,
            "source_row_stride": f"0x{SOURCE_STRIDE:X}",
            "host_row_stride": f"0x{HOST_STRIDE:X}",
            "template_match_confidence": confidence,
            "host_template_candidate_index": host_template,
            "status": "sparse_fields_only",
            "mapped_fields": [{
                "source_stage1_offset": f"+0x{SOURCE_INTERACTION_SCALAR:X}",
                "source_stage1_raw_hex": source_raw.hex(),
                "source_stage1_f32": value,
                "source_stage2_offset": f"+0x{SOURCE_INTERACTION_SCALAR:X}",
                "source_stage2_raw_hex": normalized_raw.hex(),
                "host_consumer_row_offset": f"+0x{HOST_INTERACTION_SCALAR:X}",
                "host_overlay_phase": "host vehicle table input; paired normalizer does not write this offset",
                "business_semantics": "UNKNOWN",
                "mapping_status": "PAIRED_CONSUMER_SCALAR_POSITION",
            }],
            "complete_vehicle_row_emitted": False,
            "runtime_ready": False,
        })

    return {
        "schema": "cmx2-aio-cmbs-vehicle-interaction-scalar-overlay/v1",
        "status": "STATIC_SPARSE_FIELD_FAMILY_ONLY_NOT_RUNTIME_READY",
        "source_program": "/cmbs_unpacked.exe",
        "host_program": "/CM Shock Force 2.exe",
        "source_input": str(STAGE1_PATH.relative_to(ROOT)),
        "source_normalized_input": str(STAGE2_PATH.relative_to(ROOT)),
        "source_consumer": {
            "function": "FUN_00707610",
            "caller": "FUN_00709330",
            "row_index_expression": "**(int **)(param_3[1] + 0x10c) * 0x26A8",
            "field_offset": f"+0x{SOURCE_INTERACTION_SCALAR:X}",
            "listing": "0x007078E0..0x00707960",
        },
        "host_consumer": {
            "function": "FUN_006FEE90",
            "caller": "FUN_00700BF0",
            "row_index_expression": "**(int **)(param_3[1] + 0x10c) * 0x24F8",
            "field_offset": f"+0x{HOST_INTERACTION_SCALAR:X}",
            "listing": "0x006FF160..0x006FF1D8",
        },
        "paired_consumption": {
            "source": "float scalar clamped to 4..300, divided by 30, and used in the local calculation with scalar multiplier 79.7 and scale 0.0003000000044703484; the preceding input is multiplied by 10.0",
            "host": "float scalar clamped to 4..300, divided by 30, and used in the local calculation with scalar multiplier 79.7 and scale 0.0003000000044703484; the preceding input is multiplied by 10.0",
            "source_exact_reads": {
                "lower_f32_at_0x00BAFF54": 4.0,
                "upper_f32_at_0x00BB046C": 300.0,
                "divisor_f32_at_0x00BB02B4": 30.0,
                "scale_f64_at_0x00BAFD60": 79.7,
                "scale_f64_at_0x00BAEC58": 0.0003000000044703484,
                "scale_f64_at_0x00BAFB10": 10.0,
            },
            "host_exact_reads": {
                "lower_f32_at_0x00BAD984": 4.0,
                "upper_f32_at_0x00BADE9C": 300.0,
                "divisor_f32_at_0x00BADCE8": 30.0,
                "scale_f64_at_0x00BAD788": 79.7,
                "scale_f64_at_0x00BAC678": 0.0003000000044703484,
                "scale_f64_at_0x00BAD538": 10.0,
            },
            "scope_limit": "Only this scalar's corresponding reads and the listed local arithmetic constants are paired. The broader expressions differ in surrounding inputs and helper calls; other branches, geometry, and complete vehicle behavior are not asserted equivalent.",
        },
        "stage_check": "source +0x1E4 is byte-identical between the current stage1 and stage2 inputs for all 89 rows",
        "ammo_or_station_data_used": False,
        "rows": rows,
    }


def build_interaction_input_group_overlay(
    stage1: dict[str, Any], stage2: dict[str, Any], template_matches: dict[int, dict[str, Any]]
) -> dict[str, Any]:
    """Emit paired interaction inputs plus their complete three-field normalizer input group."""
    if stage1.get("schema") != "cmx2-aio-cmbs-materialized-vehicles/v1":
        raise ValueError("unexpected CMBS stage-one schema")
    if stage2.get("schema") != "aio.cmbs_source_vehicle_normalizer.v1":
        raise ValueError("unexpected CMBS stage-two schema")
    if stage1.get("source_stage") != "FUN_0073CF70" or stage2.get("source_stage") != SOURCE_NORMALIZER:
        raise ValueError("input native stages differ from the reviewed source pipeline")

    first = {int(row["id"]): bytes.fromhex(row["effective_hex"]) for row in stage1["rows"]}
    second = {int(row["id"]): bytes.fromhex(row["effective_hex"]) for row in stage2["rows"]}
    if set(first) != set(second) or set(first) != set(range(89)):
        raise ValueError("stage inputs must contain the same unique source rows 0..88")
    if any(len(row) != SOURCE_STRIDE for row in (*first.values(), *second.values())):
        raise ValueError("CMBS stage input contains a row with the wrong stride")

    rows: list[dict[str, Any]] = []
    for source_id in sorted(first):
        fields = []
        normalizer_input = [struct.unpack_from("<f", first[source_id], offset)[0] for offset in SOURCE_FIELDS]
        normalizer_expected_values, normalizer_expected_raw = _expected_source_normalizer_triplet(normalizer_input)
        normalizer_actual_raw = [second[source_id][offset:offset + 4] for offset in SOURCE_FIELDS]
        if normalizer_actual_raw != normalizer_expected_raw:
            raise ValueError(f"source row {source_id}: normalizer input group differs from captured stage2")
        for ordinal, (source_offset, host_offset, role) in enumerate(
            zip(SOURCE_INTERACTION_INPUTS, HOST_INTERACTION_INPUTS, INTERACTION_INPUT_ROLES)
        ):
            raw1 = first[source_id][source_offset:source_offset + 4]
            raw2 = second[source_id][source_offset:source_offset + 4]
            if source_offset not in SOURCE_FIELDS and raw1 != raw2:
                raise ValueError(
                    f"source row {source_id}: interaction-group field +0x{source_offset:X} "
                    "changes during source normalization"
                )
            value = struct.unpack("<f", raw1)[0]
            if not math.isfinite(value):
                raise ValueError(f"source row {source_id}: interaction-group field +0x{source_offset:X} is non-finite")
            fields.append({
                "field_ordinal": ordinal,
                "source_stage1_offset": f"+0x{source_offset:X}",
                "source_stage1_raw_hex": raw1.hex(),
                "source_stage1_f32": value,
                "source_stage2_offset": f"+0x{source_offset:X}",
                "source_stage2_raw_hex": raw2.hex(),
                "host_pre_initializer_offset": f"+0x{host_offset:X}",
                "host_pre_initializer_raw_hex": raw1.hex(),
                "host_post_initializer_expected_raw_hex": (
                    normalizer_expected_raw[SOURCE_FIELDS.index(source_offset)].hex()
                    if source_offset in SOURCE_FIELDS else raw1.hex()
                ),
                "host_post_initializer_expected_f32": (
                    normalizer_expected_values[SOURCE_FIELDS.index(source_offset)]
                    if source_offset in SOURCE_FIELDS else value
                ),
                "consumer_role": role,
                "business_semantics": "UNKNOWN",
                "mapping_status": (
                    "PAIRED_NORMALIZER_INPUT_POSITION"
                    if source_offset in SOURCE_FIELDS else "PAIRED_INTERACTION_CONSUMER_POSITION"
                ),
            })
        match = template_matches.get(source_id, {})
        confidence = match.get("confidence", "NO_MATCH")
        host_template = match.get("host_template") if confidence in ("EXACT", "FAMILY") else None
        rows.append({
            "source_vehicle_id": source_id,
            "source_row_stride": f"0x{SOURCE_STRIDE:X}",
            "host_row_stride": f"0x{HOST_STRIDE:X}",
            "template_match_confidence": confidence,
            "host_template_candidate_index": host_template,
            "status": "sparse_interaction_input_group",
            "mapped_fields": fields,
            "complete_vehicle_row_emitted": False,
            "runtime_ready": False,
        })

    return {
        "schema": "cmx2-aio-cmbs-vehicle-interaction-input-group/v1",
        "status": "STATIC_PAIRED_NUMERIC_GROUP_NOT_RUNTIME_READY",
        "source_program": "/cmbs_unpacked.exe",
        "host_program": "/CM Shock Force 2.exe",
        "source_input": str(STAGE1_PATH.relative_to(ROOT)),
        "source_normalized_input": str(STAGE2_PATH.relative_to(ROOT)),
        "source_consumer": {
            "function": "FUN_00707610",
            "caller": "FUN_00709330",
            "row_index_expression": "vehicle row indexed with 0x26A8 stride",
            "listing": "0x00707BB1..0x00707BE3",
            "field_operations": [
                "+0x1EC is loaded then MINSS with +0x1F0",
                "+0x1F4 is loaded separately and multiplied by a local factor",
            ],
            "reference_capture": "porting_wave4_cmbs_vehicle_fields.json; analyzed ReferenceManager refs for the complete 0x26A8 row span",
        },
        "host_consumer": {
            "function": "FUN_006FEE90",
            "caller": "FUN_00700BF0",
            "row_index_expression": "vehicle row indexed with 0x24F8 stride",
            "listing": "0x006FF431..0x006FF463",
            "field_operations": [
                "+0x114 is loaded then MINSS with +0x118",
                "+0x11C is loaded separately and multiplied by a local factor",
            ],
            "reference_capture": "porting_wave4_host_vehicle_fields.json; analyzed ReferenceManager refs for the complete 0x24F8 row span",
        },
        "stage_boundary": "The four interaction-consumer inputs are byte-identical between source stage1 and stage2. The complete normalizer triplet source +0x1F4/+0x1F8/+0x1FC is also validated against captured source stage2; the host receives stage1 values before its paired normalizer, which leaves +0x11C unchanged and conditionally rewrites +0x120/+0x124.",
        "scope_limit": "The paired consumers establish the four interaction float positions and their listed local operations; the normalizer establishes the three pre-initializer input positions. No broader physical semantics, whole-row equivalence, candidate-template correctness, or runtime registration is asserted.",
        "rows": rows,
    }


def build_core_dynamic_overlay(
    stage1: dict[str, Any], stage2: dict[str, Any], template_matches: dict[int, dict[str, Any]]
) -> dict[str, Any]:
    """Emit the three consumer-linked vehicle-row scalar positions as one family."""
    if stage1.get("schema") != "cmx2-aio-cmbs-materialized-vehicles/v1":
        raise ValueError("unexpected CMBS stage-one schema")
    if stage2.get("schema") != "aio.cmbs_source_vehicle_normalizer.v1":
        raise ValueError("unexpected CMBS stage-two schema")
    if stage1.get("source_stage") != "FUN_0073CF70" or stage2.get("source_stage") != SOURCE_NORMALIZER:
        raise ValueError("input native stages differ from the reviewed source pipeline")

    first = {int(row["id"]): bytes.fromhex(row["effective_hex"]) for row in stage1["rows"]}
    second = {int(row["id"]): bytes.fromhex(row["effective_hex"]) for row in stage2["rows"]}
    if set(first) != set(second) or set(first) != set(range(89)):
        raise ValueError("stage inputs must contain the same unique source rows 0..88")
    if any(len(row) != SOURCE_STRIDE for row in (*first.values(), *second.values())):
        raise ValueError("CMBS stage input contains a row with the wrong stride")

    rows: list[dict[str, Any]] = []
    for source_id in sorted(first):
        source_before = first[source_id]
        source_after = second[source_id]
        fields = []
        for ordinal, (source_offset, host_offset, role) in enumerate(
            zip(SOURCE_CORE_DYNAMIC_FIELDS, HOST_CORE_DYNAMIC_FIELDS, CORE_DYNAMIC_ROLES)
        ):
            before = source_before[source_offset:source_offset + 4]
            after = source_after[source_offset:source_offset + 4]
            if before != after:
                raise ValueError(
                    f"source row {source_id}: consumer-linked field +0x{source_offset:X} "
                    "changed between stage1 and stage2"
                )
            value = struct.unpack("<f", before)[0]
            if not math.isfinite(value):
                raise ValueError(f"source row {source_id}: field +0x{source_offset:X} is non-finite")
            fields.append({
                "field_ordinal": ordinal,
                "source_stage1_offset": f"+0x{source_offset:X}",
                "source_stage1_raw_hex": before.hex(),
                "source_stage1_f32": value,
                "source_stage2_raw_hex": after.hex(),
                "host_vehicle_row_offset": f"+0x{host_offset:X}",
                "consumer_role": role,
                "business_semantics": "UNKNOWN",
                "mapping_status": "PAIRED_NATIVE_CONSUMER_FIELD_POSITION",
            })

        match = template_matches.get(source_id, {})
        confidence = match.get("confidence", "NO_MATCH")
        host_template = match.get("host_template") if confidence in ("EXACT", "FAMILY") else None
        rows.append({
            "source_vehicle_id": source_id,
            "source_row_stride": f"0x{SOURCE_STRIDE:X}",
            "host_row_stride": f"0x{HOST_STRIDE:X}",
            "template_match_confidence": confidence,
            "host_template_candidate_index": host_template,
            "status": "sparse_consumer_linked_fields_only",
            "mapped_fields": fields,
            "complete_vehicle_row_emitted": False,
            "runtime_ready": False,
        })

    return {
        "schema": "cmx2-aio-cmbs-vehicle-core-dynamic-overlay/v1",
        "status": "STATIC_SPARSE_CONSUMER_LINKED_FIELDS_NOT_RUNTIME_READY",
        "source_program": "/cmbs_unpacked.exe",
        "host_program": "/CM Shock Force 2.exe",
        "source_input": str(STAGE1_PATH.relative_to(ROOT)),
        "source_normalized_input": str(STAGE2_PATH.relative_to(ROOT)),
        "source_consumer_evidence": {
            "row_initializer_gate": {
                "functions": ["FUN_0051FEA0", "FUN_00520580"],
                "listing": "0x0051FEA0..0x0051FEF5 (short gate); FUN_00520580 has the corresponding vehicle-init path",
                "row_stride": f"0x{SOURCE_STRIDE:X}",
                "fields": ["+0x230", "+0x234"],
                "operation": "Both loaded as float; JBE exits if either is <= 0.",
            },
            "ratio_consumer": {
                "function": "FUN_006D7370",
                "caller": "FUN_006DACF0",
                "listing": "0x006D7B2A..0x006D7B3D",
                "expression": "row[+0x234] / row[+0x1E4]",
                "consumer_refs": "wave4 ReferenceManager span capture at 0x00C4F020 length 0x26A8",
            },
            "interaction_consumer": {
                "function": "FUN_00707610",
                "caller": "FUN_00709330",
                "listing": "0x007078E0..0x00707960",
                "field": "+0x1E4",
            },
        },
        "host_consumer_evidence": {
            "row_initializer_gate": {
                "functions": ["FUN_0051F040", "FUN_0051F6F0"],
                "listing": "0x0051F040..0x0051F095 (short gate); FUN_0051F6F0 has the corresponding vehicle-init path",
                "row_stride": f"0x{HOST_STRIDE:X}",
                "fields": ["+0x158", "+0x15C"],
                "operation": "Both loaded as float; JBE exits if either is <= 0.",
            },
            "ratio_consumer": {
                "function": "FUN_006CEED0",
                "caller": "FUN_006D2860",
                "listing": "0x006CF68A..0x006CF69D",
                "expression": "row[+0x15C] / row[+0x10C]",
                "scope_note": "Details/statistics path; ratio use only, not asserted as the motion simulation consumer.",
            },
            "interaction_consumer": {
                "function": "FUN_006FEE90",
                "caller": "FUN_00700BF0",
                "listing": "0x006FF160..0x006FF1D8",
                "field": "+0x10C",
            },
        },
        "reference_capture_scope": "Wave4 source and host captures query ReferenceManager references to each byte of the complete vehicle row spans; they cover analyzed references only.",
        "stage_check": "All three source fields are byte-identical between current stage1 and stage2 inputs across 89 rows.",
        "mapping_limit": "The imported JSON labels at +0x234/+0x15C are not used here. Native position/use supports the direct three-position mapping; it does not prove semantic labels, full-row compatibility, template suitability, or runtime registration.",
        "rows": rows,
    }


def build_inline_category_profile(
    stage1: dict[str, Any], stage2: dict[str, Any], capture: dict[str, Any]
) -> dict[str, Any]:
    """Convert the consumer-linked part of the 14 inline category records.

    This maps only three bounded domains: the local mechanic-table reference
    (+0x0C), the recursive angle input (+0x10), and the class-2/subkey-0
    initialization scalar (+0x1C). Category keys and the remaining 0x44-byte
    record payload stay source-only because their full cross-title linkage is
    not established.
    """
    if stage1.get("schema") != "cmx2-aio-cmbs-materialized-vehicles/v1":
        raise ValueError("unexpected CMBS stage-one schema")
    if stage2.get("schema") != "aio.cmbs_source_vehicle_normalizer.v1":
        raise ValueError("unexpected CMBS stage-two schema")
    if stage1.get("source_stage") != "FUN_0073CF70" or stage2.get("source_stage") != SOURCE_NORMALIZER:
        raise ValueError("input native stages differ from the reviewed source pipeline")
    if capture.get("schema") != "cmx2-wave28-category-consumer-slice-exact-capture/v1":
        raise ValueError("unexpected category consumer capture schema")
    if capture.get("exact_match_full_captured_span") is not True:
        raise ValueError("source/host category consumer capture differs")

    source_capture = capture.get("source", {})
    host_capture = capture.get("host", {})
    if (source_capture.get("base"), source_capture.get("stride"), source_capture.get("length")) != (
        "0x00B8469C", "0x2C", 33 * CATEGORY_LOOKUP_STRIDE
    ):
        raise ValueError("source category lookup capture coordinates changed")
    if (host_capture.get("base"), host_capture.get("stride"), host_capture.get("length")) != (
        "0x00B8D9CC", "0x2C", 33 * CATEGORY_LOOKUP_STRIDE
    ):
        raise ValueError("host category lookup capture coordinates changed")
    source_lookup = bytes.fromhex(source_capture["hex"])
    host_lookup = bytes.fromhex(host_capture["hex"])
    if len(source_lookup) != 33 * CATEGORY_LOOKUP_STRIDE or source_lookup != host_lookup:
        raise ValueError("category lookup consumer slices are not byte-identical")

    source_scale = capture.get("source_class_scalar_scale", {})
    host_scale = capture.get("host_class_scalar_scale", {})
    if source_scale.get("raw_hex") != "35fa8e3c" or host_scale.get("raw_hex") != "35fa8e3c":
        raise ValueError("source/host class-scalar conversion constants changed")
    source_divisor = capture.get("source_init_divisor_24", {})
    if source_divisor.get("raw_hex") != "0000c041":
        raise ValueError("source category initializer divisor is not the reviewed 24.0f")

    def rows_by_id(data: dict[str, Any]) -> dict[int, bytes]:
        out: dict[int, bytes] = {}
        for row in data.get("rows", []):
            source_id = int(row["id"])
            if source_id in out:
                raise ValueError(f"duplicate source vehicle id {source_id}")
            raw = bytes.fromhex(row["effective_hex"])
            if len(raw) != SOURCE_STRIDE:
                raise ValueError(f"source vehicle {source_id}: wrong row stride")
            out[source_id] = raw
        return out

    stage1_rows = rows_by_id(stage1)
    stage2_rows = rows_by_id(stage2)
    expected_ids = set(range(89))
    if set(stage1_rows) != expected_ids or set(stage2_rows) != expected_ids:
        raise ValueError("stage inputs must contain unique source rows 0..88")

    categories: list[dict[str, Any]] = []
    active_lookup_ids: set[int] = set()
    source_record_count = 0
    normalizer_category_byte_diffs = 0
    normalizer_category_rows_changed: list[int] = []
    for source_id in sorted(stage1_rows):
        source_row = stage1_rows[source_id]
        stage2_row = stage2_rows[source_id]
        category_span = slice(SOURCE_CATEGORY_BASE, SOURCE_CATEGORY_BASE + CATEGORY_COUNT * CATEGORY_STRIDE)
        category_diff_offsets = [
            offset for offset in range(category_span.start, category_span.stop)
            if source_row[offset] != stage2_row[offset]
        ]
        normalizer_category_byte_diffs += len(category_diff_offsets)
        if category_diff_offsets:
            normalizer_category_rows_changed.append(source_id)

        entries: list[dict[str, Any]] = []
        terminated = False
        for ordinal in range(CATEGORY_COUNT):
            source_offset = SOURCE_CATEGORY_BASE + ordinal * CATEGORY_STRIDE
            record = source_row[source_offset:source_offset + CATEGORY_STRIDE]
            category_key = struct.unpack_from("<I", record, 0)[0]
            if category_key == 0:
                terminated = True
                break

            subtype = record[4]
            lookup_id = struct.unpack_from("<I", record, 0x0C)[0]
            selected_offsets = (0, 4, 0x0C, CATEGORY_ANGLE_FIELD)
            if category_key == 2 and subtype == 0:
                selected_offsets += (CATEGORY_INIT_SCALAR_FIELD,)
            if any(
                source_row[source_offset + field_offset:source_offset + field_offset + 4]
                != stage2_row[source_offset + field_offset:source_offset + field_offset + 4]
                for field_offset in selected_offsets
            ):
                raise ValueError(
                    f"source vehicle {source_id} category {ordinal}: a mapped consumer field changed in normalizer stage"
                )
            if lookup_id >= len(source_lookup) // CATEGORY_LOOKUP_STRIDE:
                raise ValueError(
                    f"source vehicle {source_id} category {ordinal}: mechanic reference {lookup_id} "
                    "falls outside the captured consumer-indexed span"
                )
            active_lookup_ids.add(lookup_id)
            lookup_base = lookup_id * CATEGORY_LOOKUP_STRIDE
            consumed_lookup_fields = {}
            for field_offset in CATEGORY_LOOKUP_FIELDS:
                source_bytes = source_lookup[lookup_base + field_offset:lookup_base + field_offset + 4]
                host_bytes = host_lookup[lookup_base + field_offset:lookup_base + field_offset + 4]
                if source_bytes != host_bytes:
                    raise ValueError(f"mechanic reference {lookup_id} differs at +0x{field_offset:X}")
                consumed_lookup_fields[f"+0x{field_offset:X}"] = source_bytes.hex()

            angle_raw = record[CATEGORY_ANGLE_FIELD:CATEGORY_ANGLE_FIELD + 4]
            angle_value = struct.unpack("<f", angle_raw)[0]
            if not math.isfinite(angle_value):
                raise ValueError(f"source vehicle {source_id} category {ordinal}: non-finite angle input")

            mapped_fields: list[dict[str, Any]] = [
                {
                    "field": "mechanic_lookup_reference",
                    "source_offset": f"+0x{source_offset + 0x0C:X}",
                    "host_offset": f"+0x{HOST_CATEGORY_BASE + ordinal * CATEGORY_STRIDE + 0x0C:X}",
                    "source_id": lookup_id,
                    "host_id": lookup_id,
                    "mapping": "same numeric reference; source/host exact consumer slices match for this referenced entry",
                    "source_host_consumer_fields": consumed_lookup_fields,
                    "mapping_status": "DIRECT_LOCAL_REFERENCE_FOR_CAPTURED_CONSUMER_FIELDS",
                },
                {
                    "field": "recursive_class_scalar",
                    "source_offset": f"+0x{source_offset + CATEGORY_ANGLE_FIELD:X}",
                    "host_offset": f"+0x{HOST_CATEGORY_BASE + ordinal * CATEGORY_STRIDE + CATEGORY_ANGLE_FIELD:X}",
                    "source_raw_hex": angle_raw.hex(),
                    "source_f32": angle_value,
                    "host_pre_initializer_raw_hex": angle_raw.hex(),
                    "consumer_conversion": "source and host multiply this class-record float by equal 0.017453292f before recursive accumulation",
                    "mapping_status": "DIRECT_POSITION_AND_SCALE_FOR_PAIRED_RECURSIVE_CONSUMER",
                },
            ]

            if category_key == 2 and subtype == 0:
                init_raw = record[CATEGORY_INIT_SCALAR_FIELD:CATEGORY_INIT_SCALAR_FIELD + 4]
                init_value = struct.unpack("<f", init_raw)[0]
                if not math.isfinite(init_value):
                    raise ValueError(f"source vehicle {source_id} category {ordinal}: non-finite init scalar")
                mapped_fields.append({
                    "field": "class2_subkey0_initializer_scalar",
                    "source_offset": f"+0x{source_offset + CATEGORY_INIT_SCALAR_FIELD:X}",
                    "host_offset": f"+0x{HOST_CATEGORY_BASE + ordinal * CATEGORY_STRIDE + CATEGORY_INIT_SCALAR_FIELD:X}",
                    "source_raw_hex": init_raw.hex(),
                    "source_f32": init_value,
                    "host_pre_initializer_raw_hex": init_raw.hex(),
                    "consumer_conversion": "paired vehicle initialization branch divides this field by 24.0f when category key=2 and subkey=0",
                    "mapping_status": "DIRECT_POSITION_FOR_GUARDED_CLASS_SUBKEY_BRANCH",
                })

            entries.append({
                "ordinal": ordinal,
                "source_category_key": category_key,
                "source_subkey_byte": subtype,
                "source_record_raw_hex": record.hex(),
                "host_category_key_mapping": None,
                "host_subkey_mapping": None,
                "mapped_fields": mapped_fields,
                "record_complete_mapping": False,
            })
            source_record_count += 1

        if not terminated and len(entries) < CATEGORY_COUNT:
            raise ValueError(f"source vehicle {source_id}: category list stopped without zero terminator")
        categories.append({
            "source_vehicle_id": source_id,
            "source_category_count": len(entries),
            "terminator_observed": terminated,
            "source_only_no_category_records": not entries,
            "records": entries,
            "host_vehicle_identity_assigned": False,
            "runtime_ready": False,
        })

    return {
        "schema": "cmx2-aio-cmbs-inline-category-consumer-overlay/v1",
        "status": "PARTIAL_CATEGORY_FIELD_FAMILY_STATIC_NOT_RUNTIME_READY",
        "source_program": "/cmbs_unpacked.exe",
        "host_program": "/CM Shock Force 2.exe",
        "source_input": str(STAGE1_PATH.relative_to(ROOT)),
        "source_normalized_input": str(STAGE2_PATH.relative_to(ROOT)),
        "source_stage": "FUN_0073CF70 materialized row, before FUN_0077FD90; every emitted consumer field is byte-identical after that stage",
        "coordinate_map": {
            "source_row_stride": f"0x{SOURCE_STRIDE:X}",
            "host_row_stride": f"0x{HOST_STRIDE:X}",
            "source_inline_category_base": f"+0x{SOURCE_CATEGORY_BASE:X}",
            "host_inline_category_base": f"+0x{HOST_CATEGORY_BASE:X}",
            "record_stride": f"0x{CATEGORY_STRIDE:X}",
            "max_records_consumed": CATEGORY_COUNT,
            "mechanic_reference_offset_in_record": "+0x0C",
            "recursive_scalar_offset_in_record": "+0x10",
            "guarded_initializer_scalar_offset_in_record": "+0x1C (class key 2, subkey byte 0 only)",
        },
        "consumer_evidence": {
            "lookup_and_category_selection": {
                "source": "FUN_0078A010 at 0x0078A010; indexes up to 14 source records, then reads lookup slice 0x00B8469C + reference*0x2C at +0,+4,+0x0C",
                "host": "FUN_00782640 at 0x00782640; corresponding host records and lookup slice 0x00B8D9CC + reference*0x2C",
                "listing_evidence": "analysis/porting_wave23_category_native.json",
                "table_capture": str(CATEGORY_CONSUMER_CAPTURE_PATH.relative_to(ROOT)),
            },
            "recursive_class_scalar": {
                "source": "FUN_007688B0 reads inline record +0x10 at 0x007688EE; multiplier at 0x00BAE824",
                "host": "FUN_00760C70 reads inline record +0x10 at 0x00760CAE; multiplier at 0x00BAC254",
                "source_multiplier_raw_hex": source_scale["raw_hex"],
                "host_multiplier_raw_hex": host_scale["raw_hex"],
                "related_consumers": ["FUN_007687D0", "FUN_00768190", "FUN_00760B90", "FUN_00760550"],
            },
            "guarded_initializer_scalar": {
                "source": "FUN_0076CCF0 category-key=2/subkey=0 branch reads inline record +0x1C and divides by source 24.0f at 0x00BB0280",
                "host": "FUN_00765080 corresponding category-key=2/subkey=0 branch reads inline record +0x1C and divides by literal 24.0f",
                "source_divisor_raw_hex": source_divisor["raw_hex"],
                "scope": "only the guarded class-key/subkey branch, not all category records",
            },
        },
        "lookup_slice_comparison": {
            "source_address": source_capture["base"],
            "host_address": host_capture["base"],
            "per_index_stride": source_capture["stride"],
            "capture_length": source_capture["length"],
            "full_captured_bytes_equal": True,
            "active_reference_ids": sorted(active_lookup_ids),
            "note": "These are consumer-addressed slices; this capture does not assert a native record-row origin or table capacity.",
        },
        "coverage": {
            "source_vehicle_rows": len(categories),
            "source_inline_records": source_record_count,
            "active_lookup_reference_ids": len(active_lookup_ids),
            "normalizer_changed_bytes_in_category_span": normalizer_category_byte_diffs,
            "source_rows_with_category_span_changes": normalizer_category_rows_changed,
            "including_source_rows_without_template_match": True,
            "host_vehicle_rows_assigned": 0,
            "full_inline_category_record_mapped": False,
            "runtime_ready": False,
        },
        "unmapped_scope": [
            "category key and subkey remain source-title-local; host key crosswalk is unknown",
            "the rest of each 0x44 record remains source-only, including unclosed material/category payloads",
            "the 0x26 keyed-record table and per-vehicle initialization context are not converted",
            "the lookup table capture proves only the referenced consumer fields and captured span, not every title table entry",
            "paired consumers have additional behavior differences; no whole-function, vehicle-row, or runtime equivalence is claimed",
        ],
        "rows": categories,
    }


def write_overlay(output_path: Path) -> dict[str, Any]:
    stage1 = _read_json(STAGE1_PATH)
    stage2 = _read_json(STAGE2_PATH)
    matches = _load_template_matches(TEMPLATE_MATCH_PATH)
    result = build_normalizer_triplet_overlay(stage1, stage2, matches)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(result, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return result


def write_interaction_scalar_overlay(output_path: Path) -> dict[str, Any]:
    stage1 = _read_json(STAGE1_PATH)
    stage2 = _read_json(STAGE2_PATH)
    matches = _load_template_matches(TEMPLATE_MATCH_PATH)
    result = build_interaction_scalar_overlay(stage1, stage2, matches)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(result, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return result


def write_core_dynamic_overlay(output_path: Path) -> dict[str, Any]:
    stage1 = _read_json(STAGE1_PATH)
    stage2 = _read_json(STAGE2_PATH)
    matches = _load_template_matches(TEMPLATE_MATCH_PATH)
    result = build_core_dynamic_overlay(stage1, stage2, matches)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(result, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return result


def write_interaction_input_group_overlay(output_path: Path) -> dict[str, Any]:
    stage1 = _read_json(STAGE1_PATH)
    stage2 = _read_json(STAGE2_PATH)
    matches = _load_template_matches(TEMPLATE_MATCH_PATH)
    result = build_interaction_input_group_overlay(stage1, stage2, matches)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(result, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return result


def write_inline_category_profile(output_path: Path) -> dict[str, Any]:
    stage1 = _read_json(STAGE1_PATH)
    stage2 = _read_json(STAGE2_PATH)
    capture = _read_json(CATEGORY_CONSUMER_CAPTURE_PATH)
    result = build_inline_category_profile(stage1, stage2, capture)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(result, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return result


def build_keyed_record_angle_projection(
    stage1: dict[str, Any], stage2: dict[str, Any]
) -> dict[str, Any]:
    """Project only the +0x16 scalar's paired field position.

    Keys, subkeys and +0x0E result IDs remain source-domain provenance. The
    latter is used as an index into title-specific global tables, so it must
    not be copied as if it were a shared ID. The paired consumer's no-axis
    path clears the sign bit in both titles; its trigonometric path multiplies
    the field by the same degrees-to-radians float in both titles.
    """
    if stage1.get("schema") != "cmx2-aio-cmbs-materialized-vehicles/v1":
        raise ValueError("unexpected CMBS stage-one schema")
    if stage2.get("schema") != "aio.cmbs_source_vehicle_normalizer.v1":
        raise ValueError("unexpected CMBS stage-two schema")
    if stage1.get("source_stage") != "FUN_0073CF70" or stage2.get("source_stage") != SOURCE_NORMALIZER:
        raise ValueError("input native stages differ from the reviewed source pipeline")

    def rows_by_id(data: dict[str, Any]) -> dict[int, bytes]:
        out: dict[int, bytes] = {}
        for row in data.get("rows", []):
            source_id = int(row["id"])
            if source_id in out:
                raise ValueError(f"duplicate source vehicle id {source_id}")
            raw = bytes.fromhex(row["effective_hex"])
            if len(raw) != SOURCE_STRIDE:
                raise ValueError(f"source vehicle {source_id}: wrong row stride")
            out[source_id] = raw
        return out

    first = rows_by_id(stage1)
    second = rows_by_id(stage2)
    expected_ids = set(range(89))
    if set(first) != expected_ids or set(second) != expected_ids:
        raise ValueError("stage inputs must contain unique source rows 0..88")

    rows: list[dict[str, Any]] = []
    active_records = projected_records = 0
    for source_id in sorted(first):
        source_row, normalized_row = first[source_id], second[source_id]
        records: list[dict[str, Any]] = []
        for slot in range(KEYED_RECORD_COUNT):
            base = KEYED_RECORD_BASE + slot * KEYED_RECORD_STRIDE
            key = struct.unpack_from("<I", source_row, base)[0]
            subkey = source_row[base + 4]
            if key == 0:
                continue
            active_records += 1
            raw = source_row[base + KEYED_RECORD_ANGLE_FIELD:base + KEYED_RECORD_ANGLE_FIELD + 4]
            normalized_raw = normalized_row[base + KEYED_RECORD_ANGLE_FIELD:base + KEYED_RECORD_ANGLE_FIELD + 4]
            if raw != normalized_raw:
                raise ValueError(
                    f"source vehicle {source_id} keyed record {slot}: +0x16 changed in normalizer stage"
                )
            value = struct.unpack("<f", raw)[0]
            if not math.isfinite(value):
                raise ValueError(f"source vehicle {source_id} keyed record {slot}: non-finite +0x16")

            result_id = struct.unpack_from("<I", source_row, base + KEYED_RECORD_RESULT_ID_FIELD)[0]
            projected_records += 1
            projection = {
                "status": "SAME_RAW_FIELD_POSITION_CANDIDATE_ONLY",
                "host_candidate_field_relative_offset": f"+0x{KEYED_RECORD_ANGLE_FIELD:X}",
                "host_record_locator": "UNASSIGNED_REQUIRES_HOST_ROW_AND_KEYED_RECORD_MAPPING",
                "host_candidate_raw_hex": raw.hex(),
                "host_candidate_f32": value,
            }

            records.append({
                "source_record_slot": slot,
                "source_record_relative_offset": f"+0x{base:X}",
                "source_key_provenance": key,
                "source_subkey_provenance": subkey,
                "source_result_id_provenance": result_id,
                "result_id_mapping": "UNMAPPED_TITLE_LOCAL_GLOBAL_LOOKUP_DOMAIN",
                "source_angle_raw_hex": raw.hex(),
                "source_angle_f32": value,
                "projected_fields": {
                    "angle_scalar": {
                        "source_field_relative_offset": f"+0x{KEYED_RECORD_ANGLE_FIELD:X}",
                        "consumer_evidence": "source FUN_0078A010 multiplies this float by 0x00BAE824 before trig; host FUN_00782640 multiplies the paired field by 0.017453292 before trig",
                        **projection,
                    }
                },
                "record_complete": False,
            })

        rows.append({
            "source_vehicle_id": source_id,
            "source_record_count": len(records),
            "records": records,
            "host_vehicle_id": None,
            "host_key_or_subkey_assigned": False,
            "runtime_ready": False,
        })

    return {
        "schema": "cmx2-aio-cmbs-keyed-record-angle-field-projection/v1",
        "status": "PARTIAL_FIELD_POSITION_PROJECTION_NOT_RUNTIME_READY",
        "source_program": "/cmbs_unpacked.exe",
        "host_program": "/CM Shock Force 2.exe",
        "source_stages": ["FUN_0073CF70 materialized row", "FUN_0077FD90 normalized row"],
        "source_vehicle_row": {"base": "0x00C4F020", "stride": f"0x{SOURCE_STRIDE:X}"},
        "host_vehicle_row": {"base": "0x00C63610", "stride": f"0x{HOST_STRIDE:X}"},
        "keyed_record_layout": {
            "source_base_offset": f"+0x{KEYED_RECORD_BASE:X}",
            "host_base_offset": "+0x1F26",
            "record_stride": f"0x{KEYED_RECORD_STRIDE:X}",
            "bounded_lookup_slots": KEYED_RECORD_COUNT,
            "source_record_key_offset": "+0x0 (DWORD)",
            "source_record_subkey_offset": "+0x4 (BYTE)",
            "lookup_predicates": ["record +0x6 DWORD", "record +0xA DWORD", "zero is wildcard for caller predicates"],
        },
        "consumer_evidence": {
            "source": {
                "lookup_and_payload_consumer": "FUN_0078A010 @ 0x0078A010",
                "angle_load": "0x0078A71F MOVSS XMM0,[ESI+0x16]",
                "angle_conversion": "0x0078A733 MULSS XMM0,XMM4; XMM4 loaded from 0x00BAE824 at 0x0078A2A1",
                "selected_result_id_loads": ["0x0078A7B4 MOV EAX,[ESI+0xE]", "0x0078A7D4 MOV EAX,[ESI+0xE]"],
                "no_axis_branch": "0x0078A762 ANDPS applies source sign-clear mask 0x00BB0D10=0x7FFFFFFF",
            },
            "host": {
                "lookup_and_payload_consumer": "FUN_00782640 @ 0x00782640",
                "angle_load": "0x00782D4F MOVSS XMM0,[ESI+0x16]",
                "angle_conversion": "0x00782D63 MULSS XMM0,XMM4; XMM4 loaded from 0x00BAC254 at 0x00782E09",
                "selected_result_id_loads": ["0x00782DE4 MOV EAX,[ESI+0xE]", "0x00782E04 MOV EAX,[ESI+0xE]"],
                "no_axis_branch": "0x00782D92 ANDPS XMM0,XMM5; XMM5 loaded from 0x00BAE740=0x7FFFFFFF at 0x007828C3",
            },
            "source_result_id_domain": {
                "initializer": "FUN_0076CCF0 @ 0x0076CCF0",
                "listing": ["0x0076E101 MOV EAX,[ECX*4+0x00B94274]", "0x0076E108 LEA EAX,[EAX+EAX*4]", "0x0076E10B DIVSS XMM5,[EAX*4+0x00B94004]"],
                "interpretation": "result DWORD selects a 0x1C-stride source table entry; that entry's DWORD selects a 0x14-stride source scalar row, whose first float is consumed as a divisor",
            },
            "host_result_id_domain": {
                "initializer": "FUN_00765080 @ 0x00765080",
                "listing": ["0x00766491 MOV EAX,[ECX*4+0x00B900B4]", "0x00766498 LEA EAX,[EAX+EAX*4]", "0x0076649B DIVSS XMM5,[EAX*4+0x00B8F814]"],
                "interpretation": "result DWORD selects a 0x1C-stride host table entry; that entry's DWORD selects a 0x14-stride host scalar row, whose first float is consumed as a divisor",
            },
            "conversion_constants": {"source_va": "0x00BAE824", "host_va": "0x00BAC254", "raw_hex": "35fa8e3c"},
            "absolute_value_masks": {"source_va": "0x00BB0D10", "host_va": "0x00BAE740", "raw_hex_both": "ffffff7f"},
        },
        "coverage": {
            "source_vehicle_rows": len(rows),
            "active_keyed_records": active_records,
            "angle_field_position_candidates": projected_records,
            "including_rows_without_template_match": True,
        },
        "unmapped": [
            "source key and subkey are provenance only; no cross-title category-key/subkey mapping is assigned",
            "+0x0E result IDs are not copied: source and host resolve them through distinct title-local 0x1C and 0x14-stride table domains",
            "host vehicle row identity, category selection compatibility, downstream divisor-ID mapping, other keyed-record fields, and full runtime behavior remain unresolved",
        ],
        "rows": rows,
    }


def write_keyed_record_angle_projection(output_path: Path) -> dict[str, Any]:
    stage1 = _read_json(STAGE1_PATH)
    stage2 = _read_json(STAGE2_PATH)
    result = build_keyed_record_angle_projection(stage1, stage2)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(result, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return result
