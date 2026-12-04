#!/usr/bin/env python3
"""Validate a narrow, explicit pair of existing CMBS-to-CMSF2 Ammo rows.

The output is an identity/reference view only. It never emits raw Ammo rows,
write intents, a global crosswalk, or runtime-ready content.
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BINDINGS = ROOT / "db/identity/cmbs_common_ammo.json"
DEFAULT_OUTPUT = ROOT / "db/derived/equipment/cmbs_common_ammo_wave55.json"
SOURCE_CAPTURE = ROOT / "db/derived/equipment/cmbs_ammo_ghidra.json"
HOST_CAPTURE = ROOT / "db/derived/equipment/cmsf2_ammo_ghidra.json"
CLASS_CAPTURE = ROOT / "db/derived/equipment/cmbs_ammo_class38_wave33.json"
SOURCE_DESCRIPTOR_CAPTURE = ROOT / "db/derived/equipment/cmbs_ammo_descriptor_views_wave32.json"
HOST_DESCRIPTOR_CAPTURE = ROOT / "db/derived/equipment/cmsf2_ammo_descriptor_views_wave32.json"
MODEL_SELECTOR_CAPTURE = ROOT / "db/derived/equipment/cmbs_ammo_model_selectors.json"
SOURCE_VEHICLE_CAPTURE = ROOT / "db/derived/materialized_vehicles/cmbs_stage2.json"

ROW_SIZE = 0x6C
SOURCE_BASE = 0x00C047F0
HOST_BASE = 0x00C02940
SOURCE_PROGRAM = "/cmbs_unpacked.exe"
HOST_PROGRAM = "/CM Shock Force 2.exe"
EXPECTED = (
    {"source_id": 64, "target_id": 65, "token": 92, "inventory_slot": 0, "count": 340},
    {"source_id": 70, "target_id": 71, "token": 533, "inventory_slot": 1, "count": 160},
)


def _load_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected a JSON object: {path}")
    return value


def _u32(raw: bytes, offset: int) -> int:
    return struct.unpack_from("<I", raw, offset)[0]


def _address(value: Any, expected: int, label: str) -> None:
    if not isinstance(value, str):
        raise ValueError(f"{label}: missing exact captured address")
    try:
        actual = int(value, 16)
    except ValueError as exc:
        raise ValueError(f"{label}: invalid captured address") from exc
    if actual != expected:
        raise ValueError(f"{label}: expected 0x{expected:08X}, got 0x{actual:08X}")


def _capture_rows(root: Path, relative: Path, *, title: str, program: str,
                  base: int, expected_max_id: int) -> tuple[dict[int, bytes], dict[str, Any]]:
    doc = _load_json(root / relative.relative_to(ROOT))
    if (doc.get("schema") != "aio.ghidra.ammo.capture.v1"
            or doc.get("title") != title or doc.get("program") != program
            or doc.get("stride") != ROW_SIZE or int(doc.get("base", "0"), 16) != base
            or doc.get("max_id") != expected_max_id):
        raise ValueError(f"unexpected {title} exact Ammo capture metadata")
    rows = doc.get("rows")
    if not isinstance(rows, list):
        raise ValueError(f"{title} Ammo rows are missing")
    result: dict[int, bytes] = {}
    for row in rows:
        if not isinstance(row, dict) or type(row.get("id")) is not int:
            raise ValueError(f"{title} Ammo capture contains a malformed row")
        row_id = row["id"]
        if row_id in result:
            raise ValueError(f"duplicate {title} Ammo row {row_id}")
        raw_hex = row.get("raw_hex")
        if not isinstance(raw_hex, str):
            raise ValueError(f"{title} Ammo row {row_id}: missing exact bytes")
        try:
            raw = bytes.fromhex(raw_hex)
        except ValueError as exc:
            raise ValueError(f"{title} Ammo row {row_id}: malformed hex") from exc
        if len(raw) != ROW_SIZE:
            raise ValueError(f"{title} Ammo row {row_id}: expected 0x6C bytes")
        _address(row.get("address"), base + row_id * ROW_SIZE, f"{title} Ammo row {row_id}")
        result[row_id] = raw
    if set(result) != set(range(expected_max_id + 1)):
        raise ValueError(f"{title} exact Ammo capture is incomplete")
    return result, doc


def _validate_vehicle50_inventory(root: Path, entries: list[dict[str, Any]]) -> None:
    doc = _load_json(root / SOURCE_VEHICLE_CAPTURE.relative_to(ROOT))
    if (doc.get("schema") != "aio.cmbs_source_vehicle_normalizer.v1"
            or doc.get("title") != "CMBS" or doc.get("source_program") != SOURCE_PROGRAM
            or doc.get("source_table", {}).get("base") != "0x00C4F020"
            or doc.get("source_table", {}).get("row_size") != 0x26A8):
        raise ValueError("unexpected source vehicle stage2 capture metadata")
    rows = doc.get("rows")
    if not isinstance(rows, list):
        raise ValueError("source vehicle stage2 rows are missing")
    matches = [row for row in rows if isinstance(row, dict) and row.get("id") == 50]
    if len(matches) != 1:
        raise ValueError("expected exactly one captured source vehicle 50 row")
    row = matches[0]
    expected_address = 0x00C4F020 + 50 * 0x26A8
    _address(row.get("source_address"), expected_address, "source vehicle 50")
    try:
        raw = bytes.fromhex(row["effective_hex"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("source vehicle 50 has no valid stage2 bytes") from exc
    if len(raw) != 0x26A8:
        raise ValueError("source vehicle 50 stage2 row must be exactly 0x26A8 bytes")
    actual = []
    for slot in range(7):
        ammo_id, count = struct.unpack_from("<II", raw, 0x249C + slot * 8)
        if ammo_id == 0:
            break
        actual.append((slot, ammo_id, count))
    expected = [(int(item["source_inventory_slot"]), int(item["source_id"]),
                 int(item["source_count"])) for item in entries]
    if not all(item in actual for item in expected):
        raise ValueError("source vehicle 50 first inventory no longer contains the approved terminal references")


def _validate_class0_dependency(root: Path) -> dict[str, Any]:
    doc = _load_json(root / CLASS_CAPTURE.relative_to(ROOT))
    if doc.get("schema") != "aio.ammo.class38.consumer_views.v1":
        raise ValueError("unexpected bounded class38 consumer-view capture")
    evidence: dict[str, Any] = {}
    for side, expected_title, class_address, secondary_address in (
        ("source", "CMBS", 0x00A9C078, 0x00AF2470),
        ("target", "CMSF2", 0x00ADBB10, 0x00ADCFB0),
    ):
        view = doc.get(side)
        if not isinstance(view, dict) or view.get("title") != expected_title:
            raise ValueError(f"missing {expected_title} bounded class capture")
        classes = view.get("referenced_class_views")
        secondaries = view.get("referenced_secondary_views")
        if not isinstance(classes, list) or not isinstance(secondaries, list):
            raise ValueError(f"{expected_title} class/secondary captures are malformed")
        class_rows = [row for row in classes if row.get("class_view_index") == 0]
        secondary_rows = [row for row in secondaries if row.get("secondary_view_index") == 0]
        if len(class_rows) != 1 or len(secondary_rows) != 1:
            raise ValueError(f"{expected_title} class-0 dependency capture is incomplete")
        class_row, secondary_row = class_rows[0], secondary_rows[0]
        _address(class_row.get("address"), class_address, f"{expected_title} class-0 view")
        _address(secondary_row.get("address"), secondary_address,
                 f"{expected_title} secondary-0 view")
        class_hex = bytes.fromhex(class_row["raw_hex"])
        secondary_hex = bytes.fromhex(secondary_row["raw_hex"])
        if (len(class_hex) != 0x78 or len(secondary_hex) != 0x20
                or class_row.get("nested_secondary_index") != 0):
            raise ValueError(f"{expected_title} class-0 dependency shape changed")
        evidence[side] = {
            "class0_address": class_row["address"],
            "class0_raw_hex": class_hex.hex(),
            "nested_secondary_index": 0,
            "secondary0_address": secondary_row["address"],
            "secondary0_raw_hex": secondary_hex.hex(),
        }
    if evidence["source"]["class0_raw_hex"] != evidence["target"]["class0_raw_hex"]:
        raise ValueError("source and host class-0 consumer views differ")
    if evidence["source"]["secondary0_raw_hex"] != evidence["target"]["secondary0_raw_hex"]:
        raise ValueError("source and host secondary-0 consumer views differ")
    return evidence


def _dictionary_entry(root: Path, relative: Path, index: int, label: str) -> tuple[dict[str, Any], int]:
    path = root / relative.relative_to(ROOT)
    entries = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(entries, list):
        raise ValueError(f"{label} Name dictionary must be an array")
    found = [(position, row) for position, row in enumerate(entries)
             if isinstance(row, dict) and row.get("source_index") == index
             and row.get("source_section") == "Name"]
    if len(found) != 1:
        raise ValueError(f"{label} Name index {index} is missing or ambiguous")
    return found[0][1], found[0][0]


def _descriptor_binding_evidence(root: Path, descriptor_id: int, *, require_default_nested: bool = True) -> dict[str, Any]:
    source_doc = _load_json(root / SOURCE_DESCRIPTOR_CAPTURE.relative_to(ROOT))
    host_doc = _load_json(root / HOST_DESCRIPTOR_CAPTURE.relative_to(ROOT))
    for doc, title, program in ((source_doc, "CMBS", SOURCE_PROGRAM),
                                (host_doc, "CMSF2", HOST_PROGRAM)):
        if (doc.get("schema") != "aio.ammo.descriptor-consumer-capture.wave32.v1"
                or doc.get("title") != title or doc.get("program") != program
                or doc.get("descriptor_stride") != 0x4C):
            raise ValueError(f"unexpected {title} descriptor consumer capture")

    def find_capture_row(doc: dict[str, Any], rows_key: str, id_key: str,
                         row_id: int, expected_length: int, title: str) -> tuple[dict[str, Any], int, bytes]:
        section = doc.get(rows_key)
        if rows_key == "rows":
            rows = section
            stride = 0x4C
            base = int(doc["descriptor_base"], 16)
        else:
            rows = section.get("rows") if isinstance(section, dict) else None
            stride = section.get("stride") if isinstance(section, dict) else None
            base = int(section["base"], 16) if isinstance(section, dict) else -1
        if not isinstance(rows, list):
            raise ValueError(f"{title} descriptor capture {rows_key} is malformed")
        if type(stride) is not int or stride != expected_length or base < 0:
            raise ValueError(f"{title} descriptor capture {rows_key} has an unexpected span")
        found = [(position, row) for position, row in enumerate(rows)
                 if isinstance(row, dict) and row.get(id_key) == row_id]
        if len(found) != 1:
            raise ValueError(f"{title} descriptor {row_id} missing from {rows_key}")
        position, row = found[0]
        try:
            raw = bytes.fromhex(row["raw_hex"])
        except (KeyError, ValueError) as exc:
            raise ValueError(f"{title} descriptor {row_id} has invalid bytes") from exc
        if len(raw) != expected_length:
            raise ValueError(f"{title} descriptor {row_id} has unexpected consumer-window width")
        _address(row.get("address"), base + row_id * stride,
                 f"{title} {rows_key} row {row_id}")
        return row, position, raw

    source_rows = source_doc.get("rows")
    host_rows = host_doc.get("rows")
    if not isinstance(source_rows, list) or not isinstance(host_rows, list):
        raise ValueError("descriptor rows are missing")
    source_found = [(position, row) for position, row in enumerate(source_rows)
                    if isinstance(row, dict) and row.get("id") == descriptor_id]
    host_found = [(position, row) for position, row in enumerate(host_rows)
                  if isinstance(row, dict) and row.get("id") == descriptor_id]
    if len(source_found) != 1 or len(host_found) != 1:
        raise ValueError(f"descriptor {descriptor_id} is missing or ambiguous")
    source_position, source_row = source_found[0]
    host_position, host_row = host_found[0]
    source_raw = bytes.fromhex(source_row["raw_hex"])
    host_raw = bytes.fromhex(host_row["raw_hex"])
    if len(source_raw) != 0x4C or len(host_raw) != 0x4C:
        raise ValueError(f"descriptor {descriptor_id}: expected 0x4C-byte captured windows")
    source_base = int(source_doc["descriptor_base"], 16)
    host_base = int(host_doc["descriptor_base"], 16)
    _address(source_row.get("address"), source_base + descriptor_id * 0x4C,
             f"CMBS descriptor {descriptor_id}")
    _address(host_row.get("address"), host_base + descriptor_id * 0x4C,
             f"CMSF2 descriptor {descriptor_id}")
    source_nested = source_row.get("nested_view_index")
    host_nested = host_row.get("nested_view_index")
    if (type(source_nested) is not int or source_nested != host_nested
            or _u32(source_raw, 0) != source_nested or _u32(host_raw, 0) != host_nested
            or (require_default_nested and source_nested != 2)):
        raise ValueError(f"descriptor {descriptor_id}: nested subview index changed")

    source_sub, source_sub_pos, source_sub_raw = find_capture_row(
        source_doc, "nested_subview", "id", source_nested, 0x18, "CMBS")
    host_sub, host_sub_pos, host_sub_raw = find_capture_row(
        host_doc, "nested_subview", "id", host_nested, 0x18, "CMSF2")
    effect = source_sub.get("nested_effect_index")
    if (source_sub_raw != host_sub_raw or type(effect) is not int
            or effect != host_sub.get("nested_effect_index")
            or effect != _u32(source_sub_raw, 8) or effect != _u32(host_sub_raw, 8)
            or (require_default_nested and effect != 1)):
        raise ValueError(f"descriptor {descriptor_id}: nested subview {source_nested} differs")
    source_effect, source_effect_pos, source_effect_raw = find_capture_row(
        source_doc, "nested_effect_view", "id", effect, 0x20, "CMBS")
    host_effect, host_effect_pos, host_effect_raw = find_capture_row(
        host_doc, "nested_effect_view", "id", effect, 0x20, "CMSF2")
    if source_effect_raw != host_effect_raw:
        raise ValueError(f"descriptor {descriptor_id}: nested effect view {effect} differs")

    source_name_id = _u32(source_raw, 0x40)
    host_name_id = _u32(host_raw, 0x40)
    source_name, source_name_position = _dictionary_entry(
        root, ROOT / "db/dictionaries/cmbs_names.json", source_name_id, "CMBS")
    host_name, host_name_position = _dictionary_entry(
        root, ROOT / "db/dictionaries/cmsf2_names.json", host_name_id, "CMSF2")
    name_matches = (source_name.get("text") == host_name.get("text")
                    and source_name.get("translations", {}) == host_name.get("translations", {}))
    same_except_local_name = source_raw[:0x40] == host_raw[:0x40] and source_raw[0x44:] == host_raw[0x44:]
    return {
        "source_descriptor_id": descriptor_id,
        "target_descriptor_id": descriptor_id,
        "source_consumer_window_address": source_row["address"],
        "target_consumer_window_address": host_row["address"],
        "consumer_window_bytes": 0x4C,
        "source_descriptor_capture_ref": f"{SOURCE_DESCRIPTOR_CAPTURE.relative_to(ROOT).as_posix()}#/rows/{source_position}",
        "target_descriptor_capture_ref": f"{HOST_DESCRIPTOR_CAPTURE.relative_to(ROOT).as_posix()}#/rows/{host_position}",
        "nested_subview_index": source_nested,
        "nested_subview_bytes": 0x18,
        "source_nested_subview_ref": f"{SOURCE_DESCRIPTOR_CAPTURE.relative_to(ROOT).as_posix()}#/nested_subview/rows/{source_sub_pos}",
        "target_nested_subview_ref": f"{HOST_DESCRIPTOR_CAPTURE.relative_to(ROOT).as_posix()}#/nested_subview/rows/{host_sub_pos}",
        "nested_effect_index": effect,
        "nested_effect_bytes": 0x20,
        "source_nested_effect_ref": f"{SOURCE_DESCRIPTOR_CAPTURE.relative_to(ROOT).as_posix()}#/nested_effect_view/rows/{source_effect_pos}",
        "target_nested_effect_ref": f"{HOST_DESCRIPTOR_CAPTURE.relative_to(ROOT).as_posix()}#/nested_effect_view/rows/{host_effect_pos}",
        "source_name_index": source_name_id,
        "target_name_index": host_name_id,
        "source_name_ref": f"db/dictionaries/cmbs_names.json#/{source_name_position}",
        "target_name_ref": f"db/dictionaries/cmsf2_names.json#/{host_name_position}",
        "source_name_text": source_name.get("text"),
        "target_name_text": host_name.get("text"),
        "translations_equal": source_name.get("translations", {}) == host_name.get("translations", {}),
        "native_name_equal": name_matches,
        "consumer_window_equal_except_local_name_index": same_except_local_name,
        "nested_subview_equal": source_sub_raw == host_sub_raw,
        "nested_effect_equal": source_effect_raw == host_effect_raw,
        "source_nested_effect_address": source_effect["address"],
        "target_nested_effect_address": host_effect["address"],
    }


def _validate_model_selector_one(root: Path) -> dict[str, Any]:
    doc = _load_json(root / MODEL_SELECTOR_CAPTURE.relative_to(ROOT))
    if doc.get("selector_map", {}).get("mapping", {}).get("1") != 1:
        raise ValueError("model selector 1 does not map to host selector 1")
    evidence: dict[str, Any] = {}
    for side, title, program in (("source", "CMBS", SOURCE_PROGRAM),
                                 ("host", "CMSF2", HOST_PROGRAM)):
        view = doc.get(side)
        if (not isinstance(view, dict) or view.get("title") != title
                or view.get("program") != program or view.get("index_stride") != 0x28):
            raise ValueError(f"{title} model selector capture metadata changed")
        rows = view.get("views")
        found = [(position, row) for position, row in enumerate(rows or [])
                 if isinstance(row, dict) and row.get("id") == 1]
        if len(found) != 1:
            raise ValueError(f"{title} model selector view 1 is missing or ambiguous")
        position, row = found[0]
        raw = bytes.fromhex(row["raw_hex"])
        if (len(raw) != 0x28 or row.get("kind_u32") != 0
                or not isinstance(row.get("model_token_bytes_hex"), str)):
            raise ValueError(f"{title} model selector view 1 is malformed")
        evidence[side] = {
            "address": row["address"],
            "capture_ref": f"{MODEL_SELECTOR_CAPTURE.relative_to(ROOT).as_posix()}#/{side}/views/{position}",
            "kind_u32": row["kind_u32"],
            "model_token_bytes_hex": row["model_token_bytes_hex"],
        }
    if (evidence["source"]["kind_u32"] != evidence["host"]["kind_u32"]
            or evidence["source"]["model_token_bytes_hex"] != evidence["host"]["model_token_bytes_hex"]):
        raise ValueError("source and host selector-1 consumed view differs")
    return evidence


def build_primary_initializer_ammo_reuse(root: Path) -> dict[str, Any]:
    """Validate two M25 primary-row initializer references to existing host Ammo rows.

    This scoped reuse is for source primary row 6 initializer slots 1 and 2 only;
    it is not a global Ammo-ID crosswalk and does not emit host record bytes.
    """
    source_rows, source_doc = _capture_rows(root, SOURCE_CAPTURE, title="CMBS",
                                            program=SOURCE_PROGRAM, base=SOURCE_BASE,
                                            expected_max_id=569)
    host_rows, host_doc = _capture_rows(root, HOST_CAPTURE, title="CMSF2",
                                        program=HOST_PROGRAM, base=HOST_BASE,
                                        expected_max_id=592)
    pairs = ((1, 140, 142, 516, 9, "HEDP"),
             (2, 141, 143, 517, 7, "Therm"))
    bindings: list[dict[str, Any]] = []
    source_key_rows: dict[int, list[int]] = {}
    host_key_rows: dict[int, list[int]] = {}
    for row_id, raw in source_rows.items():
        source_key_rows.setdefault(int.from_bytes(raw[0x10:0x12], "little"), []).append(row_id)
    for row_id, raw in host_rows.items():
        host_key_rows.setdefault(int.from_bytes(raw[0x10:0x12], "little"), []).append(row_id)

    descriptor_evidence: dict[int, dict[str, Any]] = {}
    for slot, source_id, target_id, expected_key, descriptor_id, expected_name in pairs:
        source, target = source_rows[source_id], host_rows[target_id]
        if _u32(source, 0) != source_id or _u32(target, 0) != target_id:
            raise ValueError(f"Ammo pair {source_id}->{target_id}: row ordinal mismatch")
        source_key, target_key = _u32(source, 0x10), _u32(target, 0x10)
        if (source_key != expected_key or target_key != expected_key
                or source_key_rows.get(source_key) != [source_id]
                or host_key_rows.get(target_key) != [target_id]):
            raise ValueError(f"Ammo pair {source_id}->{target_id}: persistent key is not unique")
        if source[4:] != target[4:]:
            raise ValueError(f"Ammo pair {source_id}->{target_id}: 0x6C row differs beyond ordinal")
        if (_u32(source, 0x14) != descriptor_id or _u32(target, 0x14) != descriptor_id
                or _u32(source, 0x38) != 0 or _u32(target, 0x38) != 0
                or _u32(source, 0x54) != 1 or _u32(target, 0x54) != 1):
            raise ValueError(f"Ammo pair {source_id}->{target_id}: descriptor/class/model fields changed")
        if (source[0x48:0x50] != bytes(8) or target[0x48:0x50] != bytes(8)
                or _u32(source, 0x58) != 0 or _u32(target, 0x58) != 0
                or source[0x5C:0x68] != bytes(0xC) or target[0x5C:0x68] != bytes(0xC)):
            raise ValueError(f"Ammo pair {source_id}->{target_id}: linked/counter/replacement values changed")
        if descriptor_id not in descriptor_evidence:
            descriptor_evidence[descriptor_id] = _descriptor_binding_evidence(root, descriptor_id)
        desc_evidence = descriptor_evidence[descriptor_id]
        if (not desc_evidence["consumer_window_equal_except_local_name_index"]
                or not desc_evidence["native_name_equal"]
                or desc_evidence["source_name_text"] != expected_name
                or desc_evidence["target_name_text"] != expected_name):
            raise ValueError(f"descriptor {descriptor_id}: name/consumer-window validation failed")
        bindings.append({
            "source_primary_id": 6,
            "source_slot_index": slot,
            "source_id": source_id,
            "target_id": target_id,
            "source_address": f"0x{SOURCE_BASE + source_id * ROW_SIZE:08X}",
            "target_address": f"0x{HOST_BASE + target_id * ROW_SIZE:08X}",
            "source_persistent_key": source_key,
            "target_persistent_key": target_key,
            "persistent_key_reader_width_bytes": 2,
            "record_equal_except_ordinal": True,
            "descriptor_id": descriptor_id,
            "descriptor_name": expected_name,
            "descriptor_evidence": desc_evidence,
            "class38_index": 0,
            "model_selector": 1,
            "linked_ammo_pair_zero": True,
            "counter_zero": True,
            "replacement_fields_zero": True,
            "mapping_kind": "native_existing_row_reuse",
            "consumer_scope": "source primary row 6 initializer slot only",
        })

    class0 = _validate_class0_dependency(root)
    model_selector = _validate_model_selector_one(root)
    if class0["source"]["class0_raw_hex"] != class0["target"]["class0_raw_hex"]:
        raise ValueError("class-0 consumer view differs")
    if class0["source"]["secondary0_raw_hex"] != class0["target"]["secondary0_raw_hex"]:
        raise ValueError("secondary-0 consumer view differs")

    unmapped_139 = _descriptor_binding_evidence(root, 6)
    if (unmapped_139["native_name_equal"]
            or unmapped_139["source_name_text"] == unmapped_139["target_name_text"]):
        raise ValueError("Ammo139 descriptor names unexpectedly match; review slot-0 exclusion")
    if (_u32(source_rows[139], 0x14) != 6 or _u32(host_rows[141], 0x14) != 6
            or _u32(source_rows[139], 0x10) != 497 or _u32(host_rows[141], 0x10) != 497):
        raise ValueError("Ammo139/141 descriptor or token evidence changed")

    return {
        "schema": "aio.cmx2.primary-initializer-ammo-reuse.wave68.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "target_raw_records_emitted": False,
        "write_intents": [],
        "primary_initializer_ammo_reuse_map": {
            "6": {str(row["source_slot_index"]): row["target_id"] for row in bindings}
        },
        "consumer_scope": {
            "kind": "primary_weapon_initializer_ammo_slot",
            "source_primary_id": 6,
            "mapped_slots": [1, 2],
            "not_global_ammo_crosswalk": True,
            "not_vehicle_inventory_mapping": True,
        },
        "bindings": bindings,
        "unmapped": [{
            "source_primary_id": 6,
            "source_slot_index": 0,
            "source_id": 139,
            "candidate_host_id": 141,
            "status": "UNMAPPED_NAME_MISMATCH",
            "source_descriptor_id": 6,
            "target_descriptor_id": 6,
            "source_name": unmapped_139["source_name_text"],
            "target_name": unmapped_139["target_name_text"],
            "evidence": unmapped_139,
            "reason": "The descriptor's local Name entry differs (ABHE vs Abbot); no reuse is approved.",
        }],
        "dependency_evidence": {
            "source_ammo_capture": {
                "program": source_doc["program"], "base": source_doc["base"],
                "rows": len(source_rows), "stride_bytes": ROW_SIZE,
            },
            "target_ammo_capture": {
                "program": host_doc["program"], "base": host_doc["base"],
                "rows": len(host_rows), "stride_bytes": ROW_SIZE,
            },
            "class38_class0_secondary0_views_equal": True,
            "model_selector_1": model_selector,
            "primary_initializer_evidence": "analysis/porting_wave67_primary_weapon_coordinates.md",
            "descriptor_capture_scope": "Exact captured 0x4C consumer windows; +0x40 Name index excluded from byte equality and validated by text/translations.",
        },
        "limits": [
            "Only primary row 6 initializer slots 1 and 2 are mapped; source Ammo 139 in slot 0 remains unmapped.",
            "This is scoped reuse of existing host rows, not a global Ammo-ID crosswalk or complete personnel profile.",
            "No host row bytes or runtime write intents are emitted; runtime_ready remains false.",
            "Ammo descriptors are compared only over their captured consumer windows; the local +0x40 Name indices differ and are not copied.",
        ],
    }


def build_common_ammo_bindings(root: Path, bindings_path: Path | None = None) -> dict[str, Any]:
    """Validate the two explicit terminal Ammo reference aliases."""
    binding_file = bindings_path or (root / "db/identity/cmbs_common_ammo.json")
    binding_doc = _load_json(binding_file)
    if (binding_doc.get("schema") != "aio.cmx2.common-ammo.v1"
            or binding_doc.get("source_title") != "CMBS"
            or binding_doc.get("target_title") != "CMSF2"):
        raise ValueError("common Ammo bindings must explicitly target CMBS to CMSF2")
    entries = binding_doc.get("bindings")
    if not isinstance(entries, list) or len(entries) != len(EXPECTED):
        raise ValueError("only the two explicitly scoped Ammo pairs are accepted")
    source_rows, source_doc = _capture_rows(root, SOURCE_CAPTURE, title="CMBS",
                                            program=SOURCE_PROGRAM, base=SOURCE_BASE,
                                            expected_max_id=569)
    host_rows, host_doc = _capture_rows(root, HOST_CAPTURE, title="CMSF2",
                                        program=HOST_PROGRAM, base=HOST_BASE,
                                        expected_max_id=592)
    emitted: list[dict[str, Any]] = []
    source_tokens: list[int] = []
    host_tokens: list[int] = []
    expected_pair_ids = {(item["source_id"], item["target_id"]) for item in EXPECTED}
    seen_pairs: set[tuple[int, int]] = set()
    for entry, expected in zip(entries, EXPECTED, strict=True):
        if not isinstance(entry, dict):
            raise ValueError("binding rows must be objects")
        pair = (entry.get("source_id"), entry.get("target_id"))
        if pair != (expected["source_id"], expected["target_id"]):
            raise ValueError("only source Ammo 64->65 and 70->71 are in scope")
        if pair in seen_pairs:
            raise ValueError(f"duplicate explicit pair: {pair}")
        seen_pairs.add(pair)
        source_id, target_id = pair
        source = source_rows.get(source_id)
        target = host_rows.get(target_id)
        if source is None or target is None:
            raise ValueError(f"missing exact captured row for pair {source_id}->{target_id}")
        source_token, target_token = _u32(source, 0x10), _u32(target, 0x10)
        source_plus04, target_plus04 = _u32(source, 0x04), _u32(target, 0x04)
        if (source_token != expected["token"] or target_token != expected["token"]
                or source_token != target_token):
            raise ValueError(f"pair {source_id}->{target_id}: +0x10 token mismatch")
        if (entry.get("source_token") != source_token
                or entry.get("target_token") != target_token):
            raise ValueError(f"pair {source_id}->{target_id}: binding token evidence is stale")
        if (source_plus04 != 0 or target_plus04 != 0
                or source_plus04 != target_plus04
                or entry.get("source_plus04_raw") != source_plus04
                or entry.get("target_plus04_raw") != target_plus04):
            raise ValueError(f"pair {source_id}->{target_id}: +0x04 raw value changed")
        if source[4:] != target[4:]:
            raise ValueError(f"pair {source_id}->{target_id}: bytes after ordinal differ")
        if source[0x5C:0x68] != bytes(12) or target[0x5C:0x68] != bytes(12):
            raise ValueError(f"pair {source_id}->{target_id}: replacement fields +0x5C..+0x64 are nonzero")
        if _u32(source, 0x38) != 0 or _u32(target, 0x38) != 0:
            raise ValueError(f"pair {source_id}->{target_id}: class view is no longer class 0")
        if (_u32(source, 0x48) != 0 or _u32(target, 0x48) != 0
                or _u32(source, 0x54) != 0 or _u32(target, 0x54) != 0):
            raise ValueError(f"pair {source_id}->{target_id}: linked Ammo/model-selector domain changed")
        source_tokens.append(source_token)
        host_tokens.append(target_token)
        emitted.append({
            "source_id": source_id,
            "target_id": target_id,
            "source_address": f"0x{SOURCE_BASE + source_id * ROW_SIZE:08X}",
            "target_address": f"0x{HOST_BASE + target_id * ROW_SIZE:08X}",
            "record_bytes": ROW_SIZE,
            "ordinal_offset": "0x00",
            "source_plus04_raw": source_plus04,
            "target_plus04_raw": target_plus04,
            "plus04_name_semantics": "unresolved; both raw values are zero and no Name identity is emitted",
            "source_plus10_token": source_token,
            "target_plus10_token": target_token,
            "source_class38": 0,
            "target_class38": 0,
            "source_linked_ammo_48": 0,
            "source_model_selector_54": 0,
            "replacement_5c_64_raw_hex": source[0x5C:0x68].hex(),
            "record_equal_except_ordinal": True,
            "mapping_kind": "native_existing_row_reuse",
            "consumer_scope": "CMBS source vehicle 50 terminal inventory reference only",
        })
    if seen_pairs != expected_pair_ids:
        raise ValueError("the two expected pairs must appear exactly once")
    if len(set(source_tokens)) != len(source_tokens) or len(set(host_tokens)) != len(host_tokens):
        raise ValueError("approved +0x10 tokens are not unique within the selected pairs")
    for title, rows, tokens in (("CMBS", source_rows, source_tokens),
                                ("CMSF2", host_rows, host_tokens)):
        token_rows: dict[int, list[int]] = {}
        for row_id, raw in rows.items():
            token_rows.setdefault(_u32(raw, 0x10), []).append(row_id)
        for token in tokens:
            if len(token_rows.get(token, [])) != 1:
                raise ValueError(f"{title} +0x10 token {token} is not unique in its captured Ammo range")
    for entry in entries:
        expected = next(item for item in EXPECTED if item["source_id"] == entry["source_id"])
        if (entry.get("source_vehicle_id") != 50
                or entry.get("source_inventory_offset") != "0x249C"
                or entry.get("source_inventory_slot") != expected["inventory_slot"]
                or entry.get("source_count") != expected["count"]):
            raise ValueError("binding's source vehicle 50 inventory coordinates/count changed")
    _validate_vehicle50_inventory(root, entries)
    class_evidence = _validate_class0_dependency(root)
    return {
        "schema": "aio.cmx2.common-ammo-aliases.wave55.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "native_existing_row_reuse_only": True,
        "target_raw_records_emitted": False,
        "write_intents": [],
        "native_existing_row_reuse_maps": {
            "ammo": {str(row["source_id"]): row["target_id"] for row in emitted}
        },
        "consumer_scope": {
            "kind": "terminal_vehicle_inventory_reference",
            "source_vehicle_id": 50,
            "source_row_address": "0x00CC7CF0",
            "source_list_offset": "0x249C",
            "source_ammo_ids": [64, 70],
            "not_global_crosswalk": True,
        },
        "bindings": emitted,
        "dependency_evidence": {
            "class0_and_secondary0_bounded_views": class_evidence,
            "ammo_capture": {
                "source_program": source_doc["program"],
                "source_base": source_doc["base"],
                "host_program": host_doc["program"],
                "host_base": host_doc["base"],
                "row_size": ROW_SIZE,
            },
        },
        "evidence": list(binding_doc.get("evidence", [])),
        "limits": list(binding_doc.get("limits", [])),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bindings", type=Path, default=DEFAULT_BINDINGS)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    result = build_common_ammo_bindings(ROOT, args.bindings)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {args.output}")
    print("validated explicit native Ammo row reuse: 64->65, 70->71")
    print("scope: source vehicle 50 terminal inventory refs; runtime_ready=false; no row bytes emitted")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
