#!/usr/bin/env python3
"""Project source FF0 static-equipment slots into explicitly mapped host slots.

The CMBS and CMSF2 consumers use matching 0x68 slot layouts. Descriptor IDs,
weapon-class conditions, and prerequisites are distinct domains; this tool
derives prerequisite reuse only from the approved result-2 descriptor map,
because both native consumers and serializers prove that shared index domain.
Zero fields retain their native sentinel semantics.
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_SOURCE = ROOT / "db/derived/infantry/cmbs_personnel_static_equipment_wave55.json"
DEFAULT_OUTPUT = ROOT / "db/derived/infantry/cmbs_personnel_equipment_slots_wave61.json"
SLOT_BYTES = 0x68
CONDITION_COUNT = 20
PREREQUISITE_COUNT = 4
SOURCE_CONSUMER = "006aac60"
HOST_CONSUMER = "006a3050"
PRIVATE_APPEARANCE_ROWS_SCHEMA = "aio.cmx2.personnel-appearance-private-rows.v1"
APPEARANCE_SLOT_OFFSET_BYTES = 0x150


def _load(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _positive_id_map(value: Any, name: str) -> dict[int, int]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a JSON object")
    result: dict[int, int] = {}
    for raw_key, target in value.items():
        if not isinstance(raw_key, str) or not raw_key.isdecimal() or raw_key.startswith("0"):
            raise ValueError(f"{name} keys must be canonical positive integer strings")
        source = int(raw_key)
        if source <= 0 or type(target) is not int or not 0 < target <= 0xFFFFFFFF:
            raise ValueError(f"{name} IDs must be positive integers")
        result[source] = target
    return result


def _signed_id_map(value: Any, name: str) -> dict[int, int]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ValueError(f"{name} must be a JSON object")
    result: dict[int, int] = {}
    for raw_key, target in value.items():
        if not isinstance(raw_key, str) or not raw_key or raw_key in {"0", "-0", "+0"}:
            raise ValueError(f"{name} keys must be nonzero canonical integer strings")
        try:
            source = int(raw_key)
        except ValueError as exc:
            raise ValueError(f"invalid {name} source ID: {raw_key!r}") from exc
        if str(source) != raw_key or source == 0 or type(target) is not int or target == 0:
            raise ValueError(f"{name} IDs must be canonical nonzero integers")
        if not (-0x80000000 <= source <= 0x7FFFFFFF and -0x80000000 <= target <= 0x7FFFFFFF):
            raise ValueError(f"{name} IDs must fit signed 32-bit fields")
        if (source > 0) != (target > 0):
            raise ValueError(f"{name} mapping must preserve positive/negative prerequisite polarity")
        result[source] = target
    return result


def _consumer_evidence(root: Path) -> dict[str, Any]:
    source = _load(root / "analysis/porting_wave55_native_cmbs.json")
    host = _load(root / "analysis/porting_wave55_native_cmsf2.json")
    if source.get("program") != "cmbs_unpacked.exe" or host.get("program") != "CM Shock Force 2.exe":
        raise ValueError("native capture program mismatch")
    evidence: dict[str, Any] = {}
    for title, capture, entry in (("CMBS", source, SOURCE_CONSUMER), ("CMSF2", host, HOST_CONSUMER)):
        function = next((fn for fn in capture.get("functions", []) if str(fn.get("entry", "")).lower() == entry), None)
        if function is None or function.get("status") != "captured" or function.get("listing_truncated"):
            raise ValueError(f"missing complete {title} consumer {entry}")
        listing = function.get("listing", [])
        text = "\n".join(str(item.get("text", "")).lower() for item in listing)
        # Require the observed field accesses/loop bounds that establish the
        # common slot view, without treating one title's IDs as the other's.
        expected = ("0x68", "0x14", "0x58c", "0x53c", "0x538")
        absent = [token for token in expected if token not in text]
        if absent:
            raise ValueError(f"{title} listing is missing expected slot-consumer evidence: {absent}")
        evidence[title] = {
            "program": capture["program"],
            "function": f"FUN_{entry.upper()}",
            "entry": f"0x{entry}",
            "listing_instruction_count": function.get("listing_instruction_count"),
            "listing_truncated": False,
        }
    evidence["slot_layout"] = {
        "slot_stride_bytes": SLOT_BYTES,
        "probability_offset_bytes": 4,
        "condition_offsets_bytes": [8, 0x54],
        "model_prerequisite_offsets_bytes": [0x58, 0x64],
        "condition_count": CONDITION_COUNT,
        "prerequisite_count": PREREQUISITE_COUNT,
        "source_host_consumer_layout": "same offsets and branches in the two captured native functions",
    }
    def function_for(capture: dict[str, Any], entry: str, title: str) -> dict[str, Any]:
        match = next((fn for fn in capture.get("functions", [])
                      if str(fn.get("requested_entry", "")).lower() == entry), None)
        if match is None or match.get("status") != "captured" or match.get("listing_truncated"):
            raise ValueError(f"missing complete {title} function {entry}")
        return match

    def require_instructions(capture: dict[str, Any], entry: str, expected: dict[str, str], title: str) -> None:
        fn = function_for(capture, entry, title)
        actual = {str(item.get("address", "")).lower(): str(item.get("text", "")).lower()
                  for item in fn.get("listing", [])}
        for address, instruction in expected.items():
            if actual.get(address) != instruction.lower():
                raise ValueError(f"{title} listing mismatch at {address}: {actual.get(address)!r}")

    # The appearance-slot consumer compares signed +0x58..+0x64 values with
    # each Soldier +0x58C list element's DWORD at +4. The native serializer
    # traverses that same 0x10-byte list and converts its +4 descriptor index
    # to the descriptor's persistent key through the title-local 0x3c table.
    require_instructions(source, SOURCE_CONSUMER, {
        "006aacab": "MOV dword ptr [EBP + -0x34],EAX",
        "006aadca": "MOV ECX,dword ptr [EBP + -0x34]",
        "006aadcd": "MOV ECX,dword ptr [ECX]",
        "006aadf8": "MOV ECX,dword ptr [ESI]",
        "006aadfe": "MOV EAX,dword ptr [EBX + 0x58c]",
        "006aae0e": "NEG ECX",
        "006aae10": "CMP dword ptr [EAX + 0x4],ECX",
        "006aae19": "ADD EAX,0x10",
        "006aaea3": "MOV byte ptr [EBP + -0x29],0x0",
        "006aaeb0": "CMP dword ptr [EAX + 0x4],ECX",
    }, "CMBS slot consumer")
    require_instructions(host, HOST_CONSUMER, {
        "006a309b": "MOV dword ptr [EBP + -0x34],EAX",
        "006a31ba": "MOV ECX,dword ptr [EBP + -0x34]",
        "006a31bd": "MOV ECX,dword ptr [ECX]",
        "006a31e8": "MOV ECX,dword ptr [ESI]",
        "006a31ee": "MOV EAX,dword ptr [EBX + 0x58c]",
        "006a31fe": "NEG ECX",
        "006a3200": "CMP dword ptr [EAX + 0x4],ECX",
        "006a3209": "ADD EAX,0x10",
        "006a3293": "MOV byte ptr [EBP + -0x29],0x0",
        "006a32a0": "CMP dword ptr [EAX + 0x4],ECX",
    }, "CMSF2 slot consumer")
    require_instructions(source, "006a92d0", {
        "006a9f98": "MOV ESI,dword ptr [EBX + 0x58c]",
        "006a9f9e": "CMP ESI,dword ptr [EBX + 0x590]",
        "006a9fa6": "MOV ECX,dword ptr [ESI + 0x4]",
        "006a9fa9": "SHL ECX,0x4",
        "006a9fac": "SUB ECX,dword ptr [ESI + 0x4]",
        "006a9fb1": "MOVZX EAX,word ptr [ECX*0x4 + 0xb61a44]",
    }, "CMBS personnel serializer")
    require_instructions(host, "006a1720", {
        "006a23e8": "MOV ESI,dword ptr [EBX + 0x58c]",
        "006a23ee": "CMP ESI,dword ptr [EBX + 0x590]",
        "006a23f6": "MOV ECX,dword ptr [ESI + 0x4]",
        "006a23f9": "SHL ECX,0x4",
        "006a23fc": "SUB ECX,dword ptr [ESI + 0x4]",
        "006a2401": "MOVZX EAX,word ptr [ECX*0x4 + 0xb69e04]",
    }, "CMSF2 personnel serializer")
    evidence["prerequisite_descriptor_index_domain"] = {
        "source_slot_consumer": {
            "program": source["program"], "function": "FUN_006AAC60",
            "slot_offsets": ["+0x58", "+0x5c", "+0x60", "+0x64"],
            "soldier_list_start_end": ["Soldier+0x58c", "Soldier+0x590"],
            "entry_stride_bytes": 16, "compared_entry_field_offset_bytes": 4,
            "positive_presence_compare_sites": ["0x006AAEA7", "0x006AAEB0"],
            "negative_absence_compare_sites": ["0x006AAE0E", "0x006AAE10"],
        },
        "host_slot_consumer": {
            "program": host["program"], "function": "FUN_006A3050",
            "slot_offsets": ["+0x58", "+0x5c", "+0x60", "+0x64"],
            "soldier_list_start_end": ["Soldier+0x58c", "Soldier+0x590"],
            "entry_stride_bytes": 16, "compared_entry_field_offset_bytes": 4,
            "positive_presence_compare_sites": ["0x006A3297", "0x006A32A0"],
            "negative_absence_compare_sites": ["0x006A31FE", "0x006A3200"],
        },
        "source_serializer": {
            "program": source["program"], "function": "FUN_006A92D0",
            "list_entry_field_offset_bytes": 4, "list_entry_stride_bytes": 16,
            "descriptor_table_base": "0x00B61A44", "descriptor_row_stride_bytes": 60,
            "index_expression": "(index*16-index)*4 = index*60",
            "persistent_key_read_site": "0x006A9FB1",
        },
        "host_serializer": {
            "program": host["program"], "function": "FUN_006A1720",
            "list_entry_field_offset_bytes": 4, "list_entry_stride_bytes": 16,
            "descriptor_table_base": "0x00B69E04", "descriptor_row_stride_bytes": 60,
            "index_expression": "(index*16-index)*4 = index*60",
            "persistent_key_read_site": "0x006A2401",
        },
        "conclusion": "The slot prerequisite is in the same native descriptor-index domain stored at Soldier+0x58C entry+4; serialization resolves that index through each title's descriptor table to its persistent key. Cross-title prerequisite translation may therefore reuse only the result-2-approved descriptor ID map, preserving sign.",
    }
    return evidence


def _map_nonzero(value: int, mapping: dict[int, int], field: str) -> tuple[int | None, str]:
    if value == 0:
        return 0, "ZERO_SENTINEL_PRESERVED"
    target = mapping.get(value)
    if target is None:
        return None, f"UNMAPPED_{field.upper()}_ID"
    return target, "EXPLICIT_DOMAIN_MAPPING"


def _validated_descriptor3_private_mapping(value: Any) -> dict[int, int]:
    """Accept only the explicit, materialized result-2 descriptor3 append plan."""
    if not isinstance(value, dict):
        raise ValueError("descriptor3_projection must be a JSON object")
    if value.get("schema") != "aio.cmx2.personnel-static-descriptor3-payload-projection.wave60.v1":
        raise ValueError("unexpected descriptor3 projection schema")
    if (value.get("source_title"), value.get("target_title")) != ("CMBS", "CMSF2"):
        raise ValueError("descriptor3 projection must map CMBS to CMSF2")
    if (type(value.get("source_descriptor_id")) is not int or value["source_descriptor_id"] != 3
            or type(value.get("source_persistent_key_i16")) is not int or value["source_persistent_key_i16"] != 151
            or type(value.get("target_descriptor_id")) is not int or value["target_descriptor_id"] != 137
            or type(value.get("target_persistent_key_i16")) is not int or value["target_persistent_key_i16"] != 151):
        raise ValueError("descriptor3 projection must be the explicit source 3 -> private target 137/key 151 assignment")
    if (value.get("status") != "explicit_target_payload_built_registration_unverified"
            or value.get("runtime_ready") is not False or value.get("target_row_registered") is not False):
        raise ValueError("descriptor3 projection must contain an unregistered, runtime-not-ready payload")
    plan = value.get("private_append_plan")
    if (not isinstance(plan, dict)
            or plan.get("plan_kind") != "external_private_descriptor_array_copy_then_append"
            or plan.get("target_descriptor_id") != 137 or plan.get("target_persistent_key_i16") != 151
            or plan.get("native_free_slot_claimed") is not False
            or plan.get("native_row_registered") is not False or plan.get("runtime_ready") is not False):
        raise ValueError("descriptor3 projection lacks the explicit private copy-append plan")
    if value.get("payload_size_bytes") != 56 or not isinstance(value.get("payload_hex"), str):
        raise ValueError("descriptor3 projection must contain the complete 56-byte payload")
    try:
        payload = bytes.fromhex(value["payload_hex"])
    except ValueError as exc:
        raise ValueError("descriptor3 payload_hex is invalid") from exc
    if (len(payload) != 56 or int.from_bytes(payload[:2], "little") != 151 or payload[2:4] != b"\0\0"
            or payload[4:8] != b"\0" * 4 or payload[0x30:0x38] != b"\0" * 8):
        raise ValueError("descriptor3 payload bytes do not preserve key 151, prefix 0, and the captured zero tail")
    stem = value.get("target_resource_stem")
    if not isinstance(stem, str) or not stem or not stem.isascii():
        raise ValueError("descriptor3 target resource stem must be nonempty ASCII")
    name_field = payload[8:0x30]
    name_bytes, separator, name_padding = name_field.partition(b"\0")
    if (not separator or name_bytes.decode("ascii", errors="strict") != stem
            or name_padding != b"\0" * len(name_padding)):
        raise ValueError("descriptor3 payload name does not match its target resource stem")
    asset = value.get("target_asset")
    if not isinstance(asset, dict) or asset.get("materialized_in_current_pack") is not True:
        raise ValueError("descriptor3 MDR must be materialized in the current pack")
    asset_ref = asset.get("current_pack_asset_ref")
    if (not isinstance(asset_ref, str) or not asset_ref.lower().endswith(".mdr")
            or asset.get("target_filename") != stem + ".mdr"
            or not asset_ref.replace("\\", "/").endswith(stem + ".mdr")):
        raise ValueError("descriptor3 current-pack reference must resolve to its target MDR")
    size = asset.get("materialized_size_bytes")
    if type(size) is not int or size <= 0:
        raise ValueError("descriptor3 projection must provide a positive current-pack materialized MDR size")
    return {3: 137}


def _int32_list(value: Any, length: int, name: str) -> list[int]:
    if not isinstance(value, list) or len(value) != length:
        raise ValueError(f"{name} must contain exactly {length} integers")
    result: list[int] = []
    for item in value:
        if type(item) is not int or not -0x80000000 <= item <= 0x7FFFFFFF:
            raise ValueError(f"{name} entries must be signed 32-bit integers")
        result.append(item)
    return result


def _validated_appearance_private_rows(value: Any) -> dict[int, dict[str, Any]]:
    """Index the packed private appearance rows by source result ID.

    This is the only authority for target descriptor IDs, per-slot conditions,
    final prerequisites and the target 0x68 payload when it is supplied. Rows
    for results the source projection does not carry are ignored; duplicated
    result IDs and internally inconsistent rows are rejected, never merged.
    """
    if not isinstance(value, dict):
        raise ValueError("private_appearance_rows must be a JSON object")
    if value.get("schema") != PRIVATE_APPEARANCE_ROWS_SCHEMA:
        raise ValueError("unexpected personnel appearance private rows schema")
    if (value.get("source_title"), value.get("target_title")) != ("CMBS", "CMSF2"):
        raise ValueError("private_appearance_rows must map CMBS to CMSF2")
    rows = value.get("rows")
    if not isinstance(rows, list) or not rows:
        raise ValueError("private_appearance_rows.rows must be a non-empty list")
    authority: dict[int, dict[str, Any]] = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("malformed appearance private row")
        result_id = row.get("source_appearance_result_id")
        if type(result_id) is not int or result_id <= 0:
            raise ValueError("appearance private result IDs must be positive integers")
        if result_id in authority:
            raise ValueError(f"duplicate authority row for appearance result {result_id}")
        payload_hex = row.get("payload_hex")
        if not isinstance(payload_hex, str):
            raise ValueError("appearance private row must carry payload_hex")
        try:
            payload = bytes.fromhex(payload_hex)
        except ValueError as exc:
            raise ValueError("appearance private row payload_hex is invalid") from exc
        if (len(payload) < APPEARANCE_SLOT_OFFSET_BYTES + SLOT_BYTES
                or (len(payload) - APPEARANCE_SLOT_OFFSET_BYTES) % SLOT_BYTES):
            raise ValueError("appearance private row payload is not 0x68-slot aligned")
        declared_size = row.get("payload_size_bytes")
        if declared_size is not None and (type(declared_size) is not int or declared_size != len(payload)):
            raise ValueError("appearance private payload_size_bytes disagrees with payload_hex")
        source_row_address = row.get("source_row_address")
        if not isinstance(source_row_address, str):
            raise ValueError("appearance private row must carry source_row_address")
        try:
            base_address = int(source_row_address, 16)
        except ValueError as exc:
            raise ValueError("appearance private source_row_address is not hexadecimal") from exc
        slot_count = (len(payload) - APPEARANCE_SLOT_OFFSET_BYTES) // SLOT_BYTES
        bindings: dict[int, dict[str, Any]] = {}
        for binding in row.get("source_slot_bindings") or []:
            if not isinstance(binding, dict):
                raise ValueError("malformed appearance slot binding")
            slot_index = binding.get("slot_index")
            if type(slot_index) is not int or not 0 <= slot_index < slot_count:
                raise ValueError("appearance slot binding index is outside the payload geometry")
            if slot_index in bindings:
                raise ValueError(f"duplicate authority slot {slot_index} in result {result_id}")
            target_descriptor = binding.get("target_descriptor_index")
            if type(target_descriptor) is not int or not 0 <= target_descriptor <= 0xFFFFFFFF:
                raise ValueError("appearance binding target descriptor must be an unsigned DWORD")
            option_item = binding.get("option_item")
            source_descriptor = None
            if isinstance(option_item, dict):
                candidate = option_item.get("source_descriptor_index")
                if type(candidate) is not int or candidate <= 0:
                    raise ValueError(
                        "appearance binding option_item source descriptor must be positive")
                source_descriptor = candidate
            bindings[slot_index] = {
                "target_descriptor_index": target_descriptor,
                "descriptor_identity_status": binding.get("descriptor_identity_status"),
                "source_descriptor_index": source_descriptor,
                "source_conditions": _int32_list(
                    binding.get("weapon_class_conditions_i32"), CONDITION_COUNT,
                    "appearance binding weapon_class_conditions_i32"),
                "source_prerequisites": _int32_list(
                    binding.get("prerequisite_model_ids_i32"), PREREQUISITE_COUNT,
                    "appearance binding prerequisite_model_ids_i32"),
                "target_conditions": _int32_list(
                    binding.get("target_weapon_class_conditions_i32"), CONDITION_COUNT,
                    "appearance binding target_weapon_class_conditions_i32"),
                "target_prerequisites": _int32_list(
                    binding.get("mapped_prerequisites"), PREREQUISITE_COUNT,
                    "appearance binding mapped_prerequisites"),
            }
        authority[result_id] = {
            "base_address": base_address,
            "payload": payload,
            "slot_count": slot_count,
            "bindings": bindings,
        }
    return authority


def build_equipment_slot_projection(
    root: Path | str = ROOT,
    source_projection_path: Path | str | None = None,
    *,
    source_projection: dict[str, Any] | None = None,
    descriptor_id_map: dict[str, int] | None = None,
    descriptor_reuse_projection: dict[str, Any] | None = None,
    descriptor3_projection: dict[str, Any] | None = None,
    private_appearance_rows: dict[str, Any] | None = None,
    weapon_class_condition_map: dict[str, int] | None = None,
    prerequisite_model_id_map: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Project source slot fields; serialize only complete target slots.

    Map keys are source IDs as canonical strings. The descriptor map is owned
    by the separate descriptor converter and is optional here. The condition
    and prerequisite maps are separate identity domains; they are never
    Any descriptor mapping is restricted to appearance result 2. A descriptor
    reuse projection must come from the native descriptor-reuse converter and
    explicitly declare that same source appearance scope. An inline source
    object takes precedence over its path.
    """
    root_path = Path(root).resolve()
    if (root_path / "aio" / "analysis").is_dir():
        root_path = root_path / "aio"
    source_path = Path(source_projection_path) if source_projection_path else root_path / DEFAULT_SOURCE.relative_to(ROOT)
    if not source_path.is_absolute():
        source_path = root_path / source_path
    if source_projection is not None:
        if not isinstance(source_projection, dict):
            raise ValueError("source_projection must be a JSON object")
        source = source_projection
        source_ref = str(source_projection_path) if source_projection_path is not None else "INLINE_SOURCE_PROJECTION"
    else:
        source = _load(source_path)
        source_ref = str(source_path)
    if source.get("schema") != "aio.cmx2.personnel-static-equipment-source-projection.wave55.v1":
        raise ValueError("unsupported source static-equipment projection schema")
    if (source.get("source_title"), source.get("target_title")) != ("CMBS", "CMSF2"):
        raise ValueError("source projection must explicitly map CMBS to CMSF2")

    authority = (
        _validated_appearance_private_rows(private_appearance_rows)
        if private_appearance_rows is not None else None
    )

    if descriptor_id_map is not None and descriptor_reuse_projection is not None:
        raise ValueError("pass either descriptor_id_map or descriptor_reuse_projection, not both")
    if descriptor_reuse_projection is not None:
        if descriptor_reuse_projection.get("schema") != "aio.cmx2.personnel-static-descriptor-reuse-projection.wave59.v1":
            raise ValueError("unexpected descriptor reuse projection schema")
        if descriptor_reuse_projection.get("source_appearance_result_id") != 2:
            raise ValueError("descriptor reuse is supported only for source appearance result 2")
        descriptors = _positive_id_map(descriptor_reuse_projection.get("source_descriptor_map"), "descriptor_reuse_projection.source_descriptor_map")
        descriptor_scope = 2
    else:
        descriptors = _positive_id_map(descriptor_id_map, "descriptor_id_map")
        descriptor_scope = 2 if descriptors else None
    private_descriptor_map = (
        _validated_descriptor3_private_mapping(descriptor3_projection)
        if descriptor3_projection is not None else {}
    )
    if private_descriptor_map and descriptor_reuse_projection is None:
        raise ValueError("descriptor3 private append requires the scoped result-2 descriptor reuse projection")
    for source_id, target_id in private_descriptor_map.items():
        existing = descriptors.get(source_id)
        if existing is not None and existing != target_id:
            raise ValueError("descriptor3 private append conflicts with the result-2 descriptor map")
        descriptors[source_id] = target_id
    conditions = _signed_id_map(weapon_class_condition_map, "weapon_class_condition_map")
    requested_prerequisites = _signed_id_map(prerequisite_model_id_map, "prerequisite_model_id_map")
    if descriptor_reuse_projection is not None:
        # The paired consumer/serializer evidence establishes that these are
        # descriptor indices, not the separate vehicle model-token domain.
        # Derive both polarities only from the explicitly approved result-2 map.
        prerequisites = {}
        for source_id, target_id in descriptors.items():
            prerequisites[source_id] = target_id
            prerequisites[-source_id] = -target_id
        if any(prerequisites.get(source_id) != target_id for source_id, target_id in requested_prerequisites.items()):
            raise ValueError("explicit prerequisites conflict with or exceed the approved result-2 descriptor map")
        prerequisite_map_source = (
            "DERIVED_FROM_RESULT2_NATIVE_REUSE_AND_PRIVATE_COPY_APPEND_DESCRIPTOR_MAP"
            if private_descriptor_map else "DERIVED_FROM_RESULT2_APPROVED_STATIC_DESCRIPTOR_MAP"
        )
    else:
        prerequisites = requested_prerequisites
        prerequisite_map_source = "EXPLICIT_PREREQUISITE_ID_MAP" if prerequisites else "NONE"
    evidence = _consumer_evidence(root_path)
    rows_out: list[dict[str, Any]] = []
    authority_descriptor_ids: set[int] = set()
    authority_private_descriptor_ids: set[int] = set()
    authority_prerequisite_ids: set[int] = set()
    for appearance in source.get("source_appearance_rows", []):
        appearance_id = appearance.get("source_appearance_result_id")
        if type(appearance_id) is not int:
            raise ValueError("appearance result IDs must be integers")
        authority_row = authority.get(appearance_id) if authority is not None else None
        row_descriptors = descriptors
        row_conditions = conditions
        row_prerequisites = prerequisites
        if authority is not None and authority_row is None:
            # Authority present but this source result was not selected by the
            # producer: keep it source-only. Never fall back to the legacy
            # explicit/reuse maps for a different target domain here.
            row_descriptors = {}
            row_conditions = {}
            row_prerequisites = {}
        slots_out = []
        for slot in appearance.get("equipment_records", []):
            if not isinstance(slot, dict) or not isinstance(slot.get("raw_hex"), str):
                raise ValueError("malformed source slot record")
            raw_slot = bytes.fromhex(slot["raw_hex"])
            if len(raw_slot) != SLOT_BYTES:
                raise ValueError(f"slot record must contain exactly {SLOT_BYTES:#x} bytes")
            source_descriptor = slot.get("source_static_equipment_descriptor_id")
            if type(source_descriptor) is not int or not 0 < source_descriptor <= 0xFFFFFFFF:
                raise ValueError("source descriptor ID must be a positive unsigned DWORD")
            if int.from_bytes(raw_slot[0:4], "little", signed=False) != source_descriptor:
                raise ValueError("descriptor ID disagrees with slot raw bytes")
            target_descriptor = (
                row_descriptors.get(source_descriptor)
                if appearance_id == 2 and type(source_descriptor) is int else None
            )
            target_probability = slot.get("probability", {}).get("raw_hex")
            try:
                probability_raw = bytes.fromhex(target_probability or "")
            except ValueError:
                probability_raw = b""
            if len(probability_raw) != 4:
                raise ValueError(f"invalid probability bits in result {appearance_id} slot {slot.get('slot_index')}")
            if raw_slot[4:8] != probability_raw:
                raise ValueError("probability bits disagree with slot raw bytes")
            probability = struct.unpack("<f", probability_raw)[0]
            if not (probability == probability and abs(probability) != float("inf")):
                raise ValueError("nonfinite probability is not serializable")

            condition_fields = []
            conditions_complete = True
            source_condition_rows = slot.get("weapon_class_conditions", [])
            if len(source_condition_rows) != CONDITION_COUNT:
                raise ValueError("slot must contain exactly 20 weapon-class conditions")
            condition_indices = [item.get("condition_index") for item in source_condition_rows if isinstance(item, dict)]
            if len(condition_indices) != CONDITION_COUNT or set(condition_indices) != set(range(CONDITION_COUNT)):
                raise ValueError("weapon-class condition indices must be unique and cover 0..19")
            for item in source_condition_rows:
                if not isinstance(item, dict):
                    raise ValueError("malformed weapon-class condition")
                value = item.get("value_i32")
                index = item.get("condition_index")
                if type(index) is not int or not 0 <= index < CONDITION_COUNT:
                    raise ValueError("invalid weapon-class condition index")
                if type(value) is not int or not -0x80000000 <= value <= 0x7FFFFFFF:
                    raise ValueError("invalid weapon-class condition")
                if int.from_bytes(raw_slot[8 + index * 4:12 + index * 4], "little", signed=True) != value:
                    raise ValueError("weapon-class condition value disagrees with slot raw bytes")
                target, status = _map_nonzero(value, row_conditions, "weapon_class_condition")
                conditions_complete &= target is not None
                condition_fields.append({
                    "index": index,
                    "source_value": value,
                    "target_value": target,
                    "source_raw_hex": item["raw_hex"],
                    "status": status,
                })

            prerequisite_fields = []
            prerequisites_complete = True
            scoped_prerequisites = (row_prerequisites if descriptor_reuse_projection is None
                                    or appearance_id == 2 else {})
            source_prerequisite_rows = slot.get("prerequisite_model_ids", [])
            if len(source_prerequisite_rows) != PREREQUISITE_COUNT:
                raise ValueError("slot must contain exactly four prerequisite model IDs")
            prerequisite_indices = [item.get("prerequisite_index") for item in source_prerequisite_rows if isinstance(item, dict)]
            if len(prerequisite_indices) != PREREQUISITE_COUNT or set(prerequisite_indices) != set(range(PREREQUISITE_COUNT)):
                raise ValueError("prerequisite indices must be unique and cover 0..3")
            for item in source_prerequisite_rows:
                if not isinstance(item, dict):
                    raise ValueError("malformed prerequisite model ID")
                value = item.get("source_model_id_i32")
                index = item.get("prerequisite_index")
                if type(index) is not int or not 0 <= index < PREREQUISITE_COUNT:
                    raise ValueError("invalid prerequisite model index")
                if type(value) is not int or not -0x80000000 <= value <= 0x7FFFFFFF:
                    raise ValueError("invalid prerequisite model ID")
                if int.from_bytes(raw_slot[0x58 + index * 4:0x5C + index * 4], "little", signed=True) != value:
                    raise ValueError("prerequisite model ID disagrees with slot raw bytes")
                target, status = _map_nonzero(value, scoped_prerequisites, "prerequisite_model")
                prerequisites_complete &= target is not None
                prerequisite_fields.append({
                    "index": index,
                    "source_value": value,
                    "target_value": target,
                    "source_raw_hex": item["raw_hex"],
                    "status": (
                        "PRIVATE_COPY_APPEND_DESCRIPTOR_DOMAIN" if value != 0 and abs(value) in private_descriptor_map
                        else status
                    ),
                    "mapping_provenance": (
                        {"kind": "private_copy_append_plan", "source_descriptor_id": abs(value),
                         "target_descriptor_id": abs(target), "target_persistent_key_i16": 151}
                        if value != 0 and abs(value) in private_descriptor_map and target is not None
                        else {"kind": "native_existing_descriptor_reuse"}
                        if value != 0 and target is not None and descriptor_reuse_projection is not None
                        else None
                    ),
                })

            authority_payload = None
            if authority_row is not None:
                slot_index = slot["slot_index"]
                if type(slot_index) is not int:
                    raise ValueError("source slot index must be an integer")
                binding = authority_row["bindings"].get(slot_index)
                if binding is None:
                    raise ValueError(
                        f"appearance authority result {appearance_id} lacks slot {slot_index}")
                expected_address = (authority_row["base_address"] + APPEARANCE_SLOT_OFFSET_BYTES
                                    + slot_index * SLOT_BYTES)
                try:
                    actual_address = int(slot["source_address"], 16)
                except (KeyError, TypeError, ValueError) as exc:
                    raise ValueError("source slot address is required for authority matching") from exc
                if actual_address != expected_address:
                    raise ValueError(
                        f"appearance authority row does not match source slot "
                        f"{appearance_id}:{slot_index}")
                if binding["source_descriptor_index"] != source_descriptor:
                    raise ValueError(
                        f"appearance authority descriptor disagrees at result {appearance_id} "
                        f"slot {slot_index}")
                ordered_source_conditions = [0] * CONDITION_COUNT
                for item in condition_fields:
                    ordered_source_conditions[item["index"]] = item["source_value"]
                if binding["source_conditions"] != ordered_source_conditions:
                    raise ValueError(
                        f"appearance authority source conditions disagree at result "
                        f"{appearance_id} slot {slot_index}")
                ordered_source_prerequisites = [0] * PREREQUISITE_COUNT
                for item in prerequisite_fields:
                    ordered_source_prerequisites[item["index"]] = item["source_value"]
                if binding["source_prerequisites"] != ordered_source_prerequisites:
                    raise ValueError(
                        f"appearance authority source prerequisites disagree at result "
                        f"{appearance_id} slot {slot_index}")
                offset = APPEARANCE_SLOT_OFFSET_BYTES + slot_index * SLOT_BYTES
                authority_payload = authority_row["payload"][offset:offset + SLOT_BYTES]
                if authority_payload[4:8] != probability_raw:
                    raise ValueError(
                        f"appearance authority probability bits disagree at result {appearance_id} "
                        f"slot {slot_index}")
                target_descriptor = binding["target_descriptor_index"]
                if target_descriptor <= 0:
                    raise ValueError(
                        f"appearance authority gives an occupied slot a zero target descriptor at "
                        f"result {appearance_id} slot {slot_index}")
                if int.from_bytes(authority_payload[0:4], "little") != target_descriptor:
                    raise ValueError(
                        f"appearance authority descriptor field disagrees with payload at result "
                        f"{appearance_id} slot {slot_index}")
                for item in condition_fields:
                    index = item["index"]
                    field_value = int.from_bytes(
                        authority_payload[8 + index * 4:12 + index * 4], "little", signed=True)
                    target_value = binding["target_conditions"][index]
                    if field_value != target_value:
                        raise ValueError(
                            f"appearance authority condition {index} disagrees with payload at "
                            f"result {appearance_id} slot {slot_index}")
                    if item["source_value"] == 0 and target_value != 0:
                        raise ValueError(
                            f"appearance authority condition {index} breaks the zero sentinel at "
                            f"result {appearance_id} slot {slot_index}")
                    if item["source_value"] != 0 and target_value == 0:
                        raise ValueError(
                            f"appearance authority condition {index} clears a nonzero condition at "
                            f"result {appearance_id} slot {slot_index}")
                    item["target_value"] = target_value
                    item["status"] = (
                        "PRIVATE_APPEARANCE_ROW_MAPPING"
                        if target_value else "ZERO_SENTINEL_PRESERVED")
                for item in prerequisite_fields:
                    index = item["index"]
                    field_value = int.from_bytes(
                        authority_payload[0x58 + index * 4:0x5C + index * 4], "little", signed=True)
                    target_value = binding["target_prerequisites"][index]
                    if field_value != target_value:
                        raise ValueError(
                            f"appearance authority prerequisite {index} disagrees with payload at "
                            f"result {appearance_id} slot {slot_index}")
                    source_value = item["source_value"]
                    if source_value == 0 and target_value != 0:
                        raise ValueError(
                            f"appearance authority prerequisite {index} breaks the zero sentinel at "
                            f"result {appearance_id} slot {slot_index}")
                    if source_value != 0 and (target_value == 0
                                              or (source_value > 0) != (target_value > 0)):
                        raise ValueError(
                            f"appearance authority prerequisite {index} changes polarity or is "
                            f"cleared at result {appearance_id} slot {slot_index}")
                    item["target_value"] = target_value
                    item["status"] = (
                        "PRIVATE_APPEARANCE_ROW_MAPPING"
                        if target_value else "ZERO_SENTINEL_PRESERVED")
                    if target_value:
                        authority_prerequisite_ids.add(abs(target_value))
                    item["mapping_provenance"] = (
                        {"kind": "private_appearance_row_authority",
                         "source_descriptor_id": abs(source_value),
                         "target_descriptor_id": abs(target_value)}
                        if target_value else None
                    )
                conditions_complete = True
                prerequisites_complete = True

            complete = (authority_payload is not None
                        or (target_descriptor is not None and conditions_complete and prerequisites_complete))
            target_raw = None
            if authority_payload is not None:
                target_raw = bytearray(authority_payload)
            elif complete:
                target_raw = bytearray(SLOT_BYTES)
                target_raw[0:4] = target_descriptor.to_bytes(4, "little", signed=False)
                target_raw[4:8] = probability_raw
                for item in condition_fields:
                    offset = 8 + item["index"] * 4
                    target_raw[offset:offset + 4] = int(item["target_value"]).to_bytes(4, "little", signed=True)
                for item in prerequisite_fields:
                    offset = 0x58 + item["index"] * 4
                    target_raw[offset:offset + 4] = int(item["target_value"]).to_bytes(4, "little", signed=True)

            if authority_payload is not None:
                descriptor_status_value = (
                    binding["descriptor_identity_status"]
                    or "PRIVATE_APPEARANCE_ROW_AUTHORITY")
                descriptor_provenance_value = {
                    "kind": "private_appearance_row_authority",
                    "source_descriptor_id": source_descriptor,
                    "target_descriptor_id": target_descriptor,
                    "identity_status": binding["descriptor_identity_status"],
                }
                authority_descriptor_ids.add(target_descriptor)
                if "PRIVATE" in (binding["descriptor_identity_status"] or ""):
                    authority_private_descriptor_ids.add(target_descriptor)
            else:
                descriptor_status_value = (
                    "PRIVATE_RESULT2_DESCRIPTOR_COPY_APPEND_PLAN"
                    if target_descriptor is not None and source_descriptor in private_descriptor_map
                    else "EXPLICIT_RESULT2_DESCRIPTOR_REUSE" if target_descriptor is not None
                    else "DESCRIPTOR_UNMAPPED_OR_OUT_OF_SCOPE"
                )
                descriptor_provenance_value = (
                    {"kind": "private_copy_append_plan", "target_descriptor_id": 137,
                     "target_persistent_key_i16": 151,
                     "target_asset_ref": descriptor3_projection["target_asset"]["current_pack_asset_ref"],
                     "target_asset_size_bytes": descriptor3_projection["target_asset"]["materialized_size_bytes"]}
                    if target_descriptor is not None and source_descriptor in private_descriptor_map
                    else {"kind": "native_existing_row_reuse"} if target_descriptor is not None else None
                )

            slots_out.append({
                "source_slot_index": slot["slot_index"],
                "source_slot_address": slot["source_address"],
                "source_descriptor_id": source_descriptor,
                "target_descriptor_id": target_descriptor,
                "descriptor_status": descriptor_status_value,
                "descriptor_mapping_provenance": descriptor_provenance_value,
                "probability": {
                    "source_raw_hex": slot["probability"]["raw_hex"],
                    "target_raw_hex": target_probability,
                    "value_f32": probability,
                    "status": "SAME_OFFSET_AND_ZERO_BRANCH_VERIFIED; RAW_BITS_PRESERVED",
                },
                "weapon_class_conditions": condition_fields,
                "prerequisite_model_ids": prerequisite_fields,
                "target_slot_payload": {
                    "descriptor_id": target_descriptor,
                    "probability_raw_hex": target_probability,
                    "weapon_class_condition_values": [item["target_value"] for item in condition_fields],
                    "prerequisite_model_ids": [item["target_value"] for item in prerequisite_fields],
                    "field_status": "COMPLETE" if complete else "PARTIAL; NULL VALUES REQUIRE EXPLICIT DOMAIN MAPS",
                },
                "target_slot_payload_raw_hex": target_raw.hex() if target_raw is not None else None,
                "target_payload_status": "SERIALIZABLE_0X68_SLOT" if target_raw is not None else "PARTIAL_FIELDS_ONLY",
            })
        rows_out.append({"source_appearance_result_id": appearance_id, "slots": slots_out})

    if authority is not None:
        mapped_descriptor_total = len(authority_descriptor_ids)
        private_descriptor_total = len(authority_private_descriptor_ids)
        descriptor_scope_value = None
        private_scope_value = None
        prerequisite_source_value = "PRIVATE_APPEARANCE_ROWS_FINAL_METADATA"
        mapped_prerequisite_total = len(authority_prerequisite_ids)
        derived_prerequisite_pairs = 0
    else:
        mapped_descriptor_total = len(descriptors)
        private_descriptor_total = len(private_descriptor_map)
        descriptor_scope_value = descriptor_scope
        private_scope_value = 2 if private_descriptor_map else None
        prerequisite_source_value = prerequisite_map_source
        mapped_prerequisite_total = len(prerequisites)
        derived_prerequisite_pairs = len(descriptors) if descriptor_reuse_projection is not None else 0

    identity_scope = {
        "descriptor_ids": "native reuse map plus the separately identified result-2 private descriptor3 copy-append plan; these statuses are not interchangeable",
        "weapon_class_conditions": "separate explicit condition-domain map; smallarm ID mappings are not imported",
        "prerequisite_ids": "Soldier+0x58c descriptor-index domain; when result-2 descriptor reuse is supplied, signed prerequisites derive from that same approved map",
        "probability": "raw float bits carried at matching +4 offset; no random outcome is preselected",
    }
    common_limits = [
        "A zero condition or prerequisite is copied as a zero sentinel because both native consumers use the same slot offsets and branches.",
        "The approved CMBS smallarm6 to CMSF2 smallarm19 reuse is not applied to the condition domain: the called vtable +0x2C result has not been proven to be a smallarm row ID.",
        "The output is an offline projection. Native variant selection, skin/profile context, and runtime integration remain separate.",
        "The prerequisite-to-descriptor identity proof is limited to the captured Soldier+0x58c list consumers and serializers in these two programs.",
    ]
    if authority is not None:
        identity_scope["private_appearance_rows"] = (
            "same-batch private_appearance_rows are the sole target source for the appearance results "
            "they cover: descriptor index, 20 condition dwords, four final signed prerequisites and "
            "the 0x68 payload slice; they replace the legacy maps on those rows")
        pair_total = 0
        limits = common_limits + [
            "When private_appearance_rows is supplied, target descriptor, condition, prerequisite and 0x68 payload fields come only from that document for the source results it covers; the explicit/reuse maps are never used as a fallback.",
            "A source appearance result absent from that document keeps source-only output with no target payload and is not an error; a covered result with a missing slot binding, a duplicate row/slot or an internal disagreement raises ValueError.",
            "The authority payload carries the full 36-slot native 0xFF0 row; nothing is truncated by slot index, and the legacy result-2 descriptor/prerequisite derivations do not apply.",
        ]
    else:
        pair_total = 2 * private_descriptor_total
        limits = common_limits + [
            "Nonzero class conditions remain unmapped unless explicitly mapped. Signed prerequisites derive only from the result-2-approved descriptor map when that projection is supplied; other prerequisite IDs remain unmapped.",
            "A complete 0x68 payload is emitted only when descriptor ID and all nonzero condition/prerequisite IDs are mapped.",
            "Approved descriptor reuse is restricted to appearance result 2; the same descriptor ID on results 7, 12, or 15 is intentionally not reused.",
            "Descriptor3 -> 137/key 151 is a private external copy-append plan backed by a current-pack MDR; it is not native row reuse or proof of native capacity/registration. It applies only to result 2.",
            "A private descriptor3 plan does not complete slot 15 while its nonzero weapon-class condition 6 remains unmapped; serializable slot counts therefore remain unchanged by this plan.",
        ]

    return {
        "schema": "aio.cmx2.personnel-equipment-slots-projection.wave61.v1",
        "source_title": "CMBS",
        "target_title": "CMSF2",
        "runtime_ready": False,
        "native_evidence": evidence,
        "identity_map_scope": identity_scope,
        "source_projection_ref": source_ref,
        "appearance_rows": rows_out,
        "summary": {
            "appearance_rows": len(rows_out),
            "source_slots": sum(len(row["slots"]) for row in rows_out),
            "serializable_target_slots": sum(1 for row in rows_out for slot in row["slots"] if slot["target_slot_payload_raw_hex"] is not None),
            "partial_slots": sum(1 for row in rows_out for slot in row["slots"] if slot["target_slot_payload_raw_hex"] is None),
            "mapped_descriptor_ids": mapped_descriptor_total,
            "native_existing_descriptor_reuse_ids": mapped_descriptor_total - private_descriptor_total,
            "private_descriptor_copy_append_ids": private_descriptor_total,
            "private_descriptor_copy_append_scope_appearance_result_id": private_scope_value,
            "descriptor_mapping_scope_appearance_result_id": descriptor_scope_value,
            "explicit_condition_ids": len(conditions),
            "explicit_prerequisite_ids": len(requested_prerequisites),
            "mapped_prerequisite_id_values": mapped_prerequisite_total,
            "prerequisite_map_source": prerequisite_source_value,
            "derived_result2_descriptor_prerequisite_pairs": derived_prerequisite_pairs,
            "private_result2_prerequisite_pairs": pair_total,
        },
        "limits": limits,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--source-projection", type=Path, default=None)
    parser.add_argument("--descriptor-map", type=Path, default=None)
    parser.add_argument("--approved-result2-descriptors", action="store_true",
                        help="build the existing native descriptor-reuse projection, scoped to source result 2")
    parser.add_argument("--descriptor3-projection", type=Path, default=None,
                        help="explicit materialized source-3 -> private target-137/key-151 payload projection")
    parser.add_argument("--condition-map", type=Path, default=None)
    parser.add_argument("--prerequisite-map", type=Path, default=None)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    load_map = lambda path: _load(path) if path else None
    source_obj = _load(args.source_projection) if args.source_projection else None
    reuse = None
    if args.approved_result2_descriptors:
        from convert_cmbs_personnel_static_descriptor_reuse import build_personnel_static_descriptor_reuse
        root_path = Path(args.root).resolve()
        if (root_path / "aio" / "analysis").is_dir():
            root_path = root_path / "aio"
        if source_obj is None:
            source_obj = _load(root_path / DEFAULT_SOURCE.relative_to(ROOT))
        reuse = build_personnel_static_descriptor_reuse(root_path, personnel_projection=source_obj)
    result = build_equipment_slot_projection(
        args.root, args.source_projection,
        source_projection=source_obj,
        descriptor_id_map=load_map(args.descriptor_map),
        descriptor_reuse_projection=reuse,
        descriptor3_projection=_load(args.descriptor3_projection) if args.descriptor3_projection else None,
        weapon_class_condition_map=load_map(args.condition_map),
        prerequisite_model_id_map=load_map(args.prerequisite_map),
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result["summary"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
